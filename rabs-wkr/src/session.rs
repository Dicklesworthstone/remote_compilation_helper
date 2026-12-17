//! Canonical worker execution (bead S5 / bridge plan Phase S).
//!
//! The live session drives this executor through the existing sandbox launcher,
//! worker-local jobserver, owned process groups and bounded diagnostic drains.
//! Negotiated artifact requests add a fresh D005 output mount and exact-set
//! harvesting after successful cleanup. Results are offers, never publications;
//! the prototype newline transport is not authenticated ATP.

use crate::artifacts::{ArtifactPlan, PreparedArtifacts};
use crate::execution::{DEFAULT_EXECUTION_TIMEOUT, ExecutionControl};
use crate::output::CapturedOutputs;
use crate::source_transfer::SourceOwner;
use crate::toolchain_transfer::ToolchainOwner;
use rabs_protocol::capability_tokens::CapabilityToken;
use rabs_sandbox::dependency_context::{
    CANONICAL_DEPENDENCY_CONTEXT_VERSION, CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION,
    CANONICAL_WORKSPACE_CONTEXT_VERSION, DEPENDENCY_CONTEXT_VERSION, DependencyArtifactRoot,
    DependencyExecContext, DependencyExecutionMode, DependencyIsolationSupport,
    DependencyNativeRoot, MAX_DEPENDENCY_DIRS, MAX_DEPENDENCY_ENV_ENTRIES, MAX_NATIVE_ROOTS,
};
use rabs_sandbox::generated_source::MAX_GENERATED_DIRECTORIES;
use rabs_sandbox::process_context::{
    COMMAND_CONTEXT_VERSION, CommandContext, MAX_COMMAND_ENV_ENTRIES,
};
use rabs_sandbox::runtime_cohort::{RuntimeLease, RuntimePool, RuntimeRequest};
use rabs_sandbox::toolchain_dataset::{TOOLCHAIN_DATASET_VERSION, ToolchainIdentity};

pub(crate) mod toolchain_pool;
pub use toolchain_pool::ToolchainReuseScope;

/// What this worker can do (advertised at handshake; the scheduler gates
/// placement on it). Each execution profile is measured on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilityReport {
    /// Worker id (stable per host).
    pub worker_id: String,
    /// Whether the canonical namespace can run here (bwrap + userns +
    /// the rest — `HostIsolationSupport::missing_for_canonical`
    /// empty).
    pub canonical_namespace: bool,
    /// Independently measured leaf rustc profiles. Supporting one strict mode
    /// does not imply another mode or the canonical proc/device namespace.
    pub dependency_modes: Vec<DependencyExecutionMode>,
    /// Missing isolation facets (empty when `canonical_namespace`).
    pub missing: Vec<String>,
    /// Advertised execution slots, bounded by CPUs and configured host capacity.
    pub slots: u32,
    /// Measured Linux unified cgroup v2 availability (`/sys/fs/cgroup/cgroup.controllers`).
    pub cgroup_v2: bool,
    /// Measured writable, controller-capable delegated cgroup v2 ancestor for
    /// per-attempt resource envelopes (`rabs_sandbox::cgroup_envelope::probe_delegation`).
    pub cgroup_v2_delegated: bool,
    /// Measured kernel and launcher support for the required Landlock profile.
    /// LSM presence alone never authorizes this capability.
    pub landlock: bool,
    /// Operator-required enforcement for every new canonical command.
    /// Sparse dependency contexts are unavailable while this is enabled.
    pub landlock_required: bool,
    /// Measured OverlayFS kernel filesystem availability in `/proc/filesystems`.
    pub overlayfs: bool,
    /// Measured SHA-256 runtime-epoch digest of host `/usr` + `/etc` surfaces
    /// exposed read-only into canonical Cargo namespaces on Linux.
    pub host_runtime_epoch_sha256: Option<String>,
}

/// A required worker isolation profile that cannot authorize this execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockRefusal {
    /// The kernel or trusted launcher cannot enforce the requested rules.
    Unavailable,
    /// This worker cannot create the canonical namespace required by the rules.
    CanonicalNamespaceUnavailable,
    /// Sparse dependency builders have no matching Landlock policy yet.
    DependencyContextUnsupported,
}

impl LandlockRefusal {
    /// Stable refusal reason suitable for a worker admission reply.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => "required-landlock-unavailable",
            Self::CanonicalNamespaceUnavailable => {
                "required-landlock-canonical-namespace-unavailable"
            }
            Self::DependencyContextUnsupported => {
                "required-landlock-dependency-context-unsupported"
            }
        }
    }
}

/// Parse the worker operator's opt-in without accepting ambiguous spellings.
/// This setting never comes from a request's command environment.
///
/// # Errors
/// Non-Unicode values and values other than exactly `0` or `1` are refused.
pub fn parse_landlock_requirement(value: Option<&std::ffi::OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(value) if value == "0" => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(_) => Err("RABS_REQUIRE_LANDLOCK must be exactly 0 or 1".to_owned()),
    }
}

/// Require the measured profile before any execution can acquire authority.
/// The independent dependency check prevents a future caller from advertising
/// sparse modes while silently skipping the canonical-only launcher.
///
/// # Errors
/// Returns the specific unsupported facet without admitting work.
pub fn admit_landlock_execution(
    required: bool,
    supported: bool,
    dependency_context: bool,
) -> Result<(), LandlockRefusal> {
    if !required {
        Ok(())
    } else if dependency_context {
        Err(LandlockRefusal::DependencyContextUnsupported)
    } else if !supported {
        Err(LandlockRefusal::Unavailable)
    } else {
        Ok(())
    }
}

impl CapabilityReport {
    /// Bind the operator's requirement to this freshly measured report.
    ///
    /// # Errors
    /// A required profile refuses startup unless both namespace and Landlock
    /// enforcement are available. Default workers retain their existing modes.
    pub fn with_landlock_requirement(mut self, required: bool) -> Result<Self, LandlockRefusal> {
        admit_landlock_execution(required, self.landlock, false)?;
        if required && !self.canonical_namespace {
            return Err(LandlockRefusal::CanonicalNamespaceUnavailable);
        }
        self.landlock_required = required;
        if required {
            self.dependency_modes.clear();
        }
        Ok(self)
    }
}

/// Optional host measurements (heartbeat payload). Missing or expired probes
/// never become a fabricated zero-load or zero-capacity observation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PressureSample {
    /// 1-minute load average × 100; `None` means unavailable or expired.
    pub load_x100: Option<u64>,
    /// Available disk MiB on the staging filesystem; `None` means unknown.
    pub free_disk_mib: Option<u64>,
    /// Available-memory estimate bounded by visible cgroup-v2 limits, in MiB.
    /// Unreadable limits remain unknown; swap occupancy is not pressure.
    pub memory_available_mib: Option<u64>,
    /// Memory PSI `some avg10`, rounded up to permille; `None` means unknown.
    pub memory_psi_permille: Option<u16>,
    /// I/O PSI `some avg10`, rounded up to permille; `None` means unknown.
    pub io_psi_permille: Option<u16>,
}

/// A canonical-execution request from the coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalExecRequest {
    /// Correlation id (echoed in the result).
    pub request_id: u64,
    /// The program to run (e.g. `cargo`, or `/__rabs/toolchain/bin/rustc`).
    pub program: String,
    /// Program arguments.
    pub args: Vec<String>,
    /// Explicit, validated environment additions and canonical working directory.
    /// Absence on the wire uses the canonical workspace and pinned base only.
    pub command_context: CommandContext,
    /// Optional exact source member copied to immutable runtime stdin. Only an
    /// executing Cargo contract with uploaded source may select this input.
    pub captured_stdin: Option<rabs_sandbox::source_transfer::SourceFile>,
    /// Separately negotiated leaf rustc execution with an explicit original or
    /// canonical Cargo path policy. This never changes the semantics of an
    /// ordinary canonical command context.
    pub dependency_context: Option<DependencyExecContext>,
    /// Worker-local source of the toolchain dataset. Execution captures private
    /// bytes or leases an exactly pinned captured dataset, never this live path.
    pub toolchain_backing: String,
    /// Expected content identity, when the coordinator has pinned a toolchain.
    /// This is execution input binding, never action-cache authorization.
    pub toolchain_identity: Option<ToolchainIdentity>,
    /// Workspace backing directory (mounts at `/__rabs/workspace`).
    pub workspace_backing: String,
    /// Execution resource grant for this attempt (bead I004): the
    /// total jobserver slot budget the coordinator admits (one implicit
    /// slot plus C-1 transferable tokens).
    /// It cannot exceed the worker's own slot count; zero floors to
    /// one. `None` uses the worker's slot count.
    pub jobserver_grant: Option<u32>,
}

/// Decode the optional content identity before durable execution admission.
/// Missing identity permits an explicitly unpinned execution, but a malformed
/// or unknown identity never silently becomes an unpinned execution.
pub fn parse_toolchain_identity(
    request: &serde_json::Value,
) -> Result<Option<ToolchainIdentity>, String> {
    let Some(value) = request.get("toolchain_identity") else {
        return Ok(None);
    };
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 4)
        .ok_or("toolchain_identity requires exactly version, sha256, files and bytes")?;
    if fields.get("version").and_then(serde_json::Value::as_str) != Some(TOOLCHAIN_DATASET_VERSION)
    {
        return Err("unsupported toolchain_identity version".to_owned());
    }
    let digest = fields
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or("toolchain_identity sha256 must be lowercase SHA-256")?;
    let mut sha256 = [0u8; 32];
    for (index, byte) in sha256.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid toolchain_identity sha256")?;
    }
    let number = |name| {
        fields
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("toolchain_identity {name} must be an unsigned integer"))
    };
    Ok(Some(ToolchainIdentity {
        sha256,
        files: number("files")?,
        bytes: number("bytes")?,
    }))
}

/// Decode the optional versioned execution context without reading the host
/// environment. Policy is shared with the coordinator through the sandbox's
/// validated type. The original JSON remains the journal fingerprint input.
///
/// # Errors
/// Malformed or unsupported contexts refuse before durable admission. Values
/// never appear in errors, including rejected non-string environment values.
pub fn parse_command_context(request: &serde_json::Value) -> Result<CommandContext, String> {
    let Some(value) = request.get("command_context") else {
        return Ok(CommandContext::default());
    };
    let object = value
        .as_object()
        .filter(|object| object.len() == 3)
        .ok_or("command_context requires exactly version, cwd and env")?;
    if object.get("version").and_then(serde_json::Value::as_str) != Some(COMMAND_CONTEXT_VERSION) {
        return Err("unsupported command_context version".to_owned());
    }
    let cwd = object
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .ok_or("command_context cwd must be a string")?;
    let env = object
        .get("env")
        .and_then(serde_json::Value::as_object)
        .filter(|env| env.len() <= MAX_COMMAND_ENV_ENTRIES)
        .ok_or("command_context env must be a bounded string map")?;
    let env = env
        .iter()
        .map(|(name, value)| {
            value
                .as_str()
                .map(|value| (name.clone(), value.to_owned()))
                .ok_or_else(|| "command_context env values must be strings".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    CommandContext::new(cwd, env).map_err(|error| error.to_string())
}

/// Decode the separately negotiated full dependency context. Unknown fields,
/// duplicate environment names and absent versus malformed values never fall
/// back to the canonical execution defaults. The artifact closure is always
/// explicit, including an empty array for a dependency leaf. V7 requires the
/// execution mode so archive codegen cannot silently inherit metadata's procfs
/// and device view. A generated tree binds the exact OUT_DIR environment value.
/// Canonical Cargo has its own version and fixed compiler layout. Its explicit
/// mode selects the measured metadata or closed archive namespace. Version 3
/// also binds a complete sealed generated tree at its exact canonical OUT_DIR.
pub fn parse_dependency_context(
    request: &serde_json::Value,
) -> Result<Option<DependencyExecContext>, String> {
    let Some(value) = request.get("dependency_context") else {
        return Ok(None);
    };
    if request.get("command_context").is_some() {
        return Err("dependency_context and command_context are mutually exclusive".to_owned());
    }
    let object = value
        .as_object()
        .ok_or("dependency_context must be an object")?;
    let version = object.get("version").and_then(serde_json::Value::as_str);
    let workspace = matches!(
        version,
        Some(
            CANONICAL_WORKSPACE_CONTEXT_VERSION
                | CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
        )
    );
    let canonical = workspace
        || object.get("version").and_then(serde_json::Value::as_str)
            == Some(CANONICAL_DEPENDENCY_CONTEXT_VERSION);
    const REQUIRED: &[&str] = &[
        "version",
        "execution_mode",
        "source_root",
        "cwd",
        "toolchain_root",
        "compiler",
        "out_dir",
        "artifact_roots",
        "generated_directories",
        "env",
        "runtime_cohort_sha256",
    ];
    if REQUIRED.iter().any(|field| !object.contains_key(*field))
        || (workspace && !object.contains_key("source_directories"))
        || object.keys().any(|field| {
            !REQUIRED.contains(&field.as_str())
                && field != "dependency_dirs"
                && field != "loader_dirs"
                && field != "generated_root"
                && !(canonical && field == "native_roots")
                && !(workspace && field == "source_directories")
        })
        || !matches!(
            object.get("version").and_then(serde_json::Value::as_str),
            Some(
                DEPENDENCY_CONTEXT_VERSION
                    | CANONICAL_DEPENDENCY_CONTEXT_VERSION
                    | CANONICAL_WORKSPACE_CONTEXT_VERSION
                    | CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
            )
        )
    {
        return Err("dependency_context requires supported exact fields".to_owned());
    }
    let text = |field: &str| -> Result<String, String> {
        object
            .get(field)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("dependency_context {field} must be a string"))
    };
    let execution_mode = match text("execution_mode")?.as_str() {
        "metadata" => DependencyExecutionMode::Metadata,
        "rlib" => DependencyExecutionMode::Rlib,
        "closed-metadata" => DependencyExecutionMode::ClosedMetadata,
        _ => return Err("unsupported dependency execution_mode".to_owned()),
    };
    if (execution_mode == DependencyExecutionMode::ClosedMetadata)
        != (version == Some(CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION))
    {
        return Err("closed metadata requires its exact workspace context and mode".into());
    }
    let env = object
        .get("env")
        .and_then(serde_json::Value::as_array)
        .filter(|values| values.len() <= MAX_DEPENDENCY_ENV_ENTRIES)
        .ok_or("dependency_context env must be a bounded array of name/value pairs")?
        .iter()
        .map(|value| {
            let pair = value
                .as_array()
                .filter(|pair| pair.len() == 2)
                .ok_or("dependency_context env requires name/value pairs")?;
            Ok((
                pair[0]
                    .as_str()
                    .ok_or("dependency environment name must be a string")?
                    .to_owned(),
                pair[1]
                    .as_str()
                    .ok_or("dependency environment value must be a string")?
                    .to_owned(),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let directories = |field: &str| -> Result<Vec<String>, String> {
        match object.get(field) {
            None => Ok(Vec::new()),
            Some(value) => value
                .as_array()
                .filter(|paths| paths.len() <= MAX_DEPENDENCY_DIRS)
                .ok_or_else(|| format!("{field} must be a bounded array"))?
                .iter()
                .map(|path| {
                    path.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{field} entries must be strings"))
                })
                .collect(),
        }
    };
    let dirs = directories("dependency_dirs")?;
    let loader_dirs = directories("loader_dirs")?;
    let generated_directories = object
        .get("generated_directories")
        .and_then(serde_json::Value::as_array)
        .filter(|paths| paths.len() <= MAX_GENERATED_DIRECTORIES)
        .ok_or("generated_directories must be a bounded array")?
        .iter()
        .map(|path| {
            path.as_str()
                .map(str::to_owned)
                .ok_or("generated_directories entries must be strings".to_owned())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let generated_root = match object.get("generated_root") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or("dependency generated_root must be a string or null")?
                .to_owned(),
        ),
    };
    let native_roots = match object.get("native_roots") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .filter(|roots| roots.len() <= MAX_NATIVE_ROOTS)
            .ok_or("native_roots must be a bounded array")?
            .iter()
            .map(|root| {
                let root = root
                    .as_object()
                    .filter(|fields| {
                        fields.len() == 3
                            && ["path", "prefix", "directories"]
                                .iter()
                                .all(|name| fields.contains_key(*name))
                    })
                    .ok_or("native roots require exactly path, prefix and directories")?;
                let directories = root["directories"]
                    .as_array()
                    .filter(|directories| directories.len() <= MAX_GENERATED_DIRECTORIES)
                    .ok_or("native root directories must be a bounded array")?
                    .iter()
                    .map(|directory| {
                        directory
                            .as_str()
                            .map(str::to_owned)
                            .ok_or("native root directories require strings")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(DependencyNativeRoot {
                    path: root["path"]
                        .as_str()
                        .ok_or("native root path must be a string")?
                        .to_owned(),
                    prefix: root["prefix"]
                        .as_str()
                        .ok_or("native root prefix must be a string")?
                        .to_owned(),
                    directories,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    };
    let artifact_roots = object
        .get("artifact_roots")
        .and_then(serde_json::Value::as_array)
        .filter(|roots| roots.len() <= MAX_DEPENDENCY_DIRS)
        .ok_or("dependency artifact_roots must be a bounded array")?
        .iter()
        .map(|value| {
            let fields = value
                .as_object()
                .filter(|fields| {
                    fields.len() == 2
                        && fields.contains_key("path")
                        && fields.contains_key("prefix")
                })
                .ok_or("dependency artifact roots require exactly path and prefix")?;
            Ok(DependencyArtifactRoot {
                path: fields
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or("dependency artifact root path must be a string")?
                    .to_owned(),
                prefix: fields
                    .get("prefix")
                    .and_then(serde_json::Value::as_str)
                    .ok_or("dependency artifact root prefix must be a string")?
                    .to_owned(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let digest = text("runtime_cohort_sha256")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("dependency runtime cohort must be lowercase SHA-256".to_owned());
    }
    let mut runtime_cohort = [0u8; 32];
    for (index, byte) in runtime_cohort.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid dependency runtime cohort")?;
    }
    if workspace || text("version")? == CANONICAL_DEPENDENCY_CONTEXT_VERSION {
        if text("toolchain_root")? != rabs_sandbox::layout::TOOLCHAIN
            || text("compiler")? != "/__rabs/toolchain/bin/rustc"
        {
            return Err(
                "canonical dependency context requires retained package inputs and its fixed compiler"
                    .to_owned(),
            );
        }
        if workspace {
            if text("source_root")? != rabs_sandbox::layout::WORKSPACE {
                return Err("workspace execution requires the complete canonical workspace".into());
            }
            let source_directories = object
                .get("source_directories")
                .and_then(serde_json::Value::as_array)
                .filter(|paths| paths.len() <= MAX_GENERATED_DIRECTORIES)
                .ok_or("source_directories must be a bounded array")?
                .iter()
                .map(|path| {
                    path.as_str()
                        .map(str::to_owned)
                        .ok_or("source_directories entries must be strings".to_owned())
                })
                .collect::<Result<Vec<_>, String>>()?;
            return DependencyExecContext::new_canonical_workspace_execution(
                execution_mode,
                text("cwd")?,
                text("out_dir")?,
                dirs,
                loader_dirs,
                artifact_roots,
                generated_root,
                source_directories,
                generated_directories,
                env,
                runtime_cohort,
            )
            .and_then(|context| context.with_native_roots(native_roots))
            .map(Some)
            .map_err(|error| error.to_string());
        }
        return DependencyExecContext::new_canonical_cargo_with_generated(
            execution_mode,
            text("source_root")?,
            text("cwd")?,
            text("out_dir")?,
            dirs,
            loader_dirs,
            artifact_roots,
            generated_root,
            env,
            runtime_cohort,
        )
        .and_then(|context| context.with_generated_directories(generated_directories))
        .and_then(|context| context.with_native_roots(native_roots))
        .map(Some)
        .map_err(|error| error.to_string());
    }
    DependencyExecContext::new_with_generated_artifacts(
        text("source_root")?,
        text("cwd")?,
        text("toolchain_root")?,
        text("compiler")?,
        text("out_dir")?,
        dirs,
        loader_dirs,
        artifact_roots,
        generated_root,
        env,
        runtime_cohort,
    )
    .and_then(|context| context.with_generated_directories(generated_directories))
    .map(|context| Some(context.with_execution_mode(execution_mode)))
    .map_err(|error| error.to_string())
}

/// Independently validate the compiler/output contract before worker ownership
/// or process launch. The coordinator's mode is intent, never proof that LLVM
/// can safely run under that view. The stricter archive path must name only
/// retained inputs and exactly the complete, derived library output set.
/// Canonical Cargo uses the same closed-input/output validation for both modes,
/// with an independent per-action context rather than the outer Cargo mounts.
pub fn validate_dependency_execution(
    request: &CanonicalExecRequest,
    artifacts: Option<&ArtifactPlan>,
    source_manifest: Option<&rabs_sandbox::source_transfer::SourceManifest>,
) -> Result<(), String> {
    use rabs_key::invocation::SourceInput;
    use rabs_key::live_dependency::remote::{
        RemoteDependencyOutputClass, generated_native_archive_filename,
        remote_dependency_output_class, validate_generated_native_inputs_with_roots,
    };
    use std::collections::BTreeSet;
    use std::path::{Component, Path};
    let Some(context) = &request.dependency_context else {
        return Ok(());
    };
    let argv = std::iter::once(request.program.clone())
        .chain(request.args.iter().cloned())
        .collect::<Vec<_>>();
    let invocation = rabs_key::invocation::parse(&argv, None)
        .map_err(|error| format!("dependency invocation: {error:?}"))?;
    let class = remote_dependency_output_class(&invocation).map_err(|error| error.to_string())?;
    // Canonical metadata checks and closed rlib execution can consume static
    // native inputs from complete retained Cargo build-output trees. This grants neither
    // host-native lookup nor local compiler-result authority.
    // The source transfer retains the complete generated tree; the compiler
    // can resolve only these declared directories and its other sealed inputs.
    let native_roots = context
        .native_roots()
        .iter()
        .map(|root| root.path.clone())
        .collect::<Vec<_>>();
    let native_directories = validate_generated_native_inputs_with_roots(
        &invocation,
        context.generated_root(),
        &native_roots,
        context.canonical_cargo(),
    )
    .map_err(|error| format!("dependency generated native inputs: {error}"))?;
    let native_tree = |directory: &str| {
        context
            .generated_root()
            .map(|root| (root, context.generated_directories(), "generated"))
            .into_iter()
            .chain(context.native_roots().iter().map(|root| {
                (
                    root.path.as_str(),
                    root.directories.as_slice(),
                    root.prefix.as_str(),
                )
            }))
            .find(|(root, _, _)| Path::new(directory).starts_with(root))
    };
    for directory in &native_directories {
        let (root, directories, _) =
            native_tree(directory).ok_or("native search has no retained input root")?;
        let relative = Path::new(directory)
            .strip_prefix(root)
            .map_err(|_| "native input is outside the retained generated tree")?;
        if !relative.as_os_str().is_empty()
            && !directories
                .iter()
                .any(|declared| Path::new(declared) == relative)
        {
            return Err(
                "native search directory is absent from the retained generated tree".into(),
            );
        }
    }
    if !native_directories.is_empty() {
        let manifest = source_manifest.ok_or("native inputs lack a retained source manifest")?;
        let files = manifest
            .files()
            .iter()
            .map(|file| file.path.as_str())
            .collect::<BTreeSet<_>>();
        for library in &invocation.native_libs {
            let filename = generated_native_archive_filename(library)
                .map_err(|error| format!("dependency native archive: {error}"))?;
            let present = native_directories.iter().any(|directory| {
                let Some((root, _, prefix)) = native_tree(directory) else {
                    return false;
                };
                let Ok(relative) = Path::new(directory).strip_prefix(root) else {
                    return false;
                };
                let path = Path::new(prefix).join(relative).join(&filename);
                path.to_str().is_some_and(|path| files.contains(path))
            });
            if !present {
                return Err(
                    "static native archive is absent from the retained search directories".into(),
                );
            }
        }
    }
    match (context.execution_mode(), class) {
        (DependencyExecutionMode::Metadata, RemoteDependencyOutputClass::Metadata) => {
            if !context.canonical_cargo() {
                return Ok(());
            }
        }
        (DependencyExecutionMode::Rlib, RemoteDependencyOutputClass::Rlib) => {}
        (DependencyExecutionMode::ClosedMetadata, RemoteDependencyOutputClass::Metadata)
            if context.canonical_cargo() && context.workspace_execution_only() => {}
        _ => return Err("dependency execution mode differs from compiler outputs".into()),
    }
    let host = match (
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(target_env = "musl"),
    ) {
        ("linux", "x86_64", false) => "x86_64-unknown-linux-gnu",
        ("linux", "x86_64", true) => "x86_64-unknown-linux-musl",
        ("linux", "aarch64", false) => "aarch64-unknown-linux-gnu",
        ("linux", "aarch64", true) => "aarch64-unknown-linux-musl",
        _ => return Err("remote archive execution requires a supported Linux worker".into()),
    };
    let outputs = if context.workspace_execution_only() {
        rabs_key::output_derivation::derive_workspace_output_declarations(&invocation, host)
    } else {
        rabs_key::output_derivation::derive_dependency_output_declarations(&invocation, host)
    }
    .map_err(|error| format!("dependency execution outputs: {error}"))?;
    if request.program != context.compiler()
        || invocation.out_dir.as_deref() != Some(context.out_dir())
        || invocation
            .codegen
            .iter()
            .any(|(name, value)| name == "target-cpu" && value.as_deref() == Some("native"))
    {
        return Err(
            "dependency archive compiler, output or native inputs differ from its context".into(),
        );
    }
    let plain = |path: &Path| {
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    };
    let Some(SourceInput::Path(source)) = &invocation.source else {
        return Err("dependency archive requires a retained source file".into());
    };
    let source = Path::new(source);
    let source = if source.is_absolute() {
        source.to_path_buf()
    } else {
        Path::new(context.cwd()).join(source)
    };
    if !plain(&source) || !source.starts_with(context.source_root()) {
        return Err("dependency archive source is outside the retained package".into());
    }
    for search in &invocation.lib_search {
        let dependency = search
            .strip_prefix("dependency=")
            .is_some_and(|path| context.dependency_dirs().iter().any(|root| root == path));
        let native = search
            .strip_prefix("native=")
            .is_some_and(|path| native_directories.iter().any(|root| root == path));
        if !dependency && !native {
            return Err("dependency archive has an undeclared search directory".into());
        }
    }
    for (_, path) in &invocation.externs {
        let Some(path) = path else {
            return Err("dependency archive requires explicit retained Rust externs".into());
        };
        let path = Path::new(path);
        if !plain(path)
            || path.parent().is_none_or(|parent| {
                !context
                    .dependency_dirs()
                    .iter()
                    .any(|root| Path::new(root) == parent)
            })
            || !matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("rmeta" | "rlib")
            )
        {
            return Err("dependency archive has an undeclared or executable extern".into());
        }
    }
    let mut passthrough = invocation.passthrough.iter();
    while let Some(argument) = passthrough.next() {
        let root = if argument == "--sysroot" {
            passthrough.next().map(String::as_str)
        } else {
            argument.strip_prefix("--sysroot=")
        };
        if root.is_some_and(|root| root != context.toolchain_root()) {
            return Err("dependency archive sysroot is outside the retained toolchain".into());
        }
    }
    let artifacts = artifacts
        .filter(|plan| plan.is_exact())
        .ok_or("dependency archive requires an exact artifact declaration")?;
    let expected = outputs
        .declarations
        .iter()
        .map(|output| output.virtual_path.as_str())
        .collect::<BTreeSet<_>>();
    if artifacts.files().collect::<BTreeSet<_>>() != expected {
        return Err(
            "dependency archive artifacts differ from the compiler's complete output set".into(),
        );
    }
    Ok(())
}

/// The result of one canonical execution — an OFFER, never a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Echoes the request id.
    pub request_id: u64,
    /// Process exit code (or 128+signal). Controlled interruption uses a
    /// nonzero compatibility exit even if the process traps TERM and exits zero.
    pub exit_code: i32,
    /// SHA-256 of stdout bytes (hex).
    pub stdout_sha256: String,
    /// SHA-256 of stderr bytes (hex).
    pub stderr_sha256: String,
    /// Whether a complete execution result is available. False includes
    /// setup and capture failures and MUST NOT be taken as proof that no
    /// process ran. The execution owner reports capture errors separately.
    pub executed: bool,
    /// Live process-group members still present after post-exit
    /// cleanup (bead G006). 0 = the managed group resolved fully; any
    /// other value is an honest incident record for the receipt.
    pub residual_group_members: u32,
    /// Bytes diverted to the stdout spill archive when stdout exceeded
    /// G007's per-stream resident bound (0 = fully resident).
    pub stdout_spill_bytes: u64,
    /// Bytes diverted to the stderr spill archive under the same policy.
    pub stderr_spill_bytes: u64,
    /// Worker-side path of the stdout spill archive (retrievable offer;
    /// transport to the edge is later-bead work).
    pub stdout_spill_path: Option<String>,
    /// Worker-side path of the stderr spill archive.
    pub stderr_spill_path: Option<String>,
}

/// Typed handshake refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeRefusal {
    /// The presented capability token failed validation.
    TokenInvalid(String),
    /// The worker advertised no canonical-namespace capability and the
    /// coordinator requires it.
    NotCanonicalCapable,
    /// Protocol/frame error during handshake.
    Protocol(String),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of bytes as hex (via rabs-cas's hasher would pull a heavier
/// dep; the sandbox already links sha2 through rabs-protocol's tree).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

/// Hash the complete captured stream through the SAME descriptor-owned reader
/// as output delivery. Digest-only execution must not reopen a mutable spill
/// name or hash bytes beyond the completed drain's receipt. No temporary copy
/// is needed on this path; resident memory remains one fixed-size buffer.
///
/// # Errors
/// A missing/changed capture or read failure produces no successful digest.
/// Interrupted reads retry without losing or double-hashing their prefix.
fn stream_digest(lane: &rabs_asupersync::stream_drain::LaneDrain) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    let mut reader = lane.reader()?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = match reader.read(&mut chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

/// Probe this host's real capability (the scheduler consumes it).
#[must_use]
pub fn probe_capability(worker_id: &str) -> CapabilityReport {
    let support = rabs_sandbox::canonical_namespace::HostIsolationSupport::probe();
    let missing: Vec<String> = support
        .missing_for_canonical()
        .into_iter()
        .map(str::to_string)
        .collect();
    let slots = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let dependency_modes = [
        DependencyExecutionMode::Metadata,
        DependencyExecutionMode::Rlib,
        DependencyExecutionMode::ClosedMetadata,
    ]
    .into_iter()
    .filter(|mode| DependencyIsolationSupport::probe(*mode).is_supported())
    .collect();
    let cgroup_v2_delegated =
        support.cgroup_v2 && rabs_sandbox::cgroup_envelope::probe_delegation().is_ok();
    let host_runtime_epoch_sha256 = rabs_sandbox::canonical_namespace::observe_host_usr_epoch();
    CapabilityReport {
        worker_id: worker_id.to_string(),
        canonical_namespace: missing.is_empty(),
        dependency_modes,
        missing,
        slots,
        cgroup_v2: support.cgroup_v2,
        cgroup_v2_delegated,
        landlock: rabs_sandbox::landlock::probe().is_supported(),
        landlock_required: false,
        overlayfs: support.overlayfs,
        host_runtime_epoch_sha256,
    }
}

/// Minimum allowed `RABS_WORKER_MEMORY_MAX_BYTES` bound (1 MiB).
const MIN_CGROUP_MEMORY_MAX_BYTES: u64 = 1024 * 1024;
/// Minimum allowed `RABS_WORKER_CPU_WEIGHT` value (kernel cgroup v2 floor).
const MIN_CGROUP_CPU_WEIGHT: u64 = 1;
/// Maximum allowed `RABS_WORKER_CPU_WEIGHT` value (kernel cgroup v2 ceiling).
const MAX_CGROUP_CPU_WEIGHT: u64 = 10_000;

/// Parse optional worker cgroup v2 envelope configuration strictly.
///
/// Returns `Ok(None)` when no bound is requested. Malformed or out-of-range
/// values refuse explicitly instead of silently running unbounded.
///
/// # Errors
/// Returns a diagnostic when a configured bound is invalid. RABS_WORKER_PIDS_MAX
/// counts processes and threads and requires canonical positive decimal input.
/// The host kernel may impose a smaller ceiling and must confirm the value by
/// read-back. Task-limit accounting requires a fully visible cgroup v2 hierarchy.
pub fn parse_cgroup_envelope_env(
    memory_max: Option<&str>,
    cpu_weight: Option<&str>,
    pids_max: Option<&str>,
) -> Result<Option<rabs_sandbox::cgroup_envelope::ResourceEnvelope>, String> {
    let memory_max_bytes = match memory_max.map(str::trim) {
        None | Some("") => None,
        Some(raw) => {
            let parsed = raw
                .parse::<u64>()
                .map_err(|_| format!("invalid RABS_WORKER_MEMORY_MAX_BYTES: {raw:?}"))?;
            if parsed < MIN_CGROUP_MEMORY_MAX_BYTES {
                return Err(format!(
                    "RABS_WORKER_MEMORY_MAX_BYTES must be at least {MIN_CGROUP_MEMORY_MAX_BYTES} bytes, got {parsed}"
                ));
            }
            Some(parsed)
        }
    };
    let cpu_weight = match cpu_weight.map(str::trim) {
        None | Some("") => None,
        Some(raw) => {
            let parsed = raw
                .parse::<u64>()
                .map_err(|_| format!("invalid RABS_WORKER_CPU_WEIGHT: {raw:?}"))?;
            if !(MIN_CGROUP_CPU_WEIGHT..=MAX_CGROUP_CPU_WEIGHT).contains(&parsed) {
                return Err(format!(
                    "RABS_WORKER_CPU_WEIGHT must be within {MIN_CGROUP_CPU_WEIGHT}..={MAX_CGROUP_CPU_WEIGHT}, got {parsed}"
                ));
            }
            Some(parsed)
        }
    };
    let pids_max = match pids_max {
        None => None,
        Some(raw) => {
            let parsed = raw
                .parse::<u64>()
                .map_err(|_| format!("invalid RABS_WORKER_PIDS_MAX: {raw:?}"))?;
            if !(1..=rabs_sandbox::cgroup_envelope::MAX_PIDS_LIMIT).contains(&parsed)
                || parsed.to_string() != raw
            {
                return Err(format!(
                    "RABS_WORKER_PIDS_MAX must be a canonical positive decimal task limit, got {raw:?}"
                ));
            }
            Some(parsed)
        }
    };
    if memory_max_bytes.is_none() && cpu_weight.is_none() && pids_max.is_none() {
        return Ok(None);
    }
    Ok(Some(rabs_sandbox::cgroup_envelope::ResourceEnvelope {
        memory_max_bytes,
        // Pin swap to zero when a memory ceiling is requested so over-memory
        // workloads trigger fast kernel OOM rather than thrashing swap; hosts
        // lacking swap accounting record this cleanly as a skipped facet.
        memory_swap_max_bytes: memory_max_bytes.map(|_| 0),
        cpu_weight,
        pids_max,
        io_max: Vec::new(),
    }))
}

fn configured_cgroup_envelope()
-> Result<Option<rabs_sandbox::cgroup_envelope::ResourceEnvelope>, String> {
    let memory_max = std::env::var("RABS_WORKER_MEMORY_MAX_BYTES").ok();
    let cpu_weight = std::env::var("RABS_WORKER_CPU_WEIGHT").ok();
    let pids_max = match std::env::var("RABS_WORKER_PIDS_MAX") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("invalid non-Unicode RABS_WORKER_PIDS_MAX".to_owned());
        }
    };
    parse_cgroup_envelope_env(
        memory_max.as_deref(),
        cpu_weight.as_deref(),
        pids_max.as_deref(),
    )
}

/// Sample through an identity-pinned reader. Unlimited ancestors still retain
/// their bound so a limit introduced during execution invalidates the evidence.
#[cfg(target_os = "linux")]
fn sample_pids_control(
    mut read: impl FnMut(&str) -> std::io::Result<String>,
) -> Result<rabs_sandbox::cgroup_envelope::PidsEventSample, String> {
    use rabs_sandbox::cgroup_envelope::{PidsEventSample, parse_event_count, parse_pids_max};

    let raw_limit =
        read("pids.max").map_err(|error| format!("cannot verify worker pids.max: {error}"))?;
    let limit = parse_pids_max(&raw_limit)?;
    let max_events = if limit.is_some() {
        let raw_events = read("pids.events")
            .map_err(|error| format!("cannot verify worker pids.events: {error}"))?;
        parse_event_count(&raw_events, "max")?
    } else {
        0
    };
    Ok(PidsEventSample { limit, max_events })
}

#[cfg(target_os = "linux")]
struct AttemptPidsEvidence {
    // Read-only handles: none can kill or remove any ancestor.
    ancestors: Vec<(
        crate::root_admission::CgroupControl,
        rabs_sandbox::cgroup_envelope::PidsEventSample,
    )>,
    hierarchy_root: crate::root_admission::CgroupControl,
}

#[cfg(target_os = "linux")]
impl AttemptPidsEvidence {
    fn verify_root(root: &crate::root_admission::CgroupControl) -> Result<(), String> {
        match root.read_control("pids.max") {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Absence is proof only in the same pinned directory. Errors
                // must not bypass the identity check performed after a read.
                root.verify_identity()
                    .map_err(|error| format!("cannot verify cgroup hierarchy root: {error}"))
            }
            Ok(_) => Err(
                "RABS_WORKER_PIDS_MAX requires the complete cgroup hierarchy; the visible mount root has hidden ancestors"
                    .to_owned(),
            ),
            Err(error) => Err(format!("cannot establish cgroup hierarchy root: {error}")),
        }
    }

    fn arm(
        pin: &crate::root_admission::PinnedCgroupCleanup,
        envelope: &rabs_sandbox::cgroup_envelope::AppliedEnvelope,
    ) -> Result<Self, String> {
        use rabs_sandbox::cgroup_envelope::parse_pids_max;

        let expected = envelope
            .enforced
            .iter()
            .find(|bound| bound.file == "pids.max")
            .ok_or_else(|| "worker task limit was not applied".to_owned())?;
        let expected_limit = parse_pids_max(&expected.value)?;
        if expected_limit.is_none() || expected_limit == Some(0) {
            return Err("worker task limit is not finite and positive".to_owned());
        }
        let mut controls = pin
            .ancestor_controls()
            .map_err(|error| format!("cannot pin worker cgroup ancestors: {error}"))?;
        let hierarchy_root = controls
            .pop()
            .ok_or_else(|| "worker cgroup ancestry is empty".to_owned())?;
        Self::verify_root(&hierarchy_root)?;
        if controls.is_empty() {
            return Err("worker attempt cannot be the cgroup hierarchy root".to_owned());
        }
        let mut ancestors = Vec::with_capacity(controls.len());
        for control in controls {
            let sample = sample_pids_control(|name| control.read_control(name))?;
            if ancestors.is_empty() && sample.limit != expected_limit {
                return Err("worker pids.max changed after verified application".to_owned());
            }
            ancestors.push((control, sample));
        }
        Ok(Self {
            ancestors,
            hierarchy_root,
        })
    }

    fn delta(&self) -> Result<u64, String> {
        Self::verify_root(&self.hierarchy_root)?;
        let mut largest_delta = 0;
        for (control, before) in &self.ancestors {
            let after = sample_pids_control(|name| control.read_control(name))?;
            // Ancestor events can include sibling workloads. Refusing that
            // ambiguous interval is conservative; never call it deterministic.
            // A single failure can also advance several ancestors, so do not
            // sum counters and misreport duplicate observations as more tasks.
            largest_delta = largest_delta.max(after.delta_since(*before)?);
        }
        Self::verify_root(&self.hierarchy_root)?;
        Ok(largest_delta)
    }
}

struct AttemptCgroupGuard {
    envelope: rabs_sandbox::cgroup_envelope::AppliedEnvelope,
    baseline_oom_kills: u64,
    #[cfg(target_os = "linux")]
    pids_evidence: Option<AttemptPidsEvidence>,
    request_id: u64,
    #[cfg(target_os = "linux")]
    cleanup_pin: crate::root_admission::PinnedCgroupCleanup,
}

impl AttemptCgroupGuard {
    fn arm(
        envelope: rabs_sandbox::cgroup_envelope::AppliedEnvelope,
        request_id: u64,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let cleanup_pin = crate::root_admission::PinnedCgroupCleanup::new(&envelope.path)
            .map_err(|error| format!("cannot retain worker cgroup identity: {error}"))?;
        // Own cleanup before the first fallible sample. A missing counter
        // refuses the unstarted attempt and tears down its new subgroup.
        let mut guard = Self {
            envelope,
            baseline_oom_kills: 0,
            #[cfg(target_os = "linux")]
            pids_evidence: None,
            request_id,
            #[cfg(target_os = "linux")]
            cleanup_pin,
        };
        guard.baseline_oom_kills = guard
            .event_count("memory.events", "oom_kill")
            .map_err(|error| format!("cannot establish worker OOM baseline: {error}"))?;
        if guard.envelope.pids_enforced() {
            #[cfg(target_os = "linux")]
            {
                guard.pids_evidence = Some(AttemptPidsEvidence::arm(
                    &guard.cleanup_pin,
                    &guard.envelope,
                )?);
            }
            #[cfg(not(target_os = "linux"))]
            return Err("worker task-limit evidence requires Linux cgroup v2".to_owned());
        }
        Ok(guard)
    }

    fn event_count(&self, file: &str, key: &str) -> Result<u64, String> {
        #[cfg(target_os = "linux")]
        let raw = self.cleanup_pin.read_control(file);
        #[cfg(not(target_os = "linux"))]
        let raw = std::fs::read_to_string(self.envelope.path.join(file));
        let raw = raw.map_err(|error| format!("cannot read worker {file}: {error}"))?;
        rabs_sandbox::cgroup_envelope::parse_event_count(&raw, key)
    }

    fn resource_event_deltas(&self) -> Result<(u64, u64), String> {
        let oom_delta = self.oom_delta()?;
        #[cfg(target_os = "linux")]
        let pids_delta = match &self.pids_evidence {
            Some(evidence) => evidence.delta()?,
            None if !self.envelope.pids_enforced() => 0,
            None => return Err("worker task-limit baseline is unavailable".to_owned()),
        };
        #[cfg(not(target_os = "linux"))]
        let pids_delta = if self.envelope.pids_enforced() {
            return Err("worker task-limit evidence requires Linux cgroup v2".to_owned());
        } else {
            0
        };
        Ok((oom_delta, pids_delta))
    }

    fn oom_delta(&self) -> Result<u64, String> {
        let after = self
            .event_count("memory.events", "oom_kill")
            .map_err(|error| format!("cannot verify worker OOM count: {error}"))?;
        after.checked_sub(self.baseline_oom_kills).ok_or_else(|| {
            format!(
                "worker OOM counter regressed from {} to {after}",
                self.baseline_oom_kills
            )
        })
    }
}

impl Drop for AttemptCgroupGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        let notes = self.cleanup_pin.cleanup();
        #[cfg(not(target_os = "linux"))]
        let notes = rabs_sandbox::cgroup_envelope::cleanup_best_effort(&self.envelope);
        if !notes.is_empty() {
            eprintln!(
                "{}",
                serde_json::json!({
                    "kind": "worker-cgroup-cleanup-notes",
                    "request_id": self.request_id,
                    "path": self.envelope.path.display().to_string(),
                    "notes": notes,
                })
            );
        }
    }
}

fn parse_load_x100(text: &str) -> Option<u64> {
    let first = text.split_whitespace().next()?;
    let (whole, fraction) = first.split_once('.')?;
    if whole.is_empty()
        || fraction.len() != 2
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction.parse().ok()?)
}

/// Sample the one-minute host load without turning unavailable data into idle
/// capacity. Linux's procfs value has exactly two decimal places.
#[must_use]
pub fn sample_load_x100() -> Option<u64> {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| parse_load_x100(&text))
}

fn parse_memory_available_mib(text: &str) -> Option<u64> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let destination = match name {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        let mut fields = value.split_whitespace();
        let digits = fields.next()?;
        if digits.is_empty()
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
            || fields.next() != Some("kB")
            || fields.next().is_some()
            || destination.is_some()
        {
            return None;
        }
        *destination = Some(digits.parse::<u64>().ok()?);
    }
    let available = available?;
    (available <= total?).then_some(available / 1024)
}

fn parse_psi_some_permille(text: &str) -> Option<u16> {
    let mut samples = text.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next() == Some("some")).then_some(fields)
    });
    let fields = samples.next()?;
    if samples.next().is_some() {
        return None;
    }
    let mut averages = fields.filter_map(|field| field.strip_prefix("avg10="));
    let average = parse_load_x100(averages.next()?)?;
    if averages.next().is_some() || average > 10_000 {
        return None;
    }
    // PSI reports percentages with two decimal places. Preserve a small
    // nonzero stall rather than rounding it into evidence of no contention.
    u16::try_from(average.div_ceil(10)).ok()
}

fn unified_cgroup_path(text: &str) -> Option<std::path::PathBuf> {
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let path = lines.next()?.strip_prefix("0::")?;
    if lines.next().is_some()
        || !path.starts_with('/')
        || path.split('/').any(|part| matches!(part, "." | ".."))
    {
        return None;
    }
    Some(std::path::Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')))
}

fn cgroup_reclaimable_file_bytes(text: &str) -> Option<u64> {
    let mut inactive = None;
    let mut dirty = None;
    let mut writeback = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let destination = match fields.next()? {
            "inactive_file" => &mut inactive,
            "file_dirty" => &mut dirty,
            "file_writeback" => &mut writeback,
            _ => continue,
        };
        let digits = fields.next()?;
        if digits.is_empty()
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
            || fields.next().is_some()
            || destination.is_some()
        {
            return None;
        }
        *destination = Some(digits.parse::<u64>().ok()?);
    }
    // Do not count active file pages or any dirty/writeback pages as readily
    // reclaimable. Those counters can overlap; subtracting both is conservative.
    Some(inactive?.saturating_sub(dirty?.saturating_add(writeback?)))
}

fn cgroup_memory_available_mib(
    host_available_mib: u64,
    current: &std::path::Path,
    mut read: impl FnMut(&std::path::Path) -> std::io::Result<String>,
) -> Option<u64> {
    let root = std::path::Path::new("/sys/fs/cgroup");
    if !current.starts_with(root)
        || !read(&root.join("cgroup.controllers"))
            .ok()?
            .split_whitespace()
            .any(|controller| controller == "memory")
    {
        return None;
    }
    let unsigned = |text: &str| {
        let text = text.trim();
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let mut available = host_available_mib;
    let mut cursor = Some(current);
    while let Some(scope) = cursor {
        match read(&scope.join("memory.max")) {
            Ok(limit) if limit.trim() == "max" => {}
            Ok(limit) => {
                let limit = unsigned(&limit)?;
                let used = unsigned(&read(&scope.join("memory.current")).ok()?)?;
                let reclaimable =
                    cgroup_reclaimable_file_bytes(&read(&scope.join("memory.stat")).ok()?)?;
                // A warm build cache is charged to memory.current but can be
                // reclaimed. This is a conservative working-set estimate,
                // not an atomic snapshot; clamp racy counters to the observed
                // charge. Missing reclaimability evidence remains unknown.
                let working_set_estimate = used.saturating_sub(reclaimable.min(used));
                available = available.min(limit.saturating_sub(working_set_estimate) / (1 << 20));
            }
            // The actual hierarchy root has no memory.max. A namespaced
            // mount root can have one, so read it before allowing this case.
            Err(error) if scope == root && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        if scope == root {
            return Some(available);
        }
        cursor = scope.parent();
    }
    None
}

fn sample_stall_pressure(resource: &str, current: Option<&std::path::Path>) -> Option<u16> {
    let host = std::fs::read_to_string(format!("/proc/pressure/{resource}"))
        .ok()
        .and_then(|text| parse_psi_some_permille(&text));
    let scoped = current
        .and_then(|path| std::fs::read_to_string(path.join(format!("{resource}.pressure"))).ok())
        .and_then(|text| parse_psi_some_permille(&text));
    // Both are observations of tasks stalled on this resource. A missing
    // scoped probe must not erase a valid host observation, or vice versa.
    host.max(scoped)
}

/// Sample this host's real pressure outside the control reactor. Filesystem
/// probes can block in the kernel; callers must retain and join their sampler.
#[must_use]
pub fn sample_pressure(staging_dir: &std::path::Path) -> PressureSample {
    let current = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| unified_cgroup_path(&text));
    let memory_available_mib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| parse_memory_available_mib(&text))
        .and_then(|host| {
            cgroup_memory_available_mib(host, current.as_deref()?, |path| {
                std::fs::read_to_string(path)
            })
        });
    PressureSample {
        load_x100: sample_load_x100(),
        free_disk_mib: free_disk_mib(staging_dir),
        memory_available_mib,
        memory_psi_permille: sample_stall_pressure("memory", current.as_deref()),
        io_psi_permille: sample_stall_pressure("io", current.as_deref()),
    }
}

#[cfg(target_os = "linux")]
fn free_disk_mib(dir: &std::path::Path) -> Option<u64> {
    // Query available blocks for this user without spawning an unbounded df
    // child or parsing locale-dependent text. This syscall still belongs to
    // the owned sampler, not the control reactor.
    let capacity = rustix::fs::statvfs(dir).ok()?;
    if capacity.f_frsize == 0 {
        return None;
    }
    let available = u128::from(capacity.f_bavail) * u128::from(capacity.f_frsize);
    u64::try_from(available / (1024 * 1024)).ok()
}

#[cfg(not(target_os = "linux"))]
fn free_disk_mib(_dir: &std::path::Path) -> Option<u64> {
    None
}

/// Per-stream RESIDENT bound for canonical execution output (G007):
/// heads carry diagnostics; overflow streams to disk spill archives.
const EXEC_STREAM_RESIDENT_BOUND: usize = 1024 * 1024;

/// Worker-selected execution resources. A configured host budget coordinates
/// independent workers in one domain; it never changes the logical grant in
/// response to contention. The worker's original slot ceiling still applies.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionResources<'a> {
    pub slots: u32,
    /// Worker-owned requirement, captured at startup rather than request input.
    pub require_landlock: bool,
    pub host_budget: Option<&'a crate::host_budget::HostBudget>,
    pub source_cache: Option<&'a crate::source_transfer::SourceCache>,
    pub toolchain_file_cache: Option<&'a crate::toolchain_transfer::ToolchainFileCache>,
    pub runtime_pool: Option<&'a RuntimePool>,
    pub target_cache: Option<(
        &'a std::sync::Arc<crate::target_cache::TargetCache>,
        crate::target_cache::TargetCacheScope,
    )>,
}

impl ExecutionResources<'_> {
    #[must_use]
    pub const fn new(slots: u32) -> Self {
        Self {
            slots,
            require_landlock: false,
            host_budget: None,
            source_cache: None,
            toolchain_file_cache: None,
            runtime_pool: None,
            target_cache: None,
        }
    }

    fn for_isolation(mut self) -> Self {
        // The worker's actual requirement owns the seed partition. Never let
        // private artifacts produced by an unrestricted build script seed a
        // required-policy execution, including through compatible Cargo keys.
        self.target_cache = self
            .target_cache
            .map(|(cache, scope)| (cache, scope.with_required_landlock(self.require_landlock)));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExecutionGrants {
    build_grant: u32,
    execution_slots: u32,
}

/// Preserve the compiler grant while reserving explicit test-runner demand.
/// Only an artifact plan validated from the original request carries runner
/// intent; an argv tail or a bare nextest program cannot create that authority.
fn execution_grants(
    request: &CanonicalExecRequest,
    artifact_plan: Option<&ArtifactPlan>,
    resources: ExecutionResources<'_>,
) -> Result<ExecutionGrants, String> {
    use rabs_sandbox::cargo_artifacts::nextest::{PROGRAM, worker_build_grant};

    let nextest = artifact_plan.and_then(ArtifactPlan::nextest);
    let actual_tests =
        rabs_sandbox::cargo_artifacts::test_threads::ExplicitTestExecution::from_command(
            &request.program,
            &request.args,
            request.jobserver_grant,
        )
        .map_err(|error| error.to_string())?;
    let retained_tests = artifact_plan.and_then(ArtifactPlan::explicit_test_execution);
    let grants = if actual_tests.is_some() || retained_tests.is_some() {
        let actual = actual_tests
            .as_ref()
            .ok_or_else(|| "test execution differs from its validated artifact plan".to_owned())?;
        let (retained, context) = retained_tests.ok_or_else(|| {
            "explicit test execution requires its validated artifact plan".to_owned()
        })?;
        if actual != retained
            || &request.command_context != context
            || request.dependency_context.is_some()
        {
            return Err(
                "test execution differs from its validated argv, grant or command context"
                    .to_owned(),
            );
        }
        ExecutionGrants {
            build_grant: actual
                .build_grant(resources.slots)
                .map_err(|error| error.to_string())?,
            execution_slots: actual
                .execution_slots(resources.slots)
                .map_err(|error| error.to_string())?,
        }
    } else if request.program == PROGRAM || nextest.is_some() {
        let contract = nextest
            .ok_or_else(|| "nextest execution requires its validated tree contract".to_owned())?;
        if request.program != PROGRAM
            || request.args != contract.arguments().map_err(|error| error.to_string())?
            || request.jobserver_grant != Some(contract.build_jobs)
        {
            return Err("nextest execution differs from its validated tree contract".to_owned());
        }
        let build_grant = worker_build_grant(request.jobserver_grant, resources.slots)
            .map_err(|error| error.to_string())?;
        let execution_slots = contract
            .execution_slots()
            .map_err(|error| error.to_string())?;
        if execution_slots > resources.slots {
            return Err(format!(
                "nextest execution requires {execution_slots} slots but worker capacity is {}",
                resources.slots,
            ));
        }
        ExecutionGrants {
            build_grant,
            execution_slots,
        }
    } else {
        let grant = request
            .jobserver_grant
            .unwrap_or(resources.slots)
            .min(resources.slots)
            .max(1);
        ExecutionGrants {
            build_grant: grant,
            execution_slots: grant,
        }
    };
    if let Some(budget) = resources.host_budget
        && grants.execution_slots > budget.capacity()
    {
        return Err(format!(
            "fixed execution grant {} exceeds configured host capacity {}; lower the requested compilation or test concurrency",
            grants.execution_slots,
            budget.capacity(),
        ));
    }
    Ok(grants)
}

/// Execute through the canonical sandbox with the default finite local budget.
/// This synchronous interface is for blocking callers; async sessions must use
/// `ExecutionTask` so the reactor continues handling control traffic.
#[must_use]
pub fn execute_canonical(
    request: &CanonicalExecRequest,
    cargo_home_backing: &std::path::Path,
    home_backing: &std::path::Path,
    resources: ExecutionResources<'_>,
    spill_root: &std::path::Path,
) -> ExecResult {
    let Ok(control) = ExecutionControl::new(DEFAULT_EXECUTION_TIMEOUT) else {
        return exec_error(request.request_id);
    };
    execute_canonical_controlled(
        request,
        cargo_home_backing,
        home_backing,
        resources,
        spill_root,
        &control,
    )
}

/// Execute using the session's cancellation/deadline authority. The sandbox,
/// worker-local jobserver, process-group ownership and full-stream digests are
/// shared with ordinary execution. A cancelled preflight never spawns; a stop
/// after spawn sends TERM, escalates, drains and reaps before returning.
#[must_use]
pub fn execute_canonical_controlled(
    request: &CanonicalExecRequest,
    cargo_home_backing: &std::path::Path,
    home_backing: &std::path::Path,
    resources: ExecutionResources<'_>,
    spill_root: &std::path::Path,
    control: &ExecutionControl,
) -> ExecResult {
    let mut result = execute_canonical_inner(
        request,
        cargo_home_backing,
        home_backing,
        resources,
        spill_root,
        control,
        None,
    );
    if let Some(reason) = control.finish() {
        result.exit_code = reason.exit_code();
    }
    result
}

/// Request-owned source and optional transferred compiler inputs. Source-only
/// execution captures a worker-local toolchain; a transferred owner instead
/// grants adoption of the exact sealed private image, subject to verification.
pub struct UploadedInputs<'a> {
    pub source: &'a SourceOwner,
    pub toolchain: Option<ToolchainOwner>,
}

/// Execute an uploaded projection with kernel-enforced read-only source.
/// The caller retains the verified source owner until this blocking call has
/// drained and reaped the process. Any transferred toolchain owner moves into
/// the execution lease. Neither a wire flag nor a pathname alone can enable
/// this path; each owner must match the admitted request and mount.
/// HOME and declared artifact output mounts remain writable.
#[must_use]
pub fn execute_uploaded_canonical_controlled(
    request: &CanonicalExecRequest,
    cargo_home_backing: &std::path::Path,
    home_backing: &std::path::Path,
    resources: ExecutionResources<'_>,
    spill_root: &std::path::Path,
    control: &ExecutionControl,
    inputs: UploadedInputs<'_>,
) -> ExecResult {
    let mut result = execute_canonical_inner(
        request,
        cargo_home_backing,
        home_backing,
        resources,
        spill_root,
        control,
        Some(inputs),
    );
    if let Some(reason) = control.finish() {
        result.exit_code = reason.exit_code();
    }
    result
}

/// Create an attempt-owned root before any compiler or runtime input is written.
/// Empty search trees must remain private even with a permissive host umask.
/// The caller keeps the returned owner through process cleanup and output drains.
fn attempt_private_directory(
    prefix: &str,
    parent: &std::path::Path,
) -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(parent)
}

/// Runtime homes belong to the admitted command, independently of whether a
/// target cache exists or accepts its inputs. A Cargo build script or program
/// must not seed another command's HOME or unprojected CARGO_HOME. The source
/// owner may later replace the empty Cargo home with its independently prepared
/// registry projection; it never imports the shared worker home.
///
/// Keep this owner through process cleanup, output drains and artifact capture.
/// All allocations use the already-owned output storage, never ambient TMPDIR.
#[derive(Debug)]
struct AttemptHomes {
    home: Option<tempfile::TempDir>,
    cargo_home: Option<tempfile::TempDir>,
}

impl AttemptHomes {
    fn prepare(
        cargo: Option<rabs_sandbox::cargo_artifacts::CargoArtifactMode>,
        dependency: bool,
        parent: &std::path::Path,
    ) -> std::io::Result<Self> {
        let home = (cargo.is_some() || dependency)
            .then(|| attempt_private_directory("rabs-private-home-", parent))
            .transpose()?;
        let cargo_home = cargo
            .map(|_| attempt_private_directory("rabs-cargo-home-", parent))
            .transpose()?;
        Ok(Self { home, cargo_home })
    }

    fn home<'a>(&'a self, original: &'a std::path::Path) -> &'a std::path::Path {
        self.home.as_ref().map_or(original, tempfile::TempDir::path)
    }

    fn cargo_home<'a>(&'a self, original: &'a std::path::Path) -> &'a std::path::Path {
        self.cargo_home
            .as_ref()
            .map_or(original, tempfile::TempDir::path)
    }

    fn cargo_private_home(&self) -> Option<&tempfile::TempDir> {
        self.cargo_home.as_ref().and(self.home.as_ref())
    }
}

/// Acquire the selected host ELF runtime in independently owned storage.
/// The caller retains this owner through process cleanup and diagnostic drains;
/// dependency namespaces never expose the live host /usr tree.
fn prepare_dependency_runtime(
    context: &DependencyExecContext,
    toolchain: &toolchain_pool::ToolchainLease,
    artifacts: Option<&PreparedArtifacts>,
    retention_parent: &std::path::Path,
    pool: Option<&RuntimePool>,
    control: &ExecutionControl,
) -> Result<RuntimeLease, String> {
    let artifacts = artifacts.ok_or("dependency runtime capture lacks private output storage")?;
    let loader_paths = context
        .loader_search_paths(toolchain.root())
        .map_err(|error| error.to_string())?;
    std::fs::create_dir_all(retention_parent).map_err(|error| error.to_string())?;
    let compiler = toolchain.root().join("bin/rustc");
    let request = RuntimeRequest {
        compiler: &compiler,
        toolchain_root: toolchain.root(),
        toolchain_identity: toolchain.identity(),
        loader_search_paths: &loader_paths,
        expected_cohort: context.runtime_cohort_sha256(),
        filesystem_root: artifacts.backing(),
    };
    match pool {
        Some(pool) => pool.acquire(request, || control.reason().is_some()),
        None => RuntimeLease::private(request, retention_parent, || control.reason().is_some()),
    }
    .map_err(|error| error.to_string())
}

/// Verify the retained bytes and reobserve the host before spawn and after
/// cleanup. A changed host cohort or retained backing cannot authorize output
/// under the caller's original keyed execution profile.
fn verify_dependency_runtime(
    context: &DependencyExecContext,
    toolchain: &toolchain_pool::ToolchainLease,
    artifacts: Option<&PreparedArtifacts>,
    runtime: &RuntimeLease,
    control: &ExecutionControl,
) -> Result<(), String> {
    runtime
        .verify(|| control.reason().is_some())
        .map_err(|error| error.to_string())?;
    let artifacts = artifacts.ok_or("dependency runtime check lacks private output storage")?;
    let loader_paths = context
        .loader_search_paths(toolchain.root())
        .map_err(|error| error.to_string())?;
    let observed = rabs_sandbox::runtime_cohort::observe_runtime_cohort(
        &toolchain.root().join("bin/rustc"),
        toolchain.root(),
        &loader_paths,
        artifacts.backing(),
    )
    .map_err(|error| error.to_string())?;
    if observed.bytes != *context.runtime_cohort_sha256() {
        return Err("measured host runtime differs from the dependency context".to_owned());
    }
    Ok(())
}

fn execute_canonical_inner(
    request: &CanonicalExecRequest,
    cargo_home_backing: &std::path::Path,
    home_backing: &std::path::Path,
    resources: ExecutionResources<'_>,
    spill_root: &std::path::Path,
    control: &ExecutionControl,
    inputs: Option<UploadedInputs<'_>>,
) -> ExecResult {
    use rabs_asupersync::process_groups::ManagedProcessGroup;
    use rabs_asupersync::region_tree::Attribution;
    use rabs_sandbox::canonical_mounts::CanonicalMountPlan;
    use rabs_sandbox::canonical_namespace::{HostIsolationSupport, command_for};
    use std::process::Stdio;
    let execution = control.native_execution();
    if !execution.admitted() {
        return exec_error(request.request_id);
    }
    let (source, uploaded_toolchain) = match inputs {
        Some(inputs) => (Some(inputs.source), inputs.toolchain),
        None => (None, None),
    };
    if control.reason().is_some() {
        execution.refuse_unstarted();
        return exec_error(request.request_id);
    }
    // Recheck at execution as well as startup: replacing the helper or losing
    // kernel support cannot turn a required profile into ordinary execution.
    // Reject unsupported sparse contexts before capturing any toolchain inputs.
    if let Err(refusal) = admit_landlock_execution(
        resources.require_landlock,
        !resources.require_landlock || rabs_sandbox::landlock::probe().is_supported(),
        request.dependency_context.is_some(),
    ) {
        execution.refuse_unstarted();
        let _ = control.retain_outputs(Err(refusal.reason().to_owned()));
        return exec_error(request.request_id);
    }
    let resources = resources.for_isolation();
    let artifact_plan = control.artifact_plan();
    let ExecutionGrants {
        build_grant,
        execution_slots,
    } = match execution_grants(request, artifact_plan.as_ref(), resources) {
        Ok(grants) => grants,
        Err(error) => {
            execution.refuse_unstarted();
            let _ = control.retain_outputs(Err(error));
            return exec_error(request.request_id);
        }
    };
    let dependency_support = request
        .dependency_context
        .as_ref()
        .map(|context| DependencyIsolationSupport::probe(context.execution_mode()));
    let canonical_support = request
        .dependency_context
        .is_none()
        .then(HostIsolationSupport::probe);
    if dependency_support
        .as_ref()
        .is_some_and(|support| !support.is_supported())
        || canonical_support
            .as_ref()
            .is_some_and(|support| !support.missing_for_canonical().is_empty())
    {
        let _ = control.retain_outputs(Err("requested isolation profile unavailable".to_owned()));
        return exec_error(request.request_id);
    }

    // The lease retains independent bytes until processes and drains resolve.
    // A transferred owner must bind this exact request before the pool can adopt
    // it. Source-only execution still captures the selected worker-local tree.
    let acquired = match uploaded_toolchain {
        Some(owner) => owner.into_lease(request, || control.reason().is_some()),
        None => toolchain_pool::prepare(
            std::path::Path::new(&request.toolchain_backing),
            request.toolchain_identity.as_ref(),
            || control.reason().is_some(),
        ),
    };
    let toolchain = match acquired {
        Ok(toolchain) => toolchain,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("toolchain acquisition: {error}")));
            return exec_error(request.request_id);
        }
    };
    eprintln!(
        "{}",
        serde_json::json!({
            "kind":"worker-toolchain-acquired", "request_id":request.request_id,
            "disposition":toolchain.disposition(), "pinned":request.toolchain_identity.is_some(),
        })
    );
    if request.dependency_context.is_some()
        && (source.is_none()
            || request.toolchain_identity.is_none()
            || request.command_context != CommandContext::default())
    {
        let _ = control.retain_outputs(Err(
            "dependency execution requires owned source, pinned toolchain and exclusive context"
                .to_owned(),
        ));
        return exec_error(request.request_id);
    }
    // The peer supplies only a declaration; this execution owns fresh physical
    // backing. Use D005's existing mount builder and keep the owner alive until
    // the process and drains have resolved and the exact output set is captured.
    if let Err(error) = validate_dependency_execution(
        request,
        artifact_plan.as_ref(),
        source.map(SourceOwner::manifest),
    ) {
        let _ = control.retain_outputs(Err(error));
        return exec_error(request.request_id);
    }
    if let Some(cache) = source.and_then(|source| source.produced_input_cache(request.request_id))
        && let Err(error) = control.retain_artifact_input_cache(cache)
    {
        let _ = control.retain_outputs(Err(format!("artifact input reuse selection: {error}")));
        return exec_error(request.request_id);
    }
    // Snapshot storage belongs to the same worker-selected filesystem as the
    // drain spools. Prepare it before execution, including fully resident output
    // that will never cause a drain to create its lazy per-attempt spill path.
    let capture_directory = match std::fs::create_dir_all(spill_root).and_then(|()| {
        tempfile::Builder::new()
            .prefix("rabs-output-")
            .tempdir_in(spill_root)
    }) {
        Ok(directory) => directory,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("output storage preparation: {error}")));
            return exec_error(request.request_id);
        }
    };
    let hot_inputs = if resources.target_cache.is_some()
        && request.dependency_context.is_none()
        && request.toolchain_identity.is_some()
        && artifact_plan
            .as_ref()
            .is_some_and(|plan| plan.cargo_mode().is_some())
    {
        source.and_then(|source| {
            match source.target_cache_inputs(request.request_id) {
                Ok(inputs) => Some(inputs),
                Err(error) => {
                    eprintln!("{}", serde_json::json!({"kind":"worker-target-state-refused", "request_id":request.request_id, "error":error.to_string()}));
                    None
                }
            }
        })
    } else {
        None
    };
    let mut artifacts = match artifact_plan
        .clone()
        .map(|plan| PreparedArtifacts::new_in(plan, capture_directory.path()))
        .transpose()
    {
        Ok(artifacts) => artifacts,
        Err(error) => {
            let _ = control.retain_artifacts(Err(format!("artifact preparation: {error}")));
            return exec_error(request.request_id);
        }
    };
    // Isolation follows the admitted Cargo contract, not optional target-cache
    // availability. Cache-disabled, cold and refused requests need the same
    // fresh runtime inputs as a restored target. The source owner can still
    // replace the empty Cargo home with its exact independent projection below.
    let homes = match AttemptHomes::prepare(
        artifact_plan.as_ref().and_then(ArtifactPlan::cargo_mode),
        request.dependency_context.is_some(),
        capture_directory.path(),
    ) {
        Ok(homes) => homes,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("runtime home preparation: {error}")));
            return exec_error(request.request_id);
        }
    };
    let execution_home = homes.home(home_backing);
    let execution_cargo_home = homes.cargo_home(cargo_home_backing);
    let mut captured_stdin = match request
        .captured_stdin
        .as_ref()
        .map(|expected| {
            if !artifact_plan
                .as_ref()
                .and_then(ArtifactPlan::cargo_mode)
                .is_some_and(rabs_sandbox::cargo_artifacts::CargoArtifactMode::is_execution)
                || request.dependency_context.is_some()
            {
                return Err(std::io::Error::other(
                    "captured stdin requires an executing Cargo contract",
                ));
            }
            source
                .ok_or_else(|| std::io::Error::other("captured stdin requires owned source"))?
                .capture_stdin(request.request_id, expected, &|| control.reason().is_some())
        })
        .transpose()
    {
        Ok(input) => input,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("runtime input preparation: {error}")));
            return exec_error(request.request_id);
        }
    };
    // This fresh empty tree is a separate owner: exposing it under writable
    // HOME as well would let a compiler populate a supposedly empty input.
    let dependency_empty = if request.dependency_context.is_some() {
        match attempt_private_directory("rabs-dependency-empty-", capture_directory.path()) {
            Ok(directory) => Some(directory),
            Err(error) => {
                let _ =
                    control.retain_outputs(Err(format!("dependency search preparation: {error}")));
                return exec_error(request.request_id);
            }
        }
    } else {
        None
    };
    // Hold the exact input mountpoint identities until the process group,
    // drains and output capture are complete. A name alone cannot authorize
    // excluding a file from a shared Cargo input/output directory.
    let mut dependency_inputs = None;
    let mut generated_inputs = None;
    let mut native_inputs = Vec::new();
    let mut workspace_inputs = None;
    let mut retained_package = None;
    let prepared_spec = (|| -> Result<_, String> {
        if let Some(context) = &request.dependency_context {
            let source = source.ok_or("dependency execution lacks its source owner")?;
            let artifacts = artifacts
                .as_ref()
                .ok_or("dependency execution requires declared outputs")?;
            let empty = dependency_empty
                .as_ref()
                .ok_or("dependency execution lacks its empty search owner")?;
            let source_root = source
                .dependency_root(request.request_id, context)
                .map_err(|error| error.to_string())?;
            // The runtime cohort probes the output materialization filesystem.
            // Both fresh trees normally share the temp parent; explicitly refuse
            // a different source filesystem instead of assuming its lookup rules.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let source_device = std::fs::metadata(&source_root)
                    .map_err(|error| error.to_string())?
                    .dev();
                let output_device = std::fs::metadata(artifacts.backing())
                    .map_err(|error| error.to_string())?
                    .dev();
                if source_device != output_device {
                    return Err(
                        "dependency source and output materialization filesystems differ"
                            .to_owned(),
                    );
                }
            }
            context
                .prepare_empty_backings(empty.path())
                .map_err(|error| format!("dependency loader mountpoints: {error}"))?;
            let mut spec = context
                .namespace(
                    &source_root,
                    toolchain.root(),
                    artifacts.backing(),
                    empty.path(),
                    execution_home,
                )
                .map_err(|error| error.to_string())?;
            workspace_inputs = source
                .prepare_dependency_source_cancellable(
                    request.request_id,
                    context,
                    &mut spec,
                    || control.reason().is_some(),
                )
                .map_err(|error| format!("workspace input preparation: {error}"))?;
            retained_package = Some(source_root);
            generated_inputs = source
                .prepare_dependency_generated_cancellable(
                    request.request_id,
                    context,
                    &mut spec,
                    || control.reason().is_some(),
                )
                .map_err(|error| format!("generated input preparation: {error}"))?;
            native_inputs = source
                .prepare_dependency_native_cancellable(
                    request.request_id,
                    context,
                    &mut spec,
                    || control.reason().is_some(),
                )
                .map_err(|error| format!("native input preparation: {error}"))?;
            let inputs = source
                .prepare_dependency_output(request.request_id, context, &mut spec)
                .map_err(|error| format!("dependency input mountpoints: {error}"))?;
            artifacts
                .validate_dependency_inputs(&inputs)
                .map_err(|error| format!("dependency input/output collision: {error}"))?;
            source
                .protect_dependency(request.request_id, context, &spec)
                .map_err(|error| format!("dependency source isolation: {error}"))?;
            toolchain
                .validate_dependency_namespace(&spec, context)
                .map_err(|error| format!("dependency toolchain isolation: {error}"))?;
            let empty_root =
                std::fs::canonicalize(empty.path()).map_err(|error| error.to_string())?;
            for bind in &spec.rw_binds {
                let root =
                    std::fs::canonicalize(&bind.backing).map_err(|error| error.to_string())?;
                if root.starts_with(&empty_root) || empty_root.starts_with(&root) {
                    return Err("writable mount aliases empty dependency search storage".to_owned());
                }
            }
            dependency_inputs = Some(inputs);
            Ok(spec)
        } else {
            let mut plan = CanonicalMountPlan::new(
                toolchain.root(),
                &request.workspace_backing,
                execution_cargo_home,
                execution_home,
            );
            if let Some(artifacts) = &artifacts {
                plan.out_units.push(artifacts.mount());
            }
            let mut spec = plan.to_spec().map_err(|error| error.to_string())?;
            spec.host_runtime_epoch_digest =
                rabs_sandbox::canonical_namespace::observe_host_usr_epoch();
            request
                .command_context
                .apply_to(&mut spec)
                .map_err(|error| format!("command context: {error}"))?;
            if let Some(source) = source {
                source
                    .protect_workspace(request.request_id, &mut spec)
                    .map_err(|error| format!("source mount isolation: {error}"))?;
            }
            toolchain
                .validate_namespace(&spec)
                .map_err(|error| format!("toolchain mount isolation: {error}"))?;
            Ok(spec)
        }
    })();
    let mut spec = match prepared_spec {
        Ok(spec) => spec,
        Err(error) => {
            let _ = control.retain_outputs(Err(error));
            return exec_error(request.request_id);
        }
    };
    // Source protection above validates the ORIGINAL sealed owner. Keep that
    // read-only mount for cold attempts: cache acquisition creates a private
    // source copy only when it also restores a matching target. Both backings
    // are installed together below, before the final namespace validation.
    // Worker-local jobserver authority runs on the FINAL env: extra_env
    // may carry smuggled coordination keys, so replacement must see them.
    // One real FIFO budget is held until the process group and drains resolve.
    // Runtime coordination belongs in writable HOME, never in verified source.
    let bridge = match if let Some(home) = homes.cargo_private_home() {
        crate::jobserver::JobserverBridge::mint_for_private_home(build_grant, home)
    } else {
        crate::jobserver::JobserverBridge::mint(build_grant, execution_home)
    } {
        Ok(bridge) => bridge,
        Err(_) => return exec_error(request.request_id),
    };
    if request.dependency_context.is_some() {
        crate::jobserver::JobserverBridge::apply_dependency(&mut spec.env, &bridge);
    } else {
        crate::jobserver::JobserverBridge::apply(&mut spec.env, &bridge);
    }
    let mut target_attempt = None;
    if let (Some((cache, scope)), Some(inputs), Some(plan)) = (
        resources.target_cache,
        hot_inputs.as_ref(),
        artifact_plan.as_ref(),
    ) {
        // Hot target state is only constructed for canonical execution, which
        // already probed host isolation above. The key must bind that proof;
        // a missing probe refuses instead of hashing an unbound or empty profile.
        let Some(support) = canonical_support.as_ref() else {
            let _ = control.retain_outputs(Err(
                "hot Cargo target state lacks canonical isolation proof".to_owned(),
            ));
            return exec_error(request.request_id);
        };
        let prepared = crate::target_cache::target_key(
            scope,
            request,
            inputs,
            &spec,
            support,
            plan,
            build_grant,
        )
        .and_then(|key| {
            let compatible = crate::target_cache::target_compatibility_key(
                scope,
                request,
                inputs,
                &spec,
                support,
                plan,
                build_grant,
            )?;
            cache.acquire(
                key,
                compatible,
                inputs.clone(),
                || PreparedArtifacts::new_in(plan.clone(), capture_directory.path()),
                request.request_id,
                &|| control.reason().is_some(),
            )
        });
        match prepared {
            Ok((attempt, restored)) => {
                if let Some(restored) = restored {
                    let current = artifacts
                        .as_ref()
                        .expect("Cargo target has an artifact owner");
                    if let Err(error) =
                        attempt.bind_restored(&mut spec, inputs, current, &restored, plan)
                    {
                        let _ = control
                            .retain_outputs(Err(format!("target state mount binding: {error}")));
                        return exec_error(request.request_id);
                    }
                    artifacts = Some(restored);
                    if let Err(error) = toolchain.validate_namespace(&spec) {
                        let _ = control
                            .retain_outputs(Err(format!("target clone mount isolation: {error}")));
                        return exec_error(request.request_id);
                    }
                }
                target_attempt = Some(attempt);
            }
            Err(error) => {
                // Hot state is optional. The fresh target remains owned and no
                // partially verified clone can reach the namespace launcher.
                eprintln!(
                    "{}",
                    serde_json::json!({"kind":"worker-target-state-refused", "request_id":request.request_id, "error":error.to_string()})
                );
            }
        }
    }
    if let Some(cache) = resources.source_cache {
        for bind in &spec.rw_binds {
            if let Err(error) = cache.validate_runtime_root(&bind.backing) {
                let _ =
                    control.retain_outputs(Err(format!("source cache mount isolation: {error}")));
                return exec_error(request.request_id);
            }
        }
    }
    if let Some(cache) = resources.toolchain_file_cache {
        for bind in &spec.rw_binds {
            if let Err(error) = cache.validate_runtime_root(&bind.backing) {
                let _ = control.retain_outputs(Err(format!(
                    "toolchain file cache mount isolation: {error}"
                )));
                return exec_error(request.request_id);
            }
        }
    }
    let dependency_runtime = match request
        .dependency_context
        .as_ref()
        .map(|context| {
            prepare_dependency_runtime(
                context,
                &toolchain,
                artifacts.as_ref(),
                spill_root,
                resources.runtime_pool,
                control,
            )
        })
        .transpose()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("dependency runtime capture: {error}")));
            return exec_error(request.request_id);
        }
    };
    if let Some(runtime) = &dependency_runtime {
        eprintln!(
            "{}",
            serde_json::json!({
                "kind":"worker-runtime-acquired", "request_id":request.request_id,
                "disposition":runtime.disposition(),
            })
        );
    }
    let launch = if let Some(context) = &request.dependency_context {
        let runtime = dependency_runtime
            .as_ref()
            .expect("dependency execution has a retained runtime");
        let support = dependency_support
            .as_ref()
            .expect("dependency execution has its own isolation proof");
        if context.workspace_execution_only() {
            rabs_sandbox::dependency_context::build_workspace_dependency_argv(
                context,
                &spec,
                runtime,
                support,
                &request.program,
                &request.args,
                retained_package
                    .as_deref()
                    .expect("dependency execution retains its sealed package"),
            )
        } else {
            rabs_sandbox::dependency_context::build_dependency_argv(
                context,
                &spec,
                runtime,
                support,
                &request.program,
                &request.args,
            )
        }
    } else {
        bridge.canonical_launch(
            &spec,
            canonical_support
                .as_ref()
                .expect("canonical execution has its own isolation proof"),
            &request.program,
            &request.args,
            resources.require_landlock,
        )
    };
    let launch = match launch {
        Ok(launch) => launch,
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("namespace launch: {error}")));
            return exec_error(request.request_id);
        }
    };

    // Preserve the captured stdin until the final, possibly cgroup-wrapped
    // command is built. The trampoline never consumes the caller's input.
    let stdin = match captured_stdin
        .as_mut()
        .map(|input| input.take_stdio(&|| control.reason().is_some()))
        .transpose()
    {
        Ok(input) => input.unwrap_or_else(Stdio::null),
        Err(error) => {
            let _ = control.retain_outputs(Err(format!("runtime input handoff: {error}")));
            return exec_error(request.request_id);
        }
    };
    let attribution = Attribution {
        attempt: Some(request.request_id.to_string()),
        ..Attribution::default()
    };
    if control.reason().is_some() {
        return exec_error(request.request_id);
    }
    if let Err(error) = toolchain.verify(|| control.reason().is_some()) {
        let _ = control.retain_outputs(Err(format!(
            "toolchain pre-execution verification: {error}"
        )));
        return exec_error(request.request_id);
    }
    if let Some(context) = &request.dependency_context
        && let Err(error) = verify_dependency_runtime(
            context,
            &toolchain,
            artifacts.as_ref(),
            dependency_runtime
                .as_ref()
                .expect("dependency execution has a retained runtime"),
            control,
        )
    {
        let _ = control.retain_outputs(Err(format!(
            "dependency runtime pre-execution verification: {error}"
        )));
        return exec_error(request.request_id);
    }
    if let (Some(inputs), Some(artifacts)) = (&dependency_inputs, &artifacts)
        && let Err(error) = inputs.verify(artifacts.backing())
    {
        let _ = control.retain_outputs(Err(format!(
            "dependency input mountpoints changed before execution: {error}"
        )));
        return exec_error(request.request_id);
    }
    for (kind, inputs) in [
        ("workspace", workspace_inputs.as_ref()),
        ("generated", generated_inputs.as_ref()),
    ] {
        if let Some(inputs) = inputs
            && let Err(error) = inputs.verify()
        {
            let _ = control.retain_outputs(Err(format!(
                "{kind} inputs changed before execution: {error}"
            )));
            return exec_error(request.request_id);
        }
    }
    for inputs in &native_inputs {
        if let Err(error) = inputs.verify() {
            let _ = control.retain_outputs(Err(format!(
                "native inputs changed before execution: {error}"
            )));
            return exec_error(request.request_id);
        }
    }
    // Verification may have spent the remaining lease or execution budget.
    // Do not start a compiler after that final input-preparation boundary.
    if control.reason().is_some() {
        // Every preparation and verification helper returned successfully.
        // A helper error above retains uncertainty, even when cancelled.
        execution.refuse_unstarted();
        return exec_error(request.request_id);
    }
    // Bulk source/toolchain preparation and final input verification precede
    // host CPU admission. Reserve the larger compiler/runner phase; contention
    // never changes NUM_JOBS or exposes a partially funded compiler jobserver.
    let mut host_lease = match resources
        .host_budget
        .map(|budget| budget.acquire(execution_slots, || control.reason().is_some()))
        .transpose()
    {
        Ok(lease) => lease,
        Err(error) => {
            // Admission uses only local slot locks/records. All subprocess
            // preparation already settled, and no workload spawn was attempted.
            execution.refuse_unstarted();
            let _ = control.retain_outputs(Err(format!("host execution admission: {error}")));
            return exec_error(request.request_id);
        }
    };
    if control.reason().is_some() {
        execution.refuse_unstarted();
        return exec_error(request.request_id);
    }
    if let Some(lease) = host_lease.as_mut() {
        if let Err(error) = lease.arm(request.request_id) {
            let _ = control.retain_outputs(Err(format!("host execution ownership: {error}")));
            return exec_error(request.request_id);
        }
        eprintln!(
            "{}",
            serde_json::json!({
                "kind":"worker-host-budget-admitted", "request_id":request.request_id,
                "grant":execution_slots, "build_grant":build_grant,
                "host_capacity":resources.host_budget.map(|budget| budget.capacity()),
            })
        );
    }
    if control.reason().is_some() {
        // Durable arming can spend the remainder of the execution lease.
        // There has still been no spawn attempt, so explicit cancellation can
        // return those credits without pretending to have reaped a process.
        if let Some(lease) = host_lease.take()
            && let Err(error) = lease.abandon_unstarted()
        {
            let _ = control.retain_outputs(Err(format!("unstarted host lease cleanup: {error}")));
        }
        execution.refuse_unstarted();
        return exec_error(request.request_id);
    }
    let mut attempt_cgroup = match configured_cgroup_envelope() {
        Ok(None) => None,
        Ok(Some(requested)) => {
            let setup = rabs_sandbox::cgroup_envelope::probe_delegation_for(&requested)
                .map_err(|error| error.to_string())
                .and_then(|delegation| {
                    static NEXT_CGROUP_ATTEMPT: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(1);
                    let attempt_seq =
                        NEXT_CGROUP_ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let subgroup = format!(
                        "rabs-wkr-{}-req-{}-a{}",
                        std::process::id(),
                        request.request_id,
                        attempt_seq
                    );
                    rabs_sandbox::cgroup_envelope::create_envelope(
                        &delegation,
                        &subgroup,
                        &requested,
                    )
                    .map_err(|error| error.to_string())
                })
                .and_then(|applied| AttemptCgroupGuard::arm(applied, request.request_id));
            match setup {
                Ok(guard) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "kind": "worker-cgroup-envelope-applied",
                            "request_id": request.request_id,
                            "path": guard.envelope.path.display().to_string(),
                            "enforced": guard.envelope.enforced.iter()
                                .map(|b| serde_json::json!({"file": b.file, "value": b.value}))
                                .collect::<Vec<_>>(),
                            "skipped": guard.envelope.skipped.iter()
                                .map(|s| serde_json::json!({"facet": s.facet, "reason": s.reason}))
                                .collect::<Vec<_>>(),
                        })
                    );
                    Some(guard)
                }
                Err(error) => {
                    if let Some(lease) = host_lease.take()
                        && let Err(cleanup) = lease.abandon_unstarted()
                    {
                        let _ = control.retain_outputs(Err(format!(
                            "cgroup v2 envelope refused ({error}); host lease cleanup: {cleanup}"
                        )));
                    } else {
                        let _ = control
                            .retain_outputs(Err(format!("cgroup v2 envelope refused: {error}")));
                    }
                    execution.refuse_unstarted();
                    return exec_error(request.request_id);
                }
            }
        }
        Err(error) => {
            if let Some(lease) = host_lease.take()
                && let Err(cleanup) = lease.abandon_unstarted()
            {
                let _ = control.retain_outputs(Err(format!(
                    "cgroup v2 configuration invalid ({error}); host lease cleanup: {cleanup}"
                )));
            } else {
                let _ = control
                    .retain_outputs(Err(format!("cgroup v2 configuration invalid: {error}")));
            }
            execution.refuse_unstarted();
            return exec_error(request.request_id);
        }
    };
    #[cfg(target_os = "linux")]
    let (launch, mut cgroup_attachment) = {
        let mut launch = launch;
        let attachment = attempt_cgroup
            .as_ref()
            .map(|guard| {
                let attachment = crate::root_admission::WorkerAttachment::prepare(
                    &guard.envelope.path,
                    capture_directory.path(),
                )?;
                attachment.wrap_argv(&mut launch.argv)?;
                Ok::<_, std::io::Error>(attachment)
            })
            .transpose();
        match attachment {
            Ok(attachment) => (launch, attachment),
            Err(error) => {
                let cleanup_error = host_lease
                    .take()
                    .and_then(|lease| lease.abandon_unstarted().err());
                let _ = control.retain_outputs(Err(format!(
                    "cgroup startup admission refused: {error}; host lease cleanup: {cleanup_error:?}"
                )));
                execution.refuse_unstarted();
                return exec_error(request.request_id);
            }
        }
    };
    if control.reason().is_some() {
        if let Some(lease) = host_lease.take()
            && let Err(error) = lease.abandon_unstarted()
        {
            let _ = control.retain_outputs(Err(format!("unstarted host lease cleanup: {error}")));
        }
        execution.refuse_unstarted();
        return exec_error(request.request_id);
    }
    // The fresh process group belongs to the trampoline itself. Its exec of
    // the original bwrap argv preserves that PID, all stdio and parent lifetime.
    let mut command = command_for(&launch);
    command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    execution.spawning();
    let Ok(group) = ManagedProcessGroup::spawn_command(command, attribution) else {
        // The spawn adapter can fail after creating a child. Its error does not
        // carry complete cleanup evidence, so an armed host lease stays fenced.
        return exec_error(request.request_id);
    };
    let limits = rabs_asupersync::stream_drain::DrainLimits {
        resident_bound: EXEC_STREAM_RESIDENT_BOUND,
        spill_dir: spill_root.join(format!("attempt-{}", request.request_id)),
    };
    #[cfg(target_os = "linux")]
    let launched_pid = group.pgid();
    #[cfg(target_os = "linux")]
    let mut metadata_prefetch = artifacts.as_ref().and_then(|artifacts| {
        let visible = request.dependency_context.as_ref().map_or_else(
            || artifacts.plan().virtual_root(),
            |context| context.out_dir().to_owned(),
        );
        crate::metadata_prefetch::MetadataObserver::new(artifacts, &visible, control)
    });
    // Live tails are observational only. The SAME managed wait still owns the
    // aggregate capture budget, cancellation, descendant cleanup and full spools.
    #[cfg(target_os = "linux")]
    let mut escaped_cgroup_descendants = false;
    let waited = group.wait_with_bounded_drain_preview_and_cleanup(
        &limits,
        rabs_asupersync::stream_drain::DEFAULT_MAX_CAPTURE_BYTES,
        Some(control.output_observer()),
        || {
            #[cfg(target_os = "linux")]
            if let Some(observer) = &mut metadata_prefetch {
                observer.poll(control);
            }
            control.reason().is_some()
        },
        || {
            #[cfg(target_os = "linux")]
            if let Some(attachment) = cgroup_attachment.as_mut() {
                // A setsid descendant can leave the PGID while retaining an
                // output pipe. Close the cgroup before either drain is joined.
                // Failure leaves the host lease armed and aborts both drains.
                escaped_cgroup_descendants = attachment.settle()?;
            }
            Ok(())
        },
    );
    drop(bridge);
    match waited {
        Ok(output) => {
            #[cfg(target_os = "linux")]
            let cgroup_admission_error = if let Some(attachment) = cgroup_attachment.as_mut() {
                match attachment.verify_admission(launched_pid, output.status.code()) {
                    Err(error) => Some(format!("worker cgroup startup refused: {error}")),
                    Ok(()) if escaped_cgroup_descendants => Some(
                        "worker cgroup descendants outlived process-group completion".to_owned(),
                    ),
                    Ok(()) => None,
                }
            } else {
                None
            };
            // Ok means the leader was reaped, the wider cgroup settled, AND
            // both bounded drain lanes joined. Residual descendants are a
            // separate required zero proof.
            // Generic wait/drain errors and unwinds never enter this release.
            if let Some(lease) = host_lease.take() {
                if let Err(error) = lease.finish(output.residual_group_members) {
                    let _ = control.retain_outputs(Err(format!("host execution cleanup: {error}")));
                    let mut result = exec_error(request.request_id);
                    result.residual_group_members = output.residual_group_members;
                    return result;
                }
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "kind":"worker-host-budget-released", "request_id":request.request_id,
                        "grant":execution_slots, "build_grant":build_grant,
                        "residual_group_members":0,
                    })
                );
            }
            #[cfg(target_os = "linux")]
            if let Some(error) = cgroup_admission_error {
                // This is an infrastructure refusal after a spawn attempt,
                // never evidence that the original execution was unstarted.
                let _ = control.retain_outputs(Err(error));
                let mut result = exec_error(request.request_id);
                result.residual_group_members = output.residual_group_members;
                return result;
            }
            if let Some(guard) = attempt_cgroup.take() {
                let (oom_delta, pids_delta) = match guard.resource_event_deltas() {
                    Ok(deltas) => deltas,
                    Err(error) => {
                        let _ = control.retain_outputs(Err(error));
                        let mut result = exec_error(request.request_id);
                        result.residual_group_members = output.residual_group_members;
                        return result;
                    }
                };
                #[cfg(unix)]
                let status_signal = {
                    use std::os::unix::process::ExitStatusExt;
                    output.status.signal()
                };
                #[cfg(not(unix))]
                let status_signal = None;
                let termination = rabs_sandbox::cgroup_envelope::classify_termination(
                    output.status.code(),
                    status_signal,
                    oom_delta,
                    pids_delta,
                );
                drop(guard);
                // Invariant I16: an OOM kill or failed task creation inside
                // the attempt, including a stricter ancestor's pids.max,
                // is environmental. Even a compiler that recovers and exits
                // zero cannot offer reusable output from that interval.
                if matches!(
                    termination,
                    rabs_sandbox::cgroup_envelope::Termination::OomKilled
                        | rabs_sandbox::cgroup_envelope::Termination::ProcessLimitExceeded
                ) || oom_delta > 0
                {
                    let (kind, reason) = if pids_delta > 0 {
                        (
                            "worker-cgroup-task-limit-exceeded",
                            "worker cgroup v2 task limit prevented process or thread creation (I16)",
                        )
                    } else {
                        (
                            "worker-cgroup-oom-killed",
                            "worker cgroup v2 memory envelope OOM-killed workload (I16)",
                        )
                    };
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "kind": kind,
                            "request_id": request.request_id,
                            "exit_code": output.status.code(),
                            "signal": status_signal,
                            "oom_delta": oom_delta,
                            "pids_delta": pids_delta,
                            "residual_group_members": output.residual_group_members,
                        })
                    );
                    let _ = control.retain_outputs(Err(reason.to_owned()));
                    let mut result = exec_error(request.request_id);
                    result.residual_group_members = output.residual_group_members;
                    return result;
                }
            }
            // A same-credential host mutation is outside namespace isolation.
            // Detect retained backing changes before offering successful output;
            // read-only file modes alone are not a cryptographic seal.
            // Interrupted execution cannot offer successful artifacts, but its
            // diagnostics must still drain and be delivered. Do not turn an
            // intentional stop during this verification into lost output.
            if let Some(input) = &captured_stdin
                && let Err(error) = input.verify(&|| false)
            {
                let _ = control.retain_outputs(Err(format!(
                    "runtime input post-execution verification: {error}"
                )));
                return exec_error(request.request_id);
            }
            if control.reason().is_none()
                && let Err(error) = toolchain.verify(|| control.reason().is_some())
                && control.reason().is_none()
            {
                let _ = control.retain_outputs(Err(format!(
                    "toolchain post-execution verification: {error}"
                )));
                return exec_error(request.request_id);
            }
            if control.reason().is_none()
                && let Some(context) = &request.dependency_context
                && let Err(error) = verify_dependency_runtime(
                    context,
                    &toolchain,
                    artifacts.as_ref(),
                    dependency_runtime
                        .as_ref()
                        .expect("dependency execution has a retained runtime"),
                    control,
                )
                && control.reason().is_none()
            {
                let _ = control.retain_outputs(Err(format!(
                    "dependency runtime post-execution verification: {error}"
                )));
                return exec_error(request.request_id);
            }
            // Cleanup precedes both diagnostic and artifact capture. The outer
            // control frontier still overrides interrupted zero exits.
            #[cfg(unix)]
            let exit_code = output.status.code().unwrap_or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                output.status.signal().map_or(-1, |s| 128 + s)
            });
            #[cfg(not(unix))]
            let exit_code = output.status.code().unwrap_or(-1);
            let (stdout_sha256, stderr_sha256) = if control.output_capture_requested() {
                let capture = CapturedOutputs::from_lanes_in(
                    &output.stdout,
                    &output.stderr,
                    capture_directory.path(),
                );
                let digests = capture.as_ref().ok().map(|outputs| {
                    (
                        outputs.stdout.sha256().to_owned(),
                        outputs.stderr.sha256().to_owned(),
                    )
                });
                if control
                    .retain_outputs(capture.map_err(|error| error.to_string()))
                    .is_err()
                {
                    return exec_error(request.request_id);
                }
                let Some(digests) = digests else {
                    return exec_error(request.request_id);
                };
                digests
            } else {
                match (stream_digest(&output.stdout), stream_digest(&output.stderr)) {
                    (Ok(s), Ok(e)) => (s, e),
                    (Err(error), _) | (_, Err(error)) => {
                        let _ = control
                            .retain_outputs(Err(format!("diagnostic digest capture: {error}")));
                        return exec_error(request.request_id);
                    }
                }
            };
            if let Some(artifacts) = artifacts.as_ref()
                && exit_code == 0
                && output.residual_group_members == 0
                && control.reason().is_none()
            {
                let capture = output
                    .stdout
                    .reader()
                    .and_then(|stdout| {
                        artifacts.capture_with_cargo_output(
                            dependency_inputs.as_ref(),
                            stdout,
                            || control.reason().is_some(),
                        )
                    })
                    .and_then(|captured| {
                        if let Some(inputs) = &workspace_inputs {
                            inputs.verify()?;
                        }
                        if let Some(inputs) = &generated_inputs {
                            inputs.verify()?;
                        }
                        for inputs in &native_inputs {
                            inputs.verify()?;
                        }
                        Ok(captured)
                    });
                if let (Some(attempt), Ok(captured)) = (target_attempt, &capture) {
                    match attempt.stage(artifacts, captured, &|| control.reason().is_some()) {
                        Ok(Some(seed)) => {
                            let _ = control.retain_target_seed(seed);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            eprintln!(
                                "{}",
                                serde_json::json!({"kind":"worker-target-state-refused", "request_id":request.request_id, "error":error.to_string()})
                            );
                        }
                    }
                }
                // Retain failure as evidence. A zero compiler exit is NOT a
                // successful completion if its requested artifact set is missing.
                if control
                    .retain_artifacts(capture.map_err(|error| error.to_string()))
                    .is_err()
                {
                    return exec_error(request.request_id);
                }
            } else if output
                .status
                .code()
                .is_some_and(|code| (1..128).contains(&code))
                && output.residual_group_members == 0
                && control.reason().is_none()
                && let (Some(artifacts), Some(attempt)) = (artifacts.as_ref(), target_attempt)
            {
                // An ordinary failed Cargo command may have compiled many
                // useful dependencies. Retain only a private target seed;
                // missing final outputs and the nonzero result stay failures.
                // The final control frontier checks this exact native exit,
                // diagnostics and cancellation again before publishing a seed.
                match attempt.stage_failed(artifacts, output.status, &|| control.reason().is_some())
                {
                    Ok(Some(seed)) => {
                        let _ = control.retain_target_seed(seed);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!(
                            "{}",
                            serde_json::json!({"kind":"worker-target-state-refused", "request_id":request.request_id, "error":error.to_string()})
                        );
                    }
                }
            }
            ExecResult {
                request_id: request.request_id,
                exit_code,
                stdout_sha256,
                stderr_sha256,
                executed: true,
                residual_group_members: output.residual_group_members,
                stdout_spill_bytes: output.stdout.spilled_bytes(),
                stderr_spill_bytes: output.stderr.spilled_bytes(),
                stdout_spill_path: output.stdout.spill().map(|s| s.path.display().to_string()),
                stderr_spill_path: output.stderr.spill().map(|s| s.path.display().to_string()),
            }
        }
        Err(_) => exec_error(request.request_id),
    }
}

fn exec_error(request_id: u64) -> ExecResult {
    ExecResult {
        request_id,
        exit_code: -1,
        stdout_sha256: sha256_hex(b""),
        stderr_sha256: sha256_hex(b""),
        executed: false,
        residual_group_members: 0,
        stdout_spill_bytes: 0,
        stderr_spill_bytes: 0,
        stdout_spill_path: None,
        stderr_spill_path: None,
    }
}

/// Validate a handshake's capability token + capability requirement
/// (pure: the coordinator's admission decision).
///
/// # Errors
/// Typed [`HandshakeRefusal`] on token failure or missing capability.
pub fn admit_worker(
    token: &CapabilityToken,
    revoked: &[u64],
    current_seq: u64,
    session_id: u64,
    operation_id: u64,
    report: &CapabilityReport,
    require_canonical: bool,
) -> Result<(), HandshakeRefusal> {
    rabs_protocol::capability_tokens::validate(
        token,
        revoked,
        current_seq,
        session_id,
        operation_id,
    )
    .map_err(|refusal| HandshakeRefusal::TokenInvalid(format!("{refusal:?}")))?;
    if require_canonical && !report.canonical_namespace {
        return Err(HandshakeRefusal::NotCanonicalCapable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::capability_tokens::{CapabilityKind, mint};

    #[test]
    fn landlock_requirement_accepts_only_explicit_operator_values() {
        use std::ffi::OsStr;

        assert!(!parse_landlock_requirement(None).unwrap());
        assert!(!parse_landlock_requirement(Some(OsStr::new("0"))).unwrap());
        assert!(parse_landlock_requirement(Some(OsStr::new("1"))).unwrap());
        for value in ["", "true", "false", "yes", " 1", "1 ", "01"] {
            assert!(parse_landlock_requirement(Some(OsStr::new(value))).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            assert!(parse_landlock_requirement(Some(OsStr::from_bytes(b"\xff"))).is_err());
        }
    }

    #[test]
    fn required_landlock_masks_sparse_modes_without_changing_default_workers() {
        let measured = CapabilityReport {
            canonical_namespace: true,
            landlock: true,
            dependency_modes: vec![
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::Rlib,
                DependencyExecutionMode::ClosedMetadata,
            ],
            ..CapabilityReport::default()
        };
        assert_eq!(
            measured.clone().with_landlock_requirement(false).unwrap(),
            measured
        );
        let required = measured.with_landlock_requirement(true).unwrap();
        assert!(required.landlock_required);
        assert!(required.canonical_namespace);
        assert!(required.dependency_modes.is_empty());
        assert_eq!(
            CapabilityReport {
                canonical_namespace: true,
                ..CapabilityReport::default()
            }
            .with_landlock_requirement(true)
            .unwrap_err(),
            LandlockRefusal::Unavailable
        );
        assert_eq!(
            CapabilityReport {
                landlock: true,
                ..CapabilityReport::default()
            }
            .with_landlock_requirement(true)
            .unwrap_err(),
            LandlockRefusal::CanonicalNamespaceUnavailable
        );
        // Even a future caller that supplies a stale supported-mode list cannot
        // send a sparse builder through the canonical-only required profile.
        assert_eq!(
            admit_landlock_execution(true, true, true),
            Err(LandlockRefusal::DependencyContextUnsupported)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn required_landlock_never_reuses_unrestricted_private_target_seeds() {
        let cache = std::sync::Arc::new(crate::target_cache::TargetCache::new(1024).unwrap());
        let scope = crate::target_cache::TargetCacheScope::new(
            "worker",
            "coordinator",
            &crate::result_spool::ResultRecipient::LoopbackFixture,
        );
        let mut resources = ExecutionResources::new(3);
        resources.target_cache = Some((&cache, scope));
        let ordinary = resources.for_isolation();
        let (retained, retained_scope) = ordinary.target_cache.unwrap();
        assert!(std::sync::Arc::ptr_eq(retained, &cache));
        assert_eq!(retained_scope, scope);
        resources.require_landlock = true;
        let required = resources.for_isolation();
        let (strict_owner, strict_scope) = required.target_cache.unwrap();
        assert!(std::sync::Arc::ptr_eq(strict_owner, &cache));
        assert_eq!(strict_scope, scope.with_required_landlock(true));
        assert_ne!(strict_scope, retained_scope);
        assert_eq!(
            required.for_isolation().target_cache.unwrap().1,
            strict_scope
        );
        assert!(required.require_landlock);
        assert_eq!(required.slots, 3);
        let mut ordinary_again = required;
        ordinary_again.require_landlock = false;
        assert_eq!(
            ordinary_again.for_isolation().target_cache.unwrap().1,
            scope
        );
        assert!(
            resources.target_cache.is_some(),
            "the supplied owner is not consumed"
        );
    }

    #[test]
    fn cpu_load_sampling_keeps_unavailable_and_invalid_values_distinct_from_idle() {
        assert_eq!(parse_load_x100("0.00 0.01 0.02 1/20 123\n"), Some(0));
        assert_eq!(parse_load_x100("12.34 10.00 9.00 2/30 123\n"), Some(1234));
        assert_eq!(
            parse_load_x100("184467440737095516.15 0.00 0.00"),
            Some(u64::MAX)
        );
        for invalid in [
            "",
            "NaN",
            "inf",
            "-1.00",
            "+1.00",
            "1.0",
            "1.000",
            ".10",
            "184467440737095516.16",
            "184467440737095517.00",
        ] {
            assert_eq!(parse_load_x100(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn memory_sampling_uses_available_kibibytes_without_penalizing_swap_residue() {
        assert_eq!(
            parse_memory_available_mib(
                "MemTotal: 8388608 kB\nMemAvailable: 2097663 kB\nSwapTotal: 4194304 kB\nSwapFree: 0 kB\n"
            ),
            Some(2048)
        );
        for invalid in [
            "",
            "MemTotal: 4096 kB\n",
            "MemTotal: 4096 kB\nMemAvailable: 4097 kB\n",
            "MemTotal: 4096 kB\nMemAvailable: -1 kB\n",
            "MemTotal: 4096 kB\nMemAvailable: 2048 MB\n",
            "MemTotal: 4096 kB\nMemAvailable: 2048 kB extra\n",
            "MemTotal: 4096 kB\nMemAvailable: 2048 kB\nMemAvailable: 2048 kB\n",
            "MemTotal: 18446744073709551616 kB\nMemAvailable: 2048 kB\n",
        ] {
            assert_eq!(parse_memory_available_mib(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn psi_sampling_uses_some_avg10_and_preserves_small_stalls() {
        assert_eq!(
            parse_psi_some_permille(
                "some avg10=12.34 avg60=4.56 avg300=1.23 total=12345\nfull avg10=1.00 avg60=0.00 avg300=0.00 total=10\n"
            ),
            Some(124)
        );
        for (average, expected) in [("0.00", 0), ("0.01", 1), ("1.00", 10), ("100.00", 1000)] {
            assert_eq!(
                parse_psi_some_permille(&format!("some avg10={average} total=0\n")),
                Some(expected)
            );
        }
        for invalid in [
            "",
            "full avg10=50.00",
            "some avg60=1.00",
            "some avg10=NaN",
            "some avg10=-1.00",
            "some avg10=100.01",
            "some avg10=0.001",
            "some avg10=0.00 avg10=1.00",
            "some avg10=0.00\nsome avg10=1.00\n",
        ] {
            assert_eq!(parse_psi_some_permille(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn memory_headroom_includes_ancestor_limits_and_refuses_incomplete_evidence() {
        use std::collections::BTreeMap;
        use std::io;
        use std::path::Path;

        let root = Path::new("/sys/fs/cgroup");
        let current = root.join("tenant/worker");
        let mut files = BTreeMap::from([
            ("cgroup.controllers", "cpu memory io"),
            ("tenant/memory.max", "2147483648\n"),
            ("tenant/memory.current", "1610612736\n"),
            (
                "tenant/memory.stat",
                "inactive_file 0\nfile_dirty 0\nfile_writeback 0\n",
            ),
            ("tenant/worker/memory.max", "4294967296\n"),
            ("tenant/worker/memory.current", "1073741824\n"),
            (
                "tenant/worker/memory.stat",
                "inactive_file 0\nfile_dirty 0\nfile_writeback 0\n",
            ),
        ]);
        let sample = |files: &BTreeMap<&str, &str>| {
            cgroup_memory_available_mib(8192, &current, |path| {
                files
                    .get(path.strip_prefix(root).unwrap().to_str().unwrap())
                    .map(|text| (*text).to_owned())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
            })
        };
        // Host has 8 GiB and the leaf 3 GiB; the shared ancestor only 512 MiB.
        assert_eq!(sample(&files), Some(512));
        files.insert("tenant/memory.current", "2147483649");
        assert_eq!(sample(&files), Some(0));
        files.insert("tenant/memory.current", "unreadable");
        assert_eq!(sample(&files), None);
        files.remove("tenant/memory.current");
        assert_eq!(sample(&files), None);
        files.insert("tenant/memory.max", "max");
        assert_eq!(sample(&files), Some(3072));
        // A limit filled by clean inactive cache still admits a new action.
        files.insert("tenant/memory.max", "2147483648");
        files.insert("tenant/memory.current", "2147483648");
        files.insert(
            "tenant/memory.stat",
            "inactive_file 1610612736\nfile_dirty 0\nfile_writeback 0\n",
        );
        assert_eq!(sample(&files), Some(1536));
        files.insert(
            "tenant/memory.stat",
            "inactive_file 1610612736\nfile_dirty 536870912\nfile_writeback 536870912\n",
        );
        assert_eq!(sample(&files), Some(512));
        files.remove("tenant/memory.stat");
        assert_eq!(sample(&files), None);
        files.insert("tenant/memory.max", "max");
        files.remove("tenant/worker/memory.max");
        assert_eq!(sample(&files), None);
    }

    #[test]
    fn reclaimable_file_memory_requires_complete_nonnegative_counters() {
        assert_eq!(
            cgroup_reclaimable_file_bytes(
                "anon 999\ninactive_file 4096\nfile_dirty 1024\nfile_writeback 512\n"
            ),
            Some(2560)
        );
        assert_eq!(
            cgroup_reclaimable_file_bytes("inactive_file 1\nfile_dirty 2\nfile_writeback 3\n"),
            Some(0)
        );
        for invalid in [
            "inactive_file 4096\nfile_dirty 0\n",
            "inactive_file -1\nfile_dirty 0\nfile_writeback 0\n",
            "inactive_file 1\ninactive_file 2\nfile_dirty 0\nfile_writeback 0\n",
            "inactive_file 1 extra\nfile_dirty 0\nfile_writeback 0\n",
        ] {
            assert_eq!(cgroup_reclaimable_file_bytes(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn namespaced_cgroup_root_limit_is_not_mistaken_for_unbounded_host_memory() {
        use std::io;
        use std::path::Path;

        let current = unified_cgroup_path("0::/\n").unwrap();
        assert_eq!(current, Path::new("/sys/fs/cgroup"));
        assert_eq!(
            cgroup_memory_available_mib(8192, &current, |path| {
                match path.file_name().and_then(|name| name.to_str()) {
                    Some("cgroup.controllers") => Ok("memory io".to_owned()),
                    Some("memory.max") => Ok("67108864".to_owned()),
                    Some("memory.current") => Ok("33554432".to_owned()),
                    Some("memory.stat") => {
                        Ok("inactive_file 0\nfile_dirty 0\nfile_writeback 0\n".to_owned())
                    }
                    _ => Err(io::Error::from(io::ErrorKind::NotFound)),
                }
            }),
            Some(32)
        );
        for unsupported in [
            "",
            "1:memory:/worker",
            "0::worker",
            "0::/../worker",
            "0::/a/./b",
            "0::/a\n0::/b",
        ] {
            assert_eq!(unified_cgroup_path(unsupported), None, "{unsupported}");
        }
        assert_eq!(
            cgroup_memory_available_mib(8192, &current, |_| {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disk_pressure_uses_native_capacity_and_keeps_probe_failure_unknown() {
        let root = tempfile::tempdir().unwrap();
        assert!(free_disk_mib(root.path()).is_some());
        let missing = root.path().join("not-a-staging-directory");
        assert_eq!(free_disk_mib(&missing), None);
        assert_eq!(sample_pressure(&missing).free_disk_mib, None);
        assert_eq!(PressureSample::default().load_x100, None);
        assert_eq!(PressureSample::default().free_disk_mib, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attempt_private_directories_exclude_previous_home_and_search_inputs() {
        use std::fs;
        use std::os::unix::fs::MetadataExt;

        let storage = tempfile::tempdir().unwrap();
        let prefixes = [
            "rabs-private-home-",
            "rabs-target-cargo-home-",
            "rabs-dependency-empty-",
        ];
        let previous =
            prefixes.map(|prefix| attempt_private_directory(prefix, storage.path()).unwrap());
        let next =
            prefixes.map(|prefix| attempt_private_directory(prefix, storage.path()).unwrap());
        for directory in previous.iter().chain(&next) {
            let metadata = fs::symlink_metadata(directory.path()).unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
            assert_eq!(metadata.mode() & 0o777, 0o700);
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        }
        let context = DependencyExecContext::new(
            "/workspace/package".into(),
            "/workspace/package".into(),
            "/toolchains/fixture".into(),
            "/toolchains/fixture/bin/rustc".into(),
            "/target/output".into(),
            vec!["/target/dependencies".into()],
            Vec::new(),
            [1; 32],
        )
        .unwrap();
        context.prepare_empty_backings(previous[2].path()).unwrap();
        context.prepare_empty_backings(next[2].path()).unwrap();
        let search = |directory: &tempfile::TempDir| {
            let children = fs::read_dir(directory.path())
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(children.len(), 1);
            children[0].path()
        };
        let previous_search = search(&previous[2]);
        let next_search = search(&next[2]);
        fs::write(previous[0].path().join("old-home-input"), b"old home").unwrap();
        fs::write(
            previous[1].path().join("old-cargo-input"),
            b"old Cargo home",
        )
        .unwrap();
        fs::write(previous_search.join("old-library.rlib"), b"old archive").unwrap();
        assert_eq!(fs::read_dir(next[0].path()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(next[1].path()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&next_search).unwrap().count(), 0);

        // Completing one attempt releases only its owners. Another attempt's
        // home and declared empty search root must remain independently owned.
        let next_home = next[0].path().join("active-home-input");
        fs::write(&next_home, b"still active").unwrap();
        drop(previous);
        assert_eq!(fs::read(&next_home).unwrap(), b"still active");
        assert!(next_search.is_dir());
        assert_eq!(fs::read_dir(next_search).unwrap().count(), 0);
    }

    fn token() -> CapabilityToken {
        mint(1, CapabilityKind::ExecuteAction, 7, 3, "worker/exec", 100).unwrap()
    }

    #[test]
    fn admission_validates_token_and_capability_requirement() {
        let report = CapabilityReport {
            worker_id: "hz2".into(),
            canonical_namespace: true,
            dependency_modes: vec![],
            missing: vec![],
            slots: 8,
            ..CapabilityReport::default()
        };
        assert!(admit_worker(&token(), &[], 50, 7, 3, &report, true).is_ok());
        assert!(matches!(
            admit_worker(&token(), &[], 50, 999, 3, &report, true),
            Err(HandshakeRefusal::TokenInvalid(_))
        ));
        assert!(matches!(
            admit_worker(&token(), &[1], 50, 7, 3, &report, true),
            Err(HandshakeRefusal::TokenInvalid(_))
        ));
        let weak = CapabilityReport {
            canonical_namespace: false,
            missing: vec!["bubblewrap".into()],
            ..report.clone()
        };
        assert!(matches!(
            admit_worker(&token(), &[], 50, 7, 3, &weak, true),
            Err(HandshakeRefusal::NotCanonicalCapable)
        ));
        assert!(admit_worker(&token(), &[], 50, 7, 3, &weak, false).is_ok());
    }

    #[test]
    fn cgroup_oom_evidence_requires_two_monotonic_samples() {
        use rabs_sandbox::cgroup_envelope::AppliedEnvelope;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("attempt");
        let envelope = AppliedEnvelope {
            path: path.clone(),
            enforced: Vec::new(),
            skipped: Vec::new(),
        };

        std::fs::create_dir(&path).unwrap();
        assert!(AttemptCgroupGuard::arm(envelope.clone(), 1).is_err());
        assert!(
            !path.exists(),
            "failed baseline must retire the empty group"
        );

        std::fs::create_dir(&path).unwrap();
        let events = path.join("memory.events");
        std::fs::write(&events, "oom_kill 3\n").unwrap();
        let guard = AttemptCgroupGuard::arm(envelope, 2).unwrap();
        assert_eq!(guard.oom_delta(), Ok(0));
        std::fs::write(&events, "oom_kill 5\n").unwrap();
        assert_eq!(guard.oom_delta(), Ok(2));
        std::fs::write(&events, "oom_kill 2\n").unwrap();
        assert!(guard.oom_delta().is_err());
        std::fs::write(&events, "oom 0\n").unwrap();
        assert!(guard.oom_delta().is_err());
        std::fs::remove_file(&events).unwrap();
        assert!(guard.oom_delta().is_err());
        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn parse_cgroup_envelope_env_validates_strictly_without_silent_fallback() {
        assert_eq!(parse_cgroup_envelope_env(None, None, None), Ok(None));
        assert_eq!(
            parse_cgroup_envelope_env(Some(""), Some("  "), None),
            Ok(None)
        );

        let mem_only = parse_cgroup_envelope_env(Some("268435456"), None, None)
            .unwrap()
            .expect("memory envelope");
        assert_eq!(mem_only.memory_max_bytes, Some(268_435_456));
        assert_eq!(mem_only.memory_swap_max_bytes, Some(0));
        assert_eq!(mem_only.cpu_weight, None);

        let both = parse_cgroup_envelope_env(Some("1048576"), Some("500"), None)
            .unwrap()
            .expect("full envelope");
        assert_eq!(both.memory_max_bytes, Some(1_048_576));
        assert_eq!(both.cpu_weight, Some(500));

        for (mem, cpu) in [
            (Some("0"), None),
            (Some("524288"), None),
            (Some("not-a-number"), None),
            (None, Some("0")),
            (None, Some("10001")),
            (None, Some("-5")),
        ] {
            assert!(
                parse_cgroup_envelope_env(mem, cpu, None).is_err(),
                "invalid envelope ({mem:?}, {cpu:?}) must fail closed"
            );
        }
    }

    #[test]
    fn parse_worker_pids_max_is_opt_in_finite_and_canonical() {
        let pids = parse_cgroup_envelope_env(None, None, Some("32"))
            .unwrap()
            .expect("task-only envelope");
        assert_eq!(pids.pids_max, Some(32));
        assert_eq!(pids.memory_max_bytes, None);
        assert_eq!(pids.cpu_weight, None);
        assert_eq!(
            parse_cgroup_envelope_env(None, None, Some("1"))
                .unwrap()
                .unwrap()
                .pids_max,
            Some(1)
        );
        let all = parse_cgroup_envelope_env(Some("1048576"), Some("500"), Some("64"))
            .unwrap()
            .unwrap();
        assert_eq!(all.memory_max_bytes, Some(1_048_576));
        assert_eq!(all.cpu_weight, Some(500));
        assert_eq!(all.pids_max, Some(64));
        for invalid in [
            "",
            " ",
            "0",
            "00",
            "01",
            "+1",
            "-1",
            " 32",
            "32 ",
            "32\n",
            "max",
            "1.5",
            "9223372036854775808",
            "18446744073709551616",
        ] {
            assert!(
                parse_cgroup_envelope_env(None, None, Some(invalid)).is_err(),
                "{invalid:?} must not disable or weaken a requested task limit"
            );
        }
    }

    // These are ordinary private directories used to exercise real descriptor
    // identity checks and kernel-record parsing, not a live kernel quota proof.
    #[cfg(target_os = "linux")]
    fn pids_evidence_fixture(
        parent_limit: &str,
    ) -> (
        tempfile::TempDir,
        AttemptPidsEvidence,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        use crate::root_admission::CgroupControl;

        let temporary = tempfile::tempdir().unwrap();
        let hierarchy = temporary.path().join("hierarchy");
        let parent = hierarchy.join("parent");
        let leaf = parent.join("attempt");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(leaf.join("pids.max"), "32\n").unwrap();
        std::fs::write(leaf.join("pids.events"), "max 3\n").unwrap();
        std::fs::write(parent.join("pids.max"), parent_limit).unwrap();
        std::fs::write(parent.join("pids.events"), "max 7\n").unwrap();
        let leaf_control = CgroupControl::fixture(&leaf).unwrap();
        let parent_control = CgroupControl::fixture(&parent).unwrap();
        let leaf_before = sample_pids_control(|name| leaf_control.read_control(name)).unwrap();
        let parent_before = sample_pids_control(|name| parent_control.read_control(name)).unwrap();
        let evidence = AttemptPidsEvidence {
            ancestors: vec![(leaf_control, leaf_before), (parent_control, parent_before)],
            hierarchy_root: CgroupControl::fixture(&hierarchy).unwrap(),
        };
        (temporary, evidence, leaf, parent, hierarchy)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pids_evidence_detects_leaf_and_ancestor_exhaustion_independently() {
        for ancestor_limit in [false, true] {
            let (_temporary, evidence, leaf, parent, _hierarchy) = pids_evidence_fixture("128");
            assert_eq!(evidence.delta(), Ok(0));
            if ancestor_limit {
                std::fs::write(parent.join("pids.events"), "max 9\n").unwrap();
                // Modern default v2 may leave the forking leaf unchanged.
                assert_eq!(
                    std::fs::read_to_string(leaf.join("pids.events")).unwrap(),
                    "max 3\n"
                );
            } else {
                std::fs::write(leaf.join("pids.events"), "max 5\n").unwrap();
                // pids_localevents can report only the forking leaf.
                assert_eq!(
                    std::fs::read_to_string(parent.join("pids.events")).unwrap(),
                    "max 7\n"
                );
            }
            assert_eq!(evidence.delta(), Ok(2));
        }
        let (_temporary, evidence, leaf, parent, _hierarchy) = pids_evidence_fixture("128");
        std::fs::write(leaf.join("pids.events"), "max 5\n").unwrap();
        std::fs::write(parent.join("pids.events"), "max 9\n").unwrap();
        assert_eq!(
            evidence.delta(),
            Ok(2),
            "one event must not be counted once per ancestor"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pids_evidence_refuses_missing_malformed_and_regressed_ancestor_counts() {
        for invalid in [
            "max 6\n",
            "other 0\n",
            "max 7\nmax 7\n",
            "max 18446744073709551616\n",
        ] {
            let (_temporary, evidence, _leaf, parent, _hierarchy) = pids_evidence_fixture("128");
            std::fs::write(parent.join("pids.events"), invalid).unwrap();
            assert!(evidence.delta().is_err(), "{invalid:?}");
        }
        let (_temporary, evidence, _leaf, parent, _hierarchy) = pids_evidence_fixture("128");
        std::fs::rename(parent.join("pids.events"), parent.join("prior-events")).unwrap();
        assert!(
            evidence.delta().is_err(),
            "missing evidence must never become a zero delta"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pids_evidence_refuses_bound_changes_hidden_roots_and_replaced_directories() {
        for replacement in ["max", "0", "256"] {
            let (_temporary, evidence, _leaf, parent, _hierarchy) = pids_evidence_fixture("128");
            std::fs::write(parent.join("pids.max"), replacement).unwrap();
            assert!(evidence.delta().is_err(), "{replacement:?}");
        }
        let (_temporary, evidence, _leaf, parent, _hierarchy) = pids_evidence_fixture("max");
        std::fs::write(parent.join("pids.max"), "128").unwrap();
        assert!(
            evidence.delta().is_err(),
            "new finite ancestor invalidates the baseline"
        );

        let (_temporary, evidence, _leaf, _parent, hierarchy) = pids_evidence_fixture("128");
        std::fs::write(hierarchy.join("pids.max"), "max").unwrap();
        assert!(
            evidence.delta().is_err(),
            "a visible root with pids.max hides real ancestors"
        );

        let (_temporary, evidence, leaf, parent, _hierarchy) = pids_evidence_fixture("128");
        std::fs::rename(&leaf, parent.join("retired-attempt")).unwrap();
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("pids.max"), "32\n").unwrap();
        std::fs::write(leaf.join("pids.events"), "max 3\n").unwrap();
        assert!(
            evidence.delta().is_err(),
            "replacement counters do not belong to this attempt"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pids_sample_requires_events_for_finite_limits_and_preserves_unlimited_bounds() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path();
        std::fs::write(path.join("pids.max"), "32").unwrap();
        assert!(sample_pids_control(|name| std::fs::read_to_string(path.join(name))).is_err());
        std::fs::write(path.join("pids.max"), "max").unwrap();
        let before = sample_pids_control(|name| std::fs::read_to_string(path.join(name))).unwrap();
        assert_eq!(before.limit, None);
        assert_eq!(before.max_events, 0);
        std::fs::write(path.join("pids.max"), "0").unwrap();
        std::fs::write(path.join("pids.events"), "max 0\n").unwrap();
        let after = sample_pids_control(|name| std::fs::read_to_string(path.join(name))).unwrap();
        assert_eq!(after.limit, Some(0));
        assert!(after.delta_since(before).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_capability_surfaces_real_host_runtime_epoch_and_delegation_honesty() {
        let report = probe_capability("probe-test");
        assert_eq!(report.worker_id, "probe-test");
        let epoch = report
            .host_runtime_epoch_sha256
            .as_deref()
            .expect("linux worker observes host /usr runtime epoch");
        assert_eq!(epoch.len(), 64);
        assert!(
            !report.cgroup_v2_delegated || report.cgroup_v2,
            "delegation requires cgroup v2"
        );
    }

    #[test]
    fn exec_result_is_an_offer_with_content_digests() {
        let result = ExecResult {
            request_id: 9,
            exit_code: 0,
            stdout_sha256: sha256_hex(b"hello"),
            stderr_sha256: sha256_hex(b""),
            executed: true,
            residual_group_members: 0,
            stdout_spill_bytes: 0,
            stderr_spill_bytes: 0,
            stdout_spill_path: None,
            stderr_spill_path: None,
        };
        assert_eq!(result.request_id, 9);
        assert_eq!(
            result.stdout_sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn sha256_hex_is_stable() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn toolchain_identity_decode_is_exact_and_never_defaults_malformed_input() {
        use serde_json::json;
        assert_eq!(parse_toolchain_identity(&json!({})).unwrap(), None);
        let valid = json!({"version":TOOLCHAIN_DATASET_VERSION,
            "sha256":"ab".repeat(32), "files":12, "bytes":345});
        let request = json!({"toolchain_identity":valid});
        assert_eq!(
            parse_toolchain_identity(&request).unwrap(),
            Some(ToolchainIdentity {
                sha256: [0xab; 32],
                files: 12,
                bytes: 345,
            })
        );
        for invalid in [
            serde_json::Value::Null,
            json!("ab".repeat(32)),
            json!({"version":"v2","sha256":"ab".repeat(32),"files":12,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"AB".repeat(32),"files":12,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"é".repeat(32),"files":12,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":-1,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":12}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":12,"bytes":345,"extra":true}),
        ] {
            assert!(parse_toolchain_identity(&json!({"toolchain_identity":invalid})).is_err());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_canonical_host_returns_typed_non_result_not_fake_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let request = CanonicalExecRequest {
            request_id: 1,
            program: "true".into(),
            args: vec![],
            toolchain_backing: "/tc".into(),
            toolchain_identity: None,
            workspace_backing: "/ws".into(),
            jobserver_grant: None,
            command_context: CommandContext::default(),
            captured_stdin: None,
            dependency_context: None,
        };
        let result = execute_canonical(
            &request,
            dir.path(),
            dir.path(),
            ExecutionResources::new(4),
            dir.path(),
        );
        assert!(!result.executed, "no fabricated success off-Linux");
    }

    #[test]
    fn cancelled_preflight_never_creates_a_jobserver_or_launches() {
        let dir = tempfile::tempdir().unwrap();
        let request = CanonicalExecRequest {
            request_id: 99,
            program: "true".into(),
            args: vec![],
            toolchain_backing: dir.path().join("absent-toolchain").display().to_string(),
            toolchain_identity: None,
            workspace_backing: dir.path().join("absent-workspace").display().to_string(),
            jobserver_grant: Some(2),
            command_context: CommandContext::default(),
            captured_stdin: None,
            dependency_context: None,
        };
        let control = ExecutionControl::new(std::time::Duration::from_secs(10)).unwrap();
        control.cancel(crate::execution::StopReason::Cancelled);
        let result = execute_canonical_controlled(
            &request,
            dir.path(),
            dir.path(),
            ExecutionResources::new(2),
            dir.path(),
            &control,
        );
        assert!(!result.executed);
        assert_eq!(result.exit_code, 130);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    fn nextest_fixture(
        build_jobs: u32,
        test_threads: Option<u32>,
        no_run: bool,
    ) -> (CanonicalExecRequest, ArtifactPlan) {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        use rabs_sandbox::cargo_check::CompilationSelection;
        use serde_json::json;

        let contract = NextestTree::new(
            "Cargo.toml".into(),
            CompilationSelection {
                test_threads,
                no_run,
                ..Default::default()
            },
            build_jobs,
        )
        .unwrap();
        let value = json!({
            "program":PROGRAM, "args":contract.arguments().unwrap(),
            "jobserver_grant":build_jobs,
            "command_context":{"version":COMMAND_CONTEXT_VERSION,
                "cwd":"/__rabs/workspace", "env":{
                    "CARGO":"/__rabs/toolchain/bin/cargo",
                    "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"0"}},
            "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":contract},
        });
        let request = CanonicalExecRequest {
            request_id: 71,
            program: PROGRAM.into(),
            args: contract.arguments().unwrap(),
            command_context: parse_command_context(&value).unwrap(),
            captured_stdin: None,
            dependency_context: None,
            toolchain_backing: "/absent-toolchain".into(),
            toolchain_identity: None,
            workspace_backing: "/absent-workspace".into(),
            jobserver_grant: Some(build_jobs),
        };
        (
            request,
            crate::artifacts::parse_plan(&value).unwrap().unwrap(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nextest_host_reservation_and_compiler_jobserver_use_their_separate_grants() {
        for (build_jobs, test_threads) in [(2, 8), (8, 1)] {
            let root = tempfile::tempdir().unwrap();
            let budget =
                crate::host_budget::HostBudget::open(&root.path().join("budget"), 8).unwrap();
            let (request, plan) = nextest_fixture(build_jobs, Some(test_threads), false);
            let mut resources = ExecutionResources::new(8);
            resources.host_budget = Some(&budget);
            let grants = execution_grants(&request, Some(&plan), resources).unwrap();
            assert_eq!(grants.build_grant, build_jobs);
            assert_eq!(grants.execution_slots, 8);
            let bridge =
                crate::jobserver::JobserverBridge::mint(grants.build_grant, root.path()).unwrap();
            let mut env = Vec::new();
            crate::jobserver::JobserverBridge::apply(&mut env, &bridge);
            assert!(env.contains(&("NUM_JOBS".to_owned(), build_jobs.to_string())));
            assert!(bridge.makeflags().starts_with(&format!("-j{build_jobs} ")));

            let lease = budget.acquire(grants.execution_slots, || false).unwrap();
            let polls = std::cell::Cell::new(0);
            let blocked = budget.acquire(1, || {
                let count = polls.get();
                polls.set(count + 1);
                count > 0
            });
            assert_eq!(
                blocked.err().unwrap().kind(),
                std::io::ErrorKind::Interrupted
            );
            drop(lease);
            assert!(budget.acquire(8, || false).is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    fn explicit_test_fixture(
        command: &str,
        grant: Option<u32>,
        tail: &[&str],
        no_run: bool,
    ) -> (CanonicalExecRequest, ArtifactPlan) {
        use serde_json::json;

        let mut arguments = vec![
            command.to_owned(),
            "--message-format=json".into(),
            "--target-dir=/__rabs/out/cargo".into(),
        ];
        if no_run {
            arguments.push("--no-run".into());
        } else if !tail.is_empty() {
            arguments.push("--".into());
            arguments.extend(tail.iter().map(|value| (*value).to_owned()));
        }
        let mut value = json!({
            "program":"/__rabs/toolchain/bin/cargo", "args":arguments,
            "command_context":{"version":COMMAND_CONTEXT_VERSION,
                "cwd":"/__rabs/workspace", "env":{"RUN_LABEL":"exact"}},
            "artifacts":{"unit":"cargo", "files":[], "tree":"tree-files-v1",
                "cargo":if no_run { "cargo-json-v1".to_owned() } else { format!("cargo-{command}-json-v1") }},
        });
        if let Some(grant) = grant {
            value["jobserver_grant"] = json!(grant);
        }
        let request = CanonicalExecRequest {
            request_id: 73,
            program: "/__rabs/toolchain/bin/cargo".into(),
            args: arguments,
            command_context: parse_command_context(&value).unwrap(),
            captured_stdin: None,
            dependency_context: None,
            toolchain_backing: "/absent-toolchain".into(),
            toolchain_identity: None,
            workspace_backing: "/absent-workspace".into(),
            jobserver_grant: grant,
        };
        (
            request,
            crate::artifacts::parse_plan(&value).unwrap().unwrap(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_test_threads_reserve_host_capacity_without_changing_the_compiler_grant() {
        for command in ["test", "bench"] {
            let root = tempfile::tempdir().unwrap();
            let budget =
                crate::host_budget::HostBudget::open(&root.path().join("budget"), 8).unwrap();
            let (request, plan) = explicit_test_fixture(
                command,
                Some(2),
                &["--test-threads=8", "--test-threads", "1"],
                false,
            );
            let original = request.clone();
            let mut resources = ExecutionResources::new(8);
            resources.host_budget = Some(&budget);
            let grants = execution_grants(&request, Some(&plan), resources).unwrap();
            assert_eq!(
                grants,
                ExecutionGrants {
                    build_grant: 2,
                    execution_slots: 8
                }
            );
            assert_eq!(
                request, original,
                "harness argv and context must remain exact"
            );
            let bridge =
                crate::jobserver::JobserverBridge::mint(grants.build_grant, root.path()).unwrap();
            assert!(bridge.makeflags().starts_with("-j2 "));
            let lease = budget.acquire(grants.execution_slots, || false).unwrap();
            let polls = std::cell::Cell::new(0);
            let competing = budget.acquire(1, || {
                let before = polls.get();
                polls.set(before + 1);
                before > 0
            });
            assert_eq!(
                competing.err().unwrap().kind(),
                std::io::ErrorKind::Interrupted
            );
            drop(lease);
            assert!(budget.acquire(8, || false).is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_test_admission_requires_the_exact_retained_plan_and_context() {
        let (request, plan) = explicit_test_fixture("test", Some(2), &["--test-threads=8"], false);
        assert!(execution_grants(&request, None, ExecutionResources::new(8)).is_err());
        assert!(execution_grants(&request, Some(&plan), ExecutionResources::new(4)).is_err());
        let root = tempfile::tempdir().unwrap();
        let budget = crate::host_budget::HostBudget::open(&root.path().join("budget"), 4).unwrap();
        let mut resources = ExecutionResources::new(8);
        resources.host_budget = Some(&budget);
        assert!(execution_grants(&request, Some(&plan), resources).is_err());

        let mut changed = request.clone();
        // The maximum remains 8, but this is a different custom-harness argv.
        changed.args.push("--test-threads=1".into());
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
        changed = request.clone();
        changed.jobserver_grant = Some(1);
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
        changed = request.clone();
        changed.command_context = CommandContext::new(
            "/__rabs/workspace",
            vec![("RUN_LABEL".into(), "different".into())],
        )
        .unwrap();
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
        changed = request.clone();
        changed.program = "/__rabs/toolchain/bin/rustc".into();
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
        changed = request;
        changed.args.insert(1, "--no-run".into());
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn standard_test_defaults_and_no_run_retain_the_existing_worker_route() {
        for command in ["test", "bench"] {
            for (tail, no_run, expected) in [
                (vec!["--nocapture"], false, 2),
                (vec!["--", "--test-threads=8"], false, 2),
                (vec![], true, 2),
            ] {
                let (request, plan) = explicit_test_fixture(command, Some(2), &tail, no_run);
                assert!(plan.explicit_test_execution().is_none());
                assert_eq!(
                    execution_grants(&request, Some(&plan), ExecutionResources::new(8)).unwrap(),
                    ExecutionGrants {
                        build_grant: expected,
                        execution_slots: expected
                    },
                );
            }
            let (request, plan) =
                explicit_test_fixture(command, None, &["--test-threads=2"], false);
            assert_eq!(
                execution_grants(&request, Some(&plan), ExecutionResources::new(8)).unwrap(),
                ExecutionGrants {
                    build_grant: 8,
                    execution_slots: 8
                },
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nextest_preflight_refuses_missing_mismatched_and_excessive_runtime_authority() {
        let (request, plan) = nextest_fixture(2, Some(8), false);
        assert!(execution_grants(&request, None, ExecutionResources::new(8)).is_err());
        assert!(execution_grants(&request, Some(&plan), ExecutionResources::new(4)).is_err());
        let root = tempfile::tempdir().unwrap();
        let budget = crate::host_budget::HostBudget::open(&root.path().join("budget"), 4).unwrap();
        let mut resources = ExecutionResources::new(8);
        resources.host_budget = Some(&budget);
        assert!(execution_grants(&request, Some(&plan), resources).is_err());

        let mut changed = request.clone();
        changed.jobserver_grant = Some(1);
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(8)).is_err());
        changed = request;
        changed.args.push("--test-threads=9".into());
        assert!(execution_grants(&changed, Some(&plan), ExecutionResources::new(16)).is_err());

        let (legacy, legacy_plan) = nextest_fixture(2, None, false);
        assert!(execution_grants(&legacy, Some(&legacy_plan), ExecutionResources::new(8)).is_err());
        let (compile_only, compile_plan) = nextest_fixture(2, None, true);
        assert_eq!(
            execution_grants(
                &compile_only,
                Some(&compile_plan),
                ExecutionResources::new(8)
            )
            .unwrap(),
            ExecutionGrants {
                build_grant: 2,
                execution_slots: 2,
            },
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bare_nextest_refuses_before_toolchain_or_output_preparation() {
        let root = tempfile::tempdir().unwrap();
        let (mut request, _) = nextest_fixture(2, Some(2), false);
        request.toolchain_backing = root.path().join("missing-sdk").display().to_string();
        request.workspace_backing = root.path().join("missing-source").display().to_string();
        let result = execute_canonical(
            &request,
            root.path(),
            root.path(),
            ExecutionResources::new(8),
            root.path(),
        );
        assert!(!result.executed);
        assert_ne!(result.exit_code, 0);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn command_context_decode_preserves_exact_values_and_defaults_only_when_absent() {
        use serde_json::json;
        assert_eq!(
            parse_command_context(&json!({})).unwrap(),
            CommandContext::default()
        );
        let request = json!({"command_context": {"version":COMMAND_CONTEXT_VERSION,
            "cwd":"/__rabs/workspace/member", "env":{"EMPTY":"", "LABEL":"spaces \"$HOME\"\n雪"}}});
        let original = request.clone();
        let context = parse_command_context(&request).unwrap();
        assert_eq!(
            context.cwd(),
            std::path::Path::new("/__rabs/workspace/member")
        );
        assert_eq!(
            context.environment(),
            &[
                ("EMPTY".to_owned(), String::new()),
                ("LABEL".to_owned(), "spaces \"$HOME\"\n雪".to_owned())
            ]
        );
        assert_eq!(
            request, original,
            "parsing never rewrites the journal request"
        );
    }

    #[test]
    fn malformed_command_context_never_becomes_default_context() {
        use serde_json::{Value, json};
        let valid = json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace","env":{}});
        for invalid in [
            Value::Null,
            json!(true),
            json!([]),
            json!("env-cwd-v1"),
            json!({"version":COMMAND_CONTEXT_VERSION,"env":{}}),
        ] {
            assert!(parse_command_context(&json!({"command_context":invalid})).is_err());
        }
        for (field, value) in [
            ("version", json!("env-cwd-v2")),
            ("cwd", Value::Null),
            ("cwd", json!("/__rabs/workspace/../home")),
            ("env", json!([])),
            ("env", json!({"LABEL":17})),
            ("env", json!({"HOME":"/other"})),
            ("env", json!({"CARGO_MAKEFLAGS":"-j999"})),
            ("env", json!({"LABEL":"bad\u{0000}value"})),
        ] {
            let mut changed = valid.clone();
            changed[field] = value;
            assert!(parse_command_context(&json!({"command_context":changed})).is_err());
        }
        let mut extra = valid;
        extra["inherit_host"] = json!(true);
        assert!(parse_command_context(&json!({"command_context":extra})).is_err());
    }

    #[cfg(unix)]
    fn digest_fixture(
        bytes: &[u8],
        resident_bound: usize,
    ) -> (tempfile::TempDir, rabs_asupersync::stream_drain::LaneDrain) {
        use rabs_asupersync::stream_drain::{DrainLimits, join_lane, spawn_lanes};
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("input");
        std::fs::write(&source, bytes).unwrap();
        let mut child = Command::new("/bin/cat")
            .arg(&source)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdout, stderr) = spawn_lanes(
            &mut child,
            &DrainLimits {
                resident_bound,
                spill_dir: dir.path().join("spill"),
            },
        );
        assert!(stderr.is_none());
        assert!(child.wait().unwrap().success());
        (dir, join_lane(stdout.unwrap()).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn stream_digest_matches_delivery_for_every_resident_partition() {
        use crate::output::{CapturedStream, MAX_OUTPUT_CHUNK_BYTES};
        for bytes in [Vec::new(), vec![0, 255, 128, 10], vec![37; 196_615]] {
            let expected = sha256_hex(&bytes);
            for resident in [0, 3, 1024 * 1024] {
                let (_dir, lane) = digest_fixture(&bytes, resident);
                assert_eq!(stream_digest(&lane).unwrap(), expected);
                let mut capture = CapturedStream::from_lane(&lane).unwrap();
                assert_eq!(capture.sha256(), expected);
                let mut restored = Vec::new();
                while (restored.len() as u64) < capture.len() {
                    restored.extend(
                        capture
                            .read_chunk(restored.len() as u64, MAX_OUTPUT_CHUNK_BYTES)
                            .unwrap(),
                    );
                }
                assert_eq!(restored, bytes);
                assert_eq!(stream_digest(&lane).unwrap(), expected);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn stream_digest_cannot_adopt_replaced_or_linked_spill_names() {
        for link in [false, true] {
            let (dir, lane) = digest_fixture(b"original", 3);
            let expected = sha256_hex(b"original");
            assert_eq!(stream_digest(&lane).unwrap(), expected);
            let path = &lane.spill().unwrap().path;
            std::fs::rename(path, dir.path().join("retained-original")).unwrap();
            if link {
                let replacement = dir.path().join("replacement");
                std::fs::write(&replacement, b"wrong").unwrap();
                std::os::unix::fs::symlink(&replacement, path).unwrap();
            } else {
                std::fs::write(path, b"wrong").unwrap();
            }
            // Rename may alter ctime. Refusal is conservative; success must
            // still certify the original, not the equal-length replacement.
            if let Ok(digest) = stream_digest(&lane) {
                assert_eq!(digest, expected);
            }
            assert_eq!(std::fs::read(path).unwrap(), b"wrong");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stream_digest_refuses_same_size_rewrite_with_restored_mtime() {
        let (_dir, lane) = digest_fixture(b"original", 3);
        assert_eq!(stream_digest(&lane).unwrap(), sha256_hex(b"original"));
        let path = &lane.spill().unwrap().path;
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        std::fs::write(path, b"wrong").unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert!(stream_digest(&lane).is_err());
        assert!(crate::output::CapturedStream::from_lane(&lane).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn stream_digest_refuses_truncated_and_growing_spills() {
        for length in [0, 4, 6] {
            let (_dir, lane) = digest_fixture(b"original", 3);
            assert_eq!(lane.spilled_bytes(), 5);
            assert_eq!(stream_digest(&lane).unwrap(), sha256_hex(b"original"));
            std::fs::File::options()
                .write(true)
                .open(&lane.spill().unwrap().path)
                .unwrap()
                .set_len(length)
                .unwrap();
            assert!(stream_digest(&lane).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn stream_digest_and_delivery_keep_concurrent_cursors_independent() {
        let bytes: Vec<u8> = (0..131_079).map(|n| (n % 251) as u8).collect();
        let (_dir, lane) = digest_fixture(&bytes, 7);
        let lane = std::sync::Arc::new(lane);
        let threads: Vec<_> = (0..8)
            .map(|index| {
                let lane = std::sync::Arc::clone(&lane);
                std::thread::spawn(move || {
                    if index % 2 == 0 {
                        stream_digest(&lane).unwrap()
                    } else {
                        crate::output::CapturedStream::from_lane(&lane)
                            .unwrap()
                            .sha256()
                            .to_owned()
                    }
                })
            })
            .collect();
        let expected = sha256_hex(&bytes);
        for thread in threads {
            assert_eq!(thread.join().unwrap(), expected);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod attempt_home_tests {
    use super::AttemptHomes;
    use rabs_sandbox::canonical_mounts::CanonicalMountPlan;
    use rabs_sandbox::cargo_artifacts::CargoArtifactMode;
    use rabs_sandbox::cargo_home::CargoHomeProjection;
    use rabs_sandbox::layout;
    use rabs_sandbox::source_transfer::{SourceFile, SourceManifest, SourceReceiver};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    fn empty_private(path: &Path, parent: &Path) {
        assert!(path.starts_with(parent));
        let metadata = fs::symlink_metadata(path).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(path).unwrap().count(), 0);
    }

    #[test]
    fn cargo_homes_are_independent_of_cache_availability_and_previous_commands() {
        let root = tempfile::tempdir().unwrap();
        let storage = root.path().join("owned-output-storage");
        let shared_home = root.path().join("shared-home");
        let shared_cargo = root.path().join("shared-cargo-home");
        let toolchain = root.path().join("toolchain");
        let workspace = root.path().join("workspace");
        for path in [
            &storage,
            &shared_home,
            &shared_cargo,
            &toolchain,
            &workspace,
        ] {
            fs::create_dir(path).unwrap();
        }
        fs::write(shared_home.join("prior-program-input"), b"shared state").unwrap();
        fs::write(shared_cargo.join("config.toml"), b"unselected config").unwrap();
        // No cache handle, accepted source-cache inputs or toolchain cache hit
        // participates in this production owner. Every declared Cargo mode
        // gets the same fresh inputs when those optional accelerators refuse.
        let previous =
            AttemptHomes::prepare(Some(CargoArtifactMode::Compilation), false, &storage).unwrap();
        fs::write(previous.home(&shared_home).join("program-input"), b"old").unwrap();
        fs::write(
            previous.cargo_home(&shared_cargo).join("config.toml"),
            b"[build]\nrustflags = ['--cfg=stale_job']\n",
        )
        .unwrap();
        for mode in [
            CargoArtifactMode::Compilation,
            CargoArtifactMode::TestExecution,
            CargoArtifactMode::RunExecution,
            CargoArtifactMode::BenchExecution,
        ] {
            let current = AttemptHomes::prepare(Some(mode), false, &storage).unwrap();
            let home = current.home(&shared_home);
            let cargo_home = current.cargo_home(&shared_cargo);
            empty_private(home, &storage);
            empty_private(cargo_home, &storage);
            assert_ne!(home, cargo_home);
            assert_ne!(home, previous.home(&shared_home));
            assert_ne!(cargo_home, previous.cargo_home(&shared_cargo));
            assert_eq!(current.cargo_private_home().unwrap().path(), home);
            let spec = CanonicalMountPlan::new(&toolchain, &workspace, cargo_home, home)
                .to_spec()
                .unwrap();
            for (visible, expected) in [(layout::HOME, home), (layout::CARGO_HOME, cargo_home)] {
                let bound = spec
                    .rw_binds
                    .iter()
                    .find(|bind| bind.visible == Path::new(visible))
                    .unwrap();
                assert_eq!(bound.backing, expected);
            }
            fs::write(home.join("this-program-input"), b"current").unwrap();
            fs::write(cargo_home.join(".package-cache"), b"this Cargo lock").unwrap();
            assert!(
                !previous
                    .home(&shared_home)
                    .join("this-program-input")
                    .exists()
            );
        }
        assert_eq!(
            fs::read(shared_home.join("prior-program-input")).unwrap(),
            b"shared state"
        );
        assert_eq!(
            fs::read(shared_cargo.join("config.toml")).unwrap(),
            b"unselected config"
        );
        let active =
            AttemptHomes::prepare(Some(CargoArtifactMode::Compilation), false, &storage).unwrap();
        fs::write(active.home(&shared_home).join("retained"), b"active").unwrap();
        let previous_home = previous.home(&shared_home).to_owned();
        drop(previous);
        assert!(!previous_home.exists());
        assert_eq!(
            fs::read(active.home(&shared_home).join("retained")).unwrap(),
            b"active"
        );
    }

    #[test]
    fn captured_cargo_home_replaces_only_the_empty_attempt_binding() {
        use std::os::unix::fs::PermissionsExt;
        // SourceReceiver requires a private staging parent; do not inherit
        // it from the host umask.
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let storage = root.path().join("owned-output-storage");
        let shared = root.path().join("shared");
        let toolchain = root.path().join("toolchain");
        for directory in [&storage, &shared, &toolchain] {
            fs::create_dir(directory).unwrap();
        }
        fs::write(shared.join("credentials.toml"), b"unselected credentials").unwrap();
        let bytes = b"retained registry archive";
        let relative = "cache/registry/cache/example/dep-1.crate";
        let digest = Sha256::digest(bytes).into();
        let manifest = SourceManifest::new(vec![SourceFile {
            path: relative.into(),
            len: bytes.len() as u64,
            sha256: digest,
            executable: false,
        }])
        .unwrap();
        let projection = CargoHomeProjection::new("cache", &manifest).unwrap();
        let mut source = SourceReceiver::create(&root.path().join("source"), manifest).unwrap();
        source.write_chunk(relative, 0, bytes, digest).unwrap();
        source.seal().unwrap();
        let prepared = projection
            .prepare(&source, &root.path().join("prepared-cargo-home"), || false)
            .unwrap();
        let homes =
            AttemptHomes::prepare(Some(CargoArtifactMode::Compilation), false, &storage).unwrap();
        let mut spec = CanonicalMountPlan::new(
            &toolchain,
            source.sealed_root().unwrap(),
            homes.cargo_home(&shared),
            homes.home(&shared),
        )
        .to_spec()
        .unwrap();
        let environment = spec.env.clone();
        prepared.apply_to(&mut spec).unwrap();
        let mounted = |visible| {
            &spec
                .rw_binds
                .iter()
                .find(|bind| bind.visible == Path::new(visible))
                .unwrap()
                .backing
        };
        assert_eq!(mounted(layout::HOME), homes.home(&shared));
        assert_eq!(mounted(layout::CARGO_HOME), prepared.root());
        assert_eq!(spec.env, environment);
        assert!(!prepared.root().join("credentials.toml").exists());
        empty_private(homes.cargo_home(&shared), &storage);
        let archive = prepared.root().join("registry/cache/example/dep-1.crate");
        assert_eq!(fs::read(&archive).unwrap(), bytes);
        fs::write(&archive, b"private runtime mutation").unwrap();
        assert_eq!(
            fs::read(source.sealed_root().unwrap().join(relative)).unwrap(),
            bytes
        );
        assert_eq!(
            fs::read(shared.join("credentials.toml")).unwrap(),
            b"unselected credentials"
        );
    }

    #[test]
    fn unavailable_owned_storage_refuses_without_shared_home_fallback() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        let file = root.path().join("file");
        fs::write(&file, b"not a directory").unwrap();
        for parent in [&missing, &file] {
            assert!(
                AttemptHomes::prepare(Some(CargoArtifactMode::Compilation), false, parent).is_err()
            );
        }
        assert!(!missing.exists());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn non_cargo_commands_preserve_their_original_home_contract() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("original-home");
        let cargo = root.path().join("original-cargo");
        let ordinary = AttemptHomes::prepare(None, false, &root.path().join("unused")).unwrap();
        assert_eq!(ordinary.home(&home), home);
        assert_eq!(ordinary.cargo_home(&cargo), cargo);
        assert!(ordinary.cargo_private_home().is_none());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        let dependency = AttemptHomes::prepare(None, true, root.path()).unwrap();
        empty_private(dependency.home(&home), root.path());
        assert_eq!(dependency.cargo_home(&cargo), cargo);
        assert!(dependency.cargo_private_home().is_none());
    }

    #[test]
    fn cargo_homes_use_owned_storage_when_ambient_tmpdir_is_unavailable() {
        const CHILD_PARENT: &str = "RABS_ATTEMPT_HOMES_TEST_PARENT";
        if let Some(parent) = std::env::var_os(CHILD_PARENT) {
            let parent = Path::new(&parent);
            let homes =
                AttemptHomes::prepare(Some(CargoArtifactMode::Compilation), false, parent).unwrap();
            empty_private(homes.home(Path::new("/unused-home")), parent);
            empty_private(homes.cargo_home(Path::new("/unused-cargo")), parent);
            fs::write(parent.join("child-verified"), b"owned runtime storage").unwrap();
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let thread = std::thread::current();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread.name().unwrap(), "--nocapture"])
            .env(CHILD_PARENT, parent.path())
            .env("TMPDIR", parent.path().join("unavailable-ambient-storage"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::read(parent.path().join("child-verified")).unwrap(),
            b"owned runtime storage"
        );
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
    }
}
