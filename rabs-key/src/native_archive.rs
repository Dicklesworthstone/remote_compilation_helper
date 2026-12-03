//! Exact keys for deterministic native archives made inside canonical Cargo.
//!
//! This is a deliberately closed invocation class: one fresh regular archive,
//! explicit deterministic creation, and named ordinary
//! object inputs. Parsing performs no I/O. The coordinator must bind the selected
//! program to its captured SDK, retain and validate each input, prove destination
//! absence, and validate the resulting ordinary archive before publication.
//! Thin archives, plugins, response files, MRI scripts, existing-archive updates,
//! and native compiler/header discovery belong to other admission contracts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::input_evidence::{
    ActionInputManifest, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, NegativeDependency,
    NegativeDependencySet,
};
use rabs_protocol::native_archive_options::fresh_archive_output_index;
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::TypedDigest;

use crate::action_key::{
    DOMAIN_ACTION_INPUT_MANIFEST, DOMAIN_NEGATIVE_DEPENDENCY_SET, action_input_manifest_digest,
    compute_action_key, negative_dependency_set_digest,
};
use crate::canonical::CanonicalEncoder;
use crate::epochs::{CURRENT_KEY_EPOCH, CURRENT_PROJECTION_EPOCH};
use crate::hit_verification::{descriptor_canonical_bytes, descriptor_digest};
use crate::output_declarations::{
    DOMAIN_OUTPUT_DECLARATIONS, OutputClass, OutputDeclaration, OutputDeclarationSet,
};
use crate::path_policy::{BuildPathSemanticPolicy, DOMAIN_PATH_POLICY, policy_component_digest};
use crate::typed_digest::compute;

const TOOLCHAIN: &str = "/__rabs/toolchain";
const TARGET: &str = "/__rabs/out/cargo";
const DATA_ROOTS: [&str; 3] = ["/__rabs/workspace", "/__rabs/cargo-home", TARGET];

/// Complete captured SDK identity supplied by the coordinator, not a version string.
pub const DOMAIN_NATIVE_ARCHIVE_TOOLCHAIN: &str = "rabs.native-archive.captured-toolchain.v1";

/// The separately versioned native archive execution and admission policy.
pub const NATIVE_ARCHIVE_PROFILE: &str = "canonical-native-archive-v2: captured SDK ar/llvm-ar; \
    exact ordered argv and complete presented environment; C/POSIX locale and observed ordered \
    canonical loader search roots; explicit deterministic rcsD/crsD or fresh cqD; initially absent ordinary archive; \
    retained ordinary object inputs only; no plugins, response files, thin archives or \
    deferred native reads; validate input identity and output closure; independently supervise \
    a second execution in a closed input view with retained runtime and fresh private output; \
    compare complete archive bytes and diagnostics before publication";

/// A native wrapper request. The executable is argv[0].
#[derive(Debug, Clone, Copy)]
pub struct NativeArchiveRequest<'a> {
    /// Complete original invocation, including the real captured archiver.
    pub argv: &'a [String],
    /// Actual canonical working directory.
    pub cwd: &'a str,
    /// Complete environment to present to the archiver.
    pub env: &'a [(String, String)],
}

/// A pure execution plan; obtaining it is not filesystem or cache authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeArchivePlan {
    /// Captured canonical ar or llvm-ar executable.
    pub tool: String,
    /// Original full argv, without reordering or rewriting operands.
    pub argv: Vec<String>,
    /// Actual canonical working directory.
    pub cwd: String,
    /// Exact environment, sorted by name; no variable is silently removed.
    pub env: Vec<(String, String)>,
    /// Resolved absolute destination that must be absent before execution.
    pub output: String,
    /// Canonical parent of the destination.
    pub output_dir: String,
    /// Destination file name.
    pub output_name: String,
    /// Resolved ordinary object paths in original argument order.
    pub inputs: Vec<String>,
}

/// A refusal always leaves the original native invocation available to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeArchiveRefusal {
    /// The bounded deterministic archive operation is not recognized.
    Invocation(&'static str),
    /// A path is outside the captured canonical layout or is ambiguous.
    Path(String),
    /// The environment needs input or side-effect authority not present here.
    Environment(String),
    /// Captured facts do not exactly satisfy the planned invocation.
    Facts(String),
}

impl fmt::Display for NativeArchiveRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invocation(reason) => {
                write!(f, "unsupported native archive invocation: {reason}")
            }
            Self::Path(path) => write!(f, "unsupported canonical native archive path: {path}"),
            Self::Environment(reason) => {
                write!(f, "unsupported native archive environment: {reason}")
            }
            Self::Facts(reason) => write!(f, "native archive input facts differ: {reason}"),
        }
    }
}

impl std::error::Error for NativeArchiveRefusal {}

/// Descriptor, action key, and independently verified descriptor identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeArchiveKey {
    /// Complete semantic descriptor.
    pub descriptor: ActionDescriptor,
    /// The ordinary shared action key, not a separate native cache identity.
    pub action_key: TypedDigest,
    /// Independent canonical descriptor digest.
    pub descriptor_digest: TypedDigest,
}

fn within(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn canonical_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path[1..].split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && !component.bytes().any(|byte| byte < 32 || byte == 127)
        })
}

fn data_path(path: &str) -> bool {
    canonical_absolute(path)
        && DATA_ROOTS
            .iter()
            .any(|root| path == *root || within(path, root))
}

fn resolve_operand(cwd: &str, operand: &str) -> Result<String, NativeArchiveRefusal> {
    if operand.is_empty() || operand.starts_with(['-', '@']) {
        return Err(NativeArchiveRefusal::Path(operand.to_owned()));
    }
    let path = if operand.starts_with('/') {
        operand.to_owned()
    } else {
        let relative = operand.strip_prefix("./").unwrap_or(operand);
        format!("{cwd}/{relative}")
    };
    if !data_path(&path) || DATA_ROOTS.contains(&path.as_str()) {
        return Err(NativeArchiveRefusal::Path(operand.to_owned()));
    }
    Ok(path)
}

fn environment(env: &[(String, String)]) -> Result<Vec<(String, String)>, NativeArchiveRefusal> {
    let mut presented = env.to_vec();
    presented.sort();
    for (index, (name, value)) in presented.iter().enumerate() {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || (index > 0 && presented[index - 1].0 == *name)
        {
            return Err(NativeArchiveRefusal::Environment(format!(
                "invalid or duplicate binding {name:?}"
            )));
        }
        if (name.starts_with("LD_") && name != "LD_LIBRARY_PATH")
            || name.starts_with("DYLD_")
            || name.starts_with("LLVM_PROFILE_")
            || name.starts_with("GCOV_PREFIX")
            || matches!(
                name.as_str(),
                "GLIBC_TUNABLES"
                    | "GCONV_PATH"
                    | "LOCPATH"
                    | "NLSPATH"
                    | "BFD_PLUGIN"
                    | "BFD_PLUGIN_PATH"
                    | "LLVM_PLUGIN_PATH"
                    | "GNUTARGET"
                    | "LDEMULATION"
                    | "AR_PLUGIN"
            )
        {
            return Err(NativeArchiveRefusal::Environment(name.clone()));
        }
        if name == "LD_LIBRARY_PATH"
            && !value.is_empty()
            && value.split(':').any(|path| {
                !canonical_absolute(path)
                    || (path != TOOLCHAIN && !within(path, TOOLCHAIN) && !data_path(path))
            })
        {
            return Err(NativeArchiveRefusal::Environment(
                "LD_LIBRARY_PATH must contain only observed canonical directories".into(),
            ));
        }
    }
    let overriding_locale = presented
        .iter()
        .find(|(name, _)| name == "LC_ALL")
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty());
    if let Some(locale) = overriding_locale {
        if !matches!(locale, "C" | "POSIX") {
            return Err(NativeArchiveRefusal::Environment(
                "LC_ALL must select C or POSIX".into(),
            ));
        }
    } else if presented.iter().any(|(name, value)| {
        (name == "LANG" || name.starts_with("LC_")) && !matches!(value.as_str(), "" | "C" | "POSIX")
    }) {
        return Err(NativeArchiveRefusal::Environment(
            "effective locale must be C or POSIX".into(),
        ));
    }
    Ok(presented)
}

/// Plan the bounded fresh-archive operation without reading files or launching tools.
///
/// The coordinator supplies the actual canonical argv, cwd and environment. This
/// function never rewrites the command to make unsupported input look cacheable.
pub fn plan_native_archive(
    request: NativeArchiveRequest<'_>,
) -> Result<NativeArchivePlan, NativeArchiveRefusal> {
    if request.argv.len() < 4 {
        return Err(NativeArchiveRefusal::Invocation(
            "a deterministic operation, destination and at least one object are required",
        ));
    }
    let tool = &request.argv[0];
    if !canonical_absolute(tool)
        || !within(tool, TOOLCHAIN)
        || !matches!(tool.rsplit('/').next(), Some("ar" | "llvm-ar"))
    {
        return Err(NativeArchiveRefusal::Path(tool.clone()));
    }
    let output_index =
        fresh_archive_output_index(request.argv).map_err(NativeArchiveRefusal::Invocation)?;
    if !data_path(request.cwd) {
        return Err(NativeArchiveRefusal::Path(request.cwd.to_owned()));
    }
    let output = resolve_operand(request.cwd, &request.argv[output_index])?;
    if !within(&output, TARGET) {
        return Err(NativeArchiveRefusal::Path(output));
    }
    let inputs = request.argv[output_index + 1..]
        .iter()
        .map(|operand| resolve_operand(request.cwd, operand))
        .collect::<Result<Vec<_>, _>>()?;
    if inputs.contains(&output) {
        return Err(NativeArchiveRefusal::Invocation(
            "the fresh destination cannot also be an input",
        ));
    }
    let (output_dir, output_name) = output
        .rsplit_once('/')
        .ok_or_else(|| NativeArchiveRefusal::Path(output.clone()))?;
    Ok(NativeArchivePlan {
        tool: tool.clone(),
        argv: request.argv.to_vec(),
        cwd: request.cwd.to_owned(),
        env: environment(request.env)?,
        output_dir: output_dir.to_owned(),
        output_name: output_name.to_owned(),
        output,
        inputs,
    })
}

fn validate_inputs(
    plan: &NativeArchivePlan,
    manifest: &ActionInputManifest,
) -> Result<(), NativeArchiveRefusal> {
    let expected: BTreeSet<_> = plan.inputs.iter().map(String::as_bytes).collect();
    let mut actual = BTreeSet::new();
    for input in &manifest.inputs {
        if input.file_type != InputFileType::Regular
            || !input.symlink_resolution.is_empty()
            || !expected.contains(input.virtual_path.as_bytes())
            || !actual.insert(input.virtual_path.as_bytes())
        {
            return Err(NativeArchiveRefusal::Facts(
                "each explicit object needs exactly one ordinary captured input".into(),
            ));
        }
    }
    if actual != expected || !manifest.approved_generated_objects.is_empty() {
        return Err(NativeArchiveRefusal::Facts(
            "the input manifest must contain exactly the explicit object files".into(),
        ));
    }

    // Sparse projections need no listings. A supplied listing is nevertheless
    // a promise about an exact copied-input image, not arbitrary directory state.
    let mut directories: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for input in &plan.inputs {
        let mut child = input.as_str();
        while let Some((parent, name)) = child.rsplit_once('/') {
            if !parent.starts_with("/__rabs/") {
                break;
            }
            directories.entry(parent).or_default().insert(name);
            child = parent;
        }
    }
    let mut seen = BTreeSet::new();
    for enumeration in &manifest.directory_enumerations {
        let path = std::str::from_utf8(enumeration.virtual_path.as_bytes())
            .map_err(|_| NativeArchiveRefusal::Facts("non-UTF-8 input directory".into()))?;
        let Some(expected) = directories.get(path) else {
            return Err(NativeArchiveRefusal::Facts(
                "directory enumeration is not an explicit object's ancestor".into(),
            ));
        };
        let actual = enumeration
            .entries
            .iter()
            .map(|entry| entry.as_bytes())
            .collect::<BTreeSet<_>>();
        if !seen.insert(path)
            || actual.len() != enumeration.entries.len()
            || actual != expected.iter().map(|name| name.as_bytes()).collect()
        {
            return Err(NativeArchiveRefusal::Facts(
                "directory enumeration differs from the exact copied object set".into(),
            ));
        }
    }
    Ok(())
}

/// Construct the shared action descriptor from exact retained object facts.
///
/// The toolchain digest must identify the captured complete SDK. Runtime identity
/// must bind the selected executable's actual loader, libraries and execution
/// cohort. Canonical loader directories require retained lookup/absence witnesses
/// revalidated around execution. Neither argument is a tool path, version string
/// or host claim.
/// Destination absence and retained input identity must be rechecked by the
/// coordinator before it serves a result or publishes successful execution.
pub fn native_archive_key(
    plan: &NativeArchivePlan,
    inputs: &ActionInputManifest,
    toolchain: &TypedDigest,
    runtime: &TypedDigest,
) -> Result<NativeArchiveKey, NativeArchiveRefusal> {
    let checked = plan_native_archive(NativeArchiveRequest {
        argv: &plan.argv,
        cwd: &plan.cwd,
        env: &plan.env,
    })?;
    if &checked != plan {
        return Err(NativeArchiveRefusal::Facts(
            "plan fields differ from the original invocation".into(),
        ));
    }
    validate_inputs(plan, inputs)?;
    let action_inputs = action_input_manifest_digest(inputs)
        .map_err(|error| NativeArchiveRefusal::Facts(error.to_string()))?;
    let negative_dependencies = negative_dependency_set_digest(&NegativeDependencySet {
        schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
        entries: vec![NegativeDependency::MissingPath {
            virtual_path: RawBytes::new(plan.output.as_bytes().to_vec()),
        }],
    })
    .map_err(|error| NativeArchiveRefusal::Facts(error.to_string()))?;
    let mut invocation = CanonicalEncoder::new();
    invocation
        .str(NATIVE_ARCHIVE_PROFILE)
        .seq(&plan.argv, |encoder, argument| {
            encoder.str(argument);
        })
        .seq(&plan.inputs, |encoder, input| {
            encoder.str(input);
        });
    let mut environment = CanonicalEncoder::new();
    environment.seq(&plan.env, |encoder, (name, value)| {
        encoder.str(name).str(value);
    });
    let mut execution = CanonicalEncoder::new();
    execution
        .str(NATIVE_ARCHIVE_PROFILE)
        .str(runtime.domain)
        .bytes(&runtime.bytes);
    let outputs = OutputDeclarationSet {
        declarations: vec![OutputDeclaration {
            virtual_path: plan.output.clone(),
            class: OutputClass::File,
            optional: false,
        }],
    };
    let descriptor = ActionDescriptor {
        key_epoch: CURRENT_KEY_EPOCH,
        projection_epoch: CURRENT_PROJECTION_EPOCH,
        action_class: ActionClass::NativeArchive,
        normalized_invocation: compute("rabs.native-archive.invocation.v1", &invocation.finish()),
        virtual_working_directory: compute("rabs.native-archive.cwd.v1", plan.cwd.as_bytes()),
        action_inputs,
        negative_dependencies,
        dependency_inputs: compute(
            "rabs.native-archive.dependencies.v1",
            b"all explicit ordinary object bytes belong to the positive input manifest",
        ),
        toolchain: toolchain.clone(),
        output_platform: compute(
            "rabs.native-archive.output-platform.v1",
            b"ordinary non-thin archive format from exact captured archiver and object bytes",
        ),
        environment: compute("rabs.native-archive.environment.v1", &environment.finish()),
        sandbox_semantic_policy: compute(
            "rabs.native-archive.isolation.v1",
            NATIVE_ARCHIVE_PROFILE.as_bytes(),
        ),
        build_path_semantic_policy: policy_component_digest(
            BuildPathSemanticPolicy::CanonicalPortablePath,
        ),
        execution_semantics: compute("rabs.native-archive.execution.v1", &execution.finish()),
        output_declarations: outputs
            .declaration_digest()
            .map_err(|error| NativeArchiveRefusal::Facts(format!("{error:?}")))?,
    };
    Ok(NativeArchiveKey {
        action_key: compute_action_key(&descriptor).final_key,
        descriptor_digest: descriptor_digest(&descriptor_canonical_bytes(&descriptor)),
        descriptor,
    })
}

/// Recognize only the current independently reproduced native archive class.
///
/// This is a serving-policy discriminator, not proof of execution or permission
/// to publish. The live coordinator must separately obtain its trusted closed
/// execution and ordinary publication evidence. Historical native descriptors
/// with local wrapper capture, foreign domains or relaxed policies do not match.
#[must_use]
pub fn is_native_archive_descriptor(descriptor: &ActionDescriptor) -> bool {
    let domains = [
        "rabs.native-archive.invocation.v1",
        "rabs.native-archive.cwd.v1",
        DOMAIN_ACTION_INPUT_MANIFEST,
        DOMAIN_NEGATIVE_DEPENDENCY_SET,
        "rabs.native-archive.dependencies.v1",
        DOMAIN_NATIVE_ARCHIVE_TOOLCHAIN,
        "rabs.native-archive.output-platform.v1",
        "rabs.native-archive.environment.v1",
        "rabs.native-archive.isolation.v1",
        DOMAIN_PATH_POLICY,
        "rabs.native-archive.execution.v1",
        DOMAIN_OUTPUT_DECLARATIONS,
    ];
    let components = descriptor.key_input_components();
    descriptor.action_class == ActionClass::NativeArchive
        && descriptor.key_epoch == CURRENT_KEY_EPOCH
        && descriptor.projection_epoch == CURRENT_PROJECTION_EPOCH
        && components.len() == domains.len()
        && components
            .iter()
            .zip(domains)
            .all(|((_, digest), expected)| digest.domain == expected)
        && descriptor.sandbox_semantic_policy
            == compute(
                "rabs.native-archive.isolation.v1",
                NATIVE_ARCHIVE_PROFILE.as_bytes(),
            )
        && descriptor.dependency_inputs
            == compute(
                "rabs.native-archive.dependencies.v1",
                b"all explicit ordinary object bytes belong to the positive input manifest",
            )
        && descriptor.output_platform
            == compute(
                "rabs.native-archive.output-platform.v1",
                b"ordinary non-thin archive format from exact captured archiver and object bytes",
            )
        && descriptor.build_path_semantic_policy
            == policy_component_digest(BuildPathSemanticPolicy::CanonicalPortablePath)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::input_evidence::{DirectoryEnumeration, PositiveInput};
    use rabs_protocol::result_identity::ObjectId;

    const CWD: &str = "/__rabs/out/cargo/debug/build/native/out";

    fn argv() -> Vec<String> {
        [
            "/__rabs/toolchain/bin/llvm-ar",
            "rcsD",
            "libnative.a",
            "first.o",
            "second.o",
        ]
        .map(String::from)
        .to_vec()
    }

    fn plan(argv: &[String], env: &[(String, String)]) -> NativeArchivePlan {
        plan_native_archive(NativeArchiveRequest {
            argv,
            cwd: CWD,
            env,
        })
        .unwrap()
    }

    fn manifest(plan: &NativeArchivePlan) -> ActionInputManifest {
        ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            inputs: plan
                .inputs
                .iter()
                .enumerate()
                .map(|(index, path)| PositiveInput {
                    virtual_path: RawBytes::new(path.as_bytes().to_vec()),
                    object: ObjectId(compute(
                        "rabs.native-archive.test-object.v1",
                        &[index as u8],
                    )),
                    file_type: InputFileType::Regular,
                    executable: false,
                    symlink_resolution: Vec::new(),
                })
                .collect(),
            ..ActionInputManifest::default()
        }
    }

    fn key(plan: &NativeArchivePlan, inputs: &ActionInputManifest) -> NativeArchiveKey {
        native_archive_key(
            plan,
            inputs,
            &compute("rabs.native-archive.test-sdk.v1", b"sdk"),
            &compute("rabs.native-archive.test-runtime.v1", b"runtime"),
        )
        .unwrap()
    }

    #[test]
    fn plans_exact_deterministic_archive_and_rustup_llvm_tools_member() {
        let mut args = argv();
        args[0] = "/__rabs/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-ar".into();
        args[1] = "-crsD".into();
        args[3] = "./first.o".into();
        let env = vec![("Z".into(), "last".into()), ("LC_ALL".into(), "C".into())];
        let planned = plan(&args, &env);
        assert_eq!(planned.argv, args);
        assert_eq!(
            planned.inputs,
            [format!("{CWD}/first.o"), format!("{CWD}/second.o")]
        );
        assert_eq!(planned.output, format!("{CWD}/libnative.a"));
        assert_eq!(planned.output_dir, CWD);
        assert_eq!(planned.output_name, "libnative.a");
        assert_eq!(planned.env[0], ("LC_ALL".into(), "C".into()));

        let mut external = args;
        external[2] = planned.output;
        external[3] = "/__rabs/cargo-home/registry/src/index/package/object.o".into();
        let from_registry = plan_native_archive(NativeArchiveRequest {
            argv: &external,
            cwd: "/__rabs/cargo-home/registry/src/index/package",
            env: &env,
        })
        .unwrap();
        assert_eq!(from_registry.inputs[0], external[3]);
    }

    #[test]
    fn refuses_non_deterministic_or_open_ended_archive_commands() {
        for operation in [
            "rcs", "rcsU", "rcsDT", "rcsDP", "rcsDL", "rcsDS", "rcsDu", "qD", "sD", "-M",
            "--plugin", "--thin", "rcsDD",
        ] {
            let mut args = argv();
            args[1] = operation.into();
            assert!(
                plan_native_archive(NativeArchiveRequest {
                    argv: &args,
                    cwd: CWD,
                    env: &[]
                })
                .is_err(),
                "admitted {operation}"
            );
        }
        for operand in [
            "@objects.rsp",
            "-",
            "--plugin=module.so",
            "../other.o",
            "sub//file.o",
        ] {
            let mut args = argv();
            args[3] = operand.into();
            assert!(
                plan_native_archive(NativeArchiveRequest {
                    argv: &args,
                    cwd: CWD,
                    env: &[],
                })
                .is_err(),
                "admitted {operand}"
            );
        }
        for tool in [
            "/usr/bin/ar",
            "/__rabs/toolchain-foreign/bin/ar",
            "/__rabs/toolchain/bin/../bin/ar",
            "/__rabs/toolchain/bin/custom-wrapper",
        ] {
            let mut args = argv();
            args[0] = tool.into();
            assert!(matches!(
                plan_native_archive(NativeArchiveRequest {
                    argv: &args,
                    cwd: CWD,
                    env: &[],
                }),
                Err(NativeArchiveRefusal::Path(path)) if path == tool
            ));
        }
        let mut args = argv();
        args[2] = "/__rabs/workspace/libnative.a".into();
        assert!(
            plan_native_archive(NativeArchiveRequest {
                argv: &args,
                cwd: CWD,
                env: &[],
            })
            .is_err()
        );
        args[2] = "first.o".into();
        assert!(
            plan_native_archive(NativeArchiveRequest {
                argv: &args,
                cwd: CWD,
                env: &[],
            })
            .is_err()
        );
    }

    #[test]
    fn split_archiver_flags_preserve_exact_argv_and_key_every_group() {
        let mut combined = argv();
        combined[0] = "/__rabs/toolchain/bin/ar".into();
        let combined_plan = plan(&combined, &[]);
        let combined_key = key(&combined_plan, &manifest(&combined_plan));
        for options in [
            vec!["D", "crsD"],
            vec!["-D", "-crsD"],
            vec!["r", "-c", "-s", "-D"],
            vec!["rcs", "-D"],
        ] {
            let split = std::iter::once(combined[0].as_str())
                .chain(options.iter().copied())
                .chain(combined[2..].iter().map(String::as_str))
                .map(String::from)
                .collect::<Vec<_>>();
            let planned = plan(&split, &[]);
            assert_eq!(planned.argv, split);
            assert_eq!(planned.inputs, combined_plan.inputs);
            assert_eq!(planned.output, combined_plan.output);
            assert_ne!(key(&planned, &manifest(&planned)), combined_key);
        }
        let mut append = combined;
        append.splice(1..2, ["D".to_owned(), "cqD".to_owned()]);
        let planned = plan(&append, &[]);
        assert_eq!(planned.argv, append);
        assert_eq!(planned.inputs, combined_plan.inputs);
        assert_eq!(planned.output, combined_plan.output);
        append[0] = "/__rabs/toolchain/bin/llvm-ar".to_owned();
        assert!(
            plan_native_archive(NativeArchiveRequest {
                argv: &append,
                cwd: CWD,
                env: &[],
            })
            .is_err()
        );
    }

    #[test]
    fn fresh_cc_rs_quick_append_keeps_exact_order_and_separate_indexing_passes_through() {
        for operation in ["cqD", "-cqD"] {
            let mut args = argv();
            args[1] = operation.into();
            let planned = plan(&args, &[]);
            assert_eq!(planned.argv, args);
            assert_eq!(
                planned.inputs,
                [format!("{CWD}/first.o"), format!("{CWD}/second.o")]
            );
            key(&planned, &manifest(&planned));
        }
        for operation in ["cq", "cqU", "cqDT", "sD"] {
            let mut args = argv();
            args[1] = operation.into();
            assert!(
                plan_native_archive(NativeArchiveRequest {
                    argv: &args,
                    cwd: CWD,
                    env: &[],
                })
                .is_err()
            );
        }
    }

    #[test]
    fn environment_is_exact_and_requires_captured_loader_and_locale() {
        let args = argv();
        for (name, value) in [
            ("LD_PRELOAD", "/__rabs/workspace/inject.so"),
            ("LD_AUDIT", ""),
            ("LLVM_PROFILE_FILE", "/tmp/profile"),
            ("GCOV_PREFIX_STRIP", "2"),
            ("LOCPATH", "/usr/lib/locale"),
            ("GNUTARGET", "binary"),
            ("LD_LIBRARY_PATH", ":/__rabs/toolchain/lib"),
            ("LD_LIBRARY_PATH", "/usr/local/lib"),
            ("LC_ALL", "en_US.UTF-8"),
            ("LANG", "C.UTF-8"),
        ] {
            let env = vec![(name.into(), value.into())];
            assert!(
                plan_native_archive(NativeArchiveRequest {
                    argv: &args,
                    cwd: CWD,
                    env: &env,
                })
                .is_err(),
                "admitted {name}={value}"
            );
        }
        let env = vec![
            ("LANG".into(), "fr_FR.UTF-8".into()),
            ("LC_ALL".into(), "C".into()),
            (
                "LD_LIBRARY_PATH".into(),
                "/__rabs/out/cargo/debug/deps:/__rabs/toolchain/lib".into(),
            ),
            ("ARFLAGS".into(), "D".into()),
            ("CUSTOM_NATIVE_SETTING".into(), "".into()),
        ];
        let planned = plan(&args, &env);
        assert_eq!(planned.env.len(), env.len());
        let mut duplicate = env;
        duplicate.push(("LC_ALL".into(), "C".into()));
        assert!(
            plan_native_archive(NativeArchiveRequest {
                argv: &args,
                cwd: CWD,
                env: &duplicate,
            })
            .is_err()
        );
    }

    #[test]
    fn exact_inputs_order_environment_and_toolchain_all_bind_the_action_key() {
        let args = argv();
        let base = plan(&args, &[("LC_ALL".into(), "C".into())]);
        let inputs = manifest(&base);
        let original = key(&base, &inputs);
        assert_eq!(original.descriptor.action_class, ActionClass::NativeArchive);
        assert_eq!(
            original.action_key,
            compute_action_key(&original.descriptor).final_key
        );
        assert_eq!(
            original.descriptor_digest,
            descriptor_digest(&descriptor_canonical_bytes(&original.descriptor))
        );

        let mut reordered_manifest = inputs.clone();
        reordered_manifest.inputs.reverse();
        assert_eq!(original, key(&base, &reordered_manifest));
        let mut reversed_args = args.clone();
        reversed_args.swap(3, 4);
        assert_ne!(
            original.action_key,
            key(&plan(&reversed_args, &base.env), &inputs).action_key
        );

        let mut changed = inputs.clone();
        changed.inputs[0].object.0.bytes[0] ^= 1;
        assert_ne!(original.action_key, key(&base, &changed).action_key);
        let changed_env = plan(
            &args,
            &[("LC_ALL".into(), "C".into()), ("CUSTOM".into(), "".into())],
        );
        assert_ne!(original.action_key, key(&changed_env, &inputs).action_key);
        let mut renamed = args;
        renamed[2] = "libanother.a".into();
        assert_ne!(
            original.action_key,
            key(&plan(&renamed, &base.env), &inputs).action_key
        );

        for (sdk, runtime) in [
            (b"new-sdk".as_slice(), b"runtime".as_slice()),
            (b"sdk", b"new-runtime"),
        ] {
            let changed = native_archive_key(
                &base,
                &inputs,
                &compute("rabs.native-archive.test-sdk.v1", sdk),
                &compute("rabs.native-archive.test-runtime.v1", runtime),
            )
            .unwrap();
            assert_ne!(original.action_key, changed.action_key);
        }
    }

    #[test]
    fn incomplete_extra_non_regular_or_forged_input_facts_are_refused() {
        let planned = plan(&argv(), &[]);
        let original = manifest(&planned);
        let mut missing = original.clone();
        missing.inputs.pop();
        let mut extra = original.clone();
        let mut unrelated = extra.inputs[0].clone();
        unrelated.virtual_path = RawBytes::new(b"/__rabs/workspace/unrelated.o".to_vec());
        extra.inputs.push(unrelated);
        let mut symlink = original.clone();
        symlink.inputs[0].file_type = InputFileType::Symlink;
        let mut duplicate = original.clone();
        duplicate.inputs.push(duplicate.inputs[0].clone());
        let mut generated = original.clone();
        generated
            .approved_generated_objects
            .push(generated.inputs[0].object.clone());
        let mut schema = original.clone();
        schema.schema_version += 1;
        for bad in [missing, extra, symlink, duplicate, generated, schema] {
            assert!(
                native_archive_key(
                    &planned,
                    &bad,
                    &compute("sdk", b"sdk"),
                    &compute("runtime", b"runtime"),
                )
                .is_err()
            );
        }
        let mut forged = planned;
        forged.output_name = "different.a".into();
        assert!(
            native_archive_key(
                &forged,
                &original,
                &compute("sdk", b"sdk"),
                &compute("runtime", b"runtime"),
            )
            .is_err()
        );
    }

    #[test]
    fn serving_class_requires_exact_independent_execution_policy_and_domains() {
        let planned = plan(&argv(), &[]);
        let keyed = native_archive_key(
            &planned,
            &manifest(&planned),
            &compute(DOMAIN_NATIVE_ARCHIVE_TOOLCHAIN, b"captured SDK"),
            &compute("rabs.native-archive.test-runtime.v1", b"runtime"),
        )
        .unwrap();
        assert!(is_native_archive_descriptor(&keyed.descriptor));
        let changes: [fn(&mut ActionDescriptor); 8] = [
            |descriptor| descriptor.action_class = ActionClass::Link,
            |descriptor| descriptor.key_epoch += 1,
            |descriptor| descriptor.projection_epoch += 1,
            |descriptor| descriptor.sandbox_semantic_policy.bytes[0] ^= 1,
            |descriptor| descriptor.dependency_inputs.bytes[0] ^= 1,
            |descriptor| descriptor.output_platform.bytes[0] ^= 1,
            |descriptor| descriptor.toolchain.domain = "unverified-sdk-path",
            |descriptor| descriptor.normalized_invocation.domain = "foreign-invocation",
        ];
        for change in changes {
            let mut descriptor = keyed.descriptor.clone();
            change(&mut descriptor);
            assert!(!is_native_archive_descriptor(&descriptor));
        }
    }

    #[test]
    fn optional_directory_facts_describe_only_the_copied_input_image() {
        let planned = plan(&argv(), &[]);
        let mut inputs = manifest(&planned);
        inputs.directory_enumerations.push(DirectoryEnumeration {
            virtual_path: RawBytes::new(CWD.as_bytes().to_vec()),
            entries: vec![
                RawBytes::new(b"first.o".to_vec()),
                RawBytes::new(b"second.o".to_vec()),
            ],
        });
        key(&planned, &inputs);
        inputs.directory_enumerations[0]
            .entries
            .push(RawBytes::new(b"unkeyed.o".to_vec()));
        assert!(
            native_archive_key(
                &planned,
                &inputs,
                &compute("sdk", b"sdk"),
                &compute("runtime", b"runtime"),
            )
            .is_err()
        );
    }
}
