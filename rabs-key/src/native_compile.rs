//! Keys for bounded C and C++ object compilation in canonical Cargo.
//!
//! This profile uses complete captured include-directory trees, including empty
//! and absent roots, rather than treating a compiler depfile as a complete input
//! closure. The live caller must retain those trees, preserve their metadata,
//! validate source syntax against the supported profile, and prove
//! the exact command again in an independently supervised closed namespace.
//! Planning and key construction alone grant no execution or serving authority.

pub mod source;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::input_evidence::{
    ActionInputManifest, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, NegativeDependency,
    NegativeDependencySet,
};
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};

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

/// Digest of the complete retained SDK, not the compiler's name or version.
pub const DOMAIN_NATIVE_COMPILE_TOOLCHAIN: &str = "rabs.native-compile.captured-toolchain.v1";
/// Digest of complete retained input type/mode facts. Debug actions also bind
/// signed nanosecond file mtimes, conservatively covering captured SDK variants.
pub const DOMAIN_NATIVE_COMPILE_METADATA: &str = "rabs.native-compile.input-metadata.v2";
/// Versioned admission and independently verified execution policy.
pub const NATIVE_COMPILE_PROFILE: &str = "canonical-native-compile-v6: captured SDK C/C++ compiler; \
    one source and one initially absent ordinary ELF object; fixed Linux ELF target selection; \
    exact ordered argv and complete \
    presented environment; SDK-only tool search and observed closed canonical loader roots; \
    C/POSIX locale and explicit SOURCE_DATE_EPOCH; canonical PWD for debug records; no implicit system \
    include directories; explicit -include/-imacros operands resolve to retained ordinary \
    cwd or canonical files without fallback searches; complete retained ordinary \
    source/cwd/include/forced-header trees, directory \
    membership and absent roots; preserve copied input mtimes but refuse __TIMESTAMP__, \
    include-presence builtins, macro includes, token pasting, escaped identifiers, non-once \
    pragmas, target-specific attributes and inline assembly; analyze standard phase-2 line \
    splices, ordinary escaped literals and complete literal GNU layout/function attributes \
    without rewriting retained source bytes; attribute names and operands cannot be \
    substituted by source or command-line macros; bounded \
    literal-include source profile; ordinary embedded DWARF debug information with complete \
    retained input modes and signed nanosecond file mtimes; no split debug outputs, plugins, response files, \
    PCH, modules, LTO, auxiliary \
    outputs or unobserved search controls; independently supervise the exact command in a \
    closed input view with retained runtime and fresh private output; compare complete object \
    bytes and diagnostics before publication";

/// Language selected by the exact invocation, not the wrapper's display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeCompileLanguage {
    /// C translation unit.
    C,
    /// C++ translation unit.
    Cxx,
}

impl NativeCompileLanguage {
    /// The existing shared action-cache class for this language.
    #[must_use]
    pub const fn action_class(self) -> ActionClass {
        match self {
            Self::C => ActionClass::NativeCompileC,
            Self::Cxx => ActionClass::NativeCompileCxx,
        }
    }
}

/// Complete original invocation, canonical working directory and environment.
#[derive(Debug, Clone, Copy)]
pub struct NativeCompileRequest<'a> {
    /// The captured real compiler is argv[0].
    pub argv: &'a [String],
    /// Actual canonical working directory.
    pub cwd: &'a str,
    /// Complete environment to present without silently deleting variables.
    pub env: &'a [(String, String)],
}

/// A pure plan. The live coordinator supplies all filesystem and isolation proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeCompilePlan {
    /// Captured real C or C++ compiler.
    pub tool: String,
    /// Byte-exact original UTF-8 invocation, in the original order.
    pub argv: Vec<String>,
    /// Actual canonical working directory.
    pub cwd: String,
    /// Complete environment, sorted by name only.
    pub env: Vec<(String, String)>,
    /// Selected language.
    pub language: NativeCompileLanguage,
    /// Whether the ordered original flags enable embedded debug information.
    /// Such actions conservatively bind retained file mtimes in their keys.
    pub debug_info: bool,
    /// Absolute canonical source path.
    pub source: String,
    /// Exact resolved `-include`/`-imacros` files in original argv order,
    /// including duplicates. The original argv retains each option's kind;
    /// only the compiler determines its processing order. Every file must be
    /// present at this path, without falling back to another include root.
    pub forced_headers: Vec<String>,
    /// Absolute destination, which must be absent.
    pub output: String,
    /// Canonical destination directory.
    pub output_dir: String,
    /// Destination basename.
    pub output_name: String,
    /// Complete inventory roots, sorted and deduplicated. Include search order
    /// remains in argv and must never be reconstructed from this set.
    pub include_roots: Vec<String>,
}

/// Metadata presented with one retained native compiler input.
///
/// Every positive file and enumerated directory needs exactly one entry. The
/// live caller captures these facts with the same generation as the file bytes
/// and verifies the private copies before executing or serving the action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeCompileInputMetadata {
    /// Exact canonical path present in the input manifest.
    pub virtual_path: String,
    /// True only for an enumerated directory, false for an ordinary file.
    pub directory: bool,
    /// Presented POSIX read/write/execute permission bits, bounded to 0o777.
    pub mode: u32,
    /// Signed whole Unix seconds, including dates before the Unix epoch.
    pub modified_seconds: i64,
    /// Subsecond component in the range 0..1_000_000_000.
    pub modified_nanoseconds: u32,
}

/// A refusal leaves the original compiler invocation available for stock execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeCompileRefusal {
    /// Unsupported command or flag.
    Invocation(&'static str),
    /// Path outside the admitted canonical layout or with ambiguous components.
    Path(String),
    /// Environment requires unclosed inputs or side effects.
    Environment(String),
    /// Retained facts do not satisfy the original invocation.
    Facts(String),
}

impl fmt::Display for NativeCompileRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invocation(reason) => write!(formatter, "unsupported native compile: {reason}"),
            Self::Path(path) => write!(formatter, "unsupported native compile path: {path}"),
            Self::Environment(name) => {
                write!(formatter, "unsupported native compile environment: {name}")
            }
            Self::Facts(reason) => write!(formatter, "native compile facts differ: {reason}"),
        }
    }
}

impl std::error::Error for NativeCompileRefusal {}

/// Shared action descriptor and its independently computed identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeCompileKey {
    /// Complete semantic descriptor.
    pub descriptor: ActionDescriptor,
    /// Shared action-cache key.
    pub action_key: TypedDigest,
    /// Canonical descriptor identity.
    pub descriptor_digest: TypedDigest,
}

fn within(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn canonical_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path[1..].split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.bytes().any(|byte| byte < 32 || byte == 127)
        })
}

fn data_path(path: &str) -> bool {
    canonical_absolute(path)
        && DATA_ROOTS
            .iter()
            .any(|root| path == *root || within(path, root))
}

fn input_path(path: &str) -> bool {
    data_path(path) || (canonical_absolute(path) && (path == TOOLCHAIN || within(path, TOOLCHAIN)))
}

fn resolve(cwd: &str, operand: &str) -> Result<String, NativeCompileRefusal> {
    if operand.is_empty() || operand.starts_with(['-', '@', '=', '$']) {
        return Err(NativeCompileRefusal::Path(operand.into()));
    }
    let path = if operand.starts_with('/') {
        operand.to_owned()
    } else if matches!(operand, "." | "./") {
        cwd.to_owned()
    } else {
        format!("{cwd}/{}", operand.strip_prefix("./").unwrap_or(operand))
    };
    if input_path(&path) {
        Ok(path)
    } else {
        Err(NativeCompileRefusal::Path(operand.into()))
    }
}

fn environment(env: &[(String, String)]) -> Result<Vec<(String, String)>, NativeCompileRefusal> {
    let mut presented = env.to_vec();
    presented.sort();
    let mut epoch = false;
    for (index, (name, value)) in presented.iter().enumerate() {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || (index > 0 && presented[index - 1].0 == *name)
        {
            return Err(NativeCompileRefusal::Environment(name.clone()));
        }
        if (name.starts_with("LD_") && name != "LD_LIBRARY_PATH")
            || name.starts_with("DYLD_")
            || name.starts_with("LLVM_")
            || name.starts_with("GCOV_")
            || (name.starts_with("GCC_") && name != "GCC_COLORS")
            || name.starts_with("CLANG_")
            || name.starts_with("CCC_")
            || name.starts_with("CC_PRINT_")
            || name.starts_with("CC_LOG_")
            || matches!(
                name.as_str(),
                "GLIBC_TUNABLES"
                    | "GCONV_PATH"
                    | "LOCPATH"
                    | "NLSPATH"
                    | "CPATH"
                    | "C_INCLUDE_PATH"
                    | "CPLUS_INCLUDE_PATH"
                    | "OBJC_INCLUDE_PATH"
                    | "COMPILER_PATH"
                    | "LIBRARY_PATH"
                    | "DEPENDENCIES_OUTPUT"
                    | "SUNPRO_DEPENDENCIES"
                    | "SDKROOT"
                    | "MACOSX_DEPLOYMENT_TARGET"
            )
        {
            return Err(NativeCompileRefusal::Environment(name.clone()));
        }
        if name == "PATH"
            && value.split(':').any(|path| {
                !canonical_absolute(path) || (path != TOOLCHAIN && !within(path, TOOLCHAIN))
            })
        {
            return Err(NativeCompileRefusal::Environment(format!(
                "{name} must contain only captured SDK directories"
            )));
        }
        // Cargo adds target directories to the build script's loader search
        // path. Planning preserves that exact list; the live preparer must
        // observe and retain an absence witness for every non-SDK entry and
        // revalidate it through execution, publication and installation.
        // An empty list disables this search; empty components do not.
        if name == "LD_LIBRARY_PATH"
            && !value.is_empty()
            && value.split(':').any(|path| !input_path(path))
        {
            return Err(NativeCompileRefusal::Environment(
                "LD_LIBRARY_PATH must contain only captured canonical roots".into(),
            ));
        }
        if name == "SOURCE_DATE_EPOCH" {
            epoch = !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value
                    .parse::<u64>()
                    .is_ok_and(|seconds| seconds <= 253_402_300_799);
            if !epoch {
                return Err(NativeCompileRefusal::Environment(name.clone()));
            }
        }
    }
    if !epoch {
        return Err(NativeCompileRefusal::Environment(
            "SOURCE_DATE_EPOCH is required".into(),
        ));
    }
    let locale = presented
        .iter()
        .find(|(name, _)| name == "LC_ALL")
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty());
    if locale.is_some_and(|value| !matches!(value, "C" | "POSIX"))
        || (locale.is_none()
            && presented.iter().any(|(name, value)| {
                (name == "LANG" || name.starts_with("LC_"))
                    && !matches!(value.as_str(), "" | "C" | "POSIX")
            }))
    {
        return Err(NativeCompileRefusal::Environment(
            "effective locale must be C or POSIX".into(),
        ));
    }
    Ok(presented)
}

// These are the fixed Linux ELF targets emitted by cc-rs for the supported
// x86_64/aarch64 GNU and musl configurations. Do not accept arbitrary triples
// or host-derived aliases: they can select a different driver/output profile.
fn supported_clang_target(target: &str) -> bool {
    matches!(
        target,
        "x86_64-unknown-linux-gnu"
            | "x86_64-unknown-linux-musl"
            | "aarch64-unknown-linux-gnu"
            | "aarch64-unknown-linux-musl"
    )
}

// These modes put all debug information in the declared ordinary object.
// Keep split DWARF, module/PCH debug references, CodeView and side-output
// controls outside the profile. Exact original flags remain in the key.
fn debug_flag(flag: &str, clang: bool) -> Option<bool> {
    match flag {
        "-g0" | "-ggdb0" => Some(false),
        "-g" | "-g1" | "-g2" | "-g3" | "-ggdb" | "-ggdb1" | "-ggdb2" | "-ggdb3" | "-gdwarf-2"
        | "-gdwarf-3" | "-gdwarf-4" | "-gdwarf-5" => Some(true),
        "-gline-tables-only" | "-gline-directives-only" if clang => Some(true),
        _ => None,
    }
}

fn simple_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-O0"
            | "-O1"
            | "-O2"
            | "-O3"
            | "-Os"
            | "-Oz"
            | "-Og"
            | "-fPIC"
            | "-fpic"
            | "-fPIE"
            | "-fpie"
            | "-fno-PIC"
            | "-fno-pic"
            | "-fno-PIE"
            | "-fno-pie"
            | "-ffunction-sections"
            | "-fdata-sections"
            | "-fno-function-sections"
            | "-fno-data-sections"
            | "-fno-common"
            | "-fcommon"
            | "-fno-omit-frame-pointer"
            | "-fomit-frame-pointer"
            | "-mno-omit-leaf-frame-pointer"
            | "-momit-leaf-frame-pointer"
            | "-fno-strict-aliasing"
            | "-fstrict-aliasing"
            | "-fno-exceptions"
            | "-fexceptions"
            | "-fno-rtti"
            | "-frtti"
            | "-fno-builtin"
            | "-ffreestanding"
            | "-fhosted"
            | "-fno-stack-protector"
            | "-fwrapv"
            | "-fno-wrapv"
            | "-fsigned-char"
            | "-funsigned-char"
            | "-fno-ident"
            | "-fno-integrated-as"
            | "-fintegrated-as"
            | "-m32"
            | "-m64"
            | "-pthread"
            | "-pedantic"
            | "-pedantic-errors"
            | "-Wall"
            | "-Wextra"
            | "-Werror"
            | "-Wpedantic"
            | "-w"
            | "-Wno-unused-parameter"
            | "-Wno-unused-variable"
            | "-Wno-unused-function"
            | "-Wno-deprecated-declarations"
            | "-Werror=implicit-function-declaration"
            | "-fdiagnostics-color=never"
            | "-fdiagnostics-color=always"
            | "-fno-diagnostics-show-caret"
            | "-fdiagnostics-show-caret"
            | "-fvisibility=hidden"
            | "-fvisibility=default"
            | "-fvisibility-inlines-hidden"
            | "-std=c89"
            | "-std=c90"
            | "-std=c99"
            | "-std=c11"
            | "-std=c17"
            | "-std=c18"
            | "-std=gnu89"
            | "-std=gnu90"
            | "-std=gnu99"
            | "-std=gnu11"
            | "-std=gnu17"
            | "-std=gnu18"
            | "-std=c++98"
            | "-std=c++03"
            | "-std=c++11"
            | "-std=c++14"
            | "-std=c++17"
            | "-std=c++20"
            | "-std=gnu++98"
            | "-std=gnu++03"
            | "-std=gnu++11"
            | "-std=gnu++14"
            | "-std=gnu++17"
            | "-std=gnu++20"
    )
}

fn macro_argument(value: &str) -> bool {
    !value.is_empty()
        && source::ordinary_macro_definition(value.split_once('=').map_or(value, |(name, _)| name))
        && !value.bytes().any(|byte| byte < 32 || byte == 127)
        && !value.contains(['#', '\\'])
        && !value.contains("??")
        && !value.contains("%:")
        && !value
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .any(|token| {
                matches!(
                    token,
                    "__TIMESTAMP__"
                        | "__has_include"
                        | "__has_include_next"
                        | "__has_embed"
                        | "_Pragma"
                        | "__pragma"
                        | "asm"
                        | "__asm"
                        | "__asm__"
                )
            })
}

/// Plan one bounded object compilation without rewriting its arguments.
///
/// Unknown flags, implicit SDK header searches and side-effecting compiler
/// modes are refused. The caller must execute the untouched original command
/// when admission fails, subject to its ordinary exposure frontier.
pub fn plan_native_compile(
    request: NativeCompileRequest<'_>,
) -> Result<NativeCompilePlan, NativeCompileRefusal> {
    let Some(tool) = request.argv.first() else {
        return Err(NativeCompileRefusal::Invocation("missing compiler"));
    };
    let compiler = tool.rsplit('/').next().unwrap_or_default();
    if !canonical_absolute(tool)
        || !within(tool, TOOLCHAIN)
        || !matches!(compiler, "cc" | "gcc" | "clang" | "c++" | "g++" | "clang++")
    {
        return Err(NativeCompileRefusal::Path(tool.clone()));
    }
    if !data_path(request.cwd) {
        return Err(NativeCompileRefusal::Path(request.cwd.into()));
    }
    let mut compile = false;
    let mut no_system = false;
    let mut no_cxx_system = false;
    let mut selected_language = None;
    let mut selected_target = false;
    let mut debug_info = false;
    let mut source = None;
    let mut forced_headers = Vec::new();
    let mut output = None;
    let mut roots = BTreeSet::from([request.cwd.to_owned()]);
    let mut args = request.argv[1..].iter();
    while let Some(arg) = args.next() {
        if let Some(enabled) = debug_flag(arg, matches!(compiler, "clang" | "clang++")) {
            debug_info = enabled;
            continue;
        }
        match arg.as_str() {
            "-c" if !compile => compile = true,
            "-nostdinc" if !no_system => no_system = true,
            "-nostdinc++" if !no_cxx_system => no_cxx_system = true,
            // Live admission additionally requires this search-disable flag,
            // the integrated assembler, and a verified captured Clang image.
            "--no-default-config" if matches!(compiler, "clang" | "clang++") => {}
            "-target" if matches!(compiler, "clang" | "clang++") && !selected_target => {
                let operand = args
                    .next()
                    .ok_or(NativeCompileRefusal::Invocation("missing -target operand"))?;
                if !supported_clang_target(operand) {
                    return Err(NativeCompileRefusal::Invocation("unsupported Clang target"));
                }
                selected_target = true;
            }
            _ if arg.starts_with("--target=")
                && matches!(compiler, "clang" | "clang++")
                && !selected_target =>
            {
                if !supported_clang_target(&arg["--target=".len()..]) {
                    return Err(NativeCompileRefusal::Invocation("unsupported Clang target"));
                }
                selected_target = true;
            }
            "-o" if output.is_none() => {
                let operand = args
                    .next()
                    .ok_or(NativeCompileRefusal::Invocation("missing -o operand"))?;
                output = Some(resolve(request.cwd, operand)?);
            }
            "-x" if selected_language.is_none() && source.is_none() => {
                selected_language = Some(match args.next().map(String::as_str) {
                    Some("c") => NativeCompileLanguage::C,
                    Some("c++") => NativeCompileLanguage::Cxx,
                    _ => return Err(NativeCompileRefusal::Invocation("unsupported language")),
                });
            }
            "-I" | "-isystem" | "-iquote" => {
                let operand = args.next().ok_or(NativeCompileRefusal::Invocation(
                    "missing include directory",
                ))?;
                roots.insert(resolve(request.cwd, operand)?);
            }
            "-include" | "-imacros" => {
                let operand = args.next().ok_or(NativeCompileRefusal::Invocation(
                    "missing forced header operand",
                ))?;
                // Clang represents these options as quoted preprocessor
                // directives. Do not let operand syntax select a different
                // header from the exact file that the live scanner validates.
                if operand.contains(['"', '\\']) {
                    return Err(NativeCompileRefusal::Path(operand.clone()));
                }
                let header = resolve(request.cwd, operand)?;
                if header == request.cwd
                    || header == TOOLCHAIN
                    || DATA_ROOTS.contains(&header.as_str())
                {
                    return Err(NativeCompileRefusal::Path(header));
                }
                let (parent, _) = header
                    .rsplit_once('/')
                    .ok_or_else(|| NativeCompileRefusal::Path(header.clone()))?;
                roots.insert(parent.to_owned());
                forced_headers.push(header);
            }
            "-D" | "-U" => {
                if args.next().is_none_or(|value| !macro_argument(value)) {
                    return Err(NativeCompileRefusal::Invocation("invalid macro argument"));
                }
            }
            _ if arg.starts_with("-I") && arg.len() > 2 => {
                roots.insert(resolve(request.cwd, &arg[2..])?);
            }
            _ if (arg.starts_with("-D") || arg.starts_with("-U")) && macro_argument(&arg[2..]) => {}
            _ if simple_flag(arg) => {}
            _ if !arg.starts_with(['-', '@']) && source.is_none() => {
                source = Some(resolve(request.cwd, arg)?);
            }
            _ => {
                return Err(NativeCompileRefusal::Invocation(
                    "unknown or repeated argument",
                ));
            }
        }
    }
    if !compile || !no_system {
        return Err(NativeCompileRefusal::Invocation(
            "explicit -c and -nostdinc are required",
        ));
    }
    let source = source.ok_or(NativeCompileRefusal::Invocation("one source is required"))?;
    if !data_path(&source) || DATA_ROOTS.contains(&source.as_str()) {
        return Err(NativeCompileRefusal::Path(source));
    }
    let language = match source.rsplit('.').next() {
        Some("c") if matches!(compiler, "c++" | "g++" | "clang++") => NativeCompileLanguage::Cxx,
        Some("c") => NativeCompileLanguage::C,
        Some("cc" | "cpp" | "cxx" | "C") => NativeCompileLanguage::Cxx,
        _ => {
            return Err(NativeCompileRefusal::Invocation(
                "unsupported source suffix",
            ));
        }
    };
    let language = selected_language.unwrap_or(language);
    if language == NativeCompileLanguage::Cxx && !no_cxx_system {
        return Err(NativeCompileRefusal::Invocation("C++ requires -nostdinc++"));
    }
    let output = output.ok_or(NativeCompileRefusal::Invocation(
        "explicit output is required",
    ))?;
    if !within(&output, TARGET)
        || !output.ends_with(".o")
        || output == source
        || forced_headers.contains(&output)
    {
        return Err(NativeCompileRefusal::Path(output));
    }
    let (output_dir, output_name) = output
        .rsplit_once('/')
        .ok_or_else(|| NativeCompileRefusal::Path(output.clone()))?;
    roots.insert(
        source
            .rsplit_once('/')
            .ok_or_else(|| NativeCompileRefusal::Path(source.clone()))?
            .0
            .to_owned(),
    );
    let env = environment(request.env)?;
    // Both Clang and GCC may prefer PWD to getcwd() in debug records when
    // that spelling resolves to the working directory. An arbitrary alias
    // would add an unretained filesystem identity test to this action.
    if debug_info
        && env
            .iter()
            .any(|(name, value)| name == "PWD" && !value.is_empty() && value != request.cwd)
    {
        return Err(NativeCompileRefusal::Environment(
            "debug compilation requires PWD to match the canonical working directory".into(),
        ));
    }
    Ok(NativeCompilePlan {
        tool: tool.clone(),
        argv: request.argv.to_vec(),
        cwd: request.cwd.to_owned(),
        env,
        language,
        debug_info,
        source,
        forced_headers,
        output_dir: output_dir.to_owned(),
        output_name: output_name.to_owned(),
        output,
        include_roots: roots.into_iter().collect(),
    })
}

fn facts(reason: &str) -> NativeCompileRefusal {
    NativeCompileRefusal::Facts(reason.into())
}

fn captured_path<'a>(
    plan: &NativeCompilePlan,
    raw: &'a [u8],
) -> Result<&'a str, NativeCompileRefusal> {
    let path = std::str::from_utf8(raw).map_err(|_| facts("non-UTF-8 inventory path"))?;
    if !input_path(path)
        || !plan
            .include_roots
            .iter()
            .any(|root| path == root || within(path, root))
    {
        return Err(facts(
            "inventory path is outside the declared capture roots",
        ));
    }
    Ok(path)
}

fn validate_inputs(
    plan: &NativeCompilePlan,
    manifest: &ActionInputManifest,
    negatives: &NegativeDependencySet,
) -> Result<(), NativeCompileRefusal> {
    if manifest.schema_version != INPUT_EVIDENCE_SCHEMA_VERSION
        || negatives.schema_version != INPUT_EVIDENCE_SCHEMA_VERSION
        || !manifest.approved_generated_objects.is_empty()
    {
        return Err(facts(
            "unsupported input evidence schema or implicit generated objects",
        ));
    }
    let mut files = BTreeSet::new();
    for input in &manifest.inputs {
        let path = captured_path(plan, input.virtual_path.as_bytes())?;
        if input.file_type != InputFileType::Regular
            || !input.symlink_resolution.is_empty()
            || path == plan.output
            || !files.insert(path)
        {
            return Err(facts(
                "ordinary input paths must be unique and exclude the fresh output",
            ));
        }
    }
    if !files.contains(plan.source.as_str()) {
        return Err(facts(
            "the exact source is missing from the retained input tree",
        ));
    }
    if plan
        .forced_headers
        .iter()
        .any(|header| !files.contains(header.as_str()))
    {
        // A bare -include config.h may otherwise resolve through -I when
        // absent from cwd. That search is outside this exact-file contract.
        return Err(facts(
            "an exact forced header is missing from the retained ordinary files",
        ));
    }
    let mut directories = BTreeMap::new();
    for listing in &manifest.directory_enumerations {
        let path = captured_path(plan, listing.virtual_path.as_bytes())?;
        if files.contains(path) || directories.insert(path, listing).is_some() {
            return Err(facts("duplicate or conflicting input directory"));
        }
    }
    let mut absent = BTreeSet::new();
    for entry in &negatives.entries {
        let NegativeDependency::MissingPath { virtual_path } = entry else {
            return Err(facts(
                "only exact missing inventory roots and output are admitted",
            ));
        };
        let path = std::str::from_utf8(virtual_path.as_bytes())
            .map_err(|_| facts("non-UTF-8 absent path"))?;
        if (path != plan.output && !plan.include_roots.iter().any(|root| root == path))
            || files.contains(path)
            || directories.contains_key(path)
            || !absent.insert(path)
        {
            return Err(facts(
                "absent path is duplicated, present, or outside the plan",
            ));
        }
    }
    if !absent.contains(plan.output.as_str()) || !directories.contains_key(plan.cwd.as_str()) {
        return Err(facts(
            "fresh output absence and complete working directory are required",
        ));
    }
    for root in &plan.include_roots {
        if !directories.contains_key(root.as_str()) && !absent.contains(root.as_str()) {
            return Err(facts(
                "each input root needs a complete listing or an absence fact",
            ));
        }
    }
    for path in files.iter().chain(directories.keys()).copied() {
        if absent
            .iter()
            .any(|root| path == *root || within(path, root))
        {
            return Err(facts("a missing root contains a supplied input"));
        }
        if plan.include_roots.iter().any(|root| root == path)
            && !directories.keys().any(|ancestor| within(path, ancestor))
        {
            continue;
        }
        let (parent, name) = path
            .rsplit_once('/')
            .ok_or_else(|| facts("missing parent"))?;
        let Some(listing) = directories.get(parent) else {
            return Err(facts("input tree omits an intermediate directory"));
        };
        if !listing
            .entries
            .iter()
            .any(|entry| entry.as_bytes() == name.as_bytes())
        {
            return Err(facts("input is not present in its parent's exact listing"));
        }
    }
    for (&path, listing) in &directories {
        let mut entries = BTreeSet::new();
        for entry in &listing.entries {
            let name =
                std::str::from_utf8(entry.as_bytes()).map_err(|_| facts("non-UTF-8 entry"))?;
            if name.is_empty()
                || matches!(name, "." | "..")
                || name.contains('/')
                || name.bytes().any(|byte| byte < 32 || byte == 127)
                || !entries.insert(name)
            {
                return Err(facts("invalid or duplicate directory entry"));
            }
            let child = format!("{path}/{name}");
            if !files.contains(child.as_str()) && !directories.contains_key(child.as_str()) {
                return Err(facts(
                    "a listed input has no retained file or directory fact",
                ));
            }
        }
    }
    Ok(())
}

/// Validate and identify the exact metadata accompanying a retained input tree.
///
/// File mtimes are conservatively bound for debug actions because the captured
/// SDK may encode them in debug records. No-debug actions retain touch-neutral
/// reuse under the bounded source policy. Directory mtimes are never semantic.
/// This digest alone is not evidence that the input tree or execution is closed.
///
/// # Errors
/// Refuses a modified plan, incomplete or duplicate metadata, mismatched input
/// types or executable bits, unsupported modes and invalid nanoseconds.
pub fn native_compile_metadata(
    plan: &NativeCompilePlan,
    inputs: &ActionInputManifest,
    metadata: &[NativeCompileInputMetadata],
) -> Result<TypedDigest, NativeCompileRefusal> {
    let checked = plan_native_compile(NativeCompileRequest {
        argv: &plan.argv,
        cwd: &plan.cwd,
        env: &plan.env,
    })?;
    if &checked != plan {
        return Err(facts("plan fields differ from the untouched invocation"));
    }
    if inputs.schema_version != INPUT_EVIDENCE_SCHEMA_VERSION
        || !inputs.approved_generated_objects.is_empty()
    {
        return Err(facts("unsupported metadata input evidence schema"));
    }
    let mut expected = BTreeMap::new();
    for input in &inputs.inputs {
        let path = captured_path(plan, input.virtual_path.as_bytes())?;
        if input.file_type != InputFileType::Regular
            || !input.symlink_resolution.is_empty()
            || expected.insert(path, (false, input.executable)).is_some()
        {
            return Err(facts("metadata requires unique ordinary input files"));
        }
    }
    for directory in &inputs.directory_enumerations {
        let path = captured_path(plan, directory.virtual_path.as_bytes())?;
        if expected.insert(path, (true, false)).is_some() {
            return Err(facts("metadata input path has conflicting types"));
        }
    }
    if metadata.len() != expected.len() {
        return Err(facts(
            "metadata must cover the complete retained input tree",
        ));
    }
    let mut ordered = Vec::with_capacity(metadata.len());
    for entry in metadata {
        let Some((directory, executable)) = expected.remove(entry.virtual_path.as_str()) else {
            return Err(facts(
                "metadata path is duplicate or absent from the input tree",
            ));
        };
        if entry.directory != directory
            || entry.mode & !0o777 != 0
            || (!directory && (entry.mode & 0o111 != 0) != executable)
            || entry.modified_nanoseconds >= 1_000_000_000
        {
            return Err(facts(
                "metadata type, permissions or timestamp differs from the input",
            ));
        }
        ordered.push(entry);
    }
    ordered.sort_by(|left, right| left.virtual_path.cmp(&right.virtual_path));
    let mut encoded = CanonicalEncoder::new();
    encoded
        .str("complete-native-input-metadata-v2")
        .bool(plan.debug_info)
        .seq(&ordered, |encoder, entry| {
            encoder
                .str(&entry.virtual_path)
                .bool(entry.directory)
                .u32(entry.mode);
            if plan.debug_info && !entry.directory {
                encoder
                    .bytes(&entry.modified_seconds.to_le_bytes())
                    .u32(entry.modified_nanoseconds);
            }
        });
    Ok(compute(DOMAIN_NATIVE_COMPILE_METADATA, &encoded.finish()))
}

/// Build the shared semantic key from complete, retained input evidence.
///
/// Metadata coverage and consistency are mandatory. Debug actions bind file
/// mtimes; no-debug actions omit them only under the bounded source policy.
/// Source syntax validation, retained-generation checks, output absence,
/// non-SDK loader absence witnesses and independent execution remain the live
/// coordinator's responsibilities. A parsed loader path is not a witness.
pub fn native_compile_key(
    plan: &NativeCompilePlan,
    inputs: &ActionInputManifest,
    negatives: &NegativeDependencySet,
    toolchain: &TypedDigest,
    runtime: &TypedDigest,
    metadata: &[NativeCompileInputMetadata],
) -> Result<NativeCompileKey, NativeCompileRefusal> {
    let metadata = native_compile_metadata(plan, inputs, metadata)?;
    if toolchain.algorithm != DigestAlgorithm::Sha256V1
        || toolchain.domain != DOMAIN_NATIVE_COMPILE_TOOLCHAIN
        || runtime.algorithm != DigestAlgorithm::Sha256V1
    {
        return Err(facts(
            "captured SDK and runtime require their typed SHA-256 identities",
        ));
    }
    validate_inputs(plan, inputs, negatives)?;
    let mut invocation = CanonicalEncoder::new();
    invocation
        .str(NATIVE_COMPILE_PROFILE)
        .seq(&plan.argv, |encoder, value| {
            encoder.str(value);
        })
        .seq(&plan.forced_headers, |encoder, value| {
            encoder.str(value);
        })
        .seq(&plan.include_roots, |encoder, value| {
            encoder.str(value);
        });
    let mut environment = CanonicalEncoder::new();
    environment.seq(&plan.env, |encoder, (name, value)| {
        encoder.str(name).str(value);
    });
    let mut execution = CanonicalEncoder::new();
    execution
        .str(NATIVE_COMPILE_PROFILE)
        .str(runtime.domain)
        .bytes(&runtime.bytes)
        .str(metadata.domain)
        .bytes(&metadata.bytes);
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
        action_class: plan.language.action_class(),
        normalized_invocation: compute("rabs.native-compile.invocation.v1", &invocation.finish()),
        virtual_working_directory: compute("rabs.native-compile.cwd.v1", plan.cwd.as_bytes()),
        action_inputs: action_input_manifest_digest(inputs)
            .map_err(|error| facts(&error.to_string()))?,
        negative_dependencies: negative_dependency_set_digest(negatives)
            .map_err(|error| facts(&error.to_string()))?,
        dependency_inputs: compute(
            "rabs.native-compile.dependencies.v1",
            b"complete retained input directory trees",
        ),
        toolchain: toolchain.clone(),
        output_platform: compute(
            "rabs.native-compile.output-platform.v1",
            b"ordinary non-LTO ELF relocatable from captured compiler",
        ),
        environment: compute("rabs.native-compile.environment.v1", &environment.finish()),
        sandbox_semantic_policy: compute(
            "rabs.native-compile.isolation.v1",
            NATIVE_COMPILE_PROFILE.as_bytes(),
        ),
        build_path_semantic_policy: policy_component_digest(
            BuildPathSemanticPolicy::CanonicalPortablePath,
        ),
        execution_semantics: compute("rabs.native-compile.execution.v1", &execution.finish()),
        output_declarations: outputs
            .declaration_digest()
            .map_err(|error| facts(&format!("{error:?}")))?,
    };
    Ok(NativeCompileKey {
        action_key: compute_action_key(&descriptor).final_key,
        descriptor_digest: descriptor_digest(&descriptor_canonical_bytes(&descriptor)),
        descriptor,
    })
}

/// Recognize only this version's independently verified compiler profile.
/// This discriminator is not evidence of execution, capture or publication.
#[must_use]
pub fn is_native_compile_descriptor(descriptor: &ActionDescriptor) -> bool {
    let domains = [
        "rabs.native-compile.invocation.v1",
        "rabs.native-compile.cwd.v1",
        DOMAIN_ACTION_INPUT_MANIFEST,
        DOMAIN_NEGATIVE_DEPENDENCY_SET,
        "rabs.native-compile.dependencies.v1",
        DOMAIN_NATIVE_COMPILE_TOOLCHAIN,
        "rabs.native-compile.output-platform.v1",
        "rabs.native-compile.environment.v1",
        "rabs.native-compile.isolation.v1",
        DOMAIN_PATH_POLICY,
        "rabs.native-compile.execution.v1",
        DOMAIN_OUTPUT_DECLARATIONS,
    ];
    let components = descriptor.key_input_components();
    matches!(
        descriptor.action_class,
        ActionClass::NativeCompileC | ActionClass::NativeCompileCxx
    ) && descriptor.key_epoch == CURRENT_KEY_EPOCH
        && descriptor.projection_epoch == CURRENT_PROJECTION_EPOCH
        && components.len() == domains.len()
        && components.iter().zip(domains).all(|((_, digest), domain)| {
            digest.algorithm == DigestAlgorithm::Sha256V1 && digest.domain == domain
        })
        && descriptor.sandbox_semantic_policy
            == compute(
                "rabs.native-compile.isolation.v1",
                NATIVE_COMPILE_PROFILE.as_bytes(),
            )
        && descriptor.dependency_inputs
            == compute(
                "rabs.native-compile.dependencies.v1",
                b"complete retained input directory trees",
            )
        && descriptor.output_platform
            == compute(
                "rabs.native-compile.output-platform.v1",
                b"ordinary non-LTO ELF relocatable from captured compiler",
            )
        && descriptor.build_path_semantic_policy
            == policy_component_digest(BuildPathSemanticPolicy::CanonicalPortablePath)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::input_evidence::{DirectoryEnumeration, PositiveInput};
    use rabs_protocol::raw_bytes::RawBytes;
    use rabs_protocol::result_identity::ObjectId;

    const CWD: &str = "/__rabs/workspace/native";
    const GENERATED: &str = "/__rabs/out/cargo/generated";
    const OUTPUT: &str = "/__rabs/out/cargo/native/object.o";

    fn args() -> Vec<String> {
        [
            "/__rabs/toolchain/bin/gcc",
            "-nostdinc",
            "-O2",
            "-fPIC",
            "-c",
            "source.c",
            "-I",
            "include",
            "-I",
            GENERATED,
            "-D",
            "VALUE=7",
            "-o",
            OUTPUT,
        ]
        .map(String::from)
        .to_vec()
    }

    fn env() -> Vec<(String, String)> {
        vec![
            ("SOURCE_DATE_EPOCH".into(), "1234567890".into()),
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/__rabs/toolchain/bin".into()),
        ]
    }

    fn planned() -> NativeCompilePlan {
        plan_native_compile(NativeCompileRequest {
            argv: &args(),
            cwd: CWD,
            env: &env(),
        })
        .unwrap()
    }

    fn file(path: &str, contents: &[u8]) -> PositiveInput {
        PositiveInput {
            virtual_path: RawBytes::from(path),
            object: ObjectId(compute("rabs.native-compile.test-object.v1", contents)),
            file_type: InputFileType::Regular,
            executable: false,
            symlink_resolution: Vec::new(),
        }
    }

    fn directory(path: &str, entries: &[&str]) -> DirectoryEnumeration {
        DirectoryEnumeration {
            virtual_path: RawBytes::from(path),
            entries: entries.iter().map(|entry| RawBytes::from(*entry)).collect(),
        }
    }

    fn inputs() -> ActionInputManifest {
        ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            inputs: vec![
                file(
                    &format!("{CWD}/source.c"),
                    b"#include <header.h>\nint answer(void) { return VALUE; }",
                ),
                file(&format!("{CWD}/include/header.h"), b"#define VALUE 9"),
            ],
            directory_enumerations: vec![
                directory(CWD, &["include", "source.c"]),
                directory(&format!("{CWD}/include"), &["header.h"]),
            ],
            approved_generated_objects: Vec::new(),
        }
    }

    fn negatives() -> NegativeDependencySet {
        NegativeDependencySet {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            entries: [GENERATED, OUTPUT]
                .map(|path| NegativeDependency::MissingPath {
                    virtual_path: RawBytes::from(path),
                })
                .to_vec(),
        }
    }

    fn metadata(inputs: &ActionInputManifest) -> Vec<NativeCompileInputMetadata> {
        inputs
            .inputs
            .iter()
            .map(|input| NativeCompileInputMetadata {
                virtual_path: String::from_utf8(input.virtual_path.as_bytes().to_vec()).unwrap(),
                directory: false,
                mode: if input.executable { 0o755 } else { 0o644 },
                modified_seconds: 1_234_567_890,
                modified_nanoseconds: 123_456_789,
            })
            .chain(inputs.directory_enumerations.iter().map(|directory| {
                NativeCompileInputMetadata {
                    virtual_path: String::from_utf8(directory.virtual_path.as_bytes().to_vec())
                        .unwrap(),
                    directory: true,
                    mode: 0o755,
                    modified_seconds: 1_234_567_890,
                    modified_nanoseconds: 123_456_789,
                }
            }))
            .collect()
    }

    fn keyed(
        plan: &NativeCompilePlan,
        inputs: &ActionInputManifest,
        negatives: &NegativeDependencySet,
    ) -> Result<NativeCompileKey, NativeCompileRefusal> {
        native_compile_key(
            plan,
            inputs,
            negatives,
            &compute(DOMAIN_NATIVE_COMPILE_TOOLCHAIN, b"sdk"),
            &compute("rabs.native-compile.test-runtime.v1", b"runtime"),
            &metadata(inputs),
        )
    }

    fn with_forced_headers(options: &[&str]) -> NativeCompilePlan {
        let mut command = args();
        command.extend(options.iter().map(|value| (*value).to_owned()));
        plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap()
    }

    #[test]
    fn forced_headers_retain_exact_argv_order_duplicates_and_capture_parents() {
        let options = [
            "-include",
            "include/header.h",
            "-imacros",
            "/__rabs/toolchain/include/config.h",
            "-include",
            "./include/header.h",
            "-imacros",
            "/__rabs/out/cargo/generated/config.h",
            "-include",
            "include config/forced header.h",
        ];
        let plan = with_forced_headers(&options);
        let mut command = args();
        command.extend(options.map(str::to_owned));
        assert_eq!(plan.argv, command);
        assert_eq!(
            plan.forced_headers,
            [
                format!("{CWD}/include/header.h"),
                "/__rabs/toolchain/include/config.h".into(),
                format!("{CWD}/include/header.h"),
                format!("{GENERATED}/config.h"),
                format!("{CWD}/include config/forced header.h"),
            ]
        );
        assert!(plan.include_roots.contains(&CWD.to_owned()));
        assert!(plan.include_roots.contains(&format!("{CWD}/include")));
        assert!(plan.include_roots.contains(&GENERATED.to_owned()));
        assert!(
            plan.include_roots
                .contains(&format!("{CWD}/include config"))
        );
        assert!(
            plan.include_roots
                .contains(&"/__rabs/toolchain/include".to_owned())
        );
    }

    #[test]
    fn forced_header_operands_refuse_ambient_paths_roots_and_output_aliases() {
        for flag in ["-include", "-imacros"] {
            for operand in [
                "",
                ".",
                "./",
                CWD,
                "/__rabs/workspace",
                "/__rabs/cargo-home",
                "/__rabs/out/cargo",
                "/__rabs/toolchain",
                "/usr/include/config.h",
                "/__rabs/workspace-other/config.h",
                "../config.h",
                "include/../config.h",
                "/__rabs/workspace/include/../config.h",
                "include//config.h",
                "include/",
                "include/config\n.h",
                "include/quote\".h",
                "include/config.h\" /*",
                "include\\config.h",
                "@arguments.rsp",
                "$SYSROOT/config.h",
                "=config.h",
                "-",
                OUTPUT,
            ] {
                let mut command = args();
                command.extend([flag.to_owned(), operand.to_owned()]);
                assert!(
                    plan_native_compile(NativeCompileRequest {
                        argv: &command,
                        cwd: CWD,
                        env: &env(),
                    })
                    .is_err(),
                    "admitted {flag} {operand:?}"
                );
            }
            let mut command = args();
            command.extend([flag.into(), "./object.o".into()]);
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: "/__rabs/out/cargo/native",
                    env: &env(),
                })
                .is_err(),
                "relative forced input aliases the fresh object"
            );
        }
        for unsupported in ["-includeconfig.h", "-imacrosconfig.h", "-include-pch"] {
            let mut command = args();
            command.extend([unsupported.into(), "include/header.h".into()]);
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err()
            );
        }
    }

    #[test]
    fn forced_headers_require_exact_ordinary_files_not_search_fallbacks_or_directories() {
        for flag in ["-include", "-imacros"] {
            let present = with_forced_headers(&[flag, "include/header.h"]);
            keyed(&present, &inputs(), &negatives()).unwrap();

            // The declared -I include root contains header.h, but the exact
            // cwd-relative forced operand does not. Do not silently search.
            let search_fallback = with_forced_headers(&[flag, "header.h"]);
            assert!(keyed(&search_fallback, &inputs(), &negatives()).is_err());
            let directory_operand = with_forced_headers(&[flag, "include"]);
            assert!(keyed(&directory_operand, &inputs(), &negatives()).is_err());
            let absent_generated =
                with_forced_headers(&[flag, "/__rabs/out/cargo/generated/config.h"]);
            assert!(keyed(&absent_generated, &inputs(), &negatives()).is_err());

            // This is otherwise a complete, valid empty directory inventory;
            // the missing forced file itself must prevent a semantic key.
            let mut missing = inputs();
            missing.inputs.pop();
            missing.directory_enumerations[1].entries.clear();
            assert!(keyed(&present, &missing, &negatives()).is_err());
            for kind in [InputFileType::Symlink, InputFileType::Directory] {
                let mut non_file = inputs();
                non_file.inputs[1].file_type = kind;
                assert!(keyed(&present, &non_file, &negatives()).is_err());
            }
        }
    }

    #[test]
    fn forced_header_options_contents_and_raw_spelling_are_keyed_without_reordering() {
        let mut retained = inputs();
        retained.inputs.push(file(
            &format!("{CWD}/macros.h"),
            b"#define CONFIGURED_VALUE 17\n",
        ));
        retained.directory_enumerations[0]
            .entries
            .insert(1, RawBytes::from("macros.h"));
        let plan = with_forced_headers(&["-include", "include/header.h", "-imacros", "macros.h"]);
        let base = keyed(&plan, &retained, &negatives()).unwrap();
        for options in [
            vec!["-imacros", "macros.h", "-include", "include/header.h"],
            vec!["-imacros", "include/header.h", "-imacros", "macros.h"],
            vec!["-include", "./include/header.h", "-imacros", "macros.h"],
            vec![
                "-include",
                "include/header.h",
                "-imacros",
                "macros.h",
                "-include",
                "include/header.h",
            ],
        ] {
            let changed = with_forced_headers(&options);
            assert_ne!(
                base.action_key,
                keyed(&changed, &retained, &negatives()).unwrap().action_key,
                "original option kinds, order, repetition and spellings are semantic inputs"
            );
        }
        let mut changed = retained.clone();
        changed.inputs[2] = file(&format!("{CWD}/macros.h"), b"#define CONFIGURED_VALUE 31\n");
        assert_ne!(
            base.action_key,
            keyed(&plan, &changed, &negatives()).unwrap().action_key
        );
        for headers in [
            Vec::new(),
            vec![plan.forced_headers[0].clone()],
            vec![plan.source.clone(), plan.forced_headers[1].clone()],
            plan.forced_headers.iter().rev().cloned().collect(),
        ] {
            let mut forged = plan.clone();
            forged.forced_headers = headers;
            assert!(
                keyed(&forged, &retained, &negatives()).is_err(),
                "a field edit cannot change which source trees the original argv validates"
            );
        }
    }

    #[test]
    fn plans_exact_c_and_cxx_commands_without_rewriting_the_invocation() {
        let plan = planned();
        assert_eq!(plan.argv, args());
        assert_eq!(plan.language, NativeCompileLanguage::C);
        assert_eq!(plan.source, format!("{CWD}/source.c"));
        assert_eq!(plan.output, OUTPUT);
        assert_eq!(plan.output_name, "object.o");
        assert_eq!(plan.output_dir, "/__rabs/out/cargo/native");
        assert_eq!(
            plan.include_roots,
            [GENERATED.into(), CWD.into(), format!("{CWD}/include")]
        );
        assert_eq!(plan.env.len(), env().len());
        assert_eq!(plan.env[0], ("LC_ALL".into(), "C".into()));

        for compiler in ["g++", "clang++", "c++"] {
            let mut command = args();
            command[0] = format!("/__rabs/toolchain/bin/{compiler}");
            command.insert(2, "-nostdinc++".into());
            let plan = plan_native_compile(NativeCompileRequest {
                argv: &command,
                cwd: CWD,
                env: &env(),
            })
            .unwrap();
            assert_eq!(plan.language, NativeCompileLanguage::Cxx);
            assert_eq!(plan.argv, command);
        }
        let mut command = args();
        command.splice(1..1, ["-x".into(), "c++".into(), "-nostdinc++".into()]);
        let plan = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert_eq!(plan.language.action_class(), ActionClass::NativeCompileCxx);
    }

    #[test]
    fn accepts_ordered_explicit_include_roots_and_attached_macro_arguments() {
        let command = [
            "/__rabs/toolchain/bin/clang",
            "-nostdinc",
            "-c",
            "./source.c",
            "-I.",
            "-Iinclude",
            "-isystem",
            "/__rabs/toolchain/include",
            "-iquote",
            "generated",
            "-DVALUE=(1+2)",
            "-UUNWANTED",
            "-o",
            OUTPUT,
        ]
        .map(String::from);
        let plan = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert_eq!(plan.argv, command);
        assert!(plan.include_roots.contains(&CWD.to_owned()));
        assert!(
            plan.include_roots
                .contains(&"/__rabs/toolchain/include".to_owned())
        );
        assert!(plan.include_roots.contains(&format!("{CWD}/generated")));
    }

    #[test]
    fn clang_driver_controls_are_literal_key_inputs_and_do_not_admit_config_files() {
        let mut command = args();
        command[0] = "/__rabs/toolchain/bin/clang".into();
        let original = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        command.extend(["--no-default-config".into(), "-fintegrated-as".into()]);
        let closed = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert_eq!(closed.argv, command);
        assert_ne!(
            keyed(&original, &inputs(), &negatives())
                .unwrap()
                .action_key,
            keyed(&closed, &inputs(), &negatives()).unwrap().action_key
        );
        for extra in [
            "--config=compiler.cfg",
            "--config-user-dir=/__rabs/workspace",
            "--config-system-dir=/__rabs/workspace",
            "--driver-mode=gcc",
            "-specs=/__rabs/toolchain/specs",
            "-fno-integrated-cc1",
        ] {
            let mut changed = command.clone();
            changed.push(extra.into());
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &changed,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err(),
                "admitted {extra}"
            );
        }
        command[0] = "/__rabs/toolchain/bin/gcc".into();
        assert!(
            plan_native_compile(NativeCompileRequest {
                argv: &command,
                cwd: CWD,
                env: &env(),
            })
            .is_err(),
            "Clang-specific configuration controls are not GCC flags"
        );
    }

    #[test]
    fn clang_linux_elf_targets_preserve_spelling_order_and_distinct_keys() {
        for compiler in ["clang", "clang++"] {
            let mut original = args();
            original[0] = format!("/__rabs/toolchain/bin/{compiler}");
            if compiler == "clang++" {
                original.push("-nostdinc++".into());
            }
            let baseline = plan_native_compile(NativeCompileRequest {
                argv: &original,
                cwd: CWD,
                env: &env(),
            })
            .unwrap();
            let mut keys = vec![
                keyed(&baseline, &inputs(), &negatives())
                    .unwrap()
                    .action_key,
            ];
            for target in [
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-gnu",
                "aarch64-unknown-linux-musl",
            ] {
                for selector in [
                    vec![format!("--target={target}")],
                    vec!["-target".into(), target.into()],
                ] {
                    for selector_first in [false, true] {
                        let mut command = original.clone();
                        if selector_first {
                            command.splice(1..1, selector.clone());
                        } else {
                            command.extend(selector.clone());
                        }
                        let plan = plan_native_compile(NativeCompileRequest {
                            argv: &command,
                            cwd: CWD,
                            env: &env(),
                        })
                        .unwrap();
                        assert_eq!(plan.argv, command);
                        assert_eq!(plan.language, baseline.language);
                        assert_eq!(plan.include_roots, baseline.include_roots);
                        let key = keyed(&plan, &inputs(), &negatives()).unwrap().action_key;
                        assert!(
                            !keys.contains(&key),
                            "target, selector spelling or argv order aliased: {command:?}"
                        );
                        keys.push(key);
                    }
                }
            }
        }
    }

    #[test]
    fn clang_targets_refuse_implicit_unsupported_and_repeated_selection() {
        for tail in [
            vec!["-target"],
            vec!["-target", "-c"],
            vec!["-target", "x86_64"],
            vec!["-target", "native"],
            vec!["--target="],
            vec!["--target=native"],
            vec!["--target=x86_64-pc-windows-gnu"],
            vec!["--target=aarch64-apple-darwin"],
            vec!["--target=wasm32-unknown-unknown"],
            vec!["--target=aarch64-unknown-linux-pauthtest"],
            vec!["--target=x86_64-unknown-linux-gnux32"],
            vec!["--target=/__rabs/toolchain/target"],
            vec!["--target=x86_64-unknown-linux-gnu,extra"],
            vec!["-target=x86_64-unknown-linux-gnu"],
            vec!["--target", "x86_64-unknown-linux-gnu"],
            vec![
                "--target=x86_64-unknown-linux-gnu",
                "--target=x86_64-unknown-linux-gnu",
            ],
            vec![
                "--target=x86_64-unknown-linux-gnu",
                "-target",
                "x86_64-unknown-linux-gnu",
            ],
            vec![
                "-target",
                "x86_64-unknown-linux-gnu",
                "--target=aarch64-unknown-linux-gnu",
            ],
            vec!["--target=x86_64-unknown-linux-gnu", "-march=native"],
            vec!["--target=x86_64-unknown-linux-gnu", "-mcpu=native"],
            vec!["--target=x86_64-unknown-linux-gnu", "-mtune=native"],
            vec![
                "--target=x86_64-unknown-linux-gnu",
                "--sysroot=/__rabs/toolchain",
            ],
            vec!["--target=x86_64-unknown-linux-gnu", "--config=target.cfg"],
        ] {
            let mut command = args();
            command[0] = "/__rabs/toolchain/bin/clang".into();
            command.extend(tail.iter().map(|value| (*value).to_owned()));
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err(),
                "unexpectedly admitted {tail:?}"
            );
        }

        for compiler in ["cc", "gcc", "c++", "g++"] {
            for selector in [
                vec!["--target=x86_64-unknown-linux-gnu"],
                vec!["-target", "x86_64-unknown-linux-gnu"],
            ] {
                let mut command = args();
                command[0] = format!("/__rabs/toolchain/bin/{compiler}");
                command.push("-nostdinc++".into());
                command.extend(selector.iter().map(|value| (*value).to_owned()));
                assert!(
                    plan_native_compile(NativeCompileRequest {
                        argv: &command,
                        cwd: CWD,
                        env: &env(),
                    })
                    .is_err(),
                    "Clang target controls admitted for {compiler}"
                );
            }
        }
    }

    #[test]
    fn cc_rs_leaf_frame_pointer_flags_are_exact_ordered_key_inputs() {
        for compiler in ["gcc", "clang"] {
            let mut keys = Vec::new();
            for flags in [
                vec![],
                vec!["-mno-omit-leaf-frame-pointer"],
                vec!["-momit-leaf-frame-pointer"],
                vec!["-mno-omit-leaf-frame-pointer", "-momit-leaf-frame-pointer"],
                vec!["-momit-leaf-frame-pointer", "-mno-omit-leaf-frame-pointer"],
            ] {
                let mut command = args();
                command[0] = format!("/__rabs/toolchain/bin/{compiler}");
                command.extend(flags.iter().map(|value| (*value).to_owned()));
                let plan = plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .unwrap();
                assert_eq!(plan.argv, command);
                let key = keyed(&plan, &inputs(), &negatives()).unwrap().action_key;
                assert!(!keys.contains(&key), "leaf frame pointer flags aliased");
                keys.push(key);
            }
        }
    }

    #[test]
    fn embedded_debug_flags_preserve_order_and_derive_metadata_policy() {
        for compiler in ["gcc", "g++", "clang", "clang++"] {
            let mut flags = vec![
                "-g",
                "-g1",
                "-g2",
                "-g3",
                "-ggdb",
                "-ggdb1",
                "-ggdb2",
                "-ggdb3",
                "-gdwarf-2",
                "-gdwarf-3",
                "-gdwarf-4",
                "-gdwarf-5",
            ];
            if compiler.starts_with("clang") {
                flags.extend(["-gline-tables-only", "-gline-directives-only"]);
            }
            for flag in flags {
                for (tail, expected) in [
                    (vec![flag], true),
                    (vec![flag, "-g0"], false),
                    (vec!["-g0", flag], true),
                    (vec![flag, "-ggdb0"], false),
                    (vec!["-ggdb0", flag], true),
                ] {
                    let mut command = args();
                    command[0] = format!("/__rabs/toolchain/bin/{compiler}");
                    if compiler.ends_with("++") {
                        command.push("-nostdinc++".into());
                    }
                    command.extend(tail.into_iter().map(str::to_owned));
                    let plan = plan_native_compile(NativeCompileRequest {
                        argv: &command,
                        cwd: CWD,
                        env: &env(),
                    })
                    .unwrap();
                    assert_eq!(plan.argv, command);
                    assert_eq!(plan.debug_info, expected, "{compiler}: {flag}");
                    assert!(keyed(&plan, &inputs(), &negatives()).is_ok());
                    let mut forged = plan;
                    forged.debug_info = !expected;
                    assert!(keyed(&forged, &inputs(), &negatives()).is_err());
                }
            }
        }
        for flag in ["-gline-tables-only", "-gline-directives-only"] {
            let mut command = args();
            command.push(flag.into());
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err()
            );
        }
    }

    #[test]
    fn debug_keys_bind_signed_file_times_and_no_debug_keys_remain_touch_neutral() {
        let inputs = inputs();
        let original = metadata(&inputs);
        let no_debug = planned();
        let mut command = args();
        command.push("-gdwarf-4".into());
        let debug = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        let key = |plan: &NativeCompilePlan, metadata: &[NativeCompileInputMetadata]| {
            native_compile_key(
                plan,
                &inputs,
                &negatives(),
                &compute(DOMAIN_NATIVE_COMPILE_TOOLCHAIN, b"sdk"),
                &compute("rabs.native-compile.test-runtime.v1", b"runtime"),
                metadata,
            )
            .unwrap()
            .action_key
        };
        let base = key(&debug, &original);
        for (index, entry) in original.iter().enumerate() {
            for (seconds, nanoseconds) in [
                (entry.modified_seconds + 1, entry.modified_nanoseconds),
                (entry.modified_seconds, entry.modified_nanoseconds + 1),
                (-1, 999_999_999),
                (i64::MIN, 0),
            ] {
                let mut changed = original.clone();
                changed[index].modified_seconds = seconds;
                changed[index].modified_nanoseconds = nanoseconds;
                if entry.directory {
                    assert_eq!(base, key(&debug, &changed));
                } else {
                    assert_ne!(base, key(&debug, &changed), "{}", entry.virtual_path);
                }
                assert_eq!(key(&no_debug, &original), key(&no_debug, &changed));
            }
        }
        command.push("-g0".into());
        let disabled = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert!(!disabled.debug_info);
        let mut changed = original.clone();
        for entry in &mut changed {
            entry.modified_seconds = -1;
            entry.modified_nanoseconds = 999_999_999;
        }
        assert_eq!(key(&disabled, &original), key(&disabled, &changed));
        assert_ne!(base, key(&disabled, &original));
        assert_ne!(key(&no_debug, &original), key(&disabled, &original));
    }

    #[test]
    fn debug_working_directory_cannot_depend_on_an_unretained_pwd_alias() {
        for compiler in ["gcc", "g++", "clang", "clang++"] {
            let mut command = args();
            command[0] = format!("/__rabs/toolchain/bin/{compiler}");
            if compiler.ends_with("++") {
                command.push("-nostdinc++".into());
            }
            command.push("-g".into());
            for pwd in ["", CWD] {
                let mut environment = env();
                environment.push(("PWD".into(), pwd.into()));
                let plan = plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &environment,
                })
                .unwrap();
                assert!(
                    plan.env
                        .iter()
                        .any(|(name, value)| name == "PWD" && value == pwd)
                );
            }
            for pwd in ["/__rabs/workspace", "/proc/self/cwd", "/outside/alias", "."] {
                let mut environment = env();
                environment.push(("PWD".into(), pwd.into()));
                assert!(
                    matches!(
                        plan_native_compile(NativeCompileRequest {
                            argv: &command,
                            cwd: CWD,
                            env: &environment,
                        }),
                        Err(NativeCompileRefusal::Environment(_))
                    ),
                    "unclosed debug PWD admitted: {pwd}"
                );
            }
            command.push("-g0".into());
            let mut environment = env();
            environment.push(("PWD".into(), "/outside/alias".into()));
            assert!(
                !plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &environment,
                })
                .unwrap()
                .debug_info
            );
        }
    }

    #[test]
    fn metadata_requires_exact_input_coverage_types_permissions_and_valid_timestamps() {
        let plan = planned();
        let inputs = inputs();
        let original = metadata(&inputs);
        let base = native_compile_metadata(&plan, &inputs, &original).unwrap();
        let mut reordered = original.clone();
        reordered.reverse();
        assert_eq!(
            base,
            native_compile_metadata(&plan, &inputs, &reordered).unwrap()
        );
        let mut corruptions = Vec::new();
        let mut changed = original.clone();
        changed.pop();
        corruptions.push(changed);
        let mut changed = original.clone();
        changed.push(changed[0].clone());
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[1] = changed[0].clone();
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[0].virtual_path = format!("{CWD}/unobserved.h");
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[0].directory = true;
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[0].mode = 0o755;
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[0].mode = 0o10_644;
        corruptions.push(changed);
        let mut changed = original.clone();
        changed[0].modified_nanoseconds = 1_000_000_000;
        corruptions.push(changed);
        for changed in corruptions {
            assert!(native_compile_metadata(&plan, &inputs, &changed).is_err());
            assert!(
                native_compile_key(
                    &plan,
                    &inputs,
                    &negatives(),
                    &compute(DOMAIN_NATIVE_COMPILE_TOOLCHAIN, b"sdk"),
                    &compute("rabs.native-compile.test-runtime.v1", b"runtime"),
                    &changed,
                )
                .is_err(),
                "the serving key cannot accept incomplete metadata"
            );
        }
        let mut changed = original;
        changed[0].mode = 0o600;
        assert_ne!(
            base,
            native_compile_metadata(&plan, &inputs, &changed).unwrap()
        );
    }

    #[test]
    fn refuses_open_ended_flags_side_effects_and_ambiguous_command_shapes() {
        for flag in [
            "-M",
            "-MD",
            "-MMD",
            "-MFdeps.d",
            "-MJcompile.json",
            "-save-temps",
            "-save-temps=obj",
            "-fprofile-generate",
            "--coverage",
            "-fstack-usage",
            "-ftime-trace",
            "-fdump-tree-all",
            "-flto",
            "-fmodules",
            "-fmodules-ts",
            "-fplugin=plugin.so",
            "-gsplit-dwarf",
            "-gsplit-dwarf=single",
            "-gmodules",
            "-gcodeview",
            "-gdwarf-6",
            "-g4",
            "-gline-tables-only",
            "-DSTAMP=__TIMESTAMP__",
            "-DSTAMP=__TIME##STAMP__",
            "-DSTAMP=__TIME%:%:STAMP__",
            "-DSTAMP=__TIME??=??=STAMP__",
            "-DAS=asm",
            "-DAS=__asm__",
            "-DSIDE=_Pragma(\"once\")",
            "-DHAS=__has_include",
            "-DHIDDEN=\\u005f_TIMESTAM P__",
            "-include",
            "-imacros",
            "--sysroot=/usr",
            "-B/usr/bin",
            "-Xclang",
            "-Wp,-MD,deps.d",
            "-Wa,-I,/tmp",
            "@arguments.rsp",
            "-march=native",
            "-mtune=native",
            "-oother.o",
            "another.c",
            "-c",
            "-nostdinc",
            "-E",
            "-S",
            "-shared",
            "-",
        ] {
            let mut command = args();
            command.push(flag.into());
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err(),
                "unexpectedly admitted {flag}"
            );
        }
        for tail in [
            vec!["-D"],
            vec!["-I"],
            vec!["-x", "c++"],
            vec!["-o", OUTPUT],
        ] {
            let mut command = args();
            command.extend(tail.iter().map(|value| (*value).to_owned()));
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err(),
                "unexpectedly admitted {tail:?}"
            );
        }
        let mut command = args();
        command.retain(|arg| arg != "-nostdinc");
        assert!(
            plan_native_compile(NativeCompileRequest {
                argv: &command,
                cwd: CWD,
                env: &env(),
            })
            .is_err()
        );
    }

    #[test]
    fn refuses_ambient_paths_and_compiler_special_include_spelling() {
        for operand in [
            "../include",
            "/usr/include",
            "/__rabs/workspace-other/include",
            "=include",
            "$SYSROOT/include",
            "include//headers",
            "include/./headers",
        ] {
            let mut command = args();
            command[7] = operand.into();
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err(),
                "unexpectedly admitted {operand}"
            );
        }
        for tool in [
            "gcc",
            "/usr/bin/gcc",
            "/__rabs/toolchain/bin/ccache",
            "/__rabs/toolchain-shadow/bin/gcc",
        ] {
            let mut command = args();
            command[0] = tool.into();
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err()
            );
        }
        for destination in [
            "/__rabs/workspace/native/object.o",
            "/__rabs/out/cargo-shadow/object.o",
            "/__rabs/out/cargo/object.s",
            "/__rabs/out/cargo/../object.o",
        ] {
            let mut command = args();
            *command.last_mut().unwrap() = destination.into();
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &command,
                    cwd: CWD,
                    env: &env(),
                })
                .is_err()
            );
        }
    }

    #[test]
    fn command_line_macros_cannot_substitute_literal_attribute_names() {
        for definition in [
            "unused=external_source_symbol",
            "__aligned__=unknown",
            "visibility=unknown",
            "__printf__=custom",
            "ATTR(unused)=unused",
            "ATTR(first,format)=first",
            " unused=external_source_symbol",
            "/**/unused=external_source_symbol",
        ] {
            for joined in [false, true] {
                let mut command = args();
                if joined {
                    command.push(format!("-D{definition}"));
                } else {
                    command.extend(["-D".into(), definition.into()]);
                }
                assert!(
                    plan_native_compile(NativeCompileRequest {
                        argv: &command,
                        cwd: CWD,
                        env: &env(),
                    })
                    .is_err(),
                    "admitted attribute substitution {definition}"
                );
            }
        }
        let mut command = args();
        command.extend(["-DANSWER=42".into(), "-DADD(a,b)=((a)+(b))".into()]);
        assert!(
            plan_native_compile(NativeCompileRequest {
                argv: &command,
                cwd: CWD,
                env: &env(),
            })
            .is_ok()
        );
    }

    #[test]
    fn refuses_unbound_clock_and_environment_search_or_output_controls() {
        for epoch in [
            "",
            "-1",
            "+1",
            "1.0",
            " 1",
            "253402300800",
            "18446744073709551616",
        ] {
            let mut presented = env();
            presented[0].1 = epoch.into();
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &args(),
                    cwd: CWD,
                    env: &presented,
                })
                .is_err(),
                "unexpectedly admitted epoch {epoch:?}"
            );
        }
        assert!(
            plan_native_compile(NativeCompileRequest {
                argv: &args(),
                cwd: CWD,
                env: &[],
            })
            .is_err()
        );
        for name in [
            "CPATH",
            "C_INCLUDE_PATH",
            "CPLUS_INCLUDE_PATH",
            "COMPILER_PATH",
            "GCC_EXEC_PREFIX",
            "GCC_COMPARE_DEBUG",
            "DEPENDENCIES_OUTPUT",
            "SUNPRO_DEPENDENCIES",
            "LLVM_PROFILE_FILE",
            "CLANG_CONFIG_FILE",
            "CCC_OVERRIDE_OPTIONS",
            "CC_LOG_DIAGNOSTICS",
            "CC_LOG_DIAGNOSTICS_FILE",
            "LD_PRELOAD",
            "GLIBC_TUNABLES",
            "SOURCE_DATE_EPOCH",
        ] {
            let mut presented = env();
            presented.push((name.into(), "value".into()));
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &args(),
                    cwd: CWD,
                    env: &presented,
                })
                .is_err(),
                "unexpectedly admitted {name}"
            );
        }
        for path in [
            "",
            ":/__rabs/toolchain/bin",
            "/usr/bin",
            "/__rabs/toolchain/bin:",
            "relative/bin",
        ] {
            let mut presented = env();
            presented[2].1 = path.into();
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &args(),
                    cwd: CWD,
                    env: &presented,
                })
                .is_err()
            );
        }
    }

    #[test]
    fn cargo_loader_paths_are_preserved_and_keyed_without_authorizing_unobserved_roots() {
        let base = keyed(&planned(), &inputs(), &negatives()).unwrap();
        let mut keys = BTreeSet::new();
        for value in [
            "",
            "/__rabs/toolchain/lib",
            "/__rabs/out/cargo/debug:/__rabs/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/lib",
            "/__rabs/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/lib:/__rabs/out/cargo/debug",
        ] {
            let mut presented = env();
            presented.push(("LD_LIBRARY_PATH".into(), value.into()));
            let plan = plan_native_compile(NativeCompileRequest {
                argv: &args(),
                cwd: CWD,
                env: &presented,
            })
            .unwrap();
            assert!(plan.env.contains(&("LD_LIBRARY_PATH".into(), value.into())));
            let key = keyed(&plan, &inputs(), &negatives()).unwrap();
            assert_ne!(key.action_key, base.action_key);
            assert!(keys.insert(key.action_key.bytes));
        }
        for value in [
            ":",
            ":/__rabs/toolchain/lib",
            "/__rabs/toolchain/lib:",
            "/__rabs/out/cargo/debug::/__rabs/toolchain/lib",
            "relative/lib",
            "/usr/lib",
            "/__rabs/toolchain-shadow/lib",
            "/__rabs/out/cargo-shadow/debug",
            "/__rabs/out/cargo/debug/../lib",
        ] {
            let mut presented = env();
            presented.push(("LD_LIBRARY_PATH".into(), value.into()));
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &args(),
                    cwd: CWD,
                    env: &presented,
                })
                .is_err(),
                "admitted unclosed loader root {value:?}"
            );
        }
    }

    #[test]
    fn source_headers_macros_search_order_and_new_include_candidates_change_keys() {
        let plan = planned();
        let base = keyed(&plan, &inputs(), &negatives()).unwrap();
        assert!(is_native_compile_descriptor(&base.descriptor));
        for index in 0..2 {
            let mut changed = inputs();
            changed.inputs[index].object = ObjectId(compute(
                "rabs.native-compile.test-object.v1",
                b"new input bytes",
            ));
            assert_ne!(
                base.action_key,
                keyed(&plan, &changed, &negatives()).unwrap().action_key
            );
        }
        let mut command = args();
        command[11] = "VALUE=8".into();
        let macro_change = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert_ne!(
            base.action_key,
            keyed(&macro_change, &inputs(), &negatives())
                .unwrap()
                .action_key
        );

        let mut command = args();
        command.swap(7, 9);
        let order_change = plan_native_compile(NativeCompileRequest {
            argv: &command,
            cwd: CWD,
            env: &env(),
        })
        .unwrap();
        assert_eq!(order_change.include_roots, plan.include_roots);
        assert_ne!(
            base.action_key,
            keyed(&order_change, &inputs(), &negatives())
                .unwrap()
                .action_key
        );

        let mut appeared = inputs();
        appeared
            .inputs
            .push(file(&format!("{GENERATED}/header.h"), b"#define VALUE 11"));
        appeared
            .directory_enumerations
            .push(directory(GENERATED, &["header.h"]));
        let mut present = negatives();
        present.entries.remove(0);
        assert_ne!(
            base.action_key,
            keyed(&plan, &appeared, &present).unwrap().action_key
        );
    }

    #[test]
    fn validates_complete_inventory_instead_of_trusting_a_header_depfile() {
        let plan = planned();
        let mut corruptions = Vec::new();
        let mut changed = inputs();
        changed.inputs.pop();
        corruptions.push(changed);
        let mut changed = inputs();
        changed.directory_enumerations.pop();
        corruptions.push(changed);
        let mut changed = inputs();
        changed.directory_enumerations[0].entries.clear();
        corruptions.push(changed);
        let mut changed = inputs();
        changed.directory_enumerations[1]
            .entries
            .push(RawBytes::from("not-captured.h"));
        corruptions.push(changed);
        let mut changed = inputs();
        changed.inputs[0].file_type = InputFileType::Symlink;
        corruptions.push(changed);
        let mut changed = inputs();
        changed.inputs.push(changed.inputs[0].clone());
        corruptions.push(changed);
        let mut changed = inputs();
        changed.directory_enumerations[1]
            .entries
            .push(RawBytes::from("header.h"));
        corruptions.push(changed);
        let mut changed = inputs();
        changed.inputs.push(file(OUTPUT, b"stale output"));
        corruptions.push(changed);
        for changed in corruptions {
            assert!(keyed(&plan, &changed, &negatives()).is_err());
        }
        let mut no_absence = negatives();
        no_absence.entries.pop();
        assert!(keyed(&plan, &inputs(), &no_absence).is_err());
        let mut forged = plan.clone();
        forged.include_roots.push("/__rabs/unobserved".into());
        assert!(keyed(&forged, &inputs(), &negatives()).is_err());
    }

    #[test]
    fn retained_metadata_and_runtime_are_separately_bound_to_the_key() {
        let plan = planned();
        let key =
            |sdk: &TypedDigest, runtime: &TypedDigest, metadata: &[NativeCompileInputMetadata]| {
                native_compile_key(&plan, &inputs(), &negatives(), sdk, runtime, metadata)
            };
        let sdk = compute(DOMAIN_NATIVE_COMPILE_TOOLCHAIN, b"sdk");
        let runtime = compute("rabs.native-compile.test-runtime.v1", b"runtime");
        let metadata = metadata(&inputs());
        let base = key(&sdk, &runtime, &metadata).unwrap();
        let mut changed = metadata.clone();
        changed[0].mode = 0o600;
        assert_ne!(
            base.action_key,
            key(&sdk, &runtime, &changed).unwrap().action_key
        );
        assert_ne!(
            base.action_key,
            key(&sdk, &compute(runtime.domain, b"new runtime"), &metadata)
                .unwrap()
                .action_key
        );
        assert!(key(&compute("rabs.wrong-sdk.v1", b"sdk"), &runtime, &metadata).is_err());
        assert!(key(&sdk, &runtime, &[]).is_err());
        let mut forged = base.descriptor;
        forged.sandbox_semantic_policy = compute(
            "rabs.native-compile.isolation.v1",
            b"unverified local execution",
        );
        assert!(!is_native_compile_descriptor(&forged));
    }
}
