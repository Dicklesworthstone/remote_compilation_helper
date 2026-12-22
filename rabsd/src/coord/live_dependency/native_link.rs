//! Exact final-link caching, pluggable linker profiles, and native wrapper
//! routing (M5 / bead `remote_compilation_helper-rabs-root-4pidu.7.1`).
//!
//! Wires the four M5 foundation modules directly into `CoordLive` and `rabsd`:
//! - [`rabs_key::linker_profiles`]: content-first Wild / lld / system linker
//!   detection and preference selection without bespoke linker code;
//! - [`rabs_key::link_invocation`]: exact ordered input, `@response` file,
//!   `-T` linker script, and closed `-L`/`-l` negative search-path keying;
//! - [`rabs_cas::link_bundle`]: atomic output + stdout + stderr bundling and
//!   byte-identical hit replay (nonzero exits never bundle);
//! - [`rabs_key::native_wrappers`]: `CC`/`CXX`/`AR` wrapper injection plans
//!   preserving user tool overrides via sidecar variables.

mod control_inputs;
mod script_inputs;
mod thin_archive;

use super::*;
use rabs_cas::link_bundle::{
    BundleRefusal, LinkOutput, LinkResultBundle, StockLinkOutcome, equivalent_to_stock,
};
use rabs_key::action_key::{action_input_manifest_digest, compute_action_key};
use rabs_key::canonical::CanonicalEncoder;
use rabs_key::hit_verification::{
    descriptor_canonical_bytes, descriptor_digest as compute_descriptor_digest,
};
use rabs_key::link_invocation::{
    DriverStyle, LinkOutputClass, LinkerClosureShareability, LinkerImplicitSearchClosure,
    NormalizedLinkInvocation, ResolvedLinkerSearchItem, evaluate_linker_implicit_closure,
    parse_link,
};
use rabs_key::linker_profiles::{LinkerFamily, LinkerProfile, detect_profile};
use rabs_key::native_wrappers::{
    EnvAssignment, NativeTool, WrapperAction, decide as decide_wrapper, injection_plan,
    resolve_real_tool,
};
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::input_evidence::{INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput};
use rabs_sandbox::snapshot_capture::{SealedSourceSnapshot, capture_sealed_source_cancellable};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command, Stdio};

const MAX_LINK_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_LINK_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RESPONSE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RESPONSE_DEPTH: usize = 8;
const MAX_EXPANDED_ARGS: usize = 4096;
const LINK_BUNDLE_TRANSCRIPT_MAGIC: &[u8] = b"rabs-link-bundle-transcript-v1\0";
const LINKER_BINARY_DOMAIN: &str = "rabs.tool-binary.v1";
const LINKER_SCRIPT_DOMAIN: &str = "rabs.linker-script.v1";
const RESPONSE_FILE_DOMAIN: &str = "rabs.response-file.v1";
const LINK_ALLOWED_PREFIXES: [&str; 4] = [
    "/__rabs/workspace",
    "/__rabs/out/cargo",
    "/__rabs/cargo-home",
    "/__rabs/toolchain",
];

fn link_error(detail: impl std::fmt::Display) -> String {
    format!("native-link: {detail}")
}

/// Bind every environment value that will be presented to the linker. A
/// variable allowlist misses controls such as GNU ld's LDEMULATION/GNUTARGET
/// and driver-specific inputs. Path-valued variables also remain exact: their
/// filesystem closure is a separate obligation, not permission to omit them.
struct LinkEnvironment {
    values: Vec<(String, String)>,
    digest: TypedDigest,
}

impl LinkEnvironment {
    fn capture(env: &[(String, String)]) -> Result<Self, String> {
        let mut values = env.to_vec();
        values.sort_by(|left, right| left.0.cmp(&right.0));
        for (index, (name, value)) in values.iter().enumerate() {
            if name.is_empty()
                || name.contains(['=', '\0'])
                || value.contains('\0')
                || (index > 0 && values[index - 1].0 == *name)
            {
                // Neither malformed bindings nor diagnostics may expose an
                // environment value, including one supplied as an invalid name.
                return Err(link_error("invalid or duplicate environment binding"));
            }
        }
        let mut encoded = CanonicalEncoder::new();
        encoded.seq(&values, |encoder, (name, value)| {
            encoder.str(name).str(value);
        });
        Ok(Self {
            values,
            // The prior v1 component hashed only seven selected names. Never
            // serve those entries under the complete-environment contract.
            digest: compute("rabs.link-env.v2", &encoded.finish()),
        })
    }
}

/// Build the `CC`/`CXX`/`AR` wrapper injection plan preserving user-selected
/// tools in sidecar variables (`RCH_REAL_CC`/`CXX`/`AR`).
#[must_use]
pub fn native_wrapper_injection_env(
    user_env: &[(String, String)],
    wrapper_dir: &str,
) -> Vec<EnvAssignment> {
    injection_plan(user_env, wrapper_dir)
}

/// Resolve the real native tool binary from sidecar environment variables.
#[must_use]
pub fn resolve_native_wrapper_tool(tool: NativeTool, env: &[(String, String)]) -> String {
    resolve_real_tool(tool, env)
}

/// Decide whether a native wrapper delegates to the daemon or fails open to
/// the real tool with byte-untouched arguments.
#[must_use]
pub fn route_native_wrapper_tool(
    tool: NativeTool,
    args: &[String],
    env: &[(String, String)],
    daemon_reachable: bool,
    invocation_understood: bool,
) -> WrapperAction {
    decide_wrapper(tool, args, env, daemon_reachable, invocation_understood)
}

/// Stream-hash an arbitrary file into a `(FileSig, TypedDigest)` from the SAME
/// open file descriptor (zero TOCTOU between stat and hash) without loading
/// huge linker binaries entirely into memory.
fn hash_file_digest_with_sig(
    path: &Path,
    domain: &'static str,
) -> Result<(FileSig, TypedDigest), String> {
    let mut file = std::fs::File::open(path)
        .map_err(|err| link_error(format!("open {}: {err}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|err| link_error(format!("fstat {}: {err}", path.display())))?;
    if !meta.is_file() {
        return Err(link_error(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    let sig = FileSig::of(&meta);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| link_error(format!("read {}: {err}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let after = file
        .metadata()
        .map_err(|err| link_error(format!("fstat {}: {err}", path.display())))?;
    if FileSig::of(&after) != sig {
        return Err(link_error(format!(
            "file changed while hashing: {}",
            path.display()
        )));
    }
    let out: [u8; 32] = hasher.finalize().into();
    Ok((
        sig,
        TypedDigest {
            algorithm: rabs_protocol::result_identity::DigestAlgorithm::Sha256V1,
            domain,
            bytes: out,
        },
    ))
}

fn is_cc_driver_name(program: &str) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    // Distribution alternatives commonly resolve `cc` to a target-prefixed,
    // versioned binary such as x86_64-linux-gnu-gcc-14. Keep recognizing the
    // driver after canonicalization so its selected linker is also hashed.
    let base = base
        .rsplit_once('-')
        .filter(|(_, version)| {
            version.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        })
        .map_or(base, |(name, _)| name);
    matches!(base, "cc" | "c++" | "gcc" | "g++" | "clang" | "clang++")
        || base.starts_with("gcc-")
        || base.starts_with("g++-")
        || base.starts_with("clang-")
        || base.starts_with("clang++-")
        || base.ends_with("-cc")
        || base.ends_with("-c++")
        || base.ends_with("-gcc")
        || base.ends_with("-g++")
        || base.ends_with("-clang")
        || base.ends_with("-clang++")
}

/// These raw driver selectors can change the executable performing the link,
/// but are not represented by the supported GNU driver's linker query.
fn unmodeled_driver_tool_selector(arg: &str) -> bool {
    let option = arg.split_once('=').map_or(arg, |(option, _)| option);
    arg.starts_with("-B")
        || matches!(
            option,
            "--ld-path"
                | "--gcc-toolchain"
                | "-gcc-toolchain"
                | "--gcc-install-dir"
                | "-gcc-install-dir"
                | "-target"
                | "--target"
                | "-arch"
                | "-wrapper"
                | "--wrapper"
        )
}

fn forwarded_tool_selector(arg: &str) -> bool {
    arg.starts_with("-plugin") || arg.starts_with("--plugin") || arg.starts_with("-fuse-ld")
}

fn driver_linker_selector(args: &[String]) -> Result<(Option<String>, Vec<String>), String> {
    let mut fuse_ld = None;
    let mut probe_args = Vec::new();
    let mut forwarded = false;
    for arg in args {
        if forwarded {
            forwarded = false;
            if forwarded_tool_selector(arg) {
                return Err(link_error("unmodeled forwarded linker tool selector"));
            }
            continue;
        }
        if arg == "-Xlinker" {
            forwarded = true;
            continue;
        }
        if let Some(flags) = arg.strip_prefix("-Wl,") {
            if flags.split(',').any(forwarded_tool_selector) {
                return Err(link_error("unmodeled forwarded linker tool selector"));
            }
            continue;
        }
        if unmodeled_driver_tool_selector(arg) {
            return Err(link_error("unmodeled compiler-driver tool selector"));
        }
        if let Some(ld) = arg.strip_prefix("-fuse-ld=") {
            if ld.is_empty() || (ld.contains('/') && !Path::new(ld).is_absolute()) {
                return Err(link_error(
                    "unmodeled relative compiler-driver linker selector",
                ));
            }
            // The last raw selector wins; a forwarded linker operand does not
            // select a driver tool. -Wl,... is likewise left untouched.
            fuse_ld = Some(ld.to_owned());
            probe_args.push(arg.clone());
        } else if arg.starts_with("-m")
            || arg.starts_with("-flto=")
            || matches!(
                arg.as_str(),
                "-fuse-linker-plugin"
                    | "-fno-use-linker-plugin"
                    | "-flto"
                    | "-fno-lto"
                    | "-r"
                    | "-shared"
                    | "-static"
                    | "-pie"
                    | "-no-pie"
                    | "-static-pie"
                    | "-nostdlib"
                    | "-nodefaultlibs"
                    | "-nostartfiles"
            )
        {
            // Preserve machine/multilib, link-mode and plugin choices in the
            // diagnostic. No user input or output pathname is passed to it.
            probe_args.push(arg.clone());
        }
    }
    Ok((fuse_ld, probe_args))
}

fn supported_gnu_driver_banner(banner: &str) -> bool {
    // GCC prints its invoked alias, so its basename is not an implementation
    // identifier. Require its actual GNU copyright notice and reject Clang's
    // banner even through cc/gcc aliases. Unknown/localized banners decline
    // caching rather than inheriting unproved GNU lookup semantics.
    banner.contains("Free Software Foundation, Inc.")
        && !banner.to_ascii_lowercase().contains("clang")
}

fn require_supported_gnu_driver(
    driver: &Path,
    env: &[(String, String)],
    cwd: &Path,
) -> Result<(), String> {
    let out = Command::new(driver)
        .arg("--version")
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| link_error("cannot identify compiler driver for linker lookup"))?;
    if out.status.success()
        && std::str::from_utf8(&out.stdout).is_ok_and(supported_gnu_driver_banner)
    {
        Ok(())
    } else {
        // Clang's -print-prog-name is a named program lookup, not necessarily
        // its actual default/target/config-selected linker. An absolute fuse
        // option is also insufficient when a config supplies --ld-path.
        Err(link_error(
            "unsupported compiler-driver linker lookup; execute locally",
        ))
    }
}

struct ResolvedDriverLinkTools {
    linker_route: PathBuf,
    collect2_route: PathBuf,
    version_line: String,
}

struct LinkToolWitness {
    route: PathBuf,
    canonical: PathBuf,
    sig: FileSig,
}

/// Observe collect2's actual linker selection. A named `ld` query misses
/// real-ld, collect-ld, configured defaults, and plugin-specific precedence.
fn resolve_driver_link_tools(
    driver: &Path,
    probe_args: &[String],
    env: &[(String, String)],
    cwd: &Path,
) -> Result<ResolvedDriverLinkTools, String> {
    if [driver, cwd].iter().any(|path| {
        path.as_os_str()
            .as_bytes()
            .iter()
            .any(|byte| matches!(*byte, b'\r' | b'\n' | b'\0'))
    }) || probe_args
        .iter()
        .any(|arg| arg.contains(['\r', '\n', '\0']))
        || env.iter().any(|(name, value)| {
            matches!(name.as_str(), "PATH" | "COMPILER_PATH" | "GCC_EXEC_PREFIX")
                && value.contains(['\r', '\n', '\0'])
        })
    {
        return Err(link_error(
            "control character in compiler tool lookup context",
        ));
    }
    let out = Command::new(driver)
        .args(probe_args)
        .arg("-print-prog-name=collect2")
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| link_error("cannot query driver-selected collect2"))?;
    if !out.status.success() {
        return Err(link_error("driver-selected collect2 query failed"));
    }
    let output = std::str::from_utf8(&out.stdout)
        .map_err(|_| link_error("non-UTF-8 driver-selected collect2"))?;
    // Remove only the Unix record terminator. Trimming whitespace or CR can
    // silently turn one executable's filename into a different lookup route.
    let line = output.strip_suffix('\n').unwrap_or(output);
    if line.is_empty()
        || line
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '\'' | '"' | '\\'))
    {
        // GCC's verbose helper command is unquoted. Its path therefore needs
        // this narrower boundary; the whole-line ld marker preserves spaces.
        return Err(link_error("ambiguous driver-selected collect2 route"));
    }
    let collect2_route = resolve_executable(Path::new(line), env, cwd)?;
    let helper_prefix = format!(" {line} ");
    let diagnostic = Command::new(driver)
        .args(probe_args)
        .args(["-v", "-Wl,-debug,--version"])
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| link_error("cannot observe driver-selected linker"))?;
    if !diagnostic.status.success() {
        return Err(link_error("driver linker diagnostic failed"));
    }
    let trace = std::str::from_utf8(&diagnostic.stderr)
        .map_err(|_| link_error("non-UTF-8 driver linker diagnostic"))?;
    if trace
        .split('\n')
        .filter(|line| line.starts_with(&helper_prefix))
        .count()
        != 1
    {
        return Err(link_error("unwitnessed driver-selected collect2 command"));
    }
    let mut selected = None;
    for line in trace.split('\n') {
        if line.starts_with("ld_file_name") {
            let route = line
                .strip_prefix("ld_file_name        = ")
                .filter(|route| !route.is_empty() && !route.chars().any(char::is_control))
                .ok_or_else(|| link_error("ambiguous driver-selected linker record"))?;
            if selected.replace(route).is_some() {
                return Err(link_error("duplicate driver-selected linker record"));
            }
        }
    }
    let selected = selected.ok_or_else(|| link_error("missing driver-selected linker record"))?;
    let linker_prefix = format!("{selected} ");
    if trace
        .split('\n')
        .filter(|line| line.starts_with(&linker_prefix))
        .count()
        != 1
    {
        return Err(link_error("unwitnessed driver-selected linker command"));
    }
    let linker_route = resolve_executable(Path::new(selected), env, cwd)?;
    let version = std::str::from_utf8(&diagnostic.stdout)
        .map_err(|_| link_error("non-UTF-8 selected linker version"))?;
    let version_line = version
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| link_error("missing selected linker version"))?
        .trim()
        .to_owned();
    Ok(ResolvedDriverLinkTools {
        linker_route,
        collect2_route,
        version_line,
    })
}

/// Returns `true` if a positional path names a raw source or assembly file
/// that would trigger preprocessing/compilation inside a `cc` driver link
/// command (bypassing native header closure capture).
fn is_compilable_source_path(path: &str) -> bool {
    let ext = Path::new(path).extension().and_then(|e| e.to_str());
    matches!(
        ext,
        Some(
            "c" | "cc"
                | "cpp"
                | "cxx"
                | "c++"
                | "cp"
                | "C"
                | "i"
                | "ii"
                | "s"
                | "S"
                | "sx"
                | "m"
                | "mm"
                | "mi"
                | "mii"
                | "rs"
        )
    )
}

struct ProbedLinker {
    profile: LinkerProfile,
    driver_style: DriverStyle,
    driver_sig: FileSig,
    underlying_linker: Option<(PathBuf, FileSig)>,
    underlying_linker_route: Option<PathBuf>,
    collect2: Option<LinkToolWitness>,
    driver_probe_args: Vec<String>,
}

fn probe_linker_profile_with_env(
    program: &str,
    linker_path: &Path,
    args: &[String],
    env: &[(String, String)],
    cwd: &Path,
) -> Result<ProbedLinker, String> {
    let canonical = std::fs::canonicalize(linker_path)
        .map_err(|err| link_error(format!("resolve linker {}: {err}", linker_path.display())))?;
    let driver_style = if is_cc_driver_name(program)
        || is_cc_driver_name(&linker_path.to_string_lossy())
        || is_cc_driver_name(&canonical.to_string_lossy())
    {
        DriverStyle::CcDriver
    } else {
        DriverStyle::DirectLinker
    };
    let (fuse_ld, driver_probe_args) = if driver_style == DriverStyle::CcDriver {
        driver_linker_selector(args)?
    } else {
        (None, Vec::new())
    };
    let (driver_sig, driver_digest) = hash_file_digest_with_sig(&canonical, LINKER_BINARY_DOMAIN)?;

    let mut version_line = String::new();
    let mut underlying_linker: Option<(PathBuf, FileSig)> = None;
    let mut underlying_linker_route = None;
    let mut collect2 = None;
    let mut binary_digest = driver_digest.clone();

    if driver_style == DriverStyle::CcDriver {
        require_supported_gnu_driver(linker_path, env, cwd)?;
        let resolved = resolve_driver_link_tools(linker_path, &driver_probe_args, env, cwd)?;
        let ld_path = resolved.linker_route;
        let ld_canon = std::fs::canonicalize(&ld_path)
            .map_err(|_| link_error("cannot canonicalize driver-selected linker"))?;
        if ld_canon == canonical {
            return Err(link_error("driver-selected linker resolves to the driver"));
        }
        let (ld_sig, ld_digest) = hash_file_digest_with_sig(&ld_canon, LINKER_BINARY_DOMAIN)?;
        let helper_canon = std::fs::canonicalize(&resolved.collect2_route)
            .map_err(|_| link_error("cannot canonicalize driver-selected collect2"))?;
        let (helper_sig, helper_digest) =
            hash_file_digest_with_sig(&helper_canon, LINKER_BINARY_DOMAIN)?;
        let mut enc = CanonicalEncoder::new();
        enc.str(driver_digest.domain)
            .bytes(&driver_digest.bytes)
            .str(helper_digest.domain)
            .bytes(&helper_digest.bytes)
            .str(ld_digest.domain)
            .bytes(&ld_digest.bytes);
        binary_digest = compute(LINKER_BINARY_DOMAIN, &enc.finish());
        underlying_linker = Some((ld_canon, ld_sig));
        underlying_linker_route = Some(ld_path);
        collect2 = Some(LinkToolWitness {
            route: resolved.collect2_route,
            canonical: helper_canon,
            sig: helper_sig,
        });
        version_line = resolved.version_line;
    }
    if version_line.is_empty() {
        let out = Command::new(linker_path)
            .arg("--version")
            .current_dir(cwd)
            .env_clear()
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                link_error(format!(
                    "probe --version for {}: {err}",
                    canonical.display()
                ))
            })?;
        let text = if !out.stdout.is_empty() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        version_line = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("unknown-linker")
            .trim()
            .to_owned();
    }
    if let Some(ld) = &fuse_ld {
        version_line = format!("{version_line} [fuse-ld={ld}]");
    }
    Ok(ProbedLinker {
        profile: detect_profile(&version_line, binary_digest),
        driver_style,
        driver_sig,
        underlying_linker,
        underlying_linker_route,
        collect2,
        driver_probe_args,
    })
}

/// Probe a real linker (or compiler driver acting as linker) for its
/// content-first [`LinkerProfile`] (`Wild`, `Lld`, or `System`).
///
/// # Errors
/// Returns a descriptive error if the binary cannot be hashed or probed.
pub fn probe_linker_profile(
    linker_path: &Path,
    fuse_ld: Option<&str>,
) -> Result<LinkerProfile, String> {
    let env = [
        (
            "PATH".to_owned(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        ),
        ("LC_ALL".to_owned(), "C".to_owned()),
    ];
    let cwd = std::env::current_dir()
        .map_err(|err| link_error(format!("probe working directory: {err}")))?;
    let args = fuse_ld
        .map(|ld| format!("-fuse-ld={ld}"))
        .into_iter()
        .collect::<Vec<_>>();
    probe_linker_profile_with_env(
        &linker_path.to_string_lossy(),
        linker_path,
        &args,
        &env,
        &cwd,
    )
    .map(|p| p.profile)
}

/// Choose the highest-priority pluggable linker from `candidates` using
/// [`LinkerFamily::PREFERENCE`] (`Wild` > `Lld` > `System`), without bespoke
/// linker logic.
#[must_use]
pub fn select_preferred_linker(candidates: &[PathBuf]) -> Option<(PathBuf, LinkerProfile)> {
    let mut probed = Vec::new();
    for candidate in candidates {
        if let Ok(profile) = probe_linker_profile(candidate, None) {
            probed.push((candidate.clone(), profile));
        }
    }
    for family in LinkerFamily::PREFERENCE {
        if let Some(found) = probed.iter().find(|(_, p)| p.family == family) {
            return Some(found.clone());
        }
    }
    probed.into_iter().next()
}

/// Tokenize a GNU/LLVM `@response` file preserving single/double quotes and
/// backslash escapes.
fn tokenize_response_file(text: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                        in_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                other => {
                    current.push(other);
                    in_token = true;
                }
            },
        }
    }
    if quote.is_some() {
        return Err(link_error("unterminated quote in @response file"));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn canonicalize_under_root(
    physical: &Path,
    workspace_root: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
) -> Result<(String, Option<PathBuf>), String> {
    if let Some(paths) = canonical_paths {
        // When invoked inside a canonical Cargo namespace, paths may already
        // be `/__rabs/...` virtual paths. Lexically normalize first so `..`
        // cannot smuggle past prefix checks or fragment cache keys.
        if let Some(s) = physical.to_str()
            && s.starts_with("/__rabs/")
        {
            let norm = lexical_normalize(physical);
            let norm_str = norm
                .to_str()
                .ok_or_else(|| link_error("non-UTF-8 canonical link path"))?;
            let resolved = paths.physical(&norm)?;
            return Ok((norm_str.to_owned(), Some(resolved)));
        }
    }
    let abs = if physical.is_absolute() {
        physical.to_path_buf()
    } else {
        workspace_root.join(physical)
    };
    // Lexical normalization for non-existent paths (e.g. negative search misses)
    // and real canonicalization for existing files/directories.
    let resolved = std::fs::canonicalize(&abs).unwrap_or_else(|_| lexical_normalize(&abs));
    let root_canon =
        std::fs::canonicalize(workspace_root).unwrap_or_else(|_| lexical_normalize(workspace_root));
    if let Ok(rel) = resolved.strip_prefix(&root_canon) {
        let rel_str = rel
            .to_str()
            .ok_or_else(|| link_error("non-UTF-8 link input path"))?;
        let virtual_path = if rel_str.is_empty() {
            "/__rabs/workspace".to_owned()
        } else {
            format!("/__rabs/workspace/{rel_str}")
        };
        Ok((virtual_path, Some(resolved)))
    } else {
        let outside = resolved
            .to_str()
            .ok_or_else(|| link_error("non-UTF-8 host path"))?
            .to_owned();
        Ok((outside, Some(resolved)))
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Request parameters for preparing an exact final-link action.
#[derive(Debug, Clone)]
pub struct NativeLinkRequest<'a> {
    /// Complete argv including `argv[0]` (real linker or cc driver path).
    pub argv: &'a [String],
    /// Working directory of the link invocation.
    pub cwd: &'a str,
    /// Complete environment variables of the link invocation.
    pub env: &'a [(String, String)],
    /// Optional canonical Cargo operation path projection.
    pub canonical_paths: Option<Arc<canonical::CanonicalPaths>>,
}

/// Prepared exact final-link action with verified content-addressed inputs,
/// linker profile, closed search-path closure, and sealed snapshot.
pub struct PreparedNativeLink {
    /// Final 12-slot canonical action descriptor (`ActionClass::FinalLink`).
    pub descriptor: ActionDescriptor,
    /// Canonical `ActionKey`.
    pub action_key: TypedDigest,
    /// Canonical `DescriptorDigest`.
    pub descriptor_digest: TypedDigest,
    /// Content-first probed linker profile (`Wild` / `Lld` / `System`).
    pub linker_profile: LinkerProfile,
    /// Normalized link invocation from `rabs_key::link_invocation::parse_link`.
    pub normalized: NormalizedLinkInvocation,
    /// Closed implicit linker search closure (libraries, scripts, response files,
    /// search dirs, negative missed paths).
    pub implicit_closure: LinkerImplicitSearchClosure,
    /// Original invocation environment (returned to `rabs-wrap` on `Execute`).
    pub env: Vec<(String, String)>,
    /// Physical linker binary path (revalidated in `verify_unchanged`).
    pub physical_linker: PathBuf,
    /// Linker binary file signature at key time.
    linker_sig: FileSig,
    /// Original program and selected route before resolving symlinks. Lookup
    /// precedence and alias targets must still agree before install.
    linker_program: PathBuf,
    linker_route: PathBuf,
    linker_cwd: PathBuf,
    collect2: Option<LinkToolWitness>,
    driver_probe_args: Vec<String>,
    /// Optional resolved underlying linker binary (`ld`/`ld.lld`/`ld.wild`)
    /// when invoked through a compiler driver (`cc`/`clang`/`gcc`).
    underlying_linker: Option<(PathBuf, FileSig)>,
    underlying_linker_route: Option<PathBuf>,
    /// Physical output path.
    pub physical_output: PathBuf,
    /// Physical output parent directory.
    pub physical_output_dir: PathBuf,
    /// Logical output filename (placement-independent basename).
    pub output_name: String,
    /// Complete positive input manifest matching `descriptor.action_inputs`.
    inputs: ActionInputManifest,
    /// Sealed snapshot of every positive input file for `ActionSubmission`.
    snapshot: Arc<SealedSourceSnapshot>,
    /// Snapshot root mappings (`("workspace", "/__rabs/workspace")`).
    mappings: Vec<(String, String)>,
    /// Input file generation witnesses revalidated before install.
    input_generations: Vec<(PathBuf, FileSig)>,
    /// Original lookup routes for symbol-only and symbol-selection inputs.
    /// Resolving an alias once must not hide a later route change.
    control_input_routes: Vec<(PathBuf, PathBuf)>,
    /// Original lookup routes for thin archives, their external members and
    /// the response files or scripts that discover them.
    /// Their meaning must not change through a newly introduced symlink.
    thin_input_routes: Vec<(PathBuf, PathBuf)>,
    /// Negative search paths that MUST remain absent before install.
    negative_physical_paths: Vec<PathBuf>,
    /// Staging tempdir holding the sealed snapshot backing tree.
    _staging: tempfile::TempDir,
}

impl std::fmt::Debug for PreparedNativeLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedNativeLink")
            .field("action_key", &digest_key(&self.action_key))
            .field("linker_family", &self.linker_profile.family)
            .field("output_class", &self.normalized.output_class)
            .field("output_name", &self.output_name)
            .finish_non_exhaustive()
    }
}

impl PreparedNativeLink {
    /// Prepare and validate an exact final-link invocation using
    /// `rabs_key::linker_profiles` and `rabs_key::link_invocation`.
    ///
    /// # Errors
    /// Returns a human-readable refusal reason if the invocation is not a
    /// closed, cacheable final link (missing `-o`, compile-only `-c`/`-S`/`-E`,
    /// uncontrolled `-L` host search directory, missing input/script, etc.).
    pub fn prepare(req: NativeLinkRequest<'_>) -> Result<Self, String> {
        let tool = req
            .argv
            .first()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| link_error("empty linker argv"))?;
        let raw_args = &req.argv[1..];
        if raw_args.is_empty() {
            return Err(link_error("linker argv has no arguments"));
        }
        let LinkEnvironment {
            values: env,
            digest: environment,
        } = LinkEnvironment::capture(req.env)?;
        // Refuse compile-only or preprocess-only cc invocations so they never
        // alias as links.
        if raw_args
            .iter()
            .any(|a| matches!(a.as_str(), "-c" | "-S" | "-E" | "-M" | "-MM"))
        {
            return Err(link_error("invocation is not a link step (-c/-S/-E/-M)"));
        }

        let workspace_root = if let Some(paths) = &req.canonical_paths {
            paths.physical(Path::new(req.cwd))?
        } else {
            PathBuf::from(req.cwd)
        };
        let workspace_canon = std::fs::canonicalize(&workspace_root).map_err(|err| {
            link_error(format!("resolve cwd {}: {err}", workspace_root.display()))
        })?;

        let linker_program = if let Some(paths) = &req.canonical_paths {
            let expected = paths
                .native_link_tool()
                .ok_or_else(|| link_error("native linker was not selected by the operation"))?;
            if tool != expected {
                return Err(link_error(
                    "native linker differs from the operation's selected captured linker",
                ));
            }
            paths.physical(Path::new(tool))?
        } else {
            PathBuf::from(tool)
        };
        let linker_route = resolve_executable(&linker_program, &env, &workspace_canon)?;
        let physical_linker = std::fs::canonicalize(&linker_route).map_err(|err| {
            link_error(format!(
                "canonicalize linker {}: {err}",
                linker_route.display()
            ))
        })?;

        // 1. Expand `@response` files recursively, recording every response
        //    file's canonical path & content digest in the implicit closure.
        let mut closure = LinkerImplicitSearchClosure::default();
        let mut response_inputs: Vec<(String, PathBuf, FileSig, Vec<u8>)> = Vec::new();
        let mut response_input_routes = Vec::new();
        let mut expanded = Vec::new();
        let mut visited_rsp = BTreeSet::new();
        expand_response_args(
            raw_args,
            &workspace_canon,
            req.canonical_paths.as_deref(),
            0,
            &mut visited_rsp,
            &mut closure.response_files,
            &mut response_inputs,
            &mut response_input_routes,
            &mut expanded,
        )?;
        // Also refuse compile-only or preprocess-only flags hidden inside `@response` files.
        if expanded
            .iter()
            .any(|a| matches!(a.as_str(), "-c" | "-S" | "-E" | "-M" | "-MM"))
        {
            return Err(link_error(
                "expanded invocation is not a link step (-c/-S/-E/-M)",
            ));
        }

        // 2. Detect driver style & optional `-fuse-ld=...`, then probe the
        //    real linker binary (and underlying `ld`/`lld`/`wild` for CC drivers)
        //    using its exact environment with zero TOCTOU between stat & hash.
        let probed =
            probe_linker_profile_with_env(tool, &linker_route, &expanded, &env, &workspace_canon)?;
        let style = probed.driver_style;
        let linker_profile = probed.profile;
        let linker_sig = probed.driver_sig;
        let underlying_linker = probed.underlying_linker;
        let underlying_linker_route = probed.underlying_linker_route;
        let collect2 = probed.collect2;
        let driver_probe_args = probed.driver_probe_args;

        // 3. First pass: normalize driver flags (`-Wl,...`, `-Xlinker`, `-o`,
        //    `-T`, `-L`, `-l`, two-token flags, positional object/archive files)
        //    and collect ordered `-L` directories before resolving `-l<name>`.
        let mut output_arg: Option<String> = None;
        let mut search_dirs_phys: Vec<LinkSearchDirectory> = Vec::new();
        // Record `(lib_name, static_mode_at_position)` so mixed `-Bstatic -lfoo -Bdynamic -lbar`
        // resolves each library under the exact linkage mode active at its argv position!
        let mut named_libs: Vec<(String, bool)> = Vec::new();
        let mut static_mode = false;
        let mut search_mode_stack = Vec::new();
        let mut parse_tokens: Vec<String> = Vec::new();
        let mut file_map: BTreeMap<String, (PathBuf, FileSig, ObjectId, Vec<u8>)> = BTreeMap::new();
        let mut script_map: BTreeMap<String, (PathBuf, FileSig, TypedDigest, Vec<u8>)> =
            BTreeMap::new();
        let mut script_roots = Vec::new();
        let mut script_input_routes = response_input_routes;
        let mut thin_input_routes = Vec::new();
        let mut control_input_routes = Vec::new();

        // Flatten `-Wl,a,b,c` and `-Xlinker <arg>` when invoked via a cc driver.
        let mut flat_args: Vec<String> = Vec::with_capacity(expanded.len());
        let mut exp_i = 0;
        while exp_i < expanded.len() {
            let arg = expanded[exp_i].as_str();
            if style == DriverStyle::CcDriver
                && let Some(wl) = arg.strip_prefix("-Wl,")
            {
                for part in wl.split(',') {
                    if !part.is_empty() {
                        flat_args.push(part.to_owned());
                    }
                }
                exp_i += 1;
            } else if style == DriverStyle::CcDriver && arg == "-Xlinker" {
                let next = expanded
                    .get(exp_i + 1)
                    .ok_or_else(|| link_error("-Xlinker requires a following argument"))?;
                flat_args.push(next.clone());
                exp_i += 2;
            } else {
                flat_args.push(arg.to_owned());
                exp_i += 1;
            }
        }

        let mut i = 0;
        while i < flat_args.len() {
            let arg = flat_args[i].as_str();
            if let Some(input) = control_inputs::parse(&flat_args, i).map_err(link_error)? {
                if !linker_profile.version_line.starts_with("GNU ld ") {
                    return Err(link_error(
                        "symbol control-file closure requires GNU ld semantics",
                    ));
                }
                let vpath = register_linker_control_input(
                    input,
                    &workspace_canon,
                    req.canonical_paths.as_deref(),
                    &mut file_map,
                    &mut closure,
                    &mut control_input_routes,
                )?;
                parse_tokens.push(format!("{}={vpath}", input.kind.flag()));
                i += input.consumed;
                continue;
            }
            match arg {
                "-o" => {
                    let next = flat_args
                        .get(i + 1)
                        .ok_or_else(|| link_error("-o requires an output path"))?;
                    output_arg = Some(next.clone());
                    parse_tokens.push("-o".to_owned());
                    parse_tokens.push(next.clone());
                    i += 2;
                }
                _ if arg.starts_with("-o") && arg.len() > 2 => {
                    let out = &arg[2..];
                    output_arg = Some(out.to_owned());
                    parse_tokens.push("-o".to_owned());
                    parse_tokens.push(out.to_owned());
                    i += 1;
                }
                "-T" | "--script" => {
                    let script = flat_args
                        .get(i + 1)
                        .ok_or_else(|| link_error("-T/--script requires a script path"))?;
                    let vpath = register_linker_script(
                        script,
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    script_roots.push(LinkerScriptRoot {
                        path: vpath.clone(),
                        input_directory: None,
                        include_directories: Some(search_dirs_phys.len()),
                    });
                    parse_tokens.push("-T".to_owned());
                    parse_tokens.push(vpath);
                    i += 2;
                }
                _ if arg.starts_with("-T") && arg.len() > 2 => {
                    let vpath = register_linker_script(
                        &arg[2..],
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    script_roots.push(LinkerScriptRoot {
                        path: vpath.clone(),
                        input_directory: None,
                        include_directories: Some(search_dirs_phys.len()),
                    });
                    parse_tokens.push("-T".to_owned());
                    parse_tokens.push(vpath);
                    i += 1;
                }
                _ if arg.starts_with("--script=") => {
                    let vpath = register_linker_script(
                        &arg["--script=".len()..],
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    script_roots.push(LinkerScriptRoot {
                        path: vpath.clone(),
                        input_directory: None,
                        include_directories: Some(search_dirs_phys.len()),
                    });
                    parse_tokens.push("-T".to_owned());
                    parse_tokens.push(vpath);
                    i += 1;
                }
                "--version-script" | "--dynamic-list" => {
                    let script = flat_args
                        .get(i + 1)
                        .ok_or_else(|| link_error(format!("{arg} requires a file path")))?;
                    let vpath = register_linker_script(
                        script,
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    parse_tokens.push(format!("{arg}={vpath}"));
                    i += 2;
                }
                _ if arg.starts_with("--version-script=") => {
                    let vpath = register_linker_script(
                        &arg["--version-script=".len()..],
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    parse_tokens.push(format!("--version-script={vpath}"));
                    i += 1;
                }
                _ if arg.starts_with("--dynamic-list=") => {
                    let vpath = register_linker_script(
                        &arg["--dynamic-list=".len()..],
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut script_map,
                        &mut closure.implicit_linker_scripts,
                        &mut script_input_routes,
                    )?;
                    parse_tokens.push(format!("--dynamic-list={vpath}"));
                    i += 1;
                }
                "-plugin" | "--plugin" => {
                    let plugin = flat_args
                        .get(i + 1)
                        .ok_or_else(|| link_error(format!("{arg} requires a plugin path")))?;
                    let (vpath, phys) = canonicalize_under_root(
                        Path::new(plugin),
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                    )?;
                    let phys = phys.ok_or_else(|| link_error("missing physical plugin path"))?;
                    let (sig, bytes) =
                        read_stable(&phys, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
                    let obj = ObjectId(object_id(&bytes)?);
                    closure.linker_plugins.push((vpath.clone(), obj.clone()));
                    file_map
                        .entry(vpath.clone())
                        .or_insert((phys, sig, obj, bytes));
                    parse_tokens.push(format!("-plugin={vpath}"));
                    i += 2;
                }
                _ if arg.starts_with("-plugin=") || arg.starts_with("--plugin=") => {
                    let plugin = arg
                        .strip_prefix("-plugin=")
                        .or_else(|| arg.strip_prefix("--plugin="))
                        .unwrap_or("");
                    let (vpath, phys) = canonicalize_under_root(
                        Path::new(plugin),
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                    )?;
                    let phys = phys.ok_or_else(|| link_error("missing physical plugin path"))?;
                    let (sig, bytes) =
                        read_stable(&phys, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
                    let obj = ObjectId(object_id(&bytes)?);
                    closure.linker_plugins.push((vpath.clone(), obj.clone()));
                    file_map
                        .entry(vpath.clone())
                        .or_insert((phys, sig, obj, bytes));
                    parse_tokens.push(format!("-plugin={vpath}"));
                    i += 1;
                }
                "-Map" | "--dependency-file" | "--reproduce" | "-save-temps" | "-gsplit-dwarf"
                | "-MF" | "-MD" | "-MMD" => {
                    return Err(link_error(format!(
                        "{arg} emits an undeclared secondary output; falling open to local linker"
                    )));
                }
                _ if arg.starts_with("-Map=")
                    || arg.starts_with("--Map=")
                    || arg.starts_with("--dependency-file=")
                    || arg.starts_with("--reproduce=")
                    || arg.starts_with("-save-temps=") =>
                {
                    return Err(link_error(format!(
                        "{arg} emits an undeclared secondary output; falling open to local linker"
                    )));
                }
                "--sysroot" | "-isysroot" | "-B" | "-specs" | "--specs" => {
                    return Err(link_error(format!(
                        "{arg} alters uncontrolled linker search/spec roots; falling open to local linker"
                    )));
                }
                _ if arg.starts_with("--sysroot=")
                    || arg.starts_with("-isysroot=")
                    || arg.starts_with("-B/")
                    || arg.starts_with("-B.")
                    || arg.starts_with("-specs=")
                    || arg.starts_with("--specs=") =>
                {
                    return Err(link_error(format!(
                        "{arg} alters uncontrolled linker search/spec roots; falling open to local linker"
                    )));
                }
                "-L" | "--library-path" => {
                    let dir = flat_args
                        .get(i + 1)
                        .filter(|directory| !directory.is_empty())
                        .ok_or_else(|| link_error("library path requires a directory"))?;
                    let (vdir, pdir) = register_search_dir(
                        dir,
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut closure.search_directories,
                        &mut search_dirs_phys,
                    )?;
                    let _ = pdir;
                    parse_tokens.push(format!("-L{vdir}"));
                    i += 2;
                }
                _ if arg.starts_with("--library-path=") => {
                    let directory = &arg["--library-path=".len()..];
                    if directory.is_empty() {
                        return Err(link_error("library path requires a directory"));
                    }
                    let (vdir, _) = register_search_dir(
                        directory,
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut closure.search_directories,
                        &mut search_dirs_phys,
                    )?;
                    parse_tokens.push(format!("-L{vdir}"));
                    i += 1;
                }
                _ if arg.starts_with("-L") && arg.len() > 2 => {
                    let (vdir, _) = register_search_dir(
                        &arg[2..],
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut closure.search_directories,
                        &mut search_dirs_phys,
                    )?;
                    parse_tokens.push(format!("-L{vdir}"));
                    i += 1;
                }
                "-l" | "--library" => {
                    let lib = flat_args
                        .get(i + 1)
                        .filter(|library| !library.is_empty())
                        .ok_or_else(|| link_error("library option requires a name"))?;
                    named_libs.push((lib.clone(), static_mode));
                    parse_tokens.push(format!("-l{lib}"));
                    i += 2;
                }
                _ if arg.starts_with("--library=") => {
                    let library = &arg["--library=".len()..];
                    if library.is_empty() {
                        return Err(link_error("library option requires a name"));
                    }
                    named_libs.push((library.to_owned(), static_mode));
                    parse_tokens.push(format!("-l{library}"));
                    i += 1;
                }
                "-library" | "-library-path" => {
                    return Err(link_error(
                        "use the complete --library/--library-path option spelling",
                    ));
                }
                _ if arg.starts_with("-library=") || arg.starts_with("-library-path=") => {
                    return Err(link_error(
                        "use the complete --library/--library-path option spelling",
                    ));
                }
                _ if arg.starts_with('-') && {
                    let name = arg.strip_prefix("--").unwrap_or(&arg[1..]);
                    let name = name.split('=').next().unwrap_or("");
                    let matches = ["library", "library-path"]
                        .iter()
                        .filter(|option| option.starts_with(name) && **option != name)
                        .count();
                    matches > 0
                } =>
                {
                    return Err(link_error(
                        "abbreviated library options require their complete spelling",
                    ));
                }
                _ if arg.starts_with("-l") && arg.len() > 2 => {
                    named_libs.push((arg[2..].to_owned(), static_mode));
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                "--push-state" | "-push-state" => {
                    search_mode_stack.push(static_mode);
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                "--pop-state" | "-pop-state" => {
                    static_mode = search_mode_stack
                        .pop()
                        .ok_or_else(|| link_error("--pop-state without matching --push-state"))?;
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                "-static" | "--static" | "-Bstatic" | "--Bstatic" | "-dn" | "--dn"
                | "-non_shared" | "--non_shared" | "-n" | "-N" | "-nmagic" | "--nmagic"
                | "--omagic" | "-aarchive" => {
                    static_mode = true;
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                "-Bdynamic" | "--Bdynamic" | "-dy" | "--dy" | "-call_shared" | "--call_shared"
                | "-ashared" | "-adefault" => {
                    static_mode = false;
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                "-a" => {
                    let mode = flat_args
                        .get(i + 1)
                        .ok_or_else(|| link_error("-a requires archive, shared, or default"))?;
                    static_mode = match mode.as_str() {
                        "archive" => true,
                        "shared" | "default" => false,
                        _ => return Err(link_error(format!("unsupported -a search mode {mode}"))),
                    };
                    parse_tokens.push(format!("-a{mode}"));
                    i += 2;
                }
                // Two-token value flags: normalize into one `-flag=val` token
                // so `parse_link` never mistakes the flag operand for an input file.
                "-z" | "-m" | "-u" | "-e" | "-soname" | "-h" | "-rpath" | "-rpath-link"
                | "--entry" | "--dynamic-linker" | "--soname" | "--defsym" | "--wrap"
                | "-target" | "--target" | "-arch" => {
                    if let Some(val) = flat_args.get(i + 1) {
                        parse_tokens.push(format!("{arg}={val}"));
                        i += 2;
                    } else {
                        parse_tokens.push(arg.to_owned());
                        i += 1;
                    }
                }
                _ if arg.starts_with('-') => {
                    parse_tokens.push(arg.to_owned());
                    i += 1;
                }
                positional => {
                    if is_compilable_source_path(positional) {
                        return Err(link_error(format!(
                            "compile+link hybrid source input ({positional}) requires header closure; falling open to local driver"
                        )));
                    }
                    let (vpath, phys) = canonicalize_under_root(
                        Path::new(positional),
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                    )?;
                    let phys = phys.ok_or_else(|| link_error("missing physical input path"))?;
                    if !file_map.contains_key(&vpath) {
                        let (sig, bytes) =
                            read_stable(&phys, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
                        let obj = ObjectId(object_id(&bytes)?);
                        file_map.insert(vpath.clone(), (phys, sig, obj, bytes));
                    }
                    if file_map[&vpath].3.starts_with(thin_archive::MAGIC) {
                        // canonicalize_under_root normally collapses aliases.
                        // A thin archive's members instead use the directory
                        // of its original spelling, so retain that route too.
                        let route = physical_input_route(
                            positional,
                            &workspace_canon,
                            req.canonical_paths.as_deref(),
                        )?;
                        let resolved = thin_archive::ordinary_path(&route).map_err(link_error)?;
                        if resolved != file_map[&vpath].0 {
                            return Err(link_error(
                                "thin archive source differs from captured path",
                            ));
                        }
                        thin_input_routes.push((route, resolved));
                    }
                    if script_input_candidate(&file_map[&vpath].3) {
                        script_input_routes.push((
                            physical_input_route(
                                positional,
                                &workspace_canon,
                                req.canonical_paths.as_deref(),
                            )?,
                            file_map[&vpath].0.clone(),
                        ));
                        let parent = Path::new(positional).parent().unwrap_or(Path::new(""));
                        let (directory, backing) = canonicalize_under_root(
                            parent,
                            &workspace_canon,
                            req.canonical_paths.as_deref(),
                        )?;
                        script_roots.push(LinkerScriptRoot {
                            path: vpath.clone(),
                            include_directories: None,
                            input_directory: Some((
                                directory,
                                backing.ok_or_else(|| link_error("missing script directory"))?,
                            )),
                        });
                    }
                    parse_tokens.push(vpath);
                    i += 1;
                }
            }
        }

        // Also check `LIBRARY_PATH` environment directories in the search closure.
        if let Some((_, lib_path)) = env.iter().find(|(k, _)| k == "LIBRARY_PATH") {
            for entry in lib_path.split(':').filter(|s| !s.is_empty()) {
                let _ = register_search_dir(
                    entry,
                    &workspace_canon,
                    req.canonical_paths.as_deref(),
                    &mut closure.search_directories,
                    &mut search_dirs_phys,
                )?;
            }
        }

        // Pre-register bounded `SEARCH_DIR(...)` directories from explicit `-T`
        // scripts before `-l<name>` library resolution so `-l` matches GNU ld
        // search ordering while staying strictly inside captured roots.
        let is_gnu_ld = linker_profile.version_line.starts_with("GNU ld ");
        for root in script_roots.iter().filter(|r| r.input_directory.is_none()) {
            if let Some(script) = script_map.get(&root.path) {
                let deps = script_inputs::dependencies(&script.3).map_err(link_error)?;
                for dep in deps
                    .into_iter()
                    .filter(|d| d.kind == script_inputs::DependencyKind::SearchDir)
                {
                    if !is_gnu_ld {
                        return Err(link_error(
                            "local linker-script SEARCH_DIR capture requires GNU ld",
                        ));
                    }
                    let (_, pdir) = register_search_dir(
                        &dep.path,
                        &workspace_canon,
                        req.canonical_paths.as_deref(),
                        &mut closure.search_directories,
                        &mut search_dirs_phys,
                    )?;
                    if !pdir.is_dir() {
                        return Err(link_error(format!(
                            "linker-script SEARCH_DIR target is not an existing directory: {}",
                            dep.path
                        )));
                    }
                }
            }
        }

        let output_raw = output_arg
            .ok_or_else(|| link_error("exact link caching requires explicit -o <output>"))?;
        let physical_output = if let Some(paths) = &req.canonical_paths
            && output_raw.starts_with("/__rabs/")
        {
            paths.physical(Path::new(&output_raw))?
        } else {
            let p = Path::new(&output_raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                workspace_canon.join(p)
            }
        };
        let physical_output_dir = physical_output
            .parent()
            .ok_or_else(|| link_error("link output has no parent directory"))?
            .to_path_buf();
        if !physical_output_dir.is_dir() {
            return Err(link_error(format!(
                "link output directory does not exist: {}",
                physical_output_dir.display()
            )));
        }
        let output_name = physical_output
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| link_error("invalid link output filename"))?
            .to_owned();

        // 4. Resolve `-l<name>` libraries across ordered `-L` directories,
        //    capturing BOTH winning library bytes AND exact `earlier_missed_paths`
        //    for negative search-path invalidation (`L011` / `R123`)!
        let mut negative_physical_paths = Vec::new();
        let mut resolved_lib_files: BTreeMap<String, (PathBuf, FileSig, ObjectId, Vec<u8>)> =
            BTreeMap::new();
        for (lib_name, is_static) in &named_libs {
            // GNU ld / lld exact-filename syntax `-l:filename` probes the exact
            // filename in each `-L` dir; `-Bstatic`/`-static` probes `.a` ONLY
            // (never falling back to `.so` in an earlier directory!).
            let candidates: Vec<String> = if let Some(exact) = lib_name.strip_prefix(':') {
                if exact.is_empty() || exact.contains('/') {
                    return Err(link_error(format!("unsupported -l:{exact} specifier")));
                }
                vec![exact.to_owned()]
            } else if *is_static {
                vec![format!("lib{lib_name}.a")]
            } else {
                vec![format!("lib{lib_name}.so"), format!("lib{lib_name}.a")]
            };
            let mut earlier_missed = Vec::new();
            let mut matched: Option<(String, PathBuf, FileSig, ObjectId, Vec<u8>)> = None;
            'dirs: for directory in &search_dirs_phys {
                for cand in &candidates {
                    let cand_phys = directory.physical.join(cand);
                    let cand_virt = format!("{}/{cand}", directory.visible);
                    if cand_phys.is_file() {
                        let (sig, bytes) =
                            read_stable(&cand_phys, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
                        if script_input_candidate(&bytes) {
                            script_input_routes
                                .push((directory.route.join(cand), cand_phys.clone()));
                        }
                        let obj = ObjectId(object_id(&bytes)?);
                        let route = if bytes.starts_with(thin_archive::MAGIC) {
                            let route = directory.route.join(cand);
                            let resolved =
                                thin_archive::ordinary_path(&route).map_err(link_error)?;
                            if resolved != cand_phys {
                                return Err(link_error(
                                    "thin archive library differs from lookup route",
                                ));
                            }
                            thin_input_routes.push((route.clone(), resolved));
                            route
                        } else {
                            cand_phys
                        };
                        matched = Some((cand_virt, route, sig, obj, bytes));
                        break 'dirs;
                    }
                    earlier_missed.push(cand_virt);
                    let original_miss = directory.route.join(cand);
                    if original_miss != cand_phys {
                        negative_physical_paths.push(original_miss);
                    }
                    negative_physical_paths.push(cand_phys);
                }
            }
            if let Some((vpath, phys, sig, obj, bytes)) = matched {
                if script_input_candidate(&bytes) {
                    script_roots.push(LinkerScriptRoot {
                        path: vpath.clone(),
                        include_directories: None,
                        input_directory: Some((
                            Path::new(&vpath)
                                .parent()
                                .and_then(Path::to_str)
                                .ok_or_else(|| link_error("library script has no directory"))?
                                .to_owned(),
                            phys.parent()
                                .ok_or_else(|| {
                                    link_error("library script has no backing directory")
                                })?
                                .to_path_buf(),
                        )),
                    });
                }
                closure.resolved_libraries.push(ResolvedLinkerSearchItem {
                    requested_name: format!("-l{lib_name}"),
                    selected_virtual_path: vpath.clone(),
                    object: obj.clone(),
                    earlier_missed_paths: earlier_missed,
                });
                resolved_lib_files
                    .entry(vpath)
                    .or_insert((phys, sig, obj, bytes));
            } else {
                // The host linker may still find this name through implicit
                // system directories or its default script. Neither the name
                // nor the explicit search misses identify those selected
                // bytes. Pass the original command through without cache
                // authority until its actual library closure is captured.
                return Err(link_error(format!(
                    "unresolved native library -l{lib_name}: implicit system-library closure is not captured"
                )));
            }
        }

        // Deferred script inputs see every -L directory. INCLUDE in explicit
        // -T scripts sees only the prefix retained at that command position;
        // implicit input scripts are parsed later and see the complete set.
        LinkerScriptCapture {
            workspace: &workspace_canon,
            cwd: if req.canonical_paths.is_some() {
                req.cwd
            } else {
                "/__rabs/workspace"
            },
            canonical_paths: req.canonical_paths.as_deref(),
            search_directories: &mut search_dirs_phys,
            gnu_ld: is_gnu_ld,
            has_named_libs: !named_libs.is_empty(),
            files: &mut file_map,
            library_files: &resolved_lib_files,
            scripts: &mut script_map,
            script_input_routes: &mut script_input_routes,
            thin_input_routes: &mut thin_input_routes,
            closure: &mut closure,
            negative_paths: &mut negative_physical_paths,
            active: BTreeSet::new(),
            completed: BTreeSet::new(),
            dependencies: 0,
            probes: 0,
            captured_bytes: 0,
        }
        .capture(&script_roots)?;

        // Thin archives retain only member names and symbol indices. Capture
        // their ordinary external objects after script discovery, so direct,
        // named-library and script-selected archives share the same closure.
        capture_thin_archive_members(
            &workspace_canon,
            req.canonical_paths.as_deref(),
            linker_profile.version_line.starts_with("GNU ld "),
            &mut file_map,
            &resolved_lib_files,
            &mut closure,
            &script_input_routes,
            &mut thin_input_routes,
        )?;

        // 5. Parse normalized link invocation via `rabs_key::link_invocation::parse_link`.
        let normalized = parse_link(
            style,
            linker_profile.profile_identity(),
            &parse_tokens,
            |path| file_map.get(path).map(|(_, _, obj, _)| obj.clone()),
            |script| script_map.get(script).map(|(_, _, dig, _)| dig.clone()),
        )
        .map_err(|err| link_error(format!("parse_link refused: {err:?}")))?;

        // 6. Verify every positional input & implicit closure read lies strictly
        //    inside the closed RABS view via `evaluate_linker_implicit_closure`!
        let mut observed_reads: Vec<String> = Vec::new();
        for item in &closure.resolved_libraries {
            observed_reads.push(item.selected_virtual_path.clone());
        }
        for (path, _) in &closure.implicit_linker_scripts {
            observed_reads.push(path.clone());
        }
        for (path, _) in &closure.linker_plugins {
            observed_reads.push(path.clone());
        }
        for (path, _) in &closure.response_files {
            observed_reads.push(path.clone());
        }
        let (closure_digest, negative_dependencies_digest) = match evaluate_linker_implicit_closure(
            &closure,
            &LINK_ALLOWED_PREFIXES,
            &observed_reads,
        ) {
            LinkerClosureShareability::ShareableClosedView {
                closure_digest,
                negative_dependencies_digest,
            } => (closure_digest, negative_dependencies_digest),
            LinkerClosureShareability::LocalOnlyUncontrolledSearchPath { uncontrolled_paths } => {
                return Err(link_error(format!(
                    "uncontrolled linker search path outside closed view: {uncontrolled_paths:?}"
                )));
            }
            LinkerClosureShareability::AbortUndeclaredLinkerRead { path } => {
                return Err(link_error(format!(
                    "undeclared linker read outside closed view: {path}"
                )));
            }
        };

        // Also enforce that every positional object/archive input lives inside
        // the closed view (no uncontrolled `/tmp/elsewhere.o` escaping snapshot).
        for vpath in file_map.keys() {
            if !LINK_ALLOWED_PREFIXES
                .iter()
                .any(|p| vpath.starts_with(&format!("{p}/")))
            {
                return Err(link_error(format!(
                    "positional link input leaves closed workspace view: {vpath}"
                )));
            }
        }

        // 7. Seal every positive input file (objects, archives, resolved libs,
        //    linker scripts, response files) into a canonical snapshot +
        //    `ActionInputManifest` for `ActionSubmission::from_snapshot`.
        let staging = tempfile::Builder::new()
            .prefix("rabs-native-link-")
            .tempdir()
            .map_err(link_error)?;
        let mut roots: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            ..Default::default()
        };
        let mut input_generations = Vec::new();
        let mut staged_paths = BTreeSet::new();

        let mut stage_input_file = |vpath: &str,
                                    phys: &Path,
                                    read_sig: FileSig,
                                    obj: &ObjectId,
                                    bytes: &[u8]|
         -> Result<(), String> {
            if !staged_paths.insert(vpath.to_owned()) {
                return Ok(());
            }
            let (root_name, rel) = map_virtual_to_root(vpath)?;
            let root_dir = roots
                .entry(root_name.to_owned())
                .or_insert_with(|| staging.path().join(root_name));
            let dest = root_dir.join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(link_error)?;
            }
            std::fs::write(&dest, bytes).map_err(link_error)?;
            let meta = std::fs::symlink_metadata(phys).map_err(link_error)?;
            if !meta.is_file() || FileSig::of(&meta) != read_sig {
                return Err(link_error(format!(
                    "link input changed during preparation: {}",
                    phys.display()
                )));
            }
            let executable = meta.mode() & 0o111 != 0;
            std::fs::set_permissions(
                &dest,
                std::fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
            )
            .map_err(link_error)?;
            input_generations.push((phys.to_path_buf(), read_sig));
            inputs.inputs.push(PositiveInput {
                virtual_path: RawBytes::from(vpath),
                object: obj.clone(),
                file_type: InputFileType::Regular,
                executable,
                symlink_resolution: Vec::new(),
            });
            Ok(())
        };

        for (vpath, (phys, sig, obj, bytes)) in &file_map {
            stage_input_file(vpath, phys, *sig, obj, bytes)?;
        }
        for (vpath, (phys, sig, obj, bytes)) in &resolved_lib_files {
            stage_input_file(vpath, phys, *sig, obj, bytes)?;
        }
        for (vpath, (phys, sig, _, bytes)) in &script_map {
            let obj = ObjectId(object_id(bytes)?);
            stage_input_file(vpath, phys, *sig, &obj, bytes)?;
        }
        for (vpath, phys, sig, bytes) in &response_inputs {
            let obj = ObjectId(object_id(bytes)?);
            stage_input_file(vpath, phys, *sig, &obj, bytes)?;
        }
        if inputs.inputs.is_empty() {
            return Err(link_error(
                "link invocation has zero captured positive inputs",
            ));
        }
        inputs
            .inputs
            .sort_by(|a, b| a.virtual_path.as_bytes().cmp(b.virtual_path.as_bytes()));

        let action_inputs_digest = action_input_manifest_digest(&inputs)
            .map_err(|err| link_error(format!("action_input_manifest_digest: {err:?}")))?;
        let mappings: Vec<(String, String)> = [
            ("workspace", "/__rabs/workspace"),
            ("cargo-home", "/__rabs/cargo-home"),
            ("native-output", "/__rabs/out/cargo"),
            ("native-headers", "/__rabs/toolchain"),
        ]
        .iter()
        .filter(|(root, _)| roots.contains_key(*root))
        .map(|(root, visible)| ((*root).to_owned(), (*visible).to_owned()))
        .collect();
        let snapshot = Arc::new(
            capture_sealed_source_cancellable(
                &roots.into_iter().collect::<Vec<_>>(),
                false,
                1,
                MAX_LINK_INPUT_BYTES,
                || false,
            )
            .map_err(|err| link_error(format!("seal link snapshot: {err:?}")))?,
        );

        // 8. Build the complete 12-slot `ActionDescriptor` (`ActionClass::FinalLink`).
        let mut out_enc = CanonicalEncoder::new();
        out_enc
            .str(&output_name)
            .u32(match normalized.output_class {
                LinkOutputClass::Executable => 1,
                LinkOutputClass::SharedLibrary => 2,
                LinkOutputClass::PieExecutable => 3,
                LinkOutputClass::StaticArchive => 4,
                LinkOutputClass::Relocatable => 5,
            });
        let platform_tag = format!(
            "{}-{}-{:?}",
            std::env::consts::ARCH,
            std::env::consts::OS,
            normalized.output_class
        );
        // Invocation spelling and installation location may affect a tool's
        // defaults. Do not merge byte-identical tools reached through distinct
        // routes until those path-sensitive defaults have their own closure.
        let mut execution = CanonicalEncoder::new();
        execution
            .str("deterministic-link-bundle-verified-tool-routes-v1")
            .str(tool)
            .bytes(linker_program.as_os_str().as_bytes())
            .bytes(linker_route.as_os_str().as_bytes())
            .bytes(physical_linker.as_os_str().as_bytes());
        if let Some(route) = &underlying_linker_route {
            execution.bytes(route.as_os_str().as_bytes());
        }
        if let Some((path, _)) = &underlying_linker {
            execution.bytes(path.as_os_str().as_bytes());
        }
        if let Some(helper) = &collect2 {
            execution
                .bytes(helper.route.as_os_str().as_bytes())
                .bytes(helper.canonical.as_os_str().as_bytes());
        }
        let descriptor = ActionDescriptor {
            action_class: ActionClass::Link,
            key_epoch: 1,
            projection_epoch: 1,
            normalized_invocation: normalized.invocation_digest(),
            virtual_working_directory: compute("rabs.link-cwd.v1", b"/__rabs/workspace"),
            action_inputs: action_inputs_digest,
            negative_dependencies: negative_dependencies_digest,
            dependency_inputs: closure_digest,
            toolchain: linker_profile.profile_identity(),
            output_platform: compute("rabs.link-platform.v1", platform_tag.as_bytes()),
            environment,
            sandbox_semantic_policy: compute(
                "rabs.link-sandbox.v1",
                b"closed-view-exact-final-link-v1",
            ),
            build_path_semantic_policy: compute(
                "rabs.link-path-policy.v1",
                b"canonical-workspace-root-v1",
            ),
            execution_semantics: compute("rabs.link-exec-semantics.v3", &execution.finish()),
            output_declarations: compute("rabs.link-outputs.v1", &out_enc.finish()),
        };
        let action_key = compute_action_key(&descriptor).final_key;
        let descriptor_digest = compute_descriptor_digest(&descriptor_canonical_bytes(&descriptor));

        Ok(Self {
            descriptor,
            action_key,
            descriptor_digest,
            linker_profile,
            normalized,
            implicit_closure: closure,
            env,
            physical_linker,
            linker_sig,
            linker_program,
            linker_route,
            linker_cwd: workspace_canon,
            collect2,
            driver_probe_args,
            underlying_linker,
            underlying_linker_route,
            physical_output,
            physical_output_dir,
            output_name,
            inputs,
            snapshot,
            mappings,
            input_generations,
            control_input_routes,
            thin_input_routes,
            negative_physical_paths,
            _staging: staging,
        })
    }

    fn expected(&self) -> ExpectedOutputs {
        // Final linkers atomically replace `-o <output>` on incremental rebuilds
        // (unlike `ar rcs`, which mutates an existing archive in-place).
        ExpectedOutputs::Exactly(BTreeSet::from([self.output_name.clone()]))
    }

    fn default_output_mode(&self) -> u32 {
        match self.normalized.output_class {
            LinkOutputClass::Executable
            | LinkOutputClass::PieExecutable
            | LinkOutputClass::SharedLibrary => 0o755,
            LinkOutputClass::StaticArchive | LinkOutputClass::Relocatable => 0o644,
        }
    }

    /// Re-verify linker binary (and underlying `ld`/`lld`/`wild` for CC drivers),
    /// every captured input generation, and negative search-path witnesses before
    /// installing a cached link result.
    fn verify_unchanged(&self) -> Result<(), String> {
        let linker_route = resolve_executable(&self.linker_program, &self.env, &self.linker_cwd)?;
        if linker_route != self.linker_route
            || std::fs::canonicalize(&linker_route).map_err(link_error)? != self.physical_linker
        {
            return Err(link_error("linker lookup route changed before install"));
        }
        let linker_meta = std::fs::symlink_metadata(&self.physical_linker).map_err(|err| {
            link_error(format!(
                "stat linker {}: {err}",
                self.physical_linker.display()
            ))
        })?;
        if !linker_meta.is_file() || FileSig::of(&linker_meta) != self.linker_sig {
            return Err(link_error(format!(
                "linker binary changed before install: {}",
                self.physical_linker.display()
            )));
        }
        if let Some((ld_path, expected_ld_sig)) = &self.underlying_linker {
            let resolved = resolve_driver_link_tools(
                &linker_route,
                &self.driver_probe_args,
                &self.env,
                &self.linker_cwd,
            )?;
            let ld_route = resolved.linker_route;
            if self.underlying_linker_route.as_ref() != Some(&ld_route)
                || std::fs::canonicalize(&ld_route).map_err(link_error)? != *ld_path
            {
                return Err(link_error(
                    "underlying linker lookup route changed before install",
                ));
            }
            let ld_meta = std::fs::symlink_metadata(ld_path).map_err(|err| {
                link_error(format!(
                    "stat underlying linker {}: {err}",
                    ld_path.display()
                ))
            })?;
            if !ld_meta.is_file() || FileSig::of(&ld_meta) != *expected_ld_sig {
                return Err(link_error(format!(
                    "underlying linker binary changed before install: {}",
                    ld_path.display()
                )));
            }
            let helper = self
                .collect2
                .as_ref()
                .ok_or_else(|| link_error("missing collect2 lookup witness"))?;
            if resolved.collect2_route != helper.route
                || std::fs::canonicalize(&resolved.collect2_route).map_err(link_error)?
                    != helper.canonical
            {
                return Err(link_error("collect2 lookup route changed before install"));
            }
            let metadata = std::fs::symlink_metadata(&helper.canonical).map_err(link_error)?;
            if !metadata.is_file() || FileSig::of(&metadata) != helper.sig {
                return Err(link_error("collect2 binary changed before install"));
            }
        }
        for (route, expected) in &self.control_input_routes {
            if std::fs::canonicalize(route).map_err(link_error)? != *expected {
                return Err(link_error(
                    "linker control-file lookup route changed before install",
                ));
            }
        }
        for (route, expected) in &self.thin_input_routes {
            if thin_archive::ordinary_path(route).map_err(link_error)? != *expected {
                return Err(link_error(
                    "thin archive input lookup route changed before install",
                ));
            }
        }
        for (path, expected_sig) in &self.input_generations {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|err| link_error(format!("stat {}: {err}", path.display())))?;
            if !meta.is_file() || FileSig::of(&meta) != *expected_sig {
                return Err(link_error(format!(
                    "link input changed before install: {}",
                    path.display()
                )));
            }
        }
        for neg_path in &self.negative_physical_paths {
            match std::fs::symlink_metadata(neg_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(link_error(format!(
                        "negative search-path dependency now exists: {}",
                        neg_path.display()
                    )));
                }
                Err(err) => {
                    return Err(link_error(format!(
                        "stat negative path {}: {err}",
                        neg_path.display()
                    )));
                }
            }
        }
        Ok(())
    }
}

fn map_virtual_to_root(vpath: &str) -> Result<(&'static str, &str), String> {
    for (root, prefix) in [
        ("workspace", "/__rabs/workspace/"),
        ("cargo-home", "/__rabs/cargo-home/"),
        ("native-output", "/__rabs/out/cargo/"),
        ("native-headers", "/__rabs/toolchain/"),
    ] {
        if let Some(rel) = vpath.strip_prefix(prefix) {
            return Ok((root, rel));
        }
    }
    Err(link_error(format!(
        "virtual path leaves allowed snapshot roots: {vpath}"
    )))
}

fn resolve_executable(
    program: &Path,
    env: &[(String, String)],
    cwd: &Path,
) -> Result<PathBuf, String> {
    if program.as_os_str().as_bytes().contains(&b'/') {
        let candidate = cwd.join(program);
        return if executable_candidate(&candidate)? {
            Ok(candidate)
        } else {
            Err(link_error("linker route is not an executable regular file"))
        };
    }
    let path_env = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| link_error("bare linker lookup requires an explicit PATH"))?;
    for dir in path_env.split(':') {
        // Empty entries and relative directories refer to the request's cwd,
        // never the daemon's current directory.
        let candidate = cwd.join(dir).join(program);
        if executable_candidate(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(link_error("linker executable not found on presented PATH"))
}

fn executable_candidate(path: &Path) -> Result<bool, String> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::NotADirectory
                    | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(false);
        }
        Err(_) => return Err(link_error("cannot inspect linker lookup candidate")),
    };
    if !metadata.is_file() {
        return Ok(false);
    }
    match rustix::fs::accessat(
        rustix::fs::CWD,
        path,
        rustix::fs::Access::EXEC_OK,
        rustix::fs::AtFlags::EACCESS,
    ) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::ACCESS | rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {
            Ok(false)
        }
        Err(_) => Err(link_error("cannot verify linker executable access")),
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_response_args(
    args: &[String],
    workspace_canon: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    response_records: &mut Vec<(String, TypedDigest)>,
    response_inputs: &mut Vec<(String, PathBuf, FileSig, Vec<u8>)>,
    input_routes: &mut Vec<(PathBuf, PathBuf)>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_RESPONSE_DEPTH {
        return Err(link_error("@response file nesting exceeds depth bound"));
    }
    for arg in args {
        if let Some(rsp_raw) = arg.strip_prefix('@')
            && !rsp_raw.is_empty()
        {
            let (vpath, phys) =
                canonicalize_under_root(Path::new(rsp_raw), workspace_canon, canonical_paths)?;
            let phys = phys.ok_or_else(|| link_error("missing physical @response path"))?;
            let canon = std::fs::canonicalize(&phys)
                .map_err(|err| link_error(format!("open @response {}: {err}", phys.display())))?;
            input_routes.push((
                physical_input_route(rsp_raw, workspace_canon, canonical_paths)?,
                canon.clone(),
            ));
            if !visited.insert(canon.clone()) {
                return Err(link_error(format!(
                    "cyclic @response file include: {}",
                    canon.display()
                )));
            }
            let (sig, bytes) = read_stable(&canon, MAX_RESPONSE_FILE_BYTES).map_err(link_error)?;
            let digest = compute(RESPONSE_FILE_DOMAIN, &bytes);
            response_records.push((vpath.clone(), digest));
            let text =
                std::str::from_utf8(&bytes).map_err(|_| link_error("non-UTF-8 @response file"))?;
            let nested = tokenize_response_file(text)?;
            response_inputs.push((vpath, canon.clone(), sig, bytes));
            expand_response_args(
                &nested,
                workspace_canon,
                canonical_paths,
                depth + 1,
                visited,
                response_records,
                response_inputs,
                input_routes,
                out,
            )?;
            visited.remove(&canon);
        } else {
            if out.len() >= MAX_EXPANDED_ARGS {
                return Err(link_error("expanded linker argv exceeds argument bound"));
            }
            out.push(arg.clone());
        }
    }
    Ok(())
}

type CapturedLinkFile = (PathBuf, FileSig, ObjectId, Vec<u8>);
type CapturedLinkScript = (PathBuf, FileSig, TypedDigest, Vec<u8>);

struct LinkSearchDirectory {
    visible: String,
    physical: PathBuf,
    route: PathBuf,
}

#[derive(Clone)]
struct LinkerScriptRoot {
    path: String,
    // GNU ld uses an implicit input script's directory for INPUT/GROUP,
    // including commands inside INCLUDE fragments. An explicit -T script
    // starts those searches at cwd instead. INCLUDE itself always starts at cwd.
    input_directory: Option<(String, PathBuf)>,
    // Explicit scripts are parsed while ld scans options, so INCLUDE cannot
    // see later -L directories. Input scripts are parsed after that scan.
    include_directories: Option<usize>,
}

struct ResolvedScriptFile {
    path: String,
    physical: PathBuf,
    signature: FileSig,
    object: ObjectId,
    bytes: Vec<u8>,
    missed: Vec<String>,
}

fn script_input_candidate(bytes: &[u8]) -> bool {
    !bytes.starts_with(b"\x7fELF")
        && !bytes.starts_with(b"!<arch>\n")
        && !bytes.starts_with(b"!<thin>\n")
}

fn physical_input_route(
    raw: &str,
    workspace: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
) -> Result<PathBuf, String> {
    if let Some(paths) = canonical_paths
        && raw.starts_with("/__rabs/")
    {
        return paths.physical(Path::new(raw));
    }
    let path = Path::new(raw);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace.join(path)
    })
}

#[allow(clippy::too_many_arguments)]
fn capture_thin_archive_members(
    workspace: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
    gnu_ld: bool,
    files: &mut BTreeMap<String, CapturedLinkFile>,
    libraries: &BTreeMap<String, CapturedLinkFile>,
    closure: &mut LinkerImplicitSearchClosure,
    script_input_routes: &[(PathBuf, PathBuf)],
    routes: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let physical_for = |visible: &Path| -> Result<PathBuf, String> {
        if let Some(paths) = canonical_paths {
            paths.physical(visible)
        } else {
            let relative = visible
                .strip_prefix("/__rabs/workspace")
                .map_err(|_| link_error("thin archive member leaves retained workspace"))?;
            Ok(workspace.join(relative))
        }
    };
    let mut archives = Vec::new();
    let mut seen = BTreeSet::new();
    let mut captured_bytes = 0_u64;
    let mut discovered_members = 0_usize;
    for (path, (physical, _, _, bytes)) in files.iter().chain(libraries) {
        if bytes.starts_with(thin_archive::MAGIC) {
            let resolved = thin_archive::ordinary_path(physical).map_err(link_error)?;
            if resolved != physical_for(Path::new(path))? {
                return Err(link_error("thin archive differs from retained mount"));
            }
            routes.push((physical.clone(), resolved));
        }
        if !seen.insert(path.clone()) {
            continue;
        }
        captured_bytes = captured_bytes
            .checked_add(bytes.len() as u64)
            .filter(|total| *total <= MAX_LINK_INPUT_BYTES)
            .ok_or_else(|| link_error("native input closure exceeds byte bound"))?;
        if bytes.starts_with(thin_archive::MAGIC) {
            if !gnu_ld {
                return Err(link_error("thin archive closure requires GNU ld semantics"));
            }
            let members = thin_archive::members(bytes).map_err(link_error)?;
            discovered_members = discovered_members
                .checked_add(members.len())
                .filter(|count| *count <= MAX_EXPANDED_ARGS)
                .ok_or_else(|| link_error("thin archive closure exceeds member bound"))?;
            archives.push((path.clone(), physical.clone(), members));
        }
    }
    if archives.is_empty() {
        return Ok(());
    }
    // Response files and scripts can choose a thin archive through their
    // original lookup routes. Alias retargeting must not evade the archive
    // and member generations below. Ordinary links keep their existing
    // discovery-input admission policy.
    for (route, expected) in script_input_routes {
        if thin_archive::ordinary_path(route).map_err(link_error)? != *expected {
            return Err(link_error(
                "thin archive discovery source differs from captured path",
            ));
        }
        routes.push((route.clone(), expected.clone()));
    }
    let mut member_count = 0_usize;
    for (archive, archive_route, members) in archives {
        let root = LINK_ALLOWED_PREFIXES
            .iter()
            .find(|root| archive.starts_with(&format!("{root}/")))
            .ok_or_else(|| link_error("thin archive leaves retained roots"))?;
        let archive_physical = thin_archive::ordinary_path(&archive_route).map_err(link_error)?;
        if archive_physical != physical_for(Path::new(&archive))? {
            return Err(link_error("thin archive differs from retained mount"));
        }
        routes.push((archive_route.clone(), archive_physical));
        for member in members {
            member_count += 1;
            if member_count > MAX_EXPANDED_ARGS {
                return Err(link_error("thin archive closure exceeds member bound"));
            }
            let visible = thin_archive::member_path(Path::new(&archive), Path::new(root), &member)
                .map_err(link_error)?;
            let route = archive_route
                .parent()
                .ok_or_else(|| link_error("thin archive has no backing directory"))?
                .join(&member);
            let physical = thin_archive::ordinary_path(&route).map_err(link_error)?;
            if physical != physical_for(&visible)? {
                return Err(link_error(
                    "thin archive member differs from retained mount",
                ));
            }
            let visible = visible
                .to_str()
                .ok_or_else(|| link_error("non-UTF-8 thin archive member"))?
                .to_owned();
            let (signature, bytes) =
                read_stable(&physical, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
            if !super::native_archive::ordinary_object(&bytes) {
                return Err(link_error(
                    "thin archive member is not an ordinary ELF relocatable; nested archives, scripts and LTO are not captured",
                ));
            }
            let object = ObjectId(object_id(&bytes)?);
            if let Some((_, captured_signature, captured_object, _)) =
                files.get(&visible).or_else(|| libraries.get(&visible))
            {
                if *captured_signature != signature || captured_object != &object {
                    return Err(link_error("thin archive member changed during capture"));
                }
            } else {
                captured_bytes = captured_bytes
                    .checked_add(bytes.len() as u64)
                    .filter(|total| *total <= MAX_LINK_INPUT_BYTES)
                    .ok_or_else(|| link_error("thin archive closure exceeds byte bound"))?;
                files.insert(
                    visible.clone(),
                    (physical.clone(), signature, object.clone(), bytes),
                );
            }
            closure.resolved_libraries.push(ResolvedLinkerSearchItem {
                requested_name: format!("thin:{archive}:{member}"),
                selected_virtual_path: visible,
                object,
                earlier_missed_paths: Vec::new(),
            });
            routes.push((route, physical));
        }
    }
    Ok(())
}

struct LinkerScriptCapture<'a> {
    workspace: &'a Path,
    cwd: &'a str,
    canonical_paths: Option<&'a canonical::CanonicalPaths>,
    search_directories: &'a mut Vec<LinkSearchDirectory>,
    gnu_ld: bool,
    has_named_libs: bool,
    files: &'a mut BTreeMap<String, CapturedLinkFile>,
    library_files: &'a BTreeMap<String, CapturedLinkFile>,
    scripts: &'a mut BTreeMap<String, CapturedLinkScript>,
    script_input_routes: &'a mut Vec<(PathBuf, PathBuf)>,
    thin_input_routes: &'a mut Vec<(PathBuf, PathBuf)>,
    closure: &'a mut LinkerImplicitSearchClosure,
    negative_paths: &'a mut Vec<PathBuf>,
    active: BTreeSet<String>,
    completed: BTreeSet<(String, Option<String>, Option<usize>)>,
    dependencies: usize,
    probes: usize,
    captured_bytes: u64,
}

impl LinkerScriptCapture<'_> {
    fn capture(&mut self, roots: &[LinkerScriptRoot]) -> Result<(), String> {
        for (_, _, _, bytes) in self.scripts.values() {
            self.captured_bytes = self
                .captured_bytes
                .checked_add(bytes.len() as u64)
                .filter(|total| *total <= MAX_LINK_INPUT_BYTES)
                .ok_or_else(|| link_error("linker-script roots exceed byte bound"))?;
        }
        for root in roots {
            if !self.scripts.contains_key(&root.path) {
                let (physical, signature, _, bytes) = self
                    .files
                    .get(&root.path)
                    .or_else(|| self.library_files.get(&root.path))
                    .ok_or_else(|| link_error("implicit script has no captured input"))?;
                if bytes.len() as u64 > MAX_RESPONSE_FILE_BYTES {
                    return Err(link_error("implicit linker script exceeds byte bound"));
                }
                self.captured_bytes = self
                    .captured_bytes
                    .checked_add(bytes.len() as u64)
                    .filter(|total| *total <= MAX_LINK_INPUT_BYTES)
                    .ok_or_else(|| link_error("linker-script roots exceed byte bound"))?;
                let digest = compute(LINKER_SCRIPT_DOMAIN, bytes);
                self.closure
                    .implicit_linker_scripts
                    .push((root.path.clone(), digest.clone()));
                self.scripts.insert(
                    root.path.clone(),
                    (physical.clone(), *signature, digest, bytes.clone()),
                );
            }
            self.visit(root, 0)?;
        }
        Ok(())
    }

    fn visit(&mut self, root: &LinkerScriptRoot, depth: usize) -> Result<(), String> {
        if depth > MAX_RESPONSE_DEPTH {
            return Err(link_error("linker-script dependency nesting exceeds bound"));
        }
        let context = (
            root.path.clone(),
            root.input_directory.as_ref().map(|(path, _)| path.clone()),
            root.include_directories,
        );
        if self.completed.contains(&context) {
            return Ok(());
        }
        if !self.active.insert(root.path.clone()) {
            return Err(link_error(format!(
                "cyclic linker-script dependency: {}",
                root.path
            )));
        }
        let script = self
            .scripts
            .get(&root.path)
            .ok_or_else(|| link_error("script dependency lost captured bytes"))?;
        let dependencies = script_inputs::dependencies(&script.3).map_err(link_error)?;
        if !dependencies.is_empty() && !self.gnu_ld {
            return Err(link_error(
                "local linker-script dependency capture requires GNU ld",
            ));
        }
        for dependency in dependencies {
            self.dependencies += 1;
            if self.dependencies > MAX_EXPANDED_ARGS {
                return Err(link_error("linker-script dependency count exceeds bound"));
            }
            if dependency.kind == script_inputs::DependencyKind::SearchDir {
                if root.input_directory.is_some() && self.has_named_libs {
                    return Err(link_error(
                        "SEARCH_DIR in an implicit script after -l resolution requires multi-pass search capture",
                    ));
                }
                let (vdir, pdir) = canonicalize_under_root(
                    Path::new(&dependency.path),
                    self.workspace,
                    self.canonical_paths,
                )?;
                let pdir = pdir.ok_or_else(|| link_error("missing physical SEARCH_DIR"))?;
                if !pdir.is_dir() {
                    return Err(link_error(format!(
                        "linker-script SEARCH_DIR target is not an existing directory: {}",
                        dependency.path
                    )));
                }
                if !self.search_directories.iter().any(|d| d.visible == vdir) {
                    let _ = register_search_dir(
                        &dependency.path,
                        self.workspace,
                        self.canonical_paths,
                        &mut self.closure.search_directories,
                        self.search_directories,
                    )?;
                }
                continue;
            }
            if dependency.kind == script_inputs::DependencyKind::Startup
                && root.input_directory.is_some()
            {
                return Err(link_error(
                    "STARTUP in an implicit script has unsupported input ordering",
                ));
            }
            let ResolvedScriptFile {
                path,
                physical,
                signature,
                object,
                bytes,
                missed,
            } = self.resolve(root, &dependency)?;
            for previous in [self.files.get(&path), self.library_files.get(&path)]
                .into_iter()
                .flatten()
            {
                if previous.1 != signature || previous.2 != object {
                    return Err(link_error("script dependency changed during capture"));
                }
            }
            let script_digest = compute(LINKER_SCRIPT_DOMAIN, &bytes);
            if let Some(previous) = self.scripts.get(&path)
                && (previous.1 != signature || previous.2 != script_digest)
            {
                return Err(link_error("included script changed during capture"));
            }
            self.closure
                .resolved_libraries
                .push(ResolvedLinkerSearchItem {
                    requested_name: format!(
                        "script:{:?}:{}:{}",
                        dependency.kind, root.path, dependency.path
                    ),
                    selected_virtual_path: path.clone(),
                    object: object.clone(),
                    earlier_missed_paths: missed,
                });
            let is_include = dependency.kind == script_inputs::DependencyKind::Include;
            let nested_script = is_include || script_input_candidate(&bytes);
            if nested_script && !self.scripts.contains_key(&path) {
                if bytes.len() as u64 > MAX_RESPONSE_FILE_BYTES {
                    return Err(link_error("included linker script exceeds byte bound"));
                }
                self.closure
                    .implicit_linker_scripts
                    .push((path.clone(), script_digest.clone()));
                self.scripts.insert(
                    path.clone(),
                    (physical.clone(), signature, script_digest, bytes.clone()),
                );
            }
            if !is_include {
                self.files
                    .entry(path.clone())
                    .or_insert_with(|| (physical.clone(), signature, object, bytes));
            }
            if nested_script {
                let input_directory = if is_include {
                    root.input_directory.clone()
                } else {
                    Some((
                        Path::new(&path)
                            .parent()
                            .and_then(Path::to_str)
                            .ok_or_else(|| link_error("nested input script has no directory"))?
                            .to_owned(),
                        physical
                            .parent()
                            .ok_or_else(|| {
                                link_error("nested input script has no backing directory")
                            })?
                            .to_path_buf(),
                    ))
                };
                self.visit(
                    &LinkerScriptRoot {
                        path,
                        input_directory,
                        include_directories: if is_include {
                            root.include_directories
                        } else {
                            None
                        },
                    },
                    depth + 1,
                )?;
            }
        }
        self.active.remove(&root.path);
        self.completed.insert(context);
        Ok(())
    }

    fn resolve(
        &mut self,
        root: &LinkerScriptRoot,
        dependency: &script_inputs::Dependency,
    ) -> Result<ResolvedScriptFile, String> {
        let mut directories = Vec::new();
        if dependency.kind != script_inputs::DependencyKind::Include
            && let Some(directory) = &root.input_directory
        {
            directories.push((
                directory.0.clone(),
                directory.1.clone(),
                directory.1.clone(),
            ));
        }
        directories.push((
            self.cwd.to_owned(),
            self.workspace.to_path_buf(),
            self.workspace.to_path_buf(),
        ));
        let search_limit = if dependency.kind == script_inputs::DependencyKind::Include {
            root.include_directories
                .unwrap_or(self.search_directories.len())
        } else {
            self.search_directories.len()
        };
        directories.extend(
            self.search_directories[..search_limit]
                .iter()
                .map(|directory| {
                    (
                        directory.visible.clone(),
                        directory.physical.clone(),
                        directory.route.clone(),
                    )
                }),
        );
        let mut seen = BTreeSet::new();
        let mut missed = Vec::new();
        for (directory, backing, lookup_route) in directories {
            let visible = lexical_normalize(&Path::new(&directory).join(&dependency.path));
            let physical = lexical_normalize(&backing.join(&dependency.path));
            let visible = visible
                .to_str()
                .ok_or_else(|| link_error("non-UTF-8 linker-script dependency"))?
                .to_owned();
            self.probes += 1;
            if self.probes > MAX_EXPANDED_ARGS * 4 {
                return Err(link_error("linker-script lookup count exceeds bound"));
            }
            let original_miss = lookup_route.join(&dependency.path);
            if !seen.insert(visible.clone()) {
                // The earlier equivalent canonical probe missed. Its raw
                // alias can still be retargeted independently of this one.
                if original_miss != physical {
                    self.negative_paths.push(original_miss);
                }
                continue;
            }
            if !LINK_ALLOWED_PREFIXES
                .iter()
                .any(|prefix| visible.starts_with(&format!("{prefix}/")))
            {
                return Err(link_error("linker-script dependency leaves captured roots"));
            }
            if let Some(paths) = self.canonical_paths
                && paths.physical(Path::new(&visible))? != physical
            {
                return Err(link_error(
                    "linker-script dependency differs from retained mount",
                ));
            }
            let metadata = match std::fs::symlink_metadata(&physical) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missed.push(visible);
                    if original_miss != physical {
                        self.negative_paths.push(original_miss);
                    }
                    self.negative_paths.push(physical);
                    continue;
                }
                Err(error) => return Err(link_error(error)),
            };
            if !metadata.is_file()
                || std::fs::canonicalize(&physical).map_err(link_error)? != physical
            {
                return Err(link_error(
                    "script dependency must be an ordinary file without symlinks",
                ));
            }
            let (signature, bytes) =
                read_stable(&physical, MAX_LINK_INPUT_BYTES).map_err(link_error)?;
            if dependency.kind == script_inputs::DependencyKind::Include
                || script_input_candidate(&bytes)
            {
                self.script_input_routes
                    .push((lookup_route.join(&dependency.path), physical.clone()));
            }
            let physical = if bytes.starts_with(thin_archive::MAGIC) {
                let route = lookup_route.join(&dependency.path);
                if thin_archive::ordinary_path(&route).map_err(link_error)? != physical {
                    return Err(link_error(
                        "thin archive script input differs from lookup route",
                    ));
                }
                self.thin_input_routes
                    .push((route.clone(), physical.clone()));
                route
            } else {
                physical
            };
            self.captured_bytes = self
                .captured_bytes
                .checked_add(bytes.len() as u64)
                .filter(|total| *total <= MAX_LINK_INPUT_BYTES)
                .ok_or_else(|| link_error("linker-script closure exceeds byte bound"))?;
            let object = ObjectId(object_id(&bytes)?);
            return Ok(ResolvedScriptFile {
                path: visible,
                physical,
                signature,
                object,
                bytes,
                missed,
            });
        }
        Err(link_error(format!(
            "unresolved linker-script dependency {:?} from {}",
            dependency.path, root.path
        )))
    }
}

fn register_linker_control_input(
    input: control_inputs::ControlInput<'_>,
    workspace: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
    files: &mut BTreeMap<String, CapturedLinkFile>,
    closure: &mut LinkerImplicitSearchClosure,
    routes: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<String, String> {
    let route = physical_input_route(input.path, workspace, canonical_paths)?;
    let (vpath, physical) =
        canonicalize_under_root(Path::new(input.path), workspace, canonical_paths)?;
    let physical = physical.ok_or_else(|| link_error("missing control-file backing path"))?;
    // This bounded lane accepts an explicitly present file. A missing path
    // may make GNU ld search other directories, and `-R <directory>` means
    // rpath instead: neither is a symbol-file closure proven by these bytes.
    if std::fs::canonicalize(&route).map_err(link_error)? != physical {
        return Err(link_error(
            "linker control-file route changed during capture",
        ));
    }
    let limit = match input.kind {
        control_inputs::Kind::SymbolsOnly => MAX_LINK_INPUT_BYTES,
        control_inputs::Kind::RetainSymbols | control_inputs::Kind::ExportDynamicSymbols => {
            MAX_RESPONSE_FILE_BYTES
        }
    };
    let (signature, bytes) = read_stable(&physical, limit).map_err(link_error)?;
    if input.kind == control_inputs::Kind::SymbolsOnly
        && !control_inputs::ordinary_symbol_object(&bytes)
    {
        return Err(link_error(
            "symbol-only input is not an ordinary ELF object; scripts, archives and LTO need additional closure",
        ));
    }
    let object = ObjectId(object_id(&bytes)?);
    if let Some((_, captured_signature, captured_object, _)) = files.get(&vpath) {
        if *captured_signature != signature || captured_object != &object {
            return Err(link_error("linker control file changed during capture"));
        }
    } else {
        files.insert(
            vpath.clone(),
            (physical.clone(), signature, object.clone(), bytes),
        );
    }
    closure.resolved_libraries.push(ResolvedLinkerSearchItem {
        requested_name: format!("control:{}", input.kind.flag()),
        selected_virtual_path: vpath.clone(),
        object,
        earlier_missed_paths: Vec::new(),
    });
    routes.push((route, physical));
    Ok(vpath)
}

fn register_linker_script(
    raw: &str,
    workspace_canon: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
    script_map: &mut BTreeMap<String, (PathBuf, FileSig, TypedDigest, Vec<u8>)>,
    implicit_scripts: &mut Vec<(String, TypedDigest)>,
    input_routes: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<String, String> {
    let (vpath, phys) = canonicalize_under_root(Path::new(raw), workspace_canon, canonical_paths)?;
    let phys = phys.ok_or_else(|| link_error("missing physical linker script path"))?;
    input_routes.push((
        physical_input_route(raw, workspace_canon, canonical_paths)?,
        phys.clone(),
    ));
    if !script_map.contains_key(&vpath) {
        let (sig, bytes) = read_stable(&phys, MAX_RESPONSE_FILE_BYTES).map_err(link_error)?;
        let digest = compute(LINKER_SCRIPT_DOMAIN, &bytes);
        implicit_scripts.push((vpath.clone(), digest.clone()));
        script_map.insert(vpath.clone(), (phys, sig, digest, bytes));
    }
    Ok(vpath)
}

fn register_search_dir(
    raw: &str,
    workspace_canon: &Path,
    canonical_paths: Option<&canonical::CanonicalPaths>,
    search_dirs: &mut Vec<String>,
    search_dirs_phys: &mut Vec<LinkSearchDirectory>,
) -> Result<(String, PathBuf), String> {
    let (vdir, pdir) = canonicalize_under_root(Path::new(raw), workspace_canon, canonical_paths)?;
    let pdir = pdir.ok_or_else(|| link_error("missing physical search dir"))?;
    // Keep the original lookup route for selected thin archives. Resolving a
    // directory alias here would erase the evidence needed to reject or
    // revalidate a later symlink change.
    let route = physical_input_route(raw, workspace_canon, canonical_paths)?;
    search_dirs.push(vdir.clone());
    search_dirs_phys.push(LinkSearchDirectory {
        visible: vdir.clone(),
        physical: pdir.clone(),
        route,
    });
    Ok((vdir, pdir))
}

fn encode_link_bundle_transcript(stdout: &[u8], stderr: &[u8], output_mode: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        LINK_BUNDLE_TRANSCRIPT_MAGIC.len() + 8 + stdout.len() + 8 + stderr.len() + 4,
    );
    out.extend_from_slice(LINK_BUNDLE_TRANSCRIPT_MAGIC);
    out.extend_from_slice(&(stdout.len() as u64).to_le_bytes());
    out.extend_from_slice(stdout);
    out.extend_from_slice(&(stderr.len() as u64).to_le_bytes());
    out.extend_from_slice(stderr);
    out.extend_from_slice(&output_mode.to_le_bytes());
    out
}

const LINK_BUNDLE_TRANSCRIPT_HEADER_BYTES: usize = LINK_BUNDLE_TRANSCRIPT_MAGIC.len() + 8 + 8 + 4;

fn decode_link_bundle_transcript(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, u32), String> {
    let rest = bytes
        .strip_prefix(LINK_BUNDLE_TRANSCRIPT_MAGIC)
        .ok_or_else(|| link_error("corrupt link bundle transcript header"))?;
    if rest.len() < 8 {
        return Err(link_error("truncated link bundle stdout length"));
    }
    let stdout_len = usize::try_from(u64::from_le_bytes(rest[..8].try_into().expect("8 bytes")))
        .map_err(|_| link_error("overflow in link bundle stdout length"))?;
    let rest = &rest[8..];
    let needed_stdout = stdout_len
        .checked_add(8)
        .ok_or_else(|| link_error("overflow in link bundle stdout bounds"))?;
    if rest.len() < needed_stdout {
        return Err(link_error("truncated link bundle stdout payload"));
    }
    let stdout = rest[..stdout_len].to_vec();
    let rest = &rest[stdout_len..];
    let stderr_len = usize::try_from(u64::from_le_bytes(rest[..8].try_into().expect("8 bytes")))
        .map_err(|_| link_error("overflow in link bundle stderr length"))?;
    let rest = &rest[8..];
    let needed_stderr = stderr_len
        .checked_add(4)
        .ok_or_else(|| link_error("overflow in link bundle stderr bounds"))?;
    if rest.len() != needed_stderr {
        return Err(link_error("truncated link bundle stderr/mode payload"));
    }
    let stderr = rest[..stderr_len].to_vec();
    let mode = u32::from_le_bytes(rest[stderr_len..].try_into().expect("4 bytes"));
    if mode & !0o777 != 0 {
        return Err(link_error(
            "invalid special permission bits in link bundle transcript mode",
        ));
    }
    Ok((stdout, stderr, mode))
}

/// Decision returned by [`LiveDependencyLane::decide_native_link`].
#[derive(Debug)]
pub(crate) enum NativeLinkDecision {
    /// Verified cached link bundle ready to install and replay.
    Hit(NativeLinkPendingServe),
    /// Admitted attempt to execute the real linker and capture/commit.
    Execute(NativeLinkAttempt),
    /// Identical link action already in flight on the coordinator.
    InFlight,
    /// Action declined (unclosed search path, unsupported flags, etc.).
    PassThrough(String),
}

/// Admitted exact-link execution attempt bound to `CoordLive`.
#[derive(Debug)]
pub(crate) struct NativeLinkAttempt {
    coord: Arc<CoordLive>,
    request: Arc<PreparedNativeLink>,
    serial: u64,
    authority: Option<AttemptAuthority>,
    settled: bool,
}

/// Staged exact-link capture waiting to commit into `LiveCas` after custody ACK.
#[derive(Debug)]
pub(crate) struct NativeLinkCapturedAttempt {
    attempt: NativeLinkAttempt,
    result: CapturedLocalResult,
}

/// Verified cached exact-link hit ready to materialize and replay via
/// [`LinkResultBundle::replay`].
#[derive(Debug)]
pub(crate) struct NativeLinkPendingServe {
    coord: Arc<CoordLive>,
    request: Arc<PreparedNativeLink>,
    manifest_key: String,
    manifest: CanonicalActionResultManifest,
    transcript_id: TypedDigest,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    output_mode: u32,
}

impl LiveDependencyLane {
    /// Decide whether a prepared exact final-link action is a verified CAS hit,
    /// an admitted miss execution, already in flight, or pass-through.
    pub(crate) fn decide_native_link(
        &self,
        request: Arc<PreparedNativeLink>,
    ) -> NativeLinkDecision {
        match self.decide_native_link_inner(request) {
            Ok(decision) => decision,
            Err(reason) => NativeLinkDecision::PassThrough(reason),
        }
    }

    fn decide_native_link_inner(
        &self,
        request: Arc<PreparedNativeLink>,
    ) -> Result<NativeLinkDecision, String> {
        request.verify_unchanged()?;
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| link_error("no CAS mounted"))?;
        if matches!(
            self.coord.serve_for_subscriber(
                &request.action_key,
                &request.physical_output_dir,
                &request.expected(),
                now_micros(),
                ServeMode::Preview
            ),
            Ok(ServeOutcome::Servable)
        ) {
            let loaded = {
                let mut store = cas
                    .store()
                    .lock()
                    .map_err(|_| link_error("store poisoned"))?;
                store
                    .published_manifest_key(&request.action_key)
                    .map_err(|err| link_error(format!("{err:?}")))?
                    .and_then(|manifest_key| {
                        load_manifest(&mut *store, &manifest_key).and_then(|manifest| {
                            load_bound_transcript(&mut *store, &manifest).and_then(
                                |(transcript_id, raw_transcript)| {
                                    decode_link_bundle_transcript(&raw_transcript).ok().map(
                                        |(stdout, stderr, output_mode)| {
                                            (
                                                manifest_key,
                                                manifest,
                                                transcript_id,
                                                stdout,
                                                stderr,
                                                output_mode,
                                            )
                                        },
                                    )
                                },
                            )
                        })
                    })
            };
            if let Some((manifest_key, manifest, transcript_id, stdout, stderr, output_mode)) =
                loaded
            {
                return Ok(NativeLinkDecision::Hit(NativeLinkPendingServe {
                    coord: Arc::clone(&self.coord),
                    request,
                    manifest_key,
                    manifest,
                    transcript_id,
                    stdout,
                    stderr,
                    output_mode,
                }));
            }
        }

        let key = request.action_key.clone();
        if self
            .coord
            .submitted_actor(&key)
            .map_err(|err| link_error(format!("{err:?}")))?
            .is_some()
        {
            return Ok(NativeLinkDecision::InFlight);
        }
        let worker = self.local_worker()?;
        {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| link_error("store poisoned"))?;
            store
                .upsert_action_entry(&ActionEntryRow {
                    action_key: key.clone(),
                    key_epoch: request.descriptor.key_epoch,
                    projection_epoch: request.descriptor.projection_epoch,
                })
                .map_err(|err| link_error(format!("{err:?}")))?;
        }
        let submission = ActionSubmission::from_snapshot(
            request.descriptor.clone(),
            &request.inputs,
            Arc::clone(&request.snapshot),
            &request.mappings,
        )
        .map_err(|err| link_error(format!("submit snapshot: {err:?}")))?;
        if submission.key() != key {
            return Err(link_error("submission key differs from exact link key"));
        }
        let join = JoinRequest {
            operation: BuildOperationId(u128::from(
                OPERATION_SERIAL.fetch_add(1, Ordering::Relaxed),
            )),
            kind: SubscriberKind::ForegroundAgent,
            queue_priority: 200,
            deadline_unix_micros: None,
            presentation: compute(
                "rabs.native-link.presentation.v1",
                request.output_name.as_bytes(),
            ),
            requirements: SubscriptionRequirements::unrestricted(),
        };
        self.coord
            .submit_action(submission, join, now_micros(), 0)
            .map_err(|err| link_error(format!("submit_action: {err:?}")))?;
        let Some(serial) = self
            .coord
            .claim_submitted_dispatch(&key)
            .map_err(|err| link_error(format!("{err:?}")))?
        else {
            return Ok(NativeLinkDecision::InFlight);
        };
        let mut attempt = NativeLinkAttempt {
            coord: Arc::clone(&self.coord),
            request,
            serial,
            authority: None,
            settled: false,
        };
        attempt.authority = Some(
            self.coord
                .begin_claimed_dispatch(&key, serial, &worker, LOCAL_LEASE_TTL_MS)
                .map_err(|err| link_error(format!("{err:?}")))?,
        );
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
            AttemptState::Running,
        ] {
            attempt.advance(state)?;
        }
        Ok(NativeLinkDecision::Execute(attempt))
    }
}

impl NativeLinkAttempt {
    pub(crate) fn execution_env(&self) -> &[(String, String)] {
        &self.request.env
    }

    pub(crate) fn action_key(&self) -> &TypedDigest {
        &self.request.action_key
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
                    .ok_or_else(|| link_error("attempt not admitted"))?,
                state,
            )
            .map_err(|err| link_error(format!("{err:?}")))
    }

    fn settle(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let settled = self.authority.as_ref().is_some_and(|authority| {
            settle_completed_dispatch(&self.coord, self.action_key(), self.serial, authority)
                .is_ok()
        });
        if !settled {
            self.coord
                .release_dispatch_claim(self.action_key(), self.serial);
        }
    }

    /// Validate the real linker's exit code, outputs, stdout, and stderr
    /// atomically through [`LinkResultBundle::bundle`], staging all blobs for
    /// coordinator publication. Non-zero exit codes are NEVER bundled.
    pub(crate) fn capture(
        self,
        report: &CompletionReport,
    ) -> Result<NativeLinkCapturedAttempt, String> {
        self.advance(AttemptState::ProcessExited)?;
        if report.signal.is_some() {
            return Err(link_error("linker terminated by signal; refusing bundle"));
        }
        let exit_code = report
            .exit_code
            .ok_or_else(|| link_error("missing linker exit code"))?;
        if report
            .stdout
            .len()
            .saturating_add(report.stderr.len())
            .saturating_add(LINK_BUNDLE_TRANSCRIPT_HEADER_BYTES)
            > MAX_TRANSCRIPT_BYTES
        {
            return Err(link_error("linker transcript exceeds capture budget"));
        }

        // Reject failed links BEFORE touching CAS blobs through `LinkResultBundle::bundle`!
        if exit_code != 0 {
            let refusal = LinkResultBundle::bundle(&StockLinkOutcome {
                outputs: Vec::new(),
                stdout: report.stdout.clone(),
                stderr: report.stderr.clone(),
                exit_code,
            })
            .unwrap_err();
            return Err(link_error(format!(
                "link failed and will never be cached: {refusal:?}"
            )));
        }

        self.request.verify_unchanged()?;
        self.advance(AttemptState::HarvestingOutputs)?;
        self.advance(AttemptState::UploadingOutputs)?;

        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| link_error("no CAS mounted"))?;
        let capture = output_capture::stage_output(
            cas,
            &self.request.physical_output,
            MAX_LINK_OUTPUT_BYTES,
        )?;
        let known = capture.known();
        known.verify_generation()?;
        let output_meta = std::fs::symlink_metadata(&self.request.physical_output)
            .map_err(|err| link_error(format!("stat linked output: {err}")))?;
        if !output_meta.is_file() || FileSig::of(&output_meta) != known.sig {
            return Err(link_error(
                "linked output changed while reading permissions",
            ));
        }
        let output_mode = output_meta.mode() & 0o777;

        // Atomic validation via `rabs_cas::link_bundle::LinkResultBundle::bundle`!
        let stock = StockLinkOutcome {
            outputs: vec![LinkOutput {
                logical_name: self.request.output_name.clone(),
                digest: known.digest.clone(),
            }],
            stdout: report.stdout.clone(),
            stderr: report.stderr.clone(),
            exit_code,
        };
        let bundle = LinkResultBundle::bundle(&stock).map_err(|refusal: BundleRefusal| {
            link_error(format!("LinkResultBundle refused capture: {refusal:?}"))
        })?;
        let replayed = bundle.replay();
        if !equivalent_to_stock(&replayed, &stock) {
            return Err(link_error(
                "LinkResultBundle replay failed stock equivalence check",
            ));
        }

        let authority = self
            .authority
            .clone()
            .ok_or_else(|| link_error("attempt not admitted"))?;
        let pins = CapturePins::new(Arc::clone(cas), &authority);
        let mut staged = vec![StagedCaptureObject::Output(Box::new(capture))];
        let outputs = vec![LogicalOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::new(self.request.output_name.as_bytes().to_vec()),
            object: ObjectId(known.digest.clone()),
        }];
        staged.push(StagedCaptureObject::BundleRoot(outputs.clone()));

        let transcript_payload =
            encode_link_bundle_transcript(&replayed.stdout, &replayed.stderr, output_mode);
        let transcript = stage_metadata(&mut staged, transcript_payload, ObjectClass::Source)?;
        let json_bytes = |value: serde_json::Value| serde_json::to_vec(&value).map_err(link_error);

        let evidence_parts = [
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind": "rabs-native-link-snapshot-v1",
                    "input_manifest": digest_key(&self.request.descriptor.action_inputs),
                    "snapshot_sha256": self.request.snapshot.closure_digest().iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    "mappings": self.request.mappings,
                }))?,
            )?,
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind": "rabs-native-link-inputs-v1",
                    "linker_family": format!("{:?}", self.request.linker_profile.family),
                    "linker_version": self.request.linker_profile.version_line,
                    "linker_profile_identity": digest_key(&self.request.linker_profile.profile_identity()),
                    "output_class": format!("{:?}", self.request.normalized.output_class),
                    "response_files": self.request.implicit_closure.response_files.iter().map(|(p, d)| serde_json::json!({"path": p, "digest": digest_key(d)})).collect::<Vec<_>>(),
                    "linker_scripts": self.request.implicit_closure.implicit_linker_scripts.iter().map(|(p, d)| serde_json::json!({"path": p, "digest": digest_key(d)})).collect::<Vec<_>>(),
                    "search_directories": self.request.implicit_closure.search_directories,
                }))?,
            )?,
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind": "rabs-native-link-process-v1",
                    "exit_code": 0,
                    "stdout_bytes": replayed.stdout.len(),
                    "stderr_bytes": replayed.stderr.len(),
                    "output_mode": format!("{output_mode:o}"),
                    "output": digest_key(&known.digest),
                    "bundle_transcript": digest_key(&transcript.0),
                }))?,
            )?,
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind": "rabs-native-link-provenance-v1",
                    "attempt": self.attempt_hex(),
                    "generation": format!("{:032x}", authority.action_generation.generation_id.0),
                    "worker": authority.worker_peer_id.0,
                    "finished_unix_micros": now_micros(),
                    "rabsd_version": env!("CARGO_PKG_VERSION"),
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
            canonical_descriptor_digest: self.request.descriptor_digest.clone(),
            key_epoch: self.request.descriptor.key_epoch,
            projection_epoch: self.request.descriptor.projection_epoch,
            result_kind: ResultKind::Success,
            artifact_bundle_root: None,
            logical_outputs: outputs,
            semantic_result_digest: self.request.descriptor_digest.clone(),
            observable_result_digest: self.request.descriptor_digest.clone(),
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
        .map_err(|err| link_error(format!("offer build pass 1: {err:?}")))?;
        let manifest_bytes = encode_manifest_v1(&stamped.manifest);
        let manifest_id =
            stage_metadata(&mut staged, manifest_bytes.clone(), ObjectClass::DepInfo)?;
        let bundle_ev = evidence(&manifest_id);
        let evidence_id = stage_bytes(
            &mut staged,
            json_bytes(serde_json::json!({
                "kind": "rabs-attempt-evidence-bundle-v1",
                "action_key": digest_key(&bundle_ev.action_key),
                "manifest": digest_key(&bundle_ev.canonical_result_manifest_id.0),
                "snapshot": digest_key(&bundle_ev.execution_snapshot_root.0),
                "observed_inputs": digest_key(&bundle_ev.observed_input_report.0),
                "process": digest_key(&bundle_ev.raw_process_and_event_evidence.0),
                "provenance": digest_key(&bundle_ev.provenance_receipt.0),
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
        .map_err(|err| link_error(format!("offer build pass 2: {err:?}")))?;
        if encode_manifest_v1(&offer.manifest) != manifest_bytes {
            return Err(link_error("manifest changed during stamping"));
        }
        self.advance(AttemptState::PreparedResultOffered)?;
        Ok(NativeLinkCapturedAttempt {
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
            .ok_or_else(|| link_error("no CAS mounted"))?;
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
            .commit_offer(&offer, &self.request.descriptor_digest)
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
        if outcome == CompletionOutcome::Committed {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| link_error("store poisoned"))?;
            store
                .record_decision_receipt(
                    LIVE_TRANSCRIPT_RECEIPT,
                    &digest_key(self.action_key()),
                    0,
                    &digest_key(&transcript.0),
                    "verified exact native link bundle transcript",
                )
                .map_err(|err| link_error(format!("{err:?}")))?;
        }
        Ok((outcome, known))
    }
}

impl Drop for NativeLinkAttempt {
    fn drop(&mut self) {
        self.settle();
    }
}

impl NativeLinkCapturedAttempt {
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

impl NativeLinkPendingServe {
    pub(crate) fn action_key(&self) -> &TypedDigest {
        &self.request.action_key
    }

    pub(crate) fn manifest_key(&self) -> &str {
        &self.manifest_key
    }

    fn verify_transcript(&self) -> Result<(), String> {
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| link_error("no CAS mounted"))?;
        let mut store = cas
            .store()
            .lock()
            .map_err(|_| link_error("store poisoned"))?;
        if bound_transcript_id(&mut *store, &self.manifest).as_ref() != Some(&self.transcript_id) {
            return Err(link_error(
                "native link bundle transcript unavailable or quarantined",
            ));
        }
        Ok(())
    }

    /// Materialize the verified linked artifact and replay its atomic
    /// [`LinkResultBundle`] (`stdout`, `stderr`, executable mode bits).
    pub(crate) fn install(self) -> InstallResult {
        if let Err(reason) = self
            .request
            .verify_unchanged()
            .and_then(|()| self.verify_transcript())
        {
            return InstallResult::Declined(reason);
        }
        match self.coord.serve_cached_result(
            self.action_key(),
            &self.manifest_key,
            &self.request.physical_output_dir,
            &self.request.expected(),
            now_micros(),
            None,
        ) {
            Ok(ServeOutcome::Served { files }) => {
                struct VerifiedLinkReplay {
                    stdout: Vec<u8>,
                    stderr: Vec<u8>,
                    installed: Vec<KnownOutput>,
                }
                let verified = (|| -> Result<VerifiedLinkReplay, String> {
                    if files != vec![self.request.physical_output.clone()] {
                        return Err(link_error("installed link output set differs"));
                    }
                    let committed = committed_output(&self.manifest, &files[0])?;
                    let mode = if self.output_mode == 0 {
                        self.request.default_output_mode()
                    } else {
                        self.output_mode
                    };
                    std::fs::set_permissions(&files[0], std::fs::Permissions::from_mode(mode))
                        .map_err(|err| link_error(format!("chmod linked output: {err}")))?;
                    let installed = known_installed_output(&files[0], &committed.object.0)?;
                    self.verify_transcript()?;
                    installed.verify_generation()?;

                    // Replay through `rabs_cas::link_bundle::LinkResultBundle` to
                    // verify atomic stock equivalence before returning to wrapper!
                    let stock = StockLinkOutcome {
                        outputs: vec![LinkOutput {
                            logical_name: self.request.output_name.clone(),
                            digest: committed.object.0.clone(),
                        }],
                        stdout: self.stdout.clone(),
                        stderr: self.stderr.clone(),
                        exit_code: 0,
                    };
                    let bundle = LinkResultBundle::bundle(&stock).map_err(|refusal| {
                        link_error(format!("LinkResultBundle replay invalid: {refusal:?}"))
                    })?;
                    let replayed = bundle.replay();
                    if !equivalent_to_stock(&replayed, &stock) {
                        return Err(link_error(
                            "replayed link bundle diverged from committed stock",
                        ));
                    }
                    Ok(VerifiedLinkReplay {
                        stdout: replayed.stdout,
                        stderr: replayed.stderr,
                        installed: vec![installed],
                    })
                })();
                match verified {
                    Ok(replayed) => InstallResult::ServedWithStdout {
                        stdout: replayed.stdout,
                        transcript: replayed.stderr,
                        installed: replayed.installed,
                    },
                    Err(reason) => InstallResult::OutputExposedFault(reason),
                }
            }
            Ok(other) => InstallResult::Declined(format!("{other:?}")),
            Err(reason) => native_archive::native_install_failure_pub(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::janitor::store::mount_and_reconcile;
    use rabs_cas::publication::OfferRefusal;
    use rabs_key::native_header_closure::{HeaderRead, NativeHeaderClosure, enforce_closed_view};
    use rabs_protocol::generation::{AttemptId, ExecutionLeaseId, LeaseRenewalSeq};

    #[test]
    fn link_environment_preserves_every_value_without_order_fragmentation() {
        let base = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        let original = LinkEnvironment::capture(&base).unwrap();
        assert_eq!(original.digest.domain, "rabs.link-env.v2");
        for name in [
            "LDEMULATION",
            "GNUTARGET",
            "LIBRARY_PATH",
            "LANG",
            "LC_MESSAGES",
            "LD_RUN_PATH",
            "HOME",
            "PWD",
            "TMPDIR",
            "CUSTOM_LINKER_INPUT",
        ] {
            let mut values = base.clone();
            values.push((name.into(), String::new()));
            let empty = LinkEnvironment::capture(&values).unwrap();
            assert_ne!(original.digest, empty.digest, "absent vs empty {name}");

            values.last_mut().unwrap().1 = "first value".into();
            let first = LinkEnvironment::capture(&values).unwrap();
            assert_ne!(empty.digest, first.digest, "empty vs populated {name}");
            assert!(first.values.contains(&(name.into(), "first value".into())));

            values.last_mut().unwrap().1 = "second value".into();
            let second = LinkEnvironment::capture(&values).unwrap();
            assert_ne!(first.digest, second.digest, "changed {name}");
            values.reverse();
            let reordered = LinkEnvironment::capture(&values).unwrap();
            assert_eq!(second.values, reordered.values);
            assert_eq!(second.digest, reordered.digest);
        }
    }

    #[test]
    fn link_environment_rejects_ambiguous_bindings_without_disclosing_values() {
        let secret = "private-value-must-not-appear";
        for values in [
            vec![(String::new(), secret.into())],
            vec![(format!("NAME={secret}"), secret.into())],
            vec![(format!("NAME\0{secret}"), secret.into())],
            vec![("NAME".into(), format!("{secret}\0"))],
            vec![
                ("NAME".into(), secret.into()),
                ("NAME".into(), "different".into()),
            ],
            vec![
                ("NAME".into(), secret.into()),
                ("NAME".into(), secret.into()),
            ],
        ] {
            let error = LinkEnvironment::capture(&values).err().unwrap();
            assert_eq!(
                error,
                "native-link: invalid or duplicate environment binding"
            );
            assert!(!error.contains(secret));
        }
    }

    #[test]
    fn compiler_driver_recognition_survives_target_and_version_suffixes() {
        for program in [
            "/usr/bin/cc",
            "/usr/bin/gcc-14",
            "/usr/bin/x86_64-linux-gnu-gcc-14",
            "/usr/bin/aarch64-linux-gnu-g++-14.2",
            "/usr/bin/x86_64-linux-gnu-clang-19",
            "/usr/bin/aarch64-linux-gnu-clang++-19.1",
        ] {
            assert!(is_cc_driver_name(program), "{program}");
        }
        for program in [
            "/usr/bin/ld",
            "/usr/bin/ld.lld",
            "/usr/bin/ld.gold",
            "/usr/bin/wild",
        ] {
            assert!(!is_cc_driver_name(program), "{program}");
        }
    }

    fn boot_live_lane() -> (tempfile::TempDir, Arc<CoordLive>, LiveDependencyLane) {
        let dir = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(dir.path()).expect("mount LiveCas"));
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority("m5-native-link-test")
            .expect("boot authority");
        coord.mark_up();
        let lane = LiveDependencyLane::new(Arc::clone(&coord));
        (dir, coord, lane)
    }

    fn run_real_command(program: &str, args: &[&str], cwd: &Path) -> std::process::Output {
        Command::new(program)
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("SOURCE_DATE_EPOCH", "1700000000")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn native tool")
    }

    /// Run the program a link just wrote. A child that another test forks at
    /// that moment holds the program's write descriptor until it execs, and
    /// starting the program then fails with "Text file busy". Retry only that.
    fn run_linked_app(worktree: &Path) -> std::process::Output {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            match Command::new(worktree.join("app")).output() {
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                output => return output.expect("run the linked program"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn prepare_control_link(
        worktree: &Path,
        argv: &[String],
    ) -> Result<PreparedNativeLink, String> {
        PreparedNativeLink::prepare(NativeLinkRequest {
            argv,
            cwd: worktree.to_str().unwrap(),
            env: &[
                ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
                ("LC_ALL".to_owned(), "C".to_owned()),
            ],
            canonical_paths: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn build_control_fixture(worktree: &Path) {
        std::fs::write(
            worktree.join("input.c"),
            "extern int absolute_value;\n\
             int *symbol_location(void) { return &absolute_value; }\n\
             int retained_first(void) { return 7; }\n\
             int retained_second(void) { return 11; }\n\
             int listed_first(void) { return 17; }\n\
             int listed_second(void) { return 19; }\n\
             int calls(void) { return retained_first() + retained_second(); }\n",
        )
        .unwrap();
        let compiled = run_real_command(
            "/usr/bin/cc",
            &["-O0", "-g0", "-fPIC", "-c", "input.c", "-o", "input.o"],
            worktree,
        );
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn real_linker_environment_change_cannot_replay_a_verified_success() {
        let (_cas_dir, coord, lane) = boot_live_lane();
        let argv: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("LDEMULATION".into(), "elf_x86_64".into()),
        ];
        let prepare = |worktree: &Path, environment: &[(String, String)]| {
            Arc::new(
                PreparedNativeLink::prepare(NativeLinkRequest {
                    argv: &argv,
                    cwd: worktree.to_str().unwrap(),
                    env: environment,
                    canonical_paths: None,
                })
                .unwrap(),
            )
        };
        let run = |worktree: &Path, attempt: &NativeLinkAttempt| {
            Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir(worktree)
                .env_clear()
                .envs(
                    attempt
                        .execution_env()
                        .iter()
                        .map(|(name, value)| (name, value)),
                )
                .stdin(Stdio::null())
                .output()
                .expect("run GNU ld with the exact admitted environment")
        };
        let report = |out: &std::process::Output| CompletionReport {
            exit_code: out.status.code(),
            signal: None,
            stdout: out.stdout.clone(),
            stderr: out.stderr.clone(),
        };

        // One cold publication and two independent executions earn the
        // existing trust ladder. No fixture promotes serving directly.
        let mut sources = Vec::new();
        let mut expected = None;
        let mut successful_key = None;
        for _ in 0..3 {
            let worktree = crate::test_util::private_tempdir();
            build_control_fixture(worktree.path());
            let prepared = prepare(worktree.path(), &env);
            successful_key = Some(prepared.action_key.clone());
            let NativeLinkDecision::Execute(attempt) = lane.decide_native_link(prepared) else {
                panic!("a fresh verification sample must execute the real linker");
            };
            let out = run(worktree.path(), &attempt);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let (outcome, _) = attempt.capture(&report(&out)).unwrap().publish();
            assert!(matches!(
                outcome,
                CompletionOutcome::Committed | CompletionOutcome::Verified
            ));
            let bytes = std::fs::read(worktree.path().join("combined.o")).unwrap();
            if let Some(expected) = &expected {
                assert_eq!(&bytes, expected);
            } else {
                expected = Some(bytes);
            }
            sources.push(worktree);
        }

        let hit_tree = crate::test_util::private_tempdir();
        build_control_fixture(hit_tree.path());
        let mut reordered = env.clone();
        reordered.reverse();
        let hit = prepare(hit_tree.path(), &reordered);
        assert_eq!(Some(&hit.action_key), successful_key.as_ref());
        let NativeLinkDecision::Hit(pending) = lane.decide_native_link(hit) else {
            panic!("the same complete environment must reuse the verified result");
        };
        assert!(matches!(
            pending.install(),
            InstallResult::ServedWithStdout { .. }
        ));
        assert_eq!(
            std::fs::read(hit_tree.path().join("combined.o")).unwrap(),
            expected.unwrap()
        );

        // GNU ld's emulation changes actual execution: the existing 64-bit
        // object cannot become a 32-bit relocatable. The old seven-name key
        // collided here and would have returned the cached successful object.
        let failed_tree = crate::test_util::private_tempdir();
        build_control_fixture(failed_tree.path());
        let mut changed = env;
        changed.last_mut().unwrap().1 = "elf_i386".into();
        let failed = prepare(failed_tree.path(), &changed);
        let failed_key = failed.action_key.clone();
        assert_ne!(Some(&failed_key), successful_key.as_ref());
        let NativeLinkDecision::Execute(attempt) = lane.decide_native_link(failed) else {
            panic!("changed linker environment must execute, never reuse the prior success");
        };
        let out = run(failed_tree.path(), &attempt);
        assert!(
            !out.status.success(),
            "GNU ld must reject incompatible emulation"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("elf32-i386"));
        assert!(
            attempt
                .capture(&report(&out))
                .err()
                .unwrap()
                .contains("will never be cached")
        );
        assert!(
            coord
                .live_cas()
                .unwrap()
                .store()
                .lock()
                .unwrap()
                .published_manifest_key(&failed_key)
                .unwrap()
                .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gcc_compiler_path_binds_the_selected_linker_contents() {
        use std::io::Write as _;

        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let tools = worktree.path().join("selected-tools");
        std::fs::create_dir(&tools).unwrap();
        let selected_linker = tools.join("ld");
        std::fs::copy("/usr/bin/ld", &selected_linker).unwrap();
        let argv = [
            "/usr/bin/gcc",
            "-nostdlib",
            "-r",
            "-Wl,--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        let run = |prepared: &PreparedNativeLink| {
            let out = Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir(worktree.path())
                .env_clear()
                .envs(prepared.env.iter().map(|(name, value)| (name, value)))
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::read(worktree.path().join("combined.o")).unwrap()
        };

        for compiler_path in [tools.to_str().unwrap().to_owned(), "selected-tools".into()] {
            let env = [
                ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
                ("LC_ALL".to_owned(), "C".to_owned()),
                ("COMPILER_PATH".to_owned(), compiler_path),
            ];
            let prepare = || {
                PreparedNativeLink::prepare(NativeLinkRequest {
                    argv: &argv,
                    cwd: worktree.path().to_str().unwrap(),
                    env: &env,
                    canonical_paths: None,
                })
                .unwrap()
            };
            let original = prepare();
            assert_eq!(
                original.underlying_linker.as_ref().map(|(path, _)| path),
                Some(&std::fs::canonicalize(&selected_linker).unwrap()),
                "the driver-selected linker comes from COMPILER_PATH in the request cwd"
            );
            original.verify_unchanged().unwrap();
            let before = run(&original);

            // Keep the selected path, compiler, environment and valid ELF
            // program unchanged while replacing its content identity.
            // Appending bytes avoids depending on a second installed ld.
            std::fs::OpenOptions::new()
                .append(true)
                .open(&selected_linker)
                .unwrap()
                .write_all(b"\nrabs compiler-path identity regression\n")
                .unwrap();
            assert!(
                original
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("underlying linker binary changed")
            );
            let changed = prepare();
            assert_eq!(
                original.descriptor.environment,
                changed.descriptor.environment
            );
            assert_ne!(original.descriptor.toolchain, changed.descriptor.toolchain);
            assert_ne!(original.action_key, changed.action_key);
            assert_eq!(
                run(&changed),
                before,
                "the copied ld still executes a real link"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn distinct_real_linkers(worktree: &Path) -> (PathBuf, PathBuf) {
        use std::io::Write as _;

        let first = worktree.join("first-ld");
        let second = worktree.join("second-ld");
        std::fs::copy("/usr/bin/ld", &first).unwrap();
        std::fs::copy("/usr/bin/ld", &second).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&second)
            .unwrap()
            .write_all(b"\nrabs lookup-route binary identity regression\n")
            .unwrap();
        (first, second)
    }

    #[cfg(target_os = "linux")]
    fn run_exact_link(worktree: &Path, argv: &[String], prepared: &PreparedNativeLink) -> Vec<u8> {
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(worktree)
            .env_clear()
            .envs(prepared.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(&prepared.physical_output).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_linker_primary_symlink_route_is_revalidated() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let (first, second) = distinct_real_linkers(worktree.path());
        let selected = worktree.path().join("selected-ld");
        std::os::unix::fs::symlink(&first, &selected).unwrap();
        let argv = [
            "./selected-ld",
            "-r",
            "--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        let original = prepare_control_link(worktree.path(), &argv).unwrap();
        original.verify_unchanged().unwrap();
        let before = run_exact_link(worktree.path(), &argv, &original);
        assert_eq!(
            original.descriptor.execution_semantics.domain,
            "rabs.link-exec-semantics.v3"
        );

        std::os::unix::fs::symlink(&first, worktree.path().join("alternate-ld")).unwrap();
        let mut alias_argv = argv.clone();
        alias_argv[0] = "./alternate-ld".into();
        let alias = prepare_control_link(worktree.path(), &alias_argv).unwrap();
        assert_eq!(original.descriptor.toolchain, alias.descriptor.toolchain);
        assert_eq!(
            original.descriptor.environment,
            alias.descriptor.environment
        );
        assert_eq!(
            original.descriptor.normalized_invocation,
            alias.descriptor.normalized_invocation
        );
        assert_ne!(
            original.descriptor.execution_semantics,
            alias.descriptor.execution_semantics
        );
        assert_ne!(original.action_key, alias.action_key);
        assert_eq!(run_exact_link(worktree.path(), &alias_argv, &alias), before);

        let replacement = worktree.path().join("replacement-ld");
        std::os::unix::fs::symlink(&second, &replacement).unwrap();
        std::fs::rename(replacement, selected).unwrap();
        assert_eq!(
            FileSig::of(&std::fs::metadata(&first).unwrap()),
            original.linker_sig
        );
        assert!(
            original
                .verify_unchanged()
                .unwrap_err()
                .contains("linker lookup route changed")
        );
        let changed = prepare_control_link(worktree.path(), &argv).unwrap();
        assert_eq!(
            original.descriptor.environment,
            changed.descriptor.environment
        );
        assert_ne!(original.descriptor.toolchain, changed.descriptor.toolchain);
        assert_ne!(original.action_key, changed.action_key);
        changed.verify_unchanged().unwrap();
        assert_eq!(run_exact_link(worktree.path(), &argv, &changed), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_linker_path_uses_request_cwd_and_executable_precedence() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let (first, second) = distinct_real_linkers(worktree.path());
        for directory in ["early", "late"] {
            std::fs::create_dir(worktree.path().join(directory)).unwrap();
        }
        std::os::unix::fs::symlink(&first, worktree.path().join("late/selected-ld")).unwrap();
        std::os::unix::fs::symlink(&first, worktree.path().join("selected-ld")).unwrap();
        let argv = [
            "selected-ld",
            "-r",
            "--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        let prepare = |path: &str| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: worktree.path().to_str().unwrap(),
                env: &[("PATH".into(), path.into()), ("LC_ALL".into(), "C".into())],
                canonical_paths: None,
            })
            .unwrap()
        };
        let relative = prepare("early:late");
        let empty = prepare("early::late");
        assert_eq!(
            relative.linker_route,
            worktree.path().join("late/selected-ld")
        );
        assert_eq!(empty.linker_route, worktree.path().join("selected-ld"));
        let before = run_exact_link(worktree.path(), &argv, &relative);
        assert_eq!(run_exact_link(worktree.path(), &argv, &empty), before);
        assert!(
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: worktree.path().to_str().unwrap(),
                env: &[],
                canonical_paths: None,
            })
            .unwrap_err()
            .contains("requires an explicit PATH")
        );

        // A new nonexecutable file does not shadow the selected executable.
        // Making it executable must invalidate both witnesses even though
        // their previously selected binary survives unchanged.
        std::fs::set_permissions(&second, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&second, worktree.path().join("early/selected-ld")).unwrap();
        for prepared in [&relative, &empty] {
            prepared.verify_unchanged().unwrap();
            assert_eq!(run_exact_link(worktree.path(), &argv, prepared), before);
        }
        std::fs::set_permissions(&second, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (path, original) in [("early:late", &relative), ("early::late", &empty)] {
            assert_eq!(
                FileSig::of(&std::fs::metadata(&first).unwrap()),
                original.linker_sig
            );
            assert!(
                original
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("linker lookup route changed")
            );
            let changed = prepare(path);
            assert_eq!(
                original.descriptor.environment,
                changed.descriptor.environment
            );
            assert_ne!(original.action_key, changed.action_key);
            changed.verify_unchanged().unwrap();
            assert_eq!(run_exact_link(worktree.path(), &argv, &changed), before);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gcc_aliases_use_one_driver_classification() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        std::fs::copy("/usr/bin/gcc", worktree.path().join("compiler-identity")).unwrap();
        std::os::unix::fs::symlink("compiler-identity", worktree.path().join("gcc")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/gcc", worktree.path().join("opaque-alias")).unwrap();
        let helper_dir = worktree.path().join("helper-tools");
        std::fs::create_dir(&helper_dir).unwrap();
        install_real_collect2(worktree.path(), &helper_dir);
        let env = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("COMPILER_PATH".into(), "helper-tools".into()),
        ];
        for program in ["./gcc", "./opaque-alias"] {
            let argv = [
                program,
                "-nostdlib",
                "-fno-use-linker-plugin",
                "-r",
                "-Wl,--build-id=none",
                "input.o",
                "-o",
                "combined.o",
            ]
            .map(str::to_owned);
            let prepared = PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: worktree.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap();
            assert_eq!(prepared.normalized.style, DriverStyle::CcDriver);
            assert!(prepared.underlying_linker.is_some());
            prepared.verify_unchanged().unwrap();
            assert!(!run_exact_link(worktree.path(), &argv, &prepared).is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    fn install_real_collect2(worktree: &Path, directory: &Path) -> PathBuf {
        let out = run_real_command("/usr/bin/gcc", &["-print-prog-name=collect2"], worktree);
        assert!(out.status.success());
        let reported = std::str::from_utf8(&out.stdout)
            .unwrap()
            .strip_suffix('\n')
            .unwrap();
        let route = resolve_executable(
            Path::new(reported),
            &[("PATH".into(), "/usr/bin:/bin".into())],
            worktree,
        )
        .unwrap();
        let canonical = std::fs::canonicalize(route).unwrap();
        std::os::unix::fs::symlink(&canonical, directory.join("collect2")).unwrap();
        canonical
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gcc_compiler_path_routes_are_revalidated() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let (first, second) = distinct_real_linkers(worktree.path());
        let argv = [
            "/usr/bin/gcc",
            "-nostdlib",
            "-r",
            "-Wl,--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        for (index, absolute) in [false, true].into_iter().enumerate() {
            // Leading spaces in the relative route must survive the driver's
            // output parsing; trimming would select a different filename.
            let early_name = format!(" early-{index}");
            let late_name = format!(" late-{index}");
            let early = worktree.path().join(&early_name);
            let late = worktree.path().join(&late_name);
            std::fs::create_dir(&early).unwrap();
            std::fs::create_dir(&late).unwrap();
            std::os::unix::fs::symlink(&first, late.join("ld")).unwrap();
            let compiler_path = if absolute {
                format!("{}:{}", early.display(), late.display())
            } else {
                format!("{early_name}:{late_name}")
            };
            let env = [
                ("PATH".into(), "/usr/bin:/bin".into()),
                (
                    "LC_ALL".into(),
                    if absolute { "fr_FR.utf8" } else { "C" }.into(),
                ),
                ("COMPILER_PATH".into(), compiler_path),
            ];
            let prepare = || {
                PreparedNativeLink::prepare(NativeLinkRequest {
                    argv: &argv,
                    cwd: worktree.path().to_str().unwrap(),
                    env: &env,
                    canonical_paths: None,
                })
                .unwrap()
            };
            let original = prepare();
            assert_eq!(original.underlying_linker.as_ref().unwrap().0, first);
            assert_eq!(
                original.underlying_linker_route.as_ref().unwrap(),
                &late.join("ld")
            );
            original.verify_unchanged().unwrap();
            let before = run_exact_link(worktree.path(), &argv, &original);
            std::os::unix::fs::symlink(&second, late.join("replacement-ld")).unwrap();
            std::fs::rename(late.join("replacement-ld"), late.join("ld")).unwrap();
            assert_eq!(
                FileSig::of(&std::fs::metadata(&first).unwrap()),
                original.underlying_linker.as_ref().unwrap().1,
            );
            assert!(
                original
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("underlying linker lookup route changed")
            );
            let retargeted = prepare();
            assert_eq!(
                original.descriptor.environment,
                retargeted.descriptor.environment
            );
            assert_ne!(
                original.descriptor.toolchain,
                retargeted.descriptor.toolchain
            );
            assert_ne!(original.action_key, retargeted.action_key);
            retargeted.verify_unchanged().unwrap();
            assert_eq!(run_exact_link(worktree.path(), &argv, &retargeted), before);

            std::os::unix::fs::symlink(&first, early.join("ld")).unwrap();
            assert_eq!(
                FileSig::of(&std::fs::metadata(&second).unwrap()),
                retargeted.underlying_linker.as_ref().unwrap().1,
            );
            assert!(
                retargeted
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("underlying linker lookup route changed")
            );
            let earlier = prepare();
            assert_ne!(retargeted.action_key, earlier.action_key);
            assert_eq!(original.descriptor.toolchain, earlier.descriptor.toolchain);
            assert_eq!(
                original.descriptor.environment,
                earlier.descriptor.environment
            );
            assert_ne!(
                original.descriptor.execution_semantics,
                earlier.descriptor.execution_semantics
            );
            assert_ne!(original.action_key, earlier.action_key);
            earlier.verify_unchanged().unwrap();
            assert_eq!(run_exact_link(worktree.path(), &argv, &earlier), before);

            // collect2 searches real-ld before any plain ld, including an ld
            // earlier in COMPILER_PATH. The named ld query misses this route.
            std::os::unix::fs::symlink(&second, late.join("real-ld")).unwrap();
            assert!(
                earlier
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("underlying linker lookup route changed")
            );
            let real_ld = prepare();
            assert_eq!(
                real_ld.underlying_linker_route.as_ref().unwrap(),
                &late.join("real-ld")
            );
            assert_eq!(real_ld.underlying_linker.as_ref().unwrap().0, second);
            assert_ne!(earlier.action_key, real_ld.action_key);
            real_ld.verify_unchanged().unwrap();
            assert_eq!(run_exact_link(worktree.path(), &argv, &real_ld), before);
            std::os::unix::fs::symlink(&first, late.join("replacement-real-ld")).unwrap();
            std::fs::rename(late.join("replacement-real-ld"), late.join("real-ld")).unwrap();
            assert!(
                real_ld
                    .verify_unchanged()
                    .unwrap_err()
                    .contains("underlying linker lookup route changed")
            );
            let retargeted_real = prepare();
            assert_ne!(real_ld.action_key, retargeted_real.action_key);
            assert_eq!(
                run_exact_link(worktree.path(), &argv, &retargeted_real),
                before
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_collect2_route_and_binary_are_revalidated() {
        use std::io::Write as _;

        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let helpers = worktree.path().join("helper-tools");
        std::fs::create_dir(&helpers).unwrap();
        let original_binary = install_real_collect2(worktree.path(), &helpers);
        let replacement_binary = worktree.path().join("replacement-collect2");
        std::fs::copy(&original_binary, &replacement_binary).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&replacement_binary)
            .unwrap()
            .write_all(b"\nrabs collect2 replacement identity\n")
            .unwrap();
        let argv = [
            "/usr/bin/gcc",
            "-nostdlib",
            "-fno-use-linker-plugin",
            "-r",
            "-Wl,--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        let env = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("COMPILER_PATH".into(), "helper-tools".into()),
        ];
        let prepare = || {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: worktree.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let original = prepare();
        original.verify_unchanged().unwrap();
        let before = run_exact_link(worktree.path(), &argv, &original);
        std::os::unix::fs::symlink(&replacement_binary, helpers.join("replacement")).unwrap();
        std::fs::rename(helpers.join("replacement"), helpers.join("collect2")).unwrap();
        assert_eq!(
            FileSig::of(&std::fs::metadata(&original_binary).unwrap()),
            original.collect2.as_ref().unwrap().sig
        );
        assert!(
            original
                .verify_unchanged()
                .unwrap_err()
                .contains("collect2 lookup route changed")
        );
        let changed = prepare();
        assert_eq!(original.underlying_linker, changed.underlying_linker);
        assert_eq!(
            original.descriptor.environment,
            changed.descriptor.environment
        );
        assert_ne!(original.descriptor.toolchain, changed.descriptor.toolchain);
        assert_ne!(original.action_key, changed.action_key);
        changed.verify_unchanged().unwrap();
        assert_eq!(run_exact_link(worktree.path(), &argv, &changed), before);

        // Changing only collect2 bytes matters even when its selected ld and
        // every invocation route remain unchanged.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&replacement_binary)
            .unwrap()
            .write_all(b"\nrabs collect2 second identity\n")
            .unwrap();
        assert!(
            changed
                .verify_unchanged()
                .unwrap_err()
                .contains("collect2 binary changed")
        );
        let refreshed = prepare();
        assert_eq!(changed.underlying_linker, refreshed.underlying_linker);
        assert_ne!(changed.descriptor.toolchain, refreshed.descriptor.toolchain);
        assert_ne!(changed.action_key, refreshed.action_key);
        refreshed.verify_unchanged().unwrap();
        assert_eq!(run_exact_link(worktree.path(), &argv, &refreshed), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gcc_line_break_lookup_paths_cannot_truncate_the_linker_witness() {
        let worktree = crate::test_util::private_tempdir();
        let lookup = worktree.path().join("selected\ncontinued");
        std::fs::create_dir(&lookup).unwrap();
        std::os::unix::fs::symlink("/usr/bin/ld", lookup.join("ld")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/ld", worktree.path().join("selected")).unwrap();
        let env = [
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("COMPILER_PATH".into(), lookup.to_str().unwrap().to_owned()),
        ];
        let diagnostic = Command::new("/usr/bin/gcc")
            .args(["-nostdlib", "-r", "-v", "-Wl,-debug,--version"])
            .current_dir(worktree.path())
            .env_clear()
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            diagnostic.status.success(),
            "{}",
            String::from_utf8_lossy(&diagnostic.stderr)
        );
        assert!(
            String::from_utf8_lossy(&diagnostic.stderr)
                .contains(&format!("ld_file_name        = {}/ld\n", lookup.display()))
        );
        let error =
            resolve_driver_link_tools(Path::new("/usr/bin/gcc"), &[], &env, worktree.path())
                .err()
                .unwrap();
        assert_eq!(
            error,
            "native-link: control character in compiler tool lookup context"
        );
        for name in ["PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX"] {
            for value in ["private\nlookup", "private\rlookup", "private\0lookup"] {
                let bindings = [(name.to_owned(), value.to_owned())];
                assert_eq!(
                    resolve_driver_link_tools(
                        Path::new("/usr/bin/gcc"),
                        &[],
                        &bindings,
                        worktree.path()
                    )
                    .err()
                    .unwrap(),
                    error
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gcc_requires_a_witnessed_linker_without_guessing_a_default_path() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let argv = [
            "/usr/bin/gcc",
            "-nostdlib",
            "-r",
            "-Wl,--build-id=none",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        let prepare = |env: &[(String, String)]| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: worktree.path().to_str().unwrap(),
                env,
                canonical_paths: None,
            })
        };
        // Some GCC configurations find a concrete installed linker without
        // PATH. Admission must follow that observed route, not a Debian-only
        // assumption that absent/empty PATH always makes stock linking fail.
        for env in [Vec::new(), vec![("PATH".to_owned(), String::new())]] {
            let stock = Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir(worktree.path())
                .env_clear()
                .envs(env.iter().map(|(name, value)| (name, value)))
                .stdin(Stdio::null())
                .output()
                .unwrap();
            match prepare(&env) {
                Ok(witnessed) => {
                    assert!(
                        stock.status.success(),
                        "{}",
                        String::from_utf8_lossy(&stock.stderr)
                    );
                    assert!(witnessed.collect2.is_some());
                    witnessed.verify_unchanged().unwrap();
                    let before = std::fs::read(&witnessed.physical_output).unwrap();
                    assert_eq!(run_exact_link(worktree.path(), &argv, &witnessed), before);
                }
                Err(error) => {
                    assert!(
                        [
                            "requires an explicit PATH",
                            "not found on presented PATH",
                            "driver linker diagnostic failed",
                            "unwitnessed driver-selected collect2 command",
                            "missing driver-selected linker record",
                            "ambiguous driver-selected collect2 route",
                        ]
                        .iter()
                        .any(|reason| error.contains(reason)),
                        "{error}"
                    );
                    // The real invocation above still ran under the original
                    // environment even when this cache boundary declined it.
                }
            }
        }

        let helpers = worktree.path().join("helper-tools");
        std::fs::create_dir(&helpers).unwrap();
        install_real_collect2(worktree.path(), &helpers);
        let empty_path = [
            ("PATH".into(), String::new()),
            ("COMPILER_PATH".into(), "helper-tools".into()),
        ];
        std::os::unix::fs::symlink("/usr/bin/ld", worktree.path().join("ld")).unwrap();
        let witnessed_empty = prepare(&empty_path).unwrap();
        witnessed_empty.verify_unchanged().unwrap();
        let before = run_exact_link(worktree.path(), &argv, &witnessed_empty);
        // A concrete driver-selected path needs no guessed PATH at all.
        std::fs::create_dir(worktree.path().join("selected-tools")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/ld", worktree.path().join("selected-tools/ld"))
            .unwrap();
        let no_path = [("COMPILER_PATH".into(), "helper-tools:selected-tools".into())];
        let witnessed_absent = prepare(&no_path).unwrap();
        witnessed_absent.verify_unchanged().unwrap();
        assert_eq!(
            run_exact_link(worktree.path(), &argv, &witnessed_absent),
            before
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compiler_tool_selectors_refuse_caching_but_forwarded_linker_flags_remain_valid() {
        let worktree = crate::test_util::private_tempdir();
        build_control_fixture(worktree.path());
        let base = [
            "/usr/bin/gcc",
            "-nostdlib",
            "-r",
            "input.o",
            "-o",
            "combined.o",
        ]
        .map(str::to_owned);
        for selector in [
            vec!["-Bselected-tools"],
            vec!["-B", "selected-tools"],
            vec!["-Bstatic"],
            vec!["--ld-path=selected-tools/ld"],
            vec!["--ld-path", "selected-tools/ld"],
            vec!["--gcc-toolchain=selected-tools"],
            vec!["--gcc-toolchain", "selected-tools"],
            vec!["-gcc-toolchain=selected-tools"],
            vec!["-gcc-toolchain", "selected-tools"],
            vec!["--gcc-install-dir=selected-tools"],
            vec!["--gcc-install-dir", "selected-tools"],
            vec!["-gcc-install-dir=selected-tools"],
            vec!["-target=wasm32-unknown-unknown"],
            vec!["-target", "wasm32-unknown-unknown"],
            vec!["--target=wasm32-unknown-unknown"],
            vec!["--target", "wasm32-unknown-unknown"],
            vec!["-arch=x86_64"],
            vec!["-arch", "x86_64"],
            vec!["-wrapper", "/usr/bin/env"],
            vec!["--wrapper=/usr/bin/env"],
        ] {
            let mut argv = base.to_vec();
            argv.extend(selector.into_iter().map(str::to_owned));
            assert!(
                prepare_control_link(worktree.path(), &argv)
                    .unwrap_err()
                    .contains("unmodeled compiler-driver tool selector")
            );
        }
        for selector in ["-fuse-ld=selected-tools/ld", "-fuse-ld="] {
            let mut argv = base.to_vec();
            argv.push(selector.into());
            assert!(
                prepare_control_link(worktree.path(), &argv)
                    .unwrap_err()
                    .contains("unmodeled relative compiler-driver linker selector")
            );
        }
        let mut repeated = base.to_vec();
        repeated.extend(["-fuse-ld=gold", "-fuse-ld=bfd"].map(str::to_owned));
        let selected = prepare_control_link(worktree.path(), &repeated).unwrap();
        assert_eq!(
            selected.driver_probe_args.last().map(String::as_str),
            Some("-fuse-ld=bfd")
        );
        selected.verify_unchanged().unwrap();
        assert!(!run_exact_link(worktree.path(), &repeated, &selected).is_empty());
        let mut reversed = base.to_vec();
        reversed.extend(["-fuse-ld=bfd", "-fuse-ld=gold"].map(str::to_owned));
        match prepare_control_link(worktree.path(), &reversed) {
            Ok(gold) => {
                assert_eq!(
                    gold.driver_probe_args.last().map(String::as_str),
                    Some("-fuse-ld=gold")
                );
                assert_ne!(selected.action_key, gold.action_key);
                gold.verify_unchanged().unwrap();
                assert!(!run_exact_link(worktree.path(), &reversed, &gold).is_empty());
            }
            Err(error) => {
                assert!(error.contains("driver linker diagnostic failed"));
                let args = reversed[1..].iter().map(String::as_str).collect::<Vec<_>>();
                let stock = run_real_command(&reversed[0], &args, worktree.path());
                assert!(
                    !stock.status.success(),
                    "an unavailable gold must also fail in the real driver"
                );
            }
        }
        for flags in [
            vec!["-Wl,-fuse-ld=bfd"],
            vec!["-Xlinker", "-fuse-ld=bfd"],
            vec!["-Wl,-plugin,plugin.so"],
            vec!["-Xlinker", "--plugin=plugin.so"],
        ] {
            let mut argv = base.to_vec();
            argv.extend(flags.into_iter().map(str::to_owned));
            assert!(
                prepare_control_link(worktree.path(), &argv)
                    .unwrap_err()
                    .contains("unmodeled forwarded linker tool selector")
            );
        }
        for flags in [vec!["-Wl,-Bstatic"], vec!["-Xlinker", "-Bstatic"]] {
            let mut argv = base.to_vec();
            argv.extend(flags.into_iter().map(str::to_owned));
            let prepared = prepare_control_link(worktree.path(), &argv).unwrap();
            prepared.verify_unchanged().unwrap();
            assert!(!run_exact_link(worktree.path(), &argv, &prepared).is_empty());
        }
    }

    #[test]
    fn driver_banner_boundary_does_not_infer_gcc_from_an_alias() {
        for alias in ["gcc", "cc", "opaque-alias"] {
            assert!(supported_gnu_driver_banner(&format!(
                "{alias} (Debian 14.2.0-19) 14.2.0\nCopyright (C) 2024 Free Software Foundation, Inc.\n"
            )));
            assert!(!supported_gnu_driver_banner(&format!(
                "{alias}: clang version 19.1.0\nTarget: x86_64-unknown-linux-gnu\n"
            )));
            assert!(!supported_gnu_driver_banner(&format!(
                "{alias} (unknown compiler) 1.0\n"
            )));
        }
        assert!(!supported_gnu_driver_banner("Apple clang version 16.0.0\n"));
        assert!(!supported_gnu_driver_banner(
            "gcc (unrecognized localized banner)\n"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_symbol_only_control_inputs_invalidate_keys_and_keep_driver_forms() {
        let wt = crate::test_util::private_tempdir();
        build_control_fixture(wt.path());
        std::fs::write(
            wt.path().join("symbol-source.c"),
            "void symbol_source(void) {}\n",
        )
        .unwrap();
        let compiled = run_real_command(
            "/usr/bin/cc",
            &["-c", "symbol-source.c", "-o", "symbol-source.o"],
            wt.path(),
        );
        assert!(compiled.status.success());
        let build_symbols = |value| {
            let defsym = format!("--defsym=absolute_value={value}");
            let linked = run_real_command(
                "/usr/bin/ld",
                &[
                    "--build-id=none",
                    "--entry=symbol_source",
                    &defsym,
                    "symbol-source.o",
                    "-o",
                    "symbols.elf",
                ],
                wt.path(),
            );
            assert!(linked.status.success());
        };
        build_symbols(7);
        let direct = |option: &[&str]| {
            ["/usr/bin/ld", "--entry=calls", "--build-id=none", "input.o"]
                .into_iter()
                .chain(option.iter().copied())
                .chain(["-o", "combined.o"])
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let argv = direct(&["--just-symbols=symbols.elf"]);
        let original = prepare_control_link(wt.path(), &argv).unwrap();
        let relocated = crate::test_util::private_tempdir();
        for name in ["input.o", "symbols.elf"] {
            std::fs::copy(wt.path().join(name), relocated.path().join(name)).unwrap();
        }
        assert_eq!(
            original.action_key,
            prepare_control_link(relocated.path(), &argv)
                .unwrap()
                .action_key,
            "equal canonical inputs must reuse across physical worktrees"
        );
        assert!(
            original
                .inputs
                .inputs
                .iter()
                .any(|input| { input.virtual_path.as_bytes() == b"/__rabs/workspace/symbols.elf" })
        );
        for option in [
            vec!["--just-symbols", "symbols.elf"],
            vec!["-just-symbols=symbols.elf"],
            vec!["-just-symbols", "symbols.elf"],
            vec!["-Rsymbols.elf"],
            vec!["-R", "symbols.elf"],
        ] {
            assert_eq!(
                original.action_key,
                prepare_control_link(wt.path(), &direct(&option))
                    .unwrap()
                    .action_key,
                "{option:?}"
            );
        }
        let mut reordered = argv.clone();
        reordered.swap(3, 4);
        assert_ne!(
            original.action_key,
            prepare_control_link(wt.path(), &reordered)
                .unwrap()
                .action_key,
            "symbol-only operands retain their position among other inputs"
        );
        std::fs::copy(
            wt.path().join("symbols.elf"),
            wt.path().join("=symbols.elf"),
        )
        .unwrap();
        let equals_argv = direct(&["--just-symbols=./=symbols.elf"]);
        let equals_original = prepare_control_link(wt.path(), &equals_argv).unwrap();
        for sysroot_option in ["-R=symbols.elf", "--just-symbols==symbols.elf"] {
            assert!(
                prepare_control_link(wt.path(), &direct(&[sysroot_option]))
                    .unwrap_err()
                    .contains("sysroot")
            );
        }

        let driver = |option: &[&str]| {
            ["/usr/bin/cc", "-nostdlib", "-Wl,--entry=calls", "input.o"]
                .into_iter()
                .chain(option.iter().copied())
                .chain(["-o", "combined.o"])
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let forwarded = driver(&["-Wl,--just-symbols,symbols.elf"]);
        let split = driver(&["-Xlinker", "--just-symbols", "-Xlinker", "symbols.elf"]);
        let driver_original = prepare_control_link(wt.path(), &forwarded).unwrap();
        assert_eq!(
            driver_original.action_key,
            prepare_control_link(wt.path(), &split).unwrap().action_key
        );
        let run = || {
            let args = argv[1..].iter().map(String::as_str).collect::<Vec<_>>();
            let result = run_real_command(&argv[0], &args, wt.path());
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            std::fs::read(wt.path().join("combined.o")).unwrap()
        };
        let before = run();
        build_symbols(11);
        assert_ne!(run(), before, "stock ld consumes symbol-file contents");
        assert_ne!(
            prepare_control_link(wt.path(), &argv).unwrap().action_key,
            original.action_key
        );
        assert_ne!(
            prepare_control_link(wt.path(), &forwarded)
                .unwrap()
                .action_key,
            driver_original.action_key
        );
        assert!(original.verify_unchanged().is_err());
        assert!(driver_original.verify_unchanged().is_err());
        assert_eq!(
            equals_original.action_key,
            prepare_control_link(wt.path(), &equals_argv)
                .unwrap()
                .action_key,
            "an explicit ./=symbols.elf route reads the literal file"
        );
        let equals_args = equals_argv[1..]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let result = run_real_command(&equals_argv[0], &equals_args, wt.path());
        assert!(result.status.success());
        assert_eq!(std::fs::read(wt.path().join("combined.o")).unwrap(), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_symbol_selection_control_files_invalidate_artifacts_and_keys() {
        let wt = crate::test_util::private_tempdir();
        build_control_fixture(wt.path());
        let relocated = crate::test_util::private_tempdir();
        std::fs::copy(wt.path().join("input.o"), relocated.path().join("input.o")).unwrap();
        for (flag, modes, first, second) in [
            (
                "--retain-symbols-file",
                vec!["-r"],
                "listed_first\n",
                "listed_second\n",
            ),
            (
                "--export-dynamic-symbol-list",
                vec!["-shared", "-Bsymbolic"],
                "{ retained_first; };\n",
                "{ retained_second; };\n",
            ),
        ] {
            std::fs::write(wt.path().join("symbols.list"), first).unwrap();
            let option = format!("{flag}=symbols.list");
            let argv = ["/usr/bin/ld", "--build-id=none"]
                .into_iter()
                .chain(modes.iter().copied())
                .chain(["input.o", &option, "-o", "combined.o"])
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let original = prepare_control_link(wt.path(), &argv).unwrap();
            std::fs::write(relocated.path().join("symbols.list"), first).unwrap();
            assert_eq!(
                original.action_key,
                prepare_control_link(relocated.path(), &argv)
                    .unwrap()
                    .action_key
            );
            assert!(original.inputs.inputs.iter().any(|input| {
                input.virtual_path.as_bytes() == b"/__rabs/workspace/symbols.list"
            }));
            let mut split = argv.clone();
            let linker_option_index = 3 + modes.len();
            split[linker_option_index] = flag.to_owned();
            split.insert(linker_option_index + 1, "symbols.list".into());
            assert_eq!(
                original.action_key,
                prepare_control_link(wt.path(), &split).unwrap().action_key
            );
            let forwarded_option = format!("-Wl,{flag},symbols.list");
            let forwarded = ["/usr/bin/cc", "-nostdlib", "-Wl,--build-id=none"]
                .into_iter()
                .chain(modes.iter().map(|mode| match *mode {
                    "-Bsymbolic" => "-Wl,-Bsymbolic",
                    other => other,
                }))
                .chain(["input.o", &forwarded_option, "-o", "combined.o"])
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let driver_original = prepare_control_link(wt.path(), &forwarded).unwrap();
            let mut split_driver = forwarded.clone();
            let driver_option_index = 4 + modes.len();
            split_driver.splice(
                driver_option_index..=driver_option_index,
                ["-Xlinker", flag, "-Xlinker", "symbols.list"]
                    .into_iter()
                    .map(str::to_owned),
            );
            assert_eq!(
                driver_original.action_key,
                prepare_control_link(wt.path(), &split_driver)
                    .unwrap()
                    .action_key
            );
            split[linker_option_index] = flag[1..].to_owned();
            if flag == "--export-dynamic-symbol-list" {
                assert!(
                    prepare_control_link(wt.path(), &split)
                        .unwrap_err()
                        .contains("single-dash")
                );
            } else {
                assert_eq!(
                    original.action_key,
                    prepare_control_link(wt.path(), &split).unwrap().action_key
                );
            }
            let run = || {
                let args = argv[1..].iter().map(String::as_str).collect::<Vec<_>>();
                let result = run_real_command(&argv[0], &args, wt.path());
                assert!(
                    result.status.success(),
                    "{flag}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                std::fs::read(wt.path().join("combined.o")).unwrap()
            };
            let before = run();
            std::fs::write(wt.path().join("symbols.list"), second).unwrap();
            assert_ne!(run(), before, "stock ld must read {flag}'s file");
            assert_ne!(
                prepare_control_link(wt.path(), &argv).unwrap().action_key,
                original.action_key
            );
            assert_ne!(
                prepare_control_link(wt.path(), &forwarded)
                    .unwrap()
                    .action_key,
                driver_original.action_key
            );
            assert!(original.verify_unchanged().is_err());
            assert!(driver_original.verify_unchanged().is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linker_control_file_routes_and_symbol_input_types_are_revalidated() {
        let wt = crate::test_util::private_tempdir();
        build_control_fixture(wt.path());
        for name in ["first.list", "second.list"] {
            std::fs::write(wt.path().join(name), "retained_first\n").unwrap();
        }
        std::os::unix::fs::symlink("first.list", wt.path().join("selected.list")).unwrap();
        let argv = [
            "/usr/bin/ld",
            "-r",
            "input.o",
            "--retain-symbols-file=selected.list",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let original = prepare_control_link(wt.path(), &argv).unwrap();
        std::os::unix::fs::symlink("second.list", wt.path().join("replacement.list")).unwrap();
        std::fs::rename(
            wt.path().join("replacement.list"),
            wt.path().join("selected.list"),
        )
        .unwrap();
        assert!(
            original
                .verify_unchanged()
                .unwrap_err()
                .contains("lookup route changed")
        );
        assert_ne!(
            original.action_key,
            prepare_control_link(wt.path(), &argv).unwrap().action_key,
            "equal bytes reached through a different retained path must not erase path identity"
        );

        let symbol_args = |path: &str| {
            [
                "/usr/bin/ld",
                "-r",
                "input.o",
                "-R",
                path,
                "-o",
                "combined.o",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
        };
        std::fs::copy(wt.path().join("input.o"), wt.path().join("symbols.o")).unwrap();
        let symbol_request = prepare_control_link(wt.path(), &symbol_args("symbols.o")).unwrap();
        std::fs::rename(wt.path().join("symbols.o"), wt.path().join("saved.o")).unwrap();
        std::fs::create_dir(wt.path().join("symbols.o")).unwrap();
        assert!(symbol_request.verify_unchanged().is_err());
        assert!(prepare_control_link(wt.path(), &symbol_args("symbols.o")).is_err());
        assert!(prepare_control_link(wt.path(), &symbol_args("missing.o")).is_err());
        assert!(prepare_control_link(wt.path(), &symbol_args("first.list")).is_err());
    }

    /// Build a real `-sys`-style C fixture (transitive headers `outer.h` -> `inner.h`,
    /// static library `libcalc.a`, main object `main.o`, linker script `extra.ld`,
    /// and `@link.rsp` response file) inside `worktree`.
    fn build_sys_c_worktree(
        worktree: &Path,
        inner_val: u32,
        macro_offset: u32,
        script_comment: &str,
        rsp_extra_flag: &str,
        shadow_override_val: Option<u32>,
    ) {
        std::fs::create_dir_all(worktree.join("include/sub")).unwrap();
        std::fs::create_dir_all(worktree.join("override_libs")).unwrap();
        std::fs::create_dir_all(worktree.join("libs")).unwrap();

        std::fs::write(
            worktree.join("include/sub/inner.h"),
            format!("#define INNER_VALUE {inner_val}\n"),
        )
        .unwrap();
        std::fs::write(
            worktree.join("include/outer.h"),
            "#include \"sub/inner.h\"\nint calc_value(void);\n",
        )
        .unwrap();
        std::fs::write(
            worktree.join("calc.c"),
            "#include \"outer.h\"\nint calc_value(void) { return INNER_VALUE + MACRO_OFFSET; }\n",
        )
        .unwrap();
        std::fs::write(
            worktree.join("main.c"),
            "#include <stdio.h>\nint calc_value(void);\nint main(void) { printf(\"ans=%d\\n\", calc_value()); return 0; }\n",
        )
        .unwrap();
        // Custom GNU ld INSERT AFTER script adding a deterministic section
        // comment so editing the linker script changes its content hash!
        std::fs::write(
            worktree.join("extra.ld"),
            format!("/* {script_comment} */\nSECTIONS {{ .rabs_note : {{ LONG(0x12345678); }} }} INSERT AFTER .rodata;\n"),
        )
        .unwrap();

        // Compile calc.c -> calc.o and archive into libs/libcalc.a (real cc + ar).
        let cc_calc = run_real_command(
            "/usr/bin/cc",
            &[
                "-O0",
                "-g0",
                "-I",
                "include",
                &format!("-DMACRO_OFFSET={macro_offset}"),
                "-c",
                "calc.c",
                "-o",
                "calc.o",
            ],
            worktree,
        );
        assert!(
            cc_calc.status.success(),
            "cc calc.c failed: {}",
            String::from_utf8_lossy(&cc_calc.stderr)
        );
        let ar_calc = run_real_command(
            "/usr/bin/ar",
            &["rcsD", "libs/libcalc.a", "calc.o"],
            worktree,
        );
        assert!(
            ar_calc.status.success(),
            "ar libcalc.a failed: {}",
            String::from_utf8_lossy(&ar_calc.stderr)
        );

        if let Some(override_val) = shadow_override_val {
            std::fs::write(
                worktree.join("override.c"),
                format!("int calc_value(void) {{ return {override_val}; }}\n"),
            )
            .unwrap();
            let cc_ov = run_real_command(
                "/usr/bin/cc",
                &["-O0", "-g0", "-c", "override.c", "-o", "override.o"],
                worktree,
            );
            assert!(cc_ov.status.success());
            let ar_ov = run_real_command(
                "/usr/bin/ar",
                &["rcsD", "override_libs/libcalc.a", "override.o"],
                worktree,
            );
            assert!(ar_ov.status.success());
        }

        let cc_main = run_real_command(
            "/usr/bin/cc",
            &["-O0", "-g0", "-c", "main.c", "-o", "main.o"],
            worktree,
        );
        assert!(
            cc_main.status.success(),
            "cc main.c failed: {}",
            String::from_utf8_lossy(&cc_main.stderr)
        );

        // Response file referencing `-T extra.ld`, `-L override_libs`, `-L libs`, `-lcalc`.
        std::fs::write(
            worktree.join("link.rsp"),
            format!("-Wl,--build-id=none {rsp_extra_flag} -Wl,-T,extra.ld -L override_libs -L libs -lcalc\n"),
        )
        .unwrap();
    }

    fn execute_or_serve_link(
        lane: &LiveDependencyLane,
        worktree: &Path,
        argv: &[String],
    ) -> (&'static str, Vec<u8>, Vec<u8>, Vec<u8>) {
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let prepared = Arc::new(
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv,
                cwd: worktree.to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .expect("prepare exact link"),
        );
        match lane.decide_native_link(Arc::clone(&prepared)) {
            NativeLinkDecision::Hit(pending) => match pending.install() {
                InstallResult::ServedWithStdout {
                    stdout, transcript, ..
                } => {
                    let bytes = std::fs::read(&prepared.physical_output).unwrap();
                    ("hit", bytes, stdout, transcript)
                }
                other => panic!("expected ServedWithStdout on verified link hit, got {other:?}"),
            },
            NativeLinkDecision::Execute(attempt) => {
                let raw_args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
                let out = run_real_command(&argv[0], &raw_args, worktree);
                let report = CompletionReport {
                    exit_code: out.status.code(),
                    signal: None,
                    stdout: out.stdout.clone(),
                    stderr: out.stderr.clone(),
                };
                let captured = attempt.capture(&report).expect("capture real link");
                let (outcome, _) = captured.publish();
                assert!(
                    matches!(
                        outcome,
                        CompletionOutcome::Committed | CompletionOutcome::Verified
                    ),
                    "expected Committed/Verified, got {outcome:?}"
                );
                let bytes = std::fs::read(&prepared.physical_output).unwrap();
                ("execute", bytes, out.stdout, out.stderr)
            }
            other => panic!("unexpected native link decision: {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_linker_script_closure_serves_and_invalidates_nested_inputs() {
        let (_cas_dir, _coord, lane) = boot_live_lane();
        let wt = crate::test_util::private_tempdir();
        for directory in ["scripts", "earlier", "later", "libs"] {
            std::fs::create_dir(wt.path().join(directory)).unwrap();
        }
        build_script_fixture_input(wt.path());
        build_script_fixture_archive(wt.path(), "libs/libscript.a", 7);
        std::fs::write(wt.path().join("scripts/root.ld"), "INCLUDE manifest.ld\n").unwrap();
        std::fs::write(wt.path().join("later/manifest.ld"), "INCLUDE nested.ld\n").unwrap();
        std::fs::write(wt.path().join("libs/nested.ld"), "GROUP(libscript.a)\n").unwrap();
        let argv: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "--library-path=earlier",
            "--library-path",
            "later",
            "-L",
            "libs",
            "-T",
            "scripts/root.ld",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let prepare = || {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
        };
        let late_include: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "input.o",
            "-T",
            "scripts/root.ld",
            "-L",
            "earlier",
            "-L",
            "later",
            "-L",
            "libs",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let refusal = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &late_include,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .unwrap_err();
        assert!(
            refusal.contains("unresolved linker-script dependency"),
            "{refusal}"
        );
        let late_args: Vec<&str> = late_include[1..].iter().map(String::as_str).collect();
        assert!(
            !run_real_command(&late_include[0], &late_args, wt.path())
                .status
                .success()
        );
        let original = prepare().unwrap();
        let included = original
            .implicit_closure
            .resolved_libraries
            .iter()
            .find(|item| item.selected_virtual_path == "/__rabs/workspace/later/manifest.ld")
            .unwrap();
        assert_eq!(
            included.earlier_missed_paths,
            [
                "/__rabs/workspace/manifest.ld",
                "/__rabs/workspace/earlier/manifest.ld",
            ]
        );
        assert!(original.inputs.inputs.iter().any(|input| {
            input.virtual_path.as_bytes() == b"/__rabs/workspace/libs/libscript.a"
        }));
        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let stock = run_real_command(&argv[0], &args, wt.path());
        assert!(
            stock.status.success(),
            "{}",
            String::from_utf8_lossy(&stock.stderr)
        );
        let expected = std::fs::read(wt.path().join("combined.o")).unwrap();
        for _ in 0..3 {
            let (decision, bytes, stdout, stderr) = execute_or_serve_link(&lane, wt.path(), &argv);
            assert_eq!(decision, "execute");
            assert_eq!(bytes, expected);
            assert_eq!(stdout, stock.stdout);
            assert_eq!(stderr, stock.stderr);
        }
        std::fs::write(wt.path().join("combined.o"), b"stale output").unwrap();
        let (decision, bytes, stdout, stderr) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "hit");
        assert_eq!(bytes, expected);
        assert_eq!(stdout, stock.stdout);
        assert_eq!(stderr, stock.stderr);

        build_script_fixture_archive(wt.path(), "libs/libscript.a", 11);
        let changed_library = prepare().unwrap();
        assert_ne!(original.action_key, changed_library.action_key);
        assert!(original.verify_unchanged().is_err());
        let (decision, changed_bytes, _, _) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "execute");
        assert_ne!(changed_bytes, expected);

        std::fs::write(
            wt.path().join("libs/nested.ld"),
            "GROUP(libscript.a) /* changed */\n",
        )
        .unwrap();
        let changed_script = prepare().unwrap();
        assert_ne!(changed_library.action_key, changed_script.action_key);
        assert!(changed_library.verify_unchanged().is_err());
        std::fs::copy(
            wt.path().join("later/manifest.ld"),
            wt.path().join("earlier/manifest.ld"),
        )
        .unwrap();
        assert!(changed_script.verify_unchanged().is_err());
        let shadowed = prepare().unwrap();
        assert_ne!(changed_script.action_key, shadowed.action_key);
        assert!(
            shadowed
                .implicit_closure
                .resolved_libraries
                .iter()
                .any(|item| {
                    item.selected_virtual_path == "/__rabs/workspace/earlier/manifest.ld"
                })
        );
        let (decision, bytes, _, _) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "execute");
        assert_eq!(bytes, changed_bytes);

        std::fs::write(
            wt.path().join("earlier/manifest.ld"),
            "INCLUDE manifest.ld\n",
        )
        .unwrap();
        assert!(
            prepare()
                .unwrap_err()
                .contains("cyclic linker-script dependency")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_implicit_script_inputs_keep_their_origin_through_includes() {
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("scripts")).unwrap();
        build_script_fixture_input(wt.path());
        build_script_fixture_archive(wt.path(), "libchoice.a", 7);
        build_script_fixture_archive(wt.path(), "scripts/libchoice.a", 11);
        std::fs::write(wt.path().join("scripts/root.ld"), "INCLUDE common.ld\n").unwrap();
        std::fs::write(wt.path().join("common.ld"), "INPUT(libchoice.a)\n").unwrap();
        // INCLUDE must not consult the including script's directory.
        std::fs::write(
            wt.path().join("scripts/common.ld"),
            "INPUT(must-not-open.o)\n",
        )
        .unwrap();
        std::fs::write(wt.path().join("scripts/libalias.a"), "GROUP(libchoice.a)\n").unwrap();
        let explicit: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "-T",
            "scripts/root.ld",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let implicit: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "scripts/root.ld",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let alias: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "--library-path=scripts",
            "--library",
            "alias",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let alias_split: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "--library-path",
            "scripts",
            "--library=alias",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        for option in [
            "--library-p=scripts",
            "-library-p=scripts",
            "-library-path=scripts",
            "-library=alias",
            "-lib=alias",
            "-lib",
        ] {
            let argv: Vec<String> = ["/usr/bin/ld", "-r", "input.o", option, "-o", "combined.o"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            let refusal = PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap_err();
            assert!(refusal.contains("spelling"), "{refusal}");
        }
        let prepare = |argv: &[String]| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let run = |argv: &[String]| {
            let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            let result = run_real_command(&argv[0], &args, wt.path());
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            std::fs::read(wt.path().join("combined.o")).unwrap()
        };
        let explicit_before = prepare(&explicit);
        let implicit_before = prepare(&implicit);
        let alias_before = prepare(&alias);
        assert_eq!(prepare(&alias_split).action_key, alias_before.action_key);
        assert!(
            explicit_before
                .inputs
                .inputs
                .iter()
                .any(|input| { input.virtual_path.as_bytes() == b"/__rabs/workspace/libchoice.a" })
        );
        for captured in [&implicit_before, &alias_before] {
            assert!(captured.inputs.inputs.iter().any(|input| {
                input.virtual_path.as_bytes() == b"/__rabs/workspace/scripts/libchoice.a"
            }));
            assert!(!captured.inputs.inputs.iter().any(|input| {
                input.virtual_path.as_bytes() == b"/__rabs/workspace/scripts/common.ld"
            }));
        }
        let explicit_bytes = run(&explicit);
        let implicit_bytes = run(&implicit);
        assert_ne!(explicit_bytes, implicit_bytes);
        assert_eq!(run(&alias), implicit_bytes);
        assert_eq!(run(&alias_split), implicit_bytes);
        build_script_fixture_archive(wt.path(), "scripts/libchoice.a", 19);
        assert_eq!(prepare(&explicit).action_key, explicit_before.action_key);
        assert_ne!(prepare(&implicit).action_key, implicit_before.action_key);
        assert_ne!(prepare(&alias).action_key, alias_before.action_key);
        assert_ne!(prepare(&alias_split).action_key, alias_before.action_key);
        assert!(implicit_before.verify_unchanged().is_err());
        assert!(alias_before.verify_unchanged().is_err());
        assert_ne!(run(&implicit), implicit_bytes);
        assert_eq!(run(&explicit), explicit_bytes);
    }

    #[cfg(target_os = "linux")]
    fn build_script_fixture_input(worktree: &Path) {
        std::fs::write(
            worktree.join("input.c"),
            "int library_value(void); int value(void) { return library_value(); }\n",
        )
        .unwrap();
        let result = run_real_command(
            "/usr/bin/cc",
            &["-O0", "-g0", "-c", "input.c", "-o", "input.o"],
            worktree,
        );
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    fn build_script_fixture_archive(worktree: &Path, path: &str, value: u32) {
        std::fs::write(
            worktree.join("library.c"),
            format!("int library_value(void) {{ return {value}; }}\n"),
        )
        .unwrap();
        let compiled = run_real_command(
            "/usr/bin/cc",
            &["-O0", "-g0", "-c", "library.c", "-o", "library.o"],
            worktree,
        );
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let archived = run_real_command("/usr/bin/ar", &["rcsD", path, "library.o"], worktree);
        assert!(
            archived.status.success(),
            "{}",
            String::from_utf8_lossy(&archived.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_thin_archive_members_serve_and_invalidate_all_input_forms() {
        let (_cas_dir, _coord, lane) = boot_live_lane();
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("libraries")).unwrap();
        build_script_fixture_input(wt.path());
        build_script_fixture_archive(wt.path(), "ordinary.a", 7);
        let archived = run_real_command(
            "/usr/bin/ar",
            &["crsDT", "libraries/libthin.a", "library.o"],
            wt.path(),
        );
        assert!(
            archived.status.success(),
            "{}",
            String::from_utf8_lossy(&archived.stderr)
        );
        std::fs::write(wt.path().join("thin.ld"), "INPUT(libraries/libthin.a)\n").unwrap();
        let direct: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "input.o",
            "libraries/libthin.a",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let named: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "input.o",
            "-L",
            "libraries",
            "-lthin",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let scripted: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "input.o",
            "-T",
            "thin.ld",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let prepare = |argv: &[String]| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let variants = [direct, named, scripted];
        let archive_bytes = std::fs::read(wt.path().join("libraries/libthin.a")).unwrap();
        let mut originals = Vec::new();
        for argv in &variants {
            let original = prepare(argv);
            for path in [
                b"/__rabs/workspace/libraries/libthin.a".as_slice(),
                b"/__rabs/workspace/library.o",
            ] {
                assert!(
                    original
                        .inputs
                        .inputs
                        .iter()
                        .any(|input| input.virtual_path.as_bytes() == path)
                );
            }
            let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            let stock = run_real_command(&argv[0], &args, wt.path());
            assert!(
                stock.status.success(),
                "{}",
                String::from_utf8_lossy(&stock.stderr)
            );
            let expected = std::fs::read(wt.path().join("combined.o")).unwrap();
            for expected_decision in ["execute", "execute", "execute", "hit"] {
                std::fs::write(wt.path().join("combined.o"), b"stale output").unwrap();
                let (decision, bytes, stdout, stderr) =
                    execute_or_serve_link(&lane, wt.path(), argv);
                assert_eq!(decision, expected_decision);
                assert_eq!(bytes, expected);
                assert_eq!(stdout, stock.stdout);
                assert_eq!(stderr, stock.stderr);
            }
            originals.push((original, expected));
        }
        build_script_fixture_archive(wt.path(), "ordinary.a", 11);
        assert_eq!(
            std::fs::read(wt.path().join("libraries/libthin.a")).unwrap(),
            archive_bytes
        );
        for (argv, (original, expected)) in variants.iter().zip(originals) {
            assert!(original.verify_unchanged().is_err());
            let changed = prepare(argv);
            assert_ne!(original.action_key, changed.action_key);
            assert_ne!(
                original.descriptor.action_inputs,
                changed.descriptor.action_inputs
            );
            let (decision, bytes, _, _) = execute_or_serve_link(&lane, wt.path(), argv);
            assert_eq!(decision, "execute");
            assert_ne!(
                bytes, expected,
                "member-only mutation must change actual linked bytes"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn thin_archive_closure_refuses_unclosed_members_and_alias_replacement() {
        use std::os::unix::fs::symlink;
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("members")).unwrap();
        std::fs::create_dir(wt.path().join("libraries")).unwrap();
        build_script_fixture_archive(wt.path(), "ordinary.a", 7);
        std::fs::copy(
            wt.path().join("library.o"),
            wt.path().join("members/value.o"),
        )
        .unwrap();
        for (archive, member) in [
            ("libraries/libthin.a", "members/value.o"),
            ("libraries/nested.a", "ordinary.a"),
        ] {
            assert!(
                run_real_command("/usr/bin/ar", &["crsDT", archive, member], wt.path())
                    .status
                    .success()
            );
        }
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let prepare = |archive: &str| {
            let argv = [
                "/usr/bin/ld",
                "-r",
                "--whole-archive",
                archive,
                "-o",
                "combined.o",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
        };
        assert!(
            prepare("libraries/nested.a")
                .unwrap_err()
                .contains("nested")
        );
        symlink("libraries/libthin.a", wt.path().join("alias.a")).unwrap();
        assert!(prepare("alias.a").unwrap_err().contains("symlink"));

        std::fs::create_dir(wt.path().join("earlier_empty")).unwrap();
        std::fs::create_dir(wt.path().join("earlier_shadow")).unwrap();
        symlink("earlier_empty", wt.path().join("earlier_alias")).unwrap();
        let search_argv: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--whole-archive",
            "-L",
            "earlier_alias",
            "-L",
            "libraries",
            "-lthin",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let search_prepare = || {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &search_argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let searched = search_prepare();
        let search_args: Vec<&str> = search_argv[1..].iter().map(String::as_str).collect();
        assert!(
            run_real_command(&search_argv[0], &search_args, wt.path())
                .status
                .success()
        );
        let previous_output = std::fs::read(wt.path().join("combined.o")).unwrap();
        build_script_fixture_archive(wt.path(), "earlier_shadow/libthin.a", 11);
        std::fs::rename(
            wt.path().join("earlier_alias"),
            wt.path().join("retained_earlier_alias"),
        )
        .unwrap();
        symlink("earlier_shadow", wt.path().join("earlier_alias")).unwrap();
        assert!(
            searched
                .verify_unchanged()
                .unwrap_err()
                .contains("negative search-path")
        );
        assert_ne!(searched.action_key, search_prepare().action_key);
        assert!(
            run_real_command(&search_argv[0], &search_args, wt.path())
                .status
                .success()
        );
        assert_ne!(
            previous_output,
            std::fs::read(wt.path().join("combined.o")).unwrap()
        );

        std::fs::create_dir(wt.path().join("responses")).unwrap();
        std::fs::write(
            wt.path().join("responses/link.rsp"),
            "libraries/libthin.a\n",
        )
        .unwrap();
        let response_prepared = prepare("@responses/link.rsp").unwrap();
        symlink("responses", wt.path().join("response_alias")).unwrap();
        assert!(
            prepare("@response_alias/link.rsp")
                .unwrap_err()
                .contains("symlink")
        );
        std::fs::rename(
            wt.path().join("responses"),
            wt.path().join("retained_responses"),
        )
        .unwrap();
        symlink("retained_responses", wt.path().join("responses")).unwrap();
        assert!(
            response_prepared
                .verify_unchanged()
                .unwrap_err()
                .contains("symlink")
        );

        std::fs::create_dir(wt.path().join("scripts")).unwrap();
        std::fs::create_dir(wt.path().join("includes")).unwrap();
        std::fs::write(
            wt.path().join("scripts/entry.ld"),
            "INCLUDE includes/fragment.ld\n",
        )
        .unwrap();
        std::fs::write(
            wt.path().join("includes/fragment.ld"),
            "INPUT(libraries/libthin.a)\n",
        )
        .unwrap();
        let script_prepared = prepare("scripts/entry.ld").unwrap();
        symlink("scripts", wt.path().join("script_alias")).unwrap();
        assert!(
            prepare("script_alias/entry.ld")
                .unwrap_err()
                .contains("symlink")
        );
        std::fs::rename(
            wt.path().join("includes"),
            wt.path().join("retained_includes"),
        )
        .unwrap();
        symlink("retained_includes", wt.path().join("includes")).unwrap();
        assert!(
            script_prepared
                .verify_unchanged()
                .unwrap_err()
                .contains("symlink")
        );

        symlink("libraries", wt.path().join("library_alias")).unwrap();
        let duplicate_argv: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "libraries/libthin.a",
            "-L",
            "library_alias",
            "-lthin",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &duplicate_argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap_err()
            .contains("symlink")
        );

        let member_bytes = std::fs::read(wt.path().join("members/value.o")).unwrap();
        std::fs::write(wt.path().join("members/value.o"), b"INPUT(other.o)\n").unwrap();
        assert!(
            prepare("libraries/libthin.a")
                .unwrap_err()
                .contains("ordinary ELF")
        );
        let mut deferred = member_bytes.clone();
        deferred.extend_from_slice(b".gnu.lto_");
        std::fs::write(wt.path().join("members/value.o"), deferred).unwrap();
        assert!(
            prepare("libraries/libthin.a")
                .unwrap_err()
                .contains("ordinary ELF")
        );
        std::fs::write(wt.path().join("members/value.o"), member_bytes).unwrap();

        let prepared = prepare("libraries/libthin.a").unwrap();
        let before = FileSig::of(&std::fs::metadata(wt.path().join("members/value.o")).unwrap());
        std::fs::rename(
            wt.path().join("members"),
            wt.path().join("retained_members"),
        )
        .unwrap();
        symlink("retained_members", wt.path().join("members")).unwrap();
        assert_eq!(
            before,
            FileSig::of(&std::fs::metadata(wt.path().join("members/value.o")).unwrap())
        );
        assert!(prepared.verify_unchanged().unwrap_err().contains("symlink"));
        assert!(
            prepare("libraries/libthin.a")
                .unwrap_err()
                .contains("symlink")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unresolved_named_libraries_never_receive_name_only_cache_identity() {
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("empty-libs")).unwrap();
        std::fs::write(wt.path().join("input.c"), "int value(void) { return 7; }\n").unwrap();
        let compiled = run_real_command(
            "/usr/bin/cc",
            &["-g0", "-c", "input.c", "-o", "input.o"],
            wt.path(),
        );
        assert!(
            compiled.status.success(),
            "native fixture compilation failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        for tool in ["/usr/bin/ld", "/usr/bin/cc"] {
            for library in ["-lm", "-l:libm.a"] {
                for explicit_search in [false, true] {
                    let mut argv = vec![tool.to_owned(), "input.o".to_owned()];
                    if explicit_search {
                        argv.extend(["-L".to_owned(), "empty-libs".to_owned()]);
                    }
                    argv.extend([library.to_owned(), "-o".to_owned(), "output".to_owned()]);
                    let refusal = PreparedNativeLink::prepare(NativeLinkRequest {
                        argv: &argv,
                        cwd: wt.path().to_str().unwrap(),
                        env: &env,
                        canonical_paths: None,
                    })
                    .unwrap_err();
                    assert!(
                        refusal.contains(&format!("unresolved native library {library}:")),
                        "{argv:?} received an unrelated refusal: {refusal}"
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_direct_link_preserves_resolved_library_hits_and_invalidations() {
        let (_cas_dir, _coord, lane) = boot_live_lane();
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("earlier")).unwrap();
        std::fs::create_dir(wt.path().join("libs")).unwrap();
        std::fs::write(
            wt.path().join("input.c"),
            "int library_value(void); int value(void) { return library_value(); }\n",
        )
        .unwrap();
        assert!(
            run_real_command(
                "/usr/bin/cc",
                &["-O0", "-g0", "-c", "input.c", "-o", "input.o"],
                wt.path(),
            )
            .status
            .success()
        );
        let build_library = |value| {
            std::fs::write(
                wt.path().join("library.c"),
                format!("int library_value(void) {{ return {value}; }}\n"),
            )
            .unwrap();
            assert!(
                run_real_command(
                    "/usr/bin/cc",
                    &["-O0", "-g0", "-c", "library.c", "-o", "library.o"],
                    wt.path(),
                )
                .status
                .success()
            );
            assert!(
                run_real_command(
                    "/usr/bin/ar",
                    &["rcsD", "libs/libcachevalue.a", "library.o"],
                    wt.path(),
                )
                .status
                .success()
            );
        };
        build_library(7);
        let argv: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "-L",
            "earlier",
            "-L",
            "libs",
            "-Bstatic",
            "-lcachevalue",
            "-o",
            "combined.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let prepare = || {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let original = prepare();
        assert_eq!(
            original.implicit_closure.resolved_libraries[0].selected_virtual_path,
            "/__rabs/workspace/libs/libcachevalue.a"
        );
        assert_eq!(
            original.implicit_closure.resolved_libraries[0].earlier_missed_paths,
            ["/__rabs/workspace/earlier/libcachevalue.a"]
        );

        // Use the identical real command for the stock reference. Subsequent
        // executions must earn the existing coordinator's sampling threshold.
        let raw_args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let stock = run_real_command(&argv[0], &raw_args, wt.path());
        assert!(
            stock.status.success(),
            "stock direct link failed: {}",
            String::from_utf8_lossy(&stock.stderr)
        );
        let expected = std::fs::read(wt.path().join("combined.o")).unwrap();
        for _ in 0..3 {
            let (decision, bytes, stdout, stderr) = execute_or_serve_link(&lane, wt.path(), &argv);
            assert_eq!(decision, "execute");
            assert_eq!(bytes, expected);
            assert_eq!(stdout, stock.stdout);
            assert_eq!(stderr, stock.stderr);
        }
        std::fs::write(wt.path().join("combined.o"), b"stale previous output").unwrap();
        let (decision, bytes, stdout, stderr) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "hit");
        assert_eq!(bytes, expected);
        assert_eq!(stdout, stock.stdout);
        assert_eq!(stderr, stock.stderr);

        build_library(11);
        let changed = prepare();
        assert_ne!(original.action_key, changed.action_key);
        assert!(original.verify_unchanged().is_err());
        let (decision, changed_bytes, _, _) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "execute");
        assert_ne!(changed_bytes, expected);

        std::fs::copy(
            wt.path().join("libs/libcachevalue.a"),
            wt.path().join("earlier/libcachevalue.a"),
        )
        .unwrap();
        assert!(changed.verify_unchanged().is_err());
        let shadowed = prepare();
        assert_ne!(shadowed.action_key, changed.action_key);
        assert_eq!(
            shadowed.implicit_closure.resolved_libraries[0].selected_virtual_path,
            "/__rabs/workspace/earlier/libcachevalue.a"
        );
        let (decision, shadowed_bytes, _, _) = execute_or_serve_link(&lane, wt.path(), &argv);
        assert_eq!(decision, "execute");
        assert_eq!(shadowed_bytes, changed_bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_direct_link_restored_search_modes_capture_archive_mutations() {
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir(wt.path().join("libs")).unwrap();
        std::fs::write(
            wt.path().join("input.c"),
            "int library_value(void); int value(void) { return library_value(); }\n",
        )
        .unwrap();
        assert!(
            run_real_command(
                "/usr/bin/cc",
                &["-O0", "-g0", "-c", "input.c", "-o", "input.o"],
                wt.path(),
            )
            .status
            .success()
        );
        let build_archive = |value| {
            std::fs::write(
                wt.path().join("library.c"),
                format!("int library_value(void) {{ return {value}; }}\n"),
            )
            .unwrap();
            assert!(
                run_real_command(
                    "/usr/bin/cc",
                    &["-O0", "-g0", "-fPIC", "-c", "library.c", "-o", "library.o"],
                    wt.path(),
                )
                .status
                .success()
            );
            assert!(
                run_real_command(
                    "/usr/bin/ar",
                    &["rcsD", "libs/libstate.a", "library.o"],
                    wt.path(),
                )
                .status
                .success()
            );
        };
        build_archive(7);
        assert!(
            run_real_command(
                "/usr/bin/ld",
                &[
                    "-shared",
                    "--build-id=none",
                    "library.o",
                    "-o",
                    "libs/libstate.so",
                ],
                wt.path(),
            )
            .status
            .success()
        );
        let shared_bytes = std::fs::read(wt.path().join("libs/libstate.so")).unwrap();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let prepare = |argv: &[String]| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let command = |modes: &[&str]| {
            let mut argv: Vec<String> = [
                "/usr/bin/ld",
                "-r",
                "--build-id=none",
                "input.o",
                "-L",
                "libs",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            argv.extend(modes.iter().map(|mode| (*mode).to_owned()));
            argv.extend([
                "-lstate".to_owned(),
                "-o".to_owned(),
                "combined.o".to_owned(),
            ]);
            argv
        };
        let run = |argv: &[String]| {
            let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            let output = run_real_command(&argv[0], &args, wt.path());
            assert!(
                output.status.success(),
                "stock link {argv:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::read(wt.path().join("combined.o")).unwrap()
        };
        // Every form selects the archive even though a shared library with
        // the same name exists. The first case previously captured the .so:
        // --pop-state did not restore the parser's static search mode.
        let modes: &[&[&str]] = &[
            &["-Bstatic", "--push-state", "-Bdynamic", "--pop-state"],
            &["--Bstatic", "-push-state", "--Bdynamic", "-pop-state"],
            &[
                "-Bstatic",
                "--push-state",
                "-Bdynamic",
                "--push-state",
                "-Bstatic",
                "--pop-state",
                "--pop-state",
            ],
            &["--static"],
            &["--dn"],
            &["--non_shared"],
            &["-n"],
            &["-N"],
            &["-nmagic"],
            &["--nmagic"],
            &["--omagic"],
            &["-aarchive"],
            &["-a", "archive"],
        ];
        let mut originals = Vec::new();
        for mode in modes {
            let argv = command(mode);
            let prepared = prepare(&argv);
            assert_eq!(
                prepared.implicit_closure.resolved_libraries[0].selected_virtual_path,
                "/__rabs/workspace/libs/libstate.a",
                "wrong library selected for {argv:?}"
            );
            let bytes = run(&argv);
            originals.push((argv, prepared, bytes));
        }
        build_archive(11);
        assert_eq!(
            std::fs::read(wt.path().join("libs/libstate.so")).unwrap(),
            shared_bytes
        );
        for (argv, original, bytes) in originals {
            let changed = prepare(&argv);
            assert_ne!(original.action_key, changed.action_key, "{argv:?}");
            assert!(original.verify_unchanged().is_err(), "{argv:?}");
            assert_ne!(run(&argv), bytes, "{argv:?}");
        }
        for pop in ["--pop-state", "-pop-state"] {
            let argv = command(&[pop]);
            let refusal = PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap_err();
            assert!(
                refusal.contains("--pop-state without matching --push-state"),
                "{refusal}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_direct_link_archive_flag_scope_changes_output_and_action_key() {
        let wt = crate::test_util::private_tempdir();
        for (name, source) in [
            (
                "input.c",
                "int used(void); int entry(void) { return used(); }\n",
            ),
            ("used.c", "int used(void) { return 7; }\n"),
            ("unused.c", "int unused(void) { return 99; }\n"),
        ] {
            std::fs::write(wt.path().join(name), source).unwrap();
        }
        assert!(
            run_real_command(
                "/usr/bin/cc",
                &["-O0", "-g0", "-c", "input.c", "used.c", "unused.c"],
                wt.path(),
            )
            .status
            .success()
        );
        assert!(
            run_real_command(
                "/usr/bin/ar",
                &["rcsD", "libscope.a", "used.o", "unused.o"],
                wt.path(),
            )
            .status
            .success()
        );
        let whole: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "--whole-archive",
            "libscope.a",
            "--no-whole-archive",
            "-o",
            "scope.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let selective: Vec<String> = [
            "/usr/bin/ld",
            "-r",
            "--build-id=none",
            "input.o",
            "--whole-archive",
            "--no-whole-archive",
            "libscope.a",
            "-o",
            "scope.o",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let prepare = |argv: &[String]| {
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap()
        };
        let whole_key = prepare(&whole).action_key;
        let selective_key = prepare(&selective).action_key;
        let run = |argv: &[String]| {
            let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            let output = run_real_command(&argv[0], &args, wt.path());
            assert!(
                output.status.success(),
                "stock link failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::read(wt.path().join("scope.o")).unwrap()
        };
        // Both commands have the same separate input and flag lists. Only the
        // interleaving changes whether the unused archive member is linked.
        assert_ne!(run(&whole), run(&selective));
        assert_ne!(whole_key, selective_key);
    }

    #[test]
    fn real_sys_compile_archive_and_exact_link_cas_hits_and_all_invalidations() {
        if !Path::new("/usr/bin/cc").is_file() || !Path::new("/usr/bin/ar").is_file() {
            return;
        }
        let (_cas_dir, _coord, lane) = boot_live_lane();
        let link_argv = vec![
            "/usr/bin/cc".to_owned(),
            "main.o".to_owned(),
            "@link.rsp".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];

        // 1. Fresh worktree #1 (cold commit) + fresh worktrees #2 and #3
        //    (two independent verification samples earning CoordLive's
        //    `min_samples = 2` trust-ladder eligibility) + fresh worktree #4
        //    (VERIFIED CAS HIT without running linker!).
        let wt1 = crate::test_util::private_tempdir();
        let wt2 = crate::test_util::private_tempdir();
        let wt3 = crate::test_util::private_tempdir();
        let wt4 = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt1.path(), 40, 2, "script-v1", "", None);
        build_sys_c_worktree(wt2.path(), 40, 2, "script-v1", "", None);
        build_sys_c_worktree(wt3.path(), 40, 2, "script-v1", "", None);
        build_sys_c_worktree(wt4.path(), 40, 2, "script-v1", "", None);

        // Also compute stock reference binary directly in wt_stock!
        let wt_stock = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_stock.path(), 40, 2, "script-v1", "", None);
        let stock_out = run_real_command(
            "/usr/bin/cc",
            &["main.o", "@link.rsp", "-o", "app"],
            wt_stock.path(),
        );
        assert!(stock_out.status.success());
        let stock_bytes = std::fs::read(wt_stock.path().join("app")).unwrap();

        let (d1, bytes1, _, _) = execute_or_serve_link(&lane, wt1.path(), &link_argv);
        assert_eq!(d1, "execute", "first cold link commits");
        let (d2, bytes2, _, _) = execute_or_serve_link(&lane, wt2.path(), &link_argv);
        assert_eq!(
            d2, "execute",
            "second independent link records trust-ladder sample 1/2"
        );
        let (d3, bytes3, _, _) = execute_or_serve_link(&lane, wt3.path(), &link_argv);
        assert_eq!(
            d3, "execute",
            "third independent link records trust-ladder sample 2/2"
        );
        assert_eq!(bytes1, bytes2);
        assert_eq!(bytes2, bytes3);

        // Fresh worktree #4 at a completely different directory path earns a
        // VERIFIED CAS HIT with zero linker invocation and byte-identical ELF!
        let (d4, bytes4, stdout4, stderr4) = execute_or_serve_link(&lane, wt4.path(), &link_argv);
        assert_eq!(d4, "hit", "fresh worktree #4 must earn verified CAS hit");
        assert_eq!(
            bytes4, stock_bytes,
            "CAS-served ELF must be byte-identical to stock"
        );
        assert_eq!(stdout4, stock_out.stdout);
        assert_eq!(stderr4, stock_out.stderr);

        // Run the CAS-materialized ELF executable directly to verify mode + execution!
        let run_app = run_linked_app(wt4.path());
        assert!(run_app.status.success());
        assert_eq!(String::from_utf8_lossy(&run_app.stdout).trim(), "ans=42");

        // 2. Transitive header edit (`include/sub/inner.h`: 40 -> 50) ->
        //    NativeHeaderClosure changes + new libcalc.a -> immediate cache MISS!
        let wt_hdr = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_hdr.path(), 50, 2, "script-v1", "", None);
        let hdr_v1 = NativeHeaderClosure::capture(&[
            HeaderRead {
                path: b"/__rabs/workspace/include/sub/inner.h".to_vec(),
                content: compute("rabs.hdr.v1", b"#define INNER_VALUE 40\n"),
                generated: false,
            },
            HeaderRead {
                path: b"/__rabs/workspace/include/outer.h".to_vec(),
                content: compute("rabs.hdr.v1", b"#include \"sub/inner.h\"\n"),
                generated: false,
            },
        ])
        .unwrap();
        let hdr_v2 = NativeHeaderClosure::capture(&[
            HeaderRead {
                path: b"/__rabs/workspace/include/sub/inner.h".to_vec(),
                content: compute("rabs.hdr.v1", b"#define INNER_VALUE 50\n"),
                generated: false,
            },
            HeaderRead {
                path: b"/__rabs/workspace/include/outer.h".to_vec(),
                content: compute("rabs.hdr.v1", b"#include \"sub/inner.h\"\n"),
                generated: false,
            },
        ])
        .unwrap();
        assert_ne!(hdr_v1.closure_digest(), hdr_v2.closure_digest());
        assert!(
            enforce_closed_view(
                &hdr_v1,
                &[HeaderRead {
                    path: b"/__rabs/workspace/include/sub/inner.h".to_vec(),
                    content: compute("rabs.hdr.v1", b"#define INNER_VALUE 50\n"),
                    generated: false,
                }]
            )
            .is_err()
        );

        let (d_hdr, _, _, _) = execute_or_serve_link(&lane, wt_hdr.path(), &link_argv);
        assert_eq!(d_hdr, "execute", "transitive header edit must miss cache");
        let run_hdr = run_linked_app(wt_hdr.path());
        assert_eq!(String::from_utf8_lossy(&run_hdr.stdout).trim(), "ans=52");

        // 3. Macro `-D` define edit (MACRO_OFFSET 2 -> 9) -> immediate cache MISS!
        let wt_macro = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_macro.path(), 40, 9, "script-v1", "", None);
        let (d_macro, _, _, _) = execute_or_serve_link(&lane, wt_macro.path(), &link_argv);
        assert_eq!(d_macro, "execute", "macro define edit must miss cache");
        let run_macro = run_linked_app(wt_macro.path());
        assert_eq!(String::from_utf8_lossy(&run_macro.stdout).trim(), "ans=49");

        // 4. Linker script (`extra.ld`) edit -> immediate cache MISS!
        let wt_script = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_script.path(), 40, 2, "script-v2-edited", "", None);
        let (d_script, _, _, _) = execute_or_serve_link(&lane, wt_script.path(), &link_argv);
        assert_eq!(d_script, "execute", "linker script edit must miss cache");

        // 5. Response file (`@link.rsp`) edit -> immediate cache MISS!
        let wt_rsp = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_rsp.path(), 40, 2, "script-v1", "-Wl,--as-needed", None);
        let (d_rsp, _, _, _) = execute_or_serve_link(&lane, wt_rsp.path(), &link_argv);
        assert_eq!(d_rsp, "execute", "response file edit must miss cache");

        // 6. Negative `-L` search-path invalidation: dropping a shadowing
        //    `override_libs/libcalc.a` into the earlier `-L override_libs` dir
        //    causes immediate cache MISS and links the shadowing library (ans=999)!
        let wt_shadow = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_shadow.path(), 40, 2, "script-v1", "", Some(999));
        let (d_shadow, _, _, _) = execute_or_serve_link(&lane, wt_shadow.path(), &link_argv);
        assert_eq!(
            d_shadow, "execute",
            "shadowing library in earlier -L dir must invalidate negative dep"
        );
        let run_shadow = run_linked_app(wt_shadow.path());
        assert_eq!(
            String::from_utf8_lossy(&run_shadow.stdout).trim(),
            "ans=999"
        );

        // 7. Linker error replay parity: failing link (missing symbol) is NEVER
        //    bundled into CAS and refuses cleanly!
        let wt_fail = crate::test_util::private_tempdir();
        std::fs::write(
            wt_fail.path().join("broken.c"),
            "int missing_symbol(void); int main(void) { return missing_symbol(); }\n",
        )
        .unwrap();
        assert!(
            run_real_command(
                "/usr/bin/cc",
                &["-c", "broken.c", "-o", "broken.o"],
                wt_fail.path()
            )
            .status
            .success()
        );
        let fail_argv = vec![
            "/usr/bin/cc".to_owned(),
            "broken.o".to_owned(),
            "-o".to_owned(),
            "broken_app".to_owned(),
        ];
        let fail_env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let fail_prep = Arc::new(
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &fail_argv,
                cwd: wt_fail.path().to_str().unwrap(),
                env: &fail_env,
                canonical_paths: None,
            })
            .unwrap(),
        );
        let NativeLinkDecision::Execute(fail_attempt) =
            lane.decide_native_link(Arc::clone(&fail_prep))
        else {
            panic!("failing link must be Execute");
        };
        let fail_out = run_real_command(
            "/usr/bin/cc",
            &["broken.o", "-o", "broken_app"],
            wt_fail.path(),
        );
        assert!(!fail_out.status.success());
        let cap_err = fail_attempt
            .capture(&CompletionReport {
                exit_code: fail_out.status.code(),
                signal: None,
                stdout: fail_out.stdout,
                stderr: fail_out.stderr,
            })
            .unwrap_err();
        assert!(
            cap_err.contains("LinkFailed"),
            "failed link must be rejected by LinkResultBundle: {cap_err}"
        );
        // Confirm nothing was published for the failed link!
        assert!(
            _coord
                .live_cas()
                .unwrap()
                .store()
                .lock()
                .unwrap()
                .published_manifest_key(&fail_prep.action_key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pluggable_linker_profiles_wrapper_injection_and_native_child_provenance_gate() {
        // 1. Pluggable linker preference & real host linker probing (no bespoke linker code).
        if Path::new("/usr/bin/ld").is_file() {
            let candidates: Vec<PathBuf> = [
                "/usr/bin/wild",
                "/usr/bin/ld.lld",
                "/usr/bin/ld",
                "/usr/bin/cc",
            ]
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .collect();
            let (chosen_path, chosen_profile) =
                select_preferred_linker(&candidates).expect("select preferred host linker");
            assert!(chosen_path.is_file());
            assert!(!chosen_profile.version_line.is_empty());
        }

        // 2. Native wrapper env injection preserves user overrides in sidecar vars.
        let user_env = vec![
            ("CC".to_owned(), "clang-19".to_owned()),
            ("AR".to_owned(), "llvm-ar".to_owned()),
        ];
        let plan = native_wrapper_injection_env(&user_env, "/opt/rabs/bin");
        let injected: Vec<(String, String)> = plan
            .iter()
            .map(|a| (a.var.to_owned(), a.value.clone()))
            .collect();
        assert_eq!(
            resolve_native_wrapper_tool(NativeTool::Cc, &injected),
            "clang-19"
        );
        assert_eq!(
            resolve_native_wrapper_tool(NativeTool::Cxx, &injected),
            "c++"
        );
        assert_eq!(
            resolve_native_wrapper_tool(NativeTool::Ar, &injected),
            "llvm-ar"
        );
        assert!(matches!(
            route_native_wrapper_tool(
                NativeTool::Cc,
                &["-c".into(), "a.c".into()],
                &injected,
                true,
                true
            ),
            WrapperAction::Delegate {
                tool: NativeTool::Cc,
                ..
            }
        ));
        assert!(matches!(
            route_native_wrapper_tool(NativeTool::Cc, &["-c".into(), "a.c".into()], &injected, false, true),
            WrapperAction::FailOpen { ref real_tool, .. } if real_tool == "clang-19"
        ));

        // 3. Build-script parent-child provenance gate (`native_child_bindings` in meta.sqlite):
        //    Parent cannot commit until bound native child commits; once child commits,
        //    parent commits and durable `"native-child"` provenance edge is recorded!
        let (_cas_dir, coord, lane) = boot_live_lane();
        if !Path::new("/usr/bin/cc").is_file() {
            return;
        }
        let wt = crate::test_util::private_tempdir();
        std::fs::write(wt.path().join("child.c"), "int main(void) { return 0; }\n").unwrap();
        assert!(
            run_real_command(
                "/usr/bin/cc",
                &["-c", "child.c", "-o", "child.o"],
                wt.path()
            )
            .status
            .success()
        );
        let child_argv = vec![
            "/usr/bin/cc".to_owned(),
            "child.o".to_owned(),
            "-o".to_owned(),
            "child_bin".to_owned(),
        ];
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let child_prep = Arc::new(
            PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &child_argv,
                cwd: wt.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            })
            .unwrap(),
        );

        // Bind child_prep.action_key to a parent build-script action key BEFORE child commits!
        let parent_key = compute("rabs.action-key.sha256.v1", b"parent-sys-build-script-v1");
        coord
            .bind_native_children(&parent_key, std::slice::from_ref(&child_prep.action_key))
            .expect("bind native child to parent build script");

        // Prepare a valid parent offer and confirm `commit_offer` FAILS CLOSED
        // with `OfferRefusal::NativeChildUnresolved` while child is uncommitted!
        let cas = coord.live_cas().unwrap();
        let authority = coord.authority().unwrap();
        let parent_desc_digest = TypedDigest {
            algorithm: rabs_protocol::result_identity::DigestAlgorithm::Sha256V1,
            domain: "rabs.descriptor.sha256.v1",
            bytes: [0x55; 32],
        };
        let parent_gen = {
            let mut store = cas.store().lock().unwrap();
            store
                .upsert_action_entry(&ActionEntryRow {
                    action_key: parent_key.clone(),
                    key_epoch: 1,
                    projection_epoch: 1,
                })
                .unwrap();
            let auth_d = rabs_cas::publication::authority_digest(&authority);
            store
                .allocate_bound_generation(&auth_d, &parent_key)
                .unwrap()
        };
        let worker_offer = WorkerSessionOffer {
            worker_peer_id: PeerId("m5-prov-worker".into()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(1),
            reenrollment_proof: None,
        };
        let _ = coord.admit_worker_session(&worker_offer).unwrap();
        let parent_attempt_auth = AttemptAuthority {
            coordinator: authority,
            action_key: parent_key.clone(),
            action_generation: parent_gen,
            attempt_id: AttemptId(7701),
            execution_lease_id: ExecutionLeaseId(7702),
            lease_renewal_seq: LeaseRenewalSeq(0),
            worker_peer_id: worker_offer.worker_peer_id,
            worker_boot_generation: worker_offer.boot_generation,
            worker_incarnation_id: worker_offer.incarnation,
        };
        coord
            .admit_attempt_lease(&parent_attempt_auth, LOCAL_LEASE_TTL_MS)
            .unwrap();
        let mut pins = CapturePins::new(Arc::clone(cas), &parent_attempt_auth);
        let blob_id = put_bytes(cas, b"parent-build-script-stdout", &mut pins).unwrap();
        let parent_outputs = vec![LogicalOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::from("out.txt"),
            object: blob_id.clone(),
        }];
        put_bundle_root(cas, &parent_outputs, &mut pins).unwrap();
        let declared = vec![(OutputRole::Materializable, RawBytes::from("out.txt"))];
        let parent_manifest = CanonicalActionResultManifest {
            action_key: parent_key.clone(),
            canonical_descriptor_digest: parent_desc_digest.clone(),
            key_epoch: 1,
            projection_epoch: 1,
            result_kind: ResultKind::Success,
            artifact_bundle_root: None,
            logical_outputs: parent_outputs,
            semantic_result_digest: parent_desc_digest.clone(),
            observable_result_digest: parent_desc_digest.clone(),
        };
        let make_ev = |mid: &ObjectId| AttemptEvidenceBundle {
            action_key: parent_key.clone(),
            canonical_result_manifest_id: mid.clone(),
            execution_snapshot_root: blob_id.clone(),
            observed_input_report: blob_id.clone(),
            raw_process_and_event_evidence: blob_id.clone(),
            provenance_receipt: blob_id.clone(),
            incremental_snapshot: None,
        };
        let stamped = OfferPreparedActionResult::build(
            parent_attempt_auth.clone(),
            parent_manifest,
            blob_id.clone(),
            make_ev(&blob_id),
            blob_id.clone(),
            blob_id.0.clone(),
            &declared,
            Vec::new(),
        )
        .unwrap();
        let manifest_id =
            put_bytes(cas, &encode_manifest_v1(&stamped.manifest), &mut pins).unwrap();
        let ev_id = put_bytes(cas, b"{\"kind\":\"parent-ev\"}", &mut pins).unwrap();
        let parent_offer = OfferPreparedActionResult::build(
            parent_attempt_auth,
            stamped.manifest,
            manifest_id.clone(),
            make_ev(&manifest_id),
            ev_id,
            blob_id.0,
            &declared,
            Vec::new(),
        )
        .unwrap();

        let premature = coord
            .commit_offer(&parent_offer, &parent_desc_digest)
            .unwrap_err();
        assert!(
            matches!(
                premature,
                crate::coord::live::CommitRefusal::Offer(
                    OfferRefusal::NativeChildUnresolved { .. }
                )
            ),
            "parent commit must fail closed while native child is unresolved: {premature:?}"
        );

        // Now execute & commit the native child link!
        let (decision, _, _, _) = execute_or_serve_link(&lane, wt.path(), &child_argv);
        assert_eq!(decision, "execute");

        // Retry parent commit -> now SUCCEEDS and writes durable `"native-child"`
        // provenance edge in meta.sqlite!
        let committed = coord
            .commit_offer(&parent_offer, &parent_desc_digest)
            .expect("parent commits once native child is resolved");
        assert!(matches!(committed, PublicationOutcome::Committed(_)));
        let edges = cas
            .store()
            .lock()
            .unwrap()
            .list_native_child_bindings(&digest_key(&parent_key))
            .unwrap();
        assert_eq!(
            edges,
            vec![(digest_key(&child_prep.action_key), "satisfied".to_owned())]
        );
    }

    #[test]
    fn uncontrolled_host_search_path_fails_closed_to_local_passthrough() {
        if !Path::new("/usr/bin/cc").is_file() {
            return;
        }
        let wt = crate::test_util::private_tempdir();
        std::fs::write(wt.path().join("a.c"), "int main(void) { return 0; }\n").unwrap();
        assert!(
            run_real_command("/usr/bin/cc", &["-c", "a.c", "-o", "a.o"], wt.path())
                .status
                .success()
        );
        let argv = vec![
            "/usr/bin/cc".to_owned(),
            "a.o".to_owned(),
            "-L".to_owned(),
            "/var/tmp".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let err = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .unwrap_err();
        assert!(
            err.contains("uncontrolled linker search path"),
            "host search dir outside closed view must fail closed: {err}"
        );
    }

    #[test]
    fn version_script_content_mixed_static_dynamic_map_refusal_and_transcript_bounds() {
        if !Path::new("/usr/bin/cc").is_file() {
            return;
        }
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir_all(wt.path().join("libs")).unwrap();
        std::fs::write(wt.path().join("a.c"), "int main(void) { return 0; }\n").unwrap();
        assert!(
            run_real_command("/usr/bin/cc", &["-c", "a.c", "-o", "a.o"], wt.path())
                .status
                .success()
        );
        std::fs::write(wt.path().join("libs/libfoo.a"), b"!<arch>\nfoo-static").unwrap();
        std::fs::write(wt.path().join("libs/libfoo.so"), b"\x7fELFfoo-dyn").unwrap();
        std::fs::write(wt.path().join("libs/libbar.a"), b"!<arch>\nbar-static").unwrap();
        std::fs::write(wt.path().join("libs/libbar.so"), b"\x7fELFbar-dyn").unwrap();
        std::fs::write(
            wt.path().join("exports.map"),
            "{ global: main; local: *; };\n",
        )
        .unwrap();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];

        // 1. Mixed `-Wl,-Bstatic -lfoo -Wl,-Bdynamic -lbar` resolves libfoo.a and libbar.so!
        let mixed_argv = vec![
            "/usr/bin/cc".to_owned(),
            "a.o".to_owned(),
            "-Wl,--version-script=exports.map".to_owned(),
            "-L".to_owned(),
            "libs".to_owned(),
            "-Wl,-Bstatic".to_owned(),
            "-lfoo".to_owned(),
            "-Wl,-Bdynamic".to_owned(),
            "-lbar".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];
        let p1 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &mixed_argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("prepare mixed link");
        assert_eq!(
            p1.implicit_closure.resolved_libraries[0].selected_virtual_path,
            "/__rabs/workspace/libs/libfoo.a"
        );
        assert_eq!(
            p1.implicit_closure.resolved_libraries[1].selected_virtual_path,
            "/__rabs/workspace/libs/libbar.so"
        );

        // 2. Editing `--version-script` content changes the action key immediately!
        std::fs::write(
            wt.path().join("exports.map"),
            "{ global: main; global: extra; local: *; };\n",
        )
        .unwrap();
        let p2 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &mixed_argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("prepare edited version-script link");
        assert_ne!(
            p1.action_key, p2.action_key,
            "editing --version-script content must invalidate link action key"
        );

        // 3. `-Map` refuses cleanly so secondary outputs are never silently dropped.
        let map_argv = vec![
            "/usr/bin/cc".to_owned(),
            "a.o".to_owned(),
            "-Wl,-Map=out.map".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];
        let map_err = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &map_argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .unwrap_err();
        assert!(
            map_err.contains("-Map"),
            "expected -Map refusal, got {map_err}"
        );

        // 4. Transcript decoder rejects overflowed lengths without panicking.
        let mut hostile = Vec::from(LINK_BUNDLE_TRANSCRIPT_MAGIC);
        hostile.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_link_bundle_transcript(&hostile).is_err());

        let roundtrip = encode_link_bundle_transcript(b"hello-out", b"hello-err", 0o755);
        assert_eq!(
            decode_link_bundle_transcript(&roundtrip).unwrap(),
            (b"hello-out".to_vec(), b"hello-err".to_vec(), 0o755)
        );
        let suid = encode_link_bundle_transcript(b"", b"", 0o4755);
        assert!(
            decode_link_bundle_transcript(&suid).is_err(),
            "special permission bits must be refused"
        );
    }

    #[test]
    fn strict_bstatic_exact_colon_lib_xlinker_source_refusal_and_incremental_overwrite_hit() {
        if !Path::new("/usr/bin/cc").is_file() || !Path::new("/usr/bin/ar").is_file() {
            return;
        }
        let wt = crate::test_util::private_tempdir();
        std::fs::create_dir_all(wt.path().join("dir1")).unwrap();
        std::fs::create_dir_all(wt.path().join("dir2")).unwrap();
        std::fs::write(wt.path().join("a.o"), b"\x7fELFobject").unwrap();
        std::fs::write(wt.path().join("main.c"), "int main(void){return 0;}\n").unwrap();
        // dir1 has ONLY libfoo.so; dir2 has libfoo.a + custom_exact.a.
        std::fs::write(wt.path().join("dir1/libfoo.so"), b"\x7fELFshared-dir1").unwrap();
        std::fs::write(wt.path().join("dir2/libfoo.a"), b"!<arch>\nstatic-dir2").unwrap();
        std::fs::write(
            wt.path().join("dir2/custom_exact.a"),
            b"!<arch>\nexact-file",
        )
        .unwrap();
        std::fs::write(wt.path().join("custom.ld"), "/* script v1 */\n").unwrap();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];

        // 1. Strict `-Bstatic` must NOT match `dir1/libfoo.so`; it must keep
        //    searching into `dir2/libfoo.a` and record `dir1/libfoo.a` as missed!
        //    And `-l:custom_exact.a` must resolve the exact filename in `dir2`.
        //    And `-Xlinker -T -Xlinker custom.ld` must unwrap and hash `custom.ld`.
        let argv = vec![
            "/usr/bin/cc".to_owned(),
            "a.o".to_owned(),
            "-Xlinker".to_owned(),
            "-T".to_owned(),
            "-Xlinker".to_owned(),
            "custom.ld".to_owned(),
            "-L".to_owned(),
            "dir1".to_owned(),
            "-L".to_owned(),
            "dir2".to_owned(),
            "-Wl,-Bstatic".to_owned(),
            "-lfoo".to_owned(),
            "-Wl,-Bdynamic".to_owned(),
            "-l:custom_exact.a".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];
        let p1 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("prepare strict bstatic + -l: + -Xlinker");
        assert_eq!(
            p1.implicit_closure.resolved_libraries[0].selected_virtual_path,
            "/__rabs/workspace/dir2/libfoo.a"
        );
        assert_eq!(
            p1.implicit_closure.resolved_libraries[0].earlier_missed_paths,
            vec!["/__rabs/workspace/dir1/libfoo.a".to_owned()]
        );
        assert_eq!(
            p1.implicit_closure.resolved_libraries[1].selected_virtual_path,
            "/__rabs/workspace/dir2/custom_exact.a"
        );
        assert_eq!(
            p1.implicit_closure.implicit_linker_scripts.len(),
            1,
            "-Xlinker -T -Xlinker custom.ld must capture linker script"
        );

        // Editing the `-Xlinker`-passed script invalidates the key.
        std::fs::write(wt.path().join("custom.ld"), "/* script v2 */\n").unwrap();
        let p2 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &argv,
            cwd: wt.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("re-prepare after script edit");
        assert_ne!(p1.action_key, p2.action_key);

        // 2. Raw C/C++/asm source files in a link invocation must fail open.
        for bad_argv in [
            vec![
                "/usr/bin/cc".to_owned(),
                "main.c".to_owned(),
                "-o".to_owned(),
                "app".to_owned(),
            ],
            vec![
                "/usr/bin/cc".to_owned(),
                "a.o".to_owned(),
                "-Wl,--dependency-file=link.d".to_owned(),
                "-o".to_owned(),
                "app".to_owned(),
            ],
            vec![
                "/usr/bin/cc".to_owned(),
                "a.o".to_owned(),
                "--sysroot=/tmp".to_owned(),
                "-o".to_owned(),
                "app".to_owned(),
            ],
        ] {
            assert!(
                PreparedNativeLink::prepare(NativeLinkRequest {
                    argv: &bad_argv,
                    cwd: wt.path().to_str().unwrap(),
                    env: &env,
                    canonical_paths: None,
                })
                .is_err(),
                "must refuse unsafe link argv: {bad_argv:?}"
            );
        }

        // 3. Incremental rebuild overwrite: a qualified exact-link HIT must
        //    atomically replace a pre-existing stale `-o app` binary on disk!
        let (_cas_dir, _coord, lane) = boot_live_lane();
        let link_argv = vec![
            "/usr/bin/cc".to_owned(),
            "main.o".to_owned(),
            "@link.rsp".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];
        for _ in 0..3 {
            let wt_q = crate::test_util::private_tempdir();
            build_sys_c_worktree(wt_q.path(), 40, 2, "script-v1", "", None);
            let (d, _, _, _) = execute_or_serve_link(&lane, wt_q.path(), &link_argv);
            assert_eq!(d, "execute");
        }
        let wt_inc = crate::test_util::private_tempdir();
        build_sys_c_worktree(wt_inc.path(), 40, 2, "script-v1", "", None);
        // Plant an existing stale binary at `-o app` before asking for a hit!
        std::fs::write(wt_inc.path().join("app"), b"stale-previous-binary").unwrap();
        let (decision, bytes, _, _) = execute_or_serve_link(&lane, wt_inc.path(), &link_argv);
        assert_eq!(
            decision, "hit",
            "incremental rebuild with pre-existing -o app must earn verified CAS hit"
        );
        assert_ne!(bytes, b"stale-previous-binary");
        let run = run_linked_app(wt_inc.path());
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "ans=42");
    }

    #[test]
    fn exact_link_cache_handles_bounded_search_dir_and_rejects_escaping_paths() {
        if !Path::new("/usr/bin/cc").is_file() {
            return;
        }
        let sha256_hex = |data: &[u8]| -> String {
            Sha256::digest(data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("SOURCE_DATE_EPOCH".to_owned(), "1700000000".to_owned()),
        ];
        let (_cas_dir, _coord, lane) = boot_live_lane();

        let make_search_dir_worktree = |val: i32, script_extra: &str| {
            let wt = crate::test_util::private_tempdir();
            let libs_dir = wt.path().join("custom_libs");
            std::fs::create_dir_all(&libs_dir).unwrap();
            std::fs::write(
                wt.path().join("helper.c"),
                format!("int helper_val(void) {{ return {val}; }}\n"),
            )
            .unwrap();
            std::fs::write(
                wt.path().join("main.c"),
                "#include <stdio.h>\nextern int helper_val(void);\nint main(void) { printf(\"sd=%d\\n\", helper_val()); return 0; }\n",
            )
            .unwrap();
            assert!(
                Command::new("/usr/bin/cc")
                    .current_dir(wt.path())
                    .args(["-c", "helper.c", "-o", "helper.o"])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("/usr/bin/cc")
                    .current_dir(wt.path())
                    .args(["-c", "main.c", "-o", "main.o"])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("ar")
                    .current_dir(wt.path())
                    .args(["rcs", "custom_libs/libhelper.a", "helper.o"])
                    .status()
                    .unwrap()
                    .success()
            );
            // Implicit linker script using bounded SEARCH_DIR(custom_libs) to resolve libhelper.a
            // WITHOUT passing `-L custom_libs` on the command line!
            std::fs::write(
                wt.path().join("search.ld"),
                format!("SEARCH_DIR(custom_libs)\nINPUT(libhelper.a)\n{script_extra}"),
            )
            .unwrap();
            wt
        };

        let link_argv = vec![
            "/usr/bin/cc".to_owned(),
            "main.o".to_owned(),
            "search.ld".to_owned(),
            "-o".to_owned(),
            "app".to_owned(),
        ];

        // Stock linker baseline output SHA-256.
        let wt_stock = make_search_dir_worktree(77, "");
        assert!(
            Command::new("/usr/bin/cc")
                .current_dir(wt_stock.path())
                .args(["main.o", "search.ld", "-o", "app"])
                .status()
                .unwrap()
                .success()
        );
        let stock_bytes = std::fs::read(wt_stock.path().join("app")).unwrap();
        let stock_sha256 = sha256_hex(&stock_bytes);

        // Qualify across 3 clean worktrees, then verify 4th earns exact CAS HIT.
        for _ in 0..3 {
            let wt_q = make_search_dir_worktree(77, "");
            let (d, _, _, _) = execute_or_serve_link(&lane, wt_q.path(), &link_argv);
            assert_eq!(d, "execute");
        }

        let wt_hit = make_search_dir_worktree(77, "");
        let prepared_v1 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &link_argv,
            cwd: wt_hit.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("prepare bounded SEARCH_DIR link");
        let action_key_v1 = format!("{:?}", prepared_v1.action_key);

        let t0 = std::time::Instant::now();
        let (decision, hit_bytes, _, _) = execute_or_serve_link(&lane, wt_hit.path(), &link_argv);
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        assert_eq!(
            decision, "hit",
            "4th identical bounded SEARCH_DIR link must hit"
        );
        let output_sha256 = sha256_hex(&hit_bytes);
        assert_eq!(
            output_sha256, stock_sha256,
            "cached binary must match stock linker byte-for-byte"
        );
        let run = run_linked_app(wt_hit.path());
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "sd=77");

        // Emit structured M5 JSONL record.
        let record = serde_json::json!({
            "stage": "m5_native_link",
            "tool": "/usr/bin/cc",
            "action_key": action_key_v1,
            "cache_outcome": decision,
            "output_sha256": output_sha256,
            "stock_sha256": stock_sha256,
            "elapsed_ms": elapsed_ms,
        });
        eprintln!("{record}");

        // Negative control 1: mutating the archive resolved via SEARCH_DIR changes the action key.
        let wt_mut = make_search_dir_worktree(88, "");
        let prepared_v2 = PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &link_argv,
            cwd: wt_mut.path().to_str().unwrap(),
            env: &env,
            canonical_paths: None,
        })
        .expect("prepare mutated SEARCH_DIR link");
        let action_key_v2 = format!("{:?}", prepared_v2.action_key);
        assert_ne!(
            action_key_v1, action_key_v2,
            "mutating library resolved through SEARCH_DIR must invalidate action key"
        );
        let (mut_decision, _, _, _) = execute_or_serve_link(&lane, wt_mut.path(), &link_argv);
        assert_eq!(mut_decision, "execute");

        // Negative control 2: escaping or nonexistent SEARCH_DIR paths MUST be strictly refused.
        for bad_script in [
            "SEARCH_DIR(/etc)\nINPUT(libhelper.a)\n",
            "SEARCH_DIR(../outside)\nINPUT(libhelper.a)\n",
            "SEARCH_DIR(nonexistent_dir)\nINPUT(libhelper.a)\n",
        ] {
            let wt_bad = make_search_dir_worktree(77, "");
            std::fs::write(wt_bad.path().join("search.ld"), bad_script).unwrap();
            let res = PreparedNativeLink::prepare(NativeLinkRequest {
                argv: &link_argv,
                cwd: wt_bad.path().to_str().unwrap(),
                env: &env,
                canonical_paths: None,
            });
            assert!(
                res.is_err(),
                "escaping or missing SEARCH_DIR must be refused: {bad_script:?}"
            );
        }
    }
}
