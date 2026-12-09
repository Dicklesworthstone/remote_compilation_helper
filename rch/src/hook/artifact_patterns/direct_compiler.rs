//! Direct-compiler outputs, relative to the project sync root.
//!
//! Cargo's target-directory convention does not apply to direct compilers.
//! Rustc's implicit outputs are resolved by the selected worker compiler;
//! explicit selections require names for every emission. Native GCC/Clang
//! contracts also cover ordinary POSIX a.out/object/assembly defaults, while
//! named selections include depfiles and Clang -MJ fragments. Never infer
//! crate names from source filenames or transfer an arbitrary --out-dir tree:
//! crate attributes and target specifications can change implicit names.
//! Unsupported commands retain the caller's existing selection policy.
//! Exact contracts are persisted and checked before publication.

use rch_common::patterns::literal_compiler_words as literal_words;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

mod go_build;
#[cfg(test)]
pub(in crate::hook) use go_build::validate_go_build_output;
pub(in crate::hook) use go_build::{
    GoCompilationOnly, GoCoverageCapture, discover_go_source, go_build_execution_command,
    go_source_execution_command, validate_go_build_output_in_source, verify_go_source_selection,
};

/// Every file a supported native command promises to its caller. Persist this
/// before execution: neither a stale destination nor one returned object can
/// stand in for another required object or dependency sidecar.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NativeOutputContract {
    pub(crate) required_files: BTreeSet<PathBuf>,
}

impl NativeOutputContract {
    fn from_paths(paths: impl IntoIterator<Item = String>) -> Option<Self> {
        let mut required_files = BTreeSet::new();
        for path in paths {
            literal_file_pattern(&path)?;
            let normalized: PathBuf = Path::new(&path)
                .components()
                .filter(|part| *part != Component::CurDir)
                .collect();
            required_files.insert(normalized);
        }
        (!required_files.is_empty()).then_some(Self { required_files })
    }

    pub(crate) fn patterns(&self) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(
            !self.required_files.is_empty(),
            "empty native output contract"
        );
        self.required_files
            .iter()
            .map(|path| {
                let text = path
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 native output"))?;
                anyhow::ensure!(
                    path.components()
                        .all(|part| matches!(part, Component::Normal(_))),
                    "native output must be a normalized relative path: {}",
                    path.display()
                );
                literal_file_pattern(text)
                    .ok_or_else(|| anyhow::anyhow!("invalid native output path: {text}"))
            })
            .collect()
    }

    /// Require regular files below real directories in the owned stage. Never
    /// follow an output symlink or accept the pre-existing local destination.
    pub(crate) fn verify_staged(&self, stage: &Path) -> anyhow::Result<()> {
        use anyhow::Context;
        self.patterns()?;
        let root = std::fs::symlink_metadata(stage).context("native output stage is missing")?;
        anyhow::ensure!(
            root.is_dir() && !root.file_type().is_symlink(),
            "invalid native output stage"
        );
        for relative in &self.required_files {
            let mut path = stage.to_owned();
            let mut components = relative.components().peekable();
            while let Some(component) = components.next() {
                path.push(component.as_os_str());
                let metadata = std::fs::symlink_metadata(&path).with_context(|| {
                    format!("required native output is missing: {}", path.display())
                })?;
                anyhow::ensure!(
                    !metadata.file_type().is_symlink()
                        && if components.peek().is_some() {
                            metadata.is_dir()
                        } else {
                            metadata.is_file()
                        },
                    "required native output is not a regular file below directories: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }
}

/// Worker facts needed for native output naming. A POSIX transport alone does
/// not distinguish ELF debug outputs from Darwin's post-link dSYM bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeOutputPlatform {
    /// Artifact-pattern selection before a worker has been chosen.
    Unspecified,
    /// POSIX defaults, without an identified native debug-output convention.
    Posix,
    /// The selected compiler reported a Linux default target; overrides refuse.
    Linux,
}

/// Implicit filenames are a property of the selected worker's compiler, not
/// the dispatcher. Callers enable defaults only on a POSIX worker; explicit
/// target/architecture options still decline implicit filename inference.
pub(crate) fn native_output_contract(
    kind: Option<rch_common::CompilationKind>,
    command: &str,
    platform: NativeOutputPlatform,
) -> Option<NativeOutputContract> {
    let posix_defaults = platform != NativeOutputPlatform::Unspecified;
    match kind? {
        rch_common::CompilationKind::Gcc => {
            c_family_outputs(command, &["gcc", "cc"], false, platform)
        }
        rch_common::CompilationKind::Gpp => {
            c_family_outputs(command, &["g++", "c++"], false, platform)
        }
        rch_common::CompilationKind::Clang => c_family_outputs(command, &["clang"], true, platform),
        rch_common::CompilationKind::Clangpp => {
            c_family_outputs(command, &["clang++"], true, platform)
        }
        rch_common::CompilationKind::GoBuild if posix_defaults => go_output_contract(command),
        rch_common::CompilationKind::GoTest if posix_defaults => {
            if rch_common::patterns::go_test_invocation(command).is_none()
                && rch_common::patterns::go_coverage_invocation(command).is_none()
            {
                return None;
            }
            go_output_contract(command)
        }
        rch_common::CompilationKind::Rustc if posix_defaults => {
            let selection = rustc_output_selection(command)?;
            if !selection.supported_output_target()
                || selection.needs_debug_host_query()
                || selection.needs_packed_debug_link_query()
            {
                return None;
            }
            NativeOutputContract::from_paths(selection.explicit_paths()?)
        }
        _ => None,
    }
}

pub(super) fn patterns(
    kind: Option<rch_common::CompilationKind>,
    command: Option<&str>,
) -> Option<Vec<String>> {
    match (kind, command) {
        (Some(rch_common::CompilationKind::Rustc), Some(command)) => rustc_patterns(command),
        (Some(rch_common::CompilationKind::Gcc), Some(command)) => {
            c_family_patterns(command, &["gcc", "cc"], false)
        }
        (Some(rch_common::CompilationKind::Gpp), Some(command)) => {
            c_family_patterns(command, &["g++", "c++"], false)
        }
        (Some(rch_common::CompilationKind::Clang), Some(command)) => {
            c_family_patterns(command, &["clang"], true)
        }
        (Some(rch_common::CompilationKind::Clangpp), Some(command)) => {
            c_family_patterns(command, &["clang++"], true)
        }
        (Some(rch_common::CompilationKind::GoBuild), Some(command)) => {
            go_output_contract(command)?.patterns().ok()
        }
        (Some(rch_common::CompilationKind::GoTest), Some(command)) => {
            if rch_common::patterns::go_test_invocation(command).is_none()
                && rch_common::patterns::go_coverage_invocation(command).is_none()
            {
                return None;
            }
            go_output_contract(command)?.patterns().ok()
        }
        _ => None,
    }
}

/// Debug linking, split DWARF and gcov notes need the selected compiler's target, not the
/// dispatcher's OS or the worker's optional scheduling tags. Resolve that one
/// fact through a read-only driver query, then persist the same exact output
/// contract used by ordinary retrieval and collection-only recovery.
pub(in crate::hook) struct NativeOutputDiscovery {
    contract: NativeOutputContract,
    query: String,
}

impl NativeOutputDiscovery {
    pub(in crate::hook) fn for_command(
        kind: Option<rch_common::CompilationKind>,
        command: &str,
    ) -> Option<Self> {
        let compilers: &[&str] = match kind? {
            rch_common::CompilationKind::Gcc => &["gcc", "cc"],
            rch_common::CompilationKind::Gpp => &["g++", "c++"],
            rch_common::CompilationKind::Clang => &["clang"],
            rch_common::CompilationKind::Clangpp => &["clang++"],
            _ => return None,
        };
        if native_output_contract(kind, command, NativeOutputPlatform::Posix).is_some() {
            return None;
        }
        let contract = native_output_contract(kind, command, NativeOutputPlatform::Linux)?;
        let args = compiler_arguments(command, compilers)?;
        let mut words = literal_words(command)?;
        let compiler = words.len().checked_sub(args.len() + 1)?;
        words.truncate(compiler + 1);
        // No source, emission or destination argument reaches the query.
        // Preserve the literal wrapper and environment selecting the driver.
        words.push("-dumpmachine".into());
        Some(Self {
            contract,
            query: super::super::join_exec_command(&words),
        })
    }

    pub(in crate::hook) fn query(&self) -> &str {
        &self.query
    }

    pub(in crate::hook) fn resolve(
        &self,
        stdout: &[u8],
    ) -> anyhow::Result<Option<NativeOutputContract>> {
        anyhow::ensure!(
            stdout.len() <= 256 && stdout.ends_with(b"\n"),
            "incomplete or oversized native compiler target response"
        );
        let target = std::str::from_utf8(&stdout[..stdout.len() - 1])?;
        anyhow::ensure!(
            !target.is_empty()
                && target
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
                && target.split('-').all(|component| !component.is_empty())
                && target.split('-').count() >= 3,
            "invalid native compiler target response"
        );
        // Other targets retain their existing output selection. In particular,
        // a Darwin target may create a dSYM directory and a Windows target may
        // create import libraries; neither is an ELF-only output contract.
        // Linux must name the OS, not merely the vendor: Clang accepts targets
        // such as x86_64-linux-darwin and produces Mach-O for them. Admit the
        // ordinary vendor-qualified form and GCC's vendorless Linux/ABI form;
        // unknown ABI/object-format suffixes retain the previous selection.
        let linux_abi = |abi: &str| {
            matches!(
                abi,
                "gnu"
                    | "gnueabi"
                    | "gnueabihf"
                    | "gnuabi64"
                    | "gnuabin32"
                    | "gnux32"
                    | "gnuspe"
                    | "musl"
                    | "musleabi"
                    | "musleabihf"
                    | "muslabi64"
                    | "muslabin32"
                    | "muslx32"
                    | "uclibc"
                    | "uclibceabi"
                    | "uclibceabihf"
                    | "android"
                    | "androideabi"
            )
        };
        let components: Vec<_> = target.split('-').collect();
        let linux = match components.as_slice() {
            [_, "linux", abi] | [_, _, "linux", abi] => linux_abi(abi),
            [_, _, "linux"] => true,
            _ => false,
        };
        Ok(linux.then(|| self.contract.clone()))
    }
}

fn go_output_contract(command: &str) -> Option<NativeOutputContract> {
    NativeOutputContract::from_paths([go_build::invocation(command)?.output?.path])
}

/// Skip only wrappers whose argv and working directory are unchanged. Do not
/// search arbitrary option values for a compiler name. env -C/-S, shells and
/// unknown wrapper options require a different execution/root contract.
pub(super) fn compiler_arguments(command: &str, compilers: &[&str]) -> Option<Vec<String>> {
    let words = literal_words(command)?;
    let assignment = |word: &str| {
        word.split_once('=')
            .is_some_and(|(key, _)| rch_common::ssh_utils::is_valid_env_key(key))
    };
    let mut index = 0;
    loop {
        while words.get(index).is_some_and(|word| assignment(word)) {
            let key = words[index].split_once('=')?.0;
            if matches!(key, "DEPENDENCIES_OUTPUT" | "SUNPRO_DEPENDENCIES") {
                return None;
            }
            index += 1;
        }
        let executable = Path::new(words.get(index)?).file_name()?.to_str()?;
        let executable = executable.strip_suffix(".exe").unwrap_or(executable);
        if compilers.iter().any(|compiler| {
            executable == *compiler
                || executable
                    .strip_prefix(*compiler)
                    .and_then(|suffix| suffix.strip_prefix('-'))
                    .is_some_and(|version| {
                        !version.is_empty()
                            && version
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || byte == b'.')
                    })
        }) {
            return Some(words[index + 1..].to_vec());
        }
        match executable {
            "env" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    match word.as_str() {
                        "--" => {
                            index += 1;
                            break;
                        }
                        "-i" | "--ignore-environment" => index += 1,
                        "-u" | "--unset" => {
                            words.get(index + 1)?;
                            index += 2;
                        }
                        _ if word.starts_with("--unset=")
                            || word.starts_with("-u") && word.len() > 2 =>
                        {
                            index += 1
                        }
                        _ if word.starts_with('-') => return None,
                        _ => break,
                    }
                }
            }
            "rustup" => {
                if words.get(index + 1)?.as_str() != "run" {
                    return None;
                }
                index += 2;
                if words.get(index).is_some_and(|word| word == "--install") {
                    index += 1;
                }
                if words.get(index).is_some_and(|word| word == "--") {
                    index += 1;
                }
                let channel = words.get(index)?;
                if channel.is_empty() || channel.starts_with('-') {
                    return None;
                }
                index += 1;
            }
            "time" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    match word.as_str() {
                        "--" => {
                            index += 1;
                            break;
                        }
                        "-f" | "--format" => {
                            words.get(index + 1)?;
                            index += 2;
                        }
                        "-p" | "--portability" | "-v" | "--verbose" | "-q" | "--quiet" => {
                            index += 1;
                        }
                        _ if word.starts_with("--format=")
                            || word.starts_with("-f") && word.len() > 2 =>
                        {
                            index += 1
                        }
                        // time -o has its own file output; do not mistake that
                        // path for the compiler's output or drop its contract.
                        _ if word.starts_with('-') => return None,
                        _ => break,
                    }
                }
            }
            "ccache" | "sccache" => index += 1,
            _ => return None,
        }
    }
}

/// A literal filename, not a caller-controlled rsync filter. Bracket quoting
/// also forces rsync's wildcard parser for literal backslashes. Protect a
/// leading '-' from the pipeline's special '- ' exclusion-rule convention.
pub(super) fn literal_file_pattern(path: &str) -> Option<String> {
    if path.is_empty() || path.ends_with('/') || path.chars().any(char::is_control) {
        return None;
    }
    let mut components = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(name) => components.push(name.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if components.is_empty() {
        return None;
    }
    let normalized = components.join("/");
    let mut pattern = String::new();
    for (index, ch) in normalized.chars().enumerate() {
        match ch {
            '*' => pattern.push_str("[*]"),
            '?' => pattern.push_str("[?]"),
            '[' => pattern.push_str("[[]"),
            ']' => pattern.push_str("[]]"),
            '\\' => pattern.push_str(r"[\\]"),
            '-' if index == 0 => pattern.push_str("[-]"),
            _ => pattern.push(ch),
        }
    }
    Some(pattern)
}

fn rustc_value_option(option: &str) -> bool {
    matches!(
        option,
        "--out-dir"
            | "--crate-name"
            | "--crate-type"
            | "--edition"
            | "--target"
            | "--extern"
            | "--cfg"
            | "--check-cfg"
            | "--sysroot"
            | "--error-format"
            | "--json"
            | "--color"
            | "--cap-lints"
            | "--diagnostic-width"
            | "--remap-path-prefix"
            | "--remap-path-scope"
            | "--codegen"
            | "--allow"
            | "--warn"
            | "--force-warn"
            | "--deny"
            | "--forbid"
            | "-A"
            | "-W"
            | "-D"
            | "-F"
            | "-L"
            | "-l"
    )
}

/// Raw linker/LLVM options and split-debug/temporary-output switches can add
/// files or even override the linker destination. Debug information needs a
/// known Linux target. Packed split debug outputs are resolved by the worker
/// compiler; unpacked codegen-unit sidecars retain the legacy policy.
fn named_output_codegen(value: &str) -> bool {
    let key = value.split_once('=').map_or(value, |(key, _)| key);
    matches!(
        key,
        "opt-level"
            | "target-cpu"
            | "target-feature"
            | "panic"
            | "overflow-checks"
            | "debug-assertions"
            | "embed-bitcode"
            | "lto"
            | "prefer-dynamic"
            | "relocation-model"
            | "code-model"
            | "no-redzone"
            | "force-frame-pointers"
            | "metadata"
            | "extra-filename"
            | "strip"
            | "symbol-mangling-version"
    ) || rustc_debuginfo(value).is_some()
        || matches!(
            value,
            "split-debuginfo=off"
                | "split-debuginfo=packed"
                | "split-debuginfo=unpacked"
                | "codegen-units=1"
        )
}

/// Nonzero debug levels need an identified Linux target: Darwin's default
/// packed debug information can create a separate dSYM directory. Linux's
/// default and explicit split-debuginfo=off embed it in the ordinary outputs.
fn rustc_debuginfo(value: &str) -> Option<bool> {
    match value.strip_prefix("debuginfo=")? {
        "0" | "none" => Some(false),
        "1" | "2" | "limited" | "full" | "line-directives-only" | "line-tables-only" => Some(true),
        _ => None,
    }
}

fn rustc_linux_target(target: &str) -> bool {
    matches!(
        target,
        "aarch64-unknown-linux-gnu"
            | "aarch64-unknown-linux-musl"
            | "armv7-unknown-linux-gnueabi"
            | "armv7-unknown-linux-gnueabihf"
            | "armv7-unknown-linux-musleabi"
            | "armv7-unknown-linux-musleabihf"
            | "i686-unknown-linux-gnu"
            | "i686-unknown-linux-musl"
            | "loongarch64-unknown-linux-gnu"
            | "loongarch64-unknown-linux-musl"
            | "powerpc64le-unknown-linux-gnu"
            | "powerpc64le-unknown-linux-musl"
            | "riscv64gc-unknown-linux-gnu"
            | "riscv64gc-unknown-linux-musl"
            | "s390x-unknown-linux-gnu"
            | "s390x-unknown-linux-musl"
            | "x86_64-unknown-linux-gnu"
            | "x86_64-unknown-linux-gnux32"
            | "x86_64-unknown-linux-musl"
    )
}

fn add_emissions(value: &str, emits: &mut BTreeMap<String, Option<String>>) -> Option<()> {
    for item in value.split(',') {
        let (kind, path) = match item.split_once('=') {
            Some((kind, path)) if !path.is_empty() => (kind, Some(path.to_owned())),
            Some(_) => return None,
            None => (item, None),
        };
        if !matches!(
            kind,
            "asm" | "dep-info" | "link" | "llvm-bc" | "llvm-ir" | "metadata" | "mir" | "obj"
        ) {
            return None;
        }
        // rustc's OutputTypes map retains the last value for a repeated kind.
        emits.insert(kind.to_owned(), path);
    }
    Some(())
}

struct RustcOutputSelection {
    output: Option<String>,
    output_dir: Option<String>,
    emissions: BTreeMap<String, Option<String>>,
    explicit_crate_name: Option<String>,
    extra_filename: String,
    explicit_target: Option<String>,
    debug_info: bool,
    packed_debug_info: bool,
    query_arguments: Vec<String>,
}

impl RustcOutputSelection {
    /// These built-in GNU/musl Linux targets have the same output-file
    /// contract as a native POSIX invocation. Their actual crate filenames
    /// still come from the selected compiler, including crate attributes and
    /// extra-filename settings. Built-in names take precedence over custom
    /// specifications in RUST_TARGET_PATH.
    ///
    /// Keep exact target names: a Linux-looking custom JSON specification can
    /// select a different linker or emit import-library sidecars. Windows,
    /// other platforms and unknown targets retain their previous policy.
    fn supported_output_target(&self) -> bool {
        self.explicit_target
            .as_deref()
            .is_none_or(rustc_linux_target)
    }

    fn needs_debug_host_query(&self) -> bool {
        self.debug_info && self.explicit_target.is_none()
    }

    fn needs_packed_debug_link_query(&self) -> bool {
        self.packed_debug_info && self.emissions.contains_key("link")
    }

    fn explicit_paths(&self) -> Option<Vec<String>> {
        let unnamed = self
            .emissions
            .values()
            .filter(|path| path.is_none())
            .count();
        if unnamed > 1 || unnamed == 1 && self.output.is_none() {
            return None;
        }
        let mut paths = Vec::new();
        for path in self.emissions.values() {
            let path = path.as_ref().or(self.output.as_ref())?;
            if path != "-" {
                literal_file_pattern(path)?;
                paths.push(path.clone());
            }
        }
        Some(paths)
    }
}

/// The worker compiler, not the source filename, selects implicit Rust outputs.
/// A crate-name/type attribute, target specification or extra-filename setting
/// can all change those names. Resolve them after source synchronization using
/// a read-only query of the very compiler/toolchain selected for the build.
/// The result becomes the existing durable native-output contract before any
/// compiler execution; ordinary collection and detached recovery share it.
pub(in crate::hook) struct RustcOutputDiscovery {
    selection: RustcOutputSelection,
    query: String,
}

impl RustcOutputDiscovery {
    pub(in crate::hook) fn for_command(command: &str) -> Option<Self> {
        let selection = rustc_output_selection(command)?;
        let explicit_paths = selection.explicit_paths();
        if !selection.supported_output_target()
            || explicit_paths.is_some()
                && !selection.needs_debug_host_query()
                && !selection.needs_packed_debug_link_query()
        {
            // Named paths have their own contract. Other targets can add
            // import libraries and linker sidecars absent from this query;
            // a POSIX worker alone does not prove the target's output layout.
            return None;
        }
        if explicit_paths.as_ref().is_some_and(Vec::is_empty) {
            return None;
        }
        if explicit_paths.is_some() && !selection.needs_packed_debug_link_query() {
            // Fully named debug outputs still need a target witness. No
            // source, output or emission option is needed to learn the exact
            // selected compiler's native target, so this query cannot emit
            // caller-requested dep-info or create output directories.
            let args = compiler_arguments(command, &["rustc"])?;
            let mut words = literal_words(command)?;
            let compiler = words.len().checked_sub(args.len() + 1)?;
            words.truncate(compiler + 1);
            if let Some(channel) = args.first().filter(|arg| arg.starts_with('+')) {
                words.push(channel.clone());
            }
            words.push("--print=host-tuple".into());
            return Some(Self {
                selection,
                query: super::super::join_exec_command(&words),
            });
        }
        // Fully named packed link outputs still need the compiler's selected
        // crate kinds: a user-chosen .rlib filename can contain an executable,
        // and crate-type attributes can select archives or shared libraries.
        // Strip -o in this case so --print reports unambiguous default names.
        let adapted_output = explicit_paths
            .is_none()
            .then_some(selection.output.as_ref())
            .flatten();
        if let Some(output) = adapted_output {
            // Two unnamed emissions make rustc adapt -o rather than use it
            // literally. Keep the compiler's own linked-filename decision,
            // and derive only its documented non-link extension mapping.
            if output == "-"
                || selection
                    .emissions
                    .values()
                    .filter(|path| path.is_none())
                    .count()
                    < 2
            {
                return None;
            }
            literal_file_pattern(output)?;
            // Unlike object/dep-info output, metadata uses a crate-name
            // attribute when present, otherwise the adapted -o stem. The
            // crate-name query does not reveal whether that attribute was
            // present. Only an explicit --crate-name removes the ambiguity;
            // a KIND=PATH metadata destination needs no such inference.
            if selection.emissions.get("metadata") == Some(&None)
                && selection.explicit_crate_name.is_none()
            {
                return None;
            }
        } else if explicit_paths.is_none()
            && let Some(directory) = &selection.output_dir
            && (directory.is_empty()
                || directory.chars().any(char::is_control)
                || !Path::new(directory)
                    .components()
                    .all(|part| matches!(part, Component::Normal(_) | Component::CurDir)))
        {
            return None;
        }
        let args = compiler_arguments(command, &["rustc"])?;
        let mut words = literal_words(command)?;
        let compiler = words.len().checked_sub(args.len() + 1)?;
        words.truncate(compiler + 1);
        words.extend(selection.query_arguments.iter().cloned());
        // A +toolchain selector belongs immediately after the rustup proxy.
        // Insert before ordinary args, including a possible `--` separator.
        let options =
            compiler + 1 + usize::from(args.first().is_some_and(|arg| arg.starts_with('+')));
        let mut query_options = vec!["--print=file-names".into(), "--print=crate-name".into()];
        if let Some(output) = adapted_output {
            // Preserve -o adaptation without the caller's dep-info request:
            // --print may still write dep-info, whereas these two emissions
            // stop before codegen and never create output files/directories.
            query_options.extend(["--emit=link,metadata".into(), "-o".into(), output.clone()]);
        } else {
            query_options.push("--emit=link".into());
        }
        if selection.needs_debug_host_query() {
            // rustc prints requests in argument order: keep the native target
            // after filenames and crate name in this bounded read-only reply.
            query_options.push("--print=host-tuple".into());
        }
        words.splice(options..options, query_options);
        Some(Self {
            selection,
            query: super::super::join_exec_command(&words),
        })
    }

    pub(in crate::hook) fn query(&self) -> &str {
        &self.query
    }

    pub(in crate::hook) fn resolve(&self, stdout: &[u8]) -> anyhow::Result<NativeOutputContract> {
        use anyhow::Context;
        anyhow::ensure!(
            stdout.len() <= 8192 && stdout.ends_with(b"\n"),
            "incomplete or oversized rustc output-name response"
        );
        let text = std::str::from_utf8(stdout).context("non-UTF-8 rustc output names")?;
        let mut names: Vec<_> = text.strip_suffix('\n').unwrap().split('\n').collect();
        if self.selection.needs_debug_host_query() {
            let host = names.pop().context("missing rustc native target")?;
            anyhow::ensure!(
                rustc_linux_target(host),
                "rustc debug outputs require a supported Linux native target: {host}"
            );
            if !self.selection.needs_packed_debug_link_query()
                && let Some(paths) = self.selection.explicit_paths()
            {
                anyhow::ensure!(names.is_empty(), "unexpected rustc native target response");
                return NativeOutputContract::from_paths(paths)
                    .context("rustc debug outputs escape the project or are empty");
            }
        }
        anyhow::ensure!(
            (2..=32).contains(&names.len())
                && names.iter().all(|name| {
                    !name.is_empty()
                        && !name.chars().any(char::is_control)
                        && Path::new(name).components().count() == 1
                        && matches!(
                            Path::new(name).components().next(),
                            Some(Component::Normal(_))
                        )
                }),
            "invalid rustc output-name response"
        );
        let crate_name = names.pop().unwrap();
        // Query output is a filename, not a directory path. rustc's print
        // mode omits placement. Adapted -o uses its own parent and ignores
        // --out-dir; otherwise apply --out-dir once. KIND=PATH ignores both.
        let explicit_paths = self.selection.explicit_paths();
        let adapted_output = explicit_paths
            .is_none()
            .then_some(self.selection.output.as_deref())
            .flatten()
            .map(Path::new);
        let directory = adapted_output
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new(self.selection.output_dir.as_deref().unwrap_or(".")));
        let ordinary_stem = match adapted_output {
            Some(output) => output
                .file_stem()
                .and_then(|stem| stem.to_str())
                .context("rustc adapted output has no valid filename stem")?,
            None => crate_name,
        };
        // These exact default filenames identify supported Linux crate kinds
        // using the compiler's own crate-name/type decision, including source
        // attributes and --test. Do not classify a custom -o by its extension.
        // Refuse ambiguous adapted names and unknown layouts instead of
        // claiming a required sidecar that the compiler may never produce.
        let packed_link_names = if self.selection.needs_packed_debug_link_query() {
            let executable =
                PathBuf::from(format!("{ordinary_stem}{}", self.selection.extra_filename))
                    .with_extension("");
            let library_stem = format!("lib{crate_name}{}", self.selection.extra_filename);
            let dynamic = format!("{library_stem}.so");
            let rlib = format!("{library_stem}.rlib");
            let staticlib = format!("{library_stem}.a");
            let mut packed = BTreeSet::new();
            for name in &names {
                let kinds = [
                    Path::new(name) == executable,
                    *name == dynamic,
                    *name == rlib,
                    *name == staticlib,
                ];
                anyhow::ensure!(
                    kinds.iter().filter(|matched| **matched).count() == 1,
                    "ambiguous or unsupported rustc packed-debug output: {name}"
                );
                if kinds[0] || kinds[1] {
                    packed.insert(*name);
                }
            }
            packed
        } else {
            BTreeSet::new()
        };
        if let Some(mut paths) = explicit_paths {
            if !packed_link_names.is_empty() {
                let link = self
                    .selection
                    .emissions
                    .get("link")
                    .and_then(Option::as_deref)
                    .or(self.selection.output.as_deref())
                    .context("rustc packed link output has no filename")?;
                anyhow::ensure!(link != "-", "rustc packed debug output cannot use stdout");
                paths.push(format!("{link}.dwp"));
            }
            return NativeOutputContract::from_paths(paths)
                .context("rustc debug outputs escape the project or are empty");
        }
        let mut paths = Vec::new();
        for (kind, path) in &self.selection.emissions {
            if let Some(path) = path {
                if path != "-" {
                    paths.push(path.clone());
                }
                if kind == "link" && !packed_link_names.is_empty() {
                    anyhow::ensure!(path != "-", "rustc packed debug output cannot use stdout");
                    paths.push(format!("{path}.dwp"));
                }
            } else if kind == "link" {
                for name in &names {
                    paths.push(directory.join(name).to_string_lossy().into_owned());
                    if packed_link_names.contains(name) {
                        paths.push(
                            directory
                                .join(format!("{name}.dwp"))
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
            } else {
                let suffix = match kind.as_str() {
                    "asm" => "s",
                    "dep-info" => "d",
                    "llvm-bc" => "bc",
                    "llvm-ir" => "ll",
                    "metadata" => "rmeta",
                    "mir" => "mir",
                    "obj" => "o",
                    _ => anyhow::bail!("unsupported rustc emission {kind}"),
                };
                let name = if kind == "metadata" {
                    PathBuf::from(format!(
                        "lib{crate_name}{}.rmeta",
                        self.selection.extra_filename
                    ))
                } else {
                    // OutputFilenames::with_directory_and_extension uses
                    // set_extension, including dots inside -o or its extra
                    // suffix; appending another suffix would select stale
                    // files for names such as -o app.stage.bin.
                    PathBuf::from(format!("{ordinary_stem}{}", self.selection.extra_filename))
                        .with_extension(suffix)
                };
                paths.push(directory.join(name).to_string_lossy().into_owned());
            }
        }
        NativeOutputContract::from_paths(paths)
            .context("rustc outputs escape the project or are empty")
    }
}

/// Resolve named primary rustc emissions. KIND=PATH outranks -o; rustc adapts
/// -o into inferred filenames only when MORE THAN ONE emission is unnamed.
/// Those adapted names are resolved by RustcOutputDiscovery, never by copying
/// a stale file at the original -o.
/// No crate/source/target naming guesses or recursive --out-dir includes occur.
/// `Some([])` is an explicitly stdout-only invocation, not an unknown layout.
pub(super) fn rustc_patterns(command: &str) -> Option<Vec<String>> {
    let selection = rustc_output_selection(command)?;
    if selection.debug_info
        && (selection.needs_debug_host_query() || !selection.supported_output_target())
        || selection.needs_packed_debug_link_query()
    {
        return None;
    }
    let paths = selection.explicit_paths()?;
    paths
        .iter()
        .map(|path| literal_file_pattern(path))
        .collect::<Option<BTreeSet<_>>>()
        .map(|patterns| patterns.into_iter().collect())
}

fn rustc_output_selection(command: &str) -> Option<RustcOutputSelection> {
    let args = compiler_arguments(command, &["rustc"])?;
    // Response-file expansion precedes ordinary option parsing, including --.
    if args.iter().any(|arg| arg.starts_with('@')) {
        return None;
    }
    let mut iter = args.iter().peekable();
    let mut query_arguments = Vec::new();
    if iter.peek().is_some_and(|arg| arg.starts_with('+')) {
        query_arguments.push(iter.next()?.clone());
    }
    let mut output: Option<String> = None;
    let mut output_dir: Option<String> = None;
    let mut explicit_crate_name: Option<String> = None;
    let mut extra_filename = String::new();
    let mut explicit_target = None;
    let mut debug_info = false;
    let mut split_debuginfo = None;
    let mut emits = BTreeMap::new();
    let mut sources = 0;
    while let Some(arg) = iter.next() {
        let start = args.len() - iter.len() - 1;
        if arg == "--" {
            query_arguments.extend_from_slice(&args[start..]);
            sources += iter.count();
            break;
        }
        // --print does not suppress dep-info emission: retaining the caller's
        // --emit flags can create files before execution is durably started.
        // Strip output destinations and emission requests as parsed options,
        // never by rescanning an opaque argument such as a --cfg value.
        let output_option = arg.starts_with("-o")
            || arg == "--emit"
            || arg.starts_with("--emit=")
            || arg == "--out-dir"
            || arg.starts_with("--out-dir=");
        if arg == "-o" {
            if output.replace(iter.next()?.to_string()).is_some() {
                return None;
            }
        } else if let Some(path) = arg.strip_prefix("-o") {
            if output.replace(path.to_owned()).is_some() {
                return None;
            }
        } else if arg == "--emit" {
            add_emissions(iter.next()?, &mut emits)?;
        } else if let Some(value) = arg.strip_prefix("--emit=") {
            add_emissions(value, &mut emits)?;
        } else if arg == "--out-dir" {
            if output_dir.replace(iter.next()?.to_string()).is_some() {
                return None;
            }
        } else if let Some(value) = arg.strip_prefix("--out-dir=") {
            if output_dir.replace(value.to_owned()).is_some() {
                return None;
            }
        } else if arg == "--crate-name" {
            if explicit_crate_name
                .replace(iter.next()?.to_owned())
                .is_some()
            {
                return None;
            }
        } else if let Some(value) = arg.strip_prefix("--crate-name=") {
            if explicit_crate_name.replace(value.to_owned()).is_some() {
                return None;
            }
        } else if arg == "--target" {
            let target = iter.next()?;
            if target.is_empty() || explicit_target.replace(target.to_owned()).is_some() {
                return None;
            }
        } else if let Some(target) = arg.strip_prefix("--target=") {
            if target.is_empty() || explicit_target.replace(target.to_owned()).is_some() {
                return None;
            }
        } else if arg == "-g" {
            debug_info = true;
        } else if arg == "-C" || arg == "--codegen" {
            let value = iter.next()?;
            if !named_output_codegen(value) {
                return None;
            }
            if let Some(value) = value.strip_prefix("extra-filename=") {
                extra_filename = value.to_owned();
            }
            if let Some(enabled) = rustc_debuginfo(value) {
                debug_info = enabled;
            }
            if let Some(mode) = value.strip_prefix("split-debuginfo=") {
                split_debuginfo = Some(mode);
            }
        } else if let Some(value) = arg
            .strip_prefix("-C")
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            if !named_output_codegen(value) {
                return None;
            }
            if let Some(value) = value.strip_prefix("extra-filename=") {
                extra_filename = value.to_owned();
            }
            if let Some(enabled) = rustc_debuginfo(value) {
                debug_info = enabled;
            }
            if let Some(mode) = value.strip_prefix("split-debuginfo=") {
                split_debuginfo = Some(mode);
            }
        } else if rustc_value_option(arg) {
            iter.next()?;
        } else if arg
            .split_once('=')
            .is_some_and(|(key, _)| rustc_value_option(key))
            || ["-A", "-W", "-D", "-F", "-L", "-l"]
                .iter()
                .any(|prefix| arg.starts_with(*prefix) && arg.len() > prefix.len())
            || matches!(arg.as_str(), "-O" | "--test" | "-v" | "--verbose")
        {
            // Opaque option values are never rescanned for output flags.
        } else if arg.starts_with('-') || arg.starts_with('@') || arg.is_empty() {
            return None;
        } else {
            sources += 1;
        }
        if !output_option {
            query_arguments.extend_from_slice(&args[start..args.len() - iter.len()]);
        }
    }
    if sources != 1 || split_debuginfo == Some("unpacked") {
        return None;
    }
    if emits.is_empty() {
        emits.insert("link".to_owned(), None);
    }
    Some(RustcOutputSelection {
        output,
        output_dir,
        emissions: emits,
        explicit_crate_name,
        extra_filename,
        explicit_target,
        debug_info,
        packed_debug_info: debug_info && split_debuginfo == Some("packed"),
        query_arguments,
    })
}

fn c_value_option(option: &str) -> bool {
    matches!(
        option,
        "-I" | "-L"
            | "-l"
            | "-D"
            | "-U"
            | "-x"
            | "-B"
            | "-isystem"
            | "-iquote"
            | "-idirafter"
            | "-include"
            | "-imacros"
            | "-isysroot"
            | "--sysroot"
            | "-target"
            | "--target"
            | "-arch"
            | "-MT"
            | "-MQ"
            | "-std"
    )
}

fn c_plain_option(option: &str) -> bool {
    matches!(
        option,
        "-c" | "-S"
            | "-shared"
            | "-static"
            | "-pie"
            | "-pthread"
            | "-pipe"
            | "-pedantic"
            | "-pedantic-errors"
            | "-ansi"
            | "-nostdinc"
            | "-nostdinc++"
            | "-nostdlib"
            | "-nodefaultlibs"
            | "-nostartfiles"
            | "-fPIC"
            | "-fpic"
            | "-fPIE"
            | "-fpie"
            | "-fno-exceptions"
            | "-fexceptions"
            | "-fno-rtti"
            | "-frtti"
            | "-fomit-frame-pointer"
            | "-fno-omit-frame-pointer"
            | "-fno-strict-aliasing"
            | "-fstrict-aliasing"
            | "-ffunction-sections"
            | "-fdata-sections"
            | "-m32"
            | "-m64"
            | "-O"
            | "-O0"
            | "-O1"
            | "-O2"
            | "-O3"
            | "-Os"
            | "-Oz"
            | "-Og"
            | "-Ofast"
            | "-emit-llvm"
            | "-MP"
    ) || option.starts_with("-W")
        && !option.starts_with("-Wl,")
        && !option.starts_with("-Wa,")
        && !option.starts_with("-Wp,")
        || [
            "-std=",
            "--std=",
            "-march=",
            "-mtune=",
            "-mcpu=",
            "-mabi=",
            "-fvisibility=",
        ]
        .iter()
        .any(|prefix| option.starts_with(*prefix))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeDebugLevel {
    Off,
    Lines,
    Full,
}

/// These options change embedded debug information, not output filenames.
/// Keep an exact grammar: -gmodules, split DWARF, compiler dumps, and other
/// side-effecting options must never become ordinary flags by prefix matching.
fn c_debug_level(option: &str, clang: bool) -> Option<NativeDebugLevel> {
    match option {
        "-g0" | "-ggdb0" => Some(NativeDebugLevel::Off),
        "-g1" | "-ggdb1" => Some(NativeDebugLevel::Lines),
        "-g" | "-g2" | "-g3" | "-ggdb" | "-ggdb2" | "-ggdb3" | "-gdwarf" | "-gdwarf-2"
        | "-gdwarf-3" | "-gdwarf-4" | "-gdwarf-5" => Some(NativeDebugLevel::Full),
        "--debug" if !clang => Some(NativeDebugLevel::Full),
        "-gline-tables-only" | "-gline-directives-only" if clang => Some(NativeDebugLevel::Lines),
        _ => None,
    }
}

/// Native driver outputs and their dependency sidecars. Without -MF,
/// -MD/-MMD derives the depfile from -o for one ordinary C/C++ source, or
/// from each source basename for an implicit object/assembly output.
/// Single-source preprocessing with -E/-o and dependency-only -M/-MM with
/// exactly one of -MF/-o have their own named-file contracts. Mixed modes,
/// multi-input explicit sidecars, language overrides, raw subtool
/// options and response files retain the previous policy.
/// Split DWARF is supported for native Linux object compilation, including its
/// required .dwo sidecar; linking/split-assembly and target overrides decline.
fn c_family_patterns(command: &str, compilers: &[&str], clang: bool) -> Option<Vec<String>> {
    c_family_outputs(command, compilers, clang, NativeOutputPlatform::Unspecified)?
        .patterns()
        .ok()
}

fn c_family_outputs(
    command: &str,
    compilers: &[&str],
    clang: bool,
    platform: NativeOutputPlatform,
) -> Option<NativeOutputContract> {
    let posix_defaults = platform != NativeOutputPlatform::Unspecified;
    let args = compiler_arguments(command, compilers)?;
    if args.iter().any(|arg| arg.starts_with('@')) {
        return None;
    }
    let mut iter = args.iter();
    let mut output: Option<String> = None;
    let mut depfile: Option<String> = None;
    let mut database: Option<String> = None;
    let mut dependencies = false;
    let mut preprocess_only = false;
    let mut dependency_only = false;
    let mut strip_line_markers = false;
    let mut missing_headers = false;
    let mut sources = Vec::new();
    let mut language_override = false;
    let mut target_override = false;
    let mut compile_only = false;
    let mut assembly_only = false;
    let mut llvm_emission = false;
    let mut debug_level = NativeDebugLevel::Off;
    let mut debug_option_seen = false;
    let mut split_dwarf = false;
    let mut coverage_notes = false;
    let mut profile_arcs = false;
    while let Some(arg) = iter.next() {
        if arg == "--" {
            for input in iter {
                sources.push(input.as_str());
            }
            break;
        }
        // These Clang options overlap the spelling of joined -o. They can
        // rewrite source or change compiler output semantics, so do not parse
        // them as requests for files named bjc..., bject..., or penmp....
        if arg.starts_with("-objc") || arg.starts_with("-object") || arg.starts_with("-openmp") {
            return None;
        }
        if arg == "-o" || arg == "--output" {
            if output.replace(iter.next()?.to_string()).is_some() {
                return None;
            }
        } else if let Some(path) = arg
            .strip_prefix("--output=")
            .or_else(|| arg.strip_prefix("-o"))
        {
            if output.replace(path.to_owned()).is_some() {
                return None;
            }
        } else if arg == "-MF" {
            if depfile.replace(iter.next()?.to_string()).is_some() {
                return None;
            }
        } else if let Some(path) = arg.strip_prefix("-MF") {
            if depfile.replace(path.to_owned()).is_some() {
                return None;
            }
        } else if arg == "-MJ" && clang {
            if database.replace(iter.next()?.to_string()).is_some() {
                return None;
            }
        } else if clang && arg.starts_with("-MJ") {
            if database.replace(arg[3..].to_owned()).is_some() {
                return None;
            }
        } else if arg == "-E" {
            preprocess_only = true;
        } else if matches!(arg.as_str(), "-M" | "-MM") {
            dependency_only = true;
        } else if arg == "-P" {
            strip_line_markers = true;
        } else if arg == "-MG" {
            missing_headers = true;
        } else if matches!(arg.as_str(), "-MD" | "-MMD") {
            dependencies = true;
        } else if arg == "-c" {
            compile_only = true;
        } else if arg == "-S" {
            assembly_only = true;
        } else if arg == "-emit-llvm" {
            llvm_emission = true;
        } else if let Some(level) = c_debug_level(arg, clang) {
            debug_level = level;
            debug_option_seen = true;
        } else if arg == "-gsplit-dwarf" || clang && arg == "-gsplit-dwarf=split" {
            split_dwarf = true;
        } else if arg == "-gno-split-dwarf" {
            split_dwarf = false;
        } else if matches!(arg.as_str(), "--coverage" | "-ftest-coverage") {
            coverage_notes = true;
        } else if arg == "-fprofile-arcs" {
            profile_arcs = true;
        } else if c_value_option(arg) {
            language_override |= arg == "-x";
            target_override |= matches!(arg.as_str(), "-target" | "--target" | "-arch");
            iter.next()?;
        } else if c_plain_option(arg)
            || ["-I", "-L", "-l", "-D", "-U", "-B", "-MT", "-MQ"]
                .iter()
                .any(|prefix| arg.starts_with(*prefix) && arg.len() > prefix.len())
            || arg
                .split_once('=')
                .is_some_and(|(key, _)| c_value_option(key))
        {
            // A flag's operand is opaque even when it looks like -o or -MF.
            language_override |= arg.starts_with("-x=");
            target_override |= arg.starts_with("-target=")
                || arg.starts_with("--target=")
                || arg.starts_with("-arch=")
                || arg.starts_with("-march=")
                || arg.starts_with("-mtune=")
                || arg.starts_with("-mcpu=")
                || arg.starts_with("-mabi=")
                || matches!(arg.as_str(), "-m32" | "-m64");
        } else if arg.starts_with('-') || arg.starts_with('@') || arg.is_empty() {
            return None;
        } else {
            sources.push(arg.as_str());
        }
    }
    let inputs = sources.len();
    if debug_level != NativeDebugLevel::Off
        && (target_override
            || !compile_only && !assembly_only && platform != NativeOutputPlatform::Linux)
    {
        // A Darwin link can produce a dSYM directory. A declared Linux host
        // does not authorize guessing the outputs of a cross-target driver.
        return None;
    }
    let ordinary_source = |source: &str| {
        Path::new(source)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext,
                    "c" | "C" | "cc" | "cp" | "cpp" | "CPP" | "cxx" | "c++" | "m" | "M" | "mm"
                )
            })
    };
    // gcov reads .gcno at analysis time. The .gcda counts are created later
    // when the resulting executable runs, so they are never compiler outputs.
    // Limit filename inference to ordinary native object compilation. In
    // particular, a driver doing a compile-and-link uses different names.
    if profile_arcs && !coverage_notes {
        return None;
    }
    if preprocess_only || dependency_only {
        // These modes promise one named text file. Combining -E with
        // -MD/-MMD can produce additional files, so keep that grammar
        // outside this single-output contract.
        let [source] = sources.as_slice() else {
            return None;
        };
        if !ordinary_source(source)
            || compile_only
            || assembly_only
            || dependencies
            || database.is_some()
            || language_override
            || target_override
            || llvm_emission
            || split_dwarf
            || coverage_notes
            || debug_level != NativeDebugLevel::Off
        {
            return None;
        }
        let path = if dependency_only {
            // -M/-MM implies -E. Either flag can name its output, but using
            // both has driver-specific extra-file effects (GCC creates an
            // empty -o file beside the -MF depfile; Clang does not).
            if output.is_some() && depfile.is_some() {
                return None;
            }
            depfile.or(output)?
        } else {
            if depfile.is_some() || missing_headers {
                return None;
            }
            output?
        };
        // '-' is stdout in these modes; './-' is a literal filename. Do not
        // turn a stdout-only invocation into an empty required-file contract.
        if path == "-" {
            return None;
        }
        return NativeOutputContract::from_paths([path]);
    }
    // New preprocessor options must not broaden ordinary compilation/linking.
    if strip_line_markers || missing_headers {
        return None;
    }
    if (split_dwarf || coverage_notes)
        && (platform != NativeOutputPlatform::Linux
            || !compile_only
            || assembly_only
            || llvm_emission
            || language_override
            || target_override
            || inputs == 0
            || !sources.iter().all(|source| ordinary_source(source))
            // Clang's level-zero/location-only modes can suppress fission, unlike
            // GCC (which still creates a .dwo). Admit only an explicit full
            // debug level until that distinct output grammar is modeled.
            || split_dwarf
                && clang
                && (!debug_option_seen || debug_level != NativeDebugLevel::Full))
    {
        return None;
    }
    // A renamed dependency file or Clang compilation database fragment must
    // not alias the object or its coverage notes (including through "./").
    let expected_coverage_files = inputs * (2 + usize::from(split_dwarf))
        + if dependencies && depfile.is_none() {
            inputs
        } else {
            usize::from(depfile.as_deref().is_some_and(|name| name != "-"))
        }
        + usize::from(database.as_deref().is_some_and(|name| name != "-"));
    let finish = |paths: BTreeSet<String>| {
        let contract = NativeOutputContract::from_paths(paths)?;
        (!coverage_notes || contract.required_files.len() == expected_coverage_files)
            .then_some(contract)
    };

    if output.is_none() {
        if !posix_defaults
            || inputs == 0
            || language_override
            || target_override
            || llvm_emission
            || compile_only && assembly_only
            || !dependencies && depfile.is_some()
            || inputs != 1 && (depfile.is_some() || database.is_some())
        {
            return None;
        }
        if compile_only || assembly_only {
            let extension = if compile_only { "o" } else { "s" };
            let mut outputs = BTreeSet::new();
            for source in sources {
                if !ordinary_source(source) {
                    return None;
                }
                let name = Path::new(source).file_name()?.to_str()?;
                let (stem, _) = name.rsplit_once('.')?;
                let output = format!("{stem}.{extension}");
                if !outputs.insert(output) {
                    return None;
                }
                if dependencies && depfile.is_none() {
                    outputs.insert(format!("{stem}.d"));
                }
                if split_dwarf {
                    outputs.insert(format!("{stem}.dwo"));
                }
                if coverage_notes {
                    outputs.insert(format!("{stem}.gcno"));
                }
            }
            // One explicitly named sidecar is unambiguous only for one
            // source. '-' means the driver writes that sidecar to stdout;
            // './-' remains a literal file, as with explicit -o contracts.
            for sidecar in [depfile, database].into_iter().flatten() {
                if sidecar != "-" {
                    outputs.insert(sidecar);
                }
            }
            return finish(outputs);
        }
        // Default link depfile naming differs by driver and input count.
        // Do not infer it from the object/assembly basename convention.
        if dependencies || depfile.is_some() || database.is_some() {
            return None;
        }
        if !sources.iter().all(|source| {
            ordinary_source(source)
                || Path::new(source)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| matches!(ext, "o" | "a" | "so" | "dylib"))
        }) {
            return None;
        }
        return NativeOutputContract::from_paths(["a.out".to_owned()]);
    }
    let output = output?;
    // '-' is mode-specific in native drivers (stdout in some modes, a real
    // linker filename in others), unlike rustc's uniform stdout convention.
    if inputs == 0 || output == "-" || !dependencies && depfile.is_some() {
        return None;
    }
    let mut paths = BTreeSet::from([output.clone()]);
    if coverage_notes {
        let path = Path::new(&output);
        let name = path.file_name()?.to_str()?;
        if inputs != 1 || name.starts_with('.') {
            return None;
        }
        paths.insert(path.with_extension("gcno").to_str()?.to_owned());
    }
    if split_dwarf {
        if inputs != 1 {
            return None;
        }
        // GCC auxiliary outputs preserve a leading dot in an extensionless
        // basename ('.hidden' -> '.hidden.dwo'), unlike its depfile spelling.
        // LLVM's dotfile handling is different; keep that uncommon spelling
        // outside the Clang subset until independently qualified.
        let name = Path::new(&output).file_name()?.to_str()?;
        if clang && name.starts_with('.') && !name[1..].contains('.') {
            return None;
        }
        paths.insert(
            Path::new(&output)
                .with_extension("dwo")
                .to_str()?
                .to_owned(),
        );
    }
    if dependencies && depfile.is_none() {
        if inputs != 1 || language_override {
            return None;
        }
        let extension = Path::new(sources[0]).extension()?.to_str()?;
        if !matches!(
            extension,
            "c" | "C" | "cc" | "cp" | "cpp" | "CPP" | "cxx" | "c++" | "m" | "M" | "mm"
        ) {
            return None;
        }
        // The drivers replace the last dot suffix INCLUDING a leading dot:
        // -o products/.hidden yields products/.d, not .hidden.d. Rust's
        // Path::with_extension treats dotfiles differently and is wrong here.
        let (parent, name) = output
            .rsplit_once('/')
            .map_or(("", output.as_str()), |(parent, name)| {
                (&output[..parent.len() + 1], name)
            });
        let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
        depfile = Some(format!("{parent}{stem}.d"));
    }
    if let Some(depfile) = depfile
        && depfile != "-"
    {
        paths.insert(depfile);
    }
    if let Some(database) = database
        && database != "-"
    {
        // Clang -MJ - emits a database fragment on stdout, not a file '-'.
        paths.insert(database);
    }
    finish(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_coverage_selects_only_the_named_report_with_cargo_target_forwarding() {
        use rch_common::CompilationKind;

        let kind = Some(CompilationKind::GoTest);
        let command = "go test -coverprofile='target/coverage [part]*.out' ./...";
        let contract = native_output_contract(kind, command, NativeOutputPlatform::Posix).unwrap();
        assert_eq!(
            contract.required_files,
            BTreeSet::from([PathBuf::from("target/coverage [part]*.out")])
        );
        assert_eq!(
            super::super::artifact_delivery_kind(kind, Some(command)),
            Some(CompilationKind::GoBuild)
        );
        assert_eq!(
            super::super::get_project_artifact_patterns(kind, Some(command), true),
            contract.patterns().unwrap()
        );
        assert!(super::super::get_custom_target_artifact_patterns(kind, Some(command)).is_empty());
        assert!(native_output_contract(kind, command, NativeOutputPlatform::Unspecified).is_none());
    }

    #[test]
    fn go_outputs_are_exact_required_project_files() {
        use rch_common::CompilationKind;
        let kind = Some(CompilationKind::GoBuild);
        for (command, path, pattern) in [
            ("go build -o app main.go", "app", "app"),
            (
                "env GOFLAGS= /usr/bin/time -p go build -o './products/app [dev]*?' .",
                "products/app [dev]*?",
                "products/app [[]dev[]][*][?]",
            ),
            ("go build -o=target/app .", "target/app", "target/app"),
        ] {
            let contract =
                native_output_contract(kind, command, NativeOutputPlatform::Posix).unwrap();
            assert_eq!(
                contract.required_files,
                BTreeSet::from([PathBuf::from(path)])
            );
            assert_eq!(contract.patterns().unwrap(), vec![pattern]);
            assert_eq!(
                super::super::get_artifact_patterns(kind, Some(command)),
                vec![pattern]
            );
            assert_eq!(
                super::super::get_project_artifact_patterns(kind, Some(command), true),
                vec![pattern],
                "forwarded Cargo target must not suppress Go outputs"
            );
            assert!(
                super::super::get_custom_target_artifact_patterns(kind, Some(command)).is_empty()
            );
            assert!(super::super::kind_produces_transferable_artifacts(kind));
            assert!(
                native_output_contract(kind, command, NativeOutputPlatform::Unspecified).is_none()
            );
        }
        for command in [
            "go build .",
            "go build -o app -n .",
            "go build -o app -buildmode=c-shared .",
            "env -C other go build -o app .",
            "time -o timing.txt go build -o app .",
            "sh -c 'go build -o app .'",
        ] {
            assert!(
                native_output_contract(kind, command, NativeOutputPlatform::Posix).is_none(),
                "{command}"
            );
            if command != "go build ." {
                assert!(go_build::invocation(command).is_none(), "{command}");
            }
        }
    }

    #[test]
    fn native_implicit_outputs_are_enumerated_per_source_and_selected_worker() {
        use rch_common::CompilationKind;
        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            for (args, expected) in [
                ("main.c support.o", vec!["a.out"]),
                ("-O2 -c main.c src/helper.cpp", vec!["helper.o", "main.o"]),
                ("-S main.c src/helper.cpp", vec!["helper.s", "main.s"]),
                ("-c 'src/odd[1]*?.c'", vec!["odd[[]1[]][*][?].o"]),
            ] {
                let command = format!("{driver} {args}");
                let contract =
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap();
                assert_eq!(contract.patterns().unwrap(), expected, "{command}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Unspecified)
                        .is_none(),
                    "implicit filenames must not be inferred for another worker platform"
                );
            }
            for args in [
                "-c src/same.c other/same.c",
                "-S -c main.c",
                "-E main.c",
                "-fsyntax-only main.c",
                "-x c main.c",
                "--target=x86_64-pc-windows-gnu main.c",
                "-target x86_64-apple-darwin main.c",
                "-arch arm64 main.c",
                "-m32 main.c",
                "-march=native main.c",
                "-mtune=generic main.c",
                "-mcpu=power9 main.c",
                "-mabi=ms main.c",
                "-emit-llvm -c main.c",
                "-MMD main.c",
                "-MD -MF named.d main.c",
                "-MJ fragment.json main.c",
                "-c objects.o",
                "header.h",
                "@arguments",
                "*.c",
                "-save-temps main.c",
                "-gsplit-dwarf main.c",
                "-Wl,-o,other main.c",
            ] {
                let command = format!("{driver} {args}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .is_none(),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn implicit_native_dependency_contracts_include_each_object_and_sidecar() {
        use rch_common::CompilationKind;

        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            for (arguments, expected) in [
                ("-c -MMD src/main.c", vec!["main.d", "main.o"]),
                ("-S -MD src/main.c", vec!["main.d", "main.s"]),
                (
                    "-c -MD src/first.c src/second.cpp",
                    vec!["first.d", "first.o", "second.d", "second.o"],
                ),
                (
                    "-c -MMD 'src/odd[1]*?.c'",
                    vec!["odd[[]1[]][*][?].d", "odd[[]1[]][*][?].o"],
                ),
                ("-c -MMD src/.hidden.c", vec![".hidden.d", ".hidden.o"]),
                (
                    "-c -MMD src/main.c -MF 'reports/input [dev]*?.d' -MP -MT target-name",
                    vec!["main.o", "reports/input [[]dev[]][*][?].d"],
                ),
                ("-c -MD src/main.c -MF -", vec!["main.o"]),
                ("-S -MMD src/main.c -MF ./-", vec!["[-]", "main.s"]),
            ] {
                let command = format!("{driver} {arguments}");
                let contract =
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap_or_else(|| panic!("missing output contract: {command}"));
                assert_eq!(contract.patterns().unwrap(), expected, "{command}");
                let restored: NativeOutputContract =
                    serde_json::from_slice(&serde_json::to_vec(&contract).unwrap()).unwrap();
                assert_eq!(restored, contract, "recovery must retain {command}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Unspecified)
                        .is_none(),
                    "implicit outputs still require a selected POSIX worker: {command}"
                );
            }
            for arguments in [
                "-c -MMD src/first.c src/second.c -MF shared.d",
                "-c -MMD src/first.c src/second.c -MF -",
                "-c -MMD src/same.c other/same.cpp",
                "-c -MMD src/main.c -MF ../outside.d",
                "-c -MMD src/main.c -MF /tmp/outside.d",
                "-c src/main.c -MF unused.d",
                "-MMD src/main.c",
                "-MD src/main.c -MF named.d",
                "-c -S -MMD src/main.c",
                "-c -MMD -x c src/main.c",
                "-c -MMD --target=x86_64-pc-windows-gnu src/main.c",
                "-c -MMD -m32 src/main.c",
                "-c -MMD -emit-llvm src/main.c",
                "-c -MMD preprocessed.i",
                "-c -MMD header.h",
                "-c -MMD existing.o",
                "-c -MMD -E src/main.c",
                "-c -M src/main.c",
                "-S -MM src/main.c",
            ] {
                let command = format!("{driver} {arguments}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .is_none(),
                    "ambiguous output grammar was accepted: {command}"
                );
            }
        }
        for (arguments, expected) in [
            (
                "-c src/main.c -MJ reports/compile.json",
                vec!["main.o", "reports/compile.json"],
            ),
            (
                "-S -MMD src/main.c -MF reports/input.d -MJ reports/compile.json",
                vec!["main.s", "reports/compile.json", "reports/input.d"],
            ),
            ("-c -MMD src/main.c -MJ-", vec!["main.d", "main.o"]),
            ("-c src/main.c -MJ./-", vec!["[-]", "main.o"]),
        ] {
            let command = format!("clang {arguments}");
            let contract = native_output_contract(
                Some(CompilationKind::Clang),
                &command,
                NativeOutputPlatform::Posix,
            )
            .unwrap();
            assert_eq!(contract.patterns().unwrap(), expected, "{command}");
        }
        for command in [
            "gcc -c src/main.c -MJ reports/compile.json",
            "clang -c src/main.c src/second.c -MJ shared.json",
            "clang -S -MMD src/main.c src/second.c -MJ -",
            "clang src/main.c -MJ compile.json",
        ] {
            let kind = if command.starts_with("gcc ") {
                CompilationKind::Gcc
            } else {
                CompilationKind::Clang
            };
            assert!(
                native_output_contract(Some(kind), command, NativeOutputPlatform::Posix).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn implicit_native_dependency_delivery_rejects_missing_sidecars_and_stale_caller_files() {
        let contract = native_output_contract(
            Some(rch_common::CompilationKind::Gcc),
            "gcc -c -MMD src/main.c src/helper.c",
            NativeOutputPlatform::Posix,
        )
        .unwrap();
        let root = tempfile::tempdir().unwrap().keep();
        let caller = root.join("caller");
        std::fs::create_dir(&caller).unwrap();
        for relative in &contract.required_files {
            std::fs::write(caller.join(relative), b"stale caller artifact").unwrap();
        }
        let pipeline = crate::transfer::TransferPipeline::new(
            caller,
            "implicit-dependencies".to_owned(),
            "test-source".to_owned(),
            rch_common::TransferConfig::default(),
        );
        let required: Vec<_> = contract.required_files.iter().cloned().collect();
        pipeline
            .validate_staged_artifact_paths(&required, &contract.patterns().unwrap())
            .unwrap();
        assert!(
            pipeline
                .validate_staged_artifact_paths(
                    &[PathBuf::from("main.d")],
                    &crate::transfer::default_c_cpp_artifact_patterns(),
                )
                .is_err(),
            "the legacy catch-all cannot refresh an existing caller depfile"
        );

        for missing in ["main.d", "helper.d"] {
            let stage = root.join(format!("missing-{missing}"));
            std::fs::create_dir(&stage).unwrap();
            for relative in &contract.required_files {
                if relative != Path::new(missing) {
                    std::fs::write(stage.join(relative), b"fresh staged artifact").unwrap();
                }
            }
            assert!(
                contract.verify_staged(&stage).is_err(),
                "objects and stale caller sidecars cannot prove delivery of {missing}"
            );
            std::fs::write(stage.join(missing), b"fresh staged dependency rules").unwrap();
            contract.verify_staged(&stage).unwrap();
        }
    }

    #[test]
    fn native_debug_outputs_use_the_selected_worker_and_exact_flag_grammar() {
        use rch_common::CompilationKind;
        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            for debug in [
                "-g",
                "-g1",
                "-g2",
                "-g3",
                "-ggdb",
                "-ggdb3",
                "-gdwarf-4",
                "-gdwarf-5",
            ] {
                let command =
                    format!("{driver} -c {debug} -O2 main.c -o 'objects/item[dev].o' -MMD");
                let contract =
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap();
                assert_eq!(
                    contract.required_files,
                    BTreeSet::from([
                        PathBuf::from("objects/item[dev].d"),
                        PathBuf::from("objects/item[dev].o")
                    ]),
                    "{command}"
                );
                assert_eq!(
                    contract.patterns().unwrap(),
                    vec!["objects/item[[]dev[]].d", "objects/item[[]dev[]].o"]
                );
                assert_eq!(
                    patterns(Some(kind), Some(&command)).unwrap(),
                    contract.patterns().unwrap()
                );

                let command = format!("{driver} {debug} -O2 main.c -o application");
                assert_eq!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux)
                        .unwrap()
                        .required_files,
                    BTreeSet::from([PathBuf::from("application")]),
                    "{command}"
                );
                for platform in [
                    NativeOutputPlatform::Unspecified,
                    NativeOutputPlatform::Posix,
                ] {
                    assert!(
                        native_output_contract(Some(kind), &command, platform).is_none(),
                        "a POSIX transport does not establish Linux debug linking: {command}"
                    );
                }
            }
            for args in [
                "-g --target=x86_64-pc-windows-gnu -c main.c -o output.o",
                "-g -arch arm64 -c main.c -o output.o",
                "-g -m32 -c main.c -o output.o",
                "-gmodules -c main.c -o output.o",
                "-gen-reproducer=always -c main.c -o output.o",
                "-g -save-temps -c main.c -o output.o",
                "-g -Xclang -split-dwarf-output -Xclang foreign.dwo -c main.c -o output.o",
            ] {
                let command = format!("{driver} {args}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux)
                        .is_none(),
                    "{command}"
                );
            }
            // Retain the already supported explicit no-debug spelling.
            assert!(
                native_output_contract(
                    Some(kind),
                    &format!("{driver} -g0 main.c -o application"),
                    NativeOutputPlatform::Unspecified
                )
                .is_some()
            );
        }
    }

    #[test]
    fn gcov_notes_are_required_only_for_supported_native_object_compiles() {
        for (kind, driver) in [
            (rch_common::CompilationKind::Gcc, "gcc"),
            (rch_common::CompilationKind::Gcc, "cc"),
            (rch_common::CompilationKind::Clang, "clang"),
        ] {
            let kind = Some(kind);
            let command = format!("{driver} --coverage -MMD -c main.c -o 'objects/unit[1].o'");
            let discovery = NativeOutputDiscovery::for_command(kind, &command).unwrap();
            assert!(
                discovery
                    .resolve(b"x86_64-apple-darwin24\n")
                    .unwrap()
                    .is_none()
            );
            let contract = discovery.resolve(b"x86_64-linux-gnu\n").unwrap().unwrap();
            assert_eq!(
                contract.patterns().unwrap(),
                [
                    "objects/unit[[]1[]].d",
                    "objects/unit[[]1[]].gcno",
                    "objects/unit[[]1[]].o",
                ]
            );
            let stage = tempfile::tempdir().unwrap();
            std::fs::create_dir(stage.path().join("objects")).unwrap();
            for name in ["unit[1].o", "unit[1].d"] {
                std::fs::write(stage.path().join("objects").join(name), b"returned").unwrap();
            }
            assert!(contract.verify_staged(stage.path()).is_err());
            for args in [
                "--coverage main.c -o app",
                "--coverage -S main.c -o unit.s",
                "--coverage -E main.c -o unit.i",
                "--coverage -c main.c -o unit.gcno",
                "--coverage -c main.c -o .hidden",
                "--coverage -c main.c -dumpdir elsewhere/",
                "--coverage -c main.c -m32",
                "--coverage -MMD -MF ./unit.gcno -c main.c -o unit.o",
                "--coverage -MMD -MF ./main.gcno -c main.c",
                "-fprofile-arcs -c main.c",
                "--coverage -fno-test-coverage -c main.c",
            ] {
                let command = format!("{driver} {args}");
                assert!(
                    native_output_contract(kind, &command, NativeOutputPlatform::Linux).is_none(),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn native_split_dwarf_contract_requires_every_object_sidecar() {
        use rch_common::CompilationKind;
        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            let command = format!(
                "{driver} -g -gsplit-dwarf -c main.c -o 'objects/item[dev].o' -MMD -MF reports/input.d"
            );
            let contract =
                native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux).unwrap();
            assert_eq!(
                contract.required_files,
                BTreeSet::from([
                    PathBuf::from("objects/item[dev].o"),
                    PathBuf::from("objects/item[dev].dwo"),
                    PathBuf::from("reports/input.d"),
                ])
            );
            for platform in [
                NativeOutputPlatform::Unspecified,
                NativeOutputPlatform::Posix,
            ] {
                assert!(native_output_contract(Some(kind), &command, platform).is_none());
            }
            let command = format!("{driver} -g -gsplit-dwarf -c main.c lib/helper.cpp");
            assert_eq!(
                native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux)
                    .unwrap()
                    .required_files,
                BTreeSet::from(["main.o", "main.dwo", "helper.o", "helper.dwo"].map(PathBuf::from))
            );
            for args in [
                "-g -gsplit-dwarf main.c -o app",
                "-g -gsplit-dwarf -S main.c -o output.s",
                "-g -gsplit-dwarf -c main.c -o output.o --target=x86_64-pc-windows-gnu",
                "-g -gsplit-dwarf -emit-llvm -c main.c -o output.bc",
                "-g -gsplit-dwarf -x c -c main.c -o output.o",
                "-g -gsplit-dwarf -c main.c -o output.o -dumpbase renamed",
                "-g -gsplit-dwarf -c main.c -o output.o -dumpdir outside/",
                "-g -gsplit-dwarf -c first/same.c second/same.c",
                "-g -gsplit-dwarf -c assembly.S -o output.o",
            ] {
                let command = format!("{driver} {args}");
                assert!(
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux)
                        .is_none(),
                    "{command}"
                );
            }
            let command =
                format!("{driver} -g -gsplit-dwarf -gno-split-dwarf -c main.c -o output.o");
            assert_eq!(
                native_output_contract(Some(kind), &command, NativeOutputPlatform::Linux)
                    .unwrap()
                    .patterns()
                    .unwrap(),
                vec!["output.o"]
            );
        }
        for command in [
            "gcc -gsplit-dwarf -c main.c -o output.o",
            "gcc -g0 -gsplit-dwarf -c main.c -o output.o",
            "gcc -gsplit-dwarf -g0 -c main.c -o output.o",
        ] {
            assert_eq!(
                native_output_contract(
                    Some(CompilationKind::Gcc),
                    command,
                    NativeOutputPlatform::Linux
                )
                .unwrap()
                .patterns()
                .unwrap(),
                vec!["output.dwo", "output.o"]
            );
        }
        assert_eq!(
            native_output_contract(
                Some(CompilationKind::Gcc),
                "gcc -g -gsplit-dwarf -c main.c -o products/.hidden -MMD",
                NativeOutputPlatform::Linux
            )
            .unwrap()
            .patterns()
            .unwrap(),
            vec!["products/.d", "products/.hidden", "products/.hidden.dwo"]
        );
        for args in [
            "-gsplit-dwarf",
            "-g -gsplit-dwarf -g0",
            "-gdwarf-5 -g0 -gsplit-dwarf",
            "-gline-tables-only -gsplit-dwarf",
            "-g -gsplit-dwarf=unknown",
        ] {
            let command = format!("clang {args} -c main.c -o output.o");
            assert!(
                native_output_contract(
                    Some(CompilationKind::Clang),
                    &command,
                    NativeOutputPlatform::Linux
                )
                .is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn native_debug_discovery_queries_only_the_selected_driver_target() {
        use rch_common::CompilationKind;
        for (command, expected) in [
            ("gcc -g main.c -o application", vec!["gcc", "-dumpmachine"]),
            (
                "env -- CCACHE_DISABLE=1 sccache gcc-14 -g -gsplit-dwarf -c main.c -o output.o",
                vec![
                    "env",
                    "--",
                    "CCACHE_DISABLE=1",
                    "sccache",
                    "gcc-14",
                    "-dumpmachine",
                ],
            ),
        ] {
            let discovery =
                NativeOutputDiscovery::for_command(Some(CompilationKind::Gcc), command).unwrap();
            assert_eq!(shell_words::split(discovery.query()).unwrap(), expected);
            for target in [
                b"x86_64-linux-gnu\n".as_slice(),
                b"aarch64-unknown-linux-gnu\n",
                b"arm-linux-gnueabihf\n",
                b"aarch64-linux-musl\n",
                b"x86_64-unknown-linux\n",
            ] {
                assert!(discovery.resolve(target).unwrap().is_some());
            }
            for target in [
                b"x86_64-apple-darwin24\n".as_slice(),
                b"x86_64-w64-mingw32\n",
                b"x86_64-unknown-linuxish\n",
                b"x86_64-linux-darwin\n",
                b"x86_64-linux-windows-gnu\n",
                b"x86_64-unknown-linux-coff\n",
                b"x86_64-unknown-linux-gnu-coff\n",
            ] {
                assert!(discovery.resolve(target).unwrap().is_none());
            }
            for target in [
                b"".as_slice(),
                b"x86_64-linux-gnu",
                b"x86_64-linux-gnu\n\n",
                b"banner\nx86_64-linux-gnu\n",
                b"x86_64--linux\n",
                b"x86_64-linux-gnu\0\n",
            ] {
                assert!(discovery.resolve(target).is_err(), "{target:?}");
            }
        }
        for command in [
            "gcc -g -c main.c -o output.o", // Output is platform independent.
            "gcc -g0 main.c -o application",
            "gcc -g main.c -o application --target=x86_64-linux-gnu",
            "gcc -g -gsplit-dwarf main.c -o application", // Link-sidecar grammar differs.
            "gcc @response",
            "sh -c 'gcc -g main.c -o application'",
        ] {
            assert!(
                NativeOutputDiscovery::for_command(Some(CompilationKind::Gcc), command).is_none(),
                "{command}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn real_native_debug_outputs_match_the_complete_compiler_inventory() {
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                64 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(20),
            )
            .await
            .expect("owned native debug fixture failed or exceeded its deadline");
            assert!(output.status.success(), "{output:?}");
            output
        }
        fn files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(root, &path, found);
                } else if !matches!(
                    path.strip_prefix(root).unwrap().to_str(),
                    Some("main.c" | "src/helper.c")
                ) {
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let owner = tempfile::tempdir().unwrap();
        for (kind, driver) in [
            (rch_common::CompilationKind::Gcc, "gcc"),
            (rch_common::CompilationKind::Clang, "clang"),
        ] {
            // GCC is the required reference; qualify Clang independently when
            // installed, never substitute GCC for a missing second compiler.
            if driver == "clang" {
                let mut version = Command::new(driver);
                version.arg("--version");
                match rch_common::ssh::capture_control_output(
                    &mut version,
                    None,
                    64 * 1024,
                    64 * 1024,
                    tokio::time::Instant::now() + Duration::from_secs(20),
                )
                .await
                {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        eprintln!(
                            "Clang debug-output qualification skipped: clang is not installed"
                        );
                        continue;
                    }
                    Err(error) => panic!("Clang version probe failed: {error}"),
                    Ok(output) => assert!(output.status.success(), "{output:?}"),
                }
            }
            for (index, arguments) in [
                "-g -O2 main.c -o application",
                "-ggdb3 -c main.c -o 'objects/item[dev].o' -MMD -MF reports/input.d",
                "-gdwarf-5 -g1 -S main.c -o objects/item.s",
                "-g -gsplit-dwarf -c main.c -o objects/item.o -MMD",
                "-g -gsplit-dwarf -c main.c src/helper.c",
                "-g -gsplit-dwarf -c main.c src/helper.c -MMD",
                "-g -gsplit-dwarf -gno-split-dwarf -c main.c -o objects/item.o",
                "-g0 -gdwarf-5 -gsplit-dwarf -c main.c -o objects/item.o",
                "-g1 -gdwarf-5 -gsplit-dwarf -c main.c -o objects/item.o",
                "-g1 -ggdb -gsplit-dwarf -c main.c -o objects/item.o",
                "--coverage -c main.c -o 'objects/item[dev].o' -MMD -MF reports/input.d",
                "-ftest-coverage -fprofile-arcs -c main.c src/helper.c -MMD",
            ]
            .into_iter()
            .chain((driver == "clang").then_some(
                "-gline-tables-only -gdwarf-5 -gsplit-dwarf -c main.c -o objects/item.o",
            ))
            .enumerate()
            {
                let root = owner.path().join(format!("{driver}-{index}"));
                for directory in ["objects", "reports", "src"] {
                    std::fs::create_dir_all(root.join(directory)).unwrap();
                }
                std::fs::write(root.join("main.c"), b"int main(void) { return 0; }\n").unwrap();
                std::fs::write(
                    root.join("src/helper.c"),
                    b"int helper(void) { return 37; }\n",
                )
                .unwrap();
                let command = format!("{driver} {arguments}");
                let contract = if let Some(discovery) =
                    NativeOutputDiscovery::for_command(Some(kind), &command)
                {
                    let mut query = Command::new("sh");
                    query.args(["-c", discovery.query()]).current_dir(&root);
                    let target = run(&mut query).await;
                    let mut before = BTreeSet::new();
                    files(&root, &root, &mut before);
                    assert!(before.is_empty(), "target query created outputs");
                    discovery
                        .resolve(&target.stdout)
                        .unwrap()
                        .expect("native Linux fixture requires a Linux compiler")
                } else {
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap()
                };
                assert!(contract.verify_staged(&root).is_err());
                let mut compiler = Command::new("sh");
                compiler.args(["-c", &command]).current_dir(&root);
                run(&mut compiler).await;
                let mut emitted = BTreeSet::new();
                files(&root, &root, &mut emitted);
                assert_eq!(contract.required_files, emitted, "{command}");
                contract.verify_staged(&root).unwrap();
            }
        }
    }

    #[test]
    fn native_explicit_contract_keeps_raw_paths_and_all_sidecars() {
        use rch_common::CompilationKind;
        let contract = native_output_contract(Some(CompilationKind::Clang),
            "clang -c main.c -o './products/item[1]*?.o' -MMD -MF reports/input.d -MJ reports/compile.json", NativeOutputPlatform::Unspecified).unwrap();
        assert_eq!(
            contract.required_files,
            BTreeSet::from([
                PathBuf::from("products/item[1]*?.o"),
                PathBuf::from("reports/input.d"),
                PathBuf::from("reports/compile.json"),
            ])
        );
        assert_eq!(
            contract.patterns().unwrap(),
            vec![
                "products/item[[]1[]][*][?].o",
                "reports/compile.json",
                "reports/input.d"
            ]
        );
        let restored: NativeOutputContract =
            serde_json::from_slice(&serde_json::to_vec(&contract).unwrap()).unwrap();
        assert_eq!(restored, contract);
        for path in ["../outside", "/absolute", "", "bad\npath"] {
            let invalid = NativeOutputContract {
                required_files: BTreeSet::from([PathBuf::from(path)]),
            };
            assert!(invalid.patterns().is_err(), "{path:?}");
        }
    }

    #[test]
    fn native_preprocessing_contracts_bind_only_named_text_outputs() {
        use rch_common::CompilationKind;

        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            for (arguments, path, pattern) in [
                (
                    "-E src/main.cpp -o generated/main.i",
                    "generated/main.i",
                    "generated/main.i",
                ),
                ("main.c -o app -E", "app", "app"),
                (
                    "-E -P src/main.cpp -o 'target/preprocessed [dev]*?.i'",
                    "target/preprocessed [dev]*?.i",
                    "target/preprocessed [[]dev[]][*][?].i",
                ),
                ("-E src/main.cpp -o ./-", "-", "[-]"),
                (
                    "-M src/main.cpp -MF deps/headers.d",
                    "deps/headers.d",
                    "deps/headers.d",
                ),
                (
                    "-MM src/main.cpp -MFdeps/headers.d -MP -MG -MT object.o -MQ quoted",
                    "deps/headers.d",
                    "deps/headers.d",
                ),
                ("-E -MM src/main.cpp -MF ./-", "-", "[-]"),
                (
                    "-MM src/main.cpp -o reports/dependencies.txt",
                    "reports/dependencies.txt",
                    "reports/dependencies.txt",
                ),
                ("main.c -o app -M", "app", "app"),
                ("-M src/main.cpp -o ./-", "-", "[-]"),
                (
                    "-MM src/main.cpp -MT '-E' -MF 'reports/headers [1].d'",
                    "reports/headers [1].d",
                    "reports/headers [[]1[]].d",
                ),
            ] {
                let command = format!("{driver} {arguments}");
                assert_eq!(rch_common::classify_command(&command).kind, Some(kind));
                for platform in [
                    NativeOutputPlatform::Unspecified,
                    NativeOutputPlatform::Posix,
                    NativeOutputPlatform::Linux,
                ] {
                    let contract = native_output_contract(Some(kind), &command, platform)
                        .unwrap_or_else(|| panic!("missing contract for {command}"));
                    assert_eq!(
                        contract.required_files,
                        BTreeSet::from([PathBuf::from(path)]),
                        "{command}"
                    );
                    assert_eq!(contract.patterns().unwrap(), vec![pattern], "{command}");
                }
                assert_eq!(
                    super::super::get_project_artifact_patterns(Some(kind), Some(&command), true),
                    vec![pattern],
                    "Cargo target forwarding must not displace {command}"
                );
                assert!(
                    super::super::get_custom_target_artifact_patterns(Some(kind), Some(&command))
                        .is_empty()
                );
            }
        }
    }

    #[test]
    fn native_preprocessing_contracts_refuse_stdout_and_ambiguous_modes() {
        use rch_common::CompilationKind;

        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            for arguments in [
                "-E main.c",
                "-E main.c -o -",
                "-M main.c",
                "-MM main.c -MF -",
                "-M main.c -o -",
                "-MM main.c -MF headers.d -o also.i",
                "-E -MD main.c -o result.i",
                "-E -MMD main.c -o result.i -MF headers.d",
                "-M -MMD main.c -MF headers.d",
                "-E main.c -o result.i -MF headers.d",
                "-E -c main.c -o result.i",
                "-MM -S main.c -MF headers.d",
                "-c -P main.c -o main.o",
                "-c -MG -MMD main.c -o main.o",
                "-P main.c -D '-E' -o app",
                "-MG main.c -MT '-M' -o app",
                "-E -MG main.c -o result.i",
                "-E main.c -o result.i -MJ compile.json",
                "-MM main.c -MF headers.d -MJ compile.json",
                "-E -gsplit-dwarf main.c -o result.i",
                "-E -g main.c -o result.i",
                "-E -x c main.c -o result.i",
                "-MM --target=x86_64-pc-windows-gnu main.c -MF headers.d",
                "-E -m32 main.c -o result.i",
                "-E -emit-llvm main.c -o result.i",
                "-E -Wp,-MD,extra.d main.c -o result.i",
                "-E first.c second.c -o result.i",
                "-MM first.c second.c -MF headers.d",
                "-E -o result.i",
                "-E already.i -o result.i",
                "-MM already.ii -MF headers.d",
                "-E assembly.s -o result.i",
                "-E existing.o -o result.i",
                "-M archive.a -MF headers.d",
                "-E @response -o result.i",
                "-E main.c -o first.i -o second.i",
                "-MM main.c -MF first.d -MF second.d",
                "-E main.c -o ../result.i",
                "-MM main.c -MF /tmp/headers.d",
            ] {
                let command = format!("{driver} {arguments}");
                for platform in [
                    NativeOutputPlatform::Unspecified,
                    NativeOutputPlatform::Posix,
                    NativeOutputPlatform::Linux,
                ] {
                    assert!(
                        native_output_contract(Some(kind), &command, platform).is_none(),
                        "ambiguous or output-free command was narrowed: {command}"
                    );
                }
            }
        }
    }

    #[test]
    fn native_preprocessing_restored_contract_accepts_empty_files_but_not_missing_outputs() {
        for (command, expected) in [
            (
                "gcc -E -P empty.c -o generated/empty.i",
                "generated/empty.i",
            ),
            ("gcc -MM main.c -MF deps/headers.d", "deps/headers.d"),
            ("gcc -M main.c -o dependencies.txt", "dependencies.txt"),
        ] {
            let contract = native_output_contract(
                Some(rch_common::CompilationKind::Gcc),
                command,
                NativeOutputPlatform::Posix,
            )
            .unwrap();
            let restored: NativeOutputContract =
                serde_json::from_slice(&serde_json::to_vec(&contract).unwrap()).unwrap();
            assert_eq!(restored, contract);
            assert_eq!(
                restored.required_files,
                BTreeSet::from([PathBuf::from(expected)])
            );
            let root = tempfile::tempdir().unwrap().keep();
            let caller = root.join("caller");
            let stage = root.join("stage");
            std::fs::create_dir_all(caller.join(expected).parent().unwrap()).unwrap();
            std::fs::create_dir_all(stage.join(expected).parent().unwrap()).unwrap();
            std::fs::write(caller.join(expected), b"stale caller output").unwrap();
            std::fs::write(stage.join("foreign.o"), b"unrelated object").unwrap();
            assert!(
                restored.verify_staged(&stage).is_err(),
                "the stale caller and an unrelated object cannot satisfy {command}"
            );
            std::fs::write(stage.join(expected), b"").unwrap();
            restored.verify_staged(&stage).unwrap();
            assert_eq!(std::fs::metadata(stage.join(expected)).unwrap().len(), 0);
            assert_eq!(
                std::fs::read(caller.join(expected)).unwrap(),
                b"stale caller output"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_required_output_symlinks_and_directories_cannot_satisfy_delivery() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let contract = NativeOutputContract::from_paths(["products/output.o".into()]).unwrap();
        let stage = root.path().join("stage");
        let outside = root.path().join("outside");
        std::fs::create_dir(&stage).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("output.o"), b"not owned by stage").unwrap();
        symlink(&outside, stage.join("products")).unwrap();
        assert!(contract.verify_staged(&stage).is_err());
        let stage = root.path().join("regular");
        std::fs::create_dir_all(stage.join("products/output.o")).unwrap();
        assert!(contract.verify_staged(&stage).is_err());
        let stage = root.path().join("file-link");
        std::fs::create_dir_all(stage.join("products")).unwrap();
        symlink(outside.join("output.o"), stage.join("products/output.o")).unwrap();
        assert!(contract.verify_staged(&stage).is_err());
    }

    fn selected(command: &str) -> Vec<String> {
        rustc_patterns(command).unwrap_or_else(|| panic!("missing explicit plan: {command}"))
    }

    #[test]
    fn rustc_named_binary_is_not_a_cargo_target_tree() {
        for command in [
            "rustc main.rs -o app",
            "/opt/rust/bin/rustc -O main.rs -o ./dist/app",
            "env -- RUST_BACKTRACE=1 rustup run nightly rustc +nightly main.rs -odist/app",
            "/usr/bin/time -f '-o decoy' -- rustc main.rs -o dist/app",
            "sccache rustc main.rs -o dist/app",
        ] {
            let patterns = selected(command);
            assert_eq!(
                patterns,
                if command == "rustc main.rs -o app" {
                    vec!["app"]
                } else {
                    vec!["dist/app"]
                }
            );
        }
    }

    #[test]
    fn rustc_named_contract_requires_every_selected_native_output() {
        let kind = Some(rch_common::CompilationKind::Rustc);
        let command = "rustc main.rs --emit=link=products/app,dep-info=products/inputs.d";
        let contract = native_output_contract(kind, command, NativeOutputPlatform::Posix).unwrap();
        assert_eq!(
            contract.required_files,
            BTreeSet::from([
                PathBuf::from("products/app"),
                PathBuf::from("products/inputs.d"),
            ])
        );
        assert!(native_output_contract(kind, command, NativeOutputPlatform::Unspecified).is_none());
        let cross = "rustc main.rs --crate-type=cdylib --target=x86_64-pc-windows-gnu -o out.dll";
        assert!(native_output_contract(kind, cross, NativeOutputPlatform::Posix).is_none());
        assert_eq!(rustc_patterns(cross).unwrap(), vec!["out.dll"]);
    }

    #[test]
    fn rustc_explicit_linux_targets_keep_worker_names_and_every_emission() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-musl",
            "armv7-unknown-linux-gnueabihf",
            "riscv64gc-unknown-linux-musl",
        ] {
            for option in [format!("--target {target}"), format!("--target={target}")] {
                let command = format!(
                    "env RUST_BACKTRACE=1 rustc +nightly main.rs {option} --crate-type=rlib \
                     --emit=link,metadata,dep-info --out-dir 'cross products' -Cextra-filename=-v2"
                );
                let discovery = RustcOutputDiscovery::for_command(&command).unwrap();
                let query = shell_words::split(discovery.query()).unwrap();
                assert_eq!(
                    &query[..4],
                    ["env", "RUST_BACKTRACE=1", "rustc", "+nightly"]
                );
                assert!(
                    query
                        .iter()
                        .any(|word| word == &format!("--target={target}"))
                        || query
                            .windows(2)
                            .any(|pair| pair[0] == "--target" && pair[1] == target),
                    "the worker must query the selected target: {query:?}"
                );
                assert!(query.iter().any(|word| word == "--print=file-names"));
                assert!(query.iter().any(|word| word == "--print=crate-name"));
                assert!(query.iter().any(|word| word == "--emit=link"));
                assert!(!query.iter().any(|word| word == "--out-dir"));
                let contract = discovery
                    .resolve(b"libattribute_name-v2.rlib\nattribute_name\n")
                    .unwrap();
                assert_eq!(
                    contract.required_files,
                    BTreeSet::from([
                        PathBuf::from("cross products/libattribute_name-v2.rlib"),
                        PathBuf::from("cross products/libattribute_name-v2.rmeta"),
                        PathBuf::from("cross products/attribute_name-v2.d"),
                    ]),
                    "source basename main must not replace compiler-selected names"
                );
            }
        }

        // Some musl targets discard an unsupported cdylib crate type. Use
        // the selected compiler's actual response instead of requiring an
        // invented .so simply because it appeared in --crate-type.
        let discovery = RustcOutputDiscovery::for_command(
            "rustc main.rs --target=armv7-unknown-linux-musleabihf \
             --crate-type=rlib,cdylib --out-dir products",
        )
        .unwrap();
        assert_eq!(
            discovery
                .resolve(b"libattribute_name.rlib\nattribute_name\n")
                .unwrap()
                .required_files,
            BTreeSet::from([PathBuf::from("products/libattribute_name.rlib")])
        );
    }

    #[test]
    fn rustc_explicit_linux_target_contract_rejects_partial_and_stale_delivery() {
        let command = "rustc main.rs --target=x86_64-unknown-linux-gnu --crate-type=rlib \
                       --emit 'link=./products/app[1].rlib,metadata=products/app.rmeta,dep-info=products/app.d'";
        let contract = native_output_contract(
            Some(rch_common::CompilationKind::Rustc),
            command,
            NativeOutputPlatform::Posix,
        )
        .unwrap();
        assert!(RustcOutputDiscovery::for_command(command).is_none());
        assert_eq!(
            contract.required_files,
            BTreeSet::from([
                PathBuf::from("products/app[1].rlib"),
                PathBuf::from("products/app.rmeta"),
                PathBuf::from("products/app.d"),
            ])
        );
        assert!(
            contract
                .patterns()
                .unwrap()
                .contains(&"products/app[[]1[]].rlib".to_owned())
        );
        let restored: NativeOutputContract =
            serde_json::from_slice(&serde_json::to_vec(&contract).unwrap()).unwrap();
        assert_eq!(restored, contract);
        let owner = tempfile::tempdir().unwrap();
        let caller = owner.path().join("caller");
        let stage = owner.path().join("stage");
        std::fs::create_dir_all(caller.join("products")).unwrap();
        std::fs::create_dir_all(stage.join("products")).unwrap();
        for path in &contract.required_files {
            std::fs::write(caller.join(path), b"stale caller output").unwrap();
        }
        assert!(restored.verify_staged(&stage).is_err());
        for (index, path) in contract.required_files.iter().enumerate() {
            std::fs::write(stage.join(path), b"fresh selected output").unwrap();
            assert_eq!(
                restored.verify_staged(&stage).is_ok(),
                index + 1 == contract.required_files.len(),
                "every requested sidecar must arrive in the owned stage"
            );
        }
        for path in &contract.required_files {
            assert_eq!(
                std::fs::read(caller.join(path)).unwrap(),
                b"stale caller output"
            );
        }
    }

    #[test]
    fn rustc_explicit_target_contract_refuses_unknown_specs_and_other_platforms() {
        for target in [
            "x86_64-pc-windows-gnu",
            "x86_64-pc-windows-msvc",
            "aarch64-apple-darwin",
            "wasm32-unknown-emscripten",
            "custom.json",
            "./x86_64-unknown-linux-gnu",
            "/targets/x86_64-unknown-linux-gnu.json",
            "x86_64-unknown-linux-gnu.json",
            "invented-unknown-linux-gnu",
            "x86_64-unknown-linux-coff",
            "x86_64-linux-darwin",
        ] {
            let command = format!("rustc main.rs --target={target}");
            assert!(RustcOutputDiscovery::for_command(&command).is_none());
            let named = format!("{command} -o products/requested");
            assert!(
                native_output_contract(
                    Some(rch_common::CompilationKind::Rustc),
                    &named,
                    NativeOutputPlatform::Posix,
                )
                .is_none(),
                "unknown sidecars must not acquire a complete contract: {target}"
            );
            assert_eq!(
                rustc_patterns(&named).unwrap(),
                vec!["products/requested"],
                "unknown targets retain their prior explicit selection policy"
            );
        }
        for options in [
            "--target=",
            "--target ''",
            "--target x86_64-unknown-linux-gnu --target x86_64-pc-windows-gnu",
            "--target=x86_64-pc-windows-gnu --target=x86_64-unknown-linux-gnu",
            "--target=x86_64-unknown-linux-gnu --target=x86_64-unknown-linux-gnu",
        ] {
            let command = format!("rustc main.rs {options} -o products/requested");
            assert!(rustc_output_selection(&command).is_none(), "{command}");
            assert!(RustcOutputDiscovery::for_command(&command).is_none());
        }
    }

    #[test]
    fn rustc_output_discovery_preserves_literal_wrappers_and_declines_ambiguous_names() {
        for command in [
            "rustc main.rs",
            "rustc +nightly main.rs --out-dir 'products with spaces'",
            "env RUST_BACKTRACE=1 rustup run nightly rustc main.rs --emit=link,dep-info",
            "sccache rustc --crate-type rlib -- ./main.rs",
            "rustc main.rs --emit=metadata --codegen extra-filename=-unique",
            "rustc main.rs --emit=link,dep-info -o dist/app",
            "rustc +nightly --emit=obj,dep-info -o 'products with spaces/app.o' -- ./main.rs",
            "rustc --crate-name selected main.rs --emit=link,metadata,dep-info -o dist/app",
        ] {
            let discovery = RustcOutputDiscovery::for_command(command).unwrap();
            let query = shell_words::split(discovery.query()).unwrap();
            assert!(query.iter().any(|word| word == "--print=file-names"));
            assert!(query.iter().any(|word| word == "--print=crate-name"));
            if command.contains("+nightly") {
                assert_eq!(&query[..2], ["rustc", "+nightly"]);
            }
            if command.contains("-- ./main.rs") {
                assert_eq!(&query[query.len() - 2..], ["--", "./main.rs"]);
            }
        }
        let discovery = RustcOutputDiscovery::for_command(
            "rustc main.rs --cfg '--emit=dep-info' --out-dir '--emit=metadata' --emit dep-info",
        )
        .unwrap();
        assert_eq!(
            shell_words::split(discovery.query()).unwrap(),
            [
                "rustc",
                "--print=file-names",
                "--print=crate-name",
                "--emit=link",
                "main.rs",
                "--cfg",
                "--emit=dep-info",
            ]
        );
        for command in [
            "rustc main.rs -o app",       // Already has an explicit contract.
            "rustc main.rs --emit=asm=-", // Only stdout.
            "rustc main.rs --emit=link,metadata -o adapted",
            "rustc main.rs --emit=obj,dep-info -o -",
            "rustc main.rs --emit=obj,dep-info -o ../outside",
            "rustc main.rs --emit=obj,dep-info -o /outside",
            "rustc main.rs --out-dir ../outside",
            "rustc main.rs --out-dir /outside",
            "rustc main.rs --target=x86_64-pc-windows-gnu",
            "rustc main.rs --target custom.json",
            "rustc main.rs --target invented-unknown-linux-gnu",
            "rustc @response",
            "rustc main.rs -g -Csplit-debuginfo=unpacked",
            "rustc main.rs -Csave-temps",
            "rustc main.rs -Ccodegen-units=4 --emit=obj",
            "rustc main.rs --print=sysroot",
            "rustc main.rs --unknown",
            "rustc main.rs; touch other",
        ] {
            assert!(
                RustcOutputDiscovery::for_command(command).is_none(),
                "{command}"
            );
        }
        let discovery = RustcOutputDiscovery::for_command("rustc main.rs").unwrap();
        for response in [
            b"".as_slice(),
            b"main\n",
            b"main\ncrate",
            b"../escape\ncrate\n",
            b"/absolute\ncrate\n",
            b"nested/name\ncrate\n",
            b"main\ncrate\n\n",
            b"main\0\ncrate\n",
            b"main\r\ncrate\r\n",
        ] {
            assert!(discovery.resolve(response).is_err(), "{response:?}");
        }
    }

    #[test]
    fn rustc_debug_outputs_require_the_selected_linux_compiler() {
        for debug in [
            "-g",
            "-C debuginfo=1",
            "-Cdebuginfo=2",
            "--codegen debuginfo=limited",
            "--codegen=debuginfo=full",
            "-Cdebuginfo=line-directives-only",
            "-Cdebuginfo=line-tables-only -Csplit-debuginfo=off",
            "-Cdebuginfo=0 -g",
        ] {
            let command = format!(
                "env RUST_BACKTRACE=1 rustc +nightly main.rs {debug} --crate-type=rlib \
                 --emit=link,metadata,dep-info --out-dir 'debug products' -Cextra-filename=-v2"
            );
            let discovery = RustcOutputDiscovery::for_command(&command).unwrap();
            let query = shell_words::split(discovery.query()).unwrap();
            assert_eq!(
                &query[..4],
                ["env", "RUST_BACKTRACE=1", "rustc", "+nightly"]
            );
            assert_eq!(
                query
                    .iter()
                    .map(String::as_str)
                    .filter(|word| word.starts_with("--print="))
                    .collect::<Vec<_>>(),
                [
                    "--print=file-names",
                    "--print=crate-name",
                    "--print=host-tuple"
                ]
            );
            assert!(!query.iter().any(|word| word == "--out-dir"));
            let contract = discovery
                .resolve(b"libattribute_name-v2.rlib\nattribute_name\nx86_64-unknown-linux-gnu\n")
                .unwrap();
            assert_eq!(
                contract.required_files,
                BTreeSet::from([
                    PathBuf::from("debug products/libattribute_name-v2.rlib"),
                    PathBuf::from("debug products/libattribute_name-v2.rmeta"),
                    PathBuf::from("debug products/attribute_name-v2.d"),
                ]),
                "debug information must not replace compiler-selected names with main.*"
            );
            for host in [
                "aarch64-apple-darwin",
                "x86_64-pc-windows-msvc",
                "x86_64-pc-windows-gnu",
                "invented-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu.json",
                "x86_64-unknown-linux-gnu\nunexpected",
            ] {
                assert!(
                    discovery
                        .resolve(
                            format!("libattribute_name.rlib\nattribute_name\n{host}\n").as_bytes()
                        )
                        .is_err(),
                    "a POSIX worker alone must not authorize debug sidecars for {host}"
                );
            }
            assert!(
                discovery
                    .resolve(b"libattribute_name.rlib\nattribute_name\n")
                    .is_err()
            );
        }
    }

    #[test]
    fn rustc_named_debug_outputs_use_a_source_free_host_query() {
        let command = "env RUST_BACKTRACE=1 rustc +nightly main.rs -g --crate-type=rlib \
                       --emit 'link=products/lib[1].rlib,metadata=products/lib.rmeta,dep-info=products/lib.d'";
        assert!(
            native_output_contract(
                Some(rch_common::CompilationKind::Rustc),
                command,
                NativeOutputPlatform::Posix,
            )
            .is_none()
        );
        assert!(rustc_patterns(command).is_none());
        let discovery = RustcOutputDiscovery::for_command(command).unwrap();
        assert_eq!(
            shell_words::split(discovery.query()).unwrap(),
            [
                "env",
                "RUST_BACKTRACE=1",
                "rustc",
                "+nightly",
                "--print=host-tuple"
            ]
        );
        let contract = discovery.resolve(b"aarch64-unknown-linux-gnu\n").unwrap();
        assert_eq!(
            contract.required_files,
            BTreeSet::from([
                PathBuf::from("products/lib[1].rlib"),
                PathBuf::from("products/lib.rmeta"),
                PathBuf::from("products/lib.d"),
            ])
        );
        for response in [
            b"".as_slice(),
            b"x86_64-unknown-linux-gnu",
            b"extra\nx86_64-unknown-linux-gnu\n",
            b"x86_64-unknown-linux-gnu\r\n",
            b"x86_64-unknown-linux-gnu\n\n",
            b"aarch64-apple-darwin\n",
        ] {
            assert!(discovery.resolve(response).is_err(), "{response:?}");
        }
        let explicit = format!("{command} --target=aarch64-unknown-linux-gnu");
        assert!(RustcOutputDiscovery::for_command(&explicit).is_none());
        assert_eq!(
            native_output_contract(
                Some(rch_common::CompilationKind::Rustc),
                &explicit,
                NativeOutputPlatform::Posix,
            )
            .unwrap(),
            contract
        );
        assert_eq!(
            rustc_patterns(&explicit).unwrap(),
            contract.patterns().unwrap()
        );
        for debug in [
            "-Cdebuginfo=0",
            "--codegen=debuginfo=none",
            "-g -Cdebuginfo=0",
            "-g -Csplit-debuginfo=packed --codegen=debuginfo=none",
        ] {
            let command = format!("rustc main.rs {debug} -o products/app");
            assert_eq!(rustc_patterns(&command).unwrap(), ["products/app"]);
            assert!(RustcOutputDiscovery::for_command(&command).is_none());
        }
    }

    #[test]
    fn rustc_debug_contract_refuses_unmodeled_sidecars_and_targets() {
        for options in [
            "-g -Csplit-debuginfo=unpacked",
            "-g -Csplit-debuginfo=packed -Csplit-debuginfo=unpacked",
            "-g -Csplit-debuginfo=invalid",
            "-g -Csave-temps",
            "-g -Ccodegen-units=4 --emit=obj",
            "-Cdebuginfo=invalid",
            "-Cdebuginfo=3",
            "-Cdebuginfo",
            "-g --target=aarch64-apple-darwin",
            "-g --target=x86_64-pc-windows-msvc",
            "-g --target=x86_64-pc-windows-gnu",
            "-g --target=x86_64-unknown-linux-gnu.json",
            "-g --target=invented-unknown-linux-gnu",
        ] {
            let command = format!("rustc main.rs {options} -o products/app");
            assert!(
                RustcOutputDiscovery::for_command(&command).is_none(),
                "{command}"
            );
            assert!(rustc_patterns(&command).is_none(), "{command}");
            assert!(
                native_output_contract(
                    Some(rch_common::CompilationKind::Rustc),
                    &command,
                    NativeOutputPlatform::Posix,
                )
                .is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn rustc_packed_debug_contract_uses_compiler_selected_crate_kinds() {
        for split in [
            "-g -Csplit-debuginfo=packed",
            "-Cdebuginfo=none --codegen split-debuginfo=unpacked -g --codegen=split-debuginfo=packed",
            "-Cdebuginfo=line-tables-only -Csplit-debuginfo=packed -Cstrip=debuginfo",
            "-Cdebuginfo=limited -Csplit-debuginfo=packed -Cstrip=symbols",
        ] {
            let command = format!(
                "env RUST_BACKTRACE=1 rustc +nightly main.rs {split} \
                 --emit=link,metadata,dep-info --out-dir 'debug products' -Cextra-filename=-v2"
            );
            let discovery = RustcOutputDiscovery::for_command(&command).unwrap();
            let query = shell_words::split(discovery.query()).unwrap();
            assert_eq!(
                &query[..4],
                ["env", "RUST_BACKTRACE=1", "rustc", "+nightly"]
            );
            assert!(query.contains(&"--print=host-tuple".to_owned()));
            assert!(!query.iter().any(|word| word.contains("dep-info")));
            let contract = discovery
                .resolve(b"libattribute_name-v2.rlib\nlibattribute_name-v2.so\nattribute_name\nx86_64-unknown-linux-gnu\n")
                .unwrap();
            assert_eq!(
                contract.required_files,
                BTreeSet::from([
                    PathBuf::from("debug products/libattribute_name-v2.rlib"),
                    PathBuf::from("debug products/libattribute_name-v2.so"),
                    PathBuf::from("debug products/libattribute_name-v2.so.dwp"),
                    PathBuf::from("debug products/libattribute_name-v2.rmeta"),
                    PathBuf::from("debug products/attribute_name-v2.d"),
                ])
            );
            for response in [
                b"unknown-layout\nattribute_name\nx86_64-unknown-linux-gnu\n".as_slice(),
                b"attribute_name-v2\nattribute_name\naarch64-apple-darwin\n",
                b"attribute_name-v2\nattribute_name\n",
            ] {
                assert!(discovery.resolve(response).is_err(), "{response:?}");
            }
        }
    }

    #[test]
    fn rustc_packed_debug_named_link_outputs_require_a_crate_kind_query() {
        let command = "rustc main.rs -g -Csplit-debuginfo=packed \
                       --target=x86_64-unknown-linux-gnu \
                       --emit=link=products/custom.rlib,dep-info=products/input.d";
        assert!(rustc_patterns(command).is_none());
        assert!(
            native_output_contract(
                Some(rch_common::CompilationKind::Rustc),
                command,
                NativeOutputPlatform::Linux,
            )
            .is_none()
        );
        let discovery = RustcOutputDiscovery::for_command(command).unwrap();
        let query = shell_words::split(discovery.query()).unwrap();
        assert!(query.contains(&"main.rs".to_owned()));
        assert!(query.contains(&"--print=file-names".to_owned()));
        assert!(!query.iter().any(|word| word.contains("products/")));
        assert!(!query.contains(&"--print=host-tuple".to_owned()));
        for (response, sidecar) in [
            ("attribute_name\nattribute_name\n", true),
            ("libattribute_name.so\nattribute_name\n", true),
            ("libattribute_name.rlib\nattribute_name\n", false),
            ("libattribute_name.a\nattribute_name\n", false),
            (
                "libattribute_name.rlib\nlibattribute_name.so\nattribute_name\n",
                true,
            ),
        ] {
            let contract = discovery.resolve(response.as_bytes()).unwrap();
            let mut expected = BTreeSet::from([
                PathBuf::from("products/custom.rlib"),
                PathBuf::from("products/input.d"),
            ]);
            if sidecar {
                expected.insert(PathBuf::from("products/custom.rlib.dwp"));
            }
            assert_eq!(contract.required_files, expected, "{response}");
        }
        let output = RustcOutputDiscovery::for_command(
            "rustc main.rs -g -Csplit-debuginfo=packed -o products/app.rlib",
        )
        .unwrap();
        let query = shell_words::split(output.query()).unwrap();
        assert!(!query.contains(&"-o".to_owned()));
        assert_eq!(
            output
                .resolve(b"actual_crate\nactual_crate\nx86_64-unknown-linux-gnu\n")
                .unwrap()
                .required_files,
            BTreeSet::from([
                PathBuf::from("products/app.rlib"),
                PathBuf::from("products/app.rlib.dwp"),
            ])
        );
    }

    #[test]
    fn rustc_packed_debug_follows_adapted_and_explicit_link_destinations() {
        for (link, response, expected) in [
            (
                "link",
                "app\nidentity\nx86_64-unknown-linux-gnu\n",
                vec!["products/app", "products/app.dwp"],
            ),
            (
                "link",
                "libidentity.so\nidentity\nx86_64-unknown-linux-gnu\n",
                vec!["products/libidentity.so", "products/libidentity.so.dwp"],
            ),
            (
                "link=chosen/lib.bin",
                "app\nidentity\nx86_64-unknown-linux-gnu\n",
                vec!["chosen/lib.bin", "chosen/lib.bin.dwp"],
            ),
        ] {
            let command = format!(
                "rustc main.rs -g -Csplit-debuginfo=packed --emit={link},obj,dep-info -o products/app.stage.bin"
            );
            let discovery = RustcOutputDiscovery::for_command(&command).unwrap();
            let mut expected: BTreeSet<PathBuf> = expected.into_iter().map(PathBuf::from).collect();
            expected.extend([
                PathBuf::from("products/app.o"),
                PathBuf::from("products/app.d"),
            ]);
            assert_eq!(
                discovery
                    .resolve(response.as_bytes())
                    .unwrap()
                    .required_files,
                expected
            );
        }
        let ambiguous = RustcOutputDiscovery::for_command(
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=link,obj \
             -o products/libidentity.so.extra.bin",
        )
        .unwrap();
        assert!(
            ambiguous
                .resolve(b"libidentity.so\nidentity\nx86_64-unknown-linux-gnu\n")
                .is_err(),
            "an adapted executable name must not be mistaken for a shared-library witness"
        );
        let stdout = RustcOutputDiscovery::for_command(
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=link=-,dep-info=products/main.d",
        )
        .unwrap();
        assert!(
            stdout
                .resolve(b"main\nmain\nx86_64-unknown-linux-gnu\n")
                .is_err()
        );
    }

    #[test]
    fn rustc_packed_debug_has_no_sidecar_without_link_or_effective_debug() {
        for options in [
            "-g -Csplit-debuginfo=packed --emit=obj",
            "-g -Csplit-debuginfo=packed --emit=metadata",
            "-g -Csplit-debuginfo=packed -Csplit-debuginfo=off",
        ] {
            let command = format!("rustc main.rs {options} -o products/result");
            let discovery = RustcOutputDiscovery::for_command(&command).unwrap();
            assert_eq!(
                shell_words::split(discovery.query()).unwrap(),
                ["rustc", "--print=host-tuple"]
            );
            assert_eq!(
                discovery
                    .resolve(b"x86_64-unknown-linux-gnu\n")
                    .unwrap()
                    .required_files,
                BTreeSet::from([PathBuf::from("products/result")])
            );
        }
        for options in [
            "-Csplit-debuginfo=packed",
            "-g -Csplit-debuginfo=packed -Cdebuginfo=0",
            "-Cdebuginfo=full -Csplit-debuginfo=packed --codegen debuginfo=none",
        ] {
            let command = format!("rustc main.rs {options} -o products/result");
            assert!(RustcOutputDiscovery::for_command(&command).is_none());
            assert_eq!(rustc_patterns(&command).unwrap(), ["products/result"]);
        }
    }

    #[test]
    fn rustc_packed_debug_sidecar_is_required_before_publication() {
        let discovery =
            RustcOutputDiscovery::for_command("rustc main.rs -g -Csplit-debuginfo=packed -o app")
                .unwrap();
        let contract = discovery
            .resolve(b"main\nmain\nx86_64-unknown-linux-gnu\n")
            .unwrap();
        let stage = tempfile::tempdir().unwrap();
        std::fs::write(stage.path().join("app"), b"linked executable").unwrap();
        assert!(
            contract.verify_staged(stage.path()).is_err(),
            "an executable alone cannot satisfy its required packed debug output"
        );
        std::fs::write(stage.path().join("app.dwp"), b"packed debug information").unwrap();
        contract.verify_staged(stage.path()).unwrap();
        assert_eq!(contract.patterns().unwrap(), ["app", "app.dwp"]);
    }

    #[test]
    fn rustc_adapted_output_query_preserves_names_without_emitting_dep_info() {
        let discovery = RustcOutputDiscovery::for_command(
            "rustc main.rs --cfg '--emit=dep-info' --emit=link,dep-info,obj -o 'products/app.stage.bin' --out-dir ignored",
        )
        .unwrap();
        assert_eq!(
            shell_words::split(discovery.query()).unwrap(),
            [
                "rustc",
                "--print=file-names",
                "--print=crate-name",
                "--emit=link,metadata",
                "-o",
                "products/app.stage.bin",
                "main.rs",
                "--cfg",
                "--emit=dep-info",
            ]
        );
        let contract = discovery
            .resolve(b"compiler_selected_link\ncrate_identity\n")
            .unwrap();
        assert_eq!(
            contract.required_files,
            BTreeSet::from([
                PathBuf::from("products/compiler_selected_link"),
                PathBuf::from("products/app.d"),
                PathBuf::from("products/app.o"),
            ])
        );
        assert!(
            rustc_patterns("rustc main.rs --emit=link,dep-info,obj -o products/app.stage.bin")
                .is_none(),
            "the preflight must bind the compiler-resolved contract"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_rustc_discovery_matches_exact_default_and_emitted_files() {
        use std::time::Duration;
        use tokio::process::Command;

        fn files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(root, &path, found);
                } else if path != root.join("main.rs") {
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let owner = tempfile::tempdir().unwrap();
        let cases = [
            "rustc main.rs",
            "rustc main.rs --crate-type rlib",
            "rustc main.rs --crate-type=rlib,cdylib --out-dir 'products with spaces'",
            "rustc main.rs --emit=metadata",
            "rustc main.rs --emit=asm,dep-info,llvm-bc,llvm-ir,metadata,mir,obj --out-dir dist -Cextra-filename=-v2",
            "rustc main.rs --emit=link,metadata,dep-info --out-dir dist",
            "rustc main.rs --emit=link,dep-info=explicit.d --out-dir dist",
            "rustc main.rs --emit=asm=-,metadata --out-dir dist",
            "rustc --crate-name overridden main.rs --emit=obj,dep-info -Cextra-filename=-v3",
            "rustc main.rs --emit=link,dep-info -o dist/app",
            "rustc main.rs --emit=asm,obj,dep-info,llvm-bc,llvm-ir,mir -o dist/result.stage.bin -Cextra-filename=-v1.2",
            "rustc main.rs --crate-type=rlib,cdylib --emit=link,dep-info -o dist/multitype.ext",
            "rustc main.rs --emit=link,dep-info,metadata=explicit.rmeta -o 'products with spaces/app' --out-dir ignored",
            "rustc --crate-name overridden main.rs --emit=link,metadata,dep-info -o dist/alternate",
            "rustc --crate-name=attribute_name main.rs --emit=metadata,dep-info -o dist/alternate",
            "rustc main.rs --emit=link=explicit,dep-info,obj -o dist/chosen",
            "rustc main.rs --emit=asm=-,obj,dep-info -o dist/stdout",
            "rustc main.rs --emit=asm,obj,dep-info,metadata -Cextra-filename=-v1.2",
        ];
        for (index, command) in cases.into_iter().enumerate() {
            let root = owner.path().join(index.to_string());
            std::fs::create_dir(&root).unwrap();
            let source = if command.contains("--crate-name overridden") {
                "pub fn value() -> u32 { 37 }\nfn main() {}\n"
            } else {
                "#![crate_name = \"attribute_name\"]\npub fn value() -> u32 { 37 }\nfn main() {}\n"
            };
            std::fs::write(root.join("main.rs"), source).unwrap();
            let discovery = RustcOutputDiscovery::for_command(command).unwrap();
            let mut query = Command::new("sh");
            query.args(["-c", discovery.query()]).current_dir(&root);
            let observed = rch_common::ssh::capture_control_output(
                &mut query,
                None,
                8192,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(20),
            )
            .await
            .expect("owned rustc name query failed or exceeded its deadline");
            assert!(observed.status.success(), "{command}: {observed:?}");
            let contract = discovery.resolve(&observed.stdout).unwrap();
            let before = std::fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            assert_eq!(
                before,
                vec![root.join("main.rs")],
                "name query created files or directories"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("main.rs")).unwrap(),
                source
            );
            assert!(contract.verify_staged(&root).is_err());
            for output in &contract.required_files {
                // rustc can write dep-info before creating its output parent.
                std::fs::create_dir_all(root.join(output).parent().unwrap()).unwrap();
            }
            let mut compiler = Command::new("sh");
            compiler.args(["-c", command]).current_dir(&root);
            let output = rch_common::ssh::capture_control_output(
                &mut compiler,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("owned rustc compilation failed or exceeded its deadline");
            assert!(output.status.success(), "{command}: {output:?}");
            let mut emitted = BTreeSet::new();
            files(&root, &root, &mut emitted);
            assert_eq!(contract.required_files, emitted, "{command}");
            contract.verify_staged(&root).unwrap();
            if command.contains("asm=-") {
                assert!(!output.stdout.is_empty(), "stdout-only assembly was lost");
            } else {
                assert!(output.stdout.is_empty(), "compiler stdout was changed");
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    async fn real_rustc_explicit_linux_target_delivers_exact_files_and_runnable_binary() {
        use std::time::Duration;
        use tokio::process::Command;

        fn files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(root, &path, found);
                } else if path != root.join("main.rs") {
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let mut version = Command::new("rustc");
        version.arg("-vV");
        let version = rch_common::ssh::capture_control_output(
            &mut version,
            None,
            8192,
            8192,
            tokio::time::Instant::now() + Duration::from_secs(20),
        )
        .await
        .expect("read the selected compiler's native target");
        assert!(version.status.success(), "{version:?}");
        let version_text = std::str::from_utf8(&version.stdout).unwrap();
        let target = version_text
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .expect("rustc host target");
        assert!(
            rustc_output_selection(&format!("rustc main.rs --target={target}"))
                .unwrap()
                .supported_output_target(),
            "fixture requires one of the supported native Linux toolchains: {target}"
        );

        let owner = tempfile::tempdir().unwrap();
        let specifications = owner.path().join("custom-targets");
        std::fs::create_dir(&specifications).unwrap();
        std::fs::write(
            specifications.join(format!("{target}.json")),
            b"not a valid custom target specification",
        )
        .unwrap();
        let cases = [
            format!(
                "rustc main.rs --target {target} --emit=link,metadata,dep-info \
                 --out-dir 'cross products' -Cextra-filename=-explicit"
            ),
            format!(
                "rustc --crate-name attribute_name main.rs --target={target} --crate-type=rlib \
                 --emit=link,metadata,dep-info -o 'cross products/output.stage.rlib' --out-dir ignored"
            ),
            format!(
                "rustc main.rs --target={target} --crate-type=rlib \
                 --emit 'link=cross products/named[1].rlib,metadata=cross products/named.rmeta,dep-info=cross products/named.d'"
            ),
            format!(
                "rustc main.rs --target {target} --crate-type=rlib,cdylib --out-dir 'cross products'"
            ),
        ];
        for (index, command) in cases.iter().enumerate() {
            let root = owner.path().join(index.to_string());
            std::fs::create_dir(&root).unwrap();
            let source = "#![crate_name = \"attribute_name\"]\npub fn value() -> u32 { 37 }\nfn main() { println!(\"{}\", value()); }\n";
            std::fs::write(root.join("main.rs"), source).unwrap();
            let contract = if let Some(discovery) = RustcOutputDiscovery::for_command(command) {
                let mut query = Command::new("sh");
                query
                    .args(["-c", discovery.query()])
                    .env("RUST_TARGET_PATH", &specifications)
                    .current_dir(&root);
                let observed = rch_common::ssh::capture_control_output(
                    &mut query,
                    None,
                    8192,
                    64 * 1024,
                    tokio::time::Instant::now() + Duration::from_secs(20),
                )
                .await
                .expect("query explicit-target output names without executing the build");
                assert!(observed.status.success(), "{command}: {observed:?}");
                discovery.resolve(&observed.stdout).unwrap()
            } else {
                native_output_contract(
                    Some(rch_common::CompilationKind::Rustc),
                    command,
                    NativeOutputPlatform::Posix,
                )
                .expect("explicit names retain the complete target-specific contract")
            };
            assert_eq!(
                std::fs::read_dir(&root)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect::<Vec<_>>(),
                [root.join("main.rs")],
                "output-name discovery must not emit files or create output directories"
            );
            assert!(contract.verify_staged(&root).is_err());
            for output in &contract.required_files {
                std::fs::create_dir_all(root.join(output).parent().unwrap()).unwrap();
            }
            let mut compiler = Command::new("sh");
            compiler
                .args(["-c", command])
                .env("RUST_TARGET_PATH", &specifications)
                .current_dir(&root);
            let output = rch_common::ssh::capture_control_output(
                &mut compiler,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("compile the bounded explicit-target fixture");
            assert!(output.status.success(), "{command}: {output:?}");
            let mut emitted = BTreeSet::new();
            files(&root, &root, &mut emitted);
            assert_eq!(contract.required_files, emitted, "{command}");
            contract.verify_staged(&root).unwrap();
            assert_eq!(
                std::fs::read_to_string(root.join("main.rs")).unwrap(),
                source
            );
            if index == 0 {
                let mut executable =
                    Command::new(root.join("cross products/attribute_name-explicit"));
                let output = rch_common::ssh::capture_control_output(
                    &mut executable,
                    None,
                    1024,
                    8192,
                    tokio::time::Instant::now() + Duration::from_secs(10),
                )
                .await
                .expect("run the selected explicit-target executable");
                assert!(output.status.success());
                assert_eq!(output.stdout, b"37\n");
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[tokio::test]
    async fn real_rustc_linux_debug_discovery_preserves_complete_outputs() {
        use std::time::Duration;
        use tokio::process::Command;

        fn files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    files(root, &path, found);
                } else if path != root.join("main.rs") {
                    assert!(entry.file_type().unwrap().is_file());
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let mut host_query = Command::new("rustc");
        host_query.arg("--print=host-tuple");
        let host = rch_common::ssh::capture_control_output(
            &mut host_query,
            None,
            1024,
            8192,
            tokio::time::Instant::now() + Duration::from_secs(20),
        )
        .await
        .expect("read the selected compiler's native target");
        assert!(host.status.success(), "{host:?}");
        let host = std::str::from_utf8(&host.stdout).unwrap().trim_end();
        assert!(
            rustc_linux_target(host),
            "fixture requires a supported native Linux compiler"
        );
        let cases = [
            "rustc main.rs -g --emit=link,metadata,dep-info --out-dir products".to_owned(),
            "rustc main.rs -Cdebuginfo=1 --emit=link,metadata,dep-info --out-dir products -Cextra-filename=-limited".to_owned(),
            "rustc main.rs --codegen debuginfo=full --crate-type=rlib --emit 'link=products/lib[1].rlib,metadata=products/lib.rmeta,dep-info=products/lib.d'".to_owned(),
            "rustc --crate-name attribute_name main.rs --codegen=debuginfo=2 --crate-type=rlib --emit=link,metadata,dep-info -o products/debug.stage.rlib -Csplit-debuginfo=off".to_owned(),
            "rustc main.rs --crate-type=rlib,cdylib --out-dir products -Cdebuginfo=line-tables-only".to_owned(),
            format!("rustc main.rs --target={host} -g -Csplit-debuginfo=off --emit=asm,obj,llvm-ir,metadata,dep-info --out-dir products"),
            "rustc main.rs -Cdebuginfo=line-directives-only --emit=obj,dep-info --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --cfg=source_rlib --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --cfg=source_cdylib --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --cfg=source_proc_macro --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --crate-type=rlib,cdylib --out-dir products -Cextra-filename=-v2".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed -o 'products/custom[1].rlib'".to_owned(),
            format!("rustc main.rs --target={host} -g -Csplit-debuginfo=packed --emit=link=products/custom,dep-info=products/custom.d"),
            "rustc main.rs -g -Csplit-debuginfo=packed --crate-type=rlib,cdylib -o products/custom".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=link,obj,dep-info -o products/app.stage.bin".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=link=products/custom,obj,dep-info -o products/app.stage.bin".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=obj,metadata,dep-info --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed -Cdebuginfo=none --out-dir products".to_owned(),
            "rustc main.rs -Cdebuginfo=none -Csplit-debuginfo=packed -g --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed -Csplit-debuginfo=off --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=unpacked -Csplit-debuginfo=packed -Cstrip=symbols --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed -Cstrip=debuginfo --cfg=source_cdylib --cfg=empty_crate --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --out-dir products -Cextra-filename=-v1.2".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --crate-type=rlib,cdylib --out-dir products -Cextra-filename=-v1.2".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --emit=link,obj,dep-info -o products/app.stage.bin -Cextra-filename=-v1.2".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --crate-type=staticlib --out-dir products".to_owned(),
            "rustc main.rs -g -Csplit-debuginfo=packed --test --cfg=source_rlib --out-dir products".to_owned(),
        ];
        let owner = tempfile::tempdir().unwrap();
        for (index, command) in cases.iter().enumerate() {
            let root = owner.path().join(index.to_string());
            std::fs::create_dir(&root).unwrap();
            let source = format!(
                "#![crate_name = \"attribute_name\"]\n{}{}",
                if index == 1 || command.contains("--cfg=source_rlib") {
                    "#![crate_type = \"rlib\"]\n"
                } else if command.contains("--cfg=source_cdylib") {
                    "#![crate_type = \"cdylib\"]\n"
                } else if command.contains("--cfg=source_proc_macro") {
                    "#![crate_type = \"proc-macro\"]\n"
                } else {
                    ""
                },
                if command.contains("--cfg=empty_crate")
                    || command.contains("--cfg=source_proc_macro")
                {
                    ""
                } else {
                    "pub fn value() -> u32 { 37 }\nfn main() { println!(\"{}\", value()); }\n"
                },
            );
            std::fs::write(root.join("main.rs"), &source).unwrap();
            let discovery = RustcOutputDiscovery::for_command(command).unwrap();
            let mut query = Command::new("sh");
            query.args(["-c", discovery.query()]).current_dir(&root);
            let observed = rch_common::ssh::capture_control_output(
                &mut query,
                None,
                8192,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(20),
            )
            .await
            .expect("query debug outputs without executing codegen");
            assert!(observed.status.success(), "{command}: {observed:?}");
            let contract = discovery.resolve(&observed.stdout).unwrap();
            assert_eq!(
                std::fs::read_dir(&root)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect::<Vec<_>>(),
                [root.join("main.rs")],
                "debug discovery must not create outputs or output directories"
            );
            assert!(contract.verify_staged(&root).is_err());
            for output in &contract.required_files {
                std::fs::create_dir_all(root.join(output).parent().unwrap()).unwrap();
            }
            let mut compiler = Command::new("sh");
            compiler.args(["-c", command]).current_dir(&root);
            let output = rch_common::ssh::capture_control_output(
                &mut compiler,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("compile the bounded debug fixture");
            assert!(output.status.success(), "{command}: {output:?}");
            let mut emitted = BTreeSet::new();
            files(&root, &root, &mut emitted);
            assert_eq!(contract.required_files, emitted, "{command}");
            contract.verify_staged(&root).unwrap();
            assert_eq!(
                std::fs::read_to_string(root.join("main.rs")).unwrap(),
                source
            );
            if index == 0 {
                let executable = root.join("products/attribute_name");
                let bytes = std::fs::read(&executable).unwrap();
                assert!(
                    bytes
                        .windows(b".debug_info\0".len())
                        .any(|window| window == b".debug_info\0")
                );
                let mut executable = Command::new(executable);
                let ran = rch_common::ssh::capture_control_output(
                    &mut executable,
                    None,
                    1024,
                    8192,
                    tokio::time::Instant::now() + Duration::from_secs(10),
                )
                .await
                .expect("run the delivered debug executable");
                assert!(ran.status.success());
                assert_eq!(ran.stdout, b"37\n");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_rustc_named_multi_crate_outputs_match_required_contract() {
        use std::time::Duration;
        use tokio::process::Command;

        fn entries(directory: &Path) -> BTreeSet<PathBuf> {
            std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect()
        }

        let owner = tempfile::tempdir().unwrap();
        for (index, command) in [
            "rustc main.rs --crate-type=rlib,cdylib -o products/selected",
            "rustc main.rs --crate-type=rlib,cdylib --emit=link=products/selected",
        ]
        .into_iter()
        .enumerate()
        {
            let root = owner.path().join(index.to_string());
            std::fs::create_dir_all(root.join("products")).unwrap();
            let source =
                "#![crate_name = \"attribute_name\"]\npub fn value() -> u32 { 37 }\nfn main() {}\n";
            std::fs::write(root.join("main.rs"), source).unwrap();
            // With multiple crate types, --print=file-names reports per-type
            // filenames even though an explicit link destination produces only
            // that selected file. The static contract must follow the actual
            // invocation, not substitute the query's incompatible naming rule.
            assert!(RustcOutputDiscovery::for_command(command).is_none());
            let contract = native_output_contract(
                Some(rch_common::CompilationKind::Rustc),
                command,
                NativeOutputPlatform::Posix,
            )
            .unwrap();
            assert_eq!(
                contract.required_files,
                BTreeSet::from([PathBuf::from("products/selected")])
            );
            assert!(contract.verify_staged(&root).is_err());
            let mut compiler = Command::new("sh");
            compiler.args(["-c", command]).current_dir(&root);
            let output = rch_common::ssh::capture_control_output(
                &mut compiler,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("owned rustc compilation failed or exceeded its deadline");
            assert!(output.status.success(), "{command}: {output:?}");
            assert!(output.stdout.is_empty());
            contract.verify_staged(&root).unwrap();
            assert_eq!(
                entries(&root),
                BTreeSet::from([root.join("main.rs"), root.join("products")])
            );
            assert_eq!(
                entries(&root.join("products")),
                BTreeSet::from([root.join("products/selected")])
            );
            assert_eq!(
                std::fs::read_to_string(root.join("main.rs")).unwrap(),
                source
            );
        }
    }

    #[test]
    fn rustc_named_emissions_override_output_and_ignore_out_dir() {
        assert_eq!(
            selected(
                "rustc lib.rs --emit=link,dep-info=reports/inputs.d --out-dir ignored -o dist/libcustom.rlib"
            ),
            vec!["dist/libcustom.rlib", "reports/inputs.d"]
        );
        assert_eq!(
            selected(
                "rustc lib.rs --emit=metadata=old --emit=metadata=out/new.rmeta,mir=out/code.mir -o ignored"
            ),
            vec!["out/code.mir", "out/new.rmeta"]
        );
        assert_eq!(
            selected("rustc lib.rs --emit=asm=-,metadata=out/lib.rmeta"),
            vec!["out/lib.rmeta"]
        );
        assert!(selected("rustc lib.rs --emit=asm -o -").is_empty());
        assert_eq!(selected("rustc lib.rs --emit=asm -o ./-"), vec!["[-]"]);
    }

    #[test]
    fn opaque_rustc_values_cannot_invent_outputs() {
        for command in [
            "rustc lib.rs --cfg '-odecoy' -o real",
            "rustc lib.rs --remap-path-prefix '-o=decoy' -o real",
            "rustc lib.rs -L '-odecoy' -o real",
            "rustc lib.rs --extern '-odecoy' -o real",
            "rustc lib.rs -C 'opt-level=3' -o real",
        ] {
            assert_eq!(selected(command), vec!["real"]);
        }
    }

    #[test]
    fn unresolved_output_names_and_reparsed_commands_keep_legacy_policy() {
        for command in [
            "rustc main.rs",
            "rustc main.rs --out-dir dist",
            "rustc lib.rs --emit=link,metadata -o dist/base",
            "rustc @args -o dist/base",
            "rustc -o app -- @args",
            "rustc main.rs -o first -o second",
            "rustc main.rs --future-option -o decoy",
            "rustc main.rs -g -o app",
            "rustc main.rs -Clink-arg=-oelsewhere -o app",
            "rustc main.rs -Csave-temps -o app",
            "rustc main.rs --codegen=debuginfo=2 -o app",
            "rustc main.rs -Zunstable-options -o app",
            "rustc --version -o decoy",
            "env -C subdir rustc main.rs -o app",
            "env -S 'rustc main.rs -o app'",
            "sh -c 'rustc main.rs -o app'",
            "time -o timing rustc main.rs -o app'",
            "rustc main.rs -o $OUT",
            "rustc main.rs -o $(pwd)/app",
            "rustc main.rs -o app; touch elsewhere",
            "rustc main.rs -o app && echo complete",
            "rustc main.rs -o out/*",
            "rustc main.rs -o out/{a,b}",
            "rustc main.rs -o 'unterminated",
            "rustc main.rs -o /outside/app",
            "rustc main.rs -o ../app",
            "rustc main.rs -o safe/../app",
            "rustc main.rs -o dir/",
        ] {
            assert!(rustc_patterns(command).is_none(), "{command}");
        }
    }

    #[test]
    fn quoted_filenames_are_literal_rsync_patterns_not_filters() {
        assert_eq!(
            selected("rustc main.rs -o 'dist/app[dev]*?'"),
            vec!["dist/app[[]dev[]][*][?]"]
        );
        assert_eq!(selected("rustc main.rs -o '- output'"), vec!["[-] output"]);
        assert_eq!(
            selected(r"rustc main.rs -o 'dist/back\slash'"),
            vec![r"dist/back[\\]slash"]
        );
        assert_eq!(
            selected("rustc main.rs -o 'dist/$literal'"),
            vec!["dist/$literal"]
        );
    }

    #[test]
    fn explicit_project_outputs_survive_unrelated_cargo_target_forwarding() {
        use super::super::{
            get_artifact_patterns, get_custom_target_artifact_patterns,
            get_project_artifact_patterns,
        };
        let kind = Some(rch_common::CompilationKind::Rustc);
        let command = Some("rustc main.rs -o target/direct/app");
        assert_eq!(
            get_artifact_patterns(kind, command),
            vec!["target/direct/app"]
        );
        assert_eq!(
            get_project_artifact_patterns(kind, command, true),
            vec!["target/direct/app"]
        );
        assert!(get_custom_target_artifact_patterns(kind, command).is_empty());
    }

    #[test]
    fn native_drivers_return_explicit_primary_outputs_instead_of_broad_build_globs() {
        use rch_common::CompilationKind;
        for (kind, command) in [
            (CompilationKind::Gcc, "gcc -O2 main.c -o products/app"),
            (
                CompilationKind::Gcc,
                "env -- cc -std=c11 main.c -oproducts/app",
            ),
            (
                CompilationKind::Gcc,
                "/usr/bin/time -f '-o decoy' -- gcc-14 main.c -o products/app",
            ),
            (
                CompilationKind::Gpp,
                "ccache g++-14.2 main.cpp --output=products/app",
            ),
            (CompilationKind::Gpp, "c++ main.cpp -o ./products/app"),
            (CompilationKind::Clang, "clang -O3 main.c -o products/app"),
            (
                CompilationKind::Clangpp,
                "sccache /usr/bin/clang++ main.cpp -o products/app",
            ),
        ] {
            assert_eq!(
                patterns(Some(kind), Some(command)),
                Some(vec!["products/app".into()]),
                "{command}"
            );
        }
        assert!(patterns(Some(CompilationKind::Gcc), Some("echo gcc main.c -o app")).is_none());
        assert!(patterns(Some(CompilationKind::Make), Some("make -o Makefile")).is_none());
    }

    #[test]
    fn native_named_depfiles_and_clang_database_fragments_are_part_of_selection() {
        let native = |command| c_family_patterns(command, &["gcc", "cc"], false).unwrap();
        assert_eq!(
            native("gcc -c main.c -o products/main.o -MMD -MF products/main.d -MP"),
            vec!["products/main.d", "products/main.o"]
        );
        assert_eq!(
            native("gcc main.c -o products/app -MD -MFproducts/all.d"),
            vec!["products/all.d", "products/app"]
        );
        assert_eq!(
            native("gcc main.c -o products/app -MMD -MF -"),
            vec!["products/app"]
        );
        assert_eq!(
            native("gcc main.c -o products/app -MMD -MF ./-"),
            vec!["[-]", "products/app"]
        );
        assert_eq!(
            c_family_patterns(
                "clang main.c -o products/app -MMD -MF products/app.d -MJ products/compile.json",
                &["clang"],
                true
            )
            .unwrap(),
            vec!["products/app", "products/app.d", "products/compile.json"]
        );
        assert_eq!(
            c_family_patterns("clang main.c -o products/app -MJ-", &["clang"], true).unwrap(),
            vec!["products/app"]
        );
        assert_eq!(
            c_family_patterns("clang main.c -o products/app -MJ./-", &["clang"], true).unwrap(),
            vec!["[-]", "products/app"]
        );
    }

    #[test]
    fn native_single_source_default_depfiles_follow_driver_suffix_rules() {
        for driver in ["gcc", "clang"] {
            for mode in ["", "-c", "-S"] {
                for (output, dependency) in [
                    ("products/app", "products/app.d"),
                    ("products/app.bin", "products/app.d"),
                    ("products/archive.part.exe", "products/archive.part.d"),
                    ("products/.hidden", "products/.d"),
                    ("products.v1/app", "products.v1/app.d"),
                ] {
                    let command = format!("{driver} {mode} main.c -MMD -o {output}");
                    let mut expected = vec![output.to_owned(), dependency.to_owned()];
                    expected.sort();
                    assert_eq!(
                        c_family_patterns(&command, &[driver], driver == "clang").unwrap(),
                        expected,
                        "{command}"
                    );
                }
            }
        }
        assert_eq!(
            c_family_patterns("gcc main.c -MD -o 'products/app[dev]*?'", &["gcc"], false).unwrap(),
            vec![
                "products/app[[]dev[]][*][?]",
                "products/app[[]dev[]][*][?].d"
            ]
        );
    }

    #[test]
    fn native_option_values_are_opaque_and_filename_filters_are_literal() {
        for option in ["-D", "-I", "-L", "-include", "-imacros", "-MT", "-MQ"] {
            let command = format!("gcc main.c {option} '-odecoy' -o real");
            assert_eq!(
                c_family_patterns(&command, &["gcc"], false).unwrap(),
                vec!["real"]
            );
        }
        assert_eq!(
            c_family_patterns("gcc main.c -o 'products/app[dev]*?'", &["gcc"], false).unwrap(),
            vec!["products/app[[]dev[]][*][?]"]
        );
        assert_eq!(
            c_family_patterns(
                "clang main.c -o '- output' -MMD -MF 'products/dep[1].d'",
                &["clang"],
                true
            )
            .unwrap(),
            vec!["[-] output", "products/dep[[]1[]].d"]
        );
    }

    #[test]
    fn native_implicit_sidecars_forwarded_options_and_reparsing_do_not_narrow_selection() {
        for command in [
            "gcc main.c",
            "gcc main.c extra.c -o app -MMD",
            "gcc main.o -o app -MMD",
            "gcc main.i -o app -MMD",
            "gcc main.c -x c-header -o app -MMD",
            "gcc main.c -o app -MF unused.d",
            "gcc main.c -o app -MJ clang-only.json",
            "gcc main.c -o first -o second",
            "gcc main.c -o app -MMD -MF first.d -MF second.d",
            "gcc main.c -o app -g",
            "gcc main.c -o app -gsplit-dwarf",
            "gcc main.c -o app --coverage",
            "gcc main.c -o app -save-temps",
            "gcc main.c -o app -Wl,-o,other",
            "gcc main.c -o app -Wa,--MD,other.d",
            "gcc main.c -o app -Wp,-MMD,other.d",
            "gcc main.c -o app -Xlinker -oother",
            "gcc main.c -o app -fsyntax-only",
            "gcc main.c -o -",
            "gcc @args -o app",
            "gcc -o app -- @args",
            "env DEPENDENCIES_OUTPUT=hidden.d gcc main.c -o app",
            "SUNPRO_DEPENDENCIES=hidden.d gcc main.c -o app",
            "env -C elsewhere gcc main.c -o app",
            "gcc main.c -o $OUT",
            "gcc main.c -o products/*",
            "gcc main.c -o ../app",
            "gcc main.c -o /tmp/app",
        ] {
            assert!(
                c_family_patterns(command, &["gcc"], false).is_none(),
                "{command}"
            );
        }
        for command in [
            "clang main.c -o app -object-file-name=other",
            "clang main.c -o app -objcmt-migrate-all",
            "clang main.c -o app -Xclang -emit-pch",
            "clang main.c -o app -MJ first.json -MJ second.json",
        ] {
            assert!(
                c_family_patterns(command, &["clang"], true).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn native_artifacts_and_depfiles_remain_project_rooted_under_custom_target_sync() {
        use super::super::{get_custom_target_artifact_patterns, get_project_artifact_patterns};
        use rch_common::CompilationKind;
        for (kind, driver) in [
            (CompilationKind::Gcc, "gcc"),
            (CompilationKind::Gpp, "g++"),
            (CompilationKind::Clang, "clang"),
            (CompilationKind::Clangpp, "clang++"),
        ] {
            let command =
                format!("{driver} main.c -o target/native/app -MMD -MF target/native/app.d");
            assert_eq!(
                get_project_artifact_patterns(Some(kind), Some(&command), true),
                vec!["target/native/app", "target/native/app.d"]
            );
            assert!(get_custom_target_artifact_patterns(Some(kind), Some(&command)).is_empty());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_native_preprocessing_outputs_refresh_named_files_through_production_filters() {
        use rch_common::CompilationKind;
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                64 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(20),
            )
            .await
            .expect("gcc, clang and rsync must complete the named preprocessing regression");
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        fn emitted_files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path == root.join("src") {
                    continue;
                }
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    emitted_files(root, &path, found);
                } else {
                    assert!(kind.is_file(), "unexpected output: {}", path.display());
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let root = tempfile::tempdir().unwrap().keep();
        for (driver, kind) in [
            ("gcc", CompilationKind::Gcc),
            ("clang", CompilationKind::Clang),
        ] {
            for (case, (arguments, expected)) in [
                (
                    vec![
                        "-E",
                        "-P",
                        "src/main.c",
                        "-o",
                        "generated/preprocessed [dev]*?.i",
                    ],
                    "generated/preprocessed [dev]*?.i",
                ),
                (
                    vec!["-E", "-P", "src/empty.c", "-o", "generated/empty.i"],
                    "generated/empty.i",
                ),
                (
                    vec![
                        "-M",
                        "src/main.c",
                        "-MF",
                        "dependencies/all.d",
                        "-MP",
                        "-MT",
                        "unit.o",
                    ],
                    "dependencies/all.d",
                ),
                (
                    vec![
                        "-MM",
                        "src/main.c",
                        "-o",
                        "dependencies/user.dep",
                        "-MQ",
                        "unit.o",
                    ],
                    "dependencies/user.dep",
                ),
                (
                    vec![
                        "-MM",
                        "-MG",
                        "src/missing.c",
                        "-MF",
                        "dependencies/generated.d",
                    ],
                    "dependencies/generated.d",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let base = root.join(format!("{driver}-{case}"));
                let source = base.join("worker");
                let caller = base.join("caller");
                for directory in ["src", "generated", "dependencies"] {
                    std::fs::create_dir_all(source.join(directory)).unwrap();
                    std::fs::create_dir_all(caller.join(directory)).unwrap();
                }
                std::fs::write(source.join("src/header.h"), b"#define VALUE 37\n").unwrap();
                std::fs::write(
                    source.join("src/main.c"),
                    b"#include \"header.h\"\nint value(void) { return VALUE; }\n",
                )
                .unwrap();
                std::fs::write(source.join("src/empty.c"), b"").unwrap();
                std::fs::write(source.join("src/missing.c"), b"#include \"generated.h\"\n")
                    .unwrap();
                std::fs::write(caller.join("src/main.c"), b"caller source sentinel\n").unwrap();
                std::fs::write(caller.join(expected), b"stale caller output\n").unwrap();
                let command =
                    shell_words::join(std::iter::once(driver).chain(arguments.iter().copied()));
                let contract =
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap();
                assert_eq!(
                    contract.required_files,
                    BTreeSet::from([PathBuf::from(expected)])
                );
                assert!(contract.verify_staged(&source).is_err());
                let mut compiler = Command::new(driver);
                compiler
                    .args(&arguments)
                    .current_dir(&source)
                    .env_remove("DEPENDENCIES_OUTPUT")
                    .env_remove("SUNPRO_DEPENDENCIES")
                    .env_remove("CCC_OVERRIDE_OPTIONS");
                run(&mut compiler).await;
                let mut emitted = BTreeSet::new();
                emitted_files(&source, &source, &mut emitted);
                assert_eq!(contract.required_files, emitted, "{command}");
                contract.verify_staged(&source).unwrap();
                let bytes = std::fs::read(source.join(expected)).unwrap();
                if case == 1 {
                    // GNU GCC emits zero bytes; Clang may retain a newline.
                    assert!(bytes.iter().all(u8::is_ascii_whitespace));
                } else if case == 0 {
                    assert!(String::from_utf8_lossy(&bytes).contains("return 37;"));
                } else {
                    let header = if case == 4 {
                        "generated.h"
                    } else {
                        "src/header.h"
                    };
                    assert!(String::from_utf8_lossy(&bytes).contains(header));
                }
                std::fs::write(source.join("foreign.o"), b"unrelated object\n").unwrap();
                std::fs::write(
                    source.join("generated/preprocessed dOTHER1.i"),
                    b"glob decoy\n",
                )
                .unwrap();
                let restored: NativeOutputContract =
                    serde_json::from_slice(&serde_json::to_vec(&contract).unwrap()).unwrap();
                let patterns = restored.patterns().unwrap();
                let pipeline = crate::transfer::TransferPipeline::new(
                    caller.clone(),
                    "named-preprocessing".to_owned(),
                    "test-source".to_owned(),
                    rch_common::TransferConfig::default(),
                );
                assert!(
                    pipeline
                        .validate_staged_artifact_paths(
                            &[PathBuf::from(expected)],
                            &crate::transfer::default_c_cpp_artifact_patterns(),
                        )
                        .is_err(),
                    "the legacy policy cannot refresh this caller-owned destination"
                );
                let mut rsync = pipeline.local_artifact_retrieval_for_test(
                    &rch_common::WorkerConfig::default(),
                    &source,
                    &patterns,
                );
                run(&mut rsync).await;
                restored.verify_staged(&caller).unwrap();
                assert_eq!(
                    std::fs::read(caller.join(expected)).unwrap(),
                    bytes,
                    "{command}"
                );
                assert_eq!(
                    std::fs::read(caller.join("src/main.c")).unwrap(),
                    b"caller source sentinel\n"
                );
                assert!(!caller.join("foreign.o").exists());
                assert!(!caller.join("generated/preprocessed dOTHER1.i").exists());
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_implicit_native_dependency_outputs_refresh_every_file_without_decoys() {
        use rch_common::CompilationKind;
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                64 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(20),
            )
            .await
            .expect("gcc, clang and rsync must complete the native dependency regression");
            assert!(output.status.success(), "{output:?}");
            output
        }

        fn emitted_files(root: &Path, directory: &Path, found: &mut BTreeSet<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path == root.join("src") {
                    continue;
                }
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    emitted_files(root, &path, found);
                } else {
                    assert!(
                        kind.is_file(),
                        "unexpected compiler output: {}",
                        path.display()
                    );
                    found.insert(path.strip_prefix(root).unwrap().to_owned());
                }
            }
        }

        let root = tempfile::tempdir().unwrap().keep();
        for (driver, kind) in [
            ("gcc", CompilationKind::Gcc),
            ("clang", CompilationKind::Clang),
        ] {
            for (mode, mut arguments) in [
                ("objects", vec!["-c", "-MMD", "src/main.c", "src/helper.c"]),
                ("assembly", vec!["-S", "-MD", "src/main.c"]),
                (
                    "named",
                    vec!["-c", "-MMD", "src/main.c", "-MF", "reports/input [dev]*?.d"],
                ),
                ("stdout", vec!["-c", "-MMD", "src/main.c", "-MF", "-"]),
            ] {
                if driver == "clang" && mode == "named" {
                    arguments.extend(["-MJ", "reports/compile [dev]*?.json"]);
                }
                let source = root.join(driver).join(mode).join("worker");
                let caller = root.join(driver).join(mode).join("caller");
                for base in [&source, &caller] {
                    std::fs::create_dir_all(base.join("src")).unwrap();
                    std::fs::create_dir_all(base.join("reports")).unwrap();
                }
                std::fs::write(source.join("src/message.h"), b"#define VALUE 37\n").unwrap();
                std::fs::write(
                    source.join("src/main.c"),
                    b"#include \"message.h\"\nint main(void) { return VALUE == 37 ? 0 : 1; }\n",
                )
                .unwrap();
                std::fs::write(
                    source.join("src/helper.c"),
                    b"#include \"message.h\"\nint helper(void) { return VALUE; }\n",
                )
                .unwrap();
                std::fs::write(caller.join("src/main.c"), b"caller source sentinel\n").unwrap();
                let command =
                    shell_words::join(std::iter::once(driver).chain(arguments.iter().copied()));
                let contract =
                    native_output_contract(Some(kind), &command, NativeOutputPlatform::Posix)
                        .unwrap();
                assert!(contract.verify_staged(&source).is_err());
                let mut compiler = Command::new(driver);
                compiler
                    .args(&arguments)
                    .current_dir(&source)
                    .env_remove("DEPENDENCIES_OUTPUT")
                    .env_remove("SUNPRO_DEPENDENCIES")
                    .env_remove("CCC_OVERRIDE_OPTIONS");
                let output = run(&mut compiler).await;
                if mode == "stdout" {
                    assert!(String::from_utf8_lossy(&output.stdout).contains("src/message.h"));
                }
                let mut emitted = BTreeSet::new();
                emitted_files(&source, &source, &mut emitted);
                assert_eq!(contract.required_files, emitted, "{command}");
                contract.verify_staged(&source).unwrap();
                for relative in &contract.required_files {
                    std::fs::write(caller.join(relative), b"stale caller artifact\n").unwrap();
                }
                std::fs::write(source.join("foreign.o"), b"unrelated object\n").unwrap();
                std::fs::write(source.join("reports/input dOTHER1.d"), b"wildcard decoy\n")
                    .unwrap();
                let patterns = contract.patterns().unwrap();
                let pipeline = crate::transfer::TransferPipeline::new(
                    caller.clone(),
                    "implicit-dependencies".to_owned(),
                    "test-source".to_owned(),
                    rch_common::TransferConfig::default(),
                );
                pipeline
                    .validate_staged_artifact_paths(
                        &contract.required_files.iter().cloned().collect::<Vec<_>>(),
                        &patterns,
                    )
                    .unwrap();
                // Use production filters, including the source-integrity
                // exclusions that previously kept existing depfiles stale.
                // Only the source operand is local instead of SSH-backed.
                let mut rsync = pipeline.local_artifact_retrieval_for_test(
                    &rch_common::WorkerConfig::default(),
                    &source,
                    &patterns,
                );
                run(&mut rsync).await;
                contract.verify_staged(&caller).unwrap();
                for relative in &contract.required_files {
                    let delivered = std::fs::read(caller.join(relative)).unwrap();
                    assert_eq!(
                        delivered,
                        std::fs::read(source.join(relative)).unwrap(),
                        "{command}: output {} was not refreshed",
                        relative.display(),
                    );
                    if relative
                        .extension()
                        .is_some_and(|extension| extension == "d")
                    {
                        assert!(String::from_utf8_lossy(&delivered).contains("src/message.h"));
                    }
                }
                assert_eq!(
                    std::fs::read(caller.join("src/main.c")).unwrap(),
                    b"caller source sentinel\n"
                );
                assert!(!caller.join("foreign.o").exists());
                assert!(!caller.join("reports/input dOTHER1.d").exists());
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_native_builds_return_runnable_outputs_and_named_sidecars_without_decoys() {
        use super::super::get_project_artifact_patterns;
        use rch_common::CompilationKind;
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            command.stdin(Stdio::null()).kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(20), command.output())
                .await
                .expect("owned native artifact fixture exceeded its deadline")
                .expect("gcc, clang and rsync are required for the native artifact regression");
            assert!(output.status.success(), "{output:?}");
            output
        }

        let root = tempfile::tempdir().unwrap().keep();
        for (driver, kind, named_dependency) in [
            ("gcc", CompilationKind::Gcc, true),
            ("gcc", CompilationKind::Gcc, false),
            ("clang", CompilationKind::Clang, true),
            ("clang", CompilationKind::Clang, false),
        ] {
            // macOS: Homebrew's LLVM clang defaults to the Command Line Tools
            // SDK, absent on Xcode-only Macs. Linux keeps the requirement.
            if cfg!(target_os = "macos") {
                let probe = root.join(format!("{driver}-probe.c"));
                std::fs::write(
                    &probe,
                    b"#include <stdio.h>\nint main(void) { return 0; }\n",
                )
                .unwrap();
                let compiles = Command::new(driver)
                    .arg(&probe)
                    .arg("-o")
                    .arg(probe.with_extension("out"))
                    .stdin(Stdio::null())
                    .output()
                    .await
                    .is_ok_and(|output| output.status.success());
                if !compiles {
                    eprintln!("skipping {driver}: it cannot build a <stdio.h> program on this Mac");
                    continue;
                }
            }
            let mode = if named_dependency { "named" } else { "default" };
            let source = root.join(driver).join(mode).join("worker");
            let local = root.join(driver).join(mode).join("local");
            for base in [&source, &local] {
                std::fs::create_dir_all(base.join("products")).unwrap();
            }
            std::fs::write(source.join("main.c"),
                b"#include <stdio.h>\n#include \"message.h\"\nint main(void) { puts(MESSAGE); return 0; }\n").unwrap();
            std::fs::write(
                source.join("message.h"),
                b"#define MESSAGE \"remote-artifact-ok\"\n",
            )
            .unwrap();
            std::fs::write(local.join("main.c"), b"local source sentinel\n").unwrap();
            let binary = "products/app[dev]*?";
            let depfile = if named_dependency {
                "products/app.d"
            } else {
                "products/app[dev]*?.d"
            };
            let fragment = "products/app.compile.json";
            let mut argv = vec!["main.c", "-O2", "-MMD", "-o", binary];
            if named_dependency {
                argv.extend(["-MF", depfile]);
            }
            let mut files = vec![binary, depfile];
            if driver == "clang" {
                argv.extend(["-MJ", fragment]);
                files.push(fragment);
            }
            let mut compiler = Command::new(driver);
            compiler
                .args(&argv)
                .current_dir(&source)
                .env_remove("DEPENDENCIES_OUTPUT")
                .env_remove("SUNPRO_DEPENDENCIES");
            run(&mut compiler).await;
            std::fs::write(local.join(binary), b"stale local output").unwrap();
            std::fs::write(source.join("products/appdOTHER1"), b"wildcard decoy").unwrap();
            std::fs::write(source.join("products/foreign.o"), b"unrelated object").unwrap();
            let command = shell_words::join(std::iter::once(driver).chain(argv.iter().copied()));
            let patterns = get_project_artifact_patterns(Some(kind), Some(&command), true);
            assert_eq!(patterns.len(), files.len());
            for _ in 0..2 {
                // Repeated transfer must also preserve the no-op/current case.
                let mut rsync = Command::new("rsync");
                rsync.args([
                    "-a",
                    "--checksum",
                    "--no-owner",
                    "--no-group",
                    "--safe-links",
                    "--prune-empty-dirs",
                    "--include=*/",
                ]);
                for pattern in &patterns {
                    assert!(!pattern.starts_with("- "));
                    rsync.arg(format!("--include=/{pattern}"));
                }
                rsync
                    .arg("--exclude=*")
                    .arg(format!("{}/", source.display()))
                    .arg(format!("{}/", local.display()));
                run(&mut rsync).await;
                for path in &files {
                    assert_eq!(
                        std::fs::read(local.join(path)).unwrap(),
                        std::fs::read(source.join(path)).unwrap()
                    );
                }
                assert!(
                    std::fs::read_to_string(local.join(depfile))
                        .unwrap()
                        .contains("message.h")
                );
                assert_eq!(
                    std::fs::read(local.join("main.c")).unwrap(),
                    b"local source sentinel\n"
                );
                assert!(!local.join("products/appdOTHER1").exists());
                assert!(!local.join("products/foreign.o").exists());
                let mut executable = Command::new(local.join(binary));
                assert_eq!(run(&mut executable).await.stdout, b"remote-artifact-ok\n");
            }
            if driver == "clang" {
                // -MJ is a comma-terminated fragment, not a complete database.
                let fragment = std::fs::read_to_string(local.join(fragment)).unwrap();
                let database = format!("[{}]", fragment.trim().trim_end_matches(','));
                let records: serde_json::Value = serde_json::from_str(&database).unwrap();
                assert_eq!(records[0]["file"], "main.c");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_rsync_returns_named_rustc_outputs_without_source_or_wildcard_decoys() {
        use super::super::get_project_artifact_patterns;
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;

        let root = tempfile::tempdir().unwrap().keep();
        let source = root.join("worker");
        let local = root.join("local");
        for base in [&source, &local] {
            std::fs::create_dir_all(base.join("dist")).unwrap();
        }
        let binary = "dist/app[dev]*?";
        std::fs::write(source.join(binary), b"new compiled artifact\0\xff").unwrap();
        std::fs::write(local.join(binary), b"old local artifact").unwrap();
        std::fs::write(source.join("dist/inputs.d"), b"artifact: main.rs\n").unwrap();
        std::fs::write(source.join("dist/appdOTHER1"), b"wildcard decoy").unwrap();
        std::fs::write(source.join("dist/main.rs"), b"foreign source").unwrap();
        std::fs::write(local.join("dist/main.rs"), b"local source sentinel\n").unwrap();
        let patterns = get_project_artifact_patterns(
            Some(rch_common::CompilationKind::Rustc),
            Some("rustc main.rs --emit=link,dep-info=dist/inputs.d -o 'dist/app[dev]*?'"),
            true,
        );
        let mut command = Command::new("rsync");
        command.args([
            "-a",
            "--checksum",
            "--no-owner",
            "--no-group",
            "--safe-links",
            "--prune-empty-dirs",
            "--include=*/",
        ]);
        for pattern in &patterns {
            assert!(!pattern.starts_with("- "));
            command.arg(format!("--include=/{pattern}"));
        }
        command
            .arg("--exclude=*")
            .arg(format!("{}/", source.display()))
            .arg(format!("{}/", local.display()))
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(10), command.output())
            .await
            .expect("rsync deadline")
            .expect("rsync is required for artifact delivery tests");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read(local.join(binary)).unwrap(),
            b"new compiled artifact\0\xff"
        );
        assert_eq!(
            std::fs::read(local.join("dist/inputs.d")).unwrap(),
            b"artifact: main.rs\n"
        );
        assert_eq!(
            std::fs::read(local.join("dist/main.rs")).unwrap(),
            b"local source sentinel\n"
        );
        assert!(!local.join("dist/appdOTHER1").exists());
        assert!(!local.join("target").exists());
    }
}
