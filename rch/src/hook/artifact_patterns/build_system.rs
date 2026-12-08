//! Exact graph outputs for Ninja, CMake Unix Makefiles and Ninja-backed Meson.
//!
//! A build directory can contain source files, and its graph may write outputs
//! in a sibling directory. Neither -C nor --build authorizes recursive copies.
//! Query the settled graph after a successful build and add its real output
//! paths to the existing project retrieval policy. That policy still returns
//! undeclared sidecars from known build roots. Backend regeneration rules
//! retain worker paths and must not replace a caller's local build graph.
//! Direct Ninja builds with a self-contained static manifest also exclude
//! declared outputs outside their selected graph when optional probes prove
//! its scope. Imported/dynamic graphs retain the established policy, as do
//! unsupported graph shapes. Outputs remain optional files, not a
//! required-file contract; runtime and source-integrity filters still apply.

use super::direct_compiler::{compiler_arguments, literal_file_pattern};
use rch_common::CompilationKind;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Bound each worker query and parser together. Optional graph evidence has
/// its own budget and never consumes the authoritative inventory's allowance.
pub(in crate::hook) const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_TARGETS: usize = 16_384;
const MAX_PATH_BYTES: usize = 4096;
const OUTPUT_HEADER: &str = "RCH_NINJA_OUTPUTS_V1";
const GRAPH_HEADER: &str = "RCH_NINJA_SELECTED_GRAPH_V1";
const SCOPE_HEADER: &str = "RCH_NINJA_SCOPE_V1";
const SCOPE_END: &str = "RCH_NINJA_SCOPE_END_V1";
const MAX_SCOPE_QUERY_BYTES: usize = 64 * 1024;

pub(in crate::hook) struct BuildSystemOutputDiscovery {
    directory: PathBuf,
    query: String,
    scope_command: Option<(Vec<String>, String)>,
    selection_query: Option<String>,
}

impl BuildSystemOutputDiscovery {
    pub(in crate::hook) fn for_command(
        kind: Option<CompilationKind>,
        command: &str,
    ) -> Option<Self> {
        let executable = match kind? {
            CompilationKind::CmakeBuild => "cmake",
            CompilationKind::Ninja => "ninja",
            CompilationKind::Meson => "meson",
            _ => return None,
        };
        let arguments = compiler_arguments(command, &[executable])?;
        let (directory, manifest, configuration, targets) = match executable {
            "cmake" => {
                let (directory, configuration) = cmake_directory(&arguments)?;
                (directory, "build.ninja".into(), configuration, None)
            }
            "ninja" => {
                let (directory, manifest, targets) = changed_directory(&arguments, false)?;
                (directory, manifest, None, Some(targets))
            }
            "meson" => {
                if arguments.first()?.as_str() != "compile" {
                    return None;
                }
                let (directory, manifest, _) = changed_directory(&arguments[1..], true)?;
                (directory, manifest, None, None)
            }
            _ => return None,
        };
        let directory = selected_directory(&directory)?;
        // compiler_arguments already validated the literal shell grammar.
        // Preserve environment and other transparent wrapper operands.
        let mut words = shell_words::split(command).ok()?;
        let executable_index = words.len().checked_sub(arguments.len() + 1)?;
        words.truncate(executable_index + 1);
        if executable != "ninja" {
            words[executable_index] = "ninja".into();
        }
        let ninja = manifest_query(&directory, &manifest, &words)?;
        let scope_command = if targets.is_some() {
            Some((
                ninja_command(&directory, &manifest, &words),
                static_manifest_guard(&directory, &manifest)?,
            ))
        } else {
            None
        };
        let selection_query = if let (Some(targets), Some((command, guard))) =
            (targets, scope_command.as_ref())
        {
            let mut command = command.clone();
            command.extend(["-t".into(), "graph".into()]);
            command.extend(targets);
            let query = format!(
                "if {guard}; then printf '%s\\n' '{GRAPH_HEADER}' && pwd -L && pwd -P && {} 2>&1; else exit 3; fi",
                super::super::join_exec_command(&command),
            );
            (query.len() <= MAX_SCOPE_QUERY_BYTES).then_some(query)
        } else {
            None
        };
        let query = if executable == "cmake" {
            let (multi, legacy) = if let Some(configuration) = configuration {
                let manifest = format!("build-{configuration}.ninja");
                let selected = manifest_query(&directory, &manifest, &words)?;
                let path = relative_output(&directory, &manifest)?;
                let path = shell_words::quote(path.to_str()?);
                let legacy = format!(
                    "if test -e {path} || test -L {path}; then {selected}; else {ninja}; fi"
                );
                (selected, legacy)
            } else {
                (ninja.clone(), ninja.clone())
            };
            cmake_backend_query(&directory, &words, &ninja, &multi, &legacy)?
        } else {
            ninja
        };
        Some(Self {
            directory,
            query,
            scope_command,
            selection_query,
        })
    }

    pub(in crate::hook) fn query(&self) -> &str {
        &self.query
    }

    /// A graph can have many more source nodes than declared outputs. Keep
    /// this bounded optional probe separate from the inventory query.
    pub(in crate::hook) fn selection_query(&self) -> Option<&str> {
        self.selection_query.as_deref()
    }

    /// Ninja's graph tool omits validation dependencies. Query each selected
    /// declared node before treating that graph as a publication scope.
    /// Unresolved co-outputs and ambiguous/oversized operands keep the old policy.
    pub(in crate::hook) fn scope_query(
        &self,
        stdout: &[u8],
        graph_reply: &[u8],
    ) -> anyhow::Result<Option<String>> {
        let listing = OutputListing::parse(stdout)?;
        let Some(selected) = listing.selected_graph(graph_reply)? else {
            return Ok(None);
        };
        let Some((command, guard)) = self.scope_command.as_ref() else {
            return Ok(None);
        };
        let targets = listing.selected_targets(&selected);
        if targets.is_empty()
            || targets
                .iter()
                .any(|target| target.ends_with('^') || target.starts_with(char::is_whitespace))
        {
            return Ok(None);
        }
        let mut command = command.clone();
        command.extend(["-t".into(), "query".into()]);
        command.extend(targets.into_iter().map(str::to_owned));
        let query = format!(
            "if {guard}; then printf '%s\\n' '{SCOPE_HEADER}' && pwd -L && pwd -P && {} 2>&1 && printf '%s\\n' '{SCOPE_END}'; else exit 3; fi",
            super::super::join_exec_command(&command),
        );
        Ok((query.len() <= MAX_SCOPE_QUERY_BYTES).then_some(query))
    }

    /// Every returned include names a file that the actual graph declares as
    /// an output. Regeneration files receive exact exclusions. Phony aliases,
    /// source inputs and the selected directory itself never acquire new
    /// publication authority from this query.
    pub(in crate::hook) fn resolve(&self, stdout: &[u8]) -> anyhow::Result<Vec<String>> {
        self.output_patterns(&OutputListing::parse(stdout)?, None)
    }

    /// Optional evidence can narrow a valid inventory, but cannot make it
    /// unavailable. Unsupported, malformed, truncated or changed proofs keep
    /// the legacy result; an invalid authoritative inventory still fails.
    pub(in crate::hook) fn resolve_with_scope(
        &self,
        stdout: &[u8],
        graph_reply: &[u8],
        scope_reply: &[u8],
    ) -> anyhow::Result<Vec<String>> {
        let listing = OutputListing::parse(stdout)?;
        let legacy = self.output_patterns(&listing, None)?;
        let narrowed: anyhow::Result<Option<Vec<String>>> = (|| {
            if self.scope_query(stdout, graph_reply)?.is_none() {
                return Ok(None);
            }
            let Some(selected) = listing.selected_graph(graph_reply)? else {
                return Ok(None);
            };
            if !listing.verify_scope(&selected, scope_reply)? {
                return Ok(None);
            }
            self.output_patterns(&listing, Some(&selected)).map(Some)
        })();
        Ok(narrowed.ok().flatten().unwrap_or(legacy))
    }

    fn output_patterns(
        &self,
        listing: &OutputListing<'_>,
        selected: Option<&BTreeSet<&str>>,
    ) -> anyhow::Result<Vec<String>> {
        use anyhow::Context;
        let mut outputs = BTreeSet::new();
        let mut excluded = BTreeSet::new();
        let mut unselected = BTreeSet::new();
        for &(name, rule) in &listing.outputs {
            // Backend regeneration writes worker-specific files. Match the
            // rule, not a suffix: custom outputs can legitimately be .cmake
            // or .ninja assets. Phony aliases are never transferable files.
            if rule == "phony" {
                continue;
            }
            let regeneration = matches!(rule, "RERUN_CMAKE" | "REGENERATE_BUILD");
            let path = if Path::new(name).is_absolute() {
                // Strip complete components from the roots captured by the
                // inventory query, never a textual prefix.
                let relative = Path::new(name)
                    .strip_prefix(&listing.logical_root)
                    .or_else(|_| Path::new(name).strip_prefix(&listing.physical_root));
                if regeneration && relative.is_err() {
                    continue;
                }
                relative
                    .ok()
                    .and_then(Path::to_str)
                    .and_then(|relative| relative_output(Path::new(""), relative))
            } else {
                relative_output(&self.directory, name)
            }
            .context("Ninja output leaves the project or has an ambiguous path")?;
            let pattern = literal_file_pattern(path.to_str().context("non-UTF-8 Ninja output")?)
                .context("invalid Ninja output filename")?;
            if regeneration {
                // Anchor exact exclusions so a same-named output elsewhere
                // remains governed by its own graph and the established policy.
                excluded.insert(format!("- /{pattern}"));
            } else if selected.is_some_and(|selected| !selected.contains(name)) {
                unselected.insert(pattern);
            } else {
                outputs.insert(pattern);
            }
        }
        // Relative, logical-root and physical-root graph names can describe
        // the same local file. A selected spelling wins over an unselected
        // alias; regeneration exclusions retain their higher priority.
        excluded.extend(
            unselected
                .difference(&outputs)
                .map(|pattern| format!("- /{pattern}")),
        );
        let mut patterns: Vec<_> = excluded.into_iter().chain(outputs).collect();
        if !patterns.is_empty() {
            super::clean_overlay::exclude_source_archive(&mut patterns);
        }
        Ok(patterns)
    }
}

struct OutputListing<'a> {
    logical_root: PathBuf,
    physical_root: PathBuf,
    outputs: Vec<(&'a str, &'a str)>,
    ninja: bool,
}

impl<'a> OutputListing<'a> {
    fn parse(stdout: &'a [u8]) -> anyhow::Result<Self> {
        use anyhow::Context;
        let mut lines = bounded_reply(stdout)?.split_terminator('\n');
        let header = lines.next();
        anyhow::ensure!(
            header == Some(OUTPUT_HEADER)
                || header == Some(rch_common::cmake_outputs::OUTPUT_HEADER),
            "missing build output-root header"
        );
        let logical_root = lines
            .next()
            .and_then(absolute_root)
            .context("invalid Ninja logical output root")?;
        let physical_root = lines
            .next()
            .and_then(absolute_root)
            .context("invalid Ninja physical output root")?;
        let mut outputs = Vec::new();
        for line in lines {
            anyhow::ensure!(
                outputs.len() < MAX_TARGETS,
                "Ninja output listing exceeds target limit"
            );
            let (path, rule) = line
                .rsplit_once(": ")
                .context("malformed Ninja output listing")?;
            anyhow::ensure!(
                !rule.is_empty()
                    && !rule.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                    && !line.chars().any(char::is_control),
                "invalid Ninja output rule"
            );
            outputs.push((path, rule));
        }
        Ok(Self {
            logical_root,
            physical_root,
            outputs,
            ninja: header == Some(OUTPUT_HEADER),
        })
    }

    fn selected_graph<'g>(&self, stdout: &'g [u8]) -> anyhow::Result<Option<BTreeSet<&'g str>>> {
        anyhow::ensure!(self.ninja, "Ninja scope requires a Ninja output inventory");
        let mut lines = bounded_reply(stdout)?.split_terminator('\n');
        anyhow::ensure!(
            lines.next() == Some(GRAPH_HEADER),
            "missing selected Ninja graph header"
        );
        anyhow::ensure!(
            lines.next().and_then(absolute_root).as_ref() == Some(&self.logical_root)
                && lines.next().and_then(absolute_root).as_ref() == Some(&self.physical_root),
            "selected Ninja graph changed its invocation roots"
        );
        let declared = self.outputs.iter().map(|&(path, _)| path).collect();
        selected_graph(lines, &declared)
    }

    fn selected_targets(&self, selected: &BTreeSet<&str>) -> BTreeSet<&'a str> {
        self.outputs
            .iter()
            .filter_map(|&(path, _)| selected.contains(path).then_some(path))
            .collect()
    }

    /// A complete query receipt covers every selected build edge. Validation
    /// dependencies are absent from Ninja's graph output; changed rules or
    /// newly discovered inputs also make that earlier graph insufficient.
    fn verify_scope(&self, selected: &BTreeSet<&str>, stdout: &[u8]) -> anyhow::Result<bool> {
        use anyhow::Context;
        let mut lines = bounded_reply(stdout)?.split_terminator('\n').peekable();
        anyhow::ensure!(
            lines.next() == Some(SCOPE_HEADER),
            "missing Ninja scope header"
        );
        anyhow::ensure!(
            lines.next().and_then(absolute_root).as_ref() == Some(&self.logical_root)
                && lines.next().and_then(absolute_root).as_ref() == Some(&self.physical_root),
            "Ninja scope query changed its invocation roots"
        );
        let mut complete = true;
        for target in self.selected_targets(selected) {
            anyhow::ensure!(
                lines.next().and_then(|line| line.strip_suffix(':')) == Some(target),
                "incomplete Ninja scope target receipt"
            );
            let rule = lines
                .next()
                .and_then(|line| line.strip_prefix("  input: "))
                .context("missing Ninja scope input rule")?;
            complete &= self.outputs.contains(&(target, rule));
            while let Some(input) = lines.peek().and_then(|line| line.strip_prefix("    ")) {
                let input = input
                    .strip_prefix("|| ")
                    .or_else(|| input.strip_prefix("| "))
                    .unwrap_or(input);
                complete &= selected.contains(input);
                lines.next();
            }
            if lines.peek() == Some(&"  validations:") {
                complete = false;
                lines.next();
                while lines.peek().is_some_and(|line| line.starts_with("    ")) {
                    lines.next();
                }
            }
            anyhow::ensure!(
                lines.next() == Some("  outputs:"),
                "missing Ninja scope outputs"
            );
            while lines.peek().is_some_and(|line| line.starts_with("    ")) {
                lines.next();
            }
            if lines.peek() == Some(&"  validation for:") {
                lines.next();
                while lines.peek().is_some_and(|line| line.starts_with("    ")) {
                    lines.next();
                }
            }
        }
        anyhow::ensure!(
            lines.next() == Some(SCOPE_END) && lines.next().is_none(),
            "incomplete Ninja scope receipt"
        );
        Ok(complete)
    }
}

fn bounded_reply(stdout: &[u8]) -> anyhow::Result<&str> {
    use anyhow::Context;
    anyhow::ensure!(
        stdout.len() <= MAX_OUTPUT_BYTES && (stdout.is_empty() || stdout.ends_with(b"\n")),
        "incomplete or oversized Ninja output listing"
    );
    let text = std::str::from_utf8(stdout).context("non-UTF-8 Ninja output listing")?;
    anyhow::ensure!(
        !text.chars().any(|ch| ch != '\n' && ch.is_control()),
        "invalid control character in Ninja output listing"
    );
    Ok(text)
}

/// Ninja references every co-output, but does not necessarily label it.
/// Missing labels or generated paths absent from the authoritative inventory
/// make the optional scope unsupported; never guess names from sibling outputs.
fn selected_graph<'a>(
    mut lines: impl Iterator<Item = &'a str>,
    declared: &BTreeSet<&str>,
) -> anyhow::Result<Option<BTreeSet<&'a str>>> {
    use anyhow::Context;
    for expected in [
        "digraph ninja {",
        "rankdir=\"LR\"",
        "node [fontsize=10, shape=box, height=0.25]",
        "edge [fontsize=10]",
    ] {
        anyhow::ensure!(lines.next() == Some(expected), "invalid Ninja graph header");
    }
    let mut nodes = BTreeMap::new();
    let mut references = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut finished = false;
    for line in lines.by_ref() {
        if line == "}" {
            finished = true;
            break;
        }
        let (id, rest) = line
            .strip_prefix('"')
            .and_then(|line| line.split_once('"'))
            .context("invalid Ninja graph node")?;
        anyhow::ensure!(graph_id(id), "invalid Ninja graph node identifier");
        if let Some(label) = rest.strip_prefix(" [label=\"") {
            let path = if let Some(rule) = label.strip_suffix("\", shape=ellipse]") {
                anyhow::ensure!(!rule.is_empty(), "invalid Ninja graph rule");
                None
            } else {
                let path = label
                    .strip_suffix("\"]")
                    .context("invalid Ninja graph label")?;
                anyhow::ensure!(
                    !path.is_empty() && path.len() <= MAX_PATH_BYTES,
                    "invalid Ninja graph path"
                );
                Some(path)
            };
            anyhow::ensure!(
                nodes.len() < MAX_TARGETS && nodes.insert(id, path).is_none(),
                "duplicate or excessive Ninja graph nodes"
            );
        } else {
            let (destination, attributes) = rest
                .strip_prefix(" -> \"")
                .and_then(|rest| rest.split_once('"'))
                .context("invalid Ninja graph edge")?;
            anyhow::ensure!(
                graph_id(destination)
                    && (matches!(
                        attributes,
                        "" | " [arrowhead=none]" | " [arrowhead=none style=dotted]"
                    ) || (attributes.starts_with(" [label=\" ")
                        && attributes.ends_with("\"]"))),
                "invalid Ninja graph edge attributes"
            );
            references.insert(id);
            references.insert(destination);
            destinations.insert(destination);
        }
    }
    anyhow::ensure!(finished && lines.next().is_none(), "incomplete Ninja graph");
    if references.iter().any(|id| !nodes.contains_key(id))
        || destinations.iter().any(|id| {
            nodes
                .get(id)
                .and_then(|path| *path)
                .is_some_and(|path| !declared.contains(path))
        })
    {
        return Ok(None);
    }
    Ok(Some(nodes.into_values().flatten().collect()))
}

fn graph_id(id: &str) -> bool {
    id.strip_prefix("0x")
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn cmake_backend_query(
    directory: &Path,
    executable: &[String],
    ninja: &str,
    multi: &str,
    legacy: &str,
) -> Option<String> {
    // Backend files can survive reconfiguration. A present, complete cache
    // chooses the graph; unknown or damaged metadata must never select stale
    // Ninja files. Keep existing Ninja installations compatible with older
    // workers by validating this small cache field without a new worker RPC.
    let cache = directory.join("CMakeCache.txt");
    let cache = shell_words::quote(cache.to_str()?);
    let makefiles = cmake_makefiles_query(directory, executable)?;
    Some(format!(
        "if test -e {cache} || test -L {cache}; then \
         if ! (test -f {cache} && test ! -L {cache} && \
           test \"$(wc -c < {cache})\" -le 4194304 && \
           test -z \"$(tail -c 1 {cache})\" && \
           test \"$(LC_ALL=C grep -c '^CMAKE_GENERATOR:INTERNAL=' {cache})\" = 1); then \
           printf '%s\\n' 'RCH_CMAKE_OUTPUTS_REFUSED: invalid CMake generator cache' >&2; exit 73; fi; \
         case \"$(LC_ALL=C grep '^CMAKE_GENERATOR:INTERNAL=' {cache})\" in \
           'CMAKE_GENERATOR:INTERNAL=Unix Makefiles') {makefiles};; \
           'CMAKE_GENERATOR:INTERNAL=Ninja') ({ninja}) || exit 73;; \
           'CMAKE_GENERATOR:INTERNAL=Ninja Multi-Config') ({multi}) || exit 73;; \
           'CMAKE_GENERATOR:INTERNAL=') exit 73;; \
           *) exit 3;; \
         esac; else {legacy}; fi"
    ))
}

fn cmake_makefiles_query(directory: &Path, executable: &[String]) -> Option<String> {
    let directory = directory.to_str()?.to_owned();
    let directory = if directory.is_empty() {
        "."
    } else {
        &directory
    };
    let cache = Path::new(directory).join("CMakeCache.txt");
    let cache = shell_words::quote(cache.to_str()?);
    let selected = shell_words::quote(directory);
    let probe = shell_words::quote(rch_common::cmake_outputs::PROBE_REPLY);
    let script = format!(
        "if test -e {cache} || test -L {cache}; then \
         {locate}\
         if ! rch_wkr_locate; then \
           printf '%s\\n' 'RCH_CMAKE_OUTPUTS_REFUSED: rch-wkr is not installed' >&2; exit 73; fi; \
         if [ \"$(\"$RCH_WKR\" cmake-outputs probe 2>/dev/null)\" != {probe} ]; then \
           printf '%s\\n' 'RCH_CMAKE_OUTPUTS_REFUSED: deploy rch-wkr with cmake-outputs support' >&2; exit 73; fi; \
         exec \"$RCH_WKR\" cmake-outputs list {selected}; else exit 3; fi",
        locate = rch_common::wkr_locate::WKR_LOCATE_SHELL,
    );
    // Preserve the literal environment/wrapper prefix from the CMake command,
    // but do not run CMake a second time or evaluate generated Make recipes.
    let mut words = executable[..executable.len().checked_sub(1)?].to_vec();
    words.extend(["sh".into(), "-c".into(), script]);
    Some(super::super::join_exec_command(&words))
}

fn ninja_command(directory: &Path, manifest: &str, executable: &[String]) -> Vec<String> {
    let mut words = executable.to_vec();
    words.extend([
        "-C".into(),
        directory
            .to_str()
            .filter(|text| !text.is_empty())
            .unwrap_or(".")
            .into(),
        "-f".into(),
        manifest.into(),
    ]);
    words
}

fn manifest_guard(directory: &Path, manifest: &str) -> Option<String> {
    let manifest_path = relative_output(directory, manifest)?;
    // A symlink in the selected working-directory chain would make leading
    // ../ outputs refer to a different physical ancestor. Prove the lexical
    // mapping before asking Ninja to interpret its graph.
    let mut directories = BTreeSet::new();
    for path in [directory, manifest_path.parent()?] {
        for parent in path.ancestors().filter(|path| !path.as_os_str().is_empty()) {
            directories.insert(parent.to_str()?.to_owned());
        }
    }
    let mut guards = Vec::new();
    for directory in directories {
        let directory = shell_words::quote(&directory);
        guards.push(format!("test -d {directory} && test ! -L {directory}"));
    }
    let manifest = shell_words::quote(manifest_path.to_str()?);
    guards.push(format!("test -f {manifest} && test ! -L {manifest}"));
    Some(guards.join(" && "))
}

fn manifest_query(directory: &Path, manifest: &str, executable: &[String]) -> Option<String> {
    let mut words = ninja_command(directory, manifest, executable);
    words.extend(["-t".into(), "targets".into(), "all".into()]);
    // CMake emits absolute outputs even for ordinary generated files. Bind
    // both spellings of this invocation root before listing them: worker
    // mirrors may expose the physical tree through a logical path.
    Some(format!(
        "if {}; then printf '%s\\n' '{OUTPUT_HEADER}' && pwd -L && pwd -P && {}; else exit 3; fi",
        manifest_guard(directory, manifest)?,
        super::super::join_exec_command(&words),
    ))
}

fn static_manifest_guard(directory: &Path, manifest: &str) -> Option<String> {
    let guard = manifest_guard(directory, manifest)?;
    let path = relative_output(directory, manifest)?;
    let path = shell_words::quote(path.to_str()?);
    // Ninja's graph/query tools omit depfile and deps-log edges. Even its
    // missingdeps tool can report success while skipping generated inputs
    // when a depfile also names build.ninja. Prove those features absent in
    // one bounded manifest instead of treating tool success as full closure.
    // Binding names and include keywords are literal Ninja identifiers.
    // Reject continuations and controls, including CRLF, before matching;
    // comments/commands containing these words conservatively opt out too.
    let unsupported = shell_words::quote(
        "[[:cntrl:]]|(^|[^[:alnum:]_.-])(include|subninja|deps|depfile|dyndep)([^[:alnum:]_.-]|$)|[$][[:space:]]*$",
    );
    Some(format!(
        "{guard} && test \"$(wc -c < {path})\" -le {MAX_OUTPUT_BYTES} && \
         test -z \"$(tail -c 1 < {path})\" && \
         (LC_ALL=C grep -aEq {unsupported} < {path}; test \"$?\" -eq 1)"
    ))
}

/// Extend the established project policy without losing undeclared compiler
/// sidecars already covered by its known build roots. Backend metadata and
/// source-transport exclusions precede every ordinary include.
pub(in crate::hook) fn merge_patterns(existing: &[String], discovered: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut merged = Vec::new();
    for exclusion in [true, false] {
        for pattern in existing.iter().chain(discovered) {
            if pattern.starts_with("- ") == exclusion && seen.insert(pattern.clone()) {
                merged.push(pattern.clone());
            }
        }
    }
    if !merged.is_empty() {
        super::clean_overlay::exclude_source_archive(&mut merged);
    }
    merged
}

fn absolute_root(root: &str) -> Option<PathBuf> {
    if root.is_empty()
        || root.len() > MAX_PATH_BYTES
        || root.chars().any(char::is_control)
        || root.contains('\\')
        || !Path::new(root).is_absolute()
        || !Path::new(root)
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    Some(PathBuf::from(root))
}

fn ordinary_relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.chars().any(char::is_control)
        && !path.contains('\\')
        && path.as_bytes().get(1) != Some(&b':')
        && !Path::new(path).is_absolute()
}

fn selected_directory(directory: &str) -> Option<PathBuf> {
    if !ordinary_relative(directory) {
        return None;
    }
    let mut path = PathBuf::new();
    for component in Path::new(directory).components() {
        match component {
            Component::Normal(name) => path.push(name),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(path)
}

fn relative_output(directory: &Path, output: &str) -> Option<PathBuf> {
    if !ordinary_relative(output) || output.ends_with('/') {
        return None;
    }
    let mut path = directory.to_owned();
    let mut saw_name = false;
    for component in Path::new(output).components() {
        match component {
            Component::Normal(name) => {
                saw_name = true;
                path.push(name);
            }
            Component::CurDir => {}
            Component::ParentDir if !saw_name && path.pop() => {}
            // A later parent traversal could cross a symlink inside the
            // output path. Leading parents alone use the proven build-root
            // ancestry and may safely reach another project directory.
            _ => return None,
        }
    }
    (saw_name && !path.as_os_str().is_empty()).then_some(path)
}

fn cmake_directory(arguments: &[String]) -> Option<(String, Option<String>)> {
    let (directory, rest) = if arguments.first()?.as_str() == "--build" {
        (arguments.get(1)?.as_str(), &arguments[2..])
    } else {
        (
            arguments.first()?.strip_prefix("--build=")?,
            &arguments[1..],
        )
    };
    if directory.is_empty() || directory.starts_with('-') {
        return None;
    }
    let mut configuration = None;
    let mut index = 0;
    while let Some(argument) = rest.get(index) {
        if argument == "--" {
            let backend = &rest[index + 1..];
            // Forwarded graph/tool/dry-run switches do not execute the graph
            // inferred from CMake's root/configuration. Keep only ordinary
            // target, scheduling and verbosity arguments for this discovery.
            if backend.iter().any(|argument| {
                ["-C", "-f", "-t", "-n", "-d", "-w"]
                    .iter()
                    .any(|prefix| argument.starts_with(*prefix))
            }) {
                return None;
            }
            changed_directory(backend, false)?;
            break;
        }
        let selected = if argument == "--config" {
            index += 1;
            Some(rest.get(index)?.as_str())
        } else {
            argument.strip_prefix("--config=")
        };
        if let Some(selected) = selected {
            if !ordinary_relative(selected)
                || selected.starts_with('-')
                || selected.contains(['/', '$', '`'])
                || !matches!(
                    Path::new(selected).components().next(),
                    Some(Component::Normal(_))
                )
                || Path::new(selected).components().count() != 1
                || configuration.replace(selected.to_owned()).is_some()
            {
                return None;
            }
        } else if argument == "--build"
            || argument.starts_with("--build=")
            || argument == "--preset"
            || argument.starts_with("--preset=")
            || argument.starts_with("-C")
            || argument == "--directory"
            || argument.starts_with("--directory=")
        {
            return None;
        }
        index += 1;
    }
    Some((directory.to_owned(), configuration))
}

/// Parse a single literal -C selection, consuming option operands so a target,
/// diagnostic setting or backend argument can never masquerade as a directory.
/// Repeated -C has tool-specific semantics and is left to the legacy policy.
fn changed_directory(arguments: &[String], meson: bool) -> Option<(String, String, Vec<String>)> {
    let mut directory = None;
    let mut manifest = None;
    let mut targets = Vec::new();
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        if argument == "--" {
            targets.extend_from_slice(&arguments[index + 1..]);
            break;
        }
        let selected = if argument == "-C" {
            index += 1;
            Some(arguments.get(index)?.as_str())
        } else {
            argument
                .strip_prefix("-C")
                .filter(|value| !value.is_empty())
        };
        if let Some(selected) = selected {
            if directory.is_some() || selected.is_empty() || selected.starts_with('-') {
                return None;
            }
            directory = Some(selected.to_owned());
        } else if !meson && argument == "-f" {
            index += 1;
            if manifest.replace(arguments.get(index)?.clone()).is_some() {
                return None;
            }
        } else if !meson && let Some(file) = argument.strip_prefix("-f") {
            if manifest.replace(file.to_owned()).is_some() {
                return None;
            }
        } else if argument.starts_with('-') {
            let options_with_value: &[&str] = if meson {
                &["-j", "--jobs", "-l", "--load-average"]
            } else {
                &["-j", "-k", "-l", "-d", "-w"]
            };
            if options_with_value.contains(&argument.as_str()) {
                index += 1;
                arguments.get(index)?;
            } else if options_with_value.iter().any(|option| {
                if option.starts_with("--") {
                    argument
                        .strip_prefix(option)
                        .is_some_and(|suffix| suffix.starts_with('=') && suffix.len() > 1)
                } else {
                    argument.starts_with(option) && argument.len() > option.len()
                }
            }) {
                // Attached option operands do not consume the next token.
            } else if !matches!(argument.as_str(), "-v" | "--verbose" | "--quiet") {
                // Includes dry runs, Ninja tools and arbitrary backend args:
                // they do not declare an ordinary build at this directory.
                return None;
            }
        } else {
            targets.push(argument.clone());
        }
        index += 1;
    }
    Some((
        directory.unwrap_or_else(|| ".".into()),
        manifest.unwrap_or_else(|| "build.ninja".into()),
        targets,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::{TransferPipeline, default_c_cpp_artifact_patterns};
    use rch_common::TransferConfig;
    use std::path::PathBuf;

    fn listing(outputs: &[u8]) -> Vec<u8> {
        let mut framed =
            format!("{OUTPUT_HEADER}\n/worker/project\n/physical/project\n").into_bytes();
        framed.extend_from_slice(outputs);
        framed
    }

    fn graph_reply(nodes: &str) -> Vec<u8> {
        format!(
            "{GRAPH_HEADER}\n/worker/project\n/physical/project\n\
             digraph ninja {{\nrankdir=\"LR\"\n\
             node [fontsize=10, shape=box, height=0.25]\nedge [fontsize=10]\n{nodes}}}\n"
        )
        .into_bytes()
    }

    fn scope_reply(targets: &str) -> Vec<u8> {
        format!("{SCOPE_HEADER}\n/worker/project\n/physical/project\n{targets}{SCOPE_END}\n")
            .into_bytes()
    }

    #[test]
    fn ninja_scope_excludes_unselected_outputs_before_broad_build_roots() {
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::Ninja),
            "env MODE=debug ninja -C build -j 2 bundle",
        )
        .unwrap();
        assert!(discovery.query().contains("-t targets all"));
        assert!(!discovery.query().contains(GRAPH_HEADER));
        assert!(
            discovery
                .selection_query()
                .unwrap()
                .contains("-t graph bundle")
        );
        assert!(discovery.selection_query().unwrap().contains("2>&1"));
        assert!(!discovery.selection_query().unwrap().contains("-j"));
        let inventory = listing(b"app: link\napp.o: cc\nbundle: phony\nunrelated[?]*: link\n");
        let graph = graph_reply(concat!(
            "\"0x1\" [label=\"bundle\"]\n",
            "\"0x2\" -> \"0x1\" [label=\" phony\"]\n",
            "\"0x2\" [label=\"app\"]\n",
            "\"0x3\" -> \"0x2\" [label=\" link\"]\n",
            "\"0x3\" [label=\"app.o\"]\n",
            "\"0x4\" -> \"0x3\" [label=\" cc\"]\n",
            "\"0x4\" [label=\"../source.c\"]\n",
        ));
        let query = discovery.scope_query(&inventory, &graph).unwrap().unwrap();
        assert!(query.contains("2>&1"));
        // join_exec_command quotes every `=` word; env still reads the
        // literal operand as an assignment.
        assert!(
            query.contains(
                "env 'MODE=debug' ninja -C build -f build.ninja -t query app app.o bundle"
            ),
            "{query}"
        );
        let reply = scope_reply(concat!(
            "app:\n  input: link\n    app.o\n  outputs:\n    bundle\n",
            "app.o:\n  input: cc\n    ../source.c\n  outputs:\n    app\n",
            "bundle:\n  input: phony\n    app\n  outputs:\n",
        ));
        let patterns = discovery
            .resolve_with_scope(&inventory, &graph, &reply)
            .unwrap();
        assert_eq!(
            patterns,
            [
                "- .rch-clean-overlay-base.tar",
                "- /build/unrelated[[][?][]][*]",
                "build/app",
                "build/app.o",
            ]
        );

        let root = tempfile::tempdir().unwrap();
        let pipeline = TransferPipeline::new(
            root.path().to_owned(),
            "scope".into(),
            "scope-identity".into(),
            TransferConfig::default(),
        );
        let merged = merge_patterns(&default_c_cpp_artifact_patterns(), &patterns);
        let paths = [
            "build/app",
            "build/app.o",
            "build/app.dwo",
            "build/nested/unrelated[?]*",
            "build/unrelated[?]*",
        ]
        .map(PathBuf::from);
        let (admitted, rejected) = pipeline
            .partition_staged_artifact_paths(&paths, &merged)
            .unwrap();
        assert_eq!(admitted, paths[..4]);
        assert_eq!(rejected, paths[4..]);
    }

    #[test]
    fn ninja_selection_preserves_default_and_literal_target_operands() {
        for (command, suffix) in [
            ("ninja -C build -j2", "-t graph"),
            (
                "ninja -C build -k 3 -- 'bundle [v1]' -literal",
                "-t graph 'bundle [v1]' -literal",
            ),
            ("ninja -f graph.ninja -C build source.c^", "source.c^"),
        ] {
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), command)
                    .unwrap();
            assert!(
                discovery.selection_query().unwrap().contains(suffix),
                "{}",
                discovery.selection_query().unwrap()
            );
            assert!(!discovery.query().contains(GRAPH_HEADER));
        }
        for (kind, command) in [
            (
                CompilationKind::CmakeBuild,
                "cmake --build build --target app",
            ),
            (CompilationKind::Meson, "meson compile -C build app"),
        ] {
            let discovery = BuildSystemOutputDiscovery::for_command(Some(kind), command).unwrap();
            assert!(discovery.selection_query().is_none());
        }
        // The largest literal command the classifier parses (64 KiB) still
        // gets its inventory, but no oversized selection probe. One byte more
        // is not a literal command, so it keeps the established policy.
        let oversized = format!("ninja {}", "a".repeat(MAX_SCOPE_QUERY_BYTES - 6));
        assert_eq!(oversized.len(), 65_536);
        let discovery =
            BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), &oversized)
                .unwrap();
        assert!(discovery.selection_query().is_none());
        assert!(discovery.query().contains("-t targets all"));
        assert!(
            BuildSystemOutputDiscovery::for_command(
                Some(CompilationKind::Ninja),
                &format!("{oversized}a"),
            )
            .is_none()
        );
    }

    #[test]
    fn ninja_selected_projected_aliases_survive_unselected_spellings() {
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::Ninja),
            "ninja -C build app",
        )
        .unwrap();
        let inventory = listing(
            concat!(
                "app: link\n/worker/project/build/app: link\n",
                "/physical/project/build/app: link\nunrelated: link\n",
            )
            .as_bytes(),
        );
        for selected in [
            "app",
            "/worker/project/build/app",
            "/physical/project/build/app",
        ] {
            let graph = graph_reply(&format!(
                "\"0x1\" [label=\"{selected}\"]\n\
                 \"0x2\" [label=\"link\", shape=ellipse]\n\
                 \"0x2\" -> \"0x1\"\n"
            ));
            let proof = scope_reply(&format!("{selected}:\n  input: link\n  outputs:\n"));
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory, &graph, &proof)
                    .unwrap(),
                [
                    "- .rch-clean-overlay-base.tar",
                    "- /build/unrelated",
                    "build/app"
                ],
                "{selected}"
            );
        }
        // Regeneration remains excluded even if a second declared spelling
        // of the same physical path appears in the selected graph.
        let inventory = listing(
            concat!(
                "asset.ninja: CUSTOM_COMMAND\n",
                "/worker/project/build/asset.ninja: RERUN_CMAKE\n",
            )
            .as_bytes(),
        );
        let graph = graph_reply(concat!(
            "\"0x1\" [label=\"asset.ninja\"]\n",
            "\"0x2\" [label=\"CUSTOM_COMMAND\", shape=ellipse]\n",
            "\"0x2\" -> \"0x1\"\n",
        ));
        let proof = scope_reply("asset.ninja:\n  input: CUSTOM_COMMAND\n  outputs:\n");
        let patterns = discovery
            .resolve_with_scope(&inventory, &graph, &proof)
            .unwrap();
        assert!(patterns.contains(&"- /build/asset.ninja".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn ninja_static_scope_guard_rejects_imports_dynamic_bindings_and_ambiguous_bytes() {
        let root = tempfile::tempdir().unwrap();
        let simple = b"rule copy\n  command = cp $in $out\nbuild result: copy source\n";
        for manifest in ["build.ninja", "-rules.ninja"] {
            let path = root.path().join(manifest);
            let guard = static_manifest_guard(Path::new(""), manifest).unwrap();
            for (content, allowed) in [
                (simple.to_vec(), true),
                (b"include other.ninja\n".to_vec(), false),
                (b"subninja other.ninja\n".to_vec(), false),
                (b"depfile = output.d\n".to_vec(), false),
                (b"deps=gcc\n".to_vec(), false),
                (b"dyndep = generated.dd\n".to_vec(), false),
                (b"depfile$\n = output.d\n".to_vec(), false),
                (b"command = echo $\n  continuation\n".to_vec(), false),
                (b"command = echo $\r\n  continuation\r\n".to_vec(), false),
                (b"# CRLF\r\n".to_vec(), false),
                (b"# tab\t\n".to_vec(), false),
                (b"# nul\0\n".to_vec(), false),
                (b"# no final newline".to_vec(), false),
                (vec![b'#'; MAX_OUTPUT_BYTES + 1], false),
            ] {
                std::fs::write(&path, &content).unwrap();
                let output = std::process::Command::new("sh")
                    .current_dir(root.path())
                    .args(["-c", &guard])
                    .output()
                    .unwrap();
                assert_eq!(output.status.success(), allowed, "{manifest}: {output:?}");
            }
        }
    }

    #[test]
    fn ninja_scope_keeps_legacy_for_cooutputs_validations_and_changed_inputs() {
        let discovery =
            BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), "ninja").unwrap();
        let inventory = listing(b"first: generate\nsecond: generate\nunrelated: copy\n");
        let legacy = discovery.resolve(&inventory).unwrap();
        let cooutputs = graph_reply(concat!(
            "\"0x1\" [label=\"first\"]\n",
            "\"0x2\" [label=\"generate\", shape=ellipse]\n",
            "\"0x2\" -> \"0x1\"\n\"0x2\" -> \"0x3\"\n",
        ));
        assert!(
            discovery
                .scope_query(&inventory, &cooutputs)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &cooutputs, b"")
                .unwrap(),
            legacy
        );

        let graph = graph_reply(concat!(
            "\"0x1\" [label=\"first\"]\n",
            "\"0x2\" [label=\"generate\", shape=ellipse]\n",
            "\"0x2\" -> \"0x1\"\n",
        ));
        for receipt in [
            "first:\n  input: generate\n  validations:\n    second\n  outputs:\n",
            "first:\n  input: generate\n    new-dyndep-input\n  outputs:\n",
            "first:\n  input: changed-rule\n  outputs:\n",
        ] {
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory, &graph, &scope_reply(receipt))
                    .unwrap(),
                legacy
            );
        }

        let source_only = graph_reply("\"0x1\" [label=\"source.c\"]\n");
        assert!(
            discovery
                .scope_query(&inventory, &source_only)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &source_only, b"")
                .unwrap(),
            legacy
        );
        // A newly generated name, or a differently encoded graph label, is
        // not evidence that a declared artifact was outside the selection.
        let changed_output = graph_reply(concat!(
            "\"0x1\" [label=\"first\"]\n",
            "\"0x2\" [label=\"generate\", shape=ellipse]\n",
            "\"0x2\" -> \"0x1\"\n\"0x2\" -> \"0x3\"\n",
            "\"0x3\" [label=\"not-in-inventory\"]\n",
        ));
        assert!(
            discovery
                .scope_query(&inventory, &changed_output)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &changed_output, b"")
                .unwrap(),
            legacy
        );
    }

    #[test]
    fn ninja_optional_probe_failures_cannot_break_a_valid_output_inventory() {
        let discovery =
            BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), "ninja").unwrap();
        let inventory = listing(b"app: link\nunrelated: link\n");
        let legacy = discovery.resolve(&inventory).unwrap();
        let graph = graph_reply(concat!(
            "\"0x1\" [label=\"app\"]\n",
            "\"0x2\" [label=\"link\", shape=ellipse]\n",
            "\"0x2\" -> \"0x1\"\n",
        ));
        let proof = scope_reply("app:\n  input: link\n  outputs:\n");
        for end in [0, graph.len() - 1, graph.len() - 2] {
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory, &graph[..end], &proof)
                    .unwrap(),
                legacy
            );
        }
        for end in [0, proof.len() - 1, proof.len() - SCOPE_END.len() - 1] {
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory, &graph, &proof[..end])
                    .unwrap(),
                legacy
            );
        }
        let oversized = vec![b'x'; MAX_OUTPUT_BYTES + 1];
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &oversized, &proof)
                .unwrap(),
            legacy
        );
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &graph, &oversized)
                .unwrap(),
            legacy
        );

        let mut nodes = String::new();
        for index in 0..=MAX_TARGETS {
            nodes.push_str(&format!("\"0x{index:x}\" [label=\"source-{index}\"]\n"));
        }
        let excessive_nodes = graph_reply(&nodes);
        assert!(excessive_nodes.len() < MAX_OUTPUT_BYTES);
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, &excessive_nodes, &proof)
                .unwrap(),
            legacy
        );
        let changed_root = String::from_utf8(graph.clone()).unwrap().replacen(
            "/worker/project",
            "/worker/other",
            1,
        );
        assert_eq!(
            discovery
                .resolve_with_scope(&inventory, changed_root.as_bytes(), &proof)
                .unwrap(),
            legacy
        );
        for (graph, proof) in [
            (
                [b"ninja: warning: incomplete dyndep\n".as_slice(), &graph].concat(),
                proof.clone(),
            ),
            (
                graph.clone(),
                [b"ninja: warning: incomplete dyndep\n".as_slice(), &proof].concat(),
            ),
        ] {
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory, &graph, &proof)
                    .unwrap(),
                legacy
            );
        }
        assert!(
            discovery
                .resolve_with_scope(b"broken\n", &graph, &proof)
                .is_err()
        );

        let make_inventory = format!(
            "{}\n/worker/project\n/physical/project\napp: link\nunrelated: link\n",
            rch_common::cmake_outputs::OUTPUT_HEADER
        );
        assert_eq!(
            discovery
                .resolve_with_scope(make_inventory.as_bytes(), &graph, &proof)
                .unwrap(),
            legacy
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires Ninja and rsync"]
    async fn real_ninja_selected_targets_preserve_unrelated_outputs() {
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                MAX_OUTPUT_BYTES,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("Ninja/retrieval fixture failed or exceeded its deadline");
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        for (target, selects_executable) in [
            (" bundle", true),
            ("", true),
            (" 'bundle [v1]'", true),
            (" -- -literal", true),
            (" '../selected.in^'", false),
        ] {
            let owner = tempfile::tempdir().unwrap();
            let worker = owner.path().join("worker");
            let local = owner.path().join("caller");
            for root in [&worker, &local] {
                std::fs::create_dir_all(root.join("build")).unwrap();
            }
            std::fs::write(
                worker.join("build/build.ninja"),
                concat!(
                    "rule copy\n  command = cp $in $out\n",
                    "build selected.o: copy ../selected.in\n",
                    "build selected: copy selected.o\n",
                    "build unrelated: copy ../unrelated.in\n",
                    "build unrelated[?]*: copy ../unrelated.in\n",
                    "build bundle: phony selected\n",
                    "build bundle$ [v1]: phony selected\n",
                    "build -literal: phony selected\ndefault bundle\n",
                ),
            )
            .unwrap();
            std::fs::write(worker.join("selected.in"), b"old selected artifact\n").unwrap();
            std::fs::write(
                worker.join("unrelated.in"),
                b"stale unrelated worker artifact\n",
            )
            .unwrap();
            run(Command::new("ninja").current_dir(&worker).args([
                "-C",
                "build",
                "selected",
                "unrelated",
                "unrelated[?]*",
            ]))
            .await;
            for path in ["selected", "selected.o", "unrelated", "unrelated[?]*"] {
                std::fs::write(
                    local.join("build").join(path),
                    b"caller artifact sentinel\n",
                )
                .unwrap();
            }
            std::fs::write(local.join("selected.in"), b"caller source sentinel\n").unwrap();
            std::fs::write(
                worker.join("selected.in"),
                b"fresh selected artifact with changed bytes\n",
            )
            .unwrap();
            let command = format!("ninja -C build{target}");
            run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", &command]))
            .await;
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), &command)
                    .unwrap();
            let inventory = run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", discovery.query()]))
            .await;
            assert!(
                inventory
                    .stdout
                    .starts_with(format!("{OUTPUT_HEADER}\n").as_bytes())
            );
            let graph = run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", discovery.selection_query().unwrap()]))
            .await;
            let query = discovery
                .scope_query(&inventory.stdout, &graph.stdout)
                .unwrap()
                .unwrap();
            let scope = run(Command::new("sh").current_dir(&worker).args(["-c", &query])).await;
            let discovered = discovery
                .resolve_with_scope(&inventory.stdout, &graph.stdout, &scope.stdout)
                .unwrap();
            assert!(discovered.contains(&"- /build/unrelated".to_owned()));
            let patterns = merge_patterns(&default_c_cpp_artifact_patterns(), &discovered);
            let pipeline = TransferPipeline::new(
                local.clone(),
                "ninja-scope".into(),
                "ninja-scope-identity".into(),
                TransferConfig::default(),
            );

            let mut unchanged = vec!["unrelated", "unrelated[?]*"];
            if !selects_executable {
                unchanged.push("selected");
            }
            let unchanged: Vec<_> = unchanged
                .into_iter()
                .map(|name| {
                    let path = local.join("build").join(name);
                    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
                    (path, modified)
                })
                .collect();
            let mut retrieval = pipeline.local_artifact_retrieval_for_test(
                &rch_common::WorkerConfig::default(),
                &worker,
                &patterns,
            );
            run(&mut retrieval).await;
            assert_eq!(
                std::fs::read(local.join("build/selected.o")).unwrap(),
                b"fresh selected artifact with changed bytes\n"
            );
            if selects_executable {
                assert_eq!(
                    std::fs::read(local.join("build/selected")).unwrap(),
                    b"fresh selected artifact with changed bytes\n"
                );
            }
            for (path, modified) in unchanged {
                assert_eq!(std::fs::read(&path).unwrap(), b"caller artifact sentinel\n");
                assert_eq!(
                    std::fs::metadata(path).unwrap().modified().unwrap(),
                    modified
                );
            }
            assert_eq!(
                std::fs::read(local.join("selected.in")).unwrap(),
                b"caller source sentinel\n"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires Ninja and rsync"]
    async fn real_ninja_dynamic_inputs_keep_legacy_inventory_and_delivery() {
        use std::time::Duration;
        use tokio::process::Command;

        async fn capture(command: &mut Command) -> std::process::Output {
            rch_common::ssh::capture_control_output(
                command,
                None,
                MAX_OUTPUT_BYTES,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("Ninja/retrieval fixture failed or exceeded its deadline")
        }

        async fn run(command: &mut Command) -> std::process::Output {
            let output = capture(command).await;
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        for deps in ["", "  deps = gcc\n"] {
            let owner = tempfile::tempdir().unwrap();
            let worker = owner.path().join("worker");
            let local = owner.path().join("caller");
            for root in [&worker, &local] {
                std::fs::create_dir_all(root.join("build")).unwrap();
            }
            // The generated header is intentionally only in compiler-discovered
            // dependencies. Naming build.ninja too exercises the missingdeps
            // tool's early-success exception, not just an ordinary hidden edge.
            std::fs::write(
                worker.join("build/build.ninja"),
                format!(
                    concat!(
                        "rule generate\n  command = cp $in $out\n",
                        "rule compile\n",
                        "  command = cp generated.h app && printf 'app: generated.h build.ninja\\n' > app.d\n",
                        "  depfile = app.d\n{deps}",
                        "build generated.h: generate ../header.in\n",
                        "build app: compile ../main.c\ndefault app\n",
                    ),
                    deps = deps,
                ),
            )
            .unwrap();
            std::fs::write(worker.join("header.in"), b"original generated header\n").unwrap();
            std::fs::write(worker.join("main.c"), b"source input\n").unwrap();
            run(Command::new("ninja")
                .current_dir(&worker)
                .args(["-C", "build", "generated.h"]))
            .await;
            run(Command::new("ninja")
                .current_dir(&worker)
                .args(["-C", "build", "app"]))
            .await;
            std::fs::write(
                worker.join("header.in"),
                b"fresh generated header with new bytes\n",
            )
            .unwrap();
            run(Command::new("ninja")
                .current_dir(&worker)
                .args(["-C", "build", "app"]))
            .await;
            assert_eq!(
                std::fs::read(worker.join("build/generated.h")).unwrap(),
                b"fresh generated header with new bytes\n"
            );
            std::fs::write(local.join("build/generated.h"), b"stale caller header\n").unwrap();
            let discovery = BuildSystemOutputDiscovery::for_command(
                Some(CompilationKind::Ninja),
                "ninja -C build app",
            )
            .unwrap();
            let inventory = run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", discovery.query()]))
            .await;
            let legacy = discovery.resolve(&inventory.stdout).unwrap();
            assert!(legacy.contains(&"build/generated.h".to_owned()));
            let graph = capture(
                Command::new("sh")
                    .current_dir(&worker)
                    .args(["-c", discovery.selection_query().unwrap()]),
            )
            .await;
            assert_eq!(graph.status.code(), Some(3));
            assert!(graph.stdout.is_empty());
            let patterns = discovery
                .resolve_with_scope(&inventory.stdout, &graph.stdout, b"")
                .unwrap();
            assert_eq!(patterns, legacy);
            let patterns = merge_patterns(&default_c_cpp_artifact_patterns(), &patterns);
            let pipeline = TransferPipeline::new(
                local.clone(),
                "ninja-dynamic".into(),
                "ninja-dynamic-identity".into(),
                TransferConfig::default(),
            );
            let mut retrieval = pipeline.local_artifact_retrieval_for_test(
                &rch_common::WorkerConfig::default(),
                &worker,
                &patterns,
            );
            run(&mut retrieval).await;
            assert_eq!(
                std::fs::read(local.join("build/generated.h")).unwrap(),
                b"fresh generated header with new bytes\n"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires Ninja"]
    async fn real_ninja_cooutputs_and_validations_keep_legacy_selection() {
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                MAX_OUTPUT_BYTES,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("Ninja fixture failed or exceeded its deadline");
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        for (manifest, has_scope_query) in [
            (
                concat!(
                    "rule create\n  command = touch $out\n",
                    "build first second: create\n",
                    "build unrelated: create\ndefault first\n",
                ),
                false,
            ),
            (
                concat!(
                    "rule create\n  command = touch $out\n",
                    "build first: create |@ second\n",
                    "build second: create\n",
                    "build unrelated: create\ndefault first\n",
                ),
                true,
            ),
        ] {
            let owner = tempfile::tempdir().unwrap();
            std::fs::write(owner.path().join("build.ninja"), manifest).unwrap();
            run(Command::new("ninja").current_dir(owner.path())).await;
            assert!(owner.path().join("first").is_file());
            assert!(owner.path().join("second").is_file());
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), "ninja")
                    .unwrap();
            let inventory = run(Command::new("sh")
                .current_dir(owner.path())
                .args(["-c", discovery.query()]))
            .await;
            let legacy = discovery.resolve(&inventory.stdout).unwrap();
            assert!(legacy.contains(&"first".to_owned()));
            assert!(legacy.contains(&"second".to_owned()));
            assert!(legacy.contains(&"unrelated".to_owned()));
            let graph = run(Command::new("sh")
                .current_dir(owner.path())
                .args(["-c", discovery.selection_query().unwrap()]))
            .await;
            let query = discovery
                .scope_query(&inventory.stdout, &graph.stdout)
                .unwrap();
            assert_eq!(query.is_some(), has_scope_query);
            let proof = if let Some(query) = query {
                run(Command::new("sh")
                    .current_dir(owner.path())
                    .args(["-c", &query]))
                .await
                .stdout
            } else {
                Vec::new()
            };
            assert_eq!(
                discovery
                    .resolve_with_scope(&inventory.stdout, &graph.stdout, &proof)
                    .unwrap(),
                legacy
            );
        }
    }

    #[test]
    fn explicit_build_locations_select_only_the_named_graph_outputs() {
        for (kind, command, expected) in [
            (
                CompilationKind::CmakeBuild,
                "cmake --build cmake-build-debug --config Debug --parallel 2",
                "cmake-build-debug/app",
            ),
            (
                CompilationKind::CmakeBuild,
                "env MODE=debug /usr/bin/cmake --build './products/debug build/' -- -j2",
                "products/debug build/app",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build=target/native",
                "target/native/app",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build products --config=Release --target app -- -j2 -v",
                "products/app",
            ),
            (
                CompilationKind::Ninja,
                "ninja -v -C obj/debug -j 2 app",
                "obj/debug/app",
            ),
            (
                CompilationKind::Ninja,
                "ninja -C'obj [debug]*?' -f build.ninja -j2",
                "obj [[]debug[]][*][?]/app",
            ),
            (
                CompilationKind::Meson,
                "meson compile -C _build --jobs=2 app",
                "_build/app",
            ),
            (
                CompilationKind::Meson,
                "meson compile --verbose -Ctarget/native -j 2",
                "target/native/app",
            ),
            (CompilationKind::CmakeBuild, "cmake --build .", "app"),
            (CompilationKind::Ninja, "ninja", "app"),
            (CompilationKind::Meson, "meson compile", "app"),
        ] {
            let expected = vec![
                "- .rch-clean-overlay-base.tar".to_owned(),
                expected.to_owned(),
            ];
            let discovery = BuildSystemOutputDiscovery::for_command(Some(kind), command).unwrap();
            assert_eq!(
                discovery
                    .resolve(&listing(b"app: link\nall: phony\n"))
                    .unwrap(),
                expected,
                "{command}"
            );
            assert!(discovery.query().contains("-t targets all"));
        }
    }

    #[test]
    fn ambiguous_build_locations_never_expand_the_artifact_scope() {
        for (kind, commands) in [
            (
                CompilationKind::CmakeBuild,
                vec![
                    "cmake --build",
                    "cmake --build /tmp/build",
                    "cmake --build ../build",
                    "cmake --build obj/../src",
                    "cmake --build '$OUTPUT' --preset p",
                    "cmake --build obj -- -C ../src",
                    "cmake --build obj --build src",
                    "cmake --build --preset dev",
                    "cmake --preset build",
                    "cmake --build C:/build",
                    "cmake --build obj --config",
                    "cmake --build obj --config=",
                    "cmake --build obj --config ''",
                    "cmake --build obj --config .",
                    "cmake --build obj --config ../Release",
                    "cmake --build obj --config=Release/Debug",
                    "cmake --build obj --config '$CONFIG'",
                    "cmake --build obj --config $CONFIG",
                    "cmake --build obj --config Release --config=Debug",
                    "cmake --build obj --config Release --config Release",
                    "cmake --build obj -- -f other.ninja",
                    "cmake --build obj -- -fother.ninja",
                    "cmake --build obj -- -t targets all",
                    "cmake --build obj -- -ttargets",
                    "cmake --build obj -- -n",
                    "cmake --build obj -- -vn",
                    "cmake --build obj -- --dry-run",
                    "cmake --build obj -- -d list",
                    "cmake --build obj -- -w dupbuild=warn",
                ],
            ),
            (
                CompilationKind::Ninja,
                vec![
                    "ninja -C",
                    "ninja -C ../build",
                    "ninja -C obj -C debug",
                    "ninja -C obj -f first.ninja -f second.ninja",
                    "ninja -C obj -t targets",
                    "ninja -C obj --unknown",
                    "ninja -C $OUTPUT",
                    "ninja -C obj*",
                    "sh -c 'ninja -C obj'",
                    "env -C other ninja -C obj",
                ],
            ),
            (
                CompilationKind::Meson,
                vec![
                    "meson setup _build",
                    "meson compile -C obj --ninja-args='-C ../source'",
                    "meson compile -C obj --clean",
                    "meson compile -C obj -C other",
                ],
            ),
            (CompilationKind::Make, vec!["make -C src", "make -C build"]),
        ] {
            for command in commands {
                assert!(
                    BuildSystemOutputDiscovery::for_command(Some(kind), command).is_none(),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn cmake_configurations_select_a_guarded_manifest_with_single_config_fallback() {
        for command in [
            "cmake --build obj --config Release",
            "cmake --build obj --config=Release --target app -- -j2",
        ] {
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::CmakeBuild), command)
                    .unwrap();
            let query = discovery.query();
            assert!(
                query
                    .contains("test -e obj/build-Release.ninja || test -L obj/build-Release.ninja")
            );
            assert!(
                query.contains(
                    "test -f obj/build-Release.ninja && test ! -L obj/build-Release.ninja"
                )
            );
            assert!(query.contains("-f build-Release.ninja -t targets all"));
            assert!(query.contains("test -f obj/build.ninja && test ! -L obj/build.ninja"));
            assert!(query.contains("-f build.ninja -t targets all"));
        }
        let quoted = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::CmakeBuild),
            "cmake --build 'obj with spaces' --config 'Release Candidate'",
        )
        .unwrap();
        assert!(
            quoted
                .query()
                .contains("'obj with spaces/build-Release Candidate.ninja'")
        );
        assert!(
            quoted
                .query()
                .contains("-f 'build-Release Candidate.ninja' -t targets all")
        );
    }

    #[test]
    fn custom_build_tree_does_not_authorize_siblings_sources_or_transport_inputs() {
        let root = tempfile::tempdir().unwrap().keep();
        for directory in [
            "packages/native/obj [debug]",
            "packages/native/src",
            "build",
        ] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("source.c"), b"caller source").unwrap();
        std::fs::write(
            root.join("packages/native/obj [debug]/main.c"),
            b"in-tree caller source",
        )
        .unwrap();
        let pipeline = TransferPipeline::new(
            root,
            "build-root".into(),
            "build-root-identity".into(),
            TransferConfig::default(),
        );
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::Ninja),
            "ninja -C 'packages/native/obj [debug]'",
        )
        .unwrap();
        let patterns = discovery.resolve(&listing(concat!(
            "app: link\nnested/object.o: cc\ngenerated/config.h: generate\n",
            "../bin/sibling: link\nmain.c: phony\n",
            ".rch-clean-overlay-base.tar: generate\nnested/.rch-clean-overlay-base.tar: generate\n",
        ).as_bytes())).unwrap();
        let outputs: Vec<PathBuf> = [
            "packages/native/obj [debug]/app",
            "packages/native/obj [debug]/nested/object.o",
            "packages/native/obj [debug]/generated/config.h",
            "packages/native/bin/sibling",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let excluded: Vec<PathBuf> = [
            "source.c",
            "packages/native/obj [debug]/main.c",
            "packages/native/src/main.c",
            "packages/native/obj d/app",
            "build/stale-app",
            "packages/native/obj [debug]/.rch-clean-overlay-base.tar",
            "packages/native/obj [debug]/nested/.rch-clean-overlay-base.tar",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let mut candidates = outputs.clone();
        candidates.extend(excluded.clone());
        let (admitted, rejected) = pipeline
            .partition_staged_artifact_paths(&candidates, &patterns)
            .unwrap();
        assert_eq!(admitted, outputs);
        assert_eq!(rejected, excluded);
    }

    #[test]
    fn output_listing_is_bounded_and_cannot_expand_into_directory_or_external_authority() {
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::Ninja),
            "ninja -C obj/debug",
        )
        .unwrap();
        assert_eq!(
            discovery
                .resolve(&listing(
                    b"../../bin/app: cc\nall: phony\n/foreign/input: phony\n"
                ))
                .unwrap(),
            vec!["- .rch-clean-overlay-base.tar", "bin/app"]
        );
        assert_eq!(
            discovery
                .resolve(&listing(b"name: with spaces[?]*: link\n"))
                .unwrap(),
            vec![
                "- .rch-clean-overlay-base.tar",
                "obj/debug/name: with spaces[[][?][]][*]"
            ]
        );
        assert!(discovery.resolve(&listing(b"")).unwrap().is_empty());
        assert!(
            discovery
                .resolve(&listing(b"all: phony\n"))
                .unwrap()
                .is_empty()
        );
        for output in [
            b"app: cc".as_slice(),
            b"app: cc\r\n",
            b"app: \n",
            b"app\n",
            b"app: rule extra\n",
            b"../../../escape: cc\n",
            b"nested/../app: cc\n",
            b"/external/app: cc\n",
            b"C:/app: cc\n",
            b".: cc\n",
            b"directory/: cc\n",
            b"app\0: cc\n",
            b"app\xff: cc\n",
        ] {
            assert!(discovery.resolve(&listing(output)).is_err(), "{output:?}");
        }
        assert!(
            discovery
                .resolve(&listing(&b"app: link\n".repeat(MAX_TARGETS + 1)))
                .is_err()
        );
        assert!(
            discovery
                .resolve(&vec![b'x'; MAX_OUTPUT_BYTES + 1])
                .is_err()
        );
    }

    #[test]
    fn absolute_outputs_are_projected_only_from_the_queried_invocation_roots() {
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::CmakeBuild),
            "cmake --build 'obj/debug build'",
        )
        .unwrap();
        assert_eq!(
            discovery
                .resolve(&listing(
                    concat!(
                        "/worker/project/bin/app: link\n",
                        "/physical/project/bin/app: link\n",
                        "/physical/project/obj/debug build/cmake_install.cmake: RERUN_CMAKE\n",
                        "object.o: cc\n/foreign/source.c: phony\n",
                    )
                    .as_bytes()
                ))
                .unwrap(),
            vec![
                "- .rch-clean-overlay-base.tar",
                "- /obj/debug build/cmake_install.cmake",
                "bin/app",
                "obj/debug build/object.o",
            ]
        );
        for outputs in [
            "/worker/project-copy/bin/app: link\n",
            "/physical/project-copy/bin/app: link\n",
            "/worker/project/../outside: link\n",
            "/worker/project/nested/../app: link\n",
            "/worker/project: link\n",
            "/unrelated/app: link\n",
        ] {
            assert!(
                discovery.resolve(&listing(outputs.as_bytes())).is_err(),
                "{outputs}"
            );
        }
        for response in [
            "",
            "app: cc\n",
            "RCH_NINJA_OUTPUTS_V1\n",
            "RCH_NINJA_OUTPUTS_V1\n/worker/project\n",
            "RCH_NINJA_OUTPUTS_V1\nrelative\n/physical/project\napp: cc\n",
            "RCH_NINJA_OUTPUTS_V1\n/worker/../project\n/physical/project\napp: cc\n",
            "RCH_NINJA_OUTPUTS_V1\n/worker/project\n/physical/project\r\napp: cc\n",
            "RCH_NINJA_OUTPUTS_V2\n/worker/project\n/physical/project\napp: cc\n",
        ] {
            assert!(
                discovery.resolve(response.as_bytes()).is_err(),
                "{response:?}"
            );
        }
    }

    #[test]
    fn backend_regeneration_outputs_do_not_replace_local_build_graphs() {
        let discovery =
            BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), "ninja -C build")
                .unwrap();
        assert_eq!(
            discovery
                .resolve(&listing(
                    concat!(
                        "build.ninja: RERUN_CMAKE\n",
                        "/physical/project/build/cmake_install.cmake: RERUN_CMAKE\n",
                        "build.ninja: REGENERATE_BUILD\nreconfigure: REGENERATE_BUILD\n",
                        "/external/cmake_install.cmake: RERUN_CMAKE\n",
                        "generated/asset.cmake: CUSTOM_COMMAND\n",
                        "generated/asset.ninja: CUSTOM_COMMAND\n",
                        "generated/header.h: CUSTOM_COMMAND\n",
                    )
                    .as_bytes()
                ))
                .unwrap(),
            vec![
                "- .rch-clean-overlay-base.tar",
                "- /build/build.ninja",
                "- /build/cmake_install.cmake",
                "- /build/reconfigure",
                "build/generated/asset.cmake",
                "build/generated/asset.ninja",
                "build/generated/header.h",
            ],
        );
    }

    #[test]
    fn merged_policy_retains_legacy_sidecars_without_widening_custom_output_roots() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("obj")).unwrap();
        std::fs::write(root.path().join("source.c"), b"caller source\n").unwrap();
        std::fs::write(root.path().join("obj/source.c"), b"custom-tree source\n").unwrap();
        let pipeline = TransferPipeline::new(
            root.path().to_owned(),
            "build-root".into(),
            "build-root-identity".into(),
            TransferConfig::default(),
        );
        let discovery =
            BuildSystemOutputDiscovery::for_command(Some(CompilationKind::Ninja), "ninja -C build")
                .unwrap();
        let discovered = discovery
            .resolve(&listing(
                concat!(
                    "build.ninja: RERUN_CMAKE\ncmake_install.cmake: RERUN_CMAKE\n",
                    "../obj/generated.cmake: CUSTOM_COMMAND\n",
                    "app: link\n",
                )
                .as_bytes(),
            ))
            .unwrap();
        let existing = default_c_cpp_artifact_patterns();
        let merged = merge_patterns(&existing, &discovered);
        assert_eq!(merge_patterns(&merged, &discovered), merged);
        assert!(existing.iter().all(|pattern| merged.contains(pattern)));
        assert!(merge_patterns(&[], &[]).is_empty());
        let first_include = merged
            .iter()
            .position(|pattern| !pattern.starts_with("- "))
            .unwrap();
        assert!(
            merged[first_include..]
                .iter()
                .all(|pattern| !pattern.starts_with("- "))
        );
        let paths = [
            "build/main.dwo", // Not declared by the graph, retained by the existing build policy.
            "build/generated/header.h",
            "build/nested/cmake_install.cmake", // Only the exact backend output is excluded.
            "obj/generated.cmake",
            "build/build.ninja",
            "build/cmake_install.cmake",
            "obj/source.c",
            "source.c",
        ]
        .map(PathBuf::from);
        let (admitted, rejected) = pipeline
            .partition_staged_artifact_paths(&paths, &merged)
            .unwrap();
        assert_eq!(admitted, paths[..4]);
        assert_eq!(rejected, paths[4..]);
    }

    #[cfg(unix)]
    #[test]
    fn query_requires_a_real_manifest_and_unchanged_lexical_directory_ancestry() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("obj/debug")).unwrap();
        std::fs::create_dir_all(root.path().join("real/debug")).unwrap();
        std::fs::write(root.path().join("real/debug/build.ninja"), b"# fixture\n").unwrap();
        symlink("../real", root.path().join("obj/alias")).unwrap();
        symlink(
            "../../real/debug/build.ninja",
            root.path().join("obj/debug/build.ninja"),
        )
        .unwrap();
        for name in ["config-symlink", "config-dangling", "config-directory"] {
            let directory = root.path().join("obj").join(name);
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(directory.join("build.ninja"), b"# fallback must not run\n").unwrap();
            if name == "config-directory" {
                std::fs::create_dir(directory.join("build-Release.ninja")).unwrap();
            } else {
                symlink(
                    if name == "config-symlink" {
                        "build.ninja"
                    } else {
                        "absent.ninja"
                    },
                    directory.join("build-Release.ninja"),
                )
                .unwrap();
            }
        }
        for (kind, command) in [
            (CompilationKind::Ninja, "ninja -C missing"),
            (CompilationKind::Ninja, "ninja -C obj/debug"),
            (CompilationKind::Ninja, "ninja -C obj/alias/debug"),
            (
                CompilationKind::CmakeBuild,
                "cmake --build obj/config-symlink --config Release",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build obj/config-dangling --config=Release",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build obj/config-directory --config Release",
            ),
        ] {
            let discovery = BuildSystemOutputDiscovery::for_command(Some(kind), command).unwrap();
            let output = std::process::Command::new("sh")
                .args(["-c", discovery.query()])
                .current_dir(root.path())
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(3), "{command}: {output:?}");
            assert!(output.stdout.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn cmake_makefiles_query_refuses_an_old_worker_before_returning_a_partial_graph() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("obj")).unwrap();
        std::fs::write(
            root.path().join("obj/CMakeCache.txt"),
            b"CMAKE_GENERATOR:INTERNAL=Unix Makefiles\n",
        )
        .unwrap();
        let old_worker = root.path().join("old-worker");
        std::fs::write(&old_worker, b"#!/bin/sh\nexit 2\n").unwrap();
        std::fs::set_permissions(&old_worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::CmakeBuild),
            "cmake --build obj",
        )
        .unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", discovery.query()])
            .env("RCH_WKR_BIN", &old_worker)
            .current_dir(root.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(73));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cmake-outputs support"));
    }

    #[cfg(unix)]
    #[test]
    fn cmake_cache_selects_its_generator_despite_stale_ninja_manifests() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let build = root.path().join("obj");
        let bin = root.path().join("bin");
        std::fs::create_dir(&build).unwrap();
        std::fs::create_dir(&bin).unwrap();
        for name in ["build.ninja", "build-Release.ninja"] {
            std::fs::write(build.join(name), b"stale or current graph\n").unwrap();
        }
        let ninja = bin.join("ninja");
        std::fs::write(&ninja, b"#!/bin/sh\nprintf 'selected-%s: link\\n' \"$4\"\n").unwrap();
        std::fs::set_permissions(&ninja, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::join_paths(
            std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let discovery = BuildSystemOutputDiscovery::for_command(
            Some(CompilationKind::CmakeBuild),
            "cmake --build obj --config Release",
        )
        .unwrap();
        for (cache, status, selected) in [
            (
                "CMAKE_GENERATOR:INTERNAL=Ninja\n",
                0,
                Some("selected-build.ninja"),
            ),
            (
                "CMAKE_GENERATOR:INTERNAL=Ninja Multi-Config\n",
                0,
                Some("selected-build-Release.ninja"),
            ),
            ("CMAKE_GENERATOR:INTERNAL=Xcode\n", 3, None),
            ("CMAKE_GENERATOR:INTERNAL=Ninja", 73, None),
            ("CMAKE_GENERATOR:INTERNAL=\n", 73, None),
            ("CMAKE_CACHEFILE_DIR:INTERNAL=/tmp/obj\n", 73, None),
            (
                "CMAKE_GENERATOR:INTERNAL=Ninja\nCMAKE_GENERATOR:INTERNAL=Ninja Multi-Config\n",
                73,
                None,
            ),
        ] {
            std::fs::write(build.join("CMakeCache.txt"), cache).unwrap();
            let output = std::process::Command::new("sh")
                .args(["-c", discovery.query()])
                .env("PATH", &path)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(status), "{cache}: {output:?}");
            if let Some(selected) = selected {
                let expected = format!("obj/{selected}");
                assert!(
                    discovery
                        .resolve(&output.stdout)
                        .unwrap()
                        .contains(&expected)
                );
            } else {
                assert!(output.stdout.is_empty(), "{output:?}");
            }
        }
        std::fs::write(
            build.join("CMakeCache.txt"),
            b"CMAKE_GENERATOR:INTERNAL=Ninja Multi-Config\n",
        )
        .unwrap();
        std::fs::rename(
            build.join("build-Release.ninja"),
            build.join("retained.ninja"),
        )
        .unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", discovery.query()])
            .env("PATH", &path)
            .current_dir(root.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(73), "{output:?}");
        assert!(output.stdout.is_empty());
        std::fs::rename(build.join("CMakeCache.txt"), build.join("retained-cache")).unwrap();
        std::os::unix::fs::symlink("retained-cache", build.join("CMakeCache.txt")).unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", discovery.query()])
            .env("PATH", &path)
            .current_dir(root.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(73), "{output:?}");
        assert!(output.stdout.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires CMake, make, a C compiler, rsync and RCH_WKR_BIN built from this tree"]
    async fn real_cmake_makefiles_outputs_use_guarded_retrieval_without_backend_files() {
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            let output = rch_common::ssh::capture_control_output(
                command,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(60),
            )
            .await
            .expect("CMake/retrieval fixture failed or exceeded its deadline");
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        let binary = PathBuf::from(
            std::env::var_os("RCH_WKR_BIN").expect("set RCH_WKR_BIN to the matching built worker"),
        );
        assert!(binary.is_file());
        for build_dir in ["cmake-build-debug", "build"] {
            let owner = tempfile::tempdir().unwrap();
            let worker = owner.path().join("worker");
            let local = owner.path().join("caller");
            let stage = owner.path().join("stage");
            for root in [&worker, &local, &stage] {
                std::fs::create_dir_all(root.join(build_dir)).unwrap();
            }
            std::fs::write(
                worker.join("CMakeLists.txt"),
                concat!(
                    "cmake_minimum_required(VERSION 3.20)\nproject(rch_make_output C)\n",
                    "set(CMAKE_RUNTIME_OUTPUT_DIRECTORY \"${CMAKE_BINARY_DIR}/nested products\")\n",
                    "add_library(sample STATIC value.c)\nadd_executable(app main.c)\n",
                    "target_link_libraries(app PRIVATE sample)\n",
                ),
            )
            .unwrap();
            std::fs::write(worker.join("value.c"), b"int value(void) { return 37; }\n").unwrap();
            std::fs::write(worker.join("main.c"),
                b"#include <stdio.h>\nint value(void); int main(void) { puts(\"cmake-makefiles-delivered\"); return value() == 37 ? 0 : 1; }\n").unwrap();
            for name in ["CMakeLists.txt", "value.c", "main.c"] {
                std::fs::write(local.join(name), b"caller source sentinel\n").unwrap();
            }
            for name in [
                "CMakeCache.txt",
                "Makefile",
                "cmake_install.cmake",
                "build.ninja",
            ] {
                std::fs::write(
                    local.join(build_dir).join(name),
                    b"caller backend sentinel\n",
                )
                .unwrap();
            }
            run(Command::new("cmake")
                .args(["-S", ".", "-B", build_dir, "-G", "Unix Makefiles"])
                .current_dir(&worker))
            .await;
            run(Command::new("cmake")
                .args(["--build", build_dir, "--parallel", "1"])
                .current_dir(&worker))
            .await;
            assert!(!worker.join(build_dir).join(".cmake/api/v1/reply").exists());
            // A backend left behind by a previous configuration is not the
            // completed build's graph. No Ninja installation is needed here.
            std::fs::write(
                worker.join(build_dir).join("build.ninja"),
                b"build stale-output: phony\n",
            )
            .unwrap();
            let text = format!(
                "cmake --build {} --config Release",
                shell_words::quote(build_dir)
            );
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::CmakeBuild), &text)
                    .unwrap();
            let output = run(Command::new("sh")
                .args(["-c", discovery.query()])
                .env("RCH_WKR_BIN", &binary)
                .current_dir(&worker))
            .await;
            assert!(
                output.stdout.starts_with(
                    format!("{}\n", rch_common::cmake_outputs::OUTPUT_HEADER).as_bytes()
                )
            );
            let selected = discovery.resolve(&output.stdout).unwrap();
            let executable = format!("{build_dir}/nested products/app");
            let archive = format!("{build_dir}/libsample.a");
            assert!(selected.contains(&executable));
            assert!(selected.contains(&archive));
            let selected = merge_patterns(&default_c_cpp_artifact_patterns(), &selected);
            let configuration = rch_common::WorkerConfig::default();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "makefiles".into(),
                "makefiles-identity".into(),
                TransferConfig::default(),
            )
            .with_local_root(stage.clone());
            let mut retrieval =
                pipeline.local_artifact_retrieval_for_test(&configuration, &worker, &selected);
            run(&mut retrieval).await;
            for path in [&executable, &archive] {
                assert_eq!(
                    std::fs::read(stage.join(path)).unwrap(),
                    std::fs::read(worker.join(path)).unwrap()
                );
            }
            for name in [
                "CMakeCache.txt",
                "Makefile",
                "cmake_install.cmake",
                "CMakeFiles",
                "build.ninja",
            ] {
                assert!(
                    !stage.join(build_dir).join(name).exists(),
                    "published backend {name}"
                );
            }
            for name in ["CMakeLists.txt", "main.c", "value.c"] {
                assert!(!stage.join(name).exists(), "published source {name}");
                assert_eq!(
                    std::fs::read(local.join(name)).unwrap(),
                    b"caller source sentinel\n"
                );
            }
            for name in [
                "CMakeCache.txt",
                "Makefile",
                "cmake_install.cmake",
                "build.ninja",
            ] {
                assert_eq!(
                    std::fs::read(local.join(build_dir).join(name)).unwrap(),
                    b"caller backend sentinel\n"
                );
            }
            let output = run(&mut Command::new(stage.join(&executable))).await;
            assert_eq!(output.stdout, b"cmake-makefiles-delivered\n");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires CMake, Ninja, Meson, a C compiler and rsync"]
    async fn real_build_tools_return_custom_tree_outputs_through_guarded_rsync() {
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            command.stdin(Stdio::null()).kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(60), command.output())
                .await
                .expect("owned build-system fixture timed out")
                .expect("CMake, Ninja, Meson, a C compiler and rsync are required");
            assert!(output.status.success(), "{command:?}: {output:?}");
            output
        }

        for (kind, command, build_dir, executable) in [
            (
                CompilationKind::CmakeBuild,
                "cmake --build 'cmake build' --config Release",
                "cmake build",
                "bin/app",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build build",
                "build",
                "bin/app",
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build multi-config --config=Release",
                "multi-config",
                "bin/Release/app",
            ),
            (
                CompilationKind::Ninja,
                "ninja -C obj/debug",
                "obj/debug",
                "obj/bin/app",
            ),
            (CompilationKind::Ninja, "ninja -C src", "src", "bin/app"),
            (
                CompilationKind::Ninja,
                "ninja -C src -f graph.ninja",
                "src",
                "bin/app",
            ),
            (
                CompilationKind::Meson,
                "meson compile -C target/meson",
                "target/meson",
                "target/meson/app",
            ),
        ] {
            let root = tempfile::tempdir().unwrap().keep();
            let worker = root.join("worker");
            let local = root.join("caller");
            let stage = root.join("stage");
            for path in [&worker, &local, &stage] {
                std::fs::create_dir_all(path.join(build_dir)).unwrap();
                std::fs::create_dir_all(path.join("build")).unwrap();
            }
            std::fs::write(worker.join("main.c"), b"#include <stdio.h>\nint main(void) { puts(\"build-tree-delivered\"); return 0; }\n").unwrap();
            std::fs::write(local.join("main.c"), b"caller source sentinel\n").unwrap();
            std::fs::write(worker.join(build_dir).join("source.c"), b"#include <stdio.h>\nint main(void) { puts(\"build-tree-delivered\"); return 0; }\n").unwrap();
            std::fs::write(
                local.join(build_dir).join("source.c"),
                b"in-tree caller source sentinel\n",
            )
            .unwrap();
            for metadata in ["build.ninja", "cmake_install.cmake"] {
                std::fs::write(
                    local.join(build_dir).join(metadata),
                    b"caller build graph sentinel\n",
                )
                .unwrap();
            }
            std::fs::create_dir_all(local.join(executable).parent().unwrap()).unwrap();
            std::fs::write(local.join(executable), b"stale local executable\n").unwrap();
            std::fs::write(worker.join("build/stale-app"), b"another build\n").unwrap();
            std::fs::write(
                worker.join("build/main.dwo"),
                b"undeclared split-debug sidecar\n",
            )
            .unwrap();
            match kind {
                CompilationKind::CmakeBuild => {
                    std::fs::write(
                        worker.join("asset.cmake.in"),
                        b"set(RCH_GENERATED_ASSET 37)\n",
                    )
                    .unwrap();
                    std::fs::write(worker.join("CMakeLists.txt"), b"cmake_minimum_required(VERSION 3.20)\nproject(rch_build_tree C)\nset(CMAKE_RUNTIME_OUTPUT_DIRECTORY \"${CMAKE_BINARY_DIR}/../bin\")\nadd_executable(app main.c)\nadd_custom_command(OUTPUT generated_asset.cmake COMMAND ${CMAKE_COMMAND} -E copy \"${CMAKE_SOURCE_DIR}/asset.cmake.in\" generated_asset.cmake DEPENDS asset.cmake.in)\nadd_custom_target(generated_asset ALL DEPENDS generated_asset.cmake)\n").unwrap();
                    let generator = if build_dir == "multi-config" {
                        "Ninja Multi-Config"
                    } else {
                        "Ninja"
                    };
                    run(Command::new("cmake")
                        .current_dir(&worker)
                        .args(["-S", ".", "-B", build_dir, "-G", generator]))
                    .await;
                }
                CompilationKind::Ninja => {
                    let manifest = if command.contains("-f graph.ninja") {
                        "graph.ninja"
                    } else {
                        "build.ninja"
                    };
                    std::fs::write(worker.join(build_dir).join(manifest), b"rule cc\n  command = cc $in -o $out\nbuild ../bin/app: cc source.c\nbuild all: phony ../bin/app\ndefault all\n").unwrap();
                }
                CompilationKind::Meson => {
                    std::fs::write(
                        worker.join("meson.build"),
                        b"project('rch-build-tree', 'c')\nexecutable('app', 'main.c')\n",
                    )
                    .unwrap();
                    run(Command::new("meson")
                        .current_dir(&worker)
                        .args(["setup", build_dir]))
                    .await;
                }
                _ => unreachable!(),
            }
            std::fs::create_dir_all(worker.join(executable).parent().unwrap()).unwrap();
            run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", command]))
            .await;
            std::fs::write(
                worker.join(build_dir).join(".rch-clean-overlay-base.tar"),
                b"private source transport\n",
            )
            .unwrap();

            let config = rch_common::WorkerConfig {
                id: rch_common::WorkerId::new("build-tree-fixture"),
                ..Default::default()
            };
            let pipeline = TransferPipeline::new(
                local.clone(),
                "build-tree".into(),
                "build-tree-identity".into(),
                TransferConfig::default(),
            )
            .with_local_root(stage.clone());
            let discovery = BuildSystemOutputDiscovery::for_command(Some(kind), command).unwrap();
            let output = run(Command::new("sh")
                .current_dir(&worker)
                .args(["-c", discovery.query()]))
            .await;
            let selected = discovery.resolve(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "{command}: {error}: {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            });
            if build_dir == "multi-config" {
                assert!(worker.join(build_dir).join("build-Release.ninja").is_file());
                assert!(selected.iter().any(|pattern| pattern == "bin/Release/app"));
                assert!(!selected.iter().any(|pattern| pattern == "bin/Debug/app"));
            }
            assert!(
                output
                    .stdout
                    .starts_with(format!("{OUTPUT_HEADER}\n").as_bytes()),
                "the worker query must bind its output roots"
            );
            if kind == CompilationKind::CmakeBuild {
                // The graph contains CMake's absolute generated-file names.
                // A worker mirror may enter that same tree through a symlink;
                // both cwd spellings must still select exactly the same files.
                let logical = root.join("logical-worker");
                std::os::unix::fs::symlink(&worker, &logical).unwrap();
                let mirrored_query = format!(
                    "cd {} && {}",
                    shell_words::quote(logical.to_str().unwrap()),
                    discovery.query(),
                );
                let mirrored = run(Command::new("sh")
                    .current_dir(&root)
                    .args(["-c", &mirrored_query]))
                .await;
                assert_eq!(discovery.resolve(&mirrored.stdout).unwrap(), selected);
                let mirrored = std::str::from_utf8(&mirrored.stdout).unwrap();
                let mut roots = mirrored.lines().skip(1);
                assert_eq!(roots.next(), logical.to_str());
                let physical = worker.canonicalize().unwrap();
                assert_eq!(roots.next(), physical.to_str());
            }
            let selected = merge_patterns(&default_c_cpp_artifact_patterns(), &selected);
            let mut retrieval =
                pipeline.local_artifact_retrieval_for_test(&config, &worker, &selected);
            run(&mut retrieval).await;
            assert_eq!(
                std::fs::read(stage.join(executable)).unwrap(),
                std::fs::read(worker.join(executable)).unwrap()
            );
            assert!(!stage.join("main.c").exists());
            if build_dir != "build" {
                assert!(!stage.join(build_dir).join("source.c").exists());
            }
            assert_eq!(
                std::fs::read(stage.join("build/stale-app")).unwrap(),
                b"another build\n"
            );
            assert_eq!(
                std::fs::read(stage.join("build/main.dwo")).unwrap(),
                b"undeclared split-debug sidecar\n"
            );
            for metadata in ["build.ninja", "cmake_install.cmake"] {
                assert!(!stage.join(build_dir).join(metadata).exists());
                assert_eq!(
                    std::fs::read(local.join(build_dir).join(metadata)).unwrap(),
                    b"caller build graph sentinel\n",
                );
            }
            if kind == CompilationKind::CmakeBuild {
                assert_eq!(
                    std::fs::read(stage.join(build_dir).join("generated_asset.cmake")).unwrap(),
                    b"set(RCH_GENERATED_ASSET 37)\n",
                );
            }
            assert!(
                !stage
                    .join(build_dir)
                    .join(".rch-clean-overlay-base.tar")
                    .exists()
            );
            assert_eq!(
                std::fs::read(local.join("main.c")).unwrap(),
                b"caller source sentinel\n"
            );
            assert_eq!(
                std::fs::read(local.join(build_dir).join("source.c")).unwrap(),
                b"in-tree caller source sentinel\n"
            );
            let output = run(&mut Command::new(stage.join(executable))).await;
            assert_eq!(output.stdout, b"build-tree-delivered\n");
        }
    }
}
