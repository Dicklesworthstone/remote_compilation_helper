//! Named Cargo binary/example retrieval without unrelated pooled build outputs.
//!
//! This is an optimization of the existing retrieval policy, not a proof of
//! output completeness. Only literal `cargo build --bin/--example` selections
//! narrow retrieval. The shared parser also identifies explicit named test and
//! benchmark executables under `--no-run` for the completed-output contract;
//! their transfer policy still comes from the ordinary build-only path.
//! Unknown flags, shell expansion, other target kinds, response files and
//! custom target specifications retain the broad policy.

use rch_common::CompilationKind;
use std::collections::BTreeSet;
use std::path::Path;

/// One bounded parse shared by the transfer optimization and the required
/// output capture. The latter must never guess selectors from the globs.
pub(in crate::hook) struct NamedCargoSelection {
    pub(in crate::hook) bins: BTreeSet<String>,
    pub(in crate::hook) examples: BTreeSet<String>,
    pub(in crate::hook) tests: BTreeSet<String>,
    pub(in crate::hook) benches: BTreeSet<String>,
    pub(in crate::hook) message_formats: Vec<String>,
    pub(in crate::hook) broad_targets: bool,
    /// `--lib` where only named targets are accepted; see `library_packages`.
    library: bool,
    packages: BTreeSet<String>,
    workspace: bool,
    targets: BTreeSet<String>,
    profile: String,
}

impl NamedCargoSelection {
    /// The packages whose library `--lib` selects, empty without `--lib`.
    /// `None` when the command does not name them literally: `--lib` itself
    /// says neither which packages are meant nor what their crates are called.
    pub(in crate::hook) fn library_packages(&self) -> Option<BTreeSet<String>> {
        if !self.library {
            return Some(BTreeSet::new());
        }
        (!self.workspace && literal_package_names(&self.packages)).then(|| self.packages.clone())
    }
}

pub(in crate::hook) fn selection(
    kind: Option<CompilationKind>,
    command: &str,
) -> Option<NamedCargoSelection> {
    parse_selection(kind, command, true)
}

/// Only caller-visible JSON needs to bind package selectors. Ordinary Cargo
/// and glob retrieval still accept Cargo's full opaque package syntax.
pub(in crate::hook) fn caller_packages(
    kind: Option<CompilationKind>,
    command: &str,
) -> anyhow::Result<BTreeSet<String>> {
    let parsed = selection(kind, command)
        .ok_or_else(|| anyhow::anyhow!("cannot establish caller Cargo package selection"))?;
    anyhow::ensure!(
        parsed.packages.is_empty()
            || (!parsed.workspace && literal_package_names(&parsed.packages)),
        "RCH_CARGO_JSON_STDOUT requires literal package names for -p/--package without --workspace or --all"
    );
    Ok(parsed.packages)
}

pub(in crate::hook) fn literal_package_names(names: &BTreeSet<String>) -> bool {
    !names.is_empty() && names.iter().all(|name| component(name))
}

/// The same literal Cargo grammar, with complete build selections permitted.
/// This does not narrow transfer globs or opt into caller JSON projection.
pub(in crate::hook) fn retrieval_selection(
    kind: Option<CompilationKind>,
    command: &str,
) -> Option<NamedCargoSelection> {
    parse_selection(kind, command, false)
}

fn parse_selection(
    kind: Option<CompilationKind>,
    command: &str,
    require_named: bool,
) -> Option<NamedCargoSelection> {
    let kind = kind?;
    // Zigbuild receipt capture is opt-in. Ordinary named-output narrowing and
    // automatic capture retain their existing Cargo build-only behavior.
    if require_named && kind == CompilationKind::CargoZigbuild {
        return None;
    }
    let args = build_arguments(kind, command)?;
    let mut bins = BTreeSet::new();
    let mut examples = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let mut benches = BTreeSet::new();
    let mut no_run = false;
    let mut targets = BTreeSet::new();
    let mut message_formats = Vec::new();
    let mut profile = None;
    let mut broad_targets = false;
    let mut library = false;
    let mut packages = BTreeSet::new();
    let mut workspace = false;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "--bin" | "--example" if kind == CompilationKind::CargoBuild || !require_named => {
                let name = inline.or_else(|| iter.next())?;
                if !component(name) {
                    return None;
                }
                if flag == "--bin" {
                    bins.insert(name);
                } else {
                    examples.insert(name);
                }
            }
            "--test" if kind == CompilationKind::CargoTest || !require_named => {
                let name = inline.or_else(|| iter.next())?;
                if !component(name) {
                    return None;
                }
                tests.insert(name);
            }
            "--bench" if kind == CompilationKind::CargoBench || !require_named => {
                let name = inline.or_else(|| iter.next())?;
                if !component(name) {
                    return None;
                }
                benches.insert(name);
            }
            "--no-run"
                if matches!(
                    kind,
                    CompilationKind::CargoTest | CompilationKind::CargoBench
                ) && inline.is_none() =>
            {
                no_run = true;
            }
            "--lib" if require_named && kind == CompilationKind::CargoBuild && inline.is_none() => {
                library = true;
            }
            "--bins" | "--examples" | "--lib" | "--tests" | "--benches" | "--all-targets"
                if !require_named && inline.is_none() =>
            {
                broad_targets = true;
            }
            "--target" => {
                let target = inline.or_else(|| iter.next())?;
                // Cargo substitutes host-tuple at runtime; it is not a directory.
                if !component(target)
                    || target == "host-tuple"
                    // Zigbuild consumes Cargo's JSON while assembling fat
                    // binaries and emits no complete receipt for this target.
                    || (kind == CompilationKind::CargoZigbuild
                        && target == "universal2-apple-darwin")
                {
                    return None;
                }
                targets.insert(target);
            }
            "--profile" => {
                let value = inline.or_else(|| iter.next())?;
                let dir = match value {
                    "dev" | "test" => "debug",
                    "release" | "bench" => "release",
                    value if component(value) => value,
                    _ => return None,
                };
                set_profile(&mut profile, dir)?;
            }
            "--release" | "-r" if inline.is_none() => {
                set_profile(&mut profile, "release")?;
            }
            "--message-format" => {
                let value = inline.or_else(|| iter.next())?;
                if value.is_empty() || value.starts_with('-') {
                    return None;
                }
                message_formats.push(value);
            }
            "--package" | "-p" | "--exclude" | "--jobs" | "-j" | "--features" | "-F"
            | "--color" | "--manifest-path" | "--target-dir" => {
                // Consume option values exactly once, never as target flags.
                let value = inline.or_else(|| iter.next())?;
                if value.is_empty() || value.starts_with('-') {
                    return None;
                }
                if matches!(flag, "--package" | "-p") {
                    packages.insert(value.to_owned());
                }
            }
            "--workspace" | "--all" if inline.is_none() => workspace = true,
            "--all-features" | "--no-default-features" | "--keep-going" if inline.is_none() => {}
            _ if global_switch(arg) => {}
            _ if inline.is_none()
                && ["-p", "-j", "-F"]
                    .iter()
                    .any(|prefix| arg.starts_with(*prefix) && arg.len() > prefix.len()) =>
            {
                if let Some(package) = arg.strip_prefix("-p") {
                    packages.insert(package.to_owned());
                }
            }
            // Includes --bins/--examples/--all-targets and test selectors,
            // --timings, --config, -Z, output-dir overrides and `--` passthrough.
            _ => return None,
        }
    }
    if require_named
        && bins.is_empty()
        && examples.is_empty()
        && tests.is_empty()
        && benches.is_empty()
        && !library
    {
        return None;
    }
    // Executing tests/benches produces a result stream, not caller-owned
    // executables. Only Cargo's own --no-run can enable output capture; a
    // similarly named test-program argument after `--` never reaches here.
    if matches!(
        kind,
        CompilationKind::CargoTest | CompilationKind::CargoBench
    ) && !no_run
    {
        return None;
    }
    Some(NamedCargoSelection {
        bins: bins.into_iter().map(str::to_string).collect(),
        examples: examples.into_iter().map(str::to_string).collect(),
        tests: tests.into_iter().map(str::to_string).collect(),
        benches: benches.into_iter().map(str::to_string).collect(),
        message_formats: message_formats.into_iter().map(str::to_string).collect(),
        broad_targets,
        library,
        packages,
        workspace,
        targets: targets.into_iter().map(str::to_string).collect(),
        profile: profile.unwrap_or("debug").to_owned(),
    })
}

/// Return project-root patterns; the caller rebases them for custom target dirs.
pub(super) fn patterns(
    kind: Option<CompilationKind>,
    command: Option<&str>,
) -> Option<Vec<String>> {
    if kind != Some(CompilationKind::CargoBuild) {
        return None;
    }
    // A library can lie at its copied path or only in Cargo's build cache,
    // under a crate name the command does not say. No glob can name it.
    let NamedCargoSelection {
        bins,
        examples,
        targets,
        profile,
        ..
    } = selection(kind, command?).filter(|selection| !selection.library)?;
    let roots: Vec<String> = if targets.is_empty() {
        // Configuration/environment can choose a target even without --target.
        vec![format!("target/{profile}"), format!("target/*/{profile}")]
    } else {
        targets
            .into_iter()
            .map(|target| format!("target/{target}/{profile}"))
            .collect()
    };
    let mut selected = BTreeSet::new();
    for root in roots {
        for name in &bins {
            add_named_output(&mut selected, &root, name);
        }
        let example_root = format!("{root}/examples");
        for name in &examples {
            // Examples may be bin, rlib, staticlib, cdylib or dylib targets.
            // Keep both executable spelling and normalized crate/library names
            // rather than assuming that every example has a main function.
            let crate_name = name.replace('-', "_");
            for stem in [
                (*name).to_owned(),
                crate_name.clone(),
                format!("lib{crate_name}"),
            ] {
                add_named_output(&mut selected, &example_root, &stem);
            }
        }
        // A linked binary may still need dynamic dependencies. Preserve these
        // and split-debug data, but not dependency rlibs/rmeta/object caches or
        // other hashed executables from the shared target pool.
        let mut runtime_dirs = vec![root.clone(), format!("{root}/deps")];
        if !examples.is_empty() {
            runtime_dirs.push(example_root);
        }
        for directory in runtime_dirs {
            for suffix in ["so", "so.*", "dylib", "dll", "pdb", "dwo", "dwp"] {
                selected.insert(format!("{directory}/*.{suffix}"));
            }
            selected.insert(format!("{directory}/*.dSYM/**"));
        }
    }
    Some(selected.into_iter().collect())
}

/// Platform extensions and sidecar bundles, but not unrelated name prefixes.
fn add_named_output(selected: &mut BTreeSet<String>, directory: &str, name: &str) {
    selected.insert(format!("{directory}/{name}"));
    selected.insert(format!("{directory}/{name}.*"));
    selected.insert(format!("{directory}/{name}.*/**"));
}

fn set_profile<'a>(profile: &mut Option<&'a str>, value: &'a str) -> Option<()> {
    if profile.is_some_and(|previous| previous != value) {
        return None;
    }
    *profile = Some(value);
    Some(())
}

// These switches take no operand and do not select a different output tree.
// Cargo accepts them on either side of a built-in verb.
fn global_switch(word: &str) -> bool {
    matches!(
        word,
        "--locked" | "--frozen" | "--offline" | "--verbose" | "--quiet" | "-v" | "-vv" | "-q"
    )
}

/// No path separators, glob operators, traversal, suffixes or filter syntax.
fn component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Reuse the managed Cargo parser's literal-shell validation and decoding.
/// `rch exec` reconstructs argv with shell_words::join, so even an ordinary
/// manifest/target path containing spaces or quotes reaches this policy quoted.
/// Splitting that string on whitespace either lost the argument boundary or
/// disabled the required-output contract entirely. Only decoded literal words
/// may select outputs; this remains narrower than the managed execution grammar.
fn build_arguments(kind: CompilationKind, command: &str) -> Option<Vec<String>> {
    if command.len() > 65_536
        || command.chars().any(|ch| ch.is_control() && ch != '\t')
        // Comments could swallow appended instrumentation; brace syntax is
        // shell-dependent. Neither spelling belongs to this bounded subset,
        // including quoted occurrences. Do not silently reinterpret either.
        || command.contains(['#', '{', '}'])
    {
        return None;
    }
    let (tokens, _) =
        crate::hook::cargo_target_dir::managed_clean_overlay_cargo_tokens(command).ok()?;
    if tokens.len() > 4096 || tokens.iter().any(|word| word.chars().any(char::is_control)) {
        return None;
    }
    // The managed lexer accepts more prefixes than command classification.
    // New plugin capture must stay within the forms RCH actually admits; do
    // not extend existing command classification through this opt-in parser.
    if kind == CompilationKind::CargoZigbuild
        && rch_common::classify_command(command).kind != Some(kind)
    {
        return None;
    }
    // Keep the original wrapper allowlist below: using the shared lexer does
    // not admit chdir, arbitrary wrappers, or a different Cargo subcommand.
    let words: Vec<_> = tokens.iter().map(String::as_str).collect();
    let mut index = 0;
    let mut standalone_xwin = false;
    let mut standalone_zigbuild = false;
    loop {
        while words.get(index).is_some_and(|word| {
            word.split_once('=')
                .is_some_and(|(key, _)| rch_common::ssh_utils::is_valid_env_key(key))
        }) {
            index += 1;
        }
        let executable = Path::new(words.get(index)?).file_name()?.to_str()?;
        match executable.strip_suffix(".exe").unwrap_or(executable) {
            "cargo" => break,
            "cargo-xwin" if kind == CompilationKind::CargoBuild => {
                standalone_xwin = true;
                break;
            }
            "cargo-zigbuild" if kind == CompilationKind::CargoZigbuild => {
                standalone_zigbuild = true;
                break;
            }
            "env" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    match *word {
                        "--" => {
                            index += 1;
                            break;
                        }
                        "-i" | "--ignore-environment" => index += 1,
                        "-u" | "--unset" => {
                            let key = words.get(index + 1)?;
                            if !rch_common::ssh_utils::is_valid_env_key(key) {
                                return None;
                            }
                            index += 2;
                        }
                        _ if word.starts_with("--unset=") => {
                            if !rch_common::ssh_utils::is_valid_env_key(&word[8..]) {
                                return None;
                            }
                            index += 1;
                        }
                        _ if word.starts_with('-') => return None,
                        _ => break,
                    }
                }
            }
            "rustup" => {
                if words.get(index + 1) != Some(&"run") {
                    return None;
                }
                let channel = words.get(index + 2)?;
                if channel.is_empty() || channel.starts_with('-') {
                    return None;
                }
                index += 3;
            }
            _ => return None,
        }
    }
    index += 1;
    if !standalone_xwin && words.get(index).is_some_and(|word| word.starts_with('+')) {
        // Older standalone zigbuild versions pass this form through Cargo
        // without their linker configuration. Cargo's own +toolchain form
        // has established plugin semantics.
        if standalone_zigbuild {
            return None;
        }
        index += 1;
    }
    // Keep the plugin invocation intact for execution; only parse the Cargo
    // build options after its explicit verb for named-output custody.
    let plugin = words.get(index) == Some(&"xwin");
    if kind == CompilationKind::CargoBuild && plugin {
        index += 1;
    } else if !standalone_xwin && !standalone_zigbuild && kind != CompilationKind::CargoZigbuild {
        // Inspect only the options whose effect is known. In particular,
        // --config, -C and -Z may change the meaning of the whole invocation.
        // Never search their operands for something that looks like a verb.
        loop {
            match &words[index..] {
                ["--color", "auto" | "always" | "never", ..] => index += 2,
                ["--color=auto" | "--color=always" | "--color=never", ..] => index += 1,
                [word, ..] if global_switch(word) => index += 1,
                _ => break,
            }
        }
    }
    let subcommand = words.get(index).copied()?;
    if (standalone_xwin || plugin) && subcommand != "build" {
        return None;
    }
    if !matches!(
        (kind, standalone_zigbuild, subcommand),
        (CompilationKind::CargoBuild, false, "build" | "b")
            | (CompilationKind::CargoTest, false, "test" | "t")
            | (CompilationKind::CargoBench, false, "bench")
            | (CompilationKind::CargoZigbuild, _, "zigbuild")
            | (CompilationKind::CargoZigbuild, true, "build" | "b")
    ) {
        return None;
    }
    let args: Vec<_> = tokens.into_iter().skip(index + 1).collect();
    rch_common::cargo_args::normalize_manifest_options(&args).ok()
}

#[cfg(test)]
mod quoted_tests;

#[cfg(test)]
mod tests {
    use super::super::{get_custom_target_artifact_patterns, get_project_artifact_patterns};
    use super::*;

    fn select(command: &str) -> Option<Vec<String>> {
        patterns(Some(CompilationKind::CargoBuild), Some(command))
    }

    #[test]
    fn caller_packages_share_the_literal_argument_boundaries() {
        let kind = Some(CompilationKind::CargoBuild);
        for flag in [
            "-p cli",
            "-pcli",
            "-p=cli",
            "--package 'cli'",
            "--package=cli",
        ] {
            let command = format!(
                "cargo build --bin app --features 'one -p fake' {flag} --message-format=json -ptool-kit -p cli"
            );
            assert_eq!(
                caller_packages(kind, &command).unwrap(),
                BTreeSet::from(["cli".to_owned(), "tool-kit".to_owned()]),
                "{command}"
            );
        }
        let all = "cargo build --workspace --bin app --message-format=json";
        assert!(caller_packages(kind, all).unwrap().is_empty());
        for args in [
            "--package 'cli*'",
            "-p cli@1",
            "--workspace -p cli",
            "--all -pcli",
        ] {
            let command = format!("cargo build --bin app {args} --message-format=json");
            assert!(caller_packages(kind, &command).is_err(), "{command}");
            assert!(select(&command).is_some(), "{command}");
        }
    }

    #[test]
    fn a_library_is_selected_only_through_its_literal_package() {
        let kind = Some(CompilationKind::CargoBuild);
        let library = |command: &str| selection(kind, command).unwrap().library_packages();
        for (command, packages) in [
            ("cargo build --lib -p kit", Some(vec!["kit"])),
            (
                "cargo build -pkit --lib -p other",
                Some(vec!["kit", "other"]),
            ),
            ("cargo build --bin app -p kit", Some(vec![])),
            ("cargo build --lib", None),
            ("cargo build --lib --bin app", None),
            ("cargo build --lib --workspace -p kit", None),
            ("cargo build --lib -p 'kit*'", None),
        ] {
            let packages: Option<BTreeSet<_>> =
                packages.map(|names| names.into_iter().map(str::to_owned).collect());
            assert_eq!(library(command), packages, "{command}");
        }
        // No transfer glob can name a library, and a complete build that
        // contains one is still a broad selection.
        assert!(select("cargo build --lib -p kit").is_none());
        let broad = retrieval_selection(kind, "cargo build --lib -p kit").unwrap();
        assert!(broad.broad_targets && !broad.library);
        // Only a build delivers a library, and `--lib` takes no value.
        assert!(selection(kind, "cargo build --lib=kit -p kit").is_none());
        for (kind, subcommand) in [
            (CompilationKind::CargoTest, "test"),
            (CompilationKind::CargoBench, "bench"),
        ] {
            let command = format!("cargo {subcommand} --no-run --lib -p kit");
            assert!(selection(Some(kind), &command).is_none(), "{command}");
        }
    }

    #[test]
    fn zigbuild_retrieval_selection_keeps_literal_plugin_forms_opt_in() {
        let kind = Some(CompilationKind::CargoZigbuild);
        for command in [
            "cargo zigbuild --bin app --profile lean",
            "cargo +nightly zigbuild '--bin=app' --profile=lean",
            "cargo-zigbuild zigbuild --bin app --profile lean",
            "cargo-zigbuild build --bin app --profile lean",
            "cargo-zigbuild b --bin app --profile lean",
            "env -u CARGO_TARGET_DIR /opt/bin/cargo-zigbuild build --bin 'app' --profile 'lean'",
            "env -- cargo-zigbuild b --bin app --profile lean",
            "MODE=release cargo zigbuild --bin app --profile lean",
        ] {
            assert_eq!(
                rch_common::classify_command(command).kind,
                kind,
                "{command}"
            );
            let parsed = retrieval_selection(kind, command).unwrap();
            assert_eq!(parsed.bins, BTreeSet::from(["app".into()]));
            assert_eq!(parsed.profile, "lean");
            assert!(!parsed.broad_targets);
            assert!(parsed.message_formats.is_empty());
            assert!(selection(kind, command).is_none(), "{command}");
            assert!(patterns(kind, Some(command)).is_none(), "{command}");
            assert!(retrieval_selection(Some(CompilationKind::CargoBuild), command).is_none());
        }
        let selection = retrieval_selection(
            kind,
            "env -- cargo zigbuild --workspace --lib --example sample --target aarch64-unknown-linux-gnu --target=x86_64-unknown-linux-gnu",
        )
        .unwrap();
        assert!(selection.broad_targets);
        assert_eq!(selection.examples, BTreeSet::from(["sample".into()]));
        assert_eq!(
            selection.targets,
            BTreeSet::from([
                "aarch64-unknown-linux-gnu".into(),
                "x86_64-unknown-linux-gnu".into()
            ])
        );
    }

    #[test]
    fn zigbuild_retrieval_selection_refuses_incomplete_or_ambiguous_forms() {
        for command in [
            "cargo build --bin app",
            "cargo-zigbuild check --bin app",
            "cargo-zigbuild test --no-run",
            "cargo-zigbuild zig cc source.c",
            "cargo zigbuild --no-run",
            "cargo-zigbuild +nightly build",
            "cargo-zigbuild +stable zigbuild",
            "rustup run nightly cargo-zigbuild b --bin app",
            "rustup run nightly cargo zigbuild --bin app",
            "cargo zigbuild --target aarch64-unknown-linux-gnu.2.17",
            "cargo-zigbuild build --target universal2-apple-darwin",
            "cargo zigbuild --target x86_64-apple-darwin --target=universal2-apple-darwin",
            "cargo zigbuild --target='universal2-apple-darwin'",
            "cargo zigbuild --target path/custom.json",
            "cargo zigbuild --bin app -- --message-format=json",
            "env --chdir=/tmp cargo zigbuild --bin app",
            "/usr/bin/time -p cargo zigbuild --bin app",
            "sh -c 'cargo zigbuild --bin app'",
            "cargo zigbuild --bin app && echo done",
            "cargo zigbuild --bin '$OUTPUT'",
        ] {
            assert!(
                retrieval_selection(Some(CompilationKind::CargoZigbuild), command).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn explicit_bins_select_only_the_requested_profile_and_names() {
        let selected = select("cargo build --release --bin rch --bin=rchd --bin rch").unwrap();
        for expected in [
            "target/release/rch",
            "target/release/rchd",
            "target/*/release/rch",
            "target/release/rch.*",
            "target/release/rch.*/**",
            "target/release/deps/*.so",
            "target/release/deps/*.dwo",
        ] {
            assert!(
                selected.iter().any(|pattern| pattern == expected),
                "{expected}"
            );
        }
        assert!(!selected.iter().any(|pattern| pattern.contains("debug")));
        assert!(
            !selected
                .iter()
                .any(|pattern| pattern.ends_with("release/**"))
        );
        assert!(!selected.iter().any(|pattern| pattern.ends_with("deps/**")));
        assert_eq!(
            selected
                .iter()
                .filter(|p| *p == "target/release/rch")
                .count(),
            1
        );
    }

    #[test]
    fn wrappers_profiles_targets_and_opaque_arguments_are_resolved() {
        for command in [
            "CARGO_TARGET_DIR=/tmp/out cargo +nightly build --bin app --profile small --target x86_64-unknown-linux-gnu",
            "env -u RUSTFLAGS -- rustup run nightly /usr/bin/cargo b --bin=app --profile=small --target=x86_64-unknown-linux-gnu",
        ] {
            let selected = select(command).unwrap();
            assert!(selected.contains(&"target/x86_64-unknown-linux-gnu/small/app".into()));
            assert!(
                selected
                    .iter()
                    .all(|p| p.starts_with("target/x86_64-unknown-linux-gnu/small/"))
            );
        }
        assert!(select("cargo build --package --bin app").is_none());
        assert!(select("cargo build --features=--bin=decoy").is_none());
        assert!(
            select("cargo build --bin app --profile dev")
                .unwrap()
                .contains(&"target/debug/app".into())
        );
        assert!(
            select("cargo build --bin app --target a --target b")
                .unwrap()
                .contains(&"target/b/debug/app".into())
        );
    }

    #[test]
    fn short_manifest_selectors_preserve_named_outputs_and_retrieval_capture() {
        let expected =
            select("cargo build --manifest-path 'crates/an app/Cargo.toml' --bin app --release")
                .unwrap();
        for selector in [
            "-m 'crates/an app/Cargo.toml' -r",
            "'-mcrates/an app/Cargo.toml' -r",
            "'-m=crates/an app/Cargo.toml' -r",
            "-qrm 'crates/an app/Cargo.toml'",
            "'-vvrm=crates/an app/Cargo.toml'",
        ] {
            let command = format!("cargo build {selector} --bin app");
            assert_eq!(select(&command).unwrap(), expected, "{command}");
            let capture = retrieval_selection(Some(CompilationKind::CargoBuild), &command).unwrap();
            assert_eq!(capture.bins, BTreeSet::from(["app".to_owned()]));
            assert_eq!(capture.profile, "release");
            let command = format!("cargo test {selector} --test suite --no-run");
            let capture = retrieval_selection(Some(CompilationKind::CargoTest), &command).unwrap();
            assert_eq!(capture.tests, BTreeSet::from(["suite".to_owned()]));
            assert_eq!(capture.profile, "release");
        }
        for command in [
            "cargo build --bin app -m",
            "cargo build --bin app -qm=",
            "cargo build --bin app -m Cargo.toml --manifest-path other/Cargo.toml",
            "cargo build --bin app -- -m crates/app/Cargo.toml",
        ] {
            assert!(select(command).is_none(), "{command}");
            assert!(retrieval_selection(Some(CompilationKind::CargoBuild), command).is_none());
        }
    }

    #[test]
    fn xwin_builds_keep_named_output_target_and_profile_custody() {
        for command in [
            "cargo xwin build --locked --release --target x86_64-pc-windows-msvc --bin app",
            "cargo +nightly xwin build --release --target=x86_64-pc-windows-msvc --bin=app",
            "cargo-xwin build --release --target x86_64-pc-windows-msvc --bin app",
            "env CARGO_HOME=/opt/cargo cargo-xwin xwin build --release --target x86_64-pc-windows-msvc --bin app",
        ] {
            let selected = select(command).unwrap();
            assert!(selected.contains(&"target/x86_64-pc-windows-msvc/release/app".to_owned()));
            assert!(
                selected
                    .iter()
                    .all(|path| path.starts_with("target/x86_64-pc-windows-msvc/release/"))
            );
            assert!(!selected.iter().any(|path| path.ends_with("release/**")));
        }
        for command in [
            "cargo xwin check --bin app",
            "cargo-xwin install --bin app",
            "cargo xwin b --bin app",
            "cargo xwin build --bin app --help",
            "cargo xwin build --bin app; cargo build --bin other",
        ] {
            assert!(
                select(command).is_none(),
                "accepted unsupported plugin command {command}"
            );
        }
    }

    #[test]
    fn ambiguous_or_additional_outputs_retain_the_broad_policy() {
        for command in [
            "cargo build",
            "cargo build --bins",
            "cargo build --bin app --lib",
            "cargo build --bin app --examples",
            "cargo build --bin app --all-targets",
            "cargo build --bin app --timings",
            "cargo build --bin app --config foo.toml",
            "cargo build --bin app -Z unstable-options",
            "cargo build --bin app --out-dir out",
            "cargo test --no-run --bin app",
            "cargo rustc --bin app -- --emit asm",
            "cargo build --bin app --target custom.json",
            "cargo build --bin app --target host-tuple",
            "cargo build --bin app --profile ../source",
            "cargo build --bin ../app",
            "cargo build --bin app --release --profile dev",
            "cargo build --bin app --profile",
            "cargo build --bin app --unknown",
            "cargo build --bin app --",
            "cargo build --bin 'app*'",
            "cargo build --bin $APP",
            "cargo build --bin app; echo x",
            "env -C other cargo build --bin app",
            "sh -c cargo build --bin app",
        ] {
            assert!(
                select(command).is_none(),
                "narrowed ambiguous command: {command}"
            );
        }
        assert!(
            patterns(
                Some(CompilationKind::CargoDoc),
                Some("cargo build --bin app")
            )
            .is_none()
        );
    }

    #[test]
    fn both_live_retrieval_bases_use_the_selection() {
        let kind = Some(CompilationKind::CargoBuild);
        let command = Some("cargo build --bin app --profile lean");
        let project = get_project_artifact_patterns(kind, command, false);
        assert_eq!(project, patterns(kind, command).unwrap());
        assert!(get_project_artifact_patterns(kind, command, true).is_empty());
        let custom = get_custom_target_artifact_patterns(kind, command);
        for pattern in &project {
            assert!(custom.contains(&pattern.strip_prefix("target/").unwrap().to_owned()));
        }
        assert!(!custom.iter().any(|p| p == "lean/**" || p == "debug/**"));
    }

    #[test]
    fn named_examples_preserve_executable_and_library_forms_in_mixed_requests() {
        for command in [
            "cargo build --example demo-lib --profile lean",
            "cargo build --bin app --example=demo-lib --profile=lean",
        ] {
            let selected = select(command).unwrap();
            for expected in [
                "target/lean/examples/demo-lib",
                "target/lean/examples/demo_lib.*",
                "target/lean/examples/libdemo_lib.*",
                "target/*/lean/examples/libdemo_lib.*",
                "target/lean/examples/demo-lib.*/**",
                "target/lean/deps/*.so",
            ] {
                assert!(
                    selected.iter().any(|pattern| pattern == expected),
                    "{expected}"
                );
            }
            assert!(!selected.iter().any(|p| p.ends_with("examples/**")));
            let kind = Some(CompilationKind::CargoBuild);
            assert!(get_project_artifact_patterns(kind, Some(command), true).is_empty());
            let custom = get_custom_target_artifact_patterns(kind, Some(command));
            assert!(custom.contains(&"lean/examples/libdemo_lib.*".to_owned()));
        }
        let mixed = select("cargo build --bin app --example demo").unwrap();
        assert!(mixed.contains(&"target/debug/app".to_owned()));
        assert!(mixed.contains(&"target/debug/examples/demo".to_owned()));
        for command in [
            "cargo build --example demo --examples",
            "cargo build --example demo --lib",
            "cargo build --example demo --test integration",
            "cargo build --example ../demo",
            "cargo build --example demo --bin app --all-targets",
        ] {
            assert!(select(command).is_none(), "{command}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_rsync_keeps_outputs_sidecars_and_runtime_libraries_not_pool_residue() {
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;

        for (forwarded, example) in [(false, false), (true, false), (false, true), (true, true)] {
            let root = tempfile::tempdir().unwrap();
            let source = root.path().join("worker");
            let destination = root.path().join("local");
            let prefix = if forwarded { "lean" } else { "target/lean" };
            let mut keep = vec![
                "app",
                "app.exe",
                "app.pdb",
                "app.dSYM/Contents/Resources/DWARF/app",
                "deps/libneeded.so",
                "deps/libneeded.so.1",
                "deps/libneeded.dylib",
                "deps/needed.dll",
                "deps/split.dwo",
            ];
            if example {
                keep.extend([
                    "examples/demo-lib",
                    "examples/demo_lib.exe",
                    "examples/libdemo_lib.a",
                    "examples/demo_lib.lib",
                    "examples/libdemo_lib.rlib",
                    "examples/libdemo_lib.so",
                    "examples/demo-lib.dSYM/Contents/Info.plist",
                ]);
            }
            let omit = [
                "other",
                "app-helper",
                "deps/app-deadbeef",
                "deps/libhuge.rlib",
                "incremental/state",
                ".fingerprint/state",
                "build/state",
                "examples/other",
            ];
            for relative in keep.iter().chain(omit.iter()) {
                let path = source.join(prefix).join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, format!("fresh {relative}\n")).unwrap();
            }
            std::fs::create_dir_all(destination.join(prefix)).unwrap();
            std::fs::write(destination.join(prefix).join("app"), b"stale executable\n").unwrap();
            std::fs::write(destination.join("source.rs"), b"local source sentinel\n").unwrap();
            std::fs::write(source.join("source.rs"), b"foreign source\n").unwrap();
            let kind = Some(CompilationKind::CargoBuild);
            let command = Some(if example {
                "cargo build --bin app --example demo-lib --profile lean"
            } else {
                "cargo build --bin app --profile lean"
            });
            let selected = if forwarded {
                get_custom_target_artifact_patterns(kind, command)
            } else {
                get_project_artifact_patterns(kind, command, false)
            };
            for _ in 0..2 {
                let mut copy = Command::new("rsync");
                copy.args(["-a", "--checksum", "--safe-links", "--prune-empty-dirs"]);
                for rule in &selected {
                    if let Some(exclude) = rule.strip_prefix("- ") {
                        copy.arg(format!("--exclude={exclude}"));
                    }
                }
                copy.arg("--include=*/");
                for rule in &selected {
                    if !rule.starts_with("- ") {
                        copy.arg(format!("--include=/{rule}"));
                    }
                }
                copy.arg("--exclude=*")
                    .arg(format!("{}/", source.display()))
                    .arg(format!("{}/", destination.display()))
                    .stdin(Stdio::null())
                    .kill_on_drop(true);
                let copied = tokio::time::timeout(Duration::from_secs(10), copy.output())
                    .await
                    .expect("owned rsync fixture timed out")
                    .expect("rsync is required");
                assert!(copied.status.success(), "{copied:?}");
                for relative in &keep {
                    assert_eq!(
                        std::fs::read(destination.join(prefix).join(relative)).unwrap(),
                        std::fs::read(source.join(prefix).join(relative)).unwrap(),
                        "{relative}"
                    );
                }
                for relative in omit {
                    assert!(
                        !destination.join(prefix).join(relative).exists(),
                        "copied {relative}"
                    );
                }
                assert_eq!(
                    std::fs::read(destination.join("source.rs")).unwrap(),
                    b"local source sentinel\n"
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_cargo_selected_bins_and_library_examples_round_trip() {
        use crate::hook::cargo_output_contract::CargoOutputCapture;
        use crate::hook::transfer_orchestration::recovery::assert_cargo_fixture_publication;
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;

        for forwarded in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let source = root.path().join("source λ with ' quote");
            let local = root.path().join("local λ with ' quote");
            std::fs::create_dir_all(source.join("src")).unwrap();
            std::fs::create_dir_all(source.join("examples")).unwrap();
            std::fs::create_dir_all(&local).unwrap();
            std::fs::write(source.join("Cargo.toml"), concat!(
                "[package]\nname = \"rch_selected_fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
                "[workspace]\n",
                "[[bin]]\nname = \"app\"\npath = \"src/main.rs\"\n",
                "[[bin]]\nname = \"helper\"\npath = \"src/helper.rs\"\n",
                "[[example]]\nname = \"demo\"\npath = \"examples/demo.rs\"\n",
                "[[example]]\nname = \"demo-lib\"\npath = \"examples/library.rs\"\ncrate-type = [\"staticlib\"]\n",
                "[profile.lean]\ninherits = \"dev\"\ndebug = 0\n",
            )).unwrap();
            std::fs::write(
                source.join("src/main.rs"),
                "fn main() { println!(\"selected app\"); }\n",
            )
            .unwrap();
            std::fs::write(
                source.join("src/helper.rs"),
                "fn main() { println!(\"selected helper\"); }\n",
            )
            .unwrap();
            std::fs::write(
                source.join("examples/demo.rs"),
                "fn main() { println!(\"selected example\"); }\n",
            )
            .unwrap();
            std::fs::write(
                source.join("examples/library.rs"),
                "pub fn answer() -> u32 { 42 }\n",
            )
            .unwrap();
            let remote_target = if forwarded {
                root.path().join("worker target λ with ' quote")
            } else {
                source.join("target")
            };
            let manifest = source.join("Cargo.toml");
            let manifest_arg = shell_words::join([manifest.to_str().unwrap()]);
            let command_storage = format!(
                "cargo build --bin app --bin helper --example demo --example demo-lib --profile lean --offline --jobs=1 --manifest-path {manifest_arg}"
            );
            let command_text = command_storage.as_str();
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut compile = Command::new(&cargo);
            compile
                .current_dir(&source)
                .args(
                    shell_words::split(command_text)
                        .unwrap()
                        .into_iter()
                        .skip(1),
                )
                .arg("--message-format=json")
                .env("CARGO_HOME", root.path().join("cargo-home"))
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
            let built = tokio::time::timeout(Duration::from_secs(90), compile.output())
                .await
                .expect("owned Cargo fixture timed out")
                .expect("Cargo is required");
            assert!(
                built.status.success(),
                "{}",
                String::from_utf8_lossy(&built.stderr)
            );
            let stdout = String::from_utf8(built.stdout).unwrap();
            let artifacts: Vec<serde_json::Value> = stdout
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|message: &serde_json::Value| message["reason"] == "compiler-artifact")
                .collect();
            assert_eq!(
                artifacts.len(),
                4,
                "fixture must compile two bins and two examples"
            );
            let files: Vec<std::path::PathBuf> = artifacts
                .iter()
                .flat_map(|message| message["filenames"].as_array().unwrap())
                .map(|filename| filename.as_str().unwrap().into())
                .collect();
            assert!(
                files
                    .iter()
                    .any(|p| p.file_name().unwrap() == "libdemo_lib.a")
            );
            let remote_basis = if forwarded { &remote_target } else { &source };
            // The mixed binary/library-example invocation above keeps the
            // existing selection policy. Exercise the required executable
            // contract with a second, warm, named-binary invocation in the
            // same real Cargo tree (no second compilation fixture).
            assert!(
                CargoOutputCapture::for_command(Some(CompilationKind::CargoBuild), command_text)
                    .is_none()
            );
            let binary_storage = format!(
                "cargo build --bin app --bin helper --profile lean --offline --jobs=1 --manifest-path {manifest_arg}"
            );
            let binary_command = binary_storage.as_str();
            let capture =
                CargoOutputCapture::for_command(Some(CompilationKind::CargoBuild), binary_command)
                    .unwrap();
            let instrumented = capture.execution_command(binary_command);
            let mut binaries = Command::new(&cargo);
            binaries
                .current_dir(&source)
                .args(
                    shell_words::split(&instrumented)
                        .unwrap()
                        .into_iter()
                        .skip(1),
                )
                .stdin(Stdio::null())
                .kill_on_drop(true);
            for (key, value) in compile.as_std().get_envs() {
                if let Some(value) = value {
                    binaries.env(key, value);
                } else {
                    binaries.env_remove(key);
                }
            }
            let binary_output = tokio::time::timeout(Duration::from_secs(90), binaries.output())
                .await
                .expect("owned named-binary Cargo fixture timed out")
                .expect("Cargo is required");
            assert!(
                binary_output.status.success(),
                "{}",
                String::from_utf8_lossy(&binary_output.stderr)
            );
            let contract = capture
                .parse_receipt(&binary_output.stdout, remote_basis)
                .unwrap();
            assert_eq!(contract.required_files.len(), 2);
            assert_cargo_fixture_publication(
                CompilationKind::CargoBuild,
                binary_command,
                &binary_output.stdout,
                remote_basis,
                forwarded,
            )
            .await;
            for path in &files {
                let destination = local.join(path.strip_prefix(remote_basis).unwrap());
                std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
                std::fs::write(destination, b"stale artifact\n").unwrap();
            }
            std::fs::write(
                remote_target.join("lean/not_requested"),
                b"pooled residue\n",
            )
            .unwrap();
            let kind = Some(CompilationKind::CargoBuild);
            let selected = if forwarded {
                get_custom_target_artifact_patterns(kind, Some(command_text))
            } else {
                get_project_artifact_patterns(kind, Some(command_text), false)
            };
            assert!(!selected.iter().any(|p| p.ends_with("lean/**")));
            let mut copy = Command::new("rsync");
            copy.args(["-a", "--checksum", "--safe-links", "--prune-empty-dirs"]);
            for rule in &selected {
                if let Some(exclude) = rule.strip_prefix("- ") {
                    copy.arg(format!("--exclude={exclude}"));
                }
            }
            copy.arg("--include=*/");
            for rule in &selected {
                if !rule.starts_with("- ") {
                    copy.arg(format!("--include=/{rule}"));
                }
            }
            copy.arg("--exclude=*")
                .arg(format!("{}/", remote_basis.display()))
                .arg(format!("{}/", local.display()))
                .stdin(Stdio::null())
                .kill_on_drop(true);
            let copied = tokio::time::timeout(Duration::from_secs(15), copy.output())
                .await
                .expect("owned rsync fixture timed out")
                .expect("rsync is required");
            assert!(copied.status.success(), "{copied:?}");
            for path in files {
                let destination = local.join(path.strip_prefix(remote_basis).unwrap());
                assert_eq!(
                    std::fs::read(&destination).unwrap(),
                    std::fs::read(&path).unwrap(),
                    "{}",
                    path.display()
                );
            }
            let residue = remote_target.join("lean/not_requested");
            assert!(
                !local
                    .join(residue.strip_prefix(remote_basis).unwrap())
                    .exists()
            );
            for artifact in artifacts {
                if let Some(executable) = artifact["executable"].as_str() {
                    let executable =
                        local.join(Path::new(executable).strip_prefix(remote_basis).unwrap());
                    let mut run = Command::new(executable);
                    run.stdin(Stdio::null()).kill_on_drop(true);
                    let ran = tokio::time::timeout(Duration::from_secs(10), run.output())
                        .await
                        .expect("returned executable timed out")
                        .unwrap();
                    assert!(ran.status.success(), "{ran:?}");
                    assert!(String::from_utf8_lossy(&ran.stdout).contains("selected"));
                }
            }
        }
    }
}
