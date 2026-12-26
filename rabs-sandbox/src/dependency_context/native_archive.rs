//! Closed independent native-archive execution using the retained compiler runtime.
//!
//! The caller has already validated a deterministic archive plan and retained
//! the exact object bytes. This builder mounts only those object files, the
//! captured SDK and runtime, and private output/home directories. It grants no
//! authority from a project-controlled wrapper completion.

use super::{
    DependencyExecutionMode, DependencyIsolationSupport, dependency_base_argv,
    push_dependency_temporary_mounts,
};
use crate::canonical_namespace::{
    Bind, IsolationError, NamespaceBoundary, NamespaceLaunch, push_binds,
};
use crate::layout;
use crate::runtime_cohort::RetainedRuntime;
use rabs_protocol::native_archive_options::fresh_archive_output_index;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const TARGET: &str = "/__rabs/out/cargo";

/// Borrowed invocation facts from the coordinator's independently keyed plan.
/// This effect crate deliberately does not depend on the pure key crate.
#[derive(Debug, Clone, Copy)]
pub struct NativeArchiveInvocation<'a> {
    /// Exact full argv, including the captured archiver at index zero.
    pub argv: &'a [String],
    /// Canonical cwd of the original invocation.
    pub cwd: &'a str,
    /// Complete presented environment, without filtering or reconstruction.
    pub env: &'a [(String, String)],
    /// Resolved canonical destination.
    pub output: &'a str,
    /// Resolved canonical object paths in argv order.
    pub inputs: &'a [String],
}

fn invalid(reason: impl Into<String>) -> IsolationError {
    IsolationError::InvalidSpec {
        reason: reason.into(),
    }
}

fn canonical(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path[1..].split('/').all(|component| {
            !component.is_empty()
                && !matches!(component, "." | "..")
                && !component.bytes().any(|byte| byte < 32 || byte == 127)
        })
}

fn data_path(path: &str) -> bool {
    canonical(path)
        && [layout::WORKSPACE, layout::CARGO_HOME, TARGET]
            .iter()
            .any(|root| path == *root || path.starts_with(&format!("{root}/")))
}

fn operand(cwd: &str, raw: &str) -> Result<String, IsolationError> {
    if raw.is_empty() || raw.starts_with(['-', '@']) {
        return Err(invalid("archive operand is not an explicit file"));
    }
    let resolved = if raw.starts_with('/') {
        raw.to_owned()
    } else {
        format!("{cwd}/{}", raw.strip_prefix("./").unwrap_or(raw))
    };
    if !data_path(&resolved) {
        return Err(invalid("archive operand leaves the canonical data roots"));
    }
    Ok(resolved)
}

pub(super) fn private_backing(path: &Path, directory: bool) -> Result<(), IsolationError> {
    if !path.is_absolute()
        || path.starts_with("/__rabs")
        || !path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        || !std::fs::canonicalize(path).is_ok_and(|resolved| resolved == path)
        || !std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            }
        })
    {
        return Err(invalid(
            "native archive backing is not an ordinary private canonical path",
        ));
    }
    Ok(())
}

pub(super) fn overlaps(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn validate(
    invocation: &NativeArchiveInvocation<'_>,
    inputs: &[Bind],
    toolchain: &Path,
    output: &Path,
    home: &Path,
) -> Result<(PathBuf, BTreeSet<PathBuf>), IsolationError> {
    let output_index = fresh_archive_output_index(invocation.argv).map_err(invalid)?;
    if invocation.inputs.len() != invocation.argv.len() - output_index - 1
        || !canonical(&invocation.argv[0])
        || !invocation.argv[0].starts_with("/__rabs/toolchain/")
        || !matches!(
            Path::new(&invocation.argv[0])
                .file_name()
                .and_then(|name| name.to_str()),
            Some("ar" | "llvm-ar")
        )
        || !data_path(invocation.cwd)
        || !data_path(invocation.output)
        || !invocation.output.starts_with(&format!("{TARGET}/"))
        || operand(invocation.cwd, &invocation.argv[output_index])? != invocation.output
    {
        return Err(invalid(
            "native archive invocation differs from its canonical plan",
        ));
    }
    let output_dir = Path::new(invocation.output)
        .parent()
        .ok_or_else(|| invalid("archive output has no parent"))?
        .to_path_buf();
    let mut directories = BTreeSet::new();
    directories.insert(PathBuf::from(invocation.cwd));
    directories.insert(output_dir.clone());
    let mut names = BTreeSet::new();
    for (raw, resolved) in invocation.argv[output_index + 1..]
        .iter()
        .zip(invocation.inputs)
    {
        if operand(invocation.cwd, raw)? != *resolved
            || overlaps(Path::new(resolved), Path::new(invocation.output))
        {
            return Err(invalid(
                "native archive object differs from the keyed operand",
            ));
        }
        names.insert(PathBuf::from(resolved));
        let parent = Path::new(resolved)
            .parent()
            .ok_or_else(|| invalid("archive object has no parent"))?;
        directories.insert(parent.to_path_buf());
    }
    let mut variables = BTreeSet::new();
    for (name, value) in invocation.env {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || !variables.insert(name)
        {
            return Err(invalid(
                "archive environment contains invalid or duplicate bindings",
            ));
        }
        if name == "LD_LIBRARY_PATH" && !value.is_empty() {
            for directory in value.split(':') {
                if !canonical(directory)
                    || !(data_path(directory)
                        || Path::new(directory).starts_with(layout::TOOLCHAIN))
                {
                    return Err(invalid(
                        "archive loader path is outside its observed canonical roots",
                    ));
                }
                if !Path::new(directory).starts_with(layout::TOOLCHAIN) {
                    directories.insert(PathBuf::from(directory));
                }
            }
        }
    }
    let actual: BTreeSet<_> = inputs.iter().map(|bind| bind.visible.clone()).collect();
    if actual != names || actual.len() != inputs.len() {
        return Err(invalid(
            "native archive mounts differ from the exact object set",
        ));
    }
    private_backing(toolchain, true)?;
    private_backing(output, true)?;
    private_backing(home, true)?;
    if overlaps(output, home) || overlaps(output, toolchain) || overlaps(home, toolchain) {
        return Err(invalid(
            "native archive writable backings overlap retained inputs",
        ));
    }
    if std::fs::read_dir(output)
        .map_err(|error| {
            invalid(format!(
                "native archive output cannot be enumerated: {error}"
            ))
        })?
        .next()
        .is_some()
        || std::fs::read_dir(home)
            .map_err(|error| invalid(format!("native archive home cannot be enumerated: {error}")))?
            .next()
            .is_some()
    {
        return Err(invalid("native archive output and home must start empty"));
    }
    let relative_tool = Path::new(&invocation.argv[0])
        .strip_prefix(layout::TOOLCHAIN)
        .map_err(|_| invalid("native archive program is outside its SDK"))?;
    private_backing(&toolchain.join(relative_tool), false)?;
    for bind in inputs {
        private_backing(&bind.backing, false)?;
        if overlaps(&bind.backing, output) || overlaps(&bind.backing, home) {
            return Err(invalid(
                "native archive input is writable through another mount",
            ));
        }
    }
    let mut scaffolds = BTreeSet::new();
    for directory in directories {
        for parent in directory
            .ancestors()
            .take_while(|parent| parent.starts_with("/__rabs"))
        {
            if names.contains(parent) {
                return Err(invalid(
                    "native archive file collides with a required directory",
                ));
            }
            scaffolds.insert(parent.to_path_buf());
        }
    }
    Ok((output_dir, scaffolds))
}

/// Build an independent null-only, proc-less archive process namespace.
///
/// The caller must retain and revalidate all input/SDK owners through process
/// completion and drain join, verify the runtime on this output filesystem, and
/// compare the complete independently produced archive and diagnostics before
/// publication. These mounts use only the retained runtime, never host /usr.
#[allow(clippy::too_many_arguments)]
pub fn build_native_archive_argv(
    invocation: &NativeArchiveInvocation<'_>,
    input_binds: &[Bind],
    toolchain: &Path,
    output_backing: &Path,
    home_backing: &Path,
    runtime: &RetainedRuntime,
    support: &DependencyIsolationSupport,
) -> Result<NamespaceLaunch, IsolationError> {
    support.require_mode(DependencyExecutionMode::Rlib)?;
    let (output_dir, directories) = validate(
        invocation,
        input_binds,
        toolchain,
        output_backing,
        home_backing,
    )?;
    runtime
        .verify_on_filesystem(output_backing, || false)
        .map_err(|error| {
            invalid(format!(
                "native archive runtime verification failed: {error}"
            ))
        })?;
    let mut argv = dependency_base_argv(DependencyExecutionMode::Rlib, invocation.env);
    runtime
        .append_mounts(
            &mut argv,
            &[output_backing.to_path_buf(), home_backing.to_path_buf()],
        )
        .map_err(|error| {
            invalid(format!(
                "native archive retained runtime cannot be mounted: {error}"
            ))
        })?;
    push_dependency_temporary_mounts(&mut argv);
    for directory in directories {
        argv.extend([OsString::from("--dir"), directory.into_os_string()]);
    }
    push_binds(
        &mut argv,
        &[Bind::new(toolchain, layout::TOOLCHAIN)],
        &[
            Bind::new(output_backing, &output_dir),
            Bind::new(home_backing, layout::HOME),
        ],
    );
    // Inputs may share the output parent. Overlay individual retained objects
    // AFTER the writable parent so the archive never sees unkeyed source bytes.
    let mut files = input_binds.to_vec();
    files.sort_by(|left, right| left.visible.cmp(&right.visible));
    push_binds(&mut argv, &files, &[]);
    argv.extend(["--chdir", invocation.cwd, "--"].map(OsString::from));
    runtime.append_interpreter(&mut argv).map_err(|error| {
        invalid(format!(
            "native archive retained interpreter cannot be launched: {error}"
        ))
    })?;
    argv.extend(invocation.argv.iter().map(OsString::from));
    Ok(NamespaceLaunch {
        argv,
        boundary: NamespaceBoundary {
            user_ns: true,
            pid_ns: true,
            ipc_ns: true,
            uts_hostname: Some("rabs".to_owned()),
            net_isolated: true,
            mounts_closed_view: true,
            clearenv: true,
            host_usr_ro: false,
            host_runtime_epoch_digest: None,
            tmpfs_tmp: true,
            proc_private: false,
            die_with_parent: true,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "/__rabs/out/cargo/native";
    const INPUT: &str = "/__rabs/out/cargo/native/answer.o";

    fn args() -> Vec<String> {
        [
            "/__rabs/toolchain/bin/ar",
            "cqD",
            "/__rabs/out/cargo/native/libanswer.a",
            INPUT,
        ]
        .map(String::from)
        .to_vec()
    }

    struct Backings {
        owner: tempfile::TempDir,
        sdk: PathBuf,
        input: PathBuf,
        output: PathBuf,
        home: PathBuf,
    }

    impl Backings {
        fn new() -> Self {
            let owner = tempfile::tempdir().unwrap();
            let sdk = owner.path().join("sdk");
            let input = owner.path().join("answer.o");
            let output = owner.path().join("output");
            let home = owner.path().join("home");
            std::fs::create_dir_all(sdk.join("bin")).unwrap();
            std::fs::write(sdk.join("bin/ar"), b"fixture").unwrap();
            std::fs::write(&input, b"object").unwrap();
            std::fs::create_dir(&output).unwrap();
            std::fs::create_dir(&home).unwrap();
            Self {
                owner,
                sdk,
                input,
                output,
                home,
            }
        }

        fn binds(&self) -> Vec<Bind> {
            vec![Bind::new(&self.input, INPUT)]
        }
    }

    #[test]
    fn archive_mount_contract_requires_exact_files_and_fresh_private_output() {
        let backings = Backings::new();
        let argv = args();
        let inputs = vec![INPUT.to_owned()];
        let env = vec![("LC_ALL".to_owned(), "C".to_owned())];
        let invocation = NativeArchiveInvocation {
            argv: &argv,
            cwd: OUT,
            env: &env,
            output: &argv[2],
            inputs: &inputs,
        };
        let valid = || {
            validate(
                &invocation,
                &backings.binds(),
                &backings.sdk,
                &backings.output,
                &backings.home,
            )
        };
        let (output, directories) = valid().unwrap();
        assert_eq!(output, Path::new(OUT));
        assert!(directories.contains(Path::new(OUT)));
        // A writable parent would expose the retained SDK and object, even
        // though its pathname differs from each of the read-only backings.
        assert!(matches!(
            validate(
                &invocation,
                &backings.binds(),
                &backings.sdk,
                backings.owner.path(),
                &backings.home,
            ),
            Err(IsolationError::InvalidSpec { reason }) if reason.contains("overlap retained inputs")
        ));
        assert!(
            validate(
                &invocation,
                &[],
                &backings.sdk,
                &backings.output,
                &backings.home
            )
            .is_err()
        );
        let extra = vec![
            Bind::new(&backings.input, INPUT),
            Bind::new(&backings.input, "/__rabs/workspace/extra.o"),
        ];
        assert!(
            validate(
                &invocation,
                &extra,
                &backings.sdk,
                &backings.output,
                &backings.home
            )
            .is_err()
        );
        std::fs::write(backings.output.join("libanswer.a"), b"old archive").unwrap();
        assert!(valid().is_err());
    }

    #[test]
    fn archive_mount_contract_rejects_argv_alias_and_writable_input_substitution() {
        let backings = Backings::new();
        let mut argv = args();
        argv[3] = "/__rabs/workspace/unkeyed.o".into();
        let inputs = vec![INPUT.to_owned()];
        let mut invocation = NativeArchiveInvocation {
            argv: &argv,
            cwd: OUT,
            env: &[],
            output: &argv[2],
            inputs: &inputs,
        };
        assert!(
            validate(
                &invocation,
                &backings.binds(),
                &backings.sdk,
                &backings.output,
                &backings.home
            )
            .is_err()
        );
        let correct = args();
        invocation.argv = &correct;
        let altered = vec![Bind::new(backings.output.join("answer.o"), INPUT)];
        std::fs::write(&altered[0].backing, b"mutable").unwrap();
        assert!(
            validate(
                &invocation,
                &altered,
                &backings.sdk,
                &backings.output,
                &backings.home
            )
            .is_err()
        );
    }

    #[test]
    fn split_options_keep_the_same_exact_archive_mount_contract() {
        let backings = Backings::new();
        let inputs = vec![INPUT.to_owned()];
        let output = format!("{OUT}/libanswer.a");
        for options in [
            vec!["D", "cqD"],
            vec!["-D", "-cqD"],
            vec!["cq", "-D"],
            vec!["r", "-c", "-s", "-D"],
        ] {
            let argv = std::iter::once("/__rabs/toolchain/bin/ar")
                .chain(options.iter().copied())
                .chain([output.as_str(), INPUT])
                .map(String::from)
                .collect::<Vec<_>>();
            let mut invocation = NativeArchiveInvocation {
                argv: &argv,
                cwd: OUT,
                env: &[],
                output: &output,
                inputs: &inputs,
            };
            let validate_invocation = |invocation: &NativeArchiveInvocation<'_>| {
                validate(
                    invocation,
                    &backings.binds(),
                    &backings.sdk,
                    &backings.output,
                    &backings.home,
                )
            };
            assert!(validate_invocation(&invocation).is_ok(), "{argv:?}");
            invocation.output = "/__rabs/out/cargo/native/unkeyed.a";
            assert!(validate_invocation(&invocation).is_err(), "{argv:?}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn split_option_grammar_matches_real_gnu_ar_output() {
        use std::process::Command;

        let version = Command::new("/usr/bin/ar").arg("--version").output();
        if !version.is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("GNU ar")
        }) {
            eprintln!("SKIP GNU ar option grammar fixture: /usr/bin/ar is not GNU ar");
            return;
        }
        let owner = tempfile::tempdir().unwrap();
        let input = owner.path().join("member.o");
        // Archive option parsing does not depend on the member format. Native
        // object validity and symbol indices have separate closed-lane tests.
        std::fs::write(&input, b"exact member payload\n").unwrap();
        let mut expected = None;
        for (index, options) in [
            vec!["cqD"],
            vec!["D", "cqD"],
            vec!["-D", "cqD"],
            vec!["D", "cq"],
            vec!["-D", "-cqD"],
            vec!["cq", "-D"],
            vec!["-c", "-q", "-D"],
            vec!["rcsD"],
            vec!["crsD"],
            vec!["rDcs"],
            vec!["r", "-c", "-s", "-D"],
            vec!["rcs", "-D"],
        ]
        .into_iter()
        .enumerate()
        {
            let output = owner.path().join(format!("archive-{index}.a"));
            let argv = std::iter::once("/usr/bin/ar".to_owned())
                .chain(options.iter().map(|option| (*option).to_owned()))
                .chain([
                    output.to_str().unwrap().to_owned(),
                    input.to_str().unwrap().to_owned(),
                ])
                .collect::<Vec<_>>();
            assert_eq!(fresh_archive_output_index(&argv), Ok(options.len() + 1));
            let actual = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
            assert!(
                actual.status.success(),
                "{argv:?}: {}",
                String::from_utf8_lossy(&actual.stderr)
            );
            assert!(actual.stdout.is_empty(), "{argv:?}");
            assert!(actual.stderr.is_empty(), "{argv:?}");
            let bytes = std::fs::read(output).unwrap();
            if let Some(expected) = &expected {
                assert_eq!(&bytes, expected, "{argv:?}");
            } else {
                expected = Some(bytes);
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn archive_runs_in_measured_closed_namespace_with_inputs_overlaid_read_only() {
        use crate::canonical_namespace::command_for;
        use crate::runtime_cohort::retain_runtime_cohort;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};

        let support = DependencyIsolationSupport::probe(DependencyExecutionMode::Rlib);
        if !support.is_supported()
            || !Path::new("/usr/bin/ar").is_file()
            || !Path::new("/usr/bin/cc").is_file()
        {
            eprintln!(
                "SKIP native archive kernel fixture: measured Rlib namespace or host ar/cc unavailable"
            );
            return;
        }
        let backings = Backings::new();
        std::fs::copy("/usr/bin/ar", backings.sdk.join("bin/ar")).unwrap();
        std::fs::set_permissions(
            backings.sdk.join("bin/ar"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let source = backings.owner.path().join("answer.c");
        std::fs::write(&source, b"int native_answer(void) { return 42; }\n").unwrap();
        let compile = Command::new("/usr/bin/cc")
            .args(["-c", "-o"])
            .arg(&backings.input)
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let original = std::fs::read(&backings.input).unwrap();
        let retention = backings.owner.path().join("runtime");
        std::fs::create_dir(&retention).unwrap();
        std::fs::set_permissions(&retention, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = retain_runtime_cohort(
            &backings.sdk.join("bin/ar"),
            &backings.sdk,
            &[],
            &backings.output,
            &retention,
            || false,
        )
        .unwrap();
        let argv = args();
        let inputs = vec![INPUT.to_owned()];
        let env = vec![("LC_ALL".into(), "C".into())];
        let invocation = NativeArchiveInvocation {
            argv: &argv,
            cwd: OUT,
            env: &env,
            output: &argv[2],
            inputs: &inputs,
        };
        let launch = build_native_archive_argv(
            &invocation,
            &backings.binds(),
            &backings.sdk,
            &backings.output,
            &backings.home,
            &runtime,
            &support,
        )
        .unwrap();
        assert!(!launch.boundary.host_usr_ro);
        assert!(!launch.boundary.proc_private);
        let words: Vec<_> = launch
            .argv
            .iter()
            .map(|word| word.to_string_lossy())
            .collect();
        assert!(
            !words
                .iter()
                .any(|word| *word == "--proc" || *word == "--dev")
        );
        let output_mount = words
            .windows(3)
            .position(|window| window[0] == "--bind" && window[2] == OUT)
            .unwrap();
        let input_mount = words
            .windows(3)
            .position(|window| window[0] == "--ro-bind" && window[2] == INPUT)
            .unwrap();
        assert!(input_mount > output_mount);
        let mut command = command_for(&launch);
        command.stdin(Stdio::null());
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stdout.is_empty());
        assert_eq!(std::fs::read(&backings.input).unwrap(), original);
        let archive = backings.output.join("libanswer.a");
        crate::native_archive::validate_rlib_native_closure_file(
            &std::fs::File::open(&archive).unwrap(),
        )
        .unwrap();
        // cc-rs follows a fresh cqD creation with a separate sD invocation.
        // The existing archive makes that second operation an ordinary stock
        // invocation; only the fresh creation receives cache authority.
        let index = Command::new("/usr/bin/ar")
            .arg("sD")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            index.status.success(),
            "{}",
            String::from_utf8_lossy(&index.stderr)
        );
        let linked_source = backings.owner.path().join("main.c");
        std::fs::write(&linked_source, b"extern int native_answer(void); int main(void) { return native_answer() == 42 ? 0 : 1; }\n").unwrap();
        let executable = backings.owner.path().join("answer");
        let link = Command::new("/usr/bin/cc")
            .arg(&linked_source)
            .arg(&archive)
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            link.status.success(),
            "{}",
            String::from_utf8_lossy(&link.stderr)
        );
        assert!(Command::new(&executable).status().unwrap().success());
        runtime.verify(|| false).unwrap();
    }
}
