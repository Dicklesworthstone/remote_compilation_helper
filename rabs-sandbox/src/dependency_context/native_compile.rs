//! Independent C/C++ execution with complete retained include trees.
//!
//! Admission and source-language restrictions belong to the coordinator. This
//! builder preserves the exact command, makes every captured input read-only,
//! and supplies only the retained SDK/runtime and fresh output/home. A process
//! report alone never grants publication authority.

use super::native_archive::{overlaps, private_backing};
use super::{
    DependencyExecutionMode, DependencyIsolationSupport, dependency_base_argv,
    push_dependency_temporary_mounts,
};
use crate::canonical_namespace::{
    Bind, CanonicalNamespaceSpec, IsolationError, NamespaceBoundary, NamespaceLaunch, push_binds,
};
use crate::layout;
use crate::runtime_cohort::RetainedRuntime;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Exact invocation and complete retained directory facts supplied by the live
/// native compiler preparer. Directory order is not compiler search order.
#[derive(Debug, Clone, Copy)]
pub struct NativeCompileInvocation<'a> {
    /// Original full argv with the selected captured compiler at index zero.
    pub argv: &'a [String],
    /// Original canonical working directory.
    pub cwd: &'a str,
    /// Complete presented environment.
    pub env: &'a [(String, String)],
    /// Resolved primary translation unit, present among the read-only files.
    pub source: &'a str,
    /// Resolved canonical fresh object path.
    pub output: &'a str,
    /// Every directory in the captured source/include trees, including empty ones.
    pub directories: &'a [String],
}

fn invalid(reason: impl Into<String>) -> IsolationError {
    IsolationError::InvalidSpec {
        reason: reason.into(),
    }
}

/// Validate explicit operator overrides for a selected native compiler profile.
///
/// Only the captured SDK search path and the built-in C/POSIX locales can
/// replace their canonical defaults. Other application bindings retain their
/// existing meaning. Missing keys request no change and do not opt into cache
/// eligibility. Callers must apply this contract before both planning and
/// execution; an intercepted compiler environment is never rewritten.
pub fn validate_native_compiler_profile_environment(
    requested: &[(String, String)],
) -> Result<(), IsolationError> {
    let mut seen = BTreeSet::new();
    for (name, value) in requested {
        if !matches!(name.as_str(), "PATH" | "LANG" | "LC_ALL") {
            continue;
        }
        let accepted = crate::process_context::is_native_compiler_environment_override(name, value);
        if !accepted || !seen.insert(name) {
            return Err(invalid(format!(
                "selected native compiler profile requires explicit {name} to use the captured SDK path or C/POSIX locale"
            )));
        }
    }
    Ok(())
}

/// Honor the selected native profile's explicitly requested safe environment.
///
/// The canonical mount defaults remain unchanged for omitted keys. This is an
/// operator profile boundary, not an argv or environment filter in a wrapper.
pub fn apply_native_compiler_profile_environment(
    spec: &mut CanonicalNamespaceSpec,
    requested: &[(String, String)],
) -> Result<(), IsolationError> {
    validate_native_compiler_profile_environment(requested)?;
    for (name, _) in requested
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "PATH" | "LANG" | "LC_ALL"))
    {
        if spec
            .env
            .iter()
            .filter(|(existing, _)| existing == name)
            .count()
            > 1
        {
            return Err(invalid(
                "native profile cannot replace ambiguous canonical environment bindings",
            ));
        }
    }
    for (name, value) in requested
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "PATH" | "LANG" | "LC_ALL"))
    {
        if let Some((_, existing)) = spec.env.iter_mut().find(|(existing, _)| existing == name) {
            *existing = value.clone();
        } else {
            spec.env.push((name.clone(), value.clone()));
        }
    }
    Ok(())
}

fn input_path(path: &str) -> bool {
    path.starts_with('/')
        && path[1..].split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.bytes().any(|byte| byte < 32 || byte == 127)
        })
        && [
            layout::WORKSPACE,
            layout::CARGO_HOME,
            layout::TOOLCHAIN,
            "/__rabs/out/cargo",
        ]
        .iter()
        .any(|root| path == *root || path.starts_with(&format!("{root}/")))
}

fn validate(
    invocation: &NativeCompileInvocation<'_>,
    inputs: &[Bind],
    toolchain: &Path,
    output: &Path,
    home: &Path,
) -> Result<(PathBuf, BTreeSet<PathBuf>), IsolationError> {
    let Some(program) = invocation.argv.first() else {
        return Err(invalid("native compiler argv is empty"));
    };
    if !input_path(program)
        || !program.starts_with("/__rabs/toolchain/")
        || !matches!(
            Path::new(program)
                .file_name()
                .and_then(|name| name.to_str()),
            Some("cc" | "gcc" | "clang" | "c++" | "g++" | "clang++")
        )
        || !invocation.argv.iter().any(|arg| arg == "-c")
        || !invocation.argv.iter().any(|arg| arg == "-nostdinc")
        || !input_path(invocation.cwd)
        || !input_path(invocation.source)
        || !input_path(invocation.output)
        || !invocation.output.starts_with("/__rabs/out/cargo/")
        || !invocation.output.ends_with(".o")
    {
        return Err(invalid(
            "native compiler invocation leaves its bounded canonical profile",
        ));
    }
    let mut output_operands = invocation.argv.windows(2).filter(|pair| pair[0] == "-o");
    let operand = output_operands
        .next()
        .ok_or_else(|| invalid("native compiler lacks explicit output"))?;
    let resolved = if operand[1].starts_with('/') {
        operand[1].clone()
    } else {
        format!(
            "{}/{}",
            invocation.cwd,
            operand[1].strip_prefix("./").unwrap_or(&operand[1])
        )
    };
    if resolved != invocation.output || output_operands.next().is_some() {
        return Err(invalid("native compiler destination differs from its plan"));
    }
    let output_dir = Path::new(invocation.output)
        .parent()
        .ok_or_else(|| invalid("object lacks parent"))?
        .to_owned();
    let mut files = BTreeSet::new();
    for bind in inputs {
        let visible = bind
            .visible
            .to_str()
            .ok_or_else(|| invalid("non-Unicode compiler input"))?;
        if !input_path(visible)
            || visible == invocation.output
            || !files.insert(bind.visible.clone())
        {
            return Err(invalid(
                "compiler inputs contain an invalid, repeated or writable output path",
            ));
        }
        private_backing(&bind.backing, false)?;
        if overlaps(&bind.backing, output) || overlaps(&bind.backing, home) {
            return Err(invalid("compiler input is writable through another mount"));
        }
    }
    if !files.contains(Path::new(invocation.source)) {
        return Err(invalid("compiler primary source is not retained"));
    }
    let mut directories = BTreeSet::new();
    for directory in invocation.directories {
        if !input_path(directory)
            || !directories.insert(PathBuf::from(directory))
            || files.contains(Path::new(directory))
        {
            return Err(invalid(
                "compiler directory inventory contains an invalid or conflicting path",
            ));
        }
    }
    if !directories.contains(Path::new(invocation.cwd)) {
        return Err(invalid(
            "compiler working directory is absent from the complete inventory",
        ));
    }
    for file in &files {
        if file
            .parent()
            .is_none_or(|parent| !directories.contains(parent))
        {
            return Err(invalid(
                "compiler input parent is absent from its complete inventory",
            ));
        }
    }
    let mut env_names = BTreeSet::new();
    for (name, value) in invocation.env {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || !env_names.insert(name)
        {
            return Err(invalid(
                "native compiler environment contains invalid bindings",
            ));
        }
        if name == "LD_LIBRARY_PATH" && !value.is_empty() {
            for path in value.split(':') {
                if !input_path(path) {
                    return Err(invalid(
                        "compiler loader path leaves its observed canonical roots",
                    ));
                }
                if !Path::new(path).starts_with(layout::TOOLCHAIN) {
                    // The live preparer retains and rechecks an exact absence
                    // witness. Never mount a mutable Cargo loader directory.
                    directories.insert(PathBuf::from(path));
                }
            }
        }
    }
    private_backing(toolchain, true)?;
    private_backing(output, true)?;
    private_backing(home, true)?;
    private_backing(
        &toolchain.join(
            Path::new(program)
                .strip_prefix(layout::TOOLCHAIN)
                .map_err(|_| invalid("native compiler is not in the captured SDK"))?,
        ),
        false,
    )?;
    if overlaps(output, home) || overlaps(output, toolchain) || overlaps(home, toolchain) {
        return Err(invalid(
            "native compiler writable backings overlap retained inputs",
        ));
    }
    for path in [output, home] {
        if std::fs::read_dir(path)
            .map_err(|cause| invalid(cause.to_string()))?
            .next()
            .is_some()
        {
            return Err(invalid("native compiler output and home must start empty"));
        }
    }
    directories.insert(output_dir.clone());
    let mut scaffolds = BTreeSet::new();
    for directory in directories {
        for parent in directory
            .ancestors()
            .take_while(|parent| parent.starts_with("/__rabs"))
        {
            if files.contains(parent) {
                return Err(invalid("compiler file collides with directory scaffold"));
            }
            scaffolds.insert(parent.to_owned());
        }
    }
    Ok((output_dir, scaffolds))
}

/// Build the independently verified null-only compiler namespace. The caller
/// retains and revalidates all source/SDK/runtime generations through process
/// exit, stream drain and empty-group confirmation, then compares full bytes.
#[allow(clippy::too_many_arguments)]
pub fn build_native_compile_argv(
    invocation: &NativeCompileInvocation<'_>,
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
        .map_err(|cause| invalid(cause.to_string()))?;
    let mut argv = dependency_base_argv(DependencyExecutionMode::Rlib, invocation.env);
    runtime
        .append_mounts(
            &mut argv,
            &[output_backing.to_owned(), home_backing.to_owned()],
        )
        .map_err(|cause| invalid(cause.to_string()))?;
    push_dependency_temporary_mounts(&mut argv);
    for directory in &directories {
        argv.extend([OsString::from("--dir"), directory.as_os_str().to_owned()]);
    }
    push_binds(
        &mut argv,
        &[Bind::new(toolchain, layout::TOOLCHAIN)],
        &[
            Bind::new(output_backing, &output_dir),
            Bind::new(home_backing, layout::HOME),
        ],
    );
    // The writable output-parent overlay hides any earlier scaffold beneath
    // it. Recreate its captured directory structure before read-only files.
    for directory in directories
        .iter()
        .filter(|directory| *directory != &output_dir && directory.starts_with(&output_dir))
    {
        argv.extend([OsString::from("--dir"), directory.as_os_str().to_owned()]);
    }
    let mut files = input_binds.to_vec();
    files.sort_by(|left, right| left.visible.cmp(&right.visible));
    push_binds(&mut argv, &files, &[]);
    argv.extend(["--chdir", invocation.cwd, "--"].map(OsString::from));
    runtime
        .append_interpreter(&mut argv)
        .map_err(|cause| invalid(cause.to_string()))?;
    argv.extend(invocation.argv.iter().map(OsString::from));
    Ok(NamespaceLaunch {
        argv,
        boundary: NamespaceBoundary {
            user_ns: true,
            pid_ns: true,
            ipc_ns: true,
            uts_hostname: Some("rabs".into()),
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

    #[test]
    fn compiler_mount_contract_requires_complete_source_parents_and_fresh_output() {
        let owner = tempfile::tempdir().unwrap();
        let sdk = owner.path().join("sdk");
        let output = owner.path().join("output");
        let home = owner.path().join("home");
        std::fs::create_dir_all(sdk.join("bin")).unwrap();
        std::fs::write(sdk.join("bin/clang"), b"compiler").unwrap();
        std::fs::create_dir(&output).unwrap();
        std::fs::create_dir(&home).unwrap();
        let source = owner.path().join("answer.c");
        std::fs::write(&source, b"int answer(void) { return 42; }").unwrap();
        let argv = [
            "/__rabs/toolchain/bin/clang",
            "-nostdinc",
            "-c",
            "answer.c",
            "-o",
            "/__rabs/out/cargo/native/answer.o",
        ]
        .map(str::to_owned);
        let directories = vec!["/__rabs/workspace".into()];
        let invocation = NativeCompileInvocation {
            argv: &argv,
            cwd: "/__rabs/workspace",
            env: &[],
            source: "/__rabs/workspace/answer.c",
            output: &argv[5],
            directories: &directories,
        };
        let inputs = vec![Bind::new(&source, invocation.source)];
        assert!(validate(&invocation, &inputs, &sdk, &output, &home).is_ok());
        let env = vec![(
            "LD_LIBRARY_PATH".into(),
            "/__rabs/out/cargo/debug:/__rabs/toolchain/lib:/__rabs/workspace/no-libraries".into(),
        )];
        let with_loader = NativeCompileInvocation {
            env: &env,
            ..invocation
        };
        let (_, scaffolds) = validate(&with_loader, &inputs, &sdk, &output, &home).unwrap();
        assert!(scaffolds.contains(Path::new("/__rabs/out/cargo/debug")));
        assert!(scaffolds.contains(Path::new("/__rabs/workspace/no-libraries")));
        assert!(
            !scaffolds.contains(Path::new("/__rabs/toolchain/lib")),
            "captured SDK paths remain in its retained mount"
        );
        for loader in [
            "/__rabs/out/cargo/debug:",
            "/usr/lib",
            "/__rabs/workspace/../host",
        ] {
            let env = vec![("LD_LIBRARY_PATH".into(), loader.into())];
            assert!(
                validate(
                    &NativeCompileInvocation {
                        env: &env,
                        ..invocation
                    },
                    &inputs,
                    &sdk,
                    &output,
                    &home
                )
                .is_err(),
                "{loader}"
            );
        }
        assert!(validate(&invocation, &[], &sdk, &output, &home).is_err());
        let incomplete = NativeCompileInvocation {
            directories: &[],
            ..invocation
        };
        assert!(validate(&incomplete, &inputs, &sdk, &output, &home).is_err());
        std::fs::write(output.join("answer.o"), b"previous object").unwrap();
        assert!(validate(&invocation, &inputs, &sdk, &output, &home).is_err());
    }

    #[test]
    fn selected_native_profile_environment_changes_only_explicit_safe_values() {
        let original =
            crate::canonical_mounts::CanonicalMountPlan::new("/sdk", "/source", "/cargo", "/home")
                .to_spec()
                .unwrap();
        let mut omitted = original.clone();
        apply_native_compiler_profile_environment(&mut omitted, &[]).unwrap();
        assert_eq!(omitted, original);
        let requested = vec![
            ("PATH".into(), "/__rabs/toolchain/bin".into()),
            ("LC_ALL".into(), "C".into()),
            ("LANG".into(), "POSIX".into()),
        ];
        let mut actual = original.clone();
        apply_native_compiler_profile_environment(&mut actual, &requested).unwrap();
        let mut worker = original.clone();
        crate::process_context::CommandContext::new(layout::WORKSPACE, requested.clone())
            .unwrap()
            .apply_to(&mut worker)
            .unwrap();
        actual.env.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(
            actual, worker,
            "local planning and worker command contexts must agree"
        );
        for (name, value) in requested {
            assert!(actual.env.contains(&(name, value)));
        }
        for value in ["C.UTF-8", "", "POSIX "] {
            let mut unchanged = original.clone();
            assert!(
                apply_native_compiler_profile_environment(
                    &mut unchanged,
                    &[
                        ("PATH".into(), "/__rabs/toolchain/bin".into()),
                        ("LC_ALL".into(), value.into())
                    ]
                )
                .is_err()
            );
            assert_eq!(
                unchanged, original,
                "validation must precede every mutation"
            );
        }
    }
}
