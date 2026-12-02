//! Placement contracts plus subprocess coverage of the exact shipped wrapper.
use super::*;

fn pipeline(kind: CompilationKind, tracked: bool, platform: WorkerPlatform) -> TransferPipeline {
    let mut pipeline = TransferPipeline::new(
        PathBuf::from("/tmp/rch-node-preparation-contract"),
        "project".to_owned(),
        "source-hash".to_owned(),
        TransferConfig::default(),
    );
    pipeline.compilation_kind = Some(kind);
    pipeline.build_id = tracked.then_some(77);
    pipeline.worker_platform = platform;
    pipeline
}

#[test]
fn dependency_preparation_is_inside_the_tracked_workload() {
    let _guard = rch_common::test_guard!();
    for (kind, workload, runtime) in [
        (CompilationKind::Tsc, "tsc --noEmit", "node"),
        (CompilationKind::BunTest, "bun test", "bun"),
        (CompilationKind::BunTypecheck, "bun typecheck", "bun"),
    ] {
        let pipeline = pipeline(kind, true, WorkerPlatform::Posix);
        let command = pipeline.build_remote_command(workload, None);
        // Linux selects setsid(1) as the session launcher, then runs `"$@" sh -c`.
        assert!(command.contains("*) set -- setsid;;"));
        let session = command.find("\"$@\" sh -c").expect("tracked process group");
        let preparation = command
            .find("rch-wkr prepare --project")
            .expect("worker preparation");
        assert!(preparation > session);
        assert_eq!(command.matches("rch-wkr prepare --project").count(), 1);
        // With no prepared-dependency proof, preparation stays inside the
        // synchronized source scope: the boundary precedes the workload.
        assert!(command.contains(&format!(
            "rch-prepare {runtime} --preparation-boundary {} sh -c",
            pipeline.remote_path()
        )));
        assert!(!command.contains("npm ci"));
        assert!(!command.contains("npm install"));
        assert!(!command.contains("bun install"));
    }
}

#[test]
fn qualified_preparation_keeps_disk_guard_inside_the_source_activity_group() {
    let _guard = rch_common::test_guard!();
    let mut pipeline = pipeline(CompilationKind::BunTest, true, WorkerPlatform::Posix);
    pipeline.source_authority_prefix = Some("env".to_owned());
    pipeline.disk_budget = Some(rch_common::BuildDiskBudget {
        max_growth_bytes: 1 << 30,
        min_free_bytes: 0,
        warm_policy: None,
    });
    let (phase, timeout) = pipeline.dependency_preparation_phase().unwrap();
    assert!(phase.build_id.is_none());
    assert!(phase.recovery_completion.is_none());
    assert_ne!(phase.deadline_marker, pipeline.deadline_marker);
    let command = phase.wrap_with_disk_budget("printf prepared", &[], timeout.as_secs());
    assert!(command.contains(" tracked sh -lc "));
    assert!(!command.contains(" standalone sh -lc "));
    assert!(pipeline.prepared_execution_deadline.is_some());
    assert!(!pipeline.source_activity_owns_execution);
}

#[test]
fn untracked_and_windows_commands_still_require_preparation_success() {
    let _guard = rch_common::test_guard!();
    for platform in [WorkerPlatform::Posix, WorkerPlatform::Windows] {
        for kind in [
            CompilationKind::Tsc,
            CompilationKind::BunTest,
            CompilationKind::BunTypecheck,
        ] {
            let pipeline = pipeline(kind, false, platform);
            let command = pipeline.build_remote_command("compiler", None);
            assert_eq!(command.matches("rch-wkr prepare --project").count(), 1);
            assert!(!command.contains("setsid sh -c"));
        }
    }
}

#[test]
fn unrelated_command_payload_is_unchanged() {
    let _guard = rch_common::test_guard!();
    let original = "RUSTFLAGS='-C opt-level=2' cargo build --features 'a,b'";
    for kind in [
        CompilationKind::CargoBuild,
        CompilationKind::CargoTest,
        CompilationKind::GoTest,
        CompilationKind::NixBuild,
        CompilationKind::Job,
    ] {
        let pipeline = pipeline(kind, true, WorkerPlatform::Posix);
        assert_eq!(
            pipeline.wrap_with_dependency_preparation(original.to_owned()),
            original
        );
    }
}

#[test]
fn dependency_runtime_comes_from_the_kind_not_words_in_the_payload() {
    let _guard = rch_common::test_guard!();
    for (kind, runtime) in [
        (CompilationKind::Tsc, "node"),
        (CompilationKind::BunTest, "bun"),
        (CompilationKind::BunTypecheck, "bun"),
    ] {
        let pipeline = pipeline(kind, false, WorkerPlatform::Posix);
        let command = pipeline.wrap_with_dependency_preparation(
            "LABEL='node bun cargo' compiler 'literal ; payload'".to_owned(),
        );
        // With no prepared-dependency proof, preparation stays inside the
        // synchronized source scope: the boundary precedes the workload.
        assert!(command.contains(&format!(
            "rch-prepare {runtime} --preparation-boundary {} sh -c",
            pipeline.remote_path()
        )));
    }
}

#[test]
#[cfg(unix)]
fn dependency_preparation_shell_protocol() {
    let status = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/node_prepare.py"
        ))
        .status()
        .expect("run preparation shell regressions (requires python3)");
    assert!(status.success(), "preparation shell regression failed");
}

#[cfg(unix)]
#[test]
fn rust_generated_wrapper_preserves_payload_and_preparation_failure() {
    let _guard = rch_common::test_guard!();
    for (kind, runtime, program, argument) in [
        (CompilationKind::Tsc, "node", "tsc", "--noEmit"),
        (CompilationKind::BunTest, "bun", "bun", "test"),
        (CompilationKind::BunTypecheck, "bun", "bun", "typecheck"),
    ] {
        for preparation_status in ["0", "2"] {
            check_generated_wrapper(kind, runtime, program, argument, preparation_status);
        }
    }
}

#[cfg(unix)]
fn check_generated_wrapper(
    kind: CompilationKind,
    runtime: &str,
    program: &str,
    argument: &str,
    preparation_status: &str,
) {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::tempdir().unwrap();
    let project = fixture.path().join("project with ' quotes");
    let tools = fixture.path().join("worker-tools");
    let local = project.join("node_modules/.bin");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(project.join("package.json"), "{}").unwrap();
    let write_tool = |path: &Path, source: &str| {
        std::fs::write(path, source).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    write_tool(
        &tools.join("rch-wkr"),
        "#!/bin/sh\nset -eu\n\
         [ \"$*\" = \"prepare --project . --runtime $EXPECTED_RUNTIME --execution-layout --workspace-root --preparation-boundary $EXPECTED_BOUNDARY\" ] || exit 91\n\
         printf 'prepared\\n' >> events\n\
         if IFS= read -r ignored; then exit 92; fi\n\
         printf 'preparation metadata\\n' >&2\n\
         printf 'RCH_PREPARED_NODE_MODULES:0\\n'\n\
         exit \"$PREPARATION_STATUS\"\n",
    );
    write_tool(&tools.join(program), "#!/bin/sh\nexit 96\n");
    write_tool(
        &local.join(program),
        "#!/bin/sh\nprintf 'compiled\\n' >> events\n\
         printf '[%s]\\n' \"$@\"\nexit 23\n",
    );
    let pipeline = pipeline(kind, false, WorkerPlatform::Posix);
    let command = pipeline.wrap_with_dependency_preparation(format!(
        "{program} {argument} 'literal $value; not shell code'"
    ));
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", &command])
        .current_dir(&project)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("PREPARATION_STATUS", preparation_status)
        .env("EXPECTED_RUNTIME", runtime)
        // Ordinary preparation is bounded to the synchronized source scope.
        .env("EXPECTED_BOUNDARY", pipeline.remote_path())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let events = std::fs::read_to_string(project.join("events")).unwrap();
    if preparation_status == "0" {
        assert_eq!(output.status.code(), Some(23));
        assert_eq!(events, "prepared\ncompiled\n");
        assert_eq!(
            output.stdout,
            format!("[{argument}]\n[literal $value; not shell code]\n").as_bytes()
        );
        assert_eq!(output.stderr, b"preparation metadata\n");
    } else {
        assert_eq!(output.status.code(), Some(121));
        assert_eq!(events, "prepared\n");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("the command was not run"));
    }
}

#[cfg(unix)]
#[test]
fn rust_generated_workspace_wrapper_preserves_member_context_and_hoisted_tools() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = rch_common::test_guard!();
    for kind in [CompilationKind::Tsc, CompilationKind::BunTest] {
        for (member_tool, preparation_status) in [(false, "0"), (true, "0"), (false, "2")] {
            let fixture = tempfile::Builder::new()
                .prefix("rch-workspace-wrapper-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let root = fixture.path().join("workspace with ' quotes and $value");
            let member = root.join("packages/member");
            let tools = fixture.path().join("worker-tools");
            let root_bin = root.join("node_modules/.bin");
            let member_bin = member.join("node_modules/.bin");
            for path in [&tools, &root_bin, &member_bin] {
                std::fs::create_dir_all(path).unwrap();
            }
            let write_tool = |path: &Path, source: &str| {
                std::fs::write(path, source).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
            };
            write_tool(
                &tools.join("rch-wkr"),
                "#!/bin/sh\nset -eu\n\
                 [ \"$#\" = 13 ] || exit 91\n\
                 [ \"$1 $2 $3 $4\" = 'prepare-proof --mode verify --project' ] || exit 92\n\
                 [ \"$5\" = \"$EXPECTED_ROOT\" ] || exit 93\n\
                 shift 5\n\
                 [ \"$*\" = \"--runtime $EXPECTED_RUNTIME --expected-request-digest $EXPECTED_REQUEST --expected-attestation-digest $EXPECTED_ATTESTATION --invocation-project .\" ] || exit 94\n\
                 [ \"$PWD\" = \"$EXPECTED_MEMBER\" ] || exit 95\n\
                 if IFS= read -r ignored; then exit 96; fi\n\
                 printf 'verified\\n' >> \"$EVENTS\"\n\
                 printf 'RCH_PREPARED_DEPENDENCIES_VERIFIED\\n'\n\
                 exit \"$PREPARATION_STATUS\"\n",
            );
            write_tool(&tools.join("compiler"), "#!/bin/sh\nexit 97\n");
            for (bin, label) in [(&root_bin, "root"), (&member_bin, "member")] {
                if label == "member" && !member_tool {
                    continue;
                }
                write_tool(
                    &bin.join("compiler"),
                    &format!(
                        "#!/bin/sh\nprintf '{label}\\n' >> \"$EVENTS\"\n\
                         printf '[%s]\\n' \"$@\"\ncat\nexit 23\n"
                    ),
                );
            }
            let request = "a".repeat(64);
            let attestation = "b".repeat(64);
            let mut pipeline = pipeline(kind, false, WorkerPlatform::Posix);
            pipeline.prepared_dependencies =
                Some(prepared_dependencies::PreparedDependencyExecution {
                    request_digest: request.clone(),
                    attestation_digest: attestation.clone(),
                    workspace_root: Some(root.to_str().unwrap().to_owned()),
                });
            let command = pipeline.wrap_with_dependency_preparation(
                "cd / && compiler 'literal $value; not shell code'".to_owned(),
            );
            let input = b"binary\0workload\xff\n";
            let stdin_path = fixture.path().join("workload-stdin");
            std::fs::write(&stdin_path, input).unwrap();
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &command])
                .current_dir(&member)
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
                .env("EXPECTED_ROOT", &root)
                .env("EXPECTED_MEMBER", &member)
                .env("EXPECTED_RUNTIME", pipeline.dependency_runtime().unwrap())
                .env("EXPECTED_REQUEST", request)
                .env("EXPECTED_ATTESTATION", attestation)
                .env("PREPARATION_STATUS", preparation_status)
                .env("EVENTS", member.join("events"))
                .stdin(std::fs::File::open(stdin_path).unwrap())
                .output()
                .unwrap();
            let events = std::fs::read_to_string(member.join("events")).unwrap();
            if preparation_status == "0" {
                assert_eq!(output.status.code(), Some(23), "{output:?}");
                let label = if member_tool { "member" } else { "root" };
                assert_eq!(events, format!("verified\n{label}\n"));
                let mut expected = b"[literal $value; not shell code]\n".to_vec();
                expected.extend_from_slice(input);
                assert_eq!(output.stdout, expected);
                assert!(output.stderr.is_empty());
            } else {
                assert_eq!(output.status.code(), Some(121), "{output:?}");
                assert_eq!(events, "verified\n");
                assert!(output.stdout.is_empty());
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("the command was not run")
                );
            }
        }
    }
}

/// Exercise the complete command composition, including prefixes and the
/// standalone deadline path, with explicit preparation/compiler endpoints.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn large_prepared_commands_preserve_environment_stdio_and_once_only_execution() {
    use std::os::unix::fs::PermissionsExt as _;

    let _guard = rch_common::test_guard!();
    for (kind, program, argument, runtime) in [
        (CompilationKind::Tsc, "tsc", "--noEmit", "node"),
        (CompilationKind::BunTest, "bun", "test", "bun"),
    ] {
        for (color, timeout, proved, preparation_status) in [
            (ColorMode::Auto, false, false, "0"),
            (ColorMode::Always, true, false, "0"),
            (ColorMode::Never, true, true, "0"),
            (ColorMode::Always, true, true, "2"),
        ] {
            let fixture = tempfile::tempdir().unwrap().keep();
            let project = fixture.join("project with ' quotes");
            let tools = fixture.join("worker-tools");
            let local = project.join("node_modules/.bin");
            for path in [&tools, &local] {
                std::fs::create_dir_all(path).unwrap();
            }
            std::fs::write(project.join("package.json"), "{}").unwrap();
            let write_tool = |path: &Path, source: &str| {
                std::fs::write(path, source).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
            };
            write_tool(
                &tools.join("rch-wkr"),
                "#!/bin/sh\nset -eu\n\
                 [ ! -e /proc/self/fd/4 ] || exit 91\n\
                 [ \"$NODE_ENV\" = \"$EXPECTED_ENV\" ] || exit 92\n\
                 [ \"${CARGO_TERM_COLOR-}\" = \"$EXPECTED_COLOR\" ] || exit 93\n\
                 if IFS= read -r ignored; then exit 94; fi\n\
                 case \" $* \" in *\" --runtime $EXPECTED_RUNTIME \"*) ;; *) exit 95;; esac\n\
                 printf 'prepared\\n' >> events\n\
                 printf 'preparation diagnostic\\n' >&2\n\
                 case \"$1\" in\n\
                   prepare) printf 'RCH_PREPARED_NODE_MODULES:0\\n';;\n\
                   prepare-proof) printf 'RCH_PREPARED_DEPENDENCIES_VERIFIED\\n';;\n\
                   *) exit 96;;\n\
                 esac\n\
                 exit \"$PREPARATION_STATUS\"\n",
            );
            write_tool(&tools.join(program), "#!/bin/sh\nexit 97\n");
            write_tool(
                &local.join(program),
                "#!/bin/sh\nset -eu\n\
                 [ ! -e /proc/self/fd/4 ] || exit 98\n\
                 [ \"$NODE_ENV\" = \"$EXPECTED_ENV\" ] || exit 99\n\
                 [ \"${CARGO_TERM_COLOR-}\" = \"$EXPECTED_COLOR\" ] || exit 100\n\
                 cat > received-stdin\n\
                 printf '%s\\0' \"$@\" > received-argv\n\
                 printf 'compiled\\n' >> events\n\
                 printf 'compiler output\\n'\n\
                 printf 'compiler diagnostic\\n' >&2\n\
                 exit 23\n",
            );
            let value = "literal $value; 'environment'";
            let mut pipeline = pipeline(kind, false, WorkerPlatform::Posix)
                .with_remote_path_override(project.to_str().unwrap())
                .with_color_mode(color)
                .with_env_allowlist(vec!["NODE_ENV".to_owned()])
                .with_env_overrides(HashMap::from([("NODE_ENV".to_owned(), value.to_owned())]))
                .with_compilation_config(rch_common::CompilationConfig {
                    external_timeout_enabled: timeout,
                    bun_timeout_sec: 10,
                    test_timeout_sec: 10,
                    remote_build_jobs: RemoteBuildJobs::Off,
                    ..Default::default()
                });
            if proved {
                pipeline.prepared_dependencies =
                    Some(prepared_dependencies::PreparedDependencyExecution {
                        request_digest: "a".repeat(64),
                        attestation_digest: "b".repeat(64),
                        workspace_root: None,
                    });
            }
            let opaque = "$(printf expanded) `printf expanded` $HOME 'quoted'\n".repeat(1536);
            assert!(opaque.len() < 128 * 1024);
            let quoted = escape(Cow::Borrowed(opaque.as_str()));
            let workload = format!("{program} {argument} {quoted} {quoted}\n\n");
            assert!(workload.len() > 128 * 1024);
            let old_boundary = std::process::Command::new("/bin/sh")
                .args(["-c", &workload])
                .spawn()
                .unwrap_err();
            assert_eq!(old_boundary.raw_os_error(), Some(7), "{old_boundary}");

            let script = fixture.join("command.sh");
            std::fs::write(&script, pipeline.build_remote_command(&workload, None)).unwrap();
            let input = b"binary\0workload\xff\nliteral $HOME `input`\n";
            let stdin = fixture.join("stdin");
            std::fs::write(&stdin, input).unwrap();
            let output = std::process::Command::new("/bin/sh")
                .arg(&script)
                .current_dir(&project)
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
                .env("HOME", &fixture)
                .env("RCH_TIMING_SCALE", "1")
                .env("EXPECTED_ENV", value)
                .env("EXPECTED_RUNTIME", runtime)
                .env(
                    "EXPECTED_COLOR",
                    match color {
                        ColorMode::Always => "always",
                        ColorMode::Never => "never",
                        ColorMode::Auto => "",
                    },
                )
                .env("PREPARATION_STATUS", preparation_status)
                .stdin(std::fs::File::open(stdin).unwrap())
                .output()
                .unwrap();
            let events = std::fs::read_to_string(project.join("events")).unwrap();
            if preparation_status == "0" {
                assert_eq!(output.status.code(), Some(23), "{output:?}");
                assert_eq!(events, "prepared\ncompiled\n");
                assert_eq!(
                    std::fs::read(project.join("received-stdin")).unwrap(),
                    input
                );
                assert_eq!(
                    std::fs::read(project.join("received-argv")).unwrap(),
                    format!("{argument}\0{opaque}\0{opaque}\0").as_bytes()
                );
                assert_eq!(output.stdout, b"compiler output\n");
                assert_eq!(
                    output.stderr,
                    b"preparation diagnostic\ncompiler diagnostic\n"
                );
            } else {
                assert_eq!(output.status.code(), Some(121), "{output:?}");
                assert_eq!(events, "prepared\n");
                assert!(!project.join("received-stdin").exists());
                assert!(!project.join("received-argv").exists());
                assert!(output.stdout.is_empty());
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("the command was not run")
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn large_prepared_command_rejects_nul_before_preparation() {
    let pipeline = pipeline(CompilationKind::BunTest, false, WorkerPlatform::Posix);
    let workload = format!("# {}\0\nprintf must-not-run", "x".repeat(128 * 1024));
    let command = pipeline.wrap_with_dependency_preparation(workload);
    assert!(!command.contains('\0'));
    let output = std::process::Command::new("sh")
        .args(["-c", &command])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(121), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("contains NUL"));
}

#[cfg(target_os = "linux")]
#[test]
fn large_standalone_deadline_stops_nested_workload_before_late_side_effect() {
    let fixture = tempfile::tempdir().unwrap().keep();
    let pipeline = pipeline(CompilationKind::BunTest, false, WorkerPlatform::Posix)
        .with_compilation_config(rch_common::CompilationConfig {
            external_timeout_enabled: true,
            bun_timeout_sec: 1,
            ..Default::default()
        });
    // The child is bounded even on a broken foreground-only timeout. Its
    // inherited stdout keeps capture open until it exits, so a surviving child
    // cannot race the assertion by writing the side effect after this test.
    let workload = format!(
        "# {}\nsh -c 'printf started > started; sleep 3; printf escaped > escaped' & wait",
        "x".repeat(128 * 1024)
    );
    let script = fixture.join("deadline.sh");
    std::fs::write(&script, pipeline.wrap_with_external_timeout(&workload)).unwrap();
    let output = std::process::Command::new("/bin/sh")
        .arg(&script)
        .current_dir(&fixture)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RCH_TIMING_SCALE", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(137), "{output:?}");
    assert_eq!(std::fs::read(fixture.join("started")).unwrap(), b"started");
    assert!(!fixture.join("escaped").exists(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| *line == pipeline.deadline_marker)
            .count(),
        1,
        "{output:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn source_refresh_preserves_only_worker_owned_dependency_state() {
    let fixture = tempfile::tempdir().unwrap();
    let source = fixture.path().join("source");
    let remote = fixture.path().join("worker");
    for directory in [&source, &remote] {
        std::fs::create_dir_all(directory.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(directory.join(".rch_prepare_logs")).unwrap();
    }
    std::fs::write(source.join("package.json"), "manifest-v1").unwrap();
    std::fs::write(source.join("bun.lock"), "selected-lock").unwrap();
    std::fs::write(remote.join("obsolete-source"), "must be removed").unwrap();
    for name in [
        "node_modules/.bin/compiler",
        ".rch_dep_fingerprint.json",
        ".rch_dep_fingerprint.json.tmp",
        ".rch_prepare_logs/install.log",
    ] {
        std::fs::write(source.join(name), "dispatcher-only bytes").unwrap();
        std::fs::write(remote.join(name), "worker-only bytes").unwrap();
    }
    let mut config = TransferConfig::default();
    config.exclude_patterns.clear();
    let mut pipeline =
        TransferPipeline::new(source.clone(), "project".into(), "hash".into(), config);
    let excludes = pipeline.get_effective_excludes();
    for (index, manifest) in ["manifest-v1", "manifest-v2", "manifest-v3"]
        .iter()
        .enumerate()
    {
        if index > 0 {
            pipeline.sync_include_patterns = Some(vec!["*/".into(), "*".into()]);
        }
        if index == 2 {
            for name in [
                "node_modules",
                ".rch_dep_fingerprint.json",
                ".rch_dep_fingerprint.json.tmp",
                ".rch_prepare_logs",
            ] {
                std::fs::rename(source.join(name), fixture.path().join(name)).unwrap();
            }
        }
        std::fs::write(source.join("package.json"), manifest).unwrap();
        let mut sync = tokio::process::Command::new("rsync");
        sync.args(["-a", "--checksum", "--delete"]);
        pipeline.append_sync_filter_args(&mut sync, &excludes);
        let result = sync
            .arg(format!("{}/", source.display()))
            .arg(format!("{}/", remote.display()))
            .output()
            .await
            .expect("run native dependency-state transfer regression (requires rsync)");
        assert!(result.status.success(), "{:?}", result);
        assert_eq!(
            std::fs::read(remote.join("package.json")).unwrap(),
            manifest.as_bytes()
        );
        assert_eq!(
            std::fs::read(remote.join("bun.lock")).unwrap(),
            b"selected-lock"
        );
        for name in [
            "node_modules/.bin/compiler",
            ".rch_dep_fingerprint.json",
            ".rch_dep_fingerprint.json.tmp",
            ".rch_prepare_logs/install.log",
        ] {
            assert_eq!(
                std::fs::read(remote.join(name)).unwrap(),
                b"worker-only bytes",
                "{name}"
            );
        }
        assert!(!remote.join("obsolete-source").exists());
    }
}
