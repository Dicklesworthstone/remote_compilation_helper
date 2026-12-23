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
        uncapped_growth_bytes: None,
        growth_limit_bytes: None,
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

/// bd-vc7ab: installing packages cannot ask for a larger budget, and what it
/// wrote is no longer available to the build that follows.
#[test]
fn preparation_growth_comes_out_of_the_budget_and_its_limit() {
    use rch_common::prepared_dependencies::*;
    let _guard = rch_common::test_guard!();
    let mut pipeline = pipeline(CompilationKind::BunTest, true, WorkerPlatform::Posix);
    pipeline.source_authority_prefix = Some("env".to_owned());
    pipeline.disk_budget = Some(rch_common::BuildDiskBudget {
        max_growth_bytes: 8 << 30,
        uncapped_growth_bytes: None,
        growth_limit_bytes: Some(32 << 30),
        min_free_bytes: 0,
        warm_policy: None,
    });
    let (phase, _) = pipeline.dependency_preparation_phase().unwrap();
    let preparation = phase.disk_budget.unwrap();
    assert_eq!(preparation.max_growth_bytes, 8 << 30);
    assert_eq!(preparation.growth_limit_bytes, None);

    let request = PreparedDependencyRequest {
        schema_version: PREPARED_DEPENDENCY_VERSION,
        attempt_id: "rchw-preparation-growth".into(),
        source_owner: "ab12-34cd".into(),
        build_id: "77".into(),
        command_sha256: "a".repeat(64),
        source_content_root: "b".repeat(64),
        source_root: pipeline.remote_path(),
        project_relative: String::new(),
        preparation_relative: None,
        files: vec![PreparedDependencyFile {
            path: "package.json".into(),
            kind: PreparedDependencyFileKind::Regular,
            sha256: "c".repeat(64),
            byte_count: 2,
            executable: false,
            symlink_target: None,
        }],
        directories: Vec::new(),
    };
    let inventory = PreparedDependencyInventory::default();
    let state = PreparedDependencyState {
        version: PREPARED_DEPENDENCY_VERSION,
        project: request.source_root.clone(),
        root_device: 1,
        root_inode: 2,
        input_fingerprint: "d".repeat(64),
        package_manager: "bun".into(),
        frozen: true,
        inventory_digest: inventory.digest().unwrap(),
        inventory,
    };
    let attestation = PreparedDependencyAttestation {
        version: PREPARED_DEPENDENCY_VERSION,
        request_digest: request.digest().unwrap(),
        state_digest: state.digest().unwrap(),
        state,
        disposition: PreparedDependencyDisposition::Fresh,
    };
    assert!(
        pipeline
            .clone()
            .accept_prepared_dependencies(&request, &attestation, 8 << 30)
            .is_err()
    );
    pipeline
        .accept_prepared_dependencies(&request, &attestation, 3 << 30)
        .unwrap();
    let build = pipeline.disk_budget.unwrap();
    assert_eq!(build.max_growth_bytes, 5 << 30);
    assert_eq!(build.growth_limit_bytes, Some(29 << 30));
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
    shell_protocol_tests::run_all();
}

#[cfg(unix)]
mod shell_protocol_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    const SCRIPT: &str = include_str!("node_prepare.sh");
    const SHELL_TIMEOUT: Duration = Duration::from_secs(30);

    const WORKER: &str = r#"#!/bin/sh
set -eu
[ "$1" = prepare ] && [ "$2" = --project ] && [ "$3" = . ] &&
[ "$4" = --runtime ] && [ "$5" = "$RUNTIME" ] &&
[ "$6" = --execution-layout ] && [ "$7" = --workspace-root ] && [ "$#" = 7 ] || exit 91
printf 'prepare:%s\n' "$5" >> "$ROOT/events"
if IFS= read -r ignored; then exit 92; fi
printf '%s:0\n' "$LAYOUT_TOKEN"
exit "$PREPARE_STATUS"
"#;

    const COMPILER: &str = r#"#!/bin/sh
set -eu
printf 'compiler\n' >> "$ROOT/events"
printf '%s\n' "$@"
exit "$COMPILER_STATUS"
"#;

    const PROOF_WORKER: &str = r#"#!/bin/sh
set -eu
[ "$#" = 11 ] && [ "$1" = prepare-proof ] && [ "$2" = --mode ] &&
[ "$3" = verify ] && [ "$4" = --project ] && [ "$5" = . ] &&
[ "$6" = --runtime ] && [ "$7" = "$RUNTIME" ] &&
[ "$8" = --expected-request-digest ] && [ "$9" = request-digest ] &&
[ "${10}" = --expected-attestation-digest ] &&
[ "${11}" = attestation-digest ] || exit 91
printf 'verify:%s\n' "$7" >> "$ROOT/events"
if IFS= read -r ignored; then exit 92; fi
printf 'verified preparation metadata\n' >&2
printf '%s\n' "$PROOF_LAYOUT_TOKEN"
exit "$PREPARE_STATUS"
"#;

    const ANCESTOR_PROOF_WORKER: &str = r#"#!/bin/sh
set -eu
[ "$#" = 13 ] && [ "$1" = prepare-proof ] && [ "$2" = --mode ] &&
[ "$3" = verify ] && [ "$4" = --project ] && [ "$5" = "$PREPARATION_ROOT" ] &&
[ "$6" = --runtime ] && [ "$7" = "$RUNTIME" ] &&
[ "$8" = --expected-request-digest ] && [ "$9" = request-digest ] &&
[ "${10}" = --expected-attestation-digest ] && [ "${11}" = attestation-digest ] &&
[ "${12}" = --invocation-project ] && [ "${13}" = . ] &&
[ "$PWD" = "$INVOCATION_DIR" ] || exit 91
printf 'verify:%s\n' "$7" >> "$ROOT/events"
printf '%s\n' "$PROOF_LAYOUT_TOKEN"
exit "$PREPARE_STATUS"
"#;

    const YARN: &str = r#"#!/bin/sh
set -eu
[ "$1" = run ] && [ "$2" = --binaries-only ] && [ "$3" = tsc ] || exit 93
shift 3
printf 'yarn:%s\n' "$PWD" >> "$ROOT/events"
exec compiler "$@"
"#;

    fn find_in_path(name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(name);
            if let Ok(meta) = fs::metadata(&candidate)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return Some(candidate);
            }
        }
        None
    }

    fn write_executable(path: &Path, body: &str) {
        rch_common::testing::write_program(path, body, 0o700);
    }

    fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        project: PathBuf,
        tools: PathBuf,
        shell_name: &'static str,
        shell_bin: PathBuf,
        runtime: &'static str,
        env: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new(shell_name: &'static str, runtime: &'static str, package: bool) -> Self {
            let temp = tempfile::Builder::new()
                .prefix("rch-node-prepare-")
                .tempdir()
                .expect("create node_prepare fixture");
            let root = temp.path().to_path_buf();
            let project = root.join("project");
            let tools = root.join("tools");
            fs::create_dir(&project).unwrap();
            fs::create_dir(&tools).unwrap();

            for name in ["sh", "bash", "head", "od", "cat"] {
                if let Some(found) = find_in_path(name) {
                    symlink(found, tools.join(name)).unwrap();
                }
            }
            write_executable(&tools.join("rch-wkr"), WORKER);
            write_executable(&tools.join("compiler"), COMPILER);
            if package {
                fs::write(project.join("package.json"), "{}\n").unwrap();
            }

            let mut env = BTreeMap::new();
            env.insert("PATH".to_owned(), tools.to_string_lossy().into_owned());
            env.insert("HOME".to_owned(), root.to_string_lossy().into_owned());
            env.insert("LC_ALL".to_owned(), "C".to_owned());
            env.insert("ROOT".to_owned(), root.to_string_lossy().into_owned());
            env.insert("RUNTIME".to_owned(), runtime.to_owned());
            env.insert("PREPARE_STATUS".to_owned(), "0".to_owned());
            env.insert("COMPILER_STATUS".to_owned(), "0".to_owned());
            env.insert(
                "LAYOUT_TOKEN".to_owned(),
                "RCH_PREPARED_NODE_MODULES".to_owned(),
            );
            env.insert(
                "PROOF_LAYOUT_TOKEN".to_owned(),
                "RCH_PREPARED_DEPENDENCIES_VERIFIED".to_owned(),
            );

            let shell_bin = tools.join(shell_name);
            Self {
                _temp: temp,
                root,
                project,
                tools,
                shell_name,
                shell_bin,
                runtime,
                env,
            }
        }

        fn run(
            &self,
            case: &str,
            args: Option<&[&str]>,
            input: Option<&[u8]>,
            cwd: Option<&Path>,
        ) -> Output {
            let default_args = ["compiler", "--noEmit", "quoted argument"];
            let args = args.unwrap_or(&default_args);
            let workdir = cwd.unwrap_or(&self.project);

            let mut cmd = Command::new(&self.shell_bin);
            cmd.args(["-c", SCRIPT, "rch-prepare", self.runtime])
                .args(args)
                .current_dir(workdir)
                .env_clear()
                .envs(&self.env)
                .stdin(if input.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .unwrap_or_else(|err| panic!("spawn {case} ({}): {err}", self.shell_name));
            let writer = input.map(|bytes| {
                let mut stdin = child.stdin.take().expect("piped stdin");
                let data = bytes.to_vec();
                std::thread::spawn(move || {
                    let _ = stdin.write_all(&data);
                })
            });
            let mut stdout = child.stdout.take().expect("piped stdout");
            let mut stderr = child.stderr.take().expect("piped stderr");
            let out_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                buf
            });
            let err_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf);
                buf
            });

            let deadline = Instant::now() + SHELL_TIMEOUT;
            let status = loop {
                match child
                    .try_wait()
                    .unwrap_or_else(|err| panic!("wait {case} ({}): {err}", self.shell_name))
                {
                    Some(status) => break status,
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(handle) = writer {
                            let _ = handle.join();
                        }
                        let out = out_reader.join().unwrap_or_default();
                        let err = err_reader.join().unwrap_or_default();
                        panic!(
                            "node_prepare shell timed out after {SHELL_TIMEOUT:?} \
                             (case={case}, shell={}, runtime={}, cwd={}, args={args:?})\n\
                             stdout={}\nstderr={}",
                            self.shell_name,
                            self.runtime,
                            workdir.display(),
                            String::from_utf8_lossy(&out),
                            String::from_utf8_lossy(&err),
                        );
                    }
                }
            };
            if let Some(handle) = writer {
                let _ = handle.join();
            }
            let stdout = out_reader.join().expect("stdout reader");
            let stderr = err_reader.join().expect("stderr reader");
            Output {
                status,
                stdout,
                stderr,
            }
        }

        fn events(&self) -> Vec<String> {
            let path = self.root.join("events");
            fs::read_to_string(path).map_or_else(
                |_| Vec::new(),
                |text| text.lines().map(str::to_owned).collect(),
            )
        }
    }

    fn shells() -> Vec<&'static str> {
        let mut available = vec!["sh"];
        if find_in_path("bash").is_some() {
            available.push("bash");
        }
        available
    }

    fn run_subdirectory_tests(shells: &[&'static str]) {
        // 1. subdirectory_uses_nearest_prepared_tools_without_changing_cwd
        for &shell in shells {
            for runtime in ["node", "bun"] {
                for member_tool in [false, true] {
                    let mut f = Fixture::new(shell, runtime, true);
                    let member = f.project.join("packages/member");
                    let invocation = member.join("src/deep");
                    fs::create_dir_all(&invocation).unwrap();
                    fs::write(member.join("package.json"), "{\"name\":\"member\"}\n").unwrap();
                    for (package, label) in [(&f.project, "root"), (&member, "member")] {
                        if label == "member" && !member_tool {
                            continue;
                        }
                        let bin_dir = package.join("node_modules/.bin");
                        fs::create_dir_all(&bin_dir).unwrap();
                        write_executable(
                            &bin_dir.join("compiler"),
                            &format!(
                                "#!/bin/sh\nprintf '{label}\\n' >> \"$ROOT/events\"\n\
                                 printf '[%s]\\n' \"$PWD\" \"$@\"\ncat\nexit 23\n"
                            ),
                        );
                    }
                    write_executable(&f.tools.join("rch-wkr"), ANCESTOR_PROOF_WORKER);
                    let prep_root = f.project.to_string_lossy().into_owned();
                    let inv_dir = invocation.to_string_lossy().into_owned();
                    f.env
                        .insert("PREPARATION_ROOT".to_owned(), prep_root.clone());
                    f.env.insert("INVOCATION_DIR".to_owned(), inv_dir.clone());
                    let args = [
                        "--source-proof",
                        "request-digest",
                        "attestation-digest",
                        "--preparation-root",
                        &prep_root,
                        "compiler",
                        "literal $value; argument",
                    ];
                    let data = b"binary\x00stdin\xff\n";
                    let result = f.run(
                        "subdirectory_uses_nearest_prepared_tools_without_changing_cwd",
                        Some(&args),
                        Some(data),
                        Some(&invocation),
                    );
                    assert_eq!(
                        result.status.code(),
                        Some(23),
                        "{}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert_eq!(
                        f.events(),
                        vec![
                            format!("verify:{runtime}"),
                            if member_tool { "member" } else { "root" }.to_owned(),
                        ]
                    );
                    let mut expected =
                        format!("[{inv_dir}]\n[literal $value; argument]\n").into_bytes();
                    expected.extend_from_slice(data);
                    assert_eq!(result.stdout, expected);
                }
            }
        }

        // 2. subdirectory_search_stops_at_the_verified_preparation_root
        for &shell in shells {
            let mut f = Fixture::new(shell, "node", true);
            let invocation = f.project.join("src");
            fs::create_dir(&invocation).unwrap();
            let outside = f.root.join("node_modules/.bin");
            fs::create_dir_all(&outside).unwrap();
            write_executable(&outside.join("outside-only"), COMPILER);
            write_executable(&f.tools.join("rch-wkr"), ANCESTOR_PROOF_WORKER);
            let prep_root = f.project.to_string_lossy().into_owned();
            f.env
                .insert("PREPARATION_ROOT".to_owned(), prep_root.clone());
            f.env.insert(
                "INVOCATION_DIR".to_owned(),
                invocation.to_string_lossy().into_owned(),
            );
            let args = [
                "--source-proof",
                "request-digest",
                "attestation-digest",
                "--preparation-root",
                &prep_root,
                "outside-only",
            ];
            let result = f.run(
                "subdirectory_search_stops_at_the_verified_preparation_root",
                Some(&args),
                None,
                Some(&invocation),
            );
            assert_eq!(
                result.status.code(),
                Some(127),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(f.events(), vec!["verify:node"]);
        }
    }

    fn run_proof_and_prepare_tests(shells: &[&'static str]) {
        // 3. accepted_proof_verifies_without_installing_again
        for &shell in shells {
            for runtime in ["node", "bun"] {
                let mut f = Fixture::new(shell, runtime, true);
                write_executable(&f.tools.join("rch-wkr"), PROOF_WORKER);
                f.env.insert("COMPILER_STATUS".to_owned(), "23".to_owned());
                let args = [
                    "--source-proof",
                    "request-digest",
                    "attestation-digest",
                    "compiler",
                    "literal $value; not shell code",
                ];
                let result = f.run(
                    "accepted_proof_verifies_without_installing_again",
                    Some(&args),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(23),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(
                    f.events(),
                    vec![format!("verify:{runtime}"), "compiler".to_owned()]
                );
                assert_eq!(result.stdout, b"literal $value; not shell code\n");
                assert_eq!(result.stderr, b"verified preparation metadata\n");
            }
        }

        // 4. failed_or_incomplete_proof_never_starts_the_workload
        for &shell in shells {
            for package in [false, true] {
                let mut f = Fixture::new(shell, "bun", package);
                write_executable(&f.tools.join("rch-wkr"), PROOF_WORKER);
                f.env.insert("PREPARE_STATUS".to_owned(), "73".to_owned());
                let args = [
                    "--source-proof",
                    "request-digest",
                    "attestation-digest",
                    "compiler",
                ];
                let result = f.run(
                    "failed_or_incomplete_proof_never_starts_the_workload",
                    Some(&args),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(121),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(f.events(), vec!["verify:bun"]);
                assert!(bytes_contains(&result.stderr, b"the command was not run"));
                assert!(result.stdout.is_empty());

                let invalid = f.run(
                    "failed_or_incomplete_proof_truncated_args",
                    Some(&["--source-proof", "request-digest"]),
                    None,
                    None,
                );
                assert_eq!(
                    invalid.status.code(),
                    Some(121),
                    "{}",
                    String::from_utf8_lossy(&invalid.stderr)
                );
                assert_eq!(f.events(), vec!["verify:bun"]);
            }
        }

        // 5. proof_rejects_a_worker_without_the_qualified_protocol
        for &shell in shells {
            let f = Fixture::new(shell, "node", true);
            let args = [
                "--source-proof",
                "request-digest",
                "attestation-digest",
                "compiler",
            ];
            let result = f.run(
                "proof_rejects_a_worker_without_the_qualified_protocol",
                Some(&args),
                None,
                None,
            );
            assert_eq!(
                result.status.code(),
                Some(121),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(f.events().is_empty());
        }

        // 6. cold_and_warm_always_prepare
        for &shell in shells {
            for runtime in ["node", "bun"] {
                for warm in [false, true] {
                    let f = Fixture::new(shell, runtime, true);
                    if warm {
                        fs::create_dir(f.project.join("node_modules")).unwrap();
                    }
                    let result = f.run("cold_and_warm_always_prepare", None, None, None);
                    assert_eq!(
                        result.status.code(),
                        Some(0),
                        "{}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert_eq!(
                        f.events(),
                        vec![format!("prepare:{runtime}"), "compiler".to_owned()]
                    );
                }
            }
        }

        // 7. prepare_failure_stops_workload
        for &shell in shells {
            for runtime in ["node", "bun"] {
                let mut f = Fixture::new(shell, runtime, true);
                f.env.insert("PREPARE_STATUS".to_owned(), "73".to_owned());
                let result = f.run(
                    "prepare_failure_stops_workload",
                    Some(&["sh", "-c", "compiler --noEmit || true"]),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(121),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(f.events(), vec![format!("prepare:{runtime}")]);
                assert!(bytes_contains(&result.stderr, b"the command was not run"));
            }
        }

        // 8. project_local_tool_wins_after_prepare
        for &shell in shells {
            for (runtime, tool) in [("node", "tsc"), ("bun", "bun")] {
                let f = Fixture::new(shell, runtime, true);
                let local = f.project.join("node_modules/.bin");
                fs::create_dir_all(&local).unwrap();
                write_executable(&local.join(tool), COMPILER);
                write_executable(&f.tools.join(tool), "#!/bin/sh\nexit 96\n");
                let cmd = format!("{tool} test 'literal ; argument'");
                let result = f.run(
                    "project_local_tool_wins_after_prepare",
                    Some(&["sh", "-c", &cmd]),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(0),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(
                    f.events(),
                    vec![format!("prepare:{runtime}"), "compiler".to_owned()]
                );
            }
        }

        // 9. terminal_status_is_preserved
        for &shell in shells {
            let mut f = Fixture::new(shell, "node", true);
            f.env.insert("COMPILER_STATUS".to_owned(), "23".to_owned());
            let result = f.run("terminal_status_is_preserved", None, None, None);
            assert_eq!(
                result.status.code(),
                Some(23),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(f.events(), vec!["prepare:node", "compiler"]);
        }
    }

    fn run_pnp_and_layout_tests(shells: &[&'static str]) {
        // 10. yarn_pnp_launcher_preserves_cwd_arguments_stdin_and_status
        for &shell in shells {
            for proved in [false, true] {
                for relative in ["", "packages/member", "packages/member/src"] {
                    let mut f = Fixture::new(shell, "node", true);
                    let cwd = if relative.is_empty() {
                        f.project.clone()
                    } else {
                        f.project.join(relative)
                    };
                    fs::create_dir_all(&cwd).unwrap();
                    fs::write(cwd.join("package.json"), "{}\n").unwrap();
                    write_executable(&f.tools.join("yarn"), YARN);
                    write_executable(
                        &f.tools.join("compiler"),
                        "#!/bin/sh\nprintf 'compiler\\n' >> \"$ROOT/events\"\n\
                         printf '[%s]\\n' \"$@\"\ncat\nexit 23\n",
                    );
                    f.env.insert(
                        "LAYOUT_TOKEN".to_owned(),
                        "RCH_PREPARED_YARN_PNP".to_owned(),
                    );
                    f.env.insert(
                        "PROOF_LAYOUT_TOKEN".to_owned(),
                        "RCH_PREPARED_DEPENDENCIES_VERIFIED_YARN_PNP".to_owned(),
                    );
                    let compiler_args = [
                        "--noEmit",
                        "--incremental",
                        "false",
                        "--composite",
                        "false",
                        "--project",
                        "literal $value; config.json",
                    ];
                    let count_str = compiler_args.len().to_string();
                    let mut args: Vec<&str> = Vec::new();
                    if proved {
                        write_executable(&f.tools.join("rch-wkr"), PROOF_WORKER);
                        args.extend(["--source-proof", "request-digest", "attestation-digest"]);
                    }
                    args.extend(["--pnp-tsc", &count_str]);
                    args.extend(compiler_args);
                    args.extend(["sh", "-c", "printf original-shell-was-run"]);
                    let data = b"binary\x00stdin\xff\n";
                    let result = f.run(
                        "yarn_pnp_launcher_preserves_cwd_arguments_stdin_and_status",
                        Some(&args),
                        Some(data),
                        Some(&cwd),
                    );
                    assert_eq!(
                        result.status.code(),
                        Some(23),
                        "{}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                    let phase = if proved { "verify" } else { "prepare" };
                    assert_eq!(
                        f.events(),
                        vec![
                            format!("{phase}:node"),
                            format!("yarn:{}", cwd.display()),
                            "compiler".to_owned(),
                        ]
                    );
                    let mut expected = Vec::new();
                    for arg in compiler_args {
                        expected.extend_from_slice(format!("[{arg}]\n").as_bytes());
                    }
                    expected.extend_from_slice(data);
                    assert_eq!(result.stdout, expected);
                    let expected_stderr: &[u8] = if proved {
                        b"verified preparation metadata\n"
                    } else {
                        b""
                    };
                    assert_eq!(result.stderr, expected_stderr);
                }
            }
        }

        // 11. bun_does_not_execute_a_yarn_pnp_layout
        for &shell in shells {
            for proved in [false, true] {
                let mut f = Fixture::new(shell, "bun", true);
                write_executable(&f.tools.join("yarn"), YARN);
                f.env.insert(
                    "LAYOUT_TOKEN".to_owned(),
                    "RCH_PREPARED_YARN_PNP".to_owned(),
                );
                f.env.insert(
                    "PROOF_LAYOUT_TOKEN".to_owned(),
                    "RCH_PREPARED_DEPENDENCIES_VERIFIED_YARN_PNP".to_owned(),
                );
                let mut args = Vec::new();
                if proved {
                    write_executable(&f.tools.join("rch-wkr"), PROOF_WORKER);
                    args.extend(["--source-proof", "request-digest", "attestation-digest"]);
                }
                args.push("compiler");
                let result = f.run(
                    "bun_does_not_execute_a_yarn_pnp_layout",
                    Some(&args),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(121),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_eq!(
                    f.events(),
                    vec![if proved { "verify:bun" } else { "prepare:bun" }]
                );
                assert!(bytes_contains(&result.stderr, b"requires the Node runtime"));
                assert!(result.stdout.is_empty());
            }
        }

        // 12. layout_requires_exact_bounded_success_response
        for &shell in shells {
            for proved in [false, true] {
                let token: &[u8] = if proved {
                    b"RCH_PREPARED_DEPENDENCIES_VERIFIED"
                } else {
                    b"RCH_PREPARED_NODE_MODULES:0"
                };
                let mut cases: Vec<Vec<u8>> = vec![
                    Vec::new(),
                    b"unknown\n".to_vec(),
                    token.to_vec(),
                    [token, b"\n\n"].concat(),
                    [token, b"\x00\n"].concat(),
                    [b"\x00".as_slice(), token, b"\n"].concat(),
                    [token, b"\nextra\n"].concat(),
                    vec![b'x'; 4096],
                ];
                let mut long_marker = [token, b"\nRCH_PREPARE_STATUS:0"].concat();
                long_marker.extend(std::iter::repeat_n(b'x', 4096));
                cases.push(long_marker);

                for malformed in &cases {
                    let f = Fixture::new(shell, "node", true);
                    fs::write(f.root.join("selector"), malformed).unwrap();
                    write_executable(
                        &f.tools.join("rch-wkr"),
                        "#!/bin/sh\nprintf 'prepare\\n' >> \"$ROOT/events\"\ncat \"$ROOT/selector\"\n",
                    );
                    let mut args = Vec::new();
                    if proved {
                        args.extend(["--source-proof", "request-digest", "attestation-digest"]);
                    }
                    args.push("compiler");
                    let result = f.run(
                        "layout_requires_exact_bounded_success_response",
                        Some(&args),
                        None,
                        None,
                    );
                    assert_eq!(
                        result.status.code(),
                        Some(121),
                        "malformed={:?} stderr={}",
                        &malformed[..malformed.len().min(80)],
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert_eq!(f.events(), vec!["prepare"]);
                    assert!(result.stdout.is_empty());
                }
            }
        }

        // 13. pnp_file_presence_cannot_select_the_launcher
        for &shell in shells {
            let f = Fixture::new(shell, "node", true);
            fs::write(f.project.join(".pnp.cjs"), "unverified loader\n").unwrap();
            write_executable(&f.tools.join("yarn"), YARN);
            let result = f.run(
                "pnp_file_presence_cannot_select_the_launcher",
                None,
                None,
                None,
            );
            assert_eq!(
                result.status.code(),
                Some(0),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(f.events(), vec!["prepare:node", "compiler"]);
        }

        // 14. pnp_without_literal_compiler_arguments_never_runs_original_shell
        for &shell in shells {
            let mut f = Fixture::new(shell, "node", true);
            f.env.insert(
                "LAYOUT_TOKEN".to_owned(),
                "RCH_PREPARED_YARN_PNP".to_owned(),
            );
            write_executable(&f.tools.join("yarn"), YARN);
            let result = f.run(
                "pnp_without_literal_compiler_arguments_never_runs_original_shell",
                Some(&["sh", "-c", "compiler --noEmit || true"]),
                None,
                None,
            );
            assert_eq!(
                result.status.code(),
                Some(121),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(f.events(), vec!["prepare:node"]);
            assert!(bytes_contains(
                &result.stderr,
                b"literal tsc --noEmit --incremental false --composite false"
            ));
            assert!(result.stdout.is_empty());
        }

        // 15. node_modules_keeps_original_payload_when_pnp_arguments_are_available
        for &shell in shells {
            let f = Fixture::new(shell, "node", true);
            let args = [
                "--pnp-tsc",
                "5",
                "--noEmit",
                "--incremental",
                "false",
                "--composite",
                "false",
                "compiler",
                "original literal argument",
            ];
            let result = f.run(
                "node_modules_keeps_original_payload_when_pnp_arguments_are_available",
                Some(&args),
                None,
                None,
            );
            assert_eq!(
                result.status.code(),
                Some(0),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(result.stdout, b"original literal argument\n");
            assert_eq!(f.events(), vec!["prepare:node", "compiler"]);
        }

        // 16. pnp_argument_count_is_bounded_and_keeps_a_real_workload
        for &shell in shells {
            for count in ["0", "01", "-1", "abc", "257", "1000000000000000000000", "5"] {
                let f = Fixture::new(shell, "node", true);
                let result = f.run(
                    "pnp_argument_count_is_bounded_and_keeps_a_real_workload",
                    Some(&["--pnp-tsc", count, "--noEmit", "compiler"]),
                    None,
                    None,
                );
                assert_eq!(
                    result.status.code(),
                    Some(121),
                    "count={count} stderr={}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert!(f.events().is_empty());
                assert!(result.stdout.is_empty());
            }
        }

        // 17. manifest_free_workload_does_not_require_worker
        for &shell in shells {
            let f = Fixture::new(shell, "node", false);
            fs::rename(f.tools.join("rch-wkr"), f.root.join("retained-worker")).unwrap();
            let result = f.run(
                "manifest_free_workload_does_not_require_worker",
                None,
                None,
                None,
            );
            assert_eq!(
                result.status.code(),
                Some(0),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(f.events(), vec!["compiler"]);
        }
    }

    pub(super) fn run_all() {
        let shells = shells();
        run_subdirectory_tests(&shells);
        run_proof_and_prepare_tests(&shells);
        run_pnp_and_layout_tests(&shells);
    }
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
    let fixture = tempfile::tempdir().unwrap();
    let project = fixture.path().join("project with ' quotes");
    let tools = fixture.path().join("worker-tools");
    let local = project.join("node_modules/.bin");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(project.join("package.json"), "{}").unwrap();
    let write_tool =
        |path: &Path, source: &str| rch_common::testing::write_program(path, source, 0o700);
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
            let write_tool =
                |path: &Path, source: &str| rch_common::testing::write_program(path, source, 0o700);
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
            let write_tool =
                |path: &Path, source: &str| rch_common::testing::write_program(path, source, 0o700);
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
