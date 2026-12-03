//! The actual worker must bind the accepted attempt before running a workload.
#![cfg(target_os = "linux")]

use rch_common::prepared_dependencies::{
    PreparedDependencyAttestation, PreparedDependencyDisposition, PreparedDependencyFile,
    PreparedDependencyFileKind, PreparedDependencyRequest,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn assert_ignored_child_signal_setup(blocked: bool) {
    // Verify the exact launcher after exec. Bash preserves ignore but unblocks
    // SIGCHLD; env preserves this fixture thread's blocked/unblocked mask.
    let output = Command::new("/usr/bin/env")
        .args(["--ignore-signal=CHLD", "/bin/cat", "/proc/self/status"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let status = String::from_utf8(output.stdout).unwrap();
    let child_bit = 1_u64 << (rustix::process::Signal::CHILD.as_raw() - 1);
    let mask = |field| {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap();
        u64::from_str_radix(value.trim(), 16).unwrap() & child_bit
    };
    assert_eq!(
        mask("SigIgn:"),
        child_bit,
        "inherit explicit SIGCHLD ignore"
    );
    assert_eq!(mask("SigBlk:"), if blocked { child_bit } else { 0 });
}

fn selected(path: &str, bytes: &[u8]) -> PreparedDependencyFile {
    let mut sha256 = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write;
        write!(&mut sha256, "{byte:02x}").unwrap();
    }
    PreparedDependencyFile {
        path: path.to_owned(),
        kind: PreparedDependencyFileKind::Regular,
        sha256,
        byte_count: bytes.len() as u64,
        executable: false,
        symlink_target: None,
    }
}

fn worker_command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rch-wkr"));
    command
        .env_clear()
        .env("HOME", root.join("home"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .env("TOKIO_WORKER_THREADS", "2")
        .env("RCH_PREPARE_INSTALL_TIMEOUT_SECS", "3")
        .env("RCH_TEST_INSTALL_COUNT", root.join("installer-count"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run_with_ignored_child_signal(command: Command, blocked: bool) -> Output {
    std::thread::spawn(move || {
        // A thread-local mask and exec-only env isolate both inherited
        // states from the shared test runner. env resets the disposition
        // after the outer capture establishes its own ordinary child custody.
        if blocked {
            let mut signals = nix::sys::signal::SigSet::empty();
            signals.add(nix::sys::signal::Signal::SIGCHLD);
            signals.thread_block().unwrap();
        }
        assert_ignored_child_signal_setup(blocked);
        let mut ignored = tokio::process::Command::new("/usr/bin/env");
        ignored
            .env_clear()
            .envs(
                command
                    .get_envs()
                    .filter_map(|(name, value)| value.map(|value| (name, value))),
            )
            .arg("--ignore-signal=CHLD")
            .arg(command.get_program())
            .args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            ignored.current_dir(directory);
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                rch_common::ssh::capture_control_output(
                    &mut ignored,
                    None,
                    64 * 1024,
                    64 * 1024,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(10),
                )
                .await
                .expect(
                    "the actual ignored-SIGCHLD worker must finish within its caller's deadline",
                )
            })
    })
    .join()
    .unwrap()
}

#[test]
fn installer_supervisor_retains_status_with_inherited_ignored_child_signals() {
    for blocked in [false, true] {
        for outcome in ["success", "failure", "signal"] {
            let fixture = tempfile::tempdir().unwrap();
            let mut command = worker_command(fixture.path());
            command.args([
                "prepare-installer",
                "--",
                "/bin/sh",
                "-c",
                "printf 'installer stdout\\n'; printf 'installer stderr\\n' >&2; case $1 in success) exit 0;; failure) exit 37;; signal) kill -TERM \"$$\";; *) exit 99;; esac",
                "rch-installer-status",
                outcome,
            ]);
            // Invoke the pre-runtime helper directly: the fixed public
            // prepare path must not mask a missing handler in this boundary.
            let output = run_with_ignored_child_signal(command, blocked);
            assert!(output.status.success(), "blocked={blocked}: {output:?}");
            let (exit_code, signal) = match outcome {
                "success" => (Some(0), None),
                "failure" => (Some(37), None),
                "signal" => (None, Some(15)),
                _ => unreachable!(),
            };
            let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                receipt,
                serde_json::json!({"version": 1, "exit_code": exit_code, "signal": signal}),
                "blocked={blocked}: preserve the supervised command's actual status"
            );
            assert_eq!(output.stderr, b"installer stdout\ninstaller stderr\n");
        }
    }
}

#[test]
fn direct_prepare_settles_and_reuses_install_with_inherited_ignored_child_signals() {
    for blocked in [false, true] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let project = stdin_fixture(root);
        for expected in ["Installed", "Skipped"] {
            let mut command = worker_command(root);
            command
                .env("RCH_TEST_INSTALL_STDIN", root.join("installer-stdin"))
                .args(["prepare", "--project"])
                .arg(&project)
                .args(["--runtime", "node"]);
            // Direct prepare starts without the execute/disk supervisor's
            // signal setup. Its own parent must retain the helper's status.
            let output = run_with_ignored_child_signal(command, blocked);
            assert!(output.status.success(), "blocked={blocked}: {output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["action"], expected, "blocked={blocked}: {report}");
            assert_eq!(
                fs::read(root.join("installer-count")).unwrap(),
                b"install\n"
            );
            assert_eq!(fs::read(root.join("installer-stdin")).unwrap(), b"");
            assert_eq!(
                fs::read(project.join("node_modules/dependency.js")).unwrap(),
                b"prepared\n"
            );
        }
    }
}

fn command(root: &Path, project: &Path, mode: &str) -> Command {
    let mut command = worker_command(root);
    command
        .args(["prepare-proof", "--mode", mode, "--project"])
        .arg(project)
        .args(["--runtime", "node"]);
    command
}

/// A deterministic manager fixture, not real npm. It forks a lifecycle-style
/// reader before creating dependencies, and the test workload reads stdin too.
/// Running the actual worker proves which process receives the caller's pipe.
fn stdin_fixture(root: &Path) -> std::path::PathBuf {
    let project = root.join("project");
    for name in ["project", "home", "bin"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    fs::write(
        project.join("package.json"),
        b"{\"name\":\"stdin-fixture\"}\n",
    )
    .unwrap();
    fs::write(
        project.join("package-lock.json"),
        b"{\"lockfileVersion\":3}\n",
    )
    .unwrap();
    let manager = root.join("bin/npm");
    fs::write(
        &manager,
        br#"#!/bin/sh
set -eu
case "$1" in
    --prefix)
        [ "$#" = 3 ] && [ "$2" = "$PWD" ] && [ "$3" = ci ]
        sh -c 'cat > "$RCH_TEST_INSTALL_STDIN"'
        mkdir -p node_modules
        printf 'prepared\n' > node_modules/dependency.js
        printf 'install\n' >> "$RCH_TEST_INSTALL_COUNT"
        ;;
    test)
        [ -f node_modules/dependency.js ]
        printf 'started\n' > "$RCH_TEST_WORKLOAD_STARTED"
        cat > "$RCH_TEST_WORKLOAD_STDIN"
        printf 'workload complete\n'
        ;;
    *) exit 73 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    project
}

fn stdin_execution(root: &Path, project: &Path) -> Command {
    let mut command = worker_command(root);
    command
        .env("RCH_TEST_INSTALL_STDIN", root.join("installer-stdin"))
        .env("RCH_TEST_WORKLOAD_STDIN", root.join("workload-stdin"))
        .env("RCH_TEST_WORKLOAD_STARTED", root.join("workload-started"))
        .args(["execute", "--workdir"])
        .arg(project)
        .args(["--command", "npm test"])
        .stdin(Stdio::piped());
    command
}

#[test]
fn dependency_install_preserves_workload_stdin_on_cold_and_cached_execution() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let project = stdin_fixture(root);
    for first_byte in [0_u8, 17] {
        let input: Vec<u8> = (0..=255)
            .cycle()
            .skip(usize::from(first_byte))
            .take(8192)
            .collect();
        let mut child = stdin_execution(root, &project).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"workload complete\n");
        assert_eq!(fs::read(root.join("installer-stdin")).unwrap(), b"");
        assert_eq!(fs::read(root.join("workload-stdin")).unwrap(), input);
        assert_eq!(
            fs::read(root.join("installer-count")).unwrap(),
            b"install\n"
        );
    }
}

#[test]
fn dependency_install_does_not_wait_for_workload_stdin_to_close() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let project = stdin_fixture(root);
    let mut child = stdin_execution(root, &project).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let started_without_input = loop {
        if root.join("workload-started").exists() {
            break true;
        }
        if child.try_wait().unwrap().is_some() || std::time::Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    // Always close the caller's pipe and reap the worker before asserting, so
    // the regression's old blocking installer cannot escape the test's owner.
    let write = input.write_all(b"input after preparation\0\xff\n");
    drop(input);
    let result = child.wait_with_output().unwrap();
    assert!(
        started_without_input,
        "preparation waited on the workload's open input pipe: {}: {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    write.unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(fs::read(root.join("installer-stdin")).unwrap(), b"");
    assert_eq!(
        fs::read(root.join("workload-stdin")).unwrap(),
        b"input after preparation\0\xff\n"
    );
}

fn install(
    root: &Path,
    project: &Path,
    request: &PreparedDependencyRequest,
) -> PreparedDependencyAttestation {
    let mut child = command(root, project, "install")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(request).unwrap())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

fn verify(
    root: &Path,
    project: &Path,
    request: &PreparedDependencyRequest,
    attestation: &PreparedDependencyAttestation,
) -> Output {
    verify_from(root, project, request, attestation, None)
}

fn verify_from(
    root: &Path,
    project: &Path,
    request: &PreparedDependencyRequest,
    attestation: &PreparedDependencyAttestation,
    invocation: Option<&Path>,
) -> Output {
    let mut command = command(root, project, "verify");
    if let Some(invocation) = invocation {
        command
            .current_dir(invocation)
            .args(["--invocation-project", "."]);
    }
    command
        .args(["--expected-request-digest", &request.digest().unwrap()])
        .args([
            "--expected-attestation-digest",
            &attestation.digest().unwrap(),
        ])
        .output()
        .unwrap()
}

#[test]
fn verify_uses_stored_request_without_stdin_and_rejects_old_attempts_or_changed_outputs() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let project = root.join("project");
    for name in ["project", "home", "bin"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    let manifest = b"{\"name\":\"prepared-output-fixture\"}\n";
    let lock = b"{\"lockfileVersion\":3}\n";
    fs::write(project.join("package.json"), manifest).unwrap();
    fs::write(project.join("package-lock.json"), lock).unwrap();
    let manager = root.join("bin/npm");
    fs::write(&manager, b"#!/bin/sh\nset -eu\n[ \"$#\" = 3 ] && [ \"$1\" = --prefix ] && [ \"$2\" = \"$PWD\" ] && [ \"$3\" = ci ]\nmkdir -p node_modules\nprintf 'verified output\\n' > node_modules/dependency.js\nprintf 'install\\n' >> \"$RCH_TEST_INSTALL_COUNT\"\n").unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let mut request = PreparedDependencyRequest {
        schema_version: 1,
        attempt_id: "attempt-first".to_owned(),
        source_owner: "12345678-1234-1234-1234-123456789abc".to_owned(),
        build_id: "12345".to_owned(),
        command_sha256: "a".repeat(64),
        source_content_root: "b".repeat(64),
        source_root: project.to_str().unwrap().to_owned(),
        project_relative: String::new(),
        preparation_relative: None,
        files: vec![
            selected("package-lock.json", lock),
            selected("package.json", manifest),
        ],
        directories: Vec::new(),
    };
    let first = install(root, &project, &request);
    let result = verify(root, &project, &request, &first);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"RCH_PREPARED_DEPENDENCIES_VERIFIED\n");
    assert_eq!(
        fs::read(root.join("installer-count")).unwrap(),
        b"install\n"
    );

    let old_request = request.clone();
    request.attempt_id = "attempt-next".to_owned();
    let second = install(root, &project, &request);
    assert!(verify(root, &project, &request, &second).status.success());
    let replay = verify(root, &project, &old_request, &first);
    assert!(
        !replay.status.success(),
        "an old accepted attempt cannot execute after replacement"
    );
    assert!(String::from_utf8_lossy(&replay.stderr).contains("does not match"));
    assert_eq!(
        fs::read(root.join("installer-count")).unwrap(),
        b"install\n"
    );

    fs::write(
        project.join("node_modules/dependency.js"),
        b"tampered output\n",
    )
    .unwrap();
    let tampered = verify(root, &project, &request, &second);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("inventory changed"));
    assert_eq!(
        fs::read(root.join("installer-count")).unwrap(),
        b"install\n"
    );
}

#[test]
fn workspace_verification_requires_the_accepted_member_cwd_and_reuses_one_root_install() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let project = root.join("project");
    for name in [
        "project/packages/a/src",
        "project/packages/b/tests",
        "home",
        "bin",
    ] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    let manifest = br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#;
    let lock = b"{\"lockfileVersion\":3}\n";
    let member_a_manifest = br#"{"name":"member-a"}"#;
    let member_b_manifest = br#"{"name":"member-b"}"#;
    fs::write(project.join("package.json"), manifest).unwrap();
    fs::write(project.join("package-lock.json"), lock).unwrap();
    fs::write(project.join("packages/a/package.json"), member_a_manifest).unwrap();
    fs::write(project.join("packages/b/package.json"), member_b_manifest).unwrap();
    fs::write(project.join("packages/a/src/index.ts"), b"export {};\n").unwrap();
    fs::write(
        project.join("packages/b/tests/member.test.ts"),
        b"export {};\n",
    )
    .unwrap();
    let manager = root.join("bin/npm");
    fs::write(
        &manager,
        br#"#!/bin/sh
set -eu
[ "$#" = 3 ] && [ "$1" = --prefix ] && [ "$2" = "$PWD" ] && [ "$3" = ci ]
mkdir -p node_modules
printf 'root-owned output\n' > node_modules/dependency.js
printf 'install\n' >> "$RCH_TEST_INSTALL_COUNT"
"#,
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let mut request = PreparedDependencyRequest {
        schema_version: 1,
        attempt_id: "member-a".to_owned(),
        source_owner: "12345678-1234-1234-1234-123456789abc".to_owned(),
        build_id: "12345".to_owned(),
        command_sha256: "a".repeat(64),
        source_content_root: "b".repeat(64),
        source_root: project.to_str().unwrap().to_owned(),
        project_relative: "packages/a".to_owned(),
        preparation_relative: Some(String::new()),
        files: vec![
            selected("package-lock.json", lock),
            selected("package.json", manifest),
            selected("packages/a/package.json", member_a_manifest),
            selected("packages/a/src/index.ts", b"export {};\n"),
            selected("packages/b/package.json", member_b_manifest),
            selected("packages/b/tests/member.test.ts", b"export {};\n"),
        ],
        directories: vec![
            "packages".to_owned(),
            "packages/a".to_owned(),
            "packages/a/src".to_owned(),
            "packages/b".to_owned(),
            "packages/b/tests".to_owned(),
        ],
    };
    let member_a = project.join("packages/a");
    let member_b = project.join("packages/b");
    let first = install(root, &project, &request);
    assert_eq!(first.state.project, project.to_str().unwrap());
    let missing = verify(root, &project, &request, &first);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("requires --invocation-project"));
    for wrong in [&project, &member_b] {
        let result = verify_from(root, &project, &request, &first, Some(wrong));
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("invocation directory"));
    }
    assert!(
        verify_from(root, &project, &request, &first, Some(&member_a))
            .status
            .success()
    );

    let old_request = request.clone();
    request.attempt_id = "member-b".to_owned();
    request.project_relative = "packages/b".to_owned();
    let second = install(root, &project, &request);
    assert_eq!(second.disposition, PreparedDependencyDisposition::Retained);
    assert_eq!(second.state, first.state);
    assert!(
        verify_from(root, &project, &request, &second, Some(&member_b))
            .status
            .success()
    );
    assert!(
        !verify_from(root, &project, &old_request, &first, Some(&member_a))
            .status
            .success()
    );
    assert_eq!(
        fs::read(root.join("installer-count")).unwrap(),
        b"install\n"
    );
    assert!(project.join("node_modules/dependency.js").is_file());
    assert!(!member_a.join("node_modules").exists());
    assert!(!member_b.join("node_modules").exists());

    for relative in ["packages/a/src", "packages/b/tests"] {
        request.attempt_id = relative.replace('/', "-");
        request.project_relative = relative.to_owned();
        let nested = project.join(relative);
        let proof = install(root, &project, &request);
        assert_eq!(proof.disposition, PreparedDependencyDisposition::Retained);
        assert_eq!(proof.state, first.state);
        let verified = verify_from(root, &project, &request, &proof, Some(&nested));
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        for wrong in [&project, &member_a, &member_b] {
            let refused = verify_from(root, &project, &request, &proof, Some(wrong));
            assert!(!refused.status.success(), "{relative}: {}", wrong.display());
            assert!(String::from_utf8_lossy(&refused.stderr).contains("invocation directory"));
        }
        assert!(!nested.join("node_modules").exists());
    }
    assert_eq!(
        fs::read(root.join("installer-count")).unwrap(),
        b"install\n"
    );
}
