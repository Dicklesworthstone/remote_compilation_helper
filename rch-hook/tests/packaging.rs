//! Exercise installer preflight and the actual DSR recipe without building rch.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture() -> PathBuf {
    tempfile::tempdir().unwrap().keep()
}

fn executable(path: &Path, payload: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, payload).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn installer(root: &Path, script: &str) -> Output {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("install.sh");
    Command::new("bash")
        .args(["-c", script, "rch-installer-contract"])
        .arg(source)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.join("home"))
        .env("RCH_INSTALLER_LIB", "1")
        .env("RCH_INSTALL_DIR", root.join("installed"))
        .env("RCH_TEST_ROOT", root)
        .current_dir(root)
        .output()
        .unwrap()
}

// Record literal arguments without executing Cargo. NUL separators retain
// target paths containing spaces; each newline ends one real invocation.
const RECORD_CARGO: &str = r#"
cargo() {
    printf '%s\0' "$@" >> "$RCH_TEST_ROOT/cargo-argv"
    printf '\n' >> "$RCH_TEST_ROOT/cargo-argv"
}
"#;

fn cargo_calls(root: &Path) -> Vec<Vec<String>> {
    std::fs::read(root.join("cargo-argv"))
        .unwrap()
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            line.split(|byte| *byte == 0)
                .filter(|arg| !arg.is_empty())
                .map(|arg| String::from_utf8(arg.to_vec()).unwrap())
                .collect()
        })
        .collect()
}

fn options<'a>(call: &'a [String], flag: &str) -> Vec<&'a str> {
    call.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
        .collect()
}

fn assert_isolated_wrappers(calls: &[Vec<String>], frontend_expected: bool) {
    for binary in ["rch", "rch-hook"] {
        let matching = calls
            .iter()
            .filter(|call| options(call, "-p").contains(&binary))
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            usize::from(binary == "rch" || frontend_expected),
            "{binary}: {calls:?}"
        );
        for call in matching {
            assert_eq!(
                options(call, "-p"),
                [binary],
                "Cargo feature graphs must stay separate"
            );
            assert_eq!(options(call, "--bin"), [binary]);
            let profile = if binary == "rch-hook" {
                "hook-release"
            } else {
                "wrapper-release"
            };
            assert_eq!(options(call, "--profile"), [profile]);
            assert!(call.iter().any(|arg| arg == "--locked"));
        }
    }
}

#[test]
fn archive_frontend_validation_precedes_publication_and_accepts_legacy_sets() {
    for case in [
        "legacy",
        "complete",
        "empty",
        "nonexecutable",
        "missing_new_companion",
        "symlink",
    ] {
        let root = fixture();
        let archive = root.join("archive");
        let installed = root.join("installed");
        std::fs::create_dir_all(&installed).unwrap();
        for binary in ["rch", "rchd", "rch-wkr"] {
            executable(&archive.join(binary), "#!/bin/sh\nexit 0\n");
            std::fs::write(installed.join(binary), format!("retained {binary}")).unwrap();
        }
        match case {
            "complete" | "empty" | "nonexecutable" => {
                let frontend = archive.join("rch-hook");
                executable(
                    &frontend,
                    if case == "empty" {
                        ""
                    } else {
                        "#!/bin/sh\nexit 0\n"
                    },
                );
                if case == "nonexecutable" {
                    std::fs::set_permissions(frontend, std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
            }
            "missing_new_companion" => {
                std::fs::write(installed.join("rch-hook"), "retained frontend").unwrap();
            }
            "symlink" => {
                std::os::unix::fs::symlink(archive.join("rch"), archive.join("rch-hook")).unwrap();
            }
            _ => {}
        }
        let output = installer(
            &root,
            r#"
source "$1"
MODE=local
validate_archive_binaries "$RCH_TEST_ROOT/archive"
printf 'preflight complete\n' > "$RCH_INSTALL_DIR/publication-allowed"
"#,
        );
        let accepted = matches!(case, "legacy" | "complete");
        assert_eq!(output.status.success(), accepted, "{case}: {output:?}");
        assert_eq!(
            installed.join("publication-allowed").exists(),
            accepted,
            "{case}"
        );
        for binary in ["rch", "rchd", "rch-wkr"] {
            assert_eq!(
                std::fs::read_to_string(installed.join(binary)).unwrap(),
                format!("retained {binary}")
            );
        }
    }
}

#[test]
fn source_install_requires_the_frontend_from_the_current_hook_profile() {
    for frontend_present in [false, true] {
        let root = fixture();
        let project = root.join("project with spaces");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("Cargo.toml"),
            "# remote_compilation_helper fixture\n[workspace]\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("installed")).unwrap();
        if frontend_present {
            std::fs::create_dir_all(project.join("rch-hook")).unwrap();
            std::fs::write(
                project.join("rch-hook/Cargo.toml"),
                "[package]\nname='rch-hook'\n",
            )
            .unwrap();
        }
        let target = project.join("target/x86_64-unknown-linux-gnu");
        for (profile, binary) in [
            ("wrapper-release", "rch"),
            ("daemon-release", "rchd"),
            ("daemon-release", "rch-wkr"),
        ] {
            executable(&target.join(profile).join(binary), "#!/bin/sh\nexit 0\n");
        }
        // An old output from another profile cannot fill a missing frontend.
        executable(&target.join("release/rch-hook"), "old output");
        executable(&target.join("wrapper-release/rch-hook"), "old wrapper");
        let source_build = format!(
            r#"
source "$1"
MODE=local
USE_GUM=false
WITH_RABS=false
{RECORD_CARGO}
rustc() {{ printf 'rustc fixture\nhost: x86_64-unknown-linux-gnu\n'; }}
install_split_binary() {{ printf '%s\n' "$1" >> "$RCH_TEST_ROOT/installation-calls"; }}
cd "$RCH_TEST_ROOT/project with spaces"
build_from_source
"#
        );
        let output = installer(&root, &source_build);
        let calls = cargo_calls(&root);
        assert_isolated_wrappers(&calls, frontend_present);
        for call in &calls {
            assert_eq!(options(call, "--target"), ["x86_64-unknown-linux-gnu"]);
            assert_eq!(
                options(call, "--target-dir"),
                [project.join("target").to_str().unwrap()]
            );
        }
        assert_eq!(
            output.status.success(),
            !frontend_present,
            "missing frontend: {output:?}"
        );
        if frontend_present {
            assert!(
                !root.join("installation-calls").exists(),
                "missing frontend must stop all installation"
            );
            executable(&target.join("hook-release/rch-hook"), "#!/bin/sh\nexit 0\n");
            let accepted = installer(&root, &source_build);
            assert!(accepted.status.success(), "{accepted:?}");
            assert!(
                std::fs::read_to_string(root.join("installation-calls"))
                    .unwrap()
                    .lines()
                    .any(|binary| binary == "rch-hook")
            );
        }
    }
}

#[test]
fn windows_source_install_builds_and_installs_only_the_native_worker() {
    let root = fixture();
    let target = root.join("target/x86_64-pc-windows-msvc/daemon-release");
    std::fs::create_dir_all(root.join("installed")).unwrap();
    executable(&target.join("rch-wkr.exe"), "windows worker");
    executable(&target.join("rch-wkr"), "stale unix worker");
    let script = format!(
        r#"
source "$1"
MODE=worker
LOCK_FILE="$RCH_TEST_ROOT/install.lock"
uname() {{ case "$1" in -s) echo MINGW64_NT ;; -m) echo x86_64 ;; *) return 2 ;; esac; }}
rustc() {{ printf 'host: x86_64-pc-windows-msvc\r\n'; }}
{RECORD_CARGO}
detect_platform
configure_source_build_layout "$RCH_TEST_ROOT"
build_windows_worker
"#
    );
    let output = installer(&root, &script);
    assert!(output.status.success(), "{output:?}");
    let calls = cargo_calls(&root);
    assert_eq!(calls.len(), 1);
    assert_eq!(options(&calls[0], "-p"), ["rch-wkr"]);
    assert_eq!(options(&calls[0], "--bin"), ["rch-wkr"]);
    assert_eq!(options(&calls[0], "--profile"), ["daemon-release"]);
    assert_eq!(options(&calls[0], "--target"), ["x86_64-pc-windows-msvc"]);
    assert!(calls[0].iter().any(|arg| arg == "--locked"));
    let installed = root.join("installed");
    assert_eq!(std::fs::read_dir(&installed).unwrap().count(), 1);
    assert_eq!(
        std::fs::read(installed.join("rch-wkr.exe")).unwrap(),
        b"windows worker"
    );
    let refused = installer(&root, &script.replace("MODE=worker", "MODE=local"));
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--worker"));
    assert_eq!(cargo_calls(&root), calls);
}

/// Run the actual pre-tag script without a network or release build. The
/// partial gate always refuses a tag, so check the Linux verdicts themselves.
fn linux_gate_report(root: &Path, scenario: &str) -> String {
    let gate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("scripts/release_target_gate.sh");
    let output = Command::new("bash")
        .arg(gate)
        .args([
            "HEAD",
            "--skip-darwin",
            "--linux-builder",
            "fixture.invalid",
        ])
        .env_clear()
        .env("HOME", root)
        .env("PATH", format!("{}/bin:/usr/bin:/bin", root.display()))
        .env("SCENARIO", scenario)
        .env("RCH_CARGO_WRAPPER_ORIGIN", "caller")
        .env("RCH_CARGO_WRAPPER_BYPASS", "0")
        .env("RCH_GATE_DARWIN_ROOT", "/dev/null")
        .current_dir(root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{scenario}: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("NO-GO"), "{scenario}: {stdout}");
    stdout
        .lines()
        .filter(|line| line.starts_with("linux/") || line.starts_with("linux "))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn release_gate_checks_cargo_children_and_both_linux_results() {
    let root = fixture();
    executable(
        &root.join("bin/git"),
        r#"#!/bin/sh
case "$*" in
    *--show-toplevel) pwd ;;
    *--verify*) echo 0123456789abcdef ;;
    *:Cargo.toml) printf '[workspace.package]\nversion = "1.0.0"\n' ;;
    *:rust-toolchain.toml) echo 'channel = "fixture"' ;;
    *" archive "*) echo archive; [ "$SCENARIO" != archive_failure ] ;;
    *) exit 2 ;;
esac
"#,
    );
    executable(
        &root.join("bin/ssh"),
        r#"#!/bin/sh
case "$*" in
    *"bash -s -- "*) ;;
    *) cat >/dev/null; exit 0 ;;
esac
if [ "$SCENARIO" = cargo ] || [ "$SCENARIO" = mismatch ]; then
    exec bash -s -- 0123456789abcdef 0123456789ab fixture 1.0.0 0
fi
cat >/dev/null
echo 'linux/amd64 PASS core'
case "$SCENARIO" in
    duplicate) echo 'linux/amd64 PASS core' ;;
    missing) ;;
    other) echo 'linux/mips PASS core' ;;
    truncated) printf 'linux/arm64 PASS' ;;
    failed) echo 'linux/arm64 FAIL no binary' ;;
    disconnect) echo 'linux/arm64 PASS core'; exit 255 ;;
    *) echo 'linux/arm64 PASS core' ;;
esac
"#,
    );
    assert_eq!(
        linux_gate_report(&root, "normal"),
        "linux/amd64 PASS core\nlinux/arm64 PASS core"
    );
    for (scenario, reason) in [
        ("duplicate", "expected one result per target"),
        ("missing", "expected one result per target"),
        ("other", "unexpected target"),
        ("truncated", "incomplete verdict"),
        ("failed", "no binary"),
        ("disconnect", "build session failed"),
        ("archive_failure", "cannot stage source"),
    ] {
        let report = linux_gate_report(&root, scenario);
        assert!(
            report.contains(&format!("FAIL {reason}")),
            "{scenario}: {report}"
        );
    }

    // Execute the builder payload. Only --version can succeed. An attempted
    // zigbuild is evidence of passing the preflight, never a successful build.
    std::fs::create_dir_all(root.join("rch-release-gate/src-0123456789ab")).unwrap();
    let bin = root.join(".rustup/toolchains/fixture-x86_64-unknown-linux-gnu/bin");
    executable(
        &bin.join("cargo-rch-real"),
        "#!/bin/sh\n[ \"$1\" = --version ] || exit 70\necho 'cargo pinned'\n",
    );
    executable(
        &bin.join("cargo"),
        r#"#!/bin/sh
[ "$1" = --version ] && [ "$RCH_CARGO_WRAPPER_BYPASS" = 1 ] &&
    [ "$RCH_CARGO_WRAPPER_ORIGIN" = rch ] || exit 71
if [ "$SCENARIO" = mismatch ]; then echo 'cargo other'; else echo 'cargo pinned'; fi
"#,
    );
    let paired = linux_gate_report(&root, "cargo");
    assert_eq!(paired.matches("FAIL build failed").count(), 2, "{paired}");
    let mismatch = linux_gate_report(&root, "mismatch");
    assert_eq!(mismatch.matches("FAIL PATH Cargo").count(), 2, "{mismatch}");
}

#[test]
fn dsr_recipe_packages_four_current_binaries_and_rejects_invalid_frontends() {
    use std::io::Read;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("packaging/dsr-split-profile.toml");
    let recipe: toml::Value = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let build = ["wrapper_release", "hook_release"]
        .map(|profile| {
            recipe["profiles"][profile]["build_command"]
                .as_str()
                .unwrap()
        })
        .join("\n");
    let workspace_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("Cargo.toml");
    let workspace: toml::Value =
        toml::from_str(&std::fs::read_to_string(workspace_path).unwrap()).unwrap();
    assert_eq!(
        workspace["profile"]["wrapper-release"]["panic"].as_str(),
        Some("unwind")
    );
    assert_eq!(
        recipe["profiles"]["wrapper_release"]["panic"].as_str(),
        Some("unwind")
    );
    assert_eq!(
        workspace["profile"]["hook-release"]["inherits"].as_str(),
        Some("wrapper-release")
    );
    assert_eq!(
        recipe["profiles"]["hook_release"]["panic"].as_str(),
        Some("unwind")
    );
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        let root = fixture();
        let output = Command::new("bash")
            .args(["-c", &format!("{RECORD_CARGO}\n{build}")])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_TEST_ROOT", &root)
            .env("TARGET", target)
            .env("COMMIT_SHA", "1111111111111111111111111111111111111111")
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{target}: {output:?}");
        let calls = cargo_calls(&root);
        assert_eq!(calls.len(), 2, "{target}: {calls:?}");
        assert_isolated_wrappers(&calls, true);
        for call in &calls {
            if target.ends_with("linux-gnu") {
                assert_eq!(call[0], "zigbuild");
                assert_eq!(options(call, "--target"), [format!("{target}.2.28")]);
            } else {
                assert_eq!(call[0], "build");
                assert_eq!(options(call, "--target"), [target]);
            }
        }
    }
    let package = recipe["packaging"]["package_command"].as_str().unwrap();
    let triple = "x86_64-unknown-linux-gnu";
    let payloads = [
        ("wrapper-release", "rch", "current CLI"),
        ("hook-release", "rch-hook", "current frontend"),
        ("daemon-release", "rchd", "current daemon"),
        ("daemon-release", "rch-wkr", "current worker"),
    ];
    for case in [
        "missing",
        "empty",
        "nonexecutable",
        "symlink",
        "oversized",
        "complete",
    ] {
        let root = fixture();
        let target = root.join("target").join(triple);
        let dist = root.join("dist");
        std::fs::create_dir(&dist).unwrap();
        for (profile, binary, payload) in payloads {
            if binary != "rch-hook" {
                executable(&target.join(profile).join(binary), payload);
            }
        }
        let stale = target.join("release/rch-hook");
        executable(&stale, "stale frontend from another profile");
        executable(&target.join("wrapper-release/rch-hook"), "stale wrapper");
        let frontend = target.join("hook-release/rch-hook");
        std::fs::create_dir_all(frontend.parent().unwrap()).unwrap();
        match case {
            "empty" => executable(&frontend, ""),
            "nonexecutable" => {
                executable(&frontend, "current frontend");
                std::fs::set_permissions(&frontend, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            }
            "symlink" => std::os::unix::fs::symlink(stale, &frontend).unwrap(),
            "oversized" => executable(&frontend, &"x".repeat(1_500_000)),
            "complete" => executable(&frontend, "current frontend"),
            _ => {}
        }
        let packaged = Command::new("bash")
            .args(["-c", package])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("DIST_DIR", &dist)
            .env("TARGET", triple)
            .env("TAG", "vfixture")
            .current_dir(&root)
            .output()
            .unwrap();
        let archive_path = dist.join(format!("rch-vfixture-{triple}.tar.gz"));
        if case != "complete" {
            assert!(
                !packaged.status.success(),
                "{case} frontend must refuse: {packaged:?}"
            );
            assert!(
                !archive_path.exists(),
                "{case} frontend must not publish an archive"
            );
            continue;
        }
        assert!(packaged.status.success(), "{packaged:?}");
        let stream = flate2::read::GzDecoder::new(std::fs::File::open(&archive_path).unwrap());
        let mut archive = tar::Archive::new(stream);
        let mut actual = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            let mut content = String::new();
            entry.read_to_string(&mut content).unwrap();
            assert!(
                actual.insert(path, content).is_none(),
                "duplicate archive member"
            );
        }
        let expected = payloads
            .into_iter()
            .map(|(_, binary, payload)| (PathBuf::from(binary), payload.to_owned()))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(actual, expected);
    }
}

fn build_tar_gz(dest: &Path, members: &[(&str, &str)]) {
    let file = std::fs::File::create(dest).unwrap();
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (name, body) in members {
        let bytes = body.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append_data(&mut header, *name, bytes).unwrap();
    }
    let encoder = builder.into_inner().unwrap();
    encoder.finish().unwrap();
}

fn sha256_of_file(path: &Path) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(output.status.success(), "sha256sum failed: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn installer_dsr_parity_test() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let install_sh = std::fs::read_to_string(repo_root.join("install.sh")).unwrap();
    let core_recipe: toml::Value = toml::from_str(
        &std::fs::read_to_string(repo_root.join("packaging/dsr-split-profile.toml")).unwrap(),
    )
    .unwrap();
    let rabs_recipe: toml::Value = toml::from_str(
        &std::fs::read_to_string(repo_root.join("packaging/rabs/dsr-split-profile.toml")).unwrap(),
    )
    .unwrap();
    let release_gate =
        std::fs::read_to_string(repo_root.join("scripts/release_target_gate.sh")).unwrap();
    let asset_check =
        std::fs::read_to_string(repo_root.join("scripts/check_release_assets.sh")).unwrap();
    let published_pub =
        std::fs::read_to_string(repo_root.join(".github/rch-minisign.pub")).unwrap();
    let updater_verify =
        std::fs::read_to_string(repo_root.join("rch/src/update/verify.rs")).unwrap();

    // 1. Core binary set agreement across DSR recipe, release gate, and install.sh.
    let mut core_bins: Vec<&str> = core_recipe["profiles"]["wrapper_release"]["binaries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(
            core_recipe["profiles"]["hook_release"]["binaries"]
                .as_array()
                .unwrap(),
        )
        .chain(
            core_recipe["profiles"]["daemon_release"]["binaries"]
                .as_array()
                .unwrap()
                .iter(),
        )
        .map(|v| v.as_str().unwrap())
        .collect();
    core_bins.sort_unstable();
    assert_eq!(core_bins, ["rch", "rch-hook", "rch-wkr", "rchd"]);
    let triples = [
        "aarch64-apple-darwin",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-gnu",
    ];
    for (recipe, expected) in [(&core_recipe, &triples[..]), (&rabs_recipe, &triples[1..])] {
        let mut targets = recipe["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|target| target["triple"].as_str().unwrap())
            .collect::<Vec<_>>();
        targets.sort_unstable();
        assert_eq!(targets, expected);
        for target in targets {
            assert!(install_sh.contains(target), "installer missing {target}");
            assert!(release_gate.contains(target), "gate missing {target}");
        }
    }
    assert!(release_gate.contains("--profile hook-release -p rch-hook"));
    assert!(release_gate.contains("--profile hook-release --target \"$triple.2.28\""));
    assert!(release_gate.contains("--with-rabs)"));
    assert!(install_sh.contains("--profile hook-release -p rch-hook --bin rch-hook"));
    assert!(!install_sh.contains("verify_sigstore_bundle"));
    for profile in ["wrapper_release", "daemon_release"] {
        let recipe = &rabs_recipe["profiles"][profile];
        let name = recipe["cargo_profile"].as_str().unwrap();
        let command = recipe["build_command"].as_str().unwrap();
        assert!(command.contains(&format!(
            "cargo zigbuild --locked --profile {name} --target \"${{TARGET}}.2.28\""
        )));
        for bin in recipe["binaries"].as_array().unwrap() {
            assert!(release_gate.contains(&format!("--bin {}", bin.as_str().unwrap())));
        }
    }
    assert!(
        release_gate.contains("for bin in rch rch-hook rchd rch-wkr; do"),
        "release_target_gate.sh must gate the exact 4 core binaries"
    );
    for decl in [
        "HOOK_BIN=\"rch\"",
        "HOOK_FRONTEND_BIN=\"rch-hook\"",
        "DAEMON_BIN=\"rchd\"",
        "WORKER_BIN=\"rch-wkr\"",
    ] {
        assert!(
            install_sh.contains(decl),
            "install.sh missing core binary declaration: {decl}"
        );
    }

    // 2. RABS binary set agreement across DSR RABS recipe and install.sh.
    let mut rabs_bins: Vec<&str> = rabs_recipe["profiles"]["wrapper_release"]["binaries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(
            rabs_recipe["profiles"]["daemon_release"]["binaries"]
                .as_array()
                .unwrap()
                .iter(),
        )
        .map(|v| v.as_str().unwrap())
        .collect();
    rabs_bins.sort_unstable();
    let mut verified_bins = asset_check
        .split_once("RABS_ALL_TOOLS=(")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0
        .split_whitespace()
        .collect::<Vec<_>>();
    verified_bins.sort_unstable();
    assert_eq!(verified_bins, rabs_bins);
    assert_eq!(
        rabs_bins,
        [
            "cargo-rabs",
            "rabs-cargo",
            "rabs-cargo-root",
            "rabs-delivery-cas",
            "rabs-install",
            "rabs-recover",
            "rabs-wkr",
            "rabs-wrap",
            "rabsd",
        ]
    );
    for bin in &rabs_bins {
        assert!(
            install_sh.contains(&format!("--bin {bin}")),
            "install.sh --from-source RABS build missing --bin {bin}"
        );
    }

    // 3. Tarball naming agreement across both DSR recipes and install.sh.
    assert!(
        core_recipe["packaging"]["package_command"]
            .as_str()
            .unwrap()
            .contains("rch-${TAG}-${TARGET}.tar.gz")
    );
    assert!(
        rabs_recipe["packaging"]["package_command"]
            .as_str()
            .unwrap()
            .contains("rabs-${TAG}-${TARGET}.tar.gz")
    );
    assert!(install_sh.contains("rch-${tag_name}-${candidate_target}.${asset_ext}"));
    assert!(install_sh.contains("rabs-${tag_name}-${candidate}.tar.gz"));

    // 4. Pinned minisign trust root agreement across .github/rch-minisign.pub,
    //    rch/src/update/verify.rs, and install.sh.
    let pub_lines: Vec<&str> = published_pub.lines().collect();
    assert_eq!(pub_lines.len(), 2, "unexpected .github/rch-minisign.pub");
    let expected_key_id = pub_lines[0]
        .strip_prefix("untrusted comment: minisign public key ")
        .expect("minisign key id comment");
    let expected_pub_key = pub_lines[1].trim();
    assert_eq!(expected_key_id, "69B3955C8D2E62A8");
    assert!(
        updater_verify.contains(expected_pub_key),
        "rch/src/update/verify.rs missing pinned minisign public key"
    );
    assert!(
        install_sh.contains(&format!("RELEASE_MINISIGN_KEY_ID=\"{expected_key_id}\"")),
        "install.sh missing pinned RELEASE_MINISIGN_KEY_ID"
    );
    assert!(
        install_sh.contains(&format!(
            "RELEASE_MINISIGN_PUBLIC_KEY=\"{expected_pub_key}\""
        )),
        "install.sh missing pinned RELEASE_MINISIGN_PUBLIC_KEY"
    );

    // 5. Wildcard Sigstore verifier flags must never exist in install.sh.
    assert!(
        !install_sh.contains("--certificate-identity-regexp=\".*\""),
        "install.sh must not use wildcard Sigstore identity regexp"
    );
    assert!(
        !install_sh.contains("--certificate-oidc-issuer-regexp=\".*\""),
        "install.sh must not use wildcard Sigstore issuer regexp"
    );
}

const RELEASE_VERSION_PROBE: &str = r#"#!/bin/sh
test "$*" = --version || exit 2
echo "${0##*/} 2.1.43"
"#;

#[test]
fn prebuilt_with_rabs_downloads_separate_rabs_archive_and_enforces_minisign() {
    let target = "x86_64-unknown-linux-gnu";
    let tag = "v2.1.43";
    let core_asset = format!("rch-{tag}-{target}.tar.gz");
    let rabs_asset = format!("rabs-{tag}-{target}.tar.gz");
    let pinned_key = "RWSoYi6NXJWzaRs1mJmOwwXrZfPWcq6MXnQlNMLBYKzlIQTLwuVQG6uO";

    let mock_rabs_install = r#"#!/bin/sh
if [ "$*" = --version ]; then echo "rabs-install 2.1.43"; exit 0; fi
printf '%s\n' "$@" > "$RCH_TEST_ROOT/rabs-install-argv.txt"
exit 0
"#;

    // Mock minisign verifies the exact pinned key and checks that the .minisig
    // fixture contains `VALID:<sha256>` matching the archive file.
    let mock_minisign = format!(
        r#"#!/bin/sh
pub=""
msg=""
sig=""
while [ $# -gt 0 ]; do
    case "$1" in
        -V|-q) shift ;;
        -P) pub="$2"; shift 2 ;;
        -m) msg="$2"; shift 2 ;;
        -x) sig="$2"; shift 2 ;;
        *) echo "unexpected minisign arg: $1" >&2; exit 2 ;;
    esac
done
if [ "$pub" != "{pinned_key}" ]; then
    echo "wrong minisign public key: $pub" >&2
    exit 1
fi
printf '%s|%s\n' "$(basename "$msg")" "$pub" >> "$RCH_TEST_ROOT/minisign-calls.txt"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$msg" | awk '{{print $1}}')
else
    actual=$(shasum -a 256 "$msg" | awk '{{print $1}}')
fi
expected=$(cat "$sig")
if [ "$expected" != "VALID:$actual" ]; then
    echo "signature verification failed for $(basename "$msg")" >&2
    exit 1
fi
exit 0
"#
    );

    let mock_curl = r#"#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
name=$(basename "$url")
src="$RCH_MOCK_RELEASE/$name"
if [ ! -f "$src" ]; then
    exit 22
fi
cp "$src" "$out"
"#;

    for case in [
        "valid",
        "wrong_worker_identity",
        "tampered_rabs_sig",
        "tampered_core_sig",
        "missing_rabs_asset",
    ] {
        let root = fixture();
        let mock_bin = root.join("mock-bin");
        let release_dir = root.join("release");
        std::fs::create_dir_all(&release_dir).unwrap();
        std::fs::create_dir_all(root.join("installed")).unwrap();

        executable(&mock_bin.join("curl"), mock_curl);
        executable(&mock_bin.join("minisign"), &mock_minisign);

        let core_path = release_dir.join(&core_asset);
        let worker = if case == "wrong_worker_identity" {
            "#!/bin/sh\necho 'rch 2.1.43'\n"
        } else {
            RELEASE_VERSION_PROBE
        };
        build_tar_gz(
            &core_path,
            &[
                ("rch", RELEASE_VERSION_PROBE),
                ("rch-hook", RELEASE_VERSION_PROBE),
                ("rchd", RELEASE_VERSION_PROBE),
                ("rch-wkr", worker),
            ],
        );
        let core_sha = sha256_of_file(&core_path);
        std::fs::write(
            release_dir.join(format!("{core_asset}.sha256")),
            format!("{core_sha}  {core_asset}\n"),
        )
        .unwrap();
        std::fs::write(
            release_dir.join(format!("{core_asset}.minisig")),
            if case == "tampered_core_sig" {
                "TAMPERED:deadbeef".to_string()
            } else {
                format!("VALID:{core_sha}")
            },
        )
        .unwrap();

        if case != "missing_rabs_asset" {
            let rabs_path = release_dir.join(&rabs_asset);
            build_tar_gz(
                &rabs_path,
                &[
                    ("rabs-install", mock_rabs_install),
                    ("rabsd", "#!/bin/sh\necho rabsd\n"),
                ],
            );
            let rabs_sha = sha256_of_file(&rabs_path);
            std::fs::write(
                release_dir.join(format!("{rabs_asset}.sha256")),
                format!("{rabs_sha}  {rabs_asset}\n"),
            )
            .unwrap();
            std::fs::write(
                release_dir.join(format!("{rabs_asset}.minisig")),
                if case == "tampered_rabs_sig" {
                    "TAMPERED:badc0ffee".to_string()
                } else {
                    format!("VALID:{rabs_sha}")
                },
            )
            .unwrap();
        }

        let script = format!(
            r#"
export PATH="$RCH_TEST_ROOT/mock-bin:/usr/bin:/bin"
export RCH_MOCK_RELEASE="$RCH_TEST_ROOT/release"
source "$1"
MODE=local
USE_GUM=false
WITH_RABS=true
REQUIRE_SIGNATURE=true
VERSION="{tag}"
TARGET="{target}"
RELEASE_ARCHIVE_EXT="tar.gz"
RELEASE_TARGETS=("{target}")
download_binaries
"#
        );
        let output = installer(&root, &script);
        let installed = root.join("installed");

        if case == "valid" {
            assert!(
                output.status.success(),
                "valid prebuilt --with-rabs must succeed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for bin in ["rch", "rch-hook", "rchd", "rch-wkr"] {
                assert!(installed.join(bin).exists(), "missing installed {bin}");
            }
            let rabs_argv = std::fs::read_to_string(root.join("rabs-install-argv.txt")).unwrap();
            assert!(
                rabs_argv.contains("--from-archive") && rabs_argv.contains(&rabs_asset),
                "rabs-install must receive the separate rabs archive: {rabs_argv}"
            );
            let minisign_calls = std::fs::read_to_string(root.join("minisign-calls.txt")).unwrap();
            assert!(
                minisign_calls.contains(&format!("{core_asset}|{pinned_key}")),
                "core archive must be verified with pinned minisign key: {minisign_calls}"
            );
            assert!(
                minisign_calls.contains(&format!("{rabs_asset}|{pinned_key}")),
                "rabs archive must be verified with pinned minisign key: {minisign_calls}"
            );
        } else {
            assert!(
                !output.status.success(),
                "{case} must fail closed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!root.join("rabs-install-argv.txt").exists());
            if case == "wrong_worker_identity" {
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("rch-wkr: unexpected --version response")
                );
            }
            for bin in ["rch", "rch-hook", "rchd", "rch-wkr"] {
                assert!(
                    !installed.join(bin).exists(),
                    "{case} must not install {bin} after verification failure"
                );
            }
        }
    }
}

#[test]
fn offline_easy_mode_detects_agents_and_reports_the_installed_frontend() {
    let root = fixture();
    std::fs::create_dir_all(root.join("home")).unwrap();
    // Record the CLI boundary. The CLI's installer_cli_invocations_parse test
    // separately submits the actual installer calls to Clap.
    let recorder = r#"#!/bin/sh
printf '%s\n' "$*" >> "$RCH_TEST_ROOT/cli-calls"
case "$*" in
    "--version") echo "rch 2.1.44" ;;
    "--color never config get general.role") echo worker ;;
    "agents list") echo "Detected AI Coding Agents"; echo "Cursor detected" ;;
    *) echo "unrecognized subcommand: $*" >&2; exit 2 ;;
esac
"#;
    let version = r#"#!/bin/sh
test "$*" = --version || exit 2
echo "${0##*/} 2.1.44"
"#;
    build_tar_gz(
        &root.join("offline.tar.gz"),
        &[
            ("rch", recorder),
            ("rch-hook", version),
            ("rchd", version),
            ("rch-wkr", version),
        ],
    );
    let output = installer(
        &root,
        r#"
export VERSION=2.1.44 RCH_NO_RC=1 RCH_NO_HOOK=1 SHELL=/bin/unknown
export RCH_SOCKET_PATH="$RCH_TEST_ROOT/daemon.sock"
source "$1"
LOCK_FILE="$RCH_TEST_ROOT/install.lock"
main --offline "$RCH_TEST_ROOT/offline.tar.gz" --easy-mode --skip-daemon --skip-skill --no-gum --yes
trap - EXIT
"#,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let installed = ["rch", "rch-hook", "rchd", "rch-wkr"]
        .into_iter()
        .filter(|name| root.join("installed").join(name).is_file())
        .collect::<Vec<_>>();
    let detected = stdout.contains("Cursor detected");
    let log = serde_json::json!({
        "test": "offline_easy_mode", "installed": installed,
        "detected_agents": if detected { vec!["Cursor"] } else { vec![] },
        "exit": output.status.code(), "stderr": stderr,
    });
    std::fs::write(root.join("install.jsonl"), format!("{log}\n")).unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(installed.len(), 4);
    assert!(
        detected && stdout.contains("rch-hook (hook frontend)"),
        "{stdout}"
    );
    assert!(!stdout.contains("unrecognized subcommand"), "{stdout}");
    assert!(!stderr.contains("unrecognized subcommand"), "{stderr}");
    let calls = std::fs::read_to_string(root.join("cli-calls")).unwrap();
    assert!(calls.lines().any(|call| call == "agents list"));
    assert!(!calls.contains("daemon ") && !calls.contains("fleet "));
}

#[test]
fn offline_with_rabs_supports_combined_and_companion_split_archives() {
    let mock_rabs_install = r#"#!/bin/sh
if [ "$*" = --version ]; then echo "rabs-install 2.1.43"; exit 0; fi
printf '%s\n' "$@" > "$RCH_TEST_ROOT/offline-rabs-argv.txt"
exit 0
"#;
    for mode in ["combined", "companion_split"] {
        let root = fixture();
        std::fs::create_dir_all(root.join("installed")).unwrap();
        let core_tar = root.join("rch-v2.1.43-x86_64-unknown-linux-gnu.tar.gz");
        let rabs_tar = root.join("rabs-v2.1.43-x86_64-unknown-linux-gnu.tar.gz");

        if mode == "combined" {
            build_tar_gz(
                &core_tar,
                &[
                    ("rch", RELEASE_VERSION_PROBE),
                    ("rch-hook", RELEASE_VERSION_PROBE),
                    ("rchd", RELEASE_VERSION_PROBE),
                    ("rch-wkr", RELEASE_VERSION_PROBE),
                    ("rabs-install", mock_rabs_install),
                ],
            );
        } else {
            build_tar_gz(
                &core_tar,
                &[
                    ("rch", RELEASE_VERSION_PROBE),
                    ("rch-hook", RELEASE_VERSION_PROBE),
                    ("rchd", RELEASE_VERSION_PROBE),
                    ("rch-wkr", RELEASE_VERSION_PROBE),
                ],
            );
            build_tar_gz(
                &rabs_tar,
                &[
                    ("rabs-install", mock_rabs_install),
                    ("rabsd", "#!/bin/sh\necho rabsd\n"),
                ],
            );
        }

        let script = format!(
            r#"
source "$1"
MODE=local
USE_GUM=false
WITH_RABS=true
install_from_tarball "{}"
"#,
            core_tar.display()
        );
        let output = installer(&root, &script);
        assert!(
            output.status.success(),
            "offline {mode} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let argv = std::fs::read_to_string(root.join("offline-rabs-argv.txt")).unwrap();
        let expected_archive = if mode == "combined" {
            core_tar.to_string_lossy().into_owned()
        } else {
            rabs_tar.to_string_lossy().into_owned()
        };
        assert!(
            argv.contains(&expected_archive),
            "{mode}: expected {expected_archive} in {argv}"
        );
    }
}

#[test]
fn uninstall_removes_xdg_runtime_cache_and_explicit_sockets() {
    let root = fixture();
    let runtime_dir = root.join("xdg-runtime");
    let cache_dir = root.join("xdg-cache");
    let explicit_sock = root.join("custom/custom-rch.sock");
    let installed = root.join("installed");

    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(cache_dir.join("rch")).unwrap();
    std::fs::create_dir_all(explicit_sock.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&installed).unwrap();

    let runtime_sock = runtime_dir.join("rch.sock");
    let cache_sock = cache_dir.join("rch/rch.sock");
    let unrelated = runtime_dir.join("other.sock");

    std::fs::write(&runtime_sock, "sock").unwrap();
    std::fs::write(&cache_sock, "sock").unwrap();
    std::fs::write(&explicit_sock, "sock").unwrap();
    std::fs::write(&unrelated, "keep").unwrap();
    for bin in ["rch", "rch-hook", "rchd", "rch-wkr"] {
        executable(&installed.join(bin), "#!/bin/sh\nexit 0\n");
    }

    let script = format!(
        r#"
export XDG_RUNTIME_DIR="{}"
export XDG_CACHE_HOME="{}"
export RCH_SOCKET_PATH="{}"
source "$1"
systemctl() {{ return 0; }}
resolve_uninstall_socket_paths > "$RCH_TEST_ROOT/resolved-sockets.txt"
uninstall
"#,
        runtime_dir.display(),
        cache_dir.display(),
        explicit_sock.display()
    );
    let output = installer(&root, &script);
    assert!(
        output.status.success(),
        "uninstall failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let resolved = std::fs::read_to_string(root.join("resolved-sockets.txt")).unwrap();
    let lines: Vec<&str> = resolved.lines().collect();
    assert!(
        lines.contains(&explicit_sock.to_str().unwrap()),
        "{lines:?}"
    );
    assert!(lines.contains(&runtime_sock.to_str().unwrap()), "{lines:?}");
    assert!(lines.contains(&cache_sock.to_str().unwrap()), "{lines:?}");
    assert!(lines.contains(&"/tmp/rch.sock"), "{lines:?}");

    assert!(
        !runtime_sock.exists(),
        "XDG_RUNTIME_DIR/rch.sock must be removed"
    );
    assert!(
        !cache_sock.exists(),
        "XDG_CACHE_HOME/rch/rch.sock must be removed"
    );
    assert!(!explicit_sock.exists(), "RCH_SOCKET_PATH must be removed");
    assert!(unrelated.exists(), "unrelated socket must not be removed");
    for bin in ["rch", "rch-hook", "rchd", "rch-wkr"] {
        assert!(!installed.join(bin).exists(), "{bin} must be removed");
    }
}

#[test]
fn rch_hook_dep_cone_excludes_heavy_runtime_and_ui_crates() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // Use `cargo tree -p rch-hook` so feature resolution matches the isolated
    // `-p rch-hook` build used by DSR (`packaging/dsr-split-profile.toml` and
    // `[profile.hook-release]`) instead of workspace-unified features from `rch`.
    let output = Command::new("cargo")
        .args([
            "tree", "-p", "rch-hook", "--edges", "normal", "--prefix", "none", "--format", "{p}",
            "--locked",
        ])
        .current_dir(repo_root)
        .output()
        .expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let normal_crate_names: std::collections::BTreeSet<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        normal_crate_names.contains("rch-hook") && normal_crate_names.contains("rch-common"),
        "unexpected cargo tree output: {normal_crate_names:?}"
    );

    let forbidden = [
        "tokio",
        "openssh",
        "ftui",
        "rich_rust",
        "schemars",
        "object",
        "flate2",
        "serde_yaml_ng",
        "tracing-subscriber",
        "tracing-appender",
        "tempfile",
        "miette",
        "chrono",
        "rand",
        "regex",
        "regex-automata",
        "regex-syntax",
        "aho-corasick",
    ];
    let present: Vec<&str> = forbidden
        .into_iter()
        .filter(|crate_name| normal_crate_names.contains(*crate_name))
        .collect();
    assert!(
        present.is_empty(),
        "rch-hook normal dependency cone must exclude heavy runtime/UI/schema crates, found: {present:?}"
    );
}
