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
            assert_eq!(options(call, "--profile"), ["wrapper-release"]);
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
fn source_install_requires_the_frontend_from_the_current_wrapper_profile() {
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
            executable(
                &target.join("wrapper-release/rch-hook"),
                "#!/bin/sh\nexit 0\n",
            );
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
fn dsr_recipe_packages_four_current_binaries_and_rejects_invalid_frontends() {
    use std::io::Read;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("packaging/dsr-split-profile.toml");
    let recipe: toml::Value = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let build = recipe["profiles"]["wrapper_release"]["build_command"]
        .as_str()
        .unwrap();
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
    for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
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
    }
    let package = recipe["packaging"]["package_command"].as_str().unwrap();
    let triple = "x86_64-unknown-linux-gnu";
    let payloads = [
        ("wrapper-release", "rch", "current CLI"),
        ("wrapper-release", "rch-hook", "current frontend"),
        ("daemon-release", "rchd", "current daemon"),
        ("daemon-release", "rch-wkr", "current worker"),
    ];
    for case in ["missing", "empty", "nonexecutable", "symlink", "complete"] {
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
        let frontend = target.join("wrapper-release/rch-hook");
        match case {
            "empty" => executable(&frontend, ""),
            "nonexecutable" => {
                executable(&frontend, "current frontend");
                std::fs::set_permissions(&frontend, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            }
            "symlink" => std::os::unix::fs::symlink(stale, &frontend).unwrap(),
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
