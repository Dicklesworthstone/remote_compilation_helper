//! Native CLI boundary checks and an explicit controlled-host Cargo/cache test.
//! The ignored tests run the production namespace, wrapper, coordinator, CAS,
//! compiler and sampling policy. It never injects a cache row or substitutes a
//! fake namespace probe. Run it with `RABS_CANONICAL_TEST_WRAPPER=/abs/rabs-wrap`
//! on a Linux host permitting bubblewrap's full canonical namespace.
//! The remote test additionally needs matching `RABS_TEST_WORKER_BIN=/abs/rabs-wkr`
//! and OpenSSL; it creates real mutual TLS credentials and a loopback worker.
//! `RABS_CANONICAL_TEST_DAEMON` explicitly selects an already built daemon;
//! otherwise Cargo's companion is used. The invoking runner must bind selected
//! tools to their source and hashes; the harness profile is reported separately.
//! Frontend cache tests also need sibling `rabs-cargo` and `cargo-rabs` binaries,
//! or explicit `RABS_CANONICAL_TEST_CARGO` and
//! `RABS_CANONICAL_TEST_CARGO_SUBCOMMAND` paths from the same revision.
#![cfg(target_os = "linux")]

use rabs_asupersync::process_groups::ManagedProcessGroup;
use rabs_asupersync::region_tree::Attribution;
use rabs_asupersync::stream_drain::DrainLimits;
use rabs_asupersync::termination::{TerminationPolicy, graceful_shutdown};
use rabs_asupersync::worker_transport::TlsFiles;
use rabs_sandbox::canonical_namespace::HostIsolationSupport;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn selected_daemon(explicit: Option<PathBuf>) -> PathBuf {
    let binary = explicit.unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_rabsd")));
    assert!(
        binary.is_absolute(),
        "canonical test daemon must be absolute"
    );
    let metadata = fs::metadata(&binary).expect("canonical test daemon must exist");
    assert!(
        metadata.is_file() && metadata.mode() & 0o111 != 0,
        "canonical test daemon must be an executable file"
    );
    binary
}

fn daemon_binary() -> PathBuf {
    selected_daemon(std::env::var_os("RABS_CANONICAL_TEST_DAEMON").map(PathBuf::from))
}

#[test]
fn canonical_daemon_selection_is_explicit_and_refuses_unusable_paths() {
    assert_eq!(
        selected_daemon(None),
        PathBuf::from(env!("CARGO_BIN_EXE_rabsd"))
    );
    let executable = std::env::current_exe().unwrap();
    assert_eq!(selected_daemon(Some(executable.clone())), executable);
    let directory = tempfile::tempdir().unwrap();
    for path in [
        PathBuf::from("relative-daemon"),
        directory.path().to_owned(),
    ] {
        assert!(std::panic::catch_unwind(|| selected_daemon(Some(path))).is_err());
    }
}

#[test]
fn canonical_cli_errors_keep_their_exit_codes_when_stderr_is_blocked() {
    // Real CLI entry points, no namespace or worker fixture. Exercise
    // the final error reporter after profile/config/usage failures. A full
    // caller pipe must not turn any of those terminal errors into a hang.
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config, "[rabs]\n").unwrap();
    let missing = root.path().join("missing-profile.json");
    let binary = daemon_binary();
    for mode in [
        "--canonical-compile-local",
        "--canonical-compile-service",
        "--canonical-compile-remote",
        "--canonical-compile-remote-service",
    ] {
        for failure in ["profile", "config", "usage"] {
            let mut command = Command::new(&binary);
            command
                .arg(mode)
                .env("RABS_CONFIG", &config)
                .env("RABS_RELEASE_AUTHORIZATION", "advisory")
                .env("RABS_LIVE_DEPENDENCY", "false")
                .env("RABS_PREPARED_CONCURRENCY", "1")
                .env(
                    "RABS_BUILD_ID",
                    if failure == "config" {
                        ""
                    } else {
                        "diagnostic-test"
                    },
                )
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            if failure != "usage" {
                command.arg(&missing);
            }
            let (_reader, writer) = rustix::pipe::pipe_with(
                rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
            )
            .unwrap();
            let bytes = [0x5a; 4096];
            loop {
                match rustix::io::write(&writer, &bytes) {
                    Ok(count) => assert!(count > 0),
                    Err(rustix::io::Errno::AGAIN) => break,
                    result => panic!("unexpected caller-pipe fill: {result:?}"),
                }
            }
            let flags = rustix::fs::fcntl_getfl(&writer).unwrap();
            rustix::fs::fcntl_setfl(&writer, flags & !rustix::fs::OFlags::NONBLOCK).unwrap();
            command.stderr(Stdio::from(writer));
            let process =
                ManagedProcessGroup::spawn_command(command, Attribution::default()).unwrap();
            let start = Instant::now();
            let mut timed_out = false;
            let output = process
                .wait_with_bounded_drain_budget(
                    &DrainLimits::new(root.path().join("unused-drain")),
                    0,
                    || {
                        timed_out |= start.elapsed() >= Duration::from_secs(5);
                        timed_out
                    },
                )
                .unwrap();
            assert!(
                !timed_out,
                "{mode} {failure}: final error blocked on stderr"
            );
            assert_eq!(output.residual_group_members, 0);
            assert_eq!(
                output.status.code(),
                Some(if failure == "profile" { 1 } else { 2 }),
                "{mode} {failure}: the original CLI error code must survive",
            );
        }
    }
    let output = Command::new(binary)
        .args(["--canonical-compile-local"])
        .arg(&missing)
        .env("RABS_CONFIG", config)
        .env("RABS_RELEASE_AUTHORIZATION", "advisory")
        .env("RABS_LIVE_DEPENDENCY", "false")
        .env("RABS_PREPARED_CONCURRENCY", "1")
        .env("RABS_BUILD_ID", "diagnostic-test")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("rabsd canonical compilation: "),
        "an available stderr still receives the ordinary error message",
    );
}

fn write(root: &Path, relative: &str, bytes: impl AsRef<[u8]>) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn vendor(root: &Path, name: &str, files: BTreeMap<&str, &str>) -> String {
    let mut checksums = serde_json::Map::new();
    for (path, bytes) in files {
        write(root, &format!("vendor/{name}/{path}"), bytes);
        checksums.insert(path.to_owned(), json!(sha(bytes.as_bytes())));
    }
    // Synthetic directory-source metadata, not registry authenticity evidence.
    let package = sha(format!("canonical local fixture {name}").as_bytes());
    write(
        root,
        &format!("vendor/{name}/.cargo-checksum.json"),
        serde_json::to_vec(&json!({"package":package,"files":checksums})).unwrap(),
    );
    package
}

fn source(root: &Path, value: u32) {
    source_with_generated(root, value, false);
}

fn source_with_generated(root: &Path, value: u32, generated: bool) {
    write(
        root,
        "Cargo.toml",
        "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncanonical_dep='=1.0.0'\noptional_build={path='optional-build',optional=true}\n[dev-dependencies]\ndev_macro={path='dev-macro'}\n",
    );
    write(
        root,
        "src/lib.rs",
        "pub fn answer()->u32 { canonical_dep::answer() }\n",
    );
    write(
        root,
        "src/main.rs",
        "fn main() { println!(\"{}\", canonical_app::answer()); }\n",
    );
    write(
        root,
        ".cargo/config.toml",
        "[source.crates-io]\nreplace-with='vendored-sources'\n[source.vendored-sources]\ndirectory='vendor'\n",
    );
    write(
        root,
        "optional-build/Cargo.toml",
        "[package]\nname='optional_build'\nversion='1.0.0'\nedition='2021'\n",
    );
    write(root, "optional-build/src/lib.rs", "pub fn unused() {}\n");
    write(
        root,
        "optional-build/build.rs",
        "fn main() { panic!(\"inactive build script must never execute\"); }\n",
    );
    write(
        root,
        "dev-macro/Cargo.toml",
        "[package]\nname='dev_macro'\nversion='1.0.0'\nedition='2021'\n[lib]\nproc-macro=true\n",
    );
    write(root, "dev-macro/src/lib.rs", "extern crate proc_macro;\n");
    let leaf_source = if generated {
        "const _: &str = env!(\"CANONICAL_BUILD_MARKER\");\ninclude!(concat!(env!(\"OUT_DIR\"), \"/value.rs\"));\n".to_owned()
    } else {
        format!("pub const fn answer()->u32 {{ {value} }}\n")
    };
    let mut leaf_files = BTreeMap::from([
        (
            "Cargo.toml",
            "[package]\nname='canonical_leaf'\nversion='1.0.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", leaf_source.as_str()),
    ]);
    if generated {
        // Only Cargo's build script can read this workspace input. The remote
        // compiler receives the resulting OUT_DIR tree, not the outer workspace.
        // Editing this input leaves every vendored package byte unchanged.
        write(root, "generated-value.txt", value.to_string());
        leaf_files.insert(
            "build.rs",
            r#"fn main() {
    let value = std::fs::read_to_string("../../generated-value.txt").unwrap();
    let value: u32 = value.trim().parse().unwrap();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("value.rs"), format!("pub const fn answer()->u32 {{ {value} }}\n")).unwrap();
    println!("cargo::rerun-if-changed=../../generated-value.txt");
    println!("cargo::rustc-env=CANONICAL_BUILD_MARKER=generated");
}
"#,
        );
    }
    let leaf = vendor(root, "canonical_leaf", leaf_files);
    let dep = vendor(
        root,
        "canonical_dep",
        BTreeMap::from([
            (
                "Cargo.toml",
                "[package]\nname='canonical_dep'\nversion='1.0.0'\nedition='2021'\n[dependencies]\ncanonical_leaf='=1.0.0'\n",
            ),
            (
                "src/lib.rs",
                "pub const fn answer()->u32 { canonical_leaf::answer()+2 }\n",
            ),
        ]),
    );
    write(
        root,
        "Cargo.lock",
        format!(
            "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\ndependencies=['canonical_dep','dev_macro','optional_build']\n\n[[package]]\nname='canonical_dep'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{dep}'\ndependencies=['canonical_leaf']\n\n[[package]]\nname='canonical_leaf'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{leaf}'\n\n[[package]]\nname='dev_macro'\nversion='1.0.0'\n\n[[package]]\nname='optional_build'\nversion='1.0.0'\n"
        ),
    );
}

fn generated_dependency(root: &Path) {
    write(root, "generated-value.txt", "2\n");
    vendor(
        root,
        "canonical_dep",
        BTreeMap::from([
            (
                "Cargo.toml",
                "[package]\nname='canonical_dep'\nversion='1.0.0'\nedition='2021'\n[dependencies]\ncanonical_leaf='=1.0.0'\n",
            ),
            (
                "build.rs",
                r#"fn main() {
    let package = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let input = package.parent().unwrap().parent().unwrap().join("generated-value.txt");
    let value: u32 = std::fs::read_to_string(&input).unwrap().trim().parse().unwrap();
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(output.join("generated.rs"), format!("const GENERATED_OFFSET: u32 = {value};\n")).unwrap();
    println!("cargo:rerun-if-changed={}", input.display());
}
"#,
            ),
            (
                "src/lib.rs",
                "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\npub const fn answer()->u32 { canonical_leaf::answer()+GENERATED_OFFSET }\n",
            ),
        ]),
    );
}

fn generated_native_dependency(root: &Path, leaf: bool) {
    // Keep generator intermediates in private TMPDIR: changing the workspace
    // value changes only the archive in the compiler's retained OUT_DIR, not
    // its Rust source, generated Rust, native search path or Cargo directives.
    write(
        root,
        "generated-value.txt",
        if leaf { "40\n" } else { "2\n" },
    );
    write(root, "generated-empty-name.txt", "before\n");
    vendor(
        root,
        if leaf {
            "canonical_leaf"
        } else {
            "canonical_dep"
        },
        BTreeMap::from([
            (
                "Cargo.toml",
                if leaf {
                    "[package]\nname='canonical_leaf'\nversion='1.0.0'\nedition='2021'\n"
                } else {
                    "[package]\nname='canonical_dep'\nversion='1.0.0'\nedition='2021'\n[dependencies]\ncanonical_leaf='=1.0.0'\n"
                },
            ),
            (
                "build.rs",
                r#"fn main() {
    let package = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let input = package.parent().unwrap().parent().unwrap().join("generated-value.txt");
    let value: u32 = std::fs::read_to_string(&input).unwrap().trim().parse().unwrap();
    let directory_input = package.parent().unwrap().parent().unwrap().join("generated-empty-name.txt");
    let directory_name = std::fs::read_to_string(&directory_input).unwrap();
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("native");
    let scratch = std::env::temp_dir().join("canonical-dependency-native-inputs");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::create_dir_all(output.join("empty").join(directory_name.trim())).unwrap();
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(scratch.join("answer.c"), format!("unsigned int rabs_native_answer(void) {{ return {value}; }}\n")).unwrap();
    assert!(std::process::Command::new("/usr/bin/cc")
        .args(["-c", "-fPIC", "-o"])
        .arg(scratch.join("answer.o")).arg(scratch.join("answer.c"))
        .status().unwrap().success());
    assert!(std::process::Command::new("/usr/bin/ar")
        .arg("crsD").arg(output.join("librabs_answer.a")).arg(scratch.join("answer.o"))
        .status().unwrap().success());
    println!("cargo:rerun-if-changed={}", input.display());
    println!("cargo:rerun-if-changed={}", directory_input.display());
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=rabs_answer");
}
"#,
            ),
            (
                "src/lib.rs",
                if leaf {
                    "extern \"C\" { fn rabs_native_answer() -> u32; }\npub fn answer()->u32 { unsafe { rabs_native_answer() } }\n"
                } else {
                    "extern \"C\" { fn rabs_native_answer() -> u32; }\npub fn answer()->u32 { canonical_leaf::answer() + unsafe { rabs_native_answer() } }\n"
                },
            ),
        ]),
    );
    if leaf {
        // Cargo propagates the leaf's native search path through this middle
        // dependency. It has neither a build script nor an OUT_DIR of its own,
        // so successful worker execution requires the foreign generated root.
        vendor(
            root,
            "canonical_dep",
            BTreeMap::from([
                (
                    "Cargo.toml",
                    "[package]\nname='canonical_dep'\nversion='1.0.0'\nedition='2021'\n[dependencies]\ncanonical_leaf='=1.0.0'\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn answer()->u32 { canonical_leaf::answer()+2 }\n",
                ),
            ]),
        );
    }
}

fn generated_native_workspace(root: &Path, leaf: bool) {
    workspace_execution_feature(root);
    if leaf {
        write(
            root,
            "Cargo.toml",
            "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\n[features]\nremote_workspace=[]\n",
        );
        write(
            root,
            "Cargo.lock",
            "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\n",
        );
    }
    write(root, "workspace-native-value.txt", "1\n");
    write(root, "workspace-native-kind.txt", "static\n");
    write(root, "workspace-native-env.txt", "native binding one\n");
    write(
        root,
        "workspace-native-note.txt",
        "original native stdout\n",
    );
    write(root, "workspace-native-directory.txt", "before\n");
    write(
        root,
        "build.rs",
        r##"fn main() {
    let package = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let input = package.join("workspace-native-value.txt");
    let value: u32 = std::fs::read_to_string(&input).unwrap().trim().parse().unwrap();
    let kind_input = package.join("workspace-native-kind.txt");
    let kind = std::fs::read_to_string(&kind_input).unwrap();
    let env_input = package.join("workspace-native-env.txt");
    let binding = std::fs::read_to_string(&env_input).unwrap();
    let note_input = package.join("workspace-native-note.txt");
    let note = std::fs::read_to_string(&note_input).unwrap();
    let directory_input = package.join("workspace-native-directory.txt");
    let directory = std::fs::read_to_string(&directory_input).unwrap();
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("native");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::create_dir_all(output.join("empty").join(directory.trim())).unwrap();
    std::fs::write(output.join("value.h"), format!("#define RABS_NATIVE_VALUE {value}\n")).unwrap();
    std::fs::write(output.join("answer.c"), "#include \"value.h\"\nunsigned int rabs_workspace_native_answer(void) { return RABS_NATIVE_VALUE; }\n").unwrap();
    assert!(std::process::Command::new("/usr/bin/cc")
        .args(["-c", "-fPIC", "-o"])
        .arg(output.join("answer.o")).arg(output.join("answer.c"))
        .status().unwrap().success());
    assert!(std::process::Command::new("/usr/bin/ar")
        .arg("crsD").arg(output.join("librabs_workspace_answer.a")).arg(output.join("answer.o"))
        .status().unwrap().success());
    println!("cargo:rerun-if-changed={}", input.display());
    println!("cargo:rerun-if-changed={}", kind_input.display());
    println!("cargo:rerun-if-changed={}", env_input.display());
    println!("cargo:rerun-if-changed={}", note_input.display());
    println!("cargo:rerun-if-changed={}", directory_input.display());
    println!("cargo:rustc-link-search=native={}", output.display());
    if kind.trim() != "search-only" {
        println!("cargo:rustc-link-lib={}=rabs_workspace_answer", kind.trim());
    }
    println!("cargo:rustc-env=WORKSPACE_NATIVE_EXPECTED={}", 42 + value);
    println!("cargo:rustc-env=WORKSPACE_NATIVE_BINDING={}", binding.trim());
    println!("cargo:warning=RABS_NATIVE_WORKSPACE_BUILD_SCRIPT_RAN");
    println!("cargo:warning={}", note.trim());
}
"##,
    );
    write(
        root,
        "src/lib.rs",
        format!(
            "#[cfg(not(feature=\"remote_workspace\"))]\ncompile_error!(\"selected workspace feature was lost\");\nconst _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\npub const WORKSPACE_TEXT: &str = include_str!(\"../workspace-readme.txt\");\npub const NATIVE_BINDING: &str = env!(\"WORKSPACE_NATIVE_BINDING\");\nextern \"C\" {{ fn rabs_workspace_native_answer() -> u32; }}\npub fn answer()->u32 {{ {} + unsafe {{ rabs_workspace_native_answer() }} }}\nfn retained_dag_warning() {{}}\n",
            if leaf {
                "42"
            } else {
                "canonical_dep::answer()"
            },
        ),
    );
    // FFI cannot be checked in a const expression. Execute the delivered
    // binary and compare against both Cargo's generated expectation and the
    // test's independent expected value after each real worker completion.
    write(
        root,
        "src/main.rs",
        "fn main() { let answer = canonical_app::answer(); assert_eq!(answer, env!(\"WORKSPACE_NATIVE_EXPECTED\").parse::<u32>().unwrap()); println!(\"{answer}\"); }\n",
    );
}

fn run(root: &Path, number: u32, profile: &Value) -> (i32, Vec<Value>, String) {
    run_with_environment(root, number, profile, &[])
}

fn run_with_environment(
    root: &Path,
    number: u32,
    profile: &Value,
    environment: &[(String, String)],
) -> (i32, Vec<Value>, String) {
    run_with_stdin(root, number, profile, environment, Stdio::null())
}

fn run_with_input(
    root: &Path,
    number: u32,
    profile: &Value,
    environment: &[(String, String)],
    input: &[u8],
) -> (i32, Vec<Value>, String) {
    // Keep this fixture write below PIPE_BUF so it cannot block before the
    // child starts. EOF follows the exact input bytes through the real pipe.
    assert!(input.len() <= 4096);
    let (reader, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    fs::File::from(writer).write_all(input).unwrap();
    run_with_stdin(root, number, profile, environment, Stdio::from(reader))
}

fn run_with_stdin(
    root: &Path,
    number: u32,
    profile: &Value,
    environment: &[(String, String)],
    stdin: Stdio,
) -> (i32, Vec<Value>, String) {
    let mut command = Command::new(daemon_binary());
    command.arg("--canonical-compile-local");
    run_with_command(root, number, profile, environment, stdin, command)
}

fn run_with_command(
    root: &Path,
    number: u32,
    profile: &Value,
    environment: &[(String, String)],
    stdin: Stdio,
    mut command: Command,
) -> (i32, Vec<Value>, String) {
    let path = root.join(format!("profile-{number}.json"));
    fs::write(&path, serde_json::to_vec(profile).unwrap()).unwrap();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RABS_CONFIG", root.join("config.toml"))
        .env("RABS_SPRT_SAMPLING", "0")
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .arg(path)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // No ambient compiler, wrapper, loader flags or daemon socket survives.
    // The production driver independently enforces the same environment split.
    let started = Instant::now();
    let process = ManagedProcessGroup::spawn_command(command, Attribution::default()).unwrap();
    let output = process
        .wait_with_bounded_drain_budget(
            &DrainLimits::new(root.join(format!("drain-{number}"))),
            64 * 1024 * 1024,
            || started.elapsed() > Duration::from_secs(600),
        )
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(600),
        "canonical compilation timed out (residual_group_members={}):\nstdout:\n{}\nstderr:\n{}",
        output.residual_group_members,
        {
            // Diagnose only the failed predicate. Keep the original deadline
            // and drain limits, and never replace a timeout with a read error.
            let mut bytes = Vec::new();
            match output
                .stdout
                .reader()
                .and_then(|reader| reader.take(64 * 1024).read_to_end(&mut bytes))
            {
                Ok(_) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(error) => format!("unavailable: {error}"),
            }
        },
        {
            let mut bytes = Vec::new();
            match output
                .stderr
                .reader()
                .and_then(|reader| reader.take(64 * 1024).read_to_end(&mut bytes))
            {
                Ok(_) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(error) => format!("unavailable: {error}"),
            }
        }
    );
    assert_eq!(output.residual_group_members, 0);
    let mut stderr = String::new();
    output
        .stderr
        .reader()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let mut stdout = String::new();
    output
        .stdout
        .reader()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let events = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    (
        output.status.code().unwrap_or(-1),
        events,
        format!("stdout:\n{stdout}\nstderr:\n{stderr}"),
    )
}

#[test]
fn cli_rejects_profile_environment_that_replaces_driver_control() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("config.toml"), "[rabs]\n").unwrap();
    let profile = json!({"version":"canonical-compile-local-v1", "source_root":"/source",
        "toolchain_root":"/toolchain", "state_root":"/state", "operation_root":"/operations",
        "wrapper":"/rabs-wrap", "env":{"RABS_SOCKET_PATH":"/ordinary-daemon.sock"}});
    let (code, _, output) = run(root.path(), 0, &profile);
    assert_eq!(code, 2, "{output}");
    assert!(
        output.contains("canonical env cannot replace worker, compiler or preparation controls"),
        "{output}"
    );
    assert!(!output.contains("canonical-compilation-started"));
}

#[test]
fn cli_refuses_inherited_terminal_input_before_touching_profile_roots() {
    use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt};

    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("config.toml"), "[rabs]\n").unwrap();
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let terminal = openpt(flags).unwrap();
    unlockpt(&terminal).unwrap();
    for (number, command, selection, stdin_policy, refused) in [
        (0, "run", json!({"run_args":["--no-run"]}), None, true),
        (1, "bench", json!({"test_args":["--no-run"]}), None, true),
        (2, "bench", json!({"no_run":true}), None, false),
        (3, "run", json!({}), Some("closed"), false),
        (4, "bench", json!({}), Some("closed"), false),
        (5, "run", json!({}), Some("inherit"), true),
        (6, "bench", json!({}), Some("inherit"), true),
        (7, "test", json!({}), None, false),
        (
            8,
            "test",
            json!({"test_args":["--no-run"]}),
            Some("inherit"),
            true,
        ),
        (9, "test", json!({}), Some("closed"), false),
    ] {
        // None of these paths exists. A terminal refusal must happen before
        // source validation/capture, namespace probes, or operation allocation.
        let mut profile = json!({"version":"canonical-compile-local-v1", "command":command,
            "source_root":root.path().join("missing-source"),
            "toolchain_root":root.path().join("missing-toolchain"),
            "state_root":root.path().join("missing-state"),
            "operation_root":root.path().join("missing-operations"),
            "wrapper":root.path().join("missing-wrapper"), "selection":selection});
        if let Some(stdin_policy) = stdin_policy {
            profile["stdin"] = json!(stdin_policy);
        }
        let stdin = fs::File::from(ioctl_tiocgptpeer(&terminal, flags).unwrap());
        assert!(stdin.is_terminal(), "the fixture must use an actual PTY");
        let (code, events, output) =
            run_with_stdin(root.path(), number, &profile, &[], Stdio::from(stdin));
        assert_eq!(code, if refused { 2 } else { 1 }, "{output}");
        assert_eq!(
            output.contains("canonical run/test/bench requires nonterminal stdin"),
            refused,
            "{output}"
        );
        if refused {
            assert!(output.contains("/dev/null"), "{output}");
            assert!(output.contains("delivered build"), "{output}");
        } else {
            assert!(output.contains("No such file or directory"), "{output}");
        }
        assert!(events.is_empty(), "{output}");
        assert!(
            !output.contains("canonical-compilation-started"),
            "{output}"
        );
        for path in ["missing-source", "missing-state", "missing-operations"] {
            assert!(!root.path().join(path).exists(), "{output}");
        }

        // The same executing profiles accept an actual pipe and reach normal
        // source validation. Full Cargo execution checks the byte stream below.
        let (code, _, output) =
            run_with_input(root.path(), number + 10, &profile, &[], b"piped input\n");
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("No such file or directory"), "{output}");
        assert!(!output.contains("requires nonterminal stdin"), "{output}");
    }
}

fn decisions(events: &[Value], decision: &str) -> BTreeMap<String, String> {
    events
        .iter()
        .filter(|event| event["kind"] == "rabsd-live-dependency" && event["decision"] == decision)
        .filter_map(|event| {
            Some((
                event["crate"].as_str()?.to_owned(),
                event["key"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

fn native_fixture() -> (tempfile::TempDir, Value) {
    let support = HostIsolationSupport::probe();
    assert!(
        support.missing_for_canonical().is_empty(),
        "measured host support: {support:?}"
    );
    let wrapper = fs::canonicalize(
        std::env::var_os("RABS_CANONICAL_TEST_WRAPPER")
            .expect("set RABS_CANONICAL_TEST_WRAPPER to the freshly built native rabs-wrap"),
    )
    .unwrap();
    let cargo =
        fs::canonicalize(std::env::var_os("CARGO").expect("Cargo test runner executable")).unwrap();
    let toolchain = cargo.parent().and_then(Path::parent).unwrap();
    assert!(
        toolchain.join("bin/rustc").is_file(),
        "a complete native toolchain is required"
    );
    let owner = tempfile::Builder::new()
        .prefix("rabs-canon-")
        .tempdir_in(std::env::temp_dir())
        .unwrap();
    fs::set_permissions(owner.path(), fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["source-a", "source-b", "state", "ops"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(owner.path().join(name))
            .unwrap();
    }
    fs::write(
        owner.path().join("config.toml"),
        "[rabs]\nrelease_authorization='advisory'\n",
    )
    .unwrap();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    source(&first, 40);
    source(&second, 40);
    let profile = json!({"version":"canonical-compile-local-v1", "source_root":first,
        "toolchain_root":toolchain, "state_root":owner.path().join("state"),
        "operation_root":owner.path().join("ops"), "wrapper":wrapper, "vendor":"vendor",
        "jobs":1, "timeout_seconds":300});
    (owner, profile)
}

/// Native service/client processes keep diagnostics in ordinary files so two
/// simultaneous Cargo roots cannot block on an undrained test-harness pipe.
struct SharedServiceChild {
    process: Option<ManagedProcessGroup>,
    stdout: PathBuf,
    stderr: PathBuf,
    drain: PathBuf,
}

impl SharedServiceChild {
    fn spawn(root: &Path, name: &str, mut command: Command) -> Self {
        let stdout = root.join(format!("{name}.stdout"));
        let stderr = root.join(format!("{name}.stderr"));
        command
            .stdin(Stdio::null())
            .stdout(fs::File::create(&stdout).unwrap())
            .stderr(fs::File::create(&stderr).unwrap());
        Self {
            process: Some(
                ManagedProcessGroup::spawn_command(command, Attribution::default()).unwrap(),
            ),
            stdout,
            stderr,
            drain: root.join(format!("{name}-drain")),
        }
    }

    fn diagnostics(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&read_bounded(&self.stdout)),
            String::from_utf8_lossy(&read_bounded(&self.stderr))
        )
    }

    fn events(&self) -> Vec<Value> {
        String::from_utf8(read_bounded(&self.stderr))
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn assert_running(&mut self) {
        assert!(
            self.process
                .as_mut()
                .unwrap()
                .leader_try_wait()
                .unwrap()
                .is_none(),
            "native service/client exited before its owned operation completed: {}",
            self.diagnostics()
        );
    }

    fn finish(mut self, budget: Duration, cancel: bool) -> (i32, Vec<Value>, String) {
        let started = Instant::now();
        let output = self
            .process
            .take()
            .unwrap()
            .wait_with_bounded_drain_budget(&DrainLimits::new(&self.drain), 0, || {
                cancel || started.elapsed() >= budget
            })
            .unwrap();
        assert_eq!(output.residual_group_members, 0);
        assert!(
            cancel || started.elapsed() < budget,
            "native service/client exceeded its budget: {}",
            self.diagnostics()
        );
        (
            output.status.code().unwrap_or(-1),
            self.events(),
            self.diagnostics(),
        )
    }

    fn shutdown(mut self, budget: Duration) -> Result<(), String> {
        let started = Instant::now();
        let final_wait = Duration::from_secs(2).min(budget / 2);
        let receipt = graceful_shutdown(
            self.process.as_mut().unwrap(),
            &TerminationPolicy {
                grace: budget.saturating_sub(final_wait),
                final_wait,
                ..TerminationPolicy::default()
            },
        );
        if receipt.ownership_resolved {
            self.process.take();
        }
        // Output is already drained into ordinary files. Keep the foreground
        // client's fast cancellation policy separate from orderly service
        // shutdown: removing a complete retained SDK can exceed 250ms.
        if receipt.ownership_resolved
            && !receipt.kill_sent
            && receipt
                .leader_exit
                .is_some_and(|exit| exit.exit_code == Some(0) && exit.signal.is_none())
            && started.elapsed() < budget
        {
            Ok(())
        } else {
            Err(format!(
                "native service did not shut down cooperatively within {budget:?}: {receipt:?}\n{}",
                self.diagnostics()
            ))
        }
    }
}

impl Drop for SharedServiceChild {
    fn drop(&mut self) {
        if let Some(process) = self.process.take() {
            let _ =
                process.wait_with_bounded_drain_budget(&DrainLimits::new(&self.drain), 0, || true);
        }
    }
}

#[test]
fn shared_service_shutdown_allows_cleanup_and_rejects_escalation_or_nonzero_exit() {
    let root = tempfile::tempdir().unwrap();
    let spawn = |name: &str, handler: &str| {
        let mut command = Command::new("/bin/sh");
        command.current_dir(root.path()).args([
            "-c",
            &format!(
                "trap '{handler}' TERM; printf ready > {name}.ready; while :; do sleep 0.01; done"
            ),
        ]);
        let mut child = SharedServiceChild::spawn(root.path(), name, command);
        let started = Instant::now();
        while !root.path().join(format!("{name}.ready")).exists() {
            child.assert_running();
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    };

    let legacy = spawn("legacy", "sleep 0.4; printf clean > legacy.clean; exit 0");
    let (code, _, diagnostics) = legacy.finish(Duration::from_secs(3), true);
    assert_eq!(code, -1, "{diagnostics}");
    assert!(!root.path().join("legacy.clean").exists());

    spawn(
        "cooperative",
        "sleep 0.4; printf clean > cooperative.clean; exit 0",
    )
    .shutdown(Duration::from_secs(3))
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("cooperative.clean")).unwrap(),
        b"clean"
    );

    let uncooperative = spawn("ignores-term", "");
    let pgid = uncooperative.process.as_ref().unwrap().pgid();
    let error = uncooperative.shutdown(Duration::from_secs(3)).unwrap_err();
    assert!(error.contains("kill_sent: true"), "{error}");
    assert!(
        rabs_asupersync::process_groups::members_from_proc(pgid)
            .expect("complete census")
            .is_empty()
    );

    let error = spawn("nonzero", "exit 7")
        .shutdown(Duration::from_secs(3))
        .unwrap_err();
    assert!(error.contains("exit_code: Some(7)"), "{error}");
}

fn shared_service_command(root: &Path) -> Command {
    let mut command = Command::new(daemon_binary());
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RABS_CONFIG", root.join("config.toml"))
        .env("RABS_SPRT_SAMPLING", "0");
    command
}

fn shared_service_client(root: &Path, number: u32, profile: &Value) -> SharedServiceChild {
    let path = root.join(format!("shared-profile-{number}.json"));
    fs::write(&path, serde_json::to_vec(profile).unwrap()).unwrap();
    let mut command = shared_service_command(root);
    command.arg("--canonical-compile-local").arg(path);
    SharedServiceChild::spawn(root, &format!("shared-client-{number}"), command)
}

fn shared_service_source(root: &Path, label: &str, value: u32) {
    write(root, "service-label.txt", label);
    write(root, "service-value.txt", value.to_string());
    write(
        root,
        "build.rs",
        r#"fn main() {
    let label = std::fs::read_to_string("service-label.txt").unwrap();
    let value: u32 = std::fs::read_to_string("service-value.txt").unwrap().trim().parse().unwrap();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("shared-service-ready"), label.trim()).unwrap();
    println!("cargo::warning=SERVICE_DIAGNOSTIC_{}_ONLY", label.trim());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
    while !out.join("shared-service-release").is_file() {
        assert!(std::time::Instant::now() < deadline, "shared service fixture was never released");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(out.join("service-value.rs"), format!("const SERVICE_VALUE: u32 = {value};\n")).unwrap();
    println!("cargo::rustc-env=SERVICE_LABEL={}", label.trim());
    println!("cargo::rerun-if-changed=service-label.txt");
    println!("cargo::rerun-if-changed=service-value.txt");
}
"#,
    );
    write(
        root,
        "src/lib.rs",
        "include!(concat!(env!(\"OUT_DIR\"), \"/service-value.rs\"));\npub fn answer()->u32 { canonical_dep::answer()+SERVICE_VALUE }\n",
    );
    write(
        root,
        "src/main.rs",
        "fn main() { println!(\"{}:{}\", env!(\"SERVICE_LABEL\"), canonical_app::answer()); }\n",
    );
}

/// Inspect only active private Cargo targets. Delivered targets and captured
/// toolchains are excluded; Cargo's per-unit directory layout is not guessed.
fn shared_service_markers(operations: &Path, label: &str) -> Vec<PathBuf> {
    let mut pending = Vec::new();
    for entry in fs::read_dir(operations).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("rabs-compile-"))
        {
            for target in ["target", "restored-target"] {
                let path = entry.path().join(target);
                if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                    pending.push(path);
                }
            }
        }
    }
    let mut markers = Vec::new();
    let mut visited = 0;
    while let Some(directory) = pending.pop() {
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => panic!("reading {}: {error}", directory.display()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => panic!("reading {}: {error}", directory.display()),
            };
            visited += 1;
            assert!(visited <= 20_000, "unexpectedly large Cargo fixture target");
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => panic!("reading {}: {error}", entry.path().display()),
            };
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file()
                && entry.file_name() == "shared-service-ready"
                && fs::read(entry.path()).is_ok_and(|bytes| bytes == label.as_bytes())
            {
                markers.push(entry.path());
            }
        }
    }
    markers
}

fn wait_for_shared_service_marker(
    operations: &Path,
    label: &str,
    service: &mut SharedServiceChild,
    client: &mut SharedServiceChild,
) -> PathBuf {
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        service.assert_running();
        client.assert_running();
        let markers = shared_service_markers(operations, label);
        assert!(
            markers.len() <= 1,
            "ambiguous active {label} build: {markers:?}"
        );
        if let Some(marker) = markers.into_iter().next() {
            return marker;
        }
        assert!(
            Instant::now() < deadline,
            "actual Cargo build script never reached its synchronization point: {}\n{}",
            client.diagnostics(),
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Cargo has already compiled this build script, but the script is held at its
/// marker. Its artifact event and progress line must reach the caller while
/// the operation is still running; a driver-start event alone is insufficient.
fn wait_for_shared_service_cargo_output(
    service: &mut SharedServiceChild,
    client: &mut SharedServiceChild,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        service.assert_running();
        client.assert_running();
        let stdout = read_bounded(&client.stdout);
        let stderr = read_bounded(&client.stderr);
        let stdout = String::from_utf8(stdout).unwrap();
        let stderr = String::from_utf8(stderr).unwrap();
        let artifact = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| {
                event["reason"] == "compiler-artifact"
                    && event["target"]["kind"] == json!(["custom-build"])
                    && event["manifest_path"] == "/__rabs/workspace/Cargo.toml"
            });
        if let Some(artifact) = artifact
            && stderr.contains("Compiling canonical_app ")
        {
            assert!(!stdout.contains("\"reason\":\"build-finished\""));
            assert!(!stderr.contains("\"kind\":\"canonical-build-completed\""));
            return artifact;
        }
        assert!(
            Instant::now() < deadline,
            "actual Cargo output was buffered until completion: {}",
            client.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_shared_service_build(
    root: &Path,
    number: u32,
    events: &[Value],
    output: &str,
    expected: &str,
    target_state: &str,
) -> PathBuf {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["private_target_state"], target_state, "{output}");
    let completed = events
        .iter()
        .filter(|event| event["kind"] == "canonical-build-completed")
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 1, "{output}");
    let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
    assert_eq!(target.file_name().unwrap(), "target");
    assert_eq!(target.parent().unwrap().parent().unwrap(), root.join("ops"));
    let executables = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .filter_map(|event| event["executable"].as_str().map(PathBuf::from))
        .collect::<BTreeSet<_>>();
    let binary = executables
        .into_iter()
        .filter(|path| path.file_name().is_some_and(|name| name == "canonical_app"))
        .collect::<Vec<_>>();
    assert_eq!(
        binary.len(),
        1,
        "Cargo must name one actual linked application: {output}"
    );
    let relative = binary[0].strip_prefix("/__rabs/out/cargo").unwrap();
    assert!(
        relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
    );
    let binary = target.join(relative);
    assert_eq!(fs::canonicalize(&binary).unwrap(), binary);
    let mut command = Command::new(&binary);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(root);
    let process = SharedServiceChild::spawn(root, &format!("shared-binary-{number}"), command);
    let stdout = process.stdout.clone();
    let stderr = process.stderr.clone();
    let (code, _, diagnostics) = process.finish(Duration::from_secs(10), false);
    assert_eq!(code, 0, "{diagnostics}");
    assert_eq!(read_bounded(&stdout), expected.as_bytes(), "{diagnostics}");
    assert!(read_bounded(&stderr).is_empty(), "{diagnostics}");
    target
}

fn retained_service_toolchains(state: &Path) -> Vec<(PathBuf, u64, u64)> {
    let mut images = fs::read_dir(state.join("canonical-compile-v1"))
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"retained-toolchain-")
        })
        .map(|entry| {
            assert!(entry.file_type().unwrap().is_dir());
            let tree = entry.path().join("tree");
            let compiler = fs::symlink_metadata(tree.join("bin/rustc")).unwrap();
            assert!(compiler.is_file());
            (tree, compiler.dev(), compiler.ino())
        })
        .collect::<Vec<_>>();
    images.sort();
    images
}

/// Pause only the actual worker process, never substitute its executor or
/// result. Resume before native fixture owners drain, including on assertion
/// failure. The caller verifies this fresh worker has not reached execution.
struct PausedNativeWorker(rustix::process::Pid);

impl PausedNativeWorker {
    fn pause(worker: &NativeWorker) -> Self {
        let pid = worker.process.as_ref().unwrap().pgid();
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
        let paused = Self(pid);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = fs::read_to_string(format!("/proc/{}/status", pid.as_raw_pid())).unwrap();
            if status.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("T")
            }) {
                return paused;
            }
            assert!(Instant::now() < deadline, "native worker did not stop");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for PausedNativeWorker {
    fn drop(&mut self) {
        if rustix::process::kill_process(self.0, rustix::process::Signal::CONT).is_err() {
            // NativeWorker still owns reaping if resumption was refused.
            let _ = rustix::process::kill_process(self.0, rustix::process::Signal::KILL);
        }
    }
}

fn shared_remote_operation(operations: &Path, label: &str) -> PathBuf {
    let owners = fs::read_dir(operations)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.path())
        .filter(|path| {
            fs::read(path.join("bundle/source/shared-flight-label.txt"))
                .is_ok_and(|bytes| bytes == label.as_bytes())
        })
        .collect::<Vec<_>>();
    assert_eq!(owners.len(), 1, "missing unique {label} source owner");
    owners.into_iter().next().unwrap()
}

fn shared_remote_source(root: &Path, label: &str, value: u32) {
    source(root, value);
    write(root, "shared-flight-label.txt", label);
    write(
        root,
        "src/main.rs",
        "fn main() { println!(\"{}:{}\", include_str!(\"../shared-flight-label.txt\"), canonical_app::answer()); }\n",
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real idle TLS heartbeats, fresh Cargo checks and graceful service restart"]
fn canonical_shared_service_keeps_worker_ready_between_real_cargo_requests() {
    exercise_shared_service_with_toolchain_cache(false);
}

#[test]
#[ignore = "requires full Linux isolation, OpenSSL, matching normal RABS binaries and a complete installed SDK; explicitly warms durable compiler inputs before real TLS/Cargo/restart checks"]
fn canonical_shared_service_uses_an_explicitly_prewarmed_sdk() {
    exercise_shared_service_with_toolchain_cache(true);
}

fn exercise_shared_service_with_toolchain_cache(prewarm: bool) {
    fn assert_completed_reconnect(worker: &NativeWorker, request: u64) {
        let events = worker.events();
        let reconnects = events
            .iter()
            .filter(|event| {
                event["kind"] == "worker-reconnect-scheduled"
                    && event["request_high_water"].as_u64() == Some(request)
            })
            .collect::<Vec<_>>();
        let productive = reconnects
            .iter()
            .filter(|event| event["completed_delivery"] == true)
            .collect::<Vec<_>>();
        assert_eq!(
            productive.len(),
            1,
            "one newly accepted result must earn one productive reconnect: {reconnects:?}"
        );
        assert_eq!(productive[0]["delay_ms"], 0, "{reconnects:?}");
        assert!(
            reconnects
                .iter()
                .filter(|event| event["completed_delivery"] != true)
                .all(|event| event["delay_ms"].as_u64().is_some_and(|delay| delay > 0)),
            "an unchanged delivery frontier cannot earn another immediate reconnect: {reconnects:?}"
        );
    }

    fn heartbeat_count(worker: &NativeWorker) -> usize {
        worker
            .events()
            .iter()
            .filter(|event| event["kind"] == "worker-standby-heartbeat")
            .count()
    }

    fn await_heartbeat(
        worker: &mut NativeWorker,
        service: &mut SharedServiceChild,
        previous: usize,
    ) {
        let deadline = Instant::now() + Duration::from_secs(90);
        while heartbeat_count(worker) <= previous {
            service.assert_running();
            assert!(
                worker
                    .process
                    .as_mut()
                    .unwrap()
                    .leader_try_wait()
                    .unwrap()
                    .is_none(),
                "worker exited while idle: {:?}",
                worker.events()
            );
            assert!(
                Instant::now() < deadline,
                "worker never completed a real idle heartbeat: {:?}\n{}",
                worker.events(),
                service.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop_service(service: SharedServiceChild, address: &str) {
        let pid = service.process.as_ref().unwrap().pgid();
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let (code, _, output) = service.finish(Duration::from_secs(30), false);
        assert_eq!(
            code, 0,
            "service did not finish its graceful drain: {output}"
        );
        // A successful normal exit is required above: a forced process kill
        // could also release the port while hiding a stuck listener owner.
        let rebound =
            TcpListener::bind(address).expect("standby listener survived service shutdown");
        drop(rebound);
    }

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("standby-source");
    write(
        &source,
        "Cargo.toml",
        "[package]\nname='standby_app'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        &source,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='standby_app'\nversion='0.1.0'\n",
    );
    profile["source_root"] = json!(source);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("check");
    profile["selection"] = json!({"bins":true});
    let socket = root.join("canonical-service.sock");
    profile["service_socket"] = json!(socket);
    let service_profile = root.join("standby-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":2, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    let (mut worker, environment) = if prewarm {
        let binary = fs::canonicalize(std::env::var_os("RABS_TEST_WORKER_BIN").unwrap()).unwrap();
        let cache = root.join("durable-toolchains");
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", root)
            .env("RABS_WORKER_TOOLCHAIN_CACHE_DIR", &cache)
            .env(
                "RABS_WORKER_TOOLCHAIN_CACHE_BYTES",
                rabs_sandbox::toolchain_dataset::ToolchainLimits::default()
                    .max_bytes
                    .to_string(),
            )
            .arg("--warm-toolchain")
            .arg(profile["toolchain_root"].as_str().unwrap());
        let warm = SharedServiceChild::spawn(root, "toolchain-warm", command);
        let stdout = warm.stdout.clone();
        let (code, _, output) = warm.finish(
            rabs_sandbox::toolchain_transfer::TOOLCHAIN_UPLOAD_BUDGET,
            false,
        );
        assert_eq!(code, 0, "{output}");
        let warmed: Value = serde_json::from_slice(&read_bounded(&stdout)).unwrap();
        assert_eq!(warmed["kind"], "worker-toolchain-prewarmed", "{output}");
        assert!(warmed["files"].as_u64().unwrap() > 0, "{output}");
        assert!(warmed["bytes"].as_u64().unwrap() > 0, "{output}");
        let (coordinator, workers) = native_certificates(&root.join("credentials"), &["worker"]);
        NativeWorker::start_with_identity(
            root,
            "canonical-dependency-worker",
            &coordinator,
            &workers[0],
            Some(&cache),
        )
    } else {
        NativeWorker::start(root)
    };
    let address = &environment
        .iter()
        .find(|(name, _)| name == "RABS_DEPENDENCY_WORKER_LISTEN")
        .unwrap()
        .1;
    let start_service = |generation| {
        let mut command = shared_service_command(root);
        command
            .envs(environment.iter().map(|(name, value)| (name, value)))
            .arg("--canonical-compile-service")
            .arg(&service_profile);
        let mut service =
            SharedServiceChild::spawn(root, &format!("standby-service-{generation}"), command);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !service
            .events()
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
        {
            service.assert_running();
            assert!(Instant::now() < deadline, "{}", service.diagnostics());
            std::thread::sleep(Duration::from_millis(10));
        }
        service
    };
    let mut service = start_service(0);
    await_heartbeat(&mut worker, &mut service, 0);
    let initial: Value =
        serde_json::from_slice(&read_bounded(&worker.state.join("requests.json"))).unwrap();
    assert!(initial.get("last").is_some_and(Value::is_null));
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    assert!(
        !service.events().iter().any(|event| {
            matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-admitted" | "rabsd-remote-dependency-executed")
            )
        }),
        "standby must not manufacture an admitted operation"
    );

    let mut last_request = 0;
    for number in 0..3 {
        if number == 2 {
            stop_service(service, address);
            service = start_service(1);
        }
        if number != 0 {
            let before = read_bounded(&worker.state.join("requests.json"));
            let heartbeats = heartbeat_count(&worker);
            await_heartbeat(&mut worker, &mut service, heartbeats);
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before,
                "idle authentication and heartbeats must not change execution ownership"
            );
            assert_completed_reconnect(&worker, last_request);
        }
        let value = 41 + number;
        write(&source, "src/value.rs", format!("{value}\n"));
        write(
            &source,
            "src/main.rs",
            format!(
                "const VALUE: usize = include!(\"value.rs\");\nconst _: [(); {value}] = [(); VALUE];\nfn main() {{ println!(\"{{VALUE}}\"); }}\n"
            ),
        );
        let previous_events = service.events().len();
        let client = shared_service_client(root, 5300 + number, &profile);
        let (code, events, output) = client.finish(Duration::from_secs(300), false);
        assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "canonical-build-completed"),
            "a check must not claim to deliver a retained build target: {output}"
        );
        let artifacts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["name"] == "standby_app"
            })
            .collect::<Vec<_>>();
        assert_eq!(artifacts.len(), 1, "{output}");
        assert_eq!(artifacts[0]["fresh"], false, "{output}");
        let receipt = worker.completed_receipt();
        let request = receipt["request_id"].as_u64().unwrap();
        assert!(
            request > last_request,
            "a prior receipt cannot satisfy a fresh check"
        );
        last_request = request;
        let current = service.events();
        let current = &current[previous_events..];
        let handoffs = current
            .iter()
            .filter(|event| event["kind"] == "rabsd-worker-standby-dispatch")
            .collect::<Vec<_>>();
        assert_eq!(handoffs.len(), 1, "{current:?}");
        assert_eq!(handoffs[0]["request_id"], request);
        assert!(handoffs[0]["completed_heartbeats"].as_u64().unwrap() > 0);
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            assert_eq!(
                current.iter().filter(|event| event["kind"] == kind).count(),
                1,
                "every check must use one actual worker execution: {current:?}"
            );
        }
        assert!(!decisions(current, "hit").contains_key("standby_app"));
        assert!(!decisions(current, "execute").contains_key("standby_app"));
        let journal: Value =
            serde_json::from_slice(&read_bounded(&worker.state.join("requests.json"))).unwrap();
        assert_eq!(journal["boot_generation"], initial["boot_generation"]);
        assert_eq!(journal["incarnation"], initial["incarnation"]);
    }
    // Finish while the worker is parked, not only after an execution socket
    // closes. This exercises the idle owner's explicit shutdown and join.
    let heartbeats = heartbeat_count(&worker);
    await_heartbeat(&mut worker, &mut service, heartbeats);
    assert_completed_reconnect(&worker, last_request);
    stop_service(service, address);
    if prewarm {
        let events = worker.events();
        let acquired = events
            .iter()
            .filter(|event| event["kind"] == "worker-toolchain-acquired")
            .collect::<Vec<_>>();
        assert_eq!(acquired.len(), 3, "{events:?}");
        assert!(
            acquired
                .iter()
                .all(|event| event["disposition"] == "reused" && event["pinned"] == true),
            "every fresh check must use the previously warmed exact SDK: {events:?}"
        );
    }
    worker.finish();
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real authenticated two-endpoint placement and fresh remote Cargo check"]
fn canonical_shared_service_selects_ready_worker_before_disconnected_first_endpoint() {
    const ABSENT: &str = "placement-disconnected-first";
    const READY: &str = "placement-ready-second";
    const CRATE: &str = "ready_worker_app";

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("ready-worker-source");
    write(
        &source,
        "Cargo.toml",
        "[package]\nname='ready_worker_app'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        &source,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='ready_worker_app'\nversion='0.1.0'\n",
    );
    write(&source, "src/value.rs", "42\n");
    write(
        &source,
        "src/main.rs",
        "const VALUE: usize = include!(\"value.rs\");\nconst _: [(); 42] = [(); VALUE];\nfn main() { println!(\"{VALUE}\"); }\n",
    );
    profile["source_root"] = json!(source);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("check");
    profile["selection"] = json!({"bins":true});
    let socket = root.join("canonical-service.sock");
    profile["service_socket"] = json!(socket);
    let service_profile = root.join("ready-worker-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":1, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();

    let (coordinator, identities) = native_certificates(
        &root.join("credentials"),
        &["worker-absent", "worker-ready"],
    );
    let absent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let absent_address = absent_listener.local_addr().unwrap().to_string();
    let worker_root = root.join("worker-ready");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&worker_root)
        .unwrap();
    let (mut worker, environment) =
        NativeWorker::start_with_identity(&worker_root, READY, &coordinator, &identities[1], None);
    let configured = |name| {
        environment
            .iter()
            .find(|(key, _)| key == name)
            .unwrap()
            .1
            .clone()
    };
    let absent_pin = identities[0]
        .local_identity()
        .unwrap()
        .fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let pool = json!([
        {"listen":absent_address, "worker_id":ABSENT, "worker_spki_sha256":absent_pin},
        {"listen":configured("RABS_DEPENDENCY_WORKER_LISTEN"), "worker_id":READY,
            "worker_spki_sha256":configured("RABS_DEPENDENCY_WORKER_SPKI_SHA256")},
    ]);
    assert_ne!(pool[0]["listen"], pool[1]["listen"]);
    assert_ne!(pool[0]["worker_spki_sha256"], pool[1]["worker_spki_sha256"]);
    let mut command = shared_service_command(root);
    command
        .envs(
            environment
                .iter()
                .filter(|(name, _)| name.starts_with("RABS_COORD_TLS_"))
                .map(|(name, value)| (name, value)),
        )
        .env("RABS_DEPENDENCY_WORKERS_JSON", pool.to_string())
        .arg("--canonical-compile-service")
        .arg(service_profile);
    // Only the second configured worker is ever started. Both listener ports
    // belong to the production service; the first can never receive its peer.
    drop(absent_listener);
    let mut service = SharedServiceChild::spawn(root, "ready-worker-service", command);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let events = service.events();
        if events
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
            && events.iter().any(|event| {
                event["kind"] == "rabsd-worker-standby-ready" && event["worker"] == READY
            })
        {
            break;
        }
        service.assert_running();
        assert!(
            worker
                .process
                .as_mut()
                .unwrap()
                .leader_try_wait()
                .unwrap()
                .is_none(),
            "ready worker exited: {:?}",
            worker.events()
        );
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(20));
    }
    // This event follows authenticated capability publication, rather than
    // socket acceptance or the worker merely sending its hello.
    let initial: Value =
        serde_json::from_slice(&read_bounded(&worker.state.join("requests.json"))).unwrap();
    assert!(initial.get("last").is_some_and(Value::is_null));
    let admissions =
        root.join("state/canonical-compile-v1/shadow/dependency-workers/worker-admission");
    let absent_history = admissions.join(sha(ABSENT.as_bytes()));
    let ready_history = admissions.join(sha(READY.as_bytes()));
    assert!(!absent_history.exists());
    assert!(!ready_history.exists());
    let previous_events = service.events().len();
    let mut client = shared_service_client(root, 5400, &profile);
    let deadline = Instant::now() + Duration::from_secs(240);
    let key = loop {
        // The old order-first placement opens this durable store before its
        // 60-second connection wait. Fail at that concrete allocation, leaving
        // toolchain capture and Cargo startup a generous independent budget.
        assert!(
            !absent_history.exists(),
            "the disconnected first endpoint consumed durable admission:\n{}",
            service.diagnostics()
        );
        let events = service.events();
        if let Some(admitted) = events[previous_events..]
            .iter()
            .find(|event| event["kind"] == "rabsd-remote-dependency-admitted")
        {
            assert_eq!(admitted["worker_id"], READY, "{events:?}");
            assert_eq!(admitted["purpose"], "primary", "{events:?}");
            break admitted["key"].as_str().unwrap().to_owned();
        }
        service.assert_running();
        client.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(10));
    };
    let (code, client_events, output) = client.finish(Duration::from_secs(300), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    assert!(
        !client_events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "cargo check must not claim a retained build target: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact" && event["target"]["name"] == CRATE)
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1, "{output}");
    assert_eq!(artifacts[0]["fresh"], false, "{output}");
    let receipt = worker.completed_receipt();
    let events = service.events();
    let current = &events[previous_events..];
    let handoffs = current
        .iter()
        .filter(|event| event["kind"] == "rabsd-worker-standby-dispatch")
        .collect::<Vec<_>>();
    assert_eq!(handoffs.len(), 1, "{current:?}");
    assert_eq!(handoffs[0]["worker"], READY);
    assert_eq!(handoffs[0]["request_id"], receipt["request_id"]);
    for kind in [
        "rabsd-remote-dependency-admitted",
        "rabsd-remote-dependency-executed",
    ] {
        let matching = current
            .iter()
            .filter(|event| event["kind"] == kind)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{current:?}");
        assert_eq!(matching[0]["key"], key, "{current:?}");
    }
    assert!(
        current.iter().any(|event| {
            event["kind"] == "rabsd-live-dependency"
                && event["crate"] == CRATE
                && event["key"] == key
                && matches!(
                    event["decision"].as_str(),
                    Some("remote-offer" | "shared-remote-offer")
                )
        }),
        "the real workspace unit was not offered remotely: {current:?}"
    );
    assert!(!decisions(current, "hit").contains_key(CRATE));
    assert!(!decisions(current, "execute").contains_key(CRATE));
    assert!(!absent_history.exists());
    assert_eq!(
        fs::read_dir(&admissions)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>(),
        vec![ready_history],
        "only the selected worker may own a request allocation"
    );

    let pid = service.process.as_ref().unwrap().pgid();
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let (code, _, output) = service.finish(Duration::from_secs(30), false);
    assert_eq!(code, 0, "{output}");
    worker.finish();
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual concurrent canonical Cargo clients, shared TLS compiler execution and origin cancellation"]
fn canonical_shared_remote_flight_survives_origin_cancellation() {
    let (owner, mut first_profile) = native_fixture();
    let root = owner.path();
    for (source, label) in [("source-a", "origin"), ("source-b", "survivor")] {
        shared_remote_source(&root.join(source), label, 40);
    }
    let (mut worker, environment) = NativeWorker::start(root);
    let socket = root.join("canonical-service.sock");
    let service_profile = root.join("shared-remote-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":2, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    first_profile["command"] = json!("build");
    first_profile["service_socket"] = json!(socket);
    let mut second_profile = first_profile.clone();
    second_profile["source_root"] = json!(root.join("source-b"));
    let mut command = shared_service_command(root);
    command
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .arg("--canonical-compile-service")
        .arg(service_profile);
    let mut service = SharedServiceChild::spawn(root, "shared-remote-service", command);
    let service_pid = service.process.as_ref().unwrap().pgid();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists()
        || !service
            .events()
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
    {
        service.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut first = shared_service_client(root, 5100, &first_profile);
    let deadline = Instant::now() + Duration::from_secs(240);
    let key = loop {
        let events = service.events();
        let offered = decisions(&events, "shared-remote-offer");
        if let Some(key) = offered.get("canonical_leaf")
            && events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == *key
            })
        {
            break key.clone();
        }
        service.assert_running();
        first.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(2));
    };
    let paused = PausedNativeWorker::pause(&worker);
    // The worker durably records an execution before launching its lease or
    // compiler. Read that real journal while the process is stopped: absence
    // of a compiler-acquisition log alone cannot rule out an expiring lease.
    let journal: Value =
        serde_json::from_slice(&read_bounded(&worker.state.join("requests.json"))).unwrap();
    assert!(
        journal.get("last").is_some_and(Value::is_null),
        "worker passed the required pre-execution pause boundary: {journal}"
    );
    // This fresh worker is still transferring inputs. Never waive the durable
    // admission check or manufacture a completed result to arrange overlap.
    assert!(
        !worker
            .events()
            .iter()
            .any(|event| event["kind"] == "worker-toolchain-acquired"),
        "worker passed the required pre-execution pause boundary"
    );
    let origin = shared_remote_operation(&root.join("ops"), "origin");
    let mut second = shared_service_client(root, 5101, &second_profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let joined = service
            .events()
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-shared-remote-subscribed" && event["key"] == key
            })
            .count();
        if joined == 2 {
            break;
        }
        assert!(
            joined < 2,
            "one client subscribed to the same active action twice"
        );
        service.assert_running();
        first.assert_running();
        second.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(5));
    }
    let survivor = shared_remote_operation(&root.join("ops"), "survivor");
    assert_ne!(origin, survivor);
    let (code, events, output) = first.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed")
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !service.events().iter().any(|event| {
        event["kind"] == "canonical-service-session-error"
            && event["reason"].as_str().is_some_and(|reason| {
                reason.contains("canonical client disconnected; its operation was drained")
            })
    }) {
        service.assert_running();
        second.assert_running();
        assert!(
            Instant::now() < deadline,
            "origin did not drain independently of shared execution: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // The initiating operation has returned, but its actual captured source
    // must remain until the service-owned producer no longer reads it.
    assert_eq!(
        read_bounded(&origin.join("bundle/source/shared-flight-label.txt")),
        b"origin"
    );
    assert_eq!(service.process.as_ref().unwrap().pgid(), service_pid);
    second.assert_running();
    drop(paused);

    let (code, events, output) = second.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    let target =
        assert_shared_service_build(root, 5101, &events, &output, "survivor:42\n", "disabled");
    assert_ne!(target, origin.join("target"));
    let receipt = worker.completed_receipt();
    let current = service.events();
    for kind in [
        "rabsd-remote-dependency-admitted",
        "rabsd-remote-dependency-executed",
    ] {
        assert_eq!(
            current
                .iter()
                .filter(|event| event["kind"] == kind && event["key"] == key)
                .count(),
            1,
            "one real producer and only the surviving destination may complete: {current:?}"
        );
    }
    assert!(
        !current.iter().any(|event| {
            event["key"] == key
                && (matches!(
                    event["kind"].as_str(),
                    Some(
                        "rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed"
                    )
                ) || (event["kind"] == "rabsd-live-dependency"
                    && matches!(
                        event["decision"].as_str(),
                        Some("execute" | "hit" | "served")
                    )))
        }),
        "fallback or replay must not satisfy the shared producer: {current:?}"
    );
    assert!(
        !origin.exists(),
        "finished producer retained its departed origin"
    );
    assert!(
        !survivor.exists(),
        "delivered target retained its operation owner"
    );

    // This was only the initial publication. A later cold target must acquire
    // fresh verification through a new producer, even though the service lives.
    let later = shared_service_client(root, 5102, &second_profile);
    let (code, events, output) = later.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    let later_target =
        assert_shared_service_build(root, 5102, &events, &output, "survivor:42\n", "disabled");
    assert_ne!(target, later_target);
    assert_eq!(
        service
            .events()
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == key
            })
            .count(),
        2,
        "a terminal cohort bypassed fresh verification or split its action key"
    );
    assert!(
        worker.completed_receipt()["request_id"].as_u64().unwrap()
            > receipt["request_id"].as_u64().unwrap()
    );
    service.shutdown(Duration::from_secs(15)).unwrap();
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; queues distinct actual Cargo actions behind a busy authenticated worker"]
fn canonical_shared_remote_queue_coalesces_and_survives_origin_cancellation() {
    let (owner, mut first_profile) = native_fixture();
    let root = owner.path();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("source-c"))
        .unwrap();
    for (directory, label, value) in [
        ("source-a", "running", 40),
        ("source-b", "queued-origin", 80),
        ("source-c", "queued-survivor", 80),
    ] {
        shared_remote_source(&root.join(directory), label, value);
    }
    let (mut worker, environment) = NativeWorker::start(root);
    let socket = root.join("canonical-service.sock");
    let service_profile = root.join("shared-queue-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":3, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    first_profile["command"] = json!("build");
    first_profile["service_socket"] = json!(socket);
    first_profile["timeout_seconds"] = json!(600);
    let mut queued_profile = first_profile.clone();
    queued_profile["source_root"] = json!(root.join("source-b"));
    let mut survivor_profile = first_profile.clone();
    survivor_profile["source_root"] = json!(root.join("source-c"));
    let mut command = shared_service_command(root);
    command
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .arg("--canonical-compile-service")
        .arg(service_profile);
    let mut service = SharedServiceChild::spawn(root, "shared-queue-service", command);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists()
        || !service
            .events()
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
    {
        service.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut first = shared_service_client(root, 5200, &first_profile);
    let deadline = Instant::now() + Duration::from_secs(240);
    let running_key = loop {
        let events = service.events();
        let offered = decisions(&events, "shared-remote-offer");
        if let Some(key) = offered.get("canonical_leaf")
            && events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == *key
            })
        {
            break key.clone();
        }
        service.assert_running();
        first.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(2));
    };
    let paused = PausedNativeWorker::pause(&worker);
    let journal = read_bounded(&worker.state.join("requests.json"));
    let state: Value = serde_json::from_slice(&journal).unwrap();
    assert!(
        state.get("last").is_some_and(Value::is_null),
        "the native worker must be paused before a compiler lease begins: {state}"
    );

    let mut queued = shared_service_client(root, 5201, &queued_profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    let queued_key = loop {
        let events = service.events();
        let offered = decisions(&events, "shared-remote-offer");
        if let Some(key) = offered.get("canonical_leaf")
            && key != &running_key
            && events.iter().any(|event| {
                event["kind"] == "rabsd-shared-remote-subscribed"
                    && event["key"] == *key
                    && event["disposition"] == "queued"
            })
        {
            break key.clone();
        }
        service.assert_running();
        first.assert_running();
        queued.assert_running();
        assert!(
            Instant::now() < deadline,
            "busy pool did not retain an acknowledged distinct action: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let origin = shared_remote_operation(&root.join("ops"), "queued-origin");
    let mut survivor = shared_service_client(root, 5202, &survivor_profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let joined = service.events().iter().any(|event| {
            event["kind"] == "rabsd-shared-remote-subscribed"
                && event["key"] == queued_key
                && event["disposition"] == "joined"
        });
        if joined {
            break;
        }
        service.assert_running();
        first.assert_running();
        queued.assert_running();
        survivor.assert_running();
        assert!(
            Instant::now() < deadline,
            "identical queued demand did not coalesce: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let surviving_operation = shared_remote_operation(&root.join("ops"), "queued-survivor");
    assert_ne!(origin, surviving_operation);
    assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
    assert!(
        !service.events().iter().any(|event| {
            event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == queued_key
        }),
        "queued demand consumed a busy worker or minted execution authority"
    );

    let (code, events, output) = queued.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed")
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !service.events().iter().any(|event| {
        event["kind"] == "canonical-service-session-error"
            && event["reason"].as_str().is_some_and(|reason| {
                reason.contains("canonical client disconnected; its operation was drained")
            })
    }) {
        service.assert_running();
        first.assert_running();
        survivor.assert_running();
        assert!(
            Instant::now() < deadline,
            "queued origin did not drain independently: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        read_bounded(&origin.join("bundle/source/shared-flight-label.txt")),
        b"queued-origin"
    );
    // The departed origin's captured inputs remain owned by the queue, while
    // the surviving subscriber retains its own destination and validation.
    drop(paused);
    let (code, events, output) = first.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    assert_shared_service_build(root, 5200, &events, &output, "running:42\n", "disabled");
    let (code, events, output) = survivor.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    let target = assert_shared_service_build(
        root,
        5202,
        &events,
        &output,
        "queued-survivor:82\n",
        "disabled",
    );
    assert_ne!(target, origin.join("target"));
    worker.completed_receipt();
    let events = service.events();
    for key in [&running_key, &queued_key] {
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event["kind"] == kind && event["key"] == *key)
                    .count(),
                1,
                "each key needs exactly one actual producer and surviving installation: {events:?}"
            );
        }
        assert!(
            !events.iter().any(|event| {
                event["key"] == *key
                    && (matches!(
                        event["kind"].as_str(),
                        Some(
                            "rabsd-remote-dependency-failed"
                                | "rabsd-remote-dependency-install-failed"
                        )
                    ) || (event["kind"] == "rabsd-live-dependency"
                        && matches!(
                            event["decision"].as_str(),
                            Some("execute" | "hit" | "served")
                        )))
            }),
            "local fallback or replay cannot satisfy queued native execution: {events:?}"
        );
    }
    assert!(
        !origin.exists(),
        "completed queue retained its departed origin"
    );
    assert!(
        !surviving_operation.exists(),
        "completed delivery retained its subscriber operation"
    );
    service.shutdown(Duration::from_secs(15)).unwrap();
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; queues identical fresh workspace compilations behind a busy authenticated worker"]
fn canonical_shared_workspace_queue_keeps_fresh_executions_and_cancels_one_waiter() {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("source-a");
    // Every caller captures the same complete workspace. No dependency or
    // caller-specific source label can accidentally give it a different key.
    write(
        &source,
        "Cargo.toml",
        "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        &source,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\n",
    );
    write(&source, "src/lib.rs", "pub fn answer()->u32 { 42 }\n");
    write(
        &source,
        "src/main.rs",
        "fn main() { println!(\"{}\", canonical_app::answer()); }\n",
    );
    // This unit retains a native search directory as well as generated Rust.
    // Its native lookup contract remains in fresh workspace execution even
    // when closed generated-only leaves can earn cache hits.
    write(
        &source,
        "build.rs",
        r#"fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("answer.rs"), "pub fn answer()->u32 { 42 }\n").unwrap();
    std::fs::create_dir_all(out.join("native")).unwrap();
    println!("cargo::rustc-link-search=native={}", out.join("native").display());
}
"#,
    );
    write(
        &source,
        "src/lib.rs",
        "include!(concat!(env!(\"OUT_DIR\"), \"/answer.rs\"));\n",
    );
    let (mut worker, environment) = NativeWorker::start(root);
    let socket = root.join("canonical-service.sock");
    let service_profile = root.join("shared-workspace-queue-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":3, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    profile["command"] = json!("build");
    profile["service_socket"] = json!(socket);
    profile["timeout_seconds"] = json!(600);
    let mut command = shared_service_command(root);
    command
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .arg("--canonical-compile-service")
        .arg(service_profile);
    let mut service = SharedServiceChild::spawn(root, "shared-workspace-queue-service", command);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists()
        || !service
            .events()
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
    {
        service.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut first = shared_service_client(root, 5250, &profile);
    let deadline = Instant::now() + Duration::from_secs(240);
    let key = loop {
        let events = service.events();
        let offered = decisions(&events, "shared-remote-offer");
        if let Some(key) = offered.get("canonical_app")
            && events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == *key
            })
        {
            break key.clone();
        }
        service.assert_running();
        first.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(2));
    };
    let paused = PausedNativeWorker::pause(&worker);
    let journal = read_bounded(&worker.state.join("requests.json"));
    let state: Value = serde_json::from_slice(&journal).unwrap();
    assert!(
        state.get("last").is_some_and(Value::is_null),
        "the native worker must be paused before a compiler lease begins: {state}"
    );

    let operations = || {
        fs::read_dir(root.join("ops"))
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| {
                entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b"rabs-compile-")
                    && entry.file_type().unwrap().is_dir()
            })
            .map(|entry| entry.path())
            .collect::<BTreeSet<_>>()
    };
    let first_operations = operations();
    assert_eq!(first_operations.len(), 1);
    let requests = || {
        fs::read_dir(root.join("state/canonical-compile-v1/shadow/dependency-workers"))
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| entry.file_name().as_encoded_bytes().starts_with(b"result-"))
            .map(|entry| entry.path())
            .collect::<BTreeSet<_>>()
    };
    // Capture the actual allocated wire request before delivery removes its
    // recovery directory. Reading the worker's final receipt later cannot
    // accidentally mistake the survivor's request for this first execution.
    let first_requests = requests();
    assert_eq!(first_requests.len(), 1);
    let request_directory = first_requests.first().unwrap();
    let request: Value =
        serde_json::from_slice(&read_bounded(&request_directory.join("request.json"))).unwrap();
    let recovery: Value =
        serde_json::from_slice(&read_bounded(&request_directory.join("recovery.json"))).unwrap();
    assert_eq!(recovery["action_key"], key);
    assert_eq!(recovery["request_id"], request["request_id"]);
    let first_request_id = request["request_id"].as_u64().unwrap();
    assert_ne!(first_request_id, 0);

    let subscriptions = |events: &[Value]| {
        let matching = events
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-shared-remote-subscribed" && event["key"] == key
            })
            .collect::<Vec<_>>();
        let identities = matching
            .iter()
            .map(|event| {
                assert_eq!(
                    event["disposition"], "queued-request-owned",
                    "fresh workspace requests must never join another execution: {events:?}"
                );
                event["queue_request_id"].as_str().unwrap().to_owned()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            identities.len(),
            matching.len(),
            "each workspace caller must retain its own queue identity: {events:?}"
        );
        identities
    };
    let mut queued = shared_service_client(root, 5251, &profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    while subscriptions(&service.events()).len() < 2 {
        service.assert_running();
        first.assert_running();
        queued.assert_running();
        assert!(
            Instant::now() < deadline,
            "second identical workspace request did not queue independently: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let queued_operations = operations();
    assert_eq!(queued_operations.len(), 2);
    let queued_operation = queued_operations
        .difference(&first_operations)
        .next()
        .unwrap()
        .clone();
    let mut survivor = shared_service_client(root, 5252, &profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    while subscriptions(&service.events()).len() < 3 {
        service.assert_running();
        first.assert_running();
        queued.assert_running();
        survivor.assert_running();
        assert!(
            Instant::now() < deadline,
            "third identical workspace request did not queue independently: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let all_operations = operations();
    assert_eq!(all_operations.len(), 3);
    assert_eq!(requests(), first_requests);
    assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
    assert_eq!(
        service
            .events()
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == key
            })
            .count(),
        1,
        "queued workspace callers must not mint execution authority while the worker is busy"
    );

    let (code, events, output) = queued.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed")
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while queued_operation.exists()
        || !service.events().iter().any(|event| {
            event["kind"] == "canonical-service-session-error"
                && event["reason"].as_str().is_some_and(|reason| {
                    reason.contains("canonical client disconnected; its operation was drained")
                })
        })
    {
        service.assert_running();
        first.assert_running();
        survivor.assert_running();
        assert!(
            Instant::now() < deadline,
            "cancelled workspace waiter retained its operation or blocked its peers: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(operations().len(), 2);
    assert_eq!(requests(), first_requests);
    assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
    assert_eq!(
        service
            .events()
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == key
            })
            .count(),
        1,
        "cancelling a queued caller must not admit another execution while the worker is paused"
    );

    drop(paused);
    let (code, events, output) = first.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    let first_target =
        assert_shared_service_build(root, 5250, &events, &output, "42\n", "disabled");
    let (code, events, output) = survivor.finish(Duration::from_secs(240), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    let survivor_target =
        assert_shared_service_build(root, 5252, &events, &output, "42\n", "disabled");
    assert_ne!(first_target, survivor_target);
    let receipt = worker.completed_receipt();
    assert!(
        receipt["request_id"].as_u64().unwrap() > first_request_id,
        "the surviving caller must execute a distinct worker request: {receipt}"
    );
    let events = service.events();
    assert_eq!(subscriptions(&events).len(), 3);
    for kind in [
        "rabsd-remote-dependency-admitted",
        "rabsd-remote-dependency-executed",
    ] {
        assert_eq!(
            events
                .iter()
                .filter(|event| event["kind"] == kind && event["key"] == key)
                .count(),
            2,
            "only the two surviving callers may execute this identical workspace action: {events:?}"
        );
    }
    let admissions = events
        .iter()
        .filter(|event| event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == key)
        .collect::<Vec<_>>();
    for field in ["generation_id", "attempt_id", "execution_lease_id"] {
        let identities = admissions
            .iter()
            .map(|event| {
                assert_eq!(event["purpose"], "primary");
                event[field].as_str().unwrap()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            identities.len(),
            2,
            "workspace executions must acquire distinct {field}: {admissions:?}"
        );
    }
    assert!(
        !events.iter().any(|event| {
            event["key"] == key
                && (matches!(
                    event["kind"].as_str(),
                    Some(
                        "rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed"
                    )
                ) || (event["kind"] == "rabsd-live-dependency"
                    && matches!(
                        event["decision"].as_str(),
                        Some("execute" | "hit" | "served")
                    )))
        }),
        "local fallback or cache replay cannot satisfy fresh queued workspace execution: {events:?}"
    );
    assert!(all_operations.iter().all(|path| !path.exists()));
    service.shutdown(Duration::from_secs(15)).unwrap();
    worker.finish();

    // Open the production store only after the service has released it. Two
    // successful installations must leave no reusable workspace publication.
    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    assert!(store.published_manifest_key_str(&key).unwrap().is_none());
    assert!(!store.has_serving_state_key(&key).unwrap());
    assert!(!store.has_evidence_key(&key).unwrap());
    assert!(
        store
            .query(
                "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                &[SqlValue::Text(key.clone())],
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .query(
                "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
                &[
                    SqlValue::Text(rabsd::coord::live_dependency::LIVE_TRANSCRIPT_RECEIPT.into()),
                    SqlValue::Text(key),
                ],
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual TLS upload loss retries on a second worker within one action generation"]
fn canonical_shared_remote_failover_preserves_generation_and_surviving_subscriber() {
    let (owner, mut origin_profile) = native_fixture();
    let root = owner.path();
    shared_remote_source(&root.join("source-a"), "retry-origin", 40);
    shared_remote_source(&root.join("source-b"), "retry-survivor", 40);
    let (coordinator, identities) = native_certificates(
        &root.join("credentials"),
        &["worker-first", "worker-second"],
    );
    let first_root = root.join("worker-first");
    let second_root = root.join("worker-second");
    for directory in [&first_root, &second_root] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let (first_worker, first_environment) = NativeWorker::start_with_identity(
        &first_root,
        "failover-first",
        &coordinator,
        &identities[0],
        None,
    );
    let (mut second_worker, second_environment) = NativeWorker::start_with_identity(
        &second_root,
        "failover-second",
        &coordinator,
        &identities[1],
        None,
    );
    let pool = [first_environment.as_slice(), second_environment.as_slice()]
        .into_iter()
        .map(|environment| {
            let value = |name| {
                environment
                    .iter()
                    .find(|(key, _)| key == name)
                    .unwrap()
                    .1
                    .clone()
            };
            json!({
                "listen":value("RABS_DEPENDENCY_WORKER_LISTEN"),
                "worker_id":value("RABS_DEPENDENCY_WORKER_ID"),
                "worker_spki_sha256":value("RABS_DEPENDENCY_WORKER_SPKI_SHA256"),
            })
        })
        .collect::<Vec<_>>();
    assert_ne!(pool[0]["worker_spki_sha256"], pool[1]["worker_spki_sha256"]);
    let socket = root.join("canonical-service.sock");
    let service_profile = root.join("shared-failover-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":2, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    origin_profile["command"] = json!("build");
    origin_profile["service_socket"] = json!(socket);
    origin_profile["timeout_seconds"] = json!(600);
    let mut survivor_profile = origin_profile.clone();
    survivor_profile["source_root"] = json!(root.join("source-b"));
    let mut command = shared_service_command(root);
    command
        .envs(
            first_environment
                .iter()
                .filter(|(name, _)| name.starts_with("RABS_COORD_TLS_"))
                .map(|(name, value)| (name, value)),
        )
        .env(
            "RABS_DEPENDENCY_WORKERS_JSON",
            serde_json::to_string(&pool).unwrap(),
        )
        .arg("--canonical-compile-service")
        .arg(service_profile);
    let mut service = SharedServiceChild::spawn(root, "shared-failover-service", command);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists()
        || !service
            .events()
            .iter()
            .any(|event| event["kind"] == "canonical-service-listening")
    {
        service.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut origin = shared_service_client(root, 5300, &origin_profile);
    let deadline = Instant::now() + Duration::from_secs(240);
    let key = loop {
        let events = service.events();
        let offered = decisions(&events, "shared-remote-offer");
        if let Some(key) = offered.get("canonical_leaf")
            && let Some(admitted) = events.iter().find(|event| {
                event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == *key
            })
        {
            assert_eq!(admitted["worker_id"], "failover-first");
            assert_eq!(admitted["purpose"], "primary");
            break key.clone();
        }
        service.assert_running();
        origin.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(2));
    };
    let paused = PausedNativeWorker::pause(&first_worker);
    let journal_path = first_worker.state.join("requests.json");
    let journal = read_bounded(&journal_path);
    let state: Value = serde_json::from_slice(&journal).unwrap();
    assert!(
        state.get("last").is_some_and(Value::is_null),
        "the failed worker must not have accepted canonical-exec: {state}"
    );
    first_worker.assert_fresh_toolchain_upload_incomplete(Path::new(
        origin_profile["toolchain_root"].as_str().unwrap(),
    ));
    let origin_operation = shared_remote_operation(&root.join("ops"), "retry-origin");
    let mut survivor = shared_service_client(root, 5301, &survivor_profile);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !service.events().iter().any(|event| {
        event["kind"] == "rabsd-shared-remote-subscribed"
            && event["key"] == key
            && event["disposition"] == "joined"
    }) {
        service.assert_running();
        origin.assert_running();
        survivor.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(5));
    }
    let (code, events, output) = origin.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed")
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !service.events().iter().any(|event| {
        event["kind"] == "canonical-service-session-error"
            && event["reason"].as_str().is_some_and(|reason| {
                reason.contains("canonical client disconnected; its operation was drained")
            })
    }) {
        service.assert_running();
        survivor.assert_running();
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        read_bounded(&origin_operation.join("bundle/source/shared-flight-label.txt")),
        b"retry-origin"
    );
    // The stopped worker lacks a required toolchain member, so it cannot have
    // acknowledged toolchain-ready. The coordinator therefore cannot even
    // start writing canonical-exec. Its real TLS EOF must trigger failover;
    // no transport result or compiler receipt is injected by this fixture.
    rustix::process::kill_process(paused.0, rustix::process::Signal::KILL).unwrap();
    drop(paused);
    first_worker.finish();
    assert_eq!(read_bounded(&journal_path), journal);

    let (code, events, output) = survivor.finish(Duration::from_secs(300), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    assert_shared_service_build(
        root,
        5301,
        &events,
        &output,
        "retry-survivor:42\n",
        "disabled",
    );
    second_worker.completed_receipt();
    let events = service.events();
    let admissions = events
        .iter()
        .filter(|event| event["kind"] == "rabsd-remote-dependency-admitted" && event["key"] == key)
        .collect::<Vec<_>>();
    assert_eq!(admissions.len(), 2, "{events:?}");
    assert_eq!(admissions[0]["worker_id"], "failover-first");
    assert_eq!(admissions[1]["worker_id"], "failover-second");
    assert_eq!(admissions[0]["purpose"], "primary");
    assert_eq!(admissions[1]["purpose"], "retry");
    for admission in &admissions {
        for field in ["generation_id", "attempt_id", "execution_lease_id"] {
            let value = admission[field].as_str().unwrap();
            assert_eq!(value.len(), 32, "missing actual {field}: {admission}");
            assert!(value.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
    }
    assert_eq!(
        admissions[0]["generation_id"],
        admissions[1]["generation_id"]
    );
    assert_ne!(admissions[0]["attempt_id"], admissions[1]["attempt_id"]);
    assert_ne!(
        admissions[0]["execution_lease_id"],
        admissions[1]["execution_lease_id"]
    );
    assert_eq!(
        events
            .iter()
            .filter(
                |event| event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == key
            )
            .count(),
        1,
        "one surviving subscriber must receive the actual retry result: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            event["key"] == key
                && (matches!(
                    event["kind"].as_str(),
                    Some(
                        "rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed"
                    )
                ) || (event["kind"] == "rabsd-live-dependency"
                    && matches!(
                        event["decision"].as_str(),
                        Some("execute" | "hit" | "served")
                    )))
        }),
        "fallback or replay cannot satisfy actual failover: {events:?}"
    );
    assert!(
        !origin_operation.exists(),
        "the retry retained its departed origin"
    );
    service.shutdown(Duration::from_secs(15)).unwrap();
    second_worker.finish();
}

#[test]
#[ignore = "requires full canonical bubblewrap namespaces, native toolchain and matching RABS_CANONICAL_TEST_WRAPPER; runs concurrent actual Cargo builds through one persistent service"]
fn canonical_shared_service_overlaps_builds_scopes_cancellation_and_reuses_private_targets() {
    let (owner, mut first_profile) = native_fixture();
    let root = owner.path();
    let socket = root.join("canonical-service.sock");
    let service_profile = root.join("canonical-service.json");
    fs::write(
        &service_profile,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":2, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    shared_service_source(&root.join("source-a"), "A", 101);
    shared_service_source(&root.join("source-b"), "B", 202);
    first_profile["command"] = json!("build");
    first_profile["service_socket"] = json!(socket);
    first_profile["target_cache"] =
        json!({"runtime_epoch":"shared-service-native-v1", "max_bytes":268435456});
    let mut second_profile = first_profile.clone();
    second_profile["source_root"] = json!(root.join("source-b"));
    let mut command = shared_service_command(root);
    command
        .arg("--canonical-compile-service")
        .arg(&service_profile);
    let mut service = SharedServiceChild::spawn(root, "shared-service", command);
    let service_pid = service.process.as_ref().unwrap().pgid();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        service.assert_running();
        if socket.exists()
            && service
                .events()
                .iter()
                .any(|event| event["kind"] == "canonical-service-listening")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "service did not start: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut first = shared_service_client(root, 5000, &first_profile);
    let first_marker =
        wait_for_shared_service_marker(&root.join("ops"), "A", &mut service, &mut first);
    wait_for_shared_service_cargo_output(&mut service, &mut first);
    let mut second = shared_service_client(root, 5001, &second_profile);
    let second_marker =
        wait_for_shared_service_marker(&root.join("ops"), "B", &mut service, &mut second);
    let streamed_artifact = wait_for_shared_service_cargo_output(&mut service, &mut second);
    // Both native build scripts are simultaneously paused inside independent
    // Cargo roots. This is overlap evidence, not an elapsed-time speedup claim.
    first.assert_running();
    second.assert_running();
    assert_eq!(read_bounded(&first_marker), b"A");
    assert_eq!(read_bounded(&second_marker), b"B");
    let operations = root.join("ops");
    let operation_owner = |marker: &Path| {
        marker
            .ancestors()
            .find(|path| path.parent() == Some(operations.as_path()))
            .unwrap()
            .to_path_buf()
    };
    let first_owner = operation_owner(&first_marker);
    let second_owner = operation_owner(&second_marker);
    assert_ne!(first_owner, second_owner);
    let toolchains = retained_service_toolchains(&root.join("state"));
    assert_eq!(
        toolchains.len(),
        1,
        "concurrent builds must share one actual captured compiler"
    );
    for (operation, label) in [(&first_owner, b"A"), (&second_owner, b"B")] {
        assert!(
            !operation.join("bundle/toolchain").exists(),
            "a shared operation must not recopy the complete toolchain"
        );
        assert_eq!(
            read_bounded(&operation.join("runtime-workspace/service-label.txt")),
            label,
            "each active Cargo root must use its own captured workspace"
        );
    }
    let occupied_targets = fs::read_dir(root.join("ops")).unwrap().count();
    let busy = shared_service_client(root, 5002, &second_profile);
    let (code, events, output) = busy.finish(Duration::from_secs(15), false);
    assert_ne!(
        code, 0,
        "a third root must not bypass service capacity: {output}"
    );
    assert!(
        output.contains("busy") || output.contains("capacity"),
        "{output}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-compilation-started"),
        "{output}"
    );
    assert_eq!(
        fs::read_dir(root.join("ops")).unwrap().count(),
        occupied_targets
    );

    let (code, events, output) = first.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "cancelled client completed successfully: {output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed")
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while first_owner.exists() {
        service.assert_running();
        second.assert_running();
        assert!(
            Instant::now() < deadline,
            "disconnecting A did not drain its actual Cargo root: {}",
            service.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    service.assert_running();
    second.assert_running();
    assert_eq!(service.process.as_ref().unwrap().pgid(), service_pid);
    fs::write(
        second_marker
            .parent()
            .unwrap()
            .join("shared-service-release"),
        b"released",
    )
    .unwrap();
    let (code, events, output) = second.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}\n{}", service.diagnostics());
    assert_eq!(
        output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event == &streamed_artifact)
            .count(),
        1,
        "a streamed Cargo artifact must not be replayed at completion: {output}"
    );
    assert_eq!(
        output.matches("Compiling canonical_app ").count(),
        1,
        "streamed Cargo progress must not be replayed at completion: {output}"
    );
    assert!(output.contains("SERVICE_DIAGNOSTIC_B_ONLY"), "{output}");
    assert!(!output.contains("SERVICE_DIAGNOSTIC_A_ONLY"), "{output}");
    let second_target =
        assert_shared_service_build(root, 5001, &events, &output, "B:244\n", "cold");
    assert_eq!(
        retained_service_toolchains(&root.join("state")),
        toolchains,
        "cancelling another client must preserve the selected compiler image"
    );
    assert!(!service.diagnostics().contains("SERVICE_DIAGNOSTIC_B_ONLY"));

    // Use the same running service and exact source again. The private target
    // must restore actual Cargo fingerprints, not a fabricated success reply.
    let warm = shared_service_client(root, 5003, &second_profile);
    let (code, events, output) = warm.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}");
    let warm_target =
        assert_shared_service_build(root, 5003, &events, &output, "B:244\n", "restored");
    assert_ne!(second_target, warm_target);
    assert_eq!(
        retained_service_toolchains(&root.join("state")),
        toolchains,
        "a subsequent build must reuse the same compiler inode and backing"
    );
    let fresh_app = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| {
            event["reason"] == "compiler-artifact" && event["target"]["name"] == "canonical_app"
        })
        .collect::<Vec<_>>();
    assert!(!fresh_app.is_empty(), "{output}");
    assert!(
        fresh_app.iter().all(|event| event["fresh"] == true),
        "{output}"
    );
    service.assert_running();
    assert_eq!(service.process.as_ref().unwrap().pgid(), service_pid);

    // A source mutation must produce a new actual compiler result through the
    // same authority. The build-script marker proves fresh execution occurred.
    write(&root.join("source-b"), "service-value.txt", "203");
    let mut changed = shared_service_client(root, 5004, &second_profile);
    let changed_marker =
        wait_for_shared_service_marker(&root.join("ops"), "B", &mut service, &mut changed);
    fs::write(
        changed_marker
            .parent()
            .unwrap()
            .join("shared-service-release"),
        b"released",
    )
    .unwrap();
    let (code, events, output) = changed.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}");
    let changed_target =
        assert_shared_service_build(root, 5004, &events, &output, "B:245\n", "cold");
    assert_ne!(changed_target, warm_target);
    assert!(
        shared_service_markers(&root.join("ops"), "A").is_empty(),
        "cancelled Cargo root did not drain"
    );
    service.assert_running();
    service.shutdown(Duration::from_secs(15)).unwrap();
    assert!(
        retained_service_toolchains(&root.join("state")).is_empty(),
        "service shutdown must join preparation and release its retained images"
    );

    // An existing private cache must not turn a dead service into permission
    // to start a second standalone coordinator or silently compile locally.
    let retained = fs::read_dir(root.join("ops")).unwrap().count();
    let absent = shared_service_client(root, 5005, &second_profile);
    let (code, events, output) = absent.finish(Duration::from_secs(15), false);
    assert_ne!(code, 0, "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-compilation-started"
                || event["kind"] == "canonical-build-completed"),
        "{output}"
    );
    assert_eq!(fs::read_dir(root.join("ops")).unwrap().count(), retained);
}

#[test]
#[ignore = "requires full canonical bubblewrap namespaces, native toolchain and matching RABS_CANONICAL_TEST_WRAPPER; actual queued Cargo roots, cancellation and private-target reuse"]
fn canonical_shared_service_queues_before_capture_and_cancels_only_waiting_interest() {
    let (owner, mut first_profile) = native_fixture();
    let root = owner.path();
    let socket = root.join("queued-service.sock");
    let path = root.join("queued-service.json");
    fs::write(
        &path,
        serde_json::to_vec(&json!({
            "version":"canonical-compile-service-v1", "state_root":root.join("state"),
            "socket":socket, "max_roots":1, "max_queued_roots":1, "jobs_per_root":1,
        }))
        .unwrap(),
    )
    .unwrap();
    shared_service_source(&root.join("source-a"), "A", 101);
    shared_service_source(&root.join("source-b"), "B", 202);
    first_profile["command"] = json!("build");
    first_profile["service_socket"] = json!(socket);
    first_profile["target_cache"] =
        json!({"runtime_epoch":"queued-service-native-v1", "max_bytes":268435456});
    let mut second_profile = first_profile.clone();
    second_profile["source_root"] = json!(root.join("source-b"));
    let mut command = shared_service_command(root);
    command.arg("--canonical-compile-service").arg(path);
    let mut service = SharedServiceChild::spawn(root, "queued-service", command);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        service.assert_running();
        if socket.exists()
            && service
                .events()
                .iter()
                .any(|event| event["kind"] == "canonical-service-listening")
        {
            break;
        }
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut first = shared_service_client(root, 7000, &first_profile);
    let first_marker =
        wait_for_shared_service_marker(&root.join("ops"), "A", &mut service, &mut first);
    let captured = fs::read_dir(root.join("ops")).unwrap().count();
    let wait_queued = |service: &mut SharedServiceChild,
                       active: &mut SharedServiceChild,
                       queued: &mut SharedServiceChild,
                       count: usize| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            service.assert_running();
            active.assert_running();
            queued.assert_running();
            let events = service
                .events()
                .into_iter()
                .filter(|event| event["kind"] == "canonical-service-queued")
                .collect::<Vec<_>>();
            assert!(
                events.len() <= count,
                "unexpected extra queue entries: {events:?}"
            );
            if events.len() == count {
                assert_eq!(fs::read_dir(root.join("ops")).unwrap().count(), captured);
                assert!(shared_service_markers(&root.join("ops"), "B").is_empty());
                assert!(queued.events().is_empty(), "{}", queued.diagnostics());
                return events.last().unwrap()["ticket"].as_u64().unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "client was not admitted to the bounded waiting queue: {}\n{}",
                queued.diagnostics(),
                service.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let mut cancelled = shared_service_client(root, 7001, &second_profile);
    let cancelled_ticket = wait_queued(&mut service, &mut first, &mut cancelled, 1);
    let (code, events, output) = cancelled.finish(Duration::from_secs(15), true);
    assert_ne!(code, 0, "{output}");
    assert!(
        events.is_empty(),
        "a cancelled queue entry started work: {output}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        service.assert_running();
        first.assert_running();
        if service.events().iter().any(|event| {
            event["kind"] == "canonical-service-session-error"
                && event["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("client disconnected"))
        }) {
            break;
        }
        assert!(Instant::now() < deadline, "{}", service.diagnostics());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fs::read_dir(root.join("ops")).unwrap().count(), captured);

    let mut survivor = shared_service_client(root, 7002, &second_profile);
    let survivor_ticket = wait_queued(&mut service, &mut first, &mut survivor, 2);
    assert!(survivor_ticket > cancelled_ticket);
    fs::write(
        first_marker
            .parent()
            .unwrap()
            .join("shared-service-release"),
        b"released",
    )
    .unwrap();
    let (code, events, output) = first.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}");
    assert_shared_service_build(root, 7000, &events, &output, "A:143\n", "cold");

    let marker =
        wait_for_shared_service_marker(&root.join("ops"), "B", &mut service, &mut survivor);
    fs::write(
        marker.parent().unwrap().join("shared-service-release"),
        b"released",
    )
    .unwrap();
    let (code, events, output) = survivor.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}");
    assert_shared_service_build(root, 7002, &events, &output, "B:244\n", "cold");

    let warm = shared_service_client(root, 7003, &second_profile);
    let (code, events, output) = warm.finish(Duration::from_secs(180), false);
    assert_eq!(code, 0, "{output}");
    assert_shared_service_build(root, 7003, &events, &output, "B:244\n", "restored");
    service.shutdown(Duration::from_secs(15)).unwrap();
}

#[test]
fn canonical_shared_client_refuses_missing_service_before_namespace_or_state_acquisition() {
    let root = tempfile::Builder::new()
        .prefix("rabs-service-missing-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["source", "toolchain", "state", "ops", "tools"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.path().join(name))
            .unwrap();
    }
    write(
        root.path(),
        "config.toml",
        "[rabs]\nrelease_authorization='advisory'\n",
    );
    write(root.path(), "tools/rabs-wrap", "#!/bin/sh\nexit 99\n");
    fs::set_permissions(
        root.path().join("tools/rabs-wrap"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let profile = json!({
        "version":"canonical-compile-local-v1", "command":"build",
        "source_root":root.path().join("source"), "toolchain_root":root.path().join("toolchain"),
        "state_root":root.path().join("state"), "operation_root":root.path().join("ops"),
        "wrapper":root.path().join("tools/rabs-wrap"), "service_socket":root.path().join("missing.sock"),
    });
    let (code, events, output) = run(root.path(), 5100, &profile);
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("No such file or directory"), "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-compilation-started"
                || event["kind"] == "canonical-build-completed"),
        "{output}"
    );
    for name in ["state", "ops", "source", "toolchain"] {
        assert_eq!(
            fs::read_dir(root.path().join(name)).unwrap().count(),
            0,
            "missing service must not trigger local fallback: {output}"
        );
    }
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER"]
fn canonical_cargo_earns_cross_worktree_dependency_hits_and_invalidates_changed_source() {
    let (owner, mut profile) = native_fixture();
    let second = owner.path().join("source-b");
    let mut first_keys = None;
    // Production fixed sampling requires the initial result and two genuine
    // compiler comparisons. Every run has a fresh target; Cargo's own
    // fingerprints cannot satisfy any of these compiles or the subsequent hit.
    for number in 1..=3 {
        let (code, events, output) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "{output}");
        let keys = decisions(&events, "execute");
        assert_eq!(
            keys.len(),
            2,
            "both external crates must actually execute: {output}"
        );
        assert!(
            keys.contains_key("canonical_leaf") && keys.contains_key("canonical_dep"),
            "{output}"
        );
        if let Some(expected) = &first_keys {
            assert_eq!(
                &keys, expected,
                "canonical action identity changed between fresh targets"
            );
        } else {
            first_keys = Some(keys);
        }
        assert!(
            decisions(&events, "hit").is_empty(),
            "unearned hit: {output}"
        );
    }
    profile["source_root"] = json!(second);
    write(
        &second,
        "src/lib.rs",
        "pub fn answer()->u32 { canonical_dep::answer()+1 }\n",
    );
    let (code, events, output) = run(owner.path(), 4, &profile);
    assert_eq!(code, 0, "{output}");
    assert_eq!(
        decisions(&events, "hit"),
        first_keys.unwrap(),
        "cross-worktree reuse failed: {output}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["decision"] == "served")
            .count(),
        2,
        "hits were not installed: {output}"
    );
    assert!(
        decisions(&events, "execute").is_empty(),
        "warm dependency compiler ran: {output}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["decision"] == "hit" && event["crate"] == "canonical_app")
    );

    source(&second, 41);
    let (code, events, output) = run(owner.path(), 5, &profile);
    assert_eq!(code, 0, "{output}");
    assert!(
        decisions(&events, "execute").contains_key("canonical_leaf"),
        "changed source did not invalidate: {output}"
    );
    assert!(
        !decisions(&events, "hit").contains_key("canonical_leaf"),
        "stale changed-source hit: {output}"
    );

    // Active build scripts and procedural macros must now compile successfully.
    // Their operation cannot reuse the local cache populated above: project
    // code can reach the wrapper socket and must not claim local completions.
    write(
        &second,
        "optional-build/build.rs",
        r#"
use std::io::{BufRead, BufReader, Write};
fn main() {
    let mut stream = std::os::unix::net::UnixStream::connect(std::env::var_os("RABS_SOCKET_PATH").unwrap()).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut replies = BufReader::new(stream.try_clone().unwrap());
    writeln!(stream, "{{\"kind\":\"hello\",\"transport\":{{\"current\":1,\"minimum_compatible\":1}},\"application\":{{\"current\":1,\"minimum_compatible\":1}}}}").unwrap();
    let mut reply = String::new();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("hello-ok"));
    writeln!(stream, "{{\"kind\":\"rustc-request\",\"argv\":[\"/__rabs/toolchain/bin/rustc\",\"--crate-name=forged\"],\"cwd\":\"/__rabs/workspace\",\"env\":[],\"remote_protocol\":1,\"local_capture_allowed\":true}}").unwrap();
    reply.clear();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("canonical-project-executors-require-isolated-dependency-execution"));
    assert!(reply.contains("pass-through"));
    assert!(!reply.contains("\"attempt\""));
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(output.join("value.rs"), "pub const GENERATED: usize = 17;\n").unwrap();
    println!("cargo::warning=CANONICAL_BUILD_SCRIPT_EXECUTED_WITHOUT_LOCAL_CAPTURE");
    println!("cargo::rerun-if-changed=build.rs");
}
"#,
    );
    write(
        &second,
        "optional-build/src/lib.rs",
        "include!(concat!(env!(\"OUT_DIR\"), \"/value.rs\"));\n",
    );
    write(
        &second,
        "dev-macro/src/lib.rs",
        r#"
extern crate proc_macro;
#[proc_macro]
pub fn value(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    eprintln!("CANONICAL_PROC_MACRO_EXECUTED");
    "23usize".parse().unwrap()
}
"#,
    );
    write(
        &second,
        "src/lib.rs",
        r#"
pub fn answer() -> u32 { canonical_dep::answer() }
#[cfg(feature = "optional_build")]
const _: [(); 17] = [(); optional_build::GENERATED];
#[cfg(test)]
const _: [(); 23] = [(); dev_macro::value!()];
#[test]
fn must_not_execute() { panic!("canonical check ran a test"); }
"#,
    );
    for (number, selection) in [
        (6, json!({"lib":true, "features":["optional_build"]})),
        (7, json!({"tests":true})),
    ] {
        profile["selection"] = selection;
        let (code, events, output) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "executor-bearing compilation failed: {output}");
        assert!(
            output.contains(if number == 6 {
                "CANONICAL_BUILD_SCRIPT_EXECUTED_WITHOUT_LOCAL_CAPTURE"
            } else {
                "CANONICAL_PROC_MACRO_EXECUTED"
            }),
            "{output}"
        );
        assert!(
            output.contains("canonical-project-executors-require-isolated-dependency-execution"),
            "{output}"
        );
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "canonical-compilation-started"),
            "selected executor never reached canonical compilation: {output}"
        );
        assert!(
            decisions(&events, "execute").is_empty() && decisions(&events, "hit").is_empty(),
            "executor-bearing operation obtained local compiler authority: {output}"
        );
        assert!(
            !events.iter().any(|event| event["decision"] == "served"),
            "{output}"
        );
    }
    assert!(
        fs::read_dir(owner.path().join("ops"))
            .unwrap()
            .next()
            .is_none(),
        "completed operations retained mutable targets or live endpoints"
    );
}

fn explicit_environment_source(root: &Path) {
    write(
        root,
        "build.rs",
        r#"fn main() {
    assert!(std::env::var_os("AMBIENT_PROFILE_INPUT").is_none());
    assert_eq!(std::env::var("APPLICATION_EMPTY").unwrap(), "");
    assert_eq!(std::env::var("APPLICATION_LITERAL").unwrap(), "literal $HOME $(false) `false`\n雪");
    let value: u32 = std::env::var("APPLICATION_VALUE").unwrap().parse().unwrap();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("explicit-env.rs"), format!("const GENERATED_VALUE: u32 = {value};\n")).unwrap();
    println!("cargo::rerun-if-env-changed=APPLICATION_VALUE");
    println!("cargo::rerun-if-env-changed=APPLICATION_EMPTY");
    println!("cargo::rerun-if-env-changed=APPLICATION_LITERAL");
}
"#,
    );
    write(
        root,
        "src/lib.rs",
        r#"include!(concat!(env!("OUT_DIR"), "/explicit-env.rs"));
const COMPILED_VALUE: &str = env!("APPLICATION_VALUE");
const COMPILED_LITERAL: &str = env!("APPLICATION_LITERAL");
pub fn answer() -> u32 {
    assert!(option_env!("AMBIENT_PROFILE_INPUT").is_none());
    assert_eq!(env!("APPLICATION_EMPTY"), "");
    assert_eq!(COMPILED_LITERAL, "literal $HOME $(false) `false`\n雪");
    assert_eq!(COMPILED_VALUE.parse::<u32>().unwrap(), GENERATED_VALUE);
    canonical_dep::answer() + GENERATED_VALUE
}
pub fn verify_runtime() -> u32 {
    assert!(std::env::var_os("AMBIENT_PROFILE_INPUT").is_none());
    assert_eq!(std::env::var("APPLICATION_VALUE").unwrap(), COMPILED_VALUE);
    assert_eq!(std::env::var("APPLICATION_LITERAL").unwrap(), COMPILED_LITERAL);
    assert_eq!(std::env::var("APPLICATION_EMPTY").unwrap(), "");
    answer()
}
#[test]
fn explicit_profile_environment_reaches_test_runtime() {
    println!("EXPLICIT_ENV_TEST={}", verify_runtime());
}
"#,
    );
    write(
        root,
        "src/main.rs",
        r#"fn main() {
    if std::env::args().nth(1).as_deref() == Some("--verify-runtime") {
        println!("EXPLICIT_ENV_RUN={}", canonical_app::verify_runtime());
    } else {
        println!("{}", canonical_app::answer());
    }
}
"#,
    );
}

fn canonical_explicit_environment(shared: bool) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    for source in ["source-a", "source-b"] {
        explicit_environment_source(&root.join(source));
    }
    profile["command"] = json!("build");
    profile["env"] = json!({
        "APPLICATION_VALUE":"7",
        "APPLICATION_EMPTY":"",
        "APPLICATION_LITERAL":"literal $HOME $(false) `false`\n雪",
    });
    profile["target_cache"] = json!({
        "runtime_epoch":"explicit-environment-native-v1",
        "max_bytes":268435456,
        "max_families":8,
    });
    let ambient = [
        ("APPLICATION_VALUE".to_owned(), "999".to_owned()),
        (
            "AMBIENT_PROFILE_INPUT".to_owned(),
            "must-not-leak".to_owned(),
        ),
    ];
    let service = if shared {
        let socket = root.join("explicit-env-service.sock");
        let path = root.join("explicit-env-service.json");
        fs::write(
            &path,
            serde_json::to_vec(&json!({
                "version":"canonical-compile-service-v1", "state_root":root.join("state"),
                "socket":socket, "max_roots":1, "jobs_per_root":1,
            }))
            .unwrap(),
        )
        .unwrap();
        profile["service_socket"] = json!(socket);
        let mut command = shared_service_command(root);
        command
            .envs(ambient.iter().map(|(name, value)| (name, value)))
            .arg("--canonical-compile-service")
            .arg(path);
        let mut service = SharedServiceChild::spawn(root, "explicit-env-service", command);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            service.assert_running();
            if socket.exists()
                && service
                    .events()
                    .iter()
                    .any(|event| event["kind"] == "canonical-service-listening")
            {
                break;
            }
            assert!(Instant::now() < deadline, "{}", service.diagnostics());
            std::thread::sleep(Duration::from_millis(20));
        }
        Some(service)
    } else {
        None
    };

    // Same sources and flags, two exact environment families. The second
    // checkout must reuse the matching private state; an environment edit
    // must never reuse fingerprints from the previous compiler/build script.
    for (number, value, state) in [
        (6000, "7", "cold"),
        (6001, "7", "restored"),
        (6002, "8", "cold"),
        (6003, "7", "restored"),
    ] {
        if number != 6000 {
            profile["source_root"] = json!(root.join("source-b"));
        }
        profile["env"]["APPLICATION_VALUE"] = json!(value);
        let (code, events, output) = run_with_environment(root, number, &profile, &ambient);
        assert_eq!(code, 0, "{output}");
        let expected = format!("{}\n", 42 + value.parse::<u32>().unwrap());
        assert_shared_service_build(root, number, &events, &output, &expected, state);
        let workspace = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["name"] == "canonical_app"
            })
            .collect::<Vec<_>>();
        assert!(!workspace.is_empty(), "{output}");
        assert!(
            workspace
                .iter()
                .all(|event| event["fresh"] == (state == "restored")),
            "wrong Cargo freshness after explicit environment selection: {output}"
        );
    }

    profile["command"] = json!("test");
    profile["env"]["APPLICATION_VALUE"] = json!("8");
    profile["selection"] = json!({"lib":true,
        "test_filter":"explicit_profile_environment_reaches_test_runtime",
        "test_args":["--nocapture", "--test-threads=1"]});
    let (code, events, output) = run_with_environment(root, 6004, &profile, &ambient);
    assert_eq!(code, 0, "{output}");
    assert_test_execution(&events, "cold", true);
    assert!(output.contains("EXPLICIT_ENV_TEST=50"), "{output}");

    if let Some(service) = service {
        service.shutdown(Duration::from_secs(15)).unwrap();
    } else {
        profile["command"] = json!("run");
        profile["selection"] = json!({"run_args":["--verify-runtime"]});
        let (code, _, output) = run_with_environment(root, 6005, &profile, &ambient);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("EXPLICIT_ENV_RUN=50"), "{output}");
    }
}

#[test]
#[ignore = "requires real canonical bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; compiles build scripts, executes delivered binaries and test/run bodies with explicit environment inputs"]
fn canonical_explicit_environment_rebuilds_private_targets_and_reaches_cargo_descendants() {
    canonical_explicit_environment(false);
}

#[test]
#[ignore = "requires real canonical bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; exercises explicit client environment through one persistent canonical service"]
fn canonical_shared_environment_rebuilds_private_targets_without_ambient_service_inputs() {
    canonical_explicit_environment(true);
}

/// This exercises Cargo's private fingerprints, not shared action-cache
/// authorization: a warm build must report `fresh` even for workspace units,
/// while edits and feature changes still execute the affected compiler units.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; actual canonical target reuse and delivered executable validation"]
fn canonical_private_targets_reuse_relocated_builds_and_preserve_current_outputs() {
    use std::os::unix::fs::MetadataExt;

    let (owner, mut profile) = native_fixture();
    let second = owner.path().join("source-b");
    for name in ["source-a", "source-b"] {
        let root = owner.path().join(name);
        let manifest = root.join("Cargo.toml");
        fs::write(
            &manifest,
            format!(
                "{}\n[features]\nextra=[]\n",
                fs::read_to_string(&manifest).unwrap()
            ),
        )
        .unwrap();
        write(
            &root,
            "src/main.rs",
            "fn main(){println!(\"{}\",canonical_app::answer()+u32::from(cfg!(feature=\"extra\"))*100);}\n",
        );
    }
    profile["command"] = json!("build");
    profile["target_cache"] = json!({"runtime_epoch":"native-fixture-v1",
        "max_bytes":268435456, "max_families":2});

    let families = || {
        fs::read_dir(
            owner
                .path()
                .join("state/canonical-compile-v1/private-target-v2"),
        )
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<std::collections::BTreeSet<_>>()
    };

    let state = |events: &[Value], expected: &str| {
        let started = events
            .iter()
            .filter(|event| event["kind"] == "canonical-compilation-started")
            .collect::<Vec<_>>();
        assert_eq!(started.len(), 1);
        assert_eq!(started[0]["private_target_state"], expected, "{events:?}");
        assert_eq!(started[0]["workspace_cache"], false);
    };
    let freshness = |output: &str, dependencies: bool, workspace: bool| {
        let artifacts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event["reason"] == "compiler-artifact")
            .collect::<Vec<_>>();
        for (name, expected) in [
            ("canonical_leaf", dependencies),
            ("canonical_dep", dependencies),
            ("canonical_app", workspace),
        ] {
            let selected = artifacts
                .iter()
                .filter(|event| event["target"]["name"] == name)
                .collect::<Vec<_>>();
            assert!(
                !selected.is_empty(),
                "missing real Cargo artifact for {name}: {output}"
            );
            assert!(
                selected.iter().all(|event| event["fresh"] == expected),
                "unexpected Cargo freshness for {name}: {output}"
            );
        }
    };

    let (code, events, output) = run(owner.path(), 100, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "cold");
    freshness(&output, false, false);
    let (first_target, first_archives) = delivered_build(owner.path(), 100, &events, &output, 42);
    let initial_families = families();
    assert_eq!(initial_families.len(), 1);

    profile["source_root"] = json!(second);
    let (code, events, output) = run(owner.path(), 101, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, true);
    let (warm_target, warm_archives) = delivered_build(owner.path(), 101, &events, &output, 42);
    assert_ne!(first_target, warm_target);
    assert_eq!(first_archives, warm_archives);
    assert!(decisions(&events, "execute").is_empty());
    assert!(decisions(&events, "hit").is_empty());
    let first_binary = first_target.join("target/debug/canonical_app");
    let warm_binary = warm_target.join("target/debug/canonical_app");
    let first_inode = fs::metadata(&first_binary).unwrap();
    let warm_inode = fs::metadata(&warm_binary).unwrap();
    assert_ne!(
        (first_inode.dev(), first_inode.ino()),
        (warm_inode.dev(), warm_inode.ino())
    );
    fs::write(&first_binary, b"caller replaced its delivered binary").unwrap();

    let (code, events, output) = run(owner.path(), 102, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, true);
    delivered_build(owner.path(), 102, &events, &output, 42);

    write(
        &second,
        "src/lib.rs",
        "pub fn answer()->u32 { canonical_dep::answer()+1 }\n",
    );
    let (code, events, output) = run(owner.path(), 103, &profile);
    assert_eq!(code, 0, "{output}");
    // Code generation may consume source bytes absent from Cargo dep-info
    // (for example assembler .incbin inputs). Its private state is source-exact.
    state(&events, "cold");
    freshness(&output, false, false);
    delivered_build(owner.path(), 103, &events, &output, 43);
    let original_families = families()
        .difference(&initial_families)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(original_families.len(), 1);

    profile["selection"] = json!({"features":["extra"]});
    let (code, events, output) = run(owner.path(), 104, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, false);
    delivered_build(owner.path(), 104, &events, &output, 143);

    profile["command"] = json!("check");
    for number in [105, 106] {
        let (code, events, output) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "{output}");
        // Metadata-only checks have their own source-edit compatibility family.
        state(&events, if number == 105 { "cold" } else { "restored" });
        if number == 106 {
            freshness(&output, true, true);
        }
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "canonical-build-completed")
        );
    }

    // Checks use a separate source-edit policy. Returning to the exact build
    // family must recover the completed executable and every Cargo fingerprint.
    profile["command"] = json!("build");
    let (code, events, output) = run(owner.path(), 107, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, true);
    delivered_build(owner.path(), 107, &events, &output, 143);

    // Ambient host tools belong to the operator's runtime epoch. A changed
    // epoch cannot inherit Cargo's prior fingerprint state under the old one.
    profile["target_cache"]["runtime_epoch"] = json!("native-fixture-v2");
    let (code, events, output) = run(owner.path(), 108, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "cold");
    freshness(&output, false, false);
    delivered_build(owner.path(), 108, &events, &output, 143);

    // A rejected optional restore must not discard the adapter that captures
    // this command's successful cold Cargo output. The very next invocation
    // must be warm, including the workspace executable.
    let retained_families = families();
    assert_eq!(retained_families.len(), 2);
    let added = retained_families
        .difference(&original_families)
        .collect::<Vec<_>>();
    assert_eq!(added.len(), 1);
    let second_family = added[0].clone();
    let seed_binary = second_family.join("seed/target/debug/canonical_app");
    fs::write(&seed_binary, b"corrupted private target").unwrap();
    let (code, events, output) = run(owner.path(), 109, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "cold");
    freshness(&output, false, false);
    assert!(
        events.iter().any(|event| {
            event["kind"] == "canonical-target-state-unavailable" && event["stage"] == "restore"
        }),
        "corrupted seed was not refused: {output}"
    );
    delivered_build(owner.path(), 109, &events, &output, 143);

    let (code, events, output) = run(owner.path(), 110, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, true);
    delivered_build(owner.path(), 110, &events, &output, 143);

    // A return to a previous runtime family restores its own complete Cargo
    // state. Neither switching families nor repairing one corrupts the other.
    for (number, epoch) in [(111, "native-fixture-v1"), (112, "native-fixture-v2")] {
        profile["target_cache"]["runtime_epoch"] = json!(epoch);
        let (code, events, output) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "{output}");
        state(&events, "restored");
        freshness(&output, true, true);
        delivered_build(owner.path(), number, &events, &output, 143);
        assert_eq!(families(), retained_families);
    }

    // The third family exceeds the configured count. Evict only the older
    // successful family; keep the just-published state and the recent one.
    profile["target_cache"]["runtime_epoch"] = json!("native-fixture-v3");
    let (code, events, output) = run(owner.path(), 113, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "cold");
    freshness(&output, false, false);
    delivered_build(owner.path(), 113, &events, &output, 143);
    let retained = families();
    assert_eq!(retained.len(), 2);
    assert!(retained.contains(&second_family));
    assert!(retained.is_disjoint(&original_families));

    profile["target_cache"]["runtime_epoch"] = json!("native-fixture-v2");
    let (code, events, output) = run(owner.path(), 114, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "restored");
    freshness(&output, true, true);
    delivered_build(owner.path(), 114, &events, &output, 143);

    profile["target_cache"]["runtime_epoch"] = json!("native-fixture-v1");
    let (code, events, output) = run(owner.path(), 115, &profile);
    assert_eq!(code, 0, "{output}");
    state(&events, "cold");
    freshness(&output, false, false);
    delivered_build(owner.path(), 115, &events, &output, 143);
    assert_eq!(families().len(), 2);
}

/// A compiler error must preserve useful completed dependencies without ever
/// becoming a successful command, a cached failure, or a delivered build.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; failed Cargo commands must retain only quiescent private target state"]
fn canonical_private_targets_preserve_dependencies_after_compile_errors() {
    for command in ["check", "build"] {
        let (owner, mut profile) = native_fixture();
        let first = owner.path().join("source-a");
        let second = owner.path().join("source-b");
        let broken = "compile_error!(\"current workspace error must remain visible\");\npub fn answer()->u32 { canonical_dep::answer() }\n";
        for source in [&first, &second] {
            write(source, "src/lib.rs", broken);
        }
        profile["command"] = json!(command);
        profile["selection"] = json!({"lib":true});
        profile["target_cache"] = json!({"runtime_epoch":"native-compile-error-v1",
            "max_bytes":268435456});

        let assert_state = |events: &[Value], expected: &str| {
            let started = events
                .iter()
                .filter(|event| event["kind"] == "canonical-compilation-started")
                .collect::<Vec<_>>();
            assert_eq!(started.len(), 1, "{events:?}");
            assert_eq!(started[0]["command"], command);
            assert_eq!(started[0]["private_target_state"], expected);
            assert!(
                !events
                    .iter()
                    .any(|event| event["kind"] == "canonical-target-state-unavailable"),
                "private target retention was refused: {events:?}"
            );
        };
        let assert_dependencies = |output: &str, fresh: bool| {
            for name in ["canonical_leaf", "canonical_dep"] {
                let artifacts = output
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|event| {
                        event["reason"] == "compiler-artifact" && event["target"]["name"] == name
                    })
                    .collect::<Vec<_>>();
                assert_eq!(artifacts.len(), 1, "missing {name} artifact: {output}");
                assert_eq!(artifacts[0]["fresh"], fresh, "{name}: {output}");
            }
        };

        for (number, source, expected) in [
            (116, &first, "cold"),
            (117, &second, "restored"),
            (118, &first, "restored"),
        ] {
            // run() starts a new daemon process every time. Neither the caller's
            // worktree path nor a prior process supplies the retained state.
            profile["source_root"] = json!(source);
            let (code, events, output) = run(owner.path(), number, &profile);
            assert_eq!(code, 101, "{command}: {output}");
            assert!(
                output.contains("current workspace error must remain visible"),
                "the present compiler diagnostic was suppressed: {output}"
            );
            assert_state(&events, expected);
            assert_dependencies(&output, number != 116);
            assert!(
                !events
                    .iter()
                    .any(|event| event["kind"] == "canonical-build-completed"),
                "failed command delivered successful build outputs: {output}"
            );
            assert!(output.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|event| {
                    event["reason"] == "build-finished" && event["success"] == false
                })
            }));
            assert!(!output.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|event| {
                    event["reason"] == "compiler-artifact"
                        && event["target"]["name"] == "canonical_app"
                })
            }));
        }

        write(
            &first,
            "src/lib.rs",
            "pub fn answer()->u32 { canonical_dep::answer()+1 }\n",
        );
        let (code, events, output) = run(owner.path(), 119, &profile);
        assert_eq!(code, 0, "repair did not compile: {output}");
        assert!(
            !output.contains("current workspace error must remain visible"),
            "a prior compiler error was replayed after its source was fixed: {output}"
        );
        // Only pure metadata checks have source-edit compatibility. Codegen
        // remains source-exact even when the old target ended in a failure.
        assert_state(
            &events,
            if command == "check" {
                "restored"
            } else {
                "cold"
            },
        );
        assert_dependencies(&output, command == "check");
        let app = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["name"] == "canonical_app"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            app.len(),
            1,
            "missing repaired workspace artifact: {output}"
        );
        assert_eq!(app[0]["fresh"], false, "repair never executed: {output}");
        let (code, events, output) = run(owner.path(), 120, &profile);
        assert_eq!(code, 0, "{output}");
        assert_state(&events, "restored");
        assert_dependencies(&output, true);
        assert!(output.lines().any(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|event| {
                event["reason"] == "compiler-artifact"
                    && event["target"]["name"] == "canonical_app"
                    && event["fresh"] == true
            })
        }));
    }
}

fn assert_test_execution(events: &[Value], state: &str, executed: bool) {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{events:?}");
    assert_eq!(started[0]["command"], "test");
    assert_eq!(started[0]["private_target_state"], state, "{events:?}");
    assert_eq!(started[0]["test_execution"], executed);
    assert_eq!(started[0]["test_result_cache"], false);
    assert_eq!(started[0]["workspace_cache"], false);
    assert!(
        decisions(events, "execute").is_empty() && decisions(events, "hit").is_empty(),
        "project test code must not obtain local cache authority: {events:?}"
    );
    assert!(
        !events.iter().any(|event| event["decision"] == "served"),
        "{events:?}"
    );
    if executed {
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "canonical-build-completed"),
            "an executed test outcome must not be delivered as a compilation result"
        );
    }
}

fn test_harness_artifacts(output: &str) -> Vec<Value> {
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| {
            event["reason"] == "compiler-artifact"
                && event["target"]["name"] == "canonical_app"
                && event["profile"]["test"] == true
                && event["executable"].is_string()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        artifacts.len(),
        1,
        "missing selected test harness: {output}"
    );
    artifacts
}

/// Warm compiler artifacts may eliminate compilation, never a current test
/// execution. A counter in the writable private target makes the same harness
/// change from success to failure without changing any captured source byte.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; executes delivered and canonical Cargo test harnesses"]
fn canonical_cargo_tests_deliver_no_run_artifacts_and_execute_each_current_run() {
    let (owner, mut profile) = native_fixture();
    write(
        &owner.path().join("source-a"),
        "src/lib.rs",
        r#"pub fn answer() -> u32 { canonical_dep::answer() }
#[test]
fn current_test_execution() {
    use std::io::{BufRead, BufReader, Write};
    assert_eq!(answer(), 42);
    let mut stream = std::os::unix::net::UnixStream::connect(std::env::var_os("RABS_SOCKET_PATH").unwrap()).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut replies = BufReader::new(stream.try_clone().unwrap());
    writeln!(stream, "{{\"kind\":\"hello\",\"transport\":{{\"current\":1,\"minimum_compatible\":1}},\"application\":{{\"current\":1,\"minimum_compatible\":1}}}}").unwrap();
    let mut reply = String::new();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("hello-ok"));
    writeln!(stream, "{{\"kind\":\"rustc-request\",\"argv\":[\"/__rabs/toolchain/bin/rustc\",\"--crate-name=forged-test\"],\"cwd\":\"/__rabs/workspace\",\"env\":[],\"remote_protocol\":1,\"local_capture_allowed\":true}}").unwrap();
    reply.clear();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("canonical-project-executors-require-isolated-dependency-execution"));
    assert!(reply.contains("pass-through"));
    assert!(!reply.contains("\"attempt\""));
    let path = std::path::Path::new("/__rabs/out/cargo/test-executions");
    let previous: u32 = match std::fs::read_to_string(path) {
        Ok(value) => value.parse().unwrap(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("{error}"),
    };
    let current = previous + 1;
    std::fs::write(path, current.to_string()).unwrap();
    println!("CANONICAL_CURRENT_TEST_EXECUTION={current}");
    assert!(current < 3, "current test execution must report its present failure");
}
"#,
    );
    profile["command"] = json!("test");
    profile["target_cache"] = json!({"runtime_epoch":"native-tests-v1", "max_bytes":268435456});
    profile["selection"] = json!({"lib":true, "no_run":true});

    let (code, events, output) = run(owner.path(), 200, &profile);
    assert_eq!(code, 0, "{output}");
    assert_test_execution(&events, "cold", false);
    assert!(
        !output.contains("CANONICAL_CURRENT_TEST_EXECUTION="),
        "{output}"
    );
    let completed = events
        .iter()
        .filter(|event| event["kind"] == "canonical-build-completed")
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 1, "{output}");
    assert_eq!(completed[0]["command"], "test");
    assert_eq!(completed[0]["tests_executed"], false);
    assert_eq!(completed[0]["canonical_target"], "/__rabs/out/cargo");
    let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
    assert_eq!(fs::canonicalize(&target).unwrap(), target);
    let delivery_owner = target.parent().unwrap();
    assert_eq!(delivery_owner.parent().unwrap(), owner.path().join("ops"));
    assert_eq!(
        fs::read_dir(delivery_owner)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        [std::ffi::OsString::from("target")],
        "test delivery must retain only the completed target"
    );
    assert!(!target.join("test-executions").exists());
    let artifacts = test_harness_artifacts(&output);
    assert_eq!(artifacts[0]["fresh"], false, "{output}");
    let relative = Path::new(artifacts[0]["executable"].as_str().unwrap())
        .strip_prefix("/__rabs/out/cargo")
        .unwrap();
    let harness = target.join(relative);
    let metadata = fs::symlink_metadata(&harness).unwrap();
    assert!(
        metadata.is_file() && metadata.len() > 0 && metadata.permissions().mode() & 0o111 != 0,
        "no-run must deliver the actual linked Cargo test harness"
    );

    // Exercise the delivered executable without running its test body, which
    // needs the live canonical endpoint. Cargo's reported path, not a guessed
    // target layout, identifies the harness.
    let mut command = Command::new(&harness);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("--list")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = Instant::now();
    let listed = ManagedProcessGroup::spawn_command(command, Attribution::default())
        .unwrap()
        .wait_with_bounded_drain_budget(
            &DrainLimits::new(owner.path().join("delivered-test-list")),
            16 * 1024,
            || started.elapsed() > Duration::from_secs(10),
        )
        .unwrap();
    assert!(listed.status.success(), "{listed:?}");
    assert_eq!(listed.residual_group_members, 0);
    let mut listing = String::new();
    listed
        .stdout
        .reader()
        .unwrap()
        .read_to_string(&mut listing)
        .unwrap();
    assert!(
        listing.contains("current_test_execution: test"),
        "{listing}"
    );
    assert!(!target.join("test-executions").exists());

    profile["selection"] = json!({"lib":true, "test_filter":"current_test_execution",
        "test_args":["--nocapture","--test-threads=1"]});
    for current in 1..=4 {
        let (code, events, output) = run(owner.path(), 200 + current, &profile);
        assert_eq!(code, if current < 3 { 0 } else { 101 }, "{output}");
        assert_test_execution(&events, "restored", true);
        assert_eq!(
            test_harness_artifacts(&output)[0]["fresh"],
            true,
            "{output}"
        );
        assert!(
            output.contains(&format!("CANONICAL_CURRENT_TEST_EXECUTION={current}")),
            "fresh compilation state skipped or replayed a test execution: {output}"
        );
        assert_eq!(
            fs::read_to_string(sole_retained_target(owner.path()).join("test-executions")).unwrap(),
            current.to_string(),
            "both passing and failing test runs must retain only current private state"
        );
        assert!(!target.join("test-executions").exists());
    }
    assert_eq!(
        fs::read_dir(owner.path().join("ops")).unwrap().count(),
        1,
        "only the explicitly delivered no-run target may survive"
    );
}

/// A retained compiler target must never substitute for a fresh nextest run.
/// Identical captured inputs and runner options keep the same private family,
/// while the current test body changes its own result through writable state.
#[test]
#[ignore = "requires full canonical bubblewrap namespaces, RABS_CANONICAL_TEST_WRAPPER and a native toolchain containing an ordinary executable bin/cargo-nextest; runs real nextest bodies across private target restoration and failure"]
fn canonical_nextest_executes_current_tests_after_private_target_restore_and_preserves_failure() {
    let (owner, mut profile) = native_fixture();
    let nextest = Path::new(profile["toolchain_root"].as_str().unwrap()).join("bin/cargo-nextest");
    let metadata = fs::symlink_metadata(&nextest)
        .expect("the captured native toolchain must contain its real bin/cargo-nextest");
    assert!(
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        "nextest must be an ordinary captured executable, not an ambient tool or symlink"
    );
    let source = owner.path().join("source-a");
    write(
        &source,
        ".config/nextest.toml",
        "[profile.canonical]\ntest-threads = 1\nretries = 0\n",
    );
    write(
        &source,
        "src/lib.rs",
        r#"pub fn answer() -> u32 { canonical_dep::answer() }
#[test]
fn current_nextest_execution() {
    use std::io::{BufRead, BufReader, Write};
    assert_eq!(answer(), 42);
    assert_eq!(std::env::var("NEXTEST").unwrap(), "1");
    let mut stream = std::os::unix::net::UnixStream::connect(std::env::var_os("RABS_SOCKET_PATH").unwrap()).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut replies = BufReader::new(stream.try_clone().unwrap());
    writeln!(stream, "{{\"kind\":\"hello\",\"transport\":{{\"current\":1,\"minimum_compatible\":1}},\"application\":{{\"current\":1,\"minimum_compatible\":1}}}}").unwrap();
    let mut reply = String::new();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("hello-ok"));
    writeln!(stream, "{{\"kind\":\"rustc-request\",\"argv\":[\"/__rabs/toolchain/bin/rustc\",\"--crate-name=forged-nextest\"],\"cwd\":\"/__rabs/workspace\",\"env\":[],\"remote_protocol\":1,\"local_capture_allowed\":true}}").unwrap();
    reply.clear();
    replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("canonical-project-executors-require-isolated-dependency-execution"));
    assert!(reply.contains("pass-through"));
    assert!(!reply.contains("\"attempt\""));
    let path = std::path::Path::new("/__rabs/out/cargo/nextest-executions");
    let previous: u32 = match std::fs::read_to_string(path) {
        Ok(value) => value.parse().unwrap(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("{error}"),
    };
    let current = previous + 1;
    std::fs::write(path, current.to_string()).unwrap();
    println!("CANONICAL_CURRENT_NEXTEST_EXECUTION={current}");
    assert!(current < 3, "the current nextest body must report its present failure");
}
"#,
    );
    profile["command"] = json!("nextest");
    profile["target_cache"] = json!({"runtime_epoch":"native-nextest-v1", "max_bytes":268435456});
    profile["selection"] = json!({"lib":true, "runner_profile":"canonical",
        "filtersets":["test(current_nextest_execution)"], "test_args":["--nocapture"]});
    for current in 1..=4 {
        let (code, events, output) = run(owner.path(), 220 + current, &profile);
        // Nextest's native TEST_RUN_FAILED is 100, distinct from Cargo's 101.
        assert_eq!(code, if current < 3 { 0 } else { 100 }, "{output}");
        let started = events
            .iter()
            .filter(|event| event["kind"] == "canonical-compilation-started")
            .collect::<Vec<_>>();
        assert_eq!(started.len(), 1, "{output}");
        assert_eq!(started[0]["command"], "nextest", "{output}");
        assert_eq!(started[0]["test_execution"], true, "{output}");
        assert_eq!(started[0]["test_result_cache"], false, "{output}");
        assert_eq!(
            started[0]["private_target_state"],
            if current == 1 { "cold" } else { "restored" },
            "{output}"
        );
        assert!(
            decisions(&events, "execute").is_empty() && decisions(&events, "hit").is_empty(),
            "nextest project code must not obtain local compiler-cache authority: {output}"
        );
        assert!(
            !events.iter().any(|event| event["decision"] == "served"
                || event["kind"] == "canonical-build-completed"),
            "an executed nextest outcome must not become a cached pass or build delivery: {output}"
        );
        assert!(
            output.contains(&format!("CANONICAL_CURRENT_NEXTEST_EXECUTION={current}")),
            "private target restoration skipped or replayed the current nextest body: {output}"
        );
        assert_eq!(
            fs::read_to_string(sole_retained_target(owner.path()).join("nextest-executions"))
                .unwrap(),
            current.to_string(),
            "successful and failing nextest runs must retain only their current private state"
        );
    }
    assert_eq!(
        fs::read_dir(owner.path().join("ops")).unwrap().count(),
        0,
        "nextest execution must not retain a delivered target or runtime operation"
    );
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain with rustdoc and RABS_CANONICAL_TEST_WRAPPER; executes actual Cargo documentation tests"]
fn canonical_cargo_doctests_execute_with_captured_rustdoc_and_preserve_failures() {
    let (owner, mut profile) = native_fixture();
    let rustdoc = Path::new(profile["toolchain_root"].as_str().unwrap()).join("bin/rustdoc");
    let metadata = fs::symlink_metadata(rustdoc).unwrap();
    assert!(
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        "the captured native toolchain must contain its real rustdoc"
    );
    write(
        &owner.path().join("source-a"),
        "src/lib.rs",
        r#"/// The same compiled documentation example must execute on every request.
///
/// ```
/// assert_eq!(canonical_app::answer(), 42);
/// let path = std::path::Path::new("/__rabs/out/cargo/doctest-executions");
/// let previous: u32 = match std::fs::read_to_string(path) {
///     Ok(value) => value.parse().unwrap(),
///     Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
///     Err(error) => panic!("{error}"),
/// };
/// let current = previous + 1;
/// std::fs::write(path, current.to_string()).unwrap();
/// assert!(current < 3, "current documentation test must report its present failure");
/// ```
pub fn answer() -> u32 { canonical_dep::answer() }
"#,
    );
    profile["command"] = json!("test");
    profile["selection"] = json!({"doc":true, "test_args":["--nocapture","--test-threads=1"]});
    profile["target_cache"] = json!({"runtime_epoch":"native-doctests-v1", "max_bytes":268435456});
    for current in 1..=3 {
        let (code, events, output) = run(owner.path(), 210 + current, &profile);
        assert_eq!(code, if current < 3 { 0 } else { 101 }, "{output}");
        assert_test_execution(
            &events,
            if current == 1 { "cold" } else { "restored" },
            true,
        );
        assert_eq!(
            fs::read_to_string(sole_retained_target(owner.path()).join("doctest-executions"))
                .unwrap(),
            current.to_string(),
            "captured rustdoc must run this request's example despite warm compilation: {output}"
        );
        if current == 3 {
            assert!(
                output.contains("current documentation test must report its present failure"),
                "{output}"
            );
        }
    }
    assert!(
        fs::read_dir(owner.path().join("ops"))
            .unwrap()
            .next()
            .is_none(),
        "documentation tests must not retain operation owners or deliver test outcomes"
    );
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; executes EOF-only run and custom bench standalone and through the persistent service"]
fn canonical_closed_stdin_run_and_bench_execute_current_bodies_locally_and_in_service() {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("source-a");
    let manifest = fs::read_to_string(source.join("Cargo.toml")).unwrap();
    write(
        &source,
        "Cargo.toml",
        format!("{manifest}\n[[bench]]\nname='eof'\npath='benches/eof.rs'\nharness=false\n"),
    );
    let body = r#"use std::io::Read;
fn main() {
    assert_eq!(canonical_app::answer(), 42);
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    assert!(input.is_empty(), "closed input must supply EOF, not client bytes");
    let path = "/__rabs/out/cargo/closed-stdin-executions";
    let count: u32 = std::fs::read_to_string(path).ok().map(|value| value.parse().unwrap()).unwrap_or(0) + 1;
    std::fs::write(path, count.to_string()).unwrap();
    println!("CURRENT_CLOSED_STDIN_EXECUTION={count}");
    if std::env::args().any(|arg| arg == "--fail") { std::process::exit(7); }
}
"#;
    write(&source, "src/main.rs", body);
    write(&source, "benches/eof.rs", body);
    profile["stdin"] = json!("closed");
    profile["jobs"] = json!(1);
    profile["target_cache"] =
        json!({"runtime_epoch":"closed-stdin-native-v1", "max_bytes":268435456});
    let socket = root.join("closed-stdin-service.sock");
    let mut service = None;
    let mut number = 3200;
    for shared in [false, true] {
        if shared {
            let path = root.join("closed-stdin-service.json");
            fs::write(
                &path,
                serde_json::to_vec(&json!({
                    "version":"canonical-compile-service-v1", "state_root":root.join("state"),
                    "socket":socket, "max_roots":1, "jobs_per_root":1,
                }))
                .unwrap(),
            )
            .unwrap();
            let mut command = shared_service_command(root);
            command.arg("--canonical-compile-service").arg(path);
            let mut child = SharedServiceChild::spawn(root, "closed-stdin-service", command);
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                child.assert_running();
                if socket.exists()
                    && child
                        .events()
                        .iter()
                        .any(|event| event["kind"] == "canonical-service-listening")
                {
                    break;
                }
                assert!(Instant::now() < deadline, "{}", child.diagnostics());
                std::thread::sleep(Duration::from_millis(20));
            }
            profile["service_socket"] = json!(socket);
            service = Some(child);
        }
        for command in ["run", "bench"] {
            profile["command"] = json!(command);
            let mut previous = None;
            for fail in [false, true] {
                let arguments = if fail { json!(["--fail"]) } else { json!([]) };
                profile["selection"] = if command == "run" {
                    json!({"bin":["canonical_app"], "run_args":arguments})
                } else {
                    json!({"bench":["eof"], "test_args":arguments})
                };
                number += 1;
                let (code, events, output) = run_with_input(
                    root,
                    number,
                    &profile,
                    &[],
                    b"these client bytes must not reach the program\n",
                );
                assert_eq!(code == 0, !fail, "shared={shared}, {command}: {output}");
                let count: u32 = output
                    .lines()
                    .find_map(|line| line.strip_prefix("CURRENT_CLOSED_STDIN_EXECUTION="))
                    .unwrap_or_else(|| panic!("the current body did not execute: {output}"))
                    .parse()
                    .unwrap();
                if let Some(previous) = previous {
                    assert_eq!(count, previous + 1, "{output}");
                }
                previous = Some(count);
                let started = events
                    .iter()
                    .find(|event| event["kind"] == "canonical-compilation-started")
                    .unwrap();
                let result_cache = if command == "run" {
                    "program_result_cache"
                } else {
                    "benchmark_result_cache"
                };
                assert_eq!(started[result_cache], false);
                if fail {
                    assert_eq!(started["private_target_state"], "restored");
                }
            }
        }
    }
    service.unwrap().shutdown(Duration::from_secs(15)).unwrap();
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; executes captured-file run and custom test/bench standalone and through the persistent service"]
fn canonical_captured_stdin_run_test_and_bench_execute_current_bytes_locally_and_in_service() {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("source-a");
    let manifest = fs::read_to_string(source.join("Cargo.toml")).unwrap();
    write(
        &source,
        "Cargo.toml",
        format!(
            "{manifest}\n[[test]]\nname='captured'\npath='tests/captured.rs'\nharness=false\n\n[[bench]]\nname='captured'\npath='benches/captured.rs'\nharness=false\n"
        ),
    );
    let body = r#"use std::io::Read;
fn main() {
    assert_eq!(canonical_app::answer(), 42);
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let expected = std::fs::read("/__rabs/workspace/inputs/request.bin").unwrap();
    assert_eq!(input, expected, "stdin must contain the current captured file");
    let path = "/__rabs/out/cargo/captured-stdin-executions";
    let count: u32 = std::fs::read_to_string(path).ok().map(|value| value.parse().unwrap()).unwrap_or(0) + 1;
    std::fs::write(path, count.to_string()).unwrap();
    println!("CURRENT_CAPTURED_STDIN_EXECUTION={count}");
    println!("CAPTURED_STDIN_BYTES={}", input.len());
    if std::env::args().any(|arg| arg == "--fail") { std::process::exit(7); }
}
"#;
    write(&source, "src/main.rs", body);
    write(&source, "benches/captured.rs", body);
    write(&source, "tests/captured.rs", body);
    write(&source, "inputs/request.bin", b"captured\0input\xff\n");
    profile["stdin_file"] = json!("inputs/request.bin");
    profile["jobs"] = json!(1);
    profile["target_cache"] =
        json!({"runtime_epoch":"captured-stdin-native-v1", "max_bytes":268435456});
    let socket = root.join("captured-stdin-service.sock");
    let mut service = None;
    let mut number = 3400;
    for shared in [false, true] {
        if shared {
            let path = root.join("captured-stdin-service.json");
            fs::write(
                &path,
                serde_json::to_vec(&json!({
                    "version":"canonical-compile-service-v1", "state_root":root.join("state"),
                    "socket":socket, "max_roots":1, "jobs_per_root":1,
                }))
                .unwrap(),
            )
            .unwrap();
            let mut command = shared_service_command(root);
            command.arg("--canonical-compile-service").arg(path);
            let mut child = SharedServiceChild::spawn(root, "captured-stdin-service", command);
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                child.assert_running();
                if socket.exists()
                    && child
                        .events()
                        .iter()
                        .any(|event| event["kind"] == "canonical-service-listening")
                {
                    break;
                }
                assert!(Instant::now() < deadline, "{}", child.diagnostics());
                std::thread::sleep(Duration::from_millis(20));
            }
            profile["service_socket"] = json!(socket);
            service = Some(child);
        }
        for command in ["run", "test", "bench"] {
            profile["command"] = json!(command);
            write(&source, "inputs/request.bin", b"captured\0input\xff\n");
            let mut previous = None;
            for (attempt, fail) in [false, true, false].into_iter().enumerate() {
                if attempt == 2 {
                    write(&source, "inputs/request.bin", b"changed current bytes\n");
                }
                let arguments = if fail { json!(["--fail"]) } else { json!([]) };
                profile["selection"] = match command {
                    "run" => json!({"bin":["canonical_app"], "run_args":arguments}),
                    "test" => json!({"test":["captured"], "test_args":arguments}),
                    _ => json!({"bench":["captured"], "test_args":arguments}),
                };
                number += 1;
                let (code, events, output) = run_with_input(
                    root,
                    number,
                    &profile,
                    &[],
                    b"ambient client input must not be consumed\n",
                );
                assert_eq!(code == 0, !fail, "shared={shared}, {command}: {output}");
                let count: u32 = output
                    .lines()
                    .find_map(|line| line.strip_prefix("CURRENT_CAPTURED_STDIN_EXECUTION="))
                    .unwrap_or_else(|| panic!("the current body did not execute: {output}"))
                    .parse()
                    .unwrap();
                if attempt == 1 {
                    assert_eq!(count, previous.unwrap() + 1, "{output}");
                }
                previous = Some(count);
                assert!(
                    output.contains(&format!(
                        "CAPTURED_STDIN_BYTES={}",
                        fs::metadata(source.join("inputs/request.bin"))
                            .unwrap()
                            .len()
                    )),
                    "{output}"
                );
                let started = events
                    .iter()
                    .find(|event| event["kind"] == "canonical-compilation-started")
                    .unwrap();
                assert_eq!(started["test_result_cache"], false);
                assert_eq!(started["program_result_cache"], false);
                assert_eq!(started["benchmark_result_cache"], false);
                if attempt == 1 {
                    assert_eq!(started["private_target_state"], "restored");
                }
            }
        }
    }
    service.unwrap().shutdown(Duration::from_secs(15)).unwrap();
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; executes current programs with inherited input and private Cargo freshness"]
fn canonical_cargo_run_preserves_default_target_input_arguments_and_every_current_exit() {
    let (owner, mut profile) = native_fixture();
    let source = owner.path().join("source-a");
    let manifest = fs::read_to_string(source.join("Cargo.toml")).unwrap();
    write(
        &source,
        "Cargo.toml",
        manifest.replacen("[package]", "[package]\ndefault-run='canonical_app'", 1),
    );
    write(
        &source,
        "src/bin/unselected.rs",
        "compile_error!(\"run selected the wrong binary\"); fn main() {}\n",
    );
    write(
        &source,
        "src/main.rs",
        r#"use std::io::{BufRead, BufReader, Read, Write};
fn main() {
    assert_eq!(canonical_app::answer(), 42);
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    assert_eq!(&args[..4], &["--literal", "", "雪", "line\nvalue"]);
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    assert_eq!(input, "current program input\n");
    let mut stream = std::os::unix::net::UnixStream::connect(std::env::var_os("RABS_SOCKET_PATH").unwrap()).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut replies = BufReader::new(stream.try_clone().unwrap());
    writeln!(stream, "{{\"kind\":\"hello\",\"transport\":{{\"current\":1,\"minimum_compatible\":1}},\"application\":{{\"current\":1,\"minimum_compatible\":1}}}}").unwrap();
    let mut reply = String::new(); replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("hello-ok"));
    writeln!(stream, "{{\"kind\":\"rustc-request\",\"argv\":[\"/__rabs/toolchain/bin/rustc\",\"--crate-name=forged-run\"],\"cwd\":\"/__rabs/workspace\",\"env\":[],\"remote_protocol\":1,\"local_capture_allowed\":true}}").unwrap();
    reply.clear(); replies.read_line(&mut reply).unwrap();
    assert!(reply.contains("canonical-project-executors-require-isolated-dependency-execution"));
    assert!(!reply.contains("\"attempt\""));
    let path = "/__rabs/out/cargo/program-executions";
    let count: u32 = std::fs::read_to_string(path).ok().map(|value| value.parse().unwrap()).unwrap_or(0) + 1;
    std::fs::write(path, count.to_string()).unwrap();
    println!("CURRENT_PROGRAM_EXECUTION={count}");
    if args.iter().any(|arg| arg == "--fail") { std::process::exit(7); }
}
"#,
    );
    profile["command"] = json!("run");
    profile["selection"] = json!({"run_args":["--literal", "", "雪", "line\nvalue"]});
    profile["target_cache"] = json!({"runtime_epoch":"native-run-v1", "max_bytes":268435456});
    for number in 1..=4 {
        if number == 3 {
            profile["selection"]["run_args"]
                .as_array_mut()
                .unwrap()
                .push(json!("--fail"));
        }
        let (code, events, output) = run_with_input(
            owner.path(),
            3000 + number,
            &profile,
            &[],
            b"current program input\n",
        );
        assert_eq!(code, if number < 3 { 0 } else { 7 }, "{output}");
        let started = events
            .iter()
            .find(|event| event["kind"] == "canonical-compilation-started")
            .unwrap();
        assert_eq!(started["run_execution"], true);
        assert_eq!(started["program_result_cache"], false);
        assert_eq!(
            started["private_target_state"],
            if number == 1 { "cold" } else { "restored" }
        );
        assert!(
            decisions(&events, "execute").is_empty() && decisions(&events, "hit").is_empty(),
            "{output}"
        );
        assert!(
            !events.iter().any(|event| event["decision"] == "served"
                || event["kind"] == "canonical-build-completed"),
            "{output}"
        );
        assert!(
            output.contains(&format!("CURRENT_PROGRAM_EXECUTION={number}")),
            "{output}"
        );
        assert_eq!(
            fs::read_to_string(sole_retained_target(owner.path()).join("program-executions"))
                .unwrap(),
            number.to_string()
        );
        let binary = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["kind"] == json!(["bin"])
            })
            .unwrap();
        assert_eq!(binary["fresh"], number != 1, "{output}");
    }
    assert!(
        fs::read_dir(owner.path().join("ops"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER; executes custom benchmarks and verifies no-run delivery plus warm execution"]
fn canonical_cargo_bench_delivers_no_run_then_executes_each_current_custom_harness() {
    let (owner, mut profile) = native_fixture();
    let source = owner.path().join("source-a");
    let manifest = fs::read_to_string(source.join("Cargo.toml")).unwrap();
    write(
        &source,
        "Cargo.toml",
        format!("{manifest}\n[[bench]]\nname='timing'\npath='benches/timing.rs'\nharness=false\n"),
    );
    write(
        &source,
        "benches/timing.rs",
        r#"fn main() {
    assert_eq!(canonical_app::answer(), 42);
    assert!(!cfg!(debug_assertions), "bench lost its default release profile");
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    assert!(args.iter().any(|arg| arg == "selected"));
    assert!(args.windows(3).any(|args| args == ["--literal", "", "雪"]));
    let path = "/__rabs/out/cargo/benchmark-executions";
    let count: u32 = std::fs::read_to_string(path).ok().map(|value| value.parse().unwrap()).unwrap_or(0) + 1;
    std::fs::write(path, count.to_string()).unwrap();
    println!("CURRENT_BENCHMARK_EXECUTION={count}");
    if count >= 3 { std::process::exit(11); }
}
"#,
    );
    profile["command"] = json!("bench");
    profile["selection"] = json!({"bench":["timing"], "no_run":true});
    profile["target_cache"] = json!({"runtime_epoch":"native-bench-v1", "max_bytes":268435456});
    let (code, events, output) = run(owner.path(), 3100, &profile);
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains("CURRENT_BENCHMARK_EXECUTION="), "{output}");
    let delivered = events
        .iter()
        .find(|event| event["kind"] == "canonical-build-completed")
        .unwrap();
    assert_eq!(delivered["command"], "bench");
    let delivered_target = PathBuf::from(delivered["target_directory"].as_str().unwrap());
    assert!(!delivered_target.join("benchmark-executions").exists());
    let benchmark = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["reason"] == "compiler-artifact" && event["target"]["name"] == "timing")
        .unwrap();
    let relative = Path::new(benchmark["executable"].as_str().unwrap())
        .strip_prefix("/__rabs/out/cargo")
        .unwrap();
    let executable = fs::symlink_metadata(delivered_target.join(relative)).unwrap();
    assert!(
        executable.is_file()
            && executable.len() > 0
            && executable.permissions().mode() & 0o111 != 0
    );
    profile["selection"] =
        json!({"bench":["timing"], "test_filter":"selected", "test_args":["--literal", "", "雪"]});
    for number in 1..=4 {
        let (code, events, output) = run(owner.path(), 3100 + number, &profile);
        if number < 3 {
            assert_eq!(code, 0, "{output}");
        } else {
            assert_ne!(code, 0, "{output}");
        }
        let started = events
            .iter()
            .find(|event| event["kind"] == "canonical-compilation-started")
            .unwrap();
        assert_eq!(started["benchmark_execution"], true);
        assert_eq!(started["benchmark_result_cache"], false);
        assert_eq!(started["private_target_state"], "restored");
        assert!(
            decisions(&events, "execute").is_empty() && decisions(&events, "hit").is_empty(),
            "{output}"
        );
        assert!(
            !events.iter().any(|event| event["decision"] == "served"
                || event["kind"] == "canonical-build-completed"),
            "{output}"
        );
        assert!(
            output.contains(&format!("CURRENT_BENCHMARK_EXECUTION={number}")),
            "{output}"
        );
        assert_eq!(
            fs::read_to_string(sole_retained_target(owner.path()).join("benchmark-executions"))
                .unwrap(),
            number.to_string()
        );
        assert!(!delivered_target.join("benchmark-executions").exists());
    }
}

fn sole_retained_target(root: &Path) -> PathBuf {
    let families = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(
        families.len(),
        1,
        "this test must retain one compatible family"
    );
    let target = families[0].join("seed/target");
    assert!(target.is_dir(), "the family must have a committed target");
    target
}

fn read_bounded(path: &Path) -> Vec<u8> {
    const MAXIMUM: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .unwrap()
        .take(MAXIMUM + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(
        bytes.len() as u64 <= MAXIMUM,
        "oversized fixture file: {}",
        path.display()
    );
    bytes
}

// Other native integration binaries have private certificate fixtures. Keep
// this one limited to a CA and the identities consumed by the production
// outward-worker transport; every OpenSSL process has a finite group lifetime.
fn native_certificates(root: &Path, workers: &[&str]) -> (TlsFiles, Vec<TlsFiles>) {
    fs::create_dir(root).unwrap();
    let openssl = |name: &str, arguments: &[&str]| {
        let mut command = Command::new("/usr/bin/openssl");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir(root)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = Instant::now();
        let output = ManagedProcessGroup::spawn_command(command, Attribution::default())
            .unwrap()
            .wait_with_bounded_drain_budget(
                &DrainLimits::new(root.join(format!("drain-{name}"))),
                1024 * 1024,
                || started.elapsed() > Duration::from_secs(20),
            )
            .unwrap();
        let mut stderr = String::new();
        output
            .stderr
            .reader()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(output.status.success(), "OpenSSL {name}: {stderr}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "OpenSSL {name} timed out"
        );
        assert_eq!(output.residual_group_members, 0);
    };
    openssl(
        "ca",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=Canonical dependency test CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    for (index, name) in std::iter::once("coordinator")
        .chain(workers.iter().copied())
        .enumerate()
    {
        let usage = if index == 0 {
            "serverAuth"
        } else {
            "clientAuth"
        };
        let serial = (index + 2).to_string();
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let certificate = format!("{name}.pem");
        let extensions = format!("{name}.ext");
        openssl(
            &format!("{name}-request"),
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/CN=localhost",
                "-keyout",
                &key,
                "-out",
                &csr,
            ],
        );
        fs::write(root.join(&extensions), format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\nsubjectAltName=DNS:localhost\n")).unwrap();
        openssl(
            &format!("{name}-sign"),
            &[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-set_serial",
                &serial,
                "-days",
                "1",
                "-sha256",
                "-extfile",
                &extensions,
                "-out",
                &certificate,
            ],
        );
    }
    let files = |name: &str| TlsFiles {
        ca: root.join("ca.pem"),
        certificate: root.join(format!("{name}.pem")),
        private_key: root.join(format!("{name}.key")),
    };
    (
        files("coordinator"),
        workers.iter().map(|name| files(name)).collect(),
    )
}

struct NativeWorker {
    process: Option<ManagedProcessGroup>,
    state: PathBuf,
    temporary: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
    drain: PathBuf,
}

impl NativeWorker {
    fn start(root: &Path) -> (Self, Vec<(String, String)>) {
        const ID: &str = "canonical-dependency-worker";
        let (coordinator, workers) = native_certificates(&root.join("credentials"), &["worker"]);
        Self::start_with_identity(root, ID, &coordinator, &workers[0], None)
    }

    fn start_with_identity(
        root: &Path,
        id: &str,
        coordinator: &TlsFiles,
        worker: &TlsFiles,
        toolchain_cache: Option<&Path>,
    ) -> (Self, Vec<(String, String)>) {
        let binary = fs::canonicalize(
            std::env::var_os("RABS_TEST_WORKER_BIN")
                .expect("set RABS_TEST_WORKER_BIN to the matching native rabs-wkr"),
        )
        .unwrap();
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap().to_string();
        let pin: String = worker
            .local_identity()
            .unwrap()
            .fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let environment = vec![
            ("RABS_DEPENDENCY_WORKER_LISTEN".into(), address.clone()),
            ("RABS_DEPENDENCY_WORKER_ID".into(), id.into()),
            ("RABS_DEPENDENCY_WORKER_SPKI_SHA256".into(), pin),
            (
                "RABS_COORD_TLS_CA".into(),
                coordinator.ca.display().to_string(),
            ),
            (
                "RABS_COORD_TLS_CERT".into(),
                coordinator.certificate.display().to_string(),
            ),
            (
                "RABS_COORD_TLS_KEY".into(),
                coordinator.private_key.display().to_string(),
            ),
        ];
        let state = root.join("worker-state");
        let temporary = root.join("worker-tmp");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&temporary)
            .unwrap();
        let stdout = root.join("worker.stdout");
        let stderr = root.join("worker.stderr");
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &temporary)
            .args(["--coordinator", &address, "--worker-id", id])
            .env("RABS_WORKER_STATE_DIR", &state)
            .env(
                "RABS_WORKER_TOOLCHAIN_CACHE_BYTES",
                rabs_sandbox::toolchain_dataset::ToolchainLimits::default()
                    .max_bytes
                    .to_string(),
            )
            .env("RABS_WORKER_TLS_CA", &worker.ca)
            .env("RABS_WORKER_TLS_CERT", &worker.certificate)
            .env("RABS_WORKER_TLS_KEY", &worker.private_key)
            .env("RABS_WORKER_TLS_SERVER_NAME", "localhost")
            .stdin(Stdio::null())
            .stdout(fs::File::create(&stdout).unwrap())
            .stderr(fs::File::create(&stderr).unwrap());
        if let Some(cache) = toolchain_cache {
            command.env("RABS_WORKER_TOOLCHAIN_CACHE_DIR", cache);
        }
        // A collision now fails authenticated admission; a foreign listener
        // cannot satisfy this freshly generated worker/coordinator identity.
        drop(reserved);
        let process = ManagedProcessGroup::spawn_command(command, Attribution::default()).unwrap();
        (
            Self {
                process: Some(process),
                state,
                temporary,
                stdout,
                stderr,
                drain: root.join("worker-stop"),
            },
            environment,
        )
    }

    /// Called only after stopping a fresh worker, whose empty request journal
    /// excludes an earlier execution and whose launch has no durable cache.
    /// Missing bytes in its private upload tree are stronger evidence than an
    /// empty journal: the sender cannot have received the required ready reply
    /// and started writing an execution frame that has not been journaled yet.
    fn assert_fresh_toolchain_upload_incomplete(&self, source: &Path) {
        let mut pending = vec![PathBuf::new()];
        let mut required: Option<(PathBuf, u64)> = None;
        while let Some(relative) = pending.pop() {
            let metadata = fs::symlink_metadata(source.join(&relative)).unwrap();
            if metadata.is_dir() {
                for entry in fs::read_dir(source.join(&relative)).unwrap() {
                    pending.push(relative.join(entry.unwrap().file_name()));
                }
            } else if metadata.is_file()
                && metadata.len() != 0
                && required.as_ref().is_none_or(|(last, _)| relative > *last)
            {
                required = Some((relative, metadata.len()));
            }
        }
        let (relative, bytes) = required.expect("the native toolchain must contain file bytes");
        let mut uploads = 0;
        for entry in fs::read_dir(&self.temporary).unwrap() {
            let entry = entry.unwrap();
            if !entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"rabs-toolchain-upload-")
            {
                continue;
            }
            uploads += 1;
            assert!(entry.file_type().unwrap().is_dir());
            let member = entry.path().join("dataset").join(&relative);
            match fs::symlink_metadata(&member) {
                Ok(metadata) => assert!(
                    metadata.is_file() && metadata.len() < bytes,
                    "the test missed the incomplete upload window: {}",
                    member.display()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("cannot inspect {}: {error}", member.display()),
            }
        }
        assert!(uploads <= 1, "a fresh worker must own at most one upload");
    }

    fn events(&self) -> Vec<Value> {
        [&self.stdout, &self.stderr]
            .into_iter()
            .flat_map(|path| {
                String::from_utf8(read_bounded(path))
                    .unwrap()
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn completed_receipt(&mut self) -> Value {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                self.process
                    .as_mut()
                    .unwrap()
                    .leader_try_wait()
                    .unwrap()
                    .is_none(),
                "native worker exited: {}",
                String::from_utf8_lossy(&read_bounded(&self.stderr))
            );
            if self.state.join("requests.json").is_file() {
                let state: Value =
                    serde_json::from_slice(&read_bounded(&self.state.join("requests.json")))
                        .unwrap();
                let last = &state["last"];
                if last["resolved"] == true && last["receipt"]["retained_result_released"] == true {
                    assert_eq!(last["receipt"]["executed"], true);
                    assert_eq!(last["receipt"]["exit_code"], 0);
                    assert_eq!(last["receipt"]["residual_group_members"], 0);
                    assert!(last["receipt"]["stop_reason"].is_null());
                    return last.clone();
                }
            }
            assert!(
                Instant::now() < until,
                "worker result did not settle: {:?}",
                self.events()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn finish(mut self) {
        let output = self
            .process
            .take()
            .unwrap()
            .wait_with_bounded_drain_budget(&DrainLimits::new(&self.drain), 0, || true)
            .unwrap();
        assert_eq!(
            output.residual_group_members, 0,
            "native worker outlived its test owner"
        );
    }
}

impl Drop for NativeWorker {
    fn drop(&mut self) {
        if let Some(process) = self.process.take() {
            let _ =
                process.wait_with_bounded_drain_budget(&DrainLimits::new(&self.drain), 0, || true);
        }
    }
}

fn assert_answer(root: &Path, answer: u32, workspace_edit: bool) {
    write(
        root,
        "src/lib.rs",
        format!(
            "#[cfg(not(feature=\"remote_workspace\"))]\ncompile_error!(\"selected workspace feature was lost\");\nconst _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\nconst _: &str = include_str!(\"../workspace-readme.txt\");\nconst _: [(); {answer}] = [(); canonical_dep::answer() as usize];\npub fn answer()->u32 {{ canonical_dep::answer()+{} }}\n",
            u32::from(workspace_edit)
        ),
    );
}

fn workspace_execution_feature(root: &Path) {
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    write(
        root,
        "Cargo.toml",
        format!("{manifest}\n[features]\nremote_workspace=[]\n"),
    );
    write(
        root,
        "workspace-readme.txt",
        "retained workspace input outside src\n",
    );
    fs::create_dir_all(root.join("empty-workspace/nested")).unwrap();
}

/// Keep fresh-execution fixtures outside closed generated-only classes through
/// this unit's retained native search directory and its exact Cargo directive.
fn add_native_search_workspace_input(root: &Path, warning: &str) {
    write(
        root,
        "build.rs",
        format!(
            r#"fn main() {{
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("fresh_input.rs"), "pub const GENERATED_FRESH_INPUT: usize = 17;\n").unwrap();
    std::fs::create_dir_all(out.join("native")).unwrap();
    println!("cargo::rustc-link-search=native={{}}", out.join("native").display());
    println!("cargo:warning={warning}");
}}
"#,
        ),
    );
    let source = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    write(
        root,
        "src/lib.rs",
        format!("{source}\ninclude!(concat!(env!(\"OUT_DIR\"), \"/fresh_input.rs\"));\n"),
    );
}

fn distinct_check_binary(root: &Path) {
    // Keep one binary with an independently observable crate name. The build
    // variants retain canonical_app as their linked executable.
    write(
        root,
        "Cargo.toml",
        "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[dependencies]\ncanonical_dep='=1.0.0'\noptional_build={path='optional-build',optional=true}\n[dev-dependencies]\ndev_macro={path='dev-macro'}\n[features]\nremote_workspace=[]\n[[bin]]\nname='canonical_cli'\npath='src/main.rs'\n",
    );
}

/// Read the real production store only after the canonical driver has exited.
/// A successful fresh workspace compile may retain CAS byte objects, but must
/// never create an action publication, serving record or replay qualification.
fn assert_fresh_workspace_execution(
    root: &Path,
    events: &[Value],
    output: &str,
    name: &str,
    key: &str,
    observed: &mut BTreeMap<String, BTreeSet<String>>,
) -> String {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let key = key.to_owned();
    assert!(
        events.iter().any(|event| {
            event["kind"] == "rabsd-live-dependency"
                && event["decision"] == "remote-offer"
                && event["crate"] == name
                && event["key"] == key
        }),
        "the actual workspace unit {name} was not offered remotely: {output}"
    );
    assert!(
        events.iter().any(|event| {
            event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == key
        }),
        "workspace unit {name} did not complete through the worker: {output}"
    );
    assert!(
        !decisions(events, "hit").contains_key(name),
        "workspace result was replayed: {output}"
    );
    assert!(
        !decisions(events, "execute").contains_key(name),
        "workspace result used local cache capture: {output}"
    );
    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    let published = store.published_manifest_key_str(&key).unwrap();
    assert!(
        published.is_none(),
        "workspace result was published: key={key}, manifest={published:?}\n{output}"
    );
    assert!(
        !store.has_serving_state_key(&key).unwrap(),
        "workspace gained a serving record"
    );
    assert!(
        !store.has_evidence_key(&key).unwrap(),
        "workspace gained publication evidence"
    );
    assert!(
        store
            .query(
                "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                &[SqlValue::Text(key.clone())],
            )
            .unwrap()
            .is_empty(),
        "workspace gained replay verification samples"
    );
    assert!(
        store
            .query(
                "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
                &[
                    SqlValue::Text(rabsd::coord::live_dependency::LIVE_TRANSCRIPT_RECEIPT.into()),
                    SqlValue::Text(key.clone()),
                ],
            )
            .unwrap()
            .is_empty(),
        "workspace transcript was indexed for cache replay"
    );
    let attempts = store
        .query(
            "SELECT a.id_hex FROM action_attempts a JOIN action_generations g \
         ON a.generation_hex = g.id_hex WHERE g.action_key = ?1 ORDER BY a.id_hex",
            &[SqlValue::Text(key.clone())],
        )
        .unwrap()
        .into_iter()
        .map(|row| {
            let [SqlValue::Text(attempt)] = row.as_slice() else {
                panic!("unexpected workspace execution attempt row: {row:?}");
            };
            attempt.clone()
        })
        .collect::<BTreeSet<_>>();
    assert!(
        !attempts.is_empty(),
        "workspace completion lacks an actual admitted attempt"
    );
    if let Some(previous) = observed.insert(key.clone(), attempts.clone()) {
        assert!(attempts.is_superset(&previous));
        assert_eq!(
            attempts.len(),
            previous.len() + 1,
            "an identical workspace request must acquire a fresh attempt"
        );
    }
    key
}

fn assert_fresh_workspace_units(
    root: &Path,
    events: &[Value],
    output: &str,
    names: &[&str],
    observed: &mut BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, String> {
    let offered = decisions(events, "remote-offer");
    names
        .iter()
        .map(|name| {
            let key = offered
                .get(*name)
                .unwrap_or_else(|| panic!("workspace unit {name} was not offered: {output}"));
            (
                name.to_string(),
                assert_fresh_workspace_execution(root, events, output, name, key, observed),
            )
        })
        .collect()
}

/// Resolve Cargo's actual artifact records into the retained target tree.
/// The pinned Cargo uses per-unit build directories; guessing `debug/deps`
/// misses valid outputs and would never exercise the worker/cache assertions.
fn delivered_cargo_outputs(target: &Path, output: &str, name: &str, suffix: &str) -> Vec<PathBuf> {
    output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact" && event["target"]["name"] == name)
        .flat_map(|event| event["filenames"].as_array().unwrap().clone())
        .filter_map(|filename| {
            let filename = PathBuf::from(filename.as_str().unwrap());
            (filename
                .extension()
                .and_then(|extension| extension.to_str())
                == Some(suffix))
            .then_some(filename)
        })
        .map(|filename| {
            let relative = filename.strip_prefix("/__rabs/out/cargo").unwrap();
            assert!(
                !relative.as_os_str().is_empty()
                    && relative
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_))),
                "Cargo reported an escaping artifact: {}",
                filename.display()
            );
            let physical = target.join(relative);
            assert_eq!(
                fs::canonicalize(&physical).unwrap(),
                physical,
                "Cargo output must resolve inside its ordinary retained target tree"
            );
            assert!(fs::symlink_metadata(&physical).unwrap().is_file());
            physical
        })
        .collect()
}

/// Validate the delivered user output, including a real executable consuming
/// the remotely produced or replayed archives. The driver may retain only the
/// target tree after its coordinator, wrapper sessions and compiler have drained.
fn delivered_build(
    root: &Path,
    number: u32,
    events: &[Value],
    output: &str,
    answer: u32,
) -> (PathBuf, BTreeMap<String, Vec<u8>>) {
    delivered_build_with_dependencies(
        root,
        number,
        events,
        output,
        answer,
        &["canonical_leaf", "canonical_dep"],
    )
}

fn delivered_build_with_dependencies(
    root: &Path,
    number: u32,
    events: &[Value],
    output: &str,
    answer: u32,
    dependencies: &[&str],
) -> (PathBuf, BTreeMap<String, Vec<u8>>) {
    let completed = events
        .iter()
        .filter(|event| event["kind"] == "canonical-build-completed")
        .collect::<Vec<_>>();
    assert_eq!(
        completed.len(),
        1,
        "each successful build must report exactly one delivered target"
    );
    let event = completed[0];
    assert_eq!(event["version"], "canonical-compile-local-v1");
    assert_eq!(event["canonical_target"], "/__rabs/out/cargo");
    let target = PathBuf::from(event["target_directory"].as_str().unwrap());
    assert_eq!(target.file_name().unwrap(), "target");
    assert_eq!(
        fs::canonicalize(&target).unwrap(),
        target,
        "delivered target must be an ordinary physical directory"
    );
    let owner = target.parent().unwrap().to_path_buf();
    assert_eq!(owner.parent().unwrap(), root.join("ops"));
    assert!(
        owner
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("rabs-build-")
    );
    assert_eq!(
        fs::metadata(&owner).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let retained = fs::read_dir(&owner)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        retained,
        [std::ffi::OsString::from("target")],
        "source, Cargo home, toolchain and control socket must not survive output delivery"
    );

    let mut archives = BTreeMap::new();
    for &name in dependencies {
        let candidates = delivered_cargo_outputs(&target, output, name, "rlib");
        assert_eq!(
            candidates.len(),
            1,
            "missing or ambiguous delivered {name} archive"
        );
        assert!(fs::symlink_metadata(&candidates[0]).unwrap().is_file());
        let bytes = read_bounded(&candidates[0]);
        assert!(
            bytes.len() > 8 && bytes.starts_with(b"!<arch>\n"),
            "delivered {name} must be a real nonempty Rust archive"
        );
        archives.insert(name.to_owned(), bytes);
    }

    let binary = target.join("debug/canonical_app");
    let metadata = fs::symlink_metadata(&binary).unwrap();
    assert!(
        metadata.is_file() && metadata.len() > 0 && metadata.permissions().mode() & 0o111 != 0,
        "Cargo build must deliver its linked executable"
    );
    let mut command = Command::new(&binary);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = Instant::now();
    let output = ManagedProcessGroup::spawn_command(command, Attribution::default())
        .unwrap()
        .wait_with_bounded_drain_budget(
            &DrainLimits::new(root.join(format!("delivered-binary-{number}"))),
            16 * 1024,
            || started.elapsed() > Duration::from_secs(10),
        )
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "delivered binary timed out"
    );
    assert!(
        output.status.success(),
        "delivered binary failed: {:?}",
        output.status
    );
    assert_eq!(output.residual_group_members, 0);
    let mut stdout = Vec::new();
    output
        .stdout
        .reader()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    assert_eq!(
        stdout,
        format!("{answer}\n").as_bytes(),
        "linked binary used stale or incorrect dependency code"
    );
    let mut stderr = Vec::new();
    output
        .stderr
        .reader()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty(), "{:?}", String::from_utf8_lossy(&stderr));
    (owner, archives)
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual Cargo/TLS worker/cache execution"]
fn canonical_cargo_offloads_real_dependency_samples_then_replays_across_worktrees() {
    remote_dependency_replay("check", GeneratedDependency::None);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual Cargo build/TLS worker/archive cache and linked binary execution"]
fn canonical_cargo_build_offloads_archives_replays_and_delivers_a_working_binary() {
    remote_dependency_replay("build", GeneratedDependency::None);
}

fn closed_workspace_leaf_source(root: &Path) {
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['member']\nresolver='2'\n",
    );
    write(
        root,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_workspace_leaf'\nversion='0.1.0'\n",
    );
    write(
        root,
        "member/Cargo.toml",
        "[package]\nname='canonical_workspace_leaf'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        root,
        "member/src/lib.rs",
        r#"pub const INPUT: &str = include_str!("../../shared/value.txt");
pub const ENVIRONMENT: &str = env!("WORKSPACE_LEAF_INPUT");
pub const PRIMARY: &str = env!("CARGO_PRIMARY_PACKAGE");
core::arch::global_asm!(
    ".section .rodata",
    ".global canonical_workspace_untracked",
    "canonical_workspace_untracked:",
    ".incbin \"/__rabs/workspace/shared/untracked.bin\"",
);
fn retained_workspace_warning() {}
"#,
    );
    write(root, "shared/value.txt", "first source input\n");
    write(root, "shared/untracked.bin", b"first assembler input\0");
    write(
        root,
        "directory-observations/existing/marker",
        "retained directory\n",
    );
}

fn closed_workspace_metadata_source(root: &Path) {
    closed_workspace_leaf_source(root);
    write(
        root,
        "member/Cargo.toml",
        "[package]\nname='canonical_workspace_leaf'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[[bin]]\nname='canonical_workspace_consumer'\npath='src/main.rs'\n",
    );
    write(
        root,
        "member/src/lib.rs",
        r#"pub const INPUT: &str = include_str!("../../shared/value.txt");
pub const ENVIRONMENT: &str = env!("WORKSPACE_METADATA_INPUT");
pub const PRIMARY: &str = env!("CARGO_PRIMARY_PACKAGE");
fn retained_workspace_warning() {}
"#,
    );
    // The consumer independently reads current source/environment. Replaying
    // stale library metadata makes these actual rustc type checks fail.
    write(
        root,
        "member/src/main.rs",
        r#"const _: [(); include_str!("../../shared/value.txt").len()] =
    [(); canonical_workspace_leaf::INPUT.len()];
const _: [(); env!("WORKSPACE_METADATA_INPUT").len()] =
    [(); canonical_workspace_leaf::ENVIRONMENT.len()];
const _: [(); 1] = [(); canonical_workspace_leaf::PRIMARY.len()];
fn main() { panic!("RABS_CHECK_TARGET_EXECUTED"); }
"#,
    );
}

/// Check both actual Cargo units and retain the exact library diagnostics for
/// stock/cold/hit comparison. Every request must reach rustc or cache serving;
/// private Cargo target freshness cannot satisfy this fixture.
fn closed_workspace_metadata_observations(
    events: &[Value],
    output: &str,
    target_state: &str,
) -> Vec<String> {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], target_state, "{output}");
    assert!(!output.contains("RABS_CHECK_TARGET_EXECUTED"), "{output}");
    assert!(
        !events.iter().any(|event| matches!(
            event["kind"].as_str(),
            Some(
                "rabsd-remote-dependency-failed"
                    | "rabsd-remote-dependency-install-failed"
                    | "canonical-build-completed"
            )
        )),
        "metadata checks must complete without fallback or executable delivery: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2, "{output}");
    for name in ["canonical_workspace_leaf", "canonical_workspace_consumer"] {
        let matching = artifacts
            .iter()
            .filter(|event| event["target"]["name"] == name)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{output}");
        assert_eq!(matching[0]["fresh"], false, "{output}");
        assert!(matching[0]["executable"].is_null(), "{output}");
    }
    let diagnostics = output
        .lines()
        .filter(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|event| {
                event["reason"] == "compiler-message"
                    && event["target"]["name"] == "canonical_workspace_leaf"
            })
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(
        diagnostics
            .iter()
            .any(|line| line.contains("retained_workspace_warning")),
        "the fixture must exercise actual library diagnostic replay: {output}"
    );
    diagnostics
}

/// Read installed outputs through Cargo's actual filename records, including
/// the binary check's intentionally empty rmeta and each rustc dep-info file.
fn closed_workspace_metadata_files(target: &Path, output: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for name in ["canonical_workspace_leaf", "canonical_workspace_consumer"] {
        let metadata = delivered_cargo_outputs(target, output, name, "rmeta");
        assert_eq!(metadata.len(), 1, "{output}");
        let metadata = &metadata[0];
        let bytes = read_bounded(metadata);
        assert_eq!(bytes.is_empty(), name == "canonical_workspace_consumer");
        let filename = metadata.file_name().unwrap().to_str().unwrap();
        files.insert(filename.to_owned(), bytes);
        let stem = metadata.file_stem().unwrap().to_str().unwrap();
        let dep_info = metadata
            .parent()
            .unwrap()
            .join(format!("{}.d", stem.strip_prefix("lib").unwrap()));
        assert_eq!(fs::canonicalize(&dep_info).unwrap(), dep_info);
        assert!(fs::symlink_metadata(&dep_info).unwrap().is_file());
        let bytes = read_bounded(&dep_info);
        assert!(!bytes.is_empty());
        files.insert(
            dep_info.file_name().unwrap().to_str().unwrap().to_owned(),
            bytes,
        );
    }
    assert_eq!(files.len(), 4);
    files
}

/// Read only user-delivered artifacts and the exact Cargo compiler-message
/// lines. Each call must have a fresh target; Cargo freshness cannot satisfy
/// this action-cache acceptance test.
fn closed_workspace_leaf_outputs(
    events: &[Value],
    output: &str,
) -> (PathBuf, BTreeMap<String, Vec<u8>>, Vec<String>) {
    const NAME: &str = "canonical_workspace_leaf";
    let completed = events
        .iter()
        .filter(|event| event["kind"] == "canonical-build-completed")
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 1, "{output}");
    let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact" && event["target"]["name"] == NAME)
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1, "{output}");
    assert_eq!(
        artifacts[0]["fresh"], false,
        "private Cargo freshness must not replace a compiler request: {output}"
    );
    let delivered = delivered_cargo_outputs(&target, output, NAME, "rlib");
    assert_eq!(delivered.len(), 1, "{output}");
    let delivered_bytes = read_bounded(&delivered[0]);
    let mut files = BTreeMap::new();
    let mut hashed_names = Vec::new();
    // Cargo may publish unhashed aliases in target/debug/ while its compiler
    // unit outputs live in debug/deps/ or a per-unit build directory.
    let mut pending = vec![target.clone()];
    let mut visited = 0;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            visited += 1;
            assert!(
                visited <= 16_384,
                "unexpectedly large workspace leaf target"
            );
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
                continue;
            }
            let name = entry.file_name().into_string().unwrap();
            let is_hashed =
                name.starts_with(&format!("{NAME}-")) || name.starts_with(&format!("lib{NAME}-"));
            let is_uplifted = name == format!("{NAME}.d")
                || name == format!("lib{NAME}.d")
                || name == format!("lib{NAME}.rlib")
                || name == format!("lib{NAME}.rmeta");
            if !(is_hashed || is_uplifted) {
                continue;
            }
            let path = entry.path();
            let extension = path
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or_default()
                .to_owned();
            assert!(
                matches!(extension.as_str(), "rlib" | "rmeta" | "d"),
                "unexpected leaf compiler output {name}"
            );
            assert!(kind.is_file());
            let bytes = read_bounded(&path);
            assert!(!bytes.is_empty(), "empty compiler output {name}");
            if extension == "rlib" {
                assert!(bytes.starts_with(b"!<arch>\n"));
                assert_eq!(bytes, delivered_bytes);
            }
            if extension == "d" {
                assert!(
                    !String::from_utf8_lossy(&bytes).contains("shared/untracked.bin"),
                    "this fixture must exercise an assembler input absent from dep-info"
                );
            }
            let relative = path.strip_prefix(&target).unwrap().to_str().unwrap();
            assert!(files.insert(relative.to_owned(), bytes).is_none());
            if is_hashed {
                hashed_names.push(name);
            }
        }
    }
    for extension in ["rlib", "d"] {
        assert_eq!(
            hashed_names
                .iter()
                .filter(|name| name.ends_with(&format!(".{extension}")))
                .count(),
            1,
            "expected exactly one required {extension} output"
        );
    }
    assert!(
        matches!(hashed_names.len(), 2 | 3),
        "only Cargo's optional detached metadata may accompany the archive and dep-info"
    );
    let diagnostics = output
        .lines()
        .filter(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|event| {
                event["reason"] == "compiler-message" && event["target"]["name"] == NAME
            })
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(
        diagnostics
            .iter()
            .any(|line| line.contains("retained_workspace_warning")),
        "the acceptance fixture must exercise diagnostic replay: {output}"
    );
    (target, files, diagnostics)
}

/// Inspect the real store only after its producing CLI has exited. Initial
/// publication is not a comparison; only later independently admitted matching
/// attempts may supply the two samples required by the unchanged serving gate.
fn assert_closed_workspace_leaf_evidence(root: &Path, key: &str, executions: usize, class: &str) {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    let published = store.published_manifest_key_str(key).unwrap();
    if published.is_none() {
        let all_published = store
            .query(
                "SELECT action_key, result_kind FROM action_publications ORDER BY action_key",
                &[],
            )
            .unwrap();
        let receipts = store
            .query(
                "SELECT kind, subject, decision FROM decision_receipts ORDER BY subject, kind, seq",
                &[],
            )
            .unwrap();
        panic!(
            "expected published manifest for key={key} class={class} executions={executions}; \
             action_publications={all_published:?}; decision_receipts={receipts:?}"
        );
    }
    assert!(store.has_serving_state_key(key).unwrap());
    assert!(store.has_evidence_key(key).unwrap());
    assert_eq!(
        store.query(
            "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
            &[
                SqlValue::Text("rabs-live-action-class-v1".into()),
                SqlValue::Text(key.to_owned()),
            ],
        ).unwrap(),
        vec![vec![SqlValue::Text(class.into())]],
        "workspace publication must derive its own class from the submitted descriptor"
    );
    let attempts = store
        .query(
            "SELECT a.id_hex FROM action_attempts a JOIN action_generations g \
             ON a.generation_hex = g.id_hex WHERE g.action_key = ?1",
            &[SqlValue::Text(key.to_owned())],
        )
        .unwrap()
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(attempt)] => attempt.clone(),
            _ => panic!("invalid actual workspace attempt: {row:?}"),
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(attempts.len(), executions);
    let samples = store
        .query(
            "SELECT attempt_hex, passed FROM verification_samples WHERE action_key = ?1",
            &[SqlValue::Text(key.to_owned())],
        )
        .unwrap();
    let compared = samples
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(attempt), SqlValue::Int(1)] => {
                assert!(attempts.contains(attempt));
                attempt.clone()
            }
            _ => panic!("workspace comparison did not pass: {row:?}"),
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(compared.len(), samples.len());
    assert_eq!(compared.len(), executions - 1);
}

const WORKSPACE_DAG_NAMES: [&str; 3] = [
    "canonical_dag_leaf",
    "canonical_dag_middle",
    "canonical_dag_top",
];
const WORKSPACE_METADATA_DAG_CONSUMER: &str = "canonical_dag_consumer";
const GENERATED_WORKSPACE_DAG_NAMES: [&str; 4] = [
    "canonical_dag_leaf",
    "canonical_dag_middle",
    "canonical_dag_top",
    "canonical_generated_consumer",
];

#[derive(Clone, Copy)]
enum WorkspaceDagFixture {
    Pure,
    GeneratedLeaf,
    GeneratedConsumers,
}

impl WorkspaceDagFixture {
    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Pure | Self::GeneratedLeaf => &WORKSPACE_DAG_NAMES,
            Self::GeneratedConsumers => &GENERATED_WORKSPACE_DAG_NAMES,
        }
    }

    fn generated_members(self) -> &'static [&'static str] {
        match self {
            Self::Pure => &[],
            Self::GeneratedLeaf => &["leaf"],
            Self::GeneratedConsumers => &["middle", "top"],
        }
    }

    fn prepare(self, root: &Path, metadata: bool) {
        if matches!(self, Self::GeneratedConsumers) {
            generated_workspace_dag_source(root, metadata);
            return;
        }
        if metadata {
            closed_workspace_metadata_dag_source(root);
        } else {
            closed_workspace_dag_source(root);
        }
        if matches!(self, Self::GeneratedLeaf) {
            add_generated_workspace_dag_leaf(root);
        }
    }

    fn class(self, index: usize, metadata: bool) -> &'static str {
        assert!(index < self.names().len());
        let (archive, check) = match (self, index) {
            (Self::GeneratedLeaf, 0) => (
                "rustc-workspace-generated-rlib-v1",
                "rustc-workspace-generated-metadata-v1",
            ),
            (_, 0) => (
                "rustc-workspace-closed-rlib-v2",
                "rustc-workspace-closed-metadata-v2",
            ),
            (Self::GeneratedConsumers, 1 | 2) => (
                "rustc-workspace-generated-dag-rlib-v1",
                "rustc-workspace-generated-dag-metadata-v1",
            ),
            (Self::GeneratedConsumers, _) => (
                "rustc-workspace-committed-dag-rlib-v2",
                "rustc-workspace-committed-dag-metadata-v2",
            ),
            _ => (
                "rustc-workspace-committed-rlib-v2",
                "rustc-workspace-committed-metadata-v2",
            ),
        };
        if metadata { check } else { archive }
    }

    fn assert_scripts(self, output: &str) {
        match self {
            Self::Pure => {}
            Self::GeneratedLeaf => assert_current_generated_workspace_build_script(output),
            Self::GeneratedConsumers => assert_current_generated_workspace_dag_scripts(output),
        }
    }
}

fn closed_workspace_dag_source(root: &Path) {
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['leaf','middle','top']\nresolver='2'\n",
    );
    write(
        root,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_dag_leaf'\nversion='0.1.0'\n\n[[package]]\nname='canonical_dag_middle'\nversion='0.1.0'\ndependencies=['canonical_dag_leaf']\n\n[[package]]\nname='canonical_dag_top'\nversion='0.1.0'\ndependencies=['canonical_dag_middle']\n",
    );
    for (directory, name, dependency) in [
        ("leaf", WORKSPACE_DAG_NAMES[0], ""),
        (
            "middle",
            WORKSPACE_DAG_NAMES[1],
            "[dependencies]\ncanonical_dag_leaf={path='../leaf'}\n",
        ),
        (
            "top",
            WORKSPACE_DAG_NAMES[2],
            "[dependencies]\ncanonical_dag_middle={path='../middle'}\n",
        ),
    ] {
        write(
            root,
            &format!("{directory}/Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{dependency}"),
        );
    }
    write(
        root,
        "leaf/src/lib.rs",
        "pub struct Payload { pub answer: usize }\npub const SOURCE: &str = include_str!(\"../../shared/value.txt\");\npub const ENVIRONMENT: &str = env!(\"WORKSPACE_DAG_INPUT\");\npub const fn payload() -> Payload { Payload { answer: 42 } }\n",
    );
    write(
        root,
        "middle/src/lib.rs",
        "pub use canonical_dag_leaf::Payload;\npub const SOURCE: &str = canonical_dag_leaf::SOURCE;\npub const ENVIRONMENT: &str = canonical_dag_leaf::ENVIRONMENT;\npub const fn payload() -> Payload { canonical_dag_leaf::payload() }\n",
    );
    // There is deliberately no direct dependency on leaf. Loading this type
    // and evaluating its field requires rustc's transitive crate lookup.
    write(
        root,
        "top/src/lib.rs",
        "pub const ANSWER: usize = canonical_dag_middle::payload().answer;\nconst _: [(); 42] = [(); ANSWER];\npub const SOURCE: &str = canonical_dag_middle::SOURCE;\npub const ENVIRONMENT: &str = canonical_dag_middle::ENVIRONMENT;\nfn retained_dag_warning() {}\n",
    );
    write(root, "shared/value.txt", "complete retained DAG source\n");
}

fn closed_workspace_metadata_dag_source(root: &Path) {
    closed_workspace_dag_source(root);
    write(
        root,
        "top/Cargo.toml",
        "[package]\nname='canonical_dag_top'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[dependencies]\ncanonical_dag_middle={path='../middle'}\n[[bin]]\nname='canonical_dag_consumer'\npath='src/main.rs'\n",
    );
    // This terminal consumer earns its own qualification against the current
    // source and environment. Stale metadata anywhere in the chain fails the
    // real rustc checks during independent comparisons and after input changes.
    write(
        root,
        "top/src/main.rs",
        r#"const _: [(); 42] = [(); canonical_dag_top::ANSWER];
const _: [(); include_str!("../../shared/value.txt").len()] =
    [(); canonical_dag_top::SOURCE.len()];
const _: [(); env!("WORKSPACE_DAG_INPUT").len()] =
    [(); canonical_dag_top::ENVIRONMENT.len()];
fn main() { panic!("RABS_CHECK_TARGET_EXECUTED"); }
"#,
    );
}

fn add_generated_workspace_dag_leaf(root: &Path) {
    write(root, "leaf/extra_generated.rs", "");
    write(
        root,
        "leaf/build.rs",
        r#"fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let source = std::fs::read("../shared/value.txt").unwrap();
    std::fs::write(out.join("source.txt"), source).unwrap();
    let extra = std::fs::read_to_string("extra_generated.rs").unwrap();
    std::fs::write(out.join("value.rs"), format!("pub const GENERATED_ANSWER: usize = 42;\n{extra}")).unwrap();
    std::fs::create_dir_all(out.join("empty/nested")).unwrap();
    println!("cargo::rustc-env=GENERATED_BINDING=generated-leaf-record");
    println!("cargo::rerun-if-changed=../shared/value.txt");
    println!("cargo::rerun-if-changed=extra_generated.rs");
    println!("cargo::warning=RABS_GENERATED_LEAF_BUILD_SCRIPT_RAN");
}
"#,
    );
    write(
        root,
        "leaf/src/lib.rs",
        r#"pub struct Payload { pub answer: usize }
include!(concat!(env!("OUT_DIR"), "/value.rs"));
pub const SOURCE: &str = include_str!(concat!(env!("OUT_DIR"), "/source.txt"));
pub const ENVIRONMENT: &str = env!("WORKSPACE_DAG_INPUT");
pub const BUILD_RECORD: &str = env!("GENERATED_BINDING");
const _: [(); 21] = [(); BUILD_RECORD.len()];
pub const fn payload() -> Payload { Payload { answer: GENERATED_ANSWER } }
"#,
    );
}

fn generated_workspace_dag_source(root: &Path, metadata: bool) {
    // Preserve the ordinary bottom producer. Both intermediate libraries then
    // consume committed Rust inputs AND their own independently produced tree.
    closed_workspace_dag_source(root);
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['leaf','middle','top','consumer']\nresolver='2'\n",
    );
    write(
        root,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_dag_leaf'\nversion='0.1.0'\n\n[[package]]\nname='canonical_dag_middle'\nversion='0.1.0'\ndependencies=['canonical_dag_leaf']\n\n[[package]]\nname='canonical_dag_top'\nversion='0.1.0'\ndependencies=['canonical_dag_middle']\n\n[[package]]\nname='canonical_generated_consumer'\nversion='0.1.0'\ndependencies=['canonical_dag_top']\n",
    );
    for member in ["middle", "top"] {
        write(
            root,
            &format!("{member}/build.rs"),
            r#"fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let source = std::fs::read("../shared/value.txt").unwrap();
    let generated = std::fs::read("generated.rs.in").unwrap();
    std::fs::write(out.join("source.txt"), source).unwrap();
    std::fs::write(out.join("value.rs"), generated).unwrap();
    std::fs::create_dir_all(out.join("empty/nested")).unwrap();
    let member = std::env::var("CARGO_PKG_NAME").unwrap();
    println!("cargo::rustc-env=GENERATED_DAG_MEMBER={member}");
    println!("cargo::rerun-if-changed=../shared/value.txt");
    println!("cargo::rerun-if-changed=generated.rs.in");
    println!("cargo::warning=RABS_GENERATED_DAG_SCRIPT_{member}");
}
"#,
        );
        write(
            root,
            &format!("{member}/src/lib.rs"),
            "include!(concat!(env!(\"OUT_DIR\"), \"/value.rs\"));\n",
        );
    }
    write(
        root,
        "middle/generated.rs.in",
        r#"pub use canonical_dag_leaf::Payload;
pub const SOURCE: &str = include_str!(concat!(env!("OUT_DIR"), "/source.txt"));
pub const ENVIRONMENT: &str = env!("WORKSPACE_DAG_INPUT");
pub const MEMBER: &str = env!("GENERATED_DAG_MEMBER");
const _: [(); 20] = [(); MEMBER.len()];
const _: [(); canonical_dag_leaf::SOURCE.len()] = [(); SOURCE.len()];
const _: [(); canonical_dag_leaf::ENVIRONMENT.len()] = [(); ENVIRONMENT.len()];
pub const fn payload() -> Payload { canonical_dag_leaf::payload() }
"#,
    );
    write(
        root,
        "top/generated.rs.in",
        r#"pub const ANSWER: usize = canonical_dag_middle::payload().answer;
const _: [(); 42] = [(); ANSWER];
pub const SOURCE: &str = include_str!(concat!(env!("OUT_DIR"), "/source.txt"));
pub const ENVIRONMENT: &str = env!("WORKSPACE_DAG_INPUT");
pub const MEMBER: &str = env!("GENERATED_DAG_MEMBER");
const _: [(); 17] = [(); MEMBER.len()];
const _: [(); canonical_dag_middle::SOURCE.len()] = [(); SOURCE.len()];
const _: [(); canonical_dag_middle::ENVIRONMENT.len()] = [(); ENVIRONMENT.len()];
fn retained_dag_warning() {}
"#,
    );
    let binary = if metadata {
        "[[bin]]\nname='canonical_dag_consumer'\npath='src/main.rs'\n"
    } else {
        ""
    };
    write(
        root,
        "consumer/Cargo.toml",
        format!(
            "[package]\nname='canonical_generated_consumer'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[dependencies]\ncanonical_dag_top={{path='../top'}}\n{binary}"
        ),
    );
    write(
        root,
        "consumer/src/lib.rs",
        "pub const ANSWER: usize = canonical_dag_top::ANSWER;\nconst _: [(); 42] = [(); ANSWER];\npub const SOURCE: &str = canonical_dag_top::SOURCE;\npub const ENVIRONMENT: &str = canonical_dag_top::ENVIRONMENT;\n",
    );
    if metadata {
        write(
            root,
            "consumer/src/main.rs",
            r#"const _: [(); 42] = [(); canonical_generated_consumer::ANSWER];
const _: [(); include_str!("../../shared/value.txt").len()] = [(); canonical_generated_consumer::SOURCE.len()];
const _: [(); env!("WORKSPACE_DAG_INPUT").len()] = [(); canonical_generated_consumer::ENVIRONMENT.len()];
fn main() { panic!("RABS_CHECK_TARGET_EXECUTED"); }
"#,
        );
    }
}

fn assert_current_generated_workspace_dag_scripts(output: &str) {
    let cargo = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect::<Vec<_>>();
    let records = cargo
        .iter()
        .filter(|event| event["reason"] == "build-script-executed")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2, "{output}");
    let mut roots = BTreeSet::new();
    for member in ["middle", "top"] {
        let name = format!("canonical_dag_{member}");
        assert!(
            output.contains(&format!("RABS_GENERATED_DAG_SCRIPT_{name}")),
            "{output}"
        );
        let scripts = cargo
            .iter()
            .filter(|event| {
                event["reason"] == "compiler-artifact"
                    && event["target"]["kind"] == json!(["custom-build"])
                    && event["manifest_path"] == format!("/__rabs/workspace/{member}/Cargo.toml")
            })
            .collect::<Vec<_>>();
        assert_eq!(scripts.len(), 1, "{member}: {output}");
        assert_eq!(scripts[0]["fresh"], false, "{member}: {output}");
        let matching = records
            .iter()
            .filter(|event| {
                event["env"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(["GENERATED_DAG_MEMBER", name]))
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{member}: {output}");
        let root = matching[0]["out_dir"].as_str().unwrap();
        assert!(root.starts_with("/__rabs/out/cargo/"));
        assert!(
            roots.insert(root),
            "two independent generators shared one OUT_DIR"
        );
    }
}

fn assert_current_generated_workspace_build_script(output: &str) {
    assert!(
        output.contains("RABS_GENERATED_LEAF_BUILD_SCRIPT_RAN"),
        "{output}"
    );
    let cargo = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect::<Vec<_>>();
    let scripts = cargo
        .iter()
        .filter(|event| {
            event["reason"] == "compiler-artifact"
                && event["target"]["kind"] == json!(["custom-build"])
                && event["manifest_path"] == "/__rabs/workspace/leaf/Cargo.toml"
        })
        .collect::<Vec<_>>();
    assert_eq!(
        scripts.len(),
        1,
        "the current build script did not compile: {output}"
    );
    assert_eq!(
        scripts[0]["fresh"], false,
        "Cargo Fresh hid the current script: {output}"
    );
    let records = cargo
        .iter()
        .filter(|event| event["reason"] == "build-script-executed")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1, "{output}");
    assert!(
        records[0]["out_dir"]
            .as_str()
            .unwrap()
            .starts_with("/__rabs/out/cargo/")
    );
    assert!(
        records[0]["env"]
            .as_array()
            .unwrap()
            .contains(&json!(["GENERATED_BINDING", "generated-leaf-record"])),
        "{output}"
    );
}

fn closed_workspace_metadata_dag_observations(
    events: &[Value],
    output: &str,
    target_state: &str,
) -> Vec<String> {
    workspace_dag_metadata_observations(events, output, target_state, &WORKSPACE_DAG_NAMES)
}

fn workspace_dag_metadata_observations(
    events: &[Value],
    output: &str,
    target_state: &str,
    names: &[&str],
) -> Vec<String> {
    workspace_dag_metadata_observations_with_fresh(
        events,
        output,
        target_state,
        names,
        &[],
        true,
        &[],
    )
}

fn workspace_dag_metadata_observations_with_fresh(
    events: &[Value],
    output: &str,
    target_state: &str,
    names: &[&str],
    fresh: &[&str],
    include_consumer: bool,
    build_scripts: &[&str],
) -> Vec<String> {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], target_state, "{output}");
    assert!(!output.contains("RABS_CHECK_TARGET_EXECUTED"), "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "a metadata check delivered an executable: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(
        artifacts.len(),
        names.len() + usize::from(include_consumer) + build_scripts.len(),
        "{output}"
    );
    for member in build_scripts {
        let scripts = artifacts
            .iter()
            .filter(|event| {
                event["target"]["kind"] == json!(["custom-build"])
                    && event["manifest_path"] == format!("/__rabs/workspace/{member}/Cargo.toml")
            })
            .collect::<Vec<_>>();
        assert_eq!(scripts.len(), 1, "{member}: {output}");
        assert_eq!(scripts[0]["fresh"], false, "{member}: {output}");
        // Cargo reports a custom-build program through filenames, while its
        // executable field remains null (reserved for selected binary targets).
        assert!(scripts[0]["executable"].is_null(), "{member}: {output}");
        let files = scripts[0]["filenames"].as_array().unwrap();
        assert_eq!(files.len(), 1, "{member}: {output}");
        let executable = files[0].as_str().unwrap();
        assert!(executable.starts_with("/__rabs/out/cargo/"), "{output}");
        assert_eq!(
            Path::new(executable).file_name().unwrap(),
            "build_script_build",
            "the current generator did not produce its own program: {output}"
        );
    }
    for name in names
        .iter()
        .copied()
        .chain(include_consumer.then_some(WORKSPACE_METADATA_DAG_CONSUMER))
    {
        let matching = artifacts
            .iter()
            .filter(|event| event["target"]["name"] == name)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{name}: {output}");
        assert_eq!(
            matching[0]["fresh"],
            fresh.contains(&name),
            "{name}: {output}"
        );
        assert!(matching[0]["executable"].is_null(), "{output}");
    }
    workspace_dag_diagnostics(output, names)
}

fn workspace_dag_metadata_files(
    target: &Path,
    output: &str,
    names: &[&str],
) -> BTreeMap<String, Vec<u8>> {
    workspace_dag_metadata_files_with_consumer(target, output, names, true)
}

fn workspace_dag_metadata_files_with_consumer(
    target: &Path,
    output: &str,
    names: &[&str],
    include_consumer: bool,
) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for name in names
        .iter()
        .copied()
        .chain(include_consumer.then_some(WORKSPACE_METADATA_DAG_CONSUMER))
    {
        let metadata = delivered_cargo_outputs(target, output, name, "rmeta");
        assert_eq!(metadata.len(), 1, "{name}: {output}");
        let metadata = &metadata[0];
        let bytes = read_bounded(metadata);
        assert_eq!(bytes.is_empty(), name == WORKSPACE_METADATA_DAG_CONSUMER);
        assert!(
            files
                .insert(
                    metadata
                        .strip_prefix(target)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    bytes,
                )
                .is_none()
        );
        let stem = metadata.file_stem().unwrap().to_str().unwrap();
        let dep_info = metadata
            .parent()
            .unwrap()
            .join(format!("{}.d", stem.strip_prefix("lib").unwrap()));
        assert_eq!(fs::canonicalize(&dep_info).unwrap(), dep_info);
        assert!(fs::symlink_metadata(&dep_info).unwrap().is_file());
        let bytes = read_bounded(&dep_info);
        assert!(!bytes.is_empty());
        assert!(
            files
                .insert(
                    dep_info
                        .strip_prefix(target)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    bytes,
                )
                .is_none()
        );
    }
    assert_eq!(
        files.len(),
        (names.len() + usize::from(include_consumer)) * 2
    );
    files
}

fn closed_workspace_dag_outputs(
    events: &[Value],
    output: &str,
) -> (PathBuf, BTreeMap<String, Vec<u8>>, Vec<String>) {
    workspace_dag_archive_outputs(events, output, &WORKSPACE_DAG_NAMES)
}

fn workspace_dag_archive_outputs(
    events: &[Value],
    output: &str,
    names: &[&str],
) -> (PathBuf, BTreeMap<String, Vec<u8>>, Vec<String>) {
    let completed = events
        .iter()
        .filter(|event| event["kind"] == "canonical-build-completed")
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 1, "{output}");
    let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
    let (files, diagnostics) = workspace_dag_archive_files(&target, output, names);
    (target, files, diagnostics)
}

/// Inspect the same actual Cargo outputs in a delivered build or a retained
/// private target. Executed test/run outcomes never use build delivery.
fn workspace_dag_archive_files(
    target: &Path,
    output: &str,
    names: &[&str],
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let mut files = BTreeMap::new();
    for &name in names {
        let artifacts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["name"] == name
            })
            .collect::<Vec<_>>();
        assert_eq!(artifacts.len(), 1, "{name}: {output}");
        assert_eq!(
            artifacts[0]["fresh"], false,
            "Cargo freshness bypassed a DAG compiler request: {output}"
        );
        let archives = delivered_cargo_outputs(target, output, name, "rlib");
        assert_eq!(archives.len(), 1, "{name}: {output}");
        let mut extensions = BTreeSet::new();
        // Cargo may publish an unhashed archive alias while its compiler
        // outputs live in deps/ or a per-unit build directory. Inspect the
        // delivered target, not a guessed unit location or a private worker.
        let mut pending = vec![target.to_path_buf()];
        let mut visited = 0;
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                visited += 1;
                assert!(visited <= 16_384, "unexpectedly large native DAG target");
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    pending.push(entry.path());
                    continue;
                }
                let filename = entry.file_name().into_string().unwrap();
                if !(filename.starts_with(&format!("{name}-"))
                    || filename.starts_with(&format!("lib{name}-"))
                    || filename == format!("{name}.d")
                    || filename == format!("lib{name}.rlib")
                    || filename == format!("lib{name}.rmeta"))
                {
                    continue;
                }
                let path = entry.path();
                let extension = path.extension().and_then(|value| value.to_str()).unwrap();
                assert!(matches!(extension, "rlib" | "rmeta" | "d"), "{path:?}");
                assert!(kind.is_file());
                extensions.insert(extension.to_owned());
                let bytes = read_bounded(&path);
                assert!(!bytes.is_empty(), "empty DAG compiler output {path:?}");
                if extension == "rlib" {
                    assert!(bytes.starts_with(b"!<arch>\n"));
                    assert_eq!(bytes, read_bounded(&archives[0]));
                }
                let relative = path.strip_prefix(target).unwrap().to_str().unwrap();
                assert!(files.insert(relative.to_owned(), bytes).is_none());
            }
        }
        for required in ["rlib", "d"] {
            assert!(extensions.contains(required), "missing {name} {required}");
        }
    }
    let diagnostics = workspace_dag_diagnostics(output, names);
    (files, diagnostics)
}

fn workspace_dag_diagnostics(output: &str, names: &[&str]) -> Vec<String> {
    let diagnostics = output
        .lines()
        .filter(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|event| {
                event["reason"] == "compiler-message"
                    && event["target"]["name"]
                        .as_str()
                        .is_some_and(|name| names.contains(&name))
            })
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(
        diagnostics
            .iter()
            .any(|line| line.contains("retained_dag_warning")),
        "the DAG fixture did not exercise diagnostic replay: {output}"
    );
    diagnostics
}

fn assert_closed_workspace_dag_ancestry(
    root: &Path,
    keys: &BTreeMap<String, String>,
    files: &BTreeMap<String, Vec<u8>>,
) {
    assert_workspace_dag_ancestry(root, keys, files, &WORKSPACE_DAG_NAMES);
}

fn assert_workspace_dag_ancestry(
    root: &Path,
    keys: &BTreeMap<String, String>,
    files: &BTreeMap<String, Vec<u8>>,
    names: &[&str],
) {
    use rabs_cas::digest_set::{DigestRequest, StreamingObjectWriter};
    use rabs_cas::metadata_store::{RabsMetadataStore, digest_key};

    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    for (index, name) in names.iter().enumerate() {
        let ancestors = store.list_provisional_ancestors(&keys[*name]).unwrap();
        let actual = ancestors
            .iter()
            .map(|ancestor| ancestor.producer_action_key.clone())
            .collect::<BTreeSet<_>>();
        let expected = names[..index]
            .iter()
            .map(|name| keys[*name].clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            actual, expected,
            "{name} lost exact transitive producer ancestry"
        );
        for ancestor in ancestors {
            assert!(
                !ancestor.adopted,
                "this class requires exact committed objects"
            );
            let logical = std::str::from_utf8(&ancestor.virtual_path).unwrap();
            assert!(logical.ends_with(".rmeta") || logical.ends_with(".rlib"));
            let matches = files
                .iter()
                .filter(|(path, _)| Path::new(path).file_name().unwrap() == logical)
                .collect::<Vec<_>>();
            assert!(
                !matches.is_empty(),
                "ancestor output not delivered: {ancestor:?}"
            );
            let bytes = matches[0].1;
            assert!(matches.iter().all(|(_, copy)| *copy == bytes));
            let mut writer =
                StreamingObjectWriter::new(DigestRequest::default(), Some(bytes.len() as u64));
            writer.write(bytes).unwrap();
            let actual_object = writer.finish().unwrap().atp_content_id;
            assert_eq!(ancestor.object_key, digest_key(&actual_object));
            assert!(
                store
                    .published_manifest_key_str(&ancestor.producer_action_key)
                    .unwrap()
                    .is_some(),
                "an uncommitted producer acquired durable consumer ancestry"
            );
        }
    }
}

fn mixed_workspace_dag_source(root: &Path, denied_input: bool) {
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['middle','top']\nresolver='2'\n",
    );
    write(
        root,
        ".cargo/config.toml",
        "[source.crates-io]\nreplace-with='vendored-sources'\n[source.vendored-sources]\ndirectory='vendor'\n",
    );
    let mut leaf = "pub struct Payload { pub answer: usize }\npub const fn payload() -> Payload { Payload { answer: 42 } }\n".to_owned();
    if denied_input {
        leaf.push_str("pub const PROCESS: &str = include_str!(\"/proc/self/status\");\n");
    }
    let checksum = vendor(
        root,
        WORKSPACE_DAG_NAMES[0],
        BTreeMap::from([
            (
                "Cargo.toml",
                "[package]\nname='canonical_dag_leaf'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", leaf.as_str()),
        ]),
    );
    write(
        root,
        "Cargo.lock",
        format!(
            "version=4\n\n[[package]]\nname='canonical_dag_leaf'\nversion='0.1.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{checksum}'\n\n[[package]]\nname='canonical_dag_middle'\nversion='0.1.0'\ndependencies=['canonical_dag_leaf']\n\n[[package]]\nname='canonical_dag_top'\nversion='0.1.0'\ndependencies=['canonical_dag_middle']\n"
        ),
    );
    write(
        root,
        "middle/Cargo.toml",
        "[package]\nname='canonical_dag_middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncanonical_dag_leaf='=0.1.0'\n",
    );
    write(
        root,
        "middle/src/lib.rs",
        "pub use canonical_dag_leaf::Payload;\npub const SOURCE: &str = include_str!(\"../../shared/value.txt\");\npub const ENVIRONMENT: &str = env!(\"WORKSPACE_DAG_INPUT\");\npub const fn payload() -> Payload { canonical_dag_leaf::payload() }\n",
    );
    write(
        root,
        "top/Cargo.toml",
        "[package]\nname='canonical_dag_top'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[dependencies]\ncanonical_dag_middle={path='../middle'}\n[[bin]]\nname='canonical_dag_consumer'\npath='src/main.rs'\n",
    );
    // The workspace top has no direct external dependency. Its type lookup
    // must consume the actual vendored crate through the middle library.
    write(
        root,
        "top/src/lib.rs",
        "pub const ANSWER: usize = canonical_dag_middle::payload().answer;\nconst _: [(); 42] = [(); ANSWER];\npub const SOURCE: &str = canonical_dag_middle::SOURCE;\npub const ENVIRONMENT: &str = canonical_dag_middle::ENVIRONMENT;\nfn retained_dag_warning() {}\n",
    );
    write(
        root,
        "top/src/main.rs",
        r#"const _: [(); 42] = [(); canonical_dag_top::ANSWER];
const _: [(); include_str!("../../shared/value.txt").len()] =
    [(); canonical_dag_top::SOURCE.len()];
const _: [(); env!("WORKSPACE_DAG_INPUT").len()] =
    [(); canonical_dag_top::ENVIRONMENT.len()];
fn main() { panic!("RABS_CHECK_TARGET_EXECUTED"); }
"#,
    );
    write(
        root,
        "shared/value.txt",
        "mixed retained workspace source\n",
    );
}

fn mixed_workspace_dag_outputs(
    root: &Path,
    command: &str,
    events: &[Value],
    output: &str,
    targets: &mut BTreeSet<PathBuf>,
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    workspace_dag_outputs(root, command, events, output, targets, &WORKSPACE_DAG_NAMES)
}

fn workspace_dag_outputs(
    root: &Path,
    command: &str,
    events: &[Value],
    output: &str,
    targets: &mut BTreeSet<PathBuf>,
    names: &[&str],
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    if command == "check" {
        let diagnostics = workspace_dag_metadata_observations(events, output, "cold", names);
        let new_targets = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
            .unwrap()
            .map(|entry| entry.unwrap().path().join("seed/target"))
            .filter(|target| !targets.contains(target))
            .collect::<Vec<_>>();
        assert_eq!(new_targets.len(), 1, "check did not retain a fresh target");
        let files = workspace_dag_metadata_files(&new_targets[0], output, names);
        assert!(targets.insert(new_targets[0].clone()));
        (files, diagnostics)
    } else {
        let (target, files, diagnostics) = workspace_dag_archive_outputs(events, output, names);
        assert!(targets.insert(target));
        (files, diagnostics)
    }
}

fn assert_qualified_immutable_leaf(root: &Path, key: &str, command: &str) {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue, digest_key};

    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    let manifest_key = store.published_manifest_key_str(key).unwrap().unwrap();
    let manifest = rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
    let mode = if command == "build" {
        "rlib"
    } else {
        "metadata"
    };
    let expected = format!(
        "{mode}:{}:{manifest_key}",
        digest_key(&manifest.canonical_descriptor_digest)
    );
    assert_eq!(
        store
            .query(
                "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
                &[
                    SqlValue::Text("rabs-committed-immutable-leaf-v1".into()),
                    SqlValue::Text(key.to_owned()),
                ],
            )
            .unwrap(),
        vec![vec![SqlValue::Text(expected)]],
        "ordinary dependency publication alone must not qualify a mixed workspace input"
    );
    assert!(store.list_provisional_ancestors(key).unwrap().is_empty());
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual immutable external leaf and mixed workspace archive qualification, ancestry and relocated replay"]
fn canonical_workspace_mixed_dependency_archives_earn_transitive_replay_across_worktrees() {
    mixed_workspace_dag_replay("build");
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual immutable external leaf and mixed workspace metadata qualification with a fresh downstream Cargo consumer"]
fn canonical_workspace_mixed_dependency_metadata_earns_transitive_replay_across_worktrees() {
    mixed_workspace_dag_replay("check");
}

fn mixed_workspace_dag_replay(command: &str) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("mixed-dag-a");
    let second = root.join("mixed-dag-b");
    mixed_workspace_dag_source(&first, false);
    mixed_workspace_dag_source(&second, false);
    profile["source_root"] = json!(first);
    profile["command"] = json!(command);
    profile["selection"] = json!({"workspace":true,"lib":true});
    if command == "check" {
        profile["selection"]["bins"] = json!(true);
    }
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"qualified external dependency environment"});
    profile["jobs"] = json!(1);
    assert_eq!(profile["vendor"], "vendor");
    assert!(profile.get("target_cache").is_none());

    let mut stock_profile = profile.clone();
    if command == "check" {
        stock_profile["target_cache"] =
            json!({"runtime_epoch":"mixed-metadata-stock-v1", "max_bytes":268435456});
    }
    let (code, events, output) = run(root, 1100, &stock_profile);
    assert_eq!(code, 0, "{output}");
    assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
    assert!(decisions(&events, "hit").is_empty(), "{output}");
    assert!(
        decisions(&events, "execute")
            .keys()
            .all(|name| name == WORKSPACE_DAG_NAMES[0]),
        "stock workspace units cannot acquire local cache authority: {output}"
    );
    if command == "check" {
        use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

        let local = decisions(&events, "execute");
        assert_eq!(
            local.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from([WORKSPACE_DAG_NAMES[0]]),
            "the stock control must actually publish ordinary local dependency metadata: {output}"
        );
        let key = &local[WORKSPACE_DAG_NAMES[0]];
        assert_closed_workspace_leaf_evidence(root, key, 1, "rustc-dependency-compile");
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &root.join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        assert!(
            cas.store()
                .lock()
                .unwrap()
                .query(
                    "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
                    &[
                        SqlValue::Text("rabs-committed-immutable-leaf-v1".into()),
                        SqlValue::Text(key.clone()),
                    ],
                )
                .unwrap()
                .is_empty(),
            "local publication acquired remote immutable-leaf authority"
        );
    }
    let mut targets = BTreeSet::new();
    let stock = mixed_workspace_dag_outputs(root, command, &events, &output, &mut targets);

    let (mut worker, environment) = NativeWorker::start(root);
    let mut keys: Option<BTreeMap<String, String>> = None;
    let names = WORKSPACE_DAG_NAMES
        .into_iter()
        .chain((command == "check").then_some(WORKSPACE_METADATA_DAG_CONSUMER))
        .collect::<Vec<_>>();
    let mut request_ids = BTreeSet::new();
    let mut executions = 0;
    for number in 1..=5 {
        if number == 5 {
            profile["source_root"] = json!(second);
        }
        if command == "check" {
            // This changes only the private Cargo target family. Every check
            // starts cold, while the exact action identities must stay equal.
            profile["target_cache"] = json!({
                "runtime_epoch":format!("mixed-metadata-dag-{number}-v1"),
                "max_bytes":268435456,
            });
        }
        let before_journal =
            (number > 3).then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 1100 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "mixed dependency qualification fell back locally: {output}"
        );
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let hit = number > 3;
        let actual = if hit {
            assert_eq!(Some(&hits), keys.as_ref(), "{output}");
            assert!(
                offered.is_empty(),
                "a trained mixed DAG dispatched compiler work: {output}"
            );
            hits
        } else {
            assert!(hits.is_empty(), "unearned mixed DAG hit: {output}");
            let mut expected = BTreeSet::from(WORKSPACE_DAG_NAMES);
            if command == "check" {
                expected.insert(WORKSPACE_METADATA_DAG_CONSUMER);
            }
            assert_eq!(
                offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                expected,
                "every qualifying unit must reach the real worker: {output}"
            );
            offered.clone()
        };
        if let Some(previous) = &keys {
            assert_eq!(
                &actual, previous,
                "cold or relocated roots split mixed keys"
            );
        }
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            let actual = events
                .iter()
                .filter(|event| event["kind"] == kind)
                .map(|event| event["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), expected.len(), "{kind}: {output}");
            assert_eq!(
                actual.into_iter().collect::<BTreeSet<_>>(),
                expected,
                "{output}"
            );
        }
        for (index, name) in WORKSPACE_DAG_NAMES.iter().enumerate() {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served" && event["key"] == actual[*name]
                    }),
                    "a cached mixed output was not installed: {output}"
                );
            }
            let class = if index == 0 {
                "rustc-dependency-compile"
            } else if command == "build" {
                "rustc-workspace-committed-mixed-rlib-v2"
            } else {
                "rustc-workspace-committed-mixed-metadata-v2"
            };
            assert_closed_workspace_leaf_evidence(
                root,
                &actual[*name],
                number.min(3) as usize,
                class,
            );
        }
        assert_qualified_immutable_leaf(root, &actual[WORKSPACE_DAG_NAMES[0]], command);
        if command == "check" {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served"
                            && event["key"] == actual[WORKSPACE_METADATA_DAG_CONSUMER]
                    }),
                    "the cached terminal metadata was not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &actual[WORKSPACE_METADATA_DAG_CONSUMER],
                number.min(3) as usize,
                "rustc-workspace-terminal-metadata-v2",
            );
        }
        let (files, diagnostics) =
            mixed_workspace_dag_outputs(root, command, &events, &output, &mut targets);
        assert_workspace_dag_ancestry(root, &actual, &files, &names);
        assert_eq!(
            (files, diagnostics),
            stock,
            "stock/cold/hit mixed DAG bytes differ"
        );
        executions += offered.len();
        if !offered.is_empty() {
            assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "only independently offered compiler requests may execute"
        );
        if let Some(before) = before_journal {
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before,
                "a complete mixed DAG hit reached the worker request journal"
            );
        }
        keys = Some(actual);
    }
    if command == "check" {
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; restored Cargo Fresh parents must preserve committed metadata authority across coordinator restarts and producer revocation"]
fn canonical_warm_workspace_metadata_preserves_committed_provenance_across_restarts() {
    warm_committed_metadata_replay(false, false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; restored immutable and workspace producers must preserve mixed metadata authority across coordinator restarts and producer revocation"]
fn canonical_warm_mixed_metadata_preserves_committed_provenance_across_restarts() {
    warm_committed_metadata_replay(true, false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real warm check lib+bin output must retain empty metadata while edited libraries earn replay across coordinator restarts"]
fn canonical_warm_workspace_metadata_with_bins_preserves_committed_provenance_across_restarts() {
    warm_committed_metadata_replay(false, true);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real warm mixed check lib+bin output must retain empty metadata and immutable ancestry while edited libraries earn replay"]
fn canonical_warm_mixed_metadata_with_bins_preserves_committed_provenance_across_restarts() {
    warm_committed_metadata_replay(true, true);
}

fn warm_committed_metadata_replay(mixed: bool, include_consumer: bool) {
    use rabs_cas::metadata_store::{QuarantineScope, RabsMetadataStore};

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("warm-metadata-a");
    let second = root.join("warm-metadata-b");
    for source in [&first, &second] {
        if mixed {
            mixed_workspace_dag_source(source, false);
        } else if include_consumer {
            closed_workspace_metadata_dag_source(source);
        } else {
            closed_workspace_dag_source(source);
        }
        let library = fs::read_to_string(source.join("top/src/lib.rs")).unwrap();
        write(
            source,
            "top/src/lib.rs",
            format!(
                "{library}\npub const EDIT: usize = include_str!(\"../../top-value.txt\").len();\n"
            ),
        );
        // Membership stays identical throughout. Only this already-present
        // file changes; neither parent reads it.
        write(source, "top-value.txt", "a");
    }
    profile["source_root"] = json!(first);
    profile["command"] = json!("check");
    profile["selection"] = json!({"workspace":true,"lib":true});
    if include_consumer {
        profile["selection"]["bins"] = json!(true);
    }
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"warm committed metadata environment"});
    profile["jobs"] = json!(1);
    profile["target_cache"] =
        json!({"runtime_epoch":"warm-committed-metadata-v1","max_bytes":268435456});
    if !mixed {
        profile["vendor"] = Value::Null;
    }

    // Independent stock controls use their own store and target family. They
    // cannot seed remote qualification or change its required sample count.
    let stock_root = root.join("stock-control");
    for directory in [
        stock_root.clone(),
        stock_root.join("state"),
        stock_root.join("ops"),
    ] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let mut stock_profile = profile.clone();
    stock_profile["state_root"] = json!(stock_root.join("state"));
    stock_profile["operation_root"] = json!(stock_root.join("ops"));
    let variants = ["a", "bb"];
    let mut stock = Vec::new();
    for (variant, value) in variants.iter().enumerate() {
        write(&first, "top-value.txt", value);
        let (code, events, output) = run(root, 1200 + variant as u32, &stock_profile);
        assert_eq!(code, 0, "{output}");
        assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        let diagnostics = workspace_dag_metadata_observations_with_fresh(
            &events,
            &output,
            if variant == 0 { "cold" } else { "restored" },
            &WORKSPACE_DAG_NAMES,
            if variant == 0 {
                &[]
            } else {
                &WORKSPACE_DAG_NAMES[..2]
            },
            include_consumer,
            &[],
        );
        stock.push((
            workspace_dag_metadata_files_with_consumer(
                &sole_retained_target(&stock_root),
                &output,
                &WORKSPACE_DAG_NAMES,
                include_consumer,
            ),
            diagnostics,
        ));
    }
    let (top_metadata, first_bytes) = stock[0]
        .0
        .iter()
        .find(|(path, _)| {
            path.ends_with(".rmeta")
                && Path::new(path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(&format!("lib{}-", WORKSPACE_DAG_NAMES[2]))
        })
        .unwrap();
    assert_ne!(
        first_bytes, &stock[1].0[top_metadata],
        "the public constant edit must change actual metadata bytes"
    );
    assert!(
        fs::read_dir(stock_root.join("ops"))
            .unwrap()
            .next()
            .is_none()
    );

    // Cargo's legacy shared `debug/deps` places the binary's empty `.rmeta` in
    // the same search directory that `top` sees on warm rounds, so cold A and
    // warm A earn distinct action identities. Under Cargo 1.100+ per-unit build
    // directories (`debug/build/<pkg>/<hash>/out`), the binary's empty `.rmeta`
    // lives in its own isolated unit directory outside `top`'s `-L dependency`
    // paths, so cold A and warm A must keep identical keys while the empty
    // terminal metadata still stays retained and verified across restarts.
    let consumer_shares_search_dir = include_consumer && {
        let dir_of = |crate_name: &str| {
            let prefix = format!("lib{crate_name}-");
            stock[0]
                .0
                .keys()
                .find(|path| {
                    path.ends_with(".rmeta")
                        && Path::new(path)
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with(&prefix))
                })
                .and_then(|path| Path::new(path).parent())
                .unwrap()
        };
        let consumer_dir = dir_of(WORKSPACE_METADATA_DAG_CONSUMER);
        WORKSPACE_DAG_NAMES
            .iter()
            .any(|name| dir_of(name) == consumer_dir)
    };

    let (mut worker, environment) = NativeWorker::start(root);
    let mut keys = BTreeMap::new();
    let mut top_keys: [Option<String>; 2] = [None, None];
    let mut cold_top = None;
    let mut terminal_keys: [Option<String>; 2] = [None, None];
    let mut cold_terminal = None;
    let names = WORKSPACE_DAG_NAMES
        .into_iter()
        .chain(include_consumer.then_some(WORKSPACE_METADATA_DAG_CONSUMER))
        .collect::<Vec<_>>();
    let mut request_ids = BTreeSet::new();
    let mut executions = 0;
    let rounds = if consumer_shares_search_dir { 10 } else { 8 };
    for number in 1..=rounds {
        let variant = ((number - 1) % 2) as usize;
        let source = if number < 5 { &first } else { &second };
        profile["source_root"] = json!(source);
        write(source, "top-value.txt", variants[variant]);
        // Under shared `debug/deps`, the first cold library cannot see the
        // binary metadata that Cargo creates afterwards, so cold A and warm A
        // earn separate evidence. Under per-unit build dirs, both share the
        // same key and earn hits directly after 3 independent samples each.
        let hit = number > if consumer_shares_search_dir { 7 } else { 6 };
        let before_journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
        // run_with_environment starts and joins a distinct coordinator
        // process each time. The private target family is never changed.
        let (code, events, output) =
            run_with_environment(root, 1210 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        let diagnostics = workspace_dag_metadata_observations_with_fresh(
            &events,
            &output,
            if number == 1 { "cold" } else { "restored" },
            &WORKSPACE_DAG_NAMES,
            if number == 1 {
                &[]
            } else {
                &WORKSPACE_DAG_NAMES[..2]
            },
            include_consumer,
            &[],
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "warm metadata completion fell back locally: {output}"
        );
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let mut expected_offers = if number == 1 {
            BTreeSet::from(WORKSPACE_DAG_NAMES)
        } else if hit {
            BTreeSet::new()
        } else {
            BTreeSet::from([WORKSPACE_DAG_NAMES[2]])
        };
        if include_consumer && !hit {
            expected_offers.insert(WORKSPACE_METADATA_DAG_CONSUMER);
        }
        assert_eq!(
            offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected_offers,
            "Cargo Fresh parents must not be re-executed: {output}"
        );
        let mut expected_hits = BTreeSet::new();
        if hit {
            expected_hits.insert(WORKSPACE_DAG_NAMES[2]);
            if include_consumer {
                expected_hits.insert(WORKSPACE_METADATA_DAG_CONSUMER);
            }
        }
        assert_eq!(
            hits.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected_hits,
            "only independently qualified edited library and terminal actions may replay: {output}"
        );
        if number == 1 {
            for name in &WORKSPACE_DAG_NAMES[..2] {
                keys.insert((*name).to_owned(), offered[*name].clone());
            }
        }
        let actual = if hit { &hits } else { &offered };
        let top = actual[WORKSPACE_DAG_NAMES[2]].clone();
        if consumer_shares_search_dir && number == 1 {
            cold_top = Some(top.clone());
        } else if let Some(previous) = &top_keys[variant] {
            assert_eq!(
                &top, previous,
                "restoring a prior source variant split its action key"
            );
        } else {
            top_keys[variant] = Some(top.clone());
        }
        if consumer_shares_search_dir && number == 3 {
            assert_ne!(
                Some(&top),
                cold_top.as_ref(),
                "the binary's empty metadata was dropped from the warm action identity"
            );
        }
        if number == if consumer_shares_search_dir { 3 } else { 2 } {
            assert_ne!(
                top_keys[0], top_keys[1],
                "the source edit must change the consumer key"
            );
        }
        if hit {
            assert!(
                events
                    .iter()
                    .any(|event| { event["decision"] == "served" && event["key"] == top }),
                "the earned metadata hit was not installed: {output}"
            );
        }
        keys.insert(WORKSPACE_DAG_NAMES[2].to_owned(), top);
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            let actual = events
                .iter()
                .filter(|event| event["kind"] == kind)
                .map(|event| event["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), expected.len(), "{kind}: {output}");
            assert_eq!(
                actual.into_iter().collect::<BTreeSet<_>>(),
                expected,
                "{output}"
            );
        }
        for (index, name) in WORKSPACE_DAG_NAMES.iter().enumerate() {
            let class = match (mixed, index) {
                (true, 0) => "rustc-dependency-compile",
                (false, 0) => "rustc-workspace-closed-metadata-v2",
                (true, _) => "rustc-workspace-committed-mixed-metadata-v2",
                (false, _) => "rustc-workspace-committed-metadata-v2",
            };
            assert_closed_workspace_leaf_evidence(
                root,
                &keys[*name],
                if index < 2 {
                    1
                } else if consumer_shares_search_dir && variant == 0 && number > 1 {
                    (number / 2).min(3) as usize
                } else {
                    number.div_ceil(2).min(3) as usize
                },
                class,
            );
        }
        if mixed {
            assert_qualified_immutable_leaf(root, &keys[WORKSPACE_DAG_NAMES[0]], "check");
        }
        if include_consumer {
            let terminal = actual[WORKSPACE_METADATA_DAG_CONSUMER].clone();
            if consumer_shares_search_dir && number == 1 {
                cold_terminal = Some(terminal.clone());
            } else if let Some(previous) = &terminal_keys[variant] {
                assert_eq!(
                    &terminal, previous,
                    "restoring a prior source variant split its terminal action key"
                );
            } else {
                terminal_keys[variant] = Some(terminal.clone());
            }
            if consumer_shares_search_dir && number == 3 {
                assert_ne!(
                    Some(&terminal),
                    cold_terminal.as_ref(),
                    "the terminal lost its distinct cold/warm top producer identity"
                );
            }
            if number == if consumer_shares_search_dir { 3 } else { 2 } {
                assert_ne!(
                    terminal_keys[0], terminal_keys[1],
                    "the source edit must change the terminal key"
                );
            }
            if hit {
                assert!(
                    events
                        .iter()
                        .any(|event| { event["decision"] == "served" && event["key"] == terminal }),
                    "the earned terminal metadata hit was not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &terminal,
                if consumer_shares_search_dir && variant == 0 && number > 1 {
                    (number / 2).min(3) as usize
                } else {
                    number.div_ceil(2).min(3) as usize
                },
                "rustc-workspace-terminal-metadata-v2",
            );
            keys.insert(WORKSPACE_METADATA_DAG_CONSUMER.to_owned(), terminal);
        }
        let files = workspace_dag_metadata_files_with_consumer(
            &sole_retained_target(root),
            &output,
            &WORKSPACE_DAG_NAMES,
            include_consumer,
        );
        assert_workspace_dag_ancestry(root, &keys, &files, &names);
        assert_eq!(
            &files, &stock[variant].0,
            "stock/warm/replayed metadata bytes differ"
        );
        assert_eq!(
            &diagnostics, &stock[variant].1,
            "stock/warm/replayed diagnostics differ"
        );
        executions += offered.len();
        if !offered.is_empty() {
            assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "only current compiler offers may acquire a worker toolchain"
        );
        if let Some(before) = before_journal {
            assert_eq!(read_bounded(&worker.state.join("requests.json")), before);
        }
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    }
    assert_eq!(
        executions,
        match (include_consumer, consumer_shares_search_dir) {
            (false, _) => 8,
            (true, false) => 14,
            (true, true) => 16,
        }
    );
    assert_eq!(
        request_ids.len(),
        if consumer_shares_search_dir { 7 } else { 6 }
    );

    // Every Cargo unit would now be Fresh. Revocation must reject the trusted
    // seed before Cargo can consume those bytes, even without a new wrapper
    // request. Dropping only the registry proof would leave revoked metadata
    // usable through ordinary Cargo freshness.
    let seed_metadata = sole_retained_target(root)
        .parent()
        .unwrap()
        .join("metadata.json");
    let before_seed = read_bounded(&seed_metadata);
    let before_journal = read_bounded(&worker.state.join("requests.json"));
    {
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &root.join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        cas.store()
            .lock()
            .unwrap()
            .add_quarantine(
                QuarantineScope::ActionEntry,
                &keys[WORKSPACE_DAG_NAMES[0]],
                "native warm-target producer revocation",
            )
            .unwrap();
    }
    let (code, events, output) = run_with_environment(root, 1225, &profile, &environment);
    assert_ne!(code, 0, "a revoked warm producer reached Cargo: {output}");
    assert!(
        output.to_ascii_lowercase().contains("quarantin"),
        "{output}"
    );
    assert!(output.contains(&keys[WORKSPACE_DAG_NAMES[0]]), "{output}");
    assert!(
        !events.iter().any(|event| matches!(
            event["kind"].as_str(),
            Some(
                "canonical-compilation-started"
                    | "rabsd-remote-dependency-admitted"
                    | "rabsd-remote-dependency-executed"
            )
        )),
        "revoked committed bytes must be refused before Cargo starts: {output}"
    );
    assert!(
        !output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|event| event["reason"] == "compiler-artifact"),
        "Cargo used the revoked warm target: {output}"
    );
    assert_eq!(
        read_bounded(&worker.state.join("requests.json")),
        before_journal
    );
    assert_eq!(read_bounded(&seed_metadata), before_seed);
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; denied external compiler input and real local fallback must not qualify either mixed workspace class"]
fn canonical_workspace_mixed_dependency_dag_refuses_cache_authority_from_a_local_fallback_producer()
{
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    for command in ["build", "check"] {
        let (owner, mut profile) = native_fixture();
        let root = owner.path();
        let source = root.join("mixed-dag-fallback");
        mixed_workspace_dag_source(&source, true);
        profile["source_root"] = json!(source);
        profile["command"] = json!(command);
        profile["selection"] = json!({"workspace":true,"lib":true});
        if command == "check" {
            profile["selection"]["bins"] = json!(true);
        }
        profile["env"] = json!({"WORKSPACE_DAG_INPUT":"unqualified external dependency"});
        profile["jobs"] = json!(1);
        let (mut worker, environment) = NativeWorker::start(root);
        let mut fresh_attempts = BTreeMap::new();
        for number in 1..=2 {
            let (code, events, output) =
                run_with_environment(root, 1120 + number, &profile, &environment);
            assert_eq!(
                code, 0,
                "fallback must preserve valid Cargo {command}: {output}"
            );
            assert!(decisions(&events, "hit").is_empty(), "{output}");
            assert!(decisions(&events, "execute").is_empty(), "{output}");
            assert!(
                !output
                    .contains("canonical-project-executors-require-isolated-dependency-execution"),
                "the graph guard preempted the external provenance control: {output}"
            );
            let offered = decisions(&events, "remote-offer");
            assert_eq!(
                offered.len(),
                if command == "check" { 4 } else { 3 },
                "{output}"
            );
            let producer = &offered[WORKSPACE_DAG_NAMES[0]];
            // Rlib execution denies procfs. Ordinary metadata may read it but
            // must fail the existing dep-info closure check before publication.
            // Both routes must settle and run Cargo's unobserved local fallback.
            assert!(
                events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-failed" && event["key"] == *producer
                }),
                "the unqualified external leaf did not take real fallback: {output}"
            );
            assert!(
                !events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == *producer
                }),
                "an unqualified external leaf was accepted: {output}"
            );
            for name in &WORKSPACE_DAG_NAMES[1..] {
                assert_fresh_workspace_execution(
                    root,
                    &events,
                    &output,
                    name,
                    &offered[*name],
                    &mut fresh_attempts,
                );
            }
            if command == "check" {
                closed_workspace_metadata_dag_observations(&events, &output, "disabled");
                assert_fresh_workspace_execution(
                    root,
                    &events,
                    &output,
                    WORKSPACE_METADATA_DAG_CONSUMER,
                    &offered[WORKSPACE_METADATA_DAG_CONSUMER],
                    &mut fresh_attempts,
                );
            } else {
                closed_workspace_dag_outputs(&events, &output);
            }
            worker.completed_receipt();
            let cas = rabsd::janitor::store::mount_and_reconcile(
                &root.join("state/canonical-compile-v1/cas"),
            )
            .unwrap();
            let mut store = cas.store().lock().unwrap();
            assert!(
                store
                    .published_manifest_key_str(producer)
                    .unwrap()
                    .is_none()
            );
            assert!(!store.has_evidence_key(producer).unwrap());
            assert!(
                store
                    .query(
                        "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
                        &[
                            SqlValue::Text("rabs-committed-immutable-leaf-v1".into()),
                            SqlValue::Text(producer.clone()),
                        ],
                    )
                    .unwrap()
                    .is_empty()
            );
            for key in offered.values() {
                assert!(store.list_provisional_ancestors(key).unwrap().is_empty());
                assert!(
                    store
                        .query(
                            "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                            &[SqlValue::Text(key.clone())],
                        )
                        .unwrap()
                        .is_empty(),
                    "an unqualified external leaf authorized mixed replay"
                );
            }
        }
        worker.finish();
    }
}

const IMMUTABLE_WORKSPACE_DAG_NAMES: [&str; 4] = [
    WORKSPACE_DAG_NAMES[0],
    "canonical_dag_external",
    WORKSPACE_DAG_NAMES[1],
    WORKSPACE_DAG_NAMES[2],
];

fn immutable_workspace_dag_source(root: &Path, denied_middle: bool) {
    mixed_workspace_dag_source(root, false);
    let leaf: Value = serde_json::from_slice(&read_bounded(
        &root.join("vendor/canonical_dag_leaf/.cargo-checksum.json"),
    ))
    .unwrap();
    let leaf = leaf["package"].as_str().unwrap();
    let mut middle = "pub use canonical_dag_leaf::Payload;\npub const fn payload() -> Payload { canonical_dag_leaf::payload() }\n".to_owned();
    if denied_middle {
        middle.push_str("pub const PROCESS: &str = include_str!(\"/proc/self/status\");\n");
    }
    let external = vendor(
        root,
        IMMUTABLE_WORKSPACE_DAG_NAMES[1],
        BTreeMap::from([
            (
                "Cargo.toml",
                "[package]\nname='canonical_dag_external'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncanonical_dag_leaf='=0.1.0'\n",
            ),
            ("src/lib.rs", middle.as_str()),
        ]),
    );
    write(
        root,
        "Cargo.lock",
        format!(
            "version=4\n\n[[package]]\nname='canonical_dag_external'\nversion='0.1.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{external}'\ndependencies=['canonical_dag_leaf']\n\n[[package]]\nname='canonical_dag_leaf'\nversion='0.1.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{leaf}'\n\n[[package]]\nname='canonical_dag_middle'\nversion='0.1.0'\ndependencies=['canonical_dag_external']\n\n[[package]]\nname='canonical_dag_top'\nversion='0.1.0'\ndependencies=['canonical_dag_middle']\n"
        ),
    );
    write(
        root,
        "middle/Cargo.toml",
        "[package]\nname='canonical_dag_middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncanonical_dag_external='=0.1.0'\n",
    );
    // Both workspace libraries must resolve Payload through two immutable
    // producers. Neither workspace manifest declares the defining leaf.
    write(
        root,
        "middle/src/lib.rs",
        "pub use canonical_dag_external::Payload;\npub const SOURCE: &str = include_str!(\"../../shared/value.txt\");\npub const ENVIRONMENT: &str = env!(\"WORKSPACE_DAG_INPUT\");\npub const fn payload() -> Payload { canonical_dag_external::payload() }\n",
    );
}

fn assert_no_immutable_leaf_qualification(root: &Path, key: &str) {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    assert!(
        cas.store()
            .lock()
            .unwrap()
            .query(
                "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
                &[
                    SqlValue::Text("rabs-committed-immutable-leaf-v1".into()),
                    SqlValue::Text(key.to_owned()),
                ],
            )
            .unwrap()
            .is_empty(),
        "local publication or a non-leaf producer acquired immutable-leaf authority"
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual immutable dependency DAG and workspace archive publication, independent samples and relocated replay"]
fn canonical_workspace_immutable_dependency_dag_archives_earn_transitive_replay_across_worktrees() {
    immutable_workspace_dag_replay("build");
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual immutable dependency DAG and workspace metadata publication with fresh downstream typechecking"]
fn canonical_workspace_immutable_dependency_dag_metadata_earns_transitive_replay_across_worktrees()
{
    immutable_workspace_dag_replay("check");
}

fn immutable_workspace_dag_replay(command: &str) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("immutable-dag-a");
    let second = root.join("immutable-dag-b");
    immutable_workspace_dag_source(&first, false);
    immutable_workspace_dag_source(&second, false);
    profile["source_root"] = json!(first);
    profile["command"] = json!(command);
    profile["selection"] = json!({"workspace":true,"lib":true});
    if command == "check" {
        profile["selection"]["bins"] = json!(true);
    }
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"committed immutable DAG environment"});
    profile["jobs"] = json!(1);
    assert_eq!(profile["vendor"], "vendor");
    assert!(profile.get("target_cache").is_none());

    let mut stock_profile = profile.clone();
    if command == "check" {
        stock_profile["target_cache"] =
            json!({"runtime_epoch":"immutable-dag-metadata-stock-v1", "max_bytes":268435456});
    }
    let (code, events, output) = run(root, 1140, &stock_profile);
    assert_eq!(code, 0, "{output}");
    assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
    assert!(decisions(&events, "hit").is_empty(), "{output}");
    let stock_local = decisions(&events, "execute");
    assert!(
        stock_local
            .keys()
            .all(|name| IMMUTABLE_WORKSPACE_DAG_NAMES[..2].contains(&name.as_str())),
        "stock workspace units cannot acquire local cache authority: {output}"
    );
    if command == "check" {
        assert_eq!(
            stock_local
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                IMMUTABLE_WORKSPACE_DAG_NAMES[0],
                IMMUTABLE_WORKSPACE_DAG_NAMES[1]
            ]),
            "the control must actually publish both ordinary local dependency metadata results: {output}"
        );
        for key in stock_local.values() {
            assert_closed_workspace_leaf_evidence(root, key, 1, "rustc-dependency-compile");
            assert_no_immutable_leaf_qualification(root, key);
        }
    }
    let mut targets = BTreeSet::new();
    let stock = workspace_dag_outputs(
        root,
        command,
        &events,
        &output,
        &mut targets,
        &IMMUTABLE_WORKSPACE_DAG_NAMES,
    );

    let (mut worker, environment) = NativeWorker::start(root);
    let mut keys: Option<BTreeMap<String, String>> = None;
    let names = IMMUTABLE_WORKSPACE_DAG_NAMES
        .into_iter()
        .chain((command == "check").then_some(WORKSPACE_METADATA_DAG_CONSUMER))
        .collect::<Vec<_>>();
    let mut request_ids = BTreeSet::new();
    let mut executions = 0;
    for number in 1..=5 {
        if number == 5 {
            profile["source_root"] = json!(second);
        }
        if command == "check" {
            // Only the private target family changes: the exact action keys
            // below must remain stable, and Cargo must request every compiler.
            profile["target_cache"] = json!({
                "runtime_epoch":format!("immutable-dag-metadata-{number}-v1"),
                "max_bytes":268435456,
            });
        }
        let before_journal =
            (number > 3).then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 1140 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "immutable DAG qualification fell back locally: {output}"
        );
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let hit = number > 3;
        let actual = if hit {
            assert_eq!(Some(&hits), keys.as_ref(), "{output}");
            assert!(
                offered.is_empty(),
                "a trained immutable DAG dispatched compiler work: {output}"
            );
            hits
        } else {
            assert!(hits.is_empty(), "unearned immutable DAG hit: {output}");
            let mut expected = BTreeSet::from(IMMUTABLE_WORKSPACE_DAG_NAMES);
            if command == "check" {
                expected.insert(WORKSPACE_METADATA_DAG_CONSUMER);
            }
            assert_eq!(
                offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                expected,
                "every qualifying unit must reach the real worker: {output}"
            );
            offered.clone()
        };
        if let Some(previous) = &keys {
            assert_eq!(
                &actual, previous,
                "cold or relocated roots split immutable DAG keys"
            );
        }
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            let actual = events
                .iter()
                .filter(|event| event["kind"] == kind)
                .map(|event| event["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), expected.len(), "{kind}: {output}");
            assert_eq!(
                actual.into_iter().collect::<BTreeSet<_>>(),
                expected,
                "{output}"
            );
        }
        for (index, name) in IMMUTABLE_WORKSPACE_DAG_NAMES.iter().enumerate() {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served" && event["key"] == actual[*name]
                    }),
                    "a cached immutable DAG output was not installed: {output}"
                );
            }
            if let Some(local) = stock_local.get(*name) {
                assert_ne!(
                    &actual[*name], local,
                    "an ordinary local dependency lent authority to the committed DAG"
                );
            }
            let class = match (index, command) {
                (0, _) => "rustc-dependency-compile",
                (1, "build") => "rustc-immutable-committed-dag-rlib-v1",
                (1, _) => "rustc-immutable-committed-dag-metadata-v1",
                (_, "build") => "rustc-workspace-committed-dag-rlib-v2",
                _ => "rustc-workspace-committed-dag-metadata-v2",
            };
            assert_closed_workspace_leaf_evidence(
                root,
                &actual[*name],
                number.min(3) as usize,
                class,
            );
        }
        assert_qualified_immutable_leaf(root, &actual[IMMUTABLE_WORKSPACE_DAG_NAMES[0]], command);
        assert_no_immutable_leaf_qualification(root, &actual[IMMUTABLE_WORKSPACE_DAG_NAMES[1]]);
        if command == "check" {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served"
                            && event["key"] == actual[WORKSPACE_METADATA_DAG_CONSUMER]
                    }),
                    "the cached terminal metadata was not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &actual[WORKSPACE_METADATA_DAG_CONSUMER],
                number.min(3) as usize,
                "rustc-workspace-terminal-metadata-v2",
            );
        }
        let (files, diagnostics) = workspace_dag_outputs(
            root,
            command,
            &events,
            &output,
            &mut targets,
            &IMMUTABLE_WORKSPACE_DAG_NAMES,
        );
        assert_workspace_dag_ancestry(root, &actual, &files, &names);
        assert_eq!(
            (files, diagnostics),
            stock,
            "stock/cold/hit immutable DAG bytes differ"
        );
        executions += offered.len();
        if !offered.is_empty() {
            assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "only independently offered compiler requests may execute"
        );
        if let Some(before) = before_journal {
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before,
                "a complete immutable DAG hit reached the worker request journal"
            );
        }
        keys = Some(actual);
    }
    if command == "check" {
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; a qualified immutable leaf cannot turn a locally falling-back external middle into workspace cache authority"]
fn canonical_workspace_immutable_dependency_dag_refuses_cache_authority_from_a_local_fallback_middle()
 {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    for command in ["build", "check"] {
        let (owner, mut profile) = native_fixture();
        let root = owner.path();
        let source = root.join("immutable-dag-fallback");
        immutable_workspace_dag_source(&source, true);
        profile["source_root"] = json!(source);
        profile["command"] = json!(command);
        profile["selection"] = json!({"workspace":true,"lib":true});
        if command == "check" {
            profile["selection"]["bins"] = json!(true);
        }
        profile["env"] = json!({"WORKSPACE_DAG_INPUT":"unqualified external middle"});
        profile["jobs"] = json!(1);
        let (mut worker, environment) = NativeWorker::start(root);
        let mut fresh_attempts = BTreeMap::new();
        for number in 1..=2 {
            let (code, events, output) =
                run_with_environment(root, 1160 + number, &profile, &environment);
            assert_eq!(
                code, 0,
                "fallback must preserve valid Cargo {command}: {output}"
            );
            assert!(decisions(&events, "hit").is_empty(), "{output}");
            assert!(decisions(&events, "execute").is_empty(), "{output}");
            assert!(
                !output
                    .contains("canonical-project-executors-require-isolated-dependency-execution"),
                "the graph guard preempted the external provenance control: {output}"
            );
            let offered = decisions(&events, "remote-offer");
            let mut expected = BTreeSet::from(IMMUTABLE_WORKSPACE_DAG_NAMES);
            if command == "check" {
                expected.insert(WORKSPACE_METADATA_DAG_CONSUMER);
            }
            assert_eq!(
                offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                expected,
                "{output}"
            );
            let leaf = &offered[IMMUTABLE_WORKSPACE_DAG_NAMES[0]];
            assert_closed_workspace_leaf_evidence(
                root,
                leaf,
                number as usize,
                "rustc-dependency-compile",
            );
            assert_qualified_immutable_leaf(root, leaf, command);
            let middle = &offered[IMMUTABLE_WORKSPACE_DAG_NAMES[1]];
            assert!(
                events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-failed" && event["key"] == *middle
                }),
                "the external middle did not take actual compiler or closure fallback: {output}"
            );
            assert!(
                !events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == *middle
                }),
                "a denied external middle was accepted: {output}"
            );
            assert_no_immutable_leaf_qualification(root, middle);
            for name in &IMMUTABLE_WORKSPACE_DAG_NAMES[2..] {
                assert_fresh_workspace_execution(
                    root,
                    &events,
                    &output,
                    name,
                    &offered[*name],
                    &mut fresh_attempts,
                );
            }
            if command == "check" {
                workspace_dag_metadata_observations(
                    &events,
                    &output,
                    "disabled",
                    &IMMUTABLE_WORKSPACE_DAG_NAMES,
                );
                assert_fresh_workspace_execution(
                    root,
                    &events,
                    &output,
                    WORKSPACE_METADATA_DAG_CONSUMER,
                    &offered[WORKSPACE_METADATA_DAG_CONSUMER],
                    &mut fresh_attempts,
                );
            } else {
                workspace_dag_archive_outputs(&events, &output, &IMMUTABLE_WORKSPACE_DAG_NAMES);
            }
            worker.completed_receipt();
            let cas = rabsd::janitor::store::mount_and_reconcile(
                &root.join("state/canonical-compile-v1/cas"),
            )
            .unwrap();
            let mut store = cas.store().lock().unwrap();
            assert!(store.published_manifest_key_str(middle).unwrap().is_none());
            assert!(!store.has_evidence_key(middle).unwrap());
            assert!(!store.has_serving_state_key(middle).unwrap());
            for key in offered.values().filter(|key| *key != leaf) {
                assert!(store.list_provisional_ancestors(key).unwrap().is_empty());
                assert!(
                    store
                        .query(
                            "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                            &[SqlValue::Text(key.clone())],
                        )
                        .unwrap()
                        .is_empty(),
                    "an unqualified external middle authorized downstream replay"
                );
            }
        }
        worker.finish();
    }
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual committed workspace DAG publication, independent samples and relocated replay"]
fn canonical_workspace_committed_dag_earns_transitive_replay_across_worktrees() {
    workspace_committed_archive_dag_replay(WorkspaceDagFixture::Pure);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated leaf archive samples, stock comparison and ordinary transitive consumer replay"]
fn canonical_generated_workspace_archive_leaf_earns_transitive_replay_across_worktrees() {
    workspace_committed_archive_dag_replay(WorkspaceDagFixture::GeneratedLeaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; two generated archive consumers, exact committed transitive inputs, stock comparison and relocated ordinary-consumer replay"]
fn canonical_generated_workspace_archive_dag_earns_transitive_replay_across_worktrees() {
    workspace_committed_archive_dag_replay(WorkspaceDagFixture::GeneratedConsumers);
}

fn workspace_committed_archive_dag_replay(fixture: WorkspaceDagFixture) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("dag-a");
    let second = root.join("dag-b");
    fixture.prepare(&first, false);
    fixture.prepare(&second, false);
    let names = fixture.names();
    profile["source_root"] = json!(first);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("build");
    profile["selection"] = json!({"workspace":true,"lib":true});
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"committed DAG environment"});
    profile["jobs"] = json!(1);
    assert!(profile.get("target_cache").is_none());
    let stock = (!fixture.generated_members().is_empty()).then(|| {
        let (code, events, output) = run(root, 900, &profile);
        assert_eq!(code, 0, "{output}");
        for decision in ["remote-offer", "execute", "hit"] {
            assert!(decisions(&events, decision).is_empty(), "{output}");
        }
        fixture.assert_scripts(&output);
        let (_, files, diagnostics) = workspace_dag_archive_outputs(&events, &output, names);
        (files, diagnostics)
    });
    let (mut worker, environment) = NativeWorker::start(root);
    let mut baseline = None;
    let mut keys = None;
    let mut targets = BTreeSet::new();
    let mut receipts = BTreeSet::new();

    for number in 1..=3 {
        let (code, events, output) =
            run_with_environment(root, 900 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        fixture.assert_scripts(&output);
        let offered = decisions(&events, "remote-offer");
        assert_eq!(
            offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            names.iter().copied().collect::<BTreeSet<_>>(),
            "{output}"
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            decisions(&events, "hit").is_empty(),
            "unearned hit: {output}"
        );
        for (index, name) in names.iter().enumerate() {
            assert!(
                events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-executed"
                        && event["key"] == offered[*name]
                }),
                "a qualifying DAG sample did not execute on the worker: {output}"
            );
            assert_closed_workspace_leaf_evidence(
                root,
                &offered[*name],
                number as usize,
                fixture.class(index, false),
            );
        }
        let (target, files, diagnostics) = workspace_dag_archive_outputs(&events, &output, names);
        assert!(targets.insert(target));
        assert_workspace_dag_ancestry(root, &offered, &files, names);
        if let Some(stock) = &stock {
            assert_eq!(
                &(&files, &diagnostics),
                &(&stock.0, &stock.1),
                "stock and isolated generated DAG outputs differ"
            );
        }
        if let Some(expected) = &baseline {
            assert_eq!(
                &(files, diagnostics),
                expected,
                "independent native DAG results differ"
            );
            assert_eq!(
                keys.as_ref(),
                Some(&offered),
                "fresh Cargo roots split the DAG identities"
            );
        } else {
            baseline = Some((files, diagnostics));
            keys = Some(offered);
        }
        let receipt = worker.completed_receipt();
        assert!(receipts.insert(receipt["request_id"].as_u64().unwrap()));
    }
    let keys = keys.unwrap();
    let baseline = baseline.unwrap();
    let journal = read_bounded(&worker.state.join("requests.json"));
    let executions = worker
        .events()
        .into_iter()
        .filter(|event| event["kind"] == "worker-toolchain-acquired")
        .count();
    assert_eq!(executions, names.len() * 3);

    for (number, source) in [(4, &first), (5, &second)] {
        profile["source_root"] = json!(source);
        let (code, events, output) =
            run_with_environment(root, 900 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        fixture.assert_scripts(&output);
        assert_eq!(decisions(&events, "hit"), keys, "{output}");
        assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-admitted" | "rabsd-remote-dependency-executed")
            )),
            "a trained DAG hit admitted or executed a remote action: {output}"
        );
        for (index, name) in names.iter().enumerate() {
            assert!(
                events
                    .iter()
                    .any(|event| { event["decision"] == "served" && event["key"] == keys[*name] }),
                "{output}"
            );
            assert_closed_workspace_leaf_evidence(
                root,
                &keys[*name],
                3,
                fixture.class(index, false),
            );
        }
        let (target, files, diagnostics) = workspace_dag_archive_outputs(&events, &output, names);
        assert!(targets.insert(target));
        assert_workspace_dag_ancestry(root, &keys, &files, names);
        assert_eq!(
            (files, diagnostics),
            baseline,
            "cache replay changed native DAG output bytes"
        );
        assert_eq!(
            read_bounded(&worker.state.join("requests.json")),
            journal,
            "a DAG cache hit reached the worker execution journal"
        );
        assert_eq!(
            worker
                .events()
                .into_iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions
        );
    }
    worker.finish();
}

fn executor_workspace_dag_source(root: &Path, command: &str) {
    closed_workspace_dag_source(root);
    let target = match command {
        "test" => "[[test]]\nname='executor_behavior'\npath='tests/behavior.rs'\n",
        "run" => "[[bin]]\nname='executor_program'\npath='src/main.rs'\ntest=false\nbench=false\n",
        _ => panic!("unsupported executor fixture command"),
    };
    write(
        root,
        "top/Cargo.toml",
        format!(
            "[package]\nname='canonical_dag_top'\nversion='0.1.0'\nedition='2021'\nautobins=false\nautotests=false\n[lib]\ntest=false\ndoctest=false\n[dependencies]\ncanonical_dag_middle={{path='../middle'}}\n{target}"
        ),
    );
    if command == "test" {
        write(
            root,
            "top/tests/behavior.rs",
            r#"#[test]
fn current_success() {
    assert_eq!(canonical_dag_top::ANSWER, 42);
    println!("RABS_EXECUTOR_CURRENT_TEST_PASS");
}

#[test]
fn current_failure() {
    assert_eq!(canonical_dag_top::ANSWER, 42);
    panic!("RABS_EXECUTOR_CURRENT_TEST_FAILURE");
}
"#,
        );
    } else {
        write(
            root,
            "top/src/main.rs",
            r#"fn main() {
    assert_eq!(canonical_dag_top::ANSWER, 42);
    let current = std::env::args().nth(1).expect("current request argument");
    println!("RABS_EXECUTOR_CURRENT_PROGRAM={current}");
    if std::env::args().any(|arg| arg == "--fail") {
        std::process::exit(7);
    }
}
"#,
        );
    }
}

fn executor_workspace_selection(command: &str, round: u32) -> Value {
    if command == "test" {
        json!({
            "packages":["canonical_dag_top"], "test":["executor_behavior"],
            "test_filter":if round == 5 { "current_failure" } else { "current_success" },
            "test_args":["--nocapture", "--exact", "--test-threads=1"],
        })
    } else {
        let mut arguments = vec![format!("request-{round}")];
        if round == 5 {
            arguments.push("--fail".into());
        }
        json!({"packages":["canonical_dag_top"], "bin":["executor_program"],
            "run_args":arguments})
    }
}

fn assert_current_workspace_executor(
    command: &str,
    round: u32,
    code: i32,
    events: &[Value],
    output: &str,
) {
    let failed = round == 5;
    assert_eq!(
        code,
        if failed {
            if command == "test" { 101 } else { 7 }
        } else {
            0
        },
        "the current {command} outcome was not preserved: {output}"
    );
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], command);
    assert_eq!(started[0]["private_target_state"], "cold");
    assert_eq!(started[0]["test_result_cache"], false);
    assert_eq!(started[0]["program_result_cache"], false);
    assert_eq!(started[0]["test_execution"], command == "test");
    assert_eq!(started[0]["run_execution"], command == "run");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "a current executor outcome became a cached compilation delivery: {output}"
    );
    let name = if command == "test" {
        assert!(
            output.contains(if failed {
                "RABS_EXECUTOR_CURRENT_TEST_FAILURE"
            } else {
                "RABS_EXECUTOR_CURRENT_TEST_PASS"
            }),
            "{output}"
        );
        "executor_behavior"
    } else {
        assert!(
            output.contains(&format!("RABS_EXECUTOR_CURRENT_PROGRAM=request-{round}")),
            "the program replayed another request's output: {output}"
        );
        "executor_program"
    };
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact" && event["target"]["name"] == name)
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1, "{output}");
    assert_eq!(artifacts[0]["fresh"], false, "{output}");
    assert!(artifacts[0]["executable"].is_string(), "{output}");
    assert_eq!(artifacts[0]["profile"]["test"], command == "test");
    for decision in ["remote-offer", "execute", "hit"] {
        assert!(
            !decisions(events, decision).contains_key(name),
            "the final executable or harness gained compiler cache authority: {output}"
        );
    }
}

/// The Cargo operation can execute arbitrary project code while each admitted
/// ordinary library still obtains its result from an independent closed worker.
/// Runtime arguments/filters change after library qualification; current test
/// and program failures must survive even when all three library actions hit.
fn workspace_executor_dag_replay(command: &str) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("executor-dag-a");
    let second = root.join("executor-dag-b");
    executor_workspace_dag_source(&first, command);
    executor_workspace_dag_source(&second, command);
    profile["source_root"] = json!(first);
    profile["vendor"] = Value::Null;
    profile["command"] = json!(command);
    profile["selection"] = executor_workspace_selection(command, 0);
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"closed libraries with current executors"});
    profile["jobs"] = json!(1);
    profile["target_cache"] = json!({
        "runtime_epoch":format!("executor-{command}-stock-v1"), "max_bytes":268435456,
    });

    // With no configured remote worker, the project-executor barrier must
    // preserve ordinary Cargo compilation without admitting local evidence.
    let (code, events, output) = run(root, 1400, &profile);
    assert_current_workspace_executor(command, 0, code, &events, &output);
    for decision in ["remote-offer", "execute", "hit"] {
        assert!(decisions(&events, decision).is_empty(), "{output}");
    }
    let stock_target = sole_retained_target(root);
    let baseline = workspace_dag_archive_files(&stock_target, &output, &WORKSPACE_DAG_NAMES);
    let mut families =
        BTreeSet::from([stock_target.parent().unwrap().parent().unwrap().to_owned()]);
    let (mut worker, environment) = NativeWorker::start(root);
    let mut keys: Option<BTreeMap<String, String>> = None;
    let mut receipts = BTreeSet::new();

    for round in 1..=5 {
        if round == 5 {
            profile["source_root"] = json!(second);
        }
        profile["selection"] = executor_workspace_selection(command, round);
        // Each operation retains a distinct cold target, so every ordinary
        // library must reach rustc or the real action cache, never Cargo Fresh.
        profile["target_cache"] = json!({
            "runtime_epoch":format!("executor-{command}-{round}-v1"), "max_bytes":268435456,
        });
        let hit = round >= 4;
        let journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 1400 + round, &profile, &environment);
        assert_current_workspace_executor(command, round, code, &events, &output);
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "an isolated library failed or silently fell back locally: {output}"
        );
        let actual = decisions(&events, if hit { "hit" } else { "remote-offer" });
        assert_eq!(
            actual.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(WORKSPACE_DAG_NAMES),
            "every ordinary workspace library must reach its isolated cache class: {output}"
        );
        assert!(
            decisions(&events, if hit { "remote-offer" } else { "hit" }).is_empty(),
            "unearned replay or a missed trained action: {output}"
        );
        if let Some(expected) = &keys {
            assert_eq!(
                &actual, expected,
                "runtime arguments, target placement or worktree location split library identity"
            );
        } else {
            keys = Some(actual.clone());
        }
        for (index, name) in WORKSPACE_DAG_NAMES.iter().enumerate() {
            assert_closed_workspace_leaf_evidence(
                root,
                &actual[*name],
                round.min(3) as usize,
                if index == 0 {
                    "rustc-workspace-closed-rlib-v2"
                } else {
                    "rustc-workspace-committed-rlib-v2"
                },
            );
            assert!(
                events.iter().any(|event| {
                    event["key"] == actual[*name]
                        && if hit {
                            event["decision"] == "served"
                        } else {
                            event["kind"] == "rabsd-remote-dependency-executed"
                        }
                }),
                "library result never completed its claimed path: {output}"
            );
        }
        let retained = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<BTreeSet<_>>();
        let added = retained.difference(&families).cloned().collect::<Vec<_>>();
        assert_eq!(
            added.len(),
            1,
            "this request must retain its own cold target"
        );
        families = retained;
        let target = added[0].join("seed/target");
        let outputs = workspace_dag_archive_files(&target, &output, &WORKSPACE_DAG_NAMES);
        assert_closed_workspace_dag_ancestry(root, &actual, &outputs.0);
        assert_eq!(
            outputs, baseline,
            "isolated compilation or replay changed stock library artifacts/diagnostics"
        );
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            3 * round.min(3) as usize,
            "the harness/program must stay local and trained libraries must avoid execution"
        );
        if let Some(journal) = journal {
            assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
            assert!(
                !events.iter().any(|event| matches!(
                    event["kind"].as_str(),
                    Some("rabsd-remote-dependency-admitted" | "rabsd-remote-dependency-executed")
                )),
                "a replayed library or current runtime body reached worker compiler admission"
            );
        } else {
            assert!(receipts.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real Cargo test with sampled workspace library replay and a current failing harness"]
fn canonical_cargo_test_reuses_closed_workspace_libraries_but_executes_current_tests() {
    workspace_executor_dag_replay("test");
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real Cargo run with sampled workspace library replay, current arguments and program failure"]
fn canonical_cargo_run_reuses_closed_workspace_libraries_but_executes_current_program() {
    workspace_executor_dag_replay("run");
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual committed metadata DAG and terminal-consumer qualification, ancestry and stock comparison"]
fn canonical_workspace_committed_metadata_dag_earns_transitive_replay_across_worktrees() {
    workspace_committed_metadata_dag_replay(WorkspaceDagFixture::Pure);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated leaf metadata samples, downstream terminal reuse, invalidation and stock comparison"]
fn canonical_generated_workspace_metadata_leaf_earns_transitive_replay_across_worktrees() {
    workspace_committed_metadata_dag_replay(WorkspaceDagFixture::GeneratedLeaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; two generated metadata consumers, exact committed ancestry, ordinary terminal replay, source/environment/membership invalidation and stock comparison"]
fn canonical_generated_workspace_metadata_dag_earns_transitive_replay_across_worktrees() {
    workspace_committed_metadata_dag_replay(WorkspaceDagFixture::GeneratedConsumers);
}

fn workspace_committed_metadata_dag_replay(fixture: WorkspaceDagFixture) {
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("metadata-dag-a");
    let second = root.join("metadata-dag-b");
    fixture.prepare(&first, true);
    fixture.prepare(&second, true);
    let libraries = fixture.names();
    profile["source_root"] = json!(first);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("check");
    profile["selection"] = json!({"workspace":true,"lib":true,"bins":true});
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"committed metadata environment"});
    profile["jobs"] = json!(1);
    assert!(profile.get("target_cache").is_none());

    let mut stock_profile = profile.clone();
    stock_profile["target_cache"] =
        json!({"runtime_epoch":"committed-metadata-stock-v1", "max_bytes":268435456});
    let (code, events, output) = run(root, 950, &stock_profile);
    assert_eq!(code, 0, "{output}");
    fixture.assert_scripts(&output);
    for decision in ["remote-offer", "execute", "hit"] {
        assert!(decisions(&events, decision).is_empty(), "{output}");
    }
    let stock_diagnostics = workspace_dag_metadata_observations_with_fresh(
        &events,
        &output,
        "cold",
        libraries,
        &[],
        true,
        fixture.generated_members(),
    );
    let stock_target = sole_retained_target(root);
    let stock_files = workspace_dag_metadata_files(&stock_target, &output, libraries);
    let mut families = BTreeSet::from([stock_target
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()]);

    let (mut worker, environment) = NativeWorker::start(root);
    let mut previous_keys: Option<BTreeMap<String, String>> = None;
    let names = libraries
        .iter()
        .copied()
        .chain([WORKSPACE_METADATA_DAG_CONSUMER])
        .collect::<Vec<_>>();
    let mut requests = BTreeSet::new();
    let mut executions = 0;
    for number in 1..=8 {
        match number {
            1..=4 => {}
            5 => profile["source_root"] = json!(second),
            6 => write(
                &second,
                "shared/value.txt",
                "changed source outside every library member\n",
            ),
            7 => {
                profile["env"]["WORKSPACE_DAG_INPUT"] =
                    json!("a different and longer declared metadata environment")
            }
            8 => write(
                &second,
                "directory-observations/new/marker",
                "new unconsumed workspace entry\n",
            ),
            _ => unreachable!(),
        }
        // A unique cold family retains the exact delivered metadata for the
        // committed-ancestor proof without allowing Cargo Fresh to skip rustc.
        profile["target_cache"] = json!({
            "runtime_epoch":format!("committed-metadata-dag-{number}-v1"),
            "max_bytes":268435456,
        });
        let hit = matches!(number, 4 | 5);
        let before_journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 950 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        fixture.assert_scripts(&output);
        let diagnostics = workspace_dag_metadata_observations_with_fresh(
            &events,
            &output,
            "cold",
            libraries,
            &[],
            true,
            fixture.generated_members(),
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "metadata DAG completion fell back locally: {output}"
        );
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let keys = if hit {
            assert_eq!(
                Some(&hits),
                previous_keys.as_ref(),
                "only the independently qualified DAG and terminal consumer may replay: {output}"
            );
            assert!(
                offered.is_empty(),
                "a complete metadata DAG hit dispatched compiler work: {output}"
            );
            hits
        } else {
            assert!(hits.is_empty(), "unearned or invalidated replay: {output}");
            assert_eq!(
                offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                names.iter().copied().collect::<BTreeSet<_>>(),
                "every actual Cargo unit must execute: {output}"
            );
            let keys = offered.clone();
            if let Some(previous) = &previous_keys {
                for name in &names {
                    if number <= 3 {
                        assert_eq!(keys[*name], previous[*name], "cold targets split {name}");
                    } else {
                        assert_ne!(keys[*name], previous[*name], "changed input reused {name}");
                    }
                }
            }
            keys
        };
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        for kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            let actual = events
                .iter()
                .filter(|event| event["kind"] == kind)
                .map(|event| event["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), expected.len(), "{kind}: {output}");
            assert_eq!(
                actual.into_iter().collect::<BTreeSet<_>>(),
                expected,
                "{output}"
            );
        }
        for (index, name) in names.iter().enumerate() {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served" && event["key"] == keys[*name]
                    }),
                    "the cached metadata was not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &keys[*name],
                if number <= 3 {
                    number as usize
                } else if hit {
                    3
                } else {
                    1
                },
                if *name == WORKSPACE_METADATA_DAG_CONSUMER {
                    "rustc-workspace-terminal-metadata-v2"
                } else {
                    fixture.class(index, true)
                },
            );
        }
        let new_families = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|family| !families.contains(family))
            .collect::<Vec<_>>();
        assert_eq!(
            new_families.len(),
            1,
            "each request must retain its own cold target"
        );
        let files =
            workspace_dag_metadata_files(&new_families[0].join("seed/target"), &output, libraries);
        assert!(families.insert(new_families[0].clone()));
        assert_workspace_dag_ancestry(root, &keys, &files, &names);
        if number <= 5 {
            assert_eq!(files, stock_files, "stock/cold/hit metadata bytes differ");
            assert_eq!(
                diagnostics, stock_diagnostics,
                "stock/cold/hit diagnostics differ"
            );
        }
        executions += offered.len();
        if !offered.is_empty() {
            assert!(requests.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "a trained metadata DAG and terminal consumer must skip every compiler"
        );
        if let Some(before) = before_journal {
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before,
                "a complete metadata DAG hit reached the worker request journal"
            );
        }
        previous_keys = Some(keys);
    }
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual local-fallback metadata must not acquire committed workspace DAG authority"]
fn canonical_workspace_dag_refuses_cache_authority_from_a_local_fallback_producer() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "build",
        WorkspaceDagFixture::Pure,
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; a failed producer and ordinary Cargo fallback must not authorize committed metadata descendants"]
fn canonical_workspace_metadata_dag_refuses_cache_authority_from_a_local_fallback_producer() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "check",
        WorkspaceDagFixture::Pure,
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; generated Rust reading process state must fall back without archive DAG cache authority"]
fn canonical_generated_workspace_archive_leaf_cannot_publish_after_namespace_fallback() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "build",
        WorkspaceDagFixture::GeneratedLeaf,
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; generated Rust reading process state must fall back without metadata DAG cache authority"]
fn canonical_generated_workspace_metadata_leaf_cannot_publish_after_namespace_fallback() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "check",
        WorkspaceDagFixture::GeneratedLeaf,
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; generated middle archive namespace failure preserves qualified leaf but denies all descendant cache authority"]
fn canonical_generated_workspace_archive_dag_cannot_publish_after_namespace_fallback() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "build",
        WorkspaceDagFixture::GeneratedConsumers,
    );
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; generated middle metadata namespace failure preserves qualified leaf but denies all descendant and terminal cache authority"]
fn canonical_generated_workspace_metadata_dag_cannot_publish_after_namespace_fallback() {
    workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
        "check",
        WorkspaceDagFixture::GeneratedConsumers,
    );
}

fn workspace_dag_refuses_cache_authority_from_a_local_fallback_producer(
    command: &str,
    fixture: WorkspaceDagFixture,
) {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("dag-fallback");
    fixture.prepare(&source, command == "check");
    let libraries = fixture.names();
    let producer_index = usize::from(matches!(fixture, WorkspaceDagFixture::GeneratedConsumers));
    let unsafe_source = match fixture {
        WorkspaceDagFixture::Pure => "leaf/src/lib.rs",
        WorkspaceDagFixture::GeneratedLeaf => "leaf/extra_generated.rs",
        WorkspaceDagFixture::GeneratedConsumers => "middle/generated.rs.in",
    };
    let original = if matches!(fixture, WorkspaceDagFixture::GeneratedLeaf) {
        String::new()
    } else {
        fs::read_to_string(source.join(unsafe_source)).unwrap()
    };
    write(
        &source,
        unsafe_source,
        format!("{original}\npub const PROCESS: &str = include_str!(\"/proc/self/status\");\n"),
    );
    profile["source_root"] = json!(source);
    profile["vendor"] = Value::Null;
    profile["command"] = json!(command);
    profile["selection"] = json!({"workspace":true,"lib":true});
    if command == "check" {
        profile["selection"]["bins"] = json!(true);
    }
    profile["env"] = json!({"WORKSPACE_DAG_INPUT":"unregistered producer environment"});
    profile["jobs"] = json!(1);
    assert!(profile.get("target_cache").is_none());
    let (mut worker, environment) = NativeWorker::start(root);
    let mut fresh_attempts = BTreeMap::new();
    let mut targets = BTreeSet::new();

    for number in 1..=2 {
        let (code, events, output) =
            run_with_environment(root, 920 + number, &profile, &environment);
        assert_eq!(
            code, 0,
            "local fallback must preserve a valid Cargo {command}: {output}"
        );
        fixture.assert_scripts(&output);
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        // A generated fixture also compiles an intentionally local build
        // script. Its local-capture refusal is expected; the exact leaf offer
        // and worker-failure checks below prove the library reached isolation.
        if matches!(fixture, WorkspaceDagFixture::Pure) {
            assert!(
                !output
                    .contains("canonical-project-executors-require-isolated-dependency-execution"),
                "the graph guard preempted the provenance control: {output}"
            );
        }
        let offered = decisions(&events, "remote-offer");
        assert_eq!(
            offered.len(),
            libraries.len() + usize::from(command == "check"),
            "{output}"
        );
        let producer = &offered[libraries[producer_index]];
        assert!(
            events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-failed" && event["key"] == *producer
            }),
            "the unregistered producer did not take actual local fallback: {output}"
        );
        assert!(
            !events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == *producer
            }),
            "the denied producer unexpectedly completed remotely: {output}"
        );
        for (index, name) in libraries[..producer_index].iter().enumerate() {
            assert!(
                events
                    .iter()
                    .any(|event| event["kind"] == "rabsd-remote-dependency-executed"
                        && event["key"] == offered[*name]),
                "the independent pure leaf did not complete: {output}"
            );
            assert_closed_workspace_leaf_evidence(
                root,
                &offered[*name],
                number as usize,
                fixture.class(index, command == "check"),
            );
        }
        for name in &libraries[producer_index + 1..] {
            assert_fresh_workspace_execution(
                root,
                &events,
                &output,
                name,
                &offered[*name],
                &mut fresh_attempts,
            );
        }
        if command == "check" {
            workspace_dag_metadata_observations_with_fresh(
                &events,
                &output,
                "disabled",
                libraries,
                &[],
                true,
                fixture.generated_members(),
            );
            assert_fresh_workspace_execution(
                root,
                &events,
                &output,
                WORKSPACE_METADATA_DAG_CONSUMER,
                &offered[WORKSPACE_METADATA_DAG_CONSUMER],
                &mut fresh_attempts,
            );
        } else {
            let (target, _, _) = workspace_dag_archive_outputs(&events, &output, libraries);
            assert!(targets.insert(target));
        }
        worker.completed_receipt();
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &root.join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        assert!(
            store
                .published_manifest_key_str(producer)
                .unwrap()
                .is_none()
        );
        assert!(!store.has_evidence_key(producer).unwrap());
        for name in libraries[producer_index..]
            .iter()
            .copied()
            .chain((command == "check").then_some(WORKSPACE_METADATA_DAG_CONSUMER))
        {
            let key = &offered[name];
            assert!(store.list_provisional_ancestors(key).unwrap().is_empty());
            assert!(
                store
                    .query(
                        "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                        &[SqlValue::Text(key.clone())],
                    )
                    .unwrap()
                    .is_empty(),
                "an unregistered producer qualified DAG replay"
            );
        }
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual complete-workspace leaf archive sampling, replay, invalidation and settled fallback"]
fn canonical_cargo_workspace_leaf_archives_earn_hits_with_complete_source_closure() {
    const NAME: &str = "canonical_workspace_leaf";
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("leaf-a");
    let second = root.join("leaf-b");
    closed_workspace_leaf_source(&first);
    closed_workspace_leaf_source(&second);
    profile["source_root"] = json!(first);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("build");
    profile["selection"] = json!({"lib":true});
    profile["env"] = json!({"WORKSPACE_LEAF_INPUT":"first environment"});
    assert!(profile.get("target_cache").is_none());
    let (mut worker, environment) = NativeWorker::start(root);
    let mut baseline = None;
    let mut key = None;
    let mut request_ids = BTreeSet::new();
    let mut targets = BTreeSet::new();

    for number in 1..=3 {
        let (code, events, output) =
            run_with_environment(root, 700 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        let offered = decisions(&events, "remote-offer");
        assert_eq!(offered.len(), 1, "{output}");
        let actual = &offered[NAME];
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            decisions(&events, "hit").is_empty(),
            "unearned hit: {output}"
        );
        assert!(
            events.iter().any(|event| {
                event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == *actual
            }),
            "a qualifying sample did not execute on the worker: {output}"
        );
        let (target, files, diagnostics) = closed_workspace_leaf_outputs(&events, &output);
        assert!(targets.insert(target));
        if let Some(expected) = &baseline {
            assert_eq!(
                &(files, diagnostics),
                expected,
                "independent native results differ"
            );
            assert_eq!(
                key.as_ref(),
                Some(actual),
                "fresh Cargo roots split the action identity"
            );
        } else {
            baseline = Some((files, diagnostics));
            key = Some(actual.clone());
        }
        let receipt = worker.completed_receipt();
        assert!(request_ids.insert(receipt["request_id"].as_u64().unwrap()));
        assert_closed_workspace_leaf_evidence(
            root,
            actual,
            number as usize,
            "rustc-workspace-closed-rlib-v2",
        );
    }
    let key = key.unwrap();
    let baseline = baseline.unwrap();
    let journal = read_bounded(&worker.state.join("requests.json"));
    let executions = worker
        .events()
        .into_iter()
        .filter(|event| event["kind"] == "worker-toolchain-acquired")
        .count();
    assert_eq!(executions, 3);

    for (number, source) in [(4, &first), (5, &second)] {
        profile["source_root"] = json!(source);
        let (code, events, output) =
            run_with_environment(root, 700 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        assert_eq!(
            decisions(&events, "hit"),
            BTreeMap::from([(NAME.to_owned(), key.clone())]),
            "{output}"
        );
        assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-admitted" | "rabsd-remote-dependency-executed")
            )),
            "a trained hit admitted or executed a remote action: {output}"
        );
        assert!(
            events
                .iter()
                .any(|event| event["decision"] == "served" && event["key"] == key),
            "{output}"
        );
        let (target, files, diagnostics) = closed_workspace_leaf_outputs(&events, &output);
        assert!(targets.insert(target));
        assert_eq!(
            (files, diagnostics),
            baseline,
            "cache replay changed native output bytes"
        );
        assert_eq!(
            read_bounded(&worker.state.join("requests.json")),
            journal,
            "a cache hit reached the worker execution journal"
        );
        assert_eq!(
            worker
                .events()
                .into_iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions
        );
        assert_closed_workspace_leaf_evidence(root, &key, 3, "rustc-workspace-closed-rlib-v2");
    }

    let mut previous_key = key;
    let mut previous_files = baseline.0;
    for number in 6..=9 {
        match number {
            6 => write(
                &second,
                "shared/value.txt",
                "changed source outside the member\n",
            ),
            7 => write(
                &second,
                "shared/untracked.bin",
                b"changed assembler-only input\0",
            ),
            8 => profile["env"]["WORKSPACE_LEAF_INPUT"] = json!("changed environment"),
            // The public source transfer preserves file-containing directories.
            // Original empty directories are not part of that initial contract;
            // action-key unit tests separately cover retained empty directories.
            9 => write(
                &second,
                "directory-observations/newly-present/marker",
                "new directory member\n",
            ),
            _ => unreachable!(),
        }
        let (code, events, output) =
            run_with_environment(root, 700 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        let offered = decisions(&events, "remote-offer");
        assert_eq!(
            offered.len(),
            1,
            "changed input did not reach the worker: {output}"
        );
        assert!(
            decisions(&events, "hit").is_empty(),
            "changed input replayed: {output}"
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert_ne!(
            offered[NAME], previous_key,
            "input change retained the action identity"
        );
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "rabsd-remote-dependency-executed"
                    && event["key"] == offered[NAME]),
            "{output}"
        );
        let (target, files, _) = closed_workspace_leaf_outputs(&events, &output);
        assert!(targets.insert(target));
        if number == 9 {
            assert_eq!(
                files, previous_files,
                "an unconsumed directory member changed compiler bytes"
            );
        } else {
            assert_ne!(
                files, previous_files,
                "changed semantic input reused prior compiler bytes"
            );
        }
        assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        assert_closed_workspace_leaf_evidence(
            root,
            &offered[NAME],
            1,
            "rustc-workspace-closed-rlib-v2",
        );
        previous_key = offered[NAME].clone();
        previous_files = files;
    }

    // Adding this library's own native search removes its closed-class
    // authority while preserving fresh worker execution and every existing
    // absence-of-publication assertion.
    add_native_search_workspace_input(&second.join("member"), "WORKSPACE_EXECUTOR_RAN");
    let mut private_attempts = BTreeMap::new();
    for number in 10..=11 {
        let (code, events, output) =
            run_with_environment(root, 700 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("WORKSPACE_EXECUTOR_RAN"), "{output}");
        let offered = decisions(&events, "remote-offer");
        assert_eq!(offered.len(), 1, "{output}");
        assert_fresh_workspace_execution(
            root,
            &events,
            &output,
            NAME,
            &offered[NAME],
            &mut private_attempts,
        );
        assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual stock/worker/cache metadata comparison and independently qualified downstream Cargo consumer replay"]
fn canonical_cargo_workspace_leaf_metadata_earns_hits_and_typechecks_a_fresh_consumer() {
    const LEAF: &str = "canonical_workspace_leaf";
    const CONSUMER: &str = "canonical_workspace_consumer";
    const CLASS: &str = "rustc-workspace-closed-metadata-v2";

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("metadata-a");
    let second = root.join("metadata-b");
    closed_workspace_metadata_source(&first);
    closed_workspace_metadata_source(&second);
    profile["source_root"] = json!(first);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("check");
    profile["selection"] = json!({"lib":true,"bins":true});
    profile["env"] = json!({"WORKSPACE_METADATA_INPUT":"first environment"});
    assert!(profile.get("target_cache").is_none());

    // Stock rustc runs through the same canonical Cargo namespace, without any
    // configured worker or workspace cache authority. Capture its real outputs
    // only for byte comparison; later requests cannot restore this family.
    let mut stock_profile = profile.clone();
    stock_profile["target_cache"] =
        json!({"runtime_epoch":"closed-metadata-stock-v1", "max_bytes":268435456});
    let (code, events, output) = run(root, 850, &stock_profile);
    assert_eq!(code, 0, "{output}");
    assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
    assert!(decisions(&events, "execute").is_empty(), "{output}");
    assert!(decisions(&events, "hit").is_empty(), "{output}");
    let stock_diagnostics = closed_workspace_metadata_observations(&events, &output, "cold");
    let stock_target = sole_retained_target(root);
    let stock_files = closed_workspace_metadata_files(&stock_target, &output);
    let stock_family = stock_target.parent().unwrap().parent().unwrap();

    let (mut worker, environment) = NativeWorker::start(root);
    let mut previous_keys: Option<BTreeMap<String, String>> = None;
    let mut private_attempts = BTreeMap::new();
    let mut worker_requests = BTreeSet::new();
    let mut executions = 0;
    for number in 1..=8 {
        match number {
            1..=4 => {}
            5 => {
                profile["source_root"] = json!(second);
                // A different family must start cold. It retains the actual
                // installed hit and consumer output without making Cargo Fresh.
                profile["target_cache"] =
                    json!({"runtime_epoch":"closed-metadata-hit-v1", "max_bytes":268435456});
            }
            6 => {
                profile.as_object_mut().unwrap().remove("target_cache");
                write(
                    &second,
                    "shared/value.txt",
                    "changed source outside the library member\n",
                );
            }
            7 => {
                profile["env"]["WORKSPACE_METADATA_INPUT"] =
                    json!("a different and longer environment input")
            }
            8 => write(
                &second,
                "directory-observations/new/marker",
                "new unconsumed member\n",
            ),
            _ => unreachable!(),
        }
        let hit = matches!(number, 4 | 5);
        let before_journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 850 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        let diagnostics = closed_workspace_metadata_observations(
            &events,
            &output,
            if number == 5 { "cold" } else { "disabled" },
        );
        if number <= 5 {
            assert_eq!(
                diagnostics, stock_diagnostics,
                "stock/cold/hit diagnostic divergence"
            );
        }
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let keys = if hit {
            assert_eq!(
                Some(&hits),
                previous_keys.as_ref(),
                "only independently qualified library and terminal metadata may replay: {output}"
            );
            assert!(
                offered.is_empty(),
                "a complete metadata hit dispatched compiler work: {output}"
            );
            hits
        } else {
            assert!(
                hits.is_empty(),
                "unearned or invalidated metadata replayed: {output}"
            );
            assert_eq!(
                offered.len(),
                2,
                "both actual Cargo units must execute: {output}"
            );
            assert!(
                offered.contains_key(LEAF) && offered.contains_key(CONSUMER),
                "{output}"
            );
            if let Some(previous) = &previous_keys {
                for name in [LEAF, CONSUMER] {
                    if number <= 3 {
                        assert_eq!(
                            offered[name], previous[name],
                            "identical fresh targets split the {name} cache key"
                        );
                    } else {
                        assert_ne!(
                            offered[name], previous[name],
                            "changed closed input reused a {name} workspace key"
                        );
                    }
                }
            }
            offered.clone()
        };
        let admitted = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-admitted")
            .map(|event| event["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
            .map(|event| event["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        assert_eq!(admitted.len(), expected.len(), "{output}");
        assert_eq!(completed.len(), expected.len(), "{output}");
        assert_eq!(
            admitted.into_iter().collect::<BTreeSet<_>>(),
            expected,
            "{output}"
        );
        assert_eq!(
            completed.into_iter().collect::<BTreeSet<_>>(),
            expected,
            "{output}"
        );
        for (name, class) in [
            (LEAF, CLASS),
            (CONSUMER, "rustc-workspace-terminal-metadata-v2"),
        ] {
            if hit {
                assert!(
                    events.iter().any(|event| {
                        event["decision"] == "served" && event["key"] == keys[name]
                    }),
                    "the cached {name} metadata was not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &keys[name],
                if number <= 3 {
                    number as usize
                } else if hit {
                    3
                } else {
                    1
                },
                class,
            );
        }
        executions += offered.len();
        if !offered.is_empty() {
            assert!(
                worker_requests.insert(worker.completed_receipt()["request_id"].as_u64().unwrap())
            );
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "qualified library and terminal metadata hits must skip both compilers"
        );
        if let Some(before) = before_journal {
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before,
                "a complete metadata hit reached the worker request journal"
            );
        }
        if number == 5 {
            let families = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|family| family != stock_family)
                .collect::<Vec<_>>();
            assert_eq!(families.len(), 1);
            let actual = closed_workspace_metadata_files(&families[0].join("seed/target"), &output);
            assert_eq!(
                actual, stock_files,
                "cache hit changed stock rmeta or dep-info bytes"
            );
            assert_workspace_dag_ancestry(root, &keys, &actual, &[LEAF, CONSUMER]);
        }
        previous_keys = Some(keys);
    }

    // This library's native search cannot become a closed-class producer;
    // its downstream consumer must retain fresh execution as well.
    add_native_search_workspace_input(&second.join("member"), "WORKSPACE_METADATA_EXECUTOR_RAN");
    for number in 9..=10 {
        let (code, events, output) =
            run_with_environment(root, 850 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        assert!(
            output.contains("WORKSPACE_METADATA_EXECUTOR_RAN"),
            "{output}"
        );
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        let offered = decisions(&events, "remote-offer");
        assert_eq!(offered.len(), 2, "{output}");
        for name in [LEAF, CONSUMER] {
            assert_fresh_workspace_execution(
                root,
                &events,
                &output,
                name,
                &offered[name],
                &mut private_attempts,
            );
        }
        executions += 2;
        assert!(worker_requests.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions
        );
    }
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; denied archive input must drain the real worker before stock Cargo fallback and never publish"]
fn canonical_workspace_leaf_denied_input_falls_back_only_after_worker_settlement() {
    workspace_leaf_denied_input("build");
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; denied metadata input must drain the closed worker before stock Cargo fallback and never publish"]
fn canonical_workspace_leaf_metadata_denied_input_falls_back_only_after_worker_settlement() {
    workspace_leaf_denied_input("check");
}

fn workspace_leaf_denied_input(command: &str) {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    const NAME: &str = "canonical_workspace_leaf";
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("leaf-denied-input");
    closed_workspace_leaf_source(&source);
    // Canonical Cargo has its own procfs. The closed library worker does not,
    // so this actual compiler read must fail privately rather than acquire a
    // successful result or turn a local completion into remote cache evidence.
    write(
        &source,
        "member/src/lib.rs",
        "pub const PROCESS: &str = include_str!(\"/proc/self/status\");\n",
    );
    profile["source_root"] = json!(source);
    profile["vendor"] = Value::Null;
    profile["command"] = json!(command);
    profile["selection"] = json!({"lib":true});
    let (worker, environment) = NativeWorker::start(root);
    let mut requests = BTreeSet::new();
    for number in 1..=2 {
        let (code, events, output) =
            run_with_environment(root, 800 + number, &profile, &environment);
        assert_eq!(
            code, 0,
            "stock canonical Cargo must compile after settled refusal: {output}"
        );
        let offered = decisions(&events, "remote-offer");
        assert_eq!(offered.len(), 1, "{output}");
        let key = &offered[NAME];
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "rabsd-remote-dependency-failed"
                    && event["key"] == *key),
            "the denied read did not run in the strict worker: {output}"
        );
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "rabsd-remote-dependency-executed"
                    && event["key"] == *key),
            "failed private output became an accepted result: {output}"
        );
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(
            decisions(&events, "execute").is_empty(),
            "local fallback acquired capture authority: {output}"
        );
        let journal: Value =
            serde_json::from_slice(&read_bounded(&worker.state.join("requests.json"))).unwrap();
        let last = &journal["last"];
        assert!(requests.insert(last["request_id"].as_u64().unwrap()));
        assert_eq!(
            last["resolved"], true,
            "fallback preceded worker resolution: {journal}"
        );
        assert_eq!(last["receipt"]["executed"], true, "{journal}");
        assert_ne!(last["receipt"]["exit_code"], 0, "{journal}");
        assert_eq!(last["receipt"]["residual_group_members"], 0, "{journal}");
        assert_eq!(
            last["receipt"]["retained_result_released"], true,
            "fallback left worker-owned result custody: {journal}"
        );
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &root.join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        assert!(store.published_manifest_key_str(key).unwrap().is_none());
        assert!(!store.has_evidence_key(key).unwrap());
        assert!(
            store
                .query(
                    "SELECT attempt_hex FROM verification_samples WHERE action_key = ?1",
                    &[SqlValue::Text(key.clone())]
                )
                .unwrap()
                .is_empty()
        );
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated-input Cargo/TLS worker/cache execution"]
fn canonical_cargo_offloads_generated_metadata_replays_and_invalidates_changed_out_dir() {
    generated_immutable_dependency_replay("check", GeneratedDependency::Consumer);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated-input Cargo/TLS worker/archive execution"]
fn canonical_cargo_build_offloads_generated_archives_and_delivers_changed_output() {
    generated_immutable_dependency_replay("build", GeneratedDependency::Consumer);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated-source Cargo/TLS worker/cache execution"]
fn canonical_cargo_offloads_generated_dependency_metadata_and_invalidates_generated_bytes() {
    remote_dependency_replay("check", GeneratedDependency::Leaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated-source archive cache and linked binary execution"]
fn canonical_cargo_build_offloads_generated_archives_and_delivers_current_generated_code() {
    remote_dependency_replay("build", GeneratedDependency::Leaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated native archive execution, remote cache replay and linked binary validation"]
fn canonical_cargo_build_bundles_generated_native_archives_replays_and_invalidates_them() {
    generated_immutable_dependency_replay("build", GeneratedDependency::NativeConsumer);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native-input Cargo checks, worker sampling, cache replay and archive-only invalidation"]
fn canonical_cargo_check_offloads_native_dependency_metadata_replays_and_invalidates_archives() {
    generated_immutable_dependency_replay("check", GeneratedDependency::NativeConsumer);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual transitive generated native roots, dependency replay and delivered executable validation"]
fn canonical_cargo_build_offloads_propagated_native_archives_and_invalidates_transitive_consumers()
{
    remote_dependency_replay("build", GeneratedDependency::NativeLeaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual transitive native metadata checks and archive-only cache invalidation"]
fn canonical_cargo_check_offloads_propagated_native_roots_and_invalidates_transitive_consumers() {
    remote_dependency_replay("check", GeneratedDependency::NativeLeaf);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native workspace DAG samples, relocated replay, invalidation and linked binary validation"]
fn canonical_cargo_build_caches_own_native_workspace_archives_with_committed_dependencies() {
    remote_native_workspace("build", false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native workspace leaf samples, relocated replay, invalidation and linked binary validation"]
fn canonical_cargo_build_caches_own_native_workspace_leaf_archives() {
    remote_native_workspace("build", true);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native workspace metadata DAG samples, exact stock comparison, relocated replay, invalidation and native-input refusal"]
fn canonical_cargo_check_caches_own_native_workspace_metadata_with_committed_dependencies() {
    remote_native_workspace("check", false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native workspace leaf metadata samples, exact stock comparison, relocated replay and generated-input invalidation"]
fn canonical_cargo_check_caches_own_native_workspace_leaf_metadata() {
    remote_native_workspace("check", true);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual committed native workspace producer, downstream metadata samples and relocated cache replay"]
fn canonical_cargo_check_replays_propagated_native_workspace_metadata() {
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_protocol::result_identity::OutputRole;

    let (owner, mut profile) = native_fixture();
    let first = owner.path().join("source-a");
    let relocated = owner.path().join("source-b");
    for source in [&first, &relocated] {
        generated_native_workspace(source, true);
        write(
            source,
            "Cargo.toml",
            "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\n[workspace]\nmembers=['consumer']\nresolver='2'\n[features]\nremote_workspace=[]\n",
        );
        write(
            source,
            "Cargo.lock",
            "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\n\n[[package]]\nname='propagated_consumer'\nversion='0.1.0'\ndependencies=['canonical_app']\n",
        );
        write(
            source,
            "consumer/Cargo.toml",
            "[package]\nname='propagated_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncanonical_app={path='..',features=['remote_workspace']}\n",
        );
        write(
            source,
            "consumer/src/lib.rs",
            "pub fn answer() -> u32 { canonical_app::answer() }\npub const BINDING: &str = canonical_app::NATIVE_BINDING;\n",
        );
    }
    profile["command"] = json!("check");
    profile["selection"] = json!({"workspace":true,"lib":true,"features":["remote_workspace"]});
    let names = ["canonical_app", "propagated_consumer"];
    let stock = stock_native_workspace_metadata(owner.path(), 0, &profile, &names);
    let (worker, environment) = NativeWorker::start(owner.path());
    let mut targets = BTreeSet::new();
    let mut original_keys = None;
    for number in 1..=4 {
        // Each request gets a new cold private target. The fourth also uses a
        // relocated checkout, so Cargo freshness cannot impersonate a cache hit.
        profile["target_cache"] = json!({
            "runtime_epoch":format!("propagated-native-metadata-{number}-v1"),
            "max_bytes":268435456,
        });
        if number == 4 {
            profile["source_root"] = json!(relocated);
        }
        let before = (number == 4).then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(owner.path(), 600 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        let actual =
            native_workspace_metadata_outputs(owner.path(), &events, &output, &names, &mut targets);
        assert_eq!(actual, stock, "stock and executed/replayed metadata differ");
        let offers = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let keys = if number == 4 {
            assert!(
                offers.is_empty(),
                "qualified replay dispatched another compiler: {output}"
            );
            assert_eq!(
                before.unwrap(),
                read_bounded(&worker.state.join("requests.json"))
            );
            &hits
        } else {
            assert!(
                hits.is_empty(),
                "unsampled native metadata replayed: {output}"
            );
            &offers
        };
        assert_eq!(
            keys.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(names)
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        if let Some(original) = &original_keys {
            assert_eq!(
                keys, original,
                "relocation or sampling split the native dependency key"
            );
        } else {
            original_keys = Some(keys.clone());
        }
        for (name, class) in [
            (
                "canonical_app",
                "rustc-workspace-native-generated-metadata-v1",
            ),
            (
                "propagated_consumer",
                "rustc-workspace-propagated-native-dag-metadata-v1",
            ),
        ] {
            assert_closed_workspace_leaf_evidence(
                owner.path(),
                &keys[name],
                number.min(3) as usize,
                class,
            );
        }
        assert_workspace_dag_ancestry(owner.path(), keys, &actual.0, &names);
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &owner.path().join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        let manifest_key = store
            .published_manifest_key_str(&keys["propagated_consumer"])
            .unwrap()
            .unwrap();
        let manifest = rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
        assert_eq!(manifest.key_epoch, 36);
        assert_eq!(manifest.logical_outputs.len(), 2);
        assert!(manifest.logical_outputs.iter().all(|output| matches!(
            output.role,
            OutputRole::ProvisionalMetadata | OutputRole::DepInfo,
        )));
    }
    worker.finish();
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; committed native workspace archive samples, relocated replay, native-input invalidation and delivered executable validation"]
fn canonical_cargo_build_replays_propagated_native_workspace_archives() {
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_protocol::result_identity::OutputRole;

    let (owner, mut profile) = native_fixture();
    let source = owner.path().join("source-a");
    let relocated = owner.path().join("source-b");
    for root in [&source, &relocated] {
        generated_native_workspace(root, true);
        // The executable belongs to the downstream package. Its result must
        // traverse the propagated consumer and the provider's bundled C object,
        // rather than bypassing the new archive class by linking the leaf alone.
        write(
            root,
            "Cargo.toml",
            "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[lib]\nname='native_provider'\n[workspace]\nmembers=['consumer']\nresolver='2'\n[features]\nremote_workspace=[]\n",
        );
        write(
            root,
            "Cargo.lock",
            "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\n\n[[package]]\nname='propagated_consumer'\nversion='0.1.0'\ndependencies=['canonical_app']\n",
        );
        write(
            root,
            "consumer/Cargo.toml",
            "[package]\nname='propagated_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nnative_provider={package='canonical_app',path='..',features=['remote_workspace']}\n[[bin]]\nname='canonical_app'\npath='src/main.rs'\n",
        );
        write(
            root,
            "consumer/src/lib.rs",
            "pub fn answer() -> u32 { native_provider::answer() }\npub const BINDING: &str = native_provider::NATIVE_BINDING;\n",
        );
        write(
            root,
            "consumer/src/main.rs",
            "fn main() { assert_eq!(propagated_consumer::BINDING, \"native binding one\"); println!(\"{}\", propagated_consumer::answer()); }\n",
        );
    }
    profile["command"] = json!("build");
    profile["selection"] = json!({"workspace":true,"features":["remote_workspace"]});
    assert!(profile.get("target_cache").is_none());
    let names = ["native_provider", "propagated_consumer"];
    let stock = |number: u32, profile: &Value, expected_answer: u32| {
        // A separate store prevents incumbent executions from training either
        // native class or borrowing remote samples from the surrounding test.
        let root = owner
            .path()
            .join(format!("propagated-native-stock-{number}"));
        for directory in [root.clone(), root.join("state"), root.join("ops")] {
            fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
        }
        let mut profile = profile.clone();
        profile["state_root"] = json!(root.join("state"));
        profile["operation_root"] = json!(root.join("ops"));
        let (code, events, output) = run(owner.path(), 2700 + number, &profile);
        assert_eq!(code, 0, "stock propagated native build failed: {output}");
        for decision in ["remote-offer", "hit", "execute"] {
            assert!(decisions(&events, decision).is_empty(), "{output}");
        }
        let (_, archives) = delivered_build_with_dependencies(
            &root,
            2700 + number,
            &events,
            &output,
            expected_answer,
            &names,
        );
        let (_, files, diagnostics) = workspace_dag_archive_outputs(&events, &output, &names);
        (archives, files, diagnostics)
    };
    let mut expected = stock(0, &profile, 43);
    let initial_provider_archive = expected.0["native_provider"].clone();
    let (worker, environment) = NativeWorker::start(owner.path());
    let mut targets = BTreeSet::new();
    let mut original_keys: Option<BTreeMap<String, String>> = None;
    let mut changed_keys: Option<BTreeMap<String, String>> = None;
    for number in 1..=8 {
        if number == 4 {
            profile["source_root"] = json!(relocated);
        }
        if number == 5 {
            // Keep manifests, Rust source and build.rs unchanged. The native
            // input changes the provider's bundled object and must invalidate
            // the consumer even if its own Rust codegen bytes stay identical.
            write(&relocated, "workspace-native-value.txt", "2\n");
            expected = stock(number, &profile, 44);
            assert_ne!(expected.0["native_provider"], initial_provider_archive);
        }
        if number == 8 {
            write(&source, "workspace-native-value.txt", "2\n");
            profile["source_root"] = json!(source);
        }
        let replay = matches!(number, 4 | 8);
        let journal = replay.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(owner.path(), 2600 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(
            output.contains("RABS_NATIVE_WORKSPACE_BUILD_SCRIPT_RAN"),
            "{output}"
        );
        let (delivered, archives) = delivered_build_with_dependencies(
            owner.path(),
            2600 + number,
            &events,
            &output,
            if number < 5 { 43 } else { 44 },
            &names,
        );
        assert!(
            targets.insert(delivered.clone()),
            "each build needs its own cold target"
        );
        let (target, files, diagnostics) = workspace_dag_archive_outputs(&events, &output, &names);
        assert_eq!(target, delivered.join("target"));
        assert_eq!(
            (&archives, &files, &diagnostics),
            (&expected.0, &expected.1, &expected.2),
            "stock, isolated execution and replay must preserve exact archive, dep-info and diagnostics"
        );
        let offers = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let keys = if replay {
            assert!(
                offers.is_empty(),
                "qualified replay dispatched a compiler: {output}"
            );
            assert_eq!(
                journal.unwrap(),
                read_bounded(&worker.state.join("requests.json"))
            );
            assert_metadata_delivery(&events, &hits, false, &output);
            &hits
        } else {
            assert!(
                hits.is_empty(),
                "unsampled or changed native input replayed: {output}"
            );
            assert_metadata_delivery(&events, &offers, true, &output);
            for key in offers.values() {
                assert!(
                    events.iter().any(|event| {
                        event["kind"] == "rabsd-remote-dependency-executed" && event["key"] == *key
                    }),
                    "a qualifying native archive sample never executed: {output}"
                );
            }
            &offers
        };
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert_eq!(
            keys.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(names)
        );
        let expected_keys = if number < 5 {
            &mut original_keys
        } else {
            &mut changed_keys
        };
        if let Some(expected) = expected_keys.as_ref() {
            assert_eq!(
                keys, expected,
                "sampling or checkout relocation split native archive keys"
            );
        } else {
            *expected_keys = Some(keys.clone());
        }
        if number >= 5 {
            for name in names {
                assert_ne!(
                    keys[name],
                    original_keys.as_ref().unwrap()[name],
                    "native input did not invalidate {name}"
                );
            }
        }
        for (name, class) in [
            (
                "native_provider",
                "rustc-workspace-native-generated-rlib-v1",
            ),
            (
                "propagated_consumer",
                "rustc-workspace-propagated-native-dag-rlib-v1",
            ),
        ] {
            assert_closed_workspace_leaf_evidence(
                owner.path(),
                &keys[name],
                if number >= 5 { number - 4 } else { number }.min(3) as usize,
                class,
            );
        }
        assert_workspace_dag_ancestry(owner.path(), keys, &files, &names);
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &owner.path().join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        let manifest_key = store
            .published_manifest_key_str(&keys["propagated_consumer"])
            .unwrap()
            .unwrap();
        let manifest = rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
        assert_eq!(
            manifest.key_epoch, 37,
            "archive replay must not borrow metadata's epoch"
        );
        let materializable = manifest
            .logical_outputs
            .iter()
            .filter(|output| output.role == OutputRole::Materializable)
            .collect::<Vec<_>>();
        assert_eq!(
            materializable.len(),
            1,
            "only the library archive receives materializable authority"
        );
        assert!(
            materializable[0]
                .virtual_path
                .as_bytes()
                .ends_with(b".rlib")
        );
        assert!(manifest.logical_outputs.iter().all(|output| matches!(
            output.role,
            OutputRole::Materializable | OutputRole::ProvisionalMetadata | OutputRole::DepInfo,
        )));
        rabs_sandbox::native_archive::validate_rlib_native_closure(&archives["native_provider"])
            .unwrap();
        rabs_sandbox::native_archive::validate_rlib_native_closure(
            &archives["propagated_consumer"],
        )
        .unwrap();
    }
    worker.finish();
}

fn native_workspace_metadata_outputs(
    root: &Path,
    events: &[Value],
    output: &str,
    names: &[&str],
    targets: &mut BTreeSet<PathBuf>,
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], "cold", "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "metadata checks must not deliver an executable or archive: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), names.len() + 1, "{output}");
    assert!(
        artifacts
            .iter()
            .all(|event| event["fresh"] == false && event["executable"].is_null()),
        "current Cargo units, including the native generator, must not be Fresh: {output}"
    );
    let scripts = artifacts
        .iter()
        .filter(|event| event["target"]["kind"] == json!(["custom-build"]))
        .collect::<Vec<_>>();
    assert_eq!(scripts.len(), 1, "{output}");
    assert_eq!(scripts[0]["manifest_path"], "/__rabs/workspace/Cargo.toml");
    assert!(
        output.contains("RABS_NATIVE_WORKSPACE_BUILD_SCRIPT_RAN"),
        "{output}"
    );
    let new_targets = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("seed/target"))
        .filter(|target| !targets.contains(target))
        .collect::<Vec<_>>();
    assert_eq!(new_targets.len(), 1, "check must retain one cold target");
    let files = workspace_dag_metadata_files_with_consumer(&new_targets[0], output, names, false);
    assert!(targets.insert(new_targets[0].clone()));
    (files, workspace_dag_diagnostics(output, &["canonical_app"]))
}

fn stock_native_workspace_metadata(
    root: &Path,
    number: u32,
    profile: &Value,
    names: &[&str],
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    // Each control has its own store as well as a cold target. Neither local
    // dependency publication nor target freshness may train the remote class
    // or replace the incumbent compiler in a later stock comparison.
    let stock_root = root.join(format!("native-metadata-stock-{number}"));
    for directory in [
        stock_root.clone(),
        stock_root.join("state"),
        stock_root.join("ops"),
    ] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let mut stock_profile = profile.clone();
    stock_profile["state_root"] = json!(stock_root.join("state"));
    stock_profile["operation_root"] = json!(stock_root.join("ops"));
    stock_profile["target_cache"] = json!({
        "runtime_epoch":format!("native-metadata-stock-{number}-v1"),
        "max_bytes":268435456,
    });
    let (code, events, output) = run(root, 2500 + number, &stock_profile);
    assert_eq!(code, 0, "stock native metadata failed: {output}");
    for decision in ["remote-offer", "hit"] {
        assert!(decisions(&events, decision).is_empty(), "{output}");
    }
    assert!(
        !decisions(&events, "execute").contains_key("canonical_app"),
        "stock workspace completion must not acquire cache authority: {output}"
    );
    let result = native_workspace_metadata_outputs(
        &stock_root,
        &events,
        &output,
        names,
        &mut BTreeSet::new(),
    );
    assert!(
        fs::read_dir(stock_root.join("ops"))
            .unwrap()
            .next()
            .is_none()
    );
    result
}

fn assert_native_workspace_metadata_manifest(
    root: &Path,
    key: &str,
    leaf: bool,
    files: &BTreeMap<String, Vec<u8>>,
) {
    use rabs_cas::digest_set::{DigestRequest, StreamingObjectWriter};
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_protocol::result_identity::OutputRole;

    let cas =
        rabsd::janitor::store::mount_and_reconcile(&root.join("state/canonical-compile-v1/cas"))
            .unwrap();
    let mut store = cas.store().lock().unwrap();
    let manifest_key = store.published_manifest_key_str(key).unwrap().unwrap();
    let manifest = rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
    assert_eq!(manifest.key_epoch, if leaf { 32 } else { 33 });
    assert_eq!(manifest.logical_outputs.len(), 2);
    let metadata = manifest
        .logical_outputs
        .iter()
        .filter(|output| output.role == OutputRole::ProvisionalMetadata)
        .collect::<Vec<_>>();
    assert_eq!(metadata.len(), 1);
    assert!(
        manifest.logical_outputs.iter().all(|output| matches!(
            output.role,
            OutputRole::ProvisionalMetadata | OutputRole::DepInfo
        )),
        "native metadata must never authorize a materializable archive"
    );
    let logical = std::str::from_utf8(metadata[0].virtual_path.as_bytes()).unwrap();
    assert!(logical.starts_with("libcanonical_app-") && logical.ends_with(".rmeta"));
    let matches = files
        .iter()
        .filter(|(path, _)| Path::new(path).file_name().unwrap() == logical)
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "published metadata was not delivered");
    let bytes = matches[0].1;
    assert!(!bytes.is_empty());
    let mut writer = StreamingObjectWriter::new(DigestRequest::default(), Some(bytes.len() as u64));
    writer.write(bytes).unwrap();
    assert_eq!(
        metadata[0].object.0,
        writer.finish().unwrap().atp_content_id
    );
}

fn remote_native_workspace(command: &str, leaf: bool) {
    let (owner, mut profile) = native_fixture();
    let source = owner.path().join("source-a");
    let relocated = owner.path().join("source-b");
    generated_native_workspace(&source, leaf);
    generated_native_workspace(&relocated, leaf);
    let build = command == "build";
    let dependencies: &[&str] = if leaf {
        &[]
    } else {
        &["canonical_leaf", "canonical_dep"]
    };
    let class = match (build, leaf) {
        (true, true) => "rustc-workspace-native-generated-rlib-v1",
        (true, false) => "rustc-workspace-native-generated-dag-rlib-v1",
        (false, true) => "rustc-workspace-native-generated-metadata-v1",
        (false, false) => "rustc-workspace-native-generated-dag-metadata-v1",
    };
    profile["command"] = json!(command);
    profile["selection"] = json!({"features":["remote_workspace"]});
    if !build {
        profile["selection"]["lib"] = json!(true);
    }
    assert!(profile.get("target_cache").is_none());
    let mut retained_targets = BTreeSet::new();
    let mut metadata_targets = BTreeSet::new();
    let names = dependencies
        .iter()
        .copied()
        .chain(["canonical_app"])
        .collect::<Vec<_>>();
    let mut stock_metadata =
        (!build).then(|| stock_native_workspace_metadata(owner.path(), 0, &profile, &names));
    let stock = if build {
        // Same source, compiler, canonical Cargo driver and native generators,
        // with no remote executor or cache authority supplied to the run.
        let (code, events, output) = run(owner.path(), 500, &profile);
        assert_eq!(code, 0, "{output}");
        for decision in ["remote-offer", "execute", "hit"] {
            assert!(decisions(&events, decision).is_empty(), "{output}");
        }
        let (target, archives) = delivered_build_with_dependencies(
            owner.path(),
            500,
            &events,
            &output,
            43,
            dependencies,
        );
        retained_targets.insert(target.clone());
        let workspace =
            delivered_cargo_outputs(&target.join("target"), &output, "canonical_app", "rlib");
        assert_eq!(workspace.len(), 1, "{output}");
        Some((archives, read_bounded(&workspace[0])))
    } else {
        None
    };
    let (mut worker, environment) = NativeWorker::start(owner.path());
    let mut dependency_keys = None;
    let mut dependency_archives = None;
    let mut previous_workspace = None;
    let mut previous_archive = None;
    let mut receipt: Option<Value> = None;
    let mut executions = 0;

    for number in 1..=if build { 5 } else { 10 } {
        let cold = number <= 3;
        let workspace_hit = number == 4;
        if number == 4 {
            profile["source_root"] = json!(relocated);
        }
        if number == 5 {
            // Change only the native generator's input. Cargo manifests,
            // build.rs, Rust sources and external package bytes are unchanged.
            write(&relocated, "workspace-native-value.txt", "2\n");
        }
        match number {
            6 => write(
                &relocated,
                "workspace-native-env.txt",
                "changed native binding\n",
            ),
            7 => write(
                &relocated,
                "workspace-native-note.txt",
                "changed native stdout\n",
            ),
            8 => {
                let script = fs::read_to_string(relocated.join("build.rs")).unwrap();
                write(
                    &relocated,
                    "build.rs",
                    format!("{script}\n// Current generator revision, identical native output.\n"),
                );
            }
            9 => write(
                &relocated,
                "workspace-readme.txt",
                "changed public workspace input\n",
            ),
            10 => write(&relocated, "workspace-native-directory.txt", "after\n"),
            _ => {}
        }
        if !build {
            if number >= 5 {
                let current =
                    stock_native_workspace_metadata(owner.path(), number, &profile, &names);
                let previous = stock_metadata.as_ref().unwrap();
                let metadata_bytes = |files: &BTreeMap<String, Vec<u8>>| {
                    files
                        .iter()
                        .filter(|(path, _)| path.ends_with(".rmeta"))
                        .map(|(path, bytes)| (path.clone(), bytes.clone()))
                        .collect::<BTreeMap<_, _>>()
                };
                if matches!(number, 5 | 7 | 8 | 10) {
                    assert_eq!(
                        metadata_bytes(&current.0),
                        metadata_bytes(&previous.0),
                        "native/record/generator/directory-only changes must not fabricate new metadata"
                    );
                } else {
                    assert_ne!(
                        metadata_bytes(&current.0),
                        metadata_bytes(&previous.0),
                        "public rustc-env/source changes must affect actual metadata bytes"
                    );
                }
                stock_metadata = Some(current);
            }
            profile["target_cache"] = json!({
                "runtime_epoch":format!("native-workspace-metadata-{number}-v1"),
                "max_bytes":268435456,
            });
        }
        let journal = workspace_hit.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(owner.path(), 500 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(
            output.contains("RABS_NATIVE_WORKSPACE_BUILD_SCRIPT_RAN"),
            "{output}"
        );
        let library_artifacts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact"
                    && event["target"]["name"] == "canonical_app"
                    && event["target"]["kind"]
                        .as_array()
                        .is_some_and(|kinds| kinds.iter().any(|kind| kind == "lib"))
            })
            .collect::<Vec<_>>();
        assert_eq!(library_artifacts.len(), 1, "{output}");
        assert_eq!(
            library_artifacts[0]["fresh"], false,
            "Cargo target freshness must not stand in for native action replay: {output}"
        );
        let metadata = if build {
            None
        } else {
            let actual = native_workspace_metadata_outputs(
                owner.path(),
                &events,
                &output,
                &names,
                &mut metadata_targets,
            );
            assert_eq!(
                Some(&actual),
                stock_metadata.as_ref(),
                "stock/executed/replayed metadata, dep-info or diagnostic bytes differ"
            );
            Some(actual.0)
        };
        let archive = if build {
            let (target, archives) = delivered_build_with_dependencies(
                owner.path(),
                500 + number,
                &events,
                &output,
                if number == 5 { 44 } else { 43 },
                dependencies,
            );
            assert!(retained_targets.insert(target.clone()));
            if let Some(expected) = &dependency_archives {
                assert_eq!(
                    &archives, expected,
                    "own workspace native inputs changed the external dependency archives"
                );
            } else {
                dependency_archives = Some(archives);
            }
            let workspace_archives =
                delivered_cargo_outputs(&target.join("target"), &output, "canonical_app", "rlib");
            assert_eq!(workspace_archives.len(), 1, "{output}");
            let archive = read_bounded(&workspace_archives[0]);
            assert!(archive.len() > 8 && archive.starts_with(b"!<arch>\n"));
            if number != 5 {
                let (stock_dependencies, stock_workspace) = stock.as_ref().unwrap();
                assert_eq!(dependency_archives.as_ref().unwrap(), stock_dependencies);
                assert_eq!(
                    &archive, stock_workspace,
                    "stock/worker/cache native bytes differ"
                );
            }
            Some(archive)
        } else {
            None
        };

        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let actual = if workspace_hit { &hits } else { &offered };
        let key = actual
            .get("canonical_app")
            .expect("native workspace action was not observed");
        assert_closed_workspace_leaf_evidence(
            owner.path(),
            key,
            if number >= 5 {
                1
            } else {
                number.min(3) as usize
            },
            class,
        );
        let workspace = BTreeMap::from([("canonical_app".to_owned(), key.clone())]);
        if let Some(files) = &metadata {
            assert_native_workspace_metadata_manifest(owner.path(), key, leaf, files);
            let mut ancestors = hits.clone();
            ancestors.extend(offered.clone());
            assert_workspace_dag_ancestry(owner.path(), &ancestors, files, &names);
        }
        if number >= 5 {
            assert_ne!(
                Some(&workspace),
                previous_workspace.as_ref(),
                "changed own native inputs reused the previous workspace execution key"
            );
            if build {
                assert_ne!(
                    archive, previous_archive,
                    "changed own native inputs reused stale workspace archive bytes"
                );
            }
        } else if let Some(previous) = &previous_workspace {
            assert_eq!(
                &workspace, previous,
                "relocation or sampling split the native key"
            );
            if build {
                assert_eq!(
                    archive, previous_archive,
                    "native replay changed archive bytes"
                );
            }
        }
        previous_workspace = Some(workspace.clone());
        previous_archive = archive;
        if build {
            // These are real fresh workspace/dependency compilations. The
            // delivered binary above consumes their archives, while the exact
            // metadata ACK must precede each complete result installation.
            assert_metadata_delivery(&events, &offered, true, &output);
        }
        if cold {
            assert_eq!(offered.len(), dependencies.len() + 1, "{output}");
            assert!(
                dependencies.iter().all(|name| offered.contains_key(*name)),
                "{output}"
            );
            assert!(decisions(&events, "hit").is_empty(), "{output}");
            let external = offered
                .iter()
                .filter(|(name, _)| name.as_str() != "canonical_app")
                .map(|(name, key)| (name.clone(), key.clone()))
                .collect::<BTreeMap<_, _>>();
            if let Some(expected) = &dependency_keys {
                assert_eq!(
                    &external, expected,
                    "fresh native workspace runs split dependency keys"
                );
            } else {
                dependency_keys = Some(external);
            }
        } else if workspace_hit {
            let mut expected = dependency_keys.clone().unwrap();
            expected.extend(workspace.clone());
            assert_eq!(
                hits, expected,
                "every qualified native DAG action must replay: {output}"
            );
            assert!(
                offered.is_empty(),
                "a native archive cache hit executed a compiler: {output}"
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event["decision"] == "served")
                    .count(),
                dependencies.len() + 1,
                "{output}"
            );
            if build {
                assert_metadata_delivery(&events, &expected, false, &output);
            }
        } else {
            assert_eq!(
                offered, workspace,
                "only the invalidated workspace must execute: {output}"
            );
            assert_eq!(
                Some(&decisions(&events, "hit")),
                dependency_keys.as_ref(),
                "unchanged dependencies must replay while own native inputs compile afresh: {output}"
            );
            if build {
                assert_metadata_delivery(
                    &events,
                    dependency_keys.as_ref().unwrap(),
                    false,
                    &output,
                );
            }
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event["decision"] == "served")
                    .count(),
                dependencies.len(),
                "{output}"
            );
        }
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
            .filter_map(|event| event["key"].as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            completed,
            offered
                .values()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            "{output}"
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "{output}"
        );
        let next = worker.completed_receipt();
        if let Some(previous) = &receipt {
            if workspace_hit {
                assert_eq!(&next, previous, "cache replay advanced the worker receipt");
                assert_eq!(
                    read_bounded(&worker.state.join("requests.json")),
                    journal.unwrap()
                );
            } else {
                assert!(
                    next["request_id"].as_u64().unwrap()
                        >= previous["request_id"].as_u64().unwrap() + offered.len() as u64,
                    "fresh compilation reused an earlier worker receipt"
                );
            }
        }
        receipt = Some(next);
        executions += offered.len();
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "only real qualifying or invalidated actions may execute on the worker"
        );
    }
    {
        // The exact same stock Cargo command accepts this valid rustc modifier,
        // but it is outside the worker's default static-bundle contract. It
        // must compile locally without acquiring execution or cache authority.
        write(&relocated, "workspace-native-kind.txt", "static:-bundle\n");
        let number = if build { 506 } else { 511 };
        if !build {
            profile["target_cache"]["runtime_epoch"] = json!("native-workspace-unbundled-v1");
        }
        let (code, events, output) =
            run_with_environment(owner.path(), number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        if build {
            let (target, _) = delivered_build_with_dependencies(
                owner.path(),
                number,
                &events,
                &output,
                44,
                dependencies,
            );
            assert!(retained_targets.insert(target));
        }
        for decision in ["remote-offer", "hit", "execute"] {
            assert!(
                !decisions(&events, decision).contains_key("canonical_app"),
                "unbundled modifiers must not borrow native cache or execution authority: {output}"
            );
        }
        assert!(
            events.iter().any(|event| {
                event["kind"] == "rabsd-live-dependency"
                    && event["crate"] == "canonical_app"
                    && event["decision"] == "shadow"
                    && event["reason"] == "LIVE_DEP_NATIVE_LIB"
            }),
            "the actual native modifier did not reach admission: {output}"
        );
        assert_eq!(
            Some(&decisions(&events, "hit")),
            dependency_keys.as_ref(),
            "unsupported workspace native inputs must not disable independent dependency hits: {output}"
        );
        assert_eq!(
            Some(worker.completed_receipt()),
            receipt,
            "an unsupported native modifier started a worker compiler"
        );
    }
    if !build {
        let unsupported: &[&str] = if leaf {
            &["dylib", "search-only"]
        } else {
            &["dylib", "search-only", "foreign"]
        };
        let mut fresh_attempts = BTreeMap::new();
        for (index, kind) in unsupported.iter().enumerate() {
            if *kind == "foreign" {
                // This dependency owns a different generated native root and
                // now qualifies as a committed immutable native DAG producer
                // (epoch 41); the workspace's own-OUT_DIR cache class (epoch
                // 33) still cannot borrow that authority and must route through
                // the distinct propagated-native metadata class (epoch 36).
                write(&relocated, "workspace-native-kind.txt", "static\n");
                generated_native_dependency(&relocated, false);
            } else {
                write(&relocated, "workspace-native-kind.txt", format!("{kind}\n"));
            }
            profile["target_cache"]["runtime_epoch"] =
                json!(format!("native-workspace-refused-{kind}-v1"));
            let (code, events, output) =
                run_with_environment(owner.path(), 520 + index as u32, &profile, &environment);
            assert_eq!(code, 0, "{kind}: {output}\nworker: {:?}", worker.events());
            assert!(
                output.contains("RABS_NATIVE_WORKSPACE_BUILD_SCRIPT_RAN"),
                "{output}"
            );
            let offered = decisions(&events, "remote-offer");
            let hits = decisions(&events, "hit");
            assert!(
                !hits.contains_key("canonical_app"),
                "unsupported {kind} acquired native metadata replay: {output}"
            );
            assert!(decisions(&events, "execute").is_empty(), "{output}");
            if *kind == "dylib" {
                assert!(offered.is_empty(), "{output}");
                assert!(
                    events.iter().any(|event| {
                        event["kind"] == "rabsd-live-dependency"
                            && event["crate"] == "canonical_app"
                            && event["decision"] == "shadow"
                            && event["reason"] == "LIVE_DEP_NATIVE_LIB"
                    }),
                    "actual dynamic native input did not reach admission: {output}"
                );
                assert_eq!(Some(worker.completed_receipt()), receipt);
            } else if *kind == "foreign" {
                assert_eq!(
                    offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                    BTreeSet::from(["canonical_dep", "canonical_app"]),
                    "foreign native root must execute both dependency and workspace unit: {output}"
                );
                assert_ne!(
                    offered["canonical_app"],
                    previous_workspace.as_ref().unwrap()["canonical_app"],
                    "foreign native root reused the own-OUT_DIR workspace key"
                );
                assert_closed_workspace_leaf_evidence(
                    owner.path(),
                    &offered["canonical_dep"],
                    1,
                    "rustc-immutable-generated-dag-metadata-v1",
                );
                assert_closed_workspace_leaf_evidence(
                    owner.path(),
                    &offered["canonical_app"],
                    1,
                    "rustc-workspace-propagated-native-dag-metadata-v1",
                );
                {
                    use rabs_cas::metadata_store::RabsMetadataStore;

                    let cas = rabsd::janitor::store::mount_and_reconcile(
                        &owner.path().join("state/canonical-compile-v1/cas"),
                    )
                    .unwrap();
                    let mut store = cas.store().lock().unwrap();
                    for (name, expected_epoch) in [("canonical_dep", 41), ("canonical_app", 36)] {
                        let manifest_key = store
                            .published_manifest_key_str(&offered[name])
                            .unwrap()
                            .unwrap();
                        let manifest =
                            rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
                        assert_eq!(
                            manifest.key_epoch, expected_epoch,
                            "{name} borrowed the wrong native metadata epoch"
                        );
                    }
                }
            } else {
                assert_fresh_workspace_units(
                    owner.path(),
                    &events,
                    &output,
                    &["canonical_app"],
                    &mut fresh_attempts,
                );
                assert_eq!(
                    offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                    BTreeSet::from(["canonical_app"]),
                    "unsupported cache inputs must remain real fresh executions: {output}"
                );
            }
            let expected_hits = dependency_keys
                .as_ref()
                .unwrap()
                .iter()
                .filter(|(name, _)| *kind != "foreign" || name.as_str() != "canonical_dep")
                .map(|(name, key)| (name.clone(), key.clone()))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(hits, expected_hits, "{output}");
            assert!(
                !events.iter().any(|event| matches!(
                    event["kind"].as_str(),
                    Some(
                        "rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed"
                    )
                )),
                "unsupported cache inputs must not hide a worker failure: {output}"
            );
            let completed = events
                .iter()
                .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
                .map(|event| event["key"].as_str().unwrap())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                completed,
                offered
                    .values()
                    .map(String::as_str)
                    .collect::<BTreeSet<_>>(),
                "{output}"
            );
            executions += offered.len();
            assert_eq!(
                worker
                    .events()
                    .iter()
                    .filter(|event| event["kind"] == "worker-toolchain-acquired")
                    .count(),
                executions,
                "unsupported {kind} dispatched unexpected compiler work"
            );
            receipt = Some(worker.completed_receipt());
        }
    }
    let retained = fs::read_dir(owner.path().join("ops"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        retained, retained_targets,
        "only delivered target trees may survive"
    );
    worker.finish();
}

fn terminal_leaf_metadata_source(root: &Path, kind: &str, harness: Option<bool>) {
    let harness = harness
        .map(|value| format!("harness={value}\n"))
        .unwrap_or_default();
    write(
        root,
        "Cargo.toml",
        format!(
            "[package]\nname='canonical_terminal'\nversion='0.1.0'\nedition='2021'\nautobins=false\nautoexamples=false\nautotests=false\nautobenches=false\n[[{kind}]]\nname='{WORKSPACE_METADATA_DAG_CONSUMER}'\npath='main.rs'\n{harness}"
        ),
    );
    write(
        root,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_terminal'\nversion='0.1.0'\n",
    );
    write(
        root,
        "main.rs",
        "const _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\npub const SOURCE: &str = include_str!(\"value.txt\");\npub const ENVIRONMENT: &str = env!(\"TERMINAL_METADATA_INPUT\");\nfn retained_dag_warning() {}\nfn main() { panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }\n#[test]\nfn test_body_must_not_run() { panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }\n",
    );
    write(root, "value.txt", "terminal metadata source\n");
}

fn terminal_leaf_metadata_observations(
    events: &[Value],
    output: &str,
    target_state: &str,
    fresh: bool,
) -> Vec<String> {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], target_state, "{output}");
    assert!(!output.contains("RABS_CHECK_TARGET_EXECUTED"), "{output}");
    assert!(
        !events.iter().any(|event| matches!(
            event["kind"].as_str(),
            Some(
                "rabsd-remote-dependency-failed"
                    | "rabsd-remote-dependency-install-failed"
                    | "canonical-build-completed"
            )
        )),
        "terminal metadata must not fall back or deliver a program: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1, "{output}");
    assert_eq!(
        artifacts[0]["target"]["name"],
        WORKSPACE_METADATA_DAG_CONSUMER
    );
    assert_eq!(artifacts[0]["fresh"], fresh, "{output}");
    assert!(artifacts[0]["executable"].is_null(), "{output}");
    workspace_dag_diagnostics(output, &[WORKSPACE_METADATA_DAG_CONSUMER])
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; real terminal metadata qualification, empty-file replay, diagnostics and source/environment invalidation"]
fn canonical_terminal_metadata_leaves_earn_hits_without_running_programs_or_harnesses() {
    use rabs_cas::metadata_store::RabsMetadataStore;

    for (kind, harness) in [
        ("bin", None),
        ("example", None),
        ("test", Some(true)),
        ("test", Some(false)),
        ("bench", Some(true)),
        ("bench", Some(false)),
    ] {
        let (owner, mut profile) = native_fixture();
        let root = owner.path();
        let first = root.join("terminal-a");
        let second = root.join("terminal-b");
        terminal_leaf_metadata_source(&first, kind, harness);
        terminal_leaf_metadata_source(&second, kind, harness);
        profile["source_root"] = json!(first);
        profile["vendor"] = Value::Null;
        profile["command"] = json!("check");
        profile["selection"] = json!({});
        profile["selection"][kind] = json!([WORKSPACE_METADATA_DAG_CONSUMER]);
        profile["env"] = json!({"TERMINAL_METADATA_INPUT":"original terminal environment"});
        profile["target_cache"] =
            json!({"runtime_epoch":"terminal-metadata-stock-v1", "max_bytes":268435456});

        let (code, events, output) = run(root, 1300, &profile);
        assert_eq!(code, 0, "{kind}/{harness:?}: {output}");
        for decision in ["remote-offer", "execute", "hit"] {
            assert!(decisions(&events, decision).is_empty(), "{output}");
        }
        let stock_diagnostics =
            terminal_leaf_metadata_observations(&events, &output, "cold", false);
        let stock_target = sole_retained_target(root);
        let stock_files = workspace_dag_metadata_files(&stock_target, &output, &[]);
        let mut families = BTreeSet::from([stock_target
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()]);

        let (mut worker, environment) = NativeWorker::start(root);
        let mut previous_key: Option<String> = None;
        let mut request_ids = BTreeSet::new();
        let mut executions = 0;
        for number in 1..=7 {
            match number {
                1..=4 => {}
                5 => profile["source_root"] = json!(second),
                6 => write(&second, "value.txt", "changed terminal source bytes\n"),
                7 => {
                    profile["env"]["TERMINAL_METADATA_INPUT"] =
                        json!("changed declared terminal environment")
                }
                _ => unreachable!(),
            }
            // Retain actual delivered bytes, but never let a previous Cargo
            // target satisfy the request before the terminal cache is checked.
            profile["target_cache"] = json!({
                "runtime_epoch":format!("terminal-metadata-{number}-v1"),
                "max_bytes":268435456,
            });
            let hit = matches!(number, 4 | 5);
            let journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
            let (code, events, output) =
                run_with_environment(root, 1300 + number, &profile, &environment);
            assert_eq!(code, 0, "{kind}/{harness:?}: {output}");
            let diagnostics = terminal_leaf_metadata_observations(&events, &output, "cold", false);
            let offered = decisions(&events, "remote-offer");
            let hits = decisions(&events, "hit");
            assert!(decisions(&events, "execute").is_empty(), "{output}");
            let key = if hit {
                assert!(
                    offered.is_empty(),
                    "a trained terminal hit dispatched rustc: {output}"
                );
                assert_eq!(
                    hits,
                    BTreeMap::from([(
                        WORKSPACE_METADATA_DAG_CONSUMER.to_owned(),
                        previous_key.as_ref().unwrap().clone(),
                    )]),
                    "the exact independently trained terminal action must replay: {output}"
                );
                previous_key.as_ref().unwrap().clone()
            } else {
                assert!(
                    hits.is_empty(),
                    "unearned or invalidated terminal hit: {output}"
                );
                assert_eq!(offered.len(), 1, "{output}");
                let key = offered[WORKSPACE_METADATA_DAG_CONSUMER].clone();
                if let Some(previous) = &previous_key {
                    if number <= 3 {
                        assert_eq!(&key, previous, "cold target split terminal identity");
                    } else {
                        assert_ne!(&key, previous, "changed input reused terminal identity");
                    }
                }
                key
            };
            let expected = offered.values().cloned().collect::<BTreeSet<_>>();
            for event_kind in [
                "rabsd-remote-dependency-admitted",
                "rabsd-remote-dependency-executed",
            ] {
                let actual = events
                    .iter()
                    .filter(|event| event["kind"] == event_kind)
                    .map(|event| event["key"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>();
                assert_eq!(actual.len(), expected.len(), "{event_kind}: {output}");
                assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);
            }
            if hit {
                assert!(
                    events
                        .iter()
                        .any(|event| { event["decision"] == "served" && event["key"] == key }),
                    "cached terminal files were not installed: {output}"
                );
            }
            assert_closed_workspace_leaf_evidence(
                root,
                &key,
                if number <= 3 {
                    number as usize
                } else if hit {
                    3
                } else {
                    1
                },
                "rustc-workspace-terminal-leaf-metadata-v2",
            );
            {
                let cas = rabsd::janitor::store::mount_and_reconcile(
                    &root.join("state/canonical-compile-v1/cas"),
                )
                .unwrap();
                assert!(
                    cas.store()
                        .lock()
                        .unwrap()
                        .list_provisional_ancestors(&key)
                        .unwrap()
                        .is_empty()
                );
            }
            assert_no_immutable_leaf_qualification(root, &key);
            let new_families =
                fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|family| !families.contains(family))
                    .collect::<Vec<_>>();
            assert_eq!(
                new_families.len(),
                1,
                "each check needs its own cold target"
            );
            let files =
                workspace_dag_metadata_files(&new_families[0].join("seed/target"), &output, &[]);
            assert!(families.insert(new_families[0].clone()));
            if number <= 5 {
                assert_eq!(
                    files, stock_files,
                    "stock/cold/hit empty metadata or dep-info differs"
                );
                assert_eq!(
                    diagnostics, stock_diagnostics,
                    "terminal diagnostics changed on replay"
                );
            }
            executions += offered.len();
            if !offered.is_empty() {
                assert!(
                    request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap())
                );
            }
            assert_eq!(
                worker
                    .events()
                    .iter()
                    .filter(|event| event["kind"] == "worker-toolchain-acquired")
                    .count(),
                executions,
                "a terminal hit acquired a compiler"
            );
            if let Some(journal) = journal {
                assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
            }
            previous_key = Some(key);
        }

        // An actual type error after successful replay must reach rustc and
        // fail. Returning the earlier empty rmeta would incorrectly succeed.
        let body = fs::read_to_string(second.join("main.rs")).unwrap();
        write(
            &second,
            "main.rs",
            format!("{body}\nconst _: [(); 1] = [(); 2];\n"),
        );
        profile["target_cache"] =
            json!({"runtime_epoch":"terminal-metadata-invalid-v1", "max_bytes":268435456});
        let (code, events, output) = run_with_environment(root, 1308, &profile, &environment);
        assert_ne!(
            code, 0,
            "invalid source replayed successful terminal metadata: {output}"
        );
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(output.contains("mismatched types"), "{output}");
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions + 1,
            "changed invalid terminal input never reached the worker"
        );
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
        worker.finish();
        let _retained = owner.keep();
    }
}

fn generated_terminal_metadata_source(
    root: &Path,
    kind: &str,
    harness: Option<bool>,
    committed: bool,
    native: bool,
) {
    let harness = harness
        .map(|value| format!("harness={value}\n"))
        .unwrap_or_default();
    let library = if committed {
        "[lib]\npath='lib.rs'\ntest=false\ndoctest=false\n"
    } else {
        ""
    };
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers=['app']\nresolver='2'\n",
    );
    write(
        root,
        "Cargo.lock",
        "version=4\n\n[[package]]\nname='canonical_terminal'\nversion='0.1.0'\n",
    );
    write(
        root,
        "app/Cargo.toml",
        format!(
            "[package]\nname='canonical_terminal'\nversion='0.1.0'\nedition='2021'\nautobins=false\nautoexamples=false\nautotests=false\nautobenches=false\n{library}[[{kind}]]\nname='{WORKSPACE_METADATA_DAG_CONSUMER}'\npath='main.rs'\n{harness}"
        ),
    );
    write(
        root,
        "app/build.rs",
        format!(
            "{}{}{}",
            r#"fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("value.rs"), std::fs::read("generated.rs.in").unwrap()).unwrap();
    std::fs::write(out.join("source.txt"), std::fs::read("value.txt").unwrap()).unwrap();
    std::fs::create_dir_all(out.join("empty/nested")).unwrap();
"#,
            if native {
                r#"
    std::fs::write(out.join("native.c"), std::fs::read("native.c").unwrap()).unwrap();
    assert!(std::process::Command::new("/usr/bin/cc")
        .args(["-c", "-fPIC", "-o"]).arg(out.join("native.o"))
        .arg(out.join("native.c")).status().unwrap().success());
    assert!(std::process::Command::new("/usr/bin/ar")
        .arg("crsD").arg(out.join("libterminal_native.a"))
        .arg(out.join("native.o")).status().unwrap().success());
    println!("cargo::rustc-link-search=native={}", out.display());
    println!("cargo::rustc-link-lib=static=terminal_native");
    println!("cargo::rerun-if-changed=native.c");
"#
            } else {
                ""
            },
            r#"
    let label = std::env::var("TERMINAL_METADATA_INPUT").unwrap();
    println!("cargo::rustc-env=GENERATED_TERMINAL_LABEL={label}");
    println!("cargo::rerun-if-changed=generated.rs.in");
    println!("cargo::rerun-if-changed=value.txt");
    println!("cargo::rerun-if-env-changed=TERMINAL_METADATA_INPUT");
    println!("cargo::warning=RABS_GENERATED_TERMINAL_SCRIPT_RAN");
}
"#
        ),
    );
    if native {
        write(
            root,
            "app/native.c",
            "unsigned int terminal_native(void) { return 41; }\n",
        );
    }
    write(
        root,
        "app/generated.rs.in",
        "pub const ANSWER: usize = 42;\n",
    );
    write(root, "app/value.txt", "generated terminal source\n");
    let declarations = r#"include!(concat!(env!("OUT_DIR"), "/value.rs"));
pub const SOURCE: &str = include_str!(concat!(env!("OUT_DIR"), "/source.txt"));
pub const ENVIRONMENT: &str = env!("TERMINAL_METADATA_INPUT");
pub const FROM_RECORD: &str = env!("GENERATED_TERMINAL_LABEL");
const _: [(); ENVIRONMENT.len()] = [(); FROM_RECORD.len()];
fn retained_dag_warning() {}
"#;
    let ancestry = if committed {
        write(root, "app/lib.rs", declarations);
        "const _: [(); ANSWER] = [(); canonical_terminal::ANSWER];\nconst _: [(); SOURCE.len()] = [(); canonical_terminal::SOURCE.len()];\n"
    } else {
        ""
    };
    write(
        root,
        "app/main.rs",
        format!(
            "const _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\n{declarations}{ancestry}fn main() {{ panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }}\n#[test]\nfn test_body_must_not_run() {{ panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }}\n"
        ),
    );
}

fn generated_terminal_metadata_observations(
    events: &[Value],
    output: &str,
    names: &[&str],
    label: &Value,
) -> Vec<String> {
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], "cold", "{output}");
    assert!(!output.contains("RABS_CHECK_TARGET_EXECUTED"), "{output}");
    assert!(
        output.contains("RABS_GENERATED_TERMINAL_SCRIPT_RAN"),
        "{output}"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event["kind"].as_str(),
            Some(
                "rabsd-remote-dependency-failed"
                    | "rabsd-remote-dependency-install-failed"
                    | "canonical-build-completed"
            )
        )),
        "generated terminal check failed, fell back, or delivered a program: {output}"
    );
    let cargo = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect::<Vec<_>>();
    let artifacts = cargo
        .iter()
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), names.len() + 1, "{output}");
    let scripts = artifacts
        .iter()
        .filter(|event| event["target"]["kind"] == json!(["custom-build"]))
        .collect::<Vec<_>>();
    assert_eq!(scripts.len(), 1, "{output}");
    assert_eq!(
        scripts[0]["manifest_path"],
        "/__rabs/workspace/app/Cargo.toml"
    );
    assert_eq!(
        scripts[0]["fresh"], false,
        "the current script did not compile: {output}"
    );
    for name in names {
        let matching = artifacts
            .iter()
            .filter(|event| event["target"]["name"] == *name)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{name}: {output}");
        assert_eq!(
            matching[0]["fresh"], false,
            "Cargo Fresh hid {name}: {output}"
        );
        assert!(matching[0]["executable"].is_null(), "{name}: {output}");
    }
    let records = cargo
        .iter()
        .filter(|event| event["reason"] == "build-script-executed")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1, "{output}");
    assert!(
        records[0]["out_dir"]
            .as_str()
            .unwrap()
            .starts_with("/__rabs/out/cargo/")
    );
    assert!(
        records[0]["env"]
            .as_array()
            .unwrap()
            .contains(&json!(["GENERATED_TERMINAL_LABEL", label])),
        "the completed Cargo record lost its exact rustc-env output: {output}"
    );
    workspace_dag_diagnostics(output, names)
}

/// The full worker fixture is intentionally separate from pure descriptor and
/// seed tests. It must earn each class's ordinary samples through actual rustc;
/// no store rows, positive evidence or generated outputs are injected.
fn generated_terminal_metadata_replay(committed: bool, native: bool) {
    for (kind, harness) in [
        ("bin", None),
        ("example", None),
        ("test", Some(true)),
        ("test", Some(false)),
        ("bench", Some(true)),
        ("bench", Some(false)),
    ] {
        let (owner, mut profile) = native_fixture();
        let root = owner.path();
        let first = root.join("generated-terminal-a");
        let second = root.join("generated-terminal-b");
        generated_terminal_metadata_source(&first, kind, harness, committed, native);
        generated_terminal_metadata_source(&second, kind, harness, committed, native);
        let libraries: &[&str] = if committed {
            &["canonical_terminal"]
        } else {
            &[]
        };
        let names = libraries
            .iter()
            .copied()
            .chain([WORKSPACE_METADATA_DAG_CONSUMER])
            .collect::<Vec<_>>();
        profile["source_root"] = json!(first);
        profile["vendor"] = Value::Null;
        profile["command"] = json!("check");
        profile["selection"] = json!({});
        profile["selection"][kind] = json!([WORKSPACE_METADATA_DAG_CONSUMER]);
        if committed {
            profile["selection"]["lib"] = json!(true);
        }
        profile["env"] =
            json!({"TERMINAL_METADATA_INPUT":"original generated terminal environment"});
        profile["jobs"] = json!(1);
        profile["target_cache"] = json!({
            "runtime_epoch":"generated-terminal-stock-v1", "max_bytes":268435456,
        });
        let (code, events, output) = run(root, 1500, &profile);
        assert_eq!(code, 0, "{committed}/{kind}/{harness:?}: {output}");
        for decision in ["remote-offer", "execute", "hit"] {
            assert!(decisions(&events, decision).is_empty(), "{output}");
        }
        let baseline = generated_terminal_metadata_observations(
            &events,
            &output,
            &names,
            &profile["env"]["TERMINAL_METADATA_INPUT"],
        );
        let stock_target = sole_retained_target(root);
        let stock_files = workspace_dag_metadata_files(&stock_target, &output, libraries);
        let mut families =
            BTreeSet::from([stock_target.parent().unwrap().parent().unwrap().to_owned()]);
        let (worker, environment) = NativeWorker::start(root);
        let mut previous: Option<BTreeMap<String, String>> = None;
        let mut executions = 0;
        for number in 1..=7 {
            match number {
                1..=4 => {}
                5 => profile["source_root"] = json!(second),
                6 if native => write(
                    &second,
                    "app/native.c",
                    "unsigned int terminal_native(void) { return 42; }\n",
                ),
                6 => write(
                    &second,
                    "app/generated.rs.in",
                    "pub const ANSWER: usize = 43;\n",
                ),
                7 => {
                    profile["env"]["TERMINAL_METADATA_INPUT"] =
                        json!("changed generated terminal environment")
                }
                _ => unreachable!(),
            }
            profile["target_cache"] = json!({
                "runtime_epoch":format!("generated-terminal-{number}-v1"), "max_bytes":268435456,
            });
            let hit = matches!(number, 4 | 5);
            let journal = hit.then(|| read_bounded(&worker.state.join("requests.json")));
            let (code, events, output) =
                run_with_environment(root, 1500 + number, &profile, &environment);
            assert_eq!(code, 0, "{committed}/{kind}/{harness:?}: {output}");
            let diagnostics = generated_terminal_metadata_observations(
                &events,
                &output,
                &names,
                &profile["env"]["TERMINAL_METADATA_INPUT"],
            );
            assert!(decisions(&events, "execute").is_empty(), "{output}");
            let offered = decisions(&events, "remote-offer");
            let hits = decisions(&events, "hit");
            let keys = if hit {
                assert!(
                    offered.is_empty(),
                    "a trained generated terminal dispatched rustc: {output}"
                );
                assert_eq!(Some(&hits), previous.as_ref(), "{output}");
                hits
            } else {
                assert!(
                    hits.is_empty(),
                    "unearned or invalidated generated hit: {output}"
                );
                assert_eq!(
                    offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                    names.iter().copied().collect()
                );
                if let Some(previous) = &previous {
                    for name in &names {
                        if number <= 3 {
                            assert_eq!(offered[*name], previous[*name], "cold target split {name}");
                        } else {
                            assert_ne!(
                                offered[*name], previous[*name],
                                "changed generated inputs reused {name}"
                            );
                        }
                    }
                }
                offered.clone()
            };
            let expected = offered.values().cloned().collect::<BTreeSet<_>>();
            for event_kind in [
                "rabsd-remote-dependency-admitted",
                "rabsd-remote-dependency-executed",
            ] {
                let actual = events
                    .iter()
                    .filter(|event| event["kind"] == event_kind)
                    .map(|event| event["key"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>();
                assert_eq!(actual.len(), expected.len(), "{event_kind}: {output}");
                assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);
            }
            for name in &names {
                let key = &keys[*name];
                if hit {
                    assert!(
                        events
                            .iter()
                            .any(|event| event["decision"] == "served" && event["key"] == *key),
                        "{output}"
                    );
                }
                assert_closed_workspace_leaf_evidence(
                    root,
                    key,
                    if number <= 3 {
                        number as usize
                    } else if hit {
                        3
                    } else {
                        1
                    },
                    if native && *name != WORKSPACE_METADATA_DAG_CONSUMER {
                        "rustc-workspace-native-generated-metadata-v1"
                    } else if native && committed {
                        "rustc-workspace-native-terminal-metadata-v1"
                    } else if native {
                        "rustc-workspace-native-terminal-leaf-metadata-v1"
                    } else if *name != WORKSPACE_METADATA_DAG_CONSUMER {
                        "rustc-workspace-generated-metadata-v1"
                    } else if committed {
                        "rustc-workspace-generated-terminal-metadata-v1"
                    } else {
                        "rustc-workspace-generated-terminal-leaf-metadata-v1"
                    },
                );
                assert_no_immutable_leaf_qualification(root, key);
            }
            let new_families =
                fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|family| !families.contains(family))
                    .collect::<Vec<_>>();
            assert_eq!(
                new_families.len(),
                1,
                "each check requires its own cold target"
            );
            let files = workspace_dag_metadata_files(
                &new_families[0].join("seed/target"),
                &output,
                libraries,
            );
            assert!(families.insert(new_families[0].clone()));
            assert_workspace_dag_ancestry(root, &keys, &files, &names);
            if number <= 5 {
                assert_eq!(
                    files, stock_files,
                    "stock/cold/hit generated metadata or dep-info differs"
                );
                assert_eq!(
                    diagnostics, baseline,
                    "stock/cold/hit generated diagnostics differ"
                );
            }
            executions += offered.len();
            assert_eq!(
                worker
                    .events()
                    .iter()
                    .filter(|event| event["kind"] == "worker-toolchain-acquired")
                    .count(),
                executions
            );
            if let Some(journal) = journal {
                assert_eq!(read_bounded(&worker.state.join("requests.json")), journal);
            }
            previous = Some(keys);
        }
        let body = fs::read_to_string(second.join("app/main.rs")).unwrap();
        write(
            &second,
            "app/main.rs",
            format!("{body}\nconst _: [(); 1] = [(); 2];\n"),
        );
        profile["target_cache"] = json!({
            "runtime_epoch":"generated-terminal-invalid-v1", "max_bytes":268435456,
        });
        let (code, events, output) = run_with_environment(root, 1508, &profile, &environment);
        assert_ne!(
            code, 0,
            "invalid generated terminal replayed successful metadata: {output}"
        );
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(output.contains("mismatched types"), "{output}");
        assert!(!output.contains("RABS_CHECK_TARGET_EXECUTED"), "{output}");
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions + names.len()
        );
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
        worker.finish();
        let _retained = owner.keep();
    }
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual generated terminal leaf samples, empty metadata, diagnostics, generated bytes and environment invalidation"]
fn canonical_generated_terminal_metadata_leaves_earn_hits_without_running_targets() {
    generated_terminal_metadata_replay(false, false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; generated terminal consumers require exact committed ancestry, independent samples, stock bytes and current build scripts"]
fn canonical_generated_terminal_metadata_consumers_earn_hits_from_committed_ancestry() {
    generated_terminal_metadata_replay(true, false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual own-native terminal leaf samples, relocated replay and native-byte invalidation"]
fn canonical_native_terminal_metadata_leaves_earn_hits_without_running_targets() {
    generated_terminal_metadata_replay(false, true);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, cc, ar, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual native terminal consumers require independent samples, committed ancestry and current native inputs"]
fn canonical_native_terminal_metadata_consumers_earn_hits_from_committed_ancestry() {
    generated_terminal_metadata_replay(true, true);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; terminal action quarantine must revoke the same retained Cargo Fresh target"]
fn canonical_warm_terminal_metadata_rejects_own_action_quarantine_before_cargo_fresh() {
    warm_terminal_metadata_quarantine(false);
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; a real terminal class peer quarantine must revoke the same retained Cargo Fresh target"]
fn canonical_warm_terminal_metadata_rejects_class_quarantine_before_cargo_fresh() {
    warm_terminal_metadata_quarantine(true);
}

fn warm_terminal_metadata_quarantine(class_quarantine: bool) {
    use rabs_cas::metadata_store::{QuarantineScope, RabsMetadataStore, SqlValue};
    use rabs_sandbox::cargo_target::state::PrivateTreeSnapshot;

    const CLASS: &str = "rustc-workspace-terminal-leaf-metadata-v2";
    const TARGET_BYTES: u64 = 268435456;

    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let source = root.join("terminal-warm");
    terminal_leaf_metadata_source(&source, "bin", None);
    profile["source_root"] = json!(source);
    profile["vendor"] = Value::Null;
    profile["command"] = json!("check");
    profile["selection"] = json!({"bin":[WORKSPACE_METADATA_DAG_CONSUMER]});
    profile["env"] = json!({"TERMINAL_METADATA_INPUT":"original terminal environment"});
    let (mut worker, environment) = NativeWorker::start(root);
    let mut primary_key: Option<String> = None;
    let mut peer_key: Option<String> = None;
    let mut diagnostics = None;
    let mut retained_files = None;
    let mut request_ids = BTreeSet::new();

    // Three independent cold executions earn A's existing serving gate. Only
    // the actual fourth-round cache hit creates retained family F. The next
    // unchanged request must restore F and let Cargo choose Fresh normally.
    // For the class case, a real direct execution of B supplies the separate
    // class witness without altering A's retained family or manufacturing rows.
    for number in 1..=if class_quarantine { 6 } else { 5 } {
        if number == 4 {
            profile["target_cache"] = json!({
                "runtime_epoch":"warm-terminal-completion-v1", "max_bytes":TARGET_BYTES,
            });
        }
        let mut current = profile.clone();
        if number == 6 {
            assert!(
                current
                    .as_object_mut()
                    .unwrap()
                    .remove("target_cache")
                    .is_some()
            );
            current["env"]["TERMINAL_METADATA_INPUT"] = json!("independent terminal class peer");
        }
        let hit = number == 4;
        let fresh = number == 5;
        let before_journal =
            (hit || fresh).then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 1400 + number, &current, &environment);
        assert_eq!(code, 0, "{output}");
        let observed = terminal_leaf_metadata_observations(
            &events,
            &output,
            match number {
                4 => "cold",
                5 => "restored",
                _ => "disabled",
            },
            fresh,
        );
        if number == 1 {
            diagnostics = Some(observed);
        } else if number <= 5 {
            assert_eq!(
                &observed,
                diagnostics.as_ref().unwrap(),
                "terminal diagnostics changed across direct, hit or Cargo Fresh completion"
            );
        }
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        let key = if hit || fresh {
            let key = primary_key.as_ref().unwrap().clone();
            assert!(
                offered.is_empty(),
                "retained terminal requested rustc: {output}"
            );
            assert_eq!(
                hits,
                if hit {
                    BTreeMap::from([(WORKSPACE_METADATA_DAG_CONSUMER.to_owned(), key.clone())])
                } else {
                    BTreeMap::new()
                },
                "the fourth round must replay A and the fifth must bypass the wrapper: {output}"
            );
            assert_eq!(
                events
                    .iter()
                    .any(|event| { event["decision"] == "served" && event["key"] == key }),
                hit,
                "Cargo Fresh must not request a second cache installation: {output}"
            );
            key
        } else {
            assert!(hits.is_empty(), "unearned terminal hit: {output}");
            assert_eq!(offered.len(), 1, "{output}");
            let key = offered[WORKSPACE_METADATA_DAG_CONSUMER].clone();
            if number == 1 {
                primary_key = Some(key.clone());
            } else if number <= 3 {
                assert_eq!(Some(&key), primary_key.as_ref());
            } else {
                assert_ne!(Some(&key), primary_key.as_ref());
                peer_key = Some(key.clone());
            }
            key
        };
        let expected = offered.values().cloned().collect::<BTreeSet<_>>();
        for event_kind in [
            "rabsd-remote-dependency-admitted",
            "rabsd-remote-dependency-executed",
        ] {
            let actual = events
                .iter()
                .filter(|event| event["kind"] == event_kind)
                .map(|event| event["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), expected.len(), "{event_kind}: {output}");
            assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);
        }
        assert_closed_workspace_leaf_evidence(
            root,
            &key,
            if number == 6 {
                1
            } else {
                number.min(3) as usize
            },
            CLASS,
        );
        assert_no_immutable_leaf_qualification(root, &key);
        if hit || fresh {
            let files = workspace_dag_metadata_files(&sole_retained_target(root), &output, &[]);
            if hit {
                retained_files = Some(files);
            } else {
                assert_eq!(Some(files), retained_files);
            }
        }
        if !offered.is_empty() {
            assert!(request_ids.insert(worker.completed_receipt()["request_id"].as_u64().unwrap()));
        }
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            request_ids.len(),
            "cache hits and Cargo Fresh must not acquire a worker compiler"
        );
        if let Some(before_journal) = before_journal {
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before_journal
            );
        }
        assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    }
    assert_eq!(request_ids.len(), if class_quarantine { 4 } else { 3 });

    let primary_key = primary_key.unwrap();
    let culprit = peer_key.as_ref().unwrap_or(&primary_key);
    let target = sole_retained_target(root);
    let seed_metadata = target.parent().unwrap().join("metadata.json");
    let before_seed = read_bounded(&seed_metadata);
    let before_target = PrivateTreeSnapshot::capture(&target, TARGET_BYTES, &|| false).unwrap();
    let before_journal = read_bounded(&worker.state.join("requests.json"));
    {
        let cas = rabsd::janitor::store::mount_and_reconcile(
            &root.join("state/canonical-compile-v1/cas"),
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        assert!(
            store
                .list_provisional_ancestors(&primary_key)
                .unwrap()
                .is_empty(),
            "this regression must revoke the terminal itself without an ancestor"
        );
        store
            .add_quarantine(
                QuarantineScope::ActionEntry,
                culprit,
                "native warm terminal completion revocation",
            )
            .unwrap();
        let own_quarantine = store
            .query(
                "SELECT reason FROM quarantines WHERE scope = ?1 AND subject = ?2",
                &[
                    SqlValue::Text(QuarantineScope::ActionEntry.as_str().to_owned()),
                    SqlValue::Text(primary_key.clone()),
                ],
            )
            .unwrap();
        assert_eq!(own_quarantine.is_empty(), class_quarantine);
    }

    // Keep the exact profile/runtime epoch that just produced Cargo Fresh.
    // Revoked completion provenance must fail before Cargo can consume F's
    // successful fingerprint, even though its terminal metadata is empty.
    let (code, events, output) = run_with_environment(root, 1407, &profile, &environment);
    assert_ne!(
        code, 0,
        "revoked terminal completion reached Cargo: {output}"
    );
    assert!(
        output.to_ascii_lowercase().contains("quarantin"),
        "{output}"
    );
    assert!(output.contains(&primary_key), "{output}");
    assert!(output.contains(culprit), "{output}");
    assert!(
        !events.iter().any(|event| matches!(
            event["kind"].as_str(),
            Some(
                "canonical-compilation-started"
                    | "rabsd-remote-dependency-admitted"
                    | "rabsd-remote-dependency-executed"
            )
        )),
        "terminal revocation must be checked before Cargo starts: {output}"
    );
    assert!(
        !output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|event| event["reason"] == "compiler-artifact"),
        "Cargo consumed revoked terminal completion through Fresh: {output}"
    );
    for decision in ["remote-offer", "execute", "hit"] {
        assert!(decisions(&events, decision).is_empty(), "{output}");
    }
    assert!(
        !events.iter().any(|event| event["decision"] == "served"),
        "refused terminal completion must not install a cached result: {output}"
    );
    assert_eq!(
        read_bounded(&worker.state.join("requests.json")),
        before_journal
    );
    assert_eq!(read_bounded(&seed_metadata), before_seed);
    assert_eq!(sole_retained_target(root), target);
    assert_eq!(
        PrivateTreeSnapshot::capture(&target, TARGET_BYTES, &|| false).unwrap(),
        before_target,
        "refused warm restore must preserve the complete committed target"
    );
    assert!(fs::read_dir(root.join("ops")).unwrap().next().is_none());
    worker.finish();
}

fn metadata_check_targets(root: &Path, leaf: u32) {
    source(root, leaf);
    // Keep the unused development-macro files in the snapshot, but select a
    // plain graph so every requested compiler shape must reach the worker.
    write(
        root,
        "Cargo.toml",
        "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[dependencies]\ncanonical_dep='=1.0.0'\n[lib]\ntest=true\nbench=false\n[[bin]]\nname='canonical_cli'\npath='src/main.rs'\ntest=true\nbench=false\n[[example]]\nname='metadata_example'\npath='examples/metadata.rs'\ntest=false\nbench=false\n[[test]]\nname='metadata_integration'\npath='tests/metadata.rs'\n[[test]]\nname='metadata_custom_integration'\npath='tests/custom_metadata.rs'\nharness=false\n[[bench]]\nname='metadata_bench'\npath='benches/metadata.rs'\nharness=false\n[[bench]]\nname='metadata_standard_bench'\npath='benches/standard_metadata.rs'\nharness=true\n",
    );
    let checksum = |name: &str| {
        let value: Value = serde_json::from_slice(&read_bounded(
            &root.join(format!("vendor/{name}/.cargo-checksum.json")),
        ))
        .unwrap();
        value["package"].as_str().unwrap().to_owned()
    };
    write(
        root,
        "Cargo.lock",
        format!(
            "version=4\n\n[[package]]\nname='canonical_app'\nversion='0.1.0'\ndependencies=['canonical_dep']\n\n[[package]]\nname='canonical_dep'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\ndependencies=['canonical_leaf']\n\n[[package]]\nname='canonical_leaf'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
            checksum("canonical_dep"),
            checksum("canonical_leaf")
        ),
    );
    let expected = leaf + 2;
    write(
        root,
        "src/lib.rs",
        format!(
            "const _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\nconst _: [(); {expected}] = [(); canonical_dep::answer() as usize];\npub const fn answer()->u32 {{ canonical_dep::answer() }}\n#[test]\nfn library_body_must_not_run() {{ panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }}\n"
        ),
    );
    let consumer = format!(
        "#![allow(dead_code)]\nconst _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\nconst _: [(); {expected}] = [(); canonical_app::answer() as usize];\nfn main() {{ panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }}\n#[test]\nfn body_must_not_run() {{ panic!(\"RABS_CHECK_TARGET_EXECUTED\"); }}\n"
    );
    for path in [
        "src/main.rs",
        "examples/metadata.rs",
        "tests/metadata.rs",
        "tests/custom_metadata.rs",
        "benches/metadata.rs",
        "benches/standard_metadata.rs",
    ] {
        write(root, path, &consumer);
    }
}

#[test]
#[ignore = "requires full Linux bubblewrap isolation, OpenSSL, matching RABS_CANONICAL_TEST_WRAPPER and RABS_TEST_WORKER_BIN; actual all-target Cargo checks, exact metadata installation and independently qualified workspace attempts"]
fn canonical_cargo_check_offloads_binary_example_and_test_harness_metadata_without_running_them() {
    use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};

    let (owner, mut profile) = native_fixture();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    metadata_check_targets(&first, 40);
    metadata_check_targets(&second, 40);
    profile["command"] = json!("check");
    profile["selection"] = json!({"all_targets":true});
    let (mut worker, environment) = NativeWorker::start(owner.path());
    let expected = BTreeMap::from([
        ("canonical_app".to_owned(), 2_usize),
        ("canonical_cli".to_owned(), 2),
        ("metadata_example".to_owned(), 1),
        ("metadata_integration".to_owned(), 1),
        ("metadata_custom_integration".to_owned(), 1),
        ("metadata_bench".to_owned(), 1),
        ("metadata_standard_bench".to_owned(), 1),
    ]);
    let mut attempts = BTreeMap::new();
    let mut published_attempts = BTreeMap::<String, usize>::new();
    let mut previous_keys = BTreeSet::new();
    let mut previous_receipt: Option<Value> = None;
    let mut final_output = String::new();
    for number in 1..=3 {
        if number >= 2 {
            profile["source_root"] = json!(second);
        }
        if number == 3 {
            metadata_check_targets(&second, 41);
            // Retain only the final, freshly compiled target so the test can
            // inspect the actual installed empty metadata files after drain.
            // No earlier run has a target seed that could satisfy compilation.
            profile["target_cache"] =
                json!({"runtime_epoch":"metadata-target-fixture-v1", "max_bytes":268435456});
        }
        let (code, events, output) =
            run_with_environment(owner.path(), 400 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(
            !output.contains("RABS_CHECK_TARGET_EXECUTED"),
            "a program/test body ran: {output}"
        );
        assert!(
            decisions(&events, "hit").is_empty() && decisions(&events, "execute").is_empty(),
            "fewer than three matching executions cannot earn a hit or use local fallback: {output}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some(
                    "rabsd-remote-dependency-failed"
                        | "rabsd-remote-dependency-install-failed"
                        | "canonical-build-completed"
                )
            )),
            "{output}"
        );
        // A crate name is insufficient: a library/binary and its check-mode
        // test harness are distinct requests with the same crate name.
        let offered = events
            .iter()
            .filter(|event| {
                event["kind"] == "rabsd-live-dependency" && event["decision"] == "remote-offer"
            })
            .map(|event| {
                (
                    event["key"].as_str().unwrap().to_owned(),
                    event["crate"].as_str().unwrap().to_owned(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            offered.len(),
            11,
            "two external dependencies and all nine workspace units must execute: {output}"
        );
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
            .map(|event| event["key"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            completed,
            offered.keys().cloned().collect::<BTreeSet<_>>(),
            "not every offered unit installed successfully: {output}"
        );
        let mut observed = BTreeMap::new();
        let mut workspace_keys = BTreeSet::new();
        for (key, name) in &offered {
            if expected.contains_key(name) {
                *observed.entry(name.clone()).or_insert(0_usize) += 1;
                let published_class = {
                    let cas = rabsd::janitor::store::mount_and_reconcile(
                        &owner.path().join("state/canonical-compile-v1/cas"),
                    )
                    .unwrap();
                    let mut store = cas.store().lock().unwrap();
                    if store.published_manifest_key_str(key).unwrap().is_some() {
                        let rows = store.query(
                            "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
                            &[
                                SqlValue::Text("rabs-live-action-class-v1".into()),
                                SqlValue::Text(key.clone()),
                            ],
                        ).unwrap();
                        let [row] = rows.as_slice() else {
                            panic!("published metadata lacks its exact class: {rows:?}");
                        };
                        let [SqlValue::Text(class)] = row.as_slice() else {
                            panic!("invalid metadata class record: {row:?}");
                        };
                        Some(class.clone())
                    } else {
                        None
                    }
                };
                if let Some(class) = published_class {
                    assert!(
                        matches!(
                            class.as_str(),
                            "rustc-workspace-closed-metadata-v2"
                                | "rustc-workspace-committed-metadata-v2"
                                | "rustc-workspace-committed-mixed-metadata-v2"
                                | "rustc-workspace-committed-dag-metadata-v2"
                                | "rustc-workspace-terminal-leaf-metadata-v2"
                                | "rustc-workspace-terminal-metadata-v2"
                        ),
                        "a check borrowed an incompatible publication class: {class}"
                    );
                    let count = published_attempts.entry(key.clone()).or_default();
                    *count += 1;
                    assert_closed_workspace_leaf_evidence(owner.path(), key, *count, &class);
                    workspace_keys.insert(key.clone());
                } else {
                    // Earlier empty terminal outputs may be visible candidates
                    // without producer authority. Preserve fresh execution and
                    // its absence-of-publication proof for those later units.
                    workspace_keys.insert(assert_fresh_workspace_execution(
                        owner.path(),
                        &events,
                        &output,
                        name,
                        key,
                        &mut attempts,
                    ));
                }
            }
        }
        assert_eq!(
            observed, expected,
            "a selected target/harness stayed local: {output}"
        );
        if number == 3 {
            assert!(
                workspace_keys.is_disjoint(&previous_keys),
                "changed retained inputs reused an earlier workspace identity"
            );
        }
        previous_keys = workspace_keys;
        let artifacts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event["reason"] == "compiler-artifact")
            .collect::<Vec<_>>();
        assert_eq!(artifacts.len(), 11, "{output}");
        assert!(
            artifacts
                .iter()
                .all(|event| event["fresh"] == false && event["executable"].is_null()),
            "check must produce current metadata without a runnable target: {output}"
        );
        let receipt = worker.completed_receipt();
        if let Some(previous) = &previous_receipt {
            assert!(
                receipt["request_id"].as_u64().unwrap()
                    >= previous["request_id"].as_u64().unwrap() + 11,
                "unchanged/changed checks must acquire fresh worker attempts"
            );
        }
        previous_receipt = Some(receipt);
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            11 * number as usize
        );
        final_output = output;
    }
    let target = sole_retained_target(owner.path());
    for (name, count) in &expected {
        let metadata = delivered_cargo_outputs(&target, &final_output, name, "rmeta")
            .into_iter()
            .map(|path| fs::symlink_metadata(path).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            metadata.len(),
            *count,
            "installed {name} metadata files are incomplete"
        );
        assert!(
            metadata
                .iter()
                .all(|file| file.is_file() && file.permissions().mode() & 0o111 == 0)
        );
        let empty = metadata.iter().filter(|file| file.len() == 0).count();
        assert_eq!(
            empty,
            if name == "canonical_app" { 1 } else { *count },
            "empty rustc metadata must survive worker capture and installation for {name}"
        );
    }
    assert!(
        fs::read_dir(owner.path().join("ops"))
            .unwrap()
            .next()
            .is_none(),
        "checks must not retain an operation or deliver an executable"
    );
    worker.finish();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GeneratedDependency {
    None,
    Leaf,
    Consumer,
    NativeConsumer,
    NativeLeaf,
}

impl GeneratedDependency {
    fn generated_consumer(self) -> bool {
        matches!(self, Self::Consumer | Self::NativeConsumer)
    }

    fn assert_answer(self, root: &Path, answer: u32, workspace_edit: bool) {
        if matches!(self, Self::NativeConsumer | Self::NativeLeaf) {
            // FFI cannot be evaluated in a Rust const assertion. The delivered
            // executable calls this assertion after linking the returned rlib,
            // proving that the bundled native object has the current behavior.
            write(
                root,
                "src/lib.rs",
                format!(
                    "#[cfg(not(feature=\"remote_workspace\"))]\ncompile_error!(\"selected workspace feature was lost\");\nconst _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\nconst _: &str = include_str!(\"../workspace-readme.txt\");\npub fn answer()->u32 {{ let answer = canonical_dep::answer(); assert_eq!(answer, {answer}); answer+{} }}\n",
                    u32::from(workspace_edit)
                ),
            );
        } else {
            assert_answer(root, answer, workspace_edit);
            if self == Self::None {
                // The plain dependency-replay scenario deliberately keeps its
                // workspace result fresh. Supply an actual per-unit exclusion
                // now that other project executors no longer block closed
                // workspace library publication across the operation.
                add_native_search_workspace_input(root, "FRESH_WORKSPACE_GENERATED_INPUT");
            }
        }
    }
}

fn assert_metadata_delivery(
    events: &[Value],
    expected: &BTreeMap<String, String>,
    remote: bool,
    output: &str,
) {
    let acknowledged = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event["kind"] == "rabsd-metadata-prefix-acknowledged")
        .filter(|(_, event)| {
            event["remote"]
                .as_bool()
                .expect("metadata delivery must identify its actual origin")
                == remote
        })
        .map(|(index, event)| {
            assert_eq!(event["sequence"], 1, "{output}");
            assert_eq!(event["remote"], remote, "{output}");
            assert!(
                event["bytes"].as_u64().is_some_and(|bytes| bytes > 0),
                "{output}"
            );
            assert!(
                event["manifest_key"]
                    .as_str()
                    .is_some_and(|key| !key.is_empty()),
                "{output}"
            );
            let key = event["key"].as_str().unwrap();
            let terminal = events
                .iter()
                .position(|candidate| {
                    candidate["key"] == key
                        && if remote {
                            candidate["kind"] == "rabsd-remote-dependency-executed"
                        } else {
                            candidate["decision"] == "served"
                        }
                })
                .expect("acknowledged metadata must finish the exact result installation");
            assert!(
                index < terminal,
                "metadata ACK followed complete installation: {output}"
            );
            key
        })
        .collect::<Vec<_>>();
    assert_eq!(
        acknowledged.len(),
        expected.len(),
        "each selected archive must deliver one metadata prefix: {output}"
    );
    assert_eq!(
        acknowledged.into_iter().collect::<BTreeSet<_>>(),
        expected
            .values()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        "metadata delivery did not cover the actual selected results: {output}"
    );
}

/// Observe current Cargo outputs from a generated immutable dependency chain.
/// The binary and library share a name; the binary is checked by delivered_build
/// before comparing the selected libraries and their real metadata/dep-info.
fn generated_immutable_dependency_outputs(
    root: &Path,
    number: u32,
    command: &str,
    events: &[Value],
    output: &str,
    targets: &mut BTreeSet<PathBuf>,
) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let names = ["canonical_leaf", "canonical_dep", "canonical_app"];
    if command == "build" {
        let (owner, _) = delivered_build(
            root,
            1600 + number,
            events,
            output,
            if number >= 6 { 43 } else { 42 },
        );
        assert!(
            targets.insert(owner.clone()),
            "a build reused mutable output"
        );
        let target = owner.join("target");
        let libraries = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                event["reason"] == "compiler-artifact" && event["target"]["kind"] == json!(["lib"])
            })
            .collect::<Vec<_>>();
        assert_eq!(libraries.len(), names.len(), "{output}");
        assert!(
            libraries.iter().all(|event| event["fresh"] == false),
            "{output}"
        );
        let mut files = BTreeMap::new();
        let mut pending = vec![target.clone()];
        let mut visited = 0;
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                visited += 1;
                assert!(
                    visited <= 16_384,
                    "unexpectedly large generated dependency target"
                );
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    pending.push(entry.path());
                    continue;
                }
                let path = entry.path();
                let filename = entry.file_name().into_string().unwrap();
                let extension = path.extension().and_then(|value| value.to_str());
                if !matches!(extension, Some("rlib" | "rmeta" | "d"))
                    || !names.iter().any(|name| {
                        filename.starts_with(&format!("{name}-"))
                            || filename.starts_with(&format!("lib{name}-"))
                            || filename == format!("{name}.d")
                            || filename == format!("lib{name}.rlib")
                            || filename == format!("lib{name}.rmeta")
                    })
                {
                    continue;
                }
                assert!(kind.is_file());
                let bytes = read_bounded(&path);
                assert!(!bytes.is_empty(), "empty library output {path:?}");
                let relative = path.strip_prefix(&target).unwrap().to_str().unwrap();
                assert!(files.insert(relative.to_owned(), bytes).is_none());
            }
        }
        for name in names {
            let archives = delivered_cargo_outputs(&target, output, name, "rlib");
            assert_eq!(archives.len(), 1, "{name}: {output}");
            let bytes = read_bounded(&archives[0]);
            assert!(bytes.starts_with(b"!<arch>\n"));
            for extension in [".rlib", ".d"] {
                assert!(
                    files.keys().any(|path| {
                        let filename = Path::new(path).file_name().unwrap().to_str().unwrap();
                        (filename.starts_with(&format!("{name}-"))
                            || filename.starts_with(&format!("lib{name}-")))
                            && filename.ends_with(extension)
                    }),
                    "missing generated dependency {name} {extension}"
                );
            }
        }
        return (files, workspace_dag_diagnostics(output, &names));
    }
    let started = events
        .iter()
        .filter(|event| event["kind"] == "canonical-compilation-started")
        .collect::<Vec<_>>();
    assert_eq!(started.len(), 1, "{output}");
    assert_eq!(started[0]["command"], "check", "{output}");
    assert_eq!(started[0]["private_target_state"], "cold", "{output}");
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "a metadata check delivered an executable: {output}"
    );
    let artifacts = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), names.len() + 1, "{output}");
    assert!(
        artifacts
            .iter()
            .all(|event| event["fresh"] == false && event["executable"].is_null()),
        "Cargo freshness bypassed the current generator or compiler: {output}"
    );
    assert_eq!(
        artifacts
            .iter()
            .filter(|event| event["target"]["kind"] == json!(["custom-build"]))
            .count(),
        1,
        "{output}"
    );
    let new_targets = fs::read_dir(root.join("state/canonical-compile-v1/private-target-v2"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("seed/target"))
        .filter(|target| !targets.contains(target))
        .collect::<Vec<_>>();
    assert_eq!(new_targets.len(), 1, "check did not retain one cold target");
    let files = workspace_dag_metadata_files_with_consumer(&new_targets[0], output, &names, false);
    assert!(targets.insert(new_targets[0].clone()));
    (files, workspace_dag_diagnostics(output, &names))
}

/// A generated immutable provider has Rust ancestry as well as its own
/// completed OUT_DIR. Its earned producer authority must reach the workspace,
/// while every invocation still runs the current build script. No test inserts
/// an action, publication, sample, producer receipt or ancestor record.
fn generated_immutable_dependency_replay(command: &str, generated: GeneratedDependency) {
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_protocol::result_identity::OutputRole;

    assert!(generated.generated_consumer());
    let native = generated == GeneratedDependency::NativeConsumer;
    let (owner, mut profile) = native_fixture();
    let root = owner.path();
    let first = root.join("source-a");
    let relocated = root.join("source-b");
    for source in [&first, &relocated] {
        if native {
            generated_native_dependency(source, false);
        } else {
            generated_dependency(source);
        }
        workspace_execution_feature(source);
        // Keep this source identical across generated-input changes. A new
        // consumer key must follow its producer, not an edited assertion.
        let mut library = "#[cfg(not(feature=\"remote_workspace\"))]\ncompile_error!(\"selected workspace feature was lost\");\nconst _: &str = env!(\"CARGO_PRIMARY_PACKAGE\");\nconst _: &str = include_str!(\"../workspace-readme.txt\");\npub fn answer()->u32 { canonical_dep::answer() }\nfn retained_dag_warning() {}\n".to_owned();
        if !native {
            // A fresh metadata consumer must evaluate the current exported
            // const function, including after generated-value.txt changes.
            library.push_str("const _: () = assert!(canonical_dep::answer() == 40 + (include_bytes!(\"../generated-value.txt\")[0] - b'0') as u32);\n");
        }
        write(source, "src/lib.rs", library);
    }
    let provider_checksums =
        read_bounded(&relocated.join("vendor/canonical_dep/.cargo-checksum.json"));
    let workspace_source = read_bounded(&relocated.join("src/lib.rs"));
    let names = ["canonical_leaf", "canonical_dep", "canonical_app"];
    profile["command"] = json!(command);
    profile["selection"] = json!({"features":["remote_workspace"]});
    if command == "check" {
        profile["selection"]["lib"] = json!(true);
    }
    profile["jobs"] = json!(2);
    assert!(profile.get("target_cache").is_none());
    let mut targets = BTreeSet::new();
    let mut stock_profile = profile.clone();
    if command == "check" {
        stock_profile["target_cache"] = json!({
            "runtime_epoch":"generated-immutable-stock-v1",
            "max_bytes":268435456,
        });
    }
    let (code, events, output) = run(root, 1600, &stock_profile);
    assert_eq!(code, 0, "stock generated dependency failed: {output}");
    assert!(decisions(&events, "remote-offer").is_empty(), "{output}");
    assert!(decisions(&events, "hit").is_empty(), "{output}");
    let stock =
        generated_immutable_dependency_outputs(root, 0, command, &events, &output, &mut targets);

    let (mut worker, environment) = NativeWorker::start(root);
    let mut previous_keys: Option<BTreeMap<String, String>> = None;
    let mut changed_outputs = None;
    let mut receipt = None;
    let mut executions = 0;
    for number in 1..=if native { 10 } else { 9 } {
        if number == 5 {
            profile["source_root"] = json!(relocated);
        }
        if number == 6 {
            // Provider package, build script, Cargo directives and consumer
            // Rust source stay unchanged. Completed generated/native inputs
            // and new committed producer identities must reach the consumer.
            write(&relocated, "generated-value.txt", "3\n");
        }
        if number == 10 {
            // The native archive remains identical. Even an unread empty
            // generated directory belongs to the retained input closure.
            write(&relocated, "generated-empty-name.txt", "after\n");
        }
        assert_eq!(
            read_bounded(&relocated.join("vendor/canonical_dep/.cargo-checksum.json")),
            provider_checksums,
        );
        assert_eq!(
            read_bounded(&relocated.join("src/lib.rs")),
            workspace_source,
        );
        if command == "check" {
            profile["target_cache"] = json!({
                "runtime_epoch":format!("generated-immutable-{number}-v1"),
                "max_bytes":268435456,
            });
        }
        let full_hit = matches!(number, 4 | 5 | 9);
        let before_journal = full_hit.then(|| read_bounded(&worker.state.join("requests.json")));
        let (code, events, output) =
            run_with_environment(root, 1600 + number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "generated immutable qualification fell back locally: {output}"
        );
        let scripts = output
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event["reason"] == "build-script-executed")
            .collect::<Vec<_>>();
        assert_eq!(scripts.len(), 1, "{output}");
        assert!(
            scripts[0]["out_dir"]
                .as_str()
                .unwrap()
                .starts_with("/__rabs/out/cargo/"),
            "{output}"
        );
        let offered = decisions(&events, "remote-offer");
        let hits = decisions(&events, "hit");
        let expected_offered: BTreeSet<&str> = if full_hit {
            BTreeSet::new()
        } else if number <= 3 {
            BTreeSet::from(names)
        } else {
            BTreeSet::from(["canonical_dep", "canonical_app"])
        };
        let expected_hits: BTreeSet<&str> = if full_hit {
            BTreeSet::from(names)
        } else if number <= 3 {
            BTreeSet::new()
        } else {
            BTreeSet::from(["canonical_leaf"])
        };
        assert_eq!(
            offered.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected_offered,
            "every unqualified or invalidated unit must execute remotely: {output}"
        );
        assert_eq!(
            hits.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected_hits,
            "only independently qualified current inputs may replay: {output}"
        );
        let mut actual = offered.clone();
        actual.extend(hits.clone());
        if let Some(previous) = &previous_keys {
            for name in names {
                if matches!(number, 6 | 10) && name != "canonical_leaf" {
                    assert_ne!(
                        actual[name], previous[name],
                        "changed generated inputs retained the {name} key"
                    );
                } else {
                    assert_eq!(
                        actual[name], previous[name],
                        "sampling or relocation split the {name} key"
                    );
                }
            }
        }
        for (index, name) in names.iter().enumerate() {
            let samples = if index == 0 || number <= 5 {
                number.min(3) as usize
            } else if number == 10 {
                1
            } else {
                (number - 5).min(3) as usize
            };
            let class = match (index, command, native) {
                (0, _, _) => "rustc-dependency-compile",
                (1, "build", _) => "rustc-immutable-generated-dag-rlib-v1",
                (1, _, _) => "rustc-immutable-generated-dag-metadata-v1",
                (_, "build", true) => "rustc-workspace-propagated-native-dag-rlib-v1",
                (_, _, true) => "rustc-workspace-propagated-native-dag-metadata-v1",
                (_, "build", false) => "rustc-workspace-committed-dag-rlib-v2",
                _ => "rustc-workspace-committed-dag-metadata-v2",
            };
            assert_closed_workspace_leaf_evidence(root, &actual[*name], samples, class);
        }
        assert_qualified_immutable_leaf(root, &actual["canonical_leaf"], command);
        assert_no_immutable_leaf_qualification(root, &actual["canonical_dep"]);
        {
            let cas = rabsd::janitor::store::mount_and_reconcile(
                &root.join("state/canonical-compile-v1/cas"),
            )
            .unwrap();
            let mut store = cas.store().lock().unwrap();
            let manifest_key = store
                .published_manifest_key_str(&actual["canonical_dep"])
                .unwrap()
                .unwrap();
            let manifest = rabsd::coord::live::load_manifest(&mut *store, &manifest_key).unwrap();
            assert_eq!(manifest.key_epoch, if command == "build" { 40 } else { 41 });
            assert_eq!(
                manifest
                    .logical_outputs
                    .iter()
                    .filter(|output| output.role == OutputRole::Materializable)
                    .count(),
                usize::from(command == "build"),
                "metadata-only producers must not acquire archive authority"
            );
            assert!(manifest.logical_outputs.iter().all(|output| matches!(
                output.role,
                OutputRole::Materializable | OutputRole::ProvisionalMetadata | OutputRole::DepInfo
            )));
        }
        let observed = generated_immutable_dependency_outputs(
            root,
            number,
            command,
            &events,
            &output,
            &mut targets,
        );
        assert_workspace_dag_ancestry(root, &actual, &observed.0, &names);
        if number <= 5 {
            assert_eq!(
                observed, stock,
                "stock, executed and replayed outputs differ"
            );
        } else if number == 6 {
            let select = |files: &BTreeMap<String, Vec<u8>>, name: &str, suffix: &str| {
                files
                    .iter()
                    .filter(|(path, _)| {
                        let filename = Path::new(path).file_name().unwrap().to_str().unwrap();
                        filename.starts_with(&format!("lib{name}")) && filename.ends_with(suffix)
                    })
                    .map(|(path, bytes)| (path.clone(), bytes.clone()))
                    .collect::<BTreeMap<_, _>>()
            };
            assert_eq!(
                select(
                    &observed.0,
                    "canonical_leaf",
                    if command == "build" {
                        ".rlib"
                    } else {
                        ".rmeta"
                    }
                ),
                select(
                    &stock.0,
                    "canonical_leaf",
                    if command == "build" {
                        ".rlib"
                    } else {
                        ".rmeta"
                    }
                ),
                "generator changes invalidated the independent immutable leaf bytes"
            );
            if command == "build" {
                assert_ne!(
                    select(&observed.0, "canonical_dep", ".rlib"),
                    select(&stock.0, "canonical_dep", ".rlib"),
                    "changed generated/native inputs reused stale provider archive bytes"
                );
            } else if native {
                assert_eq!(
                    select(&observed.0, "canonical_dep", ".rmeta"),
                    select(&stock.0, "canonical_dep", ".rmeta"),
                    "archive-only changes must not fabricate different Rust metadata"
                );
            } else {
                assert_ne!(
                    select(&observed.0, "canonical_dep", ".rmeta"),
                    select(&stock.0, "canonical_dep", ".rmeta"),
                    "changed generated code reused stale provider metadata"
                );
            }
            changed_outputs = Some(observed);
        } else {
            assert_eq!(
                Some(&observed),
                changed_outputs.as_ref(),
                "changed-input qualification, replay or empty-directory mutation changed outputs"
            );
        }
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
            .filter_map(|event| event["key"].as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            completed,
            offered
                .values()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            "offered compiler work did not complete: {output}"
        );
        let served = events
            .iter()
            .filter(|event| event["decision"] == "served")
            .filter_map(|event| event["key"].as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            served,
            hits.values().map(String::as_str).collect::<BTreeSet<_>>(),
            "a replayed result was not installed: {output}"
        );
        if command == "build" {
            assert_metadata_delivery(&events, &offered, true, &output);
            assert_metadata_delivery(&events, &hits, false, &output);
        }
        let next = worker.completed_receipt();
        if full_hit {
            assert_eq!(
                Some(&next),
                receipt.as_ref(),
                "replay advanced worker admission"
            );
            assert_eq!(
                read_bounded(&worker.state.join("requests.json")),
                before_journal.unwrap(),
                "qualified generated immutable replay reached the worker request journal"
            );
        }
        receipt = Some(next);
        executions += offered.len();
        assert_eq!(
            worker
                .events()
                .iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            executions,
            "only independent qualifying or invalidated compiler work may execute"
        );
        previous_keys = Some(actual);
    }
    profile["selection"] = json!({"lib":true,"features":["remote_workspace","optional_build"]});
    let (code, events, output) = run_with_environment(root, 1699, &profile, &environment);
    assert_ne!(
        code, 0,
        "the selected failing build script was skipped: {output}"
    );
    assert!(
        output.contains("inactive build script must never execute"),
        "{output}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "{output}"
    );
    assert!(decisions(&events, "execute").is_empty(), "{output}");
    let retained = fs::read_dir(root.join("ops"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<BTreeSet<_>>();
    if command == "build" {
        assert_eq!(
            retained, targets,
            "only successful builds may retain outputs"
        );
    } else {
        assert!(retained.is_empty(), "metadata checks retained an operation");
    }
    worker.finish();
}

/// Exercise the production native CLI, wrapper, remote executor, CAS sampling,
/// exact delivery and invalidation using the same dependency graph in each mode.
fn remote_dependency_replay(command: &str, generated: GeneratedDependency) {
    let (owner, mut profile) = native_fixture();
    profile["command"] = json!(command);
    profile["selection"] = json!({"features":["remote_workspace"]});
    let build = command == "build";
    if build {
        // Permit Cargo to start a downstream compiler while its dependency's
        // acknowledged metadata result is still installing the archive tail,
        // both during producer qualification and subsequent cache replay.
        profile["jobs"] = json!(2);
    }
    // Native fixtures require Cargo's propagated search roots to survive every
    // eligible consumer: the ordinary workspace library and metadata binary
    // have no OUT_DIR or direct native-library directive of their own.
    let workspace_units: &[&str] = if build {
        &["canonical_app"]
    } else {
        &["canonical_app", "canonical_cli"]
    };
    let remote_unit_count = 2 + workspace_units.len();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    match generated {
        GeneratedDependency::None => {}
        GeneratedDependency::Leaf => {
            source_with_generated(&first, 40, true);
            source_with_generated(&second, 40, true);
        }
        GeneratedDependency::Consumer => {
            generated_dependency(&first);
            generated_dependency(&second);
        }
        GeneratedDependency::NativeConsumer => {
            generated_native_dependency(&first, false);
            generated_native_dependency(&second, false);
        }
        GeneratedDependency::NativeLeaf => {
            generated_native_dependency(&first, true);
            generated_native_dependency(&second, true);
        }
    }
    workspace_execution_feature(&first);
    workspace_execution_feature(&second);
    if !build {
        distinct_check_binary(&first);
        distinct_check_binary(&second);
    }
    generated.assert_answer(&first, 42, false);
    generated.assert_answer(&second, 42, true);
    let (mut worker, environment) = NativeWorker::start(owner.path());
    let mut first_keys = None;
    let mut receipt: Option<Value> = None;
    let mut first_archives = None;
    let mut retained_targets = BTreeSet::new();
    let mut workspace_attempts = BTreeMap::new();
    for number in 1..=3 {
        let (code, events, output) =
            run_with_environment(owner.path(), number, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        if build {
            let (target, archives) = delivered_build(owner.path(), number, &events, &output, 42);
            assert!(
                retained_targets.insert(target),
                "a successful build reused mutable output"
            );
            if let Some(expected) = &first_archives {
                assert_eq!(
                    &archives, expected,
                    "cold archive samples differ byte-for-byte"
                );
            } else {
                first_archives = Some(archives);
            }
        } else {
            assert!(
                !events
                    .iter()
                    .any(|event| event["kind"] == "canonical-build-completed")
            );
        }
        let offered = decisions(&events, "remote-offer");
        assert_eq!(
            offered.len(),
            remote_unit_count,
            "every eligible unit must use the actual worker: {output}"
        );
        assert!(
            offered.contains_key("canonical_leaf") && offered.contains_key("canonical_dep"),
            "{output}"
        );
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "rabsd-remote-dependency-executed")
            .filter_map(|event| event["key"].as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            completed,
            offered
                .values()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            "remote offers did not complete: {output}"
        );
        assert!(
            decisions(&events, "execute").is_empty() && decisions(&events, "hit").is_empty(),
            "fallback or unearned hit cannot qualify this remote test: {output}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event["kind"].as_str(),
                Some("rabsd-remote-dependency-failed" | "rabsd-remote-dependency-install-failed")
            )),
            "{output}"
        );
        assert_fresh_workspace_units(
            owner.path(),
            &events,
            &output,
            workspace_units,
            &mut workspace_attempts,
        );
        if build {
            // Include the request-owned workspace library: its metadata must
            // be acknowledged before final installation, and delivered_build
            // above links and executes the exact completed archive output.
            assert_metadata_delivery(&events, &offered, true, &output);
        }
        let dependency_keys = offered
            .into_iter()
            .filter(|(name, _)| !workspace_units.contains(&name.as_str()))
            .collect::<BTreeMap<_, _>>();
        if let Some(expected) = &first_keys {
            assert_eq!(
                &dependency_keys, expected,
                "fresh canonical targets split the worker key"
            );
        } else {
            first_keys = Some(dependency_keys);
        }
        let next = worker.completed_receipt();
        if let Some(previous) = &receipt {
            assert!(
                next["request_id"].as_u64().unwrap()
                    >= previous["request_id"].as_u64().unwrap() + remote_unit_count as u64,
                "every eligible unit must advance actual worker admission"
            );
        }
        receipt = Some(next);
    }
    let before_replay = worker
        .events()
        .into_iter()
        .filter(|event| event["kind"] == "worker-toolchain-acquired")
        .count();
    assert_eq!(
        before_replay,
        3 * remote_unit_count,
        "every qualifying production must reach the native worker executor"
    );
    // Repeat the unchanged workload after the dependencies qualify for cache
    // serving, then relocate it and edit only the workspace library. Both must
    // compile every eligible workspace target afresh while replaying the same
    // dependencies.
    for (number, source, answer) in [(4, &first, 42), (5, &second, 43)] {
        profile["source_root"] = json!(source);
        let (code, events, output) =
            run_with_environment(owner.path(), number, &profile, &environment);
        assert_eq!(code, 0, "{output}");
        if build {
            let (target, archives) =
                delivered_build(owner.path(), number, &events, &output, answer);
            assert!(retained_targets.insert(target));
            assert_eq!(
                Some(&archives),
                first_archives.as_ref(),
                "warm replay must deliver the exact remotely compiled dependency archives"
            );
        }
        assert_eq!(
            decisions(&events, "hit"),
            first_keys.clone().unwrap(),
            "canonical dependency replay failed: {output}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event["decision"] == "served")
                .count(),
            2,
            "{output}"
        );
        if build {
            assert_metadata_delivery(&events, first_keys.as_ref().unwrap(), false, &output);
        }
        let workspace_keys = assert_fresh_workspace_units(
            owner.path(),
            &events,
            &output,
            workspace_units,
            &mut workspace_attempts,
        );
        if build {
            assert_metadata_delivery(&events, &workspace_keys, true, &output);
        }
        assert_eq!(
            decisions(&events, "remote-offer"),
            workspace_keys,
            "every eligible workspace unit must execute while dependencies replay: {output}"
        );
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        let next = worker.completed_receipt();
        assert!(
            next["request_id"].as_u64().unwrap()
                > receipt.as_ref().unwrap()["request_id"].as_u64().unwrap(),
            "workspace execution reused an earlier worker receipt"
        );
        receipt = Some(next);
        assert_eq!(
            worker
                .events()
                .into_iter()
                .filter(|event| event["kind"] == "worker-toolchain-acquired")
                .count(),
            before_replay + workspace_units.len() * (number as usize - 3),
            "each warm workload must execute all eligible workspace units"
        );
    }

    if generated != GeneratedDependency::None {
        // This edit changes only the build script's workspace input. Package
        // source, Cargo stdout directives and rustc-env stay identical; the
        // completed generated bytes must invalidate the selected action and
        // its consumers while independent dependencies remain reusable.
        write(
            &second,
            "generated-value.txt",
            if matches!(
                generated,
                GeneratedDependency::Leaf | GeneratedDependency::NativeLeaf
            ) {
                "41"
            } else {
                "3\n"
            },
        );
    } else {
        source(&second, 41);
        workspace_execution_feature(&second);
        if !build {
            distinct_check_binary(&second);
        }
    }
    generated.assert_answer(&second, 43, false);
    let (code, events, output) = run_with_environment(owner.path(), 6, &profile, &environment);
    assert_eq!(
        code, 0,
        "changed dependency metadata must satisfy the new const result: {output}"
    );
    let mut changed_archives = None;
    if build {
        let (target, archives) = delivered_build(owner.path(), 6, &events, &output, 43);
        assert!(retained_targets.insert(target));
        let previous = first_archives.as_ref().unwrap();
        if generated.generated_consumer() {
            assert_eq!(
                archives["canonical_leaf"], previous["canonical_leaf"],
                "editing a generator input changed the independent leaf archive"
            );
        } else {
            assert_ne!(
                archives["canonical_leaf"], previous["canonical_leaf"],
                "changed source or generated input reused stale canonical_leaf archive bytes"
            );
        }
        if generated == GeneratedDependency::NativeLeaf {
            // The middle crate consumes unchanged Rust metadata. Its archive
            // remains byte-identical, but its key must still bind the changed
            // foreign native tree and the linked executable must return 43.
            assert_eq!(
                archives["canonical_dep"], previous["canonical_dep"],
                "an archive-only native mutation changed the pure Rust middle archive"
            );
        } else {
            assert_ne!(
                archives["canonical_dep"], previous["canonical_dep"],
                "changed dependency inputs reused stale consumer archive bytes"
            );
        }
        changed_archives = Some(archives);
    }
    let changed = decisions(&events, "remote-offer");
    let changed_names: &[&str] = if generated.generated_consumer() {
        &["canonical_dep"]
    } else {
        &["canonical_leaf", "canonical_dep"]
    };
    assert_eq!(
        changed.len(),
        changed_names.len() + workspace_units.len(),
        "changed dependencies and every eligible workspace unit must execute remotely: {output}"
    );
    assert_fresh_workspace_units(
        owner.path(),
        &events,
        &output,
        workspace_units,
        &mut workspace_attempts,
    );
    let first_keys = first_keys.unwrap();
    for name in changed_names {
        assert_ne!(
            changed[*name], first_keys[*name],
            "stale {name} action identity"
        );
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "rabsd-remote-dependency-executed"
                    && event["key"] == changed[*name]),
            "{name} did not complete remotely: {output}"
        );
    }
    let hits = decisions(&events, "hit");
    if generated.generated_consumer() {
        assert_eq!(
            hits,
            BTreeMap::from([(
                "canonical_leaf".to_owned(),
                first_keys["canonical_leaf"].clone()
            )]),
            "the unchanged leaf must replay while its generated-input consumer rebuilds: {output}"
        );
    } else {
        assert!(hits.is_empty(), "{output}");
    }
    assert!(decisions(&events, "execute").is_empty(), "{output}");
    if generated == GeneratedDependency::NativeLeaf {
        // The foreign generated tree is more than the archive selected by -l.
        // Change only an empty subtree; source, Cargo directives and .a bytes
        // stay identical. Both the provider and its transitive native-path
        // consumer must get a different identity, including for cargo check
        // where rustc need not open any of these native files.
        write(&second, "generated-empty-name.txt", "after\n");
        let (code, events, output) = run_with_environment(owner.path(), 8, &profile, &environment);
        assert_eq!(code, 0, "{output}\nworker: {:?}", worker.events());
        if build {
            let (target, archives) = delivered_build(owner.path(), 8, &events, &output, 43);
            assert!(retained_targets.insert(target));
            assert_eq!(
                Some(archives),
                changed_archives,
                "an empty generated directory changed the compiled Rust/native archive bytes"
            );
        }
        let directory_changed = decisions(&events, "remote-offer");
        assert_eq!(directory_changed.len(), remote_unit_count, "{output}");
        assert!(decisions(&events, "hit").is_empty(), "{output}");
        assert!(decisions(&events, "execute").is_empty(), "{output}");
        for name in ["canonical_leaf", "canonical_dep"] {
            assert_ne!(
                directory_changed[name], changed[name],
                "changed foreign generated directory retained the {name} key"
            );
            assert!(
                events.iter().any(|event| {
                    event["kind"] == "rabsd-remote-dependency-executed"
                        && event["key"] == directory_changed[name]
                }),
                "directory-invalidated {name} did not complete remotely: {output}"
            );
        }
        assert_fresh_workspace_units(
            owner.path(),
            &events,
            &output,
            workspace_units,
            &mut workspace_attempts,
        );
        let next = worker.completed_receipt();
        assert!(
            next["request_id"].as_u64().unwrap()
                >= receipt.as_ref().unwrap()["request_id"].as_u64().unwrap()
                    + 2 * remote_unit_count as u64,
            "archive and directory changes did not each acquire new worker executions"
        );
    }
    // This fixture's selected script deliberately panics. Cargo must actually
    // run it and preserve that failure, while every dependency cache attempt
    // remains under worker authority rather than local wrapper claims.
    profile["selection"] = json!({"lib":true,"features":["remote_workspace","optional_build"]});
    let (code, events, output) = run_with_environment(owner.path(), 7, &profile, &environment);
    assert_ne!(
        code, 0,
        "the selected failing build script was skipped: {output}"
    );
    assert!(
        output.contains("inactive build script must never execute"),
        "{output}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["kind"] == "canonical-compilation-started"),
        "{output}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["kind"] == "canonical-build-completed"),
        "{output}"
    );
    assert!(
        decisions(&events, "execute").is_empty(),
        "project executors must never turn remote refusal into local cache admission: {output}"
    );
    let retained = fs::read_dir(owner.path().join("ops"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        retained, retained_targets,
        "only successful build targets may survive; checks and rejected graphs retain no operation"
    );
    worker.finish();
}

/// A warm check never supplies lint coverage. Clippy owns its current outcome;
/// private state can be restored only for its exact source and lint selection.
#[test]
#[ignore = "requires real bubblewrap namespaces, native Clippy components and RABS_CANONICAL_TEST_WRAPPER"]
fn canonical_clippy_preserves_current_lints_and_separates_private_target_families() {
    let (owner, mut profile) = native_fixture();
    let toolchain = Path::new(profile["toolchain_root"].as_str().unwrap());
    for component in ["cargo-clippy", "clippy-driver"] {
        assert!(
            toolchain.join("bin").join(component).is_file(),
            "install native {component}"
        );
    }
    let source = owner.path().join("source-a");
    write(
        &source,
        "src/lib.rs",
        r#"
pub fn answer() -> u32 { return canonical_dep::answer(); }
pub fn configured_lint(project_marker: u32) -> u32 { project_marker }
"#,
    );
    write(&source, "clippy.toml", "disallowed-names = []\n");
    profile["selection"] = json!({"lib":true});
    profile["target_cache"] = json!({"runtime_epoch":"native-clippy-v1", "max_bytes":268435456});
    let (code, _, output) = run(owner.path(), 1000, &profile);
    assert_eq!(
        code, 0,
        "ordinary Cargo check must accept this lint-only problem: {output}"
    );

    let assert_lint_run = |events: &[Value], state: &str| {
        let started = events
            .iter()
            .filter(|event| event["kind"] == "canonical-compilation-started")
            .collect::<Vec<_>>();
        assert_eq!(started.len(), 1, "{events:?}");
        assert_eq!(started[0]["command"], "clippy");
        assert_eq!(started[0]["lint_execution"], true);
        assert_eq!(started[0]["lint_result_cache"], false);
        assert_eq!(started[0]["private_target_state"], state);
        assert!(
            decisions(events, "execute").is_empty(),
            "Clippy must not gain local rustc cache publication: {events:?}"
        );
        assert!(
            decisions(events, "hit").is_empty(),
            "without a worker Clippy must not acquire local compiler hits: {events:?}"
        );
    };
    profile["command"] = json!("clippy");
    profile["selection"] =
        json!({"lib":true, "no_deps":true, "lint_args":["-Dclippy::needless_return"]});
    let (code, events, output) = run(owner.path(), 1001, &profile);
    assert_eq!(
        code, 101,
        "the warm check must not suppress Clippy: {output}"
    );
    assert!(output.contains("clippy::needless_return"), "{output}");
    assert_lint_run(&events, "cold");

    profile["selection"] = json!({"lib":true, "no_deps":true,
        "lint_args":["-Aclippy::needless_return", "-Dclippy::disallowed_names"]});
    for (number, state) in [(1002, "cold"), (1003, "restored")] {
        let (code, events, output) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "{output}");
        assert_lint_run(&events, state);
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "canonical-build-completed"),
            "lint success is not a delivered build artifact: {events:?}"
        );
    }
    profile["selection"]["lint_args"] = json!(["-Dclippy::needless_return"]);
    let (code, events, output) = run(owner.path(), 1004, &profile);
    assert_eq!(
        code, 101,
        "changed lint levels must report the current failure: {output}"
    );
    assert!(output.contains("clippy::needless_return"), "{output}");
    // The earlier failed invocation retained this exact lint/source family's
    // successful dependencies. Its current lint failure must still execute.
    assert_lint_run(&events, "restored");

    profile["selection"]["lint_args"] =
        json!(["-Aclippy::needless_return", "-Dclippy::disallowed_names"]);
    write(
        &source,
        "clippy.toml",
        "disallowed-names = [\"project_marker\"]\n",
    );
    let (code, events, output) = run(owner.path(), 1005, &profile);
    assert_eq!(
        code, 101,
        "a configuration-only edit must change lint execution: {output}"
    );
    assert!(output.contains("clippy::disallowed_names"), "{output}");
    assert_lint_run(&events, "cold");
}

/// A cross-worktree hit still plans the graph and replays exact diagnostics.
/// An edit invalidates the result. Unclosed build scripts and linked binary
/// builds must execute even with `CargoWholeCommandBounded` enabled.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER"]
fn canonical_whole_command_bounded_cache_hit_source_edit_miss_and_unclosed_refusal() {
    assert_whole_command_bounded_cache(run);
}

/// Exercise the same real Cargo, CAS, invalidation and excluded-action checks
/// through both documented local frontends. A driver-only test cannot detect a
/// frontend rejecting or dropping the operator's whole-command cache policy.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain, RABS_CANONICAL_TEST_WRAPPER and matching rabs-cargo/cargo-rabs binaries"]
fn canonical_frontends_deliver_whole_command_cache_hits_and_refuse_unclosed_actions() {
    let daemon = daemon_binary();
    for (key, name, subcommand) in [
        ("RABS_CANONICAL_TEST_CARGO", "rabs-cargo", false),
        ("RABS_CANONICAL_TEST_CARGO_SUBCOMMAND", "cargo-rabs", true),
    ] {
        let frontend = std::env::var_os(key)
            .map(PathBuf::from)
            .unwrap_or_else(|| daemon.with_file_name(name));
        assert!(frontend.is_absolute(), "{key} must be absolute");
        let metadata = fs::metadata(&frontend)
            .unwrap_or_else(|error| panic!("build {name} or set {key}: {error}"));
        assert!(
            metadata.is_file() && metadata.mode() & 0o111 != 0,
            "{key} must select an executable {name}"
        );
        let environment = vec![(
            "CARGO_RABS_DAEMON".to_owned(),
            daemon.to_str().unwrap().to_owned(),
        )];
        assert_whole_command_bounded_cache(|root, number, profile| {
            let mut command = Command::new(&frontend);
            if subcommand {
                command.args(["rabs", "--rabs-canonical-local"]);
            } else {
                command.arg("--local");
            }
            run_with_command(root, number, profile, &environment, Stdio::null(), command)
        });
    }
}

/// Use the same toolchain and vendored sources without a wrapper. Stock keeps
/// its own target for the edit loop. Compare rustc diagnostics, since Cargo's
/// package IDs and artifact paths name different physical roots by design.
fn stock_whole_command_check(root: &Path, number: u32, profile: &Value) -> String {
    let bin = Path::new(profile["toolchain_root"].as_str().unwrap()).join("bin");
    let mut cargo = Command::new("cargo");
    cargo
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("HOME", root)
        .env("CARGO_HOME", root.join("stock-home"))
        .env("CARGO_TARGET_DIR", root.join("stock-target"))
        .current_dir(profile["source_root"].as_str().unwrap())
        .args([
            "check",
            "--lib",
            "--offline",
            "--locked",
            "--manifest-path",
            "Cargo.toml",
            "--message-format=json",
            "--jobs",
            "1",
        ]);
    let (code, _, output) = SharedServiceChild::spawn(root, &format!("stock-{number}"), cargo)
        .finish(Duration::from_secs(300), false);
    assert_eq!(code, 0, "stock Cargo check failed: {output}");
    output
}

fn check_diagnostics(output: &str) -> Vec<Value> {
    let messages: Vec<_> = output
        .split_once("\nstderr:\n")
        .unwrap()
        .0
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["reason"] == "compiler-message")
        .map(|event| event["message"].clone())
        .collect();
    assert!(!messages.is_empty(), "expected compiler warnings: {output}");
    messages
}

fn assert_whole_command_bounded_cache(
    run: impl Fn(&Path, u32, &Value) -> (i32, Vec<Value>, String),
) {
    let (owner, mut profile) = native_fixture();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    let initial_lib = concat!(
        "#[warn(dead_code)]\n",
        "fn wcc_warning_marker_v1() -> u32 { 1 }\n",
        "pub fn answer() -> u32 { canonical_dep::answer() }\n",
    );
    write(&first, "src/lib.rs", initial_lib);
    write(&second, "src/lib.rs", initial_lib);

    profile["command"] = json!("check");
    profile["selection"] = json!({"lib": true});
    profile["whole_command_cache"] = json!({
        "runtime_epoch": "native-wcc-v1",
        "max_output_bytes": 134_217_728,
        "max_entries": 8,
    });

    let compare = |number, profile: &Value| {
        let started = Instant::now();
        let stock = stock_whole_command_check(owner.path(), number, profile);
        let stock_us = started.elapsed().as_micros();
        let started = Instant::now();
        let (code, events, output) = run(owner.path(), number, profile);
        let canonical_us = started.elapsed().as_micros();
        assert_eq!(code, 0, "canonical check failed: {output}");
        assert_eq!(check_diagnostics(&stock), check_diagnostics(&output));
        let stdout = output.split_once("\nstderr:\n").unwrap().0;
        eprintln!(
            "canonical fixture {number} stock_us={stock_us} canonical_us={canonical_us} stdout_sha256={}",
            sha(stdout.strip_prefix("stdout:\n").unwrap().as_bytes())
        );
        (code, events, output)
    };

    // 1. Cold miss on `source-a`: executes Cargo check and publishes verified CAS result.
    let (code, events1, out1) = compare(1100, &profile);
    assert_eq!(code, 0, "cold whole-command check failed: {out1}");
    assert!(
        out1.contains("wcc_warning_marker_v1"),
        "expected compiler diagnostic in cold output: {out1}"
    );
    let started1 = events1
        .iter()
        .find(|e| e["kind"] == "canonical-compilation-started")
        .expect("missing started event on miss");
    assert_eq!(started1["whole_command_cache"], "miss", "{events1:?}");
    assert_eq!(
        started1["action_class"], "cargo-whole-command-bounded",
        "{events1:?}"
    );
    assert_eq!(started1["cargo_executed"], true, "{events1:?}");
    let key1 = started1["whole_command_action_key"]
        .as_str()
        .expect("missing action key")
        .to_owned();
    let pub1 = events1
        .iter()
        .find(|e| e["kind"] == "canonical-whole-command-cache-published")
        .unwrap_or_else(|| {
            panic!("expected whole-command publish event; events={events1:?}\nout={out1}")
        });
    assert_eq!(pub1["action_key"], key1);
    assert!(
        pub1["output_files"].as_u64().unwrap_or(0) > 0,
        "published result must capture verified target outputs: {pub1:?}"
    );

    // 2. Positive cache hit on relocated `source-b` (identical source bytes):
    //    Cargo still plans the graph. The compilation invocation must be skipped.
    profile["source_root"] = json!(&second);
    let (code, events2, out2) = compare(1101, &profile);
    assert_eq!(
        out1.split_once("\nstderr:\n").unwrap().0,
        out2.split_once("\nstderr:\n").unwrap().0
    );
    assert_eq!(code, 0, "whole-command cache hit failed: {out2}");
    assert!(
        out2.contains("wcc_warning_marker_v1"),
        "cache hit must replay exact compiler warning: {out2}"
    );
    let started2 = events2
        .iter()
        .find(|e| e["kind"] == "canonical-compilation-started")
        .expect("missing started event on hit");
    assert_eq!(started2["whole_command_cache"], "hit", "{events2:?}");
    assert_eq!(started2["cargo_executed"], false, "{events2:?}");
    assert_eq!(started2["whole_command_action_key"], key1);
    let hit2 = events2
        .iter()
        .find(|e| e["kind"] == "canonical-whole-command-cache-hit")
        .expect("expected whole-command hit event");
    assert_eq!(hit2["action_key"], key1);
    assert_eq!(hit2["manifest_object"], pub1["manifest_object"]);
    assert_eq!(hit2["cargo_executed"], false);
    assert!(
        decisions(&events2, "execute").is_empty() && decisions(&events2, "hit").is_empty(),
        "whole-command hit must not invoke rustc wrapper: {events2:?}"
    );

    // 3. Source-edit invalidation miss -> fresh check -> new key -> subsequent hit.
    let edited_lib = concat!(
        "#[warn(dead_code)]\n",
        "fn wcc_warning_marker_v2() -> u32 { 2 }\n",
        "pub fn answer() -> u32 { canonical_dep::answer() + 1 }\n",
    );
    write(&second, "src/lib.rs", edited_lib);
    let (code, events3, out3) = compare(1102, &profile);
    assert_eq!(code, 0, "edited source check failed: {out3}");
    assert!(out3.contains("wcc_warning_marker_v2"), "{out3}");
    assert!(!out3.contains("wcc_warning_marker_v1"), "{out3}");
    let started3 = events3
        .iter()
        .find(|e| e["kind"] == "canonical-compilation-started")
        .expect("missing started event on edited miss");
    assert_eq!(started3["whole_command_cache"], "miss", "{events3:?}");
    assert_eq!(started3["cargo_executed"], true, "{events3:?}");
    let key2 = started3["whole_command_action_key"]
        .as_str()
        .expect("missing edited key")
        .to_owned();
    assert_ne!(key1, key2, "source edit must change whole-command key");
    assert!(
        events3
            .iter()
            .any(|e| e["kind"] == "canonical-whole-command-cache-published"
                && e["action_key"] == key2),
        "edited check must publish new result: {events3:?}"
    );

    let (code, events4, out4) = compare(1103, &profile);
    assert_eq!(
        out3.split_once("\nstderr:\n").unwrap().0,
        out4.split_once("\nstderr:\n").unwrap().0
    );
    assert_eq!(code, 0, "{out4}");
    assert!(out4.contains("wcc_warning_marker_v2"), "{out4}");
    let hit4 = events4
        .iter()
        .find(|e| e["kind"] == "canonical-whole-command-cache-hit")
        .expect("expected cache hit after source edit");
    assert_eq!(hit4["action_key"], key2);
    assert_eq!(hit4["cargo_executed"], false);

    // 4. Unclosed side-effect refusal: active build script stays strictly execution-only!
    write(
        &second,
        "optional-build/build.rs",
        r#"fn main() {
    println!("cargo::warning=WCC_UNCLOSED_BUILD_SCRIPT_RAN");
    println!("cargo::rerun-if-changed=build.rs");
}
"#,
    );
    profile["selection"] = json!({"lib": true, "features": ["optional_build"]});
    for number in [1104, 1105] {
        let (code, events, out) = run(owner.path(), number, &profile);
        assert_eq!(code, 0, "build-script check failed: {out}");
        assert!(
            out.contains("WCC_UNCLOSED_BUILD_SCRIPT_RAN"),
            "refused build-script command must execute every time: {out}"
        );
        let started = events
            .iter()
            .find(|e| e["kind"] == "canonical-compilation-started")
            .expect("missing started event");
        assert_eq!(started["whole_command_cache"], "refused", "{events:?}");
        assert_eq!(
            started["whole_command_cache_refusal"], "unclosed_project_executors",
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e["kind"].as_str(),
                Some(
                    "canonical-whole-command-cache-hit" | "canonical-whole-command-cache-published"
                )
            )),
            "unclosed build script must never hit or publish whole-command cache: {events:?}"
        );
    }

    // 5. Linked binary builds stay outside the bounded library-build subset.
    profile["command"] = json!("build");
    profile["selection"] = json!({"bin": ["canonical_app"]});
    let (code, events_build, out_build) = run(owner.path(), 1106, &profile);
    assert_eq!(code, 0, "build with wcc enabled failed: {out_build}");
    let started_build = events_build
        .iter()
        .find(|e| e["kind"] == "canonical-compilation-started")
        .expect("missing started event on build");
    assert_eq!(
        started_build["whole_command_cache"], "refused",
        "{events_build:?}"
    );
    assert_eq!(
        started_build["whole_command_cache_refusal"], "unclosed_library_build_graph",
        "{events_build:?}"
    );
    assert!(
        !events_build.iter().any(|e| matches!(
            e["kind"].as_str(),
            Some("canonical-whole-command-cache-hit" | "canonical-whole-command-cache-published")
        )),
        "binary build must never hit or publish whole-command cache: {events_build:?}"
    );
}

/// A closed library build must publish its already-retained target, deliver
/// identical archives on a cross-worktree hit, and key assembler-only inputs
/// even when rustc dep-info does not mention them.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER"]
fn canonical_whole_command_library_build_delivers_archives_and_keys_assembler_inputs() {
    let (owner, mut profile) = native_fixture();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    let library = r#"core::arch::global_asm!(
    ".section .rodata",
    ".global whole_command_embedded_input",
    "whole_command_embedded_input:",
    ".incbin \"/__rabs/workspace/cache-data.bin\"",
);
fn whole_command_library_warning() {}
pub fn answer() -> u32 { canonical_dep::answer() }
"#;
    for source in [&first, &second] {
        write(source, "src/lib.rs", library);
        write(source, "cache-data.bin", b"WCC_ASSEMBLER_INPUT_V1\0");
    }
    profile["command"] = json!("build");
    profile["selection"] = json!({"lib": true});
    profile["whole_command_cache"] = json!({
        "runtime_epoch": "native-wcc-library-v1",
        "max_output_bytes": 134_217_728,
        "max_entries": 8,
    });
    let mut previous_key = None;
    let mut previous_archives = None;
    let mut previous_stdout = None;
    let mut previous_target = None;
    for iteration in 0..4 {
        if iteration == 1 {
            profile["source_root"] = json!(&second);
        }
        if iteration == 2 {
            // Same path, size and Rust source; only untracked assembler data changes.
            write(&second, "cache-data.bin", b"WCC_ASSEMBLER_INPUT_V2\0");
        }
        let (code, events, output) = run(owner.path(), 1110 + iteration, &profile);
        assert_eq!(code, 0, "{output}");
        let started = events
            .iter()
            .find(|event| event["kind"] == "canonical-compilation-started")
            .expect("library build must report its cache decision");
        let hit = iteration % 2 == 1;
        assert_eq!(
            started["whole_command_cache"],
            if hit { "hit" } else { "miss" }
        );
        assert_eq!(started["cargo_executed"], !hit);
        assert_eq!(started["private_target_state"], "disabled");
        let key = started["whole_command_action_key"]
            .as_str()
            .unwrap()
            .to_owned();
        let completed = events
            .iter()
            .filter(|event| event["kind"] == "canonical-build-completed")
            .collect::<Vec<_>>();
        assert_eq!(completed.len(), 1, "{events:?}");
        assert_eq!(completed[0]["command"], "build");
        let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
        assert_eq!(fs::canonicalize(&target).unwrap(), target);
        let mut archives = BTreeMap::new();
        for name in ["canonical_app", "canonical_dep", "canonical_leaf"] {
            let files = delivered_cargo_outputs(&target, &output, name, "rlib");
            assert!(
                !files.is_empty(),
                "missing delivered {name} archive: {output}"
            );
            for file in files {
                archives.insert(
                    file.strip_prefix(&target).unwrap().to_owned(),
                    fs::read(&file).unwrap(),
                );
            }
        }
        let embedded = if iteration < 2 {
            b"WCC_ASSEMBLER_INPUT_V1\0"
        } else {
            b"WCC_ASSEMBLER_INPUT_V2\0"
        };
        assert!(
            archives.values().any(|bytes| {
                bytes
                    .windows(embedded.len())
                    .any(|window| window == embedded)
            }),
            "delivered archive lost assembler input"
        );
        let stdout = output.split_once("\nstderr:\n").unwrap().0.to_owned();
        assert!(stdout.contains("whole_command_library_warning"), "{output}");
        if hit {
            assert_eq!(previous_key.as_ref(), Some(&key));
            assert_eq!(previous_archives.as_ref(), Some(&archives));
            assert_eq!(previous_stdout.as_ref(), Some(&stdout));
            assert_ne!(previous_target.as_ref(), Some(&target));
            assert!(decisions(&events, "execute").is_empty());
            assert!(decisions(&events, "hit").is_empty());
            assert!(events.iter().any(|event| {
                event["kind"] == "canonical-whole-command-cache-hit" && event["action_key"] == key
            }));
        } else {
            if iteration == 2 {
                assert_ne!(previous_key.as_ref(), Some(&key));
                assert_ne!(previous_archives.as_ref(), Some(&archives));
            }
            assert!(
                events.iter().any(|event| {
                    event["kind"] == "canonical-whole-command-cache-published"
                        && event["action_key"] == key
                }),
                "retaining a successful target must not make publication lose it: {events:?}"
            );
        }
        previous_key = Some(key);
        previous_archives = Some(archives);
        previous_stdout = Some(stdout);
        previous_target = Some(target);
    }

    // --lib cannot hide an additional linked root in the selected graph.
    profile["selection"] = json!({"lib": true, "bin": ["canonical_app"]});
    let (code, events, output) = run(owner.path(), 1114, &profile);
    assert_eq!(code, 0, "{output}");
    let started = events
        .iter()
        .find(|event| event["kind"] == "canonical-compilation-started")
        .unwrap();
    assert_eq!(started["whole_command_cache"], "refused");
    assert_eq!(
        started["whole_command_cache_refusal"],
        "unclosed_library_build_graph"
    );
    assert!(!events.iter().any(|event| matches!(
        event["kind"].as_str(),
        Some("canonical-whole-command-cache-hit" | "canonical-whole-command-cache-published")
    )));
}

/// Default and workspace selections earn the same library-only contract from
/// their complete graphs. Hits must return every selected root's real archive,
/// replay its diagnostics and retain an independent target without compiling.
#[test]
#[ignore = "requires real bubblewrap namespaces, native toolchain and RABS_CANONICAL_TEST_WRAPPER"]
fn canonical_whole_command_default_and_workspace_libraries_deliver_cached_outputs() {
    let (owner, mut profile) = native_fixture();
    let first = owner.path().join("source-a");
    let second = owner.path().join("source-b");
    let manifest = concat!(
        "[package]\nname='canonical_app'\nversion='0.1.0'\nedition='2021'\nautobins=false\n",
        "[workspace]\nmembers=['sibling']\nexclude=['optional-build','dev-macro']\nresolver='2'\n",
        "[dependencies]\ncanonical_dep='=1.0.0'\n",
        "optional_build={path='optional-build',optional=true}\n",
        "[dev-dependencies]\ndev_macro={path='dev-macro'}\n",
    );
    for source in [&first, &second] {
        write(source, "Cargo.toml", manifest);
        write(
            source,
            "src/lib.rs",
            "fn default_library_warning() {}\npub fn answer()->u32 { canonical_dep::answer() }\n",
        );
        write(
            source,
            "sibling/Cargo.toml",
            "[package]\nname='canonical_sibling'\nversion='0.1.0'\nedition='2021'\n",
        );
        write(
            source,
            "sibling/src/lib.rs",
            "fn workspace_library_warning() {}\npub fn sibling()->u32 { 7 }\n",
        );
        let lock = fs::read_to_string(source.join("Cargo.lock")).unwrap();
        write(
            source,
            "Cargo.lock",
            format!("{lock}\n[[package]]\nname='canonical_sibling'\nversion='0.1.0'\n"),
        );
    }
    profile["command"] = json!("build");
    profile["whole_command_cache"] = json!({
        "runtime_epoch": "native-wcc-default-workspace-v1",
        "max_output_bytes": 134_217_728,
        "max_entries": 8,
    });

    let mut selection_keys = BTreeSet::new();
    for (selection_index, selection) in [Value::Null, json!({"workspace":true})]
        .into_iter()
        .enumerate()
    {
        profile["selection"] = selection;
        let mut cold = None;
        for (run_index, source) in [&first, &second].into_iter().enumerate() {
            profile["source_root"] = json!(source);
            let number = 1120 + u32::try_from(2 * selection_index + run_index).unwrap();
            let (code, events, output) = run(owner.path(), number, &profile);
            assert_eq!(code, 0, "{output}");
            let started = events
                .iter()
                .find(|event| event["kind"] == "canonical-compilation-started")
                .unwrap();
            let hit = run_index == 1;
            assert_eq!(
                started["whole_command_cache"],
                if hit { "hit" } else { "miss" },
                "{events:?}"
            );
            assert_eq!(started["cargo_executed"], !hit);
            assert_eq!(started["private_target_state"], "disabled");
            assert_eq!(started["selected_roots"], selection_index + 1);
            let key = started["whole_command_action_key"]
                .as_str()
                .unwrap()
                .to_owned();
            let completed = events
                .iter()
                .filter(|event| event["kind"] == "canonical-build-completed")
                .collect::<Vec<_>>();
            assert_eq!(completed.len(), 1, "{events:?}");
            let target = PathBuf::from(completed[0]["target_directory"].as_str().unwrap());
            let mut archives = BTreeMap::new();
            let mut names = vec!["canonical_app", "canonical_dep", "canonical_leaf"];
            if selection_index == 1 {
                names.push("canonical_sibling");
            } else {
                assert!(
                    delivered_cargo_outputs(&target, &output, "canonical_sibling", "rlib")
                        .is_empty()
                );
            }
            for name in names {
                let files = delivered_cargo_outputs(&target, &output, name, "rlib");
                assert!(
                    !files.is_empty(),
                    "selected {name} was not delivered: {output}"
                );
                for file in files {
                    if hit {
                        assert_eq!(fs::metadata(&file).unwrap().nlink(), 1);
                    }
                    archives.insert(
                        file.strip_prefix(&target).unwrap().to_owned(),
                        fs::read(file).unwrap(),
                    );
                }
            }
            let stdout = output.split_once("\nstderr:\n").unwrap().0.to_owned();
            assert!(stdout.contains("default_library_warning"), "{output}");
            assert_eq!(
                stdout.contains("workspace_library_warning"),
                selection_index == 1
            );
            if let Some((cold_key, cold_target, cold_archives, cold_stdout)) = &cold {
                assert_eq!(cold_key, &key);
                assert_ne!(cold_target, &target);
                assert_eq!(cold_archives, &archives);
                assert_eq!(cold_stdout, &stdout);
                assert!(decisions(&events, "execute").is_empty());
                assert!(decisions(&events, "hit").is_empty());
                assert!(events.iter().any(|event| {
                    event["kind"] == "canonical-whole-command-cache-hit"
                        && event["action_key"] == key
                }));
            } else {
                assert!(selection_keys.insert(key.clone()));
                assert!(
                    events.iter().any(|event| {
                        event["kind"] == "canonical-whole-command-cache-published"
                            && event["action_key"] == key
                    }),
                    "{events:?}"
                );
                cold = Some((key, target, archives, stdout));
            }
        }
    }

    // A newly selected binary changes the graph boundary, not just the key.
    // The same workspace request must execute and deliver it without publishing.
    write(
        &second,
        "Cargo.toml",
        manifest.replace("autobins=false", "autobins=true"),
    );
    let (code, events, output) = run(owner.path(), 1124, &profile);
    assert_eq!(code, 0, "{output}");
    let started = events
        .iter()
        .find(|event| event["kind"] == "canonical-compilation-started")
        .unwrap();
    assert_eq!(started["whole_command_cache"], "refused");
    assert_eq!(
        started["whole_command_cache_refusal"],
        "unclosed_library_build_graph"
    );
    assert!(!events.iter().any(|event| matches!(
        event["kind"].as_str(),
        Some("canonical-whole-command-cache-hit" | "canonical-whole-command-cache-published")
    )));
}
