//! Request binding and real Cargo regressions for the selected source adapter.

#[test]
fn selected_local_inheritance_skips_retained_excluding_ancestors() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    fs::create_dir_all(root.join("app/src")).unwrap();
    fs::create_dir_all(root.join("middle/helper/src")).unwrap();
    fs::write(root.join("Cargo.toml"),
        "[workspace]\nmembers=['app','middle/helper']\nresolver='2'\n[workspace.package]\nversion='0.7.0'\n").unwrap();
    fs::write(
        root.join("middle/Cargo.toml"),
        "[workspace]\nexclude=['helper']\n",
    )
    .unwrap();
    fs::write(root.join("app/Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhelper={path='../middle/helper'}\n").unwrap();
    fs::write(
        root.join("middle/helper/Cargo.toml"),
        "[package]\nname='helper'\nversion.workspace=true\nedition='2021'\n",
    )
    .unwrap();
    fs::write(root.join("app/src/lib.rs"), "").unwrap();
    fs::write(root.join("middle/helper/src/lib.rs"), "").unwrap();
    fs::write(root.join("Cargo.lock"),
        "version=4\n[[package]]\nname='app'\nversion='0.1.0'\n[[package]]\nname='helper'\nversion='0.7.0'\n").unwrap();
    let image = capture(root);
    let control = PreparationControl::uncontrolled();
    let controls =
        graph::ControlInputs::discover_controlled(&image, "Cargo.toml", None, false, &control)
            .unwrap();
    assert!(controls.manifests.contains("Cargo.toml"));
    assert!(controls.manifests.contains("middle/helper/Cargo.toml"));
    assert!(!controls.manifests.contains("middle/Cargo.toml"));
    let app = unit(root, "app", "app", &[1]);
    let mut helper = unit(root, "helper", "middle/helper", &[]);
    helper["pkg_id"] = json!(format!(
        "path+file://{}/middle/helper#helper@0.7.0",
        root.display(),
    ));
    let graph = json!({"version":1,"units":[app.clone(),helper.clone()],"roots":[0,1]});
    let metadata = json!({
        "version":1,"workspace_root":root,
        "packages":[
            {"id":app["pkg_id"],"name":"app","version":"0.1.0","source":null,
                "manifest_path":root.join("app/Cargo.toml"),"targets":[app["target"]]},
            {"id":helper["pkg_id"],"name":"helper","version":"0.7.0","source":null,
                "manifest_path":root.join("middle/helper/Cargo.toml"),"targets":[helper["target"]]},
        ],
        "workspace_members":[app["pkg_id"],helper["pkg_id"]],
        "workspace_default_members":[app["pkg_id"],helper["pkg_id"]],"resolve":null,
    });
    let selection = SelectedCommand {
        manifest: "Cargo.toml".into(),
        command: CompilationCommand::Check,
        selection: CompilationSelection::default(),
        environment: Vec::new(),
        jobs: None,
    };
    validate_selected_graph(
        &image,
        root,
        &selection,
        &metadata,
        &graph,
        SelectedSources::Local,
        &control,
    )
    .unwrap();
}

use super::super::{CargoSource, RegistryCache};
use super::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use rabs_sandbox::snapshot_capture::capture_sealed_source;
use rabs_sandbox::source_transfer::MAX_SOURCE_BYTES;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

const DEPENDENCY: &str = "rabs-selection-missing";
const NAMESPACE: &str = "index.crates.io-1949cf8c6b5b557f";
const DEPENDENCY_MANIFEST: &str =
    "[package]\nname='rabs-selection-missing'\nversion='1.0.0'\nedition='2021'\n";
const DEPENDENCY_LIB: &str = "pub fn answer() -> u32 { 42 }\n";

fn request(command: &str, extra: &[&str]) -> Value {
    let mut args = vec![command.to_owned()];
    let separator = extra
        .iter()
        .position(|value| *value == "--")
        .unwrap_or(extra.len());
    args.extend(extra[..separator].iter().map(|value| (*value).to_owned()));
    args.extend([
        "--locked".into(),
        "--offline".into(),
        "--manifest-path".into(),
        "/__rabs/workspace/Cargo.toml".into(),
        "--target-dir".into(),
        "/__rabs/out/cargo".into(),
        "--message-format=json".into(),
    ]);
    args.extend(extra[separator..].iter().map(|value| (*value).to_owned()));
    let (program, environment) = if command == "clippy" {
        (
            "/__rabs/toolchain/bin/cargo-clippy",
            json!({
                "CARGO":"/__rabs/toolchain/bin/cargo",
                "RUSTC":"/__rabs/toolchain/bin/rustc",
            }),
        )
    } else if command == "doc" {
        (
            "/__rabs/toolchain/bin/cargo",
            json!({
                "RUSTDOC":"/__rabs/toolchain/bin/rustdoc",
                "RUSTC":"/__rabs/toolchain/bin/rustc",
            }),
        )
    } else {
        ("/__rabs/toolchain/bin/cargo", json!({}))
    };
    json!({
        "program":program,
        "args":args,
        "command_context":{"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace","env":environment},
    })
}

fn source(approved: &Path, selected: bool) -> Value {
    let mut source = json!({"manifest":"Cargo.toml","cargo_home_source":approved});
    if selected {
        source["selection"] = json!(VERSION);
    }
    source
}

#[cfg(target_os = "linux")]
fn native_profile(command: &str, selection: Value) -> Value {
    json!({
        "version":"canonical-compile-local-v1", "source_root":"/source",
        "toolchain_root":"/toolchain", "state_root":"/state", "operation_root":"/operations",
        "wrapper":"/bin/rabs-wrap", "source_selection":VERSION, "command":command,
        "selection":selection, "jobs":2, "env":{"APP_INPUT":"literal\nvalue"},
    })
}

#[cfg(target_os = "linux")]
fn native_specification(profile: Value) -> Value {
    crate::coord::canonical_local::source_specification_for_test(profile).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_nextest_plans_only_its_cargo_build_selection() {
    let input = native_specification(native_profile(
        "nextest",
        json!({
            "workspace":true, "features":["feature-a"], "profile":"release",
            "runner_profile":"ci", "filtersets":["package(core)"],
            "test_threads":1, "partition":"hash:2/5", "run_ignored":"only", "retries":2,
            "test_filter":"roundtrip", "test_args":["--exact"],
        }),
    ));
    let selected =
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::CanonicalLocal).unwrap();
    assert_eq!(selected.command, CompilationCommand::Nextest);
    assert_eq!(selected.selection.partition.as_deref(), Some("hash:2/5"));
    assert_eq!(
        selected.graph_arguments(&Value::Null, None).unwrap(),
        [
            "test",
            "--workspace",
            "--no-run",
            "--features",
            "feature-a",
            "--profile",
            "release",
            "--jobs",
            "2",
        ]
    );
    assert!(selected.graph_tail_arguments().unwrap().is_empty());
    assert_eq!(selected.selection.run_ignored.as_deref(), Some("only"));
    assert_eq!(selected.selection.retries, Some(2));
    assert!(
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );

    for (field, value) in [
        ("program", json!("/__rabs/toolchain/bin/cargo")),
        ("args", json!(["nextest", "list"])),
    ] {
        let mut changed = input.clone();
        changed[field] = value;
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err()
        );
    }
    for (old, new) in [
        ("--build-jobs", "--jobs"),
        ("--locked", "--message-format=json"),
    ] {
        let mut changed = input.clone();
        let arguments = changed["args"].as_array_mut().unwrap();
        let at = arguments
            .iter()
            .position(|argument| argument == old)
            .unwrap();
        arguments[at] = json!(new);
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err()
        );
    }
    let mut changed = input.clone();
    changed["command_context"]["env"]["CARGO"] = json!("cargo");
    assert!(
        SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn selected_worker_nextest_reuses_shared_build_selection_and_requires_exact_contract() {
    use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};

    let contract = NextestTree::new(
        "Cargo.toml".into(),
        CompilationSelection {
            workspace: true,
            features: vec!["feature-a".into()],
            profile: Some("release".into()),
            runner_profile: Some("ci".into()),
            test_threads: Some(1),
            partition: Some("slice:3/5".into()),
            retries: Some(0),
            run_ignored: Some("all".into()),
            filtersets: vec!["package(core)".into()],
            test_filter: Some("roundtrip".into()),
            test_args: vec!["--exact".into()],
            ..Default::default()
        },
        2,
    )
    .unwrap();
    let input = json!({
        "program":PROGRAM,"args":contract.arguments().unwrap(),"jobserver_grant":2,
        "command_context":{"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace",
            "env":{"CARGO":"/__rabs/toolchain/bin/cargo","RUSTC":"/__rabs/toolchain/bin/rustc","CARGO_INCREMENTAL":"0"}},
        "artifacts":{"unit":"cargo","tree":"tree-files-v1","files":[],"cargo":contract},
    });
    let selected =
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest).unwrap();
    assert_eq!(selected.command, CompilationCommand::Nextest);
    assert_eq!(selected.selection.partition.as_deref(), Some("slice:3/5"));
    assert_eq!(selected.selection.retries, Some(0));
    assert_eq!(selected.selection.run_ignored.as_deref(), Some("all"));
    assert_eq!(
        selected.graph_arguments(&Value::Null, None).unwrap(),
        [
            "test",
            "--workspace",
            "--no-run",
            "--features",
            "feature-a",
            "--profile",
            "release",
            "--jobs",
            "2",
        ]
    );
    assert!(selected.graph_tail_arguments().unwrap().is_empty());
    for contract in [
        json!("cargo-test-json-v1"),
        json!({"version":"nextest-tree-v2"}),
        Value::Null,
    ] {
        let mut changed = input.clone();
        changed["artifacts"]["cargo"] = contract;
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err()
        );
    }
    for (field, value) in [
        ("test_threads", json!(2)),
        ("retries", json!(1)),
        ("run_ignored", json!("only")),
        ("partition", json!("slice:4/5")),
        ("partition", Value::Null),
    ] {
        let mut changed = input.clone();
        changed["artifacts"]["cargo"]["selection"][field] = value;
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "{field}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn selected_nextest_partition_is_validated_before_graph_preparation() {
    let input = native_specification(native_profile(
        "nextest",
        json!({"test_threads":1, "partition":"hash:1/2"}),
    ));
    for extra in [
        vec!["--partition", "hash:2/2"],
        vec!["--partition=slice:1/2"],
    ] {
        let mut changed = input.clone();
        changed["args"]
            .as_array_mut()
            .unwrap()
            .extend(extra.into_iter().map(|argument| json!(argument)));
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err()
        );
    }
    for partition in ["hash:0/2", "hash:3/2", "slice:1/0", "count:1/2/3"] {
        let mut changed = input.clone();
        let args = changed["args"].as_array_mut().unwrap();
        let at = args
            .iter()
            .position(|argument| argument == "--partition")
            .unwrap();
        args[at + 1] = json!(partition);
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err(),
            "{partition}"
        );
    }
    let mut ordinary = request("test", &[]);
    ordinary["args"]
        .as_array_mut()
        .unwrap()
        .extend([json!("--partition"), json!("hash:1/2")]);
    assert!(
        SelectedCommand::parse(&ordinary, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn selected_nextest_requires_captured_runner_but_uses_cargo_for_graphs() {
    use std::os::unix::fs::PermissionsExt;
    let input = native_specification(native_profile("nextest", json!({})));
    let selected =
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::CanonicalLocal).unwrap();
    let tools = tempfile::tempdir().unwrap();
    let cargo = tools.path().join("cargo");
    assert!(selected.graph_program(&cargo).is_err());
    let runner = tools.path().join("cargo-nextest");
    fs::write(&runner, "captured runner").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(selected.graph_program(&cargo).is_err());
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(selected.graph_program(&cargo).unwrap(), cargo);
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_commands_map_driver_controls_without_widening_public_requests() {
    for command in ["check", "build", "test", "clippy", "doc", "run", "bench"] {
        let selection = if command == "run" {
            json!({"bin":["app"], "run_args":["--unit-graph", "--jobs=100"]})
        } else if command == "clippy" {
            json!({"no_deps":true, "lint_args":["-D", "warnings", "-Aclippy::needless_return"]})
        } else if command == "doc" {
            json!({"no_deps":true, "document_private_items":true})
        } else {
            json!({})
        };
        let input = native_specification(native_profile(command, selection));
        let original = input.clone();
        let selected =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::CanonicalLocal)
                .unwrap();
        let arguments = selected.graph_arguments(&Value::Null, None).unwrap();
        assert_eq!(
            arguments[0],
            if command == "run" { "build" } else { command }
        );
        assert_eq!(&arguments[arguments.len() - 2..], ["--jobs", "2"]);
        assert!(!arguments.iter().any(|argument| argument == "--unit-graph"));
        let mut process = match input["program"].as_str() {
            Some("/__rabs/toolchain/bin/cargo-clippy") if command == "clippy" => {
                Command::new("/captured/toolchain/bin/cargo-clippy")
            }
            Some("/__rabs/toolchain/bin/cargo") if command != "clippy" => {
                Command::new("/captured/toolchain/bin/cargo")
            }
            other => panic!("unexpected captured program for {command}: {other:?}"),
        };
        selected.configure(
            &mut process,
            Path::new("/captured/toolchain/bin/rustc"),
            Path::new("/private/planning"),
        );
        let mut expected = BTreeMap::from([
            ("APP_INPUT".to_owned(), "literal\nvalue".to_owned()),
            ("CARGO_INCREMENTAL".into(), "0".into()),
            ("CARGO_TARGET_DIR".into(), "/private/planning/target".into()),
            ("RUSTC".into(), "/captured/toolchain/bin/rustc".into()),
        ]);
        if matches!(command, "test" | "doc") {
            expected.insert("RUSTDOC".into(), "/captured/toolchain/bin/rustdoc".into());
        }
        if command == "clippy" {
            expected.insert("CARGO".into(), "/captured/toolchain/bin/cargo".into());
            assert_eq!(
                selected.graph_tail_arguments().unwrap(),
                ["--", "-D", "warnings", "-Aclippy::needless_return"]
            );
        }
        let actual = process
            .get_envs()
            .map(|(name, value)| {
                (
                    name.to_str().unwrap().to_owned(),
                    value.unwrap().to_str().unwrap().to_owned(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(actual, expected);
        assert_eq!(
            input, original,
            "planning must not rewrite retained execution intent"
        );
        super::super::super::SourcePreparation::parse(
            Path::new("/not-opened-native-source"),
            &input,
            PreparationContext::CanonicalLocal,
        )
        .unwrap();
        assert!(
            super::super::super::SourcePreparation::parse(
                Path::new("/not-opened-native-source"),
                &input,
                PreparationContext::RemoteRequest,
            )
            .is_err()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_commands_refuse_mutated_controls_and_unbounded_jobs() {
    let input = native_specification(native_profile("check", json!({})));
    for (name, value) in [
        ("RUSTC", "/host/rustc"),
        ("RUSTDOC", "/__rabs/toolchain/bin/rustdoc"),
        ("CARGO_TARGET_DIR", "/outside/target"),
        ("CARGO_INCREMENTAL", "1"),
        ("CARGO", "/__rabs/toolchain/bin/cargo"),
        ("RUSTC_WRAPPER", "/host/wrapper"),
        ("CARGO_BUILD_JOBS", "3"),
        ("GIT_CONFIG_COUNT", "1"),
        ("HOME", "/host/home"),
    ] {
        let mut changed = input.clone();
        changed["command_context"]["env"][name] = json!(value);
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal,)
                .is_err(),
            "{name}"
        );
    }
    for name in ["RUSTC", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL"] {
        let mut changed = input.clone();
        changed["command_context"]["env"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal,)
                .is_err(),
            "missing {name}"
        );
    }
    let mut missing_rustdoc = native_specification(native_profile("test", json!({"doc":true})));
    missing_rustdoc["command_context"]["env"]
        .as_object_mut()
        .unwrap()
        .remove("RUSTDOC");
    assert!(
        SelectedCommand::parse(
            &missing_rustdoc,
            "Cargo.toml",
            PreparationContext::CanonicalLocal,
        )
        .is_err()
    );
    for value in ["0", "4097", "-1", "2.5", "02", "all"] {
        let mut changed = input.clone();
        *changed["args"].as_array_mut().unwrap().last_mut().unwrap() = json!(value);
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal,)
                .is_err(),
            "jobs {value}"
        );
    }
    for extra in [
        vec!["--jobs", "2"],
        vec!["--target-dir", "/__rabs/out/cargo"],
    ] {
        let mut changed = input.clone();
        changed["args"]
            .as_array_mut()
            .unwrap()
            .extend(extra.into_iter().map(|arg| json!(arg)));
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal,)
                .is_err()
        );
    }
    let mut missing_jobs = input;
    let arguments = missing_jobs["args"].as_array_mut().unwrap();
    arguments.truncate(arguments.len() - 2);
    assert!(
        SelectedCommand::parse(
            &missing_jobs,
            "Cargo.toml",
            PreparationContext::CanonicalLocal,
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn selected_native_clippy_refuses_changed_compiler_controls_and_lint_injection() {
    let input = native_specification(native_profile(
        "clippy",
        json!({"no_deps":true, "lint_args":["-D", "warnings"]}),
    ));
    SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::CanonicalLocal).unwrap();
    for name in ["CARGO", "RUSTC", "CARGO_INCREMENTAL", "CARGO_TARGET_DIR"] {
        let mut missing = input.clone();
        missing["command_context"]["env"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        assert!(
            SelectedCommand::parse(&missing, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err(),
            "missing {name}"
        );
        let mut changed = input.clone();
        changed["command_context"]["env"][name] = json!("/host/replacement");
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err(),
            "changed {name}"
        );
    }
    for name in [
        "CLIPPY_ARGS",
        "RUSTC_WRAPPER",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTDOC",
    ] {
        let mut changed = input.clone();
        changed["command_context"]["env"][name] = json!("/host/replacement");
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err(),
            "extra {name}"
        );
    }
    let mut wrong_program = input.clone();
    wrong_program["program"] = json!("/__rabs/toolchain/bin/cargo");
    assert!(
        SelectedCommand::parse(
            &wrong_program,
            "Cargo.toml",
            PreparationContext::CanonicalLocal
        )
        .is_err()
    );
    for tail in [
        vec!["--emit=metadata"],
        vec!["--sysroot", "/outside"],
        vec!["-Dwarnings__CLIPPY_HACKERY__--print"],
        vec!["@response"],
    ] {
        let mut changed = input.clone();
        let arguments = changed["args"].as_array_mut().unwrap();
        let separator = arguments.iter().position(|value| value == "--").unwrap();
        arguments.truncate(separator + 1);
        arguments.extend(tail.into_iter().map(|value| json!(value)));
        assert!(
            SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::CanonicalLocal)
                .is_err()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_native_source_specification_prepares_and_replays_selected_commands() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_native_source_specification_prepares_and_replays_selected_commands",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let workspace = fixture.path().join("workspace");
    let seed = fixture.path().join("seed");
    let tools = fixture.path().join("tools");
    for directory in [
        workspace.join("app/src"),
        workspace.join("other/src"),
        workspace.join("host-helper/src"),
        seed.join("home"),
        seed.join("cargo-home"),
        tools.clone(),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    fs::write(workspace.join("Cargo.toml"),
        "[workspace]\nmembers=['app','other','host-helper']\ndefault-members=['app']\nresolver='2'\n").unwrap();
    fs::write(
        workspace.join("app/Cargo.toml"),
        "[package]\nname='selected-native'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n\
         [build-dependencies]\nhost-helper={path='../host-helper'}\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/src/lib.rs"),
        "/// ```\n/// assert_eq!(selected_native::ready(), 42);\n/// ```\n\
         pub fn ready() -> u32 { env!(\"HOST_ANSWER\").parse().unwrap() }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/src/main.rs"),
        "fn main() { println!(\"{}\", selected_native::ready()); }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/build.rs"),
        "fn main() { println!(\"cargo:rustc-env=HOST_ANSWER={}\", host_helper::answer()); }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("host-helper/Cargo.toml"),
        "[package]\nname='host-helper'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        workspace.join("host-helper/src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("other/Cargo.toml"),
        "[package]\nname='unselected-native'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-missing='=1.0.0'\n",
    )
    .unwrap();
    fs::write(
        workspace.join("other/src/lib.rs"),
        "pub fn answer() -> u32 { rabs_selection_missing::answer() }\n",
    )
    .unwrap();
    let approved = seed.join("cargo-home");
    seed_index(&approved, &archive());
    cargo_output(
        &cargo,
        toolchain,
        &workspace,
        &seed,
        &["generate-lockfile", "--offline"],
    )
    .unwrap();
    assert!(!approved.join("registry/cache").exists());
    let control = PreparationControl::uncontrolled();
    for command in ["check", "build", "test"] {
        let mut selection = json!({"packages":["selected-native"]});
        let mut baseline = vec![
            command,
            "--locked",
            "--offline",
            "--package",
            "selected-native",
        ];
        if command == "test" {
            selection["doc"] = json!(true);
            baseline.push("--doc");
        }
        cargo_output(&cargo, toolchain, &workspace, &seed, &baseline).unwrap();
        let mut profile = native_profile(command, selection);
        profile["source_root"] = json!(workspace);
        profile["toolchain_root"] = json!(toolchain);
        profile["cargo_home_source"] = json!(approved);
        let specification = native_specification(profile.clone());
        let original = specification.clone();
        let inputs = super::super::super::SourcePreparation::parse(
            &workspace,
            &specification,
            PreparationContext::CanonicalLocal,
        )
        .unwrap();
        assert!(inputs.requires_selected_toolchain());
        let upload = inputs
            .capture_controlled(Some(toolchain), &control)
            .unwrap();
        assert_eq!(specification, original);
        assert!(
            upload
                .manifest
                .files()
                .iter()
                .all(|file| !file.path.ends_with(".crate"))
        );
        for member in [
            "Cargo.lock",
            "app/build.rs",
            "host-helper/src/lib.rs",
            "other/src/lib.rs",
        ] {
            assert_eq!(
                upload.image.file_bytes("workspace", member).unwrap(),
                fs::read(workspace.join(member)).unwrap()
            );
        }

        // Exercise the exact native argv and mapped compiler controls with
        // delivered bytes, an empty target and only the projected Cargo home.
        // This proves native preparation/replay, not a compiler-cache hit.
        let delivered = fixture.path().join(format!("delivered-native-{command}"));
        upload.image.materialize_into(&delivered).unwrap();
        let replay = fixture.path().join(format!("replay-native-{command}"));
        fs::create_dir_all(replay.join("home")).unwrap();
        let replay_workspace = delivered.join("workspace");
        let mut process = super::super::planning_command(
            &cargo,
            &toolchain.join("bin/rustc"),
            &replay_workspace,
            "Cargo.toml",
            &replay,
            Some(toolchain),
        )
        .unwrap();
        let selected = SelectedCommand::parse(
            &specification,
            "Cargo.toml",
            PreparationContext::CanonicalLocal,
        )
        .unwrap();
        selected.configure(&mut process, &toolchain.join("bin/rustc"), &replay);
        process
            .args(
                specification["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|argument| {
                        let argument = argument.as_str().unwrap();
                        if argument == "/__rabs/workspace/Cargo.toml" {
                            replay_workspace
                                .join("Cargo.toml")
                                .to_str()
                                .unwrap()
                                .to_owned()
                        } else {
                            argument.to_owned()
                        }
                    }),
            )
            .env("CARGO_HOME", replay_workspace.join("rabs-cargo-home"));
        super::super::bounded_command(
            process,
            &replay,
            std::time::Duration::from_secs(30),
            OUTPUT_LIMIT,
        )
        .unwrap();
        if command == "build" {
            let stock = Command::new(seed.join("target/debug/selected-native"))
                .output()
                .unwrap();
            let prepared = Command::new(replay.join("target/debug/selected-native"))
                .output()
                .unwrap();
            assert!(stock.status.success() && prepared.status.success());
            assert_eq!(prepared.stdout, b"42\n");
            assert_eq!(prepared.stdout, stock.stdout);
            assert_eq!(prepared.stderr, stock.stderr);
        }
        if command == "check" {
            profile.as_object_mut().unwrap().remove("source_selection");
            let complete = native_specification(profile.clone());
            let inputs = super::super::super::SourcePreparation::parse(
                &workspace,
                &complete,
                PreparationContext::CanonicalLocal,
            )
            .unwrap();
            assert!(
                inputs
                    .capture_controlled(Some(toolchain), &control)
                    .unwrap_err()
                    .to_string()
                    .contains("checksum-matching locked registry archive")
            );
            profile["source_selection"] = json!(VERSION);
            for selection in [
                json!({"packages":["selected-native"],"all_features":true}),
                json!({"packages":["unselected-native"]}),
            ] {
                profile["selection"] = selection;
                let required = native_specification(profile.clone());
                let inputs = super::super::super::SourcePreparation::parse(
                    &workspace,
                    &required,
                    PreparationContext::CanonicalLocal,
                )
                .unwrap();
                assert!(
                    inputs
                        .capture_controlled(Some(toolchain), &control)
                        .is_err()
                );
            }
        }
    }
    assert!(!approved.join("registry/cache").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_native_clippy_prepares_selected_graph_without_running_project_code() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_native_clippy_prepares_selected_graph_without_running_project_code",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let workspace = fixture.path().join("workspace");
    let seed = fixture.path().join("seed");
    let tools = fixture.path().join("tools");
    for path in [
        workspace.join("app/src"),
        workspace.join("host-helper/src"),
        workspace.join("other/src"),
        seed.join("home"),
        seed.join("cargo-home"),
        tools.clone(),
    ] {
        fs::create_dir_all(path).unwrap();
    }
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    for name in ["cargo-clippy", "clippy-driver"] {
        assert!(
            fs::symlink_metadata(toolchain.join("bin").join(name))
                .unwrap()
                .is_file()
        );
    }
    fs::write(workspace.join("Cargo.toml"),
        "[workspace]\nmembers=['app','host-helper','other']\ndefault-members=['app']\nresolver='2'\n").unwrap();
    fs::write(
        workspace.join("app/Cargo.toml"),
        "[package]\nname='selected-native-clippy'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n\
         [build-dependencies]\nhost-helper={path='../host-helper'}\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/src/lib.rs"),
        "compile_error!(\"source planning must not lint or compile project code\");\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/build.rs"),
        "compile_error!(\"source planning must not compile build scripts\");\n\
         fn main() { panic!(\"source planning must not execute build scripts\"); }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("host-helper/Cargo.toml"),
        "[package]\nname='host-helper'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        workspace.join("host-helper/src/lib.rs"),
        "compile_error!(\"source planning must not compile host dependencies\");\n",
    )
    .unwrap();
    fs::write(
        workspace.join("other/Cargo.toml"),
        "[package]\nname='unselected-native-clippy'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-missing='=1.0.0'\n",
    )
    .unwrap();
    fs::write(workspace.join("other/src/lib.rs"), "pub fn unused() {}\n").unwrap();
    let approved = seed.join("cargo-home");
    seed_index(&approved, &archive());
    cargo_output(
        &cargo,
        toolchain,
        &workspace,
        &seed,
        &["generate-lockfile", "--offline"],
    )
    .unwrap();
    assert!(!approved.join("registry/cache").exists());

    let mut profile = native_profile(
        "clippy",
        json!({
            "packages":["selected-native-clippy"], "all_targets":true, "no_deps":true,
            "lint_args":["-D", "warnings", "-Aclippy::needless_return"],
        }),
    );
    profile["source_root"] = json!(workspace);
    profile["toolchain_root"] = json!(toolchain);
    profile["cargo_home_source"] = json!(approved);
    let specification = native_specification(profile.clone());
    let original = specification.clone();
    assert_eq!(
        specification["program"],
        "/__rabs/toolchain/bin/cargo-clippy"
    );
    let control = PreparationControl::uncontrolled();
    let inputs = super::super::super::SourcePreparation::parse(
        &workspace,
        &specification,
        PreparationContext::CanonicalLocal,
    )
    .unwrap();
    assert!(inputs.requires_selected_toolchain());
    let upload = inputs
        .capture_controlled(Some(toolchain), &control)
        .unwrap();
    assert_eq!(specification, original);
    assert!(
        upload
            .manifest
            .files()
            .iter()
            .all(|file| !file.path.ends_with(".crate"))
    );
    for member in [
        "Cargo.lock",
        "app/src/lib.rs",
        "app/build.rs",
        "host-helper/src/lib.rs",
        "other/src/lib.rs",
    ] {
        assert_eq!(
            upload.image.file_bytes("workspace", member).unwrap(),
            fs::read(workspace.join(member)).unwrap()
        );
    }
    assert!(!workspace.join("target").exists());
    assert!(!approved.join("registry/cache").exists());

    for selection in [
        json!({"packages":["selected-native-clippy"], "all_features":true, "no_deps":true}),
        json!({"packages":["unselected-native-clippy"], "no_deps":true}),
    ] {
        profile["selection"] = selection;
        let required = native_specification(profile.clone());
        let inputs = super::super::super::SourcePreparation::parse(
            &workspace,
            &required,
            PreparationContext::CanonicalLocal,
        )
        .unwrap();
        assert!(
            inputs
                .capture_controlled(Some(toolchain), &control)
                .is_err()
        );
    }
    assert!(!workspace.join("target").exists());
}

#[test]
fn selected_command_binds_build_check_features_profiles_and_target_to_actual_argv() {
    for command in ["build", "check"] {
        let mut input = request(
            command,
            &[
                "--workspace",
                "--exclude=other",
                "-p",
                "app",
                "-F",
                "one,two",
                "--no-default-features",
                "--all-targets",
                "--target=x86_64-unknown-linux-gnu",
                "--profile=ci",
                "--color=never",
                "-vv",
            ],
        );
        input["command_context"]["env"] =
            json!({"PROJECT_SETTING":"literal value","CARGO_INCREMENTAL":"0"});
        let selected =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .unwrap();
        assert_eq!(
            selected.graph_arguments(&Value::Null, None).unwrap(),
            [
                command,
                "--workspace",
                "--no-default-features",
                "--all-targets",
                "--package",
                "app",
                "--exclude",
                "other",
                "--features",
                "one,two",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--profile",
                "ci",
            ]
        );
        let mut process = Command::new("/unused");
        selected.configure(
            &mut process,
            Path::new("/captured/toolchain/bin/rustc"),
            Path::new("/private/planning"),
        );
        let environment = process
            .get_envs()
            .map(|(name, value)| {
                (
                    name.to_str().unwrap().to_owned(),
                    value.unwrap().to_str().unwrap().to_owned(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            environment,
            BTreeMap::from([
                ("CARGO_INCREMENTAL".into(), "0".into()),
                ("PROJECT_SETTING".into(), "literal value".into()),
            ])
        );
    }
}

#[test]
fn selected_clippy_preserves_selection_lints_and_captured_planning_tools() {
    let mut input = request(
        "clippy",
        &[
            "--workspace",
            "--exclude=other",
            "--package=app",
            "--features=one,two",
            "--no-default-features",
            "--all-targets",
            "--target=x86_64-unknown-linux-gnu",
            "--profile=ci",
            "--no-deps",
            "--",
            "-D",
            "warnings",
            "-Aclippy::needless_return",
            "--force-warn=dead_code",
            "--cap-lints",
            "warn",
        ],
    );
    input["command_context"]["env"]["PROJECT_SETTING"] = json!("literal value");
    input["command_context"]["env"]["CARGO_INCREMENTAL"] = json!("0");
    let original = input.clone();
    let selected =
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest).unwrap();
    assert_eq!(selected.command, CompilationCommand::Clippy);
    assert!(selected.run_package().is_none());
    assert_eq!(
        selected.graph_arguments(&Value::Null, None).unwrap(),
        [
            "clippy",
            "--workspace",
            "--no-default-features",
            "--all-targets",
            "--no-deps",
            "--package",
            "app",
            "--exclude",
            "other",
            "--features",
            "one,two",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--profile",
            "ci",
        ]
    );
    assert_eq!(
        selected.graph_tail_arguments().unwrap(),
        [
            "--",
            "-D",
            "warnings",
            "-Aclippy::needless_return",
            "--force-warn=dead_code",
            "--cap-lints",
            "warn",
        ]
    );
    let mut process = Command::new("/captured/toolchain/bin/cargo-clippy");
    selected.configure(
        &mut process,
        Path::new("/captured/toolchain/bin/rustc"),
        Path::new("/private/planning"),
    );
    let environment = process
        .get_envs()
        .map(|(name, value)| (name.to_str().unwrap(), value.unwrap().to_str().unwrap()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        environment,
        BTreeMap::from([
            ("CARGO", "/captured/toolchain/bin/cargo"),
            ("CARGO_INCREMENTAL", "0"),
            ("PROJECT_SETTING", "literal value"),
            ("RUSTC", "/captured/toolchain/bin/rustc"),
        ])
    );
    assert_eq!(input, original);
    assert!(
        SelectedCommand::parse(
            &request("clippy", &[]),
            "Cargo.toml",
            PreparationContext::RemoteRequest,
        )
        .unwrap()
        .graph_tail_arguments()
        .unwrap()
        .is_empty()
    );
}

#[test]
fn selected_documentation_binds_both_compilers_and_preserves_doc_options() {
    let input = request(
        "doc",
        &[
            "--package=app",
            "--lib",
            "--example=sample",
            "--no-deps",
            "--document-private-items",
            "--target=x86_64-unknown-linux-gnu",
            "--profile=release",
        ],
    );
    let selected =
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest).unwrap();
    assert_eq!(selected.command, CompilationCommand::Doc);
    assert_eq!(
        selected.graph_arguments(&Value::Null, None).unwrap(),
        [
            "doc",
            "--lib",
            "--no-deps",
            "--document-private-items",
            "--package",
            "app",
            "--example",
            "sample",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--profile",
            "release",
        ]
    );
    assert!(selected.graph_tail_arguments().unwrap().is_empty());
    let mut process = Command::new("/captured/toolchain/bin/cargo");
    selected.configure(
        &mut process,
        Path::new("/captured/toolchain/bin/rustc"),
        Path::new("/private/planning"),
    );
    let environment = process
        .get_envs()
        .map(|(name, value)| (name.to_str().unwrap(), value.unwrap().to_str().unwrap()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(environment["RUSTC"], "/captured/toolchain/bin/rustc");
    assert_eq!(environment["RUSTDOC"], "/captured/toolchain/bin/rustdoc");
    for name in ["RUSTDOC", "RUSTC"] {
        for value in [Value::Null, json!("/host/compiler"), json!("rustdoc")] {
            let mut invalid = input.clone();
            invalid["command_context"]["env"][name] = value;
            assert!(
                SelectedCommand::parse(&invalid, "Cargo.toml", PreparationContext::RemoteRequest)
                    .is_err(),
                "{name}"
            );
        }
        let mut missing = input.clone();
        missing["command_context"]["env"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        assert!(
            SelectedCommand::parse(&missing, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "missing {name}"
        );
    }
    for extra in [
        vec!["--open"],
        vec!["--output-format=json"],
        vec!["--config=other"],
        vec!["--tests"],
        vec!["--test=integration"],
        vec!["--benches"],
        vec!["--bench=timing"],
        vec!["--all-targets"],
        vec!["--doc"],
        vec!["--no-run"],
        vec!["--no-fail-fast"],
        vec!["--", "--document-hidden-items"],
    ] {
        assert!(
            SelectedCommand::parse(
                &request("doc", &extra),
                "Cargo.toml",
                PreparationContext::RemoteRequest
            )
            .is_err(),
            "{extra:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn selected_documentation_requires_ordinary_executable_captured_rustdoc() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let fixture = tempfile::tempdir().unwrap();
    let selected = SelectedCommand::parse(
        &request("doc", &[]),
        "Cargo.toml",
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    for kind in ["missing", "directory", "nonexecutable", "symlink", "valid"] {
        let bin = fixture.path().join(kind).join("bin");
        fs::create_dir_all(&bin).unwrap();
        let path = bin.join("rustdoc");
        match kind {
            "missing" => {}
            "directory" => fs::create_dir(path).unwrap(),
            "symlink" => {
                let target = bin.join("other");
                fs::write(&target, "captured tool").unwrap();
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
                symlink(target, path).unwrap();
            }
            _ => {
                fs::write(&path, "captured tool").unwrap();
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(if kind == "valid" { 0o755 } else { 0o644 }),
                )
                .unwrap();
            }
        }
        let result = selected.graph_program(&bin.join("cargo"));
        if kind == "valid" {
            assert_eq!(result.unwrap(), bin.join("cargo"));
        } else {
            assert!(result.is_err(), "{kind}");
        }
    }
}

#[test]
fn selected_clippy_requires_exact_canonical_program_and_compiler_bindings() {
    let native_error = SelectedCommand::parse(
        &request("clippy", &[]),
        "Cargo.toml",
        PreparationContext::CanonicalLocal,
    )
    .unwrap_err();
    assert_eq!(
        native_error.to_string(),
        "selected native Cargo preparation requires the driver's exact compiler controls"
    );
    for program in [
        "/__rabs/toolchain/bin/cargo",
        "/host/bin/cargo-clippy",
        "cargo-clippy",
        "/__rabs/toolchain/bin/clippy-driver",
    ] {
        let mut input = request("clippy", &[]);
        input["program"] = json!(program);
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "{program}"
        );
    }
    for command in ["check", "build", "test", "run", "bench"] {
        let mut input = request(command, &[]);
        input["program"] = json!("/__rabs/toolchain/bin/cargo-clippy");
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "{command}"
        );
    }
    for name in ["CARGO", "RUSTC"] {
        for value in [Value::Null, json!("/host/tool"), json!("tool"), json!(true)] {
            let mut input = request("clippy", &[]);
            input["command_context"]["env"][name] = value;
            assert!(
                SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                    .is_err(),
                "{name}"
            );
        }
        let mut input = request("clippy", &[]);
        input["command_context"]["env"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "missing {name}"
        );
    }
    for name in [
        "CARGO_HOME",
        "CARGO_BUILD_TARGET",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_BOOTSTRAP",
        "CLIPPY_ARGS",
        "CLIPPY_CONF_DIR",
        "CLIPPY_DRIVER_PATH",
        "RUSTFLAGS",
        "PATH",
    ] {
        let mut input = request("clippy", &[]);
        input["command_context"]["env"][name] = json!("untrusted");
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "{name}"
        );
    }
}

#[test]
fn selected_clippy_refuses_compiler_execution_controls_and_unbounded_lint_tails() {
    for extra in [
        vec!["--no-run"],
        vec!["--no-fail-fast"],
        vec!["--doc"],
        vec!["--fix"],
        vec!["filter"],
        vec!["--no-deps", "--no-deps"],
        vec!["--", "--unit-graph"],
        vec!["--", "--emit=link"],
        vec!["--", "--sysroot", "/host"],
        vec!["--", "--cfg=unretained"],
        vec!["--", "-Ctarget-cpu=native"],
        vec!["--", "@response-file"],
        vec!["--", "-D"],
        vec!["--", "--cap-lints=force-warn"],
        vec!["--", "--allow", "clippy::"],
        vec!["--", "--deny", "warnings\n"],
        vec!["--", "-D", "warnings", "--", "--unit-graph"],
    ] {
        assert!(
            SelectedCommand::parse(
                &request("clippy", &extra),
                "Cargo.toml",
                PreparationContext::RemoteRequest,
            )
            .is_err(),
            "{extra:?}"
        );
    }
    let mut excessive = vec!["--"];
    excessive.extend(std::iter::repeat_n("-Dwarnings", 129));
    assert!(
        SelectedCommand::parse(
            &request("clippy", &excessive),
            "Cargo.toml",
            PreparationContext::RemoteRequest,
        )
        .is_err()
    );
    let mut hidden = request("clippy", &[]);
    hidden["args"]
        .as_array_mut()
        .unwrap()
        .insert(1, json!("--"));
    assert!(
        SelectedCommand::parse(&hidden, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
    for command in ["check", "build", "test", "run", "bench"] {
        assert!(
            SelectedCommand::parse(
                &request(command, &["--no-deps"]),
                "Cargo.toml",
                PreparationContext::RemoteRequest,
            )
            .is_err(),
            "{command}"
        );
    }
}

#[cfg(unix)]
#[test]
fn selected_clippy_requires_both_ordinary_executable_captured_companions() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let fixture = tempfile::tempdir().unwrap();
    let selected = SelectedCommand::parse(
        &request("clippy", &[]),
        "Cargo.toml",
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    for failed_program in ["cargo-clippy", "clippy-driver"] {
        for kind in ["missing", "directory", "nonexecutable", "symlink", "valid"] {
            let bin = fixture.path().join(failed_program).join(kind).join("bin");
            fs::create_dir_all(&bin).unwrap();
            for name in ["cargo-clippy", "clippy-driver"] {
                let path = bin.join(name);
                if name == failed_program {
                    match kind {
                        "missing" => continue,
                        "directory" => {
                            fs::create_dir(path).unwrap();
                            continue;
                        }
                        "nonexecutable" => {
                            fs::write(&path, "captured tool").unwrap();
                            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
                            continue;
                        }
                        "symlink" => {
                            let target = bin.join("untrusted");
                            fs::write(&target, "untrusted tool").unwrap();
                            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
                                .unwrap();
                            symlink(target, path).unwrap();
                            continue;
                        }
                        _ => {}
                    }
                }
                fs::write(&path, "captured tool").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let result = selected.graph_program(&bin.join("cargo"));
            if kind == "valid" {
                assert_eq!(result.unwrap(), bin.join("cargo-clippy"));
            } else {
                assert!(result.is_err(), "{failed_program}: {kind}");
            }
        }
    }
}

#[test]
fn selected_harness_commands_preserve_selection_without_interpreting_runtime_arguments() {
    for command in ["test", "bench"] {
        let input = request(
            command,
            &[
                "-p",
                "app@0.1.0",
                "--features=selected",
                "--no-default-features",
                "--target=x86_64-unknown-linux-gnu",
                "--profile=ci",
                "--no-fail-fast",
                "needle=value",
                "--",
                "--no-run",
                "--unit-graph",
                "--target-dir",
                "literal runtime path",
                "",
                "line\nvalue",
            ],
        );
        let original = input.clone();
        let selected =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .unwrap();
        assert_eq!(
            selected.graph_arguments(&Value::Null, None).unwrap(),
            [
                command,
                "--no-default-features",
                "--no-fail-fast",
                "--package",
                "app@0.1.0",
                "--features",
                "selected",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--profile",
                "ci",
                "needle=value",
            ]
        );
        assert_eq!(input, original);
        assert!(selected.run_package().is_none());
        let no_run = SelectedCommand::parse(
            &request(command, &["--no-run"]),
            "Cargo.toml",
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        assert_eq!(
            no_run.graph_arguments(&Value::Null, None).unwrap(),
            [command, "--no-run"]
        );
    }
    let docs = SelectedCommand::parse(
        &request("test", &["--doc"]),
        "Cargo.toml",
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    assert_eq!(
        docs.graph_arguments(&Value::Null, None).unwrap(),
        ["test", "--doc"]
    );
}

#[test]
fn selected_run_queries_one_build_target_and_leaves_the_execution_request_intact() {
    for target in ["--bin", "--example"] {
        let input = request(
            "run",
            &[
                "--package=app@0.1.0",
                target,
                "chosen",
                "--release",
                "--",
                "--no-run",
                "--manifest-path=literal",
                "",
                "line\nvalue",
            ],
        );
        let original = input.clone();
        let selected =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .unwrap();
        assert_eq!(selected.command, CompilationCommand::Run);
        assert!(selected.run_package().is_none());
        assert_eq!(
            selected.graph_arguments(&Value::Null, None).unwrap(),
            [
                "build",
                "--release",
                "--package",
                "app@0.1.0",
                target,
                "chosen"
            ]
        );
        assert_eq!(input, original);
    }
    let selected = SelectedCommand::parse(
        &request("run", &["--package=app@0.1.0"]),
        "Cargo.toml",
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    assert_eq!(selected.run_package(), Some("app@0.1.0"));
    assert!(selected.graph_arguments(&Value::Null, None).is_err());
}

#[test]
fn selected_execution_refuses_conflicting_modes_and_transport_controls_hidden_in_tails() {
    for (command, extra) in [
        ("test", vec!["--no-run", "filter"]),
        ("test", vec!["--no-run", "--doc"]),
        ("test", vec!["--no-run", "--", "--exact"]),
        ("test", vec!["first", "second"]),
        ("bench", vec!["--doc"]),
        ("bench", vec!["--release"]),
        ("bench", vec!["--no-run", "--"]),
        ("run", vec!["--no-run"]),
        ("run", vec!["--workspace"]),
        ("run", vec!["--all-targets"]),
        ("run", vec!["-p", "first", "-p", "second"]),
        ("run", vec!["--bin", "first", "--bin", "second"]),
        (
            "run",
            vec![
                "--target=x86_64-unknown-linux-gnu",
                "--target=aarch64-unknown-linux-gnu",
            ],
        ),
        ("run", vec!["--", "NUL\0value"]),
    ] {
        assert!(
            SelectedCommand::parse(
                &request(command, &extra),
                "Cargo.toml",
                PreparationContext::RemoteRequest,
            )
            .is_err(),
            "{command} {extra:?}"
        );
    }
    let mut input = request("test", &[]);
    input["args"].as_array_mut().unwrap().insert(1, json!("--"));
    assert!(
        SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
}

#[test]
fn selected_commands_plan_every_explicit_linux_target_in_request_order() {
    for (command, extra) in [
        ("build", vec![]),
        ("check", vec![]),
        ("clippy", vec![]),
        ("doc", vec!["--no-deps"]),
        ("test", vec!["--no-run"]),
        ("test", vec![]),
        ("bench", vec!["--no-run"]),
        ("bench", vec![]),
    ] {
        let mut extra = extra;
        extra.extend([
            "--target=aarch64-unknown-linux-gnu",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--target=aarch64-unknown-linux-gnu",
        ]);
        let input = request(command, &extra);
        let selected =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .unwrap();
        let expected = [
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
        ];
        assert_eq!(selected.selection.target, expected, "{command}");
        let graph = selected.graph_arguments(&Value::Null, None).unwrap();
        let planned = graph
            .windows(2)
            .filter(|pair| pair[0] == "--target")
            .map(|pair| pair[1].as_str())
            .collect::<Vec<_>>();
        assert_eq!(planned, expected, "{command}");
    }
}

#[test]
fn selected_command_refuses_independent_resolution_and_execution_controls() {
    for extra in [
        vec!["--config", "build.target='outside'"],
        vec!["-Z", "unstable-options"],
        vec!["--jobs", "2"],
        vec!["--target", "/outside/target.json"],
        vec!["--target", "x86_64-pc-windows-msvc"],
        vec!["--manifest-path", "/__rabs/workspace/other/Cargo.toml"],
        vec!["--target-dir", "/__rabs/out/other"],
        vec!["--message-format=human"],
        vec!["--", "program-tail"],
        vec!["--exclude", "app"],
        vec!["--release", "--profile", "ci"],
        vec!["--all-features", "--all-features"],
        vec!["--unknown-selection"],
    ] {
        assert!(
            SelectedCommand::parse(
                &request("check", &extra),
                "Cargo.toml",
                PreparationContext::RemoteRequest,
            )
            .is_err(),
            "{extra:?}"
        );
    }
    for command in ["metadata", "install", "publish", "clean"] {
        assert!(
            SelectedCommand::parse(
                &request(command, &[]),
                "Cargo.toml",
                PreparationContext::RemoteRequest,
            )
            .is_err()
        );
    }
    let mut missing = request("check", &[]);
    missing["args"] = json!(["check"]);
    assert!(
        SelectedCommand::parse(&missing, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
    let mut changed = request("check", &[]);
    changed["program"] = json!("/host/cargo");
    assert!(
        SelectedCommand::parse(&changed, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
}

#[test]
fn selected_context_refuses_cwd_version_ambient_control_and_missing_environment() {
    for context in [
        json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace/sub","env":{}}),
        json!({"version":"future","cwd":"/__rabs/workspace","env":{}}),
        json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace","unknown":{}}),
        json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace","env":{},"extra":true}),
        json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace","env":[]}),
    ] {
        let mut input = request("check", &[]);
        input["command_context"] = context;
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err()
        );
    }
    for name in [
        "CARGO_BUILD_TARGET",
        "CARGO_PROFILE_DEV_OPT_LEVEL",
        "RUSTUP_TOOLCHAIN",
        "RUSTC",
        "RUSTFLAGS",
        "RUSTC_BOOTSTRAP",
        "RUSTDOCFLAGS",
        "GIT_CONFIG_COUNT",
        "LD_PRELOAD",
        "GLIBC_TUNABLES",
        "PATH",
        "CARGO_HOME",
        "RABS_CACHE_MODE",
    ] {
        let mut input = request("check", &[]);
        input["command_context"]["env"] = json!({name:"untrusted"});
        assert!(
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .is_err(),
            "{name}"
        );
    }
    let mut invalid = request("check", &[]);
    invalid["command_context"]["env"] = json!({"CARGO_INCREMENTAL":"2"});
    assert!(
        SelectedCommand::parse(&invalid, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
    invalid["command_context"]["env"] = json!({"PROJECT_SETTING":"bad\0value"});
    assert!(
        SelectedCommand::parse(&invalid, "Cargo.toml", PreparationContext::RemoteRequest).is_err()
    );
}

#[test]
fn selection_is_explicit_and_invalid_request_refuses_before_cache_access() {
    let legacy = json!({"manifest":"Cargo.toml"});
    CargoSource::parse(&legacy).unwrap();
    CargoSource::parse_request(&legacy, &json!({}), PreparationContext::RemoteRequest).unwrap();
    for version in [Value::Null, json!("future"), json!(true), json!({})] {
        let source = json!({"manifest":"Cargo.toml","selection":version,"cargo_home_source":"/missing-selected-cache"});
        let error = CargoSource::parse_request(
            &source,
            &request("check", &[]),
            PreparationContext::RemoteRequest,
        )
        .unwrap_err();
        assert!(error.to_string().contains("selection version"));
    }
    let selected = json!({"manifest":"Cargo.toml","selection":VERSION,"cargo_home_source":"/missing-selected-cache"});
    assert!(CargoSource::parse(&selected).is_err());
    let mut input = request("check", &[]);
    input["command_context"]["cwd"] = json!("/__rabs/workspace/other");
    let error = CargoSource::parse_request(&selected, &input, PreparationContext::RemoteRequest)
        .unwrap_err();
    assert!(error.to_string().contains("manifest-parent context"));
    let selected_vendor = json!({"manifest":"Cargo.toml","selection":VERSION,"vendor":"vendor"});
    let selected = CargoSource::parse_request(
        &selected_vendor,
        &request("check", &[]),
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    assert!(selected.requires_selected_toolchain());
    assert!(selected.cargo_home_projection().is_none());
    let mut invalid_vendor = selected_vendor.clone();
    invalid_vendor["vendor"] = json!("../vendor");
    assert!(
        CargoSource::parse_request(
            &invalid_vendor,
            &request("check", &[]),
            PreparationContext::RemoteRequest,
        )
        .is_err()
    );
    CargoSource::parse(&json!({"manifest":"Cargo.toml","vendor":"vendor"})).unwrap();
}

#[test]
fn package_ids_and_local_file_urls_do_not_alias_distinct_owners() {
    let source = "registry+https://github.com/rust-lang/crates.io-index";
    assert!(package_id_matches(
        &format!("{source}#a@1.0.0"),
        source,
        "a",
        "1.0.0"
    ));
    assert!(!package_id_matches(
        &format!("{source}#1.0.0"),
        source,
        "a",
        "1.0.0"
    ));
    assert!(!package_id_matches(
        &format!("{source}#b@1.0.0"),
        source,
        "a",
        "1.0.0"
    ));
    assert!(!package_id_matches(
        &format!("{source}-other#a@1.0.0"),
        source,
        "a",
        "1.0.0"
    ));
    assert!(package_id_matches(
        "git+https://example.invalid/a.git#1.0.0",
        "git+https://example.invalid/a.git",
        "a",
        "1.0.0"
    ));
    assert_eq!(
        local_package_directory("path+file:///capture/has%20space#a@1.0.0").unwrap(),
        ("a@1.0.0", "/capture/has space".into())
    );
    for id in [
        "path+file://host/capture#a@1.0.0",
        "path+file:///capture/../outside#a@1.0.0",
        "path+file:///capture/%2e%2e/outside#a@1.0.0",
        "path+file:///capture%2foutside#a@1.0.0",
        "path+file:///capture%5coutside#a@1.0.0",
        "path+file:///capture/%ff#a@1.0.0",
        "path+file:///capture/%00#a@1.0.0",
        "path+file:///capture/%#a@1.0.0",
    ] {
        assert!(local_package_directory(id).is_err(), "{id}");
    }
}

fn archive() -> Vec<u8> {
    let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, bytes) in [
        (
            "rabs-selection-missing-1.0.0/Cargo.toml",
            DEPENDENCY_MANIFEST.as_bytes(),
        ),
        (
            "rabs-selection-missing-1.0.0/src/lib.rs",
            DEPENDENCY_LIB.as_bytes(),
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        archive.append_data(&mut header, path, bytes).unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

fn seed_index(home: &Path, archive: &[u8]) -> String {
    let checksum = rabs_protocol::raw_bytes::encode_hex(Sha256::digest(archive).as_ref());
    let index = home.join("registry/index").join(NAMESPACE);
    fs::create_dir_all(index.join(".cache/ra/bs")).unwrap();
    fs::write(
        index.join("config.json"),
        br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#,
    )
    .unwrap();
    let record = json!({
        "name":DEPENDENCY,"vers":"1.0.0","deps":[],"cksum":checksum,"features":{},"yanked":false,
    });
    // Cargo's sparse cache v3 header, index format2 and one exact version
    // record. The native tests below must consume this with installed Cargo;
    // constructing the record alone does not claim resolver compatibility.
    let mut bytes = vec![3, 2, 0, 0, 0];
    bytes.extend_from_slice(b"etag: \"rabs-selection-fixture\"\0");
    bytes.extend_from_slice(b"1.0.0\0");
    bytes.extend_from_slice(&serde_json::to_vec(&record).unwrap());
    bytes.push(0);
    fs::write(index.join(".cache/ra/bs/rabs-selection-missing"), bytes).unwrap();
    checksum
}

fn capture(root: &Path) -> Arc<SealedSourceSnapshot> {
    Arc::new(
        capture_sealed_source(
            &[("workspace".into(), root.to_owned())],
            false,
            2,
            MAX_SOURCE_BYTES,
        )
        .unwrap(),
    )
}

fn write_lock(root: &Path, checksum: &str) {
    fs::write(root.join("Cargo.lock"), format!(
        "version = 4\n[[package]]\nname='selected-app'\nversion='0.1.0'\ndependencies=['{DEPENDENCY}']\n\
         [[package]]\nname='{DEPENDENCY}'\nversion='1.0.0'\n\
         source='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{checksum}'\n",
    )).unwrap();
}

#[test]
fn selected_registry_capture_defers_only_absent_archives_and_checks_selected_owners() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("workspace");
    let approved = scratch.path().join("approved");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"),
        "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();
    let archive = archive();
    let checksum = seed_index(&approved, &archive);
    write_lock(&root, &checksum);
    let image = capture(&root);
    let missing = scratch.path().join("missing-archive");
    let legacy = RegistryCache::capture_controlled(
        &image,
        Path::new("Cargo.lock"),
        &approved,
        &missing,
        false,
        &PreparationControl::uncontrolled(),
    );
    assert!(
        legacy
            .unwrap_err()
            .to_string()
            .contains("checksum-matching locked registry archive")
    );
    let private = scratch.path().join("selected-archive");
    let selected = RegistryCache::capture_controlled(
        &image,
        Path::new("Cargo.lock"),
        &approved,
        &private,
        true,
        &PreparationControl::uncontrolled(),
    )
    .unwrap();
    assert!(
        private
            .join("registry/index")
            .join(NAMESPACE)
            .join("config.json")
            .is_file()
    );
    let id = format!("registry+https://github.com/rust-lang/crates.io-index#{DEPENDENCY}@1.0.0");
    let expanded = private
        .join("registry/src")
        .join(NAMESPACE)
        .join(format!("{DEPENDENCY}-1.0.0"));
    let target = expanded.join("src/lib.rs");
    assert!(
        selected
            .selected_package(
                &private,
                &id,
                &[target.to_str().unwrap()],
                &PreparationControl::uncontrolled()
            )
            .is_err()
    );

    let cached = approved.join("registry/cache").join(NAMESPACE);
    fs::create_dir_all(&cached).unwrap();
    fs::write(cached.join(format!("{DEPENDENCY}-1.0.0.crate")), &archive).unwrap();
    let private = scratch.path().join("present-archive");
    let selected = RegistryCache::capture_controlled(
        &image,
        Path::new("Cargo.lock"),
        &approved,
        &private,
        true,
        &PreparationControl::uncontrolled(),
    )
    .unwrap();
    let expanded = private
        .join("registry/src")
        .join(NAMESPACE)
        .join(format!("{DEPENDENCY}-1.0.0"));
    fs::create_dir_all(expanded.join("src")).unwrap();
    fs::write(expanded.join("Cargo.toml"), DEPENDENCY_MANIFEST).unwrap();
    fs::write(expanded.join("src/lib.rs"), DEPENDENCY_LIB).unwrap();
    let target = expanded.join("src/lib.rs");
    let package = selected
        .selected_package(
            &private,
            &id,
            &[target.to_str().unwrap()],
            &PreparationControl::uncontrolled(),
        )
        .unwrap();
    let delivered = selected
        .selected_archive_paths(
            &private,
            std::slice::from_ref(&package),
            &PreparationControl::uncontrolled(),
        )
        .unwrap();
    assert_eq!(
        delivered,
        BTreeSet::from([format!(
            "registry/cache/{NAMESPACE}/{DEPENDENCY}-1.0.0.crate",
        )])
    );
    for (field, value) in [
        ("source", Value::Null),
        ("source", json!("sparse+https://other.invalid/index/")),
        ("name", json!("other")),
        ("version", json!("2.0.0")),
        (
            "manifest_path",
            json!(
                private
                    .join("registry/src/other-0123456789abcdef")
                    .join(format!("{DEPENDENCY}-1.0.0/Cargo.toml"))
            ),
        ),
    ] {
        let mut substituted = package.clone();
        substituted[field] = value;
        assert!(
            selected
                .selected_archive_paths(
                    &private,
                    &[substituted],
                    &PreparationControl::uncontrolled(),
                )
                .is_err(),
            "{field} cannot redirect archive selection"
        );
    }
    let unknown = scratch.path().join("unknown-selected-archive");
    assert!(
        selected
            .materialize_controlled(
                &unknown,
                Some(&BTreeSet::from([
                    "registry/cache/unknown/missing-1.0.0.crate".into()
                ])),
                &PreparationControl::uncontrolled(),
            )
            .is_err()
    );
    assert!(
        !unknown.exists(),
        "invalid selection must refuse before writing"
    );
    for bad_id in [
        "registry+https://github.com/rust-lang/crates.io-index#other@1.0.0".to_owned(),
        format!("registry+https://github.com/rust-lang/crates.io-index#{DEPENDENCY}@2.0.0"),
        format!("sparse+https://other.invalid/index/#{DEPENDENCY}@1.0.0"),
    ] {
        assert!(
            selected
                .selected_package(
                    &private,
                    &bad_id,
                    &[target.to_str().unwrap()],
                    &PreparationControl::uncontrolled()
                )
                .is_err()
        );
    }
    let outside = scratch.path().join("outside.rs");
    assert!(
        selected
            .selected_package(
                &private,
                &id,
                &[target.to_str().unwrap(), outside.to_str().unwrap()],
                &PreparationControl::uncontrolled()
            )
            .is_err()
    );
    fs::write(&target, "pub fn answer() -> u32 { 99 }\n").unwrap();
    assert!(
        selected
            .selected_package(
                &private,
                &id,
                &[target.to_str().unwrap()],
                &PreparationControl::uncontrolled()
            )
            .is_err()
    );
    fs::write(
        cached.join(format!("{DEPENDENCY}-1.0.0.crate")),
        b"corrupt archive",
    )
    .unwrap();
    assert!(
        RegistryCache::capture_controlled(
            &image,
            Path::new("Cargo.lock"),
            &approved,
            &scratch.path().join("corrupt-unused"),
            true,
            &PreparationControl::uncontrolled()
        )
        .unwrap_err()
        .to_string()
        .contains("checksum")
    );
}

fn unit(root: &Path, name: &str, folder: &str, dependencies: &[usize]) -> Value {
    let directory = root.join(folder);
    json!({
        "pkg_id":format!("path+file://{}#{name}@0.1.0", directory.display()),
        "target":{"kind":["lib"],"crate_types":["lib"],"name":name,
            "src_path":directory.join("src/lib.rs"),"edition":"2021","doc":true,"doctest":true,"test":true},
        "profile":{"name":"dev"},"platform":null,"mode":"check","features":[],
        "dependencies":dependencies.iter().map(|index| json!({
            "index":index,"extern_crate_name":format!("dependency_{index}"),"public":false,"noprelude":false,
        })).collect::<Vec<_>>(),
    })
}

#[test]
fn selected_graph_checks_host_sources_and_reached_manifests_inside_the_complete_anchor() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    for (directory, name, dependency) in [
        ("app", "app", "[dependencies]\nhelper={path='../helper'}\n"),
        ("helper", "helper", ""),
        ("unrelated", "unrelated", ""),
    ] {
        fs::create_dir_all(root.join(directory).join("src")).unwrap();
        fs::write(
            root.join(directory).join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{dependency}",),
        )
        .unwrap();
        fs::write(
            root.join(directory).join("src/lib.rs"),
            "pub fn value() {}\n",
        )
        .unwrap();
    }
    fs::write(
        root.join("app/Cargo.lock"),
        "version=4\n[[package]]\nname='app'\nversion='0.1.0'\n\
        [[package]]\nname='helper'\nversion='0.1.0'\n\
        [[package]]\nname='unrelated'\nversion='0.1.0'\n",
    )
    .unwrap();
    let image = capture(root);
    let selection = SelectedCommand {
        manifest: "app/Cargo.toml".into(),
        command: CompilationCommand::Check,
        selection: CompilationSelection::default(),
        environment: Vec::new(),
        jobs: None,
    };
    let app = unit(root, "app", "app", &[1]);
    let mut helper = unit(root, "helper", "helper", &[]);
    helper["mode"] = json!("build");
    helper["target"]["kind"] = json!(["proc-macro"]);
    helper["target"]["crate_types"] = json!(["proc-macro"]);
    let graph = json!({"version":1,"units":[app.clone(),helper],"roots":[0]});
    let metadata = json!({
        "version":1,"workspace_root":root.join("app"),
        "packages":[{"id":app["pkg_id"],"name":"app","version":"0.1.0","source":null,
            "manifest_path":root.join("app/Cargo.toml"),"targets":[app["target"]]}],
        "workspace_members":[app["pkg_id"]],"workspace_default_members":[app["pkg_id"]],"resolve":null,
    });
    validate_selected_graph(
        &image,
        root,
        &selection,
        &metadata,
        &graph,
        SelectedSources::Local,
        &PreparationControl::uncontrolled(),
    )
    .unwrap();
    let mut outside = graph.clone();
    outside["units"][1]["target"]["src_path"] = json!("/outside/host-macro.rs");
    assert!(
        validate_selected_graph(
            &image,
            root,
            &selection,
            &metadata,
            &outside,
            SelectedSources::Local,
            &PreparationControl::uncontrolled()
        )
        .is_err()
    );
    let mut unrelated = graph.clone();
    unrelated["units"][1]["pkg_id"] =
        json!(format!("path+file://{}/unrelated#0.1.0", root.display()));
    unrelated["units"][1]["target"]["src_path"] = json!(root.join("unrelated/src/lib.rs"));
    let error = validate_selected_graph(
        &image,
        root,
        &selection,
        &metadata,
        &unrelated,
        SelectedSources::Local,
        &PreparationControl::uncontrolled(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not a reached Cargo control manifest")
    );
    let mut wrong = graph;
    wrong["units"][1]["pkg_id"] = json!(format!(
        "path+file://{}/helper#helper@9.0.0",
        root.display()
    ));
    assert!(
        validate_selected_graph(
            &image,
            root,
            &selection,
            &metadata,
            &wrong,
            SelectedSources::Local,
            &PreparationControl::uncontrolled()
        )
        .is_err()
    );
}

#[test]
fn selected_registry_capture_requires_complete_lock_index_and_config_without_archives() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("workspace");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"),
        "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ready() {}\n").unwrap();
    let approved = scratch.path().join("complete-index");
    let checksum = seed_index(&approved, &archive());
    write_lock(&root, &checksum);
    let image = capture(&root);
    let record = PathBuf::from("registry/index")
        .join(NAMESPACE)
        .join(".cache/ra/bs/rabs-selection-missing");
    let config = PathBuf::from("registry/index")
        .join(NAMESPACE)
        .join("config.json");
    for problem in [
        "missing-record",
        "missing-config",
        "wrong-checksum",
        "malformed-record",
    ] {
        let home = scratch.path().join(problem);
        if problem == "wrong-checksum" {
            seed_index(&home, b"different locked bytes");
        } else {
            fs::create_dir_all(home.join(record.parent().unwrap())).unwrap();
            if problem != "missing-record" {
                fs::write(
                    home.join(&record),
                    if problem == "malformed-record" {
                        b"malformed sparse cache".to_vec()
                    } else {
                        fs::read(approved.join(&record)).unwrap()
                    },
                )
                .unwrap();
            }
            if problem != "missing-config" {
                fs::write(
                    home.join(&config),
                    fs::read(approved.join(&config)).unwrap(),
                )
                .unwrap();
            }
        }
        let result = RegistryCache::capture_controlled(
            &image,
            Path::new("Cargo.lock"),
            &home,
            &scratch.path().join(format!("{problem}-private")),
            true,
            &PreparationControl::uncontrolled(),
        );
        assert!(result.is_err(), "{problem}");
    }
}

#[test]
fn selected_graph_refuses_only_host_dependent_cpu_flags_in_active_configuration() {
    let fixture = tempfile::tempdir().unwrap();
    for (index, flags) in [
        "['-C','target-cpu=native']",
        "['-Ctarget-cpu=native']",
        "['--codegen=target-cpu=native']",
        "'--codegen target-cpu=native'",
        "['--cfg=ordinary','-C','target-cpu=native']",
    ]
    .iter()
    .enumerate()
    {
        for section in [
            "build",
            "target.x86_64-unknown-linux-gnu",
            "target.'cfg(unix)'",
        ] {
            let root = fixture
                .path()
                .join(format!("refuse-{index}-{}", section.len()));
            fs::create_dir_all(root.join("src")).unwrap();
            fs::create_dir_all(root.join(".cargo")).unwrap();
            fs::write(
                root.join("Cargo.toml"),
                "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .unwrap();
            fs::write(root.join("Cargo.lock"), "version=4\n").unwrap();
            fs::write(root.join("src/lib.rs"), "").unwrap();
            fs::write(
                root.join(".cargo/config.toml"),
                format!("[{section}]\nrustflags={flags}\n"),
            )
            .unwrap();
            let image = capture(&root);
            super::super::validate_capture(&image, "Cargo.toml", None, false).unwrap();
            assert!(
                validate_host_independent_config(
                    &image,
                    "Cargo.toml",
                    &PreparationControl::uncontrolled()
                )
                .is_err(),
                "{section}/{flags}"
            );
        }
    }
    let root = fixture.path().join("explicit");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join(".cargo")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version=4\n").unwrap();
    fs::write(root.join("src/lib.rs"), "").unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\nrustflags=['-Ctarget-cpu=x86-64-v3','-Ctarget-feature=+sse2']\n",
    )
    .unwrap();
    validate_host_independent_config(
        &capture(&root),
        "Cargo.toml",
        &PreparationControl::uncontrolled(),
    )
    .unwrap();
}

fn cargo_output(
    cargo: &Path,
    toolchain: &Path,
    workspace: &Path,
    seed: &Path,
    args: &[&str],
) -> io::Result<Vec<u8>> {
    let program = if args.first() == Some(&"clippy") {
        toolchain.join("bin/cargo-clippy")
    } else {
        cargo.to_owned()
    };
    let mut command = super::super::planning_command(
        &program,
        &toolchain.join("bin/rustc"),
        workspace,
        "Cargo.toml",
        seed,
        Some(toolchain),
    )?;
    let separator = args
        .iter()
        .position(|argument| *argument == "--")
        .unwrap_or(args.len());
    command
        .env("CARGO", cargo)
        .args(&args[..separator])
        .arg("--manifest-path")
        .arg(workspace.join("Cargo.toml"))
        .args(&args[separator..]);
    super::super::bounded_command(
        command,
        seed,
        std::time::Duration::from_secs(30),
        OUTPUT_LIMIT,
    )
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_multiple_targets_prepare_and_replay_host_and_target_dependencies() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_multiple_targets_prepare_and_replay_host_and_target_dependencies",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let workspace = fixture.path().join("workspace");
    let seed = fixture.path().join("seed");
    let tools = fixture.path().join("tools");
    let approved = seed.join("cargo-home");
    for directory in [
        workspace.join("src"),
        workspace.join("host-helper/src"),
        workspace.join("x86-helper/src"),
        workspace.join("arm-helper/src"),
        seed.join("home"),
        approved.clone(),
        tools.clone(),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='selected-cross'\nversion='0.1.0'\nedition='2021'\n\
         [build-dependencies]\nhost-helper={path='host-helper'}\n\
         [target.'cfg(target_arch = \"x86_64\")'.dependencies]\nx86-helper={path='x86-helper'}\n\
         [target.'cfg(target_arch = \"aarch64\")'.dependencies]\narm-helper={path='arm-helper'}\n",
    )
    .unwrap();
    // Empty no_core libraries exercise actual cross-target Cargo/rustc output
    // without requiring downloaded target standard libraries or cross linkers.
    // The build script and its helper still compile and execute for the host.
    let no_core = "#![feature(no_core)]\n#![no_core]\n";
    fs::write(
        workspace.join("src/lib.rs"),
        format!(
            "{no_core}\n#[cfg(target_arch=\"x86_64\")] extern crate x86_helper;\n\
             #[cfg(target_arch=\"aarch64\")] extern crate arm_helper;\n",
        ),
    )
    .unwrap();
    fs::write(
        workspace.join("build.rs"),
        "fn main() { assert_eq!(host_helper::answer(), 42); }\n",
    )
    .unwrap();
    for name in ["host-helper", "x86-helper", "arm-helper"] {
        fs::write(
            workspace.join(name).join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
        )
        .unwrap();
        fs::write(
            workspace.join(name).join("src/lib.rs"),
            if name == "host-helper" {
                "pub fn answer() -> u32 { 42 }\n"
            } else {
                no_core
            },
        )
        .unwrap();
    }
    cargo_output(
        &cargo,
        toolchain,
        &workspace,
        &seed,
        &["generate-lockfile", "--offline"],
    )
    .unwrap();
    let extra = [
        "--target=x86_64-unknown-linux-gnu",
        "--target=aarch64-unknown-linux-gnu",
    ];
    // Every dependency here is local. An approved registry cache with no
    // locked external owner must still be refused.
    let with_cache = CargoSource::parse_request(
        &source(&approved, true),
        &request("build", &extra),
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    let image = capture(&workspace);
    let error = with_cache
        .prepare(Arc::clone(&image), Some(toolchain))
        .expect_err("a path-only workspace cannot authorize a registry home");
    assert!(
        error
            .to_string()
            .contains("cargo_home_source requires at least one locked"),
        "{error}"
    );
    let selected = CargoSource::parse_request(
        &json!({"manifest":"Cargo.toml", "selection":VERSION}),
        &request("build", &extra),
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    let (retained, _) = selected.prepare(image, Some(toolchain)).unwrap();
    let mut graph_args = vec![
        "build",
        "--locked",
        "--offline",
        "--unit-graph",
        "-Zunstable-options",
    ];
    graph_args.extend(extra);
    let graph: Value = serde_json::from_slice(
        &cargo_output(&cargo, toolchain, &workspace, &seed, &graph_args).unwrap(),
    )
    .unwrap();
    let units = selected_units(
        &graph,
        CompilationCommand::Build,
        &PreparationControl::uncontrolled(),
    )
    .unwrap();
    for (package, target) in [
        ("x86-helper", "x86_64-unknown-linux-gnu"),
        ("arm-helper", "aarch64-unknown-linux-gnu"),
    ] {
        assert!(units.iter().any(|unit| {
            unit["pkg_id"].as_str().unwrap().contains(package) && unit["platform"] == target
        }));
    }
    assert!(units.iter().any(|unit| {
        unit["pkg_id"].as_str().unwrap().contains("host-helper") && unit["platform"].is_null()
    }));
    let delivered = fixture.path().join("delivered");
    retained.materialize_into(&delivered).unwrap();
    let replay = fixture.path().join("replay");
    for name in ["home", "cargo-home"] {
        fs::create_dir_all(replay.join(name)).unwrap();
    }
    let replay_workspace = delivered.join("workspace");
    let mut build_args = vec!["build", "--locked", "--offline", "--message-format=json"];
    build_args.extend(extra);
    let output = cargo_output(&cargo, toolchain, &replay_workspace, &replay, &build_args).unwrap();
    let artifacts = output
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .filter(|record| record["reason"] == "compiler-artifact")
        .collect::<Vec<_>>();
    for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let archive = replay
            .join("target")
            .join(target)
            .join("debug/libselected_cross.rlib");
        assert!(archive.is_file(), "{}", archive.display());
        assert!(artifacts.iter().any(|record| {
            record["target"]["name"] == "selected_cross"
                && record["filenames"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name.as_str() == archive.to_str())
        }));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_prepares_with_absent_unselected_archives_and_keeps_host_build_units() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_prepares_with_absent_unselected_archives_and_keeps_host_build_units",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let tools = fixture.path().join("tools");
    fs::create_dir(&tools).unwrap();
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    assert!(toolchain.join("bin/rustc").is_file());
    let archive = archive();
    for conditional in ["optional", "windows"] {
        let case = fixture.path().join(conditional);
        let workspace = case.join("workspace");
        let seed = case.join("seed");
        for directory in [
            workspace.join("src"),
            workspace.join("host-helper/src"),
            seed.join("home"),
            seed.join("cargo-home"),
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        let declaration = if conditional == "optional" {
            "[dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n"
        } else {
            "[target.'cfg(windows)'.dependencies]\nrabs-selection-missing='=1.0.0'\n"
        };
        fs::write(
            workspace.join("Cargo.toml"),
            format!(
                "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\n\
             [build-dependencies]\nhost-helper={{path='host-helper'}}\n{declaration}",
            ),
        )
        .unwrap();
        fs::write(workspace.join("src/lib.rs"),
            "#[cfg(feature=\"rabs-selection-missing\")]\npub fn ready() -> u32 { rabs_selection_missing::answer() }\n\
             #[cfg(not(feature=\"rabs-selection-missing\"))]\npub fn ready() -> u32 { 42 }\n").unwrap();
        fs::write(
            workspace.join("host-helper/Cargo.toml"),
            "[package]\nname='host-helper'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(
            workspace.join("host-helper/src/lib.rs"),
            "pub fn answer() -> u32 { 42 }\n",
        )
        .unwrap();
        fs::write(
            workspace.join("build.rs"),
            "fn main() { assert_eq!(host_helper::answer(), 42); }\n",
        )
        .unwrap();
        let approved = seed.join("cargo-home");
        seed_index(&approved, &archive);
        cargo_output(
            &cargo,
            toolchain,
            &workspace,
            &seed,
            &["generate-lockfile", "--offline"],
        )
        .unwrap();
        // The actual baseline compile must succeed with no registry archive.
        // A fake Cargo or a mere JSON fixture cannot satisfy this assertion.
        cargo_output(
            &cargo,
            toolchain,
            &workspace,
            &seed,
            &["check", "--locked", "--offline"],
        )
        .unwrap();
        assert!(
            !approved
                .join("registry/cache")
                .join(NAMESPACE)
                .join(format!("{DEPENDENCY}-1.0.0.crate"))
                .exists()
        );
        let image = capture(&workspace);
        let legacy = CargoSource::parse(&source(&approved, false)).unwrap();
        assert!(
            legacy
                .prepare(Arc::clone(&image), Some(toolchain))
                .unwrap_err()
                .to_string()
                .contains("checksum-matching locked registry archive")
        );
        for target in [None, Some("x86_64-unknown-linux-gnu")] {
            let extra = target.map_or_else(Vec::new, |target| vec!["--target", target]);
            let input = request("check", &extra);
            let selected = CargoSource::parse_request(
                &source(&approved, true),
                &input,
                PreparationContext::RemoteRequest,
            )
            .unwrap();
            let (retained, files) = selected
                .prepare(Arc::clone(&image), Some(toolchain))
                .unwrap();
            assert!(
                files
                    .iter()
                    .any(|path| path.ends_with(".cache/ra/bs/rabs-selection-missing"))
            );
            assert!(
                files
                    .iter()
                    .all(|path| !path.ends_with(".crate") && !path.contains("registry/src/"))
            );
            for path in [
                "Cargo.toml",
                "Cargo.lock",
                "src/lib.rs",
                "build.rs",
                "host-helper/Cargo.toml",
                "host-helper/src/lib.rs",
            ] {
                assert_eq!(
                    retained.file_bytes("workspace", path),
                    image.file_bytes("workspace", path)
                );
            }
            let mut arguments = vec![
                "check",
                "--locked",
                "--offline",
                "--unit-graph",
                "-Zunstable-options",
            ];
            arguments.extend(extra);
            let graph: Value = serde_json::from_slice(
                &cargo_output(&cargo, toolchain, &workspace, &seed, &arguments).unwrap(),
            )
            .unwrap();
            let units = selected_units(
                &graph,
                CompilationCommand::Check,
                &PreparationControl::uncontrolled(),
            )
            .unwrap();
            assert!(units.iter().any(
                |unit| unit["pkg_id"].as_str().unwrap().contains("host-helper")
                    && unit["platform"].is_null()
                    && unit["mode"] == "build"
            ));
            assert!(units.iter().any(|unit| unit["mode"] == "run-custom-build"));
            assert!(
                units
                    .iter()
                    .any(|unit| unit["target"]["kind"] == json!(["custom-build"])
                        && unit["mode"] == "build"
                        && unit["platform"].is_null())
            );
            assert!(
                units
                    .iter()
                    .all(|unit| !unit["pkg_id"].as_str().unwrap().contains(DEPENDENCY))
            );
        }
        let input = request("check", &["--all-features"]);
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &input,
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        if conditional == "optional" {
            assert!(
                selected
                    .prepare(Arc::clone(&image), Some(toolchain))
                    .is_err(),
                "a genuinely selected absent archive must refuse"
            );
            let cache = approved.join("registry/cache").join(NAMESPACE);
            fs::create_dir_all(&cache).unwrap();
            fs::write(cache.join(format!("{DEPENDENCY}-1.0.0.crate")), &archive).unwrap();
            // Confirm the synthetic fixture is a real Cargo-consumable crate.
            cargo_output(
                &cargo,
                toolchain,
                &workspace,
                &seed,
                &["check", "--locked", "--offline", "--all-features"],
            )
            .unwrap();
            for command in ["check", "build"] {
                let input = request(command, &["--all-features"]);
                let selected = CargoSource::parse_request(
                    &source(&approved, true),
                    &input,
                    PreparationContext::RemoteRequest,
                )
                .unwrap();
                let (_, files) = selected
                    .prepare(Arc::clone(&image), Some(toolchain))
                    .unwrap();
                assert!(
                    files
                        .iter()
                        .any(|path| path.ends_with("/rabs-selection-missing-1.0.0.crate"))
                );
            }
        } else {
            selected
                .prepare(Arc::clone(&image), Some(toolchain))
                .unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_replays_only_selected_registry_archives_from_a_fresh_home() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_replays_only_selected_registry_archives_from_a_fresh_home",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let tools = fixture.path().join("tools");
    fs::create_dir(&tools).unwrap();
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    let workspace = fixture.path().join("workspace");
    let seed = fixture.path().join("seed");
    let approved = seed.join("cargo-home");
    let index = approved.join("registry/index").join(NAMESPACE);
    let cache = approved.join("registry/cache").join(NAMESPACE);
    for directory in [
        workspace.join("src"),
        seed.join("home"),
        index.join(".cache/ra/bs"),
        cache.clone(),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    fs::write(
        index.join("config.json"),
        br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#,
    )
    .unwrap();
    let mut archives = BTreeMap::new();
    for (name, answer) in [
        ("rabs-selection-runtime", 35),
        ("rabs-selection-host", 7),
        ("rabs-selection-extra", 1),
        ("rabs-selection-windows", 99),
    ] {
        let manifest = format!("[package]\nname='{name}'\nversion='1.0.0'\nedition='2021'\n");
        let code = format!("pub fn answer() -> u32 {{ {answer} }}\n");
        let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (path, bytes) in [
            ("Cargo.toml", manifest.as_bytes()),
            ("src/lib.rs", code.as_bytes()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            archive
                .append_data(&mut header, format!("{name}-1.0.0/{path}"), bytes)
                .unwrap();
        }
        let archive = archive.into_inner().unwrap().finish().unwrap();
        let checksum = rabs_protocol::raw_bytes::encode_hex(Sha256::digest(&archive).as_ref());
        let record = json!({
            "name":name,"vers":"1.0.0","deps":[],"cksum":checksum,
            "features":{},"yanked":false,
        });
        let mut bytes = vec![3, 2, 0, 0, 0];
        bytes.extend_from_slice(b"etag: \"rabs-selected-archive-fixture\"\0");
        bytes.extend_from_slice(b"1.0.0\0");
        bytes.extend_from_slice(&serde_json::to_vec(&record).unwrap());
        bytes.push(0);
        fs::write(index.join(".cache/ra/bs").join(name), bytes).unwrap();
        fs::write(cache.join(format!("{name}-1.0.0.crate")), &archive).unwrap();
        archives.insert(name, archive);
    }
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname='selected-archives'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-runtime='=1.0.0'\n\
         rabs-selection-extra={version='=1.0.0',optional=true}\n\
         [features]\nextra=['dep:rabs-selection-extra']\n\
         [build-dependencies]\nrabs-selection-host='=1.0.0'\n\
         [target.'cfg(windows)'.dependencies]\nrabs-selection-windows='=1.0.0'\n",
    )
    .unwrap();
    fs::write(
        workspace.join("build.rs"),
        "fn main() { assert_eq!(rabs_selection_host::answer(), 7); println!(\"cargo:rustc-env=HOST_ANSWER=7\"); }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("src/main.rs"),
        "#[cfg(feature=\"extra\")] fn extra() -> u32 { rabs_selection_extra::answer() }\n\
         #[cfg(not(feature=\"extra\"))] fn extra() -> u32 { 0 }\n\
         fn main() { println!(\"{}\", rabs_selection_runtime::answer() + env!(\"HOST_ANSWER\").parse::<u32>().unwrap() + extra()); }\n",
    )
    .unwrap();
    cargo_output(
        &cargo,
        toolchain,
        &workspace,
        &seed,
        &["generate-lockfile", "--offline"],
    )
    .unwrap();
    let image = capture(&workspace);
    let mut default_digest = None;
    for (mode, extra, expected) in [
        ("default", Vec::new(), b"42\n".as_slice()),
        ("feature", vec!["--features=extra"], b"43\n".as_slice()),
    ] {
        let mut args = vec!["build", "--locked", "--offline"];
        args.extend(extra.iter().copied());
        cargo_output(&cargo, toolchain, &workspace, &seed, &args).unwrap();
        let stock = Command::new(seed.join("target/debug/selected-archives"))
            .output()
            .unwrap();
        assert!(stock.status.success());
        assert_eq!(stock.stdout, expected);
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &request("build", &extra),
            super::super::super::PreparationContext::RemoteRequest,
        )
        .unwrap();
        let (retained, files) = selected
            .prepare(Arc::clone(&image), Some(toolchain))
            .unwrap();
        let prefix = format!("rabs-cargo-home/registry/cache/{NAMESPACE}");
        let delivered_archives = files
            .iter()
            .filter(|path| path.starts_with(&prefix))
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut expected_archives = BTreeSet::from([
            format!("{prefix}/rabs-selection-runtime-1.0.0.crate"),
            format!("{prefix}/rabs-selection-host-1.0.0.crate"),
        ]);
        if mode == "feature" {
            expected_archives.insert(format!("{prefix}/rabs-selection-extra-1.0.0.crate"));
        } else {
            default_digest = Some(retained.closure_digest());
        }
        assert_eq!(delivered_archives, expected_archives);
        for (name, bytes) in &archives {
            let archive = format!("{prefix}/{name}-1.0.0.crate");
            assert_eq!(
                retained.file_bytes("workspace", &archive),
                expected_archives
                    .contains(&archive)
                    .then_some(bytes.as_slice()),
            );
            assert!(
                retained
                    .file_bytes(
                        "workspace",
                        &format!("rabs-cargo-home/registry/index/{NAMESPACE}/.cache/ra/bs/{name}",)
                    )
                    .is_some(),
                "the full locked sparse index must remain available"
            );
        }
        for path in ["Cargo.toml", "Cargo.lock", "src/main.rs", "build.rs"] {
            assert_eq!(
                retained.file_bytes("workspace", path),
                image.file_bytes("workspace", path)
            );
        }
        assert!(files.iter().all(|path| !path.contains("registry/src/")));

        // Replay the exact delivered bytes into an empty Cargo home and a new
        // target directory. The original home and its expanded sources cannot
        // supply a missing archive. Build.rs genuinely compiles its host input,
        // and the delivered native executable must agree with stock Cargo.
        let delivered = fixture.path().join(format!("delivered-{mode}"));
        retained.materialize_into(&delivered).unwrap();
        let replay = fixture.path().join(format!("replay-{mode}"));
        fs::create_dir_all(replay.join("home")).unwrap();
        let replay_workspace = delivered.join("workspace");
        let mut command = super::super::planning_command(
            &cargo,
            &toolchain.join("bin/rustc"),
            &replay_workspace,
            "Cargo.toml",
            &replay,
            Some(toolchain),
        )
        .unwrap();
        command
            .args(&args)
            .arg("--manifest-path")
            .arg(replay_workspace.join("Cargo.toml"))
            .env("CARGO_HOME", replay_workspace.join("rabs-cargo-home"));
        super::super::bounded_command(
            command,
            &replay,
            std::time::Duration::from_secs(30),
            OUTPUT_LIMIT,
        )
        .unwrap();
        let built = Command::new(replay.join("target/debug/selected-archives"))
            .output()
            .unwrap();
        assert!(built.status.success());
        assert_eq!(built.stdout, stock.stdout);
        assert_eq!(built.stderr, stock.stderr);
    }

    // An unused available archive must not perturb delivered source identity.
    // Keep its bytes, but make it unavailable to the next capture; the same
    // default request still produces exactly the same complete input closure.
    fs::rename(
        cache.join("rabs-selection-extra-1.0.0.crate"),
        fixture.path().join("retained-unused.crate"),
    )
    .unwrap();
    let selected = CargoSource::parse_request(
        &source(&approved, true),
        &request("build", &[]),
        super::super::super::PreparationContext::RemoteRequest,
    )
    .unwrap();
    let (retained, _) = selected
        .prepare(Arc::clone(&image), Some(toolchain))
        .unwrap();
    assert_eq!(Some(retained.closure_digest()), default_digest);
    let selected = CargoSource::parse_request(
        &source(&approved, true),
        &request("build", &["--features=extra"]),
        super::super::super::PreparationContext::RemoteRequest,
    )
    .unwrap();
    assert!(selected.prepare(image, Some(toolchain)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_prepares_execution_and_clippy_without_running_project_code() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_prepares_execution_and_clippy_without_running_project_code",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let tools = fixture.path().join("tools");
    fs::create_dir(&tools).unwrap();
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    let workspace = fixture.path().join("workspace");
    let seed = fixture.path().join("seed");
    for directory in [
        workspace.join("app/src/bin"),
        workspace.join("app/examples"),
        workspace.join("app/tests"),
        workspace.join("app/benches"),
        workspace.join("host-helper/src"),
        workspace.join("dev-helper/src"),
        workspace.join("unselected/src/bin"),
        seed.join("home"),
        seed.join("cargo-home"),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers=['app','host-helper','dev-helper','unselected']\n\
         default-members=['app']\nresolver='2'\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/Cargo.toml"),
        "[package]\nname='selected-app'\nversion='0.1.0'\nedition='2021'\ndefault-run='chosen'\n\
         [dependencies]\nrabs-selection-missing={version='=1.0.0',optional=true}\n\
         [features]\nremote=['dep:rabs-selection-missing']\n\
         [build-dependencies]\nhost-helper={path='../host-helper'}\n\
         [dev-dependencies]\ndev-helper={path='../dev-helper'}\n\
         [[bin]]\nname='chosen'\npath='src/main.rs'\n\
         [[bin]]\nname='other'\npath='src/bin/other.rs'\nrequired-features=['remote']\n\
         [[bench]]\nname='measure'\nharness=false\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/src/lib.rs"),
        "/// A selected documentation test.\n/// ```\n/// assert_eq!(2 + 2, 4);\n/// ```\n\
         pub fn ready() {}\n#[test] fn selected_test() { panic!(\"must not execute\"); }\n",
    )
    .unwrap();
    for path in [
        "app/src/main.rs",
        "app/src/bin/other.rs",
        "app/examples/demo.rs",
        "app/benches/measure.rs",
        "unselected/src/main.rs",
        "unselected/src/bin/alternate.rs",
    ] {
        fs::write(
            workspace.join(path),
            "fn main() { panic!(\"planning must not execute a project program\"); }\n",
        )
        .unwrap();
    }
    fs::write(
        workspace.join("app/tests/integration.rs"),
        "#[test] fn selected_test() { panic!(\"planning must not execute tests\"); }\n",
    )
    .unwrap();
    // Any attempt to compile, let alone execute, the selected build script
    // fails. These successes therefore require Cargo's nonexecuting graph path.
    fs::write(
        workspace.join("app/build.rs"),
        "compile_error!(\"planning must not compile project code\");\n\
         fn main() { panic!(\"planning must not execute build scripts\"); }\n",
    )
    .unwrap();
    for name in ["host-helper", "dev-helper"] {
        fs::write(
            workspace.join(name).join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
        )
        .unwrap();
        fs::write(
            workspace.join(name).join("src/lib.rs"),
            "pub fn ready() {}\n",
        )
        .unwrap();
    }
    fs::write(
        workspace.join("unselected/Cargo.toml"),
        "[package]\nname='unselected'\nversion='0.1.0'\nedition='2021'\n\
         [dependencies]\nrabs-selection-missing='=1.0.0'\n",
    )
    .unwrap();
    let approved = seed.join("cargo-home");
    let archive = archive();
    seed_index(&approved, &archive);
    cargo_output(
        &cargo,
        toolchain,
        &workspace,
        &seed,
        &["generate-lockfile", "--offline"],
    )
    .unwrap();
    let metadata: Value = serde_json::from_slice(
        &cargo_output(
            &cargo,
            toolchain,
            &workspace,
            &seed,
            &[
                "metadata",
                "--format-version=1",
                "--no-deps",
                "--locked",
                "--offline",
            ],
        )
        .unwrap(),
    )
    .unwrap();
    let image = capture(&workspace);
    for (command, extra) in [
        ("clippy", vec![]),
        (
            "clippy",
            vec![
                "--all-targets",
                "--no-deps",
                "--target=x86_64-unknown-linux-gnu",
                "--",
                "-D",
                "warnings",
                "-Aclippy::needless_return",
            ],
        ),
        ("test", vec![]),
        ("test", vec!["--no-run", "--all-targets"]),
        ("test", vec!["--doc"]),
        (
            "test",
            vec![
                "--test",
                "integration",
                "needle=value",
                "--",
                "--no-run",
                "--unit-graph",
                "",
            ],
        ),
        (
            "test",
            vec!["--workspace", "--exclude", "unselected", "--no-run"],
        ),
        ("bench", vec![]),
        ("bench", vec!["--no-run", "--bench", "measure"]),
        (
            "bench",
            vec![
                "--bench",
                "measure",
                "needle=value",
                "--",
                "--no-run",
                "line\nvalue",
            ],
        ),
        ("run", vec![]),
        (
            "run",
            vec![
                "--package",
                "selected-app@0.1.0",
                "--",
                "--no-run",
                "--unit-graph",
                "",
            ],
        ),
        ("run", vec!["--bin", "chosen"]),
        (
            "run",
            vec![
                "--package",
                "selected-app",
                "--example",
                "demo",
                "--",
                "literal program argument",
            ],
        ),
    ] {
        let input = request(command, &extra);
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &input,
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        let (retained, files) = selected
            .prepare(Arc::clone(&image), Some(toolchain))
            .unwrap_or_else(|error| panic!("{command} {extra:?}: {error}"));
        assert!(files.iter().all(|path| !path.ends_with(".crate")));
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            "app/Cargo.toml",
            "app/build.rs",
            "app/src/lib.rs",
            "app/src/main.rs",
            "app/src/bin/other.rs",
            "app/examples/demo.rs",
            "app/tests/integration.rs",
            "app/benches/measure.rs",
            "host-helper/Cargo.toml",
            "dev-helper/Cargo.toml",
            "unselected/Cargo.toml",
        ] {
            assert_eq!(
                retained.file_bytes("workspace", path),
                image.file_bytes("workspace", path)
            );
        }
        let selection =
            SelectedCommand::parse(&input, "Cargo.toml", PreparationContext::RemoteRequest)
                .unwrap();
        let package_id = selection.run_package().map(|package| {
            String::from_utf8(
                cargo_output(
                    &cargo,
                    toolchain,
                    &workspace,
                    &seed,
                    &["pkgid", "--package", package, "--locked", "--offline"],
                )
                .unwrap(),
            )
            .unwrap()
        });
        let mut arguments = selection
            .graph_arguments(&metadata, package_id.as_deref().map(str::trim))
            .unwrap();
        arguments.extend(
            [
                "--locked",
                "--offline",
                "--unit-graph",
                "-Zunstable-options",
            ]
            .map(String::from),
        );
        arguments.extend(selection.graph_tail_arguments().unwrap());
        let graph: Value = serde_json::from_slice(
            &cargo_output(
                &cargo,
                toolchain,
                &workspace,
                &seed,
                &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
            )
            .unwrap(),
        )
        .unwrap();
        let units = selected_units(
            &graph,
            selection.command,
            &PreparationControl::uncontrolled(),
        )
        .unwrap();
        assert!(
            units
                .iter()
                .any(|unit| unit["pkg_id"].as_str().unwrap().contains("host-helper"))
        );
        assert!(units.iter().any(|unit| unit["mode"] == "run-custom-build"));
        assert!(
            units
                .iter()
                .all(|unit| !unit["pkg_id"].as_str().unwrap().contains(DEPENDENCY))
        );
        if command == "run" {
            let roots = graph["roots"].as_array().unwrap();
            assert_eq!(roots.len(), 1);
            let root = &graph["units"][roots[0].as_u64().unwrap() as usize];
            assert_eq!(
                root["target"]["name"],
                if extra.contains(&"--example") {
                    "demo"
                } else {
                    "chosen"
                }
            );
        }
        if matches!(command, "test" | "bench")
            || extra.contains(&"--example")
            || extra.contains(&"--all-targets")
        {
            assert!(
                units
                    .iter()
                    .any(|unit| unit["pkg_id"].as_str().unwrap().contains("dev-helper"))
            );
        }
    }
    let selected_missing = [
        (
            "clippy",
            vec!["--all-features", "--no-deps", "--", "-Dwarnings"],
        ),
        ("test", vec!["--all-features"]),
        ("bench", vec!["--all-features"]),
        ("run", vec!["--bin", "other", "--features", "remote"]),
        (
            "run",
            vec!["--package", "unselected", "--bin", "unselected"],
        ),
    ];
    for (command, extra) in &selected_missing {
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &request(command, extra),
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        assert!(
            selected
                .prepare(Arc::clone(&image), Some(toolchain))
                .is_err(),
            "{command} {extra:?}"
        );
    }
    let cache = approved.join("registry/cache").join(NAMESPACE);
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join(format!("{DEPENDENCY}-1.0.0.crate")), archive).unwrap();
    for (command, extra) in &selected_missing {
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &request(command, extra),
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        let (_, files) = selected
            .prepare(Arc::clone(&image), Some(toolchain))
            .unwrap();
        assert!(
            files
                .iter()
                .any(|path| path.ends_with("/rabs-selection-missing-1.0.0.crate"))
        );
    }
    let ambiguous = CargoSource::parse_request(
        &source(&approved, true),
        &request("run", &["--package", "unselected"]),
        PreparationContext::RemoteRequest,
    )
    .unwrap();
    assert!(
        ambiguous
            .prepare(image, Some(toolchain))
            .unwrap_err()
            .to_string()
            .contains("cannot determine one binary")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn installed_cargo_selected_graph_retains_full_git_owners_and_checkouts() {
    if super::super::ran_in_private_tmp(
        module_path!(),
        "installed_cargo_selected_graph_retains_full_git_owners_and_checkouts",
    ) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let tools = fixture.path().join("tools");
    let repository = fixture.path().join("git-repository");
    fs::create_dir(&tools).unwrap();
    fs::create_dir_all(repository.join("src")).unwrap();
    fs::write(
        repository.join("Cargo.toml"),
        "[package]\nname='git-helper'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        repository.join("src/lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )
    .unwrap();
    let cargo = super::super::local_tool("cargo", &tools).unwrap();
    let toolchain = cargo.parent().unwrap().parent().unwrap();
    let git = super::super::local_tool("git", &tools).unwrap();
    for args in [
        vec!["init", "--initial-branch=main"],
        vec!["add", "Cargo.toml", "src/lib.rs"],
        vec![
            "-c",
            "user.name=RABS fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
        vec!["tag", "release+tag"],
    ] {
        let mut command = Command::new(&git);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(&repository)
            .args(args);
        super::super::bounded_command(
            command,
            fixture.path(),
            std::time::Duration::from_secs(30),
            OUTPUT_LIMIT,
        )
        .unwrap();
    }
    for (name, selector, refused) in [
        ("default", "", false),
        ("branch", ",branch='main'", false),
        ("encoded", ",tag='release+tag'", true),
    ] {
        let case = fixture.path().join(name);
        let workspace = case.join("workspace");
        let seed = case.join("seed");
        for directory in [
            workspace.join("src"),
            seed.join("home"),
            seed.join("cargo-home"),
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        let manifest = format!(
            "[package]\nname='selected-git-app'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\ngit-helper={{git='file://{}'{selector}}}\n",
            repository.display(),
        );
        fs::write(workspace.join("Cargo.toml"), &manifest).unwrap();
        fs::write(
            workspace.join("src/lib.rs"),
            "pub fn ready() -> u32 { git_helper::answer() }\n",
        )
        .unwrap();
        // The only source before seeding is a local file:// repository. No
        // registry server or network access is needed to populate Git objects.
        cargo_output(&cargo, toolchain, &workspace, &seed, &["generate-lockfile"]).unwrap();
        let approved = seed.join("cargo-home");
        seed_index(&approved, &archive());
        fs::write(workspace.join("Cargo.toml"), format!(
            "{manifest}\n[target.'cfg(windows)'.dependencies]\nrabs-selection-missing='=1.0.0'\n",
        )).unwrap();
        cargo_output(
            &cargo,
            toolchain,
            &workspace,
            &seed,
            &["generate-lockfile", "--offline"],
        )
        .unwrap();
        cargo_output(
            &cargo,
            toolchain,
            &workspace,
            &seed,
            &["check", "--locked", "--offline"],
        )
        .unwrap();
        let image = capture(&workspace);
        let selected = CargoSource::parse_request(
            &source(&approved, true),
            &request("check", &[]),
            PreparationContext::RemoteRequest,
        )
        .unwrap();
        let result = selected.prepare(Arc::clone(&image), Some(toolchain));
        if refused {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("ambiguous encoded selector")
            );
        } else {
            let (_, files) = result.unwrap();
            assert!(
                files
                    .iter()
                    .any(|path| path.starts_with("rabs-cargo-home/git/db/"))
            );
            assert!(
                files
                    .iter()
                    .all(|path| !path.contains("git/checkouts/") && !path.ends_with(".crate"))
            );
            let selected = CargoSource::parse_request(
                &source(&approved, true),
                &request("build", &[]),
                PreparationContext::RemoteRequest,
            )
            .unwrap();
            selected
                .prepare(Arc::clone(&image), Some(toolchain))
                .unwrap();
        }
    }
}

#[test]
fn selected_local_versions_bind_declared_inherited_and_default_manifest_identity() {
    let fixture = tempfile::tempdir().unwrap();
    for mode in ["literal", "inherited", "default"] {
        let root = fixture.path().join(mode);
        let old_version = if mode == "default" { "0.0.0" } else { "0.1.0" };
        fs::create_dir_all(root.join("app/src")).unwrap();
        fs::write(root.join("app/Cargo.toml"),
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\nold={package='helper',path='../helper-old'}\nnew={package='helper',path='../helper-new'}\n").unwrap();
        fs::write(root.join("app/src/lib.rs"), "").unwrap();
        for (directory, version) in [("helper-old", old_version), ("helper-new", "9.0.0")] {
            fs::create_dir_all(root.join(directory).join("src")).unwrap();
            let version = if mode == "inherited" {
                format!(
                    "version={{workspace=true}}\nedition='2021'\n[workspace.package]\nversion='{version}'\n"
                )
            } else if mode == "default" && directory == "helper-old" {
                "edition='2021'\n".to_owned()
            } else {
                format!("version='{version}'\nedition='2021'\n")
            };
            fs::write(
                root.join(directory).join("Cargo.toml"),
                format!("[package]\nname='helper'\n{version}"),
            )
            .unwrap();
            fs::write(root.join(directory).join("src/lib.rs"), "").unwrap();
        }
        fs::write(
            root.join("app/Cargo.lock"),
            format!(
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\n\
             [[package]]\nname='helper'\nversion='{old_version}'\n\
             [[package]]\nname='helper'\nversion='9.0.0'\n"
            ),
        )
        .unwrap();
        let image = capture(&root);
        let selection = SelectedCommand {
            manifest: "app/Cargo.toml".into(),
            command: CompilationCommand::Check,
            selection: CompilationSelection::default(),
            environment: Vec::new(),
            jobs: None,
        };
        let app = unit(&root, "app", "app", &[1, 2]);
        let mut old = unit(&root, "helper", "helper-old", &[]);
        old["pkg_id"] = json!(format!(
            "path+file://{}/helper-old#helper@{old_version}",
            root.display()
        ));
        let mut new = unit(&root, "helper", "helper-new", &[]);
        new["pkg_id"] = json!(format!(
            "path+file://{}/helper-new#helper@9.0.0",
            root.display()
        ));
        let graph = json!({"version":1,"units":[app.clone(),old,new],"roots":[0]});
        let metadata = json!({
            "version":1,"workspace_root":root.join("app"),
            "packages":[{"id":app["pkg_id"],"name":"app","version":"0.1.0","source":null,
                "manifest_path":root.join("app/Cargo.toml"),"targets":[app["target"]]}],
            "workspace_members":[app["pkg_id"]],"workspace_default_members":[app["pkg_id"]],"resolve":null,
        });
        validate_selected_graph(
            &image,
            &root,
            &selection,
            &metadata,
            &graph,
            SelectedSources::Local,
            &PreparationControl::uncontrolled(),
        )
        .unwrap();
        let mut forged = graph;
        forged["units"][1]["pkg_id"] = json!(format!(
            "path+file://{}/helper-old#helper@9.0.0",
            root.display(),
        ));
        let error = validate_selected_graph(
            &image,
            &root,
            &selection,
            &metadata,
            &forged,
            SelectedSources::Local,
            &PreparationControl::uncontrolled(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("retained manifest owner"),
            "{error}"
        );
    }
}
