use super::*;
// Submodule helpers exercised directly by the hook test suite (the submodules
// keep them `pub(super)`; they are test-only so they are imported here rather
// than re-exported into the non-test hook namespace).
use super::artifact_patterns::{
    expected_output_glob_list, get_artifact_patterns, get_custom_target_artifact_patterns,
    get_project_artifact_patterns, kind_produces_transferable_artifacts,
    sync_back_verified_zero_build_outputs, sync_back_verified_zero_package_archives,
};
use super::cargo_target_dir::{
    extract_cargo_target_dir_from_command_tokens, feature_set_for_command,
    parse_stale_target_reap_idle_hours, remote_cargo_pooled_target_dir_name,
    remote_cargo_target_dir_name, resolve_forwarded_cargo_target_dir_with_lookup,
    strip_cargo_target_dir_assignments_from_command_tokens,
    strip_cargo_target_dir_flags_from_command_tokens, target_reuse_disabled_from_value,
    target_triple_for_command,
};
use super::command_parsing::{
    cargo_custom_profile_output_dir, has_exact_flag, has_ignored_only_flag,
    is_filtered_test_command, job_estimate_is_default, parse_jobs_flag, parse_test_threads,
};
use super::daemon_ipc::{
    DEFAULT_DAEMON_RESPONSE_TIMEOUT_SECS, DEFAULT_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS,
    DEFAULT_JOB_WAIT_RESPONSE_TIMEOUT_SECS, daemon_response_timeout_for, longer_wait_advice_for,
    queue_when_busy_enabled_from, urlencoding_encode,
};
use super::dependency_closure::{
    DEPENDENCY_PREFLIGHT_CODE_MISSING, DEPENDENCY_PREFLIGHT_CODE_STALE,
    DEPENDENCY_PREFLIGHT_REMEDIATION_MISSING, DEPENDENCY_PREFLIGHT_REMEDIATION_STALE,
    DependencyPreflightCheck, SyncClosureMode, SyncClosurePlanEntry, SyncRootOutcome,
    build_dependency_preflight_report, build_remote_dependency_preflight_command,
    build_sync_closure_manifest, build_sync_closure_plan, canonicalize_sync_root_for_plan,
    cargo_package_source_entrypoints, cargo_workspace_member_source_entrypoints,
    dependency_preflight_checks_for_entry, dependency_preflight_timeout, is_within_sync_topology,
    parse_dependency_preflight_probe_output, synced_dependency_preflight_checks,
    verify_remote_dependency_manifests,
};
use super::fallback_selection::WorkerCapacitySnapshot;
use super::progress_reporting::BuildHeartbeatLoop;
use super::repo_updater::{
    auto_tune_repo_updater_contract, build_repo_sync_idempotency_key_for_command,
    collect_repo_updater_roots_and_specs, hydrate_repo_updater_auth_context_defaults,
    infer_repo_updater_auth_context_with_env_lookup, repo_updater_command_name,
};
use super::ssh::offload_remote_command_transport;
use super::timing_history::{
    MAX_TIMING_SAMPLES, ProjectTimingData, TimingEstimate, TimingHistory, TimingRecord,
    estimate_timing_for_build, record_build_timing, timing_cache,
};
use super::transfer_orchestration::{
    apply_source_sync_integrity_policy, source_sync_terminal_summary, wrap_command_with_telemetry,
};
use proptest::prelude::*;
use rch_common::mock::{
    self, MockConfig, MockRsyncConfig, clear_mock_overrides, set_mock_enabled_override,
    set_mock_rsync_config_override, set_mock_ssh_config_override,
};
use rch_common::test_guard;
use rch_common::{SelectionReason, TierDecision, ToolInput, classify_command_detailed};
use serial_test::serial;
use std::sync::OnceLock;
use tokio::io::BufReader as TokioBufReader;
use tokio::net::UnixListener;
use tokio::sync::Mutex;

#[tokio::test]
async fn queued_cancellation_replaces_hook_command_with_terminal_exit() {
    let reporter = HookReporter::new(OutputVisibility::None);
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::SelectionError("job_cancelled_before_start".into()),
        build_id: None,
        diagnostics: None,
    };
    assert!(selection_cancelled_before_start(&response));
    let output = handle_selection_response(
        response,
        "cargo build",
        &rch_common::RchConfig::default(),
        &reporter,
        None,
        Some(CompilationKind::CargoBuild),
        "queued",
        2,
    )
    .await;
    assert_eq!(delegated_command(&output), "exit 130");
    let busy = SelectionResponse {
        worker: None,
        reason: SelectionReason::AllWorkersBusy,
        build_id: None,
        diagnostics: None,
    };
    assert!(!selection_cancelled_before_start(&busy));
}

fn delegated_command(output: &HookOutput) -> &str {
    if let HookOutput::AllowWithModifiedCommand(modified) = output {
        &modified.hook_specific_output.updated_input.command
    } else {
        assert!(
            matches!(output, HookOutput::AllowWithModifiedCommand(_)),
            "expected AllowWithModifiedCommand"
        );
        ""
    }
}

fn init_clean_overlay_test_repo() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("create clean-overlay test repo");
    let root = temp.path();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "rch-test@example.invalid"],
        vec!["config", "user.name", "RCH Test"],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .status()
            .expect("run git setup command");
        assert!(status.success());
    }
    std::fs::create_dir_all(root.join("src")).expect("create src");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='overlay-fixture'\nversion='0.1.0'\n",
    )
    .expect("write manifest");
    std::fs::write(root.join("src/lib.rs"), "pub fn baseline() {}\n").expect("write source");
    let add = std::process::Command::new("git")
        .current_dir(root)
        .args(["add", "Cargo.toml", "src/lib.rs"])
        .status()
        .expect("git add fixture");
    assert!(add.success());
    let commit = std::process::Command::new("git")
        .current_dir(root)
        .args(["commit", "-q", "--no-gpg-sign", "-m", "fixture"])
        .status()
        .expect("git commit fixture");
    assert!(commit.success());
    temp
}

/// bd-iv12j: such a build uploads the committed version of a file, so that is
/// what comes back, and it must not replace uncommitted work.
#[tokio::test]
async fn a_build_from_a_commit_uploads_committed_versions_and_the_overlay() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    for name in ["tool.sh", "selected.sh", "same.sh"] {
        std::fs::write(root.join("bin").join(name), "committed").unwrap();
    }
    for args in [
        vec!["add", "bin"],
        vec!["commit", "-q", "--no-gpg-sign", "-m", "tools"],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(&root)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }
    std::fs::write(root.join("bin/selected.sh"), "in the overlay").unwrap();
    // Name, content, and whether the build gets something else than is here.
    let files = |prefix: &str, files: &[(&str, &str, bool)]| {
        files
            .iter()
            .map(|(name, text, differed_here)| {
                (
                    PathBuf::from(format!("{prefix}{name}")),
                    UploadedFile {
                        hash: blake3::hash(text.as_bytes()).to_hex().to_string(),
                        differed_here: *differed_here,
                    },
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let mut spec = prepare_clean_overlay_spec(
        &root,
        Some("HEAD".into()),
        true,
        vec![PathBuf::from("bin/selected.sh")],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    for (folder, prefix) in [("", "bin/"), ("bin", "")] {
        spec.invocation_directory = PathBuf::from(folder);
        let local = files(
            prefix,
            &[
                ("tool.sh", "uncommitted", false),
                ("same.sh", "committed", false),
                ("selected.sh", "in the overlay", false),
                ("untracked.sh", "untracked", false),
            ],
        );
        assert_eq!(
            spec.uploaded_hashes(local).await.unwrap(),
            files(
                prefix,
                &[
                    ("tool.sh", "committed", true),
                    ("same.sh", "committed", false),
                    ("selected.sh", "in the overlay", false),
                ],
            ),
            "started in '{folder}'"
        );
    }
}

#[tokio::test]
async fn clean_overlay_fixture_bytes_are_data_until_the_same_manifest_is_selected() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    let bad_build = b"[package]\nname='bad-build'\nversion='0.1.0'\nbuild='build.rs'\n";
    let bad_path = b"[package]\nname='bad-path'\nversion='0.1.0'\n[dependencies]\nforeign={path='/absolute/unpublished'}\n";
    for (name, bytes) in [
        ("build", bad_build.as_slice()),
        ("path", bad_path.as_slice()),
        ("opaque", &[0xff, 0xfe]),
    ] {
        let directory = root.join("fixtures").join(name);
        std::fs::create_dir_all(directory.join("src")).unwrap();
        std::fs::write(directory.join("Cargo.toml"), bytes).unwrap();
        std::fs::write(directory.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    }
    git_output(&root, &["add", "fixtures"]).await.unwrap();
    git_output(
        &root,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "retain negative fixture bytes",
        ],
    )
    .await
    .unwrap();
    let spec = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    validate_clean_overlay_cargo_sources(&root, &spec, "cargo check --all-targets")
        .await
        .unwrap();
    let selected = selected_clean_overlay_cargo_tree(&root, &spec, true)
        .await
        .unwrap();
    for (name, bytes, diagnostic) in [
        ("build", bad_build.as_slice(), "build.rs"),
        ("path", bad_path.as_slice(), "/absolute/unpublished"),
        ("opaque", &[0xff, 0xfe], "Cargo metadata"),
    ] {
        let relative = format!("fixtures/{name}/Cargo.toml");
        assert!(selected.contains_key(Path::new(&relative)));
        let error = validate_clean_overlay_cargo_sources(
            &root,
            &spec,
            &format!("cargo check --manifest-path {relative}"),
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains(diagnostic), "{error:#}");
        assert_eq!(std::fs::read(root.join(&relative)).unwrap(), bytes);
        assert_eq!(
            git_output_bytes(&root, &["cat-file", "blob", &format!("HEAD:{relative}")])
                .await
                .unwrap(),
            bytes
        );
    }
    validate_clean_overlay_cargo_sources(&root, &spec, "cargo check --all-targets")
        .await
        .unwrap();
}

#[tokio::test]
async fn clean_overlay_actual_manifest_selector_precedes_workspace_semantics() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='bad-root'\nversion='0.1.0'\nbuild='missing.rs'",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("nested/src")).unwrap();
    std::fs::write(
        root.join("nested/Cargo.toml"),
        "[package]\nname='standalone'\nversion='0.1.0'\n[workspace]",
    )
    .unwrap();
    std::fs::write(root.join("nested/src/lib.rs"), "pub fn standalone() {}\n").unwrap();
    git_output(&root, &["add", "Cargo.toml", "nested"])
        .await
        .unwrap();
    git_output(
        &root,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "independent nested workspace",
        ],
    )
    .await
    .unwrap();
    let spec = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert!(
        validate_clean_overlay_cargo_sources(&root, &spec, "cargo check")
            .await
            .unwrap_err()
            .to_string()
            .contains("missing.rs")
    );
    for command in [
        "cargo check --manifest-path nested/Cargo.toml",
        "cargo check --manifest-path=nested/Cargo.toml --config 'build.jobs=1'",
    ] {
        validate_clean_overlay_cargo_sources(&root, &spec, command)
            .await
            .unwrap();
    }
    assert!(
        validate_clean_overlay_cargo_sources(
            &root,
            &spec,
            "cargo check --manifest-path nested/Cargo.toml --manifest-path Cargo.toml"
        )
        .await
        .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_manifest_file_alias_does_not_replace_the_selected_source_base() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("fixtures/literal/src")).unwrap();
    std::fs::create_dir_all(root.join("fixtures/alias/src")).unwrap();
    std::fs::write(
        root.join("fixtures/literal/Cargo.toml"),
        "[package]\nname='literal'\nversion='0.1.0'\nbuild='build.rs'",
    )
    .unwrap();
    std::fs::write(root.join("fixtures/literal/build.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        root.join("fixtures/literal/src/lib.rs"),
        "pub fn literal() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("fixtures/alias/src/lib.rs"),
        "pub fn alias() {}\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        "../literal/Cargo.toml",
        root.join("fixtures/alias/Cargo.toml"),
    )
    .unwrap();
    git_output(&root, &["add", "fixtures"]).await.unwrap();
    git_output(
        &root,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "retain manifest alias fixture",
        ],
    )
    .await
    .unwrap();
    let spec = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    for command in [
        "cargo check",
        "cargo check --manifest-path fixtures/literal/Cargo.toml",
    ] {
        validate_clean_overlay_cargo_sources(&root, &spec, command)
            .await
            .unwrap();
    }
    let error = validate_clean_overlay_cargo_sources(
        &root,
        &spec,
        "cargo check --manifest-path fixtures/alias/Cargo.toml",
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("manifest file symlinks"),
        "{error:#}"
    );
}

#[tokio::test]
async fn clean_overlay_cargo_preflight_reads_selected_base_not_ambient_manifest() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    let good = git_output(&root, &["rev-parse", "HEAD"]).await.unwrap();
    let bad = "[package]\nname='overlay-fixture'\nversion='0.1.0'\n[dependencies]\nstale={path='../stale-sibling'}\n";
    std::fs::write(root.join("Cargo.toml"), bad).unwrap();
    git_output(&root, &["add", "Cargo.toml"]).await.unwrap();
    git_output(
        &root,
        &["commit", "-q", "--no-gpg-sign", "-m", "external dependency"],
    )
    .await
    .unwrap();
    // Ambient bytes disagree in the opposite direction from the selected base.
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='ambient'\nversion='0.1.0'\n",
    )
    .unwrap();
    let bad_spec = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let error = validate_clean_overlay_cargo_sources(&root, &bad_spec, "cargo test")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("stale-sibling"));
    let good_spec = prepare_clean_overlay_spec(&root, Some(good), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    validate_clean_overlay_cargo_sources(&root, &good_spec, "cargo test")
        .await
        .unwrap();
}

async fn retained_clean_overlay_sibling_fixture() -> (PathBuf, PathBuf, PathBuf) {
    let parent = tempfile::tempdir().unwrap().keep();
    let app = parent.join("app");
    let dep = parent.join("dep");
    for (root, manifest) in [
        (
            &app,
            "[package]\nname='app'\nversion='0.1.0'\n[workspace]\n[dependencies]\ndep={path='../dep'}\n",
        ),
        (
            &dep,
            "[package]\nname='dep'\nversion='0.1.0'\n[workspace]\n",
        ),
    ] {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
        git_output(root, &["init", "-q", "-b", "main"])
            .await
            .unwrap();
        git_output(root, &["config", "user.email", "rch-test@example.invalid"])
            .await
            .unwrap();
        git_output(root, &["config", "user.name", "RCH Test"])
            .await
            .unwrap();
        git_output(root, &["config", "core.hooksPath", "/dev/null"])
            .await
            .unwrap();
        git_output(root, &["add", "Cargo.toml", "src/lib.rs"])
            .await
            .unwrap();
        git_output(
            root,
            &[
                "commit",
                "-q",
                "--no-gpg-sign",
                "-m",
                "selected sibling fixture",
            ],
        )
        .await
        .unwrap();
    }
    (parent, app, dep)
}

#[tokio::test]
async fn clean_overlay_dependency_binding_captures_committed_tree_and_ignores_peer_dirt() {
    let _guard = test_guard!();
    let (_retained_parent, app, dep) = retained_clean_overlay_sibling_fixture().await;
    let commit = git_output(&dep, &["rev-parse", "HEAD"]).await.unwrap();
    let tree = git_output(&dep, &["rev-parse", "HEAD^{tree}"])
        .await
        .unwrap();
    std::fs::write(
        dep.join("Cargo.toml"),
        "[dependencies]\nambient={path='../unselected'}\n",
    )
    .unwrap();
    std::fs::write(dep.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    let mut spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert!(
        validate_clean_overlay_cargo_sources(&app, &spec, "cargo test")
            .await
            .is_err()
    );
    bind_clean_overlay_dependencies(&app, &mut spec, &["../dep=HEAD".into()])
        .await
        .unwrap();
    assert_eq!(spec.primary_directory.as_deref(), Some(Path::new("app")));
    assert_eq!(spec.dependencies.len(), 1);
    assert_eq!(spec.dependencies[0].1.base_commit, commit);
    assert_eq!(spec.dependencies[0].1.tree_object, tree);
    validate_clean_overlay_cargo_sources(&app, &spec, "cargo test")
        .await
        .unwrap();
    // Moving the symbolic revision after admission cannot change selected bytes.
    git_output(&dep, &["add", "Cargo.toml", "src/lib.rs"])
        .await
        .unwrap();
    git_output(
        &dep,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "different later HEAD",
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        git_output(&dep, &["rev-parse", "HEAD"]).await.unwrap(),
        commit
    );
    validate_clean_overlay_cargo_sources(&app, &spec, "cargo test")
        .await
        .unwrap();
    let selected = selected_clean_overlay_cargo_tree(&dep, &spec.dependencies[0].1, true)
        .await
        .unwrap();
    assert!(
        matches!(selected.get(Path::new("Cargo.toml")), Some(rch_common::cargo_path_deps::SelectedCargoEntry::File(Some(text))) if !text.contains("unselected"))
    );
    let receipt = spec.execution_receipt();
    assert!(
        receipt.contains(&format!("commit={commit} tree={tree}")),
        "{receipt}"
    );
    assert!(
        receipt.contains(&format!(
            "dependency-root={}",
            dep.canonicalize().unwrap().display()
        )),
        "{receipt}"
    );
}

#[tokio::test]
async fn clean_overlay_subdirectory_dependency_bindings_resolve_from_caller_directory() {
    let _guard = test_guard!();
    let (_parent, app, dep) = retained_clean_overlay_sibling_fixture().await;
    let cwd = app.join("src");
    let mut spec = prepare_clean_overlay_spec(&cwd, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    bind_clean_overlay_dependencies(&cwd, &mut spec, &["../../dep=HEAD".into()])
        .await
        .unwrap();
    assert_eq!(spec.repository_root, std::fs::canonicalize(&app).unwrap());
    assert_eq!(spec.dependencies[0].0, std::fs::canonicalize(&dep).unwrap());
    assert_eq!(spec.primary_directory.as_deref(), Some(Path::new("app")));
    for command in ["cargo check", "cargo check --manifest-path ../Cargo.toml"] {
        validate_clean_overlay_cargo_sources(&app, &spec, command)
            .await
            .unwrap();
    }
    let mut wrong = prepare_clean_overlay_spec(&cwd, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert!(
        bind_clean_overlay_dependencies(&cwd, &mut wrong, &["../dep=HEAD".into()])
            .await
            .is_err()
    );
    assert!(
        validate_clean_overlay_cargo_sources(
            &app,
            &spec,
            "cargo check --manifest-path ../../../Cargo.toml"
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn clean_overlay_dependency_bindings_refuse_duplicate_non_sibling_and_missing_revisions() {
    let _guard = test_guard!();
    let (parent, app, _dep) = retained_clean_overlay_sibling_fixture().await;
    std::fs::create_dir_all(app.join("nested")).unwrap();
    std::fs::create_dir_all(parent.join("other/deep")).unwrap();
    for bindings in [
        vec!["../dep=HEAD", "../dep=HEAD"],
        vec![".=HEAD"],
        vec!["nested=HEAD"],
        vec!["../other/deep=HEAD"],
        vec!["../dep=missing-ref"],
        vec!["../dep"],
        vec!["../dep="],
    ] {
        let mut spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .unwrap()
            .unwrap();
        let arguments = bindings
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>();
        assert!(
            bind_clean_overlay_dependencies(&app, &mut spec, &arguments)
                .await
                .is_err(),
            "{bindings:?}"
        );
    }
}

#[tokio::test]
async fn clean_overlay_dependency_binding_still_rejects_unbound_transitive_root() {
    let _guard = test_guard!();
    let (_retained_parent, app, dep) = retained_clean_overlay_sibling_fixture().await;
    std::fs::write(dep.join("Cargo.toml"), "[package]\nname='dep'\nversion='0.1.0'\n[workspace]\n[dependencies]\nunbound={path='../third'}\n").unwrap();
    git_output(&dep, &["add", "Cargo.toml"]).await.unwrap();
    git_output(
        &dep,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "unbound transitive sibling",
        ],
    )
    .await
    .unwrap();
    let mut spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    bind_clean_overlay_dependencies(&app, &mut spec, &["../dep=HEAD".into()])
        .await
        .unwrap();
    let error = validate_clean_overlay_cargo_sources(&app, &spec, "cargo test")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("third"), "{error:#}");
}

#[tokio::test]
async fn clean_overlay_cargo_preflight_honors_selected_manifest_overlay() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::write(root.join("Cargo.toml"), "[package]\nname='overlay-fixture'\nversion='0.1.0'\n[dependencies]\nstale={path='../stale-sibling'}\n").unwrap();
    let base = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    validate_clean_overlay_cargo_sources(&root, &base, "cargo check")
        .await
        .unwrap();
    let overlay = prepare_clean_overlay_spec(
        &root,
        Some("HEAD".into()),
        true,
        vec![PathBuf::from("Cargo.toml")],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    let error = validate_clean_overlay_cargo_sources(&root, &overlay, "cargo check")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("stale-sibling"));
}

#[tokio::test]
async fn clean_overlay_cargo_preflight_checks_cli_paths_and_inline_config() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir(root.join(".cargo")).unwrap();
    // Selected config text must not be admitted as a manifest. Its unknown
    // package/dependencies keys are not dependency declarations in a config.
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[package]\nname='wrong-kind'\n[dependencies]\nstale={path='../outside'}\n",
    )
    .unwrap();
    let spec = prepare_clean_overlay_spec(
        &root,
        Some("HEAD".into()),
        true,
        vec![PathBuf::from(".cargo/config.toml")],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    for command in [
        "cargo test --manifest-path Cargo.toml",
        "cargo test --config 'build.build-dir=\"/managed later\"'",
        "cargo test -- --manifest-path ../ignored-test-argument",
    ] {
        validate_clean_overlay_cargo_sources(&root, &spec, command)
            .await
            .unwrap();
    }
    for command in [
        "cargo test --manifest-path ../outside/Cargo.toml",
        "cargo test --manifest-path .cargo/config.toml",
        "cargo test --config 'paths=[\"../outside\"]'",
        "cargo test --config ../outside/config.toml",
        "cargo -C ../outside test",
        "env --chdir=../outside cargo test",
    ] {
        assert!(
            validate_clean_overlay_cargo_sources(&root, &spec, command)
                .await
                .is_err(),
            "{command}"
        );
    }
}

#[tokio::test]
async fn clean_overlay_spec_accepts_base_only_and_resolves_commit() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let spec =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], true)
            .await
            .expect("prepare base-only clean overlay")
            .expect("clean-overlay spec");
    assert!(spec.is_base_only());
    assert!(matches!(spec.base_commit().len(), 40 | 64));
    assert!(
        spec.base_commit()
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    );
}

#[tokio::test]
async fn clean_overlay_subdirectory_keeps_full_root_and_literal_manifest_semantics() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("crates/app/src")).unwrap();
    std::fs::write(
        root.join("crates/app/Cargo.toml"),
        "[package]\nname='nested-app'\nversion='0.1.0'\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/app/src/lib.rs"), "pub fn nested() {}\n").unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    // This nearer manifest is deliberately outside the selected source. Cargo
    // on the materialized snapshot must still discover crates/app/Cargo.toml.
    std::fs::write(root.join("crates/app/src/Cargo.toml"), "not valid TOML").unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn selected_overlay() {}\n").unwrap();
    let spec = prepare_clean_overlay_spec(
        &root.join("crates/app/src"),
        Some("HEAD".into()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(spec.repository_root, std::fs::canonicalize(&root).unwrap());
    assert_eq!(spec.invocation_directory, Path::new("crates/app/src"));
    assert_eq!(spec.overlay_paths(), &[PathBuf::from("src/lib.rs")]);
    assert!(
        spec.execution_receipt()
            .contains("invocation-directory=crates/app/src")
    );
    for command in [
        "cargo check",
        "cargo check --manifest-path ../Cargo.toml",
        "cargo check --manifest-path=../../../Cargo.toml",
        "cargo check --config 'paths=[\"../../..\"]'",
    ] {
        validate_clean_overlay_cargo_sources(&root, &spec, command)
            .await
            .unwrap_or_else(|error| panic!("{command}: {error:#}"));
    }
    for command in [
        "cargo check --manifest-path Cargo.toml",
        "cargo check --manifest-path ../../../../Cargo.toml",
        "cargo check --config 'paths=[\"../../../..\"]'",
        "cargo -C .. check",
        "env --chdir=.. cargo check",
    ] {
        assert!(
            validate_clean_overlay_cargo_sources(&root, &spec, command)
                .await
                .is_err(),
            "must refuse unselected command: {command}"
        );
    }
    let root_spec = prepare_clean_overlay_spec(
        &root,
        Some("HEAD".into()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(root_spec.overlay_fingerprint(), spec.overlay_fingerprint());
    assert_ne!(
        selection_project_for_execution("app", Some(&root_spec), uuid::Uuid::from_u128(1), None),
        selection_project_for_execution("app", Some(&spec), uuid::Uuid::from_u128(1), None),
        "execution identity includes cwd even for identical source bytes"
    );
}

#[tokio::test]
async fn clean_overlay_subdirectory_requires_a_selected_exact_directory() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("unselected/nested")).unwrap();
    std::fs::write(
        root.join("unselected/nested/file"),
        "selected only by overlay",
    )
    .unwrap();
    let error = prepare_clean_overlay_spec(
        &root.join("unselected/nested"),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("absent from the selected"),
        "{error:#}"
    );
    prepare_clean_overlay_spec(
        &root.join("unselected/nested"),
        Some("HEAD".into()),
        true,
        vec![PathBuf::from("unselected/nested/file")],
        false,
    )
    .await
    .unwrap()
    .unwrap();

    std::fs::write(root.join("file-before"), "selected file").unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    std::fs::rename(root.join("file-before"), root.join("retained-file-before")).unwrap();
    std::fs::create_dir(root.join("file-before")).unwrap();
    std::fs::write(root.join("file-before/new"), "unselected directory").unwrap();
    let error = prepare_clean_overlay_spec(
        &root.join("file-before"),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("selected file or symlink"),
        "{error:#}"
    );
    std::fs::create_dir(root.join("trailing-space ")).unwrap();
    let error = prepare_clean_overlay_spec(
        &root.join("trailing-space "),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("whitespace"), "{error:#}");
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_subdirectory_refuses_a_selected_symlink_replaced_by_live_directory() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::os::unix::fs::symlink("src", root.join("selected-link")).unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    std::fs::rename(root.join("selected-link"), root.join("retained-link")).unwrap();
    std::fs::create_dir(root.join("selected-link")).unwrap();
    let error = prepare_clean_overlay_spec(
        &root.join("selected-link"),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("selected file or symlink"),
        "{error:#}"
    );
}

#[tokio::test]
async fn clean_overlay_subdirectory_discovers_only_selected_ancestor_toolchains() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("nested/src")).unwrap();
    std::fs::write(root.join("nested/src/input"), "selected directory").unwrap();
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel='stable'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("nested/rust-toolchain.toml"),
        "[toolchain]\nchannel='beta'\n",
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    std::fs::write(
        root.join("nested/rust-toolchain.toml"),
        "unselected broken toolchain",
    )
    .unwrap();
    std::fs::write(
        root.join("nested/src/rust-toolchain"),
        "unselected-nearer-toolchain",
    )
    .unwrap();
    let spec = prepare_clean_overlay_spec(
        &root.join("nested/src"),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        detect_clean_overlay_toolchain(&root, &spec)
            .await
            .unwrap()
            .unwrap()
            .rustup_toolchain(),
        parse_channel_string("beta").unwrap().rustup_toolchain()
    );
    // Execution and previews share precedence: an explicit command selector
    // wins over the clean base; without one, only the selected tree counts.
    for (command, expected) in [
        ("cargo check", "beta"),
        ("cargo +1.80.0 check", "1.80.0"),
        ("rustc main.rs", "beta"),
        ("rustc +1.80.0 main.rs", "1.80.0"),
        (
            "RUSTUP_TOOLCHAIN=stable rustc +nightly-2026-08-31 main.rs",
            "nightly-2026-08-31",
        ),
        (
            "env RUSTUP_TOOLCHAIN=nightly-2026-08-25 cargo check",
            "nightly-2026-08-25",
        ),
    ] {
        assert_eq!(
            resolve_command_toolchain(command, RequiredRuntime::Rust, Some(&root), Some(&spec))
                .await
                .unwrap()
                .unwrap()
                .rustup_toolchain(),
            expected,
            "{command}"
        );
    }
    for (command, runtime) in [
        ("env -u RUSTUP_TOOLCHAIN cargo check", RequiredRuntime::Rust),
        ("cargo +--help check", RequiredRuntime::Rust),
        ("sh -c 'cargo +nightly check'", RequiredRuntime::None),
        ("go build ./...", RequiredRuntime::Go),
    ] {
        assert!(
            resolve_command_toolchain(command, runtime, Some(&root), Some(&spec))
                .await
                .unwrap()
                .is_none(),
            "{command} must not borrow the project's Rust toolchain"
        );
    }
    // A directory overlay selects its toolchain files too, including the
    // legacy filename whose precedence is the same as rustup's own search.
    std::fs::write(
        root.join("nested/rust-toolchain.toml"),
        "[toolchain]\nchannel='stable'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("nested/src/rust-toolchain"),
        "nightly-2026-08-31\n",
    )
    .unwrap();
    let overlay = prepare_clean_overlay_spec(
        &root.join("nested/src"),
        Some("HEAD".into()),
        true,
        vec!["nested".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        detect_clean_overlay_toolchain(&root, &overlay)
            .await
            .unwrap()
            .unwrap()
            .rustup_toolchain(),
        parse_channel_string("nightly-2026-08-31")
            .unwrap()
            .rustup_toolchain()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clean_overlay_subdirectory_real_git_archive_and_cargo_preserve_selected_cwd() {
    use std::io::Read as _;

    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    std::fs::create_dir_all(root.join("crates/app/src")).unwrap();
    std::fs::create_dir(root.join(".cargo")).unwrap();
    std::fs::write(
        root.join("crates/app/Cargo.toml"),
        "[package]\nname='selected_nested_app'\nversion='0.1.0'\nedition='2024'\n[workspace]\n[[bin]]\nname='nested'\npath='src/main.rs'\n",
    ).unwrap();
    std::fs::write(
        root.join("crates/app/src/main.rs"),
        "fn main() { assert_eq!(env!(\"RCH_SELECTED_ANCESTOR\"), \"selected\"); }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app/src/lib.rs"),
        "#[test] fn inherited_config() { assert_eq!(env!(\"RCH_SELECTED_ANCESTOR\"), \"selected\"); assert_eq!(env!(\"RCH_LITERAL_ARGUMENT\"), \"spaces $ ;\"); }\n",
    ).unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "compile_error!(\"wrong manifest selected\");\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[env]\nRCH_SELECTED_ANCESTOR='selected'\n",
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[env]\nRCH_SELECTED_ANCESTOR='dirty'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app/src/Cargo.toml"),
        "unselected manifest trap",
    )
    .unwrap();
    let spec = prepare_clean_overlay_spec(
        &root.join("crates/app/src"),
        Some("HEAD".into()),
        true,
        vec![],
        true,
    )
    .await
    .unwrap()
    .unwrap();
    let archive =
        TransferPipeline::create_selected_git_archive(&root, spec.base_commit(), &[], &[])
            .await
            .unwrap();
    // The Cargo configuration guard below refuses a `.cargo/config*` in any
    // ancestor of the selected root. rch points TMPDIR inside the project it
    // builds, and this repository has a `.cargo/config.toml`, so a default temp
    // dir fails every case with RCH-E413 when this test runs through rch.
    let storage = tempfile::Builder::new()
        .prefix("rch-clean-overlay-subdirectory-")
        .tempdir_in("/tmp")
        .unwrap()
        .keep();
    let selected_root = storage.join("selected source");
    std::fs::create_dir(&selected_root).unwrap();
    tar::Archive::new(archive.reopen().unwrap())
        .unpack(&selected_root)
        .unwrap();
    assert!(!selected_root.join(".git").exists());
    assert!(!selected_root.join("crates/app/src/Cargo.toml").exists());
    let remote_cwd = PathBuf::from(spec.remote_invocation_root(selected_root.to_str().unwrap()));
    let cargo_home = storage.join("cargo-home");
    let bin = storage.join("bin");
    std::fs::create_dir(&cargo_home).unwrap();
    std::fs::create_dir(&bin).unwrap();
    let mut cargo = PathBuf::from(env!("CARGO"));
    if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
        && std::fs::read_to_string(&cargo)
            .unwrap()
            .lines()
            .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
    {
        cargo.set_file_name("cargo-rch-real");
    }
    let mut magic = [0; 4];
    std::fs::File::open(&cargo)
        .unwrap()
        .read_exact(&mut magic)
        .unwrap();
    assert_eq!(&magic, b"\x7fELF", "fixture requires native Cargo");
    let cargo_bin = cargo.parent().unwrap();
    std::os::unix::fs::symlink(&cargo, bin.join("cargo")).unwrap();
    let path = std::env::join_paths([
        bin,
        cargo_bin.to_path_buf(),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
    ])
    .unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);
    let target = storage.join("managed-target");
    for (explicit, caller_json) in [(false, false), (true, false), (true, true)] {
        let mut tokens = if caller_json {
            vec![
                "cargo".to_owned(),
                "build".into(),
                "--offline".into(),
                "--bin".into(),
                "nested".into(),
                "--package=selected_nested_app".into(),
                "--message-format=json".into(),
            ]
        } else {
            vec![
                "cargo".to_owned(),
                "test".into(),
                "--offline".into(),
                "--lib".into(),
            ]
        };
        if explicit {
            tokens.extend(["--manifest-path".into(), "../Cargo.toml".into()]);
        }
        tokens.extend(["--target-dir".into(), "../../../returned-target".into()]);
        if !caller_json {
            tokens.extend([
                "--config".into(),
                "env.RCH_LITERAL_ARGUMENT='spaces $ ;'".into(),
            ]);
        }
        let command = join_exec_command(&tokens);
        validate_clean_overlay_cargo_sources(&root, &spec, &command)
            .await
            .unwrap();
        let local_target = resolve_forwarded_cargo_target_dir_with_lookup(
            Some(CompilationKind::CargoTest),
            &spec.invocation_root(),
            &reporter,
            |_| None,
            Some(&tokens),
        )
        .unwrap();
        assert_eq!(
            local_target,
            spec.invocation_root().join("../../../returned-target")
        );
        let rewritten = rewrite_cargo_target_dir_command_for_remote(
            &command,
            Some(&tokens),
            Some(&local_target),
            &reporter,
        );
        let plan =
            cargo_target_dir::ManagedCargoCommand::new(&rewritten, Some(target.to_str().unwrap()))
                .unwrap();
        let guarded = cargo_target_dir::guard_clean_overlay_cargo_config(
            plan.execution_command(),
            selected_root.to_str().unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new("/usr/bin/timeout")
            .args(["--kill-after=5", "120", "/bin/sh", "-c", &guarded])
            .current_dir(&remote_cwd)
            .env_clear()
            .env("PATH", &path)
            .env("HOME", &storage)
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_TARGET_DIR", &target)
            .env("CARGO_BUILD_JOBS", "1")
            .env("RUSTC", cargo_bin.join("rustc"))
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("RCH_CARGO_WRAPPER_BYPASS", "1")
            .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
            .output()
            .unwrap();
        std::fs::write(
            storage.join(format!("cargo-{explicit}-{caller_json}.stdout")),
            &output.stdout,
        )
        .unwrap();
        std::fs::write(
            storage.join(format!("cargo-{explicit}-{caller_json}.stderr")),
            &output.stderr,
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{output:?}; retained {}",
            storage.display()
        );
        if caller_json {
            let capture = cargo_output_contract::CargoOutputCapture::for_command(
                Some(CompilationKind::CargoBuild),
                &command,
            )
            .unwrap();
            let packages = artifact_patterns::cargo_bins::caller_packages(
                Some(CompilationKind::CargoBuild),
                &command,
            )
            .unwrap();
            assert!(
                capture
                    .validate_caller_metadata(
                        &output.stdout,
                        &[&target],
                        &[&selected_root],
                        &root,
                        Some(&packages),
                    )
                    .is_ok()
            );
            assert!(
                capture
                    .validate_caller_metadata(
                        &output.stdout,
                        &[&target],
                        &[&remote_cwd],
                        &spec.invocation_root(),
                        Some(&packages),
                    )
                    .is_err(),
                "cwd alone cannot map the actual ancestor manifest"
            );
        } else {
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
        }
    }
    // Cargo's classic layout keeps intermediates in `debug/deps`; its newer
    // build-dir layout keeps them per unit under `debug/build`. Either proves
    // the build used the managed target.
    let built = ["debug/deps", "debug/build"]
        .iter()
        .any(|dir| target.join(dir).is_dir());
    let listing = std::fs::read_dir(target.join("debug")).map(|entries| {
        entries
            .flatten()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>()
    });
    assert!(
        built,
        "no Cargo intermediates under {}: {listing:?}",
        target.display()
    );
    assert!(!selected_root.join("returned-target").exists());
    // Both trees are kept only for a failing run, whose messages name them.
    let _ = std::fs::remove_dir_all(&storage);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn clean_overlay_execution_receipt_names_the_resolved_base_and_content_fingerprint() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let first = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .expect("prepare first clean-overlay spec")
    .expect("first clean-overlay spec");
    let first_receipt = first.execution_receipt();
    assert!(first_receipt.contains(&format!("base={}", first.base_commit())));
    assert!(first_receipt.contains(&format!(
        "overlay-fingerprint={}",
        first.overlay_fingerprint()
    )));

    std::fs::write(repo.path().join("src/lib.rs"), "pub fn changed() {}\n")
        .expect("change selected overlay");
    let second = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .expect("prepare second clean-overlay spec")
    .expect("second clean-overlay spec");
    assert_ne!(first.execution_receipt(), second.execution_receipt());
}

#[test]
fn clean_overlay_selection_identity_is_source_bound_and_per_job() {
    let _guard = test_guard!();
    let spec = CleanOverlaySpec {
        repository_root: PathBuf::from("/fixture"),
        invocation_directory: PathBuf::new(),
        base_commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
        tree_object: "0123456789abcdef0123456789abcdef01234567".to_string(),
        overlay_paths: vec![PathBuf::from("src/lib.rs")],
        overlay_deletions: Vec::new(),
        overlay_fingerprint: "first-overlay-fingerprint".to_string(),
        overlay_copy: None,
        submodules: Vec::new(),
        dependencies: Vec::new(),
        primary_directory: None,
    };
    let identity = |spec: Option<&CleanOverlaySpec>, job: u128, pool: Option<&str>| {
        selection_project_for_execution("fixture-project", spec, uuid::Uuid::from_u128(job), pool)
    };
    assert_eq!(identity(None, 1, None), "fixture-project");

    let first = identity(Some(&spec), 2, None);
    let second_job = identity(Some(&spec), 3, None);
    let different_base = CleanOverlaySpec {
        base_commit: "fedcba9876543210fedcba9876543210fedcba98".to_string(),
        ..spec.clone()
    };
    let different_overlay = CleanOverlaySpec {
        overlay_fingerprint: "second-overlay-fingerprint".to_string(),
        ..spec.clone()
    };

    assert_ne!(
        first, second_job,
        "each clean-overlay job needs a new identity"
    );
    assert_ne!(
        first,
        identity(Some(&different_base), 2, None),
        "the immutable base must bind the selection identity"
    );
    assert_ne!(
        first,
        identity(Some(&different_overlay), 2, None),
        "the dirty overlay fingerprint must bind the selection identity"
    );

    // bd-ufkoa: the daemon can tell which builds use one source/target pair,
    // even from different commits. That is what decides the pair's directory.
    let worker = WorkerId::new("worker");
    let pair = |command: &str| {
        remote_cargo_pooled_target_dir_name(&worker, &spec.repository_root, None, command)
    };
    let shared_from = |project: &str, spec: &CleanOverlaySpec, job: u128, command: &str| {
        let pool = clean_overlay_pool(spec, None, command, true).expect("a pooled build");
        let job = uuid::Uuid::from_u128(job);
        let identity = selection_project_for_execution(project, Some(spec), job, Some(&pool));
        rch_common::pooled_target_key::overlay_build_pool(&identity)
            .expect("an overlay identity")
            .to_owned()
    };
    let shared = |spec: &CleanOverlaySpec, job: u128, command: &str| {
        shared_from("fixture-project", spec, job, command)
    };
    let check = "cargo check -p app";
    for (command, same) in [
        ("cargo test -p lib", true),
        ("cargo clippy --workspace", true),
        ("cargo check -p app --release", false),
        ("cargo check -p app --features extra", false),
    ] {
        assert_eq!(pair(command) == pair(check), same, "{command}");
        assert_eq!(
            shared(&different_base, 5, command) == shared(&spec, 4, check),
            same,
            "{command}"
        );
    }
    // Started from a folder of the repository, a build has another project name
    // but the same pair: the pair belongs to the Git root.
    let from_folder = CleanOverlaySpec {
        invocation_directory: PathBuf::from("crates/app"),
        ..spec.clone()
    };
    assert_eq!(
        shared_from("app", &from_folder, 7, check),
        shared(&spec, 4, check)
    );
    // These get a source and target of their own and must not be held back.
    assert_eq!(clean_overlay_pool(&spec, None, check, false), None);
    let windows = "cargo build --target x86_64-pc-windows-msvc";
    assert_eq!(clean_overlay_pool(&spec, None, windows, true), None);
    // A build from another set of sibling repositories has another pair.
    let with_sibling = CleanOverlaySpec {
        dependencies: vec![(PathBuf::from("/data/projects/sibling"), spec.clone())],
        ..spec.clone()
    };
    assert_ne!(shared(&with_sibling, 6, check), shared(&spec, 4, check));
}

#[tokio::test]
async fn clean_overlay_spec_requires_exactly_one_overlay_scope() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let missing =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], false)
            .await
            .expect_err("missing overlay scope must fail");
    assert!(missing.to_string().contains("exactly one"));

    let conflicting = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        true,
    )
    .await
    .expect_err("conflicting overlay scope must fail");
    assert!(conflicting.to_string().contains("exactly one"));
}

#[tokio::test]
async fn clean_overlay_spec_rejects_traversal_and_builds_the_admitted_files() {
    let _guard = test_guard!();
    assert!(normalize_clean_overlay_path(Path::new("../peer.rs")).is_err());
    assert!(normalize_clean_overlay_path(Path::new("/absolute.rs")).is_err());
    assert!(normalize_clean_overlay_path(Path::new(r"src\backslash.rs")).is_err());
    let non_ascii = normalize_clean_overlay_path(Path::new("src/caf\u{e9}.rs"))
        .expect_err("non-ASCII overlay paths must fail closed");
    assert!(non_ascii.to_string().contains("only ASCII"));

    let repo = init_clean_overlay_test_repo();
    let live = repo.path().join("src/lib.rs");
    std::fs::write(&live, "pub fn overlay() {}\n").expect("write overlay source");
    // Modes and times travel with the upload; a folder that its owner may not
    // write must not keep the copy from being removed.
    std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::set_permissions(
        repo.path().join("src"),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    let admitted_at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    std::fs::File::open(&live)
        .unwrap()
        .set_modified(admitted_at)
        .unwrap();
    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .expect("prepare clean overlay")
    .expect("clean-overlay spec");
    spec.verify_overlay_unchanged().expect("unchanged overlay");
    let copy = spec.overlay_root().to_path_buf();
    assert!(!copy.starts_with(repo.path()));
    let copied = std::fs::metadata(copy.join("src/lib.rs")).unwrap();
    assert_eq!(copied.permissions().mode() & 0o777, 0o640);
    assert_eq!(copied.modified().unwrap(), admitted_at);
    let private = std::fs::metadata(copy.parent().unwrap()).unwrap();
    assert_eq!(private.permissions().mode() & 0o777, 0o700);

    std::fs::write(&live, "pub fn changed_again() {}\n").expect("mutate overlay source");
    spec.verify_overlay_unchanged()
        .expect("an edit in the checkout must not end an admitted build");
    assert_eq!(
        std::fs::read_to_string(copy.join("src/lib.rs")).unwrap(),
        "pub fn overlay() {}\n"
    );

    let clone = spec.clone();
    drop(spec);
    assert!(copy.exists(), "a clone still uses the copy");
    drop(clone);
    assert!(!copy.parent().unwrap().exists());
    std::fs::set_permissions(
        repo.path().join("src"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
}

#[tokio::test]
async fn clean_overlay_post_admission_rename_keeps_the_admitted_file() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/lib.rs")],
        false,
    )
    .await
    .expect("prepare clean overlay")
    .expect("clean-overlay spec");

    std::fs::rename(
        repo.path().join("src/lib.rs"),
        repo.path().join("src/LIB.rs"),
    )
    .expect("change selected path spelling");
    spec.verify_overlay_unchanged()
        .expect("a rename in the checkout must not end an admitted build");
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &spec, false)
        .await
        .unwrap();
    assert!(selected.contains_key(Path::new("src/lib.rs")));
    assert!(!selected.contains_key(Path::new("src/LIB.rs")));
}

#[tokio::test]
async fn clean_overlay_directory_rejects_nested_non_ascii_path() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::write(repo.path().join("src/caf\u{e9}.rs"), "pub fn coffee() {}\n")
        .expect("write non-ASCII nested path");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src")],
        false,
    )
    .await
    .expect_err("nested non-ASCII overlay paths must fail closed");
    assert!(error.to_string().contains("only ASCII"));
}

#[tokio::test]
async fn clean_overlay_directory_rejects_nested_backslash_or_control_path() {
    let _guard = test_guard!();
    for relative in ["src/back\\slash.rs", "src/line\nbreak.rs"] {
        let repo = init_clean_overlay_test_repo();
        std::fs::write(repo.path().join(relative), "pub fn hazard() {}\n")
            .expect("write nested portability hazard");

        let error = prepare_clean_overlay_spec(
            repo.path(),
            Some("HEAD".to_string()),
            true,
            vec![PathBuf::from("src")],
            false,
        )
        .await
        .expect_err("nested backslash/control overlay paths must fail closed");
        assert!(
            error
                .to_string()
                .contains("backslashes or control characters")
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_spec_rejects_nested_symlink() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::os::unix::fs::symlink("/dev/null", repo.path().join("src/escape"))
        .expect("create escaping fixture symlink");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src")],
        false,
    )
    .await
    .expect_err("nested symlink escape must fail closed");
    assert!(error.to_string().contains("do not support symlinks"));
}

#[tokio::test]
async fn clean_overlay_spec_rejects_nested_git_metadata() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::create_dir_all(repo.path().join("src/vendor/.GIT"))
        .expect("create nested Git metadata fixture");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src")],
        false,
    )
    .await
    .expect_err("nested Git metadata must fail closed");
    assert!(error.to_string().contains("Git metadata"));
}

#[test]
fn clean_overlay_exact_spelling_check_rejects_case_drift() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    assert!(
        !clean_overlay_path_has_exact_spelling(repo.path(), Path::new("SRC/lib.rs"))
            .expect("check path spelling")
    );
}

#[tokio::test]
async fn clean_overlay_directory_accepts_base_path_rename() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::rename(
        repo.path().join("src/lib.rs"),
        repo.path().join("src/renamed.rs"),
    )
    .expect("rename tracked fixture path");

    let destination_only = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["src/renamed.rs".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(destination_only.overlay_deletions.is_empty());
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &destination_only, false)
        .await
        .unwrap();
    assert!(selected.contains_key(Path::new("src/lib.rs")));
    assert!(selected.contains_key(Path::new("src/renamed.rs")));

    let both_paths = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["src/renamed.rs".into(), "src/lib.rs".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(both_paths.overlay_deletions, [PathBuf::from("src/lib.rs")]);
    assert_eq!(
        both_paths.live_overlay_paths(),
        [PathBuf::from("src/renamed.rs")]
    );
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &both_paths, false)
        .await
        .unwrap();
    assert!(!selected.contains_key(Path::new("src/lib.rs")));
    assert!(selected.contains_key(Path::new("src/renamed.rs")));

    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src")],
        false,
    )
    .await
    .expect("admit the selected source rename")
    .unwrap();
    assert_eq!(spec.overlay_deletions, [PathBuf::from("src/lib.rs")]);
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &spec, false)
        .await
        .unwrap();
    assert!(!selected.contains_key(Path::new("src/lib.rs")));
    assert!(selected.contains_key(Path::new("src/renamed.rs")));
    spec.verify_overlay_unchanged().unwrap();
    // A deleted file that comes back later was not part of what was admitted.
    std::fs::write(repo.path().join("src/lib.rs"), "pub fn reappeared() {}\n").unwrap();
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &spec, false)
        .await
        .unwrap();
    assert!(!selected.contains_key(Path::new("src/lib.rs")));
}

#[tokio::test]
async fn clean_overlay_selected_deletion_keeps_unselected_base_inputs_and_binds_absence() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let retained = tempfile::tempdir().unwrap().keep();
    for name in ["removed", "unselected"] {
        std::fs::write(
            repo.path().join(format!("src/{name}.rs")),
            "pub fn base() {}\n",
        )
        .unwrap();
    }
    commit_clean_overlay_submodule_fixture(repo.path()).await;
    for name in ["removed", "unselected"] {
        std::fs::rename(
            repo.path().join(format!("src/{name}.rs")),
            retained.join(format!("{name}.rs")),
        )
        .unwrap();
    }
    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["src/removed.rs".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!spec.is_base_only());
    assert!(spec.live_overlay_paths().is_empty());
    assert_eq!(spec.overlay_deletions, [PathBuf::from("src/removed.rs")]);
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &spec, true)
        .await
        .unwrap();
    assert!(!selected.contains_key(Path::new("src/removed.rs")));
    assert!(selected.contains_key(Path::new("src/unselected.rs")));
    assert!(selected.contains_key(Path::new("src/lib.rs")));
    let base = prepare_clean_overlay_spec(repo.path(), Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(spec.overlay_fingerprint, base.overlay_fingerprint);
    spec.verify_overlay_unchanged().unwrap();
    std::fs::write(repo.path().join("src/REMOVED.rs"), "case alias\n").unwrap();
    spec.verify_overlay_unchanged().unwrap();
    // A new run sees the checkout as it is now.
    assert!(
        prepare_clean_overlay_spec(
            repo.path(),
            Some("HEAD".into()),
            true,
            vec!["src/removed.rs".into()],
            false,
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn clean_overlay_selected_deletion_covers_removed_directories_without_stale_namespaces() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let retained = tempfile::tempdir().unwrap().keep();
    std::fs::create_dir_all(repo.path().join("src/old/nested")).unwrap();
    std::fs::write(repo.path().join("src/old/nested/one.rs"), "old one\n").unwrap();
    std::fs::write(repo.path().join("src/old/two.rs"), "old two\n").unwrap();
    commit_clean_overlay_submodule_fixture(repo.path()).await;
    std::fs::rename(repo.path().join("src/old"), retained.join("old")).unwrap();
    for overlays in [vec!["src"], vec!["src/old", "src/old/nested/one.rs"]] {
        let spec = prepare_clean_overlay_spec(
            repo.path(),
            Some("HEAD".into()),
            true,
            overlays.into_iter().map(PathBuf::from).collect(),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(spec.overlay_deletions, [PathBuf::from("src/old")]);
        let archive = TransferPipeline::create_selected_git_archive(
            repo.path(),
            spec.base_commit(),
            &[],
            &spec.overlay_deletions,
        )
        .await
        .unwrap();
        let mut archive = tar::Archive::new(archive.reopen().unwrap());
        let paths = archive
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().into_owned())
            .collect::<Vec<_>>();
        assert!(!paths.iter().any(|path| path.starts_with("src/old")));
        assert!(paths.iter().any(|path| path == Path::new("src/lib.rs")));
        std::fs::create_dir(repo.path().join("src/old")).unwrap();
        spec.verify_overlay_unchanged().unwrap();
        std::fs::rename(
            repo.path().join("src/old"),
            retained.join(format!("reappeared-{}", spec.overlay_paths.len())),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn clean_overlay_selected_deletion_can_leave_a_selected_directory_empty() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let retained = tempfile::tempdir().unwrap().keep();
    std::fs::rename(repo.path().join("src/lib.rs"), retained.join("lib.rs")).unwrap();
    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["src".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(spec.overlay_deletions, [PathBuf::from("src/lib.rs")]);
    spec.verify_overlay_unchanged().unwrap();
    let selected = selected_clean_overlay_cargo_tree(repo.path(), &spec, false)
        .await
        .unwrap();
    assert!(!selected.contains_key(Path::new("src/lib.rs")));
    assert!(selected.contains_key(Path::new("Cargo.toml")));
}

#[tokio::test]
async fn clean_overlay_selected_deletion_removes_selected_cargo_config_and_toolchain() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let retained = tempfile::tempdir().unwrap().keep();
    std::fs::create_dir(repo.path().join(".cargo")).unwrap();
    std::fs::write(
        repo.path().join(".cargo/config.toml"),
        "paths=['../unpublished-dependency']\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("rust-toolchain.toml"),
        "[toolchain]\nchannel='beta'\n",
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(repo.path()).await;
    std::fs::rename(repo.path().join(".cargo"), retained.join("cargo-config")).unwrap();
    std::fs::rename(
        repo.path().join("rust-toolchain.toml"),
        retained.join("rust-toolchain.toml"),
    )
    .unwrap();
    let base = prepare_clean_overlay_spec(repo.path(), Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert!(
        validate_clean_overlay_cargo_sources(repo.path(), &base, "cargo check")
            .await
            .is_err()
    );
    assert!(
        detect_clean_overlay_toolchain(repo.path(), &base)
            .await
            .unwrap()
            .is_some()
    );
    let selected = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec![".cargo".into(), "rust-toolchain.toml".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    validate_clean_overlay_cargo_sources(repo.path(), &selected, "cargo check")
        .await
        .unwrap();
    assert!(
        detect_clean_overlay_toolchain(repo.path(), &selected)
            .await
            .unwrap()
            .is_none()
    );
    let entries = selected_clean_overlay_cargo_tree(repo.path(), &selected, true)
        .await
        .unwrap();
    assert!(!entries.contains_key(Path::new(".cargo/config.toml")));
    assert!(!entries.contains_key(Path::new("rust-toolchain.toml")));
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_selected_deletion_refuses_unknown_symlink_and_case_aliased_inputs() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let retained = tempfile::tempdir().unwrap().keep();
    std::os::unix::fs::symlink("lib.rs", repo.path().join("src/link.rs")).unwrap();
    commit_clean_overlay_submodule_fixture(repo.path()).await;
    std::fs::rename(repo.path().join("src/link.rs"), retained.join("link.rs")).unwrap();
    for selector in ["src/link.rs", "src/unknown.rs", "unknown-directory"] {
        assert!(
            prepare_clean_overlay_spec(
                repo.path(),
                Some("HEAD".into()),
                true,
                vec![selector.into()],
                false,
            )
            .await
            .is_err(),
            "{selector} must not acquire deletion authority"
        );
    }
    std::fs::rename(
        repo.path().join("src/lib.rs"),
        repo.path().join("src/LIB.rs"),
    )
    .unwrap();
    assert!(
        prepare_clean_overlay_spec(
            repo.path(),
            Some("HEAD".into()),
            true,
            vec!["src/lib.rs".into()],
            false,
        )
        .await
        .is_err()
    );
    std::fs::rename(repo.path().join("src"), retained.join("src")).unwrap();
    std::os::unix::fs::symlink(retained.join("src"), repo.path().join("src")).unwrap();
    assert!(
        prepare_clean_overlay_spec(
            repo.path(),
            Some("HEAD".into()),
            true,
            vec!["src/lib.rs".into()],
            false,
        )
        .await
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clean_overlay_selected_rename_and_deletion_build_from_exact_archive() {
    use std::io::Read as _;

    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let storage = tempfile::tempdir().unwrap().keep();
    std::fs::create_dir_all(repo.path().join("src/obsolete/nested")).unwrap();
    std::fs::write(
        repo.path().join("src/obsolete/nested/old.rs"),
        "old source\n",
    )
    .unwrap();
    std::fs::write(repo.path().join("kept.txt"), "committed\n").unwrap();
    commit_clean_overlay_submodule_fixture(repo.path()).await;
    std::fs::rename(
        repo.path().join("src/obsolete"),
        storage.join("retained-obsolete"),
    )
    .unwrap();
    std::fs::rename(
        repo.path().join("src/lib.rs"),
        repo.path().join("src/renamed.rs"),
    )
    .unwrap();
    std::fs::write(
        repo.path().join("Cargo.toml"),
        "[package]\nname='selected-deletions'\nversion='0.1.0'\nedition='2024'\n[workspace]\n[lib]\npath='src/renamed.rs'\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("src/renamed.rs"),
        r#"#[test]
fn selected_source_namespace() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!root.join("src/lib.rs").exists(), "deleted input returned");
    assert!(!root.join("src/obsolete").exists(), "removed directory returned");
    assert_eq!(include_str!("../kept.txt"), "committed\n");
}
"#,
    )
    .unwrap();
    std::fs::write(repo.path().join("kept.txt"), "unselected dirty content\n").unwrap();
    let spec = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["Cargo.toml".into(), "src".into()],
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        spec.overlay_deletions,
        [PathBuf::from("src/lib.rs"), PathBuf::from("src/obsolete")]
    );
    validate_clean_overlay_cargo_sources(repo.path(), &spec, "cargo test --lib --offline")
        .await
        .unwrap();

    let mut cargo = PathBuf::from(env!("CARGO"));
    if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
        && std::fs::read_to_string(&cargo)
            .unwrap()
            .lines()
            .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
    {
        cargo.set_file_name("cargo-rch-real");
    }
    let mut magic = [0; 4];
    std::fs::File::open(&cargo)
        .unwrap()
        .read_exact(&mut magic)
        .unwrap();
    assert_eq!(&magic, b"\x7fELF", "fixture requires native Cargo");
    let cargo_bin = cargo.parent().unwrap();
    let path = std::env::join_paths([
        cargo_bin.to_path_buf(),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
    ])
    .unwrap();
    for filtered in [true, false] {
        let destination = storage.join(if filtered { "filtered" } else { "base-control" });
        std::fs::create_dir(&destination).unwrap();
        let archive = TransferPipeline::create_selected_git_archive(
            repo.path(),
            spec.base_commit(),
            &[],
            if filtered {
                &spec.overlay_deletions
            } else {
                &[]
            },
        )
        .await
        .unwrap();
        tar::Archive::new(archive.reopen().unwrap())
            .unpack(&destination)
            .unwrap();
        for relative in ["Cargo.toml", "src/renamed.rs"] {
            std::fs::copy(repo.path().join(relative), destination.join(relative)).unwrap();
        }
        let output = std::process::Command::new("/usr/bin/timeout")
            .args(["--kill-after=5", "120"])
            .arg(&cargo)
            .args(["test", "--offline", "--lib", "--target-dir"])
            .arg(destination.join("target"))
            .current_dir(&destination)
            .env_clear()
            .env("PATH", &path)
            .env("HOME", &storage)
            .env("CARGO_HOME", storage.join("cargo-home"))
            .env("CARGO_BUILD_JOBS", "1")
            .env("RUSTC", cargo_bin.join("rustc"))
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("RCH_CARGO_WRAPPER_BYPASS", "1")
            .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
            .output()
            .unwrap();
        std::fs::write(destination.join("cargo.stdout"), &output.stdout).unwrap();
        std::fs::write(destination.join("cargo.stderr"), &output.stderr).unwrap();
        assert_eq!(
            output.status.success(),
            filtered,
            "{output:?}; retained {}",
            storage.display()
        );
        if filtered {
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        } else {
            assert_eq!(output.status.code(), Some(101));
            assert!(String::from_utf8_lossy(&output.stdout).contains("deleted input returned"));
        }
    }
    spec.verify_overlay_unchanged().unwrap();
}

#[tokio::test]
async fn clean_overlay_rejects_case_only_base_directory_alias() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::rename(repo.path().join("src"), repo.path().join("SRC"))
        .expect("case-rename tracked fixture directory");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("SRC")],
        false,
    )
    .await
    .expect_err("case-only base alias must fail closed");
    assert!(error.to_string().contains("case-only overlays"));
}

#[tokio::test]
async fn clean_overlay_selected_deletion_refuses_case_only_rename_inside_a_directory() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::rename(
        repo.path().join("src/lib.rs"),
        repo.path().join("src/LIB.rs"),
    )
    .unwrap();
    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".into()),
        true,
        vec!["src".into()],
        false,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("case-only"), "{error:#}");
}

#[tokio::test]
async fn clean_overlay_rejects_new_file_under_case_aliased_base_directory() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::rename(repo.path().join("src"), repo.path().join("SRC"))
        .expect("case-rename tracked fixture directory");
    std::fs::write(repo.path().join("SRC/new.rs"), "pub fn new_file() {}\n")
        .expect("write new file under case-aliased directory");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("SRC/new.rs")],
        false,
    )
    .await
    .expect_err("new file under case-aliased base directory must fail closed");
    assert!(error.to_string().contains("case-only overlays"));
}

#[tokio::test]
async fn clean_overlay_spec_rejects_empty_overlay_directory() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::create_dir_all(repo.path().join("src/empty")).expect("create empty overlay fixture");

    let error = prepare_clean_overlay_spec(
        repo.path(),
        Some("HEAD".to_string()),
        true,
        vec![PathBuf::from("src/empty")],
        false,
    )
    .await
    .expect_err("empty overlay directory must fail closed");
    assert!(error.to_string().contains("empty directories"));
}

#[tokio::test]
async fn clean_overlay_spec_rejects_uninitialized_gitlinks() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let head = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("resolve fixture HEAD");
    assert!(head.status.success());
    let head = String::from_utf8(head.stdout)
        .expect("fixture HEAD is UTF-8")
        .trim()
        .to_string();
    let cache_info = format!("160000,{head},vendor/submodule");
    let update = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["update-index", "--add", "--cacheinfo", &cache_info])
        .status()
        .expect("add fixture gitlink");
    assert!(update.success());
    let commit = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["commit", "-q", "--no-gpg-sign", "-m", "add gitlink"])
        .status()
        .expect("commit fixture gitlink");
    assert!(commit.success());

    let error =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], true)
            .await
            .expect_err("uninitialized gitlink must fail closed");
    assert!(error.to_string().contains("must be initialized"));
}

async fn commit_clean_overlay_submodule_fixture(root: &Path) -> String {
    git_output(root, &["add", "."]).await.unwrap();
    git_output(
        root,
        &[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "selected submodule fixture",
        ],
    )
    .await
    .unwrap();
    git_output(root, &["rev-parse", "HEAD"]).await.unwrap()
}

#[tokio::test]
async fn clean_overlay_git_blob_batch_protocol_preserves_binary_bytes_and_bounds() {
    let first = "a".repeat(40);
    let second = "b".repeat(64);
    let first_bytes = b"\0\nraw\xff\n";
    let second_bytes = b"tail\0";
    let mut wire = format!("{first} blob {}\n", first_bytes.len()).into_bytes();
    wire.extend_from_slice(first_bytes);
    wire.extend_from_slice(format!("\n{second} blob {}\n", second_bytes.len()).as_bytes());
    wire.extend_from_slice(second_bytes);
    wire.push(b'\n');
    let ids = vec![first.clone(), second.clone()];
    let limit = (first_bytes.len() + second_bytes.len()) as u64;
    let blobs = read_git_blob_batch(wire.as_slice(), &ids, limit)
        .await
        .unwrap();
    assert_eq!(blobs[&first], first_bytes);
    assert_eq!(blobs[&second], second_bytes);
    assert!(
        read_git_blob_batch(wire.as_slice(), &ids, limit - 1)
            .await
            .unwrap_err()
            .to_string()
            .contains("source-content bound")
    );
    assert!(
        read_git_blob_batch(&b""[..], &[], 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(read_git_blob_batch(&b"extra"[..], &[], 0).await.is_err());
    let empty = format!("{first} blob 0\n\n");
    assert!(
        read_git_blob_batch(empty.as_bytes(), std::slice::from_ref(&first), 0)
            .await
            .unwrap()[&first]
            .is_empty()
    );
}

#[tokio::test]
async fn clean_overlay_git_blob_batch_protocol_refuses_ambiguous_or_incomplete_frames() {
    let id = "a".repeat(40);
    let other = "b".repeat(40);
    let frames = [
        format!("{other} blob 1\nx\n"),
        format!("{id} tree 1\nx\n"),
        format!("{id} missing\n"),
        format!("{id} blob -1\n"),
        format!("{id} blob +1\nx\n"),
        format!("{id} blob 01\nx\n"),
        format!("{id} blob 18446744073709551616\n"),
        format!("{id} blob 1 extra\nx\n"),
        format!("{id}  blob 1\nx\n"),
        format!("{id} blob 1\r\nx\n"),
        format!("{id} blob 1"),
        format!("{id} blob 2\nx"),
        format!("{id} blob 1\nx"),
        format!("{id} blob 1\nx!"),
        format!("{id} blob 1\nx\nextra"),
        format!("{id} blob 1\nx\n{other} blob 1\ny\n"),
        "x".repeat(129),
    ];
    for frame in frames {
        assert!(
            read_git_blob_batch(frame.as_bytes(), std::slice::from_ref(&id), 16)
                .await
                .is_err(),
            "accepted malformed frame {frame:?}"
        );
    }
    let non_utf8 = [0xff, b'\n'];
    assert!(
        read_git_blob_batch(non_utf8.as_slice(), &[id], 16)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn clean_overlay_git_blob_batch_real_git_deduplicates_and_refuses_nonblobs() {
    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    let bytes = b"raw Git blob\0with newline\n\xff";
    std::fs::write(root.join("binary.data"), bytes).unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    let id = git_output(&root, &["rev-parse", "HEAD:binary.data"])
        .await
        .unwrap();
    let blobs = git_blob_batch(&root, &[id.clone(), id.clone()])
        .await
        .unwrap();
    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[&id], bytes);
    for revision in ["HEAD", "HEAD^{tree}"] {
        let id = git_output(&root, &["rev-parse", revision]).await.unwrap();
        let error = git_blob_batch(&root, &[id]).await.unwrap_err();
        assert!(format!("{error:#}").contains("requested blob"), "{error:#}");
    }
    let error = git_blob_batch(&root, &["0".repeat(40)]).await.unwrap_err();
    assert!(format!("{error:#}").contains("missing"), "{error:#}");

    // These requests must be decided before opening a repository.
    let absent = root.join("not-a-repository");
    assert!(git_blob_batch(&absent, &[]).await.unwrap().is_empty());
    for invalid in [
        "HEAD".to_owned(),
        format!("{id}\n{id}"),
        "g".repeat(40),
        "A".repeat(40),
    ] {
        let error = git_blob_batch(&absent, &[invalid]).await.unwrap_err();
        assert!(
            error.to_string().contains("canonical hexadecimal"),
            "{error:#}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_git_blob_batch_large_inventory_drains_both_pipes() {
    use rch_common::cargo_path_deps::SelectedCargoEntry;

    let _guard = test_guard!();
    let root = init_clean_overlay_test_repo().keep();
    // Distinct blobs overflow both ordinary pipe buffers.
    let mut expected = Vec::new();
    for index in 0..4096 {
        let directory = root.join(format!("fixtures/{index:04}"));
        std::fs::create_dir_all(&directory).unwrap();
        let text = format!(
            "[package]\nname='fixture-{index:04}'\nversion='0.1.0'\n# {}\n",
            "fixture payload ".repeat(20)
        );
        std::fs::write(directory.join("Cargo.toml"), &text).unwrap();
        expected.push((
            PathBuf::from(format!("fixtures/{index:04}/Cargo.toml")),
            text,
        ));
    }
    std::fs::create_dir(root.join("configuration")).unwrap();
    std::fs::write(root.join("configuration/config.toml"), "[build]\njobs=2\n").unwrap();
    std::os::unix::fs::symlink("configuration", root.join(".cargo")).unwrap();
    commit_clean_overlay_submodule_fixture(&root).await;
    let spec = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let tree = timeout(
        Duration::from_secs(30),
        selected_clean_overlay_cargo_tree(&root, &spec, true),
    )
    .await
    .expect("Git request/response pipes must make progress concurrently")
    .unwrap();
    for (path, text) in expected {
        assert_eq!(tree[&path], SelectedCargoEntry::File(Some(text)));
    }
    assert_eq!(
        tree[Path::new("configuration/config.toml")],
        SelectedCargoEntry::File(Some("[build]\njobs=2\n".to_owned()))
    );
    // External process tracing must find exactly two cat-file --batch children.
}

#[test]
fn clean_overlay_git_blob_batch_resolver_preserves_namespace_policy() {
    use rch_common::cargo_path_deps::{SelectedCargoEntry, SelectedCargoPathResolver};
    let entries = std::collections::BTreeMap::from([
        (PathBuf::from("dir/input"), SelectedCargoEntry::File(None)),
        (
            PathBuf::from("alias"),
            SelectedCargoEntry::Symlink("dir/input".into()),
        ),
    ]);
    let resolver = SelectedCargoPathResolver::new(&entries).unwrap();
    for _ in 0..2 {
        assert_eq!(
            resolver.resolve(Path::new("alias")).unwrap(),
            Path::new("dir/input")
        );
        for path in ["../foreign", "missing", "dir/input/child", "Dir/input"] {
            assert!(resolver.resolve(Path::new(path)).is_err(), "{path}");
        }
    }
    for (path, entry) in [
        ("escape", SelectedCargoEntry::Symlink("../foreign".into())),
        ("cycle", SelectedCargoEntry::Symlink("cycle".into())),
        ("dir/input/child", SelectedCargoEntry::File(None)),
    ] {
        let mut invalid = entries.clone();
        invalid.insert(PathBuf::from(path), entry);
        assert!(SelectedCargoPathResolver::new(&invalid).is_err(), "{path}");
    }
}

#[cfg(unix)]
async fn retained_clean_overlay_submodule_fixture() -> (PathBuf, PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;

    let (_parent, app, upstream) = retained_clean_overlay_sibling_fixture().await;
    let long_name = format!("{}.txt", "long-submodule-name-".repeat(8));
    std::fs::write(upstream.join(&long_name), "pinned long-name bytes\n").unwrap();
    std::os::unix::fs::symlink(&long_name, upstream.join("selected-link")).unwrap();
    std::fs::write(upstream.join("tool.sh"), "#!/bin/sh\nprintf pinned\\n\n").unwrap();
    std::fs::set_permissions(
        upstream.join("tool.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(&upstream).await;
    git_output(
        &app,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            upstream.to_str().unwrap(),
            "vendor/dep",
        ],
    )
    .await
    .unwrap();
    let module = app.join("vendor/dep");
    for (key, value) in [
        ("user.name", "RCH Test"),
        ("user.email", "rch-test@example.invalid"),
        ("core.hooksPath", "/dev/null"),
    ] {
        git_output(&module, &["config", key, value]).await.unwrap();
    }
    std::fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\n[workspace]\n[dependencies]\ndep={path='vendor/dep'}\n",
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(&app).await;
    let pin = git_output(&module, &["rev-parse", "HEAD"]).await.unwrap();
    (app, module, pin)
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_git_blob_batch_nested_pins_resolve_metadata_without_live_checkout() {
    use rch_common::cargo_path_deps::SelectedCargoEntry;

    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let leaf_source = init_clean_overlay_test_repo().keep();
    let manifest_a = "[package]\nname='leaf-a'\nversion='0.1.0'\n[workspace]\n";
    let manifest_b = "[package]\nname='leaf-b'\nversion='0.2.0'\n[workspace]\n";
    std::fs::rename(
        leaf_source.join("Cargo.toml"),
        leaf_source.join("manifest.payload"),
    )
    .unwrap();
    std::fs::write(leaf_source.join("manifest.payload"), manifest_a).unwrap();
    std::os::unix::fs::symlink("manifest.payload", leaf_source.join("Cargo.toml")).unwrap();
    std::fs::create_dir(leaf_source.join("configuration")).unwrap();
    std::fs::write(
        leaf_source.join("configuration/config.toml"),
        "[build]\njobs=2\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("configuration", leaf_source.join(".cargo")).unwrap();
    std::fs::write(
        leaf_source.join("toolchain.payload"),
        "[toolchain]\nchannel='stable'\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("toolchain.payload", leaf_source.join("rust-toolchain.toml"))
        .unwrap();
    std::fs::create_dir(leaf_source.join("opaque")).unwrap();
    std::fs::write(leaf_source.join("opaque/Cargo.toml"), [0xff, 0, b'\n']).unwrap();
    std::fs::write(leaf_source.join(".gitattributes"), "*.rs text\n").unwrap();
    std::fs::write(
        leaf_source.join("opaque/.gitattributes"),
        "# pinned policy\n",
    )
    .unwrap();
    let pin_a = commit_clean_overlay_submodule_fixture(&leaf_source).await;
    git_output(
        &module,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            leaf_source.to_str().unwrap(),
            "nested/leaf",
        ],
    )
    .await
    .unwrap();
    commit_clean_overlay_submodule_fixture(&module).await;
    let base_a = commit_clean_overlay_submodule_fixture(&app).await;
    let leaf = module.join("nested/leaf");
    for (key, value) in [
        ("user.name", "RCH Test"),
        ("user.email", "rch-test@example.invalid"),
        ("core.hooksPath", "/dev/null"),
    ] {
        git_output(&leaf, &["config", key, value]).await.unwrap();
    }
    std::fs::write(leaf.join("manifest.payload"), manifest_b).unwrap();
    std::fs::write(leaf.join("configuration/config.toml"), "[build]\njobs=3\n").unwrap();
    let pin_b = commit_clean_overlay_submodule_fixture(&leaf).await;
    commit_clean_overlay_submodule_fixture(&module).await;
    let base_b = commit_clean_overlay_submodule_fixture(&app).await;
    std::fs::write(
        leaf.join("manifest.payload"),
        "dirty manifest must not enter selection\n",
    )
    .unwrap();
    std::fs::write(
        leaf.join("configuration/config.toml"),
        "dirty configuration\n",
    )
    .unwrap();
    std::fs::write(leaf.join(".gitattributes"), "* export-ignore\n").unwrap();
    std::fs::create_dir(leaf.join("ambient")).unwrap();
    std::fs::write(leaf.join("ambient/Cargo.toml"), "untracked metadata\n").unwrap();

    let first = prepare_clean_overlay_spec(&app, Some(base_a), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let second = prepare_clean_overlay_spec(&app, Some(base_b), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.submodules[1].base_commit, pin_a);
    assert_eq!(second.submodules[1].base_commit, pin_b);
    assert_ne!(first.overlay_fingerprint(), second.overlay_fingerprint());
    assert_ne!(first.execution_receipt(), second.execution_receipt());
    for (spec, manifest, jobs) in [(&first, manifest_a, 2), (&second, manifest_b, 3)] {
        let tree = selected_clean_overlay_cargo_tree(&app, spec, true)
            .await
            .unwrap();
        let prefix = Path::new("vendor/dep/nested/leaf");
        assert_eq!(
            tree[&prefix.join("manifest.payload")],
            SelectedCargoEntry::File(Some(manifest.to_owned()))
        );
        assert_eq!(
            tree[&prefix.join("configuration/config.toml")],
            SelectedCargoEntry::File(Some(format!("[build]\njobs={jobs}\n")))
        );
        assert_eq!(
            tree[&prefix.join("toolchain.payload")],
            SelectedCargoEntry::File(Some("[toolchain]\nchannel='stable'\n".to_owned()))
        );
        assert_eq!(
            tree[&prefix.join("Cargo.toml")],
            SelectedCargoEntry::Symlink("manifest.payload".to_owned())
        );
        assert_eq!(
            tree[&prefix.join("opaque/Cargo.toml")],
            SelectedCargoEntry::File(None)
        );
        assert!(!tree.contains_key(&prefix.join("ambient/Cargo.toml")));
        spec.verify_archive_attributes(&app).await.unwrap();
    }
    let namespace = selected_clean_overlay_cargo_tree(&app, &first, false)
        .await
        .unwrap();
    assert_eq!(
        namespace[Path::new("vendor/dep/nested/leaf/manifest.payload")],
        SelectedCargoEntry::File(None)
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("manifest.payload")).unwrap(),
        "dirty manifest must not enter selection\n"
    );
    assert_eq!(
        git_output(&leaf, &["rev-parse", "HEAD"]).await.unwrap(),
        pin_b
    );

    let attributes = git_output(&leaf, &["rev-parse", "--git-path", "info/attributes"])
        .await
        .unwrap();
    let attributes = if Path::new(&attributes).is_absolute() {
        PathBuf::from(attributes)
    } else {
        leaf.join(attributes)
    };
    std::fs::write(&attributes, b"* export-subst\0hidden\n").unwrap();
    let error = first.verify_archive_attributes(&app).await.unwrap_err();
    assert!(error.to_string().contains("info/attributes"), "{error:#}");
    std::fs::write(attributes, "").unwrap();
    std::fs::write(leaf.join(".gitattributes"), b"* export-ignore\0hidden\n").unwrap();
    commit_clean_overlay_submodule_fixture(&leaf).await;
    commit_clean_overlay_submodule_fixture(&module).await;
    commit_clean_overlay_submodule_fixture(&app).await;
    let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("non-checkout-equivalent"),
        "{error:#}"
    );
    git_output(
        &module,
        &[
            "update-index",
            "--cacheinfo",
            &format!("160000,{},nested/leaf", "0".repeat(39) + "1"),
        ],
    )
    .await
    .unwrap();
    // Preserve the planted index pin instead of adding the live checkout.
    git_output(
        &module,
        &["commit", "-q", "--no-gpg-sign", "-m", "missing nested pin"],
    )
    .await
    .unwrap();
    commit_clean_overlay_submodule_fixture(&app).await;
    let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("missing pinned commit"),
        "{error:#}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodule_archive_and_cargo_inventory_use_pin_not_dirty_or_newer_head() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    let (app, module, pin) = retained_clean_overlay_submodule_fixture().await;
    std::fs::write(
        module.join("Cargo.toml"),
        "[package]\nname='dep'\nversion='0.1.0'\n[dependencies]\nforeign={path='../../../unselected'}\n",
    )
    .unwrap();
    std::fs::write(module.join("src/lib.rs"), "pub fn newer() {}\n").unwrap();
    let newer = commit_clean_overlay_submodule_fixture(&module).await;
    assert_ne!(newer, pin);
    std::fs::write(module.join("src/lib.rs"), "dirty bytes are not selected\n").unwrap();
    std::fs::write(module.join("untracked.txt"), "ambient new file\n").unwrap();

    let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(spec.submodules.len(), 1);
    assert_eq!(spec.submodules[0].base_commit, pin);
    validate_clean_overlay_cargo_sources(&app, &spec, "cargo check")
        .await
        .unwrap();
    spec.verify_overlay_unchanged().unwrap();
    spec.verify_archive_attributes(&app).await.unwrap();
    let selected = spec
        .submodules
        .iter()
        .map(|module| (module.path.clone(), module.base_commit.clone()))
        .collect::<Vec<_>>();
    let archive =
        TransferPipeline::create_selected_git_archive(&app, spec.base_commit(), &selected, &[])
            .await
            .unwrap();
    let destination = tempfile::tempdir().unwrap().keep();
    tar::Archive::new(archive.reopen().unwrap())
        .unpack(&destination)
        .unwrap();
    let delivered = destination.join("vendor/dep");
    assert_eq!(
        std::fs::read_to_string(delivered.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 1 }\n"
    );
    assert_eq!(
        std::fs::read_to_string(delivered.join("selected-link")).unwrap(),
        "pinned long-name bytes\n"
    );
    assert!(
        std::fs::symlink_metadata(delivered.join("selected-link"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(delivered.join("tool.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert!(!delivered.join("untracked.txt").exists());
    assert!(!delivered.join(".git").exists());
    assert!(!destination.join(".git").exists());
    assert_eq!(
        git_output(&module, &["rev-parse", "HEAD"]).await.unwrap(),
        newer
    );
    assert_eq!(
        std::fs::read_to_string(module.join("src/lib.rs")).unwrap(),
        "dirty bytes are not selected\n"
    );
    assert!(
        spec.execution_receipt()
            .contains(&format!("submodule=vendor/dep@{pin}"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodule_pin_changes_fingerprint_and_receipt() {
    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let first = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    std::fs::write(module.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    let pin = commit_clean_overlay_submodule_fixture(&module).await;
    let unchanged = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.overlay_fingerprint, unchanged.overlay_fingerprint);
    commit_clean_overlay_submodule_fixture(&app).await;
    let changed = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed.submodules[0].base_commit, pin);
    assert_ne!(first.overlay_fingerprint, changed.overlay_fingerprint);
    assert_ne!(first.execution_receipt(), changed.execution_receipt());
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodules_reject_overlays_missing_pins_and_parent_repository_fallback() {
    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    for path in ["vendor", "vendor/dep", "vendor/dep/src/lib.rs"] {
        let error = prepare_clean_overlay_spec(
            &app,
            Some("HEAD".into()),
            true,
            vec![PathBuf::from(path)],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("overlaps pinned submodule"),
            "{error:#}"
        );
    }
    let missing = "f".repeat(40);
    git_output(
        &app,
        &[
            "update-index",
            "--cacheinfo",
            &format!("160000,{missing},vendor/dep"),
        ],
    )
    .await
    .unwrap();
    git_output(
        &app,
        &["commit", "-q", "--no-gpg-sign", "-m", "unfetched pin"],
    )
    .await
    .unwrap();
    let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("missing pinned commit"),
        "{error:#}"
    );

    std::fs::rename(&module, app.join("parked-submodule")).unwrap();
    std::fs::create_dir(&module).unwrap();
    let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not initialized as its own Git worktree"),
        "{error:#}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodule_archive_attributes_are_checked_at_admission_and_before_transfer() {
    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let attributes = git_output(&module, &["rev-parse", "--git-path", "info/attributes"])
        .await
        .unwrap();
    std::fs::write(&attributes, "src/lib.rs export-ignore\n").unwrap();
    let error = spec.verify_archive_attributes(&app).await.unwrap_err();
    assert!(error.to_string().contains("info/attributes"), "{error:#}");
    std::fs::write(&attributes, "").unwrap();
    std::fs::write(module.join(".gitattributes"), "src/lib.rs export-subst\n").unwrap();
    commit_clean_overlay_submodule_fixture(&module).await;
    commit_clean_overlay_submodule_fixture(&app).await;
    let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("non-checkout-equivalent"),
        "{error:#}"
    );
}

#[cfg(unix)]
async fn selected_git_archive_fixture_member(
    root: &Path,
    commit: &str,
    path: &Path,
) -> Option<Vec<u8>> {
    let bytes = git_output_bytes(root, &["archive", "--format=tar", commit])
        .await
        .unwrap();
    let mut archive = tar::Archive::new(bytes.as_slice());
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap() == path {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            return Some(bytes);
        }
    }
    None
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodule_rejects_nul_hidden_committed_archive_transformations() {
    let _guard = test_guard!();
    for attribute in ["export-ignore", "export-subst"] {
        let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
        let original = b"pub const COMMIT: &str = \"$Format:%H$\";\n";
        std::fs::write(module.join("src/lib.rs"), original).unwrap();
        std::fs::write(module.join(".gitattributes"), "src/lib.rs text\n").unwrap();
        let benign_pin = commit_clean_overlay_submodule_fixture(&module).await;
        commit_clean_overlay_submodule_fixture(&app).await;
        prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .expect("ordinary text attributes remain supported");
        assert_eq!(
            selected_git_archive_fixture_member(&module, &benign_pin, Path::new("src/lib.rs"))
                .await
                .unwrap(),
            original
        );

        std::fs::write(
            module.join(".gitattributes"),
            format!("src/lib.rs {attribute}\0hidden\n"),
        )
        .unwrap();
        let selected_pin = commit_clean_overlay_submodule_fixture(&module).await;
        commit_clean_overlay_submodule_fixture(&app).await;
        // Exercise Git's parser independently: the hidden attribute really
        // changes the archive, despite the suffix being part of a Rust token.
        let archived =
            selected_git_archive_fixture_member(&module, &selected_pin, Path::new("src/lib.rs"))
                .await;
        if attribute == "export-ignore" {
            assert!(archived.is_none());
        } else {
            assert_eq!(
                archived.unwrap(),
                format!("pub const COMMIT: &str = \"{selected_pin}\";\n").as_bytes()
            );
        }
        let error = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .expect_err("committed NUL attribute input must fail closed");
        assert!(error.to_string().contains("NUL bytes"), "{error:#}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_nested_submodule_rejects_nul_hidden_info_attributes() {
    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let leaf_source = init_clean_overlay_test_repo().keep();
    let original = b"pub const COMMIT: &str = \"$Format:%H$\";\n";
    std::fs::write(leaf_source.join("src/lib.rs"), original).unwrap();
    let leaf_pin = commit_clean_overlay_submodule_fixture(&leaf_source).await;
    git_output(
        &module,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            leaf_source.to_str().unwrap(),
            "nested/leaf",
        ],
    )
    .await
    .unwrap();
    commit_clean_overlay_submodule_fixture(&module).await;
    commit_clean_overlay_submodule_fixture(&app).await;
    let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(spec.submodules.len(), 2);
    let leaf = module.join("nested/leaf");
    let attributes = git_output(&leaf, &["rev-parse", "--git-path", "info/attributes"])
        .await
        .unwrap();
    for attribute in ["export-ignore", "export-subst"] {
        std::fs::write(&attributes, format!("src/lib.rs {attribute}\0hidden\n")).unwrap();
        let archived =
            selected_git_archive_fixture_member(&leaf, &leaf_pin, Path::new("src/lib.rs")).await;
        if attribute == "export-ignore" {
            assert!(archived.is_none());
        } else {
            assert_eq!(
                archived.unwrap(),
                format!("pub const COMMIT: &str = \"{leaf_pin}\";\n").as_bytes()
            );
        }
        let error = spec.verify_archive_attributes(&app).await.unwrap_err();
        assert!(error.to_string().contains("info/attributes"), "{error:#}");
        assert!(error.to_string().contains("NUL bytes"), "{error:#}");
        prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .expect_err("nested info attributes must also fail admission");
    }
    std::fs::write(&attributes, "src/lib.rs text\n").unwrap();
    spec.verify_archive_attributes(&app).await.unwrap();
    assert_eq!(
        selected_git_archive_fixture_member(&leaf, &leaf_pin, Path::new("src/lib.rs"))
            .await
            .unwrap(),
        original
    );
}

#[cfg(unix)]
#[tokio::test]
async fn clean_overlay_submodule_recursion_preserves_nested_pins_and_rejects_replaced_roots() {
    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let leaf_source = init_clean_overlay_test_repo().keep();
    std::fs::write(
        leaf_source.join("Cargo.toml"),
        "[package]\nname='leaf'\nversion='0.1.0'\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(leaf_source.join("src/lib.rs"), "pub fn leaf() {}\n").unwrap();
    let leaf_pin = commit_clean_overlay_submodule_fixture(&leaf_source).await;
    git_output(
        &module,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            leaf_source.to_str().unwrap(),
            "nested/leaf",
        ],
    )
    .await
    .unwrap();
    std::fs::write(
        module.join("Cargo.toml"),
        "[package]\nname='dep'\nversion='0.1.0'\n[workspace]\n[dependencies]\nleaf={path='nested/leaf'}\n",
    ).unwrap();
    commit_clean_overlay_submodule_fixture(&module).await;
    commit_clean_overlay_submodule_fixture(&app).await;
    let leaf = module.join("nested/leaf");
    std::fs::write(leaf.join("src/lib.rs"), "unselected nested dirt\n").unwrap();
    let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(spec.submodules.len(), 2);
    assert_eq!(spec.submodules[1].path, Path::new("vendor/dep/nested/leaf"));
    assert_eq!(spec.submodules[1].base_commit, leaf_pin);
    validate_clean_overlay_cargo_sources(&app, &spec, "cargo check")
        .await
        .unwrap();
    let selected = spec
        .submodules
        .iter()
        .map(|entry| (entry.path.clone(), entry.base_commit.clone()))
        .collect::<Vec<_>>();
    let archive =
        TransferPipeline::create_selected_git_archive(&app, spec.base_commit(), &selected, &[])
            .await
            .unwrap();
    let destination = tempfile::tempdir().unwrap().keep();
    tar::Archive::new(archive.reopen().unwrap())
        .unpack(&destination)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(destination.join("vendor/dep/nested/leaf/src/lib.rs")).unwrap(),
        "pub fn leaf() {}\n"
    );
    assert!(!destination.join("vendor/dep/nested/leaf/.git").exists());
    let parked = module.join("nested/parked-leaf");
    std::fs::rename(&leaf, &parked).unwrap();
    std::os::unix::fs::symlink(&parked, &leaf).unwrap();
    let error = spec.verify_archive_attributes(&app).await.unwrap_err();
    assert!(format!("{error:#}").contains("symlink"), "{error:#}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clean_overlay_nested_pins_invalidate_warm_archives_and_cargo_artifacts() {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;

    let _guard = test_guard!();
    let (app, module, _) = retained_clean_overlay_submodule_fixture().await;
    let upstream = init_clean_overlay_test_repo().keep();
    std::fs::write(
        upstream.join("Cargo.toml"),
        "[package]\nname='leaf'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    std::fs::write(upstream.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
    std::fs::write(upstream.join("data.txt"), "one\n").unwrap();
    commit_clean_overlay_submodule_fixture(&upstream).await;
    git_output(
        &module,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            upstream.to_str().unwrap(),
            "nested/leaf",
        ],
    )
    .await
    .unwrap();
    let leaf = module.join("nested/leaf");
    for (key, value) in [
        ("user.name", "RCH Test"),
        ("user.email", "rch-test@example.invalid"),
        ("core.hooksPath", "/dev/null"),
    ] {
        git_output(&leaf, &["config", key, value]).await.unwrap();
    }
    std::fs::write(module.join("Cargo.toml"), "[package]\nname='dep'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nleaf={path='nested/leaf'}\n").unwrap();
    std::fs::write(
        module.join("src/lib.rs"),
        "pub fn value() -> u32 { leaf::value() }\n",
    )
    .unwrap();
    std::fs::write(app.join("Cargo.toml"), "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[workspace]\n[dependencies]\ndep={path='vendor/dep'}\n").unwrap();
    std::fs::write(app.join("src/main.rs"), r#"fn main() {
    let data = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vendor/dep/nested/leaf/data.txt")).unwrap();
    print!("{}:{}", dep::value(), data);
}
"#).unwrap();
    std::fs::write(app.join("Cargo.lock"), "version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = ['dep']\n[[package]]\nname = 'dep'\nversion = '0.1.0'\ndependencies = ['leaf']\n[[package]]\nname = 'leaf'\nversion = '0.1.0'\n").unwrap();
    commit_clean_overlay_submodule_fixture(&module).await;
    let base_a = commit_clean_overlay_submodule_fixture(&app).await;
    std::fs::write(leaf.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
    std::fs::write(leaf.join("data.txt"), "two\n").unwrap();
    commit_clean_overlay_submodule_fixture(&leaf).await;
    commit_clean_overlay_submodule_fixture(&module).await;
    let base_b = commit_clean_overlay_submodule_fixture(&app).await;
    // Both a newer nested HEAD and uncommitted bytes must remain unselected.
    std::fs::write(leaf.join("src/lib.rs"), "pub fn value() -> u32 { 9 }\n").unwrap();
    let newer_leaf = commit_clean_overlay_submodule_fixture(&leaf).await;
    std::fs::write(
        leaf.join("src/lib.rs"),
        "compile_error!(\"unselected dirt\");\n",
    )
    .unwrap();
    std::fs::write(leaf.join("data.txt"), "dirty checkout\n").unwrap();
    let first = prepare_clean_overlay_spec(&app, Some(base_a), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let second = prepare_clean_overlay_spec(&app, Some(base_b), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.submodules.len(), 2);
    assert_ne!(
        first.submodules[1].base_commit,
        second.submodules[1].base_commit
    );
    assert_ne!(first.overlay_fingerprint(), second.overlay_fingerprint());
    assert_ne!(first.execution_receipt(), second.execution_receipt());

    // The archive cache bypasses itself (by design, d7d5f595) below any
    // ancestor owned by another non-root uid or group/world-writable without
    // the sticky bit. rch's per-job TMPDIR on fleet hosts sits below both
    // (/data owned by ubuntu on root logins, /data/tmp/rch 0775), so host the
    // cache fixture under the root-owned sticky /tmp. It lives on tmpfs there:
    // keep it only when the test fails.
    struct RetainOnFailure(Option<tempfile::TempDir>);
    impl Drop for RetainOnFailure {
        fn drop(&mut self) {
            if let Some(directory) = self.0.take().filter(|_| std::thread::panicking()) {
                eprintln!(
                    "nested-pin warm Cargo fixtures retained at {}",
                    directory.keep().display()
                );
            }
        }
    }
    let fixture = RetainOnFailure(Some(tempfile::tempdir_in("/tmp").unwrap()));
    let retained = fixture.0.as_ref().unwrap().path().to_owned();
    // The archive cache refuses group-writable ancestors; a umask-002 host
    // would otherwise create this fixture 0775 and bypass the cache (bd-t19ig).
    std::fs::set_permissions(
        &retained,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let cargo_home = retained.join("cargo-home");
    std::fs::create_dir(&cargo_home).unwrap();
    let mut cargo = PathBuf::from(env!("CARGO"));
    if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
        && std::fs::read_to_string(&cargo)
            .unwrap()
            .lines()
            .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
    {
        cargo.set_file_name("cargo-rch-real");
    }
    let mut magic = [0; 4];
    std::fs::File::open(&cargo)
        .unwrap()
        .read_exact(&mut magic)
        .unwrap();
    assert_eq!(&magic, b"\x7fELF", "fixture requires native Cargo");
    let cargo_bin = cargo.parent().unwrap();
    let path = std::env::join_paths([cargo_bin, Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let slot = "a".repeat(64);
    let steps = [
        (&first, 1, "one"),
        (&first, 1, "one"),
        (&second, 2, "two"),
        (&second, 2, "two"),
        (&first, 1, "one"),
    ];
    // Without source freshness, a valid archive-cache miss still leaves Cargo
    // reusing the old same-size leaf artifact. The positive lane must fix that.
    for refresh in [false, true] {
        let root = retained.join(format!("source-{refresh}"));
        let pool = retained.join(format!("pool-{refresh}"));
        let pipeline = TransferPipeline::new(
            root.clone(),
            "pin-fixture".into(),
            "pair".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(root.to_string_lossy().into_owned())
        .with_remote_cargo_target_dir_override(pool.to_string_lossy().into_owned());
        let selected_steps = if refresh {
            steps.to_vec()
        } else {
            vec![steps[0], steps[2]]
        };
        for (run, (spec, value, word)) in selected_steps.into_iter().enumerate() {
            spec.verify_archive_attributes(&app).await.unwrap();
            validate_clean_overlay_cargo_sources(&app, spec, "cargo build --bin app")
                .await
                .unwrap();
            let selected = spec
                .submodules
                .iter()
                .map(|module| (module.path.clone(), module.base_commit.clone()))
                .collect::<Vec<_>>();
            let archive = TransferPipeline::create_selected_git_archive(
                &app,
                spec.base_commit(),
                &selected,
                &[],
            )
            .await
            .unwrap();
            let bytes = std::fs::read(archive.path()).unwrap();
            let digest = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            // Production runs `mkdir -p` and the cache under `umask 0022`
            // (transfer.rs); reproduce that rather than the caller's umask.
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(
                &root,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
            )
            .unwrap();
            let transport = root.join(".rch-clean-overlay-base.tar");
            let worker_bin = rch_common::testing::worker_binary();
            let cache = |operation: &str| {
                let output = std::process::Command::new("/bin/sh")
                    .args([
                        "-c",
                        "umask 0022 && exec \"$@\"",
                        "rch-archive-cache",
                        "/usr/bin/timeout",
                        "--kill-after=5",
                        "120",
                    ])
                    .arg(&worker_bin)
                    .arg("git-archive-cache")
                    .arg(operation)
                    .arg(&root)
                    .arg(&pool)
                    .arg(&slot)
                    .arg(&digest)
                    .arg(bytes.len().to_string())
                    .arg("0")
                    .env_clear()
                    .env("PATH", &path)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                String::from_utf8(output.stdout).unwrap()
            };
            let unchanged = refresh && (run == 1 || run == 3);
            assert_eq!(
                cache("restore"),
                format!(
                    "RCH_GIT_ARCHIVE_CACHE_V1 {}\n",
                    if unchanged { "HIT" } else { "MISS" }
                )
            );
            if !unchanged {
                std::fs::copy(archive.path(), &transport).unwrap();
            }
            let mut unpack = tar::Archive::new(std::fs::File::open(&transport).unwrap());
            // The worker's tar extracts under the same 0022 umask.
            unpack.set_mask(0o022);
            unpack.unpack(&root).unwrap();
            if !unchanged {
                assert_eq!(cache("publish"), "RCH_GIT_ARCHIVE_CACHE_V1 PUBLISHED\n");
            }
            assert!(!root.join("vendor/dep/nested/leaf/.git").exists());
            assert_eq!(
                std::fs::read_to_string(root.join("vendor/dep/nested/leaf/src/lib.rs")).unwrap(),
                format!("pub fn value() -> u32 {{ {value} }}\n")
            );
            for name in [
                "Cargo.toml",
                "Cargo.lock",
                "src/main.rs",
                "src/lib.rs",
                "vendor/dep/Cargo.toml",
                "vendor/dep/src/lib.rs",
                "vendor/dep/nested/leaf/Cargo.toml",
                "vendor/dep/nested/leaf/src/lib.rs",
                "vendor/dep/nested/leaf/data.txt",
            ] {
                std::fs::File::open(root.join(name))
                    .unwrap()
                    .set_times(
                        std::fs::FileTimes::new()
                            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000)),
                    )
                    .unwrap();
            }
            if refresh {
                let identity = transfer_orchestration::clean_overlay_freshness_identity(spec);
                let output = std::process::Command::new("/usr/bin/timeout")
                    .args([
                        "--kill-after=5",
                        "120",
                        "/bin/sh",
                        "-c",
                        &pipeline
                            .clean_overlay_source_refresh_command(&identity)
                            .unwrap(),
                    ])
                    .env_clear()
                    .env("PATH", "")
                    .env(
                        "RCH_WKR_BIN",
                        crate::transfer::native_control_worker_for_test(),
                    )
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("RCH_SOURCE_FRESHNESS_V2")
                );
            }
            let output = std::process::Command::new("/usr/bin/timeout")
                .args(["--kill-after=5", "120"])
                .arg(&cargo)
                .args([
                    "build",
                    "--offline",
                    "--locked",
                    "--jobs",
                    "1",
                    "--bin",
                    "app",
                    "--message-format=json",
                ])
                .current_dir(&root)
                .env_clear()
                .env("PATH", &path)
                .env("HOME", &retained)
                .env("CARGO_HOME", &cargo_home)
                .env("CARGO_TARGET_DIR", &pool)
                .env("RUSTC", cargo_bin.join("rustc"))
                .env("RUSTUP_AUTO_INSTALL", "0")
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .output()
                .unwrap();
            std::fs::write(
                retained.join(format!("cargo-{refresh}-{run}.jsonl")),
                &output.stdout,
            )
            .unwrap();
            std::fs::write(
                retained.join(format!("cargo-{refresh}-{run}.stderr")),
                &output.stderr,
            )
            .unwrap();
            assert!(
                output.status.success(),
                "{output:?}; retained {}",
                retained.display()
            );
            for name in ["leaf", "dep", "app"] {
                let artifacts = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .filter(|message| {
                        message["reason"] == "compiler-artifact"
                            && message["target"]["name"] == name
                    })
                    .collect::<Vec<_>>();
                assert!(!artifacts.is_empty(), "missing {name} artifact");
                assert!(
                    artifacts
                        .iter()
                        .all(|message| message["fresh"] == (unchanged || (!refresh && run == 1))),
                    "refresh={refresh} run={run}: {artifacts:?}"
                );
            }
            let actual = std::process::Command::new("/usr/bin/timeout")
                .args(["--kill-after=5", "120"])
                .arg(pool.join("debug/app"))
                .env_clear()
                .output()
                .unwrap();
            assert!(actual.status.success(), "{actual:?}");
            assert_eq!(
                actual.stdout,
                format!("{}:{word}\n", if refresh { value } else { 1 }).as_bytes()
            );
            std::fs::rename(&root, retained.join(format!("retired-{refresh}-{run}"))).unwrap();
            assert!(
                !root.exists(),
                "the next build must rematerialize its source path"
            );
        }
    }
    assert_eq!(
        git_output(&leaf, &["rev-parse", "HEAD"]).await.unwrap(),
        newer_leaf
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("data.txt")).unwrap(),
        "dirty checkout\n"
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("src/lib.rs")).unwrap(),
        "compile_error!(\"unselected dirt\");\n"
    );
    drop(fixture);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clean_overlay_submodule_archive_refuses_case_aliased_parent_directories() {
    let _guard = test_guard!();
    let (app, _, _) = retained_clean_overlay_submodule_fixture().await;
    std::fs::create_dir(app.join("Vendor")).unwrap();
    std::fs::write(
        app.join("Vendor/peer.txt"),
        "ambiguous destination directory\n",
    )
    .unwrap();
    commit_clean_overlay_submodule_fixture(&app).await;
    let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
        .await
        .unwrap()
        .unwrap();
    let selected = spec
        .submodules
        .iter()
        .map(|entry| (entry.path.clone(), entry.base_commit.clone()))
        .collect::<Vec<_>>();
    let error =
        TransferPipeline::create_selected_git_archive(&app, spec.base_commit(), &selected, &[])
            .await
            .unwrap_err();
    assert!(
        error.to_string().contains("case-aliased paths"),
        "{error:#}"
    );
}

#[test]
fn clean_overlay_submodule_inventory_bounds_include_queued_children() {
    let link = CleanBaseTreeEntry {
        mode: 0o160000,
        object_id: "a".repeat(40),
        path: PathBuf::from("child"),
    };
    let mut pending = Vec::new();
    queue_clean_overlay_submodules(
        std::slice::from_ref(&link),
        Path::new("parent"),
        MAX_CLEAN_OVERLAY_SUBMODULE_DEPTH,
        MAX_CLEAN_OVERLAY_SUBMODULES - 1,
        &mut pending,
    )
    .unwrap();
    assert_eq!(pending.len(), 1);
    assert!(
        queue_clean_overlay_submodules(
            std::slice::from_ref(&link),
            Path::new("parent"),
            1,
            MAX_CLEAN_OVERLAY_SUBMODULES - 1,
            &mut pending,
        )
        .is_err()
    );
    assert!(
        queue_clean_overlay_submodules(
            &[link],
            Path::new("parent"),
            MAX_CLEAN_OVERLAY_SUBMODULE_DEPTH + 1,
            0,
            &mut Vec::new(),
        )
        .is_err()
    );
}

#[tokio::test]
async fn clean_overlay_spec_rejects_git_archive_transform_attributes() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::write(
        repo.path().join(".gitattributes"),
        "Cargo.toml export-ignore\nsrc/lib.rs export-subst\n",
    )
    .expect("write archive-transform attributes");
    let add = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["add", ".gitattributes"])
        .status()
        .expect("add attributes fixture");
    assert!(add.success());
    let commit = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["commit", "-q", "--no-gpg-sign", "-m", "add attributes"])
        .status()
        .expect("commit attributes fixture");
    assert!(commit.success());

    let error =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], true)
            .await
            .expect_err("archive-transform attributes must fail closed");
    assert!(error.to_string().contains("non-checkout-equivalent"));
}

#[tokio::test]
async fn clean_overlay_spec_rejects_info_archive_transform_attributes() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    std::fs::write(
        repo.path().join(".git/info/attributes"),
        "Cargo.toml export-ignore\n",
    )
    .expect("write info attributes fixture");

    let error =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], true)
            .await
            .expect_err("info archive-transform attributes must fail closed");
    assert!(error.to_string().contains("info/attributes"));
}

#[tokio::test]
async fn clean_overlay_rechecks_info_attributes_after_admission() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let spec =
        prepare_clean_overlay_spec(repo.path(), Some("HEAD".to_string()), true, vec![], true)
            .await
            .expect("prepare clean overlay")
            .expect("clean-overlay spec");

    std::fs::write(
        repo.path().join(".git/info/attributes"),
        "Cargo.toml export-ignore\n",
    )
    .expect("mutate info attributes after admission");
    let error = spec
        .verify_archive_attributes(repo.path())
        .await
        .expect_err("post-admission info attributes must fail closed");
    assert!(error.to_string().contains("info/attributes"));
}

#[tokio::test]
async fn clean_overlay_git_reads_ignore_replace_refs() {
    let _guard = test_guard!();
    let repo = init_clean_overlay_test_repo();
    let original = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("resolve original fixture commit");
    assert!(original.status.success());
    let original = String::from_utf8(original.stdout)
        .expect("original fixture commit is UTF-8")
        .trim()
        .to_string();

    std::fs::write(repo.path().join("src/lib.rs"), "pub fn replacement() {}\n")
        .expect("write replacement source");
    let replacement_commit = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["commit", "-qam", "replacement", "--no-gpg-sign"])
        .status()
        .expect("commit replacement fixture");
    assert!(replacement_commit.success());
    let replacement = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("resolve replacement fixture commit");
    assert!(replacement.status.success());
    let replacement = String::from_utf8(replacement.stdout)
        .expect("replacement fixture commit is UTF-8")
        .trim()
        .to_string();
    let replace = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["replace", &original, &replacement])
        .status()
        .expect("install fixture replace ref");
    assert!(replace.success());

    let source = git_show_optional(repo.path(), &original, "src/lib.rs")
        .await
        .expect("read original source without replacement")
        .expect("original source exists");
    assert_eq!(source, "pub fn baseline() {}\n");
    let spec = prepare_clean_overlay_spec(repo.path(), Some(original.clone()), true, vec![], true)
        .await
        .expect("prepare original commit with replace ref present")
        .expect("clean-overlay spec");
    assert_eq!(spec.base_commit(), original);
}

// ------------------------------------------------------------------
// join_exec_command tests — guard against the `.join(" ")` round-trip
// corruption that was present when `rch exec --` rebuilt a command
// string for `sh -c` (bug audit 2026-04-23).
// ------------------------------------------------------------------

#[test]
fn join_exec_command_plain_args_unchanged() {
    let _guard = test_guard!();
    let parts = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--release".to_string(),
    ];
    let joined = join_exec_command(&parts);
    // shell_words::split of the result should reproduce the original argv.
    let round_trip = shell_words::split(&joined).expect("valid shell words");
    assert_eq!(round_trip, parts);
}

#[test]
fn explicit_remote_requirement_uses_only_the_effective_command_environment() {
    for (command, required) in [
        ("RCH_REQUIRE_REMOTE=1 cargo build", true),
        (
            "/usr/bin/env -- RCH_REQUIRE_REMOTE='TrUe' cargo build",
            true,
        ),
        (
            "OTHER=ok RCH_REQUIRE_REMOTE=1 env -u OTHER cargo build",
            true,
        ),
        (
            "RCH_REQUIRE_REMOTE=1 env -u RCH_REQUIRE_REMOTE cargo build",
            false,
        ),
        ("env RCH_REQUIRE_REMOTE=1 env -i cargo build", false),
        (
            "env RCH_REQUIRE_REMOTE=0 env RCH_REQUIRE_REMOTE=on cargo build",
            true,
        ),
        ("env -C RCH_REQUIRE_REMOTE=1 cargo build", false),
        ("cargo test -- RCH_REQUIRE_REMOTE=1", false),
        ("sh -c 'RCH_REQUIRE_REMOTE=1 cargo build'", false),
        ("env -S 'RCH_REQUIRE_REMOTE=1 cargo build'", false),
        ("RCH_REQUIRE_REMOTE=$POLICY cargo build", false),
        ("RCH_REQUIRE_REMOTE=1 timeout 300 cargo test", true),
        (
            "RCH_REQUIRE_REMOTE=1 timeout 300 env -u RCH_REQUIRE_REMOTE cargo test",
            false,
        ),
        // A launcher that cannot be read does not lift the requirement.
        ("RCH_REQUIRE_REMOTE=1 timeout --unknown 5 cargo test", true),
        ("RCH_REQUIRE_REMOTE=1 timeout 5 env -S 'cargo test'", true),
    ] {
        assert_eq!(
            inline_remote_program(command).is_some(),
            required,
            "{command}"
        );
    }
}

/// `rch exec -- FOO=1 cmd` must keep FOO=1 an assignment. Quoting it as a
/// whole word made `sh` run a program named `FOO=1` (exit 127) on every local
/// fallback and non-cargo remote run. Run the joined text through a real shell.
#[cfg(unix)]
#[test]
fn join_exec_command_keeps_leading_assignments_as_assignments() {
    let _guard = test_guard!();
    let parts = vec![
        "RCH_T_A=one".to_string(),
        "RCH_T_B=two words".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        "printf '%s|%s' \"$RCH_T_A\" \"$RCH_T_B\"".to_string(),
    ];
    let joined = join_exec_command(&parts);
    let output = std::process::Command::new("sh") // ubs:ignore — executes only the fixed assignment/printf argv above to check real shell quoting.
        .arg("-c")
        .arg(&joined)
        .output()
        .expect("run sh");
    assert!(output.status.success(), "{joined}: {output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "one|two words");
    // The single-string form (`rch exec -- "FOO=1 cargo test"`) takes the same path.
    let single = join_exec_command(&["RCH_T_A=1 cargo test".to_string()]);
    assert_eq!(
        shell_words::split(&single).expect("valid shell words"),
        ["env", "RCH_T_A=1", "cargo", "test"]
    );
    // A non-assignment first word is untouched.
    assert_eq!(
        join_exec_command(&["=x".to_string(), "y".to_string()]),
        shell_words::join(["=x", "y"])
    );
}

#[test]
fn clean_overlay_fmt_check_allowlist_is_exact_and_read_only() {
    let _guard = test_guard!();
    assert!(is_clean_overlay_cargo_fmt_check(&[
        "cargo".into(),
        "fmt".into(),
        "--check".into(),
    ]));
    assert!(is_clean_overlay_cargo_fmt_check(&[
        "/usr/bin/cargo".into(),
        "+nightly".into(),
        "fmt".into(),
        "--all".into(),
        "--check".into(),
    ]));
    assert!(!is_clean_overlay_cargo_fmt_check(&[
        "cargo".into(),
        "fmt".into(),
    ]));
    assert!(!is_clean_overlay_cargo_fmt_check(&[
        "cargo".into(),
        "metadata".into(),
        "--check".into(),
    ]));
}

#[test]
fn source_content_receipt_admits_read_only_cargo_fmt_check_with_isolated_selection_id() {
    let _guard = test_guard!();
    let fmt_check = vec![
        "cargo".to_string(),
        "fmt".to_string(),
        "--all".to_string(),
        "--check".to_string(),
    ];
    let fmt_mutate = vec!["cargo".to_string(), "fmt".to_string(), "--all".to_string()];

    assert!(!is_isolated_source_cargo_fmt_check(
        false, false, &fmt_check
    ));
    assert!(is_isolated_source_cargo_fmt_check(true, false, &fmt_check));
    assert!(is_isolated_source_cargo_fmt_check(false, true, &fmt_check));
    assert!(is_isolated_source_cargo_fmt_check(true, true, &fmt_check));
    assert!(!is_isolated_source_cargo_fmt_check(
        false,
        true,
        &fmt_mutate
    ));

    let first =
        selection_project_for_source_content_fmt_check("frankentui", uuid::Uuid::from_u128(1));
    let second =
        selection_project_for_source_content_fmt_check("frankentui", uuid::Uuid::from_u128(2));
    assert!(first.starts_with("frankentui::clean-overlay::"));
    assert_eq!(first.len(), "frankentui::clean-overlay::".len() + 16);
    assert_ne!(first, second);
}

#[test]
fn join_exec_command_preserves_space_bearing_arg() {
    let _guard = test_guard!();
    // The outer shell merges `--features='foo bar'` into one argv
    // entry with a literal space. We must re-quote so `sh -c` does
    // not re-split it into two tokens.
    let parts = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--features=foo bar".to_string(),
    ];
    let joined = join_exec_command(&parts);
    let round_trip = shell_words::split(&joined).expect("valid shell words");
    assert_eq!(
        round_trip, parts,
        "space must survive round-trip through sh"
    );
}

#[test]
fn join_exec_command_preserves_quote_metachars() {
    let _guard = test_guard!();
    let parts = vec![
        "cargo".to_string(),
        "run".to_string(),
        "--".to_string(),
        "he said \"hi\"".to_string(),
        "$PATH".to_string(),
        "a;b".to_string(),
    ];
    let joined = join_exec_command(&parts);
    let round_trip = shell_words::split(&joined).expect("valid shell words");
    assert_eq!(round_trip, parts);
}

#[test]
fn join_exec_command_splits_single_shell_command_arg() {
    let _guard = test_guard!();
    let parts =
        vec!["env RUSTFLAGS=\"-C linker=cc\" cargo build --bin generate_react_goldens".to_string()];
    let joined = join_exec_command(&parts);
    let round_trip = shell_words::split(&joined).expect("valid shell words");
    assert_eq!(
        round_trip,
        vec![
            "env".to_string(),
            "RUSTFLAGS=-C linker=cc".to_string(),
            "cargo".to_string(),
            "build".to_string(),
            "--bin".to_string(),
            "generate_react_goldens".to_string(),
        ]
    );
    assert!(
        !joined.starts_with("'env "),
        "env wrapper must remain the executable, not part of one quoted command: {joined}"
    );
}

#[test]
fn join_exec_command_preserves_already_split_env_prefix() {
    let _guard = test_guard!();
    let parts = vec![
        "env".to_string(),
        "RUSTFLAGS=-C linker=cc".to_string(),
        "cargo".to_string(),
        "build".to_string(),
    ];
    let joined = join_exec_command(&parts);
    let round_trip = shell_words::split(&joined).expect("valid shell words");
    assert_eq!(round_trip, parts);
}

#[test]
fn join_exec_command_empty_input() {
    let _guard = test_guard!();
    let parts: Vec<String> = Vec::new();
    assert_eq!(join_exec_command(&parts), "");
}

#[test]
fn preview_command_names_what_exec_receives_and_where() {
    let _guard = test_guard!();
    use ChainDirectory::{Changed, Unchanged, Unknown};
    for (line, exec, directory) in [
        ("cargo build 2>&1", "cargo build", Unchanged),
        ("cargo build > 'my log' 2>&1", "cargo build", Unchanged),
        (
            "cargo build --release &",
            "cargo build --release",
            Unchanged,
        ),
        (
            "cargo build -j 8 | tee 'a|b'",
            "cargo build -j 8",
            Unchanged,
        ),
        ("cargo test a2>log.txt", "cargo test a2", Unchanged),
        (
            "RUST_LOG=x cargo test | tail",
            "env 'RUST_LOG=x' cargo test",
            Unchanged,
        ),
        (
            "cd app && cargo build",
            "cargo build",
            Changed("app".into()),
        ),
        (
            "cd app && cd ../lib && cargo test 2>&1",
            "cargo test",
            Changed("app/../lib".into()),
        ),
        (
            "cd a && cd /b && cargo build",
            "cargo build",
            Changed("/b".into()),
        ),
        ("cd $DIR && cargo build", "cargo build", Unknown),
        ("cd ~/app && cargo build", "cargo build", Unknown),
        ("cd - && cargo build", "cargo build", Unknown),
        ("cd $DIR && cd app && cargo build", "cargo build", Unknown),
        (
            "cd $DIR && cd /b && cargo build",
            "cargo build",
            Changed("/b".into()),
        ),
        // Lists: the last build, where the shell is when it gets there.
        (
            "cd app; cargo build 2>&1 | tail -3; cd ..; ls",
            "cargo build",
            Changed("app".into()),
        ),
        (
            "set -e\ncd app\ncargo build > log\ncd ../lib\ncargo test -p x &\nwait",
            "cargo test -p x",
            Changed("app/../lib".into()),
        ),
        (
            "cargo build || cargo build --offline",
            "cargo build --offline",
            Unchanged,
        ),
        (
            "cargo test -- 'a;b'; cd app",
            "cargo test -- 'a;b'",
            Unchanged,
        ),
        ("cd $DIR; cargo build; ls", "cargo build", Unknown),
    ] {
        let preview = PreviewCommand::new(&[line.to_string()]);
        assert!(preview.hook_runs.is_some(), "{line}");
        assert_eq!(preview.text, line);
        assert_eq!(preview.exec, exec, "{line}");
        assert_eq!(preview.directory, directory, "{line}");
    }
}

#[test]
fn only_an_unquoted_operator_in_a_single_argument_is_refused() {
    let _guard = test_guard!();
    for (line, operator) in [
        ("cargo build | xargs rm", "`|`"),
        ("bun test && echo done", "`&&`"),
        ("cargo build || true", "`||`"),
        ("cargo build; echo done", "`;`"),
        ("cargo build &", "`&`"),
        ("cargo build 2>&1", "`>&`"),
        ("cargo build >> log.txt", "`>>`"),
        ("cargo test < input.txt", "`<`"),
        ("(cargo build)", "`(`"),
        ("cargo test -- `date`", "```"),
        ("cargo build\ncargo test", "`\\n`"),
        ("cargo test -- 'a|b' é | tail", "`|`"),
    ] {
        let refusal = shell_operator_refusal(&[line.to_string()]).expect(line);
        assert!(refusal.contains(operator), "{line}: {refusal}");
        assert!(refusal.contains("rch exec -- cargo build 2>&1 | tail"));
    }
    let separate = ["cargo", "test", "--", "a|b", "|", "&&"].map(String::from);
    for accepted in [
        separate.as_slice(),
        &["cargo test -- 'a|b'".to_string()],
        &[r#"cargo test -- "a && b" c\;d"#.to_string()],
        &["cargo build --release\n".to_string()],
        &["make".to_string()],
        &[],
    ] {
        assert_eq!(shell_operator_refusal(accepted), None, "{accepted:?}");
        let preview = PreviewCommand::new(accepted);
        assert_eq!(preview.text, join_exec_command(accepted));
        assert_eq!(preview.exec, preview.text);
        assert_eq!(preview.hook_runs, None);
    }
    let program = tempfile::Builder::new()
        .prefix("tool (1)&")
        .tempfile()
        .unwrap();
    let program = program.path().to_str().unwrap().to_string();
    assert_eq!(shell_operator_refusal(&[program]), None);
}

#[test]
fn local_fallback_command_bypasses_cargo_wrapper() {
    let _guard = test_guard!();
    let command = local_fallback_command("cargo test -p rch");

    let has_bypass = command.get_envs().any(|(key, value)| {
        key == std::ffi::OsStr::new("RCH_CARGO_WRAPPER_BYPASS")
            && value == Some(std::ffi::OsStr::new("1"))
    });
    assert!(
        has_bypass,
        "local fallback must bypass the PATH cargo wrapper to avoid recursive rch exec"
    );
    let has_origin = command.get_envs().any(|(key, value)| {
        key == std::ffi::OsStr::new("RCH_CARGO_WRAPPER_ORIGIN")
            && value == Some(std::ffi::OsStr::new("rch"))
    });
    assert!(
        has_origin,
        "local fallback must stamp RCH_CARGO_WRAPPER_ORIGIN=rch so the strict shim accepts it"
    );

    let args = command.get_args().collect::<Vec<_>>();
    assert_eq!(
        args,
        vec![
            std::ffi::OsStr::new("-c"),
            std::ffi::OsStr::new("cargo test -p rch")
        ]
    );
}

#[test]
fn shell_wrapped_cargo_command_is_detected_before_exec_fallback() {
    let _guard = test_guard!();
    assert!(shell_wrapped_cargo_command(&[
        "bash".to_string(),
        "-lc".to_string(),
        "cargo build --release".to_string(),
    ]));
    assert!(shell_wrapped_cargo_command(&[
        "sh".to_string(),
        "-c".to_string(),
        "cargo clippy --workspace --all-targets && cargo build --release --example probe"
            .to_string(),
    ]));
    assert!(!shell_wrapped_cargo_command(&[
        "sh".to_string(),
        "-c".to_string(),
        "echo cargo build".to_string(),
    ]));
    assert!(!shell_wrapped_cargo_command(&[
        "cargo".to_string(),
        "build".to_string(),
    ]));
}

#[test]
fn remote_required_fallback_refuses_before_building_local_shell_command() {
    let _guard = test_guard!();
    let command = "bash -lc 'cargo test --lib focused_case -- --nocapture'";

    assert!(
        matches!(
            local_fallback_command_for_policy(command, true),
            Err(LocalFallbackRefusal::RemoteRequired)
        ),
        "remote-required policy must refuse before constructing a local shell fallback"
    );
    assert!(
        local_fallback_command_for_policy(command, false).is_ok(),
        "ordinary local fallback behavior remains available when remote is not required"
    );
}

#[cfg(unix)]
#[test]
fn policy_authorized_local_fallback_executes_the_strict_cargo_shim() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    let root = tempfile::tempdir().unwrap();
    let write_executable = |name: &str, body: &str| {
        let path = root.path().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let shim = write_executable("cargo", &crate::commands::shim::test_cargo_shim_body());
    let real = write_executable(
        "real-cargo",
        "#!/bin/sh\nprintf '%s:%s:%s\\n' \"$RCH_CARGO_WRAPPER_BYPASS\" \
\"$RCH_CARGO_WRAPPER_ORIGIN\" \"$*\"\nexit 37\n",
    );
    write_executable(
        "rch",
        "#!/bin/sh\nprintf 'unexpected offload\\n' >&2\nexit 95\n",
    );
    let requested = format!(
        "{} test --locked",
        shell_escape::escape(shim.to_str().unwrap().into())
    );
    assert!(matches!(
        local_fallback_command_for_policy(&requested, true),
        Err(LocalFallbackRefusal::RemoteRequired)
    ));
    // Explicit local placement is already authorized by the policy caller.
    // Even an inherited strict-remote flag must not make this recurse.
    let output = local_fallback_command_for_policy(&requested, false)
        .unwrap()
        .env("HOME", root.path())
        .env("PATH", format!("{}:/usr/bin:/bin", root.path().display()))
        .env("RCH_REAL_CARGO", real)
        .env("RCH_REQUIRE_REMOTE", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(37), "{output:?}");
    assert_eq!(output.stdout, b"1:rch:test --locked\n");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn remote_required_non_compilation_shell_wrapped_cargo_has_stable_refusal_code() {
    let _guard = test_guard!();
    let parts = vec![
        "bash".to_string(),
        "-lc".to_string(),
        "cargo test --lib focused_case -- --nocapture".to_string(),
    ];
    let command = join_exec_command(&parts);
    let classification = classify_command(&command);

    assert!(
        !classification.is_compilation,
        "global classification should keep arbitrary shell wrappers out of hook-mode offload"
    );
    assert!(
        matches!(
            local_fallback_command_for_policy(&command, true),
            Err(LocalFallbackRefusal::RemoteRequired)
        ),
        "RCH_REQUIRE_REMOTE must prevent the shell from running locally even when classification rejects it"
    );
    let classify = ExecRefusal::new(RefusalSource::Classification);
    assert!(
        remote_required_refusal_exit("non-compilation command", classify)
            .0
            .contains("RCH-E301")
    );
    assert!(
        !remote_required_refusal_exit(
            "dependency preflight failed",
            ExecRefusal::new(RefusalSource::DependencyPreflight)
        )
        .0
        .contains("RCH-E301"),
        "dependency-topology refusals should remain distinguishable from command-classification refusals"
    );
}

#[test]
fn env_flag_enabled_accepts_common_truthy_values() {
    let _guard = test_guard!();

    for value in ["1", "true", "TRUE", "yes", "on"] {
        assert!(env_flag_enabled(value), "{value} should be truthy");
    }

    for value in ["", "0", "false", "no", "off", "remote"] {
        assert!(!env_flag_enabled(value), "{value} should not be truthy");
    }
}

#[test]
fn hook_panic_fail_open_can_be_enabled_without_env_var() {
    let _guard = test_guard!();

    let previous = HOOK_MODE_PANIC_FAIL_OPEN.swap(false, Ordering::AcqRel);
    enable_hook_mode_panic_fail_open();
    assert!(
        hook_mode_panic_fail_open_enabled(),
        "installing the hook panic handler must mark no-subcommand hook mode as fail-open even when RCH_HOOK_MODE is unset"
    );
    HOOK_MODE_PANIC_FAIL_OPEN.store(previous, Ordering::Release);
}

fn test_lock() -> &'static Mutex<()> {
    static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
    ENV_MUTEX.get_or_init(|| Mutex::new(()))
}

struct TestOverridesGuard;

impl TestOverridesGuard {
    fn set(socket_path: &str, ssh_config: MockConfig, rsync_config: MockRsyncConfig) -> Self {
        let mut config = rch_common::RchConfig::default();
        config.general.socket_path = socket_path.to_string();
        crate::config::set_test_config_override(Some(config));

        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(ssh_config));
        set_mock_rsync_config_override(Some(rsync_config));

        Self
    }
}

impl Drop for TestOverridesGuard {
    fn drop(&mut self) {
        crate::config::set_test_config_override(None);
        clear_mock_overrides();
    }
}

struct ConfigOverrideGuard;

impl ConfigOverrideGuard {
    fn set(config: rch_common::RchConfig) -> Self {
        crate::config::set_test_config_override(Some(config));
        Self
    }
}

impl Drop for ConfigOverrideGuard {
    fn drop(&mut self) {
        crate::config::set_test_config_override(None);
    }
}

/// RAII wrapper around `tempfile::TempDir` that always reports the
/// canonical form of the scratch path via `.path()`, so subdirectories
/// derived from it pass `starts_with` against a canonicalized
/// topology root even when the OS routes `/tmp` through a symlink
/// (macOS resolves `/tmp` to `/private/tmp`).
///
/// Deliberately mimics the `tempfile::TempDir` shape (`.path()` only)
/// so call sites can continue to write
/// `temp_dir.path().join("subdir")` without change.
struct CanonicalTempDir {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl CanonicalTempDir {
    fn path(&self) -> &Path {
        &self.path
    }

    /// A test that points the process cwd here must leave the directory in
    /// place: a child process another test spawns meanwhile inherits that
    /// cwd, and once the directory is gone rsync fails with "getcwd(): No
    /// such file or directory" (the recovery-staging flake in the 2.1.30 and
    /// 2.1.32 gates).
    fn keep_after_test(&mut self) {
        self._dir.disable_cleanup(true);
    }
}

/// Create a platform-portable tempdir and a matching `PathTopologyPolicy`
/// whose canonical root points at the tempdir's canonical path.
///
/// Tests previously used `tempfile::tempdir_in("/data/projects")` +
/// `PathTopologyPolicy::default()` so the default `/data/projects`
/// topology would accept the tempdir paths. That pins tests to the
/// maintainer's dev machine and fails on every CI runner that doesn't
/// have `/data/projects`. This helper keeps the intent (tempdir paths
/// are "within topology") without the path pin — we simply build a
/// policy that recognises the tempdir itself as the topology root.
///
/// The tempdir path is canonicalized so macOS `/tmp -> /private/tmp`
/// and similar symlinks don't cause `starts_with` mismatches when
/// paths are compared against the policy.
///
/// The `alias_root` is set to a sibling path that is deliberately *not*
/// a prefix of the tempdir. This keeps
/// `normalize_project_path_with_policy` from trying to verify the alias
/// as a symlink (which fails when the alias is a plain directory or
/// missing) while still giving `is_within_sync_topology` a well-formed
/// second entry.
fn topology_tempdir() -> (CanonicalTempDir, PathTopologyPolicy) {
    let raw = tempfile::tempdir().expect("create tempdir");
    let canonical = std::fs::canonicalize(raw.path()).expect("canonicalize tempdir");
    let alias_root = canonical
        .parent()
        .map(|parent| {
            let leaf = canonical
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("tmp");
            parent.join(format!("{leaf}__rch_alias_sentinel"))
        })
        .unwrap_or_else(|| canonical.clone());
    let policy = PathTopologyPolicy::new(canonical.clone(), alias_root);
    (
        CanonicalTempDir {
            _dir: raw,
            path: canonical,
        },
        policy,
    )
}

/// A project the dependency planner can read. Planning proves materialization
/// of the primary root, so a directory without a manifest stops at RCH-E415.
fn write_minimal_cargo_manifest(project_dir: &Path) {
    std::fs::write(
        project_dir.join("Cargo.toml"),
        "[package]\nname = \"remote_compilation_helper\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .expect("write project manifest");
}

async fn spawn_mock_daemon(socket_path: &str, response: SelectionResponse) {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path).expect("Failed to bind mock socket");

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("Accept failed");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        let mut request_line = String::new();
        buf_reader
            .read_line(&mut request_line)
            .await
            .expect("Failed to read request");

        let body = serde_json::to_string(&response).expect("Serialize response");
        let http = format!("HTTP/1.1 200 OK\r\n\r\n{}", body);
        writer
            .write_all(http.as_bytes())
            .await
            .expect("Failed to write response");
        writer.flush().await.expect("Failed to flush response");
    });
}

#[tokio::test]
async fn test_non_bash_allowed() {
    let input = HookInput {
        tool_name: "Read".to_string(),
        tool_input: ToolInput {
            command: "anything".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_non_compilation_allowed() {
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "ls -la".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_process_hook_allows_beads_comment_with_embedded_build_text() {
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command:
                r#"br comments add ft-4tp7g.1 "remote proof blocked: cargo test -p rchd --lib""#
                    .to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    assert!(
        matches!(output, HookOutput::Allow(_)),
        "embedded build text in a Beads comment must not delegate to rch exec: {output:?}"
    );
}

#[tokio::test]
async fn test_process_hook_allows_env_prefixed_beads_comment_with_embedded_build_text() {
    let input = HookInput {
            tool_name: "Bash".to_string(),
            tool_input: ToolInput {
                command: r#"AGENT_NAME=Codex br comments add ft-4tp7g.4 "proof lane: cargo clippy --workspace""#
                    .to_string(),
                description: None,
            },
            session_id: None,
        };

    let output = process_hook(input).await;
    assert!(
        matches!(output, HookOutput::Allow(_)),
        "env-prefixed Beads comments with build text must not delegate to rch exec: {output:?}"
    );
}

#[tokio::test]
async fn test_process_hook_bypasses_classification_cache_without_env_flag() {
    let unique_cmd = "echo rch-hook-cache-bypass-without-env-marker";
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: unique_cmd.to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    assert!(output.is_allow());

    assert!(
        crate::cache::global_cache().get(unique_cmd).is_none(),
        "process_hook must bypass the cache even when RCH_HOOK_MODE is unset"
    );
}

#[tokio::test]
async fn test_compilation_detected() {
    let _lock = test_lock().lock().await;
    // Disable mock mode to test real fail-open behavior (no daemon = allow)
    mock::set_mock_enabled_override(Some(false));

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build --release".to_string(),
            description: None,
        },
        session_id: None,
    };

    // Without daemon, should fail-open and allow local execution
    // This tests that classification works and fail-open behavior is preserved
    let output = process_hook(input).await;
    assert!(
        output.is_allow(),
        "Expected allow when daemon unavailable (fail-open)"
    );

    // Reset mock override
    mock::set_mock_enabled_override(None);
}

// ========================================================================
// TimingEstimate and Timing Gating Tests
// ========================================================================

#[test]
fn test_timing_estimate_struct() {
    let _guard = test_guard!();
    let estimate = TimingEstimate {
        predicted_local_ms: 5000,
        predicted_speedup: Some(2.5),
    };
    assert_eq!(estimate.predicted_local_ms, 5000);
    assert_eq!(estimate.predicted_speedup, Some(2.5));
}

#[test]
fn test_timing_estimate_no_speedup() {
    let _guard = test_guard!();
    let estimate = TimingEstimate {
        predicted_local_ms: 3000,
        predicted_speedup: None,
    };
    assert_eq!(estimate.predicted_local_ms, 3000);
    assert!(estimate.predicted_speedup.is_none());
}

#[test]
fn test_estimate_timing_returns_none_without_history() {
    let _guard = test_guard!();
    // Currently returns None (fail-open) since no timing history exists
    let config = rch_common::RchConfig::default();
    let estimate =
        estimate_timing_for_build("test-project", Some(CompilationKind::CargoBuild), &config);
    assert!(estimate.is_none());
}

#[test]
fn test_timing_gating_thresholds_default() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig::default();
    // Default min_local_time_ms: 2000ms
    assert_eq!(config.min_local_time_ms, 2000);
    // Default speedup threshold: 1.2x
    assert!((config.remote_speedup_threshold - 1.2).abs() < 0.001);
}

#[test]
fn test_urlencoding_encode_basic() {
    let _guard = test_guard!();
    assert_eq!(urlencoding_encode("hello world"), "hello%20world");
    assert_eq!(urlencoding_encode("path/to/file"), "path%2Fto%2Ffile");
    assert_eq!(urlencoding_encode("foo:bar"), "foo%3Abar");
}

#[test]
fn test_urlencoding_encode_special_chars() {
    let _guard = test_guard!();
    assert_eq!(urlencoding_encode("a&b=c"), "a%26b%3Dc");
    assert_eq!(urlencoding_encode("100%"), "100%25");
    assert_eq!(urlencoding_encode("hello+world"), "hello%2Bworld");
}

#[test]
fn test_urlencoding_encode_no_encoding_needed() {
    let _guard = test_guard!();
    assert_eq!(urlencoding_encode("simple"), "simple");
    assert_eq!(
        urlencoding_encode("with-dash_underscore.dot~tilde"),
        "with-dash_underscore.dot~tilde"
    );
    assert_eq!(urlencoding_encode("ABC123"), "ABC123");
}

#[test]
fn test_urlencoding_encode_unicode() {
    let _guard = test_guard!();
    // Unicode characters should be encoded as UTF-8 bytes
    let encoded = urlencoding_encode("café");
    assert!(encoded.contains("%")); // 'é' should be encoded
    assert!(encoded.starts_with("caf")); // ASCII part preserved
}

#[test]
fn test_parse_jobs_flag_variants() {
    let _guard = test_guard!();
    assert_eq!(parse_jobs_flag("cargo build -j 8"), Some(8));
    assert_eq!(parse_jobs_flag("cargo build -j8"), Some(8));
    assert_eq!(parse_jobs_flag("cargo build --jobs 4"), Some(4));
    assert_eq!(parse_jobs_flag("cargo build --jobs=12"), Some(12));
    assert_eq!(parse_jobs_flag("cargo build -j=16"), Some(16));
    assert_eq!(parse_jobs_flag("cargo build --jobs=12"), Some(12));
    assert_eq!(parse_jobs_flag("cargo build -j"), None);
    assert_eq!(parse_jobs_flag("cargo build --jobs"), None);
}

#[test]
fn cargo_job_flags_belong_to_cargo_not_wrapper_or_program_arguments() {
    for command in [
        "cargo build -j '2'",
        "cargo +nightly build '--jobs=2'",
        "env -- /usr/bin/cargo build --jobs \"2\"",
        "/usr/bin/time -f '--jobs=64' -- cargo build -j2",
        "rustup run --install nightly cargo build -j2",
        "nice -n 10 env -- cargo build -j2",
        "timeout --signal TERM --kill-after 5 60 env -- cargo build -j2",
        "cargo build --config '--jobs=64' -j2",
        "cargo build --manifest-path 'some --jobs=64/Cargo.toml' -j2",
        "cargo build --features=-j64 -j2",
        "cargo run -j2 -- --jobs 64",
    ] {
        assert_eq!(parse_jobs_flag(command), Some(2), "{command}");
    }
    for command in [
        "cargo run -- --jobs 64",
        "cargo test -- --skip --jobs=64",
        "cargo build --config '--jobs=64'",
        "cargo build --manifest-path 'some --jobs=64/Cargo.toml'",
        "/usr/bin/time -f '-j64' cargo build",
        "env -u --jobs=64 cargo build",
        "bash scripts/gate.sh cargo test --jobs 64",
        "sh -c 'cargo build --jobs=64'",
    ] {
        assert_eq!(parse_jobs_flag(command), None, "{command}");
    }
}

#[test]
fn cargo_inline_jobs_follow_real_environment_precedence() {
    for (command, expected) in [
        ("CARGO_BUILD_JOBS='2' cargo build", Some(2)),
        ("env -- 'CARGO_BUILD_JOBS=2' cargo build", Some(2)),
        (
            "CARGO_BUILD_JOBS=2 CARGO_BUILD_JOBS=64 cargo build",
            Some(64),
        ),
        (
            "CARGO_BUILD_JOBS=2 env CARGO_BUILD_JOBS=64 cargo build",
            Some(64),
        ),
        (
            "env CARGO_BUILD_JOBS=64 env CARGO_BUILD_JOBS=2 cargo build",
            Some(2),
        ),
        ("CARGO_BUILD_JOBS=64 cargo build -j2", Some(2)),
        ("CARGO_BUILD_JOBS=2 env -i cargo build", None),
        (
            "CARGO_BUILD_JOBS=2 env --ignore-environment cargo build",
            None,
        ),
        (
            "CARGO_BUILD_JOBS=2 env -u CARGO_BUILD_JOBS cargo build",
            None,
        ),
        (
            "CARGO_BUILD_JOBS=2 env --unset=CARGO_BUILD_JOBS cargo build",
            None,
        ),
        (
            "CARGO_BUILD_JOBS=2 env -uCARGO_BUILD_JOBS cargo build",
            None,
        ),
        ("CARGO_BUILD_JOBS=2 env -u OTHER cargo build", Some(2)),
        (
            "CARGO_BUILD_JOBS=2 env -i CARGO_BUILD_JOBS=64 cargo build",
            Some(64),
        ),
        (
            "CARGO_BUILD_JOBS=2 env -u CARGO_BUILD_JOBS CARGO_BUILD_JOBS=64 cargo build",
            Some(64),
        ),
        (
            "env CARGO_BUILD_JOBS=2 time -f CARGO_BUILD_JOBS=64 cargo build",
            Some(2),
        ),
        ("time -f CARGO_BUILD_JOBS=64 cargo build", None),
        (
            "env CARGO_BUILD_JOBS=2 rustup run nightly cargo build",
            Some(2),
        ),
        (
            "CARGO_BUILD_JOBS=2 nice -n 10 env CARGO_BUILD_JOBS=64 cargo build",
            Some(64),
        ),
        ("timeout 60 env CARGO_BUILD_JOBS=2 cargo build", Some(2)),
        ("cargo run -- CARGO_BUILD_JOBS=64", None),
        ("cargo build --config CARGO_BUILD_JOBS=64", None),
        (
            "CARGO_BUILD_JOBS=2 env CARGO_BUILD_JOBS=invalid cargo build",
            None,
        ),
        ("CARGO_BUILD_JOBS=2 cargo build -j0", None),
        ("CARGO_BUILD_JOBS=2 cargo build --jobs", None),
        ("env -S 'CARGO_BUILD_JOBS=2 cargo build'", None),
    ] {
        assert_eq!(cargo_job_count_for_command(command), expected, "{command}");
    }
}

#[test]
fn cargo_reservations_ignore_payload_controls_and_track_effective_build_jobs() {
    let config = rch_common::CompilationConfig {
        build_slots: 12,
        test_slots: 8,
        check_slots: 4,
        ..Default::default()
    };
    for (kind, command, expected) in [
        (CompilationKind::CargoBuild, "cargo run -- --jobs 64", 12),
        (
            CompilationKind::CargoBuild,
            "cargo run -- CARGO_BUILD_JOBS=64",
            12,
        ),
        (
            CompilationKind::CargoTest,
            "cargo test -- --test-threads=3 --skip --jobs=64",
            3,
        ),
        (
            CompilationKind::CargoTest,
            "cargo test --no-run -- CARGO_BUILD_JOBS=1",
            12,
        ),
        (
            CompilationKind::CargoTest,
            "env -u CARGO_BUILD_JOBS cargo test --no-run",
            12,
        ),
        (
            CompilationKind::CargoTest,
            "env CARGO_BUILD_JOBS='2' cargo test --no-run",
            2,
        ),
        (
            CompilationKind::CargoBuild,
            "CARGO_BUILD_JOBS=2 env CARGO_BUILD_JOBS=64 cargo build",
            64,
        ),
        (CompilationKind::CargoCheck, "cargo check --jobs '2'", 2),
        (CompilationKind::CargoClippy, "cargo clippy -- -j64", 4),
        (
            CompilationKind::Job,
            "bash gate.sh cargo_test --jobs 64",
            12,
        ),
        (CompilationKind::Gcc, "gcc -c 'CARGO_BUILD_JOBS=64.c'", 12),
        (CompilationKind::Make, "make -j2", 2),
        (CompilationKind::Ninja, "ninja -j2", 2),
        (
            CompilationKind::CmakeBuild,
            "cmake --build build --parallel 2",
            2,
        ),
        (CompilationKind::Meson, "meson compile -j2", 2),
    ] {
        assert_eq!(
            estimate_cores_for_command(Some(kind), command, &config),
            expected,
            "{command}"
        );
    }
}

/// bd-8csrs: a job is sized by a Cargo job count in its own Cargo argv, and
/// otherwise by the configured default. rchd may cap only that default at a
/// smaller requested worker, so every stated control must read as stated,
/// including one rch cannot resolve: Cargo still obeys it.
#[test]
fn job_estimate_is_default_only_when_the_job_states_no_cargo_job_count() {
    let config = rch_common::CompilationConfig {
        build_slots: 4,
        test_slots: 8,
        check_slots: 2,
        ..Default::default()
    };
    for (command, defaulted, estimate) in [
        // The 2.1.39 canary command: a shell payload's -j is never read.
        (
            "sh -c 'mkdir -p out && cargo test -j 1 > out/test.txt 2>&1'",
            true,
            4,
        ),
        ("./scripts/gate.sh -j 2", true, 4),
        ("cargo test", true, 4),
        ("cargo run -- -j 8", true, 4),
        ("cargo test -- --test-threads 2", true, 4),
        ("cargo test -j 3", false, 3),
        ("cargo test --jobs=8", false, 8),
        ("CARGO_BUILD_JOBS=2 cargo test", false, 2),
        ("env CARGO_BUILD_JOBS=6 cargo build", false, 6),
        ("cargo build -j -1", false, 4),
        ("cargo build --jobs default", false, 4),
        ("CARGO_BUILD_JOBS=bad cargo build", false, 4),
        ("env -u CARGO_BUILD_JOBS cargo build", false, 4),
    ] {
        assert_eq!(job_estimate_is_default(command), defaulted, "{command}");
        assert_eq!(
            estimate_cores_for_command(Some(CompilationKind::Job), command, &config),
            estimate,
            "{command}"
        );
    }
}

#[test]
fn test_parse_test_threads_variants() {
    let _guard = test_guard!();
    assert_eq!(
        parse_test_threads("cargo test -- --test-threads=4"),
        Some(4)
    );
    assert_eq!(
        parse_test_threads("cargo test -- --test-threads 2"),
        Some(2)
    );
    assert_eq!(parse_test_threads("cargo test"), None);
}

#[test]
fn test_go_classification_drives_reservations_and_test_kind() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 12,
        test_slots: 8,
        check_slots: 4,
        ..Default::default()
    };
    for (verb, kind, default, is_test) in [
        // Go builds offload only with an explicit output file (go_build_output).
        ("build -o bin/app", CompilationKind::GoBuild, 12, false),
        ("test", CompilationKind::GoTest, 8, true),
        ("vet", CompilationKind::GoVet, 4, false),
    ] {
        if kind == CompilationKind::GoBuild && !cfg!(unix) {
            continue;
        }
        for (command, expected) in [
            (format!("go {verb} ./..."), default),
            (format!("go {verb} -p 2 ./..."), 2),
        ] {
            let classification = classify_command(&command);
            assert!(classification.is_compilation, "{command}");
            assert_eq!(classification.kind, Some(kind), "{command}");
            assert_eq!(is_test_kind(classification.kind), is_test, "{command}");
            assert_eq!(
                estimate_cores_for_command(classification.kind, &command, &config),
                expected,
                "{command}"
            );
        }
    }
}

#[test]
fn test_estimate_cores_for_command() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 10,
        check_slots: 3,
        ..Default::default()
    };

    let build =
        estimate_cores_for_command(Some(CompilationKind::CargoBuild), "cargo build", &config);
    assert_eq!(build, 6);

    let build_jobs = estimate_cores_for_command(
        Some(CompilationKind::CargoBuild),
        "cargo build -j 12",
        &config,
    );
    assert_eq!(build_jobs, 12);

    let test_default =
        estimate_cores_for_command(Some(CompilationKind::CargoTest), "cargo test", &config);
    assert_eq!(test_default, 10);

    let test_threads = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --test-threads=4",
        &config,
    );
    assert_eq!(test_threads, 4);

    let test_jobs = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -j 1 -p rchd --lib",
        &config,
    );
    assert_eq!(test_jobs, 1);

    let test_long_jobs = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test --jobs=3 -p rchd --lib",
        &config,
    );
    assert_eq!(test_long_jobs, 3);

    let test_jobs_override_threads = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -j 1 -- --test-threads=8",
        &config,
    );
    assert_eq!(test_jobs_override_threads, 1);

    let test_build_jobs_env = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "CARGO_BUILD_JOBS=2 cargo test -p rchd --lib",
        &config,
    );
    assert_eq!(test_build_jobs_env, 2);

    let test_env = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "RUST_TEST_THREADS=3 cargo test",
        &config,
    );
    assert_eq!(test_env, 3);

    let check_default =
        estimate_cores_for_command(Some(CompilationKind::CargoCheck), "cargo check", &config);
    assert_eq!(check_default, 3);
}

// =========================================================================
// Classification + threshold interaction tests
// =========================================================================

#[test]
fn test_cargo_xwin_quoted_options_preserve_classification_and_admission() {
    use rch_common::admit_preflight::{preflight, required_os_for_command};
    use rch_common::patterns::cargo_xwin_compilation_kind;

    let _guard = test_guard!();
    for (subcommand, kind, family) in [
        ("build", CompilationKind::CargoBuild, "cargo_build"),
        ("check", CompilationKind::CargoCheck, "cargo_check"),
        ("clippy", CompilationKind::CargoClippy, "cargo_clippy"),
    ] {
        for (prefix, toolchain) in [
            (vec!["cargo", "--config=build.jobs=2", "xwin"], None),
            (
                vec![
                    "cargo",
                    "+nightly-2026-08-31",
                    "--config=build.jobs=2",
                    "xwin",
                ],
                Some("nightly-2026-08-31"),
            ),
            (vec!["cargo-xwin"], None),
            (vec!["cargo-xwin", "xwin"], None),
            (
                vec![
                    "env",
                    "RCH_XWIN_NOTE=placeholder --target=aarch64-apple-darwin",
                    "cargo",
                    "--config=build.jobs=2",
                    "xwin",
                ],
                None,
            ),
        ] {
            for (target, expected_os) in [
                ("x86_64-pc-windows-msvc", None),
                ("aarch64-pc-windows-msvc", None),
                ("aarch64-apple-darwin", Some("darwin")),
            ] {
                let target_argument = format!("--target={target}");
                let mut argv = prefix.clone();
                argv.extend([
                    subcommand,
                    "--config=build.jobs=2",
                    "--locked",
                    "--all-targets",
                    target_argument.as_str(),
                ]);
                if subcommand == "clippy" {
                    argv.extend(["--", "-D", "warnings"]);
                }
                let command = shell_words::join(&argv);
                assert!(command.contains("'--config=build.jobs=2'"), "{command}");
                assert!(
                    command.contains(&format!("'{target_argument}'")),
                    "{command}"
                );
                assert_eq!(
                    cargo_xwin_compilation_kind(&command),
                    Some(kind),
                    "{command}"
                );
                let classification = classify_command(&command);
                assert!(classification.is_compilation, "{command}");
                assert_eq!(classification.kind, Some(kind), "{command}");

                let result = preflight(&command, true);
                let expected_toolchains: Vec<String> = toolchain
                    .into_iter()
                    .map(|value| value.to_string())
                    .collect();
                assert!(result.is_compilation, "{command}");
                assert_eq!(result.family.as_deref(), Some(family), "{command}");
                assert!(result.required.needs_cargo, "{command}");
                assert_eq!(
                    result.required.needs_targets,
                    vec![target.to_string()],
                    "{command}"
                );
                assert_eq!(
                    result.required.needs_toolchains, expected_toolchains,
                    "{command}"
                );
                assert_eq!(
                    result.required.needs_os.as_deref(),
                    expected_os,
                    "{command}"
                );
                assert_eq!(
                    required_os_for_command(&command).as_deref(),
                    expected_os,
                    "{command}"
                );
                let requirement = result.required.to_requirement(1);
                assert!(requirement.needs_cargo, "{command}");
                assert_eq!(
                    requirement.needs_targets, result.required.needs_targets,
                    "{command}"
                );
                assert_eq!(
                    requirement.needs_toolchains, result.required.needs_toolchains,
                    "{command}"
                );
                assert_eq!(requirement.needs_os.as_deref(), expected_os, "{command}");
            }
        }
    }
}

#[test]
fn test_cargo_xwin_quoted_mentions_and_nonliteral_options_do_not_authorize_offload() {
    use rch_common::admit_preflight::{preflight, required_os_for_command};
    use rch_common::patterns::cargo_xwin_compilation_kind;

    let _guard = test_guard!();
    for (subcommand, kind) in [
        ("build", CompilationKind::CargoBuild),
        ("check", CompilationKind::CargoCheck),
        ("clippy", CompilationKind::CargoClippy),
    ] {
        for argv in [
            vec![
                "cargo",
                "--config=xwin",
                subcommand,
                "--target",
                "x86_64-pc-windows-msvc",
            ],
            vec![
                "cargo",
                "--config",
                "xwin",
                subcommand,
                "--target",
                "x86_64-pc-windows-msvc",
            ],
            vec![
                "cargo",
                subcommand,
                "--manifest-path",
                "cargo xwin check",
                "--target",
                "x86_64-pc-windows-msvc",
            ],
        ] {
            let command = shell_words::join(&argv);
            assert_eq!(cargo_xwin_compilation_kind(&command), None, "{command}");
            assert_eq!(classify_command(&command).kind, Some(kind), "{command}");
            assert_eq!(
                preflight(&command, true).required.needs_os.as_deref(),
                Some("windows"),
                "{command}"
            );
            assert_eq!(
                required_os_for_command(&command).as_deref(),
                Some("windows"),
                "{command}"
            );
        }
    }
    for command in [
        "cargo 'xwin' check '--target=x86_64-pc-windows-msvc'",
        "cargo xwin 'check' '--target=x86_64-pc-windows-msvc'",
        "cargo-xwin 'xwin' clippy '--target=x86_64-pc-windows-msvc'",
        "cargo-xwin 'clippy' '--target=x86_64-pc-windows-msvc'",
        "'cargo-xwin' check '--target=x86_64-pc-windows-msvc'",
        "cargo xwin check '--help'",
        "cargo xwin check --config='build.jobs=2'",
    ] {
        assert_eq!(cargo_xwin_compilation_kind(command), None, "{command}");
        assert!(!classify_command(command).is_compilation, "{command}");
    }
    for value in [
        "two words",
        "a\"b",
        "a'b",
        r"a\b",
        "$value",
        "`value`",
        "a;b",
        "a|b",
        "a&b",
        "<value>",
        "(value)",
        "{a,b}",
        "*",
        "[value]",
        "#value",
        "~value",
    ] {
        let option = format!("--config={value}");
        let command = shell_words::join(["cargo", "xwin", "check", option.as_str()]);
        assert_eq!(cargo_xwin_compilation_kind(&command), None, "{command}");
        assert!(!classify_command(&command).is_compilation, "{command}");
    }
}

#[test]
fn test_classification_confidence_levels() {
    let _guard = test_guard!();
    // High confidence: explicit cargo build
    let result = classify_command("cargo build");
    assert!(result.is_compilation);
    assert!(result.confidence >= 0.90);

    // Still compilation but different command
    let result = classify_command("cargo test --release");
    assert!(result.is_compilation);
    assert!(result.confidence >= 0.85);

    // Non-compilation cargo commands should not trigger
    let result = classify_command("cargo fmt");
    assert!(!result.is_compilation);
}

#[test]
fn test_classification_bun_commands() {
    let _guard = test_guard!();
    // Bun compilation commands should be intercepted
    let result = classify_command("bun test");
    assert!(result.is_compilation);

    let result = classify_command("bun typecheck");
    assert!(result.is_compilation);

    // Bun watch modes should NOT be intercepted
    let result = classify_command("bun test --watch");
    assert!(!result.is_compilation);

    let result = classify_command("bun typecheck --watch");
    assert!(!result.is_compilation);

    // Bun package management should NOT be intercepted
    let result = classify_command("bun install");
    assert!(!result.is_compilation);

    let result = classify_command("bun add react");
    assert!(!result.is_compilation);

    let result = classify_command("bun remove react");
    assert!(!result.is_compilation);

    let result = classify_command("bun link");
    assert!(!result.is_compilation);

    // Bun execution helpers should NOT be intercepted
    let result = classify_command("bun run build");
    assert!(!result.is_compilation);

    let result = classify_command("bun build");
    assert!(!result.is_compilation);

    let result = classify_command("bun dev");
    assert!(!result.is_compilation);

    let result = classify_command("bun repl");
    assert!(!result.is_compilation);

    let result = classify_command("bun x vite build");
    assert!(!result.is_compilation);

    let result = classify_command("bunx vite build");
    assert!(!result.is_compilation);
}

#[test]
fn test_classification_c_compilers_and_build_systems() {
    let _guard = test_guard!();
    let result = classify_command("gcc -O2 -o hello hello.c");
    assert!(result.is_compilation);

    let result = classify_command("g++ -std=c++20 -o hello hello.cpp");
    assert!(result.is_compilation);

    let result = classify_command("clang -o hello hello.c");
    assert!(result.is_compilation);

    let result = classify_command("clang++ -o hello hello.cpp");
    assert!(result.is_compilation);

    let result = classify_command("make");
    assert!(result.is_compilation);

    let result = classify_command("ninja -C build");
    assert!(result.is_compilation);

    let result = classify_command("cmake --build build");
    assert!(result.is_compilation);
}

#[test]
fn test_classification_env_wrapped_commands() {
    let _guard = test_guard!();
    let result = classify_command("RUST_BACKTRACE=1 cargo test");
    assert!(result.is_compilation);

    let result = classify_command("RUST_TEST_THREADS=4 cargo test");
    assert!(result.is_compilation);
}

#[test]
fn test_classification_rejects_shell_metachars() {
    let _guard = test_guard!();
    // Issue #24: benign trailing structure (pipe to pager / background /
    // redirect) is now extracted and offloaded rather than declined.
    let result = classify_command("cargo build | tee log.txt");
    assert!(result.is_compilation, "got: {:?}", result.reason);
    assert_eq!(
        result.extracted_command.as_deref(),
        Some("cargo build | tee log.txt")
    );

    let result = classify_command("cargo build &");
    assert!(result.is_compilation, "got: {:?}", result.reason);
    assert_eq!(result.extracted_command.as_deref(), Some("cargo build &"));

    let result = classify_command("cargo build > output.log");
    assert!(result.is_compilation, "got: {:?}", result.reason);
    assert_eq!(
        result.extracted_command.as_deref(),
        Some("cargo build > output.log")
    );

    // Truly unsafe structures are still declined.
    // Subshell capture should not be intercepted.
    let result = classify_command("result=$(cargo build)");
    assert!(!result.is_compilation);
    assert!(result.reason.contains("subshell"));

    // Input redirect (transforms input) should not be intercepted.
    let result = classify_command("cargo build < input.txt");
    assert!(!result.is_compilation);
    assert!(result.reason.contains("input"));

    // Pipe into a non-pager command should not be intercepted.
    let result = classify_command("cargo build | xargs rm");
    assert!(!result.is_compilation);
    assert!(result.reason.contains("pipe"));
}

#[test]
fn test_extract_project_name() {
    let _guard = test_guard!();
    // The function uses current directory, but we can test it runs
    let project = command_parsing::extract_project_name();
    assert!(!project.is_empty());
}

/// Regression test for GitHub #9: when a custom [`PathTopologyPolicy`]
/// is supplied and the cwd lives under the configured canonical root,
/// normalization must succeed and must not fall back to the
/// default `/data/projects` root.
#[test]
fn test_extract_project_name_honors_custom_policy() {
    let _guard = test_guard!();
    use std::fs;

    // Create an isolated canonical root inside the OS temp dir.
    let tmp = std::env::temp_dir().join(format!(
        "rch_extract_custom_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&tmp).expect("create canonical root");
    let project_dir = tmp.join("sample_project");
    fs::create_dir_all(&project_dir).expect("create project dir");

    // Resolve to the real path so symlinked temp dirs (e.g. /tmp -> /private/tmp
    // on macOS) don't trip the `OutsideCanonicalRoot` check.
    let canonical_tmp = fs::canonicalize(&tmp).expect("canonicalize tmp");
    let canonical_project = fs::canonicalize(&project_dir).expect("canonicalize project");

    let policy = PathTopologyPolicy::new(canonical_tmp.clone(), canonical_tmp.clone());

    let prev_cwd = std::env::current_dir().ok();
    std::env::set_current_dir(&canonical_project).expect("cd into project dir");

    let project = extract_project_name_with_policy(&policy);

    // Restore cwd before any assertion so failure doesn't poison other tests.
    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }
    // Leave `tmp` in place: see `CanonicalTempDir::keep_after_test`.

    // The project name must be based on the configured root's subdir,
    // and crucially must not equal "unknown" (the fallback when
    // normalization against the default `/data/projects` policy fails).
    assert!(
        project.starts_with("sample_project-"),
        "expected project name to start with sample_project-, got {:?} \
             (cwd was {:?})",
        project,
        canonical_project
    );
}

// =========================================================================
// Hook output protocol tests
// =========================================================================

#[test]
fn test_hook_output_allow_is_empty() {
    let _guard = test_guard!();
    // Allow output should serialize to nothing (empty stdout = allow)
    let output = HookOutput::allow();
    assert!(output.is_allow());
}

#[test]
fn test_hook_output_deny_serializes() {
    let _guard = test_guard!();
    let output = HookOutput::deny("Test denial reason".to_string());
    let json = serde_json::to_string(&output).expect("Should serialize");
    assert!(json.contains("deny"));
    assert!(json.contains("Test denial reason"));
}

#[test]
fn test_selected_worker_to_config() {
    let _guard = test_guard!();
    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("test-worker"),
        host: "192.168.1.100".to_string(),
        user: "ubuntu".to_string(),
        identity_file: "~/.ssh/id_rsa".to_string(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(2),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 75.5,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };

    let config = selected_worker_to_config(&worker);
    assert_eq!(config.id.as_str(), "test-worker");
    assert_eq!(config.host, "192.168.1.100");
    assert_eq!(config.user, "ubuntu");
    assert_eq!(config.total_slots, 8);
}

#[test]
fn test_parse_preferred_workers_dedupes_ordered_values() {
    let _guard = test_guard!();
    let workers = command_parsing::dedupe_worker_ids(command_parsing::parse_preferred_workers(
        " ts2, vmi1,,ts2 , vmi2 ",
    ));
    let ids: Vec<&str> = workers.iter().map(|worker| worker.as_str()).collect();
    assert_eq!(ids, vec!["ts2", "vmi1", "vmi2"]);
}

#[test]
fn test_parse_preferred_workers_from_toml_routing_section() {
    let _guard = test_guard!();
    let toml = r#"
[general]
enabled = true

[routing]
preferred_workers = ["hz2", " vmi1264463 ", ""]
"#;
    let ids: Vec<String> = command_parsing::parse_preferred_workers_from_toml(toml)
        .iter()
        .map(|w| w.as_str().to_string())
        .collect();
    assert_eq!(ids, vec!["hz2".to_string(), "vmi1264463".to_string()]);
}

#[test]
fn test_parse_preferred_workers_from_toml_absent_or_malformed_is_empty() {
    let _guard = test_guard!();
    assert!(
        command_parsing::parse_preferred_workers_from_toml("[general]\nenabled = true\n")
            .is_empty()
    );
    assert!(
        command_parsing::parse_preferred_workers_from_toml("[routing]\nother = 1\n").is_empty()
    );
    assert!(
        command_parsing::parse_preferred_workers_from_toml(
            "[routing]\npreferred_workers = \"hz2\"\n"
        )
        .is_empty()
    );
    assert!(command_parsing::parse_preferred_workers_from_toml("this is not toml {{{").is_empty());
    assert!(command_parsing::parse_preferred_workers_from_toml("").is_empty());
}

#[test]
fn test_preferred_workers_from_config_path_missing_file_is_empty() {
    let _guard = test_guard!();
    let missing = std::path::Path::new("/tmp/definitely-not-a-real-rch-config-xyz.toml");
    assert!(command_parsing::preferred_workers_from_config_path(missing).is_empty());
}

#[test]
fn test_remote_required_refusal_retryable_classification() {
    let _guard = test_guard!();
    // rch#31: transient capacity/daemon refusals are retryable (distinct exit
    // code 103); permanent per-invocation refusals stay EXIT_BUILD_ERROR.
    for (retryable, source) in [
        ("daemon unavailable", RefusalSource::Daemon),
        ("no worker assigned", RefusalSource::Capacity),
        ("transfer skipped", RefusalSource::TransferSkipped),
        ("remote execution failed", RefusalSource::Pipeline),
    ] {
        let (summary, status) = remote_required_refusal_exit(retryable, ExecRefusal::new(source));
        assert!(
            status == EXIT_REMOTE_REQUIRED_REFUSED,
            "{retryable} should be retryable"
        );
        assert!(
            summary.contains("retryable"),
            "{retryable} summary should carry the typed retryable marker"
        );
    }
    for (permanent, source) in [
        ("non-compilation command", RefusalSource::Classification),
        ("config unavailable", RefusalSource::Configuration),
    ] {
        let (summary, status) = remote_required_refusal_exit(permanent, ExecRefusal::new(source));
        assert!(
            status == EXIT_BUILD_ERROR,
            "{permanent} should NOT be retryable"
        );
        assert!(
            !summary.contains("retryable"),
            "{permanent} summary must not claim retryable"
        );
    }
}

#[test]
fn test_requested_worker_refusal_summary_is_stable_and_actionable() {
    let _guard = test_guard!();
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::NoMatchingWorkers,
        build_id: None,
        diagnostics: None,
    };

    let summary = requested_worker_refusal_summary(&[WorkerId::new("missing")], &response)
        .expect("explicit request should produce a refusal summary");
    assert!(summary.starts_with("[RCH-I001]"));
    assert!(summary.contains("requested worker set [missing]"));
    assert!(summary.contains("run `rch diagnose -- <command>`"));
}

#[test]
fn test_selected_worker_must_belong_to_requested_set() {
    let _guard = test_guard!();
    let requested = [WorkerId::new("worker-a"), WorkerId::new("worker-b")];
    assert!(selected_worker_is_requested(
        &WorkerId::new("worker-b"),
        &requested
    ));
    assert!(!selected_worker_is_requested(
        &WorkerId::new("worker-c"),
        &requested
    ));
    assert!(selected_worker_is_requested(
        &WorkerId::new("automatic"),
        &[]
    ));
}

#[test]
fn exact_exec_worker_overrides_preferences_and_retries_cannot_escape() {
    let _guard = test_guard!();
    let inherited = vec![
        WorkerId::new("project-worker"),
        WorkerId::new("environment-worker"),
    ];
    let mut inherited_reads = 0;
    let pinned = exec_worker_preferences(Some(WorkerId::new("native-worker")), || {
        inherited_reads += 1;
        inherited.clone()
    });
    assert_eq!(
        inherited_reads, 0,
        "an explicit pin must not read merged preferences"
    );
    assert_eq!(pinned, vec![WorkerId::new("native-worker")]);
    assert!(selected_worker_is_requested(
        &WorkerId::new("native-worker"),
        &pinned
    ));
    assert!(!selected_worker_is_requested(
        &WorkerId::new("project-worker"),
        &pinned
    ));
    assert!(!selected_worker_is_requested(
        &WorkerId::new("environment-worker"),
        &pinned
    ));
    assert_eq!(
        exec_worker_preferences(None, || inherited.clone()),
        inherited
    );
    // The same original singleton feeds the capacity retry picker. These are
    // policy inputs, not a live worker/reservation or compilation receipt.
    let snapshots = vec![
        WorkerCapacitySnapshot {
            id: WorkerId::new("project-worker"),
            healthy: true,
            pressure_critical: false,
            free_slots: 64,
            total_slots: 64,
            reports_all_slots: false,
            speed_score: 100.0,
            memory_pressure: None,
            memory_total_gib: None,
            disk_free_gb: None,
        },
        WorkerCapacitySnapshot {
            id: WorkerId::new("native-worker"),
            healthy: true,
            pressure_critical: false,
            free_slots: 4,
            total_slots: 4,
            reports_all_slots: false,
            speed_score: 50.0,
            memory_pressure: None,
            memory_total_gib: None,
            disk_free_gb: None,
        },
    ];
    assert_eq!(
        pick_bigger_worker(&snapshots, &[], &pinned),
        Some(WorkerId::new("native-worker"))
    );
    assert!(pick_bigger_worker(&snapshots, &[WorkerId::new("native-worker")], &pinned).is_none());
}

// =========================================================================
// Mock daemon socket tests
// =========================================================================

#[tokio::test]
async fn test_daemon_query_missing_socket() {
    // Query a non-existent socket should fail gracefully
    let result = query_daemon(
        "/tmp/nonexistent_rch_test.sock",
        "testproj",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100), // 100µs classification time
        None,
        None,
        false,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("not found") || err_msg.contains("No such file"));
}

fn queued_selection_test_lease(path: PathBuf) -> DurableLeaseWriter {
    let writer = DurableLeaseWriter {
        path,
        #[cfg(unix)]
        recovery_ownership: None,
        lease: Arc::new(std::sync::Mutex::new(DurableJobLease::new(
            JobIdentity::new_local(),
            std::process::id(),
            None,
            None,
            0,
            false,
            true,
            "test-fingerprint".into(),
        ))),
    };
    writer.persist().unwrap();
    writer
}

#[test]
fn daemon_ownership_is_persisted_before_admission_and_survives_retries() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("lease.json"));
    assert_eq!(writer.snapshot().schema_version, 1);
    let original = retained.join("configured.sock");
    let original = writer.bind_daemon_socket(&original).unwrap();
    let bound = read_retry_lease(&writer);
    assert_eq!(
        bound.schema_version,
        rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION
    );
    assert_eq!(
        bound.daemon_socket_path.as_deref(),
        Some(Path::new(&original))
    );
    assert!(bound.identity.remote_build_id.is_none());

    // Self-healing may select another endpoint only before a request could
    // have acquired admission. Bind it before the next dispatch.
    let recovered = writer
        .bind_daemon_socket(&retained.join("recovered.sock"))
        .unwrap();
    writer.admit(42, &WorkerId::new("worker-a")).unwrap();
    let admitted = read_retry_lease(&writer);
    assert_eq!(
        admitted.daemon_socket_path.as_deref(),
        Some(Path::new(&recovered))
    );
    let bytes = std::fs::read(&writer.path).unwrap();
    assert!(writer.bind_daemon_socket(Path::new(&original)).is_err());
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    let intent = writer.begin_retry_selection(Some(42)).unwrap();
    assert_eq!(
        read_retry_lease(&writer).daemon_socket_path,
        admitted.daemon_socket_path
    );
    assert!(writer.bind_daemon_socket(Path::new(&original)).is_err());
    writer.restore_after_unadmitted_retry(intent).unwrap();
    assert_eq!(read_retry_lease(&writer), admitted);

    let uncertain = queued_selection_test_lease(retained.join("uncertain.json"));
    uncertain.bind_daemon_socket(Path::new(&original)).unwrap();
    uncertain.heartbeat("selection_unconfirmed").unwrap();
    let bytes = std::fs::read(&uncertain.path).unwrap();
    assert!(uncertain.bind_daemon_socket(Path::new(&recovered)).is_err());
    assert_eq!(std::fs::read(&uncertain.path).unwrap(), bytes);
}

#[test]
fn daemon_completion_cannot_acknowledge_another_daemon_owner() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("lease.json"));
    writer
        .bind_daemon_socket(&retained.join("owner.sock"))
        .unwrap();
    writer.admit(42, &WorkerId::new("worker-a")).unwrap();
    let mut foreign = writer.snapshot();
    foreign.daemon_socket_path = Some(retained.join("other.sock"));
    let before = std::fs::read(&writer.path).unwrap();
    assert!(writer.acknowledge_observed_completion(&foreign, 0).is_err());
    assert_eq!(std::fs::read(&writer.path).unwrap(), before);
    assert!(!writer.snapshot().terminal_acknowledged);
}

#[test]
fn compiler_admission_reference_binds_one_durable_attempt_without_rounding() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let journal = retained.join("lease.json");
    let writer = queued_selection_test_lease(journal.clone());
    let wrapper = writer.wrapper_id();
    let worker = WorkerId::new("attempt-worker-fixture");
    let build = 9_007_199_254_740_993_u64;
    let before = std::fs::read(&journal).unwrap();
    for invalid_build in [0, 1_u64 << 63, u64::MAX] {
        assert!(writer.admit(invalid_build, &worker).is_err());
        assert!(
            writer
                .admission_reference(&wrapper, invalid_build, &worker)
                .is_err()
        );
    }
    for invalid_worker in ["", " \t"] {
        assert!(writer.admit(build, &WorkerId::new(invalid_worker)).is_err());
    }
    assert_eq!(std::fs::read(&journal).unwrap(), before);
    assert_eq!(
        absolute_lease_path(PathBuf::from("relative-journal.json")).unwrap(),
        std::env::current_dir()
            .unwrap()
            .join("relative-journal.json")
    );
    assert_eq!(absolute_lease_path(journal.clone()).unwrap(), journal);
    assert!(
        writer
            .admission_reference(&wrapper, build, &worker)
            .is_err()
    );
    writer.admit(build, &worker).unwrap();
    let reference = writer
        .admission_reference(&wrapper, build, &worker)
        .unwrap();
    let value = serde_json::to_value(&reference).unwrap();
    assert_eq!(value["remote_build_id"], "9007199254740993");
    assert_eq!(value["local_wrapper_id"], wrapper);
    assert_eq!(value["worker_id"], worker.as_str());
    assert_eq!(value["journal_path"], journal.to_str().unwrap());
    assert_eq!(value["terminal_acknowledged"], false);
    let persisted: DurableJobLease =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    assert_eq!(persisted.identity.remote_build_id, Some(build));
    assert_eq!(persisted.worker_id.as_deref(), Some(worker.as_str()));
    assert!(
        writer
            .admission_reference("other-wrapper", build, &worker)
            .is_err()
    );
    assert!(
        writer
            .admission_reference(&wrapper, build + 1, &worker)
            .is_err()
    );
    assert!(
        writer
            .admission_reference(&wrapper, build, &WorkerId::new("other-worker"))
            .is_err()
    );
    writer.record_exit(0).unwrap();
    let intent = writer.begin_retry_selection(Some(build)).unwrap();
    assert!(
        writer
            .admission_reference(&wrapper, build, &worker)
            .is_err()
    );
    writer.restore_after_unadmitted_retry(intent).unwrap();
    assert!(
        !writer
            .admission_reference(&wrapper, build, &worker)
            .unwrap()
            .terminal_acknowledged
    );
    assert!(
        writer
            .admission_reference(&wrapper, build + 1, &worker)
            .is_err()
    );
    writer.acknowledge_terminal().unwrap();
    assert!(
        writer
            .admission_reference(&wrapper, build, &worker)
            .unwrap()
            .terminal_acknowledged
    );
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let mut invalid_path = writer.clone();
        invalid_path.path = retained.join(std::ffi::OsString::from_vec(vec![0xff]));
        assert!(
            invalid_path
                .admission_reference(&wrapper, build, &worker)
                .is_err()
        );
    }
    // Real retained journal I/O with supplied fixture identity, not a live
    // worker, SDK, reservation or compilation proof.
    assert!(journal.is_file());
}

#[cfg(unix)]
#[test]
#[cfg_attr(target_vendor = "apple", allow(unused_imports, unused_variables))]
fn recovery_journal_reader_keeps_large_receipts_and_rejects_redirected_entries() {
    use rustix::fs::{Mode, OFlags};
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;

    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let journal = retained.join("valid.json");
    let writer = queued_selection_test_lease(journal.clone());
    writer
        .set_recovery(serde_json::json!({"retained_fixture": "x".repeat(2 * 1024 * 1024)}))
        .unwrap();
    let original = std::fs::read(&journal).unwrap();
    let wrapper = writer.wrapper_id();
    let read = DurableLeaseWriter::read_journal(&journal, &wrapper).unwrap();
    assert_eq!(read, writer.snapshot());
    assert!(DurableLeaseWriter::read_journal(&journal, "different-wrapper").is_err());
    let link = retained.join("linked.json");
    std::os::unix::fs::symlink(&journal, &link).unwrap();
    assert!(DurableLeaseWriter::read_journal(&link, &wrapper).is_err());
    let linked_directory = retained.join("linked-directory");
    std::os::unix::fs::symlink(&retained, &linked_directory).unwrap();
    assert!(
        DurableLeaseWriter::read_journal(&linked_directory.join("valid.json"), &wrapper).is_err()
    );
    let wrong_schema = retained.join("wrong-schema.json");
    let mut changed = read;
    changed.schema_version = rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
    std::fs::write(&wrong_schema, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(DurableLeaseWriter::read_journal(&wrong_schema, &wrapper).is_err());
    let directory =
        rustix::fs::open(&retained, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    #[cfg(not(target_vendor = "apple"))]
    rustix::fs::mkfifoat(directory.as_fd(), c"fifo.json", Mode::RUSR | Mode::WUSR).unwrap();
    let fifo = retained.join("fifo.json");
    // rustix has no mkfifoat on Apple targets and this crate forbids unsafe
    // code, so make the FIFO by path; `directory` is open on `retained`.
    #[cfg(target_vendor = "apple")]
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (sender, receiver) = std::sync::mpsc::channel();
    let fifo_read = fifo.clone();
    let reader = std::thread::spawn(move || {
        sender
            .send(DurableLeaseWriter::read_journal(&fifo_read, &wrapper))
            .unwrap();
    });
    let error = receiver
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("recovery journal read blocked on a FIFO with no writer")
        .unwrap_err();
    reader.join().unwrap();
    assert!(format!("{error:#}").contains("journal is not a regular file"));
    assert!(
        std::fs::symlink_metadata(fifo)
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert_eq!(std::fs::read(&journal).unwrap(), original);
    assert_eq!(std::fs::read_link(link).unwrap(), journal);
    // Actual retained file I/O and supplied journal identity only; no daemon,
    // owner takeover, compiler execution, SDK or native qualification.
}

#[test]
fn terminal_job_report_retains_only_the_current_attempts_refusal() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for refusal in [ResourceRefusal::Disk, ResourceRefusal::Cpu] {
        for relocated in [false, true] {
            let path = retained.join(format!("{refusal:?}-{relocated}.json"));
            let writer = queued_selection_test_lease(path);
            let wrapper = writer.wrapper_id();
            writer.admit(41, &WorkerId::new("first")).unwrap();
            writer.record_attempt_exit(120, Some(refusal)).unwrap();
            writer.heartbeat("release_unconfirmed").unwrap();
            assert_eq!(read_retry_lease(&writer).phase, refusal.phase());
            assert!(writer.begin_retry_selection(None).is_err());
            let intent = writer.begin_retry_selection(Some(41)).unwrap();
            let pending = read_retry_lease(&writer);
            assert_eq!(pending.exit_code, None);
            assert_eq!(ResourceRefusal::from_phase(&pending.phase), None);
            if relocated {
                writer.admit(42, &WorkerId::new("second")).unwrap();
                writer.record_exit(120).unwrap();
            } else {
                writer.restore_after_unadmitted_retry(intent).unwrap();
            }
            writer.acknowledge_terminal().unwrap();
            let disk = read_retry_lease(&writer);
            assert_eq!(disk.exit_code, Some(120));
            let report = writer
                .terminal_job_report(&wrapper, "completed", Some(120))
                .unwrap();
            assert_eq!(report["admission"]["terminal_acknowledged"], true);
            if relocated {
                assert_eq!(report["admission"]["remote_build_id"], "42");
                assert_eq!(report["status"], "completed");
                assert!(report.get("fallback_reason").is_none());
                assert_eq!(disk.phase, "finished");
            } else {
                assert_eq!(report["admission"]["remote_build_id"], "41");
                assert_eq!(report["status"], "refused");
                assert_eq!(report["command_started"], false);
                assert_eq!(report["fallback_reason"], refusal.phase());
                assert_eq!(report["error_code"].as_str(), refusal.error_code());
                assert_eq!(disk.phase, refusal.phase());
            }
        }
    }
}

#[test]
fn terminal_job_report_uses_one_current_admission_and_observed_exit() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("job.json"));
    let wrapper = writer.wrapper_id();
    assert!(
        writer
            .terminal_job_report(&wrapper, "completed", None)
            .is_err()
    );
    let build = 9_007_199_254_740_993_u64;
    let worker = WorkerId::new("recovery-worker-fixture");
    writer.admit(build, &worker).unwrap();
    writer.record_exit(102).unwrap();
    assert!(
        writer
            .terminal_job_report(&wrapper, "recovered", Some(102))
            .is_err()
    );
    writer.acknowledge_terminal().unwrap();
    let report = writer
        .terminal_job_report(&wrapper, "recovered", Some(102))
        .unwrap();
    assert_eq!(report["identity"]["remote_build_id"], build);
    assert_eq!(report["admission"]["remote_build_id"], "9007199254740993");
    assert_eq!(report["admission"]["worker_id"], worker.as_str());
    assert_eq!(report["admission"]["terminal_acknowledged"], true);
    assert_eq!(report["exit_code"], 102);
    assert_eq!(
        report["admission"]["local_wrapper_id"],
        report["identity"]["local_wrapper_id"]
    );
    assert!(
        writer
            .terminal_job_report(&wrapper, "recovered", Some(0))
            .is_err()
    );
    assert!(
        writer
            .terminal_job_report("other-wrapper", "completed", None)
            .is_err()
    );
    assert!(
        writer
            .terminal_job_report(&wrapper, "active", None)
            .is_err()
    );
    let unadmitted = queued_selection_test_lease(retained.join("unadmitted.json"));
    let unadmitted_wrapper = unadmitted.wrapper_id();
    unadmitted.record_exit(EXIT_BUILD_ERROR).unwrap();
    unadmitted.acknowledge_terminal().unwrap();
    let no_admission = unadmitted
        .terminal_job_report(&unadmitted_wrapper, "completed", Some(EXIT_BUILD_ERROR))
        .unwrap();
    assert!(no_admission["admission"].is_null());
    assert!(no_admission["identity"]["remote_build_id"].is_null());
    let missing_exit = queued_selection_test_lease(retained.join("missing-exit.json"));
    let missing_bytes = std::fs::read(&missing_exit.path).unwrap();
    assert!(missing_exit.acknowledge_terminal().is_err());
    assert_eq!(std::fs::read(&missing_exit.path).unwrap(), missing_bytes);
    // Retain the old malformed-journal reader negative without allowing the
    // actual writer to create that state. This is a supplied legacy fixture.
    let mut legacy = missing_exit.snapshot();
    legacy.acknowledge_terminal(1);
    let legacy_path = retained.join("legacy-unknown-exit.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let legacy_writer = DurableLeaseWriter {
        lease: Arc::new(std::sync::Mutex::new(
            DurableLeaseWriter::read_journal(&legacy_path, &legacy.identity.local_wrapper_id)
                .unwrap(),
        )),
        path: legacy_path,
        #[cfg(unix)]
        recovery_ownership: None,
    };
    assert!(
        legacy_writer
            .terminal_job_report(&missing_exit.wrapper_id(), "completed", None)
            .is_err()
    );
    for admitted in [true, false] {
        let mut incomplete = writer.snapshot();
        if admitted {
            incomplete.worker_id = None;
        } else {
            incomplete.identity.remote_build_id = None;
        }
        let invalid = DurableLeaseWriter {
            path: retained.join("incomplete-admission-fixture.json"),
            #[cfg(unix)]
            recovery_ownership: None,
            lease: Arc::new(std::sync::Mutex::new(incomplete)),
        };
        assert!(
            invalid
                .terminal_job_report(&wrapper, "completed", None)
                .is_err()
        );
    }
    let original = std::fs::read(&writer.path).unwrap();
    assert_eq!(
        writer
            .terminal_job_report(&wrapper, "recovered", Some(102))
            .unwrap(),
        report
    );
    assert_eq!(std::fs::read(&writer.path).unwrap(), original);
    // Supplied fixture identity/terminal journal are not an actual reservation
    // or replayed original ExecResultEnvelope, SDK or returned-artifact proof.
}

fn retry_selection_test_lease(path: PathBuf) -> DurableLeaseWriter {
    let writer = queued_selection_test_lease(path);
    writer.admit(41, &WorkerId::new("previous-worker")).unwrap();
    writer
        .set_recovery(serde_json::json!({
            "retired": true, "returned": 137,
            "wrapper_id": writer.wrapper_id(), "build_id": 41,
            "worker": {"id": "previous-worker"},
        }))
        .unwrap();
    writer.record_exit(137).unwrap();
    writer
}

#[test]
fn terminal_acknowledgement_requires_an_observed_result_and_preserves_its_final_value() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for exit in [0, EXIT_BUILD_ERROR, 102, 130] {
        let writer = queued_selection_test_lease(retained.join(format!("exit-{exit}.json")));
        let pending = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        assert!(writer.acknowledge_terminal().is_err());
        assert_eq!(writer.snapshot(), pending);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
        writer.record_exit(exit).unwrap();
        writer.acknowledge_terminal().unwrap();
        let terminal = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        assert!(terminal.terminal_acknowledged);
        assert_eq!(terminal.exit_code, Some(exit));
        writer.record_exit(exit).unwrap();
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
        assert!(writer.record_exit(exit + 1).is_err());
        assert_eq!(writer.snapshot(), terminal);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    }
    // Actual retained writer I/O with supplied result values, no daemon,
    // compiler execution or performance/native qualification.
}

#[test]
fn daemon_completion_cannot_replace_known_command_or_delivery_results() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("known-command.json"));
    writer.admit(42, &WorkerId::new("worker-fixture")).unwrap();
    writer.record_exit(102).unwrap();
    let observed = writer.snapshot();
    let bytes = std::fs::read(&writer.path).unwrap();
    assert!(
        writer
            .acknowledge_observed_completion(&observed, 0)
            .is_err()
    );
    assert_eq!(writer.snapshot(), observed);
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    writer
        .acknowledge_observed_completion(&observed, 102)
        .unwrap();
    assert_eq!(writer.snapshot().exit_code, Some(102));
    assert!(writer.snapshot().terminal_acknowledged);

    let delivery = queued_selection_test_lease(retained.join("known-delivery.json"));
    delivery
        .admit(43, &WorkerId::new("worker-fixture"))
        .unwrap();
    // These are explicitly distinct facts: compiler/daemon success and a
    // failed artifact delivery. Retirement cannot make either one the other.
    delivery
        .set_recovery(serde_json::json!({
            "returned": 102, "retired": true, "daemon_exit_code": 0,
        }))
        .unwrap();
    let observed = delivery.snapshot();
    let bytes = std::fs::read(&delivery.path).unwrap();
    assert!(
        delivery
            .acknowledge_observed_completion(&observed, 0)
            .is_err()
    );
    assert_eq!(delivery.snapshot(), observed);
    assert_eq!(std::fs::read(&delivery.path).unwrap(), bytes);
    delivery.record_exit(0).unwrap();
    let wrong_result = delivery.snapshot();
    let wrong_bytes = std::fs::read(&delivery.path).unwrap();
    assert!(delivery.acknowledge_terminal().is_err());
    assert_eq!(delivery.snapshot(), wrong_result);
    assert_eq!(std::fs::read(&delivery.path).unwrap(), wrong_bytes);
    delivery.record_exit(102).unwrap();
    delivery.acknowledge_terminal().unwrap();
    let terminal = delivery.snapshot();
    assert_eq!(terminal.exit_code, Some(102));
    assert!(terminal.terminal_acknowledged);
    assert_eq!(terminal.recovery.unwrap()["daemon_exit_code"], 0);

    let receipt = queued_selection_test_lease(retained.join("retired-receipt.json"));
    receipt.admit(44, &WorkerId::new("worker-fixture")).unwrap();
    receipt
        .set_recovery(serde_json::json!({
            "returned": 130, "retired": true, "daemon_exit_code": 0,
        }))
        .unwrap();
    assert!(receipt.snapshot().exit_code.is_none());
    receipt.acknowledge_terminal().unwrap();
    let terminal = receipt.snapshot();
    let disk: DurableJobLease =
        serde_json::from_slice(&std::fs::read(&receipt.path).unwrap()).unwrap();
    assert_eq!(disk, terminal);
    assert_eq!(terminal.exit_code, Some(130));
    assert!(terminal.terminal_acknowledged);
    assert_eq!(terminal.recovery.unwrap()["daemon_exit_code"], 0);

    let unfinished = queued_selection_test_lease(retained.join("unfinished-receipt.json"));
    for recipe in [
        serde_json::json!({"returned": 130, "retired": false}),
        serde_json::json!({"retired": true}),
        serde_json::json!({"returned": i64::from(i32::MAX) + 1, "retired": true}),
    ] {
        unfinished.set_recovery(recipe).unwrap();
        let before = unfinished.snapshot();
        let bytes = std::fs::read(&unfinished.path).unwrap();
        assert!(unfinished.acknowledge_terminal().is_err());
        assert_eq!(unfinished.snapshot(), before);
        assert_eq!(std::fs::read(&unfinished.path).unwrap(), bytes);
    }
    // Supplied delivery/daemon facts test the real transactional writer only;
    // they are not live service, source-release or SDK observations.
}

fn read_retry_lease(writer: &DurableLeaseWriter) -> DurableJobLease {
    serde_json::from_slice(&std::fs::read(&writer.path).unwrap()).unwrap()
}

fn retry_unassigned_response() -> SelectionResponse {
    SelectionResponse {
        worker: None,
        build_id: None,
        reason: SelectionReason::AllWorkersBusy,
        diagnostics: None,
    }
}

fn retry_admission(build: u64) -> SelectionResponse {
    SelectionResponse {
        worker: Some(rch_common::SelectedWorker {
            id: WorkerId::new("next-worker"),
            host: "not-contacted.invalid".into(),
            user: "test".into(),
            identity_file: "/unused/key".into(),
            remote_base: None,
            slots_available: 4,
            reserved_slots: Some(2),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        build_id: Some(build),
        reason: SelectionReason::Success,
        diagnostics: None,
    }
}

fn assert_retry_pending(writer: &DurableLeaseWriter, previous: &DurableJobLease) {
    let disk = read_retry_lease(writer);
    assert_eq!(disk, writer.snapshot());
    assert_eq!(disk.phase, "selection_pending");
    assert_eq!(
        disk.state,
        rch_common::job_identity::JobLifecycleState::Queued
    );
    assert_eq!(
        disk.identity.local_wrapper_id,
        previous.identity.local_wrapper_id
    );
    assert_eq!(disk.wrapper_pid, previous.wrapper_pid);
    assert_eq!(disk.process_birth, previous.process_birth);
    assert_eq!(disk.process_start_ticks, previous.process_start_ticks);
    assert_eq!(disk.boot_id, previous.boot_id);
    assert_eq!(disk.command_fingerprint, previous.command_fingerprint);
    assert_eq!(disk.strict_remote, previous.strict_remote);
    assert_eq!(disk.self_healing_enabled, previous.self_healing_enabled);
    assert!(disk.identity.remote_build_id.is_none());
    assert!(disk.worker_id.is_none());
    assert!(disk.recovery.is_none());
    assert!(disk.exit_code.is_none());
    assert!(!disk.terminal_acknowledged);
}

#[cfg(unix)]
fn retry_custody_test_writer(directory: &Path, owned: bool) -> DurableLeaseWriter {
    std::fs::create_dir_all(directory).unwrap();
    let writer = if owned {
        DurableLeaseWriter::create_in(directory, "cargo build", false, true).unwrap()
    } else {
        queued_selection_test_lease(directory.join("lease.json"))
    };
    writer.admit(41, &WorkerId::new("previous-worker")).unwrap();
    let stage = directory.join("retained-stage");
    std::fs::create_dir(&stage).unwrap();
    std::fs::write(stage.join("collector-input"), b"retained original input").unwrap();
    writer
        .set_recovery(serde_json::json!({
            "retired": true,
            "returned": 137,
            "wrapper_id": writer.wrapper_id(),
            "build_id": 41,
            "worker": {"id": "previous-worker"},
            "retained_root": stage,
            "phases": [{"complete": false, "pending": ["report", "original-hash"]}],
        }))
        .unwrap();
    writer.record_exit(137).unwrap();
    writer
}

#[cfg(unix)]
fn retry_custody_snapshots(directory: &Path, wrapper: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let prefix = format!("{wrapper}.recovery-");
    let mut snapshots: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".before"))
        })
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    snapshots.sort_by(|left, right| left.0.cmp(&right.0));
    snapshots
}

#[cfg(unix)]
#[tokio::test]
async fn retry_custody_survives_uncertain_selection_and_writer_loss() {
    for owned in [false, true] {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let writer = retry_custody_test_writer(directory.path(), owned);
        let previous = writer.snapshot();
        let original = std::fs::read(&writer.path).unwrap();
        let wrapper = writer.wrapper_id();
        let path = writer.path.clone();
        let error = dispatch_retry_selection(&writer, Some(41), async || {
            assert_retry_pending(&writer, &previous);
            let snapshots = retry_custody_snapshots(directory.path(), &wrapper);
            assert_eq!(snapshots.len(), 1, "custody must precede query dispatch");
            assert_eq!(snapshots[0].1, original);
            anyhow::bail!(
                anyhow::anyhow!("reply lost after selection dispatch")
                    .context(daemon_ipc::SelectionOutcomeUnconfirmed)
            );
        })
        .await
        .unwrap_err();
        assert!(
            error
                .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
                .is_some()
        );
        drop(writer);
        let reloaded = DurableLeaseWriter::read_journal(&path, &wrapper).unwrap();
        assert_eq!(reloaded.phase, "selection_unconfirmed");
        assert!(reloaded.identity.remote_build_id.is_none());
        assert!(reloaded.worker_id.is_none() && reloaded.recovery.is_none());
        assert!(reloaded.exit_code.is_none() && !reloaded.terminal_acknowledged);
        let snapshots = retry_custody_snapshots(directory.path(), &wrapper);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].1, original);
        let retained: DurableJobLease = serde_json::from_slice(&snapshots[0].1).unwrap();
        assert_eq!(retained, previous);
        assert_eq!(
            std::fs::read(directory.path().join("retained-stage/collector-input")).unwrap(),
            b"retained original input"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn retry_custody_deduplicates_refusals_and_cannot_complete_a_new_attempt() {
    for owned in [false, true] {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let writer = retry_custody_test_writer(directory.path(), owned);
        let previous = writer.snapshot();
        let original = std::fs::read(&writer.path).unwrap();
        let wrapper = writer.wrapper_id();
        for _ in 0..3 {
            dispatch_retry_selection(&writer, Some(41), async || {
                assert_retry_pending(&writer, &previous);
                Ok(retry_unassigned_response())
            })
            .await
            .unwrap();
            assert_eq!(writer.snapshot(), previous);
            assert_eq!(std::fs::read(&writer.path).unwrap(), original);
            let snapshots = retry_custody_snapshots(directory.path(), &wrapper);
            assert_eq!(snapshots.len(), 1, "identical evidence must be reused");
            assert_eq!(snapshots[0].1, original);
        }
        writer.begin_retry_selection(Some(41)).unwrap();
        assert!(
            writer
                .acknowledge_observed_completion(&previous, 137)
                .is_err()
        );
        assert!(writer.confirm_selection_cancelled().unwrap());
        let cancelled = read_retry_lease(&writer);
        assert_eq!(cancelled.exit_code, Some(130));
        assert!(cancelled.terminal_acknowledged);
        assert!(cancelled.identity.remote_build_id.is_none());
        assert!(cancelled.recovery.is_none());
        assert!(
            writer
                .acknowledge_observed_completion(&previous, 137)
                .is_err()
        );
        assert_eq!(read_retry_lease(&writer), cancelled);
        assert_eq!(
            retry_custody_snapshots(directory.path(), &wrapper)[0].1,
            original
        );
    }
}

#[cfg(unix)]
#[test]
fn retry_custody_preserves_direct_readmission_and_leaves_first_admission_unarchived() {
    let directory = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let first =
        DurableLeaseWriter::create_in(directory.path(), "cargo check", false, true).unwrap();
    first.admit(40, &WorkerId::new("first-worker")).unwrap();
    assert!(retry_custody_snapshots(directory.path(), &first.wrapper_id()).is_empty());

    for owned in [false, true] {
        let attempt_directory = directory.path().join(format!("owned-{owned}"));
        let writer = retry_custody_test_writer(&attempt_directory, owned);
        let previous = writer.snapshot();
        let original = std::fs::read(&writer.path).unwrap();
        writer.admit(42, &WorkerId::new("next-worker")).unwrap();
        let next = read_retry_lease(&writer);
        assert_eq!(next.identity.remote_build_id, Some(42));
        assert_eq!(next.worker_id.as_deref(), Some("next-worker"));
        assert!(next.recovery.is_none() && next.exit_code.is_none());
        assert!(
            writer
                .acknowledge_observed_completion(&previous, 137)
                .is_err()
        );
        writer.record_exit(0).unwrap();
        writer.acknowledge_terminal().unwrap();
        let finished = read_retry_lease(&writer);
        assert_eq!(finished.identity, next.identity);
        assert_eq!(finished.exit_code, Some(0));
        assert!(finished.terminal_acknowledged);
        let snapshots = retry_custody_snapshots(&attempt_directory, &writer.wrapper_id());
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].1, original);
        assert_eq!(
            std::fs::read(attempt_directory.join("retained-stage/collector-input")).unwrap(),
            b"retained original input"
        );
    }
    // Real journal/dispatch transitions with supplied attempt receipts; this
    // does not claim an actual worker compilation or daemon acknowledgment.
}

#[cfg(unix)]
#[tokio::test]
async fn retry_custody_preservation_failure_blocks_dispatch_and_readmission() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    for owned in [false, true] {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let writer = retry_custody_test_writer(directory.path(), owned);
        let previous = writer.snapshot();
        let original = std::fs::read(&writer.path).unwrap();
        let collision = directory.path().join(format!(
            "{}.recovery-{}.before",
            writer.wrapper_id(),
            blake3::hash(&original).to_hex()
        ));
        let mut corrupt = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&collision)
            .unwrap();
        corrupt.write_all(b"incomplete retained evidence").unwrap();
        corrupt.sync_all().unwrap();
        let mut polled = false;
        assert!(
            dispatch_retry_selection(&writer, Some(41), async || {
                polled = true;
                Ok(retry_unassigned_response())
            })
            .await
            .is_err()
        );
        assert!(!polled, "failed custody preservation must precede dispatch");
        assert!(writer.admit(42, &WorkerId::new("next-worker")).is_err());
        assert_eq!(writer.snapshot(), previous);
        assert_eq!(std::fs::read(&writer.path).unwrap(), original);
        assert_eq!(
            std::fs::read(collision).unwrap(),
            b"incomplete retained evidence"
        );
        assert_eq!(
            std::fs::read(directory.path().join("retained-stage/collector-input")).unwrap(),
            b"retained original input"
        );
    }
}

#[tokio::test]
async fn retry_selection_unconfirmed_retains_new_intent_and_never_exhausts() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let mut exhausted = false;
    let result: anyhow::Result<()> = async {
        dispatch_retry_selection(&writer, Some(41), async || {
            // This is the production dispatch boundary. Evidence is durable
            // before a request can create another reservation.
            assert_retry_pending(&writer, &previous);
            anyhow::bail!(
                anyhow::anyhow!("reply lost after admission")
                    .context(daemon_ipc::SelectionOutcomeUnconfirmed)
                    .context("outer transport context")
            );
        })
        .await?;
        exhausted = true;
        writer.acknowledge_terminal()?;
        Ok(())
    }
    .await;
    assert!(
        result
            .unwrap_err()
            .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
            .is_some()
    );
    assert!(
        !exhausted,
        "uncertain selection must not reach fault.on_exhaust"
    );
    let disk = read_retry_lease(&writer);
    assert_eq!(disk, writer.snapshot());
    assert_eq!(disk.phase, "selection_unconfirmed");
    assert!(disk.identity.remote_build_id.is_none());
    assert!(disk.worker_id.is_none());
    assert!(disk.recovery.is_none());
    assert!(disk.exit_code.is_none());
    assert!(!disk.terminal_acknowledged);
    assert!(writer.acknowledge_terminal().is_err());
    assert!(writer.record_exit(137).is_err());
    assert!(writer.heartbeat("finalize").is_err());
    assert!(writer.set_recovery(previous.recovery.unwrap()).is_err());
    assert_eq!(read_retry_lease(&writer), disk);
    assert!(
        dispatch_retry_selection(&writer, Some(41), async || {
            panic!("an uncertain selection cannot dispatch again");
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn retry_selection_definitive_refusal_restores_previous_settled_evidence() {
    for preconnect_error in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let writer = retry_selection_test_lease(directory.path().join("lease.json"));
        let previous = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        let response = dispatch_retry_selection(&writer, Some(41), async || {
            assert_retry_pending(&writer, &previous);
            if preconnect_error {
                anyhow::bail!(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "socket absent before dispatch"
                ));
            }
            Ok(retry_unassigned_response())
        })
        .await
        .unwrap();
        assert_eq!(response.is_none(), preconnect_error);
        assert_eq!(writer.snapshot(), previous);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
        writer.acknowledge_terminal().unwrap();
        assert_eq!(read_retry_lease(&writer).exit_code, Some(137));
    }
}

#[tokio::test]
async fn retry_selection_selected_response_stays_pending_until_new_admission() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let response = dispatch_retry_selection(&writer, Some(41), async || {
        assert_retry_pending(&writer, &previous);
        Ok(retry_admission(42))
    })
    .await
    .unwrap()
    .unwrap();
    assert_retry_pending(&writer, &previous);
    assert!(writer.acknowledge_terminal().is_err());
    writer
        .admit(response.build_id.unwrap(), &response.worker.unwrap().id)
        .unwrap();
    let disk = read_retry_lease(&writer);
    assert_eq!(
        disk.identity.local_wrapper_id,
        previous.identity.local_wrapper_id
    );
    assert_eq!(disk.identity.remote_build_id, Some(42));
    assert_eq!(disk.worker_id.as_deref(), Some("next-worker"));
    assert_eq!(disk.phase, "sync_up");
    assert!(disk.recovery.is_none() && disk.exit_code.is_none());
    assert!(!disk.terminal_acknowledged);
    assert!(writer.confirm_selection_cancelled().is_err());
}

#[tokio::test]
async fn retry_selection_cancelled_response_requires_explicit_terminal_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let response = dispatch_retry_selection(&writer, Some(41), async || {
        assert_retry_pending(&writer, &previous);
        Ok(SelectionResponse {
            reason: SelectionReason::SelectionError("job_cancelled_before_start".into()),
            ..retry_unassigned_response()
        })
    })
    .await
    .unwrap()
    .unwrap();
    assert!(selection_cancelled_before_start(&response));
    assert_retry_pending(&writer, &previous);
    assert!(writer.acknowledge_terminal().is_err());
    writer.confirm_selection_cancelled().unwrap();
    let disk = read_retry_lease(&writer);
    assert_eq!(disk.exit_code, Some(130));
    assert_eq!(disk.phase, "finished");
    assert!(disk.terminal_acknowledged);
    assert!(disk.identity.remote_build_id.is_none() && disk.worker_id.is_none());
    assert!(writer.heartbeat("selection_unconfirmed").is_err());
    assert_eq!(read_retry_lease(&writer), disk);
}

#[test]
fn a_selection_refusal_retires_only_an_unadmitted_lease() {
    use rch_common::job_identity::JobLifecycleState;

    let directory = tempfile::tempdir().unwrap();
    let writer = queued_selection_test_lease(directory.path().join("lease.json"));
    writer.confirm_failed_before_admission().unwrap();
    let disk = read_retry_lease(&writer);
    assert_eq!(disk.state, JobLifecycleState::FailedBeforeAdmission);
    assert!(disk.state.is_terminal() && disk.terminal_acknowledged);
    assert_eq!(disk.phase, "failed_before_admission");
    assert!(disk.exit_code.is_none(), "no remote command ran");
    assert!(disk.identity.remote_build_id.is_none() && disk.worker_id.is_none());
    assert!(writer.heartbeat("admission").is_err());
    assert!(writer.confirm_failed_before_admission().is_err());
    assert!(writer.confirm_selection_cancelled().is_err());
    assert_eq!(read_retry_lease(&writer), disk);

    let admitted = queued_selection_test_lease(directory.path().join("admitted.json"));
    admitted
        .admit(42, &WorkerId::new("admitted-worker"))
        .unwrap();
    let before = read_retry_lease(&admitted);
    assert!(admitted.confirm_failed_before_admission().is_err());
    assert_eq!(read_retry_lease(&admitted), before);
}

#[tokio::test]
async fn a_refused_retry_selection_keeps_the_previous_admission() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let response = dispatch_retry_selection(&writer, Some(41), async || {
        Ok(SelectionResponse {
            reason: SelectionReason::SelectionError("queue_timeout".into()),
            ..retry_unassigned_response()
        })
    })
    .await
    .unwrap()
    .unwrap();
    assert!(response.worker.is_none());
    assert!(writer.confirm_failed_before_admission().is_err());
    assert_eq!(read_retry_lease(&writer), previous);
}

#[test]
fn retry_selection_old_observed_completion_cannot_acknowledge_new_admission() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    // An older heartbeat retained this observation while waiting for the
    // daemon's cancellation/completion reply.
    let observed = writer.snapshot();
    writer.begin_retry_selection(Some(41)).unwrap();
    let pending = std::fs::read(&writer.path).unwrap();
    assert!(
        writer
            .acknowledge_observed_completion(&observed, 137)
            .is_err()
    );
    assert_eq!(std::fs::read(&writer.path).unwrap(), pending);
    writer.admit(42, &WorkerId::new("next-worker")).unwrap();
    writer
        .set_recovery(serde_json::json!({"retired": true, "returned": 0}))
        .unwrap();
    let next = writer.snapshot();
    let bytes = std::fs::read(&writer.path).unwrap();
    assert!(
        writer
            .acknowledge_observed_completion(&observed, 137)
            .is_err()
    );
    assert_eq!(writer.snapshot(), next);
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    assert_eq!(next.identity.remote_build_id, Some(42));
    assert!(next.exit_code.is_none() && !next.terminal_acknowledged);
    // The next attempt's own exact receipt can still complete normally.
    writer.acknowledge_observed_completion(&next, 0).unwrap();
    let finished = read_retry_lease(&writer);
    assert_eq!(finished.identity, next.identity);
    assert_eq!(finished.worker_id, next.worker_id);
    assert_eq!(finished.exit_code, Some(0));
    assert!(finished.terminal_acknowledged);
}

#[test]
fn retry_selection_observed_completion_requires_worker_and_delivery_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let observed = writer.snapshot();
    let mut wrong_worker = observed.clone();
    wrong_worker.worker_id = Some("other-worker".into());
    assert!(
        writer
            .acknowledge_observed_completion(&wrong_worker, 137)
            .is_err()
    );
    assert_eq!(read_retry_lease(&writer), observed);
    for recipe in [
        serde_json::json!({"retired": false, "returned": 137}),
        serde_json::json!({"retired": true}),
    ] {
        writer.set_recovery(recipe).unwrap();
        let before = writer.snapshot();
        assert!(
            writer
                .acknowledge_observed_completion(&observed, 137)
                .is_err()
        );
        assert_eq!(writer.snapshot(), before);
        assert_eq!(read_retry_lease(&writer), before);
    }
    writer
        .set_recovery(observed.recovery.clone().unwrap())
        .unwrap();
    writer
        .acknowledge_observed_completion(&observed, 137)
        .unwrap();
    let bytes = std::fs::read(&writer.path).unwrap();
    writer
        .acknowledge_observed_completion(&observed, 137)
        .unwrap();
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    assert!(
        writer
            .acknowledge_observed_completion(&observed, 130)
            .is_err()
    );
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
}

#[tokio::test]
async fn retry_selection_requires_both_release_and_source_retirement_before_dispatch() {
    for (release_acknowledged, source_retired) in [(false, true), (true, false)] {
        let directory = tempfile::tempdir().unwrap();
        let writer = retry_selection_test_lease(directory.path().join("lease.json"));
        if !source_retired {
            let mut recipe = writer.snapshot().recovery.unwrap();
            recipe["retired"] = serde_json::Value::Bool(false);
            writer.set_recovery(recipe).unwrap();
        }
        let previous = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        let released = release_acknowledged.then_some(41);
        let result = dispatch_retry_selection(&writer, released, async || {
            panic!("unreleased prior ownership must prevent query dispatch");
        })
        .await;
        assert!(result.is_err());
        assert_eq!(writer.snapshot(), previous);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn retry_selection_failed_intent_publication_does_not_dispatch_or_change_memory() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let bytes = std::fs::read(&writer.path).unwrap();
    // A real atomic file publication cannot replace a directory. Keep the
    // original journal available to establish that no state was lost.
    let blocked = DurableLeaseWriter {
        path: directory.path().to_path_buf(),
        #[cfg(unix)]
        recovery_ownership: None,
        lease: writer.lease.clone(),
    };
    let result = dispatch_retry_selection(&blocked, Some(41), async || {
        panic!("failed durable intent must prevent network dispatch");
    })
    .await;
    assert!(result.is_err());
    assert_eq!(writer.snapshot(), previous);
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
}

#[tokio::test]
async fn retry_selection_late_refusal_cannot_restore_over_confirmed_cancellation() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let result = dispatch_retry_selection(&writer, Some(41), async || {
        writer.confirm_selection_cancelled().unwrap();
        Ok(retry_unassigned_response())
    })
    .await;
    assert!(result.is_err());
    let disk = read_retry_lease(&writer);
    assert_eq!(disk, writer.snapshot());
    assert!(disk.terminal_acknowledged);
    assert_eq!(disk.exit_code, Some(130));
    assert!(disk.identity.remote_build_id.is_none());
    assert!(disk.recovery.is_none());
}

#[tokio::test]
async fn retry_selection_dropped_query_leaves_durable_pending_without_old_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let writer = retry_selection_test_lease(directory.path().join("lease.json"));
    let previous = writer.snapshot();
    let result = tokio::time::timeout(
        Duration::from_millis(10),
        dispatch_retry_selection(&writer, Some(41), async || {
            assert_retry_pending(&writer, &previous);
            std::future::pending().await
        }),
    )
    .await;
    assert!(result.is_err());
    assert_retry_pending(&writer, &previous);
    assert!(writer.heartbeat("finalize").is_err());
    assert!(writer.record_exit(137).is_err());
    assert!(
        writer
            .set_recovery(previous.recovery.clone().unwrap())
            .is_err()
    );
    assert!(writer.acknowledge_terminal().is_err());
}

/// Every order in which two observers can each read a settled attempt and then
/// act on what they read.
#[cfg(unix)]
const RETRY_SCHEDULES: [&str; 6] = ["AABB", "ABAB", "ABBA", "BAAB", "BABA", "BBAA"];

/// Build 41 was refused for disk space before anything ran: no source was
/// staged, no command started. The writer owns the journal, as a wrapper does.
#[cfg(unix)]
fn refused_before_launch(directory: &Path) -> DurableLeaseWriter {
    let writer = DurableLeaseWriter::create_in(directory, "cargo test", true, false).unwrap();
    writer.admit(41, &WorkerId::new("full-worker")).unwrap();
    writer
        .record_attempt_exit(120, Some(ResourceRefusal::Disk))
        .unwrap();
    writer
}

#[cfg(unix)]
#[tokio::test]
async fn retry_selection_grants_one_of_two_observers_sharing_a_writer() {
    let _guard = test_guard!();
    let directory = tempfile::tempdir().unwrap();
    for schedule in RETRY_SCHEDULES {
        let owner = refused_before_launch(&directory.path().join(schedule));
        let observers = [owner.clone(), owner.clone()];
        let mut seen = [None, None];
        let mut launched = Vec::new();
        let mut granted_by_the_read = 0;
        for observer in schedule.bytes().map(|name| usize::from(name - b'A')) {
            let writer = &observers[observer];
            let Some(observed) = seen[observer].take() else {
                seen[observer] = Some(writer.snapshot());
                continue;
            };
            granted_by_the_read += usize::from(observed.identity.remote_build_id == Some(41));
            // The daemon did release build 41, so both observers may say so.
            let build = 42 + launched.len() as u64;
            match dispatch_retry_selection(writer, Some(41), async || Ok(retry_admission(build)))
                .await
            {
                Ok(response) => {
                    let response = response.unwrap();
                    let worker = response.worker.unwrap().id;
                    writer.admit(response.build_id.unwrap(), &worker).unwrap();
                    launched.push(observer);
                }
                Err(error) => assert!(
                    format!("{error:#}").contains("released build 41 is not"),
                    "{schedule}: {error:#}"
                ),
            }
        }
        let first = usize::from(schedule.rfind('B') < schedule.rfind('A'));
        assert_eq!(launched, [first], "{schedule}");
        assert_eq!(owner.snapshot().identity.remote_build_id, Some(42));
        // Deciding from the earlier read alone grants both in four orders of
        // six, so these schedules can show a double grant.
        let sequential = matches!(schedule, "AABB" | "BBAA");
        assert_eq!(granted_by_the_read, if sequential { 1 } else { 2 });
    }
}

/// A retry needs all of its evidence: this build released, its source retired
/// and its admission settled. Recording a fact twice, or in another order,
/// changes nothing. A refusal asks no daemon and leaves the journal alone.
#[cfg(unix)]
#[tokio::test]
async fn retry_selection_needs_every_fact_in_any_order() {
    type Change = fn(&mut DurableJobLease);
    /// Case, released build, source retired, change to the journal, granted.
    type Case = (&'static str, Option<u64>, Option<bool>, Change, bool);
    let _guard = test_guard!();
    let directory = tempfile::tempdir().unwrap();
    let unchanged: Change = |_| ();
    // The complete evidence, then each fact missing on its own.
    let cases: [Case; 10] = [
        ("no source was staged", Some(41), None, unchanged, true),
        ("source retired", Some(41), Some(true), unchanged, true),
        ("source kept", Some(41), Some(false), unchanged, false),
        ("not released", None, None, unchanged, false),
        ("another build released", Some(40), None, unchanged, false),
        (
            "selection pending",
            Some(41),
            None,
            |lease| lease.phase = "selection_pending".into(),
            false,
        ),
        (
            "selection unconfirmed",
            Some(41),
            None,
            |lease| lease.phase = "selection_unconfirmed".into(),
            false,
        ),
        (
            "finished",
            Some(41),
            None,
            |lease| lease.acknowledge_terminal(now_unix_ms()),
            false,
        ),
        (
            "no worker",
            Some(41),
            None,
            |lease| lease.worker_id = None,
            false,
        ),
        (
            "no build",
            Some(41),
            None,
            |lease| lease.identity.remote_build_id = None,
            false,
        ),
    ];
    for (case, released, retired, change, granted) in cases {
        for source_first in [false, true] {
            let writer =
                DurableLeaseWriter::create_in(directory.path(), "cargo test", true, false).unwrap();
            writer.admit(41, &WorkerId::new("full-worker")).unwrap();
            for source in [source_first, !source_first, source_first] {
                if !source {
                    writer
                        .record_attempt_exit(120, Some(ResourceRefusal::Disk))
                        .unwrap();
                } else if let Some(retired) = retired {
                    writer
                        .set_recovery(serde_json::json!({
                            "retired": retired, "returned": 120, "build_id": 41,
                            "worker": {"id": "full-worker"},
                        }))
                        .unwrap();
                }
            }
            change(&mut writer.lease.lock().unwrap());
            writer.persist().unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let mut asked = false;
            let result = dispatch_retry_selection(&writer, released, async || {
                asked = true;
                Ok(retry_admission(42))
            })
            .await;
            assert_eq!((result.is_ok(), asked), (granted, granted), "{case}");
            let kept = std::fs::read(&writer.path).unwrap() == before;
            assert_eq!(kept, !granted, "{case}");
        }
    }
}

/// A process that reads a journal and tries to retry it. Its stdin is a socket
/// to the test, which orders each step and answers as the daemon.
#[cfg(unix)]
struct RetryObserver {
    child: std::process::Child,
    control: std::io::BufReader<std::os::unix::net::UnixStream>,
}

#[cfg(unix)]
impl RetryObserver {
    const CHILD: &str = "RCH_TEST_RETRY_OBSERVER";

    fn spawn(state: &Path) -> Self {
        let (control, stdin) = std::os::unix::net::UnixStream::pair().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hook::tests::retry_selection_grants_one_of_two_observing_processes",
            ])
            .env(Self::CHILD, "1")
            .env("RCH_STATE_HOME", state)
            .stdin(std::os::fd::OwnedFd::from(stdin))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child,
            control: std::io::BufReader::new(control),
        }
    }

    fn ask(&mut self, line: &str) -> String {
        Self::say(&mut self.control, line);
        Self::hear(&mut self.control)
    }

    /// Try the retry. Each selection request that reaches the daemon is
    /// counted and gets `reply`.
    fn act(&mut self, selections: &mut usize, reply: &str) -> String {
        let answer = self.ask("act");
        if answer != "select" {
            return answer;
        }
        *selections += 1;
        self.ask(reply)
    }

    fn say(control: &mut std::io::BufReader<std::os::unix::net::UnixStream>, line: &str) {
        std::io::Write::write_all(control.get_mut(), format!("{line}\n").as_bytes()).unwrap();
    }

    fn hear(control: &mut std::io::BufReader<std::os::unix::net::UnixStream>) -> String {
        let mut line = String::new();
        std::io::BufRead::read_line(control, &mut line).unwrap();
        line.trim_end().to_string()
    }

    /// The observer's side, until the test hangs up.
    async fn serve() {
        let stdin = std::os::fd::AsFd::as_fd(&std::io::stdin())
            .try_clone_to_owned()
            .unwrap();
        let mut control = std::io::BufReader::new(std::os::unix::net::UnixStream::from(stdin));
        let state = PathBuf::from(std::env::var_os("RCH_STATE_HOME").unwrap());
        let mut writer = None;
        loop {
            let line = Self::hear(&mut control);
            let (command, wrapper) = line.split_once(' ').unwrap_or((&line, ""));
            let answer = match command {
                "" => return,
                "create" => {
                    let created = refused_before_launch(&default_job_lease_directory());
                    writer.insert(created).wrapper_id()
                }
                // What `rch jobs` commands do: read the journal without its lock.
                "load" => Self::observed(writer.insert(DurableLeaseWriter::load(wrapper).unwrap())),
                // What recovery does: take the lock, then read.
                "claim" => {
                    let loaded = DurableLeaseWriter::load(wrapper).unwrap();
                    match transfer_orchestration::recovery::recovery_owner::claim_journal(&loaded)
                        .await
                    {
                        Ok(claimed) => Self::observed(writer.insert(claimed)),
                        Err(error) => format!("refused: {error:#}"),
                    }
                }
                "act" => match writer.as_ref() {
                    Some(writer) => Self::retry(writer, &mut control, &state).await,
                    None => "no writer".into(),
                },
                "close" => {
                    writer = None;
                    "closed".into()
                }
                other => format!("unknown step {other}"),
            };
            Self::say(&mut control, &answer);
        }
    }

    fn observed(writer: &mut DurableLeaseWriter) -> String {
        let lease = writer.snapshot();
        format!("{:?} {}", lease.identity.remote_build_id, lease.phase)
    }

    async fn retry(
        writer: &DurableLeaseWriter,
        control: &mut std::io::BufReader<std::os::unix::net::UnixStream>,
        state: &Path,
    ) -> String {
        let response = dispatch_retry_selection(writer, Some(41), async || {
            Self::say(control, "select");
            match Self::hear(control).as_str() {
                "unassigned" => Ok(retry_unassigned_response()),
                "cancelled" => Ok(SelectionResponse {
                    reason: SelectionReason::SelectionError("job_cancelled_before_start".into()),
                    ..retry_unassigned_response()
                }),
                "lost" => Err(anyhow::anyhow!("reply lost after admission")
                    .context(daemon_ipc::SelectionOutcomeUnconfirmed)),
                build => Ok(retry_admission(build.parse().unwrap())),
            }
        })
        .await;
        let response = match response {
            Ok(response) => response.unwrap(),
            Err(error) => return format!("refused: {error:#}").replace('\n', " "),
        };
        if selection_cancelled_before_start(&response) {
            assert!(writer.confirm_selection_cancelled().unwrap());
            return "cancelled".into();
        }
        let Some(worker) = response.worker else {
            return "unassigned".into();
        };
        let build = response.build_id.unwrap();
        writer.admit(build, &worker.id).unwrap();
        // Stands in for the worker's command, and is counted apart from every
        // reply: one line per start.
        let mut launches = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(state.join(writer.wrapper_id()))
            .unwrap();
        std::io::Write::write_all(&mut launches, format!("{build}\n").as_bytes()).unwrap();
        format!("launched {build}")
    }
}

#[cfg(unix)]
impl Drop for RetryObserver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The same six orders with observers in separate processes, which share only
/// the journal file and its lock.
#[cfg(unix)]
#[tokio::test]
async fn retry_selection_grants_one_of_two_observing_processes() {
    const REFUSED: &str = "Some(41) disk_admission_refused";
    if std::env::var_os(RetryObserver::CHILD).is_some() {
        return RetryObserver::serve().await;
    }
    let _guard = test_guard!();
    let state = tempfile::tempdir().unwrap();
    let launches =
        |wrapper: &str| std::fs::read_to_string(state.path().join(wrapper)).unwrap_or_default();
    // Jobs whose wrapper is gone: the journals stay, their locks do not.
    let mut abandoned = {
        let mut wrapper_process = RetryObserver::spawn(state.path());
        [(); 16].map(|()| wrapper_process.ask("create"))
    }
    .into_iter();
    let mut abandoned = || abandoned.next().unwrap();
    let mut observers = [(); 2].map(|()| RetryObserver::spawn(state.path()));

    // Observers that only read the journal, so all six orders can happen.
    for schedule in RETRY_SCHEDULES {
        let wrapper = abandoned();
        let (mut selections, mut seen, mut answers) = (0, [false; 2], Vec::new());
        for observer in schedule.bytes().map(|name| usize::from(name - b'A')) {
            if std::mem::replace(&mut seen[observer], true) {
                let build = (42 + selections).to_string();
                answers.push(observers[observer].act(&mut selections, &build));
            } else {
                let expected = if answers.is_empty() {
                    REFUSED
                } else {
                    "Some(42) sync_up"
                };
                let observed = observers[observer].ask(&format!("load {wrapper}"));
                assert_eq!(observed, expected, "{schedule}");
            }
        }
        let refusal = if matches!(schedule, "AABB" | "BBAA") {
            "released build 41 is not"
        } else {
            "job journal changed since it was loaded"
        };
        assert_eq!(answers[0], "launched 42", "{schedule}");
        assert!(answers[1].contains(refusal), "{schedule}: {}", answers[1]);
        let counted = (selections, launches(&wrapper));
        assert_eq!(counted, (1, "42\n".into()), "{schedule}");
    }

    // Observers that take the lock first. Whoever opens second is refused
    // there while the first holds it, so four of the orders cannot happen.
    for schedule in RETRY_SCHEDULES {
        let wrapper = abandoned();
        let claim = format!("claim {wrapper}");
        let mut selections = 0;
        let first = usize::from(schedule.starts_with('B'));
        let interleaved = !matches!(schedule, "AABB" | "BBAA");
        assert_eq!(observers[first].ask(&claim), REFUSED, "{schedule}");
        observers[1 - first].ask("close");
        if interleaved {
            let excluded = observers[1 - first].ask(&claim);
            assert!(excluded.contains("held by another handle"), "{excluded}");
            assert_eq!(observers[1 - first].ask("act"), "no writer");
        }
        assert_eq!(observers[first].act(&mut selections, "42"), "launched 42");
        observers[first].ask("close");
        // The lock is free again, but the retry is spent.
        assert_eq!(observers[1 - first].ask(&claim), "Some(42) sync_up");
        let second = observers[1 - first].act(&mut selections, "43");
        assert!(second.contains("released build 41 is not"), "{second}");
        observers[1 - first].ask("close");
        let counted = (selections, launches(&wrapper));
        assert_eq!(counted, (1, "42\n".into()), "{schedule}");
    }

    let [a, b] = &mut observers;
    // An answer without a worker gives the retry back, once.
    let wrapper = abandoned();
    let load = format!("load {wrapper}");
    let mut selections = 0;
    assert_eq!(a.ask(&load), REFUSED);
    assert_eq!(a.act(&mut selections, "unassigned"), "unassigned");
    assert_eq!(b.ask(&load), REFUSED);
    assert_eq!(b.act(&mut selections, "42"), "launched 42");
    assert!(a.act(&mut selections, "43").starts_with("refused"));
    assert_eq!((selections, &*launches(&wrapper)), (2, "42\n"));

    // A lost answer may have admitted a build, and a confirmed cancellation
    // ends the job. Neither leaves a retry, to an old reader or a new one.
    for (reply, answer) in [("lost", "refused"), ("cancelled", "cancelled")] {
        let wrapper = abandoned();
        let load = format!("load {wrapper}");
        let mut selections = 0;
        assert_eq!(a.ask(&load), REFUSED);
        assert_eq!(b.ask(&load), REFUSED);
        assert!(a.act(&mut selections, reply).starts_with(answer), "{reply}");
        let old_reader = b.act(&mut selections, "42");
        assert!(old_reader.starts_with("refused"), "{reply}: {old_reader}");
        assert!(b.ask(&load).starts_with("None "), "{reply}");
        let new_reader = b.act(&mut selections, "42");
        assert!(new_reader.starts_with("refused"), "{reply}: {new_reader}");
        assert_eq!((selections, &*launches(&wrapper)), (1, ""), "{reply}");
    }

    // While the wrapper lives it holds the lock. An observer attached to its
    // job cannot retry for it; the wrapper still can.
    let mut wrapper_process = RetryObserver::spawn(state.path());
    let wrapper = wrapper_process.ask("create");
    let mut selections = 0;
    assert_eq!(b.ask(&format!("load {wrapper}")), REFUSED);
    let attached = b.act(&mut selections, "42");
    assert!(attached.contains("held by another handle"), "{attached}");
    assert_eq!(wrapper_process.act(&mut selections, "42"), "launched 42");
    assert_eq!((selections, &*launches(&wrapper)), (1, "42\n"));

    // An owner lost before it asked leaves the retry to the next owner. One
    // lost while it waited for the answer does not.
    let wrapper = abandoned();
    let claim = format!("claim {wrapper}");
    let mut selections = 0;
    let mut lost = RetryObserver::spawn(state.path());
    assert_eq!(lost.ask(&claim), REFUSED);
    drop(lost);
    assert_eq!(a.ask(&claim), REFUSED);
    assert_eq!(a.ask("act"), "select");
    selections += 1;
    drop(observers);
    let mut next = RetryObserver::spawn(state.path());
    assert!(next.ask(&claim).starts_with("None selection_pending"));
    assert!(next.act(&mut selections, "42").starts_with("refused"));
    assert_eq!((selections, &*launches(&wrapper)), (1, ""));
}

#[cfg(unix)]
#[tokio::test]
async fn retry_failover_socket_preserves_endpoint_and_admission_constraints() {
    let _guard = test_guard!();
    let directory = tempfile::Builder::new()
        .prefix("rch-retry-")
        .tempdir()
        .unwrap()
        .keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("selected.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut config = rch_common::RchConfig::default();
    config.general.socket_path = sockets.path().join("wrong.sock").display().to_string();
    let _config_guard = ConfigOverrideGuard::set(config);
    let writer = retry_selection_test_lease(directory.join("lease.json"));
    let previous = writer.snapshot();
    let server_writer = writer.clone();
    // A Rust admission deliberately refuses a missing caller toolchain before
    // dispatch. Bind one explicitly so this fixture reaches the retry socket.
    let toolchain = ToolchainInfo::new(
        "nightly",
        Some("2026-10-07".into()),
        "fixture toolchain identity",
    );
    let server_toolchain = toolchain.clone();
    let status = serde_json::json!({
        "daemon": {"pid": 9, "uptime_secs": 1, "version": "retry-endpoint", "socket_path": socket,
            "started_at": "2026-10-07T00:00:00Z", "workers_total": 1, "workers_healthy": 1,
            "slots_total": 16, "slots_available": 16},
        "workers": [{"id": "next-worker", "host": "unused.invalid", "user": "test",
            "status": "healthy", "circuit_state": "closed", "used_slots": 0,
            "total_slots": 16, "speed_score": 90.0, "last_error": null}],
        "active_builds": [], "recent_builds": [], "issues": [],
        "stats": {"total_builds": 0, "success_count": 0, "failure_count": 0,
            "remote_count": 0, "local_count": 0, "avg_duration_ms": 0}
    });
    let server = async move {
        for attempt in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut output) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let body = if attempt == 0 {
                assert_eq!(request, "GET /status\n");
                status.to_string()
            } else {
                assert_retry_pending(&server_writer, &previous);
                assert!(request.starts_with("GET /select-verified-tools/disk-budget?"));
                for parameter in [
                    "&cores=3",
                    "&disk_headroom_gib=12",
                    "&runtime=rust",
                    "&job_mode=1",
                    "&require_tool=git",
                    "&require_tool=cmake",
                    "&worker=next-worker",
                ] {
                    assert!(
                        request.contains(parameter),
                        "missing {parameter}: {request}"
                    );
                }
                assert!(
                    request.contains(&format!("&local_wrapper_id={}", server_writer.wrapper_id()))
                );
                // This caller explicitly requested just next-worker.
                assert_eq!(request.matches("&worker=").count(), 1, "{request}");
                assert!(!request.contains("&preferred_workers="), "{request}");
                let encoded_toolchain =
                    urlencoding_encode(&serde_json::to_string(&server_toolchain).unwrap());
                assert!(request.contains(&format!("&toolchain={encoded_toolchain}")));
                assert!(!request.contains("&wait=1"));
                serde_json::to_string(&SelectionResponse {
                    reason: SelectionReason::SelectionError("job_cancelled_before_start".into()),
                    ..retry_unassigned_response()
                })
                .unwrap()
            };
            output
                .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
            output.shutdown().await.unwrap();
        }
    };
    let mut budget = RemoteRetryBudget {
        attempt: 1,
        max_attempts: 3,
        spare_placements: 0,
        source_content_receipt: false,
        full_workers: Vec::new(),
        waiting_since: Instant::now(),
        restart: RetryRestartWait::new(Duration::from_secs(60), false),
    };
    let fault = retry_budget_test_fault("previous-worker", false);
    let client = async {
        try_retry_on_bigger_worker(
            &mut budget,
            &fault,
            socket.to_str().unwrap(),
            "job-project",
            3,
            12,
            "git status",
            Some(&toolchain),
            RequiredRuntime::Rust,
            CommandPriority::Normal,
            &[WorkerId::new("previous-worker")],
            &[WorkerId::new("next-worker")],
            true,
            &["git".into(), "cmake".into()],
            &rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default()),
            false,
            &writer,
            writer.snapshot().identity.remote_build_id,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
    };
    let (response, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    let RetryWorkerSelection::Selected {
        response,
        worker_id,
    } = response.unwrap()
    else {
        panic!("retry cancellation must preserve the selection response");
    };
    assert!(selection_cancelled_before_start(&response));
    assert_eq!(worker_id, WorkerId::new("next-worker"));
    assert_eq!(budget.attempt, 2);
    assert_eq!(read_retry_lease(&writer).phase, "selection_pending");
}

fn retry_budget_test_fault(worker: &str, topology_refusal: bool) -> RetryableRemoteFault {
    RetryableRemoteFault::new(
        "fixture worker refusal".into(),
        WorkerId::new(worker),
        if topology_refusal {
            RemoteFaultExhaustAction::RefuseSourceTopology {
                summary: "fixture topology mismatch".into(),
            }
        } else {
            RemoteFaultExhaustAction::ExitWithCode {
                code: 137,
                summary: "fixture worker failure".into(),
                error_code: None,
            }
        },
    )
}

#[test]
fn topology_retry_budget_preserves_remaining_attempts_after_real_failures() {
    let mut budget = RemoteRetryBudget {
        attempt: 1,
        max_attempts: 3,
        spare_placements: 0,
        source_content_receipt: false,
        full_workers: Vec::new(),
        waiting_since: Instant::now(),
        restart: RetryRestartWait::new(Duration::from_secs(60), false),
    };
    for (topology, expected) in [
        (true, Some(1)),
        (false, Some(2)),
        (true, Some(2)),
        (true, Some(2)),
        (false, Some(3)),
        (true, Some(3)),
        (false, None),
    ] {
        let next = budget.next_attempt(&retry_budget_test_fault("worker", topology));
        assert_eq!(next, expected);
        if let Some(next) = next {
            budget.attempt = next;
        }
    }
    budget.attempt = u32::MAX;
    budget.max_attempts = u32::MAX;
    assert!(
        budget
            .next_attempt(&retry_budget_test_fault("worker", false))
            .is_none()
    );
}

#[test]
fn a_build_no_worker_started_outlives_its_attempts() {
    use rch_common::BuildDiskBudget;

    // A higher limit never means fewer tries.
    for (configured, limits) in [
        (None, (3, 5)),
        (Some("not a number"), (3, 5)),
        (Some("0"), (1, 0)),
        (Some(" 2 "), (2, 0)),
        (Some("3"), (3, 5)),
        (Some("5"), (5, 5)),
    ] {
        for receipt in [false, true] {
            let budget = RemoteRetryBudget::new(
                configured,
                receipt,
                Instant::now(),
                RetryRestartWait::new(Duration::from_secs(60), true),
            );
            assert_eq!(
                (budget.max_attempts, budget.spare_placements),
                limits,
                "{configured:?}, receipt: {receipt}"
            );
        }
    }

    let refused = |waits: bool| {
        let failure = crate::transfer::RemoteBuildDiskBudgetExceeded {
            worker_id: "full".into(),
            reason: "admission".into(),
            started: false,
            free_bytes: 30 * BuildDiskBudget::GIB,
            growth_bytes: 0,
            max_growth_bytes: 10 * BuildDiskBudget::GIB,
            min_free_bytes: 10 * BuildDiskBudget::GIB,
            peak_output_bytes: None,
            required_growth_bytes: None,
            detail: "free space cannot cover the reservations".into(),
            roots: Vec::new(),
            exit_code: Some(120),
        };
        let error = anyhow::Error::new(failure.clone());
        RetryableRemoteFault::disk_refusal(&error, &failure, WorkerId::new("full"), 120, waits)
    };
    let (full, unwaited) = (refused(true), refused(false));
    let slow = RetryableRemoteFault {
        placement_refusal: PlacementRefusal::from_error(
            &anyhow::Error::new(crate::transfer::SourceSetupTimedOut("too slow".into())),
            true,
        ),
        ..retry_budget_test_fault("slow", false)
    };
    let budget = || RemoteRetryBudget {
        attempt: 1,
        max_attempts: 3,
        spare_placements: 2,
        source_content_receipt: false,
        full_workers: Vec::new(),
        waiting_since: Instant::now(),
        restart: RetryRestartWait::new(Duration::from_secs(60), true),
    };
    let ran = retry_budget_test_fault("worker", false);
    let topology = retry_budget_test_fault("worker", true);
    for (name, receipt, faults, expected) in [
        (
            "refusals",
            false,
            vec![&full, &slow, &slow, &full, &slow],
            vec![Some(2), Some(3), Some(3), Some(3), None],
        ),
        (
            "a build that ran on the last worker",
            false,
            vec![&slow, &full, &slow, &ran],
            vec![Some(2), Some(3), Some(3), None],
        ),
        (
            "a caller that does not wait",
            false,
            vec![&unwaited, &unwaited, &unwaited],
            vec![Some(2), Some(3), None],
        ),
        // bd-1qu8a: a receipt command has the same tries until it starts.
        (
            "refusals of a receipt command",
            true,
            vec![&full, &topology, &slow, &slow, &full, &slow],
            vec![Some(2), Some(2), Some(3), Some(3), Some(3), None],
        ),
        (
            "a receipt command that may have run",
            true,
            vec![&ran],
            vec![None],
        ),
        (
            "a receipt command that may have run after a refusal",
            true,
            vec![&full, &ran],
            vec![Some(2), None],
        ),
    ] {
        let mut budget = RemoteRetryBudget {
            source_content_receipt: receipt,
            ..budget()
        };
        let next = faults
            .into_iter()
            .map(|fault| {
                let next = budget.next_attempt(fault);
                budget.attempt = next.unwrap_or(budget.attempt);
                next
            })
            .collect::<Vec<_>>();
        assert_eq!(next, expected, "{name}");
    }
}

fn retry_restart_refusal() -> SelectionResponse {
    SelectionResponse {
        reason: SelectionReason::SelectionError("restart_admission_barrier_active".into()),
        ..retry_unassigned_response()
    }
}

#[cfg(unix)]
const QUEUE_AGE: &str = "&queue_waited_secs=";

/// Answer one request per line of `script`, in order, and check that the lease
/// on disk says what the wrapper is doing at that moment. A line names the start
/// of the request and, after a `*`, what else must be in it. Returns the
/// listener, so that the caller can look for a request beyond the script.
#[cfg(unix)]
async fn serve_retry_script(
    listener: UnixListener,
    writer: DurableLeaseWriter,
    script: Vec<(&'static str, String)>,
) -> UnixListener {
    let previous = writer.snapshot();
    for (expected, body) in script {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut output) = stream.into_split();
        let mut reader = TokioBufReader::new(reader);
        let mut request = String::new();
        reader.read_line(&mut request).await.unwrap();
        let (start, rest) = expected.split_once('*').unwrap_or((expected, ""));
        assert!(
            request.starts_with(start) && request.contains(rest),
            "{expected}: {request}"
        );
        // These builds ran before, so only a restart that sends them back gives
        // them an age (bd-qk7wt).
        assert_eq!(
            request.contains(QUEUE_AGE),
            rest == QUEUE_AGE,
            "{expected}: {request}"
        );
        if expected.starts_with("GET /select-worker") {
            assert_retry_pending(&writer, &previous);
        } else if expected.starts_with("GET /restart-admission") {
            // The conditions under which rchd's restart does not wait for this
            // wrapper (`lease_waits_for_restart_admission`).
            let lease = read_retry_lease(&writer);
            assert_eq!(lease.phase, "restart_admission_wait");
            assert_eq!(
                lease.state,
                rch_common::job_identity::JobLifecycleState::Queued
            );
            assert!(lease.identity.remote_build_id.is_none() && lease.worker_id.is_none());
            assert!(lease.recovery.is_none() && lease.exit_code.is_none());
            assert!(!lease.terminal_acknowledged);
        }
        output
            .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
            .await
            .unwrap();
        output.shutdown().await.unwrap();
    }
    listener
}

/// bd-99f5u: rchd refuses every selection while a restart holds admission
/// closed. A retry asked for each candidate in turn, was refused for all of
/// them at once and ended with exit 120, although no worker had been asked.
#[cfg(unix)]
#[tokio::test]
async fn a_retry_sits_out_a_daemon_restart_and_asks_again() {
    const NEXT: &str = "GET /select-worker?*&worker=next-worker";
    const SECOND: &str = "GET /select-worker?*&worker=second-worker";
    const QUEUE: &str = "GET /select-worker?*&wait=1";
    const QUEUE_AGAIN: &str = "GET /select-worker?*&queue_waited_secs=";
    const PROBE: &str = "GET /restart-admission?";
    let closed = r#"{"admission_closed":true}"#.to_string();
    let open = r#"{"admission_closed":false}"#.to_string();
    let refused = serde_json::to_string(&retry_restart_refusal()).unwrap();
    let busy = serde_json::to_string(&retry_unassigned_response()).unwrap();
    let admitted = serde_json::to_string(&retry_admission(42)).unwrap();
    let cancelled = serde_json::to_string(&SelectionResponse {
        reason: SelectionReason::SelectionError("job_cancelled_before_start".into()),
        ..retry_unassigned_response()
    })
    .unwrap();
    let toolchain = ToolchainInfo::new("nightly", Some("2026-10-07".into()), "restart fixture");
    let long = Duration::from_secs(60);
    let earlier = Duration::from_secs(600);
    // The bound of the wait, whether the caller lets builds queue, the answers,
    // and the admitted build or the workers that remain for a later try. The
    // fault, a lost worker, does not let a retry queue by itself.
    for (scenario, bound, queue, script, expected) in [
        (
            "admission reopens",
            long,
            false,
            vec![
                (NEXT, refused.clone()),
                (PROBE, closed.clone()),
                (PROBE, open.clone()),
                (NEXT, admitted.clone()),
            ],
            Ok(Some(42)),
        ),
        (
            // It calls every worker busy that has not reported to it yet.
            "a new daemon knows no worker yet",
            long,
            true,
            vec![
                (NEXT, refused.clone()),
                (PROBE, open.clone()),
                (NEXT, busy.clone()),
                (SECOND, busy.clone()),
                // Another restart sends the queued retry back. The look at
                // the closed daemon costs it a second.
                (QUEUE, refused.clone()),
                (PROBE, closed.clone()),
                (PROBE, open.clone()),
                (QUEUE_AGAIN, admitted.clone()),
            ],
            Ok(Some(42)),
        ),
        (
            "the caller does not queue",
            long,
            false,
            vec![
                (NEXT, refused.clone()),
                (PROBE, open.clone()),
                (NEXT, busy.clone()),
                (SECOND, busy.clone()),
            ],
            Err(vec!["next-worker", "second-worker"]),
        ),
        (
            "no restart, only busy workers",
            long,
            true,
            vec![(NEXT, busy.clone()), (SECOND, busy.clone())],
            Err(vec!["next-worker", "second-worker"]),
        ),
        (
            // Asking for the second worker would only bring the same answer.
            "every new request meets another restart",
            long,
            true,
            vec![
                (NEXT, refused.clone()),
                (PROBE, open.clone()),
                (NEXT, refused.clone()),
                (PROBE, open.clone()),
                (NEXT, refused.clone()),
                (PROBE, open),
                (NEXT, refused.clone()),
            ],
            Err(vec!["next-worker"]),
        ),
        (
            "a restart after a busy answer",
            Duration::ZERO,
            true,
            vec![
                (NEXT, busy.clone()),
                (SECOND, refused.clone()),
                (PROBE, closed.clone()),
                (SECOND, refused.clone()),
            ],
            Err(vec!["next-worker", "second-worker"]),
        ),
        (
            // It could take another request and never say what became of it.
            "the daemon stops answering",
            Duration::ZERO,
            true,
            vec![(NEXT, refused.clone()), (PROBE, String::new())],
            Err(vec!["next-worker"]),
        ),
        (
            "admission reopens just after the last look",
            Duration::ZERO,
            true,
            vec![
                (NEXT, refused.clone()),
                (PROBE, closed.clone()),
                (NEXT, busy.clone()),
                (SECOND, busy),
                (QUEUE, admitted),
            ],
            Ok(Some(42)),
        ),
        (
            "cancelled during a wait in vain",
            Duration::ZERO,
            true,
            vec![(NEXT, refused), (PROBE, closed), (NEXT, cancelled)],
            Ok(None),
        ),
    ] {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let sockets = rch_common::testing::short_socket_dir();
        let socket = sockets.path().join("restart.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let status = retry_budget_test_status(&socket, &["next-worker", "second-worker"]);
        let writer = retry_selection_test_lease(directory.join("lease.json"));
        let previous = writer.snapshot();
        let mut script = script;
        script.insert(0, ("GET /status", status.to_string()));
        let mut budget = RemoteRetryBudget {
            attempt: 1,
            max_attempts: 3,
            spare_placements: 0,
            source_content_receipt: false,
            full_workers: Vec::new(),
            // The build ran on the lost worker. Time before that is no age.
            waiting_since: Instant::now().checked_sub(earlier).unwrap(),
            restart: RetryRestartWait::new(bound, queue),
        };
        let fault = retry_budget_test_fault("previous-worker", false);
        let tried = [WorkerId::new("previous-worker")];
        let topology = rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default());
        let reporter = HookReporter::new(OutputVisibility::None);
        let client = try_retry_on_bigger_worker(
            &mut budget,
            &fault,
            socket.to_str().unwrap(),
            "restart-project",
            2,
            0,
            "cargo test",
            Some(&toolchain),
            RequiredRuntime::Rust,
            CommandPriority::Normal,
            &tried,
            &[],
            false,
            &[],
            &topology,
            false,
            &writer,
            Some(41),
            &reporter,
        );
        let (outcome, listener) = timeout(Duration::from_secs(60), async {
            tokio::join!(client, serve_retry_script(listener, writer.clone(), script))
        })
        .await
        .unwrap_or_else(|_| panic!("{scenario}: retry did not finish"));
        // A connection waits here even if the client has given up on it.
        let extra = timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(extra.is_err(), "{scenario}: request beyond the script");
        assert!(budget.waiting_since.elapsed() < earlier, "{scenario}");
        match (outcome.unwrap(), expected) {
            (RetryWorkerSelection::Selected { response, .. }, Ok(build)) => {
                assert_eq!(response.build_id, build, "{scenario}");
                assert_eq!(budget.attempt, 2, "{scenario}");
                assert_eq!(read_retry_lease(&writer).phase, "selection_pending");
            }
            (RetryWorkerSelection::TemporarilyUnavailable { worker_ids }, Err(workers)) => {
                let worker_ids: Vec<_> = worker_ids.iter().map(WorkerId::as_str).collect();
                assert_eq!(worker_ids, workers, "{scenario}");
                assert_eq!(budget.attempt, 1, "{scenario}");
                assert_eq!(read_retry_lease(&writer), previous, "{scenario}");
            }
            _ => panic!("{scenario}: unexpected retry outcome"),
        }
    }
}

/// A wait that ran out leaves the refusal and the previous attempt, and the
/// build does not spend that time a second time.
#[cfg(unix)]
#[tokio::test]
async fn a_restart_wait_in_vain_keeps_the_previous_attempt_and_is_not_repeated() {
    let directory = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap()
        .keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("closed.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let writer = retry_selection_test_lease(directory.join("lease.json"));
    let previous = writer.snapshot();
    let script = vec![(
        "GET /restart-admission?",
        r#"{"admission_closed":true}"#.to_string(),
    )];
    let reporter = HookReporter::new(OutputVisibility::None);
    let restart = RetryRestartWait::new(Duration::from_secs(1), true);
    let mut asked = 0;
    let client = select_for_retry(
        &writer,
        Some(41),
        socket.to_str().unwrap(),
        &restart,
        &reporter,
        async || {
            asked += 1;
            Ok(retry_restart_refusal())
        },
    );
    let (answer, listener) = timeout(Duration::from_secs(60), async {
        tokio::join!(client, serve_retry_script(listener, writer.clone(), script))
    })
    .await
    .unwrap();
    let extra = timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(extra.is_err(), "one look at the daemon is enough");
    assert!(is_restart_barrier_refusal(&answer.unwrap().unwrap()));
    assert_eq!(asked, 2, "once more after the wait, for a cancellation");
    assert!(restart.bound.get().is_zero() && !restart.may_queue());
    assert_eq!(read_retry_lease(&writer), previous);

    // Admission reopens, but the daemon is gone before the next request, or
    // before the last one after a wait in vain. The refusal still stands.
    for (bound, admission) in [(60, "false"), (0, "true")] {
        let restart = RetryRestartWait::new(Duration::from_secs(bound), true);
        let script = vec![(
            "GET /restart-admission?",
            format!(r#"{{"admission_closed":{admission}}}"#),
        )];
        let socket = sockets.path().join(format!("leaves-{bound}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let mut asked = 0;
        let client = select_for_retry(
            &writer,
            Some(41),
            socket.to_str().unwrap(),
            &restart,
            &reporter,
            async || {
                asked += 1;
                anyhow::ensure!(asked == 1, "the daemon is gone");
                Ok(retry_restart_refusal())
            },
        );
        let (answer, _) = timeout(Duration::from_secs(60), async {
            tokio::join!(client, serve_retry_script(listener, writer.clone(), script))
        })
        .await
        .unwrap();
        assert!(is_restart_barrier_refusal(&answer.unwrap().unwrap()));
        assert_eq!(asked, 2);
        assert_eq!(read_retry_lease(&writer), previous);
    }

    // Once the new daemon has heard from its workers, busy means busy again.
    for (age, may_queue) in [(0, true), (110, true), (120, false)] {
        let at = Instant::now().checked_sub(Duration::from_secs(age));
        restart.reopened.set(Some(at.unwrap()));
        assert_eq!(restart.may_queue(), may_queue, "{age}s after the restart");
    }

    // A long wait renews the lease. The previous attempt still replaces only
    // the lease it was set aside for.
    let mut intent = writer.begin_retry_restart_wait(Some(41)).unwrap();
    writer.renew_retry_restart_wait(&mut intent).unwrap();
    assert_eq!(read_retry_lease(&writer).phase, "restart_admission_wait");
    assert!(writer.begin_retry_restart_wait(Some(41)).is_err());
    writer.restore_after_unadmitted_retry(intent).unwrap();
    assert_eq!(read_retry_lease(&writer), previous);
    let mut intent = writer.begin_retry_restart_wait(Some(41)).unwrap();
    // A late write of the previous attempt changes nothing.
    assert!(writer.heartbeat("sync_up").is_err());
    writer.renew_retry_restart_wait(&mut intent).unwrap();
    writer.heartbeat("admission").unwrap();
    assert!(writer.renew_retry_restart_wait(&mut intent).is_err());
    assert!(writer.restore_after_unadmitted_retry(intent).is_err());
}

/// The old daemon has removed its socket and no new one comes. Meanwhile the
/// job's lease cannot be written for a while, as on a full disk. Neither may
/// cost the build the record of its previous attempt.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_restart_wait_without_a_daemon_survives_failed_lease_renewals() {
    let root = tempfile::tempdir().unwrap().keep();
    let leases = root.join("leases");
    std::fs::create_dir(&leases).unwrap();
    let writer = retry_selection_test_lease(leases.join("lease.json"));
    let previous = writer.snapshot();
    let reporter = HookReporter::new(OutputVisibility::None);
    let restart = RetryRestartWait::new(Duration::from_secs(40), true);
    let gone = root.join("gone.sock");
    let mut asked = 0;
    let client = select_for_retry(
        &writer,
        Some(41),
        gone.to_str().unwrap(),
        &restart,
        &reporter,
        async || {
            asked += 1;
            Ok(retry_restart_refusal())
        },
    );
    // The lease is renewed about every ten seconds.
    let unwritable = async {
        // Every write of a lease replaces its file.
        let waiting_file = || {
            assert_eq!(read_retry_lease(&writer).phase, "restart_admission_wait");
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&writer.path).unwrap())
        };
        tokio::time::sleep(Duration::from_secs(5)).await;
        let first = waiting_file();
        std::fs::rename(&leases, root.join("aside")).unwrap();
        std::fs::write(&leases, "not a directory").unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        std::fs::rename(&leases, root.join("obstacle")).unwrap();
        std::fs::rename(root.join("aside"), &leases).unwrap();
        assert_eq!(waiting_file(), first, "two renewals failed");
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_ne!(waiting_file(), first, "the third one went through");
    };
    let (answer, ()) = tokio::join!(client, unwritable);
    assert!(is_restart_barrier_refusal(&answer.unwrap().unwrap()));
    assert_eq!(asked, 1, "nobody is there to ask again");
    assert!(restart.bound.get().is_zero());
    assert_eq!(read_retry_lease(&writer), previous);
}

#[cfg(unix)]
fn retry_budget_test_status(socket: &Path, workers: &[&str]) -> serde_json::Value {
    let workers: Vec<_> = workers
        .iter()
        .map(|id| {
            serde_json::json!({"id": id, "host": "unused.invalid", "user": "test",
                "status": "healthy", "circuit_state": "closed", "used_slots": 0,
                "total_slots": 16, "speed_score": 90.0, "last_error": null})
        })
        .collect();
    serde_json::json!({
        "daemon": {"pid": 9, "uptime_secs": 1, "version": "retry-budget", "socket_path": socket,
            "started_at": "2026-10-07T00:00:00Z", "workers_total": workers.len(),
            "workers_healthy": workers.len(), "slots_total": 16 * workers.len(),
            "slots_available": 16 * workers.len()},
        "workers": workers, "active_builds": [], "recent_builds": [], "issues": [],
        "stats": {"total_builds": 0, "success_count": 0, "failure_count": 0,
            "remote_count": 0, "local_count": 0, "avg_duration_ms": 0}
    })
}

#[cfg(unix)]
#[tokio::test]
async fn topology_retry_sequence_reaches_compatible_worker_and_stops_when_fleet_is_exhausted() {
    let _guard = test_guard!();
    let directory = tempfile::Builder::new()
        .prefix("rch-retry-")
        .tempdir()
        .unwrap()
        .keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("budget.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let worker_ids = ["alias-1", "alias-2", "alias-3", "compatible"];
    let status = retry_budget_test_status(&socket, &worker_ids);
    let writer = retry_selection_test_lease(directory.join("lease.json"));
    let server_writer = writer.clone();
    let server = async move {
        // Four relocations, then one exhausted inventory and one pinned
        // inventory. Neither terminal inventory may send a selection query.
        for exchange in 0..10 {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut output) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let body = if exchange >= 8 || exchange % 2 == 0 {
                assert_eq!(request, "GET /status\n");
                status.to_string()
            } else {
                let index = exchange / 2;
                let worker_id = worker_ids[index];
                assert!(request.starts_with("GET /select-worker?"), "{request}");
                assert!(request.contains(&format!("&worker={worker_id}")));
                // Automatic relocation cannot become an explicit pin.
                assert!(request.contains(&format!("&preferred_workers={worker_id}")));
                assert_eq!(read_retry_lease(&server_writer).phase, "selection_pending");
                serde_json::to_string(&SelectionResponse {
                    worker: Some(rch_common::SelectedWorker {
                        id: WorkerId::new(worker_id),
                        host: "not-contacted.invalid".into(),
                        user: "test".into(),
                        identity_file: "/unused/key".into(),
                        remote_base: None,
                        slots_available: 16,
                        reserved_slots: Some(2),
                        selection_us: None,
                        queue_timing_v1: None,
                        speed_score: 90.0,
                        declared_os: None,
                        project_lane: 0,
                        memory: None,
                        disk_budget: None,
                    }),
                    build_id: Some(42 + u64::try_from(index).unwrap()),
                    reason: SelectionReason::Success,
                    diagnostics: None,
                })
                .unwrap()
            };
            output
                .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
            output.shutdown().await.unwrap();
        }
    };
    let client = async {
        let mut budget = RemoteRetryBudget {
            attempt: 1,
            max_attempts: 1,
            spare_placements: 0,
            source_content_receipt: false,
            full_workers: Vec::new(),
            waiting_since: Instant::now(),
            restart: RetryRestartWait::new(Duration::from_secs(60), false),
        };
        let mut tried = vec![WorkerId::new("previous-worker")];
        for expected in worker_ids {
            let fault = retry_budget_test_fault(tried.last().unwrap().as_str(), true);
            let result = try_retry_on_bigger_worker(
                &mut budget,
                &fault,
                socket.to_str().unwrap(),
                "project",
                1,
                0,
                "true",
                None,
                RequiredRuntime::None,
                CommandPriority::Normal,
                &tried,
                &[],
                true,
                &[],
                &rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default()),
                false,
                &writer,
                writer.snapshot().identity.remote_build_id,
                &HookReporter::new(OutputVisibility::None),
            )
            .await
            .unwrap();
            let RetryWorkerSelection::Selected {
                response,
                worker_id,
            } = result
            else {
                panic!("topology refusals spent the build budget before {expected}");
            };
            assert_eq!(worker_id.as_str(), expected);
            assert!(!tried.contains(&worker_id));
            assert_eq!(budget.attempt, 1);
            writer
                .admit(response.build_id.unwrap(), &worker_id)
                .unwrap();
            // Supplied settled outcomes exercise real journal/selection I/O,
            // not remote execution or a real worker filesystem verdict.
            writer.record_exit(EXIT_BUILD_ERROR).unwrap();
            tried.push(worker_id);
        }
        for (tried, pinned) in [
            (tried.clone(), Vec::new()),
            (
                vec![WorkerId::new("alias-1")],
                vec![WorkerId::new("alias-1")],
            ),
        ] {
            let previous = writer.snapshot();
            let result = try_retry_on_bigger_worker(
                &mut budget,
                &retry_budget_test_fault("compatible", true),
                socket.to_str().unwrap(),
                "project",
                1,
                0,
                "true",
                None,
                RequiredRuntime::None,
                CommandPriority::Normal,
                &tried,
                &pinned,
                true,
                &[],
                &rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default()),
                false,
                &writer,
                writer.snapshot().identity.remote_build_id,
                &HookReporter::new(OutputVisibility::None),
            )
            .await
            .unwrap();
            assert!(matches!(result, RetryWorkerSelection::Exhausted));
            assert_eq!(budget.attempt, 1);
            assert_eq!(writer.snapshot(), previous);
        }
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_build_without_another_try_does_not_query_the_daemon() {
    let _guard = test_guard!();
    let directory = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("no-dispatch.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let writer = retry_selection_test_lease(directory.join("lease.json"));
    let topology = rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default());
    let reporter = HookReporter::new(OutputVisibility::None);
    // A receipt command that may have run has tries left and does not use them.
    for (receipt, max_attempts, spare_placements) in [(false, 1, 0), (true, 3, 5)] {
        let mut budget = RemoteRetryBudget {
            attempt: 1,
            max_attempts,
            spare_placements,
            source_content_receipt: receipt,
            full_workers: Vec::new(),
            waiting_since: Instant::now(),
            restart: RetryRestartWait::new(Duration::from_secs(60), false),
        };
        let fault = retry_budget_test_fault("previous-worker", false);
        let previous = writer.snapshot();
        let result = tokio::select! {
            result = try_retry_on_bigger_worker(
                &mut budget, &fault, socket.to_str().unwrap(), "project", 1, 0,
                "true", None, RequiredRuntime::None, CommandPriority::Normal,
                &[], &[], true, &[],
                &topology, false, &writer, Some(41), &reporter,
            ) => result.unwrap(),
            _ = listener.accept() => panic!("a build without another try contacted the daemon"),
        };
        assert!(matches!(result, RetryWorkerSelection::Exhausted));
        assert_eq!(budget.attempt, 1);
        assert_eq!(writer.snapshot(), previous);
    }
}

#[tokio::test]
async fn queued_selection_lost_or_malformed_response_never_reaches_recovery() {
    let _guard = test_guard!();
    for wire_response in [
        "", // The daemon consumed the request but its result/receipt was lost.
        "HTTP/1.0 200 OK\r\n\r\nnot-json",
        "HTTP/1.0 200 OK\r\n\r\n{}",
        "HTTP/1.0 503 Unavailable\r\n\r\n{}",
        "HTTP/1.0 200 OK\r\n", // Truncated HTTP headers.
    ] {
        let retained = tempfile::tempdir().unwrap().keep();
        let sockets = rch_common::testing::short_socket_dir();
        let socket = sockets.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let resumes_lost_reply = wire_response.is_empty();
        let server = async move {
            let mut requests = Vec::new();
            // A lost original reply now permits exactly one identity-preserving
            // resume. Model an older daemon rejecting that endpoint promptly;
            // all complete invalid replies still allow no resume at all.
            for reply in std::iter::once(wire_response)
                .chain(resumes_lost_reply.then_some("HTTP/1.0 404 Not Found\r\n\r\n{}"))
            {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut reader = TokioBufReader::new(reader);
                let mut request = String::new();
                reader.read_line(&mut request).await.unwrap();
                writer.write_all(reply.as_bytes()).await.unwrap();
                writer.shutdown().await.unwrap();
                requests.push(request);
            }
            requests
        };
        let lease = queued_selection_test_lease(retained.join("lease.json"));
        let wrapper = lease.wrapper_id();
        let client = async {
            query_daemon(
                socket.to_str().unwrap(),
                "queued",
                2,
                0,
                "cargo build",
                None,
                RequiredRuntime::None,
                CommandPriority::Normal,
                None,
                Some(std::process::id()),
                Some(&wrapper),
                true,
                &[],
                false,
                &[],
                None,
                false,
            )
            .await
        };
        let (result, requests) = timeout(Duration::from_secs(2), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(requests.len(), if resumes_lost_reply { 2 } else { 1 });
        let request = &requests[0];
        assert!(request.contains("&wait=1"));
        assert!(request.contains(&format!("local_wrapper_id={wrapper}")));
        if resumes_lost_reply {
            let query = request.strip_prefix("GET /select-worker?").unwrap();
            assert_eq!(
                requests[1],
                format!("GET /select-worker/resume-queued?{query}"),
                "resume changes only the endpoint, never identity or constraints"
            );
        }
        assert!(
            error
                .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
                .is_some()
        );

        // This is the gate used by both initial selection and the sole recovery
        // query. Neither a transport error nor an outer context may bypass it.
        let error = selection_error_for_recovery(error.context("outer caller context"), &lease)
            .unwrap_err();
        assert!(
            error
                .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
                .is_some()
        );
        let persisted: DurableJobLease =
            serde_json::from_slice(&std::fs::read(&lease.path).unwrap()).unwrap();
        assert_eq!(persisted.phase, "selection_unconfirmed");
        assert_eq!(persisted.identity.local_wrapper_id, wrapper);
        assert!(!persisted.terminal_acknowledged);
        assert!(persisted.exit_code.is_none());
        assert!(persisted.identity.remote_build_id.is_none());
    }
}

#[tokio::test]
async fn queued_selection_preconnect_failure_preserves_recovery() {
    let _guard = test_guard!();
    let tmp = rch_common::testing::short_socket_dir();
    let absent = tmp.path().join("missing.sock");
    let refused = tmp.path().join("refused.sock");
    rch_common::testing::leave_refusing_socket(&refused);
    for socket in [absent, refused] {
        let lease = queued_selection_test_lease(tmp.path().join("lease.json"));
        let wrapper = lease.wrapper_id();
        let error = query_daemon(
            socket.to_str().unwrap(),
            "queued",
            2,
            0,
            "cargo build",
            None,
            RequiredRuntime::None,
            CommandPriority::Normal,
            None,
            Some(std::process::id()),
            Some(&wrapper),
            true,
            &[],
            false,
            &[],
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            error
                .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
                .is_none()
        );
        let _ = selection_error_for_recovery(error, &lease).unwrap();
        assert_eq!(lease.snapshot().phase, "admission");
    }
}

#[tokio::test]
async fn test_daemon_query_protocol() {
    // Create a mock daemon socket
    let socket_path = format!("/tmp/rch_test_daemon_{}.sock", std::process::id());

    // Clean up any existing socket
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path).expect("Failed to create test socket");

    // Spawn mock daemon handler
    let socket_path_clone = socket_path.clone();
    let daemon_handle = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("Failed to accept connection");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        // Read the request line
        let mut request_line = String::new();
        buf_reader
            .read_line(&mut request_line)
            .await
            .expect("Failed to read request");

        // Verify request format
        assert!(request_line.starts_with("GET /select-worker"));
        assert!(request_line.contains("project="));
        assert!(request_line.contains("cores="));
        assert!(request_line.contains("command=cargo%20build"));
        assert!(request_line.contains("priority=normal"));

        // Send mock response
        let response = SelectionResponse {
            worker: Some(SelectedWorker {
                id: rch_common::WorkerId::new("mock-worker"),
                host: "mock.host.local".to_string(),
                user: "mockuser".to_string(),
                identity_file: "~/.ssh/mock_key".to_string(),
                remote_base: None,
                slots_available: 16,
                reserved_slots: Some(4),
                selection_us: None,
                queue_timing_v1: None,
                speed_score: 95.0,
                declared_os: None,
                project_lane: 0,
                memory: None,
                disk_budget: None,
            }),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: None,
        };
        let body = serde_json::to_string(&response).unwrap();
        let http_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        writer
            .write_all(http_response.as_bytes())
            .await
            .expect("Failed to write response");
        writer.flush().await.expect("Failed to flush response");
    });

    // Give daemon time to start listening
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    // Query the mock daemon
    let result = query_daemon(
        &socket_path,
        "test-project",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100),
        None,
        None,
        false,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;

    // Clean up
    daemon_handle.await.expect("Daemon task panicked");
    let _ = std::fs::remove_file(&socket_path_clone);

    // Verify result
    let response = result.expect("Query should succeed");
    let worker = response.worker.expect("Should have worker");
    assert_eq!(worker.id.as_str(), "mock-worker");
    assert_eq!(worker.host, "mock.host.local");
    assert_eq!(worker.slots_available, 16);
}

#[tokio::test]
async fn test_daemon_query_sends_preferred_workers() {
    let socket_path = format!("/tmp/rch_test_daemon_preferred_{}.sock", std::process::id());
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path).expect("Failed to create test socket");

    let socket_path_clone = socket_path.clone();
    let daemon_handle = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("Failed to accept connection");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        let mut request_line = String::new();
        buf_reader
            .read_line(&mut request_line)
            .await
            .expect("Failed to read request");

        assert!(request_line.contains("worker=ts2"));
        assert!(request_line.contains("worker=vmi1264463"));
        assert!(request_line.contains("preferred_workers=ts2%2Cvmi1264463"));

        let response = SelectionResponse {
            worker: Some(SelectedWorker {
                id: rch_common::WorkerId::new("ts2"),
                host: "mock.host.local".to_string(),
                user: "mockuser".to_string(),
                identity_file: "~/.ssh/mock_key".to_string(),
                remote_base: None,
                slots_available: 16,
                reserved_slots: Some(4),
                selection_us: None,
                queue_timing_v1: None,
                speed_score: 95.0,
                declared_os: None,
                project_lane: 0,
                memory: None,
                disk_budget: None,
            }),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: None,
        };
        let body = serde_json::to_string(&response).unwrap();
        let http_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        writer
            .write_all(http_response.as_bytes())
            .await
            .expect("Failed to write response");
        writer.flush().await.expect("Failed to flush response");
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let preferred = vec![
        rch_common::WorkerId::new("ts2"),
        rch_common::WorkerId::new("vmi1264463"),
    ];
    let result = query_daemon(
        &socket_path,
        "test-project",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100),
        None,
        None,
        false,
        &preferred,
        false,
        &[],
        None,
        false,
    )
    .await;

    daemon_handle.await.expect("Daemon task panicked");
    let _ = std::fs::remove_file(&socket_path_clone);

    let response = result.expect("Query should succeed");
    let worker = response.worker.expect("Should have worker");
    assert_eq!(worker.id.as_str(), "ts2");
}

#[tokio::test]
async fn test_daemon_query_releases_worker_outside_requested_set() {
    let socket_path = format!(
        "/tmp/rch_test_daemon_unrequested_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock daemon socket");
    let socket_path_clone = socket_path.clone();

    let daemon_handle = tokio::spawn(async move {
        {
            let (stream, _) = listener.accept().await.expect("accept selection request");
            let (reader, mut writer) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request_line = String::new();
            reader
                .read_line(&mut request_line)
                .await
                .expect("read selection request");
            assert!(request_line.contains("worker=requested"));

            let response = SelectionResponse {
                worker: Some(SelectedWorker {
                    id: WorkerId::new("unrequested"),
                    host: "mock.host.local".to_string(),
                    user: "mockuser".to_string(),
                    identity_file: "~/.ssh/mock_key".to_string(),
                    remote_base: None,
                    slots_available: 6,
                    reserved_slots: Some(2),
                    selection_us: None,
                    queue_timing_v1: None,
                    speed_score: 90.0,
                    declared_os: None,
                    project_lane: 0,
                    memory: None,
                    disk_budget: None,
                }),
                reason: SelectionReason::Success,
                build_id: Some(42),
                diagnostics: None,
            };
            let body = serde_json::to_string(&response).unwrap();
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            writer
                .write_all(http_response.as_bytes())
                .await
                .expect("write selection response");
            writer.shutdown().await.expect("close selection response");
        }

        let (stream, _) =
            tokio::time::timeout(tokio::time::Duration::from_secs(2), listener.accept())
                .await
                .expect("client did not release unrequested worker")
                .expect("accept release request");
        let (reader, mut writer) = stream.into_split();
        let mut reader = TokioBufReader::new(reader);
        let mut release_line = String::new();
        reader
            .read_line(&mut release_line)
            .await
            .expect("read release request");
        assert!(release_line.starts_with("POST /release-worker?"));
        assert!(release_line.contains("worker=unrequested"));
        assert!(release_line.contains("slots=2"));
        assert!(release_line.contains("build_id=42"));
        assert!(release_line.contains("exit_code=1"));
        writer
            .write_all(b"HTTP/1.0 200 OK\r\n\r\n{}\n")
            .await
            .expect("ack release");
        writer.flush().await.expect("flush release ack");
    });

    let response = query_daemon(
        &socket_path,
        "test-project",
        2,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        None,
        Some(1234),
        None,
        false,
        &[WorkerId::new("requested")],
        false,
        &[],
        None,
        false,
    )
    .await
    .expect("query should return a structured refusal");

    daemon_handle.await.expect("mock daemon task panicked");
    let _ = std::fs::remove_file(&socket_path_clone);
    assert!(response.worker.is_none());
    assert_eq!(response.reason, SelectionReason::NoMatchingWorkers);
    assert_eq!(response.build_id, None);
}

#[tokio::test]
async fn test_daemon_query_surfaces_unacknowledged_unrequested_worker_release() {
    let socket_path = format!(
        "/tmp/rch_test_daemon_unrequested_release_failure_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock daemon socket");
    let socket_path_clone = socket_path.clone();

    let daemon_handle = tokio::spawn(async move {
        {
            let (stream, _) = listener.accept().await.expect("accept selection request");
            let (reader, mut writer) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request_line = String::new();
            reader
                .read_line(&mut request_line)
                .await
                .expect("read selection request");

            let response = SelectionResponse {
                worker: Some(SelectedWorker {
                    id: WorkerId::new("unrequested"),
                    host: "mock.host.local".to_string(),
                    user: "mockuser".to_string(),
                    identity_file: "~/.ssh/mock_key".to_string(),
                    remote_base: None,
                    slots_available: 6,
                    reserved_slots: Some(2),
                    selection_us: None,
                    queue_timing_v1: None,
                    speed_score: 90.0,
                    declared_os: None,
                    project_lane: 0,
                    memory: None,
                    disk_budget: None,
                }),
                reason: SelectionReason::Success,
                build_id: Some(43),
                diagnostics: None,
            };
            let body = serde_json::to_string(&response).unwrap();
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            writer
                .write_all(http_response.as_bytes())
                .await
                .expect("write selection response");
            writer.shutdown().await.expect("close selection response");
        }

        let (stream, _) =
            tokio::time::timeout(tokio::time::Duration::from_secs(2), listener.accept())
                .await
                .expect("client did not attempt release")
                .expect("accept release request");
        let (reader, mut writer) = stream.into_split();
        let mut reader = TokioBufReader::new(reader);
        let mut release_line = String::new();
        reader
            .read_line(&mut release_line)
            .await
            .expect("read release request");
        assert!(release_line.contains("worker=unrequested"));
        assert!(release_line.contains("build_id=43"));
        writer
            .write_all(b"HTTP/1.0 500 Internal Server Error\r\n\r\n{}\n")
            .await
            .expect("reject release");
        writer.flush().await.expect("flush release rejection");
    });

    let error = query_daemon(
        &socket_path,
        "test-project",
        2,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        None,
        Some(1234),
        None,
        false,
        &[WorkerId::new("requested")],
        false,
        &[],
        None,
        false,
    )
    .await
    .expect_err("an unacknowledged release must not look like a safe ordinary refusal (9ec9b32f)");

    daemon_handle.await.expect("mock daemon task panicked");
    let _ = std::fs::remove_file(&socket_path_clone);
    // The daemon may still hold the reservation, so the hook must take its
    // durable stop path: neither retry selection nor build locally.
    assert!(
        error
            .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
            .is_some()
    );
    let message = format!("{error:#}");
    assert!(
        message.contains("release was not acknowledged"),
        "{message}"
    );
    assert!(message.contains("build 43"), "{message}");
}

#[tokio::test]
async fn test_daemon_query_wait_parameters() {
    let socket_path = format!("/tmp/rch_test_wait_{}.sock", std::process::id());
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path).expect("Failed to create test socket");
    let expected_wait_timeout_secs = daemon_response_timeout_for(true, false, None, None)
        .budget
        .as_secs()
        .saturating_sub(1)
        .max(1);

    let socket_path_clone = socket_path.clone();
    let daemon_handle = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("Failed to accept connection");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        let mut request_line = String::new();
        buf_reader
            .read_line(&mut request_line)
            .await
            .expect("Failed to read request");

        assert!(request_line.starts_with("GET /select-worker"));
        assert!(request_line.contains("wait=1"));
        assert!(request_line.contains(&format!("wait_timeout_secs={expected_wait_timeout_secs}")));

        let response = SelectionResponse {
            worker: Some(SelectedWorker {
                id: rch_common::WorkerId::new("mock-worker"),
                host: "mock.host.local".to_string(),
                user: "mockuser".to_string(),
                identity_file: "~/.ssh/mock_key".to_string(),
                remote_base: None,
                slots_available: 16,
                reserved_slots: Some(4),
                selection_us: None,
                queue_timing_v1: None,
                speed_score: 95.0,
                declared_os: None,
                project_lane: 0,
                memory: None,
                disk_budget: None,
            }),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: None,
        };
        let body = serde_json::to_string(&response).unwrap();
        let http_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        writer
            .write_all(http_response.as_bytes())
            .await
            .expect("Failed to write response");
        writer.flush().await.expect("Failed to flush response");
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let result = query_daemon(
        &socket_path,
        "test-project",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100),
        None,
        None,
        true,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;

    daemon_handle.await.expect("Daemon task panicked");
    let _ = std::fs::remove_file(&socket_path_clone);

    let response = result.expect("Query should succeed");
    let worker = response.worker.expect("Should have worker");
    assert_eq!(worker.id.as_str(), "mock-worker");
}

#[tokio::test]
async fn test_daemon_query_url_encoding() {
    // Verify special characters in project name are encoded
    let socket_path = format!("/tmp/rch_test_url_{}.sock", std::process::id());
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path).expect("Failed to create test socket");

    let socket_path_clone = socket_path.clone();
    let daemon_handle = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("Failed to accept connection");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        // Read the request line
        let mut request_line = String::new();
        buf_reader.read_line(&mut request_line).await.expect("Read");

        // The project name "my project/test" should be URL encoded
        assert!(request_line.contains("my%20project%2Ftest"));

        // Send minimal response
        let response = SelectionResponse {
            worker: Some(SelectedWorker {
                id: rch_common::WorkerId::new("w1"),
                host: "h".to_string(),
                user: "u".to_string(),
                identity_file: "i".to_string(),
                remote_base: None,
                slots_available: 1,
                reserved_slots: Some(1),
                selection_us: None,
                queue_timing_v1: None,
                speed_score: 1.0,
                declared_os: None,
                project_lane: 0,
                memory: None,
                disk_budget: None,
            }),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: None,
        };
        let body = serde_json::to_string(&response).unwrap();
        let http = format!("HTTP/1.1 200 OK\r\n\r\n{}", body);
        writer.write_all(http.as_bytes()).await.expect("Write");
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let result = query_daemon(
        &socket_path,
        "my project/test",
        2,
        0,
        "cargo build --release",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(150), // 150µs classification time
        None,
        None,
        false,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;
    daemon_handle.await.expect("Daemon task");
    let _ = std::fs::remove_file(&socket_path_clone);

    assert!(result.is_ok());
}

// =========================================================================
// Fail-open behavior tests
// =========================================================================

#[tokio::test]
async fn test_fail_open_on_invalid_json() {
    let _lock = test_lock().lock().await;
    // Disable mock mode to test real fail-open behavior
    mock::set_mock_enabled_override(Some(false));

    let mut config = rch_common::RchConfig::default();
    config.general.socket_path = "/tmp/rch-test-no-daemon.sock".to_string();
    let _ = std::fs::remove_file(&config.general.socket_path);
    let _config_guard = ConfigOverrideGuard::set(config);

    // If hook input is invalid JSON, should allow (fail-open)
    // This tests the run_hook behavior implicitly through process_hook
    // We can't easily test run_hook directly as it reads stdin

    // But we can verify that process_hook with valid input returns Allow
    // when no daemon is available (which is the fail-open case)
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    // With no daemon running, should fail-open to allow
    let output = process_hook(input).await;
    mock::clear_mock_overrides();
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fail_open_on_config_error() {
    let _lock = test_lock().lock().await;
    // Disable mock mode to test real fail-open behavior
    mock::set_mock_enabled_override(Some(false));

    // If config is missing or invalid, should allow
    // This is tested implicitly by process_hook when config can't load
    // The current implementation falls back to allow
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build --release".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    mock::clear_mock_overrides();
    // Should allow because daemon isn't running (fail-open)
    assert!(output.is_allow());
}

#[tokio::test]
#[serial(mock_global)]
async fn test_process_hook_remote_success_mocked() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_success_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("mock-worker"),
            host: "mock.host.local".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output: HookOutput = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Hook should return AllowWithModifiedCommand delegating to `rch exec`
    // The actual remote compilation happens when `rch exec` runs, not in the hook
    assert!(output.is_allow());
    let cmd = delegated_command(&output);
    assert!(
        cmd.starts_with("rch exec -- "),
        "Modified command should delegate to rch exec: {}",
        cmd
    );
    assert!(
        cmd.contains("cargo build"),
        "Modified command should contain original command: {}",
        cmd
    );

    // No rsync/SSH should be invoked during the hook - that happens in run_exec
    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(
        rsync_logs.is_empty(),
        "Hook should not invoke rsync directly"
    );
    assert!(ssh_logs.is_empty(), "Hook should not invoke SSH directly");
}

#[tokio::test]
#[serial(mock_global)]
async fn test_force_local_allows_even_when_remote_available() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_force_local_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let mut config = rch_common::RchConfig::default();
    config.general.socket_path = socket_path.to_string();
    config.general.force_local = true;
    crate::config::set_test_config_override(Some(config));

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("mock-worker"),
            host: "mock.host.local".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    assert!(output.is_allow());

    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(rsync_logs.is_empty());
    assert!(ssh_logs.is_empty());
}

#[tokio::test]
#[serial(mock_global)]
async fn test_force_remote_bypasses_confidence_threshold() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_force_remote_threshold_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let classification = classify_command("cargo build");
    assert!(classification.is_compilation);
    let high_threshold = (classification.confidence + 0.01).min(1.0);

    let mut config = rch_common::RchConfig::default();
    config.general.socket_path = socket_path.to_string();
    config.general.force_remote = true;
    config.compilation.confidence_threshold = high_threshold;
    crate::config::set_test_config_override(Some(config));

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("mock-worker"),
            host: "mock.host.local".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // force_remote should result in transparent interception (AllowWithModifiedCommand)
    // with delegation to `rch exec`
    assert!(output.is_allow());
    let cmd = delegated_command(&output);
    assert!(
        cmd.starts_with("rch exec -- "),
        "Should delegate to rch exec: {}",
        cmd
    );

    // No rsync/SSH should be invoked during the hook - that happens in run_exec
    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(
        rsync_logs.is_empty(),
        "Hook should not invoke rsync directly"
    );
    assert!(ssh_logs.is_empty(), "Hook should not invoke SSH directly");
}

#[tokio::test]
#[serial(mock_global)]
async fn test_process_hook_delegates_to_rch_exec() {
    // Test that process_hook always delegates to `rch exec` without doing
    // any remote operations itself. Sync failures (if any) would happen
    // in run_exec, not in process_hook.
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_delegate_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Even with sync_failure mock config, the hook should succeed
    // because it doesn't do sync - it just delegates to rch exec
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::sync_failure(),
    );
    mock::clear_global_invocations();

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Hook should return AllowWithModifiedCommand delegating to rch exec
    assert!(output.is_allow());
    let cmd = delegated_command(&output);
    assert!(
        cmd.starts_with("rch exec -- "),
        "Should delegate to rch exec: {}",
        cmd
    );

    // No rsync/SSH should be invoked during the hook
    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(
        rsync_logs.is_empty(),
        "Hook should not invoke rsync directly"
    );
    assert!(ssh_logs.is_empty(), "Hook should not invoke SSH directly");
}

#[tokio::test]
#[serial(mock_global)]
async fn test_process_hook_delegates_env_prefixed_cargo_command() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_delegate_env_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::sync_failure(),
    );
    mock::clear_global_invocations();

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "env RUSTFLAGS=\"-C linker=cc\" cargo build --bin frankenctl".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    let cmd = delegated_command(&output);
    assert!(
        cmd.starts_with("rch exec -- env "),
        "env wrapper must remain an argv prefix in delegated command: {cmd}"
    );
    let tokens = shell_words::split(
        cmd.strip_prefix("rch exec -- ")
            .expect("delegated command prefix"),
    )
    .expect("delegated command should parse as shell words");
    assert_eq!(
        tokens,
        vec![
            "env".to_string(),
            "RUSTFLAGS=-C linker=cc".to_string(),
            "cargo".to_string(),
            "build".to_string(),
            "--bin".to_string(),
            "frankenctl".to_string(),
        ]
    );

    assert!(mock::global_rsync_invocations_snapshot().is_empty());
    assert!(mock::global_ssh_invocations_snapshot().is_empty());
}

#[tokio::test]
#[serial(mock_global)]
async fn test_process_hook_remote_nonzero_exit_uses_transparent_interception() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_hook_exit_nonzero_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig {
            default_exit_code: 2,
            ..MockConfig::default()
        },
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("mock-worker"),
            host: "mock.host.local".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Remote failure should still use transparent interception (AllowWithModifiedCommand)
    // with "exit <code>" to preserve the exit code for the agent
    assert!(output.is_allow());
    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "Expected AllowWithModifiedCommand for remote execution with non-zero exit"
    );
}

#[test]
fn test_transfer_config_defaults() {
    let _guard = test_guard!();
    // Verify TransferConfig has sensible defaults
    let config = TransferConfig::default();
    assert!(!config.exclude_patterns.is_empty());
    assert!(config.exclude_patterns.iter().any(|p| p.contains("target")));
}

#[test]
fn test_worker_config_from_selected_worker() {
    let _guard = test_guard!();
    // Test the conversion preserves all fields correctly
    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("worker-alpha"),
        host: "alpha.example.com".to_string(),
        user: "deploy".to_string(),
        identity_file: "/keys/deploy.pem".to_string(),
        remote_base: Some("/Users/builder/.cache/rch".into()),
        slots_available: 32,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 88.8,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };

    let config = selected_worker_to_config(&worker);

    assert_eq!(config.id.as_str(), "worker-alpha");
    assert_eq!(config.host, "alpha.example.com");
    assert_eq!(config.user, "deploy");
    assert_eq!(config.identity_file, "/keys/deploy.pem");
    assert_eq!(
        config.remote_base.as_deref(),
        Some("/Users/builder/.cache/rch")
    );
    assert_eq!(config.total_slots, 32);
    assert_eq!(config.priority, 100); // Default priority
    assert!(config.tags.is_empty()); // Default empty tags
}

// =========================================================================
// Local fallback scenario tests (remote_compilation_helper-od4)
// =========================================================================

#[tokio::test]
async fn test_fallback_no_workers_configured() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_no_workers_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Daemon returns no workers configured
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::NoWorkersConfigured,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_all_workers_unreachable() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_unreachable_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Daemon returns all workers unreachable
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::AllWorkersUnreachable,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build --release".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_all_workers_busy() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_busy_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Daemon returns all workers busy
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::AllWorkersBusy,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_all_circuits_open() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_circuits_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Daemon returns all circuits open (circuit breaker tripped)
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::AllCircuitsOpen,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo check".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_selection_error() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_sel_err_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Daemon returns a selection error
    let response = SelectionResponse {
        worker: None,
        reason: SelectionReason::SelectionError("Internal error".to_string()),
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_daemon_error_response() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_daemon_err_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Spawn a daemon that returns HTTP 500 error
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind");

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        let mut request_line = String::new();
        buf_reader.read_line(&mut request_line).await.expect("read");

        // Return HTTP 500 error
        let http =
            "HTTP/1.1 500 Internal Server Error\r\n\r\n Расположение: {\"error\": \"internal\"}";
        writer.write_all(http.as_bytes()).await.expect("write");
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution (fail-open)
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_daemon_malformed_json() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_malformed_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Spawn a daemon that returns malformed JSON
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind");

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        let mut request_line = String::new();
        buf_reader.read_line(&mut request_line).await.expect("read");

        // Return malformed JSON
        let http = "HTTP/1.1 200 OK\r\n\r\n{invalid json}";
        writer.write_all(http.as_bytes()).await.expect("write");
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution (fail-open on parse error)
    assert!(output.is_allow());
}

#[tokio::test]
async fn test_fallback_daemon_connection_reset() {
    let _lock = test_lock().lock().await;
    // ubs:ignore — unique test socket filename, not an authentication token.
    let socket_path = format!(
        "/tmp/rch_test_reset_{}_{}.sock",
        std::process::id(), // ubs:ignore — test filename collision avoidance only.
        std::time::SystemTime::now() // ubs:ignore — test filename collision avoidance only.
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Spawn a daemon that immediately closes connection
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind");

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        // Immediately drop the stream to simulate connection reset
        drop(stream);
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fall back to local execution (fail-open on connection error)
    assert!(output.is_allow());
}

// =========================================================================
// Exit code handling tests (bead remote_compilation_helper-zerp)
// =========================================================================

#[cfg(unix)]
#[test]
fn supervised_wait_distinguishes_high_exits_from_signals() {
    use rch_common::process_identity::SupervisorWait;
    for code in [
        0_u8, 1, 101, 128, 129, 130, 132, 137, 139, 141, 143, 254, 255,
    ] {
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "exit \"$1\"", "fixture", &code.to_string()])
            .status()
            .unwrap();
        let wait = SupervisorWait::observe(status).unwrap();
        assert_eq!(wait, SupervisorWait::Exited(code));
        assert_eq!(wait.shell_status(), Some(i32::from(code)));
    }
    for signal in [1_u8, 2, 4, 9, 11, 13, 15] {
        let status = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "ulimit -c 0; kill -\"$1\" $$",
                "fixture",
                &signal.to_string(),
            ])
            .status()
            .unwrap();
        let wait = SupervisorWait::observe(status).unwrap();
        assert_eq!(wait, SupervisorWait::Signaled(signal));
        assert_eq!(wait.shell_status(), Some(128 + i32::from(signal)));
    }
}

#[test]
fn test_signal_name() {
    let _guard = test_guard!();
    assert_eq!(signal_name(1), "SIGHUP");
    assert_eq!(signal_name(2), "SIGINT");
    // bd-68hon: 4/7 used to log as UNKNOWN, hiding CPU-capability
    // faults behind "killed by UNKNOWN (exit 132)".
    assert_eq!(signal_name(4), "SIGILL");
    assert_eq!(signal_name(7), "SIGBUS");
    assert_eq!(signal_name(9), "SIGKILL");
    assert_eq!(signal_name(11), "SIGSEGV");
    assert_eq!(signal_name(15), "SIGTERM");
    assert_eq!(signal_name(99), "UNKNOWN");
}

#[test]
fn test_sigill_requires_runtime_recovery_without_a_cpu_diagnosis() {
    let _guard = test_guard!();
    // SIGILL requests a fresh runtime probe, never a guessed CPU floor.
    // Other signals retain their independent existing handling.
    use super::remote_result::is_runtime_fault_signal;
    assert!(is_runtime_fault_signal(4));
    assert!(
        !is_runtime_fault_signal(9),
        "SIGKILL is not an observed illegal instruction"
    );
    assert!(!is_runtime_fault_signal(11));
    assert!(
        !is_runtime_fault_signal(7),
        "SIGBUS is named but not auto-quarantined"
    );
}

#[test]
fn runtime_recovery_reporting_only_uses_observed_direct_or_cargo_wrapped_sigill() {
    use rch_common::process_identity::SupervisorWait::{Exited, Signaled};
    let wrapped = "process didn't exit successfully: `build-script-build` (signal: 4, SIGILL: illegal instruction)";
    let killed =
        "process didn't exit successfully: `rustc --crate-name a` (signal: 9, SIGKILL: kill)";
    for (exit_code, supervisor_wait, stderr, deadline_triggered, expected) in [
        (132, None, "", false, None),
        (132, Some(Exited(132)), "", false, None),
        (
            132,
            Some(Signaled(4)),
            "",
            false,
            Some(RuntimeSignal::Supervised(4)),
        ),
        (
            101,
            None,
            wrapped,
            false,
            Some(RuntimeSignal::CargoChild(4)),
        ),
        (101, Some(Exited(1)), wrapped, false, None),
        (
            101,
            Some(Exited(101)),
            wrapped,
            false,
            Some(RuntimeSignal::CargoChild(4)),
        ),
        // bd-fopx5: out of memory on the worker, not a mistake in the code.
        (
            101,
            Some(Exited(101)),
            killed,
            false,
            Some(RuntimeSignal::CargoChild(9)),
        ),
        (101, Some(Exited(101)), killed, true, None),
        (0, None, wrapped, false, None),
        (101, None, "test failed", false, None),
        (135, None, "", false, None),
        (
            137,
            Some(Signaled(9)),
            "",
            false,
            Some(RuntimeSignal::Supervised(9)),
        ),
        (1, None, wrapped, false, None),
        (137, Some(Signaled(9)), wrapped, true, None),
        (132, Some(Signaled(4)), "", true, None),
    ] {
        let result = remote_result::RemoteExecutionResult {
            supervisor_wait,
            worker_timing: None,
            deadline_triggered,
            exit_code,
            collection_failure: None,
            stderr: stderr.to_owned(),
            duration_ms: 1,
            timing: CommandTimingBreakdown::default(),
            transfer: Default::default(),
            result_dirs: Vec::new(),
            disk_roots: Vec::new(),
            disk_peak_output_bytes: None,
            disk_raised_growth_bytes: None,
            disk_observation: None,
            largest_process_bytes: None,
            build_memory_bytes: None,
            cargo_stdout: None,
            source_sync: None,
        };
        for (kind, command) in [
            (CompilationKind::CargoBuild, "cargo build"),
            (CompilationKind::CargoCheck, "cargo check"),
            (CompilationKind::CargoTest, "cargo test --no-run"),
        ] {
            assert!(compiler_retry_allowed(Some(kind), command));
            assert_eq!(
                retryable_runtime_signal(&result, Some(kind), command),
                expected,
                "{result:?}"
            );
        }
        for (kind, command) in [
            (CompilationKind::CargoBuild, "cargo run -- build"),
            (CompilationKind::CargoBuild, "env A=1 cargo +nightly r"),
            (CompilationKind::CargoTest, "cargo test -- --no-run"),
            (CompilationKind::CargoNextest, "cargo nextest run"),
            (CompilationKind::Job, "cargo build"),
        ] {
            assert!(!compiler_retry_allowed(Some(kind), command));
            assert_eq!(
                retryable_runtime_signal(&result, Some(kind), command),
                None,
                "{command}: {result:?}"
            );
        }
    }
}

#[test]
fn test_exit_code_constants() {
    let _guard = test_guard!();
    // Verify exit code constants match cargo's documented behavior
    assert_eq!(EXIT_SUCCESS, 0);
    assert_eq!(EXIT_BUILD_ERROR, 1);
    assert_eq!(EXIT_TEST_FAILURES, 101);
    assert_eq!(EXIT_SIGNAL_BASE, 128);
}

/// bd-vtwdr: name what stays behind, and nothing that travels or is not read.
#[test]
fn unsent_build_settings_are_named_only_when_the_build_would_read_them() {
    let clippy = Some(CompilationKind::CargoClippy);
    let named = |command: &str, kind, allowlist: &[&str], set: &[&str]| {
        let allowlist: Vec<String> = allowlist.iter().map(ToString::to_string).collect();
        unsent_build_settings(command, kind, &allowlist, |name| set.contains(&name))
    };
    let lint = "cargo clippy --workspace";
    assert_eq!(named(lint, clippy, &[], &["RUSTFLAGS"]), ["RUSTFLAGS"]);
    assert_eq!(
        named(lint, clippy, &[], &["CC", "DATABASE_URL", "RUSTFLAGS"]),
        ["RUSTFLAGS", "CC"]
    );
    assert!(named(lint, clippy, &[], &[]).is_empty());
    assert!(named(lint, clippy, &[" RUSTFLAGS "], &["RUSTFLAGS"]).is_empty());
    // The command sets or clears it: the worker gets what the caller wrote.
    for command in [
        "RUSTFLAGS=-Dwarnings cargo clippy",
        "env 'RUSTFLAGS=-Dwarnings' cargo clippy",
        "env -u RUSTFLAGS cargo clippy",
        "sh -c 'cd app;RUSTFLAGS=-Dwarnings cargo clippy'",
    ] {
        let kept = named(command, clippy, &[], &["RUSTFLAGS"]);
        assert!(kept.is_empty(), "{command}: {kept:?}");
    }
    // A longer name is another variable.
    assert_eq!(
        named("CC_x86=clang cargo build", clippy, &[], &["CC"]),
        ["CC"]
    );
    for (kind, reads_them) in [
        (CompilationKind::CargoZigbuild, true),
        (CompilationKind::Make, true),
        (CompilationKind::Job, true),
        (CompilationKind::BunTest, false),
        (CompilationKind::Tsc, false),
        (CompilationKind::Gcc, false),
    ] {
        let kept = named("build", Some(kind), &[], &["RUSTFLAGS", "CFLAGS"]);
        assert_eq!(!kept.is_empty(), reads_them, "{kind:?}: {kept:?}");
    }
}

#[test]
fn cargo_profile_forwarding_binds_settings_and_preserves_shell_precedence() {
    let environment = rch_common::types::EnvironmentConfig::default();
    let layer0 = vec![("CARGO_PROFILE_TEST_DEBUG".to_owned(), "1".to_owned())];
    let settings = vec![
        ("CARGO_PROFILE_TEST_DEBUG".to_owned(), "0".to_owned()),
        ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
    ];
    for command in [
        "cargo test --workspace",
        "make check",
        "./project-test-wrapper",
    ] {
        let bound = bind_cargo_profile_command(command, &environment, &layer0, settings.clone());
        assert_eq!(
            bound,
            bind_cargo_profile_command(
                command,
                &environment,
                &layer0,
                settings.clone().into_iter().rev()
            )
        );
        assert_ne!(
            bound,
            bind_cargo_profile_command(
                command,
                &environment,
                &layer0,
                [("CARGO_PROFILE_TEST_DEBUG".to_owned(), "2".to_owned())]
            )
        );
        assert_ne!(bound, command);
    }
    for (command, expected) in [
        (r#"sh -c 'printf "%s" "$CARGO_PROFILE_TEST_DEBUG"'"#, "0"),
        (
            r#"CARGO_PROFILE_TEST_DEBUG=2 sh -c 'printf "%s" "$CARGO_PROFILE_TEST_DEBUG"'"#,
            "2",
        ),
        (
            r#"env -u CARGO_PROFILE_TEST_DEBUG sh -c 'printf "%s" "${CARGO_PROFILE_TEST_DEBUG-unset}"'"#,
            "unset",
        ),
        (
            r#"env -i sh -c 'printf "%s" "${CARGO_PROFILE_TEST_DEBUG-unset}"'"#,
            "unset",
        ),
    ] {
        let bound = bind_cargo_profile_command(command, &environment, &layer0, settings.clone());
        let output = std::process::Command::new("sh") // ubs:ignore — fixed printf cases and fixture-only profile settings exercise real shell environment precedence.
            .args(["-c", &bound])
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success(), "{bound}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected,
            "{bound}"
        );
    }
    let disabled = rch_common::types::EnvironmentConfig {
        allowlist: Vec::new(),
        forward_cargo_profile_settings: false,
    };
    assert_eq!(
        bind_cargo_profile_command("cargo test", &disabled, &[], settings.clone()),
        "cargo test"
    );
    let explicit = rch_common::types::EnvironmentConfig {
        allowlist: vec!["CARGO_PROFILE_TEST_DEBUG".to_owned()],
        ..disabled
    };
    assert_eq!(
        bind_cargo_profile_command("cargo test", &explicit, &[], settings),
        "CARGO_PROFILE_TEST_DEBUG=0 cargo test"
    );
    assert_eq!(
        bind_cargo_profile_command(
            "cargo test",
            &environment,
            &[],
            [(
                "CARGO_PROFILE_TEST_DEBUG".to_owned(),
                "$(touch unsafe)".to_owned()
            )]
        ),
        "cargo test"
    );
}

#[test]
fn test_remote_pipeline_failure_policy_ssh_timeout_fails_closed() {
    let _guard = test_guard!();
    let error = anyhow::anyhow!("SSH command timed out after 1800s");

    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
}

#[test]
fn test_remote_pipeline_failure_policy_wrapped_ssh_timeout_fails_closed() {
    let _guard = test_guard!();
    let error =
        anyhow::anyhow!("SSH command timed out after 1800s").context("remote execution failed");

    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
}

#[test]
fn test_remote_pipeline_failure_policy_non_timeout_allows_existing_fallback() {
    let _guard = test_guard!();
    let error = anyhow::anyhow!("rsync failed before remote execution");

    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::AllowLocalFallback
    );
}

#[test]
fn test_unacknowledged_release_is_a_typed_no_replay_error() {
    let _guard = test_guard!();
    let wrapper = rch_common::job_identity::new_local_wrapper_id();
    let error = release_unconfirmed_error(&WorkerId::new("worker-a"), 42, &wrapper, None);

    assert!(is_remote_execution_unconfirmed(&error));
    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    let message = format!("{error:#}");
    assert!(message.contains("build 42"));
    assert!(message.contains("worker-a"));
    assert!(message.contains("must not be replayed"));
    assert!(
        error
            .to_string()
            .contains(&format!("rch jobs show {wrapper}"))
    );
    assert!(!message.contains("Worker reported"));
}

fn namespace_preflight_completion_reply(
    lease: &DurableJobLease,
    cancelled: bool,
) -> serde_json::Value {
    let build = lease.identity.remote_build_id.unwrap();
    let mut reply = serde_json::json!({
        "status": "completed",
        "local_wrapper_id": lease.identity.local_wrapper_id,
        "record": {
            "id": build,
            "worker_id": lease.worker_id,
            "exit_code": if cancelled { 130 } else { EXIT_BUILD_ERROR },
        },
    });
    if cancelled {
        reply["record"]["cancellation"] = serde_json::json!({
            "operation_id": format!("cancel-{build}"),
            "origin": "stuck_detector",
            "reason_code": "stuck_detector",
            "decision_path": ["abandoned_unlaunched", "completed"],
            "escalation_stage": "none",
            "escalation_count": 0,
            "remote_kill_attempted": false,
            "cleanup_ok": true,
            "history_cancelled": true,
            "final_state": "completed",
        });
    }
    reply
}

async fn namespace_preflight_reply_fixture(
    writer: &DurableLeaseWriter,
    failure: &SourceNamespacePreflightFailure,
    response: Vec<u8>,
) -> anyhow::Result<SourceNamespacePreflightCompletion> {
    let root = rch_common::testing::short_socket_dir();
    let socket = root.path().join("receipt.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut request = String::new();
        TokioBufReader::new(reader)
            .read_line(&mut request)
            .await
            .unwrap();
        assert_eq!(
            request,
            format!(
                "GET /builds/{}?local_wrapper_id={}\n",
                failure.build_id,
                urlencoding_encode(&failure.local_wrapper_id)
            )
        );
        // A bounded reader may reject an oversized response before it drains.
        let _ = writer.write_all(&response).await;
    };
    let client =
        confirm_source_namespace_preflight_release(writer, failure, true, socket.to_str().unwrap());
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .expect("bounded preflight receipt fixture must finish");
    result
}

#[tokio::test]
async fn namespace_preflight_failure_retries_only_after_confirmed_release() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let stage = SourceNamespacePreflightStage::NamespaceInitialization;
    for next_admitted in [false, true] {
        let writer =
            queued_selection_test_lease(retained.join(format!("{stage:?}-{next_admitted}.json")));
        let worker = WorkerId::new("namespace-worker");
        writer.admit(41, &worker).unwrap();
        let wrapper = writer.wrapper_id();
        let error = writer.source_namespace_preflight_failed(
            &worker,
            Some(41),
            Some(&wrapper),
            stage,
            anyhow::anyhow!("SSH command timed out after 20s")
                .context("namespace transport failed"),
        );
        assert!(is_ssh_command_timeout_error(&error));
        let failure = error
            .downcast_ref::<SourceNamespacePreflightFailure>()
            .unwrap()
            .clone();
        assert_eq!(failure.local_wrapper_id, wrapper);
        assert_eq!(failure.worker_id, worker);
        assert_eq!(failure.build_id, 41);
        assert_eq!(failure.stage, stage);
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::AllowLocalFallback
        );
        // Outer unconfirmed evidence always overrides retry eligibility.
        let unconfirmed = error.context(crate::transfer::RemoteExecutionUnconfirmed);
        assert_eq!(
            classify_remote_pipeline_failure(&unconfirmed),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        let previous = writer.snapshot();
        assert_eq!(read_retry_lease(&writer), previous);
        assert_eq!(previous.exit_code, None);
        assert_eq!(previous.phase, "source_namespace_preflight_failed");
        assert!(previous.recovery.is_none());
        assert!(!previous.terminal_acknowledged);
        let bytes = std::fs::read(&writer.path).unwrap();

        assert!(
            dispatch_retry_selection(&writer, None, async || {
                panic!("an unconfirmed daemon release must prevent reselection")
            })
            .await
            .is_err()
        );
        assert_eq!(writer.snapshot(), previous);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);

        let error = confirm_source_namespace_preflight_release(
            &writer,
            &failure,
            false,
            "/not-contacted-preflight.sock",
        )
        .await
        .unwrap_err();
        assert!(is_remote_execution_unconfirmed(&error));
        assert_eq!(writer.snapshot(), previous);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
        let reply = namespace_preflight_completion_reply(&previous, false);
        assert_eq!(
            namespace_preflight_reply_fixture(
                &writer,
                &failure,
                format!("HTTP/1.1 200 OK\r\n\r\n{reply}").into_bytes(),
            )
            .await
            .unwrap(),
            SourceNamespacePreflightCompletion::Failed
        );
        let previous = writer.snapshot();
        assert_eq!(previous.exit_code, Some(EXIT_BUILD_ERROR));
        assert_eq!(read_retry_lease(&writer), previous);

        let response = dispatch_retry_selection(&writer, Some(41), async || {
            assert_retry_pending(&writer, &previous);
            if next_admitted {
                Ok(SelectionResponse {
                    worker: Some(SelectedWorker {
                        id: WorkerId::new("next-worker"),
                        host: "not-contacted.invalid".into(),
                        user: "test".into(),
                        identity_file: "/unused/key".into(),
                        remote_base: None,
                        slots_available: 4,
                        reserved_slots: Some(2),
                        selection_us: None,
                        queue_timing_v1: None,
                        speed_score: 90.0,
                        declared_os: None,
                        project_lane: 0,
                        memory: None,
                        disk_budget: None,
                    }),
                    build_id: Some(42),
                    reason: SelectionReason::Success,
                    diagnostics: None,
                })
            } else {
                Ok(retry_unassigned_response())
            }
        })
        .await
        .unwrap()
        .unwrap();
        if next_admitted {
            assert_retry_pending(&writer, &previous);
            writer
                .admit(response.build_id.unwrap(), &response.worker.unwrap().id)
                .unwrap();
            let next = read_retry_lease(&writer);
            assert_eq!(next.identity.remote_build_id, Some(42));
            assert_eq!(next.worker_id.as_deref(), Some("next-worker"));
            assert!(next.recovery.is_none() && next.exit_code.is_none());
            assert!(!next.terminal_acknowledged);
        } else {
            assert_eq!(writer.snapshot(), previous);
            writer.acknowledge_terminal().unwrap();
            let terminal = read_retry_lease(&writer);
            assert!(terminal.terminal_acknowledged);
            assert_eq!(terminal.exit_code, Some(EXIT_BUILD_ERROR));
            assert!(terminal.recovery.is_none());
        }
    }
}

#[test]
fn namespace_preflight_failure_cannot_replace_other_admission_or_source_evidence() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for case in [
        "build",
        "worker",
        "wrapper",
        "pending",
        "source",
        "malformed-source",
        "observed",
        "terminal",
    ] {
        let writer = queued_selection_test_lease(retained.join(format!("{case}.json")));
        let worker = WorkerId::new("namespace-worker");
        writer.admit(41, &worker).unwrap();
        let wrapper = writer.wrapper_id();
        match case {
            "pending" => {
                writer.begin_retry_selection(Some(41)).unwrap();
            }
            "source" => writer
                .set_recovery(serde_json::json!({"retired": false}))
                .unwrap(),
            "malformed-source" => writer.set_recovery(serde_json::Value::Null).unwrap(),
            "observed" => writer.record_exit(EXIT_BUILD_ERROR).unwrap(),
            "terminal" => {
                writer.record_exit(EXIT_BUILD_ERROR).unwrap();
                writer.acknowledge_terminal().unwrap();
            }
            _ => {}
        }
        let expected_worker = if case == "worker" {
            WorkerId::new("another-worker")
        } else {
            worker
        };
        let before = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        let error = writer.source_namespace_preflight_failed(
            &expected_worker,
            Some(if case == "build" { 42 } else { 41 }),
            Some(if case == "wrapper" {
                "another-wrapper"
            } else {
                &wrapper
            }),
            SourceNamespacePreflightStage::NamespaceInitialization,
            anyhow::anyhow!("SSH command timed out after 20s"),
        );
        assert!(is_remote_execution_unconfirmed(&error), "{case}: {error:#}");
        assert!(!error.is::<SourceNamespacePreflightFailure>(), "{case}");
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback,
            "{case}"
        );
        assert_eq!(writer.snapshot(), before, "{case}");
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes, "{case}");
    }
}

#[test]
fn namespace_preflight_failure_keeps_unconfirmed_or_unpublished_evidence() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for publication_fails in [false, true] {
        let writer =
            queued_selection_test_lease(retained.join(format!("{publication_fails}.json")));
        let worker = WorkerId::new("namespace-worker");
        writer.admit(41, &worker).unwrap();
        let wrapper = writer.wrapper_id();
        let before = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        let target = if publication_fails {
            DurableLeaseWriter {
                path: retained.clone(),
                #[cfg(unix)]
                recovery_ownership: None,
                lease: writer.lease.clone(),
            }
        } else {
            writer.clone()
        };
        let cause = anyhow::anyhow!("SSH command timed out after 20s");
        let cause = if publication_fails {
            cause
        } else {
            cause.context(crate::transfer::RemoteExecutionUnconfirmed)
        };
        let error = target.source_namespace_preflight_failed(
            &worker,
            Some(41),
            Some(&wrapper),
            SourceNamespacePreflightStage::NamespaceInitialization,
            cause,
        );
        assert!(is_remote_execution_unconfirmed(&error));
        assert!(!error.is::<SourceNamespacePreflightFailure>());
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        assert_eq!(writer.snapshot(), before);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
    }
}

#[test]
fn namespace_preflight_restart_before_release_accepts_exact_daemon_completion() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for cancelled in [false, true] {
        let writer = queued_selection_test_lease(retained.join(format!("{cancelled}.json")));
        let worker = WorkerId::new("namespace-worker");
        writer.admit(41, &worker).unwrap();
        let wrapper = writer.wrapper_id();
        let error = writer.source_namespace_preflight_failed(
            &worker,
            Some(41),
            Some(&wrapper),
            SourceNamespacePreflightStage::NamespaceInitialization,
            anyhow::anyhow!("worker source namespace initialization refused (status Some(73))"),
        );
        assert!(error.is::<SourceNamespacePreflightFailure>());
        assert!(writer.snapshot().exit_code.is_none());
        // The phase is diagnostic, not recovery authority. The live wrapper
        // can publish either heartbeat before dying without a release receipt.
        writer
            .heartbeat(if cancelled {
                "release_unconfirmed"
            } else {
                "finalize"
            })
            .unwrap();
        let path = writer.path.clone();
        drop(writer);
        let writer = DurableLeaseWriter {
            lease: Arc::new(std::sync::Mutex::new(
                DurableLeaseWriter::read_journal(&path, &wrapper).unwrap(),
            )),
            path,
            #[cfg(unix)]
            recovery_ownership: None,
        };
        let observed = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        assert!(writer.acknowledge_terminal().is_err());
        let completed = namespace_preflight_completion_reply(&observed, cancelled);
        for invalid in ["running", "wrapper", "worker", "build"] {
            let mut reply = completed.clone();
            match invalid {
                "running" => reply["status"] = "running".into(),
                "wrapper" => reply["local_wrapper_id"] = "another-wrapper".into(),
                "worker" => reply["record"]["worker_id"] = "another-worker".into(),
                "build" => reply["record"]["id"] = 42.into(),
                _ => unreachable!(),
            }
            assert!(crate::commands::jobs::validate_completion(&observed, &reply).is_err());
            assert_eq!(writer.snapshot(), observed, "{invalid}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), bytes, "{invalid}");
        }
        let code = crate::commands::jobs::validate_completion(&observed, &completed).unwrap();
        writer
            .acknowledge_observed_completion(&observed, code)
            .unwrap();
        let terminal = read_retry_lease(&writer);
        assert!(terminal.terminal_acknowledged);
        assert_eq!(
            terminal.exit_code,
            Some(if cancelled { 130 } else { EXIT_BUILD_ERROR })
        );
        assert!(terminal.recovery.is_none());
    }
    // An older journal that already recorded a conflicting result remains
    // contradictory. No new phase or changed generic recovery rule excuses it.
    let old = queued_selection_test_lease(retained.join("old-conflict.json"));
    old.admit(41, &WorkerId::new("namespace-worker")).unwrap();
    old.record_exit(EXIT_BUILD_ERROR).unwrap();
    let observed = old.snapshot();
    let bytes = std::fs::read(&old.path).unwrap();
    let cancelled = namespace_preflight_completion_reply(&observed, true);
    let code = crate::commands::jobs::validate_completion(&observed, &cancelled).unwrap();
    assert!(
        old.acknowledge_observed_completion(&observed, code)
            .is_err()
    );
    assert_eq!(old.snapshot(), observed);
    assert_eq!(std::fs::read(&old.path).unwrap(), bytes);
}

#[test]
fn namespace_preflight_marker_preserves_source_busy_and_unconfirmed_precedence() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("lease.json"));
    let worker = WorkerId::new("namespace-worker");
    writer.admit(41, &worker).unwrap();
    let wrapper = writer.wrapper_id();
    let error = writer.source_namespace_preflight_failed(
        &worker,
        Some(41),
        Some(&wrapper),
        SourceNamespacePreflightStage::NamespaceInitialization,
        anyhow::Error::new(crate::transfer::SourceAuthorityBusy(
            "overlapping source owner did not retire within the admission wait".into(),
        ))
        .context("namespace transport failed"),
    );
    assert!(error.is::<SourceNamespacePreflightFailure>());
    assert!(crate::transfer::source_authority_busy(&error));
    let result = Err(error);
    assert!(remote_release_faults(&result, &worker).source_busy);
    // A worker that was only too slow moves the build on in the same way, but
    // the release must not say that somebody owns the source (bd-9o5uk).
    let slow = writer.source_namespace_preflight_failed(
        &worker,
        Some(41),
        Some(&wrapper),
        SourceNamespacePreflightStage::NamespaceInitialization,
        anyhow::Error::new(crate::transfer::SourceSetupTimedOut(
            "registry metadata lock remained busy".into(),
        ))
        .context("namespace transport failed"),
    );
    assert!(PlacementRefusal::from_error(&slow, true).is_some());
    for error in [&slow, result.as_ref().unwrap_err()] {
        assert_eq!(
            remote_result::RefusalSource::pipeline(error, &worker, None),
            remote_result::RefusalSource::SourceBusy,
            "{error:#}"
        );
    }
    assert!(!remote_release_faults(&Err(slow), &worker).source_busy);
    let result = result.map_err(|error| error.context(crate::transfer::RemoteExecutionUnconfirmed));
    assert!(!remote_release_faults(&result, &worker).source_busy);
    assert_eq!(
        classify_remote_pipeline_failure(result.as_ref().unwrap_err()),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    assert!(read_retry_lease(&writer).exit_code.is_none());
}

#[test]
fn namespace_topology_report_requires_exact_preflight_owner_and_preserves_uncertainty() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("topology.json"));
    let worker = WorkerId::new("incompatible-worker");
    writer.admit(41, &worker).unwrap();
    let wrapper = writer.wrapper_id();
    let mismatch = rch_common::SourceTopologyMismatch {
        topology: rch_common::SourceTopology {
            canonical_root: "/Users/dispatcher/projects".into(),
            alias_root: "/dp".into(),
        },
        detail: "canonical=/Users/dispatcher/projects alias_physical=/data/projects".into(),
    };
    let failure = transfer_orchestration::SourceTopologyIncompatible {
        worker_id: worker.clone(),
        mismatch: mismatch.clone(),
    };
    // A typed verdict without the admitted journal's preflight checkpoint may
    // not publish a durable worker exclusion through the release path.
    let result = Err(anyhow::Error::new(failure.clone()));
    assert!(source_topology_preflight_failure(result.as_ref().unwrap_err(), &worker).is_none());
    assert!(
        remote_release_faults(&result, &worker)
            .source_topology_mismatch
            .is_none()
    );
    let error = writer.source_namespace_preflight_failed(
        &worker,
        Some(41),
        Some(&wrapper),
        SourceNamespacePreflightStage::NamespaceInitialization,
        anyhow::Error::new(failure),
    );
    let result = Err(error);
    let faults = remote_release_faults(&result, &worker);
    assert!(faults.worker_fault);
    assert!(!faults.source_busy);
    assert_eq!(faults.source_topology_mismatch, Some(&mismatch));
    assert!(source_topology_preflight_failure(result.as_ref().unwrap_err(), &worker).is_some());
    assert!(
        source_topology_preflight_failure(
            result.as_ref().unwrap_err(),
            &WorkerId::new("different-worker")
        )
        .is_none()
    );
    assert!(
        remote_release_faults(&result, &WorkerId::new("different-worker"))
            .source_topology_mismatch
            .is_none()
    );
    let result = result.map_err(|error| error.context(crate::transfer::RemoteExecutionUnconfirmed));
    assert!(source_topology_preflight_failure(result.as_ref().unwrap_err(), &worker).is_none());
    assert!(
        remote_release_faults(&result, &worker)
            .source_topology_mismatch
            .is_none()
    );
    assert_eq!(
        classify_remote_pipeline_failure(result.as_ref().unwrap_err()),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    assert!(read_retry_lease(&writer).exit_code.is_none());
}

#[test]
fn topology_selection_refusal_is_typed_and_never_described_as_retryable() {
    let response = |reason| SelectionResponse {
        worker: None,
        reason,
        build_id: None,
        diagnostics: None,
    };
    let summary =
        source_topology_selection_refusal(&response(SelectionReason::SourceTopologyIncompatible))
            .unwrap();
    assert!(summary.contains("source topology incompatible"));
    assert!(summary.contains("rch workers capabilities --refresh"));
    assert!(!summary.contains("retryable"));
    assert!(
        source_topology_selection_refusal(&response(SelectionReason::AllWorkersBusy)).is_none()
    );
    assert!(
        source_topology_selection_refusal(&response(SelectionReason::SelectionError(
            "source topology incompatible".into(),
        )))
        .is_none(),
        "arbitrary error prose must not become a permanent verdict"
    );
    let wire =
        parse_selection_response(r#"{"worker":null,"reason":"source_topology_incompatible"}"#)
            .unwrap();
    assert_eq!(wire.reason, SelectionReason::SourceTopologyIncompatible);
    assert!(source_topology_selection_refusal(&wire).is_some());
}

#[test]
fn selection_topology_matches_normal_isolated_and_off_root_namespace_initialization() {
    let base = "/var/tmp/rch-test-staging";
    let controller = PathTopologyPolicy::new(
        PathBuf::from("/Users/dispatcher/projects"),
        PathBuf::from("/dp"),
    );
    for (policy, isolated, receipt) in [
        (controller.clone(), false, false),
        (controller.clone(), true, false),
        (controller.clone(), false, true),
        (controller.with_off_root(true), false, false),
    ] {
        let source = if policy.is_off_root() && !isolated && !receipt {
            policy
                .offroot_worker_canonical_root(base)
                .unwrap()
                .join("app")
        } else if isolated || receipt {
            PathBuf::from(base).join("app")
        } else {
            policy.canonical_root().join("app")
        };
        let remote =
            ssh::remote_preflight_topology_policy(&policy, isolated, receipt, base, &[source])
                .unwrap();
        assert_eq!(
            rch_common::SourceTopology::for_worker_namespace(&policy, isolated || receipt, base)
                .unwrap(),
            rch_common::SourceTopology::from_policy(&remote),
        );
    }
}

#[tokio::test]
async fn namespace_preflight_release_ack_can_report_prior_terminal_cancellation() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("lease.json"));
    let worker = WorkerId::new("namespace-worker");
    writer.admit(41, &worker).unwrap();
    let wrapper = writer.wrapper_id();
    let error = writer.source_namespace_preflight_failed(
        &worker,
        Some(41),
        Some(&wrapper),
        SourceNamespacePreflightStage::NamespaceInitialization,
        anyhow::anyhow!("SSH command timed out after 20s"),
    );
    let failure = error
        .downcast_ref::<SourceNamespacePreflightFailure>()
        .unwrap();
    let reply = namespace_preflight_completion_reply(&writer.snapshot(), true);
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("daemon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = async {
        for expected in ["POST /release-worker?", "GET /builds/41?"] {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut peer) = stream.into_split();
            let mut request = String::new();
            TokioBufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            assert!(request.starts_with(expected), "{request}");
            assert!(
                request.contains(&format!("local_wrapper_id={wrapper}")),
                "{request}"
            );
            if expected.starts_with("POST") {
                assert!(request.contains("exit_code=1"), "{request}");
                assert!(writer.snapshot().exit_code.is_none());
                // The daemon already committed cancellation130. Its duplicate
                // release ACK confirms retirement, not the newly supplied1.
                peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n{}").await.unwrap();
            } else {
                peer.write_all(format!("HTTP/1.1 200 OK\r\n\r\n{reply}").as_bytes())
                    .await
                    .unwrap();
            }
        }
    };
    let client = async {
        release_worker_with_fault(
            socket.to_str().unwrap(),
            &worker,
            1,
            Some(41),
            Some(EXIT_BUILD_ERROR),
            None,
            None,
            None,
            Some(&wrapper),
            daemon_ipc::ReleaseFaults::default(),
        )
        .await
        .unwrap();
        confirm_source_namespace_preflight_release(&writer, failure, true, socket.to_str().unwrap())
            .await
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert_eq!(
        result.unwrap(),
        SourceNamespacePreflightCompletion::Cancelled
    );
    let terminal = read_retry_lease(&writer);
    assert!(terminal.terminal_acknowledged && terminal.recovery.is_none());
    assert_eq!(terminal.exit_code, Some(130));
    assert_eq!(
        terminal.state,
        rch_common::job_identity::JobLifecycleState::Finished
    );
    assert!(
        dispatch_retry_selection(&writer, Some(41), async || {
            panic!("confirmed cancellation must not select another worker")
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn namespace_preflight_receipts_fail_closed_without_recording_an_outcome() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    let writer = queued_selection_test_lease(retained.join("lease.json"));
    let worker = WorkerId::new("namespace-worker");
    writer.admit(41, &worker).unwrap();
    let wrapper = writer.wrapper_id();
    let error = writer.source_namespace_preflight_failed(
        &worker,
        Some(41),
        Some(&wrapper),
        SourceNamespacePreflightStage::NamespaceInitialization,
        anyhow::anyhow!("SSH command timed out after 20s"),
    );
    let failure = error
        .downcast_ref::<SourceNamespacePreflightFailure>()
        .unwrap();
    let before = writer.snapshot();
    let bytes = std::fs::read(&writer.path).unwrap();
    for invalid in [
        "active",
        "wrapper",
        "worker",
        "build",
        "success",
        "no-cancellation",
        "incomplete-cancellation",
        "cleanup",
        "history",
        "operation",
        "state",
        "conflicting-failure",
        "http-error",
        "malformed",
        "oversized",
    ] {
        let mut reply = namespace_preflight_completion_reply(&before, true);
        match invalid {
            "active" => reply["status"] = "active".into(),
            "wrapper" => reply["local_wrapper_id"] = "another-wrapper".into(),
            "worker" => reply["record"]["worker_id"] = "another-worker".into(),
            "build" => reply["record"]["id"] = 42.into(),
            "success" => reply["record"]["exit_code"] = 0.into(),
            "no-cancellation" => reply["record"]["cancellation"] = serde_json::Value::Null,
            "incomplete-cancellation" => {
                reply["record"]["cancellation"] = serde_json::json!({"final_state":"completed"})
            }
            "cleanup" => reply["record"]["cancellation"]["cleanup_ok"] = false.into(),
            "history" => reply["record"]["cancellation"]["history_cancelled"] = false.into(),
            "operation" => reply["record"]["cancellation"]["operation_id"] = "cancel-42".into(),
            "state" => reply["record"]["cancellation"]["final_state"] = "failed".into(),
            "conflicting-failure" => reply["record"]["exit_code"] = EXIT_BUILD_ERROR.into(),
            _ => {}
        }
        let response = match invalid {
            "http-error" => format!("HTTP/1.1 503 Unavailable\r\n\r\n{reply}"),
            "malformed" => "HTTP/1.1 200 OK\r\n\r\n{".to_string(),
            "oversized" => format!("HTTP/1.1 200 OK\r\n\r\n{}", " ".repeat(70 * 1024)),
            _ => format!("HTTP/1.1 200 OK\r\n\r\n{reply}"),
        };
        let error = namespace_preflight_reply_fixture(&writer, failure, response.into_bytes())
            .await
            .unwrap_err();
        assert!(
            is_remote_execution_unconfirmed(&error),
            "{invalid}: {error:#}"
        );
        assert_eq!(writer.snapshot(), before, "{invalid}");
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes, "{invalid}");
    }
    let sockets = rch_common::testing::short_socket_dir();
    let error = confirm_source_namespace_preflight_release(
        &writer,
        failure,
        true,
        sockets.path().join("missing.sock").to_str().unwrap(),
    )
    .await
    .unwrap_err();
    assert!(is_remote_execution_unconfirmed(&error));
    assert_eq!(writer.snapshot(), before);
    assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
}

#[test]
fn namespace_preflight_checkpoint_and_concurrent_completion_preserve_terminal_truth() {
    let _guard = test_guard!();
    let retained = tempfile::tempdir().unwrap().keep();
    for completion_first in [false, true] {
        let writer = queued_selection_test_lease(retained.join(format!("{completion_first}.json")));
        let worker = WorkerId::new("namespace-worker");
        writer.admit(41, &worker).unwrap();
        let wrapper = writer.wrapper_id();
        // A completion observer starts its daemon query before the failure
        // checkpoint, then returns on either side of that durable publication.
        let observed = writer.snapshot();
        let start = std::sync::Barrier::new(2);
        let first_published = std::sync::Barrier::new(2);
        let (error, completion) = std::thread::scope(|scope| {
            let checkpoint = scope.spawn(|| {
                start.wait();
                if completion_first {
                    first_published.wait();
                }
                let error = writer.source_namespace_preflight_failed(
                    &worker,
                    Some(41),
                    Some(&wrapper),
                    SourceNamespacePreflightStage::NamespaceInitialization,
                    anyhow::anyhow!("SSH command timed out after 20s"),
                );
                if !completion_first {
                    first_published.wait();
                }
                error
            });
            let completion = scope.spawn(|| {
                start.wait();
                if !completion_first {
                    first_published.wait();
                }
                let result = writer.acknowledge_observed_completion(&observed, 130);
                if completion_first {
                    first_published.wait();
                }
                result
            });
            (checkpoint.join().unwrap(), completion.join().unwrap())
        });
        completion.unwrap();
        let terminal = read_retry_lease(&writer);
        assert_eq!(writer.snapshot(), terminal);
        assert!(terminal.terminal_acknowledged && terminal.recovery.is_none());
        assert_eq!(terminal.exit_code, Some(130));
        if completion_first {
            assert!(is_remote_execution_unconfirmed(&error));
            assert!(!error.is::<SourceNamespacePreflightFailure>());
        } else {
            let failure = error
                .downcast_ref::<SourceNamespacePreflightFailure>()
                .unwrap();
            let bytes = std::fs::read(&writer.path).unwrap();
            assert!(
                writer
                    .record_source_namespace_preflight_completion(
                        failure,
                        SourceNamespacePreflightCompletion::Failed,
                    )
                    .is_err()
            );
            writer
                .record_source_namespace_preflight_completion(
                    failure,
                    SourceNamespacePreflightCompletion::Cancelled,
                )
                .unwrap();
            assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);
        }
    }
}

#[test]
fn test_unconfirmed_remote_execution_retains_ownership_and_never_falls_back() {
    let _guard = test_guard!();
    for error in [
        anyhow::Error::new(crate::transfer::RemoteExecutionUnconfirmed),
        anyhow::anyhow!("source authority holder exited")
            .context(crate::transfer::RemoteExecutionUnconfirmed)
            .context("remote pipeline failed"),
        anyhow::anyhow!("missing durable completion receipt")
            .context(crate::transfer::RemoteExecutionUnconfirmed),
        anyhow::Error::new(TransferError::TransferSkipped {
            reason: "transfer budget".to_owned(),
        })
        .context(crate::transfer::RemoteExecutionUnconfirmed),
    ] {
        assert!(is_remote_execution_unconfirmed(&error));
        assert!(is_remote_process_observation_failure(&error));
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        let summary = remote_pipeline_failure_summary(&WorkerId::new("worker-a"), &error);
        assert!(summary.contains("ownership retained for recovery"));
        assert!(!summary.contains("SSH command timed out"));
    }
    let setup = anyhow::Error::new(crate::transfer::RemoteProcessSetupUnavailable)
        .context("verified pre-workload refusal");
    assert!(!is_remote_execution_unconfirmed(&setup));
    assert_eq!(
        classify_remote_pipeline_failure(&setup),
        RemotePipelineFailurePolicy::AllowLocalFallback,
        "verified setup refusal can release ownership and run locally"
    );
}

#[test]
fn process_setup_refusal_changes_health_without_changing_release_or_replay_proof() {
    let _guard = test_guard!();
    for error in [
        anyhow::Error::new(crate::transfer::RemoteProcessSetupUnavailable),
        anyhow::Error::new(crate::transfer::RemoteProcessSetupUnavailable)
            .context("verified pre-workload refusal")
            .context("remote pipeline failed"),
    ] {
        assert!(is_remote_process_observation_failure(&error));
        assert!(!is_remote_execution_unconfirmed(&error));
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::AllowLocalFallback,
            "a health report must not retain a proven unstarted workload"
        );
    }

    for error in [
        anyhow::anyhow!("RCH_WORKER_POLICY_REFUSED:scope_cleanup_prerequisites"),
        anyhow::anyhow!("attempt_IDENTITY_UNAVAILABLE"),
        anyhow::anyhow!(crate::transfer::RemoteProcessSetupUnavailable.to_string()),
        anyhow::anyhow!("Command timed out after 10s"),
    ] {
        assert!(
            !is_remote_process_observation_failure(&error),
            "text alone must not authenticate a worker lifecycle failure: {error}"
        );
    }

    let unconfirmed = anyhow::Error::new(crate::transfer::RemoteProcessSetupUnavailable)
        .context(crate::transfer::RemoteExecutionUnconfirmed);
    assert!(is_remote_process_observation_failure(&unconfirmed));
    assert!(is_remote_execution_unconfirmed(&unconfirmed));
    assert_eq!(
        classify_remote_pipeline_failure(&unconfirmed),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback,
        "ownership uncertainty always overrides a setup refusal"
    );
}

#[test]
fn test_source_sync_stall_is_not_misclassified_as_ssh_timeout() {
    // Issue #59: the stall must route into the worker-failover retry arm, so
    // it must never match the E104 fail-closed classifier, and the typed
    // error must stay downcastable through added context.
    let _guard = test_guard!();
    let error: anyhow::Error = crate::transfer::SourceSyncStalled {
        worker_id: "hz4".to_string(),
        phase: "source_sync",
        silence: std::time::Duration::from_secs(120),
        detail: "sync_to_remote_streaming: no rsync output for 120s (wall-clock cap 3600s)"
            .to_string(),
    }
    .into();
    let error = error.context("remote execution failed");

    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::AllowLocalFallback,
        "a sync stall fails over to another worker; it must not fail closed"
    );
    let stall = crate::transfer::find_source_sync_stall(&error)
        .expect("typed stall must survive context wrapping for the failover downcast");
    assert_eq!(stall.worker_id, "hz4");
    assert_eq!(stall.phase, "source_sync");
    assert_eq!(stall.silence.as_secs(), 120);
}

#[test]
fn test_sync_progress_line_marks_heartbeat_progress() {
    // Issue #59: every rsync output segment observed during source sync must
    // bump the build-heartbeat forward-progress counter (with or without the
    // rich progress UI attached), so the daemon sees a live `sync_up` phase.
    let _guard = test_guard!();
    // Fully qualified: this test module imports tokio's Mutex, but the
    // heartbeat snapshot lives behind std::sync::Mutex.
    let state = std::sync::Arc::new(std::sync::Mutex::new(
        super::progress_reporting::BuildHeartbeatSnapshot::new(),
    ));
    let before = state.lock().unwrap().progress_counter();

    super::transfer_orchestration::sync_progress_line(None, Some(&state), "  1,234,567  42%");
    super::transfer_orchestration::sync_progress_line(None, Some(&state), "  2,345,678  71%");

    let after = state.lock().unwrap().progress_counter();
    assert_eq!(
        after,
        before + 2,
        "each sync output segment must count as heartbeat forward progress"
    );

    // No heartbeat state attached: must be a no-op, not a panic.
    super::transfer_orchestration::sync_progress_line(None, None, "stats line");
}

#[test]
fn test_is_toolchain_failure_basic() {
    let _guard = test_guard!();
    // Should detect toolchain issues
    assert!(is_toolchain_failure(
        "error: toolchain 'nightly-2025-01-01' is not installed",
        1
    ));
    assert!(is_toolchain_failure("rustup: command not found", 127));
    assert!(is_toolchain_failure(
        "error: no default toolchain configured",
        1
    ));
    assert!(is_toolchain_failure(
        "error: toolchain 'nightly-2025-01-01' does not have the binary `cargo`",
        1
    ));

    // Should not flag normal failures
    assert!(!is_toolchain_failure(
        "error[E0425]: cannot find value `x`",
        1
    ));
    assert!(!is_toolchain_failure(
        "test result: FAILED. 1 passed; 2 failed",
        101
    ));

    // Success should never be a toolchain failure
    assert!(!is_toolchain_failure("anything", 0));
}

#[test]
fn test_is_toolchain_failure_ignores_rustup_toolchain_paths_in_normal_failures() {
    let _guard = test_guard!();
    let stderr = r#"error: could not compile `serde` (lib)
Caused by:
  process didn't exit successfully: `/home/ubuntu/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc --crate-name serde ...` (signal: 9, SIGKILL: kill)
"#;

    assert!(
        !is_toolchain_failure(stderr, 137),
        "SIGKILL/OOM stderr mentioning .rustup/toolchains paths must not trigger local fallback"
    );

    let compile_error = r#"error[E0425]: cannot find value `x` in this scope
note: the compiler executable is /home/ubuntu/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc
"#;

    assert!(
        !is_toolchain_failure(compile_error, EXIT_BUILD_ERROR),
        "ordinary compile errors mentioning the rustc toolchain path must not trigger local fallback"
    );
}

#[test]
fn test_detect_worker_system_dependency_failure_from_pkg_config_output() {
    let _guard = test_guard!();
    let stderr = r#"thread 'main' panicked at build.rs:42:14:
called `Result::unwrap()` on an `Err` value:
pkg-config exited with status code 1
> PKG_CONFIG_ALLOW_SYSTEM_LIBS=1 pkg-config --libs --cflags x11 'x11 >= 1.4.99.1'

The system library `x11` required by crate `x11` was not found.
The file `x11.pc` needs to be installed and the PKG_CONFIG_PATH environment variable must contain its parent directory.
"#;

    let failure = detect_worker_system_dependency_failure(stderr, EXIT_BUILD_ERROR)
        .expect("pkg-config/system dependency failure should be detected");

    assert_eq!(failure.system_library.as_deref(), Some("x11"));
    assert_eq!(failure.crate_name.as_deref(), Some("x11"));
    assert_eq!(failure.pkg_config_file.as_deref(), Some("x11.pc"));
    assert_eq!(failure.summary(), "missing worker system package x11.pc");
    assert!(failure.remediation().contains("x11.pc"));
}

#[test]
fn remote_disk_exhaustion_requires_a_failed_execution_and_covers_quota_errors() {
    for stderr in [
        "error: failed to write: No space left on device (os error 28)",
        "ld: output failed: ENOSPC",
        "rustup: Disk quota exceeded",
        "error[E0308]: mismatched types\nerror: write failed: no space left on device",
    ] {
        assert!(remote_failure_is_disk_full(stderr, 101), "{stderr}");
        assert!(remote_failure_is_worker_fault(stderr, 101), "{stderr}");
        assert!(!remote_failure_is_disk_full(stderr, 0), "{stderr}");
    }
    for stderr in [
        "error[E0308]: mismatched types",
        "test result: FAILED. 3 passed; 1 failed",
        "error: Permission denied (os error 13)",
        "",
    ] {
        assert!(!remote_failure_is_disk_full(stderr, 101), "{stderr}");
    }
}

#[test]
fn source_upload_disk_release_requires_the_selected_worker_and_confirmed_ownership() {
    let worker = WorkerId::new("upload-worker");
    let error = anyhow::anyhow!("source receiver failed")
        .context(crate::transfer::RemoteUploadDiskFull {
            worker_id: worker.to_string(),
            roots: vec!["/source-volume/project".into()],
        })
        .context("source preparation failed before remote command execution");
    let result = Err(error);
    let faults = remote_release_faults(&result, &worker);
    assert!(faults.worker_fault && faults.worker_disk_full && !faults.live_checkout_refused);
    assert_eq!(faults.worker_disk_roots, ["/source-volume/project"]);
    assert_eq!(
        remote_release_faults(&result, &WorkerId::new("other-worker")),
        daemon_ipc::ReleaseFaults::default()
    );
    let result = result.map_err(|error| error.context(crate::transfer::RemoteExecutionUnconfirmed));
    assert_eq!(
        classify_remote_pipeline_failure(result.as_ref().unwrap_err()),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    assert_eq!(
        remote_release_faults(&result, &worker),
        daemon_ipc::ReleaseFaults::default()
    );
    assert!(is_remote_execution_unconfirmed(
        result.as_ref().unwrap_err()
    ));
}

#[test]
fn source_upload_disk_release_never_infers_worker_pressure_from_untyped_transfer_errors() {
    let worker = WorkerId::new("upload-worker");
    let result = Err(TransferError::SyncFailed {
        reason: "rsync artifact retrieval failed".into(),
        exit_code: Some(23),
        stderr: "rsync: [receiver] write failed on target/app: No space left on device (28)".into(),
    }
    .into());
    assert_eq!(
        remote_release_faults(&result, &worker),
        daemon_ipc::ReleaseFaults::default()
    );
    // Existing remote-command evidence still follows its actual exit status.
    for exit_code in [0, 101] {
        let result = Ok(remote_result::RemoteExecutionResult {
            supervisor_wait: None,
            worker_timing: None,
            deadline_triggered: false,
            exit_code,
            collection_failure: None,
            stderr: "No space left on device".into(),
            duration_ms: 10,
            timing: Default::default(),
            transfer: Default::default(),
            result_dirs: Vec::new(),
            disk_roots: vec!["/build-volume/target".into()],
            disk_peak_output_bytes: None,
            disk_raised_growth_bytes: None,
            disk_observation: None,
            largest_process_bytes: None,
            build_memory_bytes: None,
            cargo_stdout: None,
            source_sync: None,
        });
        let faults = remote_release_faults(&result, &worker);
        assert_eq!(faults.worker_fault, exit_code != 0);
        assert_eq!(faults.worker_disk_full, exit_code != 0);
        assert_eq!(faults.worker_disk_roots, ["/build-volume/target"]);
    }
}

/// Real rsync, local endpoints. Only the subsequent supervisor response is
/// injected. A live race between dispatchers is a separate experiment.
#[tokio::test]
async fn upload_evidence_survives_late_refusal_and_same_worker_readmission() {
    use crate::transfer::upload_evidence;
    use rch_common::rsync_flavor::{ResolvedRsync, RsyncFlavor, RsyncSource};
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    let dir = tempfile::tempdir().unwrap();
    let adapter = dir.path().join("local-peer");
    // Keep the pipeline's two path operands, replacing SSH with a local
    // receiver. Neither the payload nor either counter is synthesized.
    std::fs::write(
        &adapter,
        r#"#!/bin/sh
while [ "$#" -gt 2 ]; do shift; done
exec rsync -a --checksum --stats -- "$1" "${2#*:}"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker = make_test_worker_config("upload-test");
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let logs = tracing_subscriber::fmt()
        .json()
        .with_env_filter("rch::source_upload=debug")
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _logs = tracing::subscriber::set_default(logs);
    mock::set_thread_mock_override(Some(false));
    let mut pipelines = Vec::new();
    for root in 0..2 {
        let source = dir.path().join(format!("source-{root}"));
        let dest = dir.path().join(format!("destination-{root}"));
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(source.join("payload"), vec![root as u8; 1024]).unwrap();
        let mut pipeline = TransferPipeline::new(
            source,
            "upload-test".into(),
            "abcdef".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(dest.display().to_string())
        .with_rsync(ResolvedRsync {
            path: adapter.clone(),
            flavor: RsyncFlavor::Rsync {
                major: 3,
                minor: 2,
                patch: 7,
            },
            version_line: String::new(),
            source: RsyncSource::Config,
            shadowed: None,
        });
        pipeline.upload_root_index = Some(root);
        pipelines.push(pipeline);
    }

    let mut expected = Vec::new();
    for (index, reason) in ["admission", "cold_required", "admission"]
        .into_iter()
        .enumerate()
    {
        let build = u64::MAX - index as u64;
        let operation = async {
            assert!(upload_evidence::plan(2));
            let (a, b) = tokio::join!(
                pipelines[0].sync_to_remote(&worker),
                pipelines[1].sync_to_remote_streaming(&worker, |_| {}),
            );
            let (a, b) = (a.unwrap(), b.unwrap());
            assert!(a.bytes_transferred > 0 && b.bytes_transferred > 0);
            assert_eq!(
                a.files_transferred + b.files_transferred,
                if index == 0 { 2 } else { 0 }
            );
            expected.push(a.bytes_transferred + b.bytes_transferred);
            upload_evidence::synced(2);
            let disk = crate::transfer::RemoteBuildDiskBudgetExceeded {
                worker_id: worker.id.to_string(),
                roots: vec![],
                reason: reason.into(),
                started: false,
                free_bytes: 10,
                growth_bytes: 0,
                max_growth_bytes: 20,
                min_free_bytes: 1,
                peak_output_bytes: None,
                required_growth_bytes: None,
                detail: "private diagnostic".to_owned(),
                exit_code: Some(120),
            };
            Err(anyhow::Error::new(disk))
        };
        let (result, trace) =
            upload_evidence::observe("wrapper", index + 1, worker.id.as_str(), build, operation)
                .await;
        let refusal = ResourceRefusal::observed(result.as_ref().unwrap_err(), &worker.id);
        assert_eq!(refusal.unwrap().error_code(), Some("RCH-E330"));
        assert!(remote_release_transfer(&result).is_none());
        trace.unwrap().finish(upload_outcome(&result, refusal));
    }
    mock::set_thread_mock_override(None);
    for root in 0..2 {
        let file = dir.path().join(format!("destination-{root}/payload"));
        assert_eq!(std::fs::read(file).unwrap(), vec![root as u8; 1024]);
    }
    let text = std::fs::read_to_string(log.path()).unwrap();
    assert!(!text.contains("private diagnostic") && !text.contains("source-0"));
    let events: Vec<_> = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["fields"].clone())
        .collect();
    assert_eq!(events.len(), 12, "{text}");
    for (index, rows) in events.as_chunks::<4>().0.iter().enumerate() {
        for row in rows {
            assert_eq!(row["local_wrapper_id"], "wrapper");
            assert_eq!(row["worker_id"], "upload-test");
            assert_eq!(row["pipeline_attempt"], index + 1);
            assert_eq!(row["build_id"], (u64::MAX - index as u64).to_string());
        }
        assert_eq!(rows[0]["event"], "start");
        assert_ne!(rows[1]["root"], rows[2]["root"]);
        assert_eq!(rows[3]["event"], "end");
        assert_eq!(rows[3]["rsync_status"], "exact");
        assert_eq!(rows[3]["rsync_protocol"], expected[index]);
        assert_eq!(
            rows[3]["outcome"],
            if index == 1 {
                "cold_required"
            } else {
                "disk_admission_refused"
            }
        );
    }
}

/// bd-50j5k: both remote release paths sent no transfer counts, so rchd's
/// rch_transfer_bytes_total and rch_transfer_files_total stayed 0. A completed
/// run's source upload, artifact download and result-directory download now
/// reach the release request; a failed run still reports none.
#[tokio::test]
async fn completed_remote_run_release_carries_its_transfer_counts() {
    let _guard = test_guard!();
    let upload = SyncResult {
        bytes_transferred: 5_242_880,
        files_transferred: 120,
        duration_ms: 900,
    };
    let artifacts = SyncResult {
        bytes_transferred: 2_000_000,
        files_transferred: 2,
        duration_ms: 300,
    };
    let result_dir = remote_result::ExecResultDirStat {
        path: "results".into(),
        remote_source: "/remote/app/results".into(),
        local_destination: "/local/app/results".into(),
        files: 1,
        bytes: 97_152,
        status: "ok".into(),
    };
    let completed = Ok(remote_result::RemoteExecutionResult {
        supervisor_wait: None,
        worker_timing: None,
        deadline_triggered: false,
        exit_code: 0,
        collection_failure: None,
        stderr: String::new(),
        duration_ms: 10,
        timing: Default::default(),
        transfer: remote_result::transfer_counts(&upload, Some(&artifacts), &[result_dir]),
        result_dirs: Vec::new(),
        disk_roots: Vec::new(),
        disk_peak_output_bytes: None,
        disk_raised_growth_bytes: None,
        disk_observation: None,
        largest_process_bytes: None,
        build_memory_bytes: None,
        cargo_stdout: None,
        source_sync: None,
    });
    let failed = Err(anyhow::anyhow!("SSH command timed out after 20s"));
    let worker = WorkerId::new("transfer-worker");
    for (result, reported) in [(&completed, true), (&failed, false)] {
        let root = rch_common::testing::short_socket_dir();
        let socket = root.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            TokioBufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            writer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            request
        };
        let client = release_worker_with_fault(
            socket.to_str().unwrap(),
            &worker,
            2,
            Some(42),
            Some(0),
            None,
            remote_release_transfer(result),
            None,
            Some("transfer-owner"),
            daemon_ipc::ReleaseFaults::default(),
        );
        let (released, request) = timeout(Duration::from_secs(5), async {
            tokio::join!(client, server)
        })
        .await
        .expect("release fixture must terminate");
        released.unwrap();
        // Upload: 5 MiB in 120 files. Download: 2 artifacts and 1 result
        // file, 2 MiB in all. Older daemons read only the 7 MiB total.
        let counts = "&bytes_transferred=7340032&upload_bytes=5242880&upload_files=120\
                      &download_bytes=2097152&download_files=3";
        assert_eq!(request.contains(counts), reported, "{request}");
        if !reported {
            for key in ["bytes_transferred=", "upload_", "download_"] {
                assert!(!request.contains(key), "{request}");
            }
        }
    }
}

#[test]
fn live_checkout_refusal_reaches_the_release_only_from_the_source_sync() {
    // bd-fbtws: the receiver guard's refusal, as rsync reports it.
    let worker = WorkerId::new("dual-role");
    let refusal = "RCH_SYNC_LIVE_CHECKOUT_REFUSED: /data/projects/app (live checkout); use an isolated source mirror\n\
                   rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n\
                   rsync error: unexplained error (code 73) at io.c(232) [sender=3.4.1]\n";
    assert!(
        !rch_common::ssh_utils::is_retryable_transport_error_text(refusal),
        "a deterministic refusal must not be retried as a transport drop"
    );
    let sync_failed = |stderr: &str| -> anyhow::Error {
        TransferError::SyncFailed {
            reason: "rsync failed".into(),
            exit_code: Some(73),
            stderr: stderr.into(),
        }
        .into()
    };
    let result = Err(sync_failed(refusal).context("source sync failed"));
    let faults = remote_release_faults(&result, &worker);
    assert!(faults.live_checkout_refused);
    assert!(!faults.worker_fault && !faults.worker_disk_full);
    // Ownership loss after the refusal still releases nothing.
    let unconfirmed =
        result.map_err(|error| error.context(crate::transfer::RemoteExecutionUnconfirmed));
    assert!(!remote_release_faults(&unconfirmed, &worker).live_checkout_refused);
    // The marker inside a sentence, or in a build's own output, is not a refusal.
    let quoted = Err(sync_failed(
        "error: saw RCH_SYNC_LIVE_CHECKOUT_REFUSED: in a log\n",
    ));
    assert!(!remote_release_faults(&quoted, &worker).live_checkout_refused);
    let build = Ok(remote_result::RemoteExecutionResult {
        supervisor_wait: None,
        worker_timing: None,
        deadline_triggered: false,
        exit_code: 101,
        collection_failure: None,
        stderr: refusal.into(),
        duration_ms: 10,
        timing: Default::default(),
        transfer: Default::default(),
        result_dirs: Vec::new(),
        disk_roots: Vec::new(),
        disk_peak_output_bytes: None,
        disk_raised_growth_bytes: None,
        disk_observation: None,
        largest_process_bytes: None,
        build_memory_bytes: None,
        cargo_stdout: None,
        source_sync: None,
    });
    assert!(!remote_release_faults(&build, &worker).live_checkout_refused);

    // The pre-sync destination safety check refuses before rsync runs: the
    // same marker must reach the release through any context layers.
    let checked = |stderr: &str| -> anyhow::Result<remote_result::RemoteExecutionResult> {
        Err(crate::transfer::destination_check_refusal(
            format!(
                "source destination safety check refused on dual-role (status Some(73)): {stderr}"
            ),
            stderr,
        )
        .context("remote execution failed"))
    };
    assert!(remote_release_faults(&checked(refusal), &worker).live_checkout_refused);
    assert!(
        !remote_release_faults(
            &checked("error: saw RCH_SYNC_LIVE_CHECKOUT_REFUSED: in a log"),
            &worker
        )
        .live_checkout_refused
    );
    assert!(!remote_release_faults(&checked("Permission denied"), &worker).live_checkout_refused);
}

#[test]
fn clean_overlay_disk_budget_diagnostic_survives_saturated_ui_and_unconfirmed_completion() {
    use super::transfer_orchestration::{
        CompileUiState, capture_disk_budget_diagnostic,
        ensure_remote_process_setup_after_completion,
    };

    let budget = rch_common::BuildDiskBudget {
        max_growth_bytes: 10 * rch_common::BuildDiskBudget::GIB,
        uncapped_growth_bytes: None,
        growth_limit_bytes: None,
        min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
        warm_policy: None,
    };
    let pipeline = TransferPipeline::new(
        PathBuf::from("/tmp/disk-diagnostic-capture"),
        "disk-diagnostic-capture".into(),
        "abc123".into(),
        TransferConfig::default(),
    )
    .with_disk_budget(Some(budget));
    let setup_marker = pipeline.remote_process_setup_marker();
    let deadline = setup_marker.strip_suffix("_IDENTITY_UNAVAILABLE").unwrap();
    let failure = serde_json::json!({
        "reason": "monitor_unavailable", "free_bytes": 0, "growth_bytes": 0,
        "max_growth_bytes": budget.max_growth_bytes, "min_free_bytes": budget.min_free_bytes,
        "started": true, "detail": "output scan deadline", "peak_output_bytes": 423_714_816,
    });
    let line = format!("{deadline}_DISK_BUDGET:{failure}\n");
    let usage = serde_json::json!({
        "max_growth_bytes": budget.max_growth_bytes, "min_free_bytes": budget.min_free_bytes,
        "peak_output_bytes": 423_714_816, "peak_growth_bytes": 280_694_784,
        "complete": false, "exit_code": null,
    });
    let usage_line = format!("{deadline}_DISK_USAGE:{usage}\n");

    let mut state = CompileUiState::new(Some(CompilationProgress::new(
        rch_common::ui::OutputContext::Machine,
        "worker-diagnostic",
        true,
    )));
    state.output = "x".repeat(256 * 1024);
    let mut captured = String::new();
    let mut emitted = String::new();
    // Exercise the production cap first: ordinary output is retained for
    // analysis but cannot grow the already full progress preview.
    state.capture_stderr("ordinary overflow\n", &mut captured, false, |line| {
        emitted.push_str(line);
    });
    assert!(state.output_truncated);
    assert_eq!(state.output.len(), 256 * 1024);
    assert!(emitted.is_empty());

    let observed =
        capture_disk_budget_diagnostic(&pipeline, &line, &mut state, &mut captured, |line| {
            emitted.push_str(line)
        })
        .expect("the exact attempt-bound failure must reach the uncapped diagnostic sink");
    assert!(observed.started);
    assert_eq!(observed.reason, "monitor_unavailable");
    assert_eq!(observed.detail, "output scan deadline");
    assert_eq!(observed.peak_output_bytes, Some(423_714_816));
    assert_eq!(emitted, line);
    assert_eq!(captured, format!("ordinary overflow\n{line}"));
    assert_eq!(state.output.len(), 256 * 1024);
    assert!(state.output_truncated);

    assert!(pipeline.parse_disk_usage_marker(&usage_line).is_none());
    assert!(pipeline.parse_disk_usage_exit_code(&usage_line).is_none());
    for ordinary in [&usage_line[..], "RCH_SCOPED_COMPLETION_UNCONFIRMED\n"] {
        state.capture_stderr(ordinary, &mut captured, false, |line| {
            emitted.push_str(line);
        });
    }
    let result = rch_common::CommandResult {
        exit_code: 255,
        stdout: String::new(),
        stderr: captured.clone(),
        duration_ms: 0,
    };
    let error =
        ensure_remote_process_setup_after_completion(&pipeline, &result, None, false).unwrap_err();
    assert!(is_remote_execution_unconfirmed(&error));
    assert!(format!("{error:#}").contains("SSH execution exit 255"));
    assert!(
        error
            .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
            .is_none(),
        "diagnostic retention must not turn unknown containment into a confirmed disk result"
    );
    assert_eq!(remote_failure_exit_code(&error), EXIT_BUILD_ERROR);
    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    assert!(
        remote_pipeline_failure_summary(&WorkerId::new("worker-diagnostic"), &error)
            .contains("ownership retained for recovery")
    );
    assert!(captured.contains(&line));
    assert_eq!(emitted, line);

    let other = TransferPipeline::new(
        PathBuf::from("/tmp/disk-diagnostic-capture"),
        "disk-diagnostic-capture".into(),
        "abc123".into(),
        TransferConfig::default(),
    )
    .with_disk_budget(Some(budget));
    let retained_before = captured.clone();
    assert!(
        capture_disk_budget_diagnostic(&other, &line, &mut state, &mut captured, |line| emitted
            .push_str(line),)
        .is_none(),
        "another attempt's nonce cannot become trusted disk-failure evidence"
    );
    assert_eq!(captured, retained_before);
    assert_eq!(emitted, line);
}

#[test]
fn disk_budget_failures_preserve_owner_peak_and_never_replay_started_work() {
    let worker = WorkerId::new("hz3");
    for started in [false, true] {
        for reason in ["admission", "growth", "free_floor", "monitor_unavailable"] {
            let failure = crate::transfer::RemoteBuildDiskBudgetExceeded {
                worker_id: worker.as_str().into(),
                roots: vec!["/build-volume/target".into()],
                reason: reason.into(),
                started,
                free_bytes: 12 * rch_common::BuildDiskBudget::GIB,
                growth_bytes: if started {
                    21 * rch_common::BuildDiskBudget::GIB
                } else {
                    0
                },
                max_growth_bytes: 20 * rch_common::BuildDiskBudget::GIB,
                min_free_bytes: 13 * rch_common::BuildDiskBudget::GIB,
                peak_output_bytes: Some(101 * rch_common::BuildDiskBudget::GIB),
                required_growth_bytes: None,
                detail: "guard stopped before ENOSPC".into(),
                exit_code: None,
            };
            let error = anyhow::Error::new(failure.clone());
            assert_eq!(
                classify_remote_pipeline_failure(&error),
                if started {
                    RemotePipelineFailurePolicy::FailClosedNoLocalFallback
                } else {
                    RemotePipelineFailurePolicy::AllowLocalFallback
                }
            );
            assert_eq!(
                remote_failure_exit_code(&error),
                if started { 137 } else { 120 }
            );
            assert!(remote_pipeline_failure_summary(&worker, &error).contains("RCH-E330"));
            assert_eq!(
                ResourceRefusal::observed(&error, &worker),
                (!started).then_some(ResourceRefusal::Disk)
            );
            assert_eq!(
                ResourceRefusal::observed(&error, &WorkerId::new("foreign")),
                None
            );
            let result = Err(error);
            let faults = remote_release_faults(&result, &worker);
            assert_eq!(faults.prelaunch_refused, !started);
            assert!(faults.worker_fault);
            assert_eq!(faults.worker_disk_full, reason == "free_floor");
            assert_eq!(
                faults.disk_peak_output_bytes,
                failure.peak_output_bytes.filter(|_| started)
            );
            assert_eq!(
                faults.disk_peak_growth_bytes,
                started.then_some(failure.growth_bytes),
                "a retained 80 GiB pool must not replace this job's 21 GiB allocation"
            );
            assert_eq!(faults.disk_growth_stopped, reason == "growth");
            assert!(faults.disk_observation.is_none());
            assert_eq!(
                remote_release_faults(&result, &WorkerId::new("other-worker")),
                daemon_ipc::ReleaseFaults::default()
            );
            let legacy = Err(anyhow::Error::new(
                crate::transfer::RemoteBuildDiskBudgetExceeded {
                    peak_output_bytes: None,
                    ..failure.clone()
                },
            ));
            let legacy_faults = remote_release_faults(&legacy, &worker);
            assert!(legacy_faults.disk_peak_output_bytes.is_none());
            assert!(legacy_faults.disk_peak_growth_bytes.is_none());

            let error =
                anyhow::Error::new(failure).context(crate::transfer::RemoteExecutionUnconfirmed);
            assert_eq!(
                reported_refusal_phase(&error, worker.as_str()),
                (!started).then_some("disk_admission_refused")
            );
            assert_eq!(reported_refusal_phase(&error, "foreign"), None);
            assert_eq!(remote_failure_exit_code(&error), EXIT_BUILD_ERROR);
            assert_eq!(
                classify_remote_pipeline_failure(&error),
                RemotePipelineFailurePolicy::FailClosedNoLocalFallback
            );
            assert!(
                remote_pipeline_failure_summary(&worker, &error).contains("completion unconfirmed")
            );
            assert_eq!(
                remote_release_faults(&Err(error), &worker),
                daemon_ipc::ReleaseFaults::default()
            );
        }
    }

    // Planted negative: even when `started == false`, non-zero disk growth
    // MUST fail closed and never silently replay on another worker.
    let mutating_refusal = crate::transfer::RemoteBuildDiskBudgetExceeded {
        worker_id: worker.as_str().into(),
        roots: vec!["/build-volume/target".into()],
        reason: "admission".into(),
        started: false,
        free_bytes: 50 * rch_common::BuildDiskBudget::GIB,
        growth_bytes: 1,
        max_growth_bytes: 13 * rch_common::BuildDiskBudget::GIB,
        min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
        peak_output_bytes: Some(1),
        required_growth_bytes: None,
        detail: "unexpected non-zero growth before launch".into(),
        exit_code: None,
    };
    assert!(!mutating_refusal.is_prelaunch_admission_refusal());
    let error = anyhow::Error::new(mutating_refusal);
    assert_eq!(reported_refusal_phase(&error, worker.as_str()), None);
    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback,
        "non-zero disk growth must never silently retry"
    );
}

#[test]
fn remote_build_cancelled_reports_cancelled_without_e330_worker_fault_or_lease_contradiction() {
    let worker = WorkerId::new("vmi1156319");
    for exit_code in [120, 137] {
        let cancelled = crate::transfer::RemoteBuildCancelled {
            worker_id: worker.as_str().into(),
            started: true,
            exit_code,
            detail: "cancelled by remote disk guardian".into(),
        };
        let error = anyhow::Error::new(cancelled);
        assert_eq!(reported_refusal_phase(&error, worker.as_str()), None);
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback,
            "cancelled builds must never retry or fall back locally"
        );
        assert_eq!(remote_failure_exit_code(&error), exit_code);
        let summary = remote_pipeline_failure_summary(&worker, &error);
        assert!(summary.contains("cancelled"), "{summary}");
        assert!(!summary.contains("RCH-E330"), "{summary}");
        assert!(!summary.contains("disk_budget_exceeded"), "{summary}");
        assert_eq!(
            remote_release_faults(&Err(error), &worker),
            daemon_ipc::ReleaseFaults::default(),
            "user cancellation must not mark a healthy worker faulty or disk-full"
        );
    }

    // Durable lease consistency: both a cancelled build exiting 120 and a
    // started missing-receipt disk refusal exiting 120 must record the exact
    // observed exit code matching recovery.returned so acknowledge_terminal()
    // succeeds without a contradiction error (bd-9upyh).
    let cases: [(&str, anyhow::Error, i32); 2] = [
        (
            "cancelled",
            anyhow::Error::new(crate::transfer::RemoteBuildCancelled {
                worker_id: worker.as_str().into(),
                started: true,
                exit_code: 120,
                detail: "cancelled by remote disk guardian".into(),
            }),
            120,
        ),
        (
            "missing_receipt_e330",
            anyhow::Error::new(crate::transfer::RemoteBuildDiskBudgetExceeded {
                worker_id: worker.as_str().into(),
                roots: vec!["/data/projects/demo".into()],
                reason: "monitor_unavailable".into(),
                free_bytes: 0,
                growth_bytes: 0,
                max_growth_bytes: 10 * rch_common::BuildDiskBudget::GIB,
                min_free_bytes: 8 * rch_common::BuildDiskBudget::GIB,
                started: true,
                peak_output_bytes: None,
                required_growth_bytes: None,
                detail: "disk supervisor did not publish a complete receipt; execution cannot be replayed"
                    .into(),
                exit_code: Some(120),
            }),
            120,
        ),
    ];
    for (label, error, expected_exit) in cases {
        let dir = tempfile::tempdir().unwrap();
        let writer = DurableLeaseWriter::create_in(dir.path(), "cargo build", false, true).unwrap();
        writer.admit(42, &worker).unwrap();
        writer
            .set_recovery(serde_json::json!({
                "retired": true,
                "returned": expected_exit,
                "wrapper_id": writer.wrapper_id(),
                "build_id": 42,
                "worker": {"id": worker.as_str()},
            }))
            .unwrap();
        let recorded_exit = remote_failure_exit_code(&error);
        assert_eq!(recorded_exit, expected_exit, "{label}");
        writer.record_exit(recorded_exit).unwrap();
        writer
            .acknowledge_terminal()
            .unwrap_or_else(|err| panic!("{label}: terminal lease acknowledgement failed: {err}"));
        let snapshot = writer.snapshot();
        assert!(snapshot.terminal_acknowledged, "{label}");
        assert_eq!(snapshot.exit_code, Some(expected_exit), "{label}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn prelaunch_disk_admission_refusal_relocates_to_highest_disk_worker_and_queues_when_busy() {
    let _guard = test_guard!();
    let directory = tempfile::Builder::new()
        .prefix("rch-e330-retry-")
        .tempdir()
        .unwrap()
        .keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("e330.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // Worker A (refused-a) already failed prelaunch RCH-E330 and is in `tried`.
    // Worker C (big-low-disk) has more CPU slots (64) and lower RAM pressure,
    // while Worker B (high-disk) has 140 GiB free vs 22 GiB on C.
    let status = serde_json::json!({
        "daemon": {
            "pid": 11,
            "uptime_secs": 10,
            "version": "e330-retry",
            "socket_path": socket,
            "started_at": "2026-12-11T00:00:00Z",
            "workers_total": 3,
            "workers_healthy": 3,
            "slots_total": 88,
            "slots_available": 88
        },
        "workers": [
            {
                "id": "refused-a", "host": "a.invalid", "user": "test",
                "status": "healthy", "circuit_state": "closed",
                "used_slots": 0, "total_slots": 16, "speed_score": 95.0,
                "pressure_state": "warning", "pressure_build_disk_free_gb": 74.0,
                "pressure_memory_pressure": 10.0, "last_error": null
            },
            {
                "id": "big-low-disk", "host": "c.invalid", "user": "test",
                "status": "healthy", "circuit_state": "closed",
                "used_slots": 0, "total_slots": 64, "speed_score": 99.0,
                "pressure_state": "warning", "pressure_build_disk_free_gb": 22.0,
                "pressure_memory_pressure": 5.0, "last_error": null
            },
            {
                "id": "high-disk", "host": "b.invalid", "user": "test",
                "status": "healthy", "circuit_state": "closed",
                "used_slots": 0, "total_slots": 8, "speed_score": 50.0,
                "pressure_state": "healthy", "pressure_build_disk_free_gb": 140.0,
                "pressure_memory_pressure": 30.0, "last_error": null
            }
        ],
        "active_builds": [], "recent_builds": [], "issues": [],
        "stats": {
            "total_builds": 0, "success_count": 0, "failure_count": 0,
            "remote_count": 0, "local_count": 0, "avg_duration_ms": 0
        }
    });

    // Phase 1: `high-disk` is immediately admitted ahead of `big-low-disk`,
    // and `refused-a` is never queried.
    // Phase 2: both `high-disk` and `big-low-disk` return AllWorkersBusy on
    // non-blocking probes, then one queued request restricted strictly to
    // `[high-disk, big-low-disk]` succeeds on `high-disk`.
    let writer = retry_selection_test_lease(directory.join("lease.json"));
    let server = async move {
        let mut observed_requests = Vec::new();
        for exchange in 0..6 {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut output) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            observed_requests.push(request.clone());
            let body = match exchange {
                0 | 2 => {
                    assert_eq!(request, "GET /status\n");
                    status.to_string()
                }
                1 => {
                    assert!(
                        request.contains("&worker=high-disk"),
                        "disk headroom retry must try highest-free-disk worker first: {request}"
                    );
                    assert!(
                        !request.contains("refused-a"),
                        "must exclude refused worker: {request}"
                    );
                    serde_json::to_string(&SelectionResponse {
                        worker: Some(rch_common::SelectedWorker {
                            id: WorkerId::new("high-disk"),
                            host: "b.invalid".into(),
                            user: "test".into(),
                            identity_file: "/unused/key".into(),
                            remote_base: None,
                            slots_available: 8,
                            reserved_slots: Some(2),
                            selection_us: None,
                            queue_timing_v1: None,
                            speed_score: 50.0,
                            declared_os: None,
                            project_lane: 0,
                            memory: None,
                            disk_budget: None,
                        }),
                        build_id: Some(1002),
                        reason: SelectionReason::Success,
                        diagnostics: None,
                    })
                    .unwrap()
                }
                3 => {
                    assert!(request.contains("&worker=high-disk"), "{request}");
                    assert!(!request.contains("&wait=1"), "{request}");
                    serde_json::to_string(&SelectionResponse {
                        worker: None,
                        build_id: None,
                        reason: SelectionReason::AllWorkersBusy,
                        diagnostics: None,
                    })
                    .unwrap()
                }
                4 => {
                    assert!(request.contains("&worker=big-low-disk"), "{request}");
                    assert!(!request.contains("&wait=1"), "{request}");
                    serde_json::to_string(&SelectionResponse {
                        worker: None,
                        build_id: None,
                        reason: SelectionReason::AllWorkersBusy,
                        diagnostics: None,
                    })
                    .unwrap()
                }
                5 => {
                    assert!(
                        request.contains("&wait=1"),
                        "queued retry must enable waiting: {request}"
                    );
                    assert!(request.contains("worker=high-disk"), "{request}");
                    assert!(request.contains("worker=big-low-disk"), "{request}");
                    assert!(
                        !request.contains("refused-a"),
                        "queued retry must strictly exclude refusing worker: {request}"
                    );
                    serde_json::to_string(&SelectionResponse {
                        worker: Some(rch_common::SelectedWorker {
                            id: WorkerId::new("high-disk"),
                            host: "b.invalid".into(),
                            user: "test".into(),
                            identity_file: "/unused/key".into(),
                            remote_base: None,
                            slots_available: 8,
                            reserved_slots: Some(2),
                            selection_us: None,
                            queue_timing_v1: None,
                            speed_score: 50.0,
                            declared_os: None,
                            project_lane: 0,
                            memory: None,
                            disk_budget: None,
                        }),
                        build_id: Some(1003),
                        reason: SelectionReason::Success,
                        diagnostics: None,
                    })
                    .unwrap()
                }
                _ => unreachable!(),
            };
            output
                .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
            output.shutdown().await.unwrap();
        }
        observed_requests
    };

    let client = async {
        let mut budget = RemoteRetryBudget {
            attempt: 1,
            max_attempts: 3,
            spare_placements: 0,
            source_content_receipt: false,
            full_workers: Vec::new(),
            waiting_since: Instant::now(),
            restart: RetryRestartWait::new(Duration::from_secs(60), false),
        };
        let failure = crate::transfer::RemoteBuildDiskBudgetExceeded {
            worker_id: "refused-a".into(),
            roots: vec!["/data/projects/demo".into()],
            reason: "admission".into(),
            started: false,
            free_bytes: 74 * rch_common::BuildDiskBudget::GIB,
            growth_bytes: 0,
            max_growth_bytes: 13 * rch_common::BuildDiskBudget::GIB,
            min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
            peak_output_bytes: Some(0),
            required_growth_bytes: None,
            detail: "free space cannot cover active build reservations and protected floor".into(),
            exit_code: None,
        };
        assert!(failure.is_prelaunch_admission_refusal());
        assert_eq!(
            classify_remote_pipeline_failure(&anyhow::Error::new(failure.clone())),
            RemotePipelineFailurePolicy::AllowLocalFallback
        );
        let fault = RetryableRemoteFault {
            log_reason: format!("disk admission refused: {}", failure.reason),
            failed_worker: WorkerId::new("refused-a"),
            on_exhaust: RemoteFaultExhaustAction::ExitWithCode {
                code: 120,
                summary: "refused".into(),
                error_code: Some("RCH-E330"),
            },
            disk_refusal: Some(PrelaunchDiskRefusal {
                free_bytes: failure.free_bytes,
                max_growth_bytes: failure.max_growth_bytes,
                min_free_bytes: failure.min_free_bytes,
                is_admission_contention: true,
                allow_queue_on_busy: true,
            }),
            placement_refusal: None,
            killed_with_memory: None,
        };
        let tried = vec![WorkerId::new("refused-a")];

        let toolchain = rch_common::ToolchainInfo::new(
            "nightly",
            Some("2026-08-31".into()),
            "rustc 1.96.0-nightly",
        );

        // Phase 1: immediate relocation to highest-free-disk worker.
        let first = try_retry_on_bigger_worker(
            &mut budget,
            &fault,
            socket.to_str().unwrap(),
            "demo",
            2,
            0,
            "cargo test --locked -p rch-hook --test protocol",
            Some(&toolchain),
            RequiredRuntime::Rust,
            CommandPriority::Normal,
            &tried,
            &[],
            false,
            &[],
            &rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default()),
            false,
            &writer,
            writer.snapshot().identity.remote_build_id,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
        .unwrap();
        let RetryWorkerSelection::Selected {
            response,
            worker_id,
        } = first
        else {
            panic!("expected immediate relocation to high-disk worker");
        };
        assert_eq!(worker_id, WorkerId::new("high-disk"));
        assert_eq!(response.build_id, Some(1002));
        assert_eq!(budget.attempt, 2);

        // Settle the lease as a retired build on refused-a again to exercise
        // Phase 2 (all untried workers temporarily busy -> queued fallback).
        writer.admit(1002, &WorkerId::new("refused-a")).unwrap();
        let second = try_retry_on_bigger_worker(
            &mut budget,
            &fault,
            socket.to_str().unwrap(),
            "demo",
            2,
            0,
            "cargo test --locked -p rch-hook --test protocol",
            Some(&toolchain),
            RequiredRuntime::Rust,
            CommandPriority::Normal,
            &tried,
            &[],
            false,
            &[],
            &rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default()),
            false,
            &writer,
            writer.snapshot().identity.remote_build_id,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
        .unwrap();
        let RetryWorkerSelection::Selected {
            response,
            worker_id,
        } = second
        else {
            panic!("expected queued relocation to high-disk worker after AllWorkersBusy");
        };
        assert_eq!(worker_id, WorkerId::new("high-disk"));
        assert_eq!(response.build_id, Some(1003));
        assert_eq!(budget.attempt, 3);
    };

    let (requests, ()) = tokio::join!(server, client);
    assert_eq!(requests.len(), 6);
    let _ = std::fs::remove_dir_all(&directory);
}

/// A build that asks for 4 cores failed on worker `refused-a`; the retry asks
/// the daemon for the others by name.
///
/// bd-qtz55: the daemon refuses a named worker smaller than the request, so the
/// retry asks a smaller worker for its free slots, or for all of them when it
/// is full. A worker pinned by the caller keeps the caller's count.
///
/// bd-1tash: a worker that refuses the source before granting it must not cost
/// the build because every other worker is busy at that instant, so the retry
/// waits once. A live checkout or an occupied pair spends no attempt.
/// A worker whose CPU slots are taken is the same case, but spends an attempt;
/// one that could not measure its load is a worker fault and does not wait.
/// Nothing waits when the caller disabled it or after other failures.
///
/// bd-croj8: a disk without room waits, and so does a disk or reservation lock
/// that was too slow to answer. Any other failed disk check is a fault.
///
/// bd-08me2: a source upload that lost its connection or timed out waits; one
/// that ended on any other error does not. A worker too slow to prepare the
/// source folder waits as well.
///
/// bd-skhca: with no other worker left to ask or wait for, a worker that
/// measured a shortage of CPU slots or disk is waited for itself. One that could
/// not measure, or whose source was refused, is not.
///
/// bd-4irrn: a build that waits after a refusal has not run yet, so it queues
/// with the time since it first asked.
///
/// bd-6xt5v: once it waits, it waits for every allowed worker that it has not
/// tried, also for one that is unreachable or cannot take it at this moment.
#[cfg(unix)]
#[tokio::test]
async fn retry_fits_smaller_workers_and_waits_after_a_source_refusal() {
    struct Case {
        name: &'static str,
        error: anyhow::Error,
        queue_when_busy: bool,
        attempt: u32,
        pin: &'static [&'static str],
        /// Workers that refused earlier attempts as full.
        full: &'static [&'static str],
        /// Id, used and total slots.
        others: &'static [(&'static str, u32, u32)],
        /// Request, then answer: "busy", "refused", "timeout" (of the queue
        /// wait) or the placed worker.
        exchanges: &'static [(&'static str, &'static str)],
        /// Worker and attempt number, or `None` when the retry gives up.
        placed: Option<(&'static str, u32)>,
        /// Status requests that the daemon drops before it answers one.
        dropped_status: u32,
        spare_placements: u32,
        /// The caller asked for a source-content receipt (bd-1qu8a).
        receipt: bool,
        /// Workers whose reports count every dispatcher's slots (bd-is4t8).
        counting: &'static [&'static str],
        unreachable: &'static [&'static str],
        /// The GiB that the largest process of a killed build held, and the
        /// RAM of the workers that report it (bd-4uo9p).
        killed_with: Option<u64>,
        ram: &'static [(&'static str, f64)],
        /// The daemon has just come back, so any fault may wait.
        restarted: bool,
    }
    let _guard = test_guard!();
    let live_checkout = || {
        anyhow::Error::new(crate::transfer::LiveCheckoutRefused(
            "RCH_SYNC_LIVE_CHECKOUT_REFUSED: /data/projects/demo".into(),
        ))
        .context("source namespace initialization refused")
    };
    let source_busy = || {
        anyhow::Error::new(crate::transfer::SourceAuthorityBusy(
            "timed out waiting for source-authority locks".into(),
        ))
        .context("source namespace initialization refused")
    };
    let occupied_pair = || {
        anyhow::Error::new(crate::transfer::SourcePairOccupied(
            "source pair has an unfinished owner; refusing reuse".into(),
        ))
        .context("clean-overlay pair acquisition failed")
    };
    let dropped = || anyhow::anyhow!("rsync error");
    let upload_ended = |outcome: &'static str, detail: &str| {
        anyhow::Error::new(
            crate::transfer::TransferAttemptsExhausted::after_one_attempt(outcome, detail),
        )
        .context("clean-overlay base transfer failed before remote Cargo execution")
    };
    let cpu_refused = |reason: &str| {
        anyhow::Error::new(crate::transfer::RemoteBuildCpuBudgetExceeded {
            reason: reason.into(),
            started: false,
            requested_slots: 4,
            capacity_slots: 10,
            reserved_slots: 8,
            memory: None,
            detail: "worker CPU capacity cannot cover active build reservations".into(),
            worker_id: "refused-a".into(),
        })
    };
    let disk_refused = |reason: &str, detail: &str| {
        anyhow::Error::new(crate::transfer::RemoteBuildDiskBudgetExceeded {
            worker_id: "refused-a".into(),
            roots: vec!["/data/projects/demo".into()],
            reason: reason.into(),
            started: false,
            free_bytes: 0,
            growth_bytes: 0,
            max_growth_bytes: 10 * rch_common::BuildDiskBudget::GIB,
            min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
            peak_output_bytes: None,
            required_growth_bytes: None,
            detail: detail.into(),
            exit_code: Some(120),
        })
    };
    let full_worker = |name, error| Case {
        name,
        error,
        queue_when_busy: true,
        attempt: 1,
        pin: &[],
        full: &[],
        others: &[("b", 8, 8)],
        exchanges: &[("b cores=4", "busy"), ("b cores=4 wait", "b")],
        placed: Some(("b", 1)),
        dropped_status: 0,
        spare_placements: 0,
        receipt: false,
        counting: &[],
        unreachable: &[],
        killed_with: None,
        ram: &[],
        restarted: false,
    };
    let no_room = || disk_refused("admission", "free space cannot cover the reservations");
    // The caller allows only the worker that refused the build.
    let only_worker = |name, error| Case {
        name,
        error,
        queue_when_busy: true,
        attempt: 1,
        pin: &["refused-a"],
        full: &[],
        others: &[("unrequested", 0, 8)],
        exchanges: &[],
        placed: None,
        dropped_status: 0,
        spare_placements: 0,
        receipt: false,
        counting: &[],
        unreachable: &[],
        killed_with: None,
        ram: &[],
        restarted: false,
    };
    let toolchain =
        rch_common::ToolchainInfo::new("nightly", Some("2026-08-31".into()), "rustc 1.97.0");
    for case in [
        Case {
            exchanges: &[("refused-a cores=4 wait", "refused-a")],
            placed: Some(("refused-a", 2)),
            ..only_worker("only worker has no free CPU", cpu_refused("capacity_busy"))
        },
        Case {
            attempt: 2,
            exchanges: &[("refused-a cores=4 wait", "refused-a")],
            placed: Some(("refused-a", 3)),
            ..only_worker("only worker has no disk room", no_room())
        },
        Case {
            receipt: true,
            exchanges: &[("refused-a cores=4 wait", "refused-a")],
            placed: Some(("refused-a", 2)),
            ..only_worker(
                "only worker has no free CPU for a receipt command",
                cpu_refused("capacity_busy"),
            )
        },
        Case {
            receipt: true,
            placed: Some(("b", 2)),
            ..full_worker("no disk room for a receipt command", no_room())
        },
        Case {
            receipt: true,
            others: &[("b", 0, 8)],
            exchanges: &[("b cores=4", "b")],
            placed: Some(("b", 2)),
            ..full_worker(
                "unmeasured CPU for a receipt command",
                cpu_refused("monitor_unavailable"),
            )
        },
        Case {
            exchanges: &[("refused-a cores=4 wait", "timeout")],
            ..only_worker("only worker stays full", no_room())
        },
        Case {
            queue_when_busy: false,
            ..only_worker("only worker full without queueing", no_room())
        },
        Case {
            queue_when_busy: false,
            ..only_worker(
                "only worker has no free CPU, without queueing",
                cpu_refused("capacity_busy"),
            )
        },
        only_worker(
            "only worker could not measure its CPU",
            cpu_refused("monitor_unavailable"),
        ),
        only_worker(
            "only worker was too slow to check its disk",
            disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
        ),
        Case {
            attempt: 2,
            full: &["refused-a"],
            ..only_worker(
                "only worker was full, then too slow to check its disk",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        only_worker("only worker has the source in use", source_busy()),
        only_worker("only worker has a live checkout", live_checkout()),
        Case {
            pin: &[],
            others: &[("b", 0, 3)],
            exchanges: &[
                ("b cores=3", "refused"),
                ("refused-a,b cores=4 wait", "refused-a"),
            ],
            placed: Some(("refused-a", 2)),
            ..only_worker("the others cannot take the build now", no_room())
        },
        Case {
            others: &[("b", 8, 8), ("c", 0, 8), ("gone", 0, 8)],
            unreachable: &["gone"],
            exchanges: &[
                ("c cores=4", "refused"),
                ("b cores=4", "busy"),
                ("b,c,gone cores=4 wait", "gone"),
            ],
            placed: Some(("gone", 2)),
            ..full_worker("a worker that could not take it before", no_room())
        },
        Case {
            pin: &["refused-a", "b", "c"],
            others: &[("b", 8, 8), ("c", 0, 8), ("unrequested", 0, 8)],
            exchanges: &[
                ("c cores=4", "refused"),
                ("b cores=4", "busy"),
                ("b,c cores=4 wait", "c"),
            ],
            placed: Some(("c", 2)),
            ..full_worker("only workers that the caller allows", no_room())
        },
        Case {
            others: &[("c", 0, 8), ("gone", 0, 8)],
            unreachable: &["gone"],
            exchanges: &[("c cores=4", "refused")],
            placed: None,
            ..full_worker(
                "no worker is busy or full",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        Case {
            attempt: 2,
            pin: &["full-b", "refused-a"],
            full: &["full-b"],
            others: &[("full-b", 0, 8)],
            exchanges: &[("refused-a,full-b cores=4 wait", "full-b")],
            placed: Some(("full-b", 3)),
            ..only_worker("both allowed workers are full", no_room())
        },
        Case {
            attempt: 2,
            pin: &["full-b", "refused-a"],
            full: &["full-b"],
            others: &[("full-b", 0, 8)],
            exchanges: &[("full-b cores=4 wait", "full-b")],
            placed: Some(("full-b", 3)),
            ..only_worker(
                "one is full and the other was too slow to check its disk",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        // Without a count, "full CPU spends an attempt" waits for b alone.
        Case {
            counting: &["refused-a"],
            exchanges: &[
                ("b cores=4", "busy"),
                ("b,refused-a cores=4 wait", "refused-a"),
            ],
            placed: Some(("refused-a", 2)),
            ..full_worker(
                "a full worker has room before the busy one",
                cpu_refused("capacity_busy"),
            )
        },
        // Its report can miss the drive that is full, so rchd would offer it at
        // once.
        Case {
            counting: &["refused-a"],
            placed: Some(("b", 2)),
            ..full_worker("a worker without disk room is not offered again", no_room())
        },
        Case {
            attempt: 2,
            full: &["full-c", "full-d"],
            counting: &["full-c"],
            others: &[("b", 3, 3), ("full-c", 0, 8), ("full-d", 0, 8)],
            exchanges: &[("b cores=3", "busy"), ("b,full-c cores=3 wait", "b")],
            placed: Some(("b", 3)),
            ..full_worker(
                "a larger full worker does not shut out the smaller busy one",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        Case {
            queue_when_busy: false,
            counting: &["refused-a"],
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker(
                "full and busy workers without queueing",
                cpu_refused("capacity_busy"),
            )
        },
        Case {
            attempt: 3,
            placed: Some(("b", 3)),
            ..full_worker("live checkout on the last attempt", live_checkout())
        },
        Case {
            attempt: 3,
            spare_placements: 1,
            placed: Some(("b", 3)),
            ..full_worker("no disk room on the last attempt", no_room())
        },
        Case {
            attempt: 3,
            spare_placements: 1,
            placed: Some(("b", 3)),
            ..full_worker(
                "disk full during the upload on the last attempt",
                dropped().context(crate::transfer::RemoteUploadDiskFull {
                    worker_id: "refused-a".into(),
                    roots: vec!["/data/tmp/rch".into()],
                }),
            )
        },
        Case {
            attempt: 3,
            spare_placements: 1,
            exchanges: &[("refused-a cores=4 wait", "refused-a")],
            placed: Some(("refused-a", 3)),
            ..only_worker(
                "only worker has no free CPU on the last attempt",
                cpu_refused("capacity_busy"),
            )
        },
        Case {
            attempt: 3,
            placed: Some(("b", 3)),
            ..full_worker("occupied pair on the last attempt", occupied_pair())
        },
        Case {
            queue_when_busy: false,
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker("occupied pair without queueing", occupied_pair())
        },
        Case {
            pin: &["refused-a", "b"],
            others: &[("b", 0, 3), ("unrequested", 0, 8)],
            exchanges: &[("b cores=4", "refused")],
            placed: None,
            ..full_worker("occupied pair keeps pins and cores", occupied_pair())
        },
        Case {
            attempt: 2,
            placed: Some(("b", 3)),
            ..full_worker("busy source spends an attempt", source_busy())
        },
        Case {
            attempt: 2,
            placed: Some(("b", 3)),
            ..full_worker("full CPU spends an attempt", cpu_refused("capacity_busy"))
        },
        Case {
            queue_when_busy: false,
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker("full CPU without queueing", cpu_refused("capacity_busy"))
        },
        Case {
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker("unmeasured CPU", cpu_refused("monitor_unavailable"))
        },
        Case {
            placed: Some(("b", 2)),
            ..full_worker("disk without room", no_room())
        },
        // The next two spell out what workers already in use send. The second
        // carries the note that the client adds under a growth cap.
        Case {
            placed: Some(("b", 2)),
            ..full_worker(
                "slow disk check",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        Case {
            placed: Some(("b", 2)),
            ..full_worker(
                "slow reservation lock",
                disk_refused(
                    "monitor_unavailable",
                    "worker reservation lock deadline (worker max_build_growth_gib=8 capped it)",
                ),
            )
        },
        Case {
            queue_when_busy: false,
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker(
                "slow disk check without queueing",
                disk_refused("monitor_unavailable", "disk probe or scan deadline reached"),
            )
        },
        Case {
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker(
                "failed disk check",
                disk_refused(
                    "monitor_unavailable",
                    "stat output[0]: No such file or directory (os error 2)",
                ),
            )
        },
        Case {
            placed: Some(("b", 2)),
            ..full_worker(
                "slow source setup",
                anyhow::Error::new(crate::transfer::SourceSetupTimedOut(
                    "refused-a did not finish preparing the source folder in time".into(),
                ))
                .context("no source or execution grant was issued"),
            )
        },
        Case {
            placed: Some(("b", 2)),
            ..full_worker(
                "connection lost before the upload",
                ssh::lost_before_upload(
                    anyhow::Error::new(crate::transfer::SshNeverLoggedIn(
                        "kex_exchange_identification: read: Connection reset by peer".into(),
                    )),
                    &WorkerId::new("refused-a"),
                )
                .context("no source or execution grant was issued"),
            )
        },
        Case {
            dropped_status: RETRY_STATUS_TRIES - 1,
            placed: Some(("b", 2)),
            ..full_worker("slow daemon", no_room())
        },
        Case {
            dropped_status: RETRY_STATUS_TRIES,
            exchanges: &[],
            placed: None,
            ..full_worker("daemon that never reports its workers", no_room())
        },
        Case {
            placed: Some(("b", 2)),
            ..full_worker(
                "lost upload",
                upload_ended(
                    "retryable",
                    "clean_overlay_base_sync: timed out after 30000ms",
                ),
            )
        },
        Case {
            queue_when_busy: false,
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker(
                "lost upload without queueing",
                upload_ended(
                    "retryable",
                    "clean_overlay_base_sync: timed out after 30000ms",
                ),
            )
        },
        Case {
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker(
                "failed upload",
                upload_ended(
                    "fatal",
                    "rsync: [receiver] mkdir failed: Permission denied (13)",
                ),
            )
        },
        Case {
            queue_when_busy: false,
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker("queueing disabled", live_checkout())
        },
        Case {
            exchanges: &[("b cores=4", "busy")],
            placed: None,
            ..full_worker("other failures do not wait", dropped())
        },
        Case {
            others: &[("b", 3, 3), ("c", 2, 2)],
            exchanges: &[
                ("b cores=3", "busy"),
                ("c cores=2", "busy"),
                ("b,c cores=3 wait", "b"),
            ],
            ..full_worker("wait for the largest smaller worker", live_checkout())
        },
        Case {
            others: &[("b", 0, 3)],
            exchanges: &[("b cores=3", "b")],
            placed: Some(("b", 2)),
            ..full_worker("idle smaller worker", dropped())
        },
        Case {
            others: &[("b", 2, 3)],
            exchanges: &[("b cores=1", "b")],
            placed: Some(("b", 2)),
            ..full_worker("partly used smaller worker", dropped())
        },
        Case {
            pin: &["refused-a", "b"],
            others: &[("b", 0, 3)],
            exchanges: &[("b cores=4", "refused")],
            placed: None,
            ..full_worker("smaller worker pinned by the caller", dropped())
        },
        // "c" lends the most slots and has the least RAM.
        Case {
            others: &[("b", 0, 8), ("c", 0, 16), ("d", 0, 4), ("unknown", 0, 8)],
            ram: &[("refused-a", 30.6), ("b", 30.6), ("c", 15.6), ("d", 58.9)],
            killed_with: Some(20),
            exchanges: &[
                ("d cores=4", "busy"),
                ("b cores=4", "busy"),
                ("unknown cores=4", "unknown"),
            ],
            placed: Some(("unknown", 2)),
            ..full_worker("killed for memory, the most RAM first", dropped())
        },
        Case {
            others: &[("b", 0, 8), ("c", 0, 16)],
            ram: &[("refused-a", 30.6), ("b", 30.6), ("c", 15.6)],
            killed_with: Some(31),
            exchanges: &[],
            placed: None,
            ..full_worker("killed for memory, no worker has enough", dropped())
        },
        Case {
            others: &[("b", 8, 8), ("c", 0, 16)],
            ram: &[("refused-a", 30.6), ("b", 58.9), ("c", 15.6)],
            killed_with: Some(20),
            restarted: true,
            placed: Some(("b", 2)),
            ..full_worker("killed for memory, waits for the larger one", dropped())
        },
        Case {
            others: &[("b", 0, 8), ("c", 0, 16)],
            ram: &[("refused-a", 30.6), ("b", 30.6), ("c", 15.6)],
            exchanges: &[("b cores=4", "busy"), ("c cores=4", "c")],
            placed: Some(("c", 2)),
            ..full_worker("other faults may use a worker with less RAM", dropped())
        },
    ] {
        let name = case.name;
        let directory = tempfile::tempdir().unwrap();
        let sockets = rch_common::testing::short_socket_dir();
        let socket = sockets.path().join("placement.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let workers = std::iter::once(&("refused-a", 0, 8))
            .chain(case.others)
            .map(|(id, used, total)| {
                let mut worker = serde_json::json!({
                    "id": id, "host": "worker.invalid", "user": "test",
                    "status": "healthy", "circuit_state": "closed",
                    "used_slots": used, "total_slots": total, "speed_score": 50.0,
                    "last_error": null
                });
                if case.counting.contains(id) {
                    worker["slots_held_elsewhere"] = 8.into();
                }
                if case.unreachable.contains(id) {
                    worker["status"] = "unreachable".into();
                }
                if let Some((_, gib)) = case.ram.iter().find(|(known, _)| known == id) {
                    worker["memory_total_gib"] = (*gib).into();
                }
                worker
            })
            .collect::<Vec<_>>();
        let status = serde_json::json!({
            "daemon": {
                "pid": 11, "uptime_secs": 10, "version": "placement-retry",
                "socket_path": socket, "started_at": "2026-12-12T00:00:00Z",
                "workers_total": workers.len(), "workers_healthy": workers.len(),
                "slots_total": 16, "slots_available": 16
            },
            "workers": workers,
            "active_builds": [], "recent_builds": [], "issues": [],
            "stats": {
                "total_builds": 0, "success_count": 0, "failure_count": 0,
                "remote_count": 0, "local_count": 0, "avg_duration_ms": 0
            }
        });
        let server = async {
            for _ in 0..case.dropped_status {
                let (stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                TokioBufReader::new(stream)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                assert_eq!(request, "GET /status\n", "{name}");
            }
            if case.dropped_status == RETRY_STATUS_TRIES {
                return;
            }
            for (expected, answer) in std::iter::once(&("status", "")).chain(case.exchanges) {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut output) = stream.into_split();
                let mut request = String::new();
                TokioBufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                let asked = if request == "GET /status\n" {
                    "status".to_string()
                } else {
                    let values = |key: &str| {
                        request
                            .trim_end()
                            .split('&')
                            .filter_map(|field| field.strip_prefix(key))
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    let wait = if values("wait=") == "1" { " wait" } else { "" };
                    if !wait.is_empty() {
                        eprintln!("queued for {}", values("worker="));
                    }
                    // Behind younger builds, it would lose its hold on a worker.
                    // The upper bound only excludes nonsense. A build that ran
                    // has had its turn.
                    let age = values("queue_waited_secs=").parse::<u64>().ok();
                    assert_eq!(
                        age.is_some_and(|age| (100..700).contains(&age)),
                        !wait.is_empty() && case.killed_with.is_none(),
                        "{name}: {request}"
                    );
                    // bd-4uo9p: only if a wait follows may rchd call a worker
                    // busy that lacks nothing but RAM. A killed build cannot
                    // count on one.
                    let asks_again = values("asks_again=") == "1";
                    let (last_ask, last_answer) = case.exchanges.last().unwrap();
                    if !wait.is_empty() || case.killed_with.is_some() || *last_answer == "busy" {
                        assert!(!asks_again, "{name}: {request}");
                    } else if last_ask.ends_with(" wait") {
                        assert!(asks_again, "{name}: {request}");
                    }
                    format!("{} cores={}{wait}", values("worker="), values("cores="))
                };
                assert_eq!(asked, *expected, "{name}: {request}");
                let body = if asked == "status" {
                    status.to_string()
                } else {
                    let placed = !matches!(*answer, "busy" | "refused" | "timeout");
                    serde_json::to_string(&SelectionResponse {
                        worker: placed.then(|| rch_common::SelectedWorker {
                            id: WorkerId::new(*answer),
                            host: "worker.invalid".into(),
                            user: "test".into(),
                            identity_file: "/unused/key".into(),
                            remote_base: None,
                            slots_available: 8,
                            reserved_slots: Some(2),
                            selection_us: None,
                            queue_timing_v1: None,
                            speed_score: 50.0,
                            declared_os: None,
                            project_lane: 0,
                            memory: None,
                            disk_budget: None,
                        }),
                        build_id: placed.then_some(1003),
                        reason: match *answer {
                            "busy" => SelectionReason::AllWorkersBusy,
                            "refused" => SelectionReason::NoAdmissibleWorkers(
                                "insufficient_total_slots=1".into(),
                            ),
                            "timeout" => SelectionReason::SelectionError("queue_timeout".into()),
                            _ => SelectionReason::Success,
                        },
                        diagnostics: None,
                    })
                    .unwrap()
                };
                output
                    .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
                    .await
                    .unwrap();
                output.shutdown().await.unwrap();
            }
        };

        let writer = retry_selection_test_lease(directory.path().join("lease.json"));
        let mut budget = RemoteRetryBudget {
            attempt: case.attempt,
            max_attempts: 3,
            spare_placements: case.spare_placements,
            source_content_receipt: case.receipt,
            full_workers: case
                .full
                .iter()
                .map(|id| FullWorker {
                    id: WorkerId::new(*id),
                    lacked_cpu: true,
                })
                .collect(),
            waiting_since: Instant::now()
                .checked_sub(Duration::from_secs(100))
                .unwrap(),
            restart: RetryRestartWait::new(Duration::from_secs(60), case.queue_when_busy),
        };
        if case.restarted {
            budget.restart.reopened.set(Some(Instant::now()));
        }
        let mut tried = case
            .full
            .iter()
            .copied()
            .map(WorkerId::new)
            .collect::<Vec<_>>();
        tried.push(WorkerId::new("refused-a"));
        let refused = WorkerId::new("refused-a");
        let fault = if let Some(refusal) = case
            .error
            .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
        {
            RetryableRemoteFault::cpu_refusal(
                &case.error,
                &refusal.reason,
                refused,
                120,
                case.queue_when_busy,
            )
        } else if let Some(refusal) = case
            .error
            .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
        {
            RetryableRemoteFault::disk_refusal(
                &case.error,
                refusal,
                refused,
                120,
                case.queue_when_busy,
            )
        } else {
            RetryableRemoteFault {
                placement_refusal: PlacementRefusal::from_error(&case.error, case.queue_when_busy),
                killed_with_memory: case
                    .killed_with
                    .map(|gib| gib * rch_common::BuildDiskBudget::GIB),
                ..retry_budget_test_fault("refused-a", false)
            }
        };
        let pin = case
            .pin
            .iter()
            .copied()
            .map(WorkerId::new)
            .collect::<Vec<_>>();
        let topology = rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default());
        let reporter = HookReporter::new(if std::env::var_os(SAY_RETRIES).is_some() {
            OutputVisibility::Summary
        } else {
            OutputVisibility::None
        });
        let client = try_retry_on_bigger_worker(
            &mut budget,
            &fault,
            socket.to_str().unwrap(),
            "demo",
            4,
            0,
            "cargo test",
            Some(&toolchain),
            RequiredRuntime::Rust,
            CommandPriority::Normal,
            &tried,
            &pin,
            false,
            &[],
            &topology,
            false,
            &writer,
            Some(41),
            &reporter,
        );
        // Only a guard against hanging. Each step of the lease syncs a file and
        // its folder, and a loaded host's disk can take seconds for a few of
        // those (bd-6cex6: 0.7 to 1.0 s of CPU in 7 to 18 s).
        let (selection, ()) = timeout(Duration::from_secs(60), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: retry did not finish"));
        match (selection.unwrap(), case.placed) {
            (
                RetryWorkerSelection::Selected {
                    response,
                    worker_id,
                },
                Some((worker, attempt)),
            ) => {
                assert_eq!(worker_id, WorkerId::new(worker), "{name}");
                assert_eq!(response.build_id, Some(1003), "{name}");
                assert_eq!(budget.attempt, attempt, "{name}");
            }
            (RetryWorkerSelection::TemporarilyUnavailable { worker_ids }, None) => {
                assert_eq!(case.exchanges.last().unwrap().1, "busy", "{name}");
                assert_eq!(worker_ids, vec![WorkerId::new("b")], "{name}");
                assert_eq!(budget.attempt, case.attempt, "{name}");
            }
            (RetryWorkerSelection::Exhausted, None) => {
                let last = case.exchanges.last().map_or("refused", |last| last.1);
                assert!(matches!(last, "refused" | "timeout"), "{name}: {last}");
                assert_eq!(budget.attempt, case.attempt, "{name}");
            }
            _ => panic!("{name}: unexpected retry outcome"),
        }
    }
}

/// Lets the test above print the client's messages.
#[cfg(unix)]
const SAY_RETRIES: &str = "RCH_TEST_SAY_RETRIES";

/// bd-6xt5v: before each wait after a refusal, the client says which worker
/// refused the build and which ones it waits for. If nobody takes the build,
/// it says how that wait ended and how to wait longer (bd-3v3k1).
#[cfg(unix)]
#[test]
fn a_build_that_waits_after_a_refusal_says_so() {
    let name = concat!(
        module_path!(),
        "::retry_fits_smaller_workers_and_waits_after_a_source_refusal"
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name.split_once("::").unwrap().1, "--nocapture"])
        .env(SAY_RETRIES, "1")
        .env_remove("RCH_DAEMON_RESPONSE_TIMEOUT_SECS")
        .env_remove("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = said
        .lines()
        .filter(|line| line.contains("waits in the queue") || line.starts_with("queued for "))
        .collect();
    let (waits, unpaired) = lines.as_chunks::<2>();
    assert!(!waits.is_empty() && unpaired.is_empty(), "{said}");
    for [message, queued] in waits {
        let workers = queued.strip_prefix("queued ").unwrap().replace(',', ", ");
        assert!(
            message.contains(" on refused-a; ") && message.ends_with(&workers),
            "{message}\n{queued}"
        );
    }
    // One of the cases waits in vain.
    let ended: Vec<_> = said
        .lines()
        .filter_map(|line| line.strip_prefix("[RCH] this build got no worker from the queue: "))
        .collect();
    assert_eq!(ended.len(), 1, "{said}");
    assert!(
        ended[0].starts_with("selection error: queue_timeout; ")
            && ended[0].contains("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=3600"),
        "{ended:?}"
    );
}

#[test]
fn source_pair_occupied_reports_project_contention_and_keeps_recovery_precedence() {
    let worker = WorkerId::new("held-source-worker");
    let error = anyhow::Error::new(crate::transfer::SourcePairOccupied(
        "source pair has an unfinished owner; refusing reuse".into(),
    ))
    .context("pair acquisition failed");
    let fault = RetryableRemoteFault {
        placement_refusal: PlacementRefusal::from_error(&error, true),
        ..retry_budget_test_fault(worker.as_str(), false)
    };
    let mut budget = RemoteRetryBudget {
        attempt: 3,
        max_attempts: 3,
        spare_placements: 0,
        source_content_receipt: true,
        full_workers: Vec::new(),
        waiting_since: Instant::now(),
        restart: RetryRestartWait::new(Duration::from_secs(60), false),
    };
    // Nothing started, so even a receipt command may try elsewhere (bd-1qu8a).
    assert_eq!(budget.next_attempt(&fault), Some(3));
    let result = Err(error);
    let report = remote_release_faults(&result, &worker);
    assert!(report.source_busy);
    assert!(!report.live_checkout_refused);
    assert!(!report.worker_fault);
    assert!(!report.worker_disk_full);
    let uncertain =
        result.map_err(|error| error.context(crate::transfer::RemoteExecutionUnconfirmed));
    assert!(!remote_release_faults(&uncertain, &worker).source_busy);
    let error = uncertain.as_ref().unwrap_err();
    assert!(PlacementRefusal::from_error(error, true).is_none());
    assert_eq!(
        classify_remote_pipeline_failure(error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
}

#[test]
fn cpu_admission_busy_is_not_worker_or_disk_failure_and_needs_confirmed_ownership() {
    let worker = WorkerId::new("shared-cpu-worker");
    for reason in ["capacity_busy", "monitor_unavailable"] {
        let failure = crate::transfer::RemoteBuildCpuBudgetExceeded {
            reason: reason.into(),
            started: false,
            requested_slots: 4,
            capacity_slots: if reason == "capacity_busy" { 8 } else { 0 },
            reserved_slots: if reason == "capacity_busy" { 6 } else { 0 },
            memory: None,
            detail: "worker admission refused before execution".into(),
            worker_id: worker.as_str().into(),
        };
        let error = anyhow::Error::new(failure.clone());
        assert_eq!(remote_failure_exit_code(&error), 120);
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::AllowLocalFallback
        );
        assert!(remote_pipeline_failure_summary(&worker, &error).contains("did not start"));
        // Either way nothing ran. Only a full worker is worth waiting for.
        assert_eq!(
            PlacementRefusal::from_error(&error, true),
            Some(PlacementRefusal {
                preserve_attempt: false,
                allow_queue_on_busy: reason == "capacity_busy",
                cpu_busy: reason == "capacity_busy",
            })
        );
        let observed = ResourceRefusal::observed(&error, &worker);
        assert_eq!(observed, Some(ResourceRefusal::Cpu));
        let evidence = ExecRefusal::resource(observed.unwrap(), &error);
        assert_eq!(
            evidence.disposition,
            if reason == "capacity_busy" {
                RefusalDisposition::Transient
            } else {
                RefusalDisposition::Unknown
            }
        );
        assert_eq!(
            RefusalSource::pipeline(&error, &worker, observed),
            RefusalSource::CpuAdmission
        );
        let result = Err(error);
        let faults = remote_release_faults(&result, &worker);
        assert!(faults.prelaunch_refused);
        assert_eq!(faults.worker_fault, reason == "monitor_unavailable");
        assert!(!faults.worker_disk_full);
        assert!(faults.worker_disk_roots.is_empty());
        assert!(faults.disk_peak_output_bytes.is_none());
        assert!(faults.disk_peak_growth_bytes.is_none());
        assert!(faults.disk_observation.is_none());
        assert_eq!(
            remote_release_faults(&result, &WorkerId::new("other-worker")),
            daemon_ipc::ReleaseFaults::default()
        );

        let unconfirmed =
            anyhow::Error::new(failure).context(crate::transfer::RemoteExecutionUnconfirmed);
        assert_eq!(
            reported_refusal_phase(&unconfirmed, worker.as_str()),
            Some("cpu_admission_refused")
        );
        assert_eq!(reported_refusal_phase(&unconfirmed, "foreign"), None);
        assert_eq!(ResourceRefusal::observed(&unconfirmed, &worker), None);
        assert_eq!(
            RefusalSource::pipeline(&unconfirmed, &worker, None),
            RefusalSource::Pipeline
        );
        assert!(requires_recovery_before_release(&unconfirmed));
        assert_eq!(remote_failure_exit_code(&unconfirmed), EXIT_BUILD_ERROR);
        assert_eq!(
            classify_remote_pipeline_failure(&unconfirmed),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        assert_eq!(
            remote_release_faults(&Err(unconfirmed), &worker),
            daemon_ipc::ReleaseFaults::default()
        );
    }
}

#[test]
fn changed_pool_requires_one_owner_confirmed_cold_readmission_before_launch() {
    let gib = rch_common::BuildDiskBudget::GIB;
    let pool = rch_common::BuildDiskPool {
        identity: [1; 32],
        state: [2; 32],
        retained_bytes: 80 * gib,
    };
    let worker = rch_common::SelectedWorker {
        id: WorkerId::new("warm-worker"),
        host: "worker.example".into(),
        user: "builder".into(),
        identity_file: "/test/key".into(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 50.0,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 3 * gib,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 10 * gib,
            warm_policy: Some(rch_common::BuildDiskWarmPolicy {
                cold_growth_bytes: 105 * gib,
                pools: [Some(pool), None, None, None, None, None, None, None],
            }),
        }),
    };
    let refusal = crate::transfer::RemoteBuildDiskBudgetExceeded {
        worker_id: worker.id.as_str().into(),
        roots: vec!["/worker/pool".into()],
        reason: "cold_required".into(),
        started: false,
        free_bytes: 220 * gib,
        growth_bytes: 0,
        max_growth_bytes: 3 * gib,
        min_free_bytes: 10 * gib,
        peak_output_bytes: Some(81 * gib),
        required_growth_bytes: Some(105 * gib),
        detail: "pool changed before launch".into(),
        exit_code: None,
    };
    let error = anyhow::Error::new(refusal.clone());
    let observed = ResourceRefusal::observed(&error, &worker.id);
    assert_eq!(
        RefusalSource::pipeline(&error, &worker.id, observed),
        RefusalSource::DiskAdmission
    );
    assert_eq!(
        ExecRefusal::resource(observed.unwrap(), &error).disposition,
        RefusalDisposition::Unknown
    );
    let contention = anyhow::Error::new(crate::transfer::RemoteBuildDiskBudgetExceeded {
        reason: "admission".into(),
        required_growth_bytes: None,
        ..refusal.clone()
    });
    let cause = ResourceRefusal::observed(&contention, &worker.id).unwrap();
    assert_eq!(
        ExecRefusal::resource(cause, &contention).disposition,
        RefusalDisposition::Transient
    );
    assert_eq!(cold_disk_retry_gib(&error, &worker, true, false), Some(105));
    assert_eq!(cold_disk_retry_gib(&error, &worker, false, false), None);
    assert_eq!(cold_disk_retry_gib(&error, &worker, true, true), None);
    let result = Err(anyhow::Error::new(refusal.clone()));
    let faults = remote_release_faults(&result, &worker.id);
    assert!(
        !faults.worker_fault,
        "a changed pool is not an unhealthy worker"
    );
    assert!(!faults.worker_disk_full);
    assert_eq!(faults.disk_peak_output_bytes, None);
    assert_eq!(faults.disk_peak_growth_bytes, None);
    for invalid in [
        crate::transfer::RemoteBuildDiskBudgetExceeded {
            started: true,
            ..refusal.clone()
        },
        crate::transfer::RemoteBuildDiskBudgetExceeded {
            worker_id: "other".into(),
            ..refusal.clone()
        },
        crate::transfer::RemoteBuildDiskBudgetExceeded {
            growth_bytes: 1,
            ..refusal.clone()
        },
        crate::transfer::RemoteBuildDiskBudgetExceeded {
            required_growth_bytes: Some(4 * gib),
            ..refusal.clone()
        },
        crate::transfer::RemoteBuildDiskBudgetExceeded {
            reason: "free_floor".into(),
            ..refusal.clone()
        },
    ] {
        assert_eq!(
            cold_disk_retry_gib(&anyhow::Error::new(invalid), &worker, true, false),
            None
        );
    }
    let unconfirmed =
        anyhow::Error::new(refusal).context(crate::transfer::RemoteExecutionUnconfirmed);
    assert_eq!(
        cold_disk_retry_gib(&unconfirmed, &worker, true, false),
        None
    );
    assert_eq!(
        classify_remote_pipeline_failure(&unconfirmed),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
}

/// bd-fg9nb: the worker of a refused warm offer may have no room for the full
/// budget. Waiting there alone ended builds that other workers could take.
#[tokio::test]
async fn full_disk_budget_is_queued_beyond_the_worker_of_the_warm_offer() {
    let _guard = test_guard!();
    let pool = [WorkerId::new("warm"), WorkerId::new("roomy")];
    let warm = &pool[..1];
    let answer = |reason, placed: bool| SelectionResponse {
        worker: placed.then(|| rch_common::SelectedWorker {
            id: WorkerId::new("granted"),
            host: "worker.invalid".into(),
            user: "test".into(),
            identity_file: "/unused/key".into(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(2),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 50.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        build_id: placed.then_some(1003),
        reason,
        diagnostics: None,
    };
    let granted = || Some(answer(SelectionReason::Success, true));
    let busy = || Some(answer(SelectionReason::AllWorkersBusy, false));
    let cancelled = || {
        let reason = SelectionReason::SelectionError("job_cancelled_before_start".into());
        Some(answer(reason, false))
    };
    // Allowed workers, queueing, the answers, the requests and the worker set
    // of the response that is used.
    for (name, allowed, queue, answers, asked, used) in [
        (
            "room where the sources are",
            &[][..],
            true,
            vec![granted()],
            vec![("warm", false)],
            Some(warm),
        ),
        (
            "any worker",
            &[][..],
            true,
            vec![busy(), granted()],
            vec![("warm", false), ("", true)],
            Some(&[][..]),
        ),
        (
            "the caller's workers",
            &pool[..],
            true,
            vec![busy(), granted()],
            vec![("warm", false), ("warm,roomy", true)],
            Some(&pool[..]),
        ),
        (
            "bound to one worker",
            warm,
            true,
            vec![None, granted()],
            vec![("warm", false), ("warm", true)],
            Some(warm),
        ),
        (
            "queueing disabled",
            &[][..],
            false,
            vec![busy(), busy()],
            vec![("warm", false), ("", false)],
            None,
        ),
        (
            "a restart that did not end in time",
            &[][..],
            true,
            vec![Some(retry_restart_refusal())],
            vec![("warm", false)],
            None,
        ),
        (
            "cancelled",
            &[][..],
            true,
            vec![cancelled()],
            vec![("warm", false)],
            Some(warm),
        ),
    ] {
        let answers = std::cell::RefCell::new(answers.into_iter());
        let requests = std::cell::RefCell::new(Vec::new());
        let admitted = readmit_with_full_disk_budget(
            warm,
            allowed,
            queue,
            async |workers, wait| {
                let ids: Vec<_> = workers.iter().map(WorkerId::as_str).collect();
                requests.borrow_mut().push((ids.join(","), wait));
                Ok(answers.borrow_mut().next().expect("an unexpected request"))
            },
            |message| panic!("unexpected queue diagnostic for {name}: {message}"),
        )
        .await
        .unwrap();
        let asked: Vec<_> = asked
            .into_iter()
            .map(|(ids, wait)| (ids.to_string(), wait))
            .collect();
        assert_eq!(requests.into_inner(), asked, "{name}");
        assert_eq!(admitted.map(|(_, workers)| workers), used, "{name}");
    }
}

#[tokio::test]
async fn full_disk_budget_retry_reports_the_full_queue_without_claiming_an_admission() {
    let _guard = test_guard!();
    let warm = [WorkerId::new("warm")];
    let messages = std::cell::RefCell::new(Vec::new());
    let answer = readmit_with_full_disk_budget(
        &warm,
        &warm,
        true,
        async |_, wait| {
            Ok(Some(SelectionResponse {
                worker: None,
                build_id: None,
                reason: SelectionReason::AllWorkersBusy,
                diagnostics: wait.then_some(rch_common::SelectionDiagnostics {
                    required_runtime: RequiredRuntime::None,
                    estimated_cores: 2,
                    min_success_rate: 0.5,
                    fallback_min_success_rate: 0.3,
                    active_project_exclusion_count: 0,
                    full_queue_limit: Some(17),
                    workers: Vec::new(),
                }),
            }))
        },
        |message| messages.borrow_mut().push(message.to_owned()),
    )
    .await
    .unwrap();
    assert!(answer.is_none());
    let messages = messages.into_inner();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("wait queue is full"));
    assert!(messages[0].contains("`[queue] max_depth` is 17"));
}

#[test]
fn test_remote_failure_is_worker_fault_separates_worker_breakage_from_project_errors() {
    let _guard = test_guard!();
    // Review of GH #81: only these failures withhold the daemon's cache
    // warmth; the project's own compile/test failures must still warm.
    let worker_faults = [
        (
            "error: toolchain 'nightly-2026-01-01-x86_64-unknown-linux-gnu' is not installed",
            1,
        ),
        (
            "The system library `openssl` required by crate `openssl-sys` was not found.\n\
             The file `openssl.pc` needs to be installed and the PKG_CONFIG_PATH environment variable must contain its parent directory.",
            101,
        ),
        (
            "error: failed to write /data/projects/p/target/debug/deps/libx.rlib: No space left on device (os error 28)",
            101,
        ),
    ];
    for (stderr, exit_code) in worker_faults {
        assert!(
            remote_failure_is_worker_fault(stderr, exit_code),
            "{exit_code}: {stderr}"
        );
    }

    let project_failures = [
        (
            "error[E0308]: mismatched types\nerror: could not compile `poolrepro`",
            101,
        ),
        ("test result: FAILED. 3 passed; 1 failed", 101),
        // The text-only classifier cannot decide runtime health. Compiler
        // scope and the supervised wait are checked at the release site.
        ("", 132),
        (
            "process didn't exit successfully: `/t/build-script-build` (signal: 4, SIGILL: illegal instruction)",
            101,
        ),
        ("", 130),
        ("", 137),
    ];
    for (stderr, exit_code) in project_failures {
        assert!(
            !remote_failure_is_worker_fault(stderr, exit_code),
            "{exit_code}: {stderr}"
        );
    }
    // A zero exit is never a fault, whatever it printed.
    assert!(!remote_failure_is_worker_fault(
        "No space left on device",
        0
    ));
}

#[test]
fn test_detect_worker_system_dependency_failure_ignores_normal_compile_errors() {
    let _guard = test_guard!();
    let stderr = r#"error[E0425]: cannot find value `oops` in this scope
 --> src/main.rs:4:5
  |
4 |     oops();
  |     ^^^^ not found in this scope
"#;

    assert!(
        detect_worker_system_dependency_failure(stderr, EXIT_BUILD_ERROR).is_none(),
        "ordinary compile errors must not be misclassified as worker env failures"
    );
}

// =========================================================================
// Cargo test integration tests (bead remote_compilation_helper-iyv1)
// =========================================================================

#[test]
fn test_wrap_command_with_telemetry_handles_comments() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("worker1");
    let command = "echo hello # my comment";
    let wrapped = wrap_command_with_telemetry(command, &worker_id);

    // Ensure newline separation exists
    assert!(wrapped.contains(&format!("{}\nstatus=$?", command)));

    // Ensure status capture isn't commented out (it should be on a new line)
    let lines: Vec<&str> = wrapped.lines().collect();
    assert!(lines.iter().any(|l| l.starts_with("status=$?")));

    // Basic sanity check on structure
    assert!(wrapped.contains("rch-telemetry collect"));
    assert!(wrapped.contains("exit $status"));
}

#[test]
fn test_add_cargo_isolation_uses_durable_per_worker_cargo_home() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("test-worker");

    // Test cargo build command gets isolation
    let cargo_command = "cargo build --release";
    let isolated = add_cargo_isolation(cargo_command, &worker_id, true);

    assert!(isolated.starts_with("sh -c "));
    assert!(!isolated.starts_with("CARGO_HOME="));
    // The staging base is resolved on the worker (no hardcoded /tmp) and the
    // basename uses the durable rch-cargo-cache- prefix (NOT the per-job
    // rch-cargo-home- prefix that orphan cleanup matches).
    assert!(
        !isolated.contains("/tmp/rch-cargo-cache-"),
        "must not hardcode /tmp: {isolated}"
    );
    assert!(isolated.contains("RCH_CH_BASE="));
    assert!(isolated.contains("/data/tmp"));
    assert!(isolated.contains("mkdir -p \"${RCH_CH_BASE}/rch-cargo-cache-test-worker\""));
    assert!(isolated.contains("CARGO_HOME=\"${RCH_CH_BASE}/rch-cargo-cache-test-worker\""));
    assert!(!isolated.contains("rch-cargo-home-"));
    assert!(isolated.contains("cargo build --release"));
    // Git-dependency fetches go through the git CLI when the worker has git.
    assert!(isolated.contains("CARGO_NET_GIT_FETCH_WITH_CLI=true"));
    assert!(isolated.contains("command -v git"));
    // Issue #42: the cache dir is durable across jobs — the wrapper must not
    // delete it after the build.
    assert!(!isolated.contains("rm "));

    // The same worker always maps to the same cache dir (that IS the reuse).
    let again = add_cargo_isolation(cargo_command, &worker_id, true);
    assert_eq!(isolated, again);
}

#[cfg(target_os = "linux")]
#[test]
fn test_worker_cache_preparation_survives_cargo_isolation_and_config_guards() {
    const CHILD: &str = "RCH_TEST_WORKER_CACHE_WRAPPERS";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hook::tests::test_worker_cache_preparation_survives_cargo_isolation_and_config_guards",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("RCH_RABS_WORKER_CACHE", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    // The clean-overlay guard below refuses a `.cargo/config*` in any ancestor
    // of `source`. rch points TMPDIR inside the project it builds, and this
    // repository has a `.cargo/config.toml`, so a default temp dir fails the
    // guarded command with RCH-E413 when this test runs through rch.
    let root = tempfile::Builder::new()
        .prefix("rch-worker-cache-wrappers-")
        .tempdir_in("/tmp")
        .unwrap()
        .keep();
    let bin = root.join("bin");
    let source = root.join("source");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(&source).unwrap();
    // Fixed routing fixtures prove bootstrap placement and single execution;
    // they do not stand in for real RABS daemon/cache acceptance.
    for (name, content) in [
        (
            "cargo",
            "#!/bin/sh\nprintf 'cargo-body:%s:%s\\n' \"$1\" \"$2\"\nexit 37\n",
        ),
        (
            "rch-wkr",
            "#!/bin/sh\n[ \"$1\" = worker-cache ] && [ \"$2\" = --protocol ] && [ \"$3\" = v1 ] && [ \"$4\" = -- ] || exit 93\nshift 4\nprintf 'preparation-entered\\n' >&2\nexec \"$@\"\n",
        ),
    ] {
        let path = bin.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let command = "cargo check --locked";
    let clean =
        cargo_target_dir::guard_clean_overlay_cargo_config(command, source.to_str().unwrap())
            .unwrap();
    let owned = source_fidelity::guard_owned_source_content_cargo_config(command, &[]).unwrap();
    for command in [command, &clean, &owned] {
        let isolated = add_cargo_isolation(command, &WorkerId::new("routing-test"), true);
        assert_eq!(isolated.matches("rch-rabs-worker").count(), 1);
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &isolated])
            .current_dir(&source)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("RCH_CH_BASE", &root)
            .env("RCH_WKR_BIN", bin.join("rch-wkr"))
            .env_remove("RCH_RABS_WORKER_ACTIVE")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(37), "{output:?}");
        assert_eq!(output.stdout, b"cargo-body:check:--locked\n");
        assert_eq!(output.stderr, b"preparation-entered\n");
    }
    // The tree is kept only for a failing run.
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_sanitize_cargo_home_token_collapses_unsafe_chars() {
    // Path-safe tokens pass through unchanged.
    assert_eq!(sanitize_cargo_home_token("worker-1_2"), "worker-1_2");
    // Spaces, slashes and other shell-meaningful chars collapse to '-'.
    assert_eq!(sanitize_cargo_home_token("a b/c"), "a-b-c");
    // Leading/trailing unsafe chars are trimmed, not left as dangling '-'.
    assert_eq!(sanitize_cargo_home_token("  weird!! "), "weird");
    // An entirely-unsafe (or empty) token falls back to a stable default.
    assert_eq!(sanitize_cargo_home_token("***"), "worker");
    assert_eq!(sanitize_cargo_home_token(""), "worker");
}

// =========================================================================
// Issue #19 Fix 3: pooled remote target-dir REUSE
// =========================================================================

#[test]
fn test_pooled_target_dir_same_dimensions_reuse_same_name() {
    // (a) The whole point: identical (project, toolchain, triple, profile,
    // features) yields the SAME remote dir name across calls, so the warm
    // remote incremental cache is reused instead of cold-recompiling.
    let _guard = test_guard!();
    let worker = rch_common::WorkerId::new("ts2");
    let root = Path::new("/data/projects/acme");
    let tc = ToolchainInfo::new("nightly", Some("2025-11-01".to_string()), "x");

    let a = remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build");
    let b = remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build");
    assert_eq!(a, b, "same dimensions must reuse the same pooled dir");

    // Feature SET (not order/dups) determines the key.
    let f1 = remote_cargo_pooled_target_dir_name(
        &worker,
        root,
        Some(&tc),
        "cargo build --features serde,tokio",
    );
    let f2 = remote_cargo_pooled_target_dir_name(
        &worker,
        root,
        Some(&tc),
        "cargo build --features tokio --features serde",
    );
    assert_eq!(f1, f2, "feature set is order/dup-insensitive");
}

#[test]
fn test_pooled_target_dir_each_dimension_change_invalidates() {
    // (b) Changing ANY cache dimension yields a DIFFERENT name, so an
    // incompatible build never reuses a contaminated pool.
    let _guard = test_guard!();
    let worker = rch_common::WorkerId::new("ts2");
    let root = Path::new("/data/projects/acme");
    let tc = ToolchainInfo::new("nightly", Some("2025-11-01".to_string()), "x");
    let base = remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build");

    // Profile (--release).
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build --release"),
        "profile change must invalidate"
    );
    // Target triple.
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(
            &worker,
            root,
            Some(&tc),
            "cargo build --target wasm32-unknown-unknown"
        ),
        "triple change must invalidate"
    );
    // Toolchain.
    let tc2 = ToolchainInfo::new("nightly", Some("2026-01-01".to_string()), "x");
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc2), "cargo build"),
        "toolchain change must invalidate"
    );
    // Features.
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(
            &worker,
            root,
            Some(&tc),
            "cargo build --features serde"
        ),
        "feature change must invalidate"
    );
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build --all-features"),
        "--all-features must invalidate"
    );
    // Project root.
    assert_ne!(
        base,
        remote_cargo_pooled_target_dir_name(
            &worker,
            Path::new("/data/projects/other"),
            Some(&tc),
            "cargo build"
        ),
        "project change must invalidate (no cross-project contamination)"
    );
}

#[test]
fn test_pooled_target_dir_name_shape_is_single_segment_and_reapable() {
    // (d) The name has no `/` (so `with_remote_cargo_target_dir_name` accepts
    // it) and keeps the `.rch-target-…-pool-…` shape the reaper recognizes.
    let _guard = test_guard!();
    let worker = rch_common::WorkerId::new("ts2");
    let root = Path::new("/data/projects/acme");
    let tc = ToolchainInfo::new("nightly", Some("2025-11-01".to_string()), "x");
    let name = remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build");

    assert!(
        !name.contains('/'),
        "pooled name must be a single segment: {name}"
    );
    assert!(
        name.starts_with(".rch-target-"),
        "must keep the reaper-recognized prefix: {name}"
    );
    assert!(
        name.contains("-pool-"),
        "must carry the -pool- marker the reaper globs match: {name}"
    );
    assert!(
        rch_common::stale_target_reap::is_safe_reap_token(&name),
        "pooled name must be reap-token-safe: {name}"
    );
}

#[test]
fn test_target_reuse_opt_out_restores_unique_per_job_name() {
    // (c) The opt-out predicate is honored; under opt-out the legacy
    // unique-per-job name is used (distinct per call, distinct from pooled).
    let _guard = test_guard!();
    // Predicate: truthy values disable reuse; falsy/unset keep it on.
    assert!(target_reuse_disabled_from_value(Some("1".to_string())));
    assert!(target_reuse_disabled_from_value(Some("true".to_string())));
    assert!(target_reuse_disabled_from_value(Some("YES".to_string())));
    assert!(!target_reuse_disabled_from_value(None));
    assert!(!target_reuse_disabled_from_value(Some("0".to_string())));
    assert!(!target_reuse_disabled_from_value(Some("false".to_string())));
    assert!(!target_reuse_disabled_from_value(Some(String::new())));

    // The fallback path (unique-per-job) is non-pooled and unique per call.
    let worker = rch_common::WorkerId::new("ts2");
    let root = Path::new("/data/projects/acme");
    let tc = ToolchainInfo::new("nightly", Some("2025-11-01".to_string()), "x");
    let pooled = remote_cargo_pooled_target_dir_name(&worker, root, Some(&tc), "cargo build");
    let unique_a = remote_cargo_target_dir_name(Some(7), &worker);
    let unique_b = remote_cargo_target_dir_name(Some(7), &worker);
    assert_ne!(unique_a, unique_b, "opt-out name is unique per invocation");
    assert_ne!(
        pooled, unique_a,
        "opt-out name differs from the pooled name"
    );
    assert!(
        !unique_a.contains("-pool-"),
        "opt-out name is not a pool dir"
    );
}

#[test]
fn test_feature_and_triple_parsing_from_command() {
    let _guard = test_guard!();
    // --features list (comma-separated), the `=` form, and `-F`. The command
    // is a whitespace-tokenized string, so a single `--features` value is a
    // comma list (`a,b`); a space-separated `--features a b` lists `a` and
    // takes `b` as the next positional only if it follows the flag directly,
    // so we use the comma form (cargo's own canonical multi-feature syntax).
    assert_eq!(
        feature_set_for_command("cargo build --features a,b --features=c,d -F e"),
        vec!["a", "b", "c", "d", "e"]
    );
    assert!(
        feature_set_for_command("cargo build --all-features")
            .iter()
            .any(|f| f == "__rch_all_features")
    );
    assert!(
        feature_set_for_command("cargo build --no-default-features")
            .iter()
            .any(|f| f == "__rch_no_default_features")
    );

    // Triple: explicit wins, else host default (stable, non-empty).
    assert_eq!(
        target_triple_for_command("cargo build --target wasm32-unknown-unknown"),
        "wasm32-unknown-unknown"
    );
    assert_eq!(
        target_triple_for_command("cargo build --target=aarch64-apple-darwin"),
        "aarch64-apple-darwin"
    );
    let host = target_triple_for_command("cargo build");
    assert!(!host.is_empty(), "host triple fallback must be non-empty");
    assert_eq!(
        host,
        target_triple_for_command("cargo build"),
        "host triple fallback must be stable"
    );
}

#[test]
fn test_zigbuild_requires_the_zig_runtime_not_bare_rust() {
    let _guard = test_guard!();
    // A zig cross-build must NOT be gated as an ordinary Rust build: worker
    // selection would then admit any rustc-capable worker, and a worker without
    // `cargo-zigbuild` fails with `error: no such command: 'zigbuild'`, which
    // `is_toolchain_failure` does not recognize — so the nonzero exit reaches
    // the user verbatim instead of falling open to local.
    assert_eq!(
        required_runtime_for_kind(Some(CompilationKind::CargoZigbuild)),
        RequiredRuntime::Zig
    );
    // The ordinary cargo kinds keep the plain Rust gate.
    for kind in [
        CompilationKind::CargoBuild,
        CompilationKind::CargoTest,
        CompilationKind::CargoCheck,
        CompilationKind::Rustc,
    ] {
        assert_eq!(
            required_runtime_for_kind(Some(kind)),
            RequiredRuntime::Rust,
            "{kind:?} must stay on the Rust runtime gate"
        );
    }
}

#[test]
fn test_kind_produces_transferable_artifacts() {
    let _guard = test_guard!();
    // Build/doc/rustc + C/C++/build-system kinds produce required artifacts.
    for kind in [
        CompilationKind::CargoBuild,
        CompilationKind::CargoDoc,
        CompilationKind::Rustc,
        CompilationKind::Gcc,
        CompilationKind::Make,
        CompilationKind::CmakeBuild,
        CompilationKind::Ninja,
    ] {
        assert!(
            kind_produces_transferable_artifacts(Some(kind)),
            "{kind:?} must be artifact-producing"
        );
    }
    // Test/diagnostic kinds stream their results; no required artifact.
    for kind in [
        CompilationKind::CargoTest,
        CompilationKind::CargoNextest,
        CompilationKind::CargoBench,
        CompilationKind::CargoCheck,
        CompilationKind::CargoClippy,
        CompilationKind::BunTest,
        CompilationKind::BunTypecheck,
    ] {
        assert!(
            !kind_produces_transferable_artifacts(Some(kind)),
            "{kind:?} must NOT be treated as artifact-producing"
        );
    }
    assert!(!kind_produces_transferable_artifacts(None));
}

#[test]
fn test_job_admission_is_never_classifier_produced() {
    let _guard = test_guard!();
    // bd-bu3fb regression guard: `CompilationKind::Job` exists ONLY for the
    // explicit `rch exec --job` admission flag. The classifier (and therefore
    // the PreToolUse hook, which only ever delegates what classify_command
    // intercepts) must never produce it — otherwise every non-compilation
    // command an agent runs could be silently shipped to a remote worker.
    let commands = [
        // Ordinary non-compilation commands.
        "ls -la",
        "git status",
        "git push origin main",
        "pytest -x -q",
        "python3 script.py",
        "echo hello > out.txt",
        "curl https://example.com",
        "grep -rn TODO src/",
        "rm build/output.o",
        // Bun package management / execution: explicitly local per AGENTS.md.
        "bun install",
        "bun add left-pad",
        "bun remove left-pad",
        "bun run dev",
        "bun build ./index.ts",
        "bun x prettier .",
        "bunx prettier .",
        "bun test --watch",
        // Nix interactive/mutating forms: local by design.
        "nix develop",
        "nix run .#foo",
        "nix repl",
        "nix profile list",
        "nix flake update",
        "nix store gc",
        "nix-env -iA nixpkgs.hello",
        // Package management / watch / piped / backgrounded patterns.
        "cargo install rch",
        "cargo clean",
        "cargo build --watch",
        "make test | tee log.txt",
        "cmake --build build &",
        "bash -lc \"cargo test && cargo test\"",
        // Even genuine compilations must classify as their OWN kind, never Job.
        "cargo build --release",
        "cargo test --workspace",
        "go test ./...",
        "tsc --noEmit",
        "nix build .#default",
    ];
    for cmd in commands {
        let classification = classify_command(cmd);
        assert_ne!(
            classification.kind,
            Some(CompilationKind::Job),
            "classifier produced job admission for `{cmd}` — the hook would \
             auto-delegate a command it did not intercept"
        );
    }
}

#[test]
fn test_job_kind_pipeline_contract() {
    let _guard = test_guard!();
    // A job carries no runtime gate: any worker may take it.
    assert_eq!(
        required_runtime_for_kind(Some(CompilationKind::Job)),
        RequiredRuntime::None
    );
    // Jobs have no artifact contract in this phase: nothing is synced back and
    // a sync-back miss can never fail the invocation.
    assert!(get_artifact_patterns(Some(CompilationKind::Job), None).is_empty());
    assert!(get_project_artifact_patterns(Some(CompilationKind::Job), None, false).is_empty());
    assert!(get_project_artifact_patterns(Some(CompilationKind::Job), None, true).is_empty());
    assert!(get_custom_target_artifact_patterns(Some(CompilationKind::Job), None).is_empty());
    assert!(!kind_produces_transferable_artifacts(Some(
        CompilationKind::Job
    )));
    // And it is not mistaken for a test kind (cache affinity / record_build).
    assert!(!CompilationKind::Job.is_test_command());
}

#[test]
fn test_validate_job_result_dirs_accepts_relative_paths_and_dedupes() {
    let _guard = test_guard!();
    let validated = validate_job_result_dirs(vec![
        PathBuf::from("results/shard-a"),
        PathBuf::from("./fuzz/corpus"),
        // Duplicate (after `./` normalization) must collapse, preserving the
        // first occurrence's position.
        PathBuf::from("results/shard-a"),
    ])
    .expect("valid result dirs");
    assert_eq!(
        validated,
        vec![
            PathBuf::from("results/shard-a"),
            PathBuf::from("fuzz/corpus"),
        ],
        "result dirs must normalize `.` segments and dedupe"
    );
}

#[test]
fn test_validate_job_result_dirs_rejects_unsafe_paths() {
    let _guard = test_guard!();
    let unsafe_inputs = [
        PathBuf::from("../escape"),
        PathBuf::from("results/../../escape"),
        PathBuf::from("/absolute/path"),
        PathBuf::from(r"back\slash"),
        PathBuf::from("results/café"),
        PathBuf::new(),
    ];
    for input in unsafe_inputs {
        assert!(
            validate_job_result_dirs(vec![input.clone()]).is_err(),
            "unsafe result dir {:?} must be rejected before any transfer",
            input
        );
    }
}

#[test]
fn test_add_cargo_isolation_skips_non_cargo_commands() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("test-worker");

    // Test non-cargo command is unchanged
    let non_cargo_command = "echo hello world";
    let isolated = add_cargo_isolation(non_cargo_command, &worker_id, false);

    assert_eq!(isolated, non_cargo_command);
    assert!(!isolated.contains("CARGO_HOME"));
}

#[test]
fn test_add_cargo_isolation_handles_complex_cargo_commands() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("worker-123");

    // Test complex cargo command with environment variables and arguments
    let complex_command =
        "cd /some/path && RUSTFLAGS=\"-C target-cpu=native\" cargo test --release --features=foo";
    let isolated = add_cargo_isolation(complex_command, &worker_id, true);

    assert!(isolated.starts_with("sh -c "));
    assert!(
        !isolated.contains("/tmp/rch-cargo-cache-"),
        "must not hardcode /tmp: {isolated}"
    );
    assert!(isolated.contains("mkdir -p \"${RCH_CH_BASE}/rch-cargo-cache-worker-123\""));
    assert!(isolated.contains("CARGO_HOME=\"${RCH_CH_BASE}/rch-cargo-cache-worker-123\""));
    assert!(isolated.contains(
        "cd /some/path && RUSTFLAGS=\"-C target-cpu=native\" cargo test --release --features=foo"
    ));
    // The durable cache must never be deleted by the job wrapper (issue #42).
    assert!(!isolated.contains("rch-cargo-cache-worker-123/ "));
    assert!(!isolated.contains("rm "));
}

#[test]
fn test_add_cargo_isolation_survives_timeout_prefix_and_preserves_status() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("timeout-worker");
    let isolated = add_cargo_isolation("printf cargo >/dev/null; exit 42", &worker_id, true);
    let status = std::process::Command::new("sh") // ubs:ignore — executes the fixed isolation-wrapper regression command above.
        .arg("-c")
        .arg(format!(
            "timeout --foreground --preserve-status 5 {}",
            isolated
        ))
        .status()
        .expect("timeout-wrapped isolated command should execute");

    assert_eq!(
        status.code(),
        Some(42),
        "timeout must execute the shell wrapper and preserve the command status"
    );
}

#[test]
fn test_add_cargo_isolation_repairs_dangling_registry_link() {
    // bd-hiu2v: a cache whose `registry` link points at a reclaimed
    // ~/.cargo/registry made every crates.io fetch fail with EEXIST.
    let _guard = test_guard!();
    let base = tempfile::tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let worker_id = rch_common::WorkerId::new("dangling-worker");
    let cache = base_path.join("rch-cargo-cache-dangling-worker");
    std::fs::create_dir_all(&cache).unwrap();
    let reclaimed = base_path.join("reclaimed-account-registry");
    std::os::unix::fs::symlink(&reclaimed, cache.join("registry")).unwrap();
    assert!(!cache.join("registry").exists(), "fixture link must dangle");

    let isolated = add_cargo_isolation(
        "printf cargo >/dev/null; test -d \"$CARGO_HOME/registry\" && touch \"$CARGO_HOME/registry/ok\"",
        &worker_id,
        true,
    );
    let status = std::process::Command::new("sh") // ubs:ignore — executes the fixed isolation wrapper above.
        .arg("-c")
        .arg(&isolated)
        .env("TMPDIR", &base_path)
        // Under `rch exec` the test inherits the worker's own cache base;
        // clear it so the wrapper resolves the fixture base from TMPDIR.
        .env_remove(rch_common::RCH_CARGO_HOME_BASE_VAR)
        .status()
        .expect("isolated command should execute");

    assert!(
        status.success(),
        "dangling registry link was not repaired: {status:?}"
    );
    assert!(
        std::fs::symlink_metadata(cache.join("registry"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the operator's link is kept, not replaced"
    );
    assert!(
        reclaimed.join("ok").exists(),
        "writes land in the recreated link target"
    );
}

/// bd-c7rgk: the shared cache kept Git data that no build used for one to three
/// months. This runs the real Cargo, which takes the date from a variable.
#[test]
fn test_add_cargo_isolation_makes_cargo_drop_git_data_unused_for_two_weeks() {
    let _guard = test_guard!();
    let run = |command: &mut std::process::Command| {
        let output = command.output().unwrap(); // ubs:ignore — fixed Git and Cargo commands of this test.
        assert!(output.status.success(), "{command:?}: {output:?}");
    };
    let folder = tempfile::tempdir().unwrap();
    let base = folder.path().canonicalize().unwrap();
    let cache = base.join("rch-cargo-cache-trim-worker");
    // Three projects, each with a Git dependency of its own.
    for name in ["old", "recent", "today"] {
        let dependency = base.join("dependencies").join(name);
        for root in [&dependency, &base.join(name)] {
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::write(root.join("src/lib.rs"), "").unwrap();
        }
        std::fs::write(
            dependency.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        for arguments in [
            &["init", "-q"][..],
            &["add", "."],
            &["commit", "-q", "--no-gpg-sign", "-m", "dependency"],
        ] {
            run(std::process::Command::new("git")
                .args(["-c", "user.name=rch", "-c", "user.email=rch@localhost"])
                .args(arguments)
                .current_dir(&dependency));
        }
        std::fs::write(
            base.join(name).join("Cargo.toml"),
            format!(
                "[package]\nname = \"uses-{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n{name} = {{ git = \"file://{}\" }}\n[workspace]\n",
                dependency.display()
            ),
        )
        .unwrap();
    }
    let path = std::env::join_paths(
        std::iter::once(Path::new(env!("CARGO")).parent().unwrap().to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ),
    )
    .unwrap();
    let today = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let fetch = |project: &str, day: i64, command: &str| {
        let mut shell = std::process::Command::new("sh");
        shell
            .arg("-c")
            .arg(add_cargo_isolation(
                command,
                &WorkerId::new("trim-worker"),
                true,
            ))
            .current_dir(base.join(project))
            .env("PATH", &path)
            .env("TMPDIR", &base)
            .env(
                "__CARGO_TEST_LAST_USE_NOW",
                (today + day * 24 * 60 * 60).to_string(),
            );
        // What rch set for the build that runs this test.
        for name in [
            rch_common::RCH_CARGO_HOME_BASE_VAR,
            "CARGO_NET_OFFLINE",
            "CARGO_UNSTABLE_GC",
            "CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_CO_AGE",
            "CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_DB_AGE",
        ] {
            shell.env_remove(name);
        }
        run(&mut shell);
    };
    let kept = || {
        let names = |folder: &str| {
            let mut names: Vec<_> = std::fs::read_dir(cache.join(folder))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| !name.contains('.'))
                .map(|name| name.split_once('-').unwrap().0.to_owned())
                .collect();
            names.sort();
            names.join(" ")
        };
        assert_eq!(names("git/db"), names("git/checkouts"));
        names("git/db")
    };

    fetch("old", -15, "cargo fetch");
    fetch("recent", -5, "cargo fetch");
    assert_eq!(kept(), "old recent");
    // Cargo trims nothing while another build holds the cache.
    let build = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cache.join(".package-cache-mutate"))
        .unwrap();
    build.lock_shared().unwrap();
    fetch("today", 0, "cargo fetch");
    assert_eq!(kept(), "old recent today");
    drop(build);
    // A command with a CARGO_HOME of its own keeps Cargo's longer ages.
    fetch("today", 0, "CARGO_HOME=\"$CARGO_HOME\" cargo fetch");
    assert_eq!(kept(), "old recent today");
    // So does a folder that other Cargo homes share.
    std::fs::rename(cache.join("git"), base.join("shared-git")).unwrap();
    std::os::unix::fs::symlink(base.join("shared-git"), cache.join("git")).unwrap();
    fetch("today", 2, "cargo fetch");
    assert_eq!(kept(), "old recent today");
    std::fs::remove_file(cache.join("git")).unwrap();
    std::fs::rename(base.join("shared-git"), cache.join("git")).unwrap();

    fetch("today", 4, "cargo fetch");
    assert_eq!(kept(), "recent today");
    fetch("recent", 4, "cargo fetch --offline");
}

#[test]
fn test_remote_cargo_target_dir_name_is_unique_and_path_safe() {
    let _guard = test_guard!();
    let worker_id = rch_common::WorkerId::new("worker/with spaces");
    let first = remote_cargo_target_dir_name(Some(42), &worker_id);
    let second = remote_cargo_target_dir_name(Some(42), &worker_id);

    assert!(first.starts_with(".rch-target-worker-with-spaces-job-42-"));
    assert!(!first.contains('/'));
    assert!(!first.contains(' '));
    assert_ne!(first, second);
}

#[test]
fn test_parse_stale_target_reap_idle_hours() {
    // Default when unset or unparseable.
    assert_eq!(parse_stale_target_reap_idle_hours(None), 12);
    assert_eq!(
        parse_stale_target_reap_idle_hours(Some("not-a-number".into())),
        12
    );
    assert_eq!(parse_stale_target_reap_idle_hours(Some(String::new())), 12);
    // Honors a valid override (with surrounding whitespace).
    assert_eq!(parse_stale_target_reap_idle_hours(Some("24".into())), 24);
    assert_eq!(parse_stale_target_reap_idle_hours(Some("  6 ".into())), 6);
    // Floors at 1h so a misconfiguration can never reap a live cache.
    assert_eq!(parse_stale_target_reap_idle_hours(Some("0".into())), 1);
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_reads_env_without_allowlist() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/tmp/rch"),
        &reporter,
        |_| Some("/tmp/rch-target-no-allowlist".to_string()),
        None,
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from("/tmp/rch-target-no-allowlist"))
    );
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_defaults_for_cargo() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| None,
        None,
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from(
            "/data/projects/remote_compilation_helper/target"
        ))
    );
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_ignores_non_cargo() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::BunTest),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| Some("/tmp/should-not-forward".to_string()),
        None,
    );

    assert!(resolved.is_none());
}

#[test]
fn test_direct_rustc_does_not_forward_cargo_target_dir() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    for command in [
        "rustc main.rs",
        "env CARGO_TARGET_DIR=/tmp/foreign-target rustc main.rs",
        "CARGO_TARGET_DIR=/tmp/foreign-target rustc main.rs --out-dir products",
    ] {
        let tokens = shell_words::split(command).unwrap();
        assert!(
            resolve_forwarded_cargo_target_dir_with_lookup(
                Some(CompilationKind::Rustc),
                Path::new("/data/projects/remote_compilation_helper"),
                &reporter,
                |_| panic!("direct rustc must not consult the ambient Cargo target"),
                Some(&tokens),
            )
            .is_none(),
            "{command}"
        );
    }
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_resolves_relative_path() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| Some("tmp/custom-target".to_string()),
        None,
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from(
            "/data/projects/remote_compilation_helper/tmp/custom-target"
        ))
    );
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_extracts_env_wrapper_assignment() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "env".to_string(),
        "-u".to_string(),
        "RUST_LOG".to_string(),
        "RUST_BACKTRACE=1".to_string(),
        "CARGO_TARGET_DIR=/data/projects/custom-target".to_string(),
        "cargo".to_string(),
        "check".to_string(),
    ];
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| Some("/tmp/env-should-lose-to-command".to_string()),
        Some(&command_tokens),
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from("/data/projects/custom-target"))
    );
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_extracts_inline_assignment() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "CARGO_TARGET_DIR=.rch-target-inline".to_string(),
        "cargo".to_string(),
        "build".to_string(),
    ];
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| None,
        Some(&command_tokens),
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from(
            "/data/projects/remote_compilation_helper/.rch-target-inline"
        ))
    );
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_extracts_target_dir_flag() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--target-dir".to_string(),
        "/data/tmp/rch-target-flag".to_string(),
        "--release".to_string(),
    ];
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoBuild),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| None,
        Some(&command_tokens),
    );

    assert_eq!(resolved, Some(PathBuf::from("/data/tmp/rch-target-flag")));
}

#[test]
fn test_resolve_forwarded_cargo_target_dir_extracts_target_dir_equals_flag() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--target-dir=/data/tmp/rch-target-equals".to_string(),
    ];
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoCheck),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| None,
        Some(&command_tokens),
    );

    assert_eq!(resolved, Some(PathBuf::from("/data/tmp/rch-target-equals")));
}

#[test]
fn test_rewrite_cargo_target_dir_command_for_remote_strips_inline_assignment() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "env".to_string(),
        "-u".to_string(),
        "RUST_LOG".to_string(),
        "RUST_BACKTRACE=1".to_string(),
        "CARGO_TARGET_DIR=/data/projects/custom-target".to_string(),
        "cargo".to_string(),
        "build".to_string(),
        "--release".to_string(),
    ];

    let rewritten = rewrite_cargo_target_dir_command_for_remote(
        "env -u RUST_LOG RUST_BACKTRACE=1 CARGO_TARGET_DIR=/data/projects/custom-target cargo build --release",
        Some(&command_tokens),
        Some(&PathBuf::from("/data/projects/custom-target")),
        &reporter,
    );

    assert_eq!(
        rewritten,
        "env -u RUST_LOG 'RUST_BACKTRACE=1' cargo build --release"
    );
    assert!(!rewritten.contains("CARGO_TARGET_DIR=/data/projects/custom-target"));
}

#[test]
fn test_rewrite_cargo_target_dir_command_for_remote_strips_target_dir_flag() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--target-dir".to_string(),
        "/data/tmp/rch-target-flag".to_string(),
        "--release".to_string(),
    ];

    let rewritten = rewrite_cargo_target_dir_command_for_remote(
        "cargo build --target-dir /data/tmp/rch-target-flag --release",
        Some(&command_tokens),
        Some(&PathBuf::from("/data/tmp/rch-target-flag")),
        &reporter,
    );

    assert_eq!(rewritten, "cargo build --release");
    assert!(!rewritten.contains("--target-dir"));
    assert!(!rewritten.contains("/data/tmp/rch-target-flag"));
}

#[test]
fn test_rewrite_cargo_target_dir_command_for_remote_strips_target_dir_equals_flag() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--target-dir=/data/tmp/rch-target-equals".to_string(),
        "--workspace".to_string(),
    ];

    let rewritten = rewrite_cargo_target_dir_command_for_remote(
        "cargo check --target-dir=/data/tmp/rch-target-equals --workspace",
        Some(&command_tokens),
        Some(&PathBuf::from("/data/tmp/rch-target-equals")),
        &reporter,
    );

    assert_eq!(rewritten, "cargo check --workspace");
    assert!(!rewritten.contains("--target-dir"));
    assert!(!rewritten.contains("/data/tmp/rch-target-equals"));
}

#[test]
fn test_cargo_target_dir_scanner_ignores_args_after_delimiter() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "test".to_string(),
        "--".to_string(),
        "--target-dir".to_string(),
        "test-filter".to_string(),
    ];
    let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
        Some(CompilationKind::CargoTest),
        Path::new("/data/projects/remote_compilation_helper"),
        &reporter,
        |_| None,
        Some(&command_tokens),
    );
    let rewritten = rewrite_cargo_target_dir_command_for_remote(
        "cargo test -- --target-dir test-filter",
        Some(&command_tokens),
        Some(&PathBuf::from(
            "/data/projects/remote_compilation_helper/target",
        )),
        &reporter,
    );

    assert_eq!(
        resolved,
        Some(PathBuf::from(
            "/data/projects/remote_compilation_helper/target"
        ))
    );
    assert_eq!(rewritten, "cargo test -- --target-dir test-filter");
}

#[test]
fn test_rewrite_cargo_target_dir_command_preserves_args_after_delimiter() {
    let _guard = test_guard!();
    let reporter = HookReporter::new(OutputVisibility::Verbose);
    let command_tokens = vec![
        "cargo".to_string(),
        "test".to_string(),
        "--target-dir".to_string(),
        "/data/tmp/rch-target-flag".to_string(),
        "--".to_string(),
        "--nocapture".to_string(),
    ];

    let rewritten = rewrite_cargo_target_dir_command_for_remote(
        "cargo test --target-dir /data/tmp/rch-target-flag -- --nocapture",
        Some(&command_tokens),
        Some(&PathBuf::from("/data/tmp/rch-target-flag")),
        &reporter,
    );

    assert_eq!(rewritten, "cargo test -- --nocapture");
}

fn env_key_strategy() -> impl Strategy<Value = String> {
    prop::string::string_regex("[A-Z_][A-Z0-9_]{0,16}")
        .expect("valid env key regex")
        .prop_filter("not the target dir key under test", |key| {
            key != "CARGO_TARGET_DIR"
        })
}

fn shell_safe_value_strategy() -> impl Strategy<Value = String> {
    prop::string::string_regex("[A-Za-z0-9_./:+-]{0,40}").expect("valid env value regex")
}

fn relative_target_dir_strategy() -> impl Strategy<Value = String> {
    prop::string::string_regex("[A-Za-z0-9_.-]{1,16}(/[A-Za-z0-9_.-]{1,16}){0,2}")
        .expect("valid relative path regex")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn env_prefix_target_dir_parser_round_trips_and_rewrites(
        target_dir in relative_target_dir_strategy(),
        extra_envs in prop::collection::vec((env_key_strategy(), shell_safe_value_strategy()), 0..4),
        cargo_subcommand in prop_oneof![
            Just("build".to_string()),
            Just("check".to_string()),
            Just("test".to_string()),
            Just("clippy".to_string()),
        ],
    ) {
        let _guard = test_guard!();
        let reporter = HookReporter::new(OutputVisibility::Verbose);
        let mut tokens = vec!["env".to_string()];
        for (key, value) in &extra_envs {
            tokens.push(format!("{key}={value}"));
        }
        tokens.push(format!("CARGO_TARGET_DIR={target_dir}"));
        tokens.push("cargo".to_string());
        tokens.push(cargo_subcommand);
        tokens.push("--release".to_string());

        let command = join_exec_command(&tokens);
        let parsed = parse_command_tokens(&command, &reporter).expect("joined command should parse");
        prop_assert_eq!(&parsed, &tokens);
        prop_assert_eq!(
            extract_cargo_target_dir_from_command_tokens(&parsed),
            Some(target_dir.clone())
        );

        let invocation_cwd = Path::new("/tmp/rch-proptest-project");
        let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
            Some(CompilationKind::CargoBuild),
            invocation_cwd,
            &reporter,
            |_| Some("/tmp/ambient-target".to_string()),
            Some(&parsed),
        );
        let expected_resolved = Some(invocation_cwd.join(&target_dir));
        prop_assert_eq!(resolved.as_ref(), expected_resolved.as_ref());

        let rewritten = rewrite_cargo_target_dir_command_for_remote(
            &command,
            Some(&parsed),
            resolved.as_ref(),
            &reporter,
        );
        prop_assert!(!rewritten.contains("CARGO_TARGET_DIR="));
        let rewritten_tokens = parse_command_tokens(&rewritten, &reporter)
            .expect("rewritten command should remain parseable");
        prop_assert_eq!(rewritten_tokens.first().map(String::as_str), Some("env"));
        for (key, value) in &extra_envs {
            let expected_assignment = format!("{key}={value}");
            prop_assert!(
                rewritten_tokens.contains(&expected_assignment),
                "rewritten command dropped env assignment {expected_assignment:?}"
            );
        }
        prop_assert!(rewritten_tokens.iter().any(|token| token == "cargo"));
    }

    #[test]
    fn env_prefix_helpers_do_not_panic_on_arbitrary_command_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..192),
    ) {
        let _guard = test_guard!();
        let reporter = HookReporter::new(OutputVisibility::Verbose);
        let command = String::from_utf8_lossy(&bytes).into_owned();

        if let Some(tokens) = parse_command_tokens(&command, &reporter) {
            let _ = extract_cargo_target_dir_from_command_tokens(&tokens);
            let _ = strip_cargo_target_dir_assignments_from_command_tokens(&tokens);
            let _ = strip_cargo_target_dir_flags_from_command_tokens(&tokens);

            let rewritten = rewrite_cargo_target_dir_command_for_remote(
                &command,
                Some(&tokens),
                Some(&PathBuf::from("/tmp/rch-proptest-target")),
                &reporter,
            );
            prop_assert!(
                parse_command_tokens(&rewritten, &reporter).is_some(),
                "parsed command rewrote to an unparsable command: {rewritten:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_collect_repo_updater_roots_and_specs_filters_to_git_roots_with_origin() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir should be creatable");
    let with_origin = temp_dir.path().join("with_origin");
    let duplicate_origin = temp_dir.path().join("duplicate_origin");
    let without_origin = temp_dir.path().join("without_origin");
    let not_git = temp_dir.path().join("not_git");

    std::fs::create_dir_all(&with_origin).expect("create with_origin");
    std::fs::create_dir_all(&duplicate_origin).expect("create duplicate_origin");
    std::fs::create_dir_all(&without_origin).expect("create without_origin");
    std::fs::create_dir_all(&not_git).expect("create not_git");

    // Make the fixture hermetic. This test needs `not_git` to be genuinely
    // outside any repository, and it has always *assumed* that a temp dir is —
    // but never enforced it. rch rewrites TMPDIR into the project directory, so
    // under rch's own execution the temp dir lands INSIDE this repository's git
    // tree; git-root discovery then correctly walks up, finds the enclosing
    // repo, and `not_git` stops looking like a non-repo. Initialising the temp
    // root gives discovery a boundary to stop at, so the fixture means what it
    // says wherever TMPDIR happens to point. The boundary repo has no origin, so
    // it is filtered by the origin rule and never appears in the expectation.
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(temp_dir.path())
        .arg("init")
        .arg("-q")
        .status()
        .expect("git init should run for the fixture boundary");
    assert!(
        status.success(),
        "git init should succeed for the fixture boundary at {}",
        temp_dir.path().display()
    );

    for repo in [&with_origin, &duplicate_origin, &without_origin] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .arg("init")
            .arg("-q")
            .status()
            .expect("git init should run");
        assert!(
            status.success(),
            "git init should succeed for {}",
            repo.display()
        );
    }

    let origin_url = "git@github.com:example/repo-with-origin.git";
    for repo in [&with_origin, &duplicate_origin] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .arg("remote")
            .arg("add")
            .arg("origin")
            .arg(origin_url)
            .status()
            .expect("git remote add should run");
        assert!(
            status.success(),
            "git remote add should succeed for {}",
            repo.display()
        );
    }

    let collected = collect_repo_updater_roots_and_specs(&[
        with_origin.clone(),
        without_origin.clone(),
        not_git.clone(),
        duplicate_origin.clone(),
    ])
    .await;

    assert_eq!(
        collected.roots,
        vec![with_origin.clone(), duplicate_origin.clone()]
    );
    assert_eq!(collected.specs, vec![origin_url.to_string()]);
}

#[test]
fn test_auto_tune_repo_updater_contract_autoseeds_allowlist_and_mode() {
    let _guard = test_guard!();
    let mut contract = RepoUpdaterAdapterContract::default();
    let repo_specs = vec!["github.com/example/repo".to_string()];
    let auth_context = RepoUpdaterAuthContext {
        source: RepoUpdaterCredentialSource::SshAgent,
        credential_id: "ssh-agent".to_string(), // ubs:ignore — public credential-source label, not a credential.
        issued_at_unix_ms: 1_700_000_000_000,
        expires_at_unix_ms: 1_700_000_060_000,
        granted_scopes: vec![],
        revoked: false,
        verified_hosts: vec![],
    };
    let reporter = HookReporter::new(OutputVisibility::None);

    auto_tune_repo_updater_contract(
        &mut contract,
        &repo_specs,
        Some(&auth_context),
        false,
        false,
        &reporter,
    );

    assert_eq!(contract.trust_policy.allowlisted_repo_specs, repo_specs);
    assert_eq!(
        contract.auth_policy.mode,
        RepoUpdaterAuthMode::InheritEnvironment
    );
}

#[test]
fn test_hydrate_repo_updater_auth_context_defaults_populates_required_fields() {
    let _guard = test_guard!();
    let contract = RepoUpdaterAdapterContract::default();
    let now_ms = 1_700_000_000_000_i64;
    let mut auth_context = RepoUpdaterAuthContext {
        source: RepoUpdaterCredentialSource::TokenEnv,
        credential_id: String::new(),
        issued_at_unix_ms: 0,
        expires_at_unix_ms: 0,
        granted_scopes: vec![],
        revoked: false,
        verified_hosts: vec![],
    };

    hydrate_repo_updater_auth_context_defaults(&mut auth_context, now_ms, &contract);

    assert_eq!(auth_context.credential_id, "token-env");
    assert!(auth_context.issued_at_unix_ms > 0);
    assert!(auth_context.issued_at_unix_ms <= now_ms);
    assert!(auth_context.expires_at_unix_ms > now_ms);
    assert_eq!(
        auth_context.granted_scopes,
        contract.auth_policy.required_scopes
    );
    assert_eq!(
        auth_context.verified_hosts.len(),
        contract.auth_policy.trusted_host_identities.len()
    );
}

#[test]
fn test_infer_repo_updater_auth_context_returns_none_without_local_auth() {
    let _guard = test_guard!();
    assert!(
        infer_repo_updater_auth_context_with_env_lookup(1_700_000_000_000, |_| false).is_none()
    );
}

#[test]
fn test_infer_repo_updater_auth_context_uses_token_env_when_present() {
    let _guard = test_guard!();
    let auth_context =
        infer_repo_updater_auth_context_with_env_lookup(1_700_000_000_000, |key| key == "GH_TOKEN") // ubs:ignore — compares an environment variable name, never its secret value.
            .expect("token env should infer auth context");
    assert_eq!(auth_context.source, RepoUpdaterCredentialSource::TokenEnv);
    assert_eq!(auth_context.credential_id, "env:GH_TOKEN");
    assert_eq!(auth_context.granted_scopes, vec!["repo:read".to_string()]);
}

#[test]
fn test_repo_updater_command_name_is_stable() {
    let _guard = test_guard!();
    assert_eq!(
        repo_updater_command_name(RepoUpdaterAdapterCommand::SyncApply),
        "sync-apply"
    );
    assert_eq!(
        repo_updater_command_name(RepoUpdaterAdapterCommand::SyncDryRun),
        "sync-dry-run"
    );
    assert_eq!(
        repo_updater_command_name(RepoUpdaterAdapterCommand::StatusNoFetch),
        "status-no-fetch"
    );
}

#[test]
fn test_build_repo_sync_idempotency_key_for_command_distinguishes_commands() {
    let _guard = test_guard!();
    let worker_id = WorkerId::new("worker-a");
    let sync_roots = vec![
        PathBuf::from("/data/projects/repo-a"),
        PathBuf::from("/data/projects/repo-b"),
    ];

    let apply_key = build_repo_sync_idempotency_key_for_command(
        &worker_id,
        &sync_roots,
        RepoUpdaterAdapterCommand::SyncApply,
    );
    let dry_run_key = build_repo_sync_idempotency_key_for_command(
        &worker_id,
        &sync_roots,
        RepoUpdaterAdapterCommand::SyncDryRun,
    );
    let status_key = build_repo_sync_idempotency_key_for_command(
        &worker_id,
        &sync_roots,
        RepoUpdaterAdapterCommand::StatusNoFetch,
    );

    assert_ne!(apply_key, dry_run_key);
    assert_ne!(dry_run_key, status_key);
    assert_ne!(apply_key, status_key);
    assert!(apply_key.starts_with("rch-repo-sync-"));
}

#[test]
fn test_build_remote_dependency_preflight_command_empty_roots() {
    let _guard = test_guard!();
    assert!(build_remote_dependency_preflight_command(&[]).is_none());
}

#[test]
fn test_build_remote_dependency_preflight_command_separates_checks() {
    let _guard = test_guard!();
    let checks = vec![
        DependencyPreflightCheck {
            root: "/data/projects/repo-a".to_string(),
            manifest: "/data/projects/repo-a/Cargo.toml".to_string(),
            required_path: "/data/projects/repo-a/Cargo.toml".to_string(),
            required_kind: "manifest",
            is_primary: true,
        },
        DependencyPreflightCheck {
            root: "/data/projects/repo-b".to_string(),
            manifest: "/data/projects/repo-b/Cargo.toml".to_string(),
            required_path: "/data/projects/repo-b/src/lib.rs".to_string(),
            required_kind: "source_entrypoint",
            is_primary: false,
        },
    ];

    let command =
        build_remote_dependency_preflight_command(&checks).expect("command should be constructed");

    assert!(
        command.contains("for required in "),
        "generated command must batch paths through one bounded shell loop"
    );
    assert!(
        !command.contains("fi if ["),
        "generated command must not concatenate checks without separator"
    );
    assert!(
        command.contains("RCH_DEP_PRESENT:"),
        "generated command must emit structured present marker"
    );
    assert!(
        command.contains("RCH_DEP_MISSING:"),
        "generated command must emit structured missing marker"
    );
}

#[test]
fn test_windows_offload_control_commands_use_stdin_script_transport() {
    let _guard = test_guard!();
    let script = "for required in 'C:/rch/app/Cargo.toml'; do test -f \"$required\"; done";

    let mut windows = make_test_worker_config("worker-windows-control-plane");
    windows.tags.push("os:windows".to_string());
    let (remote_arg, stdin_payload) = offload_remote_command_transport(&windows, script);
    assert_eq!(remote_arg, "sh -s");
    assert_eq!(stdin_payload, Some(script.as_bytes()));

    let posix = make_test_worker_config("worker-posix-control-plane");
    let (remote_arg, stdin_payload) = offload_remote_command_transport(&posix, script);
    assert_eq!(remote_arg, script);
    assert!(stdin_payload.is_none());
}

#[test]
fn test_build_remote_dependency_preflight_command_covers_large_workspaces() {
    let _guard = test_guard!();
    let checks = (0..2119)
        .map(|idx| DependencyPreflightCheck {
            root: "/data/projects/big".to_string(),
            manifest: "/data/projects/big/Cargo.toml".to_string(),
            required_path: format!("/data/projects/big/tests/case_{idx}.rs"),
            required_kind: "source_entrypoint",
            is_primary: true,
        })
        .collect::<Vec<_>>();

    let command = build_remote_dependency_preflight_command(&checks).unwrap();
    for check in &checks {
        assert!(command.contains(&check.required_path));
    }
}

#[test]
fn test_dependency_preflight_timeout_retains_total_probe_budget() {
    for (paths, seconds) in [(0, 20), (1, 20), (128, 20), (129, 40), (2119, 340)] {
        assert_eq!(
            dependency_preflight_timeout(paths),
            Duration::from_secs(seconds)
        );
    }
    assert!(dependency_preflight_timeout(usize::MAX) >= Duration::from_secs(340));
}

#[test]
fn test_synced_dependency_preflight_checks_use_remote_paths() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let package_root = temp_dir.path().join("package");
    std::fs::create_dir_all(package_root.join("src")).expect("create package src");
    std::fs::write(
        package_root.join("Cargo.toml"),
        r#"[package]
name = "package"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write manifest");
    std::fs::write(package_root.join("src/lib.rs"), "pub fn package() {}\n").expect("write lib");

    let root_outcomes = vec![
        (
            SyncClosurePlanEntry {
                local_root: package_root,
                remote_root: "/data/projects/frankenterm".to_string(),
                project_id: "frankenterm".to_string(),
                root_hash: "hash-primary".to_string(),
                is_primary: true,
                mode: SyncClosureMode::Full,
            },
            SyncRootOutcome::Synced,
        ),
        (
            SyncClosurePlanEntry {
                local_root: PathBuf::from("/Users/jemanuel/projects/frankentui"),
                remote_root: "/data/projects/frankentui".to_string(),
                project_id: "frankentui".to_string(),
                root_hash: "hash-dep".to_string(),
                is_primary: false,
                mode: SyncClosureMode::Full,
            },
            SyncRootOutcome::Failed {
                error: "no sync".to_string(),
            },
        ),
    ];

    let synced = synced_dependency_preflight_checks(&root_outcomes);
    let required_paths = synced
        .iter()
        .map(|check| check.required_path.as_str())
        .collect::<Vec<_>>();
    assert!(required_paths.contains(&"/data/projects/frankenterm/Cargo.toml"));
    assert!(required_paths.contains(&"/data/projects/frankenterm/src/lib.rs"));
    assert!(
        !required_paths
            .iter()
            .any(|path| path.starts_with("/data/projects/frankentui")),
        "failed roots must not be probed as freshly synced"
    );
}

#[test]
fn test_parse_dependency_preflight_probe_output_extracts_markers() {
    let _guard = test_guard!();
    let stdout = "\
RCH_DEP_PRESENT:/data/projects/a/Cargo.toml
noise
RCH_DEP_MISSING:/data/projects/b/Cargo.toml
RCH_DEP_PRESENT:/data/projects/c/Cargo.toml
";

    let (present, missing) = parse_dependency_preflight_probe_output(stdout);

    assert_eq!(present.len(), 2);
    assert_eq!(missing.len(), 1);
    assert!(present.contains("/data/projects/a/Cargo.toml"));
    assert!(present.contains("/data/projects/c/Cargo.toml"));
    assert!(missing.contains("/data/projects/b/Cargo.toml"));
}

#[test]
fn test_dependency_preflight_error_codes_match_public_catalog() {
    let _guard = test_guard!();
    assert_eq!(
        DEPENDENCY_PREFLIGHT_CODE_MISSING,
        ErrorCode::DependencyPreflightMissing.code_string().as_str()
    );
    assert_eq!(
        DEPENDENCY_PREFLIGHT_CODE_STALE,
        ErrorCode::DependencyPreflightStale.code_string().as_str()
    );
    assert_eq!(
        DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
        ErrorCode::DependencyPreflightUnknown.code_string().as_str()
    );
    assert_eq!(
        DEPENDENCY_PREFLIGHT_CODE_POLICY,
        ErrorCode::DependencyPreflightPolicyViolation
            .code_string()
            .as_str()
    );
    assert_eq!(
        DEPENDENCY_PREFLIGHT_CODE_TIMEOUT,
        ErrorCode::DependencyPreflightTimeout.code_string().as_str()
    );
    assert_ne!(
        DEPENDENCY_PREFLIGHT_CODE_MISSING,
        ErrorCode::CancelSlotLeak.code_string().as_str(),
        "dependency preflight must not reuse the cancellation slot-leak code"
    );
}

fn make_sync_entry(root: &str, is_primary: bool) -> SyncClosurePlanEntry {
    SyncClosurePlanEntry {
        local_root: PathBuf::from(root),
        remote_root: root.to_string(),
        project_id: format!("id-{}", root.replace('/', "_")),
        root_hash: format!("hash-{}", root.replace('/', "_")),
        is_primary,
        mode: SyncClosureMode::Full,
    }
}

fn make_test_worker_config(id: &str) -> WorkerConfig {
    WorkerConfig {
        id: WorkerId::new(id),
        host: "worker.host".to_string(),
        user: "ubuntu".to_string(),
        identity_file: "~/.ssh/id_ed25519".to_string(),
        remote_base: None,
        total_slots: 8,
        priority: 100,
        tags: Vec::new(),
        tools: Vec::new(),
    }
}

fn make_fail_open_plan(
    fail_open_reason: Option<&str>,
    issues: Vec<rch_common::DependencyPlanIssue>,
) -> DependencyClosurePlan {
    DependencyClosurePlan {
        state: rch_common::DependencyClosurePlanState::FailOpen,
        entry_manifest_path: PathBuf::from("/data/projects/example/Cargo.toml"),
        workspace_root: Some(PathBuf::from("/data/projects/example")),
        canonical_roots: Vec::new(),
        sync_order: Vec::new(),
        fail_open: true,
        fail_open_reason: fail_open_reason.map(ToString::to_string),
        issues,
    }
}

#[test]
fn test_classify_dependency_runtime_fail_open_policy_violation() {
    let _guard = test_guard!();
    let plan = make_fail_open_plan(
        Some("resolver produced path policy violation"),
        vec![rch_common::DependencyPlanIssue {
            code: "path-policy-violation".to_string(),
            message: "dependency path escapes canonical root".to_string(),
            risk: rch_common::DependencyRiskClass::High,
            diagnostics: vec!["dependency_path=/tmp/off-policy".to_string()],
        }],
    );

    let decision = classify_dependency_runtime_fail_open(&plan);
    assert_eq!(decision.reason_code, DEPENDENCY_PREFLIGHT_CODE_POLICY);
    assert_eq!(
        decision.remediation,
        DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY
    );
}

#[test]
fn test_classify_dependency_runtime_fail_open_materialization_failure() {
    let _guard = test_guard!();
    let plan = make_fail_open_plan(
        Some("materialization closure produced missing path dependency"),
        vec![rch_common::DependencyPlanIssue {
            code: "materialization-closure-unavailable".to_string(),
            message: "inactive optional path dependency is missing".to_string(),
            risk: rch_common::DependencyRiskClass::Critical,
            diagnostics: vec!["dependency_name=optional_dep".to_string()],
        }],
    );

    let decision = classify_dependency_runtime_fail_open(&plan);
    assert_eq!(
        decision.reason_code,
        DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION
    );
    assert_eq!(
        decision.remediation,
        DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION
    );
}

#[test]
fn test_classify_dependency_runtime_fail_open_timeout_signal() {
    let _guard = test_guard!();
    let plan = make_fail_open_plan(
        Some("cargo metadata timed out after 10s"),
        vec![rch_common::DependencyPlanIssue {
            code: "metadata-invocation-failure".to_string(),
            message: "metadata invocation timed out".to_string(),
            risk: rch_common::DependencyRiskClass::Critical,
            diagnostics: vec!["timeout=10s".to_string()],
        }],
    );

    let decision = classify_dependency_runtime_fail_open(&plan);
    assert_eq!(decision.reason_code, DEPENDENCY_PREFLIGHT_CODE_TIMEOUT);
    assert_eq!(
        decision.remediation,
        DEPENDENCY_PREFLIGHT_REMEDIATION_TIMEOUT
    );
}

#[test]
fn test_classify_dependency_runtime_fail_open_defaults_unknown() {
    let _guard = test_guard!();
    let plan = make_fail_open_plan(
        Some("resolver returned unverifiable graph ordering"),
        vec![rch_common::DependencyPlanIssue {
            code: "non-deterministic-order".to_string(),
            message: "graph order could not be proven".to_string(),
            risk: rch_common::DependencyRiskClass::Critical,
            diagnostics: vec!["planner_state=fail_open".to_string()],
        }],
    );

    let decision = classify_dependency_runtime_fail_open(&plan);
    assert_eq!(decision.reason_code, DEPENDENCY_PREFLIGHT_CODE_UNKNOWN);
    assert_eq!(
        decision.remediation,
        DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN
    );
}

#[test]
fn test_build_dependency_runtime_fail_open_report_uses_status_mapping() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-runtime-report");
    let project_root = PathBuf::from("/data/projects/runtime-policy");
    let decision = DependencyRuntimeFailOpenDecision {
        reason_code: DEPENDENCY_PREFLIGHT_CODE_POLICY,
        remediation: DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY,
        detail: "policy violation detail".to_string(),
    };

    let report = build_dependency_runtime_fail_open_report(&worker, &project_root, &decision);
    assert!(!report.verified);
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_POLICY));
    assert_eq!(
        report.remediation,
        Some(DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY)
    );
    assert_eq!(report.evidence.len(), 1);
    assert_eq!(
        report.evidence[0].status,
        DependencyPreflightStatus::PolicyViolation
    );
}

#[test]
fn test_build_dependency_runtime_fail_open_report_maps_materialization_failure() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-runtime-materialization");
    let project_root = PathBuf::from("/data/projects/runtime-materialization");
    let decision = DependencyRuntimeFailOpenDecision {
        reason_code: DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION,
        remediation: DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION,
        detail: "optional path root unavailable".to_string(),
    };

    let report = build_dependency_runtime_fail_open_report(&worker, &project_root, &decision);
    assert!(!report.verified);
    assert_eq!(
        report.reason_code,
        Some(DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION)
    );
    assert_eq!(
        report.evidence[0].status,
        DependencyPreflightStatus::MaterializationUnavailable
    );
}

#[test]
fn test_should_force_local_fallback_for_unsafe_runtime_fail_open() {
    let _guard = test_guard!();
    assert!(should_force_local_fallback_for_runtime_fail_open(
        DEPENDENCY_PREFLIGHT_CODE_POLICY
    ));
    assert!(should_force_local_fallback_for_runtime_fail_open(
        DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION
    ));
    assert!(!should_force_local_fallback_for_runtime_fail_open(
        DEPENDENCY_PREFLIGHT_CODE_UNKNOWN
    ));
    assert!(!should_force_local_fallback_for_runtime_fail_open(
        DEPENDENCY_PREFLIGHT_CODE_TIMEOUT
    ));
}

#[test]
fn test_root_workspace_inheritance_reaches_preflight_and_preserves_local_fallback() {
    const CHILD_ENV: &str = "RCH_ROOT_WORKSPACE_PREFLIGHT_TEST";
    let _guard = test_guard!();
    if std::env::var_os(CHILD_ENV).is_none() {
        let name = concat!(
            module_path!(),
            "::test_root_workspace_inheritance_reaches_preflight_and_preserves_local_fallback"
        );
        let name = name.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD_ENV, "1")
            .env("CARGO_NET_OFFLINE", "true")
            .output()
            .expect("run isolated offline preflight regression");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let (fixture, policy) = topology_tempdir();
    let app = fixture.path().join("app");
    let optional = fixture.path().join("optional");
    for root in [&app, &optional] {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    }
    std::fs::write(
        optional.join("Cargo.toml"),
        "[package]\nname = \"optional_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let manifest = |dependency_path: &str| {
        format!(
            r#"[package]
name = "root_workspace_preflight"
version = "0.1.0"
edition = "2021"

[dependencies]
serde.workspace = true
tokio.workspace = true
optional_dep = {{ workspace = true, optional = true }}

[workspace]
members = ["."]
resolver = "2"

[workspace.dependencies]
serde = {{ version = "1", features = ["derive"] }}
tokio = {{ version = "1", features = ["full"] }}
optional_dep = {{ path = "{dependency_path}" }}
"#
        )
    };
    std::fs::write(app.join("Cargo.toml"), manifest("../optional")).unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);
    let runtime =
        build_dependency_runtime_plan(&app, Some(CompilationKind::CargoBuild), &reporter, &policy);
    assert!(runtime.fail_open_decision.is_none(), "{runtime:#?}");
    assert_eq!(
        runtime
            .sync_roots
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([app.clone(), optional.clone()])
    );
    let transfers = build_sync_closure_plan(&runtime.sync_roots, &app, "fixture", &policy);
    assert_eq!(transfers.len(), 2);
    let worker = make_test_worker_config("root-workspace-preflight");

    // Execute the production preflight shell program on physically staged
    // fixture files. This exercises planning, remote-path mapping and evidence
    // parsing without claiming that a test transport is a live worker build.
    for missing in [false, true] {
        let stage = fixture
            .path()
            .join(if missing { "missing" } else { "complete" });
        let outcomes: Vec<_> = transfers
            .iter()
            .map(|entry| {
                let remote_root =
                    stage.join(entry.local_root.strip_prefix(fixture.path()).unwrap());
                std::fs::create_dir_all(remote_root.join("src")).unwrap();
                std::fs::copy(
                    entry.local_root.join("Cargo.toml"),
                    remote_root.join("Cargo.toml"),
                )
                .unwrap();
                if !missing || entry.local_root != optional {
                    std::fs::copy(
                        entry.local_root.join("src/lib.rs"),
                        remote_root.join("src/lib.rs"),
                    )
                    .unwrap();
                }
                let mut entry = entry.clone();
                entry.remote_root = remote_root.to_string_lossy().into_owned();
                (entry, SyncRootOutcome::Synced)
            })
            .collect();
        let checks = synced_dependency_preflight_checks(&outcomes);
        let probe = build_remote_dependency_preflight_command(&checks).unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", &probe])
            .output()
            .expect("execute generated dependency probe");
        assert_eq!(output.status.code(), Some(if missing { 43 } else { 0 }));
        let (present, absent) =
            parse_dependency_preflight_probe_output(&String::from_utf8(output.stdout).unwrap());
        let report = build_dependency_preflight_report(&worker, &outcomes, &present, &absent, None);
        assert_eq!(report.verified, !missing, "{report:#?}");
        if missing {
            assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_MISSING));
            assert_eq!(absent.len(), 1);
            assert!(
                absent.contains(
                    &stage
                        .join("optional/src/lib.rs")
                        .to_string_lossy()
                        .into_owned()
                )
            );
            let error = anyhow::Error::new(DependencyPreflightFailure::from_report(report));
            assert_eq!(
                classify_remote_pipeline_failure(&error),
                RemotePipelineFailurePolicy::AllowLocalFallback
            );
        } else {
            assert!(absent.is_empty());
            assert!(
                report
                    .evidence
                    .iter()
                    .all(|item| item.status == DependencyPreflightStatus::Present)
            );
        }
    }

    // The root-workspace fix must not let an incomplete inactive local path
    // slip into the primary-root-only fallback or any remote Cargo execution.
    std::fs::write(app.join("Cargo.toml"), manifest("../missing-dependency")).unwrap();
    let incomplete =
        build_dependency_runtime_plan(&app, Some(CompilationKind::CargoBuild), &reporter, &policy);
    let decision = incomplete
        .fail_open_decision
        .expect("missing path must refuse");
    assert_eq!(
        decision.reason_code,
        DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION
    );
    assert!(
        decision.detail.contains("missing-dependency"),
        "{decision:#?}"
    );
    assert!(should_force_local_fallback_for_runtime_fail_open(
        decision.reason_code
    ));
    let report = build_dependency_runtime_fail_open_report(&worker, &app, &decision);
    assert!(!report.verified);
    let error = anyhow::Error::new(DependencyPreflightFailure::from_report(report));
    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::AllowLocalFallback
    );
    assert!(!app.join("Cargo.lock").exists());
}

#[test]
fn test_e2e_dependency_preflight_verified_success_path() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-success");
    let entry = make_sync_entry("/data/projects/repo-success", true);
    let manifest = entry
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();
    let outcomes = vec![(entry, SyncRootOutcome::Synced)];
    let present = std::collections::BTreeSet::from([manifest]);
    let missing = std::collections::BTreeSet::new();

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(report.verified, "all-present manifests should verify");
    assert!(report.reason_code.is_none());
    assert!(report.remediation.is_none());
    assert_eq!(report.evidence.len(), 1);
    assert_eq!(
        report.evidence[0].status,
        DependencyPreflightStatus::Present,
        "evidence must mark synced+present roots as present"
    );
}

#[test]
fn test_build_dependency_preflight_report_uses_remote_manifest_paths() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-remote-paths");
    let entry = SyncClosurePlanEntry {
        local_root: PathBuf::from("/Users/jemanuel/projects/repo-success"),
        remote_root: "/data/projects/repo-success".to_string(),
        project_id: "id-remote-paths".to_string(),
        root_hash: "hash-remote-paths".to_string(),
        is_primary: true,
        mode: SyncClosureMode::Full,
    };
    let outcomes = vec![(entry, SyncRootOutcome::Synced)];
    let present =
        std::collections::BTreeSet::from([String::from("/data/projects/repo-success/Cargo.toml")]);
    let missing = std::collections::BTreeSet::new();

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(report.verified, "remote manifest markers should verify");
    assert_eq!(report.evidence.len(), 1);
    assert_eq!(
        report.evidence[0].root, "/data/projects/repo-success",
        "evidence should report the remote synced root"
    );
    assert_eq!(
        report.evidence[0].manifest, "/data/projects/repo-success/Cargo.toml",
        "manifest matching must use remote paths from the probe"
    );
    assert_eq!(
        report.evidence[0].status,
        DependencyPreflightStatus::Present
    );
}

#[test]
fn test_build_dependency_preflight_report_missing_stale_and_unknown_paths() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-mixed");
    // Use is_primary: true so the missing status triggers blocking.
    let synced_missing = make_sync_entry("/data/projects/repo-missing", true);
    let skipped_stale = make_sync_entry("/data/projects/repo-stale", false);
    let failed_unknown = make_sync_entry("/data/projects/repo-unknown", false);
    let missing_manifest = synced_missing
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();
    let outcomes = vec![
        (synced_missing, SyncRootOutcome::Synced),
        (
            skipped_stale,
            SyncRootOutcome::Skipped {
                reason: "transfer skipped by estimator".to_string(),
            },
        ),
        (
            failed_unknown,
            SyncRootOutcome::Failed {
                error: "rsync timeout".to_string(),
            },
        ),
    ];
    let present = std::collections::BTreeSet::new();
    let missing = std::collections::BTreeSet::from([missing_manifest]);

    let report = build_dependency_preflight_report(
        &worker,
        &outcomes,
        &present,
        &missing,
        Some("probe returned missing markers"),
    );

    assert!(
        !report.verified,
        "missing primary root evidence must block remote execution"
    );
    assert_eq!(
        report.reason_code,
        Some(DEPENDENCY_PREFLIGHT_CODE_MISSING),
        "missing primary should dominate failure reason"
    );
    assert_eq!(
        report.remediation,
        Some(DEPENDENCY_PREFLIGHT_REMEDIATION_MISSING)
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|item| item.status == DependencyPreflightStatus::Missing)
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|item| item.status == DependencyPreflightStatus::Stale)
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|item| item.status == DependencyPreflightStatus::Unknown)
    );
}

#[test]
fn test_e2e_dependency_preflight_stale_fallback_path_maps_reason_code() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-stale");
    // Use is_primary: true so stale status triggers blocking.
    let stale_entry = make_sync_entry("/data/projects/repo-stale-only", true);
    let outcomes = vec![(
        stale_entry,
        SyncRootOutcome::Skipped {
            reason: "bandwidth guard skip".to_string(),
        },
    )];
    let present = std::collections::BTreeSet::new();
    let missing = std::collections::BTreeSet::new();

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(!report.verified);
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_STALE));
    assert_eq!(
        report.remediation,
        Some(DEPENDENCY_PREFLIGHT_REMEDIATION_STALE)
    );
    let failure = DependencyPreflightFailure::from_report(report);
    let evidence = ExecRefusal::dependency(&failure);
    assert_eq!(evidence.error_code().as_deref(), Some("RCH-E411"));
    let (summary, status) = remote_required_refusal_exit("non-compilation command", evidence);
    assert_eq!(status, EXIT_REMOTE_REQUIRED_REFUSED);
    assert!(summary.contains("RCH-E411") && !summary.contains("RCH-E301"));
}

#[test]
fn test_e2e_dependency_preflight_missing_fallback_path_maps_reason_code() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-missing");
    // Use is_primary: true so missing status triggers blocking.
    let entry = make_sync_entry("/data/projects/repo-missing-only", true);
    let manifest = entry
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();
    let outcomes = vec![(entry, SyncRootOutcome::Synced)];
    let present = std::collections::BTreeSet::new();
    let missing = std::collections::BTreeSet::from([manifest]);

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(!report.verified);
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_MISSING));
    assert_eq!(
        report.remediation,
        Some(DEPENDENCY_PREFLIGHT_REMEDIATION_MISSING)
    );
}

#[test]
fn test_cargo_package_source_entrypoints_include_auto_discovered_targets() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let package_root = temp_dir.path().join("auto-targets");
    for dir in [
        "src",
        "src/bin/nested",
        "examples/demo",
        "tests/integration",
        "benches/speed",
    ] {
        std::fs::create_dir_all(package_root.join(dir)).expect("create target dir");
    }
    std::fs::write(
        package_root.join("Cargo.toml"),
        r#"[package]
name = "auto-targets"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write manifest");
    for path in [
        "src/lib.rs",
        "src/main.rs",
        "src/bin/tool.rs",
        "src/bin/nested/main.rs",
        "examples/example.rs",
        "examples/demo/main.rs",
        "tests/integration.rs",
        "tests/integration/main.rs",
        "benches/speed.rs",
        "benches/speed/main.rs",
    ] {
        std::fs::write(package_root.join(path), "fn main() {}\n").expect("write entrypoint");
    }

    let entrypoints = cargo_package_source_entrypoints(&package_root);

    for path in [
        "src/lib.rs",
        "src/main.rs",
        "src/bin/tool.rs",
        "src/bin/nested/main.rs",
        "examples/example.rs",
        "examples/demo/main.rs",
        "tests/integration.rs",
        "tests/integration/main.rs",
        "benches/speed.rs",
        "benches/speed/main.rs",
    ] {
        assert!(
            entrypoints.contains(&PathBuf::from(path)),
            "missing auto-discovered entrypoint {path}"
        );
    }
}

#[test]
fn test_cargo_package_source_entrypoints_respect_auto_discovery_flags() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let package_root = temp_dir.path().join("manual-targets");
    for dir in ["src/bin", "examples", "tests", "benches", "custom"] {
        std::fs::create_dir_all(package_root.join(dir)).expect("create target dir");
    }
    std::fs::write(
        package_root.join("Cargo.toml"),
        r#"[package]
name = "manual-targets"
version = "0.1.0"
edition = "2024"
autolib = false
autobins = false
autoexamples = false
autotests = false
autobenches = false

[lib]
path = "custom/lib.rs"

[[bin]]
path = "custom/bin.rs"
"#,
    )
    .expect("write manifest");
    for path in [
        "src/lib.rs",
        "src/main.rs",
        "src/bin/tool.rs",
        "examples/example.rs",
        "tests/integration.rs",
        "benches/speed.rs",
        "custom/lib.rs",
        "custom/bin.rs",
    ] {
        std::fs::write(package_root.join(path), "fn main() {}\n").expect("write entrypoint");
    }

    let entrypoints = cargo_package_source_entrypoints(&package_root);

    assert_eq!(
        entrypoints,
        vec![
            PathBuf::from("custom/bin.rs"),
            PathBuf::from("custom/lib.rs")
        ]
    );
}

#[test]
fn test_workspace_member_source_entrypoints_include_all_targets_and_exclusions() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let workspace_root = temp_dir.path().join("workspace");

    for dir in [
        "crates/core/src",
        "crates/core/benches",
        "crates/core/examples",
        "crates/atlas-types/src",
        "crates/skipped/src",
        "tools/cli/src",
    ] {
        std::fs::create_dir_all(workspace_root.join(dir)).expect("create workspace dir");
    }
    std::fs::write(
        workspace_root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*", "tools/cli"]
exclude = ["crates/skipped"]
"#,
    )
    .expect("write workspace manifest");
    for (manifest, name) in [
        ("crates/core/Cargo.toml", "core"),
        ("crates/atlas-types/Cargo.toml", "atlas-types"),
        ("crates/skipped/Cargo.toml", "skipped"),
        ("tools/cli/Cargo.toml", "cli"),
    ] {
        std::fs::write(
            workspace_root.join(manifest),
            format!(
                r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
"#
            ),
        )
        .expect("write member manifest");
    }
    for path in [
        "crates/core/src/lib.rs",
        "crates/core/benches/interval_tree_bench.rs",
        "crates/core/examples/atlas_packing_attestation.rs",
        "crates/atlas-types/src/lib.rs",
        "crates/skipped/src/lib.rs",
        "tools/cli/src/lib.rs",
    ] {
        std::fs::write(workspace_root.join(path), "pub fn marker() {}\n")
            .expect("write member entrypoint");
    }

    let entrypoints = cargo_workspace_member_source_entrypoints(&workspace_root);

    for path in [
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
        "crates/core/benches/interval_tree_bench.rs",
        "crates/core/examples/atlas_packing_attestation.rs",
        "crates/atlas-types/Cargo.toml",
        "crates/atlas-types/src/lib.rs",
        "tools/cli/Cargo.toml",
        "tools/cli/src/lib.rs",
    ] {
        assert!(
            entrypoints.contains(&PathBuf::from(path)),
            "missing workspace member entrypoint {path}"
        );
    }
    assert!(
        !entrypoints
            .iter()
            .any(|path| path.starts_with("crates/skipped")),
        "workspace exclude entries must not be preflighted"
    );
}

#[test]
fn test_dependency_preflight_checks_expand_virtual_workspace_all_targets() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let workspace_root = temp_dir.path().join("frankenterm");

    for dir in [
        "crates/frankenterm-core/src",
        "crates/frankenterm-core/benches",
        "crates/frankenterm-core/examples",
        "crates/frankenterm-core-atlas-pack-types/src",
        "crates/frankenterm-core-connectors/src",
        "crates/skipped/src",
    ] {
        std::fs::create_dir_all(workspace_root.join(dir)).expect("create workspace dir");
    }
    std::fs::write(
        workspace_root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/frankenterm-core", "crates/frankenterm-core-*", "crates/skipped"]
exclude = ["crates/skipped"]
"#,
    )
    .expect("write workspace manifest");
    for (manifest, name) in [
        ("crates/frankenterm-core/Cargo.toml", "frankenterm-core"),
        (
            "crates/frankenterm-core-atlas-pack-types/Cargo.toml",
            "frankenterm-core-atlas-pack-types",
        ),
        (
            "crates/frankenterm-core-connectors/Cargo.toml",
            "frankenterm-core-connectors",
        ),
        ("crates/skipped/Cargo.toml", "skipped"),
    ] {
        std::fs::write(
            workspace_root.join(manifest),
            format!(
                r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
"#
            ),
        )
        .expect("write member manifest");
    }
    for path in [
        "crates/frankenterm-core/src/lib.rs",
        "crates/frankenterm-core/benches/interval_tree_bench.rs",
        "crates/frankenterm-core/examples/atlas_packing_attestation.rs",
        "crates/frankenterm-core-atlas-pack-types/src/lib.rs",
        "crates/frankenterm-core-connectors/src/lib.rs",
        "crates/skipped/src/lib.rs",
    ] {
        std::fs::write(workspace_root.join(path), "pub fn marker() {}\n")
            .expect("write member entrypoint");
    }
    let entry = SyncClosurePlanEntry {
        local_root: workspace_root,
        remote_root: "/data/projects/frankenterm".to_string(),
        project_id: "frankenterm".to_string(),
        root_hash: "frankenterm-hash".to_string(),
        is_primary: true,
        mode: SyncClosureMode::Full,
    };

    let checks = dependency_preflight_checks_for_entry(&entry);
    let required_paths = checks
        .iter()
        .map(|check| check.required_path.as_str())
        .collect::<std::collections::BTreeSet<_>>();

    for path in [
        "/data/projects/frankenterm/Cargo.toml",
        "/data/projects/frankenterm/crates/frankenterm-core/Cargo.toml",
        "/data/projects/frankenterm/crates/frankenterm-core/src/lib.rs",
        "/data/projects/frankenterm/crates/frankenterm-core/benches/interval_tree_bench.rs",
        "/data/projects/frankenterm/crates/frankenterm-core/examples/atlas_packing_attestation.rs",
        "/data/projects/frankenterm/crates/frankenterm-core-atlas-pack-types/src/lib.rs",
        "/data/projects/frankenterm/crates/frankenterm-core-connectors/src/lib.rs",
    ] {
        assert!(
            required_paths.contains(path),
            "missing dependency preflight check for {path}"
        );
    }
    assert!(
        !required_paths
            .iter()
            .any(|path| path.contains("/crates/skipped/")),
        "workspace excluded members must not be preflighted"
    );
}

#[test]
fn test_dependency_preflight_blocks_missing_source_entrypoint() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-missing-source");
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let package_root = temp_dir.path().join("member");
    std::fs::create_dir_all(package_root.join("src")).expect("create src");
    std::fs::write(
        package_root.join("Cargo.toml"),
        r#"[package]
name = "member"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write manifest");
    std::fs::write(package_root.join("src/lib.rs"), "pub fn member() {}\n").expect("write lib");
    let entry = SyncClosurePlanEntry {
        local_root: package_root,
        remote_root: "/data/projects/app/crates/member".to_string(),
        project_id: "member".to_string(),
        root_hash: "member-hash".to_string(),
        is_primary: false,
        mode: SyncClosureMode::Full,
    };
    let outcomes = vec![(entry, SyncRootOutcome::Synced)];
    let present = std::collections::BTreeSet::from([String::from(
        "/data/projects/app/crates/member/Cargo.toml",
    )]);
    let missing = std::collections::BTreeSet::from([String::from(
        "/data/projects/app/crates/member/src/lib.rs",
    )]);

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(
        !report.verified,
        "a synced root with a missing package source entrypoint must not reach Cargo"
    );
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_MISSING));
    assert!(report.evidence.iter().any(|item| {
        item.required_kind == "source_entrypoint"
            && item.required_path == "/data/projects/app/crates/member/src/lib.rs"
            && item.status == DependencyPreflightStatus::Missing
    }));
    let failure = DependencyPreflightFailure::from_report(report);
    let summary = failure.evidence_summary();
    assert!(
        summary.contains("/data/projects/app/crates/member/src/lib.rs"),
        "summary should expose the missing path, got {summary}"
    );
    assert!(
        summary.contains("missing source_entrypoint"),
        "summary should expose the failure class and path kind, got {summary}"
    );
}

#[test]
fn test_dependency_preflight_probe_failure_compacts_unknown_source_entrypoints() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-probe-reset");
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let package_root = temp_dir.path().join("large-member");
    std::fs::create_dir_all(package_root.join("src")).expect("create src");
    std::fs::create_dir_all(package_root.join("tests")).expect("create tests");
    std::fs::write(
        package_root.join("Cargo.toml"),
        r#"[package]
name = "large-member"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write manifest");
    std::fs::write(package_root.join("src/lib.rs"), "pub fn member() {}\n").expect("write lib");
    for idx in 0..150 {
        std::fs::write(
            package_root.join("tests").join(format!("case_{idx}.rs")),
            "#[test]\nfn case() {}\n",
        )
        .expect("write test entrypoint");
    }
    let entry = SyncClosurePlanEntry {
        local_root: package_root,
        remote_root: "/data/projects/app/crates/large-member".to_string(),
        project_id: "large-member".to_string(),
        root_hash: "large-member-hash".to_string(),
        is_primary: false,
        mode: SyncClosureMode::Full,
    };
    let outcomes = vec![(entry, SyncRootOutcome::Synced)];
    let present = std::collections::BTreeSet::new();
    let missing = std::collections::BTreeSet::new();

    let report = build_dependency_preflight_report(
        &worker,
        &outcomes,
        &present,
        &missing,
        Some("probe exited with status Some(255); connection reset"),
    );

    assert!(!report.verified);
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_UNKNOWN));
    let unknown_source_entrypoints = report
        .evidence
        .iter()
        .filter(|item| {
            item.status == DependencyPreflightStatus::Unknown
                && item.required_kind == "source_entrypoint"
        })
        .collect::<Vec<_>>();
    assert_eq!(
        unknown_source_entrypoints.len(),
        1,
        "transport failures should keep one sample per root/kind instead of duplicating every source entrypoint"
    );
    assert!(
        unknown_source_entrypoints[0]
            .detail
            .contains("additional unreported paths"),
        "unknown sample should explain why the report is compacted"
    );
    assert!(
        report.evidence.len() < 10,
        "large all-unknown reports should be compact, got {} evidence rows",
        report.evidence.len()
    );
}

#[tokio::test]
async fn test_verify_remote_dependency_manifests_blocks_stale_outcomes_deterministically() {
    let _guard = test_guard!();
    // Disable mock mode so verify_remote_dependency_manifests reaches
    // the preflight report logic instead of short-circuiting.
    mock::set_thread_mock_override(Some(false));
    let worker = make_test_worker_config("worker-stale-verify");
    // Use is_primary: true so stale status triggers blocking.
    let outcomes = vec![(
        make_sync_entry("/data/projects/repo-stale-verify", true),
        SyncRootOutcome::Skipped {
            reason: "transfer budget skip".to_string(),
        },
    )];
    let reporter = HookReporter::new(OutputVisibility::Verbose);

    let err = verify_remote_dependency_manifests(&worker, &outcomes, &reporter, None)
        .await
        .expect_err("stale dependency evidence should block remote execution");
    let preflight = err
        .downcast_ref::<DependencyPreflightFailure>()
        .expect("error should preserve DependencyPreflightFailure type");
    assert_eq!(preflight.reason_code, DEPENDENCY_PREFLIGHT_CODE_STALE);
    assert_eq!(
        preflight.remediation,
        format!(
            "{} To explicitly refresh this worker's RCH-managed source cache, run `rch sync --worker worker-stale-verify --force`, then rerun the Cargo command.",
            DEPENDENCY_PREFLIGHT_REMEDIATION_STALE
        )
    );
    mock::set_thread_mock_override(None);
}

#[test]
fn every_source_upload_compares_bytes_and_restamps_changed_files() {
    let _guard = test_guard!();

    // bd-x6v60: command families share one worker mirror per source root, so
    // none may keep stale bytes with matching metadata or give an edit the
    // dispatcher's mtime. Rustc, Tsc, Bun, Nix, jobs and native builds outside
    // a repository used to keep rsync's size-and-mtime quick check and `-t`.
    for kind in [
        None,
        Some(CompilationKind::CargoBuild),
        Some(CompilationKind::CargoTest),
        Some(CompilationKind::CargoCheck),
        Some(CompilationKind::CargoClippy),
        Some(CompilationKind::CargoDoc),
        Some(CompilationKind::CargoNextest),
        Some(CompilationKind::CargoBench),
        Some(CompilationKind::CargoZigbuild),
        Some(CompilationKind::Rustc),
        Some(CompilationKind::Gcc),
        Some(CompilationKind::Gpp),
        Some(CompilationKind::Clang),
        Some(CompilationKind::Clangpp),
        Some(CompilationKind::Make),
        Some(CompilationKind::CmakeBuild),
        Some(CompilationKind::Ninja),
        Some(CompilationKind::Meson),
        Some(CompilationKind::BunTest),
        Some(CompilationKind::BunTypecheck),
        Some(CompilationKind::GoBuild),
        Some(CompilationKind::GoTest),
        Some(CompilationKind::GoVet),
        Some(CompilationKind::Tsc),
        Some(CompilationKind::NixBuild),
        Some(CompilationKind::Job),
    ] {
        let configured = apply_source_sync_integrity_policy(
            TransferPipeline::new(
                PathBuf::from("/tmp/source-root"),
                "source-root".to_string(),
                "abc123".to_string(),
                TransferConfig::default(),
            )
            .with_compilation_kind(kind),
        );
        let (_, _, _, checksum_transfer) = configured.source_content_filter_policy();
        assert!(
            checksum_transfer,
            "{kind:?} upload must compare source bytes"
        );
        // bd-4ct7g: such an upload lets the worker stamp rewritten files, so
        // an edit is newer than any artifact built from the bytes it replaced.
        let upload = configured.local_source_sync_for_test(
            &rch_common::WorkerConfig::default(),
            Path::new("/tmp/source-mirror"),
        );
        assert!(
            upload.as_std().get_args().any(|arg| arg == "--no-times"),
            "{kind:?}: {upload:?}"
        );
    }
}

#[test]
fn test_non_primary_missing_deps_block_preflight() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-non-primary");
    let primary = make_sync_entry("/data/projects/main-project", true);
    let dep = make_sync_entry("/data/projects/sibling-dep", false);
    let primary_manifest = primary
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();
    let dep_manifest = dep
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();

    let outcomes = vec![
        (primary, SyncRootOutcome::Synced),
        (dep, SyncRootOutcome::Synced),
    ];
    let present = std::collections::BTreeSet::from([primary_manifest]);
    let missing = std::collections::BTreeSet::from([dep_manifest]);

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(
        !report.verified,
        "non-primary missing dep must block preflight to avoid stale sibling builds"
    );
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_MISSING));
}

#[test]
fn test_non_primary_stale_deps_block_preflight() {
    let _guard = test_guard!();
    let worker = make_test_worker_config("worker-non-primary-stale");
    let primary = make_sync_entry("/data/projects/main-project", true);
    let dep = make_sync_entry("/data/projects/sibling-dep-stale", false);
    let primary_manifest = primary
        .local_root
        .join("Cargo.toml")
        .to_string_lossy()
        .to_string();

    let outcomes = vec![
        (primary, SyncRootOutcome::Synced),
        (
            dep,
            SyncRootOutcome::Skipped {
                reason: "estimator skip".to_string(),
            },
        ),
    ];
    let present = std::collections::BTreeSet::from([primary_manifest]);
    let missing = std::collections::BTreeSet::new();

    let report = build_dependency_preflight_report(&worker, &outcomes, &present, &missing, None);

    assert!(
        !report.verified,
        "non-primary stale dep must block preflight to avoid stale sibling builds"
    );
    assert_eq!(report.reason_code, Some(DEPENDENCY_PREFLIGHT_CODE_STALE));
}

#[test]
fn test_build_sync_closure_plan_deterministic_under_permutation() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep_a = temp_dir.path().join("dep_a");
    let dep_b = temp_dir.path().join("dep_b");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep_a).expect("create dep_a");
    std::fs::create_dir_all(&dep_b).expect("create dep_b");

    let project_hash = "1234abcd";
    let plan_a = build_sync_closure_plan(
        &[dep_b.clone(), project_root.clone(), dep_a.clone()],
        &project_root,
        project_hash,
        &policy,
    );
    let plan_b = build_sync_closure_plan(
        &[dep_a.clone(), dep_b.clone(), project_root.clone()],
        &project_root,
        project_hash,
        &policy,
    );

    assert_eq!(plan_a, plan_b, "sync closure plan should be deterministic");
    assert!(
        plan_a
            .iter()
            .any(|entry| entry.is_primary && entry.root_hash == project_hash),
        "primary root must retain the closure hash"
    );
}

#[cfg(unix)]
#[test]
fn test_build_sync_closure_plan_dedupes_alias_entries() {
    let _guard = test_guard!();
    use std::os::unix::fs::symlink;

    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep = temp_dir.path().join("dep");
    let dep_alias = temp_dir.path().join("dep_alias");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep).expect("create dep root");
    symlink(&dep, &dep_alias).expect("create dep alias symlink");

    let dep_canonical = std::fs::canonicalize(&dep).expect("canonicalize dep");
    let plan = build_sync_closure_plan(
        &[dep_alias.clone(), dep.clone(), project_root.clone()],
        &project_root,
        "beefcafe",
        &policy,
    );

    let dep_entries = plan
        .iter()
        .filter(|entry| {
            std::fs::canonicalize(&entry.local_root)
                .map(|canonical| canonical == dep_canonical)
                .unwrap_or(false)
        })
        .count();
    assert_eq!(dep_entries, 1, "alias/canonical roots should deduplicate");
}

#[test]
fn test_build_sync_closure_plan_adds_workspace_metadata_for_member_roots() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep_workspace_root = temp_dir.path().join("dep_workspace");
    let dep_member_root = dep_workspace_root.join("crates/member");

    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep_member_root).expect("create member root");
    std::fs::write(
        dep_workspace_root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/member"]
"#,
    )
    .expect("write workspace manifest");
    std::fs::write(
        dep_member_root.join("Cargo.toml"),
        r#"[package]
name = "member"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write member manifest");

    let plan = build_sync_closure_plan(
        &[dep_member_root.clone(), project_root.clone()],
        &project_root,
        "workspace_hash",
        &policy,
    );

    assert!(
        plan.iter().any(|entry| entry.local_root == dep_member_root
            && entry.mode == SyncClosureMode::Full
            && !entry.is_primary),
        "workspace member root should remain a full sync root"
    );
    assert!(
        plan.iter()
            .any(|entry| entry.local_root == dep_workspace_root
                && entry.mode == SyncClosureMode::WorkspaceMetadata
                && !entry.is_primary),
        "workspace member roots should add a thin workspace metadata sync"
    );
    assert!(
        !plan
            .iter()
            .any(|entry| entry.local_root == dep_workspace_root
                && entry.mode == SyncClosureMode::Full),
        "workspace root should not become a full sync root unless it was explicitly requested"
    );
}

#[test]
fn test_explicit_workspace_owner_metadata_survives_member_collapse() {
    let _guard = test_guard!();
    let (fixture, policy) = topology_tempdir();
    let repository = fixture.path().join("repo");
    let member = repository.join("member");
    let workspace = fixture.path().join("ws");
    let dependency = fixture.path().join("dep");
    for root in [&member, &dependency] {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    }
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = ['../repo/member']\nresolver = '2'\n[workspace.package]\nedition = '2021'\n[workspace.dependencies]\ndep = { path = '../dep' }\n",
    )
    .unwrap();
    std::fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = 'dep'\nversion = '0.1.0'\nedition = '2021'\n",
    )
    .unwrap();

    let reporter = HookReporter::new(OutputVisibility::None);
    // The explicit path variant needs workspace metadata only for inherited
    // package fields, so discovery cannot depend on workspace dependency specs.
    for dependencies in ["dep.workspace = true", "dep = { path = '../../dep' }"] {
        std::fs::write(
            member.join("Cargo.toml"),
            format!(
                "[package]\nname = 'member'\nversion = '0.1.0'\nedition.workspace = true\nworkspace = '../../ws'\n[dependencies]\n{dependencies}\n"
            ),
        )
        .unwrap();
        let runtime = build_dependency_runtime_plan(
            &member,
            Some(CompilationKind::CargoBuild),
            &reporter,
            &policy,
        );
        assert!(
            runtime.fail_open_decision.is_none(),
            "{dependencies}: {runtime:#?}"
        );
        assert_eq!(
            runtime
                .sync_roots
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([member.clone(), dependency.clone()])
        );
        for primary in [&member, &repository] {
            let plan = build_sync_closure_plan(&runtime.sync_roots, primary, "fixture", &policy);
            assert_eq!(
                plan.iter()
                    .map(|entry| (entry.local_root.clone(), entry.mode))
                    .collect::<std::collections::BTreeSet<_>>(),
                std::collections::BTreeSet::from([
                    (primary.clone(), SyncClosureMode::Full),
                    (dependency.clone(), SyncClosureMode::Full),
                    (workspace.clone(), SyncClosureMode::WorkspaceMetadata),
                ]),
                "the explicit owner must survive even when its member is covered by the primary tree"
            );
            assert!(plan.iter().any(|entry| entry.local_root == *primary
                && entry.is_primary
                && entry.mode == SyncClosureMode::Full));
        }
    }
    assert!(!workspace.join("Cargo.lock").exists());
}

#[cfg(unix)]
#[test]
fn test_explicit_workspace_owner_survives_staged_cargo_execution() {
    use super::dependency_closure::build_owned_sync_closure_layout;
    use rch_common::cargo_path_deps::{SelectedCargoEntry, validate_selected_cargo_tree_at};
    use std::collections::BTreeMap;
    use std::fs;

    let _guard = test_guard!();
    let (fixture, _) = topology_tempdir();
    let projects = fixture.path().join("source/projects");
    let member = projects.join("repo/member");
    let workspace = projects.join("ws");
    let helper = projects.join("helper");
    let cargo_home = fixture.path().join("cargo-home");
    let target = fixture.path().join("target");
    for directory in [
        member.join("src"),
        helper.join("src"),
        workspace.clone(),
        cargo_home.clone(),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    let policy = PathTopologyPolicy::new(projects.clone(), projects);
    let files = [
        (
            workspace.join("Cargo.toml"),
            "[workspace]\nmembers=['../repo/member']\nresolver='2'\n[workspace.package]\nversion='0.1.0'\nedition='2021'\n[workspace.dependencies]\nhelper={package='oracle_helper',path='../helper'}\n",
        ),
        (
            member.join("Cargo.toml"),
            "[package]\nname='workspace_oracle'\nversion.workspace=true\nedition.workspace=true\nworkspace='../../ws'\n[dependencies]\nhelper.workspace=true\n",
        ),
        (
            member.join("src/main.rs"),
            "fn main() { println!(\"{}\", helper::answer()); }\n",
        ),
        (
            helper.join("Cargo.toml"),
            "[package]\nname='oracle_helper'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (helper.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n"),
    ];
    for (path, contents) in &files {
        fs::write(path, contents).unwrap();
    }
    // Keep nested Cargo invocations local and independent of developer cache,
    // target-directory, or compiler-wrapper settings.
    let cargo = |directory: &Path| {
        let mut command = std::process::Command::new("cargo");
        command
            .current_dir(directory)
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_TARGET_DIR", &target)
            .env("CARGO_BUILD_BUILD_DIR", target.join("build"))
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env_remove("CARGO_BUILD_TARGET")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER");
        command
    };
    let lock = cargo(&member)
        .args(["generate-lockfile", "--offline", "--manifest-path"])
        .arg(member.join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let lock_path = workspace.join("Cargo.lock");
    let lock_bytes = fs::read(&lock_path).unwrap();
    let lock_modified = fs::metadata(&lock_path).unwrap().modified().unwrap();

    let reporter = HookReporter::new(OutputVisibility::None);
    let runtime = build_dependency_runtime_plan(
        &member,
        Some(CompilationKind::CargoBuild),
        &reporter,
        &policy,
    );
    assert!(runtime.fail_open_decision.is_none(), "{runtime:#?}");
    let sync = build_sync_closure_plan(&runtime.sync_roots, &member, "fixture", &policy);
    let layout = build_owned_sync_closure_layout(
        &sync,
        &policy,
        fixture.path().join("worker/staging").to_str().unwrap(),
        ".rch-target-local-fixture-pool-0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    assert_eq!(layout.plan.len(), 3);
    let primary = layout.plan.iter().find(|entry| entry.is_primary).unwrap();
    let owner = layout
        .plan
        .iter()
        .find(|entry| entry.local_root == workspace)
        .unwrap();
    assert_eq!(owner.mode, SyncClosureMode::WorkspaceMetadata);

    // Physically stage the planned source/metadata and validate its inventory.
    // This tests relocation and Cargo execution without requiring SSH or rsync.
    let mut inventory = BTreeMap::new();
    for source in files.iter().map(|(path, _)| path).chain([&lock_path]) {
        let entry = layout
            .plan
            .iter()
            .find(|entry| source.starts_with(&entry.local_root))
            .unwrap();
        let destination =
            Path::new(&entry.remote_root).join(source.strip_prefix(&entry.local_root).unwrap());
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(source, &destination).unwrap();
        assert_eq!(fs::read(source).unwrap(), fs::read(&destination).unwrap());
        inventory.insert(
            destination
                .strip_prefix(&layout.source_root)
                .unwrap()
                .to_path_buf(),
            SelectedCargoEntry::File(
                (source.file_name().unwrap() == "Cargo.toml")
                    .then(|| fs::read_to_string(source).unwrap()),
            ),
        );
    }
    let selected_manifest = Path::new(&primary.remote_root)
        .join("Cargo.toml")
        .strip_prefix(&layout.source_root)
        .unwrap()
        .to_path_buf();
    validate_selected_cargo_tree_at(&inventory, &selected_manifest).unwrap();
    let staged_lock = Path::new(&owner.remote_root).join("Cargo.lock");
    let staged_lock_modified = fs::metadata(&staged_lock).unwrap().modified().unwrap();
    let outcomes = layout
        .plan
        .iter()
        .cloned()
        .map(|entry| (entry, SyncRootOutcome::Synced))
        .collect::<Vec<_>>();
    let checks = synced_dependency_preflight_checks(&outcomes);
    let probe = build_remote_dependency_preflight_command(&checks).unwrap();
    let probe_output = std::process::Command::new("sh")
        .args(["-c", &probe])
        .output()
        .unwrap();
    assert_eq!(probe_output.status.code(), Some(0));
    let (present, missing) =
        parse_dependency_preflight_probe_output(&String::from_utf8(probe_output.stdout).unwrap());
    let report = build_dependency_preflight_report(
        &make_test_worker_config("local-cargo-fixture"),
        &outcomes,
        &present,
        &missing,
        None,
    );
    assert!(report.verified, "{report:#?}");

    let build = cargo(Path::new(&primary.remote_root))
        .args(["build", "--locked", "--offline", "--manifest-path"])
        .arg(Path::new(&primary.remote_root).join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = std::process::Command::new(target.join("debug/workspace_oracle"))
        .output()
        .unwrap();
    assert!(executable.status.success());
    assert_eq!(executable.stdout, b"42\n");
    assert_eq!(fs::read(&lock_path).unwrap(), lock_bytes);
    assert_eq!(
        fs::metadata(&lock_path).unwrap().modified().unwrap(),
        lock_modified
    );
    assert_eq!(fs::read(&staged_lock).unwrap(), lock_bytes);
    assert_eq!(
        fs::metadata(staged_lock).unwrap().modified().unwrap(),
        staged_lock_modified
    );
}

#[cfg(unix)]
#[test]
fn test_foreign_workspace_metadata_survives_rsync_and_cargo_execution() {
    use super::dependency_closure::build_owned_sync_closure_layout;
    use super::transfer_orchestration::select_workspace_root;
    use rch_common::cargo_path_deps::{SelectedCargoEntry, validate_selected_cargo_tree_at};
    use std::collections::BTreeMap;
    use std::fs;
    use std::process::Command;

    fn collect_inventory(
        directory: &Path,
        source_root: &Path,
        inventory: &mut BTreeMap<PathBuf, SelectedCargoEntry>,
    ) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_inventory(&path, source_root, inventory);
            } else {
                inventory.insert(
                    path.strip_prefix(source_root).unwrap().to_path_buf(),
                    SelectedCargoEntry::File(
                        (path.file_name().unwrap() == "Cargo.toml")
                            .then(|| fs::read_to_string(&path).unwrap()),
                    ),
                );
            }
        }
    }

    let _guard = test_guard!();
    match Command::new("rsync").arg("--version").output() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping local rsync/Cargo regression: rsync is unavailable");
            return;
        }
        result => assert!(result.unwrap().status.success(), "rsync must be executable"),
    }
    let (fixture, _) = topology_tempdir();
    let projects = fixture.path().join("source/projects");
    let app = projects.join("app");
    let workspace = projects.join("foreign");
    let member = workspace.join("crates/needed");
    let helper = workspace.join("crates/helper");
    let unrelated = workspace.join("crates/unrelated");
    let owner_only = projects.join("owner-only");
    let cargo_home = fixture.path().join("cargo-home");
    let original_target = fixture.path().join("original-target");
    let target = fixture.path().join("target");
    for directory in [
        app.join("src"),
        member.join("src"),
        helper.join("src"),
        unrelated.join("src"),
        owner_only.join("src"),
        workspace.join("owner"),
        cargo_home.clone(),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    let files = [
        (
            app.join("Cargo.toml"),
            "[package]\nname='foreign_owner_oracle'\nversion='0.1.0'\nedition='2021'\n[workspace]\n[dependencies]\nneeded={path='../foreign/crates/needed'}\n",
        ),
        (
            app.join("src/main.rs"),
            "fn main() { println!(\"{}\", needed::answer()); }\n",
        ),
        (
            workspace.join("Cargo.toml"),
            "[package]\nname='owner_root'\nversion='0.1.0'\nedition='2021'\nbuild='owner/owner-build.rs'\n[lib]\npath='owner/owner-lib.rs'\n[dependencies]\nowner-only={path='../owner-only'}\n[workspace]\nresolver='2'\nmembers=['crates/needed','crates/unrelated']\ndefault-members=['crates/unrelated']\n[workspace.package]\nversion='0.1.0'\nedition='2021'\n[workspace.dependencies]\nhelper={path='crates/helper'}\nunused={package='unrelated',path='crates/unrelated'}\n",
        ),
        (workspace.join("owner/owner-build.rs"), "fn main() {}\n"),
        (workspace.join("owner/owner-lib.rs"), "pub fn owner() {}\n"),
        // Like frankensim's constellation.lock: the member's build script and
        // its source both read it from the workspace root (bd-rt7fw).
        (workspace.join("pins.lock"), "pinned\n"),
        (
            member.join("build.rs"),
            "fn main() {\n    let pins = std::path::Path::new(&std::env::var(\"CARGO_MANIFEST_DIR\").unwrap()).join(\"../../pins.lock\");\n    println!(\"cargo:rerun-if-changed={}\", pins.display());\n    println!(\"cargo:rustc-env=PINS={}\", std::fs::read_to_string(&pins).expect(\"pins.lock at the workspace root\").trim());\n}\n",
        ),
        (
            member.join("Cargo.toml"),
            "[package]\nname='needed'\nversion.workspace=true\nedition.workspace=true\n[dependencies]\nhelper={workspace=true,path='ignored-member-path'}\n",
        ),
        (
            member.join("src/lib.rs"),
            "pub fn answer() -> u32 {\n    assert_eq!(env!(\"PINS\"), include_str!(\"../../../pins.lock\").trim());\n    helper::answer()\n}\n",
        ),
        (
            helper.join("Cargo.toml"),
            "[package]\nname='helper'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (helper.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n"),
        (
            unrelated.join("Cargo.toml"),
            "[package]\nname='unrelated'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (unrelated.join("src/lib.rs"), "pub fn unrelated() {}\n"),
        (
            owner_only.join("Cargo.toml"),
            "[package]\nname='owner-only'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (owner_only.join("src/lib.rs"), "pub fn owner_only() {}\n"),
    ];
    for (path, contents) in &files {
        fs::write(path, contents).unwrap();
    }
    let cargo = |directory: &Path, build_target: &Path| {
        let mut command = Command::new("cargo");
        command
            .current_dir(directory)
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_TARGET_DIR", build_target)
            .env("CARGO_BUILD_BUILD_DIR", build_target.join("build"))
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env_remove("CARGO_BUILD_TARGET")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER");
        command
    };
    for args in [
        vec!["generate-lockfile", "--offline"],
        vec!["build", "--locked", "--offline"],
    ] {
        let output = cargo(&app, &original_target).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let lock_path = app.join("Cargo.lock");
    let lock_bytes = fs::read(&lock_path).unwrap();
    let lock_modified = fs::metadata(&lock_path).unwrap().modified().unwrap();
    let policy = PathTopologyPolicy::new(projects.clone(), projects);
    let reporter = HookReporter::new(OutputVisibility::None);
    let runtime =
        build_dependency_runtime_plan(&app, Some(CompilationKind::CargoBuild), &reporter, &policy);
    assert!(runtime.fail_open_decision.is_none(), "{runtime:#?}");
    assert!(!runtime.sync_roots.contains(&unrelated));
    assert!(!runtime.sync_roots.contains(&owner_only));
    let sync = build_sync_closure_plan(&runtime.sync_roots, &app, "foreign-owner", &policy);
    let layout = build_owned_sync_closure_layout(
        &sync,
        &policy,
        fixture.path().join("worker/staging").to_str().unwrap(),
        ".rch-target-foreign-owner-pool-0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    assert_eq!(layout.plan.len(), 4);
    let primary = layout.plan.iter().find(|entry| entry.is_primary).unwrap();
    let owner = layout
        .plan
        .iter()
        .find(|entry| entry.local_root == workspace)
        .unwrap();
    assert_eq!(owner.mode, SyncClosureMode::WorkspaceMetadata);
    for entry in &layout.plan {
        fs::create_dir_all(&entry.remote_root).unwrap();
        let mut rsync = Command::new("rsync");
        rsync.arg("-a");
        if entry.mode == SyncClosureMode::WorkspaceMetadata {
            // Exercise real rsync selection with the filters a build sets up.
            // Full roots contain only these source files and Cargo's lockfile.
            let pipeline = || {
                TransferPipeline::new(
                    entry.local_root.clone(),
                    "foreign-owner".into(),
                    entry.root_hash.clone(),
                    rch_common::TransferConfig::default(),
                )
            };
            let overlay = select_workspace_root(pipeline(), true);
            let overlay = overlay.source_content_filter_policy().0.unwrap();
            assert!(overlay.iter().any(|pattern| pattern.contains("Cargo.toml")));
            assert!(
                !overlay.iter().any(|pattern| pattern.contains("pins.lock")),
                "a clean overlay takes that file from its base commit: {overlay:?}"
            );
            let selection = select_workspace_root(pipeline(), false);
            for pattern in selection.source_content_priority_excludes() {
                rsync.arg("--exclude").arg(pattern);
            }
            rsync.arg("--prune-empty-dirs");
            for pattern in selection.source_content_filter_policy().0.unwrap() {
                rsync.arg("--include").arg(pattern);
            }
            rsync.args(["--exclude", "*"]);
        }
        let output = rsync
            .arg(format!("{}/", entry.local_root.display()))
            .arg(format!("{}/", entry.remote_root))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(
        !Path::new(&owner.remote_root)
            .join("crates/unrelated")
            .exists()
    );
    assert!(!Path::new(&owner.remote_root).join("owner").exists());
    let mut inventory = BTreeMap::new();
    collect_inventory(
        Path::new(&layout.source_root),
        Path::new(&layout.source_root),
        &mut inventory,
    );
    let selected_manifest = Path::new(&primary.remote_root)
        .join("Cargo.toml")
        .strip_prefix(&layout.source_root)
        .unwrap()
        .to_path_buf();
    let owner_manifest = Path::new(&owner.remote_root)
        .join("Cargo.toml")
        .strip_prefix(&layout.source_root)
        .unwrap()
        .to_path_buf();
    validate_selected_cargo_tree_at(&inventory, &selected_manifest).unwrap();
    assert!(
        validate_selected_cargo_tree_at(&inventory, &owner_manifest).is_err(),
        "selecting the owner workspace must require its complete member/source closure"
    );
    let mut owner_as_dependency = inventory.clone();
    owner_as_dependency.insert(selected_manifest.clone(), SelectedCargoEntry::File(Some(
        "[package]\nname='foreign_owner_oracle'\nversion='0.1.0'\n[workspace]\n[dependencies]\nowner_root={path='../foreign'}\n".into(),
    )));
    let error =
        validate_selected_cargo_tree_at(&owner_as_dependency, &selected_manifest).unwrap_err();
    assert!(error.detail().contains("owner-build.rs"));
    assert!(error.detail().contains("owner-only"));
    assert!(
        !error.detail().contains("crates/unrelated"),
        "reaching the owner package must not activate unrelated workspace members: {error}"
    );
    owner_as_dependency.insert(selected_manifest.clone(), SelectedCargoEntry::File(Some(
        "[package]\nname='foreign_owner_oracle'\nversion='0.1.0'\n[workspace]\nmembers=['../foreign/crates/needed']\n[dependencies]\nowner_root={path='../foreign'}\n".into(),
    )));
    let error =
        validate_selected_cargo_tree_at(&owner_as_dependency, &selected_manifest).unwrap_err();
    assert!(
        error.detail().contains("crates/unrelated"),
        "a later workspace-role visit must upgrade a previously visited dependency: {error}"
    );
    let helper_manifest = inventory
        .keys()
        .find(|path| path.ends_with("foreign/crates/helper/Cargo.toml"))
        .unwrap();
    let member_manifest = inventory
        .keys()
        .find(|path| path.ends_with("foreign/crates/needed/Cargo.toml"))
        .unwrap();
    for (section, spec) in [
        (
            "dependencies",
            "{workspace=true,optional=true,path='ignored-member-path'}",
        ),
        ("dev-dependencies", "{workspace=true}"),
        ("build-dependencies", "{workspace=true}"),
        (
            "target.'cfg(target_os = \"none\")'.dependencies",
            "{workspace=true}",
        ),
    ] {
        let mut missing_helper = inventory.clone();
        missing_helper.remove(helper_manifest);
        missing_helper.insert(member_manifest.clone(), SelectedCargoEntry::File(Some(format!(
            "[package]\nname='needed'\nversion.workspace=true\nedition.workspace=true\n[{section}]\nhelper={spec}\n",
        ))));
        let error =
            validate_selected_cargo_tree_at(&missing_helper, &selected_manifest).unwrap_err();
        assert!(
            error
                .detail()
                .contains("workspace.dependencies.helper.path"),
            "{error}"
        );
    }
    for (replacement, expected) in [
        (
            "path='../../../../outside'",
            "workspace.dependencies.helper.path",
        ),
        ("path=42", "workspace dependency 'helper'"),
    ] {
        let mut unsafe_helper = inventory.clone();
        let Some(SelectedCargoEntry::File(Some(owner_text))) =
            unsafe_helper.get_mut(&owner_manifest)
        else {
            panic!("selected owner manifest text must be available");
        };
        *owner_text = owner_text.replace("path='crates/helper'", replacement);
        let error =
            validate_selected_cargo_tree_at(&unsafe_helper, &selected_manifest).unwrap_err();
        assert!(error.detail().contains(expected), "{error}");
    }
    let staged_lock = Path::new(&primary.remote_root).join("Cargo.lock");
    let staged_lock_modified = fs::metadata(&staged_lock).unwrap().modified().unwrap();
    let outcomes = layout
        .plan
        .iter()
        .cloned()
        .map(|entry| (entry, SyncRootOutcome::Synced))
        .collect::<Vec<_>>();
    let checks = synced_dependency_preflight_checks(&outcomes);
    let probe = build_remote_dependency_preflight_command(&checks).unwrap();
    let output = Command::new("sh").args(["-c", &probe]).output().unwrap();
    assert!(output.status.success());
    let (present, missing) =
        parse_dependency_preflight_probe_output(&String::from_utf8(output.stdout).unwrap());
    let report = build_dependency_preflight_report(
        &make_test_worker_config("local-rsync-cargo-fixture"),
        &outcomes,
        &present,
        &missing,
        None,
    );
    assert!(report.verified, "{report:#?}");
    let output = cargo(Path::new(&primary.remote_root), &target)
        .args(["build", "--locked", "--offline"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let executable = Command::new(target.join("debug/foreign_owner_oracle"))
        .output()
        .unwrap();
    assert!(executable.status.success());
    assert_eq!(executable.stdout, b"42\n");
    assert_eq!(fs::read(&lock_path).unwrap(), lock_bytes);
    assert_eq!(
        fs::metadata(&lock_path).unwrap().modified().unwrap(),
        lock_modified
    );
    assert_eq!(fs::read(&staged_lock).unwrap(), lock_bytes);
    assert_eq!(
        fs::metadata(&staged_lock).unwrap().modified().unwrap(),
        staged_lock_modified
    );
    for entry in &layout.plan {
        assert_eq!(
            fs::read(entry.local_root.join("Cargo.toml")).unwrap(),
            fs::read(Path::new(&entry.remote_root).join("Cargo.toml")).unwrap()
        );
    }
}

#[test]
fn test_dependency_runtime_plan_refuses_invalid_transitive_workspace_owners() {
    let _guard = test_guard!();
    let (fixture, policy) = topology_tempdir();
    let app = fixture.path().join("app");
    let bridge = fixture.path().join("bridge");
    let dependency = fixture.path().join("dep");
    let ordinary_package = fixture.path().join("not-a-workspace");
    for root in [&app, &bridge, &dependency, &ordinary_package] {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    }
    std::fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\nbridge = { path = '../bridge' }\n",
    )
    .unwrap();
    std::fs::write(
        bridge.join("Cargo.toml"),
        "[package]\nname = 'bridge'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\ndep = { path = '../dep' }\n",
    )
    .unwrap();
    std::fs::write(
        ordinary_package.join("Cargo.toml"),
        "[package]\nname = 'ordinary'\nversion = '0.1.0'\nedition = '2021'\n",
    )
    .unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("Cargo.toml"), "[workspace]\n").unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);

    // This transitive package has no inherited dependencies. Its invalid owner
    // must still refuse remote execution before sync planning can omit metadata.
    for (owner, expected_code) in [
        (
            ordinary_package.as_path(),
            DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION,
        ),
        (outside.path(), DEPENDENCY_PREFLIGHT_CODE_POLICY),
    ] {
        std::fs::write(
            dependency.join("Cargo.toml"),
            format!(
                "[package]\nname = 'dep'\nversion = '0.1.0'\nedition = '2021'\nworkspace = {:?}\n",
                owner.to_string_lossy()
            ),
        )
        .unwrap();
        let runtime = build_dependency_runtime_plan(
            &app,
            Some(CompilationKind::CargoBuild),
            &reporter,
            &policy,
        );
        let decision = runtime
            .fail_open_decision
            .expect("an invalid transitive owner must refuse remote execution");
        assert_eq!(decision.reason_code, expected_code, "{decision:#?}");
        assert!(should_force_local_fallback_for_runtime_fail_open(
            decision.reason_code
        ));
    }
}

#[test]
fn test_dependency_runtime_plan_refuses_conflicting_automatic_workspace_owners() {
    let _guard = test_guard!();
    let (fixture, policy) = topology_tempdir();
    let app = fixture.path().join("app");
    let nested = app.join("nested");
    let foreign = fixture.path().join("foreign");
    for root in [&app, &nested, &foreign] {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    }
    std::fs::write(
        foreign.join("Cargo.toml"),
        "[workspace]\nmembers=['../app/nested']\nresolver='2'\n",
    )
    .unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);
    let mut incorrectly_admitted = Vec::new();
    for (section, dependency) in [
        ("dependencies", "{path='nested',optional=true}"),
        ("dev-dependencies", "{path='nested'}"),
        (
            "target.'cfg(target_os = \"none\")'.dependencies",
            "{path='nested'}",
        ),
    ] {
        for (owner, declaration) in [
            ("nested root", "[workspace]\n"),
            ("foreign pointer", "workspace='../../foreign'\n"),
        ] {
            std::fs::write(
                app.join("Cargo.toml"),
                format!(
                    "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[workspace]\nresolver='2'\n[{section}]\nnested={dependency}\n",
                ),
            )
            .unwrap();
            std::fs::write(
                nested.join("Cargo.toml"),
                format!(
                    "[package]\nname='nested'\nversion='0.1.0'\nedition='2021'\n{declaration}",
                ),
            )
            .unwrap();
            let runtime = build_dependency_runtime_plan(
                &app,
                Some(CompilationKind::CargoBuild),
                &reporter,
                &policy,
            );
            let decision = runtime.fail_open_decision.as_ref();
            if decision.map(|decision| decision.reason_code)
                != Some(DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION)
            {
                incorrectly_admitted.push(format!("{section}/{owner}: {decision:?}"));
            } else {
                assert!(should_force_local_fallback_for_runtime_fail_open(
                    decision.unwrap().reason_code
                ));
            }
        }
    }
    // Exclusion deliberately keeps a nested dependency in its own workspace.
    // It must not be rejected merely because the dependency is below the root.
    std::fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[workspace]\nexclude=['nested']\nresolver='2'\n[dependencies]\nnested={path='nested',optional=true}\n",
    )
    .unwrap();
    std::fs::write(
        nested.join("Cargo.toml"),
        "[package]\nname='nested'\nversion='0.1.0'\nedition='2021'\n[workspace]\n",
    )
    .unwrap();
    let excluded =
        build_dependency_runtime_plan(&app, Some(CompilationKind::CargoBuild), &reporter, &policy);
    assert!(excluded.fail_open_decision.is_none(), "{excluded:#?}");
    assert!(excluded.sync_roots.contains(&nested));
    assert!(
        incorrectly_admitted.is_empty(),
        "conflicting automatic workspace ownership must force E415 local fallback:\n{}",
        incorrectly_admitted.join("\n")
    );
    assert!(!app.join("Cargo.lock").exists());
}

#[test]
fn test_build_sync_closure_plan_collapses_intra_workspace_members() {
    let _guard = test_guard!();
    // rch#33: building AT a workspace root, its members arrive as separate sync
    // roots physically inside the primary Full root. They are already covered by
    // the primary sync, so their redundant per-member Full entries must collapse
    // to a single planned root (restoring #8, without regressing the foreign-
    // workspace metadata path exercised by the sibling test above).
    let (temp_dir, policy) = topology_tempdir();
    let workspace_root = temp_dir.path().join("workspace");
    let alpha = workspace_root.join("crates/alpha");
    let beta = workspace_root.join("crates/beta");
    let gamma = workspace_root.join("crates/gamma");
    for dir in [&alpha, &beta, &gamma] {
        std::fs::create_dir_all(dir).expect("create member dir");
    }

    let plan = build_sync_closure_plan(
        &[
            workspace_root.clone(),
            alpha.clone(),
            beta.clone(),
            gamma.clone(),
        ],
        &workspace_root,
        "ws_hash",
        &policy,
    );

    assert_eq!(
        plan.len(),
        1,
        "intra-workspace members must collapse to the single workspace root, got {:?}",
        plan.iter()
            .map(|e| e.local_root.clone())
            .collect::<Vec<_>>()
    );
    let primary = &plan[0];
    assert!(primary.is_primary, "the sole root must be the primary");
    assert_eq!(primary.local_root, workspace_root);
    assert_eq!(primary.mode, SyncClosureMode::Full);
}

#[test]
fn test_build_dependency_runtime_plan_keeps_workspace_member_roots() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep_workspace_root = temp_dir.path().join("dep_workspace");
    let dep_member_root = dep_workspace_root.join("crates/member");

    std::fs::create_dir_all(project_root.join("src")).expect("create project src");
    std::fs::create_dir_all(dep_member_root.join("src")).expect("create member src");
    std::fs::write(
        project_root.join("Cargo.toml"),
        r#"[package]
name = "project"
version = "0.1.0"
edition = "2024"

[dependencies]
member = { path = "../dep_workspace/crates/member" }
"#,
    )
    .expect("write project manifest");
    std::fs::write(project_root.join("src/lib.rs"), "pub fn project() {}\n")
        .expect("write project lib");
    std::fs::write(
        dep_workspace_root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/member"]
"#,
    )
    .expect("write workspace manifest");
    std::fs::write(
        dep_member_root.join("Cargo.toml"),
        r#"[package]
name = "member"
version = "0.1.0"
edition = "2024"
"#,
    )
    .expect("write member manifest");
    std::fs::write(dep_member_root.join("src/lib.rs"), "pub fn member() {}\n")
        .expect("write member lib");

    let project_root = std::fs::canonicalize(&project_root).expect("canonicalize project");
    let dep_workspace_root =
        std::fs::canonicalize(&dep_workspace_root).expect("canonicalize workspace");
    let dep_member_root = std::fs::canonicalize(&dep_member_root).expect("canonicalize member");
    let reporter = HookReporter::new(OutputVisibility::None);

    let plan = build_dependency_runtime_plan(
        &project_root,
        Some(CompilationKind::CargoCheck),
        &reporter,
        &policy,
    );

    assert!(
        plan.fail_open_decision.is_none(),
        "dependency runtime planning should stay on the ready path"
    );
    assert!(
        plan.sync_roots.contains(&dep_member_root),
        "workspace member root must stay in the runtime sync roots"
    );
    assert!(
        !plan.sync_roots.contains(&dep_workspace_root),
        "workspace root should be added later as metadata-only sync, not full runtime root"
    );
    assert!(
        plan.sync_roots.contains(&project_root),
        "primary project root must remain in the sync roots"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn native_budget_refusal_precedes_transfer_and_does_not_blame_the_worker() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    let (_temp_dir, policy) = topology_tempdir();
    let mut worker = SelectedWorker {
        id: WorkerId::new("native-budget-worker"),
        host: "not-contacted.invalid".to_string(),
        user: "unused".to_string(),
        identity_file: "unused".to_string(),
        remote_base: None,
        slots_available: 64,
        reserved_slots: None,
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 90.0,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };
    let reporter = HookReporter::new(OutputVisibility::None);
    for (command, grant) in [
        ("ninja -j32", None),
        ("ninja -j32", Some(0)),
        ("ninja -j$JOBS", Some(2)),
    ] {
        worker.reserved_slots = grant;
        let result = Box::pin(execute_remote_compilation(
            &worker,
            command,
            TransferConfig::default(),
            Vec::new(),
            true,
            None,
            &rch_common::CompilationConfig::default(),
            None,
            Some(CompilationKind::Ninja),
            &reporter,
            "/not-contacted.sock",
            ColorMode::Auto,
            None,
            None,
            None,
            &policy,
            None,
            false,
            false,
            &[],
            None,
            false,
            &[],
            rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
            None,
            true,
        ))
        .await;
        let error = result
            .as_ref()
            .expect_err("native execution requires a proven job budget");
        assert!(matches!(
            error.downcast_ref::<TransferError>(),
            Some(TransferError::TransferSkipped { reason })
                if reason.contains("native build job budget")
        ));
        assert_eq!(
            classify_remote_pipeline_failure(error),
            RemotePipelineFailurePolicy::AllowLocalFallback
        );
        assert!(!remote_release_faults(&result, &worker.id).worker_fault);
    }
}

#[tokio::test]
#[serial(mock_global)]
async fn registered_preflight_rejection_sends_heartbeat_and_stops_guard() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let _retained = temp_dir._dir.keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("heartbeat.sock");
    let listener = UnixListener::bind(&socket).expect("bind heartbeat receiver");
    let socket_path = socket.to_string_lossy().into_owned();
    let (received_tx, mut received_rx) = tokio::sync::mpsc::unbounded_channel();
    let receiver = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept heartbeat");
            let (reader, mut writer) = stream.into_split();
            let mut reader = TokioBufReader::new(reader);
            let mut request = String::new();
            if reader.read_line(&mut request).await.expect("read route") == 0 {
                // Dropping the guard can cancel its background send after
                // connect but before writing. EOF is not a heartbeat.
                continue;
            }
            assert_eq!(request, "POST /build-heartbeat\n");
            let mut body = String::new();
            if reader.read_line(&mut body).await.expect("read heartbeat") == 0 {
                continue;
            }
            let heartbeat: BuildHeartbeatRequest = serde_json::from_str(&body).unwrap();
            let response = serde_json::json!({
                "status": "ok",
                "build_id": heartbeat.build_id,
                "worker_id": heartbeat.worker_id,
                "phase": match heartbeat.phase {
                    BuildHeartbeatPhase::SyncUp => "sync_up",
                    BuildHeartbeatPhase::Execute => "execute",
                    BuildHeartbeatPhase::SyncDown => "sync_down",
                    BuildHeartbeatPhase::Finalize => "finalize",
                },
            });
            let response =
                format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{response}\n");
            received_tx.send(heartbeat).expect("retain heartbeat");
            if let Err(error) = writer.write_all(response.as_bytes()).await {
                // Guard drop may close the peer after its complete request.
                assert!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ),
                    "unexpected heartbeat acknowledgement error: {error}"
                );
            }
        }
    });
    let worker = SelectedWorker {
        id: WorkerId::new("preflight-worker"),
        host: "unused.invalid".to_string(),
        user: "unused".to_string(),
        identity_file: "unused".to_string(),
        remote_base: None,
        slots_available: 1,
        reserved_slots: Some(1),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 1.0,
        declared_os: Some("windows".to_string()),
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };
    let reporter = HookReporter::new(OutputVisibility::None);
    let result = Box::pin(execute_remote_compilation(
        &worker,
        "cargo check",
        TransferConfig::default(),
        Vec::new(),
        true,
        None,
        &rch_common::CompilationConfig::default(),
        None,
        Some(CompilationKind::CargoCheck),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        Some(71),
        Some("preflight-wrapper"),
        None,
        &policy,
        None,
        true,
        false,
        &[],
        None,
        false,
        &[],
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;
    assert!(result.unwrap_err().to_string().contains("require the Unix"));
    // The loop's first tick fires at once on the heartbeat runtime's thread, so
    // it can reach the socket before the preflight update and still carry the
    // initial `build_started` detail (seen on a loaded root worker in the
    // 2.1.44 gate). The awaited flush must have delivered `source_validation`
    // before the rejection returned; nothing else may have been sent.
    let mut before_rejection = Vec::new();
    while let Ok(heartbeat) = received_rx.try_recv() {
        before_rejection.push(heartbeat);
    }
    for heartbeat in &before_rejection {
        assert_eq!(heartbeat.build_id, 71);
        assert_eq!(heartbeat.worker_id, worker.id);
        assert_eq!(heartbeat.hook_pid, Some(std::process::id()));
        assert_eq!(
            heartbeat.local_wrapper_id.as_deref(),
            Some("preflight-wrapper")
        );
        assert_eq!(heartbeat.phase, BuildHeartbeatPhase::SyncUp);
        assert!(heartbeat.remote_pgid_file.is_none());
    }
    let details: Vec<Option<&str>> = before_rejection
        .iter()
        .map(|heartbeat| heartbeat.detail.as_deref())
        .collect();
    assert!(
        details.contains(&Some("source_validation")),
        "the flushed preflight heartbeat must arrive before the rejection: {details:?}"
    );
    assert!(
        details
            .iter()
            .all(|detail| matches!(detail, Some("source_validation" | "build_started"))),
        "unexpected heartbeat before the rejection: {details:?}"
    );
    assert!(
        details
            .iter()
            .filter(|detail| **detail == Some("build_started"))
            .count()
            <= 1,
        "only the loop's first tick may predate the preflight update: {details:?}"
    );
    // The loop ticks on another thread, so its first heartbeat may already be in
    // the socket when the guard stops it. Accept what arrives within a second,
    // then wait past the production interval: an early error must stop the loop.
    let settled = tokio::time::Instant::now() + Duration::from_secs(1);
    while let Ok(Some(_)) = tokio::time::timeout_at(settled, received_rx.recv()).await {}
    assert!(
        tokio::time::timeout(Duration::from_secs(6), received_rx.recv())
            .await
            .is_err()
    );

    // While preflight is still working, periodic liveness must not invent
    // forward progress. Exercise the same guard over a real daemon socket.
    let heartbeat_loop = BuildHeartbeatLoop::start(
        &socket_path,
        72,
        &worker.id,
        Some("preflight-wrapper"),
        None,
    );
    heartbeat_loop.update_phase(
        BuildHeartbeatPhase::SyncUp,
        Some("source_validation".to_string()),
    );
    let mut first = tokio::time::timeout(Duration::from_secs(6), received_rx.recv())
        .await
        .expect("initial interval heartbeat")
        .unwrap();
    // Here, too, the loop's first tick can predate the phase update, which
    // does count as progress.
    if first.detail.as_deref() == Some("build_started") {
        first = tokio::time::timeout(Duration::from_secs(6), received_rx.recv())
            .await
            .expect("heartbeat after the phase update")
            .unwrap();
    }
    let next = tokio::time::timeout(Duration::from_secs(6), received_rx.recv())
        .await
        .expect("periodic preflight heartbeat")
        .unwrap();
    assert_eq!(first.build_id, 72);
    assert_eq!(first.detail.as_deref(), Some("source_validation"));
    assert_eq!(next.build_id, first.build_id);
    assert_eq!(next.progress_counter, first.progress_counter);
    assert_eq!(next.detail.as_deref(), Some("source_validation"));
    assert!(next.remote_pgid_file.is_none());
    drop(heartbeat_loop);
    receiver.abort();
    assert!(receiver.await.unwrap_err().is_cancelled());
}

#[tokio::test]
#[serial(mock_global)]
async fn test_execute_remote_compilation_syncs_custom_cargo_target_dir_artifacts() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();

    let socket_path = format!(
        "/tmp/rch_test_custom_target_artifacts_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    // `execute_remote_compilation` reads the current project root from
    // `std::env::current_dir()` and normalizes it through the supplied
    // topology policy. Pin the cwd to a tempdir and build a policy that
    // recognises it so the test runs anywhere (including CI runners with
    // no `/data/projects`).
    let (mut temp_dir, policy) = topology_tempdir();
    temp_dir.keep_after_test();
    let project_dir = temp_dir.path().join("remote_compilation_helper");
    std::fs::create_dir_all(&project_dir).expect("create project dir");
    write_minimal_cargo_manifest(&project_dir);
    let custom_target_dir_path = project_dir.join(".rch-test-target-cache");
    let custom_target_dir = custom_target_dir_path.to_string_lossy().to_string();

    let prev_cwd = std::env::current_dir().ok();
    std::env::set_current_dir(&project_dir).expect("cd into project dir");

    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("mock-worker"),
        host: "mock.host.local".to_string(),
        user: "mockuser".to_string(),
        identity_file: "~/.ssh/mock_key".to_string(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 90.0,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };

    let reporter = HookReporter::new(OutputVisibility::None);
    let result = Box::pin(execute_remote_compilation(
        &worker,
        "cargo build",
        TransferConfig::default(),
        Vec::new(),
        true,
        Some(PathBuf::from(&custom_target_dir)),
        &rch_common::CompilationConfig::default(),
        None,
        Some(CompilationKind::CargoBuild),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        None,
        None,
        None,
        &policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &[],
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;

    // Restore cwd before any assertion so a failure doesn't poison other tests.
    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }

    let execution = result.expect("remote execution should succeed in mock mode");
    assert_eq!(execution.exit_code, 0);

    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let custom_target_artifact_sync = rsync_logs
        .iter()
        .find(|entry| {
            entry.phase == mock::Phase::Artifacts
                && entry.destination == custom_target_dir
                && entry.source.contains(".rch-target")
        })
        .expect(
            "expected artifact retrieval into custom CARGO_TARGET_DIR from worker .rch-target path",
        );
    assert!(
        custom_target_artifact_sync
            .source
            .contains(".rch-target-mock-worker-"),
        "expected per-job remote target dir, got {}",
        custom_target_artifact_sync.source
    );
    assert!(
        !custom_target_artifact_sync.source.contains("/.rch-target/"),
        "custom target sync must not use the shared .rch-target dir: {}",
        custom_target_artifact_sync.source
    );

    let ssh_logs = mock::global_ssh_invocations_snapshot();
    let execute_command = ssh_logs
        .iter()
        .find(|entry| entry.phase == mock::Phase::Execute)
        .and_then(|entry| entry.command.as_deref())
        .expect("execute command should be recorded");
    assert!(
        execute_command.contains("CARGO_TARGET_DIR=")
            && execute_command.contains(".rch-target-mock-worker-"),
        "expected remote Cargo execution to force per-job worker CARGO_TARGET_DIR, got {execute_command}"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_terminal_source_sync_failure_never_launches_remote_cargo() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    let socket_path = format!(
        "/tmp/rch_test_pre_cargo_sync_failure_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let rsync_config = MockRsyncConfig {
        fail_sync_attempts: 3,
        ..MockRsyncConfig::success()
    };
    let _overrides = TestOverridesGuard::set(&socket_path, MockConfig::default(), rsync_config);
    mock::clear_global_invocations();

    let (mut temp_dir, policy) = topology_tempdir();
    temp_dir.keep_after_test();
    let project_dir = temp_dir.path().join("remote_compilation_helper");
    std::fs::create_dir_all(&project_dir).expect("create project dir");
    write_minimal_cargo_manifest(&project_dir);
    let prev_cwd = std::env::current_dir().ok();
    std::env::set_current_dir(&project_dir).expect("cd into project dir");
    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("mock-worker"),
        host: "mock.host.local".to_string(),
        user: "mockuser".to_string(),
        identity_file: "~/.ssh/mock_key".to_string(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 90.0,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };
    let transfer_config = TransferConfig {
        sync_timeout_ms: Some(1_000),
        retry: rch_common::RetryConfig {
            max_attempts: 3,
            base_delay_ms: 0,
            max_delay_ms: 0,
            jitter_factor: 0.0,
            total_timeout_ms: 1,
        },
        ..TransferConfig::default()
    };
    let reporter = HookReporter::new(OutputVisibility::Summary);

    let result = Box::pin(execute_remote_compilation(
        &worker,
        "cargo check",
        transfer_config,
        Vec::new(),
        true,
        None,
        &rch_common::CompilationConfig::default(),
        None,
        Some(CompilationKind::CargoCheck),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        None,
        None,
        None,
        &policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &[],
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;

    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }

    let error = result.expect_err("source sync exhaustion must stop before Cargo");
    let history = error
        .downcast_ref::<crate::transfer::TransferAttemptsExhausted>()
        .expect("typed source-transfer history");
    assert_eq!(history.attempts.len(), 3);
    assert_eq!(
        mock::global_rsync_invocations_snapshot()
            .iter()
            .filter(|entry| entry.phase == mock::Phase::Sync)
            .count(),
        3
    );
    assert_eq!(
        mock::global_ssh_invocations_snapshot()
            .iter()
            .filter(|entry| entry.phase == mock::Phase::Execute)
            .count(),
        0,
        "terminal source-transfer failure must launch remote Cargo exactly zero times"
    );
    assert_eq!(
        source_sync_terminal_summary(&history.attempts, false).as_deref(),
        Some(
            "[RCH] source sync failed before remote Cargo execution after 3/3 attempts; remote Cargo was not started: Mock: Sync failed (transient) - Connection timed out"
        )
    );
}

/// bd-hoxgn: the pack never overrides a profile setting the project declares
/// in its workspace root manifest or in `.cargo/config.toml` under that root.
#[test]
fn test_layer0_pack_respects_profile_settings_the_project_declares() {
    let all = rch_common::types::Layer0Config {
        enabled: true,
        release_lto_thin: true,
        release_codegen_units_1: true,
        debug_line_tables_only: true,
    };
    let keys = |dir: &Path| -> Vec<String> {
        layer0_env_for_lane(&all, false, Some(dir))
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    };
    let every = [
        "CARGO_PROFILE_RELEASE_LTO",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
        "CARGO_PROFILE_DEV_DEBUG",
        "CARGO_PROFILE_TEST_DEBUG",
    ];
    let temp = tempfile::Builder::new()
        .prefix("rch-layer0-profile-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = temp.path();
    let member = root.join("crates/member");
    std::fs::create_dir_all(member.join(".cargo")).unwrap();
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"member\"\n[workspace]\n[profile.dev]\ndebug = 2\n",
    )
    .unwrap();
    // Explicit standalone root (`[workspace]`): the member is its own root even
    // when scratch lies beneath an enclosing workspace, and its dev debug also
    // covers test, which inherits dev.
    assert_eq!(keys(&member), every[..2]);

    // Without its own `[workspace]`, a member inherits its enclosing workspace
    // root's profiles and ignores member-level `[profile.*]`.
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"member\"\n[profile.dev]\ndebug = 2\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/member\"]\n[profile.test]\ndebug = 0\n",
    )
    .unwrap();
    assert_eq!(keys(&member), every[..3]);

    // A nested directory without its own `[workspace]` boundary also inherits
    // the enclosing workspace root's declared profiles.
    let nested = root.join("crates/nested");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(keys(&nested), every[..3]);

    // A `.cargo/config.toml` inside the tree counts too.
    std::fs::write(
        member.join(".cargo/config.toml"),
        "[profile.release]\nlto = \"fat\"\n",
    )
    .unwrap();
    assert_eq!(
        keys(&member),
        [
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
            "CARGO_PROFILE_DEV_DEBUG"
        ]
    );

    // Nothing declared in an explicit standalone boundary: every enabled knob applies.
    let bare = root.join("standalone-bare");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::write(
        bare.join("Cargo.toml"),
        "[package]\nname = \"bare\"\n[workspace]\n",
    )
    .unwrap();
    assert_eq!(keys(&bare), every);
    assert!(layer0_env_for_lane(&all, true, Some(&bare)).is_empty());
}

/// bd-hoxgn: the Layer 0 pack must reach the command that actually runs. It
/// used to be attached only to workspace-metadata roots, which never execute,
/// so an enabled `[layer0]` changed nothing for an ordinary project.
#[tokio::test]
#[serial(mock_global)]
async fn test_layer0_pack_and_remote_test_threads_reach_executed_command() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    let socket_path = format!(
        "/tmp/rch_test_layer0_exec_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let (mut temp_dir, policy) = topology_tempdir();
    temp_dir.keep_after_test();
    let project_dir = temp_dir.path().join("remote_compilation_helper");
    std::fs::create_dir_all(&project_dir).expect("create project dir");
    write_minimal_cargo_manifest(&project_dir);
    let prev_cwd = std::env::current_dir().ok();
    std::env::set_current_dir(&project_dir).expect("cd into project dir");

    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("mock-worker"),
        host: "mock.host.local".to_string(),
        user: "mockuser".to_string(),
        identity_file: "~/.ssh/mock_key".to_string(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 90.0,
        declared_os: None,
        project_lane: 0,
        memory: Some(rch_common::types::BuildMemoryNeed {
            bytes: 21_000_000_000.try_into().unwrap(),
            required: true,
        }),
        disk_budget: None,
    };
    let reporter = HookReporter::new(OutputVisibility::None);
    let layer0 = rch_common::types::Layer0Config {
        enabled: true,
        debug_line_tables_only: true,
        ..rch_common::types::Layer0Config::default()
    };
    assert!(layer0_env_for_lane(&layer0, true, None).is_empty());
    let layer0_env = layer0_env_for_lane(&layer0, false, None);
    let toolchain = ToolchainInfo::new("nightly", Some("2026-08-31".into()), "executed command");
    let result = Box::pin(execute_remote_compilation(
        &worker,
        "cargo test",
        TransferConfig::default(),
        Vec::new(),
        // A CARGO_PROFILE_*_DEBUG of whoever runs this suite would win over
        // the pack.
        false,
        None,
        &rch_common::CompilationConfig::default(),
        Some(&toolchain),
        Some(CompilationKind::CargoTest),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        None,
        None,
        None,
        &policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &layer0_env,
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;
    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }

    let execution = result.expect("remote execution should succeed in mock mode");
    assert_eq!(execution.exit_code, 0);
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    let execute_command = ssh_logs
        .iter()
        .find(|entry| entry.phase == mock::Phase::Execute)
        .and_then(|entry| entry.command.as_deref())
        .expect("execute command should be recorded");
    // The disk-budget supervisor nests the build in one more shell-quoting
    // layer, so compare the assignments with the quoting removed.
    let unquoted: String = execute_command
        .chars()
        .filter(|c| !matches!(c, '\'' | '\\'))
        .collect();
    // The actual grant is four; both available slots and the default test
    // estimate are eight. Only the selected worker's grant may be exported.
    assert!(
        unquoted.contains("RUST_TEST_THREADS=4; export RUST_TEST_THREADS;"),
        "the admitted grant must reach the executed command: {execute_command}"
    );
    // So must the RAM that the worker shall reserve (bd-4uo9p).
    assert!(
        unquoted.contains(r#""memory":{"bytes":21000000000,"required":true}"#),
        "{execute_command}"
    );
    // The selected toolchain used to stop at the managed cache's shell, and
    // the worker built with its own default (bd-wr7tc).
    let handover = unquoted.find("rch_tc=nightly-2026-08-31;");
    assert!(
        handover.is_some() && handover < unquoted.find(" rch-cargo-cache "),
        "the selected toolchain must reach the executed command: {execute_command}"
    );
    for assignment in [
        "CARGO_PROFILE_DEV_DEBUG=line-tables-only",
        "CARGO_PROFILE_TEST_DEBUG=line-tables-only",
    ] {
        assert!(
            unquoted.contains(assignment),
            "expected {assignment} on the executed command, got {execute_command}"
        );
    }
}

/// bd-88zks: `[remediation.pooled_target] pooling_enabled = false` gives the
/// forwarded target dir a unique-per-job name, like `RCH_DISABLE_TARGET_REUSE=1`.
/// The knob used to be printed by `rch config` and read by nothing.
#[tokio::test]
#[serial(mock_global)]
async fn test_pooling_disabled_in_config_uses_unique_per_job_target_dir() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    let mut commands = Vec::new();
    for pooling_enabled in [true, false] {
        let socket_path = format!(
            "/tmp/rch_test_pooling_{pooling_enabled}_{}_{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be after epoch")
                .as_nanos()
        );
        let _overrides = TestOverridesGuard::set(
            &socket_path,
            MockConfig::default(),
            MockRsyncConfig::success(),
        );
        mock::clear_global_invocations();

        let (mut temp_dir, policy) = topology_tempdir();
        temp_dir.keep_after_test();
        let project_dir = temp_dir.path().join("remote_compilation_helper");
        std::fs::create_dir_all(&project_dir).expect("create project dir");
        write_minimal_cargo_manifest(&project_dir);
        let prev_cwd = std::env::current_dir().ok();
        std::env::set_current_dir(&project_dir).expect("cd into project dir");

        let worker = SelectedWorker {
            id: rch_common::WorkerId::new("mock-worker"),
            host: "mock.host.local".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        };
        let reporter = HookReporter::new(OutputVisibility::None);
        let result = Box::pin(execute_remote_compilation(
            &worker,
            "cargo build",
            TransferConfig::default(),
            Vec::new(),
            true,
            Some(project_dir.join("target")),
            &rch_common::CompilationConfig::default(),
            None,
            Some(CompilationKind::CargoBuild),
            &reporter,
            &socket_path,
            ColorMode::Auto,
            None,
            None,
            None,
            &policy,
            None,
            false,
            false,
            &[],
            None,
            false,
            &[],
            rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
            None,
            pooling_enabled,
        ))
        .await;
        if let Some(prev) = prev_cwd {
            let _ = std::env::set_current_dir(prev);
        }

        result.expect("remote execution should succeed in mock mode");
        let execute_command = mock::global_ssh_invocations_snapshot()
            .iter()
            .find(|entry| entry.phase == mock::Phase::Execute)
            .and_then(|entry| entry.command.clone())
            .expect("execute command should be recorded");
        commands.push(execute_command);
    }

    // build_id is None, so the unique-per-job name carries this process id.
    let per_job = format!("-pid-{}-", std::process::id());
    let (pooled, unpooled) = (&commands[0], &commands[1]);
    assert!(
        pooled.contains(".rch-target-") && pooled.contains("-pool-") && !pooled.contains(&per_job),
        "pooling_enabled = true must use the pooled target dir: {pooled}"
    );
    assert!(
        unpooled.contains(".rch-target-")
            && unpooled.contains(&per_job)
            && !unpooled.contains("-pool-"),
        "pooling_enabled = false must use a unique-per-job target dir: {unpooled}"
    );
}

/// Issue #19 Fix 1: a SUCCESSFUL remote compile whose artifacts fail to sync
/// back must NOT report exit 0 for an artifact-producing kind — the local
/// build is incomplete, so the hook returns a non-zero, build-failure-class
/// code. (A test/diagnostic kind, which streams its output and needs no local
/// artifact, still returns the remote exit code on the same failure.)
#[tokio::test]
#[serial(mock_global)]
async fn test_artifact_sync_failure_fails_an_artifact_producing_build() {
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();

    let socket_path = format!(
        "/tmp/rch_test_artifact_fail_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );

    // Mock SSH succeeds (remote compile exit 0) but rsync artifact retrieval
    // ALWAYS fails — exactly the silent-footgun scenario.
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::artifact_failure(),
    );
    mock::clear_global_invocations();

    let (mut temp_dir, policy) = topology_tempdir();
    temp_dir.keep_after_test();
    let project_dir = temp_dir.path().join("remote_compilation_helper");
    std::fs::create_dir_all(&project_dir).expect("create project dir");
    write_minimal_cargo_manifest(&project_dir);

    let prev_cwd = std::env::current_dir().ok();
    std::env::set_current_dir(&project_dir).expect("cd into project dir");

    let worker = SelectedWorker {
        id: rch_common::WorkerId::new("mock-worker"),
        host: "mock.host.local".to_string(),
        user: "mockuser".to_string(),
        identity_file: "~/.ssh/mock_key".to_string(),
        remote_base: None,
        slots_available: 8,
        reserved_slots: Some(4),
        selection_us: None,
        queue_timing_v1: None,
        speed_score: 90.0,
        declared_os: None,
        project_lane: 0,
        memory: None,
        disk_budget: None,
    };
    let reporter = HookReporter::new(OutputVisibility::None);

    // Artifact-producing kind (cargo build): a failed sync-back is FATAL.
    // Keep both large awaited compilation futures out of this test's state
    // machine; qualification must still run with the default test-thread stack.
    let build = Box::pin(execute_remote_compilation(
        &worker,
        "cargo build",
        TransferConfig::default(),
        Vec::new(),
        true,
        None,
        &rch_common::CompilationConfig::default(),
        None,
        Some(CompilationKind::CargoBuild),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        None,
        None,
        None,
        &policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &[],
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;

    // Test kind (cargo test): output streamed, no required artifact — the
    // remote exit code (0) is preserved despite the same artifact failure.
    mock::clear_global_invocations();
    let test_run = Box::pin(execute_remote_compilation(
        &worker,
        "cargo test",
        TransferConfig::default(),
        Vec::new(),
        true,
        None,
        &rch_common::CompilationConfig::default(),
        None,
        Some(CompilationKind::CargoTest),
        &reporter,
        &socket_path,
        ColorMode::Auto,
        None,
        None,
        None,
        &policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &[],
        rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        None,
        true,
    ))
    .await;

    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }

    let build = build.expect("remote execution should return Ok in mock mode");
    assert_ne!(
        build.exit_code, 0,
        "a successful compile with a failed artifact sync-back must NOT exit 0"
    );
    assert_eq!(
        build.exit_code, EXIT_ARTIFACT_TRANSFER_FAILED,
        "artifact-transfer failure must surface the build-failure-class exit code"
    );
    let failure = build.collection_failure.expect("failed build delivery");
    assert_eq!(failure.payload_exit_code, 0);
    assert_eq!(failure.code, ErrorCode::BuildArtifactMissing);

    let test_run = test_run.expect("remote execution should return Ok in mock mode");
    assert!(test_run.collection_failure.is_none());
    assert_eq!(
        test_run.exit_code, 0,
        "cargo test streams its output; a missing artifact must not fail it"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_delegates_to_rch_exec() {
    // Test that cargo test commands are delegated to rch exec
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    mock::clear_global_invocations();
    crate::config::set_test_config_override(Some(rch_common::RchConfig::default()));

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    crate::config::set_test_config_override(None);

    // Hook should delegate to rch exec
    assert!(
        output.is_allow(),
        "cargo test should be allowed via delegation"
    );
    let cmd = delegated_command(&output);
    assert_eq!(cmd, "rch exec -- cargo test");

    // No rsync/SSH during hook - that happens in run_exec
    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(rsync_logs.is_empty(), "Hook should not invoke rsync");
    assert!(ssh_logs.is_empty(), "Hook should not invoke SSH");
}

#[tokio::test]
#[serial(mock_global)]
async fn test_compound_chain_delegates_every_compilation_segment() {
    // Issue #50: `cargo build --release && cargo test` must offload BOTH
    // builds, not only the final segment.
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    mock::clear_global_invocations();
    crate::config::set_test_config_override(Some(rch_common::RchConfig::default()));

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build --release && cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    crate::config::set_test_config_override(None);

    assert!(output.is_allow());
    let cmd = delegated_command(&output);
    assert_eq!(
        cmd,
        "rch exec -- cargo build --release && rch exec -- cargo test"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_hook_leaves_non_allowlisted_tool_local() {
    // Issue #51: a persisted allowlist that predates Go support keeps `go test`
    // local. The hook must not rewrite it (the reason line goes to stderr).
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    mock::clear_global_invocations();
    let mut config = rch_common::RchConfig::default();
    config.execution.allowlist = vec!["cargo".to_string()];
    assert_eq!(
        config.execution.missing_builtin_bases().first().copied(),
        Some("rustc"),
        "the allowlist gap must be discoverable from config"
    );
    assert!(config.execution.missing_builtin_bases().contains(&"go"));
    crate::config::set_test_config_override(Some(config));

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "go test ./...".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    crate::config::set_test_config_override(None);

    assert!(output.is_allow());
    assert!(
        !matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "non-allowlisted command must be allowed unchanged, got {output:?}"
    );
}

fn configured_job_rewrite_fixture() -> rch_common::RchConfig {
    rch_common::RchConfig {
        jobs: toml::from_str(
            r#"
intercept_enabled = true

[[rules]]
name = "mutants"
argv_prefix = ["cargo", "mutants"]
required_flags = ["--workspace"]
result_dirs = ["mutants.out"]
require_tools = ["cargo-mutants"]
output_flag = "--output"
"#,
        )
        .unwrap(),
        ..Default::default()
    }
}

#[test]
fn configured_job_rewrite_carries_fresh_results_without_reinterpreting_payload() {
    let mut config = configured_job_rewrite_fixture();
    config.jobs.rules[0].fresh_result_dirs = true;
    let command = "cargo mutants --workspace --output 'reports/current run' -- --fresh-result-dirs 'literal$HOME' ''";
    let rewritten = configured_job_command(command, &config)
        .unwrap()
        .expect("fresh job rule must delegate");
    let argv = shell_words::split(&rewritten).unwrap();
    let separator = argv.iter().position(|word| word == "--").unwrap();
    assert_eq!(&argv[..3], ["rch", "exec", "--job"]);
    assert_eq!(
        argv[..separator]
            .iter()
            .filter(|word| word.as_str() == "--fresh-result-dirs")
            .count(),
        1,
        "fresh output policy must reach rch exec exactly once"
    );
    assert!(argv[..separator].contains(&"--result-dir=reports/current run".to_string()));
    assert!(argv[..separator].contains(&"--require-tool=cargo-mutants".to_string()));
    assert_eq!(
        &argv[separator + 1..],
        shell_words::split(command).unwrap(),
        "literal output override, delimiter and empty/quoted payload must survive"
    );
}

#[test]
fn configured_job_rewrite_keeps_fresh_results_default_off() {
    let config = configured_job_rewrite_fixture();
    let command = "cargo mutants --workspace -- --fresh-result-dirs";
    let rewritten = configured_job_command(command, &config).unwrap().unwrap();
    let argv = shell_words::split(&rewritten).unwrap();
    assert_eq!(
        argv,
        [
            "rch",
            "exec",
            "--job",
            "--result-dir=mutants.out",
            "--require-tool=cargo-mutants",
            "--",
            "cargo",
            "mutants",
            "--workspace",
            "--",
            "--fresh-result-dirs",
        ],
        "an argument belonging to the underlying job must not opt into preparation"
    );
}

#[test]
fn configured_job_rewrite_rejects_unsafe_fresh_override_before_broader_rule() {
    let mut config = configured_job_rewrite_fixture();
    let mut fallback_rule = config.jobs.rules[0].clone();
    fallback_rule.name = "broader-mutants".to_string();
    fallback_rule.required_flags.clear();
    config.jobs.rules[0].fresh_result_dirs = true;
    config.jobs.rules.push(fallback_rule);
    for command in [
        "cargo mutants --workspace --output=.git",
        "cargo mutants --workspace --output=reports/.rch-recovery",
        "cargo mutants --workspace --output=.BeAdS",
        "cargo mutants --workspace --output=../reports",
        "cargo mutants --workspace --output=/tmp/results",
    ] {
        assert!(
            configured_job_command(command, &config).is_err(),
            "unsafe fresh override must not fall through to another rule: {command}"
        );
    }
}

#[test]
fn config_local_policy_matches_hook_semantics() {
    // Issue #55: one policy for the hook, `rch exec` and the cargo shim.
    let _guard = test_guard!();
    let mut config = rch_common::RchConfig::default();
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::CargoBuild)),
        None
    );
    assert_eq!(config_local_policy(&config, None), None);

    config.general.force_local = true;
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::CargoBuild)),
        Some(ConfigLocalPolicy::ForceLocal)
    );
    // Jobs honor force_local too.
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::Job)),
        Some(ConfigLocalPolicy::ForceLocal)
    );
    config.general.force_remote = true;
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::CargoBuild)),
        Some(ConfigLocalPolicy::ConflictingForceFlags)
    );
    config.general.force_local = false;
    config.general.force_remote = false;

    config.general.enabled = false;
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::CargoBuild)),
        Some(ConfigLocalPolicy::Disabled)
    );
    config.general.enabled = true;

    config.execution.allowlist = vec!["cargo".to_string()];
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::GoTest)),
        Some(ConfigLocalPolicy::NotAllowlisted("go"))
    );
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::CargoTest)),
        None
    );
    // Explicit job admission has no allowlist entry and is not gated by it.
    assert_eq!(
        config_local_policy(&config, Some(CompilationKind::Job)),
        None
    );

    // GH #184: `cargo run` alone stays here, unless the caller asks for a
    // worker. Settings that cover every build keep their own reason.
    let (run, build) = (
        classify_command("cargo run"),
        classify_command("cargo build"),
    );
    assert_eq!(command_local_policy(&config, &run, false), None);
    config.compilation.cargo_run_local = true;
    for allowed in ["cargo", "go"] {
        config.execution.allowlist = vec![allowed.to_string()];
        let elsewhere = config_local_policy(&config, run.kind);
        assert_eq!(
            command_local_policy(&config, &run, false),
            Some(ConfigLocalPolicy::CargoRunLocal)
        );
        assert_eq!(command_local_policy(&config, &run, true), elsewhere);
        assert_eq!(command_local_policy(&config, &build, false), elsewhere);
    }
    config.general.force_local = true;
    assert_eq!(
        command_local_policy(&config, &run, false),
        Some(ConfigLocalPolicy::ForceLocal)
    );
    assert!(ConfigLocalPolicy::CargoRunLocal.overrides_require_remote());

    // Explicit config outranks a baked RCH_REQUIRE_REMOTE; the allowlist gate
    // does not (under strict remote it refuses instead of running locally).
    assert!(ConfigLocalPolicy::ForceLocal.overrides_require_remote());
    assert!(ConfigLocalPolicy::Disabled.overrides_require_remote());
    assert!(ConfigLocalPolicy::ConflictingForceFlags.overrides_require_remote());
    assert!(!ConfigLocalPolicy::NotAllowlisted("go").overrides_require_remote());

    // Policy refusals are permanent for the invocation, never retryable.
    for policy in [
        ConfigLocalPolicy::ForceLocal,
        ConfigLocalPolicy::Disabled,
        ConfigLocalPolicy::ConflictingForceFlags,
        ConfigLocalPolicy::NotAllowlisted("go"),
    ] {
        assert!(
            remote_required_refusal_exit(&policy.reason(), ExecRefusal::new(RefusalSource::Policy))
                .1
                == EXIT_BUILD_ERROR,
            "{policy:?} must not be retryable"
        );
    }
    assert_eq!(
        remote_required_refusal_exit(
            "no workers available",
            ExecRefusal::new(RefusalSource::Capacity)
        )
        .1,
        EXIT_REMOTE_REQUIRED_REFUSED
    );
    assert_eq!(
        ConfigLocalPolicy::NotAllowlisted("nix").reason(),
        "command 'nix' not in execution.allowlist"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_with_args_delegates_correctly() {
    // Test that cargo test with arguments is delegated correctly
    let _lock = test_lock().lock().await;
    let _guard = test_guard!();
    mock::clear_global_invocations();
    crate::config::set_test_config_override(Some(rch_common::RchConfig::default()));

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test --release -- --nocapture".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    crate::config::set_test_config_override(None);

    // Hook should delegate with all arguments preserved
    assert!(output.is_allow());
    let cmd = delegated_command(&output);
    assert_eq!(cmd, "rch exec -- cargo test --release -- --nocapture");

    // No rsync/SSH during hook
    let rsync_logs = mock::global_rsync_invocations_snapshot();
    let ssh_logs = mock::global_ssh_invocations_snapshot();
    assert!(rsync_logs.is_empty(), "Hook should not invoke rsync");
    assert!(ssh_logs.is_empty(), "Hook should not invoke SSH");
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_remote_build_failure() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_build_fail_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Configure mock for build failure (exit 1)
    let _overrides = TestOverridesGuard::set(
            &socket_path,
            MockConfig {
                default_exit_code: 1,
                default_stderr: "error[E0425]: cannot find value `undefined_var` in this scope\n  --> src/lib.rs:10:5\n".to_string(),
                ..MockConfig::default()
            },
            MockRsyncConfig::success(),
        );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Build failure (exit 1) should use transparent interception with exit code
    // Agent sees the error output and gets correct exit code
    assert!(
        output.is_allow(),
        "cargo test build failure should use transparent interception"
    );
    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "cargo test build failure should return AllowWithModifiedCommand"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_with_filter() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_filter_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    // Test with filter pattern
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test specific_test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Filtered test command should use transparent interception
    assert!(
        output.is_allow(),
        "Filtered cargo test should use transparent interception"
    );
    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "Filtered cargo test should return AllowWithModifiedCommand"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_with_test_threads() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_threads_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    // Test with --test-threads flag (should parse correctly for slot estimation)
    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test -- --test-threads=4".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should use transparent interception regardless of thread count
    assert!(
        output.is_allow(),
        "cargo test with --test-threads should use transparent interception"
    );
    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "cargo test with --test-threads should return AllowWithModifiedCommand"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_signal_killed() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_signal_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Configure mock for OOM kill (exit 137 = 128 + 9 = SIGKILL)
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig {
            default_exit_code: 137,
            default_stderr: "Killed\n".to_string(),
            ..MockConfig::default()
        },
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Signal killed (likely OOM) should use transparent interception with exit code
    assert!(
        output.is_allow(),
        "Signal-killed cargo test should use transparent interception"
    );
    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "Signal-killed cargo test should return AllowWithModifiedCommand"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_signal_killed_with_toolchain_path_does_not_fallback_local() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_signal_toolchain_path_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let stderr = "error: could not compile `serde` (lib)\nCaused by:\n  process didn't exit successfully: `/home/ubuntu/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc --crate-name serde ...` (signal: 9, SIGKILL: kill)\n";

    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig {
            default_exit_code: 137,
            default_stderr: stderr.to_string(),
            ..MockConfig::default()
        },
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    assert!(
        matches!(output, HookOutput::AllowWithModifiedCommand(_)),
        "signal-killed remote failures that mention .rustup/toolchains must preserve the remote exit code instead of falling back local"
    );
}

#[tokio::test]
#[serial(mock_global)]
async fn test_cargo_test_toolchain_fallback() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_cargo_test_toolchain_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Configure mock for toolchain failure - should allow local fallback
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig {
            default_exit_code: 1,
            default_stderr: "error: toolchain 'nightly-2025-01-15' is not installed\n".to_string(),
            ..MockConfig::default()
        },
        MockRsyncConfig::success(),
    );
    mock::clear_global_invocations();

    let response = SelectionResponse {
        worker: Some(SelectedWorker {
            id: rch_common::WorkerId::new("test-worker"),
            host: "test.host.local".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/test_key".to_string(),
            remote_base: None,
            slots_available: 8,
            reserved_slots: Some(4),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 85.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }),
        reason: SelectionReason::Success,
        build_id: None,
        diagnostics: None,
    };
    spawn_mock_daemon(&socket_path, response).await;

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo test".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Toolchain failure should allow local fallback
    // Local machine might have the toolchain
    assert!(
        output.is_allow(),
        "Toolchain failure should allow local fallback"
    );
}

#[test]
fn test_cargo_test_classification() {
    let _guard = test_guard!();
    // Verify cargo test commands are classified correctly
    let result = classify_command("cargo test");
    assert!(result.is_compilation, "cargo test should be compilation");
    assert_eq!(
        result.kind,
        Some(CompilationKind::CargoTest),
        "Should be CargoTest kind"
    );

    let result = classify_command("cargo test specific_test");
    assert!(result.is_compilation);
    assert_eq!(result.kind, Some(CompilationKind::CargoTest));

    let result = classify_command("cargo test -- --test-threads=4");
    assert!(result.is_compilation);
    assert_eq!(result.kind, Some(CompilationKind::CargoTest));

    let result = classify_command("cargo test --release");
    assert!(result.is_compilation);
    assert_eq!(result.kind, Some(CompilationKind::CargoTest));

    let result = classify_command("cargo test -p mypackage");
    assert!(result.is_compilation);
    assert_eq!(result.kind, Some(CompilationKind::CargoTest));
}

#[test]
fn test_cargo_nextest_classification() {
    let _guard = test_guard!();
    // Verify cargo nextest commands are classified correctly
    let result = classify_command("cargo nextest run");
    assert!(result.is_compilation, "cargo nextest should be compilation");
    assert_eq!(
        result.kind,
        Some(CompilationKind::CargoNextest),
        "Should be CargoNextest kind"
    );

    let result = classify_command("cargo nextest run --no-fail-fast");
    assert!(result.is_compilation);
    assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
}

#[test]
fn test_artifact_patterns_for_test_commands() {
    let _guard = test_guard!();
    // Verify test commands use minimal artifact patterns
    let test_patterns = get_artifact_patterns(Some(CompilationKind::CargoTest), None);
    let check_patterns = get_artifact_patterns(Some(CompilationKind::CargoCheck), None);
    let clippy_patterns = get_artifact_patterns(Some(CompilationKind::CargoClippy), None);
    let build_patterns = get_artifact_patterns(Some(CompilationKind::CargoBuild), None);

    // Test patterns should be smaller (more targeted)
    // They should include coverage/results but not full target/
    assert!(
        !test_patterns.iter().any(|p| p == "target/"),
        "Test artifacts should not include full target/"
    );

    // Build patterns should include full build outputs
    assert!(
        build_patterns.iter().any(|p| p == "target/debug/**"),
        "Build artifacts should include target/debug/**"
    );
    assert!(
        build_patterns.iter().any(|p| p == "target/release/**"),
        "Build artifacts should include target/release/**"
    );
    assert!(
        !test_patterns.iter().any(|p| p == "target/debug/**"),
        "Test artifacts should not include target/debug/**"
    );
    assert!(
        !test_patterns.iter().any(|p| p == "target/release/**"),
        "Test artifacts should not include target/release/**"
    );
    assert!(
        check_patterns.is_empty(),
        "cargo check must not retrieve stale test reports or pay for an empty report scan"
    );
    assert!(
        clippy_patterns.is_empty(),
        "cargo clippy must not retrieve stale test reports or pay for an empty report scan"
    );
}

#[test]
fn test_cargo_package_verification_artifacts_are_exact_archives() {
    let _guard = test_guard!();
    for command in [
        "cargo package --workspace --locked",
        "cargo package --workspace --target-dir /data/tmp/package-verification",
        "cargo +nightly publish --dry-run -p asupersync",
        "env CARGO_INCREMENTAL=0 cargo publish -n --workspace",
    ] {
        let kind = classify_command(command).kind;
        assert_eq!(kind, Some(CompilationKind::CargoBuild), "{command}");
        assert_eq!(
            get_artifact_patterns(kind, Some(command)),
            vec![
                "target/package/*.crate".to_string(),
                "target/package/tmp-registry/*.crate".to_string(),
                "target/package/tmp-crate/*.crate".to_string(),
            ],
            "return archives without registry indexes or extracted sources"
        );
        let custom = get_custom_target_artifact_patterns(kind, Some(command));
        assert_eq!(
            expected_output_glob_list(&custom),
            vec![
                "package/*.crate",
                "package/tmp-registry/*.crate",
                "package/tmp-crate/*.crate"
            ]
        );
        assert!(get_project_artifact_patterns(kind, Some(command), true).is_empty());
        for archive in [
            "package/asupersync-0.4.11.crate",
            "package/tmp-registry/asupersync-0.4.11.crate",
            // `cargo publish -p X` leaves its only archive here.
            "package/tmp-crate/asupersync-0.4.11.crate",
        ] {
            assert!(!sync_back_verified_zero_build_outputs(
                &[archive.to_string()],
                Some(1),
                kind,
                true,
            ));
        }
    }
    assert!(
        !get_artifact_patterns(Some(CompilationKind::CargoBuild), Some("cargo build"))
            .iter()
            .any(|pattern| pattern.contains("package/")),
        "ordinary builds must not return stale package archives"
    );
}

#[test]
fn test_cargo_package_verification_rejects_known_empty_archive_sync() {
    let _guard = test_guard!();
    for command in [
        "cargo package --workspace --exclude drop_unwrap_finder --locked --allow-dirty",
        "cargo publish --dry-run --workspace --exclude drop_unwrap_finder --locked --allow-dirty",
        "env 'CARGO_HOME=/data/tmp/rch-cargo-cache-vmi1293453' 'CARGO_INCREMENTAL=0' 'CARGO_PROFILE_DEV_DEBUG=0' cargo publish --dry-run -j2 --locked --allow-dirty -p franken-kernel -p franken-evidence -p franken-decision -p asupersync-macros",
    ] {
        assert!(
            sync_back_verified_zero_package_archives(Some(0), command),
            "successful verification with a proven empty sync must fail: {command}"
        );
        assert!(!sync_back_verified_zero_package_archives(Some(4), command));
        assert!(!sync_back_verified_zero_package_archives(None, command));
    }
    for command in [
        "cargo build --help",
        "cargo package --help",
        "cargo package --list",
        "cargo package --no-verify",
        "cargo publish",
        "cargo publish --dry-run --no-verify",
        "cargo publish -- --dry-run",
    ] {
        assert!(
            !sync_back_verified_zero_package_archives(Some(0), command),
            "the archive guard must remain scoped to verification: {command}"
        );
    }
}

#[test]
fn test_report_artifact_patterns_preserve_default_and_custom_root_ownership() {
    let _guard = test_guard!();
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);
    let target_reports = [
        "coverage/report.json",
        "llvm-cov-target/report.profraw",
        "nextest/default/junit.xml",
        "criterion/example/new/estimates.json",
    ];
    let project_reports = [
        "junit.xml",
        "test-results.xml",
        "cobertura.xml",
        "tarpaulin-report.html",
        "tarpaulin-report.json",
    ];
    let build_cache = [
        "debug/application",
        "debug/deps/libapplication.rlib",
        "debug/incremental/cache.bin",
        "debug/.fingerprint/application/lib.json",
        "release/build/dependency/out/generated.rs",
    ];
    for (kind, command) in [
        (CompilationKind::CargoTest, "cargo test"),
        (CompilationKind::CargoNextest, "cargo nextest run"),
        (CompilationKind::CargoBench, "cargo bench"),
    ] {
        for explicit in [false, true] {
            let custom = directory.path().join("custom target");
            // Ordinary Cargo commands resolve a target phase even without
            // CARGO_TARGET_DIR. That previously removed these reports from
            // the project phase while CargoTest's target phase stayed empty.
            let resolved = resolve_forwarded_cargo_target_dir_with_lookup(
                Some(kind),
                &project,
                &reporter,
                |name| {
                    (explicit && name == "CARGO_TARGET_DIR")
                        .then(|| custom.to_string_lossy().into_owned())
                },
                None,
            );
            let target = resolved
                .as_ref()
                .expect("Cargo always resolves a target root");
            assert_eq!(
                target,
                &if explicit {
                    custom
                } else {
                    project.join("target")
                }
            );
            std::fs::create_dir_all(target).unwrap();

            let stage = directory.path().join(format!("stage-{kind:?}-{explicit}"));
            let target_stage = stage.join("target");
            let target_paths: Vec<_> = target_reports
                .iter()
                .chain(project_reports.iter())
                .chain(build_cache.iter())
                .map(PathBuf::from)
                .collect();
            for relative in &target_paths {
                let path = target_stage.join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, b"staged target report or retained worker residue\n")
                    .unwrap();
            }
            let target_pipeline = TransferPipeline::new(
                target.clone(),
                "test-reports".into(),
                "test-report-target-fixture".into(),
                TransferConfig::default(),
            );
            let target_patterns = get_custom_target_artifact_patterns(Some(kind), Some(command));
            let (admitted, rejected) = target_pipeline
                .partition_staged_artifact_paths(&target_paths, &target_patterns)
                .unwrap();
            assert_eq!(
                admitted,
                target_reports.map(PathBuf::from),
                "{command}, explicit={explicit}: preserve the declared target reports"
            );
            for relative in project_reports.iter().chain(build_cache.iter()) {
                assert!(
                    rejected.contains(&PathBuf::from(relative)),
                    "{command}: target retrieval must reject {relative}"
                );
            }

            // The same project-root report names remain valid in their own
            // phase. Stale project/target reports cannot replace the reports
            // produced in the isolated worker target tree.
            let project_paths: Vec<_> = project_reports
                .iter()
                .map(PathBuf::from)
                .chain(
                    target_reports
                        .iter()
                        .map(|path| Path::new("target").join(path)),
                )
                .collect();
            for relative in &project_paths {
                let path = stage.join("project").join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, b"staged project report or old target residue\n").unwrap();
            }
            let project_pipeline = TransferPipeline::new(
                project.clone(),
                "test-reports".into(),
                "test-report-project-fixture".into(),
                TransferConfig::default(),
            );
            let project_patterns =
                get_project_artifact_patterns(Some(kind), Some(command), resolved.is_some());
            let (admitted, rejected) = project_pipeline
                .partition_staged_artifact_paths(&project_paths, &project_patterns)
                .unwrap();
            assert_eq!(admitted, project_reports.map(PathBuf::from));
            assert_eq!(rejected.len(), target_reports.len());
        }
    }
}

#[test]
fn test_artifact_patterns_for_diagnostic_commands_are_skipped_at_every_root() {
    let _guard = test_guard!();

    for command in [
        "cargo check --workspace",
        "cargo +nightly c --all-targets --profile release-perf",
        "env CARGO_TARGET_DIR=/tmp/diagnostics cargo clippy --all-targets -- -D warnings",
        "cargo clippy --target-dir diagnostics --profile release-perf",
        "cargo xwin check --target x86_64-pc-windows-msvc",
        "cargo xwin clippy --target x86_64-pc-windows-msvc",
    ] {
        let classification = classify_command(command);
        assert!(classification.is_compilation, "{command}");
        assert!(matches!(
            classification.kind,
            Some(CompilationKind::CargoCheck | CompilationKind::CargoClippy)
        ));
        for forwarded in [false, true] {
            assert!(
                get_project_artifact_patterns(classification.kind, Some(command), forwarded)
                    .is_empty(),
                "{command}: diagnostics must not create a project report retrieval phase"
            );
        }
        assert!(
            get_custom_target_artifact_patterns(classification.kind, Some(command)).is_empty(),
            "{command}: diagnostics must not create a target retrieval phase"
        );
    }
}

#[test]
fn test_project_artifact_patterns_drop_target_prefixed_globs_under_custom_target_sync() {
    let _guard = test_guard!();

    // rch#30: with a forwarded CARGO_TARGET_DIR, the project-root phase must not
    // carry any `target/`-prefixed patterns — those belong exclusively to the
    // custom-target phase. For cargo build/doc/rustc (all-`target/` globs) the
    // filtered list is empty, so the project-root retrieval is skipped entirely.
    for kind in [
        CompilationKind::CargoBuild,
        CompilationKind::CargoDoc,
        CompilationKind::Rustc,
        CompilationKind::CargoZigbuild,
    ] {
        let with_custom = get_project_artifact_patterns(Some(kind), None, true);
        assert!(
            with_custom.is_empty(),
            "{kind:?}: all project-root patterns are target/-prefixed and must drop under a custom target sync, got {with_custom:?}"
        );
        // Without a custom target dir the behavior is unchanged (full patterns).
        assert_eq!(
            get_project_artifact_patterns(Some(kind), None, false),
            get_artifact_patterns(Some(kind), None),
            "{kind:?}: project-root patterns must be unchanged without a custom target sync"
        );
    }
}

#[test]
fn test_project_artifact_patterns_keep_non_target_reports_under_custom_target_sync() {
    let _guard = test_guard!();

    // rch#30: non-`target/` project-root artifacts (tarpaulin/junit/cobertura,
    // C/C++ outputs, bun coverage) still land at the project root regardless of
    // CARGO_TARGET_DIR, so they must survive the custom-target-sync filter.
    let test_patterns = get_project_artifact_patterns(Some(CompilationKind::CargoTest), None, true);
    assert!(
        test_patterns.iter().all(|p| !p.starts_with("target/")),
        "no target/-prefixed patterns should remain: {test_patterns:?}"
    );
    for expected in ["tarpaulin-report.html", "cobertura.xml", "junit.xml"] {
        assert!(
            test_patterns.iter().any(|p| p == expected),
            "expected non-target report {expected} to be retained: {test_patterns:?}"
        );
    }

    // C/C++ builds have no target/ patterns at all, so nothing is filtered.
    assert_eq!(
        get_project_artifact_patterns(Some(CompilationKind::Gcc), None, true),
        get_artifact_patterns(Some(CompilationKind::Gcc), None),
        "C/C++ project-root outputs are unaffected by a custom cargo target dir"
    );
}

#[test]
fn test_custom_target_artifact_patterns_for_nextest_are_target_relative() {
    let _guard = test_guard!();
    let patterns = get_custom_target_artifact_patterns(Some(CompilationKind::CargoNextest), None);

    assert!(
        !patterns.iter().any(|p| p == "**"),
        "nextest custom target retrieval must not sync the full target dir"
    );
    assert!(
        !patterns.iter().any(|p| p.starts_with("target/")),
        "custom target retrieval is already rooted at the target dir"
    );
    assert!(
        patterns.iter().any(|p| p == "nextest/**"),
        "nextest custom target retrieval should keep targeted test artifacts"
    );
}

#[test]
fn test_custom_target_artifact_patterns_for_build_commands_capture_outputs_only() {
    let _guard = test_guard!();
    for kind in [CompilationKind::CargoBuild, CompilationKind::Rustc] {
        let patterns = get_custom_target_artifact_patterns(Some(kind), None);

        // No longer the firehose: must NOT sync the entire per-job target dir.
        assert!(
            !patterns.iter().any(|p| p == "**"),
            "{kind:?}: build sync-back must not pull the whole target dir"
        );
        // The sync root IS the remote target dir, so patterns are already
        // rooted there — never re-prefixed with `target/`.
        assert!(
            !patterns.iter().any(|p| p.starts_with("target/")),
            "{kind:?}: custom-target patterns must be target-dir-relative: {patterns:?}"
        );

        // Build OUTPUTS are retained: final binaries/libs under `<profile>/`
        // (and the crate's own artifacts under `<profile>/deps`, which
        // `debug/**`/`release/**` cover). The final binary lives directly
        // under `<profile>/`, so the profile globs MUST be present.
        assert!(
            patterns.iter().any(|p| p == "debug/**"),
            "{kind:?}: must retain debug profile outputs (incl. the binary): {patterns:?}"
        );
        assert!(
            patterns.iter().any(|p| p == "release/**"),
            "{kind:?}: must retain release profile outputs (incl. the binary): {patterns:?}"
        );
        // Explicit `--target <triple>` outputs live one level deeper; the
        // sync-back must include them (hfdt-elh1t) and must exclude their
        // nested cache trees.
        assert!(
            patterns.iter().any(|p| p == "*/release/**"),
            "{kind:?}: must retain triple-nested release outputs: {patterns:?}"
        );
        assert!(
            patterns.iter().any(|p| p == "- */release/incremental/"),
            "{kind:?}: must exclude triple-nested release cache trees: {patterns:?}"
        );

        // Cache trees are EXCLUDED via `- <pat>` rules (emitted as rsync
        // `--exclude` before the includes).
        for needle in ["incremental/", ".fingerprint/", "build/", "*.d"] {
            assert!(
                patterns
                    .iter()
                    .any(|p| p.starts_with("- ") && p.contains(needle)),
                "{kind:?}: must exclude cargo cache tree {needle:?}: {patterns:?}"
            );
        }
    }
}

#[test]
fn test_custom_profile_output_dir_extraction() {
    // bd-mpbav: only CUSTOM profiles yield an output dir — cargo maps the
    // built-ins onto the already-covered dirs (dev/test → debug,
    // release/bench → release; verified against cargo 1.93).
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile release-perf"),
        Some("release-perf".to_string())
    );
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile=thin-lto"),
        Some("thin-lto".to_string())
    );
    assert_eq!(
        cargo_custom_profile_output_dir(
            "cargo build --package mycrate --profile release-perf --example app"
        ),
        Some("release-perf".to_string())
    );
    // Built-in profile names and the plain flags: nothing new to cover.
    assert_eq!(cargo_custom_profile_output_dir("cargo build"), None);
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --release"),
        None
    );
    assert_eq!(cargo_custom_profile_output_dir("cargo build -r"), None);
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile dev"),
        None
    );
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile test"),
        None
    );
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile release"),
        None
    );
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile bench"),
        None
    );
    // After `--` the args belong to the test binary, not cargo.
    assert_eq!(
        cargo_custom_profile_output_dir("cargo test -- --profile release-perf"),
        None
    );
    // Path-like or glob-like values never become rsync patterns.
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile ../../etc"),
        None
    );
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile 'a*b'"),
        None
    );
    // A trailing `--profile` with no value is malformed, not a profile.
    assert_eq!(
        cargo_custom_profile_output_dir("cargo build --profile"),
        None
    );
}

#[test]
fn test_custom_profile_globs_in_default_root_patterns() {
    // bd-mpbav layer A: `--profile release-perf` must add its output globs to
    // the default-root (project-root) pattern set for the build/doc kinds —
    // including the triple-aware form for `--target <triple>` builds.
    let plain = get_artifact_patterns(Some(CompilationKind::CargoBuild), None);
    let custom = get_artifact_patterns(
        Some(CompilationKind::CargoBuild),
        Some("cargo build --profile release-perf"),
    );
    assert_eq!(custom.len(), plain.len() + 2, "exactly two new globs");
    assert!(
        custom.iter().any(|p| p == "target/release-perf/**"),
        "custom profile output glob missing: {custom:?}"
    );
    assert!(
        custom.iter().any(|p| p == "target/*/release-perf/**"),
        "custom profile triple-aware glob missing: {custom:?}"
    );
    // The built-in coverage is unchanged.
    for needle in [
        "target/debug/**",
        "target/release/**",
        "target/*/release/**",
    ] {
        assert!(
            custom.iter().any(|p| p == needle),
            "built-in glob {needle} must be retained: {custom:?}"
        );
    }

    // Built-in profiles and plain flags add NOTHING (no duplicate globs).
    for command in [
        "cargo build",
        "cargo build --release",
        "cargo build -r",
        "cargo build --profile dev",
        "cargo build --profile test",
        "cargo build --profile release",
        "cargo build --profile bench",
    ] {
        assert_eq!(
            get_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command)),
            plain,
            "{command}: built-in profile output dirs are already covered; expected no new globs"
        );
    }

    // Zigbuild with a custom profile: both plain and triple-aware forms.
    let zig = get_artifact_patterns(
        Some(CompilationKind::CargoZigbuild),
        Some("cargo zigbuild --profile release-perf --target aarch64-unknown-linux-gnu"),
    );
    assert!(zig.iter().any(|p| p == "target/release-perf/**"), "{zig:?}");
    assert!(
        zig.iter().any(|p| p == "target/*/release-perf/**"),
        "{zig:?}"
    );

    // Test/diagnostic kinds keep their narrow streaming allowlist: no profile
    // globs even when a profile is named.
    let test_patterns = get_artifact_patterns(
        Some(CompilationKind::CargoTest),
        Some("cargo test --profile release-perf"),
    );
    assert!(
        !test_patterns.iter().any(|p| p.contains("release-perf")),
        "streaming kinds must not gain target globs: {test_patterns:?}"
    );
}

#[test]
fn test_custom_profile_globs_in_custom_target_patterns() {
    // bd-mpbav layer A, custom-CARGO_TARGET_DIR variant: the profile's output
    // globs are rebased onto the target-dir sync root and its cache trees get
    // BOTH the plain and the triple-nested exclude forms.
    let patterns = get_custom_target_artifact_patterns(
        Some(CompilationKind::CargoBuild),
        Some("cargo build --profile release-perf"),
    );
    let (excludes, includes): (Vec<&String>, Vec<&String>) =
        patterns.iter().partition(|p| p.starts_with("- "));

    assert!(
        includes.iter().any(|p| p.as_str() == "release-perf/**"),
        "rebased profile include missing: {patterns:?}"
    );
    assert!(
        includes.iter().any(|p| p.as_str() == "*/release-perf/**"),
        "rebased triple-aware profile include missing: {patterns:?}"
    );
    for exclude in [
        "- release-perf/incremental/",
        "- release-perf/.fingerprint/",
        "- release-perf/build/",
        "- */release-perf/incremental/",
        "- */release-perf/.fingerprint/",
        "- */release-perf/build/",
    ] {
        assert!(
            excludes.iter().any(|p| p.as_str() == exclude),
            "profile cache exclude {exclude} missing: {patterns:?}"
        );
    }
    // Excludes must be emitted BEFORE the includes (rsync first-match-wins).
    let first_include = patterns
        .iter()
        .position(|p| !p.starts_with("- "))
        .expect("at least one include");
    let last_exclude = patterns
        .iter()
        .rposition(|p| p.starts_with("- "))
        .expect("at least one exclude");
    assert!(
        last_exclude < first_include,
        "all excludes must precede the includes: {patterns:?}"
    );

    // Built-in profile names: identical to the no-flag pattern set.
    assert_eq!(
        get_custom_target_artifact_patterns(
            Some(CompilationKind::CargoBuild),
            Some("cargo build --profile bench")
        ),
        get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), None),
        "--profile bench maps to target/release/ — no extra patterns"
    );
}

#[test]
fn test_sync_back_zero_output_detection() {
    // bd-mpbav layer B: classify a retrieved-file manifest from a SUCCESSFUL
    // sync-back. The observed bug signature: only loose target-root metadata
    // came back while the real binary stayed on the worker.
    let metadata_only = vec![".rustc_info.json".to_string(), "CACHEDIR.TAG".to_string()];
    let with_binary = vec![
        ".rustc_info.json".to_string(),
        "CACHEDIR.TAG".to_string(),
        "release-perf/examples/fmd_perf_harness".to_string(),
    ];
    let kind = Some(CompilationKind::CargoBuild);

    // The complete manifest with ONLY non-output files is the hazard.
    assert!(
        sync_back_verified_zero_build_outputs(&metadata_only, Some(2), kind, true),
        "metadata-only manifest must be classified as a zero-output failure"
    );
    // A manifest containing a real output binary is a success.
    assert!(
        !sync_back_verified_zero_build_outputs(&with_binary, Some(3), kind, true),
        "a manifest containing the output binary must NOT fail"
    );
    // Up-to-date no-op rebuild: outputs present as verified-up-to-date (`.f`)
    // manifest entries — must NOT fail.
    assert!(
        !sync_back_verified_zero_build_outputs(
            &[
                ".rustc_info.json".to_string(),
                "release-perf/examples/fmd_perf_harness".to_string()
            ],
            Some(2),
            kind,
            true
        ),
        "up-to-date outputs in the manifest must NOT fail"
    );
    // Cache trees do not count as outputs: a manifest of only cache state
    // still fires.
    assert!(
        sync_back_verified_zero_build_outputs(
            &["debug/incremental/session.bin".to_string()],
            Some(1),
            kind,
            true
        ),
        "cache-only manifest must be classified as a zero-output failure"
    );

    // Fail-open guards: no firing without POSITIVE proof.
    // Unknown matched count (stats unparseable) proves nothing.
    assert!(!sync_back_verified_zero_build_outputs(
        &metadata_only,
        None,
        kind,
        true
    ));
    // Zero matched files at all (e.g. `cargo build --help` produced nothing).
    assert!(!sync_back_verified_zero_build_outputs(
        &[],
        Some(0),
        kind,
        true
    ));
    // Incomplete manifest (fewer entries than rsync matched): outputs may
    // exist unlisted (e.g. a worker rsync that does not itemize up-to-date
    // files) — never fire on incomplete evidence.
    assert!(!sync_back_verified_zero_build_outputs(
        &metadata_only,
        Some(4),
        kind,
        true
    ));
    // Kinds without an enumerable output contract never fire (their zero-output
    // runs can be legitimate: direct rustc writes outside target/, C/C++ has
    // -fsyntax-only-style forms).
    for non_enumerable in [
        CompilationKind::Rustc,
        CompilationKind::Gcc,
        CompilationKind::Make,
        CompilationKind::CargoTest,
    ] {
        assert!(
            !sync_back_verified_zero_build_outputs(
                &metadata_only,
                Some(2),
                Some(non_enumerable),
                true
            ),
            "{non_enumerable:?} has no enumerable output contract"
        );
    }
    assert!(!sync_back_verified_zero_build_outputs(
        &metadata_only,
        Some(2),
        None,
        true
    ));

    // Project-root basis: paths are target/-prefixed; the same metadata-only
    // manifest (with the prefix) fires, and cache trees under target/ do not
    // rescue it.
    let root_metadata_only = vec![
        "target/.rustc_info.json".to_string(),
        "target/CACHEDIR.TAG".to_string(),
    ];
    assert!(sync_back_verified_zero_build_outputs(
        &root_metadata_only,
        Some(2),
        kind,
        false
    ));
    assert!(!sync_back_verified_zero_build_outputs(
        &[
            "target/.rustc_info.json".to_string(),
            "target/debug/my_app".to_string()
        ],
        Some(2),
        kind,
        false
    ));
    assert!(sync_back_verified_zero_build_outputs(
        &[
            "target/.rustc_info.json".to_string(),
            "target/debug/incremental/foo.bin".to_string()
        ],
        Some(2),
        kind,
        false
    ));
}

#[test]
fn test_custom_target_patterns_match_a_binary_but_not_cache() {
    // Verify against a realistic remote target layout that the output globs
    // match the final binary under `<profile>/` while the exclude rules drop
    // the cache trees. Mirrors how the rsync filter chain evaluates them:
    // an explicit `- <pat>` exclude wins over a later `debug/**` include.
    let _guard = test_guard!();
    let patterns = get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), None);

    let (excludes, includes): (Vec<&String>, Vec<&String>) =
        patterns.iter().partition(|p| p.starts_with("- "));
    let exclude_payloads: Vec<&str> = excludes
        .iter()
        .map(|p| p.trim_start_matches("- "))
        .collect();

    // Helper mirroring rsync first-match-wins: an exclude rule that matches
    // the path wins (the excludes are emitted before the includes); otherwise
    // an include glob decides. Directory excludes (`<dir>/`, `*/<dir>/`) match
    // any path containing that segment; `*.d` matches by suffix.
    let excluded = |path: &str| -> bool {
        exclude_payloads.iter().any(|ex| {
            if let Some(dir) = ex.strip_suffix('/') {
                let segment = dir.trim_start_matches("*/");
                path.split('/').any(|comp| comp == segment)
            } else if let Some(suffix) = ex.strip_prefix('*') {
                path.ends_with(suffix)
            } else {
                path == *ex
            }
        })
    };
    let included = |path: &str| -> bool {
        if excluded(path) {
            return false;
        }
        includes.iter().any(|inc| {
            if let Some(prefix) = inc.strip_suffix("/**") {
                path.starts_with(&format!("{prefix}/"))
            } else {
                path == inc.as_str()
            }
        })
    };

    // The final binary (directly under the profile dir) IS retrieved.
    assert!(
        included("debug/my_app"),
        "the final debug binary must be synced back: {patterns:?}"
    );
    assert!(
        included("release/my_app"),
        "the final release binary must be synced back: {patterns:?}"
    );
    // The crate's compiled deps artifacts ARE retrieved.
    assert!(
        included("debug/deps/libmy_app.rlib"),
        "crate deps artifacts must be synced back: {patterns:?}"
    );
    // Cache trees are NOT retrieved.
    assert!(
        !included("debug/incremental/foo/bar.bin"),
        "incremental cache must not be synced back: {patterns:?}"
    );
    assert!(
        !included("debug/.fingerprint/my_app/lib.json"),
        ".fingerprint cache must not be synced back: {patterns:?}"
    );
    assert!(
        !included("debug/build/somecrate/out/generated.rs"),
        "build-script cache must not be synced back: {patterns:?}"
    );
    assert!(
        !included("debug/deps/my_app.d"),
        "dep (*.d) files must not be synced back: {patterns:?}"
    );
}

#[test]
fn test_expected_output_glob_list_drops_excludes_and_metadata() {
    // The RCH-E326 failure message must name real output locations only:
    // `- ` exclude rules and the loose target-root metadata files are noise
    // a caller cannot act on.
    let patterns = get_custom_target_artifact_patterns(
        Some(CompilationKind::CargoBuild),
        Some("cargo build --profile release-perf"),
    );
    let expected = expected_output_glob_list(&patterns);
    assert!(
        !expected.is_empty(),
        "expected list must retain the output globs: {expected:?}"
    );
    assert!(
        expected.iter().all(|p| !p.starts_with("- ")),
        "no exclude rules in the expected list: {expected:?}"
    );
    for metadata in [".rustc_info.json", "CACHEDIR.TAG"] {
        assert!(
            !expected.iter().any(|p| p == metadata),
            "metadata file {metadata} must not be listed as an expected output"
        );
    }
    assert!(
        expected.iter().any(|p| p == "release-perf/**"),
        "the custom profile glob must be named: {expected:?}"
    );
}
// =========================================================================
// Test filtering and special flags tests (bead remote_compilation_helper-ya16)
// =========================================================================

#[test]
fn test_is_filtered_test_command_basic() {
    let _guard = test_guard!();
    // Basic test name filter
    assert!(
        is_filtered_test_command("cargo test my_test"),
        "Should detect test name filter"
    );
    assert!(
        is_filtered_test_command("cargo test test_foo"),
        "Should detect test name filter"
    );
    assert!(
        is_filtered_test_command("cargo test some::module::test"),
        "Should detect module path filter"
    );

    // Full test suite (no filter)
    assert!(
        !is_filtered_test_command("cargo test"),
        "No filter in basic cargo test"
    );
    assert!(
        !is_filtered_test_command("cargo test --release"),
        "Flags are not filters"
    );
}

#[test]
fn test_is_filtered_test_command_with_flags() {
    let _guard = test_guard!();
    // Filter with flags
    assert!(
        is_filtered_test_command("cargo test --release my_test"),
        "Should detect filter after flags"
    );
    assert!(
        is_filtered_test_command("cargo test -p mypackage my_test"),
        "Should detect filter after package flag"
    );

    // Only package flag (not a name filter)
    assert!(
        !is_filtered_test_command("cargo test -p mypackage"),
        "Package is not a test name filter"
    );
    assert!(
        !is_filtered_test_command("cargo test --lib"),
        "--lib is not a test name filter"
    );
}

#[test]
fn test_is_filtered_test_command_with_separator() {
    let _guard = test_guard!();
    // Filter before --
    assert!(
        is_filtered_test_command("cargo test my_test -- --nocapture"),
        "Should detect filter before separator"
    );

    // No filter, args after --
    assert!(
        !is_filtered_test_command("cargo test -- --nocapture"),
        "Args after -- are not test name filters"
    );
    assert!(
        !is_filtered_test_command("cargo test -- --test-threads=4"),
        "Args after -- are not test name filters"
    );
}

#[test]
fn test_has_ignored_only_flag() {
    let _guard = test_guard!();
    // Only --ignored
    assert!(
        has_ignored_only_flag("cargo test -- --ignored"),
        "Should detect --ignored"
    );

    // --include-ignored (runs all tests)
    assert!(
        !has_ignored_only_flag("cargo test -- --include-ignored"),
        "--include-ignored runs all tests"
    );

    // Both flags (--include-ignored takes precedence)
    assert!(
        !has_ignored_only_flag("cargo test -- --ignored --include-ignored"),
        "--include-ignored takes precedence"
    );

    // No flags
    assert!(!has_ignored_only_flag("cargo test"), "No flags");
}

#[test]
fn test_has_exact_flag() {
    let _guard = test_guard!();
    assert!(
        has_exact_flag("cargo test my_test -- --exact"),
        "--exact detected"
    );
    assert!(!has_exact_flag("cargo test my_test"), "No --exact");
    assert!(!has_exact_flag("cargo test -- --nocapture"), "No --exact");
}

#[test]
fn test_estimate_cores_filtered_tests() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 10,
        check_slots: 3,
        ..Default::default()
    };

    // Full test suite gets default slots
    let full = estimate_cores_for_command(Some(CompilationKind::CargoTest), "cargo test", &config);
    assert_eq!(full, 10, "Full test suite uses default test_slots");

    // Filtered test gets reduced slots (test_slots / 2, min 2)
    let filtered = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test my_test",
        &config,
    );
    assert_eq!(filtered, 5, "Filtered test uses reduced slots");

    // --exact flag gets reduced slots
    let exact = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test my_test -- --exact",
        &config,
    );
    assert_eq!(exact, 5, "--exact uses reduced slots");

    // --ignored only gets reduced slots
    let ignored = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --ignored",
        &config,
    );
    assert_eq!(ignored, 5, "--ignored uses reduced slots");

    // --include-ignored gets full slots (runs all tests plus ignored)
    let include_ignored = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --include-ignored",
        &config,
    );
    assert_eq!(include_ignored, 10, "--include-ignored uses full slots");
}

#[test]
fn test_estimate_cores_explicit_threads_overrides_filter() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 10,
        check_slots: 3,
        ..Default::default()
    };

    // Explicit --test-threads should override filtering heuristics
    let explicit = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test my_test -- --test-threads=8",
        &config,
    );
    assert_eq!(explicit, 8, "Explicit --test-threads overrides filtering");

    // RUST_TEST_THREADS also overrides
    let env = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "RUST_TEST_THREADS=6 cargo test my_test",
        &config,
    );
    assert_eq!(env, 6, "RUST_TEST_THREADS overrides filtering");
}

#[test]
fn test_estimate_cores_filtered_minimum() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 2, // Very low test_slots
        check_slots: 3,
        ..Default::default()
    };

    // With test_slots=2, filtered should be max(2/2, 2) = max(1, 2) = 2
    let filtered = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test my_test",
        &config,
    );
    assert!(filtered >= 2, "Filtered slots should be at least 2");
}

#[test]
fn test_estimate_cores_filtered_never_exceeds_default() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 1, // Single-slot environment
        check_slots: 3,
        ..Default::default()
    };

    let filtered = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test my_test",
        &config,
    );
    assert_eq!(
        filtered, 1,
        "Filtered tests should not request more slots than test_slots"
    );
}

#[test]
fn test_nocapture_does_not_affect_slots() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 10,
        check_slots: 3,
        ..Default::default()
    };

    // --nocapture doesn't affect slot estimation
    let with_nocapture = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --nocapture",
        &config,
    );
    let without =
        estimate_cores_for_command(Some(CompilationKind::CargoTest), "cargo test", &config);
    assert_eq!(with_nocapture, without, "--nocapture doesn't affect slots");

    // --show-output also doesn't affect slots
    let with_show = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --show-output",
        &config,
    );
    assert_eq!(with_show, without, "--show-output doesn't affect slots");
}

#[test]
fn test_skip_pattern_uses_full_slots() {
    let _guard = test_guard!();
    let config = rch_common::CompilationConfig {
        build_slots: 6,
        test_slots: 10,
        check_slots: 3,
        ..Default::default()
    };

    // --skip doesn't reduce the test suite significantly
    // (still runs most tests, just skipping some)
    let with_skip = estimate_cores_for_command(
        Some(CompilationKind::CargoTest),
        "cargo test -- --skip slow_test",
        &config,
    );
    assert_eq!(with_skip, 10, "--skip uses full slots");
}

#[test]
fn test_parse_selection_response_accepts_known_newer_health_reason() {
    let _guard = test_guard!();
    let json = serde_json::json!({
        "selection_protocol_version": rch_common::SELECTION_RESPONSE_PROTOCOL_VERSION,
        "worker": null,
        "reason": "no_workers_passed_health",
        "build_id": null,
        "diagnostics": null
    })
    .to_string();

    let response = parse_selection_response(&json).expect("selection response parses");

    assert_eq!(response.reason, SelectionReason::NoWorkersPassedHealth);
    assert!(response.worker.is_none());
}

#[test]
fn test_parse_selection_response_tolerates_unknown_unit_reason() {
    let _guard = test_guard!();
    let json = serde_json::json!({
        "selection_protocol_version": rch_common::SELECTION_RESPONSE_PROTOCOL_VERSION,
        "worker": null,
        "reason": "future_selector_gate",
        "build_id": null,
        "diagnostics": null
    })
    .to_string();

    let response = parse_selection_response(&json).expect("unknown reason should not fail");

    assert!(response.worker.is_none());
    assert!(matches!(
        response.reason,
        SelectionReason::SelectionError(_)
    ));
    assert!(
        response
            .reason
            .to_string()
            .contains("unknown daemon selection reason")
    );
    assert!(
        response.reason.to_string().contains("future_selector_gate"),
        "unknown unit reason should preserve daemon detail: {}",
        response.reason
    );
}

#[test]
fn test_parse_selection_response_preserves_unknown_structured_reason_detail() {
    let _guard = test_guard!();
    let json = serde_json::json!({
        "selection_protocol_version": rch_common::SELECTION_RESPONSE_PROTOCOL_VERSION,
        "worker": null,
        "reason": { "future_selector_gate": "runtime_probe_missing" },
        "build_id": null,
        "diagnostics": null
    })
    .to_string();

    let response = parse_selection_response(&json).expect("unknown reason should not fail");
    let detail = response.reason.to_string();

    assert!(matches!(
        response.reason,
        SelectionReason::SelectionError(_)
    ));
    assert!(
        detail.contains("future_selector_gate"),
        "unknown structured reason should preserve variant name: {detail}"
    );
    assert!(
        detail.contains("runtime_probe_missing"),
        "unknown structured reason should preserve daemon payload: {detail}"
    );
}

#[test]
fn test_parse_selection_response_rejects_unsupported_protocol_version() {
    let _guard = test_guard!();
    let json = serde_json::json!({
        "selection_protocol_version": rch_common::SELECTION_RESPONSE_PROTOCOL_VERSION + 1,
        "worker": null,
        "reason": "all_workers_busy",
        "build_id": null,
        "diagnostics": null
    })
    .to_string();

    let error = parse_selection_response(&json).expect_err("future protocol should fail");

    assert!(
        error.to_string().contains("exceeds client support"),
        "unexpected error: {error}"
    );
}

// =========================================================================
// Timeout handling tests (bead bd-1aim.2)
// =========================================================================

#[tokio::test]
async fn test_daemon_query_connect_timeout_fail_open() {
    // When the daemon socket exists but doesn't accept connections quickly,
    // the hook should timeout and fail-open to allow local execution.
    //
    // We simulate this by creating a socket that accepts but never responds.
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_connect_timeout_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Clean up any existing socket
    let _ = std::fs::remove_file(&socket_path);

    // Create a socket that accepts connections but never responds
    let listener = UnixListener::bind(&socket_path).expect("Failed to create test socket");

    let socket_path_clone = socket_path.clone();
    tokio::spawn(async move {
        // Accept the connection but do nothing with it
        let _ = listener.accept().await;
        // Hold connection open for longer than the timeout
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    });

    // Give listener time to start
    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    // Query should timeout since daemon never responds
    let result: anyhow::Result<SelectionResponse> = query_daemon(
        &socket_path,
        "test-project",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100),
        None,
        None,
        false,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;

    let _ = std::fs::remove_file(&socket_path_clone);

    // Should fail due to read timeout (empty response)
    assert!(
        result.is_err(),
        "Query should fail when daemon doesn't respond"
    );
}

#[tokio::test]
async fn test_process_hook_timeout_fail_open() {
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_process_timeout_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    // Create test config with our socket
    let _overrides = TestOverridesGuard::set(
        &socket_path,
        MockConfig::default(),
        MockRsyncConfig::success(),
    );

    // Clean up any existing socket
    let _ = std::fs::remove_file(&socket_path);

    // Create a slow daemon that doesn't respond in time
    let listener = UnixListener::bind(&socket_path).expect("bind");

    tokio::spawn(async move {
        // Accept and hold connection but don't respond
        let (stream, _) = listener.accept().await.expect("accept");
        // Hold the stream open
        let (_reader, _writer) = stream.into_split();
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let input = HookInput {
        tool_name: "Bash".to_string(),
        tool_input: ToolInput {
            command: "cargo build".to_string(),
            description: None,
        },
        session_id: None,
    };

    let output = process_hook(input).await;
    let _ = std::fs::remove_file(&socket_path);

    // Should fail-open when daemon times out
    assert!(
        output.is_allow(),
        "Hook should fail-open when daemon query times out"
    );
}

#[tokio::test]
async fn test_daemon_query_partial_response_timeout() {
    // Test behavior when daemon sends partial response and then hangs
    let _lock = test_lock().lock().await;
    let socket_path = format!(
        "/tmp/rch_test_partial_timeout_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind");

    let socket_path_clone = socket_path.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = TokioBufReader::new(reader);

        // Read request
        let mut request_line = String::new();
        let _ = buf_reader.read_line(&mut request_line).await;

        // Write partial HTTP response (no body)
        writer
            .write_all(b"HTTP/1.1 200 OK\r\n")
            .await
            .expect("write");
        // Hang without completing the response
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    });

    tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;

    let result = query_daemon(
        &socket_path,
        "test-project",
        4,
        0,
        "cargo build",
        None,
        RequiredRuntime::None,
        CommandPriority::Normal,
        Some(100),
        None,
        None,
        false,
        &[],
        false,
        &[],
        None,
        false,
    )
    .await;

    let _ = std::fs::remove_file(&socket_path_clone);

    // Partial response should result in error (no body to parse)
    assert!(result.is_err(), "Partial response should result in error");
}

#[test]
fn test_queue_when_busy_enabled_parser() {
    let _guard = test_guard!();
    assert!(queue_when_busy_enabled_from(None));
    assert!(queue_when_busy_enabled_from(Some("1")));
    assert!(queue_when_busy_enabled_from(Some("true")));
    assert!(queue_when_busy_enabled_from(Some("yes")));
    assert!(!queue_when_busy_enabled_from(Some("0")));
    assert!(!queue_when_busy_enabled_from(Some("false")));
    assert!(!queue_when_busy_enabled_from(Some("off")));
}

#[test]
fn test_daemon_response_timeout_defaults_and_overrides() {
    let _guard = test_guard!();
    assert_eq!(
        daemon_response_timeout_for(false, false, None, None).budget,
        Duration::from_secs(DEFAULT_DAEMON_RESPONSE_TIMEOUT_SECS)
    );
    assert_eq!(
        daemon_response_timeout_for(true, false, None, None).budget,
        Duration::from_secs(DEFAULT_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS)
    );
    assert_eq!(
        daemon_response_timeout_for(true, false, None, Some("900")).budget,
        Duration::from_secs(900)
    );
    assert_eq!(
        daemon_response_timeout_for(true, false, Some("45"), Some("900")).budget,
        Duration::from_secs(45)
    );
    assert_eq!(
        daemon_response_timeout_for(true, false, Some("invalid"), Some("invalid")).budget,
        Duration::from_secs(DEFAULT_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS)
    );
    // bd-decdd: a job waits for admission instead of timing out into a refusal.
    assert_eq!(
        daemon_response_timeout_for(true, true, None, None).budget,
        Duration::from_secs(DEFAULT_JOB_WAIT_RESPONSE_TIMEOUT_SECS)
    );
    assert_eq!(
        daemon_response_timeout_for(true, true, None, Some("900")).budget,
        Duration::from_secs(900)
    );
    assert_eq!(
        daemon_response_timeout_for(false, true, None, None).budget,
        Duration::from_secs(DEFAULT_DAEMON_RESPONSE_TIMEOUT_SECS)
    );
}

/// A build refused after the default wait asked again from the back of the
/// queue, up to six times in a row, and jobs that waited for an hour did so
/// eight times in a queue that took longer than that (bd-3v3k1).
#[test]
fn a_build_whose_wait_was_too_short_is_told_how_to_wait_longer() {
    let _guard = test_guard!();
    let timeout = SelectionReason::SelectionError("queue_timeout".to_owned());
    let advice = |job, global, wait| longer_wait_advice_for(&timeout, job, global, wait);

    // The advice must work: a request made that way joins the long queue, and
    // whoever has followed it once is not told the same again.
    for (wait, seconds) in [(None, 3599), (Some("900"), 21599), (Some("3600"), 21599)] {
        let told = advice(false, None, wait).expect("a wait below six hours gets the advice");
        let setting = told
            .split_whitespace()
            .find_map(|word| word.strip_prefix("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS="))
            .expect("the advice names the variable with a value");
        let mut query = String::new();
        daemon_response_timeout_for(true, false, None, Some(setting)).append_queue_parameters(
            &mut query,
            "cargo test",
            false,
        );
        assert_eq!(
            query,
            format!("&wait=1&wait_timeout_secs={seconds}&queue_wait_class=batch")
        );
        assert_ne!(advice(false, None, Some(setting)), Some(told));
    }
    assert_eq!(advice(false, None, Some("21600")), None);

    // An invalid value counts as none, here as for the wait itself.
    assert_eq!(
        advice(false, Some("soon"), Some("0")),
        advice(false, None, None)
    );
    // This one overrides the variable, so the advice would be wrong.
    assert_eq!(advice(false, Some("900"), None), None);
    assert_eq!(advice(false, Some("900"), Some("900")), None);
    assert_eq!(advice(true, None, None), None);
    for other in [
        SelectionReason::AllWorkersBusy,
        SelectionReason::SelectionError("restart_admission_barrier_active".to_owned()),
    ] {
        assert_eq!(longer_wait_advice_for(&other, false, None, None), None);
    }
}

#[test]
fn only_explicit_classified_waits_request_the_batch_queue() {
    let query = |job, global, wait, command: &str, dry_run| {
        let mut query = String::new();
        daemon_response_timeout_for(true, job, global, wait)
            .append_queue_parameters(&mut query, command, dry_run);
        query
    };
    assert_eq!(
        query(false, None, Some("1500"), "cargo check", false),
        "&wait=1&wait_timeout_secs=1499&queue_wait_class=batch"
    );
    for ordinary in [
        query(false, None, None, "cargo check", false),
        query(false, None, Some("0"), "cargo check", false),
        query(false, Some("45"), Some("1500"), "cargo check", false),
        query(true, None, Some("1500"), "cargo check", false),
        query(false, None, Some("1500"), "echo ok", false),
        query(false, None, Some("1500"), "cargo check", true),
    ] {
        assert!(!ordinary.contains("queue_wait_class"), "{ordinary}");
    }
}

// ============================================================================
// Auto-start (Self-Healing) Tests
// ============================================================================

/// Test helper to create a unique temp directory for auto-start tests
fn create_test_state_dir() -> tempfile::TempDir {
    tempfile::TempDir::new().expect("Failed to create temp dir")
}

// Auto-start (Self-Healing) unit tests for these helpers now live in
// the `auto_start` submodule (`rch/src/hook/auto_start.rs`).

// -----------------------------------------------------------------------
// bd-session-history-remediation-ocv9i.3.1: hook socket-failure recovery.
// The six bead scenarios exercised against the pure decision cores and the
// structured incidents they emit — no daemon spawn required.
// -----------------------------------------------------------------------

#[test]
fn test_classify_socket_failure_missing_when_socket_not_found() {
    let err: anyhow::Error = super::DaemonError::SocketNotFound {
        socket_path: "/run/rch/rch.sock".to_string(),
    }
    .into();
    // The socket file is genuinely absent.
    assert_eq!(
        super::classify_socket_failure(&err, false),
        super::SocketFailureKind::Missing
    );
}

#[test]
fn test_classify_socket_failure_refused_socket() {
    // Scenario: refused socket (no live listener on an existing socket).
    let err = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
    assert_eq!(
        super::classify_socket_failure(&err, true),
        super::SocketFailureKind::Refused
    );
}

#[test]
fn test_classify_socket_failure_stale_socket_on_timeout() {
    // Scenario: stale socket. The 5s connect timeout is a plain anyhow
    // string error (no io::Error source).
    let err = anyhow::anyhow!("Daemon connect timed out after 5s");
    assert_eq!(
        super::classify_socket_failure(&err, true),
        super::SocketFailureKind::Stale
    );
    // A TimedOut io error classifies the same way.
    let io_timeout = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::TimedOut));
    assert_eq!(
        super::classify_socket_failure(&io_timeout, true),
        super::SocketFailureKind::Stale
    );
}

#[test]
fn test_detect_socket_path_mismatch_wrong_configured_socket() {
    // Scenario: wrong configured socket. Configured path differs from the
    // canonical default => reported mismatch (detection only).
    let mismatch = super::detect_socket_path_mismatch(
        "/tmp/custom-rch.sock",
        "/home/dev/.cache/rch/rch.sock",
        true,
    )
    .expect("differing paths must be reported as a mismatch");
    assert_eq!(mismatch.configured, "/tmp/custom-rch.sock");
    assert_eq!(mismatch.canonical, "/home/dev/.cache/rch/rch.sock");
    assert!(mismatch.canonical_exists);
    // Equivalent paths (ignoring surrounding whitespace) => no mismatch.
    assert!(
        super::detect_socket_path_mismatch(
            " /home/dev/.cache/rch/rch.sock ",
            "/home/dev/.cache/rch/rch.sock",
            true,
        )
        .is_none()
    );
}

#[test]
fn test_decide_recovery_action_daemon_start_success_proceeds_remote() {
    // Scenario: daemon start success. A successful retry proceeds remotely
    // regardless of proof mode.
    assert_eq!(
        super::decide_recovery_action(true, false),
        super::DaemonRecoveryAction::ProceedRemote
    );
    assert_eq!(
        super::decide_recovery_action(true, true),
        super::DaemonRecoveryAction::ProceedRemote
    );
}

#[test]
fn test_decide_recovery_action_daemon_start_failure_falls_back_open() {
    // Scenario: daemon start failure, convenience lane => fail open local.
    assert_eq!(
        super::decide_recovery_action(false, false),
        super::DaemonRecoveryAction::LocalFallback
    );
}

#[test]
fn test_decide_recovery_action_proof_mode_refuses() {
    // Scenario: proof-mode refusal. Retry failed under proof mode => fail
    // closed (refuse local fallback).
    assert_eq!(
        super::decide_recovery_action(false, true),
        super::DaemonRecoveryAction::Refuse
    );
}

#[test]
fn test_build_socket_failure_incident_records_reason_and_mismatch() {
    let mismatch = super::SocketPathMismatch {
        configured: "/home/alice/.cache/rch/rch.sock".to_string(),
        canonical: "/home/alice/.config/rch/rch.sock".to_string(),
        canonical_exists: true,
    };
    let event = super::build_socket_failure_incident(
        super::SocketFailureKind::Refused,
        Some(&mismatch),
        "demo-project",
        "cargo build --release",
        false,
        true,
        1_700_000_000_000,
    );
    assert_eq!(
        event.reason_code,
        rch_common::IncidentReasonCode::DaemonSocketRefused
    );
    assert_eq!(event.reason_code.code(), "RCH-I010");
    assert_eq!(event.source, rch_common::IncidentSource::Hook);
    assert_eq!(event.selected_mode, rch_common::SelectedMode::Local);
    assert!(
        event.local_fallback_allowed,
        "convenience lane permits fallback"
    );
    assert_eq!(
        event.details.get("socket_failure").map(String::as_str),
        Some("refused")
    );
    assert_eq!(
        event
            .details
            .get("socket_path_mismatch")
            .map(String::as_str),
        Some("true")
    );
    // Home segment must be masked in the recorded path detail.
    let configured = event.details.get("configured_socket").unwrap();
    assert!(
        configured.contains("<redacted>"),
        "home user must be masked: {configured}"
    );
    assert!(
        !configured.contains("alice"),
        "raw username must not leak: {configured}"
    );
    assert_eq!(
        event
            .details
            .get("canonical_socket_exists")
            .map(String::as_str),
        Some("true")
    );
}

#[test]
fn socket_storage_keeps_incident_reason_and_redacts_home_on_terminal_failure() {
    use crate::commands::daemon::SocketStorageFull;
    let full = SocketStorageFull::from_counts(Path::new("/home/alice/run"), 8, 1, 8, 0).unwrap();
    let reporter = HookReporter::new(OutputVisibility::None);
    for (refused, code) in [(true, "RCH-I012"), (false, "RCH-I011")] {
        let detail = report_daemon_storage(&full, &reporter, refused);
        let event = build_local_fallback_incident(
            "cargo check",
            "daemon unavailable",
            refused,
            1_700_000_000_001,
            Some(&detail),
        );
        assert_eq!(event.reason_code.code(), code);
        assert_eq!(event.details["reason"], "daemon unavailable");
        let error = &event.details["error"];
        assert!(error.contains("no available inodes"));
        assert!(error.contains("/home/<redacted>/run"));
        assert!(!error.contains("alice"));
    }
}

#[test]
fn test_build_recovery_terminal_incident_proof_vs_fallback() {
    // Proof mode => ProofRefusal (RCH-I012), no local fallback allowed.
    let refusal = super::build_recovery_terminal_incident(
        true,
        "demo",
        "cargo test",
        "daemon unavailable",
        1_700_000_000_001,
    );
    assert_eq!(
        refusal.reason_code,
        rch_common::IncidentReasonCode::ProofRefusal
    );
    assert_eq!(refusal.reason_code.code(), "RCH-I012");
    assert!(!refusal.local_fallback_allowed);
    assert!(refusal.control.strict_remote_policy);
    // Convenience mode => LocalFallback (RCH-I011), fallback allowed.
    let fallback = super::build_recovery_terminal_incident(
        false,
        "demo",
        "cargo test",
        "daemon unavailable",
        1_700_000_000_002,
    );
    assert_eq!(
        fallback.reason_code,
        rch_common::IncidentReasonCode::LocalFallback
    );
    assert_eq!(fallback.reason_code.code(), "RCH-I011");
    assert!(fallback.local_fallback_allowed);
    assert!(!fallback.control.strict_remote_policy);
}

#[test]
fn test_local_fallback_incident_records_reason_and_redacts_command() {
    // bd-qawj7: every terminal local fallback records WHY, durably.
    let command = "GITHUB_TOKEN=ghp_supersecretvalue123456 cargo build --release";
    let local = super::build_local_fallback_incident(
        command,
        "no admissible workers (critical_pressure=5)",
        false,
        1_700_000_000_010,
        None,
    );
    assert!(!local.details.contains_key("error"));
    assert_eq!(
        local.reason_code,
        rch_common::IncidentReasonCode::LocalFallback
    );
    assert_eq!(local.reason_code.code(), "RCH-I011");
    assert!(local.local_fallback_allowed);
    assert_eq!(
        local.details.get("reason").map(String::as_str),
        Some("no admissible workers (critical_pressure=5)")
    );
    assert!(!local.command_fingerprint.contains("supersecretvalue"));
    assert!(local.command_fingerprint.contains("cargo build --release"));
    assert!(!local.project_id.is_empty());

    let refused = super::build_local_fallback_incident(
        "cargo test",
        "remote execution failed; remote retries exhausted",
        true,
        1_700_000_000_011,
        Some(&format!(
            "hz3: remote execution completion is unconfirmed: GITHUB_TOKEN=ghp_supersecretvalue123456 {}",
            "x".repeat(2_000)
        )),
    );
    assert_eq!(
        refused.reason_code,
        rch_common::IncidentReasonCode::ProofRefusal
    );
    // The stable reason is untouched (it is grouped in `rch status`); the
    // cause travels separately, redacted and bounded.
    assert_eq!(
        refused.details.get("reason").map(String::as_str),
        Some("remote execution failed; remote retries exhausted")
    );
    let error = refused.details.get("error").expect("error chain recorded");
    assert!(error.starts_with("hz3: remote execution completion is unconfirmed"));
    assert!(!error.contains("supersecretvalue"), "{error}");
    assert!(
        error.chars().count() <= 601,
        "bounded: {}",
        error.chars().count()
    );
    assert!(!refused.local_fallback_allowed);
    assert!(refused.control.strict_remote_policy);

    let dir = create_test_state_dir();
    let ledger = rch_common::IncidentLedger::with_path(dir.path().join("incidents.jsonl"));
    ledger.append(&local).expect("append must succeed");
    ledger.append(&refused).expect("append must succeed");
    let read = rch_common::IncidentLedger::with_path(ledger.path()).read_all();
    assert_eq!(read.len(), 2);
    assert_eq!(
        read[0].details.get("reason").map(String::as_str),
        Some("no admissible workers (critical_pressure=5)")
    );
}

/// bd-qtz55 / bd-1tash: an exhausted build's incident names every worker it
/// was placed on, ahead of the last error, so the error bound cannot drop it.
#[test]
fn exhausted_retry_incident_leads_with_every_tried_worker() {
    let tried = [WorkerId::new("ovh-a"), WorkerId::new("hz3")];
    let long_error = format!("hz3: refused {}", "x".repeat(2_000));
    let error = super::exhausted_retry_error(&tried, Some(&long_error));
    let incident = super::build_local_fallback_incident(
        "cargo test",
        "remote execution failed; remote retries exhausted",
        true,
        1_700_000_000_012,
        error.as_deref(),
    );
    let recorded = incident.details.get("error").expect("error recorded");
    assert!(
        recorded.starts_with("tried workers [ovh-a, hz3]; hz3: refused x"),
        "{recorded}"
    );
    assert_eq!(
        incident.details.get("reason").map(String::as_str),
        Some("remote execution failed; remote retries exhausted")
    );

    assert_eq!(
        super::exhausted_retry_error(&tried, None).as_deref(),
        Some("tried workers [ovh-a, hz3]")
    );
    assert_eq!(
        super::exhausted_retry_error(&[], Some("hz3: boom")).as_deref(),
        Some("hz3: boom")
    );
    assert_eq!(super::exhausted_retry_error(&[], None), None);
}

#[cfg(unix)]
#[test]
fn confirmed_source_receipt_failure_keeps_exit_and_withholds_publication() {
    use std::process::Command;

    let _guard = test_guard!();
    let dir = create_test_state_dir();
    let writer = queued_selection_test_lease(dir.path().join("lease.json"));
    let worker = WorkerId::new("selected");
    let build = 30162926291650367;
    writer.admit(build, &worker).unwrap();
    let before = std::fs::read(&writer.path).unwrap();
    let local = dir.path().join("original");
    let remote = dir.path().join("worker");
    for root in [&local, &remote] {
        std::fs::create_dir_all(root.join("target/e2e-logs")).unwrap();
    }
    let status = Command::new("sh")
        .current_dir(&remote)
        .args(["-c", "touch 'target/e2e-logs/test output.log' && exit 101"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(101));
    let comparison = Command::new("rsync")
        .env("LC_ALL", "C")
        .args([
            "--dry-run",
            "--archive",
            "--no-times",
            "--delete",
            "--itemize-changes",
            "--out-format=%i\t%n",
        ])
        .arg(format!("{}/", local.display()))
        .arg(format!("{}/", remote.display()))
        .output()
        .unwrap();
    let barrier = crate::transfer::source_content_barrier::verify_output(&comparison).unwrap_err();
    let error = SourceReceiptFailure::after_completion(barrier, status.code().unwrap());
    let failure = SourceReceiptFailure::confirmed(&error).unwrap();
    let admission = writer
        .admission_reference(&writer.wrapper_id(), build, &worker)
        .unwrap();
    let receipt = serde_json::to_value(failure.envelope(
        "cargo test",
        worker.as_str(),
        ExecMeasurements::default(),
        Some(admission),
    ))
    .unwrap();
    assert_eq!(receipt["outcome"], "source_receipt_error");
    let validator = jsonschema::validator_for(&crate::exec_response_schema()).unwrap();
    assert!(validator.is_valid(&receipt), "{receipt}");
    let mut missing_exit = receipt.clone();
    missing_exit
        .as_object_mut()
        .unwrap()
        .remove("remote_exit_code");
    assert!(!validator.is_valid(&missing_exit));
    assert_eq!(receipt["remote_exit_code"], 101);
    assert_eq!(receipt["admission"]["terminal_acknowledged"], false);
    assert!(receipt.get("source_content_receipt").is_none());
    assert!(receipt.get("refusal").is_none());
    let reason = receipt["fallback_reason"].as_str().unwrap();
    assert!(reason.contains("No source-content receipt was issued"));
    assert!(reason.contains("1 remote delta(s)"), "{reason}");
    assert!(
        reason.contains("target/e2e-logs/test output.log"),
        "{reason}"
    );
    assert!(reason.contains("$CARGO_TARGET_DIR"));
    assert_eq!(remote_failure_exit_code(&error), 101);
    assert!(requires_recovery_before_release(&error));
    assert!(!is_remote_process_observation_failure(&error));
    assert_eq!(
        classify_remote_pipeline_failure(&error),
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    );
    assert!(
        unconfirmed_attempt_incident(&writer, "demo", "execute", Some(&error), false, 1).is_none()
    );
    assert_eq!(std::fs::read(&writer.path).unwrap(), before);
    assert!(remote.join("target/e2e-logs/test output.log").is_file());
}

#[test]
fn source_receipt_failure_never_infers_completion_from_diagnostics() {
    let _guard = test_guard!();
    let dir = create_test_state_dir();
    let writer = queued_selection_test_lease(dir.path().join("lease.json"));
    writer.admit(42, &WorkerId::new("selected")).unwrap();
    let diagnostic =
        anyhow::anyhow!("source-content rsync barrier detected 1 remote delta(s): private-marker");
    let rejected = SourceReceiptFailure::after_completion(diagnostic, 0);
    let failure = SourceReceiptFailure::confirmed(&rejected).unwrap();
    assert_eq!(failure.exit_code, 0);
    assert_eq!(remote_failure_exit_code(&rejected), EXIT_BUILD_ERROR);
    assert!(!failure.message.contains("private-marker"));
    let unknown = rejected.context(crate::transfer::RemoteExecutionUnconfirmed);
    assert!(SourceReceiptFailure::confirmed(&unknown).is_none());
    assert!(requires_recovery_before_release(&unknown));
    assert!(is_remote_process_observation_failure(&unknown));
    let event =
        unconfirmed_attempt_incident(&writer, "demo", "execute", Some(&unknown), false, 2).unwrap();
    assert_eq!(event.reason_code, IncidentReasonCode::QueueAmbiguity);
    assert_eq!(event.details["reason"], "remote_completion_unconfirmed");
}

#[test]
fn source_release_preserves_the_command_exit_without_acknowledging_the_attempt() {
    let _guard = test_guard!();
    let dir = create_test_state_dir();
    let writer = queued_selection_test_lease(dir.path().join("lease.json"));
    let worker = WorkerId::new("selected");
    let wrapper = writer.wrapper_id();
    writer.admit(41, &worker).unwrap();
    let before = std::fs::read(&writer.path).unwrap();
    let validator = jsonschema::validator_for(&crate::exec_response_schema()).unwrap();
    for exit in [0, 101, 120, 255] {
        let error = anyhow::anyhow!("private-marker")
            .context(SourceReleasePending {
                worker: worker.clone(),
                build_id: 41,
                wrapper_id: wrapper.clone(),
                payload_exit_code: exit,
            })
            .context(crate::transfer::RemoteExecutionUnconfirmed);
        assert!(requires_recovery_before_release(&error));
        assert_eq!(remote_failure_exit_code(&error), EXIT_BUILD_ERROR);
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        assert_eq!(ResourceRefusal::observed(&error, &worker), None);
        let summary = remote_pipeline_failure_summary(&worker, &error);
        assert!(summary.contains(&format!("exited {exit}")));
        assert!(summary.contains("source release unconfirmed"));
        assert!(summary.contains("Do not rerun"));
        assert!(!summary.contains("private-marker"));
        for (id, build, job) in [
            ("other", 41, wrapper.as_str()),
            ("selected", 42, wrapper.as_str()),
            ("selected", 41, "other"),
        ] {
            assert_eq!(pending_release_exit(&error, id, build, job), None);
        }
        let incident =
            unconfirmed_attempt_incident(&writer, "demo", "finalize", Some(&error), false, 1)
                .unwrap();
        assert_eq!(incident.reason_code, IncidentReasonCode::QueueAmbiguity);
        assert_eq!(incident.details["reason"], "source_release_unconfirmed");
        assert_eq!(incident.details["payload_exit_code"], exit.to_string());
        assert!(!incident.details.contains_key("exit_code"));

        let env = ExecResultEnvelope {
            api_version: "1.0",
            command: "cargo test",
            outcome: "transport_error",
            location: "remote",
            fallback_reason: Some("fail_closed_no_local_fallback"),
            worker_id: Some(worker.as_str()),
            measurements: ExecMeasurements::default(),
            result_dirs: None,
            remote_exit_code: None,
            error_code: None,
            refusal: None,
            admission: Some(writer.admission_reference(&wrapper, 41, &worker).unwrap()),
        };
        let receipt = serde_json::to_value(remote_result::terminal_result(
            &env,
            pending_release_exit(&error, worker.as_str(), 41, &wrapper),
            &writer,
            &[],
        ))
        .unwrap();
        assert!(validator.is_valid(&receipt), "{receipt}");
        assert_eq!(receipt["payload_exit_code"], exit);
        assert_eq!(receipt["admission"]["terminal_acknowledged"], false);
        assert!(receipt.get("remote_exit_code").is_none());
        assert!(receipt.get("result_digests").is_none());
    }
    assert_eq!(std::fs::read(&writer.path).unwrap(), before);
}

#[test]
fn unconfirmed_attempts_keep_only_correlated_evidence_without_authorizing_replay() {
    let _guard = test_guard!();
    let dir = create_test_state_dir();
    let writer = queued_selection_test_lease(dir.path().join("lease.json"));
    let worker = WorkerId::new("selected");
    let ledger = IncidentLedger::with_path(dir.path().join("incidents.jsonl"));
    // A pending selection has no admitted worker or build identity.
    assert!(unconfirmed_attempt_incident(&writer, "demo", "execute", None, false, 1).is_none());
    writer.admit(30156269612433519, &worker).unwrap();
    let before = std::fs::read(&writer.path).unwrap();
    for (report, phase) in [
        (Some(ResourceRefusal::Disk), Some("disk_admission_refused")),
        (Some(ResourceRefusal::Cpu), Some("cpu_admission_refused")),
        (None, None),
    ] {
        let error = unconfirmed_after_supervisor(
            anyhow::anyhow!("cpu_admission_refused TOKEN=private-marker"),
            &worker,
            report,
        )
        .context("source ownership remains recoverable")
        .context(crate::transfer::RemoteExecutionUnconfirmed);
        assert_eq!(remote_failure_exit_code(&error), EXIT_BUILD_ERROR);
        assert!(requires_recovery_before_release(&error));
        assert_eq!(ResourceRefusal::observed(&error, &worker), None);
        assert_eq!(reported_refusal_phase(&error, "another-worker"), None);
        let wrapper = writer.wrapper_id();
        let hint = unconfirmed_attempt_hint(&worker, 30156269612433519, &wrapper, Some(&error));
        assert!(hint.contains(&format!(
            "build 30156269612433519 with `rch jobs show {wrapper}`"
        )));
        assert!(!hint.contains("private-marker"));
        assert_eq!(hint.contains("Worker reported"), phase.is_some());
        if let Some(phase) = phase {
            assert!(hint.contains(phase));
            let release =
                release_unconfirmed_error(&worker, 30156269612433519, &wrapper, Some(&error));
            assert!(release.to_string().contains(phase));
            assert!(is_remote_execution_unconfirmed(&release));
        }
        let foreign =
            unconfirmed_attempt_hint(&WorkerId::new("another-worker"), 42, &wrapper, Some(&error));
        assert!(!foreign.contains("Worker reported"));
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        let event =
            unconfirmed_attempt_incident(&writer, "demo", "execute", Some(&error), false, 123)
                .unwrap();
        assert_eq!(event.details["phase"], "execute");
        assert_eq!(event.reason_code, IncidentReasonCode::QueueAmbiguity);
        assert_eq!(event.event_type, IncidentEventType::WorkerLifecycle);
        assert_eq!(event.selected_mode, SelectedMode::Remote);
        assert!(!event.local_fallback_allowed);
        assert_eq!(event.worker_id.as_deref(), Some("selected"));
        assert_eq!(event.command_fingerprint, "test-fingerprint");
        assert_eq!(event.details["local_wrapper_id"], writer.wrapper_id());
        assert_eq!(event.details["build_id"], "30156269612433519");
        assert_eq!(event.details["reason"], "remote_completion_unconfirmed");
        assert_eq!(
            event.details.get("reported_refusal").map(String::as_str),
            phase
        );
        assert!(!event.details.contains_key("exit_code"));
        ledger.append(&event).unwrap();
    }
    let lost = unconfirmed_attempt_incident(&writer, "demo", "execute", None, false, 124).unwrap();
    assert_eq!(lost.details["reason"], "daemon_release_unconfirmed");
    assert!(!lost.details.contains_key("reported_refusal"));
    ledger.append(&lost).unwrap();
    assert!(unconfirmed_attempt_incident(&writer, "demo", "execute", None, true, 125).is_none());
    let read = IncidentLedger::with_path(ledger.path()).read_all();
    assert_eq!(read.len(), 4);
    assert_eq!(read[3], lost);
    assert_eq!(
        read[0].details["reported_refusal"],
        "disk_admission_refused"
    );
    assert_eq!(read[1].details["reported_refusal"], "cpu_admission_refused");
    assert!(!read[2].details.contains_key("reported_refusal"));
    assert!(
        !std::fs::read_to_string(ledger.path())
            .unwrap()
            .contains("private-marker")
    );
    assert_eq!(std::fs::read(&writer.path).unwrap(), before);
}

/// bd-qtz55: a build whose retries ran out on prelaunch admission refusals
/// surfaces the worker's exit code instead of falling back, and is recorded
/// as RCH-I001 with every tried worker, the refusal kind and the exit code.
#[test]
fn exhausted_admission_refusal_records_no_admissible_worker_incident() {
    let tried = [
        WorkerId::new("hz4"),
        WorkerId::new("vmi1149989"),
        WorkerId::new("vmi1153651"),
    ];
    let disk = super::build_exhausted_admission_refusal_incident(
        "cargo test -p demo",
        super::ResourceRefusal::Disk,
        120,
        &tried,
        "[RCH] remote vmi1153651 stopped [RCH-E330]: admission",
        true,
        1_700_000_000_013,
    );
    assert_eq!(disk.reason_code.code(), "RCH-I001");
    assert!(matches!(disk.event_type, IncidentEventType::Admission));
    assert!(matches!(disk.selected_mode, SelectedMode::Remote));
    assert!(
        !disk.local_fallback_allowed,
        "an exhausted admission refusal never runs locally"
    );
    assert!(disk.control.strict_remote_policy);
    let detail = |incident: &IncidentEvent, key: &str| incident.details.get(key).cloned();
    assert_eq!(
        detail(&disk, "refusal").as_deref(),
        Some("disk_admission_refused")
    );
    assert_eq!(detail(&disk, "exit_code").as_deref(), Some("120"));
    assert_eq!(detail(&disk, "error_code").as_deref(), Some("RCH-E330"));
    assert_eq!(
        detail(&disk, "error").as_deref(),
        Some(
            "tried workers [hz4, vmi1149989, vmi1153651]; \
             [RCH] remote vmi1153651 stopped [RCH-E330]: admission"
        )
    );

    let cpu = super::build_exhausted_admission_refusal_incident(
        "cargo test -p demo",
        super::ResourceRefusal::Cpu,
        120,
        &tried[..1],
        "capacity_busy",
        false,
        1_700_000_000_014,
    );
    assert_eq!(cpu.reason_code.code(), "RCH-I001");
    assert_eq!(
        detail(&cpu, "refusal").as_deref(),
        Some("cpu_admission_refused")
    );
    assert_eq!(
        detail(&cpu, "error_code"),
        None,
        "only a disk refusal is RCH-E330"
    );
    assert_eq!(
        detail(&cpu, "error").as_deref(),
        Some("tried workers [hz4]; capacity_busy")
    );
    assert!(!cpu.control.strict_remote_policy);
}

#[test]
fn remote_failure_local_policy_honours_require_remote_and_allow_local_fallback() {
    // #114: the one decision every remote-failure exit in `run_exec` uses.
    use super::RemoteFailureLocalPolicy as Policy;
    for (require_remote, allow_local_fallback, expected) in [
        (false, true, Policy::RunLocal),
        (false, false, Policy::RefuseFallbackDisabled),
        // Remote-required wins, so its typed (retryable) refusal is reported.
        (true, true, Policy::RefuseRemoteRequired),
        (true, false, Policy::RefuseRemoteRequired),
    ] {
        assert_eq!(
            super::remote_failure_local_policy(require_remote, allow_local_fallback),
            expected,
            "require_remote={require_remote} allow_local_fallback={allow_local_fallback}"
        );
    }
}

#[test]
fn disabled_local_fallback_refusal_incident_records_the_config_gate() {
    // #114: a refusal by `compilation.allow_local_fallback = false` must be
    // visible in the ledger as a refusal, not as an allowed local fallback.
    let event = super::build_disabled_local_fallback_incident(
        "GITHUB_TOKEN=ghp_supersecretvalue123456 cargo test -p app",
        "dependency preflight failed: missing source_entrypoint crates/build/Cargo.toml",
        1_700_000_000_020,
        Some("w1: preflight evidence"),
    );
    assert_eq!(
        event.reason_code,
        rch_common::IncidentReasonCode::ProofRefusal
    );
    assert_eq!(event.reason_code.code(), "RCH-I012");
    assert_eq!(event.selected_mode, rch_common::SelectedMode::Local);
    assert!(!event.local_fallback_allowed);
    assert_eq!(
        event.details.get("policy").map(String::as_str),
        Some("compilation.allow_local_fallback=false")
    );
    assert_eq!(
        event.details.get("reason").map(String::as_str),
        Some("dependency preflight failed: missing source_entrypoint crates/build/Cargo.toml")
    );
    assert_eq!(
        event.details.get("error").map(String::as_str),
        Some("w1: preflight evidence")
    );
    // Config gate, not proof mode / RCH_REQUIRE_REMOTE.
    assert!(!event.control.strict_remote_policy);
    assert!(!event.command_fingerprint.contains("supersecretvalue"));
}

#[test]
fn socket_failure_incident_reports_local_fallback_disabled_by_config() {
    // #114: the RCH-I010 record must not claim a local fallback is allowed
    // when `compilation.allow_local_fallback = false` forbids it.
    for (strict_remote, allow_local_fallback, expected) in [
        (false, true, true),
        (false, false, false),
        (true, true, false),
        (true, false, false),
    ] {
        let event = super::build_socket_failure_incident(
            super::SocketFailureKind::Refused,
            None,
            "demo",
            "cargo check",
            strict_remote,
            allow_local_fallback,
            1_700_000_000_021,
        );
        assert_eq!(
            event.local_fallback_allowed, expected,
            "strict_remote={strict_remote} allow_local_fallback={allow_local_fallback}"
        );
        assert_eq!(event.control.strict_remote_policy, strict_remote);
    }
}

#[test]
fn run_exec_routes_every_local_exit_after_remote_placement_through_the_gate() {
    // #114: once `run_exec` has started remote placement (the durable lease
    // exists), any way out that could run the command on the orchestrator
    // must go through `exit_with_gated_local_fallback`, which honours both
    // remote-required mode and `compilation.allow_local_fallback = false`.
    // The deliberate policy-local exits (non-compilation, config, force_local
    // / disabled / allowlist, topology, speed gate) all precede the lease.
    // This guards against a new remote-failure branch calling an ungated
    // helper; the gate's own behaviour is covered by the tests above and the
    // binary-level `rch exec` tests.
    let source = include_str!("../hook.rs");
    let start = source
        .find("pub async fn run_exec(")
        .expect("run_exec in hook.rs");
    let body = &source[start..];
    let end = body
        .find("\nstruct HookReporter")
        .expect("run_exec is followed by HookReporter");
    let body = &body[..end];
    let placement = body
        .find("DurableLeaseWriter::create(")
        .expect("run_exec creates the durable lease before selection");
    let after_placement = &body[placement..];
    for ungated in [
        "exit_with_local_fallback(",
        "exit_with_local_fallback_recording(",
        "exit_with_local_run(",
        "local_fallback_command(",
        "local_fallback_command_for_policy(",
    ] {
        assert!(
            !after_placement.contains(ungated),
            "run_exec calls `{ungated}` after remote placement began; route it through exit_with_gated_local_fallback"
        );
    }
    assert!(after_placement.contains("exit_with_gated_local_fallback("));
}

#[test]
fn test_socket_failure_incident_durably_appends_to_ledger() {
    // End-to-end durable record: build the incident the hook emits, append
    // it to a temp ledger, and read it back — proving the structured
    // incident survives a process restart (no env mutation needed).
    let dir = create_test_state_dir();
    let ledger = rch_common::IncidentLedger::with_path(dir.path().join("incidents.jsonl"));
    let event = super::build_socket_failure_incident(
        super::SocketFailureKind::Stale,
        None,
        "demo",
        "cargo check",
        true,
        true,
        1_700_000_000_003,
    );
    ledger.append(&event).expect("append must succeed");
    let read = rch_common::IncidentLedger::with_path(ledger.path()).read_all();
    assert_eq!(read.len(), 1);
    assert_eq!(
        read[0].reason_code,
        rch_common::IncidentReasonCode::DaemonSocketRefused
    );
    assert_eq!(
        read[0].details.get("socket_failure").map(String::as_str),
        Some("stale")
    );
    assert!(
        !read[0].local_fallback_allowed,
        "proof mode records no fallback"
    );
}

// Auto-start socket-staleness, state-dir/path, and cooldown unit tests
// now live in the `auto_start` submodule (`rch/src/hook/auto_start.rs`).

// =========================================================================
// Timing History Tests
// =========================================================================

#[test]
fn test_timing_record_creation() {
    let _guard = test_guard!();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let record = TimingRecord {
        timestamp: now_secs,
        duration_ms: 5000,
        remote: true,
    };

    assert_eq!(record.duration_ms, 5000);
    assert!(record.remote);
    assert!(record.timestamp >= now_secs - 1 && record.timestamp <= now_secs + 1);
}

#[test]
fn test_project_timing_data_add_sample() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();

    // Add local sample
    data.add_sample(1000, false);
    assert_eq!(data.local_samples.len(), 1);
    assert_eq!(data.remote_samples.len(), 0);
    assert_eq!(data.local_samples[0].duration_ms, 1000);

    // Add remote sample
    data.add_sample(500, true);
    assert_eq!(data.local_samples.len(), 1);
    assert_eq!(data.remote_samples.len(), 1);
    assert_eq!(data.remote_samples[0].duration_ms, 500);
}

#[test]
fn test_project_timing_data_median_odd_count() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();
    data.add_sample(100, false);
    data.add_sample(300, false);
    data.add_sample(200, false);

    // Median of [100, 200, 300] = 200
    assert_eq!(data.median_duration(false), Some(200));
}

#[test]
fn test_project_timing_data_median_even_count() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();
    data.add_sample(100, true);
    data.add_sample(300, true);
    data.add_sample(200, true);
    data.add_sample(400, true);

    // Median of [100, 200, 300, 400] = (200 + 300) / 2 = 250
    assert_eq!(data.median_duration(true), Some(250));
}

#[test]
fn test_project_timing_data_median_empty() {
    let _guard = test_guard!();
    let data = ProjectTimingData::default();
    assert_eq!(data.median_duration(false), None);
    assert_eq!(data.median_duration(true), None);
}

#[test]
fn test_project_timing_data_speedup_ratio() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();
    // Local takes 1000ms
    data.add_sample(1000, false);
    // Remote takes 500ms
    data.add_sample(500, true);

    // Speedup = local / remote = 1000 / 500 = 2.0
    assert_eq!(data.speedup_ratio(), Some(2.0));
}

#[test]
fn test_project_timing_data_speedup_no_data() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();
    data.add_sample(1000, false);

    // No remote data, can't compute speedup
    assert_eq!(data.speedup_ratio(), None);
}

#[test]
fn test_project_timing_data_sample_truncation() {
    let _guard = test_guard!();
    let mut data = ProjectTimingData::default();

    // Add more than MAX_TIMING_SAMPLES
    for i in 0..25 {
        data.add_sample(i * 100, false);
    }

    // Should be capped at MAX_TIMING_SAMPLES (20)
    assert_eq!(data.local_samples.len(), MAX_TIMING_SAMPLES);
    // First sample should be removed (FIFO)
    assert_eq!(data.local_samples[0].duration_ms, 500); // Started at 0, removed 0-4
}

#[test]
fn test_timing_history_key() {
    let _guard = test_guard!();
    let key = TimingHistory::key("my_project", Some(CompilationKind::CargoTest));
    assert!(key.contains("my_project"));
    assert!(key.contains("CargoTest"));

    let key_unknown = TimingHistory::key("project2", None);
    assert!(key_unknown.contains("project2"));
    assert!(key_unknown.contains("Unknown"));
}

#[test]
fn test_timing_history_record_and_get() {
    let _guard = test_guard!();
    let mut history = TimingHistory::default();

    history.record("proj1", Some(CompilationKind::CargoBuild), 1000, true);
    history.record("proj1", Some(CompilationKind::CargoBuild), 800, true);

    let data = history.get("proj1", Some(CompilationKind::CargoBuild));
    assert!(data.is_some());
    let data = data.unwrap();
    assert_eq!(data.remote_samples.len(), 2);
    assert_eq!(data.median_duration(true), Some(900)); // (800 + 1000) / 2

    // Different kind should be separate
    let data2 = history.get("proj1", Some(CompilationKind::CargoTest));
    assert!(data2.is_none());
}

#[test]
fn test_timing_history_serialization() {
    let _guard = test_guard!();
    let mut history = TimingHistory::default();
    history.record("proj", Some(CompilationKind::CargoCheck), 500, false);
    history.record("proj", Some(CompilationKind::CargoCheck), 250, true);

    let json = serde_json::to_string(&history).unwrap();
    let loaded: TimingHistory = serde_json::from_str(&json).unwrap();

    let data = loaded
        .get("proj", Some(CompilationKind::CargoCheck))
        .unwrap();
    assert_eq!(data.local_samples.len(), 1);
    assert_eq!(data.remote_samples.len(), 1);
}

// ========================================================================
// t18 — record_build_timing lock-scope discipline. Verify the write
// guard is dropped BEFORE save_to_disk, so other readers/writers
// aren't blocked on disk I/O.
// ========================================================================

#[test]
fn test_record_build_timing_releases_guard_before_disk_io() {
    // Verify: between cache.write()-release and cache.read()-acquire
    // there is no overlap — i.e., another thread can acquire a
    // read lock while save_to_disk is in flight.
    //
    // Property tested indirectly: spawn many threads each calling
    // record_build_timing concurrently. With the OLD code (save
    // inside the write guard), high contention would serialize all
    // calls behind a 5-10ms disk write per thread. With the NEW
    // code, only the in-memory mutation serializes; disk writes
    // parallelize. A wallclock cap detects the regression.
    //
    // Per-thread project keys are uniquely prefixed so the test
    // doesn't depend on cache-clearing (which would race with other
    // tests sharing the global cache).
    let _guard = test_guard!();
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    let unique = format!(
        "t18-conc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );

    let n_threads = 8;
    let calls_per_thread = 5;
    let started = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    let t0 = Instant::now();
    for t in 0..n_threads {
        let started = Arc::clone(&started);
        let unique = unique.clone();
        handles.push(thread::spawn(move || {
            for i in 0..calls_per_thread {
                started.fetch_add(1, Ordering::Relaxed);
                let project = format!("{unique}-{t}-{i}");
                record_build_timing(
                    &project,
                    Some(CompilationKind::CargoBuild),
                    100 + (i as u64),
                    true,
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let elapsed = t0.elapsed();
    let total_calls = n_threads * calls_per_thread;
    assert_eq!(
        started.load(Ordering::Relaxed),
        total_calls,
        "all threads should have started"
    );
    // Wallclock cap: 8 threads × 5 calls × 50ms (slow disk fsync)
    // = 2000ms WORST case if serial. Allow 4s for very slow CI.
    // A regression to "save inside the write guard" would dominate
    // the wallclock at scale; this cap catches the worst regressions.
    assert!(
        elapsed < Duration::from_millis(4000),
        "{total_calls} concurrent record_build_timing calls took {elapsed:?} (expected <4s)"
    );
}

#[test]
fn test_record_build_timing_in_memory_state_survives_disk_failure() {
    // Even if save_to_disk fails (e.g., disk full, permission denied),
    // the in-memory cache MUST contain the recorded sample. The lock
    // is dropped before the I/O, so I/O failure can't corrupt the
    // cache state.
    //
    // Uses a unique key (PID + nanosecond timestamp) so the assertion
    // doesn't depend on cache-clearing — which would race with other
    // tests sharing the global cache.
    let _guard = test_guard!();

    let unique = format!(
        "t18-disk-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );

    record_build_timing(&unique, Some(CompilationKind::CargoBuild), 1234, true);

    let history = timing_cache().read().expect("read");
    let entry = history.get(&unique, Some(CompilationKind::CargoBuild));
    assert!(
        entry.is_some(),
        "in-memory entry for key {unique:?} must be present even if disk write failed"
    );
    let data = entry.unwrap();
    assert!(
        !data.remote_samples.is_empty(),
        "at least one remote sample recorded"
    );
    // We're the only writer for this unique key, so the last sample
    // must be the one we recorded.
    assert_eq!(
        data.remote_samples.last().unwrap().duration_ms,
        1234,
        "recorded duration matches the call"
    );
}

// ========================================================================
// WS1.4: Tests for spawn_blocking wrappers (bd-3s1j)
// ========================================================================

#[tokio::test]
async fn test_spawn_blocking_load_with_valid_file() {
    let _guard = test_guard!();
    // Create a temp directory with a timing history file
    let temp_dir = tempfile::tempdir().unwrap();
    let history_path = temp_dir.path().join("timing_history.json");

    // Create valid timing data
    let mut history = TimingHistory::default();
    history.record(
        "test-project",
        Some(CompilationKind::CargoBuild),
        1000,
        false,
    );
    let json = serde_json::to_string_pretty(&history).unwrap();
    std::fs::write(&history_path, json).unwrap();

    // Load via spawn_blocking (simulating what we do in production)
    let path = history_path.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        // In production we use timing_history_path(), here we test the pattern
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|content| serde_json::from_str::<TimingHistory>(&content).ok())
            .unwrap_or_default()
    })
    .await
    .unwrap();

    // Verify data loaded correctly
    let data = loaded.get("test-project", Some(CompilationKind::CargoBuild));
    assert!(data.is_some());
    assert_eq!(data.unwrap().local_samples.len(), 1);
}

#[tokio::test]
async fn test_spawn_blocking_load_missing_file() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();
    let missing_path = temp_dir.path().join("nonexistent.json");

    let loaded = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&missing_path)
            .ok()
            .and_then(|content| serde_json::from_str::<TimingHistory>(&content).ok())
            .unwrap_or_default()
    })
    .await
    .unwrap();

    // Should return default (empty history)
    assert!(loaded.entries.is_empty());
}

#[tokio::test]
async fn test_spawn_blocking_load_corrupt_json() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();
    let corrupt_path = temp_dir.path().join("corrupt.json");
    std::fs::write(&corrupt_path, "not valid json {{{").unwrap();

    let loaded = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&corrupt_path)
            .ok()
            .and_then(|content| serde_json::from_str::<TimingHistory>(&content).ok())
            .unwrap_or_default()
    })
    .await
    .unwrap();

    // Should return default on corrupt data (graceful degradation)
    assert!(loaded.entries.is_empty());
}

#[tokio::test]
async fn test_spawn_blocking_save_creates_file() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();
    let save_path = temp_dir.path().join("saved_history.json");

    let mut history = TimingHistory::default();
    history.record(
        "saved-project",
        Some(CompilationKind::CargoTest),
        2000,
        true,
    );

    let path = save_path.clone();
    tokio::task::spawn_blocking(move || {
        let content = serde_json::to_string_pretty(&history).unwrap();
        std::fs::write(&path, content).unwrap();
    })
    .await
    .unwrap();

    // Verify file was created and has correct content
    assert!(save_path.exists());
    let content = std::fs::read_to_string(&save_path).unwrap();
    let loaded: TimingHistory = serde_json::from_str(&content).unwrap();
    let data = loaded.get("saved-project", Some(CompilationKind::CargoTest));
    assert!(data.is_some());
    assert_eq!(data.unwrap().remote_samples.len(), 1);
}

#[tokio::test]
async fn test_spawn_blocking_timeout_protection() {
    let _guard = test_guard!();
    // Verify spawn_blocking completes within reasonable time (not deadlocked)
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(|| {
            let history = TimingHistory::default();
            // Simulate some work
            std::thread::sleep(std::time::Duration::from_millis(10));
            history
        }),
    )
    .await;

    assert!(
        result.is_ok(),
        "spawn_blocking should complete within 5s timeout"
    );
}

#[tokio::test]
async fn test_spawn_blocking_concurrent_loads() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();
    let history_path = temp_dir.path().join("concurrent.json");

    // Create test file
    let mut history = TimingHistory::default();
    history.record("concurrent", Some(CompilationKind::CargoBuild), 500, false);
    std::fs::write(&history_path, serde_json::to_string(&history).unwrap()).unwrap();

    // Spawn 5 concurrent loads
    let mut handles = Vec::new();
    for _ in 0..5 {
        let path = history_path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|c| serde_json::from_str::<TimingHistory>(&c).ok())
                .unwrap_or_default()
        }));
    }

    // All should complete without deadlock
    for handle in handles {
        let loaded = handle.await.unwrap();
        assert!(
            loaded
                .get("concurrent", Some(CompilationKind::CargoBuild))
                .is_some()
        );
    }
}

#[tokio::test]
async fn test_spawn_blocking_concurrent_saves() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();

    // Spawn 5 concurrent saves to different files
    let mut handles = Vec::new();
    for i in 0..5 {
        let path = temp_dir.path().join(format!("save_{}.json", i));
        let mut history = TimingHistory::default();
        history.record(
            &format!("project-{}", i),
            Some(CompilationKind::CargoBuild),
            100 * i as u64,
            false,
        );

        handles.push(tokio::task::spawn_blocking(move || {
            let content = serde_json::to_string(&history).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }));
    }

    // All should complete and files should exist
    for handle in handles {
        let path = handle.await.unwrap();
        assert!(path.exists(), "File should be created: {:?}", path);
    }
}

#[tokio::test]
async fn test_spawn_blocking_performance_budget() {
    let _guard = test_guard!();
    let temp_dir = tempfile::tempdir().unwrap();
    let history_path = temp_dir.path().join("perf_test.json");

    // Create a reasonably sized history file
    let mut history = TimingHistory::default();
    for i in 0..10 {
        history.record(
            &format!("project-{}", i),
            Some(CompilationKind::CargoBuild),
            1000 + i * 100,
            false,
        );
        history.record(
            &format!("project-{}", i),
            Some(CompilationKind::CargoBuild),
            800 + i * 50,
            true,
        );
    }
    std::fs::write(
        &history_path,
        serde_json::to_string_pretty(&history).unwrap(),
    )
    .unwrap();

    // Measure load time
    let load_path = history_path.clone();
    let start = std::time::Instant::now();
    let _loaded = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&load_path)
            .ok()
            .and_then(|c| serde_json::from_str::<TimingHistory>(&c).ok())
            .unwrap_or_default()
    })
    .await
    .unwrap();
    let load_duration = start.elapsed();

    // Measure save time
    let save_path = temp_dir.path().join("perf_save.json");
    let start = std::time::Instant::now();
    tokio::task::spawn_blocking(move || {
        let content = serde_json::to_string_pretty(&history).unwrap();
        std::fs::write(&save_path, content).unwrap();
    })
    .await
    .unwrap();
    let save_duration = start.elapsed();

    let total = load_duration + save_duration;

    // Log timings for diagnostics (visible with --nocapture)
    eprintln!("Performance test results:");
    eprintln!("  Load: {:?}", load_duration);
    eprintln!("  Save: {:?}", save_duration);
    eprintln!("  Total: {:?}", total);

    // Total should be well under 2ms budget (leaving room for the rest of the 5ms)
    // On fast SSDs this is typically <1ms, but we allow up to 50ms for slow CI
    assert!(
        total < std::time::Duration::from_millis(50),
        "Load+save took {:?}, should be <50ms for CI compatibility",
        total
    );
}

// ── Multi-root sync manifest & partial failure tests (bd-vvmd.2.3 AC5) ──

#[test]
fn test_source_intent_topology_root_has_no_trailing_separator() {
    let _guard = test_guard!();
    let (directory, policy) = topology_tempdir();
    let project_root = directory.path().to_path_buf();
    let plan = build_sync_closure_plan(
        std::slice::from_ref(&project_root),
        &project_root,
        "topology-root-hash",
        &policy,
    );
    assert_eq!(plan.len(), 1);
    assert!(plan[0].is_primary);
    assert_eq!(
        plan[0].remote_root,
        policy.canonical_root().to_str().unwrap()
    );
    let target = format!("{}/.rch-target", plan[0].remote_root);
    assert_eq!(
        target,
        policy
            .canonical_root()
            .join(".rch-target")
            .to_str()
            .unwrap()
    );

    // A child still maps beneath the same root, rather than losing its suffix.
    let child = project_root.join("nested");
    std::fs::create_dir(&child).unwrap();
    let child_plan = build_sync_closure_plan(
        std::slice::from_ref(&child),
        &child,
        "topology-child-hash",
        &policy,
    );
    assert_eq!(child_plan.len(), 1);
    assert_eq!(child_plan[0].remote_root, child.to_str().unwrap());
}

#[test]
fn test_build_sync_closure_manifest_deterministic_entries() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep_a = temp_dir.path().join("dep_a");
    let dep_b = temp_dir.path().join("dep_b");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep_a).expect("create dep_a");
    std::fs::create_dir_all(&dep_b).expect("create dep_b");

    let plan = build_sync_closure_plan(
        &[dep_b.clone(), dep_a.clone(), project_root.clone()],
        &project_root,
        "abc123",
        &policy,
    );
    let manifest_a = build_sync_closure_manifest(&plan, &project_root);
    let manifest_b = build_sync_closure_manifest(&plan, &project_root);

    // Entries must be identical (order, roots, hashes, primary flag).
    assert_eq!(
        manifest_a.entries, manifest_b.entries,
        "manifest entries should be deterministic for the same plan"
    );
    assert_eq!(
        manifest_a.schema_version, manifest_b.schema_version,
        "schema version must be stable"
    );
    assert_eq!(
        manifest_a.project_root, manifest_b.project_root,
        "project root must be stable"
    );
}

#[test]
fn test_build_sync_closure_manifest_schema_version_stable() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    std::fs::create_dir_all(&project_root).expect("create project root");

    let plan = build_sync_closure_plan(
        std::slice::from_ref(&project_root),
        &project_root,
        "deadbeef",
        &policy,
    );
    let manifest = build_sync_closure_manifest(&plan, &project_root);

    assert_eq!(
        manifest.schema_version, "rch.sync_closure_manifest.v2",
        "schema version must match the documented v2 contract"
    );
}

#[test]
fn test_build_sync_closure_manifest_entries_faithfully_represent_plan() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep = temp_dir.path().join("dep");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep).expect("create dep");

    let plan = build_sync_closure_plan(
        &[dep.clone(), project_root.clone()],
        &project_root,
        "cafe0001",
        &policy,
    );
    let manifest = build_sync_closure_manifest(&plan, &project_root);

    assert_eq!(
        manifest.entries.len(),
        plan.len(),
        "manifest must have one entry per plan entry"
    );
    for (idx, (plan_entry, manifest_entry)) in plan.iter().zip(manifest.entries.iter()).enumerate()
    {
        assert_eq!(manifest_entry.order, idx + 1, "order must be 1-indexed");
        assert_eq!(
            manifest_entry.local_root,
            plan_entry.local_root.to_string_lossy().to_string()
        );
        assert_eq!(manifest_entry.remote_root, plan_entry.remote_root);
        assert_eq!(manifest_entry.project_id, plan_entry.project_id);
        assert_eq!(manifest_entry.root_hash, plan_entry.root_hash);
        assert_eq!(manifest_entry.is_primary, plan_entry.is_primary);
    }
}

#[test]
fn test_build_sync_closure_manifest_primary_root_present() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep = temp_dir.path().join("dep");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep).expect("create dep");

    let plan = build_sync_closure_plan(
        &[dep.clone(), project_root.clone()],
        &project_root,
        "primary_hash",
        &policy,
    );
    let manifest = build_sync_closure_manifest(&plan, &project_root);

    let primary_entries: Vec<_> = manifest.entries.iter().filter(|e| e.is_primary).collect();
    assert_eq!(
        primary_entries.len(),
        1,
        "exactly one manifest entry should be the primary root"
    );
    assert_eq!(
        primary_entries[0].root_hash, "primary_hash",
        "primary entry must carry the project-level hash"
    );
}

#[test]
fn test_build_sync_closure_plan_adds_primary_even_when_absent_from_roots() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep = temp_dir.path().join("dep");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep).expect("create dep");

    // Deliberately omit project_root from sync_roots list.
    let plan = build_sync_closure_plan(
        std::slice::from_ref(&dep),
        &project_root,
        "hash_auto_add",
        &policy,
    );
    let has_primary = plan.iter().any(|e| e.is_primary);
    assert!(
        has_primary,
        "primary root must be auto-added to plan even when not in sync_roots"
    );
    let primary = plan.iter().find(|e| e.is_primary).unwrap();
    assert_eq!(primary.root_hash, "hash_auto_add");
}

#[test]
fn test_sync_root_outcome_diagnostic_counting() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep_a = temp_dir.path().join("dep_a");
    let dep_b = temp_dir.path().join("dep_b");
    let dep_c = temp_dir.path().join("dep_c");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep_a).expect("create dep_a");
    std::fs::create_dir_all(&dep_b).expect("create dep_b");
    std::fs::create_dir_all(&dep_c).expect("create dep_c");

    let plan = build_sync_closure_plan(
        &[
            dep_a.clone(),
            dep_b.clone(),
            dep_c.clone(),
            project_root.clone(),
        ],
        &project_root,
        "diag_hash",
        &policy,
    );

    // Simulate outcomes: primary synced, one dep synced, one skipped, one failed.
    let outcomes: Vec<(&SyncClosurePlanEntry, SyncRootOutcome)> = plan
        .iter()
        .map(|entry| {
            let outcome = if entry.is_primary || entry.local_root.ends_with("dep_a") {
                SyncRootOutcome::Synced
            } else if entry.local_root.ends_with("dep_b") {
                SyncRootOutcome::Skipped {
                    reason: "size too small".to_string(),
                }
            } else {
                SyncRootOutcome::Failed {
                    error: "rsync timeout".to_string(),
                }
            };
            (entry, outcome)
        })
        .collect();

    let failed_count = outcomes
        .iter()
        .filter(|(_, o)| !matches!(o, SyncRootOutcome::Synced))
        .count();
    assert_eq!(
        failed_count, 2,
        "skipped + failed should count as non-synced"
    );

    let synced_count = outcomes
        .iter()
        .filter(|(_, o)| matches!(o, SyncRootOutcome::Synced))
        .count();
    assert_eq!(synced_count, 2, "primary + dep_a should be synced");
}

#[test]
fn test_build_sync_closure_manifest_serializes_to_json() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("project");
    let dep = temp_dir.path().join("dep");
    std::fs::create_dir_all(&project_root).expect("create project root");
    std::fs::create_dir_all(&dep).expect("create dep");

    let plan = build_sync_closure_plan(
        &[dep.clone(), project_root.clone()],
        &project_root,
        "serial_hash",
        &policy,
    );
    let manifest = build_sync_closure_manifest(&plan, &project_root);

    let json = serde_json::to_string_pretty(&manifest).expect("manifest should serialize to JSON");
    assert!(
        json.contains("rch.sync_closure_manifest.v2"),
        "JSON must contain schema_version"
    );
    assert!(
        json.contains("serial_hash"),
        "JSON must contain the primary root hash"
    );
    assert!(
        json.contains("\"is_primary\": true"),
        "JSON must contain primary flag"
    );

    // Roundtrip: deserialize should also work for consumers.
    let parsed: serde_json::Value =
        serde_json::from_str(&json).expect("manifest JSON should be valid");
    let entries = parsed["entries"]
        .as_array()
        .expect("entries should be an array");
    assert_eq!(entries.len(), plan.len());
}

// ── Closure topology validation tests (bd-vvmd.2.3 AC3) ──

#[test]
fn test_is_within_sync_topology_accepts_canonical_root() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    let path = PathBuf::from("/data/projects/my_project");
    assert!(
        is_within_sync_topology(&path, &policy),
        "paths under /data/projects should be accepted"
    );
}

#[test]
fn test_is_within_sync_topology_accepts_alias_root() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    let path = PathBuf::from("/dp/my_project");
    assert!(
        is_within_sync_topology(&path, &policy),
        "paths under /dp alias should be accepted"
    );
}

#[test]
fn test_is_within_sync_topology_rejects_outside_paths() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    assert!(
        !is_within_sync_topology(Path::new("/tmp/evil"), &policy),
        "/tmp paths should be rejected"
    );
    assert!(
        !is_within_sync_topology(Path::new("/home/user/project"), &policy),
        "/home paths should be rejected"
    );
    assert!(
        !is_within_sync_topology(Path::new("/var/lib/data"), &policy),
        "/var paths should be rejected"
    );
}

#[test]
fn test_build_sync_closure_plan_excludes_out_of_topology_roots() {
    let _guard = test_guard!();
    // Use paths under /data/projects (canonical root) for valid paths,
    // and a /tmp path for the invalid one. Since these dirs may not exist
    // on the test runner, the canonicalization will fall back to the raw
    // path, which is exactly what we want to test.
    let project_root = PathBuf::from("/data/projects/test_proj");
    let valid_dep = PathBuf::from("/data/projects/valid_dep");
    let invalid_dep = PathBuf::from("/tmp/not_allowed");

    let plan = build_sync_closure_plan(
        &[valid_dep.clone(), invalid_dep.clone(), project_root.clone()],
        &project_root,
        "topo_hash",
        &PathTopologyPolicy::default(),
    );

    // The plan should contain the primary root and valid dep, but NOT the invalid dep.
    let plan_paths: Vec<_> = plan.iter().map(|e| &e.local_root).collect();
    assert!(
        plan_paths
            .iter()
            .any(|p| p.starts_with("/data/projects/test_proj")),
        "primary root must be in plan"
    );
    assert!(
        plan_paths
            .iter()
            .any(|p| p.starts_with("/data/projects/valid_dep")),
        "valid dependency root must be in plan"
    );
    assert!(
        !plan_paths.iter().any(|p| p.starts_with("/tmp")),
        "out-of-topology dependency must be excluded from plan"
    );
}

#[test]
fn test_build_sync_closure_plan_topology_filter_preserves_primary() {
    let _guard = test_guard!();
    // Even with all deps invalid, the primary root must survive.
    let project_root = PathBuf::from("/data/projects/primary_proj");
    let bad_dep_a = PathBuf::from("/home/user/dep_a");
    let bad_dep_b = PathBuf::from("/var/lib/dep_b");

    let plan = build_sync_closure_plan(
        &[bad_dep_a, bad_dep_b],
        &project_root,
        "lonely_hash",
        &PathTopologyPolicy::default(),
    );

    assert_eq!(plan.len(), 1, "only the primary root should remain");
    assert!(
        plan[0].is_primary,
        "surviving entry must be the primary root"
    );
}

// ── bd-3jjc.6: canonicalize_sync_root_for_plan() edge cases ─────────

#[test]
fn test_canonicalize_existing_path() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let dir = temp_dir.path().join("real_dir");
    std::fs::create_dir_all(&dir).expect("create dir");

    let result = canonicalize_sync_root_for_plan(&dir, &policy);
    // Should be a canonical absolute path containing the dir name.
    assert!(result.is_absolute());
    assert!(
        result.to_string_lossy().contains("real_dir"),
        "canonicalized path should contain dir name: {}",
        result.display()
    );
}

#[test]
fn test_canonicalize_nonexistent_path() {
    let _guard = test_guard!();
    let path = PathBuf::from("/data/projects/does_not_exist_xyz_12345");
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    let result = canonicalize_sync_root_for_plan(&path, &policy);
    // Fallback: should return original path since normalize and canonicalize both fail.
    assert_eq!(result, path);
}

#[test]
fn test_canonicalize_trailing_slash() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let dir = temp_dir.path().join("trail");
    std::fs::create_dir_all(&dir).expect("create dir");

    let with_trailing = PathBuf::from(format!("{}/", dir.display()));
    let without_trailing = canonicalize_sync_root_for_plan(&dir, &policy);
    let with_result = canonicalize_sync_root_for_plan(&with_trailing, &policy);
    // Both should resolve to the same canonical path.
    assert_eq!(with_result, without_trailing);
}

#[cfg(unix)]
#[test]
fn test_canonicalize_symlink() {
    let _guard = test_guard!();
    use std::os::unix::fs::symlink;

    let (temp_dir, policy) = topology_tempdir();
    let real_dir = temp_dir.path().join("real");
    let link_dir = temp_dir.path().join("link");
    std::fs::create_dir_all(&real_dir).expect("create real dir");
    symlink(&real_dir, &link_dir).expect("create symlink");

    let from_real = canonicalize_sync_root_for_plan(&real_dir, &policy);
    let from_link = canonicalize_sync_root_for_plan(&link_dir, &policy);
    assert_eq!(
        from_real, from_link,
        "symlink and real path should canonicalize to the same path"
    );
}

#[test]
fn test_canonicalize_dp_alias() {
    let _guard = test_guard!();
    // /dp is an alias for /data/projects on the maintainer's dev host.
    // This test is environment-dependent: only meaningful when BOTH the
    // alias and the canonical target exist and the concrete subdir
    // (`remote_compilation_helper`) is present under each.
    //
    // Using `Path::exists()` alone isn't robust — CI runners occasionally
    // have a `/dp` inode that doesn't resolve through `canonicalize`
    // (broken or partially-populated mount). Guard on canonicalization
    // success of the actual input path instead, and skip otherwise.
    let dp_path = PathBuf::from("/dp/remote_compilation_helper");
    let canonical_expected = PathBuf::from("/data/projects/remote_compilation_helper");
    let (Ok(dp_canonical), true) = (std::fs::canonicalize(&dp_path), canonical_expected.exists())
    else {
        return;
    };
    if dp_canonical != canonical_expected {
        // Alias target exists but points somewhere else on this host —
        // nothing to assert here.
        return;
    }

    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    let result = canonicalize_sync_root_for_plan(&dp_path, &policy);
    assert_eq!(
        result, canonical_expected,
        "/dp alias should resolve to /data/projects"
    );
}

// ── bd-3jjc.7: is_within_sync_topology() edge cases ─────────────────

#[test]
fn test_topology_deeply_nested_accepted() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    let path = PathBuf::from("/data/projects/a/b/c/d/e/f/g");
    assert!(
        is_within_sync_topology(&path, &policy),
        "deeply nested /data/projects subpaths should be accepted"
    );
}

#[test]
fn test_topology_exact_root_match() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    // The exact root (/data/projects itself) should be accepted.
    assert!(
        is_within_sync_topology(Path::new("/data/projects"), &policy),
        "/data/projects itself should be accepted"
    );
    assert!(
        is_within_sync_topology(Path::new("/dp"), &policy),
        "/dp itself should be accepted"
    );
}

#[test]
fn test_topology_parent_of_root_rejected() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    assert!(
        !is_within_sync_topology(Path::new("/data"), &policy),
        "/data (parent of root) should be rejected"
    );
}

#[test]
fn test_topology_prefix_collision_rejected() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    // /data/projects_extra starts with /data/projects as a string prefix
    // but is NOT a child path. Path::starts_with uses component-based matching.
    assert!(
        !is_within_sync_topology(Path::new("/data/projects_extra"), &policy),
        "/data/projects_extra should be rejected (not a child path)"
    );
}

#[test]
fn test_topology_empty_path_rejected() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    assert!(
        !is_within_sync_topology(Path::new(""), &policy),
        "empty path should be rejected"
    );
}

#[test]
fn test_topology_root_slash_rejected() {
    let _guard = test_guard!();
    let policy = rch_common::path_topology::PathTopologyPolicy::default();
    assert!(
        !is_within_sync_topology(Path::new("/"), &policy),
        "root path (/) should be rejected"
    );
}

// ── bd-3jjc.8: build_sync_closure_plan() edge cases ─────────────────

#[test]
fn test_plan_empty_sync_roots() {
    let _guard = test_guard!();
    let project_root = PathBuf::from("/data/projects/solo_project");
    let plan = build_sync_closure_plan(
        &[],
        &project_root,
        "solo_hash",
        &PathTopologyPolicy::default(),
    );
    assert_eq!(
        plan.len(),
        1,
        "empty sync_roots should produce single primary entry"
    );
    assert!(plan[0].is_primary);
    assert_eq!(plan[0].root_hash, "solo_hash");
}

#[test]
fn test_plan_primary_is_only_root() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("only");
    std::fs::create_dir_all(&project_root).expect("create dir");

    let plan = build_sync_closure_plan(
        std::slice::from_ref(&project_root),
        &project_root,
        "only_hash",
        &policy,
    );
    assert_eq!(plan.len(), 1);
    assert!(plan[0].is_primary);
    assert_eq!(plan[0].root_hash, "only_hash");
}

#[test]
fn test_plan_large_root_set() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("main_proj");
    std::fs::create_dir_all(&project_root).expect("create main");

    let mut roots = Vec::new();
    for i in 0..100u32 {
        let dep = temp_dir.path().join(format!("dep_{i:04}"));
        std::fs::create_dir_all(&dep).expect("create dep");
        roots.push(dep);
    }
    roots.push(project_root.clone());

    let start = std::time::Instant::now();
    let plan = build_sync_closure_plan(&roots, &project_root, "large_hash", &policy);
    let elapsed = start.elapsed();

    // 100 deps + 1 primary (deduped) = 101 entries.
    assert_eq!(plan.len(), 101);
    assert!(
        elapsed.as_millis() < 500,
        "plan build took too long: {elapsed:?}"
    );

    // Verify lexicographic ordering.
    for window in plan.windows(2) {
        assert!(
            window[0].local_root <= window[1].local_root,
            "plan should be lexicographically ordered: {} > {}",
            window[0].local_root.display(),
            window[1].local_root.display(),
        );
    }
}

#[test]
fn test_plan_duplicate_roots_deduped() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("proj");
    let dep = temp_dir.path().join("dep");
    std::fs::create_dir_all(&project_root).expect("create proj");
    std::fs::create_dir_all(&dep).expect("create dep");

    let plan = build_sync_closure_plan(
        &[dep.clone(), dep.clone(), dep.clone(), project_root.clone()],
        &project_root,
        "dup_hash",
        &policy,
    );

    // dep appears 3 times in input but should be deduped to 1 entry + primary = 2.
    assert_eq!(plan.len(), 2, "duplicate roots should be deduped");
}

#[test]
fn test_plan_primary_via_dp_alias_canonical() {
    let _guard = test_guard!();
    // Verify /dp/X resolves to /data/projects/X — but only when the
    // maintainer's alias layout is actually present. `Path::exists`
    // alone is too permissive (some CI images have a broken `/dp`
    // node that `canonicalize` refuses).
    let dp_path = PathBuf::from("/dp/remote_compilation_helper");
    let Ok(canonical) = std::fs::canonicalize(&dp_path) else {
        return;
    };
    let plan = build_sync_closure_plan(&[], &dp_path, "dp_hash", &PathTopologyPolicy::default());
    assert_eq!(plan.len(), 1);
    assert!(plan[0].is_primary);
    assert_eq!(
        plan[0].local_root, canonical,
        "primary via /dp alias should canonicalize to the alias target"
    );
    assert_eq!(
        plan[0].remote_root, "/data/projects/remote_compilation_helper",
        "remote root should stay in worker canonical topology"
    );
}

#[test]
fn test_build_sync_closure_plan_maps_alias_target_roots_to_worker_canonical_topology() {
    let _guard = test_guard!();
    if let Ok(local_projects_root) = std::fs::canonicalize("/dp") {
        let project_root = local_projects_root.join("frankenterm");
        let dep_root = local_projects_root.join("frankentui");

        let plan = build_sync_closure_plan(
            &[dep_root.clone(), project_root.clone()],
            &project_root,
            "mapped_hash",
            &PathTopologyPolicy::default(),
        );

        assert!(
            plan.iter().any(|entry| entry.local_root == project_root
                && entry.remote_root == "/data/projects/frankenterm"),
            "primary root should map back to worker canonical topology"
        );
        assert!(
            plan.iter().any(|entry| entry.local_root == dep_root
                && entry.remote_root == "/data/projects/frankentui"),
            "dependency root should map back to worker canonical topology"
        );
    }
}

#[test]
fn test_plan_entry_ordering_is_lexicographic() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("proj");
    let dep_z = temp_dir.path().join("z_dep");
    let dep_a = temp_dir.path().join("a_dep");
    let dep_m = temp_dir.path().join("m_dep");
    std::fs::create_dir_all(&project_root).expect("create proj");
    std::fs::create_dir_all(&dep_z).expect("create dep_z");
    std::fs::create_dir_all(&dep_a).expect("create dep_a");
    std::fs::create_dir_all(&dep_m).expect("create dep_m");

    let plan = build_sync_closure_plan(
        &[dep_z, dep_a, dep_m, project_root.clone()],
        &project_root,
        "order_hash",
        &policy,
    );

    for window in plan.windows(2) {
        assert!(
            window[0].local_root <= window[1].local_root,
            "entries must be lexicographically sorted"
        );
    }
}

// ── bd-3jjc.9: build_sync_closure_manifest() edge cases ─────────────

#[test]
fn test_manifest_empty_plan() {
    let _guard = test_guard!();
    let project_root = PathBuf::from("/data/projects/empty_proj");
    let manifest = build_sync_closure_manifest(&[], &project_root);
    assert_eq!(manifest.entries.len(), 0);
    assert_eq!(manifest.project_root, "/data/projects/empty_proj");
    assert_eq!(manifest.schema_version, "rch.sync_closure_manifest.v2");
}

#[test]
fn test_manifest_generated_at_is_recent() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("proj");
    std::fs::create_dir_all(&project_root).expect("create proj");

    let before_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let plan = build_sync_closure_plan(
        std::slice::from_ref(&project_root),
        &project_root,
        "ts_hash",
        &policy,
    );
    let manifest = build_sync_closure_manifest(&plan, &project_root);
    let after_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    assert!(
        manifest.generated_at_unix_ms >= before_ms,
        "generated_at should be >= start time"
    );
    assert!(
        manifest.generated_at_unix_ms <= after_ms,
        "generated_at should be <= end time"
    );
}

#[test]
fn test_manifest_order_field_sequential() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let project_root = temp_dir.path().join("proj");
    std::fs::create_dir_all(&project_root).expect("create proj");

    let mut roots = Vec::new();
    for i in 0..10u32 {
        let dep = temp_dir.path().join(format!("dep_{i:02}"));
        std::fs::create_dir_all(&dep).expect("create dep");
        roots.push(dep);
    }
    roots.push(project_root.clone());

    let plan = build_sync_closure_plan(&roots, &project_root, "seq_hash", &policy);
    let manifest = build_sync_closure_manifest(&plan, &project_root);

    // Order field should be 1-indexed and sequential.
    for (idx, entry) in manifest.entries.iter().enumerate() {
        assert_eq!(
            entry.order,
            idx + 1,
            "order should be 1-indexed sequential, got {} at position {}",
            entry.order,
            idx
        );
    }
}

#[test]
fn test_manifest_unicode_paths() {
    let _guard = test_guard!();
    // Use synthetic plan entries with unicode paths.
    let entries = vec![SyncClosurePlanEntry {
        local_root: PathBuf::from("/data/projects/日本語プロジェクト"),
        remote_root: "/data/projects/日本語プロジェクト".to_string(),
        project_id: "日本語".to_string(),
        root_hash: "unicode_hash".to_string(),
        is_primary: true,
        mode: SyncClosureMode::Full,
    }];
    let manifest =
        build_sync_closure_manifest(&entries, Path::new("/data/projects/日本語プロジェクト"));
    assert_eq!(manifest.entries.len(), 1);
    assert!(manifest.entries[0].local_root.contains("日本語"));

    // Verify JSON serialization handles unicode.
    let json = serde_json::to_string(&manifest).expect("should serialize unicode");
    assert!(json.contains("日本語"));
}

#[test]
fn test_manifest_long_strings() {
    let _guard = test_guard!();
    let long_id = "x".repeat(10_000);
    let long_hash = "h".repeat(10_000);
    let entries = vec![SyncClosurePlanEntry {
        local_root: PathBuf::from("/data/projects/long_test"),
        remote_root: "/data/projects/long_test".to_string(),
        project_id: long_id.clone(),
        root_hash: long_hash.clone(),
        is_primary: true,
        mode: SyncClosureMode::Full,
    }];
    let manifest = build_sync_closure_manifest(&entries, Path::new("/data/projects/long_test"));
    assert_eq!(
        manifest.entries[0].project_id, long_id,
        "project_id should not be truncated"
    );
    assert_eq!(
        manifest.entries[0].root_hash, long_hash,
        "root_hash should not be truncated"
    );
}

// ── bd-3jjc.10: SyncRootOutcome variant coverage ────────────────────

#[test]
fn test_sync_root_outcome_all_synced() {
    let _guard = test_guard!();
    let outcomes: Vec<SyncRootOutcome> = (0..5).map(|_| SyncRootOutcome::Synced).collect();
    let non_synced = outcomes
        .iter()
        .filter(|o| !matches!(o, SyncRootOutcome::Synced))
        .count();
    assert_eq!(non_synced, 0);
}

#[test]
fn test_sync_root_outcome_all_failed() {
    let _guard = test_guard!();
    let outcomes: Vec<SyncRootOutcome> = (0..3)
        .map(|i| SyncRootOutcome::Failed {
            error: format!("error_{i}"),
        })
        .collect();
    let failed_count = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Failed { .. }))
        .count();
    assert_eq!(failed_count, 3);

    // Verify error messages are preserved.
    let errors: Vec<&str> = outcomes
        .iter()
        .filter_map(|o| match o {
            SyncRootOutcome::Failed { error } => Some(error.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(errors, vec!["error_0", "error_1", "error_2"]);
}

#[test]
fn test_sync_root_outcome_all_skipped() {
    let _guard = test_guard!();
    let outcomes: Vec<SyncRootOutcome> = (0..4)
        .map(|i| SyncRootOutcome::Skipped {
            reason: format!("reason_{i}"),
        })
        .collect();
    let skipped_count = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Skipped { .. }))
        .count();
    assert_eq!(skipped_count, 4);
}

#[test]
fn test_sync_root_outcome_empty_collection() {
    let _guard = test_guard!();
    let outcomes: Vec<SyncRootOutcome> = vec![];
    let synced = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Synced))
        .count();
    let failed = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Failed { .. }))
        .count();
    let skipped = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Skipped { .. }))
        .count();
    assert_eq!(synced, 0);
    assert_eq!(failed, 0);
    assert_eq!(skipped, 0);
}

#[test]
fn test_sync_root_outcome_mixed_with_reasons() {
    let _guard = test_guard!();
    let outcomes = [
        SyncRootOutcome::Synced,
        SyncRootOutcome::Synced,
        SyncRootOutcome::Skipped {
            reason: "stale".to_string(),
        },
        SyncRootOutcome::Failed {
            error: "timeout".to_string(),
        },
        SyncRootOutcome::Skipped {
            reason: "denied".to_string(),
        },
    ];

    let synced = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Synced))
        .count();
    let failed = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Failed { .. }))
        .count();
    let skipped = outcomes
        .iter()
        .filter(|o| matches!(o, SyncRootOutcome::Skipped { .. }))
        .count();

    assert_eq!(synced, 2);
    assert_eq!(failed, 1);
    assert_eq!(skipped, 2);

    // Verify reason extraction.
    let skip_reasons: Vec<&str> = outcomes
        .iter()
        .filter_map(|o| match o {
            SyncRootOutcome::Skipped { reason } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(skip_reasons, vec!["stale", "denied"]);

    let error_msgs: Vec<&str> = outcomes
        .iter()
        .filter_map(|o| match o {
            SyncRootOutcome::Failed { error } => Some(error.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(error_msgs, vec!["timeout"]);
}

// ── bd-3jjc.13: E2E sync closure plan + manifest generation ─────────

#[test]
fn test_e2e_sync_closure_plan_and_manifest() {
    let _guard = test_guard!();
    let (temp_dir, policy) = topology_tempdir();
    let primary = temp_dir.path().join("primary_project");
    let dep_a = temp_dir.path().join("dep_a");
    let dep_b = temp_dir.path().join("dep_b");
    std::fs::create_dir_all(&primary).expect("create primary");
    std::fs::create_dir_all(&dep_a).expect("create dep_a");
    std::fs::create_dir_all(&dep_b).expect("create dep_b");

    // Step 2: Build plan with valid deps + an out-of-topology sentinel
    // that must be filtered. Pick any path that lies outside the
    // `topology_tempdir` root — `/var/empty` exists on Linux & macOS
    // and is not under our scratch area.
    let out_of_topology = PathBuf::from("/var/empty/invalid_dep");
    let plan = build_sync_closure_plan(
        &[
            primary.clone(),
            dep_a.clone(),
            dep_b.clone(),
            out_of_topology.clone(),
        ],
        &primary,
        "e2e_hash",
        &policy,
    );

    // Step 3: 3 entries (primary, dep_a, dep_b), out-of-topology excluded.
    assert_eq!(
        plan.len(),
        3,
        "plan should have 3 entries (primary + 2 deps), got {}",
        plan.len()
    );
    let out_of_topology_str = out_of_topology.to_string_lossy().to_string();
    assert!(
        !plan
            .iter()
            .any(|e| e.local_root.to_string_lossy() == out_of_topology_str),
        "out-of-topology dep should be excluded by topology filter"
    );

    // Step 4: Verify lexicographic ordering.
    for window in plan.windows(2) {
        assert!(
            window[0].local_root <= window[1].local_root,
            "plan entries should be lexicographically sorted"
        );
    }

    // Step 5: Primary entry has is_primary=true with correct hash.
    let primary_entry = plan
        .iter()
        .find(|e| e.is_primary)
        .expect("primary must exist");
    assert_eq!(primary_entry.root_hash, "e2e_hash");
    let non_primary: Vec<_> = plan.iter().filter(|e| !e.is_primary).collect();
    assert_eq!(non_primary.len(), 2, "should have 2 non-primary entries");

    // Step 6-7: Generate manifest.
    let before_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let manifest = build_sync_closure_manifest(&plan, &primary);
    let after_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    assert_eq!(manifest.schema_version, "rch.sync_closure_manifest.v2");
    assert_eq!(manifest.entries.len(), 3);
    assert!(manifest.generated_at_unix_ms >= before_ms);
    assert!(manifest.generated_at_unix_ms <= after_ms);

    // Step 8-9: JSON roundtrip.
    let json = serde_json::to_string_pretty(&manifest).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");
    let entries = parsed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 3);

    // Step 10: Verify order fields are 1-indexed sequential.
    for (idx, entry) in manifest.entries.iter().enumerate() {
        assert_eq!(entry.order, idx + 1, "order should be 1-indexed sequential");
        assert_eq!(entry.is_primary, plan[idx].is_primary);
        assert_eq!(entry.root_hash, plan[idx].root_hash);
    }
}

// ── bd-3jjc.15: E2E topology validation with symlinks ───────────────

#[cfg(unix)]
#[test]
fn test_e2e_topology_validation_with_symlinks() {
    let _guard = test_guard!();
    use std::os::unix::fs::symlink;

    let (temp_dir, policy) = topology_tempdir();
    let valid_root = temp_dir.path().join("valid_root");
    let valid_sub = valid_root.join("sub");
    std::fs::create_dir_all(&valid_sub).expect("create valid_root/sub");

    let primary = temp_dir.path().join("primary");
    std::fs::create_dir_all(&primary).expect("create primary");

    // Create symlink alias within the same tempdir.
    let alias_link = temp_dir.path().join("alias_for_valid");
    symlink(&valid_root, &alias_link).expect("create symlink");

    // Build plan with mixed valid/invalid/alias paths. Rejection paths
    // are deliberately under system roots that won't overlap with the
    // `topology_tempdir` scratch area (which itself lives under
    // `/tmp/.tmpXXXX` on Linux or `/var/folders/...` on macOS).
    let reject_a = PathBuf::from("/etc/rch_should_reject");
    let reject_b = PathBuf::from("/usr/local/fake_project");
    let reject_c = PathBuf::from("/opt/fake_thing");
    let plan = build_sync_closure_plan(
        &[
            valid_root.clone(),
            alias_link.clone(), // should dedup with valid_root
            reject_a.clone(),
            reject_b.clone(),
            reject_c.clone(),
            primary.clone(),
        ],
        &primary,
        "topo_e2e_hash",
        &policy,
    );

    // Should contain primary + valid_root (deduped with alias) = 2 entries.
    assert_eq!(
        plan.len(),
        2,
        "plan should have 2 entries (primary + deduped valid_root), got {}",
        plan.len()
    );

    // Verify the three explicit rejection paths were excluded.
    let reject_strs: Vec<String> = [reject_a, reject_b, reject_c]
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    for entry in &plan {
        let path_str = entry.local_root.to_string_lossy().to_string();
        assert!(
            !reject_strs.contains(&path_str),
            "out-of-topology path should not appear in plan: {}",
            path_str
        );
    }

    // Verify alias was deduplicated (only one entry for valid_root).
    let valid_canonical = std::fs::canonicalize(&valid_root).expect("canonicalize");
    let matching_entries = plan
        .iter()
        .filter(|e| {
            std::fs::canonicalize(&e.local_root)
                .map(|c| c == valid_canonical)
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        matching_entries, 1,
        "symlink alias should be deduplicated with canonical path"
    );

    // Verify primary is present.
    assert!(
        plan.iter().any(|e| e.is_primary),
        "primary root must always be in plan"
    );
}

// =========================================================================
// Regression suite: Classification timing budget & edge cases (bd-vvmd.2.9)
// =========================================================================

/// Verify classification completes well within the 5ms panic threshold for
/// compilation commands, and within 1ms for non-compilation commands.
/// This acts as a regression gate: if any code change blows the budget,
/// this test catches it.
#[test]
fn test_classification_timing_budget_non_compilation() {
    let _guard = test_guard!();
    let non_compilation_cmds = [
        "ls -la",
        "pwd",
        "git status",
        "echo hello world",
        "cat Cargo.toml",
        "npm install",
        "python main.py",
        "docker build -t myapp .",
        "mkdir -p build",
        "rm -rf target/",
    ];

    for cmd in non_compilation_cmds {
        let start = std::time::Instant::now();
        for _ in 0..100 {
            let _ = classify_command(cmd);
        }
        let elapsed = start.elapsed();
        let per_call_us = elapsed.as_micros() / 100;
        // Non-compilation: budget <1ms, panic at 5ms
        // We check the median is under 1ms (1000us)
        assert!(
            per_call_us < 1000,
            "Non-compilation command {:?} exceeded 1ms budget: {}us per call",
            cmd,
            per_call_us
        );
    }
}

#[test]
fn test_classification_timing_budget_compilation() {
    let _guard = test_guard!();
    let compilation_cmds = [
        "cargo build --release",
        "cargo test --workspace",
        "cargo clippy --all-targets",
        "gcc -c main.c -o main.o",
        "make -j8",
        "bun test",
        "rustc main.rs",
        "ninja -j4",
    ];

    for cmd in compilation_cmds {
        let start = std::time::Instant::now();
        for _ in 0..100 {
            let _ = classify_command(cmd);
        }
        let elapsed = start.elapsed();
        let per_call_us = elapsed.as_micros() / 100;
        // Compilation: budget <5ms, panic at 10ms
        assert!(
            per_call_us < 5000,
            "Compilation command {:?} exceeded 5ms budget: {}us per call",
            cmd,
            per_call_us
        );
    }
}

/// Verify that process_hook handles compilation commands correctly when
/// daemon is absent — the classification MUST work, and the hook MUST
/// fail-open to allow local execution.
#[tokio::test]
async fn test_hook_classification_fail_open_all_compilation_kinds() {
    let _lock = test_lock().lock().await;
    mock::set_mock_enabled_override(Some(false));

    let compilation_commands = [
        ("cargo build --release", "CargoBuild"),
        ("cargo test --workspace", "CargoTest"),
        ("cargo check --all-targets", "CargoCheck"),
        ("cargo clippy", "CargoClippy"),
        ("cargo doc --no-deps", "CargoDoc"),
        ("cargo run", "CargoRun"),
        ("cargo bench", "CargoBench"),
        ("cargo nextest run", "CargoNextest"),
        ("bun test", "BunTest"),
        ("bun typecheck", "BunTypecheck"),
    ];

    for (cmd, label) in compilation_commands {
        let input = HookInput {
            tool_name: "Bash".to_string(),
            tool_input: ToolInput {
                command: cmd.to_string(),
                description: None,
            },
            session_id: None,
        };

        let output = process_hook(input).await;
        assert!(
            output.is_allow(),
            "Hook should fail-open for {} ({}) when daemon absent",
            label,
            cmd
        );
    }

    mock::set_mock_enabled_override(None);
}

/// Verify that non-compilation commands pass through the hook immediately
/// (are allowed without daemon interaction).
#[tokio::test]
async fn test_hook_non_compilation_passthrough() {
    let non_compilation = [
        "ls -la",
        "git status",
        "cargo fmt --check",
        "cargo install ripgrep",
        "bun install",
        "bun run dev",
        "echo hello",
        "cat Cargo.toml",
    ];

    for cmd in non_compilation {
        let input = HookInput {
            tool_name: "Bash".to_string(),
            tool_input: ToolInput {
                command: cmd.to_string(),
                description: None,
            },
            session_id: None,
        };

        let output = process_hook(input).await;
        assert!(
            output.is_allow(),
            "Non-compilation command {:?} should pass through the hook (Allow)",
            cmd
        );
    }
}

/// Verify that non-Bash tool invocations are always allowed.
#[tokio::test]
async fn test_hook_non_bash_tools_always_allowed() {
    let tools = ["Read", "Write", "Edit", "Glob", "Grep", "WebSearch"];

    for tool in tools {
        let input = HookInput {
            tool_name: tool.to_string(),
            tool_input: ToolInput {
                command: "cargo build".to_string(), // Even compilation keyword
                description: None,
            },
            session_id: None,
        };

        let output = process_hook(input).await;
        assert!(
            output.is_allow(),
            "Non-Bash tool {:?} should always be allowed, even with compilation keyword",
            tool
        );
    }
}

/// Verify that classify_command_detailed produces valid structured output
/// for every tier decision path, enabling structured logging.
#[test]
fn test_structured_log_output_per_tier() {
    let _guard = test_guard!();

    // Tier 0 reject: empty command
    let d = classify_command_detailed("");
    assert_eq!(d.tiers.len(), 1);
    assert_eq!(d.tiers[0].tier, 0);
    assert_eq!(d.tiers[0].decision, TierDecision::Reject);
    assert!(!d.tiers[0].reason.is_empty());

    // Tier 1 reject: input redirect (transforms input; still declined).
    // Note: `cargo build | tee log` is now ACCEPTED (issue #24 benign pager).
    let d = classify_command_detailed("cargo build < input.txt");
    assert!(
        d.tiers
            .iter()
            .any(|t| t.tier == 1 && t.decision == TierDecision::Reject)
    );

    // Tier 2 reject: no keyword
    let d = classify_command_detailed("ls -la");
    assert!(
        d.tiers
            .iter()
            .any(|t| t.tier == 2 && t.decision == TierDecision::Reject)
    );

    // Tier 3 reject: never-intercept
    let d = classify_command_detailed("cargo install serde");
    assert!(
        d.tiers
            .iter()
            .any(|t| t.tier == 3 && t.decision == TierDecision::Reject)
    );

    // Tier 4 pass: full classification
    let d = classify_command_detailed("cargo build --release");
    assert!(
        d.tiers
            .iter()
            .any(|t| t.tier == 4 && t.decision == TierDecision::Pass)
    );
    assert!(d.classification.is_compilation);
    assert!(d.classification.confidence > 0.0);
    assert!(d.classification.kind.is_some());

    // Tier 4 reject: keyword present but no matching pattern
    let d = classify_command_detailed("cargo tree");
    assert!(
        d.tiers
            .iter()
            .any(|t| t.tier == 4 && t.decision == TierDecision::Reject)
    );
}

/// Issue #63: `--job` commands must yield the toolchain the remote cargo will
/// actually use — an explicit env-style `RUSTUP_TOOLCHAIN=` assignment or a
/// `cargo +<tc>` selector — so the daemon's component gate never sees
/// `<unknown>` for a pinned clippy run.
#[test]
fn rustup_toolchain_from_command_tokens_parses_env_prefix_and_selector() {
    let tokens = |command: &str| shell_words::split(command).unwrap();
    for (command, expected) in [
        (
            "env RCH_CARGO_WRAPPER_BYPASS=1 RUSTUP_TOOLCHAIN=nightly-2026-08-25 CARGO_TARGET_DIR=/data/p/.rch-target cargo clippy --workspace -- -D warnings",
            Some("nightly-2026-08-25"),
        ),
        ("RUSTUP_TOOLCHAIN=stable cargo clippy", Some("stable")),
        (
            "cargo +nightly-2026-08-25 clippy",
            Some("nightly-2026-08-25"),
        ),
        ("/usr/bin/cargo +beta build", Some("beta")),
        (
            "env RUSTUP_TOOLCHAIN=stable cargo '+nightly' clippy",
            Some("nightly"),
        ),
        (
            "env env RUSTUP_TOOLCHAIN=nightly cargo +beta build",
            Some("beta"),
        ),
        ("timeout 10 cargo +nightly build", Some("nightly")),
        ("cargo build --features +weird", None),
        ("cargo test -- RUSTUP_TOOLCHAIN=payload", None),
        ("go build ./...", None),
    ] {
        assert_eq!(
            rustup_toolchain_from_command_tokens(&tokens(command)),
            Ok(expected.map(str::to_owned)),
            "{command}"
        );
    }
    // Whole-command argv takes the same normalization path as execution.
    assert_eq!(
        rustup_toolchain_from_command_tokens(&[
            "env 'RUSTUP_TOOLCHAIN=stable' cargo '+nightly' build".to_owned(),
        ]),
        Ok(Some("nightly".to_owned()))
    );
    for command in [
        "cargo +--help build",
        "env RUSTUP_TOOLCHAIN=--help cargo build",
        "RUSTUP_TOOLCHAIN= cargo clippy",
        "env -u RUSTUP_TOOLCHAIN cargo build",
        "env -S 'cargo +nightly' build",
    ] {
        assert!(
            rustup_toolchain_from_command_tokens(&tokens(command)).is_err(),
            "unresolved must not become ambient: {command}"
        );
    }
}

#[test]
fn direct_jobs_require_runtimes_without_reinterpreting_opaque_jobs() {
    for (command, expected) in [
        ("cargo build", RequiredRuntime::Rust),
        ("cargo +nightly clippy", RequiredRuntime::Rust),
        ("cargo zigbuild", RequiredRuntime::Zig),
        ("cargo +nightly zigbuild", RequiredRuntime::Zig),
        (
            "env 'LABEL=two words' RUSTUP_TOOLCHAIN=1.81.0 cargo check",
            RequiredRuntime::Rust,
        ),
        ("rustc main.rs", RequiredRuntime::Rust),
        ("bun test", RequiredRuntime::Bun),
        ("npx tsc --noEmit", RequiredRuntime::Node),
        ("nix build .#app", RequiredRuntime::Nix),
        ("bash ./build.sh", RequiredRuntime::None),
        ("python3 build.py", RequiredRuntime::None),
        (
            "go build ./...",
            if cfg!(unix) {
                RequiredRuntime::Go
            } else {
                RequiredRuntime::None
            },
        ),
        ("echo preparing && cargo build", RequiredRuntime::None),
    ] {
        assert_eq!(required_runtime_for_job(command), expected, "{command}");
    }
}

/// Issue #63(c): explicit `--job` admission counts as strict-remote once
/// remote options are exhausted — the refusal must be typed (retryable exit
/// code + `refused` envelope), never a silent local build.
#[test]
fn job_admission_exhausted_is_a_typed_retryable_refusal() {
    assert!(strict_remote_for_exhausted_admission(false, true));
    assert!(strict_remote_for_exhausted_admission(true, false));
    assert!(strict_remote_for_exhausted_admission(true, true));
    assert!(!strict_remote_for_exhausted_admission(false, false));

    // The job-refusal reason routes through the retryable refusal lane.
    let reason = "job admission exhausted: no admissible workers: missing_toolchain_component=14";
    let (summary, status) =
        remote_required_refusal_exit(reason, ExecRefusal::new(RefusalSource::Selection));
    assert_eq!(status, EXIT_REMOTE_REQUIRED_REFUSED);
    assert!(summary.contains("refusing local fallback"));
    assert!(summary.contains("retryable"));
}

/// Issue #62: only an SSH timeout whose post-timeout remote group-kill is
/// UNVERIFIED triggers the worker quarantine; verified/no-op cleanups and
/// unrelated errors never do.
#[test]
fn ssh_timeout_unverified_cleanup_detection() {
    use crate::transfer::{RemoteTimeoutCleanup, SshCommandTimedOut};

    let unverified: anyhow::Error = SshCommandTimedOut {
        timeout: std::time::Duration::from_secs(1800),
        cleanup: RemoteTimeoutCleanup::Unverified,
        detail: "kill probe timed out".to_string(),
        evidence: None,
    }
    .into();
    // Also through an added context layer, as the pipeline surfaces it.
    let unverified = unverified.context("remote execution failed");
    assert!(ssh_timeout_with_unverified_cleanup(&unverified).is_some());
    // The fail-closed classifier still recognizes the typed error text.
    assert!(is_ssh_command_timeout_error(&unverified));

    let verified: anyhow::Error = SshCommandTimedOut {
        timeout: std::time::Duration::from_secs(1800),
        cleanup: RemoteTimeoutCleanup::Verified,
        detail: "remote process group SIGKILLed and verified dead".to_string(),
        evidence: None,
    }
    .into();
    assert!(ssh_timeout_with_unverified_cleanup(&verified).is_none());
    assert!(is_ssh_command_timeout_error(&verified));

    let unrelated = anyhow::anyhow!("some other failure");
    assert!(ssh_timeout_with_unverified_cleanup(&unrelated).is_none());
}

#[test]
fn a_build_stopped_at_its_limit_says_which_setting_raises_it() {
    use crate::transfer::{RemoteExecutionUnconfirmed, RemoteTimeoutCleanup, SshCommandTimedOut};

    let worker = WorkerId::new("worker-a");
    let config = rch_common::CompilationConfig {
        build_timeout_sec: 300,
        test_timeout_sec: 1800,
        bun_timeout_sec: 600,
        ..Default::default()
    };
    // The shape the pipeline returns once the command may have started.
    let stopped = anyhow::Error::from(SshCommandTimedOut {
        timeout: std::time::Duration::from_secs(1800),
        cleanup: RemoteTimeoutCleanup::Verified,
        detail: "remote process group SIGKILLed and verified dead".to_string(),
        evidence: None,
    })
    .context(RemoteExecutionUnconfirmed);
    for (kind, secs, setting, env) in [
        (
            CompilationKind::CargoTest,
            "1800 s",
            "`test_timeout_sec`",
            "RCH_TEST_TIMEOUT_SEC",
        ),
        (
            CompilationKind::CargoBuild,
            "300 s",
            "`build_timeout_sec`",
            "RCH_BUILD_TIMEOUT_SEC",
        ),
        (
            CompilationKind::Job,
            "300 s",
            "`build_timeout_sec`",
            "RCH_BUILD_TIMEOUT_SEC",
        ),
        (
            CompilationKind::BunTest,
            "600 s",
            "`bun_timeout_sec`",
            "RCH_BUN_TIMEOUT_SEC",
        ),
    ] {
        let summary = remote_failure_summary_with_limit(&worker, &stopped, &config, Some(kind));
        assert!(summary.contains("completion unconfirmed"), "{summary}");
        for text in [secs, setting, env, ".rch/config.toml"] {
            assert!(summary.contains(text), "{kind:?} lacks {text}: {summary}");
        }
    }

    // Any other lost completion has nothing to do with the limit.
    let lost = anyhow::anyhow!("SSH exit has no exact durable completion evidence")
        .context(RemoteExecutionUnconfirmed);
    assert_eq!(
        remote_failure_summary_with_limit(&worker, &lost, &config, Some(CompilationKind::Job)),
        remote_pipeline_failure_summary(&worker, &lost)
    );
}

#[test]
fn project_topology_local_reason_admits_projects_under_the_canonical_root_only() {
    let root = tempfile::tempdir().unwrap();
    let canonical = root.path().canonicalize().unwrap();
    let inside = canonical.join("repo");
    std::fs::create_dir_all(&inside).unwrap();
    let outside_parent = tempfile::tempdir().unwrap();
    let outside = outside_parent.path().canonicalize().unwrap().join("repo");
    std::fs::create_dir_all(&outside).unwrap();
    let policy = PathTopologyPolicy::new(canonical.clone(), canonical.clone());

    assert_eq!(project_topology_local_reason(&policy, &inside), None);

    let reason = project_topology_local_reason(&policy, &outside)
        .expect("a project outside the canonical root must run locally");
    assert!(reason.contains("outside canonical root"), "{reason}");
    assert!(reason.contains(&outside.display().to_string()), "{reason}");
    assert!(
        reason.contains("canonical_root"),
        "the reason names the fix: {reason}"
    );
}

/// bd-1nhd: the fast path may only answer what `process_hook` answers with a
/// plain allow, and must hand everything else to the full path.
#[tokio::test]
async fn fast_passthrough_answers_only_what_process_hook_plainly_allows() {
    let request = |tool: &str, command: &str| {
        serde_json::json!({
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"command": command},
        })
        .to_string()
    };
    for command in [
        "ls -la",
        "git status",
        "cd /tmp && ls",
        r#"br comments add x "cargo test -p rchd""#,
        "echo cargo build",
    ] {
        let input = request("Bash", command);
        assert!(super::fast_passthrough_allows(&input), "{command}");
        let output = process_hook(serde_json::from_str(&input).unwrap()).await;
        assert!(
            matches!(output, HookOutput::Allow(_)),
            "fast path allowed what process_hook would not: {command} -> {output:?}"
        );
    }
    assert!(super::fast_passthrough_allows(""));
    assert!(super::fast_passthrough_allows(&request(
        "Read",
        "cargo build"
    )));
    for command in [
        "cargo build --release",
        "cargo test -p rch",
        "cargo build | tee build.log",
        "cargo build > build.log 2>&1 &",
    ] {
        assert!(
            !super::fast_passthrough_allows(&request("Bash", command)),
            "{command} must reach the full path"
        );
    }
    for command in [
        "RCH_REQUIRE_REMOTE=1 cargo build --artifact-dir dist",
        "cd project && RCH_REQUIRE_REMOTE='yes' cargo build --out-dir=dist",
        "env RCH_REQUIRE_REMOTE=ON cargo build --artifact-dir dist && cargo test",
    ] {
        let input = request("Bash", command);
        assert!(!super::fast_passthrough_allows(&input), "{command}");
        let output = process_hook(serde_json::from_str(&input).unwrap()).await;
        assert!(
            matches!(output, HookOutput::Deny(_)),
            "{command}: {output:?}"
        );
    }
    for command in [
        "RCH_REQUIRE_REMOTE=0 cargo build --artifact-dir dist",
        "RCH_REQUIRE_REMOTE=1 rch exec -- cargo check",
        "echo RCH_REQUIRE_REMOTE=1 cargo build",
    ] {
        assert!(!hook_requires_remote_build(command), "{command}");
    }
    assert!(!super::fast_passthrough_allows("{not json"));
}

#[tokio::test]
async fn a_finished_restart_admission_wait_hands_the_lease_back_to_admission() {
    // After a drain the wrapper queues in the daemon without heartbeating, so
    // the lease must not stay labelled "restart_admission_wait" (2.1.20 css
    // rollout: 16 queued wrappers kept that phase).
    let retained = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("rchd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(async move {
        for closed in [true, false] {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            TokioBufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            assert!(request.starts_with("GET /restart-admission"), "{request}");
            writer
                .write_all(
                    format!("HTTP/1.1 200 OK\r\n\r\n{{\"admission_closed\":{closed}}}").as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let lease = queued_selection_test_lease(retained.join("lease.json"));
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        await_restart_admission(
            socket.to_str().unwrap(),
            false,
            &lease,
            &HookReporter::new(OutputVisibility::None),
        ),
    )
    .await
    .expect("one closed poll must finish")
    .expect("wait ownership must be durable");
    server.await.unwrap();
    assert_eq!(outcome, RestartAdmissionWait::Open);
    let snapshot = lease.snapshot();
    assert_eq!(snapshot.phase, "admission");
    assert!(
        snapshot.heartbeat_unix_ms > 0,
        "the hand-back is a heartbeat"
    );
}

#[tokio::test]
async fn a_refused_build_waits_while_the_restarting_daemon_has_no_socket() {
    // The old daemon refuses a waiting build and removes its socket; the new
    // one needs about 0.1 s to create its own. A build that looked in between
    // took the missing socket for "no restart" and ended with exit 1.
    let retained = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("rchd.sock");
    let lease = queued_selection_test_lease(retained.join("lease.json"));
    let waiting_lease = lease.clone();
    let waiting_socket = socket.to_str().unwrap().to_owned();
    let waiting = tokio::spawn(async move {
        await_restart_admission(
            &waiting_socket,
            true,
            &waiting_lease,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
    });
    // The first probe, right after this phase is published, finds nothing.
    tokio::time::timeout(Duration::from_secs(10), async {
        while lease.snapshot().phase != "restart_admission_wait" {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the wait must be published");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished(), "a missing socket is the restart");

    let listener = UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut request = String::new();
        TokioBufReader::new(reader)
            .read_line(&mut request)
            .await
            .unwrap();
        assert!(request.starts_with("GET /restart-admission"), "{request}");
        writer
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"admission_closed\":false}")
            .await
            .unwrap();
    });
    let outcome = tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .expect("the new daemon answers the next probe")
        .unwrap()
        .expect("wait ownership must be durable");
    server.await.unwrap();
    assert_eq!(outcome, RestartAdmissionWait::Open);
    assert_eq!(lease.snapshot().phase, "admission");
}

#[tokio::test]
async fn restart_admission_wait_publication_failure_prevents_the_first_probe() {
    let retained = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("rchd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let lease_dir = retained.join("leases");
    std::fs::create_dir(&lease_dir).unwrap();
    let lease = queued_selection_test_lease(lease_dir.join("lease.json"));
    let before = lease.snapshot();
    // Preserve the real journal, but make its publication pathname unusable.
    // This fails even when tests run as root; it does not rely on permissions.
    let preserved = retained.join("preserved-leases");
    std::fs::rename(&lease_dir, &preserved).unwrap();
    std::fs::write(&lease_dir, b"not a directory").unwrap();
    assert!(
        await_restart_admission(
            socket.to_str().unwrap(),
            false,
            &lease,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
        .is_err()
    );
    assert_eq!(lease.snapshot(), before);
    let durable: DurableJobLease =
        serde_json::from_slice(&std::fs::read(preserved.join("lease.json")).unwrap()).unwrap();
    assert_eq!(durable, before);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn restart_admission_open_probe_cannot_bypass_a_failed_durable_phase_handoff() {
    let retained = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("rchd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let lease_dir = retained.join("leases");
    std::fs::create_dir(&lease_dir).unwrap();
    let lease = queued_selection_test_lease(lease_dir.join("lease.json"));
    let preserved = retained.join("preserved-leases");
    let server_preserved = preserved.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut request = String::new();
        TokioBufReader::new(reader)
            .read_line(&mut request)
            .await
            .unwrap();
        assert!(request.starts_with("GET /restart-admission"));
        std::fs::rename(&lease_dir, &server_preserved).unwrap();
        std::fs::write(&lease_dir, b"not a directory").unwrap();
        writer
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"admission_closed\":false}")
            .await
            .unwrap();
    });
    let result = await_restart_admission(
        socket.to_str().unwrap(),
        false,
        &lease,
        &HookReporter::new(OutputVisibility::None),
    )
    .await;
    server.await.unwrap();
    assert!(
        result.is_err(),
        "IPC readiness cannot replace durable phase publication"
    );
    let durable: DurableJobLease =
        serde_json::from_slice(&std::fs::read(preserved.join("lease.json")).unwrap()).unwrap();
    assert_eq!(durable.phase, "restart_admission_wait");
    assert_eq!(lease.snapshot(), durable);
    assert!(durable.identity.remote_build_id.is_none() && durable.worker_id.is_none());
}

#[tokio::test]
async fn an_interrupted_restart_admission_probe_keeps_only_preadmission_wait_ownership() {
    let retained = tempfile::tempdir().unwrap().keep();
    let sockets = rch_common::testing::short_socket_dir();
    let socket = sockets.path().join("rchd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let lease = queued_selection_test_lease(retained.join("lease.json"));
    let waiting_lease = lease.clone();
    let waiting = tokio::spawn(async move {
        await_restart_admission(
            socket.to_str().unwrap(),
            false,
            &waiting_lease,
            &HookReporter::new(OutputVisibility::None),
        )
        .await
    });
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("hook must issue its first admission probe")
        .unwrap();
    let mut request = String::new();
    let mut reader = TokioBufReader::new(stream);
    reader.read_line(&mut request).await.unwrap();
    assert!(request.starts_with("GET /restart-admission"));
    let observed = read_retry_lease(&lease);
    assert_eq!(observed.phase, "restart_admission_wait");
    assert!(observed.identity.remote_build_id.is_none());
    assert!(observed.worker_id.is_none() && observed.recovery.is_none());
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    assert_eq!(read_retry_lease(&lease), observed);
    assert!(
        !observed.terminal_acknowledged,
        "interruption is not completion evidence"
    );
}

#[test]
fn restart_wait_cannot_conceal_active_or_uncertain_source_ownership() {
    let retained = tempfile::tempdir().unwrap().keep();
    for scenario in ["admitted", "source", "pending", "unconfirmed", "terminal"] {
        let lease = queued_selection_test_lease(retained.join(format!("{scenario}.json")));
        match scenario {
            "admitted" => lease.admit(42, &WorkerId::new("builder")).unwrap(),
            "source" => lease
                .set_recovery(serde_json::json!({"source_released": false}))
                .unwrap(),
            "pending" => lease.heartbeat("selection_pending").unwrap(),
            "unconfirmed" => lease.heartbeat("selection_unconfirmed").unwrap(),
            "terminal" => lease.confirm_failed_before_admission().unwrap(),
            _ => unreachable!(),
        }
        let before = read_retry_lease(&lease);
        assert!(lease.begin_restart_admission_wait().is_err(), "{scenario}");
        assert_eq!(read_retry_lease(&lease), before, "{scenario}");
    }
}

#[test]
fn refused_restart_preadmission_wait_retires_the_lease_without_a_remote_exit() {
    let retained = tempfile::tempdir().unwrap().keep();
    let lease = queued_selection_test_lease(retained.join("lease.json"));
    lease.begin_restart_admission_wait().unwrap();
    lease.confirm_failed_before_admission().unwrap();
    let terminal = read_retry_lease(&lease);
    assert_eq!(
        terminal.state,
        rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission
    );
    assert!(terminal.terminal_acknowledged);
    assert!(terminal.exit_code.is_none());
    assert!(terminal.identity.remote_build_id.is_none());
    assert!(lease.begin_restart_admission_wait().is_err());
}

#[test]
fn only_the_daemon_restart_barrier_refusal_triggers_an_admission_wait() {
    // bd-5pmwm: a refusal issued while a restart holds admission closed is
    // re-queried after the barrier reopens; every other refusal keeps its
    // normal handling.
    let refusal = |reason: &str| SelectionResponse {
        worker: None,
        reason: SelectionReason::SelectionError(reason.into()),
        build_id: None,
        diagnostics: None,
    };
    assert!(is_restart_barrier_refusal(&refusal(
        "restart_admission_barrier_active"
    )));
    assert!(!is_restart_barrier_refusal(&refusal(
        "job_cancelled_before_start"
    )));
    assert!(!is_restart_barrier_refusal(&SelectionResponse {
        worker: None,
        reason: SelectionReason::AllWorkersBusy,
        build_id: None,
        diagnostics: None,
    }));
}
