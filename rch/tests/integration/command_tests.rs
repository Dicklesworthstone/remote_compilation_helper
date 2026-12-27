use std::process::Command;

use super::common::{assert_contains, init_test_logging};
use rch_common::testing::normalize_toon_integral_floats;

#[cfg(unix)]
#[test]
fn unsupported_artifact_verification_is_rejected_before_execution_and_can_be_disabled() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let config = home.path().join("config.toml");
    let key = "transfer.verify_artifacts";
    let path = std::env::join_paths([
        home.path(),
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/bin"),
    ])
    .unwrap();
    rch_common::testing::write_program(
        &home.path().join("ssh"),
        "#!/bin/sh\n: > \"$HOME/ssh-ran\"\nexit 99\n",
        0o700,
    );
    std::fs::write(
        home.path().join("workers.toml"),
        "[[workers]]\nid='w'\nhost='fixture.invalid'\nuser='fixture'\nidentity_file='missing'\n",
    )
    .unwrap();
    let run = |args: &[&str], success: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", &path)
            .env("RCH_CONFIG_DIR", home.path())
            .env("RCH_SOCKET_PATH", home.path().join("absent.sock"))
            .current_dir(home.path())
            .args(["--no-self-healing", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
        output
    };
    let json = |output: std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
    };
    let original = "[transfer]\nverify_artifacts = true\nverify_max_size_bytes = 12\n";
    std::fs::write(&config, original).unwrap();
    let validation = json(run(&["config", "validate"], false));
    assert_eq!(validation["data"]["valid"], false);
    assert!(validation["data"]["errors"].to_string().contains(key));
    let expected = json(run(&["config", "show"], false));
    assert_eq!(expected["error"]["code"], "RCH-E004");
    for (command, args) in [
        ("cache warm", &["cache", "warm"][..]),
        ("cache status", &["cache", "status"]),
        ("gc", &["gc", "--dry-run"]),
        (
            "workers stale-mirror-state",
            &["workers", "stale-mirror-state", "--all"],
        ),
        ("workers toolchains", &["workers", "toolchains", "--all"]),
        ("fleet status", &["fleet", "status"]),
        ("fleet verify", &["fleet", "verify"]),
    ] {
        let doc = json(run(args, false));
        assert!(valid_envelope(&doc, command), "{doc}");
        assert_eq!(doc["error"], expected["error"], "{command}");
    }
    assert!(!home.path().join("ssh-ran").exists());
    let refused = json(run(&["exec", "--job", "--", "touch", "ran"], false));
    assert_eq!(refused["outcome"], "refused");
    assert!(refused["fallback_reason"].to_string().contains(key));
    assert!(!home.path().join("ran").exists());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), original);

    run(&["config", "set", key, "false"], true);
    let disabled = std::fs::read(&config).unwrap();
    run(&["config", "set", key, "true"], false);
    assert_eq!(std::fs::read(&config).unwrap(), disabled);
    let effective = json(run(&["config", "show"], true));
    assert_eq!(effective["data"]["transfer"]["verify_artifacts"], false);
    assert_eq!(effective["data"]["transfer"]["verify_max_size_bytes"], 12);
    assert_eq!(
        json(run(&["config", "get", key], true))["data"]["value"],
        "false"
    );
    run(&["config", "reset", key], true);
}

#[cfg(unix)]
#[test]
fn retrieval_config_round_trips_through_the_cli_without_changing_other_settings() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let root = home.path().canonicalize().unwrap();
    let path = root.join("config.toml");
    let original = "# operator settings\n[transfer]\ncompression_level = 7 # keep\n";
    std::fs::write(&path, original).unwrap();
    let run_with_env = |args: &[&str], success: bool, overrides: &[(&str, &str)]| {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", &root)
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_CONFIG_DIR", &root)
            .env("RCH_SOCKET_PATH", root.join("absent.sock"))
            .envs(overrides.iter().copied())
            .current_dir(&root)
            .args(["--no-self-healing", "--json", "config"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
        let response: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: {e}: {output:?}"));
        assert_eq!(response["success"], success, "{args:?}: {response}");
        response["data"].clone()
    };
    let run = |args: &[&str], success: bool| run_with_env(args, success, &[]);

    let stage = root.join("fast disk/保留");
    let settings = [
        (
            "transfer.retrieval_staging_dir",
            stage.to_str().unwrap(),
            "(none)",
        ),
        ("transfer.retrieval_min_free_bytes", "67108864", "0"),
        ("transfer.max_transfer_time_ms", "900000", "(none)"),
        ("transfer.ssh_control_persist_secs", "60", "(none)"),
        ("transfer.ssh_server_alive_interval_secs", "0", "(none)"),
        (
            "transfer.upload_staging_dir",
            stage.to_str().unwrap(),
            "(none)",
        ),
        ("transfer.upload_min_free_bytes", "4096", "0"),
    ];
    for (key, value, _) in settings {
        run(&["set", key, value], true);
    }
    let show = run(&["show", "--sources"], true);
    let diff = run(&["diff"], true);
    assert_eq!(show["transfer"]["retrieval_staging_dir"], settings[0].1);
    assert_eq!(show["transfer"]["retrieval_min_free_bytes"], 67_108_864);
    assert_eq!(show["transfer"]["max_transfer_time_ms"], 900_000);
    assert_eq!(show["transfer"]["ssh_control_persist_secs"], 60);
    assert_eq!(show["transfer"]["ssh_server_alive_interval_secs"], 0);
    assert_eq!(show["transfer"]["upload_staging_dir"], settings[0].1);
    assert_eq!(show["transfer"]["upload_min_free_bytes"], 4096);
    assert_eq!(show["transfer"]["compression_level"], 7);
    for (key, value, default) in settings {
        let get = run(&["get", "--sources", key], true);
        assert_eq!(get["value"], value);
        assert_eq!(get["source"], format!("user:{}", path.display()));
        assert!(show["value_sources"].as_array().unwrap().contains(&get));
        let change = diff["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap();
        assert_eq!(change["current"], value);
        assert_eq!(change["default"], default);
    }

    for (key, env, value) in [
        (
            "transfer.ssh_control_persist_secs",
            "RCH_SSH_CONTROL_PERSIST_SECS",
            "0",
        ),
        (
            "transfer.ssh_server_alive_interval_secs",
            "RCH_SSH_SERVER_ALIVE_INTERVAL_SECS",
            "30",
        ),
    ] {
        let get = run_with_env(&["get", "--sources", key], true, &[(env, value)]);
        assert_eq!(get["value"], value);
        assert_eq!(get["source"], format!("env:{env}"));
    }
    let saved = std::fs::read(&path).unwrap();
    for (key, invalid) in [
        (settings[0].0, "relative"),
        (settings[0].0, "/bad\npath"),
        (settings[1].0, "9223372036854775808"),
        (settings[2].0, "900s"),
        ("transfer.ssh_control_persist_secs", "forever"),
        ("transfer.ssh_server_alive_interval_secs", "1.5"),
        ("transfer.upload_staging_dir", "relative"),
        ("transfer.upload_min_free_bytes", "4 GB"),
    ] {
        run(&["set", key, invalid], false);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }
    run(&["set", settings[2].0, "0"], true);
    assert_eq!(run(&["get", settings[2].0], true)["value"], "0");
    for (key, _, default) in settings {
        assert_eq!(run(&["reset", key], true)["value"], default);
        let get = run(&["get", "--sources", key], true);
        assert_eq!(get["value"], default);
        assert_eq!(get["source"], "default");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let reset_diff = run(&["diff"], true);
    for entry in reset_diff["entries"].as_array().unwrap() {
        assert!(settings.iter().all(|(key, _, _)| entry["key"] != *key));
    }

    // An explicit project reserve of zero overrides the user setting.
    run(&["set", settings[1].0, "1234"], true);
    std::fs::create_dir_all(root.join(".rch")).unwrap();
    std::fs::write(
        root.join(".rch/config.toml"),
        "[transfer]\nretrieval_min_free_bytes = 0\n",
    )
    .unwrap();
    let project = run(&["get", "--sources", settings[1].0], true);
    assert_eq!(project["value"], "0");
    assert!(project["source"].as_str().unwrap().starts_with("project:"));
    assert!(!stage.exists());
}

#[cfg(unix)]
#[test]
fn cache_clean_requires_valid_configuration_before_scanning_any_base() -> anyhow::Result<()> {
    use anyhow::Context;

    let temp = tempfile::Builder::new()
        .prefix("rch-clean-")
        .disable_cleanup(true)
        .tempdir()?;
    let home = temp.path().canonicalize()?;
    let project = home.file_name().context("missing test project name")?;
    let configured = home.join("configured");
    let extra = home.join("extra");
    let config = home.join("config.toml");
    let tree = |base: &std::path::Path| base.join(project).join("tree");
    for base in [&configured, &extra] {
        std::fs::create_dir_all(tree(base))?;
        std::fs::write(tree(base).join("sentinel"), b"retained")?;
    }
    let run = |contents: &str, success: bool| -> anyhow::Result<serde_json::Value> {
        std::fs::write(&config, contents)?;
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_CONFIG_DIR", &home)
            .env("RCH_DISABLE_CONFIG_CACHE", "1")
            .current_dir(&home)
            .args(["--no-self-healing", "--json", "cache", "clean", "--project"])
            .arg(project)
            .arg("--base")
            .arg(&extra)
            .output()?;
        assert_eq!(output.status.success(), success, "{output:?}");
        let doc = serde_json::from_slice(&output.stdout)?;
        assert!(valid_envelope(&doc, "cache clean"), "{doc}");
        assert_eq!(doc["success"], success);
        assert_eq!(std::fs::read_to_string(&config)?, contents);
        Ok(doc)
    };
    let valid = format!("[transfer]\nremote_base = {configured:?}\n");
    let plan = run(&valid, true)?;
    assert_eq!(plan["data"]["total_bytes"], 16);
    let entries = plan["data"]["entries"]
        .as_array()
        .context("missing GC plan")?;
    assert_eq!(entries.len(), 2);
    for base in [&configured, &extra] {
        let path = serde_json::to_value(tree(base))?;
        assert!(entries.iter().any(|e| e["path"] == path), "{plan}");
    }
    let rejected = run(&format!("{valid}verify_artifacts = true\n"), false)?;
    assert_eq!(rejected["error"]["code"], "RCH-E004");
    assert!(
        rejected["error"]["message"]
            .as_str()
            .context("missing validation error")?
            .contains("transfer.verify_artifacts")
    );
    let malformed = run("[transfer\n", false)?;
    assert_eq!(malformed["error"]["code"], "RCH-E003");
    for base in [&configured, &extra] {
        assert_eq!(std::fs::read(tree(base).join("sentinel"))?, b"retained");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn admit_local_policy_and_strict_refusals_do_not_contact_the_dispatcher() {
    use std::os::unix::net::UnixListener;

    let home = tempfile::Builder::new()
        .prefix("rch-admit-")
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let socket = home.path().join("daemon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let run = |args: &[&str], enabled: bool, require: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_ENABLED", if enabled { "1" } else { "0" })
            .env("RCH_REQUIRE_REMOTE", if require { "1" } else { "0" })
            .env("RCH_FORCE_REMOTE", "1")
            .current_dir(home.path())
            .args(["--no-self-healing", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["success"], true, "{doc}");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        doc["data"].clone()
    };
    for (args, enabled, inherited, expected) in [
        ("admit -- cargo check", false, true, "local"),
        ("admit -- printf ok", true, false, "local"),
        ("admit -- printf ok", true, true, "defer"),
        (
            "admit --require-tool clang -- printf ok",
            true,
            false,
            "defer",
        ),
        (
            "admit --require-remote -- cargo check",
            false,
            false,
            "defer",
        ),
        (
            "admit --worker pinned -- cargo check",
            false,
            false,
            "defer",
        ),
        ("admit --job -- printf ok", false, true, "local"),
        (
            "admit --job --require-tool cpp -- echo",
            false,
            true,
            "defer",
        ),
    ] {
        let data = run(
            &args.split_whitespace().collect::<Vec<_>>(),
            enabled,
            inherited,
        );
        assert_eq!(data["recommendation"], expected, "{data}");
        assert_eq!(data["proof_policy"], expected == "defer", "{data}");
        assert_eq!(data["observation"], "not_needed");
        assert!(data.get("selection").is_none());
    }
    let diagnosis = run(&["diagnose", "--dry-run", "--", "printf", "ok"], true, true);
    assert_eq!(diagnosis["decision"]["would_intercept"], false);
    let reason = diagnosis["dry_run"]["reason"].as_str().unwrap();
    assert!(reason.contains("RCH-E301"), "{diagnosis}");
    assert_eq!(diagnosis["dry_run"]["pipeline_steps"][0]["skipped"], true);
}

/// bd-epclq: `rch exec` ends through `process::exit`, which drops nothing. Its
/// private copy of the selected files exists while it asks for a worker (this
/// daemon only looks and hangs up) and must be gone once it has exited.
#[cfg(unix)]
#[test]
fn clean_overlay_exec_leaves_no_private_copy_behind() {
    use std::os::unix::net::UnixListener;

    let root = tempfile::Builder::new()
        .prefix("rch-copy-")
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let base = root.path().canonicalize().unwrap();
    for path in ["home", "tmp", "config", "projects/app/src"] {
        std::fs::create_dir_all(base.join(path)).unwrap();
    }
    let project = base.join("projects/app");
    std::os::unix::fs::symlink(base.join("projects"), base.join("alias")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"copyprobe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "pub fn base() {}\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=RCH Test",
            "-c",
            "user.email=rch-test@example.invalid",
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "base",
        ],
    ] {
        let git = Command::new("git")
            .args(args)
            .current_dir(&project)
            .status();
        assert!(git.unwrap().success(), "git {args:?}");
    }
    std::fs::write(project.join("src/lib.rs"), "pub fn selected() {}\n").unwrap();
    let socket = base.join("d.sock");
    std::fs::write(
        base.join("config/config.toml"),
        format!(
            "[general]\nsocket_path = {socket:?}\n[self_healing]\nhook_starts_daemon = false\n\
             [path_topology]\ncanonical_root = {:?}\nalias_root = {:?}\n",
            base.join("projects"),
            base.join("alias"),
        ),
    )
    .unwrap();
    std::fs::write(base.join("config/workers.toml"), "workers = []\n").unwrap();

    let copies = |temporary: &std::path::Path| {
        std::fs::read_dir(temporary)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("rch-clean-overlay-files-")
            })
            .collect::<Vec<_>>()
    };
    let temporary = base.join("tmp");
    let listener = UnixListener::bind(&socket).unwrap();
    let (report, seen) = std::sync::mpsc::channel();
    let watched = temporary.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let text = copies(&watched)
                .iter()
                .map(|copy| std::fs::read_to_string(copy.join("source/src/lib.rs")).unwrap())
                .collect::<Vec<_>>();
            drop(stream);
            if report.send(text).is_err() {
                return;
            }
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env_clear()
        .env("HOME", base.join("home"))
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &temporary)
        .env("RCH_CONFIG_DIR", base.join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .current_dir(&project)
        .args(["--no-self-healing", "exec", "--base", "HEAD"])
        .args(["--clean-overlay", "--overlay-path", "src/lib.rs"])
        .args(["--", "cargo", "check"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let requests = seen.try_iter().collect::<Vec<_>>();
    assert!(
        requests
            .iter()
            .any(|copies| copies[..] == ["pub fn selected() {}\n"]),
        "no private copy while asking for a worker: {requests:?} {output:?}"
    );
    assert_eq!(copies(&temporary), Vec::<std::path::PathBuf>::new());
}

/// bd-bc6l0: a commit without a toolchain file is built with the caller's own
/// Rustup choice. The `rust-toolchain.toml` in the checkout is not committed, so
/// it must not decide. Without any choice nobody is asked for a worker.
#[cfg(unix)]
#[test]
fn clean_overlay_of_a_commit_without_a_toolchain_file_asks_for_the_callers_toolchain() {
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    let root = tempfile::Builder::new()
        .prefix("rch-nofile-")
        .tempdir_in("/tmp")
        .unwrap();
    let base = root.path().canonicalize().unwrap();
    for path in ["home", "tmp", "bin", "config", "state", "projects/app/src"] {
        std::fs::create_dir_all(base.join(path)).unwrap();
    }
    let projects = base.join("projects");
    let project = projects.join("app");
    std::os::unix::fs::symlink(&projects, base.join("alias")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"nofile\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "").unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=RCH Test",
            "-c",
            "user.email=rch-test@example.invalid",
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "base",
        ],
    ] {
        let git = Command::new("git")
            .args(args)
            .current_dir(&project)
            .status();
        assert!(git.unwrap().success(), "git {args:?}");
    }

    // Rustup's answer depends on the folder it is asked in.
    rch_common::testing::write_program(
        &base.join("bin/rustup"),
        "#!/bin/sh\n[ \"$*\" = show ] || exit 1\nprintf 'active toolchain\\n----------------\\n'\ncat active\n",
        0o700,
    );
    let uncommitted = project.join("rust-toolchain.toml");
    std::fs::write(&uncommitted, "[toolchain]\nchannel = \"beta\"\n").unwrap();
    std::fs::write(
        project.join("active"),
        format!(
            "name: beta-x86_64-unknown-linux-gnu\nactive because: overridden by '{}'\n",
            uncommitted.display()
        ),
    )
    .unwrap();

    let socket = base.join("d.sock");
    std::fs::write(
        base.join("config/config.toml"),
        format!(
            "[general]\nsocket_path = {socket:?}\n[self_healing]\nhook_starts_daemon = false\n\
             [path_topology]\ncanonical_root = {projects:?}\nalias_root = {:?}\n",
            base.join("alias"),
        ),
    )
    .unwrap();
    std::fs::write(base.join("config/workers.toml"), "workers = []\n").unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let (report, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut line = String::new();
            let read = std::io::BufReader::new(stream.unwrap()).read_line(&mut line);
            if read.is_err() || report.send(line).is_err() {
                return;
            }
        }
    });

    let run = |active: &str| {
        std::fs::write(projects.join("active"), active).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", base.join("home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", base.join("bin").display()),
            )
            .env("TMPDIR", base.join("tmp"))
            .env("RCH_CONFIG_DIR", base.join("config"))
            .env("RCH_STATE_HOME", base.join("state"))
            .env("RCH_REQUIRE_REMOTE", "1")
            .current_dir(&project)
            .args(["--no-self-healing", "--json", "exec", "--base", "HEAD"])
            .args(["--clean-overlay", "--no-overlay", "--", "cargo", "check"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let selections = requests
            .try_iter()
            .filter(|request| request.starts_with("GET /select-worker?"))
            .collect::<Vec<_>>();
        (output, selections)
    };

    let (output, selections) =
        run("name: 1.85.0-x86_64-unknown-linux-gnu\nactive because: it's the default toolchain\n");
    assert!(!selections.is_empty(), "no selection: {output:?}");
    for request in selections {
        let sent = request
            .split(['?', '&', ' '])
            .find_map(|field| field.strip_prefix("toolchain="))
            .unwrap_or_else(|| panic!("no toolchain in {request}"));
        let toolchain: rch_common::ToolchainInfo =
            serde_json::from_str(&urlencoding::decode(sent).unwrap()).unwrap();
        assert_eq!(toolchain.rustup_toolchain(), "1.85.0", "{request}");
        // bd-fg9nb: a clean overlay always refuses a warm disk budget, so its
        // request must not invite one.
        assert!(!request.contains("&disk_observation_version="), "{request}");
    }

    let (output, selections) = run("no active toolchain\n");
    assert_eq!(selections, Vec::<String>::new(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_contains(&stderr, "client_toolchain_unresolved");
    assert_contains(&stderr, "the selected commit has no rust-toolchain file");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let receipt: serde_json::Value = serde_json::from_str(
        stdout
            .lines()
            .rfind(|line| !line.is_empty())
            .unwrap_or_else(|| panic!("no receipt: {output:?}")),
    )
    .unwrap();
    assert_eq!(receipt["outcome"], "refused", "{receipt}");
    assert_eq!(receipt["refusal"]["command_started"], false, "{receipt}");
}

/// Exercise the real CLI and Unix-socket requests against a refusing protocol
/// fixture. No worker is admitted and the compiler sentinel never builds.
#[cfg(unix)]
#[test]
fn execution_diagnose_and_admit_use_the_same_command_toolchain_and_job_estimate() {
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    struct Server {
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.thread.take().unwrap().join().unwrap();
        }
    }

    // Keep the socket short even under a managed worker's long TMPDIR.
    let root = tempfile::Builder::new()
        .prefix("rch-pin-")
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let base = root.path().canonicalize().unwrap();
    for path in ["home", "bin", "config", "state", "projects/app/src"] {
        std::fs::create_dir_all(base.join(path)).unwrap();
    }
    let project = base.join("projects/app");
    symlink(base.join("projects"), base.join("alias")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"pinprobe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "").unwrap();
    std::fs::write(
        project.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.85.0\"\n",
    )
    .unwrap();
    let socket = base.join("d.sock");
    std::fs::write(
        base.join("config/config.toml"),
        format!(
            "[general]\nsocket_path = {:?}\nforce_remote = true\n\
             [self_healing]\nhook_starts_daemon = false\n\
             [compilation]\nallow_local_fallback = false\nlocal_slots = 0\nbuild_slots = 7\ncheck_slots = 2\n\
             [path_topology]\ncanonical_root = {:?}\nalias_root = {:?}\n",
            socket.to_str().unwrap(),
            base.join("projects").to_str().unwrap(),
            base.join("alias").to_str().unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(base.join("config/workers.toml"), "workers = []\n").unwrap();
    for (name, script) in [
        (
            "cargo",
            "#!/bin/sh\ncase \"${1-}\" in --version|-V) echo 'cargo 1.85.0'; exit 0;; metadata) exit 101;; esac\nprintf 'unexpected build\\n' > \"$HOME/build-ran\"\nexit 99\n",
        ),
        (
            "rustup",
            "#!/bin/sh\nif [ \"$*\" = show ]; then printf 'active toolchain\\n----------------\\nname: 1.85.0-x86_64-unknown-linux-gnu\\nactive because: overridden by rust-toolchain.toml\\n'; exit 0; fi\nexit 1\n",
        ),
        (
            "rustc",
            "#!/bin/sh\nprintf 'rustc 1.85.0 (fixture 2025-02-20)\\n'\n",
        ),
    ] {
        let path = base.join("bin").join(name);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let requests = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let observed = Arc::clone(&requests);
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _server = Server {
        stop,
        thread: Some(thread::spawn(move || {
            while !server_stop.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept fixture connection: {error}"),
                };
                // BSD accept() hands back the listener's O_NONBLOCK; Linux does
                // not. The reads below rely on blocking with a timeout.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.is_empty() {
                    continue;
                }
                let route = line.trim_end();
                if let Some((path, query)) = route.split_once('?') {
                    let parameters: BTreeMap<_, _> = query
                        .split('&')
                        .map(|pair| {
                            let (key, value) = pair.split_once('=').unwrap();
                            (key, urlencoding::decode(value).unwrap().into_owned())
                        })
                        .collect();
                    let request = if path == "GET /admission-preview" {
                        serde_json::from_str::<Value>(&parameters["request"]).unwrap()
                    } else if path == "GET /select-worker" {
                        json!({
                            "toolchain": parameters.get("toolchain").map(|value| serde_json::from_str::<Value>(value).unwrap()),
                            "estimated_cores": parameters.get("cores").map(|value| value.parse::<u32>().unwrap()),
                            "job_mode": parameters.get("job_mode").is_some_and(|value| value == "1"),
                            "default_job_cores": parameters.get("cores_default").is_some_and(|value| value == "1"),
                        })
                    } else {
                        Value::Null
                    };
                    if !request.is_null() {
                        observed.lock().unwrap().push((path.into(), request));
                    }
                }
                let (status, body) = if route == "GET /health" {
                    (
                        "200 OK",
                        "{\"status\":\"healthy\",\"version\":\"fixture\",\"uptime_seconds\":1}",
                    )
                } else {
                    (
                        "503 Unavailable",
                        "{\"error\":\"fixture refuses every admission\"}",
                    )
                };
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        })),
    };

    // The toolchain that every request names, or the word that all of them
    // refuse without a request (bd-tmo7w).
    type Expected = Result<&'static str, &'static str>;
    let cases: &[(&[&str], Expected, Option<u32>)] = &[
        (&["cargo", "+1.80.0", "check"], Ok("1.80.0"), None),
        (
            &[
                "env",
                "RUSTUP_TOOLCHAIN=beta",
                "cargo",
                "+nightly-2026-08-25",
                "clippy",
            ],
            Ok("nightly-2026-08-25"),
            None,
        ),
        (
            &[
                "env",
                "LABEL=two words",
                "RUSTUP_TOOLCHAIN=1.81.0",
                "cargo",
                "check",
            ],
            Ok("1.81.0"),
            None,
        ),
        (&["cargo", "check"], Ok("1.85.0"), None),
        (&["cargo", "check", "-j", "3"], Ok("1.85.0"), Some(3)),
        (
            &["env", "CARGO_BUILD_JOBS=2", "cargo", "check"],
            Ok("1.85.0"),
            Some(2),
        ),
        (&["timeout", "300", "cargo", "check"], Ok("1.85.0"), None),
        (&["sudo", "cargo", "check"], Err("sudo"), None),
    ];
    for (case, (arguments, expected, explicit_jobs)) in cases.iter().enumerate() {
        for (mode, subcommand) in [
            &["exec"][..],
            &["diagnose"],
            &["admit"],
            &["exec", "--job"],
            &["admit", "--job"],
        ]
        .into_iter()
        .enumerate()
        {
            requests.lock().unwrap().clear();
            let stdout = base.join(format!("{case}-{mode}.stdout"));
            let stderr = base.join(format!("{case}-{mode}.stderr"));
            let mut child = Command::new(env!("CARGO_BIN_EXE_rch"))
                .env_clear()
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", base.join("bin").display()),
                )
                .env("HOME", base.join("home"))
                .env("RCH_CONFIG_DIR", base.join("config"))
                .env("RCH_STATE_HOME", base.join("state"))
                .env("XDG_STATE_HOME", base.join("state"))
                .env("XDG_CACHE_HOME", base.join("state"))
                .env("RCH_SOCKET_PATH", &socket)
                .env("RCH_REQUIRE_REMOTE", "1")
                .env("RCH_NO_UPDATE_CHECK", "1")
                .env("RCH_NO_SELF_HEALING", "1")
                .current_dir(&project)
                .args(["--no-self-healing", "--json", "--format=json"])
                .args(subcommand)
                .arg("--")
                .args(*arguments)
                .stdout(std::fs::File::create_new(&stdout).unwrap())
                .stderr(std::fs::File::create_new(&stderr).unwrap())
                .spawn()
                .unwrap();
            let until = Instant::now() + Duration::from_secs(20);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if Instant::now() >= until {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("CLI request timed out: {subcommand:?} {arguments:?}");
                }
                thread::sleep(Duration::from_millis(5));
            }
            let observed = requests.lock().unwrap();
            let stdout = std::fs::read_to_string(&stdout).unwrap();
            let stderr = std::fs::read_to_string(&stderr).unwrap();
            let context = format!("{subcommand:?} {arguments:?}: stdout={stdout} stderr={stderr}");
            assert_eq!(observed.is_empty(), expected.is_err(), "{context}");
            if let Err(word) = expected {
                let refusal = format!("because of `{word}`;");
                assert!(
                    stdout.contains(&refusal) || stderr.contains(&refusal),
                    "{context}"
                );
                if subcommand[0] == "admit" {
                    let answer: Value = serde_json::from_str(&stdout).unwrap();
                    assert_eq!(answer["data"]["recommendation"], "defer", "{context}");
                }
            }
            for (route, request) in observed.iter() {
                assert_eq!(
                    route,
                    if subcommand[0] == "admit" {
                        "GET /admission-preview"
                    } else {
                        "GET /select-worker"
                    },
                );
                let toolchain: rch_common::ToolchainInfo =
                    serde_json::from_value(request["toolchain"].clone()).unwrap();
                assert_eq!(
                    Ok(toolchain.rustup_toolchain().as_str()),
                    *expected,
                    "{context}"
                );
                let job = subcommand.contains(&"--job");
                assert_eq!(request["job_mode"].as_bool().unwrap_or(false), job);
                assert_eq!(
                    request["default_job_cores"].as_bool().unwrap_or(false),
                    job && explicit_jobs.is_none(),
                    "default estimate provenance for {subcommand:?} {arguments:?}",
                );
                assert_eq!(
                    request["estimated_cores"].as_u64(),
                    Some(u64::from(explicit_jobs.unwrap_or(if job { 7 } else { 2 }))),
                    "core estimate for {subcommand:?} {arguments:?}",
                );
                if subcommand[0] == "admit" {
                    assert_eq!(
                        request["protocol_version"].as_u64(),
                        Some(rch_common::admission_preview::PROTOCOL_VERSION),
                    );
                }
            }
            assert!(
                !base.join("home/build-ran").exists(),
                "local compiler executed"
            );
        }
    }
}

/// Actual CLI exits and IPC, with explicitly local SSH transport fixtures.
/// Each worker has real, separate paths and executes the compiled namespace
/// registry, path validator and admission retry script. This is not a live SSH
/// fleet or controller-lifecycle qualification (source_namespace_control owns
/// that suite). The compatible worker deliberately stops at source admission;
/// no synthetic compiler success is asserted.
#[cfg(target_os = "linux")]
mod source_topology_cli {
    use rch_common::{SourceTopology, SourceTopologyMismatch};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Layout {
        Conflict,
        Busy,
        Alternate,
        AlternateBusy,
    }

    #[derive(Clone, Default)]
    struct PeerState {
        requests: Vec<String>,
        selections: Vec<String>,
        releases: Vec<Value>,
        cached: Option<SourceTopologyMismatch>,
        builds: BTreeMap<u64, (String, String)>,
    }

    struct Fixture {
        root: tempfile::TempDir,
        project: PathBuf,
        topology: SourceTopology,
        state: Arc<Mutex<PeerState>>,
        stop: Arc<AtomicBool>,
        server: Option<JoinHandle<()>>,
    }

    impl Fixture {
        fn new(layout: Layout) -> Self {
            // Offloaded tests set TMPDIR inside the synced Git checkout. This
            // fixture executes the real live-checkout guard, so its worker
            // paths must live outside that checkout rather than inherit it.
            // An OS temp directory may itself be Git-marked on a shared host.
            let temporary_parent = ["/tmp", "/var/tmp"]
                .into_iter()
                .filter_map(|path| std::fs::canonicalize(path).ok())
                .find(|parent| {
                    parent.ancestors().all(|ancestor| {
                        matches!(
                            std::fs::symlink_metadata(ancestor.join(".git")),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound
                        )
                    })
                })
                .expect("source topology CLI fixture needs an OS temp directory outside Git");
            let root = tempfile::Builder::new()
                .prefix("rch-source-topology-")
                .tempdir_in(temporary_parent)
                .expect("create source topology CLI fixture outside the synced checkout");
            let base = root.path().canonicalize().unwrap();
            for ancestor in base.ancestors() {
                match std::fs::symlink_metadata(ancestor.join(".git")) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(_) => panic!(
                        "source topology CLI fixture has Git checkout ancestor {}; \
                         the real live-checkout guard must remain enabled",
                        ancestor.display()
                    ),
                    Err(error) => panic!(
                        "cannot verify source topology CLI fixture ancestor {}: {error}",
                        ancestor.display()
                    ),
                }
            }
            let project = base.join("projects/app");
            for directory in ["home", "config", "state", "bin", "projects/app/src"] {
                std::fs::create_dir_all(base.join(directory)).unwrap();
            }
            std::fs::write(
                project.join("Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            std::fs::write(project.join("src/lib.rs"), "").unwrap();
            symlink(base.join("projects"), base.join("alias")).unwrap();
            let topology = SourceTopology {
                canonical_root: base.join("projects").to_string_lossy().into_owned(),
                alias_root: base.join("alias").to_string_lossy().into_owned(),
            };
            let socket = base.join("daemon.sock");
            std::fs::write(
                base.join("config/config.toml"),
                format!(
                    "[general]\nsocket_path = {:?}\nforce_remote = true\n\
                 [self_healing]\nhook_starts_daemon = false\n\
                 [compilation]\nallow_local_fallback = true\nlocal_slots = 0\n\
                 [transfer]\nssh_control_persist_secs = 0\n\
                 [path_topology]\ncanonical_root = {:?}\nalias_root = {:?}\n\
                 [output]\nvisibility = \"none\"\n",
                    socket.to_str().unwrap(),
                    topology.canonical_root,
                    topology.alias_root,
                ),
            )
            .unwrap();
            std::fs::write(base.join("config/workers.toml"), "workers = []\n").unwrap();
            let local_command = base.join("bin/cargo");
            std::fs::write(
                &local_command,
                // The real planner first tries read-only locked metadata,
                // then parses these dependency-free manifests when Cargo
                // refuses a missing lock. Only workload execution is forbidden.
                "#!/bin/sh\n\
                 if [ \"${1-}\" = metadata ] && [ \"${2-}\" = --locked ]; then exit 101; fi\n\
                 printf 'local command ran\\n' > \"$RCH_TOPOLOGY_FIXTURE/local-ran\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&local_command, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let ssh = base.join("bin/ssh");
            std::fs::write(&ssh, SSH_FIXTURE).unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(
                base.join("paths.sh"),
                rch_common::source_namespace_paths::shell_script(include_str!(
                    "../../src/hook/source_namespace_paths.sh"
                )),
            )
            .unwrap();
            std::fs::write(
                base.join("admission.sh"),
                format!(
                    "{}\n{}",
                    rch_common::wkr_locate::WKR_LOCATE_SHELL,
                    include_str!("../../src/hook/source_claim_admission.sh"),
                ),
            )
            .unwrap();
            std::fs::write(
                base.join("registry.sh"),
                format!(
                    "{}\n{}\n{}",
                    rch_common::wkr_locate::WKR_LOCATE_SHELL,
                    rch_common::stale_target_reap::SOURCE_CLAIM_RECORD_HELPERS,
                    include_str!("../../src/hook/source_claim_registry.sh")
                ),
            )
            .unwrap();
            for worker in ["bad", "good"] {
                let directory = base.join(worker);
                std::fs::create_dir_all(directory.join("canonical")).unwrap();
                std::fs::write(directory.join("live-checkouts"), "").unwrap();
                if worker == "bad" && layout != Layout::Busy {
                    std::fs::create_dir_all(directory.join("physical")).unwrap();
                    symlink(directory.join("physical"), directory.join("alias")).unwrap();
                    std::fs::write(
                        directory.join("physical/keep"),
                        b"private worker source contents",
                    )
                    .unwrap();
                } else if worker == "good" {
                    symlink(directory.join("canonical"), directory.join("alias")).unwrap();
                }
            }
            if layout == Layout::Busy {
                std::fs::write(base.join("bad/hold-source"), "").unwrap();
            }
            let state = Arc::new(Mutex::new(PeerState::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let server_state = state.clone();
            let server_stop = stop.clone();
            let server_topology = topology.clone();
            let server = thread::spawn(move || {
                while !server_stop.load(Ordering::Acquire) {
                    let (stream, _) = match listener.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("accept fixture connection: {error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let route = line.trim_end().to_owned();
                    let mut state = server_state.lock().unwrap();
                    state.requests.push(route.clone());
                    let reply = if route == "GET /restart-admission?leases=skip" {
                        json!({"admission_closed": false})
                    } else if route.starts_with("GET /select-worker") {
                        let query = parameters(&route);
                        let requested: SourceTopology =
                            serde_json::from_str(&query["source_topology"]).unwrap();
                        assert_eq!(requested, server_topology);
                        let worker = query.get("worker").cloned().unwrap_or_else(|| {
                            if state.cached.is_some()
                                && matches!(layout, Layout::Alternate | Layout::AlternateBusy)
                            {
                                "good".into()
                            } else {
                                "bad".into()
                            }
                        });
                        state.selections.push(worker.clone());
                        if worker == "good" && layout == Layout::AlternateBusy {
                            json!({"worker": null, "reason": "all_workers_busy"})
                        } else if let Some(mismatch) =
                            state.cached.as_ref().filter(|_| worker == "bad")
                        {
                            cached_refusal(mismatch)
                        } else {
                            let build = 40 + state.selections.len() as u64;
                            state
                                .builds
                                .insert(build, (worker.clone(), query["local_wrapper_id"].clone()));
                            json!({"worker": {
                                "id": worker, "host": format!("fixture-{worker}.invalid"),
                                "user": "fixture", "identity_file": "/fixture-key",
                                // A current daemon commits the slots it charges; the
                                // hook refuses a disk-budgeted build without that grant.
                                "slots_available": 4, "reserved_slots": 1, "speed_score": 80.0,
                            }, "reason": "success", "build_id": build})
                        }
                    } else if route.starts_with("POST /release-worker?") {
                        let query = parameters(&route);
                        if let Some(encoded) = query.get("worker_source_topology_mismatch") {
                            let mismatch: SourceTopologyMismatch =
                                serde_json::from_str(encoded).unwrap();
                            mismatch.validate().unwrap();
                            assert_eq!(mismatch.topology, server_topology);
                            state.cached = Some(mismatch);
                        }
                        state.releases.push(serde_json::to_value(query).unwrap());
                        json!({"status": "ok"})
                    } else if let Some(build_route) = route.strip_prefix("GET /builds/") {
                        let id = build_route
                            .split('?')
                            .next()
                            .unwrap()
                            .parse::<u64>()
                            .unwrap();
                        let (worker, wrapper) = &state.builds[&id];
                        json!({"status": "completed", "local_wrapper_id": wrapper,
                            "record": {"id": id, "worker_id": worker, "exit_code": 1}})
                    } else if route == "POST /build-heartbeat" {
                        let mut body = String::new();
                        reader.read_line(&mut body).unwrap();
                        let heartbeat: Value = serde_json::from_str(&body).unwrap();
                        json!({"status": "ok", "build_id": heartbeat["build_id"],
                            "worker_id": heartbeat["worker_id"], "phase": heartbeat["phase"]})
                    } else if route == "GET /status" {
                        status_reply(layout, state.cached.as_ref())
                    } else if route == "GET /workers/capabilities?refresh=false" {
                        // Only the cached read: a refresh would contact the worker again.
                        json!({"workers": [{"id": "bad", "host": "fixture-bad.invalid",
                            "user": "fixture", "capabilities": {},
                            "source_topology_mismatches": state.cached.iter().collect::<Vec<_>>()
                        }]})
                    } else if route.starts_with("POST /workers/")
                        && route.contains("process-observation")
                    {
                        json!({"status": "ok"})
                    } else {
                        panic!("unexpected fixture request {route}");
                    };
                    drop(state);
                    // The request is already recorded. Like rchd, tolerate a
                    // client that hung up first: dropping an attempt's
                    // BuildHeartbeatLoop aborts its heartbeat and lease-status
                    // tasks without waiting for their in-flight replies. A
                    // panic here would drop the listener and refuse every
                    // later request of the run.
                    if let Err(error) = write!(
                        reader.get_mut(),
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{reply}\n"
                    ) && !matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) {
                        panic!("reply to {route}: {error}");
                    }
                }
            });
            Self {
                root,
                project,
                topology,
                state,
                stop,
                server: Some(server),
            }
        }

        fn command(&self) -> Command {
            let base = self.root.path();
            let path = std::env::join_paths([
                base.join("bin"),
                PathBuf::from("/usr/bin"),
                PathBuf::from("/bin"),
            ])
            .unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
            command
                .env_clear()
                .env("PATH", path)
                .env("HOME", base.join("home"))
                .env("RCH_CONFIG_DIR", base.join("config"))
                .env("RCH_STATE_HOME", base.join("state"))
                .env("XDG_CACHE_HOME", base.join("cache"))
                .env("RCH_TOPOLOGY_FIXTURE", base)
                .env(
                    "RCH_WKR_BIN",
                    std::env::var_os("RCH_WKR_BIN")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            PathBuf::from(env!("CARGO_BIN_EXE_rch")).with_file_name("rch-wkr")
                        }),
                )
                .env("RCH_DISABLE_CONFIG_CACHE", "1")
                .env("RCH_NO_UPDATE_CHECK", "1")
                .env("RCH_QUEUE_WHEN_BUSY", "0")
                .env("RCH_RESTART_ADMISSION_WAIT_SECS", "0")
                .env("RUSTUP_TOOLCHAIN", "stable")
                .env("NO_COLOR", "1")
                .current_dir(&self.project)
                .args(["--no-self-healing", "--json", "--format=json"]);
            command
        }

        fn run(&self, pinned: bool, require_remote: bool) -> Output {
            let mut command = self.command();
            command
                .env("RCH_REQUIRE_REMOTE", if require_remote { "1" } else { "0" })
                .arg("exec");
            if pinned {
                command.args(["--worker", "bad"]);
            }
            command.args(["--", "cargo", "check"]).output().unwrap()
        }

        fn events(&self) -> Vec<Value> {
            std::fs::read_to_string(self.root.path().join("ssh-events.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn assert_no_local(&self) {
            assert!(
                !self.root.path().join("local-ran").exists(),
                "workload ran locally"
            );
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(server) = self.server.take() {
                let result = server.join();
                if !std::thread::panicking() {
                    result.unwrap();
                }
            }
        }
    }

    fn parameters(route: &str) -> BTreeMap<String, String> {
        route
            .split_once('?')
            .unwrap()
            .1
            .split('&')
            .map(|part| {
                let (key, value) = part.split_once('=').unwrap();
                (
                    key.to_owned(),
                    urlencoding::decode(value).unwrap().into_owned(),
                )
            })
            .collect()
    }

    fn cached_refusal(mismatch: &SourceTopologyMismatch) -> Value {
        json!({"worker": null, "reason": "source_topology_incompatible", "diagnostics": {
            "required_runtime": "rust", "estimated_cores": 1, "min_success_rate": 0.0,
            "fallback_min_success_rate": 0.0, "active_project_exclusion_count": 0,
            "workers": [{"worker_id": "bad", "status": "healthy", "circuit_state": "closed",
                "pressure_state": "healthy", "pressure_reason_code": "ok", "success_rate": 1.0,
                "min_success_rate": 0.0, "fallback_min_success_rate": 0.0,
                "required_runtime": "rust", "runtime_available": true, "available_slots": 4,
                "total_slots": 4, "estimated_cores": 1, "active_project_excluded": false,
                "final_decision": "deny", "final_reason": format!("{mismatch:?}"),
                "reason_codes": ["topology.source_incompatible"]}]
        }})
    }

    fn status_reply(layout: Layout, mismatch: Option<&SourceTopologyMismatch>) -> Value {
        let ids = if matches!(layout, Layout::Alternate | Layout::AlternateBusy) {
            vec!["bad", "good"]
        } else {
            vec!["bad"]
        };
        json!({"daemon": {"pid": 1, "uptime_secs": 1, "version": "fixture",
            "socket_path": "fixture", "started_at": "fixture", "workers_total": ids.len(),
            "workers_healthy": ids.len(), "slots_total": 8, "slots_available": 8},
            "workers": ids.iter().map(|id| json!({"id": id, "host": format!("fixture-{id}.invalid"),
                "user": "fixture", "status": "healthy", "circuit_state": "closed",
                "used_slots": 0, "total_slots": 4, "speed_score": 80.0, "last_error": null,
                "source_topology_mismatches": mismatch.filter(|_| *id == "bad").into_iter().collect::<Vec<_>>()
            })).collect::<Vec<_>>(),
            "active_builds": [], "recent_builds": [], "issues": [],
            "stats": {"total_builds": 0, "success_count": 0, "failure_count": 0,
                "remote_count": 0, "local_count": 0, "avg_duration_ms": 0}})
    }

    fn envelope(output: &Output) -> Value {
        let text = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str(
            text.lines()
                .rev()
                .find(|line| !line.is_empty())
                .unwrap_or_else(|| {
                    panic!(
                        "missing CLI result: stderr={}",
                        String::from_utf8_lossy(&output.stderr)
                    )
                }),
        )
        .unwrap()
    }

    #[test]
    fn source_topology_cli_conflict_is_permanent_even_when_local_fallback_is_allowed() {
        for (pinned, required) in [(true, true), (false, true), (false, false)] {
            let fixture = Fixture::new(Layout::Conflict);
            let output = fixture.run(pinned, required);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            let result = envelope(&output);
            assert_eq!(result["outcome"], "refused", "{result}");
            assert_eq!(result["worker_id"], "bad");
            assert_eq!(result["error_code"], "RCH_SOURCE_TOPOLOGY_INCOMPATIBLE");
            let evidence = &result["refusal"];
            assert_eq!(evidence["source"], "source_topology");
            assert_eq!(evidence["disposition"], "permanent");
            assert_eq!(evidence["command_started"], false);
            assert_eq!(evidence["attempts"][0]["worker_id"], "bad");
            assert_eq!(
                evidence["attempts"][0]["remote_build_id"],
                result["admission"]["remote_build_id"]
            );
            assert!(
                stderr.contains("bad") && stderr.contains(&fixture.topology.alias_root),
                "{stderr}"
            );
            assert!(
                stderr.contains("physical") && stderr.contains("compatible"),
                "{stderr}"
            );
            assert!(!stderr.contains("retryable"), "{stderr}");
            assert!(
                !stderr.contains("private worker source contents"),
                "{stderr}"
            );
            fixture.assert_no_local();
            let events = fixture.events();
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event["phase"] == "namespace")
                    .count(),
                1,
                "{events:?}"
            );
            assert_eq!(
                events
                    .iter()
                    .find(|event| event["phase"] == "namespace")
                    .unwrap()["status"],
                73
            );
            assert_eq!(
                std::fs::read_to_string(fixture.root.path().join("bad/attempts"))
                    .unwrap()
                    .lines()
                    .count(),
                1
            );
            let state = fixture.state.lock().unwrap();
            assert_eq!(state.selections, ["bad"]);
            assert_eq!(state.releases.len(), 1);
            assert!(state.releases[0]["worker_source_topology_mismatch"].is_string());
            assert!(state.releases[0].get("worker_source_busy").is_none());
        }
    }

    #[test]
    fn source_topology_cli_cached_refusal_does_not_contact_incompatible_worker_again() {
        let fixture = Fixture::new(Layout::Conflict);
        let first = fixture.run(true, true);
        assert_eq!(
            first.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert_eq!(
            envelope(&first)["error_code"],
            "RCH_SOURCE_TOPOLOGY_INCOMPATIBLE"
        );
        let events = fixture.events();
        let second = fixture.run(true, true);
        assert_eq!(
            second.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        assert_eq!(envelope(&second)["outcome"], "refused");
        let cached = envelope(&second);
        assert_eq!(cached["refusal"]["source"], "source_topology");
        assert_eq!(cached["refusal"]["attempts"].as_array().unwrap().len(), 0);
        assert!(cached.get("admission").is_none());
        assert_eq!(
            envelope(&second)["error_code"],
            "RCH_SOURCE_TOPOLOGY_INCOMPATIBLE"
        );
        let diagnostic = String::from_utf8_lossy(&second.stderr);
        assert!(diagnostic.contains("bad"), "{diagnostic}");
        assert!(
            diagnostic.contains(&fixture.topology.canonical_root),
            "{diagnostic}"
        );
        assert_eq!(fixture.events(), events);
        fixture.assert_no_local();
        assert_eq!(fixture.state.lock().unwrap().selections, ["bad", "bad"]);

        // Exercise the actual operator-facing CLI serialization of the same
        // saved refusal. Durable daemon storage is covered by daemon tests.
        let capabilities = fixture
            .command()
            .args(["workers", "capabilities"])
            .output()
            .unwrap();
        assert!(
            capabilities.status.success(),
            "{}",
            String::from_utf8_lossy(&capabilities.stderr)
        );
        let report: Value = serde_json::from_slice(&capabilities.stdout).unwrap();
        assert_eq!(report["success"], true, "{report}");
        let worker = &report["data"]["workers"][0];
        assert_eq!(worker["id"], "bad", "{report}");
        let saved = fixture.state.lock().unwrap().cached.clone().unwrap();
        let reported: SourceTopologyMismatch =
            serde_json::from_value(worker["source_topology_mismatches"][0].clone()).unwrap();
        assert_eq!(reported, saved);
        assert_eq!(reported.topology, fixture.topology);
        assert!(reported.detail.contains("canonical_physical="));
        assert!(reported.detail.contains("alias_physical="));
        assert!(reported.detail.contains("/physical"));
        assert!(
            !report
                .to_string()
                .contains("private worker source contents")
        );
        assert_eq!(fixture.events(), events);
        fixture.assert_no_local();
    }

    #[test]
    fn source_topology_cli_temporary_ownership_keeps_retryable_exit_103() {
        let fixture = Fixture::new(Layout::Busy);
        let output = fixture.run(true, true);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(103), "{stderr}");
        assert_eq!(envelope(&output)["outcome"], "refused");
        assert!(stderr.contains("retryable"), "{stderr}");
        let events = fixture.events();
        assert_eq!(
            events
                .iter()
                .find(|event| event["phase"] == "namespace")
                .unwrap()["status"],
            75
        );
        let attempts = std::fs::read_to_string(fixture.root.path().join("bad/attempts")).unwrap();
        // An elapsed window permits a variable number of registry transactions.
        assert!(attempts.lines().count() >= 1, "{attempts}");
        let state = fixture.state.lock().unwrap();
        assert!(state.cached.is_none());
        assert_eq!(state.releases[0]["worker_source_busy"], "1");
        assert!(
            state.releases[0]
                .get("worker_source_topology_mismatch")
                .is_none()
        );
        fixture.assert_no_local();
    }

    #[test]
    fn source_topology_cli_failover_accepts_different_compatible_worker_layout() {
        let fixture = Fixture::new(Layout::Alternate);
        let output = fixture.run(false, true);
        assert!(
            !output.status.success(),
            "fixture intentionally stops before source admission"
        );
        let events = fixture.events();
        let namespaces = events
            .iter()
            .filter(|event| event["phase"] == "namespace")
            .collect::<Vec<_>>();
        assert_eq!(
            namespaces.len(),
            2,
            "stderr={} events={events:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(namespaces[0]["worker"], "bad");
        assert_eq!(namespaces[0]["status"], 73);
        assert_eq!(namespaces[1]["worker"], "good");
        assert_eq!(namespaces[1]["status"], 0);
        assert!(events.iter().any(
            |event| event["worker"] == "good" && event["phase"] == "source_admission_boundary"
        ));
        assert_eq!(fixture.state.lock().unwrap().selections, ["bad", "good"]);
        assert_eq!(
            std::fs::canonicalize(fixture.root.path().join("good/alias")).unwrap(),
            fixture.root.path().join("good/canonical")
        );
        fixture.assert_no_local();
    }

    #[test]
    fn source_topology_cli_busy_alternative_retries_without_repeating_incompatible_worker() {
        let fixture = Fixture::new(Layout::AlternateBusy);
        for _ in 0..2 {
            let output = fixture.run(false, true);
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(103), "{diagnostic}");
            assert_eq!(envelope(&output)["outcome"], "refused");
            fixture.assert_no_local();
        }
        let events = fixture.events();
        assert_eq!(
            events
                .iter()
                .filter(|event| event["phase"] == "namespace")
                .count(),
            1,
            "{events:?}"
        );
        let state = fixture.state.lock().unwrap();
        assert_eq!(state.selections, ["bad", "good", "good"]);
        assert!(state.cached.is_some());
        assert_eq!(state.releases.len(), 1);
        drop(state);

        // A relocation attempt follows the same no-local rule even when the
        // original invocation allowed ordinary local fallbacks.
        let fixture = Fixture::new(Layout::AlternateBusy);
        let output = fixture.run(false, false);
        assert_eq!(
            output.status.code(),
            Some(103),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture.assert_no_local();
    }

    const SSH_FIXTURE: &str = r#"#!/bin/sh
set -eu
base=$RCH_TOPOLOGY_FIXTURE
destination=
for arg in "$@"; do
    case "$arg" in
        fixture@fixture-*)
            destination=$arg
            break
            ;;
    esac
done
case "$destination" in
    fixture@fixture-bad.invalid) worker=bad ;;
    fixture@fixture-good.invalid) worker=good ;;
    *)
        printf '%s\n' 'unexpected fixture SSH destination' >&2
        exit 1
        ;;
esac
root="$base/$worker"
canonical="$root/canonical"
alias_path="$root/alias"

event() {
    printf '{"worker":"%s","phase":"%s","status":%s}\n' "$worker" "$1" "$2" >> "$base/ssh-events.jsonl"
}

posix_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

first=
if IFS= read -r first; then
    first_eof=0
else
    first_eof=1
fi

timing_prefix=
case "$first" in
    'export RCH_TIMING_SCALE='*)
        case "$first" in
            *';') ;;
            *)
                printf '%s\n' 'invalid transported timing header' >&2
                exit 1
                ;;
        esac
        val=${first#'export RCH_TIMING_SCALE='}
        val=${val%';'}
        awk -v v="$val" 'BEGIN { if (v !~ /^[0-9]+(\.[0-9]+)?$/ || v + 0 < 1.0 || v + 0 > 10.0) exit 1 }' || {
            printf '%s\n' 'invalid transported timing scale' >&2
            exit 1
        }
        RCH_TIMING_SCALE=$val
        export RCH_TIMING_SCALE
        timing_prefix=$first
        if IFS= read -r first; then
            first_eof=0
        else
            first_eof=1
        fi
        ;;
esac

batched=0
second=
if [ "$first_eof" = 0 ] && [ "$first" = '{' ]; then
    if ! IFS= read -r second; then
        second=
    fi
    if [ "$second" != '(' ]; then
        if ! IFS= read -r third; then
            third=
        fi
        if [ "$second" != 'set -eu' ] || [ "$third" != "exec 3<<'RCH_SOURCE_LOCK_SESSION_PROGRAM'" ]; then
            printf 'unexpected source admission header: %s | %s\n' "$second" "$third" >&2
            exit 1
        fi
        event source_admission_boundary 73
        printf '%s\n' 'RCH fixture stopped after namespace: source admission intentionally unavailable' >&2
        exit 73
    fi
    batched=1
fi

payload_file=$(mktemp "$root/ssh-payload.XXXXXX")
if [ -n "$timing_prefix" ]; then
    printf '%s\n' "$timing_prefix" >> "$payload_file"
fi
if [ "$first_eof" = 0 ]; then
    printf '%s\n' "$first" >> "$payload_file"
elif [ -n "$first" ]; then
    printf '%s' "$first" >> "$payload_file"
fi
if [ "$batched" = 1 ]; then
    printf '%s\n' "$second" >> "$payload_file"
fi
cat >> "$payload_file"

if [ "$batched" = 1 ]; then
    guard_count=$(grep -o 'RCH_SYNC_LIVE_CHECKOUT_REFUSED:' "$payload_file" | wc -l | tr -d ' ')
    if [ "$guard_count" != 1 ]; then
        printf '%s\n' 'namespace RPC lost its guard' >&2
        exit 1
    fi
fi

line1=$(sed -n '1p' "$payload_file")
line2=$(sed -n '2p' "$payload_file")
case "$line1|$line2" in
    '(set -eu|rch_destination='*)
        grep -q 'RCH_SYNC_LIVE_CHECKOUT_REFUSED:' "$payload_file" || exit 1
        marker_count=$(grep -o '/etc/rch/live-checkouts' "$payload_file" | wc -l | tr -d ' ')
        [ "$marker_count" = 1 ] || exit 1
        raw_dest=${line2#'rch_destination='}
        raw_dest=${raw_dest#\'}
        raw_dest=${raw_dest%\'}
        projects_root="$base/projects"
        case "$raw_dest" in
            "$projects_root") mapped_dest=$canonical ;;
            "$projects_root/"*) mapped_dest="$canonical/${raw_dest#"$projects_root/"}" ;;
            *)
                printf 'destination outside fixture projects root: %s\n' "$raw_dest" >&2
                exit 1
                ;;
        esac
        guard_file=$(mktemp "$root/ssh-guard.XXXXXX")
        quoted_mapped=$(posix_quote "$mapped_dest")
        quoted_live=$(posix_quote "$root/live-checkouts")
        awk -v dest_line="rch_destination=$quoted_mapped" -v live_repl="$quoted_live" '
            NR == 2 { print dest_line; next }
            {
                idx = index($0, "/etc/rch/live-checkouts")
                if (idx > 0) {
                    $0 = substr($0, 1, idx - 1) live_repl substr($0, idx + length("/etc/rch/live-checkouts"))
                }
                print
            }
        ' "$payload_file" > "$guard_file"
        guard_out=$(mktemp "$root/ssh-out.XXXXXX")
        guard_err=$(mktemp "$root/ssh-err.XXXXXX")
        set +e
        sh -s < "$guard_file" > "$guard_out" 2> "$guard_err"
        rc=$?
        set -e
        event live_checkout_guard "$rc"
        cat "$guard_out"
        cat "$guard_err" >&2
        exit "$rc"
        ;;
esac

if grep -q 'RCH_TOPOLOGY_INITIALIZATION_REQUIRED' "$payload_file"; then
    if { [ -e "$canonical" ] || [ -L "$canonical" ]; } && { [ -e "$alias_path" ] || [ -L "$alias_path" ]; }; then
        probe_msg='RCH_TOPOLOGY_PATHS_PRESENT'
    else
        probe_msg='RCH_TOPOLOGY_INITIALIZATION_REQUIRED'
    fi
    if [ "$batched" = 1 ]; then
        printf '%s\n' "$probe_msg" >&2
    else
        printf '%s\n' "$probe_msg"
    fi
    event probe 0
    if [ "$batched" != 1 ]; then
        exit 0
    fi
fi

if ! grep -q 'RCH_NAMESPACE_SCOPE' "$payload_file"; then
    event unexpected_control_command 73
    printf '%s\n' 'unexpected fixture SSH control command' >&2
    exit 1
fi

if ! grep -q 'source-namespace-paths probe' "$payload_file"; then
    printf '%s\n' 'missing native namespace capability check' >&2
    exit 1
fi

registry="$root/registry"
mkdir -p "$registry" "$registry/released" "$registry/cancelled" "$registry/quarantine"
lock="$registry/metadata.lock"
: >> "$lock"
roots_file=$(mktemp "$root/ssh-roots.XXXXXX")
printf '%s\n%s\n' "$canonical" "$alias_path" | LC_ALL=C sort -u > "$roots_file"
digest=$(sha256sum "$roots_file" | awk '{print $1}')
program=$(cat "$base/registry.sh")

if [ -e "$root/hold-source" ] && [ ! -e "$root/seeded" ]; then
    flock -x "$lock" sh -c "$program" rch-fixture-registry "$registry" a1 "$digest" acquire < "$roots_file"
    : > "$root/seeded"
fi

paths=$(cat "$base/paths.sh")
q_canonical=$(posix_quote "$canonical")
q_alias=$(posix_quote "$alias_path")
check="set -- check $q_canonical $q_alias
$paths"
create="set -- create $q_canonical $q_alias
$paths"

q_attempts=$(posix_quote "$root/attempts")
q_lock=$(posix_quote "$lock")
q_program=$(posix_quote "$program")
q_registry=$(posix_quote "$registry")
q_digest=$(posix_quote "$digest")
q_check=$(posix_quote "$check")
q_create=$(posix_quote "$create")
q_roots=$(posix_quote "$roots_file")

adm_script=$(mktemp "$root/ssh-adm.XXXXXX")
{
    printf 'rch_source_attempt() { (\nset -eu\nprintf "attempt\\n" >> %s\nexec flock -x %s sh -c %s rch-fixture-registry %s b1 %s topology %s %s < %s\n); }\n' \
        "$q_attempts" "$q_lock" "$q_program" "$q_registry" "$q_digest" "$q_check" "$q_create" "$q_roots"
    printf 'rch_admission_retry_seconds=5\n'
    cat "$base/admission.sh"
} > "$adm_script"

ns_out=$(mktemp "$root/ssh-ns-out.XXXXXX")
ns_err=$(mktemp "$root/ssh-ns-err.XXXXXX")
set +e
sh "$adm_script" > "$ns_out" 2> "$ns_err"
rc=$?
set -e
event namespace "$rc"
cat "$ns_out"
# The adapter maps one logical remote pathname namespace onto each local
# worker directory. Translate only the validated logical labels in its real
# path diagnostic; preserve the actual observed physical roots and verdict.
awk -v can="$canonical" -v ali="$alias_path" -v proj="$base/projects" -v alog="$base/alias" '
    function replace_exact(str, needle, repl,    idx) {
        idx = index(str, needle)
        if (idx == 0) return ""
        return substr(str, 1, idx - 1) repl substr(str, idx + length(needle))
    }
    index($0, "RCH_SOURCE_TOPOLOGY_PATHS ") == 1 {
        updated = replace_exact($0, "\"canonical\":\"" can "\"", "\"canonical\":\"" proj "\"")
        if (updated == "") exit 97
        updated = replace_exact(updated, "\"alias\":\"" ali "\"", "\"alias\":\"" alog "\"")
        if (updated == "") exit 98
        print updated
        next
    }
    { print }
' "$ns_err" >&2
exit "$rc"
"#;
}

#[cfg(unix)]
#[test]
fn shim_status_reports_actual_path_interception_and_absolute_toolchain_gap() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let shim_dir = home.join(".rch/shims");
    let delegator_dir = home.join(".local/bin");
    let real_dir = home.join(".cargo/bin");
    let nonexec_dir = home.join("nonexec");
    let toolchains = home.join(".rustup/toolchains");
    let toolchain_bin = toolchains.join("fixture-toolchain/bin");
    let config_dir = home.join("config");
    for dir in [
        &shim_dir,
        &delegator_dir,
        &real_dir,
        &nonexec_dir,
        &toolchain_bin,
        &config_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let executable = |path: &std::path::Path, body: &str| {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // Harmless executables distinguish which path a real shell takes. They do
    // not compile or stand in for evidence of actual remote offloading.
    executable(
        &shim_dir.join("cargo"),
        "#!/bin/sh\n# rch-shim-version: 4\nprintf 'intercepted\\n'\n",
    );
    executable(
        &delegator_dir.join("cargo"),
        "#!/bin/sh\nSHIM=\"$HOME/.rch/shims/cargo\"\nif [ -x \"$SHIM\" ]; then exec \"$SHIM\" \"$@\"; fi\nexec \"$HOME/.cargo/bin/cargo\" \"$@\"\n",
    );
    for dir in [real_dir.as_path(), &toolchain_bin, home] {
        executable(&dir.join("cargo"), "#!/bin/sh\nprintf 'real\\n'\n");
    }
    let nonexec = nonexec_dir.join("cargo");
    std::fs::write(&nonexec, "not an executable cargo").unwrap();
    std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dummy_key = home.join("id_ed25519");
    std::fs::write(&dummy_key, "test-only-key-placeholder\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dummy_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(
        config_dir.join("config.toml"),
        "[general]\nenabled = true\n",
    )
    .unwrap();
    std::fs::write(
        config_dir.join("workers.toml"),
        format!(
            "[[workers]]\nid = \"fixture-worker\"\nhost = \"192.0.2.10\"\nuser = \"builder\"\nidentity_file = \"{}\"\ntotal_slots = 8\n",
            dummy_key.display()
        ),
    )
    .unwrap();

    for (first, expected, shell_output, human_message) in [
        (
            shim_dir.as_path(),
            "direct",
            "intercepted\n",
            "PATH resolves the shim ahead",
        ),
        (
            &nonexec_dir,
            "direct",
            "intercepted\n",
            "PATH resolves the shim ahead",
        ),
        (
            &delegator_dir,
            "delegated",
            "intercepted\n",
            "cargo IS intercepted",
        ),
        (
            &real_dir,
            "none",
            "real\n",
            "cargo is not being intercepted",
        ),
        (
            std::path::Path::new(""),
            "none",
            "real\n",
            "cargo is not being intercepted",
        ),
    ] {
        let path = std::env::join_paths([first, &shim_dir, &real_dir]).unwrap();
        let actual = Command::new("/bin/sh")
            .args(["-c", "cargo"])
            .env_clear()
            .env("HOME", home)
            .env("PATH", &path)
            .current_dir(home)
            .output()
            .unwrap();
        assert!(actual.status.success(), "{expected}: {actual:?}");
        assert_eq!(actual.stdout, shell_output.as_bytes(), "{expected}");

        for machine in [true, false] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
            command
                .env_clear()
                .env("HOME", home)
                .env("PATH", &path)
                .env("RUSTUP_HOME", home.join(".rustup"))
                .env("RCH_CONFIG_DIR", &config_dir)
                .env("XDG_CACHE_HOME", home.join("cache"))
                .env("NO_COLOR", "1")
                .current_dir(home)
                .arg("--no-self-healing");
            if machine {
                command.args(["--json", "--format=json"]);
            }
            let output = command.args(["shim", "status"]).output().unwrap();
            assert!(output.status.success(), "{expected}: {output:?}");
            if machine {
                let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(envelope["api_version"], "1.0", "{envelope}");
                assert_eq!(envelope["command"], "shim status", "{envelope}");
                assert_eq!(envelope["success"], true, "{envelope}");
                assert!(envelope["timestamp"].is_number(), "{envelope}");
                let status = &envelope["data"];
                assert_eq!(status["installed"], true, "{status}");
                assert_eq!(status["interception"], expected, "{status}");
                assert_eq!(status["on_path_ahead_of_cargo"], expected != "none");
                assert_eq!(status["toolchains_wrapped"], 0, "{status}");
                assert_eq!(status["toolchains_total"], 1, "{status}");
            } else {
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(stdout.contains(human_message), "{expected}: {stdout}");
                assert!(
                    stdout.contains(
                        "1 unwrapped toolchain(s) can still build locally via absolute path"
                    ),
                    "{expected}: {stdout}"
                );
                assert!(stdout.contains("rch shim install"), "{stdout}");
                if expected != "none" {
                    assert!(
                        !stdout.contains("cargo is not being intercepted"),
                        "{stdout}"
                    );
                }
            }
        }
    }
}

/// `~/.cargo/bin/cargo` is a link to rustup, which starts the `bin/cargo` of a
/// toolchain. With every toolchain wrapped, that reaches the shim (bd-mdsfe).
#[cfg(unix)]
#[test]
fn shim_status_follows_the_rustup_proxy_into_the_wrapped_toolchains() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cargo_bin = home.join(".cargo/bin");
    let toolchains = home.join(".rustup/toolchains");
    let config_dir = home.join("config");
    let executable = |path: &std::path::Path, body: &str| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        "[general]\nrole = \"dispatcher\"\n[self_healing]\nhook_starts_daemon = false\ndaemon_installs_hooks = false\n",
    )
    .unwrap();
    std::fs::write(config_dir.join("workers.toml"), "workers = []\n").unwrap();
    executable(&cargo_bin.join("rustup"), "#!/bin/sh\necho rustup\n");
    let first = toolchains.join("first/bin/cargo");
    executable(&first, "#!/bin/sh\necho real\n");

    let path = std::env::join_paths([
        cargo_bin.as_path(),
        &home.join(".rch/shims"),
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/bin"),
    ])
    .unwrap();
    let rch = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", home)
            .env("PATH", &path)
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("NO_COLOR", "1")
            .current_dir(home)
            .arg("--no-self-healing")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let status = || -> (String, bool) {
        let stdout = rch(&["--json", "--format=json", "shim", "status"]);
        let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let data = &envelope["data"];
        (
            data["interception"].as_str().unwrap().to_owned(),
            data["on_path_ahead_of_cargo"].as_bool().unwrap(),
        )
    };
    let advice = "Put ~/.rch/shims first on PATH";

    // rustup installs its proxies as symlinks or as hard links.
    let proxy = cargo_bin.join("cargo");
    std::os::unix::fs::symlink("rustup", &proxy).unwrap();
    assert!(rch(&["shim", "install"]).contains(advice));
    assert_eq!(status(), ("toolchain".to_owned(), true));
    let human = rch(&["shim", "status"]);
    assert!(human.contains("cargo IS intercepted"), "{human}");
    assert!(human.contains(advice), "{human}");
    assert!(
        !human.contains("direct clippy calls offload too"),
        "{human}"
    );

    let hard_link = cargo_bin.join("cargo.new");
    std::fs::hard_link(cargo_bin.join("rustup"), &hard_link).unwrap();
    std::fs::rename(&hard_link, &proxy).unwrap();
    assert_eq!(status(), ("toolchain".to_owned(), true));

    // rustup may pick any toolchain, so one that is not wrapped, or not with
    // the current wrapper, leaves a way around the shim.
    let second = toolchains.join("second/bin/cargo");
    executable(&second, "#!/bin/sh\necho real\n");
    assert_eq!(status(), ("none".to_owned(), false));
    executable(
        &second,
        "#!/bin/sh\n# rch-toolchain-wrap-version: 1\necho old wrapper\n",
    );
    executable(&second.with_file_name("cargo-rch-real"), "#!/bin/sh\n");
    assert_eq!(status(), ("none".to_owned(), false));
    rch(&["shim", "install"]);
    assert_eq!(status(), ("toolchain".to_owned(), true));

    // The wrapped toolchains do not stand behind any other cargo.
    executable(&hard_link, "#!/bin/sh\necho distribution cargo\n");
    std::fs::rename(&hard_link, &proxy).unwrap();
    assert_eq!(status(), ("none".to_owned(), false));
    assert!(rch(&["shim", "status"]).contains("cargo is not being intercepted"));
}

#[cfg(target_os = "linux")]
#[test]
fn dispatcher_local_build_warning_reaches_status_doctor_and_watch_without_daemon() {
    use std::io::{BufReader, Read, Write};
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    struct HeldChild(Child);
    impl Drop for HeldChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let config_dir = temp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(config_dir.join("config.toml"),
        "[general]\nrole = \"dispatcher\"\n[self_healing]\nhook_starts_daemon = false\ndaemon_installs_hooks = false\n").unwrap();
    std::fs::write(config_dir.join("workers.toml"), "workers = []\n").unwrap();
    // The count of commands is in a file too, so it needs no daemon either.
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let row = serde_json::json!({
        "id": "rchw-counted",
        "project": "fixture",
        "started_unix_ms": now,
        "event": "ended",
        "ended_unix_ms": now,
        "result": "answered",
        "exit_code": 0,
    });
    std::fs::write(state_dir.join("commands.jsonl"), format!("{row}\n")).unwrap();
    let counted = "1 of 1 got their result from a worker (100%)";
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let spawn_cargo = |managed: bool| {
        let cargo_home = temp.path().join(if managed {
            "cargo-managed"
        } else {
            "cargo-unmanaged"
        });
        std::fs::create_dir_all(&cargo_home).unwrap();
        let mut command = Command::new(&cargo);
        command
            .arg("login")
            .env("CARGO_HOME", cargo_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if managed {
            command
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch");
        } else {
            command
                .env_remove("RCH_CARGO_WRAPPER_BYPASS")
                .env_remove("RCH_CARGO_WRAPPER_ORIGIN");
        }
        let mut child = HeldChild(command.spawn().expect("spawn real cargo login"));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "cargo login exited before observation"
            );
            let comm =
                std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).unwrap_or_default();
            if matches!(comm.trim(), "cargo" | "cargo-rch-real") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cargo never became observable: {comm:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        child
    };
    let unmanaged = spawn_cargo(false);
    let managed = spawn_cargo(true);
    let unmanaged_pid = format!("pid={} ", unmanaged.0.id());
    let managed_pid = format!("pid={} ", managed.0.id());
    // Under a worker's TMPDIR the path would be too long for any socket, and
    // that is another error than a missing one.
    let sockets = rch_common::testing::short_socket_dir();
    let cli = |machine: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
        command
            .current_dir(temp.path())
            .env("HOME", temp.path())
            .env("XDG_CACHE_HOME", temp.path().join("cache"))
            .env("XDG_CONFIG_HOME", temp.path().join("xdg-config"))
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("RCH_STATE_HOME", &state_dir)
            .env("RCH_SOCKET_PATH", sockets.path().join("absent.sock"))
            .env("RCH_LOG_LEVEL", "warn")
            .env_remove("RUST_LOG")
            .env_remove("RCH_LOG_FILE")
            .env_remove("RCH_DAEMON_SOCKET")
            .env_remove("RCH_JSON")
            .env_remove("RCH_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .arg("--no-self-healing");
        if machine {
            command.args(["--json", "--format=json"]);
        }
        command
    };
    let assert_attribution = |detail: &str| {
        assert!(
            detail.contains(&unmanaged_pid),
            "missing unmanaged PID: {detail}"
        );
        assert!(
            !detail.contains(&managed_pid),
            "managed PID was reported: {detail}"
        );
    };

    let human = cli(false).arg("status").output().unwrap();
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert_attribution(&stderr);
    assert_eq!(
        stderr.matches("RCH LOCAL BUILD ALARM:").count(),
        1,
        "{stderr}"
    );
    assert_eq!(stderr.matches(counted).count(), 1, "{stderr}");
    for args in [
        vec!["status"],
        vec!["status", "--fleet"],
        vec!["status", "--remediation"],
    ] {
        let output = cli(true).args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("RCH LOCAL BUILD ALARM:"), "{stderr}");
        assert!(
            !output.status.success(),
            "missing daemon must retain failure status"
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let warning = value["error"]["context"]["local_build_warning"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "{args:?} omitted local_build_warning: exit={} JSON={value} stderr={stderr}",
                    output.status
                )
            });
        assert_attribution(warning);
        assert_eq!(value["error"]["code"], "RCH-E502", "{value}");
        assert_eq!(value["error"]["context"]["socket_state"], "missing");
        assert_eq!(value["error"]["context"]["commands_24h"], counted);
        assert!(!stderr.contains(counted), "{stderr}");
    }
    // A reachable service with a malformed response must preserve the same
    // warning. These sockets test protocol errors, not a healthy real daemon.
    for (index, body) in ["not-json", "{\"daemon\":"].into_iter().enumerate() {
        let socket = sockets.path().join(format!("invalid-{index}.sock"));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 12];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"GET /status\n");
            write!(stream, "HTTP/1.1 200 OK\r\n\r\n{body}").unwrap();
        });
        let output = cli(true)
            .env("RCH_SOCKET_PATH", socket)
            .arg("status")
            .output()
            .unwrap();
        server.join().unwrap();
        assert!(!output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_attribution(
            value["error"]["context"]["local_build_warning"]
                .as_str()
                .unwrap_or_else(|| {
                    panic!(
                        "malformed daemon body {body:?} omitted local_build_warning: JSON={value} stderr={}",
                        String::from_utf8_lossy(&output.stderr)
                    )
                }),
        );
    }
    for args in [
        vec!["doctor"],
        vec!["doctor", "--reliability", "--scope=triage"],
    ] {
        let output = cli(true).args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("RCH LOCAL BUILD ALARM:"), "{stderr}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let collection = if args.len() == 1 {
            "checks"
        } else {
            "diagnostics"
        };
        let check = value["data"][collection]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| {
                check["name"] == "dispatcher_local_builds"
                    || check["check_name"] == "dispatcher_local_builds"
            })
            .expect("public doctor path must include local-build diagnostic");
        assert_attribution(check["details"].as_str().unwrap());
    }

    let mut watch = HeldChild(
        cli(true)
            .args([
                "doctor",
                "--reliability",
                "--scope=triage",
                "--watch",
                "--watch-interval=1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let stdout = watch.0.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for value in serde_json::Deserializer::from_reader(BufReader::new(stdout))
            .into_iter::<serde_json::Value>()
        {
            if sender.send(value).is_err() {
                break;
            }
        }
    });
    for expected_sweep in [1, 2] {
        let value = receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("watch sweep")
            .unwrap();
        assert_eq!(value["sweep_index"].as_u64(), Some(expected_sweep));
        let check = value["response"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["check_name"] == "dispatcher_local_builds")
            .unwrap();
        assert_attribution(check["details"].as_str().unwrap());
    }
    drop(watch);
    reader.join().unwrap();

    // Worker role must not report this dispatcher-only condition, even while
    // the very same unmanaged Cargo process remains alive.
    std::fs::write(
        config_dir.join("config.toml"),
        "[general]\nrole = \"worker\"\n",
    )
    .unwrap();
    let output = cli(true)
        .args(["doctor", "--reliability", "--scope=triage"])
        .output()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        !value["data"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check_name"] == "dispatcher_local_builds")
    );
}

#[cfg(unix)]
#[test]
fn jobs_machine_output_preserves_exact_terminal_and_retained_ids() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use rch_common::job_identity::{
        DURABLE_JOB_LEASE_SCHEMA_VERSION, DurableJobLease, JobIdentity, journal::JobJournalGate,
    };
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let dir = tempfile::Builder::new().disable_cleanup(true).tempdir()?;
    let root = dir.path().canonicalize()?;
    let leases = root.join("job-leases");
    std::fs::DirBuilder::new().mode(0o700).create(&leases)?;
    let socket = root.join("absent.sock");
    let run = |format: &str, args: &[&str]| -> anyhow::Result<(String, serde_json::Value)> {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .current_dir(&root)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_STATE_HOME", &root)
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .args(["--no-self-healing", "--format", format, "jobs"])
            .args(args)
            .output()?;
        assert!(output.status.success(), "{args:?} {output:?}");
        let raw = String::from_utf8(output.stdout)?;
        let doc: serde_json::Value = if format == "toon" {
            assert_eq!(raw.matches("api_version:").count(), 1);
            serde_json::from_str(&toon_rust::toon_to_json(&raw).context("invalid TOON")?)?
        } else {
            serde_json::from_str(&raw)?
        };
        assert_eq!(doc["success"], true, "{raw}");
        Ok((raw, doc["data"].clone()))
    };
    let ids = [
        (1_u64 << 53) - 1,
        1_u64 << 53,
        (1_u64 << 53) + 1,
        30_154_070_756_951_248,
        30_154_070_756_951_249,
        30_154_070_756_951_250,
        (1_u64 << 63) - 1,
    ];
    let write_lease = |id, terminal: bool| -> anyhow::Result<_> {
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            4_200_022,
            None,
            None,
            1,
            true,
            false,
            "0123456789abcdef".into(),
        );
        lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        lease.daemon_socket_path = Some(socket.clone());
        lease.admit(id, "worker-a".into(), 2);
        if terminal {
            lease.exit_code = Some(102);
            lease.acknowledge_terminal(3);
        }
        let wrapper = &lease.identity.local_wrapper_id;
        let path = leases.join(format!("{wrapper}.json"));
        let bytes = serde_json::to_vec(&lease)?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        serde_json::to_writer(file, &lease)?;
        Ok((lease, path, bytes))
    };
    let mut journals = Vec::new();
    for id in ids {
        let (lease, path, bytes) = write_lease(id, true)?;
        let snapshot = JobJournalGate::try_acquire(&path)?
            .context("busy")?
            .retain_snapshot(&lease)?;
        journals.push((id, lease.identity.local_wrapper_id, path, snapshot, bytes));
    }
    for format in ["json", "toon"] {
        // These jobs were settled long ago: the plain listing only counts them.
        let (listing, data) = run(format, &[])?;
        assert_eq!(data["complete"], true, "{listing}");
        assert!(data["jobs"].as_array().context("missing jobs")?.is_empty());
        for key in ["older_settled_count", "retained_evidence_count"] {
            assert_eq!(data[key].as_f64(), Some(7.0), "{key} {listing}");
        }
        let (listing, data) = run(format, &["--all"])?;
        assert_eq!(data["complete"], true, "{listing}");
        for (id, wrapper, path, snapshot, bytes) in &journals {
            let digits = id.to_string();
            let check = |value: &serde_json::Value| {
                if format == "json" {
                    assert_eq!(value.as_u64(), Some(*id));
                } else if *id >= 1_u64 << 53 {
                    assert_eq!(value.as_str(), Some(digits.as_str()));
                } else {
                    assert_eq!(value.as_f64().unwrap().to_string(), digits);
                }
            };
            for key in ["jobs", "retained_evidence"] {
                let rows = data[key].as_array().context("missing journals")?;
                assert_eq!(rows.len(), ids.len());
                let entry = rows
                    .iter()
                    .find(|row| row["lease"]["identity"]["local_wrapper_id"] == wrapper.as_str())
                    .context("missing wrapper")?;
                check(&entry["lease"]["identity"]["remote_build_id"]);
            }
            let (_, show) = run(format, &["show", wrapper])?;
            assert_eq!(show["remote_build_id"], digits);
            for action in ["attach", "recover"] {
                let (raw, report) = run(format, &[action, wrapper, "--timeout-secs", "2"])?;
                assert_eq!(raw.matches(&digits).count(), 2, "{raw}");
                check(&report["identity"]["remote_build_id"]);
                assert_eq!(report["admission"]["remote_build_id"], digits);
                assert_eq!(report["admission"]["worker_id"], "worker-a");
                assert_eq!(report["admission"]["local_wrapper_id"], wrapper.as_str());
                assert_eq!(report["exit_code"].as_f64(), Some(102.0));
            }
            assert_eq!(&std::fs::read(path)?, bytes);
            assert_eq!(&std::fs::read(snapshot)?, bytes);
        }
    }
    // The pending and show views use decimal strings even in JSON. Neither
    // observation may acknowledge or otherwise mutate a live admission.
    let id = (1_u64 << 53) + 3;
    let (lease, path, bytes) = write_lease(id, false)?;
    let wrapper = lease.identity.local_wrapper_id;
    for format in ["json", "toon"] {
        let (raw, listing) = run(format, &["pending"])?;
        assert_eq!(listing["complete"], true, "{raw}");
        let pending = listing["jobs"].as_array().context("missing pending jobs")?;
        assert_eq!(pending.len(), 1, "{raw}");
        let (_, show) = run(format, &["show", &wrapper])?;
        for entry in [&pending[0], &show] {
            assert_eq!(entry["local_wrapper_id"], wrapper);
            assert_eq!(entry["worker_id"], "worker-a");
            assert_eq!(entry["remote_build_id"], id.to_string());
            assert_eq!(entry["terminal_acknowledged"], false);
        }
        assert_eq!(std::fs::read(&path)?, bytes);
    }
    Ok(())
}

#[test]
fn advise_does_not_change_the_workspace_lock_even_on_failure() -> anyhow::Result<()> {
    for version in [None, Some("0.2.0"), Some("0.1.0")] {
        check_advise_lock(version, false)?;
    }
    check_advise_lock(None, true)?;
    Ok(())
}

fn check_advise_lock(version: Option<&str>, uncached: bool) -> anyhow::Result<()> {
    let dir = tempfile::Builder::new().disable_cleanup(true).tempdir()?;
    let root = dir.path();
    let member = root.join("member");
    std::fs::create_dir(&member)?;
    let workspace = "[workspace]\nmembers=['member']\nresolver='3'\n";
    let mut manifest = String::from(
        "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[lib]\npath='lib.rs'\n",
    );
    if uncached {
        manifest.push_str("[dependencies]\nrch-absent-offline-fixture='1'\n");
    }
    std::fs::write(root.join("Cargo.toml"), workspace)?;
    std::fs::write(member.join("Cargo.toml"), &manifest)?;
    std::fs::write(member.join("lib.rs"), "")?;
    let lock = root.join("Cargo.lock");
    let advise = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
        command
            .current_dir(root)
            .env("RCH_CONFIG_DIR", root)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("RCH_JSON")
            .env_remove("RCH_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .args([
                "--no-self-healing",
                "advise",
                "--manifest-path",
                "member/Cargo.toml",
                "--max-timings",
                "0",
            ]);
        if uncached {
            command.env("CARGO_HOME", root.join("empty-cache"));
        }
        command
    };
    let run = |missing_corpus: bool| -> anyhow::Result<serde_json::Value> {
        let mut command = advise();
        command.arg("--format=json");
        if missing_corpus {
            command.args(["--corpus", "absent.ndjsonl"]);
        }
        let output = command.output()?;
        assert_eq!(output.status.success(), !missing_corpus, "{output:?}");
        let doc: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(doc["success"], !missing_corpus, "{doc}");
        assert_eq!(std::fs::read_to_string(root.join("Cargo.toml"))?, workspace);
        assert_eq!(
            std::fs::read_to_string(member.join("Cargo.toml"))?,
            manifest
        );
        assert!(!member.join("Cargo.lock").try_exists()?);
        Ok(doc)
    };
    if let Some(version) = version {
        std::fs::write(
            &lock,
            format!("version = 4\n\n[[package]]\nname = \"app\"\nversion = \"{version}\"\n"),
        )?;
    }
    let original = version.map(|_| std::fs::read(&lock)).transpose()?;
    #[cfg(unix)]
    let inode = || -> std::io::Result<Option<u64>> {
        use std::os::unix::fs::MetadataExt as _;
        version
            .map(|_| std::fs::metadata(&lock).map(|m| m.ino()))
            .transpose()
    };
    #[cfg(unix)]
    let original_inode = inode()?;
    let assert_unchanged = || -> anyhow::Result<()> {
        assert_eq!(lock.try_exists()?, original.is_some());
        if let Some(bytes) = &original {
            assert_eq!(std::fs::read(&lock)?.as_slice(), bytes.as_slice());
        }
        #[cfg(unix)]
        assert_eq!(inode()?, original_inode);
        Ok(())
    };
    for missing in [false, true] {
        let doc = run(missing)?;
        assert_unchanged()?;
        if missing {
            assert!(doc.to_string().contains("absent.ndjsonl"), "{doc}");
        } else {
            let partial = doc["data"]["evidence_limits"]
                .as_array()
                .expect("evidence limits")
                .iter()
                .any(|limit| limit.as_str().is_some_and(|s| s.contains("--frozen")));
            assert_eq!(partial, version != Some("0.1.0"), "{doc}");
            if partial {
                assert_eq!(doc["data"]["platform"], serde_json::Value::Null, "{doc}");
            }
        }
    }
    #[cfg(target_os = "linux")]
    for format in [None, Some("--json"), Some("--format=toon")] {
        let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
        let out = advise().args(format).stdout(full).output()?;
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{format:?}: {err}");
        assert!(
            err.contains("could not be delivered") && !err.contains("panicked"),
            "{err}"
        );
        assert_unchanged()?;
    }
    Ok(())
}

#[test]
fn advise_counts_literal_test_requests_and_never_prices_a_share_as_time_saved() -> anyhow::Result<()>
{
    use anyhow::Context as _;
    use rabs_protocol::invocation_record::{InvocationRecord, NormalizedOutcome, ToolKind};
    use rabs_protocol::raw_bytes::RawBytes;

    let dir = tempfile::Builder::new().disable_cleanup(true).tempdir()?;
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[lib]\npath='lib.rs'\n[workspace]\n",
    )?;
    std::fs::write(root.join("lib.rs"), "")?;
    let capture = |tool, words: &[&str], ms| {
        let argv: Vec<_> = words.iter().map(|word| RawBytes::from(*word)).collect();
        let rec = InvocationRecord::capture(
            tool,
            &argv,
            &[],
            &RawBytes::from("/opt/work/app"),
            "",
            NormalizedOutcome::Exited(0),
            ms,
        );
        serde_json::json!({
            "schema": "rabs.invocation-record", "schema_version": rec.schema_version,
            "tool": rec.tool.as_str(), "argv_encoding": "literal-argv.v1",
            "argv_correlation": rec.argv_correlation, "argv_redacted": rec.argv_redacted,
            "cwd_redacted": rec.cwd_redacted, "duration_ms": rec.duration_ms,
            "outcome_kind": "exited", "outcome_value": 0,
            "wait_scope": "supervised_child", "delivery": "completed",
            "wrapper_exit_code": 0, "deadline_enforced": false,
        })
    };
    let cargo = ToolKind::CargoWholeCommand;
    let mut changed = capture(cargo, &["cargo", "test", "--test", "untrusted"], 4200);
    changed["argv_correlation"] = 1.into();
    let corpus = [
        capture(
            cargo,
            &["cargo", "test", "--no-run", "-p", "build_only"],
            90_000,
        ),
        capture(ToolKind::Nextest, &["cargo", "nextest", "list"], 5200),
        capture(
            cargo,
            &["cargo", "test", "-p", "runs", "--", "--exact"],
            600,
        ),
        capture(
            cargo,
            &["/opt/bin/cargo", "+nightly", "test", "-qpruns"],
            300,
        ),
        capture(cargo, &["cargo", "test", "--", "--test", "unrelated"], 100),
        changed,
        capture(cargo, &["cargo test", "-p", "wrong"], 900),
    ]
    .map(|row| row.to_string())
    .join("\n");
    std::fs::write(root.join("invocations.ndjsonl"), corpus)?;
    let run = |file: &str, args: &[&str]| -> anyhow::Result<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .current_dir(root)
            .env("RCH_CONFIG_DIR", root)
            .env("RCH_SOCKET_PATH", root.join("absent.sock"))
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("RCH_JSON")
            .env_remove("RCH_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .args([
                "--no-self-healing",
                "advise",
                "--max-timings",
                "0",
                "--corpus",
                file,
            ])
            .args(args)
            .output()?;
        assert!(output.status.success(), "{args:?} {output:?}");
        Ok(String::from_utf8(output.stdout)?)
    };
    let plain = run("invocations.ndjsonl", &[])?;
    assert!(!root.join("Cargo.lock").try_exists()?);
    for field in [
        "3 test invocations (1000ms total)",
        "1 compile-only",
        "2 unclassified",
        "app::runs",
        "900 permille",
        "savings unknown",
    ] {
        assert!(plain.contains(field), "{plain}");
    }
    for doc in [
        serde_json::from_str(&run("invocations.ndjsonl", &["--json"])?)?,
        decode_toon(&run("invocations.ndjsonl", &["--format", "toon"])?)
            .context("invalid TOON advice report")?,
    ] {
        assert!(valid_envelope(&doc, "advise"), "{doc}");
        let summary = &doc["data"]["corpus_tests"];
        assert_eq!(summary["records_parsed"], 7);
        assert_eq!(summary["test_invocations"], 3);
        assert_eq!(summary["compile_only"], 1);
        assert_eq!(summary["unclassified_commands"], 2);
        assert_eq!(summary["malformed_lines"], 0);
        assert_eq!(summary["total_test_wall_ms"], 1000);
        let advice = doc["data"]["advice"].as_array().context("missing advice")?;
        let [row] = advice.as_slice() else {
            anyhow::bail!("expected a single dominant test label in {doc}");
        };
        assert_eq!(row["kind"], "dominating_tests");
        assert_eq!(row["subject"], "app::runs");
        assert_eq!(row["expected_saved_ms"], 0);
        assert!(
            row["evidence"][0]
                .as_str()
                .is_some_and(|s| s.contains("900 permille"))
        );
        assert!(
            row["non_claims"][0]
                .as_str()
                .is_some_and(|s| s.starts_with("NO_CLAIM_SAVINGS"))
        );
    }

    let request = |cwd: &str, selector: &str, ms| {
        let mut row = capture(cargo, &["cargo", "test", selector, "alpha"], ms);
        row["cwd_redacted"] = cwd.into();
        row
    };
    let a = "/private/red/app";
    let b = "/private/blue/app";
    let package = || request(a, "-p", 250);
    let nextest = |args: &[&str]| capture(ToolKind::Nextest, args, 250);
    let partition = || nextest(&["cargo", "nextest", "run", "--partition", "hash:1/2"]);
    for (file, first, second, expected) in [
        ("paths", package(), request(b, "-p", 250), false),
        ("roles", package(), request(a, "--test", 250), false),
        ("repeat", package(), request(a, "--package", 250), true),
        (
            "runner",
            capture(cargo, &["cargo", "test"], 250),
            nextest(&["cargo", "nextest", "run"]),
            false,
        ),
        (
            "partition",
            partition(),
            nextest(&["cargo", "nextest", "run", "--partition=hash:2/2"]),
            false,
        ),
        (
            "filter",
            nextest(&["cargo", "nextest", "run", "-E", "test(private)"]),
            nextest(&["cargo", "nextest", "run", "--filterset=test(other)"]),
            false,
        ),
        (
            "alias",
            partition(),
            nextest(&["cargo-nextest", "run", "--partition=hash:1/2"]),
            true,
        ),
    ] {
        let rows = [
            first,
            second,
            request("/private/green/web", "-p", 250),
            request("/private/grey/api", "-p", 250),
        ];
        std::fs::write(root.join(file), rows.map(|row| row.to_string()).join("\n"))?;
        let doc: serde_json::Value = serde_json::from_str(&run(file, &["--json"])?)?;
        let data = &doc["data"];
        assert_eq!(data["corpus_tests"]["total_test_wall_ms"], 1000, "{doc}");
        let advice = data["advice"].as_array().context("missing advice")?;
        assert_eq!(advice.len(), usize::from(expected), "{doc}");
        if expected {
            assert!(
                advice[0]["evidence"][0]
                    .to_string()
                    .contains("500 permille")
            );
            assert!(!advice[0].to_string().contains("hash:1/2"));
        }
    }
    let pair = [request(a, "-p", 450), request(b, "-p", 550)];
    let contents = pair.map(|row| row.to_string()).join("\n");
    std::fs::write(root.join("pair"), contents)?;
    let plain = run("pair", &[])?;
    assert_eq!(plain.matches("savings unknown").count(), 2, "{plain}");
    assert!(!plain.contains("/private/red"), "{plain}");
    for doc in [
        serde_json::from_str(&run("pair", &["--json"])?)?,
        decode_toon(&run("pair", &["--format", "toon"])?).context("invalid TOON pair")?,
    ] {
        let rows = doc["data"]["advice"].as_array().context("missing advice")?;
        assert_eq!(rows.len(), 2, "{doc}");
        assert_ne!(rows[0]["subject"], rows[1]["subject"]);
        for (group, ms) in [(1, 550), (2, 450)] {
            let name = format!("app::alpha [group {group}]");
            let row = rows
                .iter()
                .find(|row| row["subject"] == name)
                .context("missing group")?;
            assert!(plain.contains(&name));
            let evidence = &row["evidence"];
            assert!(evidence[0].to_string().contains(&format!("{ms} permille")));
            let ratio = format!("{ms}ms of 1000ms");
            assert!(evidence[1].to_string().contains(&ratio));
            assert_eq!(row["expected_saved_ms"], 0);
            assert!(!row.to_string().contains("/private/"));
        }
    }
    assert!(!root.join("Cargo.lock").try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn workers_policy_uses_the_current_project_for_both_mirror_and_probe() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::path::Path;

    let temp = tempfile::Builder::new().disable_cleanup(true).tempdir()?;
    let home = temp.path().canonicalize()?;
    let canonical = home.join("projects");
    let scratch = home.join("scratch");
    let nested = scratch.join("app/src");
    std::fs::create_dir_all(&nested)?;
    std::fs::create_dir_all(&canonical)?;
    std::fs::write(scratch.join("app/Cargo.toml"), "[workspace]\n")?;
    std::fs::write(
        home.join("config.toml"),
        format!(
            "[transfer]\nremote_base = '/data/shared'\n[path_topology]\ncanonical_root = {canonical:?}\n"
        ),
    )?;
    std::fs::write(
        home.join("workers.toml"),
        "[[workers]]\nid='w'\nhost='fixture.invalid'\nuser='fixture'\nidentity_file='missing'\n\
         enabled=false\nremote_base='/data/staging'\nmax_build_growth_gib=12\n",
    )?;
    // A compatible reply requires the actual SSH check to request the
    // worker's staging base for both roots. Never execute the payload.
    rch_common::testing::write_program(
        &home.join("ssh"),
        r#"#!/bin/sh
set -eu
case "$1" in
    -G) printf 'hostname none\nforkafterauthentication no\n'; exit 0 ;;
    -E) [ "$3" = -S ] && [ "$5" = -M ] || exit 91
        : > "$4"; exec sleep 15 ;;
esac
case " $* " in *" -O check "*) exit 0 ;; esac
request="$* $(cat)"
case "$request" in
    *"RCH_WORKER_POLICY_V1 absent"*) echo 'RCH_WORKER_POLICY_V1 absent' ;;
    *"rch-source-topology check /data/staging /data/staging --report-json"*)
        echo 'RCH_SOURCE_TOPOLOGY_CHECK_V1 {"canonical":"/data/staging","alias":"/data/staging","canonical_physical":"/data/staging","alias_physical":"/data/staging","outcome":"compatible"}' ;;
    *) exit 92 ;;
esac
"#,
        0o700,
    );
    let path = std::env::join_paths([home.as_path(), Path::new("/usr/bin"), Path::new("/bin")])?;
    let inspect = |cwd: &Path, root: Option<&Path>, json: bool| -> anyhow::Result<String> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
        command
            .env_clear()
            .env("HOME", &home)
            .env("RCH_CONFIG_DIR", &home)
            .env("PATH", &path)
            .current_dir(cwd)
            .args(["--no-self-healing", "workers", "policy", "w"]);
        if let Some(root) = root {
            command.env("RCH_CANONICAL_PROJECT_ROOT", root);
        }
        if json {
            command.arg("--json");
        }
        let output = command.output()?;
        assert!(output.status.success(), "{output:?}");
        Ok(String::from_utf8(output.stdout)?)
    };
    let report = |cwd: &Path, root: Option<&Path>| -> anyhow::Result<serde_json::Value> {
        let doc = serde_json::from_str(&inspect(cwd, root, true)?)?;
        assert!(valid_envelope(&doc, "workers policy"), "{doc}");
        Ok(doc["data"].clone())
    };
    let automatic = report(&nested, None)?;
    assert_eq!(automatic["ordinary_placement"], "off_root");
    assert_eq!(automatic["max_build_growth_gib"], 12);
    assert_eq!(automatic["source_topology"]["outcome"], "compatible");
    let mirror = automatic["mirror_root"]
        .as_str()
        .context("missing mirror")?;
    assert!(mirror.starts_with("/data/staging/offroot/"));
    assert_eq!(automatic, report(&nested, Some(&scratch))?);
    let plain = inspect(&nested, None, false)?;
    assert!(plain.contains(mirror));
    assert!(plain.contains("Configured growth cap: 12 GiB per build"));

    for data in [
        report(&canonical, None)?,
        report(&nested, Some(&canonical))?,
    ] {
        assert_eq!(data["ordinary_placement"], "canonical_mirror");
        assert_eq!(data["mirror_root"], serde_json::to_value(&canonical)?);
        assert_eq!(
            data["source_topology"]["topology"]["canonical_root"],
            data["mirror_root"]
        );
    }
    Ok(())
}

// =============================================================================
// Fleet GC Failure-Path Tests
// =============================================================================

#[cfg(target_os = "linux")]
#[test]
fn mirror_state_keeps_complete_reports_and_rejects_failed_or_misaddressed_scans() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let home = temp.path();
    let ssh = home.join("ssh");
    // Restrict the fixture to the read-only request. Do not execute arbitrary
    // shell fragments supplied by the dispatcher.
    std::fs::write(&ssh, r#"#!/bin/sh
while [ "$#" -gt 2 ]; do shift; done
request=$2
if [ "$request" = 'sh -s' ]; then request=$(cat); fi
case "$request" in
    *rch_wkr_locate*'cache-inventory mirror-state /data/projects'*) ;;
    *) exit 98 ;;
esac
case "$1" in
    fixture@ok.invalid) root=/data/projects ;;
    fixture@wrong.invalid) root=/different ;;
    fixture@old.invalid) root=/data/projects ;;
    *) exit 99 ;;
esac
printf '{"schema_version":1,"root":"%s","observed_at_unix":172801,"projects_scanned":1,"entries":[{"project":"crate","name":".ntm","allocated_bytes":8192,"newest_change_unix":1,"git_marker":true,"sbh_protected":false}]}\n' "$root"
if [ "$1" = fixture@old.invalid ]; then exit 74; fi
"#).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut workers = String::new();
    for id in ["ok", "wrong", "old"] {
        workers.push_str(&format!(
            "[[workers]]\nid = '{id}'\nhost = '{id}.invalid'\nuser = 'fixture'\nidentity_file = 'missing'\n"
        ));
    }
    std::fs::write(home.join("workers.toml"), workers).unwrap();
    std::fs::write(
        home.join("config.toml"),
        "[path_topology]\ncanonical_root = '/data/projects'\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rch"))
            .current_dir(home)
            .env_clear()
            .env("HOME", home)
            .env("RCH_CONFIG_DIR", home)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env(
                "PATH",
                std::env::join_paths([
                    home,
                    std::path::Path::new("/usr/bin"),
                    std::path::Path::new("/bin"),
                ])
                .unwrap(),
            )
            .args(["--no-self-healing", "workers", "stale-mirror-state"])
            .args(args)
            .output()
            .unwrap()
    };
    let plain = run(&["ok"]);
    assert!(plain.status.success(), "{plain:?}");
    let text = String::from_utf8(plain.stdout).unwrap();
    for field in [
        "8192 bytes",
        "2d",
        "crate/.ntm",
        ".git=true",
        ".sbh-protect=false",
    ] {
        assert!(text.contains(field), "{text}");
    }
    for args in [
        &["ok", "--json"][..],
        &["ok", "--format", "toon"],
        &["--all", "--json"],
        &["--all", "--format", "toon"],
    ] {
        let output = run(args);
        let partial = args.contains(&"--all");
        assert_eq!(output.status.code(), Some(i32::from(partial)), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let doc = if args.contains(&"toon") {
            decode_toon(&text).unwrap()
        } else {
            serde_json::from_str(&text).unwrap()
        };
        assert!(valid_envelope(&doc, "workers stale-mirror-state"), "{doc}");
        assert_eq!(doc["success"], !partial);
        assert_eq!(doc["data"]["partial"], partial);
        assert_eq!(doc["data"]["inventory_only"], true);
        let workers = doc["data"]["workers"].as_array().unwrap();
        assert_eq!(workers.len(), if partial { 3 } else { 1 });
        let complete = workers.iter().find(|row| row["id"] == "ok").unwrap();
        assert_eq!(complete["ok"], true);
        assert_eq!(complete["inventory"]["entries"][0]["allocated_bytes"], 8192);
        if partial {
            for (id, message) in [("wrong", "inventory header"), ("old", "exited 74")] {
                let result = workers.iter().find(|row| row["id"] == id).unwrap();
                assert_eq!(result["ok"], false);
                assert!(result["inventory"].is_null());
                assert!(result["error"].as_str().unwrap().contains(message));
            }
        }
    }
}

/// A denied descriptor census is a successful preview with a retained pool.
/// SSH diagnostics must never become evidence of availability.
#[cfg(target_os = "linux")]
#[test]
fn gc_reports_unreadable_processes_in_json_and_verbose_previews() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let home = root.path();
    let ssh = home.join("ssh");
    std::fs::write(
        &ssh,
        r#"#!/bin/sh
request="$* $(cat)"
case "$request" in
    *"source-claim-roots inventory"*) echo '{"schema_version":1,"roots":[]}'; exit 0 ;;
    *RCH_GC_GATES*)
        echo 'RCH_GC_ROOT resolved /data/projects'
        echo 'RCH_GC_GATES handles=0 handles_source=none procs=1'
        echo 'RCH_TARGET_ENTRY 1 2048 unknown free /data/projects/test/.rch-target-w-pool-2'
        echo 'RCH_GC_SKIP discovery behind:/data/projects/t/mnt /data/projects/t/mnt/p/.rch-target-w-pool-3'
        echo 'RCH_GC_CENSUS_BLOCKER {"pid":13,"comm":"(sd-pam)","error":"PermissionDenied"}' >&2
        echo 'RCH_GC_CENSUS_BLOCKER {"pid":0,"comm":"bad","error":"error"}' >&2
        echo 'RCH_GC_CENSUS_BLOCKER {"pid":' >&2 ;;
    *) echo 'RCH_GC_CLAIMS incomplete-handles' ;;
esac
echo 'RCH_GC_CENSUS_BLOCKER {"pid":7,"comm":"sshd-session","error":"PermissionDenied"}' >&2
"#,
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        home.join("workers.toml"),
        "[[workers]]\nid='w'\nhost='fixture.invalid'\nuser='fixture'\nidentity_file='missing'\n",
    )
    .unwrap();
    let path = std::env::join_paths([home, std::path::Path::new("/usr/bin")]).unwrap();
    let run = |flag: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", home)
            .env("RCH_CONFIG_DIR", home)
            .env("PATH", &path)
            .current_dir(home)
            .args(["--no-self-healing", "gc", "--dry-run"])
            .args(["--workers", "w", flag])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let json: serde_json::Value = serde_json::from_str(&run("--json")).unwrap();
    let worker = &json["data"]["workers"][0];
    assert_eq!(worker["gates"]["open_descriptors"], false);
    assert_eq!(worker["would_remove"], 0);
    assert_eq!(worker["dirs"][0]["verdict"], "keep");
    assert_eq!(
        worker["gates"]["open_descriptor_blockers"],
        serde_json::json!([
            {"pid":7,"comm":"sshd-session","error":"PermissionDenied"},
            {"pid":13,"comm":"(sd-pam)","error":"PermissionDenied"}
        ])
    );
    let path = "/data/projects/t/mnt/p/.rch-target-w-pool-3";
    let behind = "behind:/data/projects/t/mnt";
    assert_eq!(worker["dirs"].as_array().unwrap().len(), 1);
    assert_eq!(
        worker["skipped"],
        serde_json::json!([{"path": path, "trigger": "discovery", "reason": behind}])
    );
    let text = run("--verbose");
    let left_out = format!("left out [discovery] {path} — {behind}\n");
    assert!(text.contains(&left_out), "{text}");
    assert!(text.contains("pid=7 comm=\"sshd-session\""), "{text}");
    assert!(text.contains("pid=13 comm=\"(sd-pam)\""), "{text}");
    assert!(text.contains("gc-proc-references-v1"), "{text}");
}

/// Controlled SSH replies exercise the real CLI and both inventory reports.
/// A helper can write rows before failing. Only a completed root is usable.
#[cfg(target_os = "linux")]
#[test]
fn windows_inventory_keeps_complete_roots_and_identifies_helper_refusals() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let ssh = home.join("ssh");
    std::fs::write(
        &ssh,
        r#"#!/bin/sh
request=$(cat)
case "$request" in
    *"cache-inventory scan"*) ;;
    *) echo "unexpected command" >&2; exit 97 ;;
esac
case "$request" in
    *C:/rch*)
        if [ "$SCENARIO" != old ]; then
            echo 'RCH_GC_ROOT resolved C:/rch'
            echo 'RCH_GC_GATES handles=0 handles_source=unsupported procs=0'
            echo 'RCH_TARGET_ENTRY 1 2048 unknown unknown C:/rch/p/.rch-target-w-job-1'
            exit 0
        fi ;;
    *D:/extra*)
        if [ "$SCENARIO" = complete ]; then
            echo 'RCH_GC_ROOT resolved D:/extra'
            echo 'RCH_TARGET_ENTRY 1 8192 free free D:/extra/.rch-target-w-pool-2'
            exit 0
        fi ;;
    *) exit 98 ;;
esac
echo 'RCH_TARGET_ENTRY 1 8192 free free D:/extra/.rch-target-w-job-2'
echo 'SSH banner' >&2
echo 'RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: worker probe failed' >&2
exit 126
"#,
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        home.join("workers.toml"),
        r#"[[workers]]
id = "win"
host = "fixture.invalid"
user = "fixture"
identity_file = "missing"
os = "windows"
"#,
    )
    .unwrap();
    std::fs::write(
        home.join("config.toml"),
        "[remediation.pooled_target]\ngc_extra_roots = [\"D:/extra\"]\n",
    )
    .unwrap();
    let path = std::env::join_paths([
        home,
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/bin"),
    ])
    .unwrap();
    for args in [["gc", "--dry-run"], ["gc", "--apply"], ["cache", "status"]] {
        for scenario in ["old", "late", "complete"] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
            command
                .current_dir(home)
                .env_clear()
                .env("HOME", home)
                .env("RCH_CONFIG_DIR", home)
                .env("PATH", &path)
                .env("SCENARIO", scenario)
                .args(["--no-self-healing", "--json"])
                .args(args)
                .args(["--workers", "win", "--worker-timeout", "5"]);
            let output = command.output().unwrap();
            let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            let worker = &response["data"]["workers"][0];
            // Progress goes to stderr before the JSON report. Even if that
            // stream is full, the CLI must still deliver exactly one report.
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let blocked = command.stderr(full).output().unwrap();
            assert_eq!(blocked.status, output.status, "{args:?} {scenario}");
            let delivered: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
            assert_eq!(delivered["success"], response["success"]);
            assert_eq!(delivered["error"]["code"], response["error"]["code"]);
            let delivered_worker = &delivered["data"]["workers"][0];
            assert_eq!(delivered_worker["scanned_roots"], worker["scanned_roots"]);
            assert_eq!(delivered_worker["failed_root"], worker["failed_root"]);
            if scenario == "complete" {
                let apply = args[1] == "--apply";
                assert_eq!(output.status.success(), !apply, "{response}");
                assert_eq!(response["success"], !apply);
                assert_eq!(worker["scanned_roots"].as_array().unwrap().len(), 2);
                assert_eq!(worker["inventory_upgrade_required"], false);
                if apply {
                    assert_eq!(response["error"]["code"], "RCH-E215");
                }
                if args[0] == "gc" {
                    let dirs = worker["dirs"].as_array().unwrap();
                    assert_eq!(dirs.len(), 2);
                    assert!(dirs.iter().all(|dir| dir["verdict"] == "keep"));
                    assert_eq!(worker["would_remove"], 0);
                    assert_eq!(worker["removed"], 0);
                } else {
                    assert_eq!(worker["total_kb"], 10240);
                    assert_eq!(worker["reapable_kb"], 0);
                }
                continue;
            }
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(response["success"], false, "{response}");
            assert_eq!(response["error"]["code"], "RCH-E203", "{response}");
            assert!(
                response["error"]["remediation"]
                    .to_string()
                    .contains("cache-inventory probe")
            );
            assert_eq!(response["data"]["partial"], true);
            assert_eq!(worker["inventory_upgrade_required"], true);
            assert_eq!(worker["ok"], false);
            assert_eq!(worker["timed_out"], false);
            assert_eq!(worker["inventory_only"], true);
            assert!(!worker.to_string().contains(".rch-target-w-job-2"));
            if scenario == "old" {
                assert_eq!(worker["failed_root"], "C:/rch");
                assert_eq!(worker["scanned_roots"], serde_json::json!([]));
                continue;
            }
            assert_eq!(worker["partial"], true);
            assert_eq!(worker["failed_root"], "D:/extra");
            assert_eq!(worker["scanned_roots"].as_array().unwrap().len(), 1);
            let rows = if args[0] == "gc" {
                assert_eq!(worker["phase"], "enumerate");
                assert_eq!(worker["would_remove"], 0);
                assert_eq!(worker["removed"], 0);
                assert_eq!(worker["apply_outcome_unknown"], false);
                assert_eq!(worker["dirs"][0]["verdict"], "keep");
                &worker["dirs"]
            } else {
                assert_eq!(worker["total_kb"], 2048);
                assert_eq!(worker["reapable_kb"], 0);
                &worker["entries"]
            };
            assert_eq!(rows.as_array().unwrap().len(), 1);
            assert_eq!(rows[0]["kb"], 2048);
            assert_eq!(rows[0]["path"], "C:/rch/p/.rch-target-w-job-1");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gc_timeout_streams_progress_reaps_ssh_and_emits_one_machine_response() {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    struct GcChild(Child);
    impl Drop for GcChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // This executable is an explicit protocol/transport fixture. It does not
    // contact an SSH server or execute a collection command on any worker.
    // Apply-mode replies are synthetic metrics, not evidence of real removal.
    //
    // It answers the per-worker sequence `rch gc` sends today:
    // - source-root discovery first (2ee0d25e), answered at once with no
    //   extra roots so the slow worker's deadline lands in the phase under
    //   test, not in discovery;
    // - with --apply, enumeration and every collection batch run inside the
    //   rch-wkr recovery reserve (62d085da), whose payload is packed. The
    //   fixture cannot read it, so it answers wrapped calls in order:
    //   enumerate (101 entries), batch one (100 confirmed removals), then
    //   batch two hangs until the worker deadline.
    // Programs over the inline limit arrive on stdin (`sh -s`), so the
    // request is argv plus stdin.
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    let config = temp.path().join("config");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let ssh = bin.join("ssh");
    std::fs::write(
        &ssh,
        "#!/bin/sh\n\
         request=\"$* $(cat)\"\n\
         case \"$request\" in\n\
           *fixture-slow*) ;;\n\
           *)\n\
             printf 'controlled SSH connection failure\\n' >&2\n\
             exit 255\n\
             ;;\n\
         esac\n\
         case \"$request\" in\n\
           *'source-claim-roots inventory'*)\n\
             printf '{\"schema_version\":1,\"roots\":[]}\\n'\n\
             exit 0\n\
             ;;\n\
         esac\n\
         if [ \"$RCH_GC_FIXTURE_APPLY\" = 1 ]; then\n\
           case \"$request\" in\n\
             *'recovery-reserve gc '*)\n\
               calls=0\n\
               if [ -e \"$RCH_GC_FIXTURE_BATCH\" ]; then calls=$(cat \"$RCH_GC_FIXTURE_BATCH\"); fi\n\
               printf '%s\\n' \"$((calls + 1))\" > \"$RCH_GC_FIXTURE_BATCH\"\n\
               if [ \"$calls\" = 0 ]; then\n\
                 printf 'RCH_GC_ROOT resolved /tmp\\nRCH_GC_ROOT tmp /tmp\\nRCH_GC_GATES handles=1 handles_source=proc procs=1\\n'\n\
                 i=0\n\
                 while [ \"$i\" -le 100 ]; do\n\
                   printf 'RCH_TARGET_ENTRY 1 10 free free /tmp/rch_target_fixture_%s\\n' \"$i\"\n\
                   i=$((i + 1))\n\
                 done\n\
                 exit 0\n\
               fi\n\
               if [ \"$calls\" = 1 ]; then\n\
                 i=0\n\
                 while [ \"$i\" -lt 100 ]; do\n\
                   printf 'RCH_REAP_RM 10 ttl /tmp/rch_target_fixture_%s\\n' \"$i\"\n\
                   i=$((i + 1))\n\
                 done\n\
                 printf 'RCH_WORKER_REAP_METRICS removed=100 freed_kb=1000\\n'\n\
                 exit 0\n\
               fi\n\
               ;;\n\
           esac\n\
         fi\n\
         printf '%s\\n' \"$$\" > \"$RCH_GC_FIXTURE_PID_FILE\"\n\
         exec /bin/sleep 30\n",
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        config.join("config.toml"),
        "[self_healing]\nhook_starts_daemon = false\ndaemon_installs_hooks = false\n",
    )
    .unwrap();
    std::fs::write(
        config.join("workers.toml"),
        "[[workers]]\nid = \"slow\"\nhost = \"fixture-slow.invalid\"\nuser = \"fixture\"\nidentity_file = \"missing\"\n\
         [[workers]]\nid = \"fast\"\nhost = \"fixture-fast.invalid\"\nuser = \"fixture\"\nidentity_file = \"missing\"\n",
    )
    .unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();

    for (format, apply) in [
        ("json", false),
        ("toon", false),
        ("json", true),
        ("toon", true),
    ] {
        let pid_file = temp.path().join(format!("ssh-{format}-{apply}.pid"));
        let batch_file = temp.path().join(format!("batch-{format}-{apply}"));
        let mut child = GcChild(
            Command::new(env!("CARGO_BIN_EXE_rch"))
                .current_dir(temp.path())
                .env("HOME", temp.path())
                .env("XDG_CACHE_HOME", temp.path().join("cache"))
                .env("XDG_CONFIG_HOME", temp.path().join("xdg-config"))
                .env("RCH_CONFIG_DIR", &config)
                .env("RCH_GC_FIXTURE_PID_FILE", &pid_file)
                .env("RCH_GC_FIXTURE_APPLY", if apply { "1" } else { "0" })
                .env("RCH_GC_FIXTURE_BATCH", batch_file)
                .env("PATH", &path)
                .env("NO_COLOR", "1")
                .env("RCH_LOG_LEVEL", "error")
                .env_remove("RUST_LOG")
                .env_remove("RCH_LOG_FILE")
                .env_remove("RCH_JSON")
                .env_remove("RCH_OUTPUT_FORMAT")
                .env_remove("TOON_DEFAULT_FORMAT")
                .args([
                    "--no-self-healing",
                    "--json",
                    &format!("--format={format}"),
                    "gc",
                    // Discovery, enumeration and batch one, each a fork of
                    // the fixture with file IO, must fit before the deadline
                    // so that it lands in batch two. 2 s did not fit on an
                    // IO-saturated worker (2.1.44 and 2.1.46 gates).
                    "--worker-timeout=6",
                ])
                .args(apply.then_some("--apply"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let stdout_reader = std::thread::spawn(move || {
            let mut text = String::new();
            BufReader::new(stdout).read_to_string(&mut text).unwrap();
            text
        });
        let stderr = child.0.stderr.take().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let stderr_reader = std::thread::spawn(move || {
            let mut text = String::new();
            for line in BufReader::new(stderr).lines() {
                let line = line.unwrap();
                let _ = sender.send(line.clone());
                text.push_str(&line);
                text.push('\n');
            }
            text
        });

        let deadline = Instant::now() + Duration::from_secs(45);
        let mut fast_finished_while_running = false;
        while let Ok(line) = receiver.recv_timeout(Duration::from_secs(40)) {
            if line.starts_with("[rch gc] fast: failed:") {
                fast_finished_while_running = child.0.try_wait().unwrap().is_none();
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        drop(child); // Always clean up the CLI before assertions, even on failure.
        let stdout = stdout_reader.join().unwrap();
        let stderr = stderr_reader.join().unwrap();

        let pid = std::fs::read_to_string(&pid_file)
            .unwrap_or_else(|error| {
                panic!(
                    "slow SSH fixture missing ({format}, apply={apply}): {error}; status={status:?}; stdout={stdout}; stderr={stderr}"
                )
            })
            .trim()
            .parse::<u32>()
            .unwrap();
        let process_path = std::path::PathBuf::from(format!("/proc/{pid}"));
        let ssh_was_reaped = !process_path.exists();
        // A broken runner may leave our 30-second fixture alive. Let that
        // bounded fixture finish before reporting failure; never kill by a
        // potentially reused PID or leave an indefinite sleeper behind.
        let cleanup_deadline = Instant::now() + Duration::from_secs(31);
        while !ssh_was_reaped && process_path.exists() && Instant::now() < cleanup_deadline {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(status.is_some(), "GC exceeded its watchdog: {stderr}");
        assert_eq!(status.unwrap().code(), Some(1), "{stderr}");
        assert!(fast_finished_while_running, "buffered progress: {stderr}");
        let fast = stderr.find("[rch gc] fast: failed:").unwrap();
        let slow = stderr.find("[rch gc] slow: timed out:").unwrap();
        assert!(fast < slow, "slow worker blocked fast worker: {stderr}");
        assert!(ssh_was_reaped, "GC returned with SSH PID {pid} still alive");

        let json = if format == "toon" {
            toon_rust::toon_to_json(&stdout).unwrap()
        } else {
            stdout.clone()
        };
        // from_str rejects a second trailing response document.
        let value: serde_json::Value = serde_json::from_str(&json)
            .unwrap_or_else(|error| panic!("invalid {format} response: {error}: {stdout}"));
        assert_eq!(value["success"], false);
        assert_eq!(value["command"], "gc");
        assert_eq!(value["error"]["code"], "RCH-E104");
        assert_eq!(value["data"]["dry_run"], !apply);
        assert_eq!(value["data"]["applied"], apply);
        let workers = value["data"]["workers"].as_array().unwrap();
        assert_eq!(workers.len(), 2);
        let slow = workers.iter().find(|row| row["id"] == "slow").unwrap();
        let fast = workers.iter().find(|row| row["id"] == "fast").unwrap();
        assert_eq!(slow["timed_out"], true);
        assert_eq!(slow["apply_outcome_unknown"], apply);
        assert_eq!(slow["phase"], if apply { "collect" } else { "enumerate" });
        if apply {
            // These are confirmed replies from batch one. Batch two must not
            // erase them or claim its own unknown result as zero removals.
            assert_eq!(slow["removed"].as_f64(), Some(100.0));
            assert_eq!(slow["freed_kb"].as_f64(), Some(1000.0));
            assert_eq!(slow["entries"].as_array().unwrap().len(), 100);
            assert_eq!(
                slow["unknown_batch_paths"],
                serde_json::json!(["/tmp/rch_target_fixture_100"])
            );
            assert!(stderr.contains("unknown"), "{stderr}");
            assert!(stderr.contains("100 confirmed"), "{stderr}");
        }
        assert_eq!(fast["timed_out"], false);
        assert_eq!(fast["ok"], false);
    }
}

// =============================================================================
// Help and Version Tests
// =============================================================================

#[test]
fn test_rch_help_includes_description() {
    init_test_logging();
    crate::test_log!("TEST START: test_rch_help_includes_description");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--help")
        .output()
        .expect("Failed to run rch --help");

    assert!(output.status.success(), "rch --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "Remote Compilation Helper");
    crate::test_log!("TEST PASS: test_rch_help_includes_description");
}

#[test]
fn test_rch_version_output() {
    init_test_logging();
    crate::test_log!("TEST START: test_rch_version_output");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--version")
        .output()
        .expect("Failed to run rch --version");

    assert!(output.status.success(), "rch --version failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Version string should contain "rch" and a version number pattern
    assert_contains(&stdout, "rch");
    crate::test_log!("Version output: {}", stdout.trim());
    crate::test_log!("TEST PASS: test_rch_version_output");
}

#[test]
fn test_exec_refuses_non_compilation_local_fallback_when_remote_required() {
    init_test_logging();
    crate::test_log!(
        "TEST START: test_exec_refuses_non_compilation_local_fallback_when_remote_required"
    );

    for (command, reason) in [
        (
            &["echo", "should_not_run_locally"][..],
            "no compilation keyword",
        ),
        (
            &["cargo", "cargo", "test"][..],
            r#"cargo subcommand "cargo" not interceptable"#,
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env("RCH_REQUIRE_REMOTE", "1")
            .args(["exec", "--"])
            .args(command)
            .output()
            .expect("Failed to run rch exec non-compilation command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "RCH_REQUIRE_REMOTE=1 must fail closed for non-compilation exec commands"
        );
        assert!(
            stdout.trim().is_empty(),
            "non-compilation command must not execute locally; stdout={stdout:?}"
        );
        assert_contains(
            &stderr,
            "remote required; refusing local fallback [RCH-E301] (non-compilation command)",
        );
        assert_contains(
            &stderr,
            &format!("[RCH] {reason}; the same command will be refused every time"),
        );
    }

    crate::test_log!(
        "TEST PASS: test_exec_refuses_non_compilation_local_fallback_when_remote_required"
    );
}

#[test]
fn test_exec_refuses_shell_wrapped_cargo_without_local_fallback() {
    init_test_logging();
    crate::test_log!("TEST START: test_exec_refuses_shell_wrapped_cargo_without_local_fallback");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["exec", "--", "sh", "-c", "cargo build --release"])
        .output()
        .expect("Failed to run rch exec shell-wrapped cargo command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "shell-wrapped cargo must fail before either remote execution or local fallback"
    );
    assert!(stdout.trim().is_empty(), "stdout={stdout:?}");
    assert_contains(&stderr, "[RCH-E301] refusing shell-wrapped cargo command");
    assert_contains(&stderr, "invoke `rch exec -- cargo ...` directly");

    crate::test_log!("TEST PASS: test_exec_refuses_shell_wrapped_cargo_without_local_fallback");
}

// =============================================================================
// Subcommand Help Tests
// =============================================================================

#[test]
fn test_daemon_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_daemon_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["daemon", "--help"])
        .output()
        .expect("Failed to run rch daemon --help");

    assert!(output.status.success(), "rch daemon --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "daemon");
    crate::test_log!("TEST PASS: test_daemon_subcommand_help");
}

#[test]
fn test_workers_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_workers_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["workers", "--help"])
        .output()
        .expect("Failed to run rch workers --help");

    assert!(output.status.success(), "rch workers --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "workers");
    crate::test_log!("TEST PASS: test_workers_subcommand_help");
}

#[test]
fn test_config_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_config_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["config", "--help"])
        .output()
        .expect("Failed to run rch config --help");

    assert!(output.status.success(), "rch config --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "config");
    crate::test_log!("TEST PASS: test_config_subcommand_help");
}

#[test]
fn test_hook_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_hook_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["hook", "--help"])
        .output()
        .expect("Failed to run rch hook --help");

    assert!(output.status.success(), "rch hook --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "hook");
    crate::test_log!("TEST PASS: test_hook_subcommand_help");
}

#[test]
fn test_status_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_status_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["status", "--help"])
        .output()
        .expect("Failed to run rch status --help");

    assert!(output.status.success(), "rch status --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "status");
    crate::test_log!("TEST PASS: test_status_subcommand_help");
}

#[test]
fn test_diagnose_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_diagnose_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["diagnose", "--help"])
        .output()
        .expect("Failed to run rch diagnose --help");

    assert!(output.status.success(), "rch diagnose --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "diagnose");
    crate::test_log!("TEST PASS: test_diagnose_subcommand_help");
}

#[test]
fn test_doctor_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_doctor_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["doctor", "--help"])
        .output()
        .expect("Failed to run rch doctor --help");

    assert!(output.status.success(), "rch doctor --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "doctor");
    assert_contains(&stdout, "--reliability");
    assert_contains(&stdout, "--check-schemas");
    crate::test_log!("TEST PASS: test_doctor_subcommand_help");
}

#[test]
fn test_doctor_reliability_json_outputs_real_binary_response() {
    init_test_logging();
    crate::test_log!("TEST START: test_doctor_reliability_json_outputs_real_binary_response");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["doctor", "--reliability", "--check-schemas", "--json"])
        .output()
        .expect("Failed to run rch doctor --reliability --check-schemas --json");

    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("reliability doctor should output JSON");
    assert_eq!(
        parsed.pointer("/success").and_then(|value| value.as_bool()),
        Some(true)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let overall = parsed
        .pointer("/data/summary/overall")
        .and_then(|value| value.as_str())
        .expect("reliability doctor should report an overall verdict");
    let expected_exit = match overall {
        "healthy" => Some(0),
        "degraded" => Some(1),
        "failing" => Some(2),
        _ => None,
    };
    assert!(
        expected_exit.is_some(),
        "unexpected reliability verdict: {overall}"
    );
    assert_eq!(
        output.status.code(),
        expected_exit,
        "rch doctor --reliability should use the documented exit code for verdict {overall}; stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert_eq!(
        parsed
            .pointer("/data/schema_version")
            .and_then(|value| value.as_str()),
        Some(rch_common::schema_version(
            rch_common::SchemaComponent::DoctorReliability
        ))
    );
    assert_eq!(
        parsed
            .pointer("/data/mode")
            .and_then(|value| value.as_str()),
        Some("check")
    );

    let diagnostics = parsed
        .pointer("/data/diagnostics")
        .and_then(|value| value.as_array())
        .expect("reliability doctor data should include diagnostics");
    assert!(
        !diagnostics.is_empty(),
        "reliability doctor should report at least one diagnostic"
    );
    assert!(
        parsed
            .pointer("/data/remediation_plan")
            .and_then(|value| value.as_array())
            .is_some(),
        "reliability doctor data should include remediation_plan"
    );

    let categories = diagnostics
        .iter()
        .filter_map(|diagnostic| diagnostic.get("category").and_then(|value| value.as_str()))
        .collect::<Vec<_>>();
    for expected in [
        "topology",
        "repo_presence",
        "disk_pressure",
        "process_debt",
        "helper_compatibility",
        "rollout_posture",
        "schema_compatibility",
    ] {
        assert!(
            categories.contains(&expected),
            "missing reliability category {expected}; categories={categories:?}"
        );
    }

    crate::test_log!("TEST PASS: test_doctor_reliability_json_outputs_real_binary_response");
}

#[test]
fn test_doctor_handles_closed_stdout_pipe() {
    init_test_logging();
    crate::test_log!("TEST START: test_doctor_handles_closed_stdout_pipe");

    let output = Command::new("bash")
        .args([
            "-o",
            "pipefail",
            "-c",
            "\"$RCH_BIN\" doctor 2>&1 | head -20",
        ])
        .env("RCH_BIN", env!("CARGO_BIN_EXE_rch"))
        .output()
        .expect("Failed to run rch doctor pipe regression");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rch doctor should exit cleanly when stdout closes early; status={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        stdout,
        stderr
    );
    assert_contains(&stdout, "RCH Diagnostic Report");
    assert!(
        !stderr.contains("panicked") && !stderr.contains("core dumped"),
        "rch doctor should not report a panic or abort when piped to head; stderr:\n{stderr}"
    );
    crate::test_log!("TEST PASS: test_doctor_handles_closed_stdout_pipe");
}

#[test]
fn test_speedscore_subcommand_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_speedscore_subcommand_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["speedscore", "--help"])
        .output()
        .expect("Failed to run rch speedscore --help");

    assert!(output.status.success(), "rch speedscore --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_contains(&stdout, "speedscore");
    crate::test_log!("TEST PASS: test_speedscore_subcommand_help");
}

// =============================================================================
// Invalid Command Tests
// =============================================================================

#[test]
fn test_invalid_subcommand_fails() {
    init_test_logging();
    crate::test_log!("TEST START: test_invalid_subcommand_fails");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("nonexistent-command")
        .output()
        .expect("Failed to run rch nonexistent-command");

    assert!(
        !output.status.success(),
        "Expected failure for invalid subcommand"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should contain error message about unrecognized command
    assert!(
        stderr.contains("error") || stderr.contains("unrecognized"),
        "Expected error message in stderr: {}",
        stderr
    );
    crate::test_log!("TEST PASS: test_invalid_subcommand_fails");
}

#[test]
fn test_invalid_flag_fails() {
    init_test_logging();
    crate::test_log!("TEST START: test_invalid_flag_fails");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--nonexistent-flag")
        .output()
        .expect("Failed to run rch --nonexistent-flag");

    assert!(
        !output.status.success(),
        "Expected failure for invalid flag"
    );
    crate::test_log!("TEST PASS: test_invalid_flag_fails");
}

// =============================================================================
// Global Flag Tests
// =============================================================================

#[test]
fn test_global_verbose_flag_accepted() {
    init_test_logging();
    crate::test_log!("TEST START: test_global_verbose_flag_accepted");

    // --verbose should be accepted with --help (doesn't actually run command)
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--verbose", "--help"])
        .output()
        .expect("Failed to run rch --verbose --help");

    assert!(output.status.success(), "rch --verbose --help failed");
    crate::test_log!("TEST PASS: test_global_verbose_flag_accepted");
}

#[test]
fn test_global_quiet_flag_accepted() {
    init_test_logging();
    crate::test_log!("TEST START: test_global_quiet_flag_accepted");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--quiet", "--help"])
        .output()
        .expect("Failed to run rch --quiet --help");

    assert!(output.status.success(), "rch --quiet --help failed");
    crate::test_log!("TEST PASS: test_global_quiet_flag_accepted");
}

#[test]
fn test_global_json_flag_accepted() {
    init_test_logging();
    crate::test_log!("TEST START: test_global_json_flag_accepted");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--json", "--help"])
        .output()
        .expect("Failed to run rch --json --help");

    assert!(output.status.success(), "rch --json --help failed");
    crate::test_log!("TEST PASS: test_global_json_flag_accepted");
}

#[test]
fn test_global_color_flag_accepted() -> Result<(), Box<dyn std::error::Error>> {
    init_test_logging();
    crate::test_log!("TEST START: test_global_color_flag_accepted");

    for mode in ["auto", "always", "never"] {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .args(["--color", mode, "--help"])
            .output()?;

        assert!(
            output.status.success(),
            "rch --color {} --help failed",
            mode
        );
    }
    crate::test_log!("TEST PASS: test_global_color_flag_accepted");
    Ok(())
}

#[test]
fn tracing_color_preserves_early_diagnostics_and_machine_responses() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let run = |style: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("RUST_LOG", "info")
            .env("RCH_LOG_FORMAT", style)
            .arg("--no-self-healing");
        cmd
    };
    for style in ["pretty", "compact", "json"] {
        for (flag, env, value, colored) in [
            ("--color=auto", "TERM", "xterm", false),
            ("--color=auto", "NO_COLOR", "", false),
            ("--color=auto", "FORCE_COLOR", "0", false),
            ("--no-color", "FORCE_COLOR", "1", false),
            ("--color=never", "FORCE_COLOR", "1", false),
            ("--color=always", "NO_COLOR", "1", true),
            ("--color=auto", "FORCE_COLOR", "1", true),
        ] {
            let out = run(style)
                .env(env, value)
                .args([flag, "--json", "doctor", "--runbook-list"])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(doc["success"], true);
            let log = String::from_utf8(out.stderr).unwrap();
            assert!(log.contains("CLI self-healing overrides active"), "{log}");
            assert!(log.contains("doctor.runbook.listed"), "{log}");
            assert_eq!(
                log.contains('\x1b'),
                colored && style != "json",
                "{flag} {env}={value} {style}: {log}"
            );
            if style == "json" {
                for line in log.lines() {
                    let _: serde_json::Value = serde_json::from_str(line).unwrap();
                }
            }
        }
        let out = run(style)
            .env("FORCE_COLOR", "1")
            .args(["--no-color", "doctor", "--runbook=RCH-R999"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let log = String::from_utf8(out.stderr).unwrap();
        assert!(
            log.contains("RCH-R999") && log.contains("--runbook-list"),
            "{log}"
        );
        assert!(!log.contains('\x1b'), "{log}");
    }

    let logs = home.path().join("logs");
    let out = run("json")
        .env("RCH_LOG_FILE", logs.join("rch.log"))
        .args(["--color=always", "--json", "doctor", "--runbook-list"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let mut listed = false;
    for entry in std::fs::read_dir(logs).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains('\x1b'));
        for line in text.lines() {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            listed |= event["fields"]["message"] == "doctor.runbook.listed";
        }
    }
    assert!(listed, "rolling file missed the runbook event");
}

#[cfg(unix)]
#[test]
fn tracing_color_leaves_child_bytes_and_fast_passthrough_alone() {
    use std::io::Write;
    use std::process::Stdio;

    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(home.path());
        cmd
    };
    let out = command()
        .env("RUST_LOG", "off")
        .args([
            "--no-color",
            "exec",
            "--",
            "sh",
            "-c",
            r"printf '\033[32mout\033[0m\n'; printf '\033[31merr\033[0m\n' >&2; exit 42",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{out:?}");
    assert_eq!(out.stdout, b"\x1b[32mout\x1b[0m\n");
    assert_eq!(out.stderr, b"\x1b[31merr\x1b[0m\n");

    let logs = home.path().join("hook-logs");
    let mut hook = command()
        .env("RCH_LOG_FILE", logs.join("rch.log"))
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    hook.stdin
        .take()
        .unwrap()
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"pwd"}}"#)
        .unwrap();
    let out = hook.wait_with_output().unwrap();
    assert!(
        out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
        "{out:?}"
    );
    assert!(!logs.exists(), "passthrough initialized the log appender");
}

#[test]
fn test_global_format_flag_accepted() -> Result<(), Box<dyn std::error::Error>> {
    init_test_logging();
    crate::test_log!("TEST START: test_global_format_flag_accepted");

    for format in ["json", "toon"] {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .args(["--format", format, "--help"])
            .output()?;

        assert!(
            output.status.success(),
            "rch --format {} --help failed",
            format
        );
    }
    crate::test_log!("TEST PASS: test_global_format_flag_accepted");
    Ok(())
}

// =============================================================================
// Diagnose Command Tests
// =============================================================================

#[test]
fn test_diagnose_cargo_build_command() {
    init_test_logging();
    crate::test_log!("TEST START: test_diagnose_cargo_build_command");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["diagnose", "cargo", "build", "--release"])
        .output()
        .expect("Failed to run rch diagnose cargo build --release");

    // Command should succeed (even without daemon running, it can classify)
    // It may fail if daemon is not running, but parsing should work
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    crate::test_log!("stdout: {}", stdout);
    crate::test_log!("stderr: {}", stderr);

    // The command should at least attempt to classify
    crate::test_log!("TEST PASS: test_diagnose_cargo_build_command");
}

#[test]
fn test_diagnose_quoted_command() {
    init_test_logging();
    crate::test_log!("TEST START: test_diagnose_quoted_command");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["diagnose", "cargo build --release"])
        .output()
        .expect("Failed to run rch diagnose 'cargo build --release'");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    crate::test_log!("stdout: {}", stdout);
    crate::test_log!("stderr: {}", stderr);

    crate::test_log!("TEST PASS: test_diagnose_quoted_command");
}

#[test]
fn test_diagnose_non_compilation_command() {
    init_test_logging();
    crate::test_log!("TEST START: test_diagnose_non_compilation_command");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["diagnose", "ls", "-la"])
        .output()
        .expect("Failed to run rch diagnose ls -la");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    crate::test_log!("stdout: {}", stdout);
    crate::test_log!("stderr: {}", stderr);

    crate::test_log!("TEST PASS: test_diagnose_non_compilation_command");
}

#[test]
fn test_diagnose_json_output() {
    init_test_logging();
    crate::test_log!("TEST START: test_diagnose_json_output");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--json", "diagnose", "cargo", "build"])
        .output()
        .expect("Failed to run rch --json diagnose cargo build");

    let stdout = String::from_utf8_lossy(&output.stdout);
    crate::test_log!("JSON output: {}", stdout);

    // If output is non-empty, it should be valid JSON structure
    if !stdout.trim().is_empty() {
        // Basic check that it looks like JSON (starts with { or [)
        let trimmed = stdout.trim();
        assert!(
            trimmed.starts_with('{') || trimmed.starts_with('['),
            "Expected JSON output to start with {{ or [, got: {}",
            &trimmed[..trimmed.len().min(100)]
        );
    }

    crate::test_log!("TEST PASS: test_diagnose_json_output");
}

/// bd-0uh10: for one shell command line, `diagnose` and `admit` say what the
/// hook does with it, and `exec` never passes an operator to a program.
#[cfg(unix)]
#[test]
fn diagnose_and_admit_agree_with_the_hook_about_shell_command_lines() {
    use serde_json::{Value, json};
    use std::io::Write;
    use std::process::Stdio;

    init_test_logging();
    let home = tempfile::Builder::new()
        .prefix("rch-lines-")
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let bin = home.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(home.path().join("app")).unwrap();
    for tool in ["cargo", "bun"] {
        rch_common::testing::write_program(
            &bin.join(tool),
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOME/calls\"\nexit 99\n",
            0o700,
        );
    }
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let run = |args: &[&str], input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", &path)
            .env("RCH_SOCKET_PATH", home.path().join("no-daemon.sock"))
            .env("RCH_CANONICAL_PROJECT_ROOT", home.path())
            .current_dir(home.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let data = |args: &[&str]| -> Value {
        let output = run(&[&["--no-self-healing", "--json"], args].concat(), "");
        let document: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{args:?}: {error}: {output:?}"));
        assert_eq!(document["success"], true, "{args:?}: {document}");
        document["data"].clone()
    };
    let hook = |line: &str| -> Value {
        let request = json!({"tool_name": "Bash", "tool_input": {"command": line}});
        let output = run(&[], &request.to_string());
        assert!(output.status.success(), "{line}: {output:?}");
        if output.stdout.is_empty() {
            return Value::Null;
        }
        let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
        answer["hookSpecificOutput"].clone()
    };

    // The line, whether it goes to a worker, and the operator that keeps
    // `rch exec` from taking it as one argument.
    for (line, offloaded, operator) in [
        // The examples in README, "How RCH reads a shell command".
        ("printf '%s' 'cargo check'", false, ""),
        ("RUST_BACKTRACE=1 cargo test --lib", true, ""),
        ("cargo clean", false, ""),
        ("cargo check --lib 2>&1 | head -n 20", true, ">&"),
        ("cat input | cargo test", false, "|"),
        ("cargo test --lib", true, ""),
        ("cargo build > log.txt", true, ">"),
        ("cargo build | tee log.txt", true, "|"),
        ("cargo build &", true, "&"),
        // Other output filters and redirects that stay on this machine.
        ("cargo build 2>&1", true, ">&"),
        ("cargo build > log.txt 2>&1", true, ">"),
        ("cargo build 2>&1 | tail -5", true, ">&"),
        ("cargo build 2>&1 | tee log.txt", true, ">&"),
        // Chains.
        ("cd app && cargo build", true, "&&"),
        ("cargo build && cargo test", true, "&&"),
        ("bun test && echo done", true, "&&"),
        // Other lists, and a pipeline with several readers.
        ("cd app && cargo build 2>&1 | tail -5", true, "&&"),
        ("cargo build || true", true, "||"),
        ("cargo build; echo done", true, ";"),
        ("cd app\ncargo build > log.txt\ncargo test", true, "\\n"),
        ("cargo build | grep warning | wc -l", true, "|"),
        // Everything else keeps the whole line local.
        ("cargo build | xargs rm", false, "|"),
        ("cargo test < input.txt", false, "<"),
        ("(cargo build)", false, "("),
        ("echo $(cargo build)", false, "("),
        // A quoted operator is an argument.
        ("cargo test -- 'a|b'", true, ""),
        ("cargo test -- \"a && b\"", true, ""),
        // A question about this machine's tools: a worker would answer for its
        // own. A verbose compile is a build wherever -v stands.
        ("rustc --print sysroot", false, ""),
        ("rustc --print=sysroot", false, ""),
        ("make -C sub --help", false, ""),
        ("gcc -v", false, ""),
        ("clang \"--help\"", false, ""),
        ("cargo +nightly test -h", false, ""),
        ("cargo test -- --help", true, ""),
        ("gcc -v -c hi.c", true, ""),
        ("gcc -c hi.c -v", true, ""),
        ("clang -v -c hi.c", true, ""),
    ] {
        let answer = hook(line);
        let rewritten = &answer["updatedInput"]["command"];
        let diagnosis = data(&["diagnose", line]);
        let admission = data(&["admit", line]);
        crate::test_log!(
            "{line:?}: hook={rewritten} normalized={} intercept={} reason={} hook_runs={} admit={} ({})",
            diagnosis["normalized_command"],
            diagnosis["decision"]["would_intercept"],
            diagnosis["classification"]["reason"],
            diagnosis["hook_runs"],
            admission["recommendation"],
            admission["detail"]
        );
        assert_eq!(rewritten.is_string(), offloaded, "hook, {line}: {answer}");
        assert_eq!(
            diagnosis["decision"]["would_intercept"], offloaded,
            "diagnose, {line}: {diagnosis}"
        );
        assert_eq!(
            admission["is_compilation"], offloaded,
            "admit, {line}: {admission}"
        );
        if operator.is_empty() {
            assert_eq!(diagnosis["hook_runs"], Value::Null, "{line}");
            continue;
        }
        assert_eq!(diagnosis["command"], line);
        assert_eq!(&diagnosis["hook_runs"], rewritten, "{line}");

        let output = run(&["--no-self-healing", "--json", "exec", "--", line], "");
        assert_eq!(output.status.code(), Some(1), "{line}: {output:?}");
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["outcome"], "refused", "{line}: {envelope}");
        assert_eq!(envelope["error_code"], "RCH-E301", "{line}: {envelope}");
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            message.contains(&format!("refusing `{operator}`")),
            "{line}: {message}"
        );
    }
    let calls = std::fs::read_to_string(home.path().join("calls")).unwrap_or_default();
    assert!(
        !calls.contains("build") && !calls.contains("test"),
        "a program was started: {calls}"
    );

    // The caller's shell has read the operators of separate arguments.
    let literal = data(&["diagnose", "cargo", "build", "|", "xargs", "rm"]);
    assert_eq!(literal["command"], "cargo build '|' xargs rm");
    assert_eq!(literal["decision"]["would_intercept"], true, "{literal}");

    // The hook refuses a build that must run on a worker but can't.
    let strict = "RCH_REQUIRE_REMOTE=1 cargo build | xargs rm";
    assert_eq!(hook(strict)["permissionDecision"], "deny");
    assert_eq!(data(&["admit", strict])["recommendation"], "defer");

    // No worker gets a build whose toolchain exec can't tell. Without a worker
    // it runs here, unless the caller forbids that (bd-tmo7w).
    let opaque = ["--", "sudo", "cargo", "build"];
    for (options, recommendation) in [
        (&["admit"][..], "local"),
        (&["admit", "--require-remote"], "defer"),
    ] {
        let answer = data(&[options, &opaque].concat());
        assert_eq!(answer["recommendation"], recommendation, "{answer}");
        assert_eq!(answer["observation"], "not_needed", "{answer}");
        assert_contains(answer["detail"].as_str().unwrap(), "because of `sudo`;");
    }
}

// =============================================================================
// Workers Subcommand Tests
// =============================================================================

#[test]
fn test_workers_list_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_workers_list_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["workers", "list", "--help"])
        .output()
        .expect("Failed to run rch workers list --help");

    assert!(output.status.success(), "rch workers list --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "list");
    crate::test_log!("TEST PASS: test_workers_list_help");
}

#[test]
fn test_workers_probe_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_workers_probe_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["workers", "probe", "--help"])
        .output()
        .expect("Failed to run rch workers probe --help");

    assert!(output.status.success(), "rch workers probe --help failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "probe");
    crate::test_log!("TEST PASS: test_workers_probe_help");
}

#[test]
fn test_workers_capabilities_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_workers_capabilities_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["workers", "capabilities", "--help"])
        .output()
        .expect("Failed to run rch workers capabilities --help");

    assert!(
        output.status.success(),
        "rch workers capabilities --help failed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "capabilities");
    crate::test_log!("TEST PASS: test_workers_capabilities_help");
}

// =============================================================================
// Daemon Subcommand Tests
// =============================================================================

#[test]
fn test_daemon_start_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_daemon_start_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["daemon", "start", "--help"])
        .output()
        .expect("Failed to run rch daemon start --help");

    assert!(output.status.success(), "rch daemon start --help failed");
    crate::test_log!("TEST PASS: test_daemon_start_help");
}

#[test]
fn test_daemon_status_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_daemon_status_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["daemon", "status", "--help"])
        .output()
        .expect("Failed to run rch daemon status --help");

    assert!(output.status.success(), "rch daemon status --help failed");
    crate::test_log!("TEST PASS: test_daemon_status_help");
}

// =============================================================================
// Config Subcommand Tests
// =============================================================================

#[test]
fn test_config_show_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_config_show_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["config", "show", "--help"])
        .output()
        .expect("Failed to run rch config show --help");

    assert!(output.status.success(), "rch config show --help failed");
    crate::test_log!("TEST PASS: test_config_show_help");
}

#[test]
fn test_config_validate_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_config_validate_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["config", "validate", "--help"])
        .output()
        .expect("Failed to run rch config validate --help");

    assert!(output.status.success(), "rch config validate --help failed");
    crate::test_log!("TEST PASS: test_config_validate_help");
}

// =============================================================================
// Error Catalog Command Tests
// =============================================================================

#[test]
fn test_error_list_unknown_category_fails() {
    init_test_logging();
    crate::test_log!("TEST START: test_error_list_unknown_category_fails");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["error", "list", "--category", "nonexistent_category"])
        .output()
        .expect("Failed to run rch error list");

    assert_eq!(
        output.status.code(),
        Some(2),
        "unknown category should be a usage error"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_contains(&stderr, "Unknown error category");
    assert_contains(&stderr, "disk_pressure");
    crate::test_log!("TEST PASS: test_error_list_unknown_category_fails");
}

#[test]
fn test_error_list_unknown_category_json_fails_with_remediation() {
    init_test_logging();
    crate::test_log!("TEST START: test_error_list_unknown_category_json_fails_with_remediation");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args([
            "error",
            "list",
            "--category",
            "nonexistent_category",
            "--json",
        ])
        .output()
        .expect("Failed to run rch error list --json");

    assert_eq!(
        output.status.code(),
        Some(2),
        "unknown category should be a usage error"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_contains(&stdout, "\"success\": false");
    assert_contains(&stdout, "\"known_categories\"");
    assert_contains(&stdout, "nonexistent_category");
    crate::test_log!("TEST PASS: test_error_list_unknown_category_json_fails_with_remediation");
}

// =============================================================================
// Hook Subcommand Tests
// =============================================================================

#[test]
fn test_hook_install_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_hook_install_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["hook", "install", "--help"])
        .output()
        .expect("Failed to run rch hook install --help");

    assert!(output.status.success(), "rch hook install --help failed");
    crate::test_log!("TEST PASS: test_hook_install_help");
}

#[test]
fn test_hook_uninstall_help() {
    init_test_logging();
    crate::test_log!("TEST START: test_hook_uninstall_help");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["hook", "uninstall", "--help"])
        .output()
        .expect("Failed to run rch hook uninstall --help");

    assert!(output.status.success(), "rch hook uninstall --help failed");
    crate::test_log!("TEST PASS: test_hook_uninstall_help");
}

// =============================================================================
// Short Alias Tests
// =============================================================================

#[test]
fn test_short_verbose_flag() {
    init_test_logging();
    crate::test_log!("TEST START: test_short_verbose_flag");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["-v", "--help"])
        .output()
        .expect("Failed to run rch -v --help");

    assert!(output.status.success(), "rch -v --help failed");
    crate::test_log!("TEST PASS: test_short_verbose_flag");
}

#[test]
fn test_short_quiet_flag() {
    init_test_logging();
    crate::test_log!("TEST START: test_short_quiet_flag");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["-q", "--help"])
        .output()
        .expect("Failed to run rch -q --help");

    assert!(output.status.success(), "rch -q --help failed");
    crate::test_log!("TEST PASS: test_short_quiet_flag");
}

// =============================================================================
// Environment Variable Tests
// =============================================================================

#[test]
fn test_rch_verbose_env_var() {
    init_test_logging();
    crate::test_log!("TEST START: test_rch_verbose_env_var");

    // RCH_VERBOSE environment variable should be respected
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env("RCH_VERBOSE", "true")
        .arg("--help")
        .output()
        .expect("Failed to run rch with RCH_VERBOSE=true");

    assert!(
        output.status.success(),
        "rch with RCH_VERBOSE=true --help failed"
    );
    crate::test_log!("TEST PASS: test_rch_verbose_env_var");
}

#[test]
fn test_rch_output_format_env_var() {
    init_test_logging();
    crate::test_log!("TEST START: test_rch_output_format_env_var");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env("RCH_OUTPUT_FORMAT", "json")
        .arg("--help")
        .output()
        .expect("Failed to run rch with RCH_OUTPUT_FORMAT=json");

    assert!(
        output.status.success(),
        "rch with RCH_OUTPUT_FORMAT=json --help failed"
    );
    crate::test_log!("TEST PASS: test_rch_output_format_env_var");
}

// =============================================================================
// Machine Discovery Flags Tests (--help-json, --capabilities)
// =============================================================================

#[test]
fn test_help_json_outputs_valid_json() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_outputs_valid_json");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--help-json")
        .output()
        .expect("Failed to run rch --help-json");

    assert!(output.status.success(), "rch --help-json failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Should be valid JSON
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--help-json should output valid JSON");

    // Should have expected structure
    assert!(parsed.get("name").is_some(), "Missing 'name' field");
    assert!(
        parsed.get("subcommands").is_some(),
        "Missing 'subcommands' field"
    );
    assert!(parsed.get("version").is_some(), "Missing 'version' field");

    crate::test_log!("TEST PASS: test_help_json_outputs_valid_json");
}

#[test]
fn test_help_json_with_subcommand() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_with_subcommand");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--help-json", "workers"])
        .output()
        .expect("Failed to run rch --help-json workers");

    assert!(output.status.success(), "rch --help-json workers failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--help-json workers should output valid JSON");

    // Should be for the workers subcommand
    assert_eq!(
        parsed.get("name").and_then(|v| v.as_str()),
        Some("workers"),
        "Should be 'workers' subcommand"
    );

    // Should have nested subcommands
    let subcommands = parsed.get("subcommands").and_then(|v| v.as_array());
    assert!(subcommands.is_some(), "workers should have subcommands");
    assert!(
        !subcommands.unwrap().is_empty(),
        "workers should have subcommands"
    );

    crate::test_log!("TEST PASS: test_help_json_with_subcommand");
}

#[test]
fn test_help_json_nested_subcommand_includes_arguments() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_nested_subcommand_includes_arguments");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--help-json", "workers/list"])
        .output()
        .expect("Failed to run rch --help-json workers/list");

    assert!(
        output.status.success(),
        "rch --help-json workers/list failed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--help-json workers/list should output valid JSON");

    assert_eq!(
        parsed.get("name").and_then(|v| v.as_str()),
        Some("list"),
        "Should be the workers list subcommand"
    );

    let arg_names: Vec<&str> = parsed
        .get("arguments")
        .and_then(|v| v.as_array())
        .expect("nested help should include an arguments array")
        .iter()
        .filter_map(|arg| arg.get("name").and_then(|v| v.as_str()))
        .collect();

    assert!(
        arg_names.contains(&"speedscore"),
        "workers/list help-json should expose the --speedscore flag"
    );

    crate::test_log!("TEST PASS: test_help_json_nested_subcommand_includes_arguments");
}

#[test]
fn test_help_json_space_separated_nested_subcommand_path() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_space_separated_nested_subcommand_path");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--help-json", "workers", "list"])
        .output()
        .expect("Failed to run rch --help-json workers list");

    assert!(
        output.status.success(),
        "rch --help-json workers list failed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--help-json workers list should output valid JSON");

    assert_eq!(parsed.get("name").and_then(|v| v.as_str()), Some("list"));

    crate::test_log!("TEST PASS: test_help_json_space_separated_nested_subcommand_path");
}

#[test]
fn test_help_json_resolves_subcommand_alias() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_resolves_subcommand_alias");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--help-json", "tui"])
        .output()
        .expect("Failed to run rch --help-json tui");

    assert!(output.status.success(), "rch --help-json tui failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--help-json tui should output valid JSON");

    assert_eq!(
        parsed.get("name").and_then(|v| v.as_str()),
        Some("dashboard")
    );

    crate::test_log!("TEST PASS: test_help_json_resolves_subcommand_alias");
}

#[test]
fn test_capabilities_outputs_valid_json() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_outputs_valid_json");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--capabilities")
        .output()
        .expect("Failed to run rch --capabilities");

    assert!(output.status.success(), "rch --capabilities failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--capabilities should output valid JSON");

    // Should have expected structure
    assert!(parsed.get("version").is_some(), "Missing 'version' field");
    assert!(parsed.get("runtimes").is_some(), "Missing 'runtimes' field");
    assert!(parsed.get("commands").is_some(), "Missing 'commands' field");
    assert_client_features(&parsed);

    crate::test_log!("TEST PASS: test_capabilities_outputs_valid_json");
}

fn assert_client_features(data: &serde_json::Value) {
    let features = data["features"].as_array().expect("feature list");
    for (name, enabled) in [
        ("client-project-id", true),
        ("client-rchignore", true),
        ("client-source-transfer", cfg!(unix)),
        ("client-force-invalidation", cfg!(unix)),
        ("client-remote-execution", cfg!(unix)),
        ("client-result-delivery", cfg!(unix)),
        ("client-artifact-manifest", false),
    ] {
        let matches = features
            .iter()
            .filter(|entry| entry["name"] == name)
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1, "{name}");
        assert_eq!(matches[0]["enabled"], enabled, "{name}");
    }
}

fn exec_profile_cli(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
    cmd.env("RCH_CONFIG_DIR", home)
        .env("RCH_STATE_HOME", home)
        .env("RCH_REQUIRE_REMOTE", "0")
        .env("RCH_NO_UPDATE_CHECK", "1")
        .env_remove("RCH_CARGO_JSON_STDOUT")
        .env_remove("RCH_FORCE_REMOTE")
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .current_dir(home);
    cmd
}

#[cfg(any(unix, windows))]
#[test]
fn local_exec_receipts_match_the_installed_schema_and_preserve_exit_status() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let cli = || exec_profile_cli(home.path());
    let schema = cli().args(["--schema", "exec"]).output().unwrap();
    assert!(schema.status.success(), "{schema:?}");
    let schema = serde_json::from_slice(&schema.stdout).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for format in ["--json", "--format=toon"] {
        for (command, code) in [(["echo", "rch-local-marker"], 0), (["exit", "103"], 103)] {
            let run = cli()
                .args([format, "--quiet", "exec", "--"])
                .args(command)
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(code), "{run:?}");
            let receipt = if format == "--json" {
                serde_json::from_slice(&run.stdout).unwrap()
            } else {
                decode_toon(std::str::from_utf8(&run.stdout).unwrap()).unwrap()
            };
            validator.validate(&receipt).unwrap();
            assert_eq!(receipt["command"], command.join(" "));
            assert_eq!(receipt["location"], "local");
            assert_eq!(receipt["outcome"], "completed");
            assert_eq!(receipt["remote_exit_code"], code);
            assert!(receipt.get("worker_id").is_none());
            if code == 0 {
                assert!(
                    String::from_utf8_lossy(&run.stderr)
                        .lines()
                        .any(|line| line.trim() == "rch-local-marker"),
                    "{run:?}"
                );
            }
            #[cfg(not(unix))]
            {
                for (field, value) in [
                    ("location", "remote"),
                    ("outcome", "synced"),
                    ("worker_id", "unavailable"),
                ] {
                    let mut unsupported = receipt.clone();
                    unsupported[field] = value.into();
                    assert!(!validator.is_valid(&unsupported), "{unsupported}");
                }
            }
        }
    }
}

#[cfg(not(unix))]
#[test]
fn utility_client_refuses_remote_jobs_and_force_sync_without_a_worker() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let cli = || exec_profile_cli(home.path());
    let run = |args: &[&str]| {
        cli()
            .args(["--no-self-healing", "--json"])
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["admit", "--job", "--", "echo", "test"]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["data"]["recommendation"], "defer");
    assert_eq!(report["data"]["observation"], "not_needed");
    assert!(report["data"].get("selection").is_none());
    let schema = cli().args(["--schema", "exec"]).output().unwrap();
    assert!(schema.status.success(), "{schema:?}");
    let schema = serde_json::from_slice(&schema.stdout).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for args in [
        &["exec", "--job", "--", "echo", "test"][..],
        &["exec", "--require-remote", "--", "echo", "test"],
        &["exec", "--", "env", "RCH_REQUIRE_REMOTE=1", "echo", "test"],
        &["exec", "--sync-only", "--", "cargo", "check"],
        &["sync", "--force", "--all"],
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        if args[0] == "exec" {
            let failure: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            validator.validate(&failure).unwrap();
            assert_eq!(failure["success"], false);
            assert!(failure.get("outcome").is_none());
        }
        let error = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(error.contains("Unix"), "{error}");
    }
    let cargo_stream = cli()
        .env("RCH_CARGO_JSON_STDOUT", "1")
        .args(["--json", "exec", "--", "echo", "test"])
        .output()
        .unwrap();
    assert!(!cargo_stream.status.success());
    let failure = serde_json::from_slice(&cargo_stream.stdout).unwrap();
    validator.validate(&failure).unwrap();
    assert!(failure.to_string().contains("RCH_CARGO_JSON_STDOUT"));
}

#[test]
fn test_capabilities_lists_supported_runtimes() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_lists_supported_runtimes");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--capabilities")
        .output()
        .expect("Failed to run rch --capabilities");

    assert!(output.status.success(), "rch --capabilities failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let runtimes = parsed.get("runtimes").and_then(|v| v.as_array()).unwrap();

    // Should list rust, bun, and node runtimes
    let runtime_names: Vec<&str> = runtimes
        .iter()
        .filter_map(|r| r.get("name").and_then(|n| n.as_str()))
        .collect();

    assert!(
        runtime_names.contains(&"rust"),
        "Should support rust runtime"
    );
    assert!(runtime_names.contains(&"bun"), "Should support bun runtime");
    assert!(
        runtime_names.contains(&"node"),
        "Should support node runtime"
    );

    crate::test_log!("TEST PASS: test_capabilities_lists_supported_runtimes");
}

#[test]
fn test_capabilities_lists_all_commands() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_lists_all_commands");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--capabilities")
        .output()
        .expect("Failed to run rch --capabilities");

    assert!(output.status.success(), "rch --capabilities failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let commands = parsed.get("commands").and_then(|v| v.as_array()).unwrap();

    let command_names: Vec<&str> = commands
        .iter()
        .filter_map(|c| c.get("name").and_then(|n| n.as_str()))
        .collect();

    // Verify key commands are listed
    assert!(command_names.contains(&"init"), "Should list init command");
    assert!(
        command_names.contains(&"daemon"),
        "Should list daemon command"
    );
    assert!(
        command_names.contains(&"workers"),
        "Should list workers command"
    );
    assert!(
        command_names.contains(&"status"),
        "Should list status command"
    );
    assert!(
        command_names.contains(&"config"),
        "Should list config command"
    );

    crate::test_log!("TEST PASS: test_capabilities_lists_all_commands");
}

#[test]
fn test_capabilities_command_outputs_api_envelope() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_command_outputs_api_envelope");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["capabilities", "--json"])
        .output()
        .expect("Failed to run rch capabilities --json");

    assert!(output.status.success(), "rch capabilities --json failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("capabilities --json should output valid JSON");

    assert_eq!(parsed.get("success").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        parsed
            .pointer("/data/contract_version")
            .and_then(|v| v.as_str()),
        Some("rch.capabilities.v1")
    );
    assert_client_features(&parsed["data"]);
    assert!(
        parsed
            .pointer("/data/env_vars")
            .and_then(|v| v.as_array())
            .is_some_and(|vars| !vars.is_empty()),
        "capabilities should include env var dictionary"
    );
    assert!(
        parsed
            .pointer("/data/exit_codes")
            .and_then(|v| v.as_array())
            .is_some_and(|codes| !codes.is_empty()),
        "capabilities should include exit code dictionary"
    );

    crate::test_log!("TEST PASS: test_capabilities_command_outputs_api_envelope");
}

#[test]
fn test_robot_docs_guide_outputs_agent_handbook() {
    init_test_logging();
    crate::test_log!("TEST START: test_robot_docs_guide_outputs_agent_handbook");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["robot-docs", "guide"])
        .output()
        .expect("Failed to run rch robot-docs guide");

    assert!(output.status.success(), "rch robot-docs guide failed");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("RCH Agent Guide"));
    assert!(stdout.contains("rch capabilities --json"));
    assert!(stdout.contains("rch --robot-triage --json"));

    crate::test_log!("TEST PASS: test_robot_docs_guide_outputs_agent_handbook");
}

#[test]
fn test_robot_docs_guide_json_outputs_api_envelope() {
    init_test_logging();
    crate::test_log!("TEST START: test_robot_docs_guide_json_outputs_api_envelope");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["robot-docs", "guide", "--json"])
        .output()
        .expect("Failed to run rch robot-docs guide --json");

    assert!(
        output.status.success(),
        "rch robot-docs guide --json failed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("robot-docs guide --json should be valid JSON");

    assert_eq!(parsed.get("success").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        parsed
            .pointer("/data/contract_version")
            .and_then(|v| v.as_str()),
        Some("rch.robot_docs.v1")
    );
    assert!(
        parsed
            .pointer("/data/guide")
            .and_then(|v| v.as_str())
            .is_some_and(|guide| guide.contains("RCH Agent Guide"))
    );

    let guide = parsed["data"]["guide"].as_str().unwrap();
    assert!(guide.contains("client-remote-execution"));
    assert!(
        parsed["data"]["output_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule.as_str().unwrap().contains("rch --schema exec"))
    );
    for (group, actions) in [
        ("convergence", &["status", "dry-run", "repair"][..]),
        ("sync", &["--worker", "--dry-run", "--force"][..]),
    ] {
        let help = Command::new(env!("CARGO_BIN_EXE_rch"))
            .args([group, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        let help = String::from_utf8(help.stdout).unwrap();
        for action in actions {
            assert!(help.contains(action), "{group} {action} missing from help");
            assert!(
                guide.lines().any(|line| {
                    line.trim_start().starts_with(&format!("rch {group} "))
                        && line.split_whitespace().any(|word| word == *action)
                }),
                "missing guidance for {group} {action}"
            );
        }
    }

    crate::test_log!("TEST PASS: test_robot_docs_guide_json_outputs_api_envelope");
}

#[test]
fn test_robot_triage_json_outputs_quick_ref() {
    init_test_logging();
    crate::test_log!("TEST START: test_robot_triage_json_outputs_quick_ref");

    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--robot-triage", "--json"])
        .output()
        .expect("Failed to run rch --robot-triage --json");

    assert!(output.status.success(), "rch --robot-triage --json failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--robot-triage --json should be valid JSON");

    assert_eq!(parsed.get("success").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        parsed
            .pointer("/data/contract_version")
            .and_then(|v| v.as_str()),
        Some("rch.robot_triage.v1")
    );
    assert_eq!(
        parsed
            .pointer("/data/quick_ref/default_probe")
            .and_then(|v| v.as_str()),
        Some("rch check --json")
    );
    assert!(
        parsed
            .pointer("/data/recommended_commands")
            .and_then(|v| v.as_array())
            .is_some_and(|commands| !commands.is_empty())
    );
    let guidance = parsed["data"]["safety_notes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .find(|note| note.contains("--require-remote"))
        .expect("explain the remote-only policy before a job is offered");
    assert_eq!(guidance.contains("no remote transport"), !cfg!(unix));

    crate::test_log!("TEST PASS: test_robot_triage_json_outputs_quick_ref");
}

/// What one isolated `rch --json exec` run did (#114).
#[cfg(unix)]
struct FallbackGateRun {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
    local_cargo_ran: bool,
    #[cfg(target_os = "linux")]
    only_locked_metadata: bool,
    incidents: Vec<serde_json::Value>,
    commands: Vec<serde_json::Value>,
    job_leases: Vec<rch_common::job_identity::DurableJobLease>,
    lease_at_local_start: Option<rch_common::job_identity::DurableJobLease>,
    commands_at_local_start: Vec<serde_json::Value>,
    #[cfg(target_os = "linux")]
    corpus: String,
    #[cfg(target_os = "linux")]
    successful_builds: usize,
    daemon_requests: Vec<String>,
    release_timing: Option<serde_json::Value>,
    ssh_ran: bool,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum FallbackDaemonFixture {
    Missing,
    NotSocket,
    Stale,
    RestartDisappears,
    UnconfirmedSelection,
    UnconfirmedSelectionWithWorkerEnv(&'static str),
    QueueTimeout,
    /// A restart ends the first wait after more than a second.
    QueueTimeoutAfterRestart,
    /// The build stays queued until its client asks for the status, or for 60 s.
    QueuedUntilAsked,
    TransferSkipped {
        completion_exit: Option<i32>,
    },
    MockCompletedJob {
        exit_code: i32,
        stderr: &'static str,
        fail_collection: bool,
        reject_test_report: bool,
        full_stderr: bool,
        stdout: MockStdout,
        /// Before that job, build 41 is offered `warm-worker` with a warm disk
        /// budget, and the next request finds that worker full.
        warm_offer_first: bool,
    },
}

/// What the mock job prints on stdout, and where the caller sends it.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum MockStdout {
    /// `rch --json exec`: the receipt owns stdout.
    Receipt(&'static str),
    /// `rch exec`, read to the end.
    Read(&'static str),
    /// `rch exec` into a pipe whose reader is gone.
    Closed(&'static str),
    /// `rch --json exec` into such a pipe.
    LostReceipt,
    /// `rch exec` onto a full disk.
    #[cfg(target_os = "linux")]
    Full(&'static str),
}

#[cfg(unix)]
type FallbackDaemonTrace = (Vec<String>, Option<serde_json::Value>);

#[cfg(unix)]
struct FallbackDaemonServer {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<FallbackDaemonTrace>>,
}

#[cfg(unix)]
fn retire_fixture_listener(listener: std::os::unix::net::UnixListener) {
    // A concurrent fork can retain a copy until exec. Shut down the socket
    // itself on Linux, keeping the inode so the next connect sees ECONNREFUSED.
    #[cfg(target_os = "linux")]
    rustix::net::shutdown(&listener, rustix::net::Shutdown::Both).unwrap();
    drop(listener);
}

/// Answer the next request, a status query, like a daemon in whose queue the
/// build of `wrapper` waits behind another one. Nothing if none comes for 60 s.
#[cfg(unix)]
fn answer_status_of_queued_build(
    listener: &std::os::unix::net::UnixListener,
    wrapper: &str,
) -> Option<String> {
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(60);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept status query: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    assert_eq!(request.trim_end(), "GET /status");
    let queued = |id: u64, wrapper: &str, blocked_by: serde_json::Value| {
        json!({
            "id": id, "local_wrapper_id": wrapper, "project_id": "app",
            "command": "cargo check", "queued_at": "2026-12-25T00:00:00Z",
            "position": id, "slots_needed": 1, "estimated_start": null,
            "wait_time": "30s", "blocked_by": blocked_by,
        })
    };
    let status = json!({
        "daemon": {
            "pid": 1, "uptime_secs": 120, "version": "2.1.51",
            "socket_path": "unused", "started_at": "2026-12-25T00:00:00Z",
            "workers_total": 2, "workers_healthy": 2,
            "slots_total": 8, "slots_available": 0,
        },
        "workers": [], "active_builds": [], "recent_builds": [], "issues": [],
        "queued_builds": [
            queued(1, "rchw-00000000-0000-4000-8000-000000000000", json!([
                {"cause": "slots.insufficient", "workers": ["one"]},
            ])),
            queued(2, wrapper, json!([
                {"cause": "disk_headroom_reserved", "workers": ["one"]},
                {"cause": "project.lanes_full", "workers": ["two"]},
            ])),
        ],
        "stats": {
            "total_builds": 0, "success_count": 0, "failure_count": 0,
            "remote_count": 0, "local_count": 0, "avg_duration_ms": 0,
        },
    });
    write!(
        reader.get_mut(),
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{status}\n"
    )
    .unwrap();
    Some(request.trim_end().to_owned())
}

#[cfg(target_os = "linux")]
#[test]
fn restart_disappears_refuses_connect_with_inherited_listener() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let dir = tempfile::Builder::new()
        .prefix("rch-retire-")
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let path = dir.path().join("restart.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let inherited = listener.try_clone().unwrap();
    let retiring = listener.try_clone().unwrap();
    drop(listener);
    // Closing a descriptor alone still allows dispatch.
    let client = UnixStream::connect(&path).unwrap();
    let (accepted, _) = retiring.accept().unwrap();
    retire_fixture_listener(retiring);
    assert!(path.exists());
    assert_eq!(
        UnixStream::connect(&path).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    drop((inherited, accepted, client));
}

#[cfg(unix)]
impl FallbackDaemonServer {
    fn start(socket: &std::path::Path, fixture: FallbackDaemonFixture) -> Option<Self> {
        use serde_json::json;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        if matches!(fixture, FallbackDaemonFixture::Missing) {
            return None;
        }
        if matches!(fixture, FallbackDaemonFixture::NotSocket) {
            std::fs::write(socket, "not a daemon socket").unwrap();
            return None;
        }
        let listener = UnixListener::bind(socket).unwrap();
        if matches!(fixture, FallbackDaemonFixture::Stale) {
            // Leave the socket inode behind to exercise the connect failure.
            drop(listener);
            return None;
        }
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        Some(Self {
            stop,
            thread: Some(std::thread::spawn(move || {
                let mut listener = Some(listener);
                let mut requests = Vec::new();
                let mut release_timing = None;
                let mut saw_sync_down = false;
                while !server_stop.load(Ordering::Acquire) {
                    let Some(active) = listener.as_ref() else {
                        break;
                    };
                    let (stream, _) = match active.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("accept fallback fixture connection: {error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).unwrap();
                    if request.is_empty() {
                        continue;
                    }
                    requests.push(request.trim_end().to_owned());
                    let route = request.trim_end();
                    let body = if route == "GET /restart-admission?leases=skip" {
                        if matches!(fixture, FallbackDaemonFixture::RestartDisappears)
                            && requests.len() == 3
                        {
                            // Stop accepting before replying that the barrier
                            // is open, so the subsequent selection cannot race
                            // this fixture's shutdown.
                            retire_fixture_listener(listener.take().unwrap());
                        }
                        json!({"admission_closed": false})
                    } else if route.starts_with("GET /select-worker?")
                        || route.starts_with("GET /select-worker/disk-budget?")
                    {
                        let asked = requests
                            .iter()
                            .filter(|request| request.starts_with("GET /select-worker"))
                            .count();
                        match fixture {
                            FallbackDaemonFixture::MockCompletedJob {
                                warm_offer_first: true,
                                ..
                            } if asked == 1 => {
                                let pool = json!({
                                    "identity": vec![1_u8; 32], "state": vec![2_u8; 32],
                                    "retained_bytes": 5_u64 << 30,
                                });
                                json!({
                                    "worker": {
                                        "id": "warm-worker",
                                        "host": "mock://warm-worker",
                                        "user": "fixture",
                                        "identity_file": "/unused/identity",
                                        "slots_available": 4,
                                        "reserved_slots": 1,
                                        "speed_score": 90.0,
                                        "disk_budget": {
                                            "max_growth_bytes": 1_u64 << 30,
                                            "min_free_bytes": 10_u64 << 30,
                                            "warm_policy": {
                                                "cold_growth_bytes": 8_u64 << 30,
                                                "pools": [pool, null, null, null, null, null, null, null],
                                            },
                                        },
                                    },
                                    "reason": "success",
                                    "build_id": 41,
                                })
                            }
                            FallbackDaemonFixture::MockCompletedJob {
                                warm_offer_first: true,
                                ..
                            } if asked == 2 => {
                                json!({"worker": null, "reason": "all_workers_busy"})
                            }
                            FallbackDaemonFixture::RestartDisappears => json!({
                                "worker": null,
                                "reason": {"selection_error": "restart_admission_barrier_active"},
                            }),
                            FallbackDaemonFixture::UnconfirmedSelection
                            | FallbackDaemonFixture::UnconfirmedSelectionWithWorkerEnv(_) => {
                                json!({})
                            }
                            FallbackDaemonFixture::QueueTimeoutAfterRestart if asked == 1 => {
                                std::thread::sleep(Duration::from_millis(1100));
                                json!({
                                    "worker": null,
                                    "reason": {"selection_error": "restart_admission_barrier_active"},
                                })
                            }
                            FallbackDaemonFixture::QueuedUntilAsked => {
                                let wrapper = route
                                    .split('&')
                                    .find_map(|pair| pair.strip_prefix("local_wrapper_id="))
                                    .unwrap();
                                if let Some(asked) = answer_status_of_queued_build(active, wrapper)
                                {
                                    requests.push(asked);
                                    // Let the client read that first.
                                    std::thread::sleep(Duration::from_secs(2));
                                }
                                json!({
                                    "worker": null,
                                    "reason": {"selection_error":"queue_timeout"},
                                })
                            }
                            FallbackDaemonFixture::QueueTimeout
                            | FallbackDaemonFixture::QueueTimeoutAfterRestart => json!({
                                "worker": null,
                                "reason": {"selection_error":"queue_timeout"},
                            }),
                            FallbackDaemonFixture::TransferSkipped { .. } => json!({
                                "worker": {
                                    "id": "preflight-worker",
                                    "host": "not-contacted.invalid",
                                    "user": "fixture",
                                    "identity_file": "/unused/identity",
                                    "slots_available": 4,
                                    "speed_score": 90.0,
                                },
                                "reason": "success",
                                "build_id": 42,
                            }),
                            // rchd's admission reply always carries the committed
                            // slot count; only a dry-run preview omits it. Without
                            // it the client refuses a disk-budgeted command such
                            // as `cargo check` before transfer (exit 103).
                            FallbackDaemonFixture::MockCompletedJob { .. } => json!({
                                "worker": {
                                    "id": "mock-job-worker",
                                    "host": "mock://job-worker",
                                    "user": "fixture",
                                    "identity_file": "/unused/identity",
                                    "slots_available": 4,
                                    "reserved_slots": 1,
                                    "selection_us": 2543,
                                    "queue_timing_v1": route.split('&').find_map(|param| {
                                        let id = param.strip_prefix("benchmark_request_v1=")?
                                            .parse::<u64>().ok()?;
                                        Some(json!({"request": id, "build_id": 42,
                                            "queued": false, "wait_ns": 0}))
                                    }),
                                    "speed_score": 90.0,
                                },
                                "reason": "success",
                                "build_id": 42,
                            }),
                            _ => panic!("unexpected live fixture {fixture:?}"),
                        }
                    } else if route.starts_with("POST /release-worker?") {
                        // Build 41 was refused before launch: it has no timing.
                        if matches!(fixture, FallbackDaemonFixture::MockCompletedJob { .. })
                            && !route.contains("&build_id=41")
                        {
                            let mut timing = String::new();
                            reader.read_line(&mut timing).unwrap();
                            release_timing = Some(serde_json::from_str(&timing).unwrap());
                        }
                        json!({"status": "ok"})
                    } else if matches!(fixture, FallbackDaemonFixture::MockCompletedJob { .. })
                        && route.starts_with("POST /record-build?")
                    {
                        json!({"status": "ok"})
                    } else if let FallbackDaemonFixture::MockCompletedJob {
                        exit_code,
                        reject_test_report,
                        ..
                    } = fixture
                        && route == "POST /test-run"
                    {
                        // A completed remote test command forwards its outcome
                        // as best-effort telemetry, like rchd's test-run route.
                        let mut record = String::new();
                        reader.read_line(&mut record).unwrap();
                        let record: serde_json::Value = serde_json::from_str(&record).unwrap();
                        assert_eq!(record["worker_id"], "mock-job-worker", "{record}");
                        assert_eq!(record["exit_code"], exit_code, "{record}");
                        if reject_test_report {
                            assert!(
                                !saw_sync_down,
                                "test outcome arrived after collection began"
                            );
                            assert_eq!(record["reason"], "passed", "{record}");
                            json!({"status": "error", "error": "test report rejected"})
                        } else {
                            json!({"status": "ok"})
                        }
                    } else if matches!(fixture, FallbackDaemonFixture::MockCompletedJob { .. })
                        && route == "POST /build-heartbeat"
                    {
                        let mut heartbeat = String::new();
                        reader.read_line(&mut heartbeat).unwrap();
                        let heartbeat: serde_json::Value =
                            serde_json::from_str(&heartbeat).unwrap();
                        saw_sync_down |= heartbeat["phase"] == "sync_down";
                        json!({
                            "status": "ok",
                            "build_id": heartbeat["build_id"],
                            "worker_id": heartbeat["worker_id"],
                            "phase": heartbeat["phase"],
                        })
                    } else if matches!(fixture, FallbackDaemonFixture::MockCompletedJob { .. })
                        && ["runtime-execution-failure", "process-observation-failure"]
                            .iter()
                            .any(|report| {
                                route.starts_with(&format!(
                                    "POST /workers/mock-job-worker/{report}?"
                                ))
                            })
                    {
                        json!({
                            "status": "ok", "build_id": 42,
                            "ownership_retained": true, "slots_released": 0,
                        })
                    } else if matches!(fixture, FallbackDaemonFixture::MockCompletedJob { .. })
                        && (route == "GET /status"
                            || route.starts_with("POST /workers/")
                            || route.starts_with("GET /workers/capabilities?"))
                    {
                        // Let old retry/quarantine code finish so the regression
                        // reports the unwanted requests instead of hanging.
                        json!({})
                    } else if let Some(wrapper) =
                        route.strip_prefix("GET /builds/41?local_wrapper_id=")
                    {
                        json!({
                            "status": "active",
                            "active": {
                                "id": 41, "worker_id": "warm-worker",
                                "local_wrapper_id": urlencoding::decode(wrapper).unwrap(),
                            },
                        })
                    } else if let Some(query) = route.strip_prefix("GET /builds/42?") {
                        let wrapper = query.strip_prefix("local_wrapper_id=").unwrap();
                        let wrapper = urlencoding::decode(wrapper).unwrap();
                        match fixture {
                            // The durable lease's maintenance loop reads this
                            // build's status on every heartbeat tick (37d488cb).
                            // Answer as rchd's build-status route does: active
                            // until the wrapper releases its reservation, then
                            // the terminal record that release wrote.
                            FallbackDaemonFixture::MockCompletedJob { .. } => {
                                let release = requests.iter().find_map(|request| {
                                    request
                                        .strip_prefix("POST /release-worker?")
                                        .filter(|query| query.contains("&build_id=42"))
                                });
                                match release {
                                    None => json!({
                                        "status": "active",
                                        "active": {
                                            "id": 42,
                                            "worker_id": "mock-job-worker",
                                            "local_wrapper_id": wrapper,
                                        },
                                    }),
                                    Some(release) => json!({
                                        "status": "completed",
                                        "local_wrapper_id": wrapper,
                                        "record": {
                                            "id": 42,
                                            "worker_id": "mock-job-worker",
                                            "exit_code": release
                                                .split('&')
                                                .find_map(|pair| pair.strip_prefix("exit_code="))
                                                .and_then(|code| code.parse::<i32>().ok()),
                                        },
                                    }),
                                }
                            }
                            FallbackDaemonFixture::TransferSkipped { completion_exit } => {
                                match completion_exit {
                                    Some(exit_code) => json!({
                                        "status": "completed",
                                        "local_wrapper_id": wrapper,
                                        "record": {
                                            "id": 42,
                                            "worker_id": "preflight-worker",
                                            "exit_code": exit_code,
                                            "cancellation": (exit_code == 130).then(|| json!({
                                                "operation_id": "cancel-42",
                                                "origin": "user",
                                                "reason_code": "user_cancelled",
                                                "escalation_stage": "term",
                                                "escalation_count": 0,
                                                "remote_kill_attempted": false,
                                                "cleanup_ok": true,
                                                "history_cancelled": true,
                                                "final_state": "completed",
                                            })),
                                        },
                                    }),
                                    None => {
                                        json!({"status": "running", "local_wrapper_id": wrapper})
                                    }
                                }
                            }
                            _ => panic!("unexpected completion query for {fixture:?}"),
                        }
                    } else {
                        panic!("unexpected fallback fixture request: {route}");
                    };
                    let body = body.to_string();
                    // The request is already recorded. Like rchd, tolerate a
                    // client that hung up first: rch exec exits, aborting its
                    // heartbeat and lease-maintenance tasks, without waiting
                    // for their in-flight replies.
                    if let Err(error) = write!(
                        reader.get_mut(),
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    ) && !matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) {
                        panic!("reply to {route}: {error}");
                    }
                }
                if matches!(
                    fixture,
                    FallbackDaemonFixture::MockCompletedJob {
                        reject_test_report: true,
                        ..
                    }
                ) {
                    assert!(saw_sync_down, "expected the collection phase");
                }
                (requests, release_timing)
            })),
        })
    }

    fn finish(mut self) -> FallbackDaemonTrace {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.thread.take().unwrap().join().unwrap()
    }
}

#[cfg(unix)]
impl Drop for FallbackDaemonServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(unix)]
impl FallbackGateRun {
    fn incident(&self, code: &str) -> Option<&serde_json::Value> {
        self.incidents
            .iter()
            .find(|event| event.get("reason_code").and_then(|v| v.as_str()) == Some(code))
    }

    fn envelope(&self) -> serde_json::Value {
        let line = self
            .stdout
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or_else(|| panic!("no exec envelope on stdout; stderr={}", self.stderr));
        serde_json::from_str(line).expect("exec envelope is JSON")
    }

    /// `rch status` counts commands from these two rows (bd-xpan4.7).
    fn assert_counted_as(&self, result: &str) {
        let [started, ended] = &self.commands[..] else {
            panic!("{result}: {:?}; stderr={}", self.commands, self.stderr);
        };
        assert_eq!(started["event"], "started", "{started}");
        assert!(started["pid"].is_u64(), "{started}");
        assert_eq!(ended["event"], "ended", "{ended}");
        assert_eq!(ended["result"], result, "{ended}; stderr={}", self.stderr);
        for row in [started, ended] {
            assert_eq!(
                row["id"], self.job_leases[0].identity.local_wrapper_id,
                "{row}"
            );
        }
    }

    fn assert_remote_measurements(&self, classified: bool) {
        let parameter = |route: &str, name: &str| {
            self.daemon_requests
                .iter()
                .find_map(|request| request.strip_prefix(route))
                .expect("completed remote work must select and release a worker")
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find_map(|(key, value)| (key == name).then(|| value.parse::<u64>().unwrap()))
        };
        let output = self.envelope();
        let classification = parameter("GET /select-worker?", "classification_us");
        assert_eq!(classification.is_some_and(|us| us > 0), classified);
        assert_eq!(output["classification_us"].as_u64(), classification);
        assert_eq!(output.get("classification_us").is_some(), classified);
        assert_eq!(output["timing"]["classify"].is_u64(), classified);
        for field in [
            "upload_bytes",
            "upload_files",
            "download_bytes",
            "download_files",
        ] {
            assert_eq!(
                output["transfer"][field].as_u64().unwrap(),
                parameter("POST /release-worker?", field).unwrap(),
                "{field}: {output}"
            );
        }
        assert_eq!(output["transfer"]["upload_bytes"], 128);
        assert_eq!(output["transfer"]["upload_files"], 3);
        let release = self.release_timing.as_ref().unwrap();
        assert_eq!(output["remote_attempts"], 1);
        assert_eq!(output["pipeline_ms"], release["total"]);
        let timing = &output["timing"];
        for phase in ["classify", "select", "sync_up", "exec", "sync_down"] {
            assert_eq!(timing[phase], release[phase], "{phase}: {output}");
        }
        for phase in ["pre_sync", "pre_exec", "confirm"] {
            assert!(timing[phase].is_u64(), "{phase}: {output}");
            assert_eq!(timing[phase], release[phase], "{phase}: {output}");
        }
        assert!(
            timing["pre_sync"].as_u64().unwrap()
                + timing["pre_exec"].as_u64().unwrap()
                + timing["confirm"].as_u64().unwrap()
                <= output["pipeline_ms"].as_u64().unwrap(),
            "{output}"
        );
        assert_eq!(output["selection_us"], 2_543);
        assert_eq!(timing["select"], 2);
        // A release can carry earlier measurements but cannot time itself.
        assert!(release["cleanup"].is_null());
        assert_eq!(timing["total"], output["duration_ms"]);
        let accounted = output["admission_ms"].as_u64().unwrap()
            + output["pipeline_ms"].as_u64().unwrap()
            + timing["cleanup"].as_u64().unwrap();
        assert!(
            accounted <= output["duration_ms"].as_u64().unwrap(),
            "{output}"
        );
    }
}

/// Run `rch --json exec -- cargo check` against a daemon that is not there.
///
/// Isolation: the environment is cleared, and config, config cache, state,
/// incident ledger, HOME and the daemon socket all live in a temp dir. The
/// socket does not exist and hook autostart is off, so the run can never
/// reach the operator's config or daemon. PATH holds `sh` and fake `cargo`,
/// `make`, and `ssh` executables that record attempted local or remote work.
///
/// With `resolved_toolchain` the client resolves a Rust toolchain, so the
/// run reaches the daemon socket and takes the daemon-unavailable exit.
/// Without it the project declares no channel and no rustup/rustc is
/// reachable, so the client refuses to request a worker and the run takes the
/// no-admissible-worker exit.
#[cfg(unix)]
fn run_exec_against_absent_daemon(
    allow_local_fallback: bool,
    resolved_toolchain: bool,
    require_remote: bool,
) -> FallbackGateRun {
    run_isolated_exec(
        "",
        allow_local_fallback,
        resolved_toolchain,
        require_remote,
        &["--", "cargo", "check"],
    )
}

/// [`run_exec_against_absent_daemon`] with extra `[general]` config lines and
/// explicit `rch --json exec` arguments (flags, `--`, then the command).
#[cfg(unix)]
fn run_isolated_exec(
    general_extra: &str,
    allow_local_fallback: bool,
    resolved_toolchain: bool,
    require_remote: bool,
    exec_args: &[&str],
) -> FallbackGateRun {
    run_isolated_exec_with_socket(
        general_extra,
        allow_local_fallback,
        resolved_toolchain,
        require_remote,
        exec_args,
        FallbackDaemonFixture::Missing,
    )
}

#[cfg(unix)]
fn run_isolated_exec_with_socket(
    general_extra: &str,
    allow_local_fallback: bool,
    resolved_toolchain: bool,
    require_remote: bool,
    exec_args: &[&str],
    daemon_fixture: FallbackDaemonFixture,
) -> FallbackGateRun {
    run_isolated_exec_with_env(
        general_extra,
        allow_local_fallback,
        resolved_toolchain,
        require_remote,
        exec_args,
        daemon_fixture,
        &[],
    )
}

/// [`run_isolated_exec_with_socket`] with variables that the caller's shell
/// exported.
#[cfg(unix)]
fn run_isolated_exec_with_env(
    general_extra: &str,
    allow_local_fallback: bool,
    resolved_toolchain: bool,
    require_remote: bool,
    exec_args: &[&str],
    daemon_fixture: FallbackDaemonFixture,
    exported: &[(&str, &str)],
) -> FallbackGateRun {
    use std::os::unix::fs::PermissionsExt;

    // Unix socket paths must stay short even when TMPDIR is a synced checkout.
    let temp = tempfile::Builder::new()
        .prefix("rch-fallback-")
        .tempdir_in("/tmp")
        .unwrap();
    // The configured root must match the cwd rch observes, including when the
    // temp dir sits behind a symlink (macOS /var -> /private/var).
    let root = std::fs::canonicalize(temp.path()).unwrap();
    let home = root.join("home");
    let config_dir = root.join("config");
    let state_dir = root.join("state");
    let bin = root.join("bin");
    let projects = root.join("projects");
    let project = projects.join("app");
    for dir in [&home, &config_dir, &state_dir, &bin, &project.join("src")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "").unwrap();
    if !resolved_toolchain {
        // A channel-less declaration shadows any rust-toolchain file above the
        // temp dir. Under an offloaded run TMPDIR sits inside the synced
        // checkout, whose own pin would otherwise resolve a toolchain.
        std::fs::write(
            project.join("rust-toolchain.toml"),
            "[toolchain]\ncomponents = [\"rustfmt\"]\n",
        )
        .unwrap();
    }
    let sentinel = root.join("local-cargo-ran");
    let local_lease = root.join("lease-at-local-start.json");
    let local_commands = root.join("commands-at-local-start.jsonl");
    let cargo = bin.join("cargo");
    std::fs::write(
        &cargo,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
             [ ! -f \"$RCH_STATE_HOME/commands.jsonl\" ] || while IFS= read -r line; do\n\
                 printf '%s\\n' \"$line\"\n\
             done < \"$RCH_STATE_HOME/commands.jsonl\" > '{}'\n\
             for lease in \"$RCH_STATE_HOME\"/job-leases/*.json; do\n\
                 [ -f \"$lease\" ] || continue\n\
                 while IFS= read -r line || [ -n \"$line\" ]; do\n\
                     printf '%s\\n' \"$line\"\n\
                 done < \"$lease\"\n\
             done > '{}'\n",
            sentinel.display(),
            local_commands.display(),
            local_lease.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&cargo, bin.join("make")).unwrap();
    std::os::unix::fs::symlink("/bin/sh", bin.join("sh")).unwrap();
    let ssh_sentinel = root.join("ssh-ran");
    let ssh = bin.join("ssh");
    std::fs::write(
        &ssh,
        format!("#!/bin/sh\n: > '{}'\nexit 99\n", ssh_sentinel.display()),
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket = root.join("absent-daemon.sock");
    let daemon = FallbackDaemonServer::start(&socket, daemon_fixture);
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[general]\nsocket_path = \"{socket}\"\n{general_extra}\n\
             [self_healing]\nhook_starts_daemon = false\n\n\
             [compilation]\nallow_local_fallback = {allow_local_fallback}\n\n\
             [path_topology]\ncanonical_root = \"{projects}\"\nalias_root = \"{alias}\"\n",
            socket = socket.display(),
            projects = projects.display(),
            alias = root.join("alias").display(),
        ),
    )
    .unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
    command
        .env_clear()
        .env("PATH", &bin)
        .env("HOME", &home)
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("RCH_STATE_HOME", &state_dir)
        .env("RCH_DISABLE_CONFIG_CACHE", "1")
        .env("RCH_NO_UPDATE_CHECK", "1")
        .env("RCH_RESTART_ADMISSION_WAIT_SECS", "0")
        .envs(exported.iter().copied())
        .current_dir(&project)
        .stdin(std::process::Stdio::null());
    if let FallbackDaemonFixture::MockCompletedJob { stdout, .. } = daemon_fixture {
        let text = match stdout {
            MockStdout::Receipt(text) => {
                command.arg("--json");
                text
            }
            MockStdout::Read(text) => text,
            MockStdout::Closed(text) => {
                let (reader, writer) = std::io::pipe().unwrap();
                drop(reader);
                command.stdout(writer);
                text
            }
            MockStdout::LostReceipt => {
                let (reader, writer) = std::io::pipe().unwrap();
                drop(reader);
                command.arg("--json").stdout(writer);
                ""
            }
            #[cfg(target_os = "linux")]
            MockStdout::Full(text) => {
                let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
                command.stdout(full.unwrap());
                text
            }
        };
        command.env("RCH_MOCK_SSH_STDOUT", text);
    } else {
        command.arg("--json");
    }
    command.arg("exec").args(exec_args);
    if resolved_toolchain {
        command.env("RUSTUP_TOOLCHAIN", "stable");
    }
    if require_remote {
        command.env("RCH_REQUIRE_REMOTE", "1");
    }
    if let FallbackDaemonFixture::UnconfirmedSelectionWithWorkerEnv(worker) = daemon_fixture {
        command.env("RCH_WORKER", worker);
    }
    if let FallbackDaemonFixture::MockCompletedJob {
        exit_code,
        stderr,
        fail_collection,
        full_stderr,
        ..
    } = daemon_fixture
    {
        command
            .env("RCH_BENCH_SESSION", "fixture-private-session")
            .env("RCH_BENCH_AGENT", "fixture-private-agent")
            .env("RCH_MOCK_SSH", "1")
            .env("RCH_MOCK_SSH_EXIT_CODE", exit_code.to_string())
            .env("RCH_MOCK_SSH_STDERR", stderr)
            .env("RCH_MOCK_RSYNC_FILES", "3")
            .env("RCH_MOCK_RSYNC_BYTES", "128");
        if fail_collection {
            command.env("RCH_MOCK_RSYNC_FAIL_ARTIFACTS", "1");
        }
        if full_stderr {
            command.stderr(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            );
        }
    }
    let output = command.output().expect("run rch exec");
    let (daemon_requests, release_timing) =
        daemon.map(FallbackDaemonServer::finish).unwrap_or_default();
    let incidents = std::fs::read_to_string(state_dir.join("incidents.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("incident ledger line is JSON"))
        .collect();
    let command_rows = |path: std::path::PathBuf| {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("command ledger line is JSON"))
            .collect::<Vec<serde_json::Value>>()
    };
    let commands = command_rows(state_dir.join("commands.jsonl"));
    let commands_at_local_start = command_rows(local_commands);
    let job_leases = match std::fs::read_dir(state_dir.join("job-leases")) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .map(|path| {
                serde_json::from_slice(&std::fs::read(path).unwrap())
                    .expect("durable job lease is valid")
            })
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read job leases: {error}"),
    };
    let lease_at_local_start = std::fs::read_to_string(local_lease)
        .ok()
        .filter(|contents| !contents.trim().is_empty())
        .map(|contents| serde_json::from_str(&contents).expect("local-start lease is valid"));
    FallbackGateRun {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        local_cargo_ran: sentinel.exists(),
        #[cfg(target_os = "linux")]
        only_locked_metadata: std::fs::read_to_string(&sentinel).is_ok_and(|calls| {
            calls
                == format!(
                    "metadata --locked --format-version 1 --manifest-path {}\n",
                    project.join("Cargo.toml").display()
                )
        }),
        incidents,
        commands,
        job_leases,
        lease_at_local_start,
        commands_at_local_start,
        #[cfg(target_os = "linux")]
        corpus: std::fs::read_to_string(home.join(".cache/rch/rabs-corpus/invocations.ndjsonl"))
            .unwrap_or_default(),
        #[cfg(target_os = "linux")]
        successful_builds: {
            let path = home.join(".cache/rch/history.json");
            if path.try_exists().unwrap() {
                serde_json::from_slice::<Vec<serde_json::Value>>(&std::fs::read(path).unwrap())
                    .expect("valid success history")
                    .len()
            } else {
                0
            }
        },
        daemon_requests,
        release_timing,
        ssh_ran: ssh_sentinel.exists(),
    }
}

#[cfg(unix)]
fn assert_unavailable_daemon_retires_unadmitted_lease(fixture: FallbackDaemonFixture) {
    use rch_common::job_identity::JobLifecycleState;

    init_test_logging();
    for (allow_local_fallback, require_remote, expected_exit) in [
        (true, false, 0),
        (false, false, 1),
        (true, true, 103),
        (false, true, 103),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            allow_local_fallback,
            true,
            require_remote,
            &["--", "cargo", "check"],
            fixture,
        );
        let context = format!(
            "fixture={fixture:?}, allow_local_fallback={allow_local_fallback}, \
                 require_remote={require_remote}: stderr={}",
            run.stderr
        );
        assert_eq!(run.status.code(), Some(expected_exit), "{context}");
        assert_eq!(run.local_cargo_ran, expected_exit == 0, "{context}");
        assert_eq!(run.job_leases.len(), 1, "{context}");
        let lease = &run.job_leases[0];
        assert_eq!(
            lease.state,
            JobLifecycleState::FailedBeforeAdmission,
            "{context}"
        );
        assert!(lease.terminal_acknowledged, "{context}");
        assert_eq!(lease.phase, "failed_before_admission", "{context}");
        assert!(lease.identity.remote_build_id.is_none(), "{context}");
        assert!(
            lease.worker_id.is_none() && lease.recovery.is_none(),
            "{context}"
        );
        assert!(
            lease.exit_code.is_none(),
            "no remote command ran; {context}"
        );
        run.assert_counted_as(if expected_exit == 0 {
            "ran_here"
        } else {
            "refused"
        });
        if expected_exit == 0 {
            assert_eq!(
                run.lease_at_local_start.as_ref(),
                Some(lease),
                "the lease must retire before local execution starts; {context}"
            );
        } else {
            assert!(run.lease_at_local_start.is_none(), "{context}");
        }
    }
}

#[cfg(unix)]
#[test]
fn exec_missing_daemon_retires_unadmitted_lease() {
    assert_unavailable_daemon_retires_unadmitted_lease(FallbackDaemonFixture::Missing);
}

#[cfg(unix)]
#[test]
fn exec_non_socket_daemon_path_retires_unadmitted_lease() {
    assert_unavailable_daemon_retires_unadmitted_lease(FallbackDaemonFixture::NotSocket);
}

#[cfg(unix)]
#[test]
fn exec_stale_daemon_retires_unadmitted_lease() {
    assert_unavailable_daemon_retires_unadmitted_lease(FallbackDaemonFixture::Stale);
}

#[cfg(unix)]
#[test]
fn exec_restart_requery_failure_retires_unadmitted_lease() {
    let run = run_isolated_exec_with_socket(
        "",
        true,
        true,
        false,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::RestartDisappears,
    );
    assert!(!run.status.success(), "{}", run.stderr);
    assert!(!run.local_cargo_ran && !run.ssh_ran, "{}", run.stderr);
    assert_eq!(run.daemon_requests.len(), 3, "{:?}", run.daemon_requests);
    assert_eq!(run.job_leases.len(), 1, "{}", run.stderr);
    let lease = &run.job_leases[0];
    assert!(lease.terminal_acknowledged, "{lease:?}");
    assert_eq!(lease.phase, "failed_before_admission");
    assert!(lease.identity.remote_build_id.is_none() && lease.exit_code.is_none());
}

#[cfg(unix)]
#[test]
fn exec_uncertain_selection_retains_lease_without_local_execution() {
    for require_remote in [false, true] {
        let run = run_isolated_exec_with_socket(
            "",
            true,
            true,
            require_remote,
            &["--", "cargo", "check"],
            FallbackDaemonFixture::UnconfirmedSelection,
        );
        assert!(!run.status.success(), "{}", run.stderr);
        assert!(!run.local_cargo_ran && !run.ssh_ran, "{}", run.stderr);
        assert_eq!(run.daemon_requests.len(), 2, "{:?}", run.daemon_requests);
        assert_eq!(run.job_leases.len(), 1, "{}", run.stderr);
        let lease = &run.job_leases[0];
        assert!(!lease.terminal_acknowledged, "{lease:?}");
        assert_eq!(lease.phase, "selection_unconfirmed");
        assert!(lease.identity.remote_build_id.is_none() && lease.exit_code.is_none());
        let error: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(error["success"], false, "{error}");
        assert!(error.get("refusal").is_none() && error.get("admission").is_none());
        assert!(error.get("command_started").is_none());
        // This ends with an RCH error, not with an envelope.
        run.assert_counted_as("refused");
    }
}

#[cfg(unix)]
#[test]
fn exec_queue_timeout_reports_no_reservation_and_no_payload() {
    let run = run_isolated_exec_with_socket(
        "",
        true,
        true,
        true,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::QueueTimeout,
    );
    assert_eq!(run.status.code(), Some(103), "{}", run.stderr);
    assert!(!run.local_cargo_ran && !run.ssh_ran);
    let result: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(result["outcome"], "refused");
    let evidence = &result["refusal"];
    assert_eq!(evidence["source"], "queue_timeout");
    assert_eq!(evidence["disposition"], "transient");
    assert_eq!(evidence["command_started"], false);
    assert_eq!(
        evidence["local_wrapper_id"],
        run.job_leases[0].identity.local_wrapper_id
    );
    assert!(evidence["attempts"].as_array().unwrap().is_empty());
    for field in [
        "admission",
        "worker_id",
        "remote_exit_code",
        "payload_exit_code",
    ] {
        assert!(result.get(field).is_none(), "{field}: {result}");
    }
    assert!(!run.stderr.contains("still waiting"), "{}", run.stderr);
}

/// bd-edorx: an agent cannot tell a queued build from a hung command.
#[cfg(unix)]
#[test]
fn exec_says_what_a_queued_build_waits_for() {
    let run = run_isolated_exec_with_socket(
        "",
        true,
        true,
        true,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::QueuedUntilAsked,
    );
    assert_eq!(run.status.code(), Some(103), "{}", run.stderr);
    let notices: Vec<_> = run
        .stderr
        .lines()
        .filter(|line| line.contains("still waiting"))
        .collect();
    assert_eq!(
        notices,
        [
            "[RCH] still waiting for a worker, for up to 5 more min; blocked by: \
             disk_headroom_reserved (one), project.lanes_full (two); \
             `rch queue` shows all waiting builds"
        ],
        "{}",
        run.stderr
    );
    // Standard output holds the receipt and nothing else.
    let result: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(result["outcome"], "refused");
    let routes: Vec<_> = run
        .daemon_requests
        .iter()
        .map(|request| request.split('?').next().unwrap())
        .collect();
    assert_eq!(
        routes,
        [
            "GET /restart-admission",
            "GET /select-worker",
            "GET /status"
        ]
    );
}

/// bd-qk7wt: a build that a restart sends back asks again as the same build. It
/// must say how long it has waited, or it queues behind everything that came
/// after it.
#[cfg(unix)]
#[test]
fn exec_says_how_long_it_has_waited_when_a_restart_sends_it_back() {
    let run = run_isolated_exec_with_socket(
        "",
        true,
        true,
        true,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::QueueTimeoutAfterRestart,
    );
    assert_eq!(run.status.code(), Some(103), "{}", run.stderr);
    let waited: Vec<_> = run
        .daemon_requests
        .iter()
        .filter(|request| request.starts_with("GET /select-worker"))
        .map(|request| {
            assert!(request.contains("&wait=1&"), "{request}");
            request
                .split('&')
                .find_map(|pair| pair.strip_prefix("queue_waited_secs="))
                .map(|secs| secs.parse::<u64>().unwrap())
        })
        .collect();
    let [first, second] = waited[..] else {
        panic!("two selections expected: {:?}", run.daemon_requests);
    };
    assert_eq!(first, None, "a new build has not waited yet");
    // The bound only excludes nonsense; a busy machine may take a while.
    assert!((1..600).contains(&second.unwrap()), "{second:?}");
}

#[cfg(unix)]
#[test]
fn exec_transfer_skip_confirms_release_before_local_fallback() {
    for (allow_local_fallback, require_remote, expected_exit) in [
        (true, false, 0),
        (false, false, 1),
        (true, true, 103),
        (false, true, 103),
    ] {
        // An older daemon can select a worker without supplying the committed
        // slot count. The native scheduler guard refuses before SSH or source
        // preparation; the reservation's terminal refusal must then be durable
        // before the original command can run locally.
        let run = run_isolated_exec_with_socket(
            "",
            allow_local_fallback,
            true,
            require_remote,
            &["--", "make"],
            FallbackDaemonFixture::TransferSkipped {
                completion_exit: Some(1),
            },
        );
        assert_eq!(run.status.code(), Some(expected_exit), "{}", run.stderr);
        assert_eq!(run.local_cargo_ran, expected_exit == 0, "{}", run.stderr);
        assert!(
            !run.ssh_ran,
            "prelaunch refusal contacted SSH: {}",
            run.stderr
        );
        assert_eq!(run.daemon_requests.len(), 4, "{:?}", run.daemon_requests);
        assert!(run.daemon_requests[2].starts_with("POST /release-worker?"));
        assert!(run.daemon_requests[3].starts_with("GET /builds/42?"));
        assert_eq!(run.job_leases.len(), 1, "{}", run.stderr);
        let lease = &run.job_leases[0];
        assert!(lease.terminal_acknowledged, "{lease:?}");
        assert_eq!(lease.phase, "finished");
        assert_eq!(lease.identity.remote_build_id, Some(42));
        assert_eq!(lease.worker_id.as_deref(), Some("preflight-worker"));
        assert_eq!(lease.exit_code, Some(1), "the daemon's prelaunch refusal");
        if expected_exit == 0 {
            assert_eq!(run.lease_at_local_start.as_ref(), Some(lease));
            // The envelope reports the local command's own exit, never the
            // daemon's prelaunch refusal (1) kept in the lease. A local
            // completion carries its exit in `remote_exit_code`, as every
            // local completion has since bd-uoh4x (bce79efb; documented in
            // docs/extending/integration-hooks.md).
            let envelope = run.envelope();
            assert_eq!(envelope["outcome"], "completed", "{envelope}");
            assert_eq!(envelope["location"], "local", "{envelope}");
            assert_eq!(envelope["remote_exit_code"], 0, "{envelope}");
            for key in ["transfer", "timing", "remote_attempts", "pipeline_ms"] {
                assert!(envelope.get(key).is_none(), "{key}: {envelope}");
            }
            assert!(envelope.get("refusal").is_none());
        } else {
            let result = run.envelope();
            let evidence = &result["refusal"];
            assert_eq!(evidence["source"], "transfer_skipped", "{result}");
            assert_eq!(
                evidence["local_wrapper_id"],
                lease.identity.local_wrapper_id
            );
            assert_eq!(evidence["command_started"], false);
            let attempts = evidence["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0]["worker_id"], "preflight-worker");
            assert_eq!(attempts[0]["remote_build_id"], "42");
            assert_eq!(attempts[0]["release_acknowledged"], true);
            assert_eq!(attempts[0]["command_started"], false);
            assert!(result.get("remote_exit_code").is_none());
        }
    }
}

#[cfg(unix)]
#[test]
fn exec_transfer_skip_preserves_cancellation_and_unconfirmed_completion() {
    for completion_exit in [Some(130), None] {
        let run = run_isolated_exec_with_socket(
            "",
            true,
            true,
            false,
            &["--", "make"],
            FallbackDaemonFixture::TransferSkipped { completion_exit },
        );
        assert!(!run.status.success(), "{}", run.stderr);
        assert!(!run.local_cargo_ran && !run.ssh_ran, "{}", run.stderr);
        assert_eq!(run.daemon_requests.len(), 4, "{:?}", run.daemon_requests);
        assert_eq!(run.job_leases.len(), 1, "{}", run.stderr);
        let lease = &run.job_leases[0];
        assert_eq!(lease.identity.remote_build_id, Some(42));
        assert_eq!(lease.worker_id.as_deref(), Some("preflight-worker"));
        if let Some(exit_code) = completion_exit {
            assert_eq!(run.status.code(), Some(exit_code), "{}", run.stderr);
            assert!(lease.terminal_acknowledged, "{lease:?}");
            assert_eq!(lease.exit_code, Some(exit_code));
            assert_eq!(run.envelope()["remote_exit_code"], exit_code);
            run.assert_counted_as("cancelled");
        } else {
            assert!(!lease.terminal_acknowledged, "{lease:?}");
            assert!(lease.exit_code.is_none(), "{lease:?}");
            run.assert_counted_as("no_result");
        }
    }
}

/// A completed command from an older worker has a status but no wait
/// receipt. Even a toolchain-looking message cannot upgrade a high exit.
#[cfg(target_os = "linux")]
#[test]
fn exec_preserves_numeric_status_without_a_second_admission() {
    for exit_code in [102, 128, 129, 132, 137, 141, 143, 254] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            true,
            true,
            &["--", "cargo", "check"],
            FallbackDaemonFixture::MockCompletedJob {
                exit_code,
                stderr: if exit_code == 102 {
                    "ordinary application exit"
                } else {
                    "error: toolchain example is not installed"
                },
                fail_collection: false,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        assert_eq!(run.status.code(), Some(exit_code), "{}", run.stderr);
        assert!(run.only_locked_metadata && !run.ssh_ran, "{}", run.stderr);
        let output = run.envelope();
        assert_eq!(output["outcome"], "completed", "{output}");
        assert_eq!(output["remote_exit_code"], exit_code);
        run.assert_remote_measurements(true);
        for route in ["GET /select-worker?", "POST /release-worker?"] {
            assert_eq!(
                run.daemon_requests
                    .iter()
                    .filter(|r| r.starts_with(route))
                    .count(),
                1,
                "{:?}",
                run.daemon_requests
            );
        }
        assert!(
            !run.daemon_requests
                .iter()
                .any(|r| r.starts_with("POST /workers/") || r.contains("worker_fault=1")),
            "{:?}",
            run.daemon_requests
        );
        assert_eq!(run.job_leases.len(), 1);
        let lease = &run.job_leases[0];
        assert!(lease.terminal_acknowledged, "{lease:?}");
        assert_eq!(lease.identity.remote_build_id, Some(42));
        assert_eq!(lease.exit_code, Some(exit_code));
        assert_eq!(
            output["admission"]["local_wrapper_id"],
            lease.identity.local_wrapper_id
        );
        let record: serde_json::Value = serde_json::from_str(&run.corpus).unwrap();
        assert_eq!(record["schema_version"], 2);
        assert_eq!(record["outcome_kind"], "shell_status");
        assert_eq!(record["wait_scope"], "unobserved");
        assert_eq!(record["outcome_value"], exit_code);
        assert_eq!(record["wrapper_exit_code"], exit_code);
        assert_eq!(record["delivery"], "completed");
        assert_eq!(record["deadline_enforced"], false);
    }
}

/// bd-fg9nb: only a plain Cargo upload can use a warm disk budget. Any other
/// build refuses the offer before launch and needs the full budget, for which
/// the offered worker may have no room. It used to wait for that worker alone
/// and gave up while others were free.
#[cfg(target_os = "linux")]
#[test]
fn exec_refused_warm_offer_queues_for_the_full_budget_on_any_worker() {
    let run = run_isolated_exec_with_socket(
        "",
        false,
        true,
        true,
        &["--", "make"],
        FallbackDaemonFixture::MockCompletedJob {
            exit_code: 0,
            stderr: "",
            fail_collection: false,
            reject_test_report: false,
            full_stderr: false,
            stdout: MockStdout::Receipt(""),
            warm_offer_first: true,
        },
    );
    let context = format!("{:?}\n{}", run.daemon_requests, run.stderr);
    assert_eq!(run.status.code(), Some(0), "{context}");
    assert!(!run.local_cargo_ran && !run.ssh_ran, "{context}");
    let output = run.envelope();
    assert_eq!(output["outcome"], "completed", "{output}");
    assert_eq!(output["worker_id"], "mock-job-worker", "{output}");
    let selections: Vec<_> = run
        .daemon_requests
        .iter()
        .filter(|request| request.starts_with("GET /select-worker"))
        .map(|request| {
            [
                "&disk_observation_version=",
                "&disk_headroom_gib=8&",
                "&worker=warm-worker",
                "&worker=",
                "&wait=1&",
            ]
            .map(|field| request.contains(field))
        })
        .collect();
    // Invites a warm budget, asks for the full one, names the offered worker,
    // names any worker, waits.
    assert_eq!(
        selections,
        [
            [true, false, false, false, true],
            [false, true, true, true, false],
            [false, true, false, false, true],
        ],
        "{context}"
    );
}

/// bd-fg9nb: a receipt build, like a clean overlay, always refuses a warm disk
/// budget, so its first request must not invite one.
#[cfg(unix)]
#[test]
fn exec_receipt_build_does_not_invite_a_warm_disk_budget() {
    for (args, invited) in [
        (&["--", "cargo", "check"][..], true),
        (
            &["--source-content-receipt", "--", "cargo", "check"][..],
            false,
        ),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            true,
            true,
            args,
            FallbackDaemonFixture::UnconfirmedSelection,
        );
        let invitations: Vec<_> = run
            .daemon_requests
            .iter()
            .filter(|request| request.starts_with("GET /select-worker"))
            .map(|request| {
                (
                    request.contains("&disk_observation_version="),
                    request.contains("&disk_growth_version=1"),
                )
            })
            .collect();
        // Either build can have its budget raised while it runs.
        assert_eq!(
            invitations,
            [(invited, true)],
            "{args:?}: {:?}\n{}",
            run.daemon_requests,
            run.stderr
        );
    }
}

/// bd-70vsm: rchd lets a build wait for its own project's builds only if the
/// build cannot run locally instead, so every such caller has to say so.
#[cfg(unix)]
#[test]
fn exec_tells_the_daemon_when_it_has_no_local_fallback() {
    let make = &["--", "make"][..];
    let job = &["--job", "--", "make"][..];
    for (allow_local_fallback, require_remote, args, expected) in [
        (true, false, make, false),
        (true, true, make, true),
        (false, false, make, true),
        (true, false, job, true),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            allow_local_fallback,
            true,
            require_remote,
            args,
            FallbackDaemonFixture::UnconfirmedSelection,
        );
        let context = format!(
            "fallback={allow_local_fallback}, remote={require_remote}, {args:?}: {:?}\n{}",
            run.daemon_requests, run.stderr
        );
        let selection = run
            .daemon_requests
            .iter()
            .find(|request| request.starts_with("GET /select-worker"))
            .unwrap_or_else(|| panic!("no selection: {context}"));
        assert!(selection.contains("&wait=1"), "{context}");
        assert_eq!(selection.contains("&remote_only=1"), expected, "{context}");
    }
}

/// bd-vtwdr: `RUSTFLAGS=-Dwarnings cargo check` in a script reaches rch with
/// the variable in the environment only. The worker never sees it, so the
/// caller has to be told; a build that runs here does see it.
#[cfg(unix)]
#[test]
fn exec_names_a_build_setting_that_stays_on_this_host() {
    let on_worker = || FallbackDaemonFixture::MockCompletedJob {
        exit_code: 0,
        stderr: "",
        fail_collection: false,
        reject_test_report: false,
        full_stderr: false,
        stdout: MockStdout::Receipt(""),
        warm_offer_first: false,
    };
    let allowed = "[environment]\nallowlist = [\"RUSTFLAGS\"]\n";
    let other = "[environment]\nallowlist = [\"DATABASE_URL\"]\n";
    for (config, require_remote, daemon, advice) in [
        ("", true, on_worker(), Some("RCH_ENV_ALLOWLIST=RUSTFLAGS\n")),
        // The variable replaces the list, so the advice must not drop a name.
        (
            other,
            true,
            on_worker(),
            Some("RCH_ENV_ALLOWLIST=DATABASE_URL,RUSTFLAGS\n"),
        ),
        (allowed, true, on_worker(), None),
        ("", false, FallbackDaemonFixture::Missing, None),
    ] {
        let run = run_isolated_exec_with_env(
            config,
            !require_remote,
            true,
            require_remote,
            &["--", "cargo", "check"],
            daemon,
            &[("RUSTFLAGS", "-Dwarnings")],
        );
        let lines = run
            .stderr
            .matches("set here but not sent to the worker: RUSTFLAGS.")
            .count();
        assert_eq!(
            lines,
            usize::from(advice.is_some()),
            "{config:?}: {}",
            run.stderr
        );
        if let Some(advice) = advice {
            assert!(run.stderr.contains(advice), "{config:?}: {}", run.stderr);
        }
        if require_remote {
            assert_eq!(run.status.code(), Some(0), "{config:?}: {}", run.stderr);
        }
    }
}

/// The same diagnostic on a compile-only command still requests a runtime
/// probe while the daemon can authenticate this admission. Cargo's report
/// about its child must not become the observed wait of Cargo itself.
#[cfg(target_os = "linux")]
#[test]
fn exec_cargo_child_fault_is_reported_under_the_live_owner_before_release() {
    let run = run_isolated_exec_with_socket(
        "",
        false,
        true,
        true,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::MockCompletedJob {
            exit_code: 101,
            stderr: "  process didn't exit successfully: `/target/build-script-build` (signal: 4, SIGILL: illegal instruction)",
            fail_collection: false,
            reject_test_report: false,
            full_stderr: false,
            stdout: MockStdout::Receipt(""),
            warm_offer_first: false,
        },
    );
    assert_eq!(run.status.code(), Some(101), "{}", run.stderr);
    assert!(run.only_locked_metadata && !run.ssh_ran, "{}", run.stderr);
    assert_eq!(run.job_leases.len(), 1);
    let lease = &run.job_leases[0];
    assert!(lease.terminal_acknowledged);
    let report = format!(
        "POST /workers/mock-job-worker/runtime-execution-failure?build_id=42&local_wrapper_id={}",
        urlencoding::encode(&lease.identity.local_wrapper_id)
    );
    let requests = &run.daemon_requests;
    let reports: Vec<_> = requests
        .iter()
        .enumerate()
        .filter(|(_, r)| r.starts_with("POST /workers/"))
        .collect();
    assert_eq!(reports.len(), 1, "{requests:?}");
    assert_eq!(reports[0].1, &report);
    let release = requests
        .iter()
        .position(|r| r.starts_with("POST /release-worker?"))
        .unwrap();
    assert!(reports[0].0 < release, "{requests:?}");
    assert!(requests[release].contains("worker_fault=1"));
    let record: serde_json::Value = serde_json::from_str(&run.corpus).unwrap();
    assert_eq!(record["outcome_kind"], "shell_status");
    assert_eq!(record["outcome_value"], 101);
    run.assert_counted_as("no_result");
}

/// A runner can print a genuine Cargo diagnostic after starting a test or
/// mutating state. Neither an alternative worker nor local fallback is safe.
#[cfg(target_os = "linux")]
#[test]
fn exec_runner_diagnostics_cannot_replay_a_completed_payload() {
    let wrapped = "process didn't exit successfully: `/target/build-script-build` (signal: 4, SIGILL: illegal instruction)";
    for (args, exit_code, stderr) in [
        (vec!["--", "cargo", "run", "--", "build"], 101, wrapped),
        (vec!["--", "cargo", "test", "--lib"], 101, wrapped),
        (
            vec!["--", "cargo", "run"],
            1,
            "error: toolchain example is not installed",
        ),
        (
            vec!["--", "cargo", "test"],
            101,
            "The system library `z` required by crate `sample` was not found.",
        ),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            true,
            true,
            false,
            &args,
            FallbackDaemonFixture::MockCompletedJob {
                exit_code,
                stderr,
                fail_collection: false,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        assert_eq!(
            run.status.code(),
            Some(exit_code),
            "{args:?}: {}",
            run.stderr
        );
        assert!(run.only_locked_metadata && !run.ssh_ran, "{}", run.stderr);
        assert_eq!(run.envelope()["outcome"], "completed");
        assert_eq!(run.envelope()["remote_exit_code"], exit_code);
        assert_eq!(run.job_leases.len(), 1);
        assert!(run.job_leases[0].terminal_acknowledged);
        assert_eq!(run.envelope()["remote_attempts"], 1);
        assert!(
            !run.daemon_requests
                .iter()
                .any(|r| r.starts_with("POST /workers/")),
            "{args:?}: {:?}",
            run.daemon_requests
        );
        assert_eq!(
            run.daemon_requests
                .iter()
                .filter(|r| *r == "POST /test-run")
                .count(),
            usize::from(args[2] == "test"),
            "{args:?}: {:?}",
            run.daemon_requests
        );
        // Exit 101 or 1, and still the worker's fault and not an answer.
        run.assert_counted_as("no_result");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn exec_unconfirmed_transport_cannot_produce_a_wait_or_authorize_fallback() {
    for exit_code in [255, -1] {
        let run = run_isolated_exec_with_socket(
            "",
            true,
            true,
            false,
            &["--", "cargo", "check"],
            FallbackDaemonFixture::MockCompletedJob {
                exit_code,
                stderr: "connection lost",
                fail_collection: false,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        assert_eq!(run.status.code(), Some(1), "{}", run.stderr);
        assert!(run.only_locked_metadata && !run.ssh_ran, "{}", run.stderr);
        assert!(run.corpus.is_empty());
        let output = run.envelope();
        assert_eq!(output["outcome"], "transport_error", "{output}");
        assert!(output.get("remote_exit_code").is_none());
        assert_eq!(output["admission"]["terminal_acknowledged"], false);
        run.assert_counted_as("no_result");
        assert_eq!(run.job_leases.len(), 1);
        assert!(!run.job_leases[0].terminal_acknowledged);
        assert!(run.job_leases[0].exit_code.is_none());
        assert_eq!(run.job_leases[0].identity.remote_build_id, Some(42));
        // An unconfirmed exit is lost process observation. The owner reports
        // it for temporary bypass and keeps the reservation (5a6d2eae), so no
        // release, quarantine or other worker action may follow.
        let report = format!(
            "POST /workers/mock-job-worker/process-observation-failure?build_id=42&local_wrapper_id={}",
            urlencoding::encode(&run.job_leases[0].identity.local_wrapper_id)
        );
        let worker_requests: Vec<_> = run
            .daemon_requests
            .iter()
            .filter(|r| r.starts_with("POST /workers/"))
            .collect();
        assert_eq!(
            worker_requests,
            [&report],
            "{exit_code}: {:?}",
            run.daemon_requests
        );
        assert!(
            !run.daemon_requests
                .iter()
                .any(|r| r.starts_with("POST /release-worker?")),
            "{exit_code}: {:?}",
            run.daemon_requests
        );
    }
}

/// A fast failing compilation must reach the spool before process exit.
#[cfg(target_os = "linux")]
#[test]
fn exec_records_boundaries_before_exiting_on_remote_failure() {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    };
    let before = now();
    let run = run_isolated_exec_with_env(
        "",
        false,
        true,
        true,
        &["--", "cargo", "check"],
        FallbackDaemonFixture::MockCompletedJob {
            exit_code: 101,
            stderr: "compile failed",
            fail_collection: false,
            reject_test_report: false,
            full_stderr: false,
            stdout: MockStdout::Receipt(""),
            warm_offer_first: false,
        },
        &[("RCH_BENCH_REQUEST", "fixture-private-request")],
    );
    let after = now();
    assert_eq!(run.status.code(), Some(101), "{}", run.stderr);
    assert_eq!(run.envelope()["outcome"], "completed", "{}", run.stderr);
    assert_eq!(run.envelope()["location"], "remote", "{}", run.stderr);
    run.assert_remote_measurements(true);
    // Dependency discovery runs one read-only Cargo query. Compare the
    // entire call log so a local build on either side cannot go unnoticed.
    assert!(run.only_locked_metadata && !run.ssh_ran, "{}", run.stderr);
    assert_eq!(run.corpus.lines().count(), 1, "{}", run.stderr);
    assert!(!run.corpus.contains("fixture-private-"));
    let record: serde_json::Value = serde_json::from_str(&run.corpus).unwrap();
    let timing = &record["timing"];
    assert_eq!(record["argv_encoding"], "literal-argv.v1");
    assert_eq!(
        record["argv_redacted"],
        serde_json::json!(["cargo", "check"])
    );
    assert_eq!(
        record["argv_correlation"],
        rabs_protocol::redaction::correlation_hash(b"cargo\0check\0")
    );
    assert_eq!(record["outcome_value"], 101);
    assert_eq!(timing["version"], 2);
    for key in ["agent", "session", "clock_domain"] {
        assert!(timing[key].is_u64(), "{key}");
    }
    let start = timing["ingress_unix_ms"].as_u64().unwrap();
    let end = timing["completion_unix_ms"].as_u64().unwrap();
    let written = record["recorded_at_unix_ms"].as_u64().unwrap();
    assert!(before <= u128::from(start) && start <= end);
    assert!(end <= written && u128::from(written) <= after);
    let elapsed = timing["end_ns"].as_u64().unwrap() - timing["start_ns"].as_u64().unwrap();
    assert!(elapsed > 0);
    assert_eq!(timing["elapsed_ns"], elapsed);
    let dispatch = &timing["dispatch"];
    let receipt = run.envelope();
    let admission = &receipt["admission"];
    let hash = |s: &str| rabs_protocol::redaction::correlation_hash(s.as_bytes());
    assert_eq!(dispatch["request"], hash("fixture-private-request"));
    assert_eq!(
        dispatch["wrapper"],
        hash(admission["local_wrapper_id"].as_str().unwrap())
    );
    assert_eq!(dispatch["truncated"], false);
    let worker = hash(admission["worker_id"].as_str().unwrap());
    let build: u64 = admission["remote_build_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(dispatch["admissions"], serde_json::json!([[worker, build]]));
    let attempts = dispatch["attempts"].as_array().unwrap();
    assert_eq!(receipt["remote_attempts"], attempts.len());
    let first = &attempts[0];
    assert_eq!(first["ordinal"], 1);
    assert_eq!(
        first["queue_timing_v1"],
        serde_json::json!({"request": hash("fixture-private-request"),
            "build_id": build, "queued": false, "wait_ns": 0})
    );
    assert_eq!(first["expects_row"], true);
    assert!(first["start_ns"].as_u64().unwrap() >= timing["start_ns"].as_u64().unwrap());
    assert_eq!(first["end_ns"], timing["end_ns"]);
    assert_eq!(first["phases"]["exec"], receipt["timing"]["exec"]);
    assert_eq!(
        first["admission_ns"].as_u64().unwrap() / 1_000_000,
        receipt["admission_ms"]
    );
}

/// rchd records a selection's `classification_us` as the compilation
/// decision latency (bd-bjk4l). `rch exec` sends the time it spent
/// classifying the command. An unclassified `--job` omits the measurement
/// so rchd cannot count it as an instant decision.
/// Only the selection request matters here, so the fixture daemon leaves each
/// selection unconfirmed and the run stops there.
#[cfg(unix)]
#[test]
fn exec_reports_its_classification_time_and_none_for_jobs() {
    fn reported_classification_us(run: &FallbackGateRun) -> Option<String> {
        let selection = run
            .daemon_requests
            .iter()
            .find(|request| request.starts_with("GET /select-worker?"))
            .unwrap_or_else(|| panic!("no selection: {:?}; {}", run.daemon_requests, run.stderr));
        selection
            .split(['?', '&'])
            .find_map(|parameter| parameter.strip_prefix("classification_us="))
            .map(str::to_owned)
    }

    let classified = run_isolated_exec_with_socket(
        "",
        true,
        true,
        false,
        &["--", "make"],
        FallbackDaemonFixture::UnconfirmedSelection,
    );
    let reported = reported_classification_us(&classified).unwrap_or_else(|| {
        panic!(
            "a classified command reports its classification time: {:?}",
            classified.daemon_requests
        )
    });
    let micros: u64 = reported.parse().unwrap();
    assert!(
        micros > 0,
        "classification_us={micros} is not a measurement: {:?}",
        classified.daemon_requests
    );

    let job = run_isolated_exec_with_socket(
        "",
        false,
        false,
        true,
        &["--job", "--", "gate-fixture", "--mutation"],
        FallbackDaemonFixture::UnconfirmedSelection,
    );
    assert_eq!(
        reported_classification_us(&job),
        None,
        "a job is not classified: {:?}",
        job.daemon_requests
    );
}

/// bd-8csrs: with the default `build_slots`, a pinned `rch exec --job` was
/// refused on every 2-3 slot worker, because a job's payload never sizes it
/// (`sh -c 'cargo test -j 1'` is estimated at the default). The client now
/// marks such a default `cores_default=1` so rchd can fit it to the pinned
/// worker. A job that is itself a Cargo command stating `-j`, and every
/// compilation, keep an unmarked count that rchd never fits.
#[cfg(unix)]
#[test]
fn exec_marks_only_a_defaulted_job_estimate_as_fittable() {
    fn selection(run: &FallbackGateRun) -> std::collections::BTreeMap<String, String> {
        let request = run
            .daemon_requests
            .iter()
            .find(|request| request.starts_with("GET /select-worker?"))
            .unwrap_or_else(|| panic!("no selection: {:?}; {}", run.daemon_requests, run.stderr));
        // Check before collecting into a map. rchd counts repeated keys
        // and aliases separately when deciding if this is a pin (GH #156).
        let selectors: Vec<_> = request
            .split(['?', '&'])
            .filter_map(|field| field.split_once('='))
            .filter(|(key, _)| {
                matches!(
                    *key,
                    "worker" | "workers" | "preferred" | "preferred_worker" | "preferred_workers"
                )
            })
            .collect();
        assert_eq!(selectors, [("worker", "small")], "{request}");
        request
            .split_once('?')
            .unwrap()
            .1
            .split('&')
            .map(|parameter| {
                let (key, value) = parameter.split_once('=').unwrap();
                (key.to_owned(), value.to_owned())
            })
            .collect()
    }

    let default = rch_common::CompilationConfig::default()
        .build_slots
        .to_string();
    // The canary's payload shape. A script that is only a Cargo command is
    // refused before selection (RCH-E301, shell-wrapped cargo).
    let shell_job = [
        "--job",
        "--worker",
        "small",
        "--",
        "sh",
        "-c",
        "mkdir -p out && cargo test -j 1 > out/test.txt 2>&1; echo rc=$? >> out/test.txt",
    ];
    let cargo_job = [
        "--job", "--worker", "small", "--", "cargo", "test", "-j", "3",
    ];
    let compilation = ["--worker", "small", "--", "cargo", "build"];
    // Both ways of pinning must put exactly one selector on the wire.
    // An explicit CLI pin also supersedes any inherited environment list.
    for (args, inherited) in [
        (&compilation[2..], "small"),
        (&compilation[..], "other,another"),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            true,
            true,
            args,
            FallbackDaemonFixture::UnconfirmedSelectionWithWorkerEnv(inherited),
        );
        selection(&run);
    }
    for (args, cores, job, marked) in [
        (&shell_job[..], default.as_str(), true, true),
        (&cargo_job[..], "3", true, false),
        (&compilation[..], default.as_str(), false, false),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            true,
            true,
            args,
            FallbackDaemonFixture::UnconfirmedSelection,
        );
        let query = selection(&run);
        let context = format!("{args:?}: {query:?}");
        assert_eq!(query.get("worker"), Some(&"small".to_owned()), "{context}");
        assert_eq!(query.get("cores"), Some(&cores.to_owned()), "{context}");
        assert_eq!(query.contains_key("job_mode"), job, "{context}");
        assert_eq!(
            query.get("cores_default").map(String::as_str),
            marked.then_some("1"),
            "{context}"
        );
    }
}

/// bd-tmo7w: `timeout 300 cargo test` was refused with advice about Rustup.
#[cfg(unix)]
#[test]
fn a_launcher_before_cargo_is_read_or_named_in_the_refusal() {
    init_test_logging();
    for (command, reason) in [
        // These get as far as the daemon, and there is none.
        (&["timeout", "300", "cargo", "check"][..], None),
        (&["nice", "cargo", "check"], None),
        (&["time", "cargo", "check"], None),
        (&["sudo", "cargo", "check"], Some("because of `sudo`;")),
    ] {
        let args = [&["--"], command].concat();
        let run = run_isolated_exec("", false, true, false, &args);
        let context = format!("{command:?}: stderr={}", run.stderr);
        assert_eq!(run.status.code(), Some(1), "{context}");
        assert!(!run.local_cargo_ran, "cargo ran locally; {context}");
        assert_contains(&run.stderr, reason.unwrap_or("daemon unavailable"));
        assert!(!run.stderr.contains("rustup show"), "{context}");
        assert_eq!(
            run.stderr.contains("client_toolchain_unresolved"),
            reason.is_some(),
            "{context}"
        );
        assert_eq!(
            run.envelope()["refusal"]["command_started"],
            false,
            "{context}"
        );
    }

    // A command that no worker can ever take must not look like a busy pool: a
    // script tried one 146 times. Asking for workers changes nothing about it.
    // A toolchain that Rustup did not name may be there the next time.
    for (command, resolved, disposition, code, retry) in [
        (["sudo", "cargo", "check"], true, "permanent", 1, false),
        (["nice", "cargo", "check"], false, "unknown", 103, true),
    ] {
        for pinned in [&[][..], &[("RCH_WORKER", "one,two")]] {
            let run = run_isolated_exec_with_env(
                "",
                true,
                resolved,
                true,
                &[&["--"], &command[..]].concat(),
                FallbackDaemonFixture::Missing,
                pinned,
            );
            let context = format!("{command:?} {pinned:?}: stderr={}", run.stderr);
            assert_eq!(run.status.code(), Some(code), "{context}");
            assert!(!run.local_cargo_ran, "cargo ran locally; {context}");
            assert_contains(&run.stderr, "client_toolchain_unresolved");
            assert_eq!(run.stderr.contains("retryable"), retry, "{context}");
            assert!(!run.stderr.contains("requested worker set"), "{context}");
            let refusal = &run.envelope()["refusal"];
            assert_eq!(refusal["source"], "selection", "{context}");
            assert_eq!(refusal["disposition"], disposition, "{context}");
            assert_eq!(refusal["command_started"], false, "{context}");
        }
    }
}

#[cfg(unix)]
#[test]
fn exec_allow_local_fallback_false_refuses_every_remote_failure_exit() {
    init_test_logging();
    // #114: `compilation.allow_local_fallback = false` must fail closed, run
    // nothing locally, and leave a refusal (not a fallback) in the ledger.
    for (resolved_toolchain, reason) in [
        (true, "daemon unavailable"),
        (false, "client_toolchain_unresolved"),
    ] {
        let run = run_exec_against_absent_daemon(false, resolved_toolchain, false);
        let context = format!("{reason}: stderr={}", run.stderr);
        assert_eq!(run.status.code(), Some(1), "{context}");
        assert!(!run.local_cargo_ran, "cargo ran locally; {context}");
        assert_contains(
            &run.stderr,
            "[RCH] refusing local fallback (compilation.allow_local_fallback=false; ",
        );
        assert_contains(&run.stderr, reason);
        let envelope = run.envelope();
        assert_eq!(envelope["outcome"], "refused", "{context}");
        assert_eq!(envelope["location"], "local", "{context}");
        assert_eq!(
            envelope["refusal"]["command_started"], false,
            "neither case reached a daemon: {envelope}"
        );
        let refusal = run
            .incident("RCH-I012")
            .unwrap_or_else(|| panic!("no RCH-I012 refusal incident: {:?}", run.incidents));
        assert_eq!(refusal["local_fallback_allowed"], false, "{context}");
        assert_eq!(
            refusal["details"]["policy"], "compilation.allow_local_fallback=false",
            "{context}"
        );
        assert!(
            run.incident("RCH-I011").is_none(),
            "a local-fallback incident was recorded: {:?}",
            run.incidents
        );
        if resolved_toolchain {
            let socket = run
                .incident("RCH-I010")
                .unwrap_or_else(|| panic!("no RCH-I010 socket incident: {:?}", run.incidents));
            assert_eq!(socket["local_fallback_allowed"], false, "{context}");
        }
    }
}

#[cfg(unix)]
#[test]
fn exec_allow_local_fallback_true_still_falls_back_locally() {
    init_test_logging();
    // Control for the test above: the default fail-open behaviour is intact.
    for resolved_toolchain in [true, false] {
        let run = run_exec_against_absent_daemon(true, resolved_toolchain, false);
        let context = format!(
            "resolved_toolchain={resolved_toolchain}: stderr={}",
            run.stderr
        );
        assert_eq!(run.status.code(), Some(0), "{context}");
        assert!(run.local_cargo_ran, "cargo did not run locally; {context}");
        assert_eq!(run.envelope()["outcome"], "completed", "{context}");
        let fallback = run
            .incident("RCH-I011")
            .unwrap_or_else(|| panic!("no RCH-I011 fallback incident: {:?}", run.incidents));
        assert_eq!(fallback["local_fallback_allowed"], true, "{context}");
        run.assert_counted_as("ran_here");
        // It counts before it runs, so killing it there leaves no lost job.
        assert_eq!(run.commands_at_local_start, run.commands, "{context}");
    }
}

#[cfg(unix)]
#[test]
fn exec_require_remote_refusal_outranks_allow_local_fallback() {
    init_test_logging();
    // With both gates set, the typed remote-required refusal and its
    // retryable exit code (103) are what callers see.
    for allow_local_fallback in [true, false] {
        let run = run_exec_against_absent_daemon(allow_local_fallback, true, true);
        let context = format!(
            "allow_local_fallback={allow_local_fallback}: stderr={}",
            run.stderr
        );
        assert_eq!(run.status.code(), Some(103), "{context}");
        assert!(!run.local_cargo_ran, "cargo ran locally; {context}");
        assert_contains(&run.stderr, "remote required; refusing local fallback");
        let receipt: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
        let cause = &receipt["refusal"];
        assert_eq!(cause["incident_code"], "RCH-I010");
        assert_eq!(cause["source"], "daemon");
        assert_eq!(cause["disposition"], "transient");
        assert_eq!(cause["command_started"], false);
        assert_eq!(
            cause["local_wrapper_id"],
            run.job_leases[0].identity.local_wrapper_id
        );
        assert!(cause["attempts"].as_array().unwrap().is_empty());
        assert!(receipt.get("admission").is_none());
        let refusal = run
            .incident("RCH-I012")
            .unwrap_or_else(|| panic!("no RCH-I012 refusal incident: {:?}", run.incidents));
        assert_eq!(refusal["local_fallback_allowed"], false, "{context}");
    }
}

#[cfg(unix)]
#[test]
fn exec_honors_command_local_remote_requirement_before_fallback() {
    for (ambient, prefix, refused) in [
        (false, vec!["OTHER=unchanged", "RCH_REQUIRE_REMOTE=1"], true),
        (
            false,
            vec!["/usr/bin/env", "--", "RCH_REQUIRE_REMOTE=YES"],
            true,
        ),
        (
            false,
            vec![
                "/usr/bin/env",
                "RCH_REQUIRE_REMOTE=1",
                "RCH_REQUIRE_REMOTE=0",
            ],
            false,
        ),
        (true, vec!["/usr/bin/env", "RCH_REQUIRE_REMOTE=0"], true),
    ] {
        let mut args = vec!["--"];
        args.extend(prefix);
        args.extend(["cargo", "build", "--artifact-dir", "dist"]);
        let run = run_isolated_exec("", true, true, ambient, &args);
        assert_eq!(run.local_cargo_ran, !refused, "{args:?}: {}", run.stderr);
        assert_eq!(
            run.envelope()["outcome"],
            if refused { "refused" } else { "completed" }
        );
        assert_eq!(
            run.status.code(),
            Some(i32::from(refused)),
            "{args:?}: {}",
            run.stderr
        );
    }
}

#[cfg(unix)]
#[test]
fn exec_require_remote_flag_refuses_a_non_compilation_command() {
    init_test_logging();
    // #123: `--require-remote` is RCH_REQUIRE_REMOTE=1 for one call. The
    // isolated environment has no RCH_REQUIRE_REMOTE, so the flag alone must
    // turn the silent local run (the control) into the RCH-E301 refusal.
    // The command prints the marker but never spells it, so rch's own log of
    // the command text cannot satisfy or break the checks below.
    let marker = "non-compilation-ran-locally";
    let print_marker = ["printf", "%s-%s\\n", "non-compilation", "ran-locally"];
    let control = run_isolated_exec(
        "",
        true,
        true,
        false,
        &[&["--"][..], &print_marker[..]].concat(),
    );
    let context = format!("control: stderr={}", control.stderr);
    assert_eq!(control.status.code(), Some(0), "{context}");
    assert!(
        control.stdout.contains(marker) || control.stderr.contains(marker),
        "{context}"
    );
    assert_eq!(control.envelope()["outcome"], "completed", "{context}");

    let run = run_isolated_exec(
        "",
        true,
        true,
        false,
        &[&["--require-remote", "--"][..], &print_marker[..]].concat(),
    );
    let context = format!("--require-remote: stderr={}", run.stderr);
    assert_eq!(run.status.code(), Some(1), "{context}");
    assert!(
        !run.stdout.contains(marker) && !run.stderr.contains(marker),
        "the command ran locally; {context}"
    );
    assert_contains(
        &run.stderr,
        "remote required; refusing local fallback [RCH-E301] (non-compilation command)",
    );
    assert_eq!(run.envelope()["outcome"], "refused", "{context}");
    let refusal = run
        .incident("RCH-I012")
        .unwrap_or_else(|| panic!("no RCH-I012 refusal incident: {:?}", run.incidents));
    assert_eq!(refusal["local_fallback_allowed"], false, "{context}");
}

#[cfg(unix)]
#[test]
fn exec_cargo_scripts_and_queries_never_reserve_a_worker() {
    for cargo_args in [
        vec!["cargo", "test", "-h"],
        vec!["cargo", "+nightly", "test", "--help"],
        vec!["cargo", "-V", "build"],
        vec!["cargo", "-Zscript", "check", "--manifest-path", "script.rs"],
        vec![
            "cargo",
            "+nightly",
            "test",
            "-Z",
            "script",
            "--manifest-path",
            "script.rs",
        ],
        vec!["cargo", "check", "--manifest-path=scripts/a file.rs"],
        vec!["cargo", "-Zscript", "check", "-m", "script.rs"],
        vec!["cargo", "+nightly", "-Z", "script", "test", "-mscript.rs"],
        vec!["cargo", "check", "-m=scripts/a file.rs"],
        vec!["cargo", "check", "-qm", "script.rs"],
        vec!["cargo", "check", "-vvmscript.rs"],
    ] {
        for (environment_remote, flag_remote) in [(false, false), (true, false), (false, true)] {
            let mut args = Vec::new();
            if flag_remote {
                args.push("--require-remote");
            }
            args.push("--");
            args.extend_from_slice(&cargo_args);
            // The listening daemon records any request, and Cargo/SSH are
            // explicit boundary sentinels. Scripts and queries must be told
            // from builds before admission, source planning, or a durable
            // build lease.
            let run = run_isolated_exec_with_socket(
                "",
                true,
                true,
                environment_remote,
                &args,
                FallbackDaemonFixture::UnconfirmedSelection,
            );
            let context = format!("{args:?}, remote_env={environment_remote}: {}", run.stderr);
            let remote_required = environment_remote || flag_remote;
            assert_eq!(
                run.status.code(),
                Some(i32::from(remote_required)),
                "{context}"
            );
            assert_eq!(run.local_cargo_ran, !remote_required, "{context}");
            assert!(
                run.daemon_requests.is_empty(),
                "{context}: {:?}",
                run.daemon_requests
            );
            assert!(run.job_leases.is_empty(), "{context}");
            assert!(!run.ssh_ran, "{context}");
            assert!(run.incident("RCH-I011").is_none(), "{context}");
            let envelope = run.envelope();
            assert_eq!(
                envelope["outcome"],
                if remote_required {
                    "refused"
                } else {
                    "completed"
                },
                "{context}"
            );
            if remote_required {
                assert_contains(&run.stderr, "[RCH-E301]");
                assert!(!run.stderr.contains("retryable"), "{context}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn exec_result_destination_refuses_unusable_roots_before_admission() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::Builder::new()
        .prefix("rch-result-dest-")
        .tempdir_in("/tmp")
        .unwrap();
    let file = root.path().join("regular-file");
    std::fs::write(&file, b"not a directory").unwrap();
    let writable_by_others = root.path().join("shared");
    std::fs::create_dir(&writable_by_others).unwrap();
    std::fs::set_permissions(&writable_by_others, std::fs::Permissions::from_mode(0o777)).unwrap();
    for destination in [
        std::path::PathBuf::from("relative-output"),
        root.path().join("missing"),
        root.path().join("../escape"),
        file,
        writable_by_others,
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            true,
            true,
            false,
            &[
                "--job",
                "--result-dir",
                "reports",
                "--result-dest",
                destination.to_str().unwrap(),
                "--",
                "make",
            ],
            FallbackDaemonFixture::UnconfirmedSelection,
        );
        let context = format!("{}: {}", destination.display(), run.stderr);
        assert_eq!(run.status.code(), Some(2), "{context}");
        assert_eq!(run.envelope()["error_code"], "RCH-E001", "{context}");
        assert!(run.daemon_requests.is_empty(), "{context}");
        assert!(run.job_leases.is_empty(), "{context}");
        assert!(!run.local_cargo_ran && !run.ssh_ran, "{context}");
    }
}

#[cfg(unix)]
#[test]
fn exec_result_destination_protects_explicit_cargo_workspace_metadata_before_admission() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = tempfile::Builder::new()
        .prefix("rch-result-source-")
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let root = directory.path().canonicalize().unwrap();
    let home = root.join("home");
    let config_dir = root.join("config");
    let state_dir = root.join("state");
    let bin = root.join("bin");
    let projects = root.join("projects");
    let project = projects.join("app");
    let workspace = projects.join("owner");
    let external = root.join("outputs");
    for path in [
        &home,
        &config_dir,
        &state_dir,
        &bin,
        &project.join("src"),
        &workspace.join(".cargo"),
        &external,
    ] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nworkspace = \"../owner\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "").unwrap();
    std::fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = [\"../app\"]\n",
    )
    .unwrap();
    // The source planner sends this sibling owner's metadata even for --job.
    // Mapping .cargo results back into the owner would replace source inputs.
    let protected = workspace.join(".cargo/config.toml");
    let original = b"[build]\njobs = 2\n";
    std::fs::write(&protected, original).unwrap();
    let alias = root.join("workspace-alias");
    symlink(&workspace, &alias).unwrap();

    let sentinel = root.join("workload-ran");
    for executable in ["make", "ssh"] {
        let path = bin.join(executable);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n: > '{}'\nexit 99\n", sentinel.display()),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    symlink("/bin/sh", bin.join("sh")).unwrap();
    let socket = root.join("daemon.sock");
    let daemon =
        FallbackDaemonServer::start(&socket, FallbackDaemonFixture::UnconfirmedSelection).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[general]\nsocket_path = \"{socket}\"\n\n\
             [self_healing]\nhook_starts_daemon = false\n\n\
             [compilation]\nallow_local_fallback = false\n\n\
             [path_topology]\ncanonical_root = \"{projects}\"\nalias_root = \"{alias}\"\n",
            socket = socket.display(),
            projects = projects.display(),
            alias = root.join("alias").display(),
        ),
    )
    .unwrap();

    let run = |destination: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("PATH", &bin)
            .env("HOME", &home)
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("RCH_STATE_HOME", &state_dir)
            .env("RCH_DISABLE_CONFIG_CACHE", "1")
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("RCH_RESTART_ADMISSION_WAIT_SECS", "0")
            .current_dir(&project)
            .stdin(std::process::Stdio::null())
            .args([
                "--json",
                "exec",
                "--job",
                "--result-dir",
                ".cargo",
                "--result-dest",
            ])
            .arg(destination)
            .args(["--", "make"])
            .output()
            .expect("run mapped job from explicit workspace member")
    };
    for destination in [&workspace, &alias] {
        let output = run(destination);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let context = format!("{}: {stderr}; stdout={stdout}", destination.display());
        assert_eq!(output.status.code(), Some(2), "{context}");
        assert_contains(&stderr, "--result-dest overlaps source");
        let envelope: serde_json::Value = serde_json::from_str(
            stdout
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(envelope["outcome"], "collection_error", "{context}");
        assert_eq!(envelope["error_code"], "RCH-E001", "{context}");
        assert!(!sentinel.exists(), "{context}");
        assert_eq!(std::fs::read(&protected).unwrap(), original, "{context}");
        let leases = std::fs::read_dir(state_dir.join("job-leases"))
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| {
                        path.extension()
                            .is_some_and(|extension| extension == "json")
                    })
                    .count()
            })
            .unwrap_or_else(|error| {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                0
            });
        assert_eq!(leases, 0, "{context}");
    }
    // A disjoint result root must still reach ordinary worker admission.
    let output = run(&external);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "fixture never confirms a worker");
    assert!(!stderr.contains("[RCH-E001]"), "{stderr}");
    let (requests, release_timing) = daemon.finish();
    assert!(release_timing.is_none(), "no worker was admitted");
    assert_eq!(
        requests.len(),
        2,
        "invalid roots reached admission: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("GET /select-worker?")),
        "disjoint result root did not reach worker admission: {stderr}"
    );
    assert!(!sentinel.exists(), "{stderr}");
    assert_eq!(std::fs::read(&protected).unwrap(), original);
    assert!(std::fs::read_dir(&external).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn exec_result_destination_never_falls_back_to_an_unmapped_local_job() {
    let destination = tempfile::Builder::new()
        .prefix("rch-result-dest-")
        .tempdir_in("/tmp")
        .unwrap();
    // Owner-only like a `mkdir -m 700` result root. Under the fleet's umask
    // 002 a plain tempdir is 0775, which result-root verification refuses
    // first (collection_error), masking the policy refusal checked here
    // (bd-t19ig).
    std::fs::set_permissions(
        destination.path(),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    for policy in ["force_local = true\n", "enabled = false\n", ""] {
        let run = run_isolated_exec(
            policy,
            true,
            true,
            false,
            &[
                "--job",
                "--result-dir",
                "reports",
                "--result-dest",
                destination.path().to_str().unwrap(),
                "--",
                "make",
            ],
        );
        let context = format!("{policy:?}: {}", run.stderr);
        assert!(!run.status.success(), "{context}");
        assert!(!run.local_cargo_ran && !run.ssh_ran, "{context}");
        assert_eq!(run.envelope()["outcome"], "refused", "{context}");
        assert!(!destination.path().join("reports").exists(), "{context}");
    }
}

#[cfg(unix)]
#[test]
fn exec_require_remote_flag_outranks_force_local_config() {
    init_test_logging();
    // #123: RCH_REQUIRE_REMOTE=1 yields to an explicit `force_local = true`
    // because the cargo shim exports it into every agent (bd-nfo8f). The flag
    // is always the caller's own request, so like `--worker` it refuses
    // instead of running the build locally.
    let env_only = run_isolated_exec(
        "force_local = true\n",
        true,
        true,
        true,
        &["--", "cargo", "check"],
    );
    let context = format!("RCH_REQUIRE_REMOTE=1: stderr={}", env_only.stderr);
    assert_eq!(env_only.status.code(), Some(0), "{context}");
    assert!(
        env_only.local_cargo_ran,
        "config force_local must run locally; {context}"
    );

    let run = run_isolated_exec(
        "force_local = true\n",
        true,
        true,
        false,
        &["--require-remote", "--", "cargo", "check"],
    );
    let context = format!("--require-remote: stderr={}", run.stderr);
    assert_eq!(run.status.code(), Some(1), "{context}");
    assert!(!run.local_cargo_ran, "cargo ran locally; {context}");
    assert_contains(
        &run.stderr,
        "remote required; refusing local fallback (force_local)",
    );
    assert_eq!(run.envelope()["outcome"], "refused", "{context}");
}

/// GH #184: one setting keeps `cargo run` on this machine, whichever way it
/// gets to rch. The program keeps its arguments, input and exit status. Every
/// other build still needs a worker; none can be reached here.
#[cfg(unix)]
#[test]
fn cargo_run_local_setting_decides_for_shim_exec_and_previews() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::Builder::new()
        .prefix("rch-run-local-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = std::fs::canonicalize(temp.path()).unwrap();
    let (home, config_dir) = (root.join("home"), root.join("config"));
    let project = root.join("projects/app");
    let project_config = project.join(".rch/config.toml");
    let (tools, ran) = (root.join("tools"), root.join("ran"));
    for dir in [
        &home,
        &config_dir,
        &tools,
        &project.join("src"),
        &project.join(".rch"),
        // Marks the top folder, so that the settings also hold in `src`.
        &project.join(".git"),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
    let real_cargo = tools.join("real-cargo");
    for (path, body) in [
        (
            &real_cargo,
            format!(
                "#!/bin/sh\n[ \"$1\" != metadata ] || exit 1\n\
                 {{ printf '[%s]' \"$@\"; cat; }} >> '{}'\nexit 7\n",
                ran.display()
            ),
        ),
        // `cargo +nightly run` reaches Cargo through `rustup run nightly`.
        (
            &tools.join("rustup"),
            "#!/bin/sh\n[ \"$1 $2\" = 'run nightly' ] || exit 1\nshift 2\nexec \"$@\"\n".to_owned(),
        ),
    ] {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[general]\nsocket_path = \"{root}/absent.sock\"\n\
             [self_healing]\nhook_starts_daemon = false\ndaemon_installs_hooks = false\n\
             [output]\nvisibility = \"summary\"\n\
             [path_topology]\ncanonical_root = \"{root}/projects\"\nalias_root = \"{root}/alias\"\n",
            root = root.display()
        ),
    )
    .unwrap();
    std::fs::write(config_dir.join("workers.toml"), "workers = []\n").unwrap();

    let rch = std::path::Path::new(env!("CARGO_BIN_EXE_rch"));
    let shims = home.join(".rch/shims");
    let path = std::env::join_paths([
        shims.as_path(),
        rch.parent().unwrap(),
        &tools,
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/bin"),
    ])
    .unwrap();
    let run = |program: &std::path::Path, args: &[&str]| {
        let mut child = Command::new(program)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &path)
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("RCH_STATE_HOME", root.join("state"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("RCH_REAL_CARGO", &real_cargo)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("RCH_RESTART_ADMISSION_WAIT_SECS", "0")
            .env("RUSTUP_TOOLCHAIN", "stable")
            .current_dir(&project)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // A refused command ends without reading its input.
        let _ = child.stdin.take().unwrap().write_all(b"typed");
        child.wait_with_output().unwrap()
    };
    let shim = shims.join("cargo");
    let installed = run(rch, &["shim", "install", "--no-toolchains"]);
    assert!(installed.status.success(), "{installed:?}");
    let settings = [
        // `config set`, value in the project's file, whether it is on.
        (None, None, false),
        (Some("true"), None, true),
        (None, Some("false"), false),
        (Some("false"), Some("true"), true),
    ];
    for (user, in_project, on) in settings {
        if let Some(value) = user {
            let set = run(
                rch,
                &["config", "set", "compilation.cargo_run_local", value],
            );
            assert!(set.status.success(), "{set:?}");
        }
        if let Some(value) = in_project {
            std::fs::write(
                &project_config,
                format!("[compilation]\ncargo_run_local = {value}\n"),
            )
            .unwrap();
        }
        let context = format!("user {user:?}, project {in_project:?}");
        for (args, received) in [
            (&["run"][..], Some("[run]typed")),
            (
                &["r", "-p", "app", "--", "two words"][..],
                Some("[r][-p][app][--][two words]typed"),
            ),
            (&["+nightly", "run"][..], Some("[run]typed")),
            (&["build"][..], None),
            (&["build", "--bin", "run"][..], None),
            (&["test", "run"][..], None),
            (&["nextest", "run"][..], None),
        ] {
            let through_exec = [&["exec", "--", "cargo"][..], args].concat();
            for (program, args) in [(shim.as_path(), args), (rch, through_exec.as_slice())] {
                // Only the shim forbids a local fallback by itself.
                let mut words = args.to_vec();
                if program == rch && !(on && received.is_some()) {
                    words.insert(1, "--require-remote");
                }
                std::fs::write(&ran, "").unwrap();
                let output = run(program, &words);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let context = format!("{context}: {} {words:?}: {stderr}", program.display());
                let here = std::fs::read_to_string(&ran).unwrap();
                match received.filter(|_| on) {
                    Some(received) => {
                        assert_eq!(here, received, "{context}");
                        assert_eq!(output.status.code(), Some(7), "{context}");
                        assert_contains(&stderr, "[RCH] local (compilation.cargo_run_local)");
                    }
                    None => {
                        assert_eq!(here, "", "{context}");
                        assert!(!output.status.success(), "{context}");
                        assert!(!stderr.contains("cargo_run_local"), "{context}");
                    }
                }
            }
        }

        // The previews give the same answer, also for a build in a list.
        for (line, runs) in [
            ("cargo run", true),
            ("cd src && cargo build && cargo run 2>&1 | tail", true),
            ("RCH_REQUIRE_REMOTE=1 cargo run", false),
            ("cargo run && cargo build", false),
        ] {
            let output = run(rch, &["--json", "diagnose", line]);
            let diagnosis: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            let decision = &diagnosis["data"]["decision"];
            let context = format!("{context}: {line}: {decision}");
            assert_eq!(decision["would_intercept"], !(on && runs), "{context}");
            assert_eq!(
                decision["reason"]
                    .as_str()
                    .unwrap()
                    .contains("compilation.cargo_run_local"),
                on && runs,
                "{context}"
            );
        }
        let output = run(rch, &["--json", "admit", "--", "cargo", "run"]);
        let admission: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            admission["data"]["recommendation"] == "local",
            on,
            "{context}: {admission}"
        );
        // A caller who asks for a worker with the command never runs it here.
        std::fs::write(&ran, "").unwrap();
        let refused = run(rch, &["exec", "--require-remote", "--", "cargo", "run"]);
        assert!(!refused.status.success(), "{context}: {refused:?}");
        assert_eq!(std::fs::read_to_string(&ran).unwrap(), "", "{context}");
    }
}

/// The hook rewrites `cargo test > report` and `cargo test | tail`. The shell
/// must get the streams of the remote program as it would from a local one.
#[cfg(unix)]
#[test]
fn exec_delivers_the_remote_programs_stdout_on_stdout() {
    const REPORT: &str = "running 1 test\ntest adds ... ok\n\nno final newline";
    let run = |stdout, args: &[&str]| {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            true,
            true,
            args,
            FallbackDaemonFixture::MockCompletedJob {
                exit_code: 0,
                stderr: "   Compiling app v0.1.0\n",
                fail_collection: false,
                reject_test_report: false,
                full_stderr: false,
                stdout,
                warm_offer_first: false,
            },
        );
        let context = format!("{stdout:?} {args:?}: {}{}", run.stdout, run.stderr);
        assert_eq!(run.status.code(), Some(0), "{context}");
        assert!(run.stderr.contains("Compiling app"), "{context}");
        assert!(!run.stdout.contains("Compiling app"), "{context}");
        assert_eq!(run.job_leases.len(), 1, "{context}");
        assert!(run.job_leases[0].terminal_acknowledged, "{context}");
        run
    };

    let test = ["--", "cargo", "test"];
    for args in [
        &test[..],
        &["--", "cargo", "bench"],
        &["--job", "--", "gate-fixture"],
    ] {
        let run = run(MockStdout::Read(REPORT), args);
        assert_eq!(run.stdout, REPORT, "{args:?}");
        assert!(!run.stderr.contains("test adds"), "{}", run.stderr);
    }

    // rch's telemetry follows the program's last byte on the same stream.
    for (raw, delivered) in [
        ("42---RCH-TELEMETRY---\n{\"cpu\":1}\n", "42"),
        ("42\n---RCH-TELEMETRY---\n{\"cpu\":1}\n", "42\n"),
        ("---RCH-TELEMETRY---\n{\"cpu\":1}\n", ""),
    ] {
        let run = run(MockStdout::Read(raw), &test);
        assert_eq!(run.stdout, delivered, "{raw:?}");
        assert!(!run.stderr.contains("\"cpu\":1"), "{}", run.stderr);
    }

    // A machine caller reads one receipt from stdout and nothing else.
    let receipt = run(MockStdout::Receipt(REPORT), &test);
    assert_eq!(receipt.envelope()["outcome"], "completed");
    assert_eq!(receipt.stdout.trim_end().lines().count(), 1);
    assert!(receipt.stderr.contains("test adds"), "{}", receipt.stderr);

    // Cargo's records name the worker's files. A program's own option does not
    // ask Cargo for them.
    const RECORD: &str = "{\"reason\":\"compiler-message\",\"manifest_path\":\"/worker/app\"}\n";
    for args in [
        &["--", "cargo", "check", "--message-format=json"][..],
        &["--", "cargo", "check", "--message-format", "short,json"],
    ] {
        let run = run(MockStdout::Read(RECORD), args);
        assert_eq!(run.stdout, "", "{args:?}");
        assert!(run.stderr.contains("compiler-message"), "{}", run.stderr);
    }
    for args in [
        &["--", "cargo", "check", "--message-format=short"][..],
        &["--", "cargo", "test", "--", "--message-format=json"],
    ] {
        assert_eq!(run(MockStdout::Read(RECORD), args).stdout, RECORD);
    }

    // A reader that stops early does not disturb the job. A full disk is
    // reported once.
    let closed = run(MockStdout::Closed(REPORT), &test);
    assert!(!closed.stderr.contains("cannot write"), "{}", closed.stderr);
    #[cfg(target_os = "linux")]
    {
        let full = run(MockStdout::Full(REPORT), &test);
        let reports = full.stderr.matches("cannot write the program's output");
        assert_eq!(reports.count(), 1, "{}", full.stderr);
    }
}

#[cfg(unix)]
#[test]
fn failed_collection_keeps_the_payload_exit_and_never_replays_the_command() {
    let job = ["--job", "--result-dir=reports", "--", "gate-fixture"];
    let cargo = ["--", "cargo", "build"];
    let test = ["--", "cargo", "test", "--no-run"];
    for (args, classified, exit_code, full_stderr) in [
        (cargo.as_slice(), true, 0, false),
        (test.as_slice(), true, 0, false),
        (job.as_slice(), false, 0, false),
        (job.as_slice(), false, 17, false),
        (job.as_slice(), false, 102, false),
        // A failed worker-output or diagnostic write must not interrupt
        // collection, the machine receipt, or the release of the original job.
        #[cfg(target_os = "linux")]
        (job.as_slice(), false, 17, true),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            classified,
            true,
            args,
            FallbackDaemonFixture::MockCompletedJob {
                exit_code,
                // A toolchain-like diagnostic must not turn a delivery
                // failure after successful execution into a second build.
                stderr: "error: toolchain example is not installed",
                fail_collection: true,
                reject_test_report: args == test,
                full_stderr,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        let output = run.envelope();
        assert_eq!(run.status.code(), Some(102), "{}", run.stderr);
        assert_eq!(output["outcome"], "collection_error", "{output}");
        assert_eq!(output["location"], "remote");
        assert_eq!(output["error_code"], "RCH-E309");
        assert_eq!(output["remote_exit_code"], 102);
        assert_eq!(output["payload_exit_code"], exit_code);
        assert_eq!(
            run.daemon_requests
                .iter()
                .filter(|r| *r == "POST /test-run")
                .count(),
            usize::from(args == test),
            "{args:?}: {:?}",
            run.daemon_requests
        );
        if args == test {
            // A rejected report must surface before retrieval and must not
            // replace either the payload success or the delivery failure.
            assert!(
                run.stderr.contains("daemon rejected telemetry report"),
                "{}",
                run.stderr
            );
        }
        #[cfg(target_os = "linux")]
        if classified {
            let record: serde_json::Value = serde_json::from_str(&run.corpus).unwrap();
            assert_eq!(record["outcome_kind"], "shell_status");
            assert_eq!(record["outcome_value"], exit_code);
            assert_eq!(record["wrapper_exit_code"], 102);
            assert_eq!(record["delivery"], "collection_error");
        } else {
            assert!(run.corpus.is_empty(), "explicit jobs are outside the spool");
        }
        let admission = &output["admission"];
        let wrapper = admission["local_wrapper_id"].as_str().unwrap();
        let build = admission["remote_build_id"].as_str().unwrap();
        assert_eq!(build, "42");
        assert_eq!(output["worker_id"], "mock-job-worker");
        if !full_stderr {
            let payload = format!("build {build} returned {exit_code}.");
            assert!(run.stderr.contains(&payload), "{}", run.stderr);
            assert!(run.stderr.contains(&format!("rch jobs show {wrapper}")));
            assert!(run.stderr.contains(&format!("rch jobs recover {wrapper}")));
            assert!(run.stderr.contains("only for pending delivery"));
        }
        #[cfg(target_os = "linux")]
        assert_eq!(run.successful_builds, 0, "{output}");
        assert!(
            !run.daemon_requests
                .iter()
                .any(|request| request.starts_with("POST /record-build?"))
        );
        assert_eq!(run.job_leases.len(), 1);
        assert_eq!(run.job_leases[0].exit_code, Some(102));
        assert_eq!(run.job_leases[0].identity.local_wrapper_id, wrapper);
        assert_eq!(run.job_leases[0].identity.remote_build_id, Some(42));
        assert_eq!(
            output["admission"]["terminal_acknowledged"],
            run.job_leases[0].terminal_acknowledged
        );
        run.assert_remote_measurements(classified);
        for route in ["GET /select-worker?", "POST /release-worker?"] {
            assert_eq!(
                run.daemon_requests
                    .iter()
                    .filter(|request| request.starts_with(route))
                    .count(),
                1,
                "{:?}",
                run.daemon_requests
            );
        }
        if classified {
            assert!(
                !run.daemon_requests
                    .iter()
                    .any(|request| request.contains("worker_fault=1"))
            );
        } else {
            assert_eq!(output["result_dirs"][0]["status"], "collection_failed");
            assert!(!run.local_cargo_ran && !run.ssh_ran);
        }
    }
}

/// bd-6b9j5: exit 137 alone reads like an out-of-memory kill. A build stopped at
/// its time limit names the limit at stock visibility, even when its outputs
/// could not be delivered either.
#[cfg(unix)]
#[test]
fn a_job_stopped_at_its_time_limit_names_the_limit() {
    const STOPPED: &str = "{deadline_marker}\n";
    for (stderr, fail_collection, exit_code, outcome) in [
        (STOPPED, false, 137, "deadline_exceeded"),
        (STOPPED, true, 102, "collection_error"),
        ("Killed\n", false, 137, "completed"),
        ("Killed\n", true, 102, "collection_error"),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            false,
            true,
            &["--job", "--result-dir=reports", "--", "gate-fixture"],
            FallbackDaemonFixture::MockCompletedJob {
                exit_code: 137,
                stderr,
                fail_collection,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        let context = format!("{stderr:?} {fail_collection}: {}", run.stderr);
        assert_eq!(run.status.code(), Some(exit_code), "{context}");
        assert_eq!(run.envelope()["outcome"], outcome, "{context}");
        for text in ["`build_timeout_sec`", "RCH_BUILD_TIMEOUT_SEC"] {
            assert_eq!(
                run.stderr.contains(text),
                stderr == STOPPED,
                "{text}: {context}"
            );
        }
    }
}

/// bd-eh0nw.25: these exit codes alone do not say whether the program ran. A
/// caller that lost the receipt must still learn which job to look up.
#[cfg(unix)]
#[test]
fn a_lost_receipt_still_names_its_job() {
    for (payload, fail_collection, status) in [
        (0, false, 1),
        (102, false, 102),
        (103, false, 103),
        (120, false, 120),
        (0, true, 102),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            false,
            true,
            &["--job", "--result-dir=reports", "--", "gate-fixture"],
            FallbackDaemonFixture::MockCompletedJob {
                exit_code: payload,
                stderr: "fixture payload ran\n",
                fail_collection,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::LostReceipt,
                warm_offer_first: false,
            },
        );
        let context = format!("{payload} {fail_collection}: {}", run.stderr);
        assert_eq!(run.status.code(), Some(status), "{context}");
        assert_eq!(run.stdout, "", "{context}");
        assert_eq!(run.job_leases.len(), 1, "{context}");
        let lookup = format!(
            "`rch jobs show {}`",
            run.job_leases[0].identity.local_wrapper_id
        );
        let lost: Vec<_> = run
            .stderr
            .lines()
            .filter(|line| line.contains("execution result output failed"))
            .collect();
        assert!(
            matches!(lost[..], [line] if line.contains(&lookup)),
            "{context}"
        );
        assert_eq!(
            run.stderr.matches("fixture payload ran").count(),
            1,
            "{context}"
        );
        let selections = run
            .daemon_requests
            .iter()
            .filter(|request| request.starts_with("GET /select-worker?"));
        assert_eq!(selections.count(), 1, "{context}");
        run.assert_counted_as("no_result");
    }
}

#[cfg(unix)]
#[test]
fn completed_jobs_preserve_signal_exits_and_result_collection_without_replay() {
    init_test_logging();
    // Drive the real CLI, run_exec, pipeline and durable lease through an
    // isolated socket peer and the existing mock SSH/rsync transports. The
    // result statistics below prove collection wiring and terminal reporting;
    // mock rsync does not copy files or prove live worker result durability.
    let wrapped_sigill = concat!(
        "process didn't exit successfully: build-script ",
        "(signal: 4, SIGILL: illegal instruction)"
    );
    for (exit_code, stderr) in [
        (0, "fixture delivery succeeded"),
        (102, "fixture payload returned 102"),
        (103, "fixture payload returned 103"),
        (120, "fixture payload returned 120"),
        (120, "fixture payload printed RCH-E330 and returned 120"),
        (132, "fixture job exit 132"),
        (137, "fixture job exit 137"),
        (143, "fixture job exit 143"),
        (101, wrapped_sigill),
    ] {
        let run = run_isolated_exec_with_socket(
            "",
            false,
            false,
            true,
            &[
                "--job",
                "--result-dir=reports",
                "--",
                "gate-fixture",
                "--mutation",
            ],
            FallbackDaemonFixture::MockCompletedJob {
                exit_code,
                stderr,
                fail_collection: false,
                reject_test_report: false,
                full_stderr: false,
                stdout: MockStdout::Receipt(""),
                warm_offer_first: false,
            },
        );
        let context = format!("job exit {exit_code}: stderr={}", run.stderr);
        assert_eq!(run.status.code(), Some(exit_code), "{context}");
        assert!(!run.local_cargo_ran && !run.ssh_ran, "{context}");
        let envelope = run.envelope();
        assert_eq!(envelope["outcome"], "completed", "{context}");
        assert!(envelope.get("refusal").is_none(), "{envelope}");
        assert_eq!(envelope["location"], "remote", "{context}");
        assert_eq!(envelope["remote_exit_code"], exit_code, "{context}");
        assert!(envelope.get("payload_exit_code").is_none(), "{context}");
        #[cfg(target_os = "linux")]
        assert_eq!(
            run.successful_builds,
            usize::from(exit_code == 0),
            "{context}"
        );
        assert_eq!(
            run.daemon_requests
                .iter()
                .filter(|request| request.starts_with("POST /record-build?"))
                .count(),
            usize::from(exit_code == 0),
            "{context}"
        );
        assert_eq!(envelope["worker_id"], "mock-job-worker", "{context}");
        assert_eq!(
            envelope["result_dirs"].as_array().unwrap().len(),
            1,
            "{context}"
        );
        let result = &envelope["result_dirs"][0];
        assert_eq!(result["path"], "reports", "{context}");
        assert_eq!(result["status"], "ok", "{context}");
        // A mock result-dir retrieval runs through the mock artifact path,
        // which reports half the files and twice the bytes of a mock sync
        // (rch-common/src/mock.rs `retrieve_artifacts`): 3/2 files, 2*128
        // bytes. These differ from the sync-up's 3 files and 128 bytes, so
        // they prove the envelope carries the result-dir collection's stats.
        assert_eq!(result["files"], 1, "{context}");
        assert_eq!(result["bytes"], 256, "{context}");
        run.assert_remote_measurements(false);
        assert_eq!(envelope["transfer"]["download_bytes"], 256, "{context}");
        assert_eq!(envelope["transfer"]["download_files"], 1, "{context}");
        assert_eq!(
            run.daemon_requests
                .iter()
                .filter(|request| request.starts_with("GET /select-worker?"))
                .count(),
            1,
            "a completed arbitrary job must not be admitted again: {context}"
        );
        assert_eq!(
            run.daemon_requests
                .iter()
                .filter(|request| request.starts_with("POST /release-worker?"))
                .count(),
            1,
            "{context}"
        );
        assert!(
            !run.daemon_requests.iter().any(|request| {
                request == "GET /status" || request.starts_with("POST /workers/")
            }),
            "job completion must not seek a retry or quarantine its worker: {:?}; {context}",
            run.daemon_requests
        );
        assert_eq!(run.job_leases.len(), 1, "{context}");
        let lease = &run.job_leases[0];
        assert!(lease.terminal_acknowledged, "{lease:?}; {context}");
        assert_eq!(lease.phase, "finished", "{lease:?}; {context}");
        assert_eq!(
            envelope["admission"]["terminal_acknowledged"], true,
            "{context}"
        );
        // A program's own 102, 103 or 120 is its answer. A killed one gave none.
        run.assert_counted_as(if exit_code < 128 {
            "answered"
        } else {
            "no_result"
        });
        assert_eq!(run.commands[1]["exit_code"], exit_code, "{context}");
    }
}

#[derive(Clone, Copy)]
enum OutputContract<'a> {
    ApiResponseEnvelope {
        command: &'a str,
        // None is reserved for mutations with no safe preview.
        args: Option<&'static str>,
        outcome: Outcome,
    },
    DocumentedCustomEnvelope(&'static str),
    InteractiveOnly,
}

#[derive(Clone, Copy)]
enum Outcome {
    Success,
    Failure,
    // A report such as `check` can describe a degraded system and exit 2.
    Report,
}

/// Every match is a canonical Clap path, including the default actions of
/// groups with an optional subcommand. Use missing identities to exercise
/// refusal before any SSH, deployment, or live worker operation.
fn output_contract(path: &str) -> Option<OutputContract<'_>> {
    use Outcome::{Failure, Report, Success};
    use OutputContract::*;
    let (command, args, outcome) = match path {
        "init" | "workers init" => (path, "", Failure),
        "daemon status" | "daemon logs" | "daemon admission status" => (path, "", Report),
        "workers list" | "workers discover" => (path, "", Success),
        "workers capabilities" => (path, "", Failure),
        "workers benchmark"
        | "workers probe"
        | "workers policy"
        | "workers stale-mirror-state"
        | "workers toolchains" => (path, "missing", Failure),
        "workers compare" => (path, "missing another", Failure),
        "workers deploy-binary" | "workers sync-toolchain" | "workers setup" => {
            (path, "missing --dry-run", Failure)
        }
        "status" | "queue" | "self-test status" | "self-test history" => (path, "", Failure),
        "check" => (path, "", Report),
        "jobs" | "jobs pending" | "jobs prune" => (path, "", Success),
        "jobs show" | "jobs attach" | "jobs cancel" | "jobs recover" => {
            (path, "rchw-missing", Failure)
        }
        "jobs forget" => (path, "99999", Failure),
        "cancel" => (path, "99999 --dry-run", Failure),
        "convergence status" => (path, "", Failure),
        "convergence dry-run" => (path, "missing", Failure),
        "sync" => (path, "--dry-run", Report),
        "config show" | "config validate" | "config lint" | "config doctor" | "config diff"
        | "config export" => (path, "", Success),
        "config get" => (path, "general.enabled", Success),
        "cache warm" | "cache status" | "gc" => (path, "--workers missing", Failure),
        "cache clean" => (path, "--project contract-fixture", Success),
        "footprints show" | "footprints forget" => (path, "missing", Failure),
        "diagnose" => (path, "cargo build", Success),
        "why action"
        | "rabs action show"
        | "rabs operation show"
        | "rabs locate"
        | "rabs object stat"
        | "rabs object verify" => (path, "missing", Failure),
        "rabs operation list" => (path, "--cas-root missing", Failure),
        "rabs backup create" => (path, "--dir backups --cas-root missing", Failure),
        "rabs backup status" | "rabs backup verify" => (path, "--dir missing", Failure),
        "rabs backup inspect" => (
            path,
            "--dir missing --generation 1 --source-root /offline --cluster-id local \
             --database-sha256 0000000000000000000000000000000000000000000000000000000000000000",
            Failure,
        ),
        "why miss" => (path, "--prior missing --current absent", Failure),
        "why refusal" => (path, "--outcome first-seen", Success),
        "why fragmentation"
        | "advise"
        | "rabs gc plan"
        | "rabs gc history"
        | "rabs doctor"
        | "rabs verify"
        | "rabs quarantine list"
        | "rabs inventory"
        | "rabs release-verdict show"
        | "rabs telemetry"
        | "rabs mode show"
        | "rabs mode resolve" => (path, "", Report),
        "rabs worker reconcile" => (path, "missing", Report),
        "rabs quarantine inspect" | "rabs quarantine verify" => (path, "worker missing", Report),
        "admit" => (path, "-- printf ok", Success),
        "exec" => return Some(DocumentedCustomEnvelope("-- printf passthrough")),
        "hook test" | "hook status" | "agents list" | "shim status" => (path, "", Success),
        "hook install" => (path, "--dry-run", Success),
        "agents status" => (path, "claude-code", Success),
        "agents install-hook" | "agents uninstall-hook" => (path, "claude-code --dry-run", Success),
        "completions generate" => return Some(DocumentedCustomEnvelope("bash")),
        "completions install" | "completions uninstall" => (path, "bash --dry-run", Success),
        "completions status" => (path, "", Success),
        "error explain" => ("error.explain", "RCH-E001", Success),
        "error list" => ("error.list", "", Success),
        "doctor" => ("doctor runbook", "--runbook RCH-R002", Success),
        "self-test" => (path, "--smoke --dry-run", Success),
        "update" => ("update verify", "--verify", Success),
        "fleet status" | "fleet verify" => (path, "--worker missing", Failure),
        "fleet deploy" | "fleet rollback" => (path, "--worker missing --dry-run", Failure),
        "fleet drain" => (path, "missing", Failure),
        "fleet history" => (path, "", Success),
        "fleet doctor" => (
            "fleet.doctor.reliability",
            "--reliability --workers missing",
            Success,
        ),
        "speedscore" => ("speedscore history", "--all --history", Success),
        "dashboard" => return Some(DocumentedCustomEnvelope("--mock-data --dump-state")),
        "web" => (path, "--no-open --url https://dashboard.invalid", Success),
        "capabilities" | "robot-docs guide" | "schema list" => (path, "", Success),
        "schema export" => (path, "--output schemas", Success),
        "config edit" => return Some(InteractiveOnly),
        "daemon start"
        | "daemon stop"
        | "daemon restart"
        | "daemon reload"
        | "daemon admission recover"
        | "workers drain"
        | "workers enable"
        | "workers disable"
        | "convergence repair"
        | "config init"
        | "config set"
        | "config reset"
        | "rabs gc run"
        | "rabs quarantine release"
        | "rabs release-verdict record"
        | "rabs mode set"
        | "rabs canary configure"
        | "rabs canary evaluate"
        | "rabs canary peer-ack"
        | "rabs rollback"
        | "hook uninstall"
        | "shim install"
        | "shim uninstall" => {
            return Some(ApiResponseEnvelope {
                command: path,
                args: None,
                outcome: Success,
            });
        }
        _ => return None,
    };
    Some(ApiResponseEnvelope {
        command,
        args: Some(args),
        outcome,
    })
}

fn collect_contract_paths(help: &serde_json::Value, prefix: &str, paths: &mut Vec<String>) {
    for sub in help["subcommands"].as_array().unwrap() {
        let name = sub["name"].as_str().unwrap();
        let path = format!("{prefix} {name}").trim_start().to_owned();
        if sub.get("subcommands").is_some() {
            collect_contract_paths(sub, &path, paths);
        } else {
            paths.push(path);
        }
    }
}

fn decode_toon(text: &str) -> Option<serde_json::Value> {
    if text.trim_start().starts_with('{') {
        return None;
    }
    let mut doc = serde_json::from_str(&toon_rust::toon_to_json(text).ok()?).ok()?;
    normalize_toon_integral_floats(&mut doc);
    Some(doc)
}

fn valid_envelope(doc: &serde_json::Value, command: &str) -> bool {
    doc["api_version"] == "1.0"
        && doc["timestamp"].is_u64()
        && doc["command"] == command
        && match doc["success"].as_bool() {
            Some(true) => !doc["data"].is_null() && doc["error"].is_null(),
            Some(false) => doc["error"]["code"].is_string() && doc["error"]["message"].is_string(),
            None => false,
        }
}

#[test]
fn cli_envelope_contract_rejects_unclassified_leaf_and_raw_payload() {
    let planted =
        serde_json::json!({"subcommands":[{"name":"jobs","subcommands":[{"name":"new"}]}]});
    let mut paths = Vec::new();
    collect_contract_paths(&planted, "", &mut paths);
    assert_eq!(paths, ["jobs new"]);
    assert!(output_contract(&paths[0]).is_none());
    assert!(!valid_envelope(
        &serde_json::json!({"run":{}, "results":[]}),
        "self-test"
    ));
}

#[cfg(unix)]
#[test]
fn cli_envelope_contract_worker_imports_preserve_the_fleet() {
    use std::os::unix::fs::PermissionsExt;

    for format in ["json", "toon"] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let directory = home.join("config");
        let workers = directory.join("workers.toml");
        let hosts = home.join(".ssh/config");
        std::fs::create_dir(home.join(".ssh")).unwrap();
        let ssh = home.join("ssh");
        // An isolated transport fixture checks the target and supplies the
        // probe protocol. No host configuration or network access is needed.
        std::fs::write(
            &ssh,
            r#"#!/bin/sh
case "$*" in
    *builder@single.example*CORES*) printf 'CORES:12\nARCH:x86_64\nRUST:rustc fixture\n' ;;
    *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let run = |args: &str, host: &str, ok: bool| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
            cmd.env_clear()
                .env("HOME", home)
                .env("USER", "builder")
                .env("PATH", home)
                .env("RCH_INIT_HOST", host)
                .env("RCH_CONFIG_DIR", &directory)
                .env("RCH_SOCKET_PATH", home.join("absent.sock"))
                .env("RCH_NO_UPDATE_CHECK", "1")
                .current_dir(home)
                .arg("--no-self-healing");
            if format == "toon" {
                cmd.args(["--format", "toon"]);
            } else {
                cmd.arg("--json");
            }
            let output = cmd.args(args.split_whitespace()).output().unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            let doc = if format == "toon" {
                decode_toon(&text).unwrap()
            } else {
                serde_json::from_str(&text).unwrap()
            };
            let label = args.split(" --").next().unwrap();
            assert!(valid_envelope(&doc, label), "{args}: {doc}");
            assert_eq!(output.status.code(), Some(i32::from(!ok)), "{args}: {doc}");
            assert_eq!(doc["success"], ok, "{args}: {doc}");
            doc
        };
        let import = "workers discover --add --yes";
        std::fs::write(
            &hosts,
            "Host build-a\n HostName first.example\n User dev\n IdentityFile ~/.ssh/dev\n",
        )
        .unwrap();
        run("init --yes", "", false);
        let template = std::fs::read_to_string(&workers).unwrap();
        let parsed: toml::Table = toml::from_str(&template).unwrap();
        assert!(parsed.get("workers").is_none());
        run("workers discover --add", "", false);
        run("workers discover --probe --add --yes", "", false);
        run("workers init --yes", "-bad", false);
        run("workers init --yes", "unreachable.example", false);
        assert_eq!(std::fs::read_to_string(&workers).unwrap(), template);

        let original = "# operator settings\n[[workers]]\nid='parked'\nhost='old.example'\nenabled=false\nos='windows'\n";
        std::fs::write(&workers, original).unwrap();
        std::fs::write(
            &hosts,
            "Host PARKED\n HostName different.example\nHost renamed\n HostName old.example\nHost build-a\n HostName first.example\n User dev\n IdentityFile ~/.ssh/dev\n",
        )
        .unwrap();
        let report = run(import, "", true);
        let details = &report["data"]["import"];
        assert_eq!(details["added"], serde_json::json!(["build-a"]));
        assert_eq!(details["already_configured"].as_array().unwrap().len(), 2);
        let added = std::fs::read_to_string(&workers).unwrap();
        assert!(added.starts_with(original));
        let parsed: toml::Table = toml::from_str(&added).unwrap();
        let entries = parsed["workers"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["user"].as_str(), Some("dev"));
        assert_eq!(entries[1]["host"].as_str(), Some("first.example"));
        assert_eq!(
            entries[1]["identity_file"].as_str(),
            home.join(".ssh/dev").to_str()
        );
        assert_eq!(
            run(import, "", true)["data"]["import"]["added"],
            serde_json::json!([])
        );
        std::fs::write(&hosts, "Host jump\n HostName jump.example\n Port 2222\n").unwrap();
        run(import, "", false);
        assert_eq!(std::fs::read_to_string(&workers).unwrap(), added);

        let initialized = run("workers init --yes", "single.example", true);
        assert_eq!(initialized["data"]["total_slots"], 12);
        let saved = std::fs::read_to_string(&workers).unwrap();
        let parsed: toml::Table = toml::from_str(&saved).unwrap();
        let entry = &parsed["workers"].as_array().unwrap()[2];
        assert_eq!(entry["id"].as_str(), Some("single"));
        assert_eq!(entry["total_slots"].as_integer(), Some(12));
        run("workers init --yes", "single.example", false);
        assert_eq!(std::fs::read_to_string(&workers).unwrap(), saved);
        std::fs::write(&hosts, "Host new\n HostName new.example\n").unwrap();
        std::fs::write(&workers, "[malformed").unwrap();
        run(import, "", false);
        assert_eq!(std::fs::read_to_string(&workers).unwrap(), "[malformed");
    }
}

#[cfg(unix)]
fn answer_cli_request(
    listener: &std::os::unix::net::UnixListener,
    cli: &mut Command,
    expected: &str,
    reply: &str,
) -> std::io::Result<std::process::Output> {
    use std::io::{BufRead, BufReader, Write};
    use std::time::{Duration, Instant};

    let mut child = cli.stdout(std::process::Stdio::piped()).spawn()?;
    let start = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(child.try_wait()?.is_none(), "{expected}");
                assert!(start.elapsed() < Duration::from_secs(10), "{expected}");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    };
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = String::new();
    BufReader::new(&stream).read_line(&mut request)?;
    assert_eq!(request, expected);
    stream.write_all(reply.as_bytes())?;
    drop(stream);
    child.wait_with_output()
}

#[cfg(unix)]
#[test]
fn cli_worker_state_changes_require_daemon_confirmation() {
    let root = rch_common::testing::short_socket_dir();
    let socket = root.path().join("workers.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let run = |action: &str, reply: &str, success: bool| {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_rch"));
        let command = action.strip_suffix("-pinned").unwrap_or(action);
        cli.env_clear()
            .env("HOME", root.path())
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .current_dir(root.path())
            .args(["--no-self-healing", "--json", "workers", command, "fixture"]);
        if action == "drain-pinned" {
            cli.arg("--allow-pinned");
        }
        let out = answer_cli_request(
            &listener,
            &mut cli,
            &format!("POST /workers/fixture/{action}\n"),
            reply,
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(i32::from(!success)), "{out:?}");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(valid_envelope(&doc, &format!("workers {command}")), "{doc}");
        assert_eq!(doc["success"], success, "{doc}");
        if success {
            assert_eq!(doc["data"]["worker_id"], "fixture");
            assert_eq!(doc["data"]["action"], command);
            assert_eq!(doc["data"]["success"], true);
        } else {
            assert!(doc["data"].is_null());
            assert_eq!(doc["error"]["code"], "RCH-E206");
            assert_eq!(doc["error"]["context"]["worker_id"], "fixture");
            assert_eq!(doc["error"]["context"]["action"], action);
        }
        doc
    };
    let pinned = "HTTP/1.0 200 OK\r\n\r\n{\"status\":\"ok\",\"action\":\"drain\",\
                  \"worker_id\":\"fixture\",\"new_status\":\"pinned_only\"}\n";
    let full = r#"{"status":"ok","worker_id":"fixture","new_status":"draining"}"#;
    run("drain-pinned", pinned, true);
    run("drain", full, true);
    run("drain", pinned, false);
    run("drain-pinned", full, false);
    run("drain-pinned", "OK\n", false);
    run("drain", "", false);
    run("enable", "OK\n", true);
    run("enable", "{\"status\":\"ok\"", false);
    for action in ["drain-pinned", "drain", "enable", "disable"] {
        let refused = run(
            action,
            r#"{"status":"error","message":"unknown worker"}"#,
            false,
        );
        assert_eq!(refused["error"]["details"], "unknown worker");
    }
}

#[cfg(unix)]
#[test]
fn cli_envelope_contract_self_test_run_and_preview() {
    use std::os::unix::net::UnixListener;

    let root = rch_common::testing::short_socket_dir();
    let socket = root.path().join("self-test.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .env("HOME", root.path())
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_DAEMON_TIMEOUT_MS", "1000")
            .env("RCH_NO_UPDATE_CHECK", "1")
            .current_dir(root.path())
            .arg("--no-self-healing");
        cmd
    };
    let schema = cli().args(["--schema", "self-test"]).output().unwrap();
    let schema = serde_json::from_slice(&schema.stdout).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for format in ["json", "toon"] {
        let flags: &[&str] = if format == "json" {
            &["--json"]
        } else {
            &["--format", "toon"]
        };
        let preview = cli()
            .args(flags)
            .args(["self-test", "--dry-run"])
            .output()
            .unwrap();
        assert_eq!(preview.status.code(), Some(1));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let reply = serde_json::json!({
            "run":{"id":42,"run_type":"manual","started_at":"a","completed_at":"b",
                "workers_tested":1,"workers_passed":1,"workers_failed":0,"duration_ms":7},
            "results":[{"run_id":42,"worker_id":"fixture","passed":true}]
        });
        let out = answer_cli_request(
            &listener,
            cli().args(flags).args(["self-test", "--worker", "fixture"]),
            "POST /self-test/run?worker=fixture&timeout=300\n",
            &format!("{reply}\n"),
        )
        .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        let report = if format == "toon" {
            decode_toon(&text).unwrap()
        } else {
            serde_json::from_str(&text).unwrap()
        };
        assert!(valid_envelope(&report, "self-test"));
        assert_eq!(report["data"]["run"], reply["run"]);
        assert_eq!(report["data"]["results"][0]["worker_id"], "fixture");
        validator.validate(&report).unwrap();
        assert!(!validator.is_valid(&reply));
    }
}

#[cfg(unix)]
#[test]
fn exec_strict_receipt_is_self_contained_in_json_and_toon() {
    use serde_json::{Value, json};
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("NO_COLOR", "1")
            .env("RCH_STATE_HOME", home.path())
            .env("RCH_NO_UPDATE_CHECK", "1")
            .current_dir(home.path());
        cmd
    };
    let schema = cli().args(["--schema", "exec"]).output().unwrap();
    assert!(schema.status.success(), "{schema:?}");
    let schema: Value = serde_json::from_slice(&schema.stdout).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let legacy = json!({
        "api_version":"1.0", "command":"touch sentinel", "outcome":"refused",
        "location":"local", "fallback_reason":"non-compilation command"
    });
    validator.validate(&legacy).unwrap();
    let mut expected = legacy;
    expected["error_code"] = json!("RCH-E301");
    expected["refusal"] = json!({
        "schema_version":1, "source":"classification", "disposition":"permanent",
        "incident_code":null, "command_started":false, "evidence_conflict":false,
        "local_wrapper_id":null, "attempts":[]
    });
    for format in ["--json", "--format=toon"] {
        let decode = |bytes: &[u8]| -> Value {
            if format == "--json" {
                serde_json::from_slice(bytes).unwrap()
            } else {
                decode_toon(std::str::from_utf8(bytes).unwrap()).unwrap()
            }
        };
        for inherited in [true, false] {
            let mut cmd = cli();
            cmd.args([format, "--quiet", "exec"]);
            if inherited {
                cmd.env("RCH_REQUIRE_REMOTE", "1");
            } else {
                cmd.arg("--require-remote");
            }
            let run = cmd.args(["--", "touch", "sentinel"]).output().unwrap();
            assert_eq!(run.status.code(), Some(1), "{run:?}");
            assert!(!home.path().join("sentinel").exists());
            let receipt = decode(&run.stdout);
            assert_eq!(receipt, expected);
            validator.validate(&receipt).unwrap();
        }
        // Wait for a real local payload. Its status overlaps both kinds
        // of refusal and must survive the same checked output writer.
        for code in [103, 120] {
            let run = cli()
                .args([format, "--quiet", "exec", "--", "sh", "-c"])
                .arg(format!("exit {code}"))
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(code), "{run:?}");
            let receipt = decode(&run.stdout);
            assert_eq!(receipt["outcome"], "completed");
            assert_eq!(receipt["remote_exit_code"], code);
            assert!(receipt.get("refusal").is_none() && receipt.get("error_code").is_none());
            validator.validate(&receipt).unwrap();
        }
        let bad = cli()
            .args([format, "--quiet", "exec", "--require-remote"])
            .output()
            .unwrap();
        assert_eq!(bad.status.code(), Some(2), "{bad:?}");
        let usage = decode(&bad.stdout);
        assert_eq!(usage["success"], false);
        assert_eq!(usage["error"]["code"], "RCH-E004");
        assert!(usage.get("refusal").is_none());
        validator.validate(&usage).unwrap();
    }
    for (field, invalid) in [
        ("remote_exit_code", json!(103)),
        ("payload_exit_code", json!(120)),
        ("outcome", json!("completed")),
        ("refusal", json!({"command_started": false})),
    ] {
        let mut ambiguous = expected.clone();
        ambiguous[field] = invalid;
        assert!(!validator.is_valid(&ambiguous), "{ambiguous}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn strict_refusal_keeps_its_receipt_when_stderr_is_full() {
    let home = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let run = |blocked: bool, bad_log: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_STATE_HOME", home.path())
            .env("RCH_NO_UPDATE_CHECK", "1")
            .current_dir(home.path())
            .args([
                "--json",
                "exec",
                "--require-remote",
                "--",
                "printf",
                "should-not-run",
            ]);
        if bad_log {
            cmd.env("RCH_LOG_FILE", "/dev/null/rch.log");
        }
        if blocked {
            cmd.stderr(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            );
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        if !blocked {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("RCH-E301"), "{err}");
            assert_eq!(
                err.contains("logging initialization failed"),
                bad_log,
                "{err}"
            );
        }
        let receipt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(receipt["outcome"], "refused");
        assert_eq!(receipt["fallback_reason"], "non-compilation command");
        assert_eq!(receipt["error_code"], "RCH-E301");
        assert_eq!(receipt["refusal"]["command_started"], false);
        assert!(receipt["remote_exit_code"].is_null());
        receipt
    };
    let control = run(false, false);
    for (blocked, bad_log) in [(true, false), (false, true), (true, true)] {
        assert_eq!(run(blocked, bad_log), control);
    }
}

/// The dashboard's machine view against a daemon whose records are known.
/// Asking again must never look like a new observation.
#[cfg(unix)]
#[test]
fn dashboard_dump_follows_the_daemons_observations() {
    use serde_json::{Value, json};
    use std::io::{BufRead as _, Write as _};

    const MIDNIGHT: i64 = 1_735_689_600_000; // 2025-01-01T00:00:00Z
    let times = |probe: i64, success: i64| json!({"last_probe_unix_ms": probe, "last_success_unix_ms": success});
    let worker = |id: &str, probe_times: Option<Value>| {
        let mut row = json!({
            "id": id, "host": "fixture.invalid", "user": "u", "status": "healthy",
            "circuit_state": "closed", "used_slots": 0, "total_slots": 4,
            "speed_score": 80.0, "last_error": null,
        });
        if let Some(times) = probe_times {
            row["probe_times"] = times;
        }
        row
    };
    let status = |workers: Vec<Value>, recent: Vec<Value>, total: usize| {
        json!({
            "daemon": {
                "pid": 1, "uptime_secs": 60, "version": "9.9.9", "socket_path": "fixture",
                "started_at": "2025-01-01T00:00:00Z", "workers_total": workers.len(),
                "workers_healthy": workers.len(), "slots_total": 4, "slots_available": 4,
            },
            "workers": workers, "active_builds": [], "recent_builds": recent, "issues": [],
            "stats": {
                "total_builds": total, "success_count": total, "failure_count": 0,
                "remote_count": total, "local_count": 0, "avg_duration_ms": 1,
            },
        })
    };
    // 25 builds, ten of them on the day before. The daemon lists the last 20.
    let recent: Vec<Value> = (6..=25_u64)
        .rev()
        .map(|id| {
            let stamp = if id <= 10 {
                "2024-12-31T23:59:59Z"
            } else {
                "2025-01-01T00:00:01Z"
            };
            json!({
                "id": id, "started_at": stamp, "completed_at": stamp, "project_id": "p",
                "worker_id": if id % 2 == 0 { "slow" } else { "seen" },
                "command": "cargo check", "exit_code": 0, "duration_ms": 1,
                "location": "remote", "bytes_transferred": (id != 15).then_some(id),
            })
        })
        .collect();
    let first = status(
        vec![
            worker("seen", Some(times(MIDNIGHT, MIDNIGHT))),
            worker("slow", Some(times(MIDNIGHT + 5_000, MIDNIGHT - 1_000))),
        ],
        recent,
        25,
    );
    let mut probed = first.clone();
    probed["workers"][0]["probe_times"] = times(MIDNIGHT + 60_000, MIDNIGHT + 60_000);
    let older_daemon = status(vec![worker("seen", None)], vec![], 0);

    let dir = rch_common::testing::short_socket_dir();
    let socket = dir.path().join("rch.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let replies = [first.clone(), first, probed, older_daemon];
    let server = std::thread::spawn(move || {
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut request)
                .unwrap();
            assert_eq!(request, "GET /status\n");
            write!(stream, "HTTP/1.1 200 OK\r\n\r\n{reply}").unwrap();
        }
    });
    // The time of the query is separate from every observation.
    let dump = || {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", dir.path())
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("RCH_NO_SELF_HEALING", "1")
            .current_dir(dir.path())
            .args(["dashboard", "--dump-state"])
            .output()
            .unwrap();
        let mut view: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {output:?}"));
        let queried = view["daemon"]["refreshed_at"].take();
        (output.status.code(), queried, view)
    };

    let (code, queried, view) = dump();
    assert_eq!(code, Some(0));
    assert!(queried.is_string());
    assert_eq!(view["daemon"]["status"], "running");
    assert_eq!(view["daemon"]["retained_builds"], 25);
    assert_eq!(view["daemon"]["recent_builds"], 20);
    assert_eq!(view["daemon"]["transfer_samples"], 19);
    assert_eq!(view["daemon"]["bytes_transferred"], 295); // 6..=25 except 15
    assert_eq!(view["workers"][0]["builds_completed"], 10);
    assert_eq!(view["workers"][0]["last_seen"], "2025-01-01T00:00:00Z");
    assert_eq!(view["workers"][1]["last_probe"], "2025-01-01T00:00:05Z");
    assert_eq!(view["workers"][1]["last_seen"], "2024-12-31T23:59:59Z");

    let (_, queried_again, again) = dump();
    assert_ne!(queried_again, queried);
    assert_eq!(again, view, "nothing was observed between the two queries");

    let (_, _, mut newer) = dump();
    for field in ["last_seen", "last_probe"] {
        assert_eq!(newer["workers"][0][field], "2025-01-01T00:01:00Z");
        newer["workers"][0][field] = view["workers"][0][field].clone();
    }
    assert_eq!(newer, view, "only the probed worker changed");

    let (_, _, older) = dump();
    server.join().unwrap();
    assert!(older["workers"][0]["last_seen"].is_null());
    assert!(older["workers"][0]["last_probe"].is_null());
    assert!(older["daemon"]["bytes_transferred"].is_null());

    // The listener is gone: no row and no time may survive from before.
    let (_, queried, stopped) = dump();
    assert_eq!(stopped["daemon"]["status"], "stopped");
    assert!(queried.is_null(), "{queried}");
    assert_eq!(stopped["workers"], json!([]));
    assert!(stopped["error"].is_string());
}

#[cfg(target_os = "linux")]
#[test]
fn cli_envelope_contract_refuses_full_stdout() {
    let home = rch_common::testing::short_socket_dir();
    for args in [
        "jobs",
        "jobs pending",
        "doctor --runbook RCH-R002",
        "workers discover",
        "completions generate bash",
        "completions status",
        "completions install bash --dry-run",
        "completions uninstall bash --dry-run",
        "self-test --smoke --dry-run",
        "self-test --load --dry-run",
        "dashboard --dump-state --mock-data",
        "--schema status",
        "exec --require-remote -- printf refused",
    ] {
        for format in ["--json", "--format toon"] {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_rch"))
                .env_clear()
                .env("HOME", home.path())
                .env("RCH_SOCKET_PATH", home.path().join("absent.sock"))
                .env("RCH_NO_UPDATE_CHECK", "1")
                .current_dir(home.path())
                .args(format.split_whitespace())
                .args(args.split_whitespace())
                .stdout(full)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{args} {format}: {err}");
            assert!(
                err.contains("could not be delivered") && !err.contains("panicked"),
                "{args} {format}: {err}"
            );
        }
    }
}

#[test]
fn cli_envelope_contract_test_json_and_toon_parity() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let config_dir = home.join("config");
    let state_dir = home.join("state");
    let cache_dir = home.join("cache");
    for dir in [&config_dir, &state_dir, &cache_dir] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let dummy_key = home.join("id_ed25519");
    std::fs::write(&dummy_key, "test-only-key-placeholder\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dummy_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(
        config_dir.join("config.toml"),
        // --base only adds to the staging scan. Isolate the configured
        // base too, so no dry run ever walks the build worker's real pool.
        format!(
            "[general]\nenabled = true\n[transfer]\nremote_base = '{}'\n",
            cache_dir.display()
        ),
    )
    .unwrap();
    let staging = cache_dir.join("contract-fixture/tree");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("artifact"), b"keep").unwrap();
    std::fs::write(
        config_dir.join("workers.toml"),
        format!(
            "[[workers]]\nid = \"fixture-worker\"\nhost = \"192.0.2.10\"\nuser = \"builder\"\nidentity_file = \"{}\"\ntotal_slots = 8\n",
            dummy_key.display()
        ),
    )
    .unwrap();

    // Verify help output points to the canonical repository URL.
    let help = Command::new(env!("CARGO_BIN_EXE_rch"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success(), "{help:?}");
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_text.contains("https://github.com/Dicklesworthstone/remote_compilation_helper"),
        "expected canonical repo URL in --help:\n{help_text}"
    );
    assert!(
        !help_text.contains("https://github.com/anthropics/rch"),
        "stale anthropics/rch URL must not appear in --help:\n{help_text}"
    );

    use OutputContract::*;
    use serde_json::{Value, json};
    let built = std::path::Path::new(env!("CARGO_BIN_EXE_rch"));
    let cli_at = |program: &std::path::Path| {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("XDG_CONFIG_HOME", home)
            .env("RCH_STATE_HOME", &state_dir)
            .env("XDG_CACHE_HOME", &cache_dir)
            .env("RCH_SOCKET_PATH", home.join("unavailable.sock"))
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("RABS_STATE_DIR", home.join("rabs"))
            .env("NO_COLOR", "1")
            .current_dir(home);
        cmd
    };
    let cli = || cli_at(built);
    // `rch update --verify` checks the programs beside its own. In a build
    // folder those can come from an earlier build of another version, so that
    // command runs from a folder where it is alone.
    let alone = home.join("alone");
    std::fs::create_dir(&alone).unwrap();
    let alone = alone.join(built.file_name().unwrap());
    std::fs::hard_link(built, &alone)
        .or_else(|_| std::fs::copy(built, &alone).map(drop))
        .unwrap();
    let discovery = |args: &[&str]| -> Value {
        let out = cli().args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let capabilities = discovery(&["--capabilities"]);
    let mut groups = std::collections::BTreeSet::new();
    for group in capabilities["commands"].as_array().unwrap() {
        if let Some(commands) = group["response_schema_commands"].as_array() {
            let name = group["name"].as_str().unwrap();
            groups.insert(name);
            let schema = discovery(&["--schema", name]);
            assert_eq!(schema["$schema"], "http://json-schema.org/draft-07/schema#");
            let validator = jsonschema::validator_for(&schema).unwrap();
            assert!(!commands.is_empty() && !validator.is_valid(&json!({"success":true})));
        }
    }
    let required = "status check exec jobs queue admit gc cache fleet shim agents self-test doctor \
                    footprints speedscore update cancel completions init";
    for name in required.split_whitespace() {
        assert!(groups.contains(name), "missing schema for {name}");
    }

    // --help-json is the recursive projection of Cli::command(). The binary
    // test checks that this projection does not lose a single leaf.
    let mut paths = vec!["jobs".to_owned(), "self-test".to_owned()];
    collect_contract_paths(&discovery(&["--help-json"]), "", &mut paths);
    let mut cases = paths
        .iter()
        .map(|path| {
            let contract = output_contract(path).unwrap_or_else(|| panic!("unclassified: {path}"));
            (path.as_str(), contract)
        })
        .collect::<Vec<_>>();
    use Outcome::{Failure, Success};
    for (path, command, args, outcome) in [
        (
            "self-test",
            "self-test",
            "--smoke --soak --dry-run",
            Success,
        ),
        ("self-test", "self-test", "--load --dry-run", Success),
        ("self-test", "self-test", "--load", Failure),
        ("self-test", "self-test", "--dry-run", Failure),
        ("self-test", "self-test", "--worker missing", Failure),
        ("doctor", "doctor.runbook.list", "--runbook-list", Success),
        ("doctor", "doctor runbook", "--runbook RCH-R000", Failure),
        ("agents status", "agents list", "", Success),
        ("web", "web", "--no-open", Failure),
        ("workers init", "workers init", "--yes", Failure),
        ("workers discover", "workers discover", "--add", Failure),
        (
            "fleet deploy",
            "fleet deploy",
            "--worker fixture-worker,missing --dry-run",
            Failure,
        ),
        (
            "fleet drain",
            "fleet drain",
            "fixture-worker,missing --timeout 0",
            Failure,
        ),
        (
            "fleet drain",
            "fleet drain",
            "fixture-worker --all --timeout 0",
            Failure,
        ),
        ("completions install", "completions install", "", Failure),
    ] {
        cases.push((
            path,
            ApiResponseEnvelope {
                command,
                args: Some(args),
                outcome,
            },
        ));
    }
    let mut failures = Vec::new();
    for (path, contract) in cases {
        let extra = match contract {
            ApiResponseEnvelope { args: None, .. } | InteractiveOnly => continue,
            ApiResponseEnvelope { args: Some(a), .. } | DocumentedCustomEnvelope(a) => a,
        };
        let args = path
            .split_whitespace()
            .chain(extra.split_whitespace())
            .collect::<Vec<_>>();
        let schema = if path == "workers policy" {
            // This leaf publishes its own envelope within a mixed-schema group.
            let schema = discovery(&["--schema", "workers", "policy"]);
            Some(jsonschema::validator_for(&schema).unwrap())
        } else if groups.contains(args[0]) && matches!(contract, ApiResponseEnvelope { .. }) {
            let mut query = vec!["--schema"];
            query.extend_from_slice(&args);
            Some(jsonschema::validator_for(&discovery(&query)).unwrap())
        } else {
            None
        };
        for format in ["json", "toon"] {
            let start = std::time::Instant::now();
            let mut cmd = cli_at(if path == "update" { &alone } else { built });
            cmd.arg("--no-self-healing");
            if format == "json" {
                cmd.arg("--json");
            } else {
                cmd.args(["--format", "toon"]);
            }
            if path == "exec" || path == "hook test" {
                cmd.env("RCH_ENABLED", "false");
            }
            let output = cmd.args(&args).output().unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            let parsed = if format == "toon"
                && (matches!(contract, ApiResponseEnvelope { .. }) || path == "exec")
            {
                decode_toon(&stdout)
            } else {
                serde_json::from_str(&stdout).ok()
            };
            let doc = parsed.as_ref().unwrap_or(&Value::Null);
            if path == "cache clean" {
                let entries = &doc["data"]["entries"];
                assert_eq!(entries.as_array().map(Vec::len), Some(1), "{stdout}");
                assert_eq!(entries[0]["path"], staging.to_str().unwrap(), "{stdout}");
                assert_eq!(doc["data"]["prunable_count"], 0, "{stdout}");
                assert_eq!(std::fs::read(staging.join("artifact")).unwrap(), b"keep");
            }
            let (valid, exit_ok) = match contract {
                ApiResponseEnvelope {
                    command, outcome, ..
                } => {
                    let exit_ok = match outcome {
                        Outcome::Success => output.status.success() && doc["success"] == true,
                        Outcome::Failure => {
                            output.status.code() == Some(1) && doc["success"] == false
                        }
                        Outcome::Report => match output.status.code() {
                            Some(0) => doc["success"] == true,
                            Some(1) => doc["success"] == false,
                            Some(2) => path == "check" && doc["success"] == true,
                            _ => false,
                        },
                    };
                    (valid_envelope(doc, command), exit_ok)
                }
                DocumentedCustomEnvelope(_) => (
                    match path {
                        "dashboard" => {
                            doc["schema_version"] == 2 && doc.get("api_version").is_none()
                        }
                        "exec" => {
                            doc["api_version"] == "1.0"
                                && doc["command"] == "printf passthrough"
                                && doc["outcome"] == "completed"
                                && doc["location"] == "local"
                                && doc["remote_exit_code"] == 0
                                && doc.get("success").is_none()
                                && output.stderr.ends_with(b"passthrough")
                        }
                        "completions generate" => {
                            stdout.contains("complete") && stdout.contains("rch")
                        }
                        _ => unreachable!(),
                    },
                    output.status.success(),
                ),
                InteractiveOnly => unreachable!(),
            };
            let schema_error = schema.as_ref().and_then(|v| v.validate(doc).err());
            eprintln!(
                "{}",
                json!({
                    "subcommand": args.join(" "), "format": format, "exit_code": output.status.code(),
                    "envelope_valid":valid, "schema_valid":schema.as_ref().map(|_| schema_error.is_none()),
                    "elapsed_ms":start.elapsed().as_millis(),
                })
            );
            if !valid || !exit_ok || schema_error.is_some() {
                failures.push(format!(
                    "{args:?} {format} exit={} schema={schema_error:?} stdout={:.320} stderr={:.320}",
                    output.status, stdout, String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // Outside machine mode, the same payload still owns stdout.
    let plain = cli()
        .env("RCH_ENABLED", "false")
        .args(["--no-self-healing", "exec", "--", "printf", "passthrough"])
        .output()
        .unwrap();
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(plain.stdout, b"passthrough");

    // Verify `rch config doctor --json` surfaces DOC-E030 for an invalid relative remote_base.
    std::fs::write(
        config_dir.join("config.toml"),
        "[general]\nenabled = true\n[transfer]\nremote_base = \"relative/path\"\n",
    )
    .unwrap();
    let bad_doctor = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("XDG_CONFIG_HOME", home)
        .env("RCH_STATE_HOME", &state_dir)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("NO_COLOR", "1")
        .current_dir(home)
        .args(["--no-self-healing", "--json", "config", "doctor"])
        .output()
        .unwrap();
    assert!(
        !bad_doctor.status.success(),
        "invalid remote_base should exit non-zero"
    );
    let doctor_env: serde_json::Value = serde_json::from_slice(&bad_doctor.stdout).unwrap();
    assert_eq!(doctor_env["api_version"], "1.0");
    assert_eq!(doctor_env["command"], "config doctor");
    assert_eq!(doctor_env["data"]["healthy"], false);
    let diags = serde_json::to_string(&doctor_env["data"]["diagnostics"]).unwrap();
    assert!(
        diags.contains("DOC-E030") && diags.contains("transfer.remote_base"),
        "expected DOC-E030 for transfer.remote_base, got: {diags}"
    );
}

/// Real-CLI verification for `bd-session-history-remediation-ocv9i.4.3`:
/// exercises all 6 readiness scenarios (healthy, daemon_down,
/// healthy-but-no-command-capability, pressure_blocked, proof_refused,
/// artifact_missed) plus JSON/TOON/human parity, unverified health, stale pool
/// readiness, ambiguous identity, foreign-project isolation, and incident
/// rollover over an isolated Unix socket fixture with independently seeded
/// incident history and zero slot reservations (`dry_run=1`).
#[cfg(unix)]
#[test]
fn test_diagnose_readiness_split_and_incident_replay_all_scenarios() {
    use rch_common::{
        IncidentEvent, IncidentEventType, IncidentReasonCode, IncidentSource, SelectedMode,
    };
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[derive(Clone, Copy)]
    enum Scenario {
        Healthy,
        LegacySelection,
        NoCommandCapability,
        PressureBlocked,
        DiskRefused,
        DiskReserved,
        UnverifiedHealth,
        StalePoolReadiness,
    }

    struct MockDaemon {
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for MockDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    let root = rch_common::testing::short_socket_dir();
    let base = root.path().canonicalize().unwrap();
    let home = base.join("home");
    let bin_dir = base.join("bin");
    let config_dir = base.join("config");
    let state_dir = base.join("state");
    let cache_dir = base.join("cache");
    let projects_root = base.join("projects");
    let project_dir = projects_root.join("app");
    for dir in [
        &home,
        &bin_dir,
        &config_dir,
        &state_dir,
        &cache_dir,
        &projects_root,
        &project_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, script) in [
            (
                "rustup",
                "#!/bin/sh\nif [ \"$*\" = show ]; then printf 'active toolchain\\n----------------\\nname: 1.85.0-x86_64-unknown-linux-gnu\\nactive because: default toolchain\\n'; exit 0; fi\nexit 1\n",
            ),
            (
                "rustc",
                "#!/bin/sh\nprintf 'rustc 1.85.0 (fixture 2025-02-20)\\n'\n",
            ),
        ] {
            let path = bin_dir.join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let test_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let socket = base.join("rch.sock");
    let ledger_path = state_dir.join("incidents.jsonl");

    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[general]\nenabled = true\nsocket_path = {:?}\n\
             [self_healing]\nhook_starts_daemon = false\n\
             [path_topology]\ncanonical_root = {:?}\nalias_root = {:?}\n\
             [remediation.incident_ledger]\npath = {:?}\n",
            socket.to_str().unwrap(),
            projects_root.to_str().unwrap(),
            projects_root.to_str().unwrap(),
            ledger_path.to_str().unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(
        config_dir.join("workers.toml"),
        "[[workers]]\nid = \"w1\"\nhost = \"127.0.0.1\"\nuser = \"u\"\ntotal_slots = 4\n\
         [[workers]]\nid = \"w2\"\nhost = \"127.0.0.2\"\nuser = \"u\"\ntotal_slots = 4\n\
         [[workers]]\nid = \"w3\"\nhost = \"127.0.0.3\"\nuser = \"u\"\ntotal_slots = 4\n",
    )
    .unwrap();

    // Compute exact project identity matching `rch diagnose` in `project_dir`.
    let topology_policy = rch_common::path_topology::PathTopologyPolicy::new(
        projects_root.clone(),
        projects_root.clone(),
    );
    let normalized_project =
        rch_common::normalize_project_path_with_policy(&project_dir, &topology_policy)
            .unwrap()
            .canonical_path()
            .to_path_buf();
    let project_hash_hex = blake3::hash(normalized_project.to_string_lossy().as_bytes()).to_hex();
    let project_id = format!("app-{}", &project_hash_hex.as_str()[..8]);

    let run_cli = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("PATH", &test_path)
            .env("RCH_CONFIG_DIR", &config_dir)
            .env("XDG_CONFIG_HOME", &home)
            .env("RCH_STATE_HOME", &state_dir)
            .env("XDG_CACHE_HOME", &cache_dir)
            .env("RCH_SOCKET_PATH", &socket)
            .env("RCH_MOCK_SSH", "1")
            .env("NO_COLOR", "1")
            .current_dir(&project_dir)
            .args(["--no-self-healing"]);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.args(args);
        cmd.output().unwrap()
    };

    let parse_json = |out: &std::process::Output| -> Value {
        assert!(
            out.status.success(),
            "rch failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let parse_toon = |out: &std::process::Output| -> Value {
        assert!(
            out.status.success(),
            "rch toon failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let raw = String::from_utf8(out.stdout.clone()).unwrap();
        assert!(!raw.trim_start().starts_with('{'), "expected TOON: {raw}");
        let json_str = toon_rust::toon_to_json(&raw).unwrap();
        let mut parsed: Value = serde_json::from_str(&json_str).unwrap();
        normalize_toon_integral_floats(&mut parsed);
        parsed
    };

    // 1. Daemon down: JSON, TOON, and human output all agree.
    let down_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    let down_toon = parse_toon(&run_cli(
        &[
            "--json", "--format", "toon", "diagnose", "--", "cargo", "build",
        ],
        &[],
    ));
    let down_human = run_cli(&["diagnose", "--", "cargo", "build"], &[]);
    assert!(down_human.status.success());
    let down_human_out = String::from_utf8_lossy(&down_human.stdout);
    assert_eq!(
        down_json["data"]["readiness"],
        json!({
            "split": {
                "daemon_reachable": false,
                "desired_fleet_workers": 3,
                "live_healthy_workers": 0,
                "command_admissible_workers": 0,
            },
            "remote_ready": false,
            "blocker": "daemon_down",
            "incident_chain": [],
            "detail": "daemon socket unreachable",
        })
    );
    assert_eq!(
        down_toon["data"]["readiness"],
        down_json["data"]["readiness"]
    );
    assert_eq!(
        down_json["data"]["readiness_evidence"]["daemon_observation"],
        "unreachable"
    );
    assert!(down_human_out.contains("Readiness"));
    assert!(down_human_out.contains("daemon_down"));

    // Start isolated mock daemon supporting scenario switches.
    let scenario = Arc::new(Mutex::new(Scenario::Healthy));
    let seen_routes = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();

    let server_scenario = Arc::clone(&scenario);
    let server_routes = Arc::clone(&seen_routes);
    let server_stop = Arc::clone(&stop);
    let _daemon = MockDaemon {
        stop,
        thread: Some(thread::spawn(move || {
            let now_ms = || {
                u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap()
            };
            while !server_stop.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(err) => panic!("accept failed: {err}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let route = line.trim_end().to_string();
                server_routes.lock().unwrap().push(route.clone());
                let mode = *server_scenario.lock().unwrap();
                let current_ms = now_ms();

                let body = if route == "GET /health" {
                    json!({
                        "status": "healthy",
                        "version": "2.1.43",
                        "uptime_seconds": 120
                    })
                } else if route == "GET /status" {
                    let probe_times = match mode {
                        Scenario::UnverifiedHealth => json!({
                            "last_probe_unix_ms": null,
                            "last_success_unix_ms": null
                        }),
                        _ => json!({
                            "last_probe_unix_ms": current_ms,
                            "last_success_unix_ms": current_ms
                        }),
                    };
                    let observed_ms = match mode {
                        Scenario::StalePoolReadiness => current_ms.saturating_sub(120_000),
                        _ => current_ms,
                    };
                    let workers_json: Vec<Value> = ["w1", "w2", "w3"]
                        .iter()
                        .map(|id| {
                            json!({
                                "id": id,
                                "host": "127.0.0.1",
                                "user": "u",
                                "status": "healthy",
                                "circuit_state": "closed",
                                "used_slots": 0,
                                "total_slots": 4,
                                "speed_score": 80.0,
                                "probe_times": probe_times,
                                "last_error": null
                            })
                        })
                        .collect();
                    json!({
                        "daemon": {
                            "pid": 1234,
                            "uptime_secs": 120,
                            "version": "2.1.43",
                            "socket_path": "/tmp/mock.sock",
                            "started_at": "2026-12-14T00:00:00Z",
                            "workers_total": 3,
                            "workers_healthy": 3,
                            "slots_total": 12,
                            "slots_available": 12
                        },
                        "admission": serde_json::to_value(rch_common::RestartAdmissionResponse {
                            success: true,
                            status: "open".to_string(),
                            daemon_incarnation: "inc-1".to_string(),
                            restart_permitted: true,
                            ..Default::default()
                        })
                        .unwrap(),
                        "readiness": {
                            "schema_version": 1,
                            "observed_unix_ms": observed_ms,
                            "daemon_incarnation": "inc-1",
                            "maintenance_generation": 0,
                            "status": "ready",
                            "workers_available": true,
                            "available_workers": 3,
                            "total_available_slots": 12
                        },
                        "workers": workers_json,
                        "active_builds": [],
                        "queued_builds": [],
                        "recent_builds": [],
                        "issues": [],
                        "alerts": [],
                        "stats": {
                            "total_builds": 0,
                            "success_count": 0,
                            "failure_count": 0,
                            "remote_count": 0,
                            "local_count": 0,
                            "avg_duration_ms": 0
                        }
                    })
                } else if route.starts_with("GET /select-worker")
                    || route.starts_with("GET /admission-preview?request=")
                {
                    if route.starts_with("GET /select-worker") {
                        assert!(
                            route.contains("dry_run=1"),
                            "diagnose must NEVER open a real build reservation: {route}"
                        );
                    }
                    let mk_diag = |id: &str, decision: &str, pressure: &str, codes: &[&str]| {
                        json!({
                            "worker_id": id,
                            "status": "healthy",
                            "circuit_state": "closed",
                            "pressure_state": pressure,
                            "pressure_reason_code": format!("pressure.{pressure}"),
                            "success_rate": 1.0,
                            "min_success_rate": 0.7,
                            "fallback_min_success_rate": 0.5,
                            "required_runtime": "rust",
                            "runtime_available": true,
                            "available_slots": 4,
                            "total_slots": 4,
                            "configured_total_slots": 4,
                            "estimated_cores": 2,
                            "active_project_excluded": false,
                            "final_decision": decision,
                            "final_reason": decision,
                            "reason_codes": codes
                        })
                    };
                    let selection = match mode {
                        Scenario::LegacySelection => json!({
                            "worker": {
                                "id": "w1", "host": "127.0.0.1", "user": "u",
                                "identity_file": "~/.ssh/id_rsa",
                                "slots_available": 4, "speed_score": 80.0
                            },
                            "reason": "success",
                        }),
                        Scenario::Healthy
                        | Scenario::UnverifiedHealth
                        | Scenario::StalePoolReadiness => json!({
                            "worker": {
                                "id": "w1",
                                "host": "127.0.0.1",
                                "user": "u",
                                "identity_file": "~/.ssh/id_rsa",
                                "slots_available": 4,
                                "speed_score": 80.0,
                                "disk_budget": {
                                    "max_growth_bytes": 12 * rch_common::BuildDiskBudget::GIB,
                                    "uncapped_growth_bytes": 20 * rch_common::BuildDiskBudget::GIB,
                                    "min_free_bytes": 10 * rch_common::BuildDiskBudget::GIB
                                }
                            },
                            "reason": "success",
                            "diagnostics": {
                                "required_runtime": "rust",
                                "estimated_cores": 2,
                                "min_success_rate": 0.7,
                                "fallback_min_success_rate": 0.5,
                                "active_project_exclusion_count": 0,
                                "workers": [
                                    mk_diag("w1", "allow", "healthy", &[]),
                                    mk_diag("w2", "allow", "healthy", &[]),
                                    mk_diag("w3", "deny", "healthy", &["toolchain.preflight_failed"]),
                                ]
                            }
                        }),
                        Scenario::NoCommandCapability => json!({
                            "worker": null,
                            "reason": { "no_admissible_workers": "missing_rust_target=3" },
                            "diagnostics": {
                                "required_runtime": "rust",
                                "estimated_cores": 2,
                                "min_success_rate": 0.7,
                                "fallback_min_success_rate": 0.5,
                                "active_project_exclusion_count": 0,
                                "workers": [
                                    mk_diag("w1", "deny", "healthy", &["target.missing"]),
                                    mk_diag("w2", "deny", "healthy", &["target.missing"]),
                                    mk_diag("w3", "deny", "healthy", &["target.missing"]),
                                ]
                            }
                        }),
                        Scenario::DiskRefused | Scenario::DiskReserved => {
                            let (reason, code, detail) = match mode {
                                Scenario::DiskReserved => (
                                    json!("all_workers_busy"),
                                    "disk_headroom_reserved",
                                    "request fits after competing disk reservations retire",
                                ),
                                _ => (
                                    json!({"no_admissible_workers": "disk_headroom=1"}),
                                    "disk_headroom_insufficient",
                                    "requires 30 GiB including the floor, worker reported 27 GiB free",
                                ),
                            };
                            let mut disk = mk_diag("w1", "deny", "healthy", &[code]);
                            disk["final_reason"] = json!(detail);
                            json!({
                                "worker": null,
                                "reason": reason,
                                "diagnostics": {
                                    "required_runtime": "rust", "estimated_cores": 2,
                                    "min_success_rate": 0.7, "fallback_min_success_rate": 0.5,
                                    "active_project_exclusion_count": 0,
                                    "workers": [disk, mk_diag("w2", "deny", "healthy", &["target.missing"])]
                                }
                            })
                        }
                        Scenario::PressureBlocked => json!({
                            "worker": null,
                            "reason": { "no_admissible_workers": "critical_pressure=3" },
                            "diagnostics": {
                                "required_runtime": "rust",
                                "estimated_cores": 2,
                                "min_success_rate": 0.7,
                                "fallback_min_success_rate": 0.5,
                                "active_project_exclusion_count": 0,
                                "workers": [
                                    mk_diag("w1", "deny", "critical", &["pressure.critical"]),
                                    mk_diag("w2", "deny", "critical", &["pressure.critical"]),
                                    mk_diag("w3", "deny", "critical", &["pressure.critical"]),
                                ]
                            }
                        }),
                    };
                    if route.starts_with("GET /admission-preview?request=") {
                        json!({
                            "protocol_version": rch_common::admission_preview::PROTOCOL_VERSION,
                            "selection": selection,
                        })
                    } else {
                        selection
                    }
                } else {
                    json!({ "workers": [] })
                };
                let payload = body.to_string();
                let _ = write!(
                    reader.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
            }
        })),
    };

    // 2. Healthy: JSON, TOON, and human agree.
    let healthy_json = parse_json(&run_cli(
        &["--json", "diagnose", "--dry-run", "--", "cargo", "build"],
        &[],
    ));
    let healthy_toon = parse_toon(&run_cli(
        &[
            "--json",
            "--format",
            "toon",
            "diagnose",
            "--dry-run",
            "--",
            "cargo",
            "build",
        ],
        &[],
    ));
    assert_eq!(
        healthy_json["data"]["readiness"],
        json!({
            "split": {
                "daemon_reachable": true,
                "desired_fleet_workers": 3,
                "live_healthy_workers": 3,
                "command_admissible_workers": 2,
            },
            "remote_ready": true,
            "blocker": "none",
            "incident_chain": [],
            "detail": "remote execution ready",
        }),
        "healthy diagnose payload: {healthy_json}"
    );
    assert!(
        seen_routes
            .lock()
            .unwrap()
            .iter()
            .any(|route| route.starts_with("GET /select-worker") && route.contains("dry_run=1")),
        "expected dry_run=1 selection preview route, saw: {:?}",
        seen_routes.lock().unwrap()
    );
    assert_eq!(
        healthy_toon["data"]["readiness"],
        healthy_json["data"]["readiness"]
    );
    // Queue capacity is pool-wide, independent of the two workers that
    // could run this particular command.
    let ready_queue = parse_json(&run_cli(&["--json", "queue"], &[]));
    assert_eq!(ready_queue["data"]["workers_available"], 3);
    assert_eq!(ready_queue["data"]["slots_available"], 12);

    // Both human previews must describe the allowance from the daemon,
    // even if the local config contains no cap or has a different floor.
    for args in [
        &["diagnose", "--dry-run", "--", "cargo", "build"][..],
        &["admit", "--", "cargo", "build"],
    ] {
        let output = run_cli(args, &[]);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(text.matches("Disk budget:").count(), 1, "{text}");
        for field in ["growth 12 GiB", "from 20 GiB", "protected floor 10 GiB"] {
            assert!(text.contains(field), "{text}");
        }
        *scenario.lock().unwrap() = Scenario::LegacySelection;
        let legacy = run_cli(args, &[]);
        assert!(legacy.status.success(), "{legacy:?}");
        assert!(!String::from_utf8_lossy(&legacy.stdout).contains("Disk budget:"));
        *scenario.lock().unwrap() = Scenario::Healthy;
    }
    for (mode, recommendation, detail) in [
        (Scenario::DiskRefused, "defer", "27 GiB free"),
        (
            Scenario::DiskReserved,
            "queue",
            "competing disk reservations",
        ),
    ] {
        *scenario.lock().unwrap() = mode;
        let doc = parse_json(&run_cli(&["--json", "admit", "--", "cargo", "build"], &[]));
        assert_eq!(doc["data"]["observation"], "observed", "{doc}");
        assert_eq!(doc["data"]["recommendation"], recommendation, "{doc}");
        let output = run_cli(&["admit", "--", "cargo", "build"], &[]);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("w1 [disk_headroom_") && text.contains(detail),
            "{text}"
        );
        assert!(
            !text.contains("Disk budget:") && !text.contains("w2"),
            "{text}"
        );
    }

    // 3. Healthy fleet, zero command capability (classifier accepts while admission refuses).
    *scenario.lock().unwrap() = Scenario::NoCommandCapability;
    let nocap_json = parse_json(&run_cli(
        &[
            "--json",
            "diagnose",
            "--",
            "cargo",
            "build",
            "--target",
            "wasm32-unknown-unknown",
        ],
        &[],
    ));
    assert_eq!(nocap_json["data"]["decision"]["would_intercept"], true);
    assert_eq!(
        nocap_json["data"]["readiness"],
        json!({
            "split": {
                "daemon_reachable": true,
                "desired_fleet_workers": 3,
                "live_healthy_workers": 3,
                "command_admissible_workers": 0,
            },
            "remote_ready": false,
            "blocker": "no_command_capability",
            "incident_chain": [],
            "detail": "3 healthy worker(s) but none admissible for this command",
        })
    );

    // 4. Pressure blocked.
    *scenario.lock().unwrap() = Scenario::PressureBlocked;
    let pressure_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    assert_eq!(
        pressure_json["data"]["readiness"],
        json!({
            "split": {
                "daemon_reachable": true,
                "desired_fleet_workers": 3,
                "live_healthy_workers": 3,
                "command_admissible_workers": 0,
            },
            "remote_ready": false,
            "blocker": "pressure_blocked",
            "incident_chain": [],
            "detail": "admissibility blocked by critical resource pressure",
        })
    );

    // 5. Proof refused (strict remote + pinned excluded worker `w3` against healthy pool).
    *scenario.lock().unwrap() = Scenario::Healthy;
    let proof_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[("RCH_REQUIRE_REMOTE", "1"), ("RCH_WORKER", "w3")],
    ));
    assert_eq!(
        proof_json["data"]["readiness"],
        json!({
            "split": {
                "daemon_reachable": true,
                "desired_fleet_workers": 3,
                "live_healthy_workers": 3,
                "command_admissible_workers": 2,
            },
            "remote_ready": false,
            "blocker": "proof_refused",
            "incident_chain": [],
            "detail": "proof mode refused before execution",
        })
    );

    // 6. Artifact missed + ambiguous identity + foreign isolation + rollover truncation.
    let mut lines = Vec::new();
    lines.push("{corrupt-line-not-json".to_string());
    for ev in [
        IncidentEvent::new(
            IncidentEventType::ArtifactRetrieval,
            IncidentReasonCode::ArtifactMiss,
            IncidentSource::Hook,
            "",
            "cargo build",
            SelectedMode::Remote,
            true,
            9_999_999_999,
        ),
        IncidentEvent::new(
            IncidentEventType::ArtifactRetrieval,
            IncidentReasonCode::ArtifactMiss,
            IncidentSource::Hook,
            "unknown",
            "cargo build",
            SelectedMode::Remote,
            true,
            9_999_999_998,
        ),
        IncidentEvent::new(
            IncidentEventType::ArtifactRetrieval,
            IncidentReasonCode::ArtifactMiss,
            IncidentSource::Hook,
            "foreign-project-deadbeef",
            "cargo build",
            SelectedMode::Remote,
            true,
            9_999_999_997,
        ),
        IncidentEvent::new(
            IncidentEventType::ArtifactRetrieval,
            IncidentReasonCode::ArtifactMiss,
            IncidentSource::Hook,
            &project_id,
            "cargo test",
            SelectedMode::Remote,
            true,
            9_999_999_996,
        ),
    ] {
        lines.push(serde_json::to_string(&ev).unwrap());
    }
    for i in (0u64..18).rev() {
        let code = if i == 17 {
            IncidentReasonCode::ArtifactMiss
        } else {
            IncidentReasonCode::LocalFallback
        };
        let ev = IncidentEvent::new(
            IncidentEventType::Fallback,
            code,
            IncidentSource::Hook,
            &project_id,
            "cargo build",
            SelectedMode::Remote,
            true,
            1_700_000_000_000 + i * 1_000,
        );
        lines.push(serde_json::to_string(&ev).unwrap());
    }
    std::fs::write(&ledger_path, format!("{}\n", lines.join("\n"))).unwrap();

    let miss_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    let miss_toon = parse_toon(&run_cli(
        &[
            "--json", "--format", "toon", "diagnose", "--", "cargo", "build",
        ],
        &[],
    ));
    let miss_human = run_cli(&["diagnose", "--", "cargo", "build"], &[]);
    assert!(miss_human.status.success());
    let miss_human_out = String::from_utf8_lossy(&miss_human.stdout);
    assert_eq!(miss_json["data"]["readiness"]["remote_ready"], false);
    assert_eq!(miss_json["data"]["readiness"]["blocker"], "artifact_missed");
    let chain = miss_json["data"]["readiness"]["incident_chain"]
        .as_array()
        .unwrap();
    assert_eq!(chain.len(), 16);
    assert_eq!(chain[0]["reason_code"], "RCH-I011");
    assert_eq!(chain[0]["occurred_at_unix_ms"], 1_700_000_002_000u64);
    assert_eq!(chain[15]["reason_code"], "RCH-I014");
    assert_eq!(chain[15]["occurred_at_unix_ms"], 1_700_000_017_000u64);
    assert_eq!(
        miss_json["data"]["readiness_evidence"]["incident_chain_total_matched"],
        18
    );
    assert_eq!(
        miss_json["data"]["readiness_evidence"]["incident_chain_truncated"],
        true
    );
    assert_eq!(
        miss_json["data"]["readiness_evidence"]["incident_ambiguous_skipped"],
        2
    );
    assert_eq!(
        miss_json["data"]["readiness_evidence"]["incident_ledger_skipped_lines"],
        1
    );
    assert!(
        miss_json["data"]["readiness_evidence"]
            .get("ownership_incidents")
            .is_none()
    );
    assert_eq!(
        miss_toon["data"]["readiness"],
        miss_json["data"]["readiness"]
    );
    assert!(miss_human_out.contains("artifact_missed"));
    assert!(miss_human_out.contains("RCH-I014"));
    assert!(miss_human_out.contains("showing newest 16 of 18"));

    // Ownership failures carry a lease fingerprint instead of redacted argv.
    // A foreign project and a different invocation must not enter this chain.
    let wrapper = rch_common::job_identity::new_local_wrapper_id();
    let build = 30_155_592_936_985_743_u64;
    let mut ownership = String::new();
    for (project, command, timestamp) in [
        (project_id.as_str(), "cargo build", 100),
        ("foreign-project", "cargo build", 101),
        (project_id.as_str(), "cargo build --release", 102),
    ] {
        let event = IncidentEvent::new(
            IncidentEventType::WorkerLifecycle,
            IncidentReasonCode::QueueAmbiguity,
            IncidentSource::Hook,
            project,
            format!("blake3:{}", blake3::hash(command.as_bytes()).to_hex()),
            SelectedMode::Remote,
            false,
            timestamp,
        )
        .with_worker_id("w1")
        .with_detail("reason", "remote_completion_unconfirmed")
        .with_detail("build_id", build.to_string())
        .with_detail("local_wrapper_id", &wrapper)
        .with_detail("error", "private-worker-output")
        .with_detail("reported_refusal", "cpu_admission_refused");
        ownership.push_str(&serde_json::to_string(&event).unwrap());
        ownership.push('\n');
    }
    std::fs::write(&ledger_path, ownership).unwrap();
    let diagnosed = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    assert_eq!(
        diagnosed["data"]["readiness"]["incident_chain"],
        json!([{"reason_code":"RCH-I015","occurred_at_unix_ms":100}])
    );
    let incidents = &diagnosed["data"]["readiness_evidence"]["ownership_incidents"];
    assert_eq!(
        incidents,
        &json!([{
            "occurred_at_unix_ms":100,
            "worker_id":"w1",
            "remote_build_id":"30155592936985743",
            "local_wrapper_id":wrapper,
            "reason":"remote_completion_unconfirmed",
            "reported_refusal":"cpu_admission_refused"
        }])
    );
    assert!(!diagnosed.to_string().contains("private-worker-output"));
    let toon = parse_toon(&run_cli(
        &[
            "--json", "--format", "toon", "diagnose", "--", "cargo", "build",
        ],
        &[],
    ));
    assert_eq!(
        &toon["data"]["readiness_evidence"]["ownership_incidents"],
        incidents
    );
    let plain = run_cli(&["diagnose", "--", "cargo", "build"], &[]);
    assert!(plain.status.success());
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(text.contains(&format!("worker w1 build {build}")));
    assert!(text.contains("completion was unconfirmed"));
    assert!(text.contains("worker reported a CPU refusal"));
    assert!(text.contains(&format!("rch jobs show {wrapper}")));
    assert!(!text.contains("private-worker-output"));

    // The historical uncertainty may have settled by the time the caller
    // follows the link. Inspect the same wrapper without rewriting its lease.
    let dir = state_dir.join("job-leases");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{wrapper}.json"));
    let mut lease = rch_common::job_identity::DurableJobLease::new(
        rch_common::job_identity::JobIdentity {
            local_wrapper_id: wrapper,
            remote_build_id: None,
        },
        std::process::id(),
        None,
        None,
        90,
        true,
        false,
        format!("blake3:{}", blake3::hash(b"cargo build").to_hex()),
    );
    lease.admit(build, "w1".into(), 95);
    lease.exit_code = Some(130);
    lease.acknowledge_terminal(200);
    let bytes = serde_json::to_vec(&lease).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let job = parse_json(&run_cli(
        &[
            "--json",
            "jobs",
            "show",
            incidents[0]["local_wrapper_id"].as_str().unwrap(),
        ],
        &[],
    ));
    for key in ["local_wrapper_id", "worker_id", "remote_build_id"] {
        assert_eq!(job["data"][key], incidents[0][key]);
    }
    assert_eq!(job["data"]["terminal_acknowledged"], true);
    assert_eq!(job["data"]["exit_code"], 130);
    assert_eq!(std::fs::read(path).unwrap(), bytes);

    // 7. Unverified health must never report remote_ready=true.
    std::fs::write(&ledger_path, "").unwrap();
    *scenario.lock().unwrap() = Scenario::UnverifiedHealth;
    let unverified_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    assert_eq!(unverified_json["data"]["readiness"]["remote_ready"], false);
    assert_eq!(
        unverified_json["data"]["readiness"]["split"]["live_healthy_workers"],
        0
    );
    assert_eq!(
        unverified_json["data"]["readiness"]["split"]["command_admissible_workers"],
        0
    );
    assert_eq!(
        unverified_json["data"]["readiness_evidence"]["health_observation"],
        "unverified"
    );

    // 8. Stale pool readiness must never report remote_ready=true.
    *scenario.lock().unwrap() = Scenario::StalePoolReadiness;
    let stale_json = parse_json(&run_cli(
        &["--json", "diagnose", "--", "cargo", "build"],
        &[],
    ));
    assert_eq!(stale_json["data"]["readiness"]["remote_ready"], false);
    assert_eq!(
        stale_json["data"]["readiness"]["split"]["command_admissible_workers"],
        0
    );
    assert_eq!(
        stale_json["data"]["readiness_evidence"]["health_observation"],
        "stale"
    );
    let plain = run_cli(&["queue"], &[]);
    assert!(plain.status.success());
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(
        text.contains("0 available") && text.contains("0 / 12 slots free"),
        "{text}"
    );
    assert!(
        text.contains("readiness is stale or inconsistent"),
        "{text}"
    );
    for queue in [
        parse_json(&run_cli(&["--json", "queue"], &[])),
        parse_toon(&run_cli(&["--format", "toon", "queue"], &[])),
    ] {
        assert_eq!(queue["data"]["posture"], "readiness_unknown");
        assert_eq!(queue["data"]["workers_available"], 0);
        assert_eq!(queue["data"]["workers_blocked"], 3);
        assert_eq!(queue["data"]["slots_available"], 0);
    }
}
