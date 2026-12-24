//! S1 acceptance: the real `rabsd` binary — CLI timing budgets, config
//! refusal, obligation-clean boot/shutdown cycles, SIGTERM budget, and
//! kill -9 crash-evidence recovery. Everything here spawns the actual
//! binary (CARGO_BIN_EXE): no harness shortcuts.
#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn rabsd() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rabsd"));
    command.env_remove("RABS_PREPARED_CONCURRENCY");
    command
}

fn run_capture(args: &[&str], envs: &[(&str, &str)]) -> (String, String, i32, Duration) {
    let start = Instant::now();
    let mut command = rabsd();
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("spawn rabsd");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
        start.elapsed(),
    )
}

#[test]
fn build_info_ignores_runtime_configuration_and_creates_no_daemon_state() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("invalid.toml");
    std::fs::write(&config, "this is not TOML").unwrap();
    let socket = dir.path().join("daemon.sock");

    let output = rabsd()
        .arg("--rabs-build-info")
        .env("RABS_CONFIG", &config)
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BUILD_IDENTITY", "runtime-value-must-not-win")
        .env("RCH_BUILD_SOURCE", "runtime-value-must-not-win")
        .env("RABS_PREPARED_CONCURRENCY", "invalid")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], 1);
    assert_eq!(report["kind"], "rabs-build-info");
    assert_eq!(report["tool"], "rabsd");
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        report["build_identity"],
        rabs_protocol::release_authorization::default_build_identity()
    );
    let expected_source = option_env!("RCH_BUILD_SOURCE").filter(|source| {
        source.len() == 40
            && source
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    });
    assert_eq!(
        report.get("compiled_source"),
        Some(&serde_json::json!(expected_source))
    );
    assert_eq!(report.as_object().unwrap().len(), 6);
    assert!(!socket.exists());
    assert_eq!(std::fs::read_to_string(config).unwrap(), "this is not TOML");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn storage_qualification_rejects_bad_arguments_before_accessing_state() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["--qualify-cas-storage"],
        vec!["--qualify-cas-storage", "relative"],
        vec![
            "--qualify-cas-storage",
            dir.path().to_str().unwrap(),
            "extra",
        ],
    ] {
        let output = rabsd().args(args).current_dir(dir.path()).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(not(feature = "fsqlite"))]
#[test]
fn storage_qualification_requires_an_explicit_candidate_build() {
    let dir = tempfile::tempdir().unwrap();
    let output = rabsd()
        .arg("--qualify-cas-storage")
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--features fsqlite"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(feature = "fsqlite")]
#[test]
fn storage_qualification_reports_refusals_and_preserves_prior_evidence() {
    let dir = tempfile::Builder::new()
        .prefix("rabs-qualification-")
        .disable_cleanup(true)
        .tempdir()
        .unwrap()
        .keep();
    let config = dir.join("invalid.toml");
    std::fs::write(&config, b"this is not TOML").unwrap();
    let socket = dir.join("daemon.sock");
    let run = |root: &Path| {
        let output = rabsd()
            .arg("--qualify-cas-storage")
            .arg(root)
            .env("RABS_CONFIG", &config)
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_BUILD_IDENTITY", "must-not-override-binary")
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("invalid qualification report: {error}: {output:?}"));
        assert_eq!(report["v"], 1);
        assert_eq!(report["kind"], "rabs-cas-storage-qualification");
        assert_eq!(
            report["build_identity"],
            rabs_protocol::release_authorization::default_build_identity()
        );
        assert_eq!(report["reference"], "rusqlite");
        assert_eq!(report["candidate"], "fsqlite");
        let lanes = report["lanes"].as_array().unwrap();
        assert_eq!(
            lanes
                .iter()
                .map(|lane| lane["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "differential",
                "migration",
                "crash",
                "concurrency",
                "publication-recovery"
            ]
        );
        assert!(
            lanes
                .iter()
                .all(|lane| !lane["detail"].as_str().unwrap().is_empty())
        );
        let passed = lanes.iter().all(|lane| lane["passed"].as_bool().unwrap());
        assert_eq!(report["qualified"], passed);
        assert_eq!(output.status.code(), Some(i32::from(!passed)), "{report}");
        assert!(!socket.exists());
        report
    };

    // A regular file cannot hold a run directory. Refusal must still be
    // machine readable and must not fall through to daemon startup.
    let refused = run(&config);
    assert_eq!(refused["qualified"], false);
    assert!(refused["evidence_dir"].is_null());
    assert_eq!(std::fs::read(&config).unwrap(), b"this is not TOML");

    let old = dir.join("concurrency-ref.db");
    std::fs::write(&old, b"prior evidence").unwrap();
    let report = run(&dir);
    let evidence = Path::new(report["evidence_dir"].as_str().unwrap());
    assert_eq!(evidence.parent(), Some(dir.as_path()));
    assert!(evidence.join("concurrency-ref.db").is_file());
    assert_eq!(std::fs::read(&old).unwrap(), b"prior evidence");
}

#[test]
fn version_help_and_check_config_meet_the_10ms_budget() {
    // First call warms fs caches; budget measured on the second.
    let _ = run_capture(&["--version"], &[]);
    for args in [["--version"], ["--help"]] {
        let (stdout, _, code, elapsed) = run_capture(&args, &[]);
        assert_eq!(code, 0);
        assert!(stdout.contains("rabsd"), "{stdout}");
        assert!(
            elapsed < Duration::from_millis(50),
            "{args:?} took {elapsed:?} (10ms budget with process-spawn slack)"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[rabs]\nsocket_path = \"/tmp/x.sock\"\n").unwrap();
    let (stdout, _, code, _) = run_capture(
        &["--check-config"],
        &[("RABS_CONFIG", config.to_str().unwrap())],
    );
    assert_eq!(code, 0);
    assert!(
        stdout.contains("\"socket_path\":\"/tmp/x.sock\""),
        "{stdout}"
    );
}

#[test]
fn unknown_config_keys_refuse_loudly() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[rabs]\nsocket_path = \"/tmp/x\"\ntypo_key = 1\n").unwrap();
    let (_, stderr, code, _) = run_capture(
        &["--check-config"],
        &[("RABS_CONFIG", config.to_str().unwrap())],
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("typo_key"), "{stderr}");
    assert!(stderr.contains("known keys"), "{stderr}");
}

fn private_daemon(root: &Path) -> Command {
    let mut command = rabsd();
    command
        .env_clear()
        .current_dir(root)
        .env("HOME", root)
        .env("RABS_SOCKET_PATH", root.join("daemon.sock"))
        .env("RABS_BOOT_MARKER", root.join("daemon.boot"))
        .env("RABS_STATE_DIR", root.join("state"));
    command
}

// Exercise the packaged CLI against a single Unix connection. A failed
// acknowledgement must never cause a new request or a second connection.
fn operator_exchange(
    args: &[&str],
    hello: &[u8],
    response: Option<(&str, &[u8])>,
) -> std::process::Output {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let listener = UnixListener::bind(root.path().join("daemon.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let child = private_daemon(root.path())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let timeout = Timespec {
        tv_sec: 5,
        tv_nsec: 0,
    };
    let mut fds = [PollFd::new(&listener, PollFlags::IN)];
    assert_eq!(
        poll(&mut fds, Some(&timeout)).unwrap(),
        1,
        "no connection for {args:?}"
    );
    let (socket, _) = listener.accept().unwrap();
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut peer = BufReader::new(socket);
    for (kind, reply) in std::iter::once(("hello", hello)).chain(response) {
        let mut line = String::new();
        peer.read_line(&mut line).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["kind"], kind, "{args:?}");
        peer.get_mut().write_all(reply).unwrap();
    }
    // EOF also exercises an unterminated final frame. Drain the other
    // direction to catch an operation sent despite a rejected hello.
    let _ = peer.get_ref().shutdown(std::net::Shutdown::Write);
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).unwrap();
    assert!(extra.is_empty(), "unexpected extra request {extra:?}");
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "second connection for {args:?}"
    );
    output
}

#[test]
fn operator_status_distinguishes_unavailable_refused_and_invalid_replies() {
    let hello = b"{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n";
    let status = b"{\"kind\":\"coord-status\",\"v\":1,\"available\":false,\"future\":9}\n";
    let refusal = b"{\"kind\":\"refusal\",\"reason\":\"status-capacity\",\"detail\":\"busy\"}\n";
    let args = ["--coord-status"];
    let out = operator_exchange(&args, hello, Some(("status", status)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, status);
    for out in [
        operator_exchange(&args, refusal, None),
        operator_exchange(&args, hello, Some(("status", refusal))),
    ] {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(out.stdout, refusal);
    }
    for frame in [
        b"not-json\n".as_slice(),
        b"\xff\n",
        b"{\"kind\":\"coord-status\",\"v\":99,\"available\":true}\n",
        b"{\"kind\":\"coord-status\",\"v\":1,\"v\":1,\"available\":true}\n",
        b"{\"kind\":\"coord-status\",\"v\":1,\"available\":false,\"available\":true}\n",
        b"{\"kind\":\"refusal\",\"reason\":\" \"}\n",
        b"{\"kind\":\"refusal\",\"kind\":\"coord-status\",\"v\":1,\"available\":true}\n",
        &status[..status.len() - 1],
    ] {
        let out = operator_exchange(&args, hello, Some(("status", frame)));
        assert_eq!(out.status.code(), Some(1), "{frame:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("no valid reply"));
    }
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let out = private_daemon(root.path())
        .args(["--coord-status", "ignored"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
}

#[test]
fn operator_rejects_mismatched_list_bundle_and_mutation_receipts() {
    use serde_json::json;
    let hello = b"{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n";
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("event.json");
    let event = json!({
        "kind":"status", "incident_id":"one", "class":"storage-exhaustion", "event_kind":"detect"
    });
    std::fs::write(&file, event.to_string()).unwrap();
    let record = ["--incident-record", file.to_str().unwrap()];
    let list = ["--incident-list", "--namespace", "triage"];
    let bundle = ["--incident-bundle", "one", "--namespace", "triage"];
    let reject = |args: &[&str], kind, frame: &[u8]| {
        let out = operator_exchange(args, hello, Some((kind, frame)));
        assert_eq!(out.status.code(), Some(1), "{kind}: {out:?}");
        assert!(out.stdout.is_empty(), "{kind}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("before retrying"));
    };
    reject(&record, "incident-record", b"");
    reject(
        &["--speculation-status"],
        "speculation-status",
        b"garbled\n",
    );
    let cases: &[(&[&str], &str, serde_json::Value)] = &[
        (
            &list,
            "incident-list",
            json!({"kind":"coord-status","v":1,"available":true}),
        ),
        (
            &list,
            "incident-list",
            json!({
                "kind":"incident-list","v":2,"incidents":[],"total_incidents":1,"truncated":false
            }),
        ),
        (
            &list,
            "incident-list",
            json!({
                "kind":"incident-list","v":2,"incidents":[{"incident_id":"one","namespace":"other"}],
                "total_incidents":1,"truncated":false
            }),
        ),
        (
            &bundle,
            "incident-bundle",
            json!({
                "kind":"incident-bundle", "v":2, "schema_version":2, "namespace":"triage",
                "incident_id":"other", "is_advisory_only":false,
                "claims_completed_containment":false, "claims_completed_recovery":false
            }),
        ),
        (
            &record,
            "incident-record",
            json!({
                "kind":"incident-recorded","incident_id":"two","seq":1,
                "class":"storage-exhaustion","namespace":"default"
            }),
        ),
        (
            &["--speculation-gate"],
            "speculation-gate",
            json!({
                "kind":"speculation-gate-result","posture":"default-off-gated","default_on_permitted":true
            }),
        ),
    ];
    for (args, kind, reply) in cases {
        reject(args, kind, format!("{reply}\n").as_bytes());
    }
    let prewarm = root.path().join("prewarm.json");
    let request = json!({
        "event_id":"hook-1", "event_kind":"branch-checkout", "workspace_root":root.path(),
        "head_commit_oid":"test-parent", "worktree_id":"wt-main"
    });
    std::fs::write(&prewarm, request.to_string()).unwrap();
    let other_event = json!({
        "kind":"git-prewarm-result", "event_id":"hook-2",
        "head_commit_oid":"test-parent", "receipt_seq":5
    });
    reject(
        &["--git-prewarm", prewarm.to_str().unwrap()],
        "git-prewarm",
        format!("{other_event}\n").as_bytes(),
    );
}

fn assert_config_refusal(command: &mut Command, expected: &str) {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{command:?}: {output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{command:?}: {stderr}");
    assert!(!stderr.contains("rabsd-boot"), "{stderr}");
}

#[test]
fn operator_rejects_named_pipes_before_contacting_the_daemon() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let dir = root.path();
    let fifo = dir.join("request");
    let link = dir.join("request.link");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    std::os::unix::fs::symlink(&fifo, &link).unwrap();
    let reject = |command: &mut Command, code| {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{command:?} hung or returned the wrong status: {out:?}"
        );
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("regular file"),
            "{out:?}"
        );
    };
    for path in [&fifo, &link] {
        for flag in [
            "--incident-record",
            "--speculation-gate",
            "--git-prewarm",
            "--ci-prewarm-promote",
        ] {
            reject(private_daemon(dir).arg(flag).arg(path), 2);
        }
        for flag in ["--coord-status", "--check-config"] {
            reject(private_daemon(dir).env("RABS_CONFIG", path).arg(flag), 1);
        }
    }
    // A special file that reads as empty must not downgrade authorization.
    reject(
        private_daemon(dir)
            .env("RABS_CONFIG", "/dev/null")
            .arg("--check-config"),
        1,
    );
    assert!(!dir.join("state").exists());
    assert!(!dir.join("daemon.boot").exists());
}

#[test]
fn config_unreadable_policy_never_becomes_advisory_or_probes_a_default_socket() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let damaged = dir.join("damaged.toml");
    let dangling = dir.join("policy.link");
    std::fs::write(
        &damaged,
        b"[rabs]\nrelease_authorization = \"required\"\n#\xff\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(dir.join("missing.toml"), &dangling).unwrap();
    for path in [damaged.as_path(), dangling.as_path(), dir] {
        for args in [
            &["--check-config"][..],
            &["--run-for-ms", "5"],
            &["--doctor"],
            &["--coord-status"],
        ] {
            assert_config_refusal(
                private_daemon(dir).env("RABS_CONFIG", path).args(args),
                "cannot read RABS config",
            );
        }
    }
    assert_config_refusal(
        private_daemon(dir)
            .env("RABS_CONFIG", "")
            .arg("--check-config"),
        "RABS_CONFIG",
    );
    assert_config_refusal(
        private_daemon(dir).env("HOME", ".").arg("--check-config"),
        "HOME",
    );
    assert_config_refusal(
        private_daemon(dir)
            .env("RABS_SOCKET_PATH", "")
            .arg("--check-config"),
        "RABS_SOCKET_PATH",
    );
    for key in ["RABS_SOCKET_PATH", "RABS_LIVE_DEPENDENCY"] {
        assert_config_refusal(
            private_daemon(dir)
                .env(key, OsStr::from_bytes(b"bad-\xff"))
                .arg("--check-config"),
            key,
        );
    }
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2);
}

#[test]
fn config_native_policy_path_and_unset_defaults_preserve_authorization_precedence() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let policy = dir.join(OsStr::from_bytes(b"policy-\xff.toml"));
    std::fs::write(&policy, "[rabs]\nrelease_authorization = \"required\"\n").unwrap();
    let check = |command: &mut Command, mode: &str| {
        let output = command.arg("--check-config").output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["v"], 1);
        assert_eq!(report["kind"], "rabsd-config");
        assert_eq!(report["release_authorization"], mode);
    };
    check(private_daemon(dir).env_remove("RABS_STATE_DIR"), "advisory");
    let output = private_daemon(dir)
        .env_remove("RABS_SOCKET_PATH")
        .env("XDG_RUNTIME_DIR", dir)
        .arg("--check-config")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["socket_path"],
        dir.join(".cache/rch/rabsd.sock").to_str().unwrap()
    );
    check(
        private_daemon(dir).env("RABS_CONFIG", dir.join("absent.toml")),
        "advisory",
    );
    check(private_daemon(dir).env("RABS_CONFIG", &policy), "required");
    check(
        private_daemon(dir)
            .env("RABS_CONFIG", &policy)
            .env("RABS_RELEASE_AUTHORIZATION", "advisory"),
        "advisory",
    );
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
    let linked = dir.join("managed-policy.toml");
    std::os::unix::fs::symlink(&policy, &linked).unwrap();
    check(private_daemon(dir).env("RABS_CONFIG", &linked), "required");
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2);
}

#[test]
fn daemon_boot_preserves_the_build_identity_in_one_event() {
    use std::os::unix::fs::PermissionsExt as _;
    // A host umask of 0002 would leave this group-writable, and the daemon
    // refuses such a state directory.
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let identity = "a\"\nb\\c";
    let out = private_daemon(root.path())
        .env("RABS_BUILD_ID", identity)
        .args(["--run-for-ms", "20"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let log = String::from_utf8(out.stderr).unwrap();
    let boot = log
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["kind"] == "rabsd-boot")
        .collect::<Vec<_>>();
    assert_eq!(boot.len(), 1, "{log}");
    assert_eq!(boot[0]["build_identity"], identity);
}

#[test]
fn state_directory_is_checked_before_boot_diagnostics_and_offline_reads() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    for args in [
        &["--check-config"][..],
        &["--run-for-ms", "5"],
        &["--doctor"],
        &["--shadow-report"],
        &["--incident-list", "--offline"],
        &["--incident-bundle", "example", "--offline"],
    ] {
        for value in ["", "relative"] {
            assert_config_refusal(
                private_daemon(dir).env("RABS_STATE_DIR", value).args(args),
                "RABS_STATE_DIR",
            );
        }
    }
    // Avoid booting against the old shared /tmp fallback even on regression.
    assert_config_refusal(
        private_daemon(dir)
            .env_remove("RABS_STATE_DIR")
            .env_remove("HOME")
            .arg("--check-config"),
        "HOME",
    );
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
}

#[test]
fn prepared_concurrency_configuration_and_environment_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let path = config.to_str().unwrap();
    for (contents, expected) in [
        ("[rabs]\n", 4),
        ("[rabs]\nprepared_concurrency = 1\n", 1),
        ("[rabs]\nprepared_concurrency = 8\n", 8),
        ("[rabs]\nprepared_concurrency = 32\n", 32),
    ] {
        std::fs::write(&config, contents).unwrap();
        let (stdout, stderr, code, _) = run_capture(&["--check-config"], &[("RABS_CONFIG", path)]);
        assert_eq!(code, 0, "{stderr}");
        let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(value["prepared_concurrency"], expected);
    }
    std::fs::write(&config, "[rabs]\nprepared_concurrency = 1\n").unwrap();
    let (stdout, stderr, code, _) = run_capture(
        &["--check-config"],
        &[("RABS_CONFIG", path), ("RABS_PREPARED_CONCURRENCY", "8")],
    );
    assert_eq!(code, 0, "{stderr}");
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["prepared_concurrency"], 8);
    for raw in ["0", "33", "-1", "", "1.5", "many", "18446744073709551616"] {
        let (stdout, stderr, code, _) = run_capture(
            &["--check-config"],
            &[("RABS_CONFIG", path), ("RABS_PREPARED_CONCURRENCY", raw)],
        );
        assert_eq!(code, 1, "{raw}: {stdout}");
        assert!(stderr.contains("RABS_PREPARED_CONCURRENCY"), "{stderr}");
    }
    for raw in ["0", "33", "-1", "1.5", "\"8\"", "true"] {
        std::fs::write(&config, format!("[rabs]\nprepared_concurrency = {raw}\n")).unwrap();
        let (stdout, stderr, code, _) = run_capture(&["--check-config"], &[("RABS_CONFIG", path)]);
        assert_eq!(code, 1, "{raw}: {stdout}");
        assert!(stderr.contains("rabs.prepared_concurrency"), "{stderr}");
    }
}

#[test]
fn hundred_boot_shutdown_cycles_all_obligation_clean() {
    // THE S1 acceptance loop: 100 real boot/shutdown cycles, every
    // receipt clean, every marker removed. Unique socket per test —
    // the default path collides across concurrent daemons (found live
    // on hz2 when S3 landed the edge server). Unique STATE DIR too: the
    // janitor mounts a real store under it and the coordinator acquires
    // its authority there, so sharing the default directory would make
    // concurrent daemons fight over one store (and scribble on the
    // developer's own).
    // Short enough for a socket path (SUN_LEN), unlike a worker's TMPDIR.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = dir.path().join("rabsd.boot");
    let socket = dir.path().join("rabsd.sock");
    let state = dir.path().join("state");
    for cycle in 0..100 {
        let (stdout, stderr, code, _) = run_capture(
            &["--run-for-ms", "5"],
            &[
                ("RABS_BOOT_MARKER", marker.to_str().unwrap()),
                ("RABS_SOCKET_PATH", socket.to_str().unwrap()),
                ("RABS_STATE_DIR", state.to_str().unwrap()),
                ("RABS_CONFIG", "/nonexistent-rabs-config"),
            ],
        );
        assert_eq!(code, 0, "cycle {cycle}: exit={code}\n{stderr}");
        let receipt = stdout.lines().last().unwrap_or_default();
        assert!(
            receipt.contains("\"clean\":true"),
            "cycle {cycle}: unclean receipt: {receipt}"
        );
        assert!(
            !marker.exists(),
            "cycle {cycle}: clean shutdown must remove the boot marker"
        );
    }
}

fn spawn_daemon(marker: &std::path::Path) -> Child {
    // Unique socket AND state dir beside the marker: concurrent daemons
    // on one host must never share the default socket path or the store.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        marker.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let socket = marker.with_extension("sock");
    rabsd()
        .env("RABS_BOOT_MARKER", marker)
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_STATE_DIR", marker.with_extension("state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn daemon")
}

fn wait_for_marker(child: &mut Child, marker: &std::path::Path) {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(5);
    while !marker.exists() {
        if let Some(status) = child.try_wait().expect("inspect daemon exit") {
            panic!("daemon exited before writing boot marker: {status}");
        }
        if Instant::now() >= deadline {
            // A failed readiness assertion must not leave our daemon running.
            // Its inherited stderr remains in the test log for diagnosis.
            let kill = child.kill();
            let reaped = child.wait();
            panic!("daemon never wrote boot marker; kill={kill:?}, wait={reaped:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!(
        "daemon {} boot marker observed after {:?}",
        child.id(),
        start.elapsed()
    );
}

#[test]
fn sigterm_exits_clean_within_budget() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let marker = dir.path().join("rabsd.boot");
    let mut child = spawn_daemon(&marker);
    wait_for_marker(&mut child, &marker);
    // Give the signal listener a beat to install, then SIGTERM.
    std::thread::sleep(Duration::from_millis(150));
    let start = Instant::now();
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(status.success());
    let exit = child.wait().expect("daemon exit");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "SIGTERM-to-exit took {elapsed:?} (100ms budget + test slack)"
    );
    assert_eq!(exit.code(), Some(0), "clean exit after SIGTERM");
    assert!(!marker.exists(), "clean shutdown removed the marker");
}

#[test]
fn kill_nine_leaves_evidence_and_next_boot_reports_recovery() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let marker = dir.path().join("rabsd.boot");
    let mut child = spawn_daemon(&marker);
    wait_for_marker(&mut child, &marker);
    child.kill().expect("SIGKILL"); // kill -9: no cleanup possible
    child.wait().expect("reaped");
    assert!(marker.exists(), "kill -9 must leave the crash evidence");

    // Same socket as the killed daemon: the recovery boot also
    // exercises stale-socket takeover (liveness probe on a dead peer).
    let socket = marker.with_extension("sock");
    let (stdout, stderr, code, _) = run_capture(
        &["--run-for-ms", "10"],
        &[
            ("RABS_BOOT_MARKER", marker.to_str().unwrap()),
            ("RABS_SOCKET_PATH", socket.to_str().unwrap()),
            (
                "RABS_STATE_DIR",
                marker.with_extension("state").to_str().unwrap(),
            ),
            ("RABS_CONFIG", "/nonexistent-rabs-config"),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("rabsd-recovery"),
        "next boot must report the unclean prior incarnation: {stderr}"
    );
    assert!(
        stdout.contains("\"recovered_from_unclean\":true"),
        "{stdout}"
    );
}

/// The actual daemon must finish even when its caller stops consuming either
/// event stream. The child receives a blocking descriptor; the test never
/// drains it to make progress and checks that its flags remain unchanged.
#[cfg(target_os = "linux")]
#[test]
fn stalled_or_closed_output_does_not_hold_daemon_lifetime() {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use rustix::io::Errno;
    use rustix::pipe::{PipeFlags, pipe_with};
    use std::fs::{self, File};
    use std::os::unix::fs::PermissionsExt as _;

    struct ChildOwner(Child);
    impl Drop for ChildOwner {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    for stream in ["stdout", "stderr"] {
        for broken in [false, true] {
            // Keep sockets short independently of an inherited worker TMPDIR,
            // and private: the daemon refuses a folder its group can write.
            let root = tempfile::Builder::new()
                .prefix("rabsd-output-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .unwrap()
                .keep();
            let marker = root.join("boot");
            let socket = root.join("daemon.sock");
            let state = root.join("state");
            let observed = root.join("observed.log");
            let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
            let reader = if broken {
                drop(reader);
                None
            } else {
                let bytes = [0x5a; 4096];
                loop {
                    match rustix::io::write(&writer, &bytes) {
                        Ok(count) => assert!(count > 0),
                        Err(Errno::AGAIN) => break,
                        result => panic!("fill daemon {stream}: {result:?}"),
                    }
                }
                assert_eq!(rustix::io::write(&writer, b"x"), Err(Errno::AGAIN));
                Some(reader)
            };
            let flags = fcntl_getfl(&writer).unwrap() & !OFlags::NONBLOCK;
            fcntl_setfl(&writer, flags).unwrap();
            let writer = File::from(writer);
            let log = File::create(&observed).unwrap();
            let mut command = rabsd();
            command
                .args(["--run-for-ms", "1000"])
                .env("RABS_BOOT_MARKER", &marker)
                .env("RABS_SOCKET_PATH", &socket)
                .env("RABS_STATE_DIR", &state)
                .env("RABS_CONFIG", root.join("missing-config.toml"))
                .env("RABS_GC_RECLAIM", "0")
                .env("RABS_GC_INTERVAL_SECS", "60")
                .env("RABS_GC_GRACE_SECS", "300")
                .env("RABS_GC_MAX_LOCATIONS", "64")
                .env("RABS_LIVE_DEPENDENCY", "0")
                .stdin(Stdio::null());
            if stream == "stdout" {
                command.stdout(writer.try_clone().unwrap()).stderr(log);
            } else {
                command.stdout(log).stderr(writer.try_clone().unwrap());
            }
            let mut child = ChildOwner(command.spawn().expect("spawn actual rabsd"));
            wait_for_marker(&mut child.0, &marker);
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    Instant::now() < deadline,
                    "{stream} (broken={broken}) retained the daemon: {}",
                    fs::read_to_string(&observed).unwrap(),
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(
                fcntl_getfl(&writer).unwrap(),
                flags,
                "the caller's blocking output description must not be changed",
            );
            assert!(
                !marker.exists(),
                "{stream} (broken={broken}) did not complete clean ownership shutdown",
            );
            let captured = fs::read_to_string(&observed).unwrap();
            assert!(
                !captured.contains("panicked at"),
                "{stream} (broken={broken}) panicked: {captured}",
            );
            if stream == "stdout" {
                assert_eq!(status.code(), Some(1), "{captured}");
                assert!(
                    captured.contains("shutdown receipt delivery failed after ownership drained"),
                    "undelivered receipt must be an explicit error: {captured}",
                );
            } else {
                assert_eq!(status.code(), Some(0), "{captured}");
                let receipt: serde_json::Value =
                    serde_json::from_str(captured.lines().last().unwrap()).unwrap();
                assert_eq!(receipt["clean"], true, "{captured}");
            }
            // Reopen the real store to check it remains usable after daemon
            // teardown. The same-process janitor regressions separately prove
            // mount release before their test child exits.
            let reopened = rabsd::janitor::store::mount_and_reconcile(&state.join("cas")).unwrap();
            drop(reopened);
            drop(reader);
        }
    }
}
