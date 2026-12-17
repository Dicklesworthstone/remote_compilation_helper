//! Live integration tests for R008 authoritative incident bundles, durable
//! journal persistence across daemon restarts, scoped receipt reuse, A007
//! redaction, legacy v1 downgrade, and real daemon trigger->containment->recovery.
#![cfg(unix)]

use rabs_protocol::incident_bundle::ALL_INCIDENT_CLASSES;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn socket_test_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in("/tmp").expect("create /tmp socket tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct DaemonGuard(Option<Child>);

impl DaemonGuard {
    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let _ = child.wait();
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_daemon(dir: &Path) -> DaemonGuard {
    let socket = dir.join("rabsd.sock");
    let state = dir.join("state");
    let err = dir.join("daemon.err");
    let child = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BOOT_MARKER", dir.join("rabsd.boot"))
        .env("RABS_STATE_DIR", &state)
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::options()
                .create(true)
                .append(true)
                .open(&err)
                .expect("open daemon.err"),
        ))
        .spawn()
        .expect("spawn rabsd");
    let guard = DaemonGuard(Some(child));
    let deadline = Instant::now() + Duration::from_secs(20);
    while !socket.exists()
        || !Command::new(env!("CARGO_BIN_EXE_rabsd"))
            .arg("--coord-status")
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        assert!(
            Instant::now() < deadline,
            "rabsd never became ready\ndaemon log:\n{}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    guard
}

fn operator(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rabsd"));
    command
        .env("RABS_SOCKET_PATH", dir.join("rabsd.sock"))
        .env("RABS_STATE_DIR", dir.join("state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config");
    command
}

fn rabsd_cli(dir: &Path, args: &[&str]) -> Output {
    operator(dir).args(args).output().expect("run rabsd CLI")
}

fn record_via_cli(dir: &Path, name: &str, payload: &Value) -> Value {
    let file = dir.join(format!("{name}.json"));
    std::fs::write(&file, payload.to_string()).unwrap();
    let out = rabsd_cli(dir, &["--incident-record", file.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "rabsd --incident-record failed for {name}: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse incident-recorded JSON")
}

fn bundle_via_cli(dir: &Path, incident_id: &str, namespace: Option<&str>, offline: bool) -> Output {
    let mut args = vec!["--incident-bundle", incident_id];
    if let Some(ns) = namespace {
        args.push("--namespace");
        args.push(ns);
    }
    if offline {
        args.push("--offline");
    }
    rabsd_cli(dir, &args)
}

fn send_raw_frames(socket: &Path, frames: &[&str]) -> Vec<String> {
    let stream = UnixStream::connect(socket).expect("connect rabsd socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut replies = Vec::new();
    for frame in frames {
        writer.write_all(frame.as_bytes()).unwrap();
        writer.write_all(b"\n").unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        replies.push(line);
    }
    replies
}

#[test]
fn operator_refusals_stay_on_one_line_and_valid_receipts_survive_normalization() {
    let dir = socket_test_dir();
    let root = dir.path();
    let _daemon = spawn_daemon(root);
    let invalid = root.join("rejected.json");
    let class = "bad\\name\nnext\"\r\t";
    let event = json!({"incident_id":"bad","class":class,"event_kind":"detect"});
    std::fs::write(&invalid, event.to_string()).unwrap();
    let out = rabsd_cli(root, &["--incident-record", invalid.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(line.lines().count(), 1);
    let refusal: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(refusal["kind"], "refusal");
    assert_eq!(refusal["reason"], "bad-incident-record");
    assert_eq!(
        refusal["detail"],
        format!("unknown incident class '{class}'")
    );

    let recorded = record_via_cli(
        root,
        "first",
        &json!({
            "kind":"status", "incident_id":"  id \t 1 ", "class":" StorageExhaustion ",
            "event_kind":"detect"
        }),
    );
    assert_eq!(recorded["class"], "storage-exhaustion");
    assert_eq!(recorded["namespace"], "default");
    assert_eq!(recorded["incident_id"], "id 1");
    let list = rabsd_cli(root, &["--incident-list", "--namespace", "default"]);
    assert!(list.status.success(), "{list:?}");
    let list: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["total_incidents"], 1);
    assert_eq!(list["incidents"][0]["incident_id"], "id 1");

    for (flag, kind) in [
        ("--speculation-status", "speculation-status"),
        ("--speculation-gate", "speculation-gate-result"),
    ] {
        let out = rabsd_cli(root, &[flag]);
        assert!(out.status.success(), "{out:?}");
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(reply["kind"], kind);
        assert_eq!(reply["default_on_permitted"], false);
    }
    let workspace = root.join("ws");
    std::fs::create_dir(&workspace).unwrap();
    let payload = root.join("prewarm.json");
    let event = json!({
        "event_id":"hook-1", "event_kind":"branch-checkout", "workspace_root":workspace,
        "head_commit_oid":"test-parent", "worktree_id":"wt-main"
    });
    std::fs::write(&payload, event.to_string()).unwrap();
    let linked = root.join("prewarm.link");
    std::os::unix::fs::symlink(&payload, &linked).unwrap();
    let out = rabsd_cli(root, &["--git-prewarm", linked.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt["kind"], "git-prewarm-result");
    assert_eq!(receipt["event_id"], event["event_id"]);
    assert_eq!(receipt["head_commit_oid"], event["head_commit_oid"]);
    assert!(receipt["receipt_seq"].is_u64());
}

#[cfg(target_os = "linux")]
#[test]
fn failed_output_never_panics_or_repeats_a_committed_incident() {
    let dir = socket_test_dir();
    let root = dir.path();
    let mut daemon = spawn_daemon(root);
    let event = root.join("event.json");
    std::fs::write(
        &event,
        json!({
            "incident_id":"full-output","class":"storage-exhaustion","event_kind":"detect"
        })
        .to_string(),
    )
    .unwrap();
    for args in [
        &["--incident-record", event.to_str().unwrap()][..],
        &["--incident-list"],
        &["--coord-status"],
        &["--speculation-status"],
        &["--check-config"],
    ] {
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out = operator(root).args(args).stdout(full).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains("cannot deliver reply"), "{args:?}: {error}");
        assert!(!error.contains("panicked"), "{args:?}: {error}");
    }
    daemon.stop();
    let out = bundle_via_cli(root, "full-output", Some("default"), true);
    assert!(out.status.success(), "{out:?}");
    let bundle: Value = serde_json::from_slice(&out.stdout).unwrap();
    let detections = bundle["detections"].as_array().unwrap();
    assert_eq!(detections.len(), 1);
    assert_eq!(detections[0]["occurrences"], 1);
}

#[test]
fn live_daemon_incident_bundles_cover_all_classes_faults_receipts_redaction_and_restart() {
    let dir = socket_test_dir();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    // Pre-seed a legacy v1 advisory bundle AND an unsupported v99 line before first boot.
    let legacy_v1 = json!({
        "v": 1,
        "kind": "incident-bundle",
        "incident_id": "legacy-v1-case",
        "class": "object-corruption",
        "generated_at_seq": 7,
        "involved_request_ids": [701],
        "containment_applied": "quarantine the object; peers re-fetch from source",
        "evidence_items": ["expected-digest", "observed-digest"],
    });
    let bad_v99 = json!({
        "v": 99,
        "kind": "incident-event",
        "incident_id": "unsupported-future",
    });
    std::fs::write(
        state_dir.join("incidents.ndjson"),
        format!("{legacy_v1}\n{bad_v99}\n"),
    )
    .unwrap();

    // 1. Advisory CLI output for all 13 classes must NEVER claim completed containment/recovery.
    for class in ALL_INCIDENT_CLASSES {
        let out = rabsd_cli(dir.path(), &["--incident-advisory", class.as_str()]);
        assert!(
            out.status.success(),
            "--incident-advisory failed for {}: {}",
            class.as_str(),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["class"], class.as_str());
        assert_eq!(parsed["is_advisory_only"], true);
        assert_eq!(parsed["containment_standing"], "recommended");
        assert_eq!(parsed["claims_completed_containment"], false);
        assert_eq!(parsed["claims_completed_recovery"], false);
    }

    // Boot daemon incarnation 1.
    let mut daemon1 = spawn_daemon(dir.path());
    let socket = dir.path().join("rabsd.sock");

    // 2. Real daemon fault rehearsal: send an incompatible protocol hello (v99) to live rabsd.
    //    rabsd must refuse WITHOUT downgrade AND automatically record a confirmed containment
    //    incident in the `daemon-edge` namespace!
    let bad_hello_replies = send_raw_frames(
        &socket,
        &[
            r#"{"kind":"hello","transport":{"minimum_compatible":99,"current":99},"application":{"minimum_compatible":99,"current":99}}"#,
        ],
    );
    assert_eq!(bad_hello_replies.len(), 1);
    assert!(
        bad_hello_replies[0].contains("\"kind\":\"refusal\"")
            && bad_hello_replies[0].contains("\"version\""),
        "incompatible hello must be refused: {:?}",
        bad_hello_replies[0]
    );
    let edge_list_out = rabsd_cli(
        dir.path(),
        &["--incident-list", "--namespace", "daemon-edge"],
    );
    assert!(edge_list_out.status.success());
    let edge_list: Value = serde_json::from_slice(&edge_list_out.stdout).unwrap();
    let proto_incident_id = edge_list["incidents"]
        .as_array()
        .expect("incidents array")
        .iter()
        .find(|inc| inc["class"] == "protocol-compatibility-failure")
        .and_then(|inc| inc["incident_id"].as_str())
        .expect("live protocol refusal must be recorded automatically")
        .to_owned();
    let proto_bundle_out =
        bundle_via_cli(dir.path(), &proto_incident_id, Some("daemon-edge"), false);
    assert!(proto_bundle_out.status.success());
    let proto_bundle: Value = serde_json::from_slice(&proto_bundle_out.stdout).unwrap();
    assert_eq!(proto_bundle["lifecycle_state"], "contained");
    assert_eq!(proto_bundle["claims_completed_containment"], true);
    assert_eq!(proto_bundle["claims_completed_recovery"], false);
    // Complete the real transition -> recovery on the live daemon!
    record_via_cli(
        dir.path(),
        "proto-recovery",
        &json!({
            "incident_id": proto_incident_id,
            "namespace": "daemon-edge",
            "class": "protocol-compatibility-failure",
            "event_kind": "recovery",
            "recovery_id": "rec-proto-1",
            "standing": "confirmed",
            "detail": "peer upgraded to RABS/1 and verified via handshake",
        }),
    );
    let proto_recovered_out =
        bundle_via_cli(dir.path(), &proto_incident_id, Some("daemon-edge"), false);
    assert!(proto_recovered_out.status.success());
    let proto_recovered: Value = serde_json::from_slice(&proto_recovered_out.stdout).unwrap();
    assert_eq!(proto_recovered["lifecycle_state"], "recovered");
    assert_eq!(proto_recovered["claims_completed_recovery"], true);

    // 3. Create TWO real durable shadow receipts (one affected build, one unrelated build).
    let hello = r#"{"kind":"hello","transport":{"minimum_compatible":1,"current":1},"application":{"minimum_compatible":1,"current":1}}"#;
    let consult_affected = r#"{"kind":"consult","argv":["/tc/rustc","--crate-name","affected","src/lib.rs"],"cwd":"/work","env_names":["CARGO_PKG_NAME"],"consult_id":"build-affected-1"}"#;
    let consult_unrelated = r#"{"kind":"consult","argv":["/tc/rustc","--crate-name","unrelated","src/lib.rs"],"cwd":"/work","env_names":["CARGO_PKG_NAME"],"consult_id":"build-unrelated-999"}"#;
    let consult_replies = send_raw_frames(&socket, &[hello, consult_affected, consult_unrelated]);
    assert_eq!(consult_replies.len(), 3);
    assert!(consult_replies[1].contains("\"consult_id\":\"build-affected-1\""));
    assert!(consult_replies[2].contains("\"consult_id\":\"build-unrelated-999\""));

    // 4. Record ALL 13 incident classes on live daemon.
    for (idx, class) in ALL_INCIDENT_CLASSES.iter().enumerate() {
        let id = format!("all13-{idx:02}");
        let ack = record_via_cli(
            dir.path(),
            &format!("all13-{idx:02}"),
            &json!({
                "incident_id": id,
                "namespace": "ns-all13",
                "class": class.as_str(),
                "event_kind": "detect",
                "event_id": format!("det-all13-{idx:02}"),
                "signal_code": "ALL13-LIVE",
                "detail": format!("live detection for {}", class.as_str()),
            }),
        );
        assert_eq!(ack["lifecycle_state"], "detected");
        let b_out = bundle_via_cli(dir.path(), &id, Some("ns-all13"), false);
        assert!(b_out.status.success());
        let b: Value = serde_json::from_slice(&b_out.stdout).unwrap();
        assert_eq!(b["class"], class.as_str());
        assert_eq!(b["claims_completed_containment"], false);
    }

    // 5. Full fault matrix on one live incident: repeated event, failed containment,
    //    present durable receipt, missing durable receipt, restart-stale reference,
    //    A007 secret & path redaction, and namespace/build scoping.
    record_via_cli(
        dir.path(),
        "sec-det-1",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "detect",
            "event_id": "det-sec-1",
            "signal_code": "SECRET-LEAK",
            "affected_build_ids": ["build-affected-1"],
            "involved_request_ids": [501],
            "detail": "CARGO_REGISTRY_TOKEN=live_canary_secret_42 https://alice:pw_canary_88@git.internal/repo --api-key=flag_canary_77 /home/alice/.ssh/id_rsa",
        }),
    );
    // Repeated identical detection event_id -> deduplicated.
    record_via_cli(
        dir.path(),
        "sec-det-dup",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "detect",
            "event_id": "det-sec-1",
            "signal_code": "SECRET-LEAK",
            "affected_build_ids": ["build-affected-1"],
            "involved_request_ids": [501],
            "detail": "repeat detection",
        }),
    );
    // Failed containment attempt.
    record_via_cli(
        dir.path(),
        "sec-att-fail",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "containment-attempt",
            "attempt_id": "att-sec-fail",
            "action": "revoke slot tokens",
            "standing": "attempted",
            "succeeded": false,
            "detail": "revocation API timeout for DB_PASSWORD=pw_fail_55",
        }),
    );
    // Present durable receipt + missing durable receipt + restart-stale evidence.
    record_via_cli(
        dir.path(),
        "sec-ev-present",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "evidence",
            "item_key": "artifact-identity",
            "receipt_ref": "shadow-receipt:build-affected-1",
        }),
    );
    record_via_cli(
        dir.path(),
        "sec-ev-missing",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "evidence",
            "item_key": "delivery-audit-trail",
            "receipt_ref": "shadow-receipt:does-not-exist",
        }),
    );
    record_via_cli(
        dir.path(),
        "sec-ev-ephemeral",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "evidence",
            "item_key": "slot-name",
            "standing": "confirmed",
            "stale_on_restart": true,
            "detail": "in-memory slot table handle",
        }),
    );

    // Cross-namespace lookup MUST fail!
    let wrong_ns = bundle_via_cli(dir.path(), "inc-sec-live", Some("ns-other"), false);
    assert!(
        !wrong_ns.status.success(),
        "cross-namespace incident lookup must be refused"
    );

    // Inspect live bundle before restart.
    let live_out = bundle_via_cli(dir.path(), "inc-sec-live", Some("ns-prod"), false);
    assert!(live_out.status.success());
    let live_text = String::from_utf8(live_out.stdout).unwrap();
    let live_bundle: Value = serde_json::from_str(&live_text).unwrap();
    assert_eq!(live_bundle["boot_generation"], 1);
    assert_eq!(live_bundle["lifecycle_state"], "containment-failed");
    assert_eq!(live_bundle["containment_standing"], "attempted");
    assert_eq!(live_bundle["claims_completed_containment"], false);
    assert_eq!(live_bundle["repeated_event_count"], 1);
    assert_eq!(live_bundle["corrupt_journal_lines"], json!([2]));

    // Confirm present durable shadow receipt is Confirmed and missing receipt is Unavailable!
    let obs = live_bundle["observed_evidence"].as_array().unwrap();
    assert!(
        obs.iter()
            .any(|e| e["item_key"] == "artifact-identity" && e["standing"] == "confirmed"),
        "present durable shadow receipt must resolve Confirmed: {obs:?}"
    );
    assert!(
        obs.iter()
            .any(|e| e["item_key"] == "delivery-audit-trail" && e["standing"] == "unavailable"),
        "missing durable receipt must resolve Unavailable: {obs:?}"
    );

    // Zero raw secrets, zero raw home paths, zero unrelated builds on wire OR disk!
    let disk_journal = std::fs::read_to_string(state_dir.join("incidents.ndjson")).unwrap();
    for secret in [
        "live_canary_secret_42",
        "pw_canary_88",
        "flag_canary_77",
        "pw_fail_55",
        "/home/alice",
    ] {
        assert!(
            !live_text.contains(secret),
            "secret '{secret}' leaked on wire"
        );
        assert!(
            !disk_journal.contains(secret),
            "secret '{secret}' leaked to incidents.ndjson"
        );
    }
    assert!(
        !live_text.contains("build-unrelated-999"),
        "unrelated build leaked into scoped incident bundle"
    );

    // 6. Stop daemon 1 cleanly and restart daemon 2 on the SAME state_dir!
    daemon1.stop();
    let mut daemon2 = spawn_daemon(dir.path());

    // After restart: boot generation advanced 1 -> 2; legacy v1 still advisory;
    // inc-sec-live survives restart and flags prior-gen detection + stale_on_restart evidence!
    let legacy_out = bundle_via_cli(dir.path(), "legacy-v1-case", None, false);
    assert!(legacy_out.status.success());
    let legacy_bundle: Value = serde_json::from_slice(&legacy_out.stdout).unwrap();
    assert_eq!(legacy_bundle["schema_version"], 1);
    assert_eq!(legacy_bundle["legacy_migrated"], true);
    assert_eq!(legacy_bundle["claims_completed_containment"], false);
    assert_eq!(legacy_bundle["containment_standing"], "recommended");

    let post_restart_out = bundle_via_cli(dir.path(), "inc-sec-live", Some("ns-prod"), false);
    assert!(post_restart_out.status.success());
    let post_restart: Value = serde_json::from_slice(&post_restart_out.stdout).unwrap();
    assert_eq!(post_restart["boot_generation"], 2);
    let stale_refs = post_restart["stale_references"].as_array().unwrap();
    assert!(
        stale_refs.len() >= 2,
        "restart must flag prior boot-gen detection + stale_on_restart evidence: {stale_refs:?}"
    );
    assert!(
        post_restart["observed_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["item_key"] == "slot-name"
                && e["stale_reference"] == true
                && e["standing"] == "unavailable"),
        "stale_on_restart evidence must downgrade to Unavailable after daemon restart"
    );

    // Complete containment + recovery on daemon 2, then verify --offline read-only inspection matches!
    record_via_cli(
        dir.path(),
        "sec-att-ok",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "containment-attempt",
            "attempt_id": "att-sec-ok",
            "action": "revoke slot tokens",
            "standing": "confirmed",
            "succeeded": true,
            "detail": "slot revoked on gen 2",
        }),
    );
    record_via_cli(
        dir.path(),
        "sec-rec-ok",
        &json!({
            "incident_id": "inc-sec-live",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "recovery",
            "recovery_id": "rec-sec-ok",
            "standing": "confirmed",
            "detail": "rotated credential verified",
        }),
    );
    daemon2.stop();

    let offline_out = bundle_via_cli(dir.path(), "inc-sec-live", Some("ns-prod"), true);
    assert!(
        offline_out.status.success(),
        "--offline bundle read failed: {}",
        String::from_utf8_lossy(&offline_out.stderr)
    );
    let offline_bundle: Value = serde_json::from_slice(&offline_out.stdout).unwrap();
    assert_eq!(offline_bundle["lifecycle_state"], "recovered");
    assert_eq!(offline_bundle["claims_completed_containment"], true);
    assert_eq!(offline_bundle["claims_completed_recovery"], true);
    assert_eq!(offline_bundle["boot_generation"], 2);
}
