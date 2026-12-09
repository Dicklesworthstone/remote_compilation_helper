//! Complete-tree acceptance through the production delivery, recovery and CAS
//! paths. The peer is scripted: these tests prove receiver behavior, not that a
//! worker or Cargo executed. Real worker compilation is exercised separately.

use super::*;
use crate::coord::delivery_archive::{archive_delivery, restore_delivery};
use crate::coord::delivery_recovery::{DeliveryTrust, recover_existing_delivery};
use std::collections::BTreeMap;
use std::fs;

fn tree_request() -> Value {
    let mut request = request();
    request["artifacts"]["tree"] = json!(TREE_FILES_VERSION);
    request
}

fn refresh_manifest(manifest: &mut Value) {
    let rows = manifest["files"].as_array().unwrap();
    let mut hasher = Sha256::new();
    field(&mut hasher, b"rabs.worker-artifact-manifest.v1");
    field(&mut hasher, manifest["unit"].as_str().unwrap().as_bytes());
    hasher.update((rows.len() as u64).to_be_bytes());
    let mut total = 0_u64;
    for row in rows {
        field(&mut hasher, row["name"].as_str().unwrap().as_bytes());
        hasher.update([u8::from(row["executable"].as_bool().unwrap())]);
        let bytes = row["bytes"].as_u64().unwrap();
        hasher.update(bytes.to_be_bytes());
        field(&mut hasher, row["sha256"].as_str().unwrap().as_bytes());
        total = total.checked_add(bytes).unwrap();
    }
    manifest["total_bytes"] = json!(total);
    manifest["manifest_sha256"] = json!(
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
}

fn tree_fixture(destination: &Path, count: usize) -> (Script, BTreeMap<String, Vec<u8>>) {
    assert!(count > 0);
    let mut bytes = BTreeMap::from([("a".to_owned(), b"A\0\xffB".to_vec())]);
    for index in 1..count {
        bytes.insert(
            format!("deps/f{index:04}"),
            format!("payload-{index}").into_bytes(),
        );
    }
    let mut manifest = json!({"unit":"dep", "files":bytes.iter().map(|(name, bytes)| {
        json!({"name":name, "bytes":bytes.len(), "sha256":hash(bytes), "executable":name == "a"})
    }).collect::<Vec<_>>()});
    refresh_manifest(&mut manifest);
    let mut peer = fixture(destination);
    let mut replies: VecDeque<_> = peer.replies.iter().take(4).cloned().collect();
    replies[1]["artifact_manifest"] = manifest.clone();
    for (name, bytes) in &bytes {
        let mut reply = chunk(name, bytes, true);
        reply["manifest_sha256"] = manifest["manifest_sha256"].clone();
        reply["executable"] = json!(name == "a");
        replies.push_back(reply);
    }
    replies.push_back(peer.replies[5].clone());
    replies.push_back(peer.replies[6].clone());
    peer.replies = replies;
    (peer, bytes)
}

fn cargo_request() -> Value {
    let mut request = request();
    request["program"] = json!("/__rabs/toolchain/bin/cargo");
    request["args"] = json!([
        "check",
        "--workspace",
        "--message-format=json",
        "--target-dir",
        "/__rabs/out/cargo"
    ]);
    request["artifacts"] =
        json!({"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[], "cargo":"cargo-json-v1"});
    request
}

fn cargo_fixture(destination: &Path, report: &[u8]) -> Script {
    let (mut peer, _) = tree_fixture(destination, 3);
    // Private Cargo requests carry an explicit environment. Advertise that
    // capability in this peer without changing the generic legacy fixture.
    peer.replies[0]["command_contexts"] = json!([COMMAND_CONTEXT_VERSION]);
    peer.expected_stdout = report.to_vec();
    peer.replies[1]["stdout_bytes"] = json!(report.len());
    peer.replies[1]["stdout_sha256"] = json!(hash(report));
    peer.replies[2] = chunk("stdout", report, false);
    let manifest = &mut peer.replies[1]["artifact_manifest"];
    manifest["unit"] = json!("cargo");
    refresh_manifest(manifest);
    let digest = manifest["manifest_sha256"].clone();
    for frame in &mut peer.replies {
        if frame["kind"] == "artifact-chunk" {
            frame["manifest_sha256"] = digest.clone();
        }
    }
    peer
}

fn nextest_request() -> Value {
    use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
    let mut request = cargo_request();
    let contract = NextestTree::new(
        "Cargo.toml".into(),
        rabs_sandbox::cargo_check::CompilationSelection {
            test_threads: Some(1),
            ..Default::default()
        },
        1,
    )
    .unwrap();
    request["program"] = json!(PROGRAM);
    request["args"] = json!(contract.arguments().unwrap());
    request["jobserver_grant"] = json!(contract.build_jobs);
    request["command_context"] = json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace",
        "env":{"CARGO":"/__rabs/toolchain/bin/cargo","RUSTC":"/__rabs/toolchain/bin/rustc","CARGO_INCREMENTAL":"0"}});
    request["artifacts"]["cargo"] = json!(contract);
    request
}

fn private_nextest_request() -> Value {
    use cargo_artifacts::nextest::NextestTree;
    let mut request = nextest_request();
    let original: NextestTree =
        serde_json::from_value(request["artifacts"]["cargo"].clone()).unwrap();
    let contract = NextestTree::new_private_incremental(
        original.manifest,
        original.selection,
        original.build_jobs,
    )
    .unwrap();
    request["artifacts"]["cargo"] = json!(contract);
    request["command_context"]["env"]["CARGO_INCREMENTAL"] = json!("1");
    request
}

#[test]
fn nextest_private_incremental_delivery_and_recovery_keep_opaque_current_run_results() {
    let request = private_nextest_request();
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("nextest-private-state");
    let stdout = b"{\"reason\":\"compiler-artifact\",\"filenames\":[\"/__rabs/out/cargo/debug/incremental/fake\"]}\n\0\xffcurrent test output";
    let mut peer = cargo_fixture(&destination, stdout);
    peer.replies[0]["nextest_admission_versions"] =
        json!([cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION]);
    let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
    assert!(delivery.acknowledgments_confirmed);
    assert_eq!(
        fs::read(destination.join("diagnostics/stdout")).unwrap(),
        stdout
    );
    assert_eq!(delivery.receipt["publication_authorized"], false);
    assert_eq!(
        peer.sent
            .iter()
            .filter(|frame| frame["kind"] == "canonical-exec")
            .count(),
        1
    );
    let recovered =
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap()
            .unwrap();
    assert_eq!(recovered.receipt, delivery.receipt);
    assert_eq!(recovered.receipt["reexecute"], false);
}

#[test]
fn nextest_private_incremental_receiver_refuses_leaked_state_and_contract_downgrades() {
    let request = private_nextest_request();
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("nextest-private-state-refused");
    let mut peer = cargo_fixture(&destination, b"opaque test output");
    peer.replies[0]["nextest_admission_versions"] =
        json!([cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION]);
    let manifest = &mut peer.replies[1]["artifact_manifest"];
    manifest["files"][0]["name"] = json!("debug/incremental/pkg/query-cache.bin");
    refresh_manifest(manifest);
    assert!(verified_artifact_names(&nextest_request(), manifest).is_ok());
    assert!(verified_artifact_names(&request, manifest).is_err());
    let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
    assert!(failure.execution_may_have_run);
    assert!(
        failure.detail.contains("private incremental state"),
        "{}",
        failure.detail
    );
    assert!(no_ack(&peer));
    assert!(
        !peer
            .sent
            .iter()
            .any(|frame| frame["kind"] == "artifact-read")
    );
    assert!(!destination.join("delivery.json").exists());

    let mut downgrade = request.clone();
    downgrade["artifacts"]["cargo"]["version"] = json!(cargo_artifacts::nextest::VERSION);
    assert!(validate_request(&downgrade).is_err());
    let mut required = request;
    required["artifacts"]["files"] = json!(["debug/incremental/pkg/query-cache.bin"]);
    assert!(declaration(&required).is_err());
}

fn cargo_runtime_request(command: &str, private_incremental: bool) -> Value {
    let mut request = cargo_request();
    request["args"] = json!([
        command,
        if command == "run" {
            "--bin=a"
        } else {
            "--workspace"
        },
        "--message-format=json",
        "--target-dir",
        "/__rabs/out/cargo",
        "--",
        "runtime argument",
        "--no-run",
    ]);
    request["artifacts"]["cargo"] = json!(match (command, private_incremental) {
        ("test", false) => cargo_artifacts::CARGO_TEST_ARTIFACTS_VERSION,
        ("test", true) => cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION,
        ("run", false) => cargo_artifacts::CARGO_RUN_ARTIFACTS_VERSION,
        ("run", true) => cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_RUN_ARTIFACTS_VERSION,
        ("bench", false) => cargo_artifacts::CARGO_BENCH_ARTIFACTS_VERSION,
        ("bench", true) => cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_BENCH_ARTIFACTS_VERSION,
        _ => unreachable!(),
    });
    if private_incremental {
        request["command_context"] = json!({"version":"env-cwd-v1", "cwd":"/__rabs/workspace",
            "env":{"CARGO_INCREMENTAL":"1"}});
    }
    request
}

fn cargo_runtime_stdout(command: &str) -> Vec<u8> {
    let kind = if command == "run" { "bin" } else { command };
    let mut stdout = format!(
        "{}\n{}\n",
        json!({"reason":"compiler-artifact", "target":{"kind":[kind]},
            "filenames":["/__rabs/out/cargo/a"], "executable":"/__rabs/out/cargo/a"}),
        json!({"reason":"build-finished", "success":true}),
    )
    .into_bytes();
    stdout.extend_from_slice(
        concat!(
            "{\"reason\":\"compiler-artifact\",\"filenames\":[\"/outside/runtime-stdout\"]}\n",
            "{\"reason\":\"build-finished\",\"success\":false}\n",
        )
        .as_bytes(),
    );
    stdout.extend_from_slice(b"\xff\x00opaque program stdout without a final newline");
    stdout
}

fn private_incremental_cargo_request(test: bool) -> Value {
    let mut request = cargo_request();
    request["command_context"] = json!({"version":"env-cwd-v1", "cwd":"/__rabs/workspace",
        "env":{"CARGO_INCREMENTAL":"1"}});
    request["artifacts"]["cargo"] = json!(if test {
        cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION
    } else {
        cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION
    });
    if test {
        request["args"][0] = json!("test");
        request["args"]
            .as_array_mut()
            .unwrap()
            .extend([json!("--"), json!("--profile=not-a-cargo-option")]);
    }
    request
}

#[test]
fn private_incremental_cargo_delivery_and_recovery_preserve_native_test_semantics() {
    for test in [false, true] {
        let request = private_incremental_cargo_request(test);
        let mut stdout = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/deps/f0001\"],\"executable\":null}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        )
        .to_owned();
        if test {
            stdout.push_str("{\"reason\":\"compiler-artifact\",\"filenames\":[\"/__rabs/out/cargo/debug/incremental/fake\"]}\n");
            stdout.push_str("opaque test output without final newline");
        }
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("incremental-delivery");
        let mut peer = cargo_fixture(&destination, stdout.as_bytes());
        let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(
            fs::read(destination.join("diagnostics/stdout")).unwrap(),
            stdout.as_bytes()
        );
        let recovered =
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .unwrap()
                .unwrap();
        assert_eq!(recovered.receipt, delivery.receipt);
        assert_eq!(delivery.receipt["publication_authorized"], false);
    }
}

#[test]
fn private_incremental_cargo_refuses_injected_and_reported_state_before_artifact_reads() {
    let ordinary = concat!(
        "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
        "\"filenames\":[\"/__rabs/out/cargo/deps/f0001\"],\"executable\":null}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n",
    );
    for reported in [false, true] {
        let request = private_incremental_cargo_request(false);
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("private-state-refused");
        let stdout = if reported {
            ordinary.replace("deps/f0001", "debug/incremental/pkg/state")
        } else {
            ordinary.to_owned()
        };
        let mut peer = cargo_fixture(&destination, stdout.as_bytes());
        if !reported {
            let manifest = &mut peer.replies[1]["artifact_manifest"];
            manifest["files"][0]["name"] = json!("debug/incremental/pkg/state");
            refresh_manifest(manifest);
            // This valid manifest is still accepted under the legacy complete
            // tree contract. Only the explicit private projection refuses it.
            assert!(verified_artifact_names(&cargo_request(), manifest).is_ok());
        }
        let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(
            failure.detail.contains("private incremental state"),
            "{}",
            failure.detail
        );
        assert!(no_ack(&peer));
        assert!(
            !peer
                .sent
                .iter()
                .any(|frame| frame["kind"] == "artifact-read")
        );
        assert!(!destination.join("delivery.json").exists());
    }
    let mut required = private_incremental_cargo_request(false);
    required["artifacts"]["files"] = json!(["debug/incremental/pkg/state"]);
    assert!(declaration(&required).is_err());
}

#[test]
fn cargo_doc_refuses_successful_dependency_metadata_before_acknowledging() {
    let mut request = cargo_request();
    request["args"][0] = json!("doc");
    request["command_context"] = json!({"version":COMMAND_CONTEXT_VERSION, "cwd":"/__rabs/workspace",
        "env":{"RUSTC":"/__rabs/toolchain/bin/rustc","RUSTDOC":"/__rabs/toolchain/bin/rustdoc"}});
    let stdout = format!(
        "{}\n{}\n",
        json!({"reason":"compiler-artifact", "target":{"kind":["lib"],"name":"dep"},
            "filenames":["/__rabs/out/cargo/deps/f0001"], "executable":null}),
        json!({"reason":"build-finished", "success":true})
    );
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("incomplete-doc");
    let mut peer = cargo_fixture(&destination, stdout.as_bytes());
    // Simulate a retained index from an earlier build. The complete manifest
    // and offered chunks agree, but the current Cargo report never announced it.
    let manifest = &mut peer.replies[1]["artifact_manifest"];
    manifest["files"][2]["name"] = json!("doc/dep/index.html");
    refresh_manifest(manifest);
    let digest = manifest["manifest_sha256"].clone();
    assert!(verified_artifact_names(&request, manifest).is_ok());
    for frame in &mut peer.replies {
        if frame["kind"] == "artifact-chunk" {
            frame["manifest_sha256"] = digest.clone();
            if frame["name"] == "deps/f0002" {
                frame["name"] = json!("doc/dep/index.html");
            }
        }
    }
    let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
    assert!(
        failure.detail.contains("documented target"),
        "{}",
        failure.detail
    );
    assert!(failure.execution_may_have_run);
    assert!(no_ack(&peer));
    assert!(!destination.join("delivery.json").exists());
}

#[test]
fn cargo_artifact_report_is_checked_before_ack_and_again_during_recovery() {
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("cargo");
    let stdout = concat!(
        "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
        "\"filenames\":[\"/__rabs/out/cargo/deps/f0001\"],\"executable\":null}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n",
    );
    let mut peer = cargo_fixture(&destination, stdout.as_bytes());
    let request = cargo_request();
    let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
    assert!(delivery.acknowledgments_confirmed);
    assert_eq!(
        delivery.receipt["artifact_manifest"]["files"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap()
            .is_some()
    );

    // Even an internally consistent retained hash cannot replace the required
    // compiler-artifact records with a success-looking marker during recovery.
    let mut receipt = delivery.receipt;
    let missing = b"{\"reason\":\"build-finished\",\"success\":true}\n";
    fs::write(destination.join("diagnostics/stdout"), missing).unwrap();
    receipt["stdout_bytes"] = json!(missing.len());
    receipt["stdout_sha256"] = json!(hash(missing));
    receipt["total_bytes"] = json!(
        receipt["total_bytes"].as_u64().unwrap() - stdout.len() as u64 + missing.len() as u64
    );
    fs::write(
        destination.join("delivery.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    let failure =
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap_err();
    assert!(failure.detail.contains("real non-build-script target"));
    assert!(failure.execution_may_have_run);
}

#[test]
fn missing_cargo_outputs_or_incomplete_reports_never_acknowledge_success() {
    for (index, report) in [
        "{\"reason\":\"build-finished\",\"success\":true}\n",
        concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/missing.rmeta\"],\"executable\":null}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n"
        ),
        concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/deps/f0001\"],\"executable\":null}\n"
        ),
    ]
    .iter()
    .enumerate()
    {
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join(format!("refused-{index}"));
        let mut peer = cargo_fixture(&destination, report.as_bytes());
        let failure =
            receive_execution(&mut peer, &cargo_request(), "worker", &destination).unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(no_ack(&peer));
        assert!(!destination.join("delivery.json").exists());
        assert!(
            !peer
                .sent
                .iter()
                .any(|frame| frame["kind"] == "artifact-read")
        );
    }
}

#[test]
fn cargo_runtime_delivery_recovery_preserves_opaque_output_and_native_status() {
    for command in ["test", "run", "bench"] {
        for private_incremental in [false, true] {
            let request = cargo_runtime_request(command, private_incremental);
            let stdout = cargo_runtime_stdout(command);
            let failure_exit = if command == "run" { 23 } else { 101 };
            for exit_code in [0, failure_exit] {
                let owner = tempfile::tempdir().unwrap();
                let destination = owner.path().join("runtime");
                let mut peer = cargo_fixture(&destination, &stdout);
                if exit_code != 0 {
                    peer.replies[1]["exit_code"] = json!(exit_code);
                    peer.replies[1]["artifact_manifest"] = Value::Null;
                    peer.replies[1]["artifact_ack_required"] = json!(false);
                    peer.replies.truncate(4);
                    peer.replies.push_back(json!({
                        "kind":"output-acknowledged", "request_id":7, "already_released":false,
                    }));
                }
                let delivery =
                    receive_execution(&mut peer, &request, "worker", &destination).unwrap();
                assert!(peer.replies.is_empty());
                assert!(delivery.acknowledgments_confirmed);
                assert_eq!(delivery.receipt["exit_code"], exit_code);
                assert_eq!(
                    fs::read(destination.join("diagnostics/stdout")).unwrap(),
                    stdout
                );
                assert_eq!(
                    delivery.receipt["artifact_manifest"].is_null(),
                    exit_code != 0
                );
                let recovered = recover_existing_delivery(
                    &request,
                    "worker",
                    &destination,
                    DeliveryTrust::Loopback,
                )
                .unwrap()
                .unwrap();
                assert_eq!(recovered.receipt, delivery.receipt);
                assert_eq!(recovered.receipt["publication_authorized"], false);
                assert_eq!(recovered.receipt["reexecute"], false);
                assert_eq!(peer.sent[1], request);
                assert_eq!(
                    peer.sent
                        .iter()
                        .filter(|frame| frame["kind"] == "canonical-exec")
                        .count(),
                    1
                );
                assert!(!peer.sent.iter().any(|frame| exit_code != 0
                    && matches!(
                        frame["kind"].as_str(),
                        Some("artifact-read" | "artifact-ack")
                    )));
                let mut different_execution = request.clone();
                different_execution["args"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("different runtime argument"));
                assert!(
                    recover_existing_delivery(
                        &different_execution,
                        "worker",
                        &destination,
                        DeliveryTrust::Loopback
                    )
                    .is_err()
                );
                assert_eq!(
                    fs::read(destination.join("diagnostics/stdout")).unwrap(),
                    stdout
                );
            }

            let owner = tempfile::tempdir().unwrap();
            let destination = owner.path().join("contradictory-failure");
            let mut peer = cargo_fixture(&destination, &stdout);
            peer.replies[1]["exit_code"] = json!(failure_exit);
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(failure.detail.contains("failed-execution artifacts"));
            assert!(
                no_ack(&peer),
                "a native runtime failure cannot offer successful artifacts"
            );
        }
    }
}

#[test]
fn nextest_delivery_and_recovery_preserve_native_status_raw_output_and_tree_custody() {
    let request = nextest_request();
    let stdout = b"{\"reason\":\"build-finished\",\"success\":false}\n\xff\0opaque runner output";
    for exit_code in [0, 100] {
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("nextest");
        let mut peer = cargo_fixture(&destination, stdout);
        peer.replies[0]["nextest_admission_versions"] =
            json!([cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION]);
        if exit_code != 0 {
            peer.replies[1]["exit_code"] = json!(exit_code);
            peer.replies[1]["artifact_manifest"] = Value::Null;
            peer.replies[1]["artifact_ack_required"] = json!(false);
            peer.replies.truncate(4);
            peer.replies.push_back(
                json!({"kind":"output-acknowledged","request_id":7,"already_released":false}),
            );
        }
        let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed && peer.replies.is_empty());
        assert_eq!(delivery.receipt["exit_code"], exit_code);
        assert_eq!(
            delivery.receipt["artifact_manifest"].is_null(),
            exit_code != 0
        );
        assert_eq!(
            fs::read(destination.join("diagnostics/stdout")).unwrap(),
            stdout
        );
        let recovered =
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .unwrap()
                .unwrap();
        assert_eq!(recovered.receipt, delivery.receipt);
        assert_eq!(recovered.receipt["publication_authorized"], false);
        assert_eq!(recovered.receipt["reexecute"], false);
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
        if exit_code == 0 {
            // Opaque stdout never grants permission to ignore a changed file.
            fs::write(
                destination.join("artifacts/deps/f0001"),
                b"changed artifact",
            )
            .unwrap();
            assert!(
                recover_existing_delivery(
                    &request,
                    "worker",
                    &destination,
                    DeliveryTrust::Loopback
                )
                .is_err()
            );
        } else {
            assert!(!peer.sent.iter().any(|frame| matches!(
                frame["kind"].as_str(),
                Some("artifact-read" | "artifact-ack")
            )));
        }
    }
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("contradictory-nextest-failure");
    let mut peer = cargo_fixture(&destination, stdout);
    peer.replies[0]["nextest_admission_versions"] =
        json!([cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION]);
    peer.replies[1]["exit_code"] = json!(100);
    let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
    assert!(failure.detail.contains("failed-execution artifacts"));
    assert!(no_ack(&peer));
}

#[test]
fn historical_nextest_resume_keeps_omitted_threads_without_new_execution_capability() {
    use cargo_artifacts::nextest::NextestTree;
    let mut request = nextest_request();
    let original = NextestTree::new("Cargo.toml".into(), Default::default(), 1).unwrap();
    request["args"] = json!(original.arguments().unwrap());
    request["artifacts"]["cargo"] = json!(original);
    validate_request(&request).unwrap();
    assert!(cargo_artifacts::nextest::fresh_execution_slots(&request).is_err());

    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("historical-nextest");
    let stdout = b"retained nextest transcript";
    let mut peer = cargo_fixture(&destination, stdout);
    peer.replies[0]["canonical"] = json!(false);
    peer.replies[0]["slots"] = json!(1);
    peer.replies[0]
        .as_object_mut()
        .unwrap()
        .remove("command_contexts");
    peer.replies[0]
        .as_object_mut()
        .unwrap()
        .remove("nextest_admission_versions");
    peer.replies[0]["request_high_water"] = json!(7);
    peer.replies[0]["result_retentions"] = json!([RESULT_RETENTION]);
    peer.replies[1]["resumed"] = json!(true);
    peer.replies[1]["result_retention"] = json!(RESULT_RETENTION);
    peer.replies[1]["retained_result_sha256"] = json!(hash(b"original nextest result"));
    let delivered = receive_operation(
        &mut peer,
        &request,
        "worker",
        &destination,
        DeliveryMode::Resume,
    )
    .unwrap();
    assert!(peer.replies.is_empty());
    assert!(delivered.acknowledgments_confirmed);
    assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
    assert!(
        peer.sent
            .iter()
            .all(|frame| frame["kind"] != "canonical-exec")
    );
    assert_eq!(delivered.receipt["reexecute"], false);
    assert_eq!(delivered.receipt["publication_authorized"], false);
    assert_eq!(
        fs::read(destination.join("diagnostics/stdout")).unwrap(),
        stdout
    );
    let recovered =
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap()
            .unwrap();
    assert_eq!(recovered.receipt, delivered.receipt);
}

#[test]
fn private_cargo_runtime_requires_command_context_capability_before_dispatch() {
    for command in ["test", "run", "bench"] {
        for advertised in [
            Value::Null,
            json!([]),
            json!(["env-cwd-v0"]),
            json!(COMMAND_CONTEXT_VERSION),
        ] {
            let request = cargo_runtime_request(command, true);
            let owner = tempfile::tempdir().unwrap();
            let destination = owner.path().join("unsupported-context");
            let mut peer = cargo_fixture(&destination, &cargo_runtime_stdout(command));
            peer.replies[0]["command_contexts"] = advertised;
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(failure.detail.contains("command context capability"));
            assert!(!failure.execution_may_have_run);
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }
    }
}

#[test]
fn run_and_bench_resume_retrieves_original_outputs_without_executing_again() {
    for command in ["run", "bench"] {
        for private_incremental in [false, true] {
            let request = cargo_runtime_request(command, private_incremental);
            let stdout = cargo_runtime_stdout(command);
            let owner = tempfile::tempdir().unwrap();
            let destination = owner.path().join("resumed-runtime");
            let mut peer = cargo_fixture(&destination, &stdout);
            // A retained result does not need present-day execution support.
            // Losing canonical/context capability must not trigger reexecution.
            peer.replies[0]["canonical"] = json!(false);
            peer.replies[0]
                .as_object_mut()
                .unwrap()
                .remove("command_contexts");
            peer.replies[0]["request_high_water"] = json!(7);
            peer.replies[0]["result_retentions"] = json!([RESULT_RETENTION]);
            peer.replies[1]["resumed"] = json!(true);
            peer.replies[1]["result_retention"] = json!(RESULT_RETENTION);
            peer.replies[1]["retained_result_sha256"] = json!(hash(b"retained runtime execution"));
            let delivered = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap();
            assert!(peer.replies.is_empty());
            assert!(delivered.acknowledgments_confirmed);
            assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
            assert!(
                peer.sent
                    .iter()
                    .all(|frame| frame["kind"] != "canonical-exec")
            );
            assert_eq!(delivered.receipt["publication_authorized"], false);
            assert_eq!(delivered.receipt["reexecute"], false);
            assert_eq!(
                fs::read(destination.join("diagnostics/stdout")).unwrap(),
                stdout
            );
            let recovered = recover_existing_delivery(
                &request,
                "worker",
                &destination,
                DeliveryTrust::Loopback,
            )
            .unwrap()
            .unwrap();
            assert_eq!(recovered.receipt, delivered.receipt);
        }
    }
}

#[test]
fn run_and_bench_refuse_compilation_only_contracts_before_dispatch() {
    for command in ["run", "bench"] {
        for private_incremental in [false, true] {
            let mut request = cargo_runtime_request(command, private_incremental);
            request["artifacts"]["cargo"] = json!(if private_incremental {
                cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION
            } else {
                cargo_artifacts::CARGO_ARTIFACTS_VERSION
            });
            let owner = tempfile::tempdir().unwrap();
            let destination = owner.path().join("never-dispatched");
            let mut peer = cargo_fixture(&destination, &cargo_runtime_stdout(command));
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run);
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }
    }
}

#[test]
fn tree_delivery_verifies_every_file_before_ack_and_preserves_exact_request() {
    for lose_ack in [false, true] {
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("delivery");
        let request = tree_request();
        let original = serde_json::to_vec(&request).unwrap();
        let (mut peer, expected) = tree_fixture(&destination, 130);
        if lose_ack {
            peer.fail_send = Some("artifact-ack");
        }
        let delivered = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
        assert_eq!(delivered.acknowledgments_confirmed, !lose_ack);
        assert_eq!(
            delivered.receipt["artifact_manifest"]["files"]
                .as_array()
                .unwrap()
                .len(),
            130
        );
        assert_eq!(delivered.receipt["request_sha256"], hash(&original));
        assert_eq!(serde_json::to_vec(&request).unwrap(), original);
        assert_eq!(peer.sent[1], request);
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "artifact-read")
                .count(),
            130
        );
        for (name, bytes) in &expected {
            assert_eq!(
                fs::read(destination.join("artifacts").join(name)).unwrap(),
                *bytes
            );
        }
        let recovered =
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .unwrap()
                .unwrap();
        assert_eq!(recovered.receipt, delivered.receipt);
        assert_eq!(recovered.receipt["publication_authorized"], false);
        assert_eq!(recovered.receipt["reexecute"], false);
        // A non-required intermediate is just as binding as the final executable.
        fs::write(destination.join("artifacts/deps/f0129"), b"bad-content").unwrap();
        assert!(
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .is_err()
        );
    }
}

#[test]
fn tree_manifests_refuse_unsafe_incomplete_or_noncanonical_sets_before_ranges() {
    for case in 0..11 {
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("refused");
        let (mut peer, _) = tree_fixture(&destination, 3);
        let manifest = &mut peer.replies[1]["artifact_manifest"];
        match case {
            0 => {
                manifest["files"].as_array_mut().unwrap().remove(0);
            }
            1 => manifest["files"][1]["name"] = json!("../escape"),
            2 => manifest["files"][1]["name"] = json!("A"),
            3 => manifest["files"][1]["name"] = json!("a"),
            4 => manifest["files"][1]["name"] = json!("a/child"),
            5 => manifest["files"].as_array_mut().unwrap().reverse(),
            6 => manifest["unit"] = json!("different-unit"),
            7 => manifest["files"][1]["sha256"] = json!("AB".repeat(32)),
            8 => manifest["files"][1]["bytes"] = json!(MAX_DELIVERY_BYTES),
            9 => manifest["files"][1]["name"] = json!("d/".repeat(33) + "x"),
            _ => manifest["files"][1]["name"] = json!("x".repeat(1025)),
        }
        // Even a freshly recomputed digest cannot bless unsafe path/set semantics.
        refresh_manifest(manifest);
        let failure =
            receive_execution(&mut peer, &tree_request(), "worker", &destination).unwrap_err();
        assert!(failure.execution_may_have_run, "case {case}");
        assert_eq!(peer.sent.len(), 2, "no range reads on case {case}");
        assert!(no_ack(&peer));
        assert!(!destination.join("delivery.json").exists());
    }
}

#[test]
fn exact_declarations_do_not_accept_tree_results_and_invalid_versions_never_dispatch() {
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("exact");
    let (mut peer, _) = tree_fixture(&destination, 3);
    assert!(receive_execution(&mut peer, &request(), "worker", &destination).is_err());
    assert_eq!(peer.sent.len(), 2);
    assert!(no_ack(&peer));
    for version in [
        Value::Null,
        json!(true),
        json!("tree-files-v2"),
        json!({"version":TREE_FILES_VERSION}),
    ] {
        let mut request = request();
        request["artifacts"]["tree"] = version;
        let destination = owner.path().join("never-created");
        let mut peer = fixture(&destination);
        let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
        assert!(!failure.execution_may_have_run);
        assert!(peer.sent.is_empty());
        assert_eq!(peer.replies.len(), 7);
        assert!(!destination.exists());
    }
}

#[test]
fn tree_resume_retrieves_the_full_recorded_set_without_any_execution_dispatch() {
    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("resumed");
    let (mut peer, expected) = tree_fixture(&destination, 3);
    peer.replies[0]["request_high_water"] = json!(7);
    peer.replies[0]["result_retentions"] = json!([RESULT_RETENTION]);
    peer.replies[1]["resumed"] = json!(true);
    peer.replies[1]["result_retention"] = json!(RESULT_RETENTION);
    peer.replies[1]["retained_result_sha256"] = json!(hash(b"retained full tree"));
    let request = tree_request();
    let delivery = receive_operation(
        &mut peer,
        &request,
        "worker",
        &destination,
        DeliveryMode::Resume,
    )
    .unwrap();
    assert!(delivery.acknowledgments_confirmed);
    assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
    assert!(
        peer.sent
            .iter()
            .all(|frame| frame["kind"] != "canonical-exec")
    );
    for (name, bytes) in expected {
        assert_eq!(
            fs::read(destination.join("artifacts").join(name)).unwrap(),
            bytes
        );
    }
    let mut changed = request.clone();
    changed["artifacts"].as_object_mut().unwrap().remove("tree");
    assert!(
        recover_existing_delivery(&changed, "worker", &destination, DeliveryTrust::Loopback)
            .is_err()
    );
}

#[test]
fn full_tree_archive_restores_after_store_reopen_without_the_original_delivery() {
    use crate::janitor::store::mount_and_reconcile;
    use rabs_cas::metadata_store::{RabsMetadataStore, digest_key};

    let owner = tempfile::tempdir().unwrap();
    let destination = owner.path().join("delivery");
    let (mut peer, expected) = tree_fixture(&destination, 130);
    let request = tree_request();
    let delivered = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
    let cas_root = owner.path().join("cas");
    let cas = mount_and_reconcile(&cas_root).unwrap();
    let archive = archive_delivery(
        &cas,
        &request,
        "worker",
        &destination,
        DeliveryTrust::Loopback,
    )
    .unwrap();
    assert_eq!(archive.file_count, 132);
    assert_eq!(
        archive_delivery(
            &cas,
            &request,
            "worker",
            &destination,
            DeliveryTrust::Loopback
        )
        .unwrap(),
        archive
    );
    {
        let mut store = cas.store().lock().unwrap();
        assert!(store.list_publications().unwrap().is_empty());
        assert_eq!(store.authority_count().unwrap(), 0);
        let gc = store.gc_snapshot(1).unwrap();
        for object in &gc.located_objects {
            assert!(gc.reachable_from_pins.contains(object));
        }
    }
    drop(cas);
    fs::rename(&destination, owner.path().join("retired-delivery")).unwrap();
    let cas = mount_and_reconcile(&cas_root).unwrap();
    let restored = owner.path().join("restored");
    let result = restore_delivery(
        &cas,
        &digest_key(&archive.root),
        &request,
        "worker",
        &restored,
        DeliveryTrust::Loopback,
    )
    .unwrap();
    assert_eq!(result.receipt, delivered.receipt);
    assert!(!result.acknowledgments_confirmed);
    for (name, bytes) in &expected {
        assert_eq!(
            fs::read(restored.join("artifacts").join(name)).unwrap(),
            *bytes
        );
    }
    assert_eq!(
        restore_delivery(
            &cas,
            &digest_key(&archive.root),
            &request,
            "worker",
            &restored,
            DeliveryTrust::Loopback
        )
        .unwrap()
        .receipt,
        delivered.receipt
    );
    fs::write(restored.join("artifacts/deps/f0129"), b"bad-content").unwrap();
    assert!(
        restore_delivery(
            &cas,
            &digest_key(&archive.root),
            &request,
            "worker",
            &restored,
            DeliveryTrust::Loopback
        )
        .is_err()
    );
    assert_eq!(
        fs::read(restored.join("artifacts/deps/f0129")).unwrap(),
        b"bad-content"
    );
}

#[test]
fn output_parent_creation_is_exclusive_and_cannot_merge_an_existing_alias() {
    let owner = tempfile::tempdir().unwrap();
    fs::create_dir(owner.path().join("nested")).unwrap();
    fs::write(owner.path().join("nested/evidence"), b"untouched").unwrap();
    assert!(create_artifact_directories(owner.path(), ["nested/a"]).is_err());
    assert_eq!(
        fs::read(owner.path().join("nested/evidence")).unwrap(),
        b"untouched"
    );
    let new = owner.path().join("new");
    fs::create_dir(&new).unwrap();
    create_artifact_directories(&new, ["x/a", "x/y/b", "x/y/c"]).unwrap();
    assert!(new.join("x/y").is_dir());
}
