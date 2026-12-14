//! End-to-end R012 rehearsal against a live `rabsd` daemon with real `rustc`
//! compilation work, all 14 persisted feature modes, matched-cohort canary
//! gating, forced regression + divergence, targeted class quarantine,
//! one-command rollback across daemon restart, idempotent retries, partial
//! rollout & peer loss, and fail-closed malformed configuration handling.
#![cfg(unix)]

use rabs_cas::rollout_config::FleetRolloutStore;
use rabs_protocol::descriptor::ActionClass;
use rabs_protocol::rolling_upgrade::{
    ALL_FEATURE_MODES, CanaryCohortSpec, CanaryEvaluationRefusal, CanaryIncidentTrigger,
    CanarySampleOutcome, FeatureModeScope, MatchedCanaryOutcome, MatchedCanarySample,
    PeerRolloutAck, PeerRolloutStatus, RabsFeatureMode, RolloutApplyResult, RolloutConfigError,
    RolloutDrainReceipt,
};
use rabs_protocol::serving::TrustEvidenceTier;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const HELLO: &str = r#"{"kind":"hello","transport":{"minimum_compatible":1,"current":1},"application":{"minimum_compatible":1,"current":1}}"#;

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

fn send_frame(socket: &Path, request: &Value) -> Value {
    let stream = UnixStream::connect(socket).expect("connect rabsd socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;

    writer.write_all(HELLO.as_bytes()).unwrap();
    writer.write_all(b"\n").unwrap();
    let mut hello_reply = String::new();
    let n = reader.read_line(&mut hello_reply).unwrap();
    assert!(n > 0, "expected hello-ok reply");
    let hello_json: Value = serde_json::from_str(&hello_reply).expect("hello json");
    assert_eq!(hello_json["kind"], "hello-ok");

    writer.write_all(request.to_string().as_bytes()).unwrap();
    writer.write_all(b"\n").unwrap();
    let mut reply_line = String::new();
    let rn = reader.read_line(&mut reply_line).unwrap();
    assert!(rn > 0, "expected reply for {request}");
    serde_json::from_str(&reply_line).unwrap_or_else(|e| {
        panic!("invalid JSON reply `{reply_line}`: {e}");
    })
}

fn find_rustc() -> PathBuf {
    let out = Command::new("which")
        .arg("rustc")
        .output()
        .expect("locate rustc");
    assert!(out.status.success(), "rustc must be on PATH");
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

/// Compile a real Rust dependency crate with `rustc` and return `(latency_ms, rlib_path, argv)`.
fn run_real_rustc_compile(
    rustc: &Path,
    work_dir: &Path,
    crate_name: &str,
    src_body: &str,
) -> (u64, PathBuf, Vec<String>) {
    std::fs::create_dir_all(work_dir).unwrap();
    let src = work_dir.join(format!("{crate_name}.rs"));
    let out_dir = work_dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(&src, src_body).unwrap();

    let args = vec![
        "--crate-name".to_owned(),
        crate_name.to_owned(),
        "--crate-type".to_owned(),
        "rlib".to_owned(),
        "--edition=2024".to_owned(),
        src.display().to_string(),
        "--out-dir".to_owned(),
        out_dir.display().to_string(),
    ];
    let started = Instant::now();
    let output = Command::new(rustc)
        .args(&args)
        .current_dir(work_dir)
        .env_remove("RUSTC_WRAPPER")
        .output()
        .expect("run real rustc");
    let elapsed_ms = u64::try_from(started.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    assert!(
        output.status.success(),
        "real rustc compile failed for {crate_name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rlib = out_dir.join(format!("lib{crate_name}.rlib"));
    assert!(
        rlib.exists(),
        "expected compiled artifact {}",
        rlib.display()
    );

    let mut full_argv = vec![rustc.display().to_string()];
    full_argv.extend(args);
    (elapsed_ms, rlib, full_argv)
}

#[test]
fn r012_live_daemon_all_14_modes_canary_regression_divergence_rollback_across_restart() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let state_dir = dir.path().join("state");
    let rustc = find_rustc();

    // 1. Real compiler work for isolated cohort A and unaffected cohort B.
    let (base_a_ms, rlib_a, argv_a) = run_real_rustc_compile(
        &rustc,
        &dir.path().join("work-cohort-a"),
        "dep_alpha",
        "pub fn add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n",
    );
    let (base_b_ms, rlib_b, argv_b) = run_real_rustc_compile(
        &rustc,
        &dir.path().join("work-cohort-b"),
        "dep_beta",
        "pub fn mul(a: u64, b: u64) -> u64 { a.wrapping_mul(b) }\n",
    );
    assert!(std::fs::metadata(&rlib_a).unwrap().len() > 0);
    assert!(std::fs::metadata(&rlib_b).unwrap().len() > 0);

    // 2. Boot live `rabsd` #1 with NO persisted rollout config: defaults stay unchanged!
    let mut daemon1 = spawn_daemon(dir.path());
    let unconfigured = send_frame(&socket, &json!({"kind": "rollout-status"}));
    assert_eq!(unconfigured["kind"], "rollout-status");
    assert_eq!(unconfigured["configured"], false);

    let store = FleetRolloutStore::new(&state_dir);

    // 3. Configure canary cohort (worker 7) + selected workspace crate idempotently.
    let (_, cfg_res) = store
        .configure_canary(
            1,
            vec![7],
            2,
            1_050,
            vec!["selected_ws_crate".to_owned()],
            Some("op-r012-init"),
            None,
        )
        .unwrap();
    assert_eq!(cfg_res, RolloutApplyResult::Applied { revision: 2 });
    let (_, cfg_dup) = store
        .configure_canary(
            1,
            vec![7],
            2,
            1_050,
            vec!["selected_ws_crate".to_owned()],
            Some("op-r012-init"),
            None,
        )
        .unwrap();
    assert_eq!(
        cfg_dup,
        RolloutApplyResult::IdempotentReplay { revision: 2 }
    );

    // 4. Prove ALL 14 persisted feature modes govern live `rabsd` daemon decisions!
    for mode in ALL_FEATURE_MODES {
        let _ = store.set_mode(None, mode, None, None).unwrap();
        let probe = send_frame(
            &socket,
            &json!({
                "kind": "rollout-decision-probe",
                "repo": "cohort-a",
                "action_class": "rustc-dependency-compile",
                "worker_id": 7,
                "trust_tier": "reproducible-cross-worker",
                "crate_name": "dep_alpha",
                "remote_worker_available": false,
            }),
        );
        assert_eq!(probe["configured"], true);
        assert_eq!(probe["malformed"], false);
        assert_eq!(probe["effective_mode"], mode.as_str(), "probe={probe}");

        match mode {
            RabsFeatureMode::Off => {
                assert_eq!(probe["decision_action"], "pass-through-stock");
                assert_eq!(probe["serve_cache"], false);
                // Live rustc-request carrying real rustc argv obeys `off` -> pass-through!
                let live_req = send_frame(
                    &socket,
                    &json!({
                        "kind": "rustc-request",
                        "argv": argv_a,
                        "cwd": dir.path().join("work-cohort-a").display().to_string(),
                        "env": [["RABS_ROLLOUT_REPO", "cohort-a"]],
                        "repo": "cohort-a",
                        "worker_id": 7,
                    }),
                );
                assert_eq!(live_req["decision"], "pass-through");
                assert_eq!(live_req["rollout_mode"], "off");
                assert_eq!(live_req["compiler_skip_authorized"], false);
            }
            RabsFeatureMode::RecordOnly => {
                assert_eq!(probe["decision_action"], "record-only");
                assert_eq!(probe["record_corpus"], true);
                assert_eq!(probe["serve_cache"], false);
            }
            RabsFeatureMode::ShadowKey => {
                assert_eq!(probe["decision_action"], "shadow-only");
                assert_eq!(probe["compute_shadow_key"], true);
                assert_eq!(probe["execute_shadow"], false);
            }
            RabsFeatureMode::ShadowExecute => {
                assert_eq!(probe["decision_action"], "shadow-only");
                assert_eq!(probe["execute_shadow"], true);
            }
            RabsFeatureMode::ServeDependencies => {
                assert_eq!(probe["decision_action"], "serve-or-execute");
                assert_eq!(probe["serve_cache"], true);
                assert_eq!(probe["route_canary_lane"], true);
            }
            RabsFeatureMode::ServeSelectedWorkspace => {
                let sel = send_frame(
                    &socket,
                    &json!({
                        "kind": "rollout-decision-probe",
                        "repo": "cohort-a",
                        "action_class": "rustc-workspace-compile",
                        "worker_id": 7,
                        "trust_tier": "reproducible-cross-worker",
                        "crate_name": "selected_ws_crate",
                        "remote_worker_available": true,
                    }),
                );
                let unsel = send_frame(
                    &socket,
                    &json!({
                        "kind": "rollout-decision-probe",
                        "repo": "cohort-a",
                        "action_class": "rustc-workspace-compile",
                        "worker_id": 7,
                        "trust_tier": "reproducible-cross-worker",
                        "crate_name": "unselected_ws_crate",
                        "remote_worker_available": true,
                    }),
                );
                assert_eq!(sel["decision_action"], "serve-or-execute");
                assert_eq!(unsel["decision_action"], "shadow-only");
            }
            RabsFeatureMode::ServeAllEligible => {
                assert_eq!(probe["decision_action"], "serve-or-execute");
                assert_eq!(probe["serve_cache"], true);
            }
            RabsFeatureMode::RemoteControlShadow => {
                assert_eq!(probe["remote_control_shadow"], true);
                assert_eq!(probe["serve_cache"], false);
            }
            RabsFeatureMode::NativeAtpControl => {
                assert_eq!(probe["native_atp_control_enabled"], true);
                assert_eq!(probe["native_atp_data_enabled"], false);
            }
            RabsFeatureMode::NativeAtpData => {
                assert_eq!(probe["native_atp_control_enabled"], true);
                assert_eq!(probe["native_atp_data_enabled"], true);
            }
            RabsFeatureMode::SpeculationEnabled => {
                assert_eq!(probe["speculation_allowed"], true);
            }
            RabsFeatureMode::TestsEnabled => {
                let test_probe = send_frame(
                    &socket,
                    &json!({
                        "kind": "rollout-decision-probe",
                        "repo": "cohort-a",
                        "action_class": "nextest-test-case",
                        "worker_id": 7,
                        "trust_tier": "reproducible-cross-worker",
                        "remote_worker_available": true,
                    }),
                );
                assert_eq!(test_probe["tests_cache_allowed"], true);
                assert_eq!(test_probe["serve_cache"], true);
            }
            RabsFeatureMode::IncrementalSnapshotsEnabled => {
                assert_eq!(probe["incremental_snapshots_allowed"], true);
            }
            RabsFeatureMode::RequireRemote => {
                assert_eq!(probe["require_remote_execution"], true);
                assert_eq!(probe["decision_action"], "refuse-remote-required");
                // Live rustc-request with no remote worker fails closed instead of silent local fallback.
                let refused = send_frame(
                    &socket,
                    &json!({
                        "kind": "rustc-request",
                        "argv": argv_a,
                        "cwd": dir.path().join("work-cohort-a").display().to_string(),
                        "env": [["RABS_ROLLOUT_REPO", "cohort-a"]],
                        "repo": "cohort-a",
                        "worker_id": 7,
                    }),
                );
                assert_eq!(refused["remote_required_refused"], true);
                assert_eq!(refused["compiler_skip_authorized"], false);
            }
        }
    }

    // 5. Establish isolated cohorts: default=off, unaffected cohort-b=serve-dependencies (worker 8),
    //    isolated cohort-a initially shadow-execute (worker 7).
    let _ = store
        .set_mode(None, RabsFeatureMode::Off, None, None)
        .unwrap();
    let _ = store
        .set_mode(
            Some(FeatureModeScope::Repo("cohort-b".to_owned())),
            RabsFeatureMode::ServeDependencies,
            Some("op-set-cohort-b"),
            None,
        )
        .unwrap();
    let _ = store
        .set_mode(
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            RabsFeatureMode::ShadowExecute,
            Some("op-set-cohort-a-shadow"),
            None,
        )
        .unwrap();

    // Speculation admission frame while mode != speculation-enabled is refused by the rollout gate!
    let spec_refused = send_frame(
        &socket,
        &json!({
            "kind": "speculation-edit",
            "repo": "cohort-a",
            "worker_id": 7,
        }),
    );
    assert_eq!(spec_refused["kind"], "refusal");
    assert_eq!(
        spec_refused["reason"],
        "speculation-disabled-by-rollout-mode"
    );

    let cohort_a = CanaryCohortSpec {
        workload: "cohort-a".to_owned(),
        build_id: "rabs-2.1.43+rehearsal".to_owned(),
        worker_id: 7,
        trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
        action_class: ActionClass::RustcDependencyCompile,
        window_start_unix_secs: 10_000,
        window_end_unix_secs: 20_000,
    };
    let clean_sample =
        |ts: u64, base: Option<u64>, can: Option<u64>, outcome: CanarySampleOutcome| {
            MatchedCanarySample {
                cohort: cohort_a.clone(),
                sample_timestamp_unix_secs: ts,
                baseline_rch_latency_ms: base,
                canary_rabs_latency_ms: can,
                outcome,
                coverage_complete: true,
                cleanup_incident: false,
                corruption_incident: false,
                identity_incident: false,
                divergence_incident: false,
            }
        };

    // 6. Negative promotion gates: missing/zero baseline, incomplete coverage, mismatched cohort,
    //    unknown result, and live fleet promotion without opt-in MUST ALL refuse!
    let (_, zero_out) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(
                    15_000,
                    Some(0),
                    Some(base_a_ms),
                    CanarySampleOutcome::Matched,
                ),
                clean_sample(
                    15_010,
                    Some(base_a_ms),
                    Some(base_a_ms),
                    CanarySampleOutcome::Matched,
                ),
            ],
            RabsFeatureMode::ServeDependencies,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(matches!(
        zero_out,
        MatchedCanaryOutcome::Refused {
            reason: CanaryEvaluationRefusal::MissingOrZeroBaseline,
            ..
        }
    ));

    let (_, unknown_out) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(
                    15_000,
                    Some(base_a_ms),
                    Some(base_a_ms),
                    CanarySampleOutcome::Unknown,
                ),
                clean_sample(
                    15_010,
                    Some(base_a_ms),
                    Some(base_a_ms),
                    CanarySampleOutcome::Matched,
                ),
            ],
            RabsFeatureMode::ServeDependencies,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(matches!(
        unknown_out,
        MatchedCanaryOutcome::Refused {
            reason: CanaryEvaluationRefusal::UnknownResult,
            ..
        }
    ));

    let (_, live_fleet_blocked) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(
                    15_000,
                    Some(base_a_ms.max(100)),
                    Some(base_a_ms.max(100)),
                    CanarySampleOutcome::Matched,
                ),
                clean_sample(
                    15_010,
                    Some(base_a_ms.max(100)),
                    Some(base_a_ms.max(100)),
                    CanarySampleOutcome::Matched,
                ),
            ],
            RabsFeatureMode::ServeDependencies,
            None,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(matches!(
        live_fleet_blocked,
        MatchedCanaryOutcome::Refused {
            reason: CanaryEvaluationRefusal::LiveFleetPromotionBlocked,
            ..
        }
    ));

    // 7. Promote isolated cohort A on clean real-compiler matched samples.
    let base_ref = base_a_ms.max(100);
    let (_, promoted) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(
                    15_000,
                    Some(base_ref),
                    Some(base_ref),
                    CanarySampleOutcome::Matched,
                ),
                clean_sample(
                    15_010,
                    Some(base_ref),
                    Some(base_ref),
                    CanarySampleOutcome::Matched,
                ),
            ],
            RabsFeatureMode::ServeDependencies,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            None,
            Some("op-promote-isolated-a"),
            None,
        )
        .unwrap();
    assert!(matches!(
        promoted,
        MatchedCanaryOutcome::Promoted {
            promoted_to: RabsFeatureMode::ServeDependencies,
            ..
        }
    ));
    let promoted_probe = send_frame(
        &socket,
        &json!({
            "kind": "rollout-decision-probe",
            "repo": "cohort-a",
            "action_class": "rustc-dependency-compile",
            "worker_id": 7,
            "trust_tier": "reproducible-cross-worker",
            "remote_worker_available": true,
        }),
    );
    assert_eq!(promoted_probe["effective_mode"], "serve-dependencies");
    assert_eq!(promoted_probe["decision_action"], "serve-or-execute");
    assert_eq!(promoted_probe["serve_cache"], true);

    // 8. Force a performance regression (+40% > +5% ceiling) -> refused drain fails closed first,
    //    then clean drain triggers targeted quarantine + rollback!
    let dirty_drain = RolloutDrainReceipt {
        in_flight_drained: 1,
        in_flight_remaining: 2,
        drain_confirmed: false,
        ownership_preserved: true,
        duplicate_work_detected: false,
    };
    let (_, refused_drain) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(15_100, Some(100), Some(140), CanarySampleOutcome::Matched),
                clean_sample(15_110, Some(100), Some(140), CanarySampleOutcome::Matched),
            ],
            RabsFeatureMode::ServeAllEligible,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            Some(dirty_drain),
            None,
            None,
        )
        .unwrap();
    assert!(matches!(
        refused_drain,
        MatchedCanaryOutcome::Refused {
            reason: CanaryEvaluationRefusal::InFlightDrainIncomplete {
                in_flight_remaining: 2
            },
            ..
        }
    ));

    let clean_drain = RolloutDrainReceipt {
        in_flight_drained: 3,
        in_flight_remaining: 0,
        drain_confirmed: true,
        ownership_preserved: true,
        duplicate_work_detected: false,
    };
    let (_, reg_rb) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[
                clean_sample(15_100, Some(100), Some(140), CanarySampleOutcome::Matched),
                clean_sample(15_110, Some(100), Some(140), CanarySampleOutcome::Matched),
            ],
            RabsFeatureMode::ServeAllEligible,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            Some(clean_drain),
            Some("op-regression-rb"),
            None,
        )
        .unwrap();
    assert!(matches!(
        reg_rb,
        MatchedCanaryOutcome::QuarantinedAndRolledBack {
            trigger: CanaryIncidentTrigger::PerformanceRegression,
            ..
        }
    ));

    // 9. Force a divergence incident too + record partial rollout with a lost peer!
    let mut div_sample = clean_sample(
        15_200,
        Some(base_b_ms.max(100)),
        Some(base_b_ms.max(100)),
        CanarySampleOutcome::Diverged,
    );
    div_sample.divergence_incident = true;
    let (_, div_rb) = store
        .evaluate_matched_canary(
            &cohort_a,
            &[div_sample],
            RabsFeatureMode::ServeAllEligible,
            Some(FeatureModeScope::Repo("cohort-a".to_owned())),
            false,
            Some(clean_drain),
            Some("op-divergence-rb"),
            None,
        )
        .unwrap();
    let final_rev = match div_rb {
        MatchedCanaryOutcome::QuarantinedAndRolledBack {
            trigger: CanaryIncidentTrigger::DivergenceIncident,
            revision,
            ..
        } => revision,
        other => panic!("expected divergence quarantine+rollback, got {other:?}"),
    };

    // Idempotent retry of one-command rollback does not double-mutate.
    let (_, rb_once) = store
        .one_command_rollback(
            "operator-confirm-rollback",
            &clean_drain,
            Some("op-rb-final"),
        )
        .unwrap();
    let rb_rev = match rb_once {
        RolloutApplyResult::Applied { revision } => revision,
        other => panic!("expected applied rollback, got {other:?}"),
    };
    assert!(rb_rev > final_rev);
    let (_, rb_retry) = store
        .one_command_rollback(
            "operator-confirm-rollback",
            &clean_drain,
            Some("op-rb-final"),
        )
        .unwrap();
    assert_eq!(
        rb_retry,
        RolloutApplyResult::IdempotentReplay { revision: rb_rev }
    );

    // Record partial rollout: worker-8 applied, worker-9 lost!
    let _ = store
        .record_peer_ack(PeerRolloutAck {
            peer_id: "worker-8".to_owned(),
            applied_revision: rb_rev,
            status: PeerRolloutStatus::Applied,
            detail: None,
        })
        .unwrap();
    let _ = store
        .record_peer_ack(PeerRolloutAck {
            peer_id: "worker-9".to_owned(),
            applied_revision: 1,
            status: PeerRolloutStatus::Lost,
            detail: Some("peer unreachable during rollout".to_owned()),
        })
        .unwrap();

    // 10. RESTART `rabsd` (#1 -> #2) and verify rollback, quarantine, unaffected cohort B,
    //     and partial-rollout peer-loss state ALL persist identically across restart!
    daemon1.stop();
    let mut daemon2 = spawn_daemon(dir.path());

    let post_restart_status = send_frame(&socket, &json!({"kind": "rollout-status"}));
    assert_eq!(post_restart_status["configured"], true);
    assert_eq!(post_restart_status["malformed"], false);
    assert_eq!(post_restart_status["revision"], rb_rev);
    assert_eq!(
        post_restart_status["partial_rollout"]["fully_converged"],
        false
    );
    assert_eq!(
        post_restart_status["partial_rollout"]["lost_peers"],
        json!(["worker-9"])
    );

    // Independent worker evidence for cohort A (worker 7): quarantined & rolled back!
    let post_a = send_frame(
        &socket,
        &json!({
            "kind": "rollout-decision-probe",
            "repo": "cohort-a",
            "action_class": "rustc-dependency-compile",
            "worker_id": 7,
            "trust_tier": "reproducible-cross-worker",
            "remote_worker_available": true,
        }),
    );
    assert_eq!(post_a["quarantined"], true);
    assert_eq!(post_a["decision_action"], "pass-through-stock");
    assert_eq!(post_a["serve_cache"], false);

    // Real rustc-request for cohort A on restarted daemon is blocked by quarantine -> pass-through!
    let live_a_after_restart = send_frame(
        &socket,
        &json!({
            "kind": "rustc-request",
            "argv": argv_a,
            "cwd": dir.path().join("work-cohort-a").display().to_string(),
            "env": [["RABS_ROLLOUT_REPO", "cohort-a"]],
            "repo": "cohort-a",
            "worker_id": 7,
        }),
    );
    assert_eq!(live_a_after_restart["decision"], "pass-through");
    assert_eq!(live_a_after_restart["quarantined"], true);
    assert_eq!(live_a_after_restart["compiler_skip_authorized"], false);

    // Unaffected cohort B (worker 8): completely untouched and still serves after restart!
    let post_b = send_frame(
        &socket,
        &json!({
            "kind": "rollout-decision-probe",
            "repo": "cohort-b",
            "action_class": "rustc-dependency-compile",
            "worker_id": 8,
            "trust_tier": "reproducible-cross-worker",
            "remote_worker_available": true,
        }),
    );
    assert_eq!(post_b["quarantined"], false);
    assert_eq!(post_b["effective_mode"], "serve-dependencies");
    assert_eq!(post_b["decision_action"], "serve-or-execute");
    assert_eq!(post_b["serve_cache"], true);

    // Real rustc-request for unaffected cohort B is NOT blocked by cohort A's quarantine!
    let live_b_after_restart = send_frame(
        &socket,
        &json!({
            "kind": "rustc-request",
            "argv": argv_b,
            "cwd": dir.path().join("work-cohort-b").display().to_string(),
            "env": [["RABS_ROLLOUT_REPO", "cohort-b"]],
            "repo": "cohort-b",
            "worker_id": 8,
        }),
    );
    assert_ne!(live_b_after_restart["quarantined"], Value::Bool(true));

    // 11. Malformed settings fail closed on BOTH store and live `rabsd`!
    std::fs::write(store.config_path(), "{corrupt rollout settings").unwrap();
    assert!(matches!(
        store.load_optional(),
        Err(rabs_cas::rollout_config::RolloutStoreError::Config(
            RolloutConfigError::Malformed(_)
        ))
    ));
    let malformed_status = send_frame(&socket, &json!({"kind": "rollout-status"}));
    assert_eq!(malformed_status["malformed"], true);
    let malformed_live = send_frame(
        &socket,
        &json!({
            "kind": "rustc-request",
            "argv": argv_b,
            "cwd": dir.path().join("work-cohort-b").display().to_string(),
            "env": [["RABS_ROLLOUT_REPO", "cohort-b"]],
            "repo": "cohort-b",
            "worker_id": 8,
        }),
    );
    assert_eq!(malformed_live["decision"], "pass-through");
    assert_eq!(malformed_live["reason"], "rollout-config-malformed");
    assert_eq!(malformed_live["quarantined"], true);
    assert_eq!(malformed_live["compiler_skip_authorized"], false);

    daemon2.stop();
}
