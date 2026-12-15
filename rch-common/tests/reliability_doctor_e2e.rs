//! Reliability Doctor & Remediation Surface Contract E2E Tests (bd-8map6 / bd-vvmd.6.9)
//!
//! Exercises REAL `rch_common` production remediation, fleet-diff, telemetry-freshness,
//! telemetry-unavailability, and schema-version modules (replacing the retired local
//! `SimulatedWorker` theater suite in-place):
//! - `rch_common::remediation_view::{build_inputs, assemble, ...}`
//! - `rch_common::fleet_diff::{WorkerObservation, build_fleet_diff, derive_worker_diff}`
//! - `rch_common::telemetry_explain::{TelemetrySignals, explain_unavailability}`
//! - `rch_common::telemetry_freshness::{FreshnessInputs, assess}`
//! - `rch_common::schema_versions::{SchemaComponent, current_version}`

use rch_common::fleet_diff::{
    WorkerDiffState, WorkerObservation, build_fleet_diff, derive_worker_diff,
};
use rch_common::remediation_view::{
    BandId, BandSeverity, DiskLevel, JobsInput, MAX_VIEW_INCIDENTS, ProofQueueInput,
    RemediationActionClass, RemediationIncidentLine, RemediationView, RemediationWorkerRow,
    assemble, build_inputs,
};
use rch_common::schema_versions::{SchemaComponent, current_version};
use rch_common::telemetry_explain::{
    TelemetrySignals, TelemetryUnavailabilityReason, explain_unavailability,
};
use rch_common::telemetry_freshness::{FreshnessInputs, FreshnessVerdict, assess};
use std::time::Duration;

fn healthy_worker_row(id: &str) -> RemediationWorkerRow {
    RemediationWorkerRow {
        observation: WorkerObservation {
            worker_id: id.to_string(),
            configured: true,
            in_daemon_pool: true,
            reachable: true,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: true,
            command_admissible: true,
        },
        disk_level: DiskLevel::Ok,
        reclaiming: false,
        free_ratio: Some(0.45),
        slots_used: 1,
        slots_total: 8,
        telemetry_known: true,
        telemetry_fresh: true,
        telemetry_age_secs: Some(5),
        recovered_pending_canary: false,
        absent_secs: None,
    }
}

#[test]
fn remediation_view_healthy_fleet_assembles_all_bands_in_canonical_order() {
    let rows = vec![healthy_worker_row("w-alpha"), healthy_worker_row("w-beta")];
    let inputs = build_inputs(
        &rows,
        JobsInput {
            active: 1,
            queued: 0,
            stuck: 0,
        },
        ProofQueueInput::default(),
        Vec::new(),
        600,
    );
    let view = assemble(&inputs, 1_797_000_000_000);

    assert_eq!(
        view.schema_version,
        current_version(SchemaComponent::RemediationView)
    );
    assert_eq!(view.overall, RemediationActionClass::Healthy);
    assert!(!view.needs_operator_action());

    let band_ids: Vec<BandId> = view.bands.iter().map(|b| b.id).collect();
    assert_eq!(band_ids, BandId::ALL.to_vec());

    let fleet_band = view
        .band(BandId::DesiredFleet)
        .expect("DesiredFleet band present");
    assert_eq!(fleet_band.severity, BandSeverity::Ok);

    // Deterministic JSON serialization roundtrip.
    let json = serde_json::to_string(&view).expect("serialize RemediationView");
    let roundtrip: RemediationView =
        serde_json::from_str(&json).expect("deserialize RemediationView");
    assert_eq!(view, roundtrip);
}

#[test]
fn remediation_view_empty_fleet_is_normal_fail_open_and_all_unreachable_requires_action() {
    // 0 desired workers is an intentional clean fail-open posture (not an operator fault).
    let empty_inputs = build_inputs(
        &[],
        JobsInput::default(),
        ProofQueueInput::default(),
        Vec::new(),
        600,
    );
    let empty_view = assemble(&empty_inputs, 1_797_000_000_000);
    let empty_fleet_band = empty_view
        .band(BandId::DesiredFleet)
        .expect("DesiredFleet band");
    assert_eq!(empty_fleet_band.severity, BandSeverity::Info);
    assert_eq!(
        empty_fleet_band.action_class,
        RemediationActionClass::NormalFailOpen
    );
    assert!(!empty_view.needs_operator_action());

    // Configured workers that are all unreachable DO require operator action.
    let mut offline_row = healthy_worker_row("w-down");
    offline_row.observation.reachable = false;
    offline_row.observation.facts_known = false;
    offline_row.observation.command_admissible = false;
    let offline_inputs = build_inputs(
        &[offline_row],
        JobsInput::default(),
        ProofQueueInput::default(),
        Vec::new(),
        600,
    );
    let offline_view = assemble(&offline_inputs, 1_797_000_000_001);
    assert!(offline_view.needs_operator_action());
    assert_eq!(
        offline_view.overall,
        RemediationActionClass::OperatorActionRequired
    );
}

#[test]
fn remediation_view_disk_pressure_and_reclaim_classifies_self_healing_vs_critical() {
    // Warning + active reclaim -> self-healing / warning posture, not healthy.
    let mut reclaiming_row = healthy_worker_row("w-reclaim");
    reclaiming_row.disk_level = DiskLevel::Warning;
    reclaiming_row.reclaiming = true;
    reclaiming_row.free_ratio = Some(0.08);
    let warn_inputs = build_inputs(
        &[reclaiming_row],
        JobsInput::default(),
        ProofQueueInput::default(),
        Vec::new(),
        600,
    );
    let warn_view = assemble(&warn_inputs, 1_797_000_000_100);
    let disk_band = warn_view
        .band(BandId::DiskPressure)
        .expect("DiskPressure band");
    assert_ne!(disk_band.severity, BandSeverity::Ok);

    // Critical pressure without reclaim -> critical operator action required.
    let mut critical_row = healthy_worker_row("w-crit");
    critical_row.disk_level = DiskLevel::Critical;
    critical_row.reclaiming = false;
    critical_row.free_ratio = Some(0.01);
    critical_row.observation.temporarily_bypassed = true;
    let crit_inputs = build_inputs(
        &[critical_row],
        JobsInput::default(),
        ProofQueueInput::default(),
        Vec::new(),
        600,
    );
    let crit_view = assemble(&crit_inputs, 1_797_000_000_200);
    let crit_disk_band = crit_view
        .band(BandId::DiskPressure)
        .expect("DiskPressure band");
    assert_eq!(crit_disk_band.severity, BandSeverity::Critical);
    assert!(crit_view.needs_operator_action());
}

#[test]
fn remediation_view_bounds_incident_count_and_redacts_secrets_in_summaries() {
    let mut incidents = Vec::new();
    for i in 0..(MAX_VIEW_INCIDENTS + 5) {
        incidents.push(RemediationIncidentLine::new(
            "RCH-I004",
            "worker_probe_failed",
            Some(format!("w-{i}")),
            i as u64 * 10,
            format!(
                "probe failed with Bearer ghp_1234567890abcdef1234567890abcdef1234 at /home/alice/secret/{i}"
            ),
        ));
    }

    let rows = vec![healthy_worker_row("w-0")];
    let inputs = build_inputs(
        &rows,
        JobsInput::default(),
        ProofQueueInput::default(),
        incidents,
        600,
    );
    let view = assemble(&inputs, 1_797_000_000_300);

    assert_eq!(view.incidents.len(), MAX_VIEW_INCIDENTS);
    for inc in &view.incidents {
        assert!(
            !inc.summary
                .contains("ghp_1234567890abcdef1234567890abcdef1234"),
            "incident summary leaked token: {}",
            inc.summary
        );
    }
}

#[test]
fn fleet_diff_classifies_all_worker_states_deterministically() {
    let observations = vec![
        healthy_worker_row("w-ready").observation,
        WorkerObservation {
            worker_id: "w-offline".into(),
            configured: true,
            in_daemon_pool: true,
            reachable: false,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: false,
            command_admissible: false,
        },
        WorkerObservation {
            worker_id: "w-disabled".into(),
            configured: true,
            in_daemon_pool: true,
            reachable: true,
            admin_disabled: true,
            temporarily_bypassed: false,
            facts_known: true,
            command_admissible: false,
        },
        WorkerObservation {
            worker_id: "w-bypassed".into(),
            configured: true,
            in_daemon_pool: true,
            reachable: true,
            admin_disabled: false,
            temporarily_bypassed: true,
            facts_known: true,
            command_admissible: false,
        },
        WorkerObservation {
            worker_id: "w-missing".into(),
            configured: true,
            in_daemon_pool: false,
            reachable: false,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: false,
            command_admissible: false,
        },
        WorkerObservation {
            worker_id: "w-facts-unknown".into(),
            configured: true,
            in_daemon_pool: true,
            reachable: true,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: false,
            command_admissible: false,
        },
    ];

    assert_eq!(derive_worker_diff(&observations[0]), WorkerDiffState::Ready);
    assert_eq!(
        derive_worker_diff(&observations[1]),
        WorkerDiffState::Unreachable
    );
    assert_eq!(
        derive_worker_diff(&observations[2]),
        WorkerDiffState::AdminDisabled
    );
    assert_eq!(
        derive_worker_diff(&observations[3]),
        WorkerDiffState::TemporarilyBypassed
    );
    assert_eq!(
        derive_worker_diff(&observations[4]),
        WorkerDiffState::MissingFromFleet
    );
    assert_eq!(
        derive_worker_diff(&observations[5]),
        WorkerDiffState::FactsUnknown
    );

    let diff_a = build_fleet_diff(&observations);
    let diff_b = build_fleet_diff(&observations);
    assert_eq!(diff_a, diff_b, "build_fleet_diff must be deterministic");
}

#[test]
fn telemetry_unavailability_and_freshness_precedence_is_deterministic() {
    let unsupported = explain_unavailability(&TelemetrySignals {
        worker_supports_telemetry: Some(false),
        last_payload_parse_failed: true,
        ..Default::default()
    });
    assert_eq!(
        unsupported,
        TelemetryUnavailabilityReason::WorkerLacksTelemetry
    );

    let parse_failed = explain_unavailability(&TelemetrySignals {
        worker_supports_telemetry: Some(true),
        last_payload_parse_failed: true,
        ..Default::default()
    });
    assert_eq!(parse_failed, TelemetryUnavailabilityReason::ParseFailed);

    let fresh = assess(&FreshnessInputs::new(
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::from_secs(10),
    ));
    assert_eq!(fresh.verdict, FreshnessVerdict::Fresh);
    assert!(fresh.usable);

    let stale = assess(&FreshnessInputs::new(
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::from_secs(600),
    ));
    assert_eq!(stale.verdict, FreshnessVerdict::Stale);
    assert!(!stale.usable);

    let mut unknown_inputs = FreshnessInputs::new(
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::from_secs(0),
    );
    unknown_inputs.age = None;
    let unknown = assess(&unknown_inputs);
    assert_eq!(unknown.verdict, FreshnessVerdict::Unknown);
    assert!(!unknown.usable);
}

#[test]
fn doctor_reliability_schema_component_version_is_valid_semver() {
    let ver = current_version(SchemaComponent::DoctorReliability);
    let parts: Vec<&str> = ver.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "DoctorReliability schema version must be semver, got {ver}"
    );
    assert!(parts.iter().all(|p| p.parse::<u32>().is_ok()));
}
