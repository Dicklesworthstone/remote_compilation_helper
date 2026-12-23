//! Readiness split + diagnose incident-chain replay
//! (bd-session-history-remediation-ocv9i.4.3).
//!
//! Session history showed a `remote_ready` banner appearing while the selected
//! command actually had **zero** admissible workers — a single boolean hiding
//! four distinct questions. This module splits readiness into its real
//! dimensions — daemon reachability, desired fleet, live health, and
//! command-admissible workers — and computes a single decisive blocker, with the
//! hard invariant that **`remote_ready` is never true when zero workers are
//! admissible for the command**.
//!
//! [`assess_readiness`] is pure and total: given the split plus proof-mode and
//! recent-incident context it yields a [`ReadinessReport`] carrying the split,
//! the decisive [`DecisiveBlocker`], and a replayed incident chain — exactly
//! what `rch diagnose --json -- <command>` surfaces. The report is deterministic
//! (no clock) so the scenario JSON goldens are stable.

use serde::{Deserialize, Serialize};

use crate::admission_rejection::AdmissionRejectionCategory;
use crate::incident::{IncidentEvent, IncidentReasonCode};
use crate::restart_admission::RestartAdmissionResponse;

/// Published health checks for one worker endpoint during this daemon run.
/// A failed check updates only the probe time. Neither time is a status poll.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkerProbeTimes {
    pub last_probe_unix_ms: Option<i64>,
    pub last_success_unix_ms: Option<i64>,
}

/// One observation of the daemon's capacity for new work. A worker counts if
/// it has a free slot and disk for the smallest build there is. What a project
/// needs beyond that, and local hook policy, are outside the scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PoolReadiness {
    pub schema_version: u32,
    pub observed_unix_ms: u64,
    pub daemon_incarnation: String,
    pub maintenance_generation: u64,
    pub status: String,
    pub workers_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub available_workers: usize,
    pub total_available_slots: u32,
}

impl PoolReadiness {
    /// The `reason` when free slots exist, but none with room for a build.
    pub const DISK_RESERVED: &str = "disk_reserved";

    /// Project the gate onto sampled worker capacity without publishing the
    /// maintenance owner's identity, token or internal ownership errors.
    #[must_use]
    pub fn observe(
        admission: &RestartAdmissionResponse,
        workers: usize,
        slots: u32,
        observed_unix_ms: u64,
    ) -> Self {
        let reason = if admission.shutdown_committed {
            Some("shutdown_committed")
        } else if admission.ownership_failed {
            Some("durable_ownership_uncertain")
        } else if admission.maintenance_closed || admission.maintenance_owner.is_some() {
            Some("restart_admission_barrier_active")
        } else if admission.admission_closed
            || !admission.success
            || admission.status != "open"
            || admission.daemon_incarnation.is_empty()
            || observed_unix_ms == 0
        {
            Some("admission_unknown")
        } else if workers == 0 || slots == 0 {
            Some("no_workers_available")
        } else {
            None
        };
        let ready = reason.is_none();
        Self {
            schema_version: 1,
            observed_unix_ms,
            daemon_incarnation: admission.daemon_incarnation.clone(),
            maintenance_generation: admission.maintenance_generation,
            status: if ready { "ready" } else { "not_ready" }.into(),
            workers_available: ready,
            reason: reason.map(String::from),
            available_workers: if ready { workers } else { 0 },
            total_available_slots: if ready { slots } else { 0 },
        }
    }

    /// Say that running builds' disk reservations are what keeps an empty pool
    /// empty. A pool with room, or one that admits nothing, stays as it is.
    /// Clients from before this reason report the pool as unknown.
    #[must_use]
    pub fn with_disk_reserved(mut self) -> Self {
        if self.reason.as_deref() == Some("no_workers_available") {
            self.reason = Some(Self::DISK_RESERVED.into());
        }
        self
    }

    /// Reject a stale, future-dated or internally inconsistent status sample.
    /// Recompute from the accompanying gate so even a recent green observation
    /// cannot override a newer hold.
    #[must_use]
    pub fn is_current(&self, admission: &RestartAdmissionResponse, now_ms: u64) -> bool {
        let mut expected = Self::observe(
            admission,
            self.available_workers,
            self.total_available_slots,
            self.observed_unix_ms,
        );
        if self.reason.as_deref() == Some(Self::DISK_RESERVED) {
            expected = expected.with_disk_reserved();
        }
        self.observed_unix_ms != 0
            && self.observed_unix_ms.abs_diff(now_ms) <= 30_000
            && !self.daemon_incarnation.is_empty()
            && self.available_workers <= self.total_available_slots as usize
            && self.reason.as_deref() != Some("admission_unknown")
            && *self == expected
    }
}

/// The four real readiness dimensions, never collapsed into one boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReadinessSplit {
    /// The daemon Unix socket answered.
    pub daemon_reachable: bool,
    /// Workers the configuration desires in the fleet.
    pub desired_fleet_workers: u32,
    /// Workers currently live and healthy.
    pub live_healthy_workers: u32,
    /// Workers admissible for the *selected command* (capability-checked).
    pub command_admissible_workers: u32,
}

/// The single decisive reason remote execution is (not) ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DecisiveBlocker {
    /// Ready — at least one worker is admissible and nothing blocks.
    None,
    /// The daemon socket did not answer.
    DaemonDown,
    /// Proof mode refused before execution.
    ProofRefused,
    /// No workers are configured/desired in the fleet.
    NoDesiredFleet,
    /// None of the workers this command may use is live and healthy.
    NoHealthyWorkers,
    /// Healthy workers could run this command, but other builds hold their
    /// slots, their disk or this project's place on them. Waiting helps.
    WorkersBusy,
    /// Healthy workers exist but none can run THIS command (capability gap).
    NoCommandCapability,
    /// Admissibility blocked by critical resource pressure.
    PressureBlocked,
    /// The most recent attempt failed at artifact retrieval.
    ArtifactMissed,
}

impl DecisiveBlocker {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DecisiveBlocker::None => "none",
            DecisiveBlocker::DaemonDown => "daemon_down",
            DecisiveBlocker::ProofRefused => "proof_refused",
            DecisiveBlocker::NoDesiredFleet => "no_desired_fleet",
            DecisiveBlocker::NoHealthyWorkers => "no_healthy_workers",
            DecisiveBlocker::WorkersBusy => "workers_busy",
            DecisiveBlocker::NoCommandCapability => "no_command_capability",
            DecisiveBlocker::PressureBlocked => "pressure_blocked",
            DecisiveBlocker::ArtifactMissed => "artifact_missed",
        }
    }
}

/// One compact entry in the replayed incident chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IncidentChainEntry {
    /// Stable reason code (`RCH-Innn`).
    pub reason_code: IncidentReasonCode,
    /// Event time as Unix epoch milliseconds.
    pub occurred_at_unix_ms: u64,
}

impl From<&IncidentEvent> for IncidentChainEntry {
    fn from(event: &IncidentEvent) -> Self {
        Self {
            reason_code: event.reason_code,
            occurred_at_unix_ms: event.occurred_at_unix_ms,
        }
    }
}

/// Inputs for the readiness assessment. Plain data; pure assessment.
#[derive(Debug, Clone)]
pub struct ReadinessInputs {
    pub split: ReadinessSplit,
    /// Proof mode refused execution (see [`crate::proof_policy`]).
    pub proof_refused: bool,
    /// The dominant rejection category when no worker is admissible (lets a
    /// pressure block read as `pressure_blocked` rather than a generic gap).
    pub dominant_rejection: Option<AdmissionRejectionCategory>,
    /// Recent incidents for the command/project, oldest-first.
    pub recent_incidents: Vec<IncidentChainEntry>,
}

/// The readiness report `rch diagnose --json` surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReadinessReport {
    pub split: ReadinessSplit,
    /// True iff there is no decisive blocker. By construction this is impossible
    /// when `command_admissible_workers == 0`.
    pub remote_ready: bool,
    pub blocker: DecisiveBlocker,
    /// The replayed recent incident chain, oldest-first.
    pub incident_chain: Vec<IncidentChainEntry>,
    pub detail: String,
}

impl ReadinessReport {
    /// The invariant guard: `remote_ready` implies at least one admissible
    /// worker. Always true for a report from [`assess_readiness`]; exposed so
    /// callers/tests can assert it.
    #[must_use]
    pub fn invariant_holds(&self) -> bool {
        !self.remote_ready || self.split.command_admissible_workers > 0
    }
}

/// Assess readiness. Pure and total. Decisive-blocker precedence (most
/// fundamental first): daemon down, proof refused, no desired fleet, no healthy
/// workers, no command capability (pressure-distinguished), then a trailing
/// artifact-miss from the most recent incident. Only when none apply is it
/// `remote_ready`.
#[must_use]
pub fn assess_readiness(inputs: &ReadinessInputs) -> ReadinessReport {
    let s = &inputs.split;
    let blocker = if !s.daemon_reachable {
        DecisiveBlocker::DaemonDown
    } else if inputs.proof_refused {
        DecisiveBlocker::ProofRefused
    } else if s.desired_fleet_workers == 0 {
        DecisiveBlocker::NoDesiredFleet
    } else if s.live_healthy_workers == 0 {
        DecisiveBlocker::NoHealthyWorkers
    } else if s.command_admissible_workers == 0 {
        use AdmissionRejectionCategory as Category;
        match inputs.dominant_rejection {
            Some(Category::CriticalPressure) => DecisiveBlocker::PressureBlocked,
            Some(Category::InsufficientSlots | Category::ActiveProjectExclusion) => {
                DecisiveBlocker::WorkersBusy
            }
            Some(Category::CircuitOpen | Category::TelemetryStale) => {
                DecisiveBlocker::NoHealthyWorkers
            }
            _ => DecisiveBlocker::NoCommandCapability,
        }
    } else if inputs
        .recent_incidents
        .last()
        .is_some_and(|e| e.reason_code == IncidentReasonCode::ArtifactMiss)
    {
        DecisiveBlocker::ArtifactMissed
    } else {
        DecisiveBlocker::None
    };

    let remote_ready = blocker == DecisiveBlocker::None;
    let detail = match blocker {
        DecisiveBlocker::None => "remote execution ready".to_string(),
        DecisiveBlocker::DaemonDown => "daemon socket unreachable".to_string(),
        DecisiveBlocker::ProofRefused => "proof mode refused before execution".to_string(),
        DecisiveBlocker::NoDesiredFleet => "no workers configured in the fleet".to_string(),
        DecisiveBlocker::NoHealthyWorkers if s.live_healthy_workers > 0 => format!(
            "{} healthy worker(s), but the workers this command may use are not",
            s.live_healthy_workers
        ),
        DecisiveBlocker::NoHealthyWorkers => {
            format!(
                "{} desired worker(s) but none live/healthy",
                s.desired_fleet_workers
            )
        }
        DecisiveBlocker::WorkersBusy => format!(
            "{} healthy worker(s), but other builds hold every one this command may use",
            s.live_healthy_workers
        ),
        DecisiveBlocker::NoCommandCapability => format!(
            "{} healthy worker(s) but none admissible for this command",
            s.live_healthy_workers
        ),
        DecisiveBlocker::PressureBlocked => {
            "admissibility blocked by critical resource pressure".to_string()
        }
        DecisiveBlocker::ArtifactMissed => {
            "ready, but the most recent attempt failed at artifact retrieval".to_string()
        }
    };

    ReadinessReport {
        split: *s,
        remote_ready,
        blocker,
        incident_chain: inputs.recent_incidents.clone(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_observation_rejects_stale_inconsistent_or_uninitialized_data() {
        let mut gate = RestartAdmissionResponse::default();
        let unknown = PoolReadiness::observe(&gate, 1, 4, 90_000);
        assert_eq!(unknown.reason.as_deref(), Some("admission_unknown"));
        assert!(!unknown.is_current(&gate, 90_000));
        gate.success = true;
        gate.status = "open".into();
        gate.daemon_incarnation = "abc".into();
        let ready = PoolReadiness::observe(&gate, 1, 4, 90_000);
        assert!(ready.is_current(&gate, 120_000));
        assert!(!ready.is_current(&gate, 120_001));
        assert!(!ready.is_current(&gate, 59_999));
        assert!(!PoolReadiness::observe(&gate, 1, 4, 0).workers_available);
        for (workers, slots) in [(0, 0), (1, 0), (0, 4)] {
            let empty = PoolReadiness::observe(&gate, workers, slots, 90_000);
            assert_eq!(empty.reason.as_deref(), Some("no_workers_available"));
            assert_eq!(
                (empty.available_workers, empty.total_available_slots),
                (0, 0)
            );
        }
        // Reserved disk can explain an empty pool, never contradict a full one
        // or hide a hold.
        let reserved = PoolReadiness::observe(&gate, 0, 0, 90_000).with_disk_reserved();
        assert_eq!(reserved.reason.as_deref(), Some("disk_reserved"));
        assert!(!reserved.workers_available);
        assert!(reserved.is_current(&gate, 90_000));
        assert_eq!(ready.clone().with_disk_reserved(), ready);
        let mut contradicts = ready.clone();
        contradicts.reason = Some("disk_reserved".into());
        assert!(!contradicts.is_current(&gate, 90_000));
        let mut held = gate.clone();
        held.maintenance_closed = true;
        assert!(!reserved.is_current(&held, 90_000));
        assert_eq!(
            PoolReadiness::observe(&held, 0, 0, 90_000)
                .with_disk_reserved()
                .reason
                .as_deref(),
            Some("restart_admission_barrier_active")
        );
        let mut invalid = ready.clone();
        invalid.schema_version += 1;
        assert!(!invalid.is_current(&gate, 90_000));
        invalid = ready.clone();
        invalid.status = "not_ready".into();
        assert!(!invalid.is_current(&gate, 90_000));
        invalid = ready.clone();
        invalid.available_workers = 5;
        assert!(!invalid.is_current(&gate, 90_000));
        gate.daemon_incarnation = "def".into();
        assert!(!ready.is_current(&gate, 90_000));
        gate.daemon_incarnation = "abc".into();
        gate.maintenance_generation += 1;
        assert!(!ready.is_current(&gate, 90_000));
        gate.maintenance_closed = true;
        gate.ownership_failed = true;
        gate.shutdown_committed = true;
        let stopped = PoolReadiness::observe(&gate, 1, 4, 90_000);
        assert_eq!(stopped.reason.as_deref(), Some("shutdown_committed"));
        assert!(!stopped.workers_available);
    }

    fn entry(reason: IncidentReasonCode, ts: u64) -> IncidentChainEntry {
        IncidentChainEntry {
            reason_code: reason,
            occurred_at_unix_ms: ts,
        }
    }

    fn split(daemon: bool, desired: u32, healthy: u32, admissible: u32) -> ReadinessSplit {
        ReadinessSplit {
            daemon_reachable: daemon,
            desired_fleet_workers: desired,
            live_healthy_workers: healthy,
            command_admissible_workers: admissible,
        }
    }

    fn inputs(split: ReadinessSplit) -> ReadinessInputs {
        ReadinessInputs {
            split,
            proof_refused: false,
            dominant_rejection: None,
            recent_incidents: Vec::new(),
        }
    }

    // --- The hard invariant -------------------------------------------------

    #[test]
    fn remote_ready_never_appears_with_zero_admissible() {
        // Exhaustively: any split with zero admissible workers is NOT ready.
        for daemon in [false, true] {
            for desired in [0u32, 2] {
                for healthy in [0u32, 2] {
                    let report = assess_readiness(&inputs(split(daemon, desired, healthy, 0)));
                    assert!(!report.remote_ready, "ready with 0 admissible: {report:?}");
                    assert!(report.invariant_holds());
                }
            }
        }
    }

    // --- The six required golden scenarios ----------------------------------

    #[test]
    fn golden_healthy() {
        let report = assess_readiness(&inputs(split(true, 3, 3, 2)));
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], true);
        assert_eq!(v["blocker"], "none");
        assert_eq!(v["split"]["command_admissible_workers"], 2);
        assert!(report.invariant_holds());
    }

    #[test]
    fn golden_daemon_down() {
        let report = assess_readiness(&inputs(split(false, 3, 0, 0)));
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], false);
        assert_eq!(v["blocker"], "daemon_down");
    }

    #[test]
    fn golden_healthy_but_no_command_capability() {
        // Daemon up, healthy workers, but none admissible for the command.
        let report = assess_readiness(&inputs(split(true, 3, 3, 0)));
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], false);
        assert_eq!(v["blocker"], "no_command_capability");
        assert_eq!(v["split"]["live_healthy_workers"], 3);
    }

    #[test]
    fn golden_pressure_blocked() {
        let mut i = inputs(split(true, 3, 3, 0));
        i.dominant_rejection = Some(AdmissionRejectionCategory::CriticalPressure);
        let report = assess_readiness(&i);
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], false);
        assert_eq!(v["blocker"], "pressure_blocked");
    }

    #[test]
    fn golden_proof_refused() {
        let mut i = inputs(split(true, 3, 3, 2));
        i.proof_refused = true;
        let report = assess_readiness(&i);
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], false);
        assert_eq!(v["blocker"], "proof_refused");
    }

    #[test]
    fn golden_artifact_missed() {
        // Ready by capacity, but the most recent incident is an artifact miss.
        let mut i = inputs(split(true, 3, 3, 2));
        i.recent_incidents = vec![
            entry(IncidentReasonCode::LocalFallback, 1_700_000_000_000),
            entry(IncidentReasonCode::ArtifactMiss, 1_700_000_001_000),
        ];
        let report = assess_readiness(&i);
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["remote_ready"], false);
        assert_eq!(v["blocker"], "artifact_missed");
        // The incident chain is replayed, oldest-first.
        assert_eq!(v["incident_chain"][0]["reason_code"], "RCH-I011");
        assert_eq!(v["incident_chain"][1]["reason_code"], "RCH-I014");
        assert_eq!(
            v["incident_chain"][1]["occurred_at_unix_ms"],
            1_700_000_001_000u64
        );
    }

    // --- Precedence + structure --------------------------------------------

    #[test]
    fn daemon_down_outranks_everything() {
        let mut i = inputs(split(false, 0, 0, 0));
        i.proof_refused = true;
        assert_eq!(assess_readiness(&i).blocker, DecisiveBlocker::DaemonDown);
    }

    #[test]
    fn no_healthy_distinct_from_no_desired_and_no_capability() {
        assert_eq!(
            assess_readiness(&inputs(split(true, 0, 0, 0))).blocker,
            DecisiveBlocker::NoDesiredFleet
        );
        assert_eq!(
            assess_readiness(&inputs(split(true, 3, 0, 0))).blocker,
            DecisiveBlocker::NoHealthyWorkers
        );
        assert_eq!(
            assess_readiness(&inputs(split(true, 3, 3, 0))).blocker,
            DecisiveBlocker::NoCommandCapability
        );
    }

    /// A busy or unreachable worker is not one that lacks a capability: an
    /// agent waits for the first two and gives up on the third.
    #[test]
    fn the_dominant_rejection_decides_why_healthy_workers_refuse() {
        let table = [
            ("critical_pressure", DecisiveBlocker::PressureBlocked),
            ("insufficient_slots", DecisiveBlocker::WorkersBusy),
            ("active_project_exclusion", DecisiveBlocker::WorkersBusy),
            ("circuit_open", DecisiveBlocker::NoHealthyWorkers),
            ("telemetry_stale", DecisiveBlocker::NoHealthyWorkers),
            ("hard_preflight", DecisiveBlocker::NoCommandCapability),
            ("missing_runtime", DecisiveBlocker::NoCommandCapability),
            ("missing_toolchain", DecisiveBlocker::NoCommandCapability),
            ("missing_rust_target", DecisiveBlocker::NoCommandCapability),
            ("os_arch_mismatch", DecisiveBlocker::NoCommandCapability),
            (
                "classifier_local_drift",
                DecisiveBlocker::NoCommandCapability,
            ),
            ("project_excluded", DecisiveBlocker::NoCommandCapability),
        ];
        assert_eq!(table.len(), AdmissionRejectionCategory::ALL.len());
        for (name, expected) in table {
            let category: AdmissionRejectionCategory =
                serde_json::from_value(serde_json::json!(name)).unwrap();
            let mut i = inputs(split(true, 3, 2, 0));
            i.dominant_rejection = Some(category);
            let report = assess_readiness(&i);
            assert_eq!(report.blocker, expected, "{category:?}");
            assert!(!report.remote_ready && report.invariant_holds());
            // The text must not deny the healthy workers the split counts.
            assert!(!report.detail.contains("none live"), "{}", report.detail);
            // An admissible worker makes the refusals of the others moot.
            i.split.command_admissible_workers = 1;
            assert_eq!(assess_readiness(&i).blocker, DecisiveBlocker::None);
        }
    }

    #[test]
    fn artifact_miss_only_blocks_when_it_is_the_latest_incident() {
        // An older artifact-miss followed by a clean event does NOT block.
        let mut i = inputs(split(true, 3, 3, 2));
        i.recent_incidents = vec![
            entry(IncidentReasonCode::ArtifactMiss, 1_700_000_000_000),
            entry(IncidentReasonCode::LocalFallback, 1_700_000_001_000),
        ];
        assert_eq!(assess_readiness(&i).blocker, DecisiveBlocker::None);
        assert!(assess_readiness(&i).remote_ready);
    }

    #[test]
    fn report_round_trips() {
        let report = assess_readiness(&inputs(split(true, 3, 3, 2)));
        let v = serde_json::to_value(&report).unwrap();
        let back: ReadinessReport = serde_json::from_value(v).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn incident_chain_entry_from_event() {
        use crate::incident::{IncidentEvent, IncidentEventType, IncidentSource, SelectedMode};
        let event = IncidentEvent::new(
            IncidentEventType::ArtifactRetrieval,
            IncidentReasonCode::ArtifactMiss,
            IncidentSource::Hook,
            "proj",
            "cargo build",
            SelectedMode::Remote,
            true,
            1_700_000_002_000,
        );
        let chain_entry = IncidentChainEntry::from(&event);
        assert_eq!(chain_entry.reason_code, IncidentReasonCode::ArtifactMiss);
        assert_eq!(chain_entry.occurred_at_unix_ms, 1_700_000_002_000);
    }
}
