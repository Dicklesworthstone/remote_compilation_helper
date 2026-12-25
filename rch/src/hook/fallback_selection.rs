//! Capacity-aware worker selection for the remote-failure fallback loop.
//!
//! When a remote build FAILS for a worker-fault reason (an OOM signal-kill, a
//! missing worker system dependency, a missing toolchain, or a generic pipeline
//! error), the hook should NOT immediately revert the heavy compile to the local
//! orchestrator — that floods the box that coordinates the whole fleet
//! ([[rch_local_fallback_floods_trj_oom_crate]]). Instead it retries the build on
//! a *different, higher-capacity* worker, using the memory-pressure / slot
//! telemetry the daemon already tracks (surfaced via `GET /status`). Local
//! execution is a genuine last resort, gated by `compilation.allow_local_fallback`.
//!
//! This module owns the pure ranking logic so it is unit-testable without a live
//! daemon: [`WorkerCapacitySnapshot`] captures the capacity signals for one
//! worker and [`pick_bigger_worker`] chooses the best untried candidate. The
//! caller ([`super::run_exec`]) turns the picked worker id into a `preferred_workers`
//! re-query so the daemon reserves exactly that worker for the retry.

use std::cmp::Ordering;

use rch_common::WorkerId;

use crate::status_types::{DaemonFullStatusResponse, WorkerStatusFromApi};

/// Memory-pressure score at/above which a worker is treated as having only
/// *warning*-level RAM headroom. Mirrors the daemon's disk-pressure policy
/// (`warning_memory_pressure`).
const WARNING_MEMORY_PRESSURE: f64 = 80.0;
/// Memory-pressure score at/above which a worker has *near-critical* RAM
/// headroom (mirrors `critical_memory_pressure`). Genuinely critical workers are
/// excluded up-front via [`WorkerCapacitySnapshot::pressure_critical`].
const CRITICAL_MEMORY_PRESSURE: f64 = 92.0;

/// Capacity signals for a single worker, distilled from the daemon status so the
/// ranking is independent of the wire type.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct WorkerCapacitySnapshot {
    pub(super) id: WorkerId,
    /// A normal retry candidate (healthy/degraded, no open circuit or bypass).
    /// This is not a reservation: the daemon must recheck current admission.
    pub(super) healthy: bool,
    /// Daemon flagged this worker's storage/memory pressure as critical — a hard
    /// exclusion (it is exactly the kind of small/stressed worker an OOM retry
    /// must avoid).
    pub(super) pressure_critical: bool,
    /// Currently free CPU slots (`total_slots - used_slots`).
    pub(super) free_slots: u32,
    /// Total CPU slots — a proxy for machine size / total RAM across the fleet.
    pub(super) total_slots: u32,
    /// The worker counts the CPU slots of every dispatcher's builds, so the
    /// daemon can tell when it is full and when it has room again.
    pub(super) reports_all_slots: bool,
    /// 0-100 speed score.
    pub(super) speed_score: f64,
    /// Latest memory-pressure sample (0-100; lower means more free RAM). `None`
    /// when telemetry is unavailable.
    pub(super) memory_pressure: Option<f64>,
    /// RAM of the machine in GiB. `None` from an older daemon, and for a worker
    /// without telemetry.
    pub(super) memory_total_gib: Option<f64>,
    /// Measured free disk space (GB) on the build volume (or root fallback).
    pub(super) disk_free_gb: Option<f64>,
}

/// How retry candidate selection ranks eligible untried workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetrySelectionStrategy {
    /// Rank by RAM headroom, total slots, and speed (OOM / runtime faults).
    Capacity,
    /// Rank by immediate slot availability and free build-disk headroom first
    /// (prelaunch `RCH-E330` disk admission contention).
    DiskHeadroom,
}

impl WorkerCapacitySnapshot {
    fn from_status(worker: &WorkerStatusFromApi) -> Self {
        // Degraded workers remain schedulable in the daemon's lifecycle.
        // Excluding them here can exhaust remote retries even while the daemon
        // could admit the build, sending it back to the protected dispatcher.
        // Do not broaden this to "anything not unreachable": admin-disabled,
        // draining and pending-canary workers must remain out of normal retry.
        let healthy = (worker.status.eq_ignore_ascii_case("healthy")
            || worker.status.eq_ignore_ascii_case("degraded"))
            && !worker.circuit_state.eq_ignore_ascii_case("open")
            && worker.bypass.is_none();
        let pressure_critical = worker
            .pressure_state
            .as_deref()
            .is_some_and(|state| state.eq_ignore_ascii_case("critical"));
        Self {
            id: WorkerId::new(worker.id.clone()),
            healthy,
            pressure_critical,
            free_slots: worker.total_slots.saturating_sub(worker.used_slots),
            total_slots: worker.total_slots,
            reports_all_slots: worker.slots_held_elsewhere.is_some(),
            speed_score: worker.speed_score,
            memory_pressure: worker.pressure_memory_pressure,
            memory_total_gib: worker
                .memory_total_gib
                .filter(|gib| gib.is_finite() && *gib > 0.0),
            disk_free_gb: worker
                .pressure_build_disk_free_gb
                .or(worker.pressure_disk_free_gb)
                .filter(|gb| gb.is_finite() && *gb >= 0.0),
        }
    }

    /// Cores to request when the client, not the caller, names this worker.
    /// rchd refuses a named worker smaller than the request, so ask a smaller
    /// one for what rchd's capacity-degraded policy would reserve there: its
    /// free slots, or all of them once its current builds finish.
    pub(super) fn fitted_cores(&self, requested: u32) -> u32 {
        if self.total_slots >= requested {
            requested
        } else if self.free_slots > 0 {
            self.free_slots
        } else {
            self.total_slots
        }
    }

    /// Whether a process that needs this much cannot fit in the machine's RAM.
    pub(super) fn too_small_for(&self, process_bytes: u64) -> bool {
        self.memory_total_gib.is_some_and(|total| {
            total <= process_bytes as f64 / rch_common::BuildDiskBudget::GIB as f64
        })
    }

    /// RAM headroom proxy (higher is better). Unknown pressure is treated as a
    /// neutral midpoint so a worker with no telemetry neither dominates nor is
    /// unfairly penalized versus workers with known-good headroom.
    fn memory_headroom(&self) -> f64 {
        match self.memory_pressure {
            Some(pressure) => 100.0 - pressure,
            None => 50.0,
        }
    }

    /// Coarse RAM-headroom bucket (higher is better): healthy (or unknown) beats
    /// warning beats near-critical, regardless of machine size. This keeps an
    /// OOM retry off a large-but-memory-stressed box.
    fn headroom_bucket(&self) -> u8 {
        match self.memory_pressure {
            Some(pressure) if pressure >= CRITICAL_MEMORY_PRESSURE => 0,
            Some(pressure) if pressure >= WARNING_MEMORY_PRESSURE => 1,
            _ => 2,
        }
    }
}

/// Build capacity snapshots for every worker in a daemon status response.
pub(super) fn build_capacity_snapshots(
    status: &DaemonFullStatusResponse,
) -> Vec<WorkerCapacitySnapshot> {
    status
        .workers
        .iter()
        .map(WorkerCapacitySnapshot::from_status)
        .collect()
}

/// Order two candidates by capacity: `Greater` means the left worker is the
/// better retry target (bigger / more RAM headroom). Priority, most significant
/// first: RAM-headroom bucket, RAM of the machine, total slots (its size, if the
/// RAM is unknown), fine-grained memory headroom, free slots, then speed score.
/// Slots alone misled it: a worker lends some dispatchers only a few of them.
fn capacity_order(a: &WorkerCapacitySnapshot, b: &WorkerCapacitySnapshot) -> Ordering {
    // Whole GiB: machines of one size differ by some MiB.
    let ram = |worker: &WorkerCapacitySnapshot| worker.memory_total_gib.map(f64::round);
    a.headroom_bucket()
        .cmp(&b.headroom_bucket())
        .then_with(|| ram(a).partial_cmp(&ram(b)).unwrap_or(Ordering::Equal))
        .then_with(|| a.total_slots.cmp(&b.total_slots))
        .then_with(|| {
            a.memory_headroom()
                .partial_cmp(&b.memory_headroom())
                .unwrap_or(Ordering::Equal)
        })
        .then_with(|| a.free_slots.cmp(&b.free_slots))
        .then_with(|| {
            a.speed_score
                .partial_cmp(&b.speed_score)
                .unwrap_or(Ordering::Equal)
        })
}

/// Order two candidates for prelaunch disk-contention retry: prefer workers
/// with immediately available slots, then highest known build-disk free GB
/// (known free space beats unknown), then fall back to [`capacity_order`].
fn disk_headroom_order(a: &WorkerCapacitySnapshot, b: &WorkerCapacitySnapshot) -> Ordering {
    let a_has_slots = a.free_slots > 0;
    let b_has_slots = b.free_slots > 0;
    a_has_slots
        .cmp(&b_has_slots)
        .then_with(|| a.disk_free_gb.is_some().cmp(&b.disk_free_gb.is_some()))
        .then_with(|| match (a.disk_free_gb, b.disk_free_gb) {
            (Some(fa), Some(fb)) => fa.partial_cmp(&fb).unwrap_or(Ordering::Equal),
            _ => Ordering::Equal,
        })
        .then_with(|| capacity_order(a, b))
}

/// Pick the best *untried* worker to retry a failed build on — the one with the
/// most capacity / RAM headroom (see [`capacity_order`]).
///
/// Filtering:
/// * only healthy/degraded workers without an active bypass or open circuit,
/// * positive total capacity and non-critical pressure,
/// * never a worker already in `tried`,
/// * when `allowed` is non-empty (an explicit `RCH_WORKER(S)` pin), the
///   candidate must be within it — a retry must never escape the operator's pin.
///
/// Ties break on ascending worker id for determinism. Returns `None` when no
/// eligible untried worker remains (retries are exhausted).
/// A busy candidate is retained: this snapshot may precede a completion, and
/// the daemon's preferred-worker re-query owns the current slot decision.
#[cfg(test)]
pub(super) fn pick_bigger_worker(
    snapshots: &[WorkerCapacitySnapshot],
    tried: &[WorkerId],
    allowed: &[WorkerId],
) -> Option<WorkerId> {
    pick_retry_worker(snapshots, tried, allowed, RetrySelectionStrategy::Capacity)
        .map(|snapshot| snapshot.id.clone())
}

/// Pick the best *untried* eligible worker according to `strategy`.
pub(super) fn pick_retry_worker<'a>(
    snapshots: &'a [WorkerCapacitySnapshot],
    tried: &[WorkerId],
    allowed: &[WorkerId],
    strategy: RetrySelectionStrategy,
) -> Option<&'a WorkerCapacitySnapshot> {
    let mut best: Option<&WorkerCapacitySnapshot> = None;
    for candidate in snapshots {
        if !candidate.healthy || candidate.pressure_critical || candidate.total_slots == 0 {
            continue;
        }
        if tried.iter().any(|id| id == &candidate.id) {
            continue;
        }
        if !allowed.is_empty() && !allowed.iter().any(|id| id == &candidate.id) {
            continue;
        }
        best = match best {
            None => Some(candidate),
            Some(current) => {
                let ord = match strategy {
                    RetrySelectionStrategy::Capacity => capacity_order(candidate, current),
                    RetrySelectionStrategy::DiskHeadroom => disk_headroom_order(candidate, current),
                };
                match ord {
                    Ordering::Greater => Some(candidate),
                    Ordering::Less => Some(current),
                    // Deterministic tie-break: smaller id wins.
                    Ordering::Equal => {
                        if candidate.id.as_str() < current.id.as_str() {
                            Some(candidate)
                        } else {
                            Some(current)
                        }
                    }
                }
            }
        };
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_worker(id: &str, status: &str) -> WorkerStatusFromApi {
        // Exercise the real wire-to-snapshot boundary, not a hand-built
        // `healthy` flag that would miss the degraded-worker regression.
        serde_json::from_value(serde_json::json!({
            "id": id,
            "host": "worker.invalid",
            "user": "builder",
            "status": status,
            "circuit_state": "closed",
            "used_slots": 0,
            "total_slots": 32,
            "speed_score": 50.0,
            "last_error": null
        }))
        .unwrap()
    }

    #[test]
    fn degraded_worker_remains_a_remote_retry_after_the_healthy_worker_failed() {
        let snapshots: Vec<_> = [
            api_worker("failed", "healthy"),
            api_worker("remaining", "degraded"),
        ]
        .iter()
        .map(WorkerCapacitySnapshot::from_status)
        .collect();
        assert_eq!(
            pick_bigger_worker(&snapshots, &[WorkerId::new("failed")], &[]),
            Some(WorkerId::new("remaining"))
        );
    }

    #[test]
    fn retry_status_whitelist_preserves_admin_and_canary_boundaries() {
        for status in ["healthy", "degraded", "HEALTHY", "DeGrAdEd"] {
            let worker = api_worker("candidate", status);
            let snapshot = WorkerCapacitySnapshot::from_status(&worker);
            assert_eq!(
                pick_bigger_worker(&[snapshot], &[], &[]),
                Some(WorkerId::new("candidate")),
                "{status}"
            );
        }
        for status in [
            "disabled",
            "draining",
            "drained",
            "unreachable",
            "temporary_bypass",
            "recovered_pending_canary",
            "unknown",
            "",
        ] {
            let snapshot = WorkerCapacitySnapshot::from_status(&api_worker("candidate", status));
            assert_eq!(pick_bigger_worker(&[snapshot], &[], &[]), None, "{status}");
        }
    }

    #[test]
    fn degraded_workers_do_not_bypass_circuits_pressure_pins_or_retry_history() {
        let mut worker = api_worker("candidate", "degraded");
        let snapshot = WorkerCapacitySnapshot::from_status(&worker);
        assert_eq!(
            pick_bigger_worker(
                std::slice::from_ref(&snapshot),
                &[],
                &[WorkerId::new("candidate")]
            ),
            Some(WorkerId::new("candidate"))
        );
        assert_eq!(
            pick_bigger_worker(
                std::slice::from_ref(&snapshot),
                &[],
                &[WorkerId::new("other")]
            ),
            None
        );
        assert_eq!(
            pick_bigger_worker(&[snapshot], &[WorkerId::new("candidate")], &[]),
            None
        );
        for circuit in ["open", "OPEN"] {
            worker.circuit_state = circuit.into();
            let snapshot = WorkerCapacitySnapshot::from_status(&worker);
            assert_eq!(pick_bigger_worker(&[snapshot], &[], &[]), None);
        }
        worker.circuit_state = "closed".into();
        for pressure in ["critical", "CRITICAL"] {
            worker.pressure_state = Some(pressure.into());
            let snapshot = WorkerCapacitySnapshot::from_status(&worker);
            assert_eq!(pick_bigger_worker(&[snapshot], &[], &[]), None);
        }
    }

    #[test]
    fn an_active_bypass_record_vetoes_an_otherwise_eligible_status() {
        for status in ["healthy", "degraded"] {
            let mut worker = api_worker("candidate", status);
            let mut bypass = rch_common::BypassRecord::new(
                "candidate",
                "worker.invalid",
                "builder",
                rch_common::BypassFailureClass::DiskInodePressure,
                1,
            );
            for state in [
                rch_common::BypassState::TemporaryBypass,
                rch_common::BypassState::RecoveredPendingCanary,
            ] {
                bypass.state = state;
                worker.bypass = Some(bypass.clone());
                let snapshot = WorkerCapacitySnapshot::from_status(&worker);
                assert_eq!(pick_bigger_worker(&[snapshot], &[], &[]), None);
            }
        }
    }

    #[test]
    fn zero_capacity_is_excluded_but_busy_workers_can_be_rechecked_by_the_daemon() {
        let mut worker = api_worker("candidate", "degraded");
        worker.total_slots = 0;
        let snapshot = WorkerCapacitySnapshot::from_status(&worker);
        assert_eq!(pick_bigger_worker(&[snapshot], &[], &[]), None);
        worker.total_slots = 32;
        for used in [32, 40] {
            worker.used_slots = used;
            let snapshot = WorkerCapacitySnapshot::from_status(&worker);
            assert_eq!(snapshot.free_slots, 0);
            assert_eq!(
                pick_bigger_worker(&[snapshot], &[], &[]),
                Some(WorkerId::new("candidate"))
            );
        }
    }

    fn snap(
        id: &str,
        healthy: bool,
        total_slots: u32,
        free_slots: u32,
        memory_pressure: Option<f64>,
    ) -> WorkerCapacitySnapshot {
        WorkerCapacitySnapshot {
            id: WorkerId::new(id.to_string()),
            healthy,
            pressure_critical: false,
            free_slots,
            total_slots,
            reports_all_slots: false,
            speed_score: 50.0,
            memory_pressure,
            memory_total_gib: None,
            disk_free_gb: None,
        }
    }

    /// bd-4uo9p: hz2 lends 16 slots with 31 GiB of RAM, a machine with twice
    /// the RAM only 4.
    #[test]
    fn a_retry_goes_by_ram_and_not_by_the_slots_that_a_worker_lends() {
        let sized = |id: &str, slots, gib| WorkerCapacitySnapshot {
            memory_total_gib: gib,
            ..snap(id, true, slots, slots, Some(20.0))
        };
        let many_slots = sized("many-slots", 16, Some(30.6));
        let much_ram = sized("much-ram", 4, Some(58.9));
        let unmeasured = sized("unmeasured", 64, None);
        let pick = |snaps: &[WorkerCapacitySnapshot]| {
            pick_bigger_worker(snaps, &[], &[]).map(|id| id.to_string())
        };
        let mut snaps = vec![many_slots.clone(), much_ram.clone(), unmeasured.clone()];
        for _ in 0..snaps.len() {
            assert_eq!(pick(&snaps).as_deref(), Some("much-ram"));
            snaps.rotate_left(1);
        }
        // A few MiB more do not outweigh the slots.
        let twin = sized("twin", 8, Some(58.8));
        assert_eq!(pick(&[much_ram.clone(), twin]).as_deref(), Some("twin"));
        // Little free memory still comes first.
        let full = WorkerCapacitySnapshot {
            memory_pressure: Some(95.0),
            ..much_ram.clone()
        };
        assert_eq!(
            pick(&[full, many_slots.clone()]).as_deref(),
            Some("many-slots")
        );

        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        assert!(many_slots.too_small_for(31 * GIB));
        assert!(!many_slots.too_small_for(30 * GIB));
        assert!(!much_ram.too_small_for(31 * GIB));
        assert!(!unmeasured.too_small_for(u64::MAX), "nothing is known");
    }

    #[test]
    fn picks_the_bigger_machine_when_headroom_is_comparable() {
        // Both healthy headroom; the bigger machine (more total slots ~ more RAM)
        // is preferred for an OOM retry.
        let snaps = vec![
            snap("small", true, 8, 8, Some(20.0)),
            snap("big", true, 64, 4, Some(20.0)),
        ];
        let pick = pick_bigger_worker(&snaps, &[], &[]);
        assert_eq!(pick, Some(WorkerId::new("big")));
    }

    #[test]
    fn avoids_memory_stressed_worker_even_if_larger() {
        // A large box with warning-level memory pressure loses to a smaller box
        // with healthy RAM headroom — exactly what an OOM retry must do.
        let snaps = vec![
            snap("big_stressed", true, 128, 100, Some(88.0)),
            snap("small_healthy", true, 16, 16, Some(10.0)),
        ];
        let pick = pick_bigger_worker(&snaps, &[], &[]);
        assert_eq!(pick, Some(WorkerId::new("small_healthy")));
    }

    #[test]
    fn excludes_tried_and_unhealthy_and_critical_workers() {
        let mut critical = snap("critical", true, 256, 256, Some(99.0));
        critical.pressure_critical = true;
        let snaps = vec![
            snap("tried", true, 128, 128, Some(5.0)),
            snap("unhealthy", false, 128, 128, Some(5.0)),
            critical,
            snap("eligible", true, 32, 32, Some(30.0)),
        ];
        let pick = pick_bigger_worker(&snaps, &[WorkerId::new("tried")], &[]);
        assert_eq!(pick, Some(WorkerId::new("eligible")));
    }

    #[test]
    fn respects_the_allowed_pin() {
        // Even though "big" is larger, the operator pinned only "pinned".
        let snaps = vec![
            snap("big", true, 128, 128, Some(10.0)),
            snap("pinned", true, 16, 16, Some(10.0)),
        ];
        let pick = pick_bigger_worker(&snaps, &[], &[WorkerId::new("pinned")]);
        assert_eq!(pick, Some(WorkerId::new("pinned")));
    }

    #[test]
    fn returns_none_when_all_candidates_exhausted() {
        let snaps = vec![snap("only", true, 32, 32, Some(10.0))];
        let pick = pick_bigger_worker(&snaps, &[WorkerId::new("only")], &[]);
        assert_eq!(pick, None);
    }

    #[test]
    fn unknown_pressure_ranks_between_healthy_and_warning() {
        // total_slots equal; a known-healthy worker beats an unknown-pressure
        // worker, which in turn beats a warning-pressure worker.
        let snaps = vec![
            snap("warning", true, 32, 32, Some(85.0)),
            snap("unknown", true, 32, 32, None),
            snap("healthy", true, 32, 32, Some(5.0)),
        ];
        assert_eq!(
            pick_bigger_worker(&snaps, &[], &[]),
            Some(WorkerId::new("healthy"))
        );
        assert_eq!(
            pick_bigger_worker(&snaps, &[WorkerId::new("healthy")], &[]),
            Some(WorkerId::new("unknown"))
        );
    }

    #[test]
    fn ties_break_on_ascending_id() {
        let snaps = vec![
            snap("bbb", true, 32, 32, Some(10.0)),
            snap("aaa", true, 32, 32, Some(10.0)),
        ];
        assert_eq!(
            pick_bigger_worker(&snaps, &[], &[]),
            Some(WorkerId::new("aaa"))
        );
    }

    #[test]
    fn disk_headroom_strategy_prefers_highest_free_disk_and_available_slots() {
        let mut big_low_disk = snap("big-low-disk", true, 64, 32, Some(10.0));
        big_low_disk.disk_free_gb = Some(24.0);
        let mut smaller_high_disk = snap("smaller-high-disk", true, 8, 2, Some(25.0));
        smaller_high_disk.disk_free_gb = Some(135.0);
        let mut full_huge_disk = snap("full-huge-disk", true, 32, 0, Some(5.0));
        full_huge_disk.disk_free_gb = Some(250.0);
        let mut refused = snap("refused", true, 32, 8, Some(5.0));
        refused.disk_free_gb = Some(200.0);

        let snaps = vec![refused, big_low_disk, smaller_high_disk, full_huge_disk];
        // Excludes `refused`, prefers immediately available worker with most free disk
        // over both a bigger low-disk worker and a currently full worker.
        assert_eq!(
            pick_retry_worker(
                &snaps,
                &[WorkerId::new("refused")],
                &[],
                RetrySelectionStrategy::DiskHeadroom,
            )
            .map(|snapshot| snapshot.id.as_str()),
            Some("smaller-high-disk")
        );
        // Once idle workers are exhausted, still falls back to full high-disk worker
        // so the daemon can re-check current slot availability or queue.
        assert_eq!(
            pick_retry_worker(
                &snaps,
                &[
                    WorkerId::new("refused"),
                    WorkerId::new("smaller-high-disk"),
                    WorkerId::new("big-low-disk"),
                ],
                &[],
                RetrySelectionStrategy::DiskHeadroom,
            )
            .map(|snapshot| snapshot.id.as_str()),
            Some("full-huge-disk")
        );
    }
}
