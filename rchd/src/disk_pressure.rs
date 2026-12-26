//! Disk-pressure monitoring and ballast policy evaluation.
//!
//! This module computes normalized worker pressure states from daemon-visible
//! evidence and stores per-worker policy decisions for scheduler consumption.

#![allow(dead_code)] // Initial integration surface; additional consumers land in follow-on beads.

use crate::telemetry::TelemetryStore;
use crate::workers::{WorkerPool, WorkerState};
use anyhow::Context;
use rch_common::WorkerCapabilities;
use rch_telemetry::collect::disk::DiskTelemetry;
use rch_telemetry::protocol::ReceivedTelemetry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::time::interval;
use tracing::{debug, info, warn};

/// Normalized disk-pressure state used by scheduling and status surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureState {
    Healthy,
    Warning,
    Critical,
    TelemetryGap,
}

impl std::fmt::Display for PressureState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::TelemetryGap => "telemetry_gap",
        };
        write!(f, "{value}")
    }
}

/// Confidence score for pressure decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureConfidence {
    High,
    Medium,
    Low,
}

impl std::fmt::Display for PressureConfidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        };
        write!(f, "{value}")
    }
}

/// Policy decision stored on a worker for downstream scheduler consumption.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PressureAssessment {
    /// Normalized pressure state.
    pub state: PressureState,
    /// Confidence of the decision.
    pub confidence: PressureConfidence,
    /// Stable reason code for diagnostics and tests.
    pub reason_code: String,
    /// Name of policy rule that triggered the decision.
    pub policy_rule: String,
    /// Matched to the same observation as the readings and decision below.
    #[serde(skip_serializing_if = "rch_common::types::PressureMounts::is_empty")]
    pub pressure_mounts_v1: rch_common::types::PressureMounts,
    /// Free disk space in GB from worker capabilities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_gb: Option<f64>,
    /// Total disk space in GB from worker capabilities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_total_gb: Option<f64>,
    /// Free disk ratio (0.0-1.0) when both free+total are known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_ratio: Option<f64>,
    /// Free GB on the filesystem holding build trees, when the worker reports
    /// it separately from the tightest mount (GH #78). It sizes capacity, and
    /// when `/tmp` is the tightest mount it is also the disk the full pressure
    /// rules judge, while `/tmp` gets a free-space floor (GH #117).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_disk_free_gb: Option<f64>,
    /// Total GB of the filesystem reported in `build_disk_free_gb`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_disk_total_gb: Option<f64>,
    /// Disk I/O utilization percentage when telemetry is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_io_util_pct: Option<f64>,
    /// Retain the host-wide I/O stall sample for disk-only refreshes. The
    /// receipt time below bounds its lifetime just like memory pressure.
    #[serde(skip)]
    pub(crate) io_psi_full_avg60: Option<f64>,
    /// Memory pressure score when telemetry is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_pressure: Option<f64>,
    /// Age of last telemetry sample in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry_age_secs: Option<u64>,
    /// Whether telemetry sample is fresh per policy threshold.
    pub telemetry_fresh: bool,
    /// Retain the original sample time across disk-only reevaluations. Rounded
    /// public ages must not accumulate error or renew old memory/I/O evidence.
    #[serde(skip)]
    pub(crate) telemetry_received_at_unix_ms: Option<i64>,
    /// Epoch milliseconds when this policy decision was evaluated.
    pub evaluated_at_unix_ms: i64,
}

impl Default for PressureAssessment {
    fn default() -> Self {
        Self {
            state: PressureState::TelemetryGap,
            confidence: PressureConfidence::Low,
            reason_code: "pressure_not_evaluated".to_string(),
            policy_rule: "default_uninitialized".to_string(),
            disk_free_gb: None,
            disk_total_gb: None,
            disk_free_ratio: None,
            build_disk_free_gb: None,
            build_disk_total_gb: None,
            disk_io_util_pct: None,
            io_psi_full_avg60: None,
            memory_pressure: None,
            telemetry_age_secs: None,
            telemetry_fresh: false,
            telemetry_received_at_unix_ms: None,
            pressure_mounts_v1: Default::default(),
            evaluated_at_unix_ms: current_unix_ms(),
        }
    }
}

impl PressureAssessment {
    /// Whether this critical pressure ends when the builds behind it do. A full
    /// disk or `/tmp` stays full until somebody makes room.
    pub(crate) fn passes_by_itself(&self) -> bool {
        matches!(
            self.reason_code.as_str(),
            "memory_pressure_critical" | "io_stall_critical"
        )
    }

    /// For human diagnostics only. The protocol reason code remains stable.
    pub(crate) fn reason_with_mount(&self) -> std::borrow::Cow<'_, str> {
        match &self.pressure_mounts_v1.trigger {
            Some(mount) => format!("{} on {mount}", self.reason_code).into(),
            None => self.reason_code.as_str().into(),
        }
    }

    /// Fallback diagnostics when the admission gate has no cached verdict.
    pub(crate) fn critical_reason(&self) -> String {
        format!("critical pressure: {}", self.reason_with_mount())
    }

    /// Label the same sample as `capacity_disk`, independently of pressure.
    pub(crate) fn capacity_location(&self) -> String {
        let mount = if self.build_disk_free_gb.is_some() {
            &self.pressure_mounts_v1.build
        } else {
            &self.pressure_mounts_v1.tightest
        };
        mount
            .as_ref()
            .map_or_else(String::new, |m| format!(" on {m}"))
    }

    /// `(free_gb, total_gb, free_ratio)` of the disk that bounds how many
    /// builds fit: the build disk when reported, else the tightest mount.
    ///
    /// Pressure asks "is any mount a build touches about to fill?" and must
    /// include a small tmpfs `/tmp`. Capacity asks "how many build trees fit?"
    /// and must not: `/tmp` holds none of them (GH #78). Without a build-disk
    /// sample (an older `rch-wkr`) this is the tightest mount, the previous
    /// and more conservative behaviour.
    pub fn capacity_disk(&self) -> (Option<f64>, Option<f64>, Option<f64>) {
        match self.build_disk_free_gb {
            Some(free) => {
                let total = self.build_disk_total_gb;
                let ratio = total
                    .filter(|total| total.is_finite() && *total > 0.0)
                    .map(|total| (free / total).clamp(0.0, 1.0));
                (Some(free), total, ratio)
            }
            None => (self.disk_free_gb, self.disk_total_gb, self.disk_free_ratio),
        }
    }

    /// Free GB on the capacity disk; see [`Self::capacity_disk`].
    pub fn capacity_free_gb(&self) -> Option<f64> {
        self.capacity_disk().0
    }
}

/// The disk a build writes to, on a worker whose staging root has free space of
/// its own ([`rch_common::types::SeparateStagingDisk`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BuildDisk {
    Projects,
    Staging,
}

impl BuildDisk {
    /// An isolated build has the staging root as its whole namespace. Every
    /// other build uses the mirrored project roots.
    pub(crate) fn of(
        topology: &rch_common::SourceTopology,
        worker: &rch_common::WorkerConfig,
    ) -> Self {
        let staging = worker
            .remote_base
            .as_deref()
            .and_then(|root| rch_common::types::validate_worker_remote_base(root, None).ok());
        if staging
            .is_some_and(|root| root == topology.canonical_root && root == topology.alias_root)
        {
            Self::Staging
        } else {
            Self::Projects
        }
    }

    /// Whether builds on these disks take room from each other. They do unless
    /// both disks are known and differ.
    pub(crate) fn may_share(one: Option<Self>, other: Option<Self>) -> bool {
        one.zip(other).is_none_or(|(one, other)| one == other)
    }
}

/// The two halves of a report from a worker with two build disks.
#[derive(Debug, Clone, Copy)]
struct SeparateDisks {
    staging_gib: u64,
    /// Which of the ledger's rows belongs to the staging disk.
    staging_row: Option<usize>,
}

/// A live capability probe's capacity sample. This is never serialized or
/// refreshed by CPU telemetry, pressure reevaluation, or daemon restoration.
#[derive(Debug, Clone)]
pub struct DiskCapacityObservation {
    worker_id: String,
    /// On `disk` if that is set, otherwise the least of all build disks.
    free_gib: u64,
    projects_gib: u64,
    /// Present until the sample is reduced to one of the two disks.
    separate: Option<SeparateDisks>,
    /// The one disk that `free_gib` and `ledger` describe, if they do not
    /// describe the whole worker.
    disk: Option<BuildDisk>,
    observed_at: Instant,
    generation: u64,
    current_generation: Arc<AtomicU64>,
    /// Transport failures can be reported by historical owners without going
    /// through the current WorkerState. Bind that shared endpoint epoch too.
    transport_generation: u64,
    current_transport_generation: Arc<AtomicU64>,
    /// Free space that other dispatchers already hold in the worker's own
    /// disk ledger, as inferred from that worker's latest prelaunch refusal.
    /// Only admission charges it; footprint learning and pressure use the
    /// measured `free_gib`.
    withheld_gib: u64,
    /// The one disk of the refused build, if it was judged on one.
    withheld_on: Option<BuildDisk>,
    /// Advisory per-filesystem limits from the same probe and endpoint.
    /// Includes this daemon's running jobs as well as other dispatchers'.
    ledger: Vec<rch_common::types::BuildDiskReservation>,
    /// The shared Cargo cache's own filesystem, until this sample is reduced to
    /// a build that does not use it. It must hold a build's whole budget too,
    /// but it is no build disk: it counts neither as free space nor for cleanup.
    cargo_cache: Option<rch_common::types::BuildDiskReservation>,
    /// CPU slots from the same report, for every dispatcher's live builds.
    cpu: Option<rch_common::types::BuildCpuReservation>,
    /// RAM from the same report, for the live builds whose need is known.
    memory: Option<rch_common::types::BuildMemoryReservation>,
    /// Slots of this daemon's builds that ran there when the probe started.
    /// The report does not say whose builds it counts; the rest are others'.
    own_slots: u32,
    /// Target pools from the same report that no build of this daemon used
    /// there during the probe, so builds of other dispatchers do.
    pools_elsewhere: Vec<String>,
}

/// What a worker's ledger leaves of its CPUs (see
/// [`DiskCapacityObservation::ledger_cpu`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LedgerCpu {
    /// Slots the worker admits builds against, whoever launched them.
    pub capacity: u32,
    /// Slots other dispatchers' live builds hold.
    pub others: u32,
}

impl DiskCapacityObservation {
    pub(crate) fn from_capabilities(
        worker_id: String,
        capabilities: &WorkerCapabilities,
        generation: u64,
        current_generation: Arc<AtomicU64>,
        transport_generation: u64,
        current_transport_generation: Arc<AtomicU64>,
        observed_at: Instant,
    ) -> Option<Self> {
        // Pressure may describe /tmp instead of build storage. Older workers
        // without an explicit complete build-root sample cannot prove this
        // build budget, even if their generic disk report looks healthy.
        let (free, _) = capabilities.measured_build_disk_gb()?;
        // Worker df probes divide KiB by 1024²: these legacy *_gb fields
        // carry GiB. Round down rather than granting fractional headroom.
        let whole = |gib: f64| gib.floor() as u64;
        Some(Self {
            worker_id,
            free_gib: whole(free),
            projects_gib: whole(capabilities.build_disk_free_gb.unwrap_or(free)),
            separate: (capabilities.separate_staging_disk_v1)
                .zip(capabilities.staging_disk.as_ref())
                .and_then(|(separate, staging)| {
                    Some(SeparateDisks {
                        staging_gib: whole(staging.measured_gb()?.0),
                        staging_row: separate.reservation_row,
                    })
                }),
            disk: None,
            observed_at,
            generation,
            current_generation,
            transport_generation,
            current_transport_generation,
            withheld_gib: 0,
            withheld_on: None,
            ledger: capabilities.build_disk_reservations_v1.clone(),
            cargo_cache: capabilities.cargo_cache_disk_v1,
            cpu: capabilities
                .build_cpu_reservation_v1
                .filter(|cpu| cpu.capacity_slots > 0),
            memory: capabilities.build_memory_reservation_v1,
            own_slots: 0,
            pools_elsewhere: capabilities.build_overlay_pools_v1.clone(),
        })
    }

    /// Record what this daemon's own builds have in the report: their slots,
    /// and the target pools they used at any time during the probe.
    pub(crate) fn beside_own_builds(mut self, own_slots: u32, own_pools: &HashSet<String>) -> Self {
        self.own_slots = own_slots;
        self.pools_elsewhere
            .retain(|pool| !own_pools.contains(pool));
        self
    }

    /// Whether a build of another dispatcher uses this target pool's source
    /// folder on the worker, as far as its current report says (bd-ljbuy).
    pub(crate) fn pool_used_elsewhere(&self, worker_id: &str, pool: &str) -> bool {
        self.is_current(worker_id) && self.pools_elsewhere.iter().any(|used| used == pool)
    }

    /// The worker's CPU limit, only while this sample is its current,
    /// unexpired probe. Without one the daemon knows its own builds alone.
    ///
    /// A build of this daemon's that launched during the probe can be in the
    /// report but not in `own_slots`. It then counts twice until the next
    /// probe, as its disk budget does: a request may wait that long, but does
    /// not upload its source to a full worker.
    ///
    /// The other way round, a client reports `Execute` just before its last
    /// checks and the worker's own admission. A probe in between finds the
    /// build in `own_slots` but not in the report, so up to that many slots of
    /// other dispatchers' builds look free until a later probe. The worker
    /// then still refuses the launch, after the upload.
    pub(crate) fn ledger_cpu(&self, worker_id: &str) -> Option<LedgerCpu> {
        let cpu = self.cpu.filter(|_| self.is_current(worker_id))?;
        Some(LedgerCpu {
            capacity: cpu.capacity_slots,
            others: self.last_slots_elsewhere()?,
        })
    }

    /// Slots that other dispatchers' builds held when this report was taken,
    /// even if it is outdated by now. `None` if the worker does not count them.
    pub(crate) fn last_slots_elsewhere(&self) -> Option<u32> {
        let others = self
            .cpu?
            .reserved_slots
            .saturating_sub(self.own_slots.into());
        Some(u32::try_from(others).unwrap_or(u32::MAX))
    }

    /// The RAM that the worker's live builds leave, if its ledger would refuse
    /// a build that needs `bytes` beside them (bd-4uo9p). This daemon's own
    /// builds count too, so one that has just ended does until the next report.
    pub(crate) fn ram_left_if_short(&self, worker_id: &str, bytes: u64) -> Option<u64> {
        let ram = self.memory.filter(|_| self.is_current(worker_id))?;
        let left = ram.capacity_bytes.saturating_sub(ram.reserved_bytes);
        (ram.reserved_bytes > 0 && bytes > left).then_some(left)
    }

    /// This sample for a build that writes to `disk`. It stays whole if that is
    /// not known, or if the worker did not report its disks apart: such a build
    /// needs its room on the smaller one, beside everybody's reservations.
    pub(crate) fn on(mut self, disk: Option<BuildDisk>) -> Self {
        // An isolated build keeps its Cargo cache under the staging root.
        if disk == Some(BuildDisk::Staging) {
            self.cargo_cache = None;
        }
        let Some((separate, disk)) = self.separate.zip(disk) else {
            return self;
        };
        self.separate = None;
        self.disk = Some(disk);
        self.free_gib = match disk {
            BuildDisk::Projects => self.projects_gib,
            BuildDisk::Staging => separate.staging_gib,
        };
        if !BuildDisk::may_share(self.withheld_on, self.disk) {
            self.withheld_gib = 0;
        }
        let mut row = 0;
        self.ledger.retain(|_| {
            let on_staging = separate.staging_row == Some(row);
            row += 1;
            on_staging == (disk == BuildDisk::Staging)
        });
        self
    }

    /// This sample for a build of `command`. Only one that uses the shared Cargo
    /// cache needs room on the cache's filesystem; an unknown one counts there.
    pub(crate) fn for_command(self, command: Option<&str>) -> Self {
        if command.is_none_or(rch_common::uses_cargo_cache) {
            self
        } else {
            self.without_cargo_cache()
        }
    }

    /// This sample for a build that does not use the shared Cargo cache.
    pub(crate) fn without_cargo_cache(mut self) -> Self {
        self.cargo_cache = None;
        self
    }

    /// The one disk this sample was reduced to.
    pub(crate) fn disk(&self) -> Option<BuildDisk> {
        self.disk
    }

    /// The disk with less free space, if the worker reports two apart. The
    /// worker-wide figure of [`PressureAssessment::capacity_free_gb`] is its.
    pub(crate) fn smaller_disk(&self) -> Option<BuildDisk> {
        let staging_gib = self.separate?.staging_gib;
        Some(if staging_gib < self.projects_gib {
            BuildDisk::Staging
        } else {
            BuildDisk::Projects
        })
    }

    /// The admission view of this sample while its worker holds space on `disk`
    /// for builds this daemon does not own (see
    /// `WorkerState::admission_disk_capacity`).
    pub(crate) fn withholding(mut self, withheld_gib: u64, disk: Option<BuildDisk>) -> Self {
        self.withheld_gib = withheld_gib;
        self.withheld_on = disk;
        self
    }

    /// Whether the worker's ledger, which lists every dispatcher's live builds,
    /// leaves room on `disk` for one more of this size. The worker's own disk
    /// admission does the same sums. `None` if this report cannot tell: its
    /// probe did not start after `instant`, it is no longer current, or it has
    /// neither a CPU count nor a reservation. An idle ledger without a CPU count
    /// looks like a worker that reports none.
    pub(crate) fn ledger_has_room_since(
        &self,
        instant: Instant,
        growth_gib: u32,
        floor_gib: u64,
        disk: Option<BuildDisk>,
    ) -> Option<bool> {
        if self.cpu.is_none() && self.ledger.is_empty() {
            return None;
        }
        let build = DiskHeadroomAdmission {
            requested_gib: growth_gib,
            floor_gib,
            capacity: Some(self.clone().on(disk)),
            warm_policy: None,
        };
        match build.check_after_completion(&self.worker_id, 0, 0, Some(instant)) {
            Ok(()) => Some(true),
            Err(
                DiskHeadroomRejection::Insufficient { .. }
                | DiskHeadroomRejection::CargoCacheFull { .. },
            ) => Some(false),
            Err(DiskHeadroomRejection::Unknown | DiskHeadroomRejection::Stale) => None,
        }
    }

    fn generations_are_current(&self) -> bool {
        self.current_generation.load(Ordering::Acquire) == self.generation
            && self.current_transport_generation.load(Ordering::Acquire)
                == self.transport_generation
    }

    /// Whether this sample is `worker_id`'s current, unexpired probe.
    fn is_current(&self, worker_id: &str) -> bool {
        self.worker_id == worker_id
            && self.observed_at.elapsed()
                <= DiskPressurePolicyConfig::default().telemetry_stale_after
            && self.generations_are_current()
    }

    /// Free build-disk GiB, only while this sample is the worker's current,
    /// unexpired probe. Footprint learning must not start from stale space.
    pub(crate) fn current_free_gib(&self, worker_id: &str) -> Option<u64> {
        self.is_current(worker_id).then_some(self.free_gib)
    }

    /// Free GiB now, to compare with what a build's admission sample gave for
    /// `measured_on`. Nothing for a share: other hosts write there too, so less
    /// free space says nothing about one build's growth.
    pub(crate) fn current_free_gib_like(
        &self,
        worker_id: &str,
        measured_on: Option<BuildDisk>,
    ) -> Option<u64> {
        let whole = self.current_free_gib(worker_id)?;
        match measured_on {
            None => Some(whole),
            Some(BuildDisk::Projects) => Some(self.projects_gib),
            Some(BuildDisk::Staging) => None,
        }
    }

    pub(crate) fn observed_at(&self) -> Instant {
        self.observed_at
    }

    fn admission_free_gib(&self) -> u64 {
        self.ledger
            .iter()
            .map(|row| row.free_bytes / rch_common::BuildDiskBudget::GIB)
            .fold(self.free_gib, u64::min)
    }

    #[cfg(test)]
    pub(crate) fn fixture(worker_id: &str, free_gib: f64, age: Duration) -> Self {
        let mut sample = Self::from_capabilities(
            worker_id.to_owned(),
            &WorkerCapabilities {
                build_disk_free_gb: Some(free_gib),
                build_disk_total_gb: Some(free_gib.max(1.0)),
                ..Default::default()
            },
            1,
            Arc::new(AtomicU64::new(1)),
            1,
            Arc::new(AtomicU64::new(1)),
            Instant::now(),
        )
        .unwrap();
        sample.observed_at = Instant::now() - age;
        sample
    }
}

/// Guarded additional build space and the worker's reserve floor. Active
/// reservations remain whole even when observed free space has already fallen;
/// that conservative double counting avoids treating consumed bytes as a release.
#[derive(Debug, Clone, Default)]
pub struct DiskHeadroomAdmission {
    pub requested_gib: u32,
    /// Charge the largest active floor once for the worker, not once per job.
    pub floor_gib: u64,
    pub capacity: Option<DiskCapacityObservation>,
    /// The allowance may only be used after the worker matches a retained
    /// pool. This condition follows the reservation into durable ownership.
    pub warm_policy: Option<rch_common::BuildDiskWarmPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskHeadroomRejection {
    Unknown,
    Stale,
    Insufficient {
        free_gib: u64,
        required_gib: u64,
    },
    /// The build disk has room, but not the shared Cargo cache's filesystem.
    CargoCacheFull {
        free_gib: u64,
        required_gib: u64,
    },
}

/// Advisory waiting classification. Only `Available` can fund admission;
/// hypothetical capacity after other owners retire never releases their budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskHeadroomAvailability {
    Available,
    Reserved(DiskHeadroomRejection),
    AwaitingProbe(DiskHeadroomRejection),
    Unavailable(DiskHeadroomRejection),
}

impl DiskHeadroomAvailability {
    pub(crate) fn rejection(self) -> Option<DiskHeadroomRejection> {
        match self {
            Self::Available => None,
            Self::Reserved(reason) | Self::AwaitingProbe(reason) | Self::Unavailable(reason) => {
                Some(reason)
            }
        }
    }

    pub(crate) fn can_wait(self, existing_waiter: bool) -> bool {
        matches!(self, Self::Reserved(_))
            || (existing_waiter && matches!(self, Self::AwaitingProbe(_)))
    }

    /// This verdict for one disk, or that for another if a build gets room
    /// there sooner.
    pub(crate) fn or_sooner(self, other: Self) -> Self {
        let distance = |verdict: Self| match verdict {
            Self::Available => 0,
            Self::AwaitingProbe(_) => 1,
            Self::Reserved(_) => 2,
            Self::Unavailable(_) => 3,
        };
        if distance(other) < distance(self) {
            other
        } else {
            self
        }
    }
}

impl DiskHeadroomRejection {
    pub(crate) fn reason_code(self) -> &'static str {
        match self {
            Self::Unknown => "disk_headroom_unknown",
            Self::Stale => "disk_headroom_stale",
            Self::Insufficient { .. } | Self::CargoCacheFull { .. } => "disk_headroom_insufficient",
        }
    }
}

impl std::fmt::Display for DiskHeadroomRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("build disk headroom requires a valid live capacity sample and durable budget accounting"),
            Self::Stale => f.write_str("build disk headroom capacity sample expired, was superseded, or requires a probe after budget release"),
            Self::Insufficient { free_gib, required_gib } => write!(f, "build disk headroom requires {required_gib} GiB including active reservations and the reserve floor; worker reported {free_gib} GiB free"),
            Self::CargoCacheFull { free_gib, required_gib } => write!(f, "build disk headroom requires {required_gib} GiB including active reservations and the reserve floor also on the filesystem of the worker's shared Cargo cache (its $TMPDIR); worker reported {free_gib} GiB free there"),
        }
    }
}

impl DiskHeadroomAdmission {
    #[cfg(test)]
    pub(crate) fn check(
        &self,
        worker_id: &str,
        reserved_gib: u64,
    ) -> Result<(), DiskHeadroomRejection> {
        self.check_after_completion(worker_id, reserved_gib, 0, None)
    }

    /// Whether this worker's last sample, whatever its age, generation or
    /// completion fence, showed room for this request by itself. Never
    /// admission evidence: it only lets an existing waiter keep waiting for a
    /// fresh probe instead of being refused while that probe is late
    /// (bd-cdlw9).
    pub(crate) fn last_sample_fits_alone(&self, worker_id: &str) -> bool {
        self.capacity
            .as_ref()
            .filter(|sample| sample.worker_id == worker_id)
            .is_some_and(|sample| {
                u64::from(self.requested_gib)
                    .checked_add(self.floor_gib)
                    .is_some_and(|required| {
                        let gib = rch_common::BuildDiskBudget::GIB;
                        required <= sample.admission_free_gib()
                            && (sample.cargo_cache.as_ref())
                                .is_none_or(|row| required <= row.free_bytes / gib)
                    })
            })
    }

    /// The one disk this request is judged on, if not on the whole worker.
    pub(crate) fn disk(&self) -> Option<BuildDisk> {
        self.capacity.as_ref()?.disk()
    }

    /// Whether this request's sample is charged with room the worker holds
    /// for other dispatchers.
    pub(crate) fn charges_held_reservations(&self) -> bool {
        self.capacity.as_ref().is_some_and(|sample| {
            sample.withheld_gib > 0
                || !sample.ledger.is_empty()
                || (sample.cargo_cache.as_ref()).is_some_and(|row| row.reserved_bytes > 0)
        })
    }

    /// This request against the measured sample alone. Room held for other
    /// dispatchers expires, as this daemon's own reservations retire.
    pub(crate) fn without_held_reservations(&self) -> Self {
        let mut alone = self.clone();
        if let Some(sample) = &mut alone.capacity {
            // A smaller device remains small even after every owner leaves.
            sample.free_gib = sample.admission_free_gib();
            sample.withheld_gib = 0;
            sample.ledger.clear();
            if let Some(row) = &mut sample.cargo_cache {
                row.reserved_bytes = 0;
                row.floor_bytes = 0;
            }
        }
        alone
    }

    /// This request against the worker's ledger without `own_gib` of its
    /// reservations, those of this daemon's own builds.
    pub(crate) fn without_reservations_of(&self, own_gib: u64) -> Self {
        let own_bytes = own_gib.saturating_mul(rch_common::BuildDiskBudget::GIB);
        let mut others = self.clone();
        if let Some(sample) = &mut others.capacity {
            for row in sample.ledger.iter_mut().chain(&mut sample.cargo_cache) {
                row.reserved_bytes = row.reserved_bytes.saturating_sub(own_bytes);
            }
        }
        others
    }

    /// Releasing a budget does not imply its bytes became free. A new probe
    /// must start strictly after completion before its capacity can fund
    /// another build, including probes still in flight at completion.
    pub(crate) fn check_after_completion(
        &self,
        worker_id: &str,
        reserved_gib: u64,
        pending_gib: u64,
        capacity_after: Option<Instant>,
    ) -> Result<(), DiskHeadroomRejection> {
        if self.warm_policy.is_some_and(|policy| {
            !policy
                .valid_for_budget(u64::from(self.requested_gib) * rch_common::BuildDiskBudget::GIB)
        }) {
            return Err(DiskHeadroomRejection::Unknown);
        }
        if self.requested_gib == 0 && self.floor_gib == 0 {
            return Ok(());
        }
        let capacity = self
            .capacity
            .as_ref()
            .filter(|sample| sample.worker_id == worker_id)
            .ok_or(DiskHeadroomRejection::Unknown)?;
        if capacity.observed_at.elapsed()
            > DiskPressurePolicyConfig::default().telemetry_stale_after
            || !capacity.generations_are_current()
            || capacity_after.is_some_and(|cutoff| capacity.observed_at <= cutoff)
        {
            return Err(DiskHeadroomRejection::Stale);
        }
        // Space other dispatchers hold on the worker counts like this
        // daemon's own active reservations.
        //
        // What running builds have written is missing from the free space
        // already, so their budgets are charged without it. The report does not
        // say whose builds wrote how much. If it was others', this sum is too
        // small, but the ledger rows below and the worker's own admission,
        // which decides, charge each build what it may still write.
        let gib = u128::from(rch_common::BuildDiskBudget::GIB);
        let written_gib = (capacity.ledger.iter())
            .map(|row| row.written_bytes / rch_common::BuildDiskBudget::GIB)
            .min()
            .unwrap_or(0)
            .min(reserved_gib.saturating_sub(pending_gib));
        let required_gib = (reserved_gib - written_gib)
            .checked_add(u64::from(self.requested_gib))
            .and_then(|required| required.checked_add(self.floor_gib))
            .and_then(|required| required.checked_add(capacity.withheld_gib));
        let free_gib = capacity.admission_free_gib();
        if required_gib.is_none_or(|required| required > free_gib) {
            return Err(DiskHeadroomRejection::Insufficient {
                free_gib,
                required_gib: required_gib.unwrap_or(u64::MAX),
            });
        }
        // The worker has no dispatcher IDs. Its live total can already include
        // executing owners and the inferred hold above. Enforce both limits
        // independently, adding only unpublished local growth to the ledger.
        // Compare bytes before rounding so fractional budgets can fit exactly.
        let shortage = |row: &rch_common::types::BuildDiskReservation| {
            let floor = u128::from(row.floor_bytes).max(u128::from(self.floor_gib) * gib);
            let required = u128::from(row.reserved_bytes)
                + (u128::from(pending_gib) + u128::from(self.requested_gib)) * gib
                + floor;
            (required > u128::from(row.free_bytes)).then(|| {
                (
                    row.free_bytes / rch_common::BuildDiskBudget::GIB,
                    u64::try_from(required.div_ceil(gib)).unwrap_or(u64::MAX),
                )
            })
        };
        if let Some((free_gib, required_gib)) = capacity.ledger.iter().find_map(shortage) {
            return Err(DiskHeadroomRejection::Insufficient {
                free_gib,
                required_gib,
            });
        }
        // The worker's admission charges a build its whole budget here as well.
        // `pending_gib` can include builds that do not use the cache, until the
        // next report lists them.
        if let Some((free_gib, required_gib)) = capacity.cargo_cache.as_ref().and_then(shortage) {
            return Err(DiskHeadroomRejection::CargoCacheFull {
                free_gib,
                required_gib,
            });
        }
        Ok(())
    }
}

/// The build that cleanup keeps room for, by its growth in GiB. About 99 of
/// 100 builds measured from an empty output folder grew less (bd-xpan4.3).
/// Estimates for unmeasured builds are lower, but large projects with
/// measurements need this room too.
const LARGE_BUILD_GROWTH_GIB: f64 = 24.0;

/// Convert free disk into a concurrent-slot budget without changing the
/// operator's configured CPU ceiling. Existing reservations are tracked separately.
#[derive(Debug, Clone, Copy)]
pub struct DiskSlotPolicy {
    floor_gb: f64,
    gb_per_slot: f64,
}

impl From<&rch_common::SelectionConfig> for DiskSlotPolicy {
    fn from(config: &rch_common::SelectionConfig) -> Self {
        Self {
            floor_gb: config.min_free_gb.unwrap_or(0.0).max(0.0),
            gb_per_slot: if config.disk_gb_per_slot.is_finite() && config.disk_gb_per_slot > 0.0 {
                config.disk_gb_per_slot
            } else {
                rch_common::SelectionConfig::default().disk_gb_per_slot
            },
        }
    }
}

impl DiskSlotPolicy {
    /// Continuous disk credit, from zero at the reserve floor to full credit
    /// above 25% free (or one slot's budget above the floor on small disks).
    /// Missing measurements stay neutral; admission handles telemetry gaps.
    pub fn headroom(&self, pressure: &PressureAssessment) -> f64 {
        let (free_gb, total_gb, ratio) = pressure.capacity_disk();
        let ratio = ratio.filter(|ratio| ratio.is_finite() && (0.0..=1.0).contains(ratio));
        let Some(free_gb) = free_gb.filter(|free| free.is_finite()) else {
            return ratio.map_or(1.0, |ratio| (ratio / 0.25).clamp(0.0, 1.0));
        };
        if free_gb <= self.floor_gb {
            return 0.0;
        }
        let total_gb = total_gb
            .filter(|total| total.is_finite() && *total > 0.0)
            .or_else(|| {
                ratio
                    .filter(|ratio| *ratio > 0.0)
                    .map(|ratio| free_gb / ratio)
            })
            .filter(|total| total.is_finite());
        let comfort_gb = total_gb
            .map_or(0.0, |total| total * 0.25)
            .max(self.floor_gb + self.gb_per_slot);
        ((free_gb - self.floor_gb) / (comfort_gb - self.floor_gb)).clamp(0.0, 1.0)
    }

    pub fn effective_slots(&self, configured: u32, pressure: &PressureAssessment) -> u32 {
        let Some(free_gb) = pressure.capacity_free_gb().filter(|free| free.is_finite()) else {
            return configured;
        };
        let disk_slots = ((free_gb - self.floor_gb).max(0.0) / self.gb_per_slot).floor();
        configured.min(disk_slots as u32)
    }

    /// Free GiB a worker needs to admit a large build: this reserve floor plus
    /// the budget for [`LARGE_BUILD_GROWTH_GIB`], the sum disk admission
    /// charges (40 GiB with default settings). Below it the worker refuses
    /// such builds while still above the warning floor, so cleanup starts here.
    pub fn large_build_free_gib(&self) -> u64 {
        let growth = rch_common::BuildDiskBudget::growth_budget_gib(LARGE_BUILD_GROWTH_GIB);
        (self.floor_gb.ceil() as u64).saturating_add(u64::from(growth))
    }

    /// The same line on a worker that already runs builds: admission also
    /// charges everything the worker's ledger holds, whoever launched it.
    /// The rows name no filesystem, so with several of them take the lowest
    /// line. Eviction up to it can then free too little, never too much.
    pub(crate) fn large_build_room_gib(&self, sample: &DiskCapacityObservation) -> u64 {
        let gib = rch_common::BuildDiskBudget::GIB;
        let alone = self.large_build_free_gib();
        let floor_gib = self.floor_gb.ceil() as u64;
        sample
            .ledger
            .iter()
            .map(|row| {
                row.reserved_bytes
                    .saturating_add(row.floor_bytes.max(floor_gib.saturating_mul(gib)))
                    .div_ceil(gib)
                    .saturating_add(alone.saturating_sub(floor_gib))
            })
            .min()
            .unwrap_or(alone)
    }
}

/// Free GiB that a `/tmp` without build trees needs. Admission and bypass
/// recovery share it: a worker that admission accepts must be able to rejoin.
pub(crate) const TMP_CRITICAL_FREE_GB: f64 = 2.0;

/// Policy thresholds for pressure classification.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskPressurePolicyConfig {
    /// Poll cadence for monitor evaluations.
    pub poll_interval: Duration,
    /// Telemetry older than this is considered stale.
    pub telemetry_stale_after: Duration,
    /// Warning free-disk threshold.
    pub warning_free_gb: f64,
    /// Critical free-disk threshold.
    pub critical_free_gb: f64,
    /// Warning free-ratio threshold.
    pub warning_free_ratio: f64,
    /// Optional absolute cap on the warning ratio rule. Independent absolute
    /// floors, critical pressure and per-build admission remain enforced.
    pub warning_free_ratio_cap_gb: Option<f64>,
    /// Critical free-ratio threshold.
    pub critical_free_ratio: f64,
    /// When set, the critical ratio rule applies only at or below this many
    /// free GiB (`[selection] disk_critical_ratio_cap_gb`). The default cap
    /// avoids zeroing large disks with ample absolute capacity (bd-lnbuz).
    /// `None` explicitly retains the unconditional ratio rule.
    pub critical_free_ratio_cap_gb: Option<f64>,
    /// A `/tmp` that is the tightest mount but holds no build trees is
    /// Critical only below this many free GB; its ratio rules give at most
    /// Warning (GH #117).
    pub tmp_critical_free_gb: f64,
    /// Warning disk I/O saturation threshold.
    pub warning_disk_io_util_pct: f64,
    /// Critical disk I/O saturation threshold.
    pub critical_disk_io_util_pct: f64,
    /// Warning memory pressure threshold.
    pub warning_memory_pressure: f64,
    /// Critical memory pressure threshold.
    pub critical_memory_pressure: f64,
}

impl Default for DiskPressurePolicyConfig {
    fn default() -> Self {
        let selection = rch_common::SelectionConfig::default();
        Self {
            poll_interval: Duration::from_secs(30),
            telemetry_stale_after: Duration::from_secs(90),
            warning_free_gb: 25.0,
            critical_free_gb: 10.0,
            warning_free_ratio: selection.disk_warning_free_ratio,
            warning_free_ratio_cap_gb: selection.disk_warning_ratio_cap_gb,
            critical_free_ratio: selection.disk_critical_free_ratio,
            critical_free_ratio_cap_gb: selection.disk_critical_ratio_cap_gb,
            tmp_critical_free_gb: TMP_CRITICAL_FREE_GB,
            warning_disk_io_util_pct: 85.0,
            critical_disk_io_util_pct: 95.0,
            warning_memory_pressure: 80.0,
            critical_memory_pressure: 92.0,
        }
    }
}

static CONFIGURED_POLICY: std::sync::OnceLock<Arc<DiskPressurePolicyStore>> =
    std::sync::OnceLock::new();

/// One reloadable policy shared by the monitor, capability publication and
/// admission. The source path is frozen at startup, like workers.toml.
struct DiskPressurePolicyStore {
    policy: std::sync::RwLock<DiskPressurePolicyConfig>,
    source_path: Option<PathBuf>,
}

impl DiskPressurePolicyStore {
    fn new(policy: DiskPressurePolicyConfig, source_path: Option<PathBuf>) -> Self {
        Self {
            policy: std::sync::RwLock::new(policy),
            source_path,
        }
    }

    fn snapshot(&self) -> DiskPressurePolicyConfig {
        self.policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn reload(&self) -> anyhow::Result<bool> {
        let Some(path) = &self.source_path else {
            return Ok(false);
        };
        // Serialize the read as well as publication so a slow old reload
        // cannot overwrite a newer configuration snapshot.
        let mut current = self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let contents = match std::fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A config file is optional on first-run installations. Its
                // removal during an editor's atomic replacement must not reset
                // an already installed policy either.
                return Ok(false);
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Could not reload disk pressure policy from {}",
                        path.display()
                    )
                });
            }
        };
        let config: rch_common::RchConfig = toml::from_str(&contents).with_context(|| {
            format!("Invalid disk pressure configuration in {}", path.display())
        })?;
        DiskPressurePolicyConfig::validate_selection(&config.selection).with_context(|| {
            format!("Retaining disk pressure policy; invalid {}", path.display())
        })?;
        let next = DiskPressurePolicyConfig::from_selection(&config.selection);
        if *current == next {
            return Ok(false);
        }
        info!(
            warning_free_ratio = next.warning_free_ratio,
            warning_free_ratio_cap_gb = ?next.warning_free_ratio_cap_gb,
            critical_free_ratio = next.critical_free_ratio,
            critical_free_ratio_cap_gb = ?next.critical_free_ratio_cap_gb,
            "Reloaded disk pressure policy; existing observations will be re-evaluated"
        );
        *current = next;
        Ok(true)
    }
}

impl DiskPressurePolicyConfig {
    /// The default policy with the operator's `[selection]` disk overrides.
    /// An invalid ratio keeps the default. An invalid cap fails safe to the
    /// stricter unconditional ratio rule, and both cases are logged.
    pub fn from_selection(selection: &rch_common::SelectionConfig) -> Self {
        let mut policy = Self::default();
        let warning = selection.disk_warning_free_ratio;
        let critical = selection.disk_critical_free_ratio;
        // Validate the pair together: an invalid warning override must never
        // silently make a previously valid critical override less protective.
        if warning.is_finite()
            && critical.is_finite()
            && critical > 0.0
            && warning > 0.0
            && warning < 1.0
            && warning > critical
        {
            policy.warning_free_ratio = warning;
        } else {
            tracing::warn!(
                warning,
                critical,
                "ignoring selection.disk_warning_free_ratio outside (critical ratio, 1)"
            );
        }
        policy.warning_free_ratio_cap_gb = match selection.disk_warning_ratio_cap_gb {
            Some(cap) if cap.is_finite() && cap >= policy.warning_free_gb => Some(cap),
            Some(cap) => {
                tracing::warn!(
                    cap,
                    "invalid selection.disk_warning_ratio_cap_gb; using the stricter uncapped warning rule (cap must be finite and at least warning_free_gb)"
                );
                None
            }
            None => None,
        };
        let ratio = selection.disk_critical_free_ratio;
        if ratio.is_finite() && ratio > 0.0 && ratio < policy.warning_free_ratio {
            policy.critical_free_ratio = ratio;
        } else {
            tracing::warn!(
                ratio,
                "ignoring selection.disk_critical_free_ratio outside (0, warning ratio)"
            );
        }
        policy.critical_free_ratio_cap_gb = match selection.disk_critical_ratio_cap_gb {
            Some(cap) if cap.is_finite() && cap >= policy.critical_free_gb => Some(cap),
            Some(cap) => {
                tracing::warn!(
                    cap,
                    "invalid selection.disk_critical_ratio_cap_gb; using the stricter uncapped ratio rule (cap must be finite and at least critical_free_gb)"
                );
                None
            }
            None => None,
        };
        policy
    }

    fn validate_selection(selection: &rch_common::SelectionConfig) -> anyhow::Result<()> {
        let warning = selection.disk_warning_free_ratio;
        let critical = selection.disk_critical_free_ratio;
        anyhow::ensure!(
            warning.is_finite()
                && critical.is_finite()
                && critical > 0.0
                && critical < warning
                && warning < 1.0,
            "selection disk ratios must satisfy 0 < disk_critical_free_ratio < disk_warning_free_ratio < 1"
        );
        for (name, cap, floor) in [
            (
                "disk_warning_ratio_cap_gb",
                selection.disk_warning_ratio_cap_gb,
                25.0,
            ),
            (
                "disk_critical_ratio_cap_gb",
                selection.disk_critical_ratio_cap_gb,
                10.0,
            ),
        ] {
            anyhow::ensure!(
                cap.is_none_or(|cap| cap.is_finite() && cap >= floor),
                "selection.{name} must be finite and at least {floor} GiB, or uncapped"
            );
        }
        Ok(())
    }

    /// Install the daemon's policy and freeze its reload source at startup.
    pub fn install(policy: Self, source_path: Option<PathBuf>) {
        let _ = CONFIGURED_POLICY.set(Arc::new(DiskPressurePolicyStore::new(policy, source_path)));
    }

    /// The installed policy, or the default before startup installs one.
    pub fn configured() -> Self {
        CONFIGURED_POLICY
            .get()
            .map(|store| store.snapshot())
            .unwrap_or_default()
    }

    pub fn configured_path() -> Option<&'static Path> {
        CONFIGURED_POLICY
            .get()
            .and_then(|store| store.source_path.as_deref())
    }

    /// A failed reload leaves the previously installed policy intact.
    pub fn reload_configured() -> anyhow::Result<bool> {
        CONFIGURED_POLICY
            .get()
            .map_or(Ok(false), |store| store.reload())
    }
}

/// An unchanged non-healthy verdict is logged again at most this often per
/// worker; any change of state, confidence or reason logs at once. Logging
/// every 30 s poll of six critical workers wrote ~480 WARN lines an hour on css.
const STEADY_PRESSURE_LOG_INTERVAL: Duration = Duration::from_secs(600);

/// The verdict last logged for a worker, and when.
type LoggedVerdict = (PressureState, PressureConfidence, String, Instant);

/// Background monitor that computes and stores pressure assessments on workers.
pub struct DiskPressureMonitor {
    pool: WorkerPool,
    telemetry: Arc<TelemetryStore>,
    policy: Arc<DiskPressurePolicyStore>,
    /// Receives build-disk probes for footprint learning (bd-wv746).
    history: Option<Arc<crate::history::BuildHistory>>,
    /// Each worker's last logged verdict. Compared here rather than with the
    /// worker's stored assessment, which capability refreshes also rewrite.
    last_logged: std::sync::Mutex<std::collections::HashMap<String, LoggedVerdict>>,
}

impl DiskPressureMonitor {
    /// Create a new monitor.
    pub fn new(
        pool: WorkerPool,
        telemetry: Arc<TelemetryStore>,
        config: DiskPressurePolicyConfig,
    ) -> Self {
        Self {
            pool,
            telemetry,
            policy: Arc::new(DiskPressurePolicyStore::new(config, None)),
            history: None,
            last_logged: std::sync::Mutex::default(),
        }
    }

    /// Production monitors follow the same live policy as worker admission.
    /// Explicit policies in isolated monitors and tests remain independent.
    #[must_use]
    pub fn with_configured_policy(mut self) -> Self {
        if let Some(policy) = CONFIGURED_POLICY.get() {
            self.policy = policy.clone();
        }
        self
    }

    /// Log a changed verdict now, and an unchanged non-healthy one once per
    /// [`STEADY_PRESSURE_LOG_INTERVAL`].
    fn decision_log_due(&self, worker_id: &str, next: &PressureAssessment, now: Instant) -> bool {
        let mut last = self
            .last_logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = match last.get(worker_id) {
            None => next.state != PressureState::Healthy,
            Some((state, confidence, reason, logged)) => {
                (*state, *confidence, reason.as_str())
                    != (next.state, next.confidence, next.reason_code.as_str())
                    || next.state != PressureState::Healthy
                        && now.saturating_duration_since(*logged) >= STEADY_PRESSURE_LOG_INTERVAL
            }
        };
        if due {
            last.insert(
                worker_id.to_owned(),
                (next.state, next.confidence, next.reason_code.clone(), now),
            );
        }
        due
    }

    /// Feed each worker's current build-disk probe to running builds there.
    #[must_use]
    pub fn with_build_history(mut self, history: Arc<crate::history::BuildHistory>) -> Self {
        self.history = Some(history);
        self
    }

    /// Start periodic pressure evaluation.
    pub fn start(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = interval(self.policy.snapshot().poll_interval);
            loop {
                ticker.tick().await;
                if let Err(e) = self.evaluate_once().await {
                    warn!("Disk pressure monitor cycle failed: {e}");
                }
            }
        })
    }

    async fn evaluate_once(&self) -> anyhow::Result<()> {
        let workers = self.pool.all_workers().await;
        let mut worst_level: Option<rch_common::disk_pressure_report::PressureLevel> = None;
        for worker in workers {
            if let Some(assessment) = self.evaluate_worker(worker).await {
                let (verdict, confidence) = telemetry_freshness_sample(&assessment);
                rch_telemetry::remediation::record_telemetry_freshness(verdict, confidence);
                let level = pressure_level_for_state(assessment.state);
                worst_level = Some(match worst_level {
                    Some(prev) => worse_pressure_level(prev, level),
                    None => level,
                });
            }
        }
        if let Some(level) = worst_level {
            rch_telemetry::remediation::set_disk_pressure(
                rch_common::disk_pressure_report::DiskRootKind::TargetRoot,
                level,
            );
        }
        Ok(())
    }

    async fn evaluate_worker(&self, worker: Arc<WorkerState>) -> Option<PressureAssessment> {
        let endpoint = worker.endpoint_snapshot().await;
        // This evaluation is local. Keep its observations and publication on
        // one endpoint, so a retarget cannot inherit an old pressure verdict.
        let _endpoint_guard = worker.lock_current_endpoint(&endpoint).await?;
        let worker_id = endpoint.config.id.to_string();
        if let Some(history) = &self.history
            && let Some(sample) = worker.disk_capacity_observation().await
        {
            history.observe_build_sample(&worker_id, &sample);
        }
        let capabilities = worker.capabilities().await;
        let telemetry = self.telemetry.latest_for_endpoint(&endpoint);
        let next =
            evaluate_pressure_policy(&capabilities, telemetry.as_ref(), &self.policy.snapshot());
        worker.set_pressure_assessment(next.clone()).await;
        if let Some(memory) = telemetry
            .as_ref()
            .map(|entry| &entry.telemetry.memory)
            .filter(|memory| memory.total_gb.is_finite() && memory.total_gb > 0.0)
        {
            worker.set_memory(Some(crate::workers::WorkerMemory {
                total_gib: memory.total_gb,
                available_gib: Some(memory.available_gb)
                    .filter(|free| next.telemetry_fresh && free.is_finite()),
            }));
        }

        if self.decision_log_due(&worker_id, &next, Instant::now()) {
            let disk_free_gb = next.disk_free_gb.unwrap_or(-1.0);
            let disk_total_gb = next.disk_total_gb.unwrap_or(-1.0);
            let disk_free_ratio = next.disk_free_ratio.unwrap_or(-1.0);
            let disk_io_util_pct = next.disk_io_util_pct.unwrap_or(-1.0);
            let io_psi_full_avg60 = next.io_psi_full_avg60.unwrap_or(-1.0);
            let memory_pressure = next.memory_pressure.unwrap_or(-1.0);
            // -1 = "never received", consistent with the other unknown-value
            // sentinels above (previously u64::MAX, which rendered as
            // 18446744073709551615 in logs/status).
            let telemetry_age_secs = next
                .telemetry_age_secs
                .and_then(|age| i64::try_from(age).ok())
                .unwrap_or(-1);

            match next.state {
                PressureState::Critical => warn!(
                    worker = %worker_id,
                    pressure_state = %next.state,
                    confidence = %next.confidence,
                    reason_code = %next.reason_code,
                    policy_rule = %next.policy_rule,
                    disk_free_gb,
                    disk_total_gb,
                    disk_free_ratio,
                    disk_io_util_pct,
                    io_psi_full_avg60,
                    memory_pressure,
                    telemetry_age_secs,
                    "Disk pressure policy decision"
                ),
                PressureState::Warning | PressureState::TelemetryGap => info!(
                    worker = %worker_id,
                    pressure_state = %next.state,
                    confidence = %next.confidence,
                    reason_code = %next.reason_code,
                    policy_rule = %next.policy_rule,
                    disk_free_gb,
                    disk_total_gb,
                    disk_free_ratio,
                    disk_io_util_pct,
                    io_psi_full_avg60,
                    memory_pressure,
                    telemetry_age_secs,
                    "Disk pressure policy decision"
                ),
                PressureState::Healthy => debug!(
                    worker = %worker_id,
                    pressure_state = %next.state,
                    confidence = %next.confidence,
                    reason_code = %next.reason_code,
                    policy_rule = %next.policy_rule,
                    disk_free_gb,
                    disk_total_gb,
                    disk_free_ratio,
                    disk_io_util_pct,
                    io_psi_full_avg60,
                    memory_pressure,
                    telemetry_age_secs,
                    "Disk pressure policy decision"
                ),
            }
        }
        Some(next)
    }
}

fn pressure_level_for_state(
    state: PressureState,
) -> rch_common::disk_pressure_report::PressureLevel {
    use rch_common::disk_pressure_report::PressureLevel;
    match state {
        PressureState::Healthy => PressureLevel::Ok,
        PressureState::TelemetryGap => PressureLevel::Unknown,
        PressureState::Warning => PressureLevel::Warning,
        PressureState::Critical => PressureLevel::Critical,
    }
}

fn worse_pressure_level(
    current: rch_common::disk_pressure_report::PressureLevel,
    candidate: rch_common::disk_pressure_report::PressureLevel,
) -> rch_common::disk_pressure_report::PressureLevel {
    if rch_telemetry::remediation::pressure_rank(candidate)
        > rch_telemetry::remediation::pressure_rank(current)
    {
        candidate
    } else {
        current
    }
}

fn telemetry_freshness_sample(
    assessment: &PressureAssessment,
) -> (rch_common::telemetry_freshness::FreshnessVerdict, f64) {
    use rch_common::telemetry_freshness::FreshnessVerdict;
    let base_confidence = match assessment.confidence {
        PressureConfidence::High => 1.0,
        PressureConfidence::Medium => 0.7,
        PressureConfidence::Low => 0.3,
    };
    if assessment.telemetry_age_secs.is_none() {
        (FreshnessVerdict::Unknown, 0.0)
    } else if assessment.telemetry_fresh {
        (FreshnessVerdict::Fresh, base_confidence)
    } else {
        (FreshnessVerdict::Stale, base_confidence.min(0.3))
    }
}

// Be conservative about withholding a whole worker. At this level all
// non-idle tasks are stalled on I/O for at least half the rolling minute.
// A busy device or an isolated 10-second spike alone is insufficient.
const CRITICAL_IO_PSI_FULL_AVG60: f64 = 50.0;

/// Evaluate pressure policy from capabilities + latest telemetry.
pub fn evaluate_pressure_policy(
    capabilities: &WorkerCapabilities,
    latest: Option<&ReceivedTelemetry>,
    config: &DiskPressurePolicyConfig,
) -> PressureAssessment {
    let memory_pressure = latest.map(|entry| entry.telemetry.memory.admission_pressure());
    let (disk_io_util_pct, io_psi_full_avg60) = latest
        .and_then(|entry| entry.telemetry.disk.as_ref())
        .map_or((None, None), |disk| {
            build_io_evidence(capabilities, disk, config)
        });
    evaluate_pressure_with_metrics(
        capabilities,
        latest.map(|entry| entry.received_at.timestamp_millis()),
        true,
        disk_io_util_pct,
        io_psi_full_avg60,
        memory_pressure,
        config,
    )
}

/// The drive utilization and the I/O stall that count for builds. Utilization
/// is that of the drives below the build folders if the worker names them,
/// else that of the busiest drive. The kernel measures a stall for the whole
/// host, so leave it out when a drive that no build uses explains it.
fn build_io_evidence(
    capabilities: &WorkerCapabilities,
    disk: &DiskTelemetry,
    config: &DiskPressurePolicyConfig,
) -> (Option<f64>, Option<f64>) {
    let is_pct = |pct: &f64| (0.0..=100.0).contains(pct);
    let stall = disk.io_psi_full_avg60.filter(is_pct);
    // The worker looks at its default project roots and staging folder. Others
    // that this daemon has configured can lie on a drive it did not look at.
    let default_roots = rch_common::SourceTopology::from_policy(&Default::default());
    let covers_builds = capabilities
        .staging_disk
        .as_ref()
        .is_none_or(|staging| staging.root == rch_common::types::default_remote_base())
        && capabilities
            .projects_root_topology
            .as_ref()
            .is_none_or(|roots| *roots == default_roots);
    let Some(drives) = disk
        .drive_utilization
        .filter(|drives| covers_builds && is_pct(&drives.build_pct) && is_pct(&drives.other_pct))
    else {
        return (Some(disk.max_io_utilization_pct), stall);
    };
    // Utilization covers a fraction of a second, the stall a whole minute. A
    // stalling build drive can look idle for that moment, so an idle one alone
    // proves nothing: another drive has to be saturated at the same time.
    let another_drive_stalls = drives.build_pct < CRITICAL_IO_PSI_FULL_AVG60
        && drives.other_pct >= config.critical_disk_io_util_pct;
    (
        Some(drives.build_pct),
        stall.filter(|_| !another_drive_stalls),
    )
}

/// Reevaluate a new disk probe against the retained, still-fresh memory/I/O
/// evidence. A disk recovery must retire the old disk verdict immediately,
/// without erasing a memory/I/O refusal or renewing telemetry freshness.
pub(crate) fn refresh_pressure_policy(
    capabilities: &WorkerCapabilities,
    previous: &PressureAssessment,
    config: &DiskPressurePolicyConfig,
) -> PressureAssessment {
    let received_at = previous.telemetry_received_at_unix_ms.or_else(|| {
        // Assessments created without an original timestamp still must not
        // renew their evidence. Derive it once from the recorded age.
        let age_ms = i64::try_from(previous.telemetry_age_secs?.checked_mul(1_000)?).ok()?;
        previous.evaluated_at_unix_ms.checked_sub(age_ms)
    });
    let mut next = evaluate_pressure_with_metrics(
        capabilities,
        received_at,
        previous.telemetry_fresh,
        previous.disk_io_util_pct,
        previous.io_psi_full_avg60,
        previous.memory_pressure,
        config,
    );
    if next.telemetry_fresh
        && next.reason_code == "disk_metrics_unavailable"
        && previous.state == PressureState::Critical
    {
        // A failed disk probe is not evidence of recovery. In particular it
        // must not erase a still-fresh I/O refusal that depended on headroom.
        next.state = previous.state;
        next.confidence = previous.confidence;
        next.reason_code.clone_from(&previous.reason_code);
        next.policy_rule.clone_from(&previous.policy_rule);
    }
    next
}

fn evaluate_pressure_with_metrics(
    capabilities: &WorkerCapabilities,
    telemetry_received_at_unix_ms: Option<i64>,
    freshness_permitted: bool,
    disk_io_util_pct: Option<f64>,
    io_psi_full_avg60: Option<f64>,
    memory_pressure: Option<f64>,
    config: &DiskPressurePolicyConfig,
) -> PressureAssessment {
    let evaluated_at_unix_ms = current_unix_ms();
    let telemetry_age_secs = telemetry_received_at_unix_ms
        .map(|received_at| evaluated_at_unix_ms.saturating_sub(received_at).max(0) as u64 / 1_000);
    let telemetry_fresh = freshness_permitted
        && telemetry_age_secs.is_some_and(|age| age <= config.telemetry_stale_after.as_secs());
    let disk_free_gb = capabilities.disk_free_gb;
    let disk_total_gb = capabilities.disk_total_gb;
    let disk_free_ratio = match (disk_free_gb, disk_total_gb) {
        (Some(free), Some(total)) if total > 0.0 && free.is_finite() => {
            Some((free / total).clamp(0.0, 1.0))
        }
        _ => None,
    };
    // A zero-total or non-finite build sample is a failed probe; drop it so
    // capacity falls back to the tightest mount instead of trusting junk.
    let (mut build_disk_free_gb, mut build_disk_total_gb) = match (
        capabilities.build_disk_free_gb,
        capabilities.build_disk_total_gb,
    ) {
        (Some(free), Some(total)) if free.is_finite() && total.is_finite() && total > 0.0 => {
            (Some(free.max(0.0)), Some(total))
        }
        _ => (None, None),
    };
    // Older workers only reported the lowest-ratio mount and the build
    // mount. Different readings identify `/tmp` as the lowest-ratio mount.
    // Keep that inference as a fallback for workers without a valid explicit
    // `/tmp` reading, but do not rely on it: a 2 GB tmpfs with 1 GB free is
    // below its absolute safety floor even when a roomy build disk has a
    // lower free ratio. Both mounts need independent policy decisions.
    let tmp_is_tightest = matches!(
        (disk_free_gb, disk_total_gb, build_disk_free_gb, build_disk_total_gb),
        (Some(free), Some(total), Some(build_free), Some(build_total))
            if (free, total) != (build_free, build_total)
    );
    let (judged_free_gb, judged_total_gb, judged_free_ratio) = if tmp_is_tightest {
        let ratio = build_disk_free_gb
            .zip(build_disk_total_gb)
            .map(|(free, total)| (free / total).clamp(0.0, 1.0));
        (build_disk_free_gb, build_disk_total_gb, ratio)
    } else {
        (disk_free_gb, disk_total_gb, disk_free_ratio)
    };
    let tmp_sample = match (
        capabilities.tmp_disk_free_gb,
        capabilities.tmp_disk_total_gb,
    ) {
        (Some(free), Some(total)) if free.is_finite() && total.is_finite() && total > 0.0 => {
            Some((free.max(0.0), (free / total).clamp(0.0, 1.0)))
        }
        _ if tmp_is_tightest => disk_free_gb.zip(disk_free_ratio),
        _ => None,
    };

    // A zero or non-finite reading is a failed probe, not a full disk: it
    // must not classify as critical via a defaulted 0.0 ratio.
    let verdict = if judged_free_ratio.is_none()
        || judged_total_gb.is_some_and(|total| !total.is_finite())
    {
        if telemetry_fresh
            && memory_pressure.is_some_and(|pressure| pressure >= config.critical_memory_pressure)
        {
            // Missing disk data cannot make independent, fresh evidence
            // of dangerous memory pressure disappear.
            (
                PressureState::Critical,
                PressureConfidence::High,
                "memory_pressure_critical".to_string(),
                "memory_pressure>=critical_memory_pressure".to_string(),
            )
        } else {
            (
                PressureState::TelemetryGap,
                PressureConfidence::Low,
                "disk_metrics_unavailable".to_string(),
                "fail_open_missing_disk_metrics".to_string(),
            )
        }
    } else if telemetry_fresh {
        classify_with_fresh_telemetry(
            judged_free_gb.unwrap_or_default(),
            judged_total_gb.unwrap_or_default(),
            judged_free_ratio.unwrap_or_default(),
            disk_io_util_pct,
            memory_pressure,
            config,
        )
    } else {
        classify_without_fresh_telemetry(
            judged_free_gb.unwrap_or_default(),
            judged_total_gb.unwrap_or_default(),
            judged_free_ratio.unwrap_or_default(),
            config,
        )
    };
    // Keep the source alongside each candidate so ties obey the same rule as
    // the verdict itself. An absolute /tmp floor can outrank the lowest ratio.
    let mounts = &capabilities.disk_mounts_v1;
    let tightest = capabilities.tightest_disk_mount();
    let projects = mounts.projects.as_deref().filter(|m| m.is_valid());
    let staging_mount = mounts.staging.as_deref().filter(|m| m.is_valid());
    let verdict = (verdict, if tmp_is_tightest { projects } else { tightest });
    let verdict = match tmp_sample {
        Some((tmp_free_gb, tmp_free_ratio)) => worse_verdict(
            verdict,
            (
                classify_tmp_mount(tmp_free_gb, tmp_free_ratio, telemetry_fresh, config),
                mounts.tmp.as_deref().filter(|m| m.is_valid()),
            ),
        ),
        _ => verdict,
    };
    // Staging can be a third filesystem. Its absolute and ratio thresholds
    // must both be enforced, without reinterpreting a differing sample as
    // `/tmp` or letting a low-ratio, roomy canonical volume hide it.
    let verdict = if let Some(staging) = &capabilities.staging_disk {
        let mut staging_verdict = match staging.measured_gb() {
            Some(_) if capabilities.measured_build_disk_gb().is_none() => (
                PressureState::Critical,
                PressureConfidence::Low,
                "build_disk_unavailable".to_string(),
                "required_build_roots_unmeasured".to_string(),
            ),
            Some((free, total)) if telemetry_fresh => classify_with_fresh_telemetry(
                free,
                total,
                free / total,
                disk_io_util_pct,
                memory_pressure,
                config,
            ),
            Some((free, total)) => {
                classify_without_fresh_telemetry(free, total, free / total, config)
            }
            None => (
                PressureState::Critical,
                PressureConfidence::Low,
                "staging_disk_unavailable".to_string(),
                "required_staging_root_unmeasured".to_string(),
            ),
        };
        staging_verdict.3 = format!("staging_root={:?}; {}", staging.root, staging_verdict.3);
        worse_verdict(verdict, (staging_verdict, staging_mount))
    } else {
        verdict
    };

    // PSI describes the whole host. A roomy disk (or a failed capacity
    // probe) cannot disprove a fresh stall. Preserve a more specific
    // critical disk or memory reason when both rules reject the worker.
    let (verdict, source) = match io_psi_full_avg60 {
        Some(pct) if telemetry_fresh && pct >= CRITICAL_IO_PSI_FULL_AVG60 => worse_verdict(
            verdict,
            (
                (
                    PressureState::Critical,
                    PressureConfidence::High,
                    "io_stall_critical".to_string(),
                    format!("io_psi_full_avg60={pct:.2} >= {CRITICAL_IO_PSI_FULL_AVG60}"),
                ),
                None,
            ),
        ),
        _ => verdict,
    };

    let (state, confidence, reason_code, mut policy_rule) = verdict;
    // Host-wide memory and IO signals do not implicate any particular disk.
    let trigger = match reason_code.as_str() {
        "disk_free_below_critical_gb"
        | "disk_ratio_below_critical"
        | "disk_io_saturated_with_low_headroom"
        | "disk_free_below_warning_gb"
        | "disk_ratio_below_warning"
        | "disk_critical_without_fresh_telemetry"
        | "disk_warning_without_telemetry"
        | "tmp_free_below_floor"
        | "tmp_ratio_below_warning" => source,
        _ => None,
    };
    if let Some(mount) = trigger {
        policy_rule.push_str(&format!(", mount={mount}"));
    }

    // Explain why a low percentage did not zero this worker. The existing
    // status and capabilities surfaces already carry this rule, so operators
    // can inspect the effective cap without inferring it from slot counts.
    if state != PressureState::Critical
        && judged_free_ratio.is_some_and(|ratio| ratio <= config.critical_free_ratio)
        && let (Some(free), Some(cap)) = (judged_free_gb, config.critical_free_ratio_cap_gb)
        && free > cap
    {
        policy_rule.push_str(&format!(
            "; critical ratio capped: disk_free_gb={free} > selection.disk_critical_ratio_cap_gb={cap}"
        ));
    }

    if capabilities.staging_disk.is_some() {
        (build_disk_free_gb, build_disk_total_gb) = capabilities
            .measured_build_disk_gb()
            .map_or((None, None), |(free, total)| (Some(free), Some(total)));
    }
    let build_mount = build_disk_free_gb.and_then(|_| capabilities.build_disk_mount());

    PressureAssessment {
        state,
        confidence,
        reason_code,
        policy_rule,
        pressure_mounts_v1: rch_common::types::PressureMounts {
            tightest: tightest.cloned().map(Box::new),
            build: build_mount.cloned().map(Box::new),
            trigger: trigger.cloned().map(Box::new),
        },
        disk_free_gb,
        disk_total_gb,
        disk_free_ratio,
        build_disk_free_gb,
        build_disk_total_gb,
        disk_io_util_pct,
        io_psi_full_avg60,
        memory_pressure,
        telemetry_age_secs,
        telemetry_fresh,
        telemetry_received_at_unix_ms,
        evaluated_at_unix_ms,
    }
}

/// Whether the absolute free-GB thresholds are meaningful for this
/// filesystem. A mount whose TOTAL size is in the same ballpark as the
/// thresholds (e.g. a half-of-RAM tmpfs /tmp reported as the worst mount)
/// can never satisfy `free > warning_free_gb`, so the absolute rules would
/// pin it at warning/critical forever even when it is nearly empty. Such
/// small filesystems are judged by the ratio rules alone; anything at least
/// twice the warning threshold gets the full rule set.
fn absolute_gb_thresholds_apply(disk_total_gb: f64, config: &DiskPressurePolicyConfig) -> bool {
    disk_total_gb >= 2.0 * config.warning_free_gb
}

type Verdict = (PressureState, PressureConfidence, String, String);

/// `/tmp` (GH #117) is Critical below an absolute safety floor, and its ratio
/// rules give at most Warning. The reason codes and measured values name
/// `/tmp` so every surface shows which mount drove the verdict, even when
/// the legacy tightest sample describes the build disk.
fn classify_tmp_mount(
    tmp_free_gb: f64,
    tmp_free_ratio: f64,
    telemetry_fresh: bool,
    config: &DiskPressurePolicyConfig,
) -> Verdict {
    let confidence = if telemetry_fresh {
        PressureConfidence::High
    } else {
        PressureConfidence::Medium
    };
    if tmp_free_gb < config.tmp_critical_free_gb {
        return (
            PressureState::Critical,
            confidence,
            "tmp_free_below_floor".to_string(),
            format!(
                "tmp_free_gb<tmp_critical_free_gb; /tmp free_gb={tmp_free_gb} < floor_gb={}",
                config.tmp_critical_free_gb
            ),
        );
    }
    if warning_ratio_breached(tmp_free_gb, tmp_free_ratio, config) {
        return (
            PressureState::Warning,
            confidence,
            "tmp_ratio_below_warning".to_string(),
            format!(
                "tmp_free_ratio<={}; warning_ratio_cap_gb={:?}; /tmp free_gb={tmp_free_gb}, free_ratio={tmp_free_ratio}",
                config.warning_free_ratio, config.warning_free_ratio_cap_gb
            ),
        );
    }
    (
        PressureState::Healthy,
        PressureConfidence::High,
        "pressure_healthy".to_string(),
        "all_pressure_rules_within_threshold".to_string(),
    )
}

/// The more severe of two verdicts; on a tie the first (build disk) is kept.
fn worse_verdict<T>(first: (Verdict, T), second: (Verdict, T)) -> (Verdict, T) {
    let rank = |state: &PressureState| match state {
        PressureState::Healthy => 0,
        PressureState::TelemetryGap => 1,
        PressureState::Warning => 2,
        PressureState::Critical => 3,
    };
    let ((first_state, ..), _) = &first;
    let ((second_state, ..), _) = &second;
    if rank(second_state) > rank(first_state) {
        second
    } else {
        first
    }
}

/// The critical ratio rule, bounded by the optional absolute cap.
fn critical_ratio_breached(
    disk_free_gb: f64,
    disk_free_ratio: f64,
    config: &DiskPressurePolicyConfig,
) -> bool {
    disk_free_ratio <= config.critical_free_ratio
        && config
            .critical_free_ratio_cap_gb
            .is_none_or(|cap| disk_free_gb <= cap)
}

fn critical_ratio_rule(config: &DiskPressurePolicyConfig) -> String {
    match config.critical_free_ratio_cap_gb {
        Some(cap) => format!(
            "disk_free_ratio<={} && disk_free_gb<={cap} (selection.disk_critical_ratio_cap_gb={cap})",
            config.critical_free_ratio
        ),
        None => format!(
            "disk_free_ratio<={} (selection.disk_critical_ratio_cap_gb=uncapped)",
            config.critical_free_ratio
        ),
    }
}

fn warning_ratio_breached(
    disk_free_gb: f64,
    disk_free_ratio: f64,
    config: &DiskPressurePolicyConfig,
) -> bool {
    disk_free_ratio <= config.warning_free_ratio
        && config
            .warning_free_ratio_cap_gb
            .is_none_or(|cap| disk_free_gb <= cap)
}

fn warning_ratio_rule(config: &DiskPressurePolicyConfig) -> String {
    match config.warning_free_ratio_cap_gb {
        Some(cap) => format!(
            "disk_free_ratio<={} && disk_free_gb<={cap} (selection.disk_warning_ratio_cap_gb={cap})",
            config.warning_free_ratio
        ),
        None => format!(
            "disk_free_ratio<={} (selection.disk_warning_ratio_cap_gb=uncapped)",
            config.warning_free_ratio
        ),
    }
}

fn classify_with_fresh_telemetry(
    disk_free_gb: f64,
    disk_total_gb: f64,
    disk_free_ratio: f64,
    disk_io_util_pct: Option<f64>,
    memory_pressure: Option<f64>,
    config: &DiskPressurePolicyConfig,
) -> (PressureState, PressureConfidence, String, String) {
    let absolute_gb = absolute_gb_thresholds_apply(disk_total_gb, config);
    if absolute_gb && disk_free_gb <= config.critical_free_gb {
        return (
            PressureState::Critical,
            PressureConfidence::High,
            "disk_free_below_critical_gb".to_string(),
            "disk_free_gb<=critical_free_gb".to_string(),
        );
    }
    if critical_ratio_breached(disk_free_gb, disk_free_ratio, config) {
        return (
            PressureState::Critical,
            PressureConfidence::High,
            "disk_ratio_below_critical".to_string(),
            critical_ratio_rule(config),
        );
    }
    if disk_io_util_pct
        .map(|util| {
            util >= config.critical_disk_io_util_pct
                && (!absolute_gb || disk_free_gb <= config.warning_free_gb)
        })
        .unwrap_or(false)
    {
        return (
            PressureState::Critical,
            PressureConfidence::High,
            "disk_io_saturated_with_low_headroom".to_string(),
            "disk_io>=critical && disk_free_gb<=warning_free_gb".to_string(),
        );
    }
    if memory_pressure
        .map(|pressure| pressure >= config.critical_memory_pressure)
        .unwrap_or(false)
    {
        return (
            PressureState::Critical,
            PressureConfidence::High,
            "memory_pressure_critical".to_string(),
            "memory_pressure>=critical_memory_pressure".to_string(),
        );
    }

    if absolute_gb && disk_free_gb <= config.warning_free_gb {
        return (
            PressureState::Warning,
            PressureConfidence::High,
            "disk_free_below_warning_gb".to_string(),
            "disk_free_gb<=warning_free_gb".to_string(),
        );
    }
    if warning_ratio_breached(disk_free_gb, disk_free_ratio, config) {
        return (
            PressureState::Warning,
            PressureConfidence::High,
            "disk_ratio_below_warning".to_string(),
            warning_ratio_rule(config),
        );
    }
    if disk_io_util_pct
        .map(|util| util >= config.warning_disk_io_util_pct)
        .unwrap_or(false)
    {
        return (
            PressureState::Warning,
            PressureConfidence::High,
            "disk_io_high".to_string(),
            "disk_io>=warning_disk_io_util_pct".to_string(),
        );
    }
    if memory_pressure
        .map(|pressure| pressure >= config.warning_memory_pressure)
        .unwrap_or(false)
    {
        return (
            PressureState::Warning,
            PressureConfidence::High,
            "memory_pressure_warning".to_string(),
            "memory_pressure>=warning_memory_pressure".to_string(),
        );
    }

    (
        PressureState::Healthy,
        PressureConfidence::High,
        "pressure_healthy".to_string(),
        "all_pressure_rules_within_threshold".to_string(),
    )
}

fn classify_without_fresh_telemetry(
    disk_free_gb: f64,
    disk_total_gb: f64,
    disk_free_ratio: f64,
    config: &DiskPressurePolicyConfig,
) -> (PressureState, PressureConfidence, String, String) {
    let absolute_gb = absolute_gb_thresholds_apply(disk_total_gb, config);
    if absolute_gb && disk_free_gb <= config.critical_free_gb {
        return (
            PressureState::Critical,
            PressureConfidence::Medium,
            "disk_critical_without_fresh_telemetry".to_string(),
            "disk_free_gb<=critical_free_gb; without_fresh_telemetry".to_string(),
        );
    }
    if critical_ratio_breached(disk_free_gb, disk_free_ratio, config) {
        return (
            PressureState::Critical,
            PressureConfidence::Medium,
            "disk_critical_without_fresh_telemetry".to_string(),
            format!("{}; without_fresh_telemetry", critical_ratio_rule(config)),
        );
    }
    if (absolute_gb && disk_free_gb <= config.warning_free_gb)
        || warning_ratio_breached(disk_free_gb, disk_free_ratio, config)
    {
        return (
            PressureState::Warning,
            PressureConfidence::Medium,
            "disk_warning_without_fresh_telemetry".to_string(),
            "disk_warning_threshold_without_telemetry".to_string(),
        );
    }

    (
        PressureState::TelemetryGap,
        PressureConfidence::Low,
        "telemetry_unavailable".to_string(),
        "fail_open_telemetry_gap".to_string(),
    )
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use rch_telemetry::collect::cpu::{CpuTelemetry, LoadAverage};
    use rch_telemetry::collect::disk::{DiskMetrics, DriveUtilization};
    use rch_telemetry::collect::memory::{MemoryInfo, MemoryPressureStall, MemoryTelemetry};
    use rch_telemetry::protocol::{TelemetrySource, WorkerTelemetry};

    /// Cleanup must aim at the free space admission asks for, not below it.
    #[test]
    fn large_build_room_is_the_least_free_space_admission_accepts() {
        use rch_common::types::BuildDiskReservation;
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;

        let policy = DiskSlotPolicy::from(&rch_common::SelectionConfig::default());
        let mut sample = DiskCapacityObservation::fixture("worker", 500.0, Duration::ZERO);
        assert_eq!(policy.large_build_room_gib(&sample), 40);
        for (reserved_bytes, floor_bytes, room) in [
            (0, 0, 40),
            (50 * GIB, 4 * GIB, 90),
            (25 * GIB + 1, 15 * GIB, 71),
        ] {
            let mut row = BuildDiskReservation {
                free_bytes: room * GIB,
                reserved_bytes,
                floor_bytes,
                written_bytes: 0,
            };
            sample.ledger = vec![row];
            assert_eq!(policy.large_build_room_gib(&sample), room);
            let admitted = |row| {
                let mut capacity = sample.clone();
                capacity.ledger = vec![row];
                DiskHeadroomAdmission {
                    requested_gib: 30,
                    floor_gib: 10,
                    capacity: Some(capacity),
                    warm_policy: None,
                }
                .check("worker", 0)
                .is_ok()
            };
            assert!(admitted(row), "{room}");
            row.free_bytes -= GIB;
            assert!(!admitted(row), "{room}");
        }
        // Which row belongs to the mirrors is unknown, so the lower one counts.
        sample.ledger.push(BuildDiskReservation {
            free_bytes: 0,
            reserved_bytes: 5 * GIB,
            floor_bytes: 0,
            written_bytes: 0,
        });
        assert_eq!(policy.large_build_room_gib(&sample), 45);
    }

    #[test]
    fn disk_reservations_bound_each_filesystem_without_inflating_pressure_or_stacking_holds() {
        use rch_common::types::BuildDiskReservation;
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;

        let mut sample =
            DiskCapacityObservation::fixture("worker", 42.0, Duration::ZERO).withholding(12, None);
        sample.ledger = vec![
            BuildDiskReservation {
                free_bytes: 42 * GIB,
                reserved_bytes: 12 * GIB,
                floor_bytes: 4 * GIB,
                written_bytes: 0,
            },
            BuildDiskReservation {
                free_bytes: 60 * GIB + 1,
                reserved_bytes: 25 * GIB + 1,
                floor_bytes: 15 * GIB,
                written_bytes: 0,
            },
        ];
        let request = |sample: &DiskCapacityObservation| DiskHeadroomAdmission {
            requested_gib: 20,
            floor_gib: 10,
            capacity: Some(sample.clone()),
            warm_policy: None,
        };
        // Both devices fit exactly. Only the larger of the two floors applies
        // on each, and the previous refusal may describe the same 12 GiB.
        assert_eq!(request(&sample).check("worker", 0), Ok(()));
        sample.ledger[1].free_bytes -= 1;
        assert_eq!(
            request(&sample).check("worker", 0),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 60,
                required_gib: 61
            })
        );
        assert_eq!(sample.current_free_gib("worker"), Some(42));
        let disk = request(&sample);
        assert!(disk.charges_held_reservations());
        assert!(disk.without_held_reservations().check("worker", 0).is_ok());
        sample.ledger[1].free_bytes = 30 * GIB - 1;
        let small = request(&sample);
        assert!(!small.last_sample_fits_alone("worker"));
        assert!(
            small
                .without_held_reservations()
                .check("worker", 0)
                .is_err()
        );
        sample.ledger[1].free_bytes = u64::MAX;
        sample.ledger[1].reserved_bytes = u64::MAX;
        assert!(request(&sample).check("worker", 0).is_err());
        sample.ledger.clear();
        assert!(request(&sample).check("worker", 0).is_ok());
        // A legacy probe must still charge the inferred hold in full.
        assert!(request(&sample).check("worker", 1).is_err());
    }

    #[test]
    fn the_sooner_of_two_disks_decides_whether_a_worker_can_take_a_build() {
        use DiskHeadroomAvailability::{Available, AwaitingProbe, Reserved, Unavailable};
        let full = DiskHeadroomRejection::Insufficient {
            free_gib: 1,
            required_gib: 11,
        };
        let from_soonest = [
            Available,
            AwaitingProbe(DiskHeadroomRejection::Stale),
            Reserved(full),
            Unavailable(full),
        ];
        for (at, sooner) in from_soonest.into_iter().enumerate() {
            for later in &from_soonest[at..] {
                assert_eq!(sooner.or_sooner(*later), sooner);
                assert_eq!(later.or_sooner(sooner), sooner);
            }
        }
    }

    /// bd-xpan4.1: a running build with 20 GiB has written 15 of them, so
    /// 25 of the 40 GiB it started with are free and it may take 5 more.
    #[test]
    fn what_running_builds_have_written_is_not_charged_a_second_time() {
        use rch_common::types::BuildDiskReservation;
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;

        let row = |written: u64| BuildDiskReservation {
            free_bytes: 25 * GIB,
            reserved_bytes: (20 - written) * GIB,
            floor_bytes: 10 * GIB,
            written_bytes: written * GIB,
        };
        let check = |rows: &[BuildDiskReservation], requested_gib, reserved, pending| {
            let mut sample = DiskCapacityObservation::fixture("worker", 25.0, Duration::ZERO);
            sample.ledger = rows.to_vec();
            DiskHeadroomAdmission {
                requested_gib,
                floor_gib: 10,
                capacity: Some(sample),
                warm_policy: None,
            }
            .check_after_completion("worker", reserved, pending, None)
        };
        let short = |required_gib| {
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 25,
                required_gib,
            })
        };
        assert_eq!(check(&[row(15)], 10, 20, 0), Ok(()));
        assert_eq!(check(&[row(15)], 11, 20, 0), short(26));
        // An older worker does not say what was written.
        assert_eq!(check(&[row(0)], 10, 20, 0), short(40));
        // This daemon's build has not started, so the bytes are another's.
        assert_eq!(check(&[row(15)], 10, 20, 20), short(40));
        // One of its two builds started. The other is charged in full.
        assert_eq!(check(&[row(15)], 1, 24, 14), short(30));
        // A second filesystem on which nothing was written.
        assert_eq!(check(&[row(15), row(0)], 10, 20, 0), short(40));
    }

    #[test]
    fn disk_budget_completion_requires_strictly_newer_probe_start() {
        let sample = DiskCapacityObservation::fixture("worker", 100.0, Duration::ZERO);
        let observed_at = sample.observed_at;
        let disk = DiskHeadroomAdmission {
            requested_gib: 80,
            floor_gib: 0,
            warm_policy: None,
            capacity: Some(sample),
        };
        for cutoff in [observed_at, observed_at + Duration::from_nanos(1)] {
            assert_eq!(
                disk.check_after_completion("worker", 0, 0, Some(cutoff)),
                Err(DiskHeadroomRejection::Stale)
            );
        }
        assert!(
            disk.check_after_completion(
                "worker",
                0,
                0,
                Some(observed_at - Duration::from_nanos(1)),
            )
            .is_ok()
        );
        assert!(
            DiskHeadroomAdmission::default()
                .check_after_completion("worker", u64::MAX, 0, Some(observed_at))
                .is_ok()
        );
    }

    #[test]
    fn declared_disk_budget_requires_valid_recent_same_worker_capacity() {
        let admission = |free, age| DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: Some(DiskCapacityObservation::fixture("worker", free, age)),
        };
        assert!(matches!(
            admission(51.0, Duration::ZERO).check("worker", 0),
            Err(DiskHeadroomRejection::Insufficient { .. })
        ));
        assert!(admission(64.0, Duration::ZERO).check("worker", 0).is_ok());
        assert!(admission(64.9, Duration::ZERO).check("worker", 1).is_err());
        assert!(admission(80.0, Duration::ZERO).check("worker", 16).is_ok());
        assert!(admission(80.0, Duration::ZERO).check("worker", 17).is_err());
        assert_eq!(
            admission(80.0, Duration::from_secs(91)).check("worker", 0),
            Err(DiskHeadroomRejection::Stale)
        );
        assert_eq!(
            admission(80.0, Duration::ZERO).check("other", 0),
            Err(DiskHeadroomRejection::Unknown)
        );
        assert!(
            admission(80.0, Duration::ZERO)
                .check("worker", u64::MAX)
                .is_err()
        );
        assert!(
            DiskHeadroomAdmission::default()
                .check("worker", u64::MAX)
                .is_ok()
        );
        assert_eq!(
            DiskHeadroomAdmission {
                requested_gib: 1,
                floor_gib: 0,
                warm_policy: None,
                capacity: None
            }
            .check("worker", 0),
            Err(DiskHeadroomRejection::Unknown)
        );
        let snapshot = admission(80.0, Duration::ZERO);
        snapshot
            .capacity
            .as_ref()
            .unwrap()
            .current_generation
            .fetch_add(1, Ordering::Release);
        assert_eq!(
            snapshot.check("worker", 0),
            Err(DiskHeadroomRejection::Stale)
        );
    }

    #[test]
    fn declared_disk_budget_revocation_invalidates_already_cloned_capacity() {
        for shared_transport in [false, true] {
            let sample = DiskCapacityObservation::fixture("worker", 30.0, Duration::ZERO);
            let cloned = sample.clone();
            let admission = DiskHeadroomAdmission {
                requested_gib: 20,
                floor_gib: 10,
                warm_policy: None,
                capacity: Some(sample.clone()),
            };
            assert_eq!(cloned.current_free_gib("worker"), Some(30));
            assert!(admission.check("worker", 0).is_ok());

            // Either a worker-local disconnect or a historical owner's shared
            // transport failure must invalidate every already-issued clone.
            let generation = if shared_transport {
                &sample.current_transport_generation
            } else {
                &sample.current_generation
            };
            generation.fetch_add(1, Ordering::AcqRel);
            for revoked in [&sample, &cloned] {
                assert_eq!(revoked.current_free_gib("worker"), None);
            }
            assert_eq!(
                admission.check("worker", 0),
                Err(DiskHeadroomRejection::Stale),
                "shared_transport={shared_transport}"
            );
        }
    }

    #[test]
    fn declared_disk_budget_needs_new_epoch_sample_after_recovery() {
        let caps = WorkerCapabilities {
            build_disk_free_gb: Some(30.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        for shared_transport in [false, true] {
            let old = DiskCapacityObservation::fixture("worker", 30.0, Duration::ZERO);
            let old_admission = DiskHeadroomAdmission {
                requested_gib: 20,
                floor_gib: 10,
                warm_policy: None,
                capacity: Some(old.clone()),
            };
            let generation = if shared_transport {
                &old.current_transport_generation
            } else {
                &old.current_generation
            };
            generation.fetch_add(1, Ordering::AcqRel);

            // Publication after revocation cannot refresh a probe's captured
            // epoch, even if it constructs the observation at a later instant.
            let delayed = DiskCapacityObservation::from_capabilities(
                "worker".into(),
                &caps,
                old.generation,
                Arc::clone(&old.current_generation),
                old.transport_generation,
                Arc::clone(&old.current_transport_generation),
                Instant::now(),
            )
            .unwrap();
            assert_eq!(delayed.current_free_gib("worker"), None);
            assert_eq!(
                DiskHeadroomAdmission {
                    capacity: Some(delayed),
                    ..old_admission.clone()
                }
                .check("worker", 0),
                Err(DiskHeadroomRejection::Stale)
            );

            let fresh = DiskCapacityObservation::from_capabilities(
                "worker".into(),
                &caps,
                old.current_generation.load(Ordering::Acquire),
                Arc::clone(&old.current_generation),
                old.current_transport_generation.load(Ordering::Acquire),
                Arc::clone(&old.current_transport_generation),
                Instant::now(),
            )
            .unwrap();
            assert_eq!(fresh.current_free_gib("worker"), Some(30));
            let recovered = DiskHeadroomAdmission {
                capacity: Some(fresh),
                ..old_admission.clone()
            };
            assert!(recovered.check("worker", 0).is_ok());
            assert_eq!(
                recovered.check("worker", 1),
                Err(DiskHeadroomRejection::Insufficient {
                    free_gib: 30,
                    required_gib: 31,
                })
            );
            assert_eq!(old.current_free_gib("worker"), None);
            assert_eq!(
                old_admission.check("worker", 0),
                Err(DiskHeadroomRejection::Stale)
            );
        }
    }

    #[test]
    fn declared_disk_budget_rejects_invalid_or_partial_build_sample() {
        for (free, total) in [
            (None, None),
            (None, Some(100.0)),
            (Some(100.0), None),
            (Some(f64::NAN), Some(100.0)),
            (Some(100.0), Some(f64::INFINITY)),
            (Some(-1.0), Some(100.0)),
            (Some(101.0), Some(100.0)),
            (Some(0.0), Some(0.0)),
        ] {
            let caps = WorkerCapabilities {
                build_disk_free_gb: free,
                build_disk_total_gb: total,
                disk_free_gb: Some(1_000.0),
                disk_total_gb: Some(2_000.0),
                ..Default::default()
            };
            assert!(
                DiskCapacityObservation::from_capabilities(
                    "worker".into(),
                    &caps,
                    1,
                    Arc::new(AtomicU64::new(1)),
                    1,
                    Arc::new(AtomicU64::new(1)),
                    Instant::now()
                )
                .is_none(),
                "{caps:?}"
            );
        }
    }

    #[test]
    fn build_disk_budget_preserves_floor_and_rejects_21_gib_incident() {
        let mut admission = DiskHeadroomAdmission {
            requested_gib: rch_common::BuildDiskBudget::growth_budget_gib(21.0),
            floor_gib: 13,
            warm_policy: None,
            capacity: Some(DiskCapacityObservation::fixture(
                "hz3",
                33.0,
                Duration::ZERO,
            )),
        };
        assert_eq!(admission.requested_gib, 27);
        assert_eq!(
            admission.check("hz3", 0),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 33,
                required_gib: 40,
            })
        );
        // The same worker can safely run a measured small build and concurrent
        // reservations; the floor is kept even when the pool otherwise fits.
        admission.requested_gib = rch_common::BuildDiskBudget::growth_budget_gib(2.0);
        assert_eq!(admission.requested_gib, 4);
        assert!(admission.check("hz3", 16).is_ok());
        assert!(admission.check("hz3", 20).is_err());
        admission.floor_gib = u64::MAX;
        assert!(admission.check("hz3", 0).is_err());
    }

    #[test]
    fn disk_headroom_tracks_floor_comfort_and_recovery() {
        let policy = DiskSlotPolicy::from(&rch_common::SelectionConfig::default());
        for (free, expected) in [
            (0.0, 0.0),
            (10.0, 0.0),
            (55.0, 0.5),
            (100.0, 1.0),
            (200.0, 1.0),
        ] {
            let pressure = PressureAssessment {
                disk_free_gb: Some(free),
                disk_total_gb: Some(400.0),
                ..Default::default()
            };
            assert!((policy.headroom(&pressure) - expected).abs() < f64::EPSILON);
        }
        let policy = DiskSlotPolicy::from(&rch_common::SelectionConfig {
            min_free_gb: Some(5.0),
            disk_gb_per_slot: 2.5,
            ..Default::default()
        });
        let pressure = PressureAssessment {
            disk_free_gb: Some(6.25),
            disk_total_gb: Some(20.0),
            ..Default::default()
        };
        assert_eq!(policy.headroom(&pressure), 0.5);
    }

    #[test]
    fn disk_headroom_handles_partial_and_invalid_measurements() {
        let policy = DiskSlotPolicy::from(&rch_common::SelectionConfig::default());
        assert_eq!(policy.headroom(&PressureAssessment::default()), 1.0);
        for (free, total, ratio, expected) in [
            (Some(55.0), None, Some(0.1375), 0.5),
            (Some(15.0), None, None, 0.5),
            (None, None, Some(0.125), 0.5),
            (None, None, Some(0.0), 0.0),
            (Some(f64::NAN), Some(f64::INFINITY), Some(f64::NAN), 1.0),
            (None, None, Some(-1.0), 1.0),
        ] {
            let pressure = PressureAssessment {
                disk_free_gb: free,
                disk_total_gb: total,
                disk_free_ratio: ratio,
                ..Default::default()
            };
            assert!((policy.headroom(&pressure) - expected).abs() < 1e-12);
        }
    }

    fn caps_with_build_disk(tmp: (f64, f64), build: Option<(f64, f64)>) -> WorkerCapabilities {
        let mut caps = test_capabilities(tmp.0, tmp.1);
        caps.build_disk_free_gb = build.map(|(free, _)| free);
        caps.build_disk_total_gb = build.map(|(_, total)| total);
        caps
    }

    #[test]
    fn staging_volume_capacity_and_pressure_are_independent_of_project_ratio() {
        let config = DiskPressurePolicyConfig::default();
        let slots = DiskSlotPolicy::from(&rch_common::SelectionConfig::default());
        for (projects, staging, expected_free) in [
            ((300.0, 1000.0), (20.0, 100.0), 20.0),
            ((20.0, 100.0), (300.0, 1000.0), 20.0),
        ] {
            let mut caps = caps_with_build_disk(projects, Some(projects));
            caps.tmp_disk_free_gb = Some(8.0);
            caps.tmp_disk_total_gb = Some(16.0);
            caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
                root: "/mnt/staging/rch".into(),
                free_gb: Some(staging.0),
                total_gb: Some(staging.1),
            });
            let pressure = evaluate_pressure_policy(&caps, None, &config);
            assert_eq!(pressure.capacity_free_gb(), Some(expected_free));
            assert_eq!(slots.effective_slots(16, &pressure), 1);
            let observation = DiskCapacityObservation::from_capabilities(
                "split-volumes".into(),
                &caps,
                1,
                Arc::new(AtomicU64::new(1)),
                1,
                Arc::new(AtomicU64::new(1)),
                Instant::now(),
            )
            .unwrap();
            assert_eq!(observation.current_free_gib("split-volumes"), Some(20));

            caps.staging_disk.as_mut().unwrap().free_gb = Some(0.5);
            assert_eq!(
                evaluate_pressure_policy(&caps, None, &config).state,
                PressureState::Critical
            );
            caps.staging_disk.as_mut().unwrap().free_gb = Some(staging.0);
            caps.build_disk_free_gb = Some(0.5);
            caps.disk_free_gb = Some(0.5);
            assert_eq!(
                evaluate_pressure_policy(&caps, None, &config).state,
                PressureState::Critical,
                "roomy staging cannot conceal a full canonical build mount"
            );
        }
    }

    #[test]
    fn requested_staging_volume_requires_complete_measurements_before_admission() {
        let config = DiskPressurePolicyConfig::default();
        let mut caps = caps_with_build_disk((300.0, 1000.0), Some((300.0, 1000.0)));
        caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
            root: "/mnt/staging/rch".into(),
            ..Default::default()
        });
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.state, PressureState::Critical);
        assert_eq!(pressure.reason_code, "staging_disk_unavailable");
        assert_eq!(pressure.build_disk_free_gb, None);

        let staging = caps.staging_disk.as_mut().unwrap();
        staging.free_gb = Some(80.0);
        staging.total_gb = Some(100.0);
        caps.build_disk_free_gb = None;
        caps.build_disk_total_gb = None;
        caps.projects_root_ok = Some(false);
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.state, PressureState::Critical);
        assert_eq!(pressure.reason_code, "build_disk_unavailable");
        assert_eq!(pressure.build_disk_free_gb, None);
    }

    #[test]
    fn slot_capacity_is_sized_from_the_build_disk_not_a_small_tmpfs() {
        // GH #78 devbox: 16 GB tmpfs /tmp is the tightest mount (89.5% free)
        // while the 1.9 TB build disk has 1.7 TB free. Defaults: 10 GB floor,
        // 10 GB per slot.
        let policy = DiskSlotPolicy::from(&rch_common::SelectionConfig::default());
        let config = DiskPressurePolicyConfig::default();
        let caps = caps_with_build_disk((13.9, 15.5), Some((1700.0, 1900.0)));
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.disk_free_gb, Some(13.9), "pressure keeps /tmp");
        assert!(
            !matches!(
                pressure.state,
                PressureState::Critical | PressureState::Warning
            ),
            "{:?}",
            pressure.state
        );
        assert_eq!(policy.effective_slots(14, &pressure), 14);
        assert_eq!(policy.headroom(&pressure), 1.0);

        // A small build disk still derates: floor((25 - 10) / 10) = 1.
        let caps = caps_with_build_disk((13.9, 15.5), Some((25.0, 100.0)));
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(policy.effective_slots(14, &pressure), 1);

        // Without a build sample (older rch-wkr) capacity falls back to the
        // tightest mount, the previous behaviour.
        let caps = caps_with_build_disk((13.9, 15.5), None);
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.capacity_free_gb(), Some(13.9));
        assert_eq!(policy.effective_slots(14, &pressure), 0);

        // A junk build sample is a failed probe, not a disk: fall back.
        for junk in [(f64::NAN, 1900.0), (1700.0, 0.0), (1700.0, f64::INFINITY)] {
            let caps = caps_with_build_disk((13.9, 15.5), Some(junk));
            let pressure = evaluate_pressure_policy(&caps, None, &config);
            assert_eq!(pressure.build_disk_free_gb, None, "{junk:?}");
            assert_eq!(policy.effective_slots(14, &pressure), 0, "{junk:?}");
        }
    }

    #[test]
    fn full_tmp_is_still_critical_pressure_with_an_ample_build_disk() {
        // bd-lvbax: a full /tmp breaks scp/mktemp regardless of the data disk.
        let config = DiskPressurePolicyConfig::default();
        let caps = caps_with_build_disk((0.2, 15.5), Some((1700.0, 1900.0)));
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.state, PressureState::Critical);
        assert_eq!(pressure.reason_code, "tmp_free_below_floor");
        assert_eq!(pressure.capacity_free_gb(), Some(1700.0));
    }

    #[test]
    fn disk_mount_verdict_follows_the_winning_rule_independently_of_capacity() {
        let config = DiskPressurePolicyConfig::default();
        let mut caps = caps_with_build_disk((136.0, 387.0), Some((136.0, 387.0)));
        caps.tmp_disk_free_gb = Some(1.0);
        caps.tmp_disk_total_gb = Some(2.0);
        caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
            root: "/scratch/rch".into(),
            free_gb: Some(50.0),
            total_gb: Some(100.0),
        });
        let legacy = evaluate_pressure_policy(&caps, None, &config);
        assert!(legacy.pressure_mounts_v1.is_empty());
        caps.disk_mounts_v1 = serde_json::from_value(serde_json::json!({
            "projects": {"mount_point":"/data","fs_type":"ext4"},
            "tmp": {"mount_point":"/tmp","fs_type":"tmpfs"},
            "staging": {"mount_point":"/scratch","fs_type":"xfs"}
        }))
        .unwrap();
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.state, legacy.state);
        assert_eq!(pressure.reason_code, legacy.reason_code);
        assert_eq!(pressure.capacity_free_gb(), Some(50.0));
        assert!(pressure.critical_reason().contains("tmpfs"));
        let mounts = &pressure.pressure_mounts_v1;
        assert_eq!(mounts.tightest, caps.disk_mounts_v1.projects);
        assert_eq!(mounts.build, caps.disk_mounts_v1.staging);
        assert_eq!(mounts.trigger, caps.disk_mounts_v1.tmp);

        caps.staging_disk.as_mut().unwrap().free_gb = Some(0.5);
        // Both critical. The original tmp verdict still wins ties.
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(pressure.pressure_mounts_v1.trigger, caps.disk_mounts_v1.tmp);
        caps.tmp_disk_free_gb = Some(2.0);
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(
            pressure.pressure_mounts_v1.trigger,
            caps.disk_mounts_v1.staging
        );
        assert!(pressure.policy_rule.contains("xfs"));

        caps.staging_disk = None;
        let telemetry = test_received_telemetry(10.0, 100.0, 1);
        let pressure = evaluate_pressure_policy(&caps, Some(&telemetry), &config);
        assert!(pressure.pressure_mounts_v1.trigger.is_none());
        caps.disk_free_gb = Some(1.0);
        caps.build_disk_free_gb = Some(1.0);
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert_eq!(
            pressure.pressure_mounts_v1.trigger,
            caps.disk_mounts_v1.projects
        );
        caps.disk_mounts_v1.projects.as_mut().unwrap().mount_point = "/bad\nname".into();
        let pressure = evaluate_pressure_policy(&caps, None, &config);
        assert!(pressure.pressure_mounts_v1.is_empty());
        assert_eq!(pressure.state, PressureState::Critical);
    }

    #[test]
    fn explicit_tmp_floor_is_enforced_when_build_disk_has_the_lower_free_ratio() {
        let config = DiskPressurePolicyConfig::default();
        let mut caps = caps_with_build_disk((136.0, 387.0), Some((136.0, 387.0)));
        caps.tmp_disk_free_gb = Some(1.0);
        caps.tmp_disk_total_gb = Some(2.0);
        let telemetry = test_received_telemetry(30.0, 40.0, 5);

        for received in [Some(&telemetry), None] {
            let pressure = evaluate_pressure_policy(&caps, received, &config);
            assert_eq!(pressure.state, PressureState::Critical);
            assert_eq!(pressure.reason_code, "tmp_free_below_floor");
            assert_eq!(pressure.capacity_free_gb(), Some(136.0));
            assert_eq!(pressure.disk_free_gb, Some(136.0));
            assert!(pressure.policy_rule.contains("/tmp free_gb=1 < floor_gb=2"));
        }

        // Reaching the absolute floor is sufficient when the ratio is also
        // healthy; the independent probe must not permanently exclude tmpfs.
        caps.tmp_disk_free_gb = Some(2.0);
        caps.tmp_disk_total_gb = Some(3.0);
        let pressure = evaluate_pressure_policy(&caps, Some(&telemetry), &config);
        assert_eq!(pressure.state, PressureState::Healthy);
    }

    #[test]
    fn explicit_tmp_reading_preserves_build_critical_pressure() {
        let mut caps = caps_with_build_disk((9.0, 387.0), Some((9.0, 387.0)));
        caps.tmp_disk_free_gb = Some(1.0);
        caps.tmp_disk_total_gb = Some(2.0);
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let pressure = evaluate_pressure_policy(
            &caps,
            Some(&telemetry),
            &DiskPressurePolicyConfig::default(),
        );
        assert_eq!(pressure.state, PressureState::Critical);
        assert_eq!(pressure.reason_code, "disk_free_below_critical_gb");
        assert_eq!(pressure.capacity_free_gb(), Some(9.0));
    }

    #[test]
    fn invalid_explicit_tmp_samples_do_not_invent_pressure_or_hide_legacy_pressure() {
        let config = DiskPressurePolicyConfig::default();
        for (free, total) in [
            (None, Some(2.0)),
            (Some(1.0), None),
            (Some(1.0), Some(0.0)),
            (Some(1.0), Some(-2.0)),
            (Some(f64::NAN), Some(2.0)),
            (Some(f64::INFINITY), Some(2.0)),
            (Some(1.0), Some(f64::NAN)),
            (Some(1.0), Some(f64::INFINITY)),
        ] {
            let mut caps = caps_with_build_disk((136.0, 387.0), Some((136.0, 387.0)));
            caps.tmp_disk_free_gb = free;
            caps.tmp_disk_total_gb = total;
            let pressure = evaluate_pressure_policy(&caps, None, &config);
            assert_eq!(
                pressure.state,
                PressureState::TelemetryGap,
                "{free:?}/{total:?}"
            );

            // Older tightest/build evidence still proves a full /tmp, even
            // if an incomplete or failed explicit probe was also received.
            caps.disk_free_gb = Some(0.2);
            caps.disk_total_gb = Some(15.5);
            let pressure = evaluate_pressure_policy(&caps, None, &config);
            assert_eq!(
                pressure.state,
                PressureState::Critical,
                "{free:?}/{total:?}"
            );
            assert_eq!(pressure.reason_code, "tmp_free_below_floor");
        }
    }

    /// GH #117 reproduction: a 46 GiB tmpfs /tmp at 4.5% free (2.05 GiB) no
    /// longer excludes a worker whose 387 GiB build disk has 136 GiB free; it
    /// is a Warning that names /tmp, with or without the ratio cap.
    #[test]
    fn tmpfs_tmp_with_gigabytes_free_does_not_exclude_a_worker_with_a_roomy_build_disk() {
        let caps = caps_with_build_disk((2.05, 46.04), Some((136.0, 387.0)));
        let telemetry = test_received_telemetry(30.0, 40.0, 5);

        let default = DiskPressurePolicyConfig::default();
        let fresh = evaluate_pressure_policy(&caps, Some(&telemetry), &default);
        assert_eq!(fresh.capacity_free_gb(), Some(136.0));
        assert_eq!(fresh.state, PressureState::Warning, "{}", fresh.reason_code);
        assert_eq!(fresh.reason_code, "tmp_ratio_below_warning");
        assert_eq!(
            fresh.disk_free_gb,
            Some(2.05),
            "the /tmp sample is still reported"
        );

        let capped = DiskPressurePolicyConfig {
            critical_free_ratio_cap_gb: Some(10.0),
            ..DiskPressurePolicyConfig::default()
        };
        let fresh = evaluate_pressure_policy(&caps, Some(&telemetry), &capped);
        assert_ne!(
            fresh.state,
            PressureState::Critical,
            "{}",
            fresh.reason_code
        );

        let stale = evaluate_pressure_policy(&caps, None, &default);
        assert_eq!(stale.state, PressureState::Warning, "{}", stale.reason_code);
    }

    /// When /tmp is the tightest mount, the build disk still gets every rule:
    /// 9 GB free on a 387 GB build disk is Critical by the absolute floor even
    /// though /tmp (3 GB of 200 GB) alone would only be a Warning.
    #[test]
    fn build_disk_rules_still_apply_when_tmp_is_the_tightest_mount() {
        let caps = caps_with_build_disk((3.0, 200.0), Some((9.0, 387.0)));
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let config = DiskPressurePolicyConfig::default();
        let fresh = evaluate_pressure_policy(&caps, Some(&telemetry), &config);
        assert_eq!(fresh.state, PressureState::Critical);
        assert_eq!(fresh.reason_code, "disk_free_below_critical_gb");

        // When the tightest sample IS the build disk, nothing changes.
        let caps = caps_with_build_disk((9.0, 387.0), Some((9.0, 387.0)));
        let fresh = evaluate_pressure_policy(&caps, Some(&telemetry), &config);
        assert_eq!(fresh.reason_code, "disk_free_below_critical_gb");
        let small = caps_with_build_disk((0.15, 3.8), Some((0.15, 3.8)));
        let fresh = evaluate_pressure_policy(&small, Some(&telemetry), &config);
        assert_eq!(fresh.reason_code, "disk_ratio_below_critical");
    }

    fn test_capabilities(free_gb: f64, total_gb: f64) -> WorkerCapabilities {
        let mut caps = WorkerCapabilities::new();
        caps.disk_free_gb = Some(free_gb);
        caps.disk_total_gb = Some(total_gb);
        caps
    }

    fn test_received_telemetry(
        disk_io_util_pct: f64,
        memory_pressure: f64,
        age_secs: i64,
    ) -> ReceivedTelemetry {
        let cpu = CpuTelemetry {
            timestamp: Utc::now(),
            overall_percent: 12.0,
            per_core_percent: vec![12.0],
            num_cores: 8,
            load_average: LoadAverage {
                one_min: 0.6,
                five_min: 0.5,
                fifteen_min: 0.4,
                running_processes: 1,
                total_processes: 100,
            },
            psi: None,
        };

        let memory = MemoryTelemetry {
            timestamp: Utc::now(),
            total_gb: 64.0,
            available_gb: 32.0,
            used_percent: 50.0,
            pressure_score: memory_pressure,
            swap_used_gb: 0.0,
            dirty_mb: 0.0,
            psi: None,
        };

        let disk = DiskTelemetry::from_metrics(
            vec![DiskMetrics {
                device: "nvme0n1".to_string(),
                io_utilization_pct: disk_io_util_pct,
                ..DiskMetrics::default()
            }],
            None,
        );

        let telemetry =
            WorkerTelemetry::new("worker-1".to_string(), cpu, memory, Some(disk), None, 25);
        let mut received = ReceivedTelemetry::new(telemetry, TelemetrySource::SshPoll);
        received.received_at = Utc::now() - ChronoDuration::seconds(age_secs);
        received
    }

    #[test]
    fn unchanged_unhealthy_verdicts_log_once_per_interval() {
        let monitor = DiskPressureMonitor::new(
            WorkerPool::new(),
            Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            DiskPressurePolicyConfig::default(),
        );
        let verdict = |state, confidence, reason: &str| PressureAssessment {
            state,
            confidence,
            reason_code: reason.to_owned(),
            ..Default::default()
        };
        let critical = verdict(
            PressureState::Critical,
            PressureConfidence::High,
            "disk_free_below_critical_gb",
        );
        let medium = verdict(
            PressureState::Critical,
            PressureConfidence::Medium,
            "disk_critical_without_fresh_telemetry",
        );
        let healthy = verdict(PressureState::Healthy, PressureConfidence::High, "ok");
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        // First critical verdict, then 30 s polls of the same verdict. The
        // stored assessment may have been rewritten in between (capability
        // refresh); only the logged verdict counts.
        assert!(monitor.decision_log_due("w", &critical, at(0)));
        assert!(!monitor.decision_log_due("w", &critical, at(30)));
        assert!(!monitor.decision_log_due("w", &critical, at(599)));
        assert!(monitor.decision_log_due("w", &critical, at(600)));
        // A different confidence or reason logs at once and restarts the interval.
        assert!(monitor.decision_log_due("w", &medium, at(630)));
        assert!(!monitor.decision_log_due("w", &medium, at(660)));
        assert!(monitor.decision_log_due("w", &critical, at(690)));
        // Recovery logs once; a steady healthy verdict never repeats.
        assert!(monitor.decision_log_due("w", &healthy, at(720)));
        assert!(!monitor.decision_log_due("w", &healthy, at(10_000)));
        // Workers are independent; a first healthy sighting is not logged.
        assert!(monitor.decision_log_due("x", &critical, at(660)));
        assert!(!monitor.decision_log_due("y", &healthy, at(0)));
    }

    #[tokio::test]
    async fn replacement_pressure_requires_its_own_bound_telemetry() {
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("worker-1"),
            host: "old.host".to_string(),
            user: "builder".to_string(),
            identity_file: "/test/key".to_string(),
            total_slots: 8,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        };
        pool.add_worker(config.clone()).await;
        let worker = pool.get(&config.id).await.unwrap();
        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let monitor =
            DiskPressureMonitor::new(pool, telemetry.clone(), DiskPressurePolicyConfig::default());
        let sample = test_received_telemetry(30.0, 40.0, 0).telemetry;
        let before = worker.endpoint_snapshot().await;
        worker
            .set_capabilities(test_capabilities(60.0, 200.0))
            .await;
        assert_eq!(worker.memory(), None);
        telemetry.ingest_for_endpoint(sample.clone(), TelemetrySource::SshPoll, &before);
        monitor.evaluate_worker(worker.clone()).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Healthy
        );
        let measured = Some(crate::workers::WorkerMemory {
            total_gib: 64.0,
            available_gib: Some(32.0),
        });
        assert_eq!(worker.memory(), measured);

        let mut replacement = config;
        replacement.host = "replacement.host".to_string();
        assert!(worker.update_config(replacement).await);
        // Even freshly verified replacement disk capacity cannot make the old
        // endpoint's memory/IO telemetry valid for admission.
        worker
            .set_capabilities(test_capabilities(60.0, 200.0))
            .await;
        telemetry.ingest(sample.clone(), TelemetrySource::Piggyback);
        monitor.evaluate_worker(worker.clone()).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::TelemetryGap
        );
        assert_eq!(worker.memory(), None, "that was another machine's RAM");

        let current = worker.endpoint_snapshot().await;
        telemetry.ingest_for_endpoint(sample, TelemetrySource::SshPoll, &current);
        monitor.evaluate_worker(worker.clone()).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Healthy
        );
        assert_eq!(worker.memory(), measured);
    }

    /// bd-lnbuz: the same large worker must be usable by an unconfigured
    /// dispatcher, while an operator can still request the stricter policy.
    #[test]
    fn ratio_cap_judges_large_disks_by_absolute_headroom() {
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let stale = test_received_telemetry(30.0, 40.0, 600);
        let default = DiskPressurePolicyConfig::default();
        let uncapped = DiskPressurePolicyConfig {
            critical_free_ratio_cap_gb: None,
            ..default.clone()
        };
        assert_eq!(default.critical_free_ratio_cap_gb, Some(25.0));
        for total in [774.0, 900.0, 1900.0] {
            let caps = test_capabilities(30.0, total);
            for (latest, fresh) in [
                (Some(&telemetry), true),
                (Some(&stale), false),
                (None, false),
            ] {
                let assessment = evaluate_pressure_policy(&caps, latest, &default);
                assert_eq!(assessment.state, PressureState::Warning, "{total}");
                assert!(
                    assessment
                        .policy_rule
                        .contains("selection.disk_critical_ratio_cap_gb=25"),
                    "{}",
                    assessment.policy_rule
                );
                assert_eq!(assessment.telemetry_fresh, fresh);

                let strict = evaluate_pressure_policy(&caps, latest, &uncapped);
                assert_eq!(strict.state, PressureState::Critical, "{total}");
                assert!(strict.policy_rule.contains("uncapped"));
            }
        }
    }

    #[test]
    fn capped_ratio_keeps_exhaustion_boundaries_and_operator_overrides() {
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        for (cap, free, expected) in [
            (Some(25.0), 8.0, PressureState::Critical),
            (Some(25.0), 10.0, PressureState::Critical),
            (Some(25.0), 25.0, PressureState::Critical),
            (Some(25.0), 25.01, PressureState::Warning),
            (Some(15.0), 15.0, PressureState::Critical),
            (Some(15.0), 15.01, PressureState::Warning),
            (Some(15.0), 30.0, PressureState::Warning),
            (Some(30.0), 30.0, PressureState::Critical),
            (None, 30.0, PressureState::Critical),
            (None, 45.0, PressureState::Critical),
            (None, 45.01, PressureState::Warning),
        ] {
            let policy = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
                disk_critical_ratio_cap_gb: cap,
                ..Default::default()
            });
            for latest in [Some(&telemetry), None] {
                let result =
                    evaluate_pressure_policy(&test_capabilities(free, 900.0), latest, &policy);
                assert_eq!(result.state, expected, "cap={cap:?}, free={free}");
            }
        }

        // Changing the ratio still changes admission independently of the cap.
        let policy = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
            disk_critical_free_ratio: 0.03,
            ..Default::default()
        });
        for (free, expected) in [
            (15.0, PressureState::Critical),
            (20.0, PressureState::Warning),
        ] {
            let result = evaluate_pressure_policy(
                &test_capabilities(free, 500.0),
                Some(&telemetry),
                &policy,
            );
            assert_eq!(result.state, expected);
        }
    }

    #[test]
    fn cap_does_not_bypass_tmp_memory_or_io_critical_pressure() {
        let policy = DiskPressurePolicyConfig::default();
        let caps = caps_with_build_disk((0.5, 16.0), Some((30.0, 900.0)));
        assert_eq!(
            evaluate_pressure_policy(&caps, None, &policy).reason_code,
            "tmp_free_below_floor"
        );

        let caps = test_capabilities(30.0, 900.0);
        let telemetry = test_received_telemetry(30.0, 95.0, 5);
        let memory = evaluate_pressure_policy(&caps, Some(&telemetry), &policy);
        assert_eq!(memory.state, PressureState::Critical);
        assert_eq!(memory.reason_code, "memory_pressure_critical");

        // An operator's smaller cap must not disable the independent I/O gate.
        let policy = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
            disk_critical_ratio_cap_gb: Some(15.0),
            ..Default::default()
        });
        let telemetry = test_received_telemetry(97.0, 40.0, 5);
        let io =
            evaluate_pressure_policy(&test_capabilities(20.0, 900.0), Some(&telemetry), &policy);
        assert_eq!(io.state, PressureState::Critical);
        assert_eq!(io.reason_code, "disk_io_saturated_with_low_headroom");
    }

    #[test]
    fn warning_ratio_and_cap_relieve_large_disks_without_disabling_other_guards() {
        let telemetry = test_received_telemetry(30.0, 40.0, 0);
        let caps = test_capabilities(171.0, 1900.0);
        assert_eq!(
            evaluate_pressure_policy(
                &caps,
                Some(&telemetry),
                &DiskPressurePolicyConfig::default()
            )
            .state,
            PressureState::Warning
        );

        for selection in [
            rch_common::SelectionConfig {
                disk_warning_free_ratio: 0.07,
                ..Default::default()
            },
            rch_common::SelectionConfig {
                disk_warning_ratio_cap_gb: Some(50.0),
                ..Default::default()
            },
        ] {
            let policy = DiskPressurePolicyConfig::from_selection(&selection);
            assert_eq!(
                evaluate_pressure_policy(&caps, Some(&telemetry), &policy).state,
                PressureState::Healthy
            );
            assert_eq!(
                evaluate_pressure_policy(&caps, None, &policy).state,
                PressureState::TelemetryGap
            );
            let memory = test_received_telemetry(30.0, 95.0, 0);
            assert_eq!(
                evaluate_pressure_policy(&caps, Some(&memory), &policy).reason_code,
                "memory_pressure_critical"
            );
            let io = test_received_telemetry(90.0, 40.0, 0);
            assert_eq!(
                evaluate_pressure_policy(&caps, Some(&io), &policy).reason_code,
                "disk_io_high"
            );
            let tmp = caps_with_build_disk((1.0, 16.0), Some((171.0, 1900.0)));
            assert_eq!(
                evaluate_pressure_policy(&tmp, Some(&telemetry), &policy).reason_code,
                "tmp_free_below_floor"
            );
            assert_eq!(
                evaluate_pressure_policy(
                    &test_capabilities(9.0, 1900.0),
                    Some(&telemetry),
                    &policy
                )
                .state,
                PressureState::Critical
            );
            assert_eq!(
                evaluate_pressure_policy(
                    &test_capabilities(24.0, 300.0),
                    Some(&telemetry),
                    &policy
                )
                .reason_code,
                "disk_free_below_warning_gb"
            );
        }

        let capped = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
            disk_warning_ratio_cap_gb: Some(50.0),
            ..Default::default()
        });
        for latest in [Some(&telemetry), None] {
            assert_eq!(
                evaluate_pressure_policy(&test_capabilities(50.0, 1900.0), latest, &capped).state,
                PressureState::Warning
            );
            assert_ne!(
                evaluate_pressure_policy(&test_capabilities(50.01, 1900.0), latest, &capped).state,
                PressureState::Warning
            );
            assert_eq!(
                evaluate_pressure_policy(&test_capabilities(25.0, 1900.0), latest, &capped).state,
                PressureState::Critical
            );
        }
        let warning =
            evaluate_pressure_policy(&test_capabilities(50.0, 1900.0), Some(&telemetry), &capped);
        assert!(warning.policy_rule.contains("disk_warning_ratio_cap_gb=50"));
    }

    #[test]
    fn invalid_warning_settings_keep_ordered_fallback_thresholds() {
        for (warning, critical) in [
            (0.03, -0.1),
            (0.03, 0.05),
            (0.03, f64::NEG_INFINITY),
            (f64::NAN, 0.05),
            (1.0, 0.05),
            (0.0, 0.05),
        ] {
            let selection = rch_common::SelectionConfig {
                disk_warning_free_ratio: warning,
                disk_critical_free_ratio: critical,
                disk_warning_ratio_cap_gb: Some(24.0),
                ..Default::default()
            };
            assert!(DiskPressurePolicyConfig::validate_selection(&selection).is_err());
            let policy = DiskPressurePolicyConfig::from_selection(&selection);
            assert!(
                policy.critical_free_ratio < policy.warning_free_ratio,
                "{warning}, {critical}"
            );
            assert_eq!(policy.warning_free_ratio_cap_gb, None);
        }
    }

    #[tokio::test]
    async fn disk_policy_reload_updates_running_monitor_and_retains_last_good_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let policy = Arc::new(DiskPressurePolicyStore::new(
            DiskPressurePolicyConfig::default(),
            Some(path.clone()),
        ));
        assert!(
            !policy.reload().unwrap(),
            "first-run config file is optional"
        );
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("worker-1"),
            host: "worker".to_string(),
            user: "builder".to_string(),
            identity_file: "/test/key".to_string(),
            total_slots: 8,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        };
        pool.add_worker(config.clone()).await;
        let worker = pool.get(&config.id).await.unwrap();
        worker
            .set_capabilities(test_capabilities(171.0, 1900.0))
            .await;
        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        telemetry.ingest_for_endpoint(
            test_received_telemetry(30.0, 40.0, 0).telemetry,
            TelemetrySource::SshPoll,
            &worker.endpoint_snapshot().await,
        );
        let mut monitor = DiskPressureMonitor::new(pool, telemetry, policy.snapshot());
        monitor.policy = policy.clone();
        monitor.evaluate_once().await.unwrap();
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Warning
        );

        std::fs::write(&path, "[selection]\ndisk_warning_free_ratio = 0.07\ndisk_warning_ratio_cap_gb = 50\ndisk_critical_free_ratio = 0.04\n").unwrap();
        assert!(policy.reload().unwrap());
        assert!(
            !policy.reload().unwrap(),
            "unchanged policy is not reported as changed"
        );
        monitor.evaluate_once().await.unwrap();
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Healthy
        );
        assert_eq!(policy.snapshot().critical_free_ratio, 0.04);
        let accepted = policy.snapshot();

        for invalid in [
            "[selection",
            "[selection]\ndisk_warning_free_ratio = 0.03\n",
            "[selection]\ndisk_warning_ratio_cap_gb = 24\n",
            "[selection]\ndisk_critical_ratio_cap_gb = 9\n",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(policy.reload().is_err(), "{invalid}");
            assert_eq!(policy.snapshot(), accepted);
        }
        std::fs::rename(&path, dir.path().join("config.pending")).unwrap();
        assert!(!policy.reload().unwrap());
        assert_eq!(
            policy.snapshot(),
            accepted,
            "a missing file must not reset a tuned policy"
        );

        std::fs::write(
            &path,
            "[selection]\ndisk_warning_free_ratio = 0.12\ndisk_warning_ratio_cap_gb = 'uncapped'\n",
        )
        .unwrap();
        assert!(policy.reload().unwrap());
        monitor.evaluate_once().await.unwrap();
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Warning
        );
    }

    #[test]
    fn invalid_disk_refresh_cannot_clear_fresh_critical_evidence() {
        let policy = DiskPressurePolicyConfig::default();
        let missing = WorkerCapabilities::default();
        let memory = test_received_telemetry(30.0, 95.0, 5);
        let result = evaluate_pressure_policy(&missing, Some(&memory), &policy);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.reason_code, "memory_pressure_critical");

        let io = test_received_telemetry(97.0, 40.0, 5);
        let previous =
            evaluate_pressure_policy(&test_capabilities(20.0, 300.0), Some(&io), &policy);
        assert_eq!(previous.reason_code, "disk_io_saturated_with_low_headroom");
        let refreshed = refresh_pressure_policy(&missing, &previous, &policy);
        assert_eq!(refreshed.state, PressureState::Critical);
        assert_eq!(refreshed.reason_code, previous.reason_code);
        assert_eq!(refreshed.disk_free_gb, None);

        // A valid recovery sample can retire the old low-headroom I/O rule.
        let recovered =
            refresh_pressure_policy(&test_capabilities(30.0, 900.0), &refreshed, &policy);
        assert_eq!(recovered.state, PressureState::Warning);
    }

    #[test]
    fn repeated_pressure_refreshes_age_telemetry_instead_of_renewing_it() {
        let policy = DiskPressurePolicyConfig::default();
        let caps = test_capabilities(60.0, 900.0);
        let telemetry = test_received_telemetry(30.0, 95.0, 0);
        let mut assessment = evaluate_pressure_policy(&caps, Some(&telemetry), &policy);
        assert_eq!(assessment.state, PressureState::Critical);
        let received_at = current_unix_ms() - 89_000;
        assessment.telemetry_received_at_unix_ms = Some(received_at);
        assessment.telemetry_age_secs = Some(89);
        for _ in 0..5 {
            assessment.evaluated_at_unix_ms = current_unix_ms() - 1;
            assessment = refresh_pressure_policy(&caps, &assessment, &policy);
            assert!(assessment.telemetry_fresh);
            assert_eq!(assessment.state, PressureState::Critical);
            assert_eq!(assessment.telemetry_received_at_unix_ms, Some(received_at));
        }

        // Actual elapsed time, not the number of refreshes, expires evidence.
        assessment.telemetry_received_at_unix_ms = Some(current_unix_ms() - 91_000);
        assessment = refresh_pressure_policy(&caps, &assessment, &policy);
        assert!(!assessment.telemetry_fresh);
        assert!(assessment.telemetry_age_secs.unwrap() >= 91);
        assert_eq!(assessment.state, PressureState::Warning);
        assert_eq!(
            assessment.reason_code,
            "disk_warning_without_fresh_telemetry"
        );

        // Even a wall-clock discontinuity cannot promote explicitly stale
        // evidence back to fresh during a later capability publication.
        assessment.telemetry_age_secs = Some(0);
        assessment.telemetry_received_at_unix_ms = Some(current_unix_ms() + 1_000);
        assessment.evaluated_at_unix_ms = current_unix_ms() + 1_000;
        assert!(!refresh_pressure_policy(&caps, &assessment, &policy).telemetry_fresh);
    }

    #[test]
    fn selection_overrides_feed_the_policy_and_bad_values_fail_safe() {
        let default = DiskPressurePolicyConfig::default();
        let unset =
            DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig::default());
        assert_eq!(unset.critical_free_ratio, default.critical_free_ratio);
        assert_eq!(unset.critical_free_ratio_cap_gb, Some(25.0));

        let tuned = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
            disk_critical_free_ratio: 0.03,
            disk_critical_ratio_cap_gb: Some(25.0),
            ..rch_common::SelectionConfig::default()
        });
        assert_eq!(tuned.critical_free_ratio, 0.03);
        assert_eq!(tuned.critical_free_ratio_cap_gb, Some(25.0));

        for (ratio, cap) in [
            (0.0, Some(5.0)),
            (0.2, Some(f64::NAN)),
            (f64::NAN, Some(-1.0)),
            (f64::INFINITY, Some(f64::INFINITY)),
        ] {
            let bad = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
                disk_critical_free_ratio: ratio,
                disk_critical_ratio_cap_gb: cap,
                ..rch_common::SelectionConfig::default()
            });
            assert_eq!(
                bad.critical_free_ratio, default.critical_free_ratio,
                "{ratio}"
            );
            assert_eq!(bad.critical_free_ratio_cap_gb, None, "{cap:?}");
            assert_eq!(
                evaluate_pressure_policy(&test_capabilities(30.0, 900.0), None, &bad).state,
                PressureState::Critical,
                "invalid cap must never relax the ratio gate"
            );
        }

        let parsed: rch_common::RchConfig = toml::from_str(
            "[selection]\ndisk_critical_free_ratio = 0.04\ndisk_critical_ratio_cap_gb = 30.0\n",
        )
        .unwrap();
        assert_eq!(parsed.selection.disk_critical_free_ratio, 0.04);
        assert_eq!(parsed.selection.disk_critical_ratio_cap_gb, Some(30.0));
    }

    #[test]
    fn small_tmpfs_nearly_empty_is_healthy_with_fresh_telemetry() {
        let caps = test_capabilities(15.9, 16.0);
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let cfg = DiskPressurePolicyConfig::default();
        let assessment = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(assessment.state, PressureState::Healthy);
        assert_eq!(assessment.reason_code, "pressure_healthy");
    }

    #[test]
    fn small_tmpfs_nearly_empty_is_gap_not_warning_without_telemetry() {
        let caps = test_capabilities(15.9, 16.0);
        let cfg = DiskPressurePolicyConfig::default();
        let assessment = evaluate_pressure_policy(&caps, None, &cfg);
        assert_eq!(assessment.state, PressureState::TelemetryGap);
        assert_eq!(assessment.reason_code, "telemetry_unavailable");
    }

    /// bd-lvbax regression: a genuinely full small /tmp must still go
    /// critical (via the ratio rule) — the size gate must not fail open.
    #[test]
    fn small_tmpfs_actually_full_is_critical_by_ratio() {
        let caps = test_capabilities(0.1, 3.8);
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let cfg = DiskPressurePolicyConfig::default();
        let assessment = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(assessment.state, PressureState::Critical);
        assert_eq!(assessment.reason_code, "disk_ratio_below_critical");

        let stale = evaluate_pressure_policy(&caps, None, &cfg);
        assert_eq!(stale.state, PressureState::Critical);
        assert_eq!(stale.reason_code, "disk_critical_without_fresh_telemetry");
    }

    /// Large disks keep the absolute free-GB rules unchanged.
    #[test]
    fn large_disk_absolute_gb_thresholds_still_fire() {
        let cfg = DiskPressurePolicyConfig::default();
        let telemetry = test_received_telemetry(30.0, 40.0, 5);

        let critical =
            evaluate_pressure_policy(&test_capabilities(8.0, 500.0), Some(&telemetry), &cfg);
        assert_eq!(critical.state, PressureState::Critical);
        assert_eq!(critical.reason_code, "disk_free_below_critical_gb");

        // 20G free of 300G is 6.7% — above the 5% critical ratio, so only the
        // absolute warning threshold can fire here.
        let warning =
            evaluate_pressure_policy(&test_capabilities(20.0, 300.0), Some(&telemetry), &cfg);
        assert_eq!(warning.state, PressureState::Warning);
        assert_eq!(warning.reason_code, "disk_free_below_warning_gb");

        // Boundary: exactly 2x warning_free_gb counts as large.
        let boundary = evaluate_pressure_policy(
            &test_capabilities(20.0, 2.0 * cfg.warning_free_gb),
            Some(&telemetry),
            &cfg,
        );
        assert_eq!(boundary.state, PressureState::Warning);
        assert_eq!(boundary.reason_code, "disk_free_below_warning_gb");
    }

    #[test]
    fn pressure_policy_marks_healthy_with_fresh_safe_metrics() {
        let caps = test_capabilities(60.0, 200.0);
        let telemetry = test_received_telemetry(30.0, 40.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Healthy);
        assert_eq!(result.confidence, PressureConfidence::High);
        assert_eq!(result.reason_code, "pressure_healthy");
    }

    #[test]
    fn pressure_policy_marks_warning_with_fresh_warning_headroom() {
        let caps = test_capabilities(18.0, 200.0);
        let telemetry = test_received_telemetry(50.0, 40.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Warning);
        assert_eq!(result.confidence, PressureConfidence::High);
        assert_eq!(result.reason_code, "disk_free_below_warning_gb");
    }

    #[test]
    fn pressure_policy_marks_critical_with_fresh_critical_headroom() {
        let caps = test_capabilities(8.0, 200.0);
        let telemetry = test_received_telemetry(40.0, 30.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.confidence, PressureConfidence::High);
        assert_eq!(result.reason_code, "disk_free_below_critical_gb");
    }

    #[test]
    fn pressure_policy_marks_telemetry_gap_when_telemetry_is_stale() {
        let caps = test_capabilities(80.0, 200.0);
        let telemetry = test_received_telemetry(25.0, 35.0, 600);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::TelemetryGap);
        assert_eq!(result.confidence, PressureConfidence::Low);
        assert_eq!(result.reason_code, "telemetry_unavailable");
        assert!(!result.telemetry_fresh);
    }

    #[test]
    fn pressure_policy_marks_critical_even_without_fresh_telemetry_when_disk_is_low() {
        let caps = test_capabilities(4.0, 200.0);
        let telemetry = test_received_telemetry(20.0, 35.0, 600);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.confidence, PressureConfidence::Medium);
        assert_eq!(result.reason_code, "disk_critical_without_fresh_telemetry");
    }

    #[test]
    fn pressure_policy_marks_critical_with_fresh_critical_memory_pressure() {
        let caps = test_capabilities(80.0, 200.0);
        let telemetry = test_received_telemetry(20.0, 95.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.confidence, PressureConfidence::High);
        assert_eq!(result.reason_code, "memory_pressure_critical");
    }

    #[test]
    fn pressure_policy_does_not_mask_critical_memory_with_warning_disk_headroom() {
        let caps = test_capabilities(18.0, 200.0);
        let telemetry = test_received_telemetry(90.0, 95.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.reason_code, "memory_pressure_critical");
    }

    #[test]
    fn pressure_policy_marks_warning_with_fresh_warning_memory_pressure() {
        let caps = test_capabilities(80.0, 200.0);
        let telemetry = test_received_telemetry(20.0, 85.0, 5);
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, Some(&telemetry), &cfg);
        assert_eq!(result.state, PressureState::Warning);
        assert_eq!(result.reason_code, "memory_pressure_warning");
    }

    fn swap_resident_telemetry(age_secs: i64) -> ReceivedTelemetry {
        let mut received = test_received_telemetry(20.0, 0.0, age_secs);
        // bd-g7r56: ts1's lower observed headroom (215 GiB RAM, 36 GiB
        // available, 33/71 GiB swap) crossed 92 without any memory stalls.
        received.telemetry.memory = MemoryTelemetry::from_info(
            &MemoryInfo {
                total_kb: 215 * 1_048_576,
                free_kb: 36 * 1_048_576,
                available_kb: 36 * 1_048_576,
                buffers_kb: 0,
                cached_kb: 0,
                swap_total_kb: 71 * 1_048_576,
                swap_free_kb: 38 * 1_048_576,
                dirty_kb: 0,
                writeback_kb: 0,
            },
            MemoryPressureStall::parse(
                "some avg10=0 avg60=0 avg300=0 total=12345\nfull avg10=0 avg60=0 avg300=0 total=5678",
            ),
        );
        received
    }

    #[tokio::test]
    async fn idle_swap_headroom_restores_reservations_without_admitting_active_pressure() {
        let caps = test_capabilities(80.0, 200.0);
        let policy = DiskPressurePolicyConfig::default();
        let worker = WorkerState::new(rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("swap-residue"),
            host: "worker".to_string(),
            user: "builder".to_string(),
            identity_file: "/test/key".to_string(),
            total_slots: 8,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        });
        worker.set_status(rch_common::WorkerStatus::Healthy).await;
        let recovered = swap_resident_telemetry(5);
        assert!(recovered.telemetry.memory.pressure_score >= 92.0);

        let mut unknown = recovered.clone();
        unknown.telemetry.memory.psi = None;
        let assessment = evaluate_pressure_policy(&caps, Some(&unknown), &policy);
        assert_eq!(assessment.state, PressureState::Critical);
        worker.set_pressure_assessment(assessment).await;
        assert!(
            !worker.reserve_slots(1).await,
            "missing PSI is not recovery"
        );
        assert_eq!(worker.used_slots(), 0);

        let assessment = evaluate_pressure_policy(&caps, Some(&recovered), &policy);
        assert_eq!(assessment.state, PressureState::Warning);
        assert_eq!(assessment.reason_code, "memory_pressure_warning");
        assert!(assessment.telemetry_fresh);
        worker.set_pressure_assessment(assessment).await;
        assert!(
            worker.reserve_slots(1).await,
            "recovered capacity is usable"
        );
        worker.release_slots(1).await;

        // A sub-percent PSI blip is not paging: ts1 reports avg60 0.01-0.02
        // between all-zero samples with idle swap resident (bd-g7r56).
        let mut blip = recovered.clone();
        {
            let psi = blip.telemetry.memory.psi.as_mut().unwrap();
            psi.some_avg60 = 0.02;
            psi.full_avg60 = 0.02;
        }
        let assessment = evaluate_pressure_policy(&caps, Some(&blip), &policy);
        assert_eq!(assessment.state, PressureState::Warning, "PSI blip");
        worker.set_pressure_assessment(assessment).await;
        assert!(worker.reserve_slots(1).await, "PSI blip");
        worker.release_slots(1).await;

        let mut stalled = recovered.clone();
        stalled.telemetry.memory.psi.as_mut().unwrap().some_avg10 = 1.0;
        let mut dirty = recovered.clone();
        dirty.telemetry.memory.dirty_mb = 2048.0;
        dirty.telemetry.memory.pressure_score = 100.0;
        let mut low_ram = recovered.clone();
        low_ram.telemetry.memory.available_gb = 8.0;
        low_ram.telemetry.memory.used_percent = 96.0;
        low_ram.telemetry.memory.pressure_score = 100.0;
        for (reason, sample) in [
            ("new stalls", stalled),
            ("dirty RAM", dirty),
            ("low RAM", low_ram),
        ] {
            let assessment = evaluate_pressure_policy(&caps, Some(&sample), &policy);
            assert_eq!(assessment.state, PressureState::Critical, "{reason}");
            worker.set_pressure_assessment(assessment).await;
            assert!(!worker.reserve_slots(1).await, "{reason}");
            assert_eq!(worker.used_slots(), 0, "{reason}");
        }
    }

    #[test]
    fn idle_swap_headroom_does_not_refresh_old_memory_evidence_or_bypass_disk_pressure() {
        let caps = test_capabilities(80.0, 200.0);
        let policy = DiskPressurePolicyConfig::default();
        let stale = swap_resident_telemetry(600);
        let assessment = evaluate_pressure_policy(&caps, Some(&stale), &policy);
        assert!(!assessment.telemetry_fresh);
        assert_eq!(assessment.state, PressureState::TelemetryGap);
        assert_eq!(assessment.reason_code, "telemetry_unavailable");

        let fresh = swap_resident_telemetry(0);
        let mut assessment = evaluate_pressure_policy(&caps, Some(&fresh), &policy);
        let received_at = current_unix_ms() - 600_000;
        assessment.telemetry_received_at_unix_ms = Some(received_at);
        let refreshed = refresh_pressure_policy(&caps, &assessment, &policy);
        assert!(!refreshed.telemetry_fresh);
        assert_eq!(refreshed.state, PressureState::TelemetryGap);
        assert_eq!(refreshed.telemetry_received_at_unix_ms, Some(received_at));

        for sample in [&fresh, &stale] {
            let disk_full =
                evaluate_pressure_policy(&test_capabilities(4.0, 200.0), Some(sample), &policy);
            assert_eq!(disk_full.state, PressureState::Critical);
            assert!(disk_full.reason_code.starts_with("disk_"));
        }
    }

    /// A worker thrashing on swap with RAM that still looks "available" must be
    /// gated by its memory stall, not waved through on the utilization score.
    /// Utilization 78.7 = vmi1264463 on 2026-09-24 (58.7% used + full swap);
    /// planted negative: the same worker with its measured healthy PSI later
    /// that day stays admitted.
    #[test]
    fn pressure_policy_gates_on_sustained_memory_stall_below_utilization_threshold() {
        let caps = test_capabilities(80.0, 200.0);
        let cfg = DiskPressurePolicyConfig::default();

        let mut thrashing = test_received_telemetry(20.0, 78.7, 5);
        thrashing.telemetry.memory.psi = Some(MemoryPressureStall {
            some_avg60: 24.58,
            full_avg60: 12.0,
            ..MemoryPressureStall::default()
        });
        let result = evaluate_pressure_policy(&caps, Some(&thrashing), &cfg);
        assert_eq!(result.state, PressureState::Critical);
        assert_eq!(result.reason_code, "memory_pressure_critical");

        let mut recovered = test_received_telemetry(20.0, 78.7, 5);
        recovered.telemetry.memory.psi = Some(MemoryPressureStall {
            some_avg60: 0.13,
            full_avg60: 0.13,
            ..MemoryPressureStall::default()
        });
        let result = evaluate_pressure_policy(&caps, Some(&recovered), &cfg);
        assert_ne!(result.state, PressureState::Critical);
        assert!(
            !result.reason_code.starts_with("memory_pressure"),
            "{}",
            result.reason_code
        );
    }

    #[test]
    fn io_psi_requires_a_fresh_sustained_full_stall_and_preserves_disk_floors() {
        let caps = test_capabilities(80.0, 200.0);
        let policy = DiskPressurePolicyConfig::default();
        let mut sample = test_received_telemetry(12.0, 40.0, 0);
        for (pct, expected) in [
            (None, PressureState::Healthy),
            (Some(0.0), PressureState::Healthy),
            (Some(49.99), PressureState::Healthy),
            (Some(50.0), PressureState::Critical),
            (Some(100.0), PressureState::Critical),
            (Some(100.01), PressureState::Healthy),
            (Some(f64::INFINITY), PressureState::Healthy),
            (Some(f64::NAN), PressureState::Healthy),
        ] {
            sample.telemetry.disk.as_mut().unwrap().io_psi_full_avg60 = pct;
            let result = evaluate_pressure_policy(&caps, Some(&sample), &policy);
            assert_eq!(result.state, expected, "{pct:?}");
        }

        sample.telemetry.disk.as_mut().unwrap().io_psi_full_avg60 = Some(55.99);
        let low_disk = test_capabilities(4.0, 200.0);
        let full = evaluate_pressure_policy(&low_disk, Some(&sample), &policy);
        assert_eq!(full.reason_code, "disk_free_below_critical_gb");
        let recovered = refresh_pressure_policy(&caps, &full, &policy);
        assert_eq!(recovered.reason_code, "io_stall_critical");
        assert_eq!(
            recovered.telemetry_received_at_unix_ms,
            full.telemetry_received_at_unix_ms
        );
        let mut missing = refresh_pressure_policy(&WorkerCapabilities::new(), &recovered, &policy);
        assert_eq!(missing.reason_code, "io_stall_critical");
        missing.telemetry_received_at_unix_ms = Some(current_unix_ms() - 91_000);
        let stale = refresh_pressure_policy(&caps, &missing, &policy);
        assert!(!stale.telemetry_fresh);
        assert_eq!(stale.state, PressureState::TelemetryGap);
        assert_eq!(
            refresh_pressure_policy(&low_disk, &stale, &policy).state,
            PressureState::Critical
        );
    }

    #[test]
    fn a_drive_that_no_build_uses_does_not_cost_the_worker() {
        let policy = DiskPressurePolicyConfig::default();
        let roomy = test_capabilities(500.0, 1000.0);
        // Below the free-space warning, where a saturated drive is critical.
        let tight = test_capabilities(20.0, 100.0);
        // The busiest device of the host is always at 100 %, as a volume can be
        // while the drive below it is not.
        let judge = |caps: &WorkerCapabilities, drives: Option<(f64, f64)>, stall| {
            let mut sample = test_received_telemetry(100.0, 40.0, 0);
            let disk = sample.telemetry.disk.as_mut().unwrap();
            disk.drive_utilization = drives.map(|(build_pct, other_pct)| DriveUtilization {
                build_pct,
                other_pct,
            });
            disk.io_psi_full_avg60 = stall;
            evaluate_pressure_policy(caps, Some(&sample), &policy)
        };

        // ts1 on 2026-12-24: the USB drive hangs, the build drive is 9 % busy.
        for stall in [52.97, 54.66] {
            let worker = judge(&roomy, Some((9.0, 100.0)), Some(stall));
            assert_eq!(worker.reason_code, "pressure_healthy");
            assert_eq!(worker.disk_io_util_pct, Some(9.0));
            let refreshed = refresh_pressure_policy(&roomy, &worker, &policy);
            assert_eq!(refreshed.reason_code, "pressure_healthy");
        }
        let worker = judge(&tight, Some((9.0, 100.0)), Some(52.97));
        assert_eq!(worker.reason_code, "disk_free_below_warning_gb");

        for drives in [
            // The build drive stalls itself, alone or together with another.
            Some((100.0, 0.0)),
            Some((100.0, 100.0)),
            Some((50.0, 100.0)),
            // One drive, idle in the moment of the sample (hz3 and hz4), also
            // when the volume on it is at 100 %.
            Some((0.0, 0.0)),
            // No other drive explains the stall. It may be a network mount.
            Some((9.0, 94.9)),
            // Older workers, ZFS, Btrfs, and figures that cannot be true.
            None,
            Some((f64::NAN, 100.0)),
            Some((-1.0, 100.0)),
            Some((9.0, 101.0)),
        ] {
            let worker = judge(&roomy, drives, Some(52.97));
            assert_eq!(worker.reason_code, "io_stall_critical", "{drives:?}");
        }
        // Without a stall, a missing figure leaves the busiest device to judge.
        for (caps, build, reason) in [
            (&roomy, None, "disk_io_high"),
            (&roomy, Some(96.0), "disk_io_high"),
            (&roomy, Some(25.0), "pressure_healthy"),
            (&tight, None, "disk_io_saturated_with_low_headroom"),
            (&tight, Some(96.0), "disk_io_saturated_with_low_headroom"),
            (&tight, Some(25.0), "disk_free_below_warning_gb"),
        ] {
            let worker = judge(caps, build.map(|pct| (pct, 0.0)), None);
            assert_eq!(worker.reason_code, reason, "{build:?}");
        }

        // The worker does not look at a staging folder that only the daemon knows.
        for (root, reason) in [
            ("/data/tmp/rch", "pressure_healthy"),
            ("/mnt/usb/rch", "io_stall_critical"),
        ] {
            let mut caps = roomy.clone();
            caps.build_disk_free_gb = caps.disk_free_gb;
            caps.build_disk_total_gb = caps.disk_total_gb;
            caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
                root: root.into(),
                free_gb: caps.disk_free_gb,
                total_gb: caps.disk_total_gb,
            });
            let worker = judge(&caps, Some((9.0, 100.0)), Some(52.97));
            assert_eq!(worker.reason_code, reason, "{root}");
        }
        // The same goes for project roots.
        for (root, reason) in [
            ("/data/projects", "pressure_healthy"),
            ("/mnt/fast/code", "io_stall_critical"),
        ] {
            let mut caps = roomy.clone();
            caps.projects_root_topology = Some(rch_common::SourceTopology {
                canonical_root: root.into(),
                alias_root: "/dp".into(),
            });
            let worker = judge(&caps, Some((9.0, 100.0)), Some(52.97));
            assert_eq!(worker.reason_code, reason, "{root}");
        }
    }

    #[tokio::test]
    async fn io_psi_poll_blocks_new_admission_and_reservation_until_recovery() {
        use crate::admission::{AdmissionConfig, AdmissionGate, AdmissionVerdict};
        use crate::headroom::{HeadroomConfig, HeadroomEstimator};

        let pool = WorkerPool::new();
        let id = rch_common::WorkerId::new("worker-1");
        pool.add_worker(rch_common::WorkerConfig {
            id: id.clone(),
            host: "worker".into(),
            user: "builder".into(),
            total_slots: 8,
            ..Default::default()
        })
        .await;
        let worker = pool.get(&id).await.unwrap();
        worker.set_status(rch_common::WorkerStatus::Healthy).await;
        worker
            .set_capabilities(test_capabilities(80.0, 200.0))
            .await;
        let endpoint = worker.endpoint_snapshot().await;
        let store = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let monitor =
            DiskPressureMonitor::new(pool, store.clone(), DiskPressurePolicyConfig::default());
        let gate = AdmissionGate::new(
            AdmissionConfig::default(),
            Arc::new(HeadroomEstimator::new(
                Arc::new(crate::history::BuildHistory::new(10)),
                HeadroomConfig::default(),
            )),
        );

        // Even at 97% device utilization the old worker remains eligible
        // with ample free space. Replay hz3's 2026-12-15 stalled sample on
        // that same endpoint, then a later healthy reading.
        let mut wire =
            serde_json::to_value(test_received_telemetry(97.0, 40.0, 0).telemetry).unwrap();
        assert!(worker.reserve_slots(1).await);
        for pct in [None, Some(55.99), Some(0.0)] {
            if let Some(value) = pct {
                wire["disk"]["io_psi_full_avg60_v1"] = serde_json::json!(value);
            }
            let telemetry = WorkerTelemetry::from_json(&wire.to_string()).unwrap();
            assert!(telemetry.is_compatible());
            store.ingest_for_endpoint(telemetry, TelemetrySource::SshPoll, &endpoint);
            let assessment = monitor.evaluate_worker(worker.clone()).await.unwrap();
            if pct == Some(55.99) {
                assert_eq!(assessment.reason_code, "io_stall_critical");
                assert!(assessment.policy_rule.contains("55.99"));
                let admission = gate.evaluate(&worker, id.as_str(), "project").await;
                assert!(
                    matches!(admission, AdmissionVerdict::Reject { reason_code, .. }
                    if reason_code == "admission_critical_pressure")
                );
                assert!(!worker.reserve_slots(1).await);
            } else {
                assert_eq!(assessment.reason_code, "disk_io_high");
                assert!(worker.reserve_slots(1).await);
                worker.release_slots(1).await;
            }
            assert_eq!(worker.used_slots(), 1, "preserve the running build");
        }
        worker.release_slots(1).await;
        assert_eq!(worker.used_slots(), 0);
    }

    #[test]
    fn pressure_policy_marks_telemetry_gap_when_disk_metrics_missing() {
        let caps = WorkerCapabilities::new();
        let cfg = DiskPressurePolicyConfig::default();

        let result = evaluate_pressure_policy(&caps, None, &cfg);
        assert_eq!(result.state, PressureState::TelemetryGap);
        assert_eq!(result.confidence, PressureConfidence::Low);
        assert_eq!(result.reason_code, "disk_metrics_unavailable");
    }

    #[test]
    fn pressure_policy_treats_zero_total_or_nan_free_as_a_telemetry_gap() {
        let cfg = DiskPressurePolicyConfig::default();
        for (free, total) in [(10.0, 0.0), (f64::NAN, 100.0), (10.0, f64::NAN)] {
            let mut caps = WorkerCapabilities::new();
            caps.disk_free_gb = Some(free);
            caps.disk_total_gb = Some(total);
            let result = evaluate_pressure_policy(&caps, None, &cfg);
            assert_eq!(result.state, PressureState::TelemetryGap, "{free}/{total}");
            assert_eq!(result.reason_code, "disk_metrics_unavailable");
        }
    }

    #[test]
    fn telemetry_freshness_sample_and_pressure_rank_mapping() {
        use rch_common::disk_pressure_report::PressureLevel;
        use rch_common::telemetry_freshness::FreshnessVerdict;

        assert_eq!(
            pressure_level_for_state(PressureState::Healthy),
            PressureLevel::Ok
        );
        assert_eq!(
            pressure_level_for_state(PressureState::TelemetryGap),
            PressureLevel::Unknown
        );
        assert_eq!(
            pressure_level_for_state(PressureState::Warning),
            PressureLevel::Warning
        );
        assert_eq!(
            pressure_level_for_state(PressureState::Critical),
            PressureLevel::Critical
        );
        assert_eq!(
            worse_pressure_level(PressureLevel::Ok, PressureLevel::Unknown),
            PressureLevel::Unknown
        );
        assert_eq!(
            worse_pressure_level(PressureLevel::Warning, PressureLevel::Unknown),
            PressureLevel::Warning
        );
        assert_eq!(
            worse_pressure_level(PressureLevel::Warning, PressureLevel::Critical),
            PressureLevel::Critical
        );

        let unknown = PressureAssessment::default();
        assert_eq!(
            telemetry_freshness_sample(&unknown),
            (FreshnessVerdict::Unknown, 0.0)
        );

        let fresh = PressureAssessment {
            confidence: PressureConfidence::High,
            telemetry_age_secs: Some(5),
            telemetry_fresh: true,
            ..PressureAssessment::default()
        };
        assert_eq!(
            telemetry_freshness_sample(&fresh),
            (FreshnessVerdict::Fresh, 1.0)
        );

        let stale = PressureAssessment {
            confidence: PressureConfidence::Medium,
            telemetry_age_secs: Some(300),
            telemetry_fresh: false,
            ..PressureAssessment::default()
        };
        assert_eq!(
            telemetry_freshness_sample(&stale),
            (FreshnessVerdict::Stale, 0.3)
        );
    }

    #[tokio::test]
    async fn evaluate_once_records_remediation_disk_pressure_and_freshness_metrics() {
        use rch_common::disk_pressure_report::{DiskRootKind, PressureLevel};
        use rch_common::telemetry_freshness::FreshnessVerdict;
        use rch_common::{WorkerConfig, WorkerId};

        let metrics = rch_telemetry::remediation::init_global(
            rch_telemetry::remediation::RemediationMetrics::new().expect("remediation metrics"),
        );

        let pool = WorkerPool::new();
        let w_ok = WorkerConfig {
            id: WorkerId::new("remediation-ok"),
            host: "10.0.0.11".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            remote_base: None,
            tools: vec![],
        };
        let w_crit = WorkerConfig {
            id: WorkerId::new("remediation-crit"),
            host: "10.0.0.12".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            remote_base: None,
            tools: vec![],
        };
        pool.add_worker(w_ok).await;
        pool.add_worker(w_crit).await;

        let ok_state = pool.get(&WorkerId::new("remediation-ok")).await.unwrap();
        ok_state
            .set_capabilities(test_capabilities(150.0, 300.0))
            .await;
        let crit_state = pool.get(&WorkerId::new("remediation-crit")).await.unwrap();
        crit_state
            .set_capabilities(test_capabilities(5.0, 200.0))
            .await;

        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let mut fresh_sample = test_received_telemetry(10.0, 20.0, 5);
        fresh_sample.telemetry.worker_id = "remediation-ok".to_string();
        telemetry.ingest_for_endpoint(
            fresh_sample.telemetry,
            rch_telemetry::protocol::TelemetrySource::SshPoll,
            &ok_state.endpoint_snapshot().await,
        );
        let monitor =
            DiskPressureMonitor::new(pool, telemetry, DiskPressurePolicyConfig::default());

        let before_fresh = metrics.telemetry_freshness_count(FreshnessVerdict::Fresh);
        let before_unknown = metrics.telemetry_freshness_count(FreshnessVerdict::Unknown);
        let before_conf = metrics.telemetry_confidence_sample_count();

        monitor.evaluate_once().await.expect("evaluate_once");

        assert!(
            metrics.telemetry_freshness_count(FreshnessVerdict::Fresh) > before_fresh,
            "fresh worker telemetry should increment freshness counter"
        );
        assert!(
            metrics.telemetry_freshness_count(FreshnessVerdict::Unknown) > before_unknown,
            "worker without telemetry should increment unknown freshness counter"
        );
        assert!(
            metrics.telemetry_confidence_sample_count() >= before_conf + 2,
            "both evaluated workers should record confidence samples"
        );
        assert_eq!(
            metrics.disk_pressure_rank(DiskRootKind::TargetRoot),
            rch_telemetry::remediation::pressure_rank(PressureLevel::Critical),
            "fleet worst pressure level should reflect critical worker"
        );
    }
}
