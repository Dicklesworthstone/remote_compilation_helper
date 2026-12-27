//! Predictive disk headroom estimator and per-build space reservation model.
//!
//! Computes minimum required free space with confidence bands so the scheduler
//! can reject or deprioritize workers likely to run out of space mid-build.
//! Uses historical transfer sizes per project when available; falls back to
//! conservative heuristics otherwise.
//!
//! # Reservation Model
//!
//! Each in-flight build claims a reservation from the worker's available headroom.
//! This prevents over-committing shared disks under concurrency.
//!
//! # Confidence Bands
//!
//! The estimator reports a `min`, `expected`, and `max` headroom requirement.
//! The scheduler uses `min` for soft scoring penalties and `expected` for
//! hard admission decisions.

#![allow(dead_code)] // Initial integration; consumers land in follow-on beads.

use crate::disk_pressure::BuildDisk;
use crate::history::BuildHistory;
use rch_common::footprints::{FootprintRecord, FootprintReset, FootprintScope, FootprintSource};
use rch_common::{BuildDiskObservation, BuildDiskPool, BuildLocation, WorkerId};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info};

// =========================================================================
// Configuration
// =========================================================================

/// Configuration for the headroom estimator.
#[derive(Debug, Clone)]
pub struct HeadroomConfig {
    /// Default estimated build size when no historical data is available (GB).
    pub default_build_size_gb: f64,
    /// Safety multiplier applied to estimates (e.g. 1.5 = 50% overhead margin).
    pub safety_multiplier: f64,
    /// Maximum number of historical builds to sample per project.
    pub max_sample_size: usize,
    /// Minimum free space that must remain after reservation (GB).
    pub floor_free_gb: f64,
    /// Whether to use historical transfer sizes for estimation.
    pub use_historical_data: bool,
}

impl Default for HeadroomConfig {
    fn default() -> Self {
        Self {
            default_build_size_gb: 5.0,
            safety_multiplier: 1.5,
            max_sample_size: 20,
            floor_free_gb: 10.0,
            use_historical_data: true,
        }
    }
}

// =========================================================================
// Estimation Types
// =========================================================================

/// Confidence band for a headroom estimate.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct HeadroomEstimate {
    /// Minimum expected build size (GB) — optimistic.
    pub min_gb: f64,
    /// Expected build size (GB) — central estimate.
    pub expected_gb: f64,
    /// Maximum expected build size (GB) — conservative.
    pub max_gb: f64,
    /// Confidence level (0.0-1.0) based on data quality.
    pub confidence: f64,
    /// Number of historical samples used.
    pub sample_count: usize,
    /// Whether a fallback heuristic was used.
    pub is_fallback: bool,
}

/// Decision outcome from headroom admission check.
#[derive(Debug, Clone, Serialize)]
pub struct HeadroomDecision {
    /// Worker being evaluated.
    pub worker_id: WorkerId,
    /// Whether the worker has sufficient headroom.
    pub sufficient: bool,
    /// Estimated build headroom requirement.
    pub estimate: HeadroomEstimate,
    /// Worker's current free disk space (GB).
    pub disk_free_gb: f64,
    /// Currently reserved space on the worker (GB).
    pub reserved_gb: f64,
    /// Effective free space after reservations (GB).
    pub effective_free_gb: f64,
    /// Floor free space that must be maintained (GB).
    pub floor_gb: f64,
    /// Reason code for diagnostics.
    pub reason_code: String,
    /// Decision path for auditing.
    pub decision_path: String,
}

/// Reservation for an in-flight build's estimated disk usage.
#[derive(Debug, Clone)]
struct Reservation {
    /// Build ID holding this reservation.
    build_id: u64,
    /// Worker ID where space is reserved.
    worker_id: WorkerId,
    /// Reserved space (GB).
    reserved_gb: f64,
    /// Project ID for correlation.
    project_id: String,
}

// =========================================================================
// Headroom Estimator
// =========================================================================

/// Predictive disk headroom estimator.
///
/// Computes per-build space requirements and manages concurrent reservations
/// to prevent over-committing worker disks.
pub struct HeadroomEstimator {
    history: Arc<BuildHistory>,
    config: HeadroomConfig,
    /// Active reservations indexed by build_id.
    reservations: Arc<RwLock<HashMap<u64, Reservation>>>,
}

impl HeadroomEstimator {
    /// Create a new headroom estimator.
    pub fn new(history: Arc<BuildHistory>, config: HeadroomConfig) -> Self {
        Self {
            history,
            config,
            reservations: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Estimate headroom required for a build of the given project.
    ///
    /// Uses historical transfer sizes when available; falls back to the
    /// configured default when no data exists.
    pub fn estimate_build_headroom(&self, project_id: &str) -> HeadroomEstimate {
        if !self.config.use_historical_data {
            return self.fallback_estimate();
        }

        let builds = self
            .history
            .by_project(project_id, self.config.max_sample_size);
        let transfer_sizes: Vec<f64> = builds
            .iter()
            .filter(|b| b.location == BuildLocation::Remote && b.exit_code == 0)
            .filter_map(|b| b.bytes_transferred)
            .map(|bytes| bytes as f64 / (1024.0 * 1024.0 * 1024.0)) // Convert to GB
            .collect();

        if transfer_sizes.is_empty() {
            return self.fallback_estimate();
        }

        let n = transfer_sizes.len();
        let mean = transfer_sizes.iter().sum::<f64>() / n as f64;

        // Compute standard deviation for confidence bands
        let variance = if n > 1 {
            transfer_sizes
                .iter()
                .map(|x| (x - mean).powi(2))
                .sum::<f64>()
                / (n - 1) as f64
        } else {
            0.0
        };
        let std_dev = variance.sqrt();

        // Apply safety multiplier to get expected requirement
        let expected = mean * self.config.safety_multiplier;
        let min = (mean - std_dev).max(0.1) * self.config.safety_multiplier;
        let max = (mean + 2.0 * std_dev) * self.config.safety_multiplier;

        // Confidence based on sample size (saturates at ~10 samples)
        let confidence = 1.0 - (1.0 / (n as f64 + 1.0));

        HeadroomEstimate {
            min_gb: min,
            expected_gb: expected,
            max_gb: max,
            confidence,
            sample_count: n,
            is_fallback: false,
        }
    }

    /// Fallback estimate when no historical data is available.
    fn fallback_estimate(&self) -> HeadroomEstimate {
        let default = self.config.default_build_size_gb;
        HeadroomEstimate {
            min_gb: default * 0.5,
            expected_gb: default * self.config.safety_multiplier,
            max_gb: default * self.config.safety_multiplier * 2.0,
            confidence: 0.2, // Low confidence without data
            sample_count: 0,
            is_fallback: true,
        }
    }

    /// Check if a worker has sufficient headroom for a build.
    ///
    /// Accounts for existing reservations to prevent over-committing
    /// shared disk space under concurrency.
    pub async fn check_headroom(
        &self,
        worker_id: &WorkerId,
        project_id: &str,
        disk_free_gb: f64,
    ) -> HeadroomDecision {
        let estimate = self.estimate_build_headroom(project_id);
        let reserved = self.total_reserved_for_worker(worker_id).await;
        let effective_free = disk_free_gb - reserved;
        let required = estimate.expected_gb + self.config.floor_free_gb;

        let sufficient = effective_free >= required;

        let (reason_code, decision_path) = if sufficient {
            (
                "headroom_sufficient".to_string(),
                format!(
                    "effective_free({:.2}GB) >= required({:.2}GB) [estimate={:.2}GB + floor={:.2}GB]",
                    effective_free, required, estimate.expected_gb, self.config.floor_free_gb
                ),
            )
        } else {
            (
                "headroom_insufficient".to_string(),
                format!(
                    "effective_free({:.2}GB) < required({:.2}GB) [estimate={:.2}GB + floor={:.2}GB, reserved={:.2}GB]",
                    effective_free,
                    required,
                    estimate.expected_gb,
                    self.config.floor_free_gb,
                    reserved
                ),
            )
        };

        debug!(
            worker = %worker_id,
            project = project_id,
            sufficient,
            disk_free_gb,
            reserved_gb = reserved,
            effective_free_gb = effective_free,
            estimate_expected_gb = estimate.expected_gb,
            estimate_confidence = estimate.confidence,
            sample_count = estimate.sample_count,
            is_fallback = estimate.is_fallback,
            "Headroom check"
        );

        HeadroomDecision {
            worker_id: worker_id.clone(),
            sufficient,
            estimate,
            disk_free_gb,
            reserved_gb: reserved,
            effective_free_gb: effective_free,
            floor_gb: self.config.floor_free_gb,
            reason_code,
            decision_path,
        }
    }

    /// Create a reservation for a build about to start.
    ///
    /// Returns the reserved space in GB.
    pub async fn reserve(&self, build_id: u64, worker_id: &WorkerId, project_id: &str) -> f64 {
        let estimate = self.estimate_build_headroom(project_id);
        let reserved_gb = estimate.expected_gb;

        let reservation = Reservation {
            build_id,
            worker_id: worker_id.clone(),
            reserved_gb,
            project_id: project_id.to_string(),
        };

        info!(
            build_id,
            worker = %worker_id,
            project = project_id,
            reserved_gb,
            "Created headroom reservation"
        );

        self.reservations
            .write()
            .await
            .insert(build_id, reservation);
        reserved_gb
    }

    /// Release a reservation when a build completes.
    pub async fn release(&self, build_id: u64) -> Option<f64> {
        let reservation = self.reservations.write().await.remove(&build_id)?;

        debug!(
            build_id,
            worker = %reservation.worker_id,
            released_gb = reservation.reserved_gb,
            "Released headroom reservation"
        );

        Some(reservation.reserved_gb)
    }

    /// Get total reserved space for a specific worker.
    ///
    /// Unifies authoritative active build reservations from [`BuildHistory`]
    /// (explicit `disk_headroom_gib`, recovered-build priors, and pending
    /// learned footprints) with any non-overlapping manual reservations.
    pub async fn total_reserved_for_worker(&self, worker_id: &WorkerId) -> f64 {
        self.reserved_on_disk(worker_id, None).await
    }

    /// The part of [`Self::total_reserved_for_worker`] that takes room from
    /// `disk`. A build whose disk is not known counts on both.
    async fn reserved_on_disk(&self, worker_id: &WorkerId, disk: Option<BuildDisk>) -> f64 {
        let mut by_build: HashMap<u64, f64> = self
            .history
            .active_disk_reservations_for_worker(worker_id.as_str(), disk)
            .into_iter()
            .map(|(build_id, reserved_gb, _)| (build_id, reserved_gb))
            .collect();

        for r in self
            .reservations
            .read()
            .await
            .values()
            .filter(|r| &r.worker_id == worker_id)
        {
            by_build
                .entry(r.build_id)
                .and_modify(|existing| *existing = existing.max(r.reserved_gb))
                .or_insert(r.reserved_gb);
        }

        by_build.values().sum()
    }

    /// Get all active reservations summary.
    pub async fn reservation_summary(&self) -> Vec<(u64, WorkerId, f64, String)> {
        let mut by_build: HashMap<u64, (WorkerId, f64, String)> = self
            .history
            .active_disk_reservations()
            .into_iter()
            .map(|(build_id, worker_id, reserved_gb, project_id)| {
                (
                    build_id,
                    (WorkerId::new(worker_id), reserved_gb, project_id),
                )
            })
            .collect();

        for r in self.reservations.read().await.values() {
            by_build
                .entry(r.build_id)
                .and_modify(|entry| entry.1 = entry.1.max(r.reserved_gb))
                .or_insert_with(|| (r.worker_id.clone(), r.reserved_gb, r.project_id.clone()));
        }

        by_build
            .into_iter()
            .map(|(build_id, (worker_id, reserved_gb, project_id))| {
                (build_id, worker_id, reserved_gb, project_id)
            })
            .collect()
    }

    /// Get the number of active reservations.
    pub async fn reservation_count(&self) -> usize {
        self.reservation_summary().await.len()
    }

    /// Compute a headroom score for worker selection scoring (0.0-1.0).
    ///
    /// Returns 1.0 if the worker has ample headroom (>2x required),
    /// scales linearly down to 0.0 at the minimum threshold. `disk` is the one
    /// that `disk_free_gb` was measured on, if the worker has two: what builds
    /// hold on the other one takes nothing from it.
    pub(crate) async fn headroom_score(
        &self,
        worker_id: &WorkerId,
        project_id: &str,
        disk_free_gb: f64,
        disk: Option<BuildDisk>,
    ) -> f64 {
        let estimate = self.estimate_build_headroom(project_id);
        let reserved = self.reserved_on_disk(worker_id, disk).await;
        let effective_free = disk_free_gb - reserved;
        let required = estimate.expected_gb + self.config.floor_free_gb;

        if required <= 0.0 {
            return 1.0;
        }

        // Score: ratio of effective free to required, capped at [0.0, 1.0]
        // At 2x required headroom, score = 1.0
        // At exactly required, score = 0.5
        // Below required, score approaches 0.0
        let ratio = effective_free / required;
        (ratio / 2.0).clamp(0.0, 1.0)
    }
}

// =========================================================================
// Learned build footprints (bd-wv746)
// =========================================================================

/// Samples retained per project and command, including its high-water marks.
const FOOTPRINT_SAMPLES: usize = 8;
/// Finished builds of a package set after which an older stop of one of its
/// commands no longer speaks for the whole set. The window has room for them
/// beside two stops.
const RUNS_THAT_END_A_SET_STOP: usize = 6;
/// Bound both the retained lane proofs and their independent high-water books.
const FOOTPRINT_POOLS: usize = 8;
/// A footprint older than this no longer describes the project.
const FOOTPRINT_MAX_AGE_SECS: i64 = 30 * 24 * 60 * 60;
/// How long the largest run of a shared row counts after `FOOTPRINT_SAMPLES - 1`
/// newer ones ([`FootprintBook::shared_estimate_gib`]).
const SHARED_FOOTPRINT_AGE_SECS: i64 = 3 * 24 * 60 * 60;
/// Growth below this is measurement noise (free space is sampled in whole GiB).
const FOOTPRINT_MIN_GROWTH_GIB: f64 = 1.0;

/// Exact command options and profile settings affect output size. A small
/// package check must not establish the budget for a full workspace test.
/// Version 3 admits only attributed allocation: version 2's pooled totals
/// cannot distinguish a cold build from artifacts left by unrelated commands.
/// Ignoring them restores the conservative prior immediately, without making
/// an already-starved command run successfully before it can be admitted.
pub fn footprint_key(project_id: &str, command: &str) -> String {
    serde_json::to_string(&(
        3_u8,
        footprint_project(project_id),
        footprint_command(command).as_ref(),
    ))
    .expect("string tuple serializes")
}

/// Stands for a per-run stamp in an exact footprint key.
const FOOTPRINT_RUN_STAMP: &str = "{run}";

/// A command that names a per-run scratch directory, such as a gate's
/// `scratch/gate-of-record/20261211T054021829884Z-2028c2417cb7`, names the
/// run, not the work: keyed verbatim, each run's rows start with no history
/// of their own and take the family's high-water (bead mt-wqli70). A path
/// component or argument that is exactly a UTC timestamp in ISO 8601 basic
/// form, optionally followed by `-<hex>`, is replaced by `{run}`. A command
/// without such a stamp keeps its existing key. Warm-pool evidence stays
/// verbatim: a new run's directory is not the old run's warm output.
pub(crate) fn footprint_command(command: &str) -> std::borrow::Cow<'_, str> {
    let command = command.trim();
    let delimiter = |ch: char| ch.is_whitespace() || matches!(ch, '/' | '=' | '\'' | '"' | ',');
    if !command.split(delimiter).any(is_run_stamp) {
        return std::borrow::Cow::Borrowed(command);
    }
    let mut normalized = String::with_capacity(command.len());
    let mut start = 0;
    for (index, ch) in command.char_indices() {
        if delimiter(ch) {
            let component = &command[start..index];
            normalized.push_str(if is_run_stamp(component) {
                FOOTPRINT_RUN_STAMP
            } else {
                component
            });
            normalized.push(ch);
            start = index + ch.len_utf8();
        }
    }
    let last = &command[start..];
    normalized.push_str(if is_run_stamp(last) {
        FOOTPRINT_RUN_STAMP
    } else {
        last
    });
    std::borrow::Cow::Owned(normalized)
}

/// `YYYYMMDDTHHMMSS`, up to nine fractional digits, an optional `Z`, and an
/// optional `-<hex>` suffix (a gate appends its certified head).
fn is_run_stamp(component: &str) -> bool {
    let (stamp, suffix) = component
        .split_once('-')
        .map_or((component, None), |(stamp, suffix)| (stamp, Some(suffix)));
    let stamp = stamp.strip_suffix('Z').unwrap_or(stamp);
    let Some((date, clock)) = stamp.split_once('T') else {
        return false;
    };
    let field = |digits: &str, range: std::ops::RangeInclusive<u32>| {
        digits
            .parse::<u32>()
            .is_ok_and(|value| range.contains(&value))
    };
    date.len() == 8
        && (6..=15).contains(&clock.len())
        && date
            .bytes()
            .chain(clock.bytes())
            .all(|byte| byte.is_ascii_digit())
        && field(&date[4..6], 1..=12)
        && field(&date[6..8], 1..=31)
        && field(&clock[0..2], 0..=23)
        && field(&clock[2..4], 0..=59)
        && field(&clock[4..6], 0..=60)
        && suffix
            .is_none_or(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Clean-overlay ownership is per invocation, but its project evidence must
/// survive the next invocation. Strip only the suffix the hook generates.
pub(crate) fn footprint_project(project_id: &str) -> &str {
    rch_common::pooled_target_key::overlay_build_project(project_id).unwrap_or(project_id)
}

/// Version 3 accepted ambiguous total-only receipts. Version 4 learned
/// attributed allocation, but classified scope from raw whitespace. Version 5
/// uses parsed Cargo arguments, so old incorrectly grouped samples cannot
/// inflate a narrow invocation's budget.
pub fn family_footprint_key(project_id: &str, command: &str) -> String {
    serde_json::to_string(&(
        5_u8,
        footprint_project(project_id),
        "family",
        command_footprint_kind(command),
        rch_common::BuildDiskBudget::has_wide_scope(command),
    ))
    .expect("string tuple serializes")
}

/// Version 6 keys a narrow Cargo command's family by its literal `-p`
/// package set as well (bd-e4yxe). The version 5 narrow family pools every
/// package's tests, so a one-crate filter was charged the heaviest package
/// the project ever tested. `None` when the command has no package set.
pub fn package_family_footprint_key(project_id: &str, command: &str) -> Option<String> {
    let packages = rch_common::BuildDiskBudget::package_scope(command)?;
    Some(
        serde_json::to_string(&(
            6_u8,
            footprint_project(project_id),
            "family",
            command_footprint_kind(command),
            packages,
        ))
        .expect("string tuple serializes"),
    )
}

/// Version 7 keys an unclassified command's family by the script it runs, so
/// that a script nobody has measured is not charged the project's largest one
/// (bd-n8scr). `None` when the command names no script.
///
/// Unlike a package set's family it does not mark budget stops. The arguments
/// of a script can decide its work, so one stopped run says little about the
/// others, and the stopped command keeps the stop in its own row.
pub fn script_family_footprint_key(project_id: &str, command: &str) -> Option<String> {
    let script = rch_common::BuildDiskBudget::script_name(command)?;
    Some(
        serde_json::to_string(&(
            7_u8,
            footprint_project(project_id),
            "family",
            command_footprint_kind(command),
            script,
        ))
        .expect("string tuple serializes"),
    )
}

/// The classifier cannot see inside an unclassified command: a script that
/// `rch exec --job` offloads, or an isolated-source `cargo fmt --check`. All
/// of a project's unclassified commands share one "other" family per scope,
/// so that family's high-water belongs to the project's largest such job, and
/// it is no evidence about this one once this one has been measured.
pub(crate) fn unclassified_footprint_command(command: &str) -> bool {
    rch_common::BuildDiskBudget::command_kind(command).is_none()
}

/// Version 4's two scopes contain attributed measurements, but raw flag
/// matching could put a wide command in either bucket. Wide work retains both
/// high-water marks; neither bucket establishes a new narrow command's cost.
pub(crate) fn legacy_scoped_family_footprint_keys(project_id: &str, command: &str) -> [String; 2] {
    let kind = command_footprint_kind(command);
    [false, true].map(|wide| {
        serde_json::to_string(&(4_u8, footprint_project(project_id), "family", &kind, wide))
            .expect("string tuple serializes")
    })
}

/// Version 2 mixed narrow and workspace-wide jobs, and charged whole retained
/// pools to each family. Preserve that upper bound for wide jobs, but do not
/// attribute it to a new narrow command whose actual scope was never recorded.
pub(crate) fn unscoped_family_footprint_key(project_id: &str, command: &str) -> String {
    let kind = command_footprint_kind(command);
    serde_json::to_string(&(2_u8, footprint_project(project_id), "family", kind))
        .expect("string tuple serializes")
}

/// Old free-filesystem deltas can raise a budget, but never prove a small one.
pub fn legacy_footprint_key(project_id: &str, command: &str) -> String {
    let kind = command_footprint_kind(command);
    format!("{}\u{1f}{kind}", footprint_project(project_id))
}

/// Incremental evidence never crosses an endpoint or exact command boundary.
/// Its versioned namespace is separate from legacy total-output evidence.
pub(crate) fn warm_footprint_key(
    project_id: &str,
    command: &str,
    endpoint: &crate::workers::WorkerEndpointIdentity,
) -> String {
    serde_json::to_string(&(
        BuildDiskObservation::VERSION,
        "warm_pool",
        footprint_project(project_id),
        command.trim(),
        endpoint,
    ))
    .expect("warm footprint key serializes")
}

pub fn cold_build_footprint_gib(command: &str) -> Option<f64> {
    rch_common::BuildDiskBudget::cold_growth_gib(command).map(f64::from)
}

/// An explicit job can run a script outside the compilation classifier.
/// A generic worker preview has no such implicit reservation.
pub(crate) const JOB_COLD_FOOTPRINT_GIB: f64 = 16.0;

pub(crate) fn cold_job_footprint_gib(command: &str) -> f64 {
    cold_build_footprint_gib(command).unwrap_or(JOB_COLD_FOOTPRINT_GIB)
}

/// Only recognized schemas may be inspected or removed by operator selection.
/// Unknown versions and malformed keys remain available for newer readers.
struct ParsedFootprintKey {
    source: FootprintSource,
    version: u32,
    project: String,
    kind: String,
    scope: Option<FootprintScope>,
    command: Option<String>,
    endpoint_host: Option<String>,
    /// A version 6 family's package set.
    packages: Option<Vec<String>>,
    /// A version 7 family's script.
    script: Option<String>,
}

fn command_footprint_kind(command: &str) -> String {
    rch_common::BuildDiskBudget::command_kind(command)
        .map_or_else(|| "other".to_string(), |kind| format!("{kind:?}"))
}

fn footprint_scope(wide: bool) -> FootprintScope {
    if wide {
        FootprintScope::Wide
    } else {
        FootprintScope::Narrow
    }
}

fn known_footprint_kind(kind: &str) -> bool {
    matches!(
        kind,
        "other"
            | "CargoBuild"
            | "CargoTest"
            | "CargoCheck"
            | "CargoClippy"
            | "CargoDoc"
            | "CargoNextest"
            | "CargoBench"
            | "CargoZigbuild"
            | "Rustc"
            | "Gcc"
            | "Gpp"
            | "Clang"
            | "Clangpp"
            | "Make"
            | "CmakeBuild"
            | "Ninja"
            | "Meson"
            | "BunTest"
            | "BunTypecheck"
            | "GoBuild"
            | "GoTest"
            | "GoVet"
            | "Tsc"
            | "NixBuild"
            | "Job"
    )
}

impl ParsedFootprintKey {
    fn parse(key: &str, warm: bool) -> Option<Self> {
        let parsed = if warm {
            let (version, namespace, project, command, endpoint): (
                u32,
                String,
                String,
                String,
                crate::workers::WorkerEndpointIdentity,
            ) = serde_json::from_str(key).ok()?;
            if version != BuildDiskObservation::VERSION || namespace != "warm_pool" {
                return None;
            }
            rch_common::footprints::validate_selection(&project, Some(&command)).ok()?;
            Self {
                source: FootprintSource::Warm,
                version,
                project,
                kind: command_footprint_kind(&command),
                scope: Some(footprint_scope(
                    rch_common::BuildDiskBudget::has_wide_scope(&command),
                )),
                command: Some(command.trim().to_owned()),
                endpoint_host: Some(endpoint.host),
                packages: None,
                script: None,
            }
        } else if let Ok((version, project, command)) =
            serde_json::from_str::<(u32, String, String)>(key)
        {
            if !matches!(version, 2 | 3) {
                return None;
            }
            rch_common::footprints::validate_selection(&project, Some(&command)).ok()?;
            Self {
                source: FootprintSource::Exact,
                version,
                project,
                kind: command_footprint_kind(&command),
                scope: Some(footprint_scope(
                    rch_common::BuildDiskBudget::has_wide_scope(&command),
                )),
                command: Some(command.trim().to_owned()),
                endpoint_host: None,
                packages: None,
                script: None,
            }
        } else if let Ok((version, project, namespace, kind)) =
            serde_json::from_str::<(u32, String, String, String)>(key)
        {
            if version != 2 || namespace != "family" || !known_footprint_kind(&kind) {
                return None;
            }
            Self {
                source: FootprintSource::Family,
                version,
                project,
                kind,
                scope: None,
                command: None,
                endpoint_host: None,
                packages: None,
                script: None,
            }
        } else if let Ok((version, project, namespace, kind, scope)) =
            serde_json::from_str::<(u32, String, String, String, bool)>(key)
        {
            if !matches!(version, 3..=5) || namespace != "family" || !known_footprint_kind(&kind) {
                return None;
            }
            Self {
                source: FootprintSource::Family,
                version,
                project,
                kind,
                scope: Some(footprint_scope(scope)),
                command: None,
                endpoint_host: None,
                packages: None,
                script: None,
            }
        } else if let Ok((version, project, namespace, kind, packages)) =
            serde_json::from_str::<(u32, String, String, String, Vec<String>)>(key)
        {
            if version != 6
                || namespace != "family"
                || !known_footprint_kind(&kind)
                || packages.is_empty()
                || packages.iter().any(|package| package.trim().is_empty())
            {
                return None;
            }
            Self {
                source: FootprintSource::Family,
                version,
                project,
                kind,
                scope: Some(FootprintScope::Narrow),
                // Shown as the scoping arguments; never matched as a command.
                command: Some(
                    packages
                        .iter()
                        .map(|package| format!("-p {package}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                endpoint_host: None,
                packages: Some(packages),
                script: None,
            }
        } else if let Ok((version, project, namespace, kind, script)) =
            serde_json::from_str::<(u32, String, String, String, String)>(key)
        {
            if version != 7 || namespace != "family" || kind != "other" {
                return None;
            }
            Self {
                source: FootprintSource::Family,
                version,
                project,
                kind,
                // Its runs count whatever their arguments.
                scope: None,
                // Shown as the script's name; never matched as a command.
                command: Some(script.clone()),
                endpoint_host: None,
                packages: None,
                script: Some(script),
            }
        } else {
            if key.trim_start().starts_with('[') {
                return None;
            }
            let (project, kind) = key.rsplit_once('\u{1f}')?;
            if !known_footprint_kind(kind) {
                return None;
            }
            Self {
                source: FootprintSource::Legacy,
                version: 1,
                project: project.to_owned(),
                kind: kind.to_owned(),
                scope: None,
                command: None,
                endpoint_host: None,
                packages: None,
                script: None,
            }
        };
        rch_common::footprints::validate_selection(&parsed.project, parsed.command.as_deref())
            .ok()?;
        Some(parsed)
    }

    fn matches_project(&self, project: &str) -> bool {
        footprint_project(&self.project) == footprint_project(project)
    }

    fn matches_snapshot(&self, project: &str, command: Option<&str>) -> bool {
        if !self.matches_project(project) {
            return false;
        }
        let Some(command) = command else {
            return true;
        };
        match self.source {
            FootprintSource::Exact | FootprintSource::Warm => self.matches_command(command),
            FootprintSource::Legacy => self.kind == command_footprint_kind(command),
            FootprintSource::Family => {
                if self.kind != command_footprint_kind(command) {
                    return false;
                }
                if let Some(packages) = &self.packages {
                    return rch_common::BuildDiskBudget::package_scope(command).as_ref()
                        == Some(packages);
                }
                if self.script.is_some() {
                    return rch_common::BuildDiskBudget::script_name(command) == self.script;
                }
                let scope = footprint_scope(rch_common::BuildDiskBudget::has_wide_scope(command));
                if matches!(self.version, 2 | 4) {
                    scope == FootprintScope::Wide
                } else {
                    self.scope == Some(scope)
                }
            }
        }
    }

    fn matches_forget(&self, project: &str, command: Option<&str>) -> bool {
        self.matches_project(project)
            && command.is_none_or(|command| {
                matches!(self.source, FootprintSource::Exact | FootprintSource::Warm)
                    && self.matches_command(command)
            })
    }

    /// Exact keys hold the command without run stamps (older keys and warm
    /// keys hold it verbatim), so a selection by any run's command finds both.
    fn matches_command(&self, command: &str) -> bool {
        self.command.as_deref().is_some_and(|recorded| {
            recorded == command.trim()
                || (self.source == FootprintSource::Exact
                    && recorded == footprint_command(command).as_ref())
        })
    }

    fn record(self) -> FootprintRecord {
        FootprintRecord {
            source: self.source,
            version: self.version,
            retired: matches!(
                (self.source, self.version),
                (FootprintSource::Exact, 2) | (FootprintSource::Family, 3)
            ),
            kind: Some(self.kind),
            scope: self.scope,
            command: self.command,
            endpoint_host: self.endpoint_host,
            sample_count: 0,
            valid_sample_count: 0,
            complete_sample_count: 0,
            high_water_gib: None,
            latest_observed_unix: None,
            pool_count: 0,
            qualified_pool_count: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, serde::Deserialize)]
struct FootprintSample {
    growth_gib: f64,
    observed_unix: i64,
    /// For exact entries, only a successful attributed observation with an
    /// empty output baseline establishes complete cold evidence. Family and
    /// nonempty-baseline entries remain incomplete lower bounds. Pool entries
    /// use this flag for successful incremental evidence under their separate
    /// verified retained-pool condition.
    #[serde(default)]
    complete: bool,
    /// The worker stopped this build when its growth passed the build's own
    /// reservation, so the sample shows only that the build needs more than
    /// that budget, not how much more. A daemon that predates the flag reads
    /// such a sample as the plain incomplete lower bound it also is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    budget_stopped: bool,
}

impl FootprintSample {
    fn valid_at(&self, now_unix: i64) -> bool {
        self.growth_gib.is_finite()
            && self.growth_gib >= FOOTPRINT_MIN_GROWTH_GIB
            && (0..=FOOTPRINT_MAX_AGE_SECS).contains(&now_unix.saturating_sub(self.observed_unix))
    }
}

/// A tie cannot prove the command grew past a previous stop. Keep the
/// newest stop at the maximum independently of the newest measurement,
/// so either can expire without changing the timestamp of the other.
fn high_water_stop(samples: &VecDeque<FootprintSample>, now_unix: i64) -> Option<usize> {
    samples
        .iter()
        .enumerate()
        .filter(|(_, sample)| sample.valid_at(now_unix))
        .max_by(|(_, a), (_, b)| {
            a.growth_gib
                .total_cmp(&b.growth_gib)
                .then(a.budget_stopped.cmp(&b.budget_stopped))
        })
        .filter(|(_, sample)| sample.budget_stopped)
        .map(|(index, _)| index)
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolFootprint {
    identity: [u8; 32],
    /// Only a successful, complete receipt may create an anchor. A failed or
    /// cancelled attempt removes it without erasing larger observed growth.
    anchor: Option<BuildDiskPool>,
    observed_unix: i64,
    /// An anchor alone is not a measurement of an incremental execution.
    qualified: bool,
    samples: VecDeque<FootprintSample>,
}

impl PoolFootprint {
    fn fresh_at(&self, now_unix: i64) -> bool {
        (0..=FOOTPRINT_MAX_AGE_SECS).contains(&now_unix.saturating_sub(self.observed_unix))
    }
}

/// Append one sample, observed at its own time, under the retention rule.
fn record_footprint_sample(samples: &mut VecDeque<FootprintSample>, sample: FootprintSample) {
    samples.retain(|retained| retained.valid_at(sample.observed_unix));
    samples.push_back(sample);
    if samples.len() > FOOTPRINT_SAMPLES {
        let high_water = samples
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.growth_gib.total_cmp(&b.growth_gib))
            .map(|(index, _)| index);
        let complete_high_water = samples
            .iter()
            .enumerate()
            .filter(|(_, sample)| sample.complete)
            .max_by(|(_, a), (_, b)| a.growth_gib.total_cmp(&b.growth_gib))
            .map(|(index, _)| index);
        let stopped_high_water = high_water_stop(samples, sample.observed_unix);
        let excess = samples.len() - FOOTPRINT_SAMPLES;
        let mut removed = 0;
        let mut index = 0;
        samples.retain(|_| {
            let keep = Some(index) == high_water
                || Some(index) == complete_high_water
                || Some(index) == stopped_high_water
                || removed == excess;
            index += 1;
            if !keep {
                removed += 1;
            }
            keep
        });
    }
}

/// Recent cold output measurements and conditional incremental observations.
/// Partial builds and worker df changes cannot establish a complete footprint.
/// Warm estimates require separate pool evidence. Retain high-water marks so
/// repeated small builds cannot erase evidence of a larger allocation.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
pub struct FootprintBook {
    #[serde(default)]
    entries: HashMap<String, VecDeque<FootprintSample>>,
    #[serde(default)]
    pools: HashMap<String, VecDeque<PoolFootprint>>,
    /// The most memory that one process of a build has held (bd-4uo9p), by
    /// [`memory_key`].
    #[serde(default)]
    largest_processes: HashMap<String, MemoryPeak>,
    /// The most that all processes of a build have held at one time.
    #[serde(default)]
    whole_builds: HashMap<String, MemoryPeak>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemoryOf {
    /// Shows which workers are too small, whatever else runs there.
    LargestProcess,
    /// What the worker's ledger has to keep free beside the other builds.
    WholeBuild,
}

/// Only the largest one counts, for as long as a disk sample: a build that
/// finds most crates compiled says nothing about the one that needs the memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
struct MemoryPeak {
    bytes: u64,
    observed_unix: i64,
}

impl MemoryPeak {
    /// Every worker has room for less, so the book does not keep it.
    const MIN_BYTES: u64 = rch_common::BuildDiskBudget::GIB;

    fn valid_at(&self, now_unix: i64) -> bool {
        self.bytes >= Self::MIN_BYTES
            && (0..=FOOTPRINT_MAX_AGE_SECS).contains(&now_unix.saturating_sub(self.observed_unix))
    }
}

impl FootprintBook {
    /// Load a persisted book. A missing or unreadable file is an empty book:
    /// admission then uses conservative cold requirements.
    pub fn load(path: &std::path::Path) -> Self {
        let mut book: Self = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::warn!(path = %path.display(), %error, "ignoring unreadable footprint book");
                Self::default()
            }),
            Err(_) => Self::default(),
        };
        book.merge_run_stamped_keys();
        book.seed_narrow_families();
        book
    }

    /// Exact keys written before [`footprint_command`] dropped run stamps
    /// hold one run each. Move their samples to the key every later run uses,
    /// replayed oldest first through the retention rule a new sample takes,
    /// so a row's earlier runs fund its next one from the first restart.
    fn merge_run_stamped_keys(&mut self) {
        let mut merged: HashMap<String, Vec<FootprintSample>> = HashMap::new();
        let keys: Vec<String> = self.entries.keys().cloned().collect();
        for key in keys {
            let Ok((3, project, command)) = serde_json::from_str::<(u32, String, String)>(&key)
            else {
                continue;
            };
            let rekeyed = footprint_key(&project, &command);
            if rekeyed != key
                && let Some(samples) = self.entries.remove(&key)
            {
                merged.entry(rekeyed).or_default().extend(samples);
            }
        }
        self.replay_samples(merged);
    }

    /// Package families start with the daemon that first writes them, but
    /// learning also records every build under its exact command. Rebuild a
    /// package family that has no row from the exact rows of its package set.
    /// Otherwise an upgraded daemon funds each package set from the project's
    /// heaviest narrow command until one of its builds is admitted at that
    /// size, and then from that one sample alone, below what the set's other
    /// commands already measured (bd-e4yxe). An existing row is left alone.
    /// Script families start the same way. Without their rows the next new row
    /// of a gate that needs 57 GiB would start from the prior (bd-n8scr).
    fn seed_narrow_families(&mut self) {
        let mut seeded: HashMap<String, Vec<FootprintSample>> = HashMap::new();
        for (key, samples) in &self.entries {
            let Ok((3, project, command)) = serde_json::from_str::<(u32, String, String)>(key)
            else {
                continue;
            };
            let package_family = package_family_footprint_key(&project, &command);
            let tracks_stops = package_family.is_some();
            let Some(family) = package_family
                .or_else(|| script_family_footprint_key(&project, &command))
                .filter(|family| !self.entries.contains_key(family))
            else {
                continue;
            };
            // As when learned: only a package set keeps a budget stop, and no
            // family sample proves a complete build of another command.
            seeded
                .entry(family)
                .or_default()
                .extend(samples.iter().map(|sample| FootprintSample {
                    complete: false,
                    budget_stopped: tracks_stops && sample.budget_stopped,
                    ..*sample
                }));
        }
        self.replay_samples(seeded);
    }

    /// Merge samples into their rows, replayed oldest first through the
    /// retention rule a new sample takes.
    fn replay_samples(&mut self, rows: HashMap<String, Vec<FootprintSample>>) {
        for (key, mut samples) in rows {
            samples.extend(self.entries.remove(&key).unwrap_or_default());
            samples.sort_by_key(|sample| sample.observed_unix);
            let entry = self.entries.entry(key).or_default();
            for sample in samples {
                record_footprint_sample(entry, sample);
            }
        }
    }

    /// Persist with write-then-rename so a crash leaves the old book intact.
    pub fn persist(&self, path: &std::path::Path) -> std::io::Result<()> {
        let staged = path.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&staged, serde_json::to_vec(self)?)?;
        std::fs::rename(&staged, path)
    }

    pub(crate) fn snapshot_records(
        &self,
        project: &str,
        command: Option<&str>,
        now_unix: i64,
    ) -> Vec<FootprintRecord> {
        fn add_sample(record: &mut FootprintRecord, sample: &FootprintSample, valid: bool) {
            record.sample_count += 1;
            if !valid {
                return;
            }
            record.valid_sample_count += 1;
            record.complete_sample_count += usize::from(sample.complete);
            record.high_water_gib = Some(
                record
                    .high_water_gib
                    .map_or(sample.growth_gib, |high| high.max(sample.growth_gib)),
            );
            record.latest_observed_unix = Some(
                record
                    .latest_observed_unix
                    .map_or(sample.observed_unix, |latest| {
                        latest.max(sample.observed_unix)
                    }),
            );
        }

        let mut records = Vec::new();
        for (key, samples) in &self.entries {
            let Some(parsed) = ParsedFootprintKey::parse(key, false)
                .filter(|parsed| parsed.matches_snapshot(project, command))
            else {
                continue;
            };
            let mut record = parsed.record();
            for sample in samples {
                add_sample(&mut record, sample, sample.valid_at(now_unix));
            }
            records.push((key, record));
        }
        for (key, pools) in &self.pools {
            let Some(parsed) = ParsedFootprintKey::parse(key, true)
                .filter(|parsed| parsed.matches_snapshot(project, command))
            else {
                continue;
            };
            let mut record = parsed.record();
            record.pool_count = pools.len();
            record.qualified_pool_count = self
                .warm_estimate(key, now_unix)
                .map_or(0, |(_, proofs)| proofs.iter().flatten().count());
            for pool in pools {
                for sample in &pool.samples {
                    add_sample(
                        &mut record,
                        sample,
                        pool.fresh_at(now_unix) && sample.valid_at(now_unix),
                    );
                }
            }
            records.push((key, record));
        }
        records.sort_unstable_by_key(|(left, _)| *left);
        records.into_iter().map(|(_, record)| record).collect()
    }

    /// Mutate a candidate book only. The caller persists it before replacing
    /// the live book, so failed operator writes never publish a partial reset.
    pub(crate) fn forget_selection(
        &mut self,
        project: &str,
        command: Option<&str>,
    ) -> FootprintReset {
        let mut reset = FootprintReset {
            project: footprint_project(project).to_owned(),
            command: command.map(|command| command.trim().to_owned()),
            removed_entries: 0,
            removed_pools: 0,
            removed_samples: 0,
            persisted: false,
        };
        // learn_footprint records each build's growth at the same second under
        // its exact key and its current family key. A command's own family
        // samples are therefore the current family samples equal to its exact
        // ones, one for one, so a scoped forget can take back what that
        // command added to the shared high-water and keep every other
        // command's (bd-14klg). Older family versions were written next to
        // older exact keys by older daemons; they keep their samples.
        let mut own_samples = Vec::new();
        self.entries.retain(|key, samples| {
            let Some(selected) = ParsedFootprintKey::parse(key, false)
                .filter(|parsed| parsed.matches_forget(project, command))
            else {
                return true;
            };
            reset.removed_entries += 1;
            reset.removed_samples += samples.len();
            // Retired v2 exact totals were never copied to current families.
            if command.is_some() && selected.version == 3 {
                own_samples.extend(samples.iter().copied());
            }
            false
        });
        // Only v6 mirrors the exact stop flag. Two commands can tie in both
        // time and growth while only one exhausted its budget.
        if let Some(command) = command.filter(|_| !own_samples.is_empty()) {
            let project_family = family_footprint_key(project, command.trim());
            let package_family = package_family_footprint_key(project, command.trim());
            let script_family = script_family_footprint_key(project, command.trim());
            for (family, tracks_stops) in std::iter::once((project_family, false))
                .chain(package_family.map(|key| (key, true)))
                .chain(script_family.map(|key| (key, false)))
            {
                if let Some(samples) = self.entries.get_mut(&family) {
                    let identity = |sample: &FootprintSample| {
                        (
                            sample.observed_unix,
                            sample.growth_gib.to_bits(),
                            tracks_stops && sample.budget_stopped,
                        )
                    };
                    let mut own = HashMap::new();
                    for sample in &own_samples {
                        *own.entry(identity(sample)).or_insert(0_usize) += 1;
                    }
                    samples.retain(|sample| match own.get_mut(&identity(sample)) {
                        Some(remaining) if *remaining > 0 => {
                            *remaining -= 1;
                            reset.removed_samples += 1;
                            false
                        }
                        _ => true,
                    });
                    if samples.is_empty() {
                        self.entries.remove(&family);
                        reset.removed_entries += 1;
                    }
                }
            }
        }
        self.pools.retain(|key, pools| {
            let selected = ParsedFootprintKey::parse(key, true)
                .is_some_and(|parsed| parsed.matches_forget(project, command));
            if selected {
                reset.removed_entries += 1;
                reset.removed_pools += pools.len();
                reset.removed_samples += pools.iter().map(|pool| pool.samples.len()).sum::<usize>();
            }
            !selected
        });
        let memory_key = command.map(|command| memory_key(project, command.trim()));
        for peaks in [&mut self.largest_processes, &mut self.whole_builds] {
            peaks.retain(|key, _| {
                let selected = match &memory_key {
                    Some(selected) => key == selected,
                    None => ParsedFootprintKey::parse(key, false)
                        .is_some_and(|parsed| parsed.matches_project(project)),
                };
                if selected {
                    reset.removed_entries += 1;
                    reset.removed_samples += 1;
                }
                !selected
            });
        }
        reset
    }

    /// Record one observed growth. Returns whether the book changed.
    pub fn record(&mut self, key: &str, growth_gib: f64, now_unix: i64, complete: bool) -> bool {
        self.record_sample(
            key,
            FootprintSample {
                growth_gib,
                observed_unix: now_unix,
                complete,
                budget_stopped: false,
            },
        )
    }

    /// Record the growth of a build the worker stopped when it passed its own
    /// reservation. Returns whether the book changed.
    pub fn record_budget_stop(&mut self, key: &str, growth_gib: f64, now_unix: i64) -> bool {
        self.record_sample(
            key,
            FootprintSample {
                growth_gib,
                observed_unix: now_unix,
                complete: false,
                budget_stopped: true,
            },
        )
    }

    fn record_sample(&mut self, key: &str, sample: FootprintSample) -> bool {
        if !sample.growth_gib.is_finite() || sample.growth_gib < FOOTPRINT_MIN_GROWTH_GIB {
            return false;
        }
        record_footprint_sample(self.entries.entry(key.to_string()).or_default(), sample);
        true
    }

    /// Record a finished build of a package set, and end the set's older stops
    /// once `RUNS_THAT_END_A_SET_STOP` builds have finished after them.
    ///
    /// A stop in this row speaks for every command of the set, although only
    /// one of them was stopped, and that one keeps the stop in its own row.
    /// Without an end, a single stop kept the whole set on a raised budget for
    /// 30 days, however little its other builds wrote (bd-xpan4.11).
    pub(crate) fn record_finished_in_set(
        &mut self,
        key: &str,
        growth_gib: f64,
        now_unix: i64,
    ) -> bool {
        let changed = self.record(key, growth_gib, now_unix, false);
        let Some(samples) = self.entries.get_mut(key) else {
            return changed;
        };
        let finished = samples.iter().enumerate().rev();
        let Some((ended_before, _)) = finished
            .filter(|(_, sample)| !sample.budget_stopped)
            .nth(RUNS_THAT_END_A_SET_STOP - 1)
        else {
            return changed;
        };
        let mut index = 0;
        samples.retain(|sample| {
            index += 1;
            !sample.budget_stopped || index > ended_before
        });
        changed
    }

    /// Preserve a successful pool snapshot, and learn incremental growth only
    /// when this invocation began at the exact previous successful snapshot.
    /// This prevents a cold build, a cleared pool, or a legacy receipt from
    /// independently establishing a small warm allowance.
    pub(crate) fn record_pool(
        &mut self,
        key: &str,
        observation: &BuildDiskObservation,
        now_unix: i64,
        success: bool,
    ) {
        // Several commands build in one target folder. This build changed it,
        // so the proofs the others hold for it cannot match any more. Offering
        // one would cost its command a refusal and a second wait in the queue.
        let left = observation.final_pool;
        for (_, pools) in self.pools.iter_mut().filter(|(other, _)| *other != key) {
            for pool in pools.iter_mut().filter(|pool| {
                pool.identity == left.identity
                    && pool.anchor.is_some_and(|anchor| anchor.state != left.state)
            }) {
                pool.qualified = false;
            }
        }
        let pools = self.pools.entry(key.to_owned()).or_default();
        pools.retain(|pool| pool.fresh_at(now_unix));
        let previous = pools
            .iter()
            .position(|pool| pool.identity == observation.baseline_pool.identity)
            .and_then(|index| pools.remove(index));
        let mut pool = previous.unwrap_or_else(|| PoolFootprint {
            identity: observation.baseline_pool.identity,
            anchor: None,
            observed_unix: now_unix,
            qualified: false,
            samples: VecDeque::new(),
        });
        // Nothing wrote to the pool since its anchor, but its files can hold
        // more blocks: the kernel allocates some only when it flushes them,
        // after the build ended. The worker charges those and admits the pool.
        // It refuses one that holds less than its proof.
        let matches_anchor = pool.anchor.is_some_and(|anchor| {
            anchor.identity == observation.baseline_pool.identity
                && anchor.state == observation.baseline_pool.state
                && anchor.retained_bytes <= observation.baseline_pool.retained_bytes
        });
        let growth_gib = (observation.additional_bytes() as f64
            / rch_common::BuildDiskBudget::GIB as f64)
            .max(FOOTPRINT_MIN_GROWTH_GIB);
        if matches_anchor {
            // Failed executions are lower bounds. They cannot qualify the
            // pool, but their larger allocations must survive later successes.
            record_footprint_sample(
                &mut pool.samples,
                FootprintSample {
                    growth_gib,
                    observed_unix: now_unix,
                    complete: success,
                    budget_stopped: false,
                },
            );
        }
        pool.observed_unix = now_unix;
        pool.anchor = success.then_some(observation.final_pool);
        pool.qualified = success && matches_anchor;
        pools.push_back(pool);
        while pools.len() > FOOTPRINT_POOLS {
            pools.pop_front();
        }
    }

    /// A completion without usable measurement cannot attest which pool it
    /// changed. Retire all current anchors for the exact endpoint/command,
    /// retaining the high-water samples for subsequent qualified executions.
    pub(crate) fn invalidate_pools(&mut self, key: &str) -> bool {
        let Some(pools) = self.pools.get_mut(key) else {
            return false;
        };
        for pool in pools {
            pool.anchor = None;
            pool.qualified = false;
        }
        true
    }

    /// Return only current, qualified proofs, using the largest additional
    /// allocation bound across every candidate. The worker must match one
    /// exact proof before it may execute on this conditional allowance.
    pub(crate) fn warm_estimate(
        &self,
        key: &str,
        now_unix: i64,
    ) -> Option<(f64, [Option<BuildDiskPool>; FOOTPRINT_POOLS])> {
        let candidates = self.pools.get(key)?;
        let mut proofs: [Option<BuildDiskPool>; FOOTPRINT_POOLS] = [None; FOOTPRINT_POOLS];
        let mut count = 0;
        let mut high_water = 0.0_f64;
        for pool in candidates {
            let Some(anchor) = pool.anchor else {
                continue;
            };
            if !pool.qualified
                || !pool.fresh_at(now_unix)
                || !anchor.is_valid()
                || anchor.retained_bytes == 0
                || anchor.identity != pool.identity
            {
                continue;
            }
            let mut complete = false;
            let mut largest = 0.0_f64;
            for sample in pool
                .samples
                .iter()
                .filter(|sample| sample.valid_at(now_unix))
            {
                complete |= sample.complete;
                largest = largest.max(sample.growth_gib);
            }
            if !complete {
                continue;
            }
            // Oversized or duplicate persisted evidence grants no warm credit.
            if count == FOOTPRINT_POOLS
                || proofs[..count]
                    .iter()
                    .flatten()
                    .any(|previous| previous.identity == anchor.identity)
            {
                return None;
            }
            proofs[count] = Some(anchor);
            count += 1;
            high_water = high_water.max(largest);
        }
        (count > 0).then_some((high_water, proofs))
    }

    /// The largest unexpired growth for this key. The maximum (not the mean)
    /// is deliberate: an incremental rebuild grows a warm pool by little, but
    /// the next placement may land on a worker without that pool.
    pub fn estimate_gib(&self, key: &str, now_unix: i64) -> Option<f64> {
        self.entries
            .get(key)?
            .iter()
            .filter(|sample| sample.valid_at(now_unix))
            .map(|sample| sample.growth_gib)
            .reduce(f64::max)
    }

    /// The largest run that counts for the next build of a row which several
    /// commands share: one of its seven newest, or of the last three days.
    fn shared_high_water(&self, key: &str, now_unix: i64) -> Option<&FootprintSample> {
        self.entries
            .get(key)?
            .iter()
            .rev()
            .filter(|sample| sample.valid_at(now_unix))
            .enumerate()
            .filter(|(newer, sample)| {
                *newer < FOOTPRINT_SAMPLES - 1
                    || now_unix.saturating_sub(sample.observed_unix) <= SHARED_FOOTPRINT_AGE_SECS
            })
            .map(|(_, sample)| sample)
            .max_by(|a, b| {
                a.growth_gib
                    .total_cmp(&b.growth_gib)
                    .then(a.budget_stopped.cmp(&b.budget_stopped))
            })
    }

    /// What a row that several commands share says about the next build of any
    /// of them. `estimate_gib` keeps the largest run for 30 days, because the
    /// same command may need that much again on a worker without a warm pool.
    /// In a shared row it is the run of one command and sets the price of all
    /// the others: 52 GiB for Clippy runs that wrote 1 to 7 (bd-xpan4.13).
    pub fn shared_estimate_gib(&self, key: &str, now_unix: i64) -> Option<f64> {
        self.shared_high_water(key, now_unix)
            .map(|sample| sample.growth_gib)
    }

    /// The growth of a shared row's largest counted run if the worker stopped
    /// that run at its reservation.
    pub fn shared_budget_stop_gib(&self, key: &str, now_unix: i64) -> Option<f64> {
        self.shared_high_water(key, now_unix)
            .filter(|sample| sample.budget_stopped)
            .map(|sample| sample.growth_gib)
    }

    /// `shared_estimate_gib` for a key whose sample window is full of
    /// unexpired samples. Fewer are too few to replace the cold estimate.
    pub fn full_window_estimate_gib(&self, key: &str, now_unix: i64) -> Option<f64> {
        let samples = self.entries.get(key)?;
        let valid = samples.iter().filter(|sample| sample.valid_at(now_unix));
        (valid.count() >= FOOTPRINT_SAMPLES).then(|| self.shared_estimate_gib(key, now_unix))?
    }

    pub fn has_complete_observation(&self, key: &str, now_unix: i64) -> bool {
        self.entries.get(key).is_some_and(|samples| {
            samples
                .iter()
                .any(|sample| sample.complete && sample.valid_at(now_unix))
        })
    }

    /// Whether this key's largest unexpired sample is a build the worker
    /// stopped at its reservation, so the key's high-water only shows that
    /// the command needs more than it was granted.
    pub fn high_water_budget_stopped(&self, key: &str, now_unix: i64) -> bool {
        self.entries
            .get(key)
            .is_some_and(|samples| high_water_stop(samples, now_unix).is_some())
    }

    pub fn admission_estimate_gib(&self, key: &str, now_unix: i64, cold_gib: f64) -> Option<f64> {
        let high_water = self.estimate_gib(key, now_unix)?;
        Some(if self.has_complete_observation(key, now_unix) {
            high_water
        } else {
            high_water.max(cold_gib)
        })
    }

    /// Keep the memory that a build held, unless more is known. Returns whether
    /// the book changed.
    pub(crate) fn record_memory(
        &mut self,
        of: MemoryOf,
        project: &str,
        command: &str,
        bytes: u64,
        now_unix: i64,
    ) -> bool {
        let seen = MemoryPeak {
            bytes,
            observed_unix: now_unix,
        };
        let peaks = match of {
            MemoryOf::LargestProcess => &mut self.largest_processes,
            MemoryOf::WholeBuild => &mut self.whole_builds,
        };
        let key = memory_key(project, command);
        let known = peaks.get(&key);
        let changed = seen.valid_at(now_unix)
            && known.is_none_or(|known| !known.valid_at(now_unix) || known.bytes <= bytes);
        if changed {
            peaks.insert(key, seen);
        }
        changed
    }

    /// The memory that this command is known to need.
    pub(crate) fn known_memory(
        &self,
        of: MemoryOf,
        project: &str,
        command: &str,
        now_unix: i64,
    ) -> Option<u64> {
        let peaks = match of {
            MemoryOf::LargestProcess => &self.largest_processes,
            MemoryOf::WholeBuild => &self.whole_builds,
        };
        (peaks.get(&memory_key(project, command)))
            .filter(|known| known.valid_at(now_unix))
            .map(|known| known.bytes)
    }

    /// Drop expired samples and empty keys.
    pub fn prune(&mut self, now_unix: i64) {
        for peaks in [&mut self.largest_processes, &mut self.whole_builds] {
            peaks.retain(|_, known| known.valid_at(now_unix));
        }
        for samples in self.entries.values_mut() {
            samples.retain(|sample| sample.valid_at(now_unix));
        }
        self.entries.retain(|_, samples| !samples.is_empty());
        for pools in self.pools.values_mut() {
            pools.retain(|pool| pool.fresh_at(now_unix));
            for pool in pools {
                pool.samples.retain(|sample| sample.valid_at(now_unix));
            }
        }
        self.pools.retain(|_, pools| !pools.is_empty());
    }
}

/// Commands that differ only in their test filter compile the same crates, so
/// those with the same package set share one record. One that needed less than
/// another only found more of them compiled.
fn memory_key(project: &str, command: &str) -> String {
    package_family_footprint_key(project, command)
        .unwrap_or_else(|| footprint_key(project, command))
}

/// Per-job growth allowance; the worker's reserve floor is accounted separately.
pub fn footprint_requirement_gib(footprint_gib: f64) -> f64 {
    f64::from(rch_common::BuildDiskBudget::growth_budget_gib(
        footprint_gib,
    ))
}

// =========================================================================
// Tests
// =========================================================================

/// An attributed cold receipt for history, selection and API tests. A bare
/// total cannot prove that this invocation allocated an existing pool's bytes.
#[cfg(test)]
pub(crate) fn cold_footprint_observation(total_peak_gib: u64) -> BuildDiskObservation {
    let peak = total_peak_gib * rch_common::BuildDiskBudget::GIB;
    let baseline = BuildDiskPool {
        identity: [1; 32],
        state: [1; 32],
        retained_bytes: 0,
    };
    BuildDiskObservation {
        version: BuildDiskObservation::VERSION,
        baseline_output_bytes: 0,
        peak_added_output_bytes: peak,
        peak_free_drop_bytes: peak,
        baseline_pool: baseline,
        final_pool: BuildDiskPool {
            state: [2; 32],
            retained_bytes: peak,
            ..baseline
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::{BuildRecord, test_guard};

    fn make_remote_build(id: u64, project_id: &str, bytes_transferred: u64) -> BuildRecord {
        BuildRecord {
            id,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:01:00Z".to_string(),
            project_id: project_id.to_string(),
            worker_id: Some("worker-1".to_string()),
            command: "cargo build".to_string(),
            exit_code: 0,
            duration_ms: 60000,
            location: BuildLocation::Remote,
            bytes_transferred: Some(bytes_transferred),
            timing: None,
            cancellation: None,
        }
    }

    fn make_local_build(id: u64, project_id: &str) -> BuildRecord {
        BuildRecord {
            id,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:01:00Z".to_string(),
            project_id: project_id.to_string(),
            worker_id: None,
            command: "cargo build".to_string(),
            exit_code: 0,
            duration_ms: 120000,
            location: BuildLocation::Local,
            bytes_transferred: None,
            timing: None,
            cancellation: None,
        }
    }

    // =====================================================================
    // Configuration Tests
    // =====================================================================

    #[test]
    fn config_defaults() {
        let _guard = test_guard!();
        let config = HeadroomConfig::default();

        assert!((config.default_build_size_gb - 5.0).abs() < f64::EPSILON);
        assert!((config.safety_multiplier - 1.5).abs() < f64::EPSILON);
        assert_eq!(config.max_sample_size, 20);
        assert!((config.floor_free_gb - 10.0).abs() < f64::EPSILON);
        assert!(config.use_historical_data);
    }

    // =====================================================================
    // Estimation Tests
    // =====================================================================

    #[test]
    fn estimate_fallback_when_no_history() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("unknown-project");

        assert!(estimate.is_fallback);
        assert_eq!(estimate.sample_count, 0);
        assert!(estimate.confidence < 0.3);
        // Default 5GB * 0.5 = 2.5 min, 5.0 * 1.5 = 7.5 expected
        assert!((estimate.min_gb - 2.5).abs() < f64::EPSILON);
        assert!((estimate.expected_gb - 7.5).abs() < f64::EPSILON);
    }

    #[test]
    fn estimate_fallback_when_historical_disabled() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // Add a build record that should be ignored
        history.record(make_remote_build(1, "proj-a", 1024 * 1024 * 1024));

        let config = HeadroomConfig {
            use_historical_data: false,
            ..Default::default()
        };
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("proj-a");

        assert!(estimate.is_fallback);
        assert_eq!(estimate.sample_count, 0);
    }

    #[test]
    fn estimate_from_single_build() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // 2 GB transfer
        let two_gb = 2 * 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-a", two_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("proj-a");

        assert!(!estimate.is_fallback);
        assert_eq!(estimate.sample_count, 1);
        // Mean = 2GB, expected = 2 * 1.5 = 3.0
        assert!((estimate.expected_gb - 3.0).abs() < 0.01);
        // Confidence with 1 sample: 1 - 1/(1+1) = 0.5
        assert!((estimate.confidence - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn estimate_from_multiple_builds() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        let one_gb = 1024 * 1024 * 1024_u64;
        // Add 5 builds: 1GB, 2GB, 3GB, 2GB, 2GB
        history.record(make_remote_build(1, "proj-b", one_gb));
        history.record(make_remote_build(2, "proj-b", 2 * one_gb));
        history.record(make_remote_build(3, "proj-b", 3 * one_gb));
        history.record(make_remote_build(4, "proj-b", 2 * one_gb));
        history.record(make_remote_build(5, "proj-b", 2 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("proj-b");

        assert!(!estimate.is_fallback);
        assert_eq!(estimate.sample_count, 5);
        // Mean = (1+2+3+2+2)/5 = 2.0, expected = 2.0 * 1.5 = 3.0
        assert!((estimate.expected_gb - 3.0).abs() < 0.01);
        assert!(estimate.min_gb < estimate.expected_gb);
        assert!(estimate.max_gb > estimate.expected_gb);
        // Confidence with 5 samples: 1 - 1/6 = 0.833
        assert!(estimate.confidence > 0.8);
    }

    #[test]
    fn estimate_ignores_local_builds() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // Only local builds — should fallback
        history.record(make_local_build(1, "proj-c"));
        history.record(make_local_build(2, "proj-c"));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("proj-c");

        assert!(estimate.is_fallback);
        assert_eq!(estimate.sample_count, 0);
    }

    #[test]
    fn estimate_ignores_failed_builds() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        let one_gb = 1024 * 1024 * 1024_u64;
        // Add a successful build
        history.record(make_remote_build(1, "proj-d", one_gb));

        // Add a failed build (should be ignored)
        let mut failed = make_remote_build(2, "proj-d", 10 * one_gb);
        failed.exit_code = 1;
        history.record(failed);

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let estimate = estimator.estimate_build_headroom("proj-d");

        assert_eq!(estimate.sample_count, 1);
        // Only uses the 1GB successful build
        assert!((estimate.expected_gb - 1.5).abs() < 0.01);
    }

    #[test]
    fn estimate_isolates_projects() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "small-proj", one_gb));
        history.record(make_remote_build(2, "big-proj", 10 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let small_est = estimator.estimate_build_headroom("small-proj");
        let big_est = estimator.estimate_build_headroom("big-proj");

        assert!((small_est.expected_gb - 1.5).abs() < 0.01);
        assert!((big_est.expected_gb - 15.0).abs() < 0.01);
    }

    // =====================================================================
    // Headroom Decision Tests
    // =====================================================================

    #[tokio::test]
    async fn check_headroom_sufficient() {
        let history = Arc::new(BuildHistory::new(10));
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-e", 2 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let decision = estimator
            .check_headroom(&WorkerId::new("w1"), "proj-e", 50.0)
            .await;

        assert!(decision.sufficient);
        assert_eq!(decision.reason_code, "headroom_sufficient");
        assert!((decision.disk_free_gb - 50.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn check_headroom_insufficient() {
        let history = Arc::new(BuildHistory::new(10));
        let ten_gb = 10 * 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "big-proj", ten_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // Only 5GB free, but estimate = 10*1.5=15GB + 10GB floor = 25GB required
        let decision = estimator
            .check_headroom(&WorkerId::new("w1"), "big-proj", 5.0)
            .await;

        assert!(!decision.sufficient);
        assert_eq!(decision.reason_code, "headroom_insufficient");
    }

    // =====================================================================
    // Reservation Tests
    // =====================================================================

    #[tokio::test]
    async fn reserve_and_release() {
        let history = Arc::new(BuildHistory::new(10));
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-f", 2 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // Reserve for build 100
        let reserved = estimator.reserve(100, &WorkerId::new("w1"), "proj-f").await;
        assert!(reserved > 0.0);
        assert_eq!(estimator.reservation_count().await, 1);

        // Check total reserved
        let total = estimator
            .total_reserved_for_worker(&WorkerId::new("w1"))
            .await;
        assert!((total - reserved).abs() < f64::EPSILON);

        // Release
        let released = estimator.release(100).await;
        assert_eq!(released, Some(reserved));
        assert_eq!(estimator.reservation_count().await, 0);
    }

    #[tokio::test]
    async fn reservations_reduce_effective_headroom() {
        let history = Arc::new(BuildHistory::new(10));
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-g", 2 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // Without reservation: 50GB free, need ~13GB (3GB estimate + 10GB floor)
        let decision1 = estimator
            .check_headroom(&WorkerId::new("w1"), "proj-g", 50.0)
            .await;
        assert!(decision1.sufficient);

        // Add reservations to eat up headroom
        estimator.reserve(200, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(201, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(202, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(203, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(204, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(205, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(206, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(207, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(208, &WorkerId::new("w1"), "proj-g").await;
        estimator.reserve(209, &WorkerId::new("w1"), "proj-g").await;

        // 10 reservations * 3GB each = 30GB reserved
        // effective_free = 50 - 30 = 20GB
        // required = 3GB + 10GB = 13GB
        // Still sufficient but with reduced margin
        let decision2 = estimator
            .check_headroom(&WorkerId::new("w1"), "proj-g", 50.0)
            .await;
        assert!(decision2.sufficient);
        assert!(decision2.reserved_gb > 25.0); // At least 25GB reserved

        // Add more to push over the edge
        for i in 210..220 {
            estimator.reserve(i, &WorkerId::new("w1"), "proj-g").await;
        }

        // Now 20 reservations * 3GB = 60GB reserved, but only 50GB free
        // effective_free = 50 - 60 = -10GB — not sufficient
        let decision3 = estimator
            .check_headroom(&WorkerId::new("w1"), "proj-g", 50.0)
            .await;
        assert!(!decision3.sufficient);
    }

    #[tokio::test]
    async fn reservations_are_per_worker() {
        let history = Arc::new(BuildHistory::new(10));
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-h", 2 * one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // Reserve on w1
        estimator.reserve(300, &WorkerId::new("w1"), "proj-h").await;

        // w2 should have zero reservations
        let w2_reserved = estimator
            .total_reserved_for_worker(&WorkerId::new("w2"))
            .await;
        assert!((w2_reserved - 0.0).abs() < f64::EPSILON);

        // w1 should have the reservation
        let w1_reserved = estimator
            .total_reserved_for_worker(&WorkerId::new("w1"))
            .await;
        assert!(w1_reserved > 0.0);
    }

    #[tokio::test]
    async fn release_nonexistent_returns_none() {
        let history = Arc::new(BuildHistory::new(10));
        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let result = estimator.release(999).await;
        assert!(result.is_none());
    }

    // =====================================================================
    // Headroom Score Tests
    // =====================================================================

    #[tokio::test]
    async fn headroom_score_ample_space() {
        let history = Arc::new(BuildHistory::new(10));
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-i", one_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // 100GB free, need ~11.5GB (1.5GB estimate + 10GB floor)
        // ratio = 100/11.5 ≈ 8.7, score = 8.7/2 capped at 1.0
        let score = estimator
            .headroom_score(&WorkerId::new("w1"), "proj-i", 100.0, None)
            .await;
        assert!((score - 1.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn headroom_score_tight_space() {
        let history = Arc::new(BuildHistory::new(10));
        let five_gb = 5 * 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-j", five_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // 20GB free, need ~17.5GB (7.5GB estimate + 10GB floor)
        // ratio = 20/17.5 ≈ 1.14, score = 1.14/2 ≈ 0.57
        let score = estimator
            .headroom_score(&WorkerId::new("w1"), "proj-j", 20.0, None)
            .await;
        assert!(score > 0.4);
        assert!(score < 0.7);
    }

    #[tokio::test]
    async fn headroom_score_zero_when_insufficient() {
        let history = Arc::new(BuildHistory::new(10));
        let ten_gb = 10 * 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-k", ten_gb));

        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        // 5GB free, need ~25GB (15GB estimate + 10GB floor)
        // ratio = 5/25 = 0.2, score = 0.2/2 = 0.1
        let score = estimator
            .headroom_score(&WorkerId::new("w1"), "proj-k", 5.0, None)
            .await;
        assert!(score < 0.15);
    }

    // =====================================================================
    // Reservation Summary Tests
    // =====================================================================

    #[tokio::test]
    async fn reservation_summary_empty() {
        let history = Arc::new(BuildHistory::new(10));
        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        let summary = estimator.reservation_summary().await;
        assert!(summary.is_empty());
    }

    #[tokio::test]
    async fn reservation_summary_with_entries() {
        let history = Arc::new(BuildHistory::new(10));
        let config = HeadroomConfig::default();
        let estimator = HeadroomEstimator::new(history, config);

        estimator.reserve(400, &WorkerId::new("w1"), "proj-a").await;
        estimator.reserve(401, &WorkerId::new("w2"), "proj-b").await;

        let summary = estimator.reservation_summary().await;
        assert_eq!(summary.len(), 2);
    }

    #[tokio::test]
    async fn total_reserved_reads_active_build_history_pending_footprint() {
        let history = Arc::new(BuildHistory::new(10));
        let wid = WorkerId::new("w1");

        // Seed a learned 32 GiB cold footprint for proj-heavy / cargo test.
        let seeded = history.start_active_build(
            "proj-heavy".to_string(),
            "w1".to_string(),
            "cargo test".to_string(),
            42,
            4,
            BuildLocation::Remote,
        );
        history.record_test_remote_execution(&seeded);
        let _ = history
            .complete_durable(
                seeded.id,
                "w1",
                None,
                crate::history::BuildCompletion {
                    exit_code: 0,
                    duration_ms: Some(1_000),
                    bytes_transferred: None,
                    disk_peak_output_bytes: Some(32 * rch_common::BuildDiskBudget::GIB),
                    disk_peak_growth_bytes: None,
                    disk_observation: Some(cold_footprint_observation(32)),
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap();

        // Start a live concurrent build of proj-heavy on w1 without calling estimator.reserve().
        let active = history.start_active_build(
            "proj-heavy".to_string(),
            "w1".to_string(),
            "cargo test".to_string(),
            43,
            4,
            BuildLocation::Remote,
        );
        assert!(
            history.pending_footprint_gib("w1") >= 32.0,
            "expected learned pending footprint in BuildHistory"
        );

        let estimator = HeadroomEstimator::new(history.clone(), HeadroomConfig::default());
        let reserved = estimator.total_reserved_for_worker(&wid).await;
        assert!(
            reserved >= 32.0,
            "HeadroomEstimator must see active BuildHistory pending footprint, got {reserved}"
        );
        assert_eq!(estimator.reservation_count().await, 1);

        let decision = estimator.check_headroom(&wid, "proj-other", 40.0).await;
        assert!(
            !decision.sufficient,
            "40GB free minus >=32GB reserved leaves <=8GB, which must fail required headroom"
        );
        assert!(decision.reserved_gb >= 32.0);

        // Completing the active build releases its headroom reservation automatically.
        let _ = history.finish_active_build(active.id, 0, Some(500), None, None);
        assert!((estimator.total_reserved_for_worker(&wid).await - 0.0).abs() < f64::EPSILON);
    }

    // =====================================================================
    // Learned footprint tests (bd-wv746)
    // =====================================================================

    #[test]
    fn footprint_key_separates_options_profiles_and_projects() {
        let test = footprint_key("fgdb", "cargo test --all-features");
        assert_ne!(test, footprint_key("fgdb", "cargo test -p core"));
        assert_ne!(test, footprint_key("fgdb", "cargo check --workspace"));
        assert_ne!(test, footprint_key("other", "cargo test --all-features"));
        assert_ne!(
            footprint_key("fgdb", "echo hi"),
            footprint_key("fgdb", "ls -la")
        );
        assert_ne!(
            footprint_key("fgdb", "cargo test"),
            footprint_key("fgdb", "CARGO_PROFILE_TEST_DEBUG=0 cargo test")
        );
        assert_ne!(
            footprint_key("fgdb", "cargo test --profile release"),
            footprint_key("fgdb", "cargo test")
        );
        assert_eq!(
            footprint_key("fgdb", "cargo test"),
            r#"[3,"fgdb","cargo test"]"#
        );
        assert_eq!(
            family_footprint_key("fgdb", "cargo test"),
            r#"[5,"fgdb","family","CargoTest",false]"#
        );
        assert_ne!(
            family_footprint_key("fgdb", "cargo test --all-features"),
            family_footprint_key("fgdb", "cargo test -p core")
        );
        assert_eq!(
            family_footprint_key("fgdb", "cargo test --all-features"),
            family_footprint_key("fgdb", "cargo test --workspace --all-targets")
        );
        assert_eq!(
            family_footprint_key("fgdb", "cargo test -p core --test first"),
            family_footprint_key("fgdb", "cargo test -p core --test second")
        );
        assert_ne!(
            family_footprint_key("fgdb", "cargo test -p core"),
            unscoped_family_footprint_key("fgdb", "cargo test -p core")
        );
    }

    #[test]
    fn footprint_project_shares_only_generated_clean_overlay_nonces() {
        let key = footprint_key("frankennumpy", "cargo test --workspace");
        for suffix in ["0123456789abcdef", "fedcba9876543210"] {
            assert_eq!(
                key,
                footprint_key(
                    &format!("frankennumpy::clean-overlay::{suffix}"),
                    "cargo test --workspace"
                )
            );
        }
        for project in [
            "other::clean-overlay::0123456789abcdef",
            "frankennumpy::clean-overlay::short",
            "frankennumpy::clean-overlay::0123456789abcdeg",
            "frankennumpy::clean-overlay::0123456789ABCDEf",
            "frankennumpy::clean-overlay::0123456789abcdef-extra",
        ] {
            assert_ne!(key, footprint_key(project, "cargo test --workspace"));
        }
    }

    #[test]
    fn footprint_key_drops_only_whole_run_stamps() {
        let gate = |run: &str| {
            format!(
                "CARGO_INCREMENTAL=0 bash scripts/gate_of_record_job.sh \
                 scratch/gate-of-record/{run} cargo_test_01 cargo -j 3 test -p mtdt-cache"
            )
        };
        let first = gate("20261211T054021829884Z-2028c2417cb7");
        assert_eq!(
            footprint_command(&first),
            gate("{run}"),
            "a gate run's stamp and certified head name the run, not the work"
        );
        for run in [
            "20261215T121314000001Z-94033436aa4c",
            "20261215T121314Z",
            "20261215T121314",
            "20261215T121314123456789Z-ABCDEF0",
        ] {
            assert_eq!(
                footprint_key("p", &first),
                footprint_key("p", &gate(run)),
                "{run}"
            );
        }
        assert_eq!(
            footprint_command("job --out=20261211T054021Z,'w/20261211T054021Z' x"),
            "job --out={run},'w/{run}' x"
        );
        // Anything that is not exactly a stamp keeps its own key.
        for run in [
            "run-20261211T054021Z",
            "20261211T054021Zx",
            "20261211T0540Z",
            "2026121T054021Z",
            "20261311T054021Z",
            "20261200T054021Z",
            "20261211T246021Z",
            "20261211T054021Z-",
            "20261211T054021Z-xyz",
            "20261211T0540218298841234Z",
        ] {
            assert_ne!(
                footprint_key("p", &first),
                footprint_key("p", &gate(run)),
                "{run}"
            );
            assert_eq!(footprint_command(&gate(run)), gate(run), "{run}");
        }
        // Commands without a stamp keep the key they had, byte for byte.
        let plain = "  cargo test -p core --test 20261211 ";
        assert!(matches!(
            footprint_command(plain),
            std::borrow::Cow::Borrowed("cargo test -p core --test 20261211")
        ));
        assert_eq!(
            footprint_key("p", plain),
            r#"[3,"p","cargo test -p core --test 20261211"]"#
        );
    }

    #[test]
    fn footprint_estimate_is_the_largest_unexpired_sample() {
        let mut book = FootprintBook::default();
        let now = 1_800_000_000;
        assert_eq!(book.estimate_gib("k", now), None);
        // Sub-GiB growth is noise in whole-GiB probes; non-finite is junk.
        assert!(!book.record("k", 0.5, now, false));
        assert!(!book.record("k", f64::NAN, now, false));
        assert!(!book.record("k", f64::INFINITY, now, false));
        assert_eq!(book.estimate_gib("k", now), None);

        assert!(book.record("k", 64.0, now - FOOTPRINT_MAX_AGE_SECS - 1, true));
        assert_eq!(
            book.estimate_gib("k", now - FOOTPRINT_MAX_AGE_SECS),
            Some(64.0)
        );
        assert!(book.record("k", 3.0, now, true));
        assert!(book.record("k", 12.0, now, true));
        // The 64 GiB sample expired; a warm 3 GiB rebuild does not hide 12.
        assert_eq!(book.estimate_gib("k", now), Some(12.0));
        assert_eq!(book.estimate_gib("k", now - FOOTPRINT_MAX_AGE_SECS), None);

        book.prune(now);
        assert_eq!(book.entries["k"].len(), 2);
        book.prune(now + 2 * FOOTPRINT_MAX_AGE_SECS);
        assert!(book.entries.is_empty());
    }

    #[test]
    fn footprint_book_keeps_a_bounded_window_without_losing_high_water() {
        let mut book = FootprintBook::default();
        let now = 1_800_000_000;
        book.record("k", 100.0, now, false);
        book.record("k", 21.0, now, true);
        for growth in 0..(4 * FOOTPRINT_SAMPLES) {
            book.record("k", 2.0 + (growth % 3) as f64, now + growth as i64, true);
        }
        assert_eq!(book.entries["k"].len(), FOOTPRINT_SAMPLES);
        // Neither repeated small builds nor a partial large build can erase
        // the cold pool high-water mark or the strongest complete measurement.
        assert_eq!(book.estimate_gib("k", now + 100), Some(100.0));
        assert!(
            book.entries["k"]
                .iter()
                .any(|sample| sample.complete && sample.growth_gib == 21.0)
        );
    }

    #[test]
    fn an_old_heavy_run_leaves_a_shared_row_after_seven_newer_ones() {
        let now = 1_800_000_000;
        let row = |heavy_at: i64, newer: i64| {
            let mut book = FootprintBook::default();
            book.record("set", 41.1, heavy_at, false);
            for run in 1..=newer {
                let growth = if run == 2 { 7.4 } else { 1.0 };
                book.record("set", growth, heavy_at + run, false);
            }
            book
        };
        let old = now - SHARED_FOOTPRINT_AGE_SECS - 1;
        let shared = |book: &FootprintBook| book.shared_estimate_gib("set", now);

        assert_eq!(shared(&FootprintBook::default()), None);
        assert_eq!(shared(&row(old, 6)), Some(41.1));
        let mut book = row(old, 7);
        assert_eq!(shared(&book), Some(7.4));
        assert_eq!(book.full_window_estimate_gib("set", now), Some(7.4));
        // For the command that wrote it, the run still counts.
        assert_eq!(book.estimate_gib("set", now), Some(41.1));
        // It counts for the row as well while it is at most three days old.
        assert_eq!(shared(&row(old + 1, 7)), Some(41.1));

        // A stop that the old run used to hide is the largest run now.
        assert_eq!(book.shared_budget_stop_gib("set", now), None);
        book.record_budget_stop("set", 13.0, now);
        assert_eq!(shared(&book), Some(13.0));
        assert_eq!(book.shared_budget_stop_gib("set", now), Some(13.0));
        assert!(!book.high_water_budget_stopped("set", now));
    }

    #[test]
    fn footprint_book_round_trips_and_tolerates_corruption() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("history.footprints.json");
        assert!(FootprintBook::load(&path).entries.is_empty());

        let mut book = FootprintBook::default();
        book.record("k", 40.0, 1_800_000_000, true);
        book.persist(&path).unwrap();
        let loaded = FootprintBook::load(&path);
        assert_eq!(loaded.estimate_gib("k", 1_800_000_000), Some(40.0));

        std::fs::write(&path, b"{not json").unwrap();
        assert!(FootprintBook::load(&path).entries.is_empty());
    }

    /// bd-4uo9p: a compiler needs its memory again whenever its crate is
    /// compiled again, whatever smaller builds came in between.
    #[test]
    fn the_book_keeps_the_most_memory_of_a_package_set_or_command() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let now = 1_800_000_000;
        let (first, second) = ("cargo test -p core one", "cargo test -p core two");
        let wide = "cargo test --workspace";
        for (of, other) in [
            (MemoryOf::LargestProcess, MemoryOf::WholeBuild),
            (MemoryOf::WholeBuild, MemoryOf::LargestProcess),
        ] {
            let mut book = FootprintBook::default();
            let record = |book: &mut FootprintBook, command, gib: u64, at| {
                book.record_memory(of, "p", command, gib * GIB, at)
            };
            assert_eq!(book.known_memory(of, "p", first, now), None);
            assert!(!record(&mut book, first, 0, now), "too small to matter");
            assert!(record(&mut book, first, 24, now));
            assert!(!record(&mut book, first, 3, now + 60), "a cached rerun");
            assert!(!record(&mut book, second, 5, now + 60), "the same crates");
            assert!(record(&mut book, wide, 9, now + 60));

            for (project, command, expected) in [
                ("p", first, Some(24)),
                ("p", second, Some(24)),
                ("p", "cargo test -p other one", None),
                ("p", "cargo build -p core", None),
                ("p", wide, Some(9)),
                ("p", "cargo test --workspace --release", None),
                ("q", first, None),
            ] {
                assert_eq!(
                    book.known_memory(of, project, command, now + 60),
                    expected.map(|gib| gib * GIB),
                    "{project}: {command}"
                );
            }
            let known = |book: &FootprintBook, command, at| {
                book.known_memory(of, "p", command, at)
                    .map(|bytes| bytes / GIB)
            };

            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("history.footprints.json");
            book.persist(&path).unwrap();
            let loaded = FootprintBook::load(&path);
            assert_eq!(known(&loaded, first, now + 60), Some(24));
            assert_eq!(known(&loaded, wide, now + 60), Some(9));
            // One figure says nothing about the other.
            assert_eq!(loaded.known_memory(other, "p", first, now + 60), None);

            // An old record ends, and then a smaller one replaces it.
            let later = now + FOOTPRINT_MAX_AGE_SECS + 1;
            assert_eq!(known(&book, first, later), None);
            assert!(record(&mut book, first, 3, later));
            assert_eq!(known(&book, first, later), Some(3));
            assert_eq!(known(&loaded, first, later), None);
            let mut pruned = loaded.clone();
            pruned.prune(later);
            assert_eq!(known(&pruned, wide, later), Some(9));
            let left = pruned.largest_processes.len() + pruned.whole_builds.len();
            assert_eq!(left, 1);

            // `rch footprints forget`, for a command and for the project.
            for (project, command, left) in [
                ("p", Some(second), (None, Some(9))),
                ("p", Some(wide), (Some(24), None)),
                ("p", Some("cargo build -p core"), (Some(24), Some(9))),
                ("p", None, (None, None)),
                ("q", None, (Some(24), Some(9))),
            ] {
                let mut book = loaded.clone();
                book.forget_selection(project, command);
                let found = (known(&book, first, now + 60), known(&book, wide, now + 60));
                assert_eq!(found, left, "{project}: {command:?}");
            }
        }
    }

    #[test]
    fn footprint_book_load_moves_run_stamped_samples_to_the_run_free_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("history.footprints.json");
        let row = |run: &str| {
            format!(
                "bash scripts/gate_of_record_job.sh scratch/gate-of-record/{run} \
                 cargo_fmt_check fmt -j 1"
            )
        };
        // Keys as the previous daemon wrote them, with the command verbatim.
        let verbatim = |command: &str| serde_json::to_string(&(3_u8, "p", command)).unwrap();
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let first = verbatim(&row("20261211T054021829884Z-2028c2417cb7"));
        let second = verbatim(&row("20261213T054445000001Z-94033436aa4c"));
        book.record(&second, 3.0, now - 3600, true);
        book.record(&first, 5.2, now - 7200, false);
        book.record(&verbatim("cargo test -p core"), 4.0, now - 60, false);
        book.persist(&path).unwrap();

        let loaded = FootprintBook::load(&path);
        let run_free = footprint_key("p", &row("20261215T000000Z"));
        let mut keys: Vec<_> = loaded.entries.keys().cloned().collect();
        keys.sort();
        let mut expected = vec![
            run_free.clone(),
            footprint_key("p", "cargo test -p core"),
            // Seeded from the exact rows by the same load.
            package_family_footprint_key("p", "cargo test -p core").unwrap(),
            script_family_footprint_key("p", &row("20261215T000000Z")).unwrap(),
        ];
        expected.sort();
        assert_eq!(keys, expected, "no run-stamped key survives the load");
        let samples: Vec<_> = loaded.entries[&run_free]
            .iter()
            .map(|sample| (sample.growth_gib, sample.observed_unix, sample.complete))
            .collect();
        assert_eq!(samples, [(5.2, now - 7200, false), (3.0, now - 3600, true)]);
        assert_eq!(loaded.estimate_gib(&run_free, now), Some(5.2));
        assert_eq!(
            loaded.entries[&footprint_key("p", "cargo test -p core")].len(),
            1,
            "a key without a run stamp is left as it was"
        );
    }

    #[test]
    fn a_budget_stop_marks_the_high_water_until_a_larger_sample_supersedes_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("history.footprints.json");
        let row = |run: &str| {
            format!(
                "bash scripts/gate_of_record_job.sh scratch/gate-of-record/{run} \
                 cargo_test_13 cargo -j 3 test -p mtdt-cli"
            )
        };
        let now = 1_800_000_000;
        // An early-ended run, then a run the worker stopped at its 20 GiB
        // budget, both under the previous daemon's verbatim key.
        let verbatim =
            serde_json::to_string(&(3_u8, "p", row("20261213T093316000001Z-94033436aa4c")))
                .unwrap();
        let mut book = FootprintBook::default();
        book.record(&verbatim, 1.0, now - 7200, false);
        assert!(book.record_budget_stop(&verbatim, 21.5, now - 3600));
        assert!(!book.record_budget_stop(&verbatim, f64::NAN, now));
        book.persist(&path).unwrap();
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert_eq!(persisted.matches("\"budget_stopped\":true").count(), 1);
        assert!(!persisted.contains("\"budget_stopped\":false"));

        let mut loaded = FootprintBook::load(&path);
        let key = footprint_key("p", &row("20261216T120000000000Z-0123456789ab"));
        assert_eq!(loaded.estimate_gib(&key, now), Some(21.5));
        assert!(!loaded.has_complete_observation(&key, now));
        assert!(
            loaded.high_water_budget_stopped(&key, now),
            "the run-stamp merge keeps the flag"
        );
        // A smaller later sample leaves the stopped high-water in charge.
        loaded.record(&key, 4.0, now - 60, false);
        assert!(loaded.high_water_budget_stopped(&key, now));
        // A run that grew past the stop without being stopped supersedes it.
        loaded.record(&key, 48.0, now, false);
        assert!(!loaded.high_water_budget_stopped(&key, now));
        assert!(!loaded.high_water_budget_stopped("absent", now));
        // An expired stop no longer speaks for the command.
        let mut expired = FootprintBook::default();
        assert!(expired.record_budget_stop("old", 30.0, now - FOOTPRINT_MAX_AGE_SECS - 1));
        assert!(expired.high_water_budget_stopped("old", now - FOOTPRINT_MAX_AGE_SECS));
        assert!(!expired.high_water_budget_stopped("old", now));
    }

    #[test]
    fn a_stop_in_a_package_set_ends_after_six_finished_builds() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let stops = |book: &FootprintBook| {
            let stopped = book.entries["set"].iter().filter(|s| s.budget_stopped);
            stopped.map(|s| s.growth_gib).collect::<Vec<_>>()
        };
        book.record_budget_stop("set", 15.0, now);
        for run in 1..=3 {
            assert!(book.record_finished_in_set("set", 2.0, now + run));
        }
        book.record_budget_stop("set", 9.0, now + 4);
        for run in 5..=6 {
            book.record_finished_in_set("set", 2.0, now + run);
        }
        assert_eq!(stops(&book), [15.0, 9.0], "five finished after the first");
        book.record_finished_in_set("set", 2.0, now + 7);
        assert_eq!(stops(&book), [9.0], "each stop has a count of its own");
        assert_eq!(book.estimate_gib("set", now + 7), Some(9.0));
        for run in 8..=9 {
            book.record_finished_in_set("set", 2.0, now + run);
        }
        assert_eq!(stops(&book), [9.0]);
        book.record_finished_in_set("set", 2.0, now + 10);
        assert!(stops(&book).is_empty());
        assert_eq!(book.estimate_gib("set", now + 10), Some(2.0));

        // Stops do not end one another, and an unusable measurement ends none.
        for run in 1..=FOOTPRINT_SAMPLES as i64 {
            book.record_budget_stop("set", 5.0, now + 10 + run);
        }
        assert!(!book.record_finished_in_set("set", f64::NAN, now + 30));
        assert_eq!(stops(&book).len(), FOOTPRINT_SAMPLES);
        assert!(!book.record_finished_in_set("absent", f64::NAN, now));
    }

    #[test]
    fn footprint_tied_budget_stop_survives_churn_but_expires_on_its_own_clock() {
        let mut book = FootprintBook::default();
        let now = 1_800_000_000;
        book.record_budget_stop("k", 17.0, now);
        book.record("k", 17.0, now + 1, false);
        book.record("k", 8.0, now + 2, true);
        for offset in 3..(3 * FOOTPRINT_SAMPLES) {
            book.record("k", 2.0, now + offset as i64, false);
        }
        let last = now + FOOTPRINT_MAX_AGE_SECS;
        assert_eq!(book.entries["k"].len(), FOOTPRINT_SAMPLES);
        assert!(book.high_water_budget_stopped("k", last));
        assert!(book.has_complete_observation("k", last));
        assert!(!book.high_water_budget_stopped("k", last + 1));
        assert_eq!(book.estimate_gib("k", last + 1), Some(17.0));
        assert_eq!(book.estimate_gib("k", last + 2), Some(8.0));
    }

    #[test]
    fn incomplete_expired_future_and_invalid_samples_cannot_lower_cold_estimates() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        book.record("partial", 2.0, now, false);
        assert_eq!(
            book.admission_estimate_gib("partial", now, 24.0),
            Some(24.0)
        );
        book.record("partial", 3.0, now, true);
        assert_eq!(book.admission_estimate_gib("partial", now, 24.0), Some(3.0));
        book.record("large", 21.0, now, true);
        book.record("large", 2.0, now, true);
        assert_eq!(book.admission_estimate_gib("large", now, 24.0), Some(21.0));
        for (key, growth, observed) in [
            ("future", 2.0, now + 1),
            ("expired", 2.0, now - FOOTPRINT_MAX_AGE_SECS - 1),
            ("negative", -1.0, now),
            ("zero", 0.0, now),
            ("nan", f64::NAN, now),
        ] {
            // Simulate malformed persisted data without going through record's
            // validation. Neither deserialization nor a true flag grants trust.
            book.entries.insert(
                key.into(),
                VecDeque::from([FootprintSample {
                    growth_gib: growth,
                    observed_unix: observed,
                    complete: true,
                    budget_stopped: false,
                }]),
            );
            assert_eq!(book.admission_estimate_gib(key, now, 24.0), None);
        }
        let old: FootprintBook = serde_json::from_str(
            r#"{"entries":{"legacy":[{"growth_gib":2.0,"observed_unix":1800000000}]}}"#,
        )
        .unwrap();
        assert_eq!(old.admission_estimate_gib("legacy", now, 24.0), Some(24.0));
    }

    #[test]
    fn footprint_requirement_adds_a_margin() {
        assert_eq!(footprint_requirement_gib(21.0), 27.0);
        assert_eq!(footprint_requirement_gib(2.0), 4.0);
        assert_eq!(footprint_requirement_gib(64.0), 80.0);
        assert_eq!(footprint_requirement_gib(f64::NAN), f64::from(u32::MAX));
    }

    fn footprint_admin_endpoint() -> crate::workers::WorkerEndpointIdentity {
        crate::workers::WorkerEndpointIdentity {
            id: WorkerId::new("footprint-worker"),
            host: "footprint-host".into(),
            user: "builder".into(),
            identity_file: "/private/ssh/identity".into(),
            declared_os: Some("linux".into()),
        }
    }

    #[test]
    fn footprint_snapshot_reports_valid_samples_and_applicable_contributors() {
        let now = 1_800_000_000;
        let command = "cargo test --test first";
        let mut book = FootprintBook::default();
        book.entries.insert(
            footprint_key("engine", command),
            [
                FootprintSample {
                    growth_gib: 8.0,
                    observed_unix: now - 30,
                    complete: true,
                    budget_stopped: false,
                },
                FootprintSample {
                    growth_gib: 42.0,
                    observed_unix: now - 10,
                    complete: false,
                    budget_stopped: false,
                },
                FootprintSample {
                    growth_gib: 999.0,
                    observed_unix: now - FOOTPRINT_MAX_AGE_SECS - 1,
                    complete: true,
                    budget_stopped: false,
                },
                FootprintSample {
                    growth_gib: 88.0,
                    observed_unix: now + 1,
                    complete: true,
                    budget_stopped: false,
                },
                FootprintSample {
                    growth_gib: 0.0,
                    observed_unix: now,
                    complete: true,
                    budget_stopped: false,
                },
            ]
            .into(),
        );
        for (key, growth) in [
            (family_footprint_key("engine", command), 12.0),
            (
                serde_json::to_string(&(2_u8, "engine", command)).unwrap(),
                888.0,
            ),
            (
                serde_json::to_string(&(3_u8, "engine", "family", "CargoTest", false)).unwrap(),
                777.0,
            ),
            (
                serde_json::to_string(&(4_u8, "engine", "family", "CargoTest", false)).unwrap(),
                81.0,
            ),
            (
                serde_json::to_string(&(4_u8, "engine", "family", "CargoTest", true)).unwrap(),
                96.0,
            ),
            (
                family_footprint_key("engine", "cargo test --workspace"),
                100.0,
            ),
            (unscoped_family_footprint_key("engine", command), 80.8),
            (legacy_footprint_key("engine", command), 64.0),
            (family_footprint_key("engine", "cargo check"), 8.0),
            (footprint_key("engine", "cargo test --test second"), 55.0),
            (footprint_key("engine-copy", command), 88.0),
        ] {
            book.record(&key, growth, now, false);
        }
        let warm = warm_footprint_key("engine", command, &footprint_admin_endpoint());
        let retained = pool_snapshot(1, 2, 81);
        let observation =
            pool_observation(retained, retained, 2 * rch_common::BuildDiskBudget::GIB, 0);
        book.record_pool(&warm, &observation, now, true);
        book.record_pool(&warm, &observation, now, true);

        let records = book.snapshot_records("engine", Some(" cargo test --test first "), now);
        assert_eq!(records.len(), 6);
        assert_eq!(records.iter().filter(|record| record.retired).count(), 2);
        let exact = records
            .iter()
            .find(|record| record.source == FootprintSource::Exact && !record.retired)
            .unwrap();
        assert_eq!(exact.sample_count, 5);
        assert_eq!(exact.valid_sample_count, 2);
        assert_eq!(exact.complete_sample_count, 1);
        assert_eq!(exact.high_water_gib, Some(42.0));
        assert_eq!(exact.latest_observed_unix, Some(now - 10));
        let family = records
            .iter()
            .find(|record| record.source == FootprintSource::Family && !record.retired)
            .unwrap();
        assert_eq!(family.version, 5);
        assert_eq!(family.scope, Some(FootprintScope::Narrow));
        let warm = records
            .iter()
            .find(|record| record.source == FootprintSource::Warm)
            .unwrap();
        assert_eq!(warm.pool_count, 1);
        assert_eq!(warm.qualified_pool_count, 1);
        assert_eq!(warm.valid_sample_count, 1);
        assert_eq!(warm.complete_sample_count, 1);
        assert_eq!(warm.high_water_gib, Some(2.0));
        assert_eq!(warm.endpoint_host.as_deref(), Some("footprint-host"));
        assert!(
            !serde_json::to_string(&records)
                .unwrap()
                .contains("/private/ssh")
        );
        assert_eq!(records, book.snapshot_records("engine", Some(command), now));

        let wide = book.snapshot_records("engine", Some("cargo test --workspace"), now);
        assert_eq!(
            wide.len(),
            5,
            "wide work sees v5 wide, both old v4 scopes, v2 family, and legacy evidence"
        );
        assert_eq!(
            wide.iter()
                .filter(|record| record.source == FootprintSource::Family)
                .count(),
            4
        );
        assert_eq!(wide.iter().filter(|record| record.version == 4).count(), 2);
        assert!(wide.iter().all(|record| !record.retired));
        assert!(
            !wide
                .iter()
                .any(|record| record.source == FootprintSource::Exact
                    || record.source == FootprintSource::Warm)
        );
    }

    #[test]
    fn footprint_forget_matches_project_and_exact_command_without_erasing_unknown_schemas() {
        let now = 1_800_000_000;
        let command = "cargo test --test first";
        let mut book = FootprintBook::default();
        for key in [
            footprint_key("engine", command),
            footprint_key("engine", "cargo test --test second"),
            family_footprint_key("engine", command),
            serde_json::to_string(&(2_u8, "engine", command)).unwrap(),
            serde_json::to_string(&(3_u8, "engine", "family", "CargoTest", false)).unwrap(),
            serde_json::to_string(&(4_u8, "engine", "family", "CargoTest", false)).unwrap(),
            serde_json::to_string(&(4_u8, "engine", "family", "CargoTest", true)).unwrap(),
            unscoped_family_footprint_key("engine", command),
            legacy_footprint_key("engine", command),
            // A known old row may still contain the generated overlay suffix.
            serde_json::to_string(&(
                2_u8,
                "engine::clean-overlay::0123456789abcdef",
                "cargo check",
            ))
            .unwrap(),
        ] {
            book.record(&key, 81.0, now, true);
        }
        let preserved = [
            footprint_key("engine-copy", command),
            footprint_key(" engine ", command),
            footprint_key("engine::clean-overlay::not-a-nonce", command),
            r#"[4,"engine","cargo test --test first"]"#.to_owned(),
            r#"[6,"engine","family","CargoTest",false]"#.to_owned(),
            r#"[3,"engine","family","CargoTest","wide"]"#.to_owned(),
            r#"[3,"engine","family","CargoTest",null]"#.to_owned(),
            r#"[2,"engine","future","CargoTest"]"#.to_owned(),
            r#"[2,"engine","family","FutureCompiler"]"#.to_owned(),
            r#"[2,"engine",""]"#.to_owned(),
            r#"[2,"engine","cargo test\n"]"#.to_owned(),
            r#"[2,"engine","cargo test",false]"#.to_owned(),
        ];
        for key in &preserved {
            book.record(key, 99.0, now, true);
        }
        let warm = warm_footprint_key("engine", command, &footprint_admin_endpoint());
        let retained = pool_snapshot(1, 2, 81);
        let observation =
            pool_observation(retained, retained, 2 * rch_common::BuildDiskBudget::GIB, 0);
        for key in [&warm, "unrecognized warm key"] {
            book.record_pool(key, &observation, now, true);
            book.record_pool(key, &observation, now, true);
        }
        let selected = book.forget_selection("engine", Some(" cargo test --test first "));
        // Exact current and v2 rows, the warm pool, and the current family's
        // one sample: it has the exact row's second and growth, so it is that
        // command's own (bd-14klg). Older family versions keep theirs.
        assert_eq!(selected.removed_entries, 4);
        assert_eq!(selected.removed_pools, 1);
        assert_eq!(selected.removed_samples, 4);
        assert!(!selected.persisted);
        assert_eq!(
            book.estimate_gib(&family_footprint_key("engine", command), now),
            None
        );
        assert_eq!(
            book.estimate_gib(
                &serde_json::to_string(&(4_u8, "engine", "family", "CargoTest", false)).unwrap(),
                now
            ),
            Some(81.0)
        );
        assert_eq!(
            book.estimate_gib(&legacy_footprint_key("engine", command), now),
            Some(81.0)
        );
        assert_eq!(
            book.estimate_gib(&footprint_key("engine", "cargo test --test second"), now),
            Some(81.0)
        );

        let project = book.forget_selection("engine::clean-overlay::fedcba9876543210", None);
        assert_eq!(project.project, "engine");
        assert_eq!(project.removed_entries, 7);
        assert_eq!(project.removed_samples, 7);
        assert_eq!(project.removed_pools, 0);
        for key in preserved {
            assert_eq!(book.estimate_gib(&key, now), Some(99.0), "{key}");
        }
        assert!(book.pools.contains_key("unrecognized warm key"));
        assert!(book.snapshot_records("engine", None, now).is_empty());
    }

    #[test]
    fn scoped_forget_takes_back_only_the_commands_own_family_samples() {
        // bd-14klg: one misscoped command set the narrow cargo-test family's
        // high-water, and with it the budget of every narrow test in the project.
        let now = 1_800_000_000;
        let outlier =
            "env RABS_COVERAGE_COMPILE_ALL=1 cargo test -p rabs-protocol --test coverage_ledger";
        let other = "cargo test -p rch-common --lib";
        let family = family_footprint_key("rch", outlier);
        assert_eq!(family, family_footprint_key("rch", other));
        let mut book = FootprintBook::default();
        // As learn_footprint records a build: the same growth at the same
        // second under its exact key and its family key. The last two builds
        // tie at the 1 GiB floor in the same second.
        for (command, growth, at) in [
            (outlier, 30.45, now - 300),
            (outlier, 29.0, now - 200),
            (other, 2.3, now - 100),
            (other, 1.0, now - 50),
            (outlier, 1.0, now - 50),
        ] {
            book.record(&footprint_key("rch", command), growth, at, false);
            book.record(&family_footprint_key("rch", command), growth, at, false);
        }
        book.record(
            &family_footprint_key("rch-copy", outlier),
            30.45,
            now - 300,
            false,
        );
        assert_eq!(book.estimate_gib(&family, now), Some(30.45));

        let reset = book.forget_selection("rch", Some(outlier));
        assert_eq!(reset.removed_entries, 1);
        assert_eq!(reset.removed_samples, 6, "3 exact and the 3 family copies");
        assert_eq!(book.estimate_gib(&family, now), Some(2.3));
        assert_eq!(book.entries[&family].len(), 2, "the tie keeps the other's");
        assert_eq!(
            book.estimate_gib(&footprint_key("rch", other), now),
            Some(2.3)
        );
        assert_eq!(
            book.estimate_gib(&family_footprint_key("rch-copy", outlier), now),
            Some(30.45),
            "another project's family is untouched"
        );

        // Forgetting the other command too leaves the family empty.
        let reset = book.forget_selection("rch", Some(other));
        assert_eq!((reset.removed_entries, reset.removed_samples), (2, 4));
        assert!(!book.entries.contains_key(&family));
    }

    #[test]
    fn footprint_forget_preserves_a_siblings_stop_flag_at_the_same_time_and_size() {
        let now = 1_800_000_000;
        let stopped = "cargo test -p core --lib";
        let finished = "cargo test -p core --test integration";
        let project = family_footprint_key("p", stopped);
        let package = package_family_footprint_key("p", stopped).unwrap();
        for (forget, keep_stop) in [(finished, true), (stopped, false)] {
            let mut book = FootprintBook::default();
            // Write the sibling first so a time-and-size-only match picks it.
            for command in [if keep_stop { stopped } else { finished }, forget] {
                let exact = footprint_key("p", command);
                if command == stopped {
                    book.record_budget_stop(&exact, 5.0, now);
                    book.record_budget_stop(&package, 5.0, now);
                } else {
                    book.record(&exact, 5.0, now, true);
                    book.record(&package, 5.0, now, false);
                }
                book.record(&project, 5.0, now, false);
            }
            // An obsolete whole-pool total is not a second current observation.
            let retired = serde_json::to_string(&(2_u8, "p", forget)).unwrap();
            book.record(&retired, 5.0, now, false);
            let reset = book.forget_selection("p", Some(forget));
            assert_eq!((reset.removed_entries, reset.removed_samples), (2, 4));
            assert_eq!(book.entries[&project].len(), 1);
            assert_eq!(book.entries[&package].len(), 1);
            assert_eq!(book.high_water_budget_stopped(&package, now), keep_stop);
        }
    }

    #[test]
    fn script_families_are_keyed_by_file_name_and_are_inspected_and_forgotten() {
        // bd-n8scr: version 7 keys an unclassified command's family by its script.
        let now = 1_800_000_000;
        let run = "bash /srv/a/run-bd057.sh /srv/a/bd-057-7171fdb 1";
        let same_script = "CARGO_INCREMENTAL=0 bash /srv/b/run-bd057.sh --workspace";
        let other = "bash /srv/a/bd00104-host.sh rest";
        let key = script_family_footprint_key("p", run).unwrap();
        assert_eq!(key, r#"[7,"p","family","other","run-bd057.sh"]"#);
        for (project, command) in [
            ("p", same_script),
            ("p::clean-overlay::0123456789abcdef", run),
        ] {
            assert_eq!(
                script_family_footprint_key(project, command).as_ref(),
                Some(&key),
                "{project} {command}"
            );
        }
        for none in [
            "cargo test -p rch-common",
            "timeout 60 bash -c 'bun install'",
        ] {
            assert_eq!(script_family_footprint_key("p", none), None, "{none}");
        }
        let parsed = ParsedFootprintKey::parse(&key, false).unwrap();
        assert_eq!(parsed.source, FootprintSource::Family);
        assert_eq!((parsed.version, parsed.scope), (7, None));
        assert_eq!(parsed.command.as_deref(), Some("run-bd057.sh"));
        for malformed in [
            r#"[7,"p","family","other",""]"#,
            r#"[7,"p","family","CargoTest","run.sh"]"#,
            r#"[7,"p","warm","other","run.sh"]"#,
            r#"[6,"p","family","other","run.sh"]"#,
        ] {
            assert!(
                ParsedFootprintKey::parse(malformed, false).is_none(),
                "{malformed}"
            );
        }

        // As learn_footprint records a job: exact, v5 family and v7 family.
        let mut book = FootprintBook::default();
        for (command, growth) in [(run, 5.0), (same_script, 7.0), (other, 38.0)] {
            for key in [
                footprint_key("p", command),
                family_footprint_key("p", command),
                script_family_footprint_key("p", command).unwrap(),
            ] {
                book.record(&key, growth, now - 60, false);
            }
        }
        // The snapshot of a command shows its own script's row, not another's.
        let scripts: Vec<_> = book
            .snapshot_records("p", Some(run), now)
            .into_iter()
            .filter(|record| record.version == 7)
            .map(|record| (record.command, record.high_water_gib))
            .collect();
        assert_eq!(scripts, [(Some("run-bd057.sh".to_owned()), Some(7.0))]);

        // A scoped forget takes back that command's samples only.
        let reset = book.forget_selection("p", Some(same_script));
        assert_eq!((reset.removed_entries, reset.removed_samples), (2, 3));
        assert_eq!(book.estimate_gib(&key, now), Some(5.0));
        let other_key = script_family_footprint_key("p", other).unwrap();
        assert_eq!(book.estimate_gib(&other_key, now), Some(38.0));
        // A project forget removes version 7 rows like every recognized row.
        book.forget_selection("p", None);
        assert!(book.entries.is_empty());
    }

    #[test]
    fn package_families_split_narrow_evidence_and_are_inspected_and_forgotten() {
        // bd-e4yxe: version 6 keys a narrow Cargo family by its `-p` set.
        let now = 1_800_000_000;
        let common = "cargo test -p rch-common --lib -- cargo_run_invocation";
        let key = package_family_footprint_key("rch", common).unwrap();
        assert_eq!(key, r#"[6,"rch","family","CargoTest",["rch-common"]]"#);
        assert_eq!(
            package_family_footprint_key("rch::clean-overlay::0123456789abcdef", common),
            Some(key.clone()),
            "clean-overlay runs share the project's package family"
        );
        for same in [
            "cargo test --lib --package rch-common",
            "cargo test -p rch-common -p rch-common --test integration",
        ] {
            assert_eq!(
                package_family_footprint_key("rch", same).as_ref(),
                Some(&key)
            );
        }
        assert_ne!(
            package_family_footprint_key("rch", "cargo check -p rch-common"),
            Some(key.clone()),
            "the kind stays part of the family"
        );
        assert_ne!(
            package_family_footprint_key("rch", "cargo test -p rchd"),
            Some(key.clone())
        );
        for none in [
            "cargo test --workspace",
            "cargo test -p rch-common --all-targets",
            "cargo test --lib",
            "bash scripts/gate.sh cargo test -p rch-common",
        ] {
            assert_eq!(package_family_footprint_key("rch", none), None, "{none}");
        }

        let parsed = ParsedFootprintKey::parse(&key, false).unwrap();
        assert_eq!(parsed.source, FootprintSource::Family);
        assert_eq!(parsed.version, 6);
        assert_eq!(parsed.scope, Some(FootprintScope::Narrow));
        assert_eq!(parsed.command.as_deref(), Some("-p rch-common"));
        for malformed in [
            r#"[6,"rch","family","CargoTest",[]]"#,
            r#"[6,"rch","family","CargoTest",[" "]]"#,
            r#"[7,"rch","family","CargoTest",["rch-common"]]"#,
            r#"[6,"rch","warm","CargoTest",["rch-common"]]"#,
            r#"[6,"rch","family","NotAKind",["rch-common"]]"#,
        ] {
            assert!(
                ParsedFootprintKey::parse(malformed, false).is_none(),
                "{malformed}"
            );
        }

        // As learn_footprint records a build: exact, v5 family and v6 family.
        let outlier = "cargo test -p rabs-protocol --test coverage_ledger";
        let mut book = FootprintBook::default();
        for (command, growth, at) in [
            (outlier, 30.45, now - 300),
            (common, 2.3, now - 100),
            (outlier, 2.3, now - 100),
        ] {
            book.record(&footprint_key("rch", command), growth, at, false);
            book.record(&family_footprint_key("rch", command), growth, at, false);
            book.record(
                &package_family_footprint_key("rch", command).unwrap(),
                growth,
                at,
                false,
            );
        }
        let outlier_family = package_family_footprint_key("rch", outlier).unwrap();
        assert_eq!(book.estimate_gib(&outlier_family, now), Some(30.45));
        assert_eq!(book.estimate_gib(&key, now), Some(2.3));

        // A command's snapshot shows its own package family, not another's.
        let records = book.snapshot_records("rch", Some(common), now);
        let families: Vec<_> = records
            .iter()
            .filter(|record| record.source == FootprintSource::Family)
            .map(|record| {
                (
                    record.version,
                    record.command.as_deref(),
                    record.high_water_gib,
                )
            })
            .collect();
        assert_eq!(
            families,
            [
                (5, None, Some(30.45)),
                (6, Some("-p rch-common"), Some(2.3))
            ]
        );

        // A scoped forget takes the command's samples back from both families.
        let reset = book.forget_selection("rch", Some(outlier));
        assert_eq!(
            (reset.removed_entries, reset.removed_samples),
            (2, 6),
            "its exact entry and its emptied package family; 2 samples from each key"
        );
        assert!(!book.entries.contains_key(&outlier_family));
        assert_eq!(
            book.estimate_gib(&family_footprint_key("rch", outlier), now),
            Some(2.3)
        );
        assert_eq!(book.estimate_gib(&key, now), Some(2.3));
        // A project forget removes version 6 rows like every recognized row.
        let reset = book.forget_selection("rch", None);
        assert_eq!(reset.removed_entries, 3);
        assert!(book.entries.is_empty());
    }

    fn pool_snapshot(identity: u8, state: u8, gib: u64) -> BuildDiskPool {
        BuildDiskPool {
            identity: [identity; 32],
            state: [state; 32],
            retained_bytes: gib * rch_common::BuildDiskBudget::GIB,
        }
    }

    fn pool_observation(
        baseline_pool: BuildDiskPool,
        final_pool: BuildDiskPool,
        added: u64,
        free_drop: u64,
    ) -> BuildDiskObservation {
        BuildDiskObservation {
            version: BuildDiskObservation::VERSION,
            baseline_output_bytes: baseline_pool.retained_bytes,
            peak_added_output_bytes: added,
            peak_free_drop_bytes: free_drop,
            baseline_pool,
            final_pool,
        }
    }

    #[test]
    fn warm_pool_requires_a_successful_anchor_and_matching_incremental_receipt() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let empty = pool_snapshot(1, 1, 0);
        let retained = pool_snapshot(1, 2, 81);
        let cold = pool_observation(empty, retained, retained.retained_bytes, 0);
        book.record_pool("k", &cold, now, true);
        assert_eq!(book.warm_estimate("k", now), None, "cold only anchors");

        let incremental = pool_observation(retained, retained, 300 * 1024 * 1024, 0);
        book.record_pool("k", &incremental, now + 1, true);
        let (growth, pools) = book.warm_estimate("k", now + 1).unwrap();
        assert_eq!(
            growth, 1.0,
            "small complete observations retain a 1 GiB minimum"
        );
        assert_eq!(pools[0], Some(retained));
        assert_eq!(pools.iter().flatten().count(), 1);
        assert_eq!(book.estimate_gib("k", now + 1), None);
    }

    #[test]
    fn warm_pool_matches_an_anchor_whose_files_gained_blocks_after_the_build() {
        let now = 1_800_000_000;
        let empty = pool_snapshot(1, 1, 0);
        let at_exit = pool_snapshot(1, 2, 81);
        let resized = |retained_bytes| BuildDiskPool {
            retained_bytes,
            ..at_exit
        };
        let warm_after = |baseline: BuildDiskPool| {
            let mut book = FootprintBook::default();
            let cold = pool_observation(empty, at_exit, at_exit.retained_bytes, 0);
            book.record_pool("k", &cold, now, true);
            let next = pool_observation(baseline, baseline, 0, 0);
            book.record_pool("k", &next, now + 1, true);
            book.warm_estimate("k", now + 1)
        };

        let flushed = resized(at_exit.retained_bytes + 4096);
        let (growth, pools) = warm_after(flushed).unwrap();
        assert_eq!(growth, 1.0);
        assert_eq!(pools[0], Some(flushed), "the next proof is the newest size");
        assert_eq!(
            warm_after(resized(at_exit.retained_bytes - 4096)),
            None,
            "the worker refuses a pool that holds less than its proof"
        );
        assert_eq!(warm_after(pool_snapshot(1, 3, 81)), None, "a changed file");
    }

    #[test]
    fn a_build_withdraws_the_proofs_other_commands_hold_for_its_folder() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let shared = pool_snapshot(1, 2, 81);
        let elsewhere = pool_snapshot(2, 2, 81);
        for (key, pool) in [("test", shared), ("clippy", elsewhere)] {
            for offset in 0..2 {
                let unchanged = pool_observation(pool, pool, 0, 0);
                book.record_pool(key, &unchanged, now + offset, true);
            }
            assert!(book.warm_estimate(key, now + 1).is_some());
        }

        // Another command that leaves the folder as it was ends no proof.
        let unchanged = pool_observation(shared, shared, 0, 0);
        book.record_pool("check", &unchanged, now + 2, true);
        assert!(book.warm_estimate("test", now + 2).is_some());

        // One that changes it does, even when it fails.
        let changed = pool_observation(shared, pool_snapshot(1, 3, 82), 0, 0);
        book.record_pool("check", &changed, now + 3, false);
        assert_eq!(book.warm_estimate("test", now + 3), None);
        assert!(
            book.warm_estimate("clippy", now + 3).is_some(),
            "a proof for another folder stays"
        );
    }

    #[test]
    fn warm_pool_changed_or_cleared_state_requires_a_new_successful_anchor() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let original = pool_snapshot(1, 2, 81);
        let same = pool_observation(original, original, 0, 0);
        book.record_pool("k", &same, now, true);
        book.record_pool("k", &same, now + 1, true);
        assert!(book.warm_estimate("k", now + 1).is_some());

        // Equal retained bytes with a different content stamp are not a match.
        let repopulated = pool_snapshot(1, 3, 81);
        let rebuilt = pool_observation(repopulated, repopulated, 0, 0);
        book.record_pool("k", &rebuilt, now + 2, true);
        assert_eq!(book.warm_estimate("k", now + 2), None);
        book.record_pool("k", &rebuilt, now + 3, true);
        assert_eq!(
            book.warm_estimate("k", now + 3).unwrap().1[0],
            Some(repopulated)
        );

        let cleared = pool_snapshot(1, 4, 0);
        book.record_pool(
            "k",
            &pool_observation(cleared, cleared, 0, 0),
            now + 4,
            true,
        );
        book.record_pool(
            "k",
            &pool_observation(cleared, cleared, 0, 0),
            now + 5,
            true,
        );
        assert_eq!(
            book.warm_estimate("k", now + 5),
            None,
            "an empty pool is cold"
        );
    }

    #[test]
    fn failed_warm_pool_receipts_invalidate_trust_without_erasing_larger_growth() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let retained = pool_snapshot(1, 2, 81);
        let small = pool_observation(retained, retained, 0, 0);
        book.record_pool("k", &small, now, true);
        book.record_pool("k", &small, now + 1, true);
        let failed = pool_observation(retained, retained, 20 * rch_common::BuildDiskBudget::GIB, 0);
        book.record_pool("k", &failed, now + 2, false);
        assert_eq!(book.warm_estimate("k", now + 2), None);
        book.record_pool("k", &small, now + 3, true);
        assert_eq!(
            book.warm_estimate("k", now + 3),
            None,
            "recovery first anchors"
        );
        for offset in 4..32 {
            book.record_pool("k", &small, now + offset, true);
        }
        assert_eq!(book.warm_estimate("k", now + 32).unwrap().0, 20.0);
        assert_eq!(book.pools["k"][0].samples.len(), FOOTPRINT_SAMPLES);
        assert!(book.invalidate_pools("k"));
        assert_eq!(book.warm_estimate("k", now + 32), None);
    }

    #[test]
    fn warm_pool_uses_both_attributed_growth_and_peak_free_space_drop() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        let before = pool_snapshot(1, 2, 81);
        let after_cleanup = pool_snapshot(1, 3, 70);
        book.record_pool("k", &pool_observation(before, before, 0, 0), now, true);
        let observation = pool_observation(
            before,
            after_cleanup,
            8 * rch_common::BuildDiskBudget::GIB,
            12 * rch_common::BuildDiskBudget::GIB,
        );
        book.record_pool("k", &observation, now + 1, true);
        assert_eq!(book.warm_estimate("k", now + 1).unwrap().0, 12.0);
        // Cleanup may increase free space throughout an invocation; observed
        // attributed additions still cannot be subtracted from the allowance.
        let next = pool_observation(
            after_cleanup,
            after_cleanup,
            16 * rch_common::BuildDiskBudget::GIB,
            0,
        );
        book.record_pool("k", &next, now + 2, true);
        assert_eq!(book.warm_estimate("k", now + 2).unwrap().0, 16.0);
    }

    #[test]
    fn warm_pool_history_is_bounded_fresh_and_persistent() {
        let now = 1_800_000_000;
        let mut book = FootprintBook::default();
        for identity in 1..=12 {
            let retained = pool_snapshot(identity, 1, 81);
            let observation = pool_observation(
                retained,
                retained,
                u64::from(identity) * rch_common::BuildDiskBudget::GIB,
                0,
            );
            book.record_pool("k", &observation, now, true);
            // Multiple receipts may share one clock second. Keep time monotonic
            // across identities so future-sample rejection is not this fixture's
            // eviction mechanism.
            book.record_pool("k", &observation, now, true);
        }
        assert_eq!(book.pools["k"].len(), FOOTPRINT_POOLS);
        let (growth, pools) = book.warm_estimate("k", now + 1).unwrap();
        assert_eq!(growth, 12.0);
        assert_eq!(pools.iter().flatten().count(), FOOTPRINT_POOLS);
        assert_eq!(pools[0].unwrap().identity, [5; 32]);
        let encoded = serde_json::to_vec(&book).unwrap();
        let mut restored: FootprintBook = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(restored.warm_estimate("k", now + 1), Some((growth, pools)));
        assert_eq!(restored.warm_estimate("k", now - 1), None);
        assert_eq!(
            restored.warm_estimate("k", now + FOOTPRINT_MAX_AGE_SECS + 2),
            None
        );
        restored.prune(now + FOOTPRINT_MAX_AGE_SECS + 2);
        assert!(restored.pools.is_empty());
    }

    #[test]
    fn old_total_output_history_never_becomes_warm_evidence() {
        let old: FootprintBook = serde_json::from_str(
            r#"{"entries":{"legacy":[{"growth_gib":95.0,"observed_unix":1800000000,"complete":true}]}}"#,
        ).unwrap();
        assert_eq!(old.estimate_gib("legacy", 1_800_000_000), Some(95.0));
        assert_eq!(old.warm_estimate("legacy", 1_800_000_000), None);
    }

    #[test]
    fn warm_pool_keys_bind_exact_command_project_and_endpoint() {
        let endpoint = crate::workers::WorkerEndpointIdentity {
            id: WorkerId::new("worker"),
            host: "old-host".into(),
            user: "builder".into(),
            identity_file: "key".into(),
            declared_os: Some("linux".into()),
        };
        let key = warm_footprint_key("project", "cargo check", &endpoint);
        assert_ne!(key, footprint_key("project", "cargo check"));
        assert_ne!(key, warm_footprint_key("other", "cargo check", &endpoint));
        assert_ne!(
            key,
            warm_footprint_key("project", "cargo check --all-features", &endpoint)
        );
        for changed in [
            crate::workers::WorkerEndpointIdentity {
                host: "new-host".into(),
                ..endpoint.clone()
            },
            crate::workers::WorkerEndpointIdentity {
                user: "other".into(),
                ..endpoint.clone()
            },
            crate::workers::WorkerEndpointIdentity {
                identity_file: "other-key".into(),
                ..endpoint.clone()
            },
            crate::workers::WorkerEndpointIdentity {
                declared_os: Some("macos".into()),
                ..endpoint.clone()
            },
        ] {
            assert_ne!(key, warm_footprint_key("project", "cargo check", &changed));
        }
    }
}
