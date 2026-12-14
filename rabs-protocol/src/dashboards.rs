//! Fleet/cache/latency dashboard panels (bead R007, `bd-cl8mf`; plan §6, §105).
//!
//! The panels the plan names, as typed data models built from
//! metric inputs by deterministic integer math (nearest-rank
//! percentiles, permille rates — no floats):
//!
//! - fleet posture + worker pressure;
//! - user-visible latency distribution (p50/p95/p99);
//! - cache effectiveness + miss causes (by stable reason code,
//!   ranked);
//! - served-fraction telemetry (`bd-cl8mf`: `rustc` invocations served
//!   rather than executed from [`DecisionReceipt`]s, long-run `> 90%`
//!   goal, reported rather than gated until the M16 frontier review);
//! - top expensive/repeated crates (bounded, sorted);
//! - action critical paths (bounded, from the I015 estimates);
//! - transfer/CAS health (dedup ratio in permille);
//! - storage/GC/quarantine counters;
//! - determinism/verification status.
//!
//! Empty inputs produce honest zeros, never invented numbers.

use crate::decision_receipt::{CacheLookupDecision, DecisionReceipt};
use crate::descriptor::ActionClass;
use std::collections::BTreeMap;

/// Long-run §6 goal for fleet `rustc` invocations served rather than
/// executed (`> 90%` = strictly greater than `900` permille in warm,
/// converged workloads).
pub const LONG_RUN_SERVED_GOAL_PERMILLE: u32 = 900;

/// Governance standing of the §6 served-fraction metric (`bd-cl8mf`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ServedFractionStanding {
    /// Reported on dashboards from [`DecisionReceipt`]s, not a blocking
    /// release gate until the Phase 5 / M16 frontier review.
    #[default]
    ReportedNotGated,
}

/// Per-action-class served vs executed breakdown from [`DecisionReceipt`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassServedBreakdown {
    /// Semantic action class.
    pub action_class: ActionClass,
    /// Receipts in this class with [`CacheLookupDecision::Hit`].
    pub served: u64,
    /// Receipts in this class that executed or were refused cache lookup.
    pub executed_or_refused: u64,
    /// Served fraction in permille (`served * 1000 / total`).
    pub served_permille: u32,
}

/// Served-fraction telemetry panel computed from [`DecisionReceipt`]s (`bd-cl8mf`).
///
/// Tracks both the §6 headline metric ("Fleet `rustc` invocations served
/// rather than executed", excluding capability probes and non-`rustc` classes
/// via [`ActionClass::is_rustc_compile`]) and the all-receipts total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedFractionTelemetry {
    /// Total decision receipts inspected across all action classes.
    pub total_receipts: u64,
    /// Total receipts served from cache across all action classes.
    pub total_served: u64,
    /// Served rate across all action classes (permille).
    pub total_served_permille: u32,
    /// Cacheable `rustc` compile receipts inspected (`ActionClass::is_rustc_compile`).
    pub rustc_receipts: u64,
    /// Cacheable `rustc` compile receipts served from cache (`Hit`).
    pub rustc_served: u64,
    /// Cacheable `rustc` compile receipts executed or refused (`Miss` / `Refused`).
    pub rustc_executed: u64,
    /// Fleet `rustc` invocations served rate in permille (`0..=1000`).
    pub rustc_served_permille: u32,
    /// Long-run §6 target threshold in permille (`900` = 90%).
    pub goal_permille: u32,
    /// Whether the observed `rustc` served fraction strictly exceeds the
    /// long-run `> 90%` goal (`rustc_served * 10 > rustc_receipts * 9`).
    pub meets_long_run_goal: bool,
    /// Governance standing (`ReportedNotGated` until the M16 frontier review).
    pub standing: ServedFractionStanding,
    /// Per-class breakdown sorted deterministically by [`ActionClass`].
    pub by_class: Vec<ClassServedBreakdown>,
}

impl Default for ServedFractionTelemetry {
    fn default() -> Self {
        Self {
            total_receipts: 0,
            total_served: 0,
            total_served_permille: 0,
            rustc_receipts: 0,
            rustc_served: 0,
            rustc_executed: 0,
            rustc_served_permille: 0,
            goal_permille: LONG_RUN_SERVED_GOAL_PERMILLE,
            meets_long_run_goal: false,
            standing: ServedFractionStanding::ReportedNotGated,
            by_class: Vec::new(),
        }
    }
}

/// Compute [`ServedFractionTelemetry`] deterministically from a slice of
/// [`DecisionReceipt`]s (`bd-cl8mf`).
#[must_use]
pub fn served_fraction_from_receipts(receipts: &[DecisionReceipt]) -> ServedFractionTelemetry {
    let mut total_receipts = 0_u64;
    let mut total_served = 0_u64;
    let mut rustc_receipts = 0_u64;
    let mut rustc_served = 0_u64;
    let mut rustc_executed = 0_u64;
    let mut per_class: Vec<(ActionClass, u64, u64)> = Vec::new();

    for receipt in receipts {
        total_receipts += 1;
        let is_hit = matches!(receipt.cache_lookup, CacheLookupDecision::Hit);
        if is_hit {
            total_served += 1;
        }
        if receipt.invocation_class.is_rustc_compile() {
            rustc_receipts += 1;
            if is_hit {
                rustc_served += 1;
            } else {
                rustc_executed += 1;
            }
        }
        match per_class
            .iter_mut()
            .find(|(c, _, _)| *c == receipt.invocation_class)
        {
            Some((_, served, exec)) => {
                if is_hit {
                    *served += 1;
                } else {
                    *exec += 1;
                }
            }
            None => {
                let (s, e) = if is_hit { (1, 0) } else { (0, 1) };
                per_class.push((receipt.invocation_class, s, e));
            }
        }
    }

    per_class.sort_by_key(|(class, _, _)| *class);
    let by_class = per_class
        .into_iter()
        .map(|(action_class, served, executed_or_refused)| {
            let class_total = served + executed_or_refused;
            let served_permille =
                u32::try_from((served * 1_000).checked_div(class_total).unwrap_or(0)).unwrap_or(0);
            ClassServedBreakdown {
                action_class,
                served,
                executed_or_refused,
                served_permille,
            }
        })
        .collect();

    let total_served_permille = u32::try_from(
        (total_served * 1_000)
            .checked_div(total_receipts)
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let rustc_served_permille = u32::try_from(
        (rustc_served * 1_000)
            .checked_div(rustc_receipts)
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let meets_long_run_goal = rustc_receipts > 0
        && (rustc_served * 1_000) > rustc_receipts * u64::from(LONG_RUN_SERVED_GOAL_PERMILLE);

    ServedFractionTelemetry {
        total_receipts,
        total_served,
        total_served_permille,
        rustc_receipts,
        rustc_served,
        rustc_executed,
        rustc_served_permille,
        goal_permille: LONG_RUN_SERVED_GOAL_PERMILLE,
        meets_long_run_goal,
        standing: ServedFractionStanding::ReportedNotGated,
        by_class,
    }
}

/// Terminal disposition of one eligible compiler/build action (`bd-qyobv`).
///
/// Strictly separates a preliminary cache lookup hit from a terminally
/// delivered result: an action is [`Self::Served`] ONLY when materialization
/// succeeded and compiler skip was authorized without fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalActionDisposition {
    /// Terminal delivered cache hit with proven compiler skip (`H`).
    Served,
    /// Compiler actually executed (cache miss or fallback after failed materialization) (`E`).
    Executed,
    /// Explicit refusal / ineligible / capacity refusal (`R`).
    Refused,
    /// Missing, disconnected, cancelled, or ambiguous terminal observation (`U`).
    Unknown,
}

impl TerminalActionDisposition {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Executed => "executed",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
        }
    }

    /// Parse canonical lowercase wire token.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "served" => Some(Self::Served),
            "executed" => Some(Self::Executed),
            "refused" => Some(Self::Refused),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// One eligible action's correlated terminal observation (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalActionOutcome {
    /// Semantic action class.
    pub action_class: ActionClass,
    /// Terminal disposition (counted once per eligible action).
    pub disposition: TerminalActionDisposition,
    /// Whether the action initially saw a preliminary cache lookup hit.
    pub preliminary_hit: bool,
    /// Whether materialization/installation failed after a preliminary hit.
    pub materialization_failed: bool,
    /// Whether `compiler_skip_authorized == true` was terminally confirmed.
    pub compiler_skip_authorized: bool,
    /// Whether an executed attempt committed a terminal publication.
    pub publication_committed: bool,
    /// Observed scheduler enqueue-to-admit wait interval in microseconds, if measured.
    pub scheduler_wait_us: Option<u64>,
}

impl TerminalActionOutcome {
    /// Construct a terminal outcome while enforcing the terminal-only hit invariant:
    /// a preliminary hit whose materialization failed or lacked confirmed
    /// `compiler_skip_authorized` can NEVER be recorded as [`TerminalActionDisposition::Served`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_delivery(
        action_class: ActionClass,
        preliminary_hit: bool,
        materialization_failed: bool,
        compiler_skip_authorized: bool,
        compiler_executed: bool,
        explicit_refusal: bool,
        publication_committed: bool,
        scheduler_wait_us: Option<u64>,
    ) -> Self {
        let disposition =
            if compiler_skip_authorized && !materialization_failed && !compiler_executed {
                TerminalActionDisposition::Served
            } else if compiler_executed {
                TerminalActionDisposition::Executed
            } else if explicit_refusal || materialization_failed {
                TerminalActionDisposition::Refused
            } else {
                TerminalActionDisposition::Unknown
            };
        Self {
            action_class,
            disposition,
            preliminary_hit,
            materialization_failed,
            compiler_skip_authorized: matches!(disposition, TerminalActionDisposition::Served),
            publication_committed,
            scheduler_wait_us,
        }
    }
}

/// Exact integer uncertainty interval `[H/N, (H+U)/N]` for served fraction (`bd-qyobv`).
///
/// `N == 0` is undefined and yields `None` from [`Self::compute`]. Uncertainty
/// crossing the `> 90%` (`900` permille) descriptive goal CANNOT establish it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServedFractionBounds {
    /// Proven terminal served hits (`H`).
    pub proven_served: u64,
    /// Unknown terminal dispositions (`U`).
    pub unknown: u64,
    /// Total eligible actions (`N = H + E + R + U`, always `>= 1`).
    pub eligible_total: u64,
    /// Lower bound `H * 1000 / N` in permille (`0..=1000`).
    pub lower_permille: u32,
    /// Upper bound `(H + U) * 1000 / N` in permille (`0..=1000`).
    pub upper_permille: u32,
    /// True ONLY when the lower bound strictly exceeds `90%` (`H * 10 > N * 9`).
    pub certainly_meets_long_run_goal: bool,
    /// True when the lower bound does NOT exceed `90%` yet the upper bound does
    /// (`H * 10 <= N * 9 && (H + U) * 10 > N * 9`), so uncertainty crosses the goal.
    pub uncertainty_crosses_goal: bool,
}

impl ServedFractionBounds {
    /// Compute `[H/N, (H+U)/N]` in permille. Returns `None` when `eligible_total == 0`.
    #[must_use]
    pub fn compute(proven_served: u64, unknown: u64, eligible_total: u64) -> Option<Self> {
        if eligible_total == 0 {
            return None;
        }
        let n = u128::from(eligible_total);
        let h = u128::from(proven_served.min(eligible_total));
        let u = u128::from(unknown.min(eligible_total.saturating_sub(proven_served)));
        let lower_permille = u32::try_from((h * 1_000) / n).unwrap_or(1_000);
        let upper_permille = u32::try_from(((h + u) * 1_000) / n).unwrap_or(1_000);
        let certainly_meets_long_run_goal = h * 10 > n * 9;
        let upper_exceeds_goal = (h + u) * 10 > n * 9;
        let uncertainty_crosses_goal = !certainly_meets_long_run_goal && upper_exceeds_goal;
        Some(Self {
            proven_served,
            unknown,
            eligible_total,
            lower_permille,
            upper_permille,
            certainly_meets_long_run_goal,
            uncertainty_crosses_goal,
        })
    }
}

/// Per-action-class terminal disposition counts and uncertainty bounds (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassTerminalDisposition {
    /// Semantic action class.
    pub action_class: ActionClass,
    /// Proven terminal served hits (`H`).
    pub served: u64,
    /// Executed invocations (`E`).
    pub executed: u64,
    /// Refused invocations (`R`).
    pub refused: u64,
    /// Unknown dispositions (`U`).
    pub unknown: u64,
    /// Total eligible actions in this class (`N = H + E + R + U`).
    pub eligible_total: u64,
    /// Preliminary hits that failed during materialization/install.
    pub preliminary_hits_failed_materialization: u64,
    /// Exact `[H/N, (H+U)/N]` bounds (`None` when `N == 0`).
    pub bounds: Option<ServedFractionBounds>,
}

/// Terminal-only served-fraction telemetry separating served, executed, refused,
/// and unknown dispositions with `[H/N, (H+U)/N]` uncertainty bounds (`bd-qyobv`).
///
/// The `> 90%` served fraction remains descriptive ([`ServedFractionStanding::ReportedNotGated`])
/// until the Phase 5 / M16 frontier review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalServedTelemetry {
    /// Total eligible actions inspected across all classes (`N = H + E + R + U`).
    pub eligible_total: u64,
    /// Proven terminal served actions (`H`).
    pub served: u64,
    /// Executed actions (`E`).
    pub executed: u64,
    /// Refused actions (`R`).
    pub refused: u64,
    /// Unknown dispositions (`U`).
    pub unknown: u64,
    /// Preliminary cache hits offered prior to materialization.
    pub preliminary_hits_offered: u64,
    /// Preliminary cache hits that failed during materialization (never counted in `served`).
    pub preliminary_hits_failed_materialization: u64,
    /// Actions with proven `compiler_skip_authorized == true`.
    pub compiler_skips_proven: u64,
    /// Executed attempts with terminal publication committed.
    pub publications_committed: u64,
    /// All-action uncertainty bounds `[H/N, (H+U)/N]` (`None` when `N == 0`).
    pub bounds: Option<ServedFractionBounds>,
    /// Cacheable `rustc` compile eligible total (`N_rustc`).
    pub rustc_eligible_total: u64,
    /// Cacheable `rustc` compile proven served (`H_rustc`).
    pub rustc_served: u64,
    /// Cacheable `rustc` compile executed (`E_rustc`).
    pub rustc_executed: u64,
    /// Cacheable `rustc` compile refused (`R_rustc`).
    pub rustc_refused: u64,
    /// Cacheable `rustc` compile unknown (`U_rustc`).
    pub rustc_unknown: u64,
    /// Cacheable `rustc` compile bounds `[H_rustc/N_rustc, (H_rustc+U_rustc)/N_rustc]`.
    pub rustc_bounds: Option<ServedFractionBounds>,
    /// Descriptive long-run §6 target in permille (`900` = 90%).
    pub goal_permille: u32,
    /// True ONLY when `rustc` lower bound strictly exceeds `90%` (`N_rustc > 0 && H * 10 > N * 9`).
    pub certainly_meets_long_run_goal: bool,
    /// True when `rustc` uncertainty interval crosses `90%` (cannot establish goal).
    pub uncertainty_crosses_goal: bool,
    /// Governance standing (`ReportedNotGated` until M16).
    pub standing: ServedFractionStanding,
    /// Per-class terminal counts sorted deterministically by [`ActionClass`].
    pub by_class: Vec<ClassTerminalDisposition>,
}

impl Default for TerminalServedTelemetry {
    fn default() -> Self {
        Self {
            eligible_total: 0,
            served: 0,
            executed: 0,
            refused: 0,
            unknown: 0,
            preliminary_hits_offered: 0,
            preliminary_hits_failed_materialization: 0,
            compiler_skips_proven: 0,
            publications_committed: 0,
            bounds: None,
            rustc_eligible_total: 0,
            rustc_served: 0,
            rustc_executed: 0,
            rustc_refused: 0,
            rustc_unknown: 0,
            rustc_bounds: None,
            goal_permille: LONG_RUN_SERVED_GOAL_PERMILLE,
            certainly_meets_long_run_goal: false,
            uncertainty_crosses_goal: false,
            standing: ServedFractionStanding::ReportedNotGated,
            by_class: Vec::new(),
        }
    }
}

/// Compute [`TerminalServedTelemetry`] from correlated terminal action outcomes (`bd-qyobv`).
///
/// Every outcome is counted exactly once under its terminal disposition (`H`, `E`,
/// `R`, or `U`). Any outcome marked `Served` without `compiler_skip_authorized` or
/// with `materialization_failed` is conservatively downgraded to `Refused`/`Unknown`
/// so a preliminary lookup hit can never be laundered into a proven delivered hit.
#[must_use]
pub fn terminal_served_telemetry_from_outcomes(
    outcomes: &[TerminalActionOutcome],
) -> TerminalServedTelemetry {
    let mut served = 0_u64;
    let mut executed = 0_u64;
    let mut refused = 0_u64;
    let mut unknown = 0_u64;
    let mut preliminary_hits_offered = 0_u64;
    let mut preliminary_hits_failed_materialization = 0_u64;
    let mut compiler_skips_proven = 0_u64;
    let mut publications_committed = 0_u64;

    let mut rustc_served = 0_u64;
    let mut rustc_executed = 0_u64;
    let mut rustc_refused = 0_u64;
    let mut rustc_unknown = 0_u64;

    // (class, H, E, R, U, failed_mat)
    let mut per_class: Vec<(ActionClass, u64, u64, u64, u64, u64)> = Vec::new();

    for outcome in outcomes {
        if outcome.preliminary_hit {
            preliminary_hits_offered = preliminary_hits_offered.saturating_add(1);
        }
        if outcome.materialization_failed {
            preliminary_hits_failed_materialization =
                preliminary_hits_failed_materialization.saturating_add(1);
        }
        if outcome.publication_committed {
            publications_committed = publications_committed.saturating_add(1);
        }

        // Enforce terminal-only hit honesty even if a caller populated fields directly.
        let effective = match outcome.disposition {
            TerminalActionDisposition::Served
                if outcome.compiler_skip_authorized && !outcome.materialization_failed =>
            {
                TerminalActionDisposition::Served
            }
            TerminalActionDisposition::Served if outcome.materialization_failed => {
                TerminalActionDisposition::Refused
            }
            TerminalActionDisposition::Served => TerminalActionDisposition::Unknown,
            other => other,
        };

        let is_rustc = outcome.action_class.is_rustc_compile();
        match effective {
            TerminalActionDisposition::Served => {
                served = served.saturating_add(1);
                compiler_skips_proven = compiler_skips_proven.saturating_add(1);
                if is_rustc {
                    rustc_served = rustc_served.saturating_add(1);
                }
            }
            TerminalActionDisposition::Executed => {
                executed = executed.saturating_add(1);
                if is_rustc {
                    rustc_executed = rustc_executed.saturating_add(1);
                }
            }
            TerminalActionDisposition::Refused => {
                refused = refused.saturating_add(1);
                if is_rustc {
                    rustc_refused = rustc_refused.saturating_add(1);
                }
            }
            TerminalActionDisposition::Unknown => {
                unknown = unknown.saturating_add(1);
                if is_rustc {
                    rustc_unknown = rustc_unknown.saturating_add(1);
                }
            }
        }

        let failed_inc = u64::from(outcome.materialization_failed);
        if let Some(entry) = per_class
            .iter_mut()
            .find(|(class, ..)| *class == outcome.action_class)
        {
            match effective {
                TerminalActionDisposition::Served => entry.1 = entry.1.saturating_add(1),
                TerminalActionDisposition::Executed => entry.2 = entry.2.saturating_add(1),
                TerminalActionDisposition::Refused => entry.3 = entry.3.saturating_add(1),
                TerminalActionDisposition::Unknown => entry.4 = entry.4.saturating_add(1),
            }
            entry.5 = entry.5.saturating_add(failed_inc);
        } else {
            let (h, e, r, u) = match effective {
                TerminalActionDisposition::Served => (1, 0, 0, 0),
                TerminalActionDisposition::Executed => (0, 1, 0, 0),
                TerminalActionDisposition::Refused => (0, 0, 1, 0),
                TerminalActionDisposition::Unknown => (0, 0, 0, 1),
            };
            per_class.push((outcome.action_class, h, e, r, u, failed_inc));
        }
    }

    per_class.sort_by_key(|(class, ..)| *class);
    let by_class = per_class
        .into_iter()
        .map(|(action_class, h, e, r, u, failed_mat)| {
            let total = h.saturating_add(e).saturating_add(r).saturating_add(u);
            ClassTerminalDisposition {
                action_class,
                served: h,
                executed: e,
                refused: r,
                unknown: u,
                eligible_total: total,
                preliminary_hits_failed_materialization: failed_mat,
                bounds: ServedFractionBounds::compute(h, u, total),
            }
        })
        .collect();

    let eligible_total = served
        .saturating_add(executed)
        .saturating_add(refused)
        .saturating_add(unknown);
    let rustc_eligible_total = rustc_served
        .saturating_add(rustc_executed)
        .saturating_add(rustc_refused)
        .saturating_add(rustc_unknown);
    let bounds = ServedFractionBounds::compute(served, unknown, eligible_total);
    let rustc_bounds =
        ServedFractionBounds::compute(rustc_served, rustc_unknown, rustc_eligible_total);
    let certainly_meets_long_run_goal =
        rustc_bounds.is_some_and(|b| b.certainly_meets_long_run_goal);
    let uncertainty_crosses_goal = rustc_bounds.is_some_and(|b| b.uncertainty_crosses_goal);

    TerminalServedTelemetry {
        eligible_total,
        served,
        executed,
        refused,
        unknown,
        preliminary_hits_offered,
        preliminary_hits_failed_materialization,
        compiler_skips_proven,
        publications_committed,
        bounds,
        rustc_eligible_total,
        rustc_served,
        rustc_executed,
        rustc_refused,
        rustc_unknown,
        rustc_bounds,
        goal_permille: LONG_RUN_SERVED_GOAL_PERMILLE,
        certainly_meets_long_run_goal,
        uncertainty_crosses_goal,
        standing: ServedFractionStanding::ReportedNotGated,
        by_class,
    }
}

/// Worker posture states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum WorkerState {
    Healthy,
    Degraded,
    Browned0ut,
    Excluded,
    Offline,
}

/// Fleet posture panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FleetPosture {
    /// Workers per state: (state ordinal, count) — healthy, degraded,
    /// browned-out, excluded, offline.
    pub counts: [u32; 5],
    /// Mean pressure (permille) across reporting workers.
    pub mean_pressure_permille: u32,
}

/// Latency distribution panel (nearest-rank percentiles).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LatencyPanel {
    /// Samples observed.
    pub samples: u64,
    /// p50 (ms).
    pub p50_ms: u64,
    /// p95 (ms).
    pub p95_ms: u64,
    /// p99 (ms).
    pub p99_ms: u64,
}

/// Cache effectiveness panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CachePanel {
    /// Hit rate (permille of lookups).
    pub hit_rate_permille: u32,
    /// Miss causes ranked by count: (stable reason code, count).
    pub miss_causes: Vec<(&'static str, u64)>,
}

/// One top-crate row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateRow {
    /// Crate name.
    pub name: String,
    /// Total compile ms spent.
    pub total_ms: u64,
    /// Times compiled in the window.
    pub compiles: u64,
}

/// Transfer/CAS health panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferPanel {
    /// Bytes requested logically.
    pub logical_bytes: u64,
    /// Bytes actually moved after dedup.
    pub physical_bytes: u64,
    /// Dedup savings (permille of logical bytes NOT moved).
    pub dedup_savings_permille: u32,
}

/// Storage/GC/quarantine panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoragePanel {
    /// Bytes in the store.
    pub used_bytes: u64,
    /// Objects evicted by GC in the window.
    pub gc_evictions: u64,
    /// Objects currently quarantined (T044/H003).
    pub quarantined: u64,
}

/// Determinism/verification panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationPanel {
    /// Verification runs in the window.
    pub runs: u64,
    /// Runs that passed.
    pub passed: u64,
    /// Divergence incidents opened.
    pub divergences: u64,
}

/// Terminal provenance disposition of one speculative action run (bead Q009; plan §78, §97).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculationRunOutcome {
    /// Speculation completed before foreground demand or pressure and saved foreground latency.
    SavedCompleted,
    /// Speculation was joined or promoted by a foreground subscriber in flight without restart.
    PromotedToForeground,
    /// Speculation was cancelled mid-flight under hard pressure (wasted execution/transfer/storage).
    CancelledUnderPressure,
    /// Speculation completed or expired without ever serving a foreground subscriber (wasted work).
    WastedUnused,
    /// Speculative admission was shed at the soft/hard brownout gate before starting (zero cost).
    AdmissionRefusedBrownout,
}

/// Provenance accounting record for one speculative action run feeding the ROI dashboard (bead Q009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculationRunRecord {
    /// Terminal provenance disposition of the speculative run.
    pub outcome: SpeculationRunOutcome,
    /// Foreground wall-clock latency saved by this run (ms); 0 when wasted/cancelled/refused.
    pub saved_foreground_latency_ms: u64,
    /// Execution time spent by this speculative attempt (ms).
    pub execution_cost_ms: u64,
    /// Network/IPC transfer bytes consumed by this speculative attempt.
    pub transfer_cost_bytes: u64,
    /// CAS/staging storage bytes consumed by this speculative attempt.
    pub storage_cost_bytes: u64,
}

/// Speculation ROI dashboard panel (bead Q009; plan §78, §97, §164, R16).
///
/// Accounts for saved foreground latency vs wasted execution/transfer/storage
/// cost and promoted/cancelled/wasted/saved counts from provenance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpeculationRoiPanel {
    /// Speculative runs promoted to foreground interest in flight.
    pub promoted: u64,
    /// Speculative runs cancelled mid-flight under pressure.
    pub cancelled: u64,
    /// Total wasted speculative runs (`CancelledUnderPressure` + `WastedUnused`).
    pub wasted: u64,
    /// Total saved speculative runs (`SavedCompleted` + `PromotedToForeground`).
    pub saved: u64,
    /// Speculative admissions refused at the brownout gate before execution.
    pub admissions_refused: u64,
    /// Total foreground latency saved across saved/promoted runs (ms).
    pub saved_foreground_latency_ms: u64,
    /// Nearest-rank p50 of saved foreground latency across executed speculative runs (ms).
    pub saved_p50_ms: u64,
    /// Nearest-rank p95 of saved foreground latency across executed speculative runs (ms).
    pub saved_p95_ms: u64,
    /// Total execution time spent across all executed speculative runs (ms).
    pub total_execution_cost_ms: u64,
    /// Execution time spent on cancelled or unused speculative runs (ms).
    pub wasted_execution_cost_ms: u64,
    /// Transfer bytes spent on cancelled or unused speculative runs.
    pub wasted_transfer_cost_bytes: u64,
    /// Storage bytes spent on cancelled or unused speculative runs.
    pub wasted_storage_cost_bytes: u64,
    /// Net latency minus wasted execution cost (`saved_foreground_latency_ms - wasted_execution_cost_ms`).
    pub net_saved_minus_wasted_exec_ms: i64,
    /// Useful speculative work rate in permille (`saved * 1000 / (saved + wasted)`).
    pub useful_work_permille: u32,
    /// Whether speculation delivered strictly positive p95 value and positive net ROI (feeds Q010).
    pub positive_p95_value: bool,
}

/// Compute [`SpeculationRoiPanel`] deterministically from provenance run records (bead Q009).
#[must_use]
pub fn build_speculation_roi(runs: &[SpeculationRunRecord]) -> SpeculationRoiPanel {
    let mut promoted = 0_u64;
    let mut cancelled = 0_u64;
    let mut wasted = 0_u64;
    let mut saved = 0_u64;
    let mut admissions_refused = 0_u64;
    let mut saved_foreground_latency_ms = 0_u64;
    let mut total_execution_cost_ms = 0_u64;
    let mut wasted_execution_cost_ms = 0_u64;
    let mut wasted_transfer_cost_bytes = 0_u64;
    let mut wasted_storage_cost_bytes = 0_u64;
    let mut net_samples_ms: Vec<i64> = Vec::new();

    for run in runs {
        match run.outcome {
            SpeculationRunOutcome::SavedCompleted => {
                saved += 1;
                saved_foreground_latency_ms =
                    saved_foreground_latency_ms.saturating_add(run.saved_foreground_latency_ms);
                total_execution_cost_ms =
                    total_execution_cost_ms.saturating_add(run.execution_cost_ms);
                net_samples_ms
                    .push(i64::try_from(run.saved_foreground_latency_ms).unwrap_or(i64::MAX));
            }
            SpeculationRunOutcome::PromotedToForeground => {
                promoted += 1;
                saved += 1;
                saved_foreground_latency_ms =
                    saved_foreground_latency_ms.saturating_add(run.saved_foreground_latency_ms);
                total_execution_cost_ms =
                    total_execution_cost_ms.saturating_add(run.execution_cost_ms);
                net_samples_ms
                    .push(i64::try_from(run.saved_foreground_latency_ms).unwrap_or(i64::MAX));
            }
            SpeculationRunOutcome::CancelledUnderPressure => {
                cancelled += 1;
                wasted += 1;
                total_execution_cost_ms =
                    total_execution_cost_ms.saturating_add(run.execution_cost_ms);
                wasted_execution_cost_ms =
                    wasted_execution_cost_ms.saturating_add(run.execution_cost_ms);
                wasted_transfer_cost_bytes =
                    wasted_transfer_cost_bytes.saturating_add(run.transfer_cost_bytes);
                wasted_storage_cost_bytes =
                    wasted_storage_cost_bytes.saturating_add(run.storage_cost_bytes);
                net_samples_ms.push(-i64::try_from(run.execution_cost_ms).unwrap_or(i64::MAX));
            }
            SpeculationRunOutcome::WastedUnused => {
                wasted += 1;
                total_execution_cost_ms =
                    total_execution_cost_ms.saturating_add(run.execution_cost_ms);
                wasted_execution_cost_ms =
                    wasted_execution_cost_ms.saturating_add(run.execution_cost_ms);
                wasted_transfer_cost_bytes =
                    wasted_transfer_cost_bytes.saturating_add(run.transfer_cost_bytes);
                wasted_storage_cost_bytes =
                    wasted_storage_cost_bytes.saturating_add(run.storage_cost_bytes);
                net_samples_ms.push(-i64::try_from(run.execution_cost_ms).unwrap_or(i64::MAX));
            }
            SpeculationRunOutcome::AdmissionRefusedBrownout => {
                admissions_refused += 1;
            }
        }
    }

    let mut saved_samples: Vec<u64> =
        runs.iter()
            .filter(|r| !matches!(r.outcome, SpeculationRunOutcome::AdmissionRefusedBrownout))
            .map(|r| match r.outcome {
                SpeculationRunOutcome::SavedCompleted
                | SpeculationRunOutcome::PromotedToForeground => r.saved_foreground_latency_ms,
                SpeculationRunOutcome::CancelledUnderPressure
                | SpeculationRunOutcome::WastedUnused => 0,
                SpeculationRunOutcome::AdmissionRefusedBrownout => 0,
            })
            .collect();
    saved_samples.sort_unstable();
    let saved_p50_ms = percentile(&saved_samples, 50);
    let saved_p95_ms = percentile(&saved_samples, 95);

    net_samples_ms.sort_unstable();
    // Lower-tail (5th percentile, i.e. 95% of executed speculative runs do at least this well)
    // and net ROI check for Q010 gating.
    let executed_total = saved + wasted;
    let useful_work_permille =
        u32::try_from((saved * 1_000).checked_div(executed_total).unwrap_or(0)).unwrap_or(0);
    let net_saved_minus_wasted_exec_ms = i64::try_from(saved_foreground_latency_ms)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(wasted_execution_cost_ms).unwrap_or(i64::MAX));
    let positive_p95_value =
        saved_p95_ms > 0 && net_saved_minus_wasted_exec_ms > 0 && useful_work_permille >= 500;

    SpeculationRoiPanel {
        promoted,
        cancelled,
        wasted,
        saved,
        admissions_refused,
        saved_foreground_latency_ms,
        saved_p50_ms,
        saved_p95_ms,
        total_execution_cost_ms,
        wasted_execution_cost_ms,
        wasted_transfer_cost_bytes,
        wasted_storage_cost_bytes,
        net_saved_minus_wasted_exec_ms,
        useful_work_permille,
        positive_p95_value,
    }
}

/// Rollout posture for default-on speculation (bead Q010; plan §143, §164, Epic Q).
///
/// Speculation ships `DefaultOff` until the ROI dashboard proves positive net
/// saved foreground latency and strictly improved foreground p95 latency
/// without pressure regressions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SpeculationDefaultOnPosture {
    /// Speculation ships default-off; automatic default-on speculation is refused.
    #[default]
    DefaultOff,
    /// Positive net ROI, positive p95 value, improved foreground p95, and zero
    /// pressure regressions have been proven; default-on speculation is permitted.
    DefaultOn,
}

impl SpeculationDefaultOnPosture {
    /// Whether default-on speculation admission is permitted.
    #[must_use]
    pub const fn permits_default_on(self) -> bool {
        matches!(self, Self::DefaultOn)
    }

    /// Stable machine token for decision receipts and operator dashboards.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::DefaultOff => "default-off-gated",
            Self::DefaultOn => "default-on-authorized",
        }
    }
}

/// Specific reason why default-on speculation remains gated off (bead Q010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpeculationGateBlockReason {
    /// No speculative runs have executed yet (`saved + wasted == 0`).
    NoExecutedSpeculationRuns,
    /// Net saved foreground latency minus wasted execution cost is non-positive.
    NonPositiveNetSavedLatency {
        /// Net saved latency minus wasted execution cost (ms).
        net_saved_minus_wasted_exec_ms: i64,
    },
    /// Speculation ROI panel does not show positive p95 value (`saved_p95_ms == 0`
    /// or `useful_work_permille < 500`).
    NonPositiveSpeculationP95Value {
        /// Nearest-rank p95 of saved foreground latency (ms).
        saved_p95_ms: u64,
        /// Useful speculative work rate in permille.
        useful_work_permille: u32,
    },
    /// Missing baseline or speculative foreground latency samples to prove p95 improvement.
    MissingForegroundLatencyEvidence {
        /// Number of baseline foreground latency samples.
        baseline_samples: usize,
        /// Number of foreground latency samples with speculation active.
        candidate_samples: usize,
    },
    /// Foreground p95 latency with speculation is not strictly better than baseline p95.
    ForegroundP95NotImproved {
        /// Baseline foreground p95 latency without speculation (ms).
        baseline_p95_ms: u64,
        /// Foreground p95 latency with speculation (ms).
        with_speculation_p95_ms: u64,
    },
    /// One or more pressure regressions occurred while speculation was active.
    PressureRegressionDetected {
        /// Number of pressure regressions recorded.
        pressure_regressions: u64,
    },
}

impl SpeculationGateBlockReason {
    /// Stable machine code for decision receipts and audit logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoExecutedSpeculationRuns => "no_executed_speculation_runs",
            Self::NonPositiveNetSavedLatency { .. } => "non_positive_net_saved_latency",
            Self::NonPositiveSpeculationP95Value { .. } => "non_positive_speculation_p95_value",
            Self::MissingForegroundLatencyEvidence { .. } => "missing_foreground_latency_evidence",
            Self::ForegroundP95NotImproved { .. } => "foreground_p95_not_improved",
            Self::PressureRegressionDetected { .. } => "pressure_regression_detected",
        }
    }
}

/// Inputs to the default-on speculation rollout gate (bead Q010).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpeculationDefaultOnGateInput {
    /// Speculation ROI dashboard panel computed from provenance runs (Q009).
    pub roi: SpeculationRoiPanel,
    /// Baseline foreground wall-clock latencies without speculation (ms).
    pub baseline_foreground_latencies_ms: Vec<u64>,
    /// Foreground wall-clock latencies with speculation active (ms).
    pub with_speculation_foreground_latencies_ms: Vec<u64>,
    /// Pressure regressions observed while speculation was active (must be 0).
    pub pressure_regressions: u64,
}

/// Auditable decision record produced by the default-on speculation gate (bead Q010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculationDefaultOnDecisionRecord {
    /// Resulting default-on speculation posture (`DefaultOff` or `DefaultOn`).
    pub posture: SpeculationDefaultOnPosture,
    /// Whether default-on speculation is permitted (`posture == DefaultOn`).
    pub default_on_permitted: bool,
    /// Snapshot of the [`SpeculationRoiPanel`] evaluated by the gate.
    pub roi: SpeculationRoiPanel,
    /// Baseline foreground p95 latency without speculation (ms).
    pub baseline_foreground_p95_ms: u64,
    /// Foreground p95 latency with speculation (ms).
    pub with_speculation_foreground_p95_ms: u64,
    /// Foreground p95 latency improvement (`baseline_p95 - with_speculation_p95`, ms).
    pub foreground_p95_improvement_ms: i64,
    /// Pressure regressions observed in the evaluation window.
    pub pressure_regressions: u64,
    /// Ordered list of blocking reasons when `posture == DefaultOff` (empty when `DefaultOn`).
    pub block_reasons: Vec<SpeculationGateBlockReason>,
}

impl SpeculationDefaultOnDecisionRecord {
    /// Whether default-on speculation is permitted by this decision record.
    #[must_use]
    pub const fn permits_default_on(&self) -> bool {
        self.default_on_permitted
    }

    /// Stable decision token for durable `decision_receipts` rows.
    #[must_use]
    pub const fn decision_token(&self) -> &'static str {
        self.posture.token()
    }

    /// Deterministic reason string suitable for durable `decision_receipts` storage.
    #[must_use]
    pub fn reason_summary(&self) -> String {
        if self.block_reasons.is_empty() {
            format!(
                "authorized:net_saved_ms={},saved_p95_ms={},fg_p95_baseline_ms={},fg_p95_spec_ms={},fg_p95_gain_ms={},pressure_regressions=0",
                self.roi.net_saved_minus_wasted_exec_ms,
                self.roi.saved_p95_ms,
                self.baseline_foreground_p95_ms,
                self.with_speculation_foreground_p95_ms,
                self.foreground_p95_improvement_ms,
            )
        } else {
            let codes: Vec<&str> = self
                .block_reasons
                .iter()
                .map(SpeculationGateBlockReason::code)
                .collect();
            format!(
                "gated_off:{}:net_saved_ms={},saved_p95_ms={},fg_p95_baseline_ms={},fg_p95_spec_ms={},pressure_regressions={}",
                codes.join("+"),
                self.roi.net_saved_minus_wasted_exec_ms,
                self.roi.saved_p95_ms,
                self.baseline_foreground_p95_ms,
                self.with_speculation_foreground_p95_ms,
                self.pressure_regressions,
            )
        }
    }

    /// Machine-readable NDJSON decision record line for audit logs and CI artefacts.
    #[must_use]
    pub fn to_ndjson_line(&self) -> String {
        let codes: Vec<String> = self
            .block_reasons
            .iter()
            .map(|r| format!("\"{}\"", r.code()))
            .collect();
        format!(
            "{{\"schema\":\"rabs.speculation_default_on_decision.v1\",\"posture\":\"{}\",\"default_on_permitted\":{},\"net_saved_minus_wasted_exec_ms\":{},\"saved_p95_ms\":{},\"useful_work_permille\":{},\"positive_p95_value\":{},\"baseline_foreground_p95_ms\":{},\"with_speculation_foreground_p95_ms\":{},\"foreground_p95_improvement_ms\":{},\"pressure_regressions\":{},\"block_reasons\":[{}]}}",
            self.decision_token(),
            self.default_on_permitted,
            self.roi.net_saved_minus_wasted_exec_ms,
            self.roi.saved_p95_ms,
            self.roi.useful_work_permille,
            self.roi.positive_p95_value,
            self.baseline_foreground_p95_ms,
            self.with_speculation_foreground_p95_ms,
            self.foreground_p95_improvement_ms,
            self.pressure_regressions,
            codes.join(","),
        )
    }
}

/// Evaluate whether default-on speculation may be enabled from the ROI dashboard,
/// foreground p95 latency comparison, and pressure-regression counter (bead Q010).
#[must_use]
pub fn evaluate_speculation_default_on_gate(
    input: &SpeculationDefaultOnGateInput,
) -> SpeculationDefaultOnDecisionRecord {
    let mut block_reasons = Vec::new();
    let executed_runs = input.roi.saved.saturating_add(input.roi.wasted);
    if executed_runs == 0 {
        block_reasons.push(SpeculationGateBlockReason::NoExecutedSpeculationRuns);
    }
    if input.roi.net_saved_minus_wasted_exec_ms <= 0 {
        block_reasons.push(SpeculationGateBlockReason::NonPositiveNetSavedLatency {
            net_saved_minus_wasted_exec_ms: input.roi.net_saved_minus_wasted_exec_ms,
        });
    }
    if !input.roi.positive_p95_value {
        block_reasons.push(SpeculationGateBlockReason::NonPositiveSpeculationP95Value {
            saved_p95_ms: input.roi.saved_p95_ms,
            useful_work_permille: input.roi.useful_work_permille,
        });
    }

    let mut baseline_sorted = input.baseline_foreground_latencies_ms.clone();
    baseline_sorted.sort_unstable();
    let mut candidate_sorted = input.with_speculation_foreground_latencies_ms.clone();
    candidate_sorted.sort_unstable();

    let baseline_foreground_p95_ms = percentile(&baseline_sorted, 95);
    let with_speculation_foreground_p95_ms = percentile(&candidate_sorted, 95);
    let foreground_p95_improvement_ms = i64::try_from(baseline_foreground_p95_ms)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(with_speculation_foreground_p95_ms).unwrap_or(i64::MAX));

    if baseline_sorted.is_empty() || candidate_sorted.is_empty() {
        block_reasons.push(
            SpeculationGateBlockReason::MissingForegroundLatencyEvidence {
                baseline_samples: baseline_sorted.len(),
                candidate_samples: candidate_sorted.len(),
            },
        );
    } else if with_speculation_foreground_p95_ms >= baseline_foreground_p95_ms {
        block_reasons.push(SpeculationGateBlockReason::ForegroundP95NotImproved {
            baseline_p95_ms: baseline_foreground_p95_ms,
            with_speculation_p95_ms: with_speculation_foreground_p95_ms,
        });
    }

    if input.pressure_regressions > 0 {
        block_reasons.push(SpeculationGateBlockReason::PressureRegressionDetected {
            pressure_regressions: input.pressure_regressions,
        });
    }

    let default_on_permitted = block_reasons.is_empty();
    let posture = if default_on_permitted {
        SpeculationDefaultOnPosture::DefaultOn
    } else {
        SpeculationDefaultOnPosture::DefaultOff
    };

    SpeculationDefaultOnDecisionRecord {
        posture,
        default_on_permitted,
        roi: input.roi.clone(),
        baseline_foreground_p95_ms,
        with_speculation_foreground_p95_ms,
        foreground_p95_improvement_ms,
        pressure_regressions: input.pressure_regressions,
        block_reasons,
    }
}

/// The dashboard: every panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dashboard {
    /// Fleet posture.
    pub fleet: FleetPosture,
    /// Latency distribution.
    pub latency: LatencyPanel,
    /// Cache effectiveness.
    pub cache: CachePanel,
    /// Served-fraction telemetry from [`DecisionReceipt`]s (`bd-cl8mf`).
    pub served_fraction: ServedFractionTelemetry,
    /// Top crates (bounded to 10, sorted by total ms).
    pub top_crates: Vec<CrateRow>,
    /// Top critical paths (bounded to 10): (target label, chain ms).
    pub critical_paths: Vec<(String, u64)>,
    /// Transfer health.
    pub transfer: TransferPanel,
    /// Storage health.
    pub storage: StoragePanel,
    /// Verification status.
    pub verification: VerificationPanel,
    /// Speculation ROI accounting (bead Q009).
    pub speculation_roi: SpeculationRoiPanel,
}

/// Nearest-rank percentile over sorted samples.
fn percentile(sorted: &[u64], p: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (p * sorted.len() as u64).div_ceil(100).max(1) as usize;
    sorted[rank.min(sorted.len()) - 1]
}

/// The raw metric inputs (from telemetry, on a fixture fleet here).
#[derive(Debug, Clone, Default)]
pub struct MetricInputs {
    /// Worker states + pressure permille.
    pub workers: Vec<(WorkerState, u32)>,
    /// Latency samples (ms).
    pub latencies_ms: Vec<u64>,
    /// Cache lookups: `Ok(())` hit, `Err(reason)` miss.
    pub lookups: Vec<Result<(), &'static str>>,
    /// Decision receipts feeding served-fraction telemetry (`bd-cl8mf`).
    pub receipts: Vec<DecisionReceipt>,
    /// Per-crate (name, ms, compiles).
    pub crates: Vec<(String, u64, u64)>,
    /// Critical paths: (label, chain ms).
    pub critical_paths: Vec<(String, u64)>,
    /// Transfer (logical, physical) bytes.
    pub transfer: (u64, u64),
    /// Storage (used, gc evictions, quarantined).
    pub storage: (u64, u64, u64),
    /// Verification (runs, passed, divergences).
    pub verification: (u64, u64, u64),
    /// Provenance speculation run records feeding [`SpeculationRoiPanel`] (bead Q009).
    pub speculation_runs: Vec<SpeculationRunRecord>,
}

/// Build every panel from the inputs.
#[must_use]
pub fn build(inputs: &MetricInputs) -> Dashboard {
    // Fleet posture.
    let mut counts = [0_u32; 5];
    let mut pressure_sum = 0_u64;
    for (state, pressure) in &inputs.workers {
        let idx = match state {
            WorkerState::Healthy => 0,
            WorkerState::Degraded => 1,
            WorkerState::Browned0ut => 2,
            WorkerState::Excluded => 3,
            WorkerState::Offline => 4,
        };
        counts[idx] += 1;
        pressure_sum += u64::from(*pressure);
    }
    let mean_pressure_permille = u32::try_from(
        pressure_sum
            .checked_div(inputs.workers.len() as u64)
            .unwrap_or(0),
    )
    .unwrap_or(u32::MAX);
    // Latency percentiles.
    let mut sorted = inputs.latencies_ms.clone();
    sorted.sort_unstable();
    let latency = LatencyPanel {
        samples: sorted.len() as u64,
        p50_ms: percentile(&sorted, 50),
        p95_ms: percentile(&sorted, 95),
        p99_ms: percentile(&sorted, 99),
    };
    // Cache effectiveness + ranked miss causes.
    let hits = inputs.lookups.iter().filter(|l| l.is_ok()).count() as u64;
    let total = inputs.lookups.len() as u64;
    let hit_rate_permille =
        u32::try_from((hits * 1_000).checked_div(total).unwrap_or(0)).unwrap_or(0);
    let mut causes: Vec<(&'static str, u64)> = Vec::new();
    for lookup in &inputs.lookups {
        if let Err(reason) = lookup {
            match causes.iter_mut().find(|(r, _)| r == reason) {
                Some((_, n)) => *n += 1,
                None => causes.push((reason, 1)),
            }
        }
    }
    causes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let served_fraction = served_fraction_from_receipts(&inputs.receipts);
    // Top crates, bounded and sorted.
    let mut top_crates: Vec<CrateRow> = inputs
        .crates
        .iter()
        .map(|(name, total_ms, compiles)| CrateRow {
            name: name.clone(),
            total_ms: *total_ms,
            compiles: *compiles,
        })
        .collect();
    top_crates.sort_by(|a, b| b.total_ms.cmp(&a.total_ms).then(a.name.cmp(&b.name)));
    top_crates.truncate(10);
    let mut critical_paths = inputs.critical_paths.clone();
    critical_paths.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    critical_paths.truncate(10);
    // Transfer dedup.
    let (logical, physical) = inputs.transfer;
    let saved = logical.saturating_sub(physical);
    let dedup_savings_permille =
        u32::try_from((saved * 1_000).checked_div(logical).unwrap_or(0)).unwrap_or(0);
    Dashboard {
        fleet: FleetPosture {
            counts,
            mean_pressure_permille,
        },
        latency,
        cache: CachePanel {
            hit_rate_permille,
            miss_causes: causes,
        },
        served_fraction,
        top_crates,
        critical_paths,
        transfer: TransferPanel {
            logical_bytes: logical,
            physical_bytes: physical,
            dedup_savings_permille,
        },
        storage: StoragePanel {
            used_bytes: inputs.storage.0,
            gc_evictions: inputs.storage.1,
            quarantined: inputs.storage.2,
        },
        verification: VerificationPanel {
            runs: inputs.verification.0,
            passed: inputs.verification.1,
            divergences: inputs.verification.2,
        },
        speculation_roi: build_speculation_roi(&inputs.speculation_runs),
    }
}

// ---------------------------------------------------------------------------
// Bead rabs-root-4pidu.43: Live coordinator on-disk WAL metadata lookup
// qualification behind the advertised <2ms bound (plan §6, GATE_LEDGER.md:14)
// ---------------------------------------------------------------------------

/// Predeclared advertised bound for local on-disk SQLite WAL metadata lookup
/// plus serving policy evaluation (`< 2 ms` = `2_000` microseconds).
///
/// Never weaken this constant to land a change (`GATE_LEDGER.md:14`).
pub const LOCAL_METADATA_LOOKUP_TARGET_US: u64 = 2_000;

/// Predeclared L1 in-memory action-cache p99 bound (`< 1 ms` = `1_000` us),
/// retained separately from on-disk WAL lookup paths.
pub const L1_CACHE_HIT_P99_TARGET_US: u64 = 1_000;

/// Distinct metadata lookup paths that must be measured and reported separately
/// (never averaged together; bead `rabs-root-4pidu.43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetadataLookupCase {
    /// Warm in-memory L1 action-cache hit path (`CoordLive::lookup_action_entry_l1`).
    L1Hit,
    /// Cold-open on-disk SQLite WAL database open + initial lookup + policy evaluation.
    ColdOpenWal,
    /// Steady on-disk SQLite WAL lookup + serving-gate policy evaluation -> `Servable` hit.
    SteadyWalHit,
    /// Steady on-disk SQLite WAL lookup + serving-gate policy evaluation -> absent `NoRecord`.
    SteadyWalAbsent,
    /// Steady on-disk SQLite WAL lookup + serving-gate policy evaluation -> quarantined refusal.
    SteadyWalQuarantined,
    /// Steady on-disk SQLite WAL lookup + serving-gate policy evaluation -> invalidated/expired refusal.
    SteadyWalInvalidated,
    /// Steady on-disk SQLite WAL lookup + policy evaluation concurrent with an active WAL writer.
    WriterOverlapWal,
    /// Independent durable on-disk SQLite WAL lookup + policy evaluation after coordinator restart.
    PostRestartDurableWal,
}

/// Complete set of 8 required distinct measurement cases (never averaged across paths).
pub const ALL_METADATA_LOOKUP_CASES: [MetadataLookupCase; 8] = [
    MetadataLookupCase::L1Hit,
    MetadataLookupCase::ColdOpenWal,
    MetadataLookupCase::SteadyWalHit,
    MetadataLookupCase::SteadyWalAbsent,
    MetadataLookupCase::SteadyWalQuarantined,
    MetadataLookupCase::SteadyWalInvalidated,
    MetadataLookupCase::WriterOverlapWal,
    MetadataLookupCase::PostRestartDurableWal,
];

impl MetadataLookupCase {
    /// Stable machine token for JSON/NDJSON qualification receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1Hit => "l1_hit",
            Self::ColdOpenWal => "cold_open_wal",
            Self::SteadyWalHit => "steady_wal_hit",
            Self::SteadyWalAbsent => "steady_wal_absent",
            Self::SteadyWalQuarantined => "steady_wal_quarantined",
            Self::SteadyWalInvalidated => "steady_wal_invalidated",
            Self::WriterOverlapWal => "writer_overlap_wal",
            Self::PostRestartDurableWal => "post_restart_durable_wal",
        }
    }

    /// True for the six steady/overlap/post-restart on-disk WAL paths governed directly
    /// by the `< 2 ms` p95 gate (`ColdOpenWal` is reported separately; `L1Hit` uses `< 1 ms` p99).
    #[must_use]
    pub const fn is_enforced_wal_steady_path(self) -> bool {
        matches!(
            self,
            Self::SteadyWalHit
                | Self::SteadyWalAbsent
                | Self::SteadyWalQuarantined
                | Self::SteadyWalInvalidated
                | Self::WriterOverlapWal
                | Self::PostRestartDurableWal
        )
    }

    /// True when this case must execute against a verified on-disk SQLite WAL database.
    #[must_use]
    pub const fn requires_on_disk_wal(self) -> bool {
        !matches!(self, Self::L1Hit)
    }
}

/// Runtime-inspected metadata backend classification (never inferred from build features).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataBackendRuntimeKind {
    /// Verified on-disk SQLite (`rusqlite`) with `PRAGMA journal_mode == wal`.
    RusqliteOnDiskWal,
    /// In-memory SQLite (`:memory:` / empty `PRAGMA database_list` file) — ALWAYS REFUSED.
    InMemoryFallback,
    /// On-disk SQLite using a non-WAL journal mode (e.g. `delete`, `truncate`, `memory`) — REFUSED.
    NonWalJournalMode,
    /// Backend probe failed or storage unavailable — REFUSED.
    Unavailable,
}

impl MetadataBackendRuntimeKind {
    /// Stable machine token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RusqliteOnDiskWal => "rusqlite-on-disk-wal",
            Self::InMemoryFallback => "in-memory-fallback",
            Self::NonWalJournalMode => "non-wal-journal-mode",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Measured latency distribution and runtime provenance for ONE distinct lookup path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLookupCaseMeasurement {
    /// Distinct path measured (never averaged with another path).
    pub case: MetadataLookupCase,
    /// Nearest-rank p50 latency in microseconds.
    pub p50_us: u64,
    /// Nearest-rank p95 latency in microseconds.
    pub p95_us: u64,
    /// Nearest-rank p99 latency in microseconds.
    pub p99_us: u64,
    /// Maximum observed sample latency in microseconds.
    pub max_us: u64,
    /// Measured sample count (excluding warmups).
    pub sample_count: u64,
    /// Warmup iterations discarded before measurement.
    pub warmup_count: u64,
    /// Samples whose raw coordinator decision matched expected ground truth.
    pub raw_decisions_verified: u64,
    /// Samples whose raw decision disagreed with ground truth (must be `0`).
    pub raw_decision_mismatches: u64,
    /// Runtime-observed backend kind (probed from live database handle).
    pub backend_kind: MetadataBackendRuntimeKind,
    /// Exact runtime `PRAGMA journal_mode` string returned by SQLite.
    pub observed_journal_mode: String,
    /// Exact on-disk database file path reported by `PRAGMA database_list` (empty if `:memory:`).
    pub storage_path: String,
    /// True only when on-disk database file state (regular file, non-zero bytes) was verified.
    pub file_state_verified: bool,
    /// Pinned number of committed action rows resident in the database during measurement.
    pub pinned_row_count: u64,
}

impl MetadataLookupCaseMeasurement {
    /// Build a measurement from raw microsecond samples using nearest-rank percentiles.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_samples_us(
        case: MetadataLookupCase,
        samples_us: &[u64],
        warmup_count: u64,
        raw_decisions_verified: u64,
        raw_decision_mismatches: u64,
        backend_kind: MetadataBackendRuntimeKind,
        observed_journal_mode: impl Into<String>,
        storage_path: impl Into<String>,
        file_state_verified: bool,
        pinned_row_count: u64,
    ) -> Self {
        let mut sorted = samples_us.to_vec();
        sorted.sort_unstable();
        let max_us = sorted.last().copied().unwrap_or(0);
        Self {
            case,
            p50_us: percentile(&sorted, 50),
            p95_us: percentile(&sorted, 95),
            p99_us: percentile(&sorted, 99),
            max_us,
            sample_count: sorted.len() as u64,
            warmup_count,
            raw_decisions_verified,
            raw_decision_mismatches,
            backend_kind,
            observed_journal_mode: observed_journal_mode.into(),
            storage_path: storage_path.into(),
            file_state_verified,
            pinned_row_count,
        }
    }
}

/// Complete live coordinator WAL metadata lookup qualification report (bead `rabs-root-4pidu.43`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalLookupQualificationReport {
    /// Predeclared statistical criterion evaluated by the gate.
    pub predeclared_statistic: String,
    /// Predeclared p95 bound in microseconds (`<= LOCAL_METADATA_LOOKUP_TARGET_US`).
    pub target_p95_us: u64,
    /// Host identifier where the live measurement executed.
    pub host: String,
    /// Monotonic clock source (`"std::time::Instant::monotonic"`).
    pub clock_source: String,
    /// Binary identity of the measured coordinator executable.
    pub binary_identity: String,
    /// Per-case unaveraged measurements (all 8 cases required).
    pub cases: Vec<MetadataLookupCaseMeasurement>,
}

/// Typed refusal reasons returned when a WAL lookup qualification fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalLookupQualificationFailure {
    /// No qualification measurement was provided (`UNMEASURED`).
    Unmeasured,
    /// Report attempted to weaken the predeclared `< 2 ms` (`2_000` us) bound.
    TargetWeakened {
        /// Weakened or zero target supplied in the report.
        observed_target_us: u64,
        /// Required maximum target (`LOCAL_METADATA_LOOKUP_TARGET_US`).
        required_max_target_us: u64,
    },
    /// Required provenance metadata (`host`, `clock_source`, `binary_identity`, `predeclared_statistic`) missing.
    MissingProvenance {
        /// Name of the empty provenance field.
        field: &'static str,
    },
    /// One of the 8 required distinct lookup paths was omitted.
    MissingRequiredCase {
        /// Missing path.
        case: MetadataLookupCase,
    },
    /// A lookup path appeared more than once (duplicate/ambiguous evidence).
    DuplicateCase {
        /// Duplicated path.
        case: MetadataLookupCase,
    },
    /// A case recorded zero samples or zero pinned committed rows.
    EmptySamples {
        /// Empty path.
        case: MetadataLookupCase,
    },
    /// Runtime backend was in-memory, non-WAL, or unavailable (refuses in-memory substitution!).
    InMemoryOrNonWalBackend {
        /// Affected path.
        case: MetadataLookupCase,
        /// Runtime-observed backend kind.
        backend_kind: MetadataBackendRuntimeKind,
        /// Runtime-observed `PRAGMA journal_mode`.
        observed_journal_mode: String,
    },
    /// On-disk storage file state was not verified or resolved to `:memory:`.
    StorageFileUnverified {
        /// Affected path.
        case: MetadataLookupCase,
        /// Observed storage path.
        storage_path: String,
    },
    /// Raw decision verification failed or did not cover every measured sample.
    DecisionVerificationMismatch {
        /// Affected path.
        case: MetadataLookupCase,
        /// Verified decision count.
        verified: u64,
        /// Total measured samples.
        samples: u64,
        /// Explicit decision mismatches observed.
        mismatches: u64,
    },
    /// Observed latency exceeded the predeclared bound (`p95 >= 2ms` for WAL paths, or `p99 >= 1ms` for L1).
    LatencyBoundExceeded {
        /// Affected path.
        case: MetadataLookupCase,
        /// Statistic label (`"p95_us"` or `"p99_us"`).
        statistic: &'static str,
        /// Observed latency in microseconds.
        observed_us: u64,
        /// Predeclared strict upper bound in microseconds.
        bound_us: u64,
    },
}

/// Evaluate a [`WalLookupQualificationReport`] strictly against all `rabs-root-4pidu.43`
/// criteria without averaging distinct paths or permitting in-memory/non-WAL substitutes.
///
/// # Errors
/// Returns every failing [`WalLookupQualificationFailure`] so callers retain failed
/// attempts and refuse qualification with exact root causes.
pub fn evaluate_wal_lookup_qualification(
    report: &WalLookupQualificationReport,
) -> Result<(), Vec<WalLookupQualificationFailure>> {
    let mut failures = Vec::new();

    if report.target_p95_us == 0 || report.target_p95_us > LOCAL_METADATA_LOOKUP_TARGET_US {
        failures.push(WalLookupQualificationFailure::TargetWeakened {
            observed_target_us: report.target_p95_us,
            required_max_target_us: LOCAL_METADATA_LOOKUP_TARGET_US,
        });
    }
    if report.predeclared_statistic.trim().is_empty() {
        failures.push(WalLookupQualificationFailure::MissingProvenance {
            field: "predeclared_statistic",
        });
    }
    if report.host.trim().is_empty() {
        failures.push(WalLookupQualificationFailure::MissingProvenance { field: "host" });
    }
    if report.clock_source.trim().is_empty() {
        failures.push(WalLookupQualificationFailure::MissingProvenance {
            field: "clock_source",
        });
    }
    if report.binary_identity.trim().is_empty() {
        failures.push(WalLookupQualificationFailure::MissingProvenance {
            field: "binary_identity",
        });
    }

    let mut seen = BTreeMap::<MetadataLookupCase, usize>::new();
    for m in &report.cases {
        let count = seen.entry(m.case).or_insert(0);
        *count += 1;
        if *count == 2 {
            failures.push(WalLookupQualificationFailure::DuplicateCase { case: m.case });
        }
        if m.sample_count == 0 || m.pinned_row_count == 0 {
            failures.push(WalLookupQualificationFailure::EmptySamples { case: m.case });
        }
        if m.raw_decision_mismatches > 0 || m.raw_decisions_verified != m.sample_count {
            failures.push(
                WalLookupQualificationFailure::DecisionVerificationMismatch {
                    case: m.case,
                    verified: m.raw_decisions_verified,
                    samples: m.sample_count,
                    mismatches: m.raw_decision_mismatches,
                },
            );
        }
        if m.case.requires_on_disk_wal() {
            let wal_ok = m.backend_kind == MetadataBackendRuntimeKind::RusqliteOnDiskWal
                && m.observed_journal_mode.eq_ignore_ascii_case("wal");
            if !wal_ok {
                failures.push(WalLookupQualificationFailure::InMemoryOrNonWalBackend {
                    case: m.case,
                    backend_kind: m.backend_kind,
                    observed_journal_mode: m.observed_journal_mode.clone(),
                });
            }
            if !m.file_state_verified
                || m.storage_path.trim().is_empty()
                || m.storage_path.contains(":memory:")
            {
                failures.push(WalLookupQualificationFailure::StorageFileUnverified {
                    case: m.case,
                    storage_path: m.storage_path.clone(),
                });
            }
        }
        if m.case == MetadataLookupCase::L1Hit && m.p99_us >= L1_CACHE_HIT_P99_TARGET_US {
            failures.push(WalLookupQualificationFailure::LatencyBoundExceeded {
                case: m.case,
                statistic: "p99_us",
                observed_us: m.p99_us,
                bound_us: L1_CACHE_HIT_P99_TARGET_US,
            });
        }
        if m.case.is_enforced_wal_steady_path() && m.p95_us >= report.target_p95_us {
            failures.push(WalLookupQualificationFailure::LatencyBoundExceeded {
                case: m.case,
                statistic: "p95_us",
                observed_us: m.p95_us,
                bound_us: report.target_p95_us,
            });
        }
    }

    for required in ALL_METADATA_LOOKUP_CASES {
        if !seen.contains_key(&required) {
            failures.push(WalLookupQualificationFailure::MissingRequiredCase { case: required });
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_receipt::{
        PublicationDecision, RECEIPT_SCHEMA_VERSION, ReceiptStore, SingleflightDecision,
        VerificationDecision,
    };
    use crate::result_identity::{DigestAlgorithm, TypedDigest};
    use std::path::Path;

    fn sample_digest(tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: "rabs.object.v1",
            bytes: [tag; 32],
        }
    }

    fn receipt_with(
        request_id: u64,
        invocation_class: ActionClass,
        cache_lookup: CacheLookupDecision,
    ) -> DecisionReceipt {
        DecisionReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            request_id,
            invocation_class,
            key_breakdown_digest: sample_digest(1),
            snapshot_root: sample_digest(2),
            closure_object_count: 10,
            cache_lookup,
            singleflight: SingleflightDecision::Leader,
            subscriber_count: 1,
            worker_candidates: Vec::new(),
            selected_worker: Some(1),
            selection_reasons: vec!["BEST_HEALTH"],
            transfer_objects: 0,
            transfer_bytes_estimate: 0,
            priority_class_tag: 1,
            budget_ms: 10_000,
            attempt_authority: sample_digest(3),
            lifecycle_events: Vec::new(),
            provisional_events: Vec::new(),
            verification: VerificationDecision::NotRequired,
            publication: PublicationDecision::Published,
            latency_ms: 25,
            cpu_ms: 20,
            fallback_reason: None,
            non_claims: Vec::new(),
        }
    }

    fn fixture_fleet() -> MetricInputs {
        MetricInputs {
            workers: vec![
                (WorkerState::Healthy, 200),
                (WorkerState::Healthy, 400),
                (WorkerState::Browned0ut, 900),
                (WorkerState::Excluded, 1_000),
            ],
            latencies_ms: (1..=100).collect(), // 1..100ms uniform
            lookups: vec![
                Ok(()),
                Ok(()),
                Ok(()),
                Err("WHY_KEY_COMPONENT_CHANGED"),
                Err("WHY_KEY_COMPONENT_CHANGED"),
                Err("CACHE_REFUSED_BENCHMARK_OBSERVATION"),
            ],
            receipts: vec![
                receipt_with(
                    1,
                    ActionClass::RustcDependencyCompile,
                    CacheLookupDecision::Hit,
                ),
                receipt_with(
                    2,
                    ActionClass::RustcDependencyCompile,
                    CacheLookupDecision::Hit,
                ),
                receipt_with(
                    3,
                    ActionClass::RustcWorkspaceCompile,
                    CacheLookupDecision::Hit,
                ),
                receipt_with(
                    4,
                    ActionClass::RustcWorkspaceCompile,
                    CacheLookupDecision::Miss,
                ),
                receipt_with(
                    5,
                    ActionClass::ToolchainProbe,
                    CacheLookupDecision::Refused("PROBE_PASSTHROUGH"),
                ),
            ],
            crates: vec![
                ("serde".into(), 40_000, 12),
                ("tokio".into(), 90_000, 3),
                ("tiny".into(), 500, 40),
            ],
            critical_paths: vec![("bin/rch".into(), 2_900), ("tests".into(), 5_100)],
            transfer: (10_000_000, 2_500_000),
            storage: (4_000_000_000, 120, 2),
            verification: (500, 499, 1),
            speculation_runs: Vec::new(),
        }
    }

    #[test]
    fn the_fixture_fleet_feeds_every_panel_with_pinned_numbers() {
        // THE acceptance: every panel populated from live-shaped
        // metric inputs, numbers exact.
        let dash = build(&fixture_fleet());
        assert_eq!(dash.fleet.counts, [2, 0, 1, 1, 0]);
        assert_eq!(dash.fleet.mean_pressure_permille, 625);
        assert_eq!(dash.latency.samples, 100);
        assert_eq!(
            (
                dash.latency.p50_ms,
                dash.latency.p95_ms,
                dash.latency.p99_ms
            ),
            (50, 95, 99),
            "nearest-rank percentiles on the uniform fixture"
        );
        assert_eq!(dash.cache.hit_rate_permille, 500);
        assert_eq!(
            dash.cache.miss_causes,
            vec![
                ("WHY_KEY_COMPONENT_CHANGED", 2),
                ("CACHE_REFUSED_BENCHMARK_OBSERVATION", 1),
            ],
            "miss causes ranked by count with stable codes"
        );
        // Served-fraction telemetry from decision receipts (bd-cl8mf):
        // 4 rustc compile receipts (3 Hit, 1 Miss) = 750 permille;
        // ToolchainProbe is excluded from the rustc denominator but counted in total_receipts (3/5 = 600 permille).
        assert_eq!(dash.served_fraction.total_receipts, 5);
        assert_eq!(dash.served_fraction.total_served, 3);
        assert_eq!(dash.served_fraction.total_served_permille, 600);
        assert_eq!(dash.served_fraction.rustc_receipts, 4);
        assert_eq!(dash.served_fraction.rustc_served, 3);
        assert_eq!(dash.served_fraction.rustc_executed, 1);
        assert_eq!(dash.served_fraction.rustc_served_permille, 750);
        assert_eq!(
            dash.served_fraction.goal_permille,
            LONG_RUN_SERVED_GOAL_PERMILLE
        );
        assert!(!dash.served_fraction.meets_long_run_goal);
        assert_eq!(
            dash.served_fraction.standing,
            ServedFractionStanding::ReportedNotGated
        );
        // Top crates by total ms, not by compile count.
        assert_eq!(dash.top_crates[0].name, "tokio");
        assert_eq!(dash.top_crates[1].name, "serde");
        // Critical paths ranked.
        assert_eq!(dash.critical_paths[0], ("tests".into(), 5_100));
        // Transfer: 7.5MB of 10MB not moved = 750 permille.
        assert_eq!(dash.transfer.dedup_savings_permille, 750);
        assert_eq!(dash.storage.quarantined, 2);
        assert_eq!(dash.verification.divergences, 1);
    }

    #[test]
    fn empty_inputs_produce_honest_zeros() {
        let dash = build(&MetricInputs::default());
        assert_eq!(dash.fleet.counts, [0; 5]);
        assert_eq!(dash.latency.samples, 0);
        assert_eq!(dash.latency.p99_ms, 0);
        assert_eq!(dash.cache.hit_rate_permille, 0);
        assert!(dash.cache.miss_causes.is_empty());
        assert_eq!(dash.served_fraction.total_receipts, 0);
        assert_eq!(dash.served_fraction.rustc_receipts, 0);
        assert_eq!(dash.served_fraction.rustc_served_permille, 0);
        assert!(!dash.served_fraction.meets_long_run_goal);
        assert_eq!(
            dash.served_fraction.standing,
            ServedFractionStanding::ReportedNotGated
        );
        assert!(dash.served_fraction.by_class.is_empty());
        assert!(dash.top_crates.is_empty());
        assert_eq!(dash.transfer.dedup_savings_permille, 0);
    }

    #[test]
    fn served_fraction_from_receipt_store_enforces_strict_90_percent_goal() {
        let mut store = ReceiptStore::default();
        // 9 hits + 1 miss = 900 permille (exactly 90.0%, NOT "> 90%").
        for id in 1..=9 {
            store
                .append(receipt_with(
                    id,
                    ActionClass::RustcDependencyCompile,
                    CacheLookupDecision::Hit,
                ))
                .expect("valid v1 receipt");
        }
        store
            .append(receipt_with(
                10,
                ActionClass::RustcWorkspaceCompile,
                CacheLookupDecision::Miss,
            ))
            .expect("valid v1 receipt");

        let exact_90 = served_fraction_from_receipts(store.as_slice());
        assert_eq!(exact_90.rustc_served_permille, 900);
        assert!(
            !exact_90.meets_long_run_goal,
            "sec6 specifies '> 90%', so 900 permille does not yet cross the threshold"
        );

        // Add one more served rustc compile -> 10/11 = 909 permille (> 90%).
        store
            .append(receipt_with(
                11,
                ActionClass::ClippyCompile,
                CacheLookupDecision::Hit,
            ))
            .expect("valid v1 receipt");
        let above_90 = served_fraction_from_receipts(store.as_slice());
        assert_eq!(above_90.rustc_receipts, 11);
        assert_eq!(above_90.rustc_served, 10);
        assert_eq!(above_90.rustc_served_permille, 909);
        assert!(above_90.meets_long_run_goal);
        assert_eq!(above_90.standing, ServedFractionStanding::ReportedNotGated);
        assert_eq!(above_90.by_class.len(), 3);
    }

    #[test]
    fn gate_ledger_covers_every_section_6_target() {
        // bd-cl8mf rule: "benchmarks/GATE_LEDGER.md: one row per sec6 target
        // with status ENFORCING/PENDING(phase), owning gate bead, last result,
        // evidence link... a target absent from the ledger is a defect."
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let master_plan = std::fs::read_to_string(
            repo_root.join("COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md"),
        )
        .expect("read master plan");
        let ledger = std::fs::read_to_string(repo_root.join("benchmarks/GATE_LEDGER.md"))
            .expect("read benchmarks/GATE_LEDGER.md");

        // Extract every target metric from §6 of the master plan.
        let sec6 = master_plan
            .split("## 6. Quantitative product targets")
            .nth(1)
            .and_then(|rest| rest.split("\n## 7.").next())
            .expect("locate §6 in master plan");
        let sec6_metrics: Vec<&str> = sec6
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if !trimmed.starts_with('|') {
                    return None;
                }
                let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
                if cols.len() < 3 {
                    return None;
                }
                let metric = cols[1];
                if metric.is_empty() || metric == "Metric" || metric.starts_with("---") {
                    return None;
                }
                Some(metric)
            })
            .collect();
        assert_eq!(
            sec6_metrics.len(),
            11,
            "expected 11 §6 quantitative targets in master plan"
        );

        // Parse rows from benchmarks/GATE_LEDGER.md.
        let mut ledger_rows: Vec<(String, String, String, String, String)> = Vec::new();
        for line in ledger.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('|') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
            if cols.len() < 7 {
                continue;
            }
            let metric = cols[1];
            if metric.is_empty() || metric == "Metric" || metric.starts_with("---") {
                continue;
            }
            let status = cols[3].trim_matches('`');
            let owning_bead = cols[4];
            let last_result = cols[5];
            let evidence = cols[6];
            assert!(
                status == "ENFORCING"
                    || (status.starts_with("PENDING(Phase ") && status.ends_with(')')),
                "invalid status `{status}` for metric `{metric}` in GATE_LEDGER.md"
            );
            assert!(
                !owning_bead.is_empty(),
                "missing owning gate bead for `{metric}` in GATE_LEDGER.md"
            );
            assert!(
                !last_result.is_empty(),
                "missing last result for `{metric}` in GATE_LEDGER.md"
            );
            assert!(
                evidence.contains("]("),
                "missing markdown evidence link for `{metric}` in GATE_LEDGER.md"
            );
            for segment in evidence.split("](").skip(1) {
                let rel_link = segment.split(')').next().unwrap_or("");
                let resolved = repo_root.join("benchmarks").join(rel_link);
                assert!(
                    resolved.exists(),
                    "evidence link `{rel_link}` for `{metric}` does not exist at {}",
                    resolved.display()
                );
            }
            ledger_rows.push((
                metric.to_string(),
                status.to_string(),
                owning_bead.to_string(),
                last_result.to_string(),
                evidence.to_string(),
            ));
        }

        for expected in &sec6_metrics {
            assert!(
                ledger_rows.iter().any(|(m, _, _, _, _)| m == expected),
                "§6 target `{expected}` is absent from benchmarks/GATE_LEDGER.md (defect per bd-cl8mf)"
            );
        }
        assert_eq!(
            ledger_rows.len(),
            sec6_metrics.len(),
            "GATE_LEDGER.md must have exactly one row per §6 target"
        );
    }

    #[test]
    fn top_lists_are_bounded() {
        let mut inputs = MetricInputs::default();
        for i in 0..50_u64 {
            inputs.crates.push((format!("crate{i}"), i, 1));
            inputs.critical_paths.push((format!("path{i}"), i));
        }
        let dash = build(&inputs);
        assert_eq!(dash.top_crates.len(), 10);
        assert_eq!(dash.critical_paths.len(), 10);
        // And they kept the LARGEST, sorted descending.
        assert_eq!(dash.top_crates[0].total_ms, 49);
        assert!(
            dash.top_crates
                .windows(2)
                .all(|w| w[0].total_ms >= w[1].total_ms)
        );
    }

    #[test]
    fn percentiles_are_deterministic_nearest_rank() {
        assert_eq!(percentile(&[], 99), 0);
        assert_eq!(percentile(&[7], 50), 7);
        assert_eq!(percentile(&[1, 2, 3, 4], 50), 2);
        assert_eq!(percentile(&[1, 2, 3, 4], 99), 4);
    }

    #[test]
    fn q009_speculation_roi_dashboard_accounts_saved_promoted_cancelled_wasted() {
        let inputs = MetricInputs {
            speculation_runs: vec![
                SpeculationRunRecord {
                    outcome: SpeculationRunOutcome::SavedCompleted,
                    saved_foreground_latency_ms: 420,
                    execution_cost_ms: 420,
                    transfer_cost_bytes: 16_384,
                    storage_cost_bytes: 32_768,
                },
                SpeculationRunRecord {
                    outcome: SpeculationRunOutcome::PromotedToForeground,
                    saved_foreground_latency_ms: 280,
                    execution_cost_ms: 500,
                    transfer_cost_bytes: 8_192,
                    storage_cost_bytes: 16_384,
                },
                SpeculationRunRecord {
                    outcome: SpeculationRunOutcome::CancelledUnderPressure,
                    saved_foreground_latency_ms: 0,
                    execution_cost_ms: 90,
                    transfer_cost_bytes: 4_096,
                    storage_cost_bytes: 2_048,
                },
                SpeculationRunRecord {
                    outcome: SpeculationRunOutcome::WastedUnused,
                    saved_foreground_latency_ms: 0,
                    execution_cost_ms: 60,
                    transfer_cost_bytes: 1_024,
                    storage_cost_bytes: 1_024,
                },
                SpeculationRunRecord {
                    outcome: SpeculationRunOutcome::AdmissionRefusedBrownout,
                    saved_foreground_latency_ms: 0,
                    execution_cost_ms: 0,
                    transfer_cost_bytes: 0,
                    storage_cost_bytes: 0,
                },
            ],
            ..MetricInputs::default()
        };
        let dash = build(&inputs);
        let roi = &dash.speculation_roi;
        assert_eq!(roi.promoted, 1);
        assert_eq!(roi.cancelled, 1);
        assert_eq!(roi.wasted, 2);
        assert_eq!(roi.saved, 2);
        assert_eq!(roi.admissions_refused, 1);
        assert_eq!(roi.saved_foreground_latency_ms, 700);
        assert_eq!(roi.total_execution_cost_ms, 1070);
        assert_eq!(roi.wasted_execution_cost_ms, 150);
        assert_eq!(roi.wasted_transfer_cost_bytes, 5_120);
        assert_eq!(roi.wasted_storage_cost_bytes, 3_072);
        assert_eq!(roi.net_saved_minus_wasted_exec_ms, 550);
        assert_eq!(roi.useful_work_permille, 500);
        assert_eq!(roi.saved_p95_ms, 420);
        assert!(roi.positive_p95_value);
    }

    #[test]
    fn q010_default_on_speculation_gated_on_positive_p95_and_no_pressure_regressions() {
        assert_eq!(
            SpeculationDefaultOnPosture::default(),
            SpeculationDefaultOnPosture::DefaultOff
        );

        let empty_decision =
            evaluate_speculation_default_on_gate(&SpeculationDefaultOnGateInput::default());
        assert_eq!(
            empty_decision.posture,
            SpeculationDefaultOnPosture::DefaultOff
        );
        assert!(!empty_decision.permits_default_on());
        assert_eq!(empty_decision.decision_token(), "default-off-gated");
        assert!(
            empty_decision
                .block_reasons
                .contains(&SpeculationGateBlockReason::NoExecutedSpeculationRuns)
        );

        let positive_roi = build_speculation_roi(&[
            SpeculationRunRecord {
                outcome: SpeculationRunOutcome::SavedCompleted,
                saved_foreground_latency_ms: 450,
                execution_cost_ms: 450,
                transfer_cost_bytes: 8_192,
                storage_cost_bytes: 16_384,
            },
            SpeculationRunRecord {
                outcome: SpeculationRunOutcome::PromotedToForeground,
                saved_foreground_latency_ms: 300,
                execution_cost_ms: 400,
                transfer_cost_bytes: 8_192,
                storage_cost_bytes: 16_384,
            },
            SpeculationRunRecord {
                outcome: SpeculationRunOutcome::WastedUnused,
                saved_foreground_latency_ms: 0,
                execution_cost_ms: 100,
                transfer_cost_bytes: 2_048,
                storage_cost_bytes: 2_048,
            },
        ]);
        assert!(positive_roi.positive_p95_value);

        // Authorized when ROI is positive, foreground p95 strictly improves, and pressure_regressions == 0.
        let authorized = evaluate_speculation_default_on_gate(&SpeculationDefaultOnGateInput {
            roi: positive_roi.clone(),
            baseline_foreground_latencies_ms: vec![600, 720, 880, 950],
            with_speculation_foreground_latencies_ms: vec![210, 290, 410, 500],
            pressure_regressions: 0,
        });
        assert_eq!(authorized.posture, SpeculationDefaultOnPosture::DefaultOn);
        assert!(authorized.permits_default_on());
        assert_eq!(authorized.decision_token(), "default-on-authorized");
        assert_eq!(authorized.baseline_foreground_p95_ms, 950);
        assert_eq!(authorized.with_speculation_foreground_p95_ms, 500);
        assert_eq!(authorized.foreground_p95_improvement_ms, 450);
        assert!(authorized.block_reasons.is_empty());
        assert!(
            authorized
                .reason_summary()
                .starts_with("authorized:net_saved_ms=650")
        );
        assert!(
            authorized
                .to_ndjson_line()
                .contains("\"default_on_permitted\":true")
        );

        // Blocked when foreground p95 does not improve.
        let unimproved_fg = evaluate_speculation_default_on_gate(&SpeculationDefaultOnGateInput {
            roi: positive_roi.clone(),
            baseline_foreground_latencies_ms: vec![400, 480, 500],
            with_speculation_foreground_latencies_ms: vec![410, 490, 500],
            pressure_regressions: 0,
        });
        assert_eq!(
            unimproved_fg.posture,
            SpeculationDefaultOnPosture::DefaultOff
        );
        assert!(!unimproved_fg.permits_default_on());
        assert_eq!(
            unimproved_fg.block_reasons,
            vec![SpeculationGateBlockReason::ForegroundP95NotImproved {
                baseline_p95_ms: 500,
                with_speculation_p95_ms: 500,
            }]
        );

        // Blocked when pressure regressions > 0 even if ROI and foreground p95 are positive.
        let pressure_regressed =
            evaluate_speculation_default_on_gate(&SpeculationDefaultOnGateInput {
                roi: positive_roi,
                baseline_foreground_latencies_ms: vec![600, 900],
                with_speculation_foreground_latencies_ms: vec![250, 450],
                pressure_regressions: 1,
            });
        assert_eq!(
            pressure_regressed.posture,
            SpeculationDefaultOnPosture::DefaultOff
        );
        assert!(!pressure_regressed.permits_default_on());
        assert_eq!(
            pressure_regressed.block_reasons,
            vec![SpeculationGateBlockReason::PressureRegressionDetected {
                pressure_regressions: 1,
            }]
        );
        assert!(
            pressure_regressed
                .reason_summary()
                .contains("pressure_regression_detected")
        );
    }

    #[test]
    fn bd_qyobv_terminal_disposition_bounds_and_materialization_failure_honesty() {
        // N = 0 is undefined.
        let empty = terminal_served_telemetry_from_outcomes(&[]);
        assert_eq!(empty.eligible_total, 0);
        assert!(empty.bounds.is_none());
        assert!(empty.rustc_bounds.is_none());
        assert!(!empty.certainly_meets_long_run_goal);
        assert!(!empty.uncertainty_crosses_goal);
        assert_eq!(empty.standing, ServedFractionStanding::ReportedNotGated);

        // Preliminary hit that failed materialization MUST NOT count as served!
        let failed_mat = TerminalActionOutcome::from_delivery(
            ActionClass::RustcDependencyCompile,
            true,
            true,
            false,
            true,
            false,
            true,
            Some(120),
        );
        assert_eq!(failed_mat.disposition, TerminalActionDisposition::Executed);
        assert!(!failed_mat.compiler_skip_authorized);

        // Even a caller directly constructing Served without compiler_skip_authorized is downgraded.
        let forged_served = TerminalActionOutcome {
            action_class: ActionClass::RustcDependencyCompile,
            disposition: TerminalActionDisposition::Served,
            preliminary_hit: true,
            materialization_failed: true,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us: Some(50),
        };

        let mut mixed = vec![failed_mat, forged_served];
        // Add 8 proven served, 1 refused, 1 unknown => total N=12 (H=8, E=1, R=2, U=1).
        for _ in 0..8 {
            mixed.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                true,
                false,
                true,
                false,
                false,
                false,
                Some(25),
            ));
        }
        mixed.push(TerminalActionOutcome::from_delivery(
            ActionClass::RustcWorkspaceCompile,
            false,
            false,
            false,
            false,
            true,
            false,
            Some(40),
        ));
        mixed.push(TerminalActionOutcome::from_delivery(
            ActionClass::RustcDependencyCompile,
            false,
            false,
            false,
            false,
            false,
            false,
            None,
        ));

        let report = terminal_served_telemetry_from_outcomes(&mixed);
        assert_eq!(report.eligible_total, 12);
        assert_eq!(report.served, 8);
        assert_eq!(report.executed, 1);
        assert_eq!(report.refused, 2);
        assert_eq!(report.unknown, 1);
        assert_eq!(report.preliminary_hits_offered, 10);
        assert_eq!(report.preliminary_hits_failed_materialization, 2);
        assert_eq!(report.compiler_skips_proven, 8);
        assert_eq!(report.publications_committed, 1);
        let bounds = report.bounds.expect("non-empty bounds");
        assert_eq!(bounds.lower_permille, 666); // 8 * 1000 / 12
        assert_eq!(bounds.upper_permille, 750); // 9 * 1000 / 12
        assert!(!report.certainly_meets_long_run_goal);
        assert!(!report.uncertainty_crosses_goal);

        // Uncertainty crossing 90%: H=85, E=5, R=0, U=10 (N=100) => [850, 950] CANNOT establish goal!
        let mut crossing = Vec::new();
        for _ in 0..85 {
            crossing.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                true,
                false,
                true,
                false,
                false,
                false,
                Some(10),
            ));
        }
        for _ in 0..5 {
            crossing.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                false,
                false,
                false,
                true,
                false,
                true,
                Some(10),
            ));
        }
        for _ in 0..10 {
            crossing.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                false,
                false,
                false,
                false,
                false,
                false,
                None,
            ));
        }
        let cross_report = terminal_served_telemetry_from_outcomes(&crossing);
        let cb = cross_report.rustc_bounds.expect("bounds");
        assert_eq!(cb.lower_permille, 850);
        assert_eq!(cb.upper_permille, 950);
        assert!(!cross_report.certainly_meets_long_run_goal);
        assert!(cross_report.uncertainty_crosses_goal);
        assert_eq!(
            cross_report.standing,
            ServedFractionStanding::ReportedNotGated
        );

        // Certain > 90%: H=91, E=9, U=0 => [910, 910], descriptive ReportedNotGated.
        let mut certain = Vec::new();
        for _ in 0..91 {
            certain.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                true,
                false,
                true,
                false,
                false,
                false,
                Some(5),
            ));
        }
        for _ in 0..9 {
            certain.push(TerminalActionOutcome::from_delivery(
                ActionClass::RustcDependencyCompile,
                false,
                false,
                false,
                true,
                false,
                true,
                Some(5),
            ));
        }
        let cert_report = terminal_served_telemetry_from_outcomes(&certain);
        let cert_b = cert_report.rustc_bounds.expect("bounds");
        assert_eq!(cert_b.lower_permille, 910);
        assert_eq!(cert_b.upper_permille, 910);
        assert!(cert_report.certainly_meets_long_run_goal);
        assert!(!cert_report.uncertainty_crosses_goal);
        assert_eq!(
            cert_report.standing,
            ServedFractionStanding::ReportedNotGated
        );
    }

    #[test]
    fn bd_4pidu_43_wal_lookup_qualification_enforces_real_wal_bounds_and_rejects_cheating() {
        let make_case = |case: MetadataLookupCase, samples: &[u64]| {
            MetadataLookupCaseMeasurement::from_samples_us(
                case,
                samples,
                10,
                samples.len() as u64,
                0,
                MetadataBackendRuntimeKind::RusqliteOnDiskWal,
                "wal",
                "/tmp/cas/meta.sqlite",
                true,
                256,
            )
        };
        let valid_report = WalLookupQualificationReport {
            predeclared_statistic: "per-case p95_us < 2000us on verified on-disk SQLite WAL"
                .to_owned(),
            target_p95_us: LOCAL_METADATA_LOOKUP_TARGET_US,
            host: "test-host".to_owned(),
            clock_source: "std::time::Instant::monotonic".to_owned(),
            binary_identity: "rabsd-test-v1".to_owned(),
            cases: ALL_METADATA_LOOKUP_CASES
                .iter()
                .map(|&c| {
                    if c == MetadataLookupCase::ColdOpenWal {
                        make_case(c, &[2_500, 3_000, 3_500])
                    } else {
                        make_case(c, &[50, 80, 120, 180, 250])
                    }
                })
                .collect(),
        };
        assert_eq!(evaluate_wal_lookup_qualification(&valid_report), Ok(()));

        // 1. Injected >2ms delay on one steady WAL case MUST refuse even if all other cases are fast!
        let mut delayed = valid_report.clone();
        delayed.cases[2] = make_case(MetadataLookupCase::SteadyWalHit, &[2_400, 2_500, 2_600]);
        let delay_err = evaluate_wal_lookup_qualification(&delayed).unwrap_err();
        assert!(delay_err.iter().any(|e| matches!(
            e,
            WalLookupQualificationFailure::LatencyBoundExceeded {
                case: MetadataLookupCase::SteadyWalHit,
                ..
            }
        )));

        // 2. In-memory substitution MUST refuse qualification!
        let mut in_mem = valid_report.clone();
        in_mem.cases[2].backend_kind = MetadataBackendRuntimeKind::InMemoryFallback;
        in_mem.cases[2].observed_journal_mode = "memory".to_owned();
        in_mem.cases[2].storage_path = ":memory:".to_owned();
        let mem_err = evaluate_wal_lookup_qualification(&in_mem).unwrap_err();
        assert!(mem_err.iter().any(|e| matches!(
            e,
            WalLookupQualificationFailure::InMemoryOrNonWalBackend {
                case: MetadataLookupCase::SteadyWalHit,
                ..
            }
        )));

        // 3. Target self-weakening (> 2000us) MUST refuse qualification!
        let mut weakened = valid_report.clone();
        weakened.target_p95_us = 5_000;
        let weak_err = evaluate_wal_lookup_qualification(&weakened).unwrap_err();
        assert!(
            weak_err
                .iter()
                .any(|e| matches!(e, WalLookupQualificationFailure::TargetWeakened { .. }))
        );

        // 4. Raw decision mismatch MUST refuse qualification!
        let mut mismatch = valid_report;
        mismatch.cases[4].raw_decision_mismatches = 1;
        let mis_err = evaluate_wal_lookup_qualification(&mismatch).unwrap_err();
        assert!(mis_err.iter().any(|e| matches!(
            e,
            WalLookupQualificationFailure::DecisionVerificationMismatch {
                case: MetadataLookupCase::SteadyWalQuarantined,
                ..
            }
        )));
    }
}
