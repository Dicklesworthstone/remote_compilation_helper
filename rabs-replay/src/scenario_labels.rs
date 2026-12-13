//! Scenario labels + validated replay selection (bead B006).
//!
//! The quantitative RABS targets are STRATIFIED — "15-agent storm
//! ≥3×", "branch ping-pong ≥3×" — and an unlabeled corpus cannot
//! prove them. Labels here follow a declare-then-validate discipline:
//!
//! - the benchmark orchestrator DECLARES the scenario it constructed
//!   (it knows — it built the storm);
//! - the validator CHECKS the declaration against observable session
//!   signatures where a signature exists: a storm must actually show
//!   the declared interval overlap, a no-op session must actually be
//!   repeated identical successful invocations, a ping-pong must
//!   actually alternate between exactly two invocation identities, a
//!   CI session must actually carry the CI marker on every record;
//! - labels whose defining evidence is NOT in the corpus (clean
//!   checkout state, leaf-vs-root edit shape, IDE origin) validate as
//!   typed [`LabelCheck::Unverifiable`] naming what is missing —
//!   never silently "confirmed";
//! - a declaration the evidence CONTRADICTS is typed
//!   [`LabelCheck::Contradicted`] with the observed figure, so a
//!   mislabeled corpus cannot feed a stratified gate.
//!
//! Replay selection filters by label, and the gates that prove
//! quantitative targets select `Confirmed` sessions only.

use std::collections::{BTreeMap, BTreeSet};

use crate::ReplaySkip;

/// The benchmark scenario vocabulary (plan §141's stratification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioLabel {
    /// Full build from a clean state.
    Clean,
    /// Rebuild with nothing changed.
    NoOp,
    /// Edit in a leaf crate.
    LeafEdit,
    /// Edit in a root/widely-depended crate.
    RootEdit,
    /// Alternating checkouts (branch ping-pong).
    BranchSwitch {
        /// Minimum alternations the declaration claims.
        min_alternations: u32,
    },
    /// Many concurrent agents building (the storm scenario).
    AgentStorm {
        /// Peak concurrency the declaration claims.
        min_overlap: u32,
    },
    /// CI-environment session.
    Ci,
    /// IDE-integration session.
    Ide,
}

/// One session record's stratification evidence, parsed from the B002
/// spool line (the spool-level fields the recorder writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRecord {
    /// Correlation digest of the invocation (identity for
    /// repeat/alternation signatures).
    pub argv_correlation: u64,
    /// Spool writer wall-clock, Unix milliseconds. Never a start time.
    pub recorded_at_unix_ms: u64,
    /// Validated wrapper boundaries, absent for legacy or invalid timing.
    pub timing: Option<InvocationTiming>,
    /// Duration in milliseconds.
    pub duration_ms: u64,
    /// Whether the invocation exited 0.
    pub exited_zero: bool,
    /// Whether the CI environment marker was set at record time.
    pub ci_env: bool,
}

/// One positive half-open interval within a single monotonic clock domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvocationTiming {
    pub(crate) ingress_ms: u64,
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
    pub(crate) domain: u64,
    pub(crate) session: Option<u64>,
    pub(crate) agent: Option<u64>,
}

impl InvocationTiming {
    pub(crate) fn parse(record: &serde_json::Value) -> Option<Self> {
        use rabs_protocol::invocation_record::{INVOCATION_RECORD_VERSION, ToolKind};

        let t = &record["timing"];
        if record["schema"] != "rabs.invocation-record"
            || record["schema_version"] != INVOCATION_RECORD_VERSION
            || t["version"] != 2
            || !matches!(record["outcome_kind"].as_str()?, "exited" | "signaled")
            || !record["argv_redacted"]
                .as_array()?
                .iter()
                .all(serde_json::Value::is_string)
        {
            return None;
        }
        ToolKind::from_str_name(record["tool"].as_str()?)?;
        record["cwd_redacted"].as_str()?;
        i32::try_from(record["outcome_value"].as_i64()?).ok()?;
        let start_ns = t["start_ns"].as_u64()?;
        let end_ns = t["end_ns"].as_u64()?;
        let ingress = t["ingress_unix_ms"].as_u64()?;
        if ingress == 0
            || t["completion_unix_ms"].as_u64()? < ingress
            || end_ns <= start_ns
            || end_ns - start_ns != t["elapsed_ns"].as_u64()?
        {
            return None;
        }
        Some(Self {
            ingress_ms: ingress,
            start_ns,
            end_ns,
            domain: t["clock_domain"].as_u64()?,
            session: t["session"].as_u64(),
            agent: t["agent"].as_u64(),
        })
    }
}

/// Parse the stratification fields from one spool line.
///
/// # Errors
/// [`ReplaySkip::MalformedRecord`] naming the missing field.
pub fn parse_session_record(line: &str) -> Result<SessionRecord, ReplaySkip> {
    let value: serde_json::Value =
        serde_json::from_str(line).map_err(|e| ReplaySkip::MalformedRecord {
            detail: e.to_string(),
        })?;
    let field_u64 = |name: &str| {
        value[name]
            .as_u64()
            .ok_or_else(|| ReplaySkip::MalformedRecord {
                detail: format!("{name} missing"),
            })
    };
    Ok(SessionRecord {
        timing: InvocationTiming::parse(&value),
        argv_correlation: field_u64("argv_correlation")?,
        recorded_at_unix_ms: field_u64("recorded_at_unix_ms")?,
        duration_ms: field_u64("duration_ms")?,
        exited_zero: value["outcome_kind"] == "exited" && value["outcome_value"] == 0,
        ci_env: value["ci_env"].as_bool().unwrap_or(false),
    })
}

/// The validation verdict for one declared label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelCheck {
    /// The observable signature CONFIRMS the declaration.
    Confirmed,
    /// The evidence contradicts the declaration (the figure observed
    /// is named — a mislabeled corpus cannot feed a stratified gate).
    Contradicted {
        /// What the evidence actually showed.
        why: String,
    },
    /// This label's defining evidence is not in the corpus; the
    /// declaration stands on the orchestrator's authority alone.
    Unverifiable {
        /// What evidence would be needed.
        missing: &'static str,
    },
}

/// An external measurement maps a domain's monotonic ticks into one
/// reference clock for the specified session and validity window.
#[derive(Debug, Clone, Copy)]
struct Offset {
    from: u64,
    through: u64,
    min: i64,
    max: i64,
}

/// Never derive offsets from spool timestamps or self-reported wall time.
#[derive(Debug, Default)]
pub struct ClockBounds(BTreeMap<(u64, u64), Offset>);

impl ClockBounds {
    /// Load independently measured offset intervals, one per run and domain.
    ///
    /// # Errors
    /// Reject ambiguous, duplicate, malformed or inverted measurements.
    pub fn parse(json: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if value["schema"] != "rabs.clock-bounds.v1" {
            return Err("unsupported clock bounds schema".into());
        }
        let mut bounds = Self::default();
        for row in value["bounds"].as_array().ok_or("missing bounds array")? {
            let unsigned = |k: &str| row[k].as_u64().ok_or_else(|| format!("invalid {k}"));
            let signed = |k: &str| row[k].as_i64().ok_or_else(|| format!("invalid {k}"));
            let key = (unsigned("session")?, unsigned("clock_domain")?);
            let offset = Offset {
                from: unsigned("valid_from_ns")?,
                through: unsigned("valid_through_ns")?,
                min: signed("min_offset_ns")?,
                max: signed("max_offset_ns")?,
            };
            if offset.from >= offset.through || offset.min > offset.max {
                return Err("inverted clock offset or empty validity window".into());
            }
            if bounds.0.insert(key, offset).is_some() {
                return Err("duplicate session and clock domain".into());
            }
        }
        Ok(bounds)
    }
}

/// Bounds apply only to the eligible, identified agents. Missing records
/// cannot prove concurrency or disprove a declaration about the whole trace.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StormEvidence {
    /// Maximum proven simultaneous agent count in any one run.
    pub peak_overlap: u32,
    /// Conservative upper bound, including uncalibrated domains.
    pub possible_peak_overlap: u32,
    /// Valid intervals with session and agent identity.
    pub eligible_records: usize,
    /// Legacy, malformed or absent interval evidence.
    pub unknown_timing: usize,
    /// Valid intervals without both identity tags.
    pub missing_identity: usize,
    /// Records proven concurrent with a different agent.
    pub overlapping_records: usize,
    /// Input indexes participating in the requested guaranteed overlap.
    pub members: BTreeSet<usize>,
}

#[derive(Clone, Copy)]
struct Interval {
    index: usize,
    agent: u64,
    start: i128,
    end: i128,
}

// Sorting ends before starts makes adjacent intervals disjoint. At each end
// the most recent qualifying start tells us whether this interval witnessed
// the threshold, without scanning the active set on every event.
fn sweep(intervals: &[Interval], threshold: u32, members: &mut BTreeSet<usize>) -> u32 {
    let mut events = Vec::with_capacity(intervals.len() * 2);
    for (i, interval) in intervals.iter().enumerate() {
        if interval.start < interval.end {
            events.push((interval.start, true, i));
            events.push((interval.end, false, i));
        }
    }
    events.sort_unstable();
    let mut active = BTreeMap::<u64, usize>::new();
    let mut peak = 0;
    let mut last = None;
    for (time, start, i) in events {
        let interval = intervals[i];
        if start {
            *active.entry(interval.agent).or_default() += 1;
            let count = u32::try_from(active.len()).unwrap_or(u32::MAX);
            peak = peak.max(count);
            if count >= threshold {
                last = Some(time);
            }
        } else {
            if last.is_some_and(|t| t >= interval.start) {
                members.insert(interval.index);
            }
            if let Some(n) = active.get_mut(&interval.agent) {
                *n -= 1;
                if *n == 0 {
                    active.remove(&interval.agent);
                }
            }
        }
    }
    peak
}

/// Compute storm membership before any sampling. Exact local overlap survives
/// uncertainty in a domain's offset. Cross-domain lower bounds use latest
/// starts and earliest ends, upper bounds use the reverse. Without calibration
/// we may only sum local peaks for an upper bound, never for confirmation.
#[must_use]
pub fn storm_evidence(
    records: &[SessionRecord],
    bounds: &ClockBounds,
    threshold: u32,
) -> StormEvidence {
    let mut result = StormEvidence::default();
    let mut runs = BTreeMap::<u64, BTreeMap<u64, Vec<Interval>>>::new();
    for (index, record) in records.iter().enumerate() {
        let Some(t) = record.timing else {
            result.unknown_timing += 1;
            continue;
        };
        let (Some(session), Some(agent)) = (t.session, t.agent) else {
            result.missing_identity += 1;
            continue;
        };
        result.eligible_records += 1;
        let domains = runs.entry(session).or_default();
        domains.entry(t.domain).or_default().push(Interval {
            index,
            agent,
            start: t.start_ns.into(),
            end: t.end_ns.into(),
        });
    }
    let mut overlapping = BTreeSet::new();
    for (session, domains) in runs {
        let mut agents = BTreeSet::new();
        let mut inner = Vec::new();
        let mut outer = Vec::new();
        let mut unbounded = 0_u32;
        let mut calibrated = 0_u32;
        let mut guaranteed = |rows: &[Interval]| {
            let peak = sweep(rows, 2, &mut overlapping);
            result.peak_overlap = result.peak_overlap.max(peak);
            if threshold != 2 && peak >= threshold {
                sweep(rows, threshold, &mut result.members);
            }
            peak
        };
        for (domain, rows) in domains {
            agents.extend(rows.iter().map(|r| r.agent));
            let peak = guaranteed(&rows);
            let Some(offset) = bounds.0.get(&(session, domain)).filter(|offset| {
                rows.iter().all(|r| {
                    i128::from(offset.from) <= r.start && r.end <= i128::from(offset.through)
                })
            }) else {
                unbounded = unbounded.saturating_add(peak);
                continue;
            };
            calibrated = calibrated.saturating_add(peak);
            for r in rows {
                inner.push(Interval {
                    start: r.start + i128::from(offset.max),
                    end: r.end + i128::from(offset.min),
                    ..r
                });
                outer.push(Interval {
                    start: r.start + i128::from(offset.min),
                    end: r.end + i128::from(offset.max),
                    ..r
                });
            }
        }
        guaranteed(&inner);
        let upper = sweep(&outer, u32::MAX, &mut BTreeSet::new()).min(calibrated);
        let distinct = u32::try_from(agents.len()).unwrap_or(u32::MAX);
        result.possible_peak_overlap = result
            .possible_peak_overlap
            .max(upper.saturating_add(unbounded).min(distinct));
    }
    result.overlapping_records = overlapping.len();
    if threshold == 2 {
        result.members = overlapping;
    }
    result
}

/// Peak guaranteed overlap without external clock measurements.
#[must_use]
pub fn peak_overlap(records: &[SessionRecord]) -> u32 {
    storm_evidence(records, &ClockBounds::default(), 2).peak_overlap
}

/// Count alternations in a period-2 ping-pong (A B A B …): transitions
/// between exactly two identities. Any third identity breaks the
/// signature entirely.
fn ping_pong_alternations(records: &[SessionRecord]) -> Option<u32> {
    let mut identities: Vec<u64> = Vec::new();
    for r in records {
        if !identities.contains(&r.argv_correlation) {
            identities.push(r.argv_correlation);
        }
    }
    if identities.len() != 2 {
        return None;
    }
    let mut alternations = 0;
    for pair in records.windows(2) {
        if pair[0].argv_correlation == pair[1].argv_correlation {
            return None; // A A breaks strict ping-pong.
        }
        alternations += 1;
    }
    Some(alternations)
}

/// Validate one declared label against the session's records.
#[must_use]
pub fn validate_label(label: ScenarioLabel, records: &[SessionRecord]) -> LabelCheck {
    match label {
        ScenarioLabel::AgentStorm { min_overlap } => {
            let evidence = storm_evidence(records, &ClockBounds::default(), min_overlap);
            let observed = evidence.peak_overlap;
            let sessions: BTreeSet<_> = records.iter().filter_map(|r| r.timing?.session).collect();
            if min_overlap < 2 {
                LabelCheck::Contradicted {
                    why: "a storm requires at least two agents".into(),
                }
            } else if evidence.eligible_records != records.len() || sessions.len() != 1 {
                LabelCheck::Unverifiable {
                    missing: "one identified run with valid, tagged invocation intervals",
                }
            } else if observed >= min_overlap {
                LabelCheck::Confirmed
            } else if evidence.possible_peak_overlap >= min_overlap {
                LabelCheck::Unverifiable {
                    missing: "independent clock bounds to prove cross-domain overlap",
                }
            } else {
                LabelCheck::Contradicted {
                    why: format!("declared overlap >= {min_overlap}, observed {observed}"),
                }
            }
        }
        ScenarioLabel::NoOp => {
            if records.len() < 2 {
                return LabelCheck::Contradicted {
                    why: format!("no-op needs >= 2 records, got {}", records.len()),
                };
            }
            let first = records[0].argv_correlation;
            if let Some(odd) = records.iter().find(|r| r.argv_correlation != first) {
                return LabelCheck::Contradicted {
                    why: format!(
                        "no-op requires identical invocations; {:x} differs from {:x}",
                        odd.argv_correlation, first
                    ),
                };
            }
            if records.iter().any(|r| !r.exited_zero) {
                return LabelCheck::Contradicted {
                    why: "no-op requires every rebuild to succeed".to_owned(),
                };
            }
            LabelCheck::Confirmed
        }
        ScenarioLabel::BranchSwitch { min_alternations } => match ping_pong_alternations(records) {
            Some(observed) if observed >= min_alternations => LabelCheck::Confirmed,
            Some(observed) => LabelCheck::Contradicted {
                why: format!("declared >= {min_alternations} alternations, observed {observed}"),
            },
            None => LabelCheck::Contradicted {
                why: "records do not alternate between exactly two identities".to_owned(),
            },
        },
        ScenarioLabel::Ci => {
            if !records.is_empty() && records.iter().all(|r| r.ci_env) {
                LabelCheck::Confirmed
            } else {
                let missing = records.iter().filter(|r| !r.ci_env).count();
                LabelCheck::Contradicted {
                    why: format!("{missing} record(s) lack the CI environment marker"),
                }
            }
        }
        // The corpus records neither checkout cleanliness nor edit
        // shape nor IDE origin — these declarations stand on the
        // orchestrator's authority, and the verdict SAYS so.
        ScenarioLabel::Clean => LabelCheck::Unverifiable {
            missing: "checkout/target cleanliness is not recorded in the corpus",
        },
        ScenarioLabel::LeafEdit | ScenarioLabel::RootEdit => LabelCheck::Unverifiable {
            missing: "edit shape (leaf vs root) is not recorded in the corpus",
        },
        ScenarioLabel::Ide => LabelCheck::Unverifiable {
            missing: "IDE origin is not recorded in the corpus",
        },
    }
}

/// A labeled session: the declaration, its validation verdict, and the
/// raw corpus lines for replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabeledSession {
    /// The declared scenario.
    pub label: ScenarioLabel,
    /// The validation verdict (computed at construction).
    pub check: LabelCheck,
    /// The session's spool lines, replay-ready.
    pub lines: Vec<String>,
}

impl LabeledSession {
    /// Build from a declaration + spool lines; the verdict is computed
    /// HERE so a session cannot carry a stale or hand-written one.
    ///
    /// # Errors
    /// The first malformed line's [`ReplaySkip`].
    pub fn new(label: ScenarioLabel, lines: Vec<String>) -> Result<Self, ReplaySkip> {
        let records: Vec<SessionRecord> = lines
            .iter()
            .map(|l| parse_session_record(l))
            .collect::<Result<_, _>>()?;
        let check = validate_label(label, &records);
        Ok(Self {
            label,
            check,
            lines,
        })
    }
}

/// Replay selection: sessions matching the wanted label kind. Gates
/// proving quantitative targets pass `confirmed_only = true` — an
/// Unverifiable or Contradicted storm never enters a ≥3× proof.
#[must_use]
pub fn select_sessions<'a>(
    sessions: &'a [LabeledSession],
    wanted: &ScenarioLabel,
    confirmed_only: bool,
) -> Vec<&'a LabeledSession> {
    sessions
        .iter()
        .filter(|s| {
            if std::mem::discriminant(&s.label) != std::mem::discriminant(wanted) {
                return false;
            }
            if !confirmed_only {
                return true;
            }
            // A session confirmed at three agents need not meet a request
            // for fifteen. Recheck the lines too: callers can mutate them.
            s.check == LabelCheck::Confirmed
                && s.lines
                    .iter()
                    .map(|l| parse_session_record(l))
                    .collect::<Result<Vec<_>, _>>()
                    .is_ok_and(|records| {
                        validate_label(*wanted, &records) == LabelCheck::Confirmed
                            && (s.label == *wanted
                                || validate_label(s.label, &records) == LabelCheck::Confirmed)
                    })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// C018 (R87): Degraded compile-storm benchmark under UncoordinatedLocalFallback
// ---------------------------------------------------------------------------

use rabs_protocol::local_protocol::{
    EmergencyLimiterDecision, FallbackAction, HostLocalEmergencyLimiter,
    UNCOORDINATED_LOCAL_FALLBACK_LABEL, UncoordinatedFallbackTelemetry,
};

/// Degraded compile-storm benchmark report when edge/coordinator are unavailable
/// and wrappers fail open en masse (bead C018; risk R87).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradedStormBenchmark {
    /// Explicit fallback mode telemetry label (`"UncoordinatedLocalFallback"`).
    pub mode_label: &'static str,
    /// Number of fallback Cargo roots in the storm session.
    pub fallback_roots: usize,
    /// Roots excluded because no reliable interval was recorded.
    pub unknown_timing: usize,
    /// Host CPU core count used to compute workstation saturation.
    pub host_cpu_cores: u32,
    /// Peak concurrent local Cargo roots without a host-local limiter.
    pub unthrottled_peak_overlap: u32,
    /// Unthrottled workstation saturation in permille (`peak_overlap * 1000 / host_cpu_cores`).
    pub unthrottled_saturation_permille: u32,
    /// Effective peak concurrent local Cargo roots when the optional limiter is engaged.
    pub effective_peak_local_roots: u32,
    /// Effective workstation saturation in permille with the optional limiter engaged.
    pub effective_saturation_permille: u32,
    /// Maximum safety-path delay (microseconds) introduced across all fallback roots.
    pub max_safety_path_delay_us: u64,
    /// Per-root `UncoordinatedLocalFallback` telemetry records emitted during the storm.
    pub telemetry: Vec<UncoordinatedFallbackTelemetry>,
}

/// Run the degraded compile-storm benchmark (`R87`) over a storm session's records (bead C018).
///
/// Measures unthrottled workstation saturation when wrappers fail open en masse,
/// optionally engages a pre-existing [`HostLocalEmergencyLimiter`] without ever
/// exceeding `safety_latency_budget_us`, and labels every fallback invocation
/// `UncoordinatedLocalFallback`.
#[must_use]
pub fn run_degraded_storm_benchmark(
    records: &[SessionRecord],
    host_cpu_cores: u32,
    optional_limiter: Option<HostLocalEmergencyLimiter>,
) -> DegradedStormBenchmark {
    let cores = host_cpu_cores.max(1);
    // Local saturation counts roots, even if a single agent launched several.
    let mut sorted: Vec<_> = records
        .iter()
        .enumerate()
        .filter_map(|(i, r)| Some((i, r.timing?)))
        .collect();
    sorted.sort_by_key(|(_, r)| (r.session, r.domain, r.start_ns));
    let mut previous = None;
    let mut unthrottled_peak_overlap = 0;
    let mut all_ends = Vec::new();
    let mut active_ends: Vec<u64> = Vec::new();
    let mut effective_peak_local_roots: u32 = 0;
    let mut max_safety_path_delay_us: u64 = 0;
    let mut telemetry = Vec::with_capacity(records.len());

    for (idx, rec) in sorted {
        if previous.replace((rec.session, rec.domain)) != Some((rec.session, rec.domain)) {
            all_ends.clear();
            active_ends.clear();
        }
        all_ends.retain(|&end| end > rec.start_ns);
        all_ends.push(rec.end_ns);
        unthrottled_peak_overlap =
            unthrottled_peak_overlap.max(u32::try_from(all_ends.len()).unwrap_or(u32::MAX));
        active_ends.retain(|&end| end > rec.start_ns);
        let current_active = u32::try_from(active_ends.len()).unwrap_or(u32::MAX);

        let decision = match optional_limiter {
            None => EmergencyLimiterDecision::NotConfigured,
            Some(limiter) => {
                // Estimate wait in microseconds until the earliest active root finishes,
                // capped by a fast local slot check when within budget.
                let earliest_free_wait_us = active_ends
                    .iter()
                    .copied()
                    .min()
                    .map_or(0, |end| (end - rec.start_ns).div_ceil(1_000));
                limiter.evaluate(current_active, earliest_free_wait_us)
            }
        };

        let delay_us = decision.safety_path_delay_us();
        max_safety_path_delay_us = max_safety_path_delay_us.max(delay_us);

        let running_after = match decision {
            EmergencyLimiterDecision::QueuedWithinSafetyBudget {
                max_concurrent_local_roots,
                ..
            } => max_concurrent_local_roots,
            EmergencyLimiterDecision::NotConfigured
            | EmergencyLimiterDecision::PermitGranted { .. }
            | EmergencyLimiterDecision::BypassedForSafetyBound { .. } => {
                current_active.saturating_add(1)
            }
        };
        if !matches!(
            decision,
            EmergencyLimiterDecision::QueuedWithinSafetyBudget { .. }
        ) {
            active_ends.push(rec.end_ns);
        }
        effective_peak_local_roots = effective_peak_local_roots.max(running_after);

        telemetry.push(UncoordinatedFallbackTelemetry::new(
            (idx as u128) + 1,
            FallbackAction::RunOriginalSeamless,
            decision,
        ));
    }

    let unthrottled_saturation_permille = unthrottled_peak_overlap.saturating_mul(1_000) / cores;
    let effective_saturation_permille = effective_peak_local_roots
        .saturating_mul(1_000)
        .checked_div(cores)
        .unwrap_or(0);

    DegradedStormBenchmark {
        mode_label: UNCOORDINATED_LOCAL_FALLBACK_LABEL,
        fallback_roots: telemetry.len(),
        unknown_timing: records.len() - telemetry.len(),
        host_cpu_cores: cores,
        unthrottled_peak_overlap,
        unthrottled_saturation_permille,
        effective_peak_local_roots,
        effective_saturation_permille,
        max_safety_path_delay_us,
        telemetry,
    }
}

/// Emit the stable machine-readable NDJSON line for [`DegradedStormBenchmark`] (bead C018).
#[must_use]
pub fn degraded_storm_to_ndjson(bench: &DegradedStormBenchmark) -> String {
    serde_json::json!({
        "schema": "rabs.degraded-storm-benchmark",
        "schema_version": 1,
        "mode": bench.mode_label,
        "fallback_roots": bench.fallback_roots,
        "unknown_timing": bench.unknown_timing,
        "host_cpu_cores": bench.host_cpu_cores,
        "unthrottled_peak_overlap": bench.unthrottled_peak_overlap,
        "unthrottled_saturation_permille": bench.unthrottled_saturation_permille,
        "effective_peak_local_roots": bench.effective_peak_local_roots,
        "effective_saturation_permille": bench.effective_saturation_permille,
        "max_safety_path_delay_us": bench.max_safety_path_delay_us,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(correlation: u64, start: u64, duration: u64) -> SessionRecord {
        SessionRecord {
            argv_correlation: correlation,
            recorded_at_unix_ms: start + duration,
            timing: (duration > 0).then_some(InvocationTiming {
                ingress_ms: start + 1,
                start_ns: start * 1_000_000,
                end_ns: (start + duration) * 1_000_000,
                domain: 1,
                session: Some(1),
                agent: Some(correlation),
            }),
            duration_ms: duration,
            exited_zero: true,
            ci_env: false,
        }
    }

    fn line(correlation: u64, start: u64, duration: u64, ci: bool) -> String {
        serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": 1,
            "tool": "CargoWholeCommand",
            "cwd_redacted": "~/test",
            "argv_redacted": ["cargo check"],
            "argv_correlation": correlation,
            "recorded_at_unix_ms": start + duration + 1,
            "timing": {
                "version": 2, "clock_domain": 1, "session": 1, "agent": correlation,
                "start_ns": start * 1_000_000, "end_ns": (start + duration) * 1_000_000,
                "elapsed_ns": duration * 1_000_000, "ingress_unix_ms": start + 1,
                "completion_unix_ms": start + duration + 1,
            },
            "duration_ms": duration,
            "outcome_kind": "exited",
            "outcome_value": 0,
            "ci_env": ci,
        })
        .to_string()
    }

    #[test]
    fn b006_storm_labels_validate_from_observed_overlap() {
        // 15 overlapping intervals: a declared 15-agent storm confirms;
        // a declared 20-agent storm is CONTRADICTED with the figure.
        let records: Vec<SessionRecord> = (0..15).map(|i| record(i, 1000 + i * 10, 5000)).collect();
        assert_eq!(peak_overlap(&records), 15);
        assert_eq!(
            validate_label(ScenarioLabel::AgentStorm { min_overlap: 15 }, &records),
            LabelCheck::Confirmed
        );
        let LabelCheck::Contradicted { why } =
            validate_label(ScenarioLabel::AgentStorm { min_overlap: 20 }, &records)
        else {
            panic!("overstated storm must be contradicted");
        };
        assert!(why.contains("observed 15"), "{why}");
        // Sequential (non-overlapping) invocations are never a storm.
        let sequential: Vec<SessionRecord> = (0..15).map(|i| record(i, i * 10_000, 5000)).collect();
        assert_eq!(peak_overlap(&sequential), 1);
    }

    #[test]
    fn b006_post_completion_timestamps_bias_in_both_directions() {
        // [10,110) then [110,111). Replaying from 110 and 111 would
        // manufacture overlap. Moving both writes arbitrarily cannot help.
        let mut sequential = [record(1, 10, 100), record(2, 110, 1)];
        assert_eq!(peak_overlap(&sequential), 1);
        sequential[0].recorded_at_unix_ms = u64::MAX;
        sequential[1].recorded_at_unix_ms = u64::MAX;
        assert_eq!(peak_overlap(&sequential), 1);
        // [10,11) inside [10,110). Replaying from 11 and 110 hides it.
        let concurrent = [record(1, 10, 1), record(2, 10, 100)];
        assert_eq!(peak_overlap(&concurrent), 2);
        let duplicate = [concurrent[0], concurrent[0], concurrent[0]];
        assert_eq!(peak_overlap(&duplicate), 1);
        let mut other_run = concurrent;
        other_run[0].timing.as_mut().unwrap().session = Some(2);
        let evidence = storm_evidence(&other_run, &ClockBounds::default(), 2);
        assert_eq!(evidence.possible_peak_overlap, 1);
        assert!(evidence.members.is_empty());
    }

    #[test]
    fn b006_unknown_origins_cannot_be_promoted_to_storm_evidence() {
        let valid = line(1, 10, 100, false);
        let mut mixed = vec![parse_session_record(&valid).unwrap()];
        for (field, value) in [
            ("version", 1),
            ("end_ns", 1),
            ("elapsed_ns", 0),
            ("ingress_unix_ms", 0),
            ("completion_unix_ms", 1),
        ] {
            let mut row: serde_json::Value = serde_json::from_str(&valid).unwrap();
            row["timing"][field] = value.into();
            mixed.push(parse_session_record(&row.to_string()).unwrap());
        }
        let mut row: serde_json::Value = serde_json::from_str(&valid).unwrap();
        row["timing"]["agent"] = serde_json::Value::Null;
        mixed.push(parse_session_record(&row.to_string()).unwrap());
        row.as_object_mut().unwrap().remove("timing");
        mixed.push(parse_session_record(&row.to_string()).unwrap());
        mixed.push(parse_session_record(&line(8, 10, 0, false)).unwrap());
        let evidence = storm_evidence(&mixed, &ClockBounds::default(), 2);
        assert_eq!(evidence.eligible_records, 1);
        assert_eq!(evidence.unknown_timing, 7);
        assert_eq!(evidence.missing_identity, 1);
        assert_eq!(evidence.peak_overlap, 1);
        assert!(matches!(
            validate_label(ScenarioLabel::AgentStorm { min_overlap: 2 }, &mixed),
            LabelCheck::Unverifiable { .. }
        ));
        let bench = run_degraded_storm_benchmark(&mixed, 1, None);
        assert_eq!(bench.unknown_timing, 7);
        assert_eq!(bench.unthrottled_peak_overlap, 2);
    }

    #[test]
    fn b006_cross_clock_uncertainty_never_promotes_fourteen_to_fifteen() {
        let mut rows: Vec<_> = (0..14).map(|i| record(i, 1, 10)).collect();
        let mut last = record(14, 11, 2);
        last.timing.as_mut().unwrap().domain = 2;
        rows.push(last);
        let bounds = |min, max, through| {
            let offset = |domain, lo, hi| {
                serde_json::json!({
                    "session": 1, "clock_domain": domain,
                    "valid_from_ns": 0, "valid_through_ns": through,
                    "min_offset_ns": lo, "max_offset_ns": hi,
                })
            };
            ClockBounds::parse(
                &serde_json::json!({
                    "schema": "rabs.clock-bounds.v1",
                    "bounds": [offset(1, 0, 0), offset(2, min, max)]
                })
                .to_string(),
            )
        };
        assert!(bounds(1, -1, 20_000_000).is_err());
        assert!(bounds(0, 0, 0).is_err());
        for uncertain in [
            ClockBounds::default(),
            bounds(-1, 1, 20_000_000).unwrap(),
            bounds(-2, -1, 12_999_999).unwrap(),
        ] {
            let report = storm_evidence(&rows, &uncertain, 15);
            assert_eq!(report.peak_overlap, 14);
            assert_eq!(report.possible_peak_overlap, 15);
            assert!(report.members.is_empty());
        }
        let touching = storm_evidence(&rows, &bounds(0, 1, 13_000_000).unwrap(), 15);
        assert_eq!(touching.possible_peak_overlap, 14);
        let proven = storm_evidence(&rows, &bounds(-2, -1, 13_000_000).unwrap(), 15);
        assert_eq!(proven.peak_overlap, 15);
        assert_eq!(proven.members.len(), 15);
    }

    #[test]
    fn b006_shuffled_membership_matches_independent_start_time_enumeration() {
        // Deterministic random order, write delays, tied endpoints, repeated
        // agents and short intervals. The oracle never sorts endpoint events.
        let mut state = 0x632f_65ea_u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state >> 32
        };
        for _ in 0..64 {
            let mut rows: Vec<_> = (0..15).map(|i| record(i, 50, 1)).collect();
            for _ in 0..28 {
                rows.push(record(next() % 18, next() % 100, 1 + next() % 36));
            }
            for i in 0..rows.len() {
                rows[i].recorded_at_unix_ms += next() % 5000;
                rows.swap(i, next() as usize % (i + 1));
            }
            let mut expected = BTreeSet::new();
            let mut peak = 0;
            for r in &rows {
                let at = r.timing.unwrap().start_ns;
                let active: Vec<_> = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| {
                        let t = row.timing.unwrap();
                        t.start_ns <= at && at < t.end_ns
                    })
                    .collect();
                let agents: BTreeSet<_> = active
                    .iter()
                    .map(|(_, r)| r.timing.unwrap().agent)
                    .collect();
                peak = peak.max(agents.len());
                if agents.len() >= 15 {
                    expected.extend(active.iter().map(|(i, _)| *i));
                }
            }
            let report = storm_evidence(&rows, &ClockBounds::default(), 15);
            assert_eq!(report.peak_overlap as usize, peak);
            assert_eq!(report.members, expected);
        }
    }

    #[test]
    fn b006_noop_and_ping_pong_signatures_validate() {
        // No-op: identical successful invocations confirm…
        let noop: Vec<SessionRecord> = (0..3).map(|i| record(7, i * 1000, 100)).collect();
        assert_eq!(
            validate_label(ScenarioLabel::NoOp, &noop),
            LabelCheck::Confirmed
        );
        // …a different command in the middle contradicts.
        let mut mixed = noop.clone();
        mixed[1].argv_correlation = 8;
        assert!(matches!(
            validate_label(ScenarioLabel::NoOp, &mixed),
            LabelCheck::Contradicted { .. }
        ));
        // Ping-pong: A B A B confirms at 3 alternations…
        let pp: Vec<SessionRecord> = [7u64, 8, 7, 8]
            .iter()
            .enumerate()
            .map(|(i, c)| record(*c, i as u64 * 1000, 100))
            .collect();
        assert_eq!(
            validate_label(
                ScenarioLabel::BranchSwitch {
                    min_alternations: 3
                },
                &pp
            ),
            LabelCheck::Confirmed
        );
        // …A A B B does not alternate strictly.
        let lumpy: Vec<SessionRecord> = [7u64, 7, 8, 8]
            .iter()
            .enumerate()
            .map(|(i, c)| record(*c, i as u64 * 1000, 100))
            .collect();
        assert!(matches!(
            validate_label(
                ScenarioLabel::BranchSwitch {
                    min_alternations: 1
                },
                &lumpy
            ),
            LabelCheck::Contradicted { .. }
        ));
    }

    #[test]
    fn b006_unverifiable_labels_say_so_instead_of_confirming() {
        let records = [record(1, 0, 10)];
        for label in [
            ScenarioLabel::Clean,
            ScenarioLabel::LeafEdit,
            ScenarioLabel::RootEdit,
            ScenarioLabel::Ide,
        ] {
            assert!(
                matches!(
                    validate_label(label, &records),
                    LabelCheck::Unverifiable { .. }
                ),
                "{label:?} has no corpus signature and must say so"
            );
        }
        // CI validates from the recorded marker.
        let ci_ok = [SessionRecord {
            ci_env: true,
            ..record(1, 0, 10)
        }];
        assert_eq!(
            validate_label(ScenarioLabel::Ci, &ci_ok),
            LabelCheck::Confirmed
        );
        assert!(matches!(
            validate_label(ScenarioLabel::Ci, &records),
            LabelCheck::Contradicted { .. }
        ));
    }

    #[test]
    fn b006_replay_selection_filters_by_label_and_confirmation() {
        let storm_lines: Vec<String> = (0..3)
            .map(|i| line(i, 1000 + i * 10, 5000, false))
            .collect();
        let fake_storm_lines: Vec<String> =
            (0..3).map(|i| line(i, i * 100_000, 10, false)).collect();
        let noop_lines: Vec<String> = (0..2).map(|i| line(9, i * 1000, 50, false)).collect();
        let sessions = vec![
            LabeledSession::new(ScenarioLabel::AgentStorm { min_overlap: 3 }, storm_lines).unwrap(),
            LabeledSession::new(
                ScenarioLabel::AgentStorm { min_overlap: 3 },
                fake_storm_lines,
            )
            .unwrap(),
            LabeledSession::new(ScenarioLabel::NoOp, noop_lines).unwrap(),
        ];
        // Label filter alone: both storm declarations match.
        let storms = select_sessions(
            &sessions,
            &ScenarioLabel::AgentStorm { min_overlap: 3 },
            false,
        );
        assert_eq!(storms.len(), 2);
        // Confirmed-only (what a >=3x gate uses): the fake storm —
        // sequential invocations mislabeled as a storm — is excluded.
        let confirmed = select_sessions(
            &sessions,
            &ScenarioLabel::AgentStorm { min_overlap: 3 },
            true,
        );
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].check, LabelCheck::Confirmed);
        assert!(
            select_sessions(
                &sessions,
                &ScenarioLabel::AgentStorm { min_overlap: 15 },
                true,
            )
            .is_empty()
        );
        // And the label vocabulary covers the full benchmark list.
        let _every: [ScenarioLabel; 8] = [
            ScenarioLabel::Clean,
            ScenarioLabel::NoOp,
            ScenarioLabel::LeafEdit,
            ScenarioLabel::RootEdit,
            ScenarioLabel::BranchSwitch {
                min_alternations: 1,
            },
            ScenarioLabel::AgentStorm { min_overlap: 2 },
            ScenarioLabel::Ci,
            ScenarioLabel::Ide,
        ];
    }

    #[test]
    fn c018_degraded_storm_benchmark_labels_uncoordinated_fallback_and_measures_saturation() {
        // 16 concurrent fallback Cargo roots on an 8-core workstation:
        // first 4 finish within 1ms (1000us, within 2000us safety budget) when others arrive.
        let records = vec![
            record(1, 1_000, 1),
            record(2, 1_000, 1),
            record(3, 1_000, 1),
            record(4, 1_000, 1),
            record(5, 1_000, 50),
            record(6, 1_000, 50),
            record(7, 1_000, 50),
            record(8, 1_000, 50),
        ];
        let unthrottled = run_degraded_storm_benchmark(&records, 4, None);
        assert_eq!(unthrottled.mode_label, "UncoordinatedLocalFallback");
        assert_eq!(unthrottled.unthrottled_peak_overlap, 8);
        assert_eq!(unthrottled.unthrottled_saturation_permille, 2_000);
        assert_eq!(unthrottled.effective_peak_local_roots, 8);
        assert_eq!(unthrottled.max_safety_path_delay_us, 0);
        assert!(
            unthrottled
                .telemetry
                .iter()
                .all(|t| t.mode_label == "UncoordinatedLocalFallback")
        );

        let limiter = HostLocalEmergencyLimiter {
            max_concurrent_local_roots: 4,
            safety_latency_budget_us: 2_000,
        };
        let limited = run_degraded_storm_benchmark(&records, 4, Some(limiter));
        assert_eq!(limited.mode_label, "UncoordinatedLocalFallback");
        assert_eq!(limited.unthrottled_peak_overlap, 8);
        assert_eq!(limited.effective_peak_local_roots, 4);
        assert_eq!(limited.effective_saturation_permille, 1_000);
        assert!(limited.max_safety_path_delay_us <= 2_000);

        let ndjson = degraded_storm_to_ndjson(&limited);
        let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
        assert_eq!(parsed["schema"], "rabs.degraded-storm-benchmark");
        assert_eq!(parsed["mode"], "UncoordinatedLocalFallback");
        assert_eq!(parsed["unthrottled_saturation_permille"], 2_000);
        assert_eq!(parsed["effective_saturation_permille"], 1_000);
    }
}
