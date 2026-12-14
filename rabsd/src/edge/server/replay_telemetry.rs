//! Monotonic scheduler-wait and terminal action-disposition telemetry (`bd-qyobv`).
//!
//! Correlates every eligible compiler/build action processed by `rabsd` with:
//! - real monotonic scheduler enqueue-to-admit wait intervals (strictly separate
//!   from wrapper spawn time and status-probe RTT);
//! - terminal-only cache disposition (`Served` ONLY when `compiler_skip_authorized`
//!   is terminally confirmed without materialization failure; `Executed`, `Refused`,
//!   or `Unknown` otherwise);
//! - preliminary-hit vs materialization-failure accounting so failed installs
//!   never inflate served-hit counts;
//! - a unique `daemon_instance_id` and strictly monotonic `seq` that advances ONLY
//!   on real action or action-lane scheduler events (NEVER on read-only control
//!   probes like `status` or `replay-telemetry`), enabling stale-counter detection.

use rabs_protocol::dashboards::{
    TerminalActionDisposition, TerminalActionOutcome, terminal_served_telemetry_from_outcomes,
};
use rabs_protocol::descriptor::ActionClass;
use rabs_protocol::rolling_upgrade::action_class_token;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_RETAINED_EVENTS: usize = 4_096;
static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// One recorded terminal action outcome in the bounded daemon event ring.
#[derive(Debug, Clone)]
pub(super) struct ActionTelemetryEvent {
    pub seq: u64,
    pub monotonic_us: u64,
    pub outcome: TerminalActionOutcome,
}

/// One recorded scheduler lane enqueue-to-admit wait interval.
#[derive(Debug, Clone, Copy)]
pub(super) struct SchedulerWaitEvent {
    pub seq: u64,
    pub monotonic_us: u64,
    pub lane: &'static str,
    pub wait_us: u64,
    pub queued: bool,
}

#[derive(Debug, Default)]
struct TelemetryCounters {
    eligible_total: u64,
    terminal_served: u64,
    terminal_executed: u64,
    terminal_refused: u64,
    terminal_unknown: u64,
    preliminary_hits_offered: u64,
    materialization_failures: u64,
    compiler_skips_proven: u64,
    publications_committed: u64,
    scheduler_waits_recorded: u64,
    scheduler_queued_waits: u64,
    capacity_refusals: u64,
}

struct TelemetryState {
    seq: u64,
    counters: TelemetryCounters,
    action_events: VecDeque<ActionTelemetryEvent>,
    scheduler_waits: VecDeque<SchedulerWaitEvent>,
    action_events_evicted: u64,
    scheduler_waits_evicted: u64,
}

impl TelemetryState {
    fn new() -> Self {
        Self {
            seq: 0,
            counters: TelemetryCounters::default(),
            action_events: VecDeque::new(),
            scheduler_waits: VecDeque::new(),
            action_events_evicted: 0,
            scheduler_waits_evicted: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }
}

/// Shared monotonic replay telemetry collector bound to one `rabsd` edge instance.
pub(super) struct EdgeReplayTelemetry {
    daemon_instance_id: String,
    started_at: Instant,
    state: Mutex<TelemetryState>,
}

impl EdgeReplayTelemetry {
    /// Create a fresh telemetry collector with a unique `daemon_instance_id`
    /// and a single monotonic clock anchor.
    pub(super) fn new() -> Arc<Self> {
        let seq = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let boot_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let daemon_instance_id = format!("rabsd-{}-{seq}-{boot_nanos}", std::process::id());
        Arc::new(Self {
            daemon_instance_id,
            started_at: Instant::now(),
            state: Mutex::new(TelemetryState::new()),
        })
    }

    fn monotonic_us(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// Current monotonic telemetry sequence number (read-only; never advances `seq`).
    pub(super) fn current_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .seq
    }

    /// Return the most recent genuine action-lane scheduler wait interval recorded
    /// strictly after `since_seq`, or `None` if no action-lane scheduler wait ran.
    pub(super) fn latest_wait_us_since(&self, since_seq: u64) -> Option<u64> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .scheduler_waits
            .back()
            .filter(|event| event.seq > since_seq)
            .map(|event| event.wait_us)
    }

    /// Record one real scheduler enqueue-to-admit wait interval on an action lane.
    ///
    /// Control-plane lanes (`control`, `sessions`) must NOT call this so read-only
    /// status/telemetry probes never advance `seq` or fabricate scheduler activity.
    pub(super) fn record_scheduler_wait(&self, lane: &'static str, wait_us: u64, queued: bool) {
        let now_us = self.monotonic_us();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = state.next_seq();
        state.counters.scheduler_waits_recorded =
            state.counters.scheduler_waits_recorded.saturating_add(1);
        if queued {
            state.counters.scheduler_queued_waits =
                state.counters.scheduler_queued_waits.saturating_add(1);
        }
        if state.scheduler_waits.len() >= MAX_RETAINED_EVENTS {
            let _ = state.scheduler_waits.pop_front();
            state.scheduler_waits_evicted = state.scheduler_waits_evicted.saturating_add(1);
        }
        state.scheduler_waits.push_back(SchedulerWaitEvent {
            seq,
            monotonic_us: now_us,
            lane,
            wait_us,
            queued,
        });
    }

    /// Record one lane saturation / capacity refusal event.
    pub(super) fn record_capacity_refusal(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.counters.capacity_refusals = state.counters.capacity_refusals.saturating_add(1);
    }

    /// Record one eligible action's terminal disposition.
    ///
    /// Enforces the terminal-only hit invariant: a preliminary hit whose
    /// materialization failed or lacked `compiler_skip_authorized == true`
    /// is never recorded as `Served`.
    pub(super) fn record_action(&self, outcome: TerminalActionOutcome) {
        let now_us = self.monotonic_us();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = state.next_seq();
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
        let normalized = TerminalActionOutcome {
            disposition: effective,
            compiler_skip_authorized: matches!(effective, TerminalActionDisposition::Served),
            ..outcome
        };

        state.counters.eligible_total = state.counters.eligible_total.saturating_add(1);
        if normalized.preliminary_hit {
            state.counters.preliminary_hits_offered =
                state.counters.preliminary_hits_offered.saturating_add(1);
        }
        if normalized.materialization_failed {
            state.counters.materialization_failures =
                state.counters.materialization_failures.saturating_add(1);
        }
        if normalized.publication_committed {
            state.counters.publications_committed =
                state.counters.publications_committed.saturating_add(1);
        }
        match normalized.disposition {
            TerminalActionDisposition::Served => {
                state.counters.terminal_served = state.counters.terminal_served.saturating_add(1);
                state.counters.compiler_skips_proven =
                    state.counters.compiler_skips_proven.saturating_add(1);
            }
            TerminalActionDisposition::Executed => {
                state.counters.terminal_executed =
                    state.counters.terminal_executed.saturating_add(1);
            }
            TerminalActionDisposition::Refused => {
                state.counters.terminal_refused = state.counters.terminal_refused.saturating_add(1);
            }
            TerminalActionDisposition::Unknown => {
                state.counters.terminal_unknown = state.counters.terminal_unknown.saturating_add(1);
            }
        }
        if state.action_events.len() >= MAX_RETAINED_EVENTS {
            let _ = state.action_events.pop_front();
            state.action_events_evicted = state.action_events_evicted.saturating_add(1);
        }
        state.action_events.push_back(ActionTelemetryEvent {
            seq,
            monotonic_us: now_us,
            outcome: normalized,
        });
    }

    /// Compact read-only summary embedded into `coord-status` (does NOT advance `seq`).
    pub(super) fn status_summary_json(&self) -> Value {
        let now_us = self.monotonic_us();
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        json!({
            "daemon_instance_id": self.daemon_instance_id,
            "seq": state.seq,
            "monotonic_clock_us": now_us,
            "counters": counters_json(&state.counters),
        })
    }

    /// Full read-only delta snapshot for `"kind": "replay-telemetry"` (does NOT advance `seq`).
    pub(super) fn snapshot_json(&self, since_seq: u64) -> Value {
        let now_us = self.monotonic_us();
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let earliest_action_seq = state.action_events.front().map(|e| e.seq);
        let earliest_wait_seq = state.scheduler_waits.front().map(|e| e.seq);
        let action_truncated = state.action_events_evicted > 0
            && earliest_action_seq.is_some_and(|first| since_seq < first);
        let wait_truncated = state.scheduler_waits_evicted > 0
            && earliest_wait_seq.is_some_and(|first| since_seq < first);

        let filtered_outcomes: Vec<TerminalActionOutcome> = state
            .action_events
            .iter()
            .filter(|e| e.seq > since_seq)
            .map(|e| e.outcome.clone())
            .collect();
        let summary = terminal_served_telemetry_from_outcomes(&filtered_outcomes);

        let action_events: Vec<Value> = state
            .action_events
            .iter()
            .filter(|e| e.seq > since_seq)
            .map(|e| {
                json!({
                    "seq": e.seq,
                    "monotonic_us": e.monotonic_us,
                    "action_class": action_class_token(e.outcome.action_class),
                    "disposition": e.outcome.disposition.as_str(),
                    "preliminary_hit": e.outcome.preliminary_hit,
                    "materialization_failed": e.outcome.materialization_failed,
                    "compiler_skip_authorized": e.outcome.compiler_skip_authorized,
                    "publication_committed": e.outcome.publication_committed,
                    "scheduler_wait_us": e.outcome.scheduler_wait_us,
                })
            })
            .collect();

        let scheduler_wait_events: Vec<Value> = state
            .scheduler_waits
            .iter()
            .filter(|e| e.seq > since_seq)
            .map(|e| {
                json!({
                    "seq": e.seq,
                    "monotonic_us": e.monotonic_us,
                    "lane": e.lane,
                    "wait_us": e.wait_us,
                    "queued": e.queued,
                })
            })
            .collect();

        let bounds_json = summary.bounds.map(|b| {
            json!({
                "proven_served": b.proven_served,
                "unknown": b.unknown,
                "eligible_total": b.eligible_total,
                "lower_permille": b.lower_permille,
                "upper_permille": b.upper_permille,
                "certainly_meets_long_run_goal": b.certainly_meets_long_run_goal,
                "uncertainty_crosses_goal": b.uncertainty_crosses_goal,
            })
        });

        json!({
            "v": 1,
            "kind": "replay-telemetry",
            "daemon_instance_id": self.daemon_instance_id,
            "seq": state.seq,
            "since_seq": since_seq,
            "monotonic_clock_us": now_us,
            "events_truncated": action_truncated || wait_truncated,
            "counters": counters_json(&state.counters),
            "window_summary": {
                "eligible_total": summary.eligible_total,
                "served": summary.served,
                "executed": summary.executed,
                "refused": summary.refused,
                "unknown": summary.unknown,
                "preliminary_hits_offered": summary.preliminary_hits_offered,
                "preliminary_hits_failed_materialization": summary.preliminary_hits_failed_materialization,
                "compiler_skips_proven": summary.compiler_skips_proven,
                "publications_committed": summary.publications_committed,
                "bounds": bounds_json,
                "standing": "reported-not-gated",
            },
            "action_events": action_events,
            "scheduler_wait_events": scheduler_wait_events,
        })
    }
}

fn counters_json(c: &TelemetryCounters) -> Value {
    json!({
        "eligible_total": c.eligible_total,
        "terminal_served": c.terminal_served,
        "terminal_executed": c.terminal_executed,
        "terminal_refused": c.terminal_refused,
        "terminal_unknown": c.terminal_unknown,
        "preliminary_hits_offered": c.preliminary_hits_offered,
        "materialization_failures": c.materialization_failures,
        "compiler_skips_proven": c.compiler_skips_proven,
        "publications_committed": c.publications_committed,
        "scheduler_waits_recorded": c.scheduler_waits_recorded,
        "scheduler_queued_waits": c.scheduler_queued_waits,
        "capacity_refusals": c.capacity_refusals,
    })
}

/// Infer the semantic [`ActionClass`] for a live `rustc-request` or `native-request` frame.
pub(super) fn infer_request_action_class(request: &Value) -> ActionClass {
    if request.get("kind").and_then(Value::as_str) == Some("native-request") {
        return ActionClass::NativeCompileC;
    }
    if let Some(raw) = request.get("action_class").and_then(Value::as_str)
        && let Some(parsed) = rabs_protocol::rolling_upgrade::parse_action_class_token(raw)
    {
        return parsed;
    }
    // Cargo sets CARGO_PRIMARY_PACKAGE=1 for workspace/primary units and omits it
    // for registry/dependency crates.
    let is_primary = request
        .get("env")
        .and_then(Value::as_array)
        .is_some_and(|pairs| {
            pairs.iter().any(|pair| {
                pair.as_array().is_some_and(|items| {
                    matches!(
                        items.as_slice(),
                        [k, v] if k.as_str() == Some("CARGO_PRIMARY_PACKAGE") && v.as_str() == Some("1")
                    )
                })
            })
        });
    if is_primary {
        ActionClass::RustcWorkspaceCompile
    } else {
        ActionClass::RustcDependencyCompile
    }
}

/// Classify a terminal reply from `metadata_delivery::install` (or `None` on disconnect).
pub(super) fn classify_hit_install_outcome(
    action_class: ActionClass,
    reply: Option<&str>,
    scheduler_wait_us: Option<u64>,
) -> TerminalActionOutcome {
    let Some(text) = reply else {
        return TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: true,
            materialization_failed: true,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        };
    };
    let parsed = serde_json::from_str::<Value>(text).ok();
    let decision = parsed
        .as_ref()
        .and_then(|v| v.get("decision"))
        .and_then(Value::as_str);
    let skip_ok = parsed
        .as_ref()
        .and_then(|v| v.get("compiler_skip_authorized"))
        .and_then(Value::as_bool)
        == Some(true);
    match decision {
        Some("served") if skip_ok => TerminalActionOutcome::from_delivery(
            action_class,
            true,
            false,
            true,
            false,
            false,
            false,
            scheduler_wait_us,
        ),
        Some("serve-failed" | "remote-failed") => TerminalActionOutcome::from_delivery(
            action_class,
            true,
            true,
            false,
            false,
            true,
            false,
            scheduler_wait_us,
        ),
        _ => TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: true,
            materialization_failed: true,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        },
    }
}

/// Classify a terminal reply from `complete_on_lane` (or `None` on lost completion).
pub(super) fn classify_execute_completion_outcome(
    action_class: ActionClass,
    reply: Option<&str>,
    scheduler_wait_us: Option<u64>,
) -> TerminalActionOutcome {
    let Some(text) = reply else {
        return TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: false,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        };
    };
    let parsed = serde_json::from_str::<Value>(text).ok();
    let outcome = parsed
        .as_ref()
        .and_then(|v| v.get("outcome"))
        .and_then(Value::as_str);
    let committed = matches!(outcome, Some("committed" | "verified"));
    if outcome == Some("unconfirmed") {
        return TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: false,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        };
    }
    TerminalActionOutcome::from_delivery(
        action_class,
        false,
        false,
        false,
        true,
        false,
        committed,
        scheduler_wait_us,
    )
}

/// Classify a terminal reply from `remote_dependency::complete_*` (remote execution, not cache hit).
pub(super) fn classify_remote_execution_outcome(
    action_class: ActionClass,
    reply: Option<&str>,
    scheduler_wait_us: Option<u64>,
) -> TerminalActionOutcome {
    let Some(text) = reply else {
        return TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: false,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        };
    };
    let parsed = serde_json::from_str::<Value>(text).ok();
    let decision = parsed
        .as_ref()
        .and_then(|v| v.get("decision"))
        .and_then(Value::as_str);
    match decision {
        Some("served") => TerminalActionOutcome::from_delivery(
            action_class,
            false,
            false,
            false,
            true,
            false,
            true,
            scheduler_wait_us,
        ),
        Some("remote-failed" | "serve-failed") => TerminalActionOutcome::from_delivery(
            action_class,
            false,
            true,
            false,
            true,
            false,
            false,
            scheduler_wait_us,
        ),
        _ => TerminalActionOutcome {
            action_class,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: false,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us,
        },
    }
}
