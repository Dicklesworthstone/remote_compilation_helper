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

use super::liveness::Limit;
use super::rustc_request::Decided;
use crate::coord::live::EdgeSubscriber;
use rabs_cas::action_inspection::{OperationEventRecord, OperationPhase};
use rabs_cas::metadata_store::digest_key;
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
    pub operation_id: Option<String>,
    pub action_key: Option<String>,
    pub manifest_key: Option<String>,
    pub history_recorded: bool,
}

/// Request-scoped provenance retained across the actual decision and terminal
/// branches. The coordinator mints its identity only after peer admission; a
/// caller's labels, argv, environment and paths never become inspection facts.
/// Losing the connection or task before `finish` leaves incomplete history.
pub(super) struct OperationObservation {
    lane: Limit,
    coord: EdgeSubscriber,
    record: Option<OperationEventRecord>,
    persisted: bool,
}

impl OperationObservation {
    pub(super) async fn begin(lane: &Limit, coord: EdgeSubscriber) -> Self {
        // Identity allocation performs no metadata I/O. Even if the optional
        // history lane is full, the accepted request keeps its own identity.
        let record = coord.begin_operation_observation().ok();
        let mut observation = Self {
            lane: lane.clone(),
            coord,
            persisted: record.is_some(),
            record,
        };
        observation.persist().await;
        observation
    }

    async fn persist(&mut self) {
        let Some(record) = self.record.clone() else {
            return;
        };
        let owner = self.coord.clone();
        let phase_persisted = match self
            .lane
            .spawn(move || owner.record_operation_observation(&record))
        {
            Ok(mut work) => matches!(work.wait().await, Ok(Ok(()))),
            Err(_) => false,
        };
        if self.persisted && !phase_persisted {
            super::log_line(
                "rabsd-operation-history-unavailable",
                &[("operation_id", self.id().unwrap_or("unknown"))],
            );
        }
        self.persisted &= phase_persisted;
    }

    fn id(&self) -> Option<&str> {
        self.record
            .as_ref()
            .map(|record| record.operation_id.as_str())
    }

    /// Optional response fields preserve the existing application protocol:
    /// older clients keep interpreting the same decision/ACK/terminal fields.
    pub(super) fn annotate_reply(&self, reply: &mut String) {
        let Some(id) = self.id() else {
            return;
        };
        if let Ok(mut value) = serde_json::from_str::<Value>(reply)
            && value.is_object()
        {
            value["operation_id"] = json!(id);
            value["operation_history_recorded"] = json!(self.persisted);
            *reply = value.to_string();
        }
    }

    pub(super) fn annotate_decision(&self, decision: &mut Decided) {
        match decision {
            Decided::Reply(reply)
            | Decided::Execute { reply, .. }
            | Decided::Hit { reply, .. }
            | Decided::Remote { reply, .. }
            | Decided::SharedRemote { reply, .. } => self.annotate_reply(reply),
            Decided::Shadow(_) => {}
        }
    }

    pub(super) async fn decided(
        &mut self,
        decision: Option<&mut Decided>,
        scheduler_wait_us: Option<u64>,
    ) {
        let Some(record) = self.record.as_mut() else {
            return;
        };
        record.phase = OperationPhase::Decided;
        record.outcome = None;
        record.scheduler_wait_us = scheduler_wait_us;
        match decision {
            Some(Decided::Reply(reply)) => {
                observe_reply(record, reply, false);
            }
            Some(Decided::Shadow(_)) => {
                record.outcome = Some("shadow-pass-through".to_owned());
            }
            Some(Decided::Execute { reply, attempt }) => {
                record.action_key = Some(digest_key(attempt.action_key()));
                record.outcome = Some("execute".to_owned());
                observe_reply(record, reply, false);
            }
            Some(Decided::Hit { reply, pending, .. }) => {
                record.action_key = Some(digest_key(pending.action_key()));
                record.manifest_key = Some(pending.manifest_key().to_owned());
                record.outcome = Some("hit".to_owned());
                observe_reply(record, reply, false);
            }
            Some(Decided::Remote { reply, pending }) => {
                record.action_key = Some(digest_key(pending.action_key()));
                record.outcome = Some("remote".to_owned());
                observe_reply(record, reply, false);
            }
            Some(Decided::SharedRemote { reply, pending }) => {
                record.action_key = Some(digest_key(pending.action_key()));
                record.outcome = Some("shared-remote".to_owned());
                observe_reply(record, reply, false);
            }
            None => {
                record.outcome = Some("refused".to_owned());
                record.reason_code = Some("edge-capacity".to_owned());
            }
        }
        self.persist().await;
    }

    /// Input preparation has no action key or terminal compiler disposition.
    /// Record the completed request without inventing an eligible action in
    /// the existing replay metrics denominator.
    pub(super) async fn finish_preparation(&mut self, reply: &str) {
        if let Some(record) = self.record.as_mut() {
            record.phase = OperationPhase::Terminal;
            record.outcome = Some("preparing".to_owned());
            observe_reply(record, reply, true);
            self.persist().await;
        }
    }

    pub(super) async fn finish(
        &mut self,
        telemetry: &EdgeReplayTelemetry,
        outcome: TerminalActionOutcome,
        reply: Option<&str>,
    ) {
        if let Some(record) = self.record.as_mut() {
            record.phase = OperationPhase::Terminal;
            // Metrics classifications are deliberately coarser than the
            // completion protocol. A rejected completion does not prove a
            // compiler ran, and a lost reply does not prove delivery.
            record.outcome = Some("unknown".to_owned());
            record.scheduler_wait_us = outcome.scheduler_wait_us;
            // An earlier offer's false value is not evidence about a lost
            // terminal response. Unknown delivery remains explicitly absent.
            record.compiler_skip_authorized = None;
            record.materialization_succeeded = None;
            record.reason_code = None;
            if let Some(reply) = reply {
                observe_reply(record, reply, true);
            }
            self.persist().await;
            telemetry.record_action_for(outcome, self.record.as_ref(), self.persisted);
        } else {
            telemetry.record_action(outcome);
        }
    }
}

/// Only daemon-generated, fixed protocol tokens are retained. In particular,
/// `reason` and `detail` can contain source paths or compiler text and are never
/// copied into operation history, even when they happen to look like tokens.
fn protocol_code(value: &str) -> Option<&str> {
    matches!(
        value,
        "hit"
            | "execute"
            | "remote"
            | "wait"
            | "preparing"
            | "pass-through"
            | "served"
            | "serve-failed"
            | "remote-complete"
            | "remote-failed"
            | "committed"
            | "verified"
            | "quarantined"
            | "refused"
            | "not-published"
            | "unconfirmed"
    )
    .then_some(value)
}

fn observed_digest(value: &Value, field: &str, domain: &str) -> Option<String> {
    let key = value.get(field)?.as_str()?;
    let (observed_domain, hex) = key.rsplit_once(':')?;
    (observed_domain == domain
        && hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| key.to_owned())
}

fn observe_reply(record: &mut OperationEventRecord, reply: &str, terminal: bool) {
    let Ok(value) = serde_json::from_str::<Value>(reply) else {
        return;
    };
    let action = observed_digest(&value, "action_key", "rabs.action-key.sha256.v1");
    let manifest = observed_digest(&value, "manifest_key", "rabs.object.sha256.v1");
    if action.as_ref().is_some_and(|key| {
        record
            .action_key
            .as_ref()
            .is_some_and(|recorded| recorded != key)
    }) || manifest.as_ref().is_some_and(|key| {
        record
            .manifest_key
            .as_ref()
            .is_some_and(|recorded| recorded != key)
    }) {
        record.outcome = Some("unknown".to_owned());
        record.reason_code = Some("terminal-identity-mismatch".to_owned());
        record.compiler_skip_authorized = None;
        record.materialization_succeeded = None;
        return;
    }
    if action.is_some() {
        record.action_key = action;
    }
    if manifest.is_some() {
        record.manifest_key = manifest;
    }
    let code = value
        .get("outcome")
        .or_else(|| value.get("decision"))
        .and_then(Value::as_str)
        .and_then(protocol_code);
    if let Some(code) = code
        && (terminal || record.outcome.is_none())
    {
        record.outcome = Some(code.to_owned());
    }
    if let Some(reason @ ("edge-capacity" | "in-flight")) =
        value.get("reason").and_then(Value::as_str)
    {
        record.reason_code = Some(reason.to_owned());
    }
    record.compiler_skip_authorized = value
        .get("compiler_skip_authorized")
        .and_then(Value::as_bool);
    if terminal {
        record.materialization_succeeded = match code {
            Some("served" | "remote-complete") => Some(true),
            Some("serve-failed") => Some(false),
            // A remote failure can precede the installer entirely. Do not
            // turn a settled compiler or connection failure into delivery.
            _ => None,
        };
    }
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
}

impl TelemetryState {
    fn new() -> Self {
        Self {
            seq: 0,
            counters: TelemetryCounters::default(),
            action_events: VecDeque::new(),
            scheduler_waits: VecDeque::new(),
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
        self.record_action_for(outcome, None, false);
    }

    fn record_action_for(
        &self,
        outcome: TerminalActionOutcome,
        operation: Option<&OperationEventRecord>,
        history_recorded: bool,
    ) {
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
        }
        state.action_events.push_back(ActionTelemetryEvent {
            seq,
            monotonic_us: now_us,
            outcome: normalized,
            operation_id: operation.map(|record| record.operation_id.clone()),
            action_key: operation.and_then(|record| record.action_key.clone()),
            manifest_key: operation.and_then(|record| record.manifest_key.clone()),
            history_recorded,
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
                    "operation_id": e.operation_id,
                    "action_key": e.action_key,
                    "manifest_key": e.manifest_key,
                    "operation_history_recorded": e.history_recorded,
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

        // Every increment under this lock appends to exactly one ring. The
        // cursor is exclusive and the other ring can fill gaps between IDs.
        // Count the combined delta, including the empty u64::MAX cursor probe.
        let retained = action_events.len() + scheduler_wait_events.len();
        let events_truncated = retained as u64 != state.seq.saturating_sub(since_seq);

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
            "events_truncated": events_truncated,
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

#[test]
fn replay_telemetry_truncation_checks_the_exclusive_cursor_across_both_rings() {
    let telemetry = EdgeReplayTelemetry::new();
    for _ in 0..=MAX_RETAINED_EVENTS {
        telemetry.record_scheduler_wait("live-decision", 5, true);
        telemetry.record_action(TerminalActionOutcome {
            action_class: ActionClass::RustcDependencyCompile,
            disposition: TerminalActionDisposition::Refused,
            preliminary_hit: false,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us: Some(5),
        });
    }

    // Both rings have wrapped once. IDs 1 and 2 have gone, and every
    // subsequent ID is present. Independently check the exact sequence.
    let last = 2 * (MAX_RETAINED_EVENTS as u64 + 1);
    for (since, truncated) in [(0, true), (1, true), (2, false), (3, false), (4, false)] {
        let window = telemetry.snapshot_json(since);
        assert_eq!(window["seq"], last);
        assert_eq!(window["events_truncated"], truncated, "since {since}");
        let mut ids: Vec<_> = ["scheduler_wait_events", "action_events"]
            .into_iter()
            .flat_map(|key| window[key].as_array().unwrap())
            .map(|event| event["seq"].as_u64().unwrap())
            .collect();
        ids.sort_unstable();
        assert!(ids.into_iter().eq((since + 1).max(3)..=last));
        assert_eq!(window["window_summary"]["served"], 0);
    }
    for since in [last, u64::MAX] {
        let window = telemetry.snapshot_json(since);
        assert_eq!(window["events_truncated"], false);
        assert_eq!(window["action_events"], json!([]));
        assert_eq!(window["scheduler_wait_events"], json!([]));
    }

    // Evict action 4 alone. Even with wait 3 still present, there is now
    // a hole inside the previously complete window.
    telemetry.record_action(classify_hit_install_outcome(
        ActionClass::RustcDependencyCompile,
        None,
        None,
    ));
    assert_eq!(telemetry.snapshot_json(2)["events_truncated"], true);
    assert_eq!(telemetry.snapshot_json(4)["events_truncated"], false);
}

#[cfg(test)]
mod operation_history_tests {
    use super::*;
    use crate::coord::live::CoordLive;
    use crate::janitor::store::mount_and_reconcile;
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_cas::action_inspection::inspect_operation;
    use std::future::Future;
    use std::task::{Context, Waker};

    fn observation() -> OperationEventRecord {
        OperationEventRecord::new("edge-request:test:1", OperationPhase::Terminal)
    }

    fn action(byte: char) -> String {
        format!("rabs.action-key.sha256.v1:{}", byte.to_string().repeat(64))
    }

    fn manifest(byte: char) -> String {
        format!("rabs.object.sha256.v1:{}", byte.to_string().repeat(64))
    }

    #[test]
    fn saturated_history_lane_preserves_identity_without_waiting_or_claiming_completeness() {
        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(directory.path()).unwrap());
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority("operation-history-test")
            .unwrap();
        let lane = Limit::new(0);
        let mut pending = Box::pin(OperationObservation::begin(&lane, coord.edge_subscriber()));
        let mut context = Context::from_waker(Waker::noop());
        let mut operation = match pending.as_mut().poll(&mut context) {
            std::task::Poll::Ready(operation) => operation,
            std::task::Poll::Pending => panic!("optional history queued behind a saturated lane"),
        };
        drop(pending);
        let identity = operation.id().unwrap().to_owned();
        assert!(!operation.persisted);

        // Later phases may still be useful, but their successful append cannot
        // turn a missing admission into a complete history claim.
        operation.lane = Limit::new(1);
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        block_on_top_level(&runtime, async {
            let mut decision = Decided::Reply(
                r#"{"kind":"rustc-decision","decision":"pass-through","compiler_skip_authorized":false}"#.to_owned()
            );
            operation.decided(Some(&mut decision), Some(7)).await;
        });
        assert!(!operation.persisted);
        let mut reply = r#"{"kind":"rustc-decision","decision":"pass-through"}"#.to_owned();
        operation.annotate_reply(&mut reply);
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["operation_id"], identity);
        assert_eq!(reply["operation_history_recorded"], false);
        assert_eq!(reply["decision"], "pass-through");
        let stored =
            inspect_operation(&directory.path().join("meta.sqlite"), &identity, 32).unwrap();
        assert_eq!(stored.total_events, 1);
        assert_eq!(stored.events[0].record.phase, OperationPhase::Decided);
        assert_eq!(stored.events[0].record.scheduler_wait_us, Some(7));
    }

    #[test]
    fn busy_metadata_owner_does_not_block_optional_history() {
        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(directory.path()).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord
            .acquire_boot_authority("operation-history-test")
            .unwrap();
        let subscriber = coord.edge_subscriber();
        let record = subscriber.begin_operation_observation().unwrap();
        let held = cas.store().lock().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            sender
                .send(subscriber.record_operation_observation(&record))
                .unwrap();
        });
        let outcome = receiver.recv_timeout(std::time::Duration::from_secs(2));
        // Release before joining even on regression, so a blocking writer
        // cannot strand the rest of the test process.
        drop(held);
        writer.join().unwrap();
        assert!(
            outcome
                .expect("history waited for the metadata owner")
                .is_err()
        );
    }

    #[test]
    fn terminal_installation_facts_preserve_exact_offer_identity() {
        let mut record = observation();
        record.action_key = Some(action('a'));
        record.manifest_key = Some(manifest('b'));
        observe_reply(
            &mut record,
            r#"{"decision":"hit","compiler_skip_authorized":false}"#,
            false,
        );
        assert_eq!(record.outcome.as_deref(), Some("hit"));
        assert_eq!(record.materialization_succeeded, None);
        observe_reply(
            &mut record,
            r#"{"decision":"serve-failed","compiler_skip_authorized":false,"detail":"/private/target is blocked"}"#,
            true,
        );
        assert_eq!(record.outcome.as_deref(), Some("serve-failed"));
        assert_eq!(record.compiler_skip_authorized, Some(false));
        assert_eq!(record.materialization_succeeded, Some(false));
        assert_eq!(record.action_key.as_deref(), Some(action('a').as_str()));
        assert_eq!(record.manifest_key.as_deref(), Some(manifest('b').as_str()));
        assert_eq!(record.reason_code, None);
    }

    #[test]
    fn skip_authority_and_remote_execution_are_not_delivery_facts() {
        let mut record = observation();
        observe_reply(
            &mut record,
            r#"{"decision":"remote","compiler_skip_authorized":true}"#,
            true,
        );
        assert_eq!(record.compiler_skip_authorized, Some(true));
        assert_eq!(record.materialization_succeeded, None);
        observe_reply(
            &mut record,
            r#"{"decision":"remote-failed","execution_finished":true,"compiler_skip_authorized":false}"#,
            true,
        );
        assert_eq!(record.outcome.as_deref(), Some("remote-failed"));
        assert_eq!(record.materialization_succeeded, None);
        observe_reply(
            &mut record,
            r#"{"decision":"remote-complete","compiler_skip_authorized":true}"#,
            true,
        );
        assert_eq!(record.materialization_succeeded, Some(true));
    }

    #[test]
    fn rejected_completion_does_not_infer_execution_or_caller_lineage() {
        let mut record = observation();
        observe_reply(
            &mut record,
            &json!({
                "outcome": "not-published",
                "reason": "SECRET_TOKEN",
                "detail": "/private/compiler.rs: SECRET_TOKEN",
                "request_id": "untrusted-request",
                "build_id": "untrusted-build",
                "worker_id": "untrusted-worker",
                "argv": ["rustc", "/private/compiler.rs"],
                "env": [["TOKEN", "SECRET_TOKEN"]],
            })
            .to_string(),
            true,
        );
        assert_eq!(record.outcome.as_deref(), Some("not-published"));
        assert_eq!(record.request_id, None);
        assert_eq!(record.build_id, None);
        assert_eq!(record.worker_id, None);
        assert_eq!(record.reason_code, None);
        assert_eq!(record.compiler_skip_authorized, None);
        assert_eq!(record.materialization_succeeded, None);
        assert!(!format!("{record:?}").contains("SECRET_TOKEN"));
        assert!(!format!("{record:?}").contains("/private"));
    }

    #[test]
    fn a_different_terminal_action_never_rebinds_the_request() {
        let mut record = observation();
        record.action_key = Some(action('a'));
        record.manifest_key = Some(manifest('b'));
        observe_reply(
            &mut record,
            &json!({
                "decision": "served",
                "action_key": action('c'),
                "manifest_key": manifest('d'),
                "compiler_skip_authorized": true,
            })
            .to_string(),
            true,
        );
        assert_eq!(record.outcome.as_deref(), Some("unknown"));
        assert_eq!(
            record.reason_code.as_deref(),
            Some("terminal-identity-mismatch")
        );
        assert_eq!(record.action_key.as_deref(), Some(action('a').as_str()));
        assert_eq!(record.manifest_key.as_deref(), Some(manifest('b').as_str()));
        assert_eq!(record.compiler_skip_authorized, None);
        assert_eq!(record.materialization_succeeded, None);
    }
}
