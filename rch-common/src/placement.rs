//! Canonical placement / visibility / strict-remote controls
//! (bd-session-history-remediation-ocv9i.13.5).
//!
//! The complete session-history analysis kept turning up agents reaching for
//! folklore knobs — `RCH_WORKER`, `RCH_VISIBILITY`, `RCH_QUEUE_WHEN_BUSY`,
//! `RCH_FORCE_REMOTE`, `RCH_REQUIRE_REMOTE`, daemon wait timeouts, and
//! worker-scoped target dirs — to compensate for opaque selection and proof
//! semantics. Those controls were read in a dozen different places, some were
//! *silently ignored* (`RCH_FORCE_REMOTE` had no effect in the hook path), and
//! none of them were surfaced back to the agent so it could tell what RCH
//! actually did.
//!
//! This module is the single source of truth that makes them first-class:
//!
//! * [`placement_controls`] — the canonical registry (name, aliases, value
//!   semantics) consumed by `rch capabilities` so the knobs are discoverable.
//! * [`resolve_placement`] — a *pure* env → [`PlacementPlan`] resolver. It is
//!   deterministic (takes a getter closure rather than touching the process
//!   environment) and it never silently drops a control: an unrecognized value
//!   or a superseded alias becomes a [`ControlDiagnostic`] rather than a quiet
//!   no-op.
//! * [`StrictRemotePolicy`] — the canonical force-vs-require distinction, the
//!   single fix for the most-confused pair of knobs. `RCH_FORCE_REMOTE` means
//!   *always attempt offload but still fail open*; `RCH_REQUIRE_REMOTE` means
//!   *fail closed — refuse local fallback* (proof mode).
//! * [`evaluate_requested_worker`] — a pure admissibility evaluator. A
//!   requested worker that is unavailable, admin-disabled, bypassed,
//!   wrong-platform, missing a runtime, project-excluded, or full yields a
//!   structured refusal keyed to the stable [`IncidentReasonCode`] taxonomy
//!   plus a concrete next action — never a silent swap to a different worker.
//!
//! Everything here is clock-free and I/O-free so it is cheap on the hook hot
//! path and exhaustively unit-testable.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::incident::{ControlState, IncidentReasonCode};
use crate::schema_versions::{SchemaComponent, current_version};
use crate::types::{WorkerSelectionDiagnostic, WorkerSelectionDiagnosticDecision};

/// Reason code of a worker that rchd keeps for an older waiting build. For any
/// other build that is a wait for capacity, never a project conflict.
pub const HELD_FOR_OLDER_BUILD: &str = "queue.held_for_older_build";

// ---------------------------------------------------------------------------
// Canonical control vocabulary
// ---------------------------------------------------------------------------

/// Strict-remote / proof policy, resolved from the env precedence
/// `RCH_REQUIRE_REMOTE` > `RCH_FORCE_REMOTE`.
///
/// These two knobs were the most conflated pair in the session evidence, so the
/// distinction is encoded in the type rather than left to prose:
///
/// * [`Off`](Self::Off) — heuristics decide; local fallback is allowed.
/// * [`ForceRemote`](Self::ForceRemote) — always *attempt* offload (bypass the
///   `min_local_time` / speedup gating) but still **fail open** to local if no
///   worker can take it.
/// * [`RequireRemote`](Self::RequireRemote) — **fail closed**: refuse local
///   fallback entirely (proof mode). Implies the force-remote intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StrictRemotePolicy {
    /// Heuristics decide; local fallback allowed.
    #[default]
    Off,
    /// Always attempt offload, but fail open to local.
    ForceRemote,
    /// Fail closed: never fall back to local (proof mode).
    RequireRemote,
}

impl StrictRemotePolicy {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            StrictRemotePolicy::Off => "off",
            StrictRemotePolicy::ForceRemote => "force_remote",
            StrictRemotePolicy::RequireRemote => "require_remote",
        }
    }

    /// True when local fallback is refused (proof mode).
    #[must_use]
    pub fn fail_closed(self) -> bool {
        matches!(self, StrictRemotePolicy::RequireRemote)
    }

    /// True when offload should always be attempted (force or require),
    /// bypassing the local-runtime / speedup heuristics.
    #[must_use]
    pub fn forces_offload(self) -> bool {
        matches!(
            self,
            StrictRemotePolicy::ForceRemote | StrictRemotePolicy::RequireRemote
        )
    }
}

/// Queue-when-busy policy. Defaults to enabled (the daemon may hold a request
/// for a worker rather than immediately falling back to local).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueuePolicy {
    /// Wait for a worker to free up (default).
    #[default]
    QueueWhenBusy,
    /// Never queue; fall back to local immediately when workers are busy.
    NoQueue,
}

impl QueuePolicy {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            QueuePolicy::QueueWhenBusy => "queue_when_busy",
            QueuePolicy::NoQueue => "no_queue",
        }
    }

    /// True when the request should wait for a worker.
    #[must_use]
    pub fn waits(self) -> bool {
        matches!(self, QueuePolicy::QueueWhenBusy)
    }
}

/// Hook output visibility. `default` means "no explicit override; use config".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityMode {
    /// No explicit env override — defer to config.
    #[default]
    Default,
    /// Suppress hook output.
    None,
    /// One-line summary.
    Summary,
    /// Verbose per-step output.
    Verbose,
}

impl VisibilityMode {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            VisibilityMode::Default => "default",
            VisibilityMode::None => "none",
            VisibilityMode::Summary => "summary",
            VisibilityMode::Verbose => "verbose",
        }
    }

    /// Parse a canonical `RCH_VISIBILITY` value (`none` / `summary` /
    /// `verbose`). Returns `None` for unrecognized values so the caller can
    /// raise a diagnostic instead of silently ignoring it.
    fn parse(value: &str) -> Option<VisibilityMode> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "quiet" => Some(VisibilityMode::None),
            "summary" => Some(VisibilityMode::Summary),
            "verbose" => Some(VisibilityMode::Verbose),
            _ => None,
        }
    }
}

/// Worker-scoped target-dir policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetDirPolicy {
    /// Pooled, reuse-friendly remote target dir (default).
    #[default]
    Pooled,
    /// Legacy unique-per-job remote target dir (`RCH_DISABLE_TARGET_REUSE`).
    PerJob,
    /// Caller pinned a worker-scoped `CARGO_TARGET_DIR`.
    WorkerScoped,
}

impl TargetDirPolicy {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            TargetDirPolicy::Pooled => "pooled",
            TargetDirPolicy::PerJob => "per_job",
            TargetDirPolicy::WorkerScoped => "worker_scoped",
        }
    }
}

// ---------------------------------------------------------------------------
// Control registry (capabilities discovery)
// ---------------------------------------------------------------------------

/// The category a control belongs to, for grouping in discovery surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    /// Worker placement / selection.
    Placement,
    /// Strict-remote / proof policy.
    StrictRemote,
    /// Queue-when-busy policy.
    Queue,
    /// Daemon wait timeout.
    WaitTimeout,
    /// Output visibility.
    Visibility,
    /// Worker-scoped target dir.
    TargetDir,
    /// Requested execution profile.
    Profile,
    /// Self-healing master switch.
    SelfHealing,
}

/// A single canonical control: its primary env var, accepted aliases, the
/// equivalent CLI flag (if any), and human/agent-facing value semantics. This
/// is the registry `rch capabilities` renders so agents stop discovering knobs
/// by folklore.
#[derive(Debug, Clone, Copy)]
pub struct PlacementControl {
    /// Canonical environment variable name.
    pub canonical_env: &'static str,
    /// Accepted aliases (documented, mapped to the canonical control).
    pub aliases: &'static [&'static str],
    /// Equivalent CLI flag, when one exists.
    pub flag: Option<&'static str>,
    /// Which family the control belongs to.
    pub kind: ControlKind,
    /// Accepted value form (e.g. `worker id`, `0|1`, `secs`).
    pub value_form: &'static str,
    /// One-line description of the effect.
    pub description: &'static str,
}

/// The canonical placement/visibility/strict/queue/wait control registry.
///
/// Adding a knob here is the *only* place it needs to be declared for discovery
/// — `rch capabilities` derives its env-var list from this slice.
#[must_use]
pub fn placement_controls() -> &'static [PlacementControl] {
    const CONTROLS: &[PlacementControl] = &[
        PlacementControl {
            canonical_env: "RCH_WORKER",
            aliases: &["RCH_WORKERS"],
            flag: None,
            kind: ControlKind::Placement,
            value_form: "worker-id[,worker-id...]",
            description: "Request specific worker(s) by id. Still passes capability/admission \
                          checks; an inadmissible requested worker is refused with a reason code.",
        },
        PlacementControl {
            canonical_env: "RCH_PRESET",
            aliases: &[],
            flag: None,
            kind: ControlKind::Profile,
            value_form: "profile-name",
            description: "Request a named execution profile (recorded as requested_profile).",
        },
        PlacementControl {
            canonical_env: "RCH_REQUIRE_REMOTE",
            aliases: &[],
            flag: None,
            kind: ControlKind::StrictRemote,
            value_form: "0|1",
            description: "Fail closed: refuse local fallback (proof mode). Takes precedence over \
                          RCH_FORCE_REMOTE.",
        },
        PlacementControl {
            canonical_env: "RCH_FORCE_REMOTE",
            aliases: &[],
            flag: None,
            kind: ControlKind::StrictRemote,
            value_form: "0|1",
            description: "Always attempt offload (bypass local-time/speedup gating) but still \
                          fail open to local. Distinct from RCH_REQUIRE_REMOTE.",
        },
        PlacementControl {
            canonical_env: "RCH_QUEUE_WHEN_BUSY",
            aliases: &[],
            flag: None,
            kind: ControlKind::Queue,
            value_form: "0|1 (default 1)",
            description: "Wait for a busy worker instead of immediately falling back to local. \
                          Set 0 to disable queueing.",
        },
        PlacementControl {
            canonical_env: "RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS",
            aliases: &["RCH_DAEMON_RESPONSE_TIMEOUT_SECS"],
            flag: None,
            kind: ControlKind::WaitTimeout,
            value_form: "secs (>0)",
            description: "Client deadline for queued selection. A wait-specific override lets a \
                          queued compilation request up to 24 hours. A valid global response \
                          timeout takes precedence and uses the standard queue cap.",
        },
        PlacementControl {
            canonical_env: "RCH_VISIBILITY",
            aliases: &["RCH_QUIET", "RCH_VERBOSE"],
            flag: None,
            kind: ControlKind::Visibility,
            value_form: "none|summary|verbose",
            description: "Hook output verbosity. RCH_QUIET=>none, RCH_VERBOSE=>verbose.",
        },
        PlacementControl {
            canonical_env: "RCH_DISABLE_TARGET_REUSE",
            aliases: &[],
            flag: None,
            kind: ControlKind::TargetDir,
            value_form: "0|1",
            description: "Use a legacy unique-per-job remote target dir instead of the pooled, \
                          reuse-friendly dir.",
        },
        PlacementControl {
            canonical_env: "RCH_NO_SELF_HEALING",
            aliases: &[],
            flag: Some("--no-self-healing"),
            kind: ControlKind::SelfHealing,
            value_form: "0|1",
            description: "Master switch disabling hook->daemon autostart and daemon hook install.",
        },
    ];
    CONTROLS
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// Severity of a control diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlDiagnosticLevel {
    /// Informational (e.g. an alias was canonicalized).
    Info,
    /// The value could not be applied as written and a fallback was used.
    Warning,
}

/// A single diagnostic explaining how a control was interpreted. The whole
/// point: a knob that cannot be applied as written is *reported*, never
/// silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlDiagnostic {
    /// Canonical control this diagnostic concerns.
    pub control: String,
    /// Severity.
    pub level: ControlDiagnosticLevel,
    /// What happened / what to do.
    pub message: String,
}

impl ControlDiagnostic {
    fn info(control: &str, message: impl Into<String>) -> Self {
        Self {
            control: control.to_string(),
            level: ControlDiagnosticLevel::Info,
            message: message.into(),
        }
    }

    fn warning(control: &str, message: impl Into<String>) -> Self {
        Self {
            control: control.to_string(),
            level: ControlDiagnosticLevel::Warning,
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Requested-worker admissibility
// ---------------------------------------------------------------------------

/// Outcome class for an explicitly requested worker. Every non-`Honored`
/// variant is a *structured refusal*: the requested worker is not silently
/// swapped for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestedWorkerStatus {
    /// No worker was explicitly requested.
    NotRequested,
    /// A worker was requested but has not yet been evaluated against the fleet.
    Requested,
    /// The requested worker is admissible and was honored.
    Honored,
    /// The requested worker is unknown/unreachable/drained.
    Unavailable,
    /// The requested worker was disabled by an operator.
    AdminDisabled,
    /// The requested worker is in transient quarantine (temporary bypass).
    TemporarilyBypassed,
    /// The requested worker's OS/arch does not match the build target.
    WrongPlatform,
    /// The requested worker lacks the required runtime/toolchain/target.
    MissingRuntime,
    /// The requested worker is excluded because it already runs this project.
    ProjectExcluded,
    /// The requested worker has no free slots for this request.
    NoFreeSlots,
    /// The request exceeds the worker's configured capacity, even when idle.
    InsufficientCapacity,
}

impl RequestedWorkerStatus {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RequestedWorkerStatus::NotRequested => "not_requested",
            RequestedWorkerStatus::Requested => "requested",
            RequestedWorkerStatus::Honored => "honored",
            RequestedWorkerStatus::Unavailable => "unavailable",
            RequestedWorkerStatus::AdminDisabled => "admin_disabled",
            RequestedWorkerStatus::TemporarilyBypassed => "temporarily_bypassed",
            RequestedWorkerStatus::WrongPlatform => "wrong_platform",
            RequestedWorkerStatus::MissingRuntime => "missing_runtime",
            RequestedWorkerStatus::ProjectExcluded => "project_excluded",
            RequestedWorkerStatus::NoFreeSlots => "no_free_slots",
            RequestedWorkerStatus::InsufficientCapacity => "insufficient_capacity",
        }
    }

    /// True when the request was refused (a worker was named but cannot be used
    /// as asked).
    #[must_use]
    pub fn is_refusal(self) -> bool {
        !matches!(
            self,
            RequestedWorkerStatus::NotRequested
                | RequestedWorkerStatus::Requested
                | RequestedWorkerStatus::Honored
        )
    }
}

/// The facts an evaluator needs about an explicitly requested worker. The hook
/// fills these from the daemon's per-worker selection diagnostics; tests fill
/// them directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedWorkerFacts {
    /// The requested worker id (empty/none means "no request").
    pub requested: Option<String>,
    /// Whether the worker is a known, configured worker.
    pub exists: bool,
    /// Operator explicitly disabled this worker.
    pub admin_disabled: bool,
    /// Worker is draining or drained (out of service by operator intent).
    pub draining_or_drained: bool,
    /// Worker is reachable / responding.
    pub reachable: bool,
    /// Worker is in transient quarantine (temporary bypass).
    pub temporarily_bypassed: bool,
    /// Worker OS/arch matches the build target.
    pub platform_matches: bool,
    /// Worker has the required runtime/toolchain/target.
    pub has_required_runtime: bool,
    /// Worker already runs this project (active-project exclusion).
    pub project_excluded: bool,
    /// The request is not known to exceed configured capacity. Older daemons
    /// only report effective capacity, which cannot prove this ceiling.
    pub has_total_capacity: bool,
    /// Worker has enough free slots for the request.
    pub has_free_slots: bool,
    /// Estimated core count for the request (the `-j` lever the reader can lower).
    /// Retained so a capacity refusal can name the concrete numbers that collided
    /// and the exact `-j` value that would fit (rch#35).
    pub estimated_cores: u32,
    /// Configured slots when supplied by the daemon, otherwise effective slots.
    pub total_slots: u32,
    /// Admission is waiting only for CPU or disk capacity to recover.
    pub capacity_wait: bool,
    /// The request already waited in the queue until its limit.
    pub queue_wait_ended: bool,
    /// Stable incident class for a remaining selector denial, if any.
    pub admission_denial_code: Option<IncidentReasonCode>,
    /// Human-readable selector reason for a remaining admission denial.
    pub admission_denial_reason: Option<String>,
    /// Whether the remaining denial can recover without changing the request
    /// or worker configuration.
    pub admission_denial_retryable: bool,
}

impl RequestedWorkerFacts {
    /// Facts for "no worker requested".
    #[must_use]
    pub fn none() -> Self {
        Self {
            requested: None,
            exists: false,
            admin_disabled: false,
            draining_or_drained: false,
            reachable: true,
            temporarily_bypassed: false,
            platform_matches: true,
            has_required_runtime: true,
            project_excluded: false,
            has_total_capacity: true,
            has_free_slots: true,
            estimated_cores: 0,
            total_slots: 0,
            capacity_wait: false,
            queue_wait_ended: false,
            admission_denial_code: None,
            admission_denial_reason: None,
            admission_denial_retryable: false,
        }
    }

    /// Facts for a fully admissible requested worker (test/clarity helper).
    #[must_use]
    pub fn admissible(id: impl Into<String>) -> Self {
        Self {
            requested: Some(id.into()),
            exists: true,
            ..Self::none()
        }
    }

    /// Build canonical requested-worker facts from daemon selection diagnostics.
    #[must_use]
    pub fn from_diagnostic(
        requested: impl Into<String>,
        worker: &WorkerSelectionDiagnostic,
    ) -> Self {
        let toolchain_inadmissible = worker
            .reason_codes
            .iter()
            .any(|code| code.starts_with("toolchain.") || code.starts_with("tool."));
        let denied = worker.final_decision == WorkerSelectionDiagnosticDecision::Deny;
        // A separate denial must not become busy just because the worker also
        // has no free CPU slots. Only entirely capacity-related denials wait.
        let capacity_wait = denied
            && worker.reason_codes.len() == 1
            && worker.reason_codes.iter().all(|code| {
                matches!(
                    code.as_str(),
                    "slots.insufficient"
                        | "slots.request_exceeds_capacity"
                        | "disk_headroom_reserved"
                        | "disk_headroom_awaiting_probe"
                        | HELD_FOR_OLDER_BUILD
                )
            });
        let admission_denial_code =
            (denied && !capacity_wait).then(|| {
                if worker.reason_codes.iter().any(|code| {
                    matches!(code.as_str(), "pressure.critical" | "pressure.disk_floor")
                }) {
                    IncidentReasonCode::CriticalPressure
                } else if worker
                    .reason_codes
                    .iter()
                    .any(|code| code == "active_project_exclusion")
                {
                    IncidentReasonCode::ActiveProjectExclusion
                } else if worker.reason_codes.iter().any(|code| {
                    code.starts_with("topology.")
                        || code.starts_with("preflight.")
                        || code.starts_with("memory.")
                        || code.starts_with("convergence.")
                        || code.starts_with("reliability.")
                }) {
                    IncidentReasonCode::HardPreflight
                } else {
                    IncidentReasonCode::NoAdmissibleWorkers
                }
            });
        Self {
            requested: Some(requested.into()),
            exists: true,
            admin_disabled: worker.status.eq_ignore_ascii_case("disabled"),
            draining_or_drained: worker.status.to_ascii_lowercase().contains("drain"),
            reachable: !worker.status.eq_ignore_ascii_case("unreachable"),
            temporarily_bypassed: worker.circuit_state.eq_ignore_ascii_case("open")
                || worker.status.to_ascii_lowercase().contains("bypass"),
            platform_matches: !worker.reason_codes.iter().any(|code| {
                code.starts_with("os.") || code.contains("os_arch") || code.contains("platform")
            }),
            has_required_runtime: worker.runtime_available && !toolchain_inadmissible,
            project_excluded: worker.active_project_excluded,
            has_total_capacity: worker
                .configured_total_slots
                .is_none_or(|total| total >= worker.estimated_cores),
            has_free_slots: worker.available_slots >= worker.estimated_cores,
            estimated_cores: worker.estimated_cores,
            total_slots: worker.configured_total_slots.unwrap_or(worker.total_slots),
            capacity_wait,
            queue_wait_ended: false,
            admission_denial_code,
            admission_denial_reason: denied.then(|| worker.final_reason.clone()),
            // Retry known transient gates, including ambiguous toolchain probe
            // failures. Structural or unknown denials require diagnosis.
            admission_denial_retryable: !worker.reason_codes.is_empty()
                && worker.reason_codes.iter().all(|code| {
                    matches!(
                        code.as_str(),
                        "slots.insufficient"
                            | "slots.request_exceeds_capacity"
                            | "disk_headroom_reserved"
                            | "disk_headroom_awaiting_probe"
                            | "disk_headroom_unknown"
                            | "disk_headroom_stale"
                            | "disk_headroom_insufficient"
                            | HELD_FOR_OLDER_BUILD
                            | "active_project_exclusion"
                            | "project.lanes_full"
                            | "worker.circuit_open"
                            | "worker.half_open_no_probe_budget"
                            | "pressure.critical"
                            | "pressure.disk_floor"
                            | "memory.insufficient"
                            | "preflight.high_load"
                            | "preflight.low_disk"
                            | "toolchain.preflight_failed"
                            | "convergence.in_progress"
                            | "convergence.failed"
                            | "convergence.stale"
                            | "convergence.drifting"
                            | "reliability.quarantined"
                            | "health.below_min_success_rate"
                            | "health.below_fallback_min_success_rate"
                    )
                }),
        }
    }
}

/// The structured result of evaluating a requested worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestedWorkerOutcome {
    /// Outcome class.
    pub status: RequestedWorkerStatus,
    /// Stable incident reason code (`RCH-Innn`) for a refusal, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Concrete next action for the agent on a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    /// Whether retrying the unchanged request can succeed. Absent for a
    /// non-refusal or a payload written before retry classification existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

impl RequestedWorkerOutcome {
    /// Outcome for "no worker requested".
    #[must_use]
    pub fn not_requested() -> Self {
        Self {
            status: RequestedWorkerStatus::NotRequested,
            reason_code: None,
            next_action: None,
            retryable: None,
        }
    }

    /// Outcome for "requested, pending fleet evaluation".
    #[must_use]
    pub fn requested() -> Self {
        Self {
            status: RequestedWorkerStatus::Requested,
            reason_code: None,
            next_action: None,
            retryable: None,
        }
    }

    /// Summarize a refused worker allow-set without letting a permanent member
    /// hide another member that can recover. Missing retry evidence remains
    /// unknown unless any member is known to be retryable.
    #[must_use]
    pub fn for_requested_set(
        outcomes: &[Self],
        preferred_status: Option<RequestedWorkerStatus>,
    ) -> Self {
        let retryable = if outcomes
            .iter()
            .any(|outcome| outcome.retryable == Some(true))
        {
            Some(true)
        } else if outcomes
            .iter()
            .all(|outcome| outcome.status.is_refusal() && outcome.retryable == Some(false))
        {
            Some(false)
        } else {
            None
        };
        let selected = preferred_status
            .and_then(|status| {
                outcomes.iter().find(|outcome| {
                    outcome.status == status
                        && (retryable != Some(true) || outcome.retryable == Some(true))
                })
            })
            .or_else(|| {
                outcomes
                    .iter()
                    .find(|outcome| outcome.retryable == Some(true))
            })
            .or_else(|| outcomes.iter().find(|outcome| outcome.status.is_refusal()));
        match selected {
            Some(outcome) => {
                let mut outcome = outcome.clone();
                outcome.retryable = retryable;
                outcome
            }
            None => Self::requested(),
        }
    }

    fn honored() -> Self {
        Self {
            status: RequestedWorkerStatus::Honored,
            reason_code: None,
            next_action: None,
            retryable: None,
        }
    }

    fn refused(
        status: RequestedWorkerStatus,
        code: IncidentReasonCode,
        retryable: bool,
        next_action: impl Into<String>,
    ) -> Self {
        Self {
            status,
            reason_code: Some(code.code().to_string()),
            next_action: Some(next_action.into()),
            retryable: Some(retryable),
        }
    }
}

/// The way out of every requested-worker refusal besides waiting or fixing the
/// worker. A request is an allow-set that is never rerouted, so naming a
/// different worker only moves the pin: agents told to "request another
/// worker" stayed pinned, and 702 of 880 failed builds on one dispatcher in
/// 24 h were pinned, 668 to a single full worker (bd-guqxl).
pub const DROP_WORKER_REQUEST: &str = "drop the worker request (RCH_WORKER, --worker or \
     [routing] preferred_workers) so rch places the build on any admissible worker";

/// Evaluate an explicitly requested worker against the fleet facts.
///
/// The order is most-specific-first so the *primary* reason a worker cannot be
/// used is the one reported. Each refusal maps to a stable
/// [`IncidentReasonCode`] and carries a concrete next action — the request is
/// never silently rerouted to a different worker.
#[must_use]
pub fn evaluate_requested_worker(facts: &RequestedWorkerFacts) -> RequestedWorkerOutcome {
    let Some(id) = facts.requested.as_deref().filter(|s| !s.trim().is_empty()) else {
        return RequestedWorkerOutcome::not_requested();
    };

    if !facts.exists {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::Unavailable,
            IncidentReasonCode::NoAdmissibleWorkers,
            false,
            format!(
                "'{id}' is not a configured worker; run `rch workers list` to see valid ids, or {DROP_WORKER_REQUEST}"
            ),
        );
    }
    if facts.admin_disabled {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::AdminDisabled,
            IncidentReasonCode::NoAdmissibleWorkers,
            false,
            format!(
                "'{id}' is operator-disabled; {DROP_WORKER_REQUEST}. Re-enabling it (`rch workers enable {id}`) is the operator's decision"
            ),
        );
    }
    if !facts.has_total_capacity {
        // A known configured ceiling cannot recover when transient lifecycle,
        // pressure, or project gates clear. Report it before those waits.
        // Name the exact `-j` value that fits (rch#35).
        let next_action = if facts.total_slots == 0 {
            format!(
                "'{id}' has zero configured slots; {DROP_WORKER_REQUEST}, or ask the operator to configure capacity"
            )
        } else if facts.estimated_cores > 0 {
            format!(
                "'{id}' has {total} total slot(s) but the request is estimated at {cores} core(s); \
                 pass -j {total} (or fewer), or {DROP_WORKER_REQUEST}",
                total = facts.total_slots,
                cores = facts.estimated_cores,
            )
        } else {
            format!(
                "'{id}' cannot fit the requested core count; lower the request (-j) or {DROP_WORKER_REQUEST}"
            )
        };
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::InsufficientCapacity,
            IncidentReasonCode::NoAdmissibleWorkers,
            false,
            next_action,
        );
    }
    if facts.draining_or_drained {
        // A drain closes the worker to every new job, a pinned one included
        // (GH #156), so say so rather than leave "wait for it to return" to
        // read as a transient outage.
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::Unavailable,
            IncidentReasonCode::NoAdmissibleWorkers,
            true,
            format!(
                "'{id}' is draining: a drained worker takes no new job, including one that \
                 requests it by name; wait for an operator to reopen it (`rch workers enable \
                 {id}`) or {DROP_WORKER_REQUEST}"
            ),
        );
    }
    if !facts.reachable {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::Unavailable,
            IncidentReasonCode::NoAdmissibleWorkers,
            true,
            format!("'{id}' is unreachable; wait for it to return or {DROP_WORKER_REQUEST}"),
        );
    }
    if facts.temporarily_bypassed {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::TemporarilyBypassed,
            IncidentReasonCode::CircuitOpen,
            true,
            format!(
                "'{id}' is in transient quarantine; wait for auto-rejoin or {DROP_WORKER_REQUEST}"
            ),
        );
    }
    let denial_detail = facts
        .admission_denial_reason
        .as_deref()
        .map(|reason| format!(" ({reason})"))
        .unwrap_or_default();
    if !facts.platform_matches {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::WrongPlatform,
            IncidentReasonCode::OsArchMismatch,
            false,
            format!(
                "'{id}' OS/arch does not match the build target{denial_detail}; {DROP_WORKER_REQUEST}"
            ),
        );
    }
    if !facts.has_required_runtime {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::MissingRuntime,
            IncidentReasonCode::MissingRuntimeToolchainTarget,
            facts.admission_denial_retryable,
            format!(
                "'{id}' cannot provide the required runtime/toolchain/target{denial_detail}; run `rch diagnose -- <command>`, install missing tools, or {DROP_WORKER_REQUEST}"
            ),
        );
    }
    // Keep a non-capacity denial ahead of incidental slot/project facts.
    if let Some(code) = facts.admission_denial_code {
        let reason = facts
            .admission_denial_reason
            .as_deref()
            .unwrap_or("worker admission denied");
        let next_action = match code {
            IncidentReasonCode::CriticalPressure => format!(
                "'{id}' failed admission under critical pressure ({reason}); remediate worker pressure or {DROP_WORKER_REQUEST}"
            ),
            IncidentReasonCode::HardPreflight => format!(
                "'{id}' failed a preflight ({reason}); run `rch diagnose -- <command>`, remediate the preflight, or {DROP_WORKER_REQUEST}"
            ),
            IncidentReasonCode::ActiveProjectExclusion if facts.admission_denial_retryable => {
                format!(
                    "'{id}' already runs this project ({reason}); wait for it to finish or {DROP_WORKER_REQUEST}"
                )
            }
            IncidentReasonCode::ActiveProjectExclusion => format!(
                "'{id}' cannot accept this project ({reason}); resolve the project exclusion or {DROP_WORKER_REQUEST}"
            ),
            _ => format!(
                "'{id}' failed worker admission ({reason}); run `rch diagnose -- <command>` or {DROP_WORKER_REQUEST}"
            ),
        };
        return RequestedWorkerOutcome::refused(
            if code == IncidentReasonCode::ActiveProjectExclusion {
                RequestedWorkerStatus::ProjectExcluded
            } else {
                RequestedWorkerStatus::Unavailable
            },
            code,
            facts.admission_denial_retryable,
            next_action,
        );
    }
    if facts.project_excluded {
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::ProjectExcluded,
            IncidentReasonCode::ActiveProjectExclusion,
            true,
            format!(
                "'{id}' already runs this project (active-project exclusion); wait for it to finish or {DROP_WORKER_REQUEST}"
            ),
        );
    }
    if !facts.has_free_slots || facts.capacity_wait {
        // A request that waited its full time must not hear that it should wait.
        let queue = if facts.queue_wait_ended {
            ""
        } else {
            "queue with RCH_QUEUE_WHEN_BUSY=1 or "
        };
        return RequestedWorkerOutcome::refused(
            RequestedWorkerStatus::NoFreeSlots,
            IncidentReasonCode::InsufficientSlots,
            true,
            format!(
                "'{id}' has insufficient usable capacity right now{denial_detail}; {queue}{DROP_WORKER_REQUEST}"
            ),
        );
    }
    RequestedWorkerOutcome::honored()
}

// ---------------------------------------------------------------------------
// The resolved plan
// ---------------------------------------------------------------------------

/// The canonical, agent-facing resolution of all placement controls for a
/// single request. Field names are exactly the explicit-control surface the
/// session-history report asked to be made first-class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlacementPlan {
    /// Schema version (`SchemaComponent::PlacementPlan`).
    pub schema_version: String,
    /// Worker(s) the caller explicitly requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_worker: Option<String>,
    /// Requested execution profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_profile: Option<String>,
    /// The worker actually selected (filled once selection runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_worker: Option<String>,
    /// Strict-remote / proof policy.
    pub strict_remote_policy: StrictRemotePolicy,
    /// Queue-when-busy policy.
    pub queue_policy: QueuePolicy,
    /// Output visibility mode.
    pub visibility_mode: VisibilityMode,
    /// Resolved wait timeout in milliseconds, when explicitly set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_timeout_ms: Option<u64>,
    /// Worker-scoped target-dir policy.
    pub target_dir_policy: TargetDirPolicy,
    /// Requested-worker admissibility outcome.
    pub requested_worker_outcome: RequestedWorkerOutcome,
    /// How each control was interpreted (superseded aliases, bad values, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ControlDiagnostic>,
}

impl PlacementPlan {
    /// The current placement-plan schema version.
    #[must_use]
    pub fn schema_version() -> &'static str {
        current_version(SchemaComponent::PlacementPlan)
    }

    /// Record the worker selection finally honored.
    #[must_use]
    pub fn with_effective_worker(mut self, worker: Option<String>) -> Self {
        self.effective_worker = worker;
        self
    }

    /// Replace the requested-worker outcome (after fleet evaluation).
    #[must_use]
    pub fn with_requested_worker_outcome(mut self, outcome: RequestedWorkerOutcome) -> Self {
        self.requested_worker_outcome = outcome;
        self
    }

    /// Bridge to the sparse [`ControlState`] embedded in incident events: only
    /// explicitly-set / non-default fields are carried, matching the
    /// incident-ledger convention of recording *why* a build was steered.
    #[must_use]
    pub fn control_state(&self) -> ControlState {
        ControlState {
            requested_worker: self.requested_worker.clone(),
            requested_profile: self.requested_profile.clone(),
            strict_remote_policy: self.strict_remote_policy != StrictRemotePolicy::Off,
            queue_policy: (self.queue_policy != QueuePolicy::default())
                .then(|| self.queue_policy.as_str().to_string()),
            visibility_mode: (self.visibility_mode != VisibilityMode::Default)
                .then(|| self.visibility_mode.as_str().to_string()),
            wait_timeout_ms: self.wait_timeout_ms,
            target_dir_policy: (self.target_dir_policy != TargetDirPolicy::default())
                .then(|| self.target_dir_policy.as_str().to_string()),
        }
    }
}

/// Repo-standard env truthiness (`1`/`true`/`yes`/`on`/`enabled`).
///
/// Public because it IS the repo standard: every surface that reads a boolean
/// environment variable must agree on what `RCH_FOO=0` means, and the way that
/// agreement breaks is two modules each spelling it out for themselves
/// (bd-e92eh was exactly that shape for `RCH_JSON`).
#[must_use]
pub fn env_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "enabled"
    )
}

/// Repo-standard env falsiness for default-enabled flags
/// (`0`/`false`/`no`/`off`/`disabled`).
fn env_falsy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off" | "disabled"
    )
}

/// Resolve every placement control from the environment into a single
/// [`PlacementPlan`].
///
/// `get` is the environment accessor — `|k| std::env::var(k).ok()` in the hook,
/// a map lookup in tests. The function is otherwise pure: no clock, no I/O, no
/// global state. It never silently drops a control; anything it cannot apply as
/// written becomes a [`ControlDiagnostic`].
///
/// The returned plan has no `effective_worker` (selection has not run yet) and a
/// `requested_worker_outcome` of `NotRequested`/`Requested`; callers refine both
/// once the daemon answers.
pub fn resolve_placement<F>(get: F) -> PlacementPlan
where
    F: Fn(&str) -> Option<String>,
{
    let mut diagnostics = Vec::new();

    // --- requested worker(s): RCH_WORKER (canonical) + RCH_WORKERS (alias) ---
    let worker_primary = get("RCH_WORKER").filter(|v| !v.trim().is_empty());
    let worker_alias = get("RCH_WORKERS").filter(|v| !v.trim().is_empty());
    let requested_worker = match (&worker_primary, &worker_alias) {
        (Some(p), Some(a)) => {
            diagnostics.push(ControlDiagnostic::info(
                "RCH_WORKER",
                "RCH_WORKER and its alias RCH_WORKERS are both set; merging both into the requested set",
            ));
            Some(merge_worker_lists(p, a))
        }
        (Some(p), None) => Some(p.trim().to_string()),
        (None, Some(a)) => {
            diagnostics.push(ControlDiagnostic::info(
                "RCH_WORKERS",
                "RCH_WORKERS is an alias for the canonical RCH_WORKER",
            ));
            Some(a.trim().to_string())
        }
        (None, None) => None,
    };

    // --- requested profile: RCH_PRESET ---
    let requested_profile = get("RCH_PRESET").filter(|v| !v.trim().is_empty());

    // --- strict remote: RCH_REQUIRE_REMOTE > RCH_FORCE_REMOTE ---
    let require_remote = get("RCH_REQUIRE_REMOTE").is_some_and(|v| env_truthy(&v));
    let force_remote = get("RCH_FORCE_REMOTE").is_some_and(|v| env_truthy(&v));
    let strict_remote_policy = if require_remote {
        if force_remote {
            diagnostics.push(ControlDiagnostic::info(
                "RCH_REQUIRE_REMOTE",
                "RCH_REQUIRE_REMOTE (fail-closed) supersedes RCH_FORCE_REMOTE (fail-open)",
            ));
        }
        StrictRemotePolicy::RequireRemote
    } else if force_remote {
        StrictRemotePolicy::ForceRemote
    } else {
        StrictRemotePolicy::Off
    };

    // --- queue-when-busy: default enabled ---
    let queue_policy = match get("RCH_QUEUE_WHEN_BUSY") {
        None => QueuePolicy::QueueWhenBusy,
        Some(v) if env_falsy(&v) => QueuePolicy::NoQueue,
        Some(v) if env_truthy(&v) || v.trim().is_empty() => QueuePolicy::QueueWhenBusy,
        Some(v) => {
            diagnostics.push(ControlDiagnostic::warning(
                "RCH_QUEUE_WHEN_BUSY",
                format!("unrecognized value {v:?}; interpreted as enabled (queue_when_busy)"),
            ));
            QueuePolicy::QueueWhenBusy
        }
    };

    // --- wait timeout: RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS (alias _RESPONSE_) ---
    let (wait_timeout_ms, wait_diag) = resolve_wait_timeout(&get);
    diagnostics.extend(wait_diag);

    // --- visibility: RCH_VISIBILITY (canonical), RCH_QUIET / RCH_VERBOSE aliases ---
    let (visibility_mode, vis_diag) = resolve_visibility(&get);
    diagnostics.extend(vis_diag);

    // --- target dir policy ---
    let target_dir_policy = if get("RCH_DISABLE_TARGET_REUSE").is_some_and(|v| env_truthy(&v)) {
        TargetDirPolicy::PerJob
    } else if get("CARGO_TARGET_DIR")
        .map(|v| v.contains(".rch-target") || v.contains("rch-worker"))
        .unwrap_or(false)
    {
        TargetDirPolicy::WorkerScoped
    } else {
        TargetDirPolicy::Pooled
    };

    let requested_worker_outcome = if requested_worker.is_some() {
        RequestedWorkerOutcome::requested()
    } else {
        RequestedWorkerOutcome::not_requested()
    };

    PlacementPlan {
        schema_version: PlacementPlan::schema_version().to_string(),
        requested_worker,
        requested_profile: requested_profile.map(|v| v.trim().to_string()),
        effective_worker: None,
        strict_remote_policy,
        queue_policy,
        visibility_mode,
        wait_timeout_ms,
        target_dir_policy,
        requested_worker_outcome,
        diagnostics,
    }
}

/// Resolve placement with the box-level role applied BENEATH the
/// per-call environment (bd-wywsj): role sets the DEFAULT posture,
/// explicit env always wins.
///
/// * `Dispatcher`: when NEITHER `RCH_REQUIRE_REMOTE` nor
///   `RCH_FORCE_REMOTE` is present (presence — even with a falsy
///   value — is an explicit per-call decision), the strict-remote
///   policy defaults to fail-closed [`StrictRemotePolicy::RequireRemote`]
///   so a saturated fleet QUEUES instead of repopulating local rustc
///   on the orchestrator. A diagnostic records the role default.
/// * `Worker` / `Hybrid`: identical to [`resolve_placement`] — the
///   box is (or may be) the compute; fail-open stays the default.
pub fn resolve_placement_with_role<F>(get: F, role: crate::BoxRole) -> PlacementPlan
where
    F: Fn(&str) -> Option<String>,
{
    let strict_env_present =
        get("RCH_REQUIRE_REMOTE").is_some() || get("RCH_FORCE_REMOTE").is_some();
    let mut plan = resolve_placement(get);
    if role == crate::BoxRole::Dispatcher
        && !strict_env_present
        && plan.strict_remote_policy == StrictRemotePolicy::Off
    {
        plan.strict_remote_policy = StrictRemotePolicy::RequireRemote;
        plan.diagnostics.push(ControlDiagnostic::info(
            "general.role",
            "role=dispatcher defaults offloadable builds to fail-closed + queue \
             (set RCH_REQUIRE_REMOTE=0 or RCH_FORCE_REMOTE=1 per call to override)",
        ));
    }
    plan
}

/// Merge two comma-separated worker lists, trimming and de-duplicating while
/// preserving first-seen order.
fn merge_worker_lists(primary: &str, alias: &str) -> String {
    let mut seen = Vec::new();
    for part in primary
        .split(',')
        .chain(alias.split(','))
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        if !seen.contains(&part) {
            seen.push(part);
        }
    }
    seen.join(",")
}

/// Mirror the daemon client's response deadline for a waiting selection.
fn resolve_wait_timeout<F>(get: &F) -> (Option<u64>, Vec<ControlDiagnostic>)
where
    F: Fn(&str) -> Option<String>,
{
    const GLOBAL: &str = "RCH_DAEMON_RESPONSE_TIMEOUT_SECS";
    let mut diags = Vec::new();
    for name in [GLOBAL, "RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS"] {
        let Some(raw) = get(name) else { continue };
        if let Some(secs) = raw.trim().parse::<u64>().ok().filter(|secs| *secs > 0) {
            if name == GLOBAL {
                diags.push(ControlDiagnostic::info(
                    name,
                    "The global response timeout takes precedence over the queue wait setting.",
                ));
            }
            return (Some(secs.saturating_mul(1000)), diags);
        }
        diags.push(ControlDiagnostic::warning(
            name,
            format!("ignoring invalid timeout {raw:?}, expected a positive integer in seconds"),
        ));
    }
    (None, diags)
}

/// Resolve the visibility mode from the canonical var or its quiet/verbose
/// aliases.
fn resolve_visibility<F>(get: &F) -> (VisibilityMode, Vec<ControlDiagnostic>)
where
    F: Fn(&str) -> Option<String>,
{
    let mut diags = Vec::new();

    if let Some(raw) = get("RCH_VISIBILITY") {
        match VisibilityMode::parse(&raw) {
            Some(mode) => return (mode, diags),
            None => {
                diags.push(ControlDiagnostic::warning(
                    "RCH_VISIBILITY",
                    format!("unrecognized value {raw:?}; expected none|summary|verbose; deferring to config"),
                ));
                // Fall through to the alias checks rather than silently ignoring.
            }
        }
    }
    if get("RCH_QUIET").is_some_and(|v| env_truthy(&v)) {
        return (VisibilityMode::None, diags);
    }
    if get("RCH_VERBOSE").is_some_and(|v| env_truthy(&v)) {
        return (VisibilityMode::Verbose, diags);
    }
    (VisibilityMode::Default, diags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RequiredRuntime, WorkerId, WorkerSelectionDiagnosticDecision};
    use std::collections::HashMap;

    /// Build an env getter over a fixed map (no process-env mutation, so tests
    /// stay deterministic and race-free).
    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    fn admissibility_diagnostic() -> WorkerSelectionDiagnostic {
        WorkerSelectionDiagnostic {
            worker_id: WorkerId::new("css"),
            status: "healthy".to_string(),
            circuit_state: "closed".to_string(),
            pressure_state: "healthy".to_string(),
            pressure_reason_code: "pressure.healthy".to_string(),
            success_rate: Some(1.0),
            min_success_rate: 0.8,
            fallback_min_success_rate: 0.5,
            required_runtime: RequiredRuntime::Rust,
            runtime_available: true,
            available_slots: 8,
            total_slots: 8,
            configured_total_slots: Some(8),
            estimated_cores: 2,
            active_project_excluded: false,
            final_decision: WorkerSelectionDiagnosticDecision::Allow,
            final_reason: "eligible".to_string(),
            reason_codes: vec![],
        }
    }

    // --- strict-remote precedence -----------------------------------------

    #[test]
    fn strict_remote_off_by_default() {
        let plan = resolve_placement(env(&[]));
        assert_eq!(plan.strict_remote_policy, StrictRemotePolicy::Off);
        assert!(!plan.strict_remote_policy.fail_closed());
        assert!(!plan.strict_remote_policy.forces_offload());
    }

    #[test]
    fn force_remote_is_fail_open() {
        let plan = resolve_placement(env(&[("RCH_FORCE_REMOTE", "1")]));
        assert_eq!(plan.strict_remote_policy, StrictRemotePolicy::ForceRemote);
        assert!(plan.strict_remote_policy.forces_offload());
        assert!(!plan.strict_remote_policy.fail_closed());
    }

    // --- box role (bd-wywsj) ----------------------------------------------

    #[test]
    fn dispatcher_role_defaults_fail_closed_with_env_override() {
        use crate::BoxRole;
        // Bare dispatcher: fail-closed + queue by default, with the
        // role default named in a diagnostic.
        let plan = resolve_placement_with_role(env(&[]), BoxRole::Dispatcher);
        assert_eq!(
            plan.strict_remote_policy,
            StrictRemotePolicy::RequireRemote,
            "dispatcher must never repopulate local rustc by default"
        );
        assert_eq!(plan.queue_policy, QueuePolicy::QueueWhenBusy);
        assert!(
            plan.diagnostics.iter().any(|d| d.control == "general.role"),
            "the role default must be visible in diagnostics"
        );
        // Env presence — even FALSY — is an explicit per-call override.
        let opted_out =
            resolve_placement_with_role(env(&[("RCH_REQUIRE_REMOTE", "0")]), BoxRole::Dispatcher);
        assert_eq!(opted_out.strict_remote_policy, StrictRemotePolicy::Off);
        // Explicit fail-open force wins over the role default too.
        let forced =
            resolve_placement_with_role(env(&[("RCH_FORCE_REMOTE", "1")]), BoxRole::Dispatcher);
        assert_eq!(forced.strict_remote_policy, StrictRemotePolicy::ForceRemote);
        // And explicit fail-closed is unchanged.
        let required =
            resolve_placement_with_role(env(&[("RCH_REQUIRE_REMOTE", "1")]), BoxRole::Dispatcher);
        assert_eq!(
            required.strict_remote_policy,
            StrictRemotePolicy::RequireRemote
        );
    }

    #[test]
    fn worker_and_hybrid_roles_change_nothing() {
        use crate::BoxRole;
        for role in [BoxRole::Worker, BoxRole::Hybrid] {
            let plan = resolve_placement_with_role(env(&[]), role);
            let baseline = resolve_placement(env(&[]));
            assert_eq!(plan.strict_remote_policy, baseline.strict_remote_policy);
            assert_eq!(plan.queue_policy, baseline.queue_policy);
            assert_eq!(
                plan.diagnostics.len(),
                baseline.diagnostics.len(),
                "{role:?} must add no diagnostics"
            );
        }
    }

    #[test]
    fn require_remote_is_fail_closed() {
        let plan = resolve_placement(env(&[("RCH_REQUIRE_REMOTE", "true")]));
        assert_eq!(plan.strict_remote_policy, StrictRemotePolicy::RequireRemote);
        assert!(plan.strict_remote_policy.fail_closed());
        assert!(plan.strict_remote_policy.forces_offload());
    }

    #[test]
    fn require_remote_supersedes_force_remote_with_diagnostic() {
        let plan = resolve_placement(env(&[
            ("RCH_REQUIRE_REMOTE", "1"),
            ("RCH_FORCE_REMOTE", "1"),
        ]));
        assert_eq!(plan.strict_remote_policy, StrictRemotePolicy::RequireRemote);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.control == "RCH_REQUIRE_REMOTE"
                    && d.level == ControlDiagnosticLevel::Info),
            "expected a precedence diagnostic, got {:?}",
            plan.diagnostics
        );
    }

    // --- queue-when-busy ---------------------------------------------------

    #[test]
    fn queue_defaults_enabled() {
        let plan = resolve_placement(env(&[]));
        assert_eq!(plan.queue_policy, QueuePolicy::QueueWhenBusy);
        assert!(plan.queue_policy.waits());
    }

    #[test]
    fn queue_disabled_by_zero() {
        let plan = resolve_placement(env(&[("RCH_QUEUE_WHEN_BUSY", "0")]));
        assert_eq!(plan.queue_policy, QueuePolicy::NoQueue);
        assert!(!plan.queue_policy.waits());
    }

    #[test]
    fn queue_unrecognized_value_warns_not_silently_ignored() {
        let plan = resolve_placement(env(&[("RCH_QUEUE_WHEN_BUSY", "maybe")]));
        assert_eq!(plan.queue_policy, QueuePolicy::QueueWhenBusy);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.control == "RCH_QUEUE_WHEN_BUSY"
                    && d.level == ControlDiagnosticLevel::Warning)
        );
    }

    // --- wait timeout ------------------------------------------------------

    #[test]
    fn wait_timeout_seconds_to_ms() {
        let plan = resolve_placement(env(&[("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", "120")]));
        assert_eq!(plan.wait_timeout_ms, Some(120_000));
    }

    #[test]
    fn wait_timeout_alias_emits_info() {
        let plan = resolve_placement(env(&[("RCH_DAEMON_RESPONSE_TIMEOUT_SECS", "45")]));
        assert_eq!(plan.wait_timeout_ms, Some(45_000));
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.control == "RCH_DAEMON_RESPONSE_TIMEOUT_SECS"
                    && d.level == ControlDiagnosticLevel::Info)
        );
    }

    #[test]
    fn wait_timeout_reports_the_effective_client_override() {
        for (global, expected) in [("45", 45_000), ("invalid", 1_500_000)] {
            let plan = resolve_placement(env(&[
                ("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", "1500"),
                ("RCH_DAEMON_RESPONSE_TIMEOUT_SECS", global),
            ]));
            assert_eq!(plan.wait_timeout_ms, Some(expected));
        }
    }

    #[test]
    fn wait_timeout_invalid_warns_and_falls_back() {
        let plan = resolve_placement(env(&[("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", "soon")]));
        assert_eq!(plan.wait_timeout_ms, None);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.level == ControlDiagnosticLevel::Warning)
        );
    }

    // --- visibility --------------------------------------------------------

    #[test]
    fn visibility_canonical_values() {
        for (raw, expected) in [
            ("none", VisibilityMode::None),
            ("summary", VisibilityMode::Summary),
            ("verbose", VisibilityMode::Verbose),
        ] {
            let plan = resolve_placement(env(&[("RCH_VISIBILITY", raw)]));
            assert_eq!(plan.visibility_mode, expected);
        }
    }

    #[test]
    fn visibility_quiet_and_verbose_aliases() {
        let quiet = resolve_placement(env(&[("RCH_QUIET", "1")]));
        assert_eq!(quiet.visibility_mode, VisibilityMode::None);
        let verbose = resolve_placement(env(&[("RCH_VERBOSE", "1")]));
        assert_eq!(verbose.visibility_mode, VisibilityMode::Verbose);
    }

    #[test]
    fn visibility_invalid_warns_then_falls_back_to_alias() {
        let plan = resolve_placement(env(&[("RCH_VISIBILITY", "ultra"), ("RCH_QUIET", "1")]));
        // Invalid canonical value is reported, and the alias still applies.
        assert_eq!(plan.visibility_mode, VisibilityMode::None);
        assert!(
            plan.diagnostics.iter().any(
                |d| d.control == "RCH_VISIBILITY" && d.level == ControlDiagnosticLevel::Warning
            )
        );
    }

    // --- requested worker / profile / target dir ---------------------------

    #[test]
    fn requested_worker_and_profile_captured() {
        let plan = resolve_placement(env(&[("RCH_WORKER", "css"), ("RCH_PRESET", "fast")]));
        assert_eq!(plan.requested_worker.as_deref(), Some("css"));
        assert_eq!(plan.requested_profile.as_deref(), Some("fast"));
        assert_eq!(
            plan.requested_worker_outcome.status,
            RequestedWorkerStatus::Requested
        );
    }

    #[test]
    fn worker_alias_merges_and_dedupes() {
        let plan = resolve_placement(env(&[
            ("RCH_WORKER", "css, ovh-a"),
            ("RCH_WORKERS", "ovh-a,ovh-b"),
        ]));
        assert_eq!(plan.requested_worker.as_deref(), Some("css,ovh-a,ovh-b"));
        assert!(plan.diagnostics.iter().any(|d| d.control == "RCH_WORKER"));
    }

    #[test]
    fn target_dir_policy_variants() {
        let pooled = resolve_placement(env(&[]));
        assert_eq!(pooled.target_dir_policy, TargetDirPolicy::Pooled);
        let per_job = resolve_placement(env(&[("RCH_DISABLE_TARGET_REUSE", "1")]));
        assert_eq!(per_job.target_dir_policy, TargetDirPolicy::PerJob);
        let scoped = resolve_placement(env(&[("CARGO_TARGET_DIR", "/tmp/.rch-target/css")]));
        assert_eq!(scoped.target_dir_policy, TargetDirPolicy::WorkerScoped);
    }

    // --- requested-worker admissibility ------------------------------------

    #[test]
    fn evaluate_not_requested() {
        let out = evaluate_requested_worker(&RequestedWorkerFacts::none());
        assert_eq!(out.status, RequestedWorkerStatus::NotRequested);
        assert!(out.reason_code.is_none());
    }

    #[test]
    fn evaluate_honored() {
        let out = evaluate_requested_worker(&RequestedWorkerFacts::admissible("css"));
        assert_eq!(out.status, RequestedWorkerStatus::Honored);
        assert!(out.reason_code.is_none());
        assert!(!out.status.is_refusal());
    }

    #[test]
    fn evaluate_unknown_worker_refused() {
        let facts = RequestedWorkerFacts {
            requested: Some("ghost".into()),
            exists: false,
            ..RequestedWorkerFacts::none()
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::Unavailable);
        assert_eq!(out.reason_code.as_deref(), Some("RCH-I001"));
        assert!(
            out.next_action
                .as_deref()
                .unwrap()
                .contains("rch workers list")
        );
        assert!(out.status.is_refusal());
    }

    #[test]
    fn evaluate_admin_disabled_refused() {
        let facts = RequestedWorkerFacts {
            admin_disabled: true,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::AdminDisabled);
        assert_eq!(out.reason_code.as_deref(), Some("RCH-I001"));
        let next = out.next_action.as_deref().unwrap();
        // Agents act on this text: leaving the disabled worker comes first,
        // and re-enabling is named as the operator's call, not a fix. Leaving
        // means dropping the request, not pinning a different worker
        // (bd-guqxl).
        let leave = next.find(DROP_WORKER_REQUEST);
        let operator = next.find("operator's decision");
        assert!(leave.is_some() && leave < operator, "{next}");
    }

    /// GH #156: a drain refuses a job pinned to the worker too, and the
    /// refusal says so instead of reading like an outage.
    #[test]
    fn evaluate_draining_refusal_names_the_drain_gh156() {
        let facts = RequestedWorkerFacts {
            draining_or_drained: true,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::Unavailable);
        assert_eq!(out.reason_code.as_deref(), Some("RCH-I001"));
        let next = out.next_action.as_deref().unwrap();
        assert!(next.contains("'css' is draining"), "{next}");
        assert!(next.contains("requests it by name"), "{next}");
        assert!(next.contains("rch workers enable css"), "{next}");
        assert!(next.contains(DROP_WORKER_REQUEST), "{next}");
        assert!(!next.contains("unreachable"), "{next}");

        let facts = RequestedWorkerFacts {
            reachable: false,
            ..RequestedWorkerFacts::admissible("css")
        };
        let next = evaluate_requested_worker(&facts).next_action.unwrap();
        assert!(next.contains("'css' is unreachable"), "{next}");
        assert!(next.contains(DROP_WORKER_REQUEST), "{next}");
        assert!(!next.contains("draining"), "{next}");
    }

    #[test]
    fn evaluate_wrong_platform_refused() {
        let facts = RequestedWorkerFacts {
            platform_matches: false,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::WrongPlatform);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::OsArchMismatch.code())
        );
    }

    #[test]
    fn evaluate_missing_runtime_refused() {
        let facts = RequestedWorkerFacts {
            has_required_runtime: false,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::MissingRuntime);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::MissingRuntimeToolchainTarget.code())
        );
    }

    #[test]
    fn evaluate_project_excluded_refused() {
        let facts = RequestedWorkerFacts {
            project_excluded: true,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::ProjectExcluded);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::ActiveProjectExclusion.code())
        );
    }

    #[test]
    fn evaluate_no_slots_refused() {
        let facts = RequestedWorkerFacts {
            has_free_slots: false,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::NoFreeSlots);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::InsufficientSlots.code())
        );
    }

    #[test]
    fn evaluate_insufficient_capacity_refused_without_queue_advice() {
        let mut diagnostic = admissibility_diagnostic();
        diagnostic.worker_id = WorkerId::new("tiny");
        diagnostic.available_slots = 1;
        diagnostic.total_slots = 1;
        diagnostic.configured_total_slots = Some(1);
        diagnostic.estimated_cores = 2;
        let facts = RequestedWorkerFacts::from_diagnostic("tiny", &diagnostic);
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::InsufficientCapacity);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::NoAdmissibleWorkers.code())
        );
        assert_eq!(out.retryable, Some(false));
        let next_action = out.next_action.expect("capacity refusal needs an action");
        // Names the concrete counts and the -j lever (rch#35), not just a vague
        // "lower the request", and still carries no queue advice.
        assert!(
            next_action.contains("1 total slot"),
            "should name total slots: {next_action}"
        );
        assert!(
            next_action.contains("2 core"),
            "should name estimated cores: {next_action}"
        );
        assert!(
            next_action.contains("-j 1"),
            "should name the exact -j value that fits: {next_action}"
        );
        assert!(!next_action.contains("RCH_QUEUE_WHEN_BUSY"));
    }

    #[test]
    fn diagnostic_hard_denials_survive_incidental_capacity_shortages() {
        for (code, status, incident, retryable) in [
            (
                "os.declared_mismatch",
                RequestedWorkerStatus::WrongPlatform,
                IncidentReasonCode::OsArchMismatch,
                false,
            ),
            (
                "tool.required_missing",
                RequestedWorkerStatus::MissingRuntime,
                IncidentReasonCode::MissingRuntimeToolchainTarget,
                false,
            ),
            (
                "topology.source_incompatible",
                RequestedWorkerStatus::Unavailable,
                IncidentReasonCode::HardPreflight,
                false,
            ),
            (
                "pressure.critical",
                RequestedWorkerStatus::Unavailable,
                IncidentReasonCode::CriticalPressure,
                true,
            ),
            (
                "future.unknown_denial",
                RequestedWorkerStatus::Unavailable,
                IncidentReasonCode::NoAdmissibleWorkers,
                false,
            ),
        ] {
            for (available, total) in [(8, 8), (0, 8), (0, 0)] {
                for mixed in [false, true] {
                    let mut diagnostic = admissibility_diagnostic();
                    diagnostic.available_slots = available;
                    diagnostic.total_slots = total;
                    diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
                    diagnostic.final_reason = format!("daemon detail: {code}");
                    diagnostic.reason_codes = vec![code.to_string()];
                    if mixed {
                        diagnostic
                            .reason_codes
                            .push("slots.insufficient".to_string());
                    }
                    let out = evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                        "css",
                        &diagnostic,
                    ));
                    assert_eq!(out.status, status, "{diagnostic:?}");
                    assert_eq!(out.reason_code.as_deref(), Some(incident.code()));
                    assert_eq!(out.retryable, Some(retryable));
                    let action = out.next_action.unwrap();
                    assert!(action.contains(&diagnostic.final_reason), "{action}");
                    assert!(!action.contains("RCH_QUEUE_WHEN_BUSY"), "{action}");
                }
            }
        }
    }

    #[test]
    fn every_requested_worker_refusal_offers_dropping_the_request() {
        // bd-guqxl: "request another worker" only moved the pin. Each refusal
        // branch, reached by breaking one fact of an admissible worker, must
        // offer the way out of pinned mode instead.
        type Breaker = fn(&mut RequestedWorkerFacts);
        let breakers: [(RequestedWorkerStatus, Breaker); 15] = [
            (RequestedWorkerStatus::Unavailable, |f| f.exists = false),
            (RequestedWorkerStatus::AdminDisabled, |f| {
                f.admin_disabled = true;
            }),
            (RequestedWorkerStatus::InsufficientCapacity, |f| {
                f.has_total_capacity = false;
            }),
            (RequestedWorkerStatus::InsufficientCapacity, |f| {
                f.has_total_capacity = false;
                f.total_slots = 4;
                f.estimated_cores = 8;
            }),
            (RequestedWorkerStatus::InsufficientCapacity, |f| {
                f.has_total_capacity = false;
                f.total_slots = 4;
            }),
            (RequestedWorkerStatus::Unavailable, |f| f.reachable = false),
            (RequestedWorkerStatus::TemporarilyBypassed, |f| {
                f.temporarily_bypassed = true;
            }),
            (RequestedWorkerStatus::WrongPlatform, |f| {
                f.platform_matches = false;
            }),
            (RequestedWorkerStatus::MissingRuntime, |f| {
                f.has_required_runtime = false;
            }),
            (RequestedWorkerStatus::Unavailable, |f| {
                f.admission_denial_code = Some(IncidentReasonCode::CriticalPressure);
            }),
            (RequestedWorkerStatus::Unavailable, |f| {
                f.admission_denial_code = Some(IncidentReasonCode::HardPreflight);
            }),
            (RequestedWorkerStatus::ProjectExcluded, |f| {
                f.admission_denial_code = Some(IncidentReasonCode::ActiveProjectExclusion);
                f.admission_denial_retryable = true;
            }),
            (RequestedWorkerStatus::Unavailable, |f| {
                f.admission_denial_code = Some(IncidentReasonCode::NoAdmissibleWorkers);
                f.admission_denial_reason = Some("build disk headroom".to_string());
            }),
            (RequestedWorkerStatus::ProjectExcluded, |f| {
                f.project_excluded = true;
            }),
            (RequestedWorkerStatus::NoFreeSlots, |f| {
                f.has_free_slots = false
            }),
        ];
        for (status, breaker) in breakers {
            let mut facts = RequestedWorkerFacts::admissible("ts1");
            breaker(&mut facts);
            let out = evaluate_requested_worker(&facts);
            assert_eq!(out.status, status, "{facts:?}");
            let action = out.next_action.expect("a refusal carries a next action");
            assert!(action.contains(DROP_WORKER_REQUEST), "{action}");
            assert!(action.contains("RCH_WORKER"), "{action}");
            for pin in ["another worker", "a larger worker", "a matching worker"] {
                assert!(!action.contains(pin), "{action}");
            }
        }
        assert_eq!(
            evaluate_requested_worker(&RequestedWorkerFacts::admissible("ts1")).next_action,
            None
        );
    }

    #[test]
    fn diagnostic_capacity_waits_preserve_retry_and_queue_advice() {
        for code in [
            "slots.insufficient",
            "slots.request_exceeds_capacity",
            "disk_headroom_reserved",
            "disk_headroom_awaiting_probe",
            HELD_FOR_OLDER_BUILD,
        ] {
            for configured in [None, Some(8)] {
                let mut diagnostic = admissibility_diagnostic();
                diagnostic.configured_total_slots = configured;
                diagnostic.total_slots = 0;
                diagnostic.available_slots = 0;
                diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
                diagnostic.final_reason = code.to_string();
                diagnostic.reason_codes = vec![code.to_string()];
                let out = evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                    "css",
                    &diagnostic,
                ));
                assert_eq!(out.status, RequestedWorkerStatus::NoFreeSlots);
                assert_eq!(out.retryable, Some(true));
                assert_eq!(out.reason_code.as_deref(), Some("RCH-I003"));
                assert!(out.next_action.unwrap().contains("RCH_QUEUE_WHEN_BUSY"));
            }
        }
        // A disk reservation can block a worker whose CPU slots are all free.
        let mut diagnostic = admissibility_diagnostic();
        diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
        diagnostic.reason_codes = vec!["disk_headroom_reserved".to_string()];
        let out =
            evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic("css", &diagnostic));
        assert_eq!(out.status, RequestedWorkerStatus::NoFreeSlots);
        assert_eq!(out.retryable, Some(true));
    }

    #[test]
    fn diagnostic_configured_capacity_is_permanent_even_during_a_wait() {
        for total in [0, 1] {
            for (status, circuit, project_excluded, code) in [
                ("healthy", "closed", false, "slots.request_exceeds_capacity"),
                (
                    "unreachable",
                    "closed",
                    false,
                    "worker.status_not_assignable",
                ),
                ("draining", "closed", false, "worker.status_not_assignable"),
                ("healthy", "open", false, "worker.circuit_open"),
                ("healthy", "closed", true, "active_project_exclusion"),
                ("healthy", "closed", false, "pressure.critical"),
                ("healthy", "closed", false, "toolchain.preflight_failed"),
            ] {
                let mut diagnostic = admissibility_diagnostic();
                diagnostic.configured_total_slots = Some(total);
                diagnostic.total_slots = 0;
                diagnostic.available_slots = 0;
                diagnostic.status = status.to_string();
                diagnostic.circuit_state = circuit.to_string();
                diagnostic.active_project_excluded = project_excluded;
                diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
                diagnostic.reason_codes = vec![code.to_string()];
                let out = evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                    "css",
                    &diagnostic,
                ));
                assert_eq!(
                    out.status,
                    RequestedWorkerStatus::InsufficientCapacity,
                    "{diagnostic:?}"
                );
                assert_eq!(out.retryable, Some(false));
                let action = out.next_action.unwrap();
                assert!(!action.contains("RCH_QUEUE_WHEN_BUSY"));
                if total == 0 {
                    assert!(action.contains("zero configured slots"), "{action}");
                    assert!(!action.contains("-j"), "{action}");
                } else {
                    assert!(action.contains("-j 1"), "{action}");
                }
            }
        }
    }

    #[test]
    fn diagnostic_transient_preflight_is_retryable_without_busy_advice() {
        for code in [
            "toolchain.preflight_failed",
            "worker.half_open_no_probe_budget",
            "convergence.in_progress",
            "reliability.quarantined",
            "disk_headroom_unknown",
            "disk_headroom_stale",
            "disk_headroom_insufficient",
        ] {
            for observation in [
                None,
                Some("convergence.stale"),
                Some("convergence.drifting"),
            ] {
                let mut diagnostic = admissibility_diagnostic();
                diagnostic.available_slots = 0;
                diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
                diagnostic.final_reason = code.to_string();
                diagnostic.reason_codes = vec![code.to_string()];
                diagnostic
                    .reason_codes
                    .extend(observation.map(str::to_string));
                let out = evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                    "css",
                    &diagnostic,
                ));
                assert!(out.status.is_refusal());
                assert_ne!(out.status, RequestedWorkerStatus::NoFreeSlots);
                assert_eq!(out.retryable, Some(true), "{diagnostic:?}");
                let action = out.next_action.unwrap();
                assert!(action.contains(code), "{action}");
                assert!(!action.contains("RCH_QUEUE_WHEN_BUSY"));
            }
        }
    }

    #[test]
    fn diagnostic_project_exclusion_companion_codes_preserve_retry_policy() {
        for (code, reason, retryable) in [
            (
                "project.lanes_full",
                "every project lane on this worker holds an active build",
                true,
            ),
            (
                "project.source_fenced",
                "a failed build's client lease has unresolved source on this worker; run `rch jobs recover rchw-fixture`",
                false,
            ),
        ] {
            let mut diagnostic = admissibility_diagnostic();
            diagnostic.available_slots = 0;
            diagnostic.active_project_excluded = true;
            diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
            diagnostic.final_reason = reason.to_string();
            diagnostic.reason_codes =
                vec!["active_project_exclusion".to_string(), code.to_string()];
            let out = evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                "css",
                &diagnostic,
            ));
            assert_eq!(out.status, RequestedWorkerStatus::ProjectExcluded);
            assert_eq!(
                out.reason_code.as_deref(),
                Some(IncidentReasonCode::ActiveProjectExclusion.code())
            );
            assert_eq!(out.retryable, Some(retryable), "{code}");
            let action = out.next_action.unwrap();
            assert!(action.contains(reason), "{action}");
            assert!(!action.contains("RCH_QUEUE_WHEN_BUSY"), "{action}");
            assert_eq!(
                action.contains("wait for it to finish"),
                retryable,
                "{action}"
            );
        }
    }

    #[test]
    fn requested_set_summary_preserves_transient_and_unknown_retry_evidence() {
        let small = evaluate_requested_worker(&RequestedWorkerFacts {
            has_total_capacity: false,
            total_slots: 1,
            estimated_cores: 2,
            ..RequestedWorkerFacts::admissible("small")
        });
        let busy = evaluate_requested_worker(&RequestedWorkerFacts {
            has_free_slots: false,
            ..RequestedWorkerFacts::admissible("busy")
        });
        for outcomes in [[small.clone(), busy.clone()], [busy.clone(), small.clone()]] {
            assert_eq!(
                RequestedWorkerOutcome::for_requested_set(
                    &outcomes,
                    Some(RequestedWorkerStatus::InsufficientCapacity),
                ),
                busy,
                "a preferred permanent member cannot hide a transient member"
            );
        }

        let pressure = evaluate_requested_worker(&RequestedWorkerFacts {
            admission_denial_code: Some(IncidentReasonCode::CriticalPressure),
            admission_denial_retryable: true,
            ..RequestedWorkerFacts::admissible("pressured")
        });
        assert_eq!(
            RequestedWorkerOutcome::for_requested_set(
                &[busy, pressure.clone()],
                Some(RequestedWorkerStatus::Unavailable),
            ),
            pressure,
            "a preferred transient refusal retains its specific reason"
        );

        let mut legacy = small.clone();
        legacy.retryable = None;
        for unknown in [legacy, RequestedWorkerOutcome::requested()] {
            let outcome =
                RequestedWorkerOutcome::for_requested_set(&[small.clone(), unknown], None);
            assert_eq!(outcome.retryable, None, "one member lacks retry evidence");
        }
        assert_eq!(
            RequestedWorkerOutcome::for_requested_set(std::slice::from_ref(&small), None),
            small
        );
        for outcomes in [vec![], vec![RequestedWorkerOutcome::requested()]] {
            assert_eq!(
                RequestedWorkerOutcome::for_requested_set(&outcomes, None),
                RequestedWorkerOutcome::requested()
            );
        }
    }

    #[test]
    fn requested_worker_outcome_reads_legacy_refusal_without_inventing_retry_class() {
        let legacy: RequestedWorkerOutcome = serde_json::from_str(
            r#"{"status":"unavailable","reason_code":"RCH-I001","next_action":"diagnose"}"#,
        )
        .unwrap();
        assert_eq!(legacy.retryable, None);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("retryable")
                .is_none()
        );
        let out = evaluate_requested_worker(&RequestedWorkerFacts {
            has_total_capacity: false,
            ..RequestedWorkerFacts::admissible("css")
        });
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["status"], "insufficient_capacity");
        assert_eq!(json["retryable"], false);
        assert_eq!(
            serde_json::from_value::<RequestedWorkerOutcome>(json).unwrap(),
            out
        );
    }

    #[test]
    fn diagnostic_toolchain_refusal_maps_to_missing_runtime_code() {
        let mut diagnostic = admissibility_diagnostic();
        diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
        diagnostic.final_reason = "toolchain version mismatch".to_string();
        diagnostic.reason_codes = vec!["toolchain.version_mismatch".to_string()];
        let facts = RequestedWorkerFacts::from_diagnostic("css", &diagnostic);
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::MissingRuntime);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::MissingRuntimeToolchainTarget.code())
        );
    }

    #[test]
    fn remaining_diagnostic_denials_never_report_honored() {
        let cases = [
            (
                "critical pressure",
                "pressure.critical",
                IncidentReasonCode::CriticalPressure,
            ),
            (
                "topology preflight failed",
                "topology.preflight_failed",
                IncidentReasonCode::HardPreflight,
            ),
            (
                "success rate below fallback floor",
                "health.below_fallback_min_success_rate",
                IncidentReasonCode::NoAdmissibleWorkers,
            ),
        ];

        for (reason, reason_code, expected_incident) in cases {
            let mut diagnostic = admissibility_diagnostic();
            diagnostic.final_decision = WorkerSelectionDiagnosticDecision::Deny;
            diagnostic.final_reason = reason.to_string();
            diagnostic.reason_codes = vec![reason_code.to_string()];
            let facts = RequestedWorkerFacts::from_diagnostic("css", &diagnostic);
            let out = evaluate_requested_worker(&facts);
            assert!(out.status.is_refusal(), "{reason_code} must be refused");
            assert_eq!(out.reason_code.as_deref(), Some(expected_incident.code()));
            assert!(out.next_action.is_some());
        }
    }

    #[test]
    fn evaluate_temporary_bypass_refused() {
        let facts = RequestedWorkerFacts {
            temporarily_bypassed: true,
            ..RequestedWorkerFacts::admissible("css")
        };
        let out = evaluate_requested_worker(&facts);
        assert_eq!(out.status, RequestedWorkerStatus::TemporarilyBypassed);
        assert_eq!(
            out.reason_code.as_deref(),
            Some(IncidentReasonCode::CircuitOpen.code())
        );
    }

    #[test]
    fn refusal_priority_is_most_specific_first() {
        // An unknown worker that is also missing a runtime reports "unavailable"
        // (existence is the primary blocker), not "missing_runtime".
        let facts = RequestedWorkerFacts {
            requested: Some("ghost".into()),
            exists: false,
            has_required_runtime: false,
            ..RequestedWorkerFacts::none()
        };
        assert_eq!(
            evaluate_requested_worker(&facts).status,
            RequestedWorkerStatus::Unavailable
        );
    }

    // --- plan -> control-state bridge & serialization ----------------------

    #[test]
    fn control_state_bridge_is_sparse() {
        // Default plan -> empty control state (nothing explicitly set).
        let plan = resolve_placement(env(&[]));
        assert!(plan.control_state().is_empty());
    }

    #[test]
    fn control_state_bridge_carries_set_fields() {
        let plan = resolve_placement(env(&[
            ("RCH_WORKER", "css"),
            ("RCH_REQUIRE_REMOTE", "1"),
            ("RCH_QUEUE_WHEN_BUSY", "0"),
        ]));
        let cs = plan.control_state();
        assert_eq!(cs.requested_worker.as_deref(), Some("css"));
        assert!(cs.strict_remote_policy);
        assert_eq!(cs.queue_policy.as_deref(), Some("no_queue"));
        assert!(!cs.is_empty());
    }

    #[test]
    fn plan_round_trips_through_json() {
        let plan = resolve_placement(env(&[("RCH_WORKER", "css"), ("RCH_FORCE_REMOTE", "1")]))
            .with_effective_worker(Some("ovh-a".to_string()))
            .with_requested_worker_outcome(evaluate_requested_worker(
                &RequestedWorkerFacts::admissible("css"),
            ));
        let v = serde_json::to_value(&plan).unwrap();
        assert_eq!(v["strict_remote_policy"], "force_remote");
        assert_eq!(v["queue_policy"], "queue_when_busy");
        assert_eq!(v["requested_worker"], "css");
        assert_eq!(v["effective_worker"], "ovh-a");
        assert_eq!(v["requested_worker_outcome"]["status"], "honored");
        let back: PlacementPlan = serde_json::from_value(v).unwrap();
        assert_eq!(back, plan);
    }

    #[test]
    fn schema_version_is_pinned() {
        let plan = resolve_placement(env(&[]));
        assert_eq!(plan.schema_version, PlacementPlan::schema_version());
    }

    // --- registry invariants ----------------------------------------------

    #[test]
    fn registry_canonical_names_unique_and_distinct_from_aliases() {
        let controls = placement_controls();
        let mut names = std::collections::HashSet::new();
        for c in controls {
            assert!(
                names.insert(c.canonical_env),
                "duplicate canonical env {}",
                c.canonical_env
            );
        }
        // No alias collides with a canonical name.
        for c in controls {
            for alias in c.aliases {
                assert!(
                    !names.contains(alias),
                    "alias {alias} collides with a canonical name"
                );
            }
        }
    }

    #[test]
    fn registry_covers_the_audited_controls() {
        let controls = placement_controls();
        let has = |n: &str| controls.iter().any(|c| c.canonical_env == n);
        for required in [
            "RCH_WORKER",
            "RCH_REQUIRE_REMOTE",
            "RCH_FORCE_REMOTE",
            "RCH_QUEUE_WHEN_BUSY",
            "RCH_VISIBILITY",
            "RCH_NO_SELF_HEALING",
        ] {
            assert!(has(required), "registry missing audited control {required}");
        }
    }
}
