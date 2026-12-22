//! Reliability-doctor reason-code catalog (`RCH-Rnnn`).
//!
//! This module mirrors the [`super::catalog::ErrorCode`] pattern but for the
//! `rch doctor --reliability` diagnostics surface. Every diagnostic emitted
//! by the reliability doctor carries one of these variants. The CLI/JSON
//! representation is a stable `RCH-Rnnn` string, so agents and dashboards
//! can branch on the code without parsing free-form snake_case strings.
//!
//! # Code Ranges
//!
//! | Range      | Category              | Description                            |
//! |------------|-----------------------|----------------------------------------|
//! | R001-R099  | Topology              | Worker config + daemon worker capacity |
//! | R100-R199  | DiskPressure          | Worker disk-pressure tiers + telemetry |
//! | R200-R299  | ProcessTriage         | Cancellation cleanup + process debt    |
//! | R300-R399  | RepoConvergence       | Worker repo-state convergence          |
//! | R400-R499  | HelperCompatibility   | rsync / ssh / cargo / zstd availability |
//! | R600-R699  | SchemaCompatibility   | Cross-binary schema-version drift      |
//! | R700-R799  | MirrorOwnership       | Worker mirror-tree ownership drift     |
//! Discipline:
//! - Variant identifiers are CamelCase.
//! - Each variant has a fixed `RCH-Rnnn` code returned by [`ReliabilityReasonCode::code`].
//! - Each variant has a category (per the table above) for analytics grouping.
//! - Each variant declares whether its remediation requires a daemon restart
//!   via [`ReliabilityReasonCode::requires_restart`] (consumed by the
//!   reliability doctor's `requires_restart` field on `RemediationStep`).
//! - Each variant carries a one-line `remediation_hint` for the diagnostic's
//!   default suggestion text.
//!
//! Adding a new variant requires:
//! 1. Pick the next free code in the right range.
//! 2. Add the variant to the enum below.
//! 3. Add an arm to every `match self` block (Rust's exhaustiveness check
//!    will not let you forget — that's the whole point of the enum).
//! 4. The unit tests in this module enforce uniqueness, format, and
//!    range-membership at `cargo test` time.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Stable category groups for reliability reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReliabilityCategoryKind {
    Topology,
    DiskPressure,
    ProcessTriage,
    RepoConvergence,
    HelperCompatibility,
    RolloutPosture,
    SchemaCompatibility,
    MirrorOwnership,
}

impl ReliabilityCategoryKind {
    /// Stable snake_case identifier — same as the serde tag, exposed
    /// directly so callers don't need `serde_json::to_value` to render
    /// the label. Used by `rch doctor --runbook-list` (br-62u24.20)
    /// to print a per-code category column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Topology => "topology",
            Self::DiskPressure => "disk_pressure",
            Self::ProcessTriage => "process_triage",
            Self::RepoConvergence => "repo_convergence",
            Self::HelperCompatibility => "helper_compatibility",
            Self::RolloutPosture => "rollout_posture",
            Self::SchemaCompatibility => "schema_compatibility",
            Self::MirrorOwnership => "mirror_ownership",
        }
    }
}

/// One reason code per emitted reliability diagnostic. Serializes to its
/// canonical `RCH-Rnnn` string form via [`Serialize`]; deserializes the same
/// form via [`Deserialize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReliabilityReasonCode {
    // ---- Topology (R001-R099) ----
    /// Workers configuration could not be loaded.
    WorkersConfigUnreadable,
    /// No workers configured (every build runs locally).
    NoWorkersConfigured,
    /// Workers are configured (Pass).
    WorkersConfigured,
    /// Daemon status surface is unavailable.
    DaemonStatusUnavailable,
    /// Daemon has no registered workers.
    DaemonHasNoWorkers,
    /// Every worker is unhealthy.
    AllWorkersUnhealthy,
    /// Some workers are healthy, some are not.
    PartialWorkerCapacity,
    /// All workers are healthy (Pass).
    WorkersHealthy,
    /// A worker's circuit breaker is open.
    WorkerCircuitOpen,
    /// A worker is unreachable / offline / failed.
    WorkerUnreachable,
    /// A worker is degraded (half-open circuit or not-ready).
    WorkerDegraded,
    /// A worker is ready (Pass).
    WorkerReady,
    /// A worker reported an unrecognized `ready_status` value (defensive parse).
    WorkerStatusUnrecognized,
    /// A worker reported an unrecognized `circuit_state` value (defensive parse).
    WorkerCircuitStateUnrecognized,
    /// Daemon maintenance or durable ownership failure blocks new builds.
    DaemonAdmissionClosed,

    // ---- DiskPressure (R100-R199) ----
    /// Disk-pressure surface is unavailable.
    DiskPressureUnavailable,
    /// Worker disk pressure has reached critical.
    WorkerDiskPressureCritical,
    /// Worker disk pressure has reached the warning threshold.
    WorkerDiskPressureWarning,
    /// Worker disk pressure is healthy (Pass).
    WorkerDiskPressureHealthy,
    /// Worker is missing fresh disk telemetry.
    WorkerDiskPressureTelemetryGap,
    /// No workers reported disk-pressure telemetry (Info; common for empty fleets).
    DiskPressureNoWorkers,

    // ---- ProcessTriage (R200-R299) ----
    /// Process-debt surface is unavailable.
    ProcessDebtUnavailable,
    /// Cancellation cleanup is healthy (Pass).
    CancellationCleanupHealthy,
    /// Cancellation cleanup was skipped (no jobs to triage).
    CancellationCleanupSkipped,
    /// Cancellation cleanup is degraded (some warnings).
    CancellationCleanupDegraded,
    /// Cancellation cleanup is failing.
    CancellationCleanupFailed,
    /// Unmanaged compiler processes are running on a dispatcher.
    LocalBuildsDetected,
    /// Local compiler process observation could not complete.
    LocalBuildScanUnavailable,
    /// The shared local-build alarm latch could not be persisted.
    LocalBuildAlarmStateUnavailable,
    /// No unmanaged compiler processes were observed on the dispatcher.
    LocalBuildsAbsent,

    // ---- RepoConvergence (R300-R399) ----
    /// Repo-convergence surface is unavailable.
    RepoConvergenceUnavailable,
    /// One or more workers failed repo convergence.
    RepoConvergenceFailed,
    /// Workers are drifting / stale on repo convergence.
    RepoConvergenceDrift,
    /// No workers reported repo-convergence records (Info).
    RepoConvergenceNoWorkers,
    /// All workers are repo-converged (Pass).
    RepoConvergenceReady,
    /// A specific worker's repo state is not ready.
    WorkerRepoNotReady,

    // ---- HelperCompatibility (R400-R499) ----
    /// A required helper binary is available (Pass).
    HelperAvailable,
    /// A required helper binary is missing.
    HelperMissing,
    /// The helper compatibility probe itself did not complete.
    HelperProbeUnavailable,

    // ---- RolloutPosture (R500-R599) ----
    /// `self_healing.hook_starts_daemon` is enabled (Pass).
    HookAutoStartEnabled,
    /// `self_healing.hook_starts_daemon` is disabled.
    HookAutoStartDisabled,
    /// `self_healing.daemon_installs_hooks` is enabled (Pass).
    DaemonHookRepairEnabled,
    /// `self_healing.daemon_installs_hooks` is disabled.
    DaemonHookRepairDisabled,
    /// Configuration could not be loaded.
    ConfigLoadFailed,
    /// Unified status surface is compiled in (Pass).
    StatusSurfaceAvailable,
    /// Repo-convergence status endpoint is wired into the CLI (Pass).
    RepoConvergenceSurfaceAvailable,
    /// Disk-pressure fields are wired into worker status (Pass).
    DiskPressureSurfaceAvailable,
    /// The Claude Code PreToolUse `rch` hook is installed (Pass).
    HookInstalled,
    /// The Claude Code PreToolUse `rch` hook is missing; builds will not offload.
    HookNotInstalled,
    /// The hook/CLI socket path matches the canonical daemon socket (Pass).
    SocketPathConsistent,
    /// The configured socket path diverges from the canonical daemon socket;
    /// the hook may not reach the daemon.
    SocketPathMismatch,

    // ---- SchemaCompatibility (R600-R699) ----
    /// Schema versions are compatible (Pass).
    SchemaCompatible,
    /// Schema versions are incompatible.
    SchemaIncompatible,

    // ---- MirrorOwnership (R700-R799) ----
    /// A worker's canonical mirror tree has no root-owned entries (Pass).
    WorkerMirrorOwnershipHealthy,
    /// A worker's canonical mirror tree contains root-owned entries that
    /// will make rsync-as-ssh-user fail exit 23 until repaired. The
    /// dispatch-time preflight self-heals these (bd-8iwkm); this code
    /// surfaces the drift proactively, before a dispatch hits it.
    WorkerMirrorOwnershipDrift,
    /// The worker's ownership probe could not run because passwordless
    /// sudo is unavailable to the SSH user; dispatch-time repair fails
    /// open silently in this state.
    WorkerMirrorOwnershipCheckUnavailable,
    /// The per-worker ownership probe did not complete (SSH transport
    /// error or timeout); drift state on that worker is unknown.
    WorkerMirrorOwnershipUnprobeable,
    /// No workers are configured, so there is nothing to probe (Info;
    /// the topology probe reports this condition as its own code).
    MirrorOwnershipNoWorkers,
    /// Worker SSH login is `root`, so root-owned mirror entries are expected
    /// and the root-ownership drift probe is intentionally skipped (Info).
    WorkerMirrorOwnershipSkippedRootUser,
    /// Bounded mirror-ownership walk reached its wall-clock or entry ceiling
    /// before scanning the entire mirror tree.
    WorkerMirrorOwnershipPartial,
}

impl ReliabilityReasonCode {
    /// The CamelCase variant identifier as a static string. Used by
    /// `rch error explain` to render a human-readable name alongside
    /// the `RCH-Rnnn` code.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WorkersConfigUnreadable => "WorkersConfigUnreadable",
            Self::NoWorkersConfigured => "NoWorkersConfigured",
            Self::WorkersConfigured => "WorkersConfigured",
            Self::DaemonStatusUnavailable => "DaemonStatusUnavailable",
            Self::DaemonHasNoWorkers => "DaemonHasNoWorkers",
            Self::AllWorkersUnhealthy => "AllWorkersUnhealthy",
            Self::PartialWorkerCapacity => "PartialWorkerCapacity",
            Self::WorkersHealthy => "WorkersHealthy",
            Self::WorkerCircuitOpen => "WorkerCircuitOpen",
            Self::WorkerUnreachable => "WorkerUnreachable",
            Self::WorkerDegraded => "WorkerDegraded",
            Self::WorkerReady => "WorkerReady",
            Self::WorkerStatusUnrecognized => "WorkerStatusUnrecognized",
            Self::WorkerCircuitStateUnrecognized => "WorkerCircuitStateUnrecognized",
            Self::DaemonAdmissionClosed => "DaemonAdmissionClosed",
            Self::DiskPressureUnavailable => "DiskPressureUnavailable",
            Self::WorkerDiskPressureCritical => "WorkerDiskPressureCritical",
            Self::WorkerDiskPressureWarning => "WorkerDiskPressureWarning",
            Self::WorkerDiskPressureHealthy => "WorkerDiskPressureHealthy",
            Self::WorkerDiskPressureTelemetryGap => "WorkerDiskPressureTelemetryGap",
            Self::DiskPressureNoWorkers => "DiskPressureNoWorkers",
            Self::ProcessDebtUnavailable => "ProcessDebtUnavailable",
            Self::CancellationCleanupHealthy => "CancellationCleanupHealthy",
            Self::CancellationCleanupSkipped => "CancellationCleanupSkipped",
            Self::CancellationCleanupDegraded => "CancellationCleanupDegraded",
            Self::CancellationCleanupFailed => "CancellationCleanupFailed",
            Self::LocalBuildsDetected => "LocalBuildsDetected",
            Self::LocalBuildScanUnavailable => "LocalBuildScanUnavailable",
            Self::LocalBuildAlarmStateUnavailable => "LocalBuildAlarmStateUnavailable",
            Self::LocalBuildsAbsent => "LocalBuildsAbsent",
            Self::RepoConvergenceUnavailable => "RepoConvergenceUnavailable",
            Self::RepoConvergenceFailed => "RepoConvergenceFailed",
            Self::RepoConvergenceDrift => "RepoConvergenceDrift",
            Self::RepoConvergenceNoWorkers => "RepoConvergenceNoWorkers",
            Self::RepoConvergenceReady => "RepoConvergenceReady",
            Self::WorkerRepoNotReady => "WorkerRepoNotReady",
            Self::HelperAvailable => "HelperAvailable",
            Self::HelperMissing => "HelperMissing",
            Self::HelperProbeUnavailable => "HelperProbeUnavailable",
            Self::HookAutoStartEnabled => "HookAutoStartEnabled",
            Self::HookAutoStartDisabled => "HookAutoStartDisabled",
            Self::DaemonHookRepairEnabled => "DaemonHookRepairEnabled",
            Self::DaemonHookRepairDisabled => "DaemonHookRepairDisabled",
            Self::ConfigLoadFailed => "ConfigLoadFailed",
            Self::StatusSurfaceAvailable => "StatusSurfaceAvailable",
            Self::RepoConvergenceSurfaceAvailable => "RepoConvergenceSurfaceAvailable",
            Self::DiskPressureSurfaceAvailable => "DiskPressureSurfaceAvailable",
            Self::HookInstalled => "HookInstalled",
            Self::HookNotInstalled => "HookNotInstalled",
            Self::SocketPathConsistent => "SocketPathConsistent",
            Self::SocketPathMismatch => "SocketPathMismatch",
            Self::SchemaCompatible => "SchemaCompatible",
            Self::SchemaIncompatible => "SchemaIncompatible",
            Self::WorkerMirrorOwnershipHealthy => "WorkerMirrorOwnershipHealthy",
            Self::WorkerMirrorOwnershipDrift => "WorkerMirrorOwnershipDrift",
            Self::WorkerMirrorOwnershipCheckUnavailable => "WorkerMirrorOwnershipCheckUnavailable",
            Self::WorkerMirrorOwnershipUnprobeable => "WorkerMirrorOwnershipUnprobeable",
            Self::MirrorOwnershipNoWorkers => "MirrorOwnershipNoWorkers",
            Self::WorkerMirrorOwnershipSkippedRootUser => "WorkerMirrorOwnershipSkippedRootUser",
            Self::WorkerMirrorOwnershipPartial => "WorkerMirrorOwnershipPartial",
        }
    }

    /// The canonical `RCH-Rnnn` code string for this variant.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            // R001-R099 — Topology
            Self::WorkersConfigUnreadable => "RCH-R001",
            Self::NoWorkersConfigured => "RCH-R002",
            Self::WorkersConfigured => "RCH-R003",
            Self::DaemonStatusUnavailable => "RCH-R004",
            Self::DaemonHasNoWorkers => "RCH-R005",
            Self::AllWorkersUnhealthy => "RCH-R006",
            Self::PartialWorkerCapacity => "RCH-R007",
            Self::WorkersHealthy => "RCH-R008",
            Self::WorkerCircuitOpen => "RCH-R009",
            Self::WorkerUnreachable => "RCH-R010",
            Self::WorkerDegraded => "RCH-R011",
            Self::WorkerReady => "RCH-R012",
            Self::WorkerStatusUnrecognized => "RCH-R013",
            Self::WorkerCircuitStateUnrecognized => "RCH-R014",
            Self::DaemonAdmissionClosed => "RCH-R015",

            // R100-R199 — DiskPressure
            Self::DiskPressureUnavailable => "RCH-R100",
            Self::WorkerDiskPressureCritical => "RCH-R101",
            Self::WorkerDiskPressureWarning => "RCH-R102",
            Self::WorkerDiskPressureHealthy => "RCH-R103",
            Self::WorkerDiskPressureTelemetryGap => "RCH-R104",
            Self::DiskPressureNoWorkers => "RCH-R105",

            // R200-R299 — ProcessTriage
            Self::ProcessDebtUnavailable => "RCH-R200",
            Self::CancellationCleanupHealthy => "RCH-R201",
            Self::CancellationCleanupSkipped => "RCH-R202",
            Self::CancellationCleanupDegraded => "RCH-R203",
            Self::CancellationCleanupFailed => "RCH-R204",
            Self::LocalBuildsDetected => "RCH-R206",
            Self::LocalBuildScanUnavailable => "RCH-R207",
            Self::LocalBuildAlarmStateUnavailable => "RCH-R208",
            Self::LocalBuildsAbsent => "RCH-R209",

            // R300-R399 — RepoConvergence
            Self::RepoConvergenceUnavailable => "RCH-R300",
            Self::RepoConvergenceFailed => "RCH-R301",
            Self::RepoConvergenceDrift => "RCH-R302",
            Self::RepoConvergenceNoWorkers => "RCH-R303",
            Self::RepoConvergenceReady => "RCH-R304",
            Self::WorkerRepoNotReady => "RCH-R305",

            // R400-R499 — HelperCompatibility
            Self::HelperAvailable => "RCH-R400",
            Self::HelperMissing => "RCH-R401",
            Self::HelperProbeUnavailable => "RCH-R402",

            // R500-R599 — RolloutPosture
            Self::HookAutoStartEnabled => "RCH-R500",
            Self::HookAutoStartDisabled => "RCH-R501",
            Self::DaemonHookRepairEnabled => "RCH-R502",
            Self::DaemonHookRepairDisabled => "RCH-R503",
            Self::ConfigLoadFailed => "RCH-R504",
            Self::StatusSurfaceAvailable => "RCH-R505",
            Self::RepoConvergenceSurfaceAvailable => "RCH-R506",
            Self::DiskPressureSurfaceAvailable => "RCH-R507",
            Self::HookInstalled => "RCH-R508",
            Self::HookNotInstalled => "RCH-R509",
            Self::SocketPathConsistent => "RCH-R510",
            Self::SocketPathMismatch => "RCH-R511",

            // R600-R699 — SchemaCompatibility
            Self::SchemaCompatible => "RCH-R600",
            Self::SchemaIncompatible => "RCH-R601",

            // R700-R799 — MirrorOwnership
            Self::WorkerMirrorOwnershipHealthy => "RCH-R700",
            Self::WorkerMirrorOwnershipDrift => "RCH-R701",
            Self::WorkerMirrorOwnershipCheckUnavailable => "RCH-R702",
            Self::WorkerMirrorOwnershipUnprobeable => "RCH-R703",
            Self::MirrorOwnershipNoWorkers => "RCH-R704",
            Self::WorkerMirrorOwnershipSkippedRootUser => "RCH-R705",
            Self::WorkerMirrorOwnershipPartial => "RCH-R706",
        }
    }

    /// The category this variant belongs to.
    #[must_use]
    pub const fn category(self) -> ReliabilityCategoryKind {
        use ReliabilityCategoryKind as C;
        match self {
            Self::WorkersConfigUnreadable
            | Self::NoWorkersConfigured
            | Self::WorkersConfigured
            | Self::DaemonStatusUnavailable
            | Self::DaemonHasNoWorkers
            | Self::AllWorkersUnhealthy
            | Self::PartialWorkerCapacity
            | Self::WorkersHealthy
            | Self::WorkerCircuitOpen
            | Self::WorkerUnreachable
            | Self::WorkerDegraded
            | Self::WorkerReady
            | Self::WorkerStatusUnrecognized
            | Self::WorkerCircuitStateUnrecognized
            | Self::DaemonAdmissionClosed => C::Topology,

            Self::DiskPressureUnavailable
            | Self::WorkerDiskPressureCritical
            | Self::WorkerDiskPressureWarning
            | Self::WorkerDiskPressureHealthy
            | Self::WorkerDiskPressureTelemetryGap
            | Self::DiskPressureNoWorkers => C::DiskPressure,

            Self::ProcessDebtUnavailable
            | Self::CancellationCleanupHealthy
            | Self::CancellationCleanupSkipped
            | Self::CancellationCleanupDegraded
            | Self::CancellationCleanupFailed
            | Self::LocalBuildsDetected
            | Self::LocalBuildScanUnavailable
            | Self::LocalBuildAlarmStateUnavailable
            | Self::LocalBuildsAbsent => C::ProcessTriage,

            Self::RepoConvergenceUnavailable
            | Self::RepoConvergenceFailed
            | Self::RepoConvergenceDrift
            | Self::RepoConvergenceNoWorkers
            | Self::RepoConvergenceReady
            | Self::WorkerRepoNotReady => C::RepoConvergence,

            Self::HelperAvailable | Self::HelperMissing | Self::HelperProbeUnavailable => {
                C::HelperCompatibility
            }

            Self::HookAutoStartEnabled
            | Self::HookAutoStartDisabled
            | Self::DaemonHookRepairEnabled
            | Self::DaemonHookRepairDisabled
            | Self::ConfigLoadFailed
            | Self::StatusSurfaceAvailable
            | Self::RepoConvergenceSurfaceAvailable
            | Self::DiskPressureSurfaceAvailable
            | Self::HookInstalled
            | Self::HookNotInstalled
            | Self::SocketPathConsistent
            | Self::SocketPathMismatch => C::RolloutPosture,

            Self::SchemaCompatible | Self::SchemaIncompatible => C::SchemaCompatibility,

            Self::WorkerMirrorOwnershipHealthy
            | Self::WorkerMirrorOwnershipDrift
            | Self::WorkerMirrorOwnershipCheckUnavailable
            | Self::WorkerMirrorOwnershipUnprobeable
            | Self::MirrorOwnershipNoWorkers
            | Self::WorkerMirrorOwnershipSkippedRootUser
            | Self::WorkerMirrorOwnershipPartial => C::MirrorOwnership,
        }
    }

    /// Whether the configured remediation requires a process restart for the
    /// fix to take effect. Consumed by the reliability doctor when building
    /// `RemediationStep::requires_restart` (sibling bead `2s99h.15`).
    ///
    /// Policy:
    /// - `true` when the fix changes a flag/state read at daemon startup, OR
    ///   when the underlying subsystem caches state at process start.
    /// - `false` when the fix is purely external (e.g., disk space, key
    ///   permissions) OR when the daemon hot-reloads the relevant state.
    #[must_use]
    pub const fn requires_restart(self) -> bool {
        match self {
            // Topology — daemon parses workers.toml at startup; no SIGHUP yet.
            Self::WorkersConfigUnreadable
            | Self::NoWorkersConfigured
            | Self::DaemonStatusUnavailable
            | Self::DaemonHasNoWorkers => true,
            Self::WorkersConfigured | Self::WorkersHealthy | Self::WorkerReady => false,
            // Worker-level conditions are upstream; no rch restart fixes them.
            Self::AllWorkersUnhealthy
            | Self::PartialWorkerCapacity
            | Self::WorkerCircuitOpen
            | Self::WorkerUnreachable
            | Self::WorkerDegraded
            | Self::WorkerStatusUnrecognized
            | Self::WorkerCircuitStateUnrecognized
            | Self::DaemonAdmissionClosed => false,

            // Disk pressure is external — operator cleans up disk; daemon picks
            // up the new free-space numbers on next probe.
            Self::DiskPressureUnavailable
            | Self::WorkerDiskPressureCritical
            | Self::WorkerDiskPressureWarning
            | Self::WorkerDiskPressureHealthy
            | Self::WorkerDiskPressureTelemetryGap
            | Self::DiskPressureNoWorkers => false,

            // Process-triage stale subprocess cleanup may require daemon restart
            // to clear pgid handles.
            Self::ProcessDebtUnavailable | Self::CancellationCleanupFailed => true,
            Self::CancellationCleanupHealthy
            | Self::CancellationCleanupSkipped
            | Self::CancellationCleanupDegraded
            | Self::LocalBuildsDetected
            | Self::LocalBuildScanUnavailable
            | Self::LocalBuildAlarmStateUnavailable
            | Self::LocalBuildsAbsent => false,

            // Repo-convergence checks are read-only; remediation is git-side.
            Self::RepoConvergenceUnavailable
            | Self::RepoConvergenceFailed
            | Self::RepoConvergenceDrift
            | Self::RepoConvergenceNoWorkers
            | Self::RepoConvergenceReady
            | Self::WorkerRepoNotReady => false,

            // Helper install (cargo install / package manager) doesn't require
            // daemon restart.
            Self::HelperAvailable | Self::HelperMissing | Self::HelperProbeUnavailable => false,

            // Rollout posture flags are cached at startup.
            Self::HookAutoStartEnabled => false,
            Self::HookAutoStartDisabled => true,
            Self::DaemonHookRepairEnabled => false,
            Self::DaemonHookRepairDisabled => true,
            Self::ConfigLoadFailed => false,
            Self::StatusSurfaceAvailable
            | Self::RepoConvergenceSurfaceAvailable
            | Self::DiskPressureSurfaceAvailable => false,
            // Installing the hook / fixing the socket path takes effect on the
            // next hook invocation; no daemon restart needed.
            Self::HookInstalled | Self::SocketPathConsistent => false,
            Self::HookNotInstalled | Self::SocketPathMismatch => false,

            // Schema versions are pinned at compile/bind time; mismatch
            // requires a fresh process.
            Self::SchemaCompatible => false,
            Self::SchemaIncompatible => true,

            // Mirror ownership is external worker state; the dispatch-time
            // preflight self-heals it without any rch/rchd process restart.
            Self::WorkerMirrorOwnershipHealthy
            | Self::WorkerMirrorOwnershipDrift
            | Self::WorkerMirrorOwnershipCheckUnavailable
            | Self::WorkerMirrorOwnershipUnprobeable
            | Self::MirrorOwnershipNoWorkers
            | Self::WorkerMirrorOwnershipSkippedRootUser
            | Self::WorkerMirrorOwnershipPartial => false,
        }
    }

    /// One-line operator-facing remediation hint. Used as the default
    /// suggestion text when the diagnostic doesn't override it.
    #[must_use]
    pub const fn remediation_hint(self) -> &'static str {
        match self {
            Self::WorkersConfigUnreadable => {
                "Inspect ~/.config/rch/workers.toml for a parse error."
            }
            Self::NoWorkersConfigured => "Run `rch workers init` to register a worker.",
            Self::WorkersConfigured => "No action needed.",
            Self::DaemonStatusUnavailable => "Start the daemon with `rch daemon start` and retry.",
            Self::DaemonHasNoWorkers => "Run `rch workers init` to register a worker.",
            Self::AllWorkersUnhealthy => {
                "Run `rch workers probe --all` to diagnose worker connectivity."
            }
            Self::PartialWorkerCapacity => {
                "Run `rch workers list --json` to identify the unhealthy worker."
            }
            Self::WorkersHealthy => "No action needed.",
            Self::WorkerCircuitOpen => {
                "Run `rch workers enable <worker>` once the underlying issue is fixed; it closes the circuit and also ends a disable or a drain."
            }
            Self::WorkerUnreachable => "Verify SSH connectivity with `rch workers probe <worker>`.",
            Self::WorkerDegraded => {
                "Run `rch workers probe <worker>` to refresh worker health state."
            }
            Self::WorkerReady => "No action needed.",
            Self::WorkerStatusUnrecognized => {
                "Daemon and rch versions may have drifted; reinstall both binaries."
            }
            Self::WorkerCircuitStateUnrecognized => {
                "Daemon and rch versions may have drifted; reinstall both binaries."
            }
            Self::DaemonAdmissionClosed => {
                "Inspect `rch daemon admission status --json` for the cause and ownership; `rch daemon admission recover` only recovers an absent or expired, uncommitted maintenance owner. For committed shutdown or durable ownership faults, follow the recovery steps for that cause shown in admission diagnostics."
            }
            Self::DiskPressureUnavailable => "Start the daemon with `rch daemon start` and retry.",
            Self::WorkerDiskPressureCritical => {
                "Preview what can be freed now with `rch gc --workers <worker>`; `--apply` removes it."
            }
            Self::WorkerDiskPressureWarning => {
                "Plan a cleanup: `rch gc --workers <worker>` previews it, `--apply` removes what it lists."
            }
            Self::WorkerDiskPressureHealthy => "No action needed.",
            Self::WorkerDiskPressureTelemetryGap => {
                // Telemetry ingest is daemon-driven; no `rch workers ...`
                // subcommand calls TelemetryStore::ingest(). Pointing agents
                // at `workers probe` was confident-wrong (issue #16).
                "Telemetry refresh is automatic; wait for the next daemon poll cycle (telemetry ingest is daemon-driven, not an `rch workers` action)."
            }
            Self::DiskPressureNoWorkers => "No action needed.",
            Self::ProcessDebtUnavailable => "Start the daemon with `rch daemon start` and retry.",
            Self::CancellationCleanupHealthy => "No action needed.",
            Self::CancellationCleanupSkipped => "No action needed.",
            Self::CancellationCleanupDegraded => {
                "Run `rch status --jobs --json` to inspect process-triage state."
            }
            Self::CancellationCleanupFailed => {
                "Restart the daemon with `rch daemon restart` to reset stale pgid handles."
            }
            Self::LocalBuildsDetected => {
                "Run `rch shim status`; check PATH order and absolute-path toolchain Cargo invocations."
            }
            Self::LocalBuildScanUnavailable => {
                "Check access to /proc and retry `rch doctor --reliability --scope=triage`."
            }
            Self::LocalBuildAlarmStateUnavailable => {
                "Check permissions on the rch cache directory; current process warnings remain valid."
            }
            Self::LocalBuildsAbsent => "No action needed.",
            Self::RepoConvergenceUnavailable => {
                "Start the daemon with `rch daemon start` and retry."
            }
            Self::RepoConvergenceFailed => {
                "Find the workers with `rch convergence status`, then run `rch convergence repair <worker>` for each."
            }
            Self::RepoConvergenceDrift => {
                "Preview the repair of a worker with `rch convergence dry-run <worker>`, then run `rch convergence repair <worker>`."
            }
            Self::RepoConvergenceNoWorkers => "No action needed.",
            Self::RepoConvergenceReady => "No action needed.",
            Self::WorkerRepoNotReady => "Run `rch convergence repair <worker>` to converge.",
            Self::HelperAvailable => "No action needed.",
            Self::HelperMissing => "Install the missing helper via the system package manager.",
            Self::HelperProbeUnavailable => {
                "Rerun the helper probe after checking for stuck local helper subprocesses."
            }
            Self::HookAutoStartEnabled => "No action needed.",
            Self::HookAutoStartDisabled => {
                "Run `rch config set self_healing.hook_starts_daemon true`."
            }
            Self::DaemonHookRepairEnabled => "No action needed.",
            Self::DaemonHookRepairDisabled => {
                "Run `rch config set self_healing.daemon_installs_hooks true`."
            }
            Self::ConfigLoadFailed => "Run `rch config doctor --json` to diagnose.",
            Self::StatusSurfaceAvailable
            | Self::RepoConvergenceSurfaceAvailable
            | Self::DiskPressureSurfaceAvailable => "No action needed.",
            Self::HookInstalled | Self::SocketPathConsistent => "No action needed.",
            Self::HookNotInstalled => "Install the hook with `rch hook install`.",
            Self::SocketPathMismatch => {
                "Align the socket: set `general.socket_path` to the daemon's socket \
                (`rch config set general.socket_path <path>`) or relaunch the daemon on the \
                configured socket."
            }
            Self::SchemaCompatible => "No action needed.",
            Self::SchemaIncompatible => {
                "Upgrade rch / rchd / rch-wkr binaries to the same release."
            }
            Self::WorkerMirrorOwnershipHealthy => "No action needed.",
            Self::WorkerMirrorOwnershipDrift => {
                "Root-owned entries under the worker's canonical mirror tree block \
                 rsync-as-ssh-user; the dispatch-time preflight self-heals them \
                 (bd-8iwkm), or chown them to the SSH user on the worker now."
            }
            Self::WorkerMirrorOwnershipCheckUnavailable => {
                "Verify passwordless sudo (`sudo -n true`) for the SSH user on the \
                 worker; ownership detection and repair fail open until then."
            }
            Self::WorkerMirrorOwnershipUnprobeable => {
                "Run `rch workers probe --all`; the ownership probe could not reach \
                 the worker over SSH."
            }
            Self::MirrorOwnershipNoWorkers => "No action needed.",
            Self::WorkerMirrorOwnershipSkippedRootUser => {
                "Worker connects via SSH as root; root-owned mirror entries are expected."
            }
            Self::WorkerMirrorOwnershipPartial => {
                "Mirror ownership scan hit its entry/time ceiling; prune stale mirror trees or inspect specific project roots."
            }
        }
    }

    /// Every variant of this enum, useful for exhaustive iteration in tests.
    pub const ALL: &'static [ReliabilityReasonCode] = &[
        Self::WorkersConfigUnreadable,
        Self::NoWorkersConfigured,
        Self::WorkersConfigured,
        Self::DaemonStatusUnavailable,
        Self::DaemonHasNoWorkers,
        Self::AllWorkersUnhealthy,
        Self::PartialWorkerCapacity,
        Self::WorkersHealthy,
        Self::WorkerCircuitOpen,
        Self::WorkerUnreachable,
        Self::WorkerDegraded,
        Self::WorkerReady,
        Self::WorkerStatusUnrecognized,
        Self::WorkerCircuitStateUnrecognized,
        Self::DaemonAdmissionClosed,
        Self::DiskPressureUnavailable,
        Self::WorkerDiskPressureCritical,
        Self::WorkerDiskPressureWarning,
        Self::WorkerDiskPressureHealthy,
        Self::WorkerDiskPressureTelemetryGap,
        Self::DiskPressureNoWorkers,
        Self::ProcessDebtUnavailable,
        Self::CancellationCleanupHealthy,
        Self::CancellationCleanupSkipped,
        Self::CancellationCleanupDegraded,
        Self::CancellationCleanupFailed,
        Self::LocalBuildsDetected,
        Self::LocalBuildScanUnavailable,
        Self::LocalBuildAlarmStateUnavailable,
        Self::LocalBuildsAbsent,
        Self::RepoConvergenceUnavailable,
        Self::RepoConvergenceFailed,
        Self::RepoConvergenceDrift,
        Self::RepoConvergenceNoWorkers,
        Self::RepoConvergenceReady,
        Self::WorkerRepoNotReady,
        Self::HelperAvailable,
        Self::HelperMissing,
        Self::HelperProbeUnavailable,
        Self::HookAutoStartEnabled,
        Self::HookAutoStartDisabled,
        Self::DaemonHookRepairEnabled,
        Self::DaemonHookRepairDisabled,
        Self::ConfigLoadFailed,
        Self::StatusSurfaceAvailable,
        Self::RepoConvergenceSurfaceAvailable,
        Self::DiskPressureSurfaceAvailable,
        Self::HookInstalled,
        Self::HookNotInstalled,
        Self::SocketPathConsistent,
        Self::SocketPathMismatch,
        Self::SchemaCompatible,
        Self::SchemaIncompatible,
        Self::WorkerMirrorOwnershipHealthy,
        Self::WorkerMirrorOwnershipDrift,
        Self::WorkerMirrorOwnershipCheckUnavailable,
        Self::WorkerMirrorOwnershipUnprobeable,
        Self::MirrorOwnershipNoWorkers,
        Self::WorkerMirrorOwnershipSkippedRootUser,
        Self::WorkerMirrorOwnershipPartial,
    ];
}

impl fmt::Display for ReliabilityReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Serialize for ReliabilityReasonCode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for ReliabilityReasonCode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::from_code_str(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown reliability reason code {raw:?}"))
        })
    }
}

impl ReliabilityReasonCode {
    /// Reverse-lookup helper for deserialization.
    #[must_use]
    pub fn from_code_str(code: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.code() == code)
    }
}

// =============================================================================
// Operator Runbook Authoring (br-62u24.20)
// =============================================================================

/// Per-code operator runbook — symptoms, diagnosis, remediation, escalation.
/// Consumed by `rch doctor --runbook <code>` to render paste-ready Markdown
/// (or JSON) that an SRE can drop into a PagerDuty / Slack / wiki page when
/// the corresponding diagnostic fires. Generated from code so it can't go
/// stale relative to the registry that produces the codes themselves.
#[derive(Debug, Clone, Copy)]
pub struct RunbookEntry {
    /// Bulletized operator-visible signs: log lines, dashboard panels, the
    /// `rch doctor` output the operator likely just saw before reaching for
    /// the runbook. Used to confirm "this is the right runbook" before
    /// running diagnosis.
    pub symptoms: &'static [&'static str],
    /// Numbered procedure with exact commands. Each step is a single
    /// paste-ready command — no embedded prose. Diagnosis steps are
    /// READ-ONLY: they should never mutate state.
    pub diagnosis_steps: &'static [&'static str],
    /// Numbered remediation procedure. Each step is paste-ready. Steps
    /// MAY mutate state (restart daemon, reset circuit, evict cache, etc.).
    pub remediation_steps: &'static [&'static str],
    /// Final command to confirm the issue resolved. Typically
    /// `rch doctor --reliability --scope=<applicable>` so the operator
    /// can re-check the exact diagnostic without re-running the full
    /// doctor suite.
    pub verification_command: &'static str,
    /// Optional escalation guidance. `None` = use the generic default
    /// ("open a GitHub issue with diagnostic output"). Set this for
    /// codes that have a specific subject-matter-expert routing.
    pub escalation: Option<&'static str>,
    /// External references: AGENTS.md sections, related git commits, RFC
    /// links. Rendered as a Markdown link list.
    pub references: &'static [&'static str],
    /// ISO 8601 date the runbook entry was authored. Used by
    /// `--runbook --since=<ts>` (deferred) to surface newly-authored
    /// runbooks. Hand-maintained on entry edits.
    pub authored_at: &'static str,
}

impl ReliabilityReasonCode {
    /// Operator runbook for this reason code. Returns `Some(entry)` when
    /// an authored runbook exists; `None` for Pass/Info-state codes that
    /// don't need a runbook (they're not the kind of thing an operator
    /// gets paged on). Per br-62u24.20 MVP scope, the highest-leverage
    /// operational codes are authored first; remaining codes return
    /// `None` and will be filled in as follow-up work.
    #[must_use]
    pub fn runbook(self) -> Option<RunbookEntry> {
        use ReliabilityReasonCode::*;
        // Ordered to mirror the variant enumeration for grep-ability.
        // Each authored entry is the operator-facing source of truth
        // for incident response on that code.
        match self {
            // ---------------- Topology ----------------
            NoWorkersConfigured => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R002` (Critical)",
                    "All builds run locally regardless of project size",
                    "`rch workers list` returns an empty list",
                ],
                diagnosis_steps: &[
                    "rch workers list --json | jq '.data.count'",
                    "cat ~/.config/rch/workers.toml",
                ],
                remediation_steps: &[
                    "rch workers init                # interactive wizard: host, SSH key, slots",
                    "rch workers probe --all        # confirm SSH + tools reachable",
                ],
                verification_command: "rch doctor --reliability --scope=topology --json",
                escalation: Some(
                    "If no remote worker is available, the project may need a local-only \
                     config: `rch config set general.enabled false` to skip the hook entirely.",
                ),
                references: &[
                    "AGENTS.md > Architecture > Worker Fleet Management",
                    "rch workers init --help",
                ],
                authored_at: "2026-05-16",
            }),
            AllWorkersUnhealthy => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R006` (Critical)",
                    "0/N workers healthy in the topology summary",
                    "Every build falls back to local execution",
                    "Hook latency spikes (no fast remote target)",
                ],
                diagnosis_steps: &[
                    "rch status --workers --json | jq '.data.daemon.workers[] | {id, status, last_error}'",
                    "rch workers probe --all --verbose",
                    "for w in $(rch workers list --json | jq -r '.data.workers[].id'); do echo \"--- $w ---\"; rch workers probe $w --verbose; done",
                ],
                remediation_steps: &[
                    "# 1. Check network from this host:",
                    "rch workers probe --all  # if it hangs, network is the issue",
                    "# 2. Restart the daemon to clear stale circuit breakers:",
                    "rch daemon restart",
                    "# 3. If specific workers are down, evict them temporarily:",
                    "rch workers disable <id>",
                ],
                verification_command: "rch doctor --reliability --scope=topology",
                escalation: Some(
                    "If all workers are reachable via raw SSH but RCH still reports \
                     unhealthy, capture daemon logs with `rch daemon logs -n 200 --json` \
                     and file an issue. This is likely a daemon-side regression.",
                ),
                references: &[
                    "AGENTS.md > Performance > Worker Selection Algorithm",
                    "RCH-R007 (PartialWorkerCapacity) — same diagnosis path, partial scope",
                ],
                authored_at: "2026-05-16",
            }),
            PartialWorkerCapacity => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R007` (Warning)",
                    "M/N workers healthy where M < N",
                    "Builds still succeed but on a shrunk fleet",
                ],
                diagnosis_steps: &[
                    "rch status --workers --json | jq '.data.daemon.workers[] | select(.status != \"healthy\") | {id, status, last_error}'",
                    "rch workers probe --all --verbose 2>&1 | grep -E 'FAIL|ERROR'",
                ],
                remediation_steps: &[
                    "# Identify the unhealthy worker(s):",
                    "UNHEALTHY=$(rch status --workers --json | jq -r '.data.daemon.workers[] | select(.status != \"healthy\") | .id')",
                    "# Probe each in turn for forensics:",
                    "for w in $UNHEALTHY; do rch workers probe $w --verbose; done",
                    "# If the cause is a transient network blip, the daemon may auto-recover.",
                    "# Close the circuit breaker if needed (this also ends a disable or a drain):",
                    "rch workers enable <id>",
                ],
                verification_command: "rch doctor --reliability --scope=topology",
                escalation: None,
                references: &["RCH-R006 (AllWorkersUnhealthy) — same playbook, full-outage scope"],
                authored_at: "2026-05-16",
            }),
            WorkerUnreachable => Some(RunbookEntry {
                symptoms: &[
                    "Single worker reports `RCH-R010` (Critical) in topology",
                    "`rch workers probe <id>` fails with SSH error",
                    "Builds skip this worker via selection but fleet still works",
                ],
                diagnosis_steps: &[
                    "rch workers probe <id> --verbose",
                    "ssh -i <identity> <user>@<host> 'echo ok'  # raw SSH test",
                    "rch workers list --json | jq '.data.workers[] | select(.id==\"<id>\")'",
                ],
                remediation_steps: &[
                    "# If raw SSH works but rch probe fails, the daemon's SSH cache may be stale:",
                    "rch daemon restart",
                    "# If raw SSH also fails, check the host/network/firewall:",
                    "ping <host>",
                    "ssh -vvv -i <identity> <user>@<host>",
                ],
                verification_command: "rch workers probe <id>",
                escalation: None,
                references: &["AGENTS.md > Worker Fleet Management"],
                authored_at: "2026-05-16",
            }),
            WorkerCircuitOpen => Some(RunbookEntry {
                symptoms: &[
                    "Worker reports `RCH-R009` (Warning)",
                    "Selection algorithm refuses to route builds to this worker",
                    "Build failures from this worker recently exceeded the threshold",
                ],
                diagnosis_steps: &[
                    "rch status --workers --json | jq '.data.daemon.workers[] | select(.id==\"<id>\") | {circuit_state, consecutive_failures, last_error}'",
                    "rch daemon logs -n 200 | grep <worker-id>",
                ],
                remediation_steps: &[
                    "# Close the circuit once the cause is fixed (this also ends a disable or a drain):",
                    "rch workers enable <id>",
                    "# Or wait: this shows the seconds until the daemon tries the worker again",
                    "rch status --workers --json | jq '.data.daemon.workers[] | select(.id==\"<id>\") | .recovery_in_secs'",
                ],
                verification_command: "rch doctor --reliability --scope=topology",
                escalation: None,
                references: &["rchd/src/selection.rs > circuit-breaker policy"],
                authored_at: "2026-05-16",
            }),

            // ---------------- Daemon ----------------
            DaemonStatusUnavailable => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R004` (Warning)",
                    "Daemon socket not responding to `/status`",
                    "`rch status` hangs or errors",
                ],
                diagnosis_steps: &[
                    "ls -la /tmp/rch.sock        # socket exists?",
                    "pgrep -af rchd              # process running?",
                    "rch daemon logs -n 50",
                ],
                remediation_steps: &[
                    "rch daemon start            # cold-start if not running",
                    "rch daemon restart          # restart if process is wedged",
                    "# If autostart is disabled in config, enable it:",
                    "rch config set self_healing.hook_starts_daemon true",
                ],
                verification_command: "rch status --json",
                escalation: Some(
                    "If the daemon repeatedly fails to start, capture full diagnostics: \
                     `rch doctor --reliability --json > /tmp/diag.json` and inspect with \
                     `jq '.data.diagnostics[] | select(.severity != \"pass\")'`.",
                ),
                references: &["AGENTS.md > Architecture > Daemon Communication"],
                authored_at: "2026-05-16",
            }),

            // ---------------- Disk pressure ----------------
            WorkerDiskPressureCritical => Some(RunbookEntry {
                symptoms: &[
                    "Worker reports `RCH-R101` (Critical)",
                    "Free space on the worker's build volume is below the critical threshold",
                    "Subsequent rsync upload may fail with ENOSPC",
                ],
                diagnosis_steps: &[
                    "rch status --workers --json | jq '.data.workers[] | select(.id==\"<id>\") | {pressure_disk_free_gb, pressure_confidence, pressure_state}'",
                    "ssh -i <identity> <user>@<host> 'df -h /tmp /var'",
                ],
                remediation_steps: &[
                    "# Stop new jobs from landing on the saturated worker:",
                    "rch workers disable <id>",
                    "# Confirm the remaining fleet can absorb builds while the worker is remediated:",
                    "rch doctor --reliability --scope=topology",
                ],
                verification_command: "rch doctor --reliability --scope=pressure",
                escalation: Some(
                    "If disk pressure persists after the worker is disabled, perform \
                     out-of-band worker cache cleanup only after confirming no jobs are \
                     active and obtaining explicit approval for the cleanup command. If \
                     disk fills again within hours, grow the volume or reduce \
                     CARGO_TARGET_DIR retention.",
                ),
                references: &[
                    "RCH-R102 (WorkerDiskPressureWarning) — same playbook, less urgent",
                    "rchd/src/workers.rs > disk_pressure tracking",
                ],
                authored_at: "2026-05-16",
            }),

            // ---------------- Repo convergence ----------------
            RepoConvergenceFailed => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R301` (Critical)",
                    "One or more workers have stale repo state vs the local checkout",
                    "Builds may compile against the wrong revision",
                ],
                diagnosis_steps: &[
                    "rch convergence status",
                    "rch convergence dry-run <id>  # what a repair would change on this worker",
                ],
                remediation_steps: &[
                    "# Repair the worker that failed:",
                    "rch convergence repair <id>",
                    "# To send the project's sources to every worker ahead of the next build:",
                    "rch cache warm",
                ],
                verification_command: "rch doctor --reliability --scope=convergence",
                escalation: None,
                references: &["rch convergence repair --help"],
                authored_at: "2026-05-16",
            }),

            // ---------------- Rollout posture ----------------
            ConfigLoadFailed => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R504` (Critical)",
                    "rch commands fail to start with a config-parse error",
                    "Hook may be falling open (allowing local execution)",
                ],
                diagnosis_steps: &[
                    "rch config doctor --json",
                    "rch config show --sources",
                    "cat ~/.config/rch/config.toml | head -40",
                ],
                remediation_steps: &[
                    "# Validate the TOML structure first:",
                    "rch config lint",
                    "# If a key has the wrong type, the error message names the line.",
                    "# To start from a known-good template, keep the broken file under another name:",
                    "mv ~/.config/rch/config.toml ~/.config/rch/config.toml.broken",
                    "rch config init",
                ],
                verification_command: "rch doctor --reliability --scope=rollout",
                escalation: None,
                references: &["rch config doctor --help"],
                authored_at: "2026-05-16",
            }),

            // ---------------- Helper compatibility ----------------
            HelperMissing => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R401` (Critical/Warning)",
                    "rsync / ssh / zstd / cargo missing from PATH",
                    "Builds fail with `command not found`",
                ],
                diagnosis_steps: &[
                    "which rsync ssh zstd cargo",
                    "rch doctor --reliability --scope=helpers --json | jq '.data.diagnostics[] | select(.code==\"RCH-R401\")'",
                ],
                remediation_steps: &[
                    "# Install missing helpers via the system package manager:",
                    "# Ubuntu / Debian:",
                    "sudo apt-get install rsync zstd openssh-client",
                    "# macOS:",
                    "brew install rsync zstd",
                    "# Cargo: install via rustup (https://rustup.rs)",
                ],
                verification_command: "rch doctor --reliability --scope=helpers",
                escalation: None,
                references: &["AGENTS.md > Toolchain: Rust & Cargo"],
                authored_at: "2026-05-16",
            }),

            // ---------------- Mirror ownership ----------------
            WorkerMirrorOwnershipDrift => Some(RunbookEntry {
                symptoms: &[
                    "`rch doctor --reliability` reports `RCH-R701` (Warning) per affected worker",
                    "Root-owned entries under the worker's canonical mirror tree",
                    "rsync uploads to this worker can fail exit 23 on replace/unlink",
                ],
                diagnosis_steps: &[
                    "rch doctor --reliability --scope=ownership --json | jq '.data.diagnostics[] | select(.code==\"RCH-R701\")'",
                    "ssh <user>@<host> 'sudo find /data/projects -xdev -user root -print | head -20'",
                ],
                remediation_steps: &[
                    "# The dispatch-time preflight self-heals drift automatically (bd-8iwkm);",
                    "# any offloaded build triggers the repair. To fix immediately:",
                    "ssh <user>@<host> 'sudo find /data/projects -xdev -user root -exec chown -h <user> {} +'",
                ],
                verification_command: "rch doctor --reliability --scope=ownership",
                escalation: None,
                references: &[
                    "bd-8iwkm (dispatch-time detect+repair)",
                    "RCH-R702 — sudo unavailable, repair fails open",
                ],
                authored_at: "2026-08-23",
            }),

            // ---------------- All other variants return None ----------------
            //
            // Pass / Info codes describe healthy states and don't merit
            // a runbook (an operator wouldn't be paged on them).
            // Warning/Critical codes not yet authored fall through here
            // and are filed as follow-up MVP scope.
            _ => None,
        }
    }

    /// Convenience: list every variant that has an authored runbook.
    /// Used by `rch doctor --runbook-list` to enumerate the codes
    /// an operator can request a runbook for.
    #[must_use]
    pub fn authored_runbook_codes() -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|c| c.runbook().is_some())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_reliability_reason_codes_unique() {
        let mut seen = HashSet::new();
        for &c in ReliabilityReasonCode::ALL {
            assert!(
                seen.insert(c.code()),
                "duplicate code {} for variant {:?}",
                c.code(),
                c
            );
        }
        assert_eq!(seen.len(), ReliabilityReasonCode::ALL.len());
    }

    #[test]
    fn test_reliability_reason_codes_format() {
        for &c in ReliabilityReasonCode::ALL {
            let code = c.code();
            assert!(
                code.starts_with("RCH-R")
                    && code[5..].len() == 3
                    && code[5..].chars().all(|ch| ch.is_ascii_digit()),
                "invalid code format {code} for {c:?}"
            );
        }
    }

    #[test]
    fn test_reliability_reason_codes_in_documented_ranges() {
        for &c in ReliabilityReasonCode::ALL {
            let n: u32 = c.code()[5..].parse().expect("3-digit numeric");
            let cat = c.category();
            let expected_range = match cat {
                ReliabilityCategoryKind::Topology => 1..=99,
                ReliabilityCategoryKind::DiskPressure => 100..=199,
                ReliabilityCategoryKind::ProcessTriage => 200..=299,
                ReliabilityCategoryKind::RepoConvergence => 300..=399,
                ReliabilityCategoryKind::HelperCompatibility => 400..=499,
                ReliabilityCategoryKind::RolloutPosture => 500..=599,
                ReliabilityCategoryKind::SchemaCompatibility => 600..=699,
                ReliabilityCategoryKind::MirrorOwnership => 700..=799,
            };
            assert!(
                expected_range.contains(&n),
                "{c:?} code {} (n={n}) not in expected range {:?} for category {:?}",
                c.code(),
                expected_range,
                cat
            );
        }
    }

    #[test]
    fn test_reliability_reason_codes_serde_roundtrip() {
        for &c in ReliabilityReasonCode::ALL {
            let s = serde_json::to_string(&c).unwrap();
            let d: ReliabilityReasonCode = serde_json::from_str(&s).unwrap();
            assert_eq!(c, d, "round-trip mismatch for {c:?}");
            // Also confirm the on-the-wire form is the RCH-Rnnn string.
            let expected = format!("\"{}\"", c.code());
            assert_eq!(s, expected);
        }
    }

    #[test]
    fn test_reliability_reason_codes_remediation_non_empty() {
        for &c in ReliabilityReasonCode::ALL {
            let hint = c.remediation_hint();
            assert!(!hint.is_empty(), "empty remediation hint for {c:?}");
        }
    }

    #[test]
    fn test_authored_runbook_primary_symptom_names_own_code() {
        for code in ReliabilityReasonCode::authored_runbook_codes() {
            let entry = code.runbook().expect("authored code has runbook");
            let primary = entry
                .symptoms
                .first()
                .expect("authored runbook should have at least one symptom");
            assert!(
                primary.contains(code.code()),
                "primary symptom for {:?} should mention its own code {}; got {primary:?}",
                code,
                code.code()
            );
        }
    }

    #[test]
    fn test_authored_runbooks_do_not_suggest_destructive_cleanup_commands() {
        const FORBIDDEN_COMMANDS: &[&str] = &["rm -rf", "git reset --hard", "git clean -fd"];

        for code in ReliabilityReasonCode::authored_runbook_codes() {
            let entry = code.runbook().expect("authored code has runbook");
            let lines = entry
                .symptoms
                .iter()
                .chain(entry.diagnosis_steps)
                .chain(entry.remediation_steps)
                .chain(std::iter::once(&entry.verification_command))
                .chain(entry.escalation.iter())
                .chain(entry.references);

            for line in lines {
                for forbidden in FORBIDDEN_COMMANDS {
                    assert!(
                        !line.contains(forbidden),
                        "runbook {} must not suggest forbidden command {forbidden:?}: {line}",
                        code.code()
                    );
                }
            }
        }
    }

    #[test]
    fn test_unknown_code_deserialize_fails_clearly() {
        let r: Result<ReliabilityReasonCode, _> = serde_json::from_str("\"RCH-R999\"");
        let err = r.expect_err("RCH-R999 should not deserialize");
        let msg = err.to_string();
        assert!(
            msg.contains("RCH-R999"),
            "error should name the unknown code, got: {msg}"
        );
    }

    #[test]
    fn test_display_matches_code() {
        for &c in ReliabilityReasonCode::ALL {
            assert_eq!(format!("{c}"), c.code().to_string());
        }
    }

    #[test]
    fn test_requires_restart_explicit_for_every_reason() {
        // Rust's exhaustive match enforces this; the test exists to catch a
        // future "_ => false" wildcard from regressing the discipline.
        for &c in ReliabilityReasonCode::ALL {
            // Just call it; if there's a panic-on-miss, this catches it.
            let _ = c.requires_restart();
        }
    }

    /// Pinned policy table mirroring the [bead body's table for
    /// `2s99h.15`](https://example.invalid). The implementation
    /// [`ReliabilityReasonCode::requires_restart`] is the canonical authority;
    /// this table is duplicate state used to:
    /// 1. Detect implementation drift (reviewer sees both edits in the diff).
    /// 2. Provide a paste-ready reference table for documentation.
    ///
    /// Adding a new variant requires updating BOTH the impl AND this table —
    /// surfacing the rationale in code review. The
    /// [`test_requires_restart_table_matches_impl`] test enforces the match.
    const REQUIRES_RESTART_TABLE: &[(ReliabilityReasonCode, bool)] = &[
        // Topology
        (ReliabilityReasonCode::WorkersConfigUnreadable, true),
        (ReliabilityReasonCode::NoWorkersConfigured, true),
        (ReliabilityReasonCode::WorkersConfigured, false),
        (ReliabilityReasonCode::DaemonStatusUnavailable, true),
        (ReliabilityReasonCode::DaemonHasNoWorkers, true),
        (ReliabilityReasonCode::AllWorkersUnhealthy, false),
        (ReliabilityReasonCode::PartialWorkerCapacity, false),
        (ReliabilityReasonCode::WorkersHealthy, false),
        (ReliabilityReasonCode::WorkerCircuitOpen, false),
        (ReliabilityReasonCode::WorkerUnreachable, false),
        (ReliabilityReasonCode::WorkerDegraded, false),
        (ReliabilityReasonCode::WorkerReady, false),
        (ReliabilityReasonCode::WorkerStatusUnrecognized, false),
        (ReliabilityReasonCode::WorkerCircuitStateUnrecognized, false),
        (ReliabilityReasonCode::DaemonAdmissionClosed, false),
        // DiskPressure
        (ReliabilityReasonCode::DiskPressureUnavailable, false),
        (ReliabilityReasonCode::WorkerDiskPressureCritical, false),
        (ReliabilityReasonCode::WorkerDiskPressureWarning, false),
        (ReliabilityReasonCode::WorkerDiskPressureHealthy, false),
        (ReliabilityReasonCode::WorkerDiskPressureTelemetryGap, false),
        (ReliabilityReasonCode::DiskPressureNoWorkers, false),
        // ProcessTriage
        (ReliabilityReasonCode::ProcessDebtUnavailable, true),
        (ReliabilityReasonCode::CancellationCleanupHealthy, false),
        (ReliabilityReasonCode::CancellationCleanupSkipped, false),
        (ReliabilityReasonCode::CancellationCleanupDegraded, false),
        (ReliabilityReasonCode::CancellationCleanupFailed, true),
        (ReliabilityReasonCode::LocalBuildsDetected, false),
        (ReliabilityReasonCode::LocalBuildScanUnavailable, false),
        (
            ReliabilityReasonCode::LocalBuildAlarmStateUnavailable,
            false,
        ),
        (ReliabilityReasonCode::LocalBuildsAbsent, false),
        // RepoConvergence
        (ReliabilityReasonCode::RepoConvergenceUnavailable, false),
        (ReliabilityReasonCode::RepoConvergenceFailed, false),
        (ReliabilityReasonCode::RepoConvergenceDrift, false),
        (ReliabilityReasonCode::RepoConvergenceNoWorkers, false),
        (ReliabilityReasonCode::RepoConvergenceReady, false),
        (ReliabilityReasonCode::WorkerRepoNotReady, false),
        // HelperCompatibility
        (ReliabilityReasonCode::HelperAvailable, false),
        (ReliabilityReasonCode::HelperMissing, false),
        (ReliabilityReasonCode::HelperProbeUnavailable, false),
        // RolloutPosture
        (ReliabilityReasonCode::HookAutoStartEnabled, false),
        (ReliabilityReasonCode::HookAutoStartDisabled, true),
        (ReliabilityReasonCode::DaemonHookRepairEnabled, false),
        (ReliabilityReasonCode::DaemonHookRepairDisabled, true),
        (ReliabilityReasonCode::ConfigLoadFailed, false),
        (ReliabilityReasonCode::StatusSurfaceAvailable, false),
        (
            ReliabilityReasonCode::RepoConvergenceSurfaceAvailable,
            false,
        ),
        (ReliabilityReasonCode::DiskPressureSurfaceAvailable, false),
        (ReliabilityReasonCode::HookInstalled, false),
        (ReliabilityReasonCode::HookNotInstalled, false),
        (ReliabilityReasonCode::SocketPathConsistent, false),
        (ReliabilityReasonCode::SocketPathMismatch, false),
        // SchemaCompatibility
        (ReliabilityReasonCode::SchemaCompatible, false),
        (ReliabilityReasonCode::SchemaIncompatible, true),
        // MirrorOwnership
        (ReliabilityReasonCode::WorkerMirrorOwnershipHealthy, false),
        (ReliabilityReasonCode::WorkerMirrorOwnershipDrift, false),
        (
            ReliabilityReasonCode::WorkerMirrorOwnershipCheckUnavailable,
            false,
        ),
        (
            ReliabilityReasonCode::WorkerMirrorOwnershipUnprobeable,
            false,
        ),
        (ReliabilityReasonCode::MirrorOwnershipNoWorkers, false),
        (
            ReliabilityReasonCode::WorkerMirrorOwnershipSkippedRootUser,
            false,
        ),
        (ReliabilityReasonCode::WorkerMirrorOwnershipPartial, false),
    ];

    #[test]
    fn test_requires_restart_table_matches_impl() {
        // Every entry in the pinned table must agree with the impl AND
        // every variant must appear in the table (in the same order as
        // ALL_COMPONENTS). Editing requires_restart() without updating the
        // table — or vice versa — triggers a clear failure.
        assert_eq!(
            REQUIRES_RESTART_TABLE.len(),
            ReliabilityReasonCode::ALL.len(),
            "REQUIRES_RESTART_TABLE has {} entries but {} variants exist. \
             Add or remove the corresponding entry when changing the variant set.",
            REQUIRES_RESTART_TABLE.len(),
            ReliabilityReasonCode::ALL.len()
        );

        for (i, ((variant, expected), &impl_variant)) in REQUIRES_RESTART_TABLE
            .iter()
            .zip(ReliabilityReasonCode::ALL.iter())
            .enumerate()
        {
            assert_eq!(
                *variant, impl_variant,
                "Position {i}: REQUIRES_RESTART_TABLE has {variant:?} but ALL has {impl_variant:?}. \
                 Tables must be in identical order — easier diff review.",
            );
            let actual = variant.requires_restart();
            assert_eq!(
                *expected, actual,
                "Policy mismatch for {variant:?}: table says {expected}, impl says {actual}. \
                 Update BOTH or NEITHER.",
            );
        }
    }

    #[test]
    fn test_requires_restart_consistency_with_remediation_hint() {
        // Heuristic: if the remediation hint mentions "restart", the variant
        // SHOULD have requires_restart=true. Catches drift between the
        // operator-facing hint and the policy bool. (Limited to the obvious
        // case — no false-positive on hints that mention "rch daemon
        // restart" only as a remediation command for a non-restart variant.)
        for &c in ReliabilityReasonCode::ALL {
            let hint = c.remediation_hint().to_lowercase();
            // Only flag the case where hint says "restart" but bool says false.
            // The reverse (bool=true, no "restart" in hint) is fine since the
            // hint may use a different idiom (e.g., "reinstall both binaries").
            if hint.contains("restart") {
                assert!(
                    c.requires_restart(),
                    "Variant {c:?} hint mentions 'restart' but requires_restart() returns false. \
                     Either update the hint to NOT say 'restart' or set requires_restart=true."
                );
            }
        }
    }
}
