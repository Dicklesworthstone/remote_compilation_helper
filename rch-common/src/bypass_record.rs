//! Temporary-bypass record schema and persistent store
//! (bd-session-history-remediation-ocv9i.1.2).
//!
//! When a worker hits a *transient* failure (SSH flake, disk pressure, a missing
//! toolchain, stale telemetry, circuit churn, …) the recovery path quarantines
//! it on the live eligibility axis ([`crate`] consumers call this a
//! "temporary bypass") instead of mutating operator-desired inventory. This
//! module owns the durable record of that quarantine.
//!
//! A [`BypassRecord`] is the persisted, status-surfaceable description of one
//! bypassed worker: who it is (id/host/user), why it was bypassed (the precise
//! [`BypassFailureClass`] plus a stable [`IncidentReasonCode`] for ledger
//! correlation), the failure/probe bookkeeping (first/last failure, next probe,
//! backoff, consecutive pass/fail counts), the last diagnostic summary, the
//! auto-rejoin criteria, and whether local fallback was allowed for affected
//! commands. It feeds `rch status`, `rch workers list --json`, incident-ledger
//! events, and future admission explanations.
//!
//! The [`BypassRecordStore`] is a single-document JSON map keyed by worker id
//! (one current record per worker), persisted atomically (temp-file + rename)
//! and corruption-tolerant on load. Unlike the append-only
//! [`crate::incident_ledger`] (an *event* log), the bypass store holds *current
//! state*: a record is removed when its worker fully rejoins.
//!
//! ## Migration
//!
//! Historically, agents reacted to transient worker illness by *admin-disabling*
//! the worker, which leaves the fleet permanently smaller after recovery. The
//! [`migrate_disabled_worker`] strategy inspects a disabled worker's reason
//! string: when it looks transient ([`classify_disable_reason`] matches a
//! failure class) it produces a [`BypassRecord`] so the worker can auto-rejoin;
//! otherwise the worker is kept disabled (a genuine or unknown operator intent
//! must never be silently auto-undone).
//!
//! ## Privacy
//!
//! The record carries a bounded `last_diagnostic` summary and a small `details`
//! map; it never stores raw command lines or secrets. `last_diagnostic` is
//! truncated to [`MAX_DIAGNOSTIC_CHARS`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::incident::IncidentReasonCode;
use crate::schema_versions::{SchemaComponent, current_version};

/// Maximum retained length (in characters) of a record's diagnostic summary.
/// Keeps records compact and avoids accidentally persisting large command
/// output into the state file.
pub const MAX_DIAGNOSTIC_CHARS: usize = 512;

/// Concrete failure class that quarantined a worker into a temporary bypass.
///
/// Mirrors the raw session-history failure classes enumerated in the program
/// validation contract (`docs/guides/session-history-remediation-validation.md`)
/// so incident/status output can attribute a bypass to a specific root cause.
///
/// Serialized as `snake_case`. New variants must be **appended**, never
/// reordered or renamed, so historical state/JSONL replays continue to
/// deserialize (this enum crosses the daemon/status JSON boundary and is stored
/// on disk).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BypassFailureClass {
    /// SSH connection/auth failure to the worker.
    Ssh,
    /// `rch-wkr` missing, wrong path, or wrong user on the worker.
    WorkerBinary,
    /// Required runtime/toolchain/Rust target absent on the worker.
    RuntimeToolchain,
    /// Disk or inode pressure on the worker.
    DiskInodePressure,
    /// Worker telemetry is stale or its age is unknown.
    StaleTelemetry,
    /// Path/source sync (rsync) failure to the worker.
    PathSync,
    /// Artifact retrieval from the worker failed.
    ArtifactRetrieval,
    /// Worker's circuit breaker is open.
    CircuitBreaker,
    /// Worker OS/architecture does not match the build target.
    OsArchMismatch,
    /// Remote process admission/completion could not be observed reliably.
    /// SSH reachability alone cannot clear this failure (issue #129).
    ProcessObservation,
    /// A remote compiler, build script or command terminated with SIGILL.
    /// Its cause is unverified; a fresh compile/run probe gates a guarded retry.
    RuntimeExecution,
}

impl BypassFailureClass {
    /// Every failure class, in stable declaration order. Used for exhaustive
    /// attribution tests and enumeration.
    pub const ALL: &'static [BypassFailureClass] = &[
        Self::Ssh,
        Self::WorkerBinary,
        Self::RuntimeToolchain,
        Self::DiskInodePressure,
        Self::StaleTelemetry,
        Self::PathSync,
        Self::ArtifactRetrieval,
        Self::CircuitBreaker,
        Self::OsArchMismatch,
        Self::ProcessObservation,
        Self::RuntimeExecution,
    ];

    /// Stable `snake_case` wire identifier (matches the serde form).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::WorkerBinary => "worker_binary",
            Self::RuntimeToolchain => "runtime_toolchain",
            Self::DiskInodePressure => "disk_inode_pressure",
            Self::StaleTelemetry => "stale_telemetry",
            Self::PathSync => "path_sync",
            Self::ArtifactRetrieval => "artifact_retrieval",
            Self::CircuitBreaker => "circuit_breaker",
            Self::OsArchMismatch => "os_arch_mismatch",
            Self::ProcessObservation => "process_observation",
            Self::RuntimeExecution => "runtime_execution",
        }
    }

    /// Operator-facing label for status surfaces.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH connection failure",
            Self::WorkerBinary => "worker binary missing/wrong path or user",
            Self::RuntimeToolchain => "missing runtime/toolchain/target",
            Self::DiskInodePressure => "disk/inode pressure",
            Self::StaleTelemetry => "telemetry stale/age unknown",
            Self::PathSync => "path/source sync failure",
            Self::ArtifactRetrieval => "artifact retrieval failure",
            Self::CircuitBreaker => "circuit breaker open",
            Self::OsArchMismatch => "OS/arch mismatch",
            Self::ProcessObservation => "process admission/completion unconfirmed",
            Self::RuntimeExecution => "SIGILL observed; runtime cause unverified",
        }
    }

    /// Stable [`IncidentReasonCode`] this failure class maps to, so a bypass can
    /// feed the incident ledger with the shared reason-code vocabulary.
    ///
    /// The mapping is total and reuses the existing registry rather than
    /// inventing a parallel one. `Ssh` (a worker the daemon cannot even reach)
    /// maps to [`IncidentReasonCode::HardPreflight`] — an unreachable candidate
    /// hard-fails the very first preflight check.
    #[must_use]
    pub const fn incident_reason_code(self) -> IncidentReasonCode {
        match self {
            Self::Ssh => IncidentReasonCode::HardPreflight,
            Self::WorkerBinary => IncidentReasonCode::WrongUserPathWorkerBinary,
            Self::RuntimeToolchain => IncidentReasonCode::MissingRuntimeToolchainTarget,
            Self::DiskInodePressure => IncidentReasonCode::DiskFull,
            Self::StaleTelemetry => IncidentReasonCode::TelemetryStale,
            Self::PathSync => IncidentReasonCode::RsyncVanishedFile,
            Self::ArtifactRetrieval => IncidentReasonCode::ArtifactMiss,
            Self::CircuitBreaker => IncidentReasonCode::CircuitOpen,
            Self::OsArchMismatch => IncidentReasonCode::OsArchMismatch,
            Self::ProcessObservation => IncidentReasonCode::HardPreflight,
            Self::RuntimeExecution => IncidentReasonCode::HardPreflight,
        }
    }

    /// Parse a `snake_case` wire identifier back to a failure class.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == s)
    }
}

/// The quarantine state a bypassed worker is currently in. Mirrors the two
/// transient eligibility states a record can describe: a worker with a live
/// bypass record is either still bypassed or has passed recovery and awaits a
/// canary build before full rejoin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BypassState {
    /// Quarantined out of scheduling because of [`BypassRecord::failure_class`].
    TemporaryBypass,
    /// Passed its recovery probe(s); awaiting one canary build before rejoin.
    RecoveredPendingCanary,
}

impl BypassState {
    /// Human label for status surfaces.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TemporaryBypass => "temporary bypass",
            Self::RecoveredPendingCanary => "recovered, pending canary",
        }
    }
}

/// Exponential backoff window for recovery probing of a bypassed worker.
///
/// The record carries this state so the probe/canary loop (bead 1.3) can
/// schedule the next probe deterministically; [`BypassBackoff::advanced`] is the
/// pure doubling step used when a probe fails again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BypassBackoff {
    /// Current failure-backoff window in milliseconds. Successful recovery
    /// confirmations use the configured normal probe interval instead.
    pub current_ms: u64,
    /// Number of probe attempts scheduled since the bypass began.
    pub attempts: u32,
    /// Ceiling for the backoff window in milliseconds.
    pub max_ms: u64,
}

impl BypassBackoff {
    /// Default initial backoff window (30s).
    pub const DEFAULT_INITIAL_MS: u64 = 30_000;
    /// Default backoff ceiling (15min).
    pub const DEFAULT_MAX_MS: u64 = 900_000;

    /// A fresh backoff: the default initial window, zero attempts.
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            current_ms: Self::DEFAULT_INITIAL_MS,
            attempts: 0,
            max_ms: Self::DEFAULT_MAX_MS,
        }
    }

    /// The next backoff after another failed probe: double the window (capped at
    /// `max_ms`) and increment the attempt count.
    #[must_use]
    pub const fn advanced(self) -> Self {
        let doubled = self.current_ms.saturating_mul(2);
        let current_ms = if doubled > self.max_ms {
            self.max_ms
        } else {
            doubled
        };
        Self {
            current_ms,
            attempts: self.attempts.saturating_add(1),
            max_ms: self.max_ms,
        }
    }
}

impl Default for BypassBackoff {
    fn default() -> Self {
        Self::initial()
    }
}

/// The criteria a bypassed worker must satisfy before auto-rejoining.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AutoRejoinCriteria {
    /// Consecutive successful recovery probes required before advancing.
    pub required_consecutive_passes: u32,
    /// Whether one canary build is required before full rejoin.
    pub canary_required: bool,
}

impl Default for AutoRejoinCriteria {
    fn default() -> Self {
        Self {
            required_consecutive_passes: 2,
            canary_required: true,
        }
    }
}

/// The backoff and rejoin criteria given to records a store's owner creates or
/// re-arms. `Default` is the built-in policy; rchd derives the live one from
/// `[remediation.temporary_bypass]` and `[remediation.auto_rejoin]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BypassPolicy {
    /// Backoff a new or re-armed record starts from.
    pub initial_backoff: BypassBackoff,
    /// Rejoin criteria a new record carries.
    pub auto_rejoin: AutoRejoinCriteria,
}

/// A durable record of one temporarily-bypassed worker.
///
/// This is the persisted, status-surfaceable description of a transient
/// quarantine. It is *not* operator inventory: an entry here never implies the
/// operator disabled the worker, and clearing it lets the worker auto-rejoin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BypassRecord {
    /// Schema version (`SchemaComponent::WorkerBypassRecord`).
    pub schema_version: String,
    /// Worker id (the store's key).
    pub worker_id: String,
    /// Worker host (for status display and exact-path validation).
    pub host: String,
    /// Worker SSH user (for status display and exact-path validation).
    pub user: String,
    /// Precise worker-lifecycle failure class that caused the bypass.
    pub failure_class: BypassFailureClass,
    /// Stable incident reason code for ledger correlation (serializes as
    /// `RCH-Innn`). Derived from [`Self::failure_class`] at construction.
    #[schemars(with = "String")]
    pub reason_code: IncidentReasonCode,
    /// Current quarantine state.
    pub state: BypassState,
    /// Unix epoch milliseconds of the first failure that began this bypass.
    pub first_failure_unix_ms: u64,
    /// Unix epoch milliseconds of the most recent failure.
    pub last_failure_unix_ms: u64,
    /// Unix epoch milliseconds when the next recovery probe is due.
    pub next_probe_unix_ms: u64,
    /// Exponential backoff state for recovery probing.
    pub backoff: BypassBackoff,
    /// Consecutive failed checks observed for this worker.
    pub consecutive_failures: u32,
    /// Consecutive successful recovery probes observed for this worker.
    pub consecutive_passes: u32,
    /// Short, bounded diagnostic summary (never a raw command or secret).
    pub last_diagnostic: String,
    /// Criteria the worker must meet before auto-rejoining.
    pub auto_rejoin: AutoRejoinCriteria,
    /// Whether local fallback was allowed for commands affected by this bypass.
    pub local_fallback_allowed: bool,
    /// Remote source/output roots from confirmed disk failures. Retained
    /// through canary and restart so recovery cannot inspect another volume.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_roots: Vec<String>,
    /// Compact, ordered free-form details (small, bounded; not for secrets).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl BypassRecord {
    /// Begin a bypass: a worker just hit `failure_class` at
    /// `first_failure_unix_ms`. The first recovery probe is scheduled one
    /// initial-backoff window later.
    #[must_use]
    pub fn new(
        worker_id: impl Into<String>,
        host: impl Into<String>,
        user: impl Into<String>,
        failure_class: BypassFailureClass,
        first_failure_unix_ms: u64,
    ) -> Self {
        let backoff = BypassBackoff::initial();
        Self {
            schema_version: bypass_record_schema_version().to_string(),
            worker_id: worker_id.into(),
            host: host.into(),
            user: user.into(),
            failure_class,
            reason_code: failure_class.incident_reason_code(),
            state: BypassState::TemporaryBypass,
            first_failure_unix_ms,
            last_failure_unix_ms: first_failure_unix_ms,
            next_probe_unix_ms: first_failure_unix_ms.saturating_add(backoff.current_ms),
            backoff,
            consecutive_failures: 1,
            consecutive_passes: 0,
            last_diagnostic: String::new(),
            auto_rejoin: AutoRejoinCriteria::default(),
            local_fallback_allowed: true,
            disk_roots: Vec::new(),
            details: BTreeMap::new(),
        }
    }

    /// Give a just-begun record `policy`'s backoff and rejoin criteria; the
    /// first probe moves to one initial-backoff window after the failure.
    #[must_use]
    pub fn with_policy(mut self, policy: BypassPolicy) -> Self {
        self.backoff = policy.initial_backoff;
        self.auto_rejoin = policy.auto_rejoin;
        self.next_probe_unix_ms = self
            .first_failure_unix_ms
            .saturating_add(self.backoff.current_ms);
        self
    }

    /// Set the diagnostic summary (truncated to [`MAX_DIAGNOSTIC_CHARS`]).
    #[must_use]
    pub fn with_diagnostic(mut self, diagnostic: impl Into<String>) -> Self {
        self.last_diagnostic = truncate_diagnostic(diagnostic.into());
        self
    }

    /// Set whether local fallback was allowed for affected commands.
    #[must_use]
    pub fn with_local_fallback_allowed(mut self, allowed: bool) -> Self {
        self.local_fallback_allowed = allowed;
        self
    }

    /// Set the auto-rejoin criteria (builder style).
    #[must_use]
    pub fn with_auto_rejoin(mut self, criteria: AutoRejoinCriteria) -> Self {
        self.auto_rejoin = criteria;
        self
    }

    /// Insert a compact detail key/value (builder style).
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    /// Record another failure for an already-bypassed worker: bump the failure
    /// count, reset the pass count, advance the backoff, reschedule the next
    /// probe, and return to [`BypassState::TemporaryBypass`].
    ///
    /// This is record bookkeeping only; deciding *when* to probe is the
    /// probe/canary loop's job (bead 1.3).
    pub fn record_failure(&mut self, now_unix_ms: u64, diagnostic: impl Into<String>) {
        self.last_failure_unix_ms = now_unix_ms;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.consecutive_passes = 0;
        self.backoff = self.backoff.advanced();
        self.next_probe_unix_ms = now_unix_ms.saturating_add(self.backoff.current_ms);
        self.state = BypassState::TemporaryBypass;
        let diagnostic = diagnostic.into();
        if !diagnostic.is_empty() {
            self.last_diagnostic = truncate_diagnostic(diagnostic);
        }
    }

    /// Record a successful recovery probe: bump the pass count, reset the
    /// failure count, and schedule confirmation at `probe_interval_ms` rather
    /// than the accumulated failure backoff. Preserve that backoff so a failed
    /// confirmation or canary still slows retries. Returns `true` once the
    /// worker has met [`AutoRejoinCriteria::required_consecutive_passes`]. When
    /// the criteria require a canary, the state advances to
    /// [`BypassState::RecoveredPendingCanary`]; otherwise the caller may rejoin
    /// the worker (removing this record).
    pub fn record_probe_pass(&mut self, now_unix_ms: u64, probe_interval_ms: u64) -> bool {
        self.consecutive_passes = self.consecutive_passes.saturating_add(1);
        self.consecutive_failures = 0;
        self.next_probe_unix_ms = now_unix_ms.saturating_add(probe_interval_ms);
        let met = self.consecutive_passes >= self.auto_rejoin.required_consecutive_passes;
        if met && self.auto_rejoin.canary_required {
            self.state = BypassState::RecoveredPendingCanary;
        }
        met
    }

    /// Whether a recovery probe is due at `now_unix_ms`.
    #[must_use]
    pub const fn probe_due(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.next_probe_unix_ms
    }
}

/// Truncate a diagnostic string to [`MAX_DIAGNOSTIC_CHARS`] on a char boundary,
/// appending an ellipsis marker when truncated.
#[must_use]
pub fn truncate_diagnostic(mut s: String) -> String {
    if s.chars().count() <= MAX_DIAGNOSTIC_CHARS {
        return s;
    }
    let cut = s
        .char_indices()
        .nth(MAX_DIAGNOSTIC_CHARS)
        .map_or(s.len(), |(i, _)| i);
    s.truncate(cut);
    s.push('…');
    s
}

/// The current worker-bypass-record schema version.
#[must_use]
pub fn bypass_record_schema_version() -> &'static str {
    current_version(SchemaComponent::WorkerBypassRecord)
}

/// Export the JSON Schema for [`BypassRecord`].
#[must_use]
pub fn bypass_record_schema() -> Schema {
    SchemaSettings::draft07()
        .into_generator()
        .into_root_schema_for::<BypassRecord>()
}

// ---------------------------------------------------------------------------
// Persistent store
// ---------------------------------------------------------------------------

/// On-disk wrapper document. A top-level object (not a bare array) so the file
/// can grow new top-level fields without a breaking format change.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
struct BypassRecordFile {
    /// Store-format schema version (matches the record schema version).
    schema_version: String,
    /// Current records (one per worker; deduplicated by worker id on load).
    records: Vec<BypassRecord>,
}

/// Resolve the default store path: `${RCH_STATE_HOME}/bypass_records.json`,
/// falling through the same XDG hierarchy as [`crate::incident_ledger`].
#[must_use]
pub fn default_bypass_record_path() -> PathBuf {
    let base = std::env::var_os("RCH_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| {
            std::env::var_os("XDG_STATE_HOME")
                .map(|d| PathBuf::from(d).join("rch"))
                .filter(|p| p.as_os_str().len() > "rch".len())
        })
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state/rch")))
        .unwrap_or_else(|| PathBuf::from("/tmp/rch"));
    base.join("bypass_records.json")
}

/// A single-document, atomically-persisted, corruption-tolerant store of
/// current [`BypassRecord`]s keyed by worker id.
#[derive(Debug, Clone)]
pub struct BypassRecordStore {
    path: PathBuf,
    records: BTreeMap<String, BypassRecord>,
    policy: BypassPolicy,
}

/// Whether a staged retirement replaced the durable document. Once published,
/// a directory-sync error must not be described as an unpublished rollback.
#[derive(Debug)]
#[must_use]
pub enum BypassRetirementOutcome {
    /// The caller's final proof/deadline check refused publication.
    NotPublished,
    /// The replacement was renamed into place. A sync failure keeps the live
    /// quarantine record discoverable and must not authorize worker rejoin.
    Published {
        directory_sync_error: Option<std::io::Error>,
    },
}

/// A removal staged without changing either the live map or durable document.
///
/// The exclusive store borrow spans staging and commit, preventing a queued
/// update from being replaced by this removal's older map. Dropping this value
/// discards its private temporary file and leaves the quarantine in place.
#[derive(Debug)]
#[must_use]
pub struct PreparedBypassRetirement<'a> {
    store: &'a mut BypassRecordStore,
    proposed: BTreeMap<String, BypassRecord>,
    staged: StagedBypassRecords,
}

impl PreparedBypassRetirement<'_> {
    /// Revalidate the caller's original proof and deadline immediately before
    /// atomic replacement. There are no awaits or file writes before rename
    /// after this gate. An error return means rename did not publish.
    ///
    /// After rename, inspect the explicit publication outcome even if the
    /// caller's deadline elapsed during directory synchronization. Only a
    /// successfully synchronized replacement updates the live map.
    pub fn commit(
        self,
        still_current: impl FnOnce() -> bool,
    ) -> std::io::Result<BypassRetirementOutcome> {
        if !still_current() {
            return Ok(BypassRetirementOutcome::NotPublished);
        }
        let directory_sync_error = self.staged.publish(&self.store.path)?;
        if directory_sync_error.is_none() {
            self.store.records = self.proposed;
        }
        Ok(BypassRetirementOutcome::Published {
            directory_sync_error,
        })
    }
}

/// The file body and directory handle are prepared before publication locks.
/// Each staging operation owns a distinct file, including stores in the same
/// process and directory; abandoning one cannot overwrite another's snapshot.
#[derive(Debug)]
struct StagedBypassRecords {
    file: tempfile::NamedTempFile,
    #[cfg(unix)]
    directory: fs::File,
}

impl StagedBypassRecords {
    /// An outer error is exclusively pre-publication. A directory-sync error
    /// is returned as data because the atomic replacement already happened.
    fn publish(self, path: &Path) -> std::io::Result<Option<std::io::Error>> {
        self.file.persist(path).map_err(|error| error.error)?;
        #[cfg(unix)]
        let directory_sync_error = self.directory.sync_all().err();
        #[cfg(not(unix))]
        let directory_sync_error = None;
        Ok(directory_sync_error)
    }
}

impl BypassRecordStore {
    /// An empty store bound to `path` (nothing read from disk).
    #[must_use]
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            records: BTreeMap::new(),
            policy: BypassPolicy::default(),
        }
    }

    /// Use `policy` for the records this store's owner creates or re-arms.
    /// Records already on disk keep the backoff and criteria they were given.
    #[must_use]
    pub fn with_policy(mut self, policy: BypassPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy for new and re-armed records.
    #[must_use]
    pub const fn policy(&self) -> BypassPolicy {
        self.policy
    }

    /// Load the store from `path`. A missing or unparseable file yields an empty
    /// store (the bypass state is reconstructable from live worker state and the
    /// incident ledger), so a corrupt file never blocks daemon startup.
    #[must_use]
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut records = BTreeMap::new();
        if let Ok(bytes) = fs::read(&path)
            && let Ok(file) = serde_json::from_slice::<BypassRecordFile>(&bytes)
        {
            for record in file.records {
                // Latest entry wins if a malformed file duplicated a worker id.
                records.insert(record.worker_id.clone(), record);
            }
        }
        Self {
            path,
            records,
            policy: BypassPolicy::default(),
        }
    }

    /// The store file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The current record for a worker, if bypassed.
    #[must_use]
    pub fn get(&self, worker_id: &str) -> Option<&BypassRecord> {
        self.records.get(worker_id)
    }

    /// Whether a worker currently has a bypass record.
    #[must_use]
    pub fn contains(&self, worker_id: &str) -> bool {
        self.records.contains_key(worker_id)
    }

    /// All current records, ordered by worker id.
    #[must_use]
    pub fn all(&self) -> Vec<&BypassRecord> {
        self.records.values().collect()
    }

    /// Number of bypassed workers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether any worker is currently bypassed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Insert or replace a worker's record and persist the store. The live
    /// quarantine remains present on a write failure so recovery can retry it.
    pub fn upsert(&mut self, record: BypassRecord) -> std::io::Result<()> {
        self.records.insert(record.worker_id.clone(), record);
        self.persist(&self.records)
    }

    /// Remove a worker's record (e.g. after full rejoin) and persist. Returns
    /// the removed record, if any. Retirement is published to the live map
    /// only after durable persistence succeeds; a failed clear must retain the
    /// quarantine and remain discoverable by the recovery scanner.
    pub fn remove(&mut self, worker_id: &str) -> std::io::Result<Option<BypassRecord>> {
        let Some(removed) = self.records.get(worker_id).cloned() else {
            return Ok(None);
        };
        let mut proposed = self.records.clone();
        proposed.remove(worker_id);
        self.persist(&proposed)?;
        self.records = proposed;
        Ok(Some(removed))
    }

    /// Stage one removal while retaining the live quarantine and durable file.
    /// Writing, flushing and file synchronization finish before this returns,
    /// so the caller can acquire its destination locks afterward and perform a
    /// final synchronous proof/deadline check in the returned commit method.
    pub fn prepare_remove(
        &mut self,
        worker_id: &str,
    ) -> std::io::Result<Option<PreparedBypassRetirement<'_>>> {
        if !self.records.contains_key(worker_id) {
            return Ok(None);
        }
        let mut proposed = self.records.clone();
        proposed.remove(worker_id);
        let staged = self.stage(&proposed)?;
        Ok(Some(PreparedBypassRetirement {
            store: self,
            proposed,
            staged,
        }))
    }

    /// Atomically and durably publish the records. The file and directory
    /// must reach storage before an owner-bound failure receipt is acknowledged.
    fn persist(&self, records: &BTreeMap<String, BypassRecord>) -> std::io::Result<()> {
        match self.stage(records)?.publish(&self.path)? {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn stage(
        &self,
        records: &BTreeMap<String, BypassRecord>,
    ) -> std::io::Result<StagedBypassRecords> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        let directory = fs::File::open(parent)?;

        let doc = BypassRecordFile {
            schema_version: bypass_record_schema_version().to_string(),
            records: records.values().cloned().collect(),
        };
        let body = serde_json::to_vec_pretty(&doc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".bypass_records.").suffix(".tmp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // Match the previous OpenOptions create mode, including umask.
            builder.permissions(fs::Permissions::from_mode(0o666));
        }
        let mut file = builder.tempfile_in(parent)?;
        file.write_all(&body)?;
        file.flush()?;
        file.as_file().sync_all()?;
        Ok(StagedBypassRecords {
            file,
            #[cfg(unix)]
            directory,
        })
    }
}

// ---------------------------------------------------------------------------
// Durable admin disables (bd-8zxz7)
// ---------------------------------------------------------------------------

/// A durable record of an admin/system worker disable.
///
/// `handle_worker_disable` only flips in-memory lifecycle state, so every
/// disable — an operator's `rch workers disable`, or the automatic
/// cpu-capability-fault quarantine — silently evaporated on daemon restart
/// (observed live 2026-08-09: ovh-b, quarantined for SIGILL-ing AVX2 build
/// scripts, rejoined the pool after a `launchctl kickstart` and would have
/// served one false build failure per restart). Unlike a [`BypassRecord`],
/// a permanent admin disable has no recovery probing or auto-rejoin. Only an
/// explicit operator deadline permits the daemon to replace that disable with
/// durable quarantine and fresh recovery probes; expiry is not health evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminDisableRecord {
    /// Worker id (the store's key).
    pub worker_id: String,
    /// Disable reason as given by the operator or fault path, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unix epoch milliseconds when the disable was recorded.
    pub disabled_unix_ms: u64,
    /// Explicit operator deadline. Older records and system fault disables are
    /// permanent. Passing this deadline permits recovery, never direct rejoin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<u64>,
}

/// An old administrative hold deserves operator review, never automatic removal.
pub const ADMIN_DISABLE_STALE_AFTER_SECS: u64 = 7 * 24 * 60 * 60;

impl AdminDisableRecord {
    /// A malformed or backward deadline cannot authorize automatic recovery.
    #[must_use]
    pub fn expiry_due(&self, now_unix_ms: u64) -> bool {
        self.expires_unix_ms
            .is_some_and(|deadline| deadline > self.disabled_unix_ms && now_unix_ms >= deadline)
    }

    /// Age from the durable event, not from the most recent daemon restart.
    /// Missing or future timestamps cannot establish an age or a stale hold.
    #[must_use]
    pub fn age_secs(&self, now_unix_ms: u64) -> Option<u64> {
        if self.disabled_unix_ms == 0 {
            return None;
        }
        now_unix_ms
            .checked_sub(self.disabled_unix_ms)
            .map(|elapsed| elapsed / 1000)
    }

    #[must_use]
    pub fn is_stale(&self, now_unix_ms: u64) -> bool {
        self.age_secs(now_unix_ms)
            .is_some_and(|age| age >= ADMIN_DISABLE_STALE_AFTER_SECS)
    }

    /// Plain terminal-safe review guidance shared by status and inventory.
    #[must_use]
    pub fn describe(&self, now_unix_ms: u64) -> String {
        let age = self.age_secs(now_unix_ms).map_or_else(
            || "age unknown".to_owned(),
            |seconds| {
                format!(
                    "{}d {}h {}m",
                    seconds / 86_400,
                    seconds % 86_400 / 3600,
                    seconds % 3600 / 60
                )
            },
        );
        let stale = if self.is_stale(now_unix_ms) {
            "; stale hold: review recommended"
        } else {
            ""
        };
        let reason = self.reason.as_deref().unwrap_or("no reason recorded");
        let deadline = self.expires_unix_ms.map_or_else(
            || "explicit enable required".to_owned(),
            |deadline| {
                if self.expiry_due(now_unix_ms) {
                    "expiry reached; fresh recovery checks still required".to_owned()
                } else if deadline > self.disabled_unix_ms {
                    format!(
                        "recovery eligible in {}s",
                        deadline.saturating_sub(now_unix_ms).div_ceil(1000)
                    )
                } else {
                    "invalid expiry; explicit review required".to_owned()
                }
            },
        );
        format!("Administratively disabled ({age}{stale}); reason: {reason:?}; {deadline}")
    }
}

/// On-disk document for [`AdminDisableStore`].
#[derive(Debug, Serialize, Deserialize)]
struct AdminDisableFile {
    schema_version: u32,
    records: Vec<AdminDisableRecord>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pinned_only: BTreeSet<String>,
    /// Does not raise the schema version: an older daemon ignores the list and
    /// starts, as it did when a drain was never saved, and keeps every disable.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    drained: BTreeSet<String>,
}

/// Workers that finish their builds and take no new ones, or only pinned ones.
/// A worker is in at most one list, and in none while it is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Routing {
    pinned_only: BTreeSet<String>,
    drained: BTreeSet<String>,
}

impl Routing {
    fn without(&self, worker_id: &str) -> Self {
        let mut routing = self.clone();
        routing.pinned_only.remove(worker_id);
        routing.drained.remove(worker_id);
        routing
    }
}

// Keep writing v1 for ordinary fleets. An older daemon must refuse v2
// instead of silently resuming automatic placement on a restricted worker.
const PINNED_DRAIN_SCHEMA_VERSION: u32 = 2;

/// Resolve the default store path: `${RCH_STATE_HOME}/admin_disables.json`,
/// beside [`default_bypass_record_path`]'s `bypass_records.json`.
#[must_use]
pub fn default_admin_disable_path() -> PathBuf {
    default_bypass_record_path().with_file_name("admin_disables.json")
}

/// ENOENT from opening a state document is not necessarily first startup: a
/// broken link anywhere in its path produces the same error. Walk upward to
/// the first existing entry without following the final component. A valid
/// directory alias is fine (including macOS /tmp); an unreadable/broken alias
/// is not evidence that the operator has never disabled a worker.
fn admin_disable_document_is_missing(path: &Path) -> std::io::Result<bool> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                // The document appeared after open failed, or is a dangling
                // link. Neither observation authorizes an empty state.
                if ancestor == path {
                    return Ok(false);
                }
                return if metadata.file_type().is_symlink() {
                    fs::metadata(ancestor).map(|target| target.is_dir())
                } else {
                    Ok(metadata.is_dir())
                };
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    // A relative missing path has no explicit "." ancestor.
    fs::metadata(".").map(|directory| directory.is_dir())
}

/// Read only a regular administrative document. The writer atomically replaces
/// this directory entry, so following a leaf symlink would give reads and
/// writes different authorities. On Unix, enforce that at open (not with a
/// check-then-open race), and never block startup opening a substituted FIFO.
fn read_admin_disable_document(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "administrative disable state must name a file",
        ));
    }
    #[cfg(unix)]
    let opened = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map(fs::File::from)
    .map_err(std::io::Error::from);
    #[cfg(not(unix))]
    let opened = fs::symlink_metadata(path).and_then(|metadata| {
        if metadata.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "administrative disable state cannot be a symlink",
            ));
        }
        fs::File::open(path)
    });
    let mut file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if admin_disable_document_is_missing(path)? {
                return Ok(None);
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "administrative disable state is not a regular file: {}",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)?;
    Ok(Some(bytes))
}

/// Revocable administrative permission for automatic recovery of owned work.
///
/// This follows a worker ID across inventory replacement, independently of
/// health and endpoint identity. It never authorizes a different SSH target:
/// the caller must still use its immutable build ownership evidence.
#[derive(Debug)]
pub struct AdminNetworkPermit {
    intent: watch::Receiver<AdminNetworkIntent>,
    revision: u64,
}

#[derive(Debug, Clone)]
struct AdminNetworkIntent {
    disabled: Option<AdminDisableRecord>,
    revision: u64,
}

impl AdminNetworkPermit {
    /// Every administrative change invalidates an old permit, including a
    /// disable followed immediately by enable. A closed store fails closed.
    #[must_use]
    pub fn is_current(&self) -> bool {
        let intent = self.intent.borrow();
        intent.disabled.is_none()
            && intent.revision == self.revision
            && self.intent.has_changed().is_ok()
    }

    /// Stop automatic work when administrative intent changes. The operation
    /// must own its transport so dropping it also stops its SSH descendants.
    pub async fn run<F: std::future::Future>(&mut self, operation: F) -> Option<F::Output> {
        if !self.is_current() {
            return None;
        }
        tokio::select! {
            biased;
            _ = self.intent.changed() => None,
            result = operation => self.is_current().then_some(result),
        }
    }
}

/// A single-document, atomically-persisted store of current
/// [`AdminDisableRecord`]s keyed by worker id. Administrative intent cannot be
/// reconstructed by probing a worker, so unreadable/corrupt state must fail
/// closed instead of silently enabling the fleet. Only a missing file is empty.
#[derive(Debug)]
pub struct AdminDisableStore {
    path: PathBuf,
    records: BTreeMap<String, AdminDisableRecord>,
    routing: Routing,
    /// An unsuccessful save can have renamed the document. Force the next
    /// routing or enable request to publish even if memory already matches.
    routing_uncertain: bool,
    /// Runtime generations survive worker removal/re-add; startup reconstructs
    /// permission from durable records before automatic recovery can begin.
    network_intent: BTreeMap<String, watch::Sender<AdminNetworkIntent>>,
}

impl AdminDisableStore {
    /// An empty store bound to `path` (nothing read from disk).
    #[must_use]
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            records: BTreeMap::new(),
            routing: Routing::default(),
            routing_uncertain: false,
            network_intent: BTreeMap::new(),
        }
    }

    /// Load trusted state, failing closed if it cannot be read. Production
    /// callers should use [`Self::try_load`] to report an actionable error.
    ///
    /// # Panics
    /// Panics on an unreadable, corrupt, or unsupported state document.
    #[must_use]
    pub fn load(path: impl Into<PathBuf>) -> Self {
        Self::try_load(path).expect("cannot safely load administrative worker disablement")
    }

    /// Load administrative intent before any worker activity starts. Only a
    /// genuinely absent document represents first startup. Symlink documents,
    /// broken directory aliases and non-regular files fail closed without
    /// modifying the state; every other read/parse error reaches the caller.
    pub fn try_load(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let Some(bytes) = read_admin_disable_document(&path)? else {
            return Ok(Self::with_path(path));
        };
        let file: AdminDisableFile = serde_json::from_slice(&bytes).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid administrative disable state {}: {error}",
                    path.display()
                ),
            )
        })?;
        let expected = if file.pinned_only.is_empty() {
            1
        } else {
            PINNED_DRAIN_SCHEMA_VERSION
        };
        if file.schema_version != expected
            || file
                .pinned_only
                .iter()
                .chain(&file.drained)
                .any(|id| id.trim().is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "unsupported administrative disable schema {} in {} (expected {})",
                    file.schema_version,
                    path.display(),
                    expected,
                ),
            ));
        }
        let mut records = BTreeMap::new();
        for record in file.records {
            if record.worker_id.trim().is_empty()
                || file.pinned_only.contains(&record.worker_id)
                || file.drained.contains(&record.worker_id)
                || record
                    .expires_unix_ms
                    .is_some_and(|deadline| deadline <= record.disabled_unix_ms)
                || records.insert(record.worker_id.clone(), record).is_some()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid deadline or empty/duplicate worker id in administrative disable state {}",
                        path.display()
                    ),
                ));
            }
        }
        Ok(Self {
            path,
            records,
            routing: Routing {
                pinned_only: file.pinned_only,
                drained: file.drained,
            },
            routing_uncertain: false,
            network_intent: BTreeMap::new(),
        })
    }

    /// The store file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A restricted worker still needs its health and disk probes.
    #[must_use]
    pub fn pinned_only(&self, worker_id: &str) -> bool {
        self.routing.pinned_only.contains(worker_id)
    }

    /// Whether the last saved intent for this worker is a drain.
    #[must_use]
    pub fn drained(&self, worker_id: &str) -> bool {
        self.routing.drained.contains(worker_id)
    }

    /// Record a drain. It replaces a pinned-only drain. A disabled worker
    /// already takes no builds, so its disable stays the only record.
    pub fn set_drained(&mut self, worker_id: &str) -> std::io::Result<()> {
        if worker_id.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "drained worker id cannot be empty",
            ));
        }
        let mut proposed = self.routing.without(worker_id);
        if self.effective_disable(worker_id).is_none() {
            proposed.drained.insert(worker_id.to_owned());
        }
        self.save_routing(proposed)
    }

    fn save_routing(&mut self, proposed: Routing) -> std::io::Result<()> {
        if proposed == self.routing && !self.routing_uncertain {
            return Ok(());
        }
        self.routing_uncertain = true;
        self.persist(&self.records, &proposed)?;
        self.routing_uncertain = false;
        self.routing = proposed;
        Ok(())
    }

    /// Change routing without granting network access or lifting a disable.
    pub fn set_pinned_only(&mut self, worker_id: &str, enabled: bool) -> std::io::Result<()> {
        if worker_id.trim().is_empty() || (enabled && self.effective_disable(worker_id).is_some()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "pinned-only drain requires an enabled worker",
            ));
        }
        let mut proposed = self.routing.clone();
        if enabled {
            proposed.drained.remove(worker_id);
            proposed.pinned_only.insert(worker_id.to_owned());
        } else {
            proposed.pinned_only.remove(worker_id);
        }
        self.save_routing(proposed)
    }

    /// The last successfully persisted record for a worker, if disabled.
    #[must_use]
    pub fn get(&self, worker_id: &str) -> Option<&AdminDisableRecord> {
        self.records.get(worker_id)
    }

    /// Effective intent for this daemon, including a disable whose save failed.
    /// Inventory replacement must preserve that live refusal and its reason;
    /// a new daemon can reconstruct only the successfully persisted records.
    #[must_use]
    pub fn effective_disable(&self, worker_id: &str) -> Option<AdminDisableRecord> {
        match self.network_intent.get(worker_id) {
            Some(intent) => intent.borrow().disabled.clone(),
            None => self.records.get(worker_id).cloned(),
        }
    }

    /// All current records, ordered by worker id.
    #[must_use]
    pub fn all(&self) -> Vec<&AdminDisableRecord> {
        self.records.values().collect()
    }

    /// Admit automatic recovery independently of current inventory/health.
    /// Disabled IDs are refused even if their worker is currently absent.
    pub fn automatic_network_permit(&mut self, worker_id: &str) -> Option<AdminNetworkPermit> {
        let disabled = self.records.get(worker_id).cloned();
        let intent = self
            .network_intent
            .entry(worker_id.to_string())
            .or_insert_with(|| {
                watch::channel(AdminNetworkIntent {
                    disabled,
                    revision: 0,
                })
                .0
            });
        let current = intent.borrow().clone();
        current.disabled.is_none().then(|| AdminNetworkPermit {
            intent: intent.subscribe(),
            revision: current.revision,
        })
    }

    fn publish_network_intent(&mut self, worker_id: &str, disabled: Option<AdminDisableRecord>) {
        let intent = self
            .network_intent
            .entry(worker_id.to_string())
            .or_insert_with(|| {
                watch::channel(AdminNetworkIntent {
                    disabled: None,
                    revision: 0,
                })
                .0
            });
        intent.send_modify(|intent| {
            intent.disabled = disabled;
            intent.revision = intent.revision.wrapping_add(1);
        });
    }

    /// Record a worker disable and persist the store.
    pub fn upsert(&mut self, record: AdminDisableRecord) -> std::io::Result<()> {
        if record.worker_id.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "administrative disable worker id cannot be empty",
            ));
        }
        if record
            .expires_unix_ms
            .is_some_and(|deadline| deadline <= record.disabled_unix_ms)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "administrative disable deadline must follow its creation time",
            ));
        }
        // Stop live recovery even if persistence fails. The API already keeps
        // the live worker disabled on that error; background owned-work SSH
        // must obey the same intent, including for absent/retired endpoints.
        self.publish_network_intent(&record.worker_id, Some(record.clone()));
        let routing = self.routing.without(&record.worker_id);
        let mut proposed = self.records.clone();
        proposed.insert(record.worker_id.clone(), record);
        self.persist(&proposed, &routing)?;
        self.routing_uncertain = false;
        self.routing = routing;
        self.records = proposed;
        Ok(())
    }

    /// Remove a worker's record (operator enable) and persist. Returns the
    /// removed record, if any.
    pub fn remove(&mut self, worker_id: &str) -> std::io::Result<Option<AdminDisableRecord>> {
        let removed = self.records.get(worker_id).cloned();
        // A failed disable may have completed its rename before directory
        // sync failed. Even a volatile-only intent therefore needs a durable
        // clear before enable can be acknowledged or live traffic restored.
        if removed.is_some()
            || self.effective_disable(worker_id).is_some()
            || self.pinned_only(worker_id)
            || self.drained(worker_id)
            || self.routing_uncertain
        {
            let mut proposed = self.records.clone();
            proposed.remove(worker_id);
            let routing = self.routing.without(worker_id);
            self.routing_uncertain = true;
            self.persist(&proposed, &routing)?;
            self.routing_uncertain = false;
            self.routing = routing;
            self.records = proposed;
        }
        self.publish_network_intent(worker_id, None);
        Ok(removed)
    }

    /// Persist a proposed state before publishing it in memory. A failed
    /// enable must retain the record so a repeated request cannot skip I/O and
    /// accidentally authorize the worker after an earlier failed write.
    fn persist(
        &self,
        records: &BTreeMap<String, AdminDisableRecord>,
        routing: &Routing,
    ) -> std::io::Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let doc = AdminDisableFile {
            schema_version: if routing.pinned_only.is_empty() {
                1
            } else {
                PINNED_DRAIN_SCHEMA_VERSION
            },
            records: records.values().cloned().collect(),
            pinned_only: routing.pinned_only.clone(),
            drained: routing.drained.clone(),
        };
        let body = serde_json::to_vec_pretty(&doc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        // Open the directory before changing the durable document, so a
        // permission error here cannot occur after the rename.
        #[cfg(unix)]
        let directory = fs::File::open(parent)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(&body)?;
        temporary.flush()?;
        temporary.as_file().sync_all()?;
        temporary.persist(&self.path).map_err(|error| error.error)?;
        #[cfg(unix)]
        directory.sync_all()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Migration: admin-disabled (for transient illness) -> temporary bypass
// ---------------------------------------------------------------------------

/// A snapshot of an admin-disabled worker, used to decide whether its disable
/// was a reaction to transient illness (and thus migrate-able to a temporary
/// bypass) or a deliberate operator action (and thus left disabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledWorkerSnapshot {
    /// Worker id.
    pub worker_id: String,
    /// Worker host.
    pub host: String,
    /// Worker SSH user.
    pub user: String,
    /// The recorded disable reason, if any.
    pub disabled_reason: Option<String>,
    /// When the worker was disabled (Unix epoch milliseconds), if known.
    pub disabled_at_unix_ms: Option<u64>,
}

/// The outcome of evaluating a disabled worker for migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisabledMigration {
    /// The disable looked transient: migrate to this temporary-bypass record so
    /// the worker can auto-rejoin once healthy again.
    Migrate(Box<BypassRecord>),
    /// The disable is a deliberate or unknown operator action: keep it disabled.
    KeepDisabled {
        /// Why migration was declined.
        reason: String,
    },
}

/// Heuristically classify a disable-reason string into a transient
/// [`BypassFailureClass`]. Returns `None` when the reason does not look
/// transient (or is empty), in which case the worker should stay disabled.
///
/// Matching is case-insensitive and substring-based; order is most-specific
/// first so e.g. "no space left on device" is classified as disk pressure
/// rather than something more generic.
#[must_use]
pub fn classify_disable_reason(reason: &str) -> Option<BypassFailureClass> {
    let r = reason.to_ascii_lowercase();
    if r.trim().is_empty() {
        return None;
    }
    // Most-specific signals first.
    const TABLE: &[(&[&str], BypassFailureClass)] = &[
        (
            &["no space", "enospc", "disk full", "inode", "disk pressure"],
            BypassFailureClass::DiskInodePressure,
        ),
        (
            &["toolchain", "rustup", "nightly", "missing target", "rustc"],
            BypassFailureClass::RuntimeToolchain,
        ),
        (
            &[
                "rch-wkr",
                "worker binary",
                "wrong user",
                "wrong path",
                "no such file",
            ],
            BypassFailureClass::WorkerBinary,
        ),
        (&["circuit"], BypassFailureClass::CircuitBreaker),
        (
            &["telemetry", "stale", "heartbeat"],
            BypassFailureClass::StaleTelemetry,
        ),
        (
            &["rsync", "vanished", "path sync", "source sync"],
            BypassFailureClass::PathSync,
        ),
        (&["artifact"], BypassFailureClass::ArtifactRetrieval),
        (
            &["os/arch", "architecture", "arch mismatch", "triple"],
            BypassFailureClass::OsArchMismatch,
        ),
        (
            &[
                "ssh",
                "connection refused",
                "connection reset",
                "connection failed",
                "connection timed out",
                "unreachable",
                "timed out",
                "auth",
                "permission denied",
            ],
            BypassFailureClass::Ssh,
        ),
    ];
    for (needles, class) in TABLE {
        if needles.iter().any(|n| r.contains(n)) {
            return Some(*class);
        }
    }
    None
}

/// Decide whether an admin-disabled worker should be migrated to a temporary
/// bypass. Workers disabled for a recognizably transient reason are migrated so
/// they can auto-rejoin; deliberate or unrecognized disables are kept disabled.
///
/// `now_unix_ms` stamps the migrated record's probe schedule (probe promptly).
#[must_use]
pub fn migrate_disabled_worker(
    snapshot: &DisabledWorkerSnapshot,
    now_unix_ms: u64,
) -> DisabledMigration {
    let Some(reason) = snapshot.disabled_reason.as_deref() else {
        return DisabledMigration::KeepDisabled {
            reason: "no disable reason recorded — treat as deliberate operator disable".to_string(),
        };
    };
    let Some(class) = classify_disable_reason(reason) else {
        return DisabledMigration::KeepDisabled {
            reason: format!("disable reason does not look transient: {reason:?}"),
        };
    };

    let first_failure = snapshot.disabled_at_unix_ms.unwrap_or(now_unix_ms);
    let mut record = BypassRecord::new(
        &snapshot.worker_id,
        &snapshot.host,
        &snapshot.user,
        class,
        first_failure,
    )
    .with_diagnostic(format!("migrated from admin-disabled: {reason}"))
    .with_detail("migrated_from", "admin_disabled");
    // Probe promptly after migration rather than waiting a full initial backoff
    // window from the original (possibly old) disable time.
    record.next_probe_unix_ms = now_unix_ms;
    DisabledMigration::Migrate(Box::new(record))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TS: u64 = 1_700_000_000_000;

    fn record(class: BypassFailureClass) -> BypassRecord {
        BypassRecord::new("css", "203.0.113.20", "ubuntu", class, TS)
    }

    #[test]
    fn failure_class_wire_form_is_stable_snake_case() {
        assert_eq!(BypassFailureClass::Ssh.as_str(), "ssh");
        assert_eq!(
            BypassFailureClass::DiskInodePressure.as_str(),
            "disk_inode_pressure"
        );
        // serde form matches as_str().
        for c in BypassFailureClass::ALL {
            let json = serde_json::to_string(c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
            assert_eq!(BypassFailureClass::from_str_opt(c.as_str()), Some(*c));
        }
        assert_eq!(BypassFailureClass::from_str_opt("nonsense"), None);
    }

    #[test]
    fn failure_class_maps_to_an_incident_reason_for_every_variant() {
        // Total mapping — every class has a stable reason code for the ledger.
        for c in BypassFailureClass::ALL {
            let code = c.incident_reason_code();
            // Round-trips through the incident registry.
            assert_eq!(
                IncidentReasonCode::from_code_str(code.code()),
                Some(code),
                "reason code for {c:?} not in registry"
            );
        }
        assert_eq!(
            BypassFailureClass::Ssh.incident_reason_code(),
            IncidentReasonCode::HardPreflight
        );
        assert_eq!(
            BypassFailureClass::CircuitBreaker.incident_reason_code(),
            IncidentReasonCode::CircuitOpen
        );
        assert_eq!(
            BypassFailureClass::DiskInodePressure.incident_reason_code(),
            IncidentReasonCode::DiskFull
        );
    }

    #[test]
    fn new_record_is_consistent_and_schema_stamped() {
        let r = record(BypassFailureClass::Ssh);
        assert_eq!(r.schema_version, bypass_record_schema_version());
        assert_eq!(r.state, BypassState::TemporaryBypass);
        assert_eq!(r.reason_code, IncidentReasonCode::HardPreflight);
        assert_eq!(r.consecutive_failures, 1);
        assert_eq!(r.consecutive_passes, 0);
        assert_eq!(r.first_failure_unix_ms, TS);
        assert_eq!(r.last_failure_unix_ms, TS);
        assert_eq!(r.next_probe_unix_ms, TS + BypassBackoff::DEFAULT_INITIAL_MS);
        assert!(r.local_fallback_allowed);
    }

    #[test]
    fn record_serializes_required_fields_and_roundtrips() {
        let r = record(BypassFailureClass::CircuitBreaker)
            .with_diagnostic("circuit open after 5 failures")
            .with_local_fallback_allowed(false)
            .with_detail("attempts", "5");
        let v = serde_json::to_value(&r).unwrap();
        // Every field the bead requires must be present and machine-readable.
        for key in [
            "worker_id",
            "host",
            "user",
            "failure_class",
            "reason_code",
            "state",
            "first_failure_unix_ms",
            "last_failure_unix_ms",
            "next_probe_unix_ms",
            "backoff",
            "consecutive_failures",
            "consecutive_passes",
            "last_diagnostic",
            "auto_rejoin",
            "local_fallback_allowed",
        ] {
            assert!(v.get(key).is_some(), "missing record field {key}");
        }
        assert_eq!(v["failure_class"], "circuit_breaker");
        assert_eq!(v["reason_code"], "RCH-I009");
        assert_eq!(v["local_fallback_allowed"], false);
        let back: BypassRecord = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn record_never_carries_raw_command_or_secret_fields() {
        let v = serde_json::to_value(record(BypassFailureClass::Ssh)).unwrap();
        let obj = v.as_object().unwrap();
        for forbidden in ["command", "raw_command", "secret", "password", "token"] {
            assert!(
                !obj.contains_key(forbidden),
                "must not expose `{forbidden}`"
            );
        }
    }

    #[test]
    fn diagnostic_is_truncated() {
        let long = "x".repeat(MAX_DIAGNOSTIC_CHARS + 50);
        let r = record(BypassFailureClass::Ssh).with_diagnostic(long);
        assert!(r.last_diagnostic.chars().count() <= MAX_DIAGNOSTIC_CHARS + 1);
        assert!(r.last_diagnostic.ends_with('…'));
        // Short diagnostics are untouched.
        let short = record(BypassFailureClass::Ssh).with_diagnostic("brief");
        assert_eq!(short.last_diagnostic, "brief");
    }

    #[test]
    fn backoff_doubles_up_to_ceiling() {
        let mut b = BypassBackoff::initial();
        assert_eq!(b.current_ms, BypassBackoff::DEFAULT_INITIAL_MS);
        let mut last = b.current_ms;
        for _ in 0..20 {
            b = b.advanced();
            assert!(b.current_ms >= last);
            assert!(b.current_ms <= BypassBackoff::DEFAULT_MAX_MS);
            last = b.current_ms;
        }
        // Eventually pinned at the ceiling.
        assert_eq!(b.current_ms, BypassBackoff::DEFAULT_MAX_MS);
        assert_eq!(b.attempts, 20);
    }

    #[test]
    fn record_failure_advances_backoff_and_resets_passes() {
        let mut r = record(BypassFailureClass::Ssh);
        r.consecutive_passes = 1;
        let before = r.backoff.current_ms;
        r.record_failure(TS + 1000, "ssh timed out");
        assert_eq!(r.consecutive_failures, 2);
        assert_eq!(r.consecutive_passes, 0);
        assert!(r.backoff.current_ms > before);
        assert_eq!(r.next_probe_unix_ms, TS + 1000 + r.backoff.current_ms);
        assert_eq!(r.last_diagnostic, "ssh timed out");
        assert_eq!(r.state, BypassState::TemporaryBypass);
    }

    #[test]
    fn probe_pass_advances_to_canary_when_criteria_met() {
        let mut r = record(BypassFailureClass::Ssh);
        // Default criteria: 2 passes, canary required.
        assert!(!r.record_probe_pass(TS + 1, 30_000));
        assert_eq!(r.state, BypassState::TemporaryBypass);
        assert!(r.record_probe_pass(TS + 2, 30_000));
        assert_eq!(r.state, BypassState::RecoveredPendingCanary);
        assert_eq!(r.consecutive_passes, 2);
        assert_eq!(r.consecutive_failures, 0);
    }

    #[test]
    fn probe_pass_schedule_saturates_at_timestamp_limit() {
        let mut r = record(BypassFailureClass::Ssh);
        assert!(!r.record_probe_pass(u64::MAX - 10, 30_000));
        assert_eq!(r.next_probe_unix_ms, u64::MAX);
        assert!(!r.probe_due(u64::MAX - 1));
        assert!(r.probe_due(u64::MAX));
    }

    #[test]
    fn probe_due_respects_schedule() {
        let r = record(BypassFailureClass::Ssh);
        assert!(!r.probe_due(r.next_probe_unix_ms - 1));
        assert!(r.probe_due(r.next_probe_unix_ms));
        assert!(r.probe_due(r.next_probe_unix_ms + 1));
    }

    #[test]
    fn schema_export_names_the_record_and_fields() {
        let text = serde_json::to_string(&bypass_record_schema()).unwrap();
        assert!(text.contains("BypassRecord"));
        for f in [
            "failure_class",
            "reason_code",
            "next_probe_unix_ms",
            "auto_rejoin",
            "local_fallback_allowed",
        ] {
            assert!(text.contains(f), "schema omits {f}");
        }
    }

    // ---- store ----

    #[test]
    fn store_upsert_get_remove_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bypass_records.json");
        let mut store = BypassRecordStore::load(&path);
        assert!(store.is_empty());

        store.upsert(record(BypassFailureClass::Ssh)).unwrap();
        store
            .upsert(BypassRecord::new(
                "bil",
                "203.0.113.21",
                "ubuntu",
                BypassFailureClass::DiskInodePressure,
                TS,
            ))
            .unwrap();
        assert_eq!(store.len(), 2);
        assert!(store.contains("css"));
        assert_eq!(
            store.get("css").unwrap().failure_class,
            BypassFailureClass::Ssh
        );
        // all() is ordered by worker id.
        let ids: Vec<&str> = store.all().iter().map(|r| r.worker_id.as_str()).collect();
        assert_eq!(ids, vec!["bil", "css"]);

        let removed = store.remove("css").unwrap();
        assert_eq!(removed.unwrap().worker_id, "css");
        assert!(!store.contains("css"));
        assert!(store.remove("nope").unwrap().is_none());
    }

    #[test]
    fn store_survives_reload_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bypass_records.json");
        {
            let mut store = BypassRecordStore::load(&path);
            store
                .upsert(record(BypassFailureClass::CircuitBreaker).with_diagnostic("circuit churn"))
                .unwrap();
        }
        let reopened = BypassRecordStore::load(&path);
        assert_eq!(reopened.len(), 1);
        let r = reopened.get("css").unwrap();
        assert_eq!(r.failure_class, BypassFailureClass::CircuitBreaker);
        assert_eq!(r.last_diagnostic, "circuit churn");
    }

    #[test]
    fn bypass_failed_retirement_keeps_live_record_until_durable_clear() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let saved = directory.path().join("saved-bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let expected =
            record(BypassFailureClass::DiskInodePressure).with_diagnostic("worker filesystem full");
        let peer = BypassRecord::new("peer", "peer.example", "u", BypassFailureClass::Ssh, TS);
        store.upsert(expected.clone()).unwrap();
        store.upsert(peer.clone()).unwrap();
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        for _ in 0..3 {
            assert!(store.remove("css").is_err());
            assert_eq!(store.get("css"), Some(&expected));
            assert_eq!(store.get("peer"), Some(&peer));
            assert_eq!(BypassRecordStore::load(&saved).get("css"), Some(&expected));
        }
        std::fs::rename(&path, directory.path().join("obstruction")).unwrap();
        std::fs::rename(&saved, &path).unwrap();
        assert_eq!(store.remove("css").unwrap(), Some(expected));
        assert!(store.remove("css").unwrap().is_none());
        let restarted = BypassRecordStore::load(&path);
        assert!(!restarted.contains("css"));
        assert_eq!(restarted.get("peer"), Some(&peer));
    }

    #[test]
    fn prepared_retirement_stages_and_revalidates_without_publishing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let expected = record(BypassFailureClass::Ssh);
        let peer = BypassRecord::new(
            "peer",
            "peer.example",
            "u",
            BypassFailureClass::PathSync,
            TS,
        );
        store.upsert(expected.clone()).unwrap();
        store.upsert(peer.clone()).unwrap();
        let original = fs::read(&path).unwrap();

        let current = std::cell::Cell::new(true);
        let calls = std::cell::Cell::new(0);
        let prepared = store.prepare_remove("css").unwrap().unwrap();
        let staged_path = prepared.staged.file.path().to_path_buf();
        assert_eq!(fs::read(&path).unwrap(), original);
        let staged = BypassRecordStore::load(&staged_path);
        assert!(!staged.contains("css"));
        assert_eq!(staged.get("peer"), Some(&peer));

        // Staging was allowed; evidence expired while destination locks were
        // being acquired. Only the final gate can authorize replacement.
        current.set(false);
        let outcome = prepared
            .commit(|| {
                calls.set(calls.get() + 1);
                assert!(staged_path.is_file());
                assert_eq!(fs::read(&path).unwrap(), original);
                current.get()
            })
            .unwrap();
        assert!(matches!(outcome, BypassRetirementOutcome::NotPublished));
        assert_eq!(calls.get(), 1);
        assert!(!staged_path.exists());
        assert_eq!(store.get("css"), Some(&expected));
        assert_eq!(store.get("peer"), Some(&peer));
        assert_eq!(fs::read(&path).unwrap(), original);

        let abandoned = store.prepare_remove("css").unwrap().unwrap();
        let abandoned_path = abandoned.staged.file.path().to_path_buf();
        drop(abandoned);
        assert!(!abandoned_path.exists());
        assert_eq!(store.get("css"), Some(&expected));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(store.prepare_remove("absent").unwrap().is_none());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn prepared_retirement_commits_exact_map_and_preserves_peers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let peer = BypassRecord::new("peer", "peer.example", "u", BypassFailureClass::Ssh, TS);
        store
            .upsert(record(BypassFailureClass::DiskInodePressure))
            .unwrap();
        store.upsert(peer.clone()).unwrap();

        let prepared = store.prepare_remove("css").unwrap().unwrap();
        let staged_path = prepared.staged.file.path().to_path_buf();
        assert!(matches!(
            prepared.commit(|| true).unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        assert!(!staged_path.exists());
        assert!(!store.contains("css"));
        assert_eq!(store.get("peer"), Some(&peer));
        let document: BypassRecordFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(document.schema_version, bypass_record_schema_version());
        assert_eq!(document.records, vec![peer.clone()]);
        let restarted = BypassRecordStore::load(&path);
        assert!(!restarted.contains("css"));
        assert_eq!(restarted.get("peer"), Some(&peer));
    }

    #[test]
    fn prepared_retirement_failed_staging_keeps_live_and_durable_quarantine() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        let saved = directory.path().join("saved-state");
        let path = state.join("bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let expected = record(BypassFailureClass::DiskInodePressure);
        store.upsert(expected.clone()).unwrap();
        let original = fs::read(&path).unwrap();

        // A native filesystem obstruction prevents staging. It must not clear
        // the discoverable live record or alter the last durable document.
        fs::rename(&state, &saved).unwrap();
        fs::write(&state, b"not a directory").unwrap();
        assert!(store.prepare_remove("css").is_err());
        assert_eq!(store.get("css"), Some(&expected));
        assert_eq!(fs::read(saved.join("bypass.json")).unwrap(), original);
        assert_eq!(
            BypassRecordStore::load(saved.join("bypass.json")).get("css"),
            Some(&expected)
        );
    }

    #[test]
    fn prepared_retirement_rename_failure_keeps_quarantine_and_allows_retry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let saved = directory.path().join("saved-bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let expected = record(BypassFailureClass::DiskInodePressure);
        let peer = BypassRecord::new("peer", "peer.example", "u", BypassFailureClass::Ssh, TS);
        store.upsert(expected.clone()).unwrap();
        store.upsert(peer.clone()).unwrap();
        let original = fs::read(&path).unwrap();
        let prepared = store.prepare_remove("css").unwrap().unwrap();
        let staged_path = prepared.staged.file.path().to_path_buf();

        fs::rename(&path, &saved).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(prepared.commit(|| true).is_err());
        assert!(!staged_path.exists());
        assert!(path.is_dir());
        assert_eq!(store.get("css"), Some(&expected));
        assert_eq!(store.get("peer"), Some(&peer));
        assert_eq!(fs::read(&saved).unwrap(), original);

        fs::rename(&path, directory.path().join("obstruction")).unwrap();
        fs::rename(&saved, &path).unwrap();
        assert!(matches!(
            store
                .prepare_remove("css")
                .unwrap()
                .unwrap()
                .commit(|| true)
                .unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        assert!(!store.contains("css"));
        assert!(!BypassRecordStore::load(&path).contains("css"));
        assert_eq!(store.get("peer"), Some(&peer));
    }

    #[cfg(unix)]
    #[test]
    fn prepared_retirement_sync_failure_reports_publication_without_rejoin() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let mut store = BypassRecordStore::with_path(&path);
        let expected = record(BypassFailureClass::ProcessObservation);
        let peer = BypassRecord::new("peer", "peer.example", "u", BypassFailureClass::Ssh, TS);
        store.upsert(expected.clone()).unwrap();
        store.upsert(peer.clone()).unwrap();
        let mut prepared = store.prepare_remove("css").unwrap().unwrap();
        let staged_path = prepared.staged.file.path().to_path_buf();

        // Use an actual failing sync_all syscall after the real rename. This
        // local fault injection does not replace the publication operation.
        let (socket, _peer_socket) = std::os::unix::net::UnixStream::pair().unwrap();
        let descriptor: std::os::fd::OwnedFd = socket.into();
        let unsyncable = fs::File::from(descriptor);
        assert!(unsyncable.sync_all().is_err());
        prepared.staged.directory = unsyncable;
        assert!(matches!(
            prepared.commit(|| true).unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: Some(_)
            }
        ));
        assert!(!staged_path.exists());
        let renamed = BypassRecordStore::load(&path);
        assert!(!renamed.contains("css"), "rename already published");
        assert_eq!(renamed.get("peer"), Some(&peer));
        assert_eq!(
            store.get("css"),
            Some(&expected),
            "live quarantine is retained"
        );
        assert_eq!(store.get("peer"), Some(&peer));

        // A later complete synchronization may retire the retained record;
        // the earlier published-but-unconfirmed outcome did not authorize it.
        assert!(matches!(
            store
                .prepare_remove("css")
                .unwrap()
                .unwrap()
                .commit(|| true)
                .unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        assert!(!store.contains("css"));
        assert_eq!(store.get("peer"), Some(&peer));
    }

    #[test]
    fn prepared_retirements_have_independent_staging_files() {
        let directory = tempfile::tempdir().unwrap();
        let first_path = directory.path().join("first.json");
        let second_path = directory.path().join("second.json");
        let mut first = BypassRecordStore::with_path(&first_path);
        let mut second = BypassRecordStore::with_path(&second_path);
        let first_peer = BypassRecord::new(
            "first-peer",
            "first.example",
            "u",
            BypassFailureClass::Ssh,
            TS,
        );
        let second_peer = BypassRecord::new(
            "second-peer",
            "second.example",
            "u",
            BypassFailureClass::PathSync,
            TS,
        );
        first.upsert(record(BypassFailureClass::Ssh)).unwrap();
        first.upsert(first_peer.clone()).unwrap();
        second
            .upsert(record(BypassFailureClass::StaleTelemetry))
            .unwrap();
        second.upsert(second_peer.clone()).unwrap();

        let first_pending = first.prepare_remove("css").unwrap().unwrap();
        let second_pending = second.prepare_remove("css").unwrap().unwrap();
        assert_ne!(
            first_pending.staged.file.path(),
            second_pending.staged.file.path()
        );
        assert!(matches!(
            second_pending.commit(|| true).unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        assert!(matches!(
            first_pending.commit(|| true).unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        assert_eq!(
            BypassRecordStore::load(&first_path).all(),
            vec![&first_peer]
        );
        assert_eq!(
            BypassRecordStore::load(&second_path).all(),
            vec![&second_peer]
        );
    }

    #[tokio::test]
    async fn prepared_retirement_serializes_queued_quarantine_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let mut initial = BypassRecordStore::with_path(&path);
        initial.upsert(record(BypassFailureClass::Ssh)).unwrap();
        let peer = BypassRecord::new(
            "peer",
            "peer.example",
            "u",
            BypassFailureClass::PathSync,
            TS,
        );
        initial.upsert(peer.clone()).unwrap();
        let shared = std::sync::Arc::new(tokio::sync::Mutex::new(initial));
        let mut locked = shared.lock().await;
        let prepared = locked.prepare_remove("css").unwrap().unwrap();
        let replacement = record(BypassFailureClass::ProcessObservation)
            .with_diagnostic("new quarantine observed after the old recovery");

        let queued_store = shared.clone();
        let queued_record = replacement.clone();
        let (queued, waiting) = tokio::sync::oneshot::channel();
        let mutation = tokio::spawn(async move {
            queued.send(()).unwrap();
            let mut current = queued_store.lock().await;
            current.upsert(queued_record)
        });
        waiting.await.unwrap();
        assert!(!mutation.is_finished());
        assert!(matches!(
            prepared.commit(|| true).unwrap(),
            BypassRetirementOutcome::Published {
                directory_sync_error: None
            }
        ));
        drop(locked);
        tokio::time::timeout(std::time::Duration::from_secs(5), mutation)
            .await
            .expect("queued replacement must run after the prepared borrow ends")
            .unwrap()
            .unwrap();

        let live = shared.lock().await;
        assert_eq!(live.get("css"), Some(&replacement));
        assert_eq!(live.get("peer"), Some(&peer));
        let restarted = BypassRecordStore::load(&path);
        assert_eq!(restarted.get("css"), Some(&replacement));
        assert_eq!(restarted.get("peer"), Some(&peer));
    }

    #[test]
    fn store_tolerates_corrupt_or_missing_file() {
        // Missing file -> empty.
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.json");
        assert!(BypassRecordStore::load(&missing).is_empty());

        // Corrupt file -> empty (does not panic / block startup).
        let corrupt = dir.path().join("corrupt.json");
        fs::write(&corrupt, b"{ not valid json").unwrap();
        assert!(BypassRecordStore::load(&corrupt).is_empty());
    }

    #[test]
    fn default_path_ends_with_bypass_records_json() {
        assert!(default_bypass_record_path().ends_with("bypass_records.json"));
    }

    // ---- migration ----

    #[test]
    fn classify_disable_reason_recognizes_transient_classes() {
        assert_eq!(
            classify_disable_reason("ssh: connection refused"),
            Some(BypassFailureClass::Ssh)
        );
        assert_eq!(
            classify_disable_reason("No space left on device"),
            Some(BypassFailureClass::DiskInodePressure)
        );
        assert_eq!(
            classify_disable_reason("circuit breaker tripped"),
            Some(BypassFailureClass::CircuitBreaker)
        );
        assert_eq!(
            classify_disable_reason("missing rustup toolchain nightly"),
            Some(BypassFailureClass::RuntimeToolchain)
        );
        // Non-transient / deliberate / empty -> None.
        assert_eq!(classify_disable_reason("decommissioned by ops"), None);
        assert_eq!(classify_disable_reason(""), None);
        assert_eq!(classify_disable_reason("   "), None);
    }

    #[test]
    fn migrate_transient_disable_produces_bypass_record() {
        let snap = DisabledWorkerSnapshot {
            worker_id: "css".to_string(),
            host: "203.0.113.20".to_string(),
            user: "ubuntu".to_string(),
            disabled_reason: Some("ssh connection timed out during probe".to_string()),
            disabled_at_unix_ms: Some(TS),
        };
        match migrate_disabled_worker(&snap, TS + 100_000) {
            DisabledMigration::Migrate(record) => {
                assert_eq!(record.worker_id, "css");
                assert_eq!(record.failure_class, BypassFailureClass::Ssh);
                assert_eq!(record.first_failure_unix_ms, TS);
                // Probe promptly at migration time, not a full backoff later.
                assert_eq!(record.next_probe_unix_ms, TS + 100_000);
                assert_eq!(
                    record.details.get("migrated_from").map(String::as_str),
                    Some("admin_disabled")
                );
                assert!(
                    record
                        .last_diagnostic
                        .contains("migrated from admin-disabled")
                );
            }
            other => panic!("expected migration, got {other:?}"),
        }
    }

    #[test]
    fn migrate_deliberate_or_unknown_disable_keeps_disabled() {
        // No reason recorded -> keep disabled.
        let no_reason = DisabledWorkerSnapshot {
            worker_id: "css".to_string(),
            host: "h".to_string(),
            user: "u".to_string(),
            disabled_reason: None,
            disabled_at_unix_ms: Some(TS),
        };
        assert!(matches!(
            migrate_disabled_worker(&no_reason, TS),
            DisabledMigration::KeepDisabled { .. }
        ));

        // Deliberate reason -> keep disabled.
        let deliberate = DisabledWorkerSnapshot {
            disabled_reason: Some("retired hardware".to_string()),
            ..no_reason
        };
        assert!(matches!(
            migrate_disabled_worker(&deliberate, TS),
            DisabledMigration::KeepDisabled { .. }
        ));
    }

    #[test]
    fn pinned_only_failed_publish_requires_a_durable_clear() {
        let dir = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let unavailable = dir.path().join("unavailable");
        std::fs::write(&unavailable, "not a directory").unwrap();
        let mut store = AdminDisableStore::with_path(unavailable.join("admin_disables.json"));
        assert!(store.set_pinned_only("worker", true).is_err());
        assert!(!store.pinned_only("worker"));
        assert!(store.remove("worker").is_err());
        assert!(store.set_pinned_only("worker", false).is_err());
        assert!(store.set_drained("worker").is_err());
        assert!(!store.drained("worker"));
    }

    #[test]
    fn drain_survives_a_reload_and_yields_to_every_later_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin_disables.json");
        let document =
            || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
        let mut store = AdminDisableStore::with_path(&path);
        store.set_pinned_only("full", true).unwrap();
        for worker in ["full", "slow", "broken"] {
            store.set_drained(worker).unwrap();
        }
        // A daemon from before this list accepts schema 1 and starts.
        assert_eq!(document()["schema_version"], 1);
        assert!(document().get("pinned_only").is_none());

        let mut restored = AdminDisableStore::load(&path);
        assert!(restored.drained("full"));
        assert!(!restored.pinned_only("full"));
        assert!(restored.effective_disable("full").is_none());
        assert!(!restored.drained("never drained"));
        assert!(restored.set_drained(" ").is_err());

        restored.remove("full").unwrap();
        restored.set_pinned_only("slow", true).unwrap();
        restored
            .upsert(AdminDisableRecord {
                worker_id: "broken".into(),
                reason: Some("maintenance".into()),
                disabled_unix_ms: 10,
                expires_unix_ms: None,
            })
            .unwrap();
        restored.set_drained("broken").unwrap();
        assert!(document().get("drained").is_none());
        let last = AdminDisableStore::load(&path);
        assert!(last.pinned_only("slow"));
        assert!(last.effective_disable("broken").is_some());
        for worker in ["full", "slow", "broken"] {
            assert!(!last.drained(worker), "{worker}");
        }

        // Two orders for one worker: refuse to guess which one holds.
        let mut contradiction = document();
        contradiction["drained"] = serde_json::json!(["broken"]);
        std::fs::write(&path, contradiction.to_string()).unwrap();
        assert!(AdminDisableStore::try_load(&path).is_err());
    }

    #[test]
    fn pinned_only_drain_yields_to_disable_and_writes_legacy_schema_after_enable() {
        let dir = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let path = dir.path().join("admin_disables.json");
        let mut store = AdminDisableStore::with_path(&path);
        store.set_pinned_only("measure", true).unwrap();
        store.set_pinned_only("second", true).unwrap();
        let document =
            || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(document()["schema_version"], 2);
        assert!(store.effective_disable("measure").is_none());
        store
            .upsert(AdminDisableRecord {
                worker_id: "measure".into(),
                reason: Some("maintenance".into()),
                disabled_unix_ms: 10,
                expires_unix_ms: None,
            })
            .unwrap();
        let mut restored = AdminDisableStore::load(&path);
        assert!(!restored.pinned_only("measure"));
        assert!(restored.pinned_only("second"));
        assert!(restored.set_pinned_only("measure", true).is_err());
        restored.remove("second").unwrap();
        assert_eq!(document()["schema_version"], 1);
        assert!(document().get("pinned_only").is_none());
        let enabled = AdminDisableStore::load(&path);
        assert!(!enabled.pinned_only("second"));
        assert!(enabled.effective_disable("measure").is_some());
    }

    #[test]
    fn admin_disable_store_roundtrips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin_disables.json");
        let mut store = AdminDisableStore::with_path(&path);
        store
            .upsert(AdminDisableRecord {
                worker_id: "ovh-b".to_string(),
                reason: Some("cpu-capability-fault (SIGILL)".to_string()),
                disabled_unix_ms: 1_700_000_000_000,
                expires_unix_ms: None,
            })
            .unwrap();

        let reloaded = AdminDisableStore::load(&path);
        let record = reloaded.get("ovh-b").expect("record survives reload");
        assert_eq!(
            record.reason.as_deref(),
            Some("cpu-capability-fault (SIGILL)")
        );
        assert_eq!(record.disabled_unix_ms, 1_700_000_000_000);
        assert_eq!(reloaded.all().len(), 1);
    }

    #[test]
    fn admin_disable_store_remove_persists_and_reports() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin_disables.json");
        let mut store = AdminDisableStore::with_path(&path);
        store
            .upsert(AdminDisableRecord {
                worker_id: "w1".to_string(),
                reason: None,
                disabled_unix_ms: 1,
                expires_unix_ms: None,
            })
            .unwrap();
        assert!(store.remove("w1").unwrap().is_some());
        assert!(store.remove("w1").unwrap().is_none());
        assert!(AdminDisableStore::load(&path).get("w1").is_none());
    }

    #[test]
    fn timed_admin_disable_roundtrips_and_legacy_records_remain_permanent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        std::fs::write(
            &path,
            br#"{"schema_version":1,"records":[{"worker_id":"legacy","reason":"operator","disabled_unix_ms":1000}]}"#,
        )
        .unwrap();
        let mut store = AdminDisableStore::try_load(&path).unwrap();
        assert_eq!(store.get("legacy").unwrap().expires_unix_ms, None);
        assert!(!store.get("legacy").unwrap().expiry_due(u64::MAX));
        let timed = AdminDisableRecord {
            worker_id: "timed".into(),
            reason: Some("maintenance".into()),
            disabled_unix_ms: 1000,
            expires_unix_ms: Some(2000),
        };
        store.upsert(timed.clone()).unwrap();
        let mut reloaded = AdminDisableStore::try_load(&path).unwrap();
        assert_eq!(reloaded.get("timed"), Some(&timed));
        assert!(!timed.expiry_due(1999));
        assert!(timed.expiry_due(2000));
        assert!(reloaded.automatic_network_permit("timed").is_none());
        // Time passing alone is not permission to contact the worker. The
        // daemon must first establish its durable recovery quarantine.
        assert!(reloaded.effective_disable("timed").is_some());
        assert!(reloaded.automatic_network_permit("timed").is_none());
    }

    #[test]
    fn timed_admin_disable_rejects_invalid_deadlines_without_changing_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let mut store = AdminDisableStore::with_path(&path);
        let permanent = AdminDisableRecord {
            worker_id: "worker".into(),
            reason: Some("operator".into()),
            disabled_unix_ms: 1000,
            expires_unix_ms: None,
        };
        store.upsert(permanent.clone()).unwrap();
        for deadline in [0, 999, 1000] {
            let invalid = AdminDisableRecord {
                expires_unix_ms: Some(deadline),
                ..permanent.clone()
            };
            assert!(!invalid.expiry_due(u64::MAX));
            assert!(store.upsert(invalid.clone()).is_err());
            assert_eq!(store.effective_disable("worker"), Some(permanent.clone()));
            let malformed = directory.path().join(format!("invalid-{deadline}.json"));
            std::fs::write(
                &malformed,
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "records": [invalid],
                }))
                .unwrap(),
            )
            .unwrap();
            assert!(AdminDisableStore::try_load(&malformed).is_err());
        }
    }

    #[test]
    fn admin_disable_store_accepts_only_missing_file_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let missing = AdminDisableStore::try_load(dir.path().join("nope.json")).unwrap();
        assert!(missing.all().is_empty());

        for (name, bytes) in [
            ("corrupt", "{ not json"),
            ("empty", ""),
            ("old-schema", r#"{"schema_version":0,"records":[]}"#),
            ("new-schema", r#"{"schema_version":2,"records":[]}"#),
            (
                "empty-id",
                r#"{"schema_version":1,"records":[{"worker_id":" ","disabled_unix_ms":1}]}"#,
            ),
            (
                "duplicate-id",
                r#"{"schema_version":1,"records":[{"worker_id":"w1","disabled_unix_ms":1},{"worker_id":"w1","disabled_unix_ms":2}]}"#,
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            let error = AdminDisableStore::try_load(&path).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "{name}: {error}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }

        // Reading a directory fails even when tests run as root (unlike a
        // mode-000 file), exercising the unreadable-state branch reliably.
        assert!(AdminDisableStore::try_load(dir.path()).is_err());
        let non_directory = dir.path().join("not-a-directory");
        std::fs::write(&non_directory, "file").unwrap();
        assert!(AdminDisableStore::try_load(non_directory.join("state.json")).is_err());
    }

    #[test]
    fn admin_disable_document_missing_is_not_an_empty_path_or_an_existing_entry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        assert!(admin_disable_document_is_missing(&path).unwrap());
        assert_eq!(
            AdminDisableStore::try_load("").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        // Model a document appearing between the failed open and the absence
        // check: never reinterpret a current entry as first-start state.
        fs::write(&path, b"{\"schema_version\":1,\"records\":[]}").unwrap();
        assert!(!admin_disable_document_is_missing(&path).unwrap());
        assert!(!admin_disable_document_is_missing(directory.path()).unwrap());
    }

    #[test]
    fn admin_disable_document_first_start_and_restart_keep_network_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("not-created/nested/state.json");
        let mut store = AdminDisableStore::try_load(&path).unwrap();
        assert!(store.all().is_empty());
        assert!(!path.parent().unwrap().exists(), "load must be read-only");
        let disabled = AdminDisableRecord {
            worker_id: "offline".into(),
            reason: Some("operator: powered off".into()),
            disabled_unix_ms: TS,
            expires_unix_ms: None,
        };
        store.upsert(disabled.clone()).unwrap();
        let bytes = fs::read(&path).unwrap();
        let mut restarted = AdminDisableStore::try_load(&path).unwrap();
        assert_eq!(restarted.get("offline"), Some(&disabled));
        assert!(restarted.automatic_network_permit("offline").is_none());
        assert!(restarted.automatic_network_permit("healthy-peer").is_some());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn admin_disable_document_links_never_become_empty_or_redirected_state() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("retained-state.json");
        let mut store = AdminDisableStore::with_path(&target);
        let disabled = AdminDisableRecord {
            worker_id: "offline".into(),
            reason: Some("operator: do not reconnect".into()),
            disabled_unix_ms: TS,
            expires_unix_ms: None,
        };
        store.upsert(disabled.clone()).unwrap();
        let bytes = fs::read(&target).unwrap();
        for (name, destination) in [
            ("valid-link", target.clone()),
            ("broken-link", directory.path().join("missing-state.json")),
            ("directory-link", directory.path().to_path_buf()),
            ("cycle-link", directory.path().join("cycle-link")),
        ] {
            let path = directory.path().join(name);
            symlink(&destination, &path).unwrap();
            for _ in 0..3 {
                assert!(AdminDisableStore::try_load(&path).is_err(), "{name}");
                assert_eq!(fs::read_link(&path).unwrap(), destination);
                assert_eq!(fs::read(&target).unwrap(), bytes);
            }
        }
        assert!(!directory.path().join("missing-state.json").exists());
        let mut restarted = AdminDisableStore::try_load(&target).unwrap();
        assert_eq!(restarted.get("offline"), Some(&disabled));
        assert!(restarted.automatic_network_permit("offline").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn admin_disable_document_broken_parent_cannot_erase_restart_disablement() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let state_home = directory.path().join("state-home");
        fs::create_dir(&state_home).unwrap();
        let alias = directory.path().join("state-alias");
        symlink(&state_home, &alias).unwrap();
        let path = alias.join("admin_disables.json");
        // Valid directory aliases, including an absent descendant on genuine
        // first startup, remain supported. Only the state leaf must be regular.
        assert!(
            AdminDisableStore::try_load(alias.join("not-created/state.json"))
                .unwrap()
                .all()
                .is_empty()
        );
        let mut store = AdminDisableStore::try_load(&path).unwrap();
        let disabled = AdminDisableRecord {
            worker_id: "offline".into(),
            reason: Some("operator: maintenance".into()),
            disabled_unix_ms: TS,
            expires_unix_ms: None,
        };
        store.upsert(disabled.clone()).unwrap();
        let retained = directory.path().join("retained-state-home");
        fs::rename(&state_home, &retained).unwrap();
        for suffix in ["admin_disables.json", "not-created/nested/state.json"] {
            let broken = alias.join(suffix);
            assert_eq!(
                fs::read(&broken).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            assert!(AdminDisableStore::try_load(&broken).is_err());
        }
        assert!(
            !state_home.exists(),
            "load must not repair or overwrite state"
        );
        let saved = retained.join("admin_disables.json");
        assert_eq!(
            AdminDisableStore::try_load(&saved).unwrap().get("offline"),
            Some(&disabled)
        );
        fs::rename(&retained, &state_home).unwrap();
        let mut restarted = AdminDisableStore::try_load(&path).unwrap();
        assert_eq!(restarted.get("offline"), Some(&disabled));
        assert!(restarted.automatic_network_permit("offline").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn admin_disable_document_fifo_fails_without_waiting_for_a_writer() {
        use std::os::unix::fs::FileTypeExt;

        const CHILD_PATH: &str = "RCH_ADMIN_DISABLE_FIFO_TEST_PATH";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = PathBuf::from(path);
            let error = AdminDisableStore::try_load(&path).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            fs::write(path.with_extension("checked"), b"rejected").unwrap();
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.fifo");
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        // rustix has no mkfifoat on Apple targets.
        #[cfg(target_vendor = "apple")]
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .args(["-m", "600"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        // A regression must fail, not hang the test runner inside blocking
        // open(). No writer ever opens the FIFO, and no global env is changed.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "bypass_record::tests::admin_disable_document_fifo_fails_without_waiting_for_a_writer",
                "--nocapture",
            ])
            .env(CHILD_PATH, &path)
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "FIFO loader subprocess failed: {status}");
                break;
            }
            if started.elapsed() >= std::time::Duration::from_secs(10) {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("administrative state load waited for a FIFO writer");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            fs::read(path.with_extension("checked")).unwrap(),
            b"rejected"
        );
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    }

    #[test]
    fn admin_disable_failed_enable_stays_disabled_on_retry_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let saved = dir.path().join("saved-state.json");
        let mut store = AdminDisableStore::with_path(&path);
        let record = AdminDisableRecord {
            worker_id: "w1".into(),
            reason: Some("operator: powered off".into()),
            disabled_unix_ms: 123,
            expires_unix_ms: None,
        };
        store.upsert(record.clone()).unwrap();
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        for _ in 0..3 {
            assert!(store.remove("w1").is_err());
            assert_eq!(store.get("w1"), Some(&record));
            assert_eq!(
                AdminDisableStore::try_load(&saved).unwrap().get("w1"),
                Some(&record)
            );
        }
        // Remove the obstruction by moving it, then restore and reload the
        // durable pre-operation state exactly as a daemon restart would.
        std::fs::rename(&path, dir.path().join("obstruction")).unwrap();
        std::fs::rename(&saved, &path).unwrap();
        let mut restarted = AdminDisableStore::try_load(&path).unwrap();
        assert_eq!(restarted.get("w1"), Some(&record));
        assert_eq!(restarted.remove("w1").unwrap(), Some(record));
        assert!(
            AdminDisableStore::try_load(&path)
                .unwrap()
                .get("w1")
                .is_none()
        );
    }

    #[test]
    fn admin_disable_failed_write_preserves_existing_intent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let saved = dir.path().join("saved-state.json");
        let mut store = AdminDisableStore::with_path(&path);
        let original = AdminDisableRecord {
            worker_id: "w1".into(),
            reason: Some("operator: keep out".into()),
            disabled_unix_ms: 123,
            expires_unix_ms: None,
        };
        store.upsert(original.clone()).unwrap();
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        for worker_id in ["w1", "w2"] {
            assert!(
                store
                    .upsert(AdminDisableRecord {
                        worker_id: worker_id.into(),
                        reason: Some("replacement intent".into()),
                        disabled_unix_ms: 456,
                        expires_unix_ms: None,
                    })
                    .is_err()
            );
            assert_eq!(store.get("w1"), Some(&original));
            assert!(store.get("w2").is_none());
            let restarted = AdminDisableStore::try_load(&saved).unwrap();
            assert_eq!(restarted.all(), store.all());
        }
    }

    #[tokio::test]
    async fn admin_network_permits_revoke_owned_work_and_fence_disable_enable_aba() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut store = AdminDisableStore::with_path(dir.path().join("state.json"));
        let mut permit = store.automatic_network_permit("absent-worker").unwrap();
        let obsolete = store.automatic_network_permit("absent-worker").unwrap();
        let peer = store.automatic_network_permit("healthy-peer").unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let operation = permit.run(async {
            let _owned = Dropped(dropped.clone());
            std::future::pending::<()>().await;
        });
        tokio::pin!(operation);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        store
            .upsert(AdminDisableRecord {
                worker_id: "absent-worker".into(),
                reason: Some("operator".into()),
                disabled_unix_ms: 123,
                expires_unix_ms: None,
            })
            .unwrap();
        store.remove("absent-worker").unwrap();
        assert!(operation.await.is_none());
        assert!(dropped.load(Ordering::SeqCst));
        assert!(
            !obsolete.is_current(),
            "enable cannot revive the old admission"
        );
        assert!(
            peer.is_current(),
            "an unrelated worker must keep its admission"
        );
        let mut enabled = store.automatic_network_permit("absent-worker").unwrap();
        assert_eq!(enabled.run(async { 42 }).await, Some(42));
    }

    #[test]
    fn admin_network_permits_honor_restart_and_failed_disable_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut store = AdminDisableStore::with_path(&path);
        store
            .upsert(AdminDisableRecord {
                worker_id: "disabled".into(),
                reason: Some("operator".into()),
                disabled_unix_ms: 123,
                expires_unix_ms: None,
            })
            .unwrap();
        let mut restarted = AdminDisableStore::try_load(&path).unwrap();
        assert!(restarted.automatic_network_permit("disabled").is_none());
        assert!(
            restarted
                .automatic_network_permit("absent-worker")
                .is_some()
        );

        // A failed save still stops live recovery. Block the parent with a
        // regular file so neither disable nor enable can claim persistence,
        // including when these tests run with root filesystem privileges.
        let blocked_parent = dir.path().join("blocked-parent");
        std::fs::write(&blocked_parent, "obstruction").unwrap();
        let volatile_path = blocked_parent.join("state.json");
        let mut unwritable = AdminDisableStore::with_path(&volatile_path);
        let permit = unwritable
            .automatic_network_permit("absent-worker")
            .unwrap();
        let volatile = AdminDisableRecord {
            worker_id: "absent-worker".into(),
            reason: Some("operator".into()),
            disabled_unix_ms: 456,
            expires_unix_ms: None,
        };
        assert!(unwritable.upsert(volatile.clone()).is_err());
        assert!(!permit.is_current());
        assert!(
            unwritable
                .automatic_network_permit("absent-worker")
                .is_none()
        );
        assert!(unwritable.get("absent-worker").is_none());
        assert_eq!(
            unwritable
                .effective_disable("absent-worker")
                .unwrap()
                .reason
                .as_deref(),
            Some("operator")
        );
        for _ in 0..3 {
            assert!(unwritable.remove("absent-worker").is_err());
            assert!(unwritable.get("absent-worker").is_none());
            assert_eq!(
                unwritable.effective_disable("absent-worker"),
                Some(volatile.clone())
            );
            assert!(
                unwritable
                    .automatic_network_permit("absent-worker")
                    .is_none()
            );
        }

        // Model the other possible failed-save outcome: rename succeeded but
        // directory sync did not. Restore the parent, then write that disabled
        // disk state without changing the original store's volatile-only view.
        std::fs::rename(&blocked_parent, dir.path().join("parent-obstruction")).unwrap();
        let mut disk = AdminDisableStore::with_path(&volatile_path);
        disk.upsert(volatile).unwrap();
        assert!(
            AdminDisableStore::try_load(&volatile_path)
                .unwrap()
                .get("absent-worker")
                .is_some()
        );
        assert!(unwritable.remove("absent-worker").unwrap().is_none());
        assert!(unwritable.effective_disable("absent-worker").is_none());
        assert!(
            AdminDisableStore::try_load(&volatile_path)
                .unwrap()
                .get("absent-worker")
                .is_none()
        );
        assert!(
            unwritable
                .automatic_network_permit("absent-worker")
                .is_some()
        );
        assert!(!permit.is_current());
    }

    #[test]
    fn admin_disable_age_and_review_survive_restart_without_granting_permission() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let mut store = AdminDisableStore::with_path(&path);
        let record = AdminDisableRecord {
            worker_id: "held".into(),
            reason: Some("CPU diagnosis\nneeds review\u{1b}[31m".into()),
            disabled_unix_ms: 1000,
            expires_unix_ms: None,
        };
        store.upsert(record.clone()).unwrap();
        let mut reloaded = AdminDisableStore::try_load(&path).unwrap();
        let held = reloaded.effective_disable("held").unwrap();
        assert_eq!(held, record);
        let stale_at = 1000 + ADMIN_DISABLE_STALE_AFTER_SECS * 1000;
        assert!(!held.is_stale(stale_at - 1));
        assert!(held.is_stale(stale_at));
        assert_eq!(held.age_secs(stale_at), Some(7 * 86_400));
        let description = held.describe(stale_at);
        assert!(description.contains("7d 0h 0m"));
        assert!(description.contains("stale hold"));
        assert!(description.contains("explicit enable required"));
        assert!(!description.contains('\n'));
        assert!(!description.contains('\u{1b}'));
        assert!(reloaded.automatic_network_permit("held").is_none());
        assert_eq!(reloaded.effective_disable("held"), Some(record));
    }

    #[test]
    fn admin_disable_unknown_age_and_due_expiry_never_claim_rejoin() {
        for disabled_unix_ms in [0, 2000] {
            let record = AdminDisableRecord {
                worker_id: "held".into(),
                reason: None,
                disabled_unix_ms,
                expires_unix_ms: None,
            };
            assert_eq!(record.age_secs(1000), None);
            assert!(!record.is_stale(1000));
            assert!(record.describe(1000).contains("age unknown"));
        }
        let timed = AdminDisableRecord {
            worker_id: "held".into(),
            reason: Some("maintenance".into()),
            disabled_unix_ms: 1000,
            expires_unix_ms: Some(2000),
        };
        assert!(timed.describe(1999).contains("recovery eligible in 1s"));
        assert!(
            timed
                .describe(2000)
                .contains("fresh recovery checks still required")
        );
    }

    #[test]
    fn admin_disable_default_path_is_beside_bypass_records() {
        let path = default_admin_disable_path();
        assert!(path.ends_with("admin_disables.json"));
        assert_eq!(path.parent(), default_bypass_record_path().parent());
    }
}
