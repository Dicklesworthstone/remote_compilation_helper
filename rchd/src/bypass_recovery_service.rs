//! Periodic recovery loop for temporarily-bypassed workers
//! (bd-session-history-remediation-ocv9i.1.3).
//!
//! When a worker hits a transient failure it is quarantined into
//! [`crate::workers::EligibilityState::TemporaryBypass`] and a durable
//! [`BypassRecord`] is written (see [`record_worker_bypass`], the producer). It
//! then drops out of scheduling (its `status()` reads `Unreachable`). This
//! service is the consumer side: a background task that, for each bypassed
//! worker whose backoff window has elapsed, runs a recovery probe across every
//! required dimension and feeds the result into the pure decision core
//! ([`decide_probe`] / [`decide_canary`]). A worker rejoins ONLY after the
//! required number of consecutive fully-healthy probes followed by a passing
//! canary build — never on one lucky SSH response, never while admin-disabled.
//!
//! ## Why a separate service
//!
//! The decision *policy* lives in `rch_common::bypass_recovery` (pure, fully
//! unit-tested). The *execution* — SSH/capability probes, disk/load/telemetry
//! assessment, the canary build, and keeping the in-memory worker lifecycle in
//! lockstep with the persisted record — is the daemon's job and lives here. The
//! [`RecoveryProber`] trait is the seam between them, so the orchestration is
//! exercised end-to-end against scripted probe outcomes in tests.
//!
//! ## Two representations, one orchestrator
//!
//! The durable [`BypassRecord`] (backoff, counters, next-probe time, survives
//! restart) and the in-memory [`crate::workers::WorkerLifecycle`] eligibility
//! (what selection reads) are two views of the same quarantine. This service is
//! the single place that advances them together — and [`Self::reconcile_on_start`]
//! re-derives the lifecycle from the persisted records on daemon startup so a
//! restart can never silently un-bypass a worker.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, interval};
use tracing::{debug, info, warn};

use rch_common::bypass_record::{
    BypassPolicy, BypassRecord, BypassRecordStore, BypassRetirementOutcome, BypassState,
    classify_disable_reason,
};
use rch_common::bypass_recovery::{
    CanaryDecision, CanaryOutcome, ProbeDecision, RecoveryProbe, decide_canary, decide_probe,
};
use rch_common::capability_probe::{
    FACT_PREFIX, NamedToolProbe, ProbeSpec, build_capability_probe_script, parse_capability_probe,
};
use rch_common::incident::{IncidentEventType, IncidentSource, SelectedMode};
use rch_common::ssh::{SshClient, SshOptions};
use rch_common::timing::{MAX_CONTROL_TIMEOUT, scale_duration, shell_prefix};
use rch_common::{BypassFailureClass, WorkerConfig, WorkerId};
use rch_telemetry::remediation::{
    self, BypassTransition, RemediationAttributes, SelfHealingAction, SelfHealingOutcome,
};

use crate::disk_pressure::TMP_CRITICAL_FREE_GB;
use crate::history::{BuildHistory, PendingDiskFault};
use crate::telemetry::TelemetryStore;
use crate::workers::{
    AdminIntent, BackgroundProbe, EligibilityState, WorkerEndpointIdentity, WorkerEndpointSnapshot,
    WorkerPool, WorkerState,
};

/// Current epoch milliseconds (the clock the decision core reasons in).
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

const RECOVERY_ENDPOINT: &str = "recovery_endpoint_v1";
const PROCESS_OBSERVATION_REQUIRED: &str = "process_observation_required";
const RUNTIME_EXECUTION_REQUIRED: &str = "runtime_execution_required";

// The scoped control path has bounded admission and process-census retries.
// A 10s capability/SSH probe cannot enclose that lifecycle on a loaded host.
// This separate allowance is used only for recovery of an observation failure;
// ordinary reachability checks keep their existing short budgets.
// 60s launcher admission + bounded cancellation/census + the 5s no-op payload
// cap, with room for SSH and control-output draining. No sub-budget restarts
// this total wall clock.
const PROCESS_OBSERVATION_PROBE_TIMEOUT: Duration = Duration::from_secs(120);
// Match ordinary background capability probes: rustc/rustup/df and SSH setup
// were measured at 6--16s on busy workers. The old recovery default of 10s is
// inappropriate when recovering precisely this host-pressure failure.
const BUSY_WORKER_CONTROL_TIMEOUT: Duration = Duration::from_secs(25);
// The native worker owns a 10s compile/run deadline. Enclose SSH setup and its
// bounded output drain without restarting the complete recovery trial clock.
const RUNTIME_EXECUTION_PROBE_TIMEOUT: Duration = Duration::from_secs(25);

fn process_observation_required(record: &BypassRecord) -> bool {
    record.failure_class == BypassFailureClass::ProcessObservation
        || record.details.contains_key(PROCESS_OBSERVATION_REQUIRED)
}

fn runtime_execution_required(record: &BypassRecord) -> bool {
    record.failure_class == BypassFailureClass::RuntimeExecution
        || record.details.contains_key(RUNTIME_EXECUTION_REQUIRED)
}

fn recovery_capability_timeout(config: &BypassRecoveryConfig, record: &BypassRecord) -> Duration {
    let budget = if process_observation_required(record) || runtime_execution_required(record) {
        config.probe_timeout.max(BUSY_WORKER_CONTROL_TIMEOUT)
    } else {
        config.probe_timeout
    };
    scale_duration(budget)
}

fn recovery_canary_timeout(config: &BypassRecoveryConfig) -> Duration {
    scale_duration(config.probe_timeout.max(BUSY_WORKER_CONTROL_TIMEOUT))
}

fn recovery_probe_budget(config: &BypassRecoveryConfig, record: &BypassRecord) -> Duration {
    let capability = recovery_capability_timeout(config, record).saturating_mul(2);
    let mut budget = if process_observation_required(record) {
        capability.saturating_add(scale_duration(PROCESS_OBSERVATION_PROBE_TIMEOUT))
    } else {
        capability
    };
    if runtime_execution_required(record) {
        budget = budget.saturating_add(scale_duration(RUNTIME_EXECUTION_PROBE_TIMEOUT));
    }
    budget.min(MAX_CONTROL_TIMEOUT)
}

fn recovery_canary_budget(config: &BypassRecoveryConfig) -> Duration {
    recovery_canary_timeout(config)
        .saturating_mul(2)
        .min(MAX_CONTROL_TIMEOUT)
}

/// Failure bookkeeping may follow an exhausted remote phase. This fixed local
/// allowance never starts SSH or extends the lifetime of successful evidence.
const RECOVERY_FAILURE_PUBLICATION_ALLOWANCE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct RecoveryDeadlines {
    probe: Instant,
    trial: Instant,
    finish: Instant,
}

impl RecoveryDeadlines {
    fn new(config: &BypassRecoveryConfig, record: &BypassRecord) -> Option<Self> {
        let started = Instant::now();
        let probe_budget = recovery_probe_budget(config, record);
        let trial_budget = if record.auto_rejoin.canary_required {
            probe_budget.saturating_add(recovery_canary_budget(config))
        } else {
            probe_budget
        }
        .min(MAX_CONTROL_TIMEOUT);
        let probe = started.checked_add(probe_budget)?;
        let trial = started.checked_add(trial_budget)?;
        let finish = trial.checked_add(RECOVERY_FAILURE_PUBLICATION_ALLOWANCE)?;
        Some(Self {
            probe,
            trial,
            finish,
        })
    }

    fn failure_publication(self, phase: Instant) -> Instant {
        phase
            .checked_add(RECOVERY_FAILURE_PUBLICATION_ALLOWANCE)
            .unwrap_or(self.finish)
            .min(self.finish)
    }
}

/// Expiry wins over a ready continuation; postchecks also reject synchronous
/// work that crosses the deadline before an observation can be accepted.
async fn before_recovery_deadline<F: std::future::Future>(
    deadline: Instant,
    operation: F,
) -> Option<F::Output> {
    if Instant::now() >= deadline {
        return None;
    }
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => None,
        result = operation => (Instant::now() < deadline).then_some(result),
    }
}

/// Publication owns its commit point. A synchronous durable transaction that
/// already renamed its staged record cannot be reclassified as unchanged by a
/// post-result timeout. All callbacks check time/authority immediately before
/// mutation; a queued continuation is still refused at exact expiry.
async fn before_recovery_commit<F: std::future::Future>(
    deadline: Instant,
    operation: F,
) -> Option<F::Output> {
    if Instant::now() >= deadline {
        return None;
    }
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => None,
        result = operation => Some(result),
    }
}

fn unreachable_recovery_probe() -> RecoveryProbe {
    RecoveryProbe {
        ssh_ok: false,
        worker_binary_ok: false,
        protocol_ok: false,
        toolchain_ok: false,
        disk_ok: false,
        load_ok: false,
        telemetry_ok: false,
        process_observation_ok: false,
        runtime_execution_ok: false,
    }
}

/// Recovery facts carry the original telemetry lifetime across publication and
/// canary waits. An operation timeout never renews that freshness allowance.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryObservation {
    /// Affirmative dimensions observed by this probe.
    pub probe: RecoveryProbe,
    /// Original telemetry expiry; absent only when that evidence is not used.
    pub telemetry_valid_until: Option<Instant>,
}

impl RecoveryObservation {
    fn current(&self) -> bool {
        self.telemetry_valid_until
            .is_none_or(|deadline| Instant::now() < deadline)
    }

    fn unreachable() -> Self {
        Self {
            probe: unreachable_recovery_probe(),
            telemetry_valid_until: None,
        }
    }

    #[cfg(test)]
    fn fixture(probe: RecoveryProbe) -> Self {
        Self {
            probe,
            telemetry_valid_until: None,
        }
    }
}

struct RecoveryPublication<'a> {
    worker: &'a WorkerState,
    record: &'a BypassRecord,
    endpoint: &'a WorkerEndpointSnapshot,
    admission: &'a BackgroundProbe,
    deadline: Instant,
    telemetry_valid_until: Option<Instant>,
}

impl RecoveryPublication<'_> {
    fn current(&self) -> bool {
        Instant::now() < self.deadline
            && self
                .telemetry_valid_until
                .is_none_or(|expiry| Instant::now() < expiry)
    }
}

fn process_observation_probe_command() -> String {
    format!(
        "{}{}\nrch_process_health_probe",
        shell_prefix(),
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
    )
}

fn process_observation_probe_passed(result: &rch_common::CommandResult) -> bool {
    result.success() && result.stdout.trim() == "RCH_PROCESS_HEALTH_V1"
}

fn runtime_execution_probe_command() -> String {
    format!(
        "{}{}\nrch_wkr_locate || exit 127\nexec \"$RCH_WKR\" runtime-probe --json",
        shell_prefix(),
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
    )
}

/// This attests only a fresh baseline compile/run, not the failed workload's
/// instruction requirements or a diagnosis of the SIGILL's cause.
fn runtime_execution_probe_passed(result: &rch_common::CommandResult) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        schema_version: u32,
        probe: String,
        compiled: bool,
        executed: bool,
        output_verified: bool,
    }

    if !result.success() || result.stdout.len() > 4096 {
        return false;
    }
    serde_json::from_str::<Receipt>(&result.stdout).is_ok_and(|receipt| {
        receipt.schema_version == 1
            && receipt.probe == "rust_compile_run"
            && receipt.compiled
            && receipt.executed
            && receipt.output_verified
    })
}

fn recovery_endpoint(config: &WorkerConfig) -> String {
    serde_json::json!([
        config.host,
        config.user,
        config.identity_file,
        rch_common::declared_os(&config.tags),
    ])
    .to_string()
}

/// Recovery evidence belongs to an endpoint, not just a reusable worker id.
/// Legacy records cannot attest their former key/OS and need one fresh start.
/// Incident history and disk roots remain obligations of the worker record.
fn rebind_recovery(
    record: &mut BypassRecord,
    config: &WorkerConfig,
    now_ms: u64,
    policy: BypassPolicy,
) -> bool {
    let endpoint = recovery_endpoint(config);
    if record.host == config.host
        && record.user == config.user
        && record.details.get(RECOVERY_ENDPOINT) == Some(&endpoint)
    {
        return false;
    }
    reset_recovery(record, config, now_ms, policy);
    true
}

pub(crate) fn reset_recovery(
    record: &mut BypassRecord,
    config: &WorkerConfig,
    now_ms: u64,
    policy: BypassPolicy,
) {
    record.host.clone_from(&config.host);
    record.user.clone_from(&config.user);
    record
        .details
        .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(config));
    record.state = BypassState::TemporaryBypass;
    record.consecutive_failures = 0;
    record.consecutive_passes = 0;
    record.backoff = policy.initial_backoff;
    record.next_probe_unix_ms = now_ms;
}

/// Expiry authorizes fresh recovery, not the retirement of existing faults.
/// Retain incident/disk obligations and require a new full probe streak and
/// canary even if a pre-maintenance record had already reached its trial.
pub(crate) fn recovery_after_timed_disable(
    existing: Option<&BypassRecord>,
    config: &WorkerConfig,
    now_ms: u64,
    policy: BypassPolicy,
) -> BypassRecord {
    let mut record = existing.cloned().unwrap_or_else(|| {
        BypassRecord::new(
            config.id.to_string(),
            config.host.clone(),
            config.user.clone(),
            BypassFailureClass::StaleTelemetry,
            now_ms,
        )
        .with_policy(policy)
        .with_diagnostic("timed administrative disable requires fresh recovery before rejoin")
    });
    record.host.clone_from(&config.host);
    record.user.clone_from(&config.user);
    record
        .details
        .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(config));
    record.state = BypassState::TemporaryBypass;
    record.consecutive_passes = 0;
    record.next_probe_unix_ms =
        existing.map_or(now_ms, |prior| prior.next_probe_unix_ms.max(now_ms));
    record.auto_rejoin.required_consecutive_passes = record
        .auto_rejoin
        .required_consecutive_passes
        .max(policy.auto_rejoin.required_consecutive_passes)
        .max(rch_common::bypass_record::AutoRejoinCriteria::default().required_consecutive_passes);
    record.auto_rejoin.canary_required = true;
    record
}

/// Bytes per gigabyte, for the disk-free-GB → bytes threshold.
const BYTES_PER_GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Bound recovery work independently of the number of durable records. Health
/// probes use their own budget, so a stalled recovery cannot starve liveness.
const MAX_CONCURRENT_RECOVERY_PROBES: usize = 16;

/// Bound queued local waits for an advisory hint after job completion. Native
/// durable publication finishes synchronously once started. This allowance
/// authorizes no remote work; probes retain their existing bounded trials.
const SETTLEMENT_REPROBE_BUDGET: Duration = Duration::from_secs(1);

/// Request fresh evidence after a newly durable, owner-validated completion.
/// Duplicate terminal receipts must return before calling this function, so
/// retrying an acknowledgment cannot defeat failed-probe backoff.
pub(crate) async fn request_recovery_after_settlement(
    pool: &WorkerPool,
    store: Option<&Mutex<BypassRecordStore>>,
    endpoint: &WorkerEndpointSnapshot,
) {
    let deadline = Instant::now() + SETTLEMENT_REPROBE_BUDGET;
    let _ = before_recovery_commit(deadline, async {
        let Some(worker) = pool.get(&endpoint.config.id).await else {
            return;
        };
        let mut store = match store {
            Some(store) => Some(store.lock().await),
            None => None,
        };
        let requested = worker
            .request_probe_after_settlement(endpoint, deadline, || {
                let Some(store) = store.as_mut() else {
                    return false;
                };
                let Some(mut record) = store.get(endpoint.config.id.as_str()).cloned() else {
                    return false;
                };
                // A scheduled probe may have become due while this hint
                // queued. Sample only here so that active trial's unchanged
                // record is not mistaken for a future retry and replaced.
                let now_ms = now_unix_ms();
                if record.host != endpoint.config.host
                    || record.user != endpoint.config.user
                    || record.details.get(RECOVERY_ENDPOINT)
                        != Some(&recovery_endpoint(&endpoint.config))
                    || record.state != BypassState::TemporaryBypass
                    || record.consecutive_passes != 0
                    || record.probe_due(now_ms)
                {
                    // Do not disturb an in-progress trial/canary or shorten
                    // the normal interval between successful recovery probes.
                    return false;
                }
                record.next_probe_unix_ms = now_ms;
                if let Err(error) = store.upsert(record) {
                    // Upsert retains the changed live record on error. The
                    // hint may be lost on restart, but no quarantine or
                    // ownership evidence is removed from either document.
                    warn!(worker = %endpoint.config.id, %error, "recovery probe schedule after settlement is not durable; retaining live quarantine");
                }
                true
            })
            .await;
        if requested {
            // Both health and bypass recovery listen to this scheduler watch.
            // A wake changes no endpoint/network epoch and cancels no trial.
            pool.notify_endpoint_change();
        }
    })
    .await;
}

/// Tunable knobs for the recovery loop and the real SSH prober.
#[derive(Debug, Clone, PartialEq)]
pub struct BypassRecoveryConfig {
    /// Recovery scan interval and gap between successful confirmation probes.
    /// Failed probes use the record's exponential backoff instead.
    pub check_interval: Duration,
    /// SSH/probe timeout for a single capability probe or canary command.
    pub probe_timeout: Duration,
    /// Minimum free disk (GB) a worker must report on every probed root to pass
    /// the disk dimension. See `assess_probe_facts` for `/tmp`.
    pub min_disk_free_gb: f64,
    /// Minimum free inodes a worker must report on every probed root that has
    /// a fixed inode pool. Filesystems without one (btrfs) are not checked.
    pub min_disk_inodes: u64,
    /// Disk roots whose capacity/inodes the probe reports (the roots real builds
    /// use). 11.1's mount-aware policy can supply precise roots; the default
    /// covers the standard transfer base.
    pub disk_roots: Vec<String>,
    /// Maximum load-per-core a worker may report to pass the load dimension.
    pub max_load_per_core: f64,
    /// Minimum worker wire protocol required. Held at 0 because the current
    /// `rch-wkr` exposes no `--protocol-version`; raise once it does so a stale
    /// binary's missing handshake fails the protocol dimension distinctly.
    pub min_protocol: u32,
    /// rustup targets a recovered worker must have installed (e.g.
    /// `wasm32-unknown-unknown`). Empty = only a working cargo/rustc is required.
    pub required_targets: Vec<String>,
    /// rustup toolchains a recovered worker must have (prefix-matched).
    pub required_toolchains: Vec<String>,
    /// Maximum telemetry age that still counts as "fresh".
    pub telemetry_max_age: Duration,
    /// The canary command run over the SSH path before full rejoin.
    pub canary_command: String,
}

impl Default for BypassRecoveryConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_secs(30),
            probe_timeout: Duration::from_secs(10),
            min_disk_free_gb: 5.0,
            min_disk_inodes: 10_000,
            disk_roots: vec![
                "/tmp".to_string(),
                "/tmp/rch".to_string(),
                rch_common::types::default_remote_base(),
            ],
            max_load_per_core: 4.0,
            min_protocol: 0,
            required_targets: Vec::new(),
            required_toolchains: Vec::new(),
            telemetry_max_age: Duration::from_secs(120),
            // A lightweight toolchain exercise through the same SSH transport
            // real builds use. Configurable for heavier canaries.
            canary_command: "rustc --version".to_string(),
        }
    }
}

impl BypassRecoveryConfig {
    /// Build the recovery config from the central remediation config (bd-28xs5).
    ///
    /// The probe-dimension knobs come from `remediation.auto_rejoin` and the
    /// freshness tolerance from `remediation.telemetry_freshness`. The backoff
    /// and the consecutive-pass / canary-required thresholds are stamped on each
    /// record from the store's [`BypassPolicy`] (set from the same config at
    /// startup), so they are absent here. The [`Default`] impl mirrors the
    /// central defaults; the `drift_guard_bypass_recovery_config` test fails on
    /// divergence.
    #[must_use]
    pub fn from_remediation(rem: &rch_common::remediation_config::RemediationConfig) -> Self {
        let ar = &rem.auto_rejoin;
        Self {
            check_interval: Duration::from_secs(ar.check_interval_secs),
            probe_timeout: Duration::from_secs(ar.probe_timeout_secs),
            min_disk_free_gb: ar.min_disk_free_gb,
            min_disk_inodes: ar.min_disk_inodes,
            disk_roots: ar.disk_roots.clone(),
            max_load_per_core: ar.max_load_per_core,
            min_protocol: ar.min_protocol,
            required_targets: ar.required_targets.clone(),
            required_toolchains: ar.required_toolchains.clone(),
            telemetry_max_age: Duration::from_secs(rem.telemetry_freshness.max_age_secs),
            canary_command: ar.canary_command.clone(),
        }
    }
}

/// Runs a recovery probe and a canary build for a worker. The seam between the
/// pure decision policy and real SSH execution; faked in tests.
///
/// Both methods take an owned `Arc<WorkerState>` (cheap clone) so the returned
/// future is `'static` and `Send`, and can be awaited inside the background task.
pub trait RecoveryProber: Send + Sync {
    /// Probe every required recovery dimension for `worker`.
    fn probe(
        &self,
        worker: Arc<WorkerState>,
        record: BypassRecord,
        deadline: Instant,
    ) -> impl std::future::Future<Output = RecoveryObservation> + Send;

    /// Run the canary build within the trial's remaining bounded allowance.
    fn canary(
        &self,
        worker: Arc<WorkerState>,
        deadline: Instant,
    ) -> impl std::future::Future<Output = CanaryOutcome> + Send;
}

/// Fresh load facts appended to the capability probe script (`loadavg1`,
/// `nproc`), read by [`SshRecoveryProber::parse_load_per_core`].
///
/// Fail-soft like the rest of the probe: each fact is omitted when it cannot be
/// measured. Linux `/proc/loadavg` and `nproc` come first, then the BSD/macOS
/// `sysctl` equivalents (`vm.loadavg` prints `{ 1.20 1.10 1.00 }`, so the
/// 1-minute figure is the field after the brace). The trailing `:` makes the
/// script exit 0 whatever was missing. That is load-bearing: the script's exit
/// status is its last command's, and openssh reports a remote exit status of
/// 127 as a "remote command not found" error and drops the stdout. macOS has no
/// `nproc`, so every recovery probe of a macOS worker read as an SSH failure and
/// the worker was never readmitted (#116).
const LOAD_PROBE_SCRIPT: &str = " la=$(awk 'NR==1{print $1}' /proc/loadavg 2>/dev/null); \
     [ -n \"$la\" ] || la=$(sysctl -n vm.loadavg 2>/dev/null | awk '{ if ($1 == \"{\") print $2; else print $1 }'); \
     [ -n \"$la\" ] && printf '%sloadavg1=%s\\n' \"$P\" \"$la\"; \
     nc=$(nproc 2>/dev/null); \
     [ -n \"$nc\" ] || nc=$(sysctl -n hw.ncpu 2>/dev/null); \
     [ -n \"$nc\" ] && printf '%snproc=%s\\n' \"$P\" \"$nc\"; :";

/// The real prober: a capability probe over SSH plus disk/load/telemetry checks
/// and an SSH canary command.
pub struct SshRecoveryProber {
    telemetry: Arc<TelemetryStore>,
    config: BypassRecoveryConfig,
}

impl SshRecoveryProber {
    /// Build a prober from the shared telemetry store and recovery config.
    #[must_use]
    pub fn new(telemetry: Arc<TelemetryStore>, config: BypassRecoveryConfig) -> Self {
        Self { telemetry, config }
    }

    /// Build the exact-path capability [`ProbeSpec`] for a worker. The `rch-wkr`
    /// locations come from [`ProbeSpec::for_worker`], the single source of truth
    /// shared with `rch self-test --smoke`; the home-relative one expands on the
    /// worker. A binary at none of them simply omits the worker-binary fact,
    /// keeping the worker bypassed (the safe failure mode — never a false rejoin).
    fn probe_spec(&self, config: &WorkerConfig) -> ProbeSpec {
        let declared_os = rch_common::declared_os(&config.tags);
        let mut spec = ProbeSpec::for_worker(&config.user, declared_os.as_deref());
        spec.disk_roots.clone_from(&self.config.disk_roots);
        // Recovery assesses toolchains and targets, not installed components.
        // Enumerating every toolchain's components can exhaust its capability
        // budget before the required disk/load facts or lifecycle probe run.
        // Ordinary component-aware admission keeps the full default inventory.
        spec.rust_components = false;
        // Operator-declared tool probes are part of the worker's capability
        // facts, so a rejoining worker is measured on the same evidence
        // selection uses. Invalid entries were refused at config load.
        spec.tools = config
            .tools
            .iter()
            .filter_map(|tool| NamedToolProbe::try_from(tool).ok())
            .collect();
        spec
    }

    fn ssh_options(&self) -> SshOptions {
        let budget = recovery_canary_timeout(&self.config);
        SshOptions {
            command_timeout: budget,
            connect_timeout: budget,
            ..Default::default()
        }
    }

    /// Connection inspection, execution and result acceptance share the
    /// inherited deadline. A dropped client retains SSH process ownership.
    async fn ssh_run(
        config: &WorkerConfig,
        command: &str,
        options: SshOptions,
        deadline: Instant,
    ) -> Option<rch_common::CommandResult> {
        before_recovery_deadline(deadline, async {
            let command_timeout = options.command_timeout;
            let mut client = SshClient::new(config.clone(), options);
            client.connect_until(deadline).await.ok()?;
            if Instant::now() >= deadline {
                return None;
            }
            let result = client
                .execute_with_timeout_until(command, command_timeout, deadline)
                .await
                .ok()?;
            // The owned SSH supervisor requests termination and retains reap
            // responsibility when the client drops, including on timeout.
            // No second cleanup wait can extend this observation deadline.
            (Instant::now() < deadline).then_some(result)
        })
        .await
        .flatten()
    }

    async fn process_observation_probe(
        &self,
        config: &WorkerConfig,
        caller_deadline: Instant,
    ) -> bool {
        let budget = scale_duration(PROCESS_OBSERVATION_PROBE_TIMEOUT);
        let Some(deadline) = Instant::now().checked_add(budget) else {
            return false;
        };
        let deadline = deadline.min(caller_deadline);
        let options = SshOptions {
            connect_timeout: recovery_canary_timeout(&self.config),
            command_timeout: budget,
            ..Default::default()
        };
        Self::ssh_run(
            config,
            &process_observation_probe_command(),
            options,
            deadline,
        )
        .await
        .is_some_and(|result| {
            Instant::now() < deadline && process_observation_probe_passed(&result)
        })
    }

    async fn runtime_execution_probe(
        &self,
        config: &WorkerConfig,
        caller_deadline: Instant,
    ) -> bool {
        // Git Bash is not native descendant ownership. Retain the obligation
        // until the worker probe supports a Windows Job Object; do not spawn
        // a compiler through a POSIX wrapper and treat direct-child exit as
        // proof that the trial settled. The worker also refuses non-Unix hosts.
        if rch_common::declared_os(&config.tags)
            .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
        {
            return false;
        }
        let budget = scale_duration(RUNTIME_EXECUTION_PROBE_TIMEOUT);
        let Some(deadline) = Instant::now().checked_add(budget) else {
            return false;
        };
        let deadline = deadline.min(caller_deadline);
        let options = SshOptions {
            connect_timeout: recovery_canary_timeout(&self.config),
            command_timeout: budget,
            ..Default::default()
        };
        Self::ssh_run(
            config,
            &runtime_execution_probe_command(),
            options,
            deadline,
        )
        .await
        .is_some_and(|result| Instant::now() < deadline && runtime_execution_probe_passed(&result))
    }

    /// Preserve both UTC validation and the stored monotonic observation age.
    /// Queued readers cannot stamp old telemetry fresh at publication.
    fn telemetry_valid_until(
        &self,
        sample: &rch_telemetry::protocol::ReceivedTelemetry,
        observed_at: Instant,
    ) -> Option<Instant> {
        let now = Instant::now();
        let wall_age = Utc::now()
            .signed_duration_since(sample.received_at)
            .to_std()
            .ok()?;
        let monotonic_age = now.checked_duration_since(observed_at)?;
        let remaining = self
            .config
            .telemetry_max_age
            .checked_sub(wall_age.max(monotonic_age))?;
        now.checked_add(remaining)
    }

    async fn telemetry_evidence_until(
        &self,
        endpoint: &WorkerEndpointSnapshot,
        deadline: Instant,
    ) -> Option<Instant> {
        before_recovery_deadline(deadline, async {
            loop {
                match self.telemetry.try_latest_for_endpoint(endpoint) {
                    Ok(Some((sample, observed_at))) => {
                        return self.telemetry_valid_until(&sample, observed_at);
                    }
                    Ok(None) => return None,
                    Err(_) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        tokio::time::sleep(Duration::from_millis(5).min(remaining)).await;
                        if Instant::now() >= deadline {
                            return None;
                        }
                    }
                }
            }
        })
        .await
        .flatten()
    }

    #[cfg(test)]
    fn telemetry_fresh(&self, endpoint: &WorkerEndpointSnapshot) -> bool {
        self.telemetry
            .try_latest_for_endpoint(endpoint)
            .ok()
            .flatten()
            .and_then(|(sample, observed_at)| self.telemetry_valid_until(&sample, observed_at))
            .is_some_and(|deadline| Instant::now() < deadline)
    }

    /// Derive load-per-core from the appended `loadavg1`/`nproc` probe facts.
    fn parse_load_per_core(stdout: &str) -> Option<f64> {
        let (mut load1, mut nproc): (Option<f64>, Option<f64>) = (None, None);
        for line in stdout.lines() {
            let Some(kv) = line.trim().strip_prefix(FACT_PREFIX) else {
                continue;
            };
            if let Some(v) = kv.strip_prefix("loadavg1=") {
                load1 = v.trim().parse().ok();
            } else if let Some(v) = kv.strip_prefix("nproc=") {
                nproc = v.trim().parse().ok();
            }
        }
        match (load1, nproc) {
            (Some(l), Some(n)) if n > 0.0 => Some(l / n),
            _ => None,
        }
    }
}

/// Map exact-path capability [`ProbedFacts`] (+ fresh load + telemetry verdict)
/// onto the capability dimensions of [`RecoveryProbe`]. Pure, so the fidelity is
/// unit-tested without real SSH.
///
/// `worker_binary_ok` requires the exact-path `rch-wkr` to have reported a
/// version; `toolchain_ok` requires cargo plus every configured target/toolchain;
/// `disk_ok` requires every probed root to clear the byte floor (a `/tmp` beside
/// the build disk has admission's lower one), and the inode floor when the root
/// has a fixed inode pool.
/// A reachable worker with a dimension we could not measure (no probed disk
/// roots, no load fact) is not trapped on that dimension. A fully empty parse is
/// unreachable — every dimension fails.
fn assess_probe_facts(
    facts: &rch_common::capability_probe::ProbedFacts,
    load_per_core: Option<f64>,
    telemetry_ok: bool,
    config: &BypassRecoveryConfig,
) -> RecoveryProbe {
    // The script always emits os/arch/user (uname/id); their total absence means
    // the shell never ran -> unreachable.
    let reachable = facts.os.is_some() || facts.arch.is_some() || facts.probed_user.is_some();
    if !reachable {
        return RecoveryProbe {
            ssh_ok: false,
            worker_binary_ok: false,
            protocol_ok: false,
            toolchain_ok: false,
            disk_ok: false,
            load_ok: false,
            telemetry_ok: false,
            process_observation_ok: false,
            runtime_execution_ok: false,
        };
    }

    let worker_binary_ok = facts.worker.is_some();
    let protocol_ok = facts
        .worker
        .as_ref()
        .is_some_and(|w| w.protocol_version >= config.min_protocol);
    let toolchain_ok = facts.rust.rustc_version.is_some()
        && config
            .required_targets
            .iter()
            .all(|t| facts.rust.targets.iter().any(|have| have == t))
        && config.required_toolchains.iter().all(|t| {
            facts
                .rust
                .toolchains
                .iter()
                .any(|have| have.starts_with(t.as_str()))
        });
    // A filesystem without a fixed inode pool reports zero free inodes without
    // being exhausted: btrfs reports 0 for every inode count, and Git Bash
    // reports `-` on NTFS. Such a root only needs free bytes
    // (`meets_inode_floor`); a fixed pool must also clear the inode floor.
    // Windows keeps its OS-level exemption from the Unix inode floor.
    let requires_inodes = facts.os.as_deref() != Some("windows");
    // `/tmp` is often a small tmpfs beside the build disk. Once a root outside
    // it was measured, `/tmp` needs only what admission asks for. A higher
    // floor would keep out a worker that admission accepts.
    let builds_outside_tmp = facts.disk_roots.iter().any(|r| !is_under_tmp(&r.path));
    let disk_ok = facts.disk_roots.iter().all(|r| {
        let floor_gb = if builds_outside_tmp && is_under_tmp(&r.path) {
            config.min_disk_free_gb.min(TMP_CRITICAL_FREE_GB)
        } else {
            config.min_disk_free_gb
        };
        has_free_gb(r, floor_gb)
            && (!requires_inodes || r.meets_inode_floor(config.min_disk_inodes))
    });
    let load_ok = load_per_core.is_none_or(|lpc| lpc <= config.max_load_per_core);

    RecoveryProbe {
        ssh_ok: true,
        worker_binary_ok,
        protocol_ok,
        toolchain_ok,
        disk_ok,
        load_ok,
        telemetry_ok,
        // Ordinary capability recovery has no process-failure obligation.
        // assess_recovery_probe_facts fails this dimension closed when it does.
        process_observation_ok: true,
        runtime_execution_ok: true,
    }
}

fn is_under_tmp(path: &str) -> bool {
    std::path::Path::new(path).starts_with("/tmp")
}

fn has_free_gb(root: &rch_common::DiskRootFacts, floor_gb: f64) -> bool {
    root.available_bytes >= (floor_gb * BYTES_PER_GB) as u64
}

/// A disk failure that named `/tmp`, or no root at all, may have filled `/tmp`.
/// Such a worker needs the full byte floor there too before it rejoins. The
/// named roots count even after a later incident changed the failure class.
fn tmp_may_have_been_full(record: &BypassRecord) -> bool {
    record.disk_roots.iter().any(|root| is_under_tmp(root))
        || (record.failure_class == BypassFailureClass::DiskInodePressure
            && record.disk_roots.is_empty())
}

/// A disk-failure quarantine needs affirmative measurements of every
/// configured root. Partial stdout, an empty probe or a failed `df` cannot
/// establish that the filesystem which stopped the build has recovered.
fn has_complete_disk_evidence(
    facts: &rch_common::capability_probe::ProbedFacts,
    config: &BypassRecoveryConfig,
) -> bool {
    !config.disk_roots.is_empty()
        && config.disk_roots.iter().all(|root| {
            if root.is_empty() {
                return false;
            }
            let mut matches = facts.disk_roots.iter().filter(|fact| &fact.path == root);
            matches.next().is_some_and(|fact| {
                fact.total_bytes > 0 && fact.available_bytes <= fact.total_bytes
            }) && matches.next().is_none()
        })
}

/// The durable record, including roots reported by the failed job, owns the
/// recovery requirements. Canary lifecycle transitions may clear their live
/// cause, and a daemon restart must not weaken this evidence.
fn recovery_disk_config(
    config: &BypassRecoveryConfig,
    record: &BypassRecord,
) -> BypassRecoveryConfig {
    let mut config = config.clone();
    config.disk_roots.extend(record.disk_roots.iter().cloned());
    config.disk_roots.sort();
    config.disk_roots.dedup();
    config
}

fn assess_recovery_probe_facts(
    facts: &rch_common::capability_probe::ProbedFacts,
    load_per_core: Option<f64>,
    telemetry_ok: bool,
    config: &BypassRecoveryConfig,
    record: &BypassRecord,
) -> RecoveryProbe {
    let config = recovery_disk_config(config, record);
    let mut probe = assess_probe_facts(facts, load_per_core, telemetry_ok, &config);
    if record.failure_class == BypassFailureClass::DiskInodePressure {
        probe.disk_ok &= has_complete_disk_evidence(facts, &config);
    }
    if tmp_may_have_been_full(record) {
        probe.disk_ok &= facts
            .disk_roots
            .iter()
            .all(|root| has_free_gb(root, config.min_disk_free_gb));
    }
    probe.process_observation_ok = !process_observation_required(record);
    probe.runtime_execution_ok = !runtime_execution_required(record);
    probe
}

/// Whether the telemetry dimension admits this worker during bypass recovery.
///
/// Windows workers run under Git Bash and cannot produce the Linux `/proc`-based
/// telemetry stream. Their declared OS is already a hard placement fence, while
/// the capability probe still checks SSH, the exact worker binary, protocol,
/// toolchain, disk, and load. Treating the expected Windows telemetry gap as a
/// hard recovery failure would make any temporary bypass permanent. Every other
/// host remains freshness-gated.
fn recovery_telemetry_ok(config: &WorkerConfig, observed_fresh: bool) -> bool {
    observed_fresh
        || rch_common::declared_os(&config.tags)
            .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
}

impl RecoveryProber for SshRecoveryProber {
    async fn probe(
        &self,
        worker: Arc<WorkerState>,
        record: BypassRecord,
        deadline: Instant,
    ) -> RecoveryObservation {
        before_recovery_deadline(deadline, async {
            let endpoint = worker.endpoint_snapshot().await;
            if Instant::now() >= deadline {
                return None;
            }
            let config = &endpoint.config;
            let mut spec = self.probe_spec(config);
            spec.disk_roots = recovery_disk_config(&self.config, &record).disk_roots;
            let mut script = build_capability_probe_script(&spec);
            script.push_str(LOAD_PROBE_SCRIPT);

            let capability_budget = recovery_capability_timeout(&self.config, &record);
            let options = SshOptions {
                connect_timeout: capability_budget,
                command_timeout: capability_budget,
                ..Default::default()
            };
            let result = Self::ssh_run(config, &script, options, deadline).await?;
            let facts = parse_capability_probe(&result.stdout);
            let load_per_core = Self::parse_load_per_core(&result.stdout);
            let mut probe =
                assess_recovery_probe_facts(&facts, load_per_core, false, &self.config, &record);
            if process_observation_required(&record) {
                // This scoped no-op proves only the new control lifecycle;
                // ownership of every old job remains retained.
                probe.process_observation_ok =
                    self.process_observation_probe(config, deadline).await;
            }
            if runtime_execution_required(&record) {
                // Capability/version facts alone never satisfy a SIGILL
                // quarantine. Every counted pass needs a new compile/run.
                probe.runtime_execution_ok = self.runtime_execution_probe(config, deadline).await;
            }
            if Instant::now() >= deadline {
                return None;
            }
            let telemetry_valid_until = if recovery_telemetry_ok(config, false) {
                // The declared Windows policy requires no Linux telemetry.
                probe.telemetry_ok = true;
                None
            } else {
                let expiry = self.telemetry_evidence_until(&endpoint, deadline).await;
                probe.telemetry_ok = expiry.is_some_and(|expiry| Instant::now() < expiry);
                expiry
            };
            Some(RecoveryObservation {
                probe,
                telemetry_valid_until,
            })
        })
        .await
        .flatten()
        .unwrap_or_else(RecoveryObservation::unreachable)
    }

    async fn canary(&self, worker: Arc<WorkerState>, deadline: Instant) -> CanaryOutcome {
        before_recovery_deadline(deadline, async {
            let config = worker.config.read().await.clone();
            if Instant::now() >= deadline {
                return CanaryOutcome::Failed;
            }
            match Self::ssh_run(
                &config,
                &self.config.canary_command,
                self.ssh_options(),
                deadline,
            )
            .await
            {
                Some(result) if result.exit_code == 0 && Instant::now() < deadline => {
                    CanaryOutcome::Passed
                }
                _ => CanaryOutcome::Failed,
            }
        })
        .await
        .unwrap_or(CanaryOutcome::Failed)
    }
}

/// Exercise the real producer with an explicit failure in recovery tests.
/// Live detection already holds the store and endpoint guards while reading
/// the failure evidence and calls `record_worker_bypass_locked` directly.
#[cfg(test)]
async fn record_worker_bypass(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: &Arc<WorkerState>,
    class: BypassFailureClass,
    diagnostic: impl Into<String>,
    now_ms: u64,
) {
    // Store -> endpoint -> lifecycle is also the recovery publication order.
    let mut store = store.lock().await;
    let config = worker.config.read().await;
    let provenance = worker.network_revision_guard();
    let _publication = worker.lock_network_publication(&provenance).await.unwrap();
    worker
        .with_recovery_state_before(
            Instant::now() + Duration::from_secs(30),
            &provenance,
            |lifecycle, _, _| {
                record_worker_bypass_locked(
                    &mut store,
                    lifecycle,
                    &config,
                    class,
                    diagnostic.into(),
                    now_ms,
                );
            },
        )
        .await
        .expect("test bypass publication must acquire its live destinations");
}

fn record_worker_bypass_incident(worker_id: &str, class: BypassFailureClass, fingerprint: &str) {
    let attrs = RemediationAttributes::new(
        IncidentEventType::WorkerLifecycle,
        class.incident_reason_code(),
        IncidentSource::Daemon,
        SelectedMode::Remote,
        fingerprint,
        "fleet",
    )
    .with_worker(worker_id);
    remediation::record_incident(&attrs);
}

/// Caller retains the bypass store and current endpoint guards throughout the
/// eligibility transition and its durable publication, with the lifecycle
/// destination already locked so the commit cannot suspend partway through.
fn record_worker_bypass_locked(
    store: &mut BypassRecordStore,
    lifecycle: &mut crate::workers::WorkerLifecycle,
    config: &WorkerConfig,
    class: BypassFailureClass,
    diagnostic: String,
    now_ms: u64,
) {
    let (id, host, user) = (
        config.id.to_string(),
        config.host.clone(),
        config.user.clone(),
    );
    // Serialize the live transition and its record with recovery's final
    // comparison. A failure arriving while an SSH probe/canary is in flight
    // must invalidate that old recovery result before it can reopen admission.
    if lifecycle.admin == AdminIntent::Disabled {
        return;
    }
    let class = if store
        .get(&id)
        .is_some_and(|record| record.failure_class == BypassFailureClass::DiskInodePressure)
    {
        BypassFailureClass::DiskInodePressure
    } else {
        class
    };
    lifecycle.enter_bypass(class);
    // Remediation observability (bead 14.5): a worker just entered temporary
    // bypass — record the lifecycle transition, ineligibility reason, and incident.
    remediation::record_bypass_transition(BypassTransition::Bypassed);
    remediation::record_worker_ineligible(class);
    record_worker_bypass_incident(&id, class, &format!("worker_bypass:{}", class.as_str()));

    let policy = store.policy();
    let mut record = if let Some(existing) = store.get(&id) {
        let mut rec = existing.clone();
        rec.failure_class = class;
        rec.reason_code = class.incident_reason_code();
        if rebind_recovery(&mut rec, config, now_ms, policy) {
            rec.last_failure_unix_ms = now_ms;
            rec.consecutive_failures = 1;
            rec = rec.with_diagnostic(diagnostic);
        } else {
            rec.record_failure(now_ms, diagnostic);
        }
        rec
    } else {
        BypassRecord::new(id, host, user, class, now_ms)
            .with_policy(policy)
            .with_diagnostic(diagnostic)
    };
    record
        .details
        .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(config));
    if let Err(e) = store.upsert(record) {
        warn!(error = %e, "failed to persist bypass record");
    }
}

/// Quarantine an observation failure independently of build completion. The
/// caller has checked the exact active owner and holds history's release lock;
/// this endpoint fence also rejects a late report after retargeting (even ABA).
/// No slots, ownership, command exit status or administrator intent are changed.
pub(crate) async fn record_process_observation_failure(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: &Arc<WorkerState>,
    endpoint: &WorkerEndpointSnapshot,
    incident: &str,
    now_ms: u64,
) -> anyhow::Result<()> {
    record_owned_execution_failure(
        &mut *store.lock().await,
        worker,
        endpoint,
        incident,
        now_ms,
        OwnedExecutionFailure::ProcessObservation,
    )
    .await
}

/// Record an owner-authenticated SIGILL without asserting a CPU diagnosis or
/// changing deliberate administrative intent. The baseline runtime obligation
/// survives later failures and must be freshly measured before a guarded retry.
pub(crate) async fn record_runtime_execution_failure(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: &Arc<WorkerState>,
    endpoint: &WorkerEndpointSnapshot,
    incident: &str,
    now_ms: u64,
) -> anyhow::Result<()> {
    record_owned_execution_failure(
        &mut *store.lock().await,
        worker,
        endpoint,
        incident,
        now_ms,
        OwnedExecutionFailure::RuntimeExecution,
    )
    .await
}

#[derive(Clone, Copy)]
enum OwnedExecutionFailure {
    ProcessObservation,
    RuntimeExecution,
}

async fn record_owned_execution_failure(
    store: &mut BypassRecordStore,
    worker: &Arc<WorkerState>,
    endpoint: &WorkerEndpointSnapshot,
    incident: &str,
    now_ms: u64,
    failure: OwnedExecutionFailure,
) -> anyhow::Result<()> {
    let (requested_class, required_key, required_probe, incident_key, diagnostic) = match failure {
        OwnedExecutionFailure::ProcessObservation => (
            BypassFailureClass::ProcessObservation,
            PROCESS_OBSERVATION_REQUIRED,
            "scoped_lifecycle_v1",
            "process_observation_incidents",
            "remote process completion unconfirmed",
        ),
        OwnedExecutionFailure::RuntimeExecution => (
            BypassFailureClass::RuntimeExecution,
            RUNTIME_EXECUTION_REQUIRED,
            "rust_compile_run_v1",
            "runtime_execution_incidents",
            "SIGILL observed; runtime cause unverified",
        ),
    };
    let Some(config) = worker.lock_current_endpoint(endpoint).await else {
        anyhow::bail!("execution failure belongs to a replaced worker endpoint");
    };
    let id = config.id.as_str();
    let previous = store.get(id);
    let mut incidents: Vec<String> = previous
        .and_then(|record| record.details.get(incident_key))
        .map(|json| serde_json::from_str(json))
        .transpose()?
        .unwrap_or_default();
    let already_recorded = incidents.iter().any(|existing| existing == incident);
    if already_recorded {
        // Retry a failed persistence operation without changing a canary's
        // evidence, even if a later SSH/disk incident changed its headline.
        let existing = previous.expect("record owns incident history").clone();
        store.upsert(existing)?;
        return Ok(());
    }
    let class = if previous
        .is_some_and(|record| record.failure_class == BypassFailureClass::DiskInodePressure)
    {
        BypassFailureClass::DiskInodePressure
    } else {
        requested_class
    };
    let policy = store.policy();
    let mut record = if let Some(previous) = previous {
        let mut record = previous.clone();
        let retargeted = rebind_recovery(&mut record, &config, now_ms, policy);
        if retargeted {
            record.last_failure_unix_ms = now_ms;
            record.consecutive_failures = 1;
            record = record.with_diagnostic(diagnostic);
        } else {
            record.record_failure(now_ms, diagnostic);
        }
        record.failure_class = class;
        record.reason_code = class.incident_reason_code();
        record
    } else {
        BypassRecord::new(id, &config.host, &config.user, class, now_ms)
            .with_policy(policy)
            .with_diagnostic(diagnostic)
    };
    record.local_fallback_allowed = false;
    record
        .details
        .insert(required_key.into(), required_probe.into());
    record
        .details
        .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(&config));
    // Keep bounded retry deduplication without refusing fresh failures.
    // Each retained build contributes one incident of each type, regardless
    // of how often reporting retries. An ancient duplicate may conservatively
    // count again once evicted; a new failure must always interrupt a canary.
    if incidents.len() >= 4096 {
        drop(incidents.drain(..incidents.len() - 4095));
    }
    incidents.push(incident.into());
    record
        .details
        .insert(incident_key.into(), serde_json::to_string(&incidents)?);
    // Even persistence failure must stop new admissions in this daemon. The
    // caller receives an error and can retry; no successful ack is fabricated.
    worker.enter_bypass(class).await;
    store.upsert(record)?;
    remediation::record_bypass_transition(BypassTransition::Bypassed);
    remediation::record_worker_ineligible(requested_class);
    record_worker_bypass_incident(
        id,
        requested_class,
        &format!("worker_bypass:{}", requested_class.as_str()),
    );
    Ok(())
}

/// Check the live owner *under the same store lock* used to retire its
/// previous bypass. A retry queued behind a canary or manual enable must
/// observe that retirement even if cancellation began before it.
pub(crate) async fn record_cancellation_observation_failure(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: &Arc<WorkerState>,
    endpoint: &WorkerEndpointSnapshot,
    history: &BuildHistory,
    build_id: u64,
    now_ms: u64,
) -> anyhow::Result<()> {
    let mut store = store.lock().await;
    let Some(owner) = history.active_build(build_id) else {
        return Ok(());
    };
    if owner.cancel_incident_retired {
        return Ok(());
    }
    record_owned_execution_failure(
        &mut store,
        worker,
        endpoint,
        &format!("cancel:{}:{}", owner.id, owner.started_at),
        now_ms,
        OwnedExecutionFailure::ProcessObservation,
    )
    .await
}

/// Validate remote paths without interpreting them on the dispatcher's
/// filesystem. These are quoted probe inputs, never command fragments.
pub fn validate_disk_fault_roots(roots: &[String]) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(roots.len() <= 256, "too many disk-fault roots");
    let mut normalized = Vec::with_capacity(roots.len());
    for root in roots {
        anyhow::ensure!(
            !root.is_empty() && root.len() <= 4096 && !root.chars().any(char::is_control),
            "invalid disk-fault root length or control character"
        );
        let bytes = root.as_bytes();
        let relative = if let Some(relative) = root.strip_prefix('/') {
            relative
        } else if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":/" {
            &root[3..]
        } else {
            anyhow::bail!("disk-fault roots must be absolute remote paths");
        };
        anyhow::ensure!(
            relative.is_empty()
                || relative
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")),
            "disk-fault roots must be canonical remote paths"
        );
        normalized.push(root.clone());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

/// Publish an exact-owner disk incident before acknowledging its durable
/// completion intent. Recovery shares this lock and additionally checks the
/// history's pending intents, so a failed acknowledgment cannot lose dedupe
/// evidence by letting the worker rejoin first.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn record_worker_disk_bypass(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: Option<&Arc<WorkerState>>,
    worker_id: &str,
    incident_id: &str,
    roots: &[String],
    diagnostic: &str,
    now_ms: u64,
    acknowledge: impl FnOnce() -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let mut store = store.lock().await;
    let config = if let Some(worker) = worker {
        Some(worker.config.read().await)
    } else {
        None
    };
    record_worker_disk_bypass_locked(
        &mut store,
        worker.map(Arc::as_ref),
        config.as_deref(),
        worker_id,
        incident_id,
        roots,
        diagnostic,
        now_ms,
        acknowledge,
    )
    .await
}

/// Resolve a completion's disk fault using its admitted endpoint, never the
/// current meaning of a worker ID. An absent known endpoint keeps its durable
/// obligation for a later inventory change; stale or unknown origins remain
/// archived terminal evidence and cannot seed a future bypass reconciliation.
pub(crate) async fn apply_owned_disk_fault(
    store: &Arc<Mutex<BypassRecordStore>>,
    worker: Option<&Arc<WorkerState>>,
    history: &BuildHistory,
    fault: &PendingDiskFault,
) -> anyhow::Result<bool> {
    let mut store = store.lock().await;
    // Another completion/replay may have resolved this snapshot while we
    // waited. Never recreate quarantine from an acknowledged terminal fault.
    let Some(current) = history.pending_disk_fault(fault.build_id) else {
        return Ok(true);
    };
    anyhow::ensure!(
        current == *fault,
        "disk-fault intent changed before publication"
    );
    let Some(endpoint) = current.worker_endpoint.as_ref() else {
        history.archive_disk_fault(current.build_id, &current.incident_id)?;
        return Ok(true);
    };
    anyhow::ensure!(
        endpoint.id.as_str() == current.worker_id,
        "disk-fault endpoint does not match its owner"
    );
    let Some(worker) = worker else {
        return Ok(false);
    };
    let Some(config) = worker
        .lock_disk_fault_endpoint(endpoint, current.runtime_endpoint.as_ref())
        .await
    else {
        // The pool lookup may predate removal while we waited for the store.
        // A retired candidate is absence, not proof that the admitted endpoint
        // was replaced; a later matching reintroduction still owes this fault.
        if worker.is_endpoint_retired() {
            return Ok(false);
        }
        history.archive_disk_fault(current.build_id, &current.incident_id)?;
        return Ok(true);
    };
    record_worker_disk_bypass_locked(
        &mut store,
        Some(worker),
        Some(&config),
        &current.worker_id,
        &current.incident_id,
        &current.roots,
        &format!(
            "remote build {} reported disk space or quota exhaustion",
            current.build_id
        ),
        current.reported_unix_ms,
        || history.acknowledge_disk_fault(current.build_id, &current.incident_id),
    )
    .await?;
    Ok(true)
}

/// Both guards stay with the caller through the lifecycle transition, durable
/// bypass write, and exact incident acknowledgment. Reacquiring the config
/// lock here could deadlock behind a queued writer.
#[allow(clippy::too_many_arguments)]
async fn record_worker_disk_bypass_locked(
    store: &mut BypassRecordStore,
    worker: Option<&WorkerState>,
    config: Option<&WorkerConfig>,
    worker_id: &str,
    incident_id: &str,
    roots: &[String],
    diagnostic: &str,
    now_ms: u64,
    acknowledge: impl FnOnce() -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let roots = validate_disk_fault_roots(roots)?;
    anyhow::ensure!(
        !incident_id.is_empty()
            && incident_id.len() <= 256
            && !incident_id.chars().any(char::is_control),
        "invalid disk-fault incident identity"
    );
    let (host, user) = if let Some(config) = config {
        anyhow::ensure!(
            config.id.as_str() == worker_id,
            "disk-fault worker identity mismatch"
        );
        (config.host.clone(), config.user.clone())
    } else {
        (String::new(), String::new())
    };
    if let Some(worker) = worker
        && worker.lifecycle().await.admin == AdminIntent::Disabled
    {
        // The durable operator disable already excludes this worker. A later
        // explicit enable is the operator's choice; never change that axis.
        acknowledge()?;
        return Ok(());
    }
    if let Some(worker) = worker {
        worker
            .enter_bypass(BypassFailureClass::DiskInodePressure)
            .await;
    }
    const INCIDENTS: &str = "disk_fault_incidents";
    let previous = store.get(worker_id);
    let mut incidents: Vec<String> = previous
        .and_then(|record| record.details.get(INCIDENTS))
        .map(|json| serde_json::from_str(json))
        .transpose()?
        .unwrap_or_default();
    let already_recorded = incidents.iter().any(|id| id == incident_id);
    anyhow::ensure!(
        already_recorded || incidents.len() < 4096,
        "too many unretired disk incidents"
    );
    let policy = store.policy();
    let mut record = if let Some(previous) = previous {
        let mut record = previous.clone();
        let retargeted =
            config.is_some_and(|config| rebind_recovery(&mut record, config, now_ms, policy));
        record.failure_class = BypassFailureClass::DiskInodePressure;
        record.reason_code = record.failure_class.incident_reason_code();
        if !already_recorded {
            if retargeted {
                record.last_failure_unix_ms = now_ms;
                record.consecutive_failures = 1;
                record = record.with_diagnostic(diagnostic);
            } else {
                record.record_failure(now_ms, diagnostic);
            }
        }
        record
    } else {
        BypassRecord::new(
            worker_id,
            host,
            user,
            BypassFailureClass::DiskInodePressure,
            now_ms,
        )
        .with_policy(policy)
        .with_diagnostic(diagnostic)
    };
    if let Some(config) = config {
        record
            .details
            .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(config));
    }
    record.disk_roots.extend(roots);
    record.disk_roots.sort();
    record.disk_roots.dedup();
    record.disk_roots = validate_disk_fault_roots(&record.disk_roots)?;
    if !already_recorded {
        incidents.push(incident_id.to_string());
    }
    record
        .details
        .insert(INCIDENTS.to_string(), serde_json::to_string(&incidents)?);
    // Always retry persistence, even for an incident already in the in-memory
    // map: a previous upsert may have updated that map but failed its fsync.
    store.upsert(record)?;
    acknowledge()?;
    if !already_recorded {
        remediation::record_bypass_transition(BypassTransition::Bypassed);
        remediation::record_worker_ineligible(BypassFailureClass::DiskInodePressure);
        record_worker_bypass_incident(
            worker_id,
            BypassFailureClass::DiskInodePressure,
            "worker_bypass:disk_inode_pressure",
        );
    }
    Ok(())
}

/// One recovery trial per worker, shared by the periodic task and manual scans.
/// External demand skipped during a trial requests one catch-up scan on release.
/// Catch-up scans cannot rearm each other or spin on future-due records.
#[derive(Default)]
struct RecoveryFlights {
    active: StdMutex<HashMap<String, bool>>,
    ready: Notify,
}

impl RecoveryFlights {
    fn claim(self: &Arc<Self>, worker_id: &str, request_recheck: bool) -> Option<RecoveryFlight> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pending) = active.get_mut(worker_id) {
            if request_recheck {
                *pending = true;
            }
            return None;
        }
        active.insert(worker_id.to_owned(), false);
        Some(RecoveryFlight {
            flights: Arc::clone(self),
            worker_id: worker_id.to_owned(),
        })
    }
}

struct RecoveryFlight {
    flights: Arc<RecoveryFlights>,
    worker_id: String,
}

impl Drop for RecoveryFlight {
    fn drop(&mut self) {
        let pending = self
            .flights
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.worker_id)
            .unwrap_or(false);
        if pending {
            self.flights.ready.notify_one();
        }
    }
}

/// Background service that probes bypassed workers and rejoins the ones that
/// recover, keeping the durable record and live lifecycle in lockstep.
pub struct BypassRecoveryService<P: RecoveryProber> {
    pool: WorkerPool,
    store: Arc<Mutex<BypassRecordStore>>,
    prober: Arc<P>,
    config: BypassRecoveryConfig,
    history: Option<Arc<BuildHistory>>,
    evaluation: Arc<Mutex<()>>,
    flights: Arc<RecoveryFlights>,
    probe_limit: Arc<Semaphore>,
}

impl<P: RecoveryProber> Clone for BypassRecoveryService<P> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            store: Arc::clone(&self.store),
            prober: Arc::clone(&self.prober),
            config: self.config.clone(),
            history: self.history.clone(),
            evaluation: self.evaluation.clone(),
            flights: self.flights.clone(),
            probe_limit: self.probe_limit.clone(),
        }
    }
}

impl<P: RecoveryProber + 'static> BypassRecoveryService<P> {
    /// Build the service from the worker pool, shared record store, prober, and
    /// config.
    pub fn new(
        pool: WorkerPool,
        store: Arc<Mutex<BypassRecordStore>>,
        prober: P,
        config: BypassRecoveryConfig,
    ) -> Self {
        pool.attach_bypass_store(Arc::clone(&store));
        Self {
            pool,
            store,
            prober: Arc::new(prober),
            config,
            history: None,
            evaluation: Arc::new(Mutex::new(())),
            flights: Arc::new(RecoveryFlights::default()),
            probe_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_RECOVERY_PROBES)),
        }
    }

    /// Pending durable disk-fault intents must finish publication before
    /// recovery may discard the matching bypass and its dedupe evidence.
    #[must_use]
    pub fn with_history(mut self, history: Arc<BuildHistory>) -> Self {
        self.history = Some(history);
        self
    }

    /// Spawn the periodic loop. Reconciles persisted records into live worker
    /// lifecycle once, then on every tick quarantines newly-unreachable workers
    /// and probes due records.
    pub fn start(self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut endpoint_changes = self.pool.subscribe_endpoint_changes();
            self.replay_pending_disk_faults().await;
            self.reconcile_on_start().await;
            let mut ticker = interval(self.config.check_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut evaluations = JoinSet::new();
            loop {
                let request_recheck = tokio::select! {
                    _ = ticker.tick() => true,
                    _ = self.flights.ready.notified() => false,
                    changed = endpoint_changes.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        true
                    }
                    completed = evaluations.join_next(), if !evaluations.is_empty() => {
                        if let Some(Err(error)) = completed {
                            warn!(%error, "worker recovery task failed");
                        }
                        continue;
                    }
                };
                let now = now_unix_ms();
                self.replay_pending_disk_faults().await;
                self.detect_new_bypasses(now).await;
                self.schedule_evaluations(now, &mut evaluations, request_recheck)
                    .await;
            }
        })
    }

    /// Known endpoints may be absent when completion is recorded. Retry their
    /// durable obligations after inventory changes and on each regular scan,
    /// before admitting recovery from an older healthy observation.
    async fn replay_pending_disk_faults(&self) {
        let Some(history) = self.history.as_ref() else {
            return;
        };
        let _release_guard = history.lock_releases().await;
        for fault in history.pending_disk_faults() {
            let worker = self.pool.get(&WorkerId::new(&fault.worker_id)).await;
            if let Err(error) =
                apply_owned_disk_fault(&self.store, worker.as_ref(), history, &fault).await
            {
                warn!(
                    build_id = fault.build_id,
                    worker_id = %fault.worker_id,
                    %error,
                    "failed to resolve pending worker disk fault"
                );
            }
        }
    }

    /// Bind persisted retry state to the currently configured endpoint before
    /// consulting its due time. Never carry a former endpoint's backoff or
    /// partially passed recovery sequence into the replacement.
    async fn current_record(
        &self,
        worker: &Arc<WorkerState>,
        now_ms: u64,
        rejected_trial: Option<&BypassRecord>,
    ) -> Option<(WorkerEndpointSnapshot, BypassRecord)> {
        let snapshot = worker.endpoint_snapshot().await;
        let mut store = self.store.lock().await;
        let endpoint = worker.lock_current_endpoint(&snapshot).await?;
        let mut record = store.get(snapshot.config.id.as_str())?.clone();
        let rejected_current = rejected_trial == Some(&record);
        let policy = store.policy();
        let retargeted = rebind_recovery(&mut record, &endpoint, now_ms, policy);
        if rejected_current {
            // A -> B -> A has the same stable identity but a new generation.
            // Discard this old trial without erasing a newer incident record.
            reset_recovery(&mut record, &endpoint, now_ms, policy);
        }
        if retargeted || rejected_current {
            // enter_bypass changes only eligibility, preserving admin disable.
            worker.enter_bypass(record.failure_class).await;
            if let Err(error) = store.upsert(record.clone()) {
                warn!(%error, "failed to persist retargeted bypass record");
                return None;
            }
        }
        drop(endpoint);
        Some((snapshot, record))
    }

    /// A watch notification cancels only network work, never the local durable
    /// publication sequence. Unchanged endpoints may retry an interrupted
    /// canary immediately; a retarget discards the old trial entirely.
    async fn interrupted_trial(
        &self,
        worker: &Arc<WorkerState>,
        snapshot: &WorkerEndpointSnapshot,
        record: &BypassRecord,
        now_ms: u64,
    ) {
        let mut store = self.store.lock().await;
        let Some(_endpoint) = worker.lock_current_endpoint(snapshot).await else {
            drop(store);
            let _ = self.current_record(worker, now_ms, Some(record)).await;
            return;
        };
        if record.state == BypassState::RecoveredPendingCanary
            && store.get(&record.worker_id) == Some(record)
        {
            let mut retry = record.clone();
            retry.next_probe_unix_ms = now_ms;
            if let Err(error) = store.upsert(retry) {
                warn!(%error, "failed to reschedule interrupted recovery canary");
            }
        }
    }

    /// Producer pass: quarantine command/storage failures on workers whose
    /// transport is still available and whose eligibility is `Unreachable`.
    /// Connection failures remain owned by the health monitor's recovery clock;
    /// they must not acquire another independent reconnect loop here. The
    /// failure class is inferred from the worker's last error via
    /// [`classify_disable_reason`], defaulting to SSH for legacy evidence.
    ///
    /// Workers already in `TemporaryBypass` / `RecoveredPendingCanary` read as
    /// `Unreachable` at the legacy-status boundary but have a *quarantine*
    /// eligibility (not plain `Unreachable`), so they are not re-detected here.
    pub async fn detect_new_bypasses(&self, now_ms: u64) {
        for worker in self.pool.all_workers().await {
            // A transport outage has one cheap, bounded recovery owner in the
            // health monitor. Turning it into a second persisted recovery
            // workflow would restart SSH independently of that owner's clock.
            // Busy local publications must not hold this shared store while
            // waiting for a single worker. Retry detection on the next scan.
            let mut store = self.store.lock().await;
            let _ = worker.try_with_unreachable_bypass(|config, lifecycle, last_error| {
                let id = config.id.as_str();
                if store.contains(id) {
                    return;
                }
                let class = last_error
                    .and_then(classify_disable_reason)
                    .unwrap_or(BypassFailureClass::Ssh);
                let diagnostic = last_error.unwrap_or("worker unreachable").to_owned();
                info!(worker = %id, ?class, "quarantining unreachable worker into temporary bypass");
                record_worker_bypass_locked(
                    &mut store,
                    lifecycle,
                    config,
                    class,
                    diagnostic,
                    now_ms,
                );
            });
        }
    }

    /// Re-derive live worker eligibility from the persisted records so a daemon
    /// restart cannot silently un-bypass a worker. Operator-disabled workers are
    /// left to the admin axis.
    pub async fn reconcile_on_start(&self) {
        let records: Vec<BypassRecord> =
            self.store.lock().await.all().into_iter().cloned().collect();
        let mut restored = 0_usize;
        for record in records {
            let Some(worker) = self.pool.get(&WorkerId::new(&record.worker_id)).await else {
                continue;
            };
            let Some((snapshot, record)) = self.current_record(&worker, now_unix_ms(), None).await
            else {
                continue;
            };
            let store = self.store.lock().await;
            let Some(_endpoint) = worker.lock_current_endpoint(&snapshot).await else {
                continue;
            };
            if store.get(&record.worker_id) != Some(&record) {
                continue;
            }
            if worker.lifecycle().await.admin == AdminIntent::Disabled {
                continue;
            }
            match record.state {
                BypassState::TemporaryBypass => worker.enter_bypass(record.failure_class).await,
                BypassState::RecoveredPendingCanary => {
                    worker.enter_bypass(record.failure_class).await;
                    let _ = worker.recover_to_canary().await;
                }
            }
            restored += 1;
        }
        if restored > 0 {
            info!(
                restored,
                "reconciled bypassed workers from persisted records"
            );
        }
    }

    /// Run one scan: probe every bypassed worker whose backoff window elapsed.
    #[cfg(test)]
    pub async fn evaluate_once(&self, now_ms: u64) {
        let mut evaluations = JoinSet::new();
        self.schedule_evaluations(now_ms, &mut evaluations, true)
            .await;
        while let Some(result) = evaluations.join_next().await {
            if let Err(error) = result {
                warn!(%error, "worker recovery task failed");
            }
        }
    }

    async fn schedule_evaluations(
        &self,
        now_ms: u64,
        evaluations: &mut JoinSet<()>,
        request_recheck: bool,
    ) {
        // Serialize only local admission. A slow peer must not hold this lease
        // through network work and delay another worker's next confirmation.
        let _evaluation = self.evaluation.lock().await;
        self.pool.expire_admin_disables(&self.store, now_ms).await;
        let records: Vec<BypassRecord> = {
            let store = self.store.lock().await;
            store.all().into_iter().cloned().collect()
        };
        for record in records {
            let Some(flight) = self.flights.claim(&record.worker_id, request_recheck) else {
                continue;
            };
            let service = self.clone();
            evaluations.spawn(async move {
                let _flight = flight;
                service.evaluate_record(record, now_ms).await;
            });
        }
    }

    async fn evaluate_record(&self, record: BypassRecord, now_ms: u64) {
        // Capture the complete trial before worker admission or local lock
        // waits. Neither a slow connection nor a canary restarts this clock.
        let Some(deadlines) = RecoveryDeadlines::new(&self.config, &record) else {
            return;
        };
        let Some(Ok(_permit)) =
            before_recovery_deadline(deadlines.probe, self.probe_limit.clone().acquire_owned())
                .await
        else {
            return;
        };
        let _ = before_recovery_commit(
            deadlines.finish,
            self.evaluate_record_until(record, now_ms, deadlines),
        )
        .await;
    }

    async fn evaluate_record_until(
        &self,
        record: BypassRecord,
        now_ms: u64,
        deadlines: RecoveryDeadlines,
    ) {
        let initial_probe_budget = recovery_probe_budget(&self.config, &record);
        let worker_id = record.worker_id.clone();
        let worker = match before_recovery_deadline(
            deadlines.probe,
            self.pool.get(&WorkerId::new(&worker_id)),
        )
        .await
        {
            Some(Some(worker)) => worker,
            Some(None) => {
                warn!(
                    worker = %worker_id,
                    event = "reduced_capacity",
                    reason = "quarantine_record_missing_live_worker",
                    "retaining durable bypass record until its worker is observable"
                );
                remediation::record_bypass_transition(BypassTransition::StayBypassed);
                return;
            }
            None => {
                debug!(worker = %worker_id, "retaining bypass record: local recovery admission expired");
                return;
            }
        };
        let Some((snapshot, record)) =
            before_recovery_deadline(deadlines.probe, self.current_record(&worker, now_ms, None))
                .await
                .flatten()
        else {
            return;
        };
        if recovery_probe_budget(&self.config, &record) > initial_probe_budget {
            // A new incident acquired a longer process-observation obligation
            // while this trial waited. Defer it to a fresh trial instead of
            // charging it a shorter inherited budget or restarting this clock.
            return;
        }
        if !record.probe_due(now_ms)
            || self.history.as_ref().is_some_and(|history| {
                history.has_pending_disk_fault_for_endpoint(&WorkerEndpointIdentity::from_config(
                    &snapshot.config,
                ))
            })
        {
            return;
        }
        // Operator intent remains authoritative. A queued admission consumes
        // the same allowance as connection and command work.
        let Some(lifecycle) = before_recovery_deadline(deadlines.probe, worker.lifecycle()).await
        else {
            return;
        };
        if lifecycle.admin == AdminIntent::Disabled {
            debug!(worker = %worker_id, "skipping recovery probe: admin-disabled");
            return;
        }
        let Some(mut admission) =
            before_recovery_deadline(deadlines.probe, worker.background_probe())
                .await
                .flatten()
        else {
            return;
        };
        if Instant::now() >= deadlines.probe {
            return;
        }

        // This current-endpoint lease remains revocable throughout both
        // phases. The timer wins over a ready continuation at exact expiry.
        let observation = match before_recovery_deadline(
            deadlines.probe,
            admission.run(
                self.prober
                    .probe(worker.clone(), record.clone(), deadlines.probe),
            ),
        )
        .await
        {
            Some(Some(observation)) => observation,
            Some(None) => {
                self.interrupted_trial(&worker, &snapshot, &record, now_ms)
                    .await;
                return;
            }
            None => RecoveryObservation::unreachable(),
        };
        let publication_deadline = if observation.probe.fully_healthy() {
            deadlines.probe
        } else {
            deadlines.failure_publication(deadlines.probe)
        };
        let decision = decide_probe(
            record.clone(),
            &observation.probe,
            now_ms,
            u64::try_from(self.config.check_interval.as_millis()).unwrap_or(u64::MAX),
        );
        let canary_record = before_recovery_commit(publication_deadline, async {
            let mut store = self.store.lock().await;
            let Some(endpoint) = worker.lock_current_endpoint(&snapshot).await else {
                drop(store);
                let _ = self.current_record(&worker, now_ms, Some(&record)).await;
                debug!(worker = %worker_id, "discarding recovery probe from a replaced endpoint");
                return None;
            };
            if store.get(&worker_id) != Some(&record) {
                return None;
            }
            if matches!(decision, ProbeDecision::Rejoin) {
                drop(endpoint);
                if self
                    .rejoin(
                        &mut store,
                        RecoveryPublication {
                            worker: &worker,
                            record: &record,
                            endpoint: &snapshot,
                            admission: &admission,
                            deadline: publication_deadline,
                            telemetry_valid_until: observation.telemetry_valid_until,
                        },
                    )
                    .await
                {
                    info!(worker = %worker_id, "recovery criteria met (no canary required); rejoined worker");
                }
                return None;
            }
            let _publication = worker.lock_network_publication(&admission).await?;
            worker
                .with_recovery_state_before(publication_deadline, &admission, |lifecycle, _, _| {
                    if store.get(&worker_id) != Some(&record)
                        || lifecycle.admin == AdminIntent::Disabled
                        || Instant::now() >= publication_deadline
                        || (observation.probe.fully_healthy() && !observation.current())
                    {
                        debug!(worker = %worker_id, "discarding expired or superseded recovery evidence");
                        return None;
                    }
                    match decision {
                        ProbeDecision::StayBypassed {
                            failed_dimension,
                            record,
                        } => {
                            debug!(worker = %worker_id, dimension = %failed_dimension, "recovery probe failed; staying bypassed");
                            remediation::record_bypass_transition(BypassTransition::StayBypassed);
                            lifecycle.enter_bypass(record.failure_class);
                            if let Err(error) = store.upsert(*record) {
                                warn!(%error, "failed to persist bypass record");
                            }
                            None
                        }
                        ProbeDecision::KeepProbing {
                            consecutive_passes,
                            required,
                            record,
                        } => {
                            info!(worker = %worker_id, consecutive_passes, required,
                                next_probe_unix_ms = record.next_probe_unix_ms,
                                "recovery probe passed; confirmation scheduled");
                            remediation::record_bypass_transition(BypassTransition::KeepProbing);
                            if let Err(error) = store.upsert(*record) {
                                warn!(%error, "failed to persist bypass record");
                            }
                            None
                        }
                        ProbeDecision::ReadyForCanary { record } => {
                            info!(worker = %worker_id, "recovery probes passed; running canary");
                            remediation::record_bypass_transition(BypassTransition::ReadyForCanary);
                            if lifecycle.recover_to_canary().is_err() {
                                lifecycle.enter_bypass(record.failure_class);
                                let _ = lifecycle.recover_to_canary();
                            }
                            if let Err(error) = store.upsert((*record).clone()) {
                                warn!(%error, "failed to persist canary-pending bypass record");
                                lifecycle.enter_bypass(record.failure_class);
                                return None;
                            }
                            Some(*record)
                        }
                        ProbeDecision::Rejoin => unreachable!("retirement was staged above"),
                    }
                })
                .await
                .flatten()
        })
        .await
        .flatten();
        let Some(record) = canary_record else {
            return;
        };

        // The phase retains its existing busy-worker allowance, but all of it
        // must fit inside the trial captured before the first local wait.
        let Some(canary_deadline) =
            Instant::now().checked_add(recovery_canary_budget(&self.config))
        else {
            return;
        };
        let canary_deadline = canary_deadline.min(deadlines.trial);
        let outcome = if observation.current() && Instant::now() < canary_deadline {
            match before_recovery_deadline(
                canary_deadline,
                admission.run(self.prober.canary(worker.clone(), canary_deadline)),
            )
            .await
            {
                Some(Some(outcome)) => outcome,
                Some(None) => {
                    self.interrupted_trial(&worker, &snapshot, &record, now_ms)
                        .await;
                    return;
                }
                None => CanaryOutcome::Failed,
            }
        } else {
            CanaryOutcome::Failed
        };
        // A timely canary cannot renew telemetry observed by the capability
        // probe. A later trial must collect fresh evidence before readmission.
        let outcome = if observation.current() {
            outcome
        } else {
            CanaryOutcome::Failed
        };
        let publication_deadline = if outcome == CanaryOutcome::Passed {
            canary_deadline
        } else {
            deadlines.failure_publication(canary_deadline)
        };
        let _ = before_recovery_commit(publication_deadline, async {
            let mut store = self.store.lock().await;
            let Some(endpoint) = worker.lock_current_endpoint(&snapshot).await else {
                drop(store);
                let _ = self.current_record(&worker, now_ms, Some(&record)).await;
                debug!(worker = %worker_id, "discarding canary from a replaced endpoint");
                return;
            };
            if store.get(&worker_id) != Some(&record) {
                return;
            }
            if outcome == CanaryOutcome::Passed {
                drop(endpoint);
                if self
                    .rejoin(
                        &mut store,
                        RecoveryPublication {
                            worker: &worker,
                            record: &record,
                            endpoint: &snapshot,
                            admission: &admission,
                            deadline: publication_deadline,
                            telemetry_valid_until: observation.telemetry_valid_until,
                        },
                    )
                    .await
                {
                    remediation::record_canary(outcome);
                    info!(worker = %worker_id, "canary passed; rejoined worker");
                }
                return;
            }
            let Some(_publication) = worker.lock_network_publication(&admission).await else {
                return;
            };
            let _ = worker
                .with_recovery_state_before(publication_deadline, &admission, |lifecycle, _, _| {
                    if store.get(&worker_id) != Some(&record)
                        || lifecycle.admin == AdminIntent::Disabled
                        || Instant::now() >= publication_deadline
                        || (outcome == CanaryOutcome::Passed && !observation.current())
                    {
                        debug!(worker = %worker_id, "discarding expired or superseded canary evidence");
                        return;
                    }
                    remediation::record_canary(outcome);
                    match decide_canary(record.clone(), outcome, now_ms) {
                        CanaryDecision::Rejoin => unreachable!("retirement was staged above"),
                        CanaryDecision::Relapse { record } => {
                            warn!(worker = %worker_id, "canary failed; relapsing into bypass");
                            remediation::record_bypass_transition(BypassTransition::Relapse);
                            record_worker_bypass_incident(
                                &worker_id,
                                record.failure_class,
                                "worker_bypass:canary_relapse",
                            );
                            lifecycle.enter_bypass(record.failure_class);
                            if let Err(error) = store.upsert(*record) {
                                warn!(%error, "failed to persist bypass record");
                            }
                        }
                    }
                })
                .await;
        })
        .await;
    }

    /// Stage durable retirement before taking any live destination. The
    /// original deadline, telemetry age and authority are revalidated after
    /// staging and all queued locks, immediately before the atomic rename.
    /// Once renamed, directory sync settles that transaction synchronously;
    /// it never authorizes another command or renews its evidence.
    async fn rejoin(
        &self,
        store: &mut BypassRecordStore,
        publication: RecoveryPublication<'_>,
    ) -> bool {
        if !publication.current()
            || store.get(&publication.record.worker_id) != Some(publication.record)
        {
            return false;
        }
        if let Some(history) = &self.history
            && let Err(error) = history.retain_cancel_incidents(publication.record)
        {
            warn!(%error, "cannot preserve cancellation incidents; retaining worker bypass");
            return false;
        }
        let prepared = match store.prepare_remove(&publication.record.worker_id) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => return false,
            Err(error) => {
                warn!(%error, "failed to stage bypass retirement; worker remains quarantined");
                return false;
            }
        };
        if !publication.current() {
            return false;
        }
        let Some(_endpoint) = publication
            .worker
            .lock_current_endpoint(publication.endpoint)
            .await
        else {
            return false;
        };
        let Some(_network) = publication
            .worker
            .lock_network_publication(publication.admission)
            .await
        else {
            return false;
        };
        publication
            .worker
            .with_recovery_state_before(
                publication.deadline,
                publication.admission,
                |lifecycle, circuit, last_error| {
                    if lifecycle.admin == AdminIntent::Disabled || !publication.current() {
                        return false;
                    }
                    let mut recovered = *lifecycle;
                    if recovered.eligibility != EligibilityState::RecoveredPendingCanary
                        && recovered.recover_to_canary().is_err()
                    {
                        return false;
                    }
                    if recovered.promote_from_canary().is_err() {
                        return false;
                    }
                    let result = prepared.commit(|| {
                        !self.history.as_ref().is_some_and(|history| {
                            history.has_pending_disk_fault_for_endpoint(
                                &WorkerEndpointIdentity::from_config(
                                    &publication.endpoint.config,
                                ),
                            )
                        }) && publication.current()
                    });
                    match result {
                        Ok(BypassRetirementOutcome::Published {
                            directory_sync_error: None,
                        }) => {
                            // Rename was the authorized commit point. Do not
                            // reinterpret an already-published transaction as
                            // unchanged if its directory sync consumed time.
                            *lifecycle = recovered;
                            circuit.close();
                            *last_error = None;
                            remediation::record_bypass_transition(BypassTransition::Rejoin);
                            remediation::record_self_healing(
                                SelfHealingAction::WorkerRejoin,
                                SelfHealingOutcome::Success,
                            );
                            true
                        }
                        Ok(BypassRetirementOutcome::Published {
                            directory_sync_error: Some(error),
                        }) => {
                            warn!(%error, "bypass retirement renamed but durability is unconfirmed; retaining live quarantine");
                            false
                        }
                        Ok(BypassRetirementOutcome::NotPublished) => false,
                        Err(error) => {
                            warn!(%error, "failed to retire bypass record; worker remains quarantined");
                            false
                        }
                    }
                },
            )
            .await
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::bypass_record::{AutoRejoinCriteria, BypassBackoff};
    use rch_common::capability_probe::ProbedFacts;
    use std::collections::VecDeque;

    const GB: u64 = 1024 * 1024 * 1024;

    /// Drift guard (bd-28xs5): the recovery config built from the central
    /// `RemediationConfig` defaults (auto_rejoin + telemetry_freshness) must
    /// reproduce this module's own `BypassRecoveryConfig::default()`. Fails if
    /// the central defaults ever diverge from the rchd recovery defaults.
    #[test]
    fn drift_guard_bypass_recovery_config() {
        let from_cfg = BypassRecoveryConfig::from_remediation(
            &rch_common::remediation_config::RemediationConfig::default(),
        );
        assert_eq!(from_cfg, BypassRecoveryConfig::default());
    }

    /// A fully-healthy fact set, built through the real `parse_capability_probe`
    /// so the test also pins the probe-output contract. Disk is reported in KiB
    /// (`df -Pk`): 50 GiB free, 1M inodes on `/tmp`.
    fn facts_all_good() -> ProbedFacts {
        let out = [
            "RCH_FACT os=linux",
            "RCH_FACT arch=x86_64",
            "RCH_FACT user=ubuntu",
            "RCH_FACT rch_wkr_path=/home/ubuntu/.local/bin/rch-wkr",
            "RCH_FACT worker_version=rch-wkr 1.0.41",
            "RCH_FACT worker_protocol=1",
            "RCH_FACT cargo_version=cargo 1.90",
            "RCH_FACT toolchain=nightly-2026-05-22-x86_64-unknown-linux-gnu",
            "RCH_FACT target=x86_64-unknown-linux-gnu",
            "RCH_FACT target=wasm32-unknown-unknown",
            "RCH_FACT disk=/tmp;104857600;52428800;1000000",
        ]
        .join("\n");
        let facts = parse_capability_probe(&out);
        assert_eq!(facts.disk_roots[0].available_bytes, 50 * GB);
        facts
    }

    /// A scripted prober: returns queued probe outcomes (falling back to a
    /// default) and a fixed canary outcome.
    struct FakeProber {
        probes: Mutex<VecDeque<RecoveryProbe>>,
        default_probe: RecoveryProbe,
        canary: CanaryOutcome,
    }

    impl FakeProber {
        fn new(
            probes: Vec<RecoveryProbe>,
            default_probe: RecoveryProbe,
            canary: CanaryOutcome,
        ) -> Self {
            Self {
                probes: Mutex::new(probes.into_iter().collect()),
                default_probe,
                canary,
            }
        }
    }

    impl RecoveryProber for FakeProber {
        async fn probe(
            &self,
            _worker: Arc<WorkerState>,
            _record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            RecoveryObservation::fixture(
                self.probes
                    .lock()
                    .await
                    .pop_front()
                    .unwrap_or(self.default_probe),
            )
        }

        async fn canary(&self, _worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            self.canary
        }
    }

    struct GatedRecoveryProber {
        observation: RecoveryObservation,
        probe_gate: Option<Arc<tokio::sync::Notify>>,
        canary_gate: Option<Arc<tokio::sync::Notify>>,
        probe_calls: std::sync::atomic::AtomicUsize,
        canary_calls: std::sync::atomic::AtomicUsize,
        probe_started: tokio::sync::Notify,
    }

    impl GatedRecoveryProber {
        fn new(
            observation: RecoveryObservation,
            probe_gate: Option<Arc<tokio::sync::Notify>>,
            canary_gate: Option<Arc<tokio::sync::Notify>>,
        ) -> Self {
            Self {
                observation,
                probe_gate,
                canary_gate,
                probe_calls: std::sync::atomic::AtomicUsize::new(0),
                canary_calls: std::sync::atomic::AtomicUsize::new(0),
                probe_started: tokio::sync::Notify::new(),
            }
        }
    }

    impl RecoveryProber for GatedRecoveryProber {
        async fn probe(
            &self,
            _worker: Arc<WorkerState>,
            _record: BypassRecord,
            deadline: Instant,
        ) -> RecoveryObservation {
            assert!(
                Instant::now() < deadline,
                "an expired trial cannot start a probe"
            );
            self.probe_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.probe_started.notify_one();
            if let Some(gate) = &self.probe_gate {
                gate.notified().await;
            }
            self.observation
        }

        async fn canary(&self, _worker: Arc<WorkerState>, deadline: Instant) -> CanaryOutcome {
            assert!(
                Instant::now() < deadline,
                "an expired trial cannot start a canary"
            );
            self.canary_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(gate) = &self.canary_gate {
                gate.notified().await;
            }
            CanaryOutcome::Passed
        }
    }

    async fn pending_recovery<F: std::future::Future>(future: std::pin::Pin<&mut F>) {
        let mut future = future;
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(future.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    fn worker_config(id: &str) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "h".to_string(),
            user: "u".to_string(),
            identity_file: "/dev/null".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    fn store() -> Arc<Mutex<BypassRecordStore>> {
        // A unique parent DIRECTORY per call. The store's atomic persistence
        // writes a temp file keyed only on pid in the store's parent dir, so
        // parallel tests must not share a parent dir or those temp files collide.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rch_bypass_test_{}_{n}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        Arc::new(Mutex::new(BypassRecordStore::with_path(
            dir.join("bypass_records.json"),
        )))
    }

    fn probe_failing(dim: &str) -> RecoveryProbe {
        let mut p = RecoveryProbe::all_ok();
        match dim {
            "ssh" => p.ssh_ok = false,
            "worker_binary" => p.worker_binary_ok = false,
            "toolchain" => p.toolchain_ok = false,
            "disk" => p.disk_ok = false,
            "load" => p.load_ok = false,
            "telemetry" => p.telemetry_ok = false,
            "process_observation" => p.process_observation_ok = false,
            "runtime_execution" => p.runtime_execution_ok = false,
            _ => unreachable!(),
        }
        p
    }

    async fn pool_with(ids: &[&str]) -> WorkerPool {
        let pool = WorkerPool::new();
        for id in ids {
            pool.add_worker(worker_config(id)).await;
        }
        pool
    }

    async fn confirm_connection(worker: &WorkerState) {
        worker
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &rch_common::CircuitBreakerConfig::default(),
            )
            .await;
    }

    const T0: u64 = 1_700_000_000_000;

    fn settled_release_request(
        build: &crate::history::ActiveBuildState,
    ) -> rch_common::ReleaseRequest {
        serde_json::from_value(serde_json::json!({
            "worker_id": build.worker_id,
            "slots": build.slots,
            "build_id": build.id,
            "local_wrapper_id": build.local_wrapper_id,
            "exit_code": 137,
        }))
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn settled_fleet_reprobes_without_releasing_an_active_peer_across_restart() {
        use std::sync::atomic::Ordering;

        let directory = tempfile::tempdir().unwrap();
        let history_path = directory.path().join("history.jsonl");
        let bypass_path = directory.path().join("bypasses.json");
        let ids = ["fleet-1", "fleet-2", "fleet-3", "fleet-4"];
        let pool = pool_with(&ids).await;
        let history = Arc::new(BuildHistory::new(100).with_persistence(history_path.clone()));
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&bypass_path)));
        let mut abandoned = Vec::new();
        for (index, (id, slots)) in [
            ("fleet-1", 2),
            ("fleet-1", 1),
            ("fleet-1", 1),
            ("fleet-2", 2),
            ("fleet-2", 2),
            ("fleet-3", 2),
            ("fleet-3", 2),
            ("fleet-4", 1),
            ("fleet-4", 1),
        ]
        .into_iter()
        .enumerate()
        {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            assert!(worker.reserve_slots(slots).await);
            let build = history
                .try_start_active_build_with_waiter(
                    format!("abandoned-{index}"),
                    id.into(),
                    "cargo build".into(),
                    0,
                    Some(format!("rchw-abandoned-{index}")),
                    slots,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            assert!(!build.remote_command_started());
            abandoned.push(build);
        }
        let peer_worker = pool.get(&WorkerId::new("fleet-4")).await.unwrap();
        assert!(peer_worker.reserve_slots(2).await);
        let peer = history
            .try_start_active_build_with_waiter(
                "live-peer".into(),
                "fleet-4".into(),
                "cargo test".into(),
                std::process::id(),
                Some("rchw-live-peer".into()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(peer_worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id: peer.id,
                worker_id: WorkerId::new("fleet-4"),
                hook_pid: None,
                local_wrapper_id: peer.local_wrapper_id.clone(),
                remote_pgid_file: Some("/owned/live-peer.pgid".into()),
                room_held: false,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .unwrap();
        for id in ids {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            assert_eq!(worker.used_slots(), 4);
            record_worker_bypass(
                &store,
                &worker,
                BypassFailureClass::ProcessObservation,
                "unconfirmed cancellation",
                T0,
            )
            .await;
            let mut record = store.lock().await.get(id).cloned().unwrap();
            for _ in 0..3 {
                record.record_failure(T0 + 1, "automatic recovery still unconfirmed");
            }
            record.next_probe_unix_ms = u64::MAX;
            store.lock().await.upsert(record).unwrap();
        }

        // Restart from real durable history and bypass records. No process-local
        // endpoint incarnation survives, but every owned slot must survive.
        let pool = pool_with(&ids).await;
        let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
        for active in history.active_builds() {
            pool.restore_recovered_slots(&WorkerId::new(&active.worker_id), active.slots)
                .await
                .unwrap();
        }
        let store = Arc::new(Mutex::new(BypassRecordStore::load(&bypass_path)));
        let mut context = crate::test_daemon_context(pool.clone());
        Arc::make_mut(&mut context.worker_selector).set_build_history(history.clone());
        context.history = history.clone();
        context.bypass_store = Some(store.clone());
        let failing = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(
                Vec::new(),
                probe_failing("process_observation"),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        )
        .with_history(history.clone());
        failing.reconcile_on_start().await;
        let mut wake = pool.subscribe_endpoint_changes();
        let unchanged = store.lock().await.get("fleet-1").cloned().unwrap();
        let mut wrong_owner = settled_release_request(&abandoned[0]);
        wrong_owner.local_wrapper_id = Some("rchw-other-build".into());
        assert!(
            crate::api::handle_release_worker(&context, wrong_owner)
                .await
                .is_err()
        );
        assert_eq!(store.lock().await.get("fleet-1"), Some(&unchanged));
        assert!(!wake.has_changed().unwrap());

        // The production terminal boundary consumes exact, confirmed releases.
        // Concurrent retries share that boundary and can release each owner once.
        for build in &abandoned {
            let request = settled_release_request(build);
            let (first, retry) = tokio::join!(
                crate::api::handle_release_worker(&context, request.clone()),
                crate::api::handle_release_worker(&context, request),
            );
            first.unwrap();
            retry.unwrap();
        }
        assert!(wake.has_changed().unwrap());
        wake.borrow_and_update();
        assert_eq!(history.active_builds().len(), 1);
        assert!(
            history
                .active_build(peer.id)
                .unwrap()
                .remote_command_started()
        );
        for id in ids {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            assert_eq!(worker.used_slots(), if id == "fleet-4" { 2 } else { 0 });
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
            assert!(
                !worker.reserve_slots(1).await,
                "free slots are not recovery evidence"
            );
            let current = store.lock().await.get(id).cloned().unwrap();
            assert!(current.probe_due(now_unix_ms()));
            assert_eq!(current.consecutive_failures, unchanged.consecutive_failures);
            assert_eq!(current.backoff, unchanged.backoff);
            assert_eq!(current.auto_rejoin, unchanged.auto_rejoin);
        }

        // A failed new probe reinstates normal backoff. Replaying all nine
        // acknowledgments cannot renew the settlement hint or reset failure age.
        let settled_at = store
            .lock()
            .await
            .all()
            .iter()
            .map(|record| record.next_probe_unix_ms)
            .max()
            .unwrap();
        failing.evaluate_once(settled_at).await;
        let failed: Vec<_> = store.lock().await.all().into_iter().cloned().collect();
        for build in &abandoned {
            crate::api::handle_release_worker(&context, settled_release_request(build))
                .await
                .unwrap();
        }
        assert!(!wake.has_changed().unwrap());
        assert_eq!(
            store
                .lock()
                .await
                .all()
                .into_iter()
                .cloned()
                .collect::<Vec<_>>(),
            failed
        );

        // A second restart retains the failed-probe schedule and only the live
        // peer's slots. Recovery still needs both complete probes and a canary.
        let pool = pool_with(&ids).await;
        let restored = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
        for active in restored.active_builds() {
            pool.restore_recovered_slots(&WorkerId::new(&active.worker_id), active.slots)
                .await
                .unwrap();
        }
        let store = Arc::new(Mutex::new(BypassRecordStore::load(&bypass_path)));
        let healthy = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            GatedRecoveryProber::new(
                RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                None,
                None,
            ),
            BypassRecoveryConfig::default(),
        )
        .with_history(restored.clone());
        healthy.reconcile_on_start().await;
        assert_eq!(
            store
                .lock()
                .await
                .all()
                .into_iter()
                .cloned()
                .collect::<Vec<_>>(),
            failed
        );
        healthy.evaluate_once(settled_at).await;
        assert_eq!(healthy.prober.probe_calls.load(Ordering::SeqCst), 0);
        let due = failed
            .iter()
            .map(|record| record.next_probe_unix_ms)
            .max()
            .unwrap();
        healthy.evaluate_once(due).await;
        assert_eq!(healthy.prober.probe_calls.load(Ordering::SeqCst), 4);
        assert_eq!(healthy.prober.canary_calls.load(Ordering::SeqCst), 0);
        let next = store
            .lock()
            .await
            .all()
            .iter()
            .map(|record| record.next_probe_unix_ms)
            .max()
            .unwrap();
        healthy.evaluate_once(due).await;
        assert_eq!(healthy.prober.probe_calls.load(Ordering::SeqCst), 4);
        healthy.evaluate_once(next).await;
        assert_eq!(healthy.prober.probe_calls.load(Ordering::SeqCst), 8);
        assert_eq!(healthy.prober.canary_calls.load(Ordering::SeqCst), 4);
        assert!(store.lock().await.all().is_empty());
        assert!(BypassRecordStore::load(&bypass_path).all().is_empty());
        assert!(restored.active_build(peer.id).is_some());
        for id in ids {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            let remaining = if id == "fleet-4" { 2 } else { 4 };
            assert!(worker.lifecycle().await.is_schedulable());
            assert_eq!(worker.available_slots().await, remaining);
            assert!(worker.reserve_slots(remaining).await);
            assert!(!worker.reserve_slots(1).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn settlement_wake_preserves_an_inflight_probe_and_success_spacing() {
        use std::sync::atomic::Ordering;

        let pool = pool_with(&["settled-pending"]).await;
        let worker = pool.get(&WorkerId::new("settled-pending")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let store = store();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        let original = store.lock().await.get("settled-pending").cloned().unwrap();
        let gate = Arc::new(tokio::sync::Notify::new());
        let service = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            GatedRecoveryProber::new(
                RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                Some(gate.clone()),
                None,
            ),
            BypassRecoveryConfig::default(),
        );
        let scan = tokio::spawn({
            let service = service.clone();
            async move { service.evaluate_once(now_unix_ms()).await }
        });
        service.prober.probe_started.notified().await;
        request_recovery_after_settlement(&pool, Some(store.as_ref()), &endpoint).await;
        service.evaluate_once(now_unix_ms()).await;
        assert_eq!(service.prober.probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.lock().await.get("settled-pending"), Some(&original));
        gate.notify_one();
        scan.await.unwrap();
        let passed = store.lock().await.get("settled-pending").cloned().unwrap();
        assert_eq!(passed.consecutive_passes, 1);
        request_recovery_after_settlement(&pool, Some(store.as_ref()), &endpoint).await;
        assert_eq!(store.lock().await.get("settled-pending"), Some(&passed));
        gate.notify_one();
        service.evaluate_once(passed.next_probe_unix_ms).await;
        assert_eq!(service.prober.probe_calls.load(Ordering::SeqCst), 2);
        assert_eq!(service.prober.canary_calls.load(Ordering::SeqCst), 1);
        assert!(worker.lifecycle().await.is_schedulable());
    }

    #[tokio::test(start_paused = true)]
    async fn settlement_hint_queued_on_store_expires_without_changing_schedules() {
        let pool = pool_with(&["settled-blocked"]).await;
        let worker = pool.get(&WorkerId::new("settled-blocked")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let store = store();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        let original = store.lock().await.get("settled-blocked").cloned().unwrap();
        let held = store.lock().await;
        let old_due = worker.next_health_probe_in().await;
        let mut request = Box::pin(request_recovery_after_settlement(
            &pool,
            Some(store.as_ref()),
            &endpoint,
        ));
        pending_recovery(request.as_mut()).await;
        tokio::time::advance(SETTLEMENT_REPROBE_BUDGET).await;
        request.await;
        assert_eq!(held.get("settled-blocked"), Some(&original));
        assert_eq!(worker.next_health_probe_in().await, old_due);
    }

    #[tokio::test]
    async fn settlement_hint_persistence_failure_keeps_quarantine_and_durable_accounting() {
        let directory = tempfile::tempdir().unwrap();
        let history_path = directory.path().join("history.jsonl");
        let bypass_path = directory.path().join("bypasses.json");
        let saved_path = directory.path().join("saved-bypasses.json");
        let pool = pool_with(&["settled-write-failure"]).await;
        let worker = pool
            .get(&WorkerId::new("settled-write-failure"))
            .await
            .unwrap();
        let history = Arc::new(BuildHistory::new(10).with_persistence(history_path.clone()));
        let mut builds = Vec::new();
        for (project, slots) in [("settled", 2), ("active-peer", 1)] {
            assert!(worker.reserve_slots(slots).await);
            builds.push(
                history
                    .try_start_active_build_with_waiter(
                        project.into(),
                        "settled-write-failure".into(),
                        "cargo build".into(),
                        0,
                        Some(format!("rchw-{project}")),
                        slots,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(worker.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap(),
            );
        }
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&bypass_path)));
        record_worker_bypass(
            &store,
            &worker,
            BypassFailureClass::ProcessObservation,
            "retained failure",
            T0,
        )
        .await;
        let mut original = store
            .lock()
            .await
            .get("settled-write-failure")
            .cloned()
            .unwrap();
        original.next_probe_unix_ms = u64::MAX;
        store.lock().await.upsert(original.clone()).unwrap();
        std::fs::rename(&bypass_path, &saved_path).unwrap();
        std::fs::create_dir(&bypass_path).unwrap();
        let mut context = crate::test_daemon_context(pool);
        Arc::make_mut(&mut context.worker_selector).set_build_history(history.clone());
        context.history = history;
        context.bypass_store = Some(store.clone());
        crate::api::handle_release_worker(&context, settled_release_request(&builds[0]))
            .await
            .unwrap();
        let current = store
            .lock()
            .await
            .get("settled-write-failure")
            .cloned()
            .unwrap();
        assert!(current.next_probe_unix_ms < original.next_probe_unix_ms);
        assert_eq!(current.consecutive_failures, original.consecutive_failures);
        assert_eq!(current.auto_rejoin, original.auto_rejoin);
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert_eq!(worker.used_slots(), 1);
        assert!(!worker.reserve_slots(1).await);
        let history = BuildHistory::load_from_file(&history_path, 10).unwrap();
        assert!(history.has_terminal_build(builds[0].id));
        assert!(history.active_build(builds[1].id).is_some());
        assert_eq!(
            BypassRecordStore::load(&saved_path).get("settled-write-failure"),
            Some(&original)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_deadlines_preserve_defaults_and_cap_complete_trials() {
        let config = BypassRecoveryConfig::default();
        let ordinary = BypassRecord::new("css", "h", "u", BypassFailureClass::Ssh, T0);
        let observation =
            BypassRecord::new("css", "h", "u", BypassFailureClass::ProcessObservation, T0);
        assert_eq!(
            recovery_probe_budget(&config, &ordinary),
            Duration::from_secs(20)
        );
        assert_eq!(
            recovery_probe_budget(&config, &observation),
            Duration::from_secs(170)
        );
        assert_eq!(recovery_canary_budget(&config), Duration::from_secs(50));
        for record in [ordinary, observation] {
            let config = BypassRecoveryConfig {
                probe_timeout: Duration::MAX,
                ..Default::default()
            };
            let started = Instant::now();
            let deadlines = RecoveryDeadlines::new(&config, &record).unwrap();
            assert_eq!(deadlines.probe - started, MAX_CONTROL_TIMEOUT);
            assert_eq!(deadlines.trial - started, MAX_CONTROL_TIMEOUT);
            assert_eq!(
                deadlines.finish - deadlines.trial,
                RECOVERY_FAILURE_PUBLICATION_ALLOWANCE
            );
            assert_eq!(
                deadlines.failure_publication(deadlines.trial),
                deadlines.finish
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_expiry_wins_before_polling_a_ready_remote_continuation() {
        for elapsed in [
            Duration::from_millis(19),
            Duration::from_millis(20),
            Duration::from_millis(21),
        ] {
            let release = tokio::sync::Notify::new();
            let continued = std::cell::Cell::new(false);
            let mut operation = Box::pin(before_recovery_deadline(
                Instant::now() + Duration::from_millis(20),
                async {
                    release.notified().await;
                    continued.set(true);
                },
            ));
            pending_recovery(operation.as_mut()).await;
            tokio::time::advance(elapsed).await;
            release.notify_one();
            assert_eq!(
                operation.await.is_some(),
                elapsed < Duration::from_millis(20)
            );
            assert_eq!(continued.get(), elapsed < Duration::from_millis(20));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queued_recovery_setup_expires_without_starting_or_charging_a_probe() {
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let pool = pool_with(&["queued-recovery"]).await;
            let worker = pool.get(&WorkerId::new("queued-recovery")).await.unwrap();
            let store = store();
            record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "original", T0).await;
            let original = store.lock().await.get("queued-recovery").cloned().unwrap();
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                GatedRecoveryProber::new(
                    RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                    None,
                    None,
                ),
                BypassRecoveryConfig {
                    probe_timeout: Duration::from_millis(10),
                    ..Default::default()
                },
            );
            let config = worker.config.write().await;
            let mut evaluation = Box::pin(service.evaluate_record(original.clone(), T0 + 60_000));
            pending_recovery(evaluation.as_mut()).await;
            tokio::time::advance(Duration::from_millis(20) + lateness).await;
            drop(config);
            evaluation.await;
            assert_eq!(
                service
                    .prober
                    .probe_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert_eq!(
                service
                    .prober
                    .canary_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert_eq!(store.lock().await.get("queued-recovery"), Some(&original));
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queued_fleet_recovery_uses_the_same_initial_deadline() {
        let pool = pool_with(&["fleet-queued"]).await;
        let worker = pool.get(&WorkerId::new("fleet-queued")).await.unwrap();
        let store = store();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "retained", T0).await;
        let original = store.lock().await.get("fleet-queued").cloned().unwrap();
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            GatedRecoveryProber::new(
                RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                None,
                None,
            ),
            BypassRecoveryConfig {
                probe_timeout: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let permits = service
            .probe_limit
            .clone()
            .acquire_many_owned(u32::try_from(MAX_CONCURRENT_RECOVERY_PROBES).unwrap())
            .await
            .unwrap();
        let mut evaluation = Box::pin(service.evaluate_record(original.clone(), T0 + 60_000));
        pending_recovery(evaluation.as_mut()).await;
        tokio::time::advance(Duration::from_millis(20)).await;
        drop(permits);
        evaluation.await;
        assert_eq!(
            service
                .prober
                .probe_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(store.lock().await.get("fleet-queued"), Some(&original));
        assert_eq!(
            service.probe_limit.available_permits(),
            MAX_CONCURRENT_RECOVERY_PROBES
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queued_recovery_publication_cannot_rejoin_at_or_after_its_original_deadline() {
        for during_canary in [false, true] {
            let allowance = if during_canary {
                Duration::from_secs(50)
            } else {
                Duration::from_millis(20)
            };
            for elapsed in [
                allowance - Duration::from_millis(1),
                allowance,
                allowance + Duration::from_millis(1),
            ] {
                let pool = pool_with(&["publication-recovery"]).await;
                let worker = pool
                    .get(&WorkerId::new("publication-recovery"))
                    .await
                    .unwrap();
                assert!(worker.reserve_slots(1).await);
                let store = store();
                record_worker_bypass(
                    &store,
                    &worker,
                    BypassFailureClass::Ssh,
                    "retained incident",
                    T0,
                )
                .await;
                worker.open_circuit().await;
                worker.set_error("retained command failure".into()).await;
                let mut original = store
                    .lock()
                    .await
                    .get("publication-recovery")
                    .cloned()
                    .unwrap();
                original.auto_rejoin.required_consecutive_passes = 1;
                original.auto_rejoin.canary_required = during_canary;
                store.lock().await.upsert(original.clone()).unwrap();
                let release = Arc::new(tokio::sync::Notify::new());
                let service = BypassRecoveryService::new(
                    pool.clone(),
                    store.clone(),
                    GatedRecoveryProber::new(
                        RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                        (!during_canary).then(|| release.clone()),
                        during_canary.then(|| release.clone()),
                    ),
                    BypassRecoveryConfig {
                        probe_timeout: Duration::from_millis(10),
                        ..Default::default()
                    },
                );
                let mut evaluation = Box::pin(service.evaluate_record(original, T0 + 60_000));
                pending_recovery(evaluation.as_mut()).await;
                assert_eq!(
                    service
                        .prober
                        .probe_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    1
                );
                assert_eq!(
                    service
                        .prober
                        .canary_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    usize::from(during_canary)
                );
                // The transport has returned complete healthy evidence. Queue
                // only local publication; expiry must not retire quarantine.
                let records = store.lock().await;
                let retained = records.get("publication-recovery").cloned().unwrap();
                let path = records.path().to_path_buf();
                release.notify_one();
                pending_recovery(evaluation.as_mut()).await;
                tokio::time::advance(elapsed).await;
                drop(records);
                evaluation.await;
                let timely = elapsed < allowance;
                assert_eq!(worker.lifecycle().await.is_schedulable(), timely);
                assert_eq!(
                    worker.used_slots(),
                    1,
                    "old build ownership must survive recovery"
                );
                assert_eq!(store.lock().await.contains("publication-recovery"), !timely);
                if !timely {
                    assert_eq!(
                        store.lock().await.get("publication-recovery"),
                        Some(&retained)
                    );
                    assert_eq!(
                        BypassRecordStore::load(&path).get("publication-recovery"),
                        Some(&retained)
                    );
                    assert_eq!(
                        worker.circuit_stats().await.state(),
                        rch_common::CircuitState::Open
                    );
                    assert_eq!(
                        worker.last_error().await.as_deref(),
                        Some("retained command failure")
                    );
                    let fresh = BypassRecoveryService::new(
                        pool,
                        store.clone(),
                        FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                        BypassRecoveryConfig::default(),
                    );
                    fresh.evaluate_once(T0 + 120_000).await;
                    assert!(!store.lock().await.contains("publication-recovery"));
                    assert!(worker.lifecycle().await.is_schedulable());
                    assert_eq!(worker.used_slots(), 1);
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn canary_wait_never_renews_the_original_telemetry_lifetime() {
        for elapsed in [
            Duration::from_millis(49),
            Duration::from_millis(50),
            Duration::from_millis(51),
        ] {
            let pool = pool_with(&["telemetry-recovery"]).await;
            let worker = pool
                .get(&WorkerId::new("telemetry-recovery"))
                .await
                .unwrap();
            let store = store();
            record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "old", T0).await;
            let mut record = store
                .lock()
                .await
                .get("telemetry-recovery")
                .cloned()
                .unwrap();
            record.auto_rejoin.required_consecutive_passes = 1;
            record.auto_rejoin.canary_required = true;
            store.lock().await.upsert(record.clone()).unwrap();
            let release = Arc::new(tokio::sync::Notify::new());
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                GatedRecoveryProber::new(
                    RecoveryObservation {
                        probe: RecoveryProbe::all_ok(),
                        telemetry_valid_until: Some(Instant::now() + Duration::from_millis(50)),
                    },
                    None,
                    Some(release.clone()),
                ),
                BypassRecoveryConfig::default(),
            );
            let mut evaluation = Box::pin(service.evaluate_record(record, T0 + 60_000));
            pending_recovery(evaluation.as_mut()).await;
            assert_eq!(
                service
                    .prober
                    .canary_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            tokio::time::advance(elapsed).await;
            release.notify_one();
            evaluation.await;
            let timely = elapsed < Duration::from_millis(50);
            assert_eq!(worker.lifecycle().await.is_schedulable(), timely);
            assert_eq!(store.lock().await.contains("telemetry-recovery"), !timely);
            if !timely {
                let records = store.lock().await;
                let record = records.get("telemetry-recovery").unwrap();
                assert_eq!(record.state, BypassState::TemporaryBypass);
                assert_eq!(record.consecutive_passes, 0);
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn expired_recovery_continuation_cannot_start_a_native_control_process() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("control-started");
        let release = tokio::sync::Notify::new();
        let deadline = Instant::now() + Duration::from_millis(20);
        let start = || async {
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .arg("-c")
                .arg("printf started > \"$1\"")
                .arg("rch-recovery-test")
                .arg(&marker);
            let mut child = rch_common::ssh::OwnedProcessGroup::spawn(&mut command).unwrap();
            child.wait().await.unwrap()
        };
        let mut operation = Box::pin(before_recovery_deadline(deadline, async {
            release.notified().await;
            start().await
        }));
        pending_recovery(operation.as_mut()).await;
        tokio::time::advance(Duration::from_millis(20)).await;
        release.notify_one();
        assert!(operation.await.is_none());
        assert!(
            !marker.exists(),
            "a late ready continuation may not spawn the control"
        );
        tokio::time::resume();
        let status = before_recovery_deadline(Instant::now() + Duration::from_secs(5), start())
            .await
            .expect("a fresh bounded native attempt should finish");
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "started");
    }

    #[test]
    fn process_observation_probe_requires_a_complete_successful_receipt() {
        for (exit_code, stdout, expected) in [
            (0, "RCH_PROCESS_HEALTH_V1\n", true),
            (255, "RCH_PROCESS_HEALTH_V1\n", false),
            (0, "health_check\n", false),
            (0, "RCH_PROCESS_HEALTH_V1\nRCH_PROCESS_HEALTH_V1\n", false),
            (0, "", false),
        ] {
            assert_eq!(
                process_observation_probe_passed(&rch_common::CommandResult {
                    exit_code,
                    stdout: stdout.into(),
                    stderr: String::new(),
                    duration_ms: 1,
                }),
                expected,
                "exit={exit_code}, stdout={stdout:?}",
            );
        }
    }

    #[test]
    fn runtime_execution_probe_requires_fresh_compile_run_receipt() {
        let valid = serde_json::json!({
            "schema_version": 1,
            "probe": "rust_compile_run",
            "compiled": true,
            "executed": true,
            "output_verified": true,
        });
        let mut cases = vec![
            (0, valid.to_string(), true),
            (132, valid.to_string(), false),
        ];
        for field in ["compiled", "executed", "output_verified"] {
            let mut failed = valid.clone();
            failed[field] = serde_json::json!(false);
            cases.push((0, failed.to_string(), false));
            failed.as_object_mut().unwrap().remove(field);
            cases.push((0, failed.to_string(), false));
        }
        let mut wrong_version = valid.clone();
        wrong_version["schema_version"] = serde_json::json!(2);
        cases.push((0, wrong_version.to_string(), false));
        let mut wrong_probe = valid.clone();
        wrong_probe["probe"] = serde_json::json!("rustc_version");
        cases.push((0, wrong_probe.to_string(), false));
        let mut extra = valid.clone();
        extra["cached"] = serde_json::json!(true);
        cases.push((0, extra.to_string(), false));
        cases.extend([
            (0, "rustc 1.100.0\n".into(), false),
            (0, String::new(), false),
            (0, format!("{valid}\n{valid}"), false),
            (0, format!("{}{valid}", " ".repeat(4096)), false),
            (0, r#"{"schema_version":1,"probe":"rust_compile_run","compiled":false,"compiled":true,"executed":true,"output_verified":true}"#.into(), false),
        ]);
        for (exit_code, stdout, expected) in cases {
            assert_eq!(
                runtime_execution_probe_passed(&rch_common::CommandResult {
                    exit_code,
                    stdout: stdout.clone(),
                    stderr: String::new(),
                    duration_ms: 1,
                }),
                expected,
                "exit={exit_code}, stdout={stdout:?}",
            );
        }
    }

    #[test]
    fn capability_success_never_satisfies_runtime_execution_recovery() {
        let config = BypassRecoveryConfig::default();
        for class in [
            BypassFailureClass::RuntimeExecution,
            BypassFailureClass::Ssh,
        ] {
            let record = BypassRecord::new("css", "h", "u", class, T0)
                .with_detail(RUNTIME_EXECUTION_REQUIRED, "rust_compile_run_v1");
            let probe =
                assess_recovery_probe_facts(&facts_all_good(), Some(1.0), true, &config, &record);
            assert!(probe.ssh_ok && probe.toolchain_ok && probe.telemetry_ok);
            assert!(!probe.fully_healthy());
            assert_eq!(probe.first_failure(), Some("runtime_execution"));
            assert_eq!(
                recovery_probe_budget(&config, &record),
                BUSY_WORKER_CONTROL_TIMEOUT.saturating_mul(2) + RUNTIME_EXECUTION_PROBE_TIMEOUT,
            );
            let combined = record.with_detail(PROCESS_OBSERVATION_REQUIRED, "scoped_lifecycle_v1");
            assert_eq!(
                recovery_probe_budget(&config, &combined),
                (BUSY_WORKER_CONTROL_TIMEOUT.saturating_mul(2)
                    + RUNTIME_EXECUTION_PROBE_TIMEOUT
                    + PROCESS_OBSERVATION_PROBE_TIMEOUT)
                    .min(MAX_CONTROL_TIMEOUT),
            );
        }
    }

    #[tokio::test]
    async fn runtime_execution_obligation_survives_restart_until_two_fresh_passes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&path)));
        let endpoint = worker.endpoint_snapshot().await;
        for (incident, now) in [("job-1", T0), ("job-1", T0 + 1), ("job-2", T0 + 2)] {
            record_runtime_execution_failure(&store, &worker, &endpoint, incident, now)
                .await
                .unwrap();
        }
        assert_eq!(
            store.lock().await.get("css").unwrap().consecutive_failures,
            2
        );
        let restarted_pool = pool_with(&["css"]).await;
        let restarted = restarted_pool.get(&WorkerId::new("css")).await.unwrap();
        assert!(restarted.reserve_slots(1).await);
        let restored = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
        let service = BypassRecoveryService::new(
            restarted_pool,
            restored.clone(),
            FakeProber::new(
                vec![
                    RecoveryProbe::all_ok(),
                    probe_failing("runtime_execution"),
                    RecoveryProbe::all_ok(),
                    RecoveryProbe::all_ok(),
                ],
                probe_failing("runtime_execution"),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        );
        service.reconcile_on_start().await;
        assert!(!restarted.lifecycle().await.is_schedulable());
        for round in 0..4 {
            let due = restored.lock().await.get("css").unwrap().next_probe_unix_ms;
            service.evaluate_once(due).await;
            assert_eq!(restarted.lifecycle().await.is_schedulable(), round == 3);
            assert_eq!(
                restarted.used_slots(),
                1,
                "health recovery cannot retire an owner"
            );
        }
        assert!(!restored.lock().await.contains("css"));
        assert!(!BypassRecordStore::load(path).contains("css"));
    }

    #[tokio::test]
    async fn later_incidents_preserve_independent_runtime_and_process_obligations() {
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let store = store();
        record_runtime_execution_failure(&store, &worker, &endpoint, "job-1", T0)
            .await
            .unwrap();
        record_process_observation_failure(&store, &worker, &endpoint, "job-1", T0 + 1)
            .await
            .unwrap();
        for class in [
            BypassFailureClass::Ssh,
            BypassFailureClass::DiskInodePressure,
        ] {
            record_worker_bypass(&store, &worker, class, "another failure", T0 + 2).await;
            let record = store.lock().await.get("css").cloned().unwrap();
            assert!(runtime_execution_required(&record));
            assert!(process_observation_required(&record));
            let probe = assess_recovery_probe_facts(
                &facts_all_good(),
                Some(1.0),
                true,
                &BypassRecoveryConfig::default(),
                &record,
            );
            assert!(!probe.runtime_execution_ok);
            assert!(!probe.process_observation_ok);
        }
    }

    #[tokio::test]
    async fn runtime_execution_recovery_never_probes_an_administrative_disable() {
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let store = store();
        record_runtime_execution_failure(
            &store,
            &worker,
            &worker.endpoint_snapshot().await,
            "job-1",
            T0,
        )
        .await
        .unwrap();
        let before = store.lock().await.get("css").cloned().unwrap();
        worker.disable(Some("operator maintenance".into())).await;
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            GatedRecoveryProber::new(
                RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                None,
                None,
            ),
            BypassRecoveryConfig::default(),
        );
        service.evaluate_once(T0 + 60_000).await;
        service.evaluate_once(T0 + 5_000_000).await;
        assert_eq!(
            service
                .prober
                .probe_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            service
                .prober
                .canary_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(store.lock().await.get("css"), Some(&before));
        assert_eq!(worker.lifecycle().await.admin, AdminIntent::Disabled);
    }

    #[tokio::test]
    async fn unsupported_or_expired_runtime_trial_never_returns_recovery_evidence() {
        let prober = SshRecoveryProber::new(
            Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            BypassRecoveryConfig::default(),
        );
        let mut config = worker_config("runtime");
        config.tags = vec!["os:windows".into()];
        assert!(
            !prober
                .runtime_execution_probe(&config, Instant::now() + Duration::from_secs(5))
                .await
        );
        config.tags.clear();
        assert!(
            !prober
                .runtime_execution_probe(&config, Instant::now())
                .await
        );
    }

    #[test]
    fn capability_success_never_satisfies_process_observation_recovery() {
        let config = BypassRecoveryConfig::default();
        let facts = facts_all_good();
        for class in [
            BypassFailureClass::ProcessObservation,
            BypassFailureClass::Ssh,
        ] {
            let record = BypassRecord::new("css", "h", "u", class, T0)
                .with_detail(PROCESS_OBSERVATION_REQUIRED, "scoped_lifecycle_v1");
            let probe = assess_recovery_probe_facts(&facts, Some(1.0), true, &config, &record);
            assert!(probe.ssh_ok && probe.worker_binary_ok && probe.telemetry_ok);
            assert!(!probe.fully_healthy());
            assert_eq!(probe.first_failure(), Some("process_observation"));
            assert_eq!(
                recovery_probe_budget(&config, &record),
                BUSY_WORKER_CONTROL_TIMEOUT.saturating_mul(2) + PROCESS_OBSERVATION_PROBE_TIMEOUT,
            );
        }
    }

    #[tokio::test]
    async fn census_quarantine_survives_restart_and_heartbeat_until_lifecycle_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypass.json");
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&path)));
        let endpoint = worker.endpoint_snapshot().await;
        for (incident, now) in [("job-1", T0), ("job-1", T0 + 1), ("job-2", T0 + 2)] {
            record_process_observation_failure(&store, &worker, &endpoint, incident, now)
                .await
                .unwrap();
        }
        let record = store.lock().await.get("css").cloned().unwrap();
        assert_eq!(
            record.consecutive_failures, 2,
            "report retries are idempotent"
        );
        assert!(!record.local_fallback_allowed);
        assert!(process_observation_required(&record));
        let circuit = rch_common::CircuitBreakerConfig::default();
        for _ in 0..3 {
            worker.record_command_outcome(true, &circuit).await;
            worker
                .apply_health_status(rch_common::WorkerStatus::Healthy)
                .await;
        }
        assert!(!worker.lifecycle().await.is_schedulable());
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 1, "uncertain owner keeps its slot");

        let restarted_pool = pool_with(&["css"]).await;
        let restarted = restarted_pool.get(&WorkerId::new("css")).await.unwrap();
        assert!(restarted.reserve_slots(1).await);
        let restored = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
        let svc = BypassRecoveryService::new(
            restarted_pool,
            restored.clone(),
            FakeProber::new(
                vec![
                    probe_failing("process_observation"),
                    RecoveryProbe::all_ok(),
                    probe_failing("process_observation"),
                    RecoveryProbe::all_ok(),
                    RecoveryProbe::all_ok(),
                ],
                probe_failing("process_observation"),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        );
        svc.reconcile_on_start().await;
        assert!(!restarted.lifecycle().await.is_schedulable());
        for round in 0..5 {
            let due = restored.lock().await.get("css").unwrap().next_probe_unix_ms;
            svc.evaluate_once(due).await;
            assert_eq!(restarted.lifecycle().await.is_schedulable(), round == 4);
            assert_eq!(
                restarted.used_slots(),
                1,
                "recovery never retires an old owner"
            );
        }
        assert!(!restored.lock().await.contains("css"));
        assert!(restarted.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn later_disk_and_ssh_faults_preserve_process_observation_requirement() {
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let store = store();
        record_process_observation_failure(
            &store,
            &worker,
            &worker.endpoint_snapshot().await,
            "job-1",
            T0,
        )
        .await
        .unwrap();
        for class in [
            BypassFailureClass::Ssh,
            BypassFailureClass::DiskInodePressure,
        ] {
            record_worker_bypass(&store, &worker, class, "another failure", T0 + 1).await;
            let record = store.lock().await.get("css").cloned().unwrap();
            assert!(process_observation_required(&record));
            assert!(!record.local_fallback_allowed);
            assert!(
                !assess_recovery_probe_facts(
                    &facts_all_good(),
                    Some(1.0),
                    true,
                    &BypassRecoveryConfig::default(),
                    &record,
                )
                .process_observation_ok
            );
        }
    }

    struct ObservationDuringCanary {
        store: Arc<Mutex<BypassRecordStore>>,
        new_incident: bool,
        failure: OwnedExecutionFailure,
    }

    impl RecoveryProber for ObservationDuringCanary {
        async fn probe(
            &self,
            _worker: Arc<WorkerState>,
            _record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            RecoveryObservation::fixture(RecoveryProbe::all_ok())
        }

        async fn canary(&self, worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            record_owned_execution_failure(
                &mut *self.store.lock().await,
                &worker,
                &worker.endpoint_snapshot().await,
                if self.new_incident { "job-2" } else { "job-1" },
                T0 + 10_000_000,
                self.failure,
            )
            .await
            .unwrap();
            CanaryOutcome::Passed
        }
    }

    #[tokio::test]
    async fn full_observation_incident_cache_never_ignores_a_fresh_failure() {
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let store = store();
        record_process_observation_failure(&store, &worker, &endpoint, "initial", T0)
            .await
            .unwrap();
        let mut record = store.lock().await.get("css").cloned().unwrap();
        let incidents: Vec<_> = (0..4096).map(|id| format!("old:{id}")).collect();
        record.details.insert(
            "process_observation_incidents".into(),
            serde_json::to_string(&incidents).unwrap(),
        );
        record.state = BypassState::RecoveredPendingCanary;
        store.lock().await.upsert(record).unwrap();
        worker.recover_to_canary().await.unwrap();
        record_process_observation_failure(&store, &worker, &endpoint, "fresh", T0 + 1)
            .await
            .unwrap();
        let record = store.lock().await.get("css").cloned().unwrap();
        let incidents: Vec<String> =
            serde_json::from_str(&record.details["process_observation_incidents"]).unwrap();
        assert_eq!(incidents.len(), 4096);
        assert_eq!(incidents.first().map(String::as_str), Some("old:1"));
        assert_eq!(incidents.last().map(String::as_str), Some("fresh"));
        assert_eq!(record.state, BypassState::TemporaryBypass);
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert_eq!(record.consecutive_failures, 2);
    }

    #[tokio::test]
    async fn only_a_new_owned_execution_failure_invalidates_an_inflight_canary() {
        for failure in [
            OwnedExecutionFailure::ProcessObservation,
            OwnedExecutionFailure::RuntimeExecution,
        ] {
            for new_incident in [false, true] {
                let pool = pool_with(&["css"]).await;
                let worker = pool.get(&WorkerId::new("css")).await.unwrap();
                assert!(worker.reserve_slots(1).await);
                let store = store();
                record_owned_execution_failure(
                    &mut *store.lock().await,
                    &worker,
                    &worker.endpoint_snapshot().await,
                    "job-1",
                    T0,
                    failure,
                )
                .await
                .unwrap();
                record_worker_bypass(
                    &store,
                    &worker,
                    BypassFailureClass::Ssh,
                    "later SSH fault",
                    T0 + 1,
                )
                .await;
                let service = BypassRecoveryService::new(
                    pool,
                    store.clone(),
                    ObservationDuringCanary {
                        store: store.clone(),
                        new_incident,
                        failure,
                    },
                    BypassRecoveryConfig::default(),
                );
                for _ in 0..2 {
                    let due = store.lock().await.get("css").unwrap().next_probe_unix_ms;
                    service.evaluate_once(due).await;
                }
                assert_eq!(store.lock().await.contains("css"), new_incident);
                assert_eq!(worker.lifecycle().await.is_schedulable(), !new_incident);
                assert_eq!(worker.used_slots(), 1);
                if new_incident {
                    let current = store.lock().await.get("css").cloned().unwrap();
                    assert_eq!(current.consecutive_failures, 1);
                    assert_eq!(current.consecutive_passes, 0);
                    assert_eq!(current.state, BypassState::TemporaryBypass);
                }
            }
        }
    }

    #[tokio::test]
    async fn recovered_worker_rejects_duplicate_cancel_incident_but_records_a_new_owner() {
        let dir = tempfile::tempdir().unwrap();
        let history_path = dir.path().join("history.jsonl");
        let history = Arc::new(BuildHistory::new(10).with_persistence(history_path.clone()));
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(
            dir.path().join("bypass.json"),
        )));
        let start = |project: &str| {
            history
                .try_start_active_build_with_waiter(
                    project.into(),
                    "css".into(),
                    "cargo test".into(),
                    0,
                    None,
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(endpoint.clone()),
                )
                .unwrap()
                .unwrap()
        };
        let old = start("first");
        let fresh = start("second");
        assert!(worker.reserve_slots(2).await);
        record_cancellation_observation_failure(&store, &worker, &endpoint, &history, old.id, T0)
            .await
            .unwrap();
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        )
        .with_history(history.clone());
        for _ in 0..2 {
            let due = store.lock().await.get("css").unwrap().next_probe_unix_ms;
            service.evaluate_once(due).await;
        }
        assert!(worker.lifecycle().await.is_schedulable());
        assert!(!store.lock().await.contains("css"));
        let restored = BuildHistory::load_from_file(&history_path, 10).unwrap();
        record_cancellation_observation_failure(
            &store,
            &worker,
            &endpoint,
            &restored,
            old.id,
            T0 + 1,
        )
        .await
        .unwrap();
        assert!(worker.lifecycle().await.is_schedulable());
        assert!(!store.lock().await.contains("css"));
        record_cancellation_observation_failure(
            &store,
            &worker,
            &endpoint,
            &restored,
            fresh.id,
            T0 + 2,
        )
        .await
        .unwrap();
        assert!(!worker.lifecycle().await.is_schedulable());
        assert_eq!(
            store.lock().await.get("css").unwrap().consecutive_failures,
            1
        );
        assert_eq!(restored.active_builds().len(), 2);
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn two_healthy_probes_then_passing_canary_rejoins() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();

        record_worker_bypass(
            &store,
            &worker,
            BypassFailureClass::Ssh,
            "went unreachable",
            T0,
        )
        .await;
        assert!(store.lock().await.contains("css"));
        assert!(!worker.lifecycle().await.is_schedulable());

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            // Default criteria need 2 consecutive passes + canary; feed 2 all_ok.
            FakeProber::new(
                vec![RecoveryProbe::all_ok(), RecoveryProbe::all_ok()],
                RecoveryProbe::all_ok(),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        );

        // First probe: keep probing (1 pass).
        svc.evaluate_once(T0 + 60_000).await;
        assert!(
            store.lock().await.contains("css"),
            "one pass must not rejoin"
        );
        // Second probe meets criteria, canary passes -> rejoin.
        svc.evaluate_once(T0 + 1_000_000).await;

        assert!(
            !store.lock().await.contains("css"),
            "rejoined worker has no record"
        );
        assert_eq!(worker.status().await, rch_common::WorkerStatus::Healthy);
        assert!(worker.lifecycle().await.is_schedulable());
    }

    #[tokio::test]
    async fn failed_manual_enable_retains_recovery_and_active_reservations() {
        for recovery in ["automatic", "manual", "restart"] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("bypass.json");
            let saved = directory.path().join("saved-bypass.json");
            let history_path = directory.path().join("history.jsonl");
            let pool = pool_with(&["css"]).await;
            let mut worker = pool.get(&WorkerId::new("css")).await.unwrap();
            assert!(worker.reserve_slots(3).await);
            let mut store = Arc::new(Mutex::new(BypassRecordStore::with_path(&path)));
            let mut context = crate::test_daemon_context(pool.clone());
            context.history =
                Arc::new(BuildHistory::new(10).with_persistence(history_path.clone()));
            context.bypass_store = Some(store.clone());
            let active = context.history.start_active_build(
                "owned-project".into(),
                "css".into(),
                "cargo test".into(),
                0,
                3,
                rch_common::BuildLocation::Remote,
            );
            record_worker_bypass(
                &store,
                &worker,
                BypassFailureClass::DiskInodePressure,
                "worker filesystem full",
                T0,
            )
            .await;
            let expected = store.lock().await.get("css").cloned().unwrap();
            std::fs::rename(&path, &saved).unwrap();
            std::fs::create_dir(&path).unwrap();
            for _ in 0..2 {
                let response =
                    crate::workers::handle_worker_enable(&context, &WorkerId::new("css")).await;
                assert_eq!(
                    response.status, "error",
                    "{recovery}: failed clear must not be acknowledged"
                );
                assert_eq!(store.lock().await.get("css"), Some(&expected));
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
                assert_eq!(worker.used_slots(), 3);
                assert!(context.history.active_build(active.id).is_some());
            }
            std::fs::rename(&path, directory.path().join("obstruction")).unwrap();
            std::fs::rename(&saved, &path).unwrap();

            if recovery == "restart" {
                store = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
                let pool = pool_with(&["css"]).await;
                context = crate::test_daemon_context(pool);
                context.bypass_store = Some(store.clone());
                context.history =
                    Arc::new(BuildHistory::load_from_file(&history_path, 10).unwrap());
                for owned in context.history.active_builds() {
                    context
                        .pool
                        .restore_recovered_slots(&WorkerId::new(&owned.worker_id), owned.slots)
                        .await
                        .unwrap();
                }
                worker = context.pool.get(&WorkerId::new("css")).await.unwrap();
            }
            let service = BypassRecoveryService::new(
                context.pool.clone(),
                store.clone(),
                FakeProber::new(
                    vec![RecoveryProbe::all_ok(), RecoveryProbe::all_ok()],
                    RecoveryProbe::all_ok(),
                    CanaryOutcome::Passed,
                ),
                BypassRecoveryConfig::default(),
            )
            .with_history(context.history.clone());
            if recovery == "restart" {
                service.reconcile_on_start().await;
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
            }
            if recovery == "manual" {
                let response =
                    crate::workers::handle_worker_enable(&context, &WorkerId::new("css")).await;
                assert_eq!(response.status, "ok");
            } else {
                // The actual recovery scanner must retain a row to discover.
                // A deleted live record strands TemporaryBypass indefinitely:
                // detect_new_bypasses intentionally ignores existing quarantine.
                service.detect_new_bypasses(T0 + 60_000).await;
                service.evaluate_once(T0 + 60_000).await;
                assert!(store.lock().await.contains("css"));
                service.evaluate_once(T0 + 1_000_000).await;
                assert!(service.prober.probes.lock().await.is_empty());
            }
            assert!(worker.lifecycle().await.is_schedulable(), "{recovery}");
            assert_eq!(
                worker.used_slots(),
                3,
                "{recovery}: enable/rejoin cannot release owned builds"
            );
            assert!(context.history.active_build(active.id).is_some());
            assert!(store.lock().await.get("css").is_none());
            assert!(
                BypassRecordStore::load(&path).get("css").is_none(),
                "{recovery}: restart must not restore a retired quarantine"
            );
        }
    }

    #[tokio::test]
    async fn timed_disable_expiry_preserves_runtime_execution_obligation() {
        let directory = tempfile::tempdir().unwrap();
        let administrative = Arc::new(Mutex::new(
            rch_common::bypass_record::AdminDisableStore::try_load(
                directory.path().join("admin.json"),
            )
            .unwrap(),
        ));
        let records = Arc::new(Mutex::new(BypassRecordStore::with_path(
            directory.path().join("bypass.json"),
        )));
        let pool = WorkerPool::new().with_admin_disable_store(administrative.clone());
        pool.add_worker(worker_config("timed-runtime")).await;
        let id = WorkerId::new("timed-runtime");
        let worker = pool.get(&id).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        record_runtime_execution_failure(
            &records,
            &worker,
            &worker.endpoint_snapshot().await,
            "job-1",
            T0,
        )
        .await
        .unwrap();
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(administrative.clone());
        context.bypass_store = Some(records.clone());
        let disabled = crate::workers::handle_worker_disable(
            &context,
            &id,
            Some("maintenance after SIGILL".into()),
            false,
            Some(1),
        )
        .await;
        let deadline = disabled.expires_unix_ms.unwrap();
        let service = BypassRecoveryService::new(
            pool,
            records.clone(),
            FakeProber::new(
                vec![
                    probe_failing("runtime_execution"),
                    RecoveryProbe::all_ok(),
                    RecoveryProbe::all_ok(),
                ],
                probe_failing("runtime_execution"),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        );
        service.evaluate_once(deadline).await;
        assert!(administrative.lock().await.get(id.as_str()).is_none());
        assert_eq!(worker.lifecycle().await.admin, AdminIntent::Active);
        assert!(!worker.lifecycle().await.is_schedulable());
        let after_expiry = records.lock().await.get(id.as_str()).cloned().unwrap();
        assert!(runtime_execution_required(&after_expiry));
        assert_eq!(after_expiry.consecutive_passes, 0);
        assert_eq!(service.prober.probes.lock().await.len(), 3);
        worker
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &rch_common::CircuitBreakerConfig::default(),
            )
            .await;
        for round in 0..3 {
            let due = records
                .lock()
                .await
                .get(id.as_str())
                .unwrap()
                .next_probe_unix_ms;
            service.evaluate_once(due).await;
            assert_eq!(worker.lifecycle().await.is_schedulable(), round == 2);
            assert_eq!(worker.used_slots(), 2);
            if round < 2 {
                assert!(runtime_execution_required(
                    records.lock().await.get(id.as_str()).unwrap()
                ));
            }
        }
        assert!(!records.lock().await.contains(id.as_str()));
    }

    #[tokio::test]
    async fn timed_disable_rejoins_only_after_fresh_connection_probes_and_successful_canary() {
        for canary in [CanaryOutcome::Passed, CanaryOutcome::Failed] {
            let directory = tempfile::tempdir().unwrap();
            let administrative = Arc::new(Mutex::new(
                rch_common::bypass_record::AdminDisableStore::try_load(
                    directory.path().join("admin.json"),
                )
                .unwrap(),
            ));
            let records = Arc::new(Mutex::new(BypassRecordStore::with_path(
                directory.path().join("bypass.json"),
            )));
            let pool = WorkerPool::new().with_admin_disable_store(administrative.clone());
            pool.add_worker(worker_config("timed")).await;
            let worker = pool.get(&WorkerId::new("timed")).await.unwrap();
            assert!(worker.reserve_slots(2).await);
            let mut context = crate::test_daemon_context(pool.clone());
            context.admin_disable_store = Some(administrative.clone());
            context.bypass_store = Some(records.clone());
            let disabled = crate::workers::handle_worker_disable(
                &context,
                &WorkerId::new("timed"),
                None,
                false,
                Some(1),
            )
            .await;
            let deadline = disabled.expires_unix_ms.unwrap();
            let service = BypassRecoveryService::new(
                pool,
                records.clone(),
                FakeProber::new(
                    vec![RecoveryProbe::all_ok(), RecoveryProbe::all_ok()],
                    RecoveryProbe::all_ok(),
                    canary,
                ),
                BypassRecoveryConfig::default(),
            );
            service.evaluate_once(deadline - 1).await;
            assert!(worker.is_disabled().await);
            service.evaluate_once(deadline).await;
            assert_eq!(
                service.prober.probes.lock().await.len(),
                2,
                "expiry cannot reuse old transport evidence"
            );
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
            assert!(administrative.lock().await.get("timed").is_none());
            worker
                .record_transport_result(
                    true,
                    Duration::from_secs(30),
                    &rch_common::CircuitBreakerConfig::default(),
                )
                .await;
            service.evaluate_once(deadline + 1).await;
            assert_eq!(
                records
                    .lock()
                    .await
                    .get("timed")
                    .unwrap()
                    .consecutive_passes,
                1
            );
            assert!(
                !worker.reserve_slots(1).await,
                "one passing probe cannot rejoin"
            );
            service.evaluate_once(deadline + 1_000_000).await;
            assert!(service.prober.probes.lock().await.is_empty());
            assert_eq!(
                worker.used_slots(),
                2,
                "recovery must not release owned builds"
            );
            if canary == CanaryOutcome::Passed {
                assert!(worker.lifecycle().await.is_schedulable());
                assert!(!records.lock().await.contains("timed"));
                assert!(
                    !BypassRecordStore::load(directory.path().join("bypass.json"))
                        .contains("timed")
                );
            } else {
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
                assert!(records.lock().await.contains("timed"));
                assert!(!worker.reserve_slots(1).await);
            }
        }
    }

    #[tokio::test]
    async fn timed_disable_recovery_cannot_publish_after_new_disable_or_retarget() {
        for change in ["disable", "retarget"] {
            let directory = tempfile::tempdir().unwrap();
            let administrative = Arc::new(Mutex::new(
                rch_common::bypass_record::AdminDisableStore::try_load(
                    directory.path().join("admin.json"),
                )
                .unwrap(),
            ));
            let records = Arc::new(Mutex::new(BypassRecordStore::with_path(
                directory.path().join("bypass.json"),
            )));
            let pool = WorkerPool::new().with_admin_disable_store(administrative.clone());
            pool.add_worker(worker_config("timed")).await;
            let worker = pool.get(&WorkerId::new("timed")).await.unwrap();
            let mut context = crate::test_daemon_context(pool.clone());
            context.admin_disable_store = Some(administrative);
            context.bypass_store = Some(records.clone());
            let disabled = crate::workers::handle_worker_disable(
                &context,
                &WorkerId::new("timed"),
                None,
                false,
                Some(1),
            )
            .await;
            let deadline = disabled.expires_unix_ms.unwrap();
            let gate = Arc::new(tokio::sync::Notify::new());
            let service = BypassRecoveryService::new(
                pool.clone(),
                records.clone(),
                GatedRecoveryProber::new(
                    RecoveryObservation::fixture(RecoveryProbe::all_ok()),
                    Some(gate.clone()),
                    None,
                ),
                BypassRecoveryConfig::default(),
            );
            service.evaluate_once(deadline).await;
            worker
                .record_transport_result(
                    true,
                    Duration::from_secs(30),
                    &rch_common::CircuitBreakerConfig::default(),
                )
                .await;
            let run = service.clone();
            let evaluation = tokio::spawn(async move { run.evaluate_once(deadline + 1).await });
            tokio::time::timeout(
                Duration::from_secs(5),
                service.prober.probe_started.notified(),
            )
            .await
            .unwrap();
            if change == "disable" {
                assert_eq!(
                    crate::workers::handle_worker_disable(
                        &context,
                        &WorkerId::new("timed"),
                        Some("new permanent intent".into()),
                        false,
                        None
                    )
                    .await
                    .status,
                    "ok"
                );
            } else {
                let mut replacement = worker_config("timed");
                replacement.host = "new-endpoint".into();
                pool.add_worker(replacement).await;
            }
            gate.notify_one();
            tokio::time::timeout(Duration::from_secs(5), evaluation)
                .await
                .unwrap()
                .unwrap();
            assert!(!worker.lifecycle().await.is_schedulable(), "{change}");
            assert_eq!(
                records
                    .lock()
                    .await
                    .get("timed")
                    .unwrap()
                    .consecutive_passes,
                0,
                "{change}"
            );
            assert_eq!(
                service
                    .prober
                    .canary_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            if change == "disable" {
                assert!(worker.is_disabled().await);
            } else {
                assert_eq!(
                    records.lock().await.get("timed").unwrap().host,
                    "new-endpoint"
                );
            }
        }
    }

    #[tokio::test]
    async fn one_lucky_ssh_never_rejoins() {
        // The classic scenario: SSH answers but every other dimension fails.
        // The worker must stay bypassed forever, no matter how many probes.
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;

        let mut lucky = RecoveryProbe::all_ok();
        lucky.toolchain_ok = false;
        lucky.disk_ok = false;
        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(vec![], lucky, CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );

        let mut now = T0 + 60_000;
        for _ in 0..8 {
            svc.evaluate_once(now).await;
            now += 2_000_000;
        }
        assert!(
            store.lock().await.contains("css"),
            "lucky SSH must never rejoin"
        );
        assert_eq!(worker.status().await, rch_common::WorkerStatus::Unreachable);
    }

    #[tokio::test]
    async fn recovery_confirmation_rejoins_at_configured_interval_after_maximum_backoff() {
        // Issue #152: cancellation quarantine can read DOWN with no failed
        // health checks. Script full recovery observations here; the real
        // service still owns scheduling, durable state, and slot admission.
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        let store = store();
        let path = store.lock().await.path().to_path_buf();
        record_process_observation_failure(
            &store,
            &worker,
            &worker.endpoint_snapshot().await,
            "cancel:retained-build",
            T0,
        )
        .await
        .unwrap();
        assert_eq!(worker.circuit_stats().await.consecutive_failures(), 0);

        let mut probes = vec![probe_failing("process_observation"); 5];
        probes.extend([RecoveryProbe::all_ok(); 2]);
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(
                probes,
                probe_failing("process_observation"),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig {
                check_interval: Duration::from_secs(17),
                ..Default::default()
            },
        );
        for _ in 0..5 {
            let due = store.lock().await.get("css").unwrap().next_probe_unix_ms;
            service.evaluate_once(due).await;
        }
        let failed = store.lock().await.get("css").cloned().unwrap();
        assert_eq!(failed.backoff.current_ms, BypassBackoff::DEFAULT_MAX_MS);
        assert_eq!(failed.consecutive_passes, 0);
        assert!(failed.auto_rejoin.canary_required);

        let first_pass_at = failed.next_probe_unix_ms;
        service.evaluate_once(first_pass_at).await;
        let passed = store.lock().await.get("css").cloned().unwrap();
        let confirmation_at = first_pass_at + 17_000;
        assert_eq!(
            passed.next_probe_unix_ms, confirmation_at,
            "a fully recovered worker must not wait another fifteen minutes for confirmation"
        );
        assert_eq!(
            passed.backoff, failed.backoff,
            "relapse retains its backoff"
        );
        assert_eq!(passed.consecutive_passes, 1);
        assert_eq!(passed.consecutive_failures, 0);
        assert_eq!(passed.state, BypassState::TemporaryBypass);
        assert_eq!(BypassRecordStore::load(&path).get("css"), Some(&passed));
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);

        service.evaluate_once(confirmation_at - 1).await;
        assert_eq!(store.lock().await.get("css"), Some(&passed));
        assert_eq!(service.prober.probes.lock().await.len(), 1);

        service.evaluate_once(confirmation_at).await;
        assert!(!store.lock().await.contains("css"));
        assert!(!BypassRecordStore::load(&path).contains("css"));
        assert_eq!(service.prober.probes.lock().await.len(), 0);
        assert!(worker.lifecycle().await.is_schedulable());
        assert_eq!(worker.status().await, rch_common::WorkerStatus::Healthy);
        assert_eq!(worker.used_slots(), 2, "recovery cannot settle old builds");
        assert_eq!(worker.available_slots().await, 2);
        assert!(
            worker.reserve_slots(1).await,
            "new work resumes without enable"
        );
        assert_eq!(worker.used_slots(), 3);
    }

    #[tokio::test]
    async fn recovery_confirmation_failure_preserves_accumulated_backoff() {
        for canary_fails in [false, true] {
            let pool = pool_with(&["css"]).await;
            let worker = pool.get(&WorkerId::new("css")).await.unwrap();
            assert!(worker.reserve_slots(2).await);
            let store = store();
            let path = store.lock().await.path().to_path_buf();
            record_worker_bypass(
                &store,
                &worker,
                BypassFailureClass::ProcessObservation,
                "remote completion unconfirmed",
                T0,
            )
            .await;
            let mut probes = vec![probe_failing("process_observation"); 2];
            probes.push(RecoveryProbe::all_ok());
            probes.push(if canary_fails {
                RecoveryProbe::all_ok()
            } else {
                probe_failing("process_observation")
            });
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                FakeProber::new(
                    probes,
                    RecoveryProbe::all_ok(),
                    if canary_fails {
                        CanaryOutcome::Failed
                    } else {
                        CanaryOutcome::Passed
                    },
                ),
                BypassRecoveryConfig {
                    check_interval: Duration::from_secs(7),
                    ..Default::default()
                },
            );
            for _ in 0..2 {
                let due = store.lock().await.get("css").unwrap().next_probe_unix_ms;
                service.evaluate_once(due).await;
            }
            let failed = store.lock().await.get("css").cloned().unwrap();
            assert_eq!(failed.backoff.current_ms, 120_000);
            let first_pass_at = failed.next_probe_unix_ms;
            service.evaluate_once(first_pass_at).await;
            let passed = store.lock().await.get("css").cloned().unwrap();
            let confirmation_at = first_pass_at + 7_000;
            assert_eq!(passed.next_probe_unix_ms, confirmation_at);
            assert_eq!(passed.backoff, failed.backoff);

            service.evaluate_once(confirmation_at).await;
            let relapsed = store.lock().await.get("css").cloned().unwrap();
            assert_eq!(relapsed.consecutive_passes, 0);
            assert_eq!(relapsed.consecutive_failures, 1);
            assert_eq!(relapsed.state, BypassState::TemporaryBypass);
            assert_eq!(relapsed.backoff.current_ms, 240_000);
            assert_eq!(relapsed.next_probe_unix_ms, confirmation_at + 240_000);
            assert_eq!(BypassRecordStore::load(&path).get("css"), Some(&relapsed));
            assert!(!worker.lifecycle().await.is_schedulable());
            assert!(!worker.reserve_slots(1).await);
            assert_eq!(worker.used_slots(), 2);

            service.evaluate_once(relapsed.next_probe_unix_ms - 1).await;
            assert_eq!(store.lock().await.get("css"), Some(&relapsed));
        }
    }

    #[tokio::test]
    async fn recovery_confirmation_respects_disable_after_first_pass() {
        let pool = pool_with(&["css"]).await;
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        let store = store();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(
                vec![RecoveryProbe::all_ok(); 2],
                RecoveryProbe::all_ok(),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig {
                check_interval: Duration::from_secs(7),
                ..Default::default()
            },
        );
        let first_pass_at = store.lock().await.get("css").unwrap().next_probe_unix_ms;
        service.evaluate_once(first_pass_at).await;
        let passed = store.lock().await.get("css").cloned().unwrap();
        assert_eq!(passed.next_probe_unix_ms, first_pass_at + 7_000);
        worker.disable(Some("maintenance".to_string())).await;

        service.evaluate_once(passed.next_probe_unix_ms).await;
        assert_eq!(store.lock().await.get("css"), Some(&passed));
        assert_eq!(service.prober.probes.lock().await.len(), 1);
        assert_eq!(worker.status().await, rch_common::WorkerStatus::Disabled);
        assert_eq!(worker.used_slots(), 1);
        assert!(!worker.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn flapping_worker_never_reaches_canary() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;

        // Alternate pass/fail: every failure resets the streak.
        let probes = vec![
            RecoveryProbe::all_ok(),
            probe_failing("ssh"),
            RecoveryProbe::all_ok(),
            probe_failing("disk"),
            RecoveryProbe::all_ok(),
            probe_failing("telemetry"),
        ];
        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(probes, probe_failing("ssh"), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );

        let mut now = T0 + 60_000;
        for _ in 0..6 {
            svc.evaluate_once(now).await;
            now += 4_000_000;
        }
        assert!(store.lock().await.contains("css"));
        let rec = store.lock().await.get("css").cloned().unwrap();
        assert!(
            rec.consecutive_passes < 2,
            "flapping never accumulates 2 passes"
        );
        assert_eq!(rec.state, BypassState::TemporaryBypass);
    }

    #[tokio::test]
    async fn stale_telemetry_and_wrong_binary_stay_bypassed() {
        for dim in ["telemetry", "worker_binary"] {
            let pool = pool_with(&["css"]).await;
            let store = store();
            let worker = pool.get(&WorkerId::new("css")).await.unwrap();
            record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;

            let svc = BypassRecoveryService::new(
                pool.clone(),
                store.clone(),
                FakeProber::new(vec![], probe_failing(dim), CanaryOutcome::Passed),
                BypassRecoveryConfig::default(),
            );
            svc.evaluate_once(T0 + 60_000).await;
            svc.evaluate_once(T0 + 5_000_000).await;
            assert!(
                store.lock().await.contains("css"),
                "{dim} failure must stay bypassed"
            );
            assert!(!worker.lifecycle().await.is_schedulable());
        }
    }

    #[tokio::test]
    async fn failing_canary_relapses_into_bypass() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(
                vec![RecoveryProbe::all_ok(), RecoveryProbe::all_ok()],
                RecoveryProbe::all_ok(),
                CanaryOutcome::Failed,
            ),
            BypassRecoveryConfig::default(),
        );
        svc.evaluate_once(T0 + 60_000).await;
        svc.evaluate_once(T0 + 1_000_000).await;

        assert!(
            store.lock().await.contains("css"),
            "failed canary keeps the record"
        );
        let rec = store.lock().await.get("css").cloned().unwrap();
        assert_eq!(rec.state, BypassState::TemporaryBypass);
        assert_eq!(rec.consecutive_passes, 0, "relapse resets the pass streak");
        assert!(!worker.lifecycle().await.is_schedulable());
    }

    #[tokio::test]
    async fn admin_disabled_worker_is_never_probed_for_rejoin() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        // Operator disables the worker after it was bypassed.
        worker.disable(Some("maintenance".to_string())).await;

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            // All probes pass — but the worker must STILL not rejoin.
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );
        svc.evaluate_once(T0 + 60_000).await;
        svc.evaluate_once(T0 + 5_000_000).await;

        assert!(
            store.lock().await.contains("css"),
            "record untouched for disabled worker"
        );
        assert_eq!(worker.status().await, rch_common::WorkerStatus::Disabled);
    }

    #[tokio::test]
    async fn missing_live_worker_retains_durable_quarantine_record() {
        let pool = pool_with(&[]).await;
        let store = store();
        let record = BypassRecord::new("missing", "h", "u", BypassFailureClass::Ssh, T0);
        store.lock().await.upsert(record.clone()).unwrap();

        let svc = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );
        svc.evaluate_once(T0 + 60_000).await;

        assert_eq!(
            store.lock().await.get("missing"),
            Some(&record),
            "a fresh daemon pool must not erase a durable quarantine record"
        );
    }

    #[tokio::test]
    async fn no_canary_required_rejoins_after_passes() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        // Switch the stored record to no-canary criteria.
        {
            let mut s = store.lock().await;
            let mut rec = s.get("css").cloned().unwrap();
            rec.auto_rejoin = AutoRejoinCriteria {
                required_consecutive_passes: 2,
                canary_required: false,
            };
            s.upsert(rec).unwrap();
        }

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Failed),
            BypassRecoveryConfig::default(),
        );
        svc.evaluate_once(T0 + 60_000).await;
        svc.evaluate_once(T0 + 1_000_000).await;

        assert!(
            !store.lock().await.contains("css"),
            "no-canary rejoin removes the record"
        );
        assert!(worker.lifecycle().await.is_schedulable());
    }

    #[tokio::test]
    async fn reconcile_on_start_restores_lifecycle_from_records() {
        let pool = pool_with(&["css", "vmi"]).await;
        let store = store();
        {
            let mut s = store.lock().await;
            s.upsert(BypassRecord::new(
                "css",
                "h",
                "u",
                BypassFailureClass::Ssh,
                T0,
            ))
            .unwrap();
            let mut canary =
                BypassRecord::new("vmi", "h", "u", BypassFailureClass::DiskInodePressure, T0);
            canary.details.insert(
                RECOVERY_ENDPOINT.into(),
                recovery_endpoint(&worker_config("vmi")),
            );
            canary.state = BypassState::RecoveredPendingCanary;
            s.upsert(canary).unwrap();
        }

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );
        svc.reconcile_on_start().await;

        let css = pool.get(&WorkerId::new("css")).await.unwrap();
        let vmi = pool.get(&WorkerId::new("vmi")).await.unwrap();
        assert_eq!(
            css.eligibility().await,
            crate::workers::EligibilityState::TemporaryBypass
        );
        assert!(
            vmi.is_canary_pending().await,
            "canary-pending record restores canary-pending lifecycle"
        );
    }

    #[tokio::test]
    async fn retarget_discards_old_backoff_and_passes_but_retains_incidents_and_admin_intent() {
        for dimension in ["host", "user", "key", "os"] {
            for disabled in [false, true] {
                let pool = pool_with(&["retarget"]).await;
                let store = store();
                let worker = pool.get(&WorkerId::new("retarget")).await.unwrap();
                record_worker_bypass(
                    &store,
                    &worker,
                    BypassFailureClass::DiskInodePressure,
                    "disk incident",
                    T0,
                )
                .await;
                let mut record = store.lock().await.get("retarget").cloned().unwrap();
                for number in 1..=6 {
                    record.record_failure(T0 + number, "disk incident");
                }
                record.consecutive_passes = 2;
                record.state = BypassState::RecoveredPendingCanary;
                record.auto_rejoin.required_consecutive_passes = 3;
                record.disk_roots = vec!["/build-volume/rch".into()];
                record
                    .details
                    .insert("disk_fault_incidents".into(), "[\"build-42\"]".into());
                let old_due = record.next_probe_unix_ms;
                store.lock().await.upsert(record).unwrap();
                worker.recover_to_canary().await.unwrap();
                if disabled {
                    worker.disable(Some("operator maintenance".into())).await;
                }
                let mut replacement = worker_config("retarget");
                match dimension {
                    "host" => replacement.host = "new-host".into(),
                    "user" => replacement.user = "new-user".into(),
                    "key" => replacement.identity_file = "/new/key".into(),
                    "os" => replacement.tags = vec!["os:windows".into()],
                    _ => unreachable!(),
                }
                pool.add_worker(replacement.clone()).await;
                assert!(!worker.background_network_allowed().await);
                if !disabled {
                    confirm_connection(&worker).await;
                }
                let service = BypassRecoveryService::new(
                    pool,
                    store.clone(),
                    FakeProber::new(
                        vec![RecoveryProbe::all_ok()],
                        RecoveryProbe::all_ok(),
                        CanaryOutcome::Failed,
                    ),
                    BypassRecoveryConfig::default(),
                );
                let now = T0 + 10;
                assert!(now < old_due);
                service.evaluate_once(now).await;

                let current = store.lock().await.get("retarget").cloned().unwrap();
                assert_eq!(current.host, replacement.host);
                assert_eq!(current.user, replacement.user);
                assert_eq!(
                    current.details[RECOVERY_ENDPOINT],
                    recovery_endpoint(&replacement)
                );
                assert_eq!(current.details["disk_fault_incidents"], "[\"build-42\"]");
                assert_eq!(current.disk_roots, ["/build-volume/rch"]);
                assert_eq!(current.last_diagnostic, "disk incident");
                assert_eq!(current.failure_class, BypassFailureClass::DiskInodePressure);
                assert_eq!(current.backoff, BypassBackoff::initial());
                assert_eq!(current.consecutive_failures, 0);
                assert_eq!(current.consecutive_passes, u32::from(!disabled));
                assert_eq!(current.state, BypassState::TemporaryBypass);
                assert!(current.next_probe_unix_ms < old_due);
                assert_eq!(
                    service.prober.probes.lock().await.len(),
                    usize::from(disabled)
                );
                assert_eq!(
                    worker.lifecycle().await.admin,
                    if disabled {
                        AdminIntent::Disabled
                    } else {
                        AdminIntent::Active
                    }
                );
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
                let persisted = BypassRecordStore::load(store.lock().await.path());
                assert_eq!(persisted.get("retarget"), Some(&current));
            }
        }
    }

    #[tokio::test]
    async fn restart_rebinds_changed_or_legacy_endpoints_once_and_retains_current_backoff() {
        for legacy in [false, true] {
            let store = store();
            let original = worker_config("restart");
            let mut record = BypassRecord::new("restart", "h", "u", BypassFailureClass::Ssh, T0);
            if !legacy {
                record
                    .details
                    .insert(RECOVERY_ENDPOINT.into(), recovery_endpoint(&original));
            }
            record.record_failure(T0 + 1, "old endpoint unavailable");
            record.state = BypassState::RecoveredPendingCanary;
            record.consecutive_passes = 2;
            record.disk_roots = vec!["/known-volume/rch".into()];
            record.next_probe_unix_ms = u64::MAX;
            store.lock().await.upsert(record).unwrap();
            let path = store.lock().await.path().to_path_buf();
            let mut replacement = original;
            if !legacy {
                replacement.identity_file = "/replacement/key".into();
            }
            let pool = WorkerPool::new();
            pool.add_worker(replacement.clone()).await;
            let reloaded = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
            let service = BypassRecoveryService::new(
                pool,
                reloaded.clone(),
                FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                BypassRecoveryConfig::default(),
            );
            service.reconcile_on_start().await;
            let rebound = reloaded.lock().await.get("restart").cloned().unwrap();
            assert_eq!(rebound.state, BypassState::TemporaryBypass);
            assert_eq!(rebound.consecutive_passes, 0);
            assert_eq!(rebound.consecutive_failures, 0);
            assert!(rebound.probe_due(now_unix_ms()));
            assert_eq!(rebound.disk_roots, ["/known-volume/rch"]);

            // Once bound, normal daemon restarts must not erase new backoff.
            let mut delayed = rebound;
            delayed.record_failure(now_unix_ms(), "replacement still unavailable");
            reloaded.lock().await.upsert(delayed.clone()).unwrap();
            let again = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
            let pool = WorkerPool::new();
            pool.add_worker(replacement).await;
            let service = BypassRecoveryService::new(
                pool,
                again.clone(),
                FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                BypassRecoveryConfig::default(),
            );
            service.reconcile_on_start().await;
            assert_eq!(again.lock().await.get("restart"), Some(&delayed));
            assert_eq!(
                BypassRecordStore::load(&path).get("restart"),
                Some(&delayed)
            );
        }
    }

    #[tokio::test]
    async fn ordinary_capacity_reload_does_not_reset_endpoint_recovery() {
        let pool = pool_with(&["unchanged"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("unchanged")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        let before = store.lock().await.get("unchanged").cloned().unwrap();
        let mut replacement = worker_config("unchanged");
        replacement.total_slots = 32;
        replacement.priority = 200;
        replacement.tags = vec!["rust".into()];
        pool.add_worker(replacement).await;
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(
                vec![RecoveryProbe::all_ok()],
                RecoveryProbe::all_ok(),
                CanaryOutcome::Passed,
            ),
            BypassRecoveryConfig::default(),
        );
        service.evaluate_once(T0 + 1).await;
        assert_eq!(store.lock().await.get("unchanged"), Some(&before));
        assert_eq!(service.prober.probes.lock().await.len(), 1);
    }

    struct DiskFactsProber {
        facts: ProbedFacts,
        config: BypassRecoveryConfig,
        expect_canary: bool,
    }

    impl RecoveryProber for DiskFactsProber {
        async fn probe(
            &self,
            worker: Arc<WorkerState>,
            record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            assert!(worker.is_canary_pending().await);
            assert_eq!(worker.lifecycle().await.bypass_cause, None);
            assert_eq!(record.failure_class, BypassFailureClass::DiskInodePressure);
            assert_eq!(record.disk_roots, ["/separate-build-volume/rch"]);
            RecoveryObservation::fixture(assess_recovery_probe_facts(
                &self.facts,
                Some(0.1),
                true,
                &self.config,
                &record,
            ))
        }

        async fn canary(&self, _worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            assert!(
                self.expect_canary,
                "partial disk evidence must not reach a canary"
            );
            CanaryOutcome::Passed
        }
    }

    #[tokio::test]
    async fn restarted_disk_canary_requires_the_failed_jobs_actual_filesystems() {
        for complete in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("bypasses.json");
            let mut before_restart = BypassRecordStore::with_path(path.clone());
            let endpoint = worker_config("disk-worker");
            let mut record = BypassRecord::new(
                "disk-worker",
                endpoint.host.clone(),
                endpoint.user.clone(),
                BypassFailureClass::DiskInodePressure,
                T0,
            );
            // This is a restart of the same endpoint's pending disk canary.
            // Unbound legacy records are separately required to start fresh.
            record
                .details
                .insert(RECOVERY_ENDPOINT.to_string(), recovery_endpoint(&endpoint));
            record.state = BypassState::RecoveredPendingCanary;
            record.auto_rejoin.required_consecutive_passes = 1;
            record.disk_roots = vec!["/separate-build-volume/rch".to_string()];
            before_restart.upsert(record).unwrap();

            let store = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
            let pool = pool_with(&["disk-worker"]).await;
            let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
            let config = BypassRecoveryConfig::default();
            let mut facts = facts_all_good();
            let measurement = facts.disk_roots[0].clone();
            facts.disk_roots = config
                .disk_roots
                .iter()
                .map(|root| {
                    let mut fact = measurement.clone();
                    fact.path.clone_from(root);
                    fact
                })
                .collect();
            if complete {
                let mut fact = measurement;
                fact.path = "/separate-build-volume/rch".to_string();
                facts.disk_roots.push(fact);
            }
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                DiskFactsProber {
                    facts,
                    config: config.clone(),
                    expect_canary: complete,
                },
                config,
            );
            service.reconcile_on_start().await;
            service.evaluate_once(T0 + 60_000).await;

            assert_eq!(worker.lifecycle().await.is_schedulable(), complete);
            let persisted = BypassRecordStore::load(&path);
            if complete {
                assert!(!persisted.contains("disk-worker"));
            } else {
                let remaining = persisted.get("disk-worker").unwrap();
                assert_eq!(remaining.state, BypassState::TemporaryBypass);
                assert_eq!(remaining.disk_roots, ["/separate-build-volume/rch"]);
                assert_eq!(remaining.consecutive_passes, 0);
            }
        }
    }

    #[tokio::test]
    async fn producer_advances_backoff_on_repeated_failures() {
        let pool = pool_with(&["css"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("css")).await.unwrap();

        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "first", T0).await;
        let after_first = store.lock().await.get("css").cloned().unwrap();
        record_worker_bypass(
            &store,
            &worker,
            BypassFailureClass::Ssh,
            "second",
            T0 + 1000,
        )
        .await;
        let after_second = store.lock().await.get("css").cloned().unwrap();

        assert_eq!(after_first.consecutive_failures, 1);
        assert_eq!(after_second.consecutive_failures, 2);
        assert!(after_second.backoff.current_ms > after_first.backoff.current_ms);
        // The first-failure timestamp is preserved across repeated failures.
        assert_eq!(
            after_first.first_failure_unix_ms,
            after_second.first_failure_unix_ms
        );
    }

    #[tokio::test]
    async fn disk_intent_is_not_acknowledged_until_its_record_reaches_storage() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let directory = tempfile::tempdir().unwrap();
        let blocked_parent = directory.path().join("state");
        std::fs::write(&blocked_parent, b"preserved obstruction").unwrap();
        let path = blocked_parent.join("bypasses.json");
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&path)));
        let pool = pool_with(&["disk-worker"]).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let roots = vec!["/build volume/rch".to_string()];
        let acknowledged = AtomicUsize::new(0);
        let result = record_worker_disk_bypass(
            &store,
            Some(&worker),
            "disk-worker",
            "incident-a",
            &roots,
            "disk full",
            T0,
            || {
                acknowledged.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(acknowledged.load(Ordering::SeqCst), 0);
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );

        // Preserve the obstructing file, then allow the same real persistence
        // path to succeed. Its in-memory dedupe entry is not a durable receipt.
        std::fs::rename(
            &blocked_parent,
            directory.path().join("obstruction-evidence"),
        )
        .unwrap();
        record_worker_disk_bypass(
            &store,
            Some(&worker),
            "disk-worker",
            "incident-a",
            &roots,
            "disk full",
            T0,
            || {
                acknowledged.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(acknowledged.load(Ordering::SeqCst), 1);
        let persisted = BypassRecordStore::load(&path);
        let record = persisted.get("disk-worker").unwrap();
        assert_eq!(record.consecutive_failures, 1);
        assert_eq!(record.disk_roots, roots);
    }

    #[tokio::test]
    async fn disk_intent_replay_deduplicates_older_incidents_after_a_new_failure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bypasses.json");
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(&path)));
        let pool = pool_with(&["disk-worker"]).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let result = record_worker_disk_bypass(
            &store,
            Some(&worker),
            "disk-worker",
            "incident-a",
            &["/build-volume/rch".to_string()],
            "disk full",
            T0,
            || Err(std::io::Error::other("interrupted history acknowledgment")),
        )
        .await;
        assert!(result.is_err());
        let reloaded = Arc::new(Mutex::new(BypassRecordStore::load(&path)));
        record_worker_disk_bypass(
            &reloaded,
            Some(&worker),
            "disk-worker",
            "incident-b",
            &["/target-volume/rch".to_string()],
            "disk full",
            T0 + 1,
            || Ok(()),
        )
        .await
        .unwrap();
        record_worker_disk_bypass(
            &reloaded,
            Some(&worker),
            "disk-worker",
            "incident-a",
            &["/build-volume/rch".to_string()],
            "disk full",
            T0,
            || Ok(()),
        )
        .await
        .unwrap();
        let persisted = BypassRecordStore::load(&path);
        let record = persisted.get("disk-worker").unwrap();
        assert_eq!(record.consecutive_failures, 2);
        assert_eq!(record.last_failure_unix_ms, T0 + 1);
        assert_eq!(
            record.disk_roots,
            ["/build-volume/rch", "/target-volume/rch"]
        );
    }

    #[tokio::test]
    async fn disk_recovery_waits_until_pending_completion_intent_is_acknowledged() {
        let directory = tempfile::tempdir().unwrap();
        let history = Arc::new(
            BuildHistory::new(10).with_persistence(directory.path().join("history.jsonl")),
        );
        let pool = pool_with(&["disk-worker"]).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let build = history
            .try_start_active_build_with_waiter(
                "project".into(),
                "disk-worker".into(),
                "cargo build".into(),
                12345,
                Some("disk-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable_with_disk_fault(
                build.id,
                "disk-worker",
                Some("disk-owner"),
                crate::history::BuildCompletion {
                    exit_code: 101,
                    duration_ms: Some(10),
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
                Some(vec!["/build-volume/rch".to_string()]),
                false,
            )
            .unwrap();
        let fault = history.pending_disk_fault(build.id).unwrap();
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(
            directory.path().join("bypasses.json"),
        )));
        assert!(
            record_worker_disk_bypass(
                &store,
                Some(&worker),
                "disk-worker",
                &fault.incident_id,
                &fault.roots,
                "disk full",
                T0,
                || Err(std::io::Error::other("acknowledgment interrupted")),
            )
            .await
            .is_err()
        );
        let mut expected = store.lock().await.get("disk-worker").unwrap().clone();
        expected.auto_rejoin.required_consecutive_passes = 1;
        store.lock().await.upsert(expected.clone()).unwrap();
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        )
        .with_history(history.clone());
        service.evaluate_once(T0 + 60_000).await;
        assert_eq!(store.lock().await.get("disk-worker"), Some(&expected));
        assert!(!worker.lifecycle().await.is_schedulable());

        record_worker_disk_bypass(
            &store,
            Some(&worker),
            "disk-worker",
            &fault.incident_id,
            &fault.roots,
            "disk full",
            T0,
            || history.acknowledge_disk_fault(build.id, &fault.incident_id),
        )
        .await
        .unwrap();
        service.evaluate_once(T0 + 60_000).await;
        assert!(worker.lifecycle().await.is_schedulable());
        assert!(!store.lock().await.contains("disk-worker"));
    }

    async fn owned_disk_fault_fixture(
        directory: &std::path::Path,
        worker: &WorkerState,
    ) -> (Arc<BuildHistory>, PendingDiskFault) {
        let history =
            Arc::new(BuildHistory::new(10).with_persistence(directory.join("history.jsonl")));
        let endpoint = worker.endpoint_snapshot().await;
        let id = endpoint.config.id.to_string();
        let build = history
            .try_start_active_build_with_waiter(
                "owned-disk-project".into(),
                id.clone(),
                "cargo build".into(),
                0,
                Some("owned-disk-wrapper".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(endpoint),
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable_with_disk_fault(
                build.id,
                &id,
                Some("owned-disk-wrapper"),
                crate::history::BuildCompletion {
                    exit_code: 101,
                    duration_ms: Some(10),
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
                Some(vec!["/admitted-volume/rch".into()]),
                false,
            )
            .unwrap()
            .unwrap();
        let fault = history.pending_disk_fault(build.id).unwrap();
        (history, fault)
    }

    #[tokio::test]
    async fn pending_disk_replay_defers_absent_workers_and_binds_reintroduction() {
        for matching in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let pool = pool_with(&["disk-worker"]).await;
            let id = WorkerId::new("disk-worker");
            let admitted = pool.get(&id).await.unwrap();
            let original = admitted.endpoint_snapshot().await.config;
            let (history, fault) = owned_disk_fault_fixture(directory.path(), &admitted).await;
            let store = Arc::new(Mutex::new(BypassRecordStore::with_path(
                directory.path().join("bypasses.json"),
            )));
            let service = BypassRecoveryService::new(
                pool.clone(),
                store.clone(),
                FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                BypassRecoveryConfig::default(),
            )
            .with_history(history.clone());
            assert!(pool.remove_worker(&id).await);
            let ownership_path = directory.path().join("history.ownership.json");
            let before = std::fs::read(&ownership_path).unwrap();
            assert!(
                !apply_owned_disk_fault(&store, None, &history, &fault)
                    .await
                    .unwrap()
            );
            assert!(
                !apply_owned_disk_fault(&store, Some(&admitted), &history, &fault)
                    .await
                    .unwrap(),
                "a lookup that raced removal must keep the absent obligation"
            );
            service.replay_pending_disk_faults().await;
            assert_eq!(
                history.pending_disk_fault(fault.build_id),
                Some(fault.clone())
            );
            assert_eq!(std::fs::read(&ownership_path).unwrap(), before);
            assert!(!store.lock().await.contains(id.as_str()));

            let mut replacement = original;
            if !matching {
                replacement.host = "replacement.example".into();
            }
            pool.add_worker(replacement).await;
            let worker = pool.get(&id).await.unwrap();
            service.replay_pending_disk_faults().await;
            assert!(history.pending_disk_fault(fault.build_id).is_none());
            if matching {
                let record = store.lock().await.get(id.as_str()).unwrap().clone();
                assert_eq!(record.disk_roots, fault.roots);
                assert!(history.unapplied_disk_fault(fault.build_id).is_none());
                assert!(!worker.lifecycle().await.is_schedulable());
            } else {
                assert!(!store.lock().await.contains(id.as_str()));
                assert!(worker.lifecycle().await.is_schedulable());
                assert_eq!(history.unapplied_disk_fault(fault.build_id), Some(fault));
                service.reconcile_on_start().await;
                assert!(worker.lifecycle().await.is_schedulable());
            }
        }
    }

    #[tokio::test]
    async fn acknowledged_disk_fault_snapshot_cannot_resurrect_quarantine() {
        let directory = tempfile::tempdir().unwrap();
        let pool = pool_with(&["disk-worker"]).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let (history, fault) = owned_disk_fault_fixture(directory.path(), &worker).await;
        let store = Arc::new(Mutex::new(BypassRecordStore::with_path(
            directory.path().join("bypasses.json"),
        )));
        apply_owned_disk_fault(&store, Some(&worker), &history, &fault)
            .await
            .unwrap();
        assert!(history.pending_disk_fault(fault.build_id).is_none());
        store.lock().await.remove("disk-worker").unwrap();
        worker.recover_to_canary().await.unwrap();
        worker.promote_from_canary().await.unwrap();
        // A background pass can hold this old snapshot while normal release
        // finishes publication and recovery retires the incident.
        assert!(
            apply_owned_disk_fault(&store, Some(&worker), &history, &fault)
                .await
                .unwrap()
        );
        assert!(!store.lock().await.contains("disk-worker"));
        assert!(worker.lifecycle().await.is_schedulable());
    }

    #[test]
    fn disk_fault_roots_preserve_remote_path_semantics_and_refuse_ambiguous_paths() {
        let roots = vec![
            "/worker's build volume/rch".to_string(),
            "C:/rch/builds".to_string(),
            "/worker's build volume/rch".to_string(),
        ];
        assert_eq!(validate_disk_fault_roots(&roots).unwrap().len(), 2);
        for root in [
            "",
            "relative/rch",
            "/build/../other",
            "/build/./rch",
            "/build//rch",
            "/build/rch/",
            "/build\nother",
        ] {
            assert!(
                validate_disk_fault_roots(&[root.to_string()]).is_err(),
                "{root:?}"
            );
        }
    }

    #[tokio::test]
    async fn disk_failure_upgrades_existing_bypass_and_cannot_be_forgotten_by_ssh_failure() {
        let pool = pool_with(&["disk-worker"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        for (index, class) in [
            BypassFailureClass::Ssh,
            BypassFailureClass::DiskInodePressure,
            BypassFailureClass::Ssh,
        ]
        .into_iter()
        .enumerate()
        {
            record_worker_bypass(
                &store,
                &worker,
                class,
                "observed failure",
                T0 + index as u64,
            )
            .await;
            let record = store.lock().await.get("disk-worker").cloned().unwrap();
            let expected = if index == 0 {
                BypassFailureClass::Ssh
            } else {
                BypassFailureClass::DiskInodePressure
            };
            assert_eq!(record.failure_class, expected);
            assert_eq!(record.reason_code, expected.incident_reason_code());
            assert_eq!(worker.lifecycle().await.bypass_cause, Some(expected));
            assert_eq!(worker.lifecycle().await.admin, AdminIntent::Active);
        }
    }

    struct FailingDuringRecovery {
        store: Arc<Mutex<BypassRecordStore>>,
        during_canary: bool,
    }

    struct RetargetingProber {
        during_canary: bool,
        restore_original: bool,
    }

    impl RetargetingProber {
        async fn retarget(&self, worker: &WorkerState) {
            let original = worker.config.read().await.clone();
            let mut replacement = original.clone();
            replacement.host = "replacement".into();
            assert!(worker.update_config(replacement).await);
            if self.restore_original {
                assert!(worker.update_config(original).await);
            }
        }
    }

    impl RecoveryProber for RetargetingProber {
        async fn probe(
            &self,
            worker: Arc<WorkerState>,
            _record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            if !self.during_canary {
                self.retarget(&worker).await;
            }
            RecoveryObservation::fixture(RecoveryProbe::all_ok())
        }

        async fn canary(&self, worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            assert!(self.during_canary);
            self.retarget(&worker).await;
            CanaryOutcome::Passed
        }
    }

    #[tokio::test]
    async fn stale_probe_and_canary_cannot_rejoin_after_retarget_even_when_endpoint_returns() {
        for during_canary in [false, true] {
            for restore_original in [false, true] {
                let pool = pool_with(&["stale"]).await;
                let store = store();
                let worker = pool.get(&WorkerId::new("stale")).await.unwrap();
                record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
                let mut initial = store.lock().await.get("stale").cloned().unwrap();
                initial.auto_rejoin.required_consecutive_passes = 1;
                initial.auto_rejoin.canary_required = during_canary;
                store.lock().await.upsert(initial).unwrap();
                let service = BypassRecoveryService::new(
                    pool.clone(),
                    store.clone(),
                    RetargetingProber {
                        during_canary,
                        restore_original,
                    },
                    BypassRecoveryConfig::default(),
                );
                // update_config needs the writer lock. This also catches any
                // accidental endpoint read guard held during network probing.
                tokio::time::timeout(Duration::from_secs(2), service.evaluate_once(T0 + 60_000))
                    .await
                    .unwrap();
                let current = store
                    .lock()
                    .await
                    .get("stale")
                    .cloned()
                    .expect("stale result cannot retire quarantine");
                assert_eq!(current.consecutive_passes, 0);
                assert_eq!(current.consecutive_failures, 0);
                assert_eq!(current.state, BypassState::TemporaryBypass);
                assert_eq!(current.backoff, BypassBackoff::initial());
                assert_eq!(current.next_probe_unix_ms, T0 + 60_000);
                assert_eq!(
                    worker.eligibility().await,
                    EligibilityState::TemporaryBypass
                );
                let persisted = BypassRecordStore::load(store.lock().await.path());
                assert_eq!(persisted.get("stale"), Some(&current));

                assert!(!worker.background_network_allowed().await);
                confirm_connection(&worker).await;
                let fresh = BypassRecoveryService::new(
                    pool,
                    store.clone(),
                    FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                    BypassRecoveryConfig::default(),
                );
                fresh.evaluate_once(T0 + 60_001).await;
                assert!(!store.lock().await.contains("stale"));
                assert!(worker.lifecycle().await.is_schedulable());
            }
        }
    }

    struct CanceledTrial(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for CanceledTrial {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct BlockingEndpointProber {
        started: Arc<tokio::sync::Notify>,
        canceled: Arc<std::sync::atomic::AtomicBool>,
        during_canary: bool,
    }

    impl RecoveryProber for BlockingEndpointProber {
        async fn probe(
            &self,
            worker: Arc<WorkerState>,
            record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            let config = worker.config.read().await.clone();
            if config.id.as_str() == "blocked" && config.host == "h" && !self.during_canary {
                let _trial = CanceledTrial(Arc::clone(&self.canceled));
                self.started.notify_one();
                return std::future::pending().await;
            }
            if config.host == "replacement" {
                assert_eq!(record.consecutive_passes, 0);
                assert_eq!(record.state, BypassState::TemporaryBypass);
                assert_eq!(record.backoff, BypassBackoff::initial());
            }
            RecoveryObservation::fixture(RecoveryProbe::all_ok())
        }

        async fn canary(&self, worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            let config = worker.config.read().await.clone();
            if config.id.as_str() == "blocked" && config.host == "h" && self.during_canary {
                let _trial = CanceledTrial(Arc::clone(&self.canceled));
                self.started.notify_one();
                return std::future::pending().await;
            }
            CanaryOutcome::Passed
        }
    }

    struct ConfirmationWhileBlockedProber {
        started: Notify,
        canceled: Arc<std::sync::atomic::AtomicBool>,
        blocked_probes: std::sync::atomic::AtomicUsize,
        healthy_probes: std::sync::atomic::AtomicUsize,
        healthy_canaries: std::sync::atomic::AtomicUsize,
    }

    impl RecoveryProber for ConfirmationWhileBlockedProber {
        async fn probe(
            &self,
            worker: Arc<WorkerState>,
            _record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            use std::sync::atomic::Ordering;

            if worker.config.read().await.id.as_str() == "blocked" {
                self.blocked_probes.fetch_add(1, Ordering::SeqCst);
                let _trial = CanceledTrial(Arc::clone(&self.canceled));
                self.started.notify_one();
                return std::future::pending().await;
            }
            self.healthy_probes.fetch_add(1, Ordering::SeqCst);
            RecoveryObservation::fixture(RecoveryProbe::all_ok())
        }

        async fn canary(&self, worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            assert_eq!(worker.config.read().await.id.as_str(), "healthy");
            self.healthy_canaries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CanaryOutcome::Passed
        }
    }

    #[tokio::test]
    async fn recovery_confirmation_skips_busy_detection_and_retries_its_current_evidence() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let bound = Duration::from_secs(5);
        let pool = pool_with(&["blocked", "healthy"]).await;
        let store = store();
        let blocked = pool.get(&WorkerId::new("blocked")).await.unwrap();
        blocked
            .set_status(rch_common::WorkerStatus::Unreachable)
            .await;
        blocked.open_circuit().await;
        let healthy = pool.get(&WorkerId::new("healthy")).await.unwrap();
        assert!(healthy.reserve_slots(1).await);
        record_worker_bypass(&store, &healthy, BypassFailureClass::Ssh, "down", T0).await;
        {
            let records = store.lock().await;
            let record = records.get("healthy").unwrap();
            assert_eq!(record.auto_rejoin.required_consecutive_passes, 2);
            assert!(record.auto_rejoin.canary_required);
            assert!(!records.contains("blocked"));
        }
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            ConfirmationWhileBlockedProber {
                started: Notify::new(),
                canceled: Arc::new(AtomicBool::new(false)),
                blocked_probes: AtomicUsize::new(0),
                healthy_probes: AtomicUsize::new(0),
                healthy_canaries: AtomicUsize::new(0),
            },
            BypassRecoveryConfig {
                check_interval: Duration::from_millis(20),
                ..Default::default()
            },
        );
        // Reload owns this same write lock while updating pooled connections
        // and the worker's other state. This worker has no persisted bypass,
        // so startup restoration completes before periodic detection sees it.
        let held_config = blocked.config.write().await;
        let task = service.clone().start();
        tokio::time::timeout(bound, async {
            while !healthy.lifecycle().await.is_schedulable() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("an unrelated reload must not block both healthy confirmations and the canary");
        assert_eq!(service.prober.healthy_probes.load(Ordering::SeqCst), 2);
        assert_eq!(service.prober.healthy_canaries.load(Ordering::SeqCst), 1);
        assert_eq!(service.prober.blocked_probes.load(Ordering::SeqCst), 0);
        assert_eq!(healthy.used_slots(), 1);
        assert!(!store.lock().await.contains("healthy"));
        assert!(!store.lock().await.contains("blocked"));
        assert_eq!(blocked.eligibility().await, EligibilityState::Unreachable);

        drop(held_config);
        tokio::time::timeout(bound, async {
            while !store.lock().await.contains("blocked") {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the next periodic scan must quarantine the previously busy worker");
        let record = store.lock().await.get("blocked").cloned().unwrap();
        assert_eq!(record.failure_class, BypassFailureClass::Ssh);
        assert_eq!(record.consecutive_failures, 1);
        assert_eq!(record.consecutive_passes, 0);
        assert_eq!(
            blocked.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn recovery_confirmation_progresses_independently_of_stalled_peer() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let bound = Duration::from_secs(5);
        for periodic in [true, false] {
            let pool = pool_with(&["blocked", "healthy"]).await;
            let store = store();
            let healthy = pool.get(&WorkerId::new("healthy")).await.unwrap();
            assert!(healthy.reserve_slots(1).await);
            for (id, failure) in [
                ("blocked", BypassFailureClass::ProcessObservation),
                ("healthy", BypassFailureClass::Ssh),
            ] {
                let worker = pool.get(&WorkerId::new(id)).await.unwrap();
                record_worker_bypass(&store, &worker, failure, "down", T0).await;
                let records = store.lock().await;
                let record = records.get(id).unwrap();
                assert_eq!(record.auto_rejoin.required_consecutive_passes, 2);
                assert!(record.auto_rejoin.canary_required);
            }
            let canceled = Arc::new(AtomicBool::new(false));
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                ConfirmationWhileBlockedProber {
                    started: Notify::new(),
                    canceled: canceled.clone(),
                    blocked_probes: AtomicUsize::new(0),
                    healthy_probes: AtomicUsize::new(0),
                    healthy_canaries: AtomicUsize::new(0),
                },
                BypassRecoveryConfig {
                    check_interval: if periodic {
                        Duration::from_millis(20)
                    } else {
                        Duration::from_secs(30)
                    },
                    ..Default::default()
                },
            );
            let task = if periodic {
                service.clone().start()
            } else {
                let service = service.clone();
                tokio::spawn(async move { service.evaluate_once(T0 + 60_000).await })
            };
            tokio::time::timeout(bound, service.prober.started.notified())
                .await
                .expect("the blocked worker must enter its original recovery trial");

            if !periodic {
                tokio::time::timeout(bound, async {
                    while store
                        .lock()
                        .await
                        .get("healthy")
                        .unwrap()
                        .consecutive_passes
                        != 1
                    {
                        tokio::task::yield_now().await;
                    }
                    service.evaluate_once(T0 + 90_000).await;
                })
                .await
                .expect(
                    "a second scan must confirm the healthy peer without joining the blocked trial",
                );
            }
            let recovered = tokio::time::timeout(bound, async {
                while !healthy.lifecycle().await.is_schedulable() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            assert!(
                recovered.is_ok(),
                "the healthy peer's second confirmation was blocked (periodic={periodic})"
            );
            assert!(!store.lock().await.contains("healthy"));
            assert!(store.lock().await.contains("blocked"));
            assert_eq!(service.prober.healthy_probes.load(Ordering::SeqCst), 2);
            assert_eq!(service.prober.healthy_canaries.load(Ordering::SeqCst), 1);
            assert_eq!(service.prober.blocked_probes.load(Ordering::SeqCst), 1);
            assert!(!canceled.load(Ordering::SeqCst));
            assert_eq!(
                healthy.used_slots(),
                1,
                "recovery preserves existing owners"
            );
            assert!(healthy.reserve_slots(1).await);

            task.abort();
            let _ = task.await;
            tokio::time::timeout(bound, async {
                loop {
                    let idle = service.flights.active.lock().unwrap().is_empty();
                    if idle && canceled.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("aborting the scan must drop its trials and per-worker leases");
            assert_eq!(
                service.probe_limit.available_permits(),
                MAX_CONCURRENT_RECOVERY_PROBES
            );

            // An aborted scan must not leave this worker permanently busy.
            canceled.store(false, Ordering::SeqCst);
            let retry_at = store
                .lock()
                .await
                .get("blocked")
                .unwrap()
                .next_probe_unix_ms;
            let retry = {
                let service = service.clone();
                tokio::spawn(async move { service.evaluate_once(retry_at).await })
            };
            tokio::time::timeout(bound, service.prober.started.notified())
                .await
                .expect("the canceled worker must admit a fresh trial");
            assert_eq!(service.prober.blocked_probes.load(Ordering::SeqCst), 2);
            retry.abort();
            let _ = retry.await;
            tokio::time::timeout(bound, async {
                while !canceled.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the retried probe must remain owned by its scan");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_confirmation_catch_up_scans_cannot_rearm_each_other() {
        let flights = Arc::new(RecoveryFlights::default());
        let old_a = flights.claim("a", true).unwrap();
        let old_b = flights.claim("b", true).unwrap();
        assert!(flights.claim("a", true).is_none());
        assert!(flights.claim("b", true).is_none());

        drop(old_a);
        tokio::time::timeout(Duration::from_secs(1), flights.ready.notified())
            .await
            .expect("external demand must wake after the first worker releases");
        let new_a = flights.claim("a", false).unwrap();
        assert!(flights.claim("b", false).is_none());

        drop(old_b);
        tokio::time::timeout(Duration::from_secs(1), flights.ready.notified())
            .await
            .expect("a catch-up must preserve the second worker's pending external demand");
        assert!(flights.claim("a", false).is_none());
        let new_b = flights.claim("b", false).unwrap();

        drop(new_a);
        drop(new_b);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), flights.ready.notified())
                .await
                .is_err(),
            "catch-up scans must not create another generation of demand"
        );
        assert!(flights.active.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_recovery_scans_share_one_trial_and_disable_cancels_it() {
        for during_canary in [false, true] {
            let pool = pool_with(&["blocked"]).await;
            let store = store();
            let worker = pool.get(&WorkerId::new("blocked")).await.unwrap();
            record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
            let mut record = store.lock().await.get("blocked").cloned().unwrap();
            record.auto_rejoin.required_consecutive_passes = 1;
            record.auto_rejoin.canary_required = during_canary;
            store.lock().await.upsert(record).unwrap();
            let started = Arc::new(tokio::sync::Notify::new());
            let canceled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                BlockingEndpointProber {
                    started: started.clone(),
                    canceled: canceled.clone(),
                    during_canary,
                },
                BypassRecoveryConfig::default(),
            );
            let task = {
                let service = service.clone();
                tokio::spawn(async move { service.evaluate_once(T0 + 60_000).await })
            };
            tokio::time::timeout(Duration::from_secs(1), started.notified())
                .await
                .expect("recovery must enter the blocked transport");
            tokio::time::timeout(Duration::from_secs(1), service.evaluate_once(T0 + 60_000))
                .await
                .expect("overlapping scan must not start a duplicate probe or canary");
            worker.disable(Some("operator maintenance".into())).await;
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("disable must cancel stalled recovery")
                .unwrap();
            assert!(canceled.load(std::sync::atomic::Ordering::SeqCst));
            assert!(store.lock().await.contains("blocked"));
            assert_eq!(worker.lifecycle().await.admin, AdminIntent::Disabled);
            assert!(!worker.lifecycle().await.is_schedulable());
        }
    }

    #[tokio::test]
    async fn unrelated_endpoint_reload_cannot_interrupt_a_canary_but_its_own_retarget_does() {
        let pool = pool_with(&["blocked", "unrelated"]).await;
        let store = store();
        let worker = pool.get(&WorkerId::new("blocked")).await.unwrap();
        record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
        let mut record = store.lock().await.get("blocked").cloned().unwrap();
        record.auto_rejoin.required_consecutive_passes = 1;
        record.auto_rejoin.canary_required = true;
        store.lock().await.upsert(record).unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let canceled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let service = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            BlockingEndpointProber {
                started: started.clone(),
                canceled: canceled.clone(),
                during_canary: true,
            },
            BypassRecoveryConfig::default(),
        );
        let mut task = {
            let service = service.clone();
            tokio::spawn(async move { service.evaluate_once(T0 + 60_000).await })
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .expect("canary must enter the blocked transport");

        let mut unrelated = worker_config("unrelated");
        unrelated.host = "unrelated-new-host".into();
        pool.add_worker(unrelated).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut task)
                .await
                .is_err(),
            "a global inventory wake must not cancel another worker's canary"
        );
        assert!(!canceled.load(std::sync::atomic::Ordering::SeqCst));
        assert!(worker.is_canary_pending().await);

        let mut replacement = worker_config("blocked");
        replacement.host = "replacement".into();
        pool.add_worker(replacement).await;
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the canary's own endpoint change must cancel immediately")
            .unwrap();
        assert!(canceled.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );

        confirm_connection(&worker).await;
        service.evaluate_once(T0 + 60_001).await;
        assert!(!store.lock().await.contains("blocked"));
        assert!(worker.lifecycle().await.is_schedulable());
    }

    // Paused time: on a loaded worker the healthy probe could not finish inside
    // a real 10 ms budget, so the test measured the host, not the scan.
    #[tokio::test(start_paused = true)]
    async fn stalled_recovery_releases_its_permit_within_the_total_probe_budget() {
        let pool = pool_with(&["blocked", "healthy"]).await;
        let store = store();
        for id in ["blocked", "healthy"] {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
            let mut record = store.lock().await.get(id).cloned().unwrap();
            record.auto_rejoin.required_consecutive_passes = 1;
            record.auto_rejoin.canary_required = false;
            store.lock().await.upsert(record).unwrap();
        }
        let canceled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let service = BypassRecoveryService::new(
            pool,
            store.clone(),
            BlockingEndpointProber {
                started: Arc::new(tokio::sync::Notify::new()),
                canceled: canceled.clone(),
                during_canary: false,
            },
            BypassRecoveryConfig {
                probe_timeout: Duration::from_millis(10),
                ..Default::default()
            },
        );
        tokio::time::timeout(Duration::from_secs(1), service.evaluate_once(T0 + 60_000))
            .await
            .expect("blackholed recovery may not hang the scan");
        assert!(canceled.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            service.probe_limit.available_permits(),
            MAX_CONCURRENT_RECOVERY_PROBES
        );
        let records = store.lock().await;
        assert!(!records.contains("healthy"));
        let blocked = records.get("blocked").unwrap();
        assert!(blocked.next_probe_unix_ms > T0 + 60_000);
        assert_eq!(blocked.consecutive_passes, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn process_observation_canary_has_its_own_bounded_busy_worker_budget() {
        let pool = pool_with(&["blocked"]).await;
        let worker = pool.get(&WorkerId::new("blocked")).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        let store = store();
        let endpoint = worker.endpoint_snapshot().await;
        record_process_observation_failure(&store, &worker, &endpoint, "job:1", T0)
            .await
            .unwrap();
        let mut record = store.lock().await.get("blocked").cloned().unwrap();
        record.auto_rejoin.required_consecutive_passes = 1;
        record.auto_rejoin.canary_required = true;
        store.lock().await.upsert(record).unwrap();
        let canceled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let config = BypassRecoveryConfig::default();
        let prober = SshRecoveryProber::new(
            Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            config.clone(),
        );
        let options = prober.ssh_options();
        assert_eq!(options.connect_timeout, BUSY_WORKER_CONTROL_TIMEOUT);
        assert_eq!(options.command_timeout, BUSY_WORKER_CONTROL_TIMEOUT);
        let service = BypassRecoveryService::new(
            pool,
            Arc::clone(&store),
            BlockingEndpointProber {
                started: Arc::new(tokio::sync::Notify::new()),
                canceled: Arc::clone(&canceled),
                during_canary: true,
            },
            config,
        );
        let started = tokio::time::Instant::now();
        service.evaluate_once(T0 + 60_000).await;
        let budget = BUSY_WORKER_CONTROL_TIMEOUT.saturating_mul(2);
        assert!((budget..=budget + Duration::from_secs(1)).contains(&started.elapsed()));
        assert!(canceled.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert_eq!(
            worker.used_slots(),
            1,
            "health work cannot retire the old owner"
        );
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(
            service.probe_limit.available_permits(),
            MAX_CONCURRENT_RECOVERY_PROBES
        );
    }

    #[tokio::test]
    async fn retarget_interrupts_stalled_network_and_other_workers_recover_concurrently() {
        for during_canary in [false, true] {
            let pool = pool_with(&["blocked", "healthy"]).await;
            let store = store();
            for id in ["blocked", "healthy"] {
                let worker = pool.get(&WorkerId::new(id)).await.unwrap();
                record_worker_bypass(&store, &worker, BypassFailureClass::Ssh, "down", T0).await;
                let mut record = store.lock().await.get(id).cloned().unwrap();
                record.auto_rejoin.required_consecutive_passes = 1;
                record.auto_rejoin.canary_required = during_canary;
                store.lock().await.upsert(record).unwrap();
            }
            let started = Arc::new(tokio::sync::Notify::new());
            let canceled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let service = BypassRecoveryService::new(
                pool.clone(),
                store.clone(),
                BlockingEndpointProber {
                    started: Arc::clone(&started),
                    canceled: Arc::clone(&canceled),
                    during_canary,
                },
                BypassRecoveryConfig {
                    check_interval: Duration::from_secs(3600),
                    ..Default::default()
                },
            );
            let task = service.start();
            let completed = tokio::time::timeout(Duration::from_secs(2), async {
                started.notified().await;
                // The blocked worker must not stall another worker's recovery.
                while store.lock().await.contains("healthy") {
                    tokio::task::yield_now().await;
                }
                let mut replacement = worker_config("blocked");
                replacement.host = "replacement".into();
                pool.add_worker(replacement).await;
                // The check interval is an hour; only the watch can cancel the
                // old network future and start recovery of the replacement now.
                let worker = pool.get(&WorkerId::new("blocked")).await.unwrap();
                assert!(!worker.background_network_allowed().await);
                confirm_connection(&worker).await;
                pool.notify_endpoint_change();
                while store.lock().await.contains("blocked")
                    || !worker.lifecycle().await.is_schedulable()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            task.abort();
            let _ = task.await;
            assert!(
                completed.is_ok(),
                "recovery remained blocked after endpoint change"
            );
            assert!(canceled.load(std::sync::atomic::Ordering::SeqCst));
            assert!(
                pool.get(&WorkerId::new("blocked"))
                    .await
                    .unwrap()
                    .lifecycle()
                    .await
                    .is_schedulable()
            );
        }
    }

    impl RecoveryProber for FailingDuringRecovery {
        async fn probe(
            &self,
            worker: Arc<WorkerState>,
            _record: BypassRecord,
            _deadline: Instant,
        ) -> RecoveryObservation {
            if !self.during_canary {
                record_worker_bypass(
                    &self.store,
                    &worker,
                    BypassFailureClass::DiskInodePressure,
                    "new disk failure during probe",
                    T0 + 60_001,
                )
                .await;
            }
            RecoveryObservation::fixture(RecoveryProbe::all_ok())
        }

        async fn canary(&self, worker: Arc<WorkerState>, _deadline: Instant) -> CanaryOutcome {
            assert!(self.during_canary);
            record_worker_bypass(
                &self.store,
                &worker,
                BypassFailureClass::DiskInodePressure,
                "new disk failure during canary",
                T0 + 60_001,
            )
            .await;
            CanaryOutcome::Passed
        }
    }

    #[tokio::test]
    async fn new_disk_failure_supersedes_an_in_flight_healthy_probe_or_canary() {
        for during_canary in [false, true] {
            let pool = pool_with(&["disk-worker"]).await;
            let store = store();
            let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
            record_worker_bypass(
                &store,
                &worker,
                BypassFailureClass::Ssh,
                "initial failure",
                T0,
            )
            .await;
            let mut initial = store.lock().await.get("disk-worker").cloned().unwrap();
            initial.auto_rejoin.required_consecutive_passes = 1;
            initial.auto_rejoin.canary_required = during_canary;
            store.lock().await.upsert(initial).unwrap();
            let service = BypassRecoveryService::new(
                pool,
                store.clone(),
                FailingDuringRecovery {
                    store: store.clone(),
                    during_canary,
                },
                BypassRecoveryConfig::default(),
            );

            service.evaluate_once(T0 + 60_000).await;

            let latest = store
                .lock()
                .await
                .get("disk-worker")
                .cloned()
                .expect("new failure must remain durable");
            assert_eq!(latest.last_failure_unix_ms, T0 + 60_001);
            assert_eq!(latest.failure_class, BypassFailureClass::DiskInodePressure);
            assert_eq!(latest.consecutive_passes, 0);
            assert_eq!(latest.state, BypassState::TemporaryBypass);
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
            assert_eq!(
                worker.lifecycle().await.bypass_cause,
                Some(BypassFailureClass::DiskInodePressure)
            );
            let persisted = BypassRecordStore::load(store.lock().await.path());
            assert_eq!(persisted.get("disk-worker"), Some(&latest));
        }
    }

    #[test]
    fn disk_recovery_requires_one_valid_measurement_for_every_configured_root() {
        let config = BypassRecoveryConfig::default();
        let mut facts = facts_all_good();
        assert!(!has_complete_disk_evidence(
            &ProbedFacts::default(),
            &config
        ));
        assert!(
            !has_complete_disk_evidence(&facts, &config),
            "one root is still missing"
        );
        for root in config.disk_roots.iter().skip(1) {
            let mut other = facts.disk_roots[0].clone();
            other.path.clone_from(root);
            facts.disk_roots.push(other);
        }
        assert!(has_complete_disk_evidence(&facts, &config));
        assert!(assess_probe_facts(&facts, Some(0.1), true, &config).fully_healthy());
        for (total, free) in [(0, 0), (GB, 2 * GB)] {
            let mut invalid = facts.clone();
            invalid.disk_roots[1].total_bytes = total;
            invalid.disk_roots[1].available_bytes = free;
            assert!(!has_complete_disk_evidence(&invalid, &config));
        }
        let mut duplicate = facts.clone();
        duplicate.disk_roots.push(facts.disk_roots[0].clone());
        assert!(!has_complete_disk_evidence(&duplicate, &config));
        facts.disk_roots[1].available_bytes = GB;
        assert!(has_complete_disk_evidence(&facts, &config));
        assert!(!assess_probe_facts(&facts, Some(0.1), true, &config).disk_ok);
    }

    #[tokio::test]
    async fn detect_bypasses_only_quarantines_active_unreachable_workers() {
        let pool = pool_with(&["healthy", "unreachable", "disabled"]).await;
        let store = store();

        // Mark one worker plainly unreachable (health circuit opened) and one
        // operator-disabled.
        pool.get(&WorkerId::new("unreachable"))
            .await
            .unwrap()
            .set_status(rch_common::WorkerStatus::Unreachable)
            .await;
        pool.get(&WorkerId::new("unreachable"))
            .await
            .unwrap()
            .open_circuit()
            .await;
        pool.get(&WorkerId::new("disabled"))
            .await
            .unwrap()
            .disable(Some("operator".to_string()))
            .await;

        let svc = BypassRecoveryService::new(
            pool.clone(),
            store.clone(),
            FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
            BypassRecoveryConfig::default(),
        );
        svc.detect_new_bypasses(T0).await;

        let s = store.lock().await;
        assert!(
            s.contains("unreachable"),
            "unreachable worker is quarantined"
        );
        assert!(!s.contains("healthy"), "healthy worker is left alone");
        assert!(
            !s.contains("disabled"),
            "operator-disabled worker is never auto-bypassed"
        );
        drop(s);

        assert_eq!(
            pool.get(&WorkerId::new("unreachable"))
                .await
                .unwrap()
                .eligibility()
                .await,
            EligibilityState::TemporaryBypass
        );

        // Idempotent: a second pass does not create a duplicate or reset the record.
        let before = store.lock().await.get("unreachable").cloned().unwrap();
        svc.detect_new_bypasses(T0 + 1000).await;
        let after = store.lock().await.get("unreachable").cloned().unwrap();
        assert_eq!(
            before, after,
            "re-detecting an already-recorded worker is a no-op"
        );
    }

    #[test]
    fn assess_facts_all_good_is_fully_healthy() {
        let probe = assess_probe_facts(
            &facts_all_good(),
            Some(0.5),
            true,
            &BypassRecoveryConfig::default(),
        );
        assert!(probe.fully_healthy(), "{:?}", probe.first_failure());
    }

    #[tokio::test]
    async fn retarget_awaiting_first_probe_does_not_create_a_new_bypass() {
        for old_endpoint_failed in [false, true] {
            let pool = pool_with(&["retarget-pending-health"]).await;
            let store = store();
            let worker = pool
                .get(&WorkerId::new("retarget-pending-health"))
                .await
                .unwrap();
            if old_endpoint_failed {
                worker
                    .set_status(rch_common::WorkerStatus::Unreachable)
                    .await;
                worker.open_circuit().await;
            }
            let svc = BypassRecoveryService::new(
                pool,
                store.clone(),
                FakeProber::new(vec![], RecoveryProbe::all_ok(), CanaryOutcome::Passed),
                BypassRecoveryConfig::default(),
            );
            // Even a detection pass queued while the old endpoint had an open
            // circuit must recheck after acquiring its publication guards.
            let held_store = store.lock().await;
            let detector = svc.clone();
            let pending = tokio::spawn(async move { detector.detect_new_bypasses(T0).await });
            tokio::task::yield_now().await;
            let mut replacement = worker.endpoint_snapshot().await.config;
            replacement.host = "replacement-awaiting-health".to_string();
            assert!(worker.update_config(replacement).await);
            drop(held_store);
            tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .expect("bypass detector must finish after reload")
                .unwrap();
            assert!(store.lock().await.get("retarget-pending-health").is_none());
            assert_eq!(worker.eligibility().await, EligibilityState::Unreachable);

            // A failed connection stays under the health monitor's sole
            // recovery clock even when the command circuit has opened.
            worker
                .record_transport_result(
                    false,
                    Duration::from_secs(30),
                    &rch_common::CircuitBreakerConfig::default(),
                )
                .await;
            worker
                .record_failure(Some("replacement authentication failed".to_string()))
                .await;
            worker.open_circuit().await;
            svc.detect_new_bypasses(T0 + 1).await;
            assert!(store.lock().await.get("retarget-pending-health").is_none());

            // Once transport is established, independent command/storage
            // incidents still enter their ordinary durable recovery workflow.
            confirm_connection(&worker).await;
            worker
                .record_failure(Some("No space left on device".to_string()))
                .await;
            svc.detect_new_bypasses(T0 + 2).await;
            let record = store
                .lock()
                .await
                .get("retarget-pending-health")
                .cloned()
                .unwrap();
            assert_eq!(record.host, "replacement-awaiting-health");
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
        }
    }

    #[test]
    fn assess_facts_empty_parse_is_unreachable() {
        let probe = assess_probe_facts(
            &ProbedFacts::default(),
            None,
            true,
            &BypassRecoveryConfig::default(),
        );
        assert!(!probe.ssh_ok);
        assert_eq!(probe.first_failure(), Some("ssh"));
    }

    #[test]
    fn assess_facts_missing_exact_path_binary_fails_binary_and_protocol() {
        let mut f = facts_all_good();
        f.worker = None; // exact-path rch-wkr never reported a version
        let probe = assess_probe_facts(&f, Some(0.1), true, &BypassRecoveryConfig::default());
        assert!(probe.ssh_ok);
        assert!(!probe.worker_binary_ok);
        assert!(!probe.protocol_ok);
        assert!(!probe.fully_healthy());
    }

    #[test]
    fn assess_facts_missing_cargo_or_required_target_fails_toolchain() {
        let mut no_cargo = facts_all_good();
        no_cargo.rust.rustc_version = None;
        assert!(
            !assess_probe_facts(&no_cargo, Some(0.1), true, &BypassRecoveryConfig::default())
                .toolchain_ok
        );

        let mut no_wasm = facts_all_good();
        no_wasm.rust.targets = vec!["x86_64-unknown-linux-gnu".to_string()];
        let needs_wasm = BypassRecoveryConfig {
            required_targets: vec!["wasm32-unknown-unknown".to_string()],
            ..BypassRecoveryConfig::default()
        };
        assert!(!assess_probe_facts(&no_wasm, Some(0.1), true, &needs_wasm).toolchain_ok);
        // ...but the all-good facts DO have the wasm target.
        assert!(assess_probe_facts(&facts_all_good(), Some(0.1), true, &needs_wasm).toolchain_ok);
    }

    #[test]
    fn assess_facts_low_disk_or_inodes_fails_disk() {
        let mut low_bytes = facts_all_good();
        low_bytes.disk_roots[0].available_bytes = GB; // 1 GiB < 5 GiB floor
        assert!(
            !assess_probe_facts(
                &low_bytes,
                Some(0.1),
                true,
                &BypassRecoveryConfig::default()
            )
            .disk_ok
        );

        let mut low_inodes = facts_all_good();
        low_inodes.disk_roots[0].available_inodes = 5; // < 10_000 floor
        assert!(
            !assess_probe_facts(
                &low_inodes,
                Some(0.1),
                true,
                &BypassRecoveryConfig::default()
            )
            .disk_ok
        );
    }

    /// Two workers had a tmpfs `/tmp` that admission accepted and recovery did
    /// not, so a cancelled build kept them out of the pool for good.
    #[test]
    fn a_small_tmp_beside_the_build_disk_needs_only_admissions_floor() {
        let config = BypassRecoveryConfig::default();
        let mut facts = facts_all_good();
        let mut set = |tmp_kb: u64, build_kb: u64| {
            facts.disk_roots = parse_capability_probe(&format!(
                "RCH_FACT os=linux\n\
                 RCH_FACT disk=/tmp;16039144;{tmp_kb};744821;1048576\n\
                 RCH_FACT disk=/tmp/rch;16039144;{tmp_kb};744821;1048576\n\
                 RCH_FACT disk=/data/tmp/rch;629735424;{build_kb};21846647;39438480\n"
            ))
            .disk_roots;
            facts.clone()
        };
        const GIB_KB: u64 = 1024 * 1024;
        let measured = set(4_976_344, 49_900_096);
        let too_small = set(2 * GIB_KB - 1, 49_900_096);
        let build_disk_full = set(4_976_344, 5 * GIB_KB - 1);

        let ok = |facts: &ProbedFacts| assess_probe_facts(facts, Some(0.1), true, &config).disk_ok;
        assert!(ok(&measured));
        assert!(!ok(&too_small), "admission's own /tmp floor still applies");
        assert!(!ok(&build_disk_full), "the build disk keeps its full floor");

        // Without a root outside /tmp, the builds may be in /tmp.
        let mut only_tmp = measured.clone();
        only_tmp.disk_roots.truncate(2);
        assert!(!ok(&only_tmp));

        let rejoins = |class, named_roots: &[&str]| {
            let mut record = BypassRecord::new("w", "h", "u", class, T0);
            record.disk_roots = named_roots.iter().map(|root| root.to_string()).collect();
            assess_recovery_probe_facts(&measured, Some(0.1), true, &config, &record).disk_ok
        };
        assert!(rejoins(BypassFailureClass::ProcessObservation, &[]));
        assert!(rejoins(
            BypassFailureClass::DiskInodePressure,
            &["/data/tmp/rch"]
        ));
        // A build ran out of space in /tmp, or did not say where.
        assert!(!rejoins(BypassFailureClass::DiskInodePressure, &["/tmp"]));
        assert!(!rejoins(BypassFailureClass::DiskInodePressure, &[]));
        assert!(!rejoins(BypassFailureClass::Ssh, &["/tmp/build"]));
    }

    #[test]
    fn assess_facts_no_probed_roots_does_not_trap_disk() {
        let mut f = facts_all_good();
        f.disk_roots.clear();
        assert!(
            assess_probe_facts(&f, Some(0.1), true, &BypassRecoveryConfig::default()).disk_ok,
            "an unmeasurable disk dimension must not trap a reachable worker"
        );
    }

    #[test]
    fn assess_windows_disk_without_unix_inode_counts_preserves_byte_floor() {
        // The real wsurf Git Bash probe reports bytes but `-` for free inodes.
        // Exercise parsing as well as admission so a healthy native worker can
        // recover, while missing/low byte capacity still refuses recovery.
        let config = BypassRecoveryConfig::default();
        for (available_kb, expected) in [("67108864", true), ("1048576", false), ("-", false)] {
            let facts = parse_capability_probe(&format!(
                "RCH_FACT os=mingw64_nt-10.0-26200\n\
                 RCH_FACT disk=/tmp;498499580;{available_kb};-\n"
            ));
            assert_eq!(facts.os.as_deref(), Some("windows"));
            assert_eq!(facts.disk_roots.len(), 1);
            assert_eq!(facts.disk_roots[0].available_inodes, 0);
            assert_eq!(
                assess_probe_facts(&facts, None, true, &config).disk_ok,
                expected,
                "available_kb={available_kb}"
            );
        }
    }

    #[test]
    fn assess_non_windows_disk_still_requires_free_inodes() {
        let config = BypassRecoveryConfig::default();
        for os in ["linux", "darwin", "unknown"] {
            for (inodes, expected) in [("-", false), ("0", false), ("9999", false), ("10000", true)]
            {
                let facts = parse_capability_probe(&format!(
                    "RCH_FACT os={os}\n\
                     RCH_FACT disk=/tmp;498499580;67108864;{inodes}\n"
                ));
                assert_eq!(
                    assess_probe_facts(&facts, None, true, &config).disk_ok,
                    expected,
                    "os={os}, inodes={inodes}"
                );
            }
        }
    }

    #[test]
    fn assess_disk_without_an_inode_pool_recovers_on_free_bytes() {
        // btrfs reports 0 for every `df -Pi` column (#126). Free bytes decide
        // its recovery, while a fixed pool with the same zero free inodes,
        // or with too few, still refuses it.
        let config = BypassRecoveryConfig::default();
        for os in ["linux", "darwin", "unknown"] {
            for (available_kb, inodes, expected) in [
                ("1616000000", "0;0", true),
                ("1048576", "0;0", false),
                ("1616000000", "-;-", true),
                ("1616000000", "0;6553600", false),
                ("1616000000", "9999;6553600", false),
                ("1616000000", "10000;6553600", true),
                // `df -Pi` failed: an unmeasured zero is not evidence of a
                // dynamic pool.
                ("1616000000", ";", false),
            ] {
                let facts = parse_capability_probe(&format!(
                    "RCH_FACT os={os}\n\
                     RCH_FACT disk=/data/tmp;1953125000;{available_kb};{inodes}\n"
                ));
                assert_eq!(facts.disk_roots.len(), 1);
                assert_eq!(
                    assess_probe_facts(&facts, None, true, &config).disk_ok,
                    expected,
                    "os={os}, available_kb={available_kb}, inodes={inodes}"
                );
            }
        }
    }

    #[test]
    fn disk_quarantine_without_an_inode_pool_recovers_once_bytes_are_free() {
        let config = BypassRecoveryConfig::default();
        let mut record = BypassRecord::new(
            "btrfs-worker",
            "h",
            "u",
            BypassFailureClass::DiskInodePressure,
            T0,
        );
        record.disk_roots = vec!["/data/projects".to_string()];
        let mut facts = facts_all_good();
        facts.disk_roots = recovery_disk_config(&config, &record)
            .disk_roots
            .into_iter()
            .map(|path| rch_common::DiskRootFacts {
                path,
                total_bytes: 1862 * GB,
                available_bytes: 1541 * GB,
                available_inodes: 0,
                total_inodes: Some(0),
            })
            .collect();
        assert!(
            assess_recovery_probe_facts(&facts, Some(0.1), true, &config, &record).fully_healthy()
        );

        // The same zero free inodes in a fixed pool keep the quarantine.
        for root in &mut facts.disk_roots {
            root.total_inodes = Some(6_553_600);
        }
        let probe = assess_recovery_probe_facts(&facts, Some(0.1), true, &config, &record);
        assert!(!probe.disk_ok);
        assert!(!probe.fully_healthy());
    }

    #[test]
    fn assess_facts_high_load_fails_but_unknown_load_is_lenient() {
        assert!(
            !assess_probe_facts(
                &facts_all_good(),
                Some(99.0),
                true,
                &BypassRecoveryConfig::default()
            )
            .load_ok
        );
        assert!(
            assess_probe_facts(
                &facts_all_good(),
                None,
                true,
                &BypassRecoveryConfig::default()
            )
            .load_ok
        );
    }

    #[test]
    fn assess_facts_stale_telemetry_fails_telemetry() {
        let probe = assess_probe_facts(
            &facts_all_good(),
            Some(0.1),
            false,
            &BypassRecoveryConfig::default(),
        );
        assert!(!probe.telemetry_ok);
        assert!(!probe.fully_healthy());
    }

    #[test]
    fn recovery_component_inventory_preserves_every_required_verdict() {
        let config = BypassRecoveryConfig {
            min_protocol: 1,
            required_targets: vec!["wasm32-unknown-unknown".into()],
            required_toolchains: vec!["nightly-2026-05-22".into()],
            disk_roots: vec!["/tmp".into()],
            ..BypassRecoveryConfig::default()
        };
        for violation in 0..=10 {
            let mut facts = facts_all_good();
            facts.rust.components = vec!["nightly-2026-05-22:clippy".into()];
            let mut record = BypassRecord::new("worker", "h", "u", BypassFailureClass::Ssh, T0);
            let mut load = Some(0.1);
            let mut telemetry = true;
            match violation {
                0 => {}
                1 => facts.worker = None,
                2 => facts.worker.as_mut().unwrap().protocol_version = 0,
                3 => facts.rust.rustc_version = None,
                4 => facts.rust.targets.clear(),
                5 => facts.rust.toolchains.clear(),
                6 => facts.disk_roots[0].available_bytes = 0,
                7 => load = Some(config.max_load_per_core + 1.0),
                8 => telemetry = false,
                9 => record.failure_class = BypassFailureClass::ProcessObservation,
                _ => {
                    facts.os = None;
                    facts.arch = None;
                    facts.probed_user = None;
                }
            }
            let full = assess_recovery_probe_facts(&facts, load, telemetry, &config, &record);
            facts.rust.components.clear();
            let recovery = assess_recovery_probe_facts(&facts, load, telemetry, &config, &record);
            assert_eq!(recovery, full, "required verdict changed: {violation}");
            assert_eq!(recovery.fully_healthy(), violation == 0, "{violation}");
        }
    }

    #[test]
    fn parse_load_per_core_divides_loadavg_by_cores() {
        let out = "incidental noise\nRCH_FACT loadavg1=2.0\nRCH_FACT nproc=4\nRCH_FACT os=linux\n";
        assert_eq!(SshRecoveryProber::parse_load_per_core(out), Some(0.5));
        // Missing nproc or empty -> unmeasurable.
        assert_eq!(
            SshRecoveryProber::parse_load_per_core("RCH_FACT loadavg1=2.0\n"),
            None
        );
        assert_eq!(SshRecoveryProber::parse_load_per_core(""), None);
    }

    /// #116: the recovery probe resolves `rch-wkr` through the worker's own
    /// `$HOME`, never a guessed `/home/<user>`, for every Unix user and OS
    /// (macOS homes are `/Users/<user>`, root's is `/var/root`).
    #[test]
    fn recovery_probe_resolves_worker_binary_under_the_real_home() {
        let prober = SshRecoveryProber::new(
            Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            BypassRecoveryConfig::default(),
        );
        for (user, os) in [("ubuntu", None), ("root", None), ("alice", Some("darwin"))] {
            let mut worker = worker_config("unix");
            worker.user = user.to_string();
            worker.tags = os.map(rch_common::os_tag).into_iter().collect();
            let spec = prober.probe_spec(&worker);
            assert_eq!(
                spec.rch_wkr_paths,
                ["/usr/local/bin/rch-wkr", "~/.local/bin/rch-wkr"],
                "{user} {os:?}"
            );
            let script = build_capability_probe_script(&spec);
            assert!(!script.contains("/home/"), "{user}: {script}");
            assert!(!script.contains("/root/"), "{user}: {script}");
            assert!(!spec.rust_components);
            assert!(!script.contains("component list --installed --toolchain"));
            assert!(script.contains("toolchain list"));
            assert!(script.contains("target list --installed"));
        }
    }

    /// #116: the appended load probe must end on a zero status even where
    /// `nproc` (macOS) or every tool is missing. openssh turns a remote exit
    /// status of 127 into an error and drops the stdout, which made every
    /// recovery probe of a macOS worker read as an SSH failure.
    #[cfg(unix)]
    #[test]
    fn load_probe_exits_zero_without_nproc_or_any_tool() {
        let empty = tempfile::tempdir().unwrap();
        let only_awk = tempfile::tempdir().unwrap();
        let awk = ["/usr/bin/awk", "/bin/awk"]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists())
            .expect("awk on the test host");
        std::os::unix::fs::symlink(awk, only_awk.path().join("awk")).unwrap();
        for path in [empty.path(), only_awk.path()] {
            let script = format!("set -u; P='{FACT_PREFIX}';{LOAD_PROBE_SCRIPT}");
            let output = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&script)
                .env_clear()
                .env("PATH", path)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(0),
                "PATH={}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!stdout.contains("nproc="), "{stdout}");
            if cfg!(target_os = "linux") && path == only_awk.path() {
                assert!(stdout.contains("loadavg1="), "{stdout}");
            }
        }
    }

    /// #116: on macOS/BSD the load facts come from `sysctl`, whose
    /// `vm.loadavg` output is `{ 1m 5m 15m }`. The procfs source is pointed at
    /// a missing file so the fallback is exercised on any test host, and a
    /// shell function stands in for `sysctl` with real macOS output (a function,
    /// not a freshly written executable, so no exec can race the write).
    #[cfg(unix)]
    #[test]
    fn load_probe_reads_darwin_sysctl_when_procfs_and_nproc_are_absent() {
        let bin = tempfile::tempdir().unwrap();
        let awk = ["/usr/bin/awk", "/bin/awk"]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists())
            .expect("awk on the test host");
        std::os::unix::fs::symlink(awk, bin.path().join("awk")).unwrap();
        let sysctl = "sysctl() { case \"$2\" in vm.loadavg) echo '{ 4.18 4.02 3.91 }' ;; \
                      hw.ncpu) echo 8 ;; *) return 1 ;; esac; };";
        let probe = LOAD_PROBE_SCRIPT.replace("/proc/loadavg", "/nonexistent/rch-loadavg");
        assert_ne!(
            probe, LOAD_PROBE_SCRIPT,
            "the procfs source must be redirected"
        );
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("set -u; P='{FACT_PREFIX}'; {sysctl}{probe}"))
            .env_clear()
            .env("PATH", bin.path())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("RCH_FACT loadavg1=4.18\n"), "{stdout}");
        assert!(stdout.contains("RCH_FACT nproc=8\n"), "{stdout}");
        assert_eq!(
            SshRecoveryProber::parse_load_per_core(&stdout),
            Some(4.18 / 8.0)
        );
    }

    #[test]
    fn recovery_probe_uses_declared_windows_worker_binary_path() {
        let prober = SshRecoveryProber::new(
            Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            BypassRecoveryConfig::default(),
        );
        let mut worker = worker_config("wsurf");
        worker.user = "jeffr".to_string();
        worker.tags = vec![rch_common::os_tag("windows")];

        let spec = prober.probe_spec(&worker);

        assert_eq!(
            spec.rch_wkr_paths,
            ["/c/Users/jeffr/.local/bin/rch-wkr.exe"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_telemetry_preserves_the_original_monotonic_age() {
        use rch_telemetry::protocol::{TelemetrySource, WorkerTelemetry};

        let worker = WorkerState::new(worker_config("original-telemetry-age"));
        let endpoint = worker.endpoint_snapshot().await;
        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let prober = SshRecoveryProber::new(telemetry.clone(), BypassRecoveryConfig::default());
        let sample: WorkerTelemetry = serde_json::from_value(serde_json::json!({
            "version": 1,
            "worker_id": "original-telemetry-age",
            "timestamp": Utc::now(),
            "collection_duration_ms": 1,
            "cpu": {
                "timestamp": Utc::now(), "overall_percent": 10.0,
                "per_core_percent": [10.0], "num_cores": 1,
                "load_average": { "one_min": 0.1, "five_min": 0.1,
                    "fifteen_min": 0.1, "running_processes": 1, "total_processes": 10 }
            },
            "memory": {
                "timestamp": Utc::now(), "total_gb": 32.0, "available_gb": 24.0,
                "used_percent": 25.0, "pressure_score": 25.0,
                "swap_used_gb": 0.0, "dirty_mb": 0.0
            }
        }))
        .unwrap();
        telemetry.ingest_for_endpoint(sample.clone(), TelemetrySource::SshPoll, &endpoint);
        let expiry = prober
            .telemetry_evidence_until(&endpoint, Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let observation = RecoveryObservation {
            probe: RecoveryProbe::all_ok(),
            telemetry_valid_until: Some(expiry),
        };
        tokio::time::advance(Duration::from_secs(119)).await;
        assert!(prober.telemetry_fresh(&endpoint));
        assert!(observation.current());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!prober.telemetry_fresh(&endpoint));
        assert!(!observation.current());
        telemetry.ingest_for_endpoint(sample, TelemetrySource::SshPoll, &endpoint);
        assert!(prober.telemetry_fresh(&endpoint));
        assert!(
            !observation.current(),
            "a later telemetry sample cannot silently renew an in-flight trial's proof"
        );
    }

    #[tokio::test]
    async fn recovery_freshness_requires_replacement_endpoint_evidence() {
        use rch_telemetry::protocol::{TelemetrySource, WorkerTelemetry};

        let worker = WorkerState::new(worker_config("retarget-telemetry"));
        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let prober = SshRecoveryProber::new(telemetry.clone(), BypassRecoveryConfig::default());
        let sample: WorkerTelemetry = serde_json::from_value(serde_json::json!({
            "version": 1,
            "worker_id": "retarget-telemetry",
            "timestamp": Utc::now(),
            "collection_duration_ms": 1,
            "cpu": {
                "timestamp": Utc::now(), "overall_percent": 10.0,
                "per_core_percent": [10.0], "num_cores": 1,
                "load_average": { "one_min": 0.1, "five_min": 0.1,
                    "fifteen_min": 0.1, "running_processes": 1, "total_processes": 10 }
            },
            "memory": {
                "timestamp": Utc::now(), "total_gb": 32.0, "available_gb": 24.0,
                "used_percent": 25.0, "pressure_score": 25.0,
                "swap_used_gb": 0.0, "dirty_mb": 0.0
            }
        }))
        .unwrap();
        let before = worker.endpoint_snapshot().await;
        telemetry.ingest_for_endpoint(sample.clone(), TelemetrySource::SshPoll, &before);
        assert!(prober.telemetry_fresh(&before));

        let mut replacement = before.config.clone();
        replacement.host = "replacement.host".to_string();
        assert!(worker.update_config(replacement).await);
        let current = worker.endpoint_snapshot().await;
        assert!(!prober.telemetry_fresh(&current));
        telemetry.ingest(sample.clone(), TelemetrySource::Piggyback);
        assert!(!prober.telemetry_fresh(&current));

        telemetry.ingest_for_endpoint(sample, TelemetrySource::SshPoll, &current);
        assert!(prober.telemetry_fresh(&current));
        assert!(worker.update_config(before.config).await);
        assert!(
            !prober.telemetry_fresh(&worker.endpoint_snapshot().await),
            "returning to the original host still requires a new observation"
        );
    }

    #[test]
    fn recovery_telemetry_gap_is_expected_only_for_declared_windows_workers() {
        let mut windows = worker_config("wsurf");
        windows.tags = vec![rch_common::os_tag("windows")];
        assert!(recovery_telemetry_ok(&windows, false));

        let linux = worker_config("linux-worker");
        assert!(!recovery_telemetry_ok(&linux, false));
        assert!(recovery_telemetry_ok(&linux, true));
    }

    #[tokio::test]
    async fn bypass_records_take_the_configured_backoff_and_rejoin_policy() {
        let policy = BypassPolicy {
            initial_backoff: BypassBackoff {
                current_ms: 45_000,
                attempts: 0,
                max_ms: 600_000,
            },
            auto_rejoin: AutoRejoinCriteria {
                required_consecutive_passes: 3,
                canary_required: false,
            },
        };
        let store = store();
        {
            let mut guard = store.lock().await;
            *guard = guard.clone().with_policy(policy);
        }
        let pool = pool_with(&["policy-ssh", "policy-disk"]).await;
        let ssh = pool.get(&WorkerId::new("policy-ssh")).await.unwrap();
        record_worker_bypass(&store, &ssh, BypassFailureClass::Ssh, "down", T0).await;
        let disk = pool.get(&WorkerId::new("policy-disk")).await.unwrap();
        record_worker_disk_bypass(
            &store,
            Some(&disk),
            "policy-disk",
            "incident-a",
            &["/build volume/rch".to_string()],
            "disk full",
            T0,
            || Ok(()),
        )
        .await
        .unwrap();
        let guard = store.lock().await;
        for id in ["policy-ssh", "policy-disk"] {
            let record = guard.get(id).unwrap();
            assert_eq!(record.backoff, policy.initial_backoff, "{id}");
            assert_eq!(record.auto_rejoin, policy.auto_rejoin, "{id}");
            assert_eq!(record.next_probe_unix_ms, T0 + 45_000, "{id}");
        }

        // A record re-armed for a new endpoint restarts from the configured backoff.
        let config = ssh.config.read().await.clone();
        let mut moved = guard.get("policy-ssh").unwrap().clone();
        moved.host = "elsewhere".to_string();
        moved.backoff = moved.backoff.advanced().advanced();
        assert!(rebind_recovery(&mut moved, &config, T0 + 5, policy));
        assert_eq!(moved.backoff, policy.initial_backoff);

        // Timed-disable recovery keeps its floor: a full streak and a canary.
        let timed = recovery_after_timed_disable(None, &config, T0, policy);
        assert_eq!(timed.backoff, policy.initial_backoff);
        assert_eq!(timed.auto_rejoin.required_consecutive_passes, 3);
        assert!(timed.auto_rejoin.canary_required);
    }

    #[test]
    fn worker_bypass_entry_records_remediation_incident_metric() {
        let metrics = remediation::init_global(
            remediation::RemediationMetrics::new().expect("remediation metrics"),
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = BypassRecordStore::load(dir.path().join("bypass.json"));
        let mut lifecycle = crate::workers::WorkerLifecycle::default();
        let cfg = worker_config("incident-worker");

        let before = metrics.incident_count(
            IncidentEventType::WorkerLifecycle,
            BypassFailureClass::WorkerBinary.incident_reason_code(),
            IncidentSource::Daemon,
        );

        record_worker_bypass_locked(
            &mut store,
            &mut lifecycle,
            &cfg,
            BypassFailureClass::WorkerBinary,
            "rch-wkr binary missing".to_string(),
            1_700_000_000_000,
        );

        assert_eq!(
            metrics.incident_count(
                IncidentEventType::WorkerLifecycle,
                BypassFailureClass::WorkerBinary.incident_reason_code(),
                IncidentSource::Daemon,
            ),
            before + 1,
            "entering worker bypass must record a daemon WorkerLifecycle incident"
        );
    }
}
