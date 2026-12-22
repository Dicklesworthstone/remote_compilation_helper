//! Live load qualification backed by daemon-issued scheduler receipts (`bd-tx1bf`).
//!
//! `POST /self-test/load-canary` routes each planned load canary through `rchd`'s
//! real scheduler, capacity queue, and durable `BuildHistory`, returning a
//! correlated [`rch_common::storm_control::LoadCanaryReceipt`]. The remote
//! command is a toolchain probe. It builds and retrieves no artifacts. Only
//! when every planned probe has a unique grant and confirmed release are the
//! outcomes fed into [`rch_common::storm_control::build_live_storm_run`] and
//! gated by [`rch_common::storm_control::check_all_invariants`].
//!
//! If any job lacks a valid scheduler receipt (for example, an older daemon
//! without `/self-test/load-canary`, a transport drop, or duplicate build IDs),
//! the run stays `qualified: false` (`load_scheduler_evidence_unavailable`) and
//! never fabricates scheduler evidence from legacy `/self-test/run` history.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use rch_common::storm_control::{
    DEFAULT_LIVE_FAIRNESS_TOLERANCE, DEFAULT_LIVE_MAX_FALLBACK_RATIO, InvariantReport,
    LOAD_REPORT_SCHEMA_VERSION, LOAD_SCOPE, LiveDisposition, LoadCanaryReceipt, StormConfig,
    StormRun, StormWorker, WorkerEligibility, all_passed, build_live_storm_run,
    check_all_invariants,
};
use rch_common::{ApiError, ApiResponse, ErrorCode};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::status_types::{DaemonFullStatusResponse, WorkerStatusFromApi, extract_json_body};
#[cfg(test)]
use crate::status_types::{SelfTestResultRecordFromApi, SelfTestRunResponseFromApi};
use crate::ui::context::OutputContext;

use super::{send_daemon_command, urlencoding_encode};

const LOAD_BEAD_ID: &str = "bd-session-history-remediation-ocv9i.10.4";
const DEFAULT_CONCURRENCY: usize = 8;
const DEFAULT_WAVES: usize = 3;
const MAX_CONCURRENCY: usize = 64;
const MAX_JOBS: usize = 1024;
const MISSING_SCHEDULER_EVIDENCE: &str = "load_scheduler_evidence_unavailable";
const INCOMPLETE_PROBES: &str = "load_probes_incomplete";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LoadJobSpec {
    /// Client correlation wrapper ID (`rchw-load-…`).
    submission_id: String,
    /// Target worker label (only pinned on daemon request when `--worker` was passed).
    requested_worker: String,
    /// Explicit `--worker` pin forwarded to `POST /self-test/load-canary`; `None`
    /// lets the daemon scheduler balance freely across the fleet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pinned_worker: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LoadState {
    CanaryPassed,
    CanaryFailed,
    Refused,
    Cancelled,
    Unknown,
    /// The observer was cancelled; this does NOT prove remote cancellation.
    ObserverCancelled,
    /// The client refused to issue the request, before daemon admission.
    ClientRefused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LoadOutcome {
    submission_id: String,
    requested_worker: String,
    state: LoadState,
    /// Whether the client attempted the request, not whether the daemon got it.
    request_attempted: bool,
    /// Diagnostic history namespace. Never copied into `remote_job_id`.
    self_test_history_id: Option<String>,
    reported_worker: Option<String>,
    reported_canary_passed: Option<bool>,
    reported_remote_time_ms: Option<u64>,
    reported_local_hash: Option<String>,
    reported_remote_hash: Option<String>,
    /// Time from swarm start through this reply, including client concurrency
    /// waits. Scheduler queue time is reported separately by the daemon.
    client_elapsed_ms: Option<u64>,
    /// Daemon-attested scheduler admission fields (populated ONLY from a
    /// validated `LoadCanaryReceipt`, never fabricated from legacy history).
    remote_job_id: Option<u64>,
    selected_worker: Option<String>,
    admitted_slots: Option<u32>,
    queue_depth: Option<u32>,
    queue_wait_ms: Option<u64>,
    artifact_verified_for_admitted_job: Option<bool>,
    local_fallback_executed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheduler_receipt: Option<LoadCanaryReceipt>,
    reason_code: String,
    detail: Option<String>,
}

impl LoadOutcome {
    fn unobserved(spec: &LoadJobSpec, state: LoadState, reason: &str, detail: String) -> Self {
        Self {
            submission_id: spec.submission_id.clone(),
            requested_worker: spec.requested_worker.clone(),
            state,
            request_attempted: false,
            self_test_history_id: None,
            reported_worker: None,
            reported_canary_passed: None,
            reported_remote_time_ms: None,
            reported_local_hash: None,
            reported_remote_hash: None,
            client_elapsed_ms: None,
            remote_job_id: None,
            selected_worker: None,
            admitted_slots: None,
            queue_depth: None,
            queue_wait_ms: None,
            artifact_verified_for_admitted_job: None,
            local_fallback_executed: None,
            scheduler_receipt: None,
            reason_code: reason.to_string(),
            detail: Some(detail),
        }
    }

    fn from_receipt(spec: &LoadJobSpec, receipt: LoadCanaryReceipt) -> Self {
        let live = receipt.probe_v1.as_ref().is_some_and(|probe| {
            !probe.simulated && probe.release_confirmed && probe.rustc_version.is_some()
        });
        let state = match receipt.disposition {
            LiveDisposition::Remote if live && receipt.canary_verified => LoadState::CanaryPassed,
            LiveDisposition::Remote => LoadState::Unknown,
            LiveDisposition::AdmittedUnconfirmed => LoadState::CanaryFailed,
            LiveDisposition::ProofRefused => LoadState::Refused,
            LiveDisposition::Cancelled => LoadState::Cancelled,
            LiveDisposition::LocalFallback | LiveDisposition::QueueTimeoutFallback => {
                LoadState::CanaryFailed
            }
        };
        Self {
            submission_id: spec.submission_id.clone(),
            requested_worker: spec.requested_worker.clone(),
            state,
            request_attempted: true,
            self_test_history_id: None,
            reported_worker: receipt.selected_worker.clone(),
            reported_canary_passed: Some(receipt.canary_verified),
            reported_remote_time_ms: receipt
                .disposition
                .is_remote()
                .then_some(receipt.runtime_ms),
            reported_local_hash: None,
            reported_remote_hash: None,
            client_elapsed_ms: None,
            remote_job_id: receipt.remote_job_id,
            selected_worker: receipt.selected_worker.clone(),
            admitted_slots: Some(receipt.admitted_slots),
            queue_depth: Some(receipt.queue_depth),
            queue_wait_ms: Some(receipt.queue_wait_ms),
            // A successful version probe produces no artifact to verify.
            artifact_verified_for_admitted_job: None,
            local_fallback_executed: Some(receipt.disposition.is_local_fallback()),
            reason_code: receipt.reason.clone(),
            detail: receipt.detail.clone(),
            scheduler_receipt: Some(receipt),
        }
    }
}

fn resolve_load_params(
    schedulable: usize,
    env: impl Fn(&str) -> Option<String>,
) -> Result<(usize, usize)> {
    let read = |key: &str, default: usize, maximum: usize| -> Result<usize> {
        let Some(raw) = env(key) else {
            return Ok(default);
        };
        let value = raw
            .parse::<usize>()
            .with_context(|| format!("Invalid {key}: {raw}"))?;
        anyhow::ensure!(
            (1..=maximum).contains(&value),
            "{key} must be between 1 and {maximum}"
        );
        Ok(value)
    };
    let waves = read("RCH_LOAD_WAVES", DEFAULT_WAVES, MAX_JOBS)?;
    let default_concurrency = schedulable.saturating_mul(2).clamp(1, DEFAULT_CONCURRENCY);
    let concurrency = read("RCH_LOAD_CONCURRENCY", default_concurrency, MAX_CONCURRENCY)?;
    Ok((waves, concurrency))
}

struct LoadPlan {
    workers: Vec<StormWorker>,
    specs: Vec<LoadJobSpec>,
    diagnostic_targets: usize,
    waves: usize,
    concurrency: usize,
}

fn plan_load_jobs(
    workers: &[WorkerStatusFromApi],
    selected: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<LoadPlan> {
    // Keep the pre-submission snapshot for qualification. A pin limits the
    // scheduler's choices, so unrelated workers cannot share these placements.
    let workers = storm_workers_from_status(workers, selected);
    let targets: Vec<_> = workers
        .iter()
        .filter(|worker| worker.eligibility.is_schedulable())
        .collect();
    let diagnostic_targets = targets.len();
    let (waves, concurrency) = resolve_load_params(diagnostic_targets, env)?;
    let total = diagnostic_targets
        .checked_mul(waves)
        .context("Load job count overflow")?;
    anyhow::ensure!(
        total <= MAX_JOBS,
        "Load plan exceeds the {MAX_JOBS}-job limit"
    );
    let mut jobs = Vec::with_capacity(total);
    for _ in 0..waves {
        for worker in &targets {
            jobs.push(LoadJobSpec {
                submission_id: format!("rchw-load-{}", uuid::Uuid::new_v4()),
                requested_worker: worker.id.clone(),
                pinned_worker: selected.map(str::to_string),
            });
        }
    }
    Ok(LoadPlan {
        workers,
        specs: jobs,
        diagnostic_targets,
        waves,
        concurrency,
    })
}

#[cfg(test)]
fn classify_load_outcome(spec: &LoadJobSpec, result: SelfTestResultRecordFromApi) -> LoadOutcome {
    let mut outcome = LoadOutcome::unobserved(
        spec,
        LoadState::Unknown,
        "canary_evidence_incomplete",
        "A canary verdict without a remote duration and returned hash is incomplete".to_string(),
    );
    outcome.request_attempted = true;
    outcome.self_test_history_id = Some(result.run_id.to_string());
    outcome.reported_worker = Some(result.worker_id);
    outcome.reported_canary_passed = Some(result.passed);
    outcome.reported_remote_time_ms = result.remote_time_ms;
    outcome.reported_local_hash = result.local_hash;
    outcome.reported_remote_hash = result.remote_hash;
    if !result.passed {
        outcome.state = LoadState::CanaryFailed;
        outcome.reason_code = "canary_failed".to_string();
        outcome.detail = Some(
            result
                .error
                .unwrap_or_else(|| "The daemon reported a failed canary".to_string()),
        );
    } else if outcome.reported_remote_time_ms.is_some()
        && outcome
            .reported_remote_hash
            .as_deref()
            .is_some_and(|hash| !hash.is_empty())
    {
        outcome.state = LoadState::CanaryPassed;
        outcome.reason_code = MISSING_SCHEDULER_EVIDENCE.to_string();
        outcome.detail = Some(
            "Canary passed; admitted execution and scheduler behavior remain unverified"
                .to_string(),
        );
    }
    outcome
}

#[cfg(test)]
fn decode_load_response(spec: &LoadJobSpec, response: &str) -> Result<LoadOutcome> {
    if response.starts_with("HTTP/") {
        let status = response
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1));
        anyhow::ensure!(
            status == Some("200"),
            "Unsuccessful self-test HTTP response"
        );
    }
    let json = extract_json_body(response).context("Missing self-test response body")?;
    let run: SelfTestRunResponseFromApi =
        serde_json::from_str(json).context("Invalid self-test response")?;
    // A targeted call must have exactly one result. Picking the first matching
    // row would conceal duplicated, unrelated or replayed records.
    anyhow::ensure!(
        run.results.len() == 1,
        "Expected one targeted canary result, got {}",
        run.results.len()
    );
    let result = run
        .results
        .into_iter()
        .next()
        .context("Missing targeted canary result")?;
    anyhow::ensure!(
        result.worker_id == spec.requested_worker,
        "Canary result belongs to a different worker"
    );
    anyhow::ensure!(
        result.run_id > 0 && result.run_id == run.run.id,
        "Canary history identity mismatch"
    );
    anyhow::ensure!(
        run.run.workers_tested == 1
            && run.run.workers_passed == usize::from(result.passed)
            && run.run.workers_failed == usize::from(!result.passed),
        "Canary summary contradicts its result"
    );
    Ok(classify_load_outcome(spec, result))
}

fn decode_load_canary_receipt(spec: &LoadJobSpec, response: &str) -> Result<LoadOutcome> {
    if response.starts_with("HTTP/") {
        let status = response
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1));
        anyhow::ensure!(
            status == Some("200"),
            "Unsuccessful load-canary HTTP response ({})",
            status.unwrap_or("unknown")
        );
    }
    let json = extract_json_body(response).context("Missing load-canary response body")?;
    let receipt: LoadCanaryReceipt =
        serde_json::from_str(json).context("Invalid load-canary receipt JSON")?;
    receipt
        .validate_for(&spec.submission_id)
        .map_err(|err| anyhow::anyhow!("Invalid load-canary receipt: {err}"))?;
    anyhow::ensure!(
        !receipt.disposition.is_remote() || receipt.admitted_slots == 1,
        "Expected a one-slot load probe grant"
    );
    if let Some(pinned) = spec.pinned_worker.as_deref()
        && receipt.disposition.is_remote()
    {
        anyhow::ensure!(
            receipt.selected_worker.as_deref() == Some(pinned),
            "Load-canary receipt selected worker {:?}, expected pinned worker '{pinned}'",
            receipt.selected_worker
        );
    }
    Ok(LoadOutcome::from_receipt(spec, receipt))
}

/// Repeated diagnostic history or duplicated remote build IDs are ambiguous
/// evidence, not distinct remote jobs. Keep every row inspectable and strip
/// qualification when build IDs collide.
fn reject_duplicate_history(outcomes: &mut [LoadOutcome]) {
    let mut history_counts = BTreeMap::new();
    let mut remote_id_counts = BTreeMap::new();
    for outcome in outcomes.iter() {
        if let Some(id) = outcome.self_test_history_id.as_ref() {
            *history_counts.entry(id.clone()).or_insert(0usize) += 1;
        }
        if let Some(id) = outcome.remote_job_id {
            *remote_id_counts.entry(id).or_insert(0usize) += 1;
        }
    }
    for outcome in outcomes {
        if outcome
            .self_test_history_id
            .as_ref()
            .is_some_and(|id| history_counts[id] > 1)
        {
            outcome.state = LoadState::Unknown;
            outcome.scheduler_receipt = None;
            outcome.reason_code = "duplicate_self_test_history_identity".to_string();
            outcome.detail = Some(
                "Multiple submissions returned the same self-test history identity; no unique admission was established"
                    .to_string(),
            );
        } else if outcome
            .remote_job_id
            .is_some_and(|id| remote_id_counts[&id] > 1)
        {
            outcome.state = LoadState::Unknown;
            outcome.scheduler_receipt = None;
            outcome.reason_code = "duplicate_remote_job_id".to_string();
            outcome.detail = Some(
                "Multiple submissions returned the same remote_job_id; receipt evidence is ambiguous"
                    .to_string(),
            );
        }
    }
}

struct LoadTask {
    spec: LoadJobSpec,
    attempted: Arc<AtomicBool>,
    handle: JoinHandle<LoadOutcome>,
}

impl Drop for LoadTask {
    fn drop(&mut self) {
        // Cancels only the local observer. Remote execution remains unknown;
        // the retained plan must not be rewritten as a remote cancellation.
        self.handle.abort();
    }
}

async fn collect_load_outcomes(tasks: Vec<LoadTask>) -> Vec<LoadOutcome> {
    let mut outcomes = Vec::with_capacity(tasks.len());
    for mut task in tasks {
        let mut outcome = match (&mut task.handle).await {
            Ok(outcome)
                if outcome.submission_id == task.spec.submission_id
                    && outcome.requested_worker == task.spec.requested_worker =>
            {
                outcome
            }
            Ok(_) => LoadOutcome::unobserved(
                &task.spec,
                LoadState::Unknown,
                "observer_identity_mismatch",
                "Observer returned an outcome for a different submission".to_string(),
            ),
            Err(error) => LoadOutcome::unobserved(
                &task.spec,
                if error.is_cancelled() {
                    LoadState::ObserverCancelled
                } else {
                    LoadState::Unknown
                },
                if error.is_cancelled() {
                    "observer_cancelled"
                } else {
                    "observer_failed"
                },
                format!("{error}; remote execution/cancellation is unknown"),
            ),
        };
        // Read after joining: the task may have started the request while the
        // collector was awaiting it. This is client dispatch only.
        outcome.request_attempted = task.attempted.load(Ordering::Acquire);
        outcomes.push(outcome);
    }
    reject_duplicate_history(&mut outcomes);
    outcomes
}

#[cfg(test)]
async fn execute_load_swarm_with<F, Fut>(
    specs: &[LoadJobSpec],
    timeout: u64,
    concurrency: usize,
    request: F,
) -> Vec<LoadOutcome>
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Result<String>> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = Vec::with_capacity(specs.len());
    for spec in specs {
        let owned_spec = spec.clone();
        let semaphore = semaphore.clone();
        let attempted = Arc::new(AtomicBool::new(false));
        let task_attempted = attempted.clone();
        let request = request.clone();
        let handle = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let permit = semaphore.acquire_owned().await;
            let Ok(_permit) = permit else {
                return LoadOutcome::unobserved(
                    &owned_spec,
                    LoadState::ClientRefused,
                    "client_admission_closed",
                    "Client concurrency limiter closed before dispatch".to_string(),
                );
            };
            let command = format!(
                "POST /self-test/run?worker={}&timeout={}&debug=true&retries=0\n",
                urlencoding_encode(&owned_spec.requested_worker),
                timeout,
            );
            task_attempted.store(true, Ordering::Release);
            let result = match request(command).await {
                Ok(response) => decode_load_response(&owned_spec, &response),
                Err(error) => Err(error),
            };
            let mut outcome = result.unwrap_or_else(|error| {
                LoadOutcome::unobserved(
                    &owned_spec,
                    LoadState::Unknown,
                    "self_test_result_unavailable",
                    format!("{error:#}"),
                )
            });
            outcome.request_attempted = true;
            outcome.client_elapsed_ms =
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            outcome
        });
        tasks.push(LoadTask {
            spec: spec.clone(),
            attempted,
            handle,
        });
    }
    collect_load_outcomes(tasks).await
}

async fn execute_load_canary_swarm_with<F, Fut>(
    specs: &[LoadJobSpec],
    timeout: u64,
    concurrency: usize,
    request: F,
) -> Vec<LoadOutcome>
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Result<String>> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = Vec::with_capacity(specs.len());
    // Use one monotonic origin even if earlier tasks finish before later
    // tasks are spawned. The last response bounds the whole observation.
    let started = tokio::time::Instant::now();
    for spec in specs {
        let owned_spec = spec.clone();
        let semaphore = semaphore.clone();
        let attempted = Arc::new(AtomicBool::new(false));
        let task_attempted = attempted.clone();
        let request = request.clone();
        let handle = tokio::spawn(async move {
            let permit = semaphore.acquire_owned().await;
            let Ok(_permit) = permit else {
                return LoadOutcome::unobserved(
                    &owned_spec,
                    LoadState::ClientRefused,
                    "client_admission_closed",
                    "Client concurrency limiter closed before dispatch".to_string(),
                );
            };
            let mut command = format!(
                "POST /self-test/load-canary?submission_id={}&timeout={}&slots=1",
                urlencoding_encode(&owned_spec.submission_id),
                timeout,
            );
            if let Some(worker) = owned_spec.pinned_worker.as_deref() {
                command.push_str("&worker=");
                command.push_str(&urlencoding_encode(worker));
            }
            command.push('\n');
            task_attempted.store(true, Ordering::Release);
            let result = match request(command).await {
                Ok(response) => decode_load_canary_receipt(&owned_spec, &response),
                Err(error) => Err(error),
            };
            let mut outcome = result.unwrap_or_else(|error| {
                LoadOutcome::unobserved(
                    &owned_spec,
                    LoadState::Unknown,
                    MISSING_SCHEDULER_EVIDENCE,
                    format!("{error:#}"),
                )
            });
            outcome.request_attempted = true;
            outcome.client_elapsed_ms =
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            outcome
        });
        tasks.push(LoadTask {
            spec: spec.clone(),
            attempted,
            handle,
        });
    }
    collect_load_outcomes(tasks).await
}

async fn request_load_canary(command: String) -> Result<String> {
    send_daemon_command(&command).await
}

/// Legacy `/self-test/run` contract refusal (kept for regression tests proving
/// the legacy canary endpoint is never promoted to qualified load evidence).
#[cfg(test)]
fn require_load_execution_contract() -> Result<()> {
    anyhow::bail!(
        "Load execution refused: the legacy canary endpoint does not support scheduler-admitted, strict-remote, retain-all execution; no build requests were dispatched"
    )
}

/// Retained, exclusive-create trace. The complete plan is synchronized before
/// any task is spawned, so an interrupted observer cannot erase the denominator.
/// A planned row without an outcome is unknown, never a success or fallback.
struct LoadTrace {
    file: File,
    path: String,
}

impl LoadTrace {
    fn start(run_id: &str, specs: &[LoadJobSpec]) -> Result<Self> {
        uuid::Uuid::parse_str(run_id).context("Invalid load run identity")?;
        let dir = dirs::cache_dir()
            .context("No cache directory for retained load evidence")?
            .join("rch")
            .join("load");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{run_id}.jsonl"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("Cannot create retained trace {}", path.display()))?;
        let mut trace = Self {
            file,
            path: path.display().to_string(),
        };
        trace.record(&serde_json::json!({
            "record": "plan", "schema_version": LOAD_REPORT_SCHEMA_VERSION, "run_id": run_id,
            "qualification_scope": LOAD_SCOPE,
            "bead_id": LOAD_BEAD_ID, "planned_jobs": specs.len(), "qualified": false,
        }))?;
        for spec in specs {
            trace.record(&serde_json::json!({"record": "planned_job", "job": spec}))?;
        }
        trace.file.sync_all()?;
        Ok(trace)
    }

    fn record(&mut self, value: &impl Serialize) -> Result<()> {
        serde_json::to_writer(&mut self.file, value)?;
        self.file.write_all(b"\n")?;
        Ok(())
    }

    fn finish(
        &mut self,
        outcomes: &[LoadOutcome],
        qualification: &LoadQualification,
    ) -> Result<()> {
        for outcome in outcomes {
            self.record(&serde_json::json!({"record": "outcome", "outcome": outcome}))?;
        }
        if let Some(run) = qualification.storm_run.as_ref() {
            for event in &run.events {
                self.record(&serde_json::json!({"record": "storm_event", "event": event}))?;
            }
        }
        for invariant in &qualification.invariants {
            self.record(&serde_json::json!({"record": "invariant", "invariant": invariant}))?;
        }
        self.record(&serde_json::json!({
            "record": "verdict",
            "qualification_scope": LOAD_SCOPE,
            "artifact_binding_to_admitted_job": "not_observed",
            "qualified": qualification.qualified,
            "passed": qualification.passed,
            "reason_code": qualification.reason_code,
        }))?;
        self.file.sync_all()?;
        Ok(())
    }
}

fn storm_workers_from_status(
    workers: &[WorkerStatusFromApi],
    selected: Option<&str>,
) -> Vec<StormWorker> {
    workers
        .iter()
        .filter(|worker| selected.is_none_or(|id| worker.id == id))
        .map(|worker| {
            let status_lower = worker.status.to_ascii_lowercase();
            let critical_pressure = worker
                .pressure_state
                .as_deref()
                .is_some_and(|state| state.eq_ignore_ascii_case("critical"));
            let eligibility = if worker.admin_disable.is_some()
                || matches!(status_lower.as_str(), "disabled" | "drained" | "draining")
                || (status_lower == "pinned_only" && selected.is_none())
            {
                WorkerEligibility::AdminDisabled
            } else if worker.bypass.is_some()
                || !worker.circuit_state.eq_ignore_ascii_case("closed")
                || status_lower == "unreachable"
            {
                WorkerEligibility::TemporaryBypass
            } else if worker.total_slots == 0 || critical_pressure {
                WorkerEligibility::CapabilityInadmissible
            } else if status_lower == "degraded" {
                WorkerEligibility::Degraded
            } else if matches!(
                status_lower.as_str(),
                "healthy" | "ready" | "busy" | "pinned_only"
            ) {
                WorkerEligibility::Healthy
            } else {
                WorkerEligibility::CapabilityInadmissible
            };
            let speed = if worker.speed_score.is_finite() && worker.speed_score > 0.0 {
                worker.speed_score
            } else {
                50.0
            };
            StormWorker::healthy(worker.id.clone(), worker.total_slots, speed)
                .with_eligibility(eligibility)
        })
        .collect()
}

struct LoadQualification {
    qualified: bool,
    passed: bool,
    reason_code: &'static str,
    storm_run: Option<StormRun>,
    invariants: Vec<InvariantReport>,
}

fn evaluate_load_qualification(
    run_id: &str,
    workers: &[StormWorker],
    specs: &[LoadJobSpec],
    outcomes: &[LoadOutcome],
    timeout_secs: u64,
) -> LoadQualification {
    let all_have_receipts = !specs.is_empty()
        && outcomes.len() == specs.len()
        && specs.iter().zip(outcomes).all(|(spec, outcome)| {
            outcome.submission_id == spec.submission_id && outcome.scheduler_receipt.is_some()
        });
    // A trace containing only refusals can satisfy the numerical storm
    // invariants vacuously. Every planned probe must actually have run.
    if !all_have_receipts || outcomes.iter().any(|o| o.state != LoadState::CanaryPassed) {
        return LoadQualification {
            qualified: false,
            passed: false,
            reason_code: if all_have_receipts {
                INCOMPLETE_PROBES
            } else {
                MISSING_SCHEDULER_EVIDENCE
            },
            storm_run: None,
            invariants: Vec::new(),
        };
    }

    let live_outcomes: Vec<_> = outcomes
        .iter()
        .filter_map(|o| o.scheduler_receipt.as_ref())
        .map(LoadCanaryReceipt::to_live_job_outcome)
        .collect();
    let mut cfg = StormConfig::new(run_id, LOAD_BEAD_ID);
    cfg.queue_timeout_ms = timeout_secs.saturating_mul(1000);
    cfg.live_observation_ms = outcomes.iter().try_fold(0_u64, |latest, outcome| {
        Some(latest.max(outcome.client_elapsed_ms?))
    });

    let storm_run = build_live_storm_run(&cfg, workers, &live_outcomes);
    let invariants = check_all_invariants(
        &storm_run,
        workers,
        DEFAULT_LIVE_FAIRNESS_TOLERANCE,
        DEFAULT_LIVE_MAX_FALLBACK_RATIO,
    );
    let passed = all_passed(&invariants);
    let reason_code = if passed {
        "storm_control_invariants_passed"
    } else {
        "storm_control_invariants_failed"
    };
    LoadQualification {
        qualified: true,
        passed,
        reason_code,
        storm_run: Some(storm_run),
        invariants,
    }
}

fn load_summary(outcomes: &[LoadOutcome], storm_run: Option<&StormRun>) -> serde_json::Value {
    let count = |state| {
        outcomes
            .iter()
            .filter(|outcome| outcome.state == state)
            .count()
    };
    if let Some(run) = storm_run {
        return serde_json::json!({
            "total_jobs": run.summary.total_jobs,
            "client_requests_attempted": outcomes.iter().filter(|outcome| outcome.request_attempted).count(),
            "canary_passed": count(LoadState::CanaryPassed),
            "canary_failed": count(LoadState::CanaryFailed),
            "unknown": count(LoadState::Unknown),
            "observer_cancelled": count(LoadState::ObserverCancelled),
            "client_refused": count(LoadState::ClientRefused),
            "remote_successes": run.summary.remote_successes,
            "local_fallbacks": run.summary.local_fallbacks,
            "proof_refusals": run.summary.proof_refusals,
            "cancellations": run.summary.cancellations,
            "queue_timeouts": run.summary.queue_timeouts,
            "p95_queue_wait_ms": run.summary.p95_queue_wait_ms,
            "p95_end_to_end_ms": run.summary.p95_end_to_end_ms,
            "per_worker_slot_utilization": run.summary.per_worker_slot_utilization,
        });
    }
    let accounted = !outcomes.is_empty() && outcomes.iter().all(|o| o.scheduler_receipt.is_some());
    serde_json::json!({
        "total_jobs": outcomes.len(),
        "client_requests_attempted": outcomes.iter().filter(|outcome| outcome.request_attempted).count(),
        "canary_passed": count(LoadState::CanaryPassed),
        "canary_failed": count(LoadState::CanaryFailed),
        "unknown": count(LoadState::Unknown),
        "observer_cancelled": count(LoadState::ObserverCancelled),
        "client_refused": count(LoadState::ClientRefused),
        "remote_successes": accounted.then(|| count(LoadState::CanaryPassed)),
        "local_fallbacks": accounted.then(|| outcomes.iter().filter(|o| o.local_fallback_executed == Some(true)).count()),
        "proof_refusals": accounted.then(|| count(LoadState::Refused)),
        "cancellations": accounted.then(|| count(LoadState::Cancelled)),
        "queue_timeouts": null, "p95_queue_wait_ms": null,
        "per_worker_slot_utilization": null,
    })
}

fn scheduler_evidence(qualification: Option<&LoadQualification>) -> serde_json::Value {
    if let Some(q) = qualification
        && q.qualified
    {
        let queued = q.storm_run.as_ref().is_some_and(|run| {
            run.events
                .iter()
                .any(|event| event.event == rch_common::storm_control::event::QUEUED)
        });
        return serde_json::json!({
            "qualified": true,
            "qualification_scope": LOAD_SCOPE,
            "passed": q.passed,
            "reason_code": q.reason_code,
            "admitted_job_identities": "daemon_build_history_attested",
            "worker_selection": "daemon_scheduler_observed",
            "queue_contention": if queued { "daemon_queue_observed" } else { "not_observed" },
            "slot_admission_and_release": "daemon_attested",
            "fairness": "storm_invariants_evaluated",
            "artifact_binding_to_admitted_job": "not_observed",
            "strict_remote_execution": "attested_no_local_fallback",
            "retain_all_source_handling": "stateless_remote_probe",
            "native_fleet_validation": "not_performed",
        });
    }
    serde_json::json!({
        "qualified": false, "passed": false,
        "qualification_scope": LOAD_SCOPE,
        "reason_code": qualification.map_or(MISSING_SCHEDULER_EVIDENCE, |q| q.reason_code),
        "admitted_job_identities": "not_observed",
        "worker_selection": "client_requested_not_scheduler_observed",
        "queue_contention": "not_observed",
        "slot_admission_and_release": "not_observed",
        "fairness": "not_observed",
        "artifact_binding_to_admitted_job": "not_observed",
        "strict_remote_execution": "not_attested",
        "retain_all_source_handling": "not_attested",
        "native_fleet_validation": "not_performed",
    })
}

/// Keep every outcome in the same document as the failure, including when
/// the daemon supplied only some of the required scheduler receipts.
fn write_failed_load_report(
    ctx: &OutputContext,
    run_id: &str,
    payload: serde_json::Value,
    failed_invariants: Option<&crate::LoadStormReportFailure>,
    problem: Option<(ErrorCode, String)>,
) -> Result<()> {
    let error = if let Some(failure) = failed_invariants {
        ApiError::new(ErrorCode::WorkerSelfTestFailed, failure.to_string())
    } else if let Some((code, detail)) = problem {
        ApiError::new(code, detail)
    } else {
        ApiError::new(
            ErrorCode::InternalDaemonProtocol,
            "Missing daemon scheduler receipts; fleet qualification incomplete",
        )
    };
    let mut response = ApiResponse::err("self-test", error.with_context("run_id", run_id));
    response.data = Some(payload);
    ctx.json(&response)?;
    Ok(())
}

pub(super) async fn run_load_storm(
    run_id: &str,
    selected_worker: Option<&str>,
    timeout: u64,
    dry_run: bool,
    daemon_reachable: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let timeout = rch_common::storm_control::load_probe_timeout_secs(timeout);
    let worker_result: Result<Vec<WorkerStatusFromApi>> = async {
        let response = send_daemon_command("GET /status\n").await?;
        let json = extract_json_body(&response).context("Missing daemon status body")?;
        let status: DaemonFullStatusResponse = serde_json::from_str(json)?;
        Ok(status.workers)
    }
    .await;
    let (workers, mut problem) = match worker_result {
        Ok(workers) => (workers, None),
        Err(error) => (
            Vec::new(),
            Some((
                ErrorCode::WorkerLoadQueryFailed,
                format!("Daemon status unavailable: {error:#}"),
            )),
        ),
    };
    let LoadPlan {
        workers,
        specs,
        diagnostic_targets,
        waves,
        concurrency,
    } = plan_load_jobs(&workers, selected_worker, |key| std::env::var(key).ok())?;
    if specs.is_empty() && problem.is_none() {
        problem = Some((
            ErrorCode::WorkerNoneAvailable,
            "No eligible diagnostic targets matched the requested worker/fleet".to_string(),
        ));
    }
    let mut trace = None;
    let mut outcomes = Vec::new();
    if !dry_run && !specs.is_empty() {
        match LoadTrace::start(run_id, &specs) {
            Ok(started) => trace = Some(started),
            Err(error) => {
                problem = Some((
                    ErrorCode::InternalLoggingError,
                    format!("Cannot retain the complete load plan: {error:#}"),
                ));
            }
        }
        if let Some((_, detail)) = problem.as_ref() {
            outcomes = refuse_load_plan(&specs, detail);
        } else {
            outcomes =
                execute_load_canary_swarm_with(&specs, timeout, concurrency, request_load_canary)
                    .await;
        }
    }
    let mut qualification = if dry_run {
        LoadQualification {
            qualified: false,
            passed: false,
            reason_code: MISSING_SCHEDULER_EVIDENCE,
            storm_run: None,
            invariants: Vec::new(),
        }
    } else {
        evaluate_load_qualification(run_id, &workers, &specs, &outcomes, timeout)
    };
    let log_path = trace.as_ref().map(|trace| trace.path.clone());
    if let Some(trace) = trace.as_mut()
        && let Err(error) = trace.finish(&outcomes, &qualification)
    {
        qualification.qualified = false;
        qualification.passed = false;
        qualification.reason_code = "load_trace_incomplete";
        problem = Some((
            ErrorCode::InternalLoggingError,
            format!("Incomplete retained load trace: {error:#}"),
        ));
    }
    // All tasks are joined and evidence synchronized before reporting/exiting.
    drop(trace);
    if qualification.reason_code == INCOMPLETE_PROBES && problem.is_none() {
        problem = Some((
            ErrorCode::WorkerSelfTestFailed,
            "One or more scheduler probes lack confirmed live rustc output and release. Inspect the outcomes and check the daemon version.".to_string(),
        ));
    }
    let summary = load_summary(&outcomes, qualification.storm_run.as_ref());
    let held = qualification
        .invariants
        .iter()
        .filter(|inv| inv.passed)
        .count();
    let total_invariants = qualification.invariants.len();
    let success = dry_run || (qualification.qualified && qualification.passed && problem.is_none());
    let failed_invariants = (qualification.qualified && !qualification.passed).then_some(
        crate::LoadStormReportFailure {
            held,
            total: total_invariants,
        },
    );
    if ctx.is_json() {
        let execution_kind = if dry_run || !outcomes.iter().any(|o| o.request_attempted) {
            "load_preflight"
        } else {
            "live_scheduler_probe"
        };
        let payload = serde_json::json!({
            "schema_version": LOAD_REPORT_SCHEMA_VERSION,
            "qualification_scope": LOAD_SCOPE,
            "run_id": run_id, "bead_id": LOAD_BEAD_ID, "mode": "load",
            "execution_kind": execution_kind,
            "dry_run": dry_run, "daemon_reachable": daemon_reachable,
            "diagnostic_targets": diagnostic_targets, "planned_jobs": specs.len(),
            "waves": waves, "concurrency": concurrency,
            "timeout_secs": timeout,
            "executed": outcomes.iter().any(|outcome| outcome.request_attempted),
            "qualified": qualification.qualified,
            "passed": qualification.passed,
            "reason_code": qualification.reason_code,
            "problem": problem.as_ref().map(|(_, detail)| detail),
            "summary": summary,
            "invariants": qualification.invariants,
            "outcomes": outcomes,
            "scheduler_evidence": scheduler_evidence(Some(&qualification)),
            "log_path": log_path,
        });
        if success {
            ctx.json(&ApiResponse::ok("self-test", payload))?;
            return Ok(());
        }
        write_failed_load_report(ctx, run_id, payload, failed_invariants.as_ref(), problem)?;
        if let Some(failure) = failed_invariants {
            return Err(failure.into());
        }
        // The checked write flushed the report. Never append a second envelope.
        std::process::exit(1);
    }
    let header = if qualification.qualified && qualification.passed {
        "Live scheduler probes — PASSED"
    } else if qualification.qualified {
        "Live scheduler probes — FAILED"
    } else {
        "Scheduler probes — unqualified"
    };
    println!("{}", ctx.style().format_header(header));
    println!("  Probes run rustc --version. Compilation and artifact retrieval are untested.");
    println!(
        "  planned: {} · accounted: {} · qualified: {}",
        specs.len(),
        outcomes.len(),
        qualification.qualified
    );
    println!("  {}", summary);
    if qualification.qualified {
        println!("  storm-control invariants: {held}/{total_invariants} held");
        for inv in &qualification.invariants {
            let mark = if inv.passed { "PASS" } else { "FAIL" };
            println!("    [{mark}] {}: {}", inv.name, inv.detail);
        }
    } else {
        println!("  Incomplete scheduler evidence. See individual outcomes in the trace.");
    }
    if let Some((_, problem_msg)) = &problem {
        println!("  {problem_msg}");
    }
    if let Some(path) = log_path {
        println!("  retained trace: {path}");
    }
    if success {
        return Ok(());
    }
    if let Some(failure) = failed_invariants {
        return Err(failure.into());
    }
    if let Some((_, problem_msg)) = problem {
        anyhow::bail!("{problem_msg}");
    }
    anyhow::bail!(
        "{MISSING_SCHEDULER_EVIDENCE}: missing daemon scheduler receipts; fleet qualification incomplete"
    )
}

fn refuse_load_plan(specs: &[LoadJobSpec], detail: &str) -> Vec<LoadOutcome> {
    specs
        .iter()
        .map(|spec| {
            LoadOutcome::unobserved(
                spec,
                LoadState::ClientRefused,
                "load_preflight_refused",
                detail.to_string(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{OutputConfig, OutputFormat};

    fn live_probe() -> rch_common::storm_control::LoadProbeV1 {
        rch_common::storm_control::LoadProbeV1 {
            rustc_version: Some("1.94.0".to_string()),
            simulated: false,
            release_confirmed: true,
        }
    }

    #[test]
    fn failed_load_invariants_retain_outcomes_in_one_machine_report() {
        let failure = crate::LoadStormReportFailure { held: 4, total: 5 };
        let payload = serde_json::json!({
            "run_id": "load-1",
            "mode": "load",
            "qualified": true,
            "passed": false,
            "outcomes": [{"submission_id": "one"}, {"submission_id": "two"}],
        });
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let capture = crate::ui::test_utils::OutputCapture::with_config(OutputConfig {
                json: true,
                format,
                ..Default::default()
            });
            write_failed_load_report(
                &capture.context(),
                "load-1",
                payload.clone(),
                Some(&failure),
                None,
            )
            .unwrap();
            let output = capture.stdout_string();
            let json = match format {
                OutputFormat::Json => output,
                OutputFormat::Toon => toon_rust::toon_to_json(&output).unwrap(),
            };
            let report: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["command"], "self-test");
            assert_eq!(report["success"], false);
            assert_eq!(report["error"]["code"], "RCH-E203");
            assert_eq!(report["error"]["details"], failure.to_string());
            assert_eq!(report["error"]["context"]["run_id"], "load-1");
            assert_eq!(report["data"], payload);
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_load_report_propagates_flush_errors() {
        use crate::ui::context::OutputError;
        use crate::ui::writer::OutputWriter;
        use std::os::unix::net::UnixStream;

        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (socket, _peer) = UnixStream::pair().unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            // Buffer the whole report so EPIPE surfaces only on flush.
            let stdout = std::io::BufWriter::with_capacity(64 * 1024, socket);
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    json: true,
                    format,
                    ..Default::default()
                },
                OutputWriter::new(stdout, false),
                OutputWriter::stderr(),
            );
            let data = serde_json::json!({"run_id": "load-2", "qualified": false});
            let error = write_failed_load_report(&ctx, "load-2", data, None, None).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<OutputError>(),
                Some(OutputError::Delivery(cause)) if cause.kind() == std::io::ErrorKind::BrokenPipe
            ));
        }
    }

    fn spec(id: &str) -> LoadJobSpec {
        LoadJobSpec {
            submission_id: id.to_string(),
            requested_worker: "worker-1".to_string(),
            pinned_worker: None,
        }
    }

    fn status_worker(id: &str, status: &str, circuit_state: &str) -> WorkerStatusFromApi {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "host": "198.51.100.10",
            "user": "ubuntu",
            "status": status,
            "circuit_state": circuit_state,
            "used_slots": 0,
            "total_slots": 4,
            "speed_score": 80.0,
            "last_error": null,
        }))
        .expect("valid WorkerStatusFromApi fixture")
    }

    fn result(passed: bool) -> SelfTestResultRecordFromApi {
        SelfTestResultRecordFromApi {
            run_id: 42,
            worker_id: "worker-1".to_string(),
            passed,
            local_hash: Some("local-hash".to_string()),
            remote_hash: Some("remote-hash".to_string()),
            local_time_ms: Some(9),
            remote_time_ms: Some(7),
            error: (!passed).then(|| "Cannot read returned marker".to_string()),
        }
    }

    #[test]
    fn failed_canary_with_timing_and_hash_is_not_a_remote_success() {
        let outcome = classify_load_outcome(&spec("one"), result(false));
        assert_eq!(outcome.state, LoadState::CanaryFailed);
        assert_eq!(outcome.remote_job_id, None);
        assert_eq!(outcome.local_fallback_executed, None);
        assert!(outcome.detail.as_deref().unwrap().contains("marker"));
    }

    #[test]
    fn canary_history_and_timing_never_establish_admission_or_queue_evidence() {
        let outcome = classify_load_outcome(&spec("one"), result(true));
        assert_eq!(outcome.state, LoadState::CanaryPassed);
        assert_eq!(outcome.self_test_history_id.as_deref(), Some("42"));
        assert_eq!(outcome.remote_job_id, None);
        assert_eq!(outcome.selected_worker, None);
        assert_eq!(outcome.admitted_slots, None);
        assert_eq!(outcome.queue_depth, None);
        assert_eq!(outcome.queue_wait_ms, None);
        assert_eq!(outcome.artifact_verified_for_admitted_job, None);
        assert_eq!(scheduler_evidence(None)["qualified"], false);
        assert_eq!(scheduler_evidence(None)["queue_contention"], "not_observed");
    }

    #[test]
    fn passing_verdict_with_missing_artifact_evidence_is_unknown() {
        let mut missing = result(true);
        missing.remote_hash = None;
        assert_eq!(
            classify_load_outcome(&spec("one"), missing).state,
            LoadState::Unknown
        );
        let mut empty = result(true);
        empty.remote_hash = Some(String::new());
        assert_eq!(
            classify_load_outcome(&spec("two"), empty).state,
            LoadState::Unknown
        );
    }

    #[test]
    fn duplicate_history_is_not_replaced_with_invented_unique_build_ids() {
        let mut outcomes = vec![
            classify_load_outcome(&spec("one"), result(true)),
            classify_load_outcome(&spec("two"), result(true)),
        ];
        reject_duplicate_history(&mut outcomes);
        assert_eq!(outcomes.len(), 2);
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.state == LoadState::Unknown)
        );
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.remote_job_id.is_none())
        );
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.self_test_history_id.as_deref() == Some("42"))
        );
        assert_eq!(load_summary(&outcomes, None)["total_jobs"], 2);
    }

    #[tokio::test]
    async fn unavailable_results_preserve_every_submission_without_fallback_claims() {
        let specs = vec![spec("one"), spec("two"), spec("three")];
        let outcomes = execute_load_swarm_with(&specs, 1, 2, |_| async {
            anyhow::bail!("transport unavailable")
        })
        .await;
        assert_eq!(outcomes.len(), specs.len());
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.state == LoadState::Unknown)
        );
        assert!(outcomes.iter().all(|outcome| outcome.request_attempted));
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.local_fallback_executed.is_none())
        );
        assert_eq!(load_summary(&outcomes, None)["unknown"], 3);
        assert!(load_summary(&outcomes, None)["remote_successes"].is_null());
        assert!(load_summary(&outcomes, None)["local_fallbacks"].is_null());
    }

    #[tokio::test]
    async fn panicked_and_cancelled_observers_stay_in_the_denominator() {
        let failed = tokio::spawn(async { panic!("observer panic") });
        let cancelled = tokio::spawn(std::future::pending::<LoadOutcome>());
        cancelled.abort();
        let tasks = vec![
            LoadTask {
                spec: spec("one"),
                attempted: Arc::new(AtomicBool::new(true)),
                handle: failed,
            },
            LoadTask {
                spec: spec("two"),
                attempted: Arc::new(AtomicBool::new(false)),
                handle: cancelled,
            },
        ];
        let outcomes = collect_load_outcomes(tasks).await;
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].state, LoadState::Unknown);
        assert!(outcomes[0].request_attempted);
        assert_eq!(outcomes[1].state, LoadState::ObserverCancelled);
        assert!(!outcomes[1].request_attempted);
        assert_eq!(load_summary(&outcomes, None)["observer_cancelled"], 1);
        assert!(load_summary(&outcomes, None)["cancellations"].is_null());
    }

    #[test]
    fn client_refusals_are_counted_but_not_reported_as_daemon_proof_refusals() {
        let outcomes = vec![LoadOutcome::unobserved(
            &spec("one"),
            LoadState::ClientRefused,
            "load_preflight_refused",
            "cannot retain evidence".to_string(),
        )];
        let summary = load_summary(&outcomes, None);
        assert_eq!(summary["total_jobs"], 1);
        assert_eq!(summary["client_refused"], 1);
        assert!(summary["proof_refusals"].is_null());
    }

    #[test]
    fn diagnostic_limits_reject_invalid_or_unbounded_overrides() {
        assert_eq!(resolve_load_params(3, |_| None).unwrap(), (3, 6));
        assert_eq!(resolve_load_params(50, |_| None).unwrap(), (3, 8));
        assert!(resolve_load_params(3, |_| Some("0".to_string())).is_err());
        assert!(resolve_load_params(3, |_| Some(usize::MAX.to_string())).is_err());
    }

    #[tokio::test]
    async fn only_an_explicit_pin_can_plan_and_qualify_a_pinned_only_worker() {
        let workers = [
            status_worker("timing", "pinned_only", "closed"),
            status_worker("other", "healthy", "closed"),
        ];
        for pin in [Some("timing"), None] {
            let plan = plan_load_jobs(&workers, pin, |key| {
                (key == "RCH_LOAD_WAVES").then(|| "1".into())
            })
            .unwrap();
            assert_eq!(plan.diagnostic_targets, 1);
            assert_eq!(plan.specs.len(), 1);
            let job = &plan.specs[0];
            assert_eq!(job.requested_worker, pin.unwrap_or("other"));
            assert_eq!(job.pinned_worker.as_deref(), pin);

            // Return the same placement in both cases. The unpinned request
            // must catch a scheduler that sent work to the reserved worker.
            let id = job.submission_id.clone();
            let outcomes = execute_load_canary_swarm_with(&plan.specs, 30, 1, move |cmd| {
                let id = id.clone();
                async move {
                    let suffix = if pin.is_some() { "&worker=timing" } else { "" };
                    assert_eq!(
                        cmd,
                        format!("POST /self-test/load-canary?submission_id={id}&timeout=30&slots=1{suffix}\n")
                    );
                    Ok(serde_json::json!({
                        "submission_id": id, "disposition": "remote",
                        "selected_worker": "timing", "remote_job_id": 42,
                        "admitted_slots": 1, "queued": false, "queue_depth": 0,
                        "queue_wait_ms": 0, "runtime_ms": 5, "canary_verified": true,
                        "probe_v1": live_probe(), "reason": "admitted_and_verified"
                    }).to_string())
                }
            })
            .await;
            let q = evaluate_load_qualification("pin", &plan.workers, &plan.specs, &outcomes, 30);
            assert!(q.qualified, "{outcomes:?}");
            assert_eq!(q.passed, pin.is_some(), "{:?}", q.invariants);
            if pin.is_none() {
                assert!(
                    q.invariants
                        .iter()
                        .any(|inv| inv.name == "no_ineligible_worker_selected" && !inv.passed)
                );
            }
        }
    }

    #[test]
    fn a_load_pin_scopes_capacity_and_fairness_without_overriding_worker_holds() {
        use rch_common::bypass_record::{AdminDisableRecord, BypassFailureClass, BypassRecord};

        let workers = [
            status_worker("target", "healthy", "closed"),
            status_worker("other", "healthy", "closed"),
        ];
        let fleet = plan_load_jobs(&workers, None, |_| None).unwrap();
        assert_eq!(fleet.diagnostic_targets, 2);
        assert_eq!(fleet.concurrency, 4);
        assert_eq!(fleet.specs.len(), 2 * DEFAULT_WAVES);
        assert!(fleet.specs.iter().all(|job| job.pinned_worker.is_none()));

        let plan = plan_load_jobs(&workers, Some("target"), |_| None).unwrap();
        assert_eq!(plan.diagnostic_targets, 1);
        assert_eq!(plan.concurrency, 2);
        assert_eq!(plan.workers.len(), 1);
        assert_eq!(plan.workers[0].id, "target");
        assert_eq!(plan.specs.len(), DEFAULT_WAVES);
        let missing = plan_load_jobs(&workers, Some("missing"), |_| None).unwrap();
        assert_eq!(missing.diagnostic_targets, 0);
        assert!(missing.specs.is_empty());

        let reserved = || status_worker("target", "pinned_only", "closed");
        let mut critical = reserved();
        critical.pressure_state = Some("critical".into());
        let mut no_slots = reserved();
        no_slots.total_slots = 0;
        let mut bypass = reserved();
        bypass.bypass = Some(BypassRecord::new(
            "target",
            "host",
            "u",
            BypassFailureClass::Ssh,
            1,
        ));
        let mut disabled = reserved();
        disabled.admin_disable = Some(AdminDisableRecord {
            worker_id: "target".into(),
            reason: None,
            disabled_unix_ms: 1,
            expires_unix_ms: None,
        });
        for worker in [
            critical,
            no_slots,
            bypass,
            disabled,
            status_worker("target", "pinned_only", "open"),
            status_worker("target", "draining", "closed"),
            status_worker("target", "drained", "closed"),
            status_worker("target", "disabled", "closed"),
            status_worker("target", "unreachable", "closed"),
        ] {
            let plan = plan_load_jobs(&[worker], Some("target"), |_| None).unwrap();
            assert_eq!(plan.diagnostic_targets, 0);
            assert!(plan.specs.is_empty());
        }
    }

    #[test]
    fn unsupported_execution_contract_refuses_the_complete_plan() {
        let error = require_load_execution_contract().unwrap_err();
        let specs = vec![spec("one"), spec("two"), spec("three")];
        let outcomes = refuse_load_plan(&specs, &error.to_string());
        assert_eq!(outcomes.len(), specs.len());
        for (spec, outcome) in specs.iter().zip(&outcomes) {
            assert_eq!(outcome.submission_id, spec.submission_id);
            assert_eq!(outcome.state, LoadState::ClientRefused);
            assert!(!outcome.request_attempted);
            assert!(outcome.remote_job_id.is_none());
        }
        assert_eq!(load_summary(&outcomes, None)["client_refused"], 3);
        assert_eq!(scheduler_evidence(None)["passed"], false);
    }

    fn response_value(result: SelfTestResultRecordFromApi) -> serde_json::Value {
        serde_json::json!({
            "run": {
                "id": result.run_id, "run_type": "manual", "started_at": "test",
                "completed_at": "test", "workers_tested": 1,
                "workers_passed": usize::from(result.passed),
                "workers_failed": usize::from(!result.passed), "duration_ms": 10,
            },
            "results": [result],
        })
    }

    #[test]
    fn malformed_missing_duplicated_or_misattributed_results_are_rejected() {
        let spec = spec("one");
        let valid = response_value(result(true));
        assert!(decode_load_response(&spec, &valid.to_string()).is_ok());
        assert!(decode_load_response(&spec, "not json").is_err());
        assert!(decode_load_response(&spec, "").is_err());
        assert!(
            decode_load_response(
                &spec,
                &format!("HTTP/1.1 500 Internal Server Error\r\n\r\n{valid}")
            )
            .is_err()
        );

        let mut missing = valid.clone();
        missing["results"] = serde_json::json!([]);
        let mut duplicated = valid.clone();
        duplicated["results"] = serde_json::json!([result(true), result(true)]);
        let mut wrong_worker = valid.clone();
        wrong_worker["results"][0]["worker_id"] = serde_json::json!("someone-else");
        let mut wrong_history = valid.clone();
        wrong_history["run"]["id"] = serde_json::json!(99);
        let mut inconsistent = valid;
        inconsistent["run"]["workers_passed"] = serde_json::json!(0);
        for bad in [
            missing,
            duplicated,
            wrong_worker,
            wrong_history,
            inconsistent,
        ] {
            assert!(decode_load_response(&spec, &bad.to_string()).is_err());
        }
    }

    /// This is a LOCAL observer-concurrency regression, not a native worker or
    /// daemon queue test. A real semaphore wait must never be called scheduler
    /// contention or used to qualify the fleet.
    #[tokio::test]
    async fn concurrent_client_requests_do_not_fabricate_scheduler_contention() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;
        use tokio::sync::Barrier;

        let barrier = Arc::new(Barrier::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let sequence = Arc::new(AtomicUsize::new(1));
        let request = {
            let active = active.clone();
            let peak = peak.clone();
            move |_| {
                let barrier = barrier.clone();
                let active = active.clone();
                let peak = peak.clone();
                let sequence = sequence.clone();
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    // Synthetic history values are decoder inputs only. They
                    // must remain distinct from daemon-issued admission IDs.
                    let mut record = result(true);
                    record.run_id = sequence.fetch_add(1, Ordering::SeqCst) as u64;
                    barrier.wait().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(response_value(record).to_string())
                }
            }
        };
        let specs = vec![spec("1"), spec("2"), spec("3"), spec("4")];
        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            execute_load_swarm_with(&specs, 1, 2, request),
        )
        .await
        .expect("bounded client concurrency must make progress");
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(outcomes.len(), specs.len());
        assert!(outcomes.iter().all(|outcome| {
            outcome.state == LoadState::CanaryPassed
                && outcome.remote_job_id.is_none()
                && outcome.queue_depth.is_none()
                && outcome.queue_wait_ms.is_none()
                && outcome.admitted_slots.is_none()
        }));
        assert_eq!(scheduler_evidence(None)["qualified"], false);
        assert_eq!(scheduler_evidence(None)["queue_contention"], "not_observed");
    }

    #[tokio::test]
    async fn daemon_receipts_qualify_load_run_and_evaluate_all_five_invariants() {
        let workers = [
            status_worker("w1", "healthy", "closed"),
            status_worker("w2", "healthy", "closed"),
            status_worker("w-disabled", "disabled", "closed"),
        ];
        let workers = storm_workers_from_status(&workers, None);
        let specs = vec![
            spec("rchw-1"),
            spec("rchw-2"),
            spec("rchw-3"),
            spec("rchw-4"),
        ];
        let counter = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let request = {
            let counter = counter.clone();
            move |cmd: String| {
                let counter = counter.clone();
                async move {
                    assert!(
                        cmd.starts_with("POST /self-test/load-canary?submission_id="),
                        "unexpected route: {cmd}"
                    );
                    let query = cmd.split('?').nth(1).unwrap().trim_end();
                    let sub_id = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("submission_id="))
                        .unwrap()
                        .to_string();
                    let seq = counter.fetch_add(1, Ordering::SeqCst);
                    let worker = if seq.is_multiple_of(2) { "w1" } else { "w2" };
                    let receipt = LoadCanaryReceipt {
                        submission_id: sub_id,
                        disposition: LiveDisposition::Remote,
                        selected_worker: Some(worker.to_string()),
                        remote_job_id: Some(seq),
                        admitted_slots: 1,
                        queued: seq >= 102,
                        queue_depth: if seq >= 102 { 1 } else { 0 },
                        queue_wait_ms: if seq >= 102 { 15 } else { 0 },
                        runtime_ms: 80,
                        canary_verified: true,
                        probe_v1: Some(live_probe()),
                        reason: "admitted_and_verified".to_string(),
                        detail: None,
                    };
                    Ok(format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
                        serde_json::to_string(&receipt).unwrap()
                    ))
                }
            }
        };

        let outcomes = execute_load_canary_swarm_with(&specs, 30, 4, request).await;
        let qualification = evaluate_load_qualification("run-1", &workers, &specs, &outcomes, 30);
        assert!(qualification.qualified, "complete receipts must qualify");
        assert!(
            qualification.passed,
            "balanced healthy receipts must uphold all 5 invariants: {:?}",
            qualification.invariants
        );
        assert_eq!(qualification.invariants.len(), 5);
        let evidence = scheduler_evidence(Some(&qualification));
        assert_eq!(evidence["qualified"], true);
        assert_eq!(evidence["queue_contention"], "daemon_queue_observed");
        assert_eq!(evidence["artifact_binding_to_admitted_job"], "not_observed");
        assert_eq!(evidence["native_fleet_validation"], "not_performed");
        assert!(
            outcomes
                .iter()
                .all(|o| o.artifact_verified_for_admitted_job.is_none())
        );
        let summary = load_summary(&outcomes, qualification.storm_run.as_ref());
        assert_eq!(summary["remote_successes"], 4);
        assert_eq!(summary["local_fallbacks"], 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_canary_preserves_delayed_socket_refusal_and_queue_wait() -> Result<()> {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = rch_common::testing::short_socket_dir();
        let path = dir.path().join("load.sock");
        let listener = tokio::net::UnixListener::bind(&path)?;
        let specs = [spec("rchw-1")];
        let client = execute_load_canary_swarm_with(&specs, 30, 1, move |command| {
            let path = path.clone();
            async move { crate::commands::send_daemon_command_to_socket(&path, &command).await }
        });
        let server = async {
            let (mut peer, _) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
            let mut received = String::new();
            peer.read_to_string(&mut received).await?;
            assert_eq!(
                received,
                "POST /self-test/load-canary?submission_id=rchw-1&timeout=30&slots=1\n"
            );
            // Advance past the status-query deadline only after the actual
            // socket request has been half-closed and the reader is waiting.
            tokio::time::pause();
            tokio::time::sleep(Duration::from_secs(11)).await;
            tokio::time::resume();
            let receipt = serde_json::json!({
                "submission_id": "rchw-1", "disposition": "proof_refused",
                "admitted_slots": 0, "queued": true, "queue_depth": 1,
                "queue_wait_ms": 11000, "runtime_ms": 0, "canary_verified": false,
                "reason": "queue_timeout"
            });
            let reply = format!("HTTP/1.1 200 OK\r\n\r\n{receipt}\n");
            peer.write_all(reply.as_bytes()).await?;
            peer.shutdown().await?;
            Result::<()>::Ok(())
        };
        let (outcomes, delivered) = tokio::join!(client, server);
        delivered?;
        assert_eq!(outcomes.len(), 1);
        let outcome = &outcomes[0];
        assert_eq!(outcome.state, LoadState::Refused);
        assert_eq!(outcome.reason_code, "queue_timeout");
        assert_eq!(outcome.queue_wait_ms, Some(11_000));
        let summary = load_summary(&outcomes, None);
        assert_eq!(summary["total_jobs"], 1);
        assert_eq!(summary["proof_refusals"], 1);
        assert_eq!(summary["unknown"], 0);
        assert_eq!(summary["local_fallbacks"], 0);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn serial_probes_share_one_observation_window_across_waves() {
        let mut worker = status_worker("w1", "healthy", "closed");
        worker.total_slots = 1;
        let workers = storm_workers_from_status(&[worker], None);
        let specs = [spec("rchw-1"), spec("rchw-2"), spec("rchw-3")];
        let mut outcomes = execute_load_canary_swarm_with(&specs, 30, 1, |command| async move {
            let (id, _) = command
                .strip_prefix("POST /self-test/load-canary?submission_id=rchw-")
                .unwrap()
                .split_once('&')
                .unwrap();
            // Each reply covers 500ms of work plus 100ms outside the slot.
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            Ok(format!(
                "HTTP/1.1 200 OK\r\n\r\n{}",
                serde_json::json!({
                    "submission_id": format!("rchw-{id}"),
                    "disposition": "remote",
                    "selected_worker": "w1",
                    "remote_job_id": id.parse::<u64>().unwrap(),
                    "admitted_slots": 1,
                    "queued": false,
                    "queue_depth": 0,
                    "queue_wait_ms": 0,
                    "runtime_ms": 500,
                    "canary_verified": true,
                    "probe_v1": live_probe(),
                    "reason": "admitted_and_verified",
                })
            ))
        })
        .await;
        let qualification = evaluate_load_qualification("serial", &workers, &specs, &outcomes, 30);
        assert!(qualification.passed, "{outcomes:?}");
        let summary = qualification.storm_run.unwrap().summary;
        assert_eq!(summary.p95_queue_wait_ms, 0);
        assert_eq!(summary.p95_end_to_end_ms, 500);
        let utilization = summary.per_worker_slot_utilization["w1"];
        assert!((0.83..0.84).contains(&utilization), "{utilization}");

        // A partial set of timestamps cannot establish the denominator.
        outcomes[0].client_elapsed_ms = None;
        let run = evaluate_load_qualification("partial", &workers, &specs, &outcomes, 30)
            .storm_run
            .unwrap();
        assert!(run.summary.per_worker_slot_utilization.is_empty());
    }

    #[test]
    fn scheduler_probe_rejects_missing_live_evidence_and_preserves_admitted_failures() {
        let workers = storm_workers_from_status(&[status_worker("w1", "healthy", "closed")], None);
        let specs = [spec("rchw-probe")];
        let evaluate = |wire: &serde_json::Value| {
            let outcome = decode_load_canary_receipt(&specs[0], &wire.to_string()).unwrap();
            let q = evaluate_load_qualification(
                "run",
                &workers,
                &specs,
                std::slice::from_ref(&outcome),
                30,
            );
            (outcome, q)
        };
        let legacy = serde_json::json!({
            "submission_id":"rchw-probe", "disposition":"remote",
            "selected_worker":"w1", "remote_job_id":30159076625219825u64,
            "admitted_slots":1, "queued":false, "queue_depth":0, "queue_wait_ms":0,
            "runtime_ms":5, "canary_verified":true, "reason":"admitted_and_verified"
        });
        let (outcome, q) = evaluate(&legacy);
        assert_eq!(outcome.state, LoadState::Unknown);
        assert!(outcome.artifact_verified_for_admitted_job.is_none());
        assert!(!q.qualified && !q.passed);
        let mut wire = legacy.clone();
        wire["probe_v1"] = serde_json::to_value(live_probe()).unwrap();
        let (_, q) = evaluate(&wire);
        assert!(q.qualified && q.passed);
        assert_eq!(
            scheduler_evidence(Some(&q))["queue_contention"],
            "not_observed"
        );

        wire["admitted_slots"] = 2.into();
        assert!(decode_load_canary_receipt(&specs[0], &wire.to_string()).is_err());
        wire["admitted_slots"] = 1.into();
        wire["probe_v1"]["release_confirmed"] = false.into();
        assert!(decode_load_canary_receipt(&specs[0], &wire.to_string()).is_err());
        wire["disposition"] = "admitted_unconfirmed".into();
        wire["canary_verified"] = false.into();
        wire["reason"] = "canary_release_unconfirmed".into();
        let (outcome, q) = evaluate(&wire);
        assert_eq!(outcome.state, LoadState::CanaryFailed);
        assert_eq!(outcome.remote_job_id, Some(30159076625219825));
        assert_eq!(outcome.admitted_slots, Some(1));
        assert_eq!(outcome.reported_remote_time_ms, Some(5));
        assert_eq!(outcome.local_fallback_executed, Some(false));
        assert_eq!(outcome.selected_worker.as_deref(), Some("w1"));
        assert!(!q.qualified && !q.passed);
        let summary = load_summary(&[outcome], q.storm_run.as_ref());
        assert_eq!(summary["total_jobs"], 1);
        assert_eq!(summary["remote_successes"], 0);
        assert_eq!(summary["proof_refusals"], 0);

        let mut simulated = legacy;
        simulated["probe_v1"] = serde_json::json!({
            "simulated":true,"rustc_version":null,"release_confirmed":true
        });
        let (outcome, q) = evaluate(&simulated);
        assert_eq!(outcome.state, LoadState::Unknown);
        assert!(!q.qualified && !q.passed);
        let refused = serde_json::json!({
            "submission_id":"rchw-probe", "disposition":"proof_refused",
            "admitted_slots":0, "queued":false, "queue_depth":0, "queue_wait_ms":0,
            "runtime_ms":0, "canary_verified":false, "reason":"no_workers"
        });
        let (outcome, q) = evaluate(&refused);
        assert!(!q.qualified && !q.passed);
        assert_eq!(q.reason_code, INCOMPLETE_PROBES);
        assert_eq!(load_summary(&[outcome], None)["proof_refusals"], 1);
    }

    #[tokio::test]
    async fn missing_or_duplicate_receipt_keeps_load_run_unqualified() {
        let workers = [
            status_worker("w1", "healthy", "closed"),
            status_worker("w2", "healthy", "closed"),
        ];
        let workers = storm_workers_from_status(&workers, None);
        let specs = vec![spec("rchw-ok"), spec("rchw-missing")];

        // Planted negative 1: one job lacks a receipt (e.g. legacy 404 / transport drop).
        let outcomes = execute_load_canary_swarm_with(&specs, 30, 2, |cmd| async move {
            if cmd.contains("rchw-missing") {
                return Ok("HTTP/1.1 404 Not Found\r\n\r\n{}".to_string());
            }
            let receipt = LoadCanaryReceipt {
                submission_id: "rchw-ok".to_string(),
                disposition: LiveDisposition::Remote,
                selected_worker: Some("w1".to_string()),
                remote_job_id: Some(701),
                admitted_slots: 1,
                queued: false,
                queue_depth: 0,
                queue_wait_ms: 0,
                runtime_ms: 40,
                canary_verified: true,
                probe_v1: Some(live_probe()),
                reason: "admitted_and_verified".to_string(),
                detail: None,
            };
            Ok(serde_json::to_string(&receipt).unwrap())
        })
        .await;
        let q_missing = evaluate_load_qualification("run-miss", &workers, &specs, &outcomes, 30);
        assert!(
            !q_missing.qualified,
            "a single missing receipt must keep qualified=false"
        );
        assert!(!q_missing.passed);
        assert_eq!(q_missing.reason_code, MISSING_SCHEDULER_EVIDENCE);

        // Planted negative 2: duplicate remote_job_id across two receipts strips qualification.
        let dup_outcomes = execute_load_canary_swarm_with(&specs, 30, 2, |cmd| async move {
            let sub_id = if cmd.contains("rchw-ok") {
                "rchw-ok"
            } else {
                "rchw-missing"
            };
            let receipt = LoadCanaryReceipt {
                submission_id: sub_id.to_string(),
                disposition: LiveDisposition::Remote,
                selected_worker: Some("w1".to_string()),
                remote_job_id: Some(999),
                admitted_slots: 1,
                queued: false,
                queue_depth: 0,
                queue_wait_ms: 0,
                runtime_ms: 40,
                canary_verified: true,
                probe_v1: Some(live_probe()),
                reason: "admitted_and_verified".to_string(),
                detail: None,
            };
            Ok(serde_json::to_string(&receipt).unwrap())
        })
        .await;
        let q_dup = evaluate_load_qualification("run-dup", &workers, &specs, &dup_outcomes, 30);
        assert!(
            !q_dup.qualified,
            "duplicate remote_job_id must strip qualification"
        );
    }

    #[test]
    fn ineligible_worker_receipt_fails_storm_control_invariant() {
        let workers = [
            status_worker("w1", "healthy", "closed"),
            status_worker("w-disabled", "disabled", "closed"),
        ];
        let workers = storm_workers_from_status(&workers, None);
        let specs = vec![spec("rchw-bad-worker")];
        let receipt = LoadCanaryReceipt {
            submission_id: "rchw-bad-worker".to_string(),
            disposition: LiveDisposition::Remote,
            selected_worker: Some("w-disabled".to_string()),
            remote_job_id: Some(501),
            admitted_slots: 1,
            queued: false,
            queue_depth: 0,
            queue_wait_ms: 0,
            runtime_ms: 25,
            canary_verified: true,
            probe_v1: Some(live_probe()),
            reason: "admitted_and_verified".to_string(),
            detail: None,
        };
        let outcomes = vec![LoadOutcome::from_receipt(&specs[0], receipt)];
        let q = evaluate_load_qualification("run-ineligible", &workers, &specs, &outcomes, 30);
        assert!(q.qualified);
        assert!(
            !q.passed,
            "selecting an admin-disabled worker must fail storm invariants"
        );
        assert!(
            q.invariants
                .iter()
                .any(|inv| inv.name == "no_ineligible_worker_selected" && !inv.passed),
            "expected no_ineligible_worker_selected failure: {:?}",
            q.invariants
        );
    }

    #[test]
    fn draining_zero_slot_and_critical_pressure_workers_are_ineligible_and_pin_mismatch_rejected() {
        let mut critical_worker = status_worker("w-crit", "healthy", "closed");
        critical_worker.total_slots = 0;
        critical_worker.pressure_state = Some("critical".to_string());
        let workers = [
            status_worker("w-healthy", "healthy", "closed"),
            status_worker("w-draining", "draining", "closed"),
            critical_worker,
        ];
        let plan = plan_load_jobs(&workers, None, |_| None).unwrap();
        assert_eq!(plan.diagnostic_targets, 1);
        assert_eq!(plan.specs.len(), DEFAULT_WAVES);
        assert!(
            plan.specs
                .iter()
                .all(|job| job.requested_worker == "w-healthy")
        );
        let storm_workers = plan.workers;
        assert_eq!(storm_workers[0].eligibility, WorkerEligibility::Healthy);
        assert_eq!(
            storm_workers[1].eligibility,
            WorkerEligibility::AdminDisabled
        );
        assert_eq!(
            storm_workers[2].eligibility,
            WorkerEligibility::CapabilityInadmissible
        );

        let pinned_spec = LoadJobSpec {
            submission_id: "rchw-pin-1".to_string(),
            requested_worker: "w-healthy".to_string(),
            pinned_worker: Some("w-healthy".to_string()),
        };
        let wrong_worker_receipt = LoadCanaryReceipt {
            submission_id: "rchw-pin-1".to_string(),
            disposition: LiveDisposition::Remote,
            selected_worker: Some("w-other".to_string()),
            remote_job_id: Some(777),
            admitted_slots: 1,
            queued: false,
            queue_depth: 0,
            queue_wait_ms: 0,
            runtime_ms: 10,
            canary_verified: true,
            probe_v1: Some(live_probe()),
            reason: "admitted_and_verified".to_string(),
            detail: None,
        };
        let err = decode_load_canary_receipt(
            &pinned_spec,
            &serde_json::to_string(&wrong_worker_receipt).unwrap(),
        )
        .expect_err("pinned --worker mismatch must be rejected");
        assert!(err.to_string().contains("expected pinned worker"));
    }
}
