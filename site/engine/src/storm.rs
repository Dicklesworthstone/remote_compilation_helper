//! storm.wasm: many agents start builds at the same instant; what each one gets.
//!
//! `storm_control` is rch-common/src/storm_control.rs, included unchanged by lib.rs with the files
//! it calls (`queue_contract`, `job_identity`, `fleet_smoke_profile`, `process_identity`). Its
//! `simulate_storm` is RCH's deterministic, virtual-time storm: it drives the real queue contract and
//! job identities, and models rchd's pool (slots, eligibility, `speed / (1 + recent selections)`
//! fairness, the bounded FIFO queue and its timeout, fail-open and proof fallback) because rchd is a
//! binary crate. `check_all_invariants` are the five checks that gate both this simulation in CI
//! and a real daemon's `rch self-test --load` events.

use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::storm_control::{
    JobKind, JobPolicy, StormConfig, StormJob, StormWorker, WorkerEligibility, all_passed, check_all_invariants,
    simulate_storm,
};

#[derive(Deserialize)]
struct Storm {
    workers: Vec<Worker>,
    jobs: Vec<Job>,
    #[serde(default)]
    config: Config,
    /// `check_load_fairness`: how far one worker's share may exceed its speed-weighted share.
    #[serde(default = "default_fairness_tolerance")]
    fairness_tolerance: f64,
    /// `check_no_unbounded_local_fallback_storm`: the largest share of jobs that may run locally.
    #[serde(default = "default_max_fallback_ratio")]
    max_fallback_ratio: f64,
}

#[derive(Deserialize)]
struct Worker {
    id: String,
    total_slots: u32,
    speed: f64,
    #[serde(default = "healthy")]
    eligibility: WorkerEligibility,
}

#[derive(Deserialize)]
struct Job {
    runtime_ms: u64,
    #[serde(default = "one")]
    slots: u32,
    #[serde(default = "default_project")]
    project_root: String,
    #[serde(default = "fail_open")]
    policy: JobPolicy,
    #[serde(default = "build")]
    kind: JobKind,
    #[serde(default)]
    cancel_when_queued: bool,
}

/// `StormConfig::new`'s defaults unless given.
#[derive(Deserialize, Default)]
struct Config {
    max_queue_depth: Option<usize>,
    queue_timeout_ms: Option<u64>,
    fairness_window: Option<usize>,
    cancel_delay_ms: Option<u64>,
}

// The tolerances storm_control's own healthy-storm test passes.
fn default_fairness_tolerance() -> f64 {
    1.5
}
fn default_max_fallback_ratio() -> f64 {
    0.25
}
fn healthy() -> WorkerEligibility {
    WorkerEligibility::Healthy
}
fn one() -> u32 {
    1
}
fn default_project() -> String {
    "/data/projects/app".to_owned()
}
fn fail_open() -> JobPolicy {
    JobPolicy::FailOpen
}
fn build() -> JobKind {
    JobKind::Build
}

/// Simulate one storm: `{workers, jobs, config?, fairness_tolerance?, max_fallback_ratio?}` →
/// the JSONL event stream (as an array), the summary, and the five invariant verdicts.
#[wasm_bindgen]
pub fn storm(request: &str) -> String {
    let storm: Storm = match serde_json::from_str(request) {
        Ok(storm) => storm,
        Err(e) => return json!({ "error": format!("request: {e}") }).to_string(),
    };
    let workers: Vec<StormWorker> = storm
        .workers
        .iter()
        .map(|w| StormWorker::healthy(w.id.clone(), w.total_slots, w.speed).with_eligibility(w.eligibility))
        .collect();
    let jobs: Vec<StormJob> = storm
        .jobs
        .iter()
        .map(|j| {
            let job = StormJob::build(j.runtime_ms, j.slots, j.project_root.clone())
                .with_policy(j.policy)
                .with_kind(j.kind);
            if j.cancel_when_queued { job.cancelling() } else { job }
        })
        .collect();
    let mut cfg = StormConfig::new("rch-tool.com", "storm");
    let c = &storm.config;
    cfg.max_queue_depth = c.max_queue_depth.unwrap_or(cfg.max_queue_depth);
    cfg.queue_timeout_ms = c.queue_timeout_ms.unwrap_or(cfg.queue_timeout_ms);
    cfg.fairness_window = c.fairness_window.unwrap_or(cfg.fairness_window);
    cfg.cancel_delay_ms = c.cancel_delay_ms.unwrap_or(cfg.cancel_delay_ms);

    let run = simulate_storm(&workers, &jobs, &cfg);
    let invariants = check_all_invariants(&run, &workers, storm.fairness_tolerance, storm.max_fallback_ratio);
    json!({
        "config": {
            "max_queue_depth": cfg.max_queue_depth,
            "queue_timeout_ms": cfg.queue_timeout_ms,
            "fairness_window": cfg.fairness_window,
            "cancel_delay_ms": cfg.cancel_delay_ms,
        },
        "summary": run.summary,
        "events": run.events,
        "all_passed": all_passed(&invariants),
        "invariants": invariants,
    })
    .to_string()
}
