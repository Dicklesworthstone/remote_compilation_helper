//! Fleet management for worker deployments.
//!
//! This module provides centralized deployment, rollback, and monitoring
//! capabilities for the rch-wkr worker agent across all configured remote workers.

mod audit;
pub mod doctor;
mod dry_run;
mod executor;
mod history;
mod lock;
mod plan;
mod preflight;
mod progress;
mod rollback;
pub mod ssh;

pub use lock::{FleetLockGuard, RCH_FLEET_WAIT_SECS_ENV};

use crate::commands::load_setup_workers;
use crate::config::load_config;
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use anyhow::Result;

use crate::error::BinaryError;
use rch_common::{ApiError, ApiResponse, ErrorCode};
use std::path::{Path, PathBuf};

pub use audit::{AuditEventType, AuditLogger, DeploymentAuditEntry};
pub use dry_run::{DryRunResult, PotentialIssue, PredictedAction, WorkerPrediction};
pub use executor::{FleetExecutor, FleetResult};
pub(crate) use executor::{
    copy_binary_via_scp, ensure_binary_matches_worker, run_smoke_worker_scenarios,
    verify_installation as verify_worker_installation,
};
pub use history::{DeploymentHistoryEntry, HistoryManager};
pub use plan::{
    DeployOptions, DeployStep, DeploymentPlan, DeploymentStatus, DeploymentStrategy,
    WorkerDeployment,
};
pub use preflight::{PreflightIssue, PreflightResult, Severity, with_retry};
pub use progress::{DeployPhase, FleetProgress};
pub use rollback::{RollbackManager, WorkerBackup};
pub use ssh::{
    CommandOutput, FleetSshError, MockCommandResult, MockConnectivity, MockSshExecutor,
    SshExecutor, parse_disk_space, parse_version_string,
};

/// Deploy rch-wkr to workers.
///
/// If `skip_confirm` is false, prompts for confirmation before deploying.
#[allow(clippy::too_many_arguments)]
pub async fn deploy(
    ctx: &OutputContext,
    worker: Option<String>,
    parallel: usize,
    canary: Option<u8>,
    canary_wait: u64,
    no_toolchain: bool,
    force: bool,
    verify: bool,
    drain_first: bool,
    drain_timeout: u64,
    dry_run: bool,
    resume: bool,
    version: Option<String>,
    audit_log: Option<PathBuf>,
    skip_confirm: bool,
) -> Result<()> {
    use dialoguer::Confirm;
    let style = ctx.theme();

    let workers = fleet_workers(ctx, "fleet deploy")?;
    let target_workers = fleet_targets(ctx, "fleet deploy", &workers, worker.as_deref())?;

    // Determine deployment strategy
    let strategy = if let Some(percent) = canary {
        DeploymentStrategy::Canary {
            percent,
            wait_secs: canary_wait,
            auto_promote: true,
        }
    } else {
        DeploymentStrategy::AllAtOnce {
            parallelism: parallel,
        }
    };

    // Build deployment options
    let options = DeployOptions {
        force,
        verify,
        drain_first,
        drain_timeout,
        no_toolchain,
        resume,
        target_version: version,
    };

    // Create deployment plan
    let plan = DeploymentPlan::new(&target_workers, strategy, options)?;

    if !ctx.is_json() {
        println!("{}", style.format_header("Fleet Deployment"));
        println!();
        println!(
            "  {} Workers: {}",
            style.muted("→"),
            style.value(&target_workers.len().to_string())
        );
        println!(
            "  {} Strategy: {}",
            style.muted("→"),
            style.value(&format!("{:?}", plan.strategy))
        );
        println!(
            "  {} Parallel: {}",
            style.muted("→"),
            style.value(&parallel.to_string())
        );
        if drain_first {
            println!("  {} Drain first: {}", style.muted("→"), style.value("yes"));
        }
        println!();
    }

    // Handle dry run
    if dry_run {
        // Dry-run is read-only; skip the cooperative lock so it can be
        // exercised while another agent holds a deploy.
        let dry_run_result = dry_run::compute_dry_run(&plan, ctx).await?;
        dry_run::display_dry_run(&dry_run_result, ctx, "fleet deploy")?;
        return Ok(());
    }

    // Per-fleet cooperative lock — prevents two concurrent deploys from
    // racing on worker state (bd-5z2wa). Held for the rest of this function
    // via RAII; drop removes only the lock body this process wrote.
    let _fleet_lock = match lock::acquire("fleet-deploy") {
        Ok(guard) => guard,
        Err(err) => {
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "fleet deploy",
                    ApiError::new(ErrorCode::InternalStateError, err.to_string()),
                ))?;
            } else {
                println!("{} {}", StatusIndicator::Error.display(style), err);
            }
            // Another operation holds the fleet: nothing ran, so exit non-zero.
            return Err(crate::doctor::DoctorExit(1).into());
        }
    };

    // Prompt for confirmation unless skipped or in JSON mode
    if !skip_confirm && !ctx.is_json() {
        println!(
            "{} This will deploy rch-wkr to {} worker(s).",
            StatusIndicator::Warning.display(style),
            target_workers.len()
        );
        if drain_first {
            println!(
                "  {} Active builds will be drained first.",
                StatusIndicator::Info.display(style)
            );
        }
        let confirmed = Confirm::new()
            .with_prompt("Proceed with deployment?")
            .default(false)
            .interact()?;
        if !confirmed {
            println!("{} Aborted.", StatusIndicator::Info.display(style));
            return Ok(());
        }
        println!();
    }

    // Create audit logger if requested
    let audit_logger = if let Some(ref path) = audit_log {
        Some(AuditLogger::new(Some(path))?)
    } else {
        None
    };

    // Find local rch-wkr binary to deploy
    let local_binary = find_local_binary("rch-wkr")?;

    if !ctx.is_json() {
        println!(
            "  {} Binary: {}",
            style.muted("→"),
            style.value(&local_binary.display().to_string())
        );
        println!();
    }

    let executor = FleetExecutor::new(parallel, audit_logger, &target_workers, local_binary)?;
    // --drain-first: stop routing to the targets and wait for their in-flight
    // builds before replacing rch-wkr underneath them. A deploy that cannot
    // confirm the targets are idle is refused rather than run over live builds.
    let drained_for_deploy: Vec<String> = if drain_first {
        let ids: Vec<String> = target_workers.iter().map(|w| w.id.0.clone()).collect();
        // Only workers this deploy takes out of routing are handed back
        // afterwards; an operator's drain or disable must survive the deploy.
        let held_by_operator = match crate::status_display::query_daemon_full_status()
            .await
            .and_then(|status| operator_held_workers(&status.workers, &ids))
        {
            Ok(held) => held,
            Err(error) => {
                return reject_fleet(
                    ctx,
                    "fleet deploy",
                    fleet_failure(format!("Deploy refused (--drain-first): {error:#}")),
                );
            }
        };
        let mut drained = Vec::new();
        let mut refusal = None;
        for id in ids.iter().filter(|id| !held_by_operator.contains(id)) {
            match crate::status_display::drain_worker(id).await {
                Ok(()) => drained.push(id.clone()),
                Err(error) => {
                    refusal = Some(format!("could not drain {id}: {error:#}"));
                    break;
                }
            }
        }
        if refusal.is_none() {
            // A worker the operator left draining can still be finishing work.
            match wait_for_drained_idle(&ids, drain_timeout).await {
                Ok(busy) if busy.is_empty() => {}
                Ok(busy) => {
                    let names: Vec<String> = busy
                        .iter()
                        .map(|(id, slots)| format!("{id} ({slots} slot(s))"))
                        .collect();
                    refusal = Some(format!(
                        "workers still busy after {drain_timeout}s: {}",
                        names.join(", ")
                    ));
                }
                Err(error) => {
                    refusal = Some(format!("could not confirm workers are idle: {error:#}"));
                }
            }
        }
        if let Some(reason) = refusal {
            re_enable_workers(&drained).await;
            return reject_fleet(
                ctx,
                "fleet deploy",
                fleet_failure(format!("Deploy refused (--drain-first): {reason}")),
            );
        }
        drained
    } else {
        Vec::new()
    };

    // Execute deployment
    let result = executor.execute(plan, ctx).await;
    re_enable_workers(&drained_for_deploy).await;
    let result = result?;

    let response = deploy_response(&result);
    if ctx.is_json() {
        ctx.json(&response)?;
    } else {
        match &result {
            FleetResult::Success {
                deployed,
                skipped,
                failed,
            }
            | FleetResult::Failed {
                deployed,
                skipped,
                failed,
                ..
            } => {
                println!();
                println!(
                    "  {} Deployed: {}, Skipped: {}, Failed: {}",
                    style.muted("Summary:"),
                    style.success(&deployed.to_string()),
                    style.muted(&skipped.to_string()),
                    if *failed > 0 {
                        style.error(&failed.to_string())
                    } else {
                        style.muted("0")
                    }
                );
                if let FleetResult::Failed { failed_workers, .. } = &result {
                    println!(
                        "  {} {}",
                        style.error("Failed workers:"),
                        failed_workers.join(", ")
                    );
                }
            }
            FleetResult::CanaryPending {
                promoted,
                remaining,
                skipped,
                failed,
            } => {
                println!();
                println!(
                    "  {} Canary deployed to {} worker(s); {} still on the previous version \
                    (auto_promote off — fleet NOT fully rolled out). Skipped: {}, Failed: {}",
                    StatusIndicator::Warning.display(style),
                    style.success(&promoted.to_string()),
                    style.highlight(&remaining.to_string()),
                    style.muted(&skipped.to_string()),
                    if *failed > 0 {
                        style.error(&failed.to_string())
                    } else {
                        style.muted("0")
                    }
                );
                println!(
                    "  {} Promote the rest with a full `rch fleet deploy` (or re-run with \
                    auto-promote).",
                    style.muted("→")
                );
            }
            FleetResult::CanaryFailed { reason } => {
                println!();
                println!(
                    "{} Canary deployment failed: {}",
                    StatusIndicator::Error.display(style),
                    reason
                );
            }
            FleetResult::Aborted { reason } => {
                println!();
                println!(
                    "{} Deployment aborted: {}",
                    StatusIndicator::Warning.display(style),
                    reason
                );
            }
        }
    }

    if !response.success {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

fn deploy_response(result: &FleetResult) -> ApiResponse<&FleetResult> {
    let message = match result {
        FleetResult::Success { failed: 0, .. } | FleetResult::CanaryPending { failed: 0, .. } => {
            return ApiResponse::ok("fleet deploy", result);
        }
        FleetResult::Failed { failed_workers, .. } => {
            format!("Deployment failed on {}", failed_workers.join(", "))
        }
        FleetResult::CanaryFailed { reason } | FleetResult::Aborted { reason } => reason.clone(),
        // Older reports could label a partial deployment as Success.
        FleetResult::Success { failed, .. } | FleetResult::CanaryPending { failed, .. } => {
            format!("Deployment failed on {failed} worker(s)")
        }
    };
    let mut response = ApiResponse::err("fleet deploy", fleet_failure(message));
    response.data = Some(result);
    response
}

// A worker-side failure does not establish a problem with the local daemon.
fn fleet_failure(details: String) -> ApiError {
    let mut error = ApiError::new(ErrorCode::WorkerStateError, details);
    error.remediation = vec![
        "Inspect each failed worker with rch fleet verify --worker ID".into(),
        "After resolving the reported issues, retry rch fleet deploy --worker ID --verify from a compatible host".into(),
    ];
    error
}

/// Rollback workers to a previous version.
/// Rollback rch-wkr on workers to a previous version.
///
/// If `skip_confirm` is false, prompts for confirmation before rolling back.
pub async fn rollback(
    ctx: &OutputContext,
    worker: Option<String>,
    to_version: Option<String>,
    parallel: usize,
    verify: bool,
    dry_run: bool,
    skip_confirm: bool,
) -> Result<()> {
    use dialoguer::Confirm;

    let style = ctx.theme();

    let workers = fleet_workers(ctx, "fleet rollback")?;
    let target_workers = fleet_targets(ctx, "fleet rollback", &workers, worker.as_deref())?;

    if !ctx.is_json() {
        println!("{}", style.format_header("Fleet Rollback"));
        println!();
        println!(
            "  {} Workers: {}",
            style.muted("→"),
            style.value(&target_workers.len().to_string())
        );
        if let Some(ref ver) = to_version {
            println!(
                "  {} Target version: {}",
                style.muted("→"),
                style.value(ver)
            );
        } else {
            println!("  {} Target: previous version", style.muted("→"),);
        }
        println!();
    }

    if dry_run {
        if ctx.is_json() {
            #[derive(serde::Serialize)]
            struct RollbackDryRun<'a> {
                dry_run: bool,
                worker_count: usize,
                workers: Vec<&'a str>,
                target_version: Option<&'a str>,
            }
            let dry_run_result = RollbackDryRun {
                dry_run: true,
                worker_count: target_workers.len(),
                workers: target_workers.iter().map(|w| w.id.0.as_str()).collect(),
                target_version: to_version.as_deref(),
            };
            ctx.json(&ApiResponse::ok("fleet rollback", &dry_run_result))?;
        } else {
            println!(
                "  {} Would rollback {} worker(s)",
                style.muted("DRY RUN:"),
                target_workers.len()
            );
            for w in &target_workers {
                println!("    {} {}", style.muted("→"), w.id.0);
            }
        }
        return Ok(());
    }

    // Per-fleet cooperative lock — shared across deploy/rollback/drain so a
    // rollback cannot race with an in-progress deploy (bd-5z2wa).
    let _fleet_lock = match lock::acquire("fleet-rollback") {
        Ok(guard) => guard,
        Err(err) => {
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "fleet rollback",
                    ApiError::new(ErrorCode::InternalStateError, err.to_string()),
                ))?;
            } else {
                println!("{} {}", StatusIndicator::Error.display(style), err);
            }
            // Another operation holds the fleet: nothing ran, so exit non-zero.
            return Err(crate::doctor::DoctorExit(1).into());
        }
    };

    // Prompt for confirmation unless skipped or in JSON mode
    if !skip_confirm && !ctx.is_json() {
        println!(
            "{} This will rollback rch-wkr on {} worker(s).",
            StatusIndicator::Warning.display(style),
            target_workers.len()
        );
        if let Some(ref ver) = to_version {
            println!(
                "  {} Rolling back to version {}.",
                StatusIndicator::Info.display(style),
                ver
            );
        }
        let confirmed = Confirm::new()
            .with_prompt("Proceed with rollback?")
            .default(false)
            .interact()?;
        if !confirmed {
            println!("{} Aborted.", StatusIndicator::Info.display(style));
            return Ok(());
        }
        println!();
    }

    // Execute rollback
    let manager = RollbackManager::new()?;
    let results = manager
        .rollback_workers(
            &target_workers,
            to_version.as_deref(),
            parallel,
            verify,
            ctx,
        )
        .await?;

    let response = rollback_response(&results);
    if ctx.is_json() {
        ctx.json(&response)?;
    } else {
        let success_count = results.iter().filter(|r| r.success).count();
        let fail_count = results.len() - success_count;
        println!();
        println!(
            "  {} Rolled back: {}, Failed: {}",
            style.muted("Summary:"),
            style.success(&success_count.to_string()),
            if fail_count > 0 {
                style.error(&fail_count.to_string())
            } else {
                style.muted("0")
            }
        );
    }

    if !response.success {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

fn fleet_workers(ctx: &OutputContext, command: &str) -> Result<Vec<rch_common::WorkerConfig>> {
    match load_setup_workers() {
        Ok(workers) => Ok(workers),
        Err(error) => {
            let error = error.downcast::<ApiError>().unwrap_or_else(|error| {
                ApiError::new(ErrorCode::ConfigInvalidWorker, error.to_string())
            });
            reject_fleet(ctx, command, error)
        }
    }
}

fn reject_fleet<T>(ctx: &OutputContext, command: &str, error: ApiError) -> Result<T> {
    if ctx.is_json() {
        ctx.json(&ApiResponse::<()>::err(command, error))?;
    } else {
        println!("{} {}", StatusIndicator::Error.display(ctx.theme()), error);
    }
    Err(crate::doctor::DoctorExit(1).into())
}

/// Resolve the entire selection before taking a lock or contacting any worker.
/// A typo in one ID must never silently narrow a fleet operation.
fn fleet_targets<'a>(
    ctx: &OutputContext,
    command: &str,
    workers: &'a [rch_common::WorkerConfig],
    requested: Option<&str>,
) -> Result<Vec<&'a rch_common::WorkerConfig>> {
    let reject = |error| reject_fleet(ctx, command, error);
    if workers.is_empty() {
        return reject(ApiError::new(
            ErrorCode::ConfigNotFound,
            "No enabled workers configured. Run 'rch workers discover --add' first.",
        ));
    }
    let Some(requested) = requested else {
        return Ok(workers.iter().collect());
    };
    let ids: Vec<_> = requested.split(',').map(str::trim).collect();
    for &id in &ids {
        let mut matches = workers.iter().filter(|worker| worker.id.as_str() == id);
        if id.is_empty() || matches.next().is_none() {
            return reject(ApiError::new(
                ErrorCode::ConfigInvalidWorker,
                format!("Worker '{id}' not found"),
            ));
        }
        if matches.next().is_some() {
            return reject(ApiError::new(
                ErrorCode::ConfigInvalidWorker,
                format!("Multiple enabled workers have the ID '{id}'"),
            ));
        }
    }
    Ok(workers
        .iter()
        .filter(|worker| ids.contains(&worker.id.as_str()))
        .collect())
}

fn rollback_response(
    results: &[rollback::RollbackResult],
) -> ApiResponse<&[rollback::RollbackResult]> {
    let mut response = ApiResponse::ok("fleet rollback", results);
    let failed = results.iter().filter(|result| !result.success).count();
    if failed > 0 {
        // Keep every worker's outcome, including successes in a partial
        // rollback, while making the envelope agree with the command's exit.
        response.success = false;
        response.error = Some(ApiError::new(
            ErrorCode::WorkerStateError,
            format!(
                "Rollback failed for {} of {} worker(s). See per-worker results.",
                failed,
                results.len()
            ),
        ));
    }
    response
}

/// Show fleet deployment status.
pub async fn status(ctx: &OutputContext, worker: Option<String>, watch: bool) -> Result<()> {
    let style = ctx.theme();
    let workers = fleet_workers(ctx, "fleet status")?;
    let target_workers = fleet_targets(ctx, "fleet status", &workers, worker.as_deref())?;

    // Load configuration for fleet operations
    let config = load_config().unwrap_or_default();
    let fleet_config = &config.fleet;

    // Get status for each worker
    let status_results = preflight::get_fleet_status(&target_workers, ctx, fleet_config).await?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("fleet status", &status_results))?;
        return Ok(());
    }

    println!("{}", style.format_header("Fleet Status"));
    println!();

    for result in &status_results {
        let status_icon = if result.healthy {
            StatusIndicator::Success.display(style)
        } else if result.reachable {
            StatusIndicator::Warning.display(style)
        } else {
            StatusIndicator::Error.display(style)
        };

        println!(
            "  {} {} {}",
            status_icon,
            style.highlight(&result.worker_id),
            if let Some(ref ver) = result.version {
                style.muted(&format!("({})", ver))
            } else {
                style.muted("(unknown)")
            }
        );

        if !result.issues.is_empty() {
            for issue in &result.issues {
                println!("      {} {}", style.muted("⚠"), issue);
            }
        }
    }

    if watch {
        // Re-query every worker on each refresh; a stale screen that merely
        // sleeps would claim a live view it does not have.
        loop {
            println!();
            println!(
                "  {} refreshing every {}s, Ctrl+C to exit",
                style.muted("Watching..."),
                FLEET_STATUS_WATCH_INTERVAL.as_secs()
            );
            tokio::time::sleep(FLEET_STATUS_WATCH_INTERVAL).await;
            println!();
            println!(
                "{}",
                style.muted(&format!(
                    "── {} ──",
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
                ))
            );
            Box::pin(status(ctx, worker.clone(), false)).await?;
        }
    }

    Ok(())
}

const FLEET_STATUS_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(serde::Serialize)]
struct WorkerVerification {
    worker_id: String,
    #[serde(flatten)]
    checks: PreflightResult,
}

impl WorkerVerification {
    fn new(worker_id: &str, mut checks: PreflightResult) -> Self {
        if checks.ssh_ok
            && checks.current_version.is_none()
            && !checks.issues.iter().any(|issue| issue.check == "rch-wkr")
        {
            checks.issues.push(PreflightIssue {
                severity: Severity::Error,
                check: "rch-wkr".to_owned(),
                message: "rch-wkr is not installed".to_owned(),
                remediation: Some(format!(
                    "Run rch fleet deploy --worker {worker_id} --verify"
                )),
            });
        }
        Self {
            worker_id: worker_id.to_owned(),
            checks,
        }
    }

    fn passed(&self) -> bool {
        let checks = &self.checks;
        checks.ssh_ok
            && checks.disk_ok
            && checks.rsync_ok
            && checks.zstd_ok
            && checks.rustup_ok
            && checks.current_version.is_some()
            && checks.issues.is_empty()
    }
}

fn verify_response(results: &[WorkerVerification]) -> ApiResponse<&[WorkerVerification]> {
    let failed: Vec<_> = results
        .iter()
        .filter(|row| !row.passed())
        .map(|row| row.worker_id.as_str())
        .collect();
    let mut response = ApiResponse::ok("fleet verify", results);
    if !failed.is_empty() {
        response.success = false;
        response.error = Some(fleet_failure(format!(
            "Verification failed on {}",
            failed.join(", ")
        )));
    }
    response
}

/// Verify worker installations.
pub async fn verify(ctx: &OutputContext, worker: Option<String>) -> Result<()> {
    let style = ctx.theme();
    let workers = fleet_workers(ctx, "fleet verify")?;
    let target_workers = fleet_targets(ctx, "fleet verify", &workers, worker.as_deref())?;

    // Load configuration for fleet operations
    let config = load_config().unwrap_or_default();
    let fleet_config = &config.fleet;

    if !ctx.is_json() {
        println!("{}", style.format_header("Fleet Verification"));
        println!();
    }

    // Run preflight checks on each worker
    let mut results = Vec::new();

    for w in &target_workers {
        let checks = preflight::run_preflight(w, ctx, fleet_config).await?;
        let row = WorkerVerification::new(w.id.as_str(), checks);

        if !ctx.is_json() {
            let result = &row.checks;
            let status_icon = if row.passed() {
                StatusIndicator::Success.display(style)
            } else {
                StatusIndicator::Error.display(style)
            };

            println!(
                "  {} {} {}",
                status_icon,
                style.highlight(&w.id.0),
                if let Some(ref ver) = result.current_version {
                    style.muted(&format!("v{}", ver))
                } else {
                    style.muted("(unverified)")
                }
            );

            if !result.issues.is_empty() {
                for issue in &result.issues {
                    println!(
                        "      {} [{:?}] {}",
                        style.muted("→"),
                        issue.severity,
                        issue.message
                    );
                }
            }
        }

        results.push(row);
    }

    let response = verify_response(&results);
    if ctx.is_json() {
        ctx.json(&response)?;
    } else {
        println!();
        if response.success {
            println!(
                "  {} All {} workers verified successfully",
                StatusIndicator::Success.display(style),
                target_workers.len()
            );
        } else {
            println!(
                "  {} Some workers have issues",
                StatusIndicator::Warning.display(style)
            );
        }
    }

    if !response.success {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

/// Drain workers before maintenance.
///
/// If `skip_confirm` is false, prompts for confirmation before draining.
pub async fn drain(
    ctx: &OutputContext,
    worker: Option<String>,
    all: bool,
    timeout: u64,
    skip_confirm: bool,
) -> Result<()> {
    use dialoguer::Confirm;

    let style = ctx.theme();

    // Require exactly one selector. Never let --all override a specific request.
    if worker.is_some() == all {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<()>::err(
                "fleet drain",
                ApiError::new(
                    ErrorCode::ConfigValidationError,
                    "Specify either a worker ID or --all",
                ),
            ))?;
        } else {
            println!(
                "{} Specify either {} or {}",
                StatusIndicator::Error.display(style),
                style.highlight("<worker>"),
                style.highlight("--all")
            );
        }
        // A drain that did nothing must not exit 0: callers script on it.
        return Err(crate::doctor::DoctorExit(1).into());
    }

    let workers = fleet_workers(ctx, "fleet drain")?;
    let target_workers = if all {
        // Explicit --all is an idempotent no-op for an empty fleet.
        workers.iter().collect()
    } else {
        fleet_targets(ctx, "fleet drain", &workers, worker.as_deref())?
    };

    if !ctx.is_json() {
        println!("{}", style.format_header("Fleet Drain"));
        println!();
        println!(
            "  {} Draining {} worker(s) with timeout {}s",
            style.muted("→"),
            target_workers.len(),
            timeout
        );
        println!();
    }

    // Per-fleet cooperative lock — drain mutates routing state so concurrent
    // drains would race (bd-5z2wa).
    let _fleet_lock = match lock::acquire("fleet-drain") {
        Ok(guard) => guard,
        Err(err) => {
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "fleet drain",
                    ApiError::new(ErrorCode::InternalStateError, err.to_string()),
                ))?;
            } else {
                println!("{} {}", StatusIndicator::Error.display(style), err);
            }
            // Another operation holds the fleet: nothing ran, so exit non-zero.
            return Err(crate::doctor::DoctorExit(1).into());
        }
    };

    // Prompt for confirmation unless skipped or in JSON mode
    if !skip_confirm && !ctx.is_json() {
        println!(
            "{} This will drain {} worker(s), stopping new job routing.",
            StatusIndicator::Warning.display(style),
            target_workers.len()
        );
        if all {
            println!(
                "  {} ALL workers will be drained!",
                StatusIndicator::Warning.display(style)
            );
        }
        let confirmed = Confirm::new()
            .with_prompt("Proceed with drain?")
            .default(false)
            .interact()?;
        if !confirmed {
            println!("{} Aborted.", StatusIndicator::Info.display(style));
            return Ok(());
        }
        println!();
    }

    // Drain each worker through the daemon. A worker counts as drained only
    // when the daemon acknowledged it; anything else is reported as failed.
    let mut drained: Vec<String> = Vec::new();
    let mut failed: Vec<(String, String)> = Vec::new();
    for w in &target_workers {
        if !ctx.is_json() {
            println!(
                "  {} Draining {}...",
                StatusIndicator::Pending.display(style),
                style.highlight(&w.id.0)
            );
        }
        match crate::status_display::drain_worker(&w.id.0).await {
            Ok(()) => {
                if !ctx.is_json() {
                    println!(
                        "  {} {} drained (no new builds will be routed to it)",
                        StatusIndicator::Success.display(style),
                        style.highlight(&w.id.0)
                    );
                }
                drained.push(w.id.0.clone());
            }
            Err(error) => {
                if !ctx.is_json() {
                    println!(
                        "  {} {} not drained: {error:#}",
                        StatusIndicator::Error.display(style),
                        style.highlight(&w.id.0)
                    );
                }
                failed.push((w.id.0.clone(), format!("{error:#}")));
            }
        }
    }

    // Draining stops new routing; in-flight builds keep running. Wait up to
    // `timeout` seconds for them so a caller can safely take workers down.
    let still_busy = wait_for_drained_idle(&drained, timeout).await;
    if !ctx.is_json() {
        match &still_busy {
            Ok(busy) if busy.is_empty() => {}
            Ok(busy) => {
                for (id, slots) in busy {
                    println!(
                        "  {} {} still has {} slot(s) in use after {}s",
                        StatusIndicator::Warning.display(style),
                        style.highlight(id),
                        slots,
                        timeout
                    );
                }
            }
            Err(error) => println!(
                "  {} Could not confirm in-flight builds finished: {error:#}",
                StatusIndicator::Warning.display(style)
            ),
        }
    }

    if ctx.is_json() {
        let busy_json = match &still_busy {
            Ok(busy) => serde_json::json!(
                busy.iter()
                    .map(|(id, slots)| serde_json::json!({"worker_id": id, "used_slots": slots}))
                    .collect::<Vec<_>>()
            ),
            Err(_) => serde_json::Value::Null,
        };
        if failed.is_empty() {
            ctx.json(&ApiResponse::ok(
                "fleet drain",
                serde_json::json!({
                    "workers_drained": drained,
                    "still_busy": busy_json,
                    "idle_confirmed": matches!(&still_busy, Ok(busy) if busy.is_empty()),
                    "timeout": timeout,
                }),
            ))?;
        } else {
            let failed_ids: Vec<&str> = failed.iter().map(|(id, _)| id.as_str()).collect();
            let details: Vec<String> = failed
                .iter()
                .map(|(id, error)| format!("{id}: {error}"))
                .collect();
            ctx.json(&ApiResponse::<()>::err(
                "fleet drain",
                ApiError::new(
                    ErrorCode::WorkerStateError,
                    format!(
                        "{} of {} worker(s) were not drained",
                        failed.len(),
                        target_workers.len()
                    ),
                )
                .with_details(details.join("; "))
                .with_context("failed_workers", failed_ids.join(","))
                .with_context("drained_workers", drained.join(",")),
            ))?;
        }
    }

    if failed.is_empty() {
        Ok(())
    } else {
        Err(crate::doctor::DoctorExit(1).into())
    }
}

fn observed_worker<'a>(
    workers: &'a [crate::status_types::WorkerStatusFromApi],
    id: &str,
) -> Result<&'a crate::status_types::WorkerStatusFromApi> {
    let mut matches = workers.iter().filter(|worker| worker.id == id);
    let Some(worker) = matches.next() else {
        anyhow::bail!("Worker {id} is missing from daemon status");
    };
    anyhow::ensure!(
        matches.next().is_none(),
        "Duplicate worker {id} in daemon status"
    );
    Ok(worker)
}

fn out_of_routing(status: &str) -> bool {
    matches!(status, "draining" | "drained" | "disabled")
}

/// Check every target before the first mutation. A pinned-only worker can
/// still accept jobs and enabling it after a full drain would lose the hold.
fn operator_held_workers(
    workers: &[crate::status_types::WorkerStatusFromApi],
    targets: &[String],
) -> Result<Vec<String>> {
    let mut held = Vec::new();
    for id in targets {
        let worker = observed_worker(workers, id)?;
        anyhow::ensure!(
            worker.status != "pinned_only",
            "Worker {id} accepts pinned jobs. Run `rch workers drain {id}` before deploying, then restore the pinned-only policy after maintenance."
        );
        if out_of_routing(&worker.status) {
            held.push(id.clone());
        }
    }
    Ok(held)
}

/// Return workers drained for a deploy to routing. Best-effort: a failure is
/// logged, because the deploy outcome is already decided and the operator can
/// re-run `rch workers enable`.
async fn re_enable_workers(workers: &[String]) {
    for id in workers {
        if let Err(error) = crate::status_display::enable_worker(id).await {
            tracing::warn!(
                "could not re-enable {id} after deploy: {error:#}; run `rch workers enable {id}`"
            );
        }
    }
}

/// Poll the daemon until none of `workers` has slots in use, or `timeout_secs`
/// elapses. Returns the workers still busy (empty when all went idle).
async fn wait_for_drained_idle(
    workers: &[String],
    timeout_secs: u64,
) -> Result<Vec<(String, u32)>> {
    if workers.is_empty() {
        return Ok(Vec::new());
    }
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(timeout_secs);
    loop {
        let status = crate::status_display::query_daemon_full_status().await?;
        let mut busy = Vec::new();
        for id in workers {
            let worker = observed_worker(&status.workers, id)?;
            anyhow::ensure!(
                out_of_routing(&worker.status),
                "Daemon no longer confirms a full drain for worker {id}"
            );
            if worker.used_slots > 0 {
                busy.push((id.clone(), worker.used_slots));
            }
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if busy.is_empty() || remaining.is_zero() {
            return Ok(busy);
        }
        tokio::time::sleep(remaining.min(std::time::Duration::from_secs(2))).await;
    }
}

/// Show deployment history.
pub async fn history(ctx: &OutputContext, limit: usize, worker: Option<String>) -> Result<()> {
    let style = ctx.theme();

    let manager = HistoryManager::new()?;
    let entries = manager.get_history(limit, worker.as_deref())?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("fleet history", &entries))?;
        return Ok(());
    }

    println!("{}", style.format_header("Deployment History"));
    println!();

    if entries.is_empty() {
        println!("  {} No deployment history found", style.muted("→"));
        return Ok(());
    }

    for entry in &entries {
        let status_icon = if entry.success {
            StatusIndicator::Success.display(style)
        } else {
            StatusIndicator::Error.display(style)
        };

        println!(
            "  {} {} {} → {} ({})",
            status_icon,
            style.muted(&entry.timestamp),
            style.highlight(&entry.worker_id),
            style.value(&entry.version),
            style.muted(&format!("{}ms", entry.duration_ms))
        );
    }

    Ok(())
}

/// Find a local binary in common locations.
fn find_local_binary(name: &str) -> Result<PathBuf> {
    let current_exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let home_dir = dirs::home_dir();
    let path_binary = which::which(name).ok();
    let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();

    for loc in local_binary_candidate_locations(
        name,
        current_exe_dir.as_deref(),
        home_dir.as_deref(),
        path_binary.as_deref(),
        cargo_target_dir.as_deref(),
        cwd.as_deref(),
    ) {
        if loc.exists() && loc.is_file() {
            return Ok(loc);
        }
    }

    Err(BinaryError::NotFound {
        name: name.to_string(),
    }
    .into())
}

fn local_binary_candidate_locations(
    name: &str,
    current_exe_dir: Option<&Path>,
    home_dir: Option<&Path>,
    path_binary: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let mut locations = Vec::new();

    if let Some(dir) = current_exe_dir {
        locations.push(dir.join(name));
    }

    if let Some(home) = home_dir {
        locations.push(home.join(".local/bin").join(name));
        locations.push(home.join(".cargo/bin").join(name));
    }

    locations.push(PathBuf::from("/usr/local/bin").join(name));
    locations.push(PathBuf::from("/usr/bin").join(name));

    if let Some(path) = path_binary {
        locations.push(path.to_path_buf());
    }

    if let Some(target_dir) = cargo_target_dir {
        locations.push(target_dir.join("release").join(name));
        locations.push(target_dir.join("debug").join(name));
    }

    if let Some(cwd) = cwd {
        locations.push(cwd.join("target/release").join(name));
        locations.push(cwd.join("target/debug").join(name));
    }

    locations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::set_test_config_dir_override;
    use crate::ui::context::{ColorChoice, OutputConfig, OutputContext, OutputFormat, OutputMode};
    use crate::ui::writer::{OutputWriter, SharedOutputBuffer};

    #[test]
    fn drain_first_leaves_operator_held_workers_alone() {
        let worker = |id: &str, status: &str| {
            serde_json::from_value::<crate::status_types::WorkerStatusFromApi>(serde_json::json!({
                "id": id, "host": "h", "user": "u", "status": status,
                "circuit_state": "closed", "used_slots": 0, "total_slots": 4,
                "speed_score": 1.0, "last_error": null
            }))
            .unwrap()
        };
        let workers = [
            worker("a", "healthy"),
            worker("b", "draining"),
            worker("c", "drained"),
            worker("d", "disabled"),
            worker("e", "unreachable"),
            worker("f", "disabled"),
        ];
        let targets: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).to_vec();
        assert_eq!(
            operator_held_workers(&workers, &targets).unwrap(),
            ["b", "c", "d"].map(String::from).to_vec(),
            "only out-of-routing targets are held; non-targets are ignored"
        );
        assert!(operator_held_workers(&workers[..4], &targets).is_err());
        let mut conflicting = workers.to_vec();
        conflicting.push(worker("a", "drained"));
        assert!(operator_held_workers(&conflicting, &targets).is_err());
        let mut pinned = workers;
        pinned[4] = worker("e", "pinned_only");
        let error = operator_held_workers(&pinned, &targets).unwrap_err();
        assert!(error.to_string().contains("rch workers drain e"));
    }

    fn machine_ctx(format: OutputFormat) -> (OutputContext, SharedOutputBuffer) {
        let stdout = SharedOutputBuffer::new();
        let stderr = SharedOutputBuffer::new();

        let ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Json),
                color: ColorChoice::Never,
                format,
                ..OutputConfig::default()
            },
            stdout.as_writer(false),
            stderr.as_writer(false),
        );

        (ctx, stdout)
    }

    // Keep unit tests independent of the dispatcher's real workers.toml.
    struct TestFleet;

    impl TestFleet {
        fn new(configured: bool) -> Self {
            let dir = tempfile::tempdir().unwrap().keep();
            if configured {
                std::fs::write(
                    dir.join("workers.toml"),
                    "[[workers]]\nid = 'one'\nhost = 'mock://one.local'\n",
                )
                .unwrap();
            }
            set_test_config_dir_override(Some(dir));
            Self
        }
    }

    impl Drop for TestFleet {
        fn drop(&mut self) {
            set_test_config_dir_override(None);
        }
    }

    fn plain_ctx() -> OutputContext {
        let stdout = SharedOutputBuffer::new();
        let stderr = SharedOutputBuffer::new();

        OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Plain),
                color: ColorChoice::Never,
                ..OutputConfig::default()
            },
            stdout.as_writer(false),
            stderr.as_writer(false),
        )
    }

    fn parse_output(stdout: &SharedOutputBuffer, format: OutputFormat) -> serde_json::Value {
        let raw = stdout.to_string_lossy();
        let json = match format {
            OutputFormat::Json => raw,
            OutputFormat::Toon => toon_rust::toon_to_json(&raw).unwrap(),
        };
        serde_json::from_str(&json).expect("expected one structured response")
    }

    fn assert_rejected(
        error: anyhow::Error,
        stdout: &SharedOutputBuffer,
        format: OutputFormat,
        command: &str,
        code: ErrorCode,
    ) {
        assert_eq!(
            error.downcast_ref::<crate::doctor::DoctorExit>().unwrap().0,
            1,
            "{command}"
        );
        let value = parse_output(stdout, format);
        assert_eq!(value["command"], command);
        assert_eq!(value["success"], false, "{value}");
        assert_eq!(value["error"]["code"], code.code_string(), "{value}");
        assert!(value["data"].is_null(), "{value}");
    }

    #[test]
    fn binary_candidates_prefer_installed_sibling_over_stale_cargo_target() {
        let candidates = local_binary_candidate_locations(
            "rch-wkr",
            Some(Path::new("/home/ubuntu/.local/bin")),
            Some(Path::new("/home/ubuntu")),
            Some(Path::new("/data/tmp/cargo-target/release/rch-wkr")),
            Some(Path::new("/data/tmp/cargo-target")),
            Some(Path::new("/data/projects/remote_compilation_helper")),
        );

        let installed_sibling = PathBuf::from("/home/ubuntu/.local/bin/rch-wkr");
        let stale_target = PathBuf::from("/data/tmp/cargo-target/release/rch-wkr");

        assert_eq!(candidates.first(), Some(&installed_sibling));

        let installed_position = candidates
            .iter()
            .position(|path| path == &installed_sibling)
            .expect("installed sibling should be considered");
        let stale_target_position = candidates
            .iter()
            .position(|path| path == &stale_target)
            .expect("cargo target fallback should still be considered");

        assert!(
            installed_position < stale_target_position,
            "installed binary must win over stale CARGO_TARGET_DIR fallback"
        );
    }

    async fn deploy_dry_run(ctx: &OutputContext, worker: Option<String>) -> Result<()> {
        deploy(
            ctx, worker, 2, None, 0, false, false, true, false, 0, true, false, None, None, true,
        )
        .await
    }

    #[tokio::test]
    async fn deploy_dry_run_emits_json_response() {
        let _fleet = TestFleet::new(true);
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        deploy_dry_run(&ctx, None).await.unwrap();

        let value = parse_output(&stdout, OutputFormat::Json);
        assert_eq!(value["command"], "fleet deploy");
        assert_eq!(value["success"], true);
        assert_eq!(value["data"]["predictions"][0]["worker_id"], "one");
    }

    #[test]
    fn deployment_reports_keep_counts_and_reject_failed_or_aborted_rollouts() {
        let failed = FleetResult::Failed {
            deployed: 2,
            skipped: 1,
            failed: 1,
            failed_workers: vec!["broken".to_owned()],
        };
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (ctx, out) = machine_ctx(format);
            ctx.json(&deploy_response(&failed)).unwrap();
            let json = parse_output(&out, format);
            assert_eq!(json["success"], false);
            assert_eq!(json["error"]["code"], "RCH-E206");
            assert_eq!(json["data"]["status"], "Failed");
            // toon_rust decodes every number as f64: require the exact integer
            // in JSON and an exactly integral f64 of the same value in TOON.
            let count = |field: &str| match format {
                OutputFormat::Json => json["data"][field].as_u64(),
                OutputFormat::Toon => json["data"][field]
                    .as_f64()
                    .filter(|value| value.fract() == 0.0 && *value >= 0.0)
                    .map(|value| value as u64),
            };
            assert_eq!(count("deployed"), Some(2), "{format:?}");
            assert_eq!(count("skipped"), Some(1), "{format:?}");
            assert_eq!(count("failed"), Some(1), "{format:?}");
            assert_eq!(json["data"]["failed_workers"][0], "broken");
        }
        for outcome in [
            FleetResult::CanaryFailed {
                reason: "refused".into(),
            },
            FleetResult::Aborted {
                reason: "interrupted".into(),
            },
            FleetResult::Success {
                deployed: 1,
                skipped: 0,
                failed: 1,
            },
        ] {
            let response = deploy_response(&outcome);
            assert!(!response.success);
            assert!(response.error.is_some());
        }
        for outcome in [
            FleetResult::Success {
                deployed: 1,
                skipped: 2,
                failed: 0,
            },
            FleetResult::CanaryPending {
                promoted: 1,
                remaining: 2,
                skipped: 0,
                failed: 0,
            },
        ] {
            assert!(deploy_response(&outcome).success);
        }
    }

    #[test]
    fn verification_keeps_healthy_workers_and_explains_a_missing_installation() {
        let checks = PreflightResult {
            ssh_ok: true,
            disk_space_mb: 50000,
            disk_ok: true,
            rsync_ok: true,
            zstd_ok: true,
            rustup_ok: true,
            current_version: Some("2.1.44".into()),
            issues: Vec::new(),
        };
        let good = WorkerVerification::new("ready", checks.clone());
        assert!(verify_response(std::slice::from_ref(&good)).success);
        let missing = WorkerVerification::new(
            "missing",
            PreflightResult {
                current_version: None,
                ..checks
            },
        );
        let rows = [good, missing];
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (ctx, out) = machine_ctx(format);
            ctx.json(&verify_response(&rows)).unwrap();
            let json = parse_output(&out, format);
            assert_eq!(json["success"], false);
            assert_eq!(json["data"][0]["worker_id"], "ready");
            assert_eq!(json["data"][0]["current_version"], "2.1.44");
            assert_eq!(json["data"][1]["worker_id"], "missing");
            assert_eq!(json["data"][1]["issues"][0]["check"], "rch-wkr");
            assert_eq!(json["error"]["code"], "RCH-E206");
        }
    }

    #[test]
    fn rollback_response_reports_partial_failure_without_losing_worker_outcomes() {
        let succeeded = rollback::RollbackResult {
            worker_id: "healthy".to_string(),
            success: true,
            rolled_back_to: Some("0.9.0".to_string()),
            error: None,
        };
        let failed = rollback::RollbackResult {
            worker_id: "unreachable".to_string(),
            success: false,
            rolled_back_to: None,
            error: Some("remote rollback result is unconfirmed".to_string()),
        };
        let results = [succeeded.clone(), failed];
        let response = rollback_response(&results);
        assert!(
            !response.success,
            "partial failure must produce a failure exit"
        );
        assert_eq!(
            response.error.as_ref().unwrap().code,
            ApiError::from_code(ErrorCode::WorkerStateError).code
        );
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["success"], false);
        assert_eq!(json["data"][0]["worker_id"], "healthy");
        assert_eq!(json["data"][0]["rolled_back_to"], "0.9.0");
        assert_eq!(json["data"][1]["success"], false);
        assert_eq!(
            json["data"][1]["error"],
            results[1].error.as_deref().unwrap()
        );

        let successful_results = [succeeded];
        let success = rollback_response(&successful_results);
        assert!(success.success);
        assert!(success.error.is_none());
        assert_eq!(success.data.unwrap().len(), 1);
    }

    #[test]
    fn fleet_target_selection_rejects_empty_and_unmatched_fleets() {
        let worker = |id: &str| rch_common::WorkerConfig {
            id: rch_common::WorkerId::new(id),
            host: format!("mock://{id}.local"),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        };
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        assert_rejected(
            fleet_targets(&ctx, "fleet rollback", &[], None).unwrap_err(),
            &stdout,
            OutputFormat::Json,
            "fleet rollback",
            ErrorCode::ConfigNotFound,
        );
        let workers = [worker("one"), worker("two")];
        for selector in ["missing", "", " , ", "one,missing", "one,", ",two"] {
            let (ctx, stdout) = machine_ctx(OutputFormat::Json);
            assert_rejected(
                fleet_targets(&ctx, "fleet rollback", &workers, Some(selector)).unwrap_err(),
                &stdout,
                OutputFormat::Json,
                "fleet rollback",
                ErrorCode::ConfigInvalidWorker,
            );
        }
        let ambiguous = [worker("one"), worker("two"), worker("two")];
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        assert_rejected(
            fleet_targets(&ctx, "fleet drain", &ambiguous, Some("one,two")).unwrap_err(),
            &stdout,
            OutputFormat::Json,
            "fleet drain",
            ErrorCode::ConfigInvalidWorker,
        );
        let select = |ids| fleet_targets(&ctx, "fleet rollback", &workers, ids).unwrap();
        let selected = select(Some(" two , one "));
        assert_eq!(
            selected
                .iter()
                .map(|worker| worker.id.0.as_str())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert_eq!(select(None).len(), 2);
        assert_eq!(select(Some("one,one")).len(), 1);
    }

    #[tokio::test]
    async fn rollback_dry_run_emits_json_response() {
        let _fleet = TestFleet::new(true);
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        rollback(&ctx, None, None, 2, false, true, true)
            .await
            .unwrap();

        let value = parse_output(&stdout, OutputFormat::Json);
        assert_eq!(value["command"], "fleet rollback");
        assert_eq!(value["success"], true);
        assert_eq!(value["data"]["dry_run"], true);
        assert_eq!(value["data"]["worker_count"], 1);
        assert_eq!(value["data"]["workers"][0], "one");
    }

    #[tokio::test]
    async fn deployment_preview_rejects_bad_destinations_before_planning() {
        for invalid in [
            "id='missing-host'",
            "id='one'\nhost='duplicate.invalid'",
            "id='bad'\nhost='bad.invalid'\nenabled='false'",
            "id='worker1'\nhost='192.0.2.10'",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let _guard = crate::commands::TestConfigDirGuard::new(dir.path().to_owned());
            std::fs::write(
                dir.path().join("workers.toml"),
                format!("[[workers]]\nid='one'\nhost='one.invalid'\n[[workers]]\n{invalid}\n"),
            )
            .unwrap();
            for format in [OutputFormat::Json, OutputFormat::Toon] {
                let (ctx, out) = machine_ctx(format);
                let error = deploy_dry_run(&ctx, None).await.unwrap_err();
                assert_rejected(
                    error,
                    &out,
                    format,
                    "fleet deploy",
                    ErrorCode::ConfigInvalidWorker,
                );
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let _guard = crate::commands::TestConfigDirGuard::new(dir.path().to_owned());
        std::fs::write(
            dir.path().join("workers.toml"),
            "[[workers]]\nid='one'\nhost='one.invalid'\n[[workers]]\nenabled=false\n",
        )
        .unwrap();
        let (ctx, out) = machine_ctx(OutputFormat::Json);
        deploy_dry_run(&ctx, None).await.unwrap();
        let response = parse_output(&out, OutputFormat::Json);
        let predictions = response["data"]["predictions"].as_array().unwrap();
        assert_eq!(predictions.len(), 1);
        assert_eq!(predictions[0]["worker_id"], "one");
    }

    #[tokio::test]
    async fn fleet_commands_reject_missing_and_partial_targets() {
        for (configured, selector) in [
            (false, None),
            (true, Some("missing")),
            (true, Some("one,missing")),
        ] {
            let _fleet = TestFleet::new(configured);
            let code = if configured {
                ErrorCode::ConfigInvalidWorker
            } else {
                ErrorCode::ConfigNotFound
            };
            for format in [OutputFormat::Json, OutputFormat::Toon] {
                let worker = || selector.map(String::from);
                let (ctx, out) = machine_ctx(format);
                let error = deploy_dry_run(&ctx, worker()).await.unwrap_err();
                assert_rejected(error, &out, format, "fleet deploy", code);

                let (ctx, out) = machine_ctx(format);
                let error = rollback(&ctx, worker(), None, 2, false, true, true)
                    .await
                    .unwrap_err();
                assert_rejected(error, &out, format, "fleet rollback", code);

                let (ctx, out) = machine_ctx(format);
                let error = status(&ctx, worker(), false).await.unwrap_err();
                assert_rejected(error, &out, format, "fleet status", code);

                let (ctx, out) = machine_ctx(format);
                let error = verify(&ctx, worker()).await.unwrap_err();
                assert_rejected(error, &out, format, "fleet verify", code);
            }
        }
    }

    #[tokio::test]
    async fn deploy_propagates_delivery_errors_for_success_and_rejection() {
        use crate::ui::context::OutputError;

        let _fleet = TestFleet::new(true);
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            for worker in ["one", "missing"] {
                let ctx = OutputContext::with_writers(
                    OutputConfig {
                        json: true,
                        format,
                        ..Default::default()
                    },
                    OutputWriter::new(std::io::Cursor::new([0_u8; 7]), false),
                    OutputWriter::stderr(),
                );
                let error = deploy_dry_run(&ctx, Some(worker.into())).await.unwrap_err();
                assert!(matches!(
                    error.downcast_ref::<OutputError>(),
                    Some(OutputError::Delivery(_))
                ));
            }
        }
    }

    #[tokio::test]
    async fn drain_requires_worker_or_all_in_json_mode() {
        let _fleet = TestFleet::new(false);
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        assert_rejected(
            drain(&ctx, None, false, 10, true).await.unwrap_err(),
            &stdout,
            OutputFormat::Json,
            "fleet drain",
            ErrorCode::ConfigValidationError,
        );
    }

    #[tokio::test]
    async fn drain_rejects_missing_worker_in_machine_modes() {
        let _fleet = TestFleet::new(true);
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (ctx, out) = machine_ctx(format);
            let error = drain(&ctx, Some("missing".into()), false, 0, true)
                .await
                .unwrap_err();
            assert_rejected(
                error,
                &out,
                format,
                "fleet drain",
                ErrorCode::ConfigInvalidWorker,
            );
        }
    }

    // Keep drain --all in the isolated subprocess suite rch/tests/fleet_drain_daemon.rs.
    // In-process tests can still reach the dispatcher's daemon, which led to
    // draining the entire live fleet on 2026-09-28.

    #[tokio::test]
    async fn history_emits_json_response() {
        let (ctx, stdout) = machine_ctx(OutputFormat::Json);
        history(&ctx, 5, None).await.unwrap();

        let value = parse_output(&stdout, OutputFormat::Json);
        assert_eq!(value["command"], "fleet history");
        assert_eq!(value["success"], true);
    }

    #[tokio::test]
    async fn non_json_modes_do_not_panic() {
        let _fleet = TestFleet::new(true);
        let ctx = plain_ctx();

        deploy_dry_run(&ctx, None).await.unwrap();
        rollback(&ctx, None, None, 2, false, true, true)
            .await
            .unwrap();
        for result in [
            status(&ctx, Some("missing".into()), false).await,
            verify(&ctx, Some("missing".into())).await,
            drain(&ctx, None, false, 10, true).await,
        ] {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<crate::doctor::DoctorExit>().unwrap().0,
                1
            );
        }
        history(&ctx, 5, None).await.unwrap();
    }
}
