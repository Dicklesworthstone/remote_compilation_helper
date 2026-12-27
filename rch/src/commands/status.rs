//! Status and diagnostics commands.
//!
//! This module contains commands for diagnosing RCH behavior, running self-tests,
//! and checking overall system status.

mod load;

use crate::hook::{
    cargo_job_count_for_command, estimate_cores_for_command, extract_project_name,
    extract_project_name_with_policy, job_estimate_is_default, preferred_workers,
    probe_worker_live_checkout, query_admission_preview, query_daemon_dry_run_excluding,
    required_runtime_for_job, required_runtime_for_kind, resolve_command_toolchain,
};
use crate::status_types::{
    DaemonFullStatusResponse, IssueFromApi, SelfTestHistoryResponseFromApi,
    SelfTestResultRecordFromApi, SelfTestRunResponseFromApi, SelfTestStatusResponseFromApi,
    WorkerStatusFromApi, extract_json_body, worker_has_remote_admission_capacity,
};
use crate::ui::context::OutputContext;
use crate::ui::progress::Spinner;
use crate::ui::theme::{StatusIndicator, Theme};
use anyhow::{Context, Result};
use rch_common::fleet_smoke_profile::{
    ProfileMode, ScenarioAction, SmokeProfileEvent, SmokeProfileInputs, SmokeProfilePlan,
    SmokeScenario, plan_smoke_profile,
};
use rch_common::{
    ApiResponse, PlacementPlan, RequestedWorkerFacts, RequestedWorkerOutcome,
    RequestedWorkerStatus, RequiredRuntime, SelectionReason, WorkerConfig,
    evaluate_requested_worker, normalize_project_path_with_policy, resolve_placement,
};
use std::path::Path;
use tracing::debug;

use self::load::run_load_storm;
use super::config::collect_value_sources;
use super::helpers::{humanize_duration, runtime_label, urlencoding_encode};
use super::types::{
    ConfiguredJobRule, DiagnoseDaemonStatus, DiagnoseDecision, DiagnoseOwnershipIncident,
    DiagnoseReadinessEvidence, DiagnoseResponse, DiagnoseThreshold, DiagnoseWorkerInventoryEntry,
    DiagnoseWorkerOutcome, DiagnoseWorkerSelection, DryRunPipelineStep, DryRunSummary,
    OwnershipIncidentReason, ReportedAdmissionRefusal,
};
use super::workers::{
    collect_local_capability_warnings, has_any_capabilities, probe_local_capabilities,
    query_workers_capabilities,
};
use super::{load_workers_from_config, query_daemon_health, send_daemon_command};

// =============================================================================
// Maintenance Admission Diagnostics
// =============================================================================

pub(crate) async fn query_restart_admission() -> Result<rch_common::RestartAdmissionResponse> {
    admission_request("GET /restart-admission\n".into()).await
}

async fn admission_request(command: String) -> Result<rch_common::RestartAdmissionResponse> {
    let response = send_daemon_command(&command).await?;
    super::daemon::parse_admission_response(&response)
}

/// Querying status succeeds even if admission is closed: the returned snapshot
/// is the evidence an operator needs, not a claim that builds can be admitted.
pub async fn daemon_admission_status(ctx: &OutputContext) -> Result<()> {
    let admission = query_restart_admission().await?;
    render_admission_snapshot("daemon admission status", &admission, ctx)
}

fn render_admission_snapshot(
    command: &str,
    admission: &rch_common::RestartAdmissionResponse,
    ctx: &OutputContext,
) -> Result<()> {
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(command, admission))?;
    } else {
        for line in crate::status_types::admission_diagnostic_lines(admission) {
            ctx.print(&line);
        }
    }
    Ok(())
}

fn admission_recovery_error(
    reason: &str,
    admission: &rch_common::RestartAdmissionResponse,
) -> anyhow::Error {
    rch_common::ApiError::internal(format!(
        "admission recovery is unconfirmed: {reason}; {}",
        crate::status_types::admission_diagnostic_lines(admission).join("; ")
    ))
    .with_context(
        "admission_state",
        serde_json::to_string(admission).unwrap_or_else(|_| "unavailable".into()),
    )
    .with_remediation(["rch daemon admission status --json"])
    .into()
}

fn verify_admission_open(admission: &rch_common::RestartAdmissionResponse) -> Result<()> {
    if !admission.success
        || uuid::Uuid::parse_str(&admission.daemon_incarnation).is_err()
        || admission.admission_closed
        || admission.maintenance_closed
        || admission.maintenance_owner.is_some()
        || admission.ownership_failed
        || admission.shutdown_committed
    {
        return Err(admission_recovery_error(
            "the daemon did not confirm that all admission barriers are open",
            admission,
        ));
    }
    Ok(())
}

/// Recover one observed owner only. The daemon independently proves absence or
/// expiry and fences the request against its current incarnation and token.
/// A second query is required after mutation; a concurrent owner's new barrier
/// must never be presented as successfully released.
async fn recover_admission_with(
    mut request: impl AsyncFnMut(String) -> Result<rch_common::RestartAdmissionResponse>,
) -> Result<rch_common::RestartAdmissionResponse> {
    let observed = request("GET /restart-admission\n".into()).await?;
    let Some(owner) = &observed.maintenance_owner else {
        verify_admission_open(&observed)?;
        return Ok(observed);
    };
    let command = format!(
        "POST /restart-admission/recover?daemon_incarnation={}&token={}\n",
        urlencoding_encode(&observed.daemon_incarnation),
        urlencoding_encode(&owner.token)
    );
    let recovered = request(command).await.context(
        "admission recovery was not acknowledged; inspect `rch daemon admission status --json`",
    )?;
    if recovered.daemon_incarnation != observed.daemon_incarnation {
        return Err(admission_recovery_error(
            "the recovery response belongs to a different daemon incarnation",
            &recovered,
        ));
    }
    verify_admission_open(&recovered)?;
    let verified = request("GET /restart-admission\n".into()).await.context(
        "admission recovery acknowledgement could not be verified; inspect `rch daemon admission status --json`",
    )?;
    verify_admission_open(&verified)?;
    Ok(verified)
}

pub async fn daemon_admission_recover(ctx: &OutputContext) -> Result<()> {
    let verified = recover_admission_with(async |command| admission_request(command).await).await?;
    if !ctx.is_json() {
        ctx.print("Admission verified open.");
    }
    render_admission_snapshot("daemon admission recover", &verified, ctx)
}

// =============================================================================
// Diagnose Command
// =============================================================================

/// Build intercept decision based on classification and threshold.
pub(super) fn build_diagnose_decision(
    classification: &rch_common::Classification,
    threshold: f64,
) -> DiagnoseDecision {
    let would_intercept = classification.is_compilation && classification.confidence >= threshold;
    let reason = if !classification.is_compilation {
        "Command not classified as compilation".to_string()
    } else if classification.confidence < threshold {
        format!(
            "Confidence {:.2} below threshold {:.2}",
            classification.confidence, threshold
        )
    } else if classification.kind == Some(rch_common::CompilationKind::Job) {
        classification.reason.to_string()
    } else {
        format!(
            "Compilation command with confidence {:.2} >= threshold {:.2}",
            classification.confidence, threshold
        )
    };
    DiagnoseDecision {
        would_intercept,
        reason,
    }
}

/// Intercept decision that also applies the config gates the hook checks
/// before rewriting (`general.enabled`, `force_local`/`force_remote`,
/// `execution.allowlist`).
///
/// Issue #51: `rch diagnose` used to report "would intercept" purely from the
/// classifier, while the hook — reading the same config — left `go test` local
/// because `go` was missing from a persisted `execution.allowlist`. The two
/// surfaces must agree, or the diagnose verdict is not a diagnosis.
pub(super) fn build_diagnose_decision_with_config(
    classification: &rch_common::Classification,
    config: &rch_common::RchConfig,
    caller_requires_remote: bool,
) -> DiagnoseDecision {
    if classification.is_compilation
        && let Some(policy) =
            crate::hook::command_local_policy(config, classification, caller_requires_remote)
    {
        return DiagnoseDecision {
            would_intercept: false,
            reason: format!("Would run locally: {}", policy.reason()),
        };
    }
    // force_remote bypasses the confidence threshold exactly as the hook does.
    let threshold = if config.general.force_remote {
        0.0
    } else {
        config.compilation.confidence_threshold
    };
    build_diagnose_decision(classification, threshold)
}

/// Rules supplement the compilation classifier; they cannot replace an
/// existing compilation route or turn a shell expression into a simple job.
fn configured_job_rule(
    command: &str,
    classification: &rch_common::Classification,
    config: &rch_common::RchConfig,
) -> Result<Option<ConfiguredJobRule>> {
    if classification.is_compilation {
        return Ok(None);
    }
    let Some(matched) =
        rch_common::job_rules::match_command(&config.jobs, command).map_err(anyhow::Error::msg)?
    else {
        return Ok(None);
    };
    if matched.fresh_result_dirs
        && crate::hook::config_local_policy(config, Some(rch_common::CompilationKind::Job))
            .is_none()
    {
        rch_common::admit_preflight::validate_fresh_result_command(command)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(Some(ConfiguredJobRule {
        name: matched.rule.name.clone(),
        result_dirs: matched.result_dirs,
        fresh_result_dirs: matched.fresh_result_dirs,
        required_tools: merge_job_required_tools(
            matched.rule.require_tools.clone(),
            &config.jobs.required_tools,
            true,
        ),
    }))
}

fn classify_diagnostic_command(
    command: &str,
    config: &rch_common::RchConfig,
) -> Result<(rch_common::ClassificationDetails, Option<ConfiguredJobRule>)> {
    let mut details = rch_common::classify_shell_line_detailed(command);
    let rule = configured_job_rule(command, &details.classification, config)?;
    if let Some(rule) = rule.as_ref() {
        let reason = format!("Configured job rule '{}'", rule.name);
        details.classification = rch_common::Classification::compilation(
            rch_common::CompilationKind::Job,
            1.0,
            reason.clone(),
        );
        details.tiers.push(rch_common::ClassificationTier {
            tier: 5,
            name: "Configured jobs".into(),
            decision: rch_common::TierDecision::Pass,
            reason: reason.into(),
        });
    }
    Ok((details, rule))
}

/// Match the strictness of the job rail before source-topology admission.
/// FORCE_REMOTE requests offload but permits fallback; its presence (even
/// falsy) also overrides the dispatcher's default. Named tool requirements
/// and fresh-result preparation independently forbid local fallback.
fn configured_job_requires_remote(
    rule: &ConfiguredJobRule,
    role: rch_common::BoxRole,
    environment: impl Fn(&str) -> Option<String>,
) -> bool {
    rule.fresh_result_dirs
        || !rule.required_tools.is_empty()
        || rch_common::placement::resolve_placement_with_role(environment, role)
            .strict_remote_policy
            .fail_closed()
}

fn configured_job_topology_decision(
    rule: &ConfiguredJobRule,
    role: rch_common::BoxRole,
    reason: &str,
    environment: impl Fn(&str) -> Option<String>,
) -> (rch_common::admit_preflight::AdmitRecommendation, String) {
    use rch_common::admit_preflight::AdmitRecommendation;

    if configured_job_requires_remote(rule, role, environment) {
        (
            AdmitRecommendation::Defer,
            format!(
                "Would refuse configured job rule '{}' before worker admission: {reason}; \
                 local fallback is forbidden by job tool requirements or strict-remote policy",
                rule.name
            ),
        )
    } else {
        (
            AdmitRecommendation::Local,
            format!(
                "Would run configured job rule '{}' locally: {reason}",
                rule.name
            ),
        )
    }
}

fn configured_job_refusal_summary(reason: &str) -> DryRunSummary {
    DryRunSummary {
        would_offload: false,
        reason: reason.to_string(),
        pipeline_steps: vec![DryRunPipelineStep {
            step: 1,
            name: "Refused before execution".to_string(),
            description: reason.to_string(),
            skipped: true,
            skip_reason: Some("Local fallback is forbidden".to_string()),
            estimated_duration_ms: None,
        }],
        transfer_estimate: None,
        total_estimated_ms: None,
    }
}

fn print_configured_job_rule(style: &Theme, rule: &ConfiguredJobRule) {
    println!("  {} {}", style.key("Job rule:"), style.value(&rule.name));
    let directories = rule
        .result_dirs
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "  {} {}",
        style.key("Result directories:"),
        style.value(if directories.is_empty() {
            "none"
        } else {
            &directories
        })
    );
    let tools = rule.required_tools.join(", ");
    println!(
        "  {} {}",
        style.key("Fresh results:"),
        style.value(if rule.fresh_result_dirs {
            "retain previous directories before execution"
        } else {
            "disabled"
        })
    );
    println!(
        "  {} {}",
        style.key("Required tools:"),
        style.value(if tools.is_empty() { "none" } else { &tools })
    );
}

pub(super) fn build_diagnose_slot_estimate(
    kind: Option<rch_common::CompilationKind>,
    command: &str,
    config: &rch_common::CompilationConfig,
) -> (u32, Option<u32>) {
    (
        estimate_cores_for_command(kind, command, config),
        cargo_job_count_for_command(command),
    )
}

/// Build dry-run summary showing what would happen.
pub(super) fn build_dry_run_summary(
    would_intercept: bool,
    reason: &str,
    worker_selection: &Option<DiagnoseWorkerSelection>,
    daemon_reachable: bool,
) -> DryRunSummary {
    if !would_intercept {
        return DryRunSummary {
            would_offload: false,
            reason: reason.to_string(),
            pipeline_steps: vec![DryRunPipelineStep {
                step: 1,
                name: "Local execution".to_string(),
                description: "Command would run locally (not offloaded)".to_string(),
                skipped: false,
                skip_reason: None,
                estimated_duration_ms: None,
            }],
            transfer_estimate: None,
            total_estimated_ms: None,
        };
    }

    let mut steps = Vec::new();

    // Step 1: Classification (already done)
    steps.push(DryRunPipelineStep {
        step: 1,
        name: "Classification".to_string(),
        description: "Command classified as compilation".to_string(),
        skipped: false,
        skip_reason: None,
        estimated_duration_ms: Some(1),
    });

    // Step 2: Daemon query
    steps.push(DryRunPipelineStep {
        step: 2,
        name: "Daemon query".to_string(),
        description: "Request worker selection from daemon".to_string(),
        skipped: !daemon_reachable,
        skip_reason: if !daemon_reachable {
            Some("Daemon not reachable".to_string())
        } else {
            None
        },
        estimated_duration_ms: Some(5),
    });

    // Step 3: Worker selection
    let worker_selected = worker_selection
        .as_ref()
        .is_some_and(|s| s.worker.is_some());
    let no_worker_reason = if daemon_reachable {
        worker_selection
            .as_ref()
            .map(|s| s.reason.to_string())
            .unwrap_or_else(|| "No worker available".to_string())
    } else {
        "Daemon not reachable".to_string()
    };
    steps.push(DryRunPipelineStep {
        step: 3,
        name: "Worker selection".to_string(),
        description: if worker_selected {
            format!(
                "Worker {} selected",
                worker_selection
                    .as_ref()
                    .and_then(|s| s.worker.as_ref())
                    .map(|w| w.id.as_str())
                    .unwrap_or("unknown")
            )
        } else {
            "Select best available worker".to_string()
        },
        skipped: !worker_selected,
        skip_reason: if !worker_selected {
            Some(no_worker_reason.clone())
        } else {
            None
        },
        estimated_duration_ms: Some(2),
    });

    // Step 4: Transfer
    steps.push(DryRunPipelineStep {
        step: 4,
        name: "Transfer".to_string(),
        description: "Sync project files to worker via rsync+zstd".to_string(),
        skipped: !worker_selected,
        skip_reason: if !worker_selected {
            Some(no_worker_reason.clone())
        } else {
            None
        },
        estimated_duration_ms: None, // Depends on project size
    });

    // Step 5: Remote execution
    steps.push(DryRunPipelineStep {
        step: 5,
        name: "Remote execution".to_string(),
        description: "Execute compilation command on worker".to_string(),
        skipped: !worker_selected,
        skip_reason: if !worker_selected {
            Some(no_worker_reason.clone())
        } else {
            None
        },
        estimated_duration_ms: None, // Depends on build
    });

    // Step 6: Artifact retrieval
    steps.push(DryRunPipelineStep {
        step: 6,
        name: "Artifact retrieval".to_string(),
        description: "Retrieve build artifacts from remote worker".to_string(),
        skipped: !worker_selected,
        skip_reason: if !worker_selected {
            Some(no_worker_reason.clone())
        } else {
            None
        },
        estimated_duration_ms: None, // Would need rsync dry-run
    });

    let reason = if worker_selected {
        "compilation command meets threshold, worker available".to_string()
    } else if !daemon_reachable {
        "compilation command meets threshold, but daemon is not reachable".to_string()
    } else {
        format!("compilation command meets threshold, but no worker selected: {no_worker_reason}")
    };

    DryRunSummary {
        would_offload: worker_selected,
        reason,
        pipeline_steps: steps,
        transfer_estimate: None,  // Would need actual rsync dry-run
        total_estimated_ms: None, // Total unknown without transfer estimates
    }
}

/// Summarize local capabilities as a string.
fn summarize_capabilities(caps: &rch_common::WorkerCapabilities) -> String {
    let mut parts = Vec::new();
    if caps.has_rust() {
        parts.push(format!(
            "rust {}",
            caps.rustc_version.as_deref().unwrap_or("?")
        ));
    }
    if caps.has_bun() {
        parts.push(format!(
            "bun {}",
            caps.bun_version.as_deref().unwrap_or("?")
        ));
    }
    if caps.has_node() {
        parts.push(format!(
            "node {}",
            caps.node_version.as_deref().unwrap_or("?")
        ));
    }
    if parts.is_empty() {
        "none detected".to_string()
    } else {
        parts.join(", ")
    }
}

/// Diagnose command classification and selection decisions.
/// Resolve the canonical placement plan from the environment and refine it with
/// the simulated worker-selection result. When a worker was explicitly
/// requested, the requested-worker outcome is evaluated against the daemon's
/// per-worker selection diagnostics so an inadmissible requested worker yields a
/// structured refusal instead of a silent swap
/// (bd-...remediation-ocv9i.13.5).
/// `role` is the box's `general.role`: a dispatcher fails closed by default,
/// exactly as the hook does (`role_requires_remote`), so diagnose must report
/// that policy rather than the env-only one.
fn build_diagnose_placement(
    worker_selection: &Option<DiagnoseWorkerSelection>,
    role: rch_common::BoxRole,
    requested: &[rch_common::WorkerId],
) -> PlacementPlan {
    let mut plan =
        rch_common::placement::resolve_placement_with_role(|key| std::env::var(key).ok(), role);
    // Include project routing in the same order as the actual preview.
    // A project may supply the only pin or extend an environment allow-list.
    if !requested.is_empty() {
        plan.requested_worker = Some(
            requested
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    refine_diagnose_placement(plan, worker_selection)
}

fn refine_diagnose_placement(
    mut plan: PlacementPlan,
    worker_selection: &Option<DiagnoseWorkerSelection>,
) -> PlacementPlan {
    let effective_worker = worker_selection
        .as_ref()
        .and_then(|s| s.worker.as_ref())
        .map(|w| w.id.to_string());
    plan = plan.with_effective_worker(effective_worker.clone());

    // Refine the requested-worker outcome from the live selection diagnostics.
    if let Some(requested) = plan.requested_worker.clone() {
        let requested_workers = requested
            .split(',')
            .map(str::trim)
            .filter(|worker| !worker.is_empty())
            .collect::<Vec<_>>();
        let effective_requested = effective_worker
            .as_deref()
            .filter(|effective| requested_workers.contains(effective));
        let outcome = if let Some(effective) = effective_requested {
            evaluate_requested_worker(&RequestedWorkerFacts::admissible(effective))
        } else if let Some(selection) = worker_selection.as_ref()
            && let Some(diagnostics) = selection.diagnostics.as_ref()
        {
            let outcomes = requested_workers
                .iter()
                .map(|requested| {
                    diagnostics
                        .workers
                        .iter()
                        .find(|worker| worker.worker_id.as_str() == *requested)
                        .map_or_else(
                            || {
                                evaluate_requested_worker(&RequestedWorkerFacts {
                                    requested: Some((*requested).to_string()),
                                    exists: false,
                                    ..RequestedWorkerFacts::none()
                                })
                            },
                            |worker| {
                                evaluate_requested_worker(&RequestedWorkerFacts::from_diagnostic(
                                    (*requested).to_string(),
                                    worker,
                                ))
                            },
                        )
                })
                .collect::<Vec<_>>();
            let preferred_status = match &selection.reason {
                SelectionReason::AllWorkersBusy => Some(RequestedWorkerStatus::NoFreeSlots),
                SelectionReason::NoWorkersWithRuntime(_) => {
                    Some(RequestedWorkerStatus::MissingRuntime)
                }
                SelectionReason::AllCircuitsOpen => {
                    Some(RequestedWorkerStatus::TemporarilyBypassed)
                }
                _ => None,
            };
            RequestedWorkerOutcome::for_requested_set(&outcomes, preferred_status)
        } else {
            // Daemon unreachable / not intercepted: the request remains
            // pending fleet evaluation unless an in-set worker was selected.
            RequestedWorkerOutcome::requested()
        };
        plan = plan.with_requested_worker_outcome(outcome);
    }

    plan
}

/// Every worker the daemon considered for a simulated selection, the
/// selected one marked (GH #125). `None` when the daemon sent no per-worker
/// diagnostics, which an rchd older than this rch does after a success.
pub(super) fn build_worker_inventory(
    selected: Option<&rch_common::WorkerId>,
    reason: &rch_common::SelectionReason,
    diagnostics: Option<&rch_common::SelectionDiagnostics>,
) -> Option<Vec<DiagnoseWorkerInventoryEntry>> {
    use rch_common::WorkerSelectionDiagnosticDecision as Decision;
    let selected_reason = match reason {
        rch_common::SelectionReason::Success => "selected".to_string(),
        other => format!("selected ({other})"),
    };
    let mut inventory: Vec<DiagnoseWorkerInventoryEntry> = diagnostics?
        .workers
        .iter()
        .map(|worker| {
            let is_selected = selected == Some(&worker.worker_id);
            let outcome = match worker.final_decision {
                _ if is_selected => DiagnoseWorkerOutcome::Selected,
                Decision::Allow => DiagnoseWorkerOutcome::Eligible,
                Decision::FallbackCandidate => DiagnoseWorkerOutcome::FallbackCandidate,
                Decision::Deny => DiagnoseWorkerOutcome::Excluded,
            };
            let reason = match worker.final_decision {
                Decision::Allow if is_selected => selected_reason.clone(),
                // Selected despite its own gate, e.g. as the fail-open fallback.
                _ if is_selected => format!("{selected_reason}; {}", worker.final_reason),
                _ => worker.final_reason.clone(),
            };
            DiagnoseWorkerInventoryEntry {
                worker_id: worker.worker_id.clone(),
                outcome,
                reason,
                reason_codes: worker.reason_codes.clone(),
            }
        })
        .collect();
    if let Some(selected) = selected
        && !inventory.iter().any(|entry| &entry.worker_id == selected)
    {
        inventory.push(DiagnoseWorkerInventoryEntry {
            worker_id: selected.clone(),
            outcome: DiagnoseWorkerOutcome::Selected,
            reason: selected_reason,
            reason_codes: Vec::new(),
        });
    }
    Some(inventory)
}

/// Bound diagnostic live-checkout SSH probes so `rch diagnose` remains crisp
/// even if several dual-role hosts hold checkouts of the current project.
const MAX_DIAGNOSE_LIVE_CHECKOUT_PROBES: usize = 6;

/// Annotate every worker refused by our read-only live-checkout probe in
/// `response.diagnostics` so both `build_worker_inventory` and
/// `refine_diagnose_placement` see an explicit, non-retryable
/// `project.live_checkout_refused` denial (`bd-1tash`).
fn annotate_live_checkout_refusals(
    diagnostics: Option<&mut rch_common::SelectionDiagnostics>,
    refused: &[(rch_common::WorkerId, String)],
) {
    let Some(diagnostics) = diagnostics else {
        return;
    };
    for (worker_id, detail) in refused {
        let Some(entry) = diagnostics
            .workers
            .iter_mut()
            .find(|worker| worker.worker_id == *worker_id)
        else {
            continue;
        };
        entry.final_decision = rch_common::WorkerSelectionDiagnosticDecision::Deny;
        entry.active_project_excluded = true;
        entry.final_reason = format!("this worker holds a live checkout of the project ({detail})");
        entry
            .reason_codes
            .retain(|code| code != "project.preview_excluded");
        if !entry
            .reason_codes
            .iter()
            .any(|code| code == "active_project_exclusion")
        {
            entry
                .reason_codes
                .push("active_project_exclusion".to_string());
        }
        if !entry
            .reason_codes
            .iter()
            .any(|code| code == "project.live_checkout_refused")
        {
            entry
                .reason_codes
                .push("project.live_checkout_refused".to_string());
        }
    }
    diagnostics.active_project_exclusion_count = diagnostics
        .workers
        .iter()
        .filter(|worker| worker.active_project_excluded)
        .count();
}

/// Refine a simulated selection in `rch diagnose` by probing candidate Unix
/// canonical-root workers with the read-only live-checkout guard (`bd-1tash`).
///
/// Whenever a candidate deterministically refuses with status 73
/// (`RCH_SYNC_LIVE_CHECKOUT_REFUSED`), re-query the daemon's read-only preview
/// excluding that worker and annotate every refused worker in `diagnostics`.
/// Never mutates daemon state or worker files; fails safely against older
/// daemons that ignore or reject preview exclusions.
async fn resolve_diagnose_selection_excluding_live_checkouts<FSelect, FutSelect, FProbe, FutProbe>(
    mut response: rch_common::SelectionResponse,
    mut select_excluding: FSelect,
    mut probe_live_checkout: FProbe,
) -> rch_common::SelectionResponse
where
    FSelect: FnMut(&[rch_common::WorkerId]) -> FutSelect,
    FutSelect: std::future::Future<Output = Result<rch_common::SelectionResponse>>,
    FProbe: FnMut(&rch_common::SelectedWorker) -> FutProbe,
    FutProbe: std::future::Future<Output = Option<String>>,
{
    let mut excluded_workers: Vec<rch_common::WorkerId> = Vec::new();
    let mut refused_live_checkouts: Vec<(rch_common::WorkerId, String)> = Vec::new();

    for _ in 0..MAX_DIAGNOSE_LIVE_CHECKOUT_PROBES {
        let Some(candidate) = response.worker.clone() else {
            break;
        };
        if candidate.declared_os.as_deref() == Some("windows") || candidate.project_lane > 0 {
            break;
        }
        if excluded_workers.contains(&candidate.id) {
            break;
        }
        let Some(detail) = probe_live_checkout(&candidate).await else {
            break;
        };
        debug!(
            worker = %candidate.id,
            detail = %detail,
            "Diagnose probe observed deterministic live-checkout refusal; excluding worker from preview"
        );
        refused_live_checkouts.push((candidate.id.clone(), detail.clone()));
        excluded_workers.push(candidate.id.clone());

        match select_excluding(&excluded_workers).await {
            Ok(mut next) => {
                if next
                    .worker
                    .as_ref()
                    .is_some_and(|w| excluded_workers.contains(&w.id))
                {
                    // Older daemon ignored `exclude_worker`; never report a
                    // deterministically inadmissible worker as selected.
                    if next.diagnostics.is_some() {
                        response.diagnostics = next.diagnostics.take();
                    }
                    response.worker = None;
                    response.reason = SelectionReason::SelectionError(format!(
                        "worker {} holds a live checkout of this project ({detail}); daemon does not support preview worker exclusion",
                        candidate.id
                    ));
                    break;
                }
                response = next;
            }
            Err(error) => {
                // Older strict `/admission-preview` daemon rejected `excluded_workers`.
                response.worker = None;
                response.reason = SelectionReason::SelectionError(format!(
                    "worker {} holds a live checkout of this project ({detail}); preview re-query failed: {error}",
                    candidate.id
                ));
                break;
            }
        }
    }

    annotate_live_checkout_refusals(response.diagnostics.as_mut(), &refused_live_checkouts);
    response
}

fn print_worker_inventory(style: &Theme, selection: &DiagnoseWorkerSelection) {
    // Both diagnose formats print the inventory. Older daemons can supply
    // a selected worker's budget without sending per-worker diagnostics.
    if let Some(budget) = selection
        .worker
        .as_ref()
        .and_then(|worker| worker.disk_budget.as_ref())
    {
        println!(
            "  {} {}",
            style.key("Disk budget:"),
            style.value(&format_preview_disk_budget(budget))
        );
    }
    let Some(inventory) = selection.inventory.as_ref() else {
        println!(
            "  {} {}",
            style.key("Inventory:"),
            style.muted("unavailable (the daemon reported no per-worker diagnostics; it may be older than rch)")
        );
        return;
    };
    println!("  {}", style.key("Inventory:"));
    for entry in inventory {
        let outcome = match entry.outcome {
            DiagnoseWorkerOutcome::Selected => style.success("selected"),
            DiagnoseWorkerOutcome::Eligible => style.value("eligible"),
            DiagnoseWorkerOutcome::FallbackCandidate => style.warning("fallback"),
            DiagnoseWorkerOutcome::Excluded => style.warning("excluded"),
        };
        let codes = if entry.reason_codes.is_empty() {
            String::new()
        } else {
            format!(" [{}]", entry.reason_codes.join(", "))
        };
        println!(
            "    {outcome} {} {}",
            style.value(entry.worker_id.as_str()),
            style.muted(&format!("{}{codes}", entry.reason))
        );
    }
}

/// Maximum number of matching historical incidents retained in `rch diagnose`
/// readiness replay (`bd-session-history-remediation-ocv9i.4.3`). Keeps output
/// bounded under ledger rollover while preserving the newest incident chain in
/// oldest-first order.
const MAX_DIAGNOSE_INCIDENT_CHAIN: usize = 16;

#[derive(Debug, Clone, Default)]
struct ReplayedIncidentChain {
    entries: Vec<rch_common::readiness::IncidentChainEntry>,
    ownership: Vec<DiagnoseOwnershipIncident>,
    total_matched: usize,
    truncated: bool,
    ambiguous_skipped: usize,
    skipped_lines: usize,
}

fn is_ambiguous_identity(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown")
}

/// Only project the fields written by `unconfirmed_attempt_incident`.
/// Other I015 entries can describe an entirely different queue problem.
fn ownership_incident(event: &rch_common::IncidentEvent) -> Option<DiagnoseOwnershipIncident> {
    if event.schema_version != rch_common::incident_schema_version()
        || event.reason_code != rch_common::IncidentReasonCode::QueueAmbiguity
        || event.event_type != rch_common::IncidentEventType::WorkerLifecycle
        || event.source != rch_common::IncidentSource::Hook
        || event.selected_mode != rch_common::SelectedMode::Remote
        || event.local_fallback_allowed
    {
        return None;
    }
    let reason = match event.details.get("reason")?.as_str() {
        "remote_completion_unconfirmed" => OwnershipIncidentReason::RemoteCompletionUnconfirmed,
        "daemon_release_unconfirmed" => OwnershipIncidentReason::DaemonReleaseUnconfirmed,
        _ => return None,
    };
    let worker = crate::parse_exec_worker(event.worker_id.as_deref()?).ok()?;
    let wrapper = event.details.get("local_wrapper_id")?;
    let suffix = wrapper.strip_prefix(rch_common::job_identity::LOCAL_WRAPPER_ID_PREFIX)?;
    let build = event.details.get("build_id")?;
    // Match DurableLeaseWriter::admit, which reserves the top bit.
    let id = build.parse::<i64>().ok()?;
    if is_ambiguous_identity(worker.as_str())
        || uuid::Uuid::parse_str(suffix).ok()?.to_string() != suffix
        || id <= 0
        || id.to_string() != *build
    {
        return None;
    }
    let reported_refusal = match event.details.get("reported_refusal").map(String::as_str) {
        Some("cpu_admission_refused") => Some(ReportedAdmissionRefusal::Cpu),
        Some("disk_admission_refused") => Some(ReportedAdmissionRefusal::Disk),
        _ => None,
    };
    Some(DiagnoseOwnershipIncident {
        occurred_at_unix_ms: event.occurred_at_unix_ms,
        worker_id: worker.0,
        remote_build_id: build.clone(),
        local_wrapper_id: wrapper.clone(),
        reason,
        reported_refusal,
    })
}

/// Replay bounded recent incident history matching THIS project and command
/// (`bd-session-history-remediation-ocv9i.4.3`). Never misattributes foreign
/// projects, different commands, or records with empty/ambiguous identity.
fn replay_diagnose_incident_chain(
    events: &[rch_common::IncidentEvent],
    skipped_lines: usize,
    project_ids: &[String],
    command_fingerprints: &[String],
    exact_lease: Option<(&str, &str)>,
) -> ReplayedIncidentChain {
    let valid_projects: Vec<&str> = project_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !is_ambiguous_identity(id))
        .collect();
    let valid_commands: Vec<&str> = command_fingerprints
        .iter()
        .map(String::as_str)
        .chain(exact_lease.map(|(_, fingerprint)| fingerprint))
        .filter(|fp| !fp.trim().is_empty())
        .collect();

    if valid_projects.is_empty() || valid_commands.is_empty() {
        return ReplayedIncidentChain {
            entries: Vec::new(),
            ownership: Vec::new(),
            total_matched: 0,
            truncated: false,
            ambiguous_skipped: events.len(),
            skipped_lines,
        };
    }

    let mut ambiguous_skipped = 0usize;
    let mut matched: Vec<(usize, &rch_common::IncidentEvent)> = Vec::new();
    for (idx, event) in events.iter().enumerate() {
        if is_ambiguous_identity(&event.project_id) || event.command_fingerprint.trim().is_empty() {
            ambiguous_skipped += 1;
            continue;
        }
        if valid_projects.contains(&event.project_id.as_str())
            && valid_commands.contains(&event.command_fingerprint.as_str())
        {
            matched.push((idx, event));
        }
    }

    matched.sort_by_key(|(idx, event)| (event.occurred_at_unix_ms, *idx));
    let total_matched = matched.len();
    let truncated = total_matched > MAX_DIAGNOSE_INCIDENT_CHAIN;
    let start = total_matched.saturating_sub(MAX_DIAGNOSE_INCIDENT_CHAIN);
    let window = &matched[start..];
    let entries = window
        .iter()
        .map(|(_, event)| rch_common::readiness::IncidentChainEntry::from(*event))
        .collect();
    // A normalized/redacted command or project alias can recover a
    // legacy reason code, but cannot identify a specific admission.
    let ownership = window
        .iter()
        .filter(|(_, event)| {
            exact_lease
                == Some((
                    event.project_id.as_str(),
                    event.command_fingerprint.as_str(),
                ))
        })
        .filter_map(|(_, event)| ownership_incident(event))
        .collect();

    ReplayedIncidentChain {
        entries,
        ownership,
        total_matched,
        truncated,
        ambiguous_skipped,
        skipped_lines,
    }
}

fn rejection_category_from_diagnostic(
    worker: &rch_common::WorkerSelectionDiagnostic,
) -> Option<rch_common::admission_rejection::AdmissionRejectionCategory> {
    use rch_common::admission_rejection::AdmissionRejectionCategory as C;

    // A worker outside the requested set, or one reserved for explicit pins,
    // was no candidate. Its load says nothing about this command.
    if worker.reason_codes.iter().any(|code| {
        matches!(
            code.as_str(),
            "selection.not_requested" | "worker.pinned_only"
        )
    }) {
        return None;
    }
    // The daemon appends the deciding code last; earlier ones are soft notes.
    if let Some(category) = worker
        .reason_codes
        .iter()
        .rev()
        .find_map(|code| C::from_selection_code(code))
    {
        return Some(category);
    }
    if worker.pressure_state.eq_ignore_ascii_case("critical") {
        return Some(C::CriticalPressure);
    }
    if worker.active_project_excluded {
        return Some(C::ActiveProjectExclusion);
    }
    if !worker.runtime_available {
        return Some(C::MissingRuntime);
    }
    if worker.circuit_state.eq_ignore_ascii_case("open") {
        return Some(C::CircuitOpen);
    }
    None
}

fn dominant_category_from_summary(
    summary: &rch_common::admission_rejection::AdmissionRejectionSummary,
) -> Option<rch_common::admission_rejection::AdmissionRejectionCategory> {
    use rch_common::admission_rejection::AdmissionRejectionCategory as C;

    let mut best: Option<(C, usize)> = None;
    for &category in C::ALL {
        let count = summary
            .by_category
            .get(category.as_str())
            .copied()
            .unwrap_or(0);
        if count == 0 {
            continue;
        }
        if best.is_none_or(|(_, best_count)| count > best_count) {
            best = Some((category, count));
        }
    }
    best.map(|(category, _)| category)
}

fn dominant_rejection_from_selection(
    selection: &DiagnoseWorkerSelection,
) -> Option<rch_common::admission_rejection::AdmissionRejectionCategory> {
    use rch_common::SelectionReason as R;
    use rch_common::admission_rejection::{
        AdmissionRejectionCategory as C, CandidateRejection, aggregate_rejections,
    };

    // The daemon's own reason decides. The rows run their checks in another
    // order, so a Linux worker can read "disk reserved" for a Darwin build.
    let from_reason = match &selection.reason {
        R::NoAdmissibleWorkers(encoded) => match encoded.split_once('=') {
            // `rch admit` asks whether to wait and counts both as structural.
            // Here the question is what is missing: free disk, or a worker
            // with that many slots at all.
            Some(("disk_headroom", _)) => Some(C::CriticalPressure),
            Some(("insufficient_total_slots", _)) => Some(C::HardPreflight),
            _ => no_admissible_rejection_summary(encoded)
                .and_then(|summary| dominant_category_from_summary(&summary))
                // Only the rows tell a busy lane from a refused live checkout.
                .filter(|category| *category != C::ActiveProjectExclusion),
        },
        R::AllWorkersBusy => Some(C::InsufficientSlots),
        R::AllWorkersUnreachable | R::AllCircuitsOpen | R::NoWorkersPassedHealth => {
            Some(C::CircuitOpen)
        }
        R::AllWorkersFailedPreflight
        | R::SourceTopologyIncompatible
        | R::AllWorkersFailedConvergence => Some(C::HardPreflight),
        R::NoWorkersWithRuntime(_) => Some(C::MissingRuntime),
        R::NoWorkersConfigured => Some(C::ProjectExcluded),
        // For a requested worker this covers causes with no reason of their
        // own, such as an open circuit. Its row names them.
        R::NoMatchingWorkers
        | R::SelectionError(_)
        | R::Success
        | R::AffinityPinned
        | R::AffinityFallback => None,
    };
    from_reason.or_else(|| {
        let diagnostics = selection.diagnostics.as_ref()?;
        let rejections: Vec<CandidateRejection> = diagnostics
            .workers
            .iter()
            .filter(|w| w.final_decision == rch_common::WorkerSelectionDiagnosticDecision::Deny)
            .filter_map(|w| {
                rejection_category_from_diagnostic(w).map(|category| CandidateRejection {
                    worker_id: w.worker_id.0.clone(),
                    category,
                })
            })
            .collect();
        dominant_category_from_summary(&aggregate_rejections(
            diagnostics.workers.len(),
            &rejections,
        ))
    })
}

#[cfg(unix)]
async fn query_daemon_full_status_best_effort(
    socket_path: &str,
) -> Option<DaemonFullStatusResponse> {
    let raw = super::send_daemon_command_to_socket(Path::new(socket_path), "GET /status\n")
        .await
        .ok()?;
    let body = extract_json_body(&raw)?;
    serde_json::from_str::<DaemonFullStatusResponse>(body).ok()
}

#[cfg(not(unix))]
async fn query_daemon_full_status_best_effort(
    _socket_path: &str,
) -> Option<DaemonFullStatusResponse> {
    None
}

struct DiagnoseReadinessContext<'a> {
    would_intercept: bool,
    refused: bool,
    decision_reason: &'a str,
    strict_remote: bool,
    daemon_status: &'a DiagnoseDaemonStatus,
    daemon_full_status: Option<&'a DaemonFullStatusResponse>,
    configured_workers_count: usize,
    worker_selection: Option<&'a DiagnoseWorkerSelection>,
    placement: &'a PlacementPlan,
    replayed_chain: ReplayedIncidentChain,
    now_unix_ms: u64,
}

fn historical_status_label(entries: &[rch_common::readiness::IncidentChainEntry]) -> String {
    match entries.last() {
        None => "none".to_string(),
        Some(last) if last.reason_code == rch_common::IncidentReasonCode::ArtifactMiss => {
            "latest_artifact_miss".to_string()
        }
        Some(_) => "recent_incidents".to_string(),
    }
}

/// Pool readiness measures automatic placement. Only a successful preview
/// for the exact reserved endpoint can establish readiness for a single pin.
fn verified_pinned_selection(
    ctx: &DiagnoseReadinessContext<'_>,
    full: &DaemonFullStatusResponse,
    worker: &WorkerStatusFromApi,
) -> bool {
    use crate::status_types::SystemPosture;

    let Some(selection) = ctx.worker_selection else {
        return false;
    };
    let Some(selected) = selection.worker.as_ref() else {
        return false;
    };
    let id = worker.id.as_str();
    !ctx.refused
        && ctx.placement.requested_worker.as_deref() == Some(id)
        && ctx.placement.requested_worker_outcome.status == RequestedWorkerStatus::Honored
        && matches!(
            selection.reason,
            SelectionReason::Success
                | SelectionReason::AffinityPinned
                | SelectionReason::AffinityFallback
        )
        && selected.id.as_str() == id
        && selected.host == worker.host
        && selected.user == worker.user
        && selected.slots_available > 0
        && worker.admin_disable.is_none()
        && worker.circuit_state == "closed"
        && worker.pressure_state.as_deref() != Some("critical")
        && worker.used_slots < worker.total_slots
        && worker.probe_times.is_some_and(|times| {
            matches!((times.last_success_unix_ms, times.last_probe_unix_ms),
                (Some(success), Some(probe)) if success > 0 && success == probe
                    && u64::try_from(probe).is_ok_and(|ms| ms <= ctx.now_unix_ms.saturating_add(30_000)))
        })
        && full.daemon.workers_total > 0
        && full.readiness.is_some()
        && !matches!(
            SystemPosture::at(full, ctx.now_unix_ms),
            SystemPosture::AdmissionClosed | SystemPosture::ReadinessUnknown
        )
        && selection.diagnostics.as_ref().is_none_or(|diagnostics| {
            let mut rows = diagnostics
                .workers
                .iter()
                .filter(|entry| entry.worker_id == selected.id);
            rows.next().is_some_and(|entry| {
                entry.final_decision == rch_common::WorkerSelectionDiagnosticDecision::Allow
            }) && rows.next().is_none()
        })
}

/// Compute the command-level readiness split, decisive blocker, replayed
/// incident chain, and observation provenance for `rch diagnose`
/// (`bd-session-history-remediation-ocv9i.4.3`).
fn build_diagnose_readiness(
    ctx: DiagnoseReadinessContext<'_>,
) -> (
    rch_common::readiness::ReadinessReport,
    DiagnoseReadinessEvidence,
) {
    use rch_common::WorkerSelectionDiagnosticDecision as Decision;
    use rch_common::readiness::{
        DecisiveBlocker, ReadinessInputs, ReadinessReport, ReadinessSplit, assess_readiness,
    };

    let desired_from_config = u32::try_from(ctx.configured_workers_count).unwrap_or(u32::MAX);
    let historical_status = historical_status_label(&ctx.replayed_chain.entries);
    let chain_total = ctx.replayed_chain.total_matched;
    let chain_truncated = ctx.replayed_chain.truncated;
    let ambiguous_skipped = ctx.replayed_chain.ambiguous_skipped;
    let skipped_lines = ctx.replayed_chain.skipped_lines;

    // 1. Pre-admission local/policy decisions intentionally never contact the
    //    daemon socket (`bd-eh0nw.2`). Keep daemon observation explicitly
    //    `not_queried` so pre-admission refusals report `proof_refused` rather
    //    than falsely blaming `daemon_down`.
    if !ctx.would_intercept {
        let split = ReadinessSplit {
            daemon_reachable: false,
            desired_fleet_workers: desired_from_config,
            live_healthy_workers: 0,
            command_admissible_workers: 0,
        };
        let (blocker, detail, current_status) = if ctx.refused {
            (
                DecisiveBlocker::ProofRefused,
                ctx.decision_reason.to_string(),
                "not_ready:proof_refused".to_string(),
            )
        } else {
            (
                DecisiveBlocker::NoCommandCapability,
                format!(
                    "not offloaded (local policy/classification): {}",
                    ctx.decision_reason
                ),
                "local_policy".to_string(),
            )
        };
        let report = ReadinessReport {
            split,
            remote_ready: false,
            blocker,
            incident_chain: ctx.replayed_chain.entries,
            detail,
        };
        debug_assert!(report.invariant_holds());
        let evidence = DiagnoseReadinessEvidence {
            daemon_observation: "not_queried".to_string(),
            health_observation: "not_queried".to_string(),
            admission_observation: "not_queried".to_string(),
            pool_readiness_status: None,
            pool_readiness_reason: None,
            incident_chain_total_matched: chain_total,
            incident_chain_truncated: chain_truncated,
            incident_ambiguous_skipped: ambiguous_skipped,
            incident_ledger_skipped_lines: skipped_lines,
            ownership_incidents: ctx.replayed_chain.ownership,
            current_status,
            historical_status,
        };
        return (report, evidence);
    }

    // 2. Offload-eligible command, daemon unreachable.
    if !ctx.daemon_status.reachable {
        let report = assess_readiness(&ReadinessInputs {
            split: ReadinessSplit {
                daemon_reachable: false,
                desired_fleet_workers: desired_from_config,
                live_healthy_workers: 0,
                command_admissible_workers: 0,
            },
            proof_refused: false,
            dominant_rejection: None,
            recent_incidents: ctx.replayed_chain.entries,
        });
        debug_assert!(report.invariant_holds());
        let evidence = DiagnoseReadinessEvidence {
            daemon_observation: "unreachable".to_string(),
            health_observation: "not_queried".to_string(),
            admission_observation: "not_queried".to_string(),
            pool_readiness_status: None,
            pool_readiness_reason: None,
            incident_chain_total_matched: chain_total,
            incident_chain_truncated: chain_truncated,
            incident_ambiguous_skipped: ambiguous_skipped,
            incident_ledger_skipped_lines: skipped_lines,
            ownership_incidents: ctx.replayed_chain.ownership,
            current_status: format!("not_ready:{}", report.blocker.as_str()),
            historical_status,
        };
        return (report, evidence);
    }

    // 3. Offload-eligible command, daemon reachable.
    //    Combine daemon status/readiness (`bd-eh0nw.11`) with simulated
    //    selection diagnostics (`bd-eh0nw.2`) while keeping unverified health
    //    and stale pool observations fail-closed.
    let mut pool_readiness_status = None;
    let mut pool_readiness_reason = None;
    let mut pool_barrier_blocks_admission = false;
    let mut selected_reservation = false;
    let mut health_detail_note: Option<String> = None;
    let mut unverified_worker_ids: std::collections::HashSet<&str> =
        std::collections::HashSet::new();

    let diag_workers_len = ctx
        .worker_selection
        .and_then(|sel| sel.diagnostics.as_ref())
        .map_or(0, |d| d.workers.len());

    let (desired_usize, live_healthy_usize, health_observation) =
        if let Some(full) = ctx.daemon_full_status {
            let desired = full
                .daemon
                .workers_total
                .max(full.workers.len())
                .max(diag_workers_len);
            let admission_barrier_closed = full.admission.as_ref().is_some_and(|gate| {
                gate.shutdown_committed
                    || gate.ownership_failed
                    || gate.maintenance_closed
                    || gate.maintenance_owner.is_some()
                    || gate.admission_closed
                    || !gate.success
                    || gate.status != "open"
            });
            let pool_stale = match (full.readiness.as_ref(), full.admission.as_ref()) {
                (Some(pool), Some(gate)) => !pool.is_current(gate, ctx.now_unix_ms),
                (Some(pool), None) => {
                    pool.observed_unix_ms == 0
                        || pool.observed_unix_ms.abs_diff(ctx.now_unix_ms) > 30_000
                        || pool.daemon_incarnation.is_empty()
                }
                _ => false,
            };
            let pool_closed = full
                .readiness
                .as_ref()
                .is_some_and(|pool| !pool.workers_available);
            pool_readiness_status = full.readiness.as_ref().map(|pool| pool.status.clone());
            pool_readiness_reason = full
                .readiness
                .as_ref()
                .and_then(|pool| pool.reason.clone())
                .or_else(|| {
                    full.admission.as_ref().and_then(|gate| {
                        if gate.shutdown_committed {
                            Some("shutdown_committed".to_string())
                        } else if gate.ownership_failed {
                            Some("durable_ownership_uncertain".to_string())
                        } else if gate.maintenance_closed || gate.maintenance_owner.is_some() {
                            Some("restart_admission_barrier_active".to_string())
                        } else if admission_barrier_closed {
                            Some("admission_closed".to_string())
                        } else {
                            None
                        }
                    })
                });

            let mut verified_healthy = 0usize;
            let mut unverified_healthy = 0usize;
            for worker in &full.workers {
                if worker.status == "pinned_only" {
                    if verified_pinned_selection(&ctx, full, worker) {
                        selected_reservation = true;
                        verified_healthy += 1;
                    } else {
                        unverified_worker_ids.insert(worker.id.as_str());
                    }
                    continue;
                }
                let is_healthy = worker.status == "healthy"
                    && !worker.circuit_state.eq_ignore_ascii_case("open");
                if !is_healthy {
                    continue;
                }
                let is_verified = match worker.probe_times {
                    Some(times) => times.last_success_unix_ms.is_some(),
                    None => true,
                };
                if is_verified {
                    verified_healthy += 1;
                } else {
                    unverified_healthy += 1;
                    unverified_worker_ids.insert(worker.id.as_str());
                }
            }

            if pool_stale {
                pool_barrier_blocks_admission = true;
                health_detail_note = Some("pool readiness observation is stale".to_string());
                (desired, 0, "stale")
            } else if admission_barrier_closed || (pool_closed && !selected_reservation) {
                pool_barrier_blocks_admission = true;
                let reason = pool_readiness_reason
                    .as_deref()
                    .unwrap_or("admission_closed");
                health_detail_note = Some(format!("pool barrier: {reason}"));
                let obs = if unverified_healthy > 0 && verified_healthy == 0 {
                    "unverified"
                } else {
                    "verified"
                };
                let healthy = if full.workers.is_empty() {
                    full.daemon.workers_healthy
                } else {
                    verified_healthy
                };
                (desired, healthy, obs)
            } else if unverified_healthy > 0 && verified_healthy == 0 {
                health_detail_note = Some("worker health has not been probe-verified".to_string());
                (desired, 0, "unverified")
            } else if full.workers.is_empty() && full.daemon.workers_total > 0 {
                health_detail_note =
                    Some("daemon reported workers without per-worker health details".to_string());
                (desired, 0, "unverified")
            } else {
                let healthy = if full.workers.is_empty() {
                    full.daemon.workers_healthy
                } else {
                    verified_healthy
                };
                (desired, healthy, "verified")
            }
        } else if let Some(diag) = ctx
            .worker_selection
            .and_then(|sel| sel.diagnostics.as_ref())
        {
            let desired = diag.workers.len().max(ctx.configured_workers_count);
            let healthy = diag
                .workers
                .iter()
                .filter(|w| w.status == "healthy" && !w.circuit_state.eq_ignore_ascii_case("open"))
                .count();
            (desired, healthy, "selection_only")
        } else {
            let healthy = usize::from(ctx.worker_selection.is_some_and(|sel| sel.worker.is_some()));
            let obs = if healthy > 0 {
                "selection_only"
            } else {
                "unverified"
            };
            (ctx.configured_workers_count, healthy, obs)
        };

    let (admission_observation, dominant_rejection, admissible_raw) =
        if let Some(sel) = ctx.worker_selection {
            let obs = if matches!(sel.reason, SelectionReason::SelectionError(_)) {
                "error"
            } else {
                "observed"
            };
            let dominant = dominant_rejection_from_selection(sel);
            let selected_is_unverified = sel
                .worker
                .as_ref()
                .is_some_and(|w| unverified_worker_ids.contains(w.id.as_str()));
            let count = if selected_is_unverified {
                0
            } else if selected_reservation {
                // This preview named exactly one worker, even if diagnostics
                // include other healthy workers outside the requested set.
                1
            } else if let Some(diag) = sel.diagnostics.as_ref() {
                let allowed = diag
                    .workers
                    .iter()
                    .filter(|w| {
                        matches!(
                            w.final_decision,
                            Decision::Allow | Decision::FallbackCandidate
                        ) && !unverified_worker_ids.contains(w.worker_id.as_str())
                    })
                    .count();
                if sel.worker.is_some() && allowed == 0 {
                    1
                } else {
                    allowed
                }
            } else {
                usize::from(sel.worker.is_some())
            };
            (obs, dominant, count)
        } else {
            ("error", None, 0)
        };

    let placement_refused = ctx.placement.requested_worker_outcome.status.is_refusal();
    let health_untrusted = matches!(health_observation, "unverified" | "stale");
    let proof_refuses_pin = ctx.strict_remote && placement_refused;
    let admissible_usize = if pool_barrier_blocks_admission
        || health_untrusted
        || (ctx.worker_selection.is_none_or(|sel| sel.worker.is_none()) && !proof_refuses_pin)
        || (placement_refused && !ctx.strict_remote)
    {
        0
    } else if ctx.daemon_full_status.is_some() {
        admissible_raw.min(live_healthy_usize)
    } else {
        admissible_raw
    };

    let proof_refused = ctx.strict_remote && (placement_refused || admissible_usize == 0);
    let split = ReadinessSplit {
        daemon_reachable: true,
        desired_fleet_workers: u32::try_from(desired_usize).unwrap_or(u32::MAX),
        live_healthy_workers: u32::try_from(live_healthy_usize).unwrap_or(u32::MAX),
        command_admissible_workers: u32::try_from(admissible_usize).unwrap_or(u32::MAX),
    };

    let mut report = assess_readiness(&ReadinessInputs {
        split,
        proof_refused,
        dominant_rejection,
        recent_incidents: ctx.replayed_chain.entries,
    });
    if !report.remote_ready
        && let Some(note) = health_detail_note
    {
        report.detail = format!("{} ({note})", report.detail);
    }
    debug_assert!(report.invariant_holds());

    let current_status = if report.remote_ready {
        "ready".to_string()
    } else {
        format!("not_ready:{}", report.blocker.as_str())
    };
    let evidence = DiagnoseReadinessEvidence {
        daemon_observation: "observed".to_string(),
        health_observation: health_observation.to_string(),
        admission_observation: admission_observation.to_string(),
        pool_readiness_status,
        pool_readiness_reason,
        incident_chain_total_matched: chain_total,
        incident_chain_truncated: chain_truncated,
        incident_ambiguous_skipped: ambiguous_skipped,
        incident_ledger_skipped_lines: skipped_lines,
        ownership_incidents: ctx.replayed_chain.ownership,
        current_status,
        historical_status,
    };

    (report, evidence)
}

fn print_diagnose_readiness(
    style: &Theme,
    report: &rch_common::readiness::ReadinessReport,
    evidence: &DiagnoseReadinessEvidence,
) {
    println!();
    println!("{}", style.highlight("Readiness"));
    let ready_label = if report.remote_ready {
        style.format_success("YES")
    } else {
        style.format_warning("NO")
    };
    println!(
        "  {} {} {}",
        style.key("Remote ready:"),
        ready_label,
        style.muted(&format!(
            "(blocker: {}; {})",
            report.blocker.as_str(),
            report.detail
        ))
    );
    println!(
        "  {} daemon={} desired={} healthy={} admissible={}",
        style.key("Fleet split:"),
        style.value(&report.split.daemon_reachable.to_string()),
        style.value(&report.split.desired_fleet_workers.to_string()),
        style.value(&report.split.live_healthy_workers.to_string()),
        style.value(&report.split.command_admissible_workers.to_string()),
    );
    println!(
        "  {} daemon={} health={} admission={}",
        style.key("Evidence:"),
        style.value(&evidence.daemon_observation),
        style.value(&evidence.health_observation),
        style.value(&evidence.admission_observation),
    );
    if report.incident_chain.is_empty() {
        println!(
            "  {} {}",
            style.key("Recent incidents:"),
            style.value("none")
        );
    } else {
        let items: Vec<String> = report
            .incident_chain
            .iter()
            .map(|entry| format!("{}@{}", entry.reason_code.code(), entry.occurred_at_unix_ms))
            .collect();
        let suffix = if evidence.incident_chain_truncated {
            format!(
                " (showing newest {} of {})",
                report.incident_chain.len(),
                evidence.incident_chain_total_matched
            )
        } else {
            String::new()
        };
        println!(
            "  {} {}{}",
            style.key("Recent incidents:"),
            style.value(&items.join(" -> ")),
            style.muted(&suffix),
        );
        println!(
            "  {} current={} historical={}",
            style.key("Status history:"),
            style.value(&evidence.current_status),
            style.value(&evidence.historical_status),
        );
        for incident in &evidence.ownership_incidents {
            let reason = match incident.reason {
                OwnershipIncidentReason::RemoteCompletionUnconfirmed => {
                    "completion was unconfirmed"
                }
                OwnershipIncidentReason::DaemonReleaseUnconfirmed => {
                    "daemon release was unconfirmed"
                }
            };
            let report = match incident.reported_refusal {
                Some(ReportedAdmissionRefusal::Cpu) => " (worker reported a CPU refusal)",
                Some(ReportedAdmissionRefusal::Disk) => " (worker reported a disk refusal)",
                None => "",
            };
            println!(
                "  RCH-I015@{} worker {} build {} {reason}{report}",
                incident.occurred_at_unix_ms, incident.worker_id, incident.remote_build_id,
            );
            println!(
                "    Check current state with `rch jobs show {}`",
                incident.local_wrapper_id
            );
        }
    }
}

pub async fn diagnose(
    preview: &crate::hook::PreviewCommand,
    dry_run: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let command = preview.exec.as_str();
    let style = ctx.theme();
    let loaded = crate::config::load_config_with_sources()?;
    let mut config = loaded.config;
    if let Ok(cwd) = std::env::current_dir() {
        crate::config::adopt_automatic_off_root(&mut config, &cwd);
    }
    // Build the path topology policy from the loaded config so that any
    // normalization diagnostics reference the configured roots rather than
    // the compiled-in `/data/projects` + `/dp` defaults. See GitHub #9.
    let topology_policy = config.path_topology.to_policy();

    let (details, job_rule) = classify_diagnostic_command(&preview.text, &config)?;
    let threshold = config.compilation.confidence_threshold;

    let value_sources = collect_value_sources(&config, &loaded.sources);
    let threshold_source = value_sources
        .iter()
        .find(|s| s.key == "compilation.confidence_threshold")
        .map(|s| s.source.clone())
        .unwrap_or_else(|| "default".to_string());

    // In a list or a pipeline the local policy is applied by `rch exec`, which
    // sees one build and not the line.
    let executed = Some(rch_common::classify_command(command))
        .filter(|one| {
            job_rule.is_none() && details.classification.is_compilation && one.is_compilation
        })
        .unwrap_or_else(|| details.classification.clone());
    let inline_strict = rch_common::hook_decision::inline_remote_program(command).is_some()
        || preview.requires_remote();
    let mut decision = build_diagnose_decision_with_config(&executed, &config, inline_strict);
    if preview.directory == crate::hook::ChainDirectory::Unknown {
        decision.reason.push_str(
            "; project, configuration and workers are those of the current folder, \
             because only a shell can tell where this `cd` leads",
        );
    }
    let strict = crate::hook::exec_requires_remote()
        || (details.classification.is_compilation
            && crate::hook::role_requires_remote(config.general.role));
    let local_policy = crate::hook::command_local_policy(&config, &executed, inline_strict);
    let mut refused = !decision.would_intercept
        && (inline_strict
            || (job_rule.is_none()
                && (!details.classification.is_compilation || local_policy.is_some())
                && crate::hook::local_fallback_forbidden(
                    local_policy.filter(|_| details.classification.is_compilation),
                    false,
                    strict,
                )));
    if refused {
        // As in the exec receipt, RCH-E301 means the command form was refused.
        let reason = local_policy
            .filter(|_| details.classification.is_compilation)
            .map_or_else(
                || format!("{} [RCH-E301]", details.classification.reason),
                |policy| policy.reason(),
            );
        decision.reason = format!("Would refuse before admission: {reason}");
    }
    // Source topology is checked before any worker selection. Configured jobs
    // take the exec job rail, which refuses local execution under strict policy.
    if decision.would_intercept
        && let Ok(cwd) = std::env::current_dir()
        && let Some(reason) = crate::hook::project_topology_local_reason(&topology_policy, &cwd)
    {
        let reason = if let Some(rule) = job_rule.as_ref() {
            let (recommendation, detail) =
                configured_job_topology_decision(rule, config.general.role, &reason, |key| {
                    std::env::var(key).ok()
                });
            refused = recommendation == rch_common::admit_preflight::AdmitRecommendation::Defer;
            detail
        } else if strict || inline_strict {
            refused = true;
            format!("Would refuse before admission: {reason}")
        } else {
            format!("Would run locally: {reason}")
        };
        decision = DiagnoseDecision {
            would_intercept: false,
            reason,
        };
    }
    let would_intercept = decision.would_intercept;
    let project_name = extract_project_name_with_policy(&topology_policy);

    debug!(
        "Diagnose input='{}' normalized='{}'",
        details.original, details.normalized
    );
    debug!(
        "Classification confidence={:.2} reason='{}'",
        details.classification.confidence, details.classification.reason
    );
    debug!(
        "Confidence threshold={:.2} source='{}'",
        threshold, threshold_source
    );
    for tier in &details.tiers {
        debug!(
            "Tier {} {} decision={:?} reason='{}'",
            tier.tier, tier.name, tier.decision, tier.reason
        );
    }

    let required_runtime = if job_rule.is_some() {
        required_runtime_for_job(command)
    } else {
        required_runtime_for_kind(details.classification.kind)
    };
    let socket_path = config.general.socket_path.clone();
    let socket_exists = Path::new(&socket_path).exists();

    // Run capabilities probe and daemon health check in parallel
    let capabilities_future = probe_local_capabilities();
    let daemon_health_future = async {
        if socket_exists && would_intercept {
            query_daemon_health(&socket_path).await.ok()
        } else {
            None
        }
    };

    let (local_capabilities, daemon_health) =
        tokio::join!(capabilities_future, daemon_health_future);

    let local_has_any = has_any_capabilities(&local_capabilities);
    let mut capabilities_warnings = Vec::new();

    let mut daemon_status = DiagnoseDaemonStatus {
        socket_path: socket_path.clone(),
        socket_exists,
        reachable: false,
        status: None,
        version: None,
        uptime_seconds: None,
        error: None,
    };

    if let Some(health) = daemon_health {
        daemon_status.reachable = true;
        daemon_status.status = Some(health.status);
        daemon_status.version = Some(health.version);
        daemon_status.uptime_seconds = Some(health.uptime_seconds);
        debug!(
            "Daemon health ok status='{}' version='{}' uptime={}s",
            daemon_status.status.as_deref().unwrap_or("unknown"),
            daemon_status.version.as_deref().unwrap_or("unknown"),
            daemon_status.uptime_seconds.unwrap_or(0)
        );
    } else if !would_intercept {
        daemon_status.error = Some("not queried: decision made before admission".to_string());
    } else if socket_exists {
        daemon_status.error = Some("health check failed".to_string());
        debug!("Daemon health check failed");
    } else {
        daemon_status.error = Some("daemon socket not found".to_string());
        debug!("Daemon socket not found: {}", socket_path);
    }

    let preferred_workers = preferred_workers();
    let mut worker_selection = None;
    let mut daemon_full_status = None;
    if would_intercept && daemon_status.reachable {
        daemon_full_status = query_daemon_full_status_best_effort(&socket_path).await;
        let (estimated_cores, cargo_jobs) =
            build_diagnose_slot_estimate(details.classification.kind, command, &config.compilation);
        let project_root = std::env::current_dir().ok();
        let normalized_project_root = project_root.as_ref().and_then(|path| {
            normalize_project_path_with_policy(path, &topology_policy)
                .map(|normalized| normalized.canonical_path().to_path_buf())
                .ok()
        });
        let project = project_name.clone();
        let toolchain = resolve_command_toolchain(
            command,
            required_runtime,
            project_root
                .as_deref()
                .or(normalized_project_root.as_deref()),
            None,
        )
        .await?;
        // A dry run: a real selection opens a durable build, and releasing it
        // without its build_id is refused, so every diagnose leaked a ghost
        // build holding slots until the daemon restarted.
        let source_topology = rch_common::SourceTopology::for_worker_namespace(
            &topology_policy,
            false,
            &config.transfer.remote_base,
        )
        .map_err(anyhow::Error::msg)?;
        let query_preview = |excluded: &[rch_common::WorkerId]| {
            let socket_path = socket_path.clone();
            let project = project.clone();
            let command = command.to_string();
            let preferred_workers = preferred_workers.clone();
            let toolchain = toolchain.clone();
            let source_topology = source_topology.clone();
            let job_rule = job_rule.clone();
            let disk_headroom_gib = config.compilation.disk_headroom_gib;
            let isolated_source = topology_policy.is_off_root();
            let excluded_vec = excluded.to_vec();
            async move {
                if let Some(rule) = job_rule.as_ref() {
                    let request = rch_common::admission_preview::PreviewRequest {
                        protocol_version: rch_common::admission_preview::PROTOCOL_VERSION,
                        project,
                        command: command.clone(),
                        estimated_cores,
                        disk_headroom_gib,
                        preferred_workers,
                        toolchain,
                        required_runtime,
                        job_mode: true,
                        default_job_cores: job_estimate_is_default(&command),
                        required_tools: rule.required_tools.clone(),
                        source_topology: Some(source_topology),
                        isolated_source,
                        excluded_workers: excluded_vec,
                    };
                    query_admission_preview(&socket_path, &request)
                        .await
                        .map(|preview| preview.selection)
                } else {
                    query_daemon_dry_run_excluding(
                        &socket_path,
                        &project,
                        estimated_cores,
                        disk_headroom_gib,
                        &command,
                        toolchain.as_ref(),
                        required_runtime,
                        &preferred_workers,
                        Some(&source_topology),
                        isolated_source,
                        &excluded_vec,
                    )
                    .await
                }
            }
        };
        let selection = query_preview(&[]).await;
        match selection {
            Ok(mut response) => {
                if !dry_run
                    && !topology_policy.is_off_root()
                    && let Some(remote_dest) = normalized_project_root
                        .as_deref()
                        .and_then(|path| path.to_str())
                {
                    let remote_dest = remote_dest.to_owned();
                    let transfer = &config.transfer;
                    response = resolve_diagnose_selection_excluding_live_checkouts(
                        response,
                        query_preview,
                        |worker| {
                            let worker = worker.clone();
                            let remote_dest = remote_dest.clone();
                            async move {
                                probe_worker_live_checkout(&worker, &remote_dest, transfer).await
                            }
                        },
                    )
                    .await;
                }
                worker_selection = Some(DiagnoseWorkerSelection {
                    estimated_cores,
                    cargo_jobs,
                    worker: response.worker.clone(),
                    reason: response.reason.clone(),
                    diagnostics: response.diagnostics.clone(),
                    inventory: build_worker_inventory(
                        response.worker.as_ref().map(|worker| &worker.id),
                        &response.reason,
                        response.diagnostics.as_ref(),
                    ),
                });
                if let Some(worker) = response.worker.as_ref() {
                    debug!(
                        "Worker selected id='{}' slots_free={} speed_score={:.2} reason={:?}",
                        worker.id, worker.slots_available, worker.speed_score, response.reason
                    );
                } else {
                    debug!("No worker selected reason={:?}", response.reason);
                }
            }
            Err(err) => {
                daemon_status.error = Some(format!("selection request failed: {}", err));
                debug!("Worker selection request failed: {}", err);
            }
        }
    }

    if details.classification.is_compilation {
        if daemon_status.reachable {
            match query_workers_capabilities(false, None).await {
                Ok(response) => {
                    if required_runtime != RequiredRuntime::None {
                        let missing: Vec<String> = response
                            .workers
                            .iter()
                            .filter(|worker| {
                                let caps = &worker.capabilities;
                                match &required_runtime {
                                    RequiredRuntime::Rust => !caps.has_rust(),
                                    RequiredRuntime::Bun => !caps.has_bun(),
                                    RequiredRuntime::Node => !caps.has_node(),
                                    RequiredRuntime::Nix => !caps.has_nix(),
                                    RequiredRuntime::Go => !caps.has_go(),
                                    RequiredRuntime::Zig => !caps.has_zig(),
                                    RequiredRuntime::None => false,
                                }
                            })
                            .map(|worker| worker.id.clone())
                            .collect();

                        if !missing.is_empty() {
                            capabilities_warnings.push(format!(
                                "Workers missing required runtime {}: {}",
                                runtime_label(&required_runtime),
                                missing.join(", ")
                            ));
                        }
                    }

                    if local_has_any {
                        capabilities_warnings.extend(collect_local_capability_warnings(
                            &response.workers,
                            &local_capabilities,
                        ));
                    }
                }
                Err(err) => {
                    capabilities_warnings.push(format!("Worker capabilities unavailable: {}", err));
                }
            }
        } else if required_runtime != RequiredRuntime::None {
            capabilities_warnings
                .push("Worker capabilities unavailable (daemon not reachable)".to_string());
        }
    }

    // Resolve the canonical placement plan (env controls + requested-worker
    // admissibility against the simulated selection).
    let placement =
        build_diagnose_placement(&worker_selection, config.general.role, &preferred_workers);

    // Build dry-run summary if requested
    let dry_run_summary = if dry_run {
        let mut summary = if refused {
            configured_job_refusal_summary(&decision.reason)
        } else {
            build_dry_run_summary(
                would_intercept,
                &decision.reason,
                &worker_selection,
                daemon_status.reachable,
            )
        };
        if let Some(rule) = job_rule.as_ref().filter(|_| would_intercept) {
            summary.reason = if summary.would_offload {
                format!("configured job rule '{}', worker available", rule.name)
            } else if !daemon_status.reachable {
                format!(
                    "configured job rule '{}', but daemon is not reachable",
                    rule.name
                )
            } else {
                format!(
                    "configured job rule '{}', but no worker selected: {}",
                    rule.name,
                    worker_selection
                        .as_ref()
                        .map(|selection| selection.reason.to_string())
                        .unwrap_or_else(|| "No worker available".to_string())
                )
            };
            for step in &mut summary.pipeline_steps {
                match step.step {
                    1 => step.description = format!("Matched configured job rule '{}'", rule.name),
                    5 => {
                        step.description = "Execute the original job command on worker".to_string();
                    }
                    6 => {
                        step.description =
                            "Return declared results on every completed exit".to_string();
                    }
                    _ => {}
                }
            }
        }
        Some(summary)
    } else {
        None
    };

    // bd-2spi4: what the speed gate would decide for this project and kind,
    // before its local-slot and free-memory checks.
    let speed_gate = (would_intercept && job_rule.is_none()).then(|| {
        crate::hook::diagnose_speed_gate(&config, &project_name, details.classification.kind)
    });

    // bd-session-history-remediation-ocv9i.4.3: command-level readiness split,
    // decisive blocker, and bounded recent incident-chain replay.
    let mut project_ids = vec![project_name.clone()];
    let default_project_name = extract_project_name();
    if !is_ambiguous_identity(&default_project_name) && default_project_name != project_name {
        project_ids.push(default_project_name);
    }
    let mut command_fingerprints = Vec::new();
    // Both exec and diagnose join the caller's argv with join_exec_command.
    // An ownership incident uses the exact durable lease fingerprint. Never
    // hash the normalized classifier form, which can discard caller options.
    let lease_fingerprint =
        (!command.trim().is_empty()).then(|| crate::hook::lease_command_fingerprint(command));
    for candidate in [details.original.trim(), details.normalized.trim()] {
        let fp = rch_common::redaction::redact_secrets(candidate);
        if !fp.trim().is_empty() && !command_fingerprints.contains(&fp) {
            command_fingerprints.push(fp);
        }
    }
    let ledger_config = rch_common::IncidentLedgerConfig::from(&config.remediation.incident_ledger);
    let (ledger_events, ledger_stats) =
        rch_common::IncidentLedger::new(ledger_config).read_all_with_stats();
    let replayed_chain = replay_diagnose_incident_chain(
        &ledger_events,
        ledger_stats.skipped,
        &project_ids,
        &command_fingerprints,
        lease_fingerprint
            .as_deref()
            .map(|fp| (project_name.as_str(), fp)),
    );
    let configured_workers_count = load_workers_from_config().map_or(0, |workers| workers.len());
    let strict_remote = strict
        || inline_strict
        || placement.strict_remote_policy == rch_common::StrictRemotePolicy::RequireRemote;
    let (readiness_report, readiness_evidence) =
        build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept,
            refused,
            decision_reason: &decision.reason,
            strict_remote,
            daemon_status: &daemon_status,
            daemon_full_status: daemon_full_status.as_ref(),
            configured_workers_count,
            worker_selection: worker_selection.as_ref(),
            placement: &placement,
            replayed_chain,
            now_unix_ms: now_unix_ms_for_status(),
        });

    if ctx.is_json() {
        let response = DiagnoseResponse {
            classification: details.classification.clone(),
            job_rule: job_rule.clone(),
            tiers: details.tiers.clone(),
            command: details.original.clone(),
            normalized_command: details.normalized.clone(),
            hook_runs: preview.hook_runs.clone(),
            decision: DiagnoseDecision {
                would_intercept: decision.would_intercept,
                reason: decision.reason.clone(),
            },
            threshold: DiagnoseThreshold {
                value: threshold,
                source: threshold_source.clone(),
            },
            daemon: daemon_status,
            required_runtime,
            local_capabilities: local_has_any.then(|| local_capabilities.clone()),
            capabilities_warnings: capabilities_warnings.clone(),
            worker_selection,
            placement: placement.clone(),
            speed_gate: speed_gate.clone(),
            dry_run: dry_run_summary.clone(),
            readiness: Some(readiness_report),
            readiness_evidence: Some(readiness_evidence),
        };
        ctx.json(&ApiResponse::ok("diagnose", response))?;
        return Ok(());
    }

    // Display dry-run pipeline if requested
    if dry_run {
        println!("{}", style.format_header("RCH Dry Run"));
        println!();
        if let Some(rule) = job_rule.as_ref() {
            print_configured_job_rule(style, rule);
            println!();
        }
        if let Some(ref summary) = dry_run_summary {
            let offload_label = if summary.would_offload {
                style.format_success("YES")
            } else {
                style.format_warning("NO")
            };
            println!(
                "{} {} {}",
                style.key("Would offload:"),
                offload_label,
                style.muted(&format!("({})", summary.reason))
            );
            println!();
            println!("{}", style.highlight("Pipeline Steps"));
            for step in &summary.pipeline_steps {
                let status = if step.skipped {
                    style.muted("[SKIP]")
                } else {
                    style.success("[RUN]")
                };
                println!(
                    "  {} {} {}",
                    status,
                    style.value(&format!("{}.", step.step)),
                    style.highlight(&step.name)
                );
                println!("     {}", style.muted(&step.description));
                if let Some(ref reason) = step.skip_reason {
                    println!("     {} {}", style.warning("Skip:"), style.muted(reason));
                }
                if let Some(ms) = step.estimated_duration_ms {
                    println!("     {} ~{}ms", style.muted("Est:"), ms);
                }
            }
            if let Some(ref transfer) = summary.transfer_estimate {
                println!();
                println!("{}", style.highlight("Transfer Estimate"));
                println!(
                    "  {} {} ({} files)",
                    style.key("Size:"),
                    style.value(&transfer.human_size),
                    transfer.files
                );
                println!("  {} ~{}ms", style.key("Time:"), transfer.estimated_time_ms);
                if transfer.would_skip {
                    println!(
                        "  {} {}",
                        style.warning("Would skip:"),
                        transfer
                            .skip_reason
                            .as_deref()
                            .unwrap_or("threshold exceeded")
                    );
                }
            }
            if let Some(total_ms) = summary.total_estimated_ms {
                println!();
                println!("{} ~{}ms", style.key("Total estimated:"), total_ms);
            }
        }
        if let Some(selection) = worker_selection.as_ref() {
            println!();
            println!("{}", style.highlight("Worker Selection (simulated)"));
            print_worker_inventory(style, selection);
        }
        print_diagnose_readiness(style, &readiness_report, &readiness_evidence);
        println!();
        println!(
            "  {} This is a read-only preview. No job was reserved or executed.",
            style.muted("ℹ")
        );
        return Ok(());
    }

    println!("{}", style.format_header("RCH Diagnose"));
    println!();

    println!("{}", style.highlight("Command Analysis"));
    println!(
        "  {} {}",
        style.key("Input:"),
        style.value(details.original.trim())
    );
    if details.normalized != details.original.trim() {
        println!(
            "  {} {}",
            style.key("Normalized:"),
            style.value(details.normalized.trim())
        );
    }
    if let Some(runs) = &preview.hook_runs {
        println!("  {} {}", style.key("Hook runs:"), style.value(runs));
    }
    println!("  {} {}", style.key("Tool:"), style.value("Bash"));
    println!();

    println!("{}", style.highlight("Classification"));
    let kind_label = details
        .classification
        .kind
        .map(|k| format!("{:?}", k))
        .unwrap_or_else(|| "none".to_string());
    println!("  {} {}", style.key("Kind:"), style.value(&kind_label));
    if let Some(rule) = job_rule.as_ref() {
        print_configured_job_rule(style, rule);
    }
    println!(
        "  {} {} {}",
        style.key("Confidence:"),
        style.value(&format!("{:.2}", details.classification.confidence)),
        style.muted(&format!("({})", details.classification.reason))
    );
    println!(
        "  {} {} {}",
        style.key("Threshold:"),
        style.value(&format!("{:.2}", threshold)),
        style.muted(&format!("# from {}", threshold_source))
    );

    let decision_label = if would_intercept {
        style.format_success("WOULD INTERCEPT")
    } else {
        style.format_warning("WOULD NOT INTERCEPT")
    };
    println!("  {} {}", style.key("Decision:"), decision_label);
    println!(
        "  {} {}",
        style.key("Reason:"),
        style.value(&decision.reason)
    );
    if let Some(gate) = speed_gate.as_ref().filter(|gate| gate.enabled) {
        println!(
            "  {} {} {}",
            style.key("Speed gate:"),
            style.value(gate.decision.as_deref().unwrap_or("unknown")),
            style.muted(&format!(
                "# {} (local_slots {}, free memory {}%, needs {}%)",
                gate.reason.as_deref().unwrap_or(""),
                gate.local_slots,
                gate.free_memory_pct
                    .map_or_else(|| "?".to_string(), |pct| pct.to_string()),
                gate.min_free_memory_pct
            ))
        );
    }
    println!();

    println!("{}", style.highlight("Runtime Capabilities"));
    println!(
        "  {} {}",
        style.key("Required runtime:"),
        style.value(runtime_label(&required_runtime))
    );
    println!(
        "  {} {}",
        style.key("Local runtimes:"),
        style.value(&summarize_capabilities(&local_capabilities))
    );
    if capabilities_warnings.is_empty() {
        println!("  {} {}", style.key("Warnings:"), style.value("none"));
    } else {
        for warning in &capabilities_warnings {
            println!(
                "  {} {}",
                StatusIndicator::Warning.display(style),
                style.warning(warning)
            );
        }
    }
    println!();

    println!("{}", style.highlight("Tier Decisions"));
    for tier in &details.tiers {
        let decision = match tier.decision {
            rch_common::TierDecision::Pass => style.format_success("PASS"),
            rch_common::TierDecision::Reject => style.format_warning("REJECT"),
        };
        println!(
            "  {} {} {} {}",
            style.key(&format!("Tier {}:", tier.tier)),
            style.value(&tier.name),
            style.muted("→"),
            decision
        );
        println!("    {} {}", style.muted("reason:"), tier.reason);
    }
    println!();

    println!("{}", style.highlight("Daemon Status"));
    println!(
        "  {} {}",
        style.key("Socket:"),
        style.value(&daemon_status.socket_path)
    );
    println!(
        "  {} {}",
        style.key("Socket exists:"),
        style.value(&daemon_status.socket_exists.to_string())
    );
    println!(
        "  {} {}",
        style.key("Reachable:"),
        style.value(&daemon_status.reachable.to_string())
    );
    if let Some(status) = &daemon_status.status {
        println!("  {} {}", style.key("Status:"), style.value(status));
    }
    if let Some(version) = &daemon_status.version {
        println!("  {} {}", style.key("Version:"), style.value(version));
    }
    if let Some(uptime) = daemon_status.uptime_seconds {
        println!(
            "  {} {}s",
            style.key("Uptime:"),
            style.value(&uptime.to_string())
        );
    }
    if let Some(error) = &daemon_status.error {
        println!("  {} {}", style.key("Error:"), style.value(error));
    }
    println!();

    // Show transfer exclude info including .rchignore
    println!("{}", style.highlight("Transfer Configuration"));
    let config_exclude_count = config.transfer.exclude_patterns.len();
    let project_root = std::env::current_dir().ok();
    let rchignore_count = project_root
        .as_ref()
        .and_then(|root| crate::transfer::parse_rchignore(&root.join(".rchignore")).ok())
        .map(|patterns| patterns.len())
        .unwrap_or(0);
    let effective_count = config_exclude_count + rchignore_count;

    println!(
        "  {} {} {}",
        style.key("Exclude patterns:"),
        style.value(&effective_count.to_string()),
        style.muted(&format!(
            "({} from config, {} from .rchignore)",
            config_exclude_count, rchignore_count
        ))
    );
    if rchignore_count > 0 {
        println!(
            "  {} {}",
            style.key(".rchignore:"),
            style.format_success("detected")
        );
    } else {
        println!(
            "  {} {}",
            style.key(".rchignore:"),
            style.muted("not found")
        );
    }
    println!(
        "  {} {}",
        style.key("Compression:"),
        style.value(&format!("zstd level {}", config.transfer.compression_level))
    );
    println!(
        "  {} {}",
        style.key("Remote base:"),
        style.value(&config.transfer.remote_base)
    );
    println!();

    println!("{}", style.highlight("Worker Selection (simulated)"));
    if let Some(selection) = &worker_selection {
        match &selection.worker {
            Some(worker) => {
                println!(
                    "  {} {}",
                    style.key("Selected:"),
                    style.value(&worker.id.to_string())
                );
                println!(
                    "  {} {}@{}",
                    style.key("Host:"),
                    style.value(&worker.user),
                    style.value(&worker.host)
                );
                println!(
                    "  {} {}",
                    style.key("Slots free:"),
                    style.value(&worker.slots_available.to_string())
                );
                println!("  {} {:.1}", style.key("Speed score:"), worker.speed_score);
                println!(
                    "  {} {}",
                    style.key("Reason:"),
                    style.value(&selection.reason.to_string())
                );
            }
            None => {
                println!(
                    "  {} {}",
                    style.key("Result:"),
                    style.value("No worker selected")
                );
                println!(
                    "  {} {}",
                    style.key("Reason:"),
                    style.value(&selection.reason.to_string())
                );
            }
        }
        print_worker_inventory(style, selection);
    } else if !would_intercept {
        println!(
            "  {} {}",
            style.key("Skipped:"),
            style.value("Command would not be intercepted")
        );
    } else if !daemon_status.reachable {
        println!(
            "  {} {}",
            style.key("Skipped:"),
            style.value("Daemon not reachable")
        );
    } else {
        println!(
            "  {} {}",
            style.key("Skipped:"),
            style.value("Selection unavailable")
        );
    }
    println!();

    println!("{}", style.highlight("Placement Controls"));
    println!(
        "  {} {}",
        style.key("Requested worker:"),
        style.value(placement.requested_worker.as_deref().unwrap_or("(none)"))
    );
    println!(
        "  {} {}",
        style.key("Effective worker:"),
        style.value(placement.effective_worker.as_deref().unwrap_or("(none)"))
    );
    if let Some(profile) = placement.requested_profile.as_deref() {
        println!(
            "  {} {}",
            style.key("Requested profile:"),
            style.value(profile)
        );
    }
    println!(
        "  {} {}",
        style.key("Strict remote:"),
        style.value(placement.strict_remote_policy.as_str())
    );
    println!(
        "  {} {}",
        style.key("Queue policy:"),
        style.value(placement.queue_policy.as_str())
    );
    println!(
        "  {} {}",
        style.key("Visibility:"),
        style.value(placement.visibility_mode.as_str())
    );
    if let Some(ms) = placement.wait_timeout_ms {
        println!(
            "  {} {}ms",
            style.key("Wait timeout:"),
            style.value(&ms.to_string())
        );
    }
    println!(
        "  {} {}",
        style.key("Target dir:"),
        style.value(placement.target_dir_policy.as_str())
    );
    // Requested-worker outcome: honored, refused (with reason + next action),
    // or not-requested.
    let outcome = &placement.requested_worker_outcome;
    if outcome.status.is_refusal() {
        println!(
            "  {} {} {}",
            style.key("Requested worker:"),
            style.format_warning(&format!("REFUSED ({})", outcome.status.as_str())),
            style.muted(
                &outcome
                    .reason_code
                    .as_deref()
                    .map(|c| format!("[{c}]"))
                    .unwrap_or_default()
            )
        );
        if let Some(action) = outcome.next_action.as_deref() {
            println!("    {} {}", style.muted("next:"), style.value(action));
        }
    } else {
        println!(
            "  {} {}",
            style.key("Requested-worker outcome:"),
            style.value(outcome.status.as_str())
        );
    }
    for diag in &placement.diagnostics {
        println!(
            "  {} {} {}",
            StatusIndicator::Warning.display(style),
            style.muted(&format!("[{}]", diag.control)),
            style.warning(&diag.message)
        );
    }

    print_diagnose_readiness(style, &readiness_report, &readiness_evidence);

    Ok(())
}

/// `rch admit -- <command>`: a fast, read-only admission preflight. Classifies
/// the command, derives the capabilities a worker must have, and returns a
/// decisive Offload / Local / Queue / Defer recommendation before any expensive
/// work starts. Offload-eligible commands are refined through the daemon's
/// versioned non-reserving admission-preview route; an unavailable observation
/// is reported as unknown instead of fabricating execution permission.
pub(super) fn merge_job_required_tools(
    mut tools: Vec<String>,
    config_tools: &[String],
    job: bool,
) -> Vec<String> {
    if job {
        for tool in config_tools {
            let tool = tool.trim();
            if !tool.is_empty() && !tools.iter().any(|existing| existing == tool) {
                tools.push(tool.to_string());
            }
        }
    }
    tools
}

/// Refine the classifier-only admit verdict with one non-owning daemon observation.
/// Internal/protocol errors are not permission to execute or proof that the
/// fleet is unavailable, so they remain explicitly unknown.
fn no_admissible_rejection_summary(
    encoded: &str,
) -> Option<rch_common::admission_rejection::AdmissionRejectionSummary> {
    use rch_common::admission_rejection::{
        AdmissionRejectionCategory as C, OS_WORKERS_UNAVAILABLE,
    };
    use std::collections::BTreeMap;

    // When the OS gate alone emptied the pool, prose follows the count. Workers
    // for that OS may exist and be out of reach, which passes with time.
    if let Some((count, explanation)) = encoded
        .strip_prefix("os_gate_excluded=")
        .and_then(|rest| rest.split_once(" required_os="))
    {
        let category = if explanation.contains(OS_WORKERS_UNAVAILABLE) {
            C::CircuitOpen
        } else {
            C::OsArchMismatch
        };
        return no_admissible_rejection_summary(&format!("{}={count}", category.as_str()));
    }

    // The daemon's compact aggregate is a comma-separated set of stable
    // category=count tokens. Never guess an unknown token into a weaker class:
    // a mixed-version or malformed summary must leave admission unknown.
    let mut by_category = BTreeMap::new();
    let mut by_class = BTreeMap::new();
    let mut rejected = 0usize;
    for field in encoded.split(',') {
        let (name, count) = field.trim().split_once('=')?;
        let count = count.parse::<usize>().ok()?;
        if count == 0 || count > 1_000_000 {
            return None;
        }
        let category = match name {
            // Workers for another OS were never candidates, so next to a real
            // cause they must not outvote it.
            "os_gate_excluded" => continue,
            "critical_pressure" | "admission_disk_floor" => C::CriticalPressure,
            "insufficient_slots" | "insufficient_total_slots" => C::InsufficientSlots,
            "circuit_open" | "quarantined" | "health_below_fallback" => C::CircuitOpen,
            "telemetry_stale" => C::TelemetryStale,
            // The selector only counts disk_headroom when the request
            // cannot wait for another reservation to retire. A feasible
            // waiter gets AllWorkersBusy and should still queue.
            "hard_preflight" | "preflight_blocked" | "disk_headroom" => C::HardPreflight,
            "missing_runtime" => C::MissingRuntime,
            "missing_toolchain" | "missing_toolchain_component" => C::MissingToolchain,
            "missing_rust_target" => C::MissingRustTarget,
            "os_arch_mismatch" => C::OsArchMismatch,
            "classifier_local_drift" => C::ClassifierLocalDrift,
            "active_project_exclusion" | "convergence_failed" => C::ActiveProjectExclusion,
            "project_excluded" => C::ProjectExcluded,
            _ => return None,
        };
        rejected = rejected.checked_add(count)?;
        *by_category
            .entry(category.as_str().to_string())
            .or_insert(0) += count;
        *by_class
            .entry(category.class().as_str().to_string())
            .or_insert(0) += count;
    }
    if rejected == 0 {
        return None;
    }
    Some(rch_common::admission_rejection::AdmissionRejectionSummary {
        total_candidates: rejected,
        rejected,
        by_category,
        by_class,
    })
}

pub(super) fn refine_admit_from_selection(
    base: rch_common::admit_preflight::AdmitRecommendation,
    selection: &rch_common::SelectionResponse,
) -> Option<rch_common::admit_preflight::AdmitRecommendation> {
    use rch_common::SelectionReason as R;
    use rch_common::admission_rejection::{
        AdmissionRejectionCategory as C, CandidateRejection, aggregate_rejections,
    };
    use rch_common::admit_preflight::{AdmitRecommendation, refine_recommendation};

    if base != AdmitRecommendation::Offload {
        return Some(base);
    }
    if selection.worker.is_some() {
        return Some(AdmitRecommendation::Offload);
    }
    if let R::NoAdmissibleWorkers(encoded) = &selection.reason {
        let summary = no_admissible_rejection_summary(encoded)?;
        return Some(refine_recommendation(base, &summary));
    }
    let category = match &selection.reason {
        R::AllWorkersBusy => C::InsufficientSlots,
        R::AllWorkersUnreachable | R::AllCircuitsOpen | R::NoWorkersPassedHealth => C::CircuitOpen,
        R::AllWorkersFailedPreflight | R::SourceTopologyIncompatible => C::HardPreflight,
        R::AllWorkersFailedConvergence => C::ActiveProjectExclusion,
        R::NoMatchingWorkers | R::NoWorkersConfigured => C::ProjectExcluded,
        R::NoWorkersWithRuntime(_) => C::MissingRuntime,
        R::SelectionError(_) => return None,
        R::NoAdmissibleWorkers(_) | R::Success | R::AffinityPinned | R::AffinityFallback => {
            return None;
        }
    };
    let summary = aggregate_rejections(
        1,
        &[CandidateRejection {
            worker_id: "fleet".to_string(),
            category,
        }],
    );
    Some(refine_recommendation(base, &summary))
}

#[derive(serde::Serialize)]
struct AdmitOutput<'a> {
    #[serde(flatten)]
    preflight: &'a rch_common::admit_preflight::AdmitPreflight,
    recommendation: Option<rch_common::admit_preflight::AdmitRecommendation>,
    observation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    selection: Option<&'a rch_common::SelectionResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation_error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_rule: Option<&'a ConfiguredJobRule>,
}

pub(super) fn format_admit_required_capabilities(
    req: &rch_common::admit_preflight::RequiredCapabilities,
) -> Vec<String> {
    let mut needs: Vec<String> = Vec::new();
    if req.needs_cargo {
        needs.push("cargo".to_string());
    }
    if req.needs_zig {
        needs.push("zig".to_string());
    }
    if req.needs_bun {
        needs.push("bun".to_string());
    }
    if req.needs_nix {
        needs.push("nix".to_string());
    }
    if req.needs_go {
        needs.push("go".to_string());
    }
    if req.needs_node {
        needs.push("node".to_string());
    }
    if let Some(os) = &req.needs_os {
        needs.push(format!("os:{os}"));
    }
    for t in &req.needs_targets {
        needs.push(format!("target:{t}"));
    }
    for tc in &req.needs_toolchains {
        needs.push(format!("toolchain:{tc}"));
    }
    for tool in &req.needs_tools {
        needs.push(format!("tool:{tool}"));
    }
    for tool in &req.needs_native_tools {
        needs.push(format!("native-tool:{tool}"));
    }
    needs
}

fn prepare_admit_preflight(
    command: &str,
    explicit_job: bool,
    mut require_tool: Vec<String>,
    config: Option<&rch_common::RchConfig>,
    proof_policy: bool,
) -> Result<(
    rch_common::admit_preflight::AdmitPreflight,
    Option<ConfiguredJobRule>,
)> {
    let classification = rch_common::classify_shell_line(command);
    let mut job_rule = match config {
        Some(config) if !explicit_job => configured_job_rule(command, &classification, config)?,
        _ => None,
    };
    let job = explicit_job || job_rule.is_some();
    if job && let Some(config) = config {
        require_tool = merge_job_required_tools(require_tool, &config.jobs.required_tools, true);
    }
    if let Some(rule) = job_rule.as_ref() {
        require_tool = merge_job_required_tools(require_tool, &rule.required_tools, true);
    }

    // An explicit job or configured rule uses the existing job admission rail.
    // Preserve the original classification facts alongside the effective mode.
    let preflight = rch_common::admit_preflight::preflight(
        command,
        proof_policy
            || !require_tool.is_empty()
            || job_rule.as_ref().is_some_and(|rule| rule.fresh_result_dirs),
    );
    let mut preflight = if job {
        preflight.as_job(require_tool)
    } else {
        preflight.with_required_tools(require_tool)
    };
    if let Some(rule) = job_rule.as_mut() {
        rule.required_tools = preflight.required.needs_tools.clone();
        preflight.detail = format!("configured job rule '{}': {}", rule.name, preflight.detail);
        if let Some(config) = config
            && let Some(policy) =
                crate::hook::config_local_policy(config, Some(rch_common::CompilationKind::Job))
        {
            preflight.base_recommendation = rch_common::admit_preflight::AdmitRecommendation::Local;
            preflight.detail = format!(
                "configured job rule '{}' would run locally: {}",
                rule.name,
                policy.reason()
            );
        }
    }
    Ok((preflight, job_rule))
}

/// A preflight starts with the caller's own guarantees. Apply inherited
/// strictness only where exec would honor it, before observing capacity.
fn apply_admit_policy(
    pf: &mut rch_common::admit_preflight::AdmitPreflight,
    policy: Option<crate::hook::ConfigLocalPolicy>,
    inherited: bool,
    topology_reason: Option<String>,
) -> rch_common::admit_preflight::AdmitRecommendation {
    pf.proof_policy = crate::hook::local_fallback_forbidden(policy, pf.proof_policy, inherited);
    let unrecognized = !pf.job_mode && !pf.is_compilation;
    let reason = if unrecognized {
        "non-compilation command".to_owned()
    } else if let Some(policy) = policy {
        policy.reason()
    } else if let Some(reason) = topology_reason {
        reason
    } else {
        return pf.base_recommendation;
    };
    // The exec receipt has this code only for a command form it refuses.
    let code = if unrecognized { " [RCH-E301]" } else { "" };
    let local_forbidden = pf.proof_policy;
    admit_without_worker(pf, &reason, code, local_forbidden)
}

/// What exec does with a command that it asks no worker for.
fn admit_without_worker(
    pf: &mut rch_common::admit_preflight::AdmitPreflight,
    reason: &str,
    code: &str,
    local_forbidden: bool,
) -> rch_common::admit_preflight::AdmitRecommendation {
    use rch_common::admit_preflight::AdmitRecommendation;

    if local_forbidden {
        pf.detail =
            format!("Would refuse before admission: {reason}; local fallback is forbidden{code}");
        AdmitRecommendation::Defer
    } else {
        pf.detail = format!("Would run locally: {reason}");
        AdmitRecommendation::Local
    }
}

/// Describe the daemon's preview without reconstructing the estimate from
/// local settings. A warm pool still needs verification before execution.
fn format_preview_disk_budget(budget: &rch_common::BuildDiskBudget) -> String {
    let amount = |bytes: u64| {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        if bytes.is_multiple_of(GIB) {
            format!("{} GiB", bytes / GIB)
        } else {
            format!("{bytes} bytes")
        }
    };
    let mut growth = amount(budget.max_growth_bytes);
    if let Some(original) = budget.uncapped_growth_bytes {
        growth.push_str(&format!(" (capped from {})", amount(original)));
    }
    if let Some(warm) = &budget.warm_policy {
        growth.push_str(&format!(
            " (requires a verified warm pool, cold retry needs {} growth)",
            amount(warm.cold_growth_bytes)
        ));
    }
    format!(
        "growth {growth}, protected floor {}",
        amount(budget.min_free_bytes)
    )
}

fn format_admit_denial(
    worker: &rch_common::WorkerSelectionDiagnostic,
    style: &Theme,
) -> Option<String> {
    if worker.final_decision != rch_common::WorkerSelectionDiagnosticDecision::Deny {
        return None;
    }
    let (label, code) = worker.reason_codes.iter().find_map(|code| {
        let label = match code.as_str() {
            "disk_headroom_insufficient"
            | "disk_headroom_reserved"
            | "disk_headroom_awaiting_probe"
            | "disk_headroom_stale"
            | "disk_headroom_unknown" => "Disk:",
            "memory.insufficient" => "Memory:",
            "project.source_fenced" | "project.lanes_full" => "Project:",
            _ => return None,
        };
        Some((label, code))
    })?;
    Some(format!(
        "{} {} [{code}] {}",
        style.key(label),
        worker.worker_id.as_str().escape_debug(),
        worker.final_reason.escape_debug()
    ))
}

pub async fn admit(
    preview: &crate::hook::PreviewCommand,
    job: bool,
    require_tool: Vec<String>,
    worker: Option<rch_common::WorkerId>,
    require_remote: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let command = preview.exec.as_str();
    let mut config = crate::config::load_config()?;
    if let Ok(cwd) = std::env::current_dir() {
        crate::config::adopt_automatic_off_root(&mut config, &cwd);
    }
    let caller_strict = require_remote
        || worker.is_some()
        || !require_tool.is_empty()
        || preview.requires_remote()
        || rch_common::hook_decision::inline_remote_program(command).is_some();
    let (mut pf, job_rule) = prepare_admit_preflight(
        &preview.text,
        job,
        require_tool,
        Some(&config),
        caller_strict,
    )?;
    let job = pf.job_mode;
    let classification = (!job).then(|| rch_common::classify_command(command));
    let kind = classification
        .as_ref()
        .map_or(Some(rch_common::CompilationKind::Job), |one| one.kind);
    // Non-compilations exit before exec reads box policy. A disabled automatic
    // rule never delegates, so its own tool/result requirements do not apply.
    let eligible = job || pf.is_compilation;
    let policy = match &classification {
        _ if !eligible => None,
        Some(one) => crate::hook::command_local_policy(&config, one, caller_strict),
        None => crate::hook::config_local_policy(&config, kind),
    };
    if job_rule.is_some() && policy.is_some() {
        pf.proof_policy = caller_strict;
    }
    let topology_policy = config.path_topology.to_policy();
    let project_root = std::env::current_dir()?;
    // Keep base_recommendation as the classifier's answer. The effective
    // decision also considers local policy, topology and live observations.
    let effective = apply_admit_policy(
        &mut pf,
        policy,
        crate::hook::exec_requires_remote()
            || (eligible && crate::hook::role_requires_remote(config.general.role)),
        crate::hook::project_topology_local_reason(&topology_policy, &project_root),
    );

    // A utility-only client cannot offer an offload even if a daemon has
    // capacity. Explicit jobs require the transport even under local policy.
    let effective = if !crate::CLIENT_HAS_UNIX_TRANSPORT
        && (job
            || caller_strict
            || effective == rch_common::admit_preflight::AdmitRecommendation::Offload)
    {
        pf.detail = "Remote admission requires a Unix client. \
                     See rch capabilities --json for client support"
            .to_owned();
        rch_common::admit_preflight::AdmitRecommendation::Defer
    } else {
        effective
    };
    let required_runtime = if job {
        required_runtime_for_job(command)
    } else {
        required_runtime_for_kind(kind)
    };
    let mut toolchain = None;
    // exec asks no daemon for a Rust build whose toolchain it cannot name.
    let effective = if effective == rch_common::admit_preflight::AdmitRecommendation::Offload {
        toolchain =
            resolve_command_toolchain(command, required_runtime, Some(&project_root), None).await?;
        crate::toolchain::unresolved_toolchain_reason(
            command,
            toolchain.as_ref(),
            required_runtime,
            false,
        )
        .map_or(effective, |reason| {
            let local_forbidden = pf.proof_policy || !config.compilation.allow_local_fallback;
            admit_without_worker(&mut pf, &reason, "", local_forbidden)
        })
    } else {
        effective
    };
    let mut live_selection = None;
    let mut observation_error = None;
    let mut recommendation = Some(effective);
    let mut observation = "not_needed";
    if effective == rch_common::admit_preflight::AdmitRecommendation::Offload {
        observation = "unknown";
        let project = extract_project_name_with_policy(&topology_policy);
        let estimated_cores = estimate_cores_for_command(kind, command, &config.compilation);
        let request = rch_common::admission_preview::PreviewRequest {
            protocol_version: rch_common::admission_preview::PROTOCOL_VERSION,
            project,
            command: command.to_string(),
            estimated_cores,
            disk_headroom_gib: config.compilation.disk_headroom_gib,
            preferred_workers: worker.map_or_else(preferred_workers, |id| vec![id]),
            toolchain,
            required_runtime,
            job_mode: job,
            default_job_cores: job && job_estimate_is_default(command),
            required_tools: pf.required.needs_tools.clone(),
            source_topology: Some(
                rch_common::SourceTopology::for_worker_namespace(
                    &topology_policy,
                    topology_policy.is_off_root(),
                    &config.transfer.remote_base,
                )
                .map_err(anyhow::Error::msg)?,
            ),
            isolated_source: topology_policy.is_off_root(),
            excluded_workers: Vec::new(),
        };
        match query_admission_preview(&config.general.socket_path, &request).await {
            Ok(preview) => {
                recommendation = refine_admit_from_selection(effective, &preview.selection);
                observation = if recommendation.is_some() {
                    "observed"
                } else {
                    "unknown"
                };
                live_selection = Some(preview.selection);
            }
            Err(error) => {
                recommendation = None;
                observation_error = Some(error.to_string());
            }
        }
    }

    let report = AdmitOutput {
        preflight: &pf,
        recommendation,
        observation,
        selection: live_selection.as_ref(),
        observation_error: observation_error.as_deref(),
        job_rule: job_rule.as_ref(),
    };
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("admit", &report))?;
        return Ok(());
    }

    let style = ctx.theme();
    println!("{}", style.format_header("RCH Admit"));
    println!();
    println!("{} {}", style.key("Recommendation:"), {
        match recommendation {
            Some(value) => {
                let r = value.as_str();
                match value {
                    rch_common::admit_preflight::AdmitRecommendation::Offload => {
                        style.format_success(r)
                    }
                    rch_common::admit_preflight::AdmitRecommendation::Local => {
                        style.format_warning(r)
                    }
                    _ => style.value(r).to_string(),
                }
            }
            None => style.format_warning("unknown"),
        }
    });
    if pf.job_mode {
        println!(
            "{} {}",
            style.key("Mode:"),
            style.value("job (classifier bypassed)")
        );
    }
    if let Some(rule) = job_rule.as_ref() {
        print_configured_job_rule(style, rule);
    }
    println!("{} {}", style.key("Compilation:"), pf.is_compilation);
    if let Some(family) = &pf.family {
        println!("{} {}", style.key("Family:"), style.value(family));
    }
    if pf.compound.len() > 1 {
        println!(
            "{} {} parts",
            style.key("Compound:"),
            style.value(&pf.compound.len().to_string())
        );
    }
    let needs = format_admit_required_capabilities(&pf.required);
    println!(
        "{} {}",
        style.key("Required capabilities:"),
        if needs.is_empty() {
            style.muted("none").to_string()
        } else {
            style.value(&needs.join(", ")).to_string()
        }
    );
    if pf.proof_policy {
        println!("{} {}", style.key("Proof policy:"), style.value("strict"));
    }
    println!("{} {}", style.key("Observation:"), style.value(observation));
    if let Some(selection) = live_selection.as_ref() {
        println!(
            "{} {}",
            style.key("Daemon reason:"),
            style.value(&selection.reason.to_string())
        );
        if let Some(worker) = selection.worker.as_ref() {
            println!(
                "{} {}",
                style.key("Worker:"),
                style.value(worker.id.as_str())
            );
            if let Some(budget) = &worker.disk_budget {
                println!(
                    "{} {}",
                    style.key("Disk budget:"),
                    style.value(&format_preview_disk_budget(budget))
                );
            }
        } else if let Some(diagnostics) = &selection.diagnostics {
            for worker in &diagnostics.workers {
                if let Some(line) = format_admit_denial(worker, style) {
                    println!("{line}");
                }
            }
        }
    }
    if let Some(error) = observation_error.as_deref() {
        println!(
            "{} {}",
            style.key("Observation error:"),
            style.warning(error)
        );
    }
    println!();
    println!("{}", style.muted(&pf.detail));
    Ok(())
}

// =============================================================================
// Self-Test Command
// =============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn self_test(
    action: Option<crate::SelfTestAction>,
    worker: Option<String>,
    all: bool,
    project: Option<std::path::PathBuf>,
    timeout: u64,
    debug: bool,
    scheduled: bool,
    smoke: bool,
    soak: bool,
    load: bool,
    dry_run: bool,
    ctx: &OutputContext,
) -> Result<()> {
    // Never let a malformed preview fall through to POST /self-test/run.
    if dry_run && !(smoke || load) {
        return Err(rch_common::ApiError::new(
            rch_common::ErrorCode::ConfigValidationError,
            "self-test --dry-run requires --smoke or --load",
        )
        .into());
    }
    // Load diagnostics have separate accounting: legacy canary history is not
    // scheduler admission evidence and must never qualify a live load run.
    if smoke || load {
        return self_test_smoke(worker, all, timeout, dry_run, soak, load, ctx).await;
    }
    match action {
        Some(crate::SelfTestAction::Status) => self_test_status(ctx).await,
        Some(crate::SelfTestAction::History { limit }) => self_test_history(limit, ctx).await,
        None => self_test_run(worker, all, project, timeout, debug, scheduled, ctx).await,
    }
}

async fn self_test_status(ctx: &OutputContext) -> Result<()> {
    let response = send_daemon_command("GET /self-test/status\n").await?;
    let json = extract_json_body(&response).ok_or_else(|| anyhow::anyhow!("Invalid response"))?;
    let status: SelfTestStatusResponseFromApi = serde_json::from_str(json)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("self-test status", &status))?;
        return Ok(());
    }

    let style = ctx.style();
    println!("{}", style.format_header("Self-Test Status"));
    println!(
        "  {} {} {}",
        style.key("Scheduled"),
        style.muted(":"),
        if status.enabled {
            style.success("Enabled")
        } else {
            style.warning("Disabled")
        }
    );

    if let Some(schedule) = status.schedule.as_ref() {
        println!(
            "  {} {} {}",
            style.key("Schedule"),
            style.muted(":"),
            style.info(schedule)
        );
    }
    if let Some(interval) = status.interval.as_ref() {
        println!(
            "  {} {} {}",
            style.key("Interval"),
            style.muted(":"),
            style.info(interval)
        );
    }
    if let Some(last) = status.last_run.as_ref() {
        println!(
            "  {} {} {} ({} passed, {} failed)",
            style.key("Last run"),
            style.muted(":"),
            style.info(&last.completed_at),
            last.workers_passed,
            last.workers_failed
        );
    }
    if let Some(next) = status.next_run.as_ref() {
        println!(
            "  {} {} {}",
            style.key("Next run"),
            style.muted(":"),
            style.info(next)
        );
    }

    Ok(())
}

async fn self_test_history(limit: usize, ctx: &OutputContext) -> Result<()> {
    let command = format!("GET /self-test/history?limit={}\n", limit);
    let response = send_daemon_command(&command).await?;
    let json = extract_json_body(&response).ok_or_else(|| anyhow::anyhow!("Invalid response"))?;
    let history: SelfTestHistoryResponseFromApi = serde_json::from_str(json)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("self-test history", &history))?;
        return Ok(());
    }

    let style = ctx.style();
    println!("{}", style.format_header("Self-Test History"));
    if history.runs.is_empty() {
        println!("  {}", style.muted("No self-test runs recorded."));
        return Ok(());
    }

    let rows: Vec<Vec<String>> = history
        .runs
        .iter()
        .map(|run| {
            vec![
                run.id.to_string(),
                run.run_type.clone(),
                run.completed_at.clone(),
                format!("{}ms", run.duration_ms),
                run.workers_passed.to_string(),
                run.workers_failed.to_string(),
            ]
        })
        .collect();

    ctx.table(
        &["ID", "Type", "Completed", "Duration", "Passed", "Failed"],
        &rows,
    );

    for run in &history.runs {
        if run.workers_failed == 0 {
            continue;
        }
        println!(
            "\n  {} {}",
            style.key("Failures for run"),
            style.highlight(&run.id.to_string())
        );
        for result in history
            .results
            .iter()
            .filter(|r| r.run_id == run.id && !r.passed)
        {
            let error = result
                .error
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            println!(
                "    {} {}: {}",
                StatusIndicator::Error.display(style),
                style.highlight(&result.worker_id),
                style.error(&error)
            );
        }
    }

    Ok(())
}

/// The worker a bare `rch self-test` checks: the first configured worker that
/// is not administratively disabled. A disabled worker is out of rotation on
/// purpose, and testing it only reports a timeout (bd-57nk9). With every
/// worker disabled the first one is still tested, so the run says why.
fn default_self_test_worker<'a>(
    workers: &'a [WorkerConfig],
    disabled: &rch_common::bypass_record::AdminDisableStore,
) -> Option<&'a WorkerConfig> {
    workers
        .iter()
        .find(|worker| disabled.get(worker.id.as_str()).is_none())
        .or_else(|| workers.first())
}

async fn self_test_run(
    worker: Option<String>,
    all: bool,
    project: Option<std::path::PathBuf>,
    timeout: u64,
    debug: bool,
    scheduled: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let mut worker_ids = Vec::new();

    if scheduled {
        // Scheduled run uses daemon config (ignore worker selection).
    } else if all {
        // Empty worker list signals "all" to daemon.
    } else if let Some(worker) = worker {
        worker_ids.push(worker);
    } else {
        let workers = load_workers_from_config()?;
        let disabled = rch_common::bypass_record::AdminDisableStore::try_load(
            rch_common::bypass_record::default_admin_disable_path(),
        )
        .context("Cannot read administrative worker disablement; refusing to select a worker")?;
        let first = default_self_test_worker(&workers, &disabled)
            .ok_or_else(|| anyhow::anyhow!("No workers configured"))?;
        worker_ids.push(first.id.to_string());
    }

    let mut query = Vec::new();
    for id in &worker_ids {
        query.push(format!("worker={}", urlencoding_encode(id)));
    }
    if all {
        query.push("all=true".to_string());
    }
    if scheduled {
        query.push("scheduled=true".to_string());
    }
    if let Some(path) = project.as_ref() {
        query.push(format!(
            "project={}",
            urlencoding_encode(&path.display().to_string())
        ));
    }
    if timeout > 0 {
        query.push(format!("timeout={}", timeout));
    }
    if debug {
        query.push("debug=true".to_string());
    }

    let command = if query.is_empty() {
        "POST /self-test/run\n".to_string()
    } else {
        format!("POST /self-test/run?{}\n", query.join("&"))
    };

    // Use a spinner while waiting for the daemon to complete self-tests
    let spinner = if !ctx.is_json() {
        let target_desc = if all {
            "all workers".to_string()
        } else if worker_ids.is_empty() {
            "default worker".to_string()
        } else {
            worker_ids.join(", ")
        };
        Some(Spinner::new(
            ctx,
            &format!("Running self-test on {}...", target_desc),
        ))
    } else {
        None
    };

    let response = send_daemon_command(&command).await;

    // Handle response with spinner
    let response = match response {
        Ok(r) => {
            if let Some(ref s) = spinner {
                s.finish_and_clear();
            }
            r
        }
        Err(e) => {
            if let Some(s) = spinner {
                s.finish_error(&format!("Failed: {}", e));
            }
            return Err(e);
        }
    };

    let json = extract_json_body(&response).ok_or_else(|| anyhow::anyhow!("Invalid response"))?;
    let run: SelfTestRunResponseFromApi = serde_json::from_str(json)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("self-test", &run))?;
        return Ok(());
    }

    let style = ctx.style();
    println!("{}", style.format_header("Self-Test Result"));
    println!(
        "  {} {} {}",
        style.key("Run"),
        style.muted(":"),
        style.info(&run.run.completed_at)
    );
    println!(
        "  {} {} {} passed, {} failed",
        style.key("Workers"),
        style.muted(":"),
        style.success(&run.run.workers_passed.to_string()),
        style.error(&run.run.workers_failed.to_string())
    );

    let mut timed_out = 0usize;
    for result in &run.results {
        let status = if result.passed {
            StatusIndicator::Success.display(style)
        } else {
            StatusIndicator::Error.display(style)
        };
        // A timeout is a distinct failure class; count it separately so the
        // end-of-run summary can tell the agent whether it was a wedged
        // worker versus a real regression (bd-nuuqt).
        let is_timeout = result
            .error
            .as_deref()
            .is_some_and(|e| e.contains("[RCH-E203]") || e.to_lowercase().contains("timed out"));
        if is_timeout {
            timed_out += 1;
        }
        let detail = if result.passed {
            format!(
                "remote={}ms local={}ms",
                result.remote_time_ms.unwrap_or(0),
                result.local_time_ms.unwrap_or(0)
            )
        } else {
            result
                .error
                .clone()
                .unwrap_or_else(|| "unknown error".to_string())
        };
        println!(
            "  {} {}: {}",
            status,
            style.highlight(&result.worker_id),
            detail
        );

        if ctx.is_verbose() {
            debug!(target: "rch::verbose", worker_id = %result.worker_id, "rendering verbose self-test result details");
            for line in render_self_test_result_verbose_lines(result, style) {
                println!("{line}");
            }
        }
    }

    // Final one-line summary so agents watching --all runs can tell at a
    // glance whether a failure is a timeout (likely transient/wedged worker)
    // or a real self-test failure (bd-nuuqt).
    let ok = run.run.workers_passed;
    let failed_other = run.run.workers_failed.saturating_sub(timed_out);
    println!(
        "\n{} {} ok, {} timed out, {} failed.",
        style.muted("Summary:"),
        style.success(&ok.to_string()),
        if timed_out > 0 {
            style.warning(&timed_out.to_string())
        } else {
            style.muted("0")
        },
        if failed_other > 0 {
            style.error(&failed_other.to_string())
        } else {
            style.muted("0")
        }
    );

    Ok(())
}

// =============================================================================
// Real-fleet smoke/soak validation profile
// (bd-session-history-remediation-ocv9i.16.6)
// =============================================================================
//
// `rch self-test --smoke` plans the bounded real-fleet validation profile from
// observed environment (config + daemon reachability) and emits the structured
// `SmokeProfileEvent` JSONL trace operators attach to Beads close reasons. The
// scenario set, skip/refusal logic, and JSONL schema are owned by the pure
// `rch_common::fleet_smoke_profile` foundation (single source of truth) — this
// consumer gathers inputs, runs the planner, performs the client-side daemon
// reachability scenario for real, drives the live per-worker SSH probe scenarios
// (capabilities + disk/inode admission, via the mock-SSH-tested executor
// orchestrator), composes the daemon/pipeline scenarios from existing daemon
// calls (desired-vs-live fleet via the status fleet view; cargo canary +
// artifact retrieval via the daemon self-test pipeline; queue attach/cancel via
// the status snapshot + a non-destructive cancel of a synthetic build id),
// asserts the client-side proof-mode refusal, and renders/persists the trace.

/// Owning bead id for the smoke-profile JSONL trace.
const SMOKE_BEAD_ID: &str = "bd-session-history-remediation-ocv9i.16.6";

/// Number of repeated per-worker probe passes a `--soak` run performs. Soak is a
/// bounded endurance check that the cheap, idempotent per-worker probes (exact
/// user/path capabilities + disk/inode headroom) stay green across repeated
/// passes; a single smoke run does exactly one pass. Full load/endurance soak
/// (repeated cargo canaries over time) belongs to the daemon-pipeline scenarios.
const SOAK_PASSES: usize = 3;

/// The build-root path(s) the disk/inode admission scenario probes for headroom.
/// Derived from the effective `transfer.remote_base` (where offloaded builds
/// land), falling back to the documented default when config is unavailable.
///
/// The build root itself may not exist yet on a freshly-provisioned worker (it
/// is created on the first offloaded build), so we ALSO probe its parent mount,
/// which always exists and shares the relevant filesystem. The disk executor
/// skips non-existent roots and reports the worst pressure across those present,
/// so a fresh worker still yields a real reading instead of `Unknown`. Mirrors
/// the daemon recovery prober, which probes both the base and its parent.
fn smoke_disk_roots() -> Vec<String> {
    let base = crate::config::load_config_with_sources()
        .ok()
        .map(|loaded| loaded.config.transfer.remote_base)
        .unwrap_or_else(rch_common::types::default_remote_base);
    let mut roots = vec![base.clone()];
    if let Some(parent) = std::path::Path::new(&base)
        .parent()
        .and_then(std::path::Path::to_str)
        && !parent.is_empty()
        && parent != "/"
        && parent != base
    {
        roots.push(parent.to_string());
    }
    roots
}

/// Decide the DesiredVsLiveFleet smoke outcome from the fleet status report.
///
/// The inventory is "consistent" when no desired worker is sustained-absent from
/// live eligibility (no [`absence_alerts`](rch_common::fleet_status::FleetStatusReport::absence_alerts))
/// and the fleet has not collapsed to zero usable workers. Present-but-degraded
/// workers (busy, disk pressure, stale telemetry) are NOT inventory drift — they
/// are in the pool, just not ready — so this deliberately does not key off the
/// general `problem_class`. Pure so it is unit-testable without a daemon.
fn smoke_fleet_consistency(
    report: &rch_common::fleet_status::FleetStatusReport,
) -> (bool, Option<String>) {
    if report.capacity_collapsed() {
        return (false, Some("fleet_capacity_collapsed".to_string()));
    }
    if !report.absence_alerts.is_empty() {
        return (false, Some("fleet_workers_absent".to_string()));
    }
    (true, None)
}

/// Fetch the daemon full status and fold it into a fleet status report (reuses
/// the same `GET /status` + [`build_fleet_status_report`] path as `rch status
/// --fleet`). Used by the DesiredVsLiveFleet smoke scenario.
async fn fetch_fleet_status_report() -> Result<rch_common::fleet_status::FleetStatusReport> {
    let response = send_daemon_command("GET /status\n").await?;
    let json = extract_json_body(&response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    let status: DaemonFullStatusResponse =
        serde_json::from_str(json).context("Failed to parse daemon status response")?;
    Ok(build_fleet_status_report(&status))
}

/// A canary must pass its verification as well as report a completed build.
/// Duration alone is not a successful canary, particularly after an unreadable
/// or missing marker. This is a canary verdict, not scheduler admission proof.
fn smoke_canary_verdict(result: &SelfTestResultRecordFromApi) -> (bool, Option<String>) {
    if result.passed && result.remote_time_ms.is_some() {
        (true, None)
    } else {
        (
            false,
            Some(
                result
                    .error
                    .clone()
                    .unwrap_or_else(|| "remote_build_failed".to_string()),
            ),
        )
    }
}

/// Decide the `ArtifactRetrieval` outcome from a per-worker self-test result.
///
/// A returned hash is diagnostic evidence of retrieval, not proof of scheduler
/// admission or artifact binding to an admitted job. Byte identity is reported
/// separately; heterogeneous toolchains can return different valid binaries.
fn smoke_artifact_verdict(result: &SelfTestResultRecordFromApi) -> (bool, Option<String>) {
    if result.remote_hash.is_some() {
        (true, None)
    } else {
        (
            false,
            Some(
                result
                    .error
                    .clone()
                    .unwrap_or_else(|| "artifact_not_retrieved".to_string()),
            ),
        )
    }
}

/// Compare the reported hashes, rather than using the canary verdict: the
/// daemon deliberately allows verified markers under heterogeneous toolchains.
fn smoke_artifact_byte_identical(result: &SelfTestResultRecordFromApi) -> bool {
    match (&result.local_hash, &result.remote_hash) {
        (Some(local), Some(remote)) => !local.is_empty() && local == remote,
        _ => false,
    }
}

/// Decide the `QueueAttachCancel` cancel-step outcome from the daemon's response
/// status to cancelling a synthetic (cannot-exist) build id. The daemon's
/// deterministic refusal for a build it cannot find is `status == "error"`; any
/// other status, or a malformed/absent status, fails the scenario. Pure; returns
/// `(passed, reason)`.
fn smoke_cancel_verdict(status: Option<&str>) -> (bool, Option<String>) {
    match status {
        Some("error") => (true, None),
        Some(other) => (false, Some(format!("unexpected_cancel_status:{other}"))),
        None => (false, Some("cancel_response_malformed".to_string())),
    }
}

/// Drive the build-pipeline smoke scenarios (`CargoCanary` + `ArtifactRetrieval`)
/// for one worker via the daemon's existing per-worker self-test canary.
///
/// CargoCanary respects the daemon's verification verdict; ArtifactRetrieval
/// records whether an artifact hash was returned. Neither is a scheduler receipt.
/// A daemon error or missing per-worker result fails both diagnostic scenarios.
async fn run_smoke_canary_scenarios(
    run_id: &str,
    worker_id: &str,
    timeout_secs: u64,
    remote_base: Option<&str>,
) -> Vec<SmokeProfileEvent> {
    let mut events = vec![
        SmokeProfileEvent::started(
            run_id,
            SMOKE_BEAD_ID,
            Some(worker_id.to_string()),
            SmokeScenario::CargoCanary,
        ),
        SmokeProfileEvent::started(
            run_id,
            SMOKE_BEAD_ID,
            Some(worker_id.to_string()),
            SmokeScenario::ArtifactRetrieval,
        ),
    ];

    // A debug build keeps the canary cheap; the size-optimized release profile
    // (opt-level=z + lto) is needlessly slow for a tiny correctness probe.
    // `retries=0` makes the canary fail-fast (one attempt) so a real outcome
    // surfaces immediately instead of being masked by the daemon's long retry
    // delay blowing the scenario's own timeout budget.
    let command = format!(
        "POST /self-test/run?worker={}&timeout={}&debug=true&retries=0\n",
        urlencoding_encode(worker_id),
        timeout_secs
    );
    let canary_fp = Some("self-test canary (cargo build, debug)".to_string());
    let artifact_fp = Some("rsync artifacts from worker + hash verify".to_string());

    let started = std::time::Instant::now();
    let result = send_daemon_command(&command)
        .await
        .ok()
        .and_then(|response| {
            let json = extract_json_body(&response)?;
            let run: SelfTestRunResponseFromApi = serde_json::from_str(json).ok()?;
            run.results.into_iter().find(|r| r.worker_id == worker_id)
        });
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let Some(result) = result else {
        // Could not get a per-worker self-test result: both scenarios fail.
        for scenario in [SmokeScenario::CargoCanary, SmokeScenario::ArtifactRetrieval] {
            events.push(SmokeProfileEvent::outcome(
                run_id,
                SMOKE_BEAD_ID,
                Some(worker_id.to_string()),
                scenario,
                false,
                Some("self_test_result_unavailable".to_string()),
                if scenario == SmokeScenario::CargoCanary {
                    canary_fp.clone()
                } else {
                    artifact_fp.clone()
                },
                elapsed_ms,
            ));
        }
        return events;
    };

    // A recorded duration does not override a failed canary verification.
    let (canary_passed, canary_reason) = smoke_canary_verdict(&result);
    events.push(SmokeProfileEvent::outcome(
        run_id,
        SMOKE_BEAD_ID,
        Some(worker_id.to_string()),
        SmokeScenario::CargoCanary,
        canary_passed,
        canary_reason,
        canary_fp,
        result.remote_time_ms.unwrap_or(elapsed_ms),
    ));

    // ArtifactRetrieval: the artifact came back (remote_hash present). Byte-
    // identity vs the local reference is reported in the summary, not required —
    // a worker whose rustc differs from the orchestrator still RETRIEVES an
    // artifact (build non-determinism is a separate concern).
    let (artifact_passed, artifact_reason) = smoke_artifact_verdict(&result);
    let mut artifact_event = SmokeProfileEvent::outcome(
        run_id,
        SMOKE_BEAD_ID,
        Some(worker_id.to_string()),
        SmokeScenario::ArtifactRetrieval,
        artifact_passed,
        artifact_reason,
        artifact_fp,
        elapsed_ms,
    );
    artifact_event.remote_target_dir = remote_base.map(str::to_string);
    artifact_event.artifact_summary = Some(if artifact_passed {
        let byte_identical = smoke_artifact_byte_identical(&result);
        match result.remote_hash.as_deref() {
            Some(hash) => format!(
                "retrieved: hash {}… ({}ms remote){}",
                &hash[..hash.len().min(12)],
                result.remote_time_ms.unwrap_or(0),
                if byte_identical {
                    "; bit-identical to local"
                } else {
                    "; differs from local build (non-deterministic/rustc drift)"
                }
            ),
            None => "retrieved".to_string(),
        }
    } else {
        "artifact not retrieved".to_string()
    });
    events.push(artifact_event);

    events
}

/// Drive the `QueueAttachCancel` smoke scenario against the daemon control plane,
/// non-destructively. It must prove the queue/cancel primitives are reachable and
/// behave correctly WITHOUT touching any real in-flight build on the shared fleet:
/// 1. Read the queue snapshot (`GET /status` → active + queued builds) — the
///    "attach" view; a queue we cannot read is a failure.
/// 2. Cancel a synthetic build id that cannot exist (`u64::MAX`) and assert the
///    daemon returns its deterministic not-found refusal (`status == "error"`).
///    This exercises the real cancel route without cancelling anyone's work.
async fn run_smoke_queue_attach_cancel(run_id: &str) -> SmokeProfileEvent {
    const SENTINEL_BUILD_ID: u64 = u64::MAX;
    let started = std::time::Instant::now();

    let (passed, reason) = smoke_queue_attach_cancel_probe(SENTINEL_BUILD_ID).await;
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    SmokeProfileEvent::outcome(
        run_id,
        SMOKE_BEAD_ID,
        None,
        SmokeScenario::QueueAttachCancel,
        passed,
        reason,
        Some("GET /status; POST /builds/<sentinel>/cancel".to_string()),
        ms,
    )
}

/// The non-destructive queue+cancel control-plane probe. Returns `(passed,
/// reason)`. Reads the queue snapshot, then cancels a build id that cannot exist
/// and verifies the deterministic not-found refusal.
async fn smoke_queue_attach_cancel_probe(sentinel_build_id: u64) -> (bool, Option<String>) {
    // 1. Attach: the queue snapshot must be readable.
    match send_daemon_command("GET /status\n").await {
        Ok(response) => {
            let parsed = extract_json_body(&response)
                .and_then(|json| serde_json::from_str::<DaemonFullStatusResponse>(json).ok());
            if parsed.is_none() {
                return (false, Some("queue_snapshot_unreadable".to_string()));
            }
        }
        Err(_) => return (false, Some("queue_snapshot_unavailable".to_string())),
    }

    // 2. Cancel a synthetic build id; the daemon must refuse it as not-found.
    let cancel_cmd = format!("POST /builds/{sentinel_build_id}/cancel?force=false\n");
    match send_daemon_command(&cancel_cmd).await {
        Ok(response) => {
            let status = extract_json_body(&response)
                .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
                .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string));
            smoke_cancel_verdict(status.as_deref())
        }
        Err(_) => (false, Some("cancel_unavailable".to_string())),
    }
}

/// Build the smoke-profile inputs from observed environment + flags. Pure so the
/// input-derivation is unit-testable without a daemon or workers.
fn build_smoke_inputs(
    workers_configured: bool,
    daemon_reachable: bool,
    dry_run: bool,
    soak: bool,
    selected_worker: Option<String>,
) -> SmokeProfileInputs {
    SmokeProfileInputs {
        workers_configured,
        // Remote execution can proceed only if the daemon is up AND at least one
        // worker is configured — a bounded, honest proxy for full admission that
        // drives the proof-mode-refusal scenario decision.
        remote_execution_available: daemon_reachable && workers_configured,
        dry_run,
        mode: if soak {
            ProfileMode::Soak
        } else {
            ProfileMode::Smoke
        },
        selected_worker,
    }
}

/// Generate one `planned` JSONL event per scenario, in run order. Pure so the
/// trace shape is unit-testable. A complete planned trace is emitted even for a
/// dry-run (the foundation's design), so the JSONL is always auditable.
fn smoke_planned_events(
    plan: &SmokeProfilePlan,
    run_id: &str,
    representative_worker: Option<&str>,
) -> Vec<SmokeProfileEvent> {
    plan.scenarios
        .iter()
        .map(|planned| {
            SmokeProfileEvent::planned(
                run_id,
                SMOKE_BEAD_ID,
                representative_worker.map(str::to_string),
                planned,
            )
        })
        .collect()
}

/// Persist the JSONL trace under the cache dir (best-effort). Returns the path so
/// operators can attach it to a Beads close reason and CI can self-validate it.
fn write_smoke_jsonl(run_id: &str, events: &[SmokeProfileEvent]) -> Option<String> {
    let dir = dirs::cache_dir()?.join("rch").join("smoke");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("{run_id}.jsonl"));
    let mut buf = String::new();
    for event in events {
        let line = serde_json::to_string(event).ok()?;
        buf.push_str(&line);
        buf.push('\n');
    }
    std::fs::write(&path, buf).ok()?;
    Some(path.display().to_string())
}

async fn self_test_smoke(
    worker: Option<String>,
    all: bool,
    timeout: u64,
    dry_run: bool,
    soak: bool,
    load: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let workers = load_workers_from_config().unwrap_or_default();
    let workers_configured = !workers.is_empty();

    // Probe daemon reachability — this both feeds the plan and IS the real result
    // of the daemon-reachability scenario.
    let probe_start = std::time::Instant::now();
    let daemon_reachable = send_daemon_command("GET /health\n").await.is_ok();
    let probe_ms = u64::try_from(probe_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    // A single --worker selects that worker; --all (or neither) is fleet-wide.
    let selected_worker = if all { None } else { worker };
    let mut inputs = build_smoke_inputs(
        workers_configured,
        daemon_reachable,
        dry_run,
        soak,
        selected_worker.clone(),
    );
    // --load has its own accounting and cannot infer scheduler evidence from
    // the per-worker canary endpoint.
    if load {
        inputs.mode = ProfileMode::Load;
    }
    let plan = plan_smoke_profile(&inputs);

    let run_id = uuid::Uuid::new_v4().to_string();

    // Keep every load submission and refuse qualification until real admission,
    // scheduler and artifact-binding evidence is available.
    if load {
        return run_load_storm(
            &run_id,
            selected_worker.as_deref(),
            timeout,
            dry_run,
            daemon_reachable,
            ctx,
        )
        .await;
    }

    // For a single `--worker` the planned per-worker events are scoped to that
    // worker; a fleet-wide run (`--all` or the default) leaves worker_id unset,
    // because the plan is not tied to one worker — per-worker execution is the
    // live runner's job and would emit one event per worker. Attributing a
    // fleet-wide plan to an arbitrary `workers.first()` would mislead.
    let mut events = smoke_planned_events(&plan, &run_id, selected_worker.as_deref());

    // Execute the one fully client-side scenario for real: daemon reachability.
    // The per-worker SSH scenarios then execute live (below); proof-mode refusal
    // and the daemon/pipeline scenarios remain `planned`. Skipped under --dry-run
    // (which executes nothing by definition).
    if !dry_run
        && let Some(planned) = plan
            .scenarios
            .iter()
            .find(|p| p.scenario == SmokeScenario::DaemonReachable)
        && planned.action.is_executed()
    {
        events.push(SmokeProfileEvent::outcome(
            run_id.clone(),
            SMOKE_BEAD_ID,
            None,
            SmokeScenario::DaemonReachable,
            daemon_reachable,
            Some(
                rch_common::IncidentReasonCode::DaemonSocketRefused
                    .code()
                    .to_string(),
            ),
            Some("GET /health".to_string()),
            probe_ms,
        ));
    }

    // DesiredVsLiveFleet (daemon-view, no SSH): when planned to run, query the
    // daemon's full status, build the fleet report, and assert inventory
    // consistency — no desired worker sustained-absent and the fleet not
    // collapsed. A failed daemon fetch is a failed outcome (cannot verify).
    if !dry_run
        && let Some(planned) = plan
            .scenarios
            .iter()
            .find(|p| p.scenario == SmokeScenario::DesiredVsLiveFleet)
        && planned.action.is_executed()
    {
        let started = std::time::Instant::now();
        let (passed, reason) = match fetch_fleet_status_report().await {
            Ok(report) => smoke_fleet_consistency(&report),
            Err(_) => (false, Some("fleet_status_unavailable".to_string())),
        };
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        events.push(SmokeProfileEvent::outcome(
            run_id.clone(),
            SMOKE_BEAD_ID,
            None,
            SmokeScenario::DesiredVsLiveFleet,
            passed,
            reason,
            Some("GET /status".to_string()),
            ms,
        ));
    }

    // Live per-worker SSH scenarios: when not a dry-run and the capabilities
    // scenario is planned to execute, probe each target worker for real. The
    // executor orchestrator (mock-SSH tested) runs the WorkerCapabilitiesExactUserPath
    // and DiskInodeAdmission scenarios and returns started/passed/failed events.
    // The other five scenarios are daemon/pipeline-level (composed elsewhere) or
    // client-side (proof-mode refusal); they remain `planned` here.
    if !dry_run
        && plan.scenarios.iter().any(|p| {
            p.scenario == SmokeScenario::WorkerCapabilitiesExactUserPath && p.action.is_executed()
        })
    {
        let disk_roots = smoke_disk_roots();
        // A single `--worker` scopes to that worker; otherwise every configured
        // worker is exercised. Soak repeats each pass `soak_passes()` times.
        let targets: Vec<&WorkerConfig> = match selected_worker.as_deref() {
            Some(id) => workers.iter().filter(|w| w.id.0 == id).collect(),
            None => workers.iter().collect(),
        };
        let passes = if soak { SOAK_PASSES } else { 1 };
        for _ in 0..passes {
            for worker in &targets {
                let worker_events = crate::fleet::run_smoke_worker_scenarios(
                    &run_id,
                    SMOKE_BEAD_ID,
                    worker,
                    &disk_roots,
                )
                .await;
                events.extend(worker_events);
            }
        }
    }

    // CargoCanary + ArtifactRetrieval (daemon-pipeline): drive the daemon's
    // existing per-worker self-test canary, which runs the full local-build →
    // remote-build → rsync-back → hash-verify pipeline. One daemon call yields
    // BOTH scenarios: the remote build completing satisfies CargoCanary; the
    // artifact rsynced back and hash-matching satisfies ArtifactRetrieval. Bounded
    // to a single representative worker (the `--worker` target, else the first
    // configured worker) so a smoke run stays cheap and non-destructive.
    if !dry_run
        && plan
            .scenarios
            .iter()
            .any(|p| p.scenario == SmokeScenario::CargoCanary && p.action.is_executed())
    {
        let canary_worker = match selected_worker.as_deref() {
            Some(id) => workers.iter().find(|w| w.id.0 == id),
            None => workers.first(),
        };
        if let Some(worker) = canary_worker {
            let remote_base = smoke_disk_roots().into_iter().next();
            let canary_events =
                run_smoke_canary_scenarios(&run_id, &worker.id.0, timeout, remote_base.as_deref())
                    .await;
            events.extend(canary_events);
        }
    }

    // QueueAttachCancel (daemon control-plane, non-destructive): confirm the
    // queue/cancel control plane is reachable and behaves correctly WITHOUT
    // disturbing any real in-flight build on the shared fleet — read the queue
    // snapshot (the "attach" view), then cancel a synthetic build id that cannot
    // exist and assert the daemon returns its deterministic not-found refusal.
    if !dry_run
        && plan
            .scenarios
            .iter()
            .any(|p| p.scenario == SmokeScenario::QueueAttachCancel && p.action.is_executed())
    {
        events.push(run_smoke_queue_attach_cancel(&run_id).await);
    }

    // Proof-mode refusal (client-side, no SSH): when the plan expects a refusal
    // (remote execution unavailable), confirm the proof-mode control actually
    // resolves to a fail-closed policy — `RCH_REQUIRE_REMOTE` must refuse local
    // fallback rather than silently building locally. Exercising the real 13.5
    // `resolve_placement` path catches a fail-open regression in that mapping.
    if !dry_run
        && let Some(planned) = plan
            .scenarios
            .iter()
            .find(|p| p.scenario == SmokeScenario::ProofModeRefusal)
        && matches!(planned.action, ScenarioAction::ExpectRefusal { .. })
    {
        let policy = resolve_placement(|k| (k == "RCH_REQUIRE_REMOTE").then(|| "1".to_string()))
            .strict_remote_policy;
        let held = policy.fail_closed();
        events.push(SmokeProfileEvent::refused(
            run_id.clone(),
            SMOKE_BEAD_ID,
            held,
            Some(
                rch_common::IncidentReasonCode::ProofRefusal
                    .code()
                    .to_string(),
            ),
            0,
        ));
    }

    let log_path = write_smoke_jsonl(&run_id, &events);

    if ctx.is_json() {
        let payload = serde_json::json!({
            "run_id": run_id,
            "bead_id": SMOKE_BEAD_ID,
            "mode": plan.mode,
            "dry_run": dry_run,
            "workers_configured": workers_configured,
            "remote_execution_available": inputs.remote_execution_available,
            "daemon_reachable": daemon_reachable,
            "overall_skipped": plan.overall_skipped,
            "plan": plan,
            "events": events,
            "log_path": log_path,
        });
        ctx.json(&ApiResponse::ok("self-test", payload))?;
        return Ok(());
    }

    render_smoke_plan(&plan, daemon_reachable, log_path.as_deref(), ctx);
    Ok(())
}

fn render_smoke_plan(
    plan: &SmokeProfilePlan,
    daemon_reachable: bool,
    log_path: Option<&str>,
    ctx: &OutputContext,
) {
    let style = ctx.style();
    println!("{}", style.format_header("Real-Fleet Smoke Profile (plan)"));

    let rows: Vec<Vec<String>> = plan
        .scenarios
        .iter()
        .map(|p| {
            vec![
                p.scenario.as_str().to_string(),
                p.action.status_token().to_string(),
                p.action.reason_code().unwrap_or("").to_string(),
            ]
        })
        .collect();
    ctx.table(&["Scenario", "Action", "Reason"], &rows);

    let count = |pred: fn(&ScenarioAction) -> bool| -> usize {
        plan.scenarios.iter().filter(|p| pred(&p.action)).count()
    };
    let run = count(|a| matches!(a, ScenarioAction::Run));
    let dry = count(|a| matches!(a, ScenarioAction::DryRun));
    let skip = count(|a| matches!(a, ScenarioAction::Skip { .. }));
    let refuse = count(|a| matches!(a, ScenarioAction::ExpectRefusal { .. }));

    println!(
        "\n{} {} run, {} dry-run, {} skip, {} expect-refusal{}.",
        style.muted("Summary:"),
        style.success(&run.to_string()),
        dry,
        skip,
        refuse,
        if plan.overall_skipped {
            format!(" ({})", style.warning("real-fleet validation skipped"))
        } else {
            String::new()
        }
    );
    println!(
        "  {} {}",
        style.key("Daemon reachable"),
        if daemon_reachable {
            style.success("yes")
        } else {
            style.warning("no")
        }
    );
    if let Some(path) = log_path {
        println!("  {} {}", style.key("JSONL trace"), style.info(path));
    }
    println!(
        "  {}",
        style.muted(
            "Per-worker scenario execution is the operator real-fleet procedure; see docs/runbooks."
        )
    );
}

fn render_self_test_result_verbose_lines(
    result: &SelfTestResultRecordFromApi,
    style: &Theme,
) -> Vec<String> {
    let mut lines = Vec::new();

    if result.passed {
        if let (Some(remote), Some(local)) = (result.remote_time_ms, result.local_time_ms) {
            let speedup = if remote > 0 {
                local as f64 / remote as f64
            } else {
                1.0
            };
            lines.push(format!(
                "      {} {:.1}x speedup",
                style.muted("→"),
                speedup
            ));

            if let (Some(local_hash), Some(remote_hash)) = (&result.local_hash, &result.remote_hash)
            {
                let hash_match = if local_hash == remote_hash {
                    style.success("match")
                } else {
                    style.error("MISMATCH")
                };
                lines.push(format!("      {} hash {}", style.muted("→"), hash_match));
            }
        }
    } else if let Some(ref err) = result.error
        && err.len() > 50
    {
        lines.push(format!(
            "      {} {}",
            style.muted("error:"),
            style.error(err)
        ));
    }

    lines
}

// =============================================================================
// Status Overview Command
// =============================================================================

const DISK_RESERVED_MESSAGE: &str = "Workers have free slots, but running builds have reserved their disk. New builds can start when one of those ends.";

fn pool_disk_is_reserved(status: &DaemonFullStatusResponse) -> bool {
    use rch_common::readiness::PoolReadiness;
    status
        .readiness
        .as_ref()
        .is_some_and(|pool| pool.reason.as_deref() == Some(PoolReadiness::DISK_RESERVED))
}

fn no_automatic_capacity_hint(
    workers: &[WorkerStatusFromApi],
) -> crate::status_types::RemediationHint {
    use crate::status_types::RemediationHint;
    if workers.iter().any(|worker| worker.status == "pinned_only") {
        RemediationHint {
            reason_code: "workers_pinned_only".into(),
            severity: "warning".into(),
            message: "No automatic capacity. Reserved workers require a single explicit pin."
                .into(),
            suggested_action:
                "Inspect rch status --workers and preview with rch admit --worker <id> -- <command>"
                    .into(),
            worker_id: None,
        }
    } else if workers
        .iter()
        .any(|worker| matches!(worker.status.as_str(), "healthy" | "degraded"))
    {
        RemediationHint {
            reason_code: "no_assignable_slots".into(),
            severity: "warning".into(),
            message: "No worker has a slot available for new builds".into(),
            suggested_action: "Inspect rch queue and rch status --workers, then retry".into(),
            worker_id: None,
        }
    } else {
        RemediationHint {
            reason_code: "all_workers_down".into(),
            severity: "critical".into(),
            message: "All workers unreachable; builds falling back to local".into(),
            suggested_action: "rch doctor --fix".into(),
            worker_id: None,
        }
    }
}

fn local_build_status_hints(
    observation: Option<&crate::local_builds::LocalBuildObservation>,
) -> Vec<crate::status_types::RemediationHint> {
    let Some(observation) = observation else {
        return Vec::new();
    };
    let check = crate::doctor::local_build_check(observation);
    if check.status != crate::commands::DoctorCheckStatus::Warning {
        return Vec::new();
    }
    let message = match check.details {
        Some(details) => format!("{}; {details}", check.message),
        None => check.message,
    };
    vec![crate::status_types::RemediationHint {
        reason_code: "dispatcher_local_builds".to_string(),
        severity: "warning".to_string(),
        message,
        suggested_action: check
            .suggestion
            .unwrap_or_else(|| "Check local process and cache access".to_string()),
        worker_id: None,
    }]
}

fn now_unix_ms_for_status() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// bd-qawj7: surface this host's recent local fallbacks (RCH-I011, recorded by
/// every terminal local run) so "why is this box compiling locally?" has an
/// answer in `rch status` instead of a guess about agents bypassing rch.
fn local_fallback_issue(now_ms: u64) -> Option<IssueFromApi> {
    let ledger = crate::hook::configured_incident_ledger();
    local_fallback_issue_from(&ledger.read_all(), now_ms)
}

fn local_fallback_issue_from(
    events: &[rch_common::IncidentEvent],
    now_ms: u64,
) -> Option<IssueFromApi> {
    const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
    let cutoff = now_ms.saturating_sub(WINDOW_MS);
    let mut by_reason: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for event in events {
        if event.reason_code == rch_common::IncidentReasonCode::LocalFallback
            && event.occurred_at_unix_ms >= cutoff
        {
            let reason = event
                .details
                .get("reason")
                .map_or("unknown", String::as_str);
            *by_reason.entry(reason).or_default() += 1;
        }
    }
    let total: usize = by_reason.values().sum();
    if total == 0 {
        return None;
    }
    let mut ranked: Vec<(&str, usize)> = by_reason.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let top = ranked
        .iter()
        .take(3)
        .map(|(reason, count)| format!("{count}× {reason}"))
        .collect::<Vec<_>>()
        .join("; ");
    Some(IssueFromApi {
        severity: "warning".to_string(),
        summary: format!("{total} local fallback build(s) on this host in the last 24h ({top})"),
        remediation: Some(
            "Reasons are recorded as RCH-I011 in the incident ledger (~/.local/state/rch/incidents.jsonl); `rch diagnose -- <cmd>` explains a single decision".to_string(),
        ),
        worker_id: None,
    })
}

fn status_error_with_local_builds(
    mut error: anyhow::Error,
    hints: &[crate::status_types::RemediationHint],
    commands: Option<String>,
) -> anyhow::Error {
    // The top-level handler emits one machine envelope and preserves typed
    // ApiError context; do not print a second partial JSON document here.
    let warning = (!hints.is_empty()).then(|| {
        hints
            .iter()
            .map(|hint| hint.message.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    });
    let fields = [("local_build_warning", warning), ("commands_24h", commands)]
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_string(), value?)))
        .collect::<Vec<_>>();
    if fields.is_empty() {
        return error;
    }
    // Keep an existing socket storage diagnosis alongside the local build
    // observations, without wrapping the same typed error twice.
    if let Some(api) = error.downcast_mut::<rch_common::ApiError>() {
        api.context.fields.extend(fields);
        return error;
    }
    let mut api_error = if hints.is_empty() {
        // The count alone must not change the code, message or remedy.
        crate::top_level_api_error(&error)
    } else {
        let code = if error.downcast_ref::<serde_json::Error>().is_some() {
            rch_common::ErrorCode::InternalSerdeError
        } else {
            rch_common::ErrorCode::InternalDaemonSocket
        };
        rch_common::ApiError::from_code(code).with_details(format!("{error:#}"))
    };
    api_error.context.fields.extend(fields);
    error.context(api_error)
}

fn status_view_with_local_builds(
    report: &impl serde::Serialize,
    hints: &[crate::status_types::RemediationHint],
) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(report)?;
    if !hints.is_empty() {
        value["local_build_hints"] = serde_json::to_value(hints)?;
    }
    Ok(value)
}

pub async fn status_overview(
    workers: bool,
    jobs: bool,
    fleet: bool,
    remediation: bool,
    ctx: &OutputContext,
) -> Result<()> {
    use crate::status_types::{
        CliStatusResponse, RemediationHint, RepoConvergenceStatusFromApi, STATUS_SCHEMA_VERSION,
        SystemPosture, critical_pressure_worker_count, generate_convergence_remediations,
        generate_worker_remediations, remote_admissible_worker_count,
    };

    let observation = crate::config::load_config()
        .ok()
        .and_then(|config| crate::local_builds::observe(config.general.role));
    let local_hints = local_build_status_hints(observation.as_ref());
    for hint in &local_hints {
        ctx.warning(&hint.message);
    }

    // Query daemon after surfacing local warnings, including when it is down.
    let status_result: Result<DaemonFullStatusResponse> = async {
        let response = send_daemon_command("GET /status\n").await?;
        let json = extract_json_body(&response)
            .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
        serde_json::from_str(json).context("Failed to parse daemon status response")
    }
    .await;
    // The ledger is local, so the fallback summary does not depend on the
    // daemon. It matters most when the daemon is DOWN: that is when "daemon
    // unavailable" fallbacks pile up, so the error path carries it too.
    let fallback_issue = local_fallback_issue(now_unix_ms_for_status());
    let mut status = status_result.map_err(|error| {
        let mut hints = local_hints.clone();
        if let Some(issue) = fallback_issue.as_ref() {
            hints.push(crate::status_types::RemediationHint {
                reason_code: "local_fallbacks".to_string(),
                severity: issue.severity.clone(),
                message: issue.summary.clone(),
                suggested_action: issue.remediation.clone().unwrap_or_default(),
                worker_id: None,
            });
        }
        // The same holds for the count of commands.
        let commands =
            crate::command_ledger::CommandCounts::read().map(|commands| commands.summary());
        if let Some(commands) = &commands {
            ctx.info(&format!("Commands (24h): {commands}"));
        }
        status_error_with_local_builds(error, &hints, commands.filter(|_| ctx.is_json()))
    })?;
    if let Some(issue) = fallback_issue {
        status.issues.push(issue);
    }

    // `--fleet`: a focused desired/live grouping + dominant-problem summary +
    // absence alerts (bd-session-history-remediation-ocv9i.2.2). Short-circuits
    // the normal status render with its own JSON/human output.
    if fleet {
        let report = build_fleet_status_report(&status);
        if ctx.is_json() {
            ctx.json(&ApiResponse::ok(
                "status-fleet",
                status_view_with_local_builds(&report, &local_hints)?,
            ))?;
        } else {
            crate::status_display::render_fleet_status(&report, ctx.style());
        }
        return Ok(());
    }

    // `--remediation`: the operator-facing remediation view assembled by the
    // daemon (single source of truth). Falls back to a CLI-side assembly only
    // when talking to a daemon that predates the field
    // (bd-session-history-remediation-ocv9i.14.4).
    if remediation {
        let view = status
            .remediation
            .clone()
            .unwrap_or_else(|| build_remediation_view_from_status(&status));
        if ctx.is_json() {
            ctx.json(&ApiResponse::ok(
                "status-remediation",
                status_view_with_local_builds(&view, &local_hints)?,
            ))?;
        } else {
            crate::status_display::render_remediation_view(&view, ctx.style());
        }
        return Ok(());
    }

    // Query convergence status (best-effort; don't fail if endpoint unreachable).
    let convergence = match send_daemon_command("GET /repo-convergence/status\n").await {
        Ok(conv_response) => extract_json_body(&conv_response)
            .and_then(|j| serde_json::from_str::<RepoConvergenceStatusFromApi>(j).ok()),
        Err(_) => None,
    };

    // Compute system posture.
    let posture = SystemPosture::from_status(&status);

    // Generate remediation hints from all signals.
    let mut remediation_hints: Vec<RemediationHint> = generate_worker_remediations(&status.workers);
    if ctx.is_json() {
        remediation_hints.extend(local_hints);
    }
    if let Some(ref conv) = convergence {
        remediation_hints.extend(generate_convergence_remediations(conv));
    }

    // Posture-level hints.
    match &posture {
        SystemPosture::ReadinessUnknown => {
            remediation_hints.push(RemediationHint {
                reason_code: "readiness_unknown".into(),
                severity: "warning".into(),
                message: posture.description().into(),
                suggested_action: "Refresh rch status --json and check the dispatcher clock".into(),
                worker_id: None,
            });
        }
        SystemPosture::AdmissionClosed => {
            if let Some(admission) = &status.admission {
                remediation_hints.push(RemediationHint {
                    reason_code: if admission.ownership_failed {
                        "durable_ownership_failed"
                    } else if admission.shutdown_committed {
                        "daemon_shutdown_committed"
                    } else {
                        "maintenance_admission_closed"
                    }
                    .into(),
                    severity: if admission.ownership_failed {
                        "critical"
                    } else {
                        "warning"
                    }
                    .into(),
                    message: crate::status_types::admission_diagnostic_lines(admission).join("; "),
                    suggested_action: if admission.ownership_failed {
                        "rch daemon logs; rch daemon admission status --json"
                    } else if admission.shutdown_committed {
                        "Wait for daemon exit/restart, then run rch daemon admission status --json"
                    } else {
                        "rch daemon admission status --json; rch daemon admission recover"
                    }
                    .into(),
                    worker_id: None,
                });
            }
        }
        SystemPosture::LocalOnly => {
            if status.daemon.workers_total == 0 {
                remediation_hints.push(RemediationHint {
                    reason_code: "no_workers_configured".into(),
                    severity: "critical".into(),
                    message: "No workers configured; all builds run locally".into(),
                    suggested_action: "rch workers init or edit ~/.config/rch/workers.toml".into(),
                    worker_id: None,
                });
            } else if critical_pressure_worker_count(&status.workers) > 0
                && remote_admissible_worker_count(&status.workers) == 0
            {
                remediation_hints.push(RemediationHint {
                    reason_code: "all_workers_pressure_critical".into(),
                    severity: "critical".into(),
                    message: format!(
                        "No admissible remote workers; {} worker(s) are blocked by critical storage pressure",
                        critical_pressure_worker_count(&status.workers)
                    ),
                    suggested_action:
                        "Use the pressure_critical worker hints for read-only df/du attribution; free space only with explicit operator approval, then run rch workers capabilities --refresh"
                            .into(),
                    worker_id: None,
                });
            } else if pool_disk_is_reserved(&status) {
                remediation_hints.push(RemediationHint {
                    reason_code: rch_common::readiness::PoolReadiness::DISK_RESERVED.into(),
                    severity: "warning".into(),
                    message: DISK_RESERVED_MESSAGE.into(),
                    suggested_action: "Wait, or see what is running with rch queue".into(),
                    worker_id: None,
                });
            } else {
                remediation_hints.push(no_automatic_capacity_hint(&status.workers));
            }
        }
        SystemPosture::Degraded => {
            let pressure_blocked = critical_pressure_worker_count(&status.workers);
            remediation_hints.push(RemediationHint {
                reason_code: "partial_capacity".into(),
                severity: "warning".into(),
                message: if pressure_blocked > 0 {
                    format!(
                        "Operating at reduced capacity: {}/{} workers healthy, {} pressure-blocked",
                        status.daemon.workers_healthy,
                        status.daemon.workers_total,
                        pressure_blocked
                    )
                } else {
                    format!(
                        "Operating at reduced capacity: {}/{} workers healthy",
                        status.daemon.workers_healthy, status.daemon.workers_total
                    )
                },
                suggested_action: if pressure_blocked > 0 {
                    "Use rch status --workers --json pressure hints before retrying heavy builds"
                        .into()
                } else {
                    "rch workers probe --all".into()
                },
                worker_id: None,
            });
        }
        SystemPosture::RemoteReady => {}
    }

    let commands = crate::command_ledger::CommandCounts::read();

    if ctx.is_json() {
        let cli_status = CliStatusResponse {
            schema_version: STATUS_SCHEMA_VERSION.to_string(),
            posture_description: posture.description().to_string(),
            posture,
            daemon: status,
            commands,
            convergence,
            remediation_hints,
        };
        ctx.json(&ApiResponse::ok("status", &cli_status))?;
        return Ok(());
    }

    let (show_workers, show_jobs) = status_overview_section_flags(workers, jobs, ctx);

    crate::status_display::render_full_status(
        &status,
        show_workers,
        show_jobs,
        commands.as_ref(),
        convergence.as_ref(),
        &remediation_hints,
        &posture,
        ctx.style(),
    );

    if ctx.is_verbose() {
        debug!(target: "rch::verbose", "rendering verbose status details");
        for line in render_status_verbose_detail_lines(&status, ctx.theme()) {
            println!("{line}");
        }
    }

    Ok(())
}

/// Map daemon status + desired config + the bypass store into the fleet-wide
/// status report (bd-session-history-remediation-ocv9i.2.2). Each worker becomes
/// a [`rch_common::fleet_status::FleetWorkerSignal`]; absence durations come from
/// the age of a worker's active offline alert.
fn build_fleet_status_report(
    status: &DaemonFullStatusResponse,
) -> rch_common::fleet_status::FleetStatusReport {
    let desired = super::helpers::load_workers_from_config().unwrap_or_default();
    build_fleet_status_report_with_workers(status, &desired)
}

fn build_fleet_status_report_with_workers(
    status: &DaemonFullStatusResponse,
    desired: &[rch_common::WorkerConfig],
) -> rch_common::fleet_status::FleetStatusReport {
    use chrono::{DateTime, Utc};
    use rch_common::fleet_diff::WorkerObservation;
    use rch_common::fleet_status::{
        DEFAULT_ABSENCE_THRESHOLD_SECS, FleetWorkerSignal, compute_fleet_status,
    };
    use std::collections::BTreeSet;

    let desired_ids: BTreeSet<String> = desired.iter().map(|w| w.id.to_string()).collect();
    let live_ids: BTreeSet<String> = status.workers.iter().map(|w| w.id.clone()).collect();
    let now = Utc::now();

    // A worker's absence duration is the age of its longest-standing active
    // offline alert, if any.
    let absent_secs_for = |id: &str| -> Option<u64> {
        status
            .alerts
            .iter()
            .filter(|a| a.worker_id.as_deref() == Some(id) && a.kind.contains("offline"))
            .filter_map(|a| DateTime::parse_from_rfc3339(&a.first_seen).ok())
            .map(|fs| {
                u64::try_from((now - fs.with_timezone(&Utc)).num_seconds().max(0)).unwrap_or(0)
            })
            .max()
    };

    let mut signals: Vec<FleetWorkerSignal> =
        Vec::with_capacity(desired.len() + status.workers.len());

    for w in &status.workers {
        let reachable = w.status != "unreachable";
        let admin_disabled = w.status == "disabled";
        let temporarily_bypassed = w.bypass.is_some();
        let observation = WorkerObservation {
            worker_id: w.id.clone(),
            configured: desired_ids.contains(&w.id),
            in_daemon_pool: true,
            reachable,
            admin_disabled,
            temporarily_bypassed,
            facts_known: w.pressure_state.as_deref() != Some("telemetry_gap"),
            // The bare fleet view is not tied to a specific command.
            command_admissible: true,
        };
        let disk_pressure = matches!(
            w.pressure_state.as_deref(),
            Some("critical") | Some("warning")
        );
        let slots_saturated = w.used_slots >= w.total_slots;
        signals.push(FleetWorkerSignal {
            observation,
            disk_pressure,
            slots_saturated,
            absent_secs: absent_secs_for(&w.id),
        });
    }

    // Desired workers entirely missing from the live pool.
    for cfg in desired {
        let id = cfg.id.to_string();
        if live_ids.contains(&id) {
            continue;
        }
        let observation = WorkerObservation {
            worker_id: id.clone(),
            configured: true,
            in_daemon_pool: false,
            reachable: false,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: true,
            command_admissible: true,
        };
        signals.push(FleetWorkerSignal {
            observation,
            disk_pressure: false,
            slots_saturated: false,
            absent_secs: absent_secs_for(&id),
        });
    }

    compute_fleet_status(&signals, DEFAULT_ABSENCE_THRESHOLD_SECS)
}

/// Assemble the operator-facing remediation view (bd-..14.4) from the daemon
/// status response. This is only the CLI-side fallback for a daemon that
/// predates the `remediation` status field — the daemon is the authoritative
/// source; both call the same pure `rch_common` assembler so the result is
/// identical regardless of where the inputs are gathered.
fn build_remediation_view_from_status(
    status: &DaemonFullStatusResponse,
) -> rch_common::remediation_view::RemediationView {
    use rch_common::bypass_record::BypassState;
    use rch_common::fleet_diff::WorkerObservation;
    use rch_common::fleet_status::DEFAULT_ABSENCE_THRESHOLD_SECS;
    use rch_common::remediation_view::{
        DiskLevel, JobsInput, MAX_VIEW_INCIDENTS, ProofQueueInput, RemediationIncidentLine,
        RemediationWorkerRow, assemble, build_inputs,
    };

    let rows: Vec<RemediationWorkerRow> = status
        .workers
        .iter()
        .map(|w| {
            let facts_known = w.pressure_state.as_deref() != Some("telemetry_gap");
            RemediationWorkerRow {
                observation: WorkerObservation {
                    worker_id: w.id.clone(),
                    configured: true,
                    in_daemon_pool: true,
                    reachable: w.status != "unreachable",
                    admin_disabled: w.status == "disabled",
                    temporarily_bypassed: w.bypass.is_some(),
                    facts_known,
                    command_admissible: true,
                },
                disk_level: DiskLevel::from_pressure_state(
                    w.pressure_state.as_deref().unwrap_or(""),
                ),
                reclaiming: false,
                free_ratio: w.pressure_disk_free_ratio,
                slots_used: w.used_slots,
                slots_total: w.total_slots,
                telemetry_known: facts_known,
                telemetry_fresh: w.pressure_telemetry_fresh.unwrap_or(false),
                telemetry_age_secs: w.pressure_telemetry_age_secs,
                recovered_pending_canary: w
                    .bypass
                    .as_ref()
                    .is_some_and(|b| b.state == BypassState::RecoveredPendingCanary),
                absent_secs: None,
            }
        })
        .collect();

    let jobs = JobsInput {
        active: status.active_builds.len(),
        queued: status.queued_builds.len(),
        stuck: 0,
    };

    let incidents: Vec<RemediationIncidentLine> = status
        .alerts
        .iter()
        .filter(|a| a.state == "active")
        .take(MAX_VIEW_INCIDENTS)
        .map(|a| {
            RemediationIncidentLine::new(
                a.kind.clone(),
                "alert",
                a.worker_id.clone(),
                0,
                &a.message,
            )
        })
        .collect();

    let inputs = build_inputs(
        &rows,
        jobs,
        ProofQueueInput::default(),
        incidents,
        DEFAULT_ABSENCE_THRESHOLD_SECS,
    );
    assemble(&inputs, 0)
}

fn status_overview_section_flags(workers: bool, jobs: bool, ctx: &OutputContext) -> (bool, bool) {
    (workers || ctx.is_verbose(), jobs || ctx.is_verbose())
}

fn render_status_verbose_detail_lines(
    status: &DaemonFullStatusResponse,
    style: &Theme,
) -> Vec<String> {
    let mut lines = vec![
        style.format_header("Verbose Details"),
        String::new(),
        format!(
            "  {} {} {}",
            style.key("Socket"),
            style.muted(":"),
            style.value(&status.daemon.socket_path)
        ),
        format!(
            "  {} {} {}",
            style.key("Started"),
            style.muted(":"),
            style.value(&status.daemon.started_at)
        ),
    ];

    if !status.alerts.is_empty() {
        lines.push(String::new());
        lines.push(format!("  {}", style.key("Active Alerts:")));
        for alert in &status.alerts {
            let severity_style = match alert.severity.as_str() {
                "critical" | "error" => style.error(&alert.severity),
                "warning" => style.warning(&alert.severity),
                _ => style.info(&alert.severity),
            };
            lines.push(format!(
                "    {} [{}] {}",
                severity_style,
                style.muted(&alert.created_at),
                style.value(&alert.message)
            ));
        }
    }

    if !status.issues.is_empty() {
        lines.push(String::new());
        lines.push(format!("  {}", style.key("Known Issues:")));
        for issue in &status.issues {
            lines.push(format!(
                "    {} {} - {}",
                style.warning("⚠"),
                style.key(&issue.summary),
                style.muted(issue.remediation.as_deref().unwrap_or(""))
            ));
        }
    }

    lines
}

// =============================================================================
// Check Command
// =============================================================================

const CHECK_HOOK_NOT_INSTALLED_ISSUE: &str = "Claude Code hook not installed";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CheckIssueSeverity {
    Info,
    Warning,
    Error,
}

fn check_issue_severity(severity: &str) -> CheckIssueSeverity {
    if severity.eq_ignore_ascii_case("error") || severity.eq_ignore_ascii_case("critical") {
        CheckIssueSeverity::Error
    } else if severity.eq_ignore_ascii_case("info") {
        CheckIssueSeverity::Info
    } else {
        CheckIssueSeverity::Warning
    }
}

fn derive_check_outcome(
    total_count: usize,
    healthy_count: usize,
    workers: &[WorkerStatusFromApi],
    daemon_issues: &[IssueFromApi],
    hook_installed: bool,
) -> (String, i32, Vec<String>) {
    // Daemon issues carry the actual state and cause (including administrative
    // disables). Rank them with worker states so the most severe cause is first.
    let mut ranked_issues: Vec<(CheckIssueSeverity, String)> = workers
        .iter()
        .filter(|worker| worker.status != "healthy")
        .map(|worker| {
            let summary = if worker.status == "pinned_only" {
                format!("Worker {} is reserved for pinned jobs", worker.id)
            } else {
                format!("Worker {} is {}", worker.id, worker.status)
            };
            (CheckIssueSeverity::Warning, summary)
        })
        .collect();
    ranked_issues.extend(
        daemon_issues
            .iter()
            .map(|issue| (check_issue_severity(&issue.severity), issue.summary.clone())),
    );

    let (mut status, mut exit_code) = if total_count == 0 {
        ranked_issues.insert(
            0,
            (
                CheckIssueSeverity::Error,
                "No workers configured".to_string(),
            ),
        );
        ("not_ready".to_string(), 2)
    } else if healthy_count == total_count {
        ("ready".to_string(), 0)
    } else if healthy_count > 0 || workers.iter().any(worker_has_remote_admission_capacity) {
        if !workers.iter().any(|worker| worker.status != "healthy") {
            let not_healthy = total_count.saturating_sub(healthy_count);
            let worker_word = if not_healthy == 1 {
                "worker"
            } else {
                "workers"
            };
            let verb = if not_healthy == 1 { "is" } else { "are" };
            ranked_issues.push((CheckIssueSeverity::Warning, format!(
                "{not_healthy} configured {worker_word} {verb} not healthy ({healthy_count}/{total_count} healthy)"
            )));
        }
        ("degraded".to_string(), 1)
    } else if workers.iter().any(|worker| worker.status == "pinned_only") {
        // Keep any daemon errors (e.g. critical pressure) ahead of the reservation.
        ranked_issues.push((
            CheckIssueSeverity::Error,
            no_automatic_capacity_hint(workers).message,
        ));
        ("not_ready".to_string(), 2)
    } else {
        let cause = if workers.len() == total_count
            && workers.iter().all(|worker| worker.status == "unreachable")
        {
            "All workers are unreachable"
        } else {
            "No healthy workers available"
        };
        ranked_issues.insert(0, (CheckIssueSeverity::Error, cause.to_string()));
        ("not_ready".to_string(), 2)
    };

    // An error about one worker (an open circuit, critical disk pressure) takes
    // that worker out of rotation, not the daemon: while another usable worker
    // can still take builds, it degrades the fleet rather than making it not
    // ready. Daemon-level errors, and worker errors that leave no usable
    // worker, still mean not ready.
    let impaired: std::collections::HashSet<&str> = daemon_issues
        .iter()
        .filter(|issue| check_issue_severity(&issue.severity) == CheckIssueSeverity::Error)
        .filter_map(|issue| issue.worker_id.as_deref())
        .collect();
    let usable_workers = workers
        .iter()
        .filter(|worker| {
            worker_has_remote_admission_capacity(worker) && !impaired.contains(worker.id.as_str())
        })
        .count();
    match daemon_issues
        .iter()
        .map(|issue| match check_issue_severity(&issue.severity) {
            CheckIssueSeverity::Error if issue.worker_id.is_some() && usable_workers > 0 => {
                CheckIssueSeverity::Warning
            }
            severity => severity,
        })
        .max()
    {
        Some(CheckIssueSeverity::Error) => {
            status = "not_ready".to_string();
            exit_code = 2;
        }
        Some(CheckIssueSeverity::Warning) if status == "ready" => {
            status = "degraded".to_string();
            exit_code = 1;
        }
        _ => {}
    }

    if !hook_installed {
        ranked_issues.push((
            CheckIssueSeverity::Error,
            CHECK_HOOK_NOT_INSTALLED_ISSUE.to_string(),
        ));
        status = "not_ready".to_string();
        exit_code = 2;
    }

    // Stable ordering retains every diagnostic and puts the cause of the exit first.
    ranked_issues.sort_by_key(|(severity, _)| std::cmp::Reverse(*severity));
    let issues = ranked_issues
        .into_iter()
        .map(|(_, summary)| summary)
        .collect();
    (status, exit_code, issues)
}

/// Apply daemon-wide and local policy constraints after ranking individual
/// worker issues. Keep every diagnostic even when several blockers overlap.
fn check_readiness(
    full: &DaemonFullStatusResponse,
    hook_installed: bool,
    config: Option<&rch_common::RchConfig>,
) -> (String, i32, Vec<String>) {
    use crate::status_types::SystemPosture;
    let (mut status, mut exit, mut issues) = derive_check_outcome(
        full.daemon.workers_total,
        full.daemon.workers_healthy,
        &full.workers,
        &full.issues,
        hook_installed,
    );
    let blocker = match SystemPosture::from_status(full) {
        SystemPosture::AdmissionClosed => {
            let gate = full.admission.as_ref();
            Some(if gate.is_some_and(|g| g.shutdown_committed) {
                "Daemon shutdown committed. Wait for the daemon to restart."
            } else if gate.is_some_and(|g| g.ownership_failed) {
                "Durable build ownership is uncertain. Inspect rch daemon logs."
            } else {
                "Admission is closed. Inspect rch daemon admission status --json."
            })
        }
        SystemPosture::ReadinessUnknown => Some(SystemPosture::ReadinessUnknown.description()),
        // Exit 2, as for a pool without a free slot: no build can start now.
        SystemPosture::LocalOnly if exit != 2 => Some(if pool_disk_is_reserved(full) {
            DISK_RESERVED_MESSAGE
        } else {
            "No assignable slots. Inspect rch queue and rch status --workers."
        }),
        SystemPosture::Degraded if exit == 0 => {
            status = "degraded".into();
            exit = 1;
            issues.push(SystemPosture::Degraded.description().into());
            None
        }
        _ => None,
    };
    if let Some(reason) = blocker {
        issues.insert(0, reason.into());
        exit = 2;
    }
    let policy = match config {
        Some(config) => {
            rch_common::hook_decision::config_local_policy(config, None).map(|policy| {
                format!(
                    "Offloading disabled by {}. Inspect rch config show.",
                    policy.reason()
                )
            })
        }
        None => Some("Unable to load local policy. Run rch config validate.".into()),
    };
    if let Some(reason) = policy {
        issues.insert(0, reason);
        exit = 2;
    }
    if exit == 2 {
        status = "not_ready".into();
    }
    (status, exit, issues)
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct CheckResponse {
    status: String,
    exit_code: i32,
    daemon: Option<DaemonCheckInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readiness: Option<rch_common::readiness::PoolReadiness>,
    workers: WorkersCheckInfo,
    hook: HookCheckInfo,
    issues: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct DaemonCheckInfo {
    running: bool,
    pid: Option<u32>,
    uptime_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, serde::Serialize, schemars::JsonSchema)]
struct WorkersCheckInfo {
    total: usize,
    healthy: usize,
    unhealthy: Vec<String>,
    // `default` makes it optional in the published schema too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pinned_only: Vec<String>,
}

impl From<&DaemonFullStatusResponse> for WorkersCheckInfo {
    fn from(status: &DaemonFullStatusResponse) -> Self {
        let mut info = Self {
            total: status.daemon.workers_total,
            healthy: status.daemon.workers_healthy,
            ..Self::default()
        };
        for worker in &status.workers {
            match worker.status.as_str() {
                "healthy" => {}
                "pinned_only" => info.pinned_only.push(worker.id.clone()),
                _ => info.unhealthy.push(worker.id.clone()),
            }
        }
        info
    }
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct HookCheckInfo {
    installed: bool,
}

fn daemon_unavailable_issue(error: &anyhow::Error) -> String {
    // The short human report displays only the first issue.
    if let Some(api) = error.downcast_ref::<rch_common::ApiError>()
        && api.context.fields.contains_key("socket_storage_exhausted")
        && let Some(details) = &api.details
    {
        return format!("Daemon not running. {details}");
    }
    "Daemon not running".to_string()
}

/// Quick health check: "Is RCH working right now?"
///
/// Returns exit codes:
/// - 0: Ready (daemon running, hook installed, all workers healthy)
/// - 1: Degraded (daemon running, some workers not healthy or warning issues)
/// - 2: Not ready (daemon/hook missing or fatal issues)
pub async fn check(ctx: &OutputContext) -> Result<()> {
    // Try to query daemon status
    let daemon_result = send_daemon_command("GET /status\n").await;

    // Check if hook is installed. RCH is not "ready" for transparent
    // Claude Code offload unless the hook is actually present.
    let hook_installed = {
        use crate::agent::{AgentKind, HookStatus, check_hook_status};
        matches!(
            check_hook_status(AgentKind::ClaudeCode),
            Ok(HookStatus::Installed)
        )
    };

    // A malformed status document still proves that the daemon answered.
    let running = daemon_result.is_ok();
    let snapshot = daemon_result
        .map_err(|error| daemon_unavailable_issue(&error))
        .and_then(|response| {
            let json = extract_json_body(&response)
                .ok_or_else(|| "Daemon returned invalid response format".to_string())?;
            serde_json::from_str::<DaemonFullStatusResponse>(json)
                .map_err(|_| "Daemon returned invalid response".to_string())
        });
    let mut readiness = None;
    let (status, exit_code, daemon_info, workers_info, issues) = match snapshot {
        Ok(daemon_status) => {
            let daemon_info = DaemonCheckInfo {
                running,
                pid: Some(daemon_status.daemon.pid),
                uptime_secs: Some(daemon_status.daemon.uptime_secs),
            };
            let workers_info = WorkersCheckInfo::from(&daemon_status);
            let (status, exit_code, issues) = check_readiness(
                &daemon_status,
                hook_installed,
                crate::config::load_config().ok().as_ref(),
            );
            readiness = daemon_status.readiness;
            (status, exit_code, daemon_info, workers_info, issues)
        }
        Err(issue) => {
            let daemon_info = DaemonCheckInfo {
                running,
                pid: None,
                uptime_secs: None,
            };
            (
                "not_ready".to_string(),
                2,
                daemon_info,
                WorkersCheckInfo::default(),
                vec![issue],
            )
        }
    };

    let hook_info = HookCheckInfo {
        installed: hook_installed,
    };

    let response = CheckResponse {
        status: status.clone(),
        exit_code,
        daemon: Some(daemon_info),
        readiness,
        workers: workers_info.clone(),
        hook: hook_info.clone(),
        issues: issues.clone(),
    };

    // JSON output
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("check", &response))?;
        if exit_code != 0 {
            std::process::exit(exit_code);
        }
        return Ok(());
    }

    // Human-readable output
    let style = ctx.style();

    match status.as_str() {
        "ready" => {
            println!(
                "{} RCH is ready ({}/{} workers healthy)",
                style.success("\u{2713}"),
                workers_info.healthy,
                workers_info.total
            );
        }
        "degraded" => {
            let issue = issues
                .first()
                .map(String::as_str)
                .unwrap_or("some workers are not fully healthy");
            println!("{} RCH degraded: {}", style.warning("\u{26A0}"), issue);
        }
        "not_ready" => {
            let issue = issues
                .first()
                .map(|s| s.as_str())
                .unwrap_or("unknown error");
            println!("{} RCH not ready: {}", style.error("\u{2717}"), issue);
        }
        _ => {}
    }

    // Verbose mode: show detailed breakdown
    if ctx.is_verbose() {
        println!();
        println!("{}", style.format_header("Health Check Details"));
        println!();

        // Daemon status
        if let Some(ref d) = response.daemon {
            let daemon_status = if d.running {
                format!(
                    "{} running (pid {}, uptime {})",
                    style.success("\u{2713}"),
                    d.pid.unwrap_or(0),
                    humanize_duration(d.uptime_secs.unwrap_or(0))
                )
            } else {
                format!("{} not running", style.error("\u{2717}"))
            };
            println!(
                "  {} {} {}",
                style.key("Daemon"),
                style.muted(":"),
                daemon_status
            );
        }

        // Workers status
        let workers_status = if workers_info.total == 0 {
            format!("{} no workers configured", style.warning("\u{26A0}"))
        } else if !workers_info.pinned_only.is_empty() {
            format!(
                "{} {}/{} healthy for automatic placement, {} pinned only",
                style.warning("\u{26A0}"),
                workers_info.healthy,
                workers_info.total,
                workers_info.pinned_only.len()
            )
        } else if workers_info.healthy == workers_info.total {
            format!(
                "{} all healthy ({}/{})",
                style.success("\u{2713}"),
                workers_info.healthy,
                workers_info.total
            )
        } else {
            format!(
                "{} {}/{} healthy",
                style.warning("\u{26A0}"),
                workers_info.healthy,
                workers_info.total
            )
        };
        println!(
            "  {} {} {}",
            style.key("Workers"),
            style.muted(":"),
            workers_status
        );

        // Hook status
        let hook_status = if hook_info.installed {
            format!("{} installed", style.success("\u{2713}"))
        } else {
            format!("{} not installed", style.warning("\u{26A0}"))
        };
        println!(
            "  {} {} {}",
            style.key("Hook"),
            style.muted(":"),
            hook_status
        );

        // Issues
        if !issues.is_empty() {
            println!();
            println!("  {}", style.key("Issues:"));
            for issue in &issues {
                println!("    {} {}", style.warning("\u{26A0}"), issue);
            }
        }

        println!();
        println!(
            "  {} {} {}",
            style.key("Overall"),
            style.muted(":"),
            match status.as_str() {
                "ready" => style.success("RCH is ready").to_string(),
                "degraded" => style.warning("RCH is degraded").to_string(),
                _ => style.error("RCH is not ready").to_string(),
            }
        );
    }

    // Exit with appropriate code
    if exit_code != 0 {
        std::process::exit(exit_code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::context::OutputConfig;
    use crate::ui::writer::SharedOutputBuffer;

    #[tokio::test]
    async fn admission_recovery_fences_one_owner_and_requires_a_fresh_open_snapshot() {
        use crate::status_types::admission_test_snapshot;
        use std::collections::VecDeque;

        let mut expired = admission_test_snapshot(true);
        let owner = expired.maintenance_owner.as_mut().unwrap();
        owner.remaining_ms = 0;
        owner.owner_presence = "unknown".into();
        let open = admission_test_snapshot(false);
        let mut next_owner = admission_test_snapshot(true);
        next_owner.maintenance_owner.as_mut().unwrap().token =
            "3a4148fb-8d13-4435-92b0-b067d52deba7".into();
        next_owner.maintenance_owner.as_mut().unwrap().generation = 4;
        let mut refused = expired.clone();
        refused.success = false;
        refused.status = "maintenance_owned".into();

        for (label, replies, expected_ok, expected_calls) in [
            (
                "verified",
                vec![Ok(expired.clone()), Ok(open.clone()), Ok(open.clone())],
                true,
                3,
            ),
            (
                "live owner",
                vec![Ok(expired.clone()), Ok(refused)],
                false,
                2,
            ),
            (
                "concurrent owner",
                vec![Ok(expired.clone()), Ok(open.clone()), Ok(next_owner)],
                false,
                3,
            ),
            (
                "lost verification",
                vec![
                    Ok(expired.clone()),
                    Ok(open.clone()),
                    Err(anyhow::anyhow!("daemon crashed before verification")),
                ],
                false,
                3,
            ),
        ] {
            let mut replies: VecDeque<Result<rch_common::RestartAdmissionResponse>> =
                replies.into();
            let mut requests = Vec::new();
            let outcome = recover_admission_with(async |command| {
                requests.push(command);
                replies.pop_front().expect("unexpected recovery request")
            })
            .await;
            assert_eq!(outcome.is_ok(), expected_ok, "{label}: {outcome:?}");
            assert_eq!(requests.len(), expected_calls, "{label}");
            assert_eq!(requests[0], "GET /restart-admission\n");
            assert_eq!(
                requests[1],
                format!(
                    "POST /restart-admission/recover?daemon_incarnation={}&token={}\n",
                    expired.daemon_incarnation,
                    expired.maintenance_owner.as_ref().unwrap().token
                )
            );
            if requests.len() == 3 {
                assert_eq!(requests[2], "GET /restart-admission\n");
            }
            if label == "concurrent owner" {
                let error = outcome.unwrap_err();
                let api = error.downcast_ref::<rch_common::ApiError>().unwrap();
                let json = serde_json::to_value(api).unwrap();
                assert!(
                    json["context"]["admission_state"]
                        .as_str()
                        .unwrap()
                        .contains("3a4148fb-8d13-4435-92b0-b067d52deba7")
                );
            }
        }
    }

    #[tokio::test]
    async fn admission_recovery_does_not_clear_storage_faults_or_assume_success() {
        use crate::status_types::admission_test_snapshot;
        let mut fault = admission_test_snapshot(false);
        fault.admission_closed = true;
        fault.ownership_failed = true;
        fault.ownership_error = Some("ENOSPC ownership snapshot".into());
        let mut requests = Vec::new();
        let error = recover_admission_with(async |command| {
            requests.push(command);
            Ok(fault.clone())
        })
        .await
        .unwrap_err();
        assert_eq!(requests, ["GET /restart-admission\n"]);
        assert!(error.to_string().contains("ENOSPC ownership snapshot"));
        let mut falsely_open = admission_test_snapshot(false);
        falsely_open.success = false;
        assert!(verify_admission_open(&falsely_open).is_err());
        falsely_open.success = true;
        falsely_open.shutdown_committed = true;
        assert!(verify_admission_open(&falsely_open).is_err());
        falsely_open.shutdown_committed = false;
        falsely_open.daemon_incarnation.clear();
        assert!(verify_admission_open(&falsely_open).is_err());
    }

    #[test]
    fn admission_responses_require_explicit_ownership_and_scan_evidence() {
        let response = |body: &serde_json::Value| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
        };
        for closed in [false, true] {
            let complete =
                serde_json::to_value(crate::status_types::admission_test_snapshot(closed)).unwrap();
            let parsed = super::super::daemon::parse_admission_response(&response(&complete))
                .expect("complete snapshots include explicit null evidence");
            assert_eq!(parsed.admission_closed, closed);
            assert_eq!(verify_admission_open(&parsed).is_ok(), !closed);
            for field in [
                "success",
                "daemon_incarnation",
                "admission_closed",
                "maintenance_closed",
                "ownership_failed",
                "shutdown_committed",
                "maintenance_owner",
                "restart_permitted",
                "active_build_ids",
                "queued_build_ids",
                "client_lease_ids",
                "client_lease_scan_error",
            ] {
                let mut partial = complete.clone();
                partial.as_object_mut().unwrap().remove(field);
                assert!(
                    super::super::daemon::parse_admission_response(&response(&partial)).is_err(),
                    "closed={closed}: missing {field} must not mean absent ownership or a clean scan"
                );
            }
        }
    }

    #[test]
    fn admission_status_machine_output_preserves_owner_and_recovery_evidence() {
        use crate::ui::context::OutputMode;
        let stdout = SharedOutputBuffer::new();
        let ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Json),
                ..Default::default()
            },
            stdout.as_writer(false),
            SharedOutputBuffer::new().as_writer(false),
        );
        let admission = crate::status_types::admission_test_snapshot(true);
        render_admission_snapshot("daemon admission status", &admission, &ctx).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stdout.to_string_lossy()).unwrap();
        assert_eq!(json["success"], true, "the inspection succeeded");
        assert_eq!(
            json["data"]["admission_closed"], true,
            "inspection must not claim open admission"
        );
        assert_eq!(json["data"]["maintenance_owner"]["pid"], 4242);
        assert_eq!(json["data"]["maintenance_owner"]["generation"], 3);
        assert_eq!(
            json["data"]["maintenance_owner"]["process_identity"]["start"]["ticks"],
            12345
        );
        assert_eq!(json["data"]["maintenance_owner"]["remaining_ms"], 20_000);
        assert_eq!(
            json["data"]["daemon_incarnation"],
            admission.daemon_incarnation
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn admit_delivers_formats_and_propagates_real_output_failures() {
        use crate::ui::context::{ColorChoice, OutputError, OutputFormat, OutputMode};
        use crate::ui::writer::OutputWriter;
        use std::os::unix::net::UnixStream;

        let retained = tempfile::tempdir().unwrap().keep();
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            for closed in [false, true] {
                let path = retained.join(format!("{format:?}-{closed}.output"));
                let stdout = if closed {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket
                        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    // A child forked by a concurrent test can hold a copy of
                    // `peer` until it execs, keeping the pair open, and the
                    // write then succeeds. Shutting down our write half (while
                    // connected; macOS refuses it after the peer closes) makes
                    // the delivery fail with EPIPE whoever holds the peer.
                    socket.shutdown(std::net::Shutdown::Write).unwrap();
                    drop(peer);
                    OutputWriter::new(socket, false)
                } else {
                    OutputWriter::new(std::fs::File::create_new(&path).unwrap(), false)
                };
                let ctx = OutputContext::with_writers(
                    OutputConfig {
                        force_mode: Some(OutputMode::Json),
                        color: ColorChoice::Never,
                        format,
                        ..Default::default()
                    },
                    stdout,
                    OutputWriter::stderr(),
                );
                // Read-only preview may contact rchd; no compiler, reservation, or worker is run.
                let result = admit(
                    &crate::hook::PreviewCommand::new(&["cargo build --release".to_string()]),
                    false,
                    Vec::new(),
                    None,
                    false,
                    &ctx,
                )
                .await;
                if closed {
                    let error = result.unwrap_err();
                    assert!(matches!(
                        error.downcast_ref::<OutputError>(),
                        Some(OutputError::Delivery(cause))
                            if cause.kind() == std::io::ErrorKind::BrokenPipe
                    ));
                    assert!(!path.exists());
                } else {
                    result.unwrap();
                    let bytes = std::fs::read(path).unwrap();
                    let report = if format == OutputFormat::Toon {
                        serde_json::from_str::<serde_json::Value>(
                            &toon_rust::toon_to_json(std::str::from_utf8(&bytes).unwrap()).unwrap(),
                        )
                        .unwrap()
                    } else {
                        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
                    };
                    assert_eq!(report["api_version"], "1.0");
                    assert_eq!(report["command"], "admit");
                    assert_eq!(report["success"], true);
                    assert!(report["error"].is_null());
                    assert_eq!(report["data"]["command"], "cargo build --release");
                    assert_eq!(report["data"]["is_compilation"], true);
                    assert_eq!(report["data"]["family"], "cargo_build");
                    assert_eq!(report["data"]["base_recommendation"], "offload");
                    assert_eq!(report["data"]["required"]["needs_cargo"], true);
                    assert!(report["data"]["observation"].is_string());
                    assert!(report["data"].get("recommendation").is_some());
                }
            }
        }
        assert_eq!(std::fs::read_dir(retained).unwrap().count(), 2);
    }

    #[test]
    fn local_fallback_issue_counts_recent_reasons_only() {
        use rch_common::{
            IncidentEvent, IncidentEventType, IncidentReasonCode, IncidentSource, SelectedMode,
        };
        let now = 1_800_000_000_000_u64;
        let event = |code: IncidentReasonCode, reason: &str, at: u64| {
            IncidentEvent::new(
                IncidentEventType::Fallback,
                code,
                IncidentSource::Hook,
                "proj",
                "cargo build",
                SelectedMode::Local,
                true,
                at,
            )
            .with_detail("reason", reason)
        };
        let hour = 60 * 60 * 1000;
        let events = vec![
            event(
                IncidentReasonCode::LocalFallback,
                "no admissible workers",
                now - hour,
            ),
            event(
                IncidentReasonCode::LocalFallback,
                "no admissible workers",
                now - 2 * hour,
            ),
            event(
                IncidentReasonCode::LocalFallback,
                "rch disabled (general.enabled=false)",
                now - 3 * hour,
            ),
            // Outside the 24h window.
            event(
                IncidentReasonCode::LocalFallback,
                "daemon unavailable",
                now - 30 * hour,
            ),
            // Refusals are not local builds.
            event(
                IncidentReasonCode::ProofRefusal,
                "remote required",
                now - hour,
            ),
        ];
        let issue = local_fallback_issue_from(&events, now).expect("recent fallbacks => issue");
        assert_eq!(issue.severity, "warning");
        assert!(
            issue.summary.starts_with("3 local fallback build(s)"),
            "{}",
            issue.summary
        );
        assert!(
            issue
                .summary
                .contains("2× no admissible workers; 1× rch disabled"),
            "{}",
            issue.summary
        );
        assert!(!issue.summary.contains("daemon unavailable"));
        assert!(local_fallback_issue_from(&events[3..], now).is_none());
    }

    fn make_context(config: OutputConfig) -> OutputContext {
        let stdout = SharedOutputBuffer::new().as_writer(true);
        let stderr = SharedOutputBuffer::new().as_writer(true);
        OutputContext::with_writers(config, stdout, stderr)
    }

    fn make_daemon_status() -> DaemonFullStatusResponse {
        serde_json::from_value(serde_json::json!({
            "daemon": {
                "pid": 123,
                "uptime_secs": 45,
                "version": "test",
                "socket_path": "/tmp/rch.sock",
                "started_at": "2026-01-01T00:00:00Z",
                "workers_total": 1,
                "workers_healthy": 1,
                "slots_total": 8,
                "slots_available": 6
            },
            "workers": [],
            "active_builds": [],
            "recent_builds": [],
            "issues": [{
                "severity": "warning",
                "summary": "worker pressure",
                "remediation": "run rch workers probe --all"
            }],
            "alerts": [{
                "id": "alert-1",
                "kind": "worker",
                "severity": "warning",
                "message": "worker degraded",
                "worker_id": "builder-1",
                "created_at": "2026-01-01T00:00:30Z"
            }],
            "stats": {
                "total_builds": 0,
                "success_count": 0,
                "failure_count": 0,
                "remote_count": 0,
                "local_count": 0,
                "avg_duration_ms": 0
            }
        }))
        .unwrap()
    }

    #[test]
    fn local_build_status_hints_preserve_pid_and_daemon_failure_context() {
        let observation = crate::local_builds::LocalBuildObservation {
            builds: vec![crate::local_builds::LocalBuild {
                pid: 4242,
                comm: "cargo-rch-real".to_string(),
                exe: None,
            }],
            scan_error: None,
            state_error: Some("cache denied".to_string()),
            transition: None,
        };
        let hints = local_build_status_hints(Some(&observation));
        assert_eq!(hints.len(), 1);
        assert!(hints[0].message.contains("pid=4242"));
        assert!(hints[0].message.contains("cache denied"));
        let error = status_error_with_local_builds(anyhow::anyhow!("socket absent"), &[], None);
        assert!(error.downcast_ref::<rch_common::ApiError>().is_none());
        // The count of commands comes along and changes nothing else.
        for cause in ["socket absent", "TOML parse error at line 1"] {
            let mut plain =
                serde_json::to_value(crate::top_level_api_error(&anyhow::anyhow!(cause))).unwrap();
            let counted = status_error_with_local_builds(
                anyhow::anyhow!(cause),
                &[],
                Some("3 of 4".to_string()),
            );
            plain["context"]["commands_24h"] = "3 of 4".into();
            assert_eq!(
                serde_json::to_value(crate::top_level_api_error(&counted)).unwrap(),
                plain
            );
        }
        let error = status_error_with_local_builds(
            anyhow::anyhow!("socket absent"),
            &hints,
            Some("3 of 4".to_string()),
        );
        let api = error.downcast_ref::<rch_common::ApiError>().unwrap();
        let json = serde_json::to_value(api).unwrap();
        assert_eq!(json["context"]["commands_24h"], "3 of 4");
        assert!(
            json["context"]["local_build_warning"]
                .as_str()
                .unwrap()
                .contains("pid=4242")
        );
        assert_eq!(json["details"], "socket absent");
        let report =
            status_view_with_local_builds(&serde_json::json!({"fleet": "down"}), &hints).unwrap();
        assert_eq!(report["fleet"], "down");
        assert!(
            report["local_build_hints"][0]["message"]
                .as_str()
                .unwrap()
                .contains("pid=4242")
        );
        assert!(local_build_status_hints(None).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn socket_storage_survives_status_hints_and_check_readiness() {
        use crate::commands::daemon::SocketStorageFull;
        let failure = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let original = failure.to_string();
        let error = anyhow::Error::new(failure);
        assert_eq!(daemon_unavailable_issue(&error), "Daemon not running");
        let full = SocketStorageFull::from_counts(Path::new("/custom/run"), 9, 0, 20, 1).unwrap();
        let error = full.connection_error(error);
        let hints = [crate::status_types::RemediationHint {
            reason_code: "local_fallbacks".into(),
            severity: "warning".into(),
            message: "2 local builds".into(),
            suggested_action: "inspect".into(),
            worker_id: None,
        }];
        let error = status_error_with_local_builds(error, &hints, None);
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        let check = daemon_unavailable_issue(&error);
        assert!(check.contains("/custom/run") && check.contains("no available blocks"));
        let api = crate::top_level_api_error(&error);
        let json = serde_json::to_value(ApiResponse::<()>::err("status", api)).unwrap();
        assert_eq!(json["success"], false);
        assert_eq!(json["error"]["code"], "RCH-E500");
        let context = &json["error"]["context"];
        assert_eq!(context["local_build_warning"], "2 local builds");
        assert_eq!(context["socket_directory"], "/custom/run");
        assert_eq!(context["socket_storage_exhausted"], "blocks");
        let details = json["error"]["details"].as_str().unwrap();
        assert!(details.contains(&original));
    }

    fn check_issue(severity: &str, summary: &str) -> IssueFromApi {
        IssueFromApi {
            severity: severity.to_string(),
            summary: summary.to_string(),
            remediation: None,
            worker_id: None,
        }
    }

    #[test]
    fn diagnose_multi_worker_allow_set_honors_selected_member() {
        let plan =
            resolve_placement(|key| (key == "RCH_WORKER").then(|| "busy,available".to_string()));
        let diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::None,
            estimated_cores: 2,
            min_success_rate: 0.8,
            fallback_min_success_rate: 0.5,
            active_project_exclusion_count: 0,
            full_queue_limit: None,
            workers: vec![rch_common::WorkerSelectionDiagnostic {
                worker_id: rch_common::WorkerId::new("busy"),
                status: "healthy".to_string(),
                circuit_state: "closed".to_string(),
                pressure_state: "healthy".to_string(),
                pressure_reason_code: "pressure.healthy".to_string(),
                success_rate: Some(1.0),
                min_success_rate: 0.8,
                fallback_min_success_rate: 0.5,
                required_runtime: RequiredRuntime::None,
                runtime_available: true,
                available_slots: 0,
                total_slots: 8,
                configured_total_slots: Some(8),
                estimated_cores: 2,
                active_project_excluded: false,
                final_decision: rch_common::WorkerSelectionDiagnosticDecision::Deny,
                final_reason: "available slots 0 < 2".to_string(),
                reason_codes: vec!["slots.insufficient".to_string()],
            }],
        };
        let selection = Some(DiagnoseWorkerSelection {
            estimated_cores: 2,
            cargo_jobs: None,
            worker: Some(rch_common::SelectedWorker {
                id: rch_common::WorkerId::new("available"),
                host: "worker.example".to_string(),
                user: "builder".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                slots_available: 6,
                reserved_slots: Some(2),
                selection_us: None,
                queue_timing_v1: None,
                speed_score: 90.0,
                declared_os: None,
                remote_base: None,
                project_lane: 0,
                memory: None,
                disk_budget: None,
            }),
            reason: rch_common::SelectionReason::Success,
            diagnostics: Some(diagnostics),
            inventory: None,
        });

        let refined = refine_diagnose_placement(plan, &selection);
        assert_eq!(
            refined.requested_worker_outcome.status,
            rch_common::RequestedWorkerStatus::Honored
        );
        assert_eq!(refined.effective_worker.as_deref(), Some("available"));
    }

    #[test]
    fn diagnose_allow_set_keeps_transient_refusal_independent_of_worker_order() {
        let diagnostic = |id: &str, configured: u32, available: u32, code: &str| {
            rch_common::WorkerSelectionDiagnostic {
                worker_id: rch_common::WorkerId::new(id),
                status: "healthy".to_string(),
                circuit_state: "closed".to_string(),
                pressure_state: "healthy".to_string(),
                pressure_reason_code: "pressure.healthy".to_string(),
                success_rate: Some(1.0),
                min_success_rate: 0.8,
                fallback_min_success_rate: 0.5,
                required_runtime: RequiredRuntime::None,
                runtime_available: true,
                available_slots: available,
                total_slots: configured,
                configured_total_slots: Some(configured),
                estimated_cores: 2,
                active_project_excluded: false,
                final_decision: rch_common::WorkerSelectionDiagnosticDecision::Deny,
                final_reason: format!("{id}: {code}"),
                reason_codes: vec![code.to_string()],
            }
        };
        let selection = Some(DiagnoseWorkerSelection {
            estimated_cores: 2,
            cargo_jobs: None,
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            diagnostics: Some(rch_common::SelectionDiagnostics {
                required_runtime: RequiredRuntime::None,
                estimated_cores: 2,
                min_success_rate: 0.8,
                fallback_min_success_rate: 0.5,
                active_project_exclusion_count: 0,
                full_queue_limit: None,
                workers: vec![
                    diagnostic("small", 1, 1, "slots.request_exceeds_capacity"),
                    diagnostic("busy", 8, 0, "slots.insufficient"),
                ],
            }),
            inventory: None,
        });
        for requested in ["small,busy", "busy,small"] {
            let plan =
                resolve_placement(|key| (key == "RCH_WORKER").then(|| requested.to_string()));
            let refined = refine_diagnose_placement(plan, &selection);
            let outcome = refined.requested_worker_outcome;
            assert_eq!(outcome.status, RequestedWorkerStatus::NoFreeSlots);
            assert_eq!(outcome.retryable, Some(true));
            assert!(outcome.next_action.as_deref().unwrap().contains("'busy'"));
            assert_eq!(serde_json::to_value(&outcome).unwrap()["retryable"], true);
        }
    }

    /// GH #125: the diagnose inventory lists every worker the daemon
    /// considered, marks the selected one and keeps each other's reason.
    #[test]
    fn diagnose_worker_inventory_marks_the_selection_and_every_exclusion() {
        use rch_common::WorkerSelectionDiagnosticDecision as Decision;
        let worker = |id: &str, decision: Decision, reason: &str, codes: &[&str]| {
            rch_common::WorkerSelectionDiagnostic {
                worker_id: rch_common::WorkerId::new(id),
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
                estimated_cores: 4,
                active_project_excluded: false,
                final_decision: decision,
                final_reason: reason.to_string(),
                reason_codes: codes.iter().map(|code| (*code).to_string()).collect(),
            }
        };
        let diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::Rust,
            estimated_cores: 4,
            min_success_rate: 0.8,
            fallback_min_success_rate: 0.5,
            active_project_exclusion_count: 0,
            full_queue_limit: None,
            workers: vec![
                worker("chosen", Decision::Allow, "eligible", &[]),
                worker("runner-up", Decision::Allow, "eligible", &[]),
                worker(
                    "loaded",
                    Decision::FallbackCandidate,
                    "high load 3.10 > 2.00 per core",
                    &["preflight.high_load"],
                ),
                worker(
                    "busy",
                    Decision::Deny,
                    "available slots 2 < 4",
                    &["slots.insufficient"],
                ),
            ],
        };
        let selected = rch_common::WorkerId::new("chosen");
        let inventory = build_worker_inventory(
            Some(&selected),
            &rch_common::SelectionReason::Success,
            Some(&diagnostics),
        )
        .unwrap();
        let summary: Vec<(&str, DiagnoseWorkerOutcome, &str)> = inventory
            .iter()
            .map(|entry| {
                (
                    entry.worker_id.as_str(),
                    entry.outcome,
                    entry.reason.as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("chosen", DiagnoseWorkerOutcome::Selected, "selected"),
                ("runner-up", DiagnoseWorkerOutcome::Eligible, "eligible"),
                (
                    "loaded",
                    DiagnoseWorkerOutcome::FallbackCandidate,
                    "high load 3.10 > 2.00 per core"
                ),
                (
                    "busy",
                    DiagnoseWorkerOutcome::Excluded,
                    "available slots 2 < 4"
                ),
            ]
        );
        assert_eq!(inventory[3].reason_codes, vec!["slots.insufficient"]);
        let json = serde_json::to_value(&inventory).unwrap();
        assert_eq!(json[0]["outcome"], "selected");
        assert_eq!(json[2]["outcome"], "fallback_candidate");
        assert_eq!(json[3]["outcome"], "excluded");
        assert!(json[0].get("reason_codes").is_none());

        // A fail-open selection keeps the selector's own reason.
        let fallback = rch_common::WorkerId::new("loaded");
        let inventory = build_worker_inventory(
            Some(&fallback),
            &rch_common::SelectionReason::AffinityFallback,
            Some(&diagnostics),
        )
        .unwrap();
        assert_eq!(inventory[2].outcome, DiagnoseWorkerOutcome::Selected);
        assert_eq!(
            inventory[2].reason,
            format!(
                "selected ({}); high load 3.10 > 2.00 per core",
                rch_common::SelectionReason::AffinityFallback
            )
        );
        assert_eq!(inventory[0].outcome, DiagnoseWorkerOutcome::Eligible);

        // No selector diagnostics (an older daemon): no inventory, not an
        // empty one that would claim no worker was considered.
        assert_eq!(
            build_worker_inventory(Some(&selected), &rch_common::SelectionReason::Success, None),
            None
        );
    }

    #[test]
    fn test_status_verbose_includes_worker_details() {
        let normal_ctx = make_context(OutputConfig::default());
        assert_eq!(
            status_overview_section_flags(false, false, &normal_ctx),
            (false, false)
        );

        let verbose_ctx = make_context(OutputConfig {
            verbose: true,
            ..Default::default()
        });
        assert_eq!(
            status_overview_section_flags(false, false, &verbose_ctx),
            (true, true)
        );

        let style = crate::ui::theme::Style::new(false, true, false);
        let verbose_lines = render_status_verbose_detail_lines(&make_daemon_status(), &style);
        assert_ne!(verbose_lines.first().map(String::as_str), Some(""));

        let output = verbose_lines.join("\n");
        assert!(output.contains("Verbose Details"));
        assert!(output.contains("Socket"));
        assert!(output.contains("/tmp/rch.sock"));
        assert!(output.contains("Started"));
        assert!(output.contains("Active Alerts"));
        assert!(output.contains("Known Issues"));
    }

    #[test]
    fn check_readiness_applies_gate_capacity_hook_and_local_policy() {
        use crate::status_types::admission_test_snapshot;
        let mut full = make_daemon_status();
        full.issues.clear();
        let mut config = rch_common::RchConfig::default();
        let check = |full: &DaemonFullStatusResponse, config: &rch_common::RchConfig| {
            check_readiness(full, true, Some(config))
        };
        assert_eq!(check(&full, &config).1, 0);
        full.daemon.workers_healthy = 0;
        full.workers = vec![mk_worker_status("one", "degraded", "closed", 6, 1.0)];
        assert_eq!(check(&full, &config).1, 1);
        assert_eq!(check_readiness(&full, false, Some(&config)).1, 2);
        full.daemon.slots_available = 0;
        let (_, exit, issues) = check(&full, &config);
        assert_eq!(exit, 2);
        assert!(issues[0].contains("No assignable slots"));
        full.daemon.slots_available = 6;
        full.admission = Some(admission_test_snapshot(true));
        let (_, exit, issues) = check(&full, &config);
        assert_eq!(exit, 2);
        assert!(issues[0].contains("rch daemon admission status"));
        assert!(!issues.join(" ").contains("1d8233f0"));
        let mut gate = admission_test_snapshot(false);
        gate.status = "open".into();
        full.readiness = Some(rch_common::readiness::PoolReadiness::observe(
            &gate, 1, 6, 1,
        ));
        full.admission = Some(gate);
        let (_, exit, issues) = check(&full, &config);
        assert_eq!(exit, 2);
        assert!(issues[0].contains("stale"));
        // bd-8u95x: free slots whose disk running builds have reserved.
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let gate = full.admission.clone().unwrap();
        let empty = rch_common::readiness::PoolReadiness::observe(&gate, 0, 0, now);
        full.daemon.slots_available = 0;
        full.readiness = Some(empty.clone().with_disk_reserved());
        let (_, exit, issues) = check(&full, &config);
        assert_eq!(exit, 2);
        assert_eq!(issues[0], DISK_RESERVED_MESSAGE);
        assert!(check_readiness(&full, false, Some(&config)).2[0].contains("hook"));
        full.readiness = Some(empty);
        assert!(check(&full, &config).2[0].contains("No assignable slots"));
        full.daemon.slots_available = 6;
        full.readiness = None;
        assert_eq!(check_readiness(&full, true, None).1, 2);
        config.general.force_local = true;
        assert_eq!(check(&full, &config).1, 2);
        assert!(check(&full, &config).2[0].contains("force_local"));
        config.general.enabled = false;
        assert!(check(&full, &config).2[0].contains("enabled=false"));
    }

    #[test]
    fn test_check_outcome_ready_requires_hook() {
        let unhealthy = Vec::new();
        let daemon_issues = Vec::new();
        let (status, exit_code, issues) =
            derive_check_outcome(2, 2, &unhealthy, &daemon_issues, false);

        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert_eq!(
            issues.first().map(String::as_str),
            Some(CHECK_HOOK_NOT_INSTALLED_ISSUE)
        );
    }

    #[test]
    fn test_check_outcome_ready_when_hook_installed() {
        let unhealthy = Vec::new();
        let daemon_issues = Vec::new();
        let (status, exit_code, issues) =
            derive_check_outcome(2, 2, &unhealthy, &daemon_issues, true);

        assert_eq!(status, "ready");
        assert_eq!(exit_code, 0);
        assert!(issues.is_empty());
    }

    #[test]
    fn test_check_outcome_degraded_missing_hook_promotes_not_ready() {
        let unhealthy = vec![mk_worker_status(
            "builder-2",
            "unreachable",
            "closed",
            4,
            1.0,
        )];
        let daemon_issues = vec![check_issue("warning", "worker pressure")];
        let (status, exit_code, issues) =
            derive_check_outcome(2, 1, &unhealthy, &daemon_issues, false);

        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert_eq!(
            issues.first().map(String::as_str),
            Some(CHECK_HOOK_NOT_INSTALLED_ISSUE)
        );
        assert!(issues.iter().any(|issue| issue == "worker pressure"));
    }

    #[test]
    fn test_check_outcome_ready_with_daemon_warning_is_degraded() {
        let unhealthy = Vec::new();
        let daemon_issues = vec![check_issue("warning", "worker pressure")];
        let (status, exit_code, issues) =
            derive_check_outcome(2, 2, &unhealthy, &daemon_issues, true);

        assert_eq!(status, "degraded");
        assert_eq!(exit_code, 1);
        assert_eq!(issues, vec!["worker pressure"]);
    }

    #[test]
    fn test_check_outcome_daemon_error_is_not_ready() {
        let unhealthy = Vec::new();
        let daemon_issues = vec![check_issue("error", "daemon failed to clean up a build")];
        let (status, exit_code, issues) =
            derive_check_outcome(2, 2, &unhealthy, &daemon_issues, true);

        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert_eq!(issues, vec!["daemon failed to clean up a build"]);
    }

    fn worker_check_issue(severity: &str, summary: &str, worker_id: &str) -> IssueFromApi {
        IssueFromApi {
            worker_id: Some(worker_id.to_string()),
            ..check_issue(severity, summary)
        }
    }

    /// One worker's open circuit made `rch check` report the whole fleet not
    /// ready (16 of 17 workers healthy, 2026-10-23). An open circuit can sit
    /// on a worker whose status still reads healthy, so the counts alone say
    /// ready; the worker-scoped error must degrade, not fail.
    #[test]
    fn test_check_outcome_one_worker_error_with_healthy_peers_is_degraded() {
        let workers = vec![
            mk_worker_status("w1", "healthy", "closed", 4, 1.0),
            mk_worker_status("w2", "healthy", "open", 4, 1.0),
        ];
        let daemon_issues = vec![worker_check_issue(
            "error",
            "Circuit open for worker 'w2'",
            "w2",
        )];
        let (status, exit_code, issues) =
            derive_check_outcome(2, 2, &workers, &daemon_issues, true);

        assert_eq!(status, "degraded");
        assert_eq!(exit_code, 1);
        assert_eq!(issues, vec!["Circuit open for worker 'w2'"]);
    }

    #[test]
    fn test_check_outcome_worker_errors_leaving_no_usable_worker_is_not_ready() {
        let workers = vec![mk_worker_status("w1", "healthy", "open", 4, 1.0)];
        let daemon_issues = vec![worker_check_issue(
            "error",
            "Circuit open for worker 'w1'",
            "w1",
        )];
        let (status, exit_code, _) = derive_check_outcome(1, 1, &workers, &daemon_issues, true);

        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
    }

    #[test]
    fn check_critical_cause_precedes_disabled_worker_warning() {
        let daemon_issues = vec![
            check_issue("warning", "builder-2 administratively disabled"),
            check_issue("critical", "builder-1 disk pressure"),
        ];
        let (status, exit_code, issues) = derive_check_outcome(
            2,
            1,
            &[mk_worker_status("builder-2", "disabled", "closed", 0, 1.0)],
            &daemon_issues,
            true,
        );
        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert_eq!(issues.first(), Some(&daemon_issues[1].summary));
        assert!(!issues.iter().any(|issue| issue.contains("unreachable")));
    }

    #[test]
    fn check_pinned_only_separates_reservations_from_health_failures() {
        let mut full = make_daemon_status();
        full.issues.clear();
        full.daemon.slots_available = 0;
        full.daemon.workers_healthy = 0;
        full.workers = vec![mk_worker_status("bench", "pinned_only", "closed", 4, 1.0)];
        let config = rch_common::RchConfig::default();
        let (status, exit, issues) = check_readiness(&full, true, Some(&config));
        assert_eq!(status, "not_ready");
        assert_eq!(exit, 2);
        assert!(issues[0].contains("single explicit pin"));
        let fields = serde_json::to_value(WorkersCheckInfo::from(&full)).unwrap();
        assert_eq!(fields["pinned_only"], serde_json::json!(["bench"]));
        assert_eq!(fields["unhealthy"], serde_json::json!([]));

        full.issues
            .push(worker_check_issue("error", "circuit open", "bench"));
        assert_eq!(
            check_readiness(&full, true, Some(&config)).2[0],
            "circuit open"
        );
        full.issues.clear();
        full.daemon.workers_total = 2;
        full.daemon.workers_healthy = 1;
        full.daemon.slots_available = 4;
        full.workers
            .push(mk_worker_status("auto", "healthy", "closed", 4, 1.0));
        let (status, exit, issues) = check_readiness(&full, true, Some(&config));
        assert_eq!(status, "degraded");
        assert_eq!(exit, 1);
        assert!(issues[0].contains("bench is reserved"));

        full.workers[0].status = "unreachable".into();
        let fields = serde_json::to_value(WorkersCheckInfo::from(&full)).unwrap();
        assert!(fields.get("pinned_only").is_none());
        assert_eq!(fields["unhealthy"], serde_json::json!(["bench"]));
    }

    #[test]
    fn check_disabled_fleet_does_not_claim_connectivity_failure() {
        let daemon_issues = vec![check_issue(
            "warning",
            "builder-1 administratively disabled",
        )];
        let (status, exit_code, issues) = derive_check_outcome(
            1,
            0,
            &[mk_worker_status("builder-1", "disabled", "closed", 0, 1.0)],
            &daemon_issues,
            true,
        );
        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert!(issues.contains(&daemon_issues[0].summary));
        assert!(!issues.iter().any(|issue| issue.contains("unreachable")));
    }

    #[test]
    fn test_check_outcome_zero_workers_preserves_daemon_issues() {
        let unhealthy = Vec::new();
        let daemon_issues = vec![check_issue("warning", "stale pressure telemetry")];
        let (status, exit_code, issues) =
            derive_check_outcome(0, 0, &unhealthy, &daemon_issues, true);

        assert_eq!(status, "not_ready");
        assert_eq!(exit_code, 2);
        assert_eq!(
            issues.first().map(String::as_str),
            Some("No workers configured")
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue == "stale pressure telemetry")
        );
    }

    #[test]
    fn test_check_outcome_partial_health_without_named_unhealthy_worker_explains_degraded() {
        let unhealthy = Vec::new();
        let daemon_issues = Vec::new();
        let (status, exit_code, issues) =
            derive_check_outcome(3, 2, &unhealthy, &daemon_issues, true);

        assert_eq!(status, "degraded");
        assert_eq!(exit_code, 1);
        assert_eq!(
            issues,
            vec!["1 configured worker is not healthy (2/3 healthy)".to_string()]
        );
    }

    #[test]
    fn test_check_disabled_worker_preserves_state_without_claiming_unreachable() {
        let workers = vec![
            mk_worker_status("builder-1", "healthy", "closed", 4, 1.0),
            mk_worker_status("builder-2", "disabled", "closed", 4, 1.0),
        ];
        let (status, exit_code, issues) = derive_check_outcome(2, 1, &workers, &[], true);
        assert_eq!((status.as_str(), exit_code), ("degraded", 1));
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains("builder-2") && issue.contains("disabled"))
        );
        assert!(!issues.iter().any(|issue| issue.contains("unreachable")));

        let (status, exit_code, issues) = derive_check_outcome(1, 0, &workers[1..], &[], true);
        assert_eq!((status.as_str(), exit_code), ("not_ready", 2));
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains("builder-2") && issue.contains("disabled"))
        );
        assert!(!issues.iter().any(|issue| issue.contains("unreachable")));
    }

    #[test]
    fn test_check_highest_severity_cause_precedes_worker_and_daemon_warnings() {
        let workers = vec![mk_worker_status("builder-2", "disabled", "closed", 4, 1.0)];
        let daemon_issues = vec![
            check_issue("info", "maintenance scheduled"),
            check_issue("warning", "stale telemetry"),
            check_issue("CRITICAL", "disk capacity exhausted"),
        ];
        let (status, exit_code, issues) =
            derive_check_outcome(2, 1, &workers, &daemon_issues, true);
        assert_eq!((status.as_str(), exit_code), ("not_ready", 2));
        // Both JSON and the CLI headline consume this severity-ordered issue list.
        assert_eq!(
            issues.first().map(String::as_str),
            Some("disk capacity exhausted")
        );
        assert!(issues.iter().any(|issue| issue.contains("disabled")));
        assert!(issues.iter().any(|issue| issue == "stale telemetry"));
        assert!(issues.iter().any(|issue| issue == "maintenance scheduled"));
    }

    #[test]
    fn test_check_warning_precedes_info_and_missing_hook_precedes_warnings() {
        let daemon_issues = vec![
            check_issue("info", "maintenance scheduled"),
            check_issue("warning", "worker pressure"),
        ];
        let (status, exit_code, issues) = derive_check_outcome(1, 1, &[], &daemon_issues, true);
        assert_eq!((status.as_str(), exit_code), ("degraded", 1));
        assert_eq!(issues.first().map(String::as_str), Some("worker pressure"));

        let (status, exit_code, issues) = derive_check_outcome(1, 1, &[], &daemon_issues, false);
        assert_eq!((status.as_str(), exit_code), ("not_ready", 2));
        assert_eq!(
            issues.first().map(String::as_str),
            Some(CHECK_HOOK_NOT_INSTALLED_ISSUE)
        );
        assert!(issues.iter().any(|issue| issue == "worker pressure"));
    }

    #[test]
    fn test_check_unreachable_summary_requires_all_worker_states_to_be_unreachable() {
        let workers = vec![mk_worker_status("builder-1", "unreachable", "open", 4, 1.0)];
        let (status, exit_code, issues) = derive_check_outcome(1, 0, &workers, &[], true);
        assert_eq!((status.as_str(), exit_code), ("not_ready", 2));
        assert_eq!(
            issues.first().map(String::as_str),
            Some("All workers are unreachable")
        );

        let (_, _, issues) = derive_check_outcome(2, 0, &workers, &[], true);
        assert!(
            !issues
                .iter()
                .any(|issue| issue == "All workers are unreachable")
        );
    }

    #[test]
    fn bare_self_test_skips_admin_disabled_workers() {
        use rch_common::bypass_record::{AdminDisableRecord, AdminDisableStore};
        let worker = |id: &str| WorkerConfig {
            id: rch_common::WorkerId::new(id),
            host: format!("{id}.invalid"),
            user: "u".to_string(),
            identity_file: "/dev/null".to_string(),
            total_slots: 2,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        let workers = vec![worker("ovh-a"), worker("hz3"), worker("hz4")];
        let dir = tempfile::tempdir().unwrap();
        let mut store = AdminDisableStore::load(dir.path().join("admin_disables.json"));
        assert_eq!(
            default_self_test_worker(&workers, &store)
                .unwrap()
                .id
                .as_str(),
            "ovh-a"
        );
        store
            .upsert(AdminDisableRecord {
                worker_id: "ovh-a".into(),
                reason: Some("maintenance".into()),
                disabled_unix_ms: 1,
                expires_unix_ms: None,
            })
            .unwrap();
        assert_eq!(
            default_self_test_worker(&workers, &store)
                .unwrap()
                .id
                .as_str(),
            "hz3"
        );
        // Every worker disabled: still test one, so the run explains itself.
        for id in ["hz3", "hz4"] {
            store
                .upsert(AdminDisableRecord {
                    worker_id: id.into(),
                    reason: None,
                    disabled_unix_ms: 1,
                    expires_unix_ms: None,
                })
                .unwrap();
        }
        assert_eq!(
            default_self_test_worker(&workers, &store)
                .unwrap()
                .id
                .as_str(),
            "ovh-a"
        );
        assert!(default_self_test_worker(&[], &store).is_none());
    }

    #[test]
    fn test_self_test_verbose_shows_each_step() {
        let style = crate::ui::theme::Style::new(false, true, false);
        let passed: SelfTestResultRecordFromApi = serde_json::from_value(serde_json::json!({
            "run_id": 1,
            "worker_id": "builder-1",
            "passed": true,
            "local_hash": "abc",
            "remote_hash": "abc",
            "local_time_ms": 4000,
            "remote_time_ms": 1000,
            "error": null
        }))
        .unwrap();
        let failed: SelfTestResultRecordFromApi = serde_json::from_value(serde_json::json!({
            "run_id": 1,
            "worker_id": "builder-2",
            "passed": false,
            "local_hash": null,
            "remote_hash": null,
            "local_time_ms": null,
            "remote_time_ms": null,
            "error": "this is a deliberately long worker self-test error message for verbose context"
        }))
        .unwrap();

        let passed_output = render_self_test_result_verbose_lines(&passed, &style).join("\n");
        assert!(passed_output.contains("4.0x speedup"));
        assert!(passed_output.contains("hash match"));

        let failed_output = render_self_test_result_verbose_lines(&failed, &style).join("\n");
        assert!(failed_output.contains("error:"));
        assert!(failed_output.contains("deliberately long"));
    }

    // ========================
    // Smoke-profile consumer tests (bd-...-ocv9i.16.6)
    // ========================

    #[test]
    fn build_smoke_inputs_maps_environment_and_flags() {
        // Workers + daemon up => remote execution available.
        let i = build_smoke_inputs(true, true, false, false, None);
        assert!(i.workers_configured);
        assert!(i.remote_execution_available);
        assert_eq!(i.mode, ProfileMode::Smoke);
        assert!(!i.dry_run);

        // No workers => remote unavailable even if the daemon is up.
        assert!(!build_smoke_inputs(false, true, false, false, None).remote_execution_available);
        // Daemon down => remote unavailable even with workers.
        assert!(!build_smoke_inputs(true, false, false, false, None).remote_execution_available);

        // soak + dry_run + a selected worker are carried through.
        let i = build_smoke_inputs(true, true, true, true, Some("css".to_string()));
        assert_eq!(i.mode, ProfileMode::Soak);
        assert!(i.dry_run);
        assert_eq!(i.selected_worker.as_deref(), Some("css"));
    }

    #[test]
    fn smoke_planned_events_cover_every_scenario_with_reasons() {
        // No-workers plan: real-worker scenarios skip with a reason, the daemon
        // scenario runs, and proof-mode refusal is expected.
        let inputs = build_smoke_inputs(false, false, false, false, None);
        let plan = plan_smoke_profile(&inputs);
        let events = smoke_planned_events(&plan, "run-1", Some("css"));

        assert_eq!(events.len(), SmokeScenario::ALL.len());
        assert!(
            events
                .iter()
                .all(|e| e.run_id == "run-1" && e.event == "planned" && e.bead_id == SMOKE_BEAD_ID)
        );

        // The daemon scenario is not worker-scoped, so its worker id is dropped.
        let daemon = events
            .iter()
            .find(|e| e.scenario == "daemon_reachable")
            .unwrap();
        assert_eq!(daemon.worker_id, None);
        assert_eq!(daemon.status, "run");

        // A real-worker scenario keeps the worker and carries the skip reason.
        let canary = events
            .iter()
            .find(|e| e.scenario == "cargo_canary")
            .unwrap();
        assert_eq!(canary.worker_id.as_deref(), Some("css"));
        assert_eq!(canary.status, "skip");
        assert_eq!(canary.reason_code.as_deref(), Some("smoke_no_real_workers"));

        // Remote unavailable => proof-mode refusal is expected.
        let proof = events
            .iter()
            .find(|e| e.scenario == "proof_mode_refusal")
            .unwrap();
        assert_eq!(proof.status, "expect_refusal");
    }

    #[test]
    fn smoke_planned_events_full_fleet_runs_per_worker_scenarios() {
        let inputs = build_smoke_inputs(true, true, false, false, None);
        let plan = plan_smoke_profile(&inputs);
        let events = smoke_planned_events(&plan, "run-2", Some("hz1"));
        let canary = events
            .iter()
            .find(|e| e.scenario == "cargo_canary")
            .unwrap();
        assert_eq!(canary.status, "run");
        assert_eq!(canary.reason_code, None);
        // Remote available => proof-mode refusal cannot be exercised (skipped).
        let proof = events
            .iter()
            .find(|e| e.scenario == "proof_mode_refusal")
            .unwrap();
        assert_eq!(proof.status, "skip");
        assert_eq!(proof.reason_code.as_deref(), Some("smoke_remote_available"));
    }

    #[test]
    fn smoke_fleet_consistency_pass_and_fail_paths() {
        use rch_common::fleet_diff::WorkerObservation;
        use rch_common::fleet_status::{
            DEFAULT_ABSENCE_THRESHOLD_SECS, FleetWorkerSignal, compute_fleet_status,
        };
        let ready = |id: &str| FleetWorkerSignal {
            observation: WorkerObservation {
                worker_id: id.to_string(),
                configured: true,
                in_daemon_pool: true,
                reachable: true,
                admin_disabled: false,
                temporarily_bypassed: false,
                facts_known: true,
                command_admissible: true,
            },
            disk_pressure: false,
            slots_saturated: false,
            absent_secs: None,
        };

        // Ready workers, no absences -> inventory consistent.
        let healthy =
            compute_fleet_status(&[ready("a"), ready("b")], DEFAULT_ABSENCE_THRESHOLD_SECS);
        assert_eq!(smoke_fleet_consistency(&healthy), (true, None));

        // Workers present but none ready -> capacity collapsed -> inconsistent.
        let mut down1 = ready("a");
        down1.observation.reachable = false;
        let mut down2 = ready("b");
        down2.observation.reachable = false;
        let collapsed = compute_fleet_status(&[down1, down2], DEFAULT_ABSENCE_THRESHOLD_SECS);
        let (ok, reason) = smoke_fleet_consistency(&collapsed);
        assert!(!ok);
        assert_eq!(reason.as_deref(), Some("fleet_capacity_collapsed"));

        // A configured worker sustained-absent from live -> inventory drift.
        let mut absent = ready("c");
        absent.observation.reachable = false;
        absent.observation.in_daemon_pool = false;
        absent.absent_secs = Some(DEFAULT_ABSENCE_THRESHOLD_SECS + 10);
        let drifted = compute_fleet_status(&[ready("a"), absent], DEFAULT_ABSENCE_THRESHOLD_SECS);
        let (ok2, reason2) = smoke_fleet_consistency(&drifted);
        assert!(!ok2);
        assert_eq!(reason2.as_deref(), Some("fleet_workers_absent"));
    }

    #[test]
    fn fleet_report_treats_zero_disk_capacity_as_saturated_until_recovery() {
        use rch_common::fleet_status::FleetProblemClass;

        let desired = vec![rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("disk-worker"),
            ..Default::default()
        }];
        let mut status = make_daemon_status();
        let mut worker = mk_worker_status("disk-worker", "healthy", "closed", 0, 90.0);
        worker.pressure_state = Some("healthy".to_string());
        status.workers.push(worker);

        // A custom disk floor can leave no usable slots while the broader
        // pressure assessment is healthy, even before any builds reserve slots.
        for used in [0, 4] {
            status.workers[0].used_slots = used;
            let report = build_fleet_status_report_with_workers(&status, &desired);
            assert_eq!(report.problem_class, FleetProblemClass::LocalOverload);
        }

        status.workers[0].total_slots = 5;
        let report = build_fleet_status_report_with_workers(&status, &desired);
        assert_eq!(report.problem_class, FleetProblemClass::Healthy);
    }

    fn self_test_result(
        passed: bool,
        local_hash: Option<&str>,
        remote_hash: Option<&str>,
        remote_time_ms: Option<u64>,
        error: Option<&str>,
    ) -> SelfTestResultRecordFromApi {
        SelfTestResultRecordFromApi {
            run_id: 1,
            worker_id: "hz1".to_string(),
            passed,
            local_hash: local_hash.map(str::to_string),
            remote_hash: remote_hash.map(str::to_string),
            local_time_ms: Some(10),
            remote_time_ms,
            error: error.map(str::to_string),
        }
    }

    #[test]
    fn smoke_canary_verdict_requires_successful_verification() {
        let failed = self_test_result(
            false,
            Some("aaa"),
            Some("bbb"),
            Some(1500),
            Some("unreadable marker"),
        );
        assert_eq!(
            smoke_canary_verdict(&failed),
            (false, Some("unreadable marker".to_string()))
        );

        let full_pass = self_test_result(true, Some("aaa"), Some("aaa"), Some(900), None);
        assert_eq!(smoke_canary_verdict(&full_pass), (true, None));
    }

    #[test]
    fn smoke_canary_verdict_fails_when_remote_build_never_ran() {
        // No remote time => the build never completed; carry the daemon error.
        let connect_fail = self_test_result(false, None, None, None, Some("ssh connect refused"));
        let (passed, reason) = smoke_canary_verdict(&connect_fail);
        assert!(!passed);
        assert_eq!(reason.as_deref(), Some("ssh connect refused"));

        // Missing error still yields a stable fallback token (never a silent pass).
        let no_error = self_test_result(false, None, None, None, None);
        let (passed2, reason2) = smoke_canary_verdict(&no_error);
        assert!(!passed2);
        assert_eq!(reason2.as_deref(), Some("remote_build_failed"));
    }

    #[test]
    fn smoke_artifact_verdict_passes_on_retrieval_regardless_of_byte_identity() {
        // Full pass: hashes matched and the artifact came back -> retrieved.
        let pass = self_test_result(true, Some("aaa"), Some("aaa"), Some(900), None);
        assert_eq!(smoke_artifact_verdict(&pass), (true, None));
        assert!(smoke_artifact_byte_identical(&pass));

        // Built remotely but no artifact rsynced back -> NOT retrieved.
        let not_retrieved = self_test_result(false, Some("aaa"), None, Some(900), None);
        let (p1, r1) = smoke_artifact_verdict(&not_retrieved);
        assert!(!p1);
        assert_eq!(r1.as_deref(), Some("artifact_not_retrieved"));

        // A verified marker can pass despite toolchain drift. That verdict
        // does not make the returned binary byte-identical to the reference.
        let drift = self_test_result(true, Some("aaa"), Some("bbb"), Some(900), None);
        assert_eq!(smoke_artifact_verdict(&drift), (true, None));
        assert!(!smoke_artifact_byte_identical(&drift));
        let missing = self_test_result(true, None, None, Some(900), None);
        assert!(!smoke_artifact_byte_identical(&missing));
    }

    #[test]
    fn smoke_cancel_verdict_accepts_only_deterministic_not_found() {
        // The not-found refusal for a synthetic build id is the expected pass.
        assert_eq!(smoke_cancel_verdict(Some("error")), (true, None));

        // A "cancelled" status would mean we actually killed a real build — a
        // safety regression for the non-destructive probe, so it must fail.
        let (p, r) = smoke_cancel_verdict(Some("cancelled"));
        assert!(!p);
        assert_eq!(r.as_deref(), Some("unexpected_cancel_status:cancelled"));

        let (p2, r2) = smoke_cancel_verdict(None);
        assert!(!p2);
        assert_eq!(r2.as_deref(), Some("cancel_response_malformed"));
    }

    fn mk_worker_status(
        id: &str,
        status: &str,
        circuit: &str,
        slots: u32,
        speed: f64,
    ) -> WorkerStatusFromApi {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "host": "h",
            "user": "u",
            "status": status,
            "circuit_state": circuit,
            "used_slots": 0,
            "total_slots": slots,
            "speed_score": speed,
            "last_error": null,
        }))
        .expect("worker status")
    }

    fn configured_job_fixture() -> rch_common::RchConfig {
        rch_common::RchConfig {
            jobs: toml::from_str(
                r#"
intercept_enabled = true
required_tools = ["cargo-mutants", "llvm-cov"]

[[rules]]
name = "mutants"
argv_prefix = ["cargo", "mutants"]
required_flags = ["--workspace"]
result_dirs = ["mutants.out"]
require_tools = ["cargo-mutants"]
output_flag = "--output"
"#,
            )
            .unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn configured_jobs_resolve_the_same_contract_for_diagnose_and_admit() {
        let config = configured_job_fixture();
        let command = "cargo mutants --workspace --output 'reports/current run'";
        let (details, rule) = classify_diagnostic_command(command, &config).unwrap();
        let rule = rule.expect("configured mutation command");
        assert_eq!(
            details.classification.kind,
            Some(rch_common::CompilationKind::Job)
        );
        assert_eq!(details.original, command);
        assert_eq!(rule.name, "mutants");
        assert!(!rule.fresh_result_dirs);
        assert_eq!(
            rule.result_dirs,
            vec![std::path::PathBuf::from("reports/current run")]
        );
        assert_eq!(rule.required_tools, vec!["cargo-mutants", "llvm-cov"]);
        let decision = build_diagnose_decision_with_config(&details.classification, &config, false);
        assert!(decision.would_intercept);
        assert!(decision.reason.contains("mutants"));
        assert!(details.tiers.iter().any(|tier| {
            tier.name == "Configured jobs" && tier.decision == rch_common::TierDecision::Pass
        }));

        let (preflight, admitted) = prepare_admit_preflight(
            command,
            false,
            vec!["llvm-cov".into(), "clang".into()],
            Some(&config),
            false,
        )
        .unwrap();
        let admitted = admitted.unwrap();
        assert!(preflight.job_mode);
        assert!(
            !preflight.is_compilation,
            "retain the original classification fact"
        );
        assert!(preflight.proof_policy);
        assert_eq!(
            preflight.base_recommendation,
            rch_common::admit_preflight::AdmitRecommendation::Offload
        );
        assert_eq!(admitted.result_dirs, rule.result_dirs);
        assert!(!admitted.fresh_result_dirs);
        assert_eq!(
            admitted.required_tools,
            vec!["cargo-mutants", "clang", "llvm-cov"]
        );
        assert_eq!(preflight.required.needs_tools, admitted.required_tools);
        assert!(preflight.detail.contains("mutants"));

        let report = AdmitOutput {
            preflight: &preflight,
            recommendation: None,
            observation: "unknown",
            selection: None,
            observation_error: Some("fixture has no daemon observation"),
            job_rule: Some(&admitted),
        };
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["job_rule"]["name"], "mutants");
        assert_eq!(json["job_rule"]["result_dirs"][0], "reports/current run");
        assert_eq!(json["job_rule"]["fresh_result_dirs"], false);
        assert_eq!(
            json["job_rule"]["required_tools"],
            serde_json::json!(["cargo-mutants", "clang", "llvm-cov"])
        );
        assert!(
            json["recommendation"].is_null(),
            "a match is not live admission"
        );
        assert!(json.get("selection").is_none());
    }

    #[test]
    fn fresh_job_diagnostics_preserve_output_policy_and_require_remote_execution() {
        use rch_common::BoxRole;
        use rch_common::admit_preflight::AdmitRecommendation;

        let mut config = configured_job_fixture();
        config.jobs.required_tools.clear();
        config.jobs.rules[0].require_tools.clear();
        config.jobs.rules[0].fresh_result_dirs = true;
        let command = "cargo mutants --workspace --output reports/current";
        let (_, rule) = classify_diagnostic_command(command, &config).unwrap();
        let rule = rule.unwrap();
        assert!(rule.fresh_result_dirs);
        assert!(rule.required_tools.is_empty());
        assert_eq!(
            rule.result_dirs,
            [std::path::PathBuf::from("reports/current")]
        );
        assert!(configured_job_requires_remote(
            &rule,
            BoxRole::Hybrid,
            |_| None
        ));
        // Falsy placement overrides cannot waive explicitly requested worker
        // preparation or turn it into ordinary local command execution.
        let (recommendation, detail) = configured_job_topology_decision(
            &rule,
            BoxRole::Dispatcher,
            "source root is unavailable",
            |_| Some("0".to_string()),
        );
        assert_eq!(recommendation, AdmitRecommendation::Defer);
        assert!(detail.contains("Would refuse"));

        let (preflight, admitted) =
            prepare_admit_preflight(command, false, Vec::new(), Some(&config), false).unwrap();
        let admitted = admitted.unwrap();
        assert!(preflight.proof_policy);
        assert!(preflight.job_mode);
        assert!(admitted.fresh_result_dirs);
        assert_eq!(admitted.result_dirs, rule.result_dirs);
        let report = AdmitOutput {
            preflight: &preflight,
            recommendation: None,
            observation: "unknown",
            selection: None,
            observation_error: None,
            job_rule: Some(&admitted),
        };
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["job_rule"]["fresh_result_dirs"], true);
        assert_eq!(json["job_rule"]["result_dirs"][0], "reports/current");
        assert!(
            json["recommendation"].is_null(),
            "static policy is not live admission"
        );
        for invalid in [
            "cargo mutants --workspace --output=.git",
            "cargo mutants --workspace --output=reports/.rch-cache",
        ] {
            assert!(classify_diagnostic_command(invalid, &config).is_err());
            assert!(
                prepare_admit_preflight(invalid, false, Vec::new(), Some(&config), false).is_err()
            );
        }
    }

    #[test]
    fn fresh_job_diagnostics_refuse_impossible_hosts_before_live_admission() {
        for executable in ["xcodebuild", "xcrun"] {
            let mut config = configured_job_fixture();
            let rule = &mut config.jobs.rules[0];
            rule.argv_prefix = vec![executable.to_string()];
            rule.required_flags.clear();
            rule.require_tools.clear();
            rule.fresh_result_dirs = true;
            let command = format!("{executable} build");

            let diagnostic = classify_diagnostic_command(&command, &config)
                .unwrap_err()
                .to_string();
            assert!(diagnostic.contains("Linux worker"));
            assert!(diagnostic.contains("darwin"));
            let admission =
                prepare_admit_preflight(&command, false, Vec::new(), Some(&config), false)
                    .unwrap_err()
                    .to_string();
            assert_eq!(admission, diagnostic);

            // Matching must still rewrite the passive hook to explicit exec,
            // whose early refusal preserves the requested remote-only policy.
            assert!(
                rch_common::job_rules::match_command(&config.jobs, &command)
                    .unwrap()
                    .unwrap()
                    .fresh_result_dirs
            );
            // A config-local rule is never rewritten by the hook, so its
            // dormant remote preparation policy cannot reject a local command.
            config.general.force_local = true;
            let (local, _) =
                prepare_admit_preflight(&command, false, Vec::new(), Some(&config), false).unwrap();
            assert_eq!(
                local.base_recommendation,
                rch_common::admit_preflight::AdmitRecommendation::Local
            );
            config.general.force_local = false;
            config.jobs.rules[0].fresh_result_dirs = false;
            let (preflight, matched) =
                prepare_admit_preflight(&command, false, Vec::new(), Some(&config), false).unwrap();
            assert!(matched.is_some());
            assert_eq!(preflight.required.needs_os.as_deref(), Some("darwin"));
            assert_eq!(
                preflight.base_recommendation,
                rch_common::admit_preflight::AdmitRecommendation::Offload
            );
        }
    }

    #[test]
    fn configured_job_diagnostics_preserve_disabled_unmatched_and_compilation_paths() {
        let mut config = configured_job_fixture();
        config.jobs.intercept_enabled = false;
        let command = "cargo mutants --workspace";
        let (details, rule) = classify_diagnostic_command(command, &config).unwrap();
        assert!(rule.is_none());
        assert!(!details.classification.is_compilation);
        let (preflight, rule) =
            prepare_admit_preflight(command, false, Vec::new(), Some(&config), false).unwrap();
        assert!(!preflight.job_mode);
        assert!(rule.is_none());
        assert_eq!(
            preflight.base_recommendation,
            rch_common::admit_preflight::AdmitRecommendation::Local
        );
        assert!(preflight.required.needs_tools.is_empty());

        config.jobs.intercept_enabled = true;
        for command in [
            "cargo mutants",
            "cargo mutants -- --workspace",
            "cargo mutants --workspace | cat",
            "cargo mutants --workspace && echo finished",
            "echo cargo mutants --workspace",
        ] {
            let (details, rule) = classify_diagnostic_command(command, &config).unwrap();
            assert!(rule.is_none(), "{command}");
            assert_ne!(
                details.classification.kind,
                Some(rch_common::CompilationKind::Job)
            );
            let (preflight, rule) =
                prepare_admit_preflight(command, false, Vec::new(), Some(&config), false).unwrap();
            assert!(!preflight.job_mode, "{command}");
            assert!(rule.is_none(), "{command}");
        }

        // Even an explicitly broad prefix cannot hijack supported compilations.
        config.jobs.rules[0].argv_prefix = vec!["cargo".into()];
        config.jobs.rules[0].required_flags.clear();
        let (details, rule) = classify_diagnostic_command("cargo check", &config).unwrap();
        assert_eq!(
            details.classification.kind,
            Some(rch_common::CompilationKind::CargoCheck)
        );
        assert!(rule.is_none());
        let (preflight, rule) =
            prepare_admit_preflight("cargo check", false, Vec::new(), Some(&config), false)
                .unwrap();
        assert!(!preflight.job_mode);
        assert!(preflight.required.needs_tools.is_empty());
        assert!(rule.is_none());
    }

    #[test]
    fn configured_job_admission_honors_local_policy_and_rejects_invalid_output_mapping() {
        for disabled in [true, false] {
            let mut config = configured_job_fixture();
            config.general.enabled = !disabled;
            config.general.force_local = !disabled;
            let command = "cargo mutants --workspace";
            let (details, rule) = classify_diagnostic_command(command, &config).unwrap();
            assert!(rule.is_some());
            let decision =
                build_diagnose_decision_with_config(&details.classification, &config, false);
            assert!(!decision.would_intercept);
            let (preflight, rule) =
                prepare_admit_preflight(command, false, Vec::new(), Some(&config), true).unwrap();
            assert!(rule.is_some());
            assert_eq!(
                preflight.base_recommendation,
                rch_common::admit_preflight::AdmitRecommendation::Local
            );
            assert!(preflight.detail.contains("locally"));
        }

        let config = configured_job_fixture();
        for command in [
            "cargo mutants --workspace --output ../escape",
            "cargo mutants --workspace --output",
            "cargo mutants --workspace --output first --output second",
        ] {
            assert!(
                classify_diagnostic_command(command, &config).is_err(),
                "{command}"
            );
            assert!(
                prepare_admit_preflight(command, false, Vec::new(), Some(&config), false).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn configured_job_topology_matches_exec_strictness_and_dispatcher_overrides() {
        use rch_common::BoxRole;
        use rch_common::admit_preflight::AdmitRecommendation::{Defer, Local};

        let config = configured_job_fixture();
        let (_, rule) = classify_diagnostic_command("cargo mutants --workspace", &config).unwrap();
        let original = rule.unwrap();
        let reason = "project /outside/repo is outside canonical root /projects";
        for (label, tools, role, require, force, expected) in [
            ("hybrid", false, BoxRole::Hybrid, None, None, Local),
            ("worker", false, BoxRole::Worker, None, None, Local),
            ("dispatcher", false, BoxRole::Dispatcher, None, None, Defer),
            (
                "dispatcher explicit local",
                false,
                BoxRole::Dispatcher,
                Some("0"),
                None,
                Local,
            ),
            (
                "dispatcher falsy force",
                false,
                BoxRole::Dispatcher,
                None,
                Some("false"),
                Local,
            ),
            (
                "dispatcher force is fail-open",
                false,
                BoxRole::Dispatcher,
                None,
                Some("1"),
                Local,
            ),
            (
                "hybrid force is fail-open",
                false,
                BoxRole::Hybrid,
                None,
                Some("true"),
                Local,
            ),
            (
                "explicit require",
                false,
                BoxRole::Hybrid,
                Some(" TrUe "),
                None,
                Defer,
            ),
            (
                "require wins over force",
                false,
                BoxRole::Hybrid,
                Some("1"),
                Some("1"),
                Defer,
            ),
            (
                "named tools require remote",
                true,
                BoxRole::Hybrid,
                None,
                None,
                Defer,
            ),
            (
                "named tools survive falsy overrides",
                true,
                BoxRole::Dispatcher,
                Some("0"),
                Some("0"),
                Defer,
            ),
        ] {
            let mut rule = original.clone();
            if !tools {
                rule.required_tools.clear();
            }
            let environment = |key: &str| match key {
                "RCH_REQUIRE_REMOTE" => require.map(str::to_string),
                "RCH_FORCE_REMOTE" => force.map(str::to_string),
                _ => None,
            };
            let (recommendation, detail) =
                configured_job_topology_decision(&rule, role, reason, environment);
            assert_eq!(recommendation, expected, "{label}: {detail}");
            assert!(detail.contains("mutants"), "{label}: {detail}");
            assert!(detail.contains(reason), "{label}: {detail}");
            assert_eq!(
                configured_job_requires_remote(&rule, role, environment),
                expected == Defer,
                "{label}"
            );
            if expected == Defer {
                assert!(detail.contains("Would refuse"), "{label}: {detail}");
                let summary = configured_job_refusal_summary(&detail);
                assert!(!summary.would_offload);
                assert_eq!(summary.reason, detail);
                assert!(summary.pipeline_steps.iter().all(|step| step.skipped));
                assert!(
                    summary
                        .pipeline_steps
                        .iter()
                        .all(|step| !step.name.contains("Local execution"))
                );
                assert!(summary.transfer_estimate.is_none());
            } else {
                assert!(detail.contains("locally"), "{label}: {detail}");
            }
        }
    }

    #[test]
    fn explicit_jobs_keep_explicit_results_and_global_tool_policy() {
        let config = configured_job_fixture();
        let (preflight, rule) = prepare_admit_preflight(
            "cargo mutants --workspace --output arbitrary",
            true,
            vec!["clang".into()],
            Some(&config),
            false,
        )
        .unwrap();
        assert!(preflight.job_mode);
        assert!(
            rule.is_none(),
            "explicit --job does not inherit rule result directories"
        );
        assert_eq!(
            preflight.required.needs_tools,
            vec!["cargo-mutants", "clang", "llvm-cov"]
        );
    }

    #[test]
    fn admit_job_required_tools_merges_config_only_in_job_mode() {
        let config_tools = vec![
            "clang".to_string(),
            "  llvm-cov  ".to_string(),
            "".to_string(),
        ];
        assert_eq!(
            merge_job_required_tools(vec!["clang".to_string()], &config_tools, true),
            vec!["clang".to_string(), "llvm-cov".to_string()]
        );
        assert_eq!(
            merge_job_required_tools(vec!["clang".to_string()], &config_tools, false),
            vec!["clang".to_string()]
        );
    }

    #[test]
    fn admit_live_selection_refines_capacity_and_capability_denials() {
        use rch_common::admit_preflight::AdmitRecommendation;
        use rch_common::{SelectionReason, SelectionResponse};
        let response = |reason| SelectionResponse {
            worker: None,
            reason,
            build_id: None,
            diagnostics: None,
        };
        assert_eq!(
            refine_admit_from_selection(
                AdmitRecommendation::Offload,
                &response(SelectionReason::AllWorkersBusy),
            ),
            Some(AdmitRecommendation::Queue)
        );
        assert_eq!(
            refine_admit_from_selection(
                AdmitRecommendation::Offload,
                &response(SelectionReason::NoWorkersWithRuntime("bun".into())),
            ),
            Some(AdmitRecommendation::Defer)
        );
        assert_eq!(
            refine_admit_from_selection(
                AdmitRecommendation::Offload,
                &response(SelectionReason::AllWorkersFailedConvergence),
            ),
            Some(AdmitRecommendation::Defer)
        );
        assert_eq!(
            refine_admit_from_selection(
                AdmitRecommendation::Offload,
                &response(SelectionReason::SelectionError("uncertain".into())),
            ),
            None
        );
    }

    #[test]
    fn admit_no_admissible_summary_preserves_health_vs_structural_weighting() {
        use rch_common::admit_preflight::AdmitRecommendation;
        use rch_common::{SelectionReason, SelectionResponse};
        let response = |summary: &str| SelectionResponse {
            worker: None,
            reason: SelectionReason::NoAdmissibleWorkers(summary.to_string()),
            build_id: None,
            diagnostics: None,
        };
        for transient in [
            "critical_pressure=1",
            "insufficient_slots=4",
            "insufficient_total_slots=2",
            "critical_pressure=2,insufficient_slots=3",
            "critical_pressure=1,health_below_fallback=1",
            // The eleven Darwin-only workers were never candidates.
            "critical_pressure=1,os_gate_excluded=11",
            "os_gate_excluded=11 required_os=darwin (every worker that declares \
             `os = \"darwin\"` is unavailable: mac-a (unreachable), mac-b (disabled))",
        ] {
            assert_eq!(
                refine_admit_from_selection(AdmitRecommendation::Offload, &response(transient)),
                Some(AdmitRecommendation::Queue),
                "{transient}"
            );
        }
        for structural in [
            "hard_preflight=1",
            "disk_headroom=1",
            "disk_headroom=11",
            "missing_runtime=2",
            "active_project_exclusion=1",
            "critical_pressure=1,missing_toolchain=2",
            "missing_toolchain_component=14",
            "os_gate_excluded=11 required_os=darwin (no worker declares `os = \"darwin\"` \
             in workers.toml)",
            "os_gate_excluded=2 required_os=none (every candidate declares an `os`, which \
             restricts it to commands targeting that OS; an unqualified build needs at least \
             one worker with no `os` set)",
        ] {
            assert_eq!(
                refine_admit_from_selection(AdmitRecommendation::Offload, &response(structural)),
                Some(AdmitRecommendation::Defer),
                "{structural}"
            );
        }
    }

    #[test]
    fn admit_no_admissible_summary_fails_unknown_on_malformed_or_future_tokens() {
        use rch_common::admit_preflight::AdmitRecommendation;
        use rch_common::{SelectionReason, SelectionResponse};
        for summary in [
            "",
            "critical_pressure",
            "critical_pressure=0",
            "critical_pressure=not-a-number",
            "disk_headroom=0",
            "disk_headroom=1000001",
            "disk_headroom=1,future_reason=2",
            "future_reason=1",
            "critical_pressure=1,future_reason=1",
            "os_gate_excluded=3",
            "os_gate_excluded=many required_os=darwin (no worker)",
        ] {
            let response = SelectionResponse {
                worker: None,
                reason: SelectionReason::NoAdmissibleWorkers(summary.to_string()),
                build_id: None,
                diagnostics: None,
            };
            assert_eq!(
                refine_admit_from_selection(AdmitRecommendation::Offload, &response),
                None,
                "{summary}"
            );
        }
    }

    #[test]
    fn admit_resolves_local_and_strict_policy_before_capacity() {
        use crate::hook::ConfigLocalPolicy::{Disabled, ForceLocal, NotAllowlisted};
        use rch_common::admit_preflight::{AdmitRecommendation::*, preflight};

        for (gate, caller, inherited, verdict) in [
            (None, false, false, Offload),
            (None, false, true, Offload),
            (Some(Disabled), false, true, Local),
            (Some(ForceLocal), false, true, Local),
            (Some(Disabled), true, false, Defer),
            (Some(ForceLocal), true, true, Defer),
            (Some(NotAllowlisted("cargo")), false, false, Local),
            (Some(NotAllowlisted("cargo")), false, true, Defer),
        ] {
            let mut pf = preflight("cargo check", caller);
            let effective = apply_admit_policy(&mut pf, gate, inherited, None);
            assert_eq!(effective, verdict, "{gate:?}");
            assert_eq!(pf.base_recommendation, Offload);
            assert!(pf.is_compilation);
            // The command is a build. Its form is not why it is refused, and
            // the exec receipt of a policy refusal has no such code either.
            assert_eq!(pf.detail.contains("Would refuse"), verdict == Defer);
            assert!(!pf.detail.contains("E301"), "{}", pf.detail);
            assert_eq!(
                pf.proof_policy,
                verdict == Defer || (gate.is_none() && inherited)
            );
        }
        for strict in [false, true] {
            let mut pf = preflight("cargo check", false);
            let effective = apply_admit_policy(&mut pf, None, strict, Some("outside root".into()));
            assert_eq!(effective, if strict { Defer } else { Local });
            assert_eq!(pf.base_recommendation, Offload);
            assert!(pf.detail.contains("outside root"));
            assert!(!pf.detail.contains("E301"), "{}", pf.detail);
        }
        // A command that is no build is refused for its form, whatever the policy.
        for gate in [None, Some(Disabled), Some(ForceLocal)] {
            let mut pf = preflight("printf ordinary", true);
            assert_eq!(apply_admit_policy(&mut pf, gate, false, None), Defer);
            assert!(pf.detail.contains("[RCH-E301]"), "{gate:?}: {}", pf.detail);
        }
    }

    #[test]
    fn admit_local_preflight_never_becomes_remote_from_observation() {
        use rch_common::admit_preflight::AdmitRecommendation;
        use rch_common::{SelectionReason, SelectionResponse};
        let response = SelectionResponse {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            build_id: None,
            diagnostics: None,
        };
        assert_eq!(
            refine_admit_from_selection(AdmitRecommendation::Local, &response),
            Some(AdmitRecommendation::Local)
        );
    }

    #[test]
    fn admit_human_capabilities_include_runtimes_os_and_native_tools() {
        use rch_common::admit_preflight::RequiredCapabilities;
        let req = RequiredCapabilities {
            needs_cargo: true,
            needs_zig: true,
            needs_bun: true,
            needs_nix: true,
            needs_go: true,
            needs_node: true,
            needs_os: Some("darwin".to_string()),
            needs_targets: vec!["aarch64-apple-darwin".to_string()],
            needs_toolchains: vec!["nightly".to_string()],
            needs_tools: vec!["clang".to_string()],
            needs_native_tools: vec!["cc".to_string()],
        };
        assert_eq!(
            format_admit_required_capabilities(&req),
            vec![
                "cargo",
                "zig",
                "bun",
                "nix",
                "go",
                "node",
                "os:darwin",
                "target:aarch64-apple-darwin",
                "toolchain:nightly",
                "tool:clang",
                "native-tool:cc",
            ]
        );
    }

    #[test]
    fn preview_disk_budget_separates_warm_growth_cold_retry_and_floor() {
        use rch_common::{BuildDiskBudget, BuildDiskPool, BuildDiskWarmPolicy};

        const GIB: u64 = BuildDiskBudget::GIB;
        let mut pools = [None; 8];
        pools[0] = Some(BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: 90 * GIB,
        });
        let budget = BuildDiskBudget {
            max_growth_bytes: 4 * GIB,
            min_free_bytes: 10 * GIB,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            warm_policy: Some(BuildDiskWarmPolicy {
                cold_growth_bytes: 30 * GIB,
                pools,
            }),
        };
        let warm = format_preview_disk_budget(&budget.with_growth_cap(12 * GIB));
        assert!(warm.contains("growth 4 GiB"), "{warm}");
        assert!(warm.contains("verified warm pool"), "{warm}");
        assert!(warm.contains("cold retry needs 12 GiB"), "{warm}");
        assert!(warm.contains("protected floor 10 GiB"), "{warm}");
        assert!(!warm.contains("30 GiB") && !warm.contains("90 GiB"));

        // A cap below the warm estimate removes the pool condition entirely.
        let capped = format_preview_disk_budget(&budget.with_growth_cap(3 * GIB));
        assert!(capped.contains("growth 3 GiB"), "{capped}");
        assert!(capped.contains("from 4 GiB"), "{capped}");
        assert!(!capped.contains("warm") && !capped.contains("retry"));
        let fractional = BuildDiskBudget {
            max_growth_bytes: GIB - 1,
            min_free_bytes: 0,
            warm_policy: None,
            ..budget
        };
        assert_eq!(
            format_preview_disk_budget(&fractional),
            "growth 1073741823 bytes, protected floor 0 GiB"
        );
    }

    fn make_diagnose_selected_worker(id: &str) -> rch_common::SelectedWorker {
        rch_common::SelectedWorker {
            id: rch_common::WorkerId::new(id),
            host: format!("{id}.example.invalid"),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            remote_base: None,
            slots_available: 4,
            reserved_slots: None,
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 50.0,
            declared_os: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }
    }

    fn make_diagnose_worker_diag(
        id: &str,
        excluded: bool,
    ) -> rch_common::WorkerSelectionDiagnostic {
        rch_common::WorkerSelectionDiagnostic {
            worker_id: rch_common::WorkerId::new(id),
            status: "healthy".to_string(),
            circuit_state: "closed".to_string(),
            pressure_state: "healthy".to_string(),
            pressure_reason_code: "pressure.healthy".to_string(),
            success_rate: Some(1.0),
            min_success_rate: 0.8,
            fallback_min_success_rate: 0.5,
            required_runtime: RequiredRuntime::None,
            runtime_available: true,
            available_slots: 4,
            total_slots: 4,
            configured_total_slots: Some(4),
            estimated_cores: 2,
            active_project_excluded: excluded,
            final_decision: if excluded {
                rch_common::WorkerSelectionDiagnosticDecision::Deny
            } else {
                rch_common::WorkerSelectionDiagnosticDecision::Allow
            },
            final_reason: if excluded {
                "excluded by diagnostic preview".to_string()
            } else {
                "eligible".to_string()
            },
            reason_codes: if excluded {
                vec![
                    "active_project_exclusion".to_string(),
                    "project.preview_excluded".to_string(),
                ]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn admit_human_denials_show_the_project_owner_and_keep_disk_evidence() {
        let _guard = rch_common::test_guard!();
        let style = Theme::new(false, true, false);
        let mut worker = make_diagnose_worker_diag("w", true);
        assert!(format_admit_denial(&worker, &style).is_none());
        let owner = rch_common::job_identity::new_local_wrapper_id();
        for (code, command) in [
            ("project.source_fenced", "recover"),
            ("project.lanes_full", "show"),
        ] {
            worker.reason_codes = vec!["active_project_exclusion".into(), code.into()];
            worker.final_reason = format!("rch jobs {command} {owner}");
            assert_eq!(
                format_admit_denial(&worker, &style).unwrap(),
                format!("Project: w [{code}] rch jobs {command} {owner}")
            );
        }
        worker.reason_codes = vec!["disk_headroom_unknown".into()];
        worker.final_reason = "no sample".into();
        assert_eq!(
            format_admit_denial(&worker, &style).unwrap(),
            "Disk: w [disk_headroom_unknown] no sample"
        );
        worker.reason_codes = vec!["memory.insufficient".into()];
        worker.final_reason = "the worker has 30.6 GiB of RAM".into();
        assert_eq!(
            format_admit_denial(&worker, &style).unwrap(),
            "Memory: w [memory.insufficient] the worker has 30.6 GiB of RAM"
        );
        worker.final_decision = rch_common::WorkerSelectionDiagnosticDecision::Allow;
        assert!(format_admit_denial(&worker, &style).is_none());
    }

    fn make_diagnose_selection_diagnostics(
        workers: Vec<rch_common::WorkerSelectionDiagnostic>,
    ) -> rch_common::SelectionDiagnostics {
        let active_project_exclusion_count = workers
            .iter()
            .filter(|worker| worker.active_project_excluded)
            .count();
        rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::None,
            estimated_cores: 2,
            min_success_rate: 0.8,
            fallback_min_success_rate: 0.5,
            active_project_exclusion_count,
            full_queue_limit: None,
            workers,
        }
    }

    #[tokio::test]
    async fn diagnose_excludes_live_checkout_workers_and_selects_next_candidate() {
        let initial = rch_common::SelectionResponse {
            worker: Some(make_diagnose_selected_worker("ts1")),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: Some(make_diagnose_selection_diagnostics(vec![
                make_diagnose_worker_diag("ts1", false),
                make_diagnose_worker_diag("ovh-a", false),
                make_diagnose_worker_diag("vmi1", false),
            ])),
        };

        let refined = resolve_diagnose_selection_excluding_live_checkouts(
            initial,
            |excluded| {
                let excluded = excluded.to_vec();
                async move {
                    let next = ["ts1", "ovh-a", "vmi1"]
                        .into_iter()
                        .find(|id| !excluded.iter().any(|w| w.as_str() == *id));
                    Ok(rch_common::SelectionResponse {
                        worker: next.map(make_diagnose_selected_worker),
                        reason: if next.is_some() {
                            SelectionReason::Success
                        } else {
                            SelectionReason::AllWorkersBusy
                        },
                        build_id: None,
                        diagnostics: Some(make_diagnose_selection_diagnostics(
                            ["ts1", "ovh-a", "vmi1"]
                                .into_iter()
                                .map(|id| {
                                    make_diagnose_worker_diag(
                                        id,
                                        excluded.iter().any(|w| w.as_str() == id),
                                    )
                                })
                                .collect(),
                        )),
                    })
                }
            },
            |worker| {
                let id = worker.id.as_str().to_owned();
                async move {
                    match id.as_str() {
                        "ts1" => Some(
                            "/data/projects/storage_ballast_helper (Git checkout at /data/projects/storage_ballast_helper)".to_string(),
                        ),
                        "ovh-a" => Some(
                            "/data/projects/storage_ballast_helper (Git checkout at /data/projects/storage_ballast_helper)".to_string(),
                        ),
                        _ => None,
                    }
                }
            },
        )
        .await;

        assert_eq!(
            refined.worker.as_ref().map(|w| w.id.as_str()),
            Some("vmi1"),
            "diagnose must skip live-checkout hosts ts1 and ovh-a"
        );
        let inventory = build_worker_inventory(
            refined.worker.as_ref().map(|w| &w.id),
            &refined.reason,
            refined.diagnostics.as_ref(),
        )
        .unwrap();
        for host in ["ts1", "ovh-a"] {
            let entry = inventory
                .iter()
                .find(|entry| entry.worker_id.as_str() == host)
                .unwrap();
            assert_eq!(entry.outcome, DiagnoseWorkerOutcome::Excluded, "{host}");
            assert!(
                entry.reason.contains("live checkout"),
                "{host}: {}",
                entry.reason
            );
            assert_eq!(
                entry.reason_codes,
                vec!["active_project_exclusion", "project.live_checkout_refused"],
                "{host}"
            );
        }
        let selected = inventory
            .iter()
            .find(|entry| entry.worker_id.as_str() == "vmi1")
            .unwrap();
        assert_eq!(selected.outcome, DiagnoseWorkerOutcome::Selected);
    }

    #[tokio::test]
    async fn diagnose_live_checkout_on_older_daemon_never_reports_refused_worker_selected() {
        let initial = rch_common::SelectionResponse {
            worker: Some(make_diagnose_selected_worker("ts1")),
            reason: SelectionReason::Success,
            build_id: None,
            diagnostics: Some(make_diagnose_selection_diagnostics(vec![
                make_diagnose_worker_diag("ts1", false),
            ])),
        };
        let refined = resolve_diagnose_selection_excluding_live_checkouts(
            initial,
            |_excluded| async {
                // Simulate an older rchd that ignores exclude_worker and keeps returning ts1.
                Ok(rch_common::SelectionResponse {
                    worker: Some(make_diagnose_selected_worker("ts1")),
                    reason: SelectionReason::Success,
                    build_id: None,
                    diagnostics: Some(make_diagnose_selection_diagnostics(vec![
                        make_diagnose_worker_diag("ts1", false),
                    ])),
                })
            },
            |_worker| async {
                Some("/data/projects/sbh (Git checkout at /data/projects/sbh)".to_string())
            },
        )
        .await;
        assert!(refined.worker.is_none());
        assert!(matches!(
            refined.reason,
            SelectionReason::SelectionError(ref msg) if msg.contains("live checkout")
        ));
        let ts1_diag = refined
            .diagnostics
            .as_ref()
            .unwrap()
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "ts1")
            .unwrap();
        assert_eq!(
            ts1_diag.final_decision,
            rch_common::WorkerSelectionDiagnosticDecision::Deny
        );
        assert_eq!(
            ts1_diag.reason_codes,
            vec!["active_project_exclusion", "project.live_checkout_refused"]
        );
        // Verify placement marks a pinned ts1 as non-retryable active_project_exclusion.
        let selection = Some(DiagnoseWorkerSelection {
            estimated_cores: 2,
            cargo_jobs: None,
            worker: refined.worker.clone(),
            reason: refined.reason.clone(),
            diagnostics: refined.diagnostics.clone(),
            inventory: build_worker_inventory(
                refined.worker.as_ref().map(|w| &w.id),
                &refined.reason,
                refined.diagnostics.as_ref(),
            ),
        });
        let base_plan = rch_common::placement::resolve_placement_with_role(
            |key| (key == "RCH_WORKER").then(|| "ts1".to_string()),
            rch_common::BoxRole::Dispatcher,
        );
        let plan = refine_diagnose_placement(base_plan, &selection);
        assert_eq!(plan.requested_worker_outcome.retryable, Some(false));
        assert_eq!(plan.effective_worker, None);
    }

    #[cfg(unix)]
    #[test]
    fn parse_live_checkout_refusal_stderr_extracts_detail_strictly() {
        let stderr = "warning: unrelated line\n\
            RCH_SYNC_LIVE_CHECKOUT_REFUSED: /data/projects/sbh (Git checkout at /data/projects/sbh); use an isolated source mirror\n";
        assert_eq!(
            crate::hook::parse_live_checkout_refusal_stderr(stderr).as_deref(),
            Some("/data/projects/sbh (Git checkout at /data/projects/sbh)")
        );
        assert_eq!(
            crate::hook::parse_live_checkout_refusal_stderr(
                "echo 'RCH_SYNC_LIVE_CHECKOUT_REFUSED: quoted'"
            ),
            None
        );
    }

    fn test_diagnose_daemon_status(reachable: bool) -> DiagnoseDaemonStatus {
        DiagnoseDaemonStatus {
            socket_path: "/tmp/test-rch.sock".to_string(),
            socket_exists: reachable,
            reachable,
            status: reachable.then(|| "healthy".to_string()),
            version: reachable.then(|| "2.1.43".to_string()),
            uptime_seconds: reachable.then_some(42),
            error: (!reachable).then(|| "daemon socket not found".to_string()),
        }
    }

    fn test_worker_diag(
        id: &str,
        status: &str,
        decision: rch_common::WorkerSelectionDiagnosticDecision,
        pressure_state: &str,
        reason_codes: &[&str],
    ) -> rch_common::WorkerSelectionDiagnostic {
        rch_common::WorkerSelectionDiagnostic {
            worker_id: rch_common::WorkerId::new(id),
            status: status.to_string(),
            circuit_state: "closed".to_string(),
            pressure_state: pressure_state.to_string(),
            pressure_reason_code: format!("pressure.{pressure_state}"),
            success_rate: Some(1.0),
            min_success_rate: 0.7,
            fallback_min_success_rate: 0.5,
            required_runtime: RequiredRuntime::Rust,
            runtime_available: !reason_codes.contains(&"runtime.unavailable"),
            available_slots: 4,
            total_slots: 4,
            configured_total_slots: Some(4),
            estimated_cores: 2,
            active_project_excluded: false,
            final_decision: decision,
            final_reason: "test".to_string(),
            reason_codes: reason_codes.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn test_selection_with_diags(
        selected: Option<&str>,
        reason: SelectionReason,
        workers: Vec<rch_common::WorkerSelectionDiagnostic>,
    ) -> DiagnoseWorkerSelection {
        let selected_worker = selected.map(|id| rch_common::SelectedWorker {
            id: rch_common::WorkerId::new(id),
            host: format!("{id}.internal"),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            slots_available: 2,
            reserved_slots: None,
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 75.0,
            declared_os: None,
            remote_base: None,
            project_lane: 0,
            memory: None,
            disk_budget: None,
        });
        let diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::Rust,
            estimated_cores: 2,
            min_success_rate: 0.7,
            fallback_min_success_rate: 0.5,
            active_project_exclusion_count: 0,
            full_queue_limit: None,
            workers,
        };
        let inventory = build_worker_inventory(
            selected_worker.as_ref().map(|w| &w.id),
            &reason,
            Some(&diagnostics),
        );
        DiagnoseWorkerSelection {
            estimated_cores: 2,
            cargo_jobs: None,
            worker: selected_worker,
            reason,
            diagnostics: Some(diagnostics),
            inventory,
        }
    }

    fn test_incident(
        reason_code: rch_common::IncidentReasonCode,
        project_id: &str,
        command_fp: &str,
        ts: u64,
    ) -> rch_common::IncidentEvent {
        rch_common::IncidentEvent::new(
            rch_common::IncidentEventType::Fallback,
            reason_code,
            rch_common::IncidentSource::Hook,
            project_id,
            command_fp,
            rch_common::SelectedMode::Remote,
            true,
            ts,
        )
    }

    #[test]
    fn diagnose_readiness_covers_all_six_golden_scenarios_and_invariants() {
        use rch_common::WorkerSelectionDiagnosticDecision as D;
        use rch_common::readiness::DecisiveBlocker;

        let default_plan = rch_common::placement::resolve_placement_with_role(
            |_| None,
            rch_common::BoxRole::Dispatcher,
        );

        // 1. Healthy
        let healthy_sel = test_selection_with_diags(
            Some("w1"),
            SelectionReason::Success,
            vec![
                test_worker_diag("w1", "healthy", D::Allow, "healthy", &[]),
                test_worker_diag("w2", "healthy", D::Allow, "healthy", &[]),
                test_worker_diag("w3", "healthy", D::Deny, "healthy", &["target.missing"]),
            ],
        );
        let (healthy, healthy_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(healthy.remote_ready);
        assert!(healthy.invariant_holds());
        assert_eq!(healthy.blocker, DecisiveBlocker::None);
        assert_eq!(healthy.split.desired_fleet_workers, 3);
        assert_eq!(healthy.split.live_healthy_workers, 3);
        assert_eq!(healthy.split.command_admissible_workers, 2);
        assert_eq!(healthy_ev.current_status, "ready");

        // 2. Daemon down
        let (down, down_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(false),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: None,
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(!down.remote_ready);
        assert!(down.invariant_holds());
        assert_eq!(down.blocker, DecisiveBlocker::DaemonDown);
        assert_eq!(down.split.desired_fleet_workers, 3);
        assert_eq!(down_ev.daemon_observation, "unreachable");

        // 3. Healthy fleet, zero command capability
        let no_cap_sel = test_selection_with_diags(
            None,
            SelectionReason::NoAdmissibleWorkers("missing_rust_target=3".to_string()),
            vec![
                test_worker_diag("w1", "healthy", D::Deny, "healthy", &["target.missing"]),
                test_worker_diag("w2", "healthy", D::Deny, "healthy", &["target.missing"]),
                test_worker_diag("w3", "healthy", D::Deny, "healthy", &["target.missing"]),
            ],
        );
        let (no_cap, _) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&no_cap_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(!no_cap.remote_ready);
        assert!(no_cap.invariant_holds());
        assert_eq!(no_cap.blocker, DecisiveBlocker::NoCommandCapability);
        assert_eq!(no_cap.split.live_healthy_workers, 3);
        assert_eq!(no_cap.split.command_admissible_workers, 0);

        // 4. Pressure blocked
        let pressure_sel = test_selection_with_diags(
            None,
            SelectionReason::NoAdmissibleWorkers("critical_pressure=3".to_string()),
            vec![
                test_worker_diag("w1", "healthy", D::Deny, "critical", &["pressure.critical"]),
                test_worker_diag("w2", "healthy", D::Deny, "critical", &["pressure.critical"]),
                test_worker_diag("w3", "healthy", D::Deny, "critical", &["pressure.critical"]),
            ],
        );
        let (pressure, _) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&pressure_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(!pressure.remote_ready);
        assert!(pressure.invariant_holds());
        assert_eq!(pressure.blocker, DecisiveBlocker::PressureBlocked);
        assert_eq!(pressure.split.command_admissible_workers, 0);

        // 5a. Proof refused with admissible pool when pinned worker is refused under strict mode
        let pinned_plan = refine_diagnose_placement(
            rch_common::placement::resolve_placement_with_role(
                |key| match key {
                    "RCH_WORKER" => Some("w3".to_string()),
                    "RCH_REQUIRE_REMOTE" => Some("1".to_string()),
                    _ => None,
                },
                rch_common::BoxRole::Dispatcher,
            ),
            &Some(healthy_sel.clone()),
        );
        let (proof_refused, _) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: true,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&healthy_sel),
            placement: &pinned_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(!proof_refused.remote_ready);
        assert_eq!(proof_refused.blocker, DecisiveBlocker::ProofRefused);
        assert_eq!(proof_refused.split.command_admissible_workers, 2);

        // 5b. Pre-admission strict refusal never falsely blames daemon_down
        let (pre_refused, pre_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: false,
            refused: true,
            decision_reason: "Would refuse before admission: non-compilation [RCH-E301]",
            strict_remote: true,
            daemon_status: &test_diagnose_daemon_status(false),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: None,
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: 1_700_000_000_000,
        });
        assert!(!pre_refused.remote_ready);
        assert_eq!(pre_refused.blocker, DecisiveBlocker::ProofRefused);
        assert_eq!(pre_ev.daemon_observation, "not_queried");

        // 6. Artifact missed (latest incident = RCH-I014) + older artifact miss cleared
        let events = vec![
            test_incident(
                rch_common::IncidentReasonCode::LocalFallback,
                "proj-a",
                "cargo build",
                1_700_000_000_000,
            ),
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "proj-a",
                "cargo build",
                1_700_000_001_000,
            ),
        ];
        let chain = replay_diagnose_incident_chain(
            &events,
            0,
            &["proj-a".to_string()],
            &["cargo build".to_string()],
            None,
        );
        let (artifact_missed, artifact_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: chain,
            now_unix_ms: 1_700_000_002_000,
        });
        assert!(!artifact_missed.remote_ready);
        assert_eq!(artifact_missed.blocker, DecisiveBlocker::ArtifactMissed);
        assert_eq!(artifact_missed.incident_chain.len(), 2);
        assert_eq!(
            artifact_missed.incident_chain[0].reason_code,
            rch_common::IncidentReasonCode::LocalFallback
        );
        assert_eq!(
            artifact_missed.incident_chain[1].reason_code,
            rch_common::IncidentReasonCode::ArtifactMiss
        );
        assert_eq!(artifact_ev.historical_status, "latest_artifact_miss");

        // Older artifact miss followed by newer non-artifact-miss event stays ready while preserving history
        let recovered_events = vec![
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "proj-a",
                "cargo build",
                1_700_000_000_000,
            ),
            test_incident(
                rch_common::IncidentReasonCode::LocalFallback,
                "proj-a",
                "cargo build",
                1_700_000_001_000,
            ),
        ];
        let recovered_chain = replay_diagnose_incident_chain(
            &recovered_events,
            0,
            &["proj-a".to_string()],
            &["cargo build".to_string()],
            None,
        );
        let (recovered, recovered_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 3,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: recovered_chain,
            now_unix_ms: 1_700_000_002_000,
        });
        assert!(recovered.remote_ready);
        assert_eq!(recovered.blocker, DecisiveBlocker::None);
        assert_eq!(recovered.incident_chain.len(), 2);
        assert_eq!(recovered_ev.current_status, "ready");
        assert_eq!(recovered_ev.historical_status, "recent_incidents");
    }

    #[test]
    fn diagnose_readiness_rejects_unverified_health_stale_pool_and_closed_barrier() {
        use rch_common::WorkerSelectionDiagnosticDecision as D;
        use rch_common::readiness::{DecisiveBlocker, PoolReadiness, WorkerProbeTimes};

        let default_plan = rch_common::placement::resolve_placement_with_role(
            |_| None,
            rch_common::BoxRole::Dispatcher,
        );
        let healthy_sel = test_selection_with_diags(
            Some("w1"),
            SelectionReason::Success,
            vec![test_worker_diag("w1", "healthy", D::Allow, "healthy", &[])],
        );

        let now_ms = 1_700_000_050_000u64;
        let mut gate = crate::status_types::admission_test_snapshot(false);
        gate.status = "open".into();

        // 1. Unverified worker health (explicit probe_times with no successful probe)
        let mut unverified_worker = mk_worker_status("w1", "healthy", "closed", 4, 1.0);
        unverified_worker.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: None,
            last_success_unix_ms: None,
        });
        let mut full = DaemonFullStatusResponse {
            daemon: crate::status_types::DaemonInfoFromApi {
                pid: 42,
                uptime_secs: 10,
                version: "2.1.43".into(),
                socket_path: "/tmp/test-rch.sock".into(),
                started_at: "2026-12-14T00:00:00Z".into(),
                workers_total: 1,
                workers_healthy: 1,
                slots_total: 4,
                slots_available: 4,
            },
            admission: Some(gate.clone()),
            readiness: Some(PoolReadiness::observe(&gate, 1, 4, now_ms)),
            workers: vec![unverified_worker],
            active_builds: Vec::new(),
            queued_builds: Vec::new(),
            recent_builds: Vec::new(),
            issues: Vec::new(),
            alerts: Vec::new(),
            stats: crate::status_types::BuildStatsFromApi {
                total_builds: 0,
                success_count: 0,
                failure_count: 0,
                remote_count: 0,
                local_count: 0,
                avg_duration_ms: 0,
            },
            test_stats: None,
            saved_time: None,
            remediation: None,
        };

        let (unverified, unverified_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: Some(&full),
            configured_workers_count: 1,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: now_ms,
        });
        assert!(!unverified.remote_ready);
        assert!(unverified.invariant_holds());
        assert_eq!(unverified.split.live_healthy_workers, 0);
        assert_eq!(unverified.split.command_admissible_workers, 0);
        assert_eq!(unverified_ev.health_observation, "unverified");

        // 2. Stale pool readiness observation (>30s old)
        full.workers[0].probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(1_700_000_000_000),
            last_success_unix_ms: Some(1_700_000_000_000),
        });
        full.readiness = Some(PoolReadiness::observe(&gate, 1, 4, now_ms - 60_000));
        let (stale, stale_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: Some(&full),
            configured_workers_count: 1,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: now_ms,
        });
        assert!(!stale.remote_ready);
        assert!(stale.invariant_holds());
        assert_eq!(stale.split.command_admissible_workers, 0);
        assert_eq!(stale_ev.health_observation, "stale");

        // 3. Maintenance admission barrier closed
        let closed_gate = crate::status_types::admission_test_snapshot(true);
        full.readiness = Some(PoolReadiness::observe(&closed_gate, 1, 4, now_ms));
        full.admission = Some(closed_gate);
        let (closed, closed_ev) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: Some(&full),
            configured_workers_count: 1,
            worker_selection: Some(&healthy_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: now_ms,
        });
        assert!(!closed.remote_ready);
        assert!(closed.invariant_holds());
        assert_eq!(closed.split.command_admissible_workers, 0);
        assert_eq!(closed.blocker, DecisiveBlocker::NoCommandCapability);
        assert_eq!(
            closed_ev.pool_readiness_reason.as_deref(),
            Some("restart_admission_barrier_active")
        );

        // 4. Non-strict pinned worker refusal must NEVER report remote_ready=true
        //    even when other workers in diagnostics are Allow.
        let non_strict_pin_sel = test_selection_with_diags(
            None,
            SelectionReason::NoMatchingWorkers,
            vec![
                test_worker_diag("w1", "healthy", D::Allow, "healthy", &[]),
                test_worker_diag("w3", "healthy", D::Deny, "healthy", &["target.missing"]),
            ],
        );
        let non_strict_pin_plan = refine_diagnose_placement(
            rch_common::placement::resolve_placement_with_role(
                |key| (key == "RCH_WORKER").then(|| "w3".to_string()),
                rch_common::BoxRole::Dispatcher,
            ),
            &Some(non_strict_pin_sel.clone()),
        );
        let (non_strict_pin, _) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: None,
            configured_workers_count: 2,
            worker_selection: Some(&non_strict_pin_sel),
            placement: &non_strict_pin_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: now_ms,
        });
        assert!(!non_strict_pin.remote_ready);
        assert!(non_strict_pin.invariant_holds());
        assert_eq!(non_strict_pin.split.command_admissible_workers, 0);
        assert_eq!(non_strict_pin.blocker, DecisiveBlocker::NoCommandCapability);

        // 5. Mixed verified + unverified pool excludes unverified workers from
        //    both live_healthy_workers and command_admissible_workers.
        let now_ms_i64 = i64::try_from(now_ms).unwrap();
        let mut verified_w1 = mk_worker_status("w1", "healthy", "closed", 4, 1.0);
        verified_w1.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(now_ms_i64),
            last_success_unix_ms: Some(now_ms_i64),
        });
        let mut unverified_w2 = mk_worker_status("w2", "healthy", "closed", 4, 1.0);
        unverified_w2.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: None,
            last_success_unix_ms: None,
        });
        full.daemon.workers_total = 2;
        full.daemon.workers_healthy = 2;
        full.admission = Some(gate.clone());
        full.readiness = Some(PoolReadiness::observe(&gate, 2, 8, now_ms));
        full.workers = vec![verified_w1, unverified_w2];
        let mixed_sel = test_selection_with_diags(
            Some("w1"),
            SelectionReason::Success,
            vec![
                test_worker_diag("w1", "healthy", D::Allow, "healthy", &[]),
                test_worker_diag("w2", "healthy", D::Allow, "healthy", &[]),
            ],
        );
        let (mixed, _) = build_diagnose_readiness(DiagnoseReadinessContext {
            would_intercept: true,
            refused: false,
            decision_reason: "compilation command",
            strict_remote: false,
            daemon_status: &test_diagnose_daemon_status(true),
            daemon_full_status: Some(&full),
            configured_workers_count: 2,
            worker_selection: Some(&mixed_sel),
            placement: &default_plan,
            replayed_chain: ReplayedIncidentChain::default(),
            now_unix_ms: now_ms,
        });
        assert!(mixed.remote_ready);
        assert_eq!(mixed.split.live_healthy_workers, 1);
        assert_eq!(mixed.split.command_admissible_workers, 1);
    }

    /// Reasons and codes as rchd sent them to hetzner2 on 2026-12-22, where a
    /// Darwin build read "pressure_blocked" and a full disk read "no worker
    /// can run this".
    #[test]
    fn diagnose_names_the_blocker_from_the_codes_the_daemon_sends() {
        use rch_common::WorkerSelectionDiagnosticDecision as D;

        let row = |id: &str, pressure: &str, codes: &[&str]| {
            test_worker_diag(id, "healthy", D::Deny, pressure, codes)
        };
        let unasked = |id: &str| row(id, "critical", &["selection.not_requested"]);
        let refused = |reason: &str| SelectionReason::NoAdmissibleWorkers(reason.to_string());
        let reserved = "disk_headroom_reserved";
        let cases = [
            (
                "a Darwin build and no Darwin worker",
                refused(
                    "os_gate_excluded=3 required_os=darwin (no worker declares \
                     `os = \"darwin\"` in workers.toml)",
                ),
                vec![
                    row("a", "warning", &[reserved]),
                    row("b", "critical", &["disk_headroom_insufficient"]),
                    row("c", "warning", &["os.declared_mismatch"]),
                ],
                "no_command_capability",
            ),
            (
                "the only Darwin worker is away",
                refused(
                    "os_gate_excluded=1 required_os=darwin (every worker that declares \
                     `os = \"darwin\"` is unavailable: mac (unreachable))",
                ),
                vec![row("a", "healthy", &["os.declared_mismatch"])],
                "no_healthy_workers",
            ),
            (
                "the requested worker has a full disk",
                refused("disk_headroom=1"),
                vec![
                    row("a", "critical", &["disk_headroom_insufficient"]),
                    unasked("b"),
                    unasked("c"),
                ],
                "pressure_blocked",
            ),
            (
                "the requested worker is too small",
                refused("insufficient_total_slots=1"),
                vec![
                    row("a", "healthy", &["slots.request_exceeds_capacity"]),
                    unasked("b"),
                ],
                "no_command_capability",
            ),
            (
                "the requested worker is out of service",
                SelectionReason::NoMatchingWorkers,
                vec![
                    row("a", "telemetry_gap", &["worker.status_not_assignable"]),
                    unasked("b"),
                    unasked("c"),
                ],
                "no_healthy_workers",
            ),
            (
                "every usable worker is busy, others are full",
                SelectionReason::AllWorkersBusy,
                vec![
                    row("a", "critical", &["disk_headroom_insufficient"]),
                    row("b", "critical", &["pressure.critical"]),
                    row("c", "warning", &[reserved]),
                ],
                "workers_busy",
            ),
            (
                "a build of this project holds the lane",
                refused("active_project_exclusion=1"),
                vec![
                    row(
                        "a",
                        "healthy",
                        &["active_project_exclusion", "project.lanes_full"],
                    ),
                    unasked("b"),
                ],
                "workers_busy",
            ),
            (
                "the worker's own checkout of this project is protected",
                refused("active_project_exclusion=1"),
                vec![
                    row(
                        "a",
                        "warning",
                        &["active_project_exclusion", "project.live_checkout_fenced"],
                    ),
                    unasked("b"),
                ],
                "no_command_capability",
            ),
        ];
        let plan = rch_common::placement::resolve_placement_with_role(
            |_| None,
            rch_common::BoxRole::Dispatcher,
        );
        for (name, reason, rows, blocker) in cases {
            let workers = rows.len();
            let selection = test_selection_with_diags(None, reason, rows);
            let (report, _) = build_diagnose_readiness(DiagnoseReadinessContext {
                would_intercept: true,
                refused: false,
                decision_reason: "compilation command",
                strict_remote: false,
                daemon_status: &test_diagnose_daemon_status(true),
                daemon_full_status: None,
                configured_workers_count: workers,
                worker_selection: Some(&selection),
                placement: &plan,
                replayed_chain: ReplayedIncidentChain::default(),
                now_unix_ms: 1_700_000_000_000,
            });
            assert_eq!(report.blocker.as_str(), blocker, "{name}: {report:?}");
            assert!(!report.remote_ready, "{name}");
        }
    }

    #[test]
    fn diagnose_readiness_pinned_only_requires_a_verified_single_pin() {
        use crate::status_types::SystemPosture;
        use rch_common::WorkerSelectionDiagnosticDecision as D;
        use rch_common::readiness::{PoolReadiness, WorkerProbeTimes};

        let now = 1_700_000_050_000_u64;
        let mut gate = crate::status_types::admission_test_snapshot(false);
        gate.status = "open".into();
        let mut full = make_daemon_status();
        full.daemon.workers_healthy = 0;
        full.daemon.slots_total = 4;
        full.daemon.slots_available = 0;
        full.readiness = Some(PoolReadiness::observe(&gate, 0, 0, now));
        full.admission = Some(gate.clone());
        let mut reserved = mk_worker_status("bench", "pinned_only", "closed", 4, 1.0);
        reserved.host = "bench.internal".into();
        reserved.user = "ubuntu".into();
        reserved.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(1_700_000_049_000),
            last_success_unix_ms: Some(1_700_000_049_000),
        });
        full.workers = vec![reserved];
        let bench_diag = |decision| test_worker_diag("bench", "healthy", decision, "healthy", &[]);
        let selected = Some(test_selection_with_diags(
            Some("bench"),
            SelectionReason::Success,
            vec![bench_diag(D::Allow)],
        ));
        let pin = [rch_common::WorkerId::new("bench")];
        let assess = |status: &DaemonFullStatusResponse,
                      requested: &[rch_common::WorkerId],
                      selection: &Option<DiagnoseWorkerSelection>| {
            let plan =
                build_diagnose_placement(selection, rch_common::BoxRole::Dispatcher, requested);
            build_diagnose_readiness(DiagnoseReadinessContext {
                would_intercept: true,
                refused: false,
                decision_reason: "compilation command",
                strict_remote: true,
                daemon_status: &test_diagnose_daemon_status(true),
                daemon_full_status: Some(status),
                configured_workers_count: status.workers.len(),
                worker_selection: selection.as_ref(),
                placement: &plan,
                replayed_chain: ReplayedIncidentChain::default(),
                now_unix_ms: now,
            })
        };

        assert_eq!(SystemPosture::at(&full, now), SystemPosture::LocalOnly);
        let hint = no_automatic_capacity_hint(&full.workers);
        assert_eq!(hint.reason_code, "workers_pinned_only");
        assert!(hint.suggested_action.contains("rch admit --worker"));
        let (report, evidence) = assess(&full, &pin, &selected);
        assert!(report.remote_ready && report.invariant_holds());
        assert_eq!(report.split.command_admissible_workers, 1);
        assert_eq!(
            evidence.pool_readiness_reason.as_deref(),
            Some("no_workers_available")
        );

        let other = [rch_common::WorkerId::new("other")];
        let multiple = [pin[0].clone(), other[0].clone()];
        assert!(!assess(&full, &other, &selected).0.remote_ready);
        assert!(!assess(&full, &multiple, &selected).0.remote_ready);
        let refused = Some(test_selection_with_diags(
            None,
            SelectionReason::AllWorkersBusy,
            vec![bench_diag(D::Deny)],
        ));
        assert!(!assess(&full, &pin, &refused).0.remote_ready);

        let reject = |conflict: &str, change: &dyn Fn(&mut DaemonFullStatusResponse)| {
            let mut bad = full.clone();
            change(&mut bad);
            let (report, _) = assess(&bad, &pin, &selected);
            assert!(!report.remote_ready, "{conflict}");
            assert_eq!(report.split.command_admissible_workers, 0, "{conflict}");
        };
        reject("endpoint", &|s| s.workers[0].host = "old.internal".into());
        reject("probe", &|s| s.workers[0].probe_times = None);
        reject("failed probe", &|s| {
            let times = s.workers[0].probe_times.as_mut().unwrap();
            times.last_probe_unix_ms = Some(1_700_000_050_000);
        });
        reject("circuit", &|s| s.workers[0].circuit_state = "open".into());
        reject("pressure", &|s| {
            s.workers[0].pressure_state = Some("critical".into());
        });
        reject("busy", &|s| s.workers[0].used_slots = 4);
        reject("stale", &|s| {
            s.readiness = Some(PoolReadiness::observe(&gate, 0, 0, now - 31_000));
        });
        reject("missing", &|s| s.readiness = None);
        reject("inconsistent", &|s| s.daemon.slots_available = 1);
        reject("maintenance", &|s| {
            let closed = crate::status_types::admission_test_snapshot(true);
            s.readiness = Some(PoolReadiness::observe(&closed, 0, 0, now));
            s.admission = Some(closed);
        });

        // An allowed peer cannot vouch for a contradictory selected worker.
        full.daemon.workers_total = 2;
        full.daemon.workers_healthy = 1;
        full.daemon.slots_total = 8;
        full.daemon.slots_available = 4;
        full.readiness = Some(PoolReadiness::observe(&gate, 1, 4, now));
        full.workers
            .push(mk_worker_status("other", "healthy", "closed", 4, 1.0));
        let other_allowed = test_worker_diag("other", "healthy", D::Allow, "healthy", &[]);
        let mixed = Some(test_selection_with_diags(
            Some("bench"),
            SelectionReason::Success,
            vec![bench_diag(D::Allow), other_allowed.clone()],
        ));
        let (report, _) = assess(&full, &pin, &mixed);
        assert!(report.remote_ready);
        assert_eq!(report.split.command_admissible_workers, 1);
        let conflict = Some(test_selection_with_diags(
            Some("bench"),
            SelectionReason::Success,
            vec![bench_diag(D::Deny), other_allowed],
        ));
        let (report, _) = assess(&full, &pin, &conflict);
        assert!(!report.remote_ready);
        assert_eq!(report.split.command_admissible_workers, 0);
        let duplicate = Some(test_selection_with_diags(
            Some("bench"),
            SelectionReason::Success,
            vec![bench_diag(D::Allow), bench_diag(D::Deny)],
        ));
        assert!(!assess(&full, &pin, &duplicate).0.remote_ready);
    }

    #[test]
    fn diagnose_ownership_links_require_exact_lease_evidence_inside_the_visible_window() {
        let wrapper = rch_common::job_identity::new_local_wrapper_id();
        let fingerprint = crate::hook::lease_command_fingerprint("cargo build --locked");
        let event = rch_common::IncidentEvent::new(
            rch_common::IncidentEventType::WorkerLifecycle,
            rch_common::IncidentReasonCode::QueueAmbiguity,
            rch_common::IncidentSource::Hook,
            "app",
            &fingerprint,
            rch_common::SelectedMode::Remote,
            false,
            1,
        )
        .with_worker_id("worker-a")
        .with_detail("local_wrapper_id", &wrapper)
        .with_detail("build_id", i64::MAX.to_string())
        .with_detail("reason", "daemon_release_unconfirmed")
        .with_detail("reported_refusal", "disk_admission_refused");
        let replay = |events: &[rch_common::IncidentEvent]| {
            replay_diagnose_incident_chain(
                events,
                0,
                &["app".to_owned(), "legacy".to_owned()],
                &["cargo build".to_owned()],
                Some(("app", &fingerprint)),
            )
        };
        let mut alias = event.clone();
        alias.project_id = "legacy".to_owned();
        let mut redacted = event.clone();
        redacted.command_fingerprint = "cargo build".to_owned();
        let chain = replay(&[alias, redacted, event.clone()]);
        assert_eq!(chain.entries.len(), 3);
        assert_eq!(chain.ownership.len(), 1);
        let incident = &chain.ownership[0];
        assert_eq!(incident.remote_build_id, i64::MAX.to_string());
        assert_eq!(
            incident.reason,
            OwnershipIncidentReason::DaemonReleaseUnconfirmed
        );
        assert_eq!(
            incident.reported_refusal,
            Some(ReportedAdmissionRefusal::Disk)
        );

        let mut events = vec![event.clone()];
        for ts in 2..=17 {
            events.push(test_incident(
                rch_common::IncidentReasonCode::LocalFallback,
                "app",
                "cargo build",
                ts,
            ));
        }
        let rolled = replay(&events);
        assert!(rolled.truncated && rolled.ownership.is_empty());
        let unknown_report = event
            .clone()
            .with_detail("reported_refusal", "private-worker-output");
        assert_eq!(
            ownership_incident(&unknown_report)
                .unwrap()
                .reported_refusal,
            None
        );
        for (field, invalid) in [
            ("reason", "cpu_admission_refused"),
            ("build_id", "0"),
            ("build_id", "-1"),
            ("build_id", "01"),
            ("build_id", "9223372036854775808"),
            ("build_id", "18446744073709551616"),
            ("local_wrapper_id", "rchw-../foreign"),
            (
                "local_wrapper_id",
                "rchw-2251438F-1B4E-4F44-942E-C9F81FA55DC0",
            ),
        ] {
            let invalid_event = event.clone().with_detail(field, invalid);
            assert!(
                ownership_incident(&invalid_event).is_none(),
                "{field}={invalid}"
            );
        }
        let mut other = event.clone();
        other.source = rch_common::IncidentSource::Daemon;
        let mut unrelated = event.clone();
        unrelated.event_type = rch_common::IncidentEventType::Selection;
        let mut fallback = event.clone();
        fallback.local_fallback_allowed = true;
        for invalid in [
            other,
            unrelated,
            fallback,
            event.with_worker_id("worker\nbad"),
        ] {
            assert!(ownership_incident(&invalid).is_none());
        }
    }

    #[test]
    fn diagnose_incident_chain_filters_ambiguous_foreign_and_bounds_rollover() {
        let mut events = vec![
            // Ambiguous identities must be excluded and counted
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "",
                "cargo build",
                9_999_999_999,
            ),
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "unknown",
                "cargo build",
                9_999_999_998,
            ),
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "proj-a",
                "",
                9_999_999_997,
            ),
            // Foreign project / different command must never be misattributed
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "proj-b",
                "cargo build",
                9_999_999_996,
            ),
            test_incident(
                rch_common::IncidentReasonCode::ArtifactMiss,
                "proj-a",
                "cargo test",
                9_999_999_995,
            ),
        ];
        // Add 20 matching events out of order to verify sorting + bounded rollover
        for i in (0u64..20).rev() {
            let code = if i == 19 {
                rch_common::IncidentReasonCode::ArtifactMiss
            } else {
                rch_common::IncidentReasonCode::LocalFallback
            };
            events.push(test_incident(
                code,
                "proj-a",
                "cargo build",
                1_700_000_000_000 + i * 1_000,
            ));
        }

        let chain = replay_diagnose_incident_chain(
            &events,
            2,
            &["proj-a".to_string()],
            &["cargo build".to_string()],
            None,
        );
        assert_eq!(chain.ambiguous_skipped, 3);
        assert_eq!(chain.skipped_lines, 2);
        assert_eq!(chain.total_matched, 20);
        assert!(chain.truncated);
        assert_eq!(chain.entries.len(), MAX_DIAGNOSE_INCIDENT_CHAIN);
        // Oldest-first within the newest 16 entries (indices 4..=19)
        assert_eq!(
            chain.entries.first().unwrap().occurred_at_unix_ms,
            1_700_000_004_000
        );
        assert_eq!(
            chain.entries.last().unwrap().occurred_at_unix_ms,
            1_700_000_019_000
        );
        assert_eq!(
            chain.entries.last().unwrap().reason_code,
            rch_common::IncidentReasonCode::ArtifactMiss
        );
    }
}
