//! Worker management commands.
//!
//! This module contains commands for listing, probing, benchmarking, and managing
//! the worker fleet.

#[cfg(not(unix))]
use crate::error::PlatformError;
use anyhow::{Context, Result};
use rch_common::{
    ApiError, ApiResponse, ErrorCode, RequiredRuntime, WorkerCapabilities, WorkerConfig,
    classify_command_detailed,
};
#[cfg(unix)]
use rch_common::{SshClient, SshOptions};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::source_topology_probe;
#[cfg(any(unix, test))]
use crate::source_topology_probe::{SourceTopologyOutcome, SourceTopologyProbe};
use crate::status_types::{
    DaemonFullStatusResponse, SpeedScoreListResponseFromApi, SpeedScoreResponseFromApi,
    SpeedScoreViewFromApi, WorkerCapabilitiesFromApi, WorkerCapabilitiesRefreshFromApi,
    WorkerCapabilitiesResponseFromApi, WorkerStatusFromApi, extract_json_body,
};
use crate::ui::context::OutputContext;
use crate::ui::progress::MultiProgressManager;
use crate::ui::theme::{StatusIndicator, Theme};
use tracing::debug;

use super::helpers::{
    classify_ssh_error, configured_socket_path, format_ssh_report, indent_lines,
    major_version_mismatch, runtime_label, rust_version_mismatch, send_daemon_command,
    ssh_error_code, urlencoding_encode,
};
use super::helpers::{config_dir, load_workers_from_config};
#[cfg(any(unix, test))]
use super::types::{DisableReviewOutcome, WorkerDisableReview};
use super::types::{
    DisabledWorkerCheck, WorkerActionResponse, WorkerBenchmarkResult, WorkerDiskInfo, WorkerInfo,
    WorkerProbeResult, WorkerProbeSummary, WorkersCapabilitiesReport, WorkersListResponse,
    WorkersProbeResponse,
};
#[cfg(unix)]
use super::types::{WorkerPolicy, WorkerPolicyReport};

use crate::hook::required_runtime_for_kind;
use crate::toolchain::{detect_declared_components, detect_toolchain};

// =============================================================================
// Workers-Specific Helper Functions
// =============================================================================

pub(super) fn has_any_capabilities(capabilities: &WorkerCapabilities) -> bool {
    capabilities.rustc_version.is_some()
        || !capabilities.rustup_toolchains.is_empty()
        || !capabilities.rustup_components.is_empty()
        || capabilities.bun_version.is_some()
        || capabilities.node_version.is_some()
        || capabilities.npm_version.is_some()
        || !capabilities.tools_present.is_empty()
        || !capabilities.tools_absent.is_empty()
        || !capabilities.tools_pending.is_empty()
}

/// Operator-declared named tools, rendered as verified/failed/pending (bd-ceewf).
///
/// Keep unfinished probes visible without describing them as failed or never
/// declared. Conflicting snapshots use the same conservative precedence as
/// admission, so a pending or failed tool is never displayed as verified.
fn format_named_tool_matrix(capabilities: &WorkerCapabilities) -> String {
    if capabilities.tools_present.is_empty()
        && capabilities.tools_absent.is_empty()
        && capabilities.tools_pending.is_empty()
    {
        return "none declared".to_string();
    }
    let present = capabilities
        .tools_present
        .iter()
        .filter(|tool| {
            !capabilities.tools_pending.contains(*tool)
                && !capabilities.tools_absent.contains(*tool)
        })
        .map(String::as_str)
        .collect::<Vec<_>>();
    let absent = capabilities
        .tools_absent
        .iter()
        .filter(|tool| !capabilities.tools_pending.contains(*tool))
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut parts = Vec::new();
    if !present.is_empty() {
        parts.push(format!("verified: {}", present.join(", ")));
    }
    if !absent.is_empty() {
        parts.push(format!("failed: {}", absent.join(", ")));
    }
    if !capabilities.tools_pending.is_empty() {
        parts.push(format!(
            "pending: {}",
            capabilities.tools_pending.join(", ")
        ));
    }
    parts.join("; ")
}

#[cfg(unix)]
fn worker_capabilities_command(worker: &WorkerConfig) -> Result<String> {
    let staging = rch_common::capability_probe::capability_staging_argument(worker)
        .map_err(anyhow::Error::msg)?;
    Ok(format!(
        "{}\nrch_wkr_locate || {{ echo RCH_WKR_NOT_INSTALLED >&2; exit 127; }}\n\
         exec \"$RCH_WKR\" capabilities{staging}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL
    ))
}

#[cfg(unix)]
async fn probe_connected_worker_capabilities(
    client: &SshClient,
    worker: &WorkerConfig,
) -> Result<WorkerCapabilities> {
    let output = client
        .execute(&worker_capabilities_command(worker)?)
        .await
        .context("worker capability command failed")?;
    if !output.success() {
        anyhow::bail!(
            "worker capability command exited {}: {}",
            output.exit_code,
            output.stderr.trim()
        );
    }
    parse_worker_capabilities(worker, &output.stdout)
}

#[cfg(any(unix, test))]
fn parse_worker_capabilities(worker: &WorkerConfig, stdout: &str) -> Result<WorkerCapabilities> {
    let mut capabilities: WorkerCapabilities =
        serde_json::from_str(stdout).context("worker capability JSON was invalid")?;
    capabilities.bind_staging_disk(worker.remote_base.as_deref());
    Ok(capabilities)
}

#[cfg(any(unix, test))]
fn probe_readiness(
    capability_error: Option<&str>,
    missing_components: &[String],
    declared_toolchain: Option<&str>,
    topology: &SourceTopologyProbe,
) -> (String, Option<String>, Option<String>) {
    if topology.outcome.is_defect() || topology.outcome == SourceTopologyOutcome::Unavailable {
        let status = if topology.outcome.is_defect() {
            "topology_incompatible"
        } else {
            "topology_unknown"
        };
        return (
            status.to_string(),
            Some(topology.describe()),
            Some(ErrorCode::WorkerHealthCheckFailed.code_string()),
        );
    }
    if let Some(error) = capability_error {
        (
            "capability_unknown".to_string(),
            Some(error.to_string()),
            Some(ErrorCode::WorkerMissingToolchain.code_string()),
        )
    } else if !missing_components.is_empty() {
        let toolchain = declared_toolchain.unwrap_or("<unknown>");
        (
            "capability_missing".to_string(),
            Some(format!(
                "missing rustup component(s) for {toolchain}: {}",
                missing_components.join(", ")
            )),
            Some(ErrorCode::WorkerMissingToolchain.code_string()),
        )
    } else {
        ("ok".to_string(), None, None)
    }
}

fn missing_declared_components(
    capabilities: &WorkerCapabilities,
    toolchain: Option<&str>,
    declared_components: &[String],
) -> Vec<String> {
    let Some(toolchain) = toolchain else {
        return declared_components.to_vec();
    };
    declared_components
        .iter()
        .filter(|component| !capabilities.has_rustup_component(toolchain, component))
        .cloned()
        .collect()
}

fn format_rustup_component_matrix(capabilities: &WorkerCapabilities) -> String {
    if capabilities.rustup_components.is_empty() {
        "unknown".to_string()
    } else {
        capabilities.rustup_components.join(", ")
    }
}

/// Probe local runtime capabilities by running version commands in parallel.
/// Uses tokio async to spawn all 4 version checks concurrently, reducing total
/// latency from ~200ms (sequential) to ~50ms (parallel).
pub(super) async fn probe_local_capabilities() -> WorkerCapabilities {
    fn rustc_version_command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("rustc");
        command.arg("--version");
        command
    }

    fn bun_version_command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("bun");
        command.arg("--version");
        command
    }

    fn node_version_command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("node");
        command.arg("--version");
        command
    }

    fn npm_version_command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("npm");
        command.arg("--version");
        command
    }

    async fn run_version(mut command: tokio::process::Command) -> Option<String> {
        let output = command.output().await.ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    // Run all version checks in parallel
    let (rustc, bun, node, npm) = tokio::join!(
        run_version(rustc_version_command()),
        run_version(bun_version_command()),
        run_version(node_version_command()),
        run_version(npm_version_command()),
    );

    let mut caps = WorkerCapabilities::new();
    caps.rustc_version = rustc;
    caps.bun_version = bun;
    caps.node_version = node;
    caps.npm_version = npm;
    caps
}

pub(super) fn collect_local_capability_warnings(
    workers: &[WorkerCapabilitiesFromApi],
    local: &WorkerCapabilities,
) -> Vec<String> {
    let mut warnings = Vec::new();

    if let Some(local_rust) = local.rustc_version.as_ref() {
        let missing: Vec<String> = workers
            .iter()
            .filter(|worker| !worker.capabilities.has_rust())
            .map(|worker| worker.id.clone())
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "Workers missing Rust runtime (local: {}): {}",
                local_rust,
                missing.join(", ")
            ));
        }

        let mismatched: Vec<String> = workers
            .iter()
            .filter_map(|worker| {
                let remote = worker.capabilities.rustc_version.as_ref()?;
                if rust_version_mismatch(local_rust, remote) {
                    Some(format!("{} ({})", worker.id, remote))
                } else {
                    None
                }
            })
            .collect();
        if !mismatched.is_empty() {
            warnings.push(format!(
                "Rust version mismatch vs local {}: {}",
                local_rust,
                mismatched.join(", ")
            ));
        }
    }

    if let Some(local_bun) = local.bun_version.as_ref() {
        let missing: Vec<String> = workers
            .iter()
            .filter(|worker| !worker.capabilities.has_bun())
            .map(|worker| worker.id.clone())
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "Workers missing Bun runtime (local: {}): {}",
                local_bun,
                missing.join(", ")
            ));
        }

        let mismatched: Vec<String> = workers
            .iter()
            .filter_map(|worker| {
                let remote = worker.capabilities.bun_version.as_ref()?;
                if major_version_mismatch(local_bun, remote) {
                    Some(format!("{} ({})", worker.id, remote))
                } else {
                    None
                }
            })
            .collect();
        if !mismatched.is_empty() {
            warnings.push(format!(
                "Bun major version mismatch vs local {}: {}",
                local_bun,
                mismatched.join(", ")
            ));
        }
    }

    if let Some(local_node) = local.node_version.as_ref() {
        let missing: Vec<String> = workers
            .iter()
            .filter(|worker| !worker.capabilities.has_node())
            .map(|worker| worker.id.clone())
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "Workers missing Node runtime (local: {}): {}",
                local_node,
                missing.join(", ")
            ));
        }

        let mismatched: Vec<String> = workers
            .iter()
            .filter_map(|worker| {
                let remote = worker.capabilities.node_version.as_ref()?;
                if major_version_mismatch(local_node, remote) {
                    Some(format!("{} ({})", worker.id, remote))
                } else {
                    None
                }
            })
            .collect();
        if !mismatched.is_empty() {
            warnings.push(format!(
                "Node major version mismatch vs local {}: {}",
                local_node,
                mismatched.join(", ")
            ));
        }
    }

    if let Some(local_npm) = local.npm_version.as_ref() {
        let missing: Vec<String> = workers
            .iter()
            .filter(|worker| worker.capabilities.npm_version.is_none())
            .map(|worker| worker.id.clone())
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "Workers missing npm runtime (local: {}): {}",
                local_npm,
                missing.join(", ")
            ));
        }

        let mismatched: Vec<String> = workers
            .iter()
            .filter_map(|worker| {
                let remote = worker.capabilities.npm_version.as_ref()?;
                if major_version_mismatch(local_npm, remote) {
                    Some(format!("{} ({})", worker.id, remote))
                } else {
                    None
                }
            })
            .collect();
        if !mismatched.is_empty() {
            warnings.push(format!(
                "npm major version mismatch vs local {}: {}",
                local_npm,
                mismatched.join(", ")
            ));
        }
    }

    warnings
}

pub(super) fn collect_refresh_warnings(workers: &[WorkerCapabilitiesFromApi]) -> Vec<String> {
    workers
        .iter()
        .filter_map(|worker| {
            let refresh = worker.refresh.as_ref()?;
            if !refresh.attempted || refresh.live {
                return None;
            }
            let detail = refresh
                .message
                .as_deref()
                .unwrap_or("daemon returned cached capability snapshot");
            Some(format!(
                "Worker {} capabilities are cached after refresh attempt: {}",
                worker.id, detail
            ))
        })
        .collect()
}

fn source_topology_warnings(
    worker_id: &str,
    mismatches: &[rch_common::SourceTopologyMismatch],
) -> Vec<String> {
    mismatches
        .iter()
        .map(|mismatch| {
            let hint = crate::status_types::source_topology_remediation(worker_id, mismatch);
            format!("{}; {}", hint.message, hint.suggested_action)
        })
        .collect()
}

fn workers_list_verbose_enabled(ctx: &OutputContext) -> bool {
    ctx.is_verbose() && !ctx.is_json()
}

async fn query_worker_disk_status() -> Option<DaemonFullStatusResponse> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(1),
        send_daemon_command("GET /status\n"),
    )
    .await
    {
        Ok(Ok(response)) => {
            extract_json_body(&response).and_then(|json| serde_json::from_str(json).ok())
        }
        Ok(Err(_)) | Err(_) => None,
    }
}

fn review_time_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

// A reload can leave a familiar ID pointing at a different host or account.
fn same_worker_endpoint(worker: &WorkerConfig, live: &WorkerStatusFromApi) -> bool {
    live.id == worker.id.as_str() && live.host == worker.host && live.user == worker.user
}

fn matching_worker_status<'a>(
    worker: &WorkerConfig,
    status: Option<&'a DaemonFullStatusResponse>,
) -> Option<&'a WorkerStatusFromApi> {
    status?
        .workers
        .iter()
        .find(|live| same_worker_endpoint(worker, live))
}

#[cfg(any(unix, test))]
fn validate_disable_review(
    check: Option<DisabledWorkerCheck>,
    min_free_gib: Option<f64>,
) -> Result<()> {
    match (check, min_free_gib) {
        (Some(DisabledWorkerCheck::Disk), Some(minimum))
            if minimum.is_finite() && minimum > 0.0 =>
        {
            Ok(())
        }
        (Some(DisabledWorkerCheck::Disk), _) => {
            anyhow::bail!("--verify-disabled disk requires a finite positive --min-free-gib")
        }
        (_, Some(_)) => anyhow::bail!("--min-free-gib requires --verify-disabled disk"),
        (_, None) => Ok(()),
    }
}

/// The operator selects the criterion. Free-form reason text never chooses a
/// probe or grants permission to change administrative intent.
#[cfg(any(unix, test))]
fn evaluate_disable_condition(
    check: DisabledWorkerCheck,
    min_free_gib: Option<f64>,
    result: &WorkerProbeResult,
) -> (DisableReviewOutcome, String) {
    use DisableReviewOutcome::{ConditionCleared, ConditionPresent, Unknown};
    if check == DisabledWorkerCheck::Connectivity {
        return if result.latency_ms.is_some() {
            (
                ConditionCleared,
                "SSH and the worker health command answered this probe".into(),
            )
        } else {
            (
                ConditionPresent,
                "this probe did not establish working SSH and worker health".into(),
            )
        };
    }
    let Some(capabilities) = result
        .capabilities
        .as_ref()
        .filter(|_| result.latency_ms.is_some())
    else {
        return (
            Unknown,
            "no fresh worker capability result; cached daemon evidence is not used".into(),
        );
    };
    match check {
        DisabledWorkerCheck::Connectivity => unreachable!("handled above"),
        DisabledWorkerCheck::CpuV3 => match capabilities.cpu_microarch_level {
            Some(1 | 2) => (
                ConditionPresent,
                "fresh CPU evidence does not satisfy x86-64-v3".into(),
            ),
            Some(level @ (3 | 4)) => (
                ConditionCleared,
                format!(
                    "fresh CPU evidence satisfies x86-64-v{level}; this does not diagnose every possible SIGILL cause"
                ),
            ),
            _ => (
                Unknown,
                "x86-64 baseline is unknown or unsupported; no CPU capability conclusion".into(),
            ),
        },
        DisabledWorkerCheck::Disk => {
            let Some(minimum) = min_free_gib.filter(|value| value.is_finite() && *value > 0.0)
            else {
                return (
                    Unknown,
                    "disk verification has no valid free-space requirement".into(),
                );
            };
            let mounts = [
                (
                    "tightest filesystem",
                    capabilities.disk_free_gb,
                    capabilities.disk_total_gb,
                ),
                (
                    "build filesystem",
                    capabilities.build_disk_free_gb,
                    capabilities.build_disk_total_gb,
                ),
                (
                    "temporary filesystem",
                    capabilities.tmp_disk_free_gb,
                    capabilities.tmp_disk_total_gb,
                ),
            ];
            let mut missing = Vec::new();
            for (name, free, total) in mounts {
                match free.zip(total).filter(|(free, total)| {
                    free.is_finite()
                        && total.is_finite()
                        && *free >= 0.0
                        && *total > 0.0
                        && free <= total
                }) {
                    Some((free, _)) if free < minimum => {
                        return (
                            ConditionPresent,
                            format!(
                                "{name} has {free:.2} GiB free, below the requested {minimum:.2} GiB"
                            ),
                        );
                    }
                    Some(_) => {}
                    None => missing.push(name),
                }
            }
            // Staging is independent of both the project and temporary mounts.
            // A missing or mismatched reply retains an unmeasured requested root.
            if let Some(staging) = &capabilities.staging_disk {
                match staging.measured_gb() {
                    Some((free, _)) if free < minimum => {
                        return (
                            ConditionPresent,
                            format!(
                                "staging filesystem for {:?} has {free:.2} GiB free, below the requested {minimum:.2} GiB",
                                staging.root
                            ),
                        );
                    }
                    Some(_) => {}
                    None => missing.push("configured staging filesystem"),
                }
            }
            if missing.is_empty() {
                (
                    ConditionCleared,
                    format!(
                        "all required fresh filesystem measurements meet {minimum:.2} GiB; this is not admission for an unbudgeted build"
                    ),
                )
            } else {
                (
                    Unknown,
                    format!(
                        "fresh measurements missing or invalid for {}; cached pressure is not substituted",
                        missing.join(", ")
                    ),
                )
            }
        }
    }
}

#[cfg(any(unix, test))]
fn attach_disable_review(
    worker: &WorkerConfig,
    before: Option<&WorkerStatusFromApi>,
    after: Option<&WorkerStatusFromApi>,
    check: Option<DisabledWorkerCheck>,
    min_free_gib: Option<f64>,
    result: &mut WorkerProbeResult,
    now_unix_ms: u64,
) {
    let same_endpoint = |live: &&WorkerStatusFromApi| same_worker_endpoint(worker, live);
    let before = before.filter(same_endpoint);
    let after = after.filter(same_endpoint);
    result.admin_disable_status_known = after.is_some_and(|live| {
        live.admin_disable
            .as_ref()
            .is_some_and(|record| record.worker_id == live.id)
            || (live.admin_disable.is_none()
                && matches!(
                    live.status.as_str(),
                    "healthy" | "degraded" | "unreachable" | "draining" | "drained" | "pinned_only"
                ))
    });
    // Keep an older hold visible when the current daemon snapshot is unavailable
    // or incomplete, but mark its currency unknown. A successful SSH probe cannot
    // silently erase it. An affirmative current no-hold snapshot clears history.
    result.admin_disable = after
        .and_then(|live| {
            live.admin_disable
                .as_ref()
                .filter(|record| record.worker_id == live.id)
                .cloned()
        })
        .or_else(|| {
            if result.admin_disable_status_known {
                None
            } else {
                before.and_then(|live| {
                    live.admin_disable
                        .as_ref()
                        .filter(|record| record.worker_id == live.id)
                        .cloned()
                })
            }
        });
    if matches!(result.status.as_str(), "ok" | "healthy")
        && after.is_some_and(|live| {
            live.status == "disabled"
                || live
                    .admin_disable
                    .as_ref()
                    .is_some_and(|record| record.worker_id == live.id)
        })
    {
        // Older daemons can report the hold without its durable record. Keep
        // that worker out of the healthy count even though its review is unknown.
        result.status = "disabled".to_owned();
    } else if matches!(result.status.as_str(), "ok" | "healthy")
        && !result.admin_disable_status_known
    {
        result.status = "administrative_state_unknown".to_owned();
    }
    let Some(check) = check else { return };
    let (outcome, detail) = if !result.admin_disable_status_known {
        (
            DisableReviewOutcome::Unknown,
            "current administrative state is unavailable or inconsistent; no enable recommendation"
                .into(),
        )
    } else if before.map(|live| &live.admin_disable) != after.map(|live| &live.admin_disable) {
        (DisableReviewOutcome::Unknown, "administrative intent changed or was unavailable during the probe; repeat the explicit review".into())
    } else if result.admin_disable.is_none() {
        (
            DisableReviewOutcome::NotDisabled,
            "the matching current daemon snapshot has no administrative hold".into(),
        )
    } else {
        evaluate_disable_condition(check, min_free_gib, result)
    };
    result.disable_review = Some(WorkerDisableReview {
        check,
        outcome,
        reviewed_unix_ms: now_unix_ms,
        min_free_gib,
        detail,
    });
}

fn valid_disk_free(value: Option<f64>) -> Option<f64> {
    value.filter(|value| value.is_finite() && *value >= 0.0)
}

fn disk_info_from_daemon(worker: Option<&WorkerStatusFromApi>) -> WorkerDiskInfo {
    let Some(worker) = worker else {
        return WorkerDiskInfo::default();
    };
    let disk_free_gb = valid_disk_free(worker.pressure_disk_free_gb);
    let disk_free_ratio = worker
        .pressure_disk_free_ratio
        .filter(|ratio| ratio.is_finite() && (0.0..=1.0).contains(ratio));
    WorkerDiskInfo {
        disk_free_gb,
        disk_free_ratio,
        build_disk_free_gb: valid_disk_free(worker.pressure_build_disk_free_gb),
        disk_measurement_source: (disk_free_gb.is_some() || disk_free_ratio.is_some())
            .then_some("daemon"),
        disk_pressure_state: worker.pressure_state.clone(),
        disk_pressure_reason: worker.pressure_reason_code.clone(),
        pressure_mounts_v1: worker.pressure_mounts_v1.clone(),
        disk_pressure_source: worker.pressure_state.as_ref().map(|_| "daemon"),
    }
}

#[cfg(any(unix, test))]
fn disk_info_from_probe(
    capabilities: Option<&WorkerCapabilities>,
    daemon_worker: Option<&WorkerStatusFromApi>,
) -> WorkerDiskInfo {
    let mut disk = disk_info_from_daemon(daemon_worker);
    // Fresh probe failure/missing telemetry stays unknown; cached measurements
    // must not masquerade as the result of this probe.
    disk.disk_free_gb = capabilities.and_then(|caps| valid_disk_free(caps.disk_free_gb));
    disk.disk_free_ratio = capabilities.and_then(|caps| {
        let free = disk.disk_free_gb?;
        let total = caps
            .disk_total_gb
            .filter(|total| total.is_finite() && *total > 0.0)?;
        (free <= total).then_some(free / total)
    });
    disk.build_disk_free_gb = capabilities
        .filter(|caps| caps.build_disk_free_gb.is_some())
        .and_then(|caps| valid_disk_free(caps.build_disk_gb().0));
    // Pressure and its cause are cached, but never attach a cached mount
    // identity to a fresh or unavailable reading.
    disk.pressure_mounts_v1.tightest = capabilities
        .and_then(WorkerCapabilities::tightest_disk_mount)
        .cloned()
        .map(Box::new);
    disk.pressure_mounts_v1.build = capabilities
        .filter(|_| disk.build_disk_free_gb.is_some())
        .and_then(WorkerCapabilities::build_disk_mount)
        .cloned()
        .map(Box::new);
    disk.disk_measurement_source = disk.disk_free_gb.map(|_| "probe");
    disk
}

fn format_worker_disk(disk: &WorkerDiskInfo) -> String {
    let free = disk.disk_free_gb.map_or_else(
        || "unknown".to_string(),
        |free| format!("{free:.1} GiB free"),
    );
    let ratio = disk.disk_free_ratio.map_or_else(
        || "unknown free %".to_string(),
        |ratio| format!("{:.1}% free", ratio * 100.0),
    );
    let measurement_source = disk.disk_measurement_source.unwrap_or("unknown source");
    let mounts = &disk.pressure_mounts_v1;
    let location = |mount: Option<&rch_common::types::DiskMount>| {
        mount.map_or_else(String::new, |mount| format!(" on {mount}"))
    };
    let measured = location(mounts.tightest.as_deref());
    // Slots are sized from the build disk (GH #78). Show it when it is not
    // the mount already printed, e.g. a small tmpfs /tmp is the tightest.
    let build = disk
        .build_disk_free_gb
        .filter(|build| {
            (mounts.build.is_some() && mounts.build != mounts.tightest)
                || disk
                    .disk_free_gb
                    .is_none_or(|free| (build - free).abs() >= 0.05)
        })
        .map_or_else(String::new, |build| {
            format!(
                "; build disk: {build:.1} GiB free{}",
                location(mounts.build.as_deref())
            )
        });
    let pressure = match disk.disk_pressure_state.as_deref() {
        Some("warning") => "WARNING",
        Some("critical") => "CRITICAL",
        Some("telemetry_gap") | None => "unknown",
        Some(state) => state,
    };
    let pressure_source = disk
        .disk_pressure_source
        .map_or_else(String::new, |source| format!(" (cached {source})"));
    let trigger = location(mounts.trigger.as_deref());
    format!(
        "Disk: {free}{measured} ({ratio}, {measurement_source}){build}; pressure: {pressure}{trigger}{pressure_source}"
    )
}

/// Enrich both output formats from the same endpoint. Without a match, keep
/// the configured ceiling and omit live readings, including ID-only scores.
fn worker_info_with_status(
    worker: &WorkerConfig,
    daemon_status: Option<&DaemonFullStatusResponse>,
    speedscores: Option<&SpeedScoreListResponseFromApi>,
) -> WorkerInfo {
    let mut info = WorkerInfo::from(worker);
    let Some(live) = matching_worker_status(worker, daemon_status) else {
        return info;
    };
    info.total_slots = live.total_slots;
    info.disk = disk_info_from_daemon(Some(live));
    info.source_topology_mismatches = live.source_topology_mismatches.clone();
    info.admin_disable = live
        .admin_disable
        .as_ref()
        .filter(|record| record.worker_id == live.id)
        .cloned();
    info.speedscore = speedscores
        .and_then(|scores| {
            scores
                .workers
                .iter()
                .find(|entry| entry.worker_id == live.id)
        })
        .and_then(|entry| entry.speedscore.as_ref())
        .map(|score| score.total);
    info
}

fn render_worker_verbose_lines(
    worker: &WorkerConfig,
    daemon_status: Option<&DaemonFullStatusResponse>,
    style: &Theme,
) -> Vec<String> {
    let mut lines = Vec::new();

    if daemon_status.is_some() {
        if let Some(worker_status) = matching_worker_status(worker, daemon_status) {
            let circuit_display = match worker_status.circuit_state.as_str() {
                "closed" => style.success("Closed"),
                "half_open" => style.warning("HalfOpen"),
                "open" => style.error("Open"),
                other => style.muted(other),
            };
            lines.push(format!(
                "    {} {} {}",
                style.key("Circuit"),
                style.muted(":"),
                circuit_display
            ));

            let slots_display = if worker_status.used_slots > 0 {
                style.warning(&format!(
                    "{}/{}",
                    worker_status.used_slots, worker_status.total_slots
                ))
            } else {
                style.success(&format!(
                    "{}/{}",
                    worker_status.used_slots, worker_status.total_slots
                ))
            };
            lines.push(format!(
                "    {} {} {}",
                style.key("In Use"),
                style.muted(":"),
                slots_display
            ));

            let status_display = match worker_status.status.as_str() {
                "healthy" => style.success("Healthy"),
                "degraded" => style.warning("Degraded"),
                "unreachable" => style.error("Unreachable"),
                "draining" => style.warning("Draining"),
                "drained" => style.info("Drained"),
                "pinned_only" => style.info("Pinned only"),
                "disabled" => style.muted("Disabled"),
                other => style.muted(other),
            };
            lines.push(format!(
                "    {} {} {}",
                style.key("Status"),
                style.muted(":"),
                status_display
            ));

            if let Some(ref last_error) = worker_status.last_error {
                lines.push(format!(
                    "    {} {} {}",
                    style.key("LastErr"),
                    style.muted(":"),
                    style.error(last_error)
                ));
            }

            if let Some(recovery_secs) = worker_status.recovery_in_secs {
                lines.push(format!(
                    "    {} {} {}s",
                    style.key("Recover"),
                    style.muted(":"),
                    style.info(&recovery_secs.to_string())
                ));
            }
        } else {
            lines.push(format!(
                "    {} {}",
                style.muted("Live status:"),
                style.muted("(no matching worker endpoint in daemon)")
            ));
        }
    } else {
        lines.push(format!(
            "    {} {}",
            style.muted("Live status:"),
            style.muted("(daemon not running)")
        ));
    }

    lines.push(format!(
        "    {} {} {}",
        style.key("SSH Key"),
        style.muted(":"),
        style.muted(&worker.identity_file)
    ));

    lines
}

#[cfg(test)]
pub(super) fn summarize_capabilities(capabilities: &WorkerCapabilities) -> String {
    let mut parts = Vec::new();
    if let Some(rustc) = capabilities.rustc_version.as_ref() {
        parts.push(format!("rustc {}", rustc));
    }
    if let Some(bun) = capabilities.bun_version.as_ref() {
        parts.push(format!("bun {}", bun));
    }
    if let Some(node) = capabilities.node_version.as_ref() {
        parts.push(format!("node {}", node));
    }
    if let Some(npm) = capabilities.npm_version.as_ref() {
        parts.push(format!("npm {}", npm));
    }

    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join(", ")
    }
}

/// Query the daemon for worker capabilities.
pub(super) async fn query_workers_capabilities(
    refresh: bool,
    worker_id: Option<&str>,
) -> Result<WorkerCapabilitiesResponseFromApi> {
    let command = workers_capabilities_request(refresh, worker_id);
    let response = send_daemon_command(&command).await?;
    let json = extract_json_body(&response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    let capabilities: WorkerCapabilitiesResponseFromApi =
        serde_json::from_str(json).context("Failed to parse worker capabilities response")?;
    Ok(capabilities)
}

fn workers_capabilities_request(refresh: bool, worker_id: Option<&str>) -> String {
    let mut command = format!("GET /workers/capabilities?refresh={refresh}");
    if let Some(id) = worker_id {
        command.push_str("&worker=");
        command.push_str(&urlencoding_encode(id));
    }
    command.push('\n');
    command
}

/// A prelaunch pool change permits one retry on the original worker. Keep the
/// refresh on the same daemon and avoid probing unrelated workers. Only the
/// subsequent selection can establish whether the new disk budget fits.
#[cfg(unix)]
pub(crate) async fn refresh_cold_retry_capacity(
    socket: &Path,
    worker: &rch_common::WorkerId,
) -> Result<()> {
    let request = workers_capabilities_request(true, Some(worker.as_str()));
    super::send_daemon_command_to_socket(socket, &request).await?;
    Ok(())
}

/// A direct CLI probe never publishes its own observations into daemon state.
/// Only a fresh daemon-owned probe of its current worker may clear old verdicts.
/// Report that independent outcome without conflating it with build admission.
fn daemon_refresh_after_probe(
    worker: &WorkerConfig,
    response: Result<WorkerCapabilitiesResponseFromApi>,
) -> WorkerCapabilitiesRefreshFromApi {
    let failed = |message| WorkerCapabilitiesRefreshFromApi {
        attempted: true,
        live: false,
        source: "unverified".into(),
        message: Some(message),
    };
    let response = match response {
        Ok(response) => response,
        Err(error) => return failed(format!("daemon capability refresh failed: {error}")),
    };
    let Some(current) = response
        .workers
        .into_iter()
        .find(|current| current.id == worker.id.as_str())
    else {
        return failed("worker is absent from the daemon's current configuration".into());
    };
    if current.host != worker.host || current.user != worker.user {
        return failed("daemon refreshed a different worker endpoint; reload the configuration and probe again".into());
    }
    match current.refresh {
        Some(refresh) if refresh.attempted => refresh,
        _ => failed("daemon did not confirm a capability refresh".into()),
    }
}

/// Query the daemon for all worker SpeedScores.
async fn query_speedscore_list() -> Result<SpeedScoreListResponseFromApi> {
    let response = send_daemon_command("GET /speedscores\n").await?;
    let json = extract_json_body(&response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    let scores: SpeedScoreListResponseFromApi =
        serde_json::from_str(json).context("Failed to parse SpeedScore list response")?;
    Ok(scores)
}

// =============================================================================
// Workers Commands
// =============================================================================

/// List all configured workers.
pub async fn workers_list(show_speedscore: bool, ctx: &OutputContext) -> Result<()> {
    let workers = load_workers_from_config()?;
    let style = ctx.theme();

    // Fetch speedscores if requested
    let speedscores = if show_speedscore {
        query_speedscore_list().await.ok()
    } else {
        None
    };

    // Effective disk-limited capacity is live state, including in normal and
    // JSON output. Bound the query so an unavailable daemon cannot stall a list.
    let daemon_status = if workers.is_empty() {
        None
    } else {
        query_worker_disk_status().await
    };
    let worker_infos: Vec<WorkerInfo> = workers
        .iter()
        .map(|worker| worker_info_with_status(worker, daemon_status.as_ref(), speedscores.as_ref()))
        .collect();

    // JSON output mode
    if ctx.is_json() {
        let response = WorkersListResponse {
            count: workers.len(),
            workers: worker_infos,
        };
        ctx.json(&ApiResponse::ok("workers list", response))?;
        return Ok(());
    }

    if workers.is_empty() {
        let config_path = config_dir()
            .map(|d| d.join("workers.toml"))
            .unwrap_or_else(|| PathBuf::from("~/.config/rch/workers.toml"));
        println!("  {} No workers configured.", style.symbols.info);
        println!();
        println!(
            "  Create a workers config at: {}",
            style.value(&config_path.display().to_string())
        );
        println!();
        println!(
            "  Run {} to generate example configuration.",
            style.highlight("rch config init")
        );
        return Ok(());
    }

    println!("{}", style.format_header("Configured Workers"));
    println!();

    for (worker, info) in workers.iter().zip(&worker_infos) {
        println!(
            "  {} {} {}@{}",
            style.symbols.bullet_filled,
            style.highlight(worker.id.as_str()),
            style.muted(&worker.user),
            style.info(&worker.host)
        );

        // Base stats line
        let mut stats_line = format!(
            "    {} {} {}  {} {} {}",
            style.key("Slots"),
            style.muted(":"),
            style.value(&info.total_slots.to_string()),
            style.key("Priority"),
            style.muted(":"),
            style.value(&worker.priority.to_string())
        );

        // Add SpeedScore if available
        if let Some(score) = info.speedscore {
            let score_color = match score {
                x if x >= 75.0 => style.success(&format!("{:.0}", x)),
                x if x >= 45.0 => style.warning(&format!("{:.0}", x)),
                x => style.error(&format!("{:.0}", x)),
            };
            stats_line.push_str(&format!(
                "  {} {} {}",
                style.key("Score"),
                style.muted(":"),
                score_color
            ));
        }

        println!("{}", stats_line);
        println!("    {}", format_worker_disk(&info.disk));
        if let Some(cap) = info.max_build_growth_gib {
            println!("    Configured growth cap: {cap} GiB per build");
        }
        if let Some(disabled) = info.admin_disable.as_ref() {
            println!(
                "    {}",
                style.warning(&disabled.describe(review_time_unix_ms()))
            );
        }
        for warning in source_topology_warnings(&info.id, &info.source_topology_mismatches) {
            println!("    {}", style.warning(&warning));
        }

        // Keep the wire tags intact for existing clients. In human output
        // the growth cap already has a label and units above.
        let tags = worker
            .tags
            .iter()
            .filter(|tag| !tag.starts_with(rch_common::types::GROWTH_CAP_TAG_PREFIX))
            .map(String::as_str)
            .collect::<Vec<_>>();
        if !tags.is_empty() {
            println!(
                "    {} {} {}",
                style.key("Tags"),
                style.muted(":"),
                style.muted(&tags.join(", "))
            );
        }

        if workers_list_verbose_enabled(ctx) {
            debug!(target: "rch::verbose", worker = %worker.id, "rendering verbose worker details");
            for line in render_worker_verbose_lines(worker, daemon_status.as_ref(), style) {
                println!("{line}");
            }
        }

        println!();
    }

    println!(
        "{} {} worker(s)",
        style.muted("Total:"),
        style.highlight(&workers.len().to_string())
    );
    Ok(())
}

/// Show worker runtime capabilities.
pub async fn workers_capabilities(
    command: Option<String>,
    refresh: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();
    let response = query_workers_capabilities(refresh, None).await?;
    let workers = response.workers;
    let local_capabilities = probe_local_capabilities().await;
    let local_has_any = has_any_capabilities(&local_capabilities);

    let mut warnings = Vec::new();
    let mut required_runtime = None;

    if let Some(command) = command.as_deref() {
        let details = classify_command_detailed(command);
        if !details.classification.is_compilation {
            warnings.push(format!(
                "Command '{}' is not a compilation command: {}",
                command, details.classification.reason
            ));
        }
        let runtime = required_runtime_for_kind(details.classification.kind);
        if runtime != RequiredRuntime::None {
            required_runtime = Some(runtime);
        }
    }

    if let Some(runtime) = required_runtime {
        let missing: Vec<String> = workers
            .iter()
            .filter(|worker| {
                let caps = &worker.capabilities;
                match runtime {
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
            warnings.push(format!(
                "Workers missing required runtime {}: {}",
                runtime_label(&runtime),
                missing.join(", ")
            ));
        }
    }

    if local_has_any {
        warnings.extend(collect_local_capability_warnings(
            &workers,
            &local_capabilities,
        ));
    }
    warnings.extend(collect_refresh_warnings(&workers));
    for worker in &workers {
        warnings.extend(source_topology_warnings(
            &worker.id,
            &worker.source_topology_mismatches,
        ));
    }

    if ctx.is_json() {
        let report = WorkersCapabilitiesReport {
            workers,
            local: Some(local_capabilities),
            required_runtime,
            warnings,
        };
        ctx.json(&ApiResponse::ok("workers capabilities", report))?;
        return Ok(());
    }

    if workers.is_empty() {
        println!(
            "{} {}",
            StatusIndicator::Warning.display(style),
            style.warning("No workers configured")
        );
        return Ok(());
    }

    println!("{}", style.format_header("Worker Capabilities"));
    println!();

    let key_width = ["Rust", "Bun", "Node", "npm"]
        .iter()
        .map(|label| label.len())
        .max()
        .unwrap_or(4);

    println!("{}", style.highlight("Local Capabilities"));
    let render = |label: &str, value: Option<&String>| {
        let (indicator, display) = if let Some(ver) = value {
            (StatusIndicator::Success, style.value(ver))
        } else {
            (StatusIndicator::Warning, style.warning("unknown"))
        };
        let padded_label = format!("{label:width$}", width = key_width);
        println!(
            "    {} {} {} {}",
            indicator.display(style),
            style.key(&padded_label),
            style.muted(":"),
            display
        );
    };
    render("Rust", local_capabilities.rustc_version.as_ref());
    render("Bun", local_capabilities.bun_version.as_ref());
    render("Node", local_capabilities.node_version.as_ref());
    render("npm", local_capabilities.npm_version.as_ref());
    if !local_has_any {
        println!(
            "    {} {}",
            StatusIndicator::Warning.display(style),
            style.warning("No local runtimes detected")
        );
    }
    println!();

    if let Some(runtime) = required_runtime.as_ref() {
        println!(
            "{} {}",
            style.key("Required runtime:"),
            style.value(runtime_label(runtime))
        );
        println!();
    }

    for worker in &workers {
        println!(
            "  {} {} {}@{}",
            style.symbols.bullet_filled,
            style.highlight(&worker.id),
            style.muted(&worker.user),
            style.info(&worker.host)
        );

        let caps = &worker.capabilities;
        render("Rust", caps.rustc_version.as_ref());
        render("Bun", caps.bun_version.as_ref());
        render("Node", caps.node_version.as_ref());
        render("npm", caps.npm_version.as_ref());
        if let Some(refresh) = worker.refresh.as_ref() {
            let (indicator, label) = if refresh.live {
                (StatusIndicator::Success, style.value("live refresh"))
            } else {
                (
                    StatusIndicator::Warning,
                    style.warning("cached after failed refresh"),
                )
            };
            println!(
                "    {} {} {} {}",
                indicator.display(style),
                style.key("Refresh"),
                style.muted(":"),
                label
            );
        }
        println!();
    }

    if !warnings.is_empty() {
        println!("{}", style.format_header("Warnings"));
        for warning in warnings {
            println!(
                "  {} {}",
                StatusIndicator::Warning.display(style),
                style.warning(&warning)
            );
        }
    }

    Ok(())
}

// Use the dispatcher's actual tracked launcher, including its file selection,
// ownership checks and defaults. Only snapshot the settings. Never call
// rch_apply_configured_worker_policy or the supervisor during inspection.
#[cfg(unix)]
const POLICY_PREVIEW: &str = r#"
[ "$(uname -s)" = Linux ] || { rch_policy_refuse platform; exit 125; }
rch_scope_launch_select || exit 125
if [ -z "$rch_policy_file" ]; then
    printf 'RCH_WORKER_POLICY_V1 absent\n'
else
    source_kind=user
    [ "$rch_policy_file" != "$rch_policy_system" ] || source_kind=system
    printf 'RCH_WORKER_POLICY_V1 %s:%s:%s:%s\n' "$source_kind" "$rch_launch_nice" "$rch_launch_slice" "$rch_launch_manager"
fi
"#;

#[cfg(unix)]
impl WorkerPolicy {
    /// Require one complete record with matching exit status. Missing, noisy
    /// or truncated SSH evidence must never look like an absent policy.
    fn parse(exit: i32, stdout: &str, stderr: &str) -> Option<Self> {
        if exit == 125 && stdout.is_empty() {
            let reason = stderr
                .strip_prefix("RCH_WORKER_POLICY_REFUSED:")?
                .strip_suffix('\n')?;
            return (matches!(reason.len(), 1..=64)
                && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
            .then(|| Self::Refused {
                reason: reason.into(),
            });
        }
        if exit != 0 || !stderr.is_empty() || stdout.len() > 256 {
            return None;
        }
        let body = stdout
            .strip_prefix("RCH_WORKER_POLICY_V1 ")?
            .strip_suffix('\n')?;
        if body == "absent" {
            return Some(Self::Absent);
        }
        let mut fields = body.split(':');
        let source = match fields.next()? {
            "system" => "system",
            "user" => "user",
            _ => return None,
        };
        let nice = match fields.next()? {
            "" => None,
            text => {
                let n = text.parse::<i8>().ok()?;
                if !(-20..=19).contains(&n) || n.to_string() != text {
                    return None;
                }
                Some(n)
            }
        };
        let slice = fields.next()?;
        let manager = match (slice, fields.next()?) {
            ("", "user") if nice.is_some() => None,
            ("", _) => return None,
            (_, "user") => Some("user"),
            (_, "system") => Some("system"),
            _ => return None,
        };
        if fields.next().is_some() {
            return None;
        }
        if !slice.is_empty() {
            let base = slice.strip_suffix(".slice")?;
            if base.is_empty()
                || slice.len() > 200
                || base.starts_with('-')
                || base.ends_with('-')
                || base.contains("--")
                || !base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return None;
            }
        }
        Some(Self::Configured {
            source,
            nice,
            systemd_slice: manager.map(|_| slice.to_owned()),
            systemd_manager: manager,
        })
    }

    fn describe(&self) -> String {
        match self {
            Self::Absent => "no policy file, priority inherited".into(),
            Self::Refused { reason } => format!("REFUSED by launcher ({reason})"),
            Self::Configured {
                source,
                nice,
                systemd_slice,
                systemd_manager,
            } => format!(
                "{source} file, nice={}, slice={}, manager={}",
                nice.map_or_else(|| "inherit".into(), |value| value.to_string()),
                systemd_slice.as_deref().unwrap_or("none"),
                systemd_manager.unwrap_or("none"),
            ),
        }
    }
}

#[cfg(not(unix))]
pub async fn workers_policy(_id: &str, _ctx: &OutputContext) -> Result<()> {
    Err(PlatformError::UnixOnly {
        feature: "worker policy inspection".to_string(),
    })?
}

#[cfg(unix)]
pub async fn workers_policy(id: &str, ctx: &OutputContext) -> Result<()> {
    let worker = super::helpers::load_policy_worker(id)?;
    if rch_common::declared_os(&worker.tags).is_some_and(|os| os != "linux")
        || rch_common::mock::is_mock_enabled()
        || rch_common::mock::is_mock_worker(&worker)
    {
        return Err(ApiError::new(
            ErrorCode::ConfigInvalidWorker,
            "Worker policy inspection requires a real Linux worker",
        )
        .into());
    }
    let mut config = crate::config::load_config()?;
    // Resolve the current project before deriving either the SSH probe's
    // namespace or the mirror path, just as exec and admit do.
    if let Ok(cwd) = std::env::current_dir() {
        crate::config::adopt_automatic_off_root(&mut config, &cwd);
    }
    let requested = source_topology_probe::requested_topology(&config);
    let roots = source_topology_probe::for_worker(&requested, &worker);
    let policy = config.path_topology.to_policy();
    let staging = crate::staging_transfer_config_for_worker(&worker, &config.transfer)?;
    let (placement, mirror_root) = if policy.is_off_root() {
        (
            "off_root",
            policy
                .offroot_worker_canonical_root(&staging.remote_base)
                .map_err(anyhow::Error::msg)?,
        )
    } else {
        ("canonical_mirror", policy.canonical_root().to_owned())
    };

    let options = SshOptions {
        command_timeout: std::time::Duration::from_secs(8),
        ..Default::default()
    };
    let mut client = SshClient::new(worker.clone(), options.clone());
    client.connect().await.map_err(|error| {
        let failure = classify_ssh_error(&worker, &error, options.connect_timeout);
        ApiError::new(ssh_error_code(&failure), format_ssh_report(failure))
    })?;
    let command = format!(
        "{}\n{POLICY_PREVIEW}",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
    );
    let (output, topology) = tokio::join!(
        client.execute(&command),
        source_topology_probe::probe_connected(&client, &worker, &roots),
    );
    let _ = client.disconnect().await;
    let output = output.map_err(|error| {
        let failure = classify_ssh_error(&worker, &error, options.command_timeout);
        ApiError::new(ssh_error_code(&failure), format_ssh_report(failure))
    })?;
    let execution = WorkerPolicy::parse(output.exit_code, &output.stdout, &output.stderr)
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::WorkerHealthCheckFailed,
                "Worker policy inspection returned incomplete or unexpected evidence",
            )
        })?;

    let report = WorkerPolicyReport {
        id: id.into(),
        max_build_growth_gib: rch_common::types::worker_growth_cap(&worker.tags),
        execution_policy: execution,
        applies_to: "tracked_payload",
        enforcement_verified: false,
        ordinary_placement: placement,
        mirror_root,
        staging_base: staging.remote_base,
        source_topology: topology,
        checkout_isolation_verified: false,
    };
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("workers policy", report))?;
    } else {
        println!(
            "Worker {id:?} tracked build policy: {}",
            report.execution_policy.describe()
        );
        println!(
            "Ordinary source root ({placement}): {:?}",
            report.mirror_root
        );
        println!("Isolated staging base: {:?}", report.staging_base);
        if let Some(cap) = report.max_build_growth_gib {
            println!("Configured growth cap: {cap} GiB per build");
        }
        println!("Source namespace: {}", report.source_topology.describe());
        println!("Configuration only. Enforcement and checkout isolation remain unverified.");
    }
    Ok(())
}

/// Probe worker connectivity (not available on non-Unix platforms).
#[cfg(not(unix))]
pub async fn workers_probe(
    _worker_id: Option<String>,
    _all: bool,
    _verify_disabled: Option<DisabledWorkerCheck>,
    _min_free_gib: Option<f64>,
    _ctx: &OutputContext,
) -> Result<()> {
    Err(PlatformError::UnixOnly {
        feature: "worker probe".to_string(),
    })?
}

/// Probe worker connectivity.
#[cfg(unix)]
pub async fn workers_probe(
    worker_id: Option<String>,
    all: bool,
    verify_disabled: Option<DisabledWorkerCheck>,
    min_free_gib: Option<f64>,
    ctx: &OutputContext,
) -> Result<()> {
    validate_disable_review(verify_disabled, min_free_gib)?;
    let workers = load_workers_from_config()?;
    let style = ctx.theme();

    // Validate the request even for an empty fleet. A valid survey can
    // report zero workers or unhealthy workers without failing the request.
    let selection_error = |code, message: String| -> Result<()> {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<()>::err(
                "workers probe",
                ApiError::new(code, message),
            ))?;
        } else {
            ctx.error(&message);
        }
        Err(crate::doctor::DoctorExit(1).into())
    };
    let targets: Vec<_> = match (worker_id.as_deref(), all) {
        (None, true) => workers.iter().collect(),
        (Some(id), false) => {
            let selected: Vec<_> = workers.iter().filter(|w| w.id.as_str() == id).collect();
            if selected.is_empty() {
                return selection_error(
                    ErrorCode::ConfigInvalidWorker,
                    format!("Worker '{id}' not found among enabled workers"),
                );
            }
            selected
        }
        _ => {
            return selection_error(
                ErrorCode::ConfigValidationError,
                "Specify a worker ID or use --all, but not both".into(),
            );
        }
    };
    if targets.is_empty() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<WorkersProbeResponse>::ok(
                "workers probe",
                WorkersProbeResponse {
                    results: vec![],
                    summary: WorkerProbeSummary::default(),
                },
            ))?;
        }
        return Ok(());
    }

    let project_root = std::env::current_dir().ok();
    let declared_components = project_root
        .as_deref()
        .map(detect_declared_components)
        .unwrap_or_default();
    let declared_toolchain = project_root
        .as_deref()
        .and_then(|root| detect_toolchain(root).ok())
        .map(|toolchain| toolchain.rustup_toolchain());
    let daemon_status = query_worker_disk_status().await;
    let requested_topology = source_topology_probe::load_requested_topology();
    let mut results = Vec::new();

    if !ctx.is_json() {
        println!(
            "Probing {} worker(s)...\n",
            style.highlight(&targets.len().to_string())
        );
    }

    for worker in targets {
        let daemon_worker = matching_worker_status(worker, daemon_status.as_ref());
        if !ctx.is_json() {
            print!(
                "  {} {}@{}... ",
                style.highlight(worker.id.as_str()),
                style.muted(&worker.user),
                style.info(&worker.host)
            );
        }

        let ssh_options = SshOptions::default();
        let mut client = SshClient::new(worker.clone(), ssh_options.clone());

        match client.connect().await {
            Ok(()) => {
                let start = std::time::Instant::now();
                match client.health_check().await {
                    Ok(true) => {
                        let latency =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let roots = source_topology_probe::for_worker(&requested_topology, worker);
                        let (capability_result, source_topology) = tokio::join!(
                            probe_connected_worker_capabilities(&client, worker),
                            source_topology_probe::probe_connected(&client, worker, &roots),
                        );
                        let capabilities = capability_result.as_ref().ok().cloned();
                        let daemon_refresh = if capability_result.is_ok() {
                            Some(daemon_refresh_after_probe(
                                worker,
                                query_workers_capabilities(true, Some(worker.id.as_str())).await,
                            ))
                        } else {
                            None
                        };
                        let disk = disk_info_from_probe(capabilities.as_ref(), daemon_worker);
                        let missing_components = capabilities.as_ref().map_or_else(
                            || declared_components.clone(),
                            |capabilities| {
                                missing_declared_components(
                                    capabilities,
                                    declared_toolchain.as_deref(),
                                    &declared_components,
                                )
                            },
                        );
                        let capability_error =
                            capability_result.as_ref().err().map(ToString::to_string);
                        let (status, error, error_code) = probe_readiness(
                            capability_error.as_deref(),
                            &missing_components,
                            declared_toolchain.as_deref(),
                            &source_topology,
                        );
                        results.push(WorkerProbeResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: status.clone(),
                            latency_ms: Some(latency),
                            error: error.clone(),
                            error_code: error_code.clone(),
                            capabilities: capabilities.clone(),
                            daemon_refresh: daemon_refresh.clone(),
                            source_topology: Some(source_topology.clone()),
                            missing_components: missing_components.clone(),
                            admin_disable: None,
                            admin_disable_status_known: false,
                            disable_review: None,
                            disk: disk.clone(),
                        });
                        if !ctx.is_json() {
                            if status == "ok" {
                                println!(
                                    "{} ({}ms)  {}",
                                    StatusIndicator::Success.with_label(style, "OK"),
                                    style.muted(&latency.to_string()),
                                    format_worker_disk(&disk)
                                );
                            } else {
                                let label = match status.as_str() {
                                    "topology_incompatible" => "TOPOLOGY_INCOMPATIBLE",
                                    "topology_unknown" => "TOPOLOGY_UNKNOWN",
                                    "capability_unknown" => "CAPABILITY_UNKNOWN",
                                    _ => "CAPABILITY_MISSING",
                                };
                                println!(
                                    "{} ({}ms) [{}]  {}",
                                    StatusIndicator::Warning.with_label(style, label),
                                    style.muted(&latency.to_string()),
                                    style.highlight(error_code.as_deref().unwrap_or("RCH-E205")),
                                    format_worker_disk(&disk)
                                );
                                if let Some(error) = error.as_deref() {
                                    println!("    {}", style.warning(error));
                                }
                            }
                            println!(
                                "    {} {}",
                                style.key("Source namespace:"),
                                style.value(&source_topology.describe())
                            );
                            if let Some(capabilities) = capabilities.as_ref() {
                                println!(
                                    "    {} {}",
                                    style.key("Rustup components:"),
                                    style.value(&format_rustup_component_matrix(capabilities))
                                );
                                println!(
                                    "    {} {}",
                                    style.key("Named tools:"),
                                    style.value(&format_named_tool_matrix(capabilities))
                                );
                                if !capabilities.probe_warnings.is_empty() {
                                    println!(
                                        "    {} {}",
                                        style.key("Probe warnings:"),
                                        style.warning(&capabilities.probe_warnings.join("; "))
                                    );
                                }
                            }
                            if let Some(refresh) = daemon_refresh.as_ref() {
                                let message = if refresh.live {
                                    style.value("refreshed; the next build rechecks its toolchain")
                                } else {
                                    style.warning(refresh.message.as_deref().unwrap_or(
                                        "refresh not confirmed; run rch workers capabilities --refresh",
                                    ))
                                };
                                println!("    {} {}", style.key("Daemon capabilities:"), message);
                            }
                        }
                    }
                    Ok(false) => {
                        // Reachable over SSH but the worker didn't confirm
                        // readiness. Distinguish this from connect-layer
                        // failures with WorkerHealthCheckFailed (E202).
                        let code = rch_common::ErrorCode::WorkerHealthCheckFailed.code_string();
                        results.push(WorkerProbeResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: "unhealthy".to_string(),
                            latency_ms: None,
                            error: Some("Health check failed".to_string()),
                            error_code: Some(code),
                            capabilities: None,
                            daemon_refresh: None,
                            source_topology: None,
                            missing_components: Vec::new(),
                            admin_disable: None,
                            admin_disable_status_known: false,
                            disable_review: None,
                            disk: disk_info_from_probe(None, daemon_worker),
                        });
                        if !ctx.is_json() {
                            println!(
                                "{}  {}",
                                StatusIndicator::Error.with_label(style, "Health check failed"),
                                format_worker_disk(&disk_info_from_probe(None, daemon_worker))
                            );
                        }
                    }
                    Err(e) => {
                        let ssh_error = classify_ssh_error(worker, &e, ssh_options.connect_timeout);
                        let code = ssh_error_code(&ssh_error).code_string();
                        let report = format_ssh_report(ssh_error);
                        results.push(WorkerProbeResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: "error".to_string(),
                            latency_ms: None,
                            error: Some(report.clone()),
                            error_code: Some(code.clone()),
                            capabilities: None,
                            daemon_refresh: None,
                            source_topology: None,
                            missing_components: Vec::new(),
                            admin_disable: None,
                            admin_disable_status_known: false,
                            disable_review: None,
                            disk: disk_info_from_probe(None, daemon_worker),
                        });
                        if !ctx.is_json() {
                            println!(
                                "{} Health check failed [{}]  {}:\n{}",
                                StatusIndicator::Error.display(style),
                                style.highlight(&code),
                                format_worker_disk(&disk_info_from_probe(None, daemon_worker)),
                                indent_lines(&report, "    ")
                            );
                        }
                    }
                }
                let _ = client.disconnect().await;
            }
            Err(e) => {
                let ssh_error = classify_ssh_error(worker, &e, ssh_options.connect_timeout);
                let code = ssh_error_code(&ssh_error).code_string();
                let report = format_ssh_report(ssh_error);
                results.push(WorkerProbeResult {
                    id: worker.id.as_str().to_string(),
                    host: worker.host.clone(),
                    status: "connection_failed".to_string(),
                    latency_ms: None,
                    error: Some(report.clone()),
                    error_code: Some(code.clone()),
                    capabilities: None,
                    daemon_refresh: None,
                    source_topology: None,
                    missing_components: Vec::new(),
                    admin_disable: None,
                    admin_disable_status_known: false,
                    disable_review: None,
                    disk: disk_info_from_probe(None, daemon_worker),
                });
                if !ctx.is_json() {
                    println!(
                        "{} Connection failed [{}]  {}:\n{}",
                        StatusIndicator::Error.display(style),
                        style.highlight(&code),
                        format_worker_disk(&disk_info_from_probe(None, daemon_worker)),
                        indent_lines(&report, "    ")
                    );
                }
            }
        }
    }

    // Reload after probing, so an enable/re-disable or endpoint replacement
    // cannot turn old evidence into a current review of a different hold.
    let after_status = query_worker_disk_status().await;
    let reviewed_unix_ms = review_time_unix_ms();
    for result in &mut results {
        let Some(worker) = workers
            .iter()
            .find(|worker| worker.id.as_str() == result.id)
        else {
            continue;
        };
        attach_disable_review(
            worker,
            matching_worker_status(worker, daemon_status.as_ref()),
            matching_worker_status(worker, after_status.as_ref()),
            verify_disabled,
            min_free_gib,
            result,
            reviewed_unix_ms,
        );
        if !ctx.is_json() {
            if let Some(disabled) = result.admin_disable.as_ref() {
                println!(
                    "  {}: {}",
                    style.highlight(&result.id),
                    style.warning(&disabled.describe(reviewed_unix_ms))
                );
                if !result.admin_disable_status_known {
                    println!(
                        "    Administrative snapshot is from before the probe; current state is unknown."
                    );
                }
            } else if result.status == "disabled" {
                println!(
                    "  {}: administratively disabled; durable reason and age are unavailable.",
                    style.highlight(&result.id)
                );
            } else if result.status == "administrative_state_unknown" {
                println!(
                    "  {}: direct checks passed; current administrative eligibility is unknown.",
                    style.highlight(&result.id)
                );
            }
            if let Some(review) = result.disable_review.as_ref() {
                let outcome = match review.outcome {
                    DisableReviewOutcome::ConditionPresent => "selected condition still present",
                    DisableReviewOutcome::ConditionCleared => "selected condition cleared",
                    DisableReviewOutcome::Unknown => "verification inconclusive",
                    DisableReviewOutcome::NotDisabled => "no administrative hold",
                };
                println!(
                    "    {}: {} — {}",
                    style.highlight(&result.id),
                    outcome,
                    review.detail
                );
                if result.admin_disable.is_some() {
                    println!(
                        "    Administrative disable remains unchanged; review the full reason before an explicit enable."
                    );
                }
            }
        }
    }
    let summary = summarize_probe_results(&results);

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "workers probe",
            WorkersProbeResponse { results, summary },
        ))?;
    } else {
        println!("\n{}", format_probe_summary_line(&summary, style));
    }

    Ok(())
}

/// Tally a batch of probe results into a `WorkerProbeSummary`.
pub(crate) fn summarize_probe_results(results: &[WorkerProbeResult]) -> WorkerProbeSummary {
    let mut summary = WorkerProbeSummary {
        total: results.len(),
        ..WorkerProbeSummary::default()
    };
    for result in results {
        match result.status.as_str() {
            "disabled" => summary.admin_disabled += 1,
            "administrative_state_unknown" => summary.admin_unknown += 1,
            "ok" | "healthy" if result.admin_disable.is_some() => summary.admin_disabled += 1,
            "ok" | "healthy" => summary.healthy += 1,
            "unhealthy" | "topology_incompatible" => summary.unhealthy += 1,
            "capability_missing" | "capability_unknown" => summary.capability_missing += 1,
            _ => summary.failed += 1,
        }
        if let Some(code) = &result.error_code {
            *summary.by_error_code.entry(code.clone()).or_insert(0) += 1;
        } else if result.error.is_some() {
            *summary
                .by_error_code
                .entry("other".to_string())
                .or_insert(0) += 1;
        }
    }
    summary
}

/// Render a one-line human summary such as
/// `"9 worker(s) probed: 0 healthy, 6 RCH-E100, 3 RCH-E108."`
///
/// Unhealthy workers are reported via their `RCH-E202` bucket in
/// `by_error_code` rather than as a separate "unhealthy" entry to avoid
/// double-counting the same worker.
fn format_probe_summary_line(
    summary: &WorkerProbeSummary,
    style: &crate::ui::theme::Theme,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("{} healthy", summary.healthy));
    if summary.admin_disabled > 0 {
        parts.push(format!(
            "{} reachable but administratively disabled",
            summary.admin_disabled
        ));
    }
    if summary.admin_unknown > 0 {
        parts.push(format!(
            "{} administrative state unknown",
            summary.admin_unknown
        ));
    }
    if summary.capability_missing > 0 {
        parts.push(format!(
            "{} capability missing/unknown",
            summary.capability_missing
        ));
    }
    // BTreeMap iteration is sorted by key, so output order is deterministic.
    for (code, count) in &summary.by_error_code {
        parts.push(format!("{} {}", count, code));
    }
    format!(
        "{} worker(s) probed: {}.",
        style.highlight(&summary.total.to_string()),
        parts.join(", ")
    )
}

/// Filtered worker benchmark (br-ifq7s): runs benchmarks against a
/// single worker if `worker_id` is `Some`, otherwise against every
/// configured worker.
///
/// Non-Unix platform: unsupported (the SSH benchmark path is Unix-only).
#[cfg(not(unix))]
pub async fn workers_benchmark_filtered(
    _worker_id: Option<&str>,
    _ctx: &OutputContext,
) -> Result<()> {
    Err(PlatformError::UnixOnly {
        feature: "worker benchmark".to_string(),
    })?
}

/// Filtered worker benchmark (br-ifq7s).
///
/// If `worker_id` is `Some`, only that worker is benchmarked; otherwise
/// every configured worker is benchmarked sequentially. This measures a
/// fresh compile over SSH, independently of the daemon's stored SpeedScores.
///
/// Errors: unknown `worker_id` returns a clear error listing every
/// configured worker so an operator can spot a typo before any SSH
/// round-trip.
#[cfg(unix)]
pub async fn workers_benchmark_filtered(
    worker_id: Option<&str>,
    ctx: &OutputContext,
) -> Result<()> {
    let all_workers = load_workers_from_config()?;
    let style = ctx.theme();

    // Filter by worker_id when specified. The filter rejects unknown IDs
    // up-front (before any SSH connect) so the operator sees a typo
    // error in milliseconds instead of an inscrutable "0 results".
    let workers: Vec<_> = if let Some(target) = worker_id {
        let found: Vec<_> = all_workers
            .iter()
            .filter(|w| w.id.as_str() == target)
            .cloned()
            .collect();
        if found.is_empty() {
            let configured: Vec<String> = all_workers.iter().map(|w| w.id.to_string()).collect();
            anyhow::bail!(
                "unknown worker id: {target:?}; configured workers: {}",
                if configured.is_empty() {
                    "(none)".to_string()
                } else {
                    configured.join(", ")
                }
            );
        }
        found
    } else {
        all_workers
    };

    tracing::info!(
        target: "rch::workers::benchmark",
        worker_filter = ?worker_id,
        worker_count = workers.len(),
        "workers.benchmark.start",
    );

    if workers.is_empty() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<Vec<WorkerBenchmarkResult>>::ok(
                "workers benchmark",
                vec![],
            ))?;
        }
        return Ok(());
    }

    let mut results = Vec::new();

    // Use MultiProgressManager for animated spinners per worker
    let mp = MultiProgressManager::new(ctx);

    if !ctx.is_json() && !mp.is_visible() {
        // Fallback for non-TTY: print static header
        println!(
            "Running benchmarks on {} worker(s)...\n",
            style.highlight(&workers.len().to_string())
        );
    }

    for worker in &workers {
        let spinner = if !ctx.is_json() {
            let pb = mp.add_spinner(worker.id.as_str(), "Connecting...");
            Some(pb)
        } else {
            None
        };

        let ssh_options = SshOptions::default();
        let mut client = SshClient::new(worker.clone(), ssh_options.clone());

        match client.connect().await {
            Ok(()) => {
                if let Some(ref pb) = spinner {
                    pb.set_message("Running benchmark...");
                }

                let bench_id = uuid::Uuid::new_v4();
                let bench_dir = format!("rch_bench_{}", bench_id);

                // Run a simple benchmark: compile a hello world Rust program
                // Uses a unique directory and cleans up afterwards
                let benchmark_cmd = format!(
                    r###"#
                    cd /tmp && \
                    mkdir -p {0} && \
                    cd {0} && \
                    echo 'fn main() {{ println!("hello"); }}' > main.rs && \
                    (time rustc main.rs -o hello) 2>&1 | grep real || echo 'rustc not found'; \
                    cd .. && rm -rf {0}
                "###,
                    bench_dir
                );

                let start = std::time::Instant::now();
                let result = client.execute(&benchmark_cmd).await;
                let duration = start.elapsed();

                match result {
                    Ok(r) if r.success() => {
                        let duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
                        results.push(WorkerBenchmarkResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: "ok".to_string(),
                            duration_ms: Some(duration_ms),
                            error: None,
                        });
                        if let Some(ref pb) = spinner {
                            pb.finish_with_message(format!("✓ {}ms", duration_ms));
                        }
                    }
                    Ok(r) => {
                        results.push(WorkerBenchmarkResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: "failed".to_string(),
                            duration_ms: None,
                            error: Some(format!("exit code {}", r.exit_code)),
                        });
                        if let Some(ref pb) = spinner {
                            pb.finish_with_message(format!("✗ Failed (exit={})", r.exit_code));
                        }
                    }
                    Err(e) => {
                        let ssh_error = classify_ssh_error(worker, &e, ssh_options.command_timeout);
                        let report = format_ssh_report(ssh_error);
                        results.push(WorkerBenchmarkResult {
                            id: worker.id.as_str().to_string(),
                            host: worker.host.clone(),
                            status: "error".to_string(),
                            duration_ms: None,
                            error: Some(report.clone()),
                        });
                        if let Some(ref pb) = spinner {
                            pb.finish_with_message(format!(
                                "✗ {}",
                                report.lines().next().unwrap_or("Error")
                            ));
                        }
                    }
                }
                let _ = client.disconnect().await;
            }
            Err(e) => {
                let ssh_error = classify_ssh_error(worker, &e, ssh_options.connect_timeout);
                let report = format_ssh_report(ssh_error);
                results.push(WorkerBenchmarkResult {
                    id: worker.id.as_str().to_string(),
                    host: worker.host.clone(),
                    status: "connection_failed".to_string(),
                    duration_ms: None,
                    error: Some(report.clone()),
                });
                if let Some(ref pb) = spinner {
                    pb.finish_with_message(format!(
                        "✗ Connection failed: {}",
                        report.lines().next().unwrap_or("Error")
                    ));
                }
            }
        }
    }

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("workers benchmark", results))?;
    } else {
        println!(
            "\n{} For accurate speed scores, use longer benchmark runs.",
            StatusIndicator::Info.display(style)
        );
    }
    Ok(())
}

/// `rch workers compare <id1> <id2> [id3..]` (br-ifq7s).
///
/// Fetches each named worker's latest SpeedScore from the daemon and
/// renders a side-by-side comparison table. The leader in each metric
/// row (SpeedScore, CPU, Memory, Disk, Network, Compile) is marked
/// with `*` for ASCII-friendly highlighting. A one-line recommendation
/// at the end names the worker with the highest overall SpeedScore.
///
/// Unknown worker IDs fail fast with a clear error. Workers without a
/// recorded SpeedScore (never benchmarked, or expired) render dash
/// cells but don't error, so the operator can see which of the named
/// workers needs a benchmark run.
pub async fn workers_compare(worker_ids: &[String], ctx: &OutputContext) -> Result<()> {
    if worker_ids.len() < 2 {
        anyhow::bail!(
            "workers compare requires at least 2 worker IDs; got {}",
            worker_ids.len()
        );
    }

    // Validate every named worker exists in the local config BEFORE
    // any daemon round-trip. Catches typos in the millisecond it takes
    // to read workers.toml, not the seconds an SSH/daemon RPC would.
    let all_workers = load_workers_from_config()?;
    let known: std::collections::BTreeSet<&str> =
        all_workers.iter().map(|w| w.id.as_str()).collect();
    let unknown: Vec<&str> = worker_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !known.contains(id))
        .collect();
    if !unknown.is_empty() {
        let configured: Vec<String> = all_workers.iter().map(|w| w.id.to_string()).collect();
        anyhow::bail!(
            "unknown worker id(s): {}; configured workers: {}",
            unknown.join(", "),
            if configured.is_empty() {
                "(none)".to_string()
            } else {
                configured.join(", ")
            }
        );
    }

    // Fetch each worker's latest SpeedScore. Order in the response
    // mirrors the operator's argument order so column 1 is the first
    // ID they passed.
    let mut entries: Vec<(String, Option<SpeedScoreViewFromApi>)> =
        Vec::with_capacity(worker_ids.len());
    for id in worker_ids {
        let payload = format!("GET /speedscore/{}\n", id);
        let response = send_daemon_command(&payload).await?;
        let json = extract_json_body(&response).ok_or_else(|| {
            anyhow::anyhow!("invalid response format from daemon for /speedscore/{id}")
        })?;
        let parsed: SpeedScoreResponseFromApi = serde_json::from_str(json)
            .with_context(|| format!("failed to parse /speedscore/{id} response from daemon"))?;
        entries.push((id.clone(), parsed.speedscore));
    }

    tracing::info!(
        target: "rch::workers::compare",
        worker_count = entries.len(),
        recorded_count = entries.iter().filter(|(_, s)| s.is_some()).count(),
        "workers.compare.fetched",
    );

    // Compute the leader for each metric row. Returns the index into
    // `entries` of the highest score, or None if no worker has a
    // recorded SpeedScore. Used by the renderer to mark leader cells.
    fn finite_metric(
        score: &SpeedScoreViewFromApi,
        pick: fn(&SpeedScoreViewFromApi) -> f64,
    ) -> Option<f64> {
        let value = pick(score);
        value.is_finite().then_some(value)
    }

    fn leader_for<F>(entries: &[(String, Option<SpeedScoreViewFromApi>)], pick: F) -> Option<usize>
    where
        F: Fn(&SpeedScoreViewFromApi) -> f64,
    {
        let mut best: Option<(usize, f64)> = None;
        for (i, (_, sc)) in entries.iter().enumerate() {
            if let Some(s) = sc {
                let v = pick(s);
                if !v.is_finite() {
                    continue;
                }
                match best {
                    None => best = Some((i, v)),
                    Some((_, bv)) if v > bv => best = Some((i, v)),
                    _ => {}
                }
            }
        }
        best.map(|(i, _)| i)
    }

    if ctx.is_json() {
        let row = |label: &'static str, pick: fn(&SpeedScoreViewFromApi) -> f64| {
            serde_json::json!({
                "metric": label,
                "leader_index": leader_for(&entries, pick),
                "values": entries
                    .iter()
                    .map(|(_, s)| s.as_ref().and_then(|score| finite_metric(score, pick)))
                    .collect::<Vec<_>>(),
            })
        };
        ctx.json(&ApiResponse::ok(
            "workers compare",
            serde_json::json!({
                "workers": entries.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                "rows": [
                    row("speedscore", |s| s.total),
                    row("cpu",         |s| s.cpu_score),
                    row("memory",      |s| s.memory_score),
                    row("disk",        |s| s.disk_score),
                    row("network",     |s| s.network_score),
                    row("compile",     |s| s.compilation_score),
                ],
                "recommendation_leader_index": leader_for(&entries, |s| s.total),
            }),
        ))?;
        return Ok(());
    }

    // Human-readable side-by-side table. Plain text (no fancy box
    // drawing) so it pastes cleanly into Slack / wiki / pager view.
    let style = ctx.theme();
    let col_width = entries
        .iter()
        .map(|(id, _)| id.len())
        .max()
        .unwrap_or(8)
        .max(8);

    print!("  {:<12}", "Metric");
    for (id, _) in &entries {
        print!("  {:>width$}", id, width = col_width);
    }
    println!();
    print!("  {:-<12}", "");
    for _ in &entries {
        print!("  {:->width$}", "", width = col_width);
    }
    println!();

    let row = |label: &str, pick: fn(&SpeedScoreViewFromApi) -> f64| {
        let leader = leader_for(&entries, pick);
        print!("  {:<12}", label);
        for (i, (_, sc)) in entries.iter().enumerate() {
            let cell = match sc {
                Some(s) => match finite_metric(s, pick) {
                    Some(val) => {
                        if Some(i) == leader {
                            format!("*{val:>w$.1}", w = col_width - 1)
                        } else {
                            format!("{val:>w$.1}", w = col_width)
                        }
                    }
                    None => format!("{:>w$}", "-", w = col_width),
                },
                None => format!("{:>w$}", "-", w = col_width),
            };
            print!("  {cell}");
        }
        println!();
    };

    row("SpeedScore", |s| s.total);
    row("CPU", |s| s.cpu_score);
    row("Memory", |s| s.memory_score);
    row("Disk", |s| s.disk_score);
    row("Network", |s| s.network_score);
    row("Compile", |s| s.compilation_score);

    println!();
    match leader_for(&entries, |s| s.total) {
        Some(idx) => {
            if let Some((id, Some(score))) = entries.get(idx) {
                println!(
                    "{} {} leads with SpeedScore {:.1}",
                    style.format_success("Recommendation:"),
                    style.highlight(id),
                    score.total
                );
            } else {
                println!(
                    "{}",
                    style.format_warning(
                        "No recorded SpeedScore for any named worker; \
                         run `rch workers benchmark` first."
                    )
                );
            }
        }
        None => {
            println!(
                "{}",
                style.format_warning(
                    "No recorded SpeedScore for any named worker; \
                     run `rch workers benchmark` first."
                )
            );
        }
    }

    Ok(())
}

/// Confirm a destructive operator action, failing *legibly* when stdin is not a
/// terminal.
///
/// `dialoguer::Confirm::interact()` surfaces a bare `IO error: not a terminal`
/// when the command runs from an agent, CI job, or script — a cryptic failure for
/// an operation whose entire remedy is one flag, and exactly the kind of
/// illegible refusal that forces callers into folklore (same contract as the
/// fail-closed exec refusals in rch#31/#35). Detect the non-interactive case up
/// front and name the flag that fixes it.
fn confirm_or_explain_non_interactive(prompt: &str) -> Result<bool> {
    use std::io::IsTerminal;

    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "'{prompt}' needs an interactive confirmation but stdin is not a terminal; \
             re-run with -y/--yes to confirm non-interactively (or --json for machine output)"
        );
    }
    Ok(dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()?)
}

/// Drain a worker (requires daemon).
///
/// If `skip_confirm` is false, prompts for confirmation before draining.
pub async fn workers_drain(
    worker_id: &str,
    allow_pinned: bool,
    skip_confirm: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();

    // Check if daemon is running
    let socket_path_str = configured_socket_path()?;
    if !Path::new(&socket_path_str).exists() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<()>::err(
                "workers drain",
                ApiError::new(ErrorCode::InternalDaemonNotRunning, "Daemon is not running"),
            ))?;
        } else {
            println!(
                "{} Daemon is not running. Start it with {}",
                StatusIndicator::Error.display(style),
                style.highlight("rch daemon start")
            );
            println!(
                "\n{} Draining requires the daemon to track worker state.",
                StatusIndicator::Info.display(style)
            );
        }
        return Err(crate::doctor::DoctorExit(1).into());
    }

    // Prompt for confirmation unless skipped or in JSON mode
    if !skip_confirm && !ctx.is_json() {
        println!(
            "{} This will stop routing {} to worker {}.",
            StatusIndicator::Warning.display(style),
            if allow_pinned {
                "unpinned jobs"
            } else {
                "new jobs"
            },
            style.highlight(worker_id)
        );
        println!(
            "  {} Active builds will be allowed to complete.",
            StatusIndicator::Info.display(style)
        );
        let confirmed = confirm_or_explain_non_interactive("Drain this worker?")?;
        if !confirmed {
            println!("{} Aborted.", StatusIndicator::Info.display(style));
            return Ok(());
        }
    }

    // Send drain command to daemon
    let mut failed = false;
    // Older daemons ignore unknown query flags. A distinct route keeps
    // them from silently applying a full drain to a measurement worker.
    let action = if allow_pinned {
        "drain-pinned"
    } else {
        "drain"
    };
    let summary = if allow_pinned {
        "Worker accepts only explicitly pinned jobs"
    } else {
        "Worker is now draining"
    };
    match send_daemon_command(&format!(
        "POST /workers/{}/{action}\n",
        urlencoding_encode(worker_id)
    ))
    .await
    {
        Ok(response) => {
            if let Err(failure) = worker_action_receipt(&response, worker_id, action) {
                failed = true;
                if ctx.is_json() {
                    ctx.json(&worker_action_error(worker_id, action, &failure))?;
                } else {
                    println!(
                        "{} Failed to drain worker: {}",
                        StatusIndicator::Error.display(style),
                        style.muted(&failure)
                    );
                }
            } else if ctx.is_json() {
                ctx.json(&ApiResponse::ok(
                    "workers drain",
                    WorkerActionResponse {
                        worker_id: worker_id.to_string(),
                        action: "drain".to_string(),
                        success: true,
                        expires_unix_ms: None,
                        message: Some(summary.to_string()),
                    },
                ))?;
            } else if allow_pinned {
                println!(
                    "{} {} accepts only explicitly pinned jobs.",
                    StatusIndicator::Success.display(style),
                    style.highlight(worker_id)
                );
            } else {
                println!(
                    "{} Worker {} is now draining.",
                    StatusIndicator::Success.display(style),
                    style.highlight(worker_id)
                );
                println!(
                    "  {} No new jobs will be sent. Existing jobs will complete.",
                    StatusIndicator::Info.display(style)
                );
            }
        }
        Err(e) => {
            failed = true;
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "workers drain",
                    ApiError::new(ErrorCode::InternalStateError, e.to_string()),
                ))?;
            } else {
                println!(
                    "{} Failed to communicate with daemon: {}",
                    StatusIndicator::Error.display(style),
                    style.muted(&e.to_string())
                );
                println!(
                    "\n{} Drain/enable commands require the daemon to be running.",
                    StatusIndicator::Info.display(style)
                );
            }
        }
    }

    if failed {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

/// rchd also answers HTTP 200 for refusals. Require positive confirmation,
/// including any identity fields supplied by the daemon. A lost reply leaves
/// the actual state unknown, so never retry the mutation here.
pub(crate) fn worker_action_receipt(
    response: &str,
    worker_id: &str,
    action: &str,
) -> Result<serde_json::Value, String> {
    let body = if response.starts_with("HTTP/") {
        let status = response.lines().next().unwrap_or_default();
        if status.split_whitespace().nth(1) != Some("200") {
            return Err(status.to_owned());
        }
        extract_json_body(response).unwrap_or_default()
    } else {
        response
    }
    .trim();
    if body == "OK" {
        // Legacy acknowledgement carries no evidence of pinned routing or expiry.
        if action == "drain-pinned" {
            return Err("Daemon did not confirm pinned-only drain. Check rchd version.".into());
        }
        return Ok(serde_json::Value::Null);
    }
    let value = serde_json::from_str::<serde_json::Value>(body).map_err(|_| {
        if body.is_empty() || body.starts_with('{') {
            "Missing or incomplete daemon acknowledgement. Check worker status.".to_string()
        } else {
            body.to_owned()
        }
    })?;
    if value["status"] != "ok" {
        return Err(["message", "reason", "error"]
            .iter()
            .find_map(|key| value.get(*key).and_then(|m| m.as_str()))
            .unwrap_or(body)
            .to_owned());
    }
    // Both drain routes identify the operation as "drain" on the wire.
    let operation = action.strip_suffix("-pinned").unwrap_or(action);
    if value.get("worker_id").is_some_and(|id| id != worker_id)
        || value.get("action").is_some_and(|op| op != operation)
    {
        return Err(format!(
            "Daemon acknowledgement does not match {action} for worker {worker_id}"
        ));
    }
    if action == "drain-pinned"
        && (value["new_status"] != "pinned_only" || value["worker_id"] != worker_id)
    {
        return Err("Daemon did not confirm pinned-only drain. Check rchd version.".into());
    }
    if action == "drain"
        && let Some(status) = value.get("new_status")
        && !matches!(status.as_str(), Some("draining" | "drained" | "disabled"))
    {
        return Err(format!(
            "Daemon did not confirm a full drain for worker {worker_id}"
        ));
    }
    Ok(value)
}

fn worker_action_error(worker_id: &str, action: &str, message: &str) -> ApiResponse<()> {
    let command = action.strip_suffix("-pinned").unwrap_or(action);
    ApiResponse::err(
        format!("workers {command}"),
        ApiError::new(ErrorCode::WorkerStateError, message)
            .with_context("worker_id", worker_id)
            .with_context("action", action),
    )
}

fn worker_disable_request(
    worker_id: &str,
    reason: Option<&str>,
    drain_first: bool,
    for_secs: Option<u64>,
) -> Result<String> {
    if for_secs.is_some_and(|seconds| seconds == 0 || seconds.checked_mul(1000).is_none()) {
        anyhow::bail!("Timed worker disable requires a positive, representable duration");
    }
    let mut url = format!("POST /workers/{}/disable", urlencoding_encode(worker_id));
    let mut query_parts = Vec::new();
    if let Some(reason) = reason {
        query_parts.push(format!("reason={}", urlencoding_encode(reason)));
    }
    if drain_first {
        query_parts.push("drain=true".to_string());
    }
    if let Some(seconds) = for_secs {
        query_parts.push(format!("for_secs={seconds}"));
    }
    if !query_parts.is_empty() {
        url.push('?');
        url.push_str(&query_parts.join("&"));
    }
    url.push('\n');
    Ok(url)
}

fn worker_disable_response(worker_id: &str, timed: bool, response: &str) -> WorkerActionResponse {
    let receipt = worker_action_receipt(response, worker_id, "disable");
    let value = receipt.as_ref().ok();
    let expires_unix_ms = value
        .and_then(|value| value.get("expires_unix_ms"))
        .and_then(serde_json::Value::as_u64)
        .filter(|deadline| *deadline > 0);
    let failure = receipt.as_ref().err().cloned().or_else(|| {
        (timed && expires_unix_ms.is_none()).then(|| {
            "Daemon did not confirm a durable timed disable. The worker may remain disabled; update the daemon or explicitly enable the worker."
                .to_string()
        })
    });
    let success = failure.is_none();
    let message = failure.or_else(|| {
        value
            .and_then(|value| value.get("message"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    });
    WorkerActionResponse {
        worker_id: worker_id.to_string(),
        action: "disable".to_string(),
        success,
        message: message.or_else(|| Some("Worker is now disabled".to_string())),
        expires_unix_ms: success.then_some(expires_unix_ms).flatten(),
    }
}

fn worker_disable_timing(deadline: u64) -> String {
    let at = i64::try_from(deadline)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis);
    match at {
        Some(at) => format!(
            "Recovery checks may resume at {}; scheduling resumes only after they pass.",
            at.format("%Y-%m-%d %H:%M:%S UTC")
        ),
        None => "Timed disable saved; fresh recovery checks must pass after its deadline.".into(),
    }
}

/// Enable a worker (requires daemon).
pub async fn workers_enable(worker_id: &str, ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();

    let socket_path_str = configured_socket_path()?;
    if !Path::new(&socket_path_str).exists() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<()>::err(
                "workers enable",
                ApiError::new(ErrorCode::InternalDaemonNotRunning, "Daemon is not running"),
            ))?;
        } else {
            println!(
                "{} Daemon is not running. Start it with {}",
                StatusIndicator::Error.display(style),
                style.highlight("rch daemon start")
            );
        }
        return Err(crate::doctor::DoctorExit(1).into());
    }

    let mut failed = false;

    match send_daemon_command(&format!(
        "POST /workers/{}/enable\n",
        urlencoding_encode(worker_id)
    ))
    .await
    {
        Ok(response) => {
            if let Err(failure) = worker_action_receipt(&response, worker_id, "enable") {
                failed = true;
                if ctx.is_json() {
                    ctx.json(&worker_action_error(worker_id, "enable", &failure))?;
                } else {
                    println!(
                        "{} Failed to enable worker: {}",
                        StatusIndicator::Error.display(style),
                        style.muted(&failure)
                    );
                }
            } else if ctx.is_json() {
                ctx.json(&ApiResponse::ok(
                    "workers enable",
                    WorkerActionResponse {
                        worker_id: worker_id.to_string(),
                        action: "enable".to_string(),
                        success: true,
                        message: Some("Worker is now enabled".to_string()),
                        expires_unix_ms: None,
                    },
                ))?;
            } else {
                println!(
                    "{} Worker {} is now enabled.",
                    StatusIndicator::Success.display(style),
                    style.highlight(worker_id)
                );
            }
        }
        Err(e) => {
            failed = true;
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "workers enable",
                    ApiError::new(ErrorCode::InternalStateError, e.to_string()),
                ))?;
            } else {
                println!(
                    "{} Failed to communicate with daemon: {}",
                    StatusIndicator::Error.display(style),
                    style.muted(&e.to_string())
                );
            }
        }
    }

    if failed {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

/// Disable a worker (requires daemon).
///
/// If `skip_confirm` is false, prompts for confirmation before disabling.
pub async fn workers_disable(
    worker_id: &str,
    reason: Option<String>,
    drain_first: bool,
    for_secs: Option<u64>,
    skip_confirm: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();
    let url = worker_disable_request(worker_id, reason.as_deref(), drain_first, for_secs)?;

    let socket_path_str = configured_socket_path()?;
    if !Path::new(&socket_path_str).exists() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::<()>::err(
                "workers disable",
                ApiError::new(ErrorCode::InternalDaemonNotRunning, "Daemon is not running"),
            ))?;
        } else {
            println!(
                "{} Daemon is not running. Start it with {}",
                StatusIndicator::Error.display(style),
                style.highlight("rch daemon start")
            );
        }
        return Err(crate::doctor::DoctorExit(1).into());
    }

    // Prompt for confirmation unless skipped or in JSON mode
    if !skip_confirm && !ctx.is_json() {
        println!(
            "{} This will mark worker {} as offline.",
            StatusIndicator::Warning.display(style),
            style.highlight(worker_id)
        );
        if drain_first {
            println!(
                "  {} Active builds will complete before disabling.",
                StatusIndicator::Info.display(style)
            );
        } else {
            println!(
                "  {} The worker will be immediately excluded from job assignment.",
                StatusIndicator::Info.display(style)
            );
        }
        if let Some(seconds) = for_secs {
            println!(
                "  {} Recovery checks may resume after {seconds} seconds; scheduling resumes only after they pass.",
                StatusIndicator::Info.display(style)
            );
        }
        let confirmed = confirm_or_explain_non_interactive("Disable this worker?")?;
        if !confirmed {
            println!("{} Aborted.", StatusIndicator::Info.display(style));
            return Ok(());
        }
    }

    let failed;

    match send_daemon_command(&url).await {
        Ok(response) => {
            let response = worker_disable_response(worker_id, for_secs.is_some(), &response);
            failed = !response.success;
            if ctx.is_json() && failed {
                ctx.json(&worker_action_error(
                    worker_id,
                    "disable",
                    response
                        .message
                        .as_deref()
                        .unwrap_or("unknown daemon error"),
                ))?;
            } else if ctx.is_json() {
                ctx.json(&ApiResponse::ok("workers disable", response))?;
            } else if failed {
                println!(
                    "{} Failed to disable worker: {}",
                    StatusIndicator::Error.display(style),
                    style.muted(
                        response
                            .message
                            .as_deref()
                            .unwrap_or("unknown daemon error")
                    )
                );
            } else if drain_first {
                println!(
                    "{} Worker {} is draining before disable.",
                    StatusIndicator::Success.display(style),
                    style.highlight(worker_id)
                );
                println!(
                    "  {} Existing jobs will complete, then worker will be disabled.",
                    StatusIndicator::Info.display(style)
                );
                if let Some(ref r) = reason {
                    println!(
                        "  {} Reason: {}",
                        StatusIndicator::Info.display(style),
                        style.muted(r)
                    );
                }
                if let Some(deadline) = response.expires_unix_ms {
                    println!(
                        "  {} {}",
                        StatusIndicator::Info.display(style),
                        worker_disable_timing(deadline)
                    );
                }
            } else {
                println!(
                    "{} Worker {} is now disabled.",
                    StatusIndicator::Success.display(style),
                    style.highlight(worker_id)
                );
                println!(
                    "  {} No jobs will be sent to this worker.",
                    StatusIndicator::Info.display(style)
                );
                if let Some(ref r) = reason {
                    println!(
                        "  {} Reason: {}",
                        StatusIndicator::Info.display(style),
                        style.muted(r)
                    );
                }
                if let Some(deadline) = response.expires_unix_ms {
                    println!(
                        "  {} {}",
                        StatusIndicator::Info.display(style),
                        worker_disable_timing(deadline)
                    );
                }
            }
        }
        Err(e) => {
            failed = true;
            if ctx.is_json() {
                ctx.json(&ApiResponse::<()>::err(
                    "workers disable",
                    ApiError::new(ErrorCode::InternalStateError, e.to_string()),
                ))?;
            } else {
                println!(
                    "{} Failed to communicate with daemon: {}",
                    StatusIndicator::Error.display(style),
                    style.muted(&e.to_string())
                );
            }
        }
    }

    if failed {
        return Err(crate::doctor::DoctorExit(1).into());
    }
    Ok(())
}

#[cfg(test)]
mod probe_summary_tests {
    use super::*;
    use crate::ui::context::OutputConfig;
    use crate::ui::writer::SharedOutputBuffer;
    use rch_common::WorkerId;

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_policy_preview_uses_the_launcher_without_enforcing_or_starting_a_build() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker-execution.conf");
        // Isolate only policy discovery from the host's /etc/rch. The real
        // launcher selects and parses its snapshot. Trip on any enforcement.
        let script = format!(
            "{}\n{}\n{POLICY_PREVIEW}",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
            r#"
rch_policy_select_file() {
    rch_policy_system="$TEST_POLICY.system"
    rch_policy_file=
    rch_policy_owner=$(id -u) || return 125
    if [ -f "$TEST_POLICY" ]; then rch_policy_file=$TEST_POLICY; fi
}
rch_policy_enforce() { exit 91; }
rch_scope_launch_supervise() { exit 92; }
"#
        );
        // The launch protocol exceeds SSH's inline argument budget. Exercise
        // the same quoting and stdin transport used on real connections.
        let transport = rch_common::ssh::remote_shell_command(&WorkerConfig::default(), &script);
        assert_eq!(transport.command, "sh -s");
        let input = dir.path().join("ssh-stdin");
        std::fs::write(&input, transport.stdin_script.unwrap()).unwrap();
        let inspect = || {
            let output = std::process::Command::new("/bin/sh")
                .arg("-s")
                .stdin(std::fs::File::open(&input).unwrap())
                .env("TEST_POLICY", &path)
                .output()
                .unwrap();
            let policy = WorkerPolicy::parse(
                output.status.code().unwrap(),
                std::str::from_utf8(&output.stdout).unwrap(),
                std::str::from_utf8(&output.stderr).unwrap(),
            )
            .unwrap();
            serde_json::to_value(policy).unwrap()
        };
        assert_eq!(inspect(), serde_json::json!({"status": "absent"}));
        std::fs::write(&path, "version=1\nnice=0\nsystemd_slice=jobs.slice\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            inspect(),
            serde_json::json!({
                "status": "configured", "source": "user", "nice": 0,
                "systemd_slice": "jobs.slice", "systemd_manager": "user",
            })
        );
        std::fs::write(&path, "version=1\nnice=19").unwrap();
        assert_eq!(
            inspect(),
            serde_json::json!({
                "status": "configured", "source": "user", "nice": 19,
                "systemd_slice": null, "systemd_manager": null,
            })
        );
        std::fs::write(&path, "version=1\nnice=10\nnice=3\n").unwrap();
        assert_eq!(
            inspect(),
            serde_json::json!({"status": "refused", "reason": "duplicate_key"})
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(inspect()["reason"], "writable_or_linked_file");
    }

    #[cfg(unix)]
    #[test]
    fn worker_policy_requires_consistent_bounded_evidence() {
        let parse =
            |text: &str| WorkerPolicy::parse(0, &format!("RCH_WORKER_POLICY_V1 {text}\n"), "");
        assert_eq!(
            parse("system::jobs.slice:system"),
            Some(WorkerPolicy::Configured {
                source: "system",
                nice: None,
                systemd_slice: Some("jobs.slice".into()),
                systemd_manager: Some("system"),
            })
        );
        assert_eq!(
            parse("system:-20::user").unwrap().describe(),
            "system file, nice=-20, slice=none, manager=none"
        );
        for invalid in [
            "absent\nextra",
            "user:::user",
            "user:20::user",
            "user:-21::user",
            "user:00::user",
            "user:1::system",
            "system::bad--unit.slice:user",
            "system::a\x1b.slice:user",
            "user:0::user:extra",
            "user:1::other",
        ] {
            assert!(parse(invalid).is_none(), "{invalid:?}");
        }
        assert!(parse(&format!("user::{}.slice:user", "a".repeat(195))).is_none());
        let absent = "RCH_WORKER_POLICY_V1 absent\n";
        let refused = "RCH_WORKER_POLICY_REFUSED:multiple_policies\n";
        for (exit, out, err) in [
            (0, "", ""),
            (0, absent.trim_end(), ""),
            (0, absent, refused),
            (125, absent, ""),
            (0, "", refused),
            (125, "", "RCH_WORKER_POLICY_REFUSED:x\nextra\n"),
            (255, "", ""),
            (125, "", ""),
        ] {
            assert!(WorkerPolicy::parse(exit, out, err).is_none());
        }
    }

    #[test]
    fn timed_disable_request_preserves_duration_and_escapes_administrative_text() {
        assert_eq!(
            worker_disable_request("css", None, false, None).unwrap(),
            "POST /workers/css/disable\n"
        );
        assert_eq!(
            worker_disable_request(
                "worker&for_secs=1",
                Some("maintenance&drain=false"),
                true,
                Some(7200)
            )
            .unwrap(),
            "POST /workers/worker%26for_secs%3D1/disable?reason=maintenance%26drain%3Dfalse&drain=true&for_secs=7200\n"
        );
        for seconds in [0, u64::MAX] {
            assert!(worker_disable_request("css", None, false, Some(seconds)).is_err());
        }
    }

    #[test]
    fn timed_disable_requires_confirmed_durable_expiry_and_preserves_daemon_errors() {
        let permanent = r#"{"status":"ok","message":"Worker disabled"}"#;
        assert!(worker_disable_response("css", false, permanent).success);
        let unconfirmed = worker_disable_response("css", true, permanent);
        assert!(!unconfirmed.success);
        assert!(unconfirmed.message.unwrap().contains("may remain disabled"));

        for expiry in ["null", "0", "-1", "\"7200\""] {
            let response = format!(r#"{{"status":"ok","expires_unix_ms":{expiry}}}"#);
            assert!(!worker_disable_response("css", true, &response).success);
        }
        let saved = worker_disable_response(
            "css",
            true,
            "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\",\"message\":\"Draining before disable\",\"expires_unix_ms\":1795478400000}",
        );
        assert!(saved.success);
        assert_eq!(saved.expires_unix_ms, Some(1795478400000));
        assert_eq!(saved.message.as_deref(), Some("Draining before disable"));
        assert_eq!(
            serde_json::to_value(saved).unwrap()["expires_unix_ms"],
            1795478400000_u64
        );

        let failed = worker_disable_response(
            "css",
            true,
            r#"{"status":"error","message":"durable state could not be saved","expires_unix_ms":1795478400000}"#,
        );
        assert!(!failed.success);
        assert!(failed.expires_unix_ms.is_none());
        assert_eq!(
            failed.message.as_deref(),
            Some("durable state could not be saved")
        );
    }

    #[test]
    fn probe_refresh_request_targets_one_worker_and_cannot_change_refresh_policy() {
        assert_eq!(
            workers_capabilities_request(true, Some("worker-1")),
            "GET /workers/capabilities?refresh=true&worker=worker-1\n",
        );
        assert_eq!(
            workers_capabilities_request(true, Some("worker&refresh=false")),
            "GET /workers/capabilities?refresh=true&worker=worker%26refresh%3Dfalse\n",
        );
        assert_eq!(
            workers_capabilities_request(false, None),
            "GET /workers/capabilities?refresh=false\n",
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cold_retry_refresh_contacts_only_the_original_worker() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = rch_common::testing::short_socket_dir();
        let socket = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket)?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = String::new();
            stream.read_to_string(&mut request).await?;
            stream
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n{\"workers\":[]}\n")
                .await?;
            Ok::<_, std::io::Error>(request)
        });
        let worker = rch_common::WorkerId::new("warm&worker=other");
        refresh_cold_retry_capacity(&socket, &worker).await?;
        assert_eq!(
            server.await??,
            "GET /workers/capabilities?refresh=true&worker=warm%26worker%3Dother\n"
        );
        Ok(())
    }

    #[test]
    fn probe_refresh_reports_only_matching_daemon_evidence_and_preserves_failures() {
        let worker = WorkerConfig {
            id: WorkerId::new("worker-1"),
            host: "current.example".into(),
            user: "builder".into(),
            identity_file: "~/.ssh/id_rsa".into(),
            total_slots: 8,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        };
        let response = |id: &str, host: &str, user: &str, attempted, live| {
            Ok(WorkerCapabilitiesResponseFromApi {
                workers: vec![WorkerCapabilitiesFromApi {
                    id: id.into(),
                    host: host.into(),
                    user: user.into(),
                    capabilities: WorkerCapabilities::mock_with_rust(),
                    source_topology_mismatches: Vec::new(),
                    refresh: Some(WorkerCapabilitiesRefreshFromApi {
                        attempted,
                        live,
                        source: if live { "live_probe" } else { "cached" }.into(),
                        message: (!live).then(|| "probe remains unavailable".into()),
                    }),
                }],
            })
        };

        let live = daemon_refresh_after_probe(
            &worker,
            response("worker-1", "current.example", "builder", true, true),
        );
        assert!(live.live);
        assert!(live.attempted);
        for (id, host, user, attempted, live) in [
            ("other-worker", "current.example", "builder", true, true),
            ("worker-1", "replacement.example", "builder", true, true),
            (
                "worker-1",
                "current.example",
                "replacement-user",
                true,
                true,
            ),
            ("worker-1", "current.example", "builder", false, true),
            ("worker-1", "current.example", "builder", true, false),
        ] {
            let refresh =
                daemon_refresh_after_probe(&worker, response(id, host, user, attempted, live));
            assert!(!refresh.live);
            assert!(refresh.message.is_some());
        }
        let mut probe = mk("ok", None, None);
        probe.daemon_refresh = Some(daemon_refresh_after_probe(
            &worker,
            Err(anyhow::anyhow!("daemon socket unavailable")),
        ));
        let json = serde_json::to_value(&probe).unwrap();
        assert_eq!(
            json["status"], "ok",
            "direct probe remains independently reported"
        );
        assert_eq!(json["daemon_refresh"]["live"], false);
        assert!(
            json["daemon_refresh"]["message"]
                .as_str()
                .unwrap()
                .contains("socket unavailable")
        );
    }

    #[test]
    fn pending_named_tools_remain_visible_without_becoming_verified_or_absent() {
        assert_eq!(
            format_named_tool_matrix(&WorkerCapabilities::default()),
            "none declared"
        );
        let mut capabilities = WorkerCapabilities {
            tools_pending: vec!["clang".into()],
            ..Default::default()
        };
        assert!(has_any_capabilities(&capabilities));
        assert_eq!(format_named_tool_matrix(&capabilities), "pending: clang");

        capabilities.tools_present = vec!["cargo-check".into(), "clang".into(), "ld.lld".into()];
        capabilities.tools_absent = vec!["ld.lld".into(), "clang".into()];
        assert_eq!(
            format_named_tool_matrix(&capabilities),
            "verified: cargo-check; failed: ld.lld; pending: clang"
        );
    }

    fn mk(status: &str, error_code: Option<&str>, error: Option<&str>) -> WorkerProbeResult {
        WorkerProbeResult {
            id: "w".to_string(),
            host: "h".to_string(),
            status: status.to_string(),
            latency_ms: None,
            error: error.map(String::from),
            error_code: error_code.map(String::from),
            capabilities: None,
            daemon_refresh: None,
            source_topology: None,
            missing_components: Vec::new(),
            admin_disable: None,
            admin_disable_status_known: false,
            disable_review: None,
            disk: WorkerDiskInfo::default(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn dispatcher_namespace_conflict_overrides_healthy_worker_defaults_in_probe_json() {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir().unwrap();
        let physical = fixture.path().join("worker-projects");
        let canonical = fixture.path().join("dispatcher-projects");
        let alias = fixture.path().join("alias");
        std::fs::create_dir(&physical).unwrap();
        std::fs::create_dir(&canonical).unwrap();
        symlink(&physical, &alias).unwrap();
        let physical_resolved = std::fs::canonicalize(&physical).unwrap();
        let requested = rch_common::SourceTopology {
            canonical_root: canonical.to_str().unwrap().to_string(),
            alias_root: alias.to_str().unwrap().to_string(),
        };
        let topology = source_topology_probe::probe_local_for_test(&requested, fixture.path());
        let (status, error, error_code) = probe_readiness(None, &[], None, &topology);
        assert_eq!(status, "topology_incompatible");
        let mut result = mk(&status, error_code.as_deref(), error.as_deref());
        result.capabilities = Some(WorkerCapabilities {
            projects_root_ok: Some(true),
            projects_root_topology: Some(rch_common::SourceTopology {
                canonical_root: physical.to_str().unwrap().to_string(),
                alias_root: requested.alias_root.clone(),
            }),
            ..Default::default()
        });
        result.source_topology = Some(topology);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["capabilities"]["projects_root_ok"], true);
        assert_eq!(json["source_topology"]["outcome"], "conflicting_alias_base");
        assert_eq!(
            json["source_topology"]["topology"]["canonical_root"],
            requested.canonical_root
        );
        assert_eq!(
            json["source_topology"]["alias_physical"],
            physical_resolved.to_str().unwrap()
        );
        let summary = summarize_probe_results(&[result]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.unhealthy, 1);
        assert_eq!(summary.by_error_code.get("RCH-E202"), Some(&1));

        // A matching dispatcher mapping on this same worker remains ready.
        let matching = rch_common::SourceTopology {
            canonical_root: physical.to_str().unwrap().to_string(),
            alias_root: requested.alias_root,
        };
        let probe = source_topology_probe::probe_local_for_test(&matching, fixture.path());
        assert_eq!(
            probe_readiness(None, &[], None, &probe),
            ("ok".to_string(), None, None)
        );
    }

    #[test]
    fn unavailable_namespace_cannot_report_a_healthy_worker() {
        let probe = SourceTopologyProbe::unavailable(None, "dispatcher config is invalid");
        let (status, error, error_code) = probe_readiness(None, &[], None, &probe);
        assert_eq!(status, "topology_unknown");
        assert!(
            error
                .as_deref()
                .unwrap()
                .contains("dispatcher config is invalid")
        );
        let result = mk(&status, error_code.as_deref(), error.as_deref());
        let summary = summarize_probe_results(&[result]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.failed, 1);
    }

    #[test]
    fn skipped_namespace_does_not_hide_missing_runtime_capabilities() {
        let mut probe = SourceTopologyProbe::unavailable(None, "Windows single-root layout");
        probe.outcome = SourceTopologyOutcome::Skipped;
        let (status, _, _) =
            probe_readiness(None, &["rust-src".to_string()], Some("nightly"), &probe);
        assert_eq!(status, "capability_missing");
        let (status, _, _) = probe_readiness(Some("capability command failed"), &[], None, &probe);
        assert_eq!(status, "capability_unknown");
    }

    #[test]
    fn summarize_counts_healthy_and_error_codes() {
        let results = vec![
            mk("ok", None, None),
            mk("ok", None, None),
            mk("connection_failed", Some("RCH-E100"), Some("...")),
            mk("connection_failed", Some("RCH-E108"), Some("...")),
            mk("connection_failed", Some("RCH-E108"), Some("...")),
            mk("unhealthy", Some("RCH-E202"), Some("Health check failed")),
        ];
        let s = summarize_probe_results(&results);
        assert_eq!(s.total, 6);
        assert_eq!(s.healthy, 2);
        assert_eq!(s.unhealthy, 1);
        assert_eq!(s.failed, 3);
        assert_eq!(s.capability_missing, 0);
        assert_eq!(s.by_error_code.get("RCH-E100"), Some(&1));
        assert_eq!(s.by_error_code.get("RCH-E108"), Some(&2));
        assert_eq!(s.by_error_code.get("RCH-E202"), Some(&1));
    }

    #[test]
    fn summarize_buckets_uncategorized_errors_as_other() {
        let results = vec![mk("error", None, Some("something weird"))];
        let s = summarize_probe_results(&results);
        assert_eq!(s.by_error_code.get("other"), Some(&1));
    }

    #[test]
    fn summarize_separates_component_capability_gaps_from_connectivity_failures() {
        let results = vec![mk(
            "capability_missing",
            Some("RCH-E205"),
            Some("missing clippy"),
        )];
        let summary = summarize_probe_results(&results);
        assert_eq!(summary.capability_missing, 1);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.by_error_code.get("RCH-E205"), Some(&1));
    }

    #[test]
    fn declared_components_use_exact_toolchain_scoped_inventory() {
        let capabilities = WorkerCapabilities {
            rustup_components: vec![
                "stable-x86_64-unknown-linux-gnu:clippy".to_string(),
                "nightly-2026-07-05-x86_64-unknown-linux-gnu:rustfmt".to_string(),
            ],
            ..WorkerCapabilities::default()
        };
        assert_eq!(
            missing_declared_components(
                &capabilities,
                Some("nightly-2026-07-05"),
                &["clippy".to_string(), "rustfmt".to_string()],
            ),
            vec!["clippy"]
        );
        assert_eq!(
            format_rustup_component_matrix(&capabilities),
            "stable-x86_64-unknown-linux-gnu:clippy, nightly-2026-07-05-x86_64-unknown-linux-gnu:rustfmt"
        );
    }

    #[test]
    fn summarize_empty_input() {
        let s = summarize_probe_results(&[]);
        assert_eq!(s.total, 0);
        assert_eq!(s.healthy, 0);
        assert!(s.by_error_code.is_empty());
    }

    fn make_worker() -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new("builder-1"),
            host: "127.0.0.1".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/rch_test".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            remote_base: None,
        }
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
            "workers": [{
                "id": "builder-1",
                "host": "127.0.0.1",
                "user": "ubuntu",
                "status": "degraded",
                "circuit_state": "open",
                "used_slots": 2,
                "total_slots": 8,
                "speed_score": 90.0,
                "last_error": "ssh timeout",
                "recovery_in_secs": 30
            }],
            "active_builds": [],
            "recent_builds": [],
            "issues": [],
            "alerts": [],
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

    fn make_context(config: OutputConfig) -> OutputContext {
        let stdout = SharedOutputBuffer::new().as_writer(true);
        let stderr = SharedOutputBuffer::new().as_writer(true);
        OutputContext::with_writers(config, stdout, stderr)
    }

    fn held_status() -> DaemonFullStatusResponse {
        let mut status = make_daemon_status();
        status.workers[0].status = "disabled".into();
        status.workers[0].admin_disable = Some(rch_common::bypass_record::AdminDisableRecord {
            worker_id: "builder-1".into(),
            reason: Some("operator review: do not infer a check from this text".into()),
            disabled_unix_ms: 1000,
            expires_unix_ms: None,
        });
        status
    }

    #[test]
    fn disabled_review_requires_an_explicit_valid_disk_floor() {
        assert!(validate_disable_review(None, None).is_ok());
        assert!(validate_disable_review(Some(DisabledWorkerCheck::Connectivity), None).is_ok());
        assert!(validate_disable_review(Some(DisabledWorkerCheck::CpuV3), None).is_ok());
        assert!(validate_disable_review(Some(DisabledWorkerCheck::Disk), Some(16.0)).is_ok());
        for invalid in [
            None,
            Some(0.0),
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
        ] {
            assert!(validate_disable_review(Some(DisabledWorkerCheck::Disk), invalid).is_err());
        }
        for check in [
            None,
            Some(DisabledWorkerCheck::Connectivity),
            Some(DisabledWorkerCheck::CpuV3),
        ] {
            assert!(validate_disable_review(check, Some(16.0)).is_err());
        }
    }

    #[test]
    fn disabled_review_reports_fresh_cpu_evidence_without_changing_the_hold() {
        let worker = make_worker();
        let status = held_status();
        let before = status.workers[0].admin_disable.clone();
        let mut result = mk("ok", None, None);
        result.latency_ms = Some(5);
        result.capabilities = Some(WorkerCapabilities {
            cpu_microarch_level: Some(3),
            ..Default::default()
        });
        attach_disable_review(
            &worker,
            Some(&status.workers[0]),
            Some(&status.workers[0]),
            Some(DisabledWorkerCheck::CpuV3),
            None,
            &mut result,
            45 * 86_400_000,
        );
        assert_eq!(
            result.disable_review.as_ref().unwrap().outcome,
            DisableReviewOutcome::ConditionCleared
        );
        assert!(result.admin_disable_status_known);
        assert_eq!(result.admin_disable, before);
        assert_eq!(status.workers[0].admin_disable, before);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["disable_review"]["check"], "cpu_v3");
        assert_eq!(json["disable_review"]["outcome"], "condition_cleared");
        assert_eq!(json["admin_disable"]["disabled_unix_ms"], 1000);
        let summary = summarize_probe_results(&[result]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.admin_disabled, 1);
        let inventory = worker_info_with_status(&worker, Some(&status), None);
        assert_eq!(inventory.admin_disable, before);
        assert!(
            inventory
                .admin_disable
                .unwrap()
                .describe(45 * 86_400_000)
                .contains("stale hold")
        );
    }

    #[test]
    fn disabled_cpu_and_connectivity_reviews_do_not_substitute_cached_evidence() {
        let mut result = mk("ok", None, None);
        result.latency_ms = Some(5);
        for (level, expected) in [
            (None, DisableReviewOutcome::Unknown),
            (Some(0), DisableReviewOutcome::Unknown),
            (Some(1), DisableReviewOutcome::ConditionPresent),
            (Some(2), DisableReviewOutcome::ConditionPresent),
            (Some(3), DisableReviewOutcome::ConditionCleared),
            (Some(4), DisableReviewOutcome::ConditionCleared),
            (Some(5), DisableReviewOutcome::Unknown),
        ] {
            result.capabilities = Some(WorkerCapabilities {
                cpu_microarch_level: level,
                ..Default::default()
            });
            assert_eq!(
                evaluate_disable_condition(DisabledWorkerCheck::CpuV3, None, &result).0,
                expected
            );
        }
        result.capabilities = None;
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::CpuV3, None, &result).0,
            DisableReviewOutcome::Unknown
        );
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::Connectivity, None, &result).0,
            DisableReviewOutcome::ConditionCleared
        );
        result.latency_ms = None;
        result.capabilities = Some(WorkerCapabilities {
            cpu_microarch_level: Some(4),
            ..Default::default()
        });
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::CpuV3, None, &result).0,
            DisableReviewOutcome::Unknown
        );
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::Connectivity, None, &result).0,
            DisableReviewOutcome::ConditionPresent
        );
    }

    #[test]
    #[cfg(unix)]
    fn direct_probe_requests_only_the_configured_literal_staging_root() {
        let mut worker = make_worker();
        let argv = |worker: &WorkerConfig| {
            let script = worker_capabilities_command(worker).unwrap();
            shell_words::split(script.lines().next_back().unwrap()).unwrap()
        };
        assert_eq!(argv(&worker), ["exec", "$RCH_WKR", "capabilities"]);
        let root = "/Volumes/Build Disk/$HOME/$(printf wrong)/'quote";
        worker.remote_base = Some(format!("{root}///"));
        assert_eq!(
            argv(&worker),
            ["exec", "$RCH_WKR", "capabilities", "--staging-root", root]
        );
        worker.remote_base = Some("/".into());
        assert!(worker_capabilities_command(&worker).is_err());
    }

    #[test]
    fn direct_probe_ignores_unsolicited_staging_and_keeps_project_capacity() {
        let reply = serde_json::json!({
            "build_disk_free_gb": 24.0, "build_disk_total_gb": 100.0,
            "staging_disk": {"root":"/old/work", "free_gb":1.0, "total_gb":32.0},
            "disk_mounts_v1": {"staging":{"mount_point":"/old"}}
        });
        let caps = parse_worker_capabilities(&make_worker(), &reply.to_string()).unwrap();
        assert!(caps.staging_disk.is_none());
        assert!(caps.disk_mounts_v1.staging.is_none());
        assert_eq!(caps.build_disk_gb(), (Some(24.0), Some(100.0)));
    }

    #[test]
    fn disabled_disk_review_binds_staging_to_the_probed_worker_before_clearance() {
        let mut worker = make_worker();
        let root = "/scratch/rch";
        worker.remote_base = Some(root.into());
        let status = held_status();
        let held = &status.workers[0];
        let review = |staging: serde_json::Value, tmp: f64| {
            let reply = serde_json::json!({
                "disk_free_gb": tmp, "disk_total_gb": 100.0,
                "tmp_disk_free_gb": tmp, "tmp_disk_total_gb": 100.0,
                "build_disk_free_gb": 55.0, "build_disk_total_gb": 100.0,
                "staging_disk": staging,
                "disk_mounts_v1": {"staging": {"mount_point": "/scratch"}}
            });
            let caps = parse_worker_capabilities(&worker, &reply.to_string()).unwrap();
            let mut result = mk("ok", None, None);
            result.latency_ms = Some(5);
            result.disk = disk_info_from_probe(Some(&caps), Some(held));
            result.capabilities = Some(caps);
            attach_disable_review(
                &worker,
                Some(held),
                Some(held),
                Some(DisabledWorkerCheck::Disk),
                Some(16.0),
                &mut result,
                2000,
            );
            assert_eq!(result.admin_disable, held.admin_disable);
            assert_eq!(result.status, "disabled");
            let review = result.disable_review.unwrap();
            (review, result.disk)
        };
        let sample = |path: &str, free: f64| serde_json::json!({"root":path, "free_gb":free, "total_gb":32.0});
        let (low, disk) = review(sample(root, 3.0), 24.0);
        assert_eq!(low.outcome, DisableReviewOutcome::ConditionPresent);
        assert!(low.detail.contains(root));
        assert_eq!(disk.build_disk_free_gb, Some(3.0));
        assert!(format_worker_disk(&disk).contains("/scratch"));
        for free in [16.0, 20.0] {
            let (clear, disk) = review(sample(root, free), 24.0);
            assert_eq!(clear.outcome, DisableReviewOutcome::ConditionCleared);
            assert_eq!(disk.build_disk_free_gb, Some(free));
        }
        for missing in [
            serde_json::Value::Null,
            sample("/different/rch", 32.0),
            serde_json::json!({"root":root}),
            sample(root, 33.0),
        ] {
            let (unknown, disk) = review(missing, 24.0);
            assert_eq!(unknown.outcome, DisableReviewOutcome::Unknown);
            assert!(unknown.detail.contains("staging"));
            assert!(disk.build_disk_free_gb.is_none());
            assert!(disk.pressure_mounts_v1.build.is_none());
        }
        let (low_tmp, _) = review(serde_json::Value::Null, 2.0);
        assert_eq!(low_tmp.outcome, DisableReviewOutcome::ConditionPresent);
    }

    #[test]
    fn disabled_disk_review_requires_every_fresh_mount_and_preserves_low_space_failure() {
        let mut result = mk("ok", None, None);
        result.latency_ms = Some(5);
        let complete = WorkerCapabilities {
            disk_free_gb: Some(16.0),
            disk_total_gb: Some(100.0),
            build_disk_free_gb: Some(16.0),
            build_disk_total_gb: Some(100.0),
            tmp_disk_free_gb: Some(16.0),
            tmp_disk_total_gb: Some(100.0),
            ..Default::default()
        };
        result.capabilities = Some(complete.clone());
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::Disk, Some(16.0), &result).0,
            DisableReviewOutcome::ConditionCleared
        );
        for free in [
            None,
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(-1.0),
            Some(101.0),
        ] {
            result.capabilities = Some(WorkerCapabilities {
                tmp_disk_free_gb: free,
                ..complete.clone()
            });
            assert_eq!(
                evaluate_disable_condition(DisabledWorkerCheck::Disk, Some(16.0), &result).0,
                DisableReviewOutcome::Unknown
            );
        }
        result.capabilities = Some(WorkerCapabilities {
            disk_free_gb: None,
            tmp_disk_free_gb: Some(8.0),
            ..complete
        });
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::Disk, Some(16.0), &result).0,
            DisableReviewOutcome::ConditionPresent
        );
        result.capabilities = None;
        result.disk.disk_free_gb = Some(1000.0);
        result.disk.disk_pressure_state = Some("healthy".into());
        result.disk.disk_measurement_source = Some("daemon");
        assert_eq!(
            evaluate_disable_condition(DisabledWorkerCheck::Disk, Some(16.0), &result).0,
            DisableReviewOutcome::Unknown
        );
    }

    #[test]
    fn disabled_review_refuses_changed_or_unknown_administrative_ownership() {
        let worker = make_worker();
        let before = held_status();
        let mut changed_reason = before.workers[0].clone();
        changed_reason.admin_disable.as_mut().unwrap().reason =
            Some("new operator decision".into());
        let mut changed_time = before.workers[0].clone();
        changed_time
            .admin_disable
            .as_mut()
            .unwrap()
            .disabled_unix_ms += 1;
        let mut changed_endpoint = before.workers[0].clone();
        changed_endpoint.host = "replacement".into();
        let mut invalid_record = before.workers[0].clone();
        invalid_record.admin_disable.as_mut().unwrap().worker_id = "different-worker".into();
        let mut legacy_disabled = before.workers[0].clone();
        legacy_disabled.admin_disable = None;
        for after in [
            None,
            Some(&changed_reason),
            Some(&changed_time),
            Some(&changed_endpoint),
            Some(&invalid_record),
            Some(&legacy_disabled),
        ] {
            let mut result = mk("ok", None, None);
            result.latency_ms = Some(5);
            attach_disable_review(
                &worker,
                Some(&before.workers[0]),
                after,
                Some(DisabledWorkerCheck::Connectivity),
                None,
                &mut result,
                2000,
            );
            assert_eq!(
                result.disable_review.as_ref().unwrap().outcome,
                DisableReviewOutcome::Unknown
            );
            if !result.admin_disable_status_known {
                assert_eq!(
                    result.admin_disable, before.workers[0].admin_disable,
                    "the earlier hold must remain visible as historical evidence"
                );
            }
        }
        let mut result = mk("ok", None, None);
        result.latency_ms = Some(5);
        attach_disable_review(
            &worker,
            None,
            Some(&before.workers[0]),
            Some(DisabledWorkerCheck::Connectivity),
            None,
            &mut result,
            2000,
        );
        assert_eq!(
            result.disable_review.as_ref().unwrap().outcome,
            DisableReviewOutcome::Unknown
        );
        attach_disable_review(
            &worker,
            Some(&before.workers[0]),
            None,
            Some(DisabledWorkerCheck::Connectivity),
            None,
            &mut result,
            2000,
        );
        assert!(!result.admin_disable_status_known);
        assert!(
            result.admin_disable.is_some(),
            "an unavailable daemon cannot silently erase the earlier hold"
        );
        let mut unavailable = mk("ok", None, None);
        unavailable.latency_ms = Some(5);
        attach_disable_review(
            &worker,
            Some(&before.workers[0]),
            None,
            None,
            None,
            &mut unavailable,
            2000,
        );
        assert_eq!(unavailable.status, "administrative_state_unknown");
        assert_eq!(unavailable.admin_disable, before.workers[0].admin_disable);
        let summary = summarize_probe_results(&[unavailable]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.admin_disabled, 0);
        assert_eq!(summary.admin_unknown, 1);
        let healthy = make_daemon_status();
        attach_disable_review(
            &worker,
            Some(&healthy.workers[0]),
            Some(&healthy.workers[0]),
            Some(DisabledWorkerCheck::Connectivity),
            None,
            &mut result,
            2000,
        );
        assert_eq!(
            result.disable_review.as_ref().unwrap().outcome,
            DisableReviewOutcome::NotDisabled
        );
        assert!(result.admin_disable.is_none());
        let mut legacy = mk("ok", None, None);
        legacy.latency_ms = Some(5);
        attach_disable_review(
            &worker,
            Some(&legacy_disabled),
            Some(&legacy_disabled),
            None,
            None,
            &mut legacy,
            2000,
        );
        assert_eq!(legacy.status, "disabled");
        assert!(!legacy.admin_disable_status_known);
        let summary = summarize_probe_results(&[legacy]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.admin_disabled, 1);

        let mut unknown = mk("ok", None, None);
        unknown.latency_ms = Some(5);
        attach_disable_review(&worker, None, None, None, None, &mut unknown, 2000);
        assert_eq!(unknown.status, "administrative_state_unknown");
        let summary = summarize_probe_results(&[unknown]);
        assert_eq!(summary.healthy, 0);
        assert_eq!(summary.admin_unknown, 1);

        for lifecycle in ["", "unknown", "new_state"] {
            let mut unrecognized = healthy.workers[0].clone();
            unrecognized.status = lifecycle.into();
            let mut result = mk("ok", None, None);
            result.latency_ms = Some(5);
            attach_disable_review(
                &worker,
                Some(&unrecognized),
                Some(&unrecognized),
                Some(DisabledWorkerCheck::Connectivity),
                None,
                &mut result,
                2000,
            );
            assert!(!result.admin_disable_status_known);
            assert!(result.admin_disable.is_none());
            assert_eq!(result.status, "administrative_state_unknown");
            assert_eq!(
                result.disable_review.as_ref().unwrap().outcome,
                DisableReviewOutcome::Unknown
            );
            let summary = summarize_probe_results(&[result]);
            assert_eq!(summary.healthy, 0);
            assert_eq!(summary.admin_unknown, 1);

            let mut historical = mk("ok", None, None);
            historical.latency_ms = Some(5);
            attach_disable_review(
                &worker,
                Some(&before.workers[0]),
                Some(&unrecognized),
                None,
                None,
                &mut historical,
                2000,
            );
            assert!(!historical.admin_disable_status_known);
            assert_eq!(historical.status, "administrative_state_unknown");
            assert_eq!(historical.admin_disable, before.workers[0].admin_disable);
        }
    }

    #[test]
    fn disk_visibility_preserves_zero_and_marks_daemon_pressure() {
        let mut status = make_daemon_status();
        let worker = &mut status.workers[0];
        worker.pressure_disk_free_gb = Some(0.0);
        worker.pressure_disk_free_ratio = Some(0.0);
        worker.pressure_state = Some("critical".to_string());
        worker.pressure_reason_code = Some("disk_free_critical".to_string());
        let disk = disk_info_from_daemon(Some(worker));
        assert_eq!(
            format_worker_disk(&disk),
            "Disk: 0.0 GiB free (0.0% free, daemon); pressure: CRITICAL (cached daemon)"
        );
        assert_eq!(
            disk.disk_pressure_reason.as_deref(),
            Some("disk_free_critical")
        );

        worker.pressure_disk_free_gb = Some(25.0);
        worker.pressure_disk_free_ratio = Some(0.125);
        worker.pressure_state = Some("warning".to_string());
        let disk = disk_info_from_daemon(Some(worker));
        assert!(format_worker_disk(&disk).contains("25.0 GiB free (12.5% free"));
        assert!(format_worker_disk(&disk).contains("pressure: WARNING"));

        worker.pressure_state = Some("telemetry_gap".to_string());
        worker.pressure_disk_free_gb = None;
        worker.pressure_disk_free_ratio = None;
        let disk = disk_info_from_daemon(Some(worker));
        assert!(format_worker_disk(&disk).starts_with("Disk: unknown"));
        assert!(format_worker_disk(&disk).contains("pressure: unknown"));
    }

    #[test]
    fn disk_mount_probe_does_not_relabel_fresh_data_with_a_cached_mount() {
        let mut status = make_daemon_status();
        let worker = &mut status.workers[0];
        worker.pressure_state = Some("critical".into());
        worker.pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "tightest":{"mount_point":"/old"},
            "build":{"mount_point":"/old"},
            "trigger":{"mount_point":"/tmp","fs_type":"tmpfs"}
        }))
        .unwrap();
        let caps = serde_json::from_value(serde_json::json!({
            "disk_free_gb":4.0, "disk_total_gb":32.0,
            "tmp_disk_free_gb":4.0, "tmp_disk_total_gb":32.0,
            "build_disk_free_gb":4.0, "build_disk_total_gb":16.0,
            "disk_mounts_v1":{"tmp":{"mount_point":"/tmp","fs_type":"tmpfs"},
                              "projects":{"mount_point":"/data","fs_type":"xfs"}}
        }))
        .unwrap();
        let fresh = disk_info_from_probe(Some(&caps), Some(worker));
        let text = format_worker_disk(&fresh);
        assert!(text.contains("4.0 GiB free on \"/tmp\" (tmpfs)"), "{text}");
        assert!(text.contains("build disk: 4.0 GiB free on \"/data\" (xfs)"));
        assert!(text.contains("CRITICAL on \"/tmp\" (tmpfs) (cached daemon)"));
        assert!(!text.contains("/old"));
        let mut staged = caps;
        staged.staging_disk = Some(rch_common::types::StagingDiskProbe {
            root: "/scratch/rch".into(),
            free_gb: Some(3.0),
            total_gb: Some(16.0),
        });
        staged.disk_mounts_v1.staging = Some(Box::new(rch_common::types::DiskMount {
            mount_point: "/scratch".into(),
            fs_type: None,
        }));
        let fresh = disk_info_from_probe(Some(&staged), Some(worker));
        assert_eq!(fresh.build_disk_free_gb, Some(3.0));
        assert_eq!(
            fresh.pressure_mounts_v1.build,
            staged.disk_mounts_v1.staging
        );
        staged.staging_disk.as_mut().unwrap().free_gb = None;
        let missing = disk_info_from_probe(Some(&staged), Some(worker));
        assert!(missing.build_disk_free_gb.is_none());
        assert!(missing.pressure_mounts_v1.build.is_none());
        let failed = disk_info_from_probe(None, Some(worker));
        assert!(failed.pressure_mounts_v1.tightest.is_none());
        assert!(failed.pressure_mounts_v1.build.is_none());
        assert_eq!(
            failed.pressure_mounts_v1.trigger,
            worker.pressure_mounts_v1.trigger
        );
    }

    #[test]
    fn disk_visibility_shows_the_build_disk_when_tmpfs_is_the_tightest_mount() {
        // GH #78: the slot count comes from the build disk, so show it when
        // the tightest mount printed first is a different filesystem.
        let mut status = make_daemon_status();
        let worker = &mut status.workers[0];
        worker.pressure_disk_free_gb = Some(13.9);
        worker.pressure_disk_free_ratio = Some(0.895);
        worker.pressure_build_disk_free_gb = Some(1700.0);
        worker.pressure_state = Some("healthy".to_string());
        let disk = disk_info_from_daemon(Some(worker));
        assert_eq!(disk.build_disk_free_gb, Some(1700.0));
        assert_eq!(
            format_worker_disk(&disk),
            "Disk: 13.9 GiB free (89.5% free, daemon); build disk: 1700.0 GiB free; \
             pressure: healthy (cached daemon)"
        );

        // Same filesystem: no duplicate figure.
        worker.pressure_build_disk_free_gb = Some(13.9);
        let disk = disk_info_from_daemon(Some(worker));
        assert!(!format_worker_disk(&disk).contains("build disk"));

        let capabilities = WorkerCapabilities {
            disk_free_gb: Some(13.9),
            disk_total_gb: Some(15.5),
            build_disk_free_gb: Some(1700.0),
            build_disk_total_gb: Some(1900.0),
            ..Default::default()
        };
        let disk = disk_info_from_probe(Some(&capabilities), None);
        assert_eq!(disk.build_disk_free_gb, Some(1700.0));
        assert!(format_worker_disk(&disk).contains("; build disk: 1700.0 GiB free;"));
    }

    #[test]
    fn disk_visibility_probe_uses_fresh_measurements_and_cached_pressure() {
        let mut status = make_daemon_status();
        status.workers[0].pressure_disk_free_gb = Some(5.0);
        status.workers[0].pressure_disk_free_ratio = Some(0.025);
        status.workers[0].pressure_state = Some("critical".to_string());
        let capabilities = WorkerCapabilities {
            disk_free_gb: Some(25.0),
            disk_total_gb: Some(200.0),
            ..Default::default()
        };
        let disk = disk_info_from_probe(Some(&capabilities), Some(&status.workers[0]));
        assert_eq!(
            format_worker_disk(&disk),
            "Disk: 25.0 GiB free (12.5% free, probe); pressure: CRITICAL (cached daemon)"
        );

        // Failure to obtain fresh measurements cannot reuse the cached 5 GiB.
        let failed = disk_info_from_probe(None, Some(&status.workers[0]));
        assert!(failed.disk_free_gb.is_none());
        assert!(failed.disk_free_ratio.is_none());
        assert!(failed.disk_measurement_source.is_none());
        assert_eq!(failed.disk_pressure_state.as_deref(), Some("critical"));

        let without_daemon = disk_info_from_probe(Some(&capabilities), None);
        assert!(format_worker_disk(&without_daemon).contains("25.0 GiB free"));
        assert!(format_worker_disk(&without_daemon).ends_with("pressure: unknown"));
        assert!(format_worker_disk(&disk_info_from_daemon(None)).starts_with("Disk: unknown"));
    }

    #[test]
    fn disk_visibility_rejects_invalid_measurements_without_inventing_zero() {
        let mut capabilities = WorkerCapabilities {
            disk_free_gb: Some(25.0),
            ..Default::default()
        };
        for total in [
            None,
            Some(0.0),
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(10.0),
        ] {
            capabilities.disk_total_gb = total;
            let disk = disk_info_from_probe(Some(&capabilities), None);
            assert_eq!(disk.disk_free_gb, Some(25.0));
            assert!(disk.disk_free_ratio.is_none(), "invalid total {total:?}");
        }
        capabilities.disk_total_gb = Some(200.0);
        for free in [None, Some(-1.0), Some(f64::NAN), Some(f64::INFINITY)] {
            capabilities.disk_free_gb = free;
            let disk = disk_info_from_probe(Some(&capabilities), None);
            assert!(disk.disk_free_gb.is_none());
            assert!(disk.disk_free_ratio.is_none());
        }
        capabilities.disk_free_gb = Some(0.0);
        let disk = disk_info_from_probe(Some(&capabilities), None);
        assert_eq!(disk.disk_free_gb, Some(0.0));
        assert_eq!(disk.disk_free_ratio, Some(0.0));

        let mut status = make_daemon_status();
        status.workers[0].pressure_disk_free_gb = Some(f64::NAN);
        for ratio in [f64::NAN, f64::INFINITY, -0.1, 1.1] {
            status.workers[0].pressure_disk_free_ratio = Some(ratio);
            let disk = disk_info_from_daemon(Some(&status.workers[0]));
            assert!(disk.disk_free_gb.is_none());
            assert!(disk.disk_free_ratio.is_none());
        }
    }

    #[test]
    fn disk_visibility_list_and_probe_json_toon_preserve_numbers_and_nulls() {
        use crate::ui::context::OutputFormat;

        let mut status = make_daemon_status();
        status.workers[0].pressure_state = Some("warning".to_string());
        status.workers[0].pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "trigger":{"mount_point":"/tmp","fs_type":"tmpfs"}
        }))
        .unwrap();
        for free in [Some(25.0), Some(0.0), None] {
            let known = free.is_some();
            status.workers[0].pressure_disk_free_gb = free;
            status.workers[0].pressure_disk_free_ratio = free.map(|free| free / 200.0);
            let disk = disk_info_from_daemon(known.then_some(&status.workers[0]));
            let mut info = WorkerInfo::from(&make_worker());
            info.disk = disk;
            let mut probe = mk("ok", None, None);
            probe.latency_ms = Some(42);
            let capabilities = WorkerCapabilities {
                disk_free_gb: free,
                disk_total_gb: Some(200.0),
                ..Default::default()
            };
            probe.disk =
                disk_info_from_probe(Some(&capabilities), known.then_some(&status.workers[0]));
            let payloads = [
                serde_json::to_value(WorkersListResponse {
                    workers: vec![info],
                    count: 1,
                })
                .unwrap(),
                serde_json::to_value(WorkersProbeResponse {
                    summary: summarize_probe_results(std::slice::from_ref(&probe)),
                    results: vec![probe],
                })
                .unwrap(),
            ];
            for (payload, collection) in payloads.iter().zip(["workers", "results"]) {
                for format in [OutputFormat::Json, OutputFormat::Toon] {
                    let stdout = SharedOutputBuffer::new();
                    let stderr = SharedOutputBuffer::new();
                    let ctx = OutputContext::with_writers(
                        OutputConfig {
                            json: true,
                            format,
                            ..Default::default()
                        },
                        stdout.as_writer(true),
                        stderr.as_writer(true),
                    );
                    ctx.json(&ApiResponse::ok("workers", payload)).unwrap();
                    let output = stdout.to_string_lossy();
                    let json = match format {
                        OutputFormat::Json => output,
                        OutputFormat::Toon => toon_rust::toon_to_json(&output).unwrap(),
                    };
                    let decoded: serde_json::Value = serde_json::from_str(&json).unwrap();
                    let worker = &decoded["data"][collection][0];
                    if known {
                        assert_eq!(worker["disk_free_gb"].as_f64(), free);
                        assert_eq!(
                            worker["disk_free_ratio"].as_f64(),
                            free.map(|free| free / 200.0)
                        );
                        assert_eq!(worker["disk_pressure_state"], "warning");
                        assert_eq!(worker["disk_pressure_source"], "daemon");
                        let cause = &worker["pressure_mounts_v1"]["trigger"];
                        assert_eq!(cause["mount_point"], "/tmp");
                        assert_eq!(cause["fs_type"], "tmpfs");
                        assert_eq!(
                            worker["disk_measurement_source"],
                            if collection == "workers" {
                                "daemon"
                            } else {
                                "probe"
                            }
                        );
                    } else {
                        assert!(worker.get("pressure_mounts_v1").is_none());
                        for key in [
                            "disk_free_gb",
                            "disk_free_ratio",
                            "disk_pressure_state",
                            "disk_measurement_source",
                            "disk_pressure_source",
                            "disk_pressure_reason",
                        ] {
                            assert_eq!(worker.get(key), Some(&serde_json::Value::Null));
                        }
                    }
                    if collection == "results" {
                        // TOON decodes numeric literals through f64, so 42
                        // returns as JSON 42.0. Require the same numeric value.
                        assert_eq!(worker["latency_ms"].as_f64(), Some(42.0));
                        if format == OutputFormat::Json {
                            assert_eq!(worker["latency_ms"].as_u64(), Some(42));
                        }
                    }
                    assert!(stderr.to_string_lossy().is_empty());
                }
            }
        }
    }

    #[test]
    fn workers_list_uses_live_capacity_including_zero_for_all_formats() {
        let mut status = make_daemon_status();
        let worker = make_worker();
        for effective in [3, 0] {
            status.workers[0].total_slots = effective;
            let info = worker_info_with_status(&worker, Some(&status), None);
            assert_eq!(info.total_slots, effective);
            let json = serde_json::to_value(&info).unwrap();
            assert_eq!(json["total_slots"], effective);
            assert_eq!(info.priority, 100);
            assert_eq!(info.host, "127.0.0.1");
            assert_eq!(worker.total_slots, 8);
        }
    }

    #[test]
    fn workers_list_retains_configured_capacity_without_matching_live_status() {
        let worker = make_worker();
        let offline = worker_info_with_status(&worker, None, None);
        assert_eq!(offline.total_slots, 8);

        let mut status = make_daemon_status();
        status.workers[0].id = "different-worker".to_string();
        status.workers[0].total_slots = 0;
        let missing = worker_info_with_status(&worker, Some(&status), None);
        assert_eq!(missing.total_slots, 8);
    }

    #[test]
    fn reused_worker_id_does_not_inherit_the_previous_endpoint_readings() {
        let mut status = held_status();
        let live = &mut status.workers[0];
        live.total_slots = 0;
        live.pressure_disk_free_gb = Some(1.0);
        live.pressure_state = Some("critical".into());
        live.pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "trigger": {"mount_point":"/old"}
        }))
        .unwrap();
        let scores = serde_json::from_value(serde_json::json!({"workers":[{
            "worker_id":"builder-1", "status":"disabled",
            "speedscore":{"total":79.0, "cpu_score":80.0, "memory_score":82.0,
                "disk_score":81.0, "network_score":78.0, "compilation_score":74.0,
                "measured_at":"2026-01-01T00:00:00Z", "version":1}
        }]}))
        .unwrap();
        let original = worker_info_with_status(&make_worker(), Some(&status), Some(&scores));
        assert_eq!(original.total_slots, 0);
        assert_eq!(original.disk.disk_free_gb, Some(1.0));
        assert_eq!(original.speedscore, Some(79.0));
        assert!(original.admin_disable.is_some());
        let style = crate::ui::theme::Style::new(false, true, false);
        for (host, user) in [("127.0.0.2", "ubuntu"), ("127.0.0.1", "replacement")] {
            let worker = WorkerConfig {
                host: host.into(),
                user: user.into(),
                ..make_worker()
            };
            let info = worker_info_with_status(&worker, Some(&status), Some(&scores));
            assert_eq!(info.total_slots, 8);
            assert!(info.speedscore.is_none());
            assert!(info.admin_disable.is_none());
            assert!(info.disk.disk_free_gb.is_none());
            assert!(info.disk.disk_pressure_state.is_none());
            let cached = matching_worker_status(&worker, Some(&status));
            let probe = disk_info_from_probe(None, cached);
            assert!(probe.disk_pressure_state.is_none());
            assert!(probe.pressure_mounts_v1.trigger.is_none());
            let text = render_worker_verbose_lines(&worker, Some(&status), &style).join("\n");
            assert!(text.contains("no matching worker endpoint"));
            assert!(!text.contains("ssh timeout"));
        }
    }

    #[test]
    fn pinned_only_is_a_known_reservation_without_an_administrative_hold() {
        let worker = make_worker();
        let mut status = make_daemon_status();
        status.workers[0].status = "pinned_only".into();
        let live = matching_worker_status(&worker, Some(&status));
        let mut result = mk("ok", None, None);
        attach_disable_review(
            &worker,
            live,
            live,
            Some(DisabledWorkerCheck::Connectivity),
            None,
            &mut result,
            2000,
        );
        assert!(result.admin_disable_status_known);
        assert!(result.admin_disable.is_none());
        assert_eq!(result.status, "ok");
        assert_eq!(
            result.disable_review.unwrap().outcome,
            DisableReviewOutcome::NotDisabled
        );
        let style = crate::ui::theme::Style::new(false, true, false);
        let text = render_worker_verbose_lines(&worker, Some(&status), &style).join("\n");
        assert!(text.contains("Pinned only"));
    }

    #[test]
    fn source_topology_list_and_capabilities_render_scoped_refusal() {
        let mut status = make_daemon_status();
        let mismatch: rch_common::SourceTopologyMismatch = serde_json::from_value(
            serde_json::json!({
                "topology": {"canonical_root": "/Users/dispatcher/projects", "alias_root": "/dp"},
                "detail": "canonical resolves to /Users/dispatcher/projects; alias resolves to /data/projects"
            }),
        )
        .unwrap();
        status.workers[0].source_topology_mismatches = vec![mismatch.clone()];
        let worker = make_worker();
        let info = worker_info_with_status(&worker, Some(&status), None);
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(
            json["source_topology_mismatches"][0]["topology"]["alias_root"],
            "/dp"
        );
        assert_eq!(info.total_slots, worker.total_slots);
        let warnings = source_topology_warnings(&info.id, &info.source_topology_mismatches);
        assert_eq!(warnings.len(), 1);
        for expected in [
            worker.id.as_str(),
            "/Users/dispatcher/projects",
            "/dp",
            "/data/projects",
            "Choose a compatible worker",
            "rch workers capabilities --refresh",
        ] {
            assert!(warnings[0].contains(expected), "{}", warnings[0]);
        }
        let capabilities: WorkerCapabilitiesFromApi = serde_json::from_value(serde_json::json!({
            "id": worker.id.as_str(), "host": worker.host, "user": worker.user,
            "capabilities": {}, "source_topology_mismatches": [mismatch]
        }))
        .unwrap();
        assert_eq!(
            source_topology_warnings(&capabilities.id, &capabilities.source_topology_mismatches),
            warnings,
        );
        status.workers[0].id = "another-worker".into();
        assert!(
            worker_info_with_status(&worker, Some(&status), None)
                .source_topology_mismatches
                .is_empty()
        );
        assert!(
            worker_info_with_status(&worker, None, None)
                .source_topology_mismatches
                .is_empty()
        );
    }

    #[test]
    fn test_workers_list_verbose_shows_extra_columns() {
        let worker = make_worker();
        let status = make_daemon_status();
        let style = crate::ui::theme::Style::new(false, true, false);
        let output = render_worker_verbose_lines(&worker, Some(&status), &style).join("\n");

        assert!(output.contains("Circuit"));
        assert!(output.contains("In Use"));
        assert!(output.contains("Status"));
        assert!(output.contains("LastErr"));
        assert!(output.contains("Recover"));
        assert!(output.contains("SSH Key"));
        assert!(output.contains("ssh timeout"));
        assert!(output.contains("~/.ssh/rch_test"));
    }

    #[test]
    fn test_workers_list_normal_hides_extra_columns() {
        let normal_ctx = make_context(OutputConfig::default());
        assert!(!workers_list_verbose_enabled(&normal_ctx));

        let verbose_ctx = make_context(OutputConfig {
            verbose: true,
            ..Default::default()
        });
        assert!(workers_list_verbose_enabled(&verbose_ctx));

        let verbose_json_ctx = make_context(OutputConfig {
            json: true,
            verbose: true,
            ..Default::default()
        });
        assert!(!workers_list_verbose_enabled(&verbose_json_ctx));
    }
}

#[cfg(test)]
mod worker_action_failure_tests {
    use super::worker_action_receipt;

    #[test]
    fn daemon_status_field_decides_success_and_failure() {
        let ok = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n\
                  {\"status\":\"ok\",\"worker_id\":\"hz4\",\"action\":\"enable\",\
                  \"message\":\"no error\"}";
        assert!(worker_action_receipt(ok, "hz4", "enable").is_ok());
        assert!(worker_action_receipt(ok, "other", "enable").is_err());
        assert!(worker_action_receipt(ok, "hz4", "disable").is_err());

        let unknown = "HTTP/1.0 200 OK\r\n\r\n{\"status\":\"error\",\"worker_id\":\"nope\",\
                       \"action\":\"enable\",\"message\":\"Worker 'nope' not found\"}";
        assert_eq!(
            worker_action_receipt(unknown, "nope", "enable").unwrap_err(),
            "Worker 'nope' not found"
        );

        let no_message = "{\"status\":\"error\",\"worker_id\":\"x\",\"action\":\"drain\"}";
        assert_eq!(
            worker_action_receipt(no_message, "x", "drain").unwrap_err(),
            no_message
        );
    }

    #[test]
    fn legacy_ok_is_explicit_and_incomplete_replies_never_confirm_a_change() {
        assert!(worker_action_receipt("OK\n", "x", "enable").is_ok());
        assert_eq!(
            worker_action_receipt("Internal Error: boom", "x", "enable").unwrap_err(),
            "Internal Error: boom"
        );
        for reply in [
            "",
            "HTTP/1.0 200 OK\r\n\r\n",
            "HTTP/1.0 503 Unavailable\r\n\r\n{\"status\":\"ok\"}",
            "{\"status\":\"ok\"",
            "pending",
            "null",
        ] {
            assert!(
                worker_action_receipt(reply, "x", "enable").is_err(),
                "{reply:?}"
            );
        }
    }
}
