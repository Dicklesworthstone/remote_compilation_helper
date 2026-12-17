//! Worker binary deployment commands.
//!
//! This module contains commands for deploying the rch-wkr binary to
//! remote workers via SCP.

use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use anyhow::{Context, Result};
use rch_common::ssh_utils::shell_escape_path_with_home;
use rch_common::{ApiError, ApiResponse, ErrorCode, WorkerConfig};
use serde::Serialize;
use std::path::{Path, PathBuf};
use tokio::process::Command;

use super::helpers::{
    classify_ssh_error_message, major_version_mismatch, setup_targets, ssh_key_path_from_identity,
};

// =============================================================================
// Workers Deploy Binary Command
// =============================================================================

/// An update requests every enabled worker. Resolve the whole selection
/// before touching the local installation and never reload it during deploy.
pub(crate) struct FleetUpdatePlan {
    workers: Vec<WorkerConfig>,
}

impl FleetUpdatePlan {
    pub(crate) fn load() -> Result<Self> {
        let workers = setup_targets(None, true)?;
        let mut ids = std::collections::HashSet::new();
        let local_os = std::env::consts::OS;
        for worker in &workers {
            let id = worker.id.as_str();
            if !ids.insert(id) {
                return Err(ApiError::new(
                    ErrorCode::ConfigInvalidWorker,
                    format!("More than one enabled worker has ID {id:?}"),
                )
                .into());
            }
            let os = rch_common::declared_os(&worker.tags);
            if !worker_os_matches_local(os.as_deref(), local_os)
                || worker
                    .tags
                    .iter()
                    .filter_map(|tag| tag.strip_prefix("os:"))
                    .any(|tag| !worker_os_matches_local(Some(tag.trim()), local_os))
            {
                return Err(ApiError::new(
                    ErrorCode::ConfigInvalidWorker,
                    format!("Worker {id:?} cannot use this host's {local_os} binary"),
                )
                .with_context("worker_id", id)
                .with_remediation([
                    "Update locally without --fleet, then deploy each worker from a matching host.",
                ])
                .into());
            }
        }
        Ok(Self { workers })
    }

    pub(crate) fn worker_ids(&self) -> Vec<&str> {
        self.workers
            .iter()
            .map(|worker| worker.id.as_str())
            .collect()
    }

    /// Only the sibling verified by the updater is eligible. A standalone
    /// deployment may search PATH and return a survey with failed rows.
    pub(crate) async fn deploy(
        &self,
        binary: &Path,
        version: &str,
        backup: &Path,
        ctx: &OutputContext,
    ) -> Result<ApiResponse<serde_json::Value>> {
        let mut results = Vec::with_capacity(self.workers.len());
        for worker in &self.workers {
            results.push(deploy_binary_to_worker(worker, binary, version, false, false, ctx).await);
        }
        self.report(version, backup, results)
    }

    fn report(
        &self,
        version: &str,
        backup: &Path,
        results: Vec<DeployResult>,
    ) -> Result<ApiResponse<serde_json::Value>> {
        let failed: Vec<_> = self
            .workers
            .iter()
            .enumerate()
            .filter_map(|(index, worker)| {
                let id = worker.id.as_str();
                let confirmed = results.get(index).is_some_and(|row| {
                    row.worker_id == id
                        && row.success
                        && row.remote_version.as_deref() == Some(version)
                });
                (!confirmed).then_some(id)
            })
            .collect();
        if !failed.is_empty() || results.len() != self.workers.len() {
            let backup = backup.display().to_string();
            let failed_ids = if failed.is_empty() {
                "unexpected deployment results".to_owned()
            } else {
                failed.join(", ")
            };
            return Err(ApiError::new(
                ErrorCode::WorkerStateError,
                format!("Local update to {version} succeeded (backup {backup}). Fleet update incomplete for {failed_ids}"),
            )
            .with_context("installed_version", version)
            .with_context("backup_path", backup)
            .with_context("failed_workers", failed_ids)
            .with_remediation([
                "Inspect the affected workers with rch workers probe and retry with rch workers deploy-binary WORKER.",
            ])
            .into());
        }
        Ok(deployment_response(Some(version), results))
    }
}

fn deployment_response(
    version: Option<&str>,
    results: Vec<DeployResult>,
) -> ApiResponse<serde_json::Value> {
    ApiResponse::ok(
        "workers deploy-binary",
        serde_json::json!({ "local_version": version, "results": results }),
    )
}

/// Deploy rch-wkr binary to workers.
///
/// Finds the local rch-wkr binary, checks version on remote workers,
/// and deploys if needed using scp. Falls back to user directories
/// if /usr/local/bin requires sudo.
pub async fn workers_deploy_binary(
    worker_id: Option<String>,
    all: bool,
    force: bool,
    dry_run: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();

    let workers = setup_targets(worker_id.as_deref(), all)?;

    // The deployed artifact is THIS host's rch-wkr binary, so it can only run
    // on workers with the same OS. Deploying across platforms bricks the
    // worker's agent (a Linux ELF was once pushed over a Windows worker's
    // .exe, taking it out of the fleet until someone noticed — bd-jdcxd).
    // Unlabelled workers are the historical Linux fleet.
    let local_os = std::env::consts::OS;
    let (target_workers, os_mismatched): (Vec<&WorkerConfig>, Vec<&WorkerConfig>) =
        workers.iter().partition(|w| {
            worker_os_matches_local(rch_common::types::declared_os(&w.tags).as_deref(), local_os)
        });

    let mut results: Vec<DeployResult> = Vec::new();
    for worker in &os_mismatched {
        let worker_os =
            rch_common::types::declared_os(&worker.tags).unwrap_or_else(|| "linux".to_string());
        if !ctx.is_json() {
            println!(
                "{} Skipping {}: worker os '{}' does not match this host's binary platform '{}'. \
                 Deploy from a matching host or build rch-wkr on the worker itself.",
                StatusIndicator::Warning.display(style),
                style.highlight(worker.id.as_str()),
                worker_os,
                local_os,
            );
        }
        results.push(DeployResult {
            worker_id: worker.id.to_string(),
            success: false,
            deployed: false,
            local_version: String::new(),
            remote_version: None,
            error: Some(format!(
                "os mismatch: worker os '{worker_os}', local binary platform '{local_os}'"
            )),
        });
    }
    if target_workers.is_empty() {
        if ctx.is_json() {
            ctx.json(&deployment_response(None, results))?;
        }
        return Ok(());
    }

    // Find local binary
    let local_binary = find_local_binary("rch-wkr")?;
    let local_version = get_binary_version(&local_binary).await?;

    if !ctx.is_json() {
        println!(
            "{} Found local rch-wkr {} at {}",
            StatusIndicator::Success.display(style),
            style.highlight(&local_version),
            style.muted(&local_binary.display().to_string())
        );
        println!();
    }

    // Deploy to each worker
    for worker in target_workers {
        let result =
            deploy_binary_to_worker(worker, &local_binary, &local_version, force, dry_run, ctx)
                .await;
        results.push(result);
    }

    // Output JSON response if needed
    if ctx.is_json() {
        ctx.json(&deployment_response(Some(&local_version), results))?;
    }

    Ok(())
}

// =============================================================================
// Helper Functions
// =============================================================================

/// Whether a worker's declared OS can run a binary built on `local_os`
/// (`std::env::consts::OS` values). Workers with no declared OS are the
/// historical unlabelled Linux fleet.
fn worker_os_matches_local(declared_os: Option<&str>, local_os: &str) -> bool {
    declared_os
        .unwrap_or("linux")
        .eq_ignore_ascii_case(local_os)
}

/// Find local binary path.
pub(super) fn find_local_binary(name: &str) -> Result<PathBuf> {
    // Check if running from cargo target directory
    let exe = std::env::current_exe()?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Cannot get exe directory"))?;

    // Check same directory as current executable
    let same_dir = exe_dir.join(name);
    if same_dir.exists() {
        return Ok(same_dir);
    }

    // Check if it's in PATH
    if let Ok(output) = std::process::Command::new("which").arg(name).output()
        && output.status.success()
    {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            return Ok(PathBuf::from(path));
        }
    }

    // Check common locations
    let common_paths = ["/usr/local/bin", "/usr/bin", "~/.cargo/bin", "~/.local/bin"];

    for base in common_paths {
        let expanded = shellexpand::tilde(base);
        let path = PathBuf::from(expanded.as_ref()).join(name);
        if path.exists() {
            return Ok(path);
        }
    }

    Err(anyhow::anyhow!(
        "Could not find '{}' binary. Make sure it's built and in PATH.",
        name
    ))
}

async fn run_worker_version(cmd: &mut Command) -> Result<std::process::Output> {
    use std::process::Stdio;
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("cannot run worker version probe")?;
    crate::update::collect_version_probe(child, "rch-wkr", std::time::Duration::from_secs(30)).await
}

/// Get version string from binary.
pub(super) async fn get_binary_version(path: &Path) -> Result<String> {
    let output = run_worker_version(Command::new(path).arg("--version")).await?;
    anyhow::ensure!(
        output.status.success() && output.stderr.is_empty(),
        "local rch-wkr version probe failed"
    );

    worker_version(&output.stdout)
}

fn worker_version(stdout: &[u8]) -> Result<String> {
    let line = std::str::from_utf8(stdout)?.trim();
    let mut fields = line.split_whitespace();
    let name = fields.next().unwrap_or_default();
    let version = fields.next().context("missing rch-wkr version")?;
    anyhow::ensure!(
        matches!(name, "rch-wkr" | "rch-wkr.exe")
            && !line.chars().any(char::is_control)
            && crate::update::Version::parse(version).is_ok(),
        "invalid rch-wkr version response"
    );
    Ok(version.to_owned())
}

/// Deploy binary to a single worker.
async fn deploy_binary_to_worker(
    worker: &WorkerConfig,
    local_binary: &Path,
    local_version: &str,
    force: bool,
    dry_run: bool,
    ctx: &OutputContext,
) -> DeployResult {
    let style = ctx.theme();

    if !ctx.is_json() {
        print!(
            "  {} {}@{} ... ",
            StatusIndicator::Info.display(style),
            style.highlight(&worker.user),
            style.highlight(&worker.host)
        );
    }

    // Only explicit absence or a version mismatch permits an ordinary
    // replacement. An unreadable reply is not evidence of absence.
    let remote_version = match get_remote_version(worker).await {
        Ok(version) => version,
        Err(_) if force => None,
        Err(error) => {
            if !ctx.is_json() {
                println!("{}", style.error(&format!("FAILED: {error:#}")));
            }
            return DeployResult {
                worker_id: worker.id.to_string(),
                success: false,
                deployed: false,
                local_version: local_version.to_string(),
                remote_version: None,
                error: Some(format!("{error:#}")),
            };
        }
    };

    // Determine if we need to deploy
    let needs_deploy = if force {
        true
    } else if let Some(ref rv) = remote_version {
        major_version_mismatch(local_version, rv) || rv != local_version
    } else {
        true // Not installed
    };

    if !needs_deploy {
        if !ctx.is_json() {
            println!(
                "{} (already at {})",
                style.success("OK"),
                style.muted(remote_version.as_deref().unwrap_or("?"))
            );
        }
        return DeployResult {
            worker_id: worker.id.to_string(),
            success: true,
            deployed: false,
            local_version: local_version.to_string(),
            remote_version,
            error: None,
        };
    }

    if dry_run {
        if !ctx.is_json() {
            println!(
                "{} (would deploy {} → {})",
                style.info("DRY-RUN"),
                style.muted(remote_version.as_deref().unwrap_or("none")),
                style.highlight(local_version)
            );
        }
        return DeployResult {
            worker_id: worker.id.to_string(),
            success: true,
            deployed: false,
            local_version: local_version.to_string(),
            remote_version,
            error: Some("dry-run".to_string()),
        };
    }

    // Deploy via SCP
    match deploy_via_scp(worker, local_binary).await {
        Ok(remote_path) => {
            if !ctx.is_json() {
                println!(
                    "{} (deployed to {})",
                    style.success("OK"),
                    style.muted(remote_path)
                );
            }
            DeployResult {
                worker_id: worker.id.to_string(),
                success: true,
                deployed: true,
                local_version: local_version.to_string(),
                remote_version: Some(local_version.to_string()),
                error: None,
            }
        }
        Err(e) => {
            if !ctx.is_json() {
                println!("{}", style.error(&format!("FAILED: {e:#}")));
            }
            DeployResult {
                worker_id: worker.id.to_string(),
                success: false,
                deployed: false,
                local_version: local_version.to_string(),
                remote_version,
                error: Some(format!("{e:#}")),
            }
        }
    }
}

/// Get remote rch-wkr version via SSH.
pub(super) async fn get_remote_version(worker: &WorkerConfig) -> Result<Option<String>> {
    let mut cmd = Command::new("ssh");
    cmd.arg("-o").arg("BatchMode=yes");
    cmd.arg("-o").arg("ConnectTimeout=10");
    cmd.arg("-i").arg(&worker.identity_file);
    if let Some(opts) = rch_common::ssh_utils::identities_only_args(&worker.identity_file) {
        cmd.args(opts);
    }

    let target = format!("{}@{}", worker.user, worker.host);
    cmd.arg(&target);
    cmd.arg(worker_version_command());
    let output = run_worker_version(&mut cmd).await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let key_path = ssh_key_path_from_identity(Some(&worker.identity_file));
        let ssh_error = classify_ssh_error_message(
            &worker.host,
            &worker.user,
            key_path,
            &stderr,
            std::time::Duration::from_secs(10),
        );
        return Err(ssh_error.into());
    }

    remote_worker_version(&output.stdout)
}

fn remote_worker_version(stdout: &[u8]) -> Result<Option<String>> {
    if stdout == b"RCH_WKR_NOT_INSTALLED\n" {
        return Ok(None);
    }
    worker_version(stdout).map(Some)
}

fn worker_version_command() -> String {
    format!(
        "{}\nif rch_wkr_locate; then exec \"$RCH_WKR\" --version; fi\n\
         [ -z \"${{RCH_WKR_BIN-}}\" ] || exit 127\n\
         echo RCH_WKR_NOT_INSTALLED",
        rch_common::wkr_locate::WKR_LOCATE_SHELL
    )
}

/// Deploy binary via SCP to remote worker.
pub(super) async fn deploy_via_scp(
    worker: &WorkerConfig,
    local_binary: &Path,
) -> Result<&'static str> {
    crate::fleet::ensure_binary_matches_worker(worker, local_binary).await?;
    // Try /usr/local/bin first, then fall back to ~/.local/bin
    let remote_paths = [
        ("/usr/local/bin/rch-wkr", "/usr/local/bin"),
        ("~/.local/bin/rch-wkr", "~/.local/bin"),
    ];
    let mut failures = Vec::new();
    let target = format!("{}@{}", worker.user, worker.host);

    for (remote_path, dir) in remote_paths {
        // Ensure target directory exists
        let mut mkdir_cmd = Command::new("ssh");
        mkdir_cmd.arg("-o").arg("BatchMode=yes");
        mkdir_cmd.arg("-o").arg("ConnectTimeout=10");
        mkdir_cmd.arg("-i").arg(&worker.identity_file);
        if let Some(opts) = rch_common::ssh_utils::identities_only_args(&worker.identity_file) {
            mkdir_cmd.args(opts);
        }

        mkdir_cmd.arg(&target);
        mkdir_cmd.arg(remote_mkdir_command(dir)?);

        mkdir_cmd.kill_on_drop(true);
        let mkdir_output =
            tokio::time::timeout(std::time::Duration::from_secs(30), mkdir_cmd.output())
                .await
                .context("remote directory creation timed out")??;
        if !mkdir_output.status.success() {
            failures.push(deploy_failure(remote_path, "mkdir", &mkdir_output));
            continue;
        }

        // Share the fleet installer's staged checksum/startup checks and
        // atomic rename. A failed upload must leave the live worker intact.
        match crate::fleet::copy_binary_via_scp(worker, local_binary, remote_path).await {
            Ok(()) => {
                // The switch already happened. A failed handshake must not
                // trigger another upload to the fallback location.
                crate::fleet::verify_worker_installation(worker, remote_path)
                    .await
                    .with_context(|| format!("switched {remote_path} but verification failed"))?;
                return Ok(remote_path);
            }
            Err(error) => failures.push(format!("{remote_path}: {error:#}")),
        }
    }

    if failures.is_empty() {
        Err(anyhow::anyhow!(
            "Failed to deploy to any location on {}",
            worker.host
        ))
    } else {
        Err(anyhow::anyhow!(
            "Failed to deploy to any location on {} ({})",
            worker.host,
            failures.join("; ")
        ))
    }
}

fn remote_mkdir_command(dir: &str) -> Result<String> {
    let escaped_dir = remote_shell_path(dir)?;
    Ok(format!("mkdir -p -- {escaped_dir}"))
}

fn remote_shell_path(path: &str) -> Result<String> {
    shell_escape_path_with_home(path)
        .ok_or_else(|| anyhow::anyhow!("Remote path contains unsupported control characters"))
}

fn deploy_failure(remote_path: &str, stage: &str, output: &std::process::Output) -> String {
    format!(
        "{remote_path}: {stage} failed: {}",
        command_failure_summary(output)
    )
}

fn command_failure_summary(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        stdout.trim()
    } else {
        detail
    };

    match output.status.code() {
        Some(code) if detail.is_empty() => format!("exit {code}"),
        Some(code) => format!("exit {code}: {detail}"),
        None if detail.is_empty() => "terminated by signal".to_string(),
        None => format!("terminated by signal: {detail}"),
    }
}

// =============================================================================
// Response Types
// =============================================================================

/// Result of deploying to a single worker.
#[derive(Debug, Clone, Serialize)]
struct DeployResult {
    worker_id: String,
    success: bool,
    deployed: bool,
    local_version: String,
    remote_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::TestConfigDirGuard;

    #[test]
    fn fleet_update_rejects_an_unsafe_member_before_any_deployment() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = TestConfigDirGuard::new(dir.path().to_owned());
        let local = std::env::consts::OS;
        let other = if local == "linux" { "windows" } else { "linux" };
        for invalid in [
            "id='bad'".to_owned(),
            "id='bad'\nhost='bad.invalid'\nenabled='false'".to_owned(),
            "id='worker1'\nhost='192.168.1.100'".to_owned(),
            "id='worker1'\nhost='192.0.2.10'".to_owned(),
            format!("id='one'\nhost='two.invalid'\nos='{local}'"),
            format!("id='two'\nhost='two.invalid'\nos='{other}'"),
            format!("id='two'\nhost='two.invalid'\nos='{other}'\ntags=['os:{local}']"),
        ] {
            std::fs::write(
                dir.path().join("workers.toml"),
                format!("[[workers]]\nid='one'\nhost='one.invalid'\nos='{local}'\n[[workers]]\n{invalid}\n"),
            ).unwrap();
            let Err(error) = FleetUpdatePlan::load() else {
                panic!("unsafe selection accepted: {invalid}");
            };
            assert_eq!(
                error.downcast_ref::<ApiError>().unwrap().code,
                ErrorCode::ConfigInvalidWorker.code_string(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn fleet_update_requires_a_confirmed_result_for_each_selected_worker() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = TestConfigDirGuard::new(dir.path().to_owned());
        let local = std::env::consts::OS;
        std::fs::write(
            dir.path().join("workers.toml"),
            format!(
                "[[workers]]\nid='a'\nhost='one.invalid'\nos='{local}'\n\
                     [[workers]]\nid='b'\nhost='two.invalid'\nos='{local}'\n"
            ),
        )
        .unwrap();
        let plan = FleetUpdatePlan::load().unwrap();
        let backup = dir.path().join("backup");
        let first = DeployResult {
            worker_id: "a".into(),
            success: true,
            deployed: false,
            local_version: "2.0.0".into(),
            remote_version: Some("2.0.0".into()),
            error: None,
        };
        let second = DeployResult {
            worker_id: "b".into(),
            deployed: true,
            ..first.clone()
        };
        let ok = plan
            .report("2.0.0", &backup, vec![first.clone(), second.clone()])
            .unwrap();
        let value = serde_json::to_value(ok).unwrap();
        assert_eq!(value["command"], "workers deploy-binary");
        assert_eq!(value["success"], true);
        assert_eq!(value["data"]["local_version"], "2.0.0");
        assert_eq!(value["data"]["results"][0]["deployed"], false);
        assert_eq!(value["data"]["results"][1]["deployed"], true);
        for rows in [
            vec![first.clone()],
            vec![first.clone(), first.clone()],
            vec![
                first.clone(),
                DeployResult {
                    success: false,
                    error: Some("broken ssh".into()),
                    ..second.clone()
                },
            ],
            vec![
                first.clone(),
                DeployResult {
                    remote_version: Some("1.0.0".into()),
                    ..second.clone()
                },
            ],
            vec![
                first,
                DeployResult {
                    remote_version: None,
                    ..second
                },
            ],
        ] {
            let error = plan.report("2.0.0", &backup, rows).unwrap_err();
            let api = crate::top_level_api_error(&error);
            assert_eq!(api.code, ErrorCode::WorkerStateError.code_string());
            assert_eq!(api.context.fields["failed_workers"], "b");
            assert_eq!(api.context.fields["installed_version"], "2.0.0");
            assert_eq!(
                api.context.fields["backup_path"],
                backup.display().to_string()
            );
            assert!(
                error
                    .to_string()
                    .contains("Local update to 2.0.0 succeeded")
            );
        }
    }

    #[test]
    fn worker_version_distinguishes_absence_from_unusable_replies() {
        assert_eq!(
            remote_worker_version(b"RCH_WKR_NOT_INSTALLED\n").unwrap(),
            None
        );
        for reply in ["rch-wkr 2.1.44 (commit abc)\n", "rch-wkr.exe 2.1.44\r\n"] {
            assert_eq!(
                remote_worker_version(reply.as_bytes()).unwrap().as_deref(),
                Some("2.1.44")
            );
        }
        for invalid in [
            "",
            "not a version",
            "rch-wkr unknown",
            "rchd 2.1.44",
            "rch-wkr 2.1.44\nwarning",
            "RCH_WKR_NOT_INSTALLED\nextra",
        ] {
            assert!(
                remote_worker_version(invalid.as_bytes()).is_err(),
                "{invalid:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn worker_version_probes_the_runtime_locator_even_with_empty_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("worker with spaces");
        let probe = || {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(worker_version_command())
                .env("RCH_WKR_BIN", &binary)
                .env("PATH", dir.path())
                .output()
                .unwrap()
        };
        assert_eq!(probe().status.code(), Some(127));
        std::fs::write(
            &binary,
            "#!/bin/sh\n[ \"$1\" = --version ] || exit 10\necho 'rch-wkr 2.1.44'\n",
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let result = probe();
        assert!(result.status.success());
        assert_eq!(
            remote_worker_version(&result.stdout).unwrap().as_deref(),
            Some("2.1.44")
        );
    }

    /// Regression guard for the wsurf incident (bd-jdcxd): a deploy must
    /// never push this host's binary to a worker with a different OS, and
    /// unlabelled workers are the historical Linux fleet.
    #[test]
    fn deploy_refuses_cross_os_workers() {
        assert!(worker_os_matches_local(None, "linux"));
        assert!(worker_os_matches_local(Some("linux"), "linux"));
        assert!(worker_os_matches_local(Some("Windows"), "windows"));
        assert!(!worker_os_matches_local(Some("windows"), "linux"));
        assert!(!worker_os_matches_local(Some("linux"), "windows"));
        // A macOS host must not push its darwin binary at the Linux fleet.
        assert!(!worker_os_matches_local(None, "macos"));
    }

    #[test]
    fn remote_deploy_shell_commands_quote_paths() {
        assert_eq!(
            remote_mkdir_command("/usr/local/bin").expect("mkdir command"),
            "mkdir -p -- '/usr/local/bin'"
        );
        assert_eq!(
            remote_mkdir_command("~/.local/bin").expect("mkdir command"),
            "mkdir -p -- \"$HOME/.local/bin\""
        );
        assert_eq!(
            remote_mkdir_command("dir with spaces").expect("mkdir command"),
            "mkdir -p -- 'dir with spaces'"
        );
    }

    #[test]
    fn remote_deploy_shell_commands_reject_control_characters() {
        let err = remote_mkdir_command("bad\npath")
            .expect_err("control characters should be rejected")
            .to_string();
        assert!(err.contains("control characters"));
    }
}
