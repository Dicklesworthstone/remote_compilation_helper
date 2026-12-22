//! Self-update module for RCH binaries.
//!
//! Provides functionality to:
//! - Check for updates from GitHub releases
//! - Download and verify release artifacts
//! - Coordinate with daemon for safe updates
//! - Support rollback to previous versions
//! - Update fleet of workers

mod check;
mod download;
mod install;
mod lock;
mod types;
pub(crate) mod verify;

pub use check::{check_for_updates, spawn_update_check_if_needed};
use download::{SelectedRelease, download_release, select_release};
#[cfg(not(target_os = "linux"))]
pub(crate) use install::list_backups;
pub use install::{install_update, rollback};
pub(crate) use types::Version;
pub use types::{Channel, UpdateCheck};

use crate::commands::FleetUpdatePlan;
use crate::ui::OutputContext;
use anyhow::{Context, Result};
use rch_common::ApiResponse;
use std::io::{BufRead, IsTerminal, Write};
use types::UpdateError;

fn parse_confirmation_response(response: &str) -> bool {
    matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn confirm_update_prompt<R: BufRead, W: Write>(
    is_tty: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<bool> {
    if !is_tty {
        writeln!(
            writer,
            "Non-interactive terminal; pass --yes to confirm update."
        )?;
        return Ok(false);
    }
    write!(writer, "\nProceed with update? [y/N] ")?;
    writer.flush()?;
    let mut input = String::new();
    let bytes = reader.read_line(&mut input)?;
    if bytes == 0 || !parse_confirmation_response(&input) {
        writeln!(writer, "Update cancelled.")?;
        return Ok(false);
    }
    Ok(true)
}

/// Main entry point for the update command.
#[allow(clippy::too_many_arguments)]
pub async fn run_update(
    ctx: &OutputContext,
    check_only: bool,
    version: Option<String>,
    channel: Channel,
    fleet: bool,
    do_rollback: bool,
    verify_only: bool,
    dry_run: bool,
    yes: bool,
    skip_verify: bool,
    no_restart: bool,
    drain_timeout: u64,
    show_changelog: bool,
) -> Result<()> {
    if do_rollback {
        return rollback(ctx, dry_run, None)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e));
    }

    if verify_only {
        return verify_installation(ctx).await;
    }

    // An explicit `rch update` (including --check) always asks GitHub.
    let update_info = check_for_updates(channel, version.clone(), false).await?;

    if check_only {
        return display_update_check(ctx, &update_info, show_changelog);
    }

    let plan = if fleet && update_info.update_available {
        Some(FleetUpdatePlan::load()?)
    } else {
        None
    };
    if !update_info.update_available {
        return report_current_version(ctx, &update_info, fleet);
    }
    let selected = select_release(&update_info, skip_verify)?;

    // Show what we're about to do
    if !ctx.is_json() && !yes {
        println!(
            "Update available: {} -> {}",
            update_info.current_version, update_info.latest_version
        );
        if show_changelog && let Some(ref notes) = update_info.release_notes {
            println!("\nRelease notes:\n{}", notes);
        }
        if !dry_run && let Some(plan) = &plan {
            println!(
                "Workers selected for update: {}",
                plan.worker_ids().join(", ")
            );
        }
        if !dry_run {
            println!("Release archive: {}", selected.archive.name);
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut stdout = std::io::stdout();
            if !confirm_update_prompt(stdin.is_terminal(), &mut reader, &mut stdout)? {
                return Ok(());
            }
        }
    }

    if dry_run {
        return preview_update(ctx, &update_info, &selected, plan.as_ref());
    }

    // Download and verify
    let download = download_release(ctx, selected).await?;

    let asset = download
        .archive_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    // A checksum obtained alongside an archive proves integrity, not who
    // published it. Missing signature assets or a missing cosign executable
    // must not silently downgrade an ordinary update to checksum-only.
    // This gate precedes the install lock, daemon drain, replacement and fleet
    // deployment, so an unauthenticated download cannot mutate installation.
    require_update_verification(
        &asset,
        download.checksum_verified,
        download.signature_verified,
        skip_verify,
    )?;
    if skip_verify && (!download.checksum_verified || download.signature_verified != Some(true)) {
        tracing::warn!(
            asset = %asset,
            checksum_verified = download.checksum_verified,
            signature_verified = ?download.signature_verified,
            "Installing an unverified update by explicit --skip-verify request"
        );
        if !ctx.is_json() {
            println!(
                "Warning: installing {} without complete checksum/signature verification (--skip-verify)",
                asset
            );
        }
    }

    // Install
    let result = install_update(ctx, &download, !no_restart, drain_timeout, plan.is_some()).await?;
    let deployment = if let Some(plan) = plan {
        Some(
            plan.deploy(
                &result.worker_binary,
                &result.installed_version,
                &result.backup_path,
                ctx,
            )
            .await?,
        )
    } else {
        None
    };
    let backup = result.backup_path.display().to_string();
    drop(result);

    if ctx.is_json() {
        let mut payload = serde_json::json!({
            "updated": true,
            "previous_version": update_info.current_version.to_string(),
            "version": update_info.latest_version.to_string(),
            "backup_path": backup,
        });
        if let Some(report) = deployment {
            payload["fleet"] = serde_json::to_value(report)?;
        }
        ctx.json(&ApiResponse::ok("update", payload))?;
    } else {
        println!(
            "Successfully updated to {} (backup: {})",
            update_info.latest_version, backup
        );
        if deployment.is_some() {
            println!("Fleet update complete.");
        }
    }

    Ok(())
}

/// Authorize installation from completed cryptographic verification results,
/// never from the presence of signature metadata alone. Both supported
/// verifiers (pinned minisign or identity-bound Sigstore) report `Some(true)`.
/// An explicit operator override may permit absent verification, but a known
/// failed signature remains fatal. The download path already refuses invalid
/// signatures and mismatched checksums before it can construct these results.
fn require_update_verification(
    asset: &str,
    checksum_verified: bool,
    signature_verified: Option<bool>,
    skip_verify: bool,
) -> Result<(), UpdateError> {
    if signature_verified == Some(false) {
        return Err(UpdateError::SignatureVerificationFailed(format!(
            "refusing to install {asset}: its signature verification failed"
        )));
    }
    if !skip_verify {
        if !checksum_verified {
            return Err(UpdateError::ChecksumMissing {
                asset: asset.to_owned(),
            });
        }
        if signature_verified != Some(true) {
            return Err(UpdateError::SignatureVerificationFailed(format!(
                "refusing to install {asset} without an authenticated signature; \
                 a matching checksum alone does not prove release authenticity. \
                 Use a release with a valid pinned-key .minisig or a verified \
                 Sigstore bundle. --skip-verify is an explicit insecure override"
            )));
        }
    }
    Ok(())
}

/// Display update check results.
fn display_update_check(
    ctx: &OutputContext,
    info: &UpdateCheck,
    show_changelog: bool,
) -> Result<()> {
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("update check", info))?;
        return Ok(());
    }

    if info.update_available {
        println!(
            "Update available: {} -> {}",
            info.current_version, info.latest_version
        );
        println!("Release URL: {}", info.release_url);

        if show_changelog {
            // Prefer changelog_diff (aggregated changes from all intermediate releases)
            // Fall back to release_notes (just the latest release) if diff isn't available
            if let Some(ref diff) = info.changelog_diff {
                println!("\nChanges since {}:\n{}", info.current_version, diff);
            } else if let Some(ref notes) = info.release_notes {
                println!("\nRelease notes:\n{}", notes);
            }
        }

        println!("\nRun 'rch update' to update.");
    } else {
        println!("Already up to date ({})", info.current_version);
    }
    Ok(())
}

/// Check installed executables, not release signatures or file authenticity.
async fn verify_installation(ctx: &OutputContext) -> Result<()> {
    if !ctx.is_json() {
        println!("Checking installed binary versions...");
    }
    let report = inspect_installation(
        &std::env::current_exe()?,
        env!("CARGO_PKG_VERSION"),
        std::time::Duration::from_secs(10),
    )
    .await?;
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("update verify", &report))?;
    } else {
        for component in report["components"].as_array().into_iter().flatten() {
            println!(
                "{}: {}",
                component["name"].as_str().unwrap_or_default(),
                component["version"].as_str().unwrap_or_default()
            );
        }
        for name in report["absent_optional_components"]
            .as_array()
            .into_iter()
            .flatten()
        {
            println!(
                "{}: not installed (optional)",
                name.as_str().unwrap_or_default()
            );
        }
        println!("Installed binary version checks passed (not a checksum or signature check).");
    }
    Ok(())
}

/// Never search PATH for companion binaries: that could validate an unrelated
/// installation while the siblings actually used by this client are broken.
/// Client-only installations are supported; absent companions are disclosed,
/// but an unreadable, broken-link, or nonregular companion is not "absent".
async fn inspect_installation(
    executable: &std::path::Path,
    expected_version: &str,
    timeout: std::time::Duration,
) -> Result<serde_json::Value> {
    anyhow::ensure!(
        executable.is_absolute(),
        "installed client path must be absolute"
    );
    let directory = executable
        .parent()
        .context("installed client has no parent directory")?;
    let mut components = Vec::new();
    let mut absent = Vec::new();
    for name in ["rch", "rchd", "rch-wkr", "rch-hook"] {
        let path = if name == "rch" {
            executable.to_owned()
        } else {
            directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
        };
        match std::fs::symlink_metadata(&path) {
            Err(error) if name != "rch" && error.kind() == std::io::ErrorKind::NotFound => {
                absent.push(name);
                continue;
            }
            result => {
                result.with_context(|| {
                    format!("cannot inspect installed {name}: {}", path.display())
                })?;
            }
        }
        anyhow::ensure!(
            std::fs::metadata(&path)
                .with_context(|| format!("cannot resolve installed {name}: {}", path.display()))?
                .is_file(),
            "installed {name} is not a regular executable file: {}",
            path.display()
        );
        let version = probe_installed_version(&path, name, expected_version, timeout).await?;
        components.push(serde_json::json!({"name": name, "path": path, "version": version}));
    }
    Ok(serde_json::json!({
        "verified": true,
        "verification_scope": "installed_binary_versions",
        "cryptographic_verification": false,
        "components": components,
        "absent_optional_components": absent,
    }))
}

/// A corrupt executable must not block the async runtime, consume unbounded
/// output memory, or claim a successful verification on a failed --version.
async fn probe_installed_version(
    path: &std::path::Path,
    name: &str,
    expected: &str,
    timeout: std::time::Duration,
) -> Result<String> {
    use std::process::Stdio;

    // A just-staged executable can be briefly busy: any process forked while
    // its write descriptor was open holds that descriptor until it execs.
    let mut busy_retries = 0;
    let child = loop {
        match tokio::process::Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && busy_retries < 50 =>
            {
                busy_retries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            result => {
                break result.with_context(|| {
                    format!("cannot execute installed {name}: {}", path.display())
                })?;
            }
        }
    };
    let std::process::Output {
        stdout,
        stderr,
        status,
    } = collect_version_probe(child, name, timeout).await?;
    anyhow::ensure!(
        status.success(),
        "installed {name} --version failed ({status}): {}",
        String::from_utf8_lossy(&stderr).trim()
    );
    anyhow::ensure!(
        stderr.is_empty(),
        "installed {name} --version produced diagnostics: {}",
        String::from_utf8_lossy(&stderr).trim()
    );
    let output = std::str::from_utf8(&stdout)
        .context("version output was not UTF-8")?
        .trim();
    let mut fields = output.split_whitespace();
    let reported_name = fields.next().unwrap_or_default();
    let version = fields.next().unwrap_or_default();
    anyhow::ensure!(
        !output.chars().any(char::is_control)
            && reported_name.strip_suffix(".exe").unwrap_or(reported_name) == name
            && version == expected,
        "installed {name} did not report the expected version {expected}: {output:?}"
    );
    Ok(version.to_owned())
}

pub(crate) async fn collect_version_probe(
    mut child: tokio::process::Child,
    name: &str,
    timeout: std::time::Duration,
) -> Result<std::process::Output> {
    use crate::transfer::read_bounded_output_stream;
    let stdout = child.stdout.take().context("version probe lacks stdout")?;
    let stderr = child.stderr.take().context("version probe lacks stderr")?;
    let captured = tokio::time::timeout(timeout, async {
        tokio::try_join!(
            read_bounded_output_stream(stdout, 64 * 1024),
            read_bounded_output_stream(stderr, 64 * 1024),
            child.wait(),
        )
    })
    .await;
    let (stdout, stderr, status) = match captured {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            let _ = child.start_kill();
            return Err(error).with_context(|| format!("installed {name} version probe failed"));
        }
        Err(_) => {
            let _ = child.start_kill();
            anyhow::bail!("installed {name} version probe timed out after {timeout:?}");
        }
    };
    Ok(std::process::Output {
        stdout,
        stderr,
        status,
    })
}

fn report_current_version(ctx: &OutputContext, info: &UpdateCheck, fleet: bool) -> Result<()> {
    if ctx.is_json() {
        let mut data = serde_json::json!({
            "update_available": false,
            "current_version": info.current_version.to_string(),
        });
        if fleet {
            data["fleet"] = serde_json::json!({"attempted": false, "reason": "no-local-update"});
        }
        ctx.json(&ApiResponse::ok("update", data))?;
    } else {
        let mut text = format!("Already up to date ({})", info.current_version);
        if fleet {
            text.push_str(
                "\nNo worker update attempted. Use rch workers deploy-binary to deploy separately.",
            );
        }
        ctx.write_document(&text)?;
    }
    Ok(())
}

fn preview_update(
    ctx: &OutputContext,
    info: &UpdateCheck,
    selected: &SelectedRelease<'_>,
    plan: Option<&FleetUpdatePlan>,
) -> Result<()> {
    let checksum = selected.checksum.map(|asset| asset.name.as_str());
    if ctx.is_json() {
        let mut data = serde_json::json!({
            "dry_run": true,
            "update_available": true,
            "current_version": info.current_version.to_string(),
            "latest_version": info.latest_version.to_string(),
            "archive": selected.archive.name,
            "checksum": checksum,
            "skip_verify": selected.skip_verify,
        });
        if let Some(plan) = plan {
            data["fleet"] =
                serde_json::json!({"attempted": false, "worker_ids": plan.worker_ids()});
        }
        ctx.json(&ApiResponse::ok("update", data))?;
    } else {
        let mut text = format!("Dry run: would update to {}", info.latest_version);
        text.push_str("\nRelease archive: ");
        text.push_str(&selected.archive.name);
        text.push_str("\nChecksum file: ");
        text.push_str(checksum.unwrap_or("absent"));
        if selected.skip_verify {
            text.push_str("\nWarning: signature verification disabled by --skip-verify");
        }
        if let Some(plan) = plan {
            text.push_str("\nWorkers selected for update: ");
            text.push_str(&plan.worker_ids().join(", "));
        }
        ctx.write_document(&text)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::TestConfigDirGuard;
    use crate::ui::{OutputConfig, OutputFormat, OutputMode, SharedOutputBuffer};

    #[test]
    fn update_verification_rejects_checksum_only_installation() {
        // Covers missing .minisig/.sigstore.json assets, and a Sigstore-only
        // release on a host without cosign. All leave signature_verified=None
        // even when an attacker supplied a matching recomputed checksum.
        let error = require_update_verification("rch.tar.gz", true, None, false).unwrap_err();
        assert!(matches!(
            error,
            UpdateError::SignatureVerificationFailed(ref reason)
                if reason.contains("without an authenticated signature")
                    && reason.contains("rch.tar.gz")
        ));
    }

    #[test]
    fn update_verification_requires_both_checksum_and_signature() {
        assert!(require_update_verification("rch.tar.gz", true, Some(true), false).is_ok());
        assert!(matches!(
            require_update_verification("rch.tar.gz", false, Some(true), false),
            Err(UpdateError::ChecksumMissing { asset }) if asset == "rch.tar.gz"
        ));
    }

    #[test]
    fn update_verification_requires_explicit_override_for_absent_proof() {
        for checksum in [false, true] {
            assert!(require_update_verification("rch.zip", checksum, None, false).is_err());
            assert!(require_update_verification("rch.zip", checksum, None, true).is_ok());
        }
    }

    #[test]
    fn update_verification_never_permits_a_known_failed_signature() {
        for checksum in [false, true] {
            for skip_verify in [false, true] {
                assert!(matches!(
                    require_update_verification("rch.zip", checksum, Some(false), skip_verify),
                    Err(UpdateError::SignatureVerificationFailed(_))
                ));
            }
        }
    }

    #[test]
    fn test_channel_default() {
        assert_eq!(Channel::default(), Channel::Stable);
    }

    #[test]
    fn test_channel_variants() {
        // Test all channel variants exist
        let stable = Channel::Stable;
        let beta = Channel::Beta;
        let nightly = Channel::Nightly;

        assert_ne!(stable, beta);
        assert_ne!(beta, nightly);
        assert_ne!(stable, nightly);
    }

    fn create_test_output_context(json: bool) -> OutputContext {
        let config = OutputConfig {
            force_mode: Some(if json {
                OutputMode::Json
            } else {
                OutputMode::Plain
            }),
            json,
            ..Default::default()
        };
        OutputContext::new(config)
    }

    fn create_test_update_check(update_available: bool) -> UpdateCheck {
        UpdateCheck {
            current_version: Version::parse("1.0.0").unwrap(),
            latest_version: if update_available {
                Version::parse("2.0.0").unwrap()
            } else {
                Version::parse("1.0.0").unwrap()
            },
            update_available,
            release_url: "https://github.com/test/releases/v2.0.0".to_string(),
            release_notes: Some("Test release notes".to_string()),
            changelog_diff: None,
            assets: vec![],
        }
    }

    #[test]
    fn test_update_check_creation_no_update() {
        let check = create_test_update_check(false);
        assert!(!check.update_available);
        assert_eq!(check.current_version, check.latest_version);
    }

    #[test]
    fn test_update_check_creation_with_update() {
        let check = create_test_update_check(true);
        assert!(check.update_available);
        assert!(check.latest_version > check.current_version);
    }

    #[test]
    fn test_update_check_has_release_notes() {
        let check = create_test_update_check(true);
        assert!(check.release_notes.is_some());
        assert!(check.release_notes.as_ref().unwrap().contains("Test"));
    }

    #[test]
    fn test_update_check_release_url() {
        let check = create_test_update_check(true);
        assert!(!check.release_url.is_empty());
        assert!(check.release_url.contains("github"));
    }

    #[test]
    fn test_display_update_check_json_mode() {
        let ctx = create_test_output_context(true);
        let info = create_test_update_check(true);

        // This function prints to stdout - just verify it doesn't panic
        display_update_check(&ctx, &info, false).unwrap();
    }

    #[test]
    fn test_display_update_check_no_update() {
        let ctx = create_test_output_context(false);
        let info = create_test_update_check(false);

        // Verify it doesn't panic
        display_update_check(&ctx, &info, false).unwrap();
    }

    #[test]
    fn test_display_update_check_with_update() {
        let ctx = create_test_output_context(false);
        let info = create_test_update_check(true);

        // Verify it doesn't panic
        display_update_check(&ctx, &info, false).unwrap();
    }

    #[test]
    fn test_display_update_check_with_changelog() {
        let ctx = create_test_output_context(false);
        let info = create_test_update_check(true);

        // Verify it doesn't panic with changelog display
        display_update_check(&ctx, &info, true).unwrap();
    }

    #[test]
    fn test_update_check_empty_assets() {
        let check = create_test_update_check(true);
        assert!(check.assets.is_empty());
    }

    #[test]
    fn test_update_check_with_changelog_diff() {
        let mut check = create_test_update_check(true);
        check.changelog_diff = Some("## Changes\n- Feature A\n- Bug fix B".to_string());
        assert!(check.changelog_diff.is_some());
    }

    #[tokio::test]
    async fn test_verify_installation_plain_mode() {
        let ctx = create_test_output_context(false);
        // The libtest executable is not an installed rch binary. Its failed
        // --version probe used to be ignored and "Installation verified" printed.
        assert!(verify_installation(&ctx).await.is_err());
    }

    #[tokio::test]
    async fn test_verify_installation_json_mode() {
        let ctx = create_test_output_context(true);

        assert!(verify_installation(&ctx).await.is_err());
    }

    #[cfg(unix)]
    fn installed_fixture(
        directory: &std::path::Path,
        name: &str,
        body: &str,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 90\n{body}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installation_verification_checks_every_installed_sibling_without_mutation() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["rch", "rchd", "rch-wkr", "rch-hook"] {
            installed_fixture(
                directory.path(),
                name,
                &format!("printf '{name} 2.1.15 (commit 0123456789ab)\\n'"),
            );
        }
        let before = std::fs::read(directory.path().join("rch")).unwrap();
        let report = inspect_installation(
            &directory.path().join("rch"),
            "2.1.15",
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(report["components"].as_array().unwrap().len(), 4);
        assert_eq!(report["absent_optional_components"], serde_json::json!([]));
        assert_eq!(report["verification_scope"], "installed_binary_versions");
        assert_eq!(report["cryptographic_verification"], false);
        assert_eq!(std::fs::read(directory.path().join("rch")).unwrap(), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installation_verification_discloses_client_only_installations() {
        let directory = tempfile::tempdir().unwrap();
        let client = installed_fixture(directory.path(), "rch", "printf 'rch 2.1.15\\n'");
        let report = inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(report["components"].as_array().unwrap().len(), 1);
        assert_eq!(
            report["absent_optional_components"],
            serde_json::json!(["rchd", "rch-wkr", "rch-hook"])
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installation_verification_refuses_failures_empty_and_misleading_output() {
        let directory = tempfile::tempdir().unwrap();
        for body in [
            "printf 'rch 2.1.15\\n'; exit 7",
            "exit 0",
            "printf 'not-rch 2.1.15\\n'",
            "printf 'rch 2.0.0\\n'",
            "printf 'rch 2.1.15\\n'; printf 'loader failure\\n' >&2",
            "printf 'rch 2.1.15\\nadditional output\\n'",
            "printf '\\377'",
        ] {
            let client = installed_fixture(directory.path(), "rch", body);
            assert!(
                inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
                    .await
                    .is_err(),
                "{body}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installation_verification_refuses_broken_or_mismatched_companions() {
        for body in ["exit 8", "printf 'rchd 2.0.0\\n'", "printf 'rch 2.1.15\\n'"] {
            let directory = tempfile::tempdir().unwrap();
            let client = installed_fixture(directory.path(), "rch", "printf 'rch 2.1.15\\n'");
            installed_fixture(directory.path(), "rchd", body);
            let error = inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("rchd"), "{error}");
        }
        let directory = tempfile::tempdir().unwrap();
        let client = installed_fixture(directory.path(), "rch", "printf 'rch 2.1.15\\n'");
        std::os::unix::fs::symlink(
            directory.path().join("missing"),
            directory.path().join("rchd"),
        )
        .unwrap();
        assert!(
            inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installation_verification_bounds_hung_and_flooding_probes() {
        let directory = tempfile::tempdir().unwrap();
        for (body, reason) in [
            ("exec sleep 30", "timed out"),
            (
                "while :; do printf 'unbounded version output\\n'; done",
                "exceeded",
            ),
            (
                "while :; do printf 'unbounded diagnostics\\n' >&2; done",
                "exceeded",
            ),
        ] {
            let client = installed_fixture(directory.path(), "rch", body);
            let start = std::time::Instant::now();
            let error = inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
        }
    }

    #[tokio::test]
    async fn installation_verification_requires_a_real_client_file() {
        let directory = tempfile::tempdir().unwrap();
        let client = directory.path().join("rch");
        assert!(
            inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
                .await
                .is_err()
        );
        std::fs::create_dir(&client).unwrap();
        assert!(
            inspect_installation(&client, "2.1.15", std::time::Duration::from_secs(2))
                .await
                .is_err()
        );
    }

    fn fleet_fixture(dir: &std::path::Path) -> FleetUpdatePlan {
        assert_eq!(crate::commands::config_dir().as_deref(), Some(dir));
        assert!(
            crate::commands::load_workers_from_config()
                .unwrap()
                .is_empty()
        );
        let Err(error) = FleetUpdatePlan::load() else {
            panic!("empty fleet was accepted for deployment");
        };
        assert_eq!(
            error.downcast_ref::<rch_common::ApiError>().unwrap().code,
            rch_common::ErrorCode::ConfigNotFound.code_string()
        );
        std::fs::write(
            dir.join("workers.toml"),
            format!(
                "[[workers]]\nid='selected'\nhost='selected.invalid'\nos='{}'\n\
                 [[workers]]\nid='parked'\nhost='parked.invalid'\nenabled=false\n",
                std::env::consts::OS
            ),
        )
        .unwrap();
        let plan = FleetUpdatePlan::load().expect("explicit enabled worker");
        assert_eq!(plan.worker_ids(), ["selected"]);
        plan
    }

    fn capture_update(format: Option<OutputFormat>) -> (OutputContext, SharedOutputBuffer) {
        let out = SharedOutputBuffer::new();
        let ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(if format.is_some() {
                    OutputMode::Json
                } else {
                    OutputMode::Plain
                }),
                format: format.unwrap_or_default(),
                ..Default::default()
            },
            out.as_writer(false),
            SharedOutputBuffer::new().as_writer(false),
        );
        (ctx, out)
    }

    fn preview_fixture() -> UpdateCheck {
        let mut info = create_test_update_check(true);
        let core = format!(
            "rch-v2.0.0-{}{}",
            types::current_target(),
            types::current_release_archive_extension()
        );
        info.assets = [
            core.clone(),
            format!("{core}.sha256"),
            format!("{core}.minisig"),
        ]
        .into_iter()
        .map(|name| types::ReleaseAsset {
            browser_download_url: format!("https://example.invalid/{name}"),
            name,
            size: 1,
            content_type: "application/octet-stream".to_owned(),
        })
        .collect();
        info
    }

    #[test]
    fn preview_and_download_require_the_core_archives_own_companions() {
        let mut info = preview_fixture();
        info.assets[2].name = "rabs.tar.gz.minisig".into();
        assert!(matches!(
            select_release(&info, false),
            Err(UpdateError::SignatureVerificationFailed(_))
        ));
        info.assets[1].name = "rabs.tar.gz.sha256".into();
        assert!(matches!(
            select_release(&info, false),
            Err(UpdateError::ChecksumMissing { .. })
        ));
        let selected = select_release(&info, true).unwrap();
        let (ctx, out) = capture_update(None);
        preview_update(&ctx, &info, &selected, None).unwrap();
        let text = out.to_string_lossy();
        assert!(text.contains("Checksum file: absent") && text.contains("--skip-verify"));
        info.assets[0].name = info.assets[0].name.replacen("rch-", "rabs-", 1);
        for skip in [false, true] {
            assert!(matches!(
                select_release(&info, skip),
                Err(UpdateError::UnsupportedPlatform(_))
            ));
        }
    }

    #[test]
    fn test_update_fleet_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = TestConfigDirGuard::new(dir.path().to_owned());
        let plan = fleet_fixture(dir.path());
        // A later config change cannot redirect a previously selected plan.
        std::fs::write(dir.path().join("workers.toml"), "workers = []").unwrap();
        let (ctx, output) = capture_update(None);
        let info = preview_fixture();
        let selected = select_release(&info, false).unwrap();
        preview_update(&ctx, &info, &selected, Some(&plan)).unwrap();
        let plain = output.to_string_lossy();
        assert!(plain.contains("2.0.0"), "{plain}");
        assert!(plain.contains(&info.assets[1].name), "{plain}");
        assert!(plain.contains("selected for update: selected"), "{plain}");
        assert!(!plain.contains("parked"), "{plain}");
    }

    #[test]
    fn test_update_fleet_json_mode() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = TestConfigDirGuard::new(dir.path().to_owned());
        let plan = fleet_fixture(dir.path());
        let info = preview_fixture();
        let selected = select_release(&info, false).unwrap();
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (ctx, output) = capture_update(Some(format));
            preview_update(&ctx, &info, &selected, Some(&plan)).unwrap();
            let mut document = output.to_string_lossy();
            if format == OutputFormat::Toon {
                document = toon_rust::toon_to_json(&document).unwrap();
            }
            let value: serde_json::Value = serde_json::from_str(&document).unwrap();
            assert_eq!(value["success"], true);
            assert_eq!(value["command"], "update");
            assert_eq!(value["data"]["dry_run"], true);
            assert_eq!(value["data"]["archive"], info.assets[0].name);
            assert_eq!(value["data"]["checksum"], info.assets[1].name);
            assert_eq!(value["data"]["skip_verify"], false);
            assert_eq!(value["data"]["fleet"]["attempted"], false);
            assert_eq!(
                value["data"]["fleet"]["worker_ids"],
                serde_json::json!(["selected"])
            );
        }
        let (ctx, output) = capture_update(Some(OutputFormat::Json));
        report_current_version(&ctx, &create_test_update_check(false), true).unwrap();
        let value: serde_json::Value = serde_json::from_str(&output.to_string_lossy()).unwrap();
        assert_eq!(value["data"]["update_available"], false);
        assert_eq!(value["data"]["fleet"]["attempted"], false);
        assert_eq!(value["data"]["fleet"]["reason"], "no-local-update");
    }

    #[cfg(unix)]
    #[test]
    fn update_check_and_preview_propagate_lost_output() {
        let info = preview_fixture();
        let selected = select_release(&info, false).unwrap();
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            for check in [false, true] {
                let (writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
                drop(reader);
                let ctx = OutputContext::with_writers(
                    OutputConfig {
                        json: true,
                        format,
                        ..Default::default()
                    },
                    crate::ui::OutputWriter::new(writer, false),
                    SharedOutputBuffer::new().as_writer(false),
                );
                let result = if check {
                    display_update_check(&ctx, &info, false)
                } else {
                    preview_update(&ctx, &info, &selected, None)
                };
                assert!(crate::output_delivery_failed(&result.unwrap_err()));
            }
        }
    }

    #[test]
    fn test_parse_confirmation_response() {
        assert!(parse_confirmation_response("y"));
        assert!(parse_confirmation_response("Y"));
        assert!(parse_confirmation_response("yes"));
        assert!(parse_confirmation_response("  YES \n"));
        assert!(!parse_confirmation_response("n"));
        assert!(!parse_confirmation_response("no"));
        assert!(!parse_confirmation_response(""));
        assert!(!parse_confirmation_response("   \n"));
        assert!(!parse_confirmation_response("yeah"));
    }

    #[test]
    fn test_confirm_update_prompt_interactive_and_non_tty() {
        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(b"y\n".as_slice());
        assert!(confirm_update_prompt(true, &mut input, &mut out).unwrap());
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Proceed with update? [y/N]")
        );

        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(b"n\n".as_slice());
        assert!(!confirm_update_prompt(true, &mut input, &mut out).unwrap());
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Update cancelled.")
        );

        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(b"".as_slice());
        assert!(!confirm_update_prompt(true, &mut input, &mut out).unwrap());
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Update cancelled.")
        );

        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(b"yes\n".as_slice());
        assert!(!confirm_update_prompt(false, &mut input, &mut out).unwrap());
        assert!(String::from_utf8(out).unwrap().contains("--yes"));
    }
}
