//! First-run setup wizard for RCH.
//!
//! This module contains the interactive setup wizard that guides users
//! through initial RCH configuration.

use crate::ui::{OutputBuffer, OutputConfig, OutputContext, OutputWriter};
use anyhow::{Context, Result};
use rch_common::{ApiError, ApiResponse, ErrorCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::config_init::config_init;
use super::daemon::daemon_start;
use super::hook;
use super::workers::workers_probe;
use super::workers_deploy::workers_deploy_binary;
use super::workers_init::workers_discover;
use super::workers_setup::workers_sync_toolchain;

// =============================================================================
// Init Wizard Command
// =============================================================================

/// Interactive first-run setup wizard.
///
/// Guides the user through:
/// 1. Detecting potential workers from SSH config
/// 2. Selecting which hosts to use as workers
/// 3. Probing hosts for connectivity
/// 4. Deploying rch-wkr binary to workers
/// 5. Synchronizing Rust toolchain
/// 6. Starting the daemon
/// 7. Installing the Claude Code hook
/// 8. Running a test compilation
pub async fn init_wizard(yes: bool, skip_test: bool, ctx: &OutputContext) -> Result<()> {
    use dialoguer::Confirm;

    if ctx.is_json() {
        if !yes {
            return Err(ApiError::new(
                ErrorCode::ConfigValidationError,
                "Machine-readable setup requires --yes to accept the wizard defaults.",
            )
            .with_remediation([
                "Run rch init interactively or supply --yes to authorize unattended setup.",
            ])
            .into());
        }
        let report = unattended_setup(skip_test).await?;
        ctx.json(&ApiResponse::ok("init", report))?;
        return Ok(());
    }

    let style = ctx.theme();

    println!();
    println!("{}", style.format_header("RCH First-Run Setup Wizard"));
    println!();
    println!(
        "  {} This wizard will help you set up RCH for remote compilation.",
        style.muted("→")
    );
    println!();

    // Step 1: Initialize configuration
    println!("{}", style.highlight("Step 1/8: Initialize configuration"));
    config_init(ctx, false, yes)?;
    println!();

    // Step 2: Discover workers
    println!(
        "{}",
        style.highlight("Step 2/8: Discover potential workers")
    );
    if yes {
        ctx.info("Using configured workers only.");
    } else {
        workers_discover(false, false, false, ctx).await?;
    }
    println!();

    // Step 3: Add discovered workers
    println!("{}", style.highlight("Step 3/8: Add discovered workers"));
    if !yes {
        let add_workers = Confirm::new()
            .with_prompt("Add discovered workers to configuration?")
            .default(true)
            .interact()
            .unwrap_or(false);

        if add_workers {
            workers_discover(false, true, false, ctx).await?;
        }
    }
    require_configured_workers()?;
    println!();

    // Step 4: Probe worker connectivity
    println!("{}", style.highlight("Step 4/8: Probe worker connectivity"));
    workers_probe(None, true, None, None, ctx).await?;
    println!();

    // Step 5: Deploy worker binary
    println!("{}", style.highlight("Step 5/8: Deploy worker binary"));
    let deploy = if yes {
        true
    } else {
        Confirm::new()
            .with_prompt("Deploy rch-wkr binary to workers?")
            .default(true)
            .interact()
            .unwrap_or(false)
    };
    if deploy {
        workers_deploy_binary(None, true, false, false, ctx).await?;
    }
    println!();

    // Step 6: Sync toolchain
    println!(
        "{}",
        style.highlight("Step 6/8: Synchronize Rust toolchain")
    );
    let sync_toolchain = if yes {
        true
    } else {
        Confirm::new()
            .with_prompt("Synchronize Rust toolchain to workers?")
            .default(true)
            .interact()
            .unwrap_or(false)
    };
    if sync_toolchain {
        workers_sync_toolchain(None, true, false, ctx).await?;
    }
    println!();

    // Step 7: Start daemon
    println!("{}", style.highlight("Step 7/8: Start daemon"));
    daemon_start(ctx).await?;
    println!();

    // Step 8: Install hook
    println!("{}", style.highlight("Step 8/8: Install Claude Code hook"));
    hook::hook_install(ctx, false)?;
    println!();

    // Optional: Test compilation
    if !skip_test {
        println!("{}", style.highlight("Bonus: Test compilation"));
        let run_test = if yes {
            true
        } else {
            Confirm::new()
                .with_prompt("Run a test compilation?")
                .default(true)
                .interact()
                .unwrap_or(false)
        };
        if run_test {
            hook::hook_test(ctx).await?;
        }
        println!();
    }

    // Summary
    println!("{}", style.format_success("Setup complete!"));
    println!();
    println!("{}", style.highlight("What's next:"));
    println!(
        "  {} Use Claude Code normally - compilation will be offloaded",
        style.muted("•")
    );
    println!(
        "  {} Monitor with: {}",
        style.muted("•"),
        style.info("rch status --workers --jobs")
    );
    println!(
        "  {} Check health with: {}",
        style.muted("•"),
        style.info("rch doctor")
    );

    Ok(())
}

#[derive(Serialize, JsonSchema)]
pub(crate) struct InitResult {
    skip_test: bool,
    steps: Vec<InitStep>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
struct InitStep {
    command: String,
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ApiError>,
}

/// Subcommands already produce machine responses. Keep them off the caller's
/// stdout, check each outcome, and encode the whole report once in their format.
async fn unattended_setup(skip_test: bool) -> Result<InitResult> {
    let output = OutputBuffer::new();
    let ctx = &OutputContext::with_writers(
        OutputConfig {
            json: true,
            ..Default::default()
        },
        OutputWriter::new(output.clone(), false),
        OutputWriter::stderr(),
    );
    let mut steps = Vec::new();
    let mut record = |result| -> Result<()> {
        steps.push(read_step(&output, result)?);
        output.clear();
        Ok(())
    };

    record(config_init(ctx, false, true))?;
    require_configured_workers()?;
    // Only operate on the configured fleet. Unattended setup must never
    // promote SSH aliases into deployment targets without a selection.
    record(workers_probe(None, true, None, None, ctx).await)?;
    record(workers_deploy_binary(None, true, false, false, ctx).await)?;
    record(workers_sync_toolchain(None, true, false, ctx).await)?;
    record(daemon_start(ctx).await)?;
    // "Already running" and "did not respond" both return success=false in
    // daemon start's payload. Confirm readiness before installing the hook.
    super::send_daemon_command("GET /health\n")
        .await
        .map_err(|error| ApiError::new(ErrorCode::InternalDaemonSocket, error.to_string()))?;
    record(hook::hook_install(ctx, false))?;
    if !skip_test {
        record(hook::hook_test(ctx).await)?;
    }
    Ok(InitResult { skip_test, steps })
}

fn require_configured_workers() -> Result<()> {
    // Older releases wrote an enabled example to workers.toml.
    let workers = super::load_workers_from_config()?;
    if workers.is_empty()
        || workers
            .iter()
            .any(|worker| super::helpers::is_example_worker(worker.id.as_str(), &worker.host))
    {
        return Err(ApiError::new(
            ErrorCode::ConfigInvalidWorker,
            "Setup requires an enabled worker and no enabled example worker.",
        )
        .with_remediation([
            "Configure a worker with rch workers init or replace the example in workers.toml, then rerun rch init.",
        ])
        .into());
    }
    Ok(())
}

fn read_step(output: &OutputBuffer, result: Result<()>) -> Result<InitStep> {
    if output.is_empty() {
        result?;
        anyhow::bail!("Setup step returned no response");
    }
    let step: InitStep =
        serde_json::from_slice(&output.to_bytes()).context("Failed to parse setup step")?;
    if let Some(error) = step.error {
        return Err(error.with_context("step", step.command).into());
    }
    result?;
    let data = step
        .data
        .as_ref()
        .filter(|_| step.success)
        .with_context(|| format!("No successful response from {}", step.command))?;
    // Deployment and toolchain sync can return a successful survey with
    // individual worker failures. A failed install must fail setup too.
    if matches!(
        step.command.as_str(),
        "workers deploy-binary" | "workers sync-toolchain"
    ) && let Some(failed) = data["results"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["success"] == false))
    {
        return Err(ApiError::new(
            ErrorCode::WorkerStateError,
            failed["error"].as_str().unwrap_or("Worker setup failed"),
        )
        .with_context("step", step.command)
        .with_context(
            "worker_id",
            failed["worker_id"].as_str().unwrap_or_default(),
        )
        .into());
    }
    if step.command == "hook test" && data["exit_code"] != 0 {
        return Err(ApiError::new(ErrorCode::BuildEnvError, "Hook test process failed").into());
    }
    Ok(step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::set_test_config_dir_override;
    use crate::ui::OutputFormat;

    fn capture(format: OutputFormat) -> (OutputContext, OutputBuffer) {
        let output = OutputBuffer::new();
        let ctx = OutputContext::with_writers(
            OutputConfig {
                json: true,
                format,
                ..Default::default()
            },
            OutputWriter::new(output.clone(), false),
            OutputWriter::stderr(),
        );
        (ctx, output)
    }

    #[tokio::test]
    async fn machine_setup_requires_consent_and_stops_before_probing_the_example() {
        let dir = tempfile::tempdir().unwrap().keep();
        let (ctx, output) = capture(OutputFormat::Json);
        set_test_config_dir_override(Some(dir.clone()));
        let error = init_wizard(false, true, &ctx).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            ErrorCode::ConfigValidationError.code_string()
        );
        assert!(!dir.join("config.toml").exists());
        assert!(!dir.join("workers.toml").exists());
        for attempt in 0..2 {
            if attempt == 1 {
                // Older templates enabled this example by default.
                std::fs::write(
                    dir.join("workers.toml"),
                    "[[workers]]\nid='worker1'\nhost='192.168.1.100'\nenabled=true\n",
                )
                .unwrap();
            }
            let error = init_wizard(true, true, &ctx).await.unwrap_err();
            assert_eq!(
                error.downcast_ref::<ApiError>().unwrap().code,
                ErrorCode::ConfigInvalidWorker.code_string()
            );
            assert!(dir.join("workers.toml").is_file());
        }
        set_test_config_dir_override(None);
        // The CLI's error handler owns the sole failure envelope.
        assert!(output.is_empty());
    }

    #[test]
    fn setup_report_round_trips_the_actual_config_step_in_both_formats() {
        let dir = tempfile::tempdir().unwrap().keep();
        let (inner, response) = capture(OutputFormat::Json);
        set_test_config_dir_override(Some(dir));
        let result = config_init(&inner, false, true);
        set_test_config_dir_override(None);
        let report = InitResult {
            skip_test: true,
            steps: vec![read_step(&response, result).unwrap()],
        };
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let (ctx, out) = capture(format);
            ctx.json(&ApiResponse::ok("init", &report)).unwrap();
            let mut json = out.to_string_lossy();
            if ctx.is_toon() {
                json = toon_rust::toon_to_json(&json).unwrap();
            }
            let decoded: serde_json::Value = serde_json::from_str(&json).unwrap();
            let schema = crate::envelope_schema("init", None).unwrap();
            jsonschema::validator_for(&schema)
                .unwrap()
                .validate(&decoded)
                .unwrap();
            assert_eq!(decoded["command"], "init");
            let step = &decoded["data"]["steps"][0];
            assert_eq!(step["command"], "config init");
            assert_eq!(step["data"]["created"].as_array().unwrap().len(), 2);
        }
    }

    #[test]
    fn worker_failures_do_not_become_successful_setup() {
        let (ctx, output) = capture(OutputFormat::Json);
        ctx.json(&ApiResponse::ok(
            "workers deploy-binary",
            serde_json::json!({"results": [
                {"worker_id": "w1", "success": true},
                {"worker_id": "w2", "success": false, "error": "version mismatch"}
            ]}),
        ))
        .unwrap();
        let error = read_step(&output, Ok(())).unwrap_err();
        let error = error.downcast_ref::<ApiError>().unwrap();
        assert_eq!(error.details.as_deref(), Some("version mismatch"));
        assert_eq!(error.context.fields["worker_id"], "w2");
    }
}
