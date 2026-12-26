//! Configuration command implementations.

use anyhow::{Context, Result};
use rch_common::timing::TimingScaleError;
use rch_common::{ApiResponse, ConfigValueSource, RchConfig};
use std::path::{Path, PathBuf};

use crate::error::{ConfigError, EditorError};
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use crate::{config, ui};

use super::helpers::{config_dir, load_workers_from_config};
use super::types::{
    ConfigCircuitSection, ConfigCompilationSection, ConfigDiffEntry, ConfigDiffResponse,
    ConfigEnvironmentSection, ConfigGeneralSection, ConfigGetResponse, ConfigLintResponse,
    ConfigOutputSection, ConfigResetResponse, ConfigSelfHealingSection, ConfigSetResponse,
    ConfigShowResponse, ConfigTimeoutsSection, ConfigTransferSection, ConfigValidationIssue,
    ConfigValidationResponse, ConfigValueSourceInfo, LintIssue, LintSeverity,
};

const SUPPORTED_CONFIG_KEYS: &str = concat!(
    "timeouts.scale, transfer.verify_artifacts, ",
    "transfer.retrieval_staging_dir, transfer.retrieval_min_free_bytes, transfer.upload_staging_dir, transfer.upload_min_free_bytes, transfer.max_transfer_time_ms, ",
    "transfer.ssh_control_persist_secs, transfer.ssh_server_alive_interval_secs, ",
    "general.role, general.enabled, general.force_local, general.force_remote, general.log_level, general.socket_path, compilation.confidence_threshold, compilation.min_local_time_ms, compilation.remote_speedup_threshold, compilation.local_slots, compilation.build_slots, compilation.test_slots, compilation.check_slots, compilation.build_timeout_sec, compilation.test_timeout_sec, compilation.bun_timeout_sec, compilation.external_timeout_enabled, compilation.allow_local_fallback, compilation.cargo_run_local, compilation.remote_build_jobs, compilation.remote_test_threads, selection.disk_gb_per_slot, selection.weights.disk, transfer.compression_level, transfer.exclude_patterns, transfer.exclude_defaults_acknowledged, environment.allowlist, environment.forward_cargo_profile_settings, output.visibility, output.first_run_complete, self_healing.hook_starts_daemon, self_healing.daemon_installs_hooks, self_healing.auto_start_cooldown_secs, self_healing.auto_start_timeout_secs, path_topology.canonical_root, path_topology.alias_root, layer0.enabled, layer0.release_lto_thin, layer0.release_codegen_units_1, layer0.debug_line_tables_only, api.bind, api.token, api.token_file, api.no_token, api.allow_any_addr, dashboard.url, ",
    "selection.disk_warning_free_ratio, selection.disk_warning_ratio_cap_gb, selection.disk_critical_free_ratio, selection.disk_critical_ratio_cap_gb, ",
    "circuit.failure_threshold, circuit.down_after_failures, circuit.success_threshold, circuit.error_rate_threshold, circuit.window_secs, circuit.open_cooldown_secs, circuit.half_open_max_probes, circuit.command_failure_threshold, circuit.open_cooldown_max_secs, circuit.recovery_probe_interval_secs"
);

fn print_file_validation(
    label: &str,
    validations: &[config::FileValidation],
    style: &ui::theme::Theme,
    path: &Path,
) {
    let Some(validation) = validations.iter().find(|v| v.file == path) else {
        return;
    };

    if validation.errors.is_empty() && validation.warnings.is_empty() {
        println!(
            "{} {}: {}",
            StatusIndicator::Success.display(style),
            style.highlight(label),
            style.success("Valid")
        );
        return;
    }

    if validation.errors.is_empty() {
        println!(
            "{} {}: {}",
            StatusIndicator::Warning.display(style),
            style.highlight(label),
            style.warning("Valid (warnings)")
        );
    } else {
        println!(
            "{} {}: {}",
            StatusIndicator::Error.display(style),
            style.highlight(label),
            style.error("Invalid")
        );
    }

    for warning in &validation.warnings {
        println!(
            "  {} {}",
            StatusIndicator::Warning.display(style),
            style.muted(warning)
        );
    }
}

// =============================================================================
// Config Commands
// =============================================================================

/// Show effective configuration.
pub fn config_show(show_sources: bool, ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();

    // Load config (with source tracking when requested)
    let loaded = if show_sources {
        Some(config::load_config_with_sources()?)
    } else {
        None
    };
    let config = if let Some(loaded) = &loaded {
        loaded.config.clone()
    } else {
        config::load_config()?
    };

    // Build sources list
    let mut sources = vec![
        "Environment variables (RCH_*)".to_string(),
        "Project config: .rch/config.toml".to_string(),
    ];
    if let Some(dir) = config_dir() {
        sources.push(format!(
            "User config: {}",
            dir.join("config.toml").display()
        ));
    }
    sources.push("Built-in defaults".to_string());

    // Determine source for each value
    let value_sources = if show_sources {
        let sources = loaded
            .as_ref()
            .map(|loaded| &loaded.sources)
            .expect("sources available when show_sources is true");
        Some(collect_value_sources(&config, sources))
    } else {
        None
    };

    // JSON output mode
    if ctx.is_json() {
        let response = ConfigShowResponse {
            general: ConfigGeneralSection {
                enabled: config.general.enabled,
                force_local: config.general.force_local,
                force_remote: config.general.force_remote,
                log_level: config.general.log_level.clone(),
                socket_path: config.general.socket_path.clone(),
            },
            timeouts: ConfigTimeoutsSection {
                scale: f64::from(config.timeouts.scale),
            },
            compilation: ConfigCompilationSection {
                confidence_threshold: config.compilation.confidence_threshold,
                min_local_time_ms: config.compilation.min_local_time_ms,
                remote_speedup_threshold: config.compilation.remote_speedup_threshold,
                local_slots: config.compilation.local_slots,
                build_slots: config.compilation.build_slots,
                test_slots: config.compilation.test_slots,
                check_slots: config.compilation.check_slots,
                build_timeout_sec: config.compilation.build_timeout_sec,
                test_timeout_sec: config.compilation.test_timeout_sec,
                bun_timeout_sec: config.compilation.bun_timeout_sec,
                external_timeout_enabled: config.compilation.external_timeout_enabled,
                allow_local_fallback: config.compilation.allow_local_fallback,
                cargo_run_local: config.compilation.cargo_run_local,
                remote_build_jobs: config.compilation.remote_build_jobs.to_string(),
                remote_test_threads: config.compilation.remote_test_threads.to_string(),
            },
            transfer: ConfigTransferSection {
                ssh_control_persist_secs: config.transfer.ssh_control_persist_secs,
                ssh_server_alive_interval_secs: config.transfer.ssh_server_alive_interval_secs,
                retrieval_staging_dir: config.transfer.retrieval_staging_dir.clone(),
                retrieval_min_free_bytes: config.transfer.retrieval_min_free_bytes,
                upload_staging_dir: config.transfer.upload_staging_dir.clone(),
                upload_min_free_bytes: config.transfer.upload_min_free_bytes,
                compression_level: config.transfer.compression_level,
                exclude_patterns: config.transfer.exclude_patterns.clone(),
                cargo_retrieval_exclude_dirs: config.transfer.cargo_retrieval_exclude_dirs.clone(),
                remote_base: config.transfer.remote_base.clone(),
                sync_timeout_ms: config.transfer.sync_timeout_ms,
                // Transfer optimization (bd-3hho)
                max_transfer_mb: config.transfer.max_transfer_mb,
                max_transfer_time_ms: config.transfer.max_transfer_time_ms,
                bwlimit_kbps: config.transfer.bwlimit_kbps,
                estimated_bandwidth_bps: config.transfer.estimated_bandwidth_bps,
                rsync_bin: config.transfer.rsync_bin.clone(),
                // Adaptive compression (bd-243w)
                adaptive_compression: config.transfer.adaptive_compression,
                min_compression_level: config.transfer.min_compression_level,
                max_compression_level: config.transfer.max_compression_level,
                // Artifact verification (bd-377q)
                verify_artifacts: config.transfer.verify_artifacts,
                verify_max_size_bytes: config.transfer.verify_max_size_bytes,
            },
            environment: ConfigEnvironmentSection {
                allowlist: config.environment.allowlist.clone(),
                forward_cargo_profile_settings: config.environment.forward_cargo_profile_settings,
            },
            circuit: ConfigCircuitSection {
                failure_threshold: config.circuit.failure_threshold,
                success_threshold: config.circuit.success_threshold,
                error_rate_threshold: config.circuit.error_rate_threshold,
                window_secs: config.circuit.window_secs,
                open_cooldown_secs: config.circuit.open_cooldown_secs,
                half_open_max_probes: config.circuit.half_open_max_probes,
                command_failure_threshold: config.circuit.command_failure_threshold,
                open_cooldown_max_secs: config.circuit.open_cooldown_max_secs,
                recovery_probe_interval_secs: config.circuit.recovery_probe_interval_secs,
            },
            output: ConfigOutputSection {
                visibility: config.output.visibility,
                first_run_complete: config.output.first_run_complete,
            },
            self_healing: ConfigSelfHealingSection {
                hook_starts_daemon: config.self_healing.hook_starts_daemon,
                daemon_installs_hooks: config.self_healing.daemon_installs_hooks,
                auto_start_cooldown_secs: config.self_healing.auto_start_cooldown_secs,
                auto_start_timeout_secs: config.self_healing.auto_start_timeout_secs,
            },
            layer0: config.layer0.clone(),
            sources,
            value_sources,
        };
        ctx.json(&ApiResponse::ok("config show", response))?;
        return Ok(());
    }

    println!("{}", style.format_header("Effective RCH Configuration"));
    println!();

    // Helper closure to format value with source
    let format_with_source =
        |key: &str, value: &str, sources: &Option<Vec<ConfigValueSourceInfo>>| -> String {
            if let Some(vs) = sources
                && let Some(s) = vs.iter().find(|v| v.key == key)
            {
                return format!("{} {}", value, style.muted(&format!("# from {}", s.source)));
            }
            value.to_string()
        };

    println!("{}", style.highlight("[general]"));
    println!(
        "  {} = {}",
        style.key("enabled"),
        format_with_source(
            "general.enabled",
            &style.value(&config.general.enabled.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("force_local"),
        format_with_source(
            "general.force_local",
            &style.value(&config.general.force_local.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("force_remote"),
        format_with_source(
            "general.force_remote",
            &style.value(&config.general.force_remote.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("log_level"),
        format_with_source(
            "general.log_level",
            &style.value(&format!("\"{}\"", config.general.log_level)),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("socket_path"),
        format_with_source(
            "general.socket_path",
            &style.value(&format!("\"{}\"", config.general.socket_path)),
            &value_sources
        )
    );

    println!("\n{}", style.highlight("[timeouts]"));
    println!(
        "  {} = {}",
        style.key("scale"),
        format_with_source(
            "timeouts.scale",
            &style.value(&config.timeouts.scale.env_value()),
            &value_sources
        )
    );

    println!("\n{}", style.highlight("[compilation]"));
    println!(
        "  {} = {}",
        style.key("confidence_threshold"),
        format_with_source(
            "compilation.confidence_threshold",
            &style.value(&config.compilation.confidence_threshold.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("min_local_time_ms"),
        format_with_source(
            "compilation.min_local_time_ms",
            &style.value(&config.compilation.min_local_time_ms.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("remote_speedup_threshold"),
        format_with_source(
            "compilation.remote_speedup_threshold",
            &style.value(&config.compilation.remote_speedup_threshold.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("local_slots"),
        format_with_source(
            "compilation.local_slots",
            &style.value(&config.compilation.local_slots.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("build_slots"),
        format_with_source(
            "compilation.build_slots",
            &style.value(&config.compilation.build_slots.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("test_slots"),
        format_with_source(
            "compilation.test_slots",
            &style.value(&config.compilation.test_slots.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("check_slots"),
        format_with_source(
            "compilation.check_slots",
            &style.value(&config.compilation.check_slots.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("build_timeout_sec"),
        format_with_source(
            "compilation.build_timeout_sec",
            &style.value(&config.compilation.build_timeout_sec.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("test_timeout_sec"),
        format_with_source(
            "compilation.test_timeout_sec",
            &style.value(&config.compilation.test_timeout_sec.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("bun_timeout_sec"),
        format_with_source(
            "compilation.bun_timeout_sec",
            &style.value(&config.compilation.bun_timeout_sec.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("external_timeout_enabled"),
        format_with_source(
            "compilation.external_timeout_enabled",
            &style.value(&config.compilation.external_timeout_enabled.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("allow_local_fallback"),
        format_with_source(
            "compilation.allow_local_fallback",
            &style.value(&config.compilation.allow_local_fallback.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("cargo_run_local"),
        format_with_source(
            "compilation.cargo_run_local",
            &style.value(&config.compilation.cargo_run_local.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("remote_build_jobs"),
        format_with_source(
            "compilation.remote_build_jobs",
            &style.value(&config.compilation.remote_build_jobs.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("remote_test_threads"),
        format_with_source(
            "compilation.remote_test_threads",
            &style.value(&config.compilation.remote_test_threads.to_string()),
            &value_sources
        )
    );

    println!("\n{}", style.highlight("[transfer]"));
    println!(
        "  {} = {}",
        style.key("compression_level"),
        format_with_source(
            "transfer.compression_level",
            &style.value(&config.transfer.compression_level.to_string()),
            &value_sources
        )
    );
    let exclude_source = source_label("transfer.exclude_patterns", &value_sources);
    if let Some(source) = exclude_source {
        println!(
            "  {} = [ {}",
            style.key("exclude_patterns"),
            style.muted(&format!("# from {}", source))
        );
    } else {
        println!("  {} = [", style.key("exclude_patterns"));
    }
    for pattern in &config.transfer.exclude_patterns {
        println!("    {},", style.value(&format!("\"{}\"", pattern)));
    }
    println!("  ]");
    println!(
        "  {} = {}",
        style.key("cargo_retrieval_exclude_dirs"),
        format_with_source(
            "transfer.cargo_retrieval_exclude_dirs",
            &style.value(&format!(
                "{:?}",
                config.transfer.cargo_retrieval_exclude_dirs
            )),
            &value_sources
        )
    );
    if !config.transfer.exclude_defaults_acknowledged.is_empty() {
        println!(
            "  {} = {}",
            style.key("exclude_defaults_acknowledged"),
            format_with_source(
                "transfer.exclude_defaults_acknowledged",
                &style.value(&format!(
                    "{:?}",
                    config.transfer.exclude_defaults_acknowledged
                )),
                &value_sources
            )
        );
    }
    let omitted = config.transfer.unacknowledged_omitted_default_excludes();
    if !omitted.is_empty() {
        println!(
            "  {}",
            style.muted(&format!(
                "# omits built-in defaults {} (this list replaces the defaults: add them, \
                 or list deliberate omissions in exclude_defaults_acknowledged)",
                omitted.join(", ")
            ))
        );
    }
    println!(
        "  {} = {}",
        style.key("remote_base"),
        format_with_source(
            "transfer.remote_base",
            &style.value(&format!("\"{}\"", config.transfer.remote_base)),
            &value_sources
        )
    );
    for (key, mut value) in transfer_config_values(&config.transfer) {
        if matches!(key, RETRIEVAL_STAGING_DIR | UPLOAD_STAGING_DIR) && value != "(none)" {
            value = format!("{value:?}");
        }
        println!(
            "  {} = {}",
            style.key(key.trim_start_matches("transfer.")),
            format_with_source(key, &style.value(&value), &value_sources)
        );
    }

    println!("\n{}", style.highlight("[environment]"));
    println!(
        "  {} = {}",
        style.key("forward_cargo_profile_settings"),
        format_with_source(
            "environment.forward_cargo_profile_settings",
            &style.value(
                &config
                    .environment
                    .forward_cargo_profile_settings
                    .to_string()
            ),
            &value_sources,
        )
    );
    let allowlist_source = source_label("environment.allowlist", &value_sources);
    if let Some(source) = allowlist_source {
        println!(
            "  {} = [ {}",
            style.key("allowlist"),
            style.muted(&format!("# from {}", source))
        );
    } else {
        println!("  {} = [", style.key("allowlist"));
    }
    for key in &config.environment.allowlist {
        println!("    {},", style.value(&format!("\"{}\"", key)));
    }
    println!("  ]");

    println!("\n{}", style.highlight("[circuit]"));
    println!(
        "  {} = {}",
        style.key("failure_threshold"),
        format_with_source(
            "circuit.failure_threshold",
            &style.value(&config.circuit.failure_threshold.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("success_threshold"),
        format_with_source(
            "circuit.success_threshold",
            &style.value(&config.circuit.success_threshold.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("error_rate_threshold"),
        format_with_source(
            "circuit.error_rate_threshold",
            &style.value(&config.circuit.error_rate_threshold.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("window_secs"),
        format_with_source(
            "circuit.window_secs",
            &style.value(&config.circuit.window_secs.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("open_cooldown_secs"),
        format_with_source(
            "circuit.open_cooldown_secs",
            &style.value(&config.circuit.open_cooldown_secs.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("half_open_max_probes"),
        format_with_source(
            "circuit.half_open_max_probes",
            &style.value(&config.circuit.half_open_max_probes.to_string()),
            &value_sources
        )
    );
    for (key, value) in [
        (
            "command_failure_threshold",
            config.circuit.command_failure_threshold.to_string(),
        ),
        (
            "open_cooldown_max_secs",
            config.circuit.open_cooldown_max_secs.to_string(),
        ),
        (
            "recovery_probe_interval_secs",
            config.circuit.recovery_probe_interval_secs.to_string(),
        ),
    ] {
        println!(
            "  {} = {}",
            style.key(key),
            format_with_source(
                &format!("circuit.{key}"),
                &style.value(&value),
                &value_sources
            )
        );
    }

    println!("\n{}", style.highlight("[output]"));
    println!(
        "  {} = {}",
        style.key("visibility"),
        format_with_source(
            "output.visibility",
            &style.value(&config.output.visibility.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("first_run_complete"),
        format_with_source(
            "output.first_run_complete",
            &style.value(&config.output.first_run_complete.to_string()),
            &value_sources
        )
    );

    println!("\n{}", style.highlight("[self_healing]"));
    println!(
        "  {} = {}",
        style.key("hook_starts_daemon"),
        format_with_source(
            "self_healing.hook_starts_daemon",
            &style.value(&config.self_healing.hook_starts_daemon.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("daemon_installs_hooks"),
        format_with_source(
            "self_healing.daemon_installs_hooks",
            &style.value(&config.self_healing.daemon_installs_hooks.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("auto_start_cooldown_secs"),
        format_with_source(
            "self_healing.auto_start_cooldown_secs",
            &style.value(&config.self_healing.auto_start_cooldown_secs.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("auto_start_timeout_secs"),
        format_with_source(
            "self_healing.auto_start_timeout_secs",
            &style.value(&config.self_healing.auto_start_timeout_secs.to_string()),
            &value_sources
        )
    );

    // Path topology (issue #10): always show the effective root paths
    // so users can verify that env-var or TOML overrides were picked up.
    // Mirror PathTopologyConfig::to_policy()'s empty-string-as-default
    // semantics so `config show` agrees with what the normalizer uses.
    let canonical_root = config
        .path_topology
        .canonical_root
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| rch_common::path_topology::DEFAULT_CANONICAL_PROJECT_ROOT.to_string());
    let alias_root = config
        .path_topology
        .alias_root
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| rch_common::path_topology::DEFAULT_ALIAS_PROJECT_ROOT.to_string());
    println!("\n{}", style.highlight("[path_topology]"));
    println!(
        "  {} = {}",
        style.key("canonical_root"),
        format_with_source(
            "path_topology.canonical_root",
            &style.value(&format!("\"{canonical_root}\"")),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("alias_root"),
        format_with_source(
            "path_topology.alias_root",
            &style.value(&format!("\"{alias_root}\"")),
            &value_sources
        )
    );

    // Layer 0 profile pack (bd-bqu38, bd-hoxgn).
    println!("\n{}", style.highlight("[layer0]"));
    println!(
        "  {} = {}",
        style.key("enabled"),
        format_with_source(
            "layer0.enabled",
            &style.value(&config.layer0.enabled.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("release_lto_thin"),
        format_with_source(
            "layer0.release_lto_thin",
            &style.value(&config.layer0.release_lto_thin.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("release_codegen_units_1"),
        format_with_source(
            "layer0.release_codegen_units_1",
            &style.value(&config.layer0.release_codegen_units_1.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("debug_line_tables_only"),
        format_with_source(
            "layer0.debug_line_tables_only",
            &style.value(&config.layer0.debug_line_tables_only.to_string()),
            &value_sources
        )
    );

    // Tailnet status API (bd-2f5ms). The token value is never printed.
    println!("\n{}", style.highlight("[api]"));
    println!(
        "  {} = {}",
        style.key("bind"),
        format_with_source(
            "api.bind",
            &style.value(&format!("\"{}\"", config.api.bind)),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("token"),
        format_with_source(
            "api.token",
            &style.value(
                if config
                    .api
                    .token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
                {
                    "(set)"
                } else {
                    "(none)"
                }
            ),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("token_file"),
        format_with_source(
            "api.token_file",
            &style.value(&format!(
                "\"{}\"",
                config.api.token_file.as_deref().unwrap_or("")
            )),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("no_token"),
        format_with_source(
            "api.no_token",
            &style.value(&config.api.no_token.to_string()),
            &value_sources
        )
    );
    println!(
        "  {} = {}",
        style.key("allow_any_addr"),
        format_with_source(
            "api.allow_any_addr",
            &style.value(&config.api.allow_any_addr.to_string()),
            &value_sources
        )
    );

    println!("\n{}", style.highlight("[dashboard]"));
    println!(
        "  {} = {}",
        style.key("url"),
        format_with_source(
            "dashboard.url",
            &style.value(&format!(
                "\"{}\"",
                config.dashboard.url.as_deref().unwrap_or("")
            )),
            &value_sources
        )
    );

    // Show config file locations
    println!(
        "\n{}",
        style.muted("# Configuration sources (in priority order):")
    );
    println!("{}", style.muted("# 1. Environment variables (RCH_*)"));
    println!("{}", style.muted("# 2. Project config: .rch/config.toml"));
    if let Some(dir) = config_dir() {
        println!(
            "{}",
            style.muted(&format!(
                "# 3. User config: {}",
                dir.join("config.toml").display()
            ))
        );
    }
    println!("{}", style.muted("# 4. Built-in defaults"));

    Ok(())
}

/// Get a single configuration value.
pub fn config_get(key: &str, show_sources: bool, ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();

    let normalized_key = match key {
        "first_run_complete" => "output.first_run_complete",
        "circuit.down_after_failures" => "circuit.failure_threshold",
        _ => key,
    };

    let loaded = config::load_config_with_sources()?;
    let values = collect_value_sources(&loaded.config, &loaded.sources);
    let entry = values.iter().find(|value| value.key == normalized_key);

    let entry = match entry {
        Some(value) => value,
        None => {
            let supported = values
                .iter()
                .map(|value| value.key.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ConfigError::InvalidValue {
                field: key.to_string(),
                reason: "unknown configuration key".to_string(),
                suggestion: format!("Supported keys: {}", supported),
            }
            .into());
        }
    };

    if ctx.is_json() {
        let response = ConfigGetResponse {
            key: entry.key.clone(),
            value: entry.value.clone(),
            source: show_sources.then(|| entry.source.clone()),
        };
        ctx.json(&ApiResponse::ok("config get", response))?;
        return Ok(());
    }

    if show_sources {
        println!(
            "{} {} {}",
            style.value(&entry.value),
            style.muted("# from"),
            style.muted(&entry.source)
        );
    } else {
        println!("{}", entry.value);
    }

    Ok(())
}

const RETRIEVAL_STAGING_DIR: &str = "transfer.retrieval_staging_dir";
const RETRIEVAL_MIN_FREE_BYTES: &str = "transfer.retrieval_min_free_bytes";
const UPLOAD_STAGING_DIR: &str = "transfer.upload_staging_dir";
const UPLOAD_MIN_FREE_BYTES: &str = "transfer.upload_min_free_bytes";
const MAX_TRANSFER_TIME_MS: &str = "transfer.max_transfer_time_ms";
const SSH_CONTROL_PERSIST_SECS: &str = "transfer.ssh_control_persist_secs";
const SSH_SERVER_ALIVE_INTERVAL_SECS: &str = "transfer.ssh_server_alive_interval_secs";

// Keep get, show --sources and diff consistent. Unset and explicit zero
// have different meanings for SSH reuse, keepalives and transfer estimates.
fn transfer_config_values(transfer: &rch_common::TransferConfig) -> [(&'static str, String); 7] {
    let optional = |value: Option<u64>| {
        value.map_or_else(|| "(none)".to_string(), |number| number.to_string())
    };
    let folder = |dir: &Option<PathBuf>| {
        dir.as_deref()
            .map_or_else(|| "(none)".to_string(), |path| path.display().to_string())
    };
    [
        (
            SSH_CONTROL_PERSIST_SECS,
            optional(transfer.ssh_control_persist_secs),
        ),
        (
            SSH_SERVER_ALIVE_INTERVAL_SECS,
            optional(transfer.ssh_server_alive_interval_secs),
        ),
        (
            RETRIEVAL_STAGING_DIR,
            folder(&transfer.retrieval_staging_dir),
        ),
        (
            RETRIEVAL_MIN_FREE_BYTES,
            transfer.retrieval_min_free_bytes.to_string(),
        ),
        (UPLOAD_STAGING_DIR, folder(&transfer.upload_staging_dir)),
        (
            UPLOAD_MIN_FREE_BYTES,
            transfer.upload_min_free_bytes.to_string(),
        ),
        (
            MAX_TRANSFER_TIME_MS,
            optional(transfer.max_transfer_time_ms),
        ),
    ]
}

/// Determine the source of each configuration value using tracked sources.
pub(super) fn collect_value_sources(
    config: &RchConfig,
    sources: &config::ConfigSourceMap,
) -> Vec<ConfigValueSourceInfo> {
    let mut values = Vec::new();

    push_value_source(
        &mut values,
        "general.role",
        config.general.role.as_str().to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "general.enabled",
        config.general.enabled.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "general.force_local",
        config.general.force_local.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "general.force_remote",
        config.general.force_remote.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "general.log_level",
        config.general.log_level.clone(),
        sources,
    );
    push_value_source(
        &mut values,
        "general.socket_path",
        config.general.socket_path.clone(),
        sources,
    );
    push_value_source(
        &mut values,
        "timeouts.scale",
        config.timeouts.scale.env_value(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.confidence_threshold",
        config.compilation.confidence_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.min_local_time_ms",
        config.compilation.min_local_time_ms.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.remote_speedup_threshold",
        config.compilation.remote_speedup_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.local_slots",
        config.compilation.local_slots.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.build_slots",
        config.compilation.build_slots.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.test_slots",
        config.compilation.test_slots.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.check_slots",
        config.compilation.check_slots.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.build_timeout_sec",
        config.compilation.build_timeout_sec.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.test_timeout_sec",
        config.compilation.test_timeout_sec.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.bun_timeout_sec",
        config.compilation.bun_timeout_sec.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.external_timeout_enabled",
        config.compilation.external_timeout_enabled.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.allow_local_fallback",
        config.compilation.allow_local_fallback.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.cargo_run_local",
        config.compilation.cargo_run_local.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.remote_build_jobs",
        config.compilation.remote_build_jobs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "compilation.remote_test_threads",
        config.compilation.remote_test_threads.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.disk_gb_per_slot",
        config.selection.disk_gb_per_slot.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.disk_warning_free_ratio",
        config.selection.disk_warning_free_ratio.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.disk_warning_ratio_cap_gb",
        config
            .selection
            .disk_warning_ratio_cap_gb
            .map_or_else(|| "uncapped".to_string(), |cap| cap.to_string()),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.disk_critical_free_ratio",
        config.selection.disk_critical_free_ratio.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.disk_critical_ratio_cap_gb",
        config
            .selection
            .disk_critical_ratio_cap_gb
            .map_or_else(|| "uncapped".to_string(), |cap| cap.to_string()),
        sources,
    );
    push_value_source(
        &mut values,
        "selection.weights.disk",
        config.selection.weights.disk.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "transfer.compression_level",
        config.transfer.compression_level.to_string(),
        sources,
    );
    for (key, value) in transfer_config_values(&config.transfer) {
        push_value_source(&mut values, key, value, sources);
    }
    push_value_source(
        &mut values,
        config::VERIFY_ARTIFACTS_KEY,
        config.transfer.verify_artifacts.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "transfer.verify_max_size_bytes",
        config.transfer.verify_max_size_bytes.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "transfer.exclude_patterns",
        format!("{:?}", config.transfer.exclude_patterns),
        sources,
    );
    push_value_source(
        &mut values,
        "transfer.cargo_retrieval_exclude_dirs",
        format!("{:?}", config.transfer.cargo_retrieval_exclude_dirs),
        sources,
    );
    push_value_source(
        &mut values,
        "transfer.exclude_defaults_acknowledged",
        format!("{:?}", config.transfer.exclude_defaults_acknowledged),
        sources,
    );
    push_value_source(
        &mut values,
        "environment.allowlist",
        format!("{:?}", config.environment.allowlist),
        sources,
    );
    push_value_source(
        &mut values,
        "environment.forward_cargo_profile_settings",
        config
            .environment
            .forward_cargo_profile_settings
            .to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.failure_threshold",
        config.circuit.failure_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.success_threshold",
        config.circuit.success_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.error_rate_threshold",
        config.circuit.error_rate_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.window_secs",
        config.circuit.window_secs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.open_cooldown_secs",
        config.circuit.open_cooldown_secs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.half_open_max_probes",
        config.circuit.half_open_max_probes.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.command_failure_threshold",
        config.circuit.command_failure_threshold.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.open_cooldown_max_secs",
        config.circuit.open_cooldown_max_secs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "circuit.recovery_probe_interval_secs",
        config.circuit.recovery_probe_interval_secs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "output.visibility",
        config.output.visibility.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "output.first_run_complete",
        config.output.first_run_complete.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "self_healing.hook_starts_daemon",
        config.self_healing.hook_starts_daemon.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "self_healing.daemon_installs_hooks",
        config.self_healing.daemon_installs_hooks.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "self_healing.auto_start_cooldown_secs",
        config.self_healing.auto_start_cooldown_secs.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "self_healing.auto_start_timeout_secs",
        config.self_healing.auto_start_timeout_secs.to_string(),
        sources,
    );

    // Path topology overrides (issue #10). The runtime path-normalization
    // layer already supported these via env var, but the config CLI surface
    // didn't list them, so `rch config get path_topology.canonical_root`
    // failed with "unknown configuration key" and `rch config show`
    // hid them entirely. Surface the *effective* value — i.e. what
    // PathTopologyConfig::to_policy() will actually feed the path
    // normalizer. Empty strings get the default treatment to mirror
    // to_policy's `.filter(|s| !s.is_empty())` so `rch config get`
    // never disagrees with the runtime policy (e.g. an explicit
    // `RCH_CANONICAL_PROJECT_ROOT=""` resolves to default at runtime
    // and should display as default here too).
    let canonical_root_effective = config
        .path_topology
        .canonical_root
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| rch_common::path_topology::DEFAULT_CANONICAL_PROJECT_ROOT.to_string());
    push_value_source(
        &mut values,
        "path_topology.canonical_root",
        canonical_root_effective,
        sources,
    );
    let alias_root_effective = config
        .path_topology
        .alias_root
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| rch_common::path_topology::DEFAULT_ALIAS_PROJECT_ROOT.to_string());
    push_value_source(
        &mut values,
        "path_topology.alias_root",
        alias_root_effective,
        sources,
    );

    // Layer 0 profile pack (bd-bqu38, bd-hoxgn).
    push_value_source(
        &mut values,
        "layer0.enabled",
        config.layer0.enabled.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "layer0.release_lto_thin",
        config.layer0.release_lto_thin.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "layer0.release_codegen_units_1",
        config.layer0.release_codegen_units_1.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "layer0.debug_line_tables_only",
        config.layer0.debug_line_tables_only.to_string(),
        sources,
    );

    // Tailnet status API and dashboard URL (bd-2f5ms). The token itself is
    // never echoed: `config get api.token` reports only whether one is set.
    push_value_source(&mut values, "api.bind", config.api.bind.clone(), sources);
    push_value_source(
        &mut values,
        "api.token",
        if config
            .api
            .token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
        {
            "(set)".to_string()
        } else {
            String::new()
        },
        sources,
    );
    push_value_source(
        &mut values,
        "api.token_file",
        config.api.token_file.clone().unwrap_or_default(),
        sources,
    );
    push_value_source(
        &mut values,
        "api.no_token",
        config.api.no_token.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "api.allow_any_addr",
        config.api.allow_any_addr.to_string(),
        sources,
    );
    push_value_source(
        &mut values,
        "dashboard.url",
        config.dashboard.url.clone().unwrap_or_default(),
        sources,
    );

    values
}

fn push_value_source(
    values: &mut Vec<ConfigValueSourceInfo>,
    key: &str,
    value: String,
    sources: &config::ConfigSourceMap,
) {
    let source = sources
        .get(key)
        .map(|s| s.label())
        .unwrap_or_else(|| ConfigValueSource::Default.label());
    values.push(ConfigValueSourceInfo {
        key: key.to_string(),
        value,
        source,
    });
}

fn source_label(key: &str, sources: &Option<Vec<ConfigValueSourceInfo>>) -> Option<String> {
    sources.as_ref().and_then(|values| {
        values
            .iter()
            .find(|v| v.key == key)
            .map(|v| v.source.clone())
    })
}

/// Validate configuration files.
pub fn config_validate(ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();

    let mut validations: Vec<config::FileValidation> = Vec::new();

    let config_dir = match config_dir() {
        Some(d) => d,
        None => {
            if ctx.is_json() {
                let response = ConfigValidationResponse {
                    errors: vec![ConfigValidationIssue {
                        file: "config".to_string(),
                        message: "Could not determine config directory".to_string(),
                    }],
                    warnings: vec![],
                    valid: false,
                };
                ctx.json(&ApiResponse::ok("config validate", response))?;
                std::process::exit(1);
            }
            println!(
                "{} Could not determine config directory",
                StatusIndicator::Error.display(style)
            );
            std::process::exit(1);
        }
    };

    // config.toml
    let config_path = config_dir.join("config.toml");
    if config_path.exists() {
        validations.push(config::validate_rch_config_file(&config_path));
    }

    // workers.toml
    let workers_path = config_dir.join("workers.toml");
    if workers_path.exists() {
        validations.push(config::validate_workers_config_file(&workers_path));
    } else {
        let mut missing = config::FileValidation::new(&workers_path);
        missing.error("workers.toml not found (run `rch config init`)".to_string());
        validations.push(missing);
    }

    // project config
    let project_config = PathBuf::from(".rch/config.toml");
    if project_config.exists() {
        validations.push(config::validate_rch_config_file(&project_config));
    }

    let mut error_items = Vec::new();
    let mut warning_items = Vec::new();
    for validation in &validations {
        for error in &validation.errors {
            error_items.push(ConfigValidationIssue {
                file: validation.file.display().to_string(),
                message: error.clone(),
            });
        }
        for warning in &validation.warnings {
            warning_items.push(ConfigValidationIssue {
                file: validation.file.display().to_string(),
                message: warning.clone(),
            });
        }
    }

    let valid = error_items.is_empty();

    if ctx.is_json() {
        let response = ConfigValidationResponse {
            errors: error_items,
            warnings: warning_items,
            valid,
        };
        ctx.json(&ApiResponse::ok("config validate", response))?;
        if !valid {
            std::process::exit(1);
        }
        return Ok(());
    }

    println!("Validating RCH configuration...\n");

    if config_path.exists() {
        print_file_validation("config.toml", &validations, style, &config_path);
    } else {
        println!(
            "{} {}: {} {}",
            style.muted("-"),
            style.highlight("config.toml"),
            style.muted("Not found"),
            style.muted("(using defaults)")
        );
    }

    print_file_validation("workers.toml", &validations, style, &workers_path);

    if project_config.exists() {
        print_file_validation(".rch/config.toml", &validations, style, &project_config);
    }

    println!();
    if !valid {
        println!(
            "{} {} error(s), {} warning(s)",
            style.format_error("Validation failed:"),
            error_items.len(),
            warning_items.len()
        );
        std::process::exit(1);
    } else if !warning_items.is_empty() {
        println!(
            "{} with {} warning(s)",
            style.format_warning("Validation passed"),
            warning_items.len()
        );
    } else {
        println!("{}", style.format_success("Validation passed!"));
    }

    Ok(())
}

/// Set a configuration value.
pub fn config_set(key: &str, value: &str, ctx: &OutputContext) -> Result<()> {
    config_set_at(&default_config_path()?, key, value, ctx)
}

/// Resolve the default on-disk config path (`<config_dir>/config.toml`),
/// creating the config directory if needed.
///
/// Exposed so the reliability doctor's `--fix` executor writes to the same file
/// the CLI's `config get/set` use.
pub(crate) fn default_config_path() -> Result<PathBuf> {
    let config_dir = config_dir().context("Could not determine config directory")?;
    std::fs::create_dir_all(&config_dir)
        .with_context(|| format!("Failed to create config directory: {:?}", config_dir))?;
    Ok(config_dir.join("config.toml"))
}

fn config_set_at(config_path: &Path, key: &str, value: &str, ctx: &OutputContext) -> Result<()> {
    apply_config_set(config_path, key, value)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "config set",
            ConfigSetResponse {
                key: key.to_string(),
                value: value.to_string(),
                config_path: config_path.display().to_string(),
            },
        ))?;
    } else {
        println!("Updated {:?}: {} = {}", config_path, key, value);
    }
    Ok(())
}

// Change one transfer setting without pinning unrelated defaults such as
// socket_path. Stage the edit so low space cannot truncate the original.
fn edit_transfer_config(path: &Path, key: &str, value: Option<&str>) -> Result<()> {
    use std::io::Write;
    use toml_edit::{DocumentMut, Item, Value};

    let field = key
        .strip_prefix("transfer.")
        .context("expected a transfer setting")?;
    let replacement = match (key, value) {
        (_, None) => None,
        (RETRIEVAL_STAGING_DIR | UPLOAD_STAGING_DIR, Some(dir)) => {
            if !Path::new(dir).is_absolute() || dir.chars().any(char::is_control) {
                return Err(ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason: "expected an absolute path without control characters".to_string(),
                    suggestion: "Use an absolute directory on durable controller storage"
                        .to_string(),
                }
                .into());
            }
            Some(Value::from(dir))
        }
        (_, Some(number)) => {
            let number =
                i64::try_from(parse_u64(number, key)?).map_err(|_| ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason: "value exceeds the TOML integer range".to_string(),
                    suggestion: format!("Use a whole number between 0 and {}", i64::MAX),
                })?;
            Some(Value::from(number))
        }
    };

    // Follow an existing config symlink. Refuse an unresolved link instead
    // of replacing it with a new regular file.
    let (target, original, permissions) = match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let target = std::fs::canonicalize(path)?;
            let metadata = std::fs::metadata(&target)?;
            anyhow::ensure!(metadata.is_file(), "expected a regular config file");
            anyhow::ensure!(!metadata.permissions().readonly(), "read-only config file");
            let original = std::fs::read_to_string(&target)?;
            (target, original, Some(metadata.permissions()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (path.to_path_buf(), String::new(), None)
        }
        Err(e) => return Err(e.into()),
    };
    let mut doc = original.parse::<DocumentMut>()?;
    let transfer = doc
        .entry("transfer")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .context("expected a transfer table")?;
    if let Some(mut new) = replacement {
        if let Some(old) = transfer.get_mut(field).and_then(Item::as_value_mut) {
            *new.decor_mut() = old.decor().clone();
            *old = new;
        } else {
            transfer.insert(field, Item::Value(new));
        }
    } else if transfer.remove(field).is_none() {
        return Ok(());
    }

    let contents = doc.to_string();
    let config: RchConfig = toml::from_str(&contents)?;
    validate_config_update(&config, key)?;
    if contents == original {
        return Ok(());
    }
    let parent = target.parent().context("missing config directory")?;
    let mut pending = tempfile::Builder::new()
        .prefix(".rch-config-")
        .disable_cleanup(true)
        .tempfile_in(parent)?;
    pending.write_all(contents.as_bytes())?;
    if let Some(mode) = &permissions {
        pending.as_file().set_permissions(mode.clone())?;
    }
    pending.as_file().sync_all()?;
    if permissions.is_some() {
        anyhow::ensure!(
            std::fs::canonicalize(path)? == target && std::fs::read_to_string(&target)? == original,
            "configuration changed during update, retry"
        );
        pending.persist(&target)?;
    } else {
        pending.persist_noclobber(&target)?;
    }
    Ok(())
}

/// Apply a single `key=value` mutation to the on-disk config, with no stdout or
/// JSON output.
///
/// Shared by the `config set` command (which adds its own success output) and
/// the reliability doctor's `--fix` executor, which must not emit its own
/// `ApiResponse` envelope into the doctor's single JSON document. Performs the
/// same parse, validation and write as `config set`.
pub(crate) fn apply_config_set(config_path: &Path, key: &str, value: &str) -> Result<()> {
    if matches!(
        key,
        RETRIEVAL_STAGING_DIR
            | RETRIEVAL_MIN_FREE_BYTES
            | UPLOAD_STAGING_DIR
            | UPLOAD_MIN_FREE_BYTES
            | MAX_TRANSFER_TIME_MS
            | SSH_CONTROL_PERSIST_SECS
            | SSH_SERVER_ALIVE_INTERVAL_SECS
    ) {
        return edit_transfer_config(config_path, key, Some(value))
            .with_context(|| format!("Failed to update {config_path:?}"));
    }
    let mut config = if config_path.exists() {
        let contents = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read {:?}", config_path))?;
        toml::from_str::<RchConfig>(&contents)
            .with_context(|| format!("Failed to parse {:?}", config_path))?
    } else {
        RchConfig::default()
    };

    match key {
        "timeouts.scale" => {
            config.timeouts.scale =
                value
                    .parse()
                    .map_err(|error: TimingScaleError| ConfigError::InvalidValue {
                        field: key.to_string(),
                        reason: error.to_string(),
                        suggestion: "Use a finite scale from 1.0 through 10.0".to_string(),
                    })?;
        }
        "general.role" => {
            config.general.role = match value.trim().trim_matches('"') {
                "dispatcher" => rch_common::BoxRole::Dispatcher,
                "worker" => rch_common::BoxRole::Worker,
                "hybrid" => rch_common::BoxRole::Hybrid,
                _ => {
                    return Err(ConfigError::InvalidValue {
                        field: key.to_string(),
                        reason: "unknown machine role".to_string(),
                        suggestion: "Use dispatcher, worker, or hybrid".to_string(),
                    }
                    .into());
                }
            };
        }
        "general.enabled" => {
            config.general.enabled = parse_bool(value, key)?;
        }
        "general.force_local" => {
            config.general.force_local = parse_bool(value, key)?;
        }
        "general.force_remote" => {
            config.general.force_remote = parse_bool(value, key)?;
        }
        "general.log_level" => {
            config.general.log_level = value.trim().trim_matches(|c| c == '"').to_string();
        }
        "general.socket_path" => {
            config.general.socket_path = value.trim().trim_matches(|c| c == '"').to_string();
        }
        "compilation.confidence_threshold" => {
            let threshold = parse_f64(value, key)?;
            if !(0.0..=1.0).contains(&threshold) {
                return Err(ConfigError::InvalidValue {
                    field: "compilation.confidence_threshold".to_string(),
                    reason: format!("value {} is out of range", threshold),
                    suggestion: "Use a value between 0.0 and 1.0".to_string(),
                }
                .into());
            }
            config.compilation.confidence_threshold = threshold;
        }
        "compilation.min_local_time_ms" => {
            config.compilation.min_local_time_ms = parse_u64(value, key)?;
        }
        "compilation.remote_speedup_threshold" => {
            let threshold = parse_f64(value, key)?;
            if !threshold.is_finite() || threshold <= 0.0 {
                return Err(ConfigError::InvalidValue {
                    field: "compilation.remote_speedup_threshold".to_string(),
                    reason: format!("value {} is not a positive finite number", threshold),
                    suggestion: "Use a positive speedup ratio such as 1.0 or 1.2".to_string(),
                }
                .into());
            }
            config.compilation.remote_speedup_threshold = threshold;
        }
        "compilation.local_slots" => {
            config.compilation.local_slots = parse_u32(value, key)?;
        }
        "compilation.build_slots" => {
            config.compilation.build_slots = parse_u32(value, key)?;
        }
        "compilation.test_slots" => {
            config.compilation.test_slots = parse_u32(value, key)?;
        }
        "compilation.check_slots" => {
            config.compilation.check_slots = parse_u32(value, key)?;
        }
        "compilation.build_timeout_sec" => {
            config.compilation.build_timeout_sec = parse_u64(value, key)?;
        }
        "compilation.test_timeout_sec" => {
            config.compilation.test_timeout_sec = parse_u64(value, key)?;
        }
        "compilation.bun_timeout_sec" => {
            config.compilation.bun_timeout_sec = parse_u64(value, key)?;
        }
        "compilation.external_timeout_enabled" => {
            config.compilation.external_timeout_enabled = parse_bool(value, key)?;
        }
        "compilation.allow_local_fallback" => {
            config.compilation.allow_local_fallback = parse_bool(value, key)?;
        }
        "compilation.cargo_run_local" => {
            config.compilation.cargo_run_local = parse_bool(value, key)?;
        }
        "compilation.remote_build_jobs" => {
            config.compilation.remote_build_jobs = rch_common::RemoteBuildJobs::parse(value)
                .map_err(|reason| ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason,
                    suggestion:
                        "Use `auto` (derive from worker cores/RAM), `off`, or a positive job count"
                            .to_string(),
                })?;
        }
        "compilation.remote_test_threads" => {
            config.compilation.remote_test_threads = rch_common::RemoteTestThreads::parse(value)
                .map_err(|reason| ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason,
                    suggestion:
                        "Use `slots` (the admitted CPU grant), `off`, or a positive thread count"
                            .to_string(),
                })?;
        }
        "transfer.compression_level" => {
            let level = parse_u32(value, key)?;
            if level > 19 {
                return Err(ConfigError::InvalidValue {
                    field: "transfer.compression_level".to_string(),
                    reason: format!("value {} exceeds maximum of 19", level),
                    suggestion: "Use a value between 0 and 19".to_string(),
                }
                .into());
            }
            config.transfer.compression_level = level;
        }
        config::VERIFY_ARTIFACTS_KEY => {
            config.transfer.verify_artifacts = parse_bool(value, key)?;
            config::validate_artifact_verification(&config.transfer)?;
        }
        "selection.weights.disk" => {
            let weight = parse_f64(value, key)?;
            if !weight.is_finite() || !(0.0..=1.0).contains(&weight) {
                return Err(ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason: format!("value {weight} is not between zero and one"),
                    suggestion: "Use a finite weight from 0 to 1; 0 disables disk ranking"
                        .to_string(),
                }
                .into());
            }
            config.selection.weights.disk = weight;
        }
        "selection.disk_gb_per_slot" => {
            let budget = parse_f64(value, key)?;
            if !budget.is_finite() || budget <= 0.0 {
                return Err(ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason: format!("value {budget} is not a positive finite number"),
                    suggestion: "Use a positive disk budget in GiB per slot, such as 10"
                        .to_string(),
                }
                .into());
            }
            config.selection.disk_gb_per_slot = budget;
        }
        "selection.disk_warning_free_ratio" => {
            config.selection.disk_warning_free_ratio = parse_f64(value, key)?;
        }
        "selection.disk_warning_ratio_cap_gb" => {
            config.selection.disk_warning_ratio_cap_gb = parse_disk_ratio_cap(value, key, 25.0)?;
        }
        "selection.disk_critical_free_ratio" => {
            config.selection.disk_critical_free_ratio = parse_f64(value, key)?;
        }
        "selection.disk_critical_ratio_cap_gb" => {
            config.selection.disk_critical_ratio_cap_gb = parse_disk_ratio_cap(value, key, 10.0)?;
        }
        "transfer.exclude_patterns" => {
            config.transfer.exclude_patterns = parse_string_list(value, key)?;
        }
        "transfer.cargo_retrieval_exclude_dirs" => {
            config.transfer.cargo_retrieval_exclude_dirs = parse_string_list(value, key)?;
            config
                .transfer
                .validate_cargo_retrieval_exclude_dirs()
                .map_err(|reason| ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason,
                    suggestion: "Use literal target-relative directories, such as debug/.wrapper-shims, or [] to clear the policy".to_string(),
                })?;
        }
        "transfer.exclude_defaults_acknowledged" => {
            config.transfer.exclude_defaults_acknowledged = parse_string_list(value, key)?;
        }
        "environment.allowlist" => {
            config.environment.allowlist = parse_string_list(value, key)?;
        }
        "environment.forward_cargo_profile_settings" => {
            config.environment.forward_cargo_profile_settings = parse_bool(value, key)?;
        }
        "circuit.failure_threshold" | "circuit.down_after_failures" => {
            config.circuit.failure_threshold = parse_u32(value, key)?;
        }
        "circuit.success_threshold" => {
            config.circuit.success_threshold = parse_u32(value, key)?;
        }
        "circuit.error_rate_threshold" => {
            config.circuit.error_rate_threshold = parse_f64(value, key)?;
        }
        "circuit.window_secs" => {
            config.circuit.window_secs = parse_u64(value, key)?;
        }
        "circuit.open_cooldown_secs" => {
            config.circuit.open_cooldown_secs = parse_u64(value, key)?;
        }
        "circuit.half_open_max_probes" => {
            config.circuit.half_open_max_probes = parse_u32(value, key)?;
        }
        "circuit.command_failure_threshold" => {
            config.circuit.command_failure_threshold = parse_u32(value, key)?;
        }
        "circuit.open_cooldown_max_secs" => {
            config.circuit.open_cooldown_max_secs = parse_u64(value, key)?;
        }
        "circuit.recovery_probe_interval_secs" => {
            config.circuit.recovery_probe_interval_secs = parse_u64(value, key)?;
        }
        "output.visibility" => {
            let trimmed = value.trim().trim_matches(|c| c == '"');
            let visibility = trimmed
                .parse::<rch_common::OutputVisibility>()
                .map_err(|_| {
                    anyhow::anyhow!("output.visibility must be one of: none, summary, verbose")
                })?;
            config.output.visibility = visibility;
        }
        "output.first_run_complete" | "first_run_complete" => {
            config.output.first_run_complete = parse_bool(value, key)?;
        }
        "self_healing.hook_starts_daemon" => {
            config.self_healing.hook_starts_daemon = parse_bool(value, key)?;
        }
        "self_healing.daemon_installs_hooks" => {
            config.self_healing.daemon_installs_hooks = parse_bool(value, key)?;
        }
        "self_healing.auto_start_cooldown_secs" => {
            config.self_healing.auto_start_cooldown_secs = parse_u64(value, key)?;
        }
        "self_healing.auto_start_timeout_secs" => {
            config.self_healing.auto_start_timeout_secs = parse_u64(value, key)?;
        }
        // GH #38: the canonical project root must be settable via the CLI, not
        // just via a hand-edited [path_topology] TOML block or env vars.
        "path_topology.canonical_root" => {
            config.path_topology.canonical_root = Some(parse_topology_root(value, key)?);
        }
        "path_topology.alias_root" => {
            config.path_topology.alias_root = Some(parse_topology_root(value, key)?);
        }
        "layer0.enabled" => {
            config.layer0.enabled = parse_bool(value, key)?;
        }
        "layer0.release_lto_thin" => {
            config.layer0.release_lto_thin = parse_bool(value, key)?;
        }
        "layer0.release_codegen_units_1" => {
            config.layer0.release_codegen_units_1 = parse_bool(value, key)?;
        }
        "layer0.debug_line_tables_only" => {
            config.layer0.debug_line_tables_only = parse_bool(value, key)?;
        }
        // Tailnet status API (bd-2f5ms) and the dashboard URL `rch web` opens.
        "api.bind" => {
            config.api.bind = value.trim().trim_matches(|c| c == '"').to_string();
        }
        "api.token" => {
            let t = value.trim().trim_matches(|c| c == '"').to_string();
            config.api.token = if t.is_empty() { None } else { Some(t) };
        }
        "api.token_file" => {
            let t = value.trim().trim_matches(|c| c == '"').to_string();
            config.api.token_file = if t.is_empty() { None } else { Some(t) };
        }
        "api.no_token" => {
            config.api.no_token = parse_bool(value, key)?;
        }
        "api.allow_any_addr" => {
            config.api.allow_any_addr = parse_bool(value, key)?;
        }
        "dashboard.url" => {
            let u = value.trim().trim_matches(|c| c == '"').to_string();
            if !u.is_empty() && !(u.starts_with("http://") || u.starts_with("https://")) {
                return Err(ConfigError::InvalidValue {
                    field: key.to_string(),
                    reason: format!("{u:?} is not an http(s) URL"),
                    suggestion: "Use the full URL, e.g. https://rch-fleet.vercel.app".to_string(),
                }
                .into());
            }
            config.dashboard.url = if u.is_empty() { None } else { Some(u) };
        }
        _ => {
            return Err(ConfigError::InvalidValue {
                field: key.to_string(),
                reason: "unknown configuration key".to_string(),
                suggestion: format!("Supported keys: {}", SUPPORTED_CONFIG_KEYS),
            }
            .into());
        }
    }

    validate_config_update(&config, key)?;
    if key.starts_with("circuit.") {
        let errors = config::circuit_validation_errors(&config.circuit);
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
    }
    let contents = toml::to_string_pretty(&config)?;
    std::fs::write(config_path, format!("{}\n", contents))
        .with_context(|| format!("Failed to write {:?}", config_path))?;
    Ok(())
}

fn validate_config_update(config: &RchConfig, key: &str) -> Result<()> {
    if config.general.force_local && config.general.force_remote {
        return Err(ConfigError::InvalidValue {
            field: "general.force_local / general.force_remote".to_string(),
            reason: "both options cannot be true simultaneously".to_string(),
            suggestion: "Set only one of force_local or force_remote to true".to_string(),
        }
        .into());
    }

    validate_disk_free_ratios(&config.selection, key)
}

/// Reset a configuration value to its default.
pub fn config_reset(key: &str, ctx: &OutputContext) -> Result<()> {
    let config_dir = config_dir().context("Could not determine config directory")?;
    std::fs::create_dir_all(&config_dir)
        .with_context(|| format!("Failed to create config directory: {:?}", config_dir))?;
    let config_path = config_dir.join("config.toml");
    config_reset_at(&config_path, key, ctx)
}

fn apply_config_reset(config_path: &Path, key: &str) -> Result<String> {
    let defaults = RchConfig::default();
    if let Some((_, value)) = transfer_config_values(&defaults.transfer)
        .into_iter()
        .find(|(name, _)| *name == key)
    {
        edit_transfer_config(config_path, key, None)
            .with_context(|| format!("Failed to reset {key} in {config_path:?}"))?;
        return Ok(value);
    }
    let mut config = if config_path.exists() {
        let contents = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read {:?}", config_path))?;
        toml::from_str::<RchConfig>(&contents)
            .with_context(|| format!("Failed to parse {:?}", config_path))?
    } else {
        RchConfig::default()
    };

    let value = match key {
        "timeouts.scale" => {
            config.timeouts = defaults.timeouts;
            config.timeouts.scale.env_value()
        }
        "general.role" => {
            config.general.role = defaults.general.role;
            config.general.role.as_str().to_string()
        }
        "general.enabled" => {
            config.general.enabled = defaults.general.enabled;
            config.general.enabled.to_string()
        }
        "general.force_local" => {
            config.general.force_local = defaults.general.force_local;
            config.general.force_local.to_string()
        }
        "general.force_remote" => {
            config.general.force_remote = defaults.general.force_remote;
            config.general.force_remote.to_string()
        }
        "general.log_level" => {
            config.general.log_level = defaults.general.log_level;
            config.general.log_level.clone()
        }
        "general.socket_path" => {
            config.general.socket_path = defaults.general.socket_path;
            config.general.socket_path.clone()
        }
        "compilation.confidence_threshold" => {
            config.compilation.confidence_threshold = defaults.compilation.confidence_threshold;
            config.compilation.confidence_threshold.to_string()
        }
        "compilation.min_local_time_ms" => {
            config.compilation.min_local_time_ms = defaults.compilation.min_local_time_ms;
            config.compilation.min_local_time_ms.to_string()
        }
        "compilation.remote_speedup_threshold" => {
            config.compilation.remote_speedup_threshold =
                defaults.compilation.remote_speedup_threshold;
            config.compilation.remote_speedup_threshold.to_string()
        }
        "compilation.local_slots" => {
            config.compilation.local_slots = defaults.compilation.local_slots;
            config.compilation.local_slots.to_string()
        }
        "compilation.build_slots" => {
            config.compilation.build_slots = defaults.compilation.build_slots;
            config.compilation.build_slots.to_string()
        }
        "compilation.test_slots" => {
            config.compilation.test_slots = defaults.compilation.test_slots;
            config.compilation.test_slots.to_string()
        }
        "compilation.check_slots" => {
            config.compilation.check_slots = defaults.compilation.check_slots;
            config.compilation.check_slots.to_string()
        }
        "compilation.build_timeout_sec" => {
            config.compilation.build_timeout_sec = defaults.compilation.build_timeout_sec;
            config.compilation.build_timeout_sec.to_string()
        }
        "compilation.test_timeout_sec" => {
            config.compilation.test_timeout_sec = defaults.compilation.test_timeout_sec;
            config.compilation.test_timeout_sec.to_string()
        }
        "compilation.bun_timeout_sec" => {
            config.compilation.bun_timeout_sec = defaults.compilation.bun_timeout_sec;
            config.compilation.bun_timeout_sec.to_string()
        }
        "compilation.external_timeout_enabled" => {
            config.compilation.external_timeout_enabled =
                defaults.compilation.external_timeout_enabled;
            config.compilation.external_timeout_enabled.to_string()
        }
        "compilation.allow_local_fallback" => {
            config.compilation.allow_local_fallback = defaults.compilation.allow_local_fallback;
            config.compilation.allow_local_fallback.to_string()
        }
        "compilation.cargo_run_local" => {
            config.compilation.cargo_run_local = defaults.compilation.cargo_run_local;
            config.compilation.cargo_run_local.to_string()
        }
        "compilation.remote_build_jobs" => {
            config.compilation.remote_build_jobs = defaults.compilation.remote_build_jobs;
            config.compilation.remote_build_jobs.to_string()
        }
        "compilation.remote_test_threads" => {
            config.compilation.remote_test_threads = defaults.compilation.remote_test_threads;
            config.compilation.remote_test_threads.to_string()
        }
        "selection.disk_gb_per_slot" => {
            config.selection.disk_gb_per_slot = defaults.selection.disk_gb_per_slot;
            config.selection.disk_gb_per_slot.to_string()
        }
        "selection.disk_warning_free_ratio" => {
            config.selection.disk_warning_free_ratio = defaults.selection.disk_warning_free_ratio;
            config.selection.disk_warning_free_ratio.to_string()
        }
        "selection.disk_warning_ratio_cap_gb" => {
            config.selection.disk_warning_ratio_cap_gb =
                defaults.selection.disk_warning_ratio_cap_gb;
            config
                .selection
                .disk_warning_ratio_cap_gb
                .map_or_else(|| "uncapped".to_string(), |cap| cap.to_string())
        }
        "selection.disk_critical_free_ratio" => {
            config.selection.disk_critical_free_ratio = defaults.selection.disk_critical_free_ratio;
            config.selection.disk_critical_free_ratio.to_string()
        }
        "selection.disk_critical_ratio_cap_gb" => {
            config.selection.disk_critical_ratio_cap_gb =
                defaults.selection.disk_critical_ratio_cap_gb;
            config
                .selection
                .disk_critical_ratio_cap_gb
                .map_or_else(|| "uncapped".to_string(), |cap| cap.to_string())
        }
        "selection.weights.disk" => {
            config.selection.weights.disk = defaults.selection.weights.disk;
            config.selection.weights.disk.to_string()
        }
        "transfer.compression_level" => {
            config.transfer.compression_level = defaults.transfer.compression_level;
            config.transfer.compression_level.to_string()
        }
        config::VERIFY_ARTIFACTS_KEY => {
            config.transfer.verify_artifacts = defaults.transfer.verify_artifacts;
            config.transfer.verify_artifacts.to_string()
        }
        "transfer.exclude_patterns" => {
            config.transfer.exclude_patterns = defaults.transfer.exclude_patterns;
            format!("{:?}", config.transfer.exclude_patterns)
        }
        "transfer.cargo_retrieval_exclude_dirs" => {
            config.transfer.cargo_retrieval_exclude_dirs =
                defaults.transfer.cargo_retrieval_exclude_dirs;
            format!("{:?}", config.transfer.cargo_retrieval_exclude_dirs)
        }
        "transfer.exclude_defaults_acknowledged" => {
            config.transfer.exclude_defaults_acknowledged =
                defaults.transfer.exclude_defaults_acknowledged;
            format!("{:?}", config.transfer.exclude_defaults_acknowledged)
        }
        "environment.allowlist" => {
            config.environment.allowlist = defaults.environment.allowlist;
            format!("{:?}", config.environment.allowlist)
        }
        "environment.forward_cargo_profile_settings" => {
            config.environment.forward_cargo_profile_settings =
                defaults.environment.forward_cargo_profile_settings;
            config
                .environment
                .forward_cargo_profile_settings
                .to_string()
        }
        "circuit.failure_threshold" | "circuit.down_after_failures" => {
            config.circuit.failure_threshold = defaults.circuit.failure_threshold;
            config.circuit.failure_threshold.to_string()
        }
        "circuit.success_threshold" => {
            config.circuit.success_threshold = defaults.circuit.success_threshold;
            config.circuit.success_threshold.to_string()
        }
        "circuit.error_rate_threshold" => {
            config.circuit.error_rate_threshold = defaults.circuit.error_rate_threshold;
            config.circuit.error_rate_threshold.to_string()
        }
        "circuit.window_secs" => {
            config.circuit.window_secs = defaults.circuit.window_secs;
            config.circuit.window_secs.to_string()
        }
        "circuit.open_cooldown_secs" => {
            config.circuit.open_cooldown_secs = defaults.circuit.open_cooldown_secs;
            config.circuit.open_cooldown_secs.to_string()
        }
        "circuit.half_open_max_probes" => {
            config.circuit.half_open_max_probes = defaults.circuit.half_open_max_probes;
            config.circuit.half_open_max_probes.to_string()
        }
        "circuit.command_failure_threshold" => {
            config.circuit.command_failure_threshold = defaults.circuit.command_failure_threshold;
            config.circuit.command_failure_threshold.to_string()
        }
        "circuit.open_cooldown_max_secs" => {
            config.circuit.open_cooldown_max_secs = defaults.circuit.open_cooldown_max_secs;
            config.circuit.open_cooldown_max_secs.to_string()
        }
        "circuit.recovery_probe_interval_secs" => {
            config.circuit.recovery_probe_interval_secs =
                defaults.circuit.recovery_probe_interval_secs;
            config.circuit.recovery_probe_interval_secs.to_string()
        }
        "output.visibility" => {
            config.output.visibility = defaults.output.visibility;
            config.output.visibility.to_string()
        }
        "output.first_run_complete" | "first_run_complete" => {
            config.output.first_run_complete = defaults.output.first_run_complete;
            config.output.first_run_complete.to_string()
        }
        // GH #38: resetting returns to the compiled-in default root.
        "path_topology.canonical_root" => {
            config.path_topology.canonical_root = None;
            rch_common::path_topology::DEFAULT_CANONICAL_PROJECT_ROOT.to_string()
        }
        "path_topology.alias_root" => {
            config.path_topology.alias_root = None;
            rch_common::path_topology::DEFAULT_ALIAS_PROJECT_ROOT.to_string()
        }
        "layer0.enabled" => {
            config.layer0.enabled = defaults.layer0.enabled;
            config.layer0.enabled.to_string()
        }
        "layer0.release_lto_thin" => {
            config.layer0.release_lto_thin = defaults.layer0.release_lto_thin;
            config.layer0.release_lto_thin.to_string()
        }
        "layer0.release_codegen_units_1" => {
            config.layer0.release_codegen_units_1 = defaults.layer0.release_codegen_units_1;
            config.layer0.release_codegen_units_1.to_string()
        }
        "layer0.debug_line_tables_only" => {
            config.layer0.debug_line_tables_only = defaults.layer0.debug_line_tables_only;
            config.layer0.debug_line_tables_only.to_string()
        }
        "api.bind" => {
            config.api.bind = String::new();
            "(off)".to_string()
        }
        "api.token" => {
            config.api.token = None;
            "(none)".to_string()
        }
        "api.token_file" => {
            config.api.token_file = None;
            "(none)".to_string()
        }
        "api.no_token" => {
            config.api.no_token = false;
            "false".to_string()
        }
        "api.allow_any_addr" => {
            config.api.allow_any_addr = false;
            "false".to_string()
        }
        "dashboard.url" => {
            config.dashboard.url = None;
            "(none)".to_string()
        }
        _ => {
            return Err(ConfigError::InvalidValue {
                field: key.to_string(),
                reason: "unknown configuration key".to_string(),
                suggestion: format!("Supported keys: {}", SUPPORTED_CONFIG_KEYS),
            }
            .into());
        }
    };

    validate_config_update(&config, key)?;

    let contents = toml::to_string_pretty(&config)?;
    std::fs::write(config_path, format!("{}\n", contents))
        .with_context(|| format!("Failed to write {:?}", config_path))?;
    Ok(value)
}

fn config_reset_at(config_path: &Path, key: &str, ctx: &OutputContext) -> Result<()> {
    let value = apply_config_reset(config_path, key)?;
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "config reset",
            ConfigResetResponse {
                key: key.to_string(),
                value,
                config_path: config_path.display().to_string(),
            },
        ))?;
    } else {
        println!("Reset {:?}: {} = {}", config_path, key, value);
    }

    Ok(())
}

/// Export configuration as shell environment variables or .env format.
pub fn config_export(format: &str, ctx: &OutputContext) -> Result<()> {
    let config = config::load_config()?;

    match format {
        "shell" => {
            // Shell export format (for sourcing)
            println!("# RCH configuration export");
            println!("# Source this file: source <(rch config export)");
            println!();
            println!(
                "export RCH_TIMING_SCALE={}",
                config.timeouts.scale.env_value()
            );
            println!("export RCH_ENABLED={}", config.general.enabled);
            println!("export RCH_LOG_LEVEL=\"{}\"", config.general.log_level);
            println!("export RCH_VISIBILITY=\"{}\"", config.output.visibility);
            println!("export RCH_SOCKET_PATH=\"{}\"", config.general.socket_path);
            println!(
                "export RCH_CONFIDENCE_THRESHOLD={}",
                config.compilation.confidence_threshold
            );
            println!(
                "export RCH_MIN_LOCAL_TIME_MS={}",
                config.compilation.min_local_time_ms
            );
            println!(
                "export RCH_REMOTE_SPEEDUP_THRESHOLD={}",
                config.compilation.remote_speedup_threshold
            );
            println!(
                "export RCH_REMOTE_TEST_THREADS={}",
                config.compilation.remote_test_threads
            );
            println!(
                "export RCH_BUILD_TIMEOUT_SEC={}",
                config.compilation.build_timeout_sec
            );
            println!(
                "export RCH_TEST_TIMEOUT_SEC={}",
                config.compilation.test_timeout_sec
            );
            println!(
                "export RCH_BUN_TIMEOUT_SEC={}",
                config.compilation.bun_timeout_sec
            );
            println!(
                "export RCH_EXTERNAL_TIMEOUT_ENABLED={}",
                config.compilation.external_timeout_enabled
            );
            println!(
                "export RCH_COMPRESSION_LEVEL={}",
                config.transfer.compression_level
            );
            if let Some(sync_timeout_ms) = config.transfer.sync_timeout_ms {
                println!("export RCH_SYNC_TIMEOUT_MS={sync_timeout_ms}");
            }
            println!(
                "export RCH_ENV_ALLOWLIST=\"{}\"",
                config.environment.allowlist.join(",")
            );
            println!(
                "export RCH_FORWARD_CARGO_PROFILE_SETTINGS={}",
                config.environment.forward_cargo_profile_settings
            );
        }
        "env" => {
            // .env file format
            println!("# RCH configuration");
            // rch never reads .env / .rch.env files (bd-uwl67): don't suggest one.
            println!("# rch does not read .env files; load these into the environment,");
            println!("# e.g. `set -a; . ./rch.env; set +a`");
            println!();
            println!("RCH_TIMING_SCALE={}", config.timeouts.scale.env_value());
            println!("RCH_ENABLED={}", config.general.enabled);
            println!("RCH_LOG_LEVEL={}", config.general.log_level);
            println!("RCH_VISIBILITY={}", config.output.visibility);
            println!("RCH_SOCKET_PATH={}", config.general.socket_path);
            println!(
                "RCH_CONFIDENCE_THRESHOLD={}",
                config.compilation.confidence_threshold
            );
            println!(
                "RCH_MIN_LOCAL_TIME_MS={}",
                config.compilation.min_local_time_ms
            );
            println!(
                "RCH_REMOTE_SPEEDUP_THRESHOLD={}",
                config.compilation.remote_speedup_threshold
            );
            println!(
                "RCH_REMOTE_TEST_THREADS={}",
                config.compilation.remote_test_threads
            );
            println!(
                "RCH_BUILD_TIMEOUT_SEC={}",
                config.compilation.build_timeout_sec
            );
            println!(
                "RCH_TEST_TIMEOUT_SEC={}",
                config.compilation.test_timeout_sec
            );
            println!("RCH_BUN_TIMEOUT_SEC={}", config.compilation.bun_timeout_sec);
            println!(
                "RCH_EXTERNAL_TIMEOUT_ENABLED={}",
                config.compilation.external_timeout_enabled
            );
            println!(
                "RCH_COMPRESSION_LEVEL={}",
                config.transfer.compression_level
            );
            if let Some(sync_timeout_ms) = config.transfer.sync_timeout_ms {
                println!("RCH_SYNC_TIMEOUT_MS={sync_timeout_ms}");
            }
            println!(
                "RCH_ENV_ALLOWLIST={}",
                config.environment.allowlist.join(",")
            );
            println!(
                "RCH_FORWARD_CARGO_PROFILE_SETTINGS={}",
                config.environment.forward_cargo_profile_settings
            );
        }
        "json" | "toon" => {
            let response = ApiResponse::ok(
                "config export",
                serde_json::json!({
                    "timeouts": config.timeouts,
                    "general": {
                        "enabled": config.general.enabled,
                        "log_level": config.general.log_level,
                        "socket_path": config.general.socket_path,
                    },
                    "output": {
                        "visibility": config.output.visibility.to_string(),
                    },
                    "compilation": {
                        "confidence_threshold": config.compilation.confidence_threshold,
                        "min_local_time_ms": config.compilation.min_local_time_ms,
                        "remote_speedup_threshold": config.compilation.remote_speedup_threshold,
                        "build_slots": config.compilation.build_slots,
                        "test_slots": config.compilation.test_slots,
                        "check_slots": config.compilation.check_slots,
                        "build_timeout_sec": config.compilation.build_timeout_sec,
                        "test_timeout_sec": config.compilation.test_timeout_sec,
                        "bun_timeout_sec": config.compilation.bun_timeout_sec,
                        "external_timeout_enabled": config.compilation.external_timeout_enabled,
                        "allow_local_fallback": config.compilation.allow_local_fallback,
                        "cargo_run_local": config.compilation.cargo_run_local,
                        "remote_build_jobs": config.compilation.remote_build_jobs,
                        "remote_test_threads": config.compilation.remote_test_threads,
                    },
                    "transfer": {
                        "compression_level": config.transfer.compression_level,
                        "exclude_patterns": config.transfer.exclude_patterns,
                        "cargo_retrieval_exclude_dirs": config.transfer.cargo_retrieval_exclude_dirs,
                    },
                    "environment": {
                        "allowlist": config.environment.allowlist,
                        "forward_cargo_profile_settings": config.environment.forward_cargo_profile_settings,
                    },
                    // Redacted so any operator paths (proof store, incident
                    // ledger, disk roots, remote base) never leak into an export
                    // (bd-...remediation-ocv9i.17.2).
                    "remediation": serde_json::to_value(config.remediation.redacted())
                        .unwrap_or(serde_json::Value::Null),
                }),
            );
            if format == "json" {
                ctx.json_force(&response)?;
            } else {
                ctx.json(&response)?;
            }
        }
        _ => {
            return Err(ConfigError::InvalidValue {
                field: "format".to_string(),
                reason: format!("unknown export format '{}'", format),
                suggestion: "Supported formats: shell, env, json, toon".to_string(),
            }
            .into());
        }
    }
    Ok(())
}

// =============================================================================
// Config Lint & Diff
// =============================================================================

/// Lint configuration for potential issues.
pub fn config_lint(ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();
    let config = config::load_config()?;
    let mut issues = Vec::new();

    // Check 1: Missing workers configuration
    let workers_path = config_dir()
        .map(|d| d.join("workers.toml"))
        .unwrap_or_else(|| PathBuf::from("~/.config/rch/workers.toml"));
    if !workers_path.exists() {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "LINT-E001".to_string(),
            message: "No workers.toml configuration found".to_string(),
            remediation: "Run 'rch config init --wizard' to create workers configuration"
                .to_string(),
        });
    } else {
        // Check if workers.toml has any workers defined
        match load_workers_from_config() {
            Ok(workers) if workers.is_empty() => {
                issues.push(LintIssue {
                    severity: LintSeverity::Error,
                    code: "LINT-E002".to_string(),
                    message: "workers.toml exists but no workers are defined".to_string(),
                    remediation: "Add at least one [[workers]] section to workers.toml".to_string(),
                });
            }
            Err(e) => {
                issues.push(LintIssue {
                    severity: LintSeverity::Error,
                    code: "LINT-E003".to_string(),
                    message: format!("Failed to parse workers.toml: {}", e),
                    remediation:
                        "Fix the workers.toml file syntax or run 'rch config init --wizard'"
                            .to_string(),
                });
            }
            _ => {}
        }
    }

    // Check 2: Compression level warnings
    if config.transfer.compression_level == 0 {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "LINT-W001".to_string(),
            message: "Compression is disabled (level=0)".to_string(),
            remediation: "Consider setting compression_level to 3-6 for better transfer performance on slow networks".to_string(),
        });
    } else if config.transfer.compression_level > 19 {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "LINT-W002".to_string(),
            message: format!(
                "Compression level {} is very high",
                config.transfer.compression_level
            ),
            remediation: "High compression levels (>10) significantly slow down transfers. Consider 3-6 for balanced performance".to_string(),
        });
    }

    // Check 3: Risky exclude patterns
    let risky_excludes = ["src/", "Cargo.toml", "Cargo.lock", "package.json", "go.mod"];
    for pattern in &config.transfer.exclude_patterns {
        for risky in &risky_excludes {
            if pattern == *risky || pattern.ends_with(risky) {
                issues.push(LintIssue {
                    severity: LintSeverity::Warning,
                    code: "LINT-W003".to_string(),
                    message: format!("Exclude pattern '{}' may break builds", pattern),
                    remediation: format!(
                        "Remove '{}' from exclude_patterns unless you really intend to exclude it",
                        pattern
                    ),
                });
            }
        }
    }

    // Check 4: Low confidence threshold
    if config.compilation.confidence_threshold < 0.7 {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "LINT-W004".to_string(),
            message: format!(
                "Confidence threshold {} is very low",
                config.compilation.confidence_threshold
            ),
            remediation:
                "Low thresholds may intercept non-compilation commands. Consider 0.8 or higher"
                    .to_string(),
        });
    }

    // Check 5: RCH disabled
    if !config.general.enabled {
        issues.push(LintIssue {
            severity: LintSeverity::Info,
            code: "LINT-I001".to_string(),
            message: "RCH is disabled (general.enabled = false)".to_string(),
            remediation:
                "Set general.enabled = true or RCH_ENABLED=true to enable remote compilation"
                    .to_string(),
        });
    }

    // Check 6: Very short timeouts
    if config.compilation.build_timeout_sec < 60 {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "LINT-W005".to_string(),
            message: format!(
                "Build timeout {}s is very short",
                config.compilation.build_timeout_sec
            ),
            remediation:
                "Short timeouts may cause builds to fail prematurely. Consider at least 300s"
                    .to_string(),
        });
    }

    // Check 7: Remediation knobs (bd-...remediation-ocv9i.17.2). Surface the
    // central RemediationConfig validation findings so operators learn about
    // unsafe, contradictory, or out-of-range remediation settings here rather
    // than discovering drift at runtime.
    for issue in config.remediation.validate() {
        let (severity, code) = match issue.severity {
            rch_common::remediation_config::IssueSeverity::Error => {
                (LintSeverity::Error, "LINT-E101")
            }
            rch_common::remediation_config::IssueSeverity::Warning => {
                (LintSeverity::Warning, "LINT-W101")
            }
        };
        issues.push(LintIssue {
            severity,
            code: code.to_string(),
            message: format!("{}: {}", issue.field, issue.message),
            remediation: format!(
                "Adjust `{}` under [remediation] (or the matching RCH_REMEDIATION_* env var); \
                 re-check with `rch config doctor`.",
                issue.field
            ),
        });
    }

    // Count by severity
    let error_count = issues
        .iter()
        .filter(|i| i.severity == LintSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|i| i.severity == LintSeverity::Warning)
        .count();
    let info_count = issues
        .iter()
        .filter(|i| i.severity == LintSeverity::Info)
        .count();

    // Output
    if ctx.is_json() {
        let response = ConfigLintResponse {
            issues,
            error_count,
            warning_count,
            info_count,
        };
        ctx.json(&ApiResponse::ok("config lint", response))?;
    } else if issues.is_empty() {
        println!(
            "{} Configuration looks good!",
            StatusIndicator::Success.display(style)
        );
    } else {
        println!("{} Configuration Lint Results", style.highlight("RCH"));
        println!();

        for issue in &issues {
            let indicator = match issue.severity {
                LintSeverity::Error => StatusIndicator::Error,
                LintSeverity::Warning => StatusIndicator::Warning,
                LintSeverity::Info => StatusIndicator::Info,
            };
            println!(
                "{} [{}] {}",
                indicator.display(style),
                issue.code,
                issue.message
            );
            println!("   {}", style.muted(&format!("→ {}", issue.remediation)));
            println!();
        }

        // Summary
        let mut summary_parts = Vec::new();
        if error_count > 0 {
            summary_parts.push(format!("{} error(s)", error_count));
        }
        if warning_count > 0 {
            summary_parts.push(format!("{} warning(s)", warning_count));
        }
        if info_count > 0 {
            summary_parts.push(format!("{} info", info_count));
        }
        println!("Summary: {}", summary_parts.join(", "));
    }

    // Exit with non-zero if errors found
    if error_count > 0 {
        std::process::exit(1);
    }

    Ok(())
}

// =============================================================================
// Config Edit Command
// =============================================================================

/// Open a configuration file in the user's editor.
///
/// Determines which file to edit based on flags:
/// - `--project`: Edit .rch/config.toml in current directory
/// - `--user`: Edit ~/.config/rch/config.toml (default)
/// - `--workers`: Edit ~/.config/rch/workers.toml
pub fn config_edit(project: bool, user: bool, workers: bool, ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();

    // Determine which file to edit (user is default if no flag specified)
    let _user = user; // Mark as intentionally unused - it's the default behavior
    let (file_path, file_desc) = if workers {
        let path = config_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not determine config directory"))?
            .join("workers.toml");
        (path, "workers configuration")
    } else if project {
        let path = std::env::current_dir()?.join(".rch").join("config.toml");
        (path, "project configuration")
    } else {
        // Default to user config (or explicit --user)
        let path = config_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not determine config directory"))?
            .join("config.toml");
        (path, "user configuration")
    };

    // Check if file exists
    if !file_path.exists() {
        // Create parent directory if needed
        if let Some(parent) = file_path.parent()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
        }

        // Create an empty config file with a helpful header
        let header = if workers {
            r#"# RCH Workers Configuration
# See: rch config init --wizard for guided setup
#
# Example worker:
# [[workers]]
# id = "remote-1"
# host = "192.168.1.100"
# user = "ubuntu"
# identity_file = "~/.ssh/id_ed25519"
# total_slots = 8
"#
        } else {
            r#"# RCH Configuration
# See: rch config show --sources for all available options
#
# [general]
# enabled = true
# log_level = "info"
#
# [compilation]
# offload_confidence_threshold = 80
"#
        };
        std::fs::write(&file_path, header)?;
        println!(
            "{} Created new {} at {}",
            style.info("i"),
            file_desc,
            style.highlight(&file_path.display().to_string())
        );
    }

    // Get editor from environment
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "nano".to_string());

    println!(
        "{} Opening {} in {}",
        style.muted("→"),
        file_desc,
        style.info(&editor)
    );
    println!("  {}", style.muted(&file_path.display().to_string()));

    // Open editor
    let status = std::process::Command::new(&editor)
        .arg(&file_path)
        .status()
        .map_err(|e| EditorError::LaunchFailed {
            editor: editor.clone(),
            source: e,
        })?;

    if !status.success() {
        return Err(EditorError::ExitedWithError {
            exit_code: status.code(),
        }
        .into());
    }

    println!();
    println!("{} Configuration saved", style.success("✓"));

    // Optionally validate the file after editing
    if workers {
        match load_workers_from_config() {
            Ok(w) => {
                println!(
                    "  {} {} worker{} configured",
                    style.muted("→"),
                    w.len(),
                    if w.len() == 1 { "" } else { "s" }
                );
            }
            Err(e) => {
                println!("  {} Validation warning: {}", style.warning("!"), e);
            }
        }
    } else {
        match config::load_config() {
            Ok(_) => {
                println!("  {} Configuration is valid", style.muted("→"));
            }
            Err(e) => {
                println!("  {} Validation warning: {}", style.warning("!"), e);
            }
        }
    }

    Ok(())
}

/// Show configuration values that differ from defaults.
/// Flatten a JSON object into `dotted.key -> rendered-scalar` entries
/// (e.g. `remediation.policy.hook_exec_fail_open -> true`). Nested objects
/// recurse; strings render without surrounding quotes, all other leaves use
/// their compact JSON form. Used by `config diff` to compare the remediation
/// section field-by-field without hand-listing every knob.
fn flatten_json_scalars(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut std::collections::BTreeMap<String, String>,
) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                flatten_json_scalars(&format!("{prefix}.{k}"), v, out);
            }
        }
        serde_json::Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        other => {
            out.insert(prefix.to_string(), other.to_string());
        }
    }
}

pub fn config_diff(ctx: &OutputContext) -> Result<()> {
    use rch_common::RchConfig;

    let style = ctx.theme();
    let loaded = config::load_config_with_sources()?;
    let config = &loaded.config;
    let defaults = RchConfig::default();
    let sources = &loaded.sources;

    let mut entries = Vec::new();

    // Helper to add entry if different
    macro_rules! diff_field {
        ($key:expr, $current:expr, $default:expr, $source_key:expr) => {
            let current_str = format!("{}", $current);
            let default_str = format!("{}", $default);
            if current_str != default_str {
                let source = sources
                    .get($source_key)
                    .map(|s| format!("{:?}", s))
                    .unwrap_or_else(|| "unknown".to_string());
                entries.push(ConfigDiffEntry {
                    key: $key.to_string(),
                    current: current_str,
                    default: default_str,
                    source,
                });
            }
        };
    }

    // General section
    diff_field!(
        "general.enabled",
        config.general.enabled,
        defaults.general.enabled,
        "general.enabled"
    );
    diff_field!(
        "general.log_level",
        &config.general.log_level,
        &defaults.general.log_level,
        "general.log_level"
    );
    diff_field!(
        "general.socket_path",
        &config.general.socket_path,
        &defaults.general.socket_path,
        "general.socket_path"
    );

    diff_field!(
        "timeouts.scale",
        config.timeouts.scale.env_value(),
        defaults.timeouts.scale.env_value(),
        "timeouts.scale"
    );

    // Compilation section
    diff_field!(
        "compilation.confidence_threshold",
        config.compilation.confidence_threshold,
        defaults.compilation.confidence_threshold,
        "compilation.confidence_threshold"
    );
    diff_field!(
        "compilation.min_local_time_ms",
        config.compilation.min_local_time_ms,
        defaults.compilation.min_local_time_ms,
        "compilation.min_local_time_ms"
    );
    diff_field!(
        "compilation.remote_speedup_threshold",
        config.compilation.remote_speedup_threshold,
        defaults.compilation.remote_speedup_threshold,
        "compilation.remote_speedup_threshold"
    );
    diff_field!(
        "compilation.build_slots",
        config.compilation.build_slots,
        defaults.compilation.build_slots,
        "compilation.build_slots"
    );
    diff_field!(
        "compilation.test_slots",
        config.compilation.test_slots,
        defaults.compilation.test_slots,
        "compilation.test_slots"
    );
    diff_field!(
        "compilation.check_slots",
        config.compilation.check_slots,
        defaults.compilation.check_slots,
        "compilation.check_slots"
    );
    diff_field!(
        "compilation.build_timeout_sec",
        config.compilation.build_timeout_sec,
        defaults.compilation.build_timeout_sec,
        "compilation.build_timeout_sec"
    );
    diff_field!(
        "compilation.test_timeout_sec",
        config.compilation.test_timeout_sec,
        defaults.compilation.test_timeout_sec,
        "compilation.test_timeout_sec"
    );
    diff_field!(
        "compilation.bun_timeout_sec",
        config.compilation.bun_timeout_sec,
        defaults.compilation.bun_timeout_sec,
        "compilation.bun_timeout_sec"
    );
    diff_field!(
        "compilation.external_timeout_enabled",
        config.compilation.external_timeout_enabled,
        defaults.compilation.external_timeout_enabled,
        "compilation.external_timeout_enabled"
    );
    diff_field!(
        "compilation.allow_local_fallback",
        config.compilation.allow_local_fallback,
        defaults.compilation.allow_local_fallback,
        "compilation.allow_local_fallback"
    );
    diff_field!(
        "compilation.cargo_run_local",
        config.compilation.cargo_run_local,
        defaults.compilation.cargo_run_local,
        "compilation.cargo_run_local"
    );
    diff_field!(
        "compilation.remote_build_jobs",
        config.compilation.remote_build_jobs,
        defaults.compilation.remote_build_jobs,
        "compilation.remote_build_jobs"
    );
    diff_field!(
        "compilation.remote_test_threads",
        config.compilation.remote_test_threads,
        defaults.compilation.remote_test_threads,
        "compilation.remote_test_threads"
    );

    // Transfer section
    diff_field!(
        "transfer.compression_level",
        config.transfer.compression_level,
        defaults.transfer.compression_level,
        "transfer.compression_level"
    );
    for ((key, current), (_, default)) in transfer_config_values(&config.transfer)
        .into_iter()
        .zip(transfer_config_values(&defaults.transfer))
    {
        diff_field!(key, current, default, key);
    }

    // Compare exclude patterns
    let current_excludes = config.transfer.exclude_patterns.join(",");
    let default_excludes = defaults.transfer.exclude_patterns.join(",");
    if current_excludes != default_excludes {
        let source = sources
            .get("transfer.exclude_patterns")
            .map(|s| format!("{:?}", s))
            .unwrap_or_else(|| "unknown".to_string());
        entries.push(ConfigDiffEntry {
            key: "transfer.exclude_patterns".to_string(),
            current: format!("[{}]", current_excludes),
            default: format!("[{}]", default_excludes),
            source,
        });
    }

    if config.transfer.cargo_retrieval_exclude_dirs
        != defaults.transfer.cargo_retrieval_exclude_dirs
    {
        let source = sources
            .get("transfer.cargo_retrieval_exclude_dirs")
            .map(|source| format!("{source:?}"))
            .unwrap_or_else(|| "unknown".to_string());
        entries.push(ConfigDiffEntry {
            key: "transfer.cargo_retrieval_exclude_dirs".to_string(),
            current: format!("{:?}", config.transfer.cargo_retrieval_exclude_dirs),
            default: format!("{:?}", defaults.transfer.cargo_retrieval_exclude_dirs),
            source,
        });
    }

    // Circuit breaker section
    diff_field!(
        "circuit.failure_threshold",
        config.circuit.failure_threshold,
        defaults.circuit.failure_threshold,
        "circuit.failure_threshold"
    );
    diff_field!(
        "circuit.success_threshold",
        config.circuit.success_threshold,
        defaults.circuit.success_threshold,
        "circuit.success_threshold"
    );
    diff_field!(
        "circuit.error_rate_threshold",
        config.circuit.error_rate_threshold,
        defaults.circuit.error_rate_threshold,
        "circuit.error_rate_threshold"
    );
    diff_field!(
        "circuit.window_secs",
        config.circuit.window_secs,
        defaults.circuit.window_secs,
        "circuit.window_secs"
    );
    diff_field!(
        "circuit.open_cooldown_secs",
        config.circuit.open_cooldown_secs,
        defaults.circuit.open_cooldown_secs,
        "circuit.open_cooldown_secs"
    );
    diff_field!(
        "circuit.half_open_max_probes",
        config.circuit.half_open_max_probes,
        defaults.circuit.half_open_max_probes,
        "circuit.half_open_max_probes"
    );
    diff_field!(
        "circuit.command_failure_threshold",
        config.circuit.command_failure_threshold,
        defaults.circuit.command_failure_threshold,
        "circuit.command_failure_threshold"
    );
    diff_field!(
        "circuit.open_cooldown_max_secs",
        config.circuit.open_cooldown_max_secs,
        defaults.circuit.open_cooldown_max_secs,
        "circuit.open_cooldown_max_secs"
    );
    diff_field!(
        "circuit.recovery_probe_interval_secs",
        config.circuit.recovery_probe_interval_secs,
        defaults.circuit.recovery_probe_interval_secs,
        "circuit.recovery_probe_interval_secs"
    );

    // Output section
    diff_field!(
        "output.visibility",
        config.output.visibility,
        defaults.output.visibility,
        "output.visibility"
    );
    diff_field!(
        "output.first_run_complete",
        config.output.first_run_complete,
        defaults.output.first_run_complete,
        "output.first_run_complete"
    );

    // Self-healing section
    diff_field!(
        "self_healing.hook_starts_daemon",
        config.self_healing.hook_starts_daemon,
        defaults.self_healing.hook_starts_daemon,
        "self_healing.hook_starts_daemon"
    );
    diff_field!(
        "self_healing.daemon_installs_hooks",
        config.self_healing.daemon_installs_hooks,
        defaults.self_healing.daemon_installs_hooks,
        "self_healing.daemon_installs_hooks"
    );
    diff_field!(
        "layer0.enabled",
        config.layer0.enabled,
        defaults.layer0.enabled,
        "layer0.enabled"
    );
    diff_field!(
        "layer0.release_lto_thin",
        config.layer0.release_lto_thin,
        defaults.layer0.release_lto_thin,
        "layer0.release_lto_thin"
    );
    diff_field!(
        "layer0.release_codegen_units_1",
        config.layer0.release_codegen_units_1,
        defaults.layer0.release_codegen_units_1,
        "layer0.release_codegen_units_1"
    );
    diff_field!(
        "layer0.debug_line_tables_only",
        config.layer0.debug_line_tables_only,
        defaults.layer0.debug_line_tables_only,
        "layer0.debug_line_tables_only"
    );
    diff_field!(
        "self_healing.auto_start_cooldown_secs",
        config.self_healing.auto_start_cooldown_secs,
        defaults.self_healing.auto_start_cooldown_secs,
        "self_healing.auto_start_cooldown_secs"
    );
    diff_field!(
        "self_healing.auto_start_timeout_secs",
        config.self_healing.auto_start_timeout_secs,
        defaults.self_healing.auto_start_timeout_secs,
        "self_healing.auto_start_timeout_secs"
    );

    diff_field!(
        "environment.forward_cargo_profile_settings",
        config.environment.forward_cargo_profile_settings,
        defaults.environment.forward_cargo_profile_settings,
        "environment.forward_cargo_profile_settings"
    );

    // Environment allowlist (compare as sets)
    if !config.environment.allowlist.is_empty()
        && config.environment.allowlist != defaults.environment.allowlist
    {
        let source = sources
            .get("environment.allowlist")
            .map(|s| format!("{:?}", s))
            .unwrap_or_else(|| "unknown".to_string());
        entries.push(ConfigDiffEntry {
            key: "environment.allowlist".to_string(),
            current: format!("[{}]", config.environment.allowlist.join(", ")),
            default: format!("[{}]", defaults.environment.allowlist.join(", ")),
            source,
        });
    }

    // Remediation section (bd-...remediation-ocv9i.17.2): a generic redacted
    // diff so every changed knob is visible — with operator paths redacted —
    // without hand-listing ~40 fields. The effective value is redacted before
    // comparison so a changed proof-store/ledger/disk-root/remote-base path is
    // never exported in the clear.
    {
        let current = serde_json::to_value(config.remediation.redacted()).unwrap_or_default();
        let default = serde_json::to_value(&defaults.remediation).unwrap_or_default();
        let mut cur_flat = std::collections::BTreeMap::new();
        let mut def_flat = std::collections::BTreeMap::new();
        flatten_json_scalars("remediation", &current, &mut cur_flat);
        flatten_json_scalars("remediation", &default, &mut def_flat);
        for (key, cur_val) in &cur_flat {
            let def_val = def_flat.get(key).cloned().unwrap_or_default();
            if *cur_val != def_val {
                let source = sources
                    .get(key.as_str())
                    .map(|s| format!("{:?}", s))
                    .unwrap_or_else(|| "config".to_string());
                entries.push(ConfigDiffEntry {
                    key: key.clone(),
                    current: cur_val.clone(),
                    default: def_val,
                    source,
                });
            }
        }
    }

    let total_changes = entries.len();

    // Output
    if ctx.is_json() {
        let response = ConfigDiffResponse {
            entries,
            total_changes,
        };
        ctx.json(&ApiResponse::ok("config diff", response))?;
    } else if entries.is_empty() {
        println!(
            "{} All configuration values are at defaults",
            StatusIndicator::Success.display(style)
        );
    } else {
        println!(
            "{} Configuration Diff (non-default values)",
            style.highlight("RCH")
        );
        println!();

        // Print header
        println!(
            "{:<40} {:<20} {:<20} {}",
            style.highlight("Key"),
            style.highlight("Current"),
            style.highlight("Default"),
            style.highlight("Source")
        );
        println!("{}", "-".repeat(95));

        for entry in &entries {
            // Truncate long values
            let current = if entry.current.len() > 18 {
                format!(
                    "{}...",
                    rch_common::util::truncate_at_char_boundary(&entry.current, 15)
                )
            } else {
                entry.current.clone()
            };
            let default = if entry.default.len() > 18 {
                format!(
                    "{}...",
                    rch_common::util::truncate_at_char_boundary(&entry.default, 15)
                )
            } else {
                entry.default.clone()
            };

            println!(
                "{:<40} {:<20} {:<20} {}",
                entry.key,
                current,
                style.muted(&default),
                entry.source
            );
        }

        println!();
        println!("Total: {} non-default value(s)", total_changes);
    }

    Ok(())
}

fn parse_bool(value: &str, key: &str) -> Result<bool> {
    value.trim().parse::<bool>().map_err(|_| {
        ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("'{}' is not a valid boolean", value.trim()),
            suggestion: "Use 'true' or 'false'".to_string(),
        }
        .into()
    })
}

/// Parse a `[path_topology]` root value: an absolute directory path.
///
/// Empty strings are rejected here (use `config reset <key>` to return to the
/// compiled-in default) and relative paths are rejected because the topology
/// policy compares absolute canonical prefixes (GH #38).
fn parse_topology_root(value: &str, key: &str) -> Result<String> {
    let trimmed = value.trim().trim_matches('"').trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: key.to_string(),
            reason: "value is empty".to_string(),
            suggestion: format!(
                "Provide an absolute path, or run 'rch config reset {key}' to restore the default"
            ),
        }
        .into());
    }
    if !std::path::Path::new(trimmed).is_absolute() {
        return Err(ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("'{trimmed}' is not an absolute path"),
            suggestion: "Use an absolute path such as /home/me/code".to_string(),
        }
        .into());
    }
    Ok(trimmed.to_string())
}

fn parse_u32(value: &str, key: &str) -> Result<u32> {
    value.trim().parse::<u32>().map_err(|_| {
        ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("'{}' is not a valid unsigned integer", value.trim()),
            suggestion: "Use a positive whole number (e.g., 0, 1, 42, 1000)".to_string(),
        }
        .into()
    })
}

fn parse_u64(value: &str, key: &str) -> Result<u64> {
    value.trim().parse::<u64>().map_err(|_| {
        ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("'{}' is not a valid unsigned integer", value.trim()),
            suggestion: "Use a positive whole number (e.g., 0, 1, 42, 1000)".to_string(),
        }
        .into()
    })
}

fn parse_f64(value: &str, key: &str) -> Result<f64> {
    value.trim().parse::<f64>().map_err(|_| {
        ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("'{}' is not a valid number", value.trim()),
            suggestion: "Use a decimal number (e.g., 0.5, 1.0, 3.14)".to_string(),
        }
        .into()
    })
}

fn parse_disk_ratio_cap(value: &str, key: &str, floor_gib: f64) -> Result<Option<f64>> {
    if value.trim().trim_matches('"') == "uncapped" {
        return Ok(None);
    }
    let cap = parse_f64(value, key)?;
    if !cap.is_finite() || cap < floor_gib {
        return Err(ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!("value {cap} is below the {floor_gib} GiB floor or is not finite"),
            suggestion: format!(
                "Use a finite cap of at least {floor_gib} GiB, or uncapped for the unconditional ratio rule"
            ),
        }
        .into());
    }
    Ok(Some(cap))
}

fn validate_disk_free_ratios(selection: &rch_common::SelectionConfig, key: &str) -> Result<()> {
    if !matches!(
        key,
        "selection.disk_warning_free_ratio" | "selection.disk_critical_free_ratio"
    ) {
        return Ok(());
    }
    let warning = selection.disk_warning_free_ratio;
    let critical = selection.disk_critical_free_ratio;
    if !warning.is_finite()
        || !critical.is_finite()
        || critical <= 0.0
        || critical >= warning
        || warning >= 1.0
    {
        return Err(ConfigError::InvalidValue {
            field: key.to_string(),
            reason: format!(
                "critical ratio {critical} and warning ratio {warning} must satisfy 0 < critical < warning < 1"
            ),
            suggestion: "Use finite ratios and keep the warning ratio above the critical ratio"
                .to_string(),
        }
        .into());
    }
    Ok(())
}

fn parse_string_list(value: &str, key: &str) -> Result<Vec<String>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[') {
        let wrapped = format!("value = {}", trimmed);
        let parsed: toml::Value =
            toml::from_str(&wrapped).with_context(|| format!("Invalid array for {}", key))?;
        let array = parsed
            .get("value")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ConfigError::InvalidValue {
                field: key.to_string(),
                reason: format!("'{}' is not a valid array", trimmed),
                suggestion: "Use TOML array syntax: [\"item1\", \"item2\"]".to_string(),
            })?;
        let mut result = Vec::with_capacity(array.len());
        for item in array {
            let item_str = item.as_str().ok_or_else(|| ConfigError::InvalidValue {
                field: key.to_string(),
                reason: "Array contains non-string items".to_string(),
                suggestion: "All array items must be strings: [\"item1\", \"item2\"]".to_string(),
            })?;
            result.push(item_str.to_string());
        }
        return Ok(result);
    }

    if trimmed.contains(',') {
        let parts: Vec<String> = trimmed
            .split(',')
            .map(|part| part.trim())
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect();
        if !parts.is_empty() {
            return Ok(parts);
        }
    }

    Ok(vec![trimmed.to_string()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    fn plain_context() -> OutputContext {
        OutputContext::new(crate::ui::context::OutputConfig {
            force_mode: Some(crate::ui::context::OutputMode::Plain),
            ..Default::default()
        })
    }

    // -------------------------------------------------------------------------
    // parse_bool Tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_bool_true() {
        let _guard = test_guard!();
        assert!(parse_bool("true", "test_key").unwrap());
    }

    #[test]
    fn parse_bool_false() {
        let _guard = test_guard!();
        assert!(!parse_bool("false", "test_key").unwrap());
    }

    #[test]
    fn parse_bool_with_whitespace() {
        let _guard = test_guard!();
        assert!(parse_bool("  true  ", "test_key").unwrap());
    }

    #[test]
    fn parse_bool_invalid() {
        let _guard = test_guard!();
        let result = parse_bool("yes", "test_key");
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------------
    // parse_u32 Tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_u32_valid() {
        let _guard = test_guard!();
        assert_eq!(parse_u32("42", "test_key").unwrap(), 42);
    }

    #[test]
    fn parse_u32_zero() {
        let _guard = test_guard!();
        assert_eq!(parse_u32("0", "test_key").unwrap(), 0);
    }

    #[test]
    fn parse_u32_with_whitespace() {
        let _guard = test_guard!();
        assert_eq!(parse_u32("  123  ", "test_key").unwrap(), 123);
    }

    #[test]
    fn parse_u32_negative() {
        let _guard = test_guard!();
        let result = parse_u32("-1", "test_key");
        assert!(result.is_err());
    }

    #[test]
    fn parse_u32_non_numeric() {
        let _guard = test_guard!();
        let result = parse_u32("abc", "test_key");
        assert!(result.is_err());
    }

    #[test]
    fn parse_u32_overflow() {
        let _guard = test_guard!();
        let result = parse_u32("4294967296", "test_key"); // u32::MAX + 1
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------------
    // parse_u64 Tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_u64_valid() {
        let _guard = test_guard!();
        assert_eq!(parse_u64("9999999999", "test_key").unwrap(), 9999999999);
    }

    #[test]
    fn parse_u64_zero() {
        let _guard = test_guard!();
        assert_eq!(parse_u64("0", "test_key").unwrap(), 0);
    }

    #[test]
    fn parse_u64_with_whitespace() {
        let _guard = test_guard!();
        assert_eq!(parse_u64("  456  ", "test_key").unwrap(), 456);
    }

    #[test]
    fn parse_u64_negative() {
        let _guard = test_guard!();
        let result = parse_u64("-1", "test_key");
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------------
    // parse_f64 Tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_f64_integer() {
        let _guard = test_guard!();
        let result = parse_f64("42", "test_key").unwrap();
        assert!((result - 42.0).abs() < f64::EPSILON);
    }

    #[test]
    fn parse_f64_decimal() {
        let _guard = test_guard!();
        let result = parse_f64("2.71", "test_key").unwrap();
        assert!((result - 2.71).abs() < 0.001);
    }

    #[test]
    fn parse_f64_with_whitespace() {
        let _guard = test_guard!();
        let result = parse_f64("  0.5  ", "test_key").unwrap();
        assert!((result - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn parse_f64_negative() {
        let _guard = test_guard!();
        let result = parse_f64("-1.5", "test_key").unwrap();
        assert!((result - (-1.5)).abs() < f64::EPSILON);
    }

    #[test]
    fn parse_f64_invalid() {
        let _guard = test_guard!();
        let result = parse_f64("not a number", "test_key");
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------------
    // parse_string_list Tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_string_list_empty() {
        let _guard = test_guard!();
        let result = parse_string_list("", "test_key").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn parse_string_list_single() {
        let _guard = test_guard!();
        let result = parse_string_list("item", "test_key").unwrap();
        assert_eq!(result, vec!["item"]);
    }

    #[test]
    fn parse_string_list_comma_separated() {
        let _guard = test_guard!();
        let result = parse_string_list("a, b, c", "test_key").unwrap();
        assert_eq!(result, vec!["a", "b", "c"]);
    }

    #[test]
    fn parse_string_list_toml_array() {
        let _guard = test_guard!();
        let result = parse_string_list(r#"["foo", "bar"]"#, "test_key").unwrap();
        assert_eq!(result, vec!["foo", "bar"]);
    }

    #[test]
    fn parse_string_list_toml_array_empty() {
        let _guard = test_guard!();
        let result = parse_string_list("[]", "test_key").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn parse_string_list_with_whitespace() {
        let _guard = test_guard!();
        let result = parse_string_list("  a  ,  b  ", "test_key").unwrap();
        assert_eq!(result, vec!["a", "b"]);
    }

    #[test]
    fn cargo_retrieval_exclude_dirs_set_get_reset_preserves_upload_policy() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let key = "transfer.cargo_retrieval_exclude_dirs";
        apply_config_set(
            &path,
            "transfer.exclude_patterns",
            "[\"target/\", \".git/\"]",
        )
        .unwrap();
        apply_config_set(
            &path,
            key,
            "[\"debug/.wrapper-shims\", \"debug/cache partagé\"]",
        )
        .unwrap();
        let config: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(config.transfer.exclude_patterns, ["target/", ".git/"]);
        assert_eq!(
            config.transfer.cargo_retrieval_exclude_dirs,
            ["debug/.wrapper-shims", "debug/cache partagé"]
        );
        let source = ConfigValueSource::UserConfig(path.clone());
        let sources = config::ConfigSourceMap::from([(key.to_string(), source.clone())]);
        let values = collect_value_sources(&config, &sources);
        let entry = values.iter().find(|entry| entry.key == key).unwrap();
        assert_eq!(
            entry.value,
            format!("{:?}", config.transfer.cargo_retrieval_exclude_dirs)
        );
        assert_eq!(entry.source, source.label());

        config_reset_at(&path, key, &plain_context()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("cargo_retrieval_exclude_dirs = []"));
        let reset: RchConfig = toml::from_str(&text).unwrap();
        assert!(reset.transfer.cargo_retrieval_exclude_dirs.is_empty());
        assert_eq!(reset.transfer.exclude_patterns, ["target/", ".git/"]);
    }

    #[test]
    fn cargo_retrieval_exclude_dirs_set_rejects_invalid_policy_without_writing() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let key = "transfer.cargo_retrieval_exclude_dirs";
        let supported: Vec<_> = (0..128)
            .map(|index| format!("debug/cache-{index}"))
            .collect();
        apply_config_set(&path, key, &serde_json::to_string(&supported).unwrap()).unwrap();
        let before = std::fs::read(&path).unwrap();
        for invalid in [
            "",
            "/debug/cache",
            "debug/cache/",
            "debug//cache",
            "debug/./cache",
            "debug/../deps",
            "debug/*",
            "debug/ca?he",
            "debug/[cache]",
            "debug\\cache",
            "C:/cache",
            " debug/cache",
            "debug/cache ",
            "debug/cache\n",
        ] {
            let value = serde_json::to_string(&[invalid]).unwrap();
            assert!(apply_config_set(&path, key, &value).is_err(), "{invalid:?}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
        for invalid in [vec!["a".repeat(4097)], vec!["debug/cache".to_string(); 129]] {
            assert!(
                apply_config_set(&path, key, &serde_json::to_string(&invalid).unwrap()).is_err()
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn timing_scale_set_get_reset_and_rejected_values_preserve_config() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let key = "timeouts.scale";
        apply_config_set(&path, "compilation.build_timeout_sec", "777").unwrap();
        for value in ["1", "2.5", "10"] {
            apply_config_set(&path, key, value).unwrap();
            let bytes = std::fs::read_to_string(&path).unwrap();
            let current: RchConfig = toml::from_str(&bytes).unwrap();
            let sources = config::ConfigSourceMap::from([(
                key.to_string(),
                ConfigValueSource::UserConfig(path.clone()),
            )]);
            let values = collect_value_sources(&current, &sources);
            let entry = values.iter().find(|entry| entry.key == key).unwrap();
            assert_eq!(entry.value, value);
            assert_eq!(
                entry.source,
                ConfigValueSource::UserConfig(path.clone()).label()
            );
            assert_eq!(current.compilation.build_timeout_sec, 777);
            for invalid in ["", "NaN", "inf", "-inf", "0", "-1", "0.5", "11"] {
                assert!(apply_config_set(&path, key, invalid).is_err(), "{invalid}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
            }
        }
        config_reset_at(&path, key, &plain_context()).unwrap();
        let reset: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(reset.timeouts.scale.env_value(), "1");
        assert_eq!(reset.compilation.build_timeout_sec, 777);
    }

    #[test]
    fn collect_value_sources_includes_timing_scale_environment_attribution() {
        let mut config = RchConfig::default();
        config.timeouts.scale = "3.5".parse().unwrap();
        let sources = config::ConfigSourceMap::from([(
            "timeouts.scale".to_string(),
            ConfigValueSource::EnvVar("RCH_TIMING_SCALE".to_string()),
        )]);
        let values = collect_value_sources(&config, &sources);
        let entry = values
            .iter()
            .find(|entry| entry.key == "timeouts.scale")
            .unwrap();
        assert_eq!(entry.value, "3.5");
        assert_eq!(entry.source, "env:RCH_TIMING_SCALE");
    }

    #[test]
    fn collect_value_sources_includes_remote_speedup_threshold() {
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        config.compilation.remote_speedup_threshold = 1.75;
        let mut sources = config::ConfigSourceMap::new();
        sources.insert(
            "compilation.remote_speedup_threshold".to_string(),
            ConfigValueSource::EnvVar("RCH_REMOTE_SPEEDUP_THRESHOLD".to_string()),
        );

        let values = collect_value_sources(&config, &sources);
        let entry = values
            .iter()
            .find(|value| value.key == "compilation.remote_speedup_threshold")
            .expect("remote speedup threshold is exposed");

        assert_eq!(entry.value, "1.75");
        assert_eq!(entry.source, "env:RCH_REMOTE_SPEEDUP_THRESHOLD");
    }

    #[test]
    fn apply_config_set_persists_self_healing_hook_starts_daemon() {
        // The reliability doctor's --fix path and the documented remediation
        // `rch config set self_healing.hook_starts_daemon true` both flow
        // through apply_config_set; before this key was wired it hit the
        // unknown-key arm and the remediation was silently broken.
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");

        apply_config_set(&config_path, "self_healing.hook_starts_daemon", "true")
            .expect("set self_healing.hook_starts_daemon");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.self_healing.hook_starts_daemon);

        apply_config_set(&config_path, "self_healing.daemon_installs_hooks", "true")
            .expect("set self_healing.daemon_installs_hooks");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.self_healing.daemon_installs_hooks);
        // Idempotent: re-applying the same value succeeds and stays true.
        apply_config_set(&config_path, "self_healing.hook_starts_daemon", "true")
            .expect("re-apply is idempotent");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.self_healing.hook_starts_daemon);
    }

    #[test]
    fn dispatcher_role_config_round_trip_and_invalid_value_preserves_file() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let path = dir.join("config.toml");
        for role in ["dispatcher", "worker", "hybrid"] {
            apply_config_set(&path, "general.role", role).unwrap();
            let bytes = std::fs::read_to_string(&path).unwrap();
            let config: RchConfig = toml::from_str(&bytes).unwrap();
            let values = collect_value_sources(&config, &Default::default());
            assert_eq!(
                values
                    .iter()
                    .find(|v| v.key == "general.role")
                    .unwrap()
                    .value,
                role
            );
            assert!(apply_config_set(&path, "general.role", "dispatcherr").is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
        apply_config_set(&path, "general.role", "dispatcher").unwrap();
        config_reset_at(&path, "general.role", &plain_context()).unwrap();
        let config: RchConfig = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(config.general.role, rch_common::BoxRole::Hybrid);
    }

    #[test]
    fn cargo_profile_forwarding_config_set_get_reset_and_invalid_value() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let path = dir.join("config.toml");
        let key = "environment.forward_cargo_profile_settings";
        apply_config_set(
            &path,
            "environment.allowlist",
            "TMPDIR,CARGO_TARGET_DIR,RUSTUP_TOOLCHAIN",
        )
        .unwrap();
        apply_config_set(&path, key, "false").unwrap();
        let bytes = std::fs::read_to_string(&path).unwrap();
        let config: RchConfig = toml::from_str(&bytes).unwrap();
        assert!(!config.environment.forward_cargo_profile_settings);
        assert_eq!(config.environment.allowlist.len(), 3);
        let values = collect_value_sources(&config, &Default::default());
        assert_eq!(
            values.iter().find(|value| value.key == key).unwrap().value,
            "false"
        );
        assert!(apply_config_set(&path, key, "maybe").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        config_reset_at(&path, key, &plain_context()).unwrap();
        let reset: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(reset.environment.forward_cargo_profile_settings);
        assert_eq!(reset.environment.allowlist, config.environment.allowlist);
    }

    #[test]
    fn retrieval_config_handles_new_files_and_toml_integer_boundaries() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap().keep();
        let path = dir.join("config.toml");
        apply_config_reset(&path, RETRIEVAL_MIN_FREE_BYTES).unwrap();
        assert!(!path.exists());
        for bad in ["", "-1", "9223372036854775808", "18446744073709551616"] {
            assert!(apply_config_set(&path, MAX_TRANSFER_TIME_MS, bad).is_err());
            assert!(!path.exists());
        }
        apply_config_set(&path, RETRIEVAL_MIN_FREE_BYTES, &i64::MAX.to_string()).unwrap();
        let bytes = std::fs::read_to_string(&path).unwrap();
        let cfg: RchConfig = toml::from_str(&bytes).unwrap();
        assert_eq!(cfg.transfer.retrieval_min_free_bytes, i64::MAX as u64);
        assert!(!bytes.contains("socket_path"));
    }

    #[cfg(unix)]
    #[test]
    fn retrieval_config_keeps_symlinks_permissions_and_inline_tables() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap().keep();
        let target = dir.join("controller.toml");
        let link = dir.join("config.toml");
        symlink("controller.toml", &link).unwrap();
        assert!(apply_config_set(&link, MAX_TRANSFER_TIME_MS, "900000").is_err());
        assert!(link.is_symlink());
        assert!(!target.exists());

        let original = "transfer = { compression_level = 7, max_transfer_time_ms = 80 } # keep\n";
        std::fs::write(&target, original).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        apply_config_set(&link, MAX_TRANSFER_TIME_MS, "900000").unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "transfer = { compression_level = 7, max_transfer_time_ms = 900000 } # keep\n"
        );
        apply_config_reset(&link, MAX_TRANSFER_TIME_MS).unwrap();
        let bytes = std::fs::read_to_string(&target).unwrap();
        assert!(bytes.contains("compression_level = 7"));
        assert!(bytes.contains("# keep"));
        assert!(!bytes.contains("max_transfer_time_ms"));
        assert!(link.is_symlink());
        assert_eq!(
            std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn remote_test_threads_config_set_get_reset_and_invalid_values() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let path = dir.join("config.toml");
        let key = "compilation.remote_test_threads";
        apply_config_set(&path, "compilation.test_timeout_sec", "777").unwrap();
        for (setting, expected) in [
            ("off", rch_common::RemoteTestThreads::Off),
            ("6", rch_common::RemoteTestThreads::Fixed(6)),
            ("slots", rch_common::RemoteTestThreads::Slots),
        ] {
            apply_config_set(&path, key, setting).unwrap();
            let bytes = std::fs::read_to_string(&path).unwrap();
            let current: RchConfig = toml::from_str(&bytes).unwrap();
            assert_eq!(current.compilation.remote_test_threads, expected);
            assert_eq!(current.compilation.test_timeout_sec, 777);
            let source = ConfigValueSource::UserConfig(path.clone());
            let sources = config::ConfigSourceMap::from([(key.to_string(), source.clone())]);
            let values = collect_value_sources(&current, &sources);
            let entry = values.iter().find(|entry| entry.key == key).unwrap();
            assert_eq!(entry.value, setting);
            assert_eq!(entry.source, source.label());
            for invalid in ["0", "-1", "auto", "4294967296"] {
                assert!(apply_config_set(&path, key, invalid).is_err(), "{invalid}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
            }
        }
        apply_config_set(&path, key, "off").unwrap();
        config_reset_at(&path, key, &plain_context()).unwrap();
        let reset: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            reset.compilation.remote_test_threads,
            rch_common::RemoteTestThreads::Slots
        );
        assert_eq!(reset.compilation.test_timeout_sec, 777);
    }

    #[test]
    fn offline_worker_config_set_get_reset_and_invalid_values() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let settings = [
            ("circuit.failure_threshold", "7"),
            ("circuit.success_threshold", "4"),
            ("circuit.error_rate_threshold", "0.75"),
            ("circuit.window_secs", "120"),
            ("circuit.open_cooldown_secs", "900"),
            ("circuit.half_open_max_probes", "2"),
            ("circuit.command_failure_threshold", "5"),
            ("circuit.open_cooldown_max_secs", "1800"),
            ("circuit.recovery_probe_interval_secs", "600"),
        ];
        for (key, value) in settings {
            apply_config_set(&path, key, value).unwrap();
            let current: RchConfig =
                toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let values = collect_value_sources(&current, &Default::default());
            assert_eq!(
                values.iter().find(|entry| entry.key == key).unwrap().value,
                value
            );
        }
        let bytes = std::fs::read_to_string(&path).unwrap();
        for (key, _) in settings {
            let bad = if key == "circuit.error_rate_threshold" {
                "NaN"
            } else if matches!(
                key,
                "circuit.failure_threshold" | "circuit.recovery_probe_interval_secs"
            ) {
                "0"
            } else {
                "-1"
            };
            assert!(apply_config_set(&path, key, bad).is_err(), "{key}={bad}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
        for value in ["-1", "1.5", "18446744073709551616"] {
            assert!(
                apply_config_set(&path, "circuit.recovery_probe_interval_secs", value).is_err()
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
        let defaults = collect_value_sources(&RchConfig::default(), &Default::default());
        for (key, _) in settings {
            config_reset_at(&path, key, &plain_context()).unwrap();
            let current: RchConfig =
                toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let values = collect_value_sources(&current, &Default::default());
            assert_eq!(
                values.iter().find(|entry| entry.key == key).unwrap().value,
                defaults
                    .iter()
                    .find(|entry| entry.key == key)
                    .unwrap()
                    .value,
            );
        }
        apply_config_set(&path, "circuit.down_after_failures", "8").unwrap();
        let current: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(current.circuit.failure_threshold, 8);
        config_reset_at(&path, "circuit.down_after_failures", &plain_context()).unwrap();
        let current: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            current.circuit.failure_threshold,
            RchConfig::default().circuit.failure_threshold
        );
        // Zero circuit cooldown remains valid for diagnostics; the separate
        // offline recovery interval still prevents repeated reconnects.
        apply_config_set(&path, "circuit.open_cooldown_secs", "0").unwrap();
        let current: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(current.circuit.open_cooldown_secs, 0);
        assert_eq!(current.circuit.recovery_probe_interval().as_secs(), 300);
    }

    /// `[layer0]` keys are settable, resettable and readable from the CLI, so
    /// operators can toggle the pack without hand-editing TOML (bd-hoxgn).
    #[test]
    fn config_set_and_reset_layer0_knobs() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();
        for key in ["layer0.enabled", "layer0.debug_line_tables_only"] {
            config_set_at(&config_path, key, "true", &ctx).expect("set layer0 key");
        }
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.layer0.enabled && config.layer0.debug_line_tables_only);
        assert!(!config.layer0.release_lto_thin);
        assert_eq!(
            config.layer0.active_env(),
            vec![
                ("CARGO_PROFILE_DEV_DEBUG", "line-tables-only"),
                ("CARGO_PROFILE_TEST_DEBUG", "line-tables-only"),
            ]
        );
        assert!(config_set_at(&config_path, "layer0.enabled", "maybe", &ctx).is_err());

        config_reset_at(&config_path, "layer0.debug_line_tables_only", &ctx)
            .expect("reset layer0 key");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.layer0.enabled && !config.layer0.debug_line_tables_only);
        assert!(config.layer0.active_env().is_empty());
    }

    /// GH #38 regression: `rch config set path_topology.canonical_root <path>`
    /// used to hit the unknown-key arm even though the TOML section, env vars,
    /// and `config get` all understood the key — leaving the canonical project
    /// root effectively non-configurable from the CLI.
    #[test]
    fn config_set_and_reset_path_topology_roots() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();

        config_set_at(
            &config_path,
            "path_topology.canonical_root",
            "/home/me/code",
            &ctx,
        )
        .expect("set canonical_root");
        config_set_at(
            &config_path,
            "path_topology.alias_root",
            "/home/me/code",
            &ctx,
        )
        .expect("set alias_root");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert_eq!(
            config.path_topology.canonical_root.as_deref(),
            Some("/home/me/code")
        );
        assert_eq!(
            config.path_topology.alias_root.as_deref(),
            Some("/home/me/code")
        );
        let policy = config.path_topology.to_policy();
        assert_eq!(
            policy.canonical_root(),
            std::path::Path::new("/home/me/code")
        );

        // Reset returns both keys to the compiled-in defaults (unset in TOML).
        config_reset_at(&config_path, "path_topology.canonical_root", &ctx)
            .expect("reset canonical_root");
        config_reset_at(&config_path, "path_topology.alias_root", &ctx).expect("reset alias_root");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(config.path_topology.canonical_root.is_none());
        assert!(config.path_topology.alias_root.is_none());
        let policy = config.path_topology.to_policy();
        assert_eq!(
            policy.canonical_root(),
            std::path::Path::new(rch_common::path_topology::DEFAULT_CANONICAL_PROJECT_ROOT)
        );
    }

    /// GH #38: relative and empty roots are rejected with actionable errors.
    #[test]
    fn config_set_path_topology_rejects_relative_and_empty() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");

        let err = apply_config_set(
            &config_path,
            "path_topology.canonical_root",
            "relative/path",
        )
        .expect_err("relative path must be rejected");
        assert!(
            err.to_string().contains("not an absolute path"),
            "unexpected error: {err}"
        );

        let err = apply_config_set(&config_path, "path_topology.canonical_root", "  ")
            .expect_err("empty value must be rejected");
        assert!(err.to_string().contains("empty"), "unexpected error: {err}");
        assert!(
            !config_path.exists(),
            "rejected values must not create/modify the config file"
        );
    }

    #[test]
    fn config_set_and_reset_remote_speedup_threshold() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();

        config_set_at(
            &config_path,
            "compilation.remote_speedup_threshold",
            "2.25",
            &ctx,
        )
        .expect("set remote speedup threshold");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!((config.compilation.remote_speedup_threshold - 2.25).abs() < 0.0001);

        config_reset_at(&config_path, "compilation.remote_speedup_threshold", &ctx)
            .expect("reset remote speedup threshold");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        assert!(
            (config.compilation.remote_speedup_threshold
                - RchConfig::default().compilation.remote_speedup_threshold)
                .abs()
                < 0.0001
        );
    }

    #[test]
    fn config_set_rejects_invalid_remote_speedup_threshold() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();

        let result = config_set_at(
            &config_path,
            "compilation.remote_speedup_threshold",
            "NaN",
            &ctx,
        );

        assert!(result.is_err());
    }

    #[test]
    fn config_disk_slot_budget_roundtrip_get_and_reset() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();
        let key = "selection.disk_gb_per_slot";

        config_set_at(&config_path, key, "2.5", &ctx).expect("set disk budget");
        let contents = std::fs::read_to_string(&config_path).expect("read config");
        let config: RchConfig = toml::from_str(&contents).expect("parse config");
        let values = collect_value_sources(&config, &config::ConfigSourceMap::new());
        let entry = values
            .iter()
            .find(|entry| entry.key == key)
            .expect("get key");
        assert_eq!(entry.value, "2.5");

        config_reset_at(&config_path, key, &ctx).expect("reset disk budget");
        let contents = std::fs::read_to_string(&config_path).expect("read reset config");
        let config: RchConfig = toml::from_str(&contents).expect("parse reset config");
        assert!(
            (config.selection.disk_gb_per_slot - RchConfig::default().selection.disk_gb_per_slot)
                .abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn config_disk_slot_budget_rejects_invalid_values_without_changing_file() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();
        let key = "selection.disk_gb_per_slot";
        config_set_at(&config_path, key, "12", &ctx).expect("set valid budget");
        let before = std::fs::read(&config_path).expect("read config");
        for invalid in ["0", "-1", "NaN", "inf", "-inf", "not-a-number"] {
            assert!(config_set_at(&config_path, key, invalid, &ctx).is_err());
            assert_eq!(std::fs::read(&config_path).expect("read config"), before);
        }
    }

    #[test]
    fn config_disk_ratio_policy_roundtrip_get_and_reset() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();
        let warning_ratio_key = "selection.disk_warning_free_ratio";
        let warning_cap_key = "selection.disk_warning_ratio_cap_gb";
        let ratio_key = "selection.disk_critical_free_ratio";
        let cap_key = "selection.disk_critical_ratio_cap_gb";
        config_set_at(&config_path, warning_ratio_key, "0.2", &ctx).unwrap();
        config_set_at(&config_path, ratio_key, "0.03", &ctx).unwrap();

        for (value, expected_cap, warning_value, expected_warning_cap) in [
            ("15", Some(15.0), "25", Some(25.0)),
            ("30", Some(30.0), "100", Some(100.0)),
            ("uncapped", None, "uncapped", None),
        ] {
            config_set_at(&config_path, cap_key, value, &ctx).unwrap();
            config_set_at(&config_path, warning_cap_key, warning_value, &ctx).unwrap();
            // Setting an unrelated key must not reset an explicit uncapped
            // policy to the default when the entire config is serialized.
            config_set_at(&config_path, "selection.disk_gb_per_slot", "5", &ctx).unwrap();
            let config: RchConfig =
                toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
            assert_eq!(config.selection.disk_critical_ratio_cap_gb, expected_cap);
            assert_eq!(config.selection.disk_critical_free_ratio, 0.03);
            assert_eq!(
                config.selection.disk_warning_ratio_cap_gb,
                expected_warning_cap
            );
            assert_eq!(config.selection.disk_warning_free_ratio, 0.2);
            let values = collect_value_sources(&config, &Default::default());
            assert_eq!(
                values
                    .iter()
                    .find(|entry| entry.key == cap_key)
                    .unwrap()
                    .value,
                value
            );
            assert_eq!(
                values
                    .iter()
                    .find(|entry| entry.key == ratio_key)
                    .unwrap()
                    .value,
                "0.03"
            );
            assert_eq!(
                values
                    .iter()
                    .find(|entry| entry.key == warning_cap_key)
                    .unwrap()
                    .value,
                warning_value
            );
            assert_eq!(
                values
                    .iter()
                    .find(|entry| entry.key == warning_ratio_key)
                    .unwrap()
                    .value,
                "0.2"
            );
        }

        config_reset_at(&config_path, warning_cap_key, &ctx).unwrap();
        config_reset_at(&config_path, warning_ratio_key, &ctx).unwrap();
        config_reset_at(&config_path, cap_key, &ctx).unwrap();
        config_reset_at(&config_path, ratio_key, &ctx).unwrap();
        let config: RchConfig =
            toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(config.selection.disk_critical_ratio_cap_gb, Some(25.0));
        assert_eq!(config.selection.disk_critical_free_ratio, 0.05);
        assert_eq!(config.selection.disk_warning_ratio_cap_gb, None);
        assert_eq!(config.selection.disk_warning_free_ratio, 0.12);
        assert_eq!(config.selection.disk_gb_per_slot, 5.0);
    }

    #[test]
    fn config_disk_ratio_policy_rejects_invalid_values_without_changing_file() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let ctx = plain_context();
        let warning_ratio_key = "selection.disk_warning_free_ratio";
        let warning_cap_key = "selection.disk_warning_ratio_cap_gb";
        let cap_key = "selection.disk_critical_ratio_cap_gb";
        config_set_at(&config_path, cap_key, "25", &ctx).unwrap();
        let before = std::fs::read(&config_path).unwrap();
        for (key, invalid) in [
            (cap_key, "0"),
            (cap_key, "9.99"),
            (cap_key, "-1"),
            (cap_key, "NaN"),
            (cap_key, "inf"),
            (cap_key, "-inf"),
            (cap_key, "none"),
            (warning_cap_key, "0"),
            (warning_cap_key, "24.99"),
            (warning_cap_key, "-1"),
            (warning_cap_key, "NaN"),
            (warning_cap_key, "inf"),
            (warning_cap_key, "-inf"),
            (warning_cap_key, "none"),
            (warning_ratio_key, "0"),
            (warning_ratio_key, "0.05"),
            (warning_ratio_key, "-0.01"),
            (warning_ratio_key, "1"),
            (warning_ratio_key, "NaN"),
            (warning_ratio_key, "inf"),
            ("selection.disk_critical_free_ratio", "0"),
            ("selection.disk_critical_free_ratio", "-0.01"),
            ("selection.disk_critical_free_ratio", "0.12"),
            ("selection.disk_critical_free_ratio", "1"),
            ("selection.disk_critical_free_ratio", "NaN"),
            ("selection.disk_critical_free_ratio", "inf"),
        ] {
            assert!(
                config_set_at(&config_path, key, invalid, &ctx).is_err(),
                "{key} = {invalid}"
            );
            assert_eq!(std::fs::read(&config_path).unwrap(), before);
        }
    }

    #[test]
    fn config_disk_ratios_use_current_thresholds_and_reject_invalid_resets() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let ctx = plain_context();
        let warning_key = "selection.disk_warning_free_ratio";
        let critical_key = "selection.disk_critical_free_ratio";

        // Raising the warning ratio permits a critical ratio above the old
        // hardcoded 0.12 limit, but resetting the warning alone is invalid.
        config_set_at(&path, warning_key, "0.3", &ctx).unwrap();
        config_set_at(&path, critical_key, "0.2", &ctx).unwrap();
        let before = std::fs::read(&path).unwrap();
        for (key, value) in [(warning_key, "0.19"), (critical_key, "0.3")] {
            assert!(config_set_at(&path, key, value, &ctx).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
        assert!(config_reset_at(&path, warning_key, &ctx).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        config_reset_at(&path, critical_key, &ctx).unwrap();
        config_reset_at(&path, warning_key, &ctx).unwrap();

        // Lowered warning ratios also constrain a critical-ratio reset.
        config_set_at(&path, critical_key, "0.02", &ctx).unwrap();
        config_set_at(&path, warning_key, "0.03", &ctx).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(config_reset_at(&path, critical_key, &ctx).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        config_reset_at(&path, warning_key, &ctx).unwrap();
        config_reset_at(&path, critical_key, &ctx).unwrap();
        let restored: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(restored.selection.disk_warning_free_ratio, 0.12);
        assert_eq!(restored.selection.disk_critical_free_ratio, 0.05);
    }

    #[test]
    fn config_disk_weight_roundtrip_validation_and_reset() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let ctx = plain_context();
        let key = "selection.weights.disk";
        for value in ["0", "0.7", "1"] {
            config_set_at(&path, key, value, &ctx).expect("set disk weight");
            let config: RchConfig =
                toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let values = collect_value_sources(&config, &config::ConfigSourceMap::new());
            assert_eq!(
                values.iter().find(|entry| entry.key == key).unwrap().value,
                value
            );
        }
        let before = std::fs::read(&path).unwrap();
        for invalid in ["-0.1", "1.1", "NaN", "inf", "-inf", "oops"] {
            assert!(config_set_at(&path, key, invalid, &ctx).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
        config_reset_at(&path, key, &ctx).expect("reset disk weight");
        let config: RchConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            config.selection.weights.disk,
            RchConfig::default().selection.weights.disk
        );
    }
}
