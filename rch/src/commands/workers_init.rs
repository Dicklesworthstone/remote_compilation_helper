//! Worker initialization and discovery commands.
//!
//! This module contains commands for adding new workers interactively
//! and discovering potential workers from SSH config.

use crate::config::{WorkerEntry, WorkersConfig, default_identity_file};
use crate::error::ConfigError;
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use anyhow::{Context, Result};
use rch_common::{ApiResponse, DiscoveredHost, WorkerConfig, WorkerId, discover_all};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::process::Command;

use super::config_dir;
use super::helpers::{classify_ssh_error_message, ssh_key_path_from_identity};

// =============================================================================
// Workers Init Command
// =============================================================================

/// Add one worker, using the same probe and defaults in both modes.
pub async fn workers_init(yes: bool, ctx: &OutputContext) -> Result<()> {
    use dialoguer::{Confirm, Input};

    anyhow::ensure!(
        yes || !ctx.is_json(),
        "Machine-readable worker setup requires RCH_INIT_HOST and --yes"
    );
    let style = ctx.theme();
    let hostname: String = if yes {
        std::env::var("RCH_INIT_HOST")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| ConfigError::MissingField {
                field: "RCH_INIT_HOST environment variable (required with --yes flag)".to_string(),
            })?
    } else {
        println!("{}", style.format_header("Add New Worker"));
        println!("{}", style.highlight("Step 1/5: Connection Details"));
        Input::new()
            .with_prompt("Hostname or IP address")
            .interact_text()?
    };

    // Get username with default
    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "ubuntu".to_string());
    let username: String = if yes {
        default_user
    } else {
        Input::new()
            .with_prompt("SSH Username")
            .default(default_user)
            .interact_text()?
    };

    // Get SSH key path with default
    let default_key = default_identity_file();
    let identity_file: String = if yes {
        default_key
    } else {
        Input::new()
            .with_prompt("SSH Key Path")
            .default(default_key)
            .interact_text()?
    };

    // Get worker ID with default based on hostname
    let default_id = if hostname.parse::<std::net::IpAddr>().is_ok() {
        hostname.replace(':', "-")
    } else {
        hostname.split('.').next().unwrap_or(&hostname).to_owned()
    };
    let worker_id: String = if yes {
        default_id
    } else {
        Input::new()
            .with_prompt("Worker ID (short name)")
            .default(default_id)
            .interact_text()?
    };
    let mut new_worker = worker_defaults(&worker_id, &hostname, &username, identity_file)?;
    if !yes {
        println!("{}", style.highlight("Step 2/5: Testing SSH connection"));
    }
    let info = probe_host(&hostname, &username, Some(&new_worker.identity_file), 22).await?;
    new_worker.total_slots = info.slots();
    if yes {
        let report = append_workers(&[new_worker])?;
        anyhow::ensure!(
            !report.added.is_empty(),
            "Worker ID '{worker_id}' or host '{hostname}' is already configured"
        );
        if ctx.is_json() {
            ctx.json(&ApiResponse::ok(
                "workers init",
                serde_json::json!({
                    "id":worker_id, "host":hostname, "total_slots":info.slots(), "probe":info
                }),
            ))?;
        } else {
            println!("Added worker '{worker_id}' to workers.toml");
        }
        return Ok(());
    }
    println!("{}", style.highlight("Step 3/5: Detected system"));
    println!("  {}", info.summary());
    let rust_installed = info.rust_version.is_some();

    // Step 4: Confirm and save
    println!("{}", style.highlight("Step 4/5: Review Configuration"));
    println!();
    println!("  {} {}", style.key("Worker ID:"), style.value(&worker_id));
    println!("  {} {}", style.key("Host:"), style.value(&hostname));
    println!("  {} {}", style.key("User:"), style.value(&username));
    println!(
        "  {} {}",
        style.key("SSH Key:"),
        style.value(&new_worker.identity_file)
    );
    println!(
        "  {} {}",
        style.key("Rust:"),
        if rust_installed {
            style.success("Installed")
        } else {
            style.warning("Not installed")
        }
    );
    println!();

    let proceed = Confirm::new()
        .with_prompt("Save this worker configuration?")
        .default(true)
        .interact()?;

    if !proceed {
        println!();
        println!(
            "  {} Configuration not saved.",
            StatusIndicator::Info.display(style)
        );
        return Ok(());
    }
    println!();

    // Step 5: Save to workers.toml
    println!("{}", style.highlight("Step 5/5: Saving Configuration"));

    let (config_path, existing) = read_fleet()?;
    let already_configured = existing
        .as_deref()
        .map(|text| workers_toml_has_worker(text, &worker_id))
        .transpose()?
        .unwrap_or(false);

    // Check for duplicate ID (disabled workers included).
    if already_configured {
        println!(
            "  {} Worker ID '{}' already exists in configuration.",
            StatusIndicator::Warning.display(style),
            worker_id
        );
        let overwrite = Confirm::new()
            .with_prompt("Overwrite existing worker?")
            .default(false)
            .interact()?;

        if !overwrite {
            println!();
            println!(
                "  {} Configuration not changed.",
                StatusIndicator::Info.display(style)
            );
            return Ok(());
        }
    }

    let toml_content = upsert_worker_entry(existing.as_deref(), &new_worker)?;
    write_file_atomically(&config_path, &toml_content).context("Failed to write workers.toml")?;

    println!(
        "  {} Worker '{}' added to {}",
        StatusIndicator::Success.display(style),
        style.highlight(&worker_id),
        style.muted(&config_path.display().to_string())
    );
    println!();

    // Next steps
    println!("{}", style.highlight("Next steps:"));
    if !rust_installed {
        println!(
            "  {} Install Rust: {}",
            style.muted("1."),
            style.highlight("rch workers sync-toolchain")
        );
        println!(
            "  {} Deploy worker: {}",
            style.muted("2."),
            style.highlight("rch workers deploy-binary")
        );
    } else {
        println!(
            "  {} Deploy worker: {}",
            style.muted("1."),
            style.highlight("rch workers deploy-binary")
        );
    }
    println!(
        "  {} Start daemon: {}",
        style.muted("→"),
        style.highlight("rch daemon start")
    );
    println!(
        "  {} Or run '{}' to list all workers.",
        style.muted("→"),
        style.highlight("rch workers list")
    );

    Ok(())
}

fn validate_target(host: &str, user: &str) -> Result<()> {
    let literal = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    anyhow::ensure!(
        !host.is_empty()
            && !host.starts_with('-')
            && host.chars().all(|c| literal(c) || c == ':')
            && !user.is_empty()
            && !user.starts_with('-')
            && user.chars().all(literal),
        "Expected a literal SSH username and hostname or IP address"
    );
    Ok(())
}

fn worker_defaults(
    id: &str,
    host: &str,
    user: &str,
    identity_file: String,
) -> Result<WorkerConfig> {
    validate_target(host, user)?;
    // Keep imported aliases within the daemon's worker ID grammar.
    anyhow::ensure!(
        !id.is_empty()
            && id.len() <= 64
            && !id.starts_with('.')
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
        "Invalid worker ID '{id}'"
    );
    anyhow::ensure!(
        !identity_file.trim().is_empty(),
        "Missing SSH identity path"
    );
    Ok(WorkerConfig {
        id: WorkerId::new(id),
        host: host.to_owned(),
        user: user.to_owned(),
        identity_file,
        total_slots: 8,
        priority: 100,
        tags: vec![],
        tools: vec![],
        remote_base: None,
    })
}

fn read_fleet() -> Result<(std::path::PathBuf, Option<String>)> {
    let dir = config_dir().context("Could not determine config directory")?;
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("workers.toml");
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to read {}", path.display()));
        }
    };
    Ok((path, existing))
}

#[derive(Default, Serialize)]
struct ImportReport {
    added: Vec<String>,
    already_configured: Vec<String>,
}

/// Read the full file (including disabled workers) after selection. Assemble
/// the batch in memory before publishing a single atomic replacement.
fn append_workers(workers: &[WorkerConfig]) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    if workers.is_empty() {
        return Ok(report);
    }
    let (path, mut text) = read_fleet()?;
    let existing = toml::from_str::<WorkersConfig>(text.as_deref().unwrap_or_default())
        .context("Invalid workers.toml, no workers added")?;
    let mut ids = std::collections::HashSet::new();
    let mut hosts = std::collections::HashSet::new();
    for entry in existing.workers {
        ids.insert(entry.id.trim().to_ascii_lowercase());
        hosts.insert(entry.host.trim().to_ascii_lowercase());
    }
    for worker in workers {
        let id = worker.id.as_str().to_ascii_lowercase();
        let host = worker.host.to_ascii_lowercase();
        if ids.contains(&id) || hosts.contains(&host) {
            report.already_configured.push(worker.id.to_string());
            continue;
        }
        ids.insert(id);
        hosts.insert(host);
        text = Some(upsert_worker_entry(text.as_deref(), worker)?);
        report.added.push(worker.id.to_string());
    }
    if !report.added.is_empty() {
        write_file_atomically(
            &path,
            text.as_deref().context("Missing worker configuration")?,
        )
        .context("Failed to write workers.toml")?;
    }
    Ok(report)
}

/// Whether `workers.toml` text already declares `worker_id`, enabled or not.
/// A file that does not parse is an error: never guess about it.
fn workers_toml_has_worker(text: &str, worker_id: &str) -> Result<bool> {
    let table: toml::Table = toml::from_str(text)
        .context("existing workers.toml does not parse; fix it before adding a worker")?;
    Ok(table
        .get("workers")
        .and_then(toml::Value::as_array)
        .is_some_and(|workers| {
            workers
                .iter()
                .any(|worker| worker.get("id").and_then(toml::Value::as_str) == Some(worker_id))
        }))
}

/// Return `existing` with `worker` added, or replacing the entry with the same
/// id.
///
/// Adding appends one `[[workers]]` table to the text unchanged, so comments,
/// disabled workers and every other field survive byte for byte. Replacing (an
/// explicit overwrite) edits the parsed table in place: every other worker keeps
/// all of its fields, though comments are not preserved.
fn upsert_worker_entry(existing: Option<&str>, worker: &WorkerConfig) -> Result<String> {
    let entry_text = serialize_workers_config(std::slice::from_ref(worker))?;
    let Some(text) = existing else {
        return Ok(entry_text);
    };
    let exists = workers_toml_has_worker(text, worker.id.as_str())?;
    if !exists {
        let mut out = text.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&entry_text);
        // An inline `workers = [...]` array cannot take an appended
        // `[[workers]]` table; only a result that parses and lists the new
        // worker is kept, otherwise the parsed table is edited instead.
        if workers_toml_has_worker(&out, worker.id.as_str()).unwrap_or(false) {
            return Ok(out);
        }
    }
    let mut table: toml::Table = toml::from_str(text)?;
    let entry = toml::from_str::<toml::Table>(&entry_text)?
        .remove("workers")
        .and_then(|workers| workers.as_array().and_then(|list| list.first().cloned()))
        .ok_or_else(|| anyhow::anyhow!("serialized worker entry is missing"))?;
    let workers = table
        .entry("workers")
        .or_insert_with(|| toml::Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("workers.toml `workers` is not an array"))?;
    if exists {
        for slot in workers
            .iter_mut()
            .filter(|slot| slot.get("id").and_then(toml::Value::as_str) == Some(worker.id.as_str()))
        {
            // Re-initialising a worker must not re-enable one an operator
            // parked, nor drop its tool requirements, OS fence or disk policy.
            let mut replacement = entry.clone();
            for key in [
                "enabled",
                "tools",
                "os",
                "remote_base",
                "max_build_growth_gib",
            ] {
                if let (Some(kept), Some(fields)) = (slot.get(key), replacement.as_table_mut()) {
                    fields.insert(key.to_owned(), kept.clone());
                }
            }
            // Reserved OS tags take precedence over the explicit OS field
            // when the daemon loads a worker. Keep that effective fence in
            // the canonical `os` field without retaining descriptive tags.
            let existing_tags = slot
                .get("tags")
                .and_then(toml::Value::as_array)
                .map(|tags| {
                    tags.iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if let Some(os) = rch_common::declared_os(&existing_tags)
                && let Some(fields) = replacement.as_table_mut()
            {
                fields.insert("os".into(), toml::Value::String(os));
            }
            *slot = replacement;
        }
    } else {
        workers.push(entry);
    }
    toml::to_string_pretty(&table).context("Failed to serialize workers.toml")
}

/// Write via a sibling temp file and rename, so a crash or full disk never
/// leaves a truncated workers.toml behind. A symlinked config is written
/// through to its target and the existing file mode is kept.
fn write_file_atomically(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    // A dangling symlink does not canonicalize; write to its target instead.
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| match std::fs::read_link(path) {
        Ok(link) => path
            .parent()
            .map_or(link.clone(), |parent| parent.join(&link)),
        Err(_) => path.to_path_buf(),
    });
    let tmp = target.with_extension(format!("toml.tmp-{}", std::process::id()));
    let result = std::fs::write(&tmp, contents)
        .and_then(|()| match std::fs::metadata(&target) {
            Ok(existing) => std::fs::set_permissions(&tmp, existing.permissions()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        })
        .and_then(|()| std::fs::rename(&tmp, &target));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn serialize_workers_config(workers: &[WorkerConfig]) -> Result<String> {
    let config = WorkersConfig {
        workers: workers
            .iter()
            .map(|worker| WorkerEntry {
                id: worker.id.to_string(),
                host: worker.host.clone(),
                user: worker.user.clone(),
                identity_file: worker.identity_file.clone(),
                total_slots: worker.total_slots,
                priority: worker.priority,
                // Render reserved tags as the operator's typed declarations.
                os: rch_common::declared_os(&worker.tags),
                max_build_growth_gib: rch_common::types::worker_growth_cap(&worker.tags),
                tags: worker
                    .tags
                    .iter()
                    .filter(|tag| !tag.starts_with(rch_common::OS_TAG_PREFIX))
                    .filter(|tag| !tag.starts_with(rch_common::types::GROWTH_CAP_TAG_PREFIX))
                    .cloned()
                    .collect(),
                tools: worker.tools.clone(),
                remote_base: worker.remote_base.clone(),
                enabled: true,
            })
            .collect(),
    };

    toml::to_string_pretty(&config).context("Failed to serialize workers.toml")
}

// =============================================================================
// Workers Discover Command
// =============================================================================

/// Discover potential workers from SSH config and shell aliases.
pub async fn workers_discover(
    probe: bool,
    add: bool,
    yes: bool,
    ctx: &OutputContext,
) -> Result<()> {
    anyhow::ensure!(
        !add || !ctx.is_json() || yes,
        "Use --add --yes to import discovered workers in machine mode"
    );
    let style = ctx.theme();

    // Discover hosts from SSH config and shell aliases
    let hosts = discover_all().context("Failed to discover hosts")?;

    if hosts.is_empty() {
        if ctx.is_json() {
            ctx.json(&ApiResponse::ok(
                "workers discover",
                serde_json::json!({
                    "discovered": [],
                    "count": 0,
                    "import": add.then(ImportReport::default),
                    "message": "No potential workers found"
                }),
            ))?;
        } else {
            println!(
                "{} No potential workers found in SSH config or shell aliases.",
                StatusIndicator::Warning.display(style)
            );
            println!();
            println!("  {} Checked:", style.muted("→"));
            println!("      ~/.ssh/config");
            println!("      ~/.bashrc, ~/.zshrc");
            println!("      ~/.bash_aliases, ~/.zsh_aliases");
        }
        return Ok(());
    }

    let mut selected = Vec::new();
    let mut probed_hosts = Vec::with_capacity(hosts.len());
    for host in &hosts {
        let selected_for_import = add
            && (yes
                || dialoguer::Confirm::new()
                    .with_prompt(format!(
                        "Add {} ({}@{})?",
                        host.alias, host.user, host.hostname
                    ))
                    .default(false)
                    .interact()?);
        let mut worker = if selected_for_import {
            Some(discovered_worker(host)?)
        } else {
            None
        };
        let info = if probe && (!add || selected_for_import) {
            let result = probe_host(
                &host.hostname,
                &host.user,
                worker
                    .as_ref()
                    .map(|w| w.identity_file.as_str())
                    .or(host.identity_file.as_deref()),
                host.port,
            )
            .await;
            if let Some(worker) = &mut worker {
                let info = result.with_context(|| format!("Probe failed for {}", host.alias))?;
                worker.total_slots = info.slots();
                Some(info)
            } else {
                result.ok()
            }
        } else {
            None
        };
        if let Some(worker) = worker {
            selected.push(worker);
        }
        probed_hosts.push((host, info));
    }
    let import = add.then(|| append_workers(&selected)).transpose()?;

    if ctx.is_json() {
        let discovered: Vec<_> = probed_hosts
            .iter()
            .map(|(host, info)| {
                serde_json::json!({
                    "alias": host.alias,
                    "hostname": host.hostname,
                    "port": host.port,
                    "user": host.user,
                    "identity_file": host.identity_file,
                    "source": format!("{:?}", host.source),
                    "probe_info": info.as_ref().map(|i| serde_json::json!({
                        "reachable": true,
                        "cores": i.cores,
                        "memory_gb": i.memory_gb,
                        "disk_gb": i.disk_gb,
                        "arch": i.arch,
                        "rust_version": i.rust_version,
                    }))
                })
            })
            .collect();

        ctx.json(&ApiResponse::ok(
            "workers discover",
            serde_json::json!({
                "discovered": discovered,
                "count": discovered.len(),
                "import": import
            }),
        ))?;
        return Ok(());
    }

    // Human-readable output
    println!("{}", style.format_header("Discovered Potential Workers"));
    println!();

    for (i, (host, info)) in probed_hosts.iter().enumerate() {
        let status = if let Some(_probe_info) = info {
            StatusIndicator::Success.display(style)
        } else if probe {
            StatusIndicator::Error.display(style)
        } else {
            StatusIndicator::Pending.display(style)
        };

        println!(
            "  {} {}. {}@{}",
            status,
            i + 1,
            style.highlight(&host.user),
            style.highlight(&host.hostname)
        );

        if let Some(ref identity) = host.identity_file {
            println!("      {} {}", style.muted("Key:"), style.value(identity));
        }
        println!("      {} {:?}", style.muted("Source:"), host.source);

        if let Some(probe_info) = info {
            println!(
                "      {} {}",
                style.muted("System:"),
                style.value(&probe_info.summary())
            );
        }
        println!();
    }

    println!(
        "{} {} potential workers discovered",
        style.muted("Total:"),
        style.highlight(&hosts.len().to_string())
    );
    println!();

    if let Some(report) = import {
        println!("Added to workers.toml: {}", report.added.len());
        if !report.already_configured.is_empty() {
            println!(
                "Already configured: {}",
                report.already_configured.join(", ")
            );
        }
    } else if !probe {
        println!("  {} Next steps:", style.muted("Hint"));
        println!("      rch workers discover --probe   # Test SSH connectivity");
        println!("      rch workers discover --add     # Select workers for workers.toml");
    }

    Ok(())
}

// =============================================================================
// Helper Types and Functions
// =============================================================================

fn discovered_worker(host: &DiscoveredHost) -> Result<WorkerConfig> {
    anyhow::ensure!(
        host.port == 22,
        "Cannot store SSH port {} for {} in workers.toml. Configure a dedicated SSH alias instead.",
        host.port,
        host.alias
    );
    worker_defaults(
        &host.alias,
        &host.hostname,
        &host.user,
        host.identity_file
            .clone()
            .unwrap_or_else(default_identity_file),
    )
}

/// Information gathered when probing a host.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProbeInfo {
    cores: u32,
    memory_gb: u32,
    disk_gb: u32,
    arch: String,
    rust_version: Option<String>,
}

impl ProbeInfo {
    fn slots(&self) -> u32 {
        if self.cores == 0 { 8 } else { self.cores }
    }

    fn summary(&self) -> String {
        let rust = self.rust_version.as_deref().unwrap_or("not installed");
        format!(
            "{} cores, {}GB RAM, {}GB free, {} ({})",
            self.cores, self.memory_gb, self.disk_gb, self.arch, rust
        )
    }
}

/// Probe a discovered host to check connectivity and get comprehensive system info.
async fn probe_host(hostname: &str, user: &str, key: Option<&str>, port: u16) -> Result<ProbeInfo> {
    validate_target(hostname, user)?;
    // Build SSH command with a comprehensive probe script
    let mut cmd = Command::new("ssh");
    cmd.arg("-o").arg("BatchMode=yes");
    cmd.arg("-o").arg("ConnectTimeout=10");
    cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");

    if port != 22 {
        cmd.arg("-p").arg(port.to_string());
    }
    if let Some(identity) = key {
        cmd.arg("-i").arg(identity);
        if let Some(opts) = rch_common::ssh_utils::identities_only_args(identity) {
            cmd.args(opts);
        }
    }

    let target = format!("{user}@{hostname}");
    cmd.arg(&target);

    // Single command that gathers all info in a parseable format
    let probe_script = r#"echo "CORES:$(nproc 2>/dev/null || echo 0)"; \
echo "MEM:$(free -g 2>/dev/null | awk '/Mem:/{print $2}' || echo 0)"; \
echo "DISK:$(df -BG /tmp 2>/dev/null | awk 'NR==2{gsub("G","",$4); print $4}' || echo 0)"; \
echo "RUST:$(rustc --version 2>/dev/null || echo none)"; \
echo "ARCH:$(uname -m 2>/dev/null || echo unknown)""#;

    cmd.arg(probe_script);

    cmd.kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .context("Timed out probing worker over SSH")?
        .context("Failed to execute SSH")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let message = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        let key_path = ssh_key_path_from_identity(key);
        let ssh_error = classify_ssh_error_message(
            hostname,
            user,
            key_path,
            message,
            Duration::from_secs(10), // ConnectTimeout used in probe
        );
        return Err(ssh_error.into());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse the output
    let mut cores = 0u32;
    let mut memory_gb = 0u32;
    let mut disk_gb = 0u32;
    let mut arch = "unknown".to_string();
    let mut rust_version = None;

    for line in stdout.lines() {
        if let Some(val) = line.strip_prefix("CORES:") {
            cores = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("MEM:") {
            memory_gb = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("DISK:") {
            disk_gb = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("ARCH:") {
            arch = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("RUST:")
            && val.trim() != "none"
        {
            rust_version = Some(val.trim().to_string());
        }
    }

    Ok(ProbeInfo {
        cores,
        memory_gb,
        disk_gb,
        arch,
        rust_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    const FLEET: &str = r#"# fleet comment the operator wrote
[[workers]]
id = "live"
host = "10.0.0.1"
user = "ubuntu"
identity_file = "~/.ssh/k"
total_slots = 16
tools = [{ name = "mutool", probe = "mutool -v" }]

[[workers]]
id = "parked"
host = "10.0.0.2"
user = "ubuntu"
identity_file = "~/.ssh/k"
total_slots = 4
enabled = false
"#;

    fn new_worker(id: &str) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "10.0.0.9".to_string(),
            user: "root".to_string(),
            identity_file: "~/.ssh/new".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    /// Adding a worker must not drop disabled workers, `tools` declarations
    /// or the operator's comments (the old path rewrote the file from the
    /// loaded fleet, which filters all three out).
    #[test]
    fn upsert_worker_entry_appends_without_touching_existing_text() {
        let _guard = test_guard!();
        let out = upsert_worker_entry(Some(FLEET), &new_worker("added")).unwrap();
        assert!(
            out.starts_with(FLEET),
            "existing text must survive verbatim"
        );
        let table: toml::Table = toml::from_str(&out).unwrap();
        let workers = table["workers"].as_array().unwrap();
        let ids: Vec<&str> = workers.iter().map(|w| w["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["live", "parked", "added"]);
        assert_eq!(workers[1]["enabled"].as_bool(), Some(false));
        assert!(workers[0].get("tools").is_some());
    }

    #[test]
    fn upsert_worker_entry_replaces_only_the_matching_worker() {
        let _guard = test_guard!();
        assert!(workers_toml_has_worker(FLEET, "parked").unwrap());
        let out = upsert_worker_entry(Some(FLEET), &new_worker("parked")).unwrap();
        let table: toml::Table = toml::from_str(&out).unwrap();
        let workers = table["workers"].as_array().unwrap();
        assert_eq!(workers.len(), 2);
        assert!(
            workers[0].get("tools").is_some(),
            "other workers keep all fields"
        );
        assert_eq!(workers[1]["host"].as_str(), Some("10.0.0.9"));
        assert_eq!(
            workers[1]["enabled"].as_bool(),
            Some(false),
            "re-init must not re-enable a parked worker"
        );
    }

    #[test]
    fn upsert_worker_entry_preserves_named_tools_and_os_when_reinitializing() {
        let _guard = test_guard!();
        let original = r#"
[[workers]]
id = "mac-builder"
host = "old.example"
os = "darwin"
remote_base = "/Volumes/Build Disk/rch"
max_build_growth_gib = 9
enabled = false
tools = [{ name = "xcode", command = ["/Applications/Xcode Beta.app/Contents/Developer/usr/bin/xcodebuild", "-version"] }]
"#;
        let before: WorkersConfig = toml::from_str(original).unwrap();
        let rewritten = upsert_worker_entry(Some(original), &new_worker("mac-builder")).unwrap();
        let after: WorkersConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(after.workers.len(), 1);
        assert_eq!(after.workers[0].host, "10.0.0.9");
        assert_eq!(after.workers[0].tools, before.workers[0].tools);
        assert_eq!(after.workers[0].os.as_deref(), Some("darwin"));
        assert_eq!(after.workers[0].remote_base, before.workers[0].remote_base);
        assert_eq!(after.workers[0].max_build_growth_gib.unwrap().get(), 9);
        assert!(!after.workers[0].enabled);
    }

    #[test]
    fn serialize_workers_config_roundtrips_only_explicit_max_build_growth_gib() {
        let _guard = test_guard!();
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let prefix = rch_common::types::GROWTH_CAP_TAG_PREFIX;
        let fleet = format!(
            "[[workers]]\nid='limited'\nhost='a.example'\ntags=['fast','{prefix}1']\n\
             max_build_growth_gib=12\n\
             [[workers]]\nid='ordinary'\nhost='b.example'\ntags=['{prefix}2']\n"
        );
        std::fs::write(directory.path().join("workers.toml"), fleet).unwrap();
        super::super::helpers::set_test_config_dir_override(Some(directory.path().to_path_buf()));
        let loaded = super::super::helpers::load_workers_from_config();
        super::super::helpers::set_test_config_dir_override(None);
        let rewritten = serialize_workers_config(&loaded.unwrap()).unwrap();
        let after: WorkersConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(after.workers.len(), 2);
        assert_eq!(after.workers[0].max_build_growth_gib.unwrap().get(), 12);
        assert_eq!(after.workers[0].tags, ["fast"]);
        assert!(after.workers[1].max_build_growth_gib.is_none());
        assert!(after.workers[1].tags.is_empty());
    }

    #[test]
    fn upsert_worker_entry_preserves_reserved_os_tags_through_cli_loading() {
        let _guard = test_guard!();
        for os in ["windows", "darwin"] {
            for explicit in ["", "os = 'linux'\n"] {
                let original = format!(
                    "[[workers]]\nid = 'builder'\nhost = 'old.example'\n\
                     tags = ['fast', 'os:{os}']\n{explicit}\
                     tools = [{{ name = 'clang', command = ['clang', '--version'] }}]\n"
                );
                let before: WorkersConfig = toml::from_str(&original).unwrap();
                let rewritten =
                    upsert_worker_entry(Some(&original), &new_worker("builder")).unwrap();
                let after: WorkersConfig = toml::from_str(&rewritten).unwrap();
                assert_eq!(after.workers[0].os.as_deref(), Some(os));
                assert!(after.workers[0].tags.is_empty());
                assert_eq!(after.workers[0].tools, before.workers[0].tools);
                assert!(after.workers[0].enabled);

                let directory = tempfile::tempdir().unwrap();
                std::fs::write(directory.path().join("workers.toml"), &rewritten).unwrap();
                super::super::helpers::set_test_config_dir_override(Some(
                    directory.path().to_path_buf(),
                ));
                let loaded = super::super::helpers::load_workers_from_config();
                super::super::helpers::set_test_config_dir_override(None);
                let loaded = loaded.unwrap();
                assert_eq!(loaded.len(), 1);
                assert_eq!(
                    rch_common::declared_os(&loaded[0].tags).as_deref(),
                    Some(os)
                );
                assert_eq!(loaded[0].tools, before.workers[0].tools);
                assert_eq!(loaded[0].host, "10.0.0.9");
            }
        }
    }

    #[test]
    fn upsert_worker_entry_serializes_new_named_tools_with_the_os_fence() {
        let _guard = test_guard!();
        let mut worker = new_worker("windows-builder");
        worker.tags = vec!["fast".into(), rch_common::os_tag("windows")];
        worker.tools = vec![rch_common::types::WorkerToolProbe {
            name: "clang".into(),
            command: vec![
                "C:/Program Files/LLVM/bin/clang.exe".into(),
                "--version".into(),
            ],
        }];
        for existing in [None, Some(FLEET), Some("workers = []\n")] {
            let rewritten = upsert_worker_entry(existing, &worker).unwrap();
            // The retained FLEET has a historical opaque `probe` field. The
            // initializer preserves it verbatim and parses only its own entry.
            let raw: toml::Value = toml::from_str(&rewritten).unwrap();
            let added = raw["workers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"].as_str() == Some("windows-builder"))
                .unwrap()
                .clone()
                .try_into::<WorkerEntry>()
                .unwrap();
            assert_eq!(added.tools, worker.tools);
            assert_eq!(added.os.as_deref(), Some("windows"));
            assert_eq!(added.tags, ["fast"]);
        }
    }

    #[test]
    fn upsert_worker_entry_adds_to_an_inline_workers_array() {
        let _guard = test_guard!();
        let inline = "workers = [{ id = \"a\", host = \"h\", user = \"u\", identity_file = \"~/.ssh/k\", total_slots = 2 }]\n";
        let out = upsert_worker_entry(Some(inline), &new_worker("b")).unwrap();
        let table: toml::Table = toml::from_str(&out).expect("result must parse");
        let ids: Vec<&str> = table["workers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["a", "b"]);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomically_creates_the_target_of_a_dangling_symlink() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dotfiles")).unwrap();
        let link = dir.path().join("workers.toml");
        std::os::unix::fs::symlink("dotfiles/workers.toml", &link).unwrap();

        write_file_atomically(&link, "new").unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("dotfiles/workers.toml")).unwrap(),
            "new"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomically_writes_through_a_symlink_and_keeps_the_mode() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        std::fs::write(&real, "old").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("workers.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        write_file_atomically(&link, "new").unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new");
        assert_eq!(
            std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            2,
            "temp file left behind"
        );
    }

    /// A workers.toml that does not parse must stop the write, not be
    /// replaced by a file holding only the new worker.
    #[test]
    fn upsert_worker_entry_refuses_unparseable_file() {
        let _guard = test_guard!();
        let broken = "[[workers]]\nid = \"a\"\nhost = \n";
        assert!(upsert_worker_entry(Some(broken), &new_worker("b")).is_err());
        assert!(upsert_worker_entry(None, &new_worker("b")).is_ok());
    }

    #[test]
    fn serialize_workers_config_escapes_toml_strings() {
        let _guard = test_guard!();
        let attempted_injection = "worker.example\"\n[[workers]]\nid = \"injected";
        let workers = vec![WorkerConfig {
            id: WorkerId::new("safe-worker"),
            host: attempted_injection.to_string(),
            user: "ubuntu\"admin".to_string(),
            identity_file: "/tmp/key path/with\\slash\"and-quote".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust\"fast".to_string(), "gpu\nprod".to_string()],
            remote_base: Some("/Volumes/Build Disk/rch".into()),
            tools: vec![rch_common::types::WorkerToolProbe {
                name: "clang".into(),
                command: vec![
                    "/opt/tool's bin/clang".into(),
                    "--version".into(),
                    attempted_injection.into(),
                ],
            }],
        }];

        let rendered = serialize_workers_config(&workers).expect("serialize workers config");
        let parsed: WorkersConfig =
            toml::from_str(&rendered).expect("serialized workers config must parse");

        assert_eq!(parsed.workers.len(), 1);
        assert_eq!(parsed.workers[0].id, "safe-worker");
        assert_eq!(parsed.workers[0].host, attempted_injection);
        assert_eq!(parsed.workers[0].remote_base, workers[0].remote_base);
        assert_eq!(parsed.workers[0].user, "ubuntu\"admin");
        assert_eq!(
            parsed.workers[0].identity_file,
            "/tmp/key path/with\\slash\"and-quote"
        );
        assert_eq!(
            parsed.workers[0].tags,
            vec!["rust\"fast".to_string(), "gpu\nprod".to_string()]
        );
        assert_eq!(parsed.workers[0].tools, workers[0].tools);
    }

    #[test]
    fn serialize_workers_config_omits_empty_tools_and_absent_os() {
        let _guard = test_guard!();
        let rendered = serialize_workers_config(&[new_worker("ordinary")]).unwrap();
        let raw: toml::Value = toml::from_str(&rendered).unwrap();
        assert!(raw["workers"][0].get("tools").is_none());
        assert!(raw["workers"][0].get("os").is_none());
        assert!(raw["workers"][0].get("max_build_growth_gib").is_none());
        let parsed: WorkersConfig = toml::from_str(&rendered).unwrap();
        assert!(parsed.workers[0].tools.is_empty());
        assert!(parsed.workers[0].os.is_none());
    }
}
