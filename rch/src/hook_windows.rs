//! Windows/non-Unix stub hook implementation.
//!
//! RCH's daemon communication currently uses Unix domain sockets. On non-Unix
//! platforms the passive hook remains fail-open. Explicit `rch exec` is
//! different: an unsupported transport cannot waive remote-only or no-fallback
//! policy and silently start a local build.

use crate::error::PlatformError;
pub(crate) use rch_common::hook_decision::{
    ConfigLocalPolicy, command_local_policy, config_local_policy,
};
use rch_common::{
    CommandPriority, CommandTimingBreakdown, CompilationKind, RequiredRuntime, SelectionResponse,
    ToolchainInfo, WorkerId,
};
use std::io::{Read, Write};
use std::path::PathBuf;

// The pure command-parsing / project-identity helpers are platform-neutral
// and are shared verbatim with the Unix hook (bd-86oa1): one implementation,
// included by path into both backends so they can never drift.
#[path = "hook/command_parsing.rs"]
mod command_parsing;

pub(crate) use command_parsing::{
    ChainDirectory, PreviewCommand, cargo_job_count_for_command, cargo_scheduling_prefix,
    estimate_cores_for_command, exec_requires_remote, extract_project_name,
    extract_project_name_with_policy, job_estimate_is_default, lease_command_fingerprint,
    local_fallback_forbidden, preferred_workers, project_topology_local_reason,
    role_requires_remote, shell_operator_refusal,
};

// The Unix hook's exit-code contract (hook.rs). `rch` lists these codes on
// every platform, and a Unix test pins their values.
pub(crate) const EXIT_TEST_FAILURES: i32 = 101;
pub(crate) const EXIT_ARTIFACT_TRANSFER_FAILED: i32 = 102;
pub(crate) const EXIT_REMOTE_REQUIRED_REFUSED: i32 = 103;
pub(crate) const EXIT_RESOURCE_REFUSED: i32 = 120;

/// Install the fail-open hook-mode panic handler.
///
/// On Unix this prevents a panic in classify/serde/cache from surfacing as a
/// non-zero exit (which Claude Code would interpret as "deny"). The non-Unix
/// stub always allows, so there is nothing to install — the no-op exists so
/// `main` keeps a single call shape on every platform.
pub(crate) fn install_hook_mode_panic_handler() {}

/// Match the synchronous frontend's passive non-Unix policy before creating
/// the CLI runtime. Ordinary CLI and completion invocations continue normally.
pub(crate) fn try_fast_passthrough() -> bool {
    use std::io::IsTerminal;
    if std::env::args_os().len() != 1
        || std::env::var_os("COMPLETE").is_some()
        || std::io::stdin().is_terminal()
    {
        return false;
    }
    let mut input = String::new();
    let _ = std::io::stdin()
        .take(rch_common::hook_decision::HOOK_INPUT_LIMIT)
        .read_to_string(&mut input);
    true
}

/// Run the PreToolUse hook.
///
/// On non-Unix platforms, RCH currently cannot talk to `rchd` (Unix sockets),
/// so we always allow the command (empty stdout).
pub async fn run_hook() -> anyhow::Result<()> {
    // Consume stdin to avoid surprising callers that expect input to be read,
    // but always fail-open.
    let mut _buf = String::new();
    let _ = std::io::stdin()
        .take(rch_common::hook_decision::HOOK_INPUT_LIMIT)
        .read_to_string(&mut _buf);
    Ok(())
}

/// The utility client can only confirm a local child exit. Admission and
/// launch failures return through the CLI's normal API error path.
#[derive(serde::Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecResultEnvelope<'a> {
    api_version: &'static str,
    command: &'a str,
    outcome: &'static str,
    location: &'static str,
    fallback_reason: &'a str,
    remote_exit_code: i32,
    duration_ms: u64,
}

/// Execute locally only when the caller and configuration permit it.
///
/// Non-Unix clients do not support daemon-based offloading. Every refusal below
/// precedes local shell creation; this does not change the passive hook policy.
pub async fn run_exec(
    base: Option<String>,
    dependency_bases: Vec<String>,
    clean_overlay: bool,
    overlay_paths: Vec<PathBuf>,
    no_overlay: bool,
    source_content_receipt: bool,
    sync_only: bool,
    job: bool,
    result_dirs: Vec<PathBuf>,
    result_digests: Vec<PathBuf>,
    result_dest: Option<PathBuf>,
    fresh_result_dirs: bool,
    required_tools: Vec<String>,
    exact_worker: Option<WorkerId>,
    caller_requires_remote: bool,
    command_parts: Vec<String>,
    out_ctx: &crate::ui::context::OutputContext,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    if !result_digests.is_empty() {
        anyhow::bail!("--result-digest requires guarded publication through a Unix dispatcher");
    }
    if sync_only {
        anyhow::bail!(
            "--sync-only requires source admission and upload through the Unix daemon transport; no local command was started"
        );
    }
    if exact_worker.is_some() {
        anyhow::bail!("--worker remote admission requires the Unix daemon transport");
    }
    if caller_requires_remote {
        anyhow::bail!(
            "--require-remote: remote execution requires the Unix daemon transport; no local command was started"
        );
    }
    if exec_policy_env("RCH_CARGO_JSON_STDOUT")?
        .as_deref()
        .is_some_and(rch_common::hook_decision::env_flag_enabled)
    {
        anyhow::bail!(
            "RCH_CARGO_JSON_STDOUT requires verified Cargo output delivery through the Unix client; no local command was started"
        );
    }
    if clean_overlay
        || base.is_some()
        || !dependency_bases.is_empty()
        || !overlay_paths.is_empty()
        || no_overlay
    {
        anyhow::bail!("clean-overlay remote execution is not supported on non-Unix clients");
    }
    if source_content_receipt {
        anyhow::bail!("source-content receipts require the Unix rsync transport");
    }
    // Job admission (bd-bu3fb) and declared result dirs (bd-p0yoo) ride the
    // Unix rsync/daemon transport; keep the refusal explicit rather than
    // silently running the job locally with different semantics.
    if fresh_result_dirs {
        anyhow::bail!(
            "--fresh-result-dirs requires guarded preparation on a Linux worker through the Unix daemon transport"
        );
    }
    if job {
        anyhow::bail!("--job remote admission requires the Unix daemon transport");
    }
    if !result_dirs.is_empty() {
        anyhow::bail!("--result-dir requires the Unix rsync transport");
    }
    if result_dest.is_some() {
        anyhow::bail!("--result-dest requires guarded publication through the Unix transport");
    }
    if !required_tools.is_empty() {
        anyhow::bail!("--require-tool requires the Unix daemon transport");
    }
    let command = command_parts.join(" ");
    if command.is_empty() {
        anyhow::bail!("No command provided to exec");
    }

    let require_remote = exec_policy_env("RCH_REQUIRE_REMOTE")?;
    let force_remote = exec_policy_env("RCH_FORCE_REMOTE")?;
    // Loading configuration is mandatory here. A parse/read failure cannot
    // establish that a configured no-local-fallback policy permits execution.
    let config = crate::config::load_config()?;
    let reason = rch_common::exec_policy::unavailable_remote_fallback(
        &command,
        &config,
        require_remote.as_deref(),
        force_remote.as_deref(),
    )
    .map_err(|reason| {
        anyhow::anyhow!(
            "{reason}: remote execution requires the Unix daemon transport; no local command was started"
        )
    })?;
    let _ = writeln!(
        std::io::stderr().lock(),
        "[RCH] local ({reason}; Unix daemon transport unavailable)"
    );

    let mut child = std::process::Command::new("cmd"); // ubs:ignore — explicit local execution permitted by the policy above.
    child.arg("/C").arg(&command);
    if out_ctx.is_json() {
        child.stdout(std::io::stderr());
    }
    let code = child.status()?.code().unwrap_or(1);
    if out_ctx.is_json() {
        let receipt = ExecResultEnvelope {
            api_version: "1.0",
            command: &command,
            outcome: "completed",
            location: "local",
            fallback_reason: reason,
            // Both client profiles use this wire name for the payload status.
            remote_exit_code: code,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        if let Err(error) = out_ctx.json_compact(&receipt) {
            // Never append an API error to a partial result or lose a failing exit.
            let _ = writeln!(
                std::io::stderr().lock(),
                "[RCH] execution result output failed: {error}"
            );
            std::process::exit(if code == 0 { 1 } else { code });
        }
    }
    std::process::exit(code);
}

fn exec_policy_env(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{name} is not valid Unicode; execution policy is unknown")
        }
    }
}

/// Query the daemon for a worker.
///
/// On non-Unix platforms this returns an error, which upstream treats as
/// "daemon unreachable" and fails open to local execution.
pub(crate) async fn query_daemon(
    _socket_path: &str,
    _project: &str,
    _cores: u32,
    _disk_headroom_gib: u32,
    _command: &str,
    _toolchain: Option<&ToolchainInfo>,
    _required_runtime: RequiredRuntime,
    _command_priority: CommandPriority,
    _classification_duration_us: Option<u64>,
    _hook_pid: Option<u32>,
    _local_wrapper_id: Option<&str>,
    _wait_for_worker: bool,
    _preferred_workers: &[WorkerId],
    _job_mode: bool,
    _required_tools: &[String],
    _source_topology: Option<&rch_common::SourceTopology>,
    _isolated_source: bool,
) -> anyhow::Result<SelectionResponse> {
    Err(PlatformError::UnixSocketUnsupported)?
}

/// Query the versioned read-only admission-preview route.
pub(crate) async fn query_admission_preview(
    _socket_path: &str,
    _request: &rch_common::admission_preview::PreviewRequest,
) -> anyhow::Result<rch_common::admission_preview::PreviewResponse> {
    Err(PlatformError::UnixSocketUnsupported)?
}

/// Ask which worker a build would get without reserving anything.
///
/// On non-Unix platforms this returns an error, like [`query_daemon`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn query_daemon_dry_run_excluding(
    _socket_path: &str,
    _project: &str,
    _cores: u32,
    _disk_headroom_gib: u32,
    _command: &str,
    _toolchain: Option<&ToolchainInfo>,
    _required_runtime: RequiredRuntime,
    _preferred_workers: &[WorkerId],
    _source_topology: Option<&rch_common::SourceTopology>,
    _isolated_source: bool,
    _excluded_workers: &[WorkerId],
) -> anyhow::Result<SelectionResponse> {
    Err(PlatformError::UnixSocketUnsupported)?
}

pub(crate) async fn probe_worker_live_checkout(
    _worker: &rch_common::SelectedWorker,
    _remote_path: &str,
    _transfer: &rch_common::TransferConfig,
) -> Option<String> {
    None
}

/// Release reserved slots on a worker.
///
/// On non-Unix platforms this is a no-op.
pub(crate) async fn release_worker(
    _socket_path: &str,
    _worker_id: &WorkerId,
    _slots: u32,
    _build_id: Option<u64>,
    _exit_code: Option<i32>,
    _duration_ms: Option<u64>,
    _transfer: Option<rch_common::ReleaseTransferCounts>,
    _timing: Option<&CommandTimingBreakdown>,
    _local_wrapper_id: Option<&str>,
) -> anyhow::Result<()> {
    Ok(())
}

/// Map a classification kind to required runtime.
pub(crate) fn required_runtime_for_kind(kind: Option<CompilationKind>) -> RequiredRuntime {
    match kind {
        Some(k) => match k {
            CompilationKind::CargoBuild
            | CompilationKind::CargoTest
            | CompilationKind::CargoCheck
            | CompilationKind::CargoClippy
            | CompilationKind::CargoDoc
            | CompilationKind::CargoNextest
            | CompilationKind::CargoBench
            | CompilationKind::Rustc => RequiredRuntime::Rust,

            // Mirror the Unix hook (hook.rs): a zig cross-build needs its own
            // runtime gate so selection requires `has_zig()` (cargo-zigbuild +
            // zig). `RequiredRuntime::Rust` alone would admit a worker that
            // fails with `error: no such command: 'zigbuild'`.
            CompilationKind::CargoZigbuild => RequiredRuntime::Zig,

            CompilationKind::BunTest | CompilationKind::BunTypecheck => RequiredRuntime::Bun,

            // Mirror the Unix hook (hook.rs): a nix build must carry the Nix
            // runtime so worker selection gates it to a nix-capable worker via
            // `has_nix()`. Without this, a nix build offloaded from a Windows
            // client fell through to `None` and could be dispatched to a
            // non-nix worker (where it would fail) instead of being gated.
            CompilationKind::NixBuild => RequiredRuntime::Nix,

            // Go builds/tests/vets must carry the Go runtime so worker selection
            // gates them to a go-capable worker via `has_go()`. Falling through to
            // the `_ => None` catch-all would disable capability gating entirely and
            // dispatch `go build` to a worker with no Go toolchain.
            CompilationKind::GoBuild | CompilationKind::GoTest | CompilationKind::GoVet => {
                RequiredRuntime::Go
            }

            // `tsc` / `npx tsc` run under Node.
            CompilationKind::Tsc => RequiredRuntime::Node,

            _ => RequiredRuntime::None,
        },
        None => RequiredRuntime::None,
    }
}

/// Runtime of a direct `rch exec --job` command, derived as the Unix hook does.
pub(crate) fn required_runtime_for_job(command: &str) -> RequiredRuntime {
    let classification = rch_common::classify_command(command);
    if classification.command_prefix.is_some() {
        return RequiredRuntime::None;
    }
    required_runtime_for_kind(classification.kind)
}

/// The Unix hook's toolchain precedence without clean overlays, which need the
/// Unix transport (no overlay value exists here): an explicit command pin, then
/// the project tree. Non-Rust jobs need no Rust toolchain. A floating channel
/// also carries the release installed here (bd-g4ho1).
pub(crate) async fn resolve_command_toolchain(
    command: &str,
    required_runtime: RequiredRuntime,
    project_root: Option<&std::path::Path>,
    _clean_overlay: Option<&std::convert::Infallible>,
) -> anyhow::Result<Option<ToolchainInfo>> {
    if !required_runtime.needs_rust_toolchain() {
        return Ok(None);
    }
    let toolchain = match rch_common::rustup_toolchain_from_command(command) {
        Ok(Some(name)) => crate::toolchain::parse_channel_string(&name).ok(),
        Ok(None) => project_root.and_then(|root| crate::toolchain::detect_toolchain(root).ok()),
        Err(_) => None,
    };
    Ok(toolchain.map(crate::toolchain::with_local_release))
}

/// What `rch diagnose` reports about the bd-2spi4 speed gate. The gate runs
/// only in the Unix hook, and this client never runs a build locally because
/// of measured history, so `enabled` is always false and `reason` says why.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct SpeedGateDiagnosis {
    pub enabled: bool,
    pub local_slots: u32,
    pub decision: Option<String>,
    pub reason: Option<String>,
    // Read only when `enabled`; never measured here.
    #[serde(skip)]
    pub free_memory_pct: Option<u8>,
    #[serde(skip)]
    pub min_free_memory_pct: u8,
}

pub(crate) fn diagnose_speed_gate(
    config: &rch_common::RchConfig,
    _project: &str,
    _kind: Option<CompilationKind>,
) -> SpeedGateDiagnosis {
    SpeedGateDiagnosis {
        enabled: false,
        local_slots: config.compilation.local_slots,
        decision: None,
        reason: Some("the speed gate runs only in the Unix hook".to_string()),
        free_memory_pct: None,
        min_free_memory_pct: 0,
    }
}

/// The incident ledger as `[remediation.incident_ledger]` configures it, or
/// the defaults when config cannot load. Same as the Unix hook.
pub(crate) fn configured_incident_ledger() -> rch_common::IncidentLedger {
    let config = crate::config::load_config()
        .map(|config| rch_common::IncidentLedgerConfig::from(&config.remediation.incident_ledger))
        .unwrap_or_default();
    rch_common::IncidentLedger::new(config)
}

/// Worker setup changes take the Unix transport's source-authority lock, so
/// nothing runs from this client.
pub(crate) async fn run_owned_worker_topology_command(
    _worker: &rch_common::WorkerConfig,
    _canonical_root: &std::path::Path,
    _alias_root: &std::path::Path,
    _command: &str,
) -> anyhow::Result<std::process::Output> {
    anyhow::bail!("worker topology changes need the Unix SSH transport; nothing was changed")
}

/// Worker SSH probes need the Unix transport. `rch doctor` gets an explicit
/// unprobeable outcome instead.
pub(crate) mod ssh {
    /// The Unix hook's mirror-ownership outcomes, so `rch doctor` renders
    /// every client's report alike. Only `Unprobeable` is produced here.
    #[allow(dead_code)]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum MirrorOwnershipProbe {
        Skipped { reason: &'static str },
        Healthy,
        Drift { count: u64 },
        BoundedPartial { count: u64, scanned: u64 },
        CheckUnavailable,
        Unprobeable(String),
    }

    pub(crate) async fn probe_worker_mirror_ownership(
        _worker: &rch_common::WorkerConfig,
        _canonical_root: &std::path::Path,
    ) -> MirrorOwnershipProbe {
        MirrorOwnershipProbe::Unprobeable(
            "mirror ownership probes need the Unix SSH transport".to_string(),
        )
    }
}
