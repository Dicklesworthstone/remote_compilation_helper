//! Remote Compilation Helper - PreToolUse Hook CLI
//!
//! This is the main entry point for the RCH hook that integrates with
//! Claude Code's PreToolUse hook system. It intercepts compilation commands
//! and routes them to remote workers for execution.

#![forbid(unsafe_code)]

pub mod agent;
mod cache;
mod cache_gc;
// The Windows client offloads nothing, so it has nothing to record.
#[cfg_attr(not(unix), allow(dead_code))]
mod command_ledger;
mod commands;
mod completions;
mod config;
mod config_error;
mod doctor;
mod doctor_webhooks;
pub mod error;
pub mod fleet;
#[cfg_attr(not(unix), path = "hook_windows.rs")]
mod hook;
pub mod local_builds;
mod self_healing_overrides;
mod source_topology_probe;
pub mod state;
mod status_display;
mod status_types;
mod toolchain;
#[cfg_attr(not(unix), path = "transfer_stub.rs")]
mod transfer;
pub mod tui;
pub mod ui;
mod update;
mod worker_toolchains;

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use clap_complete::CompleteEnv;
use rch_common::{ApiError, ApiResponse, ErrorCode, LogConfig};
use schemars::generate::SchemaSettings;
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use ui::{ColorChoice, OutputConfig, OutputContext, OutputFormat};

fn parse_exec_worker(value: &str) -> std::result::Result<rch_common::WorkerId, String> {
    if value.is_empty()
        || value.contains(',')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "--worker requires one nonempty worker ID, without whitespace or commas".into(),
        );
    }
    Ok(rch_common::WorkerId::new(value))
}

fn parse_required_tool(value: &str) -> std::result::Result<String, String> {
    rch_common::tool_requirement::validate(value)?;
    Ok(value.to_owned())
}

fn parse_worker_disable_duration(value: &str) -> std::result::Result<u64, String> {
    let (amount, multiplier) = match value.as_bytes().last() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 60 * 60),
        Some(b'd') => (&value[..value.len() - 1], 24 * 60 * 60),
        _ => (value, 1),
    };
    let seconds = (!amount.is_empty() && amount.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| amount.parse::<u64>().ok())
        .flatten()
        .and_then(|amount| amount.checked_mul(multiplier))
        .filter(|seconds| *seconds > 0 && seconds.checked_mul(1000).is_some());
    seconds.ok_or_else(|| {
        "--for requires a positive whole duration, such as 30m, 2h, or 1d (bare numbers are seconds)"
            .to_string()
    })
}

fn parse_worker_probe_free_gib(value: &str) -> std::result::Result<f64, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or_else(|| "--min-free-gib requires a finite positive number".to_owned())
}

#[cfg(test)]
mod exact_runtime_cli_tests;

#[derive(Parser)]
#[command(name = "rch")]
#[command(
    author,
    version = rch_common::build_version_value_static(),
    about = "Remote Compilation Helper - transparent compilation offloading",
    long_about = "Remote Compilation Helper (RCH) transparently offloads compilation commands \
                  to remote workers. When invoked without a subcommand, RCH runs as a Claude Code \
                  PreToolUse hook, intercepting build commands and routing them to faster remote machines.",
    after_help = r#"EXAMPLES:
    # Quick start - install hook and start daemon
    rch hook install && rch daemon start

    # Check system status
    rch status --workers --jobs

    # Probe worker connectivity
    rch workers probe --all

    # Show where config values come from
    rch config show --sources

    # Test hook with a sample cargo build
    rch hook test

    # Generate shell completions
    rch completions bash > ~/.local/share/bash-completion/completions/rch

HOOK MODE:
    When invoked without arguments, RCH acts as a PreToolUse hook for Claude Code.
    It reads JSON from stdin, decides whether to intercept the command, and writes
    JSON to stdout. This is automatic when installed via 'rch hook install'.

ENVIRONMENT VARIABLES:
    RCH_ENABLED           Set false to turn RCH off (commands run locally)
    RCH_LOG_LEVEL         Logging level: trace, debug, info, warn, error, off
    RCH_LOG_FORMAT        Log format: pretty, json, compact
    RCH_SOCKET_PATH       Path to daemon Unix socket
    RCH_DAEMON_TIMEOUT_MS Daemon socket connect/read timeout in ms, 100-600000 (default: 5000)
    RCH_SSH_SERVER_ALIVE_INTERVAL_SECS  SSH keepalive interval (ServerAliveInterval)
    RCH_SSH_CONTROL_PERSIST_SECS        Also share the daemon's SSH connection, idle seconds (0: share none)
    RCH_COMPRESSION_LEVEL Compression level 1-22 (default: 3)
    RCH_SYNC_TIMEOUT_MS   Per-attempt source-sync timeout (default: payload-aware)
    RCH_REMOTE_TEST_THREADS Test-runner default: slots, off, or a positive count
    RCH_ENV_ALLOWLIST     Comma-separated env vars to forward (e.g., RUSTFLAGS,CARGO_TARGET_DIR)
    RCH_MIN_LOCAL_TIME_MS Minimum local runtime estimate required before offload
    RCH_REMOTE_SPEEDUP_THRESHOLD Minimum predicted remote speedup ratio before offload
    RCH_VISIBILITY        Hook output visibility: none, summary, verbose
    RCH_VERBOSE           Convenience: sets visibility=verbose when true
    RCH_QUIET             Force visibility=none when true
    RCH_OUTPUT_FORMAT     Machine output format: json, toon (implies --json)
    TOON_DEFAULT_FORMAT   Default machine format when --json is set (json/toon)
    RCH_MOCK_SSH          Enable mock SSH for testing (set to 1)

CONFIG PRECEDENCE (highest to lowest):
    1. Command-line arguments
    2. Environment variables
    3. Project config (.rch/config.toml)
    4. User config (~/.config/rch/config.toml)
    5. Built-in defaults
    (RCH_PROFILE and .env / .rch.env files are not read.)

For more information, see: https://github.com/Dicklesworthstone/remote_compilation_helper"#
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress non-error output
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Output as JSON for machine parsing
    #[arg(short = 'j', long, global = true, alias = "jason", alias = "jsno")]
    json: bool,

    /// Machine output format: json or toon
    #[arg(
        short = 'F',
        long,
        global = true,
        value_name = "format",
        env = "RCH_OUTPUT_FORMAT",
        value_parser = ["json", "toon"]
    )]
    format: Option<String>,

    /// Color output mode: auto, always, never
    #[arg(long, global = true, default_value = "auto")]
    color: String,

    /// Disable ANSI color output
    #[arg(long, global = true)]
    no_color: bool,

    /// Disable all self-healing behaviors for this invocation.
    ///
    /// Equivalent to setting `RCH_NO_SELF_HEALING=1` for this single
    /// invocation. Highest priority in the override chain
    /// (CLI > env > config > defaults). br-4zf3p.
    #[arg(long, global = true)]
    no_self_healing: bool,

    /// Disable hook-side daemon auto-start for this invocation.
    ///
    /// Sets self_healing.hook_starts_daemon=false just for this run.
    /// Useful when manually controlling daemon lifecycle. br-4zf3p.
    #[arg(long, global = true)]
    no_hook_auto_start: bool,

    /// Agent mega-command with quick_ref, recommended commands, and health probes
    #[arg(long, global = true)]
    robot_triage: bool,

    /// Emit JSON Schema for command output format
    ///
    /// When specified with a command, outputs the JSON Schema for that command's
    /// JSON output format. Use to validate output or understand structure programmatically.
    ///
    /// Examples:
    ///   rch --schema config lint    # Schema for 'config lint' output
    ///   rch --schema workers list   # Schema for 'workers list' output
    ///   rch --schema daemon status  # Schema for 'daemon status' output
    #[arg(long, global = true)]
    schema: bool,

    /// Emit help text as JSON for machine parsing
    ///
    /// Outputs the CLI structure as JSON, including all subcommands, arguments,
    /// and descriptions. Useful for agents to discover available functionality.
    ///
    /// Examples:
    ///   rch --help-json             # Full CLI structure as JSON
    ///   rch --help-json workers     # Workers subcommand structure
    #[arg(long, global = true)]
    help_json: bool,

    /// List all RCH capabilities for machine discovery
    ///
    /// Outputs a JSON object describing all RCH features, supported runtimes,
    /// and available commands. Enables agents to discover functionality
    /// without parsing human-readable help text.
    ///
    /// Example output includes:
    ///   - version and build info
    ///   - supported runtimes (rust, bun, node)
    ///   - available subcommands with brief descriptions
    ///   - feature flags and their status
    #[arg(long, global = true)]
    capabilities: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Interactive first-time setup wizard
    #[command(
        alias = "setup",
        after_help = r#"EXAMPLES:
    rch init              # Start interactive setup wizard
    rch setup             # Same as 'rch init' (alias)
    rch init --yes        # Accept all defaults without prompting
    rch init --skip-test  # Skip the test compilation step

The wizard will guide you through:
  1. Detecting potential workers from SSH config
  2. Selecting which hosts to use as workers
  3. Probing hosts for connectivity
  4. Deploying rch-wkr binary to workers
  5. Synchronizing Rust toolchain
  6. Starting the daemon
  7. Installing the Claude Code hook
  8. Running a test compilation

For more control, use the individual commands:
  rch workers discover --add
  rch workers setup --all
  rch daemon start
  rch hook install"#
    )]
    Init {
        /// Accept all defaults without prompting
        #[arg(long, short = 'y')]
        yes: bool,
        /// Skip the test compilation step
        #[arg(long)]
        skip_test: bool,
    },

    /// Start, stop, and manage the local RCH daemon
    #[command(after_help = r#"EXAMPLES:
    rch daemon start      # Start the daemon in background
    rch daemon status     # Check if daemon is running
    rch daemon logs -n 100  # View last 100 log lines
    rch daemon restart    # Restart after config changes"#)]
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },

    /// Manage remote compilation workers
    #[command(after_help = r#"EXAMPLES:
    rch workers list          # Show all configured workers
    rch workers probe --all   # Test connectivity to all workers
    rch workers probe css     # Probe specific worker
    rch workers policy css    # Inspect tracked execution and source placement
    rch workers benchmark     # Run speed tests on all workers
    rch workers drain css     # Stop sending jobs to worker
    rch workers enable css    # Resume sending jobs to worker
    rch workers disable css   # Take worker offline

WORKER STATES:
    HEALTHY    Normal operation - accepting and running jobs
    DRAINING   Not accepting new jobs, finishing current ones
    DRAINED    Idle after drain completes (no active jobs)
    DISABLED   Completely offline, skipped by job assignment

STATE TRANSITIONS:
    drain:   HEALTHY -> DRAINING -> DRAINED (automatic when jobs finish)
    disable: DRAINED -> DISABLED (or use --drain flag from any state)
    enable:  DRAINING/DRAINED/DISABLED -> HEALTHY

Use 'drain' to gracefully stop a worker before maintenance.
Use 'enable' to bring a drained/disabled worker back online.
Use 'disable' to mark a worker as unavailable (optionally with --reason)."#)]
    Workers {
        #[command(subcommand)]
        action: WorkersAction,
    },

    /// Show system status overview
    #[command(after_help = r#"EXAMPLES:
    rch status                  # Quick overview
    rch status --workers        # Include worker details
    rch status --jobs           # Show active compilations
    rch status --workers --jobs # Full status report"#)]
    Status {
        /// Show worker details
        #[arg(short = 'w', long)]
        workers: bool,

        /// Show active jobs
        #[arg(short = 'J', long)]
        jobs: bool,

        /// Show the fleet-wide desired/live worker grouping, dominant problem
        /// class, and absence alerts (workers absent from eligibility too long)
        #[arg(long)]
        fleet: bool,

        /// Show the operator-facing remediation view: compact status bands
        /// (desired/live fleet, admissibility, proof queue, jobs, disk pressure,
        /// telemetry freshness, recent incidents) tagged operator-action /
        /// self-healing / normal fail-open.
        #[arg(long)]
        remediation: bool,
    },

    /// Quick health check - is RCH working?
    ///
    /// Single command to answer: "Is RCH working right now?"
    /// Exit codes: 0=ready, 1=degraded (partial), 2=not ready.
    #[command(after_help = r#"EXAMPLES:
    rch check               # Quick status check
    rch check --verbose     # Detailed health report
    rch check --json        # Machine-readable output

EXIT CODES:
    0   Ready - daemon running, hook installed, all workers healthy
    1   Degraded - daemon running, some workers unreachable
    2   Not ready - daemon/hook missing or fatal issues

USAGE:
    # CI/CD health gate
    rch check || exit 1

    # Monitoring integration
    rch check --json | jq '.data.status'

    # Quick troubleshooting
    rch check --verbose"#)]
    Check,

    /// Inspect, follow, cancel or retrieve an existing durable job (never replay it)
    ///
    /// Without a subcommand: every job that is not settled, and the settled
    /// jobs of the last 24 hours, without their recovery data.
    Jobs {
        /// List every job ever kept, with its recovery data (can be hundreds of megabytes)
        #[arg(long)]
        all: bool,

        #[command(subcommand)]
        action: Option<commands::jobs::JobsAction>,
    },

    /// Show build queue - active and waiting compilations
    #[command(after_help = r#"EXAMPLES:
    rch queue                 # Show active builds and queue
    rch queue --watch         # Watch queue in real-time (updates every second)
    rch queue --json          # Output as JSON for scripting

The queue shows:
  - Currently running builds with worker, elapsed time
  - Queued builds waiting for workers
  - Worker availability summary"#)]
    Queue {
        /// Watch mode - continuously update (1s interval)
        #[arg(long, short = 'w')]
        watch: bool,

        /// Follow mode - stream build events as they happen (like tail -f)
        #[arg(long, short = 'f')]
        follow: bool,
    },

    /// Cancel active builds
    #[command(after_help = r#"EXAMPLES:
    rch cancel 42             # Cancel build with ID 42
    rch cancel --all          # Cancel all active builds (with confirmation)
    rch cancel --all --yes    # Cancel all without confirmation
    rch cancel 42 --force     # Force kill (SIGKILL instead of SIGTERM)

Graceful cancellation sends SIGTERM to the build process, allowing it
to clean up. Use --force to immediately terminate with SIGKILL."#)]
    Cancel {
        /// Build ID to cancel (use 'rch queue' to see active builds)
        build_id: Option<u64>,

        /// Cancel all active builds
        #[arg(short = 'a', long)]
        all: bool,

        /// Force termination (SIGKILL instead of SIGTERM)
        #[arg(long, short = 'f')]
        force: bool,

        /// Skip confirmation prompt for --all
        #[arg(long, short = 'y')]
        yes: bool,

        /// Preview what would be cancelled without actually cancelling
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Inspect repo convergence status, preview scoped actions, or authorize targeted repair
    #[command(after_help = r#"EXAMPLES:
    rch convergence status                 # Fleet repo convergence status
    rch convergence status --worker css    # Single-worker convergence status
    rch convergence dry-run css            # Read-only preview of scoped candidates (zero writes)
    rch convergence repair css             # Authorized repair + independent observation refresh
    rch convergence status --json          # Machine-readable JSON envelope

Distinct from 'rch sync --force' (which invalidates RCH-managed worker caches under
transfer.remote_base). Repair revalidates worker identity, admission, active build
ownership, and path allowlists before mutating any state."#)]
    Convergence {
        #[command(subcommand)]
        action: commands::convergence::ConvergenceAction,
    },

    /// Force-resync stale worker caches for a project's path-dependency closure
    #[command(after_help = r#"EXAMPLES:
    rch sync --project .                 # Preview: what force-resync would invalidate
    rch sync --force --worker css        # Invalidate css's RCH cache + trigger resync
    rch sync --force --all               # Force-resync every configured worker
    rch sync --force --all --dry-run     # Preview the apply plan, take no action
    rch sync --force --worker css --json # Machine-readable report

Force-resync invalidates the RCH-managed worker cache (under transfer.remote_base)
for the target project and its path-dependency closure, then triggers a daemon
convergence repair so the closure re-syncs on the next build. It NEVER deletes
anything outside the RCH-managed base: canonical source mirrors are refused, not
wiped. Without --force (or with --dry-run) it only previews the plan."#)]
    Sync {
        /// Apply the destructive cache invalidation (without this, preview only)
        #[arg(long)]
        force: bool,

        /// Target a specific worker by id
        #[arg(long, short = 'w')]
        worker: Option<String>,

        /// Apply to all configured workers
        #[arg(long, short = 'a')]
        all: bool,

        /// Project whose closure to force-resync (defaults to current directory)
        #[arg(long, short = 'p')]
        project: Option<PathBuf>,

        /// Preview the plan without taking any destructive action
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// View and manage RCH configuration
    #[command(after_help = r#"EXAMPLES:
    rch config show           # Display effective config
    rch config show --sources # Show where each value comes from
    rch config init           # Create project .rch/config.toml
    rch config validate       # Check for config errors
    rch config set log_level debug  # Update a setting
    rch config export --format=env  # Export as .env format"#)]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Manage project caches on remote workers (br-4zm6u)
    ///
    /// Cache management without running a build. Useful for pre-warming
    /// workers ahead of an interactive session so the first compilation
    /// in that session uses an already-synced remote tree.
    #[command(after_help = r#"EXAMPLES:
    rch cache warm                                # Warm cache on all healthy workers
    rch cache warm --workers css                  # Warm cache on specific worker
    rch cache warm --workers css --workers vmi1   # Warm cache on multiple workers
    rch cache warm --project /path/to/project     # Warm cache for a non-cwd project
    rch cache warm --json                         # Emit per-worker results as JSON"#)]
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },

    /// Inspect or forget learned disk estimates without restarting the daemon
    ///
    /// PROJECT is the exact project ID shown by `rch queue --json`. Forgetting
    /// estimates affects future admission only; active reservations and worker
    /// disk limits remain in force. A command filter forgets that exact
    /// command, its warm proofs and the samples it added to its shared family,
    /// preserving every other command's family observations.
    #[command(after_help = r#"EXAMPLES:
    rch footprints show franken_engine-5d919732
    rch --json footprints show franken_engine-5d919732 --command 'cargo test -p engine'
    rch footprints forget franken_engine-5d919732 --command 'cargo test -p engine'
    rch footprints forget franken_engine-5d919732"#)]
    Footprints {
        #[command(subcommand)]
        action: commands::footprints::FootprintAction,
    },

    /// Collect stale rch runtime dirs on workers. PREVIEWS BY DEFAULT.
    ///
    /// Scans every root rch itself writes to — the pooled `remote_base`, an
    /// optional pooled `store_base`, any `[remediation.pooled_target]
    /// gc_extra_roots`, any `--root` flags, and the worker temp base resolved
    /// exactly as the code that creates the dirs resolves it — and reports
    /// per-root, per-dir size, idle age and the reason each dir was collected
    /// or kept.
    ///
    /// Four classes are considered: per-job/per-pid `.rch-target-*` dirs,
    /// legacy `rch_target_*` trees, pooled `.rch-target-*-pool-*` stores and
    /// the durable per-worker `rch-cargo-cache-*` caches. Every directory must
    /// be idle past its configured window, with no open descriptors under it
    /// and no live process rooted at it. An unavailable check counts as in use.
    ///
    /// It also lists stale-target GC reservations (`fc-*.claim`) left by a GC
    /// run that died mid-removal; each one fences its tree for every build.
    /// One is released only when it is over 6h old and no process has a cwd,
    /// root, open descriptor or argv at or under its tree.
    ///
    /// Nothing is removed or released without `--apply`. Windows workers
    /// provide inventory only and refuse collection until native ownership
    /// checks are available.
    #[command(after_help = r#"EXAMPLES:
    rch gc                                  # Preview on every worker (default)
    rch gc --workers hz2 --json             # Preview one worker, JSON verdicts
    rch gc --root /mnt/big/rch              # Also scan an extra root
    rch gc --scratch                        # Also preview idle build temp folders
    rch gc --apply                          # Actually collect what the preview showed
    rch gc --apply --workers hz2            # Collect on one worker"#)]
    Gc {
        /// Preview only. This is the DEFAULT; the flag is accepted so existing
        /// scripts and habits keep working.
        #[arg(long, short = 'n', conflicts_with = "apply")]
        dry_run: bool,

        /// Actually remove the dirs the preview would collect.
        #[arg(long)]
        apply: bool,

        /// Preview retained source trees and Linux fresh job outputs.
        /// These trees stay intact even with `--apply`.
        #[arg(long)]
        retained: bool,

        /// Also list build temp folders (`<mirror>/.rch-tmp`) idle for 24 hours.
        /// With `--apply` those are removed too. Entries that are recent, in
        /// use, marked `.sbh-protect` or hold a `.git` always stay.
        #[arg(long)]
        scratch: bool,

        /// Worker IDs to sweep (repeatable). Default: every configured worker.
        #[arg(long, value_name = "WORKER_ID")]
        workers: Vec<String>,

        /// Extra root to scan, in addition to the configured ones (repeatable).
        /// Must be absolute, `..`-free and free of shell metacharacters.
        #[arg(long = "root", value_name = "PATH")]
        roots: Vec<String>,

        /// Total deadline per worker, across every scan root and collection batch.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
        worker_timeout: u64,
    },

    /// Explain why a command would or wouldn't be offloaded
    #[command(after_help = r#"EXAMPLES:
    rch diagnose "cargo build --release"
    rch diagnose cargo build --release
    rch diagnose "bun test"
    rch diagnose "ls -la"
    rch diagnose --dry-run "cargo build"  # Show full pipeline without side effects"#)]
    Diagnose {
        /// Command to analyze (quote or pass as multiple args)
        #[arg(required = true, num_args = 1.., trailing_var_arg = true)]
        command: Vec<String>,
        /// Show full offload pipeline steps without any network side effects
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Inspect recorded actions or explain cache misses and refusals
    ///
    /// Read an action's existing CAS metadata without changing the store,
    /// compare recorded keys or supplied complete breakdowns, or explain a refusal code.
    /// Use `--json` for the machine-readable envelope.
    #[command(after_help = r#"EXAMPLES:
    rch why action <64-hex-action-key> --cas-root /path/to/rabs-state/cas
    rch why miss --prior-key PRIOR --current-key CURRENT --cas-root /path/to/rabs-state/cas
    rch why miss --prior prior.json --current current.json
    cat current.json | rch why miss --prior prior.json --current -
    rch why refusal --outcome first-seen
    rch why refusal --outcome trust-refused"#)]
    Why {
        #[command(subcommand)]
        action: commands::why::WhyAction,
    },

    /// Advise crate-architecture changes priced by measured compiler time
    ///
    /// Read-only: reads `cargo metadata` and Cargo `--timings` reports, then
    /// reports duplicate versions, feature-set splits, rebuild tails and link
    /// time with their evidence, expected saving and evidence limits. Never
    /// edits source or config. Use `--json` for the machine-readable envelope.
    #[command(after_help = r#"EXAMPLES:
    cargo build --timings && rch advise
    rch advise --manifest-path path/to/Cargo.toml
    rch --json advise --timings target/cargo-timings/cargo-timing-<stamp>.html"#)]
    Advise(commands::advise::AdviseArgs),

    /// RABS content-addressed store operator commands
    ///
    /// Operator surface over the RABS CAS engines (plan §173): bounded
    /// JSON/TOON receipts with stable reason codes.
    #[command(after_help = r#"EXAMPLES:
    rch rabs gc plan
    rch rabs gc plan --mode emergency --protect "$object_key"
    rch rabs gc history --limit 20 --json"#)]
    Rabs {
        #[command(subcommand)]
        action: commands::rabs_gc::RabsCommand,
    },
    /// Preflight a command's admission before expensive work
    ///
    /// Read-only and side-effect free: classifies the command, derives the
    /// capabilities a worker must have to run it, and returns a decisive
    /// offload/local/queue/defer recommendation. Use `--json` for the
    /// machine-readable envelope.
    Admit {
        /// Preview the same exact worker constraint as `exec --worker`.
        #[arg(long, value_name = "ID", value_parser = parse_exec_worker)]
        worker: Option<rch_common::WorkerId>,
        /// Forbid local fallback even when the configuration prefers it.
        #[arg(long)]
        require_remote: bool,
        /// Preflight as a job-mode admission (`rch exec --job`) instead of a
        /// compilation: the classifier is bypassed, so a non-compilation
        /// workload preflights as offload-eligible rather than `local`.
        #[arg(long)]
        job: bool,
        /// Verified named tool, or exact node@VERSION / bun@VERSION requirement.
        /// Repeatable. Read-only here — nothing is synced or reserved.
        #[arg(
            long,
            visible_alias = "require-toolchain",
            value_name = "NAME_OR_RUNTIME@VERSION",
            value_parser = parse_required_tool
        )]
        require_tool: Vec<String>,
        /// Command to preflight (quote or pass as multiple args)
        #[arg(required = true, num_args = 1.., trailing_var_arg = true)]
        command: Vec<String>,
    },

    /// Execute a compilation command on a remote worker
    ///
    /// This command is typically invoked by the PreToolUse hook to perform
    /// the actual remote compilation. The hook returns immediately with
    /// `rch exec -- <command>` to avoid timeout issues.
    #[command(after_help = r#"EXAMPLES:
    rch exec -- cargo build --release
    rch exec -- cargo test
    rch exec -- bun test
    rch exec --sync-only -- cargo build --release
    rch exec --base HEAD --clean-overlay --overlay-path src/lib.rs -- cargo test
    rch exec --base HEAD --clean-overlay --no-overlay -- cargo check
    rch exec --job -- sharded_tests/run.sh
    rch exec --job --result-dir fuzz/corpus --result-dir crashes -- ./fuzz_target.sh
    rch exec --job --result-dir reports --result-dest /var/tmp/run-output -- ./verify.sh
    rch exec --job --result-dir reports --fresh-result-dirs -- ./verify.sh
    rch --json exec --job --result-dir reports --result-digest reports/test.json -- ./verify.sh

USAGE:
    This command is primarily used internally by the PreToolUse hook.
    The hook intercepts compilation commands and rewrites them as:
        cargo build --release  →  rch exec -- cargo build --release

    This allows the hook to return immediately (<50ms) while the actual
    compilation runs as a normal command invocation."#)]
    Exec {
        /// Git commit used as the clean source-tree baseline
        #[arg(long, short = 'b', requires = "clean_overlay")]
        base: Option<String>,
        /// Bind a sibling Git repository to a commit (repeatable PATH=REV)
        #[arg(long, requires = "clean_overlay", value_name = "PATH=REV")]
        dependency_base: Vec<String>,
        /// Transfer a clean Git baseline plus only explicit overlay paths
        #[arg(long, requires = "base")]
        clean_overlay: bool,
        /// Repository-relative file or directory to overlay, including tracked deletions (repeatable)
        #[arg(
            long,
            short = 'o',
            requires = "clean_overlay",
            conflicts_with = "no_overlay"
        )]
        overlay_path: Vec<PathBuf>,
        /// Use the clean baseline without any working-tree overlay
        #[arg(long, requires = "clean_overlay", conflicts_with = "overlay_path")]
        no_overlay: bool,
        /// Emit a worker-verified per-root manifest for the exact transferred source bytes
        #[arg(long)]
        source_content_receipt: bool,
        /// Upload the admitted source closure for this build without running it.
        /// Requires a remote worker and reports every synchronized root. No
        /// compiler, test, artifact retrieval, or local fallback is performed.
        #[arg(
            long,
            conflicts_with_all = [
                "job",
                "result_dir",
                "result_dest",
                "fresh_result_dirs",
                "clean_overlay",
                "source_content_receipt",
                "base",
                "dependency_base",
                "overlay_path",
                "no_overlay",
            ]
        )]
        sync_only: bool,
        /// Admit an arbitrary NON-compilation job (sharded tests, fuzzing,
        /// benchmarks, mutation testing). Bypasses ONLY the compilation
        /// classifier: the command rides the normal selection/sync/execute/
        /// heartbeat/release rails. Completed jobs return the program's exit
        /// status, including 102, 103 and 120. Check --json outcome and the
        /// original admission before considering a retry. The PreToolUse
        /// hook never sets this flag.
        // The whole clean-overlay family is listed, not just --clean-overlay:
        // clap stops enforcing `requires = "clean_overlay"` once --job conflicts
        // it away, so `--job --base X --no-overlay` parsed and then died as an
        // internal error (bd-ythy6).
        #[arg(
            long,
            conflicts_with_all = [
                "clean_overlay",
                "source_content_receipt",
                "base",
                "dependency_base",
                "overlay_path",
                "no_overlay",
            ]
        )]
        job: bool,
        /// Repository-relative directory to sync back from the worker after
        /// the job completes — INCLUDING on nonzero exit (crash logs, partial
        /// fuzz corpora, sharded test output). Repeatable; duplicates are
        /// collapsed. Requires --job. A declared directory that is missing or
        /// only partially transferable on the worker fails the invocation
        /// loudly (exit 102) regardless of the job's own exit status. Check
        /// payload_exit_code on collection_error. For pending delivery, use
        /// rch jobs recover with the original wrapper ID.
        #[arg(long, value_name = "DIR", requires = "job")]
        result_dir: Vec<PathBuf>,
        /// Include the publisher's BLAKE3 for an exact file under a declared
        /// result directory in the JSON or TOON receipt. Repeat for up to 64
        /// distinct paths (16 KiB total). Requires remote execution and a
        /// Unix dispatcher. Check result_digests for absent or unavailable
        /// files separately from the program exit and collection outcome.
        #[arg(
            long,
            value_name = "DIR/FILE",
            requires_all = ["job", "result_dir"],
            conflicts_with_all = ["detach", "sync_only", "clean_overlay", "source_content_receipt"]
        )]
        result_digest: Vec<PathBuf>,
        /// Publish declared result directories under this existing absolute
        /// caller-owned directory instead of the working tree. For example,
        /// --result-dir reports writes ROOT/reports. Requires remote execution;
        /// the root's identity is retained for safe interrupted-job recovery.
        #[arg(long, value_name = "ROOT", requires_all = ["job", "result_dir"])]
        result_dest: Option<PathBuf>,
        /// Start each declared result directory empty on the worker, retaining
        /// previous directories beside the source tree. Requires remote execution
        /// on Linux; tracked source files and metadata cannot be result roots.
        #[arg(long, requires_all = ["job", "result_dir"])]
        fresh_result_dirs: bool,
        /// Require a verified named tool or exact node@VERSION / bun@VERSION.
        /// Plain names refer to operator-declared worker tool probes.
        /// Repeatable for compilation or jobs; all requirements must match.
        /// Requires remote execution, with eligibility checked before reservation.
        ///
        /// Runtime versions must be complete MAJOR.MINOR.PATCH identities
        /// (optional prerelease/build suffix), not ranges or aliases. They are
        /// matched against worker-reported capabilities, never named-tool labels.
        /// This does not install runtimes, override version managers, or attest
        /// the executable a job later chooses. Unknown versions admit no worker.
        #[arg(
            long,
            visible_alias = "require-toolchain",
            value_name = "NAME_OR_RUNTIME@VERSION",
            value_parser = parse_required_tool
        )]
        require_tool: Vec<String>,
        /// Execute on this exact worker; overrides environment/project preferences.
        /// Refuses local execution or a different worker when unavailable.
        #[arg(long, value_name = "ID", value_parser = parse_exec_worker)]
        worker: Option<rch_common::WorkerId>,
        /// Run on a remote worker or refuse; never execute this command locally.
        /// The per-invocation form of RCH_REQUIRE_REMOTE=1, and like --worker it
        /// also outranks config that would run the command locally (force_local,
        /// a disabled offload, the execution allowlist). A non-compilation
        /// command is refused (RCH-E301) unless --job admits it to a worker.
        /// In machine output inspect outcome and refusal.disposition. A
        /// transient cause alone never authorizes a retry. See rch --schema exec.
        #[arg(long)]
        require_remote: bool,
        /// Start the build, print its job ID and return. The build goes on when
        /// this command's terminal, session or parent process ends.
        /// `rch jobs attach ID` shows its output and ends with its exit code;
        /// `rch jobs cancel ID` stops it. Implies --require-remote. A command
        /// that is refused before it becomes a job is answered as usual.
        #[arg(long)]
        detach: bool,
        /// The compilation command to execute remotely
        #[arg(required = true, num_args = 1.., trailing_var_arg = true)]
        command: Vec<String>,
    },

    /// Install and manage the Claude Code PreToolUse hook
    #[command(after_help = r#"EXAMPLES:
    rch hook install    # Register RCH as PreToolUse hook
    rch hook uninstall  # Remove the hook
    rch hook test       # Test with a sample 'cargo build' command

The hook intercepts Bash tool calls and transparently offloads
compilation commands to remote workers."#)]
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Detect and manage AI coding agents (Claude Code, Gemini CLI, etc.)
    #[command(after_help = r#"EXAMPLES:
    rch agents list               # Show detected agents
    rch agents list --all         # Include non-installed agents
    rch agents status             # Check hook status for all agents
    rch agents status claude-code # Check specific agent
    rch agents status codex --verify  # Ask Codex which hooks it discovered here
    rch agents install-hook codex --dry-run  # Preview a user registration
    rch agents install-hook gemini --dry-run  # Preview Gemini BeforeTool setup

Codex uses CODEX_HOME or ~/.codex. Review the Bash hook with /hooks in Codex.
Configured status does not establish client discovery or trust.
Only --verify starts a local Codex app-server. It never approves or runs hooks."#)]
    Agents {
        #[command(subcommand)]
        action: AgentsAction,
    },

    /// Install the canonical cargo shim so ALL agents offload (not just Claude Code)
    #[command(after_help = r#"EXAMPLES:
    rch shim install              # Install the cargo offload shim (fail-closed)
    rch shim install --allow-local-fallback  # Offload but allow local under load
    rch shim status               # Check install, version, PATH order, local builds
    rch shim uninstall            # Remove the shim

The Claude Code hook only covers Claude Code. Codex, plain shells, scripts, and
CI invoke `cargo` directly with no hook to catch them, so their builds compile
locally on this box. The shim sits on PATH ahead of ~/.cargo/bin and routes
offloadable cargo subcommands through `rch exec`. It is loop-safe, fails open if
rch is unavailable, and leaves rust-analyzer (`--message-format`) builds local.

Local fallbacks (RCH_SHIM_LOCAL_IDE=1, wrapper bypass, IDE diagnostics) resolve
a WORKING real cargo in tiers, first executable wins:
  1. $RCH_REAL_CARGO                        explicit operator override
  2. $RCH_SHIM_REAL_CARGO                   set by the rch toolchain wrapper
  3. <active-toolchain>/bin/cargo-rch-real  active toolchain discovered via
                                           `rustc --print sysroot` (honors
                                           RUSTUP_TOOLCHAIN / rust-toolchain.toml)
  4. ~/.cargo/bin/cargo                     the stock rustup proxy
Tier 3 is what saves a host whose toolchain cargo was renamed to cargo-rch-real:
the rustup proxy cannot dispatch there ("cargo component not applicable"), which
is what broke RCH_SHIM_LOCAL_IDE=1 before shim v4. A resolved cargo-rch-real
gets its bin dir prepended to PATH so the build's rustc/clippy-driver come from
the same toolchain (repo -Z flags need it). If no tier succeeds the shim exits
127 naming RCH_REAL_CARGO and `rch shim uninstall` as the fixes.

Install ONLY on dispatcher boxes (that offload OUT). NEVER on a worker box: a
worker runs cargo via rch-wkr to execute offloaded builds, and the shim would
re-offload/loop."#)]
    Shim {
        #[command(subcommand)]
        action: ShimAction,
    },

    /// Generate and install shell completion scripts
    #[command(after_help = r#"EXAMPLES:
    # Generate completions to stdout
    rch completions generate bash > ~/.local/share/bash-completion/completions/rch

    # Install completions automatically (recommended)
    rch completions install bash
    rch completions install zsh
    rch completions install fish

    # Install for current shell (auto-detected)
    rch completions install

    # Check installation status
    rch completions status

    # Uninstall completions
    rch completions uninstall bash

INSTALL LOCATIONS:
    Bash:       ~/.local/share/bash-completion/completions/rch
    Zsh:        ~/.zfunc/_rch (adds fpath to .zshrc)
    Fish:       ~/.config/fish/completions/rch.fish
    PowerShell: ~/.config/powershell/rch.ps1"#)]
    Completions {
        #[command(subcommand)]
        action: CompletionsAction,
    },

    /// Explain and list RCH-Ennn / RCH-Innn / RCH-Rnnn error, info, and reason codes
    Error {
        #[command(subcommand)]
        sub: ErrorSubcommand,
    },

    /// Run comprehensive diagnostics and optionally auto-fix issues
    #[command(after_help = r#"EXAMPLES:
    rch doctor              # Run all diagnostic checks
    rch doctor --fix        # Attempt to fix safe issues
    rch doctor --fix --dry-run  # Show what would be fixed
    rch doctor --reliability  # Inspect fleet reliability and remediation posture
    rch doctor --reliability --check-schemas --json
    rch doctor -v           # Show detailed output
    rch doctor --json       # Output as JSON for scripting

CHECKS PERFORMED:
    Prerequisites   - rsync, zstd, ssh, rustup, cargo
    Configuration   - config.toml, workers.toml validity
    SSH Keys        - Identity files exist with correct permissions
    Daemon          - Socket exists and responds
    Hooks           - Claude Code hook installed
    Workers         - Connectivity (with --verbose)
    Reliability     - topology, repo convergence, disk pressure, process debt"#)]
    Doctor {
        /// Attempt to fix safe issues (e.g., key permissions)
        #[arg(long)]
        fix: bool,

        /// Show what would be fixed without making changes
        #[arg(long)]
        dry_run: bool,

        /// Run reliability-focused diagnostics instead of the general doctor suite
        #[arg(long)]
        reliability: bool,

        /// Include schema compatibility checks in reliability mode
        #[arg(long, requires = "reliability")]
        check_schemas: bool,

        /// Strict mode: promote `Degraded` verdict to exit code 2 (warnings
        /// treated as failures). For tight CI gates. Mutually exclusive with
        /// `--lenient`. Only meaningful with `--reliability`.
        #[arg(long, requires = "reliability", conflicts_with = "lenient")]
        strict: bool,

        /// Lenient mode: demote `Failing` verdict to exit code 1 (logs only,
        /// never blocks). For non-blocking tripwires. Mutually exclusive with
        /// `--strict`. Only meaningful with `--reliability`.
        #[arg(long, requires = "reliability", conflicts_with = "strict")]
        lenient: bool,

        /// Subset of probes to run, comma-separated. Default = `all`.
        /// Valid values: `all`, `topology`, `ownership`, `convergence`,
        /// `pressure`, `triage`, `helpers`, `rollout`, `schema`.
        /// Multi-scope: `--scope topology,pressure`. Only meaningful with
        /// `--reliability`.
        #[arg(
            long,
            requires = "reliability",
            default_value = "all",
            value_name = "SCOPES"
        )]
        scope: String,

        /// Continuous monitoring mode: re-runs the reliability doctor every
        /// `--watch-interval` seconds and emits diff-aware output until SIGINT.
        /// Only meaningful with `--reliability`. Mutually exclusive with `--fix`.
        #[arg(long, requires = "reliability", conflicts_with = "fix")]
        watch: bool,

        /// Seconds between sweeps in `--watch` mode. Clamped by the CLI
        /// handler to 1..=3600. Default: 5.
        #[arg(long, requires = "watch", default_value = "5", value_name = "SECONDS")]
        watch_interval: u64,

        /// In `--watch` mode, emit output only when the verdict OR the
        /// diagnostic set changes versus the prior sweep (suppresses
        /// unchanged iterations).
        #[arg(long, requires = "watch")]
        transitions_only: bool,

        /// On `--watch` exit, write a final summary JSON to PATH (sweep
        /// count, transition count, final verdict). Useful for tmux/split-
        /// window setups and CI tripwires.
        #[arg(long, requires = "watch", value_name = "PATH")]
        watch_snapshot: Option<PathBuf>,

        /// Render the operator runbook for a specific RCH-Rnnn code as
        /// Markdown on stdout (br-62u24.20). Pastes cleanly into PagerDuty
        /// / Slack / wiki pages. Mutually exclusive with the regular
        /// reliability sweep — when this flag is set, no probes run.
        #[arg(long, value_name = "CODE", conflicts_with_all = ["fix", "watch"])]
        runbook: Option<String>,

        /// List every reason code that has an authored runbook
        /// (br-62u24.20). Mutually exclusive with `--runbook <code>`
        /// (which renders one) and with the regular sweep.
        #[arg(
            long = "runbook-list",
            conflicts_with_all = ["fix", "watch", "runbook"]
        )]
        runbook_list: bool,

        /// Run read-only RABS schema/protocol compatibility diagnosis across the
        /// fleet (bead R009). Mutually exclusive with mutating or reliability modes.
        #[arg(
            long,
            conflicts_with_all = ["fix", "dry_run", "reliability", "watch", "runbook", "runbook_list"]
        )]
        fleet: bool,

        /// Optional JSON manifest listing coordinator and peer endpoints to probe
        /// read-only (Unix sockets, TCP endpoints, local binaries, or SSH workers).
        /// Only meaningful with `--fleet`.
        #[arg(long = "fleet-manifest", requires = "fleet", value_name = "PATH")]
        fleet_manifest: Option<PathBuf>,

        /// Per-peer read-only probe timeout in milliseconds for `--fleet`
        /// (clamped to 100..=30000).
        #[arg(
            long = "fleet-timeout-ms",
            requires = "fleet",
            default_value = "3000",
            value_name = "MS"
        )]
        fleet_timeout_ms: u64,
    },

    /// Verify remote compilation by running a self-test
    #[command(after_help = r#"EXAMPLES:
    rch self-test                     # Test the first configured worker
    rch self-test --all               # Test all configured workers
    rch self-test --worker css        # Test a specific worker
    rch self-test --project ../app    # Test a different project directory
    rch self-test --timeout 600       # Increase timeout to 10 minutes
    rch self-test --debug             # Use debug build instead of release
    rch self-test status              # Show schedule and last run
    rch self-test history --limit 10  # Show recent runs"#)]
    SelfTest {
        /// Self-test subcommand
        #[command(subcommand)]
        action: Option<SelfTestAction>,
        /// Test a specific worker by id
        #[arg(long)]
        worker: Option<String>,
        /// Test all configured workers
        #[arg(long)]
        all: bool,
        /// Project path to test (defaults to current directory)
        #[arg(long)]
        project: Option<PathBuf>,
        /// Timeout in seconds for each worker test
        #[arg(long, default_value = "300")]
        timeout: u64,
        /// Use debug build instead of release
        #[arg(long)]
        debug: bool,
        /// Run using scheduled settings (ignores worker selection flags)
        #[arg(long)]
        scheduled: bool,
        /// Run the real-fleet smoke/soak validation profile (planner + JSONL trace)
        #[arg(long)]
        smoke: bool,
        /// Soak mode: repeat the live per-worker probe pass several times to
        /// check stability across passes (use with --smoke; a no-op on --dry-run)
        #[arg(long, requires = "smoke", conflicts_with = "load")]
        soak: bool,
        /// Load mode runs bounded, scheduler-admitted rustc --version probes.
        /// Checks scheduling and release only. No compilation or artifact transfer.
        /// Honors --worker, --all and --timeout. Use --dry-run to plan.
        #[arg(long)]
        load: bool,
        /// Plan only, without executing scenarios (requires --smoke or --load)
        #[arg(long)]
        dry_run: bool,
    },

    /// Update RCH binaries on local machine and/or workers
    #[command(
        visible_alias = "upgrade",
        after_help = r#"EXAMPLES:
    rch update --check          # Check for available updates
    rch upgrade --check         # Same as 'rch update --check'
    rch update                  # Update to latest stable
    rch update --channel=beta   # Update to beta channel
    rch update --version=v0.3.0 # Install specific version
    rch update --fleet          # Update all workers too
    rch update --dry-run        # Preview what would happen
    rch update --rollback       # Restore previous version
    rch update --verify         # Check installed binary versions
    rch update --skip-verify    # Allow missing checksums and skip signatures (dangerous)"#
    )]
    Update {
        /// Check for updates without installing
        #[arg(long)]
        check: bool,

        /// Install specific version (e.g., v0.2.0)
        #[arg(long)]
        version: Option<String>,

        /// Release channel: stable (default), beta, nightly
        #[arg(long, default_value = "stable")]
        channel: String,

        /// Update all configured workers
        #[arg(long)]
        fleet: bool,

        /// Restore previous version from backup
        #[arg(long)]
        rollback: bool,

        /// Check installed binary versions
        #[arg(long)]
        verify: bool,

        /// Skip signatures and allow missing checksums. Published checksums still apply (dangerous)
        #[arg(long)]
        skip_verify: bool,

        /// Skip confirmation prompts
        #[arg(long, short = 'y')]
        yes: bool,

        /// Show planned actions without executing
        #[arg(long)]
        dry_run: bool,

        /// Update binaries but don't restart daemon
        #[arg(long)]
        no_restart: bool,

        /// Wait up to N seconds for builds to complete (default: 60)
        #[arg(long, default_value = "60")]
        drain_timeout: u64,

        /// Display changelog between current and target version
        #[arg(long)]
        show_changelog: bool,
    },

    /// Deploy, rollback, and manage the worker fleet
    #[command(after_help = r#"EXAMPLES:
    rch fleet deploy                    # Deploy to all workers
    rch fleet deploy --canary 25        # Canary deployment to 25%
    rch fleet rollback                  # Rollback to previous version
    rch fleet status                    # Show deployment status
    rch fleet verify                    # Verify installations
    rch fleet history                   # Show deployment history

Fleet management provides centralized deployment, rollback, and
monitoring capabilities for the rch-wkr worker agent across all
configured remote workers."#)]
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },

    /// View and analyze worker SpeedScores
    #[command(
        name = "speedscore",
        after_help = r#"EXAMPLES:
    rch speedscore css              # Show SpeedScore for worker 'css'
    rch speedscore css --verbose    # Show detailed component breakdown
    rch speedscore css --history    # Show score history
    rch speedscore css --history --days 7  # Last 7 days of history
    rch speedscore --all            # Show SpeedScores for all workers

SpeedScore is a composite performance metric (0-100) combining:
  - CPU performance (30%)
  - Memory efficiency (15%)
  - Disk I/O (20%)
  - Network latency (15%)
  - Compilation speed (20%)

Ratings:
  90+ Excellent | 75+ Very Good | 60+ Good | 45+ Average | 30+ Below Average"#
    )]
    SpeedScore {
        /// Worker ID to show SpeedScore for
        worker: Option<String>,
        /// Show SpeedScores for all workers
        #[arg(long)]
        all: bool,
        /// Show SpeedScore history
        #[arg(long)]
        history: bool,
        /// Number of days for history (default: 30)
        #[arg(long, default_value = "30")]
        days: u32,
        /// Max history entries to show (default: 20)
        #[arg(long, default_value = "20")]
        limit: usize,
    },

    /// Interactive TUI dashboard for real-time monitoring
    #[command(
        alias = "tui",
        after_help = r#"EXAMPLES:
    rch dashboard                      # Launch TUI dashboard
    rch dashboard --refresh 500        # 500ms refresh rate
    rch dashboard --no-mouse           # Disable mouse support
    rch dashboard --high-contrast      # High contrast mode
    rch dashboard --color-blind tritanopia  # Color blind palette
    rch dashboard --test-mode          # Render once and exit (CI-friendly)
    rch dashboard --mock-data          # Use deterministic mock data (no daemon required)
    rch dashboard --dump-state         # Print JSON state and exit (automation)

The dashboard provides real-time monitoring of:
  - Worker status and slot utilization
  - Active build progress
  - Build history with filtering
  - Log tail view for active builds

Controls:
  q/Esc    - Quit
  ↑/↓      - Navigate
  Tab      - Switch panels
  r        - Refresh data
  ?        - Help"#
    )]
    Dashboard {
        /// Refresh interval in milliseconds (default: 1000)
        #[arg(long, default_value = "1000", alias = "refresh-ms")]
        refresh: u64,

        /// Disable mouse support
        #[arg(long)]
        no_mouse: bool,

        /// Render once and exit (no raw mode / alt-screen).
        ///
        /// Useful for CI/scripting where an interactive terminal isn't available.
        #[arg(long)]
        test_mode: bool,

        /// Populate the dashboard with deterministic mock data (no daemon required).
        #[arg(long)]
        mock_data: bool,

        /// Dump dashboard state as JSON to stdout and exit (no terminal control).
        ///
        /// Intended for automation and E2E scripts.
        #[arg(long)]
        dump_state: bool,

        /// High contrast mode for accessibility
        #[arg(long)]
        high_contrast: bool,

        /// Color blind palette (none, deuteranopia, protanopia, tritanopia)
        #[arg(long, value_enum, default_value = "none")]
        color_blind: tui::ColorBlindMode,
    },

    /// Open the fleet dashboard in your browser
    #[command(after_help = r#"EXAMPLES:
    rch web                           # Open the configured dashboard URL
    rch web --no-open                 # Just print the URL (and the agent endpoint)
    rch web --url https://x.vercel.app
    rch config set dashboard.url https://rch-fleet.vercel.app

The fleet dashboard is the encrypted static console under dashboard/ (see
dashboard/README.md). URL resolution: --url, then RCH_DASHBOARD_URL, then
[dashboard] url in config.toml. Agents should use <url>/api/fleet?view=help."#)]
    Web {
        /// Dashboard URL (overrides RCH_DASHBOARD_URL and [dashboard] url)
        #[arg(long)]
        url: Option<String>,

        /// Don't open the browser; just print the URLs
        #[arg(long)]
        no_open: bool,
    },

    /// List RCH capabilities for machine discovery
    #[command(after_help = r#"EXAMPLES:
    rch capabilities --json       # Stable agent-readable capability envelope
    rch capabilities --format toon  # Same data in TOON format
    rch --capabilities            # Legacy raw JSON capability flag

The capabilities report includes command names, aliases, output formats,
environment variables, exit codes, and recommended agent entry points.
Check the client-* features for local parsing and remote transfer support.
Use rch admit for a particular command and worker pool."#)]
    Capabilities,

    /// In-tool documentation for AI coding agents
    #[command(
        name = "robot-docs",
        after_help = r#"EXAMPLES:
    rch robot-docs guide          # Paste-ready agent handbook
    rch robot-docs guide --json   # Same guide in the API response envelope

Use this when an agent needs the operating contract without opening README.md."#
    )]
    RobotDocs {
        #[command(subcommand)]
        action: RobotDocsAction,
    },

    /// Export API schemas and error code documentation
    #[command(after_help = r#"EXAMPLES:
    rch schema export                     # Export to docs/api/schemas/
    rch schema export --output ./schemas  # Custom output directory
    rch schema export --json              # Output summary as JSON
    rch schema list                       # List available schemas

The schema command generates machine-readable API documentation:
  - api-response.schema.json    JSON Schema for API response envelope
  - api-error.schema.json       JSON Schema for error structure
  - error-codes.json            Complete error code catalog

These files enable agents and tooling to validate RCH output
and understand error codes programmatically."#)]
    Schema {
        #[command(subcommand)]
        action: SchemaAction,
    },
}

#[derive(Subcommand)]
enum SchemaAction {
    /// Export all schemas to a directory
    Export {
        /// Output directory (default: docs/api/schemas/)
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// List available schemas
    List,
}

#[derive(Subcommand)]
enum ErrorSubcommand {
    /// Print details for a specific code (e.g. RCH-R104, RCH-E001).
    /// Operators paste a code from a log line and get description + remediation.
    Explain {
        /// The code to look up (whitespace and case tolerated; one of:
        /// RCH-Rnnn for reliability codes, RCH-Ennn for error codes).
        code: String,
        /// Emit JSON envelope instead of the human-readable form.
        #[arg(long)]
        json: bool,
    },
    /// List every known code across all three namespaces (RCH-Ennn errors, RCH-Innn info, RCH-Rnnn reliability).
    List {
        /// Filter to a single category (snake_case; e.g. `disk_pressure`,
        /// `worker`, `topology`). Empty = all categories.
        #[arg(long)]
        category: Option<String>,
        /// Emit JSON envelope instead of the human-readable form.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RobotDocsAction {
    /// Print the agent-oriented operating guide
    Guide,
}

#[derive(Subcommand)]
enum SelfTestAction {
    /// Show schedule and last run information
    Status,
    /// Show recent self-test runs
    History {
        /// Number of runs to show (default: 10)
        #[arg(long, default_value = "10")]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum DaemonAction {
    /// Start the daemon
    Start,
    /// Stop the daemon (refuses while builds are in flight unless --drain or --force)
    Stop {
        /// Skip confirmation prompt (does NOT authorise stopping under running builds; see --force)
        #[arg(short = 'y', long)]
        yes: bool,
        /// Close admission and wait for in-flight builds to finish before stopping
        #[arg(long)]
        drain: bool,
        /// Maximum seconds to wait when draining
        #[arg(long, default_value = "300", requires = "drain")]
        drain_timeout: u64,
        /// Before closing admission, wait up to SECONDS for a moment with no active,
        /// queued or leased build; admission stays open while waiting (0 = do not wait)
        #[arg(long, value_name = "SECONDS", default_value = "0", requires = "drain")]
        wait_idle: u64,
        /// Stop although builds are in flight (after the drain window, if --drain is set).
        /// The builds go on, but their slots and results wait for the next daemon
        #[arg(long)]
        force: bool,
    },
    /// Restart the daemon (refuses while builds are in flight unless --handoff, --drain
    /// or --force)
    Restart {
        /// Skip confirmation prompt (does NOT authorise stopping under running builds; see --force)
        #[arg(short = 'y', long)]
        yes: bool,
        /// Close admission and wait for in-flight builds to finish before restarting
        #[arg(long)]
        drain: bool,
        /// Maximum seconds to wait when draining
        #[arg(long, default_value = "300", requires = "drain")]
        drain_timeout: u64,
        /// Before closing admission, wait up to SECONDS for a moment with no active,
        /// queued or leased build; admission stays open while waiting (0 = do not wait)
        #[arg(long, value_name = "SECONDS", default_value = "0", requires = "drain")]
        wait_idle: u64,
        /// Restart although builds are in flight (after the drain window, if --drain is
        /// set), without the checks and the report of --handoff
        #[arg(long)]
        force: bool,
        /// Restart now and leave the builds in flight to the new daemon: running builds
        /// go on, waiting ones ask again. Checks first that the new program runs and that
        /// no build uses an SSH connection of this daemon, puts the old program back if the
        /// new one does not start, and reports what became of each running build (exit 1
        /// if one was not heard from again)
        #[arg(long, conflicts_with_all = ["drain", "force"])]
        handoff: bool,
    },
    /// Show daemon status (exits 1 when the daemon is not running)
    Status,
    /// Inspect build admission or recover an abandoned maintenance operation
    Admission {
        #[command(subcommand)]
        action: DaemonAdmissionAction,
    },
    /// Tail daemon logs
    Logs {
        /// Number of lines to show
        #[arg(short = 'n', long, default_value = "50")]
        lines: usize,
    },
    /// Reload configuration without restart (exits 1 unless the daemon confirms the reload)
    Reload,
}

impl DaemonAction {
    /// Return the subcommand name as a string for error messages.
    fn as_str(&self) -> &'static str {
        match self {
            DaemonAction::Start => "start",
            DaemonAction::Stop { .. } => "stop",
            DaemonAction::Restart { .. } => "restart",
            DaemonAction::Status => "status",
            DaemonAction::Admission { .. } => "admission",
            DaemonAction::Logs { .. } => "logs",
            DaemonAction::Reload => "reload",
        }
    }
}

#[derive(Subcommand)]
enum DaemonAdmissionAction {
    /// Show the admission barrier, maintenance owner, and recovery deadline
    Status,
    /// Recover only an absent or expired owner, then verify admission is open
    Recover,
}

#[derive(Subcommand)]
enum WorkersAction {
    /// List configured workers
    List {
        /// Show SpeedScore for each worker
        #[arg(long)]
        speedscore: bool,
    },
    /// Measure .ntm, .mtdt and .beads-recovery in Linux project mirrors (read-only)
    StaleMirrorState {
        /// Worker ID to inspect
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        worker: Option<String>,
        /// Inspect every configured worker
        #[arg(long)]
        all: bool,
        /// Deadline per worker, in seconds
        #[arg(long, default_value_t = 150, value_parser = clap::value_parser!(u64).range(1..))]
        worker_timeout: u64,
    },
    /// Report each Linux worker's rustup toolchains and which ones nothing still needs (read-only)
    Toolchains {
        /// Worker ID to inspect
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        worker: Option<String>,
        /// Inspect every configured Linux worker
        #[arg(long)]
        all: bool,
        /// Keep a toolchain a build used within this many days
        #[arg(long, default_value_t = 14, value_parser = clap::value_parser!(u64).range(1..=3650))]
        used_within_days: u64,
        /// Deadline per worker, in seconds
        #[arg(long, default_value_t = 150, value_parser = clap::value_parser!(u64).range(1..))]
        worker_timeout: u64,
    },
    /// Show worker runtime capabilities
    Capabilities {
        /// Refresh cached capabilities by probing workers now
        #[arg(long)]
        refresh: bool,
        /// Optional command to evaluate required runtime
        #[arg(long)]
        command: Option<String>,
    },
    /// Inspect tracked build policy and source placement without launching a job
    #[command(
        after_help = "Reads the selected worker over SSH, even if enabled=false. Enforcement and checkout isolation remain unverified."
    )]
    Policy {
        /// Exact Linux worker ID from workers.toml
        worker: String,
    },
    /// Probe worker connectivity and optionally review an administrative hold
    #[command(after_help = r#"EXAMPLES:
    rch workers probe css
    rch workers probe css --verify-disabled connectivity
    rch workers probe css --verify-disabled cpu-v3
    rch workers probe css --verify-disabled disk --min-free-gib 16

Verification checks only the selected condition using fresh probe evidence.
It never changes the recorded disable or enables a worker. The recorded reason
remains available for the operator to decide whether all conditions are resolved."#)]
    Probe {
        /// Worker ID to probe, or --all for all workers
        worker: Option<String>,
        /// Probe all workers
        #[arg(short = 'a', long)]
        all: bool,
        /// Review this explicit condition; never infer it from the reason text
        #[arg(long, value_enum)]
        verify_disabled: Option<commands::types::DisabledWorkerCheck>,
        /// Required free GiB on each build, temporary and configured staging filesystem (disk only)
        #[arg(long, requires = "verify_disabled", required_if_eq("verify_disabled", "disk"), value_parser = parse_worker_probe_free_gib)]
        min_free_gib: Option<f64>,
    },
    /// Run speed benchmarks against one or more workers (br-ifq7s)
    #[command(after_help = r#"EXAMPLES:
    rch workers benchmark             # Benchmark every configured worker
    rch workers benchmark css         # Benchmark one specific worker
    rch workers benchmark --all       # Equivalent to no worker id (explicit form)

Each invocation measures a fresh compile. Use 'rch workers compare' for stored SpeedScores."#)]
    Benchmark {
        /// Worker ID to benchmark. Omit (or use --all) to benchmark every
        /// configured worker.
        #[arg(value_name = "WORKER_ID", conflicts_with = "all")]
        worker_id: Option<String>,

        /// Benchmark every configured worker. Equivalent to omitting the
        /// worker-id positional, but explicit for scripted invocations.
        #[arg(long, conflicts_with = "worker_id")]
        all: bool,
    },

    /// Side-by-side comparison of SpeedScore data across workers (br-ifq7s)
    ///
    /// Fetches the latest stored SpeedScore for each named worker from the
    /// daemon and renders a leader-highlighted table. Workers without a
    /// recorded SpeedScore are shown with dash cells. A one-line
    /// recommendation names the best overall worker.
    #[command(after_help = r#"EXAMPLES:
    rch workers compare css dlx          # Compare two workers
    rch workers compare css dlx vmi1     # Compare three+
    rch workers compare css dlx --json   # Machine-readable response"#)]
    Compare {
        /// Worker IDs to compare. Order is preserved in the rendered
        /// columns. At least 2 IDs required; clap enforces via num_args.
        #[arg(value_name = "WORKER_ID", num_args = 2..)]
        worker_ids: Vec<String>,
    },

    /// Drain a worker (stop accepting new jobs, finish current ones)
    ///
    /// By default a drained worker completes active builds but refuses new ones,
    /// including jobs that request it by name (RCH_WORKER=<id>): those are
    /// refused, not queued. Use this before maintenance or when you want to
    /// gracefully stop a worker. The drain also holds after a daemon restart.
    /// Use 'rch workers enable' to resume normal operation.
    #[command(after_help = r#"EXAMPLES:
    rch workers drain css    # Drain worker 'css' (completes active builds)

The worker will transition: HEALTHY → DRAINING → DRAINED (when jobs finish)
Use 'rch workers list' to monitor the drain progress.

By default a drain closes the worker to every new job, pinned ones included.
For isolated measurements, use 'rch workers drain css --allow-pinned',
then 'rch exec --worker css -- cargo test'. Restore normal routing with
'rch workers enable css'."#)]
    Drain {
        /// Worker ID to drain
        worker: String,

        /// Allow jobs explicitly pinned to this worker while withholding it from automatic placement
        #[arg(long)]
        allow_pinned: bool,

        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Enable a worker (resume accepting jobs)
    ///
    /// Brings a drained or disabled worker back to normal operation.
    /// The worker will immediately start accepting new compilation jobs.
    #[command(after_help = r#"EXAMPLES:
    rch workers enable css    # Resume normal operation for worker 'css'

The worker will transition: DRAINING/DRAINED/DISABLED → HEALTHY"#)]
    Enable {
        /// Worker ID to enable
        worker: String,
    },

    /// Disable a worker (mark as offline)
    ///
    /// A disabled worker is excluded from job assignment entirely.
    /// Use this when a worker is unavailable (e.g., maintenance, network issues).
    /// Optionally specify --reason to document why the worker is disabled.
    /// Use --drain to complete active builds before disabling.
    /// Use --for to resume recovery checks after a temporary maintenance window.
    #[command(after_help = r#"EXAMPLES:
    rch workers disable css                    # Disable immediately
    rch workers disable css --reason "hardware upgrade"
    rch workers disable css --drain            # Finish builds first
    rch workers disable css --for 2h --reason "maintenance"

Without --for, the disable remains until 'rch workers enable css'.
A timed disable survives daemon restarts. Its expiry starts fresh recovery
checks; the worker accepts builds only after those checks pass."#)]
    Disable {
        /// Worker ID to disable
        worker: String,
        /// Reason for disabling (e.g., "maintenance window")
        #[arg(long)]
        reason: Option<String>,
        /// Drain active builds before fully disabling
        #[arg(long)]
        drain: bool,
        /// Begin recovery checks after this duration (seconds, or suffix s/m/h/d)
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_worker_disable_duration)]
        for_secs: Option<u64>,
        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Deploy rch-wkr binary to remote workers
    DeployBinary {
        /// Worker ID to deploy to, or --all for all workers
        worker: Option<String>,
        /// Deploy to all workers
        #[arg(long)]
        all: bool,
        /// Force deployment even if version matches
        #[arg(long)]
        force: bool,
        /// Show planned actions without executing
        #[arg(long)]
        dry_run: bool,
    },
    /// Discover potential workers from SSH config and shell aliases
    #[command(after_help = r#"EXAMPLES:
    rch workers discover           # List discovered hosts
    rch workers discover --probe   # Probe discovered hosts for connectivity
    rch workers discover --add     # Add discovered hosts to workers.toml"#)]
    Discover {
        /// Probe discovered hosts for SSH connectivity
        #[arg(long)]
        probe: bool,
        /// Select hosts to append to workers.toml without replacing existing entries
        #[arg(long)]
        add: bool,
        /// Import every discovered host without prompting
        #[arg(long, requires = "add")]
        yes: bool,
    },
    /// Synchronize Rust toolchain to workers
    #[command(after_help = r#"EXAMPLES:
    rch workers sync-toolchain css           # Sync toolchain to specific worker
    rch workers sync-toolchain --all         # Sync toolchain to all workers
    rch workers sync-toolchain --all --dry-run  # Preview what would happen"#)]
    SyncToolchain {
        /// Worker ID to sync, or --all for all workers
        worker: Option<String>,
        /// Sync to all workers
        #[arg(long)]
        all: bool,
        /// Show planned actions without executing
        #[arg(long)]
        dry_run: bool,
    },
    /// Complete worker setup (deploy binary + sync toolchain)
    #[command(after_help = r#"EXAMPLES:
    rch workers setup css           # Full setup for specific worker
    rch workers setup --all         # Setup all workers
    rch workers setup --all --dry-run  # Preview what would happen"#)]
    Setup {
        /// Worker ID to setup, or --all for all workers
        worker: Option<String>,
        /// Setup all workers
        #[arg(long)]
        all: bool,
        /// Show planned actions without executing
        #[arg(long)]
        dry_run: bool,
        /// Skip binary deployment
        #[arg(long)]
        skip_binary: bool,
        /// Skip toolchain synchronization
        #[arg(long)]
        skip_toolchain: bool,
    },
    /// Interactive wizard to add a new worker
    #[command(after_help = r#"EXAMPLES:
    rch workers init                # Interactive wizard to add a worker
    RCH_INIT_HOST=builder.example rch workers init --yes

This wizard will guide you through adding a worker:
  1. Enter hostname/IP and SSH credentials
  2. Test SSH connection
  3. Auto-detect CPU cores
  4. Auto-detect Rust toolchain
  5. Save to workers.toml"#)]
    Init {
        /// Accept detected defaults without prompting
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

impl WorkersAction {
    /// Return the subcommand name as a string for error messages.
    fn as_str(&self) -> &'static str {
        match self {
            WorkersAction::List { .. } => "list",
            WorkersAction::StaleMirrorState { .. } => "stale-mirror-state",
            WorkersAction::Toolchains { .. } => "toolchains",
            WorkersAction::Capabilities { .. } => "capabilities",
            WorkersAction::Policy { .. } => "policy",
            WorkersAction::Probe { .. } => "probe",
            WorkersAction::Benchmark { .. } => "benchmark",
            WorkersAction::Compare { .. } => "compare",
            WorkersAction::Drain { .. } => "drain",
            WorkersAction::Enable { .. } => "enable",
            WorkersAction::Disable { .. } => "disable",
            WorkersAction::DeployBinary { .. } => "deploy-binary",
            WorkersAction::Discover { .. } => "discover",
            WorkersAction::SyncToolchain { .. } => "sync-toolchain",
            WorkersAction::Setup { .. } => "setup",
            WorkersAction::Init { .. } => "init",
        }
    }
}

#[derive(Subcommand)]
enum CacheAction {
    /// Pre-sync project sources to one or more workers without running a build.
    ///
    /// Useful to warm caches ahead of an interactive session so the first
    /// compilation in the session uses an already-uploaded remote tree.
    /// Reuses the standard `TransferPipeline::sync_to_remote` path so the
    /// upload semantics match a real build (incremental rsync + .rchignore
    /// honored + zstd compression).
    Warm {
        /// Worker IDs to warm (repeatable). Default: every configured worker.
        ///
        /// Currently the warm path issues one `sync_to_remote` per worker
        /// sequentially; if a worker is unreachable, the remaining workers
        /// still warm successfully (per-worker results reported separately).
        #[arg(long, value_name = "WORKER_ID")]
        workers: Vec<String>,

        /// Project root to warm. Default: current working directory.
        #[arg(long, value_name = "PATH")]
        project: Option<PathBuf>,
    },

    /// Prune stale local staging trees under the configured remote_base to
    /// bound disk usage (bd-s3433).
    ///
    /// Safe by default: a bare `rch cache clean` is a DRY RUN that only reports
    /// what would be removed. Pass `--execute` to actually delete. Trees
    /// modified within `--older`, source/recovery custody, and live process
    /// references are kept. Execution rechecks ownership and the observed
    /// directory identities before removal.
    Clean {
        /// Only prune trees idle at least this long (e.g. `30m`, `24h`, `7d`).
        #[arg(long, value_name = "DURATION", default_value = "24h")]
        older: String,

        /// Restrict to a single project's staging trees (the project id dir).
        #[arg(long, value_name = "NAME")]
        project: Option<String>,

        /// Actually delete (default is a dry-run report only).
        #[arg(long)]
        execute: bool,

        /// Additional staging-base directories to sweep (repeatable).
        ///
        /// The configured `transfer.remote_base` is always swept. Fleet
        /// deployments that have drifted across bases (e.g. a legacy
        /// `/tmp/rch-sync` from an older default) pass those here so orphaned
        /// sessions on tmpfs mounts get reaped too (bd-p1vlb / bd-lvbax).
        #[arg(long, value_name = "PATH")]
        base: Vec<PathBuf>,
    },

    /// Show remote per-job/pooled target dirs on workers: path, size, idle age,
    /// and whether `rch gc` would reap them (bead 6dj11).
    ///
    /// Enumerates the same candidates the daemon's periodic sweep considers —
    /// per-job/per-pid `.rch-target-*` dirs under the remote sync-root plus the
    /// legacy `/data/tmp/rch_target_*` trees — and additionally the pooled
    /// `.rch-target-*-pool-*` dirs (reused across jobs, never swept, but
    /// usually the largest disk consumers). Read-only. Workers are scanned
    /// concurrently; one deadline and output budget cover each worker's roots.
    /// Windows reports inventory only and keeps every directory.
    Status {
        /// Worker IDs to inspect (repeatable). Default: every configured worker.
        #[arg(long, value_name = "WORKER_ID")]
        workers: Vec<String>,

        /// Total deadline per worker in seconds, shared by every scan root.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
        worker_timeout: u64,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show effective configuration
    Show {
        /// Show where each value comes from (env, project, user, default)
        #[arg(long)]
        sources: bool,
    },
    /// Get a single configuration value
    Get {
        /// Configuration key (e.g., general.enabled)
        key: String,
        /// Show where the value comes from (env, project, user, default)
        #[arg(long)]
        sources: bool,
    },
    /// Initialize configuration files with optional interactive wizard
    #[command(after_help = r#"EXAMPLES:
    rch config init                    # Create config files with defaults
    rch config init --wizard           # Interactive wizard with prompts
    rch config init --non-interactive  # Generate full config without prompts

The wizard helps you configure:
  • General settings (log level, socket path)
  • Compilation thresholds (confidence, min local time)
  • Transfer settings (compression, exclude patterns)
  • Worker definitions (host, user, identity file, slots)"#)]
    Init {
        /// Run interactive configuration wizard
        #[arg(long)]
        wizard: bool,
        /// Generate full wizard config with defaults (no interactive prompts)
        #[arg(long)]
        non_interactive: bool,
    },
    /// Validate configuration
    Validate,
    /// Set a configuration value
    Set { key: String, value: String },
    /// Reset a configuration value to its default
    Reset { key: String },
    /// Export configuration as shell script (for sourcing)
    Export {
        /// Export as shell (default), env, json or toon
        #[arg(long, default_value = "shell")]
        format: String,
    },
    /// Check configuration for potential issues and misconfigurations
    #[command(after_help = r#"EXAMPLES:
    rch config lint               # Check for issues with warnings/errors
    rch config lint --json        # Machine-readable output for CI

Checks for:
  • Missing workers configuration
  • Conflicting settings (force_local + force_remote)
  • Invalid regex patterns in excludes
  • Risky exclude patterns (removing essential directories)
  • Performance warnings (compression=0 with large projects)"#)]
    Lint,
    /// Diagnose configuration and system health issues
    #[command(after_help = r#"EXAMPLES:
    rch config doctor             # Run all health checks
    rch config doctor --json      # Machine-readable output for CI

Checks for:
  • Socket path is writable (daemon can start)
  • SSH identity files exist and are readable
  • Remote paths are absolute
  • Glob patterns are valid syntax
  • File permissions are appropriate"#)]
    Doctor,
    /// Open configuration file in $EDITOR
    #[command(after_help = r#"EXAMPLES:
    rch config edit               # Edit user config (~/.config/rch/config.toml)
    rch config edit --project     # Edit project config (.rch/config.toml)
    rch config edit --workers     # Edit workers config (~/.config/rch/workers.toml)

Opens the specified configuration file in $EDITOR (or $VISUAL).
Falls back to 'nano' if neither is set."#)]
    Edit {
        /// Edit project-level config (.rch/config.toml in current directory)
        #[arg(long, conflicts_with_all = ["user", "workers"])]
        project: bool,
        /// Edit user-level config (~/.config/rch/config.toml) - default
        #[arg(long, conflicts_with_all = ["project", "workers"])]
        user: bool,
        /// Edit workers config (~/.config/rch/workers.toml)
        #[arg(long, conflicts_with_all = ["project", "user"])]
        workers: bool,
    },
    /// Show configuration values that differ from defaults
    #[command(after_help = r#"EXAMPLES:
    rch config diff               # Show all non-default values
    rch config diff --json        # Machine-readable output

Shows:
  • Key name
  • Current value
  • Default value
  • Source (env, project, user)"#)]
    Diff,
}

impl ConfigAction {
    /// Return the subcommand name as a string for error messages.
    fn as_str(&self) -> &'static str {
        match self {
            ConfigAction::Show { .. } => "show",
            ConfigAction::Get { .. } => "get",
            ConfigAction::Init { .. } => "init",
            ConfigAction::Validate => "validate",
            ConfigAction::Set { .. } => "set",
            ConfigAction::Reset { .. } => "reset",
            ConfigAction::Export { .. } => "export",
            ConfigAction::Lint => "lint",
            ConfigAction::Doctor => "doctor",
            ConfigAction::Edit { .. } => "edit",
            ConfigAction::Diff => "diff",
        }
    }
}

#[derive(Subcommand)]
enum HookAction {
    /// Install the Claude Code hook
    Install {
        /// Validate settings and preview the edit without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall the hook
    Uninstall {
        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Test the hook with a sample command
    Test,
    /// Show hook status
    Status,
}

impl HookAction {
    /// Return the subcommand name as a string for error messages.
    fn as_str(&self) -> &'static str {
        match self {
            HookAction::Install { .. } => "install",
            HookAction::Uninstall { .. } => "uninstall",
            HookAction::Test => "test",
            HookAction::Status => "status",
        }
    }
}

#[derive(Subcommand)]
enum ShimAction {
    /// Install (or refresh) the canonical cargo shim
    Install {
        /// Offload but allow local fallback under load (default is fail-closed:
        /// queue for a worker and never build locally).
        #[arg(long)]
        allow_local_fallback: bool,
        /// Leave rustup toolchain cargo binaries untouched. By default they are
        /// wrapped too, because an absolute-path
        /// `~/.rustup/toolchains/<tc>/bin/cargo` call bypasses PATH and would
        /// otherwise build locally. Wrapping is reversible via `shim uninstall`.
        #[arg(long)]
        no_toolchains: bool,
    },
    /// Show shim install state, version, PATH order, and local builds
    Status,
    /// Remove the cargo shim
    Uninstall,
}

#[derive(Subcommand)]
enum AgentsAction {
    /// List detected AI coding agents
    List {
        /// Show all agents, including not installed
        #[arg(long)]
        all: bool,
    },
    /// Show hook status for an agent
    Status {
        /// Agent to check (e.g., claude-code, gemini-cli)
        agent: Option<String>,
        /// Query local hook discovery for this project (Codex 0.179.0 or 0.180.0, two seconds)
        #[arg(long, requires = "agent")]
        verify: bool,
    },
    /// Install RCH hook for an agent
    InstallHook {
        /// Agent to install hook for
        agent: String,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall RCH hook from an agent
    UninstallHook {
        /// Agent to uninstall hook from
        agent: String,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum CompletionsAction {
    /// Generate completion script to stdout
    Generate {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Install completions to standard shell locations
    Install {
        /// Shell to install completions for (auto-detected if omitted)
        #[arg(value_enum)]
        shell: Option<clap_complete::Shell>,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall completions
    Uninstall {
        /// Shell to uninstall completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
    },
    /// Show completion installation status for all shells
    Status,
}

#[derive(Subcommand)]
enum FleetAction {
    /// Deploy or update rch-wkr to workers
    #[command(after_help = r#"EXAMPLES:
    rch fleet deploy                    # Deploy to all workers
    rch fleet deploy --worker css       # Deploy to specific worker
    rch fleet deploy --canary 25        # Deploy to 25% first, then all
    rch fleet deploy --parallel 4       # Max 4 concurrent deployments
    rch fleet deploy --dry-run          # Preview deployment plan
    rch fleet deploy --verify           # Verify after deployment
    rch fleet deploy --drain-first      # Drain builds before deploy"#)]
    Deploy {
        /// Target specific worker(s), comma-separated
        #[arg(long)]
        worker: Option<String>,
        /// Max parallel deployments (default: 4)
        #[arg(long, default_value = "4")]
        parallel: usize,
        /// Deploy to N% of workers first, wait before full rollout
        #[arg(long)]
        canary: Option<u8>,
        /// Wait time in seconds after canary before full rollout (default: 60)
        #[arg(long, default_value = "60")]
        canary_wait: u64,
        /// Skip rustup/toolchain sync
        #[arg(long)]
        no_toolchain: bool,
        /// Reinstall even if version matches
        #[arg(long)]
        force: bool,
        /// Run post-install verification
        #[arg(long)]
        verify: bool,
        /// Drain active builds before deploy
        #[arg(long)]
        drain_first: bool,
        /// Max wait for drain in seconds (default: 120)
        #[arg(long, default_value = "120")]
        drain_timeout: u64,
        /// Show detailed plan without executing
        #[arg(long)]
        dry_run: bool,
        /// Resume from previous failed deployment
        #[arg(long)]
        resume: bool,
        /// Deploy specific version (default: current local)
        #[arg(long)]
        version: Option<String>,
        /// Write deployment audit log to file
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Rollback to previous version
    #[command(after_help = r#"EXAMPLES:
    rch fleet rollback                  # Rollback all to previous version
    rch fleet rollback --worker css     # Rollback specific worker
    rch fleet rollback --to-version v0.1.0  # Rollback to specific version
    rch fleet rollback --dry-run        # Preview rollback plan"#)]
    Rollback {
        /// Rollback specific worker(s)
        #[arg(long)]
        worker: Option<String>,
        /// Rollback to specific version
        #[arg(long)]
        to_version: Option<String>,
        /// Max parallel rollbacks (default: 4)
        #[arg(long, default_value = "4")]
        parallel: usize,
        /// Verify after rollback
        #[arg(long)]
        verify: bool,
        /// Show planned actions without executing
        #[arg(long)]
        dry_run: bool,
        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Show fleet deployment status
    #[command(after_help = r#"EXAMPLES:
    rch fleet status                    # Quick overview
    rch fleet status --worker css       # Show specific worker
    rch fleet status --watch            # Continuous update"#)]
    Status {
        /// Show specific worker
        #[arg(long)]
        worker: Option<String>,
        /// Continuous update (1s interval)
        #[arg(long)]
        watch: bool,
    },

    /// Verify worker installations
    #[command(after_help = r#"EXAMPLES:
    rch fleet verify                    # Verify all workers
    rch fleet verify --worker css       # Verify specific worker"#)]
    Verify {
        /// Verify specific worker(s)
        #[arg(long)]
        worker: Option<String>,
    },

    /// Drain workers before maintenance
    #[command(after_help = r#"EXAMPLES:
    rch fleet drain css                 # Drain specific worker
    rch fleet drain --all               # Drain all workers
    rch fleet drain css --timeout 300   # Custom drain timeout"#)]
    Drain {
        /// Worker to drain
        worker: Option<String>,
        /// Drain all workers
        #[arg(long)]
        all: bool,
        /// Timeout in seconds (default: 120)
        #[arg(long, default_value = "120")]
        timeout: u64,
        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Show deployment history
    #[command(after_help = r#"EXAMPLES:
    rch fleet history                   # Show last 10 deployments
    rch fleet history --limit 20        # Show more entries
    rch fleet history --worker css      # Filter by worker"#)]
    History {
        /// Number of deployments to show (default: 10)
        #[arg(long, default_value = "10")]
        limit: usize,
        /// Filter by worker
        #[arg(long)]
        worker: Option<String>,
    },

    /// Run reliability diagnostics across the whole fleet
    #[command(after_help = r#"EXAMPLES:
    rch fleet doctor --reliability                     # Fleet-wide health (worst verdict wins)
    rch fleet doctor --reliability --json              # Machine-readable envelope
    rch fleet doctor --reliability --scope pressure    # Narrow check across all workers
    rch fleet doctor --reliability --workers css,bil   # Only these workers
    rch fleet doctor --reliability --fix --fleet-confirm  # Apply fixes fleet-wide"#)]
    Doctor {
        /// Run the reliability probe suite (required; reserved for future modes)
        #[arg(long)]
        reliability: bool,
        /// Probe scope(s), comma-separated (default: all)
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
        /// Apply remediations on each worker (requires --fleet-confirm)
        #[arg(long)]
        fix: bool,
        /// Safety gate required to actually apply --fix fleet-wide
        #[arg(long)]
        fleet_confirm: bool,
        /// Keep going after a worker's fix fails (default: halt)
        #[arg(long)]
        continue_on_failure: bool,
        /// Restrict to specific worker(s), comma-separated
        #[arg(long)]
        workers: Option<String>,
        /// Per-worker probe timeout in seconds (default: 10)
        #[arg(long, default_value = "10")]
        worker_timeout: u64,
    },
}

/// Whether the caller asked for machine output, by flag OR by environment.
///
/// `RCH_JSON=1` is documented (AGENTS.md "Output Mode Detection", README
/// "Environment controls") as the first thing consulted when choosing an output
/// mode, and [`rch_common::ui::context::OutputContext::detect`] honors it. The
/// CLI built its context from flags alone, so an agent that followed the
/// documented env-var route got a rich terminal panel where it expected a
/// parseable envelope — and the failure surfaced as malformed JSON rather than
/// as a mode mismatch (bd-e92eh).
fn machine_output_requested(format: Option<&str>, json_flag: bool) -> bool {
    machine_output_requested_with(format, json_flag, env::var("RCH_JSON").ok().as_deref())
}

/// The decision itself, with the environment passed in — mutating a real env
/// var needs `unsafe` under Rust 2024, and this contract deserves tests.
fn machine_output_requested_with(
    format: Option<&str>,
    json_flag: bool,
    rch_json: Option<&str>,
) -> bool {
    json_flag || format.is_some() || rch_json.is_some_and(rch_common::placement::env_truthy)
}

fn resolve_output_format(format: Option<&str>, json_flag: bool) -> OutputFormat {
    if let Some(raw) = format
        && let Some(parsed) = OutputFormat::parse(raw)
    {
        return parsed;
    }

    if json_flag
        && let Ok(value) = env::var("TOON_DEFAULT_FORMAT")
        && let Some(parsed) = OutputFormat::parse(&value)
    {
        return parsed;
    }

    OutputFormat::Json
}

fn base_log_level_for_cli(cli: &Cli) -> String {
    if cli.command.is_none() {
        // Hook mode runs for every shell command; avoid config file I/O on the hot path.
        // Config will be loaded later only if we intercept a compilation command.
        "info".to_string()
    } else {
        match config::load_config() {
            Ok(cfg) => cfg.general.log_level,
            Err(_) => "info".to_string(),
        }
    }
}

/// Keep collector setup off the hook path and non-reporting doctor modes.
/// Both single-shot `rch doctor --reliability` and periodic `--watch` sweeps
/// export opt-in OTLP metrics when `RCH_OTEL_ENABLED=1` and an endpoint are set.
fn reliability_metrics_requested(cli: &Cli) -> bool {
    !cli.schema
        && !cli.robot_triage
        && matches!(
            cli.command,
            Some(Commands::Doctor {
                reliability: true,
                runbook: None,
                runbook_list: false,
                ..
            })
        )
}

/// Event filter for the reliability doctor's `MetricsLayer` bridge (`bd-jmxrp`).
///
/// Only the measured metric-emission targets are bridged so forensic events on
/// `rch::doctor::probes` (which lack durations or accompany `doctor.probe.end`)
/// never double-count.
pub(crate) fn reliability_metrics_event_filter(metadata: &tracing::Metadata<'_>) -> bool {
    matches!(
        metadata.target(),
        "rch::doctor::verdict"
            | "rch::doctor::probe_duration"
            | "rch::doctor::diagnostic"
            | "rch::doctor::remediation"
    )
}

/// Use current-thread runtime for CLI commands to minimize startup overhead.
/// Multi-threaded runtime spawns one thread per CPU core (64 cores = 128MB stack allocations).
/// Current-thread runtime uses a single thread, drastically reducing startup time.
fn main() {
    #[cfg(unix)]
    if let Some(code) = rch_common::ssh::run_ssh_master_guardian_if_requested() {
        std::process::exit(code);
    }
    // Every agent Bash command runs this binary as a hook. Answer the common
    // pass-through before building the CLI or the runtime (bd-1nhd).
    if hook::try_fast_passthrough() {
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build the tokio runtime")
        .block_on(async_main());
}

/// A failed load report was delivered in full; do not append an error document.
#[derive(Debug, thiserror::Error)]
#[error("storm-control invariants failed: {held}/{total} held")]
pub(crate) struct LoadStormReportFailure {
    pub(crate) held: usize,
    pub(crate) total: usize,
}

fn load_storm_report_delivered(error: &anyhow::Error) -> bool {
    error.downcast_ref::<LoadStormReportFailure>().is_some()
        || error
            .chain()
            .any(|cause| cause.downcast_ref::<LoadStormReportFailure>().is_some())
}

fn output_delivery_failed(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<commands::jobs::JobOutputFailure>()
        .is_some()
        || matches!(
            error.downcast_ref::<ui::context::OutputError>(),
            Some(ui::context::OutputError::Delivery(_))
        )
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<commands::jobs::JobOutputFailure>()
                .is_some()
                || matches!(
                    cause.downcast_ref::<ui::context::OutputError>(),
                    Some(ui::context::OutputError::Delivery(_))
                )
        })
}

fn parsed_command(matches: &clap::ArgMatches) -> (String, &clap::ArgMatches) {
    let mut leaf = matches;
    let mut path = Vec::new();
    while let Some((name, subcommand)) = leaf.subcommand() {
        path.push(name);
        leaf = subcommand;
    }
    let label = if path.is_empty() {
        "rch".to_owned()
    } else {
        path.join(" ")
    };
    (label, leaf)
}

fn exit_with_usage(error: clap::Error, args: &[OsString]) -> ! {
    // Let clap own help, version, diagnostics and the process status. Only
    // consult partial matches for presentation. Never scan workload argv
    // for output switches or dispatch an incomplete command.
    if error.use_stderr()
        && let Ok(matches) = Cli::command()
            .ignore_errors(true)
            .try_get_matches_from(args)
    {
        let json = matches.get_flag("json");
        let format = matches.get_one::<String>("format").map(String::as_str);
        if machine_output_requested(format, json) {
            let (label, _) = parsed_command(&matches);
            let ctx = OutputContext::new(OutputConfig {
                json: true,
                format: resolve_output_format(format, json),
                ..Default::default()
            });
            let api_error = ApiError::new(
                ErrorCode::ConfigValidationError,
                "Invalid command arguments",
            )
            .with_remediation(["See the usage diagnostic on stderr or run rch --help."]);
            if let Err(failure) = ctx.json(&ApiResponse::<()>::err(label, api_error)) {
                use std::io::Write;
                let _ = writeln!(std::io::stderr().lock(), "{failure}");
            }
        }
    }
    error.exit()
}

async fn async_main() {
    use std::io::Write;

    CompleteEnv::with_factory(Cli::command).complete();
    let args: Vec<OsString> = env::args_os().collect();
    let discovery =
        discovery_request(&args).or_else(|| bare_schema_path(&args).map(Discovery::Schema));
    let (format, label, result) = match discovery {
        Some(Discovery::Help(path)) => (
            Some(OutputFormat::Json),
            "help".to_owned(),
            handle_help_json_early(&path),
        ),
        Some(Discovery::Capabilities) => (
            Some(OutputFormat::Json),
            "capabilities".to_owned(),
            handle_capabilities(),
        ),
        Some(Discovery::Schema(path)) => (
            Some(OutputFormat::Json),
            path.clone(),
            write_envelope_schema(&path, None),
        ),
        None => {
            let mut matches = Cli::command()
                .try_get_matches_from(&args)
                .unwrap_or_else(|error| exit_with_usage(error, &args));
            let (mut label, leaf) = parsed_command(&matches);
            if label == "doctor" && leaf.contains_id("runbook") {
                label.push_str(" runbook");
            }
            let default_export = label == "config export"
                && leaf.value_source("format") == Some(clap::parser::ValueSource::DefaultValue);
            let mut cli = Cli::from_arg_matches_mut(&mut matches).unwrap_or_else(|e| e.exit());
            // The export subcommand shares --format with the global option.
            // Its implicit shell default must not mask --json or RCH_JSON.
            if default_export {
                cli.format = None;
                if machine_output_requested(None, cli.json)
                    && let Some(Commands::Config {
                        action: ConfigAction::Export { format },
                    }) = &mut cli.command
                {
                    *format = resolve_output_format(None, cli.json).to_string();
                }
            }
            let format = top_level_machine_output_requested(&cli)
                .then(|| resolve_output_format(cli.format.as_deref(), cli.json));
            let result = if cli.schema && envelope_commands(&label).is_some() {
                write_envelope_schema(&label, cli.command.as_ref())
            } else {
                run(cli).await
            };
            (format, label, result)
        }
    };

    if let Err(error) = result {
        let wants_machine_output = format.is_some();
        let exit_code = commands::jobs::automatic_recovery_exit_code(&error).unwrap_or(1);
        if let Some(exit) = error.downcast_ref::<doctor::DoctorExit>() {
            std::process::exit(exit.0);
        }
        if output_delivery_failed(&error) || load_storm_report_delivered(&error) {
            // A structured document may be partial, or the failed load report
            // was already delivered in full. Never append an error envelope.
            // Even a closed stderr must not turn this delivery failure into
            // a panic or a successful exit.
            let _ = writeln!(std::io::stderr().lock(), "Error: {error:#}");
            std::process::exit(1);
        }
        if let Some(failure) = error.downcast_ref::<GcFailure>() {
            if wants_machine_output {
                let ctx = OutputContext::new(OutputConfig {
                    json: true,
                    format: failure.format,
                    ..Default::default()
                });
                if let Err(render_error) = ctx.json(&failure.response()) {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Failed to serialize {} report: {render_error}",
                        failure.command
                    );
                }
            } else {
                let _ = writeln!(std::io::stderr().lock(), "Error: {failure}");
            }
        } else if let Some(format) = format {
            let response: ApiResponse<()> = ApiResponse::err(label, top_level_api_error(&error));
            let ctx = OutputContext::new(OutputConfig {
                json: true,
                format,
                ..Default::default()
            });
            if let Err(render_error) = ctx.json(&response) {
                let _ = writeln!(std::io::stderr().lock(), "Error: {error:#}");
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "Error output failed: {render_error}"
                );
            }
        } else {
            let _ = writeln!(std::io::stderr().lock(), "Error: {error:#}");
        }
        std::process::exit(exit_code);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Discovery {
    Help(Vec<String>),
    Capabilities,
    Schema(String),
}

/// Ask clap who owns the first candidate flag. A trailing command can start
/// even without an explicit `--`. Only discovery may use an incomplete path
/// (e.g. `rch exec --help-json` with no command). Never dispatch these partial
/// matches or reinterpret a workload as RCH options.
fn discovery_request(args: &[OsString]) -> Option<Discovery> {
    let (index, flag) = args
        .iter()
        .enumerate()
        .skip(1)
        .take_while(|(_, arg)| *arg != "--")
        .find(|(_, arg)| *arg == "--help-json" || *arg == "--capabilities")?;
    let matches = Cli::command()
        .ignore_errors(true)
        .try_get_matches_from(&args[..=index])
        .ok()?;
    if flag == "--capabilities" {
        return (matches.get_one::<bool>("capabilities") == Some(&true))
            .then_some(Discovery::Capabilities);
    }
    if matches.get_one::<bool>("help_json") != Some(&true) {
        return None;
    }

    let mut path = Vec::new();
    let mut current = &matches;
    while let Some((name, subcommand)) = current.subcommand() {
        path.push(name.to_owned());
        current = subcommand;
    }
    // The remaining path may use slash notation, outside clap's grammar.
    // Skip separate option values (e.g. --color auto) using clap's declarations.
    let root = Cli::command();
    let mut option_value = false;
    for arg in &args[index + 1..] {
        if arg == "--" {
            break;
        }
        if option_value {
            option_value = false;
            continue;
        }
        let part = arg.to_string_lossy();
        if part.starts_with('-') {
            option_value = root.get_arguments().any(|option| {
                option.get_action().takes_values()
                    && (option
                        .get_long()
                        .is_some_and(|name| part.strip_prefix("--") == Some(name))
                        || option
                            .get_short()
                            .is_some_and(|short| part == format!("-{short}")))
            });
        } else {
            path.push(part.into_owned());
        }
    }
    Some(Discovery::Help(path))
}

async fn run(cli: Cli) -> Result<()> {
    use std::io::{IsTerminal, Write as _};
    use tracing_subscriber::Layer;

    // br-4zf3p: track CLI self-healing overrides in a process-global atomic
    // registry so config-loading sites can observe them without threading a
    // parameter through every command handler. Priority: CLI > env > config.
    if cli.no_self_healing {
        crate::self_healing_overrides::set_no_self_healing(true);
    }
    if cli.no_hook_auto_start {
        crate::self_healing_overrides::set_no_hook_auto_start(true);
    }

    // Initialize logging - ALWAYS use stderr to keep stdout clean for hook JSON
    let base_level = base_log_level_for_cli(&cli);
    let mut log_config = LogConfig::from_env(&base_level).with_stderr();
    if cli.verbose {
        log_config = log_config.with_level("debug");
    } else if cli.quiet {
        log_config = log_config.with_level("error");
    }
    // Logging is best-effort diagnostics and must NEVER hard-fail a command.
    // Most critically: a non-zero exit from the PreToolUse hook (the no-subcommand
    // path below) is interpreted by Claude Code as "deny" and BLOCKS the user's
    // command — so an init failure (e.g. an unwritable RCH_LOG_FILE directory)
    // must degrade to no-logging and continue, not propagate and exit non-zero.
    let otel = if reliability_metrics_requested(&cli) {
        match rch_telemetry::otlp::OtelMetrics::from_env() {
            Ok(exporter) => exporter,
            Err(error) => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "rch: OTLP metrics initialization failed ({error:#}); continuing"
                );
                None
            }
        }
    } else {
        None
    };
    let metrics_layer =
        otel.as_ref()
            .and_then(|exporter| match rch_telemetry::metrics::Metrics::new() {
                Ok(metrics) => Some(rch_telemetry::metrics::MetricsLayer::new(
                    metrics.with_otel(Some(exporter.clone())),
                )),
                Err(error) => {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "rch: metrics initialization failed ({error}); continuing"
                    );
                    None
                }
            });
    let color = if cli.no_color {
        ColorChoice::Never
    } else {
        ColorChoice::parse(&cli.color)
    };
    let logging = rch_common::logging::init_logging_with_options(
        &log_config,
        metrics_layer.map(|layer| {
            layer.with_filter(tracing_subscriber::filter::filter_fn(
                reliability_metrics_event_filter,
            ))
        }),
        color.enabled_for(std::io::stderr().is_terminal()),
    );
    let _logging_guards = match logging {
        Ok(guards) => Some(guards),
        Err(error) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "rch: logging initialization failed ({error:#}); continuing without logging"
            );
            None
        }
    };

    // br-4zf3p: emit one INFO event so agents (and `rch ... --verbose`)
    // can verify the CLI override actually took effect. Silent flags are
    // a footgun for agents debugging "why didn't --no-self-healing
    // disable my daemon auto-start?".
    let active_overrides = crate::self_healing_overrides::active_cli_overrides();
    if !active_overrides.is_empty() {
        tracing::info!(
            target: "rch::self_healing",
            overrides = ?active_overrides,
            "CLI self-healing overrides active"
        );
    }

    // Spawn background update check to warm cache (non-blocking)
    update::spawn_update_check_if_needed();

    // Create output context from CLI flags
    let format = resolve_output_format(cli.format.as_deref(), cli.json);
    let machine = machine_output_requested(cli.format.as_deref(), cli.json);
    let output_config = OutputConfig {
        json: machine,
        format,
        verbose: cli.verbose,
        quiet: cli.quiet,
        color,
        ..Default::default()
    };
    let ctx = Arc::new(OutputContext::new(output_config));
    if ctx.is_verbose() {
        tracing::debug!(target: "rch::verbose", mode = ?ctx.mode(), format = %ctx.format(), "verbose output enabled");
    }

    let result = dispatch_command(cli, Arc::clone(&ctx)).await;
    if let Some(exporter) = otel
        && let Err(error) = tokio::task::spawn_blocking(move || exporter.shutdown()).await
    {
        let _ = writeln!(
            std::io::stderr().lock(),
            "rch: OTLP metrics shutdown task failed ({error})"
        );
    }
    // Older handlers may discard a writer result. Never append a second
    // document to a partial one or report success after losing stdout.
    if let Some(error) = ctx.delivery_failure()
        && !result.as_ref().is_err_and(output_delivery_failed)
    {
        return Err(error.into());
    }
    result
}

async fn dispatch_command(cli: Cli, ctx: Arc<OutputContext>) -> Result<()> {
    // Agent-oriented mega-command. Handle before hook mode so `rch --robot-triage`
    // never waits for stdin when an agent is asking what to do next.
    if cli.robot_triage {
        return handle_robot_triage(&ctx);
    }

    // Handle --schema flag: output JSON Schema for command's JSON output format
    if cli.schema {
        return handle_schema_request(&cli.command);
    }

    // If no subcommand, we're being invoked as a hook
    match cli.command {
        None => {
            // If stdin is a TTY and hook mode is not forced, the user likely typed `rch`
            // interactively. Print a short hint instead of silently blocking on stdin.
            // RCH_HOOK_MODE=1 or RCH_JSON=1 force hook behavior (used by test harnesses).
            use std::io::IsTerminal;
            // Same truthiness rule as every other boolean env var in the repo,
            // so `RCH_JSON=false` cannot mean one thing here and another in
            // the output-mode decision (bd-e92eh).
            let forced_hook = env::var("RCH_HOOK_MODE")
                .is_ok_and(|v| rch_common::placement::env_truthy(&v))
                || env::var("RCH_JSON").is_ok_and(|v| rch_common::placement::env_truthy(&v));
            if !forced_hook && std::io::stdin().is_terminal() {
                eprintln!("rch runs in PreToolUse hook mode when invoked without a subcommand.");
                eprintln!("It is now waiting for a JSON hook request on stdin.");
                eprintln!();
                eprintln!("If you are a human at a terminal, try one of:");
                eprintln!("    rch --help          Full CLI help");
                eprintln!("    rch status          Show daemon and worker status");
                eprintln!("    rch hook test       Exercise the hook with a sample payload");
                eprintln!("    rch dashboard       Launch the TUI");
                eprintln!();
                eprintln!("To force hook mode anyway, set RCH_HOOK_MODE=1 or pipe JSON in.");
                eprintln!("Press Ctrl-D to send EOF (allows unchanged) or Ctrl-C to exit.");
            }
            // Install a panic hook that suppresses panic output and exits
            // 0 when invoked as a Claude Code hook. Without this, any
            // panic in classify/serde/cache propagates as a non-zero
            // exit, which Claude Code interprets as "deny" and BLOCKS
            // the agent's Bash command. True fail-open requires this.
            hook::install_hook_mode_panic_handler();
            // Running as PreToolUse hook - read from stdin, process, write to stdout
            hook::run_hook().await
        }
        Some(cmd) => match cmd {
            Commands::Init { yes, skip_test } => commands::init_wizard(yes, skip_test, &ctx).await,
            Commands::Daemon { action } => handle_daemon(action, &ctx).await,
            Commands::Workers { action } => handle_workers(action, &ctx).await,
            Commands::Status {
                workers,
                jobs,
                fleet,
                remediation,
            } => handle_status(workers, jobs, fleet, remediation, &ctx).await,
            Commands::Check => commands::check(&ctx).await,
            Commands::Queue { watch, follow } => commands::queue_status(watch, follow, &ctx).await,
            Commands::Jobs { all, action } => commands::jobs::run(action, all, &ctx).await,
            Commands::Cancel {
                build_id,
                all,
                force,
                yes,
                dry_run,
            } => commands::cancel_build(build_id, all, force, yes, dry_run, &ctx).await,
            Commands::Convergence { action } => commands::convergence::run(action, &ctx).await,
            Commands::Sync {
                force,
                worker,
                all,
                project,
                dry_run,
            } => commands::sync_force(force, worker, all, project, dry_run, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Gc { action },
            } => commands::rabs_gc::run_gc(action, &ctx).await,
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Action {
                        action: commands::rabs_gc::ActionAction::Show { key, cas_root },
                    },
            } => commands::why::show_action(&key, cas_root.as_deref(), "rabs action show", &ctx),
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Operation { action },
            } => commands::rabs_gc::run_operation(action, &ctx),
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Worker {
                        action: commands::rabs_gc::WorkerAction::Reconcile { worker, cas_root },
                    },
            } => commands::rabs_gc::run_worker_reconcile(worker, cas_root, &ctx).await,
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Doctor {
                        cas_root,
                        min_seq_lag,
                    },
            } => commands::rabs_gc::run_doctor(cas_root, min_seq_lag, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Verify { cas_root },
            } => commands::rabs_gc::run_verify(cas_root, &ctx).await,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Backup { action },
            } => commands::rabs_backup::run(action, &ctx),
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Object { action },
            } => commands::rabs_object::run(action, &ctx),
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Locate {
                        object_key,
                        cas_root,
                    },
            } => commands::rabs_gc::run_locate(object_key, cas_root, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Quarantine { action },
            } => commands::rabs_gc::run_quarantine(action, &ctx).await,
            Commands::Why { action } => commands::why::run(action, &ctx).await,
            Commands::Advise(args) => commands::advise::run(&args, &ctx),
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Inventory {
                        cas_root,
                        l2_root,
                        allow_namespace,
                    },
            } => commands::rabs_gc::run_inventory(cas_root, l2_root, allow_namespace, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::ReleaseVerdict { action },
            } => commands::rabs_gc::run_release_verdict(action, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Telemetry { cas_root },
            } => commands::rabs_gc::run_telemetry(cas_root, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Mode { action },
            } => commands::rabs_gc::run_mode(action, &ctx).await,
            Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Canary { action },
            } => commands::rabs_gc::run_canary(action, &ctx).await,
            Commands::Rabs {
                action:
                    commands::rabs_gc::RabsCommand::Rollback {
                        state_dir,
                        reason,
                        drained_in_flight,
                        remaining_in_flight,
                        drain_unconfirmed,
                        operation_id,
                    },
            } => {
                commands::rabs_gc::run_rollback(
                    state_dir,
                    reason,
                    drained_in_flight,
                    remaining_in_flight,
                    drain_unconfirmed,
                    operation_id,
                    &ctx,
                )
                .await
            }
            Commands::Config { action } => handle_config(action, &ctx).await,
            Commands::Cache { action } => handle_cache(action, &ctx).await,
            Commands::Footprints { action } => commands::footprints::run(action, &ctx).await,
            Commands::Gc {
                dry_run,
                apply,
                retained,
                scratch,
                workers,
                roots,
                worker_timeout,
            } => {
                handle_gc(
                    dry_run,
                    apply,
                    GcExtras { retained, scratch },
                    workers,
                    roots,
                    worker_timeout,
                    &ctx,
                )
                .await
            }
            Commands::Diagnose { command, dry_run } => {
                handle_diagnose(command, dry_run, &ctx).await
            }
            Commands::Admit {
                job,
                require_tool,
                worker,
                require_remote,
                command,
            } => handle_admit(job, require_tool, worker, require_remote, command, &ctx).await,
            Commands::Exec {
                base,
                dependency_base,
                clean_overlay,
                overlay_path,
                no_overlay,
                source_content_receipt,
                sync_only,
                job,
                result_dir,
                result_digest,
                result_dest,
                fresh_result_dirs,
                require_tool,
                worker,
                require_remote,
                detach,
                command,
            } => {
                #[cfg(unix)]
                if detach && !commands::detached::enter(&ctx, &command).await? {
                    return Ok(());
                }
                #[cfg(not(unix))]
                anyhow::ensure!(!detach, "--detach needs a Unix dispatcher");
                hook::run_exec(
                    base,
                    dependency_base,
                    clean_overlay,
                    overlay_path,
                    no_overlay,
                    source_content_receipt,
                    sync_only,
                    job,
                    result_dir,
                    result_digest,
                    result_dest,
                    fresh_result_dirs,
                    require_tool,
                    worker,
                    // Nobody watches over a detached build on this machine.
                    require_remote || detach,
                    command,
                    &ctx,
                )
                .await
                .inspect_err(|_| command_ledger::end_with_error())
            }
            Commands::Hook { action } => handle_hook(action, &ctx).await,
            Commands::Shim { action } => handle_shim(action, &ctx),
            Commands::Agents { action } => handle_agents(action, &ctx).await,
            Commands::Completions { action } => handle_completions(action, &ctx),
            Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                scope,
                watch,
                watch_interval,
                transitions_only,
                watch_snapshot,
                runbook,
                runbook_list,
                fleet,
                fleet_manifest,
                fleet_timeout_ms,
            } => {
                if fleet {
                    commands::fleet_compat_doctor::run_fleet_compat_doctor(
                        &ctx,
                        commands::fleet_compat_doctor::FleetDoctorOptions {
                            manifest: fleet_manifest,
                            timeout_ms: fleet_timeout_ms,
                        },
                    )
                    .await
                } else {
                    handle_doctor(
                        fix,
                        dry_run,
                        reliability,
                        check_schemas,
                        strict,
                        lenient,
                        scope,
                        watch,
                        watch_interval,
                        transitions_only,
                        watch_snapshot,
                        runbook,
                        runbook_list,
                        &ctx,
                    )
                    .await
                }
            }
            Commands::SelfTest {
                action,
                worker,
                all,
                project,
                timeout,
                debug,
                scheduled,
                smoke,
                soak,
                load,
                dry_run,
            } => {
                commands::self_test(
                    action, worker, all, project, timeout, debug, scheduled, smoke, soak, load,
                    dry_run, &ctx,
                )
                .await
            }
            Commands::Update {
                check,
                version,
                channel,
                fleet,
                rollback,
                verify,
                skip_verify,
                yes,
                dry_run,
                no_restart,
                drain_timeout,
                show_changelog,
            } => {
                handle_update(
                    &ctx,
                    check,
                    version,
                    channel,
                    fleet,
                    rollback,
                    verify,
                    yes,
                    dry_run,
                    skip_verify,
                    no_restart,
                    drain_timeout,
                    show_changelog,
                )
                .await
            }
            Commands::Fleet { action } => handle_fleet(action, &ctx).await,
            Commands::SpeedScore {
                worker,
                all,
                history,
                days,
                limit,
            } => commands::speedscore(worker, all, history, days, limit, &ctx).await,
            Commands::Dashboard {
                refresh,
                no_mouse,
                test_mode,
                mock_data,
                dump_state,
                high_contrast,
                color_blind,
            } => {
                let config = tui::TuiConfig {
                    refresh_interval_ms: refresh,
                    mouse_support: !no_mouse,
                    test_mode,
                    mock_data,
                    dump_state,
                    high_contrast,
                    color_blind,
                };
                tui::run_tui(config).await
            }
            Commands::Web { url, no_open } => handle_web(url, no_open, &ctx),
            Commands::Capabilities => handle_capabilities_command(&ctx),
            Commands::RobotDocs { action } => handle_robot_docs(action, &ctx),
            Commands::Error { sub } => handle_error_explain(sub, &ctx),
            Commands::Schema { action } => handle_schema_command(action, &ctx),
        },
    }
}

fn top_level_machine_output_requested(cli: &Cli) -> bool {
    machine_output_requested(cli.format.as_deref(), cli.json)
        || cli.schema
        || cli.robot_triage
        || env::var_os("TOON_DEFAULT_FORMAT").is_some_and(|value| !value.is_empty())
}

/// Build the error for a `--workers` filter naming an id that is not in
/// `workers.toml` (issue #58). A typo in a worker id is user input, not
/// internal state, so it surfaces as `RCH-E008` (`ConfigInvalidWorker`,
/// category `config`) rather than `RCH-E504`; JSON consumers that branch on
/// `category` must not escalate it as a daemon bug.
fn unknown_worker_filter_error(missing: &[&str], configured: &str) -> anyhow::Error {
    ApiError::from_code(ErrorCode::ConfigInvalidWorker)
        .with_details(format!(
            "unknown worker id(s) in --workers filter: {}; configured workers: {}",
            missing.join(", "),
            configured
        ))
        .into()
}

fn top_level_api_error(error: &anyhow::Error) -> ApiError {
    // Preserve typed errors in anyhow context as well as standard sources.
    // Anyhow context is downcastable through anyhow, but not its source chain.
    if let Some(api_error) = error
        .downcast_ref::<ApiError>()
        .or_else(|| error.chain().find_map(|e| e.downcast_ref::<ApiError>()))
    {
        return api_error.clone();
    }
    if let Some(invalid @ config_error::ConfigError::InvalidValue { suggestion, .. }) =
        error.downcast_ref::<config_error::ConfigError>()
    {
        // ApiError::new puts its argument in details and retains the
        // catalog's generic validation advice. Give the caller the actual
        // field and the remedy supplied by the configuration parser.
        return ApiError {
            message: invalid.to_string(),
            remediation: vec![suggestion.clone()],
            ..ApiError::from_code(ErrorCode::ConfigValidationError)
        };
    }
    let details = format!("{error:#}");
    if error.is::<rabs_cas::metadata_store::StoreError>() {
        return ApiError::from_code(ErrorCode::InternalStateError)
            .with_details(details)
            .with_remediation([
                "Check the selected CAS root and its owner. For offline maintenance, drain work and stop the owning rabsd before retrying",
            ]);
    }
    let code = if details.contains("TOML parse error")
        || details.contains("Invalid TOML syntax")
        || details.contains("Failed to parse workers config")
    {
        ErrorCode::ConfigParseError
    } else if details.contains("Failed to parse") || details.contains("Failed to decode") {
        ErrorCode::InternalSerdeError
    } else if details.contains("Failed to read") {
        ErrorCode::ConfigReadError
    } else {
        ErrorCode::InternalStateError
    };

    ApiError::from_code(code).with_details(details)
}

/// Handle 'rch schema' subcommands.
fn handle_schema_command(action: SchemaAction, ctx: &OutputContext) -> Result<()> {
    use rch_common::api::{export_schemas, generate_error_catalog};

    match action {
        SchemaAction::Export { output } => {
            let output_dir = output.unwrap_or_else(|| {
                // Default to docs/api/schemas/ relative to project root
                // Try to find project root via Cargo.toml or use current dir
                let cwd = std::env::current_dir().unwrap_or_default();
                cwd.join("docs").join("api").join("schemas")
            });

            let result = export_schemas(&output_dir)?;

            if ctx.is_json() {
                let response = ApiResponse::ok("schema export", result);
                ctx.json(&response)?;
            } else {
                println!(
                    "Exported {} schema files to {}",
                    result.files_generated, result.output_dir
                );
                for file in &result.files {
                    println!("  - {}", file);
                }
            }
            Ok(())
        }
        SchemaAction::List => {
            #[derive(serde::Serialize, schemars::JsonSchema)]
            struct SchemaListResponse {
                schemas: Vec<SchemaInfo>,
            }

            #[derive(serde::Serialize, schemars::JsonSchema)]
            struct SchemaInfo {
                name: String,
                description: String,
                filename: String,
            }

            let schemas = vec![
                SchemaInfo {
                    name: "API Response".to_string(),
                    description: "JSON Schema for the unified API response envelope".to_string(),
                    filename: "api-response.schema.json".to_string(),
                },
                SchemaInfo {
                    name: "API Error".to_string(),
                    description: "JSON Schema for error response structure".to_string(),
                    filename: "api-error.schema.json".to_string(),
                },
                SchemaInfo {
                    name: "Error Codes".to_string(),
                    description: "Machine-readable error code catalog with all RCH-Exxx codes"
                        .to_string(),
                    filename: "error-codes.json".to_string(),
                },
            ];

            if ctx.is_json() {
                let response = ApiResponse::ok("schema list", SchemaListResponse { schemas });
                ctx.json(&response)?;
            } else {
                println!("Available RCH API Schemas:\n");
                for schema in &schemas {
                    println!("  {} ({})", schema.name, schema.filename);
                    println!("    {}\n", schema.description);
                }

                // Also show error catalog stats
                let catalog = generate_error_catalog();
                println!("Error Catalog Statistics:");
                println!("  Categories: {}", catalog.categories.len());
                println!("  Error codes: {}", catalog.errors.len());
            }
            Ok(())
        }
    }
}

/// Raw documents (including discovery before CLI initialization) must report
/// failed writes and flushes just like OutputContext::json.
fn write_stdout_line(document: &str) -> Result<()> {
    ui::OutputWriter::stdout()
        .write_line_checked(document)
        .map_err(ui::context::OutputError::Delivery)?;
    Ok(())
}

/// Groups that publish schemas for the entire machine response. Older
/// payload-only schemas below retain their original root and definitions.
/// The wire names include historical spellings used by existing clients.
const ENVELOPE_SCHEMAS: &[(&str, &[&str])] = &[
    ("init", &["init"]),
    ("exec", &["exec"]),
    ("status", &["status", "status-fleet", "status-remediation"]),
    ("check", &["check"]),
    (
        "jobs",
        &[
            "jobs",
            "jobs pending",
            "jobs show",
            "jobs attach",
            "jobs cancel",
            "jobs forget",
            "jobs prune",
            "jobs recover",
        ],
    ),
    ("queue", &["queue"]),
    ("cancel", &["cancel"]),
    ("admit", &["admit"]),
    ("gc", &["gc"]),
    (
        "cache",
        &["cache.warm", "cache warm", "cache clean", "cache status"],
    ),
    (
        "fleet",
        &[
            "fleet deploy",
            "fleet rollback",
            "fleet status",
            "fleet verify",
            "fleet drain",
            "fleet history",
            "fleet doctor",
            "fleet.doctor.reliability",
        ],
    ),
    ("shim", &["shim install", "shim status", "shim uninstall"]),
    (
        "agents",
        &[
            "agents list",
            "agents status",
            "agents install-hook",
            "agents uninstall-hook",
        ],
    ),
    (
        "completions",
        &[
            "completions install",
            "completions uninstall",
            "completions status",
        ],
    ),
    (
        "self-test",
        &["self-test", "self-test status", "self-test history"],
    ),
    (
        "doctor",
        &[
            "doctor",
            "doctor.reliability",
            "doctor.fleet",
            "doctor runbook",
            "doctor.runbook.list",
        ],
    ),
    ("footprints", &["footprints show", "footprints forget"]),
    (
        "speedscore",
        &["speedscore", "speedscore list", "speedscore history"],
    ),
    ("update", &["update", "update check", "update verify"]),
];

fn envelope_commands(path: &str) -> Option<&'static [&'static str]> {
    // Only this leaf exports an envelope. The workers group still includes
    // payload-only schemas such as "workers list". Discovery works even
    // where the dispatcher can only return a platform error.
    if path == "workers policy" {
        return Some(&["workers policy"]);
    }
    ENVELOPE_SCHEMAS
        .iter()
        .find_map(|&(group, names)| (group == path || names.contains(&path)).then_some(names))
}

/// Permit discovery without supplying a required subcommand or operand.
/// Only accept a literal Clap path here. In particular, never interpret
/// a workload argument such as `rch exec -- app --schema` as discovery.
fn bare_schema_path(args: &[OsString]) -> Option<String> {
    let (_, args) = args.split_first()?;
    let path = match args {
        [flag, path @ ..] if flag == "--schema" => path,
        [path @ .., flag] if flag == "--schema" => path,
        _ => return None,
    };
    let root = Cli::command();
    let mut cmd = &root;
    let mut names = Vec::new();
    for part in path {
        cmd = cmd.find_subcommand(part.to_str()?)?;
        names.push(cmd.get_name());
    }
    let path = names.join(" ");
    envelope_commands(&path).map(|_| path)
}

fn response_schema<T: serde::Serialize + schemars::JsonSchema>() -> serde_json::Value {
    serde_json::json!(
        SchemaSettings::draft07()
            .into_generator()
            .into_root_schema_for::<ApiResponse<T>>()
    )
}

/// Exec preserves the workload command in a terminal receipt. Argument and
/// dispatch errors use the regular API failure envelope with command "exec".
fn exec_response_schema() -> serde_json::Value {
    use serde_json::json;
    let settings = || {
        SchemaSettings::draft07()
            .for_serialize()
            .with(|s| s.inline_subschemas = true)
            .into_generator()
    };
    let mut receipt = json!(settings().into_root_schema_for::<hook::ExecResultEnvelope<'static>>());
    receipt["properties"]["api_version"] = json!({"const":"1.0"});
    #[cfg(not(unix))]
    {
        receipt["properties"]["location"] = json!({"const":"local"});
        receipt["properties"]["outcome"] = json!({"const":"completed"});
    }
    #[cfg(unix)]
    constrain_unix_exec_receipt(&mut receipt);
    let mut failure = json!(settings().into_root_schema_for::<ApiResponse<()>>());
    failure["properties"]["command"] = json!({"const":"exec"});
    failure["properties"]["success"] = json!({"const":false});
    failure["allOf"] = json!([{
        "required":["command","error"], "properties":{"error":{"type":"object"}},
        "not":{"anyOf":[{"required":["outcome"]},{"required":["refusal"]}]}
    }]);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut answers = vec![receipt, failure];
    #[cfg(unix)]
    answers.push(json!({
        "type":"object",
        "description":"--detach: the build has started. Its result comes from rch jobs attach.",
        "required":["api_version","command","outcome","location","local_wrapper_id"],
        "properties":{
            "api_version":{"const":"1.0"}, "command":{"type":"string"},
            "outcome":{"const":"detached"}, "location":{"const":"remote"},
            "local_wrapper_id":{"type":"string","pattern":"^rchw-[0-9a-f-]{36}$"}
        }
    }));
    json!({
        "$schema":"http://json-schema.org/draft-07/schema#",
        "title":"rch exec", "oneOf":answers
    })
}

#[cfg(unix)]
fn constrain_unix_exec_receipt(receipt: &mut serde_json::Value) {
    use serde_json::json;
    receipt["properties"]["location"] = json!({"enum":["local","remote"]});
    receipt["properties"]["outcome"] = json!({"enum":[
        "completed", "refused", "synced", "collection_error", "deadline_exceeded",
        "cancelled", "disk_budget_exceeded", "transport_error", "source_receipt_error"
    ]});
    receipt["properties"]["payload_exit_code"] = json!({"type":"integer"});
    receipt["properties"]["result_digests"] = hook::result_digest_schema();
    receipt["allOf"] = json!([{
        "if":{"required":["result_digests"]},
        "then":{
            "required":["admission","remote_exit_code","worker_id"],
            "properties":{
                "location":{"const":"remote"},
                "outcome":{"enum":["completed","collection_error","deadline_exceeded"]},
                "admission":{"type":"object","properties":{"strict_remote":{"const":true}}}
            },
            "if":{"properties":{"result_digests":{"properties":{"status":{"const":"available"}}}}},
            "then":{"properties":{"admission":{"properties":{"terminal_acknowledged":{"const":true}}}}}
        }
    }]);
    receipt["properties"]["source_sync"] = json!({
        "type":"object","required":["roots"],"properties":{"roots":{"type":"array"}}
    });
    // Older refused receipts lack evidence. New evidence is meaningful only
    // on a refusal, which never reports a payload status.
    receipt["if"] = json!({"properties":{"outcome":{"const":"refused"}}});
    receipt["then"] = json!({
        "properties":{"refusal":{"type":"object"}},
        "not":{"anyOf":[{"required":["remote_exit_code"]},{"required":["payload_exit_code"]}]}
    });
    receipt["else"] = json!({
        "not":{"required":["refusal"]},
        "if":{"properties":{"outcome":{"const":"source_receipt_error"}}},
        "then":{
            "required":["remote_exit_code","error_code","fallback_reason"],
            "properties":{
                "remote_exit_code":{"type":"integer"},
                "location":{"const":"remote"},
                "error_code":{"const":"RCH_SOURCE_CONTENT_RECEIPT_REJECTED"}
            }
        }
    });
}

fn envelope_schema(path: &str, command: Option<&Commands>) -> Result<serde_json::Value> {
    use serde_json::json;
    let names = envelope_commands(path).ok_or_else(|| anyhow::anyhow!("No schema for {path}"))?;
    let mut schema = match path {
        "exec" => return Ok(exec_response_schema()),
        "init" => response_schema::<commands::InitResult>(),
        "check" => response_schema::<commands::CheckResponse>(),
        #[cfg(unix)]
        "workers policy" => response_schema::<commands::types::WorkerPolicyReport>(),
        "cache warm" => response_schema::<CacheWarmResponse>(),
        "completions install" => response_schema::<completions::InstallResult>(),
        "completions uninstall" => response_schema::<completions::UninstallResult>(),
        "completions status" => response_schema::<completions::CompletionsStatus>(),
        "doctor runbook" => response_schema::<RunbookReport>(),
        "self-test status" => response_schema::<status_types::SelfTestStatusResponseFromApi>(),
        "self-test history" => response_schema::<status_types::SelfTestHistoryResponseFromApi>(),
        "self-test" => {
            let mut schema = response_schema::<status_types::SelfTestRunResponseFromApi>();
            let run = schema["properties"]["data"].take();
            let smoke = json!({
                "type":"object",
                "required":["run_id","bead_id","mode","dry_run","plan","events","log_path"],
                "properties":{
                    "run_id":{"type":"string"}, "mode":{"enum":["smoke","soak"]},
                    "dry_run":{"type":"boolean"}, "events":{"type":"array"}, "plan":{"type":"object"}
                }
            });
            let load = json!({
                "type":"object",
                "required":["run_id","bead_id","schema_version","mode","dry_run","qualified",
                    "passed","outcomes","summary","scheduler_evidence","log_path","qualification_scope"],
                "properties":{
                    "schema_version":{"const":rch_common::storm_control::LOAD_REPORT_SCHEMA_VERSION},
                    "mode":{"const":"load"},
                    "qualification_scope":{"const":rch_common::storm_control::LOAD_SCOPE},
                    "dry_run":{"type":"boolean"}, "qualified":{"type":"boolean"},
                    "passed":{"type":"boolean"}, "outcomes":{"type":"array"}
                }
            });
            schema["properties"]["data"] = match command {
                Some(Commands::SelfTest { load: true, .. }) => load,
                Some(Commands::SelfTest { smoke: true, .. }) => smoke,
                _ => json!({"anyOf":[run, smoke, load]}),
            };
            schema
        }
        _ => json!(rch_common::api::schema::generate_api_response_schema()),
    };
    schema["title"] = json!(format!("rch {path} response"));
    schema["properties"]["api_version"] = json!({"const": "1.0"});
    schema["properties"]["command"] = match path {
        "cache warm" => json!({"enum":["cache warm","cache.warm"]}),
        "agents status" => json!({"enum":["agents status","agents list"]}),
        "fleet doctor" => json!({"enum":["fleet doctor","fleet.doctor.reliability"]}),
        "self-test" => json!({"const":"self-test"}),
        _ if path.contains(' ') => json!({"const":path}),
        _ => json!({"enum":names}),
    };
    schema["required"] = json!(["api_version", "timestamp", "command", "success"]);
    if path == "agents status" {
        let verification = SchemaSettings::draft07()
            .with(|settings| settings.inline_subschemas = true)
            .into_generator()
            .into_root_schema_for::<agent::HookDiscovery>();
        // The no-argument form delegates to agents list. Permit status
        // records produced before the optional verification field existed.
        schema["properties"]["data"] = json!({"anyOf":[
            {"type":"object","required":["kind","hook_status"],"properties":{
                "kind":{"type":"string"}, "hook_status":{"type":"string"},
                "verification":verification
            }},
            {"type":"object","required":["agents","total","detected"],"properties":{
                "agents":{"type":"array"}, "total":{"type":"integer"}, "detected":{"type":"integer"}
            }}
        ]});
    }
    // The following views are built from dynamic records. Constrain the
    // stable fields without freezing every worker's optional telemetry.
    let fields = match path {
        "queue" => json!({
            "active_builds":{"type":"array"}, "queued_builds":{"type":"array"},
            "queue_depth":{"type":"integer"}, "workers_total":{"type":"integer"},
            "slots_available":{"type":"integer"}, "slots_total":{"type":"integer"}
        }),
        // The counts are not required: `jobs --all` has every job instead.
        "jobs" | "jobs pending" => json!({
            "complete":{"type":"boolean"}, "jobs":{"type":"array"}, "journal_errors":{"type":"array"}
        }),
        "jobs prune" => json!({
            "apply":{"type":"boolean"}, "older_than_secs":{"type":"integer","minimum":1},
            "complete":{"type":"boolean"},
            "report":{"type":"object","required":["errors","reclaimed"],"properties":{
                "errors":{"type":"array"}, "reclaimed":{"type":"array"}
            }}
        }),
        "admit" => json!({
            "command":{"type":"string"}, "compound":{"type":"array"},
            "is_compilation":{"type":"boolean"}, "observation":{"type":"string"}
        }),
        "agents list" => json!({
            "agents":{"type":"array"}, "total":{"type":"integer"}, "detected":{"type":"integer"}
        }),
        _ => serde_json::Value::Null,
    };
    if let Some(properties) = fields.as_object() {
        schema["properties"]["data"] = json!({
            "type":"object", "required":properties.keys().collect::<Vec<_>>(), "properties":properties
        });
        schema["properties"]["command"] = json!({"const":path});
    }
    // Load, GC and job history failures can carry both an error and a report.
    schema["if"] = json!({"properties":{"success":{"const":true}}});
    schema["then"] = json!({"required":["data"], "properties":{"data":{"not":{"type":"null"}}}});
    schema["else"] = json!({"required":["error"], "properties":{"error":{"type":"object"}}});
    if matches!(path, "jobs" | "jobs pending" | "jobs prune") {
        let history = |complete: bool| {
            let errors = if complete {
                json!({"maxItems":0})
            } else {
                json!({"minItems":1})
            };
            let mut fields = json!({"complete":{"const":complete}});
            if path == "jobs prune" {
                fields["report"] = json!({"properties":{"errors":errors}});
            } else {
                fields["journal_errors"] = errors;
            }
            json!({"properties":fields})
        };
        schema["then"]["properties"]["data"] = history(true);
        // A failure before enumeration can still have no report at all.
        schema["else"]["if"] = json!({"properties":{"error":{"properties":{
            "code":{"const":ErrorCode::BuildJobHistoryIncomplete.code_string()}
        },"required":["code"]}}});
        schema["else"]["then"] = json!({"required":["data"],"properties":{"data":history(false)}});
    }
    if matches!(path, "jobs show" | "jobs attach" | "jobs recover") {
        // Optional for older peers and nonterminal reports. Null is an
        // explicit absence of validated job delivery evidence.
        schema["then"]["properties"]["data"] = json!({
            "type":"object","properties":{"job_result":{"anyOf":[
                {"type":"null"},
                {"type":"object","required":["version","payload_exit_code","initial_exit_code",
                    "initial_delivery","delivery","daemon_exit_code"],
                 "properties":{
                    "version":{"const":1},
                    "payload_exit_code":{"type":"integer","minimum":0,"maximum":255},
                    "initial_exit_code":{"type":"integer"},
                    "initial_delivery":{"enum":["not_requested","pending","collection_error","delivered"]},
                    "delivery":{"enum":["not_requested","pending","collection_error","delivered"]},
                    "daemon_exit_code":{"type":["integer","null"]}
                 }}
            ]},
            "abandoned_result_destination":{"enum":["missing","device_changed"]},
            // rchd's own exit for a recovered build. With exit_code 120 and 130
            // here, the build was cancelled, not refused (bd-f2wt5): `jobs show`
            // says `cancelled: true`, attach and recover `status: "cancelled"`.
            "daemon_exit_code":{"type":["integer","null"]},
            "cancelled":{"type":"boolean"},
            // Only after `jobs recover --without-outputs` (bd-d4out): the
            // job's exit_code can be 102 although its command succeeded.
            "outputs_given_up":{"const":true},
            "command_exit_code":{"type":["integer","null"]}}
        });
    }
    if path == "jobs show" {
        // A missing discriminator must not turn a malformed verification
        // into an ordinary job status or a historical digest lookup.
        let inspection_fields = json!({"anyOf":[
            {"required":["historical"]},{"required":["current"]},
            {"required":["blake3"]},{"required":["current_blake3"]}
        ]});
        let inspection = json!({
            "type":"object",
            "required":["version","wrapper_id","relative_path","historical","current","reason",
                "guidance","blake3","current_blake3"],
            "not":{"anyOf":[{"required":["observed_admission"]},{"required":["result_digests"]}]},
            "if":{"properties":{"historical":{"enum":["published","absent"]}}},
            "then":{
                "required":["remote_build_id","worker_id","command_fingerprint","result_dir",
                    "payload_exit_code","wrapper_exit_code","delivery"],
                "properties":{"wrapper_id":{"type":"string"},"relative_path":{"type":"string"}}
            },
            "properties":{
                "version":{"const":1},
                "wrapper_id":{"type":["string","null"]},
                "relative_path":{"type":["string","null"]},
                "remote_build_id":{"type":"string","pattern":"^[1-9][0-9]*$"},
                "worker_id":{"type":"string"},
                "command_fingerprint":{"type":"string","pattern":"^blake3:[0-9a-f]{64}$"},
                "result_dir":{"type":"string"},
                "payload_exit_code":{"type":"integer","minimum":0,"maximum":255},
                "wrapper_exit_code":{"type":"integer"},
                "delivery":{"enum":["delivered","collection_error"]},
                "historical":{"enum":["published","absent","pending","unavailable","invalid"]},
                "current":{"enum":["unchecked","unchanged","changed","missing","unverifiable"]},
                "blake3":{"type":["string","null"],"pattern":"^[0-9a-f]{64}$"},
                "current_blake3":{"type":["string","null"],"pattern":"^[0-9a-f]{64}$"},
                "reason":{"type":"string"},"guidance":{"type":"string"}
            }
        });
        // inspect_at observes the current path only after proving publication.
        // A failed observation can still carry the original published digest.
        let observation = |historical: &str, current: &str, reasons: &[&str]| {
            let published = historical == "published";
            let hashed = matches!(current, "unchanged" | "changed");
            json!({"properties":{
                "historical":{"const":historical},"current":{"const":current},
                "blake3":{"type":if published { "string" } else { "null" }},
                "current_blake3":{"type":if hashed { "string" } else { "null" }},
                "reason":{"enum":reasons}
            }})
        };
        schema["then"]["properties"]["data"]["if"] = inspection_fields.clone();
        schema["then"]["properties"]["data"]["then"] = json!({"allOf":[
            inspection, observation("published", "unchanged", &["match"])
        ]});
        schema["else"]["if"] = json!({"properties":{"error":{"properties":{
            "code":{"const":ErrorCode::BuildJobResultUnverified.code_string()}
        },"required":["code"]}}});
        let failed_inspection = json!({"allOf":[inspection,{"oneOf":[
            observation("published", "changed", &["digest_mismatch"]),
            observation("published", "missing", &["file_missing"]),
            observation("published", "unverifiable", &["file_limit", "unsafe_or_unstable"]),
            observation("absent", "unchecked", &["not_published"]),
            observation("pending", "unchecked", &["unacknowledged", "incomplete_phase"]),
            observation("invalid", "unchecked", &["invalid_request", "invalid_history"]),
            observation("unavailable", "unchecked", &[
                "history_busy", "history_missing", "history_limit", "unbound_history",
                "undeclared_path", "delivery_failed", "no_journal"
            ])
        ]}]});
        #[cfg(unix)]
        let failed_inspection = {
            let lookup = hook::digest_lookup_schema();
            schema["then"]["properties"]["data"]["allOf"] = json!([{
                "if":{"anyOf":[{"required":["observed_admission"]},{"required":["result_digests"]}]},
                "then":{"allOf":[lookup,{
                    "required":["result_digests","observed_admission"],
                    "properties":{
                        "reason":{"const":"matched"},
                        "observed_admission":{"type":"object","properties":{
                            "terminal_acknowledged":{"const":true}
                        }},
                        "result_digests":{"properties":{"status":{"const":"available"}}}
                    }
                }]}
            }]);
            json!({"oneOf":[failed_inspection,{"allOf":[lookup,{
                "required":["observed_admission"],
                "not":{"anyOf":[{"required":["result_digests"]},inspection_fields]},
                "properties":{"reason":{"not":{"const":"matched"}}}
            }]}]})
        };
        schema["else"]["then"] = json!({"required":["data"],"properties":{
            "data":failed_inspection
        }});
    }
    if path == "jobs" || path.starts_with("jobs ") {
        // Keep the generic error contract for usage, contention, deadlines
        // and older clients. Only the new lookup codes require a reason.
        let lookup = |code: ErrorCode, reasons: &[&str]| {
            json!({
                "if":{"required":["code"],"properties":{"code":{"const":code.code_string()}}},
                "then":{"required":["context"],"properties":{"context":{
                    "type":"object","required":["reason"],"properties":{"reason":{"enum":reasons}}
                }}}
            })
        };
        schema["else"]["properties"]["error"]["allOf"] = json!([
            lookup(
                ErrorCode::BuildJobHistoryNotFound,
                &["directory_not_found", "journal_not_found"]
            ),
            lookup(
                ErrorCode::BuildJobHistoryUnreadable,
                &[
                    "unsafe_directory",
                    "unsafe_journal",
                    "non_regular",
                    "directory_access_denied",
                    "journal_access_denied",
                    "directory_open_failed",
                    "journal_open_failed",
                    "directory_unverified",
                    "journal_read_failed"
                ]
            ),
            lookup(
                ErrorCode::BuildJobHistoryInvalid,
                &[
                    "oversized_journal",
                    "malformed_journal",
                    "unsupported_journal",
                    "identity_mismatch"
                ]
            )
        ]);
    }
    Ok(schema)
}

fn write_envelope_schema(path: &str, command: Option<&Commands>) -> Result<()> {
    let schema = envelope_schema(path, command)?;
    write_stdout_line(&serde_json::to_string_pretty(&schema)?)
}

/// Handle --schema for the requested command's JSON output format.
fn handle_schema_request(command: &Option<Commands>) -> Result<()> {
    write_stdout_line(&schema_json_for_command(command)?)
}

fn schema_json_for_command(command: &Option<Commands>) -> Result<String> {
    use commands::{
        ConfigDiffResponse, ConfigDoctorResponse, ConfigGetResponse, ConfigLintResponse,
        ConfigResetResponse, ConfigShowResponse, ConfigValidationResponse, DaemonStatusResponse,
        DiagnoseResponse, HookActionResponse, WorkersListResponse,
    };

    let schema_json =
        match command {
            Some(Commands::Config { action }) => match action {
                ConfigAction::Lint => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigLintResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Doctor => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigDoctorResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Diff => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigDiffResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Show { .. } => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigShowResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Get { .. } => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigGetResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Reset { .. } => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigResetResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                ConfigAction::Validate => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<ConfigValidationResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                _ => {
                    eprintln!(
                        "No JSON Schema available for 'config {}' output",
                        action.as_str()
                    );
                    std::process::exit(1);
                }
            },
            Some(Commands::Workers { action }) => match action {
                WorkersAction::List { .. } => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<WorkersListResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                _ => {
                    eprintln!(
                        "No JSON Schema available for 'workers {}' output",
                        action.as_str()
                    );
                    std::process::exit(1);
                }
            },
            Some(Commands::Daemon { action }) => match action {
                DaemonAction::Status => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<DaemonStatusResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                _ => {
                    eprintln!(
                        "No JSON Schema available for 'daemon {}' output",
                        action.as_str()
                    );
                    std::process::exit(1);
                }
            },
            Some(Commands::Diagnose { .. }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<DiagnoseResponse>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Why {
                action: commands::why::WhyAction::Action { .. },
            })
            | Some(Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Action { .. },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::why::ActionExplanation>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Why {
                action:
                    commands::why::WhyAction::Miss {
                        prior_key: Some(_), ..
                    },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::why::StoredMissExplanation>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Why {
                action: commands::why::WhyAction::Miss { .. },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::why::MissExplanation>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Why {
                action: commands::why::WhyAction::Refusal { .. },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::why::RefusalExplanation>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Why {
                action: commands::why::WhyAction::Fragmentation { .. },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::why::FragmentationReport>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Telemetry { .. },
            }) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::rabs_gc::CasTelemetryReceipt>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Convergence { action }) => {
                let schema = match action {
                commands::convergence::ConvergenceAction::Status { .. } => SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::convergence::ConvergenceStatusOutput>(),
                commands::convergence::ConvergenceAction::DryRun { .. } => SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::convergence::ConvergenceDryRunOutput>(),
                commands::convergence::ConvergenceAction::Repair { .. } => SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::convergence::ConvergenceRepairOutput>(),
            };
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Advise(_)) => {
                let schema = SchemaSettings::draft07()
                    .into_generator()
                    .into_root_schema_for::<commands::advise::AdviseReport>();
                serde_json::to_string_pretty(&schema)?
            }
            Some(Commands::Hook { action }) => match action {
                HookAction::Install { .. } | HookAction::Uninstall { .. } | HookAction::Status => {
                    let schema = SchemaSettings::draft07()
                        .into_generator()
                        .into_root_schema_for::<HookActionResponse>();
                    serde_json::to_string_pretty(&schema)?
                }
                _ => {
                    eprintln!(
                        "No JSON Schema available for 'hook {}' output",
                        action.as_str()
                    );
                    std::process::exit(1);
                }
            },
            None => {
                eprintln!("Usage: rch --schema <command> [subcommand]");
                eprintln!();
                eprintln!("Available schemas:");
                for (group, _) in ENVELOPE_SCHEMAS {
                    eprintln!("  rch --schema {group}");
                }
                eprintln!("  rch --schema config lint       # ConfigLintResponse");
                eprintln!("  rch --schema config diff       # ConfigDiffResponse");
                eprintln!("  rch --schema config show       # ConfigShowResponse");
                eprintln!("  rch --schema config get        # ConfigGetResponse");
                eprintln!("  rch --schema config reset      # ConfigResetResponse");
                eprintln!("  rch --schema config validate   # ConfigValidationResponse");
                eprintln!("  rch --schema workers list      # WorkersListResponse");
                eprintln!("  rch --schema daemon status     # DaemonStatusResponse");
                eprintln!("  rch --schema convergence status   # ConvergenceStatusOutput");
                eprintln!("  rch --schema convergence dry-run  # ConvergenceDryRunOutput");
                eprintln!("  rch --schema convergence repair   # ConvergenceRepairOutput");
                eprintln!("  rch --schema diagnose <cmd>    # DiagnoseResponse");
                eprintln!("  rch --schema hook install      # HookActionResponse");
                eprintln!("  rch --schema advise            # AdviseReport");
                std::process::exit(0);
            }
            _ => {
                eprintln!("No JSON Schema available for this command");
                std::process::exit(1);
            }
        };

    Ok(schema_json)
}

/// JSON structure for --help-json output.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct HelpJsonOutput {
    name: String,
    version: String,
    about: Option<String>,
    subcommands: Vec<SubcommandHelp>,
    global_flags: Vec<ArgHelp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    arguments: Vec<ArgHelp>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct SubcommandHelp {
    name: String,
    about: Option<String>,
    aliases: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    subcommands: Vec<SubcommandHelp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    arguments: Vec<ArgHelp>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct ArgHelp {
    name: String,
    short: Option<char>,
    long: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<String>,
    required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_value: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    possible_values: Vec<String>,
}

/// Handle --help-json flag early (before full clap parsing).
/// Accepts a subcommand path either as space-separated parts (`workers list`)
/// or slash-separated parts (`workers/list`).
fn handle_help_json_early(subcommand_path: &[String]) -> Result<()> {
    let cmd = Cli::command();

    let output = if subcommand_path.is_empty() {
        // Full CLI structure
        build_help_json(&cmd)
    } else {
        // Find the specific subcommand (supporting nested lookups like "workers/list")
        let mut current_cmd = &cmd;
        let mut traversed = Vec::new();

        for raw_part in subcommand_path {
            for part in raw_part.split('/').filter(|part| !part.is_empty()) {
                traversed.push(part.to_string());
                match current_cmd.get_subcommands().find(|s| {
                    s.get_name() == part || s.get_all_aliases().any(|alias| alias == part)
                }) {
                    Some(sub) => current_cmd = sub,
                    None => {
                        eprintln!("Unknown subcommand path: {}", traversed.join("/"));
                        eprintln!(
                            "Try a valid path from `rch --help-json`, for example: rch --help-json workers/list"
                        );
                        std::process::exit(1);
                    }
                }
            }
        }
        build_help_json(current_cmd)
    };

    write_stdout_line(&serde_json::to_string_pretty(&output)?)
}

fn build_help_json(cmd: &clap::Command) -> HelpJsonOutput {
    HelpJsonOutput {
        name: cmd.get_name().to_string(),
        version: cmd.get_version().map(|v| v.to_string()).unwrap_or_default(),
        about: cmd.get_about().map(|a| a.to_string()),
        subcommands: cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set())
            .map(build_subcommand_help)
            .collect(),
        global_flags: cmd
            .get_arguments()
            .filter(|a| a.is_global_set() && a.get_id() != "help" && a.get_id() != "version")
            .map(build_arg_help)
            .collect(),
        arguments: cmd
            .get_arguments()
            .filter(|a| !a.is_global_set() && a.get_id() != "help" && a.get_id() != "version")
            .map(build_arg_help)
            .collect(),
    }
}

fn build_subcommand_help(cmd: &clap::Command) -> SubcommandHelp {
    SubcommandHelp {
        name: cmd.get_name().to_string(),
        about: cmd.get_about().map(|a| a.to_string()),
        aliases: cmd.get_all_aliases().map(|s| s.to_string()).collect(),
        subcommands: cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set())
            .map(build_subcommand_help)
            .collect(),
        arguments: cmd
            .get_arguments()
            .filter(|a| a.get_id() != "help" && a.get_id() != "version")
            .map(build_arg_help)
            .collect(),
    }
}

fn build_arg_help(arg: &clap::Arg) -> ArgHelp {
    ArgHelp {
        name: arg.get_id().to_string(),
        short: arg.get_short(),
        long: arg.get_long().map(|s| s.to_string()),
        help: arg.get_help().map(|h| h.to_string()),
        required: arg.is_required_set(),
        default_value: arg
            .get_default_values()
            .first()
            .map(|v| v.to_string_lossy().to_string()),
        possible_values: arg
            .get_possible_values()
            .iter()
            .map(|v| v.get_name().to_string())
            .collect(),
    }
}

/// JSON structure for --capabilities output.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct CapabilitiesOutput {
    /// Agent-facing contract version for this capability payload.
    contract_version: String,
    /// Schema identifier for this payload shape.
    schema_version: String,
    /// RCH version
    version: String,
    /// Build timestamp if available
    #[serde(skip_serializing_if = "Option::is_none")]
    build_timestamp: Option<String>,
    /// Supported compilation runtimes
    runtimes: Vec<RuntimeCapability>,
    /// Available CLI commands
    commands: Vec<CommandCapability>,
    /// Feature flags and their status
    features: Vec<FeatureCapability>,
    /// Supported hook formats
    hook_formats: Vec<String>,
    /// Machine-readable output formats
    output_formats: Vec<String>,
    /// Semantic process exit codes used by CLI commands.
    exit_codes: Vec<ExitCodeCapability>,
    /// Environment variables that affect RCH behavior.
    env_vars: Vec<EnvVarCapability>,
    /// Copy-paste-ready commands agents should try first.
    recommended_commands: Vec<RecommendedCommand>,
    /// Stable reason/error code families agents can discover and look up.
    reason_code_families: Vec<ReasonCodeFamily>,
    /// Placement / fallback policies (fail-open, force-remote, proof, queue).
    policies: Vec<PolicyCapability>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RuntimeCapability {
    name: String,
    description: String,
    /// File extensions associated with this runtime
    extensions: Vec<String>,
    /// Example commands that trigger this runtime
    example_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct CommandCapability {
    name: String,
    description: String,
    /// Brief category: "setup", "monitoring", "management", "configuration"
    category: String,
    /// Alternate command names accepted by clap.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    /// Wire command names covered by this group's full --schema response.
    #[serde(skip_serializing_if = "Option::is_none")]
    response_schema_commands: Option<Vec<String>>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct FeatureCapability {
    name: String,
    description: String,
    enabled: bool,
}

// Keep this aligned with the hook_windows and transfer_stub module selection.
// Worker platform and live readiness are separate admission decisions.
const CLIENT_HAS_UNIX_TRANSPORT: bool = cfg!(unix);

const CLIENT_EXEC_GUIDANCE: &str = if CLIENT_HAS_UNIX_TRANSPORT {
    "This client supports remote execution. Check rch admit before submitting a job. \
     Local fallback requires policy permission and is forbidden with --require-remote."
} else {
    "This client has no remote transport. Use a Unix client for remote jobs. \
     --require-remote fails before local launch."
};

fn client_features(unix_transport: bool) -> [FeatureCapability; 7] {
    [
        (
            "client-project-id",
            "Derive a project ID from a local path",
            true,
        ),
        ("client-rchignore", "Parse local .rchignore patterns", true),
        (
            "client-source-transfer",
            "Upload sources through the Unix client",
            unix_transport,
        ),
        (
            "client-force-invalidation",
            "Invalidate a managed cache on a POSIX worker",
            unix_transport,
        ),
        (
            "client-remote-execution",
            "Dispatch remote builds and jobs",
            unix_transport,
        ),
        (
            "client-result-delivery",
            "Retrieve and publish remote outputs",
            unix_transport,
        ),
        (
            "client-artifact-manifest",
            "Verify a job-bound artifact manifest after transfer",
            false,
        ),
    ]
    .map(|(name, description, enabled)| FeatureCapability {
        name: name.to_owned(),
        description: description.to_owned(),
        enabled,
    })
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct ExitCodeCapability {
    code: i32,
    meaning: String,
    agent_action: String,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct EnvVarCapability {
    name: String,
    effect: String,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RecommendedCommand {
    command: String,
    purpose: String,
}

/// A family of stable reason/error codes agents can discover and look up.
///
/// The large catalogs (`RCH-E`, `RCH-R`) are enumerable at runtime via
/// `rch error list --json`; the small incident registry (`RCH-I`) is enumerated
/// in full here because it is not (yet) resolvable through `rch error explain`.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct ReasonCodeFamily {
    /// Stable code prefix, e.g. "RCH-E", "RCH-R", "RCH-I".
    family: String,
    /// Human-readable family name.
    name: String,
    /// What this family covers.
    description: String,
    /// Inclusive code range, e.g. "RCH-E001..RCH-E599".
    code_range: String,
    /// Command (or surface) that explains a single code from this family.
    lookup: String,
    /// Command (or surface) that enumerates this family.
    enumerate: String,
    /// Representative or (for small families) exhaustive code list.
    examples: Vec<ReasonCodeExample>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct ReasonCodeExample {
    code: String,
    meaning: String,
}

/// A placement / fallback policy an agent can rely on.
///
/// Proof-mode (`require_remote`, fail-closed) and force-mode (`force_remote`,
/// fail-open) are the two most-conflated controls; making them first-class here
/// keeps the fail-open vs fail-closed distinction discoverable instead of
/// folklore.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct PolicyCapability {
    /// Stable policy id, e.g. "fail_open", "force_remote", "require_remote".
    id: String,
    /// Governing environment variable, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    env_var: Option<String>,
    /// What the policy does.
    behavior: String,
    /// Reason code emitted when the policy refuses or falls back, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason_code: Option<String>,
    /// What an agent should do to observe or act on this policy.
    next_action: String,
}

fn build_capabilities_output() -> CapabilitiesOutput {
    CapabilitiesOutput {
        contract_version: "rch.capabilities.v1".to_string(),
        schema_version: "1.1".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        build_timestamp: option_env!("RCH_BUILD_TIMESTAMP").map(|s| s.to_string()),
        runtimes: vec![
            RuntimeCapability {
                name: "rust".to_string(),
                description: "Rust/Cargo compilation".to_string(),
                extensions: vec!["rs".to_string()],
                example_commands: vec![
                    "cargo build".to_string(),
                    "cargo test".to_string(),
                    "cargo check".to_string(),
                    "rustc".to_string(),
                ],
            },
            RuntimeCapability {
                name: "bun".to_string(),
                description: "Bun JavaScript/TypeScript runtime".to_string(),
                extensions: vec![
                    "js".to_string(),
                    "ts".to_string(),
                    "jsx".to_string(),
                    "tsx".to_string(),
                ],
                example_commands: vec!["bun test".to_string(), "bun typecheck".to_string()],
            },
            RuntimeCapability {
                name: "node".to_string(),
                description: "Node.js/npm/TypeScript capability detection and typechecking"
                    .to_string(),
                extensions: vec!["js".to_string(), "ts".to_string(), "mjs".to_string()],
                example_commands: vec![
                    "tsc --noEmit".to_string(),
                    "npx tsc --noEmit".to_string(),
                    "node --version".to_string(),
                    "npm --version".to_string(),
                ],
            },
            RuntimeCapability {
                name: "go".to_string(),
                description: "Go compilation and testing".to_string(),
                extensions: vec!["go".to_string()],
                example_commands: vec![
                    "go build ./...".to_string(),
                    "go test ./...".to_string(),
                    "go vet ./...".to_string(),
                ],
            },
            RuntimeCapability {
                name: "nix".to_string(),
                description: "Nix build and flake evaluation".to_string(),
                extensions: vec!["nix".to_string()],
                example_commands: vec![
                    "nix build".to_string(),
                    "nix flake check".to_string(),
                    "nix develop".to_string(),
                ],
            },
            RuntimeCapability {
                name: "zig".to_string(),
                description: "Zig compilation and cargo-zigbuild cross-compilation".to_string(),
                extensions: vec!["zig".to_string(), "rs".to_string()],
                example_commands: vec![
                    "cargo zigbuild --release".to_string(),
                    "zig build".to_string(),
                ],
            },
            RuntimeCapability {
                name: "c-cpp".to_string(),
                description: "C and C++ compiler commands".to_string(),
                extensions: vec!["c".to_string(), "cc".to_string(), "cpp".to_string()],
                example_commands: vec![
                    "gcc -o main main.c".to_string(),
                    "clang++ -O2 -o app main.cpp".to_string(),
                ],
            },
            RuntimeCapability {
                name: "build-systems".to_string(),
                description: "Make, CMake, Ninja, and Meson build commands".to_string(),
                extensions: vec![],
                example_commands: vec![
                    "make".to_string(),
                    "cmake --build build".to_string(),
                    "ninja".to_string(),
                    "meson compile -C build".to_string(),
                ],
            },
        ],
        commands: command_capabilities(),
        features: vec![
            FeatureCapability {
                name: "rich-ui".to_string(),
                description: "Rich terminal UI with colors and formatting".to_string(),
                enabled: cfg!(feature = "rich-ui"),
            },
            FeatureCapability {
                name: "json-output".to_string(),
                description: "Machine-readable JSON output via --json flag".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "toon-output".to_string(),
                description: "TOON protocol output via --format=toon".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "job-result-digests-v1".to_string(),
                description: "rch exec --job --result-dir DIR --result-digest DIR/FILE returns selected publication evidence in JSON or TOON".to_string(),
                enabled: cfg!(unix),
            },
            FeatureCapability {
                name: "job-result-digest-lookup-v1".to_string(),
                description: "rch jobs show ID --result-digest DIR/FILE compares a saved admission against retained local publication evidence".to_string(),
                enabled: cfg!(unix),
            },
            FeatureCapability {
                name: "schema-introspection".to_string(),
                description: "JSON Schema generation via --schema flag".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "gemini-shell-hook-registration".to_string(),
                description: "Gemini CLI 0.49.0 BeforeTool settings and run_shell_command overrides. Check discovery and enablement in Gemini /hooks."
                    .to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "codex-user-hook-registration".to_string(),
                description: "Codex Bash PreToolUse settings. Use rch agents status codex --verify for local discovery on Codex 0.179.0 or 0.180.0. Review trust in /hooks."
                    .to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "capabilities-command".to_string(),
                description: "Agent-readable capability report via `rch capabilities --json`"
                    .to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "robot-docs".to_string(),
                description: "In-tool agent handbook via `rch robot-docs guide`".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "robot-triage".to_string(),
                description: "Agent mega-command via `rch --robot-triage --json`".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "shell-completions".to_string(),
                description: "Tab completion for bash, zsh, fish, etc.".to_string(),
                enabled: true,
            },
            FeatureCapability {
                name: "tui-dashboard".to_string(),
                description: "Interactive terminal dashboard".to_string(),
                enabled: true,
            },
        ]
        .into_iter()
        .chain(client_features(CLIENT_HAS_UNIX_TRANSPORT))
        .collect(),
        hook_formats: vec![
            "claude-code-pre-tool-use".to_string(),
            "gemini-cli".to_string(),
        ],
        output_formats: vec!["json".to_string(), "toon".to_string(), "human".to_string()],
        exit_codes: exit_code_capabilities(),
        env_vars: env_var_capabilities(),
        recommended_commands: recommended_commands(),
        reason_code_families: reason_code_families(),
        policies: policies(),
    }
}

/// Handle --capabilities flag: output raw RCH capabilities for machine discovery.
fn handle_capabilities() -> Result<()> {
    let output = build_capabilities_output();

    write_stdout_line(&serde_json::to_string_pretty(&output)?)
}

fn handle_capabilities_command(ctx: &OutputContext) -> Result<()> {
    let output = build_capabilities_output();
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("capabilities", output))?;
    } else {
        ctx.header("RCH Capabilities");
        ctx.key_value("Contract", &output.contract_version);
        ctx.key_value("Version", &output.version);
        ctx.key_value("Client OS", std::env::consts::OS);
        for feature in &output.features {
            if feature.name.starts_with("client-") {
                ctx.key_value(
                    &feature.description,
                    if feature.enabled {
                        "supported"
                    } else {
                        "unsupported"
                    },
                );
            }
        }
        ctx.key_value("Commands", &output.commands.len().to_string());
        ctx.key_value("Output formats", &output.output_formats.join(", "));
        ctx.key_value(
            "Reason-code families",
            &output
                .reason_code_families
                .iter()
                .map(|f| f.family.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        ctx.key_value(
            "Policies",
            &output
                .policies
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        ctx.print("");
        ctx.print("Recommended agent entry points:");
        for command in &output.recommended_commands {
            ctx.print(&format!("  {}  # {}", command.command, command.purpose));
        }
    }
    Ok(())
}

fn command_capabilities() -> Vec<CommandCapability> {
    Cli::command()
        .get_subcommands()
        .filter(|cmd| !cmd.is_hide_set() && cmd.get_name() != "help")
        .map(|cmd| {
            let name = cmd.get_name().to_string();
            CommandCapability {
                response_schema_commands: envelope_commands(&name)
                    .map(|names| names.iter().map(|name| (*name).to_owned()).collect()),
                description: cmd.get_about().map(|s| s.to_string()).unwrap_or_default(),
                category: command_category(&name).to_string(),
                aliases: cmd
                    .get_all_aliases()
                    .map(|alias| alias.to_string())
                    .collect(),
                name,
            }
        })
        .collect()
}

fn command_category(name: &str) -> &'static str {
    match name {
        "init" | "hook" | "agents" | "completions" | "shim" => "setup",
        "status" | "check" | "queue" | "speedscore" | "dashboard" | "web" | "footprints" => {
            "monitoring"
        }
        "daemon" | "workers" | "cancel" | "convergence" | "sync" | "exec" | "update" | "fleet"
        | "jobs" | "cache" | "gc" | "rabs" => "management",
        "config" => "configuration",
        "diagnose" | "doctor" | "self-test" | "schema" | "admit" | "why" | "advise" | "error" => {
            "debugging"
        }
        "capabilities" | "robot-docs" => "agent-docs",
        _ => "general",
    }
}

fn exit_code_capabilities() -> Vec<ExitCodeCapability> {
    vec![
        ExitCodeCapability {
            code: 0,
            meaning: "success".to_string(),
            agent_action: "Continue; stdout contains the requested data in machine mode."
                .to_string(),
        },
        ExitCodeCapability {
            code: 1,
            meaning: "general error or degraded health".to_string(),
            agent_action: "Read stderr or the JSON error/remediation fields; do not retry blindly."
                .to_string(),
        },
        ExitCodeCapability {
            code: 2,
            meaning: "usage error, not ready health check, or (rch exec) an invalid --result-dir"
                .to_string(),
            agent_action:
                "Correct the command shape, or run `rch doctor --json` when this came from `rch check`."
                    .to_string(),
        },
        // The codes below come from `rch exec` and builds the hook delegates to it (rch/src/hook.rs
        // EXIT_TEST_FAILURES, EXIT_ARTIFACT_TRANSFER_FAILED, EXIT_REMOTE_REQUIRED_REFUSED); a test pins them.
        ExitCodeCapability {
            code: hook::EXIT_TEST_FAILURES,
            meaning: "the command itself failed on the worker; rch passes its code through (cargo exits 101 when compilation or tests fail)"
                .to_string(),
            agent_action: "Treat it as the build/test result: read the output and fix the code; retrying or re-running locally will fail the same way."
                .to_string(),
        },
        ExitCodeCapability {
            code: hook::EXIT_ARTIFACT_TRANSFER_FAILED,
            meaning: "The program returned 102 or required outputs did not come back (RCH-E309)."
                .to_string(),
            agent_action: "Check outcome. Keep a completed result. For collection_error preserve payload_exit_code and inspect the original admission. Use `rch jobs recover <wrapper-id>` only for pending delivery. Verify the files. Never replay on exit code alone."
                .to_string(),
        },
        ExitCodeCapability {
            code: hook::EXIT_REMOTE_REQUIRED_REFUSED,
            meaning: "The program returned 103 or strict remote execution was refused."
                .to_string(),
            agent_action: "Check outcome. Keep a completed result. Retry only a confirmed transient prelaunch refusal after the owner verifies every attempt was unstarted and released, policy permits it and budget remains. Otherwise inspect the original job."
                .to_string(),
        },
        ExitCodeCapability {
            code: hook::EXIT_RESOURCE_REFUSED,
            meaning: "The program returned 120 or a worker reported a resource limit."
                .to_string(),
            agent_action: "Check outcome. Keep a completed result. RCH-E330 alone cannot establish non-start. Apply the same prelaunch checks as for 103 and require zero disk growth for a disk refusal. Otherwise inspect the original job."
                .to_string(),
        },
    ]
}

fn env_var_capabilities() -> Vec<EnvVarCapability> {
    let mut caps = vec![
        EnvVarCapability {
            name: "RCH_OUTPUT_FORMAT".to_string(),
            effect: "Set machine output format: json or toon; implies machine output.".to_string(),
        },
        EnvVarCapability {
            name: "TOON_DEFAULT_FORMAT".to_string(),
            effect: "Default format when --json is set: json or toon.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_HOOK_MODE".to_string(),
            effect: "Force no-subcommand invocation to read Claude Code hook JSON from stdin."
                .to_string(),
        },
        EnvVarCapability {
            name: "RCH_JSON".to_string(),
            effect: "Force hook/machine JSON behavior for automation.".to_string(),
        },
        EnvVarCapability {
            name: "NO_COLOR".to_string(),
            effect: "Disable ANSI color output.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_SOCKET_PATH".to_string(),
            effect: "Override daemon Unix socket path.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_DAEMON_TIMEOUT_MS".to_string(),
            effect: "Override the daemon socket connect/read timeout in milliseconds (100-600000; default 5000).".to_string(),
        },
        EnvVarCapability {
            name: "RCH_MOCK_SSH".to_string(),
            effect: "Enable mock SSH for tests and offline verification.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_COMPRESSION_LEVEL".to_string(),
            effect: "Override transfer compression level.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_SYNC_TIMEOUT_MS".to_string(),
            effect: "Override the per-attempt source-sync timeout in milliseconds; distinct from remote build and artifact-return timeouts.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_REMOTE_TEST_THREADS".to_string(),
            effect: "Set the Unix test-runner concurrency default: slots (the admitted grant), off, or a positive count capped by the grant; explicit runner environment and flags still win.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_MIN_LOCAL_TIME_MS".to_string(),
            effect: "Override the local-runtime threshold used before offload.".to_string(),
        },
        EnvVarCapability {
            name: "RCH_REMOTE_SPEEDUP_THRESHOLD".to_string(),
            effect: "Override the predicted remote speedup ratio required before offload."
                .to_string(),
        },
        EnvVarCapability {
            name: "RCH_VISIBILITY".to_string(),
            effect: "Control hook output visibility: none, summary, or verbose.".to_string(),
        },
    ];

    // Append the canonical placement/visibility/strict/queue/wait controls from
    // the single-source registry so agents discover them instead of relying on
    // folklore (bd-...remediation-ocv9i.13.5). De-dup against names already
    // listed above (e.g. RCH_VISIBILITY).
    for control in rch_common::placement_controls() {
        if caps.iter().any(|c| c.name == control.canonical_env) {
            continue;
        }
        let mut effect = format!("{} [{}]", control.description, control.value_form);
        if !control.aliases.is_empty() {
            effect.push_str(&format!(" (aliases: {})", control.aliases.join(", ")));
        }
        caps.push(EnvVarCapability {
            name: control.canonical_env.to_string(),
            effect,
        });
    }
    caps
}

fn recommended_commands() -> Vec<RecommendedCommand> {
    vec![
        RecommendedCommand {
            command: "rch --robot-triage --json".to_string(),
            purpose: "Single-call agent quick reference with next commands.".to_string(),
        },
        RecommendedCommand {
            command: "rch capabilities --json".to_string(),
            purpose: "Discover commands, output formats, env vars, and exit codes.".to_string(),
        },
        RecommendedCommand {
            command: "rch robot-docs guide".to_string(),
            purpose: "Read the in-tool agent handbook without external docs.".to_string(),
        },
        RecommendedCommand {
            command: "rch check --json".to_string(),
            purpose: "Fast readiness probe with stable exit codes.".to_string(),
        },
        RecommendedCommand {
            command: "rch diagnose --json \"cargo test\"".to_string(),
            purpose: "Explain whether a command will be offloaded.".to_string(),
        },
        RecommendedCommand {
            command: "rch doctor --dry-run --json".to_string(),
            purpose: "Get remediation steps without making changes.".to_string(),
        },
    ]
}

/// Stable reason/error code families for agent discovery.
///
/// `RCH-E` and `RCH-R` are large and enumerable via `rch error list --json`, so
/// only representative examples are inlined. `RCH-I` is small and is now also
/// resolvable through `rch error explain` / `rch error list`; it is still
/// enumerated in full here straight from the
/// [`IncidentReasonCode`](rch_common::incident::IncidentReasonCode) registry
/// (no drift).
fn reason_code_families() -> Vec<ReasonCodeFamily> {
    use rch_common::incident::IncidentReasonCode;

    let incident_examples: Vec<ReasonCodeExample> = IncidentReasonCode::ALL
        .iter()
        .map(|reason| ReasonCodeExample {
            code: reason.code().to_string(),
            meaning: reason.failure_class().to_string(),
        })
        .collect();
    let incident_range = match (
        IncidentReasonCode::ALL.first(),
        IncidentReasonCode::ALL.last(),
    ) {
        (Some(first), Some(last)) => format!("{}..{}", first.code(), last.code()),
        _ => "RCH-I001..".to_string(),
    };

    vec![
        ReasonCodeFamily {
            family: "RCH-E".to_string(),
            name: "Operational error catalog".to_string(),
            description:
                "Configuration, network/SSH, worker, build, transfer, and internal errors carried \
                 in the JSON error envelope's `error.code`."
                    .to_string(),
            code_range: "RCH-E001..RCH-E599".to_string(),
            lookup: "rch error explain RCH-E100".to_string(),
            enumerate: "rch error list --json".to_string(),
            examples: vec![
                ReasonCodeExample {
                    code: "RCH-E001".to_string(),
                    meaning: "configuration not found".to_string(),
                },
                ReasonCodeExample {
                    code: "RCH-E100".to_string(),
                    meaning: "SSH connection failed".to_string(),
                },
                ReasonCodeExample {
                    code: "RCH-E300".to_string(),
                    meaning: "build compilation failed".to_string(),
                },
            ],
        },
        ReasonCodeFamily {
            family: "RCH-R".to_string(),
            name: "Reliability reason codes".to_string(),
            description:
                "Topology/fleet, disk-pressure, process-debt/cancellation, and repo-convergence \
                 reliability states surfaced by `rch status` and `rch doctor --reliability`."
                    .to_string(),
            code_range: "RCH-R001..RCH-R3xx".to_string(),
            lookup: "rch error explain RCH-R101".to_string(),
            enumerate: "rch error list --json".to_string(),
            examples: vec![
                ReasonCodeExample {
                    code: "RCH-R006".to_string(),
                    meaning: "all workers unhealthy".to_string(),
                },
                ReasonCodeExample {
                    code: "RCH-R101".to_string(),
                    meaning: "worker disk pressure critical".to_string(),
                },
                ReasonCodeExample {
                    code: "RCH-R302".to_string(),
                    meaning: "repo convergence drift".to_string(),
                },
            ],
        },
        ReasonCodeFamily {
            family: "RCH-I".to_string(),
            name: "Incident / refusal reason codes".to_string(),
            description:
                "Stable failure classes emitted when a build is steered, refused, deferred, or \
                 falls back (selection, admission, proof, fallback, artifact, worker lifecycle). \
                 Resolvable via `rch error explain RCH-Innn` and `rch error list --json`; live \
                 occurrences surface in incident events and `rch status --remediation`."
                    .to_string(),
            code_range: incident_range,
            lookup: "rch error explain RCH-I012".to_string(),
            enumerate: "rch error list --json".to_string(),
            examples: incident_examples,
        },
    ]
}

/// Placement / fallback policies an agent can rely on. Keeps the fail-open vs
/// fail-closed distinction (the most-conflated control pair) first-class.
fn policies() -> Vec<PolicyCapability> {
    vec![
        PolicyCapability {
            id: "fail_open".to_string(),
            env_var: None,
            behavior: "Best-effort requests can run locally before launch when policy permits. \
                 An uncertain remote start forbids local replay."
                .to_string(),
            reason_code: Some("RCH-I011".to_string()),
            next_action: "If you expected offload, inspect `rch status --remediation --json` and \
                 `rch diagnose --json \"<cmd>\"`."
                .to_string(),
        },
        PolicyCapability {
            id: "force_remote".to_string(),
            env_var: Some("RCH_FORCE_REMOTE".to_string()),
            behavior: "On clients with remote transport, bypass local-time and predicted-speedup \
                 checks. Local fallback still requires policy permission."
                .to_string(),
            reason_code: Some("RCH-I011".to_string()),
            next_action:
                "Force an offload attempt; confirm routing with `rch diagnose --json \"<cmd>\"`."
                    .to_string(),
        },
        PolicyCapability {
            id: "require_remote".to_string(),
            env_var: Some("RCH_REQUIRE_REMOTE".to_string()),
            behavior:
                "Proof mode: fail closed. Refuse local fallback entirely. Takes precedence over \
                 RCH_FORCE_REMOTE."
                    .to_string(),
            reason_code: Some("RCH-I012".to_string()),
            next_action: "Check client-remote-execution in `rch capabilities --json`, then use \
                 `rch exec --require-remote -- <build cmd>` to forbid local execution."
                .to_string(),
        },
        PolicyCapability {
            id: "queue_when_busy".to_string(),
            env_var: Some("RCH_QUEUE_WHEN_BUSY".to_string()),
            behavior:
                "Default on. Wait for a busy-but-eligible worker instead of falling back to local. \
                 Set to 0 to disable queueing."
                    .to_string(),
            reason_code: None,
            next_action: "Tune the wait with RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS; watch with \
                 `rch queue --follow`."
                .to_string(),
        },
    ]
}

/// A concise, machine-readable remediation workflow for agents. Each entry maps
/// an operator workflow to the *real* commands that deliver it today, plus how
/// to observe its state — never an aspirational command that does not exist.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RemediationWorkflow {
    /// Stable workflow id, e.g. "admit_before_proof", "proof_mode".
    id: String,
    /// One-line summary of the workflow.
    summary: String,
    /// Commands an agent runs, in order.
    commands: Vec<String>,
    /// How to observe the resulting state (status surface, reason code), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    observe: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RobotDocsGuideOutput {
    contract_version: String,
    guide: String,
    canonical_commands: Vec<RecommendedCommand>,
    /// Concise remediation workflows keyed to real commands.
    remediation_workflows: Vec<RemediationWorkflow>,
    output_contracts: Vec<String>,
    safety_notes: Vec<String>,
}

fn handle_robot_docs(action: RobotDocsAction, ctx: &OutputContext) -> Result<()> {
    match action {
        RobotDocsAction::Guide => {
            let output = RobotDocsGuideOutput {
                contract_version: "rch.robot_docs.v1".to_string(),
                guide: robot_docs_guide_text().to_string(),
                canonical_commands: recommended_commands(),
                remediation_workflows: remediation_workflows(),
                output_contracts: vec![
                    "Use --json or --format toon for parseable stdout.".to_string(),
                    "Diagnostics, progress, and remediation text belong on stderr.".to_string(),
                    "Use rch --schema exec for execution receipts and invocation errors. Other JSON commands usually return an ApiResponse envelope."
                        .to_string(),
                ],
                safety_notes: vec![
                    "Prefer --dry-run before commands that change hooks, workers, or fleet state."
                        .to_string(),
                    "Use --yes only when the intended mutation is explicit.".to_string(),
                    CLIENT_EXEC_GUIDANCE.to_string(),
                ],
            };

            if ctx.is_json() {
                ctx.json(&ApiResponse::ok("robot-docs guide", output))?;
            } else {
                ctx.print(robot_docs_guide_text());
            }
        }
    }
    Ok(())
}

fn robot_docs_guide_text() -> &'static str {
    r#"RCH Agent Guide

Primary contract:
  Before offering a job, check client-remote-execution in the features
  from rch capabilities --json. A non-Unix client can run permitted local
  commands and returns an invocation error for remote-only requests.
  RCH offloads build and test commands to remote workers. Best-effort
  requests may fall back locally before launch when policy permits it.
  Strict remote requests forbid local replay.

Before retrying rch exec:
  Keep the original --json receipt. With outcome completed, even 102, 103
  and 120 can be program exits. A synced receipt covers source transfer only.
  For refused, check refusal.disposition and refusal.attempts. Older
  receipts can omit this evidence. See rch --schema exec for both formats.
  For collection_error preserve payload_exit_code and verify delivery.
  Match the original wrapper, worker and decimal build ID. Inspect with
  rch jobs show <wrapper-id> and attach to observe the same attempt.
  Use rch jobs recover <wrapper-id> only for pending delivery. A terminal
  acknowledgement can still mean outputs are missing. If nobody needs the
  outputs, add --without-outputs: the source folder is free again at once.
  After cancellation, deadline_exceeded, a missing or contradictory receipt,
  or uncertain start, inspect the same job. Never infer non-start from a
  missing journal, a null field, a status number or RCH-E330 alone.
  Retry only a transient refusal when the owner confirms a complete history,
  non-start and release of every attempt, zero disk growth for disk refusals,
  permission under the original policy and remaining retry budget.

First commands to try:
  rch --robot-triage --json       One-call quick_ref and recommended commands
  rch capabilities --json         Machine-readable command/env/exit-code map
  rch check --json                Fast readiness status
  rch status --workers --jobs --json
  rch diagnose --json "cargo test"
  rch doctor --dry-run --json

Output rules:
  stdout is data. stderr is diagnostics. Use --json for JSON and
  --format toon for TOON. Use --no-color, NO_COLOR=1, CI=true, or TERM=dumb
  when output must be plain.

Safe mutation rules:
  Use --dry-run before hook, worker, update, and fleet changes when available.
  Use --yes only when the target operation is explicit. For active builds,
  prefer graceful cancellation before --force.

Common workflows:
  Install and validate hook:
    rch hook install
    rch hook test
    rch check --json

  Explain routing:
    rch diagnose --json "cargo build --release"
    rch diagnose --json "bun test"

  Inspect fleet health:
    rch workers list --json
    rch workers probe --all --json
    rch workers capabilities --refresh --json

  Repair safely:
    rch doctor --dry-run --json
    rch config validate --json

  Run a build that outlives your command (your tool stops long commands):
    id=$(rch exec --detach -- cargo test)
    rch jobs attach "$id"                # whole output, then the build's exit code
    # RCH-E303 means only that attach waited long enough: attach again.
    rch jobs cancel "$id"

Remediation workflows (machine-readable list under `remediation_workflows`):
  Admit before proof:
    rch admit --json "cargo test"        # offload/local/queue/defer + required caps
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo test

  Proof mode (queued / refused / replayed):
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo test --workspace
    # fail-closed: a refusal is RCH-I012 (never a silent local run).
    # queue/replay is daemon-driven; observe the proof_queue band in
    rch status --remediation --json

  Worker temporary bypass and auto-rejoin:
    rch workers drain <id>               # manual: stop sending new jobs
    rch workers enable <id>              # manual: bring it back
    # transient bypass + auto-rejoin are automatic; observe per-worker state in
    rch status --workers --json

  Fleet status:
    rch status --fleet --json
    rch fleet status --json

  Inspect and repair stale path-dependency roots:
    rch doctor --reliability --scope convergence --json
    rch convergence status --json
    rch convergence dry-run <id> --json
    # After reviewing the scope, authorize the repair on one worker.
    rch convergence repair <id> --json
    # Preview cache invalidation before requesting a fresh transfer.
    rch sync --worker <id> --dry-run --json
    rch sync --force --worker <id> --json
    rch status --remediation --json

  Queue attach / cancel:
    rch queue --json
    rch queue --follow
    rch cancel <id>   |   rch cancel --all --yes

  Real-fleet smoke validation:
    rch self-test --all --json
    rch self-test status --json
    rch self-test history --limit 10 --json

Dashboards and metrics:
  rch dashboard                          # interactive TUI (press 'R' for remediation)
  rch web --no-open                      # fleet dashboard URL + its agent endpoint (/api/fleet?view=help)
  rchd serves Prometheus metrics (rch_remediation_* families) at its /metrics endpoint,
  and, with [api] bind set, its full /status JSON on the tailnet (see configuration guide).
"#
}

/// Concise remediation workflows for agents, keyed to the commands that deliver
/// them today. Surfaces under `remediation_workflows` in `rch robot-docs guide
/// --json`. Every command listed here resolves against the real CLI surface —
/// where a workflow has no dedicated command yet (e.g. one-shot force-resync),
/// the observation surface is documented honestly instead.
fn remediation_workflows() -> Vec<RemediationWorkflow> {
    vec![
        RemediationWorkflow {
            id: "admit_before_proof".to_string(),
            summary: "Preflight admissibility, then run the build in proof mode.".to_string(),
            commands: vec![
                "rch admit --json \"cargo test\"".to_string(),
                "RCH_REQUIRE_REMOTE=1 rch exec -- cargo test".to_string(),
            ],
            observe: Some(
                "admit returns an offload/local/queue/defer recommendation plus the capabilities a \
                 worker must have."
                    .to_string(),
            ),
        },
        RemediationWorkflow {
            id: "job_requires_tool".to_string(),
            summary: "Preflight and run a non-compilation job that needs a verified worker tool."
                .to_string(),
            commands: vec![
                "rch admit --job --require-tool clang --json -- ./run_shards.sh".to_string(),
                "rch exec --job --require-tool clang -- ./run_shards.sh".to_string(),
                "rch workers capabilities --refresh --json".to_string(),
            ],
            observe: Some(
                "Check client-remote-execution first. A utility-only client reports defer. \
                 A required tool must appear under a worker's \
                 verified named tools; capability_missing:tool:<name>:not_declared means no \
                 worker declares a probe for it, :probe_failed means one does and the probe \
                 fails."
                    .to_string(),
            ),
        },
        RemediationWorkflow {
            id: "proof_mode".to_string(),
            summary: "Fail-closed remote proof; refusal is RCH-I012, queue/replay is daemon-driven."
                .to_string(),
            commands: vec![
                "RCH_REQUIRE_REMOTE=1 rch exec -- cargo test --workspace".to_string(),
            ],
            observe: Some(
                "rch status --remediation --json shows the proof_queue band (queued/blocked/\
                 replaying/failed); a refusal surfaces RCH-I012 rather than a silent local run."
                    .to_string(),
            ),
        },
        RemediationWorkflow {
            id: "worker_bypass_rejoin".to_string(),
            summary: "Drain/enable a worker; transient bypass and auto-rejoin are automatic."
                .to_string(),
            commands: vec![
                "rch workers drain <id>".to_string(),
                "rch workers enable <id>".to_string(),
            ],
            observe: Some(
                "rch status --workers --json (or rch workers list --json) reports the per-worker \
                 bypass record: reason, next probe, and auto-rejoin posture."
                    .to_string(),
            ),
        },
        RemediationWorkflow {
            id: "fleet_status".to_string(),
            summary: "Fleet-wide desired/live grouping, dominant problem class, and absence alerts."
                .to_string(),
            commands: vec![
                "rch status --fleet --json".to_string(),
                "rch fleet status --json".to_string(),
            ],
            observe: None,
        },
        RemediationWorkflow {
            id: "force_resync".to_string(),
            summary: "Force-resync stale path-dependency roots: invalidate the RCH-managed worker \
                      cache and trigger closure re-sync."
                .to_string(),
            commands: vec![
                "rch convergence status --json".to_string(),
                "rch convergence dry-run <id> --json".to_string(),
                "rch convergence repair <id> --json".to_string(),
                "rch sync --project . --json".to_string(),
                "rch sync --force --worker <id> --json".to_string(),
                "rch sync --force --all --json".to_string(),
            ],
            observe: Some(
                "Preview (no --force) lists the planned cache invalidations and any refusals; \
                 --force invalidates only paths strictly under transfer.remote_base (canonical \
                 source mirrors are refused, never wiped) and triggers a daemon convergence \
                 repair. rch status --remediation --json shows the repo_convergence band \
                 (RCH-R3xx) clearing afterward."
                    .to_string(),
            ),
        },
        RemediationWorkflow {
            id: "queue_attach_cancel".to_string(),
            summary: "Inspect the build queue and cancel active or queued builds.".to_string(),
            commands: vec![
                "rch queue --json".to_string(),
                "rch queue --follow".to_string(),
                "rch cancel <id>".to_string(),
                "rch cancel --all --yes".to_string(),
            ],
            observe: None,
        },
        RemediationWorkflow {
            id: "real_fleet_smoke".to_string(),
            summary: "Run a real-fleet smoke/self-test and read its history.".to_string(),
            commands: vec![
                "rch self-test --all --json".to_string(),
                "rch self-test status --json".to_string(),
                "rch self-test history --limit 10 --json".to_string(),
            ],
            observe: None,
        },
    ]
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RobotTriageOutput {
    contract_version: String,
    quick_ref: RobotTriageQuickRef,
    recommended_commands: Vec<RecommendedCommand>,
    health_checks: Vec<RecommendedCommand>,
    safety_notes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
struct RobotTriageQuickRef {
    purpose: String,
    default_probe: String,
    machine_output: Vec<String>,
    no_external_docs_needed: bool,
}

fn handle_robot_triage(ctx: &OutputContext) -> Result<()> {
    let output = RobotTriageOutput {
        contract_version: "rch.robot_triage.v1".to_string(),
        quick_ref: RobotTriageQuickRef {
            purpose: "Transparent remote compilation offload for AI coding agents.".to_string(),
            default_probe: "rch check --json".to_string(),
            machine_output: vec![
                "--json".to_string(),
                "--format toon".to_string(),
                "RCH_OUTPUT_FORMAT=json|toon".to_string(),
            ],
            no_external_docs_needed: true,
        },
        recommended_commands: recommended_commands(),
        health_checks: vec![
            RecommendedCommand {
                command: "rch check --json".to_string(),
                purpose: "Fast readiness gate; exit 0 ready, 1 degraded, 2 not ready.".to_string(),
            },
            RecommendedCommand {
                command: "rch status --workers --jobs --json".to_string(),
                purpose: "Detailed daemon, worker, and active-job view.".to_string(),
            },
            RecommendedCommand {
                command: "rch workers probe --all --json".to_string(),
                purpose: "Connectivity probe for every configured worker.".to_string(),
            },
        ],
        safety_notes: vec![
            "Run mutating commands with --dry-run first when the flag exists.".to_string(),
            "Use `rch diagnose --json <command>` before forcing local/remote behavior.".to_string(),
            CLIENT_EXEC_GUIDANCE.to_string(),
        ],
    };

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("robot-triage", output))?;
    } else {
        ctx.header("RCH Robot Triage");
        ctx.key_value("Purpose", &output.quick_ref.purpose);
        ctx.key_value("Client", CLIENT_EXEC_GUIDANCE);
        ctx.key_value("Default probe", &output.quick_ref.default_probe);
        ctx.print("");
        ctx.print("Recommended commands:");
        for command in &output.recommended_commands {
            ctx.print(&format!("  {}  # {}", command.command, command.purpose));
        }
        ctx.print("");
        ctx.print("Health checks:");
        for command in &output.health_checks {
            ctx.print(&format!("  {}  # {}", command.command, command.purpose));
        }
    }
    Ok(())
}

async fn handle_daemon(action: DaemonAction, ctx: &OutputContext) -> Result<()> {
    match action {
        DaemonAction::Start => {
            commands::daemon_start(ctx).await?;
        }
        DaemonAction::Stop {
            yes,
            drain,
            drain_timeout,
            wait_idle,
            force,
        } => {
            commands::daemon_stop(
                commands::StopOptions {
                    yes,
                    drain,
                    drain_timeout_secs: drain_timeout,
                    wait_idle_secs: wait_idle,
                    force,
                    handoff: false,
                },
                ctx,
            )
            .await?;
        }
        DaemonAction::Restart {
            yes,
            drain,
            drain_timeout,
            wait_idle,
            force,
            handoff,
        } => {
            commands::daemon_restart(
                commands::StopOptions {
                    yes,
                    drain,
                    drain_timeout_secs: drain_timeout,
                    wait_idle_secs: wait_idle,
                    force,
                    handoff,
                },
                ctx,
            )
            .await?;
        }
        DaemonAction::Status => {
            commands::daemon_status(ctx).await?;
        }
        DaemonAction::Admission { action } => match action {
            DaemonAdmissionAction::Status => commands::daemon_admission_status(ctx).await?,
            DaemonAdmissionAction::Recover => commands::daemon_admission_recover(ctx).await?,
        },
        DaemonAction::Logs { lines } => {
            commands::daemon_logs(lines, ctx).await?;
        }
        DaemonAction::Reload => {
            commands::daemon_reload(ctx).await?;
        }
    }
    Ok(())
}

async fn handle_workers(action: WorkersAction, ctx: &OutputContext) -> Result<()> {
    match action {
        WorkersAction::List { speedscore } => {
            commands::workers_list(speedscore, ctx).await?;
        }
        WorkersAction::StaleMirrorState {
            worker,
            worker_timeout,
            ..
        } => {
            handle_mirror_state(worker.as_slice(), worker_timeout, ctx).await?;
        }
        WorkersAction::Toolchains {
            worker,
            used_within_days,
            worker_timeout,
            ..
        } => {
            worker_toolchains::handle_worker_toolchains(
                worker.as_slice(),
                used_within_days,
                worker_timeout,
                ctx,
            )
            .await?;
        }
        WorkersAction::Capabilities { refresh, command } => {
            commands::workers_capabilities(command, refresh, ctx).await?;
        }
        WorkersAction::Policy { worker } => commands::workers_policy(&worker, ctx).await?,
        WorkersAction::Probe {
            worker,
            all,
            verify_disabled,
            min_free_gib,
        } => {
            commands::workers_probe(worker, all, verify_disabled, min_free_gib, ctx).await?;
        }
        WorkersAction::Benchmark { worker_id, .. } => {
            commands::workers_benchmark_filtered(worker_id.as_deref(), ctx).await?;
        }
        WorkersAction::Compare { worker_ids } => {
            commands::workers_compare(&worker_ids, ctx).await?;
        }
        WorkersAction::Drain {
            worker,
            allow_pinned,
            yes,
        } => {
            commands::workers_drain(&worker, allow_pinned, yes, ctx).await?;
        }
        WorkersAction::Enable { worker } => {
            commands::workers_enable(&worker, ctx).await?;
        }
        WorkersAction::Disable {
            worker,
            reason,
            drain,
            for_secs,
            yes,
        } => {
            commands::workers_disable(&worker, reason, drain, for_secs, yes, ctx).await?;
        }
        WorkersAction::DeployBinary {
            worker,
            all,
            force,
            dry_run,
        } => {
            commands::workers_deploy_binary(worker, all, force, dry_run, ctx).await?;
        }
        WorkersAction::Discover { probe, add, yes } => {
            commands::workers_discover(probe, add, yes, ctx).await?;
        }
        WorkersAction::SyncToolchain {
            worker,
            all,
            dry_run,
        } => {
            commands::workers_sync_toolchain(worker, all, dry_run, ctx).await?;
        }
        WorkersAction::Setup {
            worker,
            all,
            dry_run,
            skip_binary,
            skip_toolchain,
        } => {
            commands::workers_setup(worker, all, dry_run, skip_binary, skip_toolchain, ctx).await?;
        }
        WorkersAction::Init { yes } => {
            commands::workers_init(yes, ctx).await?;
        }
    }
    Ok(())
}

async fn handle_status(
    workers: bool,
    jobs: bool,
    fleet: bool,
    remediation: bool,
    ctx: &OutputContext,
) -> Result<()> {
    commands::status_overview(workers, jobs, fleet, remediation, ctx).await?;
    Ok(())
}

async fn handle_config(action: ConfigAction, ctx: &OutputContext) -> Result<()> {
    match action {
        ConfigAction::Show { sources } => {
            commands::config_show(sources, ctx)?;
        }
        ConfigAction::Get { key, sources } => {
            commands::config_get(&key, sources, ctx)?;
        }
        ConfigAction::Init {
            wizard,
            non_interactive,
        } => {
            // --non-interactive implies wizard mode (generates full config)
            let run_wizard = wizard || non_interactive;
            commands::config_init(ctx, run_wizard, non_interactive)?;
        }
        ConfigAction::Validate => {
            commands::config_validate(ctx)?;
        }
        ConfigAction::Set { key, value } => {
            commands::config_set(&key, &value, ctx)?;
        }
        ConfigAction::Reset { key } => {
            commands::config_reset(&key, ctx)?;
        }
        ConfigAction::Export { format } => {
            commands::config_export(&format, ctx)?;
        }
        ConfigAction::Lint => {
            commands::config_lint(ctx)?;
        }
        ConfigAction::Doctor => {
            commands::config_doctor(ctx)?;
        }
        ConfigAction::Edit {
            project,
            user,
            workers,
        } => {
            commands::config_edit(project, user, workers, ctx)?;
        }
        ConfigAction::Diff => {
            commands::config_diff(ctx)?;
        }
    }
    Ok(())
}

async fn handle_diagnose(command: Vec<String>, dry_run: bool, ctx: &OutputContext) -> Result<()> {
    let preview = hook::PreviewCommand::new(&command);
    preview.enter_directory()?;
    commands::diagnose(&preview, dry_run, ctx).await?;
    Ok(())
}

async fn handle_admit(
    job: bool,
    require_tool: Vec<String>,
    worker: Option<rch_common::WorkerId>,
    require_remote: bool,
    command: Vec<String>,
    ctx: &OutputContext,
) -> Result<()> {
    let preview = hook::PreviewCommand::new(&command);
    if job && let Some(refusal) = hook::shell_operator_refusal(&command) {
        anyhow::bail!(refusal);
    }
    preview.enter_directory()?;
    commands::admit(&preview, job, require_tool, worker, require_remote, ctx).await
}

/// `rch cache warm` per-worker result (br-4zm6u). Emitted in the JSON
/// envelope under `data.workers[]` so consumers can summarize per-worker
/// success/failure programmatically without parsing the human output.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
struct CacheWarmWorkerResult {
    worker_id: String,
    /// Exact destination selected by the worker's transfer pipeline.
    remote_path: String,
    success: bool,
    bytes_transferred: u64,
    files_transferred: u64,
    duration_ms: u64,
    /// Only populated on failure. Operators read this to triage.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// `rch cache warm` aggregate response. Carries every per-worker entry
/// plus a top-level summary so consumers can grep for "all-ok" without
/// iterating the array.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
struct CacheWarmResponse {
    project_root: String,
    project_id: String,
    project_hash: String,
    workers_total: usize,
    workers_succeeded: usize,
    workers_failed: usize,
    bytes_transferred: u64,
    files_transferred: u64,
    duration_ms: u64,
    workers: Vec<CacheWarmWorkerResult>,
}

async fn handle_cache(action: CacheAction, ctx: &OutputContext) -> Result<()> {
    match action {
        CacheAction::Warm { workers, project } => handle_cache_warm(workers, project, ctx).await,
        CacheAction::Clean {
            older,
            project,
            base,
            execute,
        } => handle_cache_clean(older, project, base, execute, ctx).await,
        CacheAction::Status {
            workers,
            worker_timeout,
        } => handle_cache_status(workers, worker_timeout, ctx).await,
    }
}

/// `rch cache clean`: prune stale staging trees. Dry-run unless `execute`.
/// (bd-s3433; multi-base support bd-p1vlb.)
///
/// The configured `transfer.remote_base` is always swept. Extra `--base`
/// directories cover fleet deployments whose sessions predate a remote_base
/// change (e.g. a legacy `/tmp/rch-sync` on tmpfs) and would otherwise be
/// invisible to GC — observed growing to 37G on one worker before manual
/// intervention (bd-lvbax).
async fn handle_cache_clean(
    older: String,
    project: Option<String>,
    extra_bases: Vec<PathBuf>,
    execute: bool,
    ctx: &OutputContext,
) -> Result<()> {
    let min_age = cache_gc::parse_human_duration(&older)
        .map_err(|e| anyhow::anyhow!("invalid --older value: {e}"))?;

    // --base is additive. A failed config load must never redirect either
    // the preview or execution to the default staging directory.
    let config = crate::config::load_config()?;
    let mut bases = vec![PathBuf::from(&config.transfer.remote_base)];
    for base in extra_bases {
        if !bases.contains(&base) {
            bases.push(base);
        }
    }

    let now = std::time::SystemTime::now();
    let mut combined = cache_gc::StagingGcPlan {
        entries: Vec::new(),
        prunable_bytes: 0,
        prunable_count: 0,
        total_bytes: 0,
    };
    let mut outcome = cache_gc::StagingGcOutcome::default();
    for base in &bases {
        let trees =
            cache_gc::enumerate_staging_trees(base, project.as_deref(), now).map_err(|e| {
                anyhow::anyhow!("failed to enumerate staging trees under {base:?}: {e}")
            })?;
        let plan = cache_gc::inspect_staging_gc_plan(
            cache_gc::plan_staging_gc(&trees, cache_gc::StagingGcPolicy { min_age }, base),
            base,
        );
        if execute {
            outcome.merge(cache_gc::execute_staging_gc(&plan, base));
        }
        combined.entries.extend(plan.entries);
        combined.prunable_bytes += plan.prunable_bytes;
        combined.prunable_count += plan.prunable_count;
        combined.total_bytes += plan.total_bytes;
    }

    let style = ctx.theme();
    if execute {
        if ctx.is_json() {
            ctx.json(&ApiResponse::ok("cache clean", &outcome))?;
        } else {
            println!(
                "Pruned {} tree(s), reclaimed {} ({} failed) across {} base(s)",
                outcome.removed_count,
                cache_gc::human_bytes(outcome.removed_bytes),
                outcome.failed.len(),
                bases.len()
            );
        }
    } else if ctx.is_json() {
        ctx.json(&ApiResponse::ok("cache clean", &combined))?;
    } else {
        for base in &bases {
            println!("base {}", base.display());
        }
        println!(
            "Dry run over {} base(s) ({} tree(s), {} total). Would prune {} tree(s), reclaim {}.",
            bases.len(),
            combined.entries.len(),
            cache_gc::human_bytes(combined.total_bytes),
            combined.prunable_count,
            cache_gc::human_bytes(combined.prunable_bytes)
        );
        for e in combined
            .entries
            .iter()
            .filter(|e| matches!(e.action, cache_gc::GcAction::Prune))
        {
            println!(
                "  prune {} ({}, idle {}s)",
                e.path,
                cache_gc::human_bytes(e.size_bytes),
                e.age_secs
            );
        }
        for entry in combined.entries.iter().filter(|entry| {
            !matches!(
                entry.action,
                cache_gc::GcAction::Prune | cache_gc::GcAction::KeepRecent
            )
        }) {
            println!("  keep {} ({})", entry.path, entry.reason);
        }
        println!("  {} pass --execute to actually delete", style.muted("→"));
    }
    Ok(())
}

/// Resolve the staging namespace before transport. These explicit staging
/// operations share the worker override used by isolated remote execution;
/// ordinary canonical mirrors keep their separate topology.
fn staging_transfer_config_for_worker(
    worker: &rch_common::WorkerConfig,
    configured: &rch_common::TransferConfig,
) -> Result<rch_common::TransferConfig> {
    let mut resolved = configured.clone();
    resolved.remote_base = if transfer::WorkerPlatform::from_worker(worker).is_windows() {
        anyhow::ensure!(
            worker.remote_base.is_none(),
            "worker {} cannot use a POSIX remote_base override with Windows staging",
            worker.id
        );
        transfer::WINDOWS_DEFAULT_REMOTE_BASE.to_owned()
    } else {
        let selected = worker
            .remote_base
            .as_deref()
            .unwrap_or(&configured.remote_base);
        rch_common::types::validate_worker_remote_base(selected, None).map_err(|error| {
            anyhow::anyhow!("invalid staging root for worker {}: {error}", worker.id)
        })?
    };
    Ok(resolved)
}

#[cfg(unix)]
fn cache_warm_pipeline(
    project_root: &std::path::Path,
    project_id: &str,
    project_hash: &str,
    configured: &rch_common::TransferConfig,
    worker: &rch_common::WorkerConfig,
    pooled_idle_hours: u32,
) -> Result<transfer::TransferPipeline> {
    let transfer = staging_transfer_config_for_worker(worker, configured)?;
    Ok(transfer::TransferPipeline::new(
        project_root.to_path_buf(),
        project_id.to_owned(),
        project_hash.to_owned(),
        transfer,
    )
    .with_worker_platform(transfer::WorkerPlatform::from_worker(worker))
    .with_pooled_target_prune_idle_hours(pooled_idle_hours))
}

fn resolve_cache_warm_project_root(
    project_root: PathBuf,
    policy: &rch_common::path_topology::PathTopologyPolicy,
) -> Result<PathBuf> {
    let project_root = if project_root.is_absolute() {
        project_root
    } else {
        std::env::current_dir()
            .map_err(|e| anyhow::anyhow!("cannot determine cwd for project path: {e}"))?
            .join(project_root)
    };

    if !project_root.exists() {
        anyhow::bail!("project root does not exist: {}", project_root.display());
    }
    if !project_root.is_dir() {
        anyhow::bail!(
            "project root is not a directory: {}",
            project_root.display()
        );
    }

    let normalized =
        rch_common::path_topology::normalize_project_path_with_policy(&project_root, policy)
            .map_err(|e| {
                anyhow::anyhow!(
                    "project path normalization failed for {}: {e}",
                    project_root.display()
                )
            })?;

    Ok(normalized.canonical_path().to_path_buf())
}

/// Resolve the worker set for `rch cache status` / `rch gc`: every configured
/// worker by default, else the `--workers` filter with fail-fast on unknown
/// ids (same contract as `rch cache warm` — a typo must not become a silent
/// no-op).
fn selected_reap_workers(worker_filter: &[String]) -> Result<Vec<rch_common::WorkerConfig>> {
    let all_workers = commands::load_workers_from_config()
        .map_err(|e| anyhow::anyhow!("load workers config: {e}"))?;
    if all_workers.is_empty() {
        anyhow::bail!("no workers configured; run `rch workers init` first");
    }
    if worker_filter.is_empty() {
        return Ok(all_workers);
    }
    let known_ids: std::collections::BTreeSet<String> =
        all_workers.iter().map(|w| w.id.to_string()).collect();
    let missing: Vec<&str> = worker_filter
        .iter()
        .map(String::as_str)
        .filter(|id| !known_ids.contains(*id))
        .collect();
    if !missing.is_empty() {
        return Err(unknown_worker_filter_error(
            &missing,
            &known_ids.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }
    Ok(all_workers
        .into_iter()
        .filter(|w| worker_filter.iter().any(|id| id == w.id.as_str()))
        .collect())
}

fn mirror_state_root(
    worker: &rch_common::WorkerConfig,
    policy: &rch_common::path_topology::PathTopologyPolicy,
    transfer: &rch_common::TransferConfig,
) -> Result<String> {
    use rch_common::gc_roots::MirrorStateInventory;

    if rch_common::declared_os(&worker.tags).is_some_and(|os| os != "linux") {
        anyhow::bail!("mirror state inventory requires a Linux worker");
    }
    let path = if policy.is_off_root() {
        let staging = staging_transfer_config_for_worker(worker, transfer)?;
        policy
            .offroot_worker_canonical_root(&staging.remote_base)
            .map_err(anyhow::Error::msg)?
    } else {
        policy.canonical_root().to_owned()
    };
    let Some(root) = path
        .to_str()
        .filter(|root| MirrorStateInventory::valid_root(root))
    else {
        anyhow::bail!("invalid worker mirror root");
    };
    Ok(root.to_owned())
}

async fn worker_mirror_inventory(
    worker: &rch_common::WorkerConfig,
    root: &str,
    deadline: tokio::time::Instant,
) -> Result<rch_common::gc_roots::MirrorStateInventory> {
    let command = format!(
        "{}\nrch_wkr_locate || {{ echo RCH_MIRROR_STATE_UNAVAILABLE >&2; exit 127; }}\n\"$RCH_WKR\" cache-inventory mirror-state {}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        shell_escape::escape(root.into())
    );
    let mut budget = GC_OUTPUT_LIMIT;
    let result = run_gc_surface_command(worker, &command, deadline, &mut budget).await?;
    if !result.success() {
        anyhow::bail!(
            "mirror inventory exited {}. Check rch-wkr supports cache-inventory mirror-state. {}",
            result.exit_code,
            result.stderr.trim()
        );
    }
    rch_common::gc_roots::MirrorStateInventory::parse(&result.stdout, root)
        .map_err(anyhow::Error::msg)
}

async fn handle_mirror_state(
    filter: &[String],
    worker_timeout: u64,
    ctx: &OutputContext,
) -> Result<()> {
    const COMMAND: &str = "workers stale-mirror-state";
    let workers = selected_reap_workers(filter)?;
    let config = config::load_config()?;
    let policy = config.path_topology.to_policy();
    let deadline = gc_deadline(worker_timeout)?;
    let tasks = workers.iter().map(|worker| {
        let root = mirror_state_root(worker, &policy, &config.transfer);
        async move { worker_mirror_inventory(worker, &root?, deadline).await }
    });
    let results = futures::future::join_all(tasks).await;
    let mut reports = Vec::with_capacity(workers.len());
    let mut failed = Vec::new();
    let mut timeout = false;
    for (worker, result) in workers.iter().zip(results) {
        let id = worker.id.as_str();
        match result {
            Ok(inventory) => {
                if !ctx.is_json() {
                    write_stdout_line(&format!(
                        "{id}  {}  {} projects scanned, {} state directories (read-only)",
                        inventory.root,
                        inventory.projects_scanned,
                        inventory.entries.len()
                    ))?;
                    for entry in &inventory.entries {
                        write_stdout_line(&format!(
                            "  {:>14} bytes  {:>5}d  .git={}  .sbh-protect={}  {}/{}",
                            entry.allocated_bytes,
                            inventory.age_days(entry),
                            entry.git_marker,
                            entry.sbh_protected,
                            entry.project,
                            entry.name
                        ))?;
                    }
                }
                reports.push(serde_json::json!({"id": id, "ok": true, "inventory": inventory}));
            }
            Err(error) => {
                let timed_out = error
                    .downcast_ref::<GcCommandError>()
                    .is_some_and(|e| e.timed_out);
                timeout |= timed_out;
                failed.push(id);
                if !ctx.is_json() {
                    use std::io::Write as _;
                    let _ = writeln!(std::io::stderr().lock(), "[rch] {id}: {error}");
                }
                reports.push(serde_json::json!({
                    "id": id, "ok": false, "timed_out": timed_out, "error": error.to_string()
                }));
            }
        }
    }
    let data = serde_json::json!({
        "workers": reports, "inventory_only": true, "partial": !failed.is_empty(),
        "worker_timeout_secs": worker_timeout,
    });
    if !failed.is_empty() {
        let mut api_error = ApiError::from_code(if timeout {
            ErrorCode::SshTimeout
        } else {
            ErrorCode::WorkerSelfTestFailed
        });
        api_error.message = format!("Mirror state inventory incomplete on {}", failed.join(", "));
        api_error.remediation = vec![
            "Check each failed worker's error, Linux rch-wkr version and mirror root access."
                .into(),
        ];
        return Err(GcFailure {
            command: COMMAND,
            data,
            api_error,
            format: ctx.format(),
        }
        .into());
    }
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(COMMAND, &data))?;
    }
    Ok(())
}

/// The scan roots + per-class idle policy every reap surface operates on.
///
/// One place, sourced from `[remediation.pooled_target]`, so `rch gc`,
/// `rch cache status` and the daemon sweep can never disagree about where to
/// look or how long "idle" is. The root set itself comes from
/// [`rch_common::gc_roots::derive_gc_roots`], which derives it from the values
/// that CREATE the dirs rather than from a second hand-maintained list.
struct ReapSurfaceConfig {
    /// Only the read-only source census consults the transfer configuration.
    transfer: rch_common::TransferConfig,
    roots: rch_common::gc_roots::GcRootSet,
    windows_roots: rch_common::gc_roots::GcRootSet,
    policy: rch_common::stale_target_reap::GcPolicy,
    idle_hours: u32,
    pooled_idle_hours: u32,
    cache_idle_days: u32,
    /// Per-scan-root byte budget in KiB; `None` disables cap eviction.
    max_cache_kb: Option<u64>,
}

impl ReapSurfaceConfig {
    /// Receipt builds retire under the transfer base, which can differ from
    /// the pooled target base. Never extend the set of removal candidates here.
    fn retained_bases(
        &self,
        worker: &rch_common::WorkerConfig,
        scan_bases: &[String],
    ) -> Result<Vec<String>> {
        let staging = staging_transfer_config_for_worker(worker, &self.transfer)?.remote_base;
        let mut bases = Vec::with_capacity(scan_bases.len() + 1);
        bases.push(staging.clone());
        bases.extend(scan_bases.iter().filter(|base| **base != staging).cloned());
        Ok(bases)
    }

    fn roots_for(&self, worker: &rch_common::WorkerConfig) -> rch_common::gc_roots::GcRootSet {
        let roots = if transfer::WorkerPlatform::from_worker(worker).is_windows() {
            self.windows_roots.clone()
        } else {
            self.roots.clone()
        };
        roots.with_worker_remote_base(worker)
    }

    fn fleet_roots(
        &self,
        workers: &[rch_common::WorkerConfig],
    ) -> Vec<rch_common::gc_roots::GcRoot> {
        let mut roots = Vec::new();
        for worker in workers {
            for root in &self.roots_for(worker).roots {
                if !roots.contains(root) {
                    roots.push(root.clone());
                }
            }
        }
        roots
    }

    fn fleet_rejections(
        &self,
        workers: &[rch_common::WorkerConfig],
    ) -> Vec<rch_common::gc_roots::GcRootRejection> {
        let mut rejected = Vec::new();
        for worker in workers {
            for root in &self.roots_for(worker).rejected {
                if !rejected.contains(root) {
                    rejected.push(root.clone());
                }
            }
        }
        rejected
    }
}

fn reap_surface_config(cli_roots: &[String]) -> Result<ReapSurfaceConfig> {
    use rch_common::stale_target_reap as reap;

    let rch_config = config::load_config()?;
    let pooled = &rch_config.remediation.pooled_target;
    let roots = rch_common::gc_roots::derive_gc_roots(pooled, cli_roots);
    let windows_roots = rch_common::gc_roots::derive_windows_gc_roots(pooled, cli_roots);

    let idle_hours = pooled.reaper_idle_hours;
    let pooled_idle_hours = pooled.reaper_pooled_idle_hours;
    let cache_idle_days = pooled.gc_cargo_cache_idle_days;
    let policy = reap::GcPolicy {
        idle_secs: reap::idle_minutes_from_hours(idle_hours) * 60,
        pooled_idle_secs: reap::pooled_idle_minutes_from_hours(pooled_idle_hours).map(|m| m * 60),
        cache_idle_secs: reap::cargo_cache_idle_minutes_from_days(cache_idle_days).map(|m| m * 60),
    };
    Ok(ReapSurfaceConfig {
        transfer: rch_config.transfer,
        roots,
        windows_roots,
        policy,
        idle_hours,
        pooled_idle_hours,
        cache_idle_days,
        max_cache_kb: (pooled.reaper_max_cache_gb != 0)
            .then(|| u64::from(pooled.reaper_max_cache_gb) * 1024 * 1024),
    })
}

/// Maximum paths per `--apply` removal command. Each path is embedded in the
/// remote command line, so a worker with thousands of collectible dirs is
/// swept in batches rather than in one command that could exceed `ARG_MAX`.
const GC_COLLECT_BATCH: usize = 100;

const GC_OUTPUT_LIMIT: u64 = 10 * 1024 * 1024;
#[cfg(unix)]
const GC_REAP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Carries a complete fleet report to the single top-level output/exit boundary.
#[derive(Debug, thiserror::Error)]
#[error("{api_error}")]
struct GcFailure {
    command: &'static str,
    data: serde_json::Value,
    api_error: ApiError,
    format: OutputFormat,
}

impl GcFailure {
    fn response(&self) -> ApiResponse<serde_json::Value> {
        let mut response = ApiResponse::err(self.command, self.api_error.clone());
        response.data = Some(self.data.clone());
        response
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct GcCommandError {
    message: String,
    timed_out: bool,
    command_started: bool,
}

/// Poll all workers independently; a blocked first worker cannot hide a later
/// completion. The callback runs before polling for the next report.
async fn collect_gc_reports<F>(
    tasks: impl IntoIterator<Item = F>,
    mut completed: impl FnMut(&serde_json::Value),
) -> Vec<serde_json::Value>
where
    F: std::future::Future<Output = serde_json::Value>,
{
    use futures::StreamExt;
    let mut pending: futures::stream::FuturesUnordered<F> = tasks.into_iter().collect();
    let mut reports = Vec::new();
    while let Some(report) = pending.next().await {
        completed(&report);
        reports.push(report);
    }
    reports
}

fn gc_failed(reports: &[serde_json::Value]) -> bool {
    reports.iter().any(|r| r["timed_out"] == true) || !reports.iter().any(|r| r["ok"] == true)
}

/// Match the Windows scan prologue's own refusal, even when SSH printed a
/// banner first. A shell exit or an SSH diagnostic alone is insufficient.
fn gc_inventory_upgrade_required(windows: bool, result: &rch_common::CommandResult) -> bool {
    windows
        && matches!(result.exit_code, 126 | 127)
        && result
            .stderr
            .lines()
            .any(|line| line.starts_with("RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED:"))
}

fn gc_api_error(command: &str, reports: &[serde_json::Value]) -> ApiError {
    let timed_out: Vec<_> = reports
        .iter()
        .filter(|report| report["timed_out"] == true)
        .filter_map(|report| report["id"].as_str())
        .collect();
    if !timed_out.is_empty() {
        return ApiError::from_code(ErrorCode::SshTimeout).with_details(format!(
            "{command} timed out on worker(s): {}",
            timed_out.join(", ")
        ));
    }

    let upgrades: Vec<_> = reports
        .iter()
        .filter(|report| report["inventory_upgrade_required"] == true)
        .filter_map(|report| report["id"].as_str())
        .collect();
    if !upgrades.is_empty() {
        let mut error = ApiError::from_code(ErrorCode::WorkerSelfTestFailed);
        error.message = "Windows cache inventory requires a compatible rch-wkr".into();
        error.details = Some(format!(
            "The cache-inventory v1 probe failed on {}. See each worker report for its own scan result.",
            upgrades.join(", ")
        ));
        error.remediation = vec![
            "Install a Windows rch-wkr with cache-inventory v1 for the worker login.".into(),
            "Run rch-wkr cache-inventory probe as that login, then repeat the inventory.".into(),
        ];
        return error;
    }
    if !reports.is_empty()
        && reports
            .iter()
            .all(|r| r["inventory_only"] == true && r["phase"] == "collect")
    {
        let mut error = ApiError::from_code(ErrorCode::WorkerReclaimFailed);
        error.message = "Windows cache inventory is read-only".into();
        error.details = Some(
            "Collection requires native process, handle and ownership checks. All directories were kept."
                .into(),
        );
        error.remediation =
            vec!["Use rch gc --dry-run to inspect the measured directories.".into()];
        return error;
    }
    ApiError::from_code(ErrorCode::SshConnectionFailed)
        .with_details(format!("{command} failed on every selected worker"))
}

fn gc_deadline(seconds: u64) -> Result<tokio::time::Instant> {
    tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(seconds))
        .ok_or_else(|| {
            anyhow::anyhow!("--worker-timeout is too large for this platform's monotonic clock")
        })
}

/// Registry paths expand discovery only. Validate the entire response and the
/// resulting scan scope before exposing any supplemental root to a caller.
fn merge_worker_gc_roots(
    roots: &mut rch_common::gc_roots::GcRootSet,
    stdout: &str,
) -> std::result::Result<usize, String> {
    let inventory = rch_common::gc_roots::parse_source_claim_roots_inventory(stdout)?;
    let mut merged = roots.clone();
    merged.extend_source_claim_roots(&inventory)?;
    rch_common::stale_target_reap::enumerate_targets_command_for_roots(&merged.scan_bases())?;
    let added = merged.roots.len().saturating_sub(roots.roots.len());
    *roots = merged;
    Ok(added)
}

async fn discover_worker_gc_roots(
    worker: &rch_common::WorkerConfig,
    configured: &rch_common::gc_roots::GcRootSet,
    deadline: tokio::time::Instant,
    output_budget: &mut u64,
) -> (rch_common::gc_roots::GcRootSet, serde_json::Value) {
    let mut roots = configured.clone();
    if transfer::WorkerPlatform::from_worker(worker).is_windows() {
        return (roots, serde_json::json!({"status": "unsupported-platform"}));
    }
    let command = rch_common::gc_roots::source_claim_roots_command();
    let report = match run_gc_surface_command(worker, &command, deadline, output_budget).await {
        Ok(result) if result.success() => match merge_worker_gc_roots(&mut roots, &result.stdout) {
            Ok(added) => serde_json::json!({"status": "ok", "added_roots": added}),
            Err(error) => serde_json::json!({"status": "error", "error": error}),
        },
        Ok(result) => serde_json::json!({
            "status": "error",
            "error": format!(
                "source-root discovery exited {}: {}",
                result.exit_code, result.stderr.trim()
            ),
        }),
        Err(error) => serde_json::json!({
            "status": "error", "error": error.to_string(), "timed_out": error.timed_out,
        }),
    };
    (roots, report)
}

fn retained_job_report(stdout: &str) -> serde_json::Value {
    use rch_common::job_results::{RetainedJobInventory, RetainedJobVerdict};

    match RetainedJobInventory::parse(stdout.as_bytes()) {
        Ok(report) => {
            let reclaimable = report
                .trees
                .iter()
                .filter(|tree| tree.verdict == RetainedJobVerdict::Reclaimable)
                .count();
            serde_json::json!({"status": "ok", "trees": report.trees, "reclaimable": reclaimable})
        }
        Err(error) => serde_json::json!({"status": "error", "error": error}),
    }
}

async fn preview_retained_jobs(
    worker: &rch_common::WorkerConfig,
    deadline: tokio::time::Instant,
    output_budget: &mut u64,
) -> serde_json::Value {
    if matches!(
        rch_common::declared_os(&worker.tags).as_deref(),
        Some("windows" | "darwin")
    ) {
        return serde_json::json!({"status": "unsupported-platform"});
    }
    let command = format!(
        "{}\nrch_wkr_locate || {{ echo RCH_JOB_RESULTS_UNAVAILABLE >&2; exit 127; }}\n\"$RCH_WKR\" source-claim-roots job-results",
        rch_common::wkr_locate::WKR_LOCATE_SHELL
    );
    match run_gc_surface_command(worker, &command, deadline, output_budget).await {
        Ok(result) if result.success() => retained_job_report(&result.stdout),
        Ok(result) => serde_json::json!({
            "status": "error",
            "error": format!("job inventory exited {}. Check rch-wkr supports source-claim-roots job-results. {}", result.exit_code, result.stderr.trim()),
        }),
        Err(error) => serde_json::json!({"status": "error", "error": error.to_string()}),
    }
}

/// Idle build temp folders on one worker, and with `apply` their removal.
async fn gc_scratch_report(
    worker: &rch_common::WorkerConfig,
    bases: &[String],
    apply: bool,
    deadline: tokio::time::Instant,
    output_budget: &mut u64,
) -> serde_json::Value {
    use rch_common::stale_target_reap as reap;

    if transfer::WorkerPlatform::from_worker(worker).is_windows() {
        return serde_json::json!({"status": "unsupported-platform"});
    }
    let result = match reap::scratch_report_command(bases, apply) {
        Ok(command) => run_gc_surface_command(worker, &command, deadline, output_budget)
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error),
    };
    let folders = result.and_then(|result| {
        if result.success() {
            reap::parse_scratch_report(&result.stdout)
        } else {
            Err(format!(
                "the worker exited {}; it may need a newer rch-wkr. {}",
                result.exit_code,
                result.stderr.trim()
            ))
        }
    });
    match folders {
        Ok(folders) => serde_json::json!({
            "status": "ok",
            "idle_kb": folders.iter().map(|folder| folder.idle_kb).sum::<u64>(),
            "removed_kb": folders.iter().map(|folder| folder.removed_kb).sum::<u64>(),
            "folders": folders,
        }),
        Err(error) => serde_json::json!({
            "status": "error", "error": error, "outcome_unknown": apply,
        }),
    }
}

/// Text view of one worker's `scratch` report, largest folders first. Empty
/// when `--scratch` was not given.
fn gc_scratch_text(report: &serde_json::Value, apply: bool) -> String {
    use std::fmt::Write as _;

    const SHOWN: usize = 10;
    let mut text = String::new();
    match report["status"].as_str() {
        Some("ok") => {}
        Some("error") => {
            let _ = writeln!(
                text,
                "    ! build temp folders not checked. {}",
                report["error"].as_str().unwrap_or("?")
            );
            if report["outcome_unknown"] == true {
                text.push_str("      Some may already be removed.\n");
            }
            return text;
        }
        Some("unsupported-platform") => {
            return "    build temp folders: not supported on this worker's system\n".to_string();
        }
        _ => return text,
    }
    let (size, count, verb) = if apply {
        ("removed_kb", "removed", "removed")
    } else {
        ("idle_kb", "idle", "would remove")
    };
    let folders = report["folders"].as_array().map_or(&[][..], Vec::as_slice);
    let of = |status: &str| {
        folders
            .iter()
            .filter(|folder| folder["status"] == status)
            .count()
    };
    let _ = writeln!(
        text,
        "    build temp folders: {verb} {} MB in {} folder(s); {} protected, {} refused",
        report[size].as_u64().unwrap_or(0) / 1024,
        folders
            .iter()
            .filter(|folder| folder[count].as_u64().unwrap_or(0) > 0)
            .count(),
        of("protected"),
        of("refused"),
    );
    let mut largest = folders
        .iter()
        .filter(|folder| folder[count].as_u64().unwrap_or(0) > 0)
        .collect::<Vec<_>>();
    largest.sort_by_key(|folder| std::cmp::Reverse(folder[size].as_u64().unwrap_or(0)));
    for folder in largest.iter().take(SHOWN) {
        let _ = writeln!(
            text,
            "      {} MB in {} of {} entries  {}",
            folder[size].as_u64().unwrap_or(0) / 1024,
            folder[count],
            folder["entries"],
            folder["path"].as_str().unwrap_or("?"),
        );
    }
    if largest.len() > SHOWN {
        let _ = writeln!(
            text,
            "      and {} smaller; --json lists all",
            largest.len() - SHOWN
        );
    }
    let mounted = folders
        .iter()
        .filter_map(|folder| folder["mounted"].as_array())
        .flatten();
    for point in mounted.take(SHOWN) {
        let _ = writeln!(
            text,
            "      kept, something is mounted at {}",
            point.as_str().unwrap_or("?"),
        );
    }
    text
}

fn gc_root_discovery_failed(report: &serde_json::Value) -> bool {
    report["root_discovery"]["status"] == "error"
}

fn print_gc_root_discovery_warning(report: &serde_json::Value) {
    if gc_root_discovery_failed(report) {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "[rch] {}: source-root discovery unavailable; inventory covers configured roots only: {}",
            report["id"].as_str().unwrap_or("?"),
            report["root_discovery"]["error"]
                .as_str()
                .unwrap_or("unknown error")
        );
    }
}

/// POSIX roots share one traversal, temp scan and liveness snapshot. Windows
/// keeps independent read-only root results and scans worker temp once. An
/// applied POSIX collection funds scratch through its recovery registry while
/// keeping the complete root list outside the reserve's process arguments.
fn gc_scan_commands(
    bases: &[String],
    windows: bool,
    recovery_registry: Option<&str>,
) -> Vec<(String, std::result::Result<String, String>)> {
    use rch_common::stale_target_reap as reap;

    if windows {
        reap::enumerate_windows_target_scans(bases)
    } else {
        vec![(
            if bases.len() == 1 {
                bases[0].clone()
            } else {
                "worker roots".to_string()
            },
            match recovery_registry {
                Some(registry) => {
                    reap::enumerate_targets_command_for_roots_with_reserve(bases, registry)
                }
                None => reap::enumerate_targets_command_for_roots(bases),
            },
        )]
    }
}

fn gc_scan_root_reports(
    label: &str,
    stdout: &str,
) -> Vec<rch_common::stale_target_reap::ScanRootReport> {
    let mut reports = rch_common::stale_target_reap::parse_scan_root_reports(stdout);
    if reports.is_empty() {
        let mut report = rch_common::stale_target_reap::parse_scan_roots(stdout);
        report.requested = Some(label.to_string());
        reports.push(report);
    }
    reports
}

#[cfg(any(unix, test))]
fn gc_ssh_timed_out(exit_code: Option<i32>, stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    exit_code == Some(255)
        && (stderr.contains("timed out")
            || (stderr.contains("timeout, server ") && stderr.contains("not responding")))
}

fn gc_progress(report: &serde_json::Value) -> String {
    let id = report["id"].as_str().unwrap_or("?");
    if report["ok"] == true {
        format!(
            "[rch gc] {id}: complete; {} candidate(s), {} confirmed removal(s)",
            report["would_remove"].as_u64().unwrap_or(0),
            report["removed"].as_u64().unwrap_or(0),
        )
    } else {
        let outcome = if report["timed_out"] == true {
            "timed out"
        } else {
            "failed"
        };
        let uncertain = if report["apply_outcome_unknown"] == true {
            "; current collection batch outcome unknown"
        } else {
            ""
        };
        format!(
            "[rch gc] {id}: {outcome}: {}; {} confirmed removal(s){uncertain}",
            report["error"].as_str().unwrap_or("unknown error"),
            report["removed"].as_u64().unwrap_or(0)
        )
    }
}

/// Foreground SSH gives this command ownership of the connecting child too.
/// SessionBuilder::connect in openssh 0.11.6 launches an unguarded forking
/// master, so cancelling that future before it returns cannot clean it up.
#[cfg(unix)]
fn gc_ssh_command(
    worker: &rch_common::WorkerConfig,
    remote_command: &str,
) -> (tokio::process::Command, Option<String>) {
    // Prepare the raw program first: a large root inventory must stay in the
    // shared stdin/eval transport instead of becoming an inner sh -c argument.
    // Streamed commands already enter a POSIX shell, including on Windows.
    // Keep the explicit POSIX shell for a small, inline login-shell command.
    let mut shell = rch_common::ssh::remote_shell_command(worker, remote_command);
    if shell.stdin_script.is_none() {
        shell = rch_common::ssh::remote_shell_command(
            worker,
            &format!("sh -c {}", shell_escape::escape(remote_command.into())),
        );
    }
    let mut command = tokio::process::Command::new("ssh");
    command.env("LC_ALL", "C").env("LANG", "C");
    command.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForkAfterAuthentication=no",
        "-o",
        "ServerAliveInterval=2",
    ]);
    let identity = shellexpand::tilde(&worker.identity_file);
    if std::path::Path::new(identity.as_ref()).exists() {
        command
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-i")
            .arg(identity.as_ref());
    }
    command
        .arg(format!("{}@{}", worker.user, worker.host))
        .arg(shell.command);
    (command, shell.stdin_script)
}

#[cfg(unix)]
async fn gc_read_output(
    reader: impl tokio::io::AsyncRead + Unpin,
    limit: u64,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes).await?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other(format!(
            "SSH output exceeded {limit} bytes; refusing incomplete GC evidence"
        )));
    }
    Ok(bytes)
}

/// Own and reap the local child even when connecting, reading, or waiting times
/// out. Output overflow is an error, never a successful truncated inventory.
#[cfg(unix)]
async fn run_gc_process(
    mut command: tokio::process::Command,
    stdin_script: Option<&str>,
    deadline: tokio::time::Instant,
    output_budget: u64,
) -> std::result::Result<rch_common::CommandResult, GcCommandError> {
    use std::process::Stdio;
    if tokio::time::Instant::now() >= deadline {
        return Err(GcCommandError {
            message: "worker deadline expired before command started".to_string(),
            timed_out: true,
            command_started: false,
        });
    }
    if output_budget == 0 {
        return Err(GcCommandError {
            message: "worker output budget exhausted before command started".to_string(),
            timed_out: false,
            command_started: false,
        });
    }
    let started = std::time::Instant::now();
    let child = command
        .stdin(if stdin_script.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| GcCommandError {
            message: format!("spawn SSH: {error}"),
            timed_out: false,
            command_started: false,
        })?;
    finish_gc_process(child, stdin_script, deadline, output_budget, started).await
}

#[cfg(unix)]
async fn finish_gc_process(
    mut child: tokio::process::Child,
    stdin_script: Option<&str>,
    deadline: tokio::time::Instant,
    output_budget: u64,
    started: std::time::Instant,
) -> std::result::Result<rch_common::CommandResult, GcCommandError> {
    use tokio::io::AsyncWriteExt;

    // Both pipes were explicitly requested above.
    let stdout = child.stdout.take().expect("piped SSH stdout");
    let stderr = child.stderr.take().expect("piped SSH stderr");
    let stdin = child.stdin.take();
    let write_script = async move {
        if let Some(script) = stdin_script {
            let mut stdin = stdin.expect("piped SSH script input");
            // Draining both outputs concurrently is essential: SSH may fill
            // either pipe before the remote shell has consumed our script.
            // An incomplete write cannot authorize a successful GC inventory.
            let delivery = async {
                stdin.write_all(script.as_bytes()).await?;
                stdin.shutdown().await
            }
            .await;
            match delivery {
                Ok(()) => {}
                // An SSH refusal can close stdin before a large script is
                // sent. Keep its authoritative exit/stderr, but never accept
                // exit 0 after incomplete delivery.
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                    return Ok(Some(error));
                }
                Err(error) => return Err(error),
            }
        }
        Ok::<Option<std::io::Error>, std::io::Error>(None)
    };
    let outcome = tokio::time::timeout_at(deadline, async {
        tokio::try_join!(
            child.wait(),
            gc_read_output(stdout, output_budget),
            gc_read_output(stderr, output_budget),
            write_script
        )
    })
    .await;
    let mut error = match outcome {
        Ok(Ok((status, stdout, stderr, delivery_error))) => {
            if stdout.len() as u64 + stderr.len() as u64 > output_budget {
                return Err(GcCommandError {
                    message: format!(
                        "combined SSH output exceeded remaining worker budget of {output_budget} bytes"
                    ),
                    timed_out: false,
                    command_started: true,
                });
            }
            let stdout = String::from_utf8(stdout).map_err(|error| GcCommandError {
                message: format!("invalid UTF-8 in SSH stdout: {error}"),
                timed_out: false,
                command_started: true,
            })?;
            let stderr = String::from_utf8(stderr).map_err(|error| GcCommandError {
                message: format!("invalid UTF-8 in SSH stderr: {error}"),
                timed_out: false,
                command_started: true,
            })?;
            if gc_ssh_timed_out(status.code(), &stderr) {
                return Err(GcCommandError {
                    message: stderr.trim().to_string(),
                    timed_out: true,
                    command_started: true,
                });
            }
            if status.success()
                && let Some(error) = delivery_error
            {
                return Err(GcCommandError {
                    message: format!(
                        "SSH exited successfully before the full GC script was delivered: {error}; stderr: {}",
                        stderr.trim()
                    ),
                    timed_out: false,
                    command_started: true,
                });
            }
            return Ok(rch_common::CommandResult {
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            });
        }
        Ok(Err(error)) => GcCommandError {
            message: format!("write/read/wait SSH: {error}"),
            timed_out: false,
            command_started: true,
        },
        Err(_) => GcCommandError {
            message: "worker deadline expired while SSH command was in flight".to_string(),
            timed_out: true,
            command_started: true,
        },
    };
    if let Err(kill_error) = child.start_kill() {
        error.message.push_str(&format!("; SSH kill: {kill_error}"));
    }
    match tokio::time::timeout(GC_REAP_TIMEOUT, child.wait()).await {
        Ok(Ok(_)) => {}
        Ok(Err(wait_error)) => error.message.push_str(&format!("; SSH reap: {wait_error}")),
        Err(_) => error
            .message
            .push_str("; local SSH reap exceeded 2s; kill-on-drop remains armed"),
    }
    Err(error)
}

#[cfg(unix)]
async fn run_gc_surface_command(
    worker: &rch_common::WorkerConfig,
    command: &str,
    deadline: tokio::time::Instant,
    output_budget: &mut u64,
) -> std::result::Result<rch_common::CommandResult, GcCommandError> {
    let (command, stdin_script) = gc_ssh_command(worker, command);
    run_gc_budgeted_process(command, stdin_script.as_deref(), deadline, output_budget).await
}

#[cfg(unix)]
async fn run_gc_budgeted_process(
    command: tokio::process::Command,
    stdin_script: Option<&str>,
    deadline: tokio::time::Instant,
    output_budget: &mut u64,
) -> std::result::Result<rch_common::CommandResult, GcCommandError> {
    let result = run_gc_process(command, stdin_script, deadline, *output_budget).await?;
    *output_budget -= result.stdout.len() as u64 + result.stderr.len() as u64;
    Ok(result)
}

#[cfg(not(unix))]
async fn run_gc_surface_command(
    _worker: &rch_common::WorkerConfig,
    _command: &str,
    _deadline: tokio::time::Instant,
    _output_budget: &mut u64,
) -> std::result::Result<rch_common::CommandResult, GcCommandError> {
    Err(GcCommandError {
        message: "gc requires the Unix SSH transport".to_string(),
        timed_out: false,
        command_started: false,
    })
}

/// One enumerated dir plus the decision reached about it.
struct GcDecision {
    entry: rch_common::stale_target_reap::RemoteTargetEntry,
    verdict: rch_common::stale_target_reap::GcVerdict,
    /// Removal tag: the class's own trigger, or `cap` for a budget eviction.
    trigger: &'static str,
    /// Idle window (minutes) the worker re-verifies before removing.
    idle_minutes: u64,
    /// Which configured root this dir was found under, for reporting.
    root: String,
}

/// Reports `rch gc` adds only when asked.
#[derive(Debug, Clone, Copy)]
struct GcExtras {
    retained: bool,
    scratch: bool,
}

/// `rch gc` (bead 6dj11, extended): enumerate every root rch writes to, decide
/// per dir, and — only with `--apply` — collect what cleared every gate.
///
/// PREVIEW IS THE DEFAULT. `--dry-run` is still accepted (and is a no-op)
/// because the flag lives in scripts and muscle memory; `--apply` is the only
/// thing that removes anything.
///
/// The flow is deliberately enumerate → decide → collect rather than one
/// fire-and-forget sweep script: the decision is then a pure Rust function
/// (`evaluate_gc_candidate`) that can be tested and reported per dir, and the
/// removal command re-checks every gate on the worker immediately before each
/// `rm`, so the enumerate→apply window cannot delete a build that started in
/// between.
async fn handle_gc(
    dry_run: bool,
    apply: bool,
    GcExtras { retained, scratch }: GcExtras,
    worker_filter: Vec<String>,
    cli_roots: Vec<String>,
    worker_timeout: u64,
    ctx: &OutputContext,
) -> Result<()> {
    use rch_common::stale_target_reap as reap;

    // `--dry-run` names the default; clap already refuses it together with
    // `--apply`, so there is nothing to reconcile.
    let _ = dry_run;
    let style = ctx.theme();
    let surface = reap_surface_config(&cli_roots)?;
    let workers = selected_reap_workers(&worker_filter)?;
    let fleet_roots = surface.fleet_roots(&workers);
    let fleet_rejections = surface.fleet_rejections(&workers);
    let bases: Vec<_> = fleet_roots
        .iter()
        .filter(|root| !root.is_worker_resolved())
        .map(|root| root.path.clone())
        .collect();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Validate before launching any worker; all futures start in this sweep.
    let deadline = gc_deadline(worker_timeout)?;
    let surface_ref = &surface;
    let tasks = workers.iter().map(|worker| async move {
        let surface = surface_ref;
        let windows = transfer::WorkerPlatform::from_worker(worker).is_windows();
        let mut output_budget = GC_OUTPUT_LIMIT;
        let configured_roots = surface.roots_for(worker);
        let (roots, root_discovery) = discover_worker_gc_roots(
            worker,
            &configured_roots,
            deadline,
            &mut output_budget,
        )
        .await;
        let bases = roots.scan_bases();
        if bases.is_empty() {
            return serde_json::json!({
                "id": worker.id.as_str(), "ok": false, "phase": "roots",
                "error": "no usable gc scan root for this worker's platform",
                "root_discovery": root_discovery,
                "rejected_roots": roots.rejected.iter().map(ToString::to_string).collect::<Vec<_>>(),
            });
        }
        // ── enumerate every root (read-only) ───────────────────────────────
        let mut stdout = String::new();
        let mut failed_root = None;
        let mut scan_error = None;
        let mut inventory_upgrade_required = false;
        let mut timed_out = false;
        let mut scanned_roots: Vec<serde_json::Value> = Vec::new();
        let mut descriptor_blockers = Vec::new();
        let mut gates_available = reap::GateAvailability {
            handles: true,
            processes: true,
        };
        // Missing roots do not invalidate a shared snapshot for roots which
        // were scanned. Count commands which actually report their gates; a
        // worker with no snapshot remains unavailable.
        let mut gate_runs = 0usize;
        let mut temp_base: Option<String> = None;
        // (resolved path on the worker, label to report it under). Attribution
        // MUST use the resolved path: the script canonicalizes each root with
        // `pwd -P`, so a `remote_base` that is a symlink (or a bind mount)
        // yields dirs whose paths never start with the configured string, and
        // every one of them would otherwise be filed under the wrong root.
        let mut attribution: Vec<(String, String)> = Vec::new();
        for (base, command) in gc_scan_commands(
            &bases,
            windows,
            apply.then_some(reap::SOURCE_CLAIM_REGISTRY),
        ) {
            let command = match command {
                Ok(command) => command,
                Err(error) => return serde_json::json!({
                    "id": worker.id.as_str(), "ok": false, "phase": "roots",
                    "error": error, "root_discovery": root_discovery,
                }),
            };
            match run_gc_surface_command(worker, &command, deadline, &mut output_budget).await {
                Ok(result) if result.success() => {
                    if result.stdout.lines().any(|line| line.starts_with("RCH_GC_GATES ")) {
                        let gates = reap::parse_gate_availability(&result.stdout);
                        if !gates.handles && !windows {
                            descriptor_blockers.extend(reap::GcCensusBlocker::from_stderr(&result.stderr));
                        }
                        gates_available.handles &= gates.handles;
                        gates_available.processes &= gates.processes;
                        gate_runs += 1;
                    }
                    for seen in gc_scan_root_reports(&base, &result.stdout) {
                        let requested = seen.requested.as_deref().unwrap_or(&base);
                        if temp_base.is_none() {
                            temp_base.clone_from(&seen.temp_base);
                        }
                        if let Some(resolved) = seen.resolved.clone()
                            && !attribution.iter().any(|(path, _)| *path == resolved)
                        {
                            attribution.push((resolved, requested.to_string()));
                        }
                        scanned_roots.push(serde_json::json!({
                            "requested": requested,
                            "resolved": seen.resolved,
                            "skipped": seen.skipped,
                        }));
                    }
                    stdout.push_str(&result.stdout);
                }
                Ok(result) => {
                    inventory_upgrade_required = gc_inventory_upgrade_required(windows, &result);
                    scan_error = Some(format!(
                        "enumeration of {base} exited {}: {}",
                        result.exit_code,
                        result.stderr.trim()
                    ));
                    failed_root = Some(base);
                    break;
                }
                Err(e) => {
                    timed_out = e.timed_out;
                    scan_error = Some(format!(
                        "{} enumeration of {base} (worker deadline {worker_timeout}s): {e}", worker.id
                    ));
                    failed_root = Some(base);
                    break;
                }
            }
        }
        // POSIX enumeration is one indivisible snapshot. Windows issues an
        // independent read-only command per root. Only successful commands
        // contributed to stdout, so keep their rows if a later scan fails.
        if scan_error.is_some() && (!windows || scanned_roots.is_empty()) {
            return serde_json::json!({
                "id": worker.id.as_str(), "ok": false, "phase": "enumerate",
                "failed_root": failed_root, "error": scan_error, "timed_out": timed_out,
                "inventory_only": windows, "inventory_upgrade_required": inventory_upgrade_required,
                "root_discovery": root_discovery, "scanned_roots": [],
                "apply_outcome_unknown": false, "unknown_batch_paths": [],
            });
        }
        if gate_runs == 0 {
            gates_available = reap::GateAvailability::default();
        }

        // ── decide, per dir ────────────────────────────────────────────────
        let mut seen_paths = std::collections::HashSet::new();
        let entries: Vec<reap::RemoteTargetEntry> = reap::parse_target_entries(&stdout)
            .into_iter()
            .filter(|e| seen_paths.insert(e.path.clone()))
            .collect();
        let mut verdicts: Vec<reap::GcVerdict> = entries
            .iter()
            .map(|e| {
                if windows {
                    reap::evaluate_windows_gc_candidate(e)
                } else {
                    reap::evaluate_gc_candidate(e, now_unix, &surface.policy)
                }
            })
            .collect();
        let mut triggers: Vec<&'static str> = entries.iter().map(|e| e.class().trigger()).collect();
        let mut idle_windows: Vec<u64> = entries
            .iter()
            .map(|e| {
                surface
                    .policy
                    .window_secs(e.class())
                    .map_or(0, |secs| (secs / 60).max(1))
            })
            .collect();
        // Byte-cap eviction, held to the SHORT active-build floor and the same
        // liveness gates as the TTL passes.
        if let Some(cap_kb) = surface.max_cache_kb.filter(|_| !windows) {
            let short_window = reap::idle_minutes_from_hours(surface.idle_hours);
            for idx in
                reap::select_cap_evictions(&entries, &verdicts, now_unix, &surface.policy, cap_kb)
            {
                verdicts[idx] = reap::GcVerdict::Collect;
                triggers[idx] = "cap";
                idle_windows[idx] = short_window;
            }
        }

        // The worker temp base is attributed last and least specifically, so a
        // configured root NESTED under it still wins.
        let temp_base_label = temp_base
            .clone()
            .unwrap_or_else(|| rch_common::gc_roots::WORKER_TEMP_BASE_PLACEHOLDER.to_string());
        if let Some(resolved_temp) = temp_base.clone()
            && !attribution.iter().any(|(path, _)| *path == resolved_temp)
        {
            attribution.push((resolved_temp, temp_base_label.clone()));
        }
        let decisions: Vec<GcDecision> = entries
            .into_iter()
            .zip(verdicts)
            .zip(triggers)
            .zip(idle_windows)
            .map(|(((entry, verdict), trigger), idle_minutes)| {
                let root = attribution
                    .iter()
                    .filter(|(path, _)| rch_common::gc_roots::path_is_under(&entry.path, path))
                    .max_by_key(|(path, _)| path.len())
                    .map_or_else(|| temp_base_label.clone(), |(_, label)| label.clone());
                GcDecision {
                    entry,
                    verdict,
                    trigger,
                    idle_minutes,
                    root,
                }
            })
            .collect();

        // ── collect (only with --apply) ────────────────────────────────────
        let targets: Vec<reap::GcCollectTarget> = decisions
            .iter()
            .filter(|d| d.verdict.is_collect())
            .map(|d| reap::GcCollectTarget {
                path: d.entry.path.clone(),
                idle_minutes: d.idle_minutes,
                trigger: d.trigger,
            })
            .collect();
        let would_free_kb: u64 = decisions
            .iter()
            .filter(|d| d.verdict.is_collect())
            .map(|d| d.entry.kb)
            .sum();

        let mut removed_total: u64 = 0;
        let mut freed_kb_total: u64 = 0;
        let mut removed_paths: Vec<serde_json::Value> = Vec::new();
        let mut rm_errors: Vec<serde_json::Value> = Vec::new();
        let skip_report = |skip: reap::GcSkip| {
            serde_json::json!({
                "path": skip.path, "trigger": skip.trigger, "reason": skip.reason,
            })
        };
        // Folders the inventory leaves out because of a mount (bd-igg12).
        let mut skipped: Vec<serde_json::Value> = reap::parse_gc_skips(&stdout)
            .into_iter()
            .map(skip_report)
            .collect();
        let mut apply_error = (apply && windows).then(|| {
            "Windows collection is unavailable without native process/handle and durable ownership checks; inventory was read only".to_string()
        });
        let mut unknown_batch_paths: Vec<String> = Vec::new();
        // One target that cannot be embedded in a remote command (a space in an
        // ancestor dir, say) used to fail the whole batch, so the worker
        // collected nothing (bd-kr4qb). Report each such target as a skip and
        // collect the rest.
        let mut embeddable: Vec<reap::GcCollectTarget> = Vec::with_capacity(targets.len());
        for target in &targets {
            match reap::collect_target_rejection(target) {
                Some(reason) if apply => skipped.push(serde_json::json!({
                    "path": target.path, "trigger": target.trigger, "reason": reason,
                })),
                Some(_) => {}
                None => embeddable.push(target.clone()),
            }
        }
        if apply && !windows && !embeddable.is_empty() {
            for (batch_index, batch) in embeddable.chunks(GC_COLLECT_BATCH).enumerate() {
                let command = match reap::collect_paths_command(batch) {
                    Ok(command) => {
                        reap::with_gc_recovery_reserve(reap::SOURCE_CLAIM_REGISTRY, &command)
                    }
                    Err(e) => {
                        apply_error = Some(e);
                        break;
                    }
                };
                match run_gc_surface_command(worker, &command, deadline, &mut output_budget).await {
                    Ok(result) if result.success() => {
                        descriptor_blockers.extend(reap::GcCensusBlocker::from_stderr(&result.stderr));
                        if let Some((removed, freed_kb)) =
                            reap::parse_worker_reap_metrics(&result.stdout)
                        {
                            removed_total += removed;
                            freed_kb_total += freed_kb;
                        } else {
                            apply_error = Some("collection produced no metrics line".to_string());
                            unknown_batch_paths = batch.iter().map(|target| target.path.clone()).collect();
                        }
                        removed_paths.extend(
                            reap::parse_reap_events(&result.stdout)
                                .into_iter()
                                .map(|e| {
                                    serde_json::json!({
                                        "path": e.path, "kb": e.kb, "trigger": e.trigger,
                                    })
                                }),
                        );
                        rm_errors.extend(reap::parse_reap_errors(&result.stdout).into_iter().map(
                            |e| {
                                serde_json::json!({
                                    "path": e.path, "trigger": e.trigger, "message": e.message,
                                })
                            },
                        ));
                        skipped.extend(
                            reap::parse_gc_skips(&result.stdout).into_iter().map(skip_report),
                        );
                        if apply_error.is_some() { break; }
                    }
                    Ok(result) => {
                        apply_error = Some(format!(
                            "collection exited {}: {}",
                            result.exit_code,
                            result.stderr.trim()
                        ));
                        unknown_batch_paths = batch.iter().map(|target| target.path.clone()).collect();
                        break;
                    }
                    Err(e) => {
                        apply_error = Some(format!("{} collection batch {} (worker deadline {worker_timeout}s): {e}", worker.id, batch_index + 1));
                        timed_out = e.timed_out;
                        if e.command_started {
                            unknown_batch_paths = batch.iter().map(|target| target.path.clone()).collect();
                        }
                        break;
                    }
                }
            }
        }

        // Stranded GC reservations fence their tree for every build (bd-gyehj).
        // Their scan never fails the worker's dir report; its error is shown.
        let claims_command = reap::abandoned_gc_claims_command(apply);
        let claims_command = if apply {
            reap::with_gc_recovery_reserve(reap::SOURCE_CLAIM_REGISTRY, &claims_command)
        } else {
            claims_command
        };
        let gc_claims = if windows {
            serde_json::json!({
                "status": "unsupported-platform", "claims": [],
                "reason": "Windows native process/handle and durable ownership exclusion is unavailable; inventory only",
            })
        } else { match run_gc_surface_command(
            worker,
            &claims_command,
            deadline,
            &mut output_budget,
        )
        .await
        {
            Ok(result) if result.success() => {
                let (status, claims) = reap::parse_gc_claim_reports(&result.stdout);
                descriptor_blockers.extend(reap::GcCensusBlocker::from_stderr(&result.stderr));
                serde_json::json!({
                    "status": status.unwrap_or_else(|| "no-report".to_string()),
                    "min_age_minutes": reap::ABANDONED_GC_CLAIM_MIN_MINUTES,
                    "claims": claims
                        .iter()
                        .map(|c| serde_json::json!({
                            "name": c.name, "path": c.path, "age_minutes": c.age_minutes,
                            "verdict": c.verdict, "reason": c.reason,
                        }))
                        .collect::<Vec<_>>(),
                })
            }
            Ok(result) => serde_json::json!({
                "status": "error",
                "error": format!("claims scan exited {}: {}", result.exit_code, result.stderr.trim()),
                "claims": [],
            }),
            Err(e) => serde_json::json!({
                "status": "error",
                "error": format!("claims scan: {e}"),
                "claims": [],
            }),
        }};

        // Job outputs are never inputs to the collection decisions above.
        let retained_jobs = if retained {
            preview_retained_jobs(worker, deadline, &mut output_budget).await
        } else {
            serde_json::json!({"status": "not-requested"})
        };
        let scratch_report = if scratch {
            gc_scratch_report(worker, &bases, apply, deadline, &mut output_budget).await
        } else {
            serde_json::json!({"status": "not-requested"})
        };
        // Read-only census of the finished source copies (bd-psywj).
        // Never deletes source directories even with `--apply`.
        let retained_sources = if retained && windows {
            serde_json::json!({
                "status": "unsupported-platform", "trees": [], "total_kb": 0, "unclaimed_kb": 0,
            })
        } else if retained {
            let mut retained_entries = Vec::new();
            let mut retained_seen = std::collections::HashSet::new();
            let mut retained_error: Option<String> = None;
            let census_bases = surface.retained_bases(worker, &bases).unwrap_or_else(|error| {
                retained_error = Some(error.to_string());
                Vec::new()
            });
            for batch in census_bases.chunks(GC_COLLECT_BATCH) {
                let base = &batch[0];
                match run_gc_surface_command(
                    worker,
                    // `retained_bases` names the staging base first.
                    &reap::retained_source_trees_census_command(&census_bases[0], batch),
                    deadline,
                    &mut output_budget,
                )
                .await
                {
                    Ok(result) if result.success() => {
                        let (status, reports) =
                            reap::parse_retained_source_reports(&result.stdout);
                        if !matches!(status.as_deref(), Some("ok" | "none")) {
                            retained_error = Some(format!(
                                "retained source census starting at {base}: {}",
                                status.as_deref().unwrap_or("missing status")
                            ));
                            break;
                        }
                        for r in reports {
                            if retained_seen.insert(r.path.clone()) {
                                retained_entries.push(r);
                            }
                        }
                    }
                    Ok(result) => {
                        retained_error = Some(format!(
                            "retained source census starting at {base} exited {}: {}",
                            result.exit_code,
                            result.stderr.trim()
                        ));
                        break;
                    }
                    Err(e) => {
                        timed_out |= e.timed_out;
                        retained_error = Some(format!(
                            "retained source census starting at {base}: {e}"
                        ));
                        break;
                    }
                }
            }
            if let Some(error) = retained_error {
                serde_json::json!({
                    "status": "error",
                    "error": error,
                    "trees": [],
                    "total_kb": 0,
                    "unclaimed_kb": 0,
                })
            } else {
                let total_kb: u64 = retained_entries.iter().map(|r| r.kb).sum();
                let unclaimed_kb: u64 = retained_entries
                    .iter()
                    .filter(|r| r.verdict == "unclaimed-preview")
                    .map(|r| r.kb)
                    .sum();
                serde_json::json!({
                    "status": "ok",
                    "trees": retained_entries
                        .iter()
                        .map(|r| serde_json::json!({
                            "path": r.path,
                            "kb": r.kb,
                            "age_minutes": r.age_minutes,
                            "verdict": r.verdict,
                            "reason": r.reason,
                        }))
                        .collect::<Vec<_>>(),
                    "total_kb": total_kb,
                    "unclaimed_kb": unclaimed_kb,
                })
            }
        } else {
            serde_json::json!({
                "status": "not-requested",
                "trees": [],
                "total_kb": 0,
                "unclaimed_kb": 0,
            })
        };

        let dirs: Vec<serde_json::Value> = decisions
            .iter()
            .map(|d| {
                let (verdict, reason) = match &d.verdict {
                    reap::GcVerdict::Collect => ("collect".to_string(), d.trigger.to_string()),
                    reap::GcVerdict::Keep(reason) => {
                        ("keep".to_string(), format!("{}: {reason}", reason.as_str()))
                    }
                };
                serde_json::json!({
                    "path": d.entry.path,
                    "root": d.root,
                    "class": d.entry.class().as_str(),
                    "kb": d.entry.kb,
                    "age_secs": d.entry.age_secs(now_unix),
                    "open_handles": d.entry.open_handles.as_token(),
                    "live_process": d.entry.live_process.as_token(),
                    "verdict": verdict,
                    "reason": reason,
                })
            })
            .collect();

        let phase = if scan_error.is_some() {
            "enumerate"
        } else if apply_error.is_some() {
            "collect"
        } else {
            "complete"
        };
        // The inventory, apply batches and abandoned claims can all encounter
        // the same PID. These diagnostics never participate in a verdict.
        descriptor_blockers.sort_unstable();
        descriptor_blockers.dedup();
        serde_json::json!({
            "id": worker.id.as_str(),
            "inventory_only": windows,
            "inventory_upgrade_required": inventory_upgrade_required,
            "failed_root": failed_root,
            "partial": scan_error.is_some() || [&root_discovery, &retained_sources, &retained_jobs, &scratch_report].iter().any(|part| part["status"] == "error"),
            "root_discovery": root_discovery,
            "scan_bases": bases,
            "rejected_roots": roots.rejected.iter().map(|root| serde_json::json!({
                "path": root.path, "source": root.source.as_str(), "reason": root.reason,
            })).collect::<Vec<_>>(),
            "ok": scan_error.is_none() && apply_error.is_none(),
            "error": scan_error.or(apply_error),
            "timed_out": timed_out,
            "phase": phase,
            "apply_outcome_unknown": !unknown_batch_paths.is_empty(),
            "unknown_batch_paths": unknown_batch_paths,
            "gates": {
                "open_descriptors": gates_available.handles,
                "open_descriptor_blockers": descriptor_blockers,
                "processes": gates_available.processes,
            },
            "scanned_roots": scanned_roots,
            "worker_temp_base": temp_base,
            "dirs": dirs,
            "would_remove": targets.len(),
            "would_free_kb": would_free_kb,
            "removed": removed_total,
            "freed_kb": freed_kb_total,
            "entries": removed_paths,
            "rm_errors": rm_errors,
            "skipped": skipped,
            "gc_claims": gc_claims,
            "retained_sources": retained_sources,
            "retained_job_results": retained_jobs,
            "scratch": scratch_report,
        })
    });
    let worker_reports = collect_gc_reports(tasks, |report| {
        use std::io::Write;
        // A full diagnostic sink must not discard an already collected
        // worker result or interrupt the remaining workers.
        print_gc_root_discovery_warning(report);
        let _ = writeln!(std::io::stderr().lock(), "{}", gc_progress(report));
    })
    .await;
    let failed = gc_failed(&worker_reports);
    let api_error = gc_api_error("gc", &worker_reports);

    let data = serde_json::json!({
        "dry_run": !apply,
        "applied": apply,
        "remote_base": bases.first().cloned().unwrap_or_default(),
        "scan_bases": bases,
        "roots": fleet_roots
            .iter()
            .map(|r| serde_json::json!({ "path": r.path, "source": r.source.as_str() }))
            .collect::<Vec<_>>(),
        "rejected_roots": fleet_rejections
            .iter()
            .map(|r| serde_json::json!({
                "path": r.path, "source": r.source.as_str(), "reason": r.reason,
            }))
            .collect::<Vec<_>>(),
        "idle_hours": surface.idle_hours,
        "pooled_idle_hours": surface.pooled_idle_hours,
        "cargo_cache_idle_days": surface.cache_idle_days,
        "worker_timeout_secs": worker_timeout,
        "partial": worker_reports.iter().any(|report| report["ok"] != true || report["partial"] == true),
        "workers": worker_reports,
    });

    if ctx.is_json() {
        if failed {
            return Err(GcFailure {
                command: "gc",
                data,
                api_error,
                format: ctx.format(),
            }
            .into());
        }
        ctx.json(&ApiResponse::ok("gc", &data))?;
    } else {
        let mode = if apply {
            "collect"
        } else {
            "preview — nothing is removed; pass --apply to collect"
        };
        println!("rch gc ({mode})");
        println!(
            "  windows: per-job {}h · pooled {} · cargo cache {}",
            surface.idle_hours,
            if surface.pooled_idle_hours == 0 {
                "disabled".to_string()
            } else {
                format!("{}h", surface.pooled_idle_hours)
            },
            if surface.cache_idle_days == 0 {
                "disabled".to_string()
            } else {
                format!("{}d", surface.cache_idle_days)
            },
        );
        println!("  roots:");
        for root in &fleet_roots {
            println!("    {}  [{}]", root.path, root.source);
        }
        for rejection in &fleet_rejections {
            println!("    {} {rejection}", style.muted("✗"));
        }
        println!();

        for report in data["workers"].as_array().into_iter().flatten() {
            let id = report["id"].as_str().unwrap_or("?");
            if report["ok"].as_bool() != Some(true) {
                println!(
                    "  {} {}: {}",
                    style.muted("✗"),
                    id,
                    report["error"].as_str().unwrap_or("unknown error")
                );
                if apply {
                    println!(
                        "    confirmed: removed {} dir(s), freed {} MB",
                        report["removed"].as_u64().unwrap_or(0),
                        report["freed_kb"].as_u64().unwrap_or(0) / 1024
                    );
                    if report["apply_outcome_unknown"] == true {
                        println!(
                            "    current batch outcome UNKNOWN; remote collection may have run:"
                        );
                        for path in report["unknown_batch_paths"]
                            .as_array()
                            .into_iter()
                            .flatten()
                        {
                            println!("      {}", path.as_str().unwrap_or("?"));
                        }
                    }
                }
                if report["inventory_only"] != true || !report["dirs"].is_array() {
                    print_retained_jobs(&report["retained_job_results"]);
                    print!("{}", gc_scratch_text(&report["scratch"], apply));
                    continue;
                }
                if let Some(root) = report["failed_root"].as_str() {
                    println!("    Showing completed roots only. Inventory failed at {root}.");
                }
            }
            let handles_ok = report["gates"]["open_descriptors"].as_bool() == Some(true);
            let procs_ok = report["gates"]["processes"].as_bool() == Some(true);
            println!(
                "  {id}: gates open-descriptors={} processes={}",
                if handles_ok { "ok" } else { "UNAVAILABLE" },
                if procs_ok { "ok" } else { "UNAVAILABLE" },
            );
            if report["inventory_only"] == true {
                println!(
                    "    Windows inventory only; native ownership checks are unavailable, so every directory is kept"
                );
            }
            if !handles_ok || !procs_ok {
                println!(
                    "    {} directories with unavailable liveness checks are kept",
                    style.muted("!")
                );
            }
            if ctx.is_verbose() && report["inventory_only"] != true {
                let blockers = report["gates"]["open_descriptor_blockers"].as_array();
                for blocker in blockers.into_iter().flatten() {
                    println!(
                        "    descriptor census blocked by pid={} comm={:?} ({})",
                        blocker["pid"],
                        blocker["comm"].as_str().unwrap_or("<unavailable>"),
                        blocker["error"].as_str().unwrap_or("unknown"),
                    );
                }
                if !handles_ok || blockers.is_some_and(|records| !records.is_empty()) {
                    println!(
                        "    On Linux, check the worker's procfs visibility and the optional gc-proc-references-v1 reader. See docs/runbooks/worker-recovery.md."
                    );
                }
            }
            for root in report["scanned_roots"].as_array().into_iter().flatten() {
                if let Some(skipped) = root["skipped"].as_str() {
                    println!(
                        "    {} root {} not scanned: {skipped}",
                        style.muted("✗"),
                        root["requested"].as_str().unwrap_or("?"),
                    );
                }
            }
            let mut by_root: std::collections::BTreeMap<&str, Vec<&serde_json::Value>> =
                std::collections::BTreeMap::new();
            for dir in report["dirs"].as_array().into_iter().flatten() {
                by_root
                    .entry(dir["root"].as_str().unwrap_or("?"))
                    .or_default()
                    .push(dir);
            }
            for (root, dirs) in &by_root {
                println!("    {root}");
                for dir in dirs {
                    let collect = dir["verdict"].as_str() == Some("collect");
                    println!(
                        "      {:>8} MB  {:<8} {:<13} idle {:>4}h  {}  [{}]",
                        dir["kb"].as_u64().unwrap_or(0) / 1024,
                        if collect { "COLLECT" } else { "keep" },
                        dir["class"].as_str().unwrap_or("?"),
                        dir["age_secs"].as_u64().unwrap_or(0) / 3600,
                        dir["path"].as_str().unwrap_or("?"),
                        dir["reason"].as_str().unwrap_or("?"),
                    );
                }
            }
            for skip in report["skipped"].as_array().into_iter().flatten() {
                let trigger = skip["trigger"].as_str().unwrap_or("?");
                println!(
                    "    {} {} [{trigger}] {} — {}",
                    style.muted("!"),
                    if trigger == "discovery" {
                        "left out"
                    } else {
                        "declined at removal time"
                    },
                    skip["path"].as_str().unwrap_or("?"),
                    skip["reason"].as_str().unwrap_or("?"),
                );
            }
            if apply {
                println!(
                    "    → removed {} dir(s), freed {} MB",
                    report["removed"].as_u64().unwrap_or(0),
                    report["freed_kb"].as_u64().unwrap_or(0) / 1024,
                );
                for e in report["rm_errors"].as_array().into_iter().flatten() {
                    println!(
                        "    {} rm FAILED [{}] {} — {}",
                        style.muted("✗"),
                        e["trigger"].as_str().unwrap_or("?"),
                        e["path"].as_str().unwrap_or("?"),
                        e["message"].as_str().unwrap_or("?"),
                    );
                }
            } else {
                println!(
                    "    → would collect {} dir(s), freeing {} MB (nothing removed)",
                    report["would_remove"].as_u64().unwrap_or(0),
                    report["would_free_kb"].as_u64().unwrap_or(0) / 1024,
                );
            }
            print_gc_claims(&report["gc_claims"], style);
            print_retained_sources(&report["retained_sources"], style);
            print_retained_jobs(&report["retained_job_results"]);
            print!("{}", gc_scratch_text(&report["scratch"], apply));
        }
    }

    // Preserve partial success for ordinary worker failures. A timeout is
    // always nonzero, and the report retains every completed worker/batch.
    if failed {
        return Err(GcFailure {
            command: "gc",
            data,
            api_error,
            format: ctx.format(),
        }
        .into());
    }
    Ok(())
}

/// Text view of one worker's `gc_claims` report. Silent when the worker has
/// no GC reservations at all.
fn print_gc_claims(report: &serde_json::Value, style: &ui::Theme) {
    let claims = report["claims"].as_array().map_or(&[][..], Vec::as_slice);
    match report["status"].as_str() {
        Some("ok" | "none") if claims.is_empty() => return,
        Some("ok") => {}
        Some("error") => {
            println!(
                "    {} GC reservations not checked: {}",
                style.muted("!"),
                report["error"].as_str().unwrap_or("?")
            );
            return;
        }
        other => {
            println!(
                "    {} GC reservations not checked: {}",
                style.muted("!"),
                other.unwrap_or("no report")
            );
            return;
        }
    }
    println!(
        "    GC reservations (abandoned = older than {}h, nothing references the tree):",
        report["min_age_minutes"].as_u64().unwrap_or(0) / 60
    );
    for claim in claims {
        println!(
            "      {:<13} {:<14} {:>5}h  {}",
            claim["verdict"].as_str().unwrap_or("?"),
            claim["reason"].as_str().unwrap_or("?"),
            claim["age_minutes"].as_u64().unwrap_or(0) / 60,
            claim["path"].as_str().unwrap_or("?"),
        );
    }
}

fn print_retained_jobs(report: &serde_json::Value) {
    match report["status"].as_str() {
        Some("ok") => {
            println!(
                "    retained job results ({} reclaimable, preview only)",
                report["reclaimable"]
            );
            for tree in report["trees"].as_array().into_iter().flatten() {
                println!(
                    "      {}  {}",
                    tree["verdict"].as_str().unwrap_or("?"),
                    tree["path"].as_str().unwrap_or("?")
                );
            }
        }
        Some("error") => println!(
            "    ! retained job results not checked. {}",
            report["error"].as_str().unwrap_or("?")
        ),
        _ => {}
    }
}

/// Text view of one worker's `retained_sources` report (`rch gc --retained`,
/// bd-psywj). Silent when `--retained` was not requested.
fn print_retained_sources(report: &serde_json::Value, style: &ui::Theme) {
    let trees = report["trees"].as_array().map_or(&[][..], Vec::as_slice);
    match report["status"].as_str() {
        Some("not-requested") | None => return,
        Some("ok") if trees.is_empty() => {
            println!("    retained source trees: 0 dir(s)");
            return;
        }
        Some("ok") => {}
        Some("error") => {
            println!(
                "    {} retained source trees not checked: {}",
                style.muted("!"),
                report["error"].as_str().unwrap_or("?")
            );
            return;
        }
        Some(other) => {
            println!(
                "    {} retained source trees not checked: {other}",
                style.muted("!"),
            );
            return;
        }
    }
    let total_mb = report["total_kb"].as_u64().unwrap_or(0) / 1024;
    let unclaimed_mb = report["unclaimed_kb"].as_u64().unwrap_or(0) / 1024;
    println!(
        "    retained source trees ({} dir(s), {} MB total, {} MB unclaimed; --apply keeps them, rchd removes unclaimed ones after {} hours):",
        trees.len(),
        total_mb,
        unclaimed_mb,
        rch_common::stale_target_reap::RETAINED_SOURCE_MIN_AGE_MINUTES / 60,
    );
    for tree in trees {
        println!(
            "      {:>8} MB  {:<18} {:<15} {:>5}h  {}",
            tree["kb"].as_u64().unwrap_or(0) / 1024,
            tree["verdict"].as_str().unwrap_or("?"),
            tree["reason"].as_str().unwrap_or("?"),
            tree["age_minutes"].as_u64().unwrap_or(0) / 60,
            tree["path"].as_str().unwrap_or("?"),
        );
    }
}

/// Only complete root scans contribute inventory. A failed later root retains
/// earlier evidence without turning a partial tree walk into a complete one.
#[derive(Default)]
struct CacheStatusScan {
    completed_roots: Vec<(String, String)>,
    failed_root: Option<String>,
    failure: Option<GcCommandError>,
    inventory_upgrade_required: bool,
}

/// Batch POSIX discovery; retain sequential read-only scans on Windows. The
/// executor returns the remaining shared stdout/stderr budget. Discovery and
/// enumeration share the same worker deadline; workers run concurrently.
async fn scan_cache_status_roots<F, Fut>(
    bases: &[String],
    windows: bool,
    deadline: tokio::time::Instant,
    mut output_budget: u64,
    mut execute: F,
) -> CacheStatusScan
where
    F: FnMut(String, tokio::time::Instant, u64) -> Fut,
    Fut: std::future::Future<
            Output = (
                std::result::Result<rch_common::CommandResult, GcCommandError>,
                u64,
            ),
        >,
{
    let mut scan = CacheStatusScan::default();
    if bases.is_empty() {
        scan.failure = Some(GcCommandError {
            message: "no usable cache scan root for this worker's platform".to_string(),
            timed_out: false,
            command_started: false,
        });
        return scan;
    }
    for (base, command) in gc_scan_commands(bases, windows, None) {
        let result = match command {
            Ok(command) => {
                let (result, remaining) = execute(command, deadline, output_budget).await;
                output_budget = remaining;
                result
            }
            Err(error) => Err(GcCommandError {
                message: error,
                timed_out: false,
                command_started: false,
            }),
        };
        let failure = match result {
            Ok(result) if result.success() => {
                scan.completed_roots.push((base.clone(), result.stdout));
                continue;
            }
            Ok(result) => {
                scan.inventory_upgrade_required = gc_inventory_upgrade_required(windows, &result);
                GcCommandError {
                    message: format!(
                        "enumeration of {base} exited {}: {}",
                        result.exit_code,
                        result.stderr.trim()
                    ),
                    timed_out: false,
                    command_started: true,
                }
            }
            Err(error) => error,
        };
        scan.failed_root = Some(base.clone());
        scan.failure = Some(failure);
        break;
    }
    scan
}

fn cache_status_worker_report(
    id: &str,
    windows: bool,
    roots: &rch_common::gc_roots::GcRootSet,
    policy: &rch_common::stale_target_reap::GcPolicy,
    now_unix: u64,
    scan: CacheStatusScan,
) -> serde_json::Value {
    use rch_common::stale_target_reap as reap;

    let reports: Vec<_> = scan
        .completed_roots
        .iter()
        .flat_map(|(base, stdout)| gc_scan_root_reports(base, stdout))
        .collect();
    let scanned_roots: Vec<_> = reports
        .iter()
        .map(|seen| {
            serde_json::json!({
                "requested": seen.requested, "resolved": seen.resolved,
                "worker_temp_base": seen.temp_base, "skipped": seen.skipped,
            })
        })
        .collect();
    // Attribute physical paths across all completed roots. A later configured
    // root may own an entry already discovered via an overlapping temp tree.
    let configured = reports
        .iter()
        .filter_map(|report| Some((report.resolved.as_deref()?, report.requested.as_deref()?)));
    let temp = reports.iter().filter_map(|report| {
        let path = report.temp_base.as_deref()?;
        Some((path, path))
    });
    let attribution: Vec<_> = configured.chain(temp).collect();
    let mut seen = std::collections::HashSet::new();
    let entries: Vec<_> = scan
        .completed_roots
        .iter()
        .flat_map(|(base, stdout)| {
            reap::parse_target_entries(stdout)
                .into_iter()
                .map(move |entry| (base, entry))
        })
        .filter(|(_, entry)| seen.insert(entry.path.clone()))
        .map(|(fallback, entry)| {
            // max_by_key keeps the last tie. Prefer the first configured
            // label over an alias or an equally specific temp path.
            let base = attribution
                .iter()
                .rev()
                .filter(|(path, _)| rch_common::gc_roots::path_is_under(&entry.path, path))
                .max_by_key(|(path, _)| path.len())
                .map_or(fallback.as_str(), |(_, label)| *label);
            // Share the GC verdict, including Windows' fail-closed ownership
            // rule. A partial inventory must never relax deletion eligibility.
            let verdict = if windows {
                reap::evaluate_windows_gc_candidate(&entry)
            } else {
                reap::evaluate_gc_candidate(&entry, now_unix, policy)
            };
            let reason = match &verdict {
                reap::GcVerdict::Collect => None,
                reap::GcVerdict::Keep(reason) => Some(reason.to_string()),
            };
            serde_json::json!({
                "path": entry.path,
                "enumeration_root": base,
                "kb": entry.kb,
                "age_secs": entry.age_secs(now_unix),
                "class": entry.class().as_str(),
                "pooled": entry.is_pooled(),
                "open_handles": entry.open_handles.as_token(),
                "live_process": entry.live_process.as_token(),
                "reapable": verdict.is_collect(),
                "kept_because": reason,
            })
        })
        .collect();
    let total_kb: u64 = entries
        .iter()
        .filter_map(|entry| entry["kb"].as_u64())
        .sum();
    let reapable_kb: u64 = entries
        .iter()
        .filter(|entry| entry["reapable"] == true)
        .filter_map(|entry| entry["kb"].as_u64())
        .sum();
    serde_json::json!({
        "id": id,
        "ok": scan.failure.is_none(),
        "partial": scan.failure.is_some() && !scan.completed_roots.is_empty(),
        "inventory_only": windows,
        "scan_bases": roots.scan_bases(),
        "scanned_roots": scanned_roots,
        "failed_root": scan.failed_root,
        "inventory_upgrade_required": scan.inventory_upgrade_required,
        "error": scan.failure.as_ref().map(ToString::to_string),
        "timed_out": scan.failure.as_ref().is_some_and(|error| error.timed_out),
        "command_started": scan.failure.as_ref().map(|error| error.command_started),
        "rejected_roots": roots.rejected.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "entries": entries,
        "total_kb": total_kb,
        "reapable_kb": reapable_kb,
    })
}

/// `rch cache status` (bead 6dj11): read-only, per-worker enumeration of
/// remote target dirs — the sweep's candidates (per-job/per-pid + legacy
/// `rch_target_*`) plus the pooled dirs, with size, idle age, and the verdict
/// `rch gc` would reach under the configured idle window.
async fn handle_cache_status(
    worker_filter: Vec<String>,
    worker_timeout: u64,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();
    // Same roots and same per-class windows `rch gc` uses: status must show the
    // verdict gc would actually reach, not a second opinion.
    let surface = reap_surface_config(&[])?;
    let idle_hours = surface.idle_hours;
    let pooled_idle_hours = surface.pooled_idle_hours;
    let workers = selected_reap_workers(&worker_filter)?;
    let bases: Vec<_> = surface
        .fleet_roots(&workers)
        .into_iter()
        .filter(|root| !root.is_worker_resolved())
        .map(|root| root.path)
        .collect();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let deadline = gc_deadline(worker_timeout)?;
    let surface_ref = &surface;
    let tasks = workers.iter().map(|worker| async move {
        let surface = surface_ref;
        let windows = transfer::WorkerPlatform::from_worker(worker).is_windows();
        let mut output_budget = GC_OUTPUT_LIMIT;
        let configured_roots = surface.roots_for(worker);
        let (roots, root_discovery) =
            discover_worker_gc_roots(worker, &configured_roots, deadline, &mut output_budget).await;
        let worker_bases = roots.scan_bases();
        let scan = scan_cache_status_roots(
            &worker_bases,
            windows,
            deadline,
            output_budget,
            |command, deadline, mut budget| async move {
                let result = run_gc_surface_command(worker, &command, deadline, &mut budget).await;
                (result, budget)
            },
        )
        .await;
        let mut report = cache_status_worker_report(
            worker.id.as_str(),
            windows,
            &roots,
            &surface.policy,
            now_unix,
            scan,
        );
        report["partial"] =
            serde_json::json!(report["partial"] == true || root_discovery["status"] == "error");
        report["root_discovery"] = root_discovery;
        report
    });
    let worker_reports = collect_gc_reports(tasks, |report| {
        print_gc_root_discovery_warning(report);
        if !ctx.is_json() && workers.len() > 1 {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr().lock(),
                "[rch cache status] {}: {} ({} completed root(s))",
                report["id"].as_str().unwrap_or("?"),
                if report["ok"] == true {
                    "complete"
                } else if report["timed_out"] == true {
                    "timed out"
                } else {
                    "failed"
                },
                report["scanned_roots"].as_array().map_or(0, Vec::len)
            );
        }
    })
    .await;
    let failed = gc_failed(&worker_reports);
    let api_error = gc_api_error("cache status", &worker_reports);

    let data = serde_json::json!({
        "remote_base": bases.first().cloned().unwrap_or_default(),
        "scan_bases": bases,
        "idle_hours": idle_hours,
        "pooled_idle_hours": pooled_idle_hours,
        "worker_timeout_secs": worker_timeout,
        "partial": worker_reports.iter().any(|report| report["ok"] != true || report["partial"] == true),
        // Issue #53: the transfer-start janitor prunes pooled stores under
        // the SAME window on the next dispatch of that project, so "pooled
        // (kept)" below is exactly as durable as it claims.
        "pooled_janitor": {
            "platform": "posix",
            "prunes_on_dispatch": pooled_idle_hours != 0,
            "idle_hours": pooled_idle_hours,
        },
        "workers": worker_reports,
    });

    if ctx.is_json() {
        if failed {
            return Err(GcFailure {
                command: "cache status",
                data,
                api_error,
                format: ctx.format(),
            }
            .into());
        }
        ctx.json(&ApiResponse::ok("cache status", &data))?;
    } else {
        println!(
            "Remote target dirs (idle window: {idle_hours}h, pooled: {}, bases: {})",
            if pooled_idle_hours == 0 {
                "never".to_string()
            } else {
                format!("{pooled_idle_hours}h")
            },
            bases.join(", ")
        );
        if pooled_idle_hours == 0 {
            println!(
                "  {}\n",
                style.muted(
                    "POSIX pooled stores are never pruned (reaper_pooled_idle_hours = 0); \
                     the transfer-start janitor skips them too"
                )
            );
        } else {
            println!(
                "  {}\n",
                style.muted(&format!(
                    "POSIX pooled stores idle > {pooled_idle_hours}h are also pruned by the \
                     transfer-start janitor on the next dispatch of their project"
                ))
            );
        }
        for report in data["workers"].as_array().into_iter().flatten() {
            let id = report["id"].as_str().unwrap_or("?");
            if report["ok"].as_bool() != Some(true) {
                println!(
                    "  {} {}: {}",
                    style.muted("✗"),
                    id,
                    report["error"].as_str().unwrap_or("unknown error")
                );
                if report["partial"] != true {
                    continue;
                }
            }
            let entries = report["entries"].as_array().cloned().unwrap_or_default();
            println!(
                "  {}{} ({} dirs, {} MB total, {} MB reapable)",
                id,
                if report["partial"] == true {
                    " — partial inventory"
                } else {
                    ""
                },
                entries.len(),
                report["total_kb"].as_u64().unwrap_or(0) / 1024,
                report["reapable_kb"].as_u64().unwrap_or(0) / 1024,
            );
            println!(
                "    bases: {}",
                report["scan_bases"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(failed_root) = report["failed_root"].as_str() {
                println!(
                    "    totals cover completed roots only; enumeration failed at {failed_root}"
                );
            }
            if gc_root_discovery_failed(report) {
                println!(
                    "    totals cover configured roots only; recorded source roots were unavailable"
                );
            }
            if report["inventory_only"] == true {
                println!(
                    "    Windows inventory only; every directory is kept until native ownership checks are available"
                );
            }
            for root in report["scanned_roots"].as_array().into_iter().flatten() {
                if let Some(reason) = root["skipped"].as_str() {
                    println!(
                        "    root {} not scanned: {reason}",
                        root["requested"].as_str().unwrap_or("?")
                    );
                }
            }
            for e in &entries {
                let verdict = if e["reapable"].as_bool() == Some(true) {
                    "REAPABLE"
                } else if e["pooled"].as_bool() == Some(true) {
                    "pooled (kept)"
                } else {
                    "active/recent (kept)"
                };
                println!(
                    "    {:>8} MB  {:>8}h idle  {}  {}",
                    e["kb"].as_u64().unwrap_or(0) / 1024,
                    e["age_secs"].as_u64().unwrap_or(0) / 3600,
                    verdict,
                    e["path"].as_str().unwrap_or("?"),
                );
                if let Some(reason) = e["kept_because"].as_str() {
                    println!("      {reason}");
                }
            }
        }
    }

    if failed {
        return Err(GcFailure {
            command: "cache status",
            data,
            api_error,
            format: ctx.format(),
        }
        .into());
    }
    Ok(())
}

/// `rch cache warm` implementation (br-4zm6u): pre-syncs project sources
/// to one or more workers via `TransferPipeline::sync_to_remote` WITHOUT
/// running a compilation step. Surfaces per-worker outcomes so an
/// operator triaging a worker outage can see exactly which workers
/// failed to warm and why.
///
/// Failure policy: a single worker failure does NOT abort the warm
/// across remaining workers — the loop continues and the final summary
/// reports `workers_succeeded` / `workers_failed`. The process exits 0
/// if at least one worker warmed; non-zero (exit 1) if all workers
/// failed. This mirrors the fail-open philosophy from AGENTS.md (other
/// workers should still be usable even if one is down).
#[cfg(unix)]
async fn handle_cache_warm(
    worker_filter: Vec<String>,
    project: Option<PathBuf>,
    ctx: &OutputContext,
) -> Result<()> {
    let style = ctx.theme();
    let rch_config = config::load_config()?;
    let topology_policy = rch_config.path_topology.to_policy();
    let project_root = match project {
        Some(p) => p,
        None => std::env::current_dir()
            .map_err(|e| anyhow::anyhow!("cannot determine project root from cwd: {e}"))?,
    };
    let project_root = resolve_cache_warm_project_root(project_root, &topology_policy)?;
    let project_id = transfer::project_id_from_path(&project_root);
    // Use the production hash entry point (`_with_dependency_roots_and_policy`)
    // — the other two variants are #[cfg(test)]-gated convenience wrappers.
    // Empty deps matches the cache-warm contract: warm only the named
    // project, no path-dep closure crawling. The configured topology
    // policy must still match the hook path or the warmed hash/path is
    // different from the first real build.
    let project_hash = transfer::compute_project_hash_with_dependency_roots_and_policy(
        &project_root,
        &[],
        &topology_policy,
    );

    let all_workers = commands::load_workers_from_config()
        .map_err(|e| anyhow::anyhow!("load workers config: {e}"))?;
    if all_workers.is_empty() {
        anyhow::bail!("no workers configured; run `rch workers init` first");
    }
    // Filter by --workers flag if supplied. A filter that names no
    // existing worker is a configuration error — fail fast so the
    // operator notices the typo instead of getting a silent no-op.
    let selected: Vec<_> = if worker_filter.is_empty() {
        all_workers
    } else {
        let filter_set: std::collections::BTreeSet<&str> =
            worker_filter.iter().map(String::as_str).collect();
        let known_ids: std::collections::BTreeSet<String> =
            all_workers.iter().map(|w| w.id.to_string()).collect();
        let missing: Vec<&str> = filter_set
            .iter()
            .copied()
            .filter(|id| !known_ids.contains(*id))
            .collect();
        if !missing.is_empty() {
            // Show the actual configured worker list (not the post-filter
            // empty set) so the operator can spot a typo or stale id.
            return Err(unknown_worker_filter_error(
                &missing,
                &ctx_worker_ids(&all_workers),
            ));
        }
        all_workers
            .into_iter()
            .filter(|w| filter_set.contains(w.id.as_str()))
            .collect()
    };

    tracing::info!(
        target: "rch::cache::warm",
        project_root = %project_root.display(),
        project_id = %project_id,
        project_hash = %project_hash,
        worker_count = selected.len(),
        "cache.warm.start",
    );

    if !ctx.is_json() {
        eprintln!(
            "{} {}",
            style.format_header("Cache warm"),
            style.muted(&format!(
                "project={} ({}/{}) workers={}",
                project_root.display(),
                project_id,
                &project_hash[..project_hash.len().min(12)],
                selected.len(),
            )),
        );
    }

    let cache_warm_started_at = std::time::Instant::now();
    let transfer_config = rch_config.transfer;
    let mut results: Vec<CacheWarmWorkerResult> = Vec::with_capacity(selected.len());
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut succeeded: usize = 0;
    let mut failed: usize = 0;

    // Validate every selected destination before the first transfer, then keep
    // each pipeline bound to that worker's exact staging namespace.
    let pipelines = selected
        .iter()
        .map(|worker| {
            cache_warm_pipeline(
                &project_root,
                &project_id,
                &project_hash,
                &transfer_config,
                worker,
                rch_config
                    .remediation
                    .pooled_target
                    .reaper_pooled_idle_hours,
            )
            .map(|pipeline| (worker, pipeline))
        })
        .collect::<Result<Vec<_>>>()?;

    for (worker, pipeline) in pipelines {
        let remote_path = pipeline.remote_path();
        let started = std::time::Instant::now();
        match pipeline.sync_to_remote(worker).await {
            Ok(sync_result) => {
                succeeded += 1;
                total_bytes += sync_result.bytes_transferred;
                total_files += u64::from(sync_result.files_transferred);
                tracing::info!(
                    target: "rch::cache::warm",
                    worker = %worker.id,
                    remote_path = %remote_path,
                    bytes = sync_result.bytes_transferred,
                    files = sync_result.files_transferred,
                    duration_ms = sync_result.duration_ms,
                    "cache.warm.worker.ok",
                );
                if !ctx.is_json() {
                    eprintln!(
                        "  {} {} → {}: {} bytes, {} files, {}ms",
                        style.format_success("✓"),
                        style.highlight(worker.id.as_str()),
                        style.muted(&remote_path),
                        sync_result.bytes_transferred,
                        sync_result.files_transferred,
                        sync_result.duration_ms,
                    );
                }
                results.push(CacheWarmWorkerResult {
                    worker_id: worker.id.to_string(),
                    remote_path,
                    success: true,
                    bytes_transferred: sync_result.bytes_transferred,
                    files_transferred: u64::from(sync_result.files_transferred),
                    duration_ms: sync_result.duration_ms,
                    error: None,
                });
            }
            Err(err) => {
                failed += 1;
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let error_msg = err.to_string();
                tracing::warn!(
                    target: "rch::cache::warm",
                    worker = %worker.id,
                    remote_path = %remote_path,
                    error = %error_msg,
                    duration_ms,
                    "cache.warm.worker.failed",
                );
                if !ctx.is_json() {
                    eprintln!(
                        "  {} {} → {}: {}",
                        style.format_error("✗"),
                        style.highlight(worker.id.as_str()),
                        style.muted(&remote_path),
                        style.error(&error_msg),
                    );
                }
                results.push(CacheWarmWorkerResult {
                    worker_id: worker.id.to_string(),
                    remote_path,
                    success: false,
                    bytes_transferred: 0,
                    files_transferred: 0,
                    duration_ms,
                    error: Some(error_msg),
                });
            }
        }
    }

    let total_duration_ms =
        u64::try_from(cache_warm_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let response = CacheWarmResponse {
        project_root: project_root.display().to_string(),
        project_id: project_id.clone(),
        project_hash: project_hash.clone(),
        workers_total: selected.len(),
        workers_succeeded: succeeded,
        workers_failed: failed,
        bytes_transferred: total_bytes,
        files_transferred: total_files,
        duration_ms: total_duration_ms,
        workers: results,
    };

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("cache.warm", &response))?;
    } else {
        eprintln!();
        eprintln!(
            "{} {}/{} workers warmed, {} bytes, {} files, {}ms total",
            style.format_header("Summary"),
            style.highlight(&succeeded.to_string()),
            style.highlight(&selected.len().to_string()),
            style.highlight(&total_bytes.to_string()),
            style.highlight(&total_files.to_string()),
            style.highlight(&total_duration_ms.to_string()),
        );
    }

    tracing::info!(
        target: "rch::cache::warm",
        workers_succeeded = succeeded,
        workers_failed = failed,
        bytes = total_bytes,
        files = total_files,
        duration_ms = total_duration_ms,
        "cache.warm.complete",
    );

    // Exit policy: at least one worker warmed → 0; all failed → 1.
    // This is friendlier than "any failure = non-zero" because in a
    // multi-worker fleet, a single offline worker shouldn't break a
    // pre-session warm step.
    if succeeded == 0 && failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// Non-Unix clients have no SSH transport and no transfer pipeline; warming
/// remote caches is refused instead of silently doing nothing (bd-86oa1).
#[cfg(not(unix))]
async fn handle_cache_warm(
    _worker_filter: Vec<String>,
    _project: Option<PathBuf>,
    _ctx: &OutputContext,
) -> Result<()> {
    anyhow::bail!("cache warm requires the Unix SSH transport")
}
/// Format a `WorkerConfig` slice's IDs for error messages.
fn ctx_worker_ids(workers: &[rch_common::WorkerConfig]) -> String {
    if workers.is_empty() {
        return "(none)".to_string();
    }
    workers
        .iter()
        .map(|w| w.id.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

async fn handle_hook(action: HookAction, ctx: &OutputContext) -> Result<()> {
    match action {
        HookAction::Install { dry_run } => {
            commands::hook_install(ctx, dry_run)?;
        }
        HookAction::Uninstall { yes } => {
            commands::hook_uninstall(yes, ctx)?;
        }
        HookAction::Test => {
            commands::hook_test(ctx).await?;
        }
        HookAction::Status => {
            commands::hook_status(ctx)?;
        }
    }
    Ok(())
}

fn handle_shim(action: ShimAction, ctx: &OutputContext) -> Result<()> {
    match action {
        ShimAction::Install {
            allow_local_fallback,
            no_toolchains,
        } => commands::shim_install(!allow_local_fallback, !no_toolchains, ctx),
        ShimAction::Status => commands::shim_status(ctx),
        ShimAction::Uninstall => commands::shim_uninstall(ctx),
    }
}

async fn handle_agents(action: AgentsAction, ctx: &OutputContext) -> Result<()> {
    match action {
        AgentsAction::List { all } => {
            commands::agents_list(all, ctx)?;
        }
        AgentsAction::Status { agent, verify } => {
            commands::agents_status(agent, verify, ctx).await?;
        }
        AgentsAction::InstallHook { agent, dry_run } => {
            commands::agents_install_hook(&agent, dry_run, ctx)?;
        }
        AgentsAction::UninstallHook { agent, dry_run } => {
            commands::agents_uninstall_hook(&agent, dry_run, ctx)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_doctor(
    fix: bool,
    dry_run: bool,
    reliability: bool,
    check_schemas: bool,
    strict: bool,
    lenient: bool,
    scope: String,
    watch: bool,
    watch_interval: u64,
    transitions_only: bool,
    watch_snapshot: Option<PathBuf>,
    runbook: Option<String>,
    runbook_list: bool,
    ctx: &OutputContext,
) -> Result<()> {
    use crate::doctor::{DoctorOptions, ReliabilityScopeSet};
    // Runbook flags short-circuit before any probe gating — they're
    // pure renderers over the static runbook registry (br-62u24.20).
    // The clap conflicts_with_all already rejects --runbook + --fix/
    // --watch combinations; this branch only fires when the operator
    // asked for documentation, not diagnostics.
    if runbook_list {
        return handle_runbook_list(ctx);
    }
    if let Some(code) = runbook {
        return handle_runbook_render(&code, ctx);
    }
    // Parse the scope arg (clap default = "all"). Invalid values produce
    // a clear error via FromStr that's surfaced to the user.
    let scope: ReliabilityScopeSet = scope
        .parse()
        .map_err(|e: String| anyhow::anyhow!("invalid --scope value: {e}"))?;
    // Clamp watch interval at the CLI boundary. clap can't express an
    // inclusive range constraint cleanly for u64, so we do it here so a
    // pathological `--watch-interval=0` (busy loop) or `--watch-interval=
    // 86400` (essentially-disabled) is gently corrected with a warning
    // instead of failing or hanging.
    let watch_interval_secs = if watch {
        if watch_interval == 0 {
            tracing::warn!(
                target: "rch::doctor::watch",
                requested = watch_interval,
                clamped_to = 1u64,
                "watch interval 0 would busy-loop; clamping to 1 second"
            );
            1
        } else if watch_interval > 3600 {
            tracing::warn!(
                target: "rch::doctor::watch",
                requested = watch_interval,
                clamped_to = 3600u64,
                "watch interval > 3600 is pathological; clamping to 1 hour"
            );
            3600
        } else {
            watch_interval
        }
    } else {
        // Not in watch mode: the field is ignored at runtime.
        watch_interval
    };
    let options = DoctorOptions {
        fix,
        dry_run,
        reliability,
        check_schemas,
        verbose: ctx.is_verbose(),
        strict,
        lenient,
        scope,
        watch,
        watch_interval_secs,
        transitions_only,
        watch_snapshot,
    };
    crate::doctor::run_doctor(ctx, options).await
}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct RunbookReport {
    code: String,
    name: String,
    category: String,
    markdown: String,
}

/// `rch doctor --runbook <code>` — render the authored runbook for the
/// given RCH-Rnnn code as Markdown on stdout. Pastes cleanly into
/// PagerDuty / Slack / wiki pages. br-62u24.20.
fn handle_runbook_render(code_str: &str, ctx: &OutputContext) -> Result<()> {
    let code = rch_common::ReliabilityReasonCode::from_code_str(code_str).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown reliability reason code: {code_str:?} \
             (try `rch doctor --runbook-list` for the list of authored codes)"
        )
    })?;
    let entry = code.runbook().ok_or_else(|| {
        anyhow::anyhow!(
            "no authored runbook for {code_str} ({}); this is typically a \
             Pass/Info state code that doesn't need an incident runbook. \
             Try `rch doctor --runbook-list` for the authored set.",
            code.name()
        )
    })?;
    let markdown = render_runbook_markdown(code, &entry);
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "doctor runbook",
            RunbookReport {
                code: code.code().to_string(),
                name: code.name().to_string(),
                category: code.category().as_str().to_string(),
                markdown,
            },
        ))?;
    } else {
        write_stdout_line(&markdown)?;
    }
    tracing::info!(
        target: "rch::doctor::runbook",
        code = code.code(),
        name = code.name(),
        "doctor.runbook.rendered",
    );
    Ok(())
}

/// `rch doctor --runbook-list` — enumerate every code that has an
/// authored runbook entry. One line per code on stdout (machine-friendly).
/// br-62u24.20.
fn handle_runbook_list(ctx: &OutputContext) -> Result<()> {
    let codes = rch_common::ReliabilityReasonCode::authored_runbook_codes();
    if ctx.is_json() {
        let entries: Vec<_> = codes
            .iter()
            .map(|c| {
                serde_json::json!({
                    "code": c.code(),
                    "name": c.name(),
                    "category": c.category().as_str(),
                })
            })
            .collect();
        ctx.json(&rch_common::ApiResponse::ok(
            "doctor.runbook.list",
            serde_json::json!({
                "codes": entries,
                "count": entries.len(),
            }),
        ))?;
    } else {
        for c in &codes {
            // Compact two-column layout. Stable enough to grep.
            println!("{}  {}  ({})", c.code(), c.name(), c.category().as_str());
        }
        eprintln!();
        eprintln!("{} authored runbook(s)", codes.len());
    }
    tracing::info!(
        target: "rch::doctor::runbook",
        count = codes.len(),
        "doctor.runbook.listed",
    );
    Ok(())
}

/// Render a `RunbookEntry` as the Markdown form documented in
/// br-62u24.20: title, at-a-glance, symptoms, diagnosis, remediation,
/// verification, escalation, references, auto-footer. Pure function —
/// trivially unit-testable without spinning up the doctor or daemon.
fn render_runbook_markdown(
    code: rch_common::ReliabilityReasonCode,
    entry: &rch_common::RunbookEntry,
) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(2048);
    // Title
    let _ = writeln!(s, "# {} — {}", code.code(), code.name());
    // At-a-glance — three short lines so an on-call SRE can decide
    // urgency in 5 seconds.
    let _ = writeln!(s);
    let _ = writeln!(s, "**Category:** `{}`  ", code.category().as_str());
    let _ = writeln!(
        s,
        "**Requires restart:** `{}`  ",
        if code.requires_restart() { "yes" } else { "no" }
    );
    let hint = code.remediation_hint();
    if !hint.is_empty() {
        let _ = writeln!(s, "**Quick hint:** {hint}");
    }
    let _ = writeln!(s);

    // Symptoms
    let _ = writeln!(s, "## Symptoms");
    let _ = writeln!(s);
    for sym in entry.symptoms {
        let _ = writeln!(s, "- {sym}");
    }
    let _ = writeln!(s);

    // Diagnosis
    let _ = writeln!(s, "## Diagnosis");
    let _ = writeln!(s);
    let _ = writeln!(s, "Run these read-only commands to confirm the cause:");
    let _ = writeln!(s);
    let _ = writeln!(s, "```bash");
    for step in entry.diagnosis_steps {
        let _ = writeln!(s, "{step}");
    }
    let _ = writeln!(s, "```");
    let _ = writeln!(s);

    // Remediation
    let _ = writeln!(s, "## Remediation");
    let _ = writeln!(s);
    let _ = writeln!(s, "```bash");
    for step in entry.remediation_steps {
        let _ = writeln!(s, "{step}");
    }
    let _ = writeln!(s, "```");
    let _ = writeln!(s);

    // Verification
    let _ = writeln!(s, "## Verification");
    let _ = writeln!(s);
    let _ = writeln!(s, "After remediation, confirm the issue resolved with:");
    let _ = writeln!(s);
    let _ = writeln!(s, "```bash");
    let _ = writeln!(s, "{}", entry.verification_command);
    let _ = writeln!(s, "```");
    let _ = writeln!(s);

    // Escalation
    let _ = writeln!(s, "## Escalation");
    let _ = writeln!(s);
    if let Some(esc) = entry.escalation {
        let _ = writeln!(s, "{esc}");
    } else {
        let _ = writeln!(
            s,
            "If the steps above don't resolve the issue, capture full diagnostic output:"
        );
        let _ = writeln!(s);
        let _ = writeln!(s, "```bash");
        let _ = writeln!(s, "rch doctor --reliability --json > /tmp/rch-diag.json");
        let _ = writeln!(s, "```");
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "Then open an issue at https://github.com/Dicklesworthstone/remote_compilation_helper/issues \
             with the JSON attached."
        );
    }
    let _ = writeln!(s);

    // References
    if !entry.references.is_empty() {
        let _ = writeln!(s, "## References");
        let _ = writeln!(s);
        for r in entry.references {
            let _ = writeln!(s, "- {r}");
        }
        let _ = writeln!(s);
    }

    // Auto-footer
    let _ = writeln!(
        s,
        "---\n*Authored {} · Generated by `rch doctor --runbook {}` · {}*",
        entry.authored_at,
        code.code(),
        concat!("rch ", env!("CARGO_PKG_VERSION")),
    );
    s
}

#[allow(clippy::too_many_arguments)]
async fn handle_update(
    ctx: &OutputContext,
    check_only: bool,
    version: Option<String>,
    channel: String,
    fleet: bool,
    do_rollback: bool,
    verify_only: bool,
    yes: bool,
    dry_run: bool,
    skip_verify: bool,
    no_restart: bool,
    drain_timeout: u64,
    show_changelog: bool,
) -> Result<()> {
    let channel = channel
        .parse::<update::Channel>()
        .map_err(|e| anyhow::anyhow!(e))?;

    update::run_update(
        ctx,
        check_only,
        version,
        channel,
        fleet,
        do_rollback,
        verify_only,
        dry_run,
        yes,
        skip_verify,
        no_restart,
        drain_timeout,
        show_changelog,
    )
    .await
}

/// Handle `rch error <sub>` subcommands. Operator-facing code lookup
/// surface — pastes a code from a log line, get description +
/// remediation. Bridges the two namespaces (RCH-Ennn errors,
/// RCH-Rnnn reliability) into one uniform interface.
fn handle_error_explain(sub: ErrorSubcommand, ctx: &OutputContext) -> Result<()> {
    use rch_common::api::ApiError;
    use rch_common::errors::{
        is_known_category, known_categories, list_all, list_by_category, lookup, render_human,
    };
    use rch_common::{ApiResponse, ErrorCode};

    match sub {
        ErrorSubcommand::Explain { code, json } => {
            let trimmed = code.trim();
            match lookup(trimmed) {
                Some(explanation) => {
                    if json || ctx.is_json() {
                        let response = ApiResponse::ok("error.explain", &explanation);
                        if json {
                            ctx.json_force(&response)?;
                        } else {
                            ctx.json(&response)?;
                        }
                    } else {
                        print!("{}", render_human(&explanation));
                    }
                    Ok(())
                }
                None => {
                    if json || ctx.is_json() {
                        let response: ApiResponse<()> = ApiResponse::err(
                            "error.explain",
                            ApiError::new(
                                ErrorCode::ConfigValidationError,
                                format!("Unknown code {trimmed:?}"),
                            )
                            .with_remediation(["Run `rch error list` to see all known codes."]),
                        );
                        if json {
                            ctx.json_force(&response)?;
                        } else {
                            ctx.json(&response)?;
                        }
                    }
                    eprintln!(
                        "Unknown code {trimmed:?}. Try `rch error list` to see all known codes."
                    );
                    std::process::exit(2);
                }
            }
        }
        ErrorSubcommand::List { category, json } => {
            let requested_category = category.as_deref().map(str::trim).filter(|c| !c.is_empty());
            let entries = match requested_category {
                Some(c) => {
                    let entries = list_by_category(c);
                    if entries.is_empty() && !is_known_category(c) {
                        let known = known_categories();
                        let known_display = known.join(", ");
                        if json || ctx.is_json() {
                            let response: ApiResponse<()> = ApiResponse::err(
                                "error.list",
                                ApiError::new(
                                    ErrorCode::ConfigValidationError,
                                    format!("Unknown error category {c:?}"),
                                )
                                .with_context("category", c)
                                .with_context("known_categories", known_display.as_str())
                                .with_remediation([format!("Use one of: {known_display}")]),
                            );
                            if json {
                                ctx.json_force(&response)?;
                            } else {
                                ctx.json(&response)?;
                            }
                        }
                        eprintln!("Unknown error category {c:?}. Use one of: {known_display}.");
                        std::process::exit(2);
                    }
                    entries
                }
                _ => list_all(),
            };
            if json || ctx.is_json() {
                #[derive(serde::Serialize)]
                struct ListPayload {
                    count: usize,
                    codes: Vec<rch_common::CodeExplanation>,
                }
                let payload = ListPayload {
                    count: entries.len(),
                    codes: entries,
                };
                let response = ApiResponse::ok("error.list", &payload);
                if json {
                    ctx.json_force(&response)?;
                } else {
                    ctx.json(&response)?;
                }
            } else {
                println!("{} known code(s):", entries.len());
                for e in &entries {
                    println!(
                        "  {} [{}] {} — {}",
                        e.code, e.category, e.name, e.description
                    );
                }
            }
            Ok(())
        }
    }
}

/// Handle completions subcommands
fn handle_completions(action: CompletionsAction, ctx: &OutputContext) -> Result<()> {
    match action {
        CompletionsAction::Generate { shell } => {
            use std::io::Write;

            // The generator expects an infallible writer. Buffer the script
            // first so a failed stdout write cannot panic inside clap.
            let script = completions::generate_completion_script(shell);
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(script.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(ui::context::OutputError::Delivery)?;
            Ok(())
        }
        CompletionsAction::Install { shell, dry_run } => {
            let shell = shell
                .or_else(completions::detect_current_shell)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Could not detect current shell. Please specify a shell explicitly:\n\
                     rch completions install bash\n\
                     rch completions install zsh\n\
                     rch completions install fish"
                    )
                })?;
            completions::install_completions(shell, ctx, dry_run)?;
            Ok(())
        }
        CompletionsAction::Uninstall { shell, dry_run } => {
            completions::uninstall_completions(shell, ctx, dry_run)?;
            Ok(())
        }
        CompletionsAction::Status => {
            completions::show_status(ctx)?;
            Ok(())
        }
    }
}

/// Handle fleet subcommands
async fn handle_fleet(action: FleetAction, ctx: &OutputContext) -> Result<()> {
    match action {
        FleetAction::Deploy {
            worker,
            parallel,
            canary,
            canary_wait,
            no_toolchain,
            force,
            verify,
            drain_first,
            drain_timeout,
            dry_run,
            resume,
            version,
            audit_log,
            yes,
        } => {
            fleet::deploy(
                ctx,
                worker,
                parallel,
                canary,
                canary_wait,
                no_toolchain,
                force,
                verify,
                drain_first,
                drain_timeout,
                dry_run,
                resume,
                version,
                audit_log,
                yes,
            )
            .await
        }
        FleetAction::Rollback {
            worker,
            to_version,
            parallel,
            verify,
            dry_run,
            yes,
        } => fleet::rollback(ctx, worker, to_version, parallel, verify, dry_run, yes).await,
        FleetAction::Status { worker, watch } => fleet::status(ctx, worker, watch).await,
        FleetAction::Verify { worker } => fleet::verify(ctx, worker).await,
        FleetAction::Drain {
            worker,
            all,
            timeout,
            yes,
        } => fleet::drain(ctx, worker, all, timeout, yes).await,
        FleetAction::History { limit, worker } => fleet::history(ctx, limit, worker).await,
        FleetAction::Doctor {
            reliability,
            scope,
            fix,
            fleet_confirm,
            continue_on_failure,
            workers,
            worker_timeout,
        } => {
            // `--reliability` is the only mode today; require it explicitly so
            // the flag space stays open for future fleet doctor modes.
            if !reliability {
                ctx.error("`rch fleet doctor` currently requires --reliability");
                anyhow::bail!("fleet doctor requires --reliability");
            }
            let scope = if scope.is_empty() {
                vec!["all".to_string()]
            } else {
                scope
            };
            fleet::doctor::run(
                ctx,
                fleet::doctor::FleetDoctorOptions {
                    scope,
                    fix,
                    fleet_confirm,
                    continue_on_failure,
                    workers,
                    worker_timeout_secs: worker_timeout,
                },
            )
            .await
        }
    }
}

/// `rch web`: open (or print) the fleet dashboard.
///
/// The dashboard is the encrypted static console under `dashboard/`, deployed
/// as a static site (see `dashboard/README.md`); `rch web` used to spawn the
/// retired `web/` Next.js dev server from a source checkout, which no
/// installed `rch` could ever find. Now it resolves the URL and opens it.
fn handle_web(url: Option<String>, no_open: bool, ctx: &OutputContext) -> Result<()> {
    let url = resolve_dashboard_url(url)?;
    let api = dashboard_agent_endpoint(&url)?;

    // A launch failure must precede the success document, otherwise the
    // top-level error handler would append a second document to stdout.
    if !no_open {
        open_browser(&url)?;
    }
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "web",
            serde_json::json!({
                "url": url,
                "agent_endpoint": api,
                "opened": !no_open,
            }),
        ))?;
    } else {
        ctx.info(&format!("Fleet dashboard: {url}"));
        ctx.info(&format!("Agent endpoint:  {api}   (help needs no key)"));
    }
    Ok(())
}

/// `--url`, then `RCH_DASHBOARD_URL`, then `[dashboard] url` in config.toml.
fn resolve_dashboard_url(flag: Option<String>) -> Result<String> {
    // A higher-priority URL needs no configuration read or default creation.
    // Validate it through the same precedence rule, including invalid values.
    if flag.as_deref().is_some_and(|url| !url.trim().is_empty()) {
        return resolve_dashboard_url_from(flag, None, None);
    }
    let environment = std::env::var("RCH_DASHBOARD_URL").ok();
    if environment
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty())
    {
        return resolve_dashboard_url_from(flag, environment, None);
    }
    resolve_dashboard_url_from(
        flag,
        environment,
        config::load_config().ok().and_then(|c| c.dashboard.url),
    )
}

/// The pure precedence rule behind `resolve_dashboard_url`, with every source
/// injected so tests never depend on this machine's environment or config.
/// A blank value at any level means "not set here", not "set to nothing".
fn resolve_dashboard_url_from(
    flag: Option<String>,
    env: Option<String>,
    configured: Option<String>,
) -> Result<String> {
    let present = |s: Option<String>| s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let candidate = present(flag)
        .or_else(|| present(env))
        .or_else(|| present(configured));
    match candidate {
        Some(u) if u.starts_with("http://") || u.starts_with("https://") => Ok(u),
        Some(u) => Err(error::WebError::InvalidDashboardUrl { url: u }.into()),
        None => Err(error::WebError::NoDashboardUrl.into()),
    }
}

/// Append the agent API to the dashboard path, replacing its UI query/fragment.
/// String concatenation would otherwise place the suffix inside those fields.
fn dashboard_agent_endpoint(url: &str) -> Result<String> {
    let mut endpoint =
        reqwest::Url::parse(url).map_err(|_| error::WebError::InvalidDashboardUrl {
            url: url.to_owned(),
        })?;
    if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
        return Err(error::WebError::InvalidDashboardUrl {
            url: url.to_owned(),
        }
        .into());
    }
    let path = format!("{}/api/fleet", endpoint.path().trim_end_matches('/'));
    endpoint.set_path(&path);
    endpoint.set_query(Some("view=help"));
    endpoint.set_fragment(None);
    Ok(endpoint.to_string())
}

/// Open a URL in the default browser
fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use anyhow::Context as _;
        // Preserve the existing fallback order, but never acknowledge a launch
        // if every real executable failed to start.
        let mut last_error = match std::process::Command::new("xdg-open").arg(url).spawn() {
            Ok(_) => return Ok(()),
            Err(error) => error,
        };
        for browser in &["firefox", "chromium", "chromium-browser", "google-chrome"] {
            match std::process::Command::new(browser).arg(url).spawn() {
                Ok(_) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
        Err(last_error).context("Could not start a dashboard browser launcher")
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(&["/C", "start", "", url])
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        anyhow::bail!("Opening the dashboard browser is unsupported on this platform")
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    /// The `rch` command lines that a message or guide shows: after an opening
    /// quote, a shell operator or an assignment, or at the start of a line.
    fn shown_commands(text: &str) -> Vec<String> {
        let start = regex::Regex::new(
            r#"(?:^|\n|[`'"]|[;|&(]\s*|\bdo |\$ |\b[A-Z][A-Z_]*=\S* )[ \t]*rch (\S)"#,
        )
        .unwrap();
        let placeholder = regex::Regex::new(r"<[^<>\n]+>|\$\{?\w+\}?").unwrap();
        let text: Vec<&str> = (text.lines())
            .filter(|line| line.contains("rch "))
            .collect();
        let text = text.join("\n");
        let text = placeholder
            .replace_all(&text, "X")
            .replace(" 2>", " >")
            .replace("\\\"", "\"");
        let mut commands = Vec::new();
        let mut from = 0;
        while let Some(found) = start.captures_at(&text, from) {
            let opening = found[0].chars().next();
            let at = found.get(1).unwrap().start();
            from = at;
            let mut quote = None;
            let mut end = text.len();
            for (offset, c) in text[at..].char_indices() {
                if c == '\n' || (Some(c) == opening && "`'\"".contains(c)) {
                    end = at + offset;
                    break;
                }
                match quote {
                    Some((open, _)) if open == c => quote = None,
                    Some(_) => {}
                    None if c == '\'' || c == '"' => quote = Some((c, at + offset)),
                    None if "|&;<>()`#".contains(c) => {
                        end = at + offset;
                        break;
                    }
                    None => {}
                }
            }
            // An unpaired quote ends the text around the command.
            let end = quote.map_or(end, |(_, opened)| opened);
            commands.push(text[at..end].to_string());
        }
        commands
    }

    /// Why the CLI does not take a command that a text shows, if so. Arguments
    /// may be missing or placeholders; a list such as `rch config get/set` and
    /// a sentence such as "rch needs rsync" are no commands.
    fn unknown_to_the_cli(cli: &mut clap::Command, command: &str) -> Option<String> {
        use clap::error::{ContextKind, ContextValue, ErrorKind};
        // The words that follow "rch" where a message begins with it.
        const SENTENCES: &[&str] = &[
            "binary",
            "commands",
            "disabled",
            "drives",
            "needs",
            "prefers",
            "toolchain",
            "will",
        ];
        let words = shell_words::split(command).ok()?;
        if SENTENCES.contains(&words.first()?.as_str()) {
            return None;
        }
        let words = (words.iter())
            .filter(|word| !word.starts_with('[') || word.starts_with("[-"))
            .map(|word| word.replace(['[', ']', '…'], "").replace("...", ""))
            .filter(|word| !word.is_empty());
        let line = std::iter::once("rch".to_string()).chain(words);
        let error = cli.try_get_matches_from_mut(line).err()?;
        let named = |kind| match error.get(kind) {
            Some(ContextValue::String(name)) => name.clone(),
            _ => String::new(),
        };
        let wrong = match error.kind() {
            ErrorKind::InvalidSubcommand => named(ContextKind::InvalidSubcommand)
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-'),
            ErrorKind::UnknownArgument => named(ContextKind::InvalidArg).starts_with('-'),
            _ => false,
        };
        wrong.then(|| error.to_string().lines().next().unwrap().to_string())
    }

    /// bd-2uap9: an agent follows the commands that messages, runbooks and
    /// guides show. Each must exist, with the flags it is shown with.
    #[test]
    fn every_command_shown_to_a_user_exists() {
        let _guard = test_guard!();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = root.parent().unwrap();
        let files = |patterns: &[String]| -> Vec<(String, String)> {
            (patterns.iter())
                .flat_map(|pattern| glob::glob(root.join(pattern).to_str().unwrap()).unwrap())
                .map(|path| {
                    let path = path.unwrap();
                    let text = std::fs::read_to_string(&path).unwrap();
                    let place = path.strip_prefix(root).unwrap().display().to_string();
                    (place, text.replace("\\\n", " "))
                })
                .collect()
        };
        let mut wrong = Vec::new();
        let mut checked = 0;
        let mut cli = Cli::command();
        let mut known = std::collections::HashMap::new();
        let mut check = |place: &str, text: &str| {
            for command in shown_commands(text) {
                checked += 1;
                let error = (known.entry(command.clone()))
                    .or_insert_with(|| unknown_to_the_cli(&mut cli, &command));
                if let Some(error) = error {
                    wrong.push(format!("{place}: rch {command}\n    {error}"));
                }
            }
        };
        // Not the changelog and the plans: they tell what was or might be.
        let guides = ["README.md", "AGENTS.md", "docs/*.md", "docs/*/*.md"].map(String::from);
        for (place, text) in files(&guides) {
            // In code blocks every line counts, in prose only code spans. A
            // line marked UNSUPPORTED names commands that do not exist.
            let lines = text.lines().filter(|line| !line.contains("UNSUPPORTED"));
            let text = lines.collect::<Vec<_>>().join("\n");
            let mut shown = String::new();
            for (index, part) in text.split("```").enumerate() {
                if index % 2 == 1 {
                    shown.push_str(part);
                } else {
                    for span in part.split('`').skip(1).step_by(2) {
                        shown.push_str(&format!("\n{}\n", span.replace('\n', " ")));
                    }
                }
            }
            check(&place, &shown);
        }
        let sources = ["rch", "rch-common", "rchd", "rch-hook", "rch-wkr"]
            .map(|package| format!("{package}/src/**/*.rs"));
        for (place, text) in files(&sources) {
            if place.ends_with("tests.rs") {
                continue;
            }
            let product = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            let code: Vec<&str> = (product.lines())
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect();
            check(&place, &code.join("\n"));
        }
        println!("{checked} commands checked");
        assert!(
            wrong.is_empty(),
            "{} of {checked} commands do not exist:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// Keep the numeric contract and distinguish program exits from RCH diagnostics.
    #[test]
    fn capability_exit_codes_are_the_codes_rch_exits_with() {
        let codes: Vec<i32> = exit_code_capabilities().iter().map(|c| c.code).collect();
        assert_eq!(
            codes,
            vec![
                0,
                1,
                2,
                hook::EXIT_TEST_FAILURES,
                hook::EXIT_ARTIFACT_TRANSFER_FAILED,
                hook::EXIT_REMOTE_REQUIRED_REFUSED,
                hook::EXIT_RESOURCE_REFUSED
            ]
        );
        assert_eq!(codes[3..], [101, 102, 103, 120]);
        let artifacts = exit_code_capabilities()
            .into_iter()
            .find(|c| c.code == hook::EXIT_ARTIFACT_TRANSFER_FAILED)
            .expect("102 is listed");
        assert!(artifacts.meaning.contains("RCH-E309"));
        for (code, required) in [
            (
                102,
                &[
                    "collection_error",
                    "payload_exit_code",
                    "pending delivery",
                    "jobs recover",
                ][..],
            ),
            (
                103,
                &[
                    "transient prelaunch",
                    "every attempt",
                    "released",
                    "policy",
                    "budget",
                ],
            ),
            (
                120,
                &["RCH-E330 alone", "prelaunch checks", "zero disk growth"],
            ),
        ] {
            let entry = exit_code_capabilities()
                .into_iter()
                .find(|c| c.code == code)
                .unwrap();
            assert!(entry.meaning.contains(&format!("program returned {code}")));
            assert!(!entry.meaning.contains("nothing ran"));
            let action = entry.agent_action;
            assert!(action.starts_with("Check outcome. Keep a completed result."));
            assert!(!action.contains("Re-run") && !action.contains("locally"));
            for term in required {
                assert!(action.contains(*term), "{code} missing {term}: {action}");
            }
        }
    }

    #[test]
    fn delivered_load_failure_keeps_typed_identity_without_message_matching() {
        let error = anyhow::Error::new(LoadStormReportFailure { held: 2, total: 5 })
            .context("load caller context");
        assert!(load_storm_report_delivered(&error));
        assert!(!output_delivery_failed(&error));
        assert!(format!("{error:#}").contains("storm-control invariants failed: 2/5 held"));

        #[derive(Debug, thiserror::Error)]
        #[error("load report caller")]
        struct CallerFailure(#[source] LoadStormReportFailure);

        let wrapped =
            anyhow::Error::new(CallerFailure(LoadStormReportFailure { held: 1, total: 5 }));
        assert!(load_storm_report_delivered(&wrapped));
        assert!(!output_delivery_failed(&wrapped));

        let unrelated = anyhow::anyhow!("storm-control invariants failed: 2/5 held");
        assert!(!load_storm_report_delivered(&unrelated));
    }

    #[cfg(unix)]
    #[test]
    fn output_delivery_classification_retains_real_error_identity_through_context() {
        use std::collections::BTreeMap;
        use std::os::unix::net::UnixStream;

        let (socket, peer) = UnixStream::pair().unwrap();
        socket
            .set_write_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        // EPIPE even if a sibling test's fork still holds `peer`.
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        drop(peer);
        let ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(ui::context::OutputMode::Json),
                color: ui::context::ColorChoice::Never,
                ..Default::default()
            },
            ui::OutputWriter::new(socket, false),
            ui::OutputWriter::stderr(),
        );
        let failure = ctx
            .json(&serde_json::json!({"status": "observed"}))
            .unwrap_err();
        let error = anyhow::Error::new(failure).context("outer caller context");
        assert!(output_delivery_failed(&error));
        assert!(format!("{error:#}").contains("structured output could not be delivered"));

        let invalid = BTreeMap::from([(vec![1_u8, 2], "unsupported key")]);
        let failure = ctx.json(&invalid).unwrap_err();
        assert!(matches!(&failure, ui::context::OutputError::Encoding(_)));
        let error = anyhow::Error::new(failure).context("encoding caller context");
        assert!(!output_delivery_failed(&error));

        let retained = tempfile::tempdir().unwrap().keep();
        let absent = retained.join("missing-input.json");
        let failure = std::fs::File::open(&absent).unwrap_err();
        assert_eq!(failure.kind(), std::io::ErrorKind::NotFound);
        let error = anyhow::Error::new(failure).context("input file context");
        assert!(!output_delivery_failed(&error));
        assert!(!absent.exists());
    }

    #[test]
    fn discovery_request_respects_trailing_command_boundaries() {
        for command in ["exec", "admit", "diagnose"] {
            for flag in ["--help-json", "--capabilities"] {
                for separator in [false, true] {
                    let mut args = vec!["rch", "--color", "auto", command];
                    if separator {
                        args.push("--");
                    }
                    args.extend(["cargo", "test", "--", flag, "-j", "--format", "toon"]);
                    let raw: Vec<_> = args.iter().map(OsString::from).collect();
                    assert_eq!(discovery_request(&raw), None, "{args:?}");
                    let cli = Cli::try_parse_from(&args).unwrap();
                    assert!(!cli.json && !cli.capabilities && !cli.help_json);
                    assert_eq!(cli.format, std::env::var("RCH_OUTPUT_FORMAT").ok());
                    let payload = match cli.command.unwrap() {
                        Commands::Exec { command, .. }
                        | Commands::Admit { command, .. }
                        | Commands::Diagnose { command, .. } => command,
                        _ => panic!("unexpected command in {args:?}"),
                    };
                    assert_eq!(
                        payload,
                        ["cargo", "test", "--", flag, "-j", "--format", "toon"]
                    );
                }
            }
        }
    }

    #[test]
    fn discovery_request_handles_incomplete_and_nested_paths() {
        let request =
            |args: &[&str]| discovery_request(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(
            request(&["rch", "--color", "auto", "exec", "--help-json"]),
            Some(Discovery::Help(vec!["exec".into()]))
        );
        assert_eq!(
            request(&["rch", "workers", "list", "--help-json"]),
            Some(Discovery::Help(vec!["workers".into(), "list".into()]))
        );
        assert_eq!(
            request(&["rch", "--help-json", "workers/list"]),
            Some(Discovery::Help(vec!["workers/list".into()]))
        );
        assert_eq!(
            request(&["rch", "-q", "--capabilities"]),
            Some(Discovery::Capabilities)
        );
        assert_eq!(request(&["rch", "exec", "--", "--help-json"]), None);
        assert_eq!(
            request(&["rch", "exec", "--worker=--capabilities", "cargo", "check"]),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn discovery_request_does_not_hide_invalid_workload_bytes() {
        use std::os::unix::ffi::OsStringExt;

        let mut args =
            ["rch", "exec", "printf", "placeholder", "--capabilities"].map(OsString::from);
        args[3] = OsString::from_vec(vec![0xff]);
        assert_eq!(discovery_request(&args), None);
        assert!(Cli::try_parse_from(args).is_err());
    }

    #[test]
    fn reliability_metrics_leave_hook_and_nonreporting_modes_uninstrumented() {
        for args in [
            vec!["rch"],
            vec!["rch", "status"],
            vec!["rch", "doctor"],
            vec!["rch", "doctor", "--reliability", "--runbook-list"],
            vec!["rch", "doctor", "--reliability", "--runbook", "RCH-R001"],
            vec!["rch", "--schema", "doctor", "--reliability"],
            vec!["rch", "--robot-triage", "doctor", "--reliability"],
        ] {
            let cli = Cli::try_parse_from(&args).expect("valid CLI");
            assert!(!reliability_metrics_requested(&cli), "{args:?}");
        }
        for args in [
            vec!["rch", "doctor", "--reliability"],
            vec!["rch", "doctor", "--reliability", "--watch"],
            vec!["rch", "--quiet", "doctor", "--reliability", "--strict"],
            vec!["rch", "doctor", "--reliability", "--scope", "schema"],
        ] {
            let cli = Cli::try_parse_from(&args).expect("valid CLI");
            assert!(reliability_metrics_requested(&cli), "{args:?}");
        }
    }

    #[test]
    fn cli_output_contract_covers_the_complete_clap_tree() {
        fn walk(command: &clap::Command, projected: &[SubcommandHelp]) {
            assert_eq!(command.get_subcommands().count(), projected.len());
            for sub in command.get_subcommands() {
                let node = projected
                    .iter()
                    .find(|node| node.name == sub.get_name())
                    .unwrap_or_else(|| panic!("missing from --help-json: {}", sub.get_name()));
                walk(sub, &node.subcommands);
            }
        }
        let command = Cli::command();
        walk(&command, &build_help_json(&command).subcommands);
        for (group, _) in ENVELOPE_SCHEMAS {
            assert!(command.find_subcommand(group).is_some(), "{group}");
        }
        for args in [
            &["rch", "exec", "--", "printf", "--schema"][..],
            &["rch", "--schema", "agents", "unknown"],
            &["rch", "diagnose", "cargo", "--schema"],
        ] {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            assert!(bare_schema_path(&args).is_none());
        }
    }

    #[test]
    fn cli_schema_exports_preserve_draft_7() {
        let _guard = test_guard!();
        let commands: &[&[&str]] = &[
            &["config", "lint"],
            &["config", "doctor"],
            &["config", "diff"],
            &["config", "show"],
            &["config", "get", "general.enabled"],
            &["config", "reset", "general.enabled"],
            &["config", "validate"],
            &["workers", "list"],
            &["daemon", "status"],
            &["diagnose", "cargo", "build"],
            &["why", "miss", "--prior", "p.json", "--current", "c.json"],
            &["why", "refusal", "--outcome", "first-seen"],
            &["hook", "install"],
            &["hook", "uninstall"],
            &["hook", "status"],
        ];
        for command in commands {
            let cli = Cli::try_parse_from(
                ["rch", "--schema"]
                    .into_iter()
                    .chain(command.iter().copied()),
            )
            .unwrap();
            let schema: serde_json::Value =
                serde_json::from_str(&schema_json_for_command(&cli.command).unwrap()).unwrap();
            assert_eq!(
                schema["$schema"], "http://json-schema.org/draft-07/schema#",
                "{command:?}"
            );
            assert!(schema.get("$defs").is_none(), "{command:?}");
            assert_eq!(schema["type"], "object", "{command:?}");
        }
    }

    // ── `rch cache status` bounded inventory ──────────────────────────────

    #[test]
    fn cache_status_worker_deadline_argument_is_positive_and_checked() {
        let parse = |args: &[&str]| {
            let command =
                <CacheAction as clap::Subcommand>::augment_subcommands(clap::Command::new("cache"));
            let matches = command.try_get_matches_from(args)?;
            <CacheAction as clap::FromArgMatches>::from_arg_matches(&matches)
        };
        assert!(matches!(
            parse(&["cache", "status"]).unwrap(),
            CacheAction::Status {
                worker_timeout: 900,
                ..
            }
        ));
        let custom = parse(&[
            "cache",
            "status",
            "--workers",
            "a",
            "--workers",
            "b",
            "--worker-timeout",
            "12",
        ])
        .unwrap();
        assert!(
            matches!(custom, CacheAction::Status { workers, worker_timeout: 12 }
            if workers == ["a", "b"])
        );
        for value in ["0", "-1", "invalid", "18446744073709551616"] {
            assert!(parse(&["cache", "status", "--worker-timeout", value]).is_err());
        }
        assert!(gc_deadline(u64::MAX).is_err());
    }

    /// Real local processes exercise the inventory scheduler and bounded child
    /// transport. This does not qualify a native worker or an SSH connection.
    #[cfg(unix)]
    #[tokio::test]
    async fn cache_status_root_deadline_preserves_only_completed_inventory() {
        // Windows still issues one read-only command per root.
        let roots = ["C:/rch", "D:/rch", "E:/rch"].map(String::from);
        let evidence = "RCH_GC_ROOT resolved C:/rch\n\
                        RCH_TARGET_ENTRY 1 1024 free free C:/rch/p/.rch-target-w-job-1\n";
        let deadline = gc_deadline(1).unwrap();
        let mut calls = 0;
        let scan = scan_cache_status_roots(
            &roots,
            true,
            deadline,
            GC_OUTPUT_LIMIT,
            |_, received_deadline, mut budget| {
                assert_eq!(received_deadline, deadline);
                calls += 1;
                let mut command = if calls == 1 {
                    let mut command = tokio::process::Command::new("sh");
                    command.args([
                        "-c",
                        &format!(
                            "sleep 0.6; printf '%s' {}",
                            shell_escape::escape(evidence.into())
                        ),
                    ]);
                    command
                } else {
                    let mut command = tokio::process::Command::new("sleep");
                    command.arg("0.6");
                    command
                };
                command.kill_on_drop(true);
                async move {
                    let result =
                        run_gc_budgeted_process(command, None, deadline, &mut budget).await;
                    (result, budget)
                }
            },
        )
        .await;
        assert_eq!(calls, 2, "must stop before the unvisited root");
        assert_eq!(
            scan.completed_roots,
            [(roots[0].clone(), evidence.to_string())]
        );
        assert_eq!(scan.failed_root.as_deref(), Some("D:/rch"));
        let failure = scan.failure.unwrap();
        assert!(failure.timed_out && failure.command_started, "{failure}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_status_output_budget_includes_stderr_and_never_resets_per_root() {
        let roots = ["C:/rch", "D:/rch", "E:/rch"].map(String::from);
        let evidence = "RCH_TARGET_ENTRY 1 1024 free free C:/rch/p/.rch-target-w-job-1\n";
        for remaining in [0, 3] {
            let deadline = gc_deadline(5).unwrap();
            let initial = evidence.len() as u64 + 4 + remaining;
            let mut observed_budgets = Vec::new();
            let scan = scan_cache_status_roots(
                &roots,
                true,
                deadline,
                initial,
                |_, deadline, mut budget| {
                    observed_budgets.push(budget);
                    let mut command = tokio::process::Command::new("sh");
                    if observed_budgets.len() == 1 {
                        command.args([
                            "-c",
                            &format!(
                                "printf '%s' {}; printf diag >&2",
                                shell_escape::escape(evidence.into())
                            ),
                        ]);
                    } else {
                        command.args(["-c", "printf abcd"]);
                    }
                    async move {
                        let result =
                            run_gc_budgeted_process(command, None, deadline, &mut budget).await;
                        (result, budget)
                    }
                },
            )
            .await;
            assert_eq!(observed_budgets, [initial, remaining]);
            assert_eq!(
                scan.completed_roots,
                [(roots[0].clone(), evidence.to_string())]
            );
            assert_eq!(scan.failed_root.as_deref(), Some("D:/rch"));
            let failure = scan.failure.unwrap();
            assert!(!failure.timed_out);
            assert_eq!(failure.command_started, remaining != 0);
            assert!(failure.message.contains(if remaining == 0 {
                "exhausted"
            } else {
                "exceeded"
            }));
        }
    }

    #[test]
    fn gc_surfaces_keep_each_workers_staging_root_separate() {
        use rch_common::gc_roots::{derive_gc_roots, derive_windows_gc_roots};
        let pooled = rch_common::remediation_config::PooledTargetConfig::default();
        let surface = ReapSurfaceConfig {
            transfer: rch_common::TransferConfig {
                remote_base: "/data/tmp/rch".into(),
                ..Default::default()
            },
            roots: derive_gc_roots(&pooled, &[]),
            windows_roots: derive_windows_gc_roots(&pooled, &[]),
            policy: rch_common::stale_target_reap::GcPolicy {
                idle_secs: 1,
                pooled_idle_secs: None,
                cache_idle_secs: None,
            },
            idle_hours: 1,
            pooled_idle_hours: 0,
            cache_idle_days: 0,
            max_cache_kb: None,
        };
        let first = rch_common::WorkerConfig {
            remote_base: Some("/mnt/worker-one/rch".into()),
            ..Default::default()
        };
        let second = rch_common::WorkerConfig {
            remote_base: Some("/mnt/worker-two/rch".into()),
            ..Default::default()
        };
        let windows = rch_common::WorkerConfig {
            tags: vec!["os:windows".into()],
            ..Default::default()
        };
        assert_eq!(
            surface.roots_for(&first).scan_bases(),
            ["/data/projects", "/mnt/worker-one/rch"]
        );
        assert_eq!(
            surface.roots_for(&second).scan_bases(),
            ["/data/projects", "/mnt/worker-two/rch"]
        );
        assert_eq!(surface.roots_for(&windows).scan_bases(), ["C:/rch"]);
        assert_eq!(
            surface
                .retained_bases(&first, &surface.roots_for(&first).scan_bases())
                .unwrap(),
            ["/mnt/worker-one/rch", "/data/projects"]
        );
        let fleet = surface.fleet_roots(&[first, second, windows]);
        for expected in ["/mnt/worker-one/rch", "/mnt/worker-two/rch", "C:/rch"] {
            assert!(fleet.iter().any(|root| root.path == expected));
        }
        assert_eq!(surface.roots.scan_bases(), ["/data/projects"]);
        // The default staging tree was missing from --retained when there
        // were no live source claims. It must stay out of destructive GC.
        let ordinary = rch_common::WorkerConfig::default();
        let targets = surface.roots_for(&ordinary).scan_bases();
        assert_eq!(
            surface.retained_bases(&ordinary, &targets).unwrap(),
            ["/data/tmp/rch", "/data/projects"]
        );
        assert_eq!(
            surface.roots_for(&ordinary).scan_bases(),
            ["/data/projects"]
        );
        // 28150c04 quotes every GC operand, so a literal storage path with a
        // space is scanned exactly instead of being refused.
        let literal = rch_common::WorkerConfig {
            remote_base: Some("/mnt/Build Disk/rch".into()),
            ..Default::default()
        };
        assert_eq!(
            surface.roots_for(&literal).scan_bases(),
            ["/data/projects", "/mnt/Build Disk/rch"]
        );
        assert!(surface.fleet_rejections(&[literal]).is_empty());
        // A path the worker cannot address exactly is still reported and
        // never becomes a scan root.
        let unsupported = rch_common::WorkerConfig {
            remote_base: Some("/mnt/../etc/rch".into()),
            ..Default::default()
        };
        let rejected = surface.fleet_rejections(std::slice::from_ref(&unsupported));
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].path, "/mnt/../etc/rch");
        assert!(surface.retained_bases(&unsupported, &targets).is_err());
        assert_eq!(
            surface.roots_for(&unsupported).scan_bases(),
            ["/data/projects"]
        );
    }

    #[test]
    fn gc_source_roots_merge_exact_paths_and_reject_partial_inventory() {
        let mut roots = rch_common::gc_roots::derive_gc_roots(&Default::default(), &[]);
        let mirror = "/private/tmp/claude-501/session/project";
        let inventory = serde_json::json!({
            "schema_version": 1, "roots": [mirror, mirror],
        })
        .to_string();
        assert_eq!(merge_worker_gc_roots(&mut roots, &inventory).unwrap(), 1);
        let accepted = roots.scan_bases();
        assert!(accepted.iter().any(|root| root == mirror));
        assert!(!accepted.iter().any(|root| root == "/private/tmp"));
        assert_eq!(merge_worker_gc_roots(&mut roots, &inventory).unwrap(), 0);

        // A valid prefix must not escape an inventory that also names an
        // unsafe root. "/" is refused by the shared validator; a one-segment
        // root such as "/tmp" never was (is_safe_source_claim_root).
        for invalid in [
            r#"{"schema_version":1,"roots":["/private/tmp/another/project","/"]}"#,
            r#"{"schema_version":2,"roots":[]}"#,
            r#"{"schema_version":1,"roots":["/private/tmp/another/project"]"#,
        ] {
            assert!(merge_worker_gc_roots(&mut roots, invalid).is_err());
            assert_eq!(roots.scan_bases(), accepted);
        }
        // Complete bounded inventories are streamed, so the former 32 KiB
        // argv budget must not discard their recorded off-root coverage.
        let large: Vec<_> = (0..80)
            .map(|index| format!("/private/tmp/claude-{index}/{}", "x".repeat(512)))
            .collect();
        let inventory = serde_json::json!({
            "schema_version": 1, "roots": large,
        })
        .to_string();
        assert!(inventory.len() > 32 * 1024);
        assert_eq!(merge_worker_gc_roots(&mut roots, &inventory).unwrap(), 80);
        let mut expected = accepted;
        expected.extend(large);
        assert_eq!(roots.scan_bases(), expected);

        let oversized = serde_json::json!({
            "schema_version": 1,
            "roots": vec!["/private/tmp/extra"; rch_common::gc_roots::SOURCE_CLAIM_ROOTS_MAX_ROOTS + 1],
        })
        .to_string();
        assert!(merge_worker_gc_roots(&mut roots, &oversized).is_err());
        assert_eq!(roots.scan_bases(), expected);
    }

    #[test]
    fn gc_full_recorded_inventory_merges_with_configured_roots_atomically() {
        use rch_common::gc_roots::{
            SOURCE_CLAIM_ROOTS_MAX_BYTES, SOURCE_CLAIM_ROOTS_MAX_ROOTS, derive_gc_roots,
        };

        let mut roots = derive_gc_roots(&Default::default(), &[]);
        let configured = roots.scan_bases();
        let recorded = (0..SOURCE_CLAIM_ROOTS_MAX_ROOTS)
            .map(|index| format!("/private/tmp/session-{index}/project"))
            .collect::<Vec<_>>();
        let inventory = serde_json::json!({
            "schema_version": 1, "roots": recorded,
        })
        .to_string();
        assert!(inventory.len() < SOURCE_CLAIM_ROOTS_MAX_BYTES);
        assert_eq!(
            merge_worker_gc_roots(&mut roots, &inventory).unwrap(),
            SOURCE_CLAIM_ROOTS_MAX_ROOTS
        );
        let mut expected = configured;
        expected.extend(recorded);
        assert_eq!(roots.scan_bases(), expected);
        assert_eq!(merge_worker_gc_roots(&mut roots, &inventory).unwrap(), 0);
        assert_eq!(roots.scan_bases(), expected);

        let over_limit = serde_json::json!({
            "schema_version": 1,
            "roots": vec!["/private/tmp/extra"; SOURCE_CLAIM_ROOTS_MAX_ROOTS + 1],
        })
        .to_string();
        assert!(merge_worker_gc_roots(&mut roots, &over_limit).is_err());
        assert_eq!(roots.scan_bases(), expected);
    }

    #[test]
    fn gc_expanded_inventory_respects_the_combined_limit_and_refuses_partial_sets() {
        use rch_common::gc_roots::{SOURCE_CLAIM_ROOTS_EXPANDED_VERSION, derive_gc_roots};
        use rch_common::stale_target_reap::MAX_DISCOVERY_ROOTS;

        let configured = derive_gc_roots(&Default::default(), &[]);
        let available = MAX_DISCOVERY_ROOTS - configured.scan_bases().len();
        let mut paths = (0..available)
            .map(|i| format!("/offroot/project-{i:04}"))
            .collect::<Vec<_>>();
        let report = |roots: &[String]| {
            serde_json::json!({
                "schema_version": SOURCE_CLAIM_ROOTS_EXPANDED_VERSION, "roots": roots
            })
            .to_string()
        };
        let mut roots = configured.clone();
        assert_eq!(
            merge_worker_gc_roots(&mut roots, &report(&paths)).unwrap(),
            available
        );
        assert_eq!(roots.scan_bases().len(), MAX_DISCOVERY_ROOTS);
        assert_eq!(
            merge_worker_gc_roots(&mut roots, &report(&paths)).unwrap(),
            0
        );

        let original = configured.scan_bases();
        let refused = |paths: &[String]| {
            let mut roots = configured.clone();
            assert!(merge_worker_gc_roots(&mut roots, &report(paths)).is_err());
            assert_eq!(roots.scan_bases(), original);
        };
        paths.push("/offroot/z".into());
        refused(&paths);
        paths.pop();
        paths.swap(0, 1);
        refused(&paths);
        paths[0] = paths[1].clone();
        refused(&paths);
        paths[0] = "/bad/../path".into();
        refused(&paths);
    }

    /// Controlled transport proves batching and report attribution without
    /// claiming to have contacted a worker or run a filesystem census.
    #[tokio::test]
    async fn cache_status_batches_recorded_roots_and_attributes_physical_paths() {
        let mut roots = rch_common::gc_roots::derive_gc_roots(&Default::default(), &[]);
        let configured = roots.scan_bases()[0].clone();
        let mirror = "/private/tmp/claude-501/session/project";
        merge_worker_gc_roots(
            &mut roots,
            &serde_json::json!({
                "schema_version": 1, "roots": [mirror],
            })
            .to_string(),
        )
        .unwrap();
        let bases = roots.scan_bases();
        let evidence = format!(
            "RCH_GC_ROOT base {configured}\n\
             RCH_GC_ROOT resolved /srv/projects\n\
             RCH_GC_ROOT base {mirror}\n\
             RCH_GC_ROOT resolved /srv/mirrors/session/project\n\
             RCH_GC_ROOT base /dp/session/project\n\
             RCH_GC_ROOT resolved /srv/mirrors/session/project\n\
             RCH_GC_ROOT tmp /srv/tmp\n\
             RCH_GC_GATES handles=1 handles_source=lsof procs=1\n\
             RCH_TARGET_ENTRY 1 1024 free free /srv/projects/p/.rch-target-w-job-1\n\
             RCH_TARGET_ENTRY 1 2048 free free /srv/mirrors/session/project/.rch-target-w-pool-key\n\
             RCH_TARGET_ENTRY 1 2048 free free /srv/mirrors/session/project/.rch-target-w-pool-key\n\
             RCH_TARGET_ENTRY 1 4096 free free /srv/tmp/rch-cargo-cache-w\n"
        );
        let deadline = gc_deadline(5).unwrap();
        let budget = GC_OUTPUT_LIMIT - 100;
        let mut calls = 0;
        let scan = scan_cache_status_roots(
            &bases,
            false,
            deadline,
            budget,
            |command, received_deadline, received_budget| {
                calls += 1;
                assert_eq!(received_deadline, deadline);
                assert_eq!(received_budget, budget);
                for base in &bases {
                    assert!(command.contains(base));
                }
                let remaining = received_budget - evidence.len() as u64;
                std::future::ready((
                    Ok(rch_common::CommandResult {
                        exit_code: 0,
                        stdout: evidence.clone(),
                        stderr: String::new(),
                        duration_ms: 1,
                    }),
                    remaining,
                ))
            },
        )
        .await;
        assert_eq!(calls, 1);
        let report = cache_status_worker_report(
            "worker",
            false,
            &roots,
            &rch_common::stale_target_reap::GcPolicy {
                idle_secs: 1,
                pooled_idle_secs: Some(1),
                cache_idle_secs: Some(1),
            },
            10_000_000,
            scan,
        );
        assert_eq!(report["ok"], true);
        assert_eq!(report["scanned_roots"].as_array().unwrap().len(), 3);
        assert_eq!(report["scanned_roots"][1]["requested"], mirror);
        assert_eq!(report["entries"].as_array().unwrap().len(), 3);
        assert_eq!(report["entries"][0]["enumeration_root"], configured);
        assert_eq!(report["entries"][1]["enumeration_root"], mirror);
        assert_eq!(report["entries"][2]["enumeration_root"], "/srv/tmp");
        assert_eq!(report["total_kb"], 7168);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_status_fast_worker_completes_while_another_process_is_blocked() {
        let deadline = gc_deadline(1).unwrap();
        let tasks = ["slow", "fast"].into_iter().map(|id| async move {
            let roots = rch_common::gc_roots::derive_gc_roots(&Default::default(), &[]);
            let bases = roots.scan_bases();
            let scan = scan_cache_status_roots(
                &bases, false, deadline, GC_OUTPUT_LIMIT,
                |_, deadline, mut budget| async move {
                    let mut command = if id == "slow" {
                        let mut command = tokio::process::Command::new("sleep");
                        command.arg("10");
                        command
                    } else {
                        let mut command = tokio::process::Command::new("printf");
                        command.args(["%s", "RCH_TARGET_ENTRY 1 2048 free free /data/projects/p/.rch-target-w-job-1\n"]);
                        command
                    };
                    command.kill_on_drop(true);
                    let result = run_gc_budgeted_process(command, None, deadline, &mut budget).await;
                    (result, budget)
                },
            ).await;
            cache_status_worker_report(id, false, &roots, &rch_common::stale_target_reap::GcPolicy {
                idle_secs: 1, pooled_idle_secs: None, cache_idle_secs: None,
            }, 100, scan)
        });
        let mut observed = Vec::new();
        let reports = collect_gc_reports(tasks, |report| {
            observed.push(report["id"].as_str().unwrap().to_string());
        })
        .await;
        assert_eq!(observed, ["fast", "slow"]);
        assert_eq!(reports[0]["ok"], true);
        assert_eq!(reports[0]["total_kb"], 2048);
        assert_eq!(reports[1]["timed_out"], true);
        assert!(
            gc_failed(&reports),
            "a deadline is never hidden by another worker's success"
        );
    }

    #[test]
    fn cache_status_partial_windows_inventory_and_failure_envelope_keep_evidence() {
        let roots = rch_common::gc_roots::derive_windows_gc_roots(
            &Default::default(),
            &["D:/rch-cache".into(), "E:/rch-cache".into()],
        );
        let evidence = "RCH_GC_ROOT resolved C:/rch\n\
                        RCH_GC_ROOT tmp C:/Users/builder/AppData/Local/Temp\n\
                        RCH_TARGET_ENTRY 1 1024 free free C:/Users/builder/AppData/Local/Temp/rch-cargo-cache-win\n\
                        RCH_TARGET_ENTRY 1 2048 unknown unknown C:/Users/builder/AppData/Local/Temp/nested/.rch-target-worker-job-2\n";
        let scan = CacheStatusScan {
            completed_roots: vec![
                ("C:/rch".into(), evidence.into()),
                (
                    "D:/rch-cache".into(),
                    "RCH_GC_ROOT resolved C:/Users/builder/AppData/Local/Temp/nested\n\
                     RCH_TARGET_ENTRY 1 2048 unknown unknown C:/Users/builder/AppData/Local/Temp/nested/.rch-target-worker-job-2\n".into(),
                ),
            ],
            failed_root: Some("E:/rch-cache".into()),
            inventory_upgrade_required: false,
            failure: Some(GcCommandError {
                message: "worker deadline expired".into(),
                timed_out: true,
                command_started: true,
            }),
        };
        let report = cache_status_worker_report(
            "windows",
            true,
            &roots,
            &rch_common::stale_target_reap::GcPolicy {
                idle_secs: 1,
                pooled_idle_secs: Some(1),
                cache_idle_secs: Some(1),
            },
            100,
            scan,
        );
        assert_eq!(report["ok"], false);
        assert_eq!(report["partial"], true);
        assert_eq!(report["inventory_only"], true);
        assert_eq!(
            report["entries"].as_array().unwrap().len(),
            2,
            "the nested target is deduplicated across roots"
        );
        assert_eq!(report["total_kb"], 3072);
        assert_eq!(report["entries"][1]["enumeration_root"], "D:/rch-cache");
        assert_eq!(report["reapable_kb"], 0);
        assert_eq!(
            report["entries"][0]["enumeration_root"],
            "C:/Users/builder/AppData/Local/Temp"
        );
        assert_eq!(report["entries"][0]["reapable"], false);
        assert!(
            report["entries"][0]["kept_because"]
                .as_str()
                .unwrap()
                .contains("Windows process/handle ownership")
        );
        assert_eq!(report["failed_root"], "E:/rch-cache");
        assert_eq!(report["scanned_roots"].as_array().unwrap().len(), 2);
        let failure = GcFailure {
            command: "cache status",
            data: serde_json::json!({"workers":[{"id":"good", "ok":true}, report]}),
            api_error: ApiError::from_code(ErrorCode::SshTimeout),
            format: OutputFormat::Json,
        };
        let value = serde_json::to_value(failure.response()).unwrap();
        assert_eq!(value["success"], false);
        assert_eq!(value["command"], "cache status");
        assert_eq!(value["error"]["code"], "RCH-E104");
        assert_eq!(value["data"]["workers"][0]["ok"], true);
        assert_eq!(value["data"]["workers"][1]["total_kb"], 3072);
    }

    // ── `rch gc` surface (scope-gap fix) ───────────────────────────────────

    #[test]
    fn gc_worker_deadline_argument_is_positive_and_checked() {
        let cli = Cli::try_parse_from(["rch", "gc"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Gc {
                worker_timeout: 900,
                ..
            })
        ));
        assert!(Cli::try_parse_from(["rch", "gc", "--worker-timeout", "0"]).is_err());
        assert!(
            Cli::try_parse_from(["rch", "gc", "--worker-timeout", "18446744073709551615"]).is_ok()
        );
        assert!(gc_deadline(u64::MAX).is_err());
        assert!(gc_deadline(2).is_ok());
    }

    #[test]
    fn gc_inventory_refusals_need_the_windows_probe_and_never_hide_a_timeout() {
        let mut result = rch_common::CommandResult {
            exit_code: 127,
            stdout: String::new(),
            stderr:
                "RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: install rch-wkr with cache-inventory v1\n"
                    .into(),
            duration_ms: 1,
        };
        assert!(gc_inventory_upgrade_required(true, &result));
        assert!(!gc_inventory_upgrade_required(false, &result));
        result.exit_code = 255;
        assert!(!gc_inventory_upgrade_required(true, &result));
        result.exit_code = 126;
        result.stderr = "permission denied".into();
        assert!(!gc_inventory_upgrade_required(true, &result));
        result.stderr = "not a marker: RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: old".into();
        assert!(!gc_inventory_upgrade_required(true, &result));

        let old = serde_json::json!({"id":"win","ok":false,"inventory_upgrade_required":true});
        let slow = serde_json::json!({"id":"slow","ok":false,"timed_out":true});
        let unreachable = serde_json::json!({"id":"offline","ok":false});
        assert_eq!(gc_api_error("gc", &[unreachable]).code, "RCH-E100");
        assert_eq!(gc_api_error("gc", &[]).code, "RCH-E100");
        assert_eq!(gc_api_error("gc", &[old, slow]).code, "RCH-E104");
    }

    #[test]
    fn gc_partial_failure_policy_and_envelope_keep_worker_evidence() {
        let good = serde_json::json!({"id":"good", "ok":true, "timed_out":false});
        let refused = serde_json::json!({"id":"refused", "ok":false, "timed_out":false});
        let slow = serde_json::json!({"id":"slow", "ok":false, "timed_out":true});
        assert!(!gc_failed(&[good.clone(), refused.clone()]));
        assert!(gc_failed(std::slice::from_ref(&refused)));
        assert!(gc_failed(&[good.clone(), slow.clone()]));
        let failure = GcFailure {
            command: "gc",
            data: serde_json::json!({"workers":[good, slow], "dry_run":true}),
            api_error: ApiError::from_code(ErrorCode::SshTimeout),
            format: OutputFormat::Json,
        };
        let encoded = serde_json::to_string(&failure.response()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(value["success"], false);
        assert_eq!(value["data"]["workers"][0]["id"], "good");
        assert_eq!(value["data"]["workers"][1]["timed_out"], true);
        assert_eq!(value["error"]["code"], "RCH-E104");
    }

    /// Orchestration test: these futures are controlled tasks, not real workers.
    #[tokio::test]
    async fn gc_fast_completion_is_reported_before_first_worker_deadline() {
        let tasks = ["slow", "fast"].into_iter().map(|id| async move {
            if id == "slow" {
                assert!(
                    tokio::time::timeout(
                        std::time::Duration::from_millis(20),
                        std::future::pending::<()>()
                    )
                    .await
                    .is_err()
                );
            }
            serde_json::json!({"id":id, "ok":id == "fast", "timed_out":id == "slow"})
        });
        let mut observed = Vec::new();
        let reports = collect_gc_reports(tasks, |report| {
            observed.push(report["id"].as_str().unwrap().to_string());
        })
        .await;
        assert_eq!(observed, ["fast", "slow"]);
        assert_eq!(reports[0]["id"], "fast");
        assert!(gc_failed(&reports));
    }

    #[test]
    fn gc_timeout_classification_covers_connect_and_keepalive() {
        assert!(gc_ssh_timed_out(
            Some(255),
            "ssh: connect to host example port 22: Connection timed out"
        ));
        assert!(gc_ssh_timed_out(
            Some(255),
            "Timeout, server example not responding."
        ));
        assert!(!gc_ssh_timed_out(
            Some(255),
            "Permission denied (publickey)."
        ));
        assert!(!gc_ssh_timed_out(
            Some(0),
            "operation timed out in a log file"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn gc_ssh_is_foreground_and_keeps_remote_script_one_argument() {
        let worker = rch_common::WorkerConfig {
            host: "builder.example".to_string(),
            user: "builder".to_string(),
            ..Default::default()
        };
        let script = "printf '%s\\n' 'a; b'";
        let (command, stdin_script) = gc_ssh_command(&worker, script);
        assert!(stdin_script.is_none());
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        for required in [
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
            "ForkAfterAuthentication=no",
            "BatchMode=yes",
        ] {
            assert!(
                args.iter().any(|arg| arg == required),
                "missing {required}: {args:?}"
            );
        }
        let invocation = shell_words::split(args.last().unwrap()).unwrap();
        assert_eq!(invocation, ["sh", "-c", script]);
        assert!(!args.iter().any(|arg| arg == "-f" || arg == "-M"));
        assert!(
            command
                .as_std()
                .get_envs()
                .any(|(key, value)| key == "LC_ALL" && value == Some(std::ffi::OsStr::new("C")))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_windows_shell_uses_stdin_and_preserves_script_semantics() {
        let worker = rch_common::WorkerConfig {
            host: "windows.example".to_string(),
            user: "builder".to_string(),
            tags: vec![rch_common::types::os_tag("Windows")],
            ..Default::default()
        };
        // Real POSIX shells verify the stdin protocol and quoting. Native
        // Windows OpenSSH execution needs separate worker qualification.
        for script in [
            "printf '%s\\n' 'C:/rch/build space' '%PATH% !x! ^ & | < >' \"quote's\"; printf 'diagnostic\\n' >&2; exit 29",
            "cat; read missing || printf 'stdin-closed\\n'; printf '%s\\n' '$() `literal`'",
            "cat <<'RCH_END'\nquoted \" %PATH% &\nRCH_END\nprintf done",
        ] {
            let (ssh, input) = gc_ssh_command(&worker, script);
            let args: Vec<_> = ssh.as_std().get_args().collect();
            assert_eq!(args.last().unwrap(), &std::ffi::OsStr::new("sh -s"));
            assert!(input.is_some());
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.to_string_lossy().contains(script))
            );

            let expected = tokio::process::Command::new("sh")
                .args(["-c", script])
                .stdin(std::process::Stdio::null())
                .output()
                .await
                .unwrap();
            let mut reader = tokio::process::Command::new("sh");
            reader.arg("-s");
            let observed = run_gc_process(
                reader,
                input.as_deref(),
                gc_deadline(5).unwrap(),
                GC_OUTPUT_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(observed.exit_code, expected.status.code().unwrap());
            assert_eq!(observed.stdout.as_bytes(), expected.stdout);
            assert_eq!(observed.stderr.as_bytes(), expected.stderr);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_large_shell_payload_avoids_nested_exec_arguments() {
        // Exercise this caller as well as the shared SSH builder: streaming
        // an outer eval is insufficient if the caller embeds a large sh -c.
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'$;\\ ";
        let mut random = 0x9e37_79b9_7f4a_7c15_u64;
        let mut value = String::with_capacity(192 * 1024);
        for _ in 0..192 * 1024 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            value.push(char::from(ALPHABET[random as usize % ALPHABET.len()]));
        }
        let script = format!(
            "value={}; printf '%s\\n' \"$value\"; \
             cat; read missing || printf 'stdin-closed\\n'; \
             test \"$#\" -eq 0 || exit 99; \
             printf 'gc-stderr\\n' >&2; exit 37",
            shell_escape::escape(value.as_str().into()),
        );
        assert!(script.len() > 128 * 1024);
        for worker in [
            rch_common::WorkerConfig::default(),
            rch_common::WorkerConfig {
                tags: vec![rch_common::types::os_tag("Windows")],
                ..Default::default()
            },
        ] {
            let (ssh, input) = gc_ssh_command(&worker, &script);
            let args: Vec<_> = ssh.as_std().get_args().collect();
            assert_eq!(args.last().unwrap(), &std::ffi::OsStr::new("sh -s"));
            assert!(args.iter().all(|arg| arg.len() < 16 * 1024));
            let input = input.expect("large GC programs must travel on stdin");
            assert!(input.starts_with("eval "));
            let mut reader = tokio::process::Command::new("sh");
            reader.arg("-s");
            let observed = run_gc_process(
                reader,
                Some(&input),
                gc_deadline(15).unwrap(),
                GC_OUTPUT_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(observed.exit_code, 37, "{}", observed.stderr);
            assert_eq!(observed.stdout, format!("{value}\nstdin-closed\n"));
            assert_eq!(observed.stderr, "gc-stderr\n");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_script_write_drains_both_outputs_and_closes_stdin() {
        // All three streams exceed a pipe's capacity. A writer awaited before
        // the output readers deadlocks: the child fills stdout before reading
        // input, then fills stderr before waiting for the input's closing EOF.
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "dd if=/dev/zero bs=4096 count=64 2>/dev/null | tr '\\0' 'O'\n\
             dd if=/dev/zero bs=4096 count=64 2>/dev/null | tr '\\0' 'E' >&2\n\
             printf 'INPUT:%s\\n' \"$(wc -c | tr -d '[:space:]')\"\n",
        ]);
        let input = "x".repeat(1024 * 1024);
        let mut budget = GC_OUTPUT_LIMIT;
        let observed =
            run_gc_budgeted_process(command, Some(&input), gc_deadline(10).unwrap(), &mut budget)
                .await
                .unwrap();
        assert!(observed.success());
        assert_eq!(
            observed.stdout,
            format!("{}INPUT:1048576\n", "O".repeat(262144))
        );
        assert_eq!(observed.stderr, "E".repeat(262144));
        assert_eq!(
            budget,
            GC_OUTPUT_LIMIT - observed.stdout.len() as u64 - observed.stderr.len() as u64
        );
    }

    /// procfs can be mounted in an outer PID namespace. Resolve the owned
    /// child's identity while it is alive instead of probing /proc/<inner pid>.
    #[cfg(target_os = "linux")]
    struct GcTestChildIdentity {
        path: PathBuf,
        start_time: String,
    }

    #[cfg(target_os = "linux")]
    impl GcTestChildIdentity {
        fn capture(pid: u32) -> Self {
            fn field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .map(str::trim)
            }

            let self_status = std::fs::read_to_string("/proc/self/status").unwrap();
            let parent = field(&self_status, "Pid:").expect("outer parent PID");
            let inner_pid = pid.to_string();
            // Parent + namespaced PID identify only our child; a failed lookup
            // never passes cleanup. /proc/self/task/*/children would be a
            // shorter list, but it can skip a live child while other tests'
            // children and threads exit.
            let mut matches = Vec::new();
            for entry in std::fs::read_dir("/proc").unwrap() {
                let path = entry.unwrap().path();
                let is_process = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.parse::<u32>().is_ok());
                if !is_process {
                    continue;
                }
                let Ok(status) = std::fs::read_to_string(path.join("status")) else {
                    continue;
                };
                if field(&status, "PPid:") == Some(parent)
                    && field(&status, "NSpid:").and_then(|ids| ids.split_whitespace().next_back())
                        == Some(inner_pid.as_str())
                {
                    assert!(
                        !field(&status, "State:").unwrap().starts_with('Z'),
                        "child already exited before cleanup"
                    );
                    let start_time = Self::read_start_time(&path).unwrap();
                    matches.push(Self { path, start_time });
                }
            }
            assert_eq!(
                matches.len(),
                1,
                "expected one live owned child for inner PID {pid}"
            );
            matches.pop().unwrap()
        }

        fn read_start_time(path: &std::path::Path) -> std::io::Result<String> {
            let stat = std::fs::read_to_string(path.join("stat"))?;
            // Field 3 follows the final ')' in comm; starttime is field 22.
            stat.rsplit_once(") ")
                .and_then(|(_, fields)| fields.split_whitespace().nth(19))
                .map(str::to_owned)
                .ok_or_else(|| std::io::Error::other("invalid child stat identity"))
        }

        fn is_present(&self) -> bool {
            match Self::read_start_time(&self.path) {
                Ok(start_time) => start_time == self.start_time,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => panic!("check owned child identity: {error}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gc_closed_script_pipe_keeps_deadline_and_reaps_owned_child() {
        let child = tokio::process::Command::new("sh")
            .args(["-c", "exec 0<&-; exec sleep 30"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let identity = GcTestChildIdentity::capture(pid);
        let input = "x".repeat(1024 * 1024);
        let error = finish_gc_process(
            child,
            Some(&input),
            tokio::time::Instant::now() + std::time::Duration::from_millis(100),
            GC_OUTPUT_LIMIT,
            std::time::Instant::now(),
        )
        .await
        .unwrap_err();
        assert!(error.command_started && error.timed_out, "{error}");
        assert!(error.message.contains("worker deadline expired"), "{error}");
        assert!(
            !identity.is_present(),
            "owned child {pid} was not reaped: {error}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_early_stdin_close_preserves_refusal_but_rejects_success() {
        for exit_code in [23, 0] {
            let mut command = tokio::process::Command::new("sh");
            command.args([
                "-c",
                &format!("exec 0<&-; printf '%s\\n' 'authentication denied' >&2; exit {exit_code}"),
            ]);
            // Larger than a pipe buffer, so early closure must interrupt the
            // actual write instead of allowing the whole script to queue.
            let input = "x".repeat(1024 * 1024);
            let result = run_gc_process(command, Some(&input), gc_deadline(5).unwrap(), 4096).await;
            if exit_code != 0 {
                let refused = result.unwrap();
                assert_eq!(refused.exit_code, exit_code);
                assert_eq!(refused.stderr, "authentication denied\n");
                assert!(!refused.success());
            } else {
                let error = result.unwrap_err();
                assert!(!error.timed_out && error.command_started, "{error}");
                assert!(
                    error
                        .message
                        .contains("before the full GC script was delivered"),
                    "{error}"
                );
                assert!(error.message.contains("authentication denied"), "{error}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gc_cancelled_script_write_reaps_the_owned_child() {
        let child = tokio::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let identity = GcTestChildIdentity::capture(pid);
        let (entered, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let input = "x".repeat(1024 * 1024);
            let _ = entered.send(());
            finish_gc_process(
                child,
                Some(&input),
                gc_deadline(20).unwrap(),
                GC_OUTPUT_LIMIT,
                std::time::Instant::now(),
            )
            .await
        });
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(GC_REAP_TIMEOUT, async {
            while identity.is_present() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled SSH child was not reaped");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_shared_deadline_is_not_reset_between_commands() {
        let deadline = gc_deadline(1).unwrap();
        let mut budget = GC_OUTPUT_LIMIT;
        let mut first = tokio::process::Command::new("sleep");
        first.arg("0.6");
        assert!(
            run_gc_budgeted_process(first, None, deadline, &mut budget)
                .await
                .unwrap()
                .success()
        );
        let mut second = tokio::process::Command::new("sleep");
        second.arg("0.6");
        let error = run_gc_budgeted_process(second, None, deadline, &mut budget)
            .await
            .unwrap_err();
        assert!(error.timed_out && error.command_started, "{error}");
        // After expiry even a nonexistent executable must not be spawned.
        let error = run_gc_budgeted_process(
            tokio::process::Command::new("rch-gc-nonexistent-command"),
            None,
            deadline,
            &mut budget,
        )
        .await
        .unwrap_err();
        assert!(error.timed_out && !error.command_started, "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_output_budget_is_shared_and_never_truncated_into_success() {
        let deadline = gc_deadline(5).unwrap();
        let mut budget = 7;
        let mut first = tokio::process::Command::new("printf");
        first.arg("abcd");
        assert_eq!(
            run_gc_budgeted_process(first, None, deadline, &mut budget)
                .await
                .unwrap()
                .stdout,
            "abcd"
        );
        assert_eq!(budget, 3);
        let mut second = tokio::process::Command::new("printf");
        second.arg("efgh");
        let error = run_gc_budgeted_process(second, None, deadline, &mut budget)
            .await
            .unwrap_err();
        assert!(!error.timed_out && error.command_started);
        assert!(error.message.contains("exceeded"), "{error}");
        let mut combined = tokio::process::Command::new("sh");
        combined.args(["-c", "printf ab; printf cd >&2"]);
        let error = run_gc_process(combined, None, deadline, 3)
            .await
            .unwrap_err();
        assert!(error.message.contains("combined SSH output"), "{error}");
        let error = run_gc_process(
            tokio::process::Command::new("rch-gc-nonexistent-command"),
            None,
            deadline,
            0,
        )
        .await
        .unwrap_err();
        assert!(!error.command_started && !error.timed_out);
        assert!(error.message.contains("budget exhausted"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gc_timeout_and_output_overflow_reap_the_owned_child() {
        for (overflow, scripted) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut command = tokio::process::Command::new(if overflow { "yes" } else { "sleep" });
            if !overflow {
                command.arg("10");
            }
            let child = command
                .stdin(if scripted {
                    std::process::Stdio::piped()
                } else {
                    std::process::Stdio::null()
                })
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap();
            let identity = GcTestChildIdentity::capture(pid);
            let input = scripted.then(|| "x".repeat(1024 * 1024));
            let result = finish_gc_process(
                child,
                input.as_deref(),
                tokio::time::Instant::now() + std::time::Duration::from_millis(100),
                32,
                std::time::Instant::now(),
            )
            .await;
            let error = result.unwrap_err();
            assert_eq!(error.timed_out, !overflow, "{error}");
            assert!(
                !identity.is_present(),
                "owned child {pid} was not reaped: {error}"
            );
        }
    }

    #[test]
    fn gc_failed_apply_progress_preserves_confirmed_and_unknown_work() {
        let report = serde_json::json!({"id":"slow", "ok":false, "timed_out":true, "error":"batch 2 deadline", "removed":100, "apply_outcome_unknown":true});
        let progress = gc_progress(&report);
        assert!(progress.contains("slow: timed out"));
        assert!(progress.contains("100 confirmed removal(s)"));
        assert!(progress.contains("current collection batch outcome unknown"));
    }

    fn gc_parts(argv: &[&str]) -> (bool, bool, Vec<String>, Vec<String>) {
        match Cli::try_parse_from(argv)
            .expect("gc argv should parse")
            .command
        {
            Some(Commands::Gc {
                dry_run,
                apply,
                workers,
                roots,
                ..
            }) => (dry_run, apply, workers, roots),
            _ => panic!("expected Commands::Gc for {argv:?}"), // ubs:ignore — test assertion for an unexpected parser result.
        }
    }

    /// Preview is the default: a bare `rch gc` must NOT remove anything. This
    /// is the single most load-bearing property of the command — it deletes
    /// build directories on sixteen machines.
    #[test]
    fn gc_defaults_to_a_preview() {
        let (dry_run, apply, workers, roots) = gc_parts(&["rch", "gc"]);
        assert!(!apply, "a bare `rch gc` must never apply");
        assert!(
            !dry_run,
            "the flag is off; the DEFAULT is what makes it a preview"
        );
        assert!(workers.is_empty());
        assert!(roots.is_empty());
    }

    #[test]
    fn retained_job_results_report_rejects_bad_or_duplicate_paths_atomically() {
        let path = "/repo.rch-job-results-0123456789abcdef0123456789abcdef";
        let tree = serde_json::json!({"path": path, "verdict": "reclaimable"});
        let other =
            serde_json::json!({"path": format!("/other{path}"), "verdict": "keep_contents"});
        let json = serde_json::json!({"schema_version": 1, "trees": [tree, other]});
        let report = retained_job_report(&json.to_string());
        assert_eq!(report["reclaimable"], 1);
        assert_eq!(report["trees"][1], other);
        for bad in [
            serde_json::json!({"schema_version": 2, "trees": []}),
            serde_json::json!({"schema_version": 1, "trees": [tree, tree]}),
            serde_json::json!({"schema_version": 1, "trees": [tree, {"path": "/x", "verdict": "reclaimable"}]}),
            serde_json::json!({"schema_version": 1, "trees": [{"path": path, "verdict": "unknown"}]}),
        ] {
            let error = retained_job_report(&bad.to_string());
            assert_eq!(error["status"], "error");
            assert!(error.get("trees").is_none());
            assert!(error.get("reclaimable").is_none());
        }
    }

    #[test]
    fn gc_retained_flag_defaults_false_and_parses_opt_in() {
        let default_cli = Cli::try_parse_from(["rch", "gc"]).unwrap();
        assert!(matches!(
            default_cli.command,
            Some(Commands::Gc {
                retained: false,
                ..
            })
        ));
        let retained_cli = Cli::try_parse_from(["rch", "gc", "--retained"]).unwrap();
        assert!(matches!(
            retained_cli.command,
            Some(Commands::Gc { retained: true, .. })
        ));
    }

    #[test]
    fn gc_scratch_is_opt_in_and_its_text_never_calls_a_failure_empty() {
        for (argv, asked) in [
            (&["rch", "gc"][..], false),
            (&["rch", "gc", "--apply"][..], false),
            (&["rch", "gc", "--scratch"][..], true),
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(
                matches!(cli.command, Some(Commands::Gc { scratch, .. }) if scratch == asked),
                "{argv:?}"
            );
        }
        let folder = |path: &str, status: &str, idle: u64, kb: u64| {
            serde_json::json!({
                "path": path, "status": status, "entries": 4, "idle": idle, "idle_kb": kb,
                "removed": 0, "removed_kb": 0,
            })
        };
        let report = serde_json::json!({
            "status": "ok", "idle_kb": 5120, "removed_kb": 0,
            "folders": [
                folder("/p/small/.rch-tmp", "ok", 1, 1024),
                folder("/p/large/.rch-tmp", "ok", 3, 4096),
                folder("/p/marked/.rch-tmp", "protected", 0, 0),
            ],
        });
        let preview = gc_scratch_text(&report, false);
        assert!(
            preview.contains("would remove 5 MB in 2 folder(s); 1 protected, 0 refused"),
            "{preview}"
        );
        assert!(preview.find("/p/large").unwrap() < preview.find("/p/small").unwrap());
        assert!(!preview.contains("/p/marked"), "{preview}");
        assert!(!preview.contains("mounted"), "{preview}");
        assert!(gc_scratch_text(&report, true).contains("removed 0 MB in 0 folder(s)"));
        let mut mounted = report;
        let points = ["/p/small/.rch-tmp/a/mnt", "/p/small/.rch-tmp/b"];
        mounted["folders"][0]["mounted"] = serde_json::json!(points);
        let text = gc_scratch_text(&mounted, true);
        for point in points {
            let line = format!("kept, something is mounted at {point}\n");
            assert!(text.contains(&line), "{text}");
        }

        let failed = serde_json::json!({
            "status": "error", "error": "cut off", "outcome_unknown": true,
        });
        let text = gc_scratch_text(&failed, true);
        assert!(text.contains("not checked. cut off"), "{text}");
        assert!(text.contains("Some may already be removed"), "{text}");
        let not_asked = serde_json::json!({"status": "not-requested"});
        assert!(gc_scratch_text(&not_asked, false).is_empty());
    }

    #[test]
    fn gc_requires_an_explicit_apply_to_remove_anything() {
        let (_, apply, _, _) = gc_parts(&["rch", "gc", "--apply"]);
        assert!(apply);
        // `--dry-run` is still accepted for scripts that pass it...
        let (dry_run, apply, _, _) = gc_parts(&["rch", "gc", "--dry-run"]);
        assert!(dry_run && !apply);
        let (dry_run, apply, _, _) = gc_parts(&["rch", "gc", "-n"]);
        assert!(dry_run && !apply);
        // ...but asking for both at once is a mistake, not a silent winner.
        assert!(
            Cli::try_parse_from(["rch", "gc", "--dry-run", "--apply"]).is_err(),
            "--dry-run and --apply must conflict rather than one quietly winning"
        );
    }

    /// The scan root set is configurable from the command line, so an operator
    /// can reach a runtime root rch does not derive on its own.
    #[test]
    fn gc_accepts_repeatable_root_flags() {
        let (_, _, workers, roots) = gc_parts(&[
            "rch",
            "gc",
            "--root",
            "/mnt/big/rch",
            "--root",
            "/srv/rch",
            "--workers",
            "hz2",
        ]);
        assert_eq!(roots, vec!["/mnt/big/rch", "/srv/rch"]);
        assert_eq!(workers, vec!["hz2"]);
    }

    /// The root set gc will scan is derived from the values that CREATE the
    /// dirs, plus configuration — never from a second hardcoded list.
    #[test]
    fn gc_root_set_is_configurable_and_covers_the_worker_temp_base() {
        use rch_common::gc_roots::{GcRootSource, derive_gc_roots};

        let pooled = rch_common::remediation_config::PooledTargetConfig {
            gc_extra_roots: vec!["/mnt/big/rch".to_string()],
            ..Default::default()
        };
        let set = derive_gc_roots(&pooled, &["/srv/rch".to_string()]);

        assert_eq!(
            set.scan_bases(),
            vec![
                pooled.remote_base.clone(),
                "/mnt/big/rch".to_string(),
                "/srv/rch".to_string()
            ]
        );
        assert!(
            set.roots
                .iter()
                .any(|r| r.source == GcRootSource::WorkerTempBase),
            "the worker temp base — where rch-cargo-cache-* lives — must always be scanned"
        );
    }

    #[track_caller]
    fn fail_expected(message: &str) {
        assert!(std::hint::black_box(false), "{message}");
    }

    fn assert_golden_json(
        actual: serde_json::Value,
        expected: &serde_json::Value,
        fixture_path: &str,
    ) {
        if &actual == expected {
            return;
        }

        let actual_json = serde_json::to_string_pretty(&actual).expect("actual JSON renders");
        let expected_json = serde_json::to_string_pretty(expected).expect("expected JSON renders");
        panic! { // ubs:ignore — golden-test assertion; never reached by CLI execution.
            "golden mismatch in {fixture_path}\n\
             expected_blake3={}\n\
             actual_blake3={}\n\
             bless path: review the semantic diff, update the fixture expected_* field, \
             and record both hashes in the Beads closeout.\n\
             expected:\n{expected_json}\n\
             actual:\n{actual_json}",
            blake3::hash(expected_json.as_bytes()),
            blake3::hash(actual_json.as_bytes())
        };
    }

    // -------------------------------------------------------------------------
    // CLI Parsing Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_no_args() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.verbose);
        assert!(!cli.quiet);
        assert!(!cli.json);
        assert_eq!(cli.color, "auto");
    }

    #[test]
    fn cli_parses_exec_clean_overlay_paths() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--base",
            "HEAD",
            "--clean-overlay",
            "--overlay-path",
            "src/lib.rs",
            "--overlay-path",
            "tests/slice.rs",
            "--",
            "cargo",
            "test",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Exec {
                base,
                dependency_base: _,
                clean_overlay,
                overlay_path,
                no_overlay,
                source_content_receipt,
                sync_only,
                job,
                result_dir,
                result_digest: _,
                result_dest: _,
                fresh_result_dirs,
                require_tool: _,
                worker: _,
                require_remote: _,
                detach,
                command,
            }) => {
                assert!(!detach);
                assert_eq!(base.as_deref(), Some("HEAD"));
                assert!(clean_overlay);
                assert_eq!(
                    overlay_path,
                    vec![PathBuf::from("src/lib.rs"), PathBuf::from("tests/slice.rs")]
                );
                assert!(!no_overlay);
                assert!(!source_content_receipt);
                assert!(!sync_only);
                assert!(!job);
                assert!(result_dir.is_empty());
                assert!(!fresh_result_dirs);
                assert_eq!(command, vec!["cargo", "test"]);
            }
            _ => fail_expected("Expected clean-overlay exec command"),
        }
    }

    #[test]
    fn cli_parses_exec_clean_base_without_overlay() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--base",
            "HEAD",
            "--clean-overlay",
            "--no-overlay",
            "--dependency-base",
            "../dep=HEAD",
            "--",
            "cargo",
            "check",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Exec {
                base,
                dependency_base,
                clean_overlay,
                overlay_path,
                no_overlay,
                source_content_receipt,
                sync_only,
                job,
                result_dir,
                result_digest: _,
                result_dest: _,
                fresh_result_dirs,
                require_tool: _,
                worker: _,
                require_remote: _,
                detach: _,
                command,
            }) => {
                assert_eq!(base.as_deref(), Some("HEAD"));
                assert_eq!(dependency_base, vec!["../dep=HEAD"]);
                assert!(clean_overlay);
                assert!(overlay_path.is_empty());
                assert!(no_overlay);
                assert!(!source_content_receipt);
                assert!(!sync_only);
                assert!(!job);
                assert!(result_dir.is_empty());
                assert!(!fresh_result_dirs);
                assert_eq!(command, vec!["cargo", "check"]);
            }
            _ => fail_expected("Expected base-only clean-overlay exec command"),
        }
    }

    #[test]
    fn cli_rejects_clean_overlay_path_with_no_overlay() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from([
            "rch",
            "exec",
            "--base",
            "HEAD",
            "--clean-overlay",
            "--overlay-path",
            "src/lib.rs",
            "--no-overlay",
            "--",
            "cargo",
            "check",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn exec_help_declares_clean_overlay_capability_flags() {
        let _guard = test_guard!();
        let mut command = Cli::command();
        let exec = command
            .find_subcommand_mut("exec")
            .expect("exec subcommand");
        let help = exec.render_long_help().to_string();
        for flag in [
            "--worker",
            "--base",
            "--clean-overlay",
            "--overlay-path",
            "--no-overlay",
            "--source-content-receipt",
            "--job",
            "--result-dir",
            "--result-digest",
        ] {
            assert!(help.contains(flag), "exec help missing {flag}: {help}");
        }
    }

    #[test]
    fn explicit_tools_remain_compiler_requirements_without_job_bypass() {
        let _guard = test_guard!();
        for verb in ["exec", "admit"] {
            let cli = Cli::try_parse_from([
                "rch",
                verb,
                "--require-tool",
                "cargo-xwin",
                "--require-tool",
                "llvm-ar",
                "--",
                "cargo",
                "xwin",
                "build",
                "--release",
            ])
            .unwrap();
            match cli.command {
                Some(Commands::Exec {
                    require_tool, job, ..
                })
                | Some(Commands::Admit {
                    require_tool, job, ..
                }) => {
                    assert!(!job);
                    assert_eq!(require_tool, vec!["cargo-xwin", "llvm-ar"]);
                }
                _ => fail_expected("Expected normal compiler requirements"),
            }
            for name in ["", "tool one", "one,two", "tool=value", "tool\n"] {
                assert!(
                    Cli::try_parse_from([
                        "rch",
                        verb,
                        "--require-tool",
                        name,
                        "--",
                        "cargo",
                        "build",
                    ])
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn cli_parses_exact_exec_worker_for_native_compilation() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--worker",
            "native-worker",
            "--base",
            "HEAD",
            "--clean-overlay",
            "--no-overlay",
            "--",
            "cargo",
            "build",
            "--release",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Exec {
                worker,
                clean_overlay,
                no_overlay,
                command,
                job,
                ..
            }) => {
                assert_eq!(worker, Some(rch_common::WorkerId::new("native-worker")));
                assert!(clean_overlay && no_overlay);
                assert!(!job);
                assert_eq!(command, vec!["cargo", "build", "--release"]);
            }
            _ => fail_expected("Expected exact-worker native compilation"),
        }
    }

    #[test]
    fn cli_rejects_empty_or_multiple_exec_worker_ids() {
        let _guard = test_guard!();
        for worker in ["", " ", "one,two", "one two", "one\ntwo", "worker\0"] {
            assert!(
                Cli::try_parse_from(["rch", "exec", "--worker", worker, "--", "cargo", "build",])
                    .is_err(),
                "accepted malformed worker {worker:?}"
            );
        }
    }

    #[test]
    fn cli_parses_exec_source_content_receipt() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--source-content-receipt",
            "--",
            "cargo",
            "check",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Exec {
                base,
                clean_overlay,
                overlay_path,
                no_overlay,
                source_content_receipt,
                job,
                result_dir,
                command,
                ..
            }) => {
                assert!(base.is_none());
                assert!(!clean_overlay);
                assert!(overlay_path.is_empty());
                assert!(!no_overlay);
                assert!(source_content_receipt);
                assert!(!job);
                assert!(result_dir.is_empty());
                assert_eq!(command, vec!["cargo", "check"]);
            }
            _ => fail_expected("Expected source-content receipt exec command"),
        }
    }

    #[test]
    fn cli_parses_source_content_receipt_with_clean_overlay() {
        let _guard = test_guard!();
        for (selection, expected_overlay, expected_dependencies) in [
            (vec!["--no-overlay"], None, Vec::<String>::new()),
            (
                vec!["--overlay-path", "src/lib.rs"],
                Some("src/lib.rs"),
                vec![],
            ),
            (
                vec!["--no-overlay", "--dependency-base", "../dep=HEAD"],
                None,
                vec!["../dep=HEAD".to_owned()],
            ),
        ] {
            let mut args = vec!["rch", "exec", "--base", "HEAD", "--clean-overlay"];
            args.extend(selection);
            args.extend(["--source-content-receipt", "--", "cargo", "check"]);
            match Cli::try_parse_from(args).unwrap().command {
                Some(Commands::Exec {
                    base,
                    clean_overlay,
                    no_overlay,
                    overlay_path,
                    dependency_base,
                    source_content_receipt,
                    command,
                    ..
                }) => {
                    assert_eq!(base.as_deref(), Some("HEAD"));
                    assert!(clean_overlay && source_content_receipt);
                    assert_eq!(no_overlay, expected_overlay.is_none());
                    assert_eq!(
                        overlay_path,
                        expected_overlay
                            .map(PathBuf::from)
                            .into_iter()
                            .collect::<Vec<_>>()
                    );
                    assert_eq!(dependency_base, expected_dependencies);
                    assert_eq!(command, ["cargo", "check"]);
                }
                _ => fail_expected("Expected clean-overlay source-content receipt command"),
            }
        }
    }

    #[test]
    fn cli_parses_exec_require_remote_flag() {
        let _guard = test_guard!();
        let parsed = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Some(Commands::Exec {
                require_remote,
                job,
                command,
                ..
            }) => (require_remote, job, command),
            _ => panic!("expected Commands::Exec for {args:?}"), // ubs:ignore — test assertion for an unexpected parser result.
        };
        assert_eq!(
            parsed(&["rch", "exec", "--", "true"]),
            (false, false, vec!["true".to_string()])
        );
        assert_eq!(
            parsed(&["rch", "exec", "--require-remote", "--", "true"]),
            (true, false, vec!["true".to_string()])
        );
        // With --job the non-compilation command runs on a worker or fails;
        // the flag is redundant there but accepted.
        assert_eq!(
            parsed(&["rch", "exec", "--job", "--require-remote", "--", "true"]),
            (true, true, vec!["true".to_string()])
        );
    }

    #[test]
    fn cli_parses_source_sync_with_exact_worker_and_build_command() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "--json",
            "exec",
            "--sync-only",
            "--worker",
            "build-worker",
            "--require-tool",
            "clang",
            "--require-remote",
            "--",
            "cargo",
            "build",
            "--release",
            "--package",
            "project",
        ])
        .unwrap();
        assert!(cli.json);
        let Some(Commands::Exec {
            sync_only,
            worker,
            require_tool,
            require_remote,
            command,
            ..
        }) = cli.command
        else {
            panic!("expected source-only exec command");
        };
        assert!(sync_only && require_remote);
        assert_eq!(worker, Some(rch_common::WorkerId::new("build-worker")));
        assert_eq!(require_tool, ["clang"]);
        assert_eq!(
            command,
            ["cargo", "build", "--release", "--package", "project"]
        );
        assert!(Cli::try_parse_from(["rch", "exec", "--sync-only"]).is_err());
    }

    #[test]
    fn cli_rejects_source_sync_with_execution_or_ephemeral_source_options() {
        let _guard = test_guard!();
        for incompatible in [
            vec!["--job"],
            vec!["--result-dir", "reports"],
            vec!["--result-dest", "/tmp/reports"],
            vec!["--fresh-result-dirs"],
            vec!["--clean-overlay"],
            vec!["--source-content-receipt"],
            vec!["--base", "HEAD"],
            vec!["--dependency-base", "../dep=HEAD"],
            vec!["--overlay-path", "src/lib.rs"],
            vec!["--no-overlay"],
        ] {
            let mut arguments = vec!["rch", "exec", "--sync-only"];
            arguments.extend(incompatible);
            arguments.extend(["--", "cargo", "check"]);
            let Err(error) = Cli::try_parse_from(&arguments) else {
                panic!("expected a parser error for {arguments:?}");
            };
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "unexpected parser error for {arguments:?}: {error}"
            );
        }
    }

    #[test]
    fn cli_keeps_source_sync_opt_in_and_preserves_command_arguments() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "exec", "--", "cargo", "test", "--", "--sync-only"])
            .unwrap();
        let Some(Commands::Exec {
            sync_only, command, ..
        }) = cli.command
        else {
            panic!("expected ordinary exec command");
        };
        assert!(!sync_only);
        assert_eq!(command, ["cargo", "test", "--", "--sync-only"]);
    }

    #[test]
    fn cli_parses_exec_job_flag() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "exec", "--job", "--", "pytest", "-x", "-q"]).unwrap();
        match cli.command {
            Some(Commands::Exec {
                base,
                clean_overlay,
                overlay_path,
                no_overlay,
                source_content_receipt,
                job,
                result_dir,
                command,
                ..
            }) => {
                assert!(job, "--job must parse as explicit job admission");
                assert!(base.is_none());
                assert!(!clean_overlay);
                assert!(overlay_path.is_empty());
                assert!(!no_overlay);
                assert!(!source_content_receipt);
                assert!(result_dir.is_empty());
                assert_eq!(command, vec!["pytest", "-x", "-q"]);
            }
            _ => fail_expected("Expected job-mode exec command"),
        }
    }

    #[test]
    fn cli_rejects_job_with_clean_overlay() {
        let _guard = test_guard!();
        // Job mode and clean-overlay are disjoint admission modes: an overlay
        // is a Cargo-source guarantee a non-compilation job cannot make.
        let result = Cli::try_parse_from([
            "rch",
            "exec",
            "--job",
            "--base",
            "HEAD",
            "--clean-overlay",
            "--no-overlay",
            "--",
            "pytest",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_rejects_job_with_clean_overlay_family_flags() {
        let _guard = test_guard!();
        // bd-ythy6: without --clean-overlay these used to parse, because clap
        // drops a `requires` whose target conflicts with a present arg, and
        // then failed at run time as RCH-E504 "internal state". The conflict
        // error's usage line must not suggest the rejected flags either.
        for flags in [
            &["--base", "HEAD", "--no-overlay"][..],
            &["--base", "HEAD"][..],
            &["--no-overlay"][..],
            &["--overlay-path", "src/lib.rs"][..],
            &["--dependency-base", "../dep=HEAD"][..],
            &["--base", "HEAD", "--clean-overlay", "--no-overlay"][..],
        ] {
            let mut args = vec!["rch", "exec", "--job"];
            args.extend_from_slice(flags);
            args.extend_from_slice(&["--", "pytest"]);
            let result = Cli::try_parse_from(&args);
            assert!(result.is_err(), "{flags:?} must be refused with --job");
            let Err(err) = result else { continue };
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{flags:?}"
            );
            let usage = err.render().to_string();
            let usage = usage
                .lines()
                .find(|line| line.contains("Usage:"))
                .unwrap_or_default();
            for rejected in [
                "--base",
                "--clean-overlay",
                "--no-overlay",
                "--overlay-path",
            ] {
                assert!(
                    !(usage.contains("--job") && usage.contains(rejected)),
                    "{flags:?}: usage suggests --job with {rejected}: {usage}"
                );
            }
        }
    }

    #[test]
    fn cli_parses_exec_result_dir_repeatable() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--job",
            "--result-dir",
            "results/shard-a",
            "--result-dir",
            "fuzz/corpus",
            "--",
            "./run_fuzzer.sh",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Exec {
                job,
                result_dir,
                command,
                ..
            }) => {
                assert!(job);
                assert_eq!(
                    result_dir,
                    vec![
                        PathBuf::from("results/shard-a"),
                        PathBuf::from("fuzz/corpus")
                    ],
                    "--result-dir must be repeatable and order-preserving"
                );
                assert_eq!(command, vec!["./run_fuzzer.sh"]);
            }
            _ => fail_expected("Expected job-mode exec with result dirs"),
        }
    }

    #[test]
    fn result_digest_preserves_job_arguments_and_destination_modes() {
        let _guard = test_guard!();
        let workload = [
            "./verify.sh",
            "--result-digest",
            "literal",
            "",
            "two words",
            "--",
        ];
        for format in ["--json", "--format=toon"] {
            let cli = Cli::try_parse_from(
                [
                    "rch",
                    format,
                    "exec",
                    "--job",
                    "--result-dir=reports",
                    "--result-digest",
                    "reports/z",
                    "--result-digest=reports/a file",
                    "--fresh-result-dirs",
                    "--result-dest=/var/tmp/outputs",
                    "--",
                ]
                .into_iter()
                .chain(workload),
            )
            .unwrap();
            let Some(Commands::Exec {
                job,
                result_dir,
                result_digest,
                result_dest,
                fresh_result_dirs,
                command,
                ..
            }) = cli.command
            else {
                panic!("expected exec");
            };
            assert!(job && fresh_result_dirs);
            assert_eq!(result_dir, [PathBuf::from("reports")]);
            assert_eq!(
                result_digest,
                [PathBuf::from("reports/z"), PathBuf::from("reports/a file")]
            );
            assert_eq!(result_dest, Some(PathBuf::from("/var/tmp/outputs")));
            assert_eq!(command, workload);
        }
        let feature = build_capabilities_output()
            .features
            .into_iter()
            .find(|f| f.name == "job-result-digests-v1")
            .unwrap();
        assert_eq!(feature.enabled, cfg!(unix));
    }

    #[test]
    fn result_digest_rejects_unsupported_forms_before_dispatch() {
        let _guard = test_guard!();
        for flags in [
            &["--result-dir=reports"][..],
            &["--job"],
            &["--job", "--result-dir=reports", "--sync-only"],
            &["--job", "--result-dir=reports", "--detach"],
            &["--job", "--result-dir=reports", "--clean-overlay"],
            &["--job", "--result-dir=reports", "--source-content-receipt"],
            &[
                "--job",
                "--result-dir=reports",
                "--result-digests=reports/typo",
            ],
        ] {
            let args = ["rch", "--json", "exec"]
                .into_iter()
                .chain(flags.iter().copied())
                .chain(["--result-digest=reports/test", "--", "./verify.sh"]);
            assert!(Cli::try_parse_from(args).is_err(), "{flags:?}");
        }
    }

    #[test]
    fn cli_rejects_result_dir_without_job() {
        let _guard = test_guard!();
        // Declared result directories are a job-admission feature (bd-p0yoo):
        // ordinary compilation execs keep their artifact contract unchanged.
        let result = Cli::try_parse_from([
            "rch",
            "exec",
            "--result-dir",
            "results",
            "--",
            "cargo",
            "build",
        ]);
        assert!(
            result.is_err(),
            "--result-dir without --job must be refused"
        );
    }

    #[test]
    fn cli_parses_external_job_result_destination() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--job",
            "--result-dir",
            "reports/shard-a",
            "--result-dir",
            "crashes",
            "--result-dest",
            "/var/tmp/job-output",
            "--",
            "./verify.sh",
        ])
        .unwrap();
        let Some(Commands::Exec {
            job,
            result_dir,
            result_dest,
            command,
            ..
        }) = cli.command
        else {
            panic!("expected an exec command");
        };
        assert!(job);
        assert_eq!(
            result_dir,
            [PathBuf::from("reports/shard-a"), PathBuf::from("crashes")]
        );
        assert_eq!(result_dest, Some(PathBuf::from("/var/tmp/job-output")));
        assert_eq!(command, ["./verify.sh"]);
    }

    #[test]
    fn cli_rejects_result_destination_without_declared_job_outputs() {
        let _guard = test_guard!();
        for arguments in [
            vec!["rch", "exec", "--result-dest", "/tmp/output", "--", "true"],
            vec![
                "rch",
                "exec",
                "--job",
                "--result-dest",
                "/tmp/output",
                "--",
                "true",
            ],
            vec![
                "rch",
                "exec",
                "--result-dir",
                "reports",
                "--result-dest",
                "/tmp/output",
                "--",
                "true",
            ],
        ] {
            assert!(Cli::try_parse_from(&arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn cli_parses_fresh_result_directories_with_optional_external_destination() {
        let _guard = test_guard!();
        for external_destination in [false, true] {
            let mut arguments = vec![
                "rch",
                "exec",
                "--job",
                "--result-dir",
                "reports/current",
                "--result-dir",
                "crashes",
                "--fresh-result-dirs",
            ];
            if external_destination {
                arguments.extend(["--result-dest", "/var/tmp/current-results"]);
            }
            arguments.extend(["--", "./verify.sh"]);
            let cli = Cli::try_parse_from(arguments).unwrap();
            let Some(Commands::Exec {
                job,
                result_dir,
                result_dest,
                fresh_result_dirs,
                command,
                ..
            }) = cli.command
            else {
                panic!("expected fresh-result job execution");
            };
            assert!(job && fresh_result_dirs);
            assert_eq!(
                result_dir,
                [PathBuf::from("reports/current"), PathBuf::from("crashes")]
            );
            assert_eq!(
                result_dest,
                external_destination.then(|| PathBuf::from("/var/tmp/current-results"))
            );
            assert_eq!(command, ["./verify.sh"]);
        }
    }

    #[test]
    fn cli_rejects_fresh_result_directories_without_declared_job_outputs() {
        let _guard = test_guard!();
        for arguments in [
            vec!["rch", "exec", "--fresh-result-dirs", "--", "true"],
            vec!["rch", "exec", "--job", "--fresh-result-dirs", "--", "true"],
            vec![
                "rch",
                "exec",
                "--result-dir",
                "reports",
                "--fresh-result-dirs",
                "--",
                "true",
            ],
        ] {
            assert!(Cli::try_parse_from(&arguments).is_err(), "{arguments:?}");
        }
        let cli = Cli::try_parse_from([
            "rch",
            "exec",
            "--job",
            "--result-dir",
            "reports",
            "--",
            "true",
        ])
        .unwrap();
        let Some(Commands::Exec {
            fresh_result_dirs, ..
        }) = cli.command
        else {
            panic!("expected ordinary job execution");
        };
        assert!(
            !fresh_result_dirs,
            "ordinary jobs preserve their output policy"
        );
    }

    #[test]
    fn cli_rejects_job_with_source_content_receipt() {
        let _guard = test_guard!();
        // Receipt mode resolves the active Cargo path-dependency closure; a
        // non-compilation job has no such closure to prove.
        let result = Cli::try_parse_from([
            "rch",
            "exec",
            "--job",
            "--source-content-receipt",
            "--",
            "pytest",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_parses_verbose_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "-v"]).unwrap();
        assert!(cli.verbose);
        assert!(!cli.quiet);
    }

    #[test]
    fn cli_parses_verbose_long_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--verbose"]).unwrap();
        assert!(cli.verbose);
    }

    #[test]
    fn cli_parses_quiet_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "-q"]).unwrap();
        assert!(cli.quiet);
        assert!(!cli.verbose);
    }

    #[test]
    fn cli_parses_quiet_long_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--quiet"]).unwrap();
        assert!(cli.quiet);
    }

    #[test]
    fn cli_parses_json_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--json"]).unwrap();
        assert!(cli.json);
    }

    #[test]
    fn cli_parses_format_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--format", "toon"]).unwrap();
        assert_eq!(cli.format.as_deref(), Some("toon"));
    }

    #[test]
    fn cli_parses_color_always() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--color", "always"]).unwrap();
        assert_eq!(cli.color, "always");
    }

    #[test]
    fn cli_parses_color_never() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--color", "never"]).unwrap();
        assert_eq!(cli.color, "never");
    }

    #[test]
    fn cli_parses_color_auto() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--color", "auto"]).unwrap();
        assert_eq!(cli.color, "auto");
    }

    #[test]
    fn cli_parses_no_color_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--no-color"]).unwrap();
        assert!(cli.no_color);
    }

    #[test]
    fn cli_parses_json_typo_aliases() {
        let _guard = test_guard!();
        let jsno = Cli::try_parse_from(["rch", "--jsno"]).unwrap();
        let jason = Cli::try_parse_from(["rch", "--jason"]).unwrap();
        assert!(jsno.json);
        assert!(jason.json);
    }

    #[test]
    fn cli_parses_robot_triage_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--robot-triage"]).unwrap();
        assert!(cli.robot_triage);
    }

    #[test]
    fn cli_parses_capabilities_command() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "capabilities"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Capabilities)));
    }

    #[test]
    fn cli_parses_robot_docs_guide() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "robot-docs", "guide"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::RobotDocs {
                action: RobotDocsAction::Guide
            })
        ));
    }

    // -------------------------------------------------------------------------
    // Daemon Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_daemon_start() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "start"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Start,
            }) => {}
            _ => fail_expected("Expected daemon start command"),
        }
    }

    #[test]
    fn cli_parses_daemon_stop() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "stop"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Stop { yes, .. },
            }) => {
                assert!(!yes, "yes should default to false");
            }
            _ => fail_expected("Expected daemon stop command"),
        }
    }

    #[test]
    fn cli_parses_daemon_stop_with_yes() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "stop", "--yes"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Stop { yes, .. },
            }) => {
                assert!(yes, "yes should be true");
            }
            _ => fail_expected("Expected daemon stop --yes command"),
        }
    }

    #[test]
    fn cli_parses_daemon_restart() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "restart"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Restart { yes, .. },
            }) => {
                assert!(!yes, "yes should default to false");
            }
            _ => fail_expected("Expected daemon restart command"),
        }
    }

    #[test]
    fn cli_parses_daemon_restart_with_yes() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "restart", "-y"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Restart { yes, .. },
            }) => {
                assert!(yes, "yes should be true with -y flag");
            }
            _ => fail_expected("Expected daemon restart -y command"),
        }
    }

    #[test]
    fn cli_parses_daemon_status() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "status"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Status,
            }) => {}
            _ => fail_expected("Expected daemon status command"),
        }
    }

    #[test]
    fn cli_parses_daemon_logs_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "logs"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Logs { lines },
            }) => {
                assert_eq!(lines, 50);
            }
            _ => fail_expected("Expected daemon logs command"),
        }
    }

    #[test]
    fn cli_parses_daemon_logs_custom_lines() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "logs", "-n", "100"]).unwrap();
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Logs { lines },
            }) => {
                assert_eq!(lines, 100);
            }
            _ => fail_expected("Expected daemon logs command"),
        }
    }

    // -------------------------------------------------------------------------
    // Workers Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn worker_toolchains_is_a_scoped_preview_with_no_way_to_remove() {
        let _guard = test_guard!();
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["rch", "workers", "toolchains"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["one", "--all"]).is_err());
        assert!(parse(&["--all", "--apply"]).is_err());
        assert!(parse(&["--all", "--used-within-days", "0"]).is_err());
        match parse(&["vmi1"]).unwrap().command {
            Some(Commands::Workers {
                action:
                    WorkersAction::Toolchains {
                        worker,
                        all,
                        used_within_days,
                        worker_timeout,
                    },
            }) => {
                assert_eq!(worker.as_deref(), Some("vmi1"));
                assert!(!all);
                assert_eq!(used_within_days, 14);
                assert_eq!(worker_timeout, 150);
            }
            _ => fail_expected("Expected workers toolchains command"),
        }
        match parse(&["--all", "--used-within-days", "30"])
            .unwrap()
            .command
        {
            Some(Commands::Workers {
                action:
                    WorkersAction::Toolchains {
                        worker: None,
                        all: true,
                        used_within_days: 30,
                        ..
                    },
            }) => {}
            _ => fail_expected("Expected workers toolchains --all"),
        }
    }

    #[test]
    fn mirror_state_requires_an_explicit_scope_and_uses_the_worker_staging_override() {
        let _guard = test_guard!();
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["rch", "workers", "stale-mirror-state"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["one", "--all"]).is_err());
        assert!(parse(&["one", "--apply"]).is_err());
        assert!(parse(&["--all", "--worker-timeout", "0"]).is_err());
        assert!(parse(&["--all"]).is_ok());
        let policy = rch_common::path_topology::PathTopologyPolicy::default();
        let mut worker = rch_common::WorkerConfig {
            remote_base: Some("/mnt/builds/rch".into()),
            ..Default::default()
        };
        let transfer = rch_common::TransferConfig::default();
        assert_eq!(
            mirror_state_root(&worker, &policy, &transfer).unwrap(),
            policy.canonical_root().to_str().unwrap()
        );
        let policy = policy.with_off_root(true);
        let root = mirror_state_root(&worker, &policy, &transfer).unwrap();
        assert!(root.starts_with("/mnt/builds/rch/offroot/"));
        worker.tags.push("os:windows".into());
        assert!(mirror_state_root(&worker, &policy, &transfer).is_err());
    }

    #[test]
    fn cli_parses_workers_list() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "list"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::List { speedscore },
            }) => {
                assert!(!speedscore);
            }
            _ => fail_expected("Expected workers list command"),
        }
    }

    #[test]
    fn cli_parses_workers_capabilities() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "capabilities"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Capabilities { refresh, command },
            }) => {
                assert!(!refresh);
                assert!(command.is_none());
            }
            _ => fail_expected("Expected workers capabilities command"),
        }
    }

    #[test]
    fn cli_parses_workers_capabilities_with_flags() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "workers",
            "capabilities",
            "--refresh",
            "--command",
            "bun test",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Capabilities { refresh, command },
            }) => {
                assert!(refresh);
                assert_eq!(command.as_deref(), Some("bun test"));
            }
            _ => fail_expected("Expected workers capabilities command"),
        }
    }

    #[test]
    fn cli_workers_policy_requires_one_named_worker() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "policy", "parked", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Workers { action: WorkersAction::Policy { worker } }) if worker == "parked"
        ));
        for args in [vec![], vec!["--all"], vec!["one", "two"]] {
            assert!(
                Cli::try_parse_from(["rch", "workers", "policy"].into_iter().chain(args)).is_err()
            );
        }
    }

    #[test]
    fn cli_parses_workers_probe_specific() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "probe", "css"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Probe { worker, all, .. },
            }) => {
                assert_eq!(worker, Some("css".to_string()));
                assert!(!all);
            }
            _ => fail_expected("Expected workers probe command"),
        }
    }

    #[test]
    fn cli_parses_workers_probe_all() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "probe", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Probe { worker, all, .. },
            }) => {
                assert!(worker.is_none());
                assert!(all);
            }
            _ => fail_expected("Expected workers probe command"),
        }
    }

    #[test]
    fn cli_parses_explicit_disabled_worker_reviews_and_rejects_invalid_disk_floors() {
        let _guard = test_guard!();
        for (value, expected) in [
            (
                "connectivity",
                commands::types::DisabledWorkerCheck::Connectivity,
            ),
            ("cpu-v3", commands::types::DisabledWorkerCheck::CpuV3),
        ] {
            let cli =
                Cli::try_parse_from(["rch", "workers", "probe", "css", "--verify-disabled", value])
                    .unwrap();
            let Some(Commands::Workers {
                action:
                    WorkersAction::Probe {
                        verify_disabled,
                        min_free_gib,
                        ..
                    },
            }) = cli.command
            else {
                panic!("expected worker probe");
            };
            assert_eq!(verify_disabled, Some(expected));
            assert_eq!(min_free_gib, None);
        }
        let cli = Cli::try_parse_from([
            "rch",
            "workers",
            "probe",
            "--all",
            "--verify-disabled",
            "disk",
            "--min-free-gib",
            "16.5",
        ])
        .unwrap();
        let Some(Commands::Workers {
            action:
                WorkersAction::Probe {
                    verify_disabled,
                    min_free_gib,
                    ..
                },
        }) = cli.command
        else {
            panic!("expected worker probe");
        };
        assert_eq!(
            verify_disabled,
            Some(commands::types::DisabledWorkerCheck::Disk)
        );
        assert_eq!(min_free_gib, Some(16.5));
        assert!(
            Cli::try_parse_from([
                "rch",
                "workers",
                "probe",
                "css",
                "--verify-disabled",
                "disk"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["rch", "workers", "probe", "css", "--min-free-gib", "16"])
                .is_err()
        );
        for invalid in ["0", "-1", "NaN", "inf", "1e999", "16GiB"] {
            assert!(
                Cli::try_parse_from([
                    "rch",
                    "workers",
                    "probe",
                    "css",
                    "--verify-disabled",
                    "disk",
                    "--min-free-gib",
                    invalid
                ])
                .is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn cli_parses_workers_benchmark() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "benchmark"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Benchmark { worker_id, all },
            }) => {
                assert!(worker_id.is_none(), "default has no worker_id");
                assert!(!all, "default has no --all");
            }
            _ => fail_expected("Expected workers benchmark command"),
        }
    }

    #[test]
    fn cli_parses_workers_benchmark_with_worker_id() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "benchmark", "css"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Benchmark { worker_id, .. },
            }) => assert_eq!(worker_id, Some("css".to_string())),
            _ => fail_expected("Expected workers benchmark with worker id"),
        }
    }

    #[test]
    fn cli_rejects_workers_benchmark_force() {
        let _guard = test_guard!();
        let Err(error) = Cli::try_parse_from(["rch", "workers", "benchmark", "css", "--force"])
        else {
            panic!("benchmark accepted a no-op flag");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn cli_parses_workers_benchmark_all_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "benchmark", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Benchmark { worker_id, all },
            }) => {
                assert!(worker_id.is_none());
                assert!(all);
            }
            _ => fail_expected("Expected workers benchmark --all"),
        }
    }

    #[test]
    fn cli_rejects_workers_benchmark_worker_id_and_all() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "workers", "benchmark", "css", "--all"]);
        assert!(
            result.is_err(),
            "worker_id and --all are mutually exclusive"
        );
    }

    #[test]
    fn cli_parses_workers_compare() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "compare", "css", "dlx"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Compare { worker_ids },
            }) => assert_eq!(worker_ids, vec!["css".to_string(), "dlx".to_string()]),
            _ => fail_expected("Expected workers compare command"),
        }
    }

    #[test]
    fn cli_parses_workers_compare_three_workers() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "compare", "css", "dlx", "vmi1"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Compare { worker_ids },
            }) => assert_eq!(
                worker_ids,
                vec!["css".to_string(), "dlx".to_string(), "vmi1".to_string()]
            ),
            _ => fail_expected("Expected workers compare with 3 workers"),
        }
    }

    #[test]
    fn cli_rejects_workers_compare_with_one_worker() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "workers", "compare", "css"]);
        assert!(
            result.is_err(),
            "compare requires at least 2 worker ids (num_args = 2..)"
        );
    }

    #[test]
    fn cli_parses_workers_drain() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "drain", "css"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action:
                    WorkersAction::Drain {
                        worker,
                        allow_pinned,
                        ..
                    },
            }) => {
                assert_eq!(worker, "css");
                assert!(!allow_pinned);
            }
            _ => fail_expected("Expected workers drain command"),
        }
        let cli =
            Cli::try_parse_from(["rch", "workers", "drain", "css", "--allow-pinned"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Workers {
                action: WorkersAction::Drain {
                    allow_pinned: true,
                    ..
                },
            })
        ));
    }

    #[test]
    fn cli_parses_workers_enable() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "enable", "css"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Enable { worker },
            }) => {
                assert_eq!(worker, "css");
            }
            _ => fail_expected("Expected workers enable command"),
        }
    }

    #[test]
    fn cli_parses_timed_worker_disable_without_changing_permanent_disables() {
        for (duration, seconds) in [
            ("1", 1),
            ("30s", 30),
            ("30m", 1800),
            ("2h", 7200),
            ("1d", 86400),
        ] {
            let cli = Cli::try_parse_from([
                "rch",
                "workers",
                "disable",
                "css",
                "--for",
                duration,
                "--drain",
                "--reason",
                "maintenance",
                "--yes",
            ])
            .unwrap();
            match cli.command {
                Some(Commands::Workers {
                    action:
                        WorkersAction::Disable {
                            worker,
                            reason,
                            drain,
                            for_secs,
                            yes,
                        },
                }) => {
                    assert_eq!(worker, "css");
                    assert_eq!(reason.as_deref(), Some("maintenance"));
                    assert!(drain && yes);
                    assert_eq!(for_secs, Some(seconds));
                }
                _ => fail_expected("Expected timed worker disable"),
            }
        }
        let cli = Cli::try_parse_from(["rch", "workers", "disable", "css"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Workers {
                action: WorkersAction::Disable { for_secs: None, .. },
            })
        ));
    }

    #[test]
    fn cli_rejects_invalid_worker_disable_durations() {
        for duration in [
            "",
            "0",
            "0m",
            "-1",
            "+1",
            "1.5h",
            "1h30m",
            "30 m",
            "1w",
            "18446744073709551615",
            "18446744073709551615d",
        ] {
            assert!(
                Cli::try_parse_from(["rch", "workers", "disable", "css", "--for", duration])
                    .is_err(),
                "accepted invalid disable duration {duration:?}"
            );
        }
        assert!(
            Cli::try_parse_from([
                "rch", "workers", "disable", "css", "--for", "1h", "--for", "2h",
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_parses_workers_discover() {
        let _guard = test_guard!();
        assert!(Cli::try_parse_from(["rch", "workers", "discover", "--yes"]).is_err());
        let cli = Cli::try_parse_from(["rch", "workers", "discover", "--probe", "--add"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Discover { probe, add, yes },
            }) => {
                assert!(probe);
                assert!(add);
                assert!(!yes);
            }
            _ => fail_expected("Expected workers discover command"),
        }
    }

    #[test]
    fn cli_parses_workers_init() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "init"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Init { yes },
            }) => {
                assert!(!yes);
            }
            _ => fail_expected("Expected workers init command"),
        }
    }

    #[test]
    fn cli_parses_workers_init_with_yes() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "init", "--yes"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Init { yes },
            }) => {
                assert!(yes);
            }
            _ => fail_expected("Expected workers init command with --yes"),
        }
    }

    #[test]
    fn cli_parses_workers_init_short_yes_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "workers", "init", "-y"]).unwrap();
        match cli.command {
            Some(Commands::Workers {
                action: WorkersAction::Init { yes },
            }) => {
                assert!(yes);
            }
            _ => fail_expected("Expected workers init command with -y"),
        }
    }

    // -------------------------------------------------------------------------
    // Status Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_status_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "status"]).unwrap();
        match cli.command {
            Some(Commands::Status { workers, jobs, .. }) => {
                assert!(!workers);
                assert!(!jobs);
            }
            _ => fail_expected("Expected status command"),
        }
    }

    #[test]
    fn cli_parses_status_with_workers() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "status", "--workers"]).unwrap();
        match cli.command {
            Some(Commands::Status { workers, jobs, .. }) => {
                assert!(workers);
                assert!(!jobs);
            }
            _ => fail_expected("Expected status command"),
        }
    }

    #[test]
    fn cli_parses_status_with_jobs() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "status", "--jobs"]).unwrap();
        match cli.command {
            Some(Commands::Status { workers, jobs, .. }) => {
                assert!(!workers);
                assert!(jobs);
            }
            _ => fail_expected("Expected status command"),
        }
    }

    #[test]
    fn cli_parses_status_with_both() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "status", "--workers", "--jobs"]).unwrap();
        match cli.command {
            Some(Commands::Status { workers, jobs, .. }) => {
                assert!(workers);
                assert!(jobs);
            }
            _ => fail_expected("Expected status command"),
        }
    }

    #[test]
    fn cli_parses_status_with_fleet() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "status", "--fleet"]).unwrap();
        match cli.command {
            Some(Commands::Status {
                workers,
                jobs,
                fleet,
                remediation,
            }) => {
                assert!(!workers);
                assert!(!jobs);
                assert!(fleet);
                assert!(!remediation);
            }
            _ => fail_expected("Expected status command"),
        }
    }

    // -------------------------------------------------------------------------
    // Config Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_config_show() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "show"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Show { sources },
            }) => {
                assert!(!sources);
            }
            _ => fail_expected("Expected config show command"),
        }
    }

    #[test]
    fn cli_parses_config_show_sources() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "show", "--sources"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Show { sources },
            }) => {
                assert!(sources);
            }
            _ => fail_expected("Expected config show command"),
        }
    }

    #[test]
    fn cli_parses_config_get() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "get", "general.enabled"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Get { key, sources },
            }) => {
                assert_eq!(key, "general.enabled");
                assert!(!sources);
            }
            _ => fail_expected("Expected config get command"),
        }
    }

    #[test]
    fn cli_parses_config_get_sources() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "config", "get", "general.enabled", "--sources"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Get { key, sources },
            }) => {
                assert_eq!(key, "general.enabled");
                assert!(sources);
            }
            _ => fail_expected("Expected config get command"),
        }
    }

    // -------------------------------------------------------------------------
    // Diagnose Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_diagnose_single_arg() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "diagnose", "cargo build --release"]).unwrap();
        match cli.command {
            Some(Commands::Diagnose { command, dry_run }) => {
                assert_eq!(command, vec!["cargo build --release"]);
                assert!(!dry_run);
            }
            _ => fail_expected("Expected diagnose command"),
        }
    }

    #[test]
    fn cli_parses_diagnose_multi_arg() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "diagnose", "cargo", "build", "--release"]).unwrap();
        match cli.command {
            Some(Commands::Diagnose { command, dry_run }) => {
                assert_eq!(command, vec!["cargo", "build", "--release"]);
                assert!(!dry_run);
            }
            _ => fail_expected("Expected diagnose command"),
        }
    }

    #[test]
    fn cli_parses_diagnose_dry_run() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "diagnose", "--dry-run", "cargo", "build"]).unwrap();
        match cli.command {
            Some(Commands::Diagnose { command, dry_run }) => {
                assert_eq!(command, vec!["cargo", "build"]);
                assert!(dry_run);
            }
            _ => fail_expected("Expected diagnose command"),
        }
    }

    #[test]
    fn cli_parses_diagnose_dry_run_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "diagnose", "-n", "cargo", "build"]).unwrap();
        match cli.command {
            Some(Commands::Diagnose { command, dry_run }) => {
                assert_eq!(command, vec!["cargo", "build"]);
                assert!(dry_run);
            }
            _ => fail_expected("Expected diagnose command"),
        }
    }

    #[test]
    fn cli_parses_why_action_miss_and_refusal() {
        let _guard = test_guard!();
        let action_key = "ab".repeat(32);
        let cli = Cli::try_parse_from([
            "rch",
            "--json",
            "why",
            "action",
            &action_key,
            "--cas-root",
            "/tmp/rabs-cas",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Why {
                action: commands::why::WhyAction::Action { key, cas_root },
            }) => {
                assert_eq!(key, action_key);
                assert_eq!(cas_root, Some(std::path::PathBuf::from("/tmp/rabs-cas")));
            }
            _ => fail_expected("Expected why action command"),
        }
        let cli = Cli::try_parse_from([
            "rch",
            "why",
            "miss",
            "--prior",
            "p.json",
            "--current",
            "c.json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Why {
                action: commands::why::WhyAction::Miss { prior, current, .. },
            }) => {
                assert_eq!(prior.as_deref(), Some("p.json"));
                assert_eq!(current.as_deref(), Some("c.json"));
            }
            _ => fail_expected("Expected why miss command"),
        }
        let cli = Cli::try_parse_from([
            "rch",
            "--json",
            "why",
            "miss",
            "--prior-key",
            &action_key,
            "--current-key",
            &action_key,
            "--cas-root",
            "/tmp/rabs-cas",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Why {
                action:
                    commands::why::WhyAction::Miss {
                        prior_key,
                        current_key,
                        cas_root,
                        ..
                    },
            }) => {
                assert_eq!(prior_key.as_deref(), Some(action_key.as_str()));
                assert_eq!(current_key.as_deref(), Some(action_key.as_str()));
                assert_eq!(cas_root, Some(std::path::PathBuf::from("/tmp/rabs-cas")));
            }
            _ => fail_expected("Expected recorded why miss command"),
        }
        let cli =
            Cli::try_parse_from(["rch", "why", "refusal", "--outcome", "first-seen"]).unwrap();
        match cli.command {
            Some(Commands::Why {
                action: commands::why::WhyAction::Refusal { outcome },
            }) => {
                assert_eq!(outcome, "first-seen");
            }
            _ => fail_expected("Expected why refusal command"),
        }
        let cli = Cli::try_parse_from([
            "rch",
            "--json",
            "why",
            "fragmentation",
            "--cas-root",
            "/tmp/rabs-cas",
            "--limit",
            "250",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Why {
                action: commands::why::WhyAction::Fragmentation { cas_root, limit },
            }) => {
                assert_eq!(cas_root, Some(std::path::PathBuf::from("/tmp/rabs-cas")));
                assert_eq!(limit, 250);
            }
            _ => fail_expected("Expected why fragmentation command"),
        }
        let cli = Cli::try_parse_from([
            "rch",
            "--json",
            "rabs",
            "telemetry",
            "--cas-root",
            "/tmp/rabs-cas",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Telemetry { cas_root },
            }) => {
                assert_eq!(cas_root, Some(std::path::PathBuf::from("/tmp/rabs-cas")));
            }
            _ => fail_expected("Expected rabs telemetry command"),
        }
    }

    #[test]
    fn cli_parses_rabs_mode_canary_and_rollback() {
        let _guard = test_guard!();
        let mode_cli = Cli::try_parse_from([
            "rch",
            "--json",
            "rabs",
            "mode",
            "set",
            "serve-dependencies",
            "--scope",
            "repo:cohort-a",
            "--operation-id",
            "op-1",
        ])
        .unwrap();
        assert!(matches!(
            mode_cli.command,
            Some(Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Mode {
                    action: commands::rabs_gc::ModeAction::Set { .. }
                }
            })
        ));

        let rb_cli = Cli::try_parse_from([
            "rch",
            "--json",
            "rabs",
            "rollback",
            "--reason",
            "canary divergence",
            "--drained-in-flight",
            "3",
        ])
        .unwrap();
        assert!(matches!(
            rb_cli.command,
            Some(Commands::Rabs {
                action: commands::rabs_gc::RabsCommand::Rollback {
                    drained_in_flight: 3,
                    ..
                }
            })
        ));
    }

    #[test]
    fn cli_parses_config_init() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "init"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action:
                    ConfigAction::Init {
                        wizard,
                        non_interactive,
                    },
            }) => {
                assert!(!wizard);
                assert!(!non_interactive);
            }
            _ => fail_expected("Expected config init command"),
        }
    }

    #[test]
    fn cli_parses_config_init_wizard() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "init", "--wizard"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Init { wizard, .. },
            }) => {
                assert!(wizard);
            }
            _ => fail_expected("Expected config init command"),
        }
    }

    #[test]
    fn cli_parses_config_validate() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "validate"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Validate,
            }) => {}
            _ => fail_expected("Expected config validate command"),
        }
    }

    #[test]
    fn cli_parses_config_set() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "set", "log_level", "debug"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Set { key, value },
            }) => {
                assert_eq!(key, "log_level");
                assert_eq!(value, "debug");
            }
            _ => fail_expected("Expected config set command"),
        }
    }

    #[test]
    fn cli_parses_config_reset() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "reset", "general.enabled"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Reset { key },
            }) => {
                assert_eq!(key, "general.enabled");
            }
            _ => fail_expected("Expected config reset command"),
        }
    }

    #[test]
    fn cli_parses_config_export() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "export"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Export { format },
            }) => {
                assert_eq!(format, "shell");
            }
            _ => fail_expected("Expected config export command"),
        }
    }

    #[test]
    fn cli_parses_config_lint() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "lint"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Lint,
            }) => {}
            _ => fail_expected("Expected config lint command"),
        }
    }

    #[test]
    fn cli_parses_config_diff() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "config", "diff"]).unwrap();
        match cli.command {
            Some(Commands::Config {
                action: ConfigAction::Diff,
            }) => {}
            _ => fail_expected("Expected config diff command"),
        }
    }

    // -------------------------------------------------------------------------
    // Hook Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_hook_install() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "hook", "install"]).unwrap();
        match cli.command {
            Some(Commands::Hook {
                action: HookAction::Install { dry_run: false },
            }) => {}
            _ => fail_expected("Expected hook install command"),
        }
    }

    #[test]
    fn cli_parses_hook_uninstall() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "hook", "uninstall"]).unwrap();
        match cli.command {
            Some(Commands::Hook {
                action: HookAction::Uninstall { .. },
            }) => {}
            _ => fail_expected("Expected hook uninstall command"),
        }
    }

    #[test]
    fn cli_parses_hook_test() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "hook", "test"]).unwrap();
        match cli.command {
            Some(Commands::Hook {
                action: HookAction::Test,
            }) => {}
            _ => fail_expected("Expected hook test command"),
        }
    }

    // -------------------------------------------------------------------------
    // Doctor Runbook Tests (br-62u24.20)
    // -------------------------------------------------------------------------

    #[test]
    fn runbook_renders_for_every_authored_code() {
        // TEST START: every code that authored_runbook_codes() returns
        // MUST also produce non-empty Markdown via render_runbook_markdown.
        // Catches a future regression where a runbook entry is added to
        // the registry but has missing required fields.
        let _guard = test_guard!();
        let codes = rch_common::ReliabilityReasonCode::authored_runbook_codes();
        assert!(
            codes.len() >= 10,
            "MVP scope authored at least 10 high-leverage codes; got {}",
            codes.len()
        );
        for code in codes {
            let entry = code
                .runbook()
                .expect("authored_runbook_codes only yields Some(...)");
            // Required-field invariants: every field must have content
            // (no empty arrays, no empty strings on required scalars).
            assert!(
                !entry.symptoms.is_empty(),
                "{} runbook has empty symptoms",
                code.code()
            );
            assert!(
                !entry.diagnosis_steps.is_empty(),
                "{} runbook has empty diagnosis_steps",
                code.code()
            );
            assert!(
                !entry.remediation_steps.is_empty(),
                "{} runbook has empty remediation_steps",
                code.code()
            );
            assert!(
                !entry.verification_command.is_empty(),
                "{} runbook has empty verification_command",
                code.code()
            );
            assert!(
                !entry.authored_at.is_empty(),
                "{} runbook has empty authored_at",
                code.code()
            );
            // Markdown rendering must be non-empty and contain the code
            // itself plus all the section headers we promise.
            let md = render_runbook_markdown(code, &entry);
            assert!(
                md.contains(code.code()),
                "rendered markdown for {} missing the code itself",
                code.code()
            );
            for heading in &[
                "## Symptoms",
                "## Diagnosis",
                "## Remediation",
                "## Verification",
            ] {
                assert!(
                    md.contains(heading),
                    "rendered markdown for {} missing heading {heading:?}",
                    code.code()
                );
            }
        }
    }

    #[test]
    fn runbook_pass_state_codes_return_none() {
        // TEST START: Pass/Info state codes don't need runbooks (operators
        // aren't paged on them). Spot-check known Pass codes.
        let _guard = test_guard!();
        assert!(
            rch_common::ReliabilityReasonCode::WorkersConfigured
                .runbook()
                .is_none(),
            "Pass-state code WorkersConfigured must not have a runbook"
        );
        assert!(
            rch_common::ReliabilityReasonCode::SchemaCompatible
                .runbook()
                .is_none(),
            "Pass-state code SchemaCompatible must not have a runbook"
        );
    }

    #[test]
    fn cli_parses_doctor_runbook_with_code() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--runbook", "RCH-R002"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                runbook,
                runbook_list,
                ..
            }) => {
                assert_eq!(runbook, Some("RCH-R002".to_string()));
                assert!(!runbook_list);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_runbook_list_flag() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--runbook-list"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                runbook,
                runbook_list,
                ..
            }) => {
                assert!(runbook.is_none());
                assert!(runbook_list);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_rejects_doctor_runbook_with_fix() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from([
            "rch",
            "doctor",
            "--reliability",
            "--runbook",
            "RCH-R002",
            "--fix",
        ]);
        assert!(
            result.is_err(),
            "--runbook and --fix must be mutually exclusive"
        );
    }

    #[test]
    fn cli_rejects_doctor_runbook_with_runbook_list() {
        let _guard = test_guard!();
        let result =
            Cli::try_parse_from(["rch", "doctor", "--runbook", "RCH-R002", "--runbook-list"]);
        assert!(
            result.is_err(),
            "--runbook and --runbook-list must be mutually exclusive (render vs enumerate)"
        );
    }

    // -------------------------------------------------------------------------
    // Cache Subcommand Tests (br-4zm6u)
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_cache_warm_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cache", "warm"]).unwrap();
        match cli.command {
            Some(Commands::Cache {
                action: CacheAction::Warm { workers, project },
            }) => {
                assert!(workers.is_empty(), "default --workers must be empty");
                assert!(project.is_none(), "default --project must be None");
            }
            _ => fail_expected("Expected cache warm command"),
        }
    }

    #[test]
    fn cli_parses_cache_warm_single_worker() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cache", "warm", "--workers", "css"]).unwrap();
        match cli.command {
            Some(Commands::Cache {
                action:
                    CacheAction::Warm {
                        workers,
                        project: _,
                    },
            }) => assert_eq!(workers, vec!["css".to_string()]),
            _ => fail_expected("Expected cache warm command"),
        }
    }

    #[test]
    fn cli_parses_cache_warm_multiple_workers() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "cache",
            "warm",
            "--workers",
            "css",
            "--workers",
            "vmi1",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Cache {
                action:
                    CacheAction::Warm {
                        workers,
                        project: _,
                    },
            }) => assert_eq!(workers, vec!["css".to_string(), "vmi1".to_string()]),
            _ => fail_expected("Expected cache warm command"),
        }
    }

    #[test]
    fn cli_parses_cache_warm_with_project_path() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cache", "warm", "--project", "/tmp/some/project"])
            .unwrap();
        match cli.command {
            Some(Commands::Cache {
                action:
                    CacheAction::Warm {
                        workers: _,
                        project,
                    },
            }) => assert_eq!(project, Some(PathBuf::from("/tmp/some/project"))),
            _ => fail_expected("Expected cache warm command"),
        }
    }

    #[test]
    fn cli_rejects_cache_warm_unknown_flag() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "cache", "warm", "--bogus"]);
        assert!(result.is_err(), "unknown flag must error");
    }

    /// A base directory guaranteed to sit outside the compiled-in default
    /// topology roots, so a fixture built under it is one the default
    /// `PathTopologyPolicy` must reject.
    fn default_topology_free_base() -> std::path::PathBuf {
        use rch_common::path_topology::{
            DEFAULT_ALIAS_PROJECT_ROOT, DEFAULT_CANONICAL_PROJECT_ROOT,
        };
        let defaults = [
            std::path::Path::new(DEFAULT_CANONICAL_PROJECT_ROOT),
            std::path::Path::new(DEFAULT_ALIAS_PROJECT_ROOT),
        ];
        let mut candidates = vec![std::env::temp_dir()];
        if let Some(home) = std::env::var_os("HOME") {
            candidates.push(std::path::PathBuf::from(home));
        }
        candidates.push(std::path::PathBuf::from("/tmp"));
        candidates
            .into_iter()
            .find(|c| c.is_dir() && !defaults.iter().any(|d| c.starts_with(d)))
            .expect(
                "no writable base outside the default topology roots \
                 (/data/projects, /dp); this test cannot express its contract here",
            )
    }

    #[cfg(unix)]
    #[test]
    fn cache_warm_binds_the_actual_pipeline_to_each_workers_staging_root() {
        let configured = rch_common::TransferConfig {
            remote_base: "/var/cache/rch-default".into(),
            ..Default::default()
        };
        for (id, root, expected) in [
            ("default", None, "/var/cache/rch-default"),
            ("linux", Some("/mnt/build/rch"), "/mnt/build/rch"),
            (
                "darwin",
                Some("/Volumes/Build Disk/$HOME/'quoted/rch///"),
                "/Volumes/Build Disk/$HOME/'quoted/rch",
            ),
        ] {
            let worker = rch_common::WorkerConfig {
                id: rch_common::WorkerId::new(id),
                remote_base: root.map(str::to_owned),
                ..Default::default()
            };
            let pipeline = cache_warm_pipeline(
                std::path::Path::new("/data/projects/demo"),
                "demo-id",
                "0123456789abcdef",
                &configured,
                &worker,
                0,
            )
            .unwrap();
            assert_eq!(
                pipeline.remote_path(),
                format!("{expected}/demo-id/0123456789abcdef"),
                "{id}"
            );
        }
        assert_eq!(configured.remote_base, "/var/cache/rch-default");

        let windows = rch_common::WorkerConfig {
            tags: vec!["os:windows".into()],
            ..Default::default()
        };
        let pipeline = cache_warm_pipeline(
            std::path::Path::new("/data/projects/demo"),
            "demo-id",
            "0123456789abcdef",
            &configured,
            &windows,
            0,
        )
        .unwrap();
        assert_eq!(pipeline.remote_path(), "C:/rch/demo-id/0123456789abcdef");
    }

    #[test]
    fn staging_root_selection_rejects_invalid_selected_storage_before_transport() {
        for root in [
            "/",
            "/tmp",
            "relative/rch",
            "~/rch",
            "/mnt/rch/../outside",
            "/mnt/build\\rch",
            "/mnt/build\nrch",
        ] {
            let override_worker = rch_common::WorkerConfig {
                id: rch_common::WorkerId::new("invalid-override"),
                remote_base: Some(root.into()),
                ..Default::default()
            };
            let error = staging_transfer_config_for_worker(&override_worker, &Default::default())
                .unwrap_err();
            assert!(error.to_string().contains("invalid-override"), "{error}");
            let configured = rch_common::TransferConfig {
                remote_base: root.into(),
                ..Default::default()
            };
            assert!(
                staging_transfer_config_for_worker(&Default::default(), &configured).is_err(),
                "{root:?}"
            );
            let valid_override = rch_common::WorkerConfig {
                remote_base: Some("/mnt/valid/rch".into()),
                ..Default::default()
            };
            assert_eq!(
                staging_transfer_config_for_worker(&valid_override, &configured)
                    .unwrap()
                    .remote_base,
                "/mnt/valid/rch",
                "a worker override replaces its unused global fallback"
            );
        }
        let windows_override = rch_common::WorkerConfig {
            tags: vec!["os:windows".into()],
            remote_base: Some("/mnt/invalid-for-windows/rch".into()),
            ..Default::default()
        };
        assert!(
            staging_transfer_config_for_worker(&windows_override, &Default::default()).is_err()
        );
    }

    #[test]
    fn cache_warm_project_root_uses_configured_topology() {
        let _guard = test_guard!();
        // The second assertion below requires a fixture that lives OUTSIDE the
        // compiled-in default topology (/data/projects and /dp) — that is the
        // whole point: proving the configured policy is consulted rather than
        // the default. tempfile honours TMPDIR, and rch rewrites TMPDIR into the
        // project directory, which on a build host sits under /data/projects. In
        // that environment the default policy legitimately ACCEPTS the fixture
        // and the assertion fails for an environmental reason rather than a
        // behavioural one. Pick a base that cannot collide, and say so loudly if
        // no such base exists rather than asserting something untrue.
        let temp = tempfile::TempDir::new_in(default_topology_free_base()).unwrap();
        let canonical_root = temp.path().join("projects");
        let alias_root = temp.path().join("alias");
        let project = canonical_root.join("demo");
        std::fs::create_dir_all(&project).unwrap();
        let policy = rch_common::path_topology::PathTopologyPolicy::new(canonical_root, alias_root);

        let resolved = resolve_cache_warm_project_root(project.clone(), &policy).unwrap();

        assert_eq!(resolved, std::fs::canonicalize(&project).unwrap());
        assert!(
            resolve_cache_warm_project_root(
                project,
                &rch_common::path_topology::PathTopologyPolicy::default(),
            )
            .is_err(),
            "cache warm must honor configured topology instead of the compiled-in default"
        );
    }

    #[test]
    fn cache_warm_project_root_rejects_file_path() {
        let _guard = test_guard!();
        let temp = tempfile::TempDir::new().unwrap();
        let project_file = temp.path().join("Cargo.toml");
        std::fs::write(&project_file, "[package]\n").unwrap();
        let policy = rch_common::path_topology::PathTopologyPolicy::new(
            temp.path().to_path_buf(),
            temp.path().join("alias"),
        );

        let err = resolve_cache_warm_project_root(project_file, &policy).unwrap_err();

        assert!(
            err.to_string().contains("project root is not a directory"),
            "unexpected error: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Doctor Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_doctor_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                ..
            }) => {
                assert!(!fix);
                assert!(!dry_run);
                assert!(!reliability);
                assert!(!check_schemas);
                assert!(!strict);
                assert!(!lenient);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_with_fix() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--fix"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                ..
            }) => {
                assert!(fix);
                assert!(!dry_run);
                assert!(!reliability);
                assert!(!check_schemas);
                assert!(!strict);
                assert!(!lenient);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_with_dry_run() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--dry-run"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                ..
            }) => {
                assert!(!fix);
                assert!(dry_run);
                assert!(!reliability);
                assert!(!check_schemas);
                assert!(!strict);
                assert!(!lenient);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_reliability() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--reliability"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                ..
            }) => {
                assert!(!fix);
                assert!(!dry_run);
                assert!(reliability);
                assert!(!check_schemas);
                assert!(!strict);
                assert!(!lenient);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_reliability_schema_check() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "doctor", "--reliability", "--check-schemas"]).unwrap();
        match cli.command {
            Some(Commands::Doctor {
                fix,
                dry_run,
                reliability,
                check_schemas,
                strict,
                lenient,
                ..
            }) => {
                assert!(!fix);
                assert!(!dry_run);
                assert!(reliability);
                assert!(check_schemas);
                assert!(!strict);
                assert!(!lenient);
            }
            _ => fail_expected("Expected doctor command"),
        }
    }

    #[test]
    fn cli_parses_doctor_reliability_strict_and_lenient_modes() {
        let _guard = test_guard!();
        let strict_cli = Cli::try_parse_from(["rch", "doctor", "--reliability", "--strict"])
            .expect("strict mode should parse with reliability mode");
        assert!(
            matches!(
                strict_cli.command,
                Some(Commands::Doctor {
                    reliability: true,
                    strict: true,
                    lenient: false,
                    ..
                })
            ),
            "Expected doctor command with reliability strict mode"
        );

        let lenient_cli = Cli::try_parse_from(["rch", "doctor", "--reliability", "--lenient"])
            .expect("lenient mode should parse with reliability mode");
        assert!(
            matches!(
                lenient_cli.command,
                Some(Commands::Doctor {
                    reliability: true,
                    strict: false,
                    lenient: true,
                    ..
                })
            ),
            "Expected doctor command with reliability lenient mode"
        );
    }

    #[test]
    fn cli_parses_doctor_fleet_and_rejects_mutating_flags() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "doctor", "--fleet", "--fleet-timeout-ms", "500"])
            .expect("rch doctor --fleet must parse");
        match cli.command {
            Some(Commands::Doctor {
                fleet,
                fleet_manifest,
                fleet_timeout_ms,
                fix,
                ..
            }) => {
                assert!(fleet);
                assert!(fleet_manifest.is_none());
                assert_eq!(fleet_timeout_ms, 500);
                assert!(!fix);
            }
            _ => fail_expected("Expected doctor --fleet command"),
        }

        // Read-only invariant: --fleet MUST reject --fix and --dry-run!
        assert!(Cli::try_parse_from(["rch", "doctor", "--fleet", "--fix"]).is_err());
        assert!(Cli::try_parse_from(["rch", "doctor", "--fleet", "--dry-run"]).is_err());
    }

    #[test]
    fn cli_rejects_doctor_reliability_strict_and_lenient_together() {
        let _guard = test_guard!();
        let result =
            Cli::try_parse_from(["rch", "doctor", "--reliability", "--strict", "--lenient"]);

        assert!(
            result.is_err(),
            "--strict and --lenient are mutually exclusive"
        );
    }

    #[test]
    fn cli_rejects_doctor_schema_check_without_reliability() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "doctor", "--check-schemas"]);

        assert!(
            result.is_err(),
            "--check-schemas only has an effect in reliability mode"
        );
        if let Err(err) = result {
            assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn cli_parses_doctor_reliability_watch_flags() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rch",
            "doctor",
            "--reliability",
            "--watch",
            "--watch-interval",
            "30",
            "--transitions-only",
            "--watch-snapshot",
            "/tmp/rch-watch.json",
        ])
        .expect("watch mode flags should parse with reliability mode");

        match cli.command {
            Some(Commands::Doctor {
                reliability,
                watch,
                watch_interval,
                transitions_only,
                watch_snapshot,
                ..
            }) => {
                assert!(reliability);
                assert!(watch);
                assert_eq!(watch_interval, 30);
                assert!(transitions_only);
                assert_eq!(watch_snapshot, Some(PathBuf::from("/tmp/rch-watch.json")));
            }
            _ => fail_expected("Expected doctor command with reliability watch mode"),
        }
    }

    #[test]
    fn cli_rejects_doctor_watch_without_reliability() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "doctor", "--watch"]);
        assert!(
            result.is_err(),
            "--watch is only valid with reliability mode"
        );
        if let Err(err) = result {
            assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn cli_rejects_doctor_watch_with_fix() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "doctor", "--reliability", "--fix", "--watch"]);
        assert!(result.is_err(), "--watch and --fix are mutually exclusive");
        if let Err(err) = result {
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn cli_rejects_doctor_watch_dependents_without_watch() {
        let _guard = test_guard!();
        for args in [
            vec!["rch", "doctor", "--reliability", "--transitions-only"],
            vec![
                "rch",
                "doctor",
                "--reliability",
                "--watch-snapshot",
                "/tmp/rch-watch.json",
            ],
        ] {
            let result = Cli::try_parse_from(args);
            assert!(result.is_err(), "watch-only flags should require --watch");
            if let Err(err) = result {
                assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Init Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_init_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "init"]).unwrap();
        match cli.command {
            Some(Commands::Init { yes, skip_test }) => {
                assert!(!yes);
                assert!(!skip_test);
            }
            _ => fail_expected("Expected init command"),
        }
    }

    #[test]
    fn cli_parses_init_yes() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "init", "--yes"]).unwrap();
        match cli.command {
            Some(Commands::Init { yes, skip_test }) => {
                assert!(yes);
                assert!(!skip_test);
            }
            _ => fail_expected("Expected init command"),
        }
    }

    #[test]
    fn cli_parses_init_skip_test() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "init", "--skip-test"]).unwrap();
        match cli.command {
            Some(Commands::Init { yes, skip_test }) => {
                assert!(!yes);
                assert!(skip_test);
            }
            _ => fail_expected("Expected init command"),
        }
    }

    #[test]
    fn cli_parses_setup_as_alias_for_init() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "setup"]).unwrap();
        match cli.command {
            Some(Commands::Init { yes, skip_test }) => {
                assert!(!yes);
                assert!(!skip_test);
            }
            _ => fail_expected("Expected init command from setup alias"),
        }
    }

    #[test]
    fn cli_parses_setup_with_flags() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "setup", "--yes", "--skip-test"]).unwrap();
        match cli.command {
            Some(Commands::Init { yes, skip_test }) => {
                assert!(yes);
                assert!(skip_test);
            }
            _ => fail_expected("Expected init command from setup alias with flags"),
        }
    }

    // -------------------------------------------------------------------------
    // Update Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_update_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update"]).unwrap();
        match cli.command {
            Some(Commands::Update {
                check,
                version,
                channel,
                fleet,
                ..
            }) => {
                assert!(!check);
                assert!(version.is_none());
                assert_eq!(channel, "stable");
                assert!(!fleet);
            }
            _ => fail_expected("Expected update command"),
        }
    }

    #[test]
    fn cli_parses_update_check() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update", "--check"]).unwrap();
        match cli.command {
            Some(Commands::Update { check, .. }) => {
                assert!(check);
            }
            _ => fail_expected("Expected update command"),
        }
    }

    #[test]
    fn cli_parses_upgrade_alias_check() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "upgrade", "--check"]).unwrap();
        match cli.command {
            Some(Commands::Update { check, .. }) => {
                assert!(check);
            }
            _ => fail_expected("Expected update command from upgrade alias"),
        }
    }

    #[test]
    fn cli_parses_update_version() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update", "--version", "v0.2.0"]).unwrap();
        match cli.command {
            Some(Commands::Update { version, .. }) => {
                assert_eq!(version, Some("v0.2.0".to_string()));
            }
            _ => fail_expected("Expected update command"),
        }
    }

    #[test]
    fn cli_parses_update_channel() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update", "--channel", "beta"]).unwrap();
        match cli.command {
            Some(Commands::Update { channel, .. }) => {
                assert_eq!(channel, "beta");
            }
            _ => fail_expected("Expected update command"),
        }
    }

    #[test]
    fn cli_parses_update_fleet() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update", "--fleet"]).unwrap();
        match cli.command {
            Some(Commands::Update { fleet, .. }) => {
                assert!(fleet);
            }
            _ => fail_expected("Expected update command"),
        }
    }

    #[test]
    fn cli_parses_update_skip_verify() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "update", "--skip-verify"]).unwrap();
        match cli.command {
            Some(Commands::Update { skip_verify, .. }) => {
                assert!(skip_verify);
            }
            _ => fail_expected("Expected update command"),
        }
    }

    // -------------------------------------------------------------------------
    // Fleet Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_fleet_deploy_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "deploy"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action:
                    FleetAction::Deploy {
                        worker,
                        parallel,
                        canary,
                        dry_run,
                        ..
                    },
            }) => {
                assert!(worker.is_none());
                assert_eq!(parallel, 4);
                assert!(canary.is_none());
                assert!(!dry_run);
            }
            _ => fail_expected("Expected fleet deploy command"),
        }
    }

    #[test]
    fn cli_parses_fleet_deploy_worker() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "deploy", "--worker", "css"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action: FleetAction::Deploy { worker, .. },
            }) => {
                assert_eq!(worker, Some("css".to_string()));
            }
            _ => fail_expected("Expected fleet deploy command"),
        }
    }

    #[test]
    fn cli_parses_fleet_deploy_canary() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "deploy", "--canary", "25"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action: FleetAction::Deploy { canary, .. },
            }) => {
                assert_eq!(canary, Some(25));
            }
            _ => fail_expected("Expected fleet deploy command"),
        }
    }

    #[test]
    fn cli_parses_fleet_rollback() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "rollback"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action:
                    FleetAction::Rollback {
                        worker, to_version, ..
                    },
            }) => {
                assert!(worker.is_none());
                assert!(to_version.is_none());
            }
            _ => fail_expected("Expected fleet rollback command"),
        }
    }

    #[test]
    fn cli_parses_fleet_status() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "status"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action: FleetAction::Status { worker, watch },
            }) => {
                assert!(worker.is_none());
                assert!(!watch);
            }
            _ => fail_expected("Expected fleet status command"),
        }
    }

    #[test]
    fn cli_parses_fleet_verify() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "verify"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action: FleetAction::Verify { worker },
            }) => {
                assert!(worker.is_none());
            }
            _ => fail_expected("Expected fleet verify command"),
        }
    }

    #[test]
    fn cli_parses_fleet_history() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "fleet", "history", "--limit", "20"]).unwrap();
        match cli.command {
            Some(Commands::Fleet {
                action: FleetAction::History { limit, worker },
            }) => {
                assert_eq!(limit, 20);
                assert!(worker.is_none());
            }
            _ => fail_expected("Expected fleet history command"),
        }
    }

    // -------------------------------------------------------------------------
    // Dashboard and Web Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_dashboard_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "dashboard"]).unwrap();
        match cli.command {
            Some(Commands::Dashboard {
                refresh,
                no_mouse,
                test_mode,
                mock_data,
                dump_state,
                high_contrast,
                color_blind,
            }) => {
                assert_eq!(refresh, 1000);
                assert!(!no_mouse);
                assert!(!test_mode);
                assert!(!mock_data);
                assert!(!dump_state);
                assert!(!high_contrast);
                assert_eq!(color_blind, tui::ColorBlindMode::None);
            }
            _ => fail_expected("Expected dashboard command"),
        }
    }

    #[test]
    fn cli_parses_dashboard_custom_refresh() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "dashboard", "--refresh", "500"]).unwrap();
        match cli.command {
            Some(Commands::Dashboard { refresh, .. }) => {
                assert_eq!(refresh, 500);
            }
            _ => fail_expected("Expected dashboard command"),
        }
    }

    #[test]
    fn cli_parses_web_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "web"]).unwrap();
        match cli.command {
            Some(Commands::Web { url, no_open }) => {
                assert!(url.is_none());
                assert!(!no_open);
            }
            _ => fail_expected("Expected web command"),
        }
    }

    #[test]
    fn cli_parses_web_url_and_no_open() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "web", "--url", "https://x.example", "--no-open"]).unwrap();
        match cli.command {
            Some(Commands::Web { url, no_open }) => {
                assert_eq!(url.as_deref(), Some("https://x.example"));
                assert!(no_open);
            }
            _ => fail_expected("Expected web command"),
        }
    }

    #[test]
    fn cli_rejects_the_retired_web_port_flag() {
        let _guard = test_guard!();
        // The Next.js dev-server flags are gone with the server they drove.
        assert!(Cli::try_parse_from(["rch", "web", "--port", "3001"]).is_err());
        assert!(Cli::try_parse_from(["rch", "web", "--prod"]).is_err());
    }

    #[test]
    fn cli_parses_error_explain_json() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "error", "explain", "RCH-R104", "--json"]).unwrap();
        match cli.command {
            Some(Commands::Error {
                sub: ErrorSubcommand::Explain { code, json },
            }) => {
                assert_eq!(code, "RCH-R104");
                assert!(json);
            }
            _ => fail_expected("Expected error explain command"),
        }
    }

    #[test]
    fn cli_parses_error_list_category() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "error", "list", "--category", "disk_pressure"]).unwrap();
        match cli.command {
            Some(Commands::Error {
                sub: ErrorSubcommand::List { category, json },
            }) => {
                assert_eq!(category.as_deref(), Some("disk_pressure"));
                assert!(!json);
            }
            _ => fail_expected("Expected error list command"),
        }
    }

    // -------------------------------------------------------------------------
    // SpeedScore Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_speedscore_single_worker() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "speedscore", "css"]).unwrap();
        // verbose is now a global flag on Cli, not on SpeedScore
        assert!(!cli.verbose);
        match cli.command {
            Some(Commands::SpeedScore {
                worker,
                all,
                history,
                days,
                limit,
            }) => {
                assert_eq!(worker, Some("css".to_string()));
                assert!(!all);
                assert!(!history);
                assert_eq!(days, 30);
                assert_eq!(limit, 20);
            }
            _ => fail_expected("Expected speedscore command"),
        }
    }

    #[test]
    fn cli_parses_speedscore_all() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "speedscore", "--all"]).unwrap();
        match cli.command {
            Some(Commands::SpeedScore { all, worker, .. }) => {
                assert!(all);
                assert!(worker.is_none());
            }
            _ => fail_expected("Expected speedscore --all command"),
        }
    }

    #[test]
    fn cli_parses_speedscore_verbose() {
        let _guard = test_guard!();
        // --verbose is a global flag, so we check cli.verbose
        let cli = Cli::try_parse_from(["rch", "speedscore", "css", "--verbose"]).unwrap();
        assert!(cli.verbose, "Global verbose flag should be set");
        match cli.command {
            Some(Commands::SpeedScore { worker, .. }) => {
                assert_eq!(worker, Some("css".to_string()));
            }
            _ => fail_expected("Expected speedscore --verbose command"),
        }
    }

    #[test]
    fn cli_parses_speedscore_history() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "speedscore", "css", "--history", "--days", "7"]).unwrap();
        match cli.command {
            Some(Commands::SpeedScore {
                worker,
                history,
                days,
                ..
            }) => {
                assert_eq!(worker, Some("css".to_string()));
                assert!(history);
                assert_eq!(days, 7);
            }
            _ => fail_expected("Expected speedscore --history command"),
        }
    }

    #[test]
    fn cli_parses_speedscore_short_verbose() {
        let _guard = test_guard!();
        // -v is the global short verbose flag
        let cli = Cli::try_parse_from(["rch", "speedscore", "css", "-v"]).unwrap();
        assert!(cli.verbose, "Global verbose flag should be set with -v");
        match cli.command {
            Some(Commands::SpeedScore { .. }) => {}
            _ => fail_expected("Expected speedscore -v command"),
        }
    }

    // -------------------------------------------------------------------------
    // Completions Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_completions_generate_bash() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "completions", "generate", "bash"]).unwrap();
        match cli.command {
            Some(Commands::Completions {
                action: CompletionsAction::Generate { shell },
            }) => {
                assert_eq!(shell, clap_complete::Shell::Bash);
            }
            _ => fail_expected("Expected completions generate command"),
        }
    }

    #[test]
    fn cli_parses_completions_install() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "completions", "install", "zsh"]).unwrap();
        match cli.command {
            Some(Commands::Completions {
                action: CompletionsAction::Install { shell, dry_run },
            }) => {
                assert_eq!(shell, Some(clap_complete::Shell::Zsh));
                assert!(!dry_run);
            }
            _ => fail_expected("Expected completions install command"),
        }
    }

    #[test]
    fn cli_parses_completions_status() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "completions", "status"]).unwrap();
        match cli.command {
            Some(Commands::Completions {
                action: CompletionsAction::Status,
            }) => {}
            _ => fail_expected("Expected completions status command"),
        }
    }

    // -------------------------------------------------------------------------
    // Agents Subcommand Tests
    // -------------------------------------------------------------------------

    // Exercise the same parser as the installed binary, without executing any
    // of the installer or documentation commands. Preserve quoted arguments.
    fn cli_invocations(source: &str) -> Vec<(usize, Vec<String>)> {
        let mut commands = Vec::new();
        for (index, line) in source.lines().enumerate() {
            let line = line.trim();
            let mut candidates = Vec::new();
            if let Some(args) = line.strip_prefix("rch ") {
                candidates.push(args);
            }
            for quoted in ['`', '\''] {
                for snippet in line.split(quoted).skip(1).step_by(2) {
                    for part in snippet.split("&&") {
                        if let Some(args) = part.trim().strip_prefix("rch ") {
                            candidates.push(args);
                        }
                    }
                }
            }
            // Command substitutions, subshells, direct calls and if tests.
            if !line.starts_with('#') && !line.starts_with("for ") && !line.contains("[[") {
                for exe in [r#""$rch_bin" "#, r#""$INSTALL_DIR/$HOOK_BIN" "#] {
                    if let Some((head, tail)) = line.split_once(exe) {
                        // An element of an array literal (name=(...), name+=(...))
                        // is a value, not a call.
                        if head
                            .rfind("=(")
                            .is_some_and(|open| !head[open..].contains(')'))
                        {
                            continue;
                        }
                        let args = tail.split(" 2>").next().unwrap();
                        candidates.push(args.split([';', ')', '|']).next().unwrap().trim());
                    }
                }
            }
            for args in candidates {
                let mut argv = vec![String::from("rch")];
                argv.extend(shell_words::split(args).expect("well-quoted rch example"));
                commands.push((index + 1, argv));
            }
        }
        commands
    }

    fn assert_cli_invocations_parse(path: &str) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let source = std::fs::read_to_string(root.join(path)).unwrap();
        let invocations = cli_invocations(&source);
        assert!(
            !invocations.is_empty(),
            "no rch invocations found in {path}"
        );
        for (line, argv) in invocations {
            Cli::try_parse_from(&argv)
                .unwrap_or_else(|error| panic!("{path}:{line} {argv:?}: {error}"));
        }
    }

    #[test]
    fn installer_cli_invocations_parse() {
        let _guard = test_guard!();
        let bad = cli_invocations(r#"if output=$("$rch_bin" agents detect 2>&1); then"#);
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].1, ["rch", "agents", "detect"]);
        assert!(Cli::try_parse_from(&bad[0].1).is_err());
        // The hook binary named inside an array literal is a value, wherever it
        // sits; a direct call of it is still scanned.
        for array in [
            r#"binaries=("$INSTALL_DIR/$HOOK_BIN" "$INSTALL_DIR/$DAEMON_BIN")"#,
            r#"binaries+=("$INSTALL_DIR/$WORKER_BIN" "$INSTALL_DIR/$HOOK_BIN" "$x")"#,
        ] {
            assert!(cli_invocations(array).is_empty(), "{array}");
        }
        let direct = cli_invocations(r#"out=$("$INSTALL_DIR/$HOOK_BIN" agents detect 2>&1)"#);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].1, ["rch", "agents", "detect"]);
        assert_cli_invocations_parse("install.sh");
    }

    // Validate commands without running them. Command catalogs also use
    // synopsis notation (e.g. "rch daemon start|stop" and "[--watch]").
    fn documented_cli_parses(line: &str) -> bool {
        let line = line.split(" #").next().unwrap().split(" |").next().unwrap();
        // The next command of a chain is on its own line and checked there.
        let line = line.strip_suffix(" &&").unwrap_or(line);
        let Ok(mut argv) = shell_words::split(line) else {
            return false;
        };
        // The shell fills in a variable; 1 is a valid number and a valid text.
        for arg in argv.iter_mut().filter(|arg| arg.starts_with('$')) {
            *arg = "1".to_owned();
        }
        // async_main answers `rch --schema <path>` before Clap parses, so a
        // command with required operands still documents its schema.
        let args: Vec<OsString> = argv.iter().map(OsString::from).collect();
        if bare_schema_path(&args).is_some() {
            return true;
        }
        if argv.get(1).is_some_and(|s| s == "--help-json") {
            let root = Cli::command();
            return argv[2..]
                .iter()
                .flat_map(|arg| arg.split('/'))
                .try_fold(&root, |cmd, name| cmd.find_subcommand(name))
                .is_some();
        }
        let root = Cli::command();
        let mut cmd = &root;
        for token in argv.iter().skip(1) {
            if token.starts_with(['-', '[', '<']) {
                break;
            }
            if token.contains('|') {
                return token
                    .split('|')
                    .all(|name| cmd.find_subcommand(name).is_some());
            }
            let Some(sub) = cmd.find_subcommand(token) else {
                break;
            };
            cmd = sub;
        }
        if let Some(first_optional) = argv.iter().position(|arg| arg.starts_with('[')) {
            argv.truncate(first_optional);
        }
        if argv.get(1).is_some_and(|arg| arg == "cancel")
            && argv.get(2).is_some_and(|arg| arg == "<id>")
        {
            argv[2] = "42".to_owned();
        }
        match Cli::try_parse_from(&argv) {
            Ok(_) => true,
            Err(error) => matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayVersion | clap::error::ErrorKind::DisplayHelp
            ),
        }
    }

    #[test]
    fn cli_output_contract_documented_paths_and_commands() {
        let _guard = test_guard!();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let links = regex::Regex::new(r"\]\(([^)#\s]+)").unwrap();
        let files = regex::Regex::new(
            r"`(?:\./)?((?:scripts|tests|benchmarks|docs|packaging|rch[\w-]*|rabs[\w-]*)/[\w./-]+\.(?:rs|sh|py|md|json|toml))\b",
        )
        .unwrap();
        let scripts = regex::Regex::new(r"^(?:(?:bash|sh) +)?(?:\./)?(scripts/[\w./-]+)").unwrap();
        let mut failures = Vec::new();
        for file in [
            "README.md",
            "docs/QUICKSTART.md",
            "docs/TESTING.md",
            "docs/rabs-rch-worker-cache.md",
            "docs/rabs-canonical-cargo.md",
            "benchmarks/GATE_LEDGER.md",
        ] {
            let path = root.join(file);
            let source = std::fs::read_to_string(&path).unwrap();
            let mut lines = source.lines().enumerate();
            let mut fence = false;
            let mut commands = 0;
            let mut record = |line: usize, check: &str, ok: bool| {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "file":file, "line":line, "check":check, "status":if ok {"pass"} else {"fail"}
                    })
                );
                if !ok {
                    failures.push(format!("{file}:{line} {check}"));
                }
            };
            record(1, "DSR only", !source.contains(".github/workflows/"));
            while let Some((index, line)) = lines.next() {
                let line = line.trim();
                if line.starts_with("```") {
                    fence = !fence;
                    continue;
                }
                if !fence {
                    for link in links.captures_iter(line) {
                        let dest = &link[1];
                        if !dest.contains("://") && !dest.starts_with("mailto:") {
                            record(index + 1, dest, path.parent().unwrap().join(dest).exists());
                        }
                    }
                    for reference in files.captures_iter(line) {
                        record(index + 1, &reference[1], root.join(&reference[1]).is_file());
                    }
                    continue;
                }
                let mut command = line.trim_start_matches("$ ").to_string();
                while command.ends_with('\\') {
                    command.pop();
                    let (_, continuation) = lines.next().expect("unfinished shell example");
                    command.push_str(continuation.trim_start());
                }
                let mut text = command.trim_start();
                while let Some((env, rest)) = text.split_once(' ') {
                    if !env.contains('=') || env.starts_with('#') {
                        break;
                    }
                    text = rest.trim_start();
                }
                if let Some(reference) = scripts.captures(text) {
                    record(index + 1, &reference[1], root.join(&reference[1]).is_file());
                }
                if text.starts_with("rch ") {
                    commands += 1;
                    record(index + 1, text, documented_cli_parses(text));
                }
            }
            if matches!(file, "README.md" | "docs/QUICKSTART.md" | "docs/TESTING.md") {
                record(1, "runnable examples", commands > 0);
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(!documented_cli_parses("rch workers install my-server"));
        assert!(!documented_cli_parses(
            "rch hook install --agent=claude-code"
        ));
        assert!(!documented_cli_parses("rch workers list|unregistered"));
        assert!(documented_cli_parses("rch workers deploy-binary my-server"));
        assert!(documented_cli_parses("rch --schema jobs show"));
        assert!(!documented_cli_parses("rch --schema jobs unknown"));
        assert!(!documented_cli_parses("rch jobs show"));
        assert!(documented_cli_parses("rch jobs show some-id &&"));
        assert!(!documented_cli_parses("rch jobs show &&"));
        assert!(!documented_cli_parses("rch check && rch jobs unknown"));
        assert!(!documented_cli_parses("rch jobs show \"$id\" --unknown"));
        assert!(!documented_cli_parses("rch jobs \"$action\""));
        for step in remediation_workflows() {
            if step.id == "force_resync" {
                for example in step.commands {
                    assert!(documented_cli_parses(&example), "{example}");
                }
            }
        }
    }

    #[test]
    fn cli_parses_agents_list() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "agents", "list"]).unwrap();
        match cli.command {
            Some(Commands::Agents {
                action: AgentsAction::List { all },
            }) => {
                assert!(!all);
            }
            _ => fail_expected("Expected agents list command"),
        }
    }

    #[test]
    fn cli_parses_agents_list_all() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "agents", "list", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Agents {
                action: AgentsAction::List { all },
            }) => {
                assert!(all);
            }
            _ => fail_expected("Expected agents list command"),
        }
    }

    #[test]
    fn cli_parses_agents_status() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "agents", "status"]).unwrap();
        match cli.command {
            Some(Commands::Agents {
                action: AgentsAction::Status { agent, verify },
            }) => {
                assert!(agent.is_none());
                assert!(!verify);
            }
            _ => fail_expected("Expected agents status command"),
        }
        assert!(Cli::try_parse_from(["rch", "agents", "status", "--verify"]).is_err());
        let cli = Cli::try_parse_from(["rch", "agents", "status", "codex", "--verify"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Agents {
                action: AgentsAction::Status { agent: Some(agent), verify: true },
            }) if agent == "codex"
        ));
    }

    #[test]
    fn cli_parses_agents_install_hook() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "agents", "install-hook", "claude-code"]).unwrap();
        match cli.command {
            Some(Commands::Agents {
                action: AgentsAction::InstallHook { agent, dry_run },
            }) => {
                assert_eq!(agent, "claude-code");
                assert!(!dry_run);
            }
            _ => fail_expected("Expected agents install-hook command"),
        }
    }

    // -------------------------------------------------------------------------
    // Global Flag Inheritance Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_global_flags_with_subcommand() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "-v", "--json", "daemon", "status"]).unwrap();
        assert!(cli.verbose);
        assert!(cli.json);
        match cli.command {
            Some(Commands::Daemon {
                action: DaemonAction::Status,
            }) => {}
            _ => fail_expected("Expected daemon status command"),
        }
    }

    #[test]
    fn cli_global_flags_after_subcommand() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "daemon", "status", "-v", "--json"]).unwrap();
        assert!(cli.verbose);
        assert!(cli.json);
    }

    #[test]
    fn daemon_admission_diagnostics_and_safe_recovery_have_machine_output() {
        for action in ["status", "recover"] {
            let cli =
                Cli::try_parse_from(["rch", "daemon", "admission", action, "--json"]).unwrap();
            assert!(cli.json);
            assert!(matches!(
                cli.command,
                Some(Commands::Daemon {
                    action: DaemonAction::Admission { .. }
                })
            ));
        }
        assert!(Cli::try_parse_from(["rch", "daemon", "admission", "recover", "--force"]).is_err());
        assert!(Cli::try_parse_from(["rch", "daemon", "admission", "release"]).is_err());
    }

    // -------------------------------------------------------------------------
    // Error Case Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_rejects_unknown_subcommand() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "unknown"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_rejects_invalid_color_option() {
        let _guard = test_guard!();
        // Note: clap accepts any string for color, the validation happens at runtime
        // with ColorChoice::parse, so this test verifies clap accepts it
        let cli = Cli::try_parse_from(["rch", "--color", "invalid"]).unwrap();
        assert_eq!(cli.color, "invalid");
    }

    #[test]
    fn cli_daemon_requires_action() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "daemon"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_workers_requires_action() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "workers"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_config_requires_action() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "config"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_hook_requires_action() {
        let _guard = test_guard!();
        let result = Cli::try_parse_from(["rch", "hook"]);
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------------
    // ColorChoice Tests
    // -------------------------------------------------------------------------

    #[test]
    fn color_choice_parse_auto() {
        let _guard = test_guard!();
        let choice = ColorChoice::parse("auto");
        assert_eq!(choice, ColorChoice::Auto);
    }

    #[test]
    fn color_choice_parse_always() {
        let _guard = test_guard!();
        let choice = ColorChoice::parse("always");
        assert_eq!(choice, ColorChoice::Always);
    }

    #[test]
    fn color_choice_parse_never() {
        let _guard = test_guard!();
        let choice = ColorChoice::parse("never");
        assert_eq!(choice, ColorChoice::Never);
    }

    #[test]
    fn color_choice_parse_unknown_defaults_to_auto() {
        let _guard = test_guard!();
        let choice = ColorChoice::parse("invalid");
        assert_eq!(choice, ColorChoice::Auto);
    }

    // -------------------------------------------------------------------------
    // OutputConfig Tests
    // -------------------------------------------------------------------------

    #[test]
    fn output_config_default_values() {
        let _guard = test_guard!();
        let config = OutputConfig::default();
        assert!(!config.json);
        assert!(!config.verbose);
        assert!(!config.quiet);
        assert_eq!(config.format, OutputFormat::Json);
    }

    #[test]
    fn output_config_from_cli_args_verbose() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "-v"]).unwrap();
        let format = resolve_output_format(cli.format.as_deref(), cli.json);
        let machine = machine_output_requested(cli.format.as_deref(), cli.json);
        let config = OutputConfig {
            json: machine,
            format,
            verbose: cli.verbose,
            quiet: cli.quiet,
            color: ColorChoice::parse(&cli.color),
            ..Default::default()
        };
        assert!(config.verbose);
        assert!(!config.quiet);
        assert!(!config.json);
    }

    #[test]
    fn output_config_from_cli_args_json() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "--json"]).unwrap();
        let format = resolve_output_format(cli.format.as_deref(), cli.json);
        let machine = machine_output_requested(cli.format.as_deref(), cli.json);
        let config = OutputConfig {
            json: machine,
            format,
            verbose: cli.verbose,
            quiet: cli.quiet,
            color: ColorChoice::parse(&cli.color),
            ..Default::default()
        };
        assert!(config.json);
        assert!(!config.verbose);
    }

    #[test]
    fn output_config_from_cli_args_quiet() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "-q"]).unwrap();
        let format = resolve_output_format(cli.format.as_deref(), cli.json);
        let machine = machine_output_requested(cli.format.as_deref(), cli.json);
        let config = OutputConfig {
            json: machine,
            format,
            verbose: cli.verbose,
            quiet: cli.quiet,
            color: ColorChoice::parse(&cli.color),
            ..Default::default()
        };
        assert!(config.quiet);
        assert!(!config.verbose);
    }

    #[test]
    fn output_format_resolves_to_toon() {
        let _guard = test_guard!();
        let format = resolve_output_format(Some("toon"), false);
        let machine = machine_output_requested(Some("toon"), false);
        assert_eq!(format, OutputFormat::Toon);
        assert!(machine);
    }

    // -------------------------------------------------------------------------
    // OutputContext Tests
    // -------------------------------------------------------------------------

    #[test]
    fn output_context_creation_from_config() {
        let _guard = test_guard!();
        let config = OutputConfig {
            json: true,
            verbose: true,
            quiet: false,
            color: ColorChoice::Never,
            ..Default::default()
        };
        let ctx = OutputContext::new(config);
        assert!(ctx.is_json());
        assert!(ctx.is_verbose());
        assert!(!ctx.is_quiet());
    }

    #[test]
    fn output_context_is_verbose_false_by_default() {
        let _guard = test_guard!();
        let ctx = OutputContext::new(OutputConfig::default());
        assert!(!ctx.is_verbose());
    }

    #[test]
    fn output_context_is_quiet_false_by_default() {
        let _guard = test_guard!();
        let ctx = OutputContext::new(OutputConfig::default());
        assert!(!ctx.is_quiet());
    }

    // -------------------------------------------------------------------------
    // resolve_dashboard_url Tests
    // -------------------------------------------------------------------------

    #[test]
    fn resolve_dashboard_url_precedence_is_flag_env_config() {
        let _guard = test_guard!();
        let f = |a: &str, b: &str, c: &str| {
            resolve_dashboard_url_from(Some(a.into()), Some(b.into()), Some(c.into()))
        };
        assert_eq!(
            f("https://flag", "https://env", "https://cfg").unwrap(),
            "https://flag"
        );
        // Blank means "not set here", so the next source wins.
        assert_eq!(
            f("  ", "https://env", "https://cfg").unwrap(),
            "https://env"
        );
        assert_eq!(f("", "", "https://cfg").unwrap(), "https://cfg");
        // Trimmed, as every reader trims.
        assert_eq!(
            resolve_dashboard_url_from(
                Some("  https://rch-fleet.vercel.app \n".into()),
                None,
                None
            )
            .unwrap(),
            "https://rch-fleet.vercel.app"
        );
    }

    #[test]
    fn resolve_dashboard_url_rejects_non_http_and_names_the_value() {
        let _guard = test_guard!();
        let err = resolve_dashboard_url_from(Some("rch-fleet.vercel.app".into()), None, None)
            .unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("rch-fleet.vercel.app"), "{msg}");
        assert!(msg.contains("http"), "{msg}");
    }

    #[test]
    fn resolve_dashboard_url_without_any_source_explains_how_to_set_one() {
        let _guard = test_guard!();
        let err = resolve_dashboard_url_from(Some("   ".into()), None, None).unwrap_err();
        // The `rch config set dashboard.url …` guidance lives in the miette
        // help text, which anyhow's Debug does not render; assert the variant
        // (whose help carries it) rather than the flattened string.
        assert!(
            matches!(
                err.downcast_ref::<error::WebError>(),
                Some(error::WebError::NoDashboardUrl)
            ),
            "expected WebError::NoDashboardUrl, got {err:?}"
        );
    }

    #[test]
    fn dashboard_agent_endpoint_preserves_path_and_replaces_ui_query_and_fragment() {
        for (url, expected) in [
            (
                "https://dashboard.example.invalid",
                "https://dashboard.example.invalid/api/fleet?view=help",
            ),
            (
                "https://dashboard.example.invalid/fleet/?tab=workers#selection",
                "https://dashboard.example.invalid/fleet/api/fleet?view=help",
            ),
            (
                "https://dashboard.example.invalid/?tab=workers#selection",
                "https://dashboard.example.invalid/api/fleet?view=help",
            ),
            (
                "https://dashboard.example.invalid/team%20α/?view=old#selection",
                "https://dashboard.example.invalid/team%20%CE%B1/api/fleet?view=help",
            ),
            (
                "http://[::1]:8080/fleet?tab=workers#selection",
                "http://[::1]:8080/fleet/api/fleet?view=help",
            ),
        ] {
            assert_eq!(dashboard_agent_endpoint(url).unwrap(), expected, "{url}");
        }
        for url in [
            "https://",
            "http://[::1",
            "https://dashboard.example.invalid:99999",
            "ftp://dashboard.example.invalid/fleet",
        ] {
            let error = dashboard_agent_endpoint(url).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<error::WebError>(),
                Some(error::WebError::InvalidDashboardUrl { url: rejected }) if rejected == url
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn web_no_open_delivers_formats_and_propagates_real_output_failures() {
        use std::os::unix::net::UnixStream;

        let retained = tempfile::tempdir().unwrap().keep();
        let url = "https://dashboard.example.invalid/fleet/";
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            for closed in [false, true] {
                let path = retained.join(format!("{format:?}-{closed}.output"));
                let stdout = if closed {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket
                        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    // EPIPE even if a sibling test's fork still holds `peer`.
                    socket.shutdown(std::net::Shutdown::Write).unwrap();
                    drop(peer);
                    ui::OutputWriter::new(socket, false)
                } else {
                    ui::OutputWriter::new(std::fs::File::create_new(&path).unwrap(), false)
                };
                let ctx = OutputContext::with_writers(
                    OutputConfig {
                        force_mode: Some(ui::context::OutputMode::Json),
                        color: ui::context::ColorChoice::Never,
                        format,
                        ..Default::default()
                    },
                    stdout,
                    ui::OutputWriter::stderr(),
                );
                // The explicit URL resolves without reading user configuration;
                // no-open exercises the actual reporter without a browser launch.
                let result = handle_web(Some(url.into()), true, &ctx);
                if closed {
                    let error = result.unwrap_err();
                    assert!(output_delivery_failed(&error));
                    assert!(matches!(
                        error.downcast_ref::<ui::context::OutputError>(),
                        Some(ui::context::OutputError::Delivery(cause))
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
                    assert_eq!(report["command"], "web");
                    assert_eq!(report["success"], true);
                    assert!(report["error"].is_null());
                    assert_eq!(
                        report["data"],
                        serde_json::json!({
                            "url": url,
                            "agent_endpoint": "https://dashboard.example.invalid/fleet/api/fleet?view=help",
                            "opened": false,
                        })
                    );
                }
            }
        }
        assert_eq!(std::fs::read_dir(retained).unwrap().count(), 2);
    }

    // -------------------------------------------------------------------------
    // Command Definition Validity Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_command_debug_assert_passes() {
        let _guard = test_guard!();
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_has_version() {
        let _guard = test_guard!();
        use clap::CommandFactory;
        let cmd = Cli::command();
        assert!(cmd.get_version().is_some());
    }

    #[test]
    fn cli_has_about() {
        let _guard = test_guard!();
        use clap::CommandFactory;
        let cmd = Cli::command();
        assert!(cmd.get_about().is_some());
    }

    #[test]
    fn cli_has_after_help_with_examples() {
        let _guard = test_guard!();
        use clap::CommandFactory;
        let cmd = Cli::command();
        let after_help = cmd
            .get_after_help()
            .map(|s| s.to_string())
            .unwrap_or_default();
        assert!(after_help.contains("EXAMPLES:"));
        assert!(after_help.contains("ENVIRONMENT VARIABLES:"));
        assert!(after_help.contains("CONFIG PRECEDENCE"));
    }

    #[test]
    fn cli_subcommands_have_help() {
        let _guard = test_guard!();
        use clap::CommandFactory;
        let cmd = Cli::command();
        let subcommands: Vec<_> = cmd.get_subcommands().collect();
        assert!(!subcommands.is_empty());

        // Verify key subcommands exist
        let names: Vec<_> = subcommands
            .iter()
            .filter_map(|c| c.get_name().into())
            .collect();
        assert!(names.contains(&"daemon"));
        assert!(names.contains(&"workers"));
        assert!(names.contains(&"status"));
        assert!(names.contains(&"config"));
        assert!(names.contains(&"hook"));
    }

    // -------------------------------------------------------------------------
    // Queue Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_queue_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue"]).unwrap();
        match cli.command {
            Some(Commands::Queue { watch, follow }) => {
                assert!(!watch);
                assert!(!follow);
            }
            _ => fail_expected("Expected queue command"),
        }
    }

    #[test]
    fn cli_parses_queue_watch() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue", "--watch"]).unwrap();
        match cli.command {
            Some(Commands::Queue { watch, .. }) => {
                assert!(watch);
            }
            _ => fail_expected("Expected queue command with watch"),
        }
    }

    #[test]
    fn cli_parses_queue_watch_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue", "-w"]).unwrap();
        match cli.command {
            Some(Commands::Queue { watch, .. }) => {
                assert!(watch);
            }
            _ => fail_expected("Expected queue command with -w"),
        }
    }

    #[test]
    fn cli_parses_queue_follow() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue", "--follow"]).unwrap();
        match cli.command {
            Some(Commands::Queue { follow, .. }) => {
                assert!(follow);
            }
            _ => fail_expected("Expected queue command with follow"),
        }
    }

    #[test]
    fn cli_parses_queue_follow_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue", "-f"]).unwrap();
        match cli.command {
            Some(Commands::Queue { follow, .. }) => {
                assert!(follow);
            }
            _ => fail_expected("Expected queue command with -f"),
        }
    }

    #[test]
    fn cli_parses_queue_watch_and_follow() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "queue", "-wf"]).unwrap();
        match cli.command {
            Some(Commands::Queue { watch, follow }) => {
                assert!(watch);
                assert!(follow);
            }
            _ => fail_expected("Expected queue command with watch and follow"),
        }
    }

    // -------------------------------------------------------------------------
    // Cancel Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_cancel_by_id() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "42"]).unwrap();
        match cli.command {
            Some(Commands::Cancel {
                build_id,
                all,
                force,
                yes,
                dry_run,
            }) => {
                assert_eq!(build_id, Some(42));
                assert!(!all);
                assert!(!force);
                assert!(!yes);
                assert!(!dry_run);
            }
            _ => fail_expected("Expected cancel command"),
        }
    }

    #[test]
    fn cli_parses_cancel_all() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { all, .. }) => {
                assert!(all);
            }
            _ => fail_expected("Expected cancel --all command"),
        }
    }

    #[test]
    fn cli_parses_cancel_all_yes() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "--all", "--yes"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { all, yes, .. }) => {
                assert!(all);
                assert!(yes);
            }
            _ => fail_expected("Expected cancel --all --yes command"),
        }
    }

    #[test]
    fn cli_parses_cancel_force() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "42", "--force"]).unwrap();
        match cli.command {
            Some(Commands::Cancel {
                build_id, force, ..
            }) => {
                assert_eq!(build_id, Some(42));
                assert!(force);
            }
            _ => fail_expected("Expected cancel with --force"),
        }
    }

    #[test]
    fn cli_parses_cancel_force_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "42", "-f"]).unwrap();
        match cli.command {
            Some(Commands::Cancel {
                build_id, force, ..
            }) => {
                assert_eq!(build_id, Some(42));
                assert!(force);
            }
            _ => fail_expected("Expected cancel with -f"),
        }
    }

    #[test]
    fn cli_parses_cancel_yes_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "--all", "-y"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { yes, .. }) => {
                assert!(yes);
            }
            _ => fail_expected("Expected cancel with -y"),
        }
    }

    #[test]
    fn cli_parses_cancel_dry_run() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "--dry-run"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { dry_run, .. }) => {
                assert!(dry_run);
            }
            _ => fail_expected("Expected cancel with --dry-run"),
        }
    }

    #[test]
    fn cli_parses_cancel_dry_run_short() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "-n"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { dry_run, .. }) => {
                assert!(dry_run);
            }
            _ => fail_expected("Expected cancel with -n"),
        }
    }

    #[test]
    fn cli_parses_cancel_dry_run_with_id() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "42", "--dry-run"]).unwrap();
        match cli.command {
            Some(Commands::Cancel {
                build_id, dry_run, ..
            }) => {
                assert_eq!(build_id, Some(42));
                assert!(dry_run);
            }
            _ => fail_expected("Expected cancel 42 --dry-run"),
        }
    }

    #[test]
    fn cli_parses_cancel_all_dry_run_combined() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "cancel", "-an"]).unwrap();
        match cli.command {
            Some(Commands::Cancel { all, dry_run, .. }) => {
                assert!(all);
                assert!(dry_run);
            }
            _ => fail_expected("Expected cancel -an"),
        }
    }

    // -------------------------------------------------------------------------
    // SelfTest Subcommand Tests
    // -------------------------------------------------------------------------

    #[test]
    fn cli_parses_self_test_default() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest {
                action,
                worker,
                all,
                project,
                timeout,
                debug,
                scheduled,
                smoke,
                soak,
                load,
                dry_run,
            }) => {
                assert!(action.is_none());
                assert!(worker.is_none());
                assert!(!all);
                assert!(project.is_none());
                assert_eq!(timeout, 300);
                assert!(!debug);
                assert!(!scheduled);
                assert!(!smoke);
                assert!(!soak);
                assert!(!load);
                assert!(!dry_run);
            }
            _ => fail_expected("Expected self-test command"),
        }
    }

    #[test]
    fn cli_parses_self_test_worker() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--worker", "css"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { worker, all, .. }) => {
                assert_eq!(worker.as_deref(), Some("css"));
                assert!(!all);
            }
            _ => fail_expected("Expected self-test --worker command"),
        }
    }

    #[test]
    fn cli_parses_self_test_smoke_dry_run() {
        let _guard = test_guard!();
        let cli =
            Cli::try_parse_from(["rch", "self-test", "--smoke", "--dry-run", "--soak"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest {
                smoke,
                soak,
                dry_run,
                ..
            }) => {
                assert!(smoke);
                assert!(soak);
                assert!(dry_run);
            }
            _ => fail_expected("Expected self-test --smoke command"),
        }
    }

    #[test]
    fn cli_parses_self_test_smoke_load() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--smoke", "--load", "--all"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest {
                smoke, load, all, ..
            }) => {
                assert!(smoke);
                assert!(load);
                assert!(all);
            }
            _ => fail_expected("Expected self-test --smoke --load command"),
        }
    }

    #[test]
    fn cli_parses_self_test_all() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--all"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { all, .. }) => {
                assert!(all);
            }
            _ => fail_expected("Expected self-test --all command"),
        }
    }

    #[test]
    fn cli_parses_self_test_timeout() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--timeout", "600"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { timeout, .. }) => {
                assert_eq!(timeout, 600);
            }
            _ => fail_expected("Expected self-test --timeout command"),
        }
    }

    #[test]
    fn cli_parses_self_test_debug() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--debug"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { debug, .. }) => {
                assert!(debug);
            }
            _ => fail_expected("Expected self-test --debug command"),
        }
    }

    #[test]
    fn cli_parses_self_test_scheduled() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--scheduled"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { scheduled, .. }) => {
                assert!(scheduled);
            }
            _ => fail_expected("Expected self-test --scheduled command"),
        }
    }

    #[test]
    fn cli_parses_self_test_status() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "status"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { action, .. }) => {
                assert!(matches!(action, Some(SelfTestAction::Status)));
            }
            _ => fail_expected("Expected self-test status command"),
        }
    }

    #[test]
    fn cli_parses_self_test_history() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "history"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { action, .. }) => {
                assert!(matches!(
                    action,
                    Some(SelfTestAction::History { limit: 10 })
                ));
            }
            _ => fail_expected("Expected self-test history command"),
        }
    }

    #[test]
    fn cli_parses_self_test_history_limit() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "history", "--limit", "20"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { action, .. }) => {
                assert!(matches!(
                    action,
                    Some(SelfTestAction::History { limit: 20 })
                ));
            }
            _ => fail_expected("Expected self-test history --limit command"),
        }
    }

    #[test]
    fn cli_parses_self_test_project() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rch", "self-test", "--project", "/tmp/test"]).unwrap();
        match cli.command {
            Some(Commands::SelfTest { project, .. }) => {
                assert_eq!(
                    project.as_ref().map(|p| p.display().to_string()),
                    Some("/tmp/test".to_string())
                );
            }
            _ => fail_expected("Expected self-test --project command"),
        }
    }

    // -------------------------------------------------------------------------
    // Output Format Utility Tests
    // -------------------------------------------------------------------------

    #[test]
    fn machine_output_requested_json_flag_true() {
        let _guard = test_guard!();
        assert!(machine_output_requested(None, true));
    }

    #[test]
    fn machine_output_requested_format_some() {
        let _guard = test_guard!();
        assert!(machine_output_requested(Some("toon"), false));
    }

    #[test]
    fn machine_output_requested_both_set() {
        let _guard = test_guard!();
        assert!(machine_output_requested(Some("json"), true));
    }

    #[test]
    fn machine_output_requested_neither_set() {
        let _guard = test_guard!();
        assert!(!machine_output_requested(None, false));
    }

    #[test]
    fn machine_output_requested_honors_documented_rch_json_env() {
        let _guard = test_guard!();
        // AGENTS.md and the README both document RCH_JSON=1 as the FIRST thing
        // consulted when choosing an output mode. The CLI read flags only, so
        // an agent following the documented route got a rich terminal panel
        // where it expected an envelope — and the failure looked like malformed
        // JSON rather than a mode mismatch (bd-e92eh).
        for value in ["1", "true", "TRUE", "yes", "on", "enabled"] {
            assert!(
                machine_output_requested_with(None, false, Some(value)),
                "RCH_JSON={value} must request machine output"
            );
        }
        // The VALUE is honored, not merely the variable's presence: exporting
        // RCH_JSON=0 asked for no JSON.
        for value in ["0", "false", "no", "off", "disabled", "", "  "] {
            assert!(
                !machine_output_requested_with(None, false, Some(value)),
                "RCH_JSON={value:?} must NOT request machine output"
            );
        }
        assert!(!machine_output_requested_with(None, false, None));
        // Flags still win on their own.
        assert!(machine_output_requested_with(None, true, Some("0")));
        assert!(machine_output_requested_with(
            Some("toon"),
            false,
            Some("0")
        ));
    }

    #[test]
    fn top_level_api_error_classifies_daemon_response_parse_as_serde() {
        let _guard = test_guard!();
        let error = anyhow::anyhow!(
            "Failed to parse SpeedScore list response: invalid type: string \"healthy\""
        );
        let api_error = top_level_api_error(&error);

        assert_eq!(api_error.code, ErrorCode::InternalSerdeError.code_string());
        assert_eq!(
            api_error.details.as_deref(),
            Some("Failed to parse SpeedScore list response: invalid type: string \"healthy\"")
        );
    }

    #[test]
    fn top_level_api_error_keeps_typed_config_invalid_worker_code() {
        let _guard = test_guard!();
        // Issue #58: an unknown `--workers` id is a config/usage error, not
        // RCH-E504, even when wrapped in further anyhow context.
        let error = unknown_worker_filter_error(&["nonexistent-worker"], "alpha, beta")
            .context("rch gc --dry-run");
        let api_error = top_level_api_error(&error);

        assert_eq!(api_error.code, ErrorCode::ConfigInvalidWorker.code_string());
        assert_ne!(api_error.code, ErrorCode::InternalStateError.code_string());
        let rendered = format!("{api_error}");
        assert!(rendered.contains("nonexistent-worker"), "{rendered}");
        assert!(rendered.contains("alpha, beta"), "{rendered}");
    }

    #[test]
    fn top_level_api_error_preserves_typed_context_and_local_build_warning() {
        let _guard = test_guard!();
        let expected = ApiError::from_code(ErrorCode::InternalDaemonSocket)
            .with_details("Failed to connect to daemon: connection refused")
            .with_context(
                "local_build_warning",
                "1 local build on a dispatcher: PID 42",
            );
        let error = anyhow::anyhow!("Failed to connect to daemon: connection refused")
            .context(expected.clone())
            .context("rch status");

        assert_eq!(top_level_api_error(&error), expected);
    }

    #[test]
    fn golden_top_level_api_error_for_daemon_response_parse_failure() {
        let _guard = test_guard!();
        const FIXTURE_PATH: &str =
            "../../tests/goldens/ft_4tp7g/top_level_daemon_parse_error_api_error.json";
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/goldens/ft_4tp7g/top_level_daemon_parse_error_api_error.json"
        ))
        .expect("top-level api error golden fixture parses");
        assert_eq!(
            fixture["schema_version"],
            "rch.golden.top_level_api_error.v1"
        );

        let input_error = fixture["input_error"]
            .as_str()
            .expect("input_error is a string");
        let api_error = top_level_api_error(&anyhow::anyhow!(input_error.to_string()));
        assert_golden_json(
            serde_json::to_value(&api_error).expect("api error serializes"),
            &fixture["expected"],
            FIXTURE_PATH,
        );
    }

    #[test]
    fn top_level_api_error_keeps_toml_parse_as_config() {
        let _guard = test_guard!();
        let error = anyhow::anyhow!("TOML parse error at line 1, column 1");
        let api_error = top_level_api_error(&error);

        assert_eq!(api_error.code, ErrorCode::ConfigParseError.code_string());
    }

    #[test]
    fn resolve_output_format_explicit_json() {
        let _guard = test_guard!();
        assert_eq!(
            resolve_output_format(Some("json"), false),
            OutputFormat::Json
        );
    }

    #[test]
    fn resolve_output_format_explicit_toon() {
        let _guard = test_guard!();
        assert_eq!(
            resolve_output_format(Some("toon"), false),
            OutputFormat::Toon
        );
    }

    #[test]
    fn resolve_output_format_explicit_with_json_flag() {
        let _guard = test_guard!();
        // Explicit format takes precedence over json flag
        assert_eq!(
            resolve_output_format(Some("toon"), true),
            OutputFormat::Toon
        );
    }

    #[test]
    fn resolve_output_format_invalid_format_falls_back() {
        let _guard = test_guard!();
        // Invalid format string should fall back to Json default
        assert_eq!(
            resolve_output_format(Some("invalid"), false),
            OutputFormat::Json
        );
    }

    #[test]
    fn client_capabilities_separate_local_utilities_from_remote_operations() {
        for unix_transport in [false, true] {
            let features = client_features(unix_transport);
            let supported = |name| features.iter().find(|f| f.name == name).unwrap().enabled;
            assert!(supported("client-project-id"));
            assert!(supported("client-rchignore"));
            assert!(!supported("client-artifact-manifest"));
            for name in [
                "client-source-transfer",
                "client-force-invalidation",
                "client-remote-execution",
                "client-result-delivery",
            ] {
                assert_eq!(supported(name), unix_transport, "{name}");
            }
        }
    }

    #[test]
    fn capabilities_cover_every_required_runtime_and_categorize_all_commands() {
        let _guard = test_guard!();
        let output = build_capabilities_output();
        let runtime_names: std::collections::BTreeSet<&str> =
            output.runtimes.iter().map(|rt| rt.name.as_str()).collect();

        // Keep an exhaustive match on RequiredRuntime so any newly added
        // runtime fails compilation here unless capabilities advertise it.
        let required_names = [
            rch_common::RequiredRuntime::None,
            rch_common::RequiredRuntime::Rust,
            rch_common::RequiredRuntime::Bun,
            rch_common::RequiredRuntime::Node,
            rch_common::RequiredRuntime::Nix,
            rch_common::RequiredRuntime::Go,
            rch_common::RequiredRuntime::Zig,
        ];
        for runtime in required_names {
            let expected = match runtime {
                rch_common::RequiredRuntime::None => continue,
                rch_common::RequiredRuntime::Rust => "rust",
                rch_common::RequiredRuntime::Bun => "bun",
                rch_common::RequiredRuntime::Node => "node",
                rch_common::RequiredRuntime::Nix => "nix",
                rch_common::RequiredRuntime::Go => "go",
                rch_common::RequiredRuntime::Zig => "zig",
            };
            assert!(
                runtime_names.contains(expected),
                "build_capabilities_output().runtimes missing RequiredRuntime::{runtime:?} ({expected}); got {runtime_names:?}"
            );
        }

        let uncategorized: Vec<&str> = output
            .commands
            .iter()
            .filter(|cmd| cmd.category == "general")
            .map(|cmd| cmd.name.as_str())
            .collect();
        assert!(
            uncategorized.is_empty(),
            "all visible CLI subcommands should have a specific category, found general: {uncategorized:?}"
        );
    }

    #[test]
    fn test_cli_parse_convergence_subcommands() {
        let _guard = test_guard!();
        let cli_status =
            Cli::try_parse_from(["rch", "convergence", "status", "--worker", "w1", "--json"])
                .expect("parse convergence status");
        assert!(cli_status.json);
        assert!(matches!(
            cli_status.command,
            Some(Commands::Convergence {
                action: commands::convergence::ConvergenceAction::Status { worker: Some(ref w) }
            }) if w == "w1"
        ));

        let cli_dry = Cli::try_parse_from(["rch", "convergence", "dry-run", "w2"])
            .expect("parse convergence dry-run");
        assert!(matches!(
            cli_dry.command,
            Some(Commands::Convergence {
                action: commands::convergence::ConvergenceAction::DryRun { ref worker }
            }) if worker == "w2"
        ));

        let cli_repair = Cli::try_parse_from(["rch", "convergence", "repair", "w3"])
            .expect("parse convergence repair");
        assert!(matches!(
            cli_repair.command,
            Some(Commands::Convergence {
                action: commands::convergence::ConvergenceAction::Repair { ref worker }
            }) if worker == "w3"
        ));
    }
}
