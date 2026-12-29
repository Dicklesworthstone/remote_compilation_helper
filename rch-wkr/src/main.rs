//! Remote Compilation Helper - Worker Agent
//!
//! The worker agent runs on remote machines and executes compilation
//! commands, manages project caches, and responds to health checks.

#![forbid(unsafe_code)]

mod artifact_headers;
mod cache;
mod control_capture;
mod control_clock;
mod disk_supervisor;
mod executor;
mod file_sync;
mod git_archive_cache;
mod job_results;
mod mirror_ownership;
mod prepare;
mod recovery_reserve;
mod result_probe;
#[cfg(unix)]
mod runtime_probe;
mod scoped_launch;
mod source_admission;
mod source_claim_link;
mod source_claim_roots;
mod source_control;
mod source_freshness;
mod source_lock;
mod source_pair;
mod source_release;
mod source_retain;
mod source_settlement;
mod source_upload;
mod source_verifier;
mod staging_gc;
mod toolchain;
mod worker_cache;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rch_common::types::{DiskMount, WorkerDiskMounts};
use rch_common::{DEFAULT_ALIAS_PROJECT_ROOT, DEFAULT_CANONICAL_PROJECT_ROOT, WorkerCapabilities};
use rch_common::{LogConfig, init_logging};
use tracing::{debug, info, warn};

#[derive(Parser)]
#[command(name = "rch-wkr")]
#[command(
    author,
    version = rch_common::build_version_value_static(),
    about = "RCH worker agent - remote execution"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Retain previous declared job outputs and create fresh empty result dirs.
    /// Reads a versioned JSON preparation request from stdin; never deletes data.
    #[command(hide = true)]
    PrepareJobResults,
    /// Internal bounded source-admission clock and metadata-lock handoff.
    #[command(hide = true)]
    SourceAdmission {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal storage-independent, bounded lifecycle command observation.
    #[command(hide = true)]
    ControlCapture {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal bounded source-namespace execution and session settlement.
    #[command(hide = true)]
    SourceControl {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal descriptor-relative staging collection under source custody.
    #[command(hide = true)]
    StagingGc {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal best-effort sweep of an upload's private TMPDIR.
    #[cfg(unix)]
    #[command(hide = true)]
    PruneScratch { root: std::path::PathBuf },
    /// Internal report behind `rch gc --scratch` and the daemon's periodic
    /// sweep: idle build temp folders.
    #[cfg(unix)]
    #[command(hide = true)]
    ScratchGc {
        /// Remove the idle entries instead of only listing them.
        #[arg(long, conflicts_with = "sweep_secs")]
        apply: bool,
        /// Remove them as a periodic sweep, for at most about this long.
        #[arg(long)]
        sweep_secs: Option<u64>,
        #[arg(required = true)]
        bases: Vec<std::path::PathBuf>,
    },
    /// Recheck transfer-discovered targets under the worker GC guards.
    #[cfg(unix)]
    #[command(hide = true)]
    CollectIdleCaches {
        /// Limit this pass to run-specific targets under the per-job idle policy.
        #[arg(long)]
        per_job: bool,
        idle_minutes: u64,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Internal descriptor-bound removal for explicitly requested force-resync.
    #[command(hide = true)]
    ForceResync {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal worker-local RABS preparation followed by one Cargo exec.
    #[command(hide = true)]
    WorkerCache {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal monotonic observation and source-admission budgets.
    #[command(hide = true)]
    ControlClock {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal disk reservation, measurement and execution supervision.
    #[command(hide = true)]
    DiskSupervise {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal descriptor and process-group checks for scoped launches.
    #[command(hide = true)]
    ScopedLaunch {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal bounded executable-header evidence for artifact preflight.
    #[command(hide = true)]
    ArtifactHeaders {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal exact CMake final-output query for generated Unix Makefiles.
    #[command(hide = true)]
    CmakeOutputs {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Start a new session, then exec the command (Darwin has setsid(2) but
    /// no setsid(1)). Internal: used by the remote build launcher.
    #[cfg(unix)]
    #[command(hide = true)]
    Setsid {
        /// Restore standard descriptors that were closed before worker startup.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=7))]
        closed_stdio: u8,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Worker-local recovery byte reserve for source-registry metadata.
    /// Internal: driven by the wrappers in `rch_common::recovery_reserve`.
    #[command(hide = true)]
    RecoveryReserve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal durable-file sync used before publishing completion receipts.
    #[command(hide = true)]
    FileSync {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal verified Git source-archive cache for clean-overlay transfer.
    #[command(hide = true)]
    GitArchiveCache {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal descriptor-relative result-directory observation for recovery.
    #[command(hide = true)]
    ResultDirectory {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal source namespace creation and read-only topology checks.
    #[command(hide = true)]
    SourceNamespacePaths {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal exact source-content manifest verification over stdin.
    #[command(hide = true)]
    VerifySourceContent {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal content-aware source timestamp preparation and qualification.
    #[command(hide = true)]
    SourceFreshness {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal no-replace retirement of an owned source tree.
    #[command(hide = true)]
    SourceRetain {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal advisory source locks and independently supervised liveness.
    #[command(hide = true)]
    SourceLock {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal no-copy publication of verified source cancellation records.
    #[command(hide = true)]
    SourceClaimLink {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal read-only inventory of registered worker source roots.
    #[command(hide = true)]
    SourceClaimRoots {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal native, read-only target/cache inventory. Never authorizes GC.
    #[command(hide = true)]
    CacheInventory {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal cancellation observation and exact source-lock release framing.
    #[command(hide = true)]
    SourceRelease {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal exact namespace discovery and terminal cancellation settlement.
    #[command(hide = true)]
    SourceSettlement {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal durable custody and release receipts for clean-overlay pairs.
    #[command(hide = true)]
    SourcePair {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Internal source receiver admission under an exact durable source grant.
    #[command(hide = true)]
    SourceUpload {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Internal bounded, pruned, read-only mirror-tree ownership probe.
    #[command(hide = true)]
    MirrorOwnership {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Read a Darwin kernel birth/group witness for remote lifecycle control.
    ProcessIdentity {
        /// Process to inspect; no signals are sent.
        pid: u32,
    },
    /// Ensure the requested Rust toolchain inside a guarded execution.
    PrepareToolchain {
        #[arg(long)]
        toolchain: String,
    },
    /// Internal dependency-installer supervisor, dispatched before Tokio starts.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    PrepareInstaller {
        #[arg(long)]
        supervisor_pid: Option<u32>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Run a compilation command
    Execute {
        /// Working directory
        #[arg(short, long)]
        workdir: String,

        /// Command to execute
        #[arg(short, long)]
        command: String,

        /// Toolchain to use (e.g., "nightly", "nightly-2024-01-15", "stable")
        ///
        /// If specified, the worker will ensure this toolchain is available
        /// (installing via rustup if necessary) and wrap the command with
        /// `rustup run <toolchain>`.
        #[arg(short, long)]
        toolchain: Option<String>,

        /// Maximum additional allocated output bytes for this job.
        #[arg(long, requires = "disk_min_free_bytes", value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
        disk_budget_bytes: Option<u64>,

        /// Free bytes that this job must preserve on each output filesystem.
        #[arg(long, requires = "disk_budget_bytes", value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        disk_min_free_bytes: Option<u64>,
    },

    /// Respond to health check
    Health,

    /// Compile and execute a fresh Rust fixture before runtime-fault recovery.
    RuntimeProbe {
        /// Emit the versioned recovery receipt after both stages succeed.
        #[arg(long)]
        json: bool,
    },

    /// Report system info (human-readable)
    Info,

    /// Report runtime capabilities (JSON output for daemon)
    ///
    /// Returns a JSON object with detected runtime versions for
    /// Rust, Bun, Node.js, and npm. Used by the daemon during
    /// health checks to populate WorkerCapabilities.
    Capabilities {
        /// Operator-declared named tool probes to verify, as a JSON array of
        /// `{"name": "clang", "command": ["clang", "--version"]}`.
        ///
        /// The daemon passes the declarations from `workers.toml`; each argv
        /// runs directly (no shell) and a zero exit marks the tool present.
        /// Omitted entirely when a worker declares no tools, so a worker
        /// running an older binary is unaffected.
        #[arg(long, value_name = "JSON")]
        tool_probe: Option<String>,
        /// Measure staging capacity only if the worker has write and search
        /// access to the root or its nearest existing directory. Creates nothing.
        /// Omitted for legacy workers without a configured root override.
        #[arg(long, value_name = "PATH", value_parser = parse_staging_probe_root)]
        staging_root: Option<String>,
    },

    /// Collect explicitly named idle RCH target and Cargo cache directories (Unix).
    Cleanup {
        /// Minimum idle hours (at least 1 for per-job targets, 24 for shared caches).
        #[arg(long, default_value = "168")]
        max_age_hours: u64,
        /// Absolute paths to managed caches. Use rch gc to preview the fleet.
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<String>,
    },

    /// Collect a telemetry snapshot
    Telemetry {
        /// Output format (json or pretty)
        #[arg(long, default_value = "json")]
        format: OutputFormat,

        /// Sampling window in milliseconds for rate-based metrics
        #[arg(long, default_value_t = 200)]
        sample_ms: u64,

        /// Disable disk telemetry collection
        #[arg(long)]
        no_disk: bool,

        /// Disable network telemetry collection
        #[arg(long)]
        no_network: bool,

        /// Override worker ID (defaults to RCH_WORKER_ID or HOSTNAME)
        #[arg(long)]
        worker_id: Option<String>,
    },

    /// Run a benchmark
    Benchmark {
        /// Output format
        #[arg(long, value_enum, default_value = "pretty")]
        format: OutputFormat,

        /// Output JSON (shorthand for --format json)
        #[arg(long)]
        json: bool,
    },

    /// Pre-execution preparation (e.g. `bun install` for Node projects).
    ///
    /// For Bun/Node projects, fingerprints package.json + lockfiles, runs
    /// `bun install` / `pnpm install` / etc. on cache miss, and persists the
    /// fingerprint so subsequent prepare calls hit the cache. For Rust /
    /// non-Node runtimes this is a no-op (returns Skipped). Output is JSON.
    Prepare {
        /// Project root directory on the worker.
        #[arg(long)]
        project: String,

        /// Required runtime: rust | bun | node | none.
        #[arg(long, default_value = "none")]
        runtime: PrepareRuntime,

        /// Directory for install logs (default: <project>/.rch_prepare_logs/).
        #[arg(long)]
        log_dir: Option<String>,

        /// Emit a bounded execution-layout selector on success; report JSON
        /// goes to stderr. Used by the owned dependency execution wrapper.
        #[arg(long)]
        execution_layout: bool,

        /// Include the prepared workspace root's bounded parent distance in
        /// the execution selector, while preserving the invocation directory.
        #[arg(long, requires = "execution_layout")]
        workspace_root: bool,

        /// Refuse if resolution differs from the root admitted by the disk
        /// monitor. This path must be absolute and already canonical.
        #[arg(long)]
        expected_preparation_root: Option<String>,

        /// Limit ordinary workspace ascent to the synchronized source scope.
        #[arg(long)]
        preparation_boundary: Option<String>,
    },

    /// Inspect, install or verify exact dependency ownership for a source proof.
    /// Inspect/install accept a bounded PreparedDependencyRequest on stdin.
    /// Verify loads the completed request and never runs an installer.
    PrepareProof {
        #[arg(long, value_enum)]
        mode: PrepareProofMode,

        /// Dependency installation root on the worker.
        #[arg(long)]
        project: String,

        /// Actual command cwd; required to verify a workspace member's proof.
        #[arg(long)]
        invocation_project: Option<String>,

        #[arg(long, value_enum)]
        runtime: PrepareRuntime,

        #[arg(long)]
        expected_request_digest: Option<String>,

        #[arg(long)]
        expected_attestation_digest: Option<String>,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum PrepareProofMode {
    Inspect,
    Install,
    Verify,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum PrepareRuntime {
    Rust,
    Bun,
    Node,
    None,
}

impl From<PrepareRuntime> for rch_common::types::RequiredRuntime {
    fn from(value: PrepareRuntime) -> Self {
        match value {
            PrepareRuntime::Rust => Self::Rust,
            PrepareRuntime::Bun => Self::Bun,
            PrepareRuntime::Node => Self::Node,
            PrepareRuntime::None => Self::None,
        }
    }
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum OutputFormat {
    Json,
    Pretty,
}

/// Reexecute this deployed worker without relying on the remote shell's PATH.
pub(crate) fn native_worker_executable() -> std::io::Result<std::path::PathBuf> {
    #[cfg(not(test))]
    {
        std::env::current_exe()
    }
    #[cfg(test)]
    {
        // The unit-test executable has libtest's entry point. Its child must
        // use the real worker binary to exercise the production CLI contract.
        if let Some(path) = std::env::var_os("RCH_WKR_BIN") {
            let path = std::path::PathBuf::from(path);
            if path.is_file() {
                return Ok(path);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "RCH_WKR_BIN must name the matching worker binary",
            ));
        }
        let current = std::env::current_exe()?;
        let name = format!("rch-wkr{}", std::env::consts::EXE_SUFFIX);
        current
            .ancestors()
            .skip(1)
            .map(|directory| directory.join(&name))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "build rch-wkr beside these tests or set RCH_WKR_BIN",
                )
            })
    }
}

/// An anonymous pipe `(read, write)` with `FD_CLOEXEC` on both ends and, when
/// `nonblock` is set, `O_NONBLOCK` on both ends: exactly what
/// `pipe2(O_CLOEXEC[ | O_NONBLOCK])` creates.
///
/// Targets with `pipe2` make that one atomic call (rustix's `pipe_with`).
/// Apple targets have no `pipe2`, and rustix omits `pipe_with`/`PipeFlags`
/// there, so they use `pipe_then_set_flags`: `pipe()`, then `fcntl` on each
/// end. A failed step returns its error, and dropping the `OwnedFd`s closes
/// both ends.
///
/// That fallback is not atomic: a child forked by another thread between
/// `pipe()` and the `F_SETFD` calls inherits both descriptors across its exec.
/// std's own macOS anonymous pipe (`std::sys::pipe::unix::pipe`, behind
/// `std::io::pipe` and `Stdio::piped`) has the same window. No current caller
/// is exposed to it: the control-capture observer, the disk-supervise guardian
/// and the source-lock observer each create their pipes from the synchronous
/// entry point, before the process has any other thread, and spawn their child
/// afterwards on that same thread. A caller that runs while other threads may
/// fork would have to accept that window on macOS.
#[cfg(unix)]
pub(crate) fn pipe_cloexec(
    nonblock: bool,
) -> rustix::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    #[cfg(not(target_vendor = "apple"))]
    {
        let mut flags = rustix::pipe::PipeFlags::CLOEXEC;
        if nonblock {
            flags |= rustix::pipe::PipeFlags::NONBLOCK;
        }
        rustix::pipe::pipe_with(flags)
    }
    #[cfg(target_vendor = "apple")]
    {
        pipe_then_set_flags(nonblock)
    }
}

/// The non-atomic `pipe()` + `fcntl` path of [`pipe_cloexec`]. Test builds
/// compile it on every Unix target so Linux runs cover the path macOS ships.
#[cfg(all(unix, any(target_vendor = "apple", test)))]
fn pipe_then_set_flags(
    nonblock: bool,
) -> rustix::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    let (reader, writer) = rustix::pipe::pipe()?;
    for end in [&reader, &writer] {
        // A new descriptor has no descriptor flags; FD_CLOEXEC is the only one.
        rustix::io::fcntl_setfd(end, rustix::io::FdFlags::CLOEXEC)?;
        if nonblock {
            let flags = rustix::fs::fcntl_getfl(end)?;
            rustix::fs::fcntl_setfl(end, flags | rustix::fs::OFlags::NONBLOCK)?;
        }
    }
    Ok((reader, writer))
}

#[cfg(all(test, unix))]
mod pipe_cloexec_tests {
    use super::{pipe_cloexec, pipe_then_set_flags};
    use rustix::fs::OFlags;
    use rustix::io::{Errno, FdFlags};
    use std::os::fd::OwnedFd;

    fn assert_pipe((reader, writer): (OwnedFd, OwnedFd), nonblock: bool) {
        for end in [&reader, &writer] {
            assert!(
                rustix::io::fcntl_getfd(end)
                    .unwrap()
                    .contains(FdFlags::CLOEXEC),
                "FD_CLOEXEC missing on {end:?}"
            );
            assert_eq!(
                rustix::fs::fcntl_getfl(end)
                    .unwrap()
                    .contains(OFlags::NONBLOCK),
                nonblock,
                "O_NONBLOCK on {end:?}"
            );
        }
        // Callers rely on the (read, write) order.
        assert_eq!(rustix::io::write(&writer, b"x"), Ok(1));
        let mut byte = [0_u8; 1];
        assert_eq!(rustix::io::read(&reader, &mut byte[..]), Ok(1));
        assert_eq!(byte, *b"x");
        if nonblock {
            // An empty nonblocking pipe refuses to wait for its writer.
            assert_eq!(rustix::io::read(&reader, &mut byte[..]), Err(Errno::AGAIN));
        }
    }

    #[test]
    fn pipe_cloexec_sets_cloexec_on_both_ends() {
        assert_pipe(pipe_cloexec(false).unwrap(), false);
        assert_pipe(pipe_then_set_flags(false).unwrap(), false);
    }

    #[test]
    fn pipe_cloexec_sets_nonblock_on_both_ends_when_asked() {
        assert_pipe(pipe_cloexec(true).unwrap(), true);
        assert_pipe(pipe_then_set_flags(true).unwrap(), true);
    }
}

fn main() -> Result<()> {
    exit_quietly_when_stdout_reader_is_gone();
    let cli = Cli::parse();
    if let Commands::PrepareJobResults = &cli.command {
        std::process::exit(job_results::main());
    }
    if let Commands::RuntimeProbe { json } = &cli.command {
        #[cfg(unix)]
        return runtime_probe::run(*json);
        #[cfg(not(unix))]
        {
            let _ = json;
            anyhow::bail!(
                "runtime recovery requires owned compiler process-tree cleanup; unavailable on this platform"
            );
        }
    }
    // This bounded control-plane probe is called by watchdogs and recovery.
    // Do not start a thread pool or initialize optional logging sinks for it:
    // neither is needed to read a kernel identity, and both can delay/refuse
    // cleanup independently of the actual process observation.
    if let Commands::ProcessIdentity { pid } = &cli.command {
        return print_process_identity(*pid);
    }
    if let Commands::ControlCapture { arguments } = &cli.command {
        std::process::exit(control_capture::main(arguments));
    }
    if let Commands::SourceControl { arguments } = &cli.command {
        std::process::exit(source_control::main(arguments));
    }
    if let Commands::StagingGc { arguments } = &cli.command {
        std::process::exit(staging_gc::main(arguments));
    }
    #[cfg(unix)]
    if let Commands::PruneScratch { root } = &cli.command {
        return staging_gc::prune_scratch(root);
    }
    #[cfg(unix)]
    if let Commands::ScratchGc {
        apply,
        sweep_secs,
        bases,
    } = &cli.command
    {
        let request = match sweep_secs {
            Some(seconds) => staging_gc::ScratchGc::Sweep(std::time::Duration::from_secs(*seconds)),
            None if *apply => staging_gc::ScratchGc::Apply,
            None => staging_gc::ScratchGc::Preview,
        };
        return staging_gc::scratch_gc(bases, request);
    }
    #[cfg(unix)]
    if let Commands::CollectIdleCaches {
        per_job,
        idle_minutes,
        paths,
    } = &cli.command
    {
        let scope = if *per_job {
            cache::CacheScope::TransferJobs
        } else {
            cache::CacheScope::TransferCaches
        };
        return cache::collect_idle_caches(scope, *idle_minutes, paths);
    }
    #[cfg(unix)]
    if let Commands::Cleanup {
        max_age_hours,
        paths,
    } = &cli.command
    {
        let minutes = max_age_hours
            .checked_mul(60)
            .context("cache age overflows minutes")?;
        return cache::collect_idle_caches(cache::CacheScope::Explicit, minutes, paths);
    }
    if let Commands::ForceResync { arguments } = &cli.command {
        std::process::exit(staging_gc::force_resync_main(arguments));
    }
    if let Commands::WorkerCache { arguments } = &cli.command {
        std::process::exit(worker_cache::main(arguments));
    }
    if let Commands::ControlClock { arguments } = &cli.command {
        std::process::exit(control_clock::main(arguments));
    }
    if let Commands::DiskSupervise { arguments } = &cli.command {
        std::process::exit(disk_supervisor::main(arguments));
    }
    if let Commands::ScopedLaunch { arguments } = &cli.command {
        std::process::exit(scoped_launch::main(arguments));
    }
    // Reserve operations run sh in place of this process while holding a
    // lease; like the identity probe they need no runtime or logging.
    if let Commands::RecoveryReserve { arguments } = &cli.command {
        std::process::exit(recovery_reserve::main(arguments));
    }
    if let Commands::ArtifactHeaders { arguments } = &cli.command {
        std::process::exit(artifact_headers::main(arguments));
    }
    if let Commands::CmakeOutputs { arguments } = &cli.command {
        std::process::exit(rch_common::cmake_outputs::main(arguments));
    }
    if let Commands::FileSync { arguments } = &cli.command {
        std::process::exit(file_sync::main(arguments));
    }
    if let Commands::GitArchiveCache { arguments } = &cli.command {
        std::process::exit(git_archive_cache::main(arguments));
    }
    if let Commands::ResultDirectory { arguments } = &cli.command {
        std::process::exit(result_probe::main(arguments));
    }
    if let Commands::SourceNamespacePaths { arguments } = &cli.command {
        std::process::exit(rch_common::source_namespace_paths::main(arguments));
    }
    if let Commands::VerifySourceContent { arguments } = &cli.command {
        std::process::exit(source_verifier::main(arguments));
    }
    if let Commands::SourceFreshness { arguments } = &cli.command {
        std::process::exit(source_freshness::main(arguments));
    }
    if let Commands::SourceRetain { arguments } = &cli.command {
        std::process::exit(source_retain::main(arguments));
    }
    if let Commands::SourceLock { arguments } = &cli.command {
        std::process::exit(source_lock::main(arguments));
    }
    if let Commands::SourceClaimLink { arguments } = &cli.command {
        std::process::exit(source_claim_link::main(arguments));
    }
    if let Commands::SourceClaimRoots { arguments } = &cli.command {
        std::process::exit(source_claim_roots::main(arguments));
    }
    if let Commands::CacheInventory { arguments } = &cli.command {
        std::process::exit(cache::inventory_main(arguments));
    }
    if let Commands::SourceRelease { arguments } = &cli.command {
        std::process::exit(source_release::main(arguments));
    }
    if let Commands::SourceSettlement { arguments } = &cli.command {
        std::process::exit(source_settlement::main(arguments));
    }
    if let Commands::SourcePair { arguments } = &cli.command {
        std::process::exit(source_pair::main(arguments));
    }
    if let Commands::SourceUpload { arguments } = &cli.command {
        std::process::exit(source_upload::main(arguments));
    }
    if let Commands::MirrorOwnership { arguments } = &cli.command {
        std::process::exit(mirror_ownership::main(arguments));
    }
    if let Commands::SourceAdmission { arguments } = &cli.command {
        std::process::exit(source_admission::main(arguments));
    }
    #[cfg(unix)]
    if let Commands::Setsid {
        command,
        closed_stdio,
    } = &cli.command
    {
        return exec_in_new_session(command, *closed_stdio);
    }
    #[cfg(target_os = "linux")]
    if let Commands::PrepareInstaller {
        supervisor_pid,
        command,
    } = &cli.command
    {
        // Subreaper ownership and all-child waits must not share a process
        // with Tokio's child reaper or unrelated capability probes.
        if let Some(parent) = supervisor_pid {
            return prepare::exec_installer(command, *parent);
        }
        return prepare::run_installer_supervisor(command);
    }
    run_worker(cli)
}

/// Rust ignores SIGPIPE, so a write to a reader that already left (an rchd
/// capability probe that timed out at 25 s while the inventory scan ran on)
/// makes `println!` panic. Under `panic = "abort"` that became SIGABRT, and
/// apport wrote a ~288 MB core for each: 72+ on trj in one afternoon
/// (2026-10-15). Nobody is left to read the output, so exit as a SIGPIPE
/// death would (141) instead of aborting. Every other panic is unchanged.
fn exit_quietly_when_stdout_reader_is_gone() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if is_lost_reader_panic(info.payload()) {
            std::process::exit(141);
        }
        default_hook(info);
    }));
}

fn is_lost_reader_panic(payload: &(dyn std::any::Any + Send)) -> bool {
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    // std's own wording (library/std/src/io/stdio.rs); EPIPE is 32 on Linux
    // and macOS. The errno, not its locale-dependent text, is the evidence.
    message.starts_with("failed printing to std") && message.ends_with("(os error 32)")
}

/// `setsid(1)` for hosts without one: become a session leader, then exec.
/// Only returns (exit 1) when the session or the exec fails.
#[cfg(unix)]
fn exec_in_new_session(command: &[std::ffi::OsString], closed_stdio: u8) -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    rustix::process::setsid().context("setsid")?;
    for fd in 0..3 {
        if closed_stdio & (1 << fd) != 0 {
            nix::unistd::close(fd).context("restore closed standard descriptor")?;
        }
    }
    let error = std::process::Command::new(&command[0])
        .args(&command[1..])
        .exec();
    Err(error).with_context(|| format!("exec {}", command[0].to_string_lossy()))
}

fn print_process_identity(pid: u32) -> Result<()> {
    let witness = rch_common::process_identity::remote_process_witness(pid)
        .context("kernel process identity unavailable")?;
    println!("{witness}");
    Ok(())
}

#[tokio::main]
async fn run_worker(cli: Cli) -> Result<()> {
    // Initialize logging
    let mut log_config = LogConfig::from_env("info").with_stderr();
    if cli.verbose {
        log_config = log_config.with_level("debug");
    }
    let _logging_guards = init_logging(&log_config)?;

    match cli.command {
        Commands::PrepareJobResults => {
            anyhow::bail!("prepare-job-results requires the synchronous worker entry point")
        }
        Commands::SourceAdmission { .. } => {
            anyhow::bail!("source-admission requires the synchronous worker entry point")
        }
        Commands::MirrorOwnership { .. } => {
            anyhow::bail!("mirror-ownership requires the synchronous worker entry point")
        }
        Commands::ControlCapture { .. } => {
            anyhow::bail!("control-capture requires the synchronous worker entry point")
        }
        Commands::SourceControl { .. } => {
            anyhow::bail!("source-control requires the synchronous worker entry point")
        }
        Commands::StagingGc { .. } => {
            anyhow::bail!("staging-gc requires the synchronous worker entry point")
        }
        #[cfg(unix)]
        Commands::PruneScratch { .. } => {
            anyhow::bail!("prune-scratch requires the synchronous worker entry point")
        }
        #[cfg(unix)]
        Commands::ScratchGc { .. } => {
            anyhow::bail!("scratch-gc requires the synchronous worker entry point")
        }
        #[cfg(unix)]
        Commands::CollectIdleCaches { .. } => {
            anyhow::bail!("collect-idle-caches requires the synchronous worker entry point")
        }
        Commands::ForceResync { .. } => {
            anyhow::bail!("force-resync requires the synchronous worker entry point")
        }
        Commands::WorkerCache { .. } => {
            anyhow::bail!("worker-cache requires the synchronous worker entry point")
        }
        Commands::ControlClock { .. } => {
            anyhow::bail!("control-clock requires the synchronous worker entry point")
        }
        Commands::DiskSupervise { .. } => {
            anyhow::bail!("disk-supervise requires the synchronous worker entry point")
        }
        Commands::ScopedLaunch { .. } => {
            anyhow::bail!("scoped-launch requires the synchronous worker entry point")
        }
        Commands::ArtifactHeaders { .. } => {
            anyhow::bail!("artifact-headers requires the synchronous worker entry point")
        }
        Commands::CmakeOutputs { .. } => {
            anyhow::bail!("cmake-outputs requires the synchronous worker entry point")
        }
        Commands::ProcessIdentity { pid } => print_process_identity(pid),
        Commands::RecoveryReserve { .. } => {
            anyhow::bail!("recovery-reserve requires the synchronous worker entry point")
        }
        Commands::FileSync { .. } => {
            anyhow::bail!("file-sync requires the synchronous worker entry point")
        }
        Commands::GitArchiveCache { .. } => {
            anyhow::bail!("git-archive-cache requires the synchronous worker entry point")
        }
        Commands::ResultDirectory { .. } => {
            anyhow::bail!("result-directory requires the synchronous worker entry point")
        }
        Commands::SourceNamespacePaths { .. } => {
            anyhow::bail!("source-namespace-paths requires the synchronous worker entry point")
        }
        Commands::VerifySourceContent { .. } => {
            anyhow::bail!("verify-source-content requires the synchronous worker entry point")
        }
        Commands::SourceFreshness { .. } => {
            anyhow::bail!("source-freshness requires the synchronous worker entry point")
        }
        Commands::SourceRetain { .. } => {
            anyhow::bail!("source-retain requires the synchronous worker entry point")
        }
        Commands::SourceLock { .. } => {
            anyhow::bail!("source-lock requires the synchronous worker entry point")
        }
        Commands::SourceClaimLink { .. } => {
            anyhow::bail!("source-claim-link requires the synchronous worker entry point")
        }
        Commands::SourceClaimRoots { .. } => {
            anyhow::bail!("source-claim-roots requires the synchronous worker entry point")
        }
        Commands::CacheInventory { .. } => {
            anyhow::bail!("cache-inventory requires the synchronous worker entry point")
        }
        Commands::SourceRelease { .. } => {
            anyhow::bail!("source-release requires the synchronous worker entry point")
        }
        Commands::SourceSettlement { .. } => {
            anyhow::bail!("source-settlement requires the synchronous worker entry point")
        }
        Commands::SourcePair { .. } => {
            anyhow::bail!("source-pair requires the synchronous worker entry point")
        }
        Commands::SourceUpload { .. } => {
            anyhow::bail!("source-upload requires the synchronous worker entry point")
        }
        #[cfg(unix)]
        Commands::Setsid { .. } => {
            anyhow::bail!("setsid requires the synchronous worker entry point")
        }
        #[cfg(target_os = "linux")]
        Commands::PrepareInstaller { .. } => {
            anyhow::bail!("installer supervision requires the synchronous worker entry point")
        }
        Commands::PrepareToolchain { toolchain: name } => {
            let info = toolchain::parse_toolchain_string(&name);
            toolchain::ensure_toolchain(&info).with_context(|| {
                format!("Required toolchain {name} is unavailable; command was not run")
            })?;
            Ok(())
        }
        Commands::Execute {
            workdir,
            command,
            toolchain,
            disk_budget_bytes,
            disk_min_free_bytes,
        } => {
            let disk_budget = match (disk_budget_bytes, disk_min_free_bytes) {
                (Some(max_growth_bytes), Some(min_free_bytes)) => {
                    Some(rch_common::BuildDiskBudget {
                        max_growth_bytes,
                        uncapped_growth_bytes: None,
                        growth_limit_bytes: None,
                        min_free_bytes,
                        warm_policy: None,
                    })
                }
                _ => rch_common::BuildDiskBudget::cold_for_command(&command),
            };
            // Prepare the command, optionally wrapping with toolchain
            let final_command = if let Some(tc_str) = toolchain {
                // Parse toolchain string and ensure it's available
                let tc_info = toolchain::parse_toolchain_string(&tc_str);

                // Toolchain selection is part of the requested build, not a
                // best-effort optimization. A worker must never substitute its
                // default compiler when preparation fails. No user command or
                // project-cache touch has happened yet; report the error upstream.
                let wrapped = rch_common::wrap_command_with_toolchain(&command, Some(&tc_info));
                if disk_budget.is_some() {
                    let executable = std::env::current_exe()?;
                    let executable = executor::quote_shell_argument(
                        executable.to_str().context("worker path is not UTF-8")?,
                    );
                    format!(
                        "{executable} prepare-toolchain --toolchain {} || exit {}; {wrapped}",
                        executor::quote_shell_argument(&tc_str),
                        executor::EXIT_PREPARE_FAILED
                    )
                } else {
                    toolchain::ensure_toolchain(&tc_info).with_context(|| {
                        format!("Required toolchain {tc_str} is unavailable; command was not run")
                    })?;
                    info!("Toolchain {} ready", tc_str);
                    wrapped
                }
            } else {
                command
            };

            if let Err(error) = cache::touch_project(std::path::Path::new(&workdir)) {
                tracing::warn!(%workdir, %error, "Could not refresh working directory mtime");
            }

            let result = if disk_budget.is_some() {
                executor::execute_with_disk_budget(&workdir, &final_command, disk_budget).await
            } else {
                executor::execute(&workdir, &final_command).await
            };
            match result {
                Ok(()) => Ok(()),
                Err(err) => {
                    if let Some(failure) = err.downcast_ref::<executor::BuildDiskBudgetExceeded>() {
                        eprintln!("{failure}");
                        std::process::exit(120);
                    }
                    if let Some(failure) = err.downcast_ref::<executor::CommandFailed>() {
                        std::process::exit(failure.exit_code);
                    }
                    Err(err)
                }
            }
        }
        Commands::Health => {
            println!("OK");
            Ok(())
        }
        Commands::RuntimeProbe { .. } => {
            anyhow::bail!("runtime-probe requires the bounded control entry point")
        }
        Commands::Info => {
            print_system_info().await;
            Ok(())
        }
        Commands::Capabilities {
            tool_probe,
            staging_root,
        } => {
            let capabilities =
                probe_capabilities(tool_probe.as_deref(), staging_root.as_deref()).await;
            // Output as JSON for the daemon to parse
            println!("{}", serde_json::to_string(&capabilities)?);
            Ok(())
        }
        Commands::Cleanup { .. } => anyhow::bail!("cleanup requires the Unix worker GC guards"),
        Commands::Telemetry {
            format,
            sample_ms,
            no_disk,
            no_network,
            worker_id,
        } => {
            use rch_telemetry::collect::{collect_telemetry, resolve_worker_id};
            let worker_id = resolve_worker_id(worker_id);
            let mut telemetry = collect_telemetry(sample_ms, !no_disk, !no_network, worker_id)?;
            if let Some(disk) = telemetry.disk.as_mut() {
                disk.drive_utilization = build_drives().and_then(|drives| {
                    disk.split_drives(&drives, |drive| {
                        is_physical_drive(&std::path::Path::new("/sys/block").join(drive))
                    })
                });
            }

            let output = match format {
                OutputFormat::Json => telemetry.to_json()?,
                OutputFormat::Pretty => telemetry.to_json_pretty()?,
            };

            println!("{}", output);
            Ok(())
        }
        Commands::Benchmark { format, json } => {
            let fmt = if json { OutputFormat::Json } else { format };
            run_benchmark(fmt).await
        }
        Commands::Prepare {
            project,
            runtime,
            log_dir,
            execution_layout,
            workspace_root,
            expected_preparation_root,
            preparation_boundary,
        } => {
            use std::path::PathBuf;
            let project_path = PathBuf::from(&project);
            let log_dir_path = log_dir
                .map(PathBuf::from)
                .unwrap_or_else(|| project_path.join(".rch_prepare_logs"));
            let prepared = prepare::prepare(
                &project_path,
                runtime.into(),
                &log_dir_path,
                expected_preparation_root
                    .as_deref()
                    .map(std::path::Path::new),
                preparation_boundary.as_deref().map(std::path::Path::new),
            )
            .await?;
            let report = prepared.report;
            let serialized = serde_json::to_string(&report)?;
            if execution_layout {
                eprintln!("{serialized}");
            } else {
                println!("{serialized}");
            }
            // Exit code mapping (callers and e2e tests rely on these):
            //   0 - Skipped (cache hit / no-op for non-Node) or Installed (success)
            //   1 - Failed (install ran but exited non-zero)
            //   2 - Timeout (install exceeded RCH_PREPARE_INSTALL_TIMEOUT_SECS, was killed)
            // The two non-zero codes are distinct so an agent / shell
            // wrapper can branch on a network-stall remediation (timeout)
            // vs. a real install error (failed).
            match report.action {
                prepare::PrepareAction::Skipped | prepare::PrepareAction::Installed => {
                    if execution_layout {
                        let marker = match report.dependency_layout {
                            prepare::DependencyLayout::NodeModules => "RCH_PREPARED_NODE_MODULES",
                            prepare::DependencyLayout::YarnPnp => "RCH_PREPARED_YARN_PNP",
                        };
                        if workspace_root {
                            println!("{marker}:{}", prepared.root_parents);
                        } else {
                            println!("{marker}");
                        }
                    }
                    Ok(())
                }
                prepare::PrepareAction::Failed => std::process::exit(1),
                prepare::PrepareAction::Timeout => std::process::exit(2),
            }
        }
        Commands::PrepareProof {
            mode,
            project,
            invocation_project,
            runtime,
            expected_request_digest,
            expected_attestation_digest,
        } => {
            use rch_common::prepared_dependencies::{
                MAX_PREPARED_DEPENDENCY_JSON_BYTES, PreparedDependencyRequest,
            };
            use std::io::Read;
            let project = std::path::Path::new(&project);
            let runtime = runtime.into();
            if matches!(mode, PrepareProofMode::Verify) {
                let request_digest = expected_request_digest
                    .context("prepared verification requires --expected-request-digest")?;
                let attestation_digest = expected_attestation_digest
                    .context("prepared verification requires --expected-attestation-digest")?;
                let layout = prepare::proof_verify(
                    project,
                    runtime,
                    &request_digest,
                    &attestation_digest,
                    invocation_project.as_deref().map(std::path::Path::new),
                )
                .await?;
                println!(
                    "{}",
                    match layout {
                        prepare::DependencyLayout::NodeModules => {
                            "RCH_PREPARED_DEPENDENCIES_VERIFIED"
                        }
                        prepare::DependencyLayout::YarnPnp => {
                            "RCH_PREPARED_DEPENDENCIES_VERIFIED_YARN_PNP"
                        }
                    }
                );
                return Ok(());
            }
            anyhow::ensure!(
                expected_request_digest.is_none()
                    && expected_attestation_digest.is_none()
                    && invocation_project.is_none(),
                "expected preparation digests and invocation project are valid only in verify mode"
            );
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(MAX_PREPARED_DEPENDENCY_JSON_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(
                bytes.len() <= MAX_PREPARED_DEPENDENCY_JSON_BYTES,
                "prepared dependency request exceeds byte limit"
            );
            let request: PreparedDependencyRequest =
                serde_json::from_slice(&bytes).context("invalid prepared dependency request")?;
            request.validate()?;
            match mode {
                PrepareProofMode::Inspect => {
                    let state = prepare::proof_inspect(project, runtime, &request).await?;
                    println!("{}", serde_json::to_string(&state)?);
                }
                PrepareProofMode::Install => {
                    let attestation = prepare::proof_install(project, runtime, &request).await?;
                    println!("{}", serde_json::to_string(&attestation)?);
                }
                PrepareProofMode::Verify => unreachable!("verify returned before reading stdin"),
            }
            Ok(())
        }
    }
}

async fn print_system_info() {
    use std::process::Command;

    println!("=== System Info ===");

    // CPU cores
    if let Ok(output) = Command::new("nproc").output()
        && let Ok(cores) = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u32>()
    {
        println!("Cores: {}", cores);
    }

    // Memory
    if let Ok(output) = Command::new("free").args(["-h"]).output() {
        let output_str = String::from_utf8_lossy(&output.stdout);
        for line in output_str.lines() {
            if line.starts_with("Mem:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    println!("Memory: {}", parts[1]);
                }
            }
        }
    }

    // Rust toolchain
    println!("\n=== Rust ===");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let ((rustc, _), cargo) = tokio::join!(
        probe_runtime_version("rustc", &["--version"], deadline),
        probe_worker_cargo(),
    );
    if let Some(version) = rustc {
        println!("rustc: {version}");
    }
    match cargo {
        Ok(version) => println!("cargo: {version}"),
        Err(error) => println!("cargo: unavailable ({error:#})"),
    }

    // C/C++ compilers
    println!("\n=== C/C++ ===");
    if let Ok(output) = Command::new("gcc").args(["--version"]).output() {
        let first_line = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!("gcc: {}", first_line);
    }
    if let Ok(output) = Command::new("clang").args(["--version"]).output() {
        let first_line = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!("clang: {}", first_line);
    }

    // Tools
    println!("\n=== Tools ===");
    if let Ok(output) = Command::new("zstd").args(["--version"]).output() {
        println!("zstd: {}", String::from_utf8_lossy(&output.stdout).trim());
    }
    if let Ok(output) = Command::new("rsync").args(["--version"]).output() {
        let first_line = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!("rsync: {}", first_line);
    }

    // JavaScript/TypeScript runtimes
    println!("\n=== JavaScript Runtimes ===");
    if let Ok(output) = Command::new("bun").args(["--version"]).output() {
        if output.status.success() {
            println!("bun: {}", String::from_utf8_lossy(&output.stdout).trim());
        }
    } else {
        println!("bun: not installed");
    }
    if let Ok(output) = runtime_command("node").args(["--version"]).output() {
        if output.status.success() {
            println!("node: {}", String::from_utf8_lossy(&output.stdout).trim());
        }
    } else {
        println!("node: not installed");
    }
    if let Ok(output) = runtime_command("npm").args(["--version"]).output() {
        if output.status.success() {
            println!("npm: {}", String::from_utf8_lossy(&output.stdout).trim());
        }
    } else {
        println!("npm: not installed");
    }
}

#[derive(Debug, Default)]
struct DeclaredToolProbeResults {
    present: Vec<String>,
    absent: Vec<String>,
    pending: Vec<String>,
    warnings: Vec<String>,
}

enum ToolProbeOutcome {
    Present,
    Absent,
    Pending(String),
}

/// Both fixed native probes and operator declarations use the same bounded
/// process ownership. Exit status alone decides presence; output is discarded.
async fn probe_tool_status(
    mut command: tokio::process::Command,
    name: &str,
    deadline: tokio::time::Instant,
) -> ToolProbeOutcome {
    use std::process::Stdio;
    use tokio::time::{Instant, timeout, timeout_at};

    if Instant::now() >= deadline {
        return ToolProbeOutcome::Pending(format!(
            "tool probe {name}: shared deadline reached before spawn"
        ));
    }
    command
        .envs(rch_common::MANAGED_CARGO_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Control-plane probes own their groups; they are not nested inside a
    // workload's disk-budget process group.
    #[cfg(unix)]
    let child = rch_common::ssh::OwnedProcessGroup::spawn(&mut command);
    #[cfg(not(unix))]
    let child = command.kill_on_drop(true).spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::InvalidInput
            ) =>
        {
            return ToolProbeOutcome::Absent;
        }
        Err(error) => {
            return ToolProbeOutcome::Pending(format!(
                "tool probe {name} could not start: {error}"
            ));
        }
    };
    let result = timeout_at(deadline, child.wait()).await;
    let mut warning = match result {
        // A ready future may beat an expired timer after a scheduler stall.
        Ok(Ok(status)) if Instant::now() < deadline => {
            return if status.success() {
                ToolProbeOutcome::Present
            } else {
                ToolProbeOutcome::Absent
            };
        }
        Ok(Ok(_)) => format!("tool probe {name} completed after the shared deadline"),
        Ok(Err(error)) => format!("tool probe {name} wait failed: {error}"),
        Err(_) => format!("tool probe {name} timed out at the shared deadline"),
    };
    // Signal descendants while the unreaped leader still pins the group;
    // cancellation must not extend this control operation without a bound.
    let _ = child.start_kill();
    if !matches!(
        timeout(std::time::Duration::from_secs(1), child.wait()).await,
        Ok(Ok(_))
    ) {
        warning.push_str("; owned child reap was not confirmed");
    }
    ToolProbeOutcome::Pending(warning)
}

/// Probe the finite native build-tool inventory independently of operator
/// aliases. Run concurrently so one stalled compiler cannot suppress every
/// other tool's evidence. PATH is the actual worker execution PATH; no custom
/// compiler locations or well-known fallback installations are substituted.
/// A tool that `checks` still vouches for is present without a new start.
async fn probe_native_tools(
    checks: &KeptToolChecks,
    path_var: Option<std::ffi::OsString>,
    deadline: tokio::time::Instant,
) -> (rch_common::types::NativeToolCapabilities, Vec<String>) {
    let mut facts = rch_common::types::NativeToolCapabilities {
        pending: rch_common::patterns::NATIVE_BUILD_TOOLS
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        ..Default::default()
    };
    let mut probes = tokio::task::JoinSet::new();
    for &name in rch_common::patterns::NATIVE_BUILD_TOOLS {
        let generation = checks.generation(&[name], path_var.as_deref(), None);
        if checks
            .find(&format!("native:{name}"), generation.as_deref())
            .is_some()
        {
            facts.pending.retain(|pending| pending != name);
            facts.present.push(name.to_owned());
            continue;
        }
        let mut command = tokio::process::Command::new(name);
        command.arg("--version");
        if let Some(path) = &path_var {
            command.env("PATH", path);
        } else {
            command.env_remove("PATH");
        }
        probes.spawn(async move {
            let outcome = probe_tool_status(command, name, deadline).await;
            (name, generation, outcome)
        });
    }
    let mut warnings = Vec::new();
    while let Some(result) = probes.join_next().await {
        match result {
            Ok((name, generation, ToolProbeOutcome::Present)) => {
                facts.pending.retain(|pending| pending != name);
                facts.present.push(name.to_owned());
                checks.record(&format!("native:{name}"), generation, String::new(), None);
            }
            Ok((name, _, ToolProbeOutcome::Absent)) => {
                facts.pending.retain(|pending| pending != name);
                facts.absent.push(name.to_owned());
            }
            Ok((_, _, ToolProbeOutcome::Pending(warning))) => warnings.push(warning),
            Err(error) => warnings.push(format!("native tool probe task failed: {error}")),
        }
    }
    facts.present.sort();
    facts.absent.sort();
    facts.pending.sort();
    (facts, warnings)
}

#[cfg(all(test, unix))]
mod native_tool_probe_tests {
    use super::{KeptToolChecks, probe_declared_tools, probe_native_tools};
    use std::path::Path;
    use std::time::Duration;

    fn install_tool(root: &Path, name: &str, script: &str) {
        rch_common::testing::write_program(&root.join(name), script, 0o700);
    }

    #[tokio::test]
    async fn native_probes_use_exact_names_exit_status_and_managed_environment() {
        let root = tempfile::tempdir().unwrap();
        install_tool(
            root.path(),
            "gcc",
            "#!/bin/sh\nprintf 'RCH_FACT native_tool=gcc\\n'\nexit 17\n",
        );
        install_tool(
            root.path(),
            "cc",
            "#!/bin/sh\n[ \"$1\" = --version ] && [ \"$RCH_CARGO_WRAPPER_BYPASS\" = 1 ] && [ \"$RCH_CARGO_WRAPPER_ORIGIN\" = rch ]\n",
        );
        install_tool(root.path(), "clang++", "#!/bin/sh\nexit 0\n");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (facts, warnings) = probe_native_tools(
            &KeptToolChecks::load(None),
            Some(root.path().as_os_str().to_owned()),
            deadline,
        )
        .await;
        assert_eq!(facts.present, ["cc", "clang++"]);
        assert!(facts.pending.is_empty(), "{facts:?}: {warnings:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(facts.missing_reason("gcc"), Some("probe_failed"));
        assert_eq!(facts.missing_reason("c++"), Some("probe_failed"));
        assert_eq!(facts.missing_reason("clang"), Some("probe_failed"));
        assert_eq!(facts.absent.len(), 8);

        let aliases = probe_declared_tools(
            Some(r#"[{"name":"gcc","command":["/bin/sh","-c","exit 0"]}]"#),
            deadline,
        )
        .await;
        assert_eq!(aliases.present, ["gcc"]);
        assert_eq!(facts.missing_reason("gcc"), Some("probe_failed"));
    }

    #[tokio::test]
    async fn native_probe_timeout_preserves_other_tools_and_reaps_the_process() {
        let root = tempfile::tempdir().unwrap();
        install_tool(
            root.path(),
            "gcc",
            "#!/bin/sh\nprintf '%s' \"$$\" > \"$0.pid\"\nexec /bin/sleep 20\n",
        );
        install_tool(root.path(), "cc", "#!/bin/sh\nexit 0\n");
        let started = tokio::time::Instant::now();
        let (facts, warnings) = tokio::time::timeout(
            Duration::from_secs(5),
            probe_native_tools(
                &KeptToolChecks::load(None),
                Some(root.path().as_os_str().to_owned()),
                started + Duration::from_secs(2),
            ),
        )
        .await
        .expect("native inventory and owned cleanup remain bounded");
        assert_eq!(facts.present, ["cc"]);
        assert_eq!(facts.pending, ["gcc"]);
        assert_eq!(facts.missing_reason("gcc"), Some("probe_pending"));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("gcc") && warning.contains("timed out")),
            "{warnings:?}"
        );
        let pid: i32 = std::fs::read_to_string(root.path().join("gcc.pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(pid > 1);
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH),
            "timed-out native probe must be killed and reaped"
        );
    }

    #[tokio::test]
    async fn expired_native_inventory_stays_pending_without_running_tools() {
        let root = tempfile::tempdir().unwrap();
        install_tool(
            root.path(),
            "gcc",
            "#!/bin/sh\nprintf started > \"$0.started\"\n",
        );
        let (facts, warnings) = probe_native_tools(
            &KeptToolChecks::load(None),
            Some(root.path().as_os_str().to_owned()),
            tokio::time::Instant::now(),
        )
        .await;
        assert!(facts.present.is_empty() && facts.absent.is_empty());
        assert_eq!(
            facts.pending.len(),
            rch_common::patterns::NATIVE_BUILD_TOOLS.len()
        );
        assert_eq!(warnings.len(), facts.pending.len());
        assert!(
            warnings
                .iter()
                .all(|warning| warning.contains("before spawn"))
        );
        assert!(!root.path().join("gcc.started").exists());
    }

    #[tokio::test]
    async fn a_kept_check_expires_and_belongs_to_the_same_files() {
        let root = tempfile::tempdir().unwrap();
        install_tool(root.path(), "cc", "#!/bin/sh\nexit 0\n");
        let path = Some(root.path().as_os_str().to_owned());
        let file = root.path().join("cache/rch/tool-checks.json");
        let checks = KeptToolChecks::load(Some(file.clone()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (facts, warnings) = probe_native_tools(&checks, path.clone(), deadline).await;
        assert_eq!(facts.present, ["cc"], "{warnings:?}");
        checks.save().unwrap();

        let mut checks = KeptToolChecks::load(Some(file));
        let generation = checks.generation(&["cc"], path.as_deref(), None);
        assert!(generation.is_some());
        assert_eq!(checks.kept.keys().collect::<Vec<_>>(), ["native:cc"]);
        assert!(checks.find("native:cc", generation.as_deref()).is_some());
        assert!(checks.find("cc", generation.as_deref()).is_none());
        assert!(checks.find("native:cc", None).is_none());
        // An expired deadline starts nothing, so this answer is the kept one.
        let expired = tokio::time::Instant::now();
        let (facts, _) = probe_native_tools(&checks, path.clone(), expired).await;
        assert_eq!(facts.present, ["cc"]);

        install_tool(root.path(), "cc", "#!/bin/sh\nexit 1\n");
        let replaced = checks.generation(&["cc"], path.as_deref(), None);
        assert_ne!(replaced, generation);
        assert!(checks.find("native:cc", replaced.as_deref()).is_none());

        let kept = checks.kept.get_mut("native:cc").unwrap();
        kept.checked_at -= super::INVENTORY_FRESH_MS;
        assert!(checks.find("native:cc", generation.as_deref()).is_none());
    }
}

/// Run the operator-declared named tool probes within one shared deadline.
///
/// Each probe runs the declared argv DIRECTLY — no shell, no PATH games beyond
/// the ordinary exec lookup — and is judged solely by exit status, because the
/// question is "can this worker run the tool", not "what did it print". stdin is
/// closed and output is discarded. A timed-out or unstarted declaration stays
/// pending: it supplies no evidence that the tool is present or absent.
async fn probe_declared_tools(
    spec_json: Option<&str>,
    deadline: tokio::time::Instant,
) -> DeclaredToolProbeResults {
    use rch_common::capability_probe::NamedToolProbe;
    use rch_common::types::WorkerToolProbe;

    let mut results = DeclaredToolProbeResults::default();
    let Some(raw) = spec_json.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return results;
    };
    let declared: Vec<WorkerToolProbe> = match serde_json::from_str(raw) {
        Ok(declared) => declared,
        Err(error) => {
            results.warnings.push(format!(
                "tool probe declarations were not parseable: {error}"
            ));
            return results;
        }
    };
    for entry in &declared {
        // Re-validate on the worker rather than trusting the wire: the name
        // ends up in a fact list the daemon gates selection on.
        let probe = match NamedToolProbe::try_from(entry) {
            Ok(probe) => probe,
            Err(error) => {
                results
                    .warnings
                    .push(format!("ignored tool declaration: {error}"));
                continue;
            }
        };
        let Some((program, args)) = probe.command().split_first() else {
            continue;
        };
        let name = probe.name().to_string();
        let mut command = tokio::process::Command::new(program);
        command.args(args);
        match probe_tool_status(command, &name, deadline).await {
            ToolProbeOutcome::Present => results.present.push(name),
            ToolProbeOutcome::Absent => results.absent.push(name),
            ToolProbeOutcome::Pending(warning) => {
                results.warnings.push(warning);
                results.pending.push(name);
            }
        }
    }
    results
}

/// This function detects installed runtimes (Rust, Bun, Node.js, npm)
/// and returns a WorkerCapabilities struct suitable for JSON serialization.
async fn probe_capabilities(
    tool_probe: Option<&str>,
    staging_root: Option<&str>,
) -> WorkerCapabilities {
    let mut capabilities = WorkerCapabilities::new();
    let mut warnings = Vec::new();

    // Runtime wrappers can hang, fork pipe holders, or print unbounded output.
    // Observe them concurrently under one deadline so one broken installation
    // cannot block health refresh or suppress unrelated capability facts.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let path_var = std::env::var_os("PATH");
    let home = std::env::var_os("HOME");
    let (path, home) = (path_var.as_deref(), home.as_deref());
    // rustc and Cargo are started for every report: they decide whether this
    // worker gets Rust builds at all.
    let checks =
        KeptToolChecks::load(dirs::cache_dir().map(|cache| cache.join("rch/tool-checks.json")));
    let (rustc, bun, node, npm, nix, go, zig, cargo_zigbuild) = tokio::join!(
        probe_runtime_version("rustc", &["--version"], deadline),
        kept_runtime_version(&checks, "bun", &["--version"], deadline, path, home),
        kept_runtime_version(&checks, "node", &["--version"], deadline, path, home),
        kept_runtime_version(&checks, "npm", &["--version"], deadline, path, home),
        async {
            // A working Nix binary without a populated store cannot build
            // derivations, so it must not enable Nix routing.
            if nix_store_is_populated() {
                kept_runtime_version(&checks, "nix", &["--version"], deadline, path, home).await
            } else {
                (None, None)
            }
        },
        kept_runtime_version(&checks, "go", &["version"], deadline, path, home),
        kept_runtime_version(&checks, "zig", &["version"], deadline, path, home),
        // cargo-zigbuild rejects `cargo zigbuild --version`; invoke the
        // hyphenated binary. Both this and Zig must work for has_zig().
        kept_runtime_version(
            &checks,
            "cargo-zigbuild",
            &["--version"],
            deadline,
            path,
            home
        ),
    );
    capabilities.rustc_version = rustc.0.as_deref().and_then(parse_rustc_version_stdout);
    capabilities.bun_version = bun.0;
    capabilities.node_version = node.0.as_deref().and_then(parse_node_version_stdout);
    capabilities.npm_version = npm.0;
    capabilities.nix_version = nix.0;
    capabilities.go_version = go.0;
    capabilities.zig_version = zig.0;
    capabilities.cargo_zigbuild_version = cargo_zigbuild.0;
    warnings.extend(
        [
            rustc.1,
            bun.1,
            node.1,
            npm.1,
            nix.1,
            go.1,
            zig.1,
            cargo_zigbuild.1,
        ]
        .into_iter()
        .flatten(),
    );

    // A compiler version alone does not establish that builds can run. A
    // dual-role worker may also have both the PATH shim and the direct
    // toolchain Cargo wrapper installed. Exercise both with the exact managed
    // child environment used by `execute`, before advertising Rust capacity.
    if capabilities.rustc_version.is_some()
        && let Err(error) = probe_worker_cargo().await
    {
        capabilities.rustc_version = None;
        warnings.push(format!(
            "worker Cargo execution check failed: {error:#}; check the worker's Cargo/toolchain installation and reinstall its RCH shims if needed (managed execution requires RCH_CARGO_WRAPPER_BYPASS=1 with RCH_CARGO_WRAPPER_ORIGIN=rch)"
        ));
    }

    let (toolchains, components, inventory_warnings) = probe_rustup_inventory().await;
    capabilities.rustup_toolchains = toolchains;
    capabilities.rustup_components = components;
    warnings.extend(inventory_warnings);

    let tool_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let (tool_results, (native_tools, native_warnings)) = tokio::join!(
        probe_declared_tools(tool_probe, tool_deadline),
        probe_native_tools(&checks, path_var.clone(), tool_deadline),
    );
    if let Err(error) = checks.save() {
        // Only the cost of the next report depends on this file.
        debug!("Tool checks were not kept: {error:#}");
    }
    capabilities.tools_present = tool_results.present;
    capabilities.tools_absent = tool_results.absent;
    capabilities.tools_pending = tool_results.pending;
    capabilities.native_tools = native_tools;
    warnings.extend(tool_results.warnings);
    warnings.extend(native_warnings);

    capabilities.probe_warnings = warnings;

    // Probe the x86-64 microarchitecture level (bd-6qchz / bd-68hon item 4):
    // a pre-v3 CPU (e.g. Ivy Bridge — AVX but no AVX2) SIGILLs any
    // build-script/proc-macro binary compiled for x86-64-v3, so the dispatcher
    // deprioritizes such workers proactively. None on non-x86 or when
    // /proc/cpuinfo is unavailable (macOS test runs).
    capabilities.cpu_microarch_level = probe_cpu_microarch_level();

    // Probe system health metrics (bd-3eaa)
    capabilities.num_cpus = probe_num_cpus();
    if let Some((load1, load5, load15)) = probe_load_average() {
        capabilities.load_avg_1 = Some(load1);
        capabilities.load_avg_5 = Some(load5);
        capabilities.load_avg_15 = Some(load15);
    }
    let (canonical_root, alias_root) = resolved_topology_roots();
    let (disk, mounts, warning) = probe_disk_space(&canonical_root, &alias_root);
    capabilities.probe_warnings.extend(warning);
    capabilities.disk_mounts_v1 = mounts;
    if let Some((free_gb, total_gb)) = disk.tightest {
        capabilities.disk_free_gb = Some(free_gb);
        capabilities.disk_total_gb = Some(total_gb);
    }
    if let Some((free_gb, total_gb)) = disk.build {
        capabilities.build_disk_free_gb = Some(free_gb);
        capabilities.build_disk_total_gb = Some(total_gb);
    }
    if let Some((free_gb, total_gb)) = disk.tmp {
        capabilities.tmp_disk_free_gb = Some(free_gb);
        capabilities.tmp_disk_total_gb = Some(total_gb);
    }
    if let Some(root) = staging_root {
        let (staging, mount) = probe_staging_disk(root);
        capabilities.disk_mounts_v1.staging = mount;
        if staging.measured_gb().is_none() {
            capabilities.probe_warnings.push(format!(
                "staging disk capacity unavailable for {root}; check the mount and the worker's write and search permissions on the nearest existing directory"
            ));
        }
        capabilities.staging_disk = Some(staging);
    }

    #[cfg(unix)]
    {
        capabilities.build_disk_growth_version = rch_common::BuildDiskBudget::GROWTH_VERSION;
    }
    #[cfg(unix)]
    if capabilities.measured_build_disk_gb().is_some() {
        let roots = disk_supervisor::BuildRoots {
            projects: [&canonical_root, &alias_root]
                .into_iter()
                .filter(|root| root.is_dir())
                .cloned()
                .collect(),
            staging: staging_root
                .and_then(|root| staging_probe_directory(std::path::Path::new(root))),
            cargo_cache: Some(rch_common::cargo_home_base(
                std::env::var_os("TMPDIR").as_deref(),
            )),
        };
        match disk_supervisor::probe_build_reservations(&roots) {
            Ok(held) => {
                capabilities.build_disk_reservations_v1 = held.disk;
                capabilities.separate_staging_disk_v1 = held.separate_staging;
                capabilities.cargo_cache_disk_v1 = held.cargo_cache;
                capabilities.build_cpu_reservation_v1 = held.cpu;
                capabilities.build_memory_reservation_v1 = held.memory;
                capabilities.build_overlay_pools_v1 = held.overlay_pools;
            }
            Err(error) => capabilities
                .probe_warnings
                .push(format!("build disk reservations unavailable: {error}")),
        }
        if let Err(problem) = disk_supervisor::slot_limit() {
            capabilities.probe_warnings.push(problem);
        }
    }

    let (topology_ok, topology_issue) = probe_projects_topology(&canonical_root, &alias_root);
    capabilities.projects_root_ok = Some(topology_ok);
    let topology = rch_common::SourceTopology::from_policy(
        &rch_common::path_topology::PathTopologyPolicy::new(canonical_root, alias_root),
    );
    capabilities.projects_root_topology = topology.validate().is_ok().then_some(topology);
    capabilities.projects_root_issue = topology_issue;
    capabilities.projects_root_checked_at_unix_ms = Some(current_unix_ms());

    capabilities
}

/// Probe every installed rustup toolchain and retain toolchain-qualified,
/// normalized component facts for routing. If component manifests are
/// unavailable, retain only directly verified Rust/Cargo runtime availability;
/// optional components still require their own inventory evidence.
async fn probe_rustup_inventory() -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(rustup) = resolve_tool_binary("rustup") else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    if !rustup.from_path_lookup {
        warnings.push(format!(
            "rustup resolved from fallback location {}",
            rustup.path.display()
        ));
    }
    let result = async {
        let home = std::env::var_os("RUSTUP_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::home_dir().map(|home| home.join(".rustup")))
            .ok_or_else(|| anyhow::anyhow!("cannot determine rustup home"))?;
        let cache = dirs::cache_dir()
            .ok_or_else(|| anyhow::anyhow!("cannot determine inventory cache directory"))?
            .join("rch/rustup-inventory.json");
        cached_rustup_inventory(
            &rustup.path,
            &home,
            &cache,
            &inventory_environment(),
            INVENTORY_LOCK_WAIT,
            INVENTORY_SCAN_BUDGET,
        )
        .await
    }
    .await;
    match result {
        Ok((toolchains, components, inventory_warnings)) => {
            warnings.extend(inventory_warnings);
            (toolchains, components, warnings)
        }
        Err(error) => {
            warnings.push(format!("rustup inventory unavailable: {error:#}"));
            (Vec::new(), Vec::new(), warnings)
        }
    }
}

const INVENTORY_CACHE_LIMIT: usize = 2 * 1024 * 1024;
const INVENTORY_FRESH_MS: i64 = 300_000;
const INVENTORY_FAILURE_MS: i64 = 5_000;
/// The lock holder may be mid-scan (up to the scan budget), and on a saturated disk
/// even its reads and writes are slow; a 1s wait made concurrent health checks
/// report no runtime.
const INVENTORY_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
const INVENTORY_SCAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct RustupInventoryCache {
    schema: u32,
    fingerprint: String,
    list_generation: String,
    listed_at: i64,
    toolchains: Vec<String>,
    list_error: Option<String>,
    entries: std::collections::BTreeMap<String, RustupInventoryEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RustupInventoryEntry {
    fingerprint: String,
    checked_at: i64,
    components: Vec<String>,
    error: Option<String>,
}

fn inventory_fresh(checked_at: i64, now: i64, failed: bool) -> bool {
    if checked_at < 0 || now < checked_at {
        return false;
    }
    now.checked_sub(checked_at).is_some_and(|age| {
        age < if failed {
            INVENTORY_FAILURE_MS
        } else {
            INVENTORY_FRESH_MS
        }
    })
}

fn inventory_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut environment = std::env::vars_os()
        .filter(|(name, _)| inventory_environment_variable(name))
        .collect::<Vec<_>>();
    environment.sort();
    environment
}

fn inventory_environment_variable(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_uppercase();
    name.starts_with("RUST")
        || name.starts_with("CARGO")
        || name.starts_with("LD_")
        || name.starts_with("DYLD_")
        || matches!(name.as_str(), "PATH" | "PATHEXT" | "HOME" | "USERPROFILE")
}

/// Fingerprint rustup's actual install metadata, never infer component facts
/// from it. Both multirust manifests affect `rustup component list` semantics.
/// Missing optional metadata is distinct from unreadable metadata. Bounds fail
/// closed; a partial fingerprint is never eligible for reuse.
fn inventory_fingerprint(
    executable: &std::path::Path,
    home: &std::path::Path,
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<String> {
    use anyhow::Context;
    let mut digest = blake3::Hasher::new();
    let mut budget = 32 * 1024 * 1024;
    digest.update(b"rch-rustup-inventory-v1");
    digest.update(std::env::current_dir()?.as_os_str().as_encoded_bytes());
    for (name, value) in environment {
        digest.update(name.as_encoded_bytes());
        digest.update(&[0]);
        digest.update(value.as_encoded_bytes());
        digest.update(&[0]);
    }
    fingerprint_inventory_file(&mut digest, executable, true, &mut budget)?;
    let home = home.canonicalize().context("resolve rustup home")?;
    digest.update(home.as_os_str().as_encoded_bytes());
    fingerprint_inventory_file(&mut digest, &home.join("settings.toml"), true, &mut budget)?;
    Ok(digest.finalize().to_hex().to_string())
}

fn inventory_toolchain_fingerprints(
    home: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut fingerprints = std::collections::BTreeMap::new();
    for toolchain in inventory_directory(&home.join("toolchains"))? {
        let name = toolchain
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid rustup toolchain directory name"))?;
        fingerprints.insert(
            name.to_owned(),
            inventory_toolchain_fingerprint(&toolchain)?,
        );
    }
    Ok(fingerprints)
}

fn inventory_toolchain_fingerprint(toolchain: &std::path::Path) -> Result<String> {
    let mut digest = blake3::Hasher::new();
    let mut budget = 32 * 1024 * 1024;
    fingerprint_inventory_file(&mut digest, toolchain, false, &mut budget)?;
    for binary in ["rustc", "cargo"] {
        fingerprint_inventory_file(
            &mut digest,
            &toolchain
                .join("bin")
                .join(format!("{binary}{}", std::env::consts::EXE_SUFFIX)),
            false,
            &mut budget,
        )?;
    }
    for metadata in inventory_directory(&toolchain.join("lib/rustlib"))? {
        let name = metadata.file_name().unwrap_or_default().to_string_lossy();
        if name.starts_with("manifest-")
            || matches!(
                name.as_ref(),
                "components"
                    | "multirust-config.toml"
                    | "multirust-channel-manifest.toml"
                    | "rust-installer-version"
            )
        {
            fingerprint_inventory_file(&mut digest, &metadata, true, &mut budget)?;
        }
    }
    Ok(digest.finalize().to_hex().to_string())
}

fn inventory_directory(path: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let directory = match std::fs::read_dir(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut entries = Vec::new();
    for entry in directory {
        anyhow::ensure!(entries.len() < 4096, "rustup metadata directory too large");
        entries.push(entry?.path());
    }
    entries.sort();
    Ok(entries)
}

fn fingerprint_inventory_file(
    digest: &mut blake3::Hasher,
    path: &std::path::Path,
    contents: bool,
    budget: &mut usize,
) -> Result<()> {
    use std::io::Read;
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update(&[0]);
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            digest.update(b"absent");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    digest.update(path.canonicalize()?.as_os_str().as_encoded_bytes());
    digest.update(
        format!(
            "{:?}:{:?}:{}",
            metadata.modified()?,
            metadata.created().ok(),
            metadata.len()
        )
        .as_bytes(),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        digest.update(
            format!(
                "{}:{}:{}:{}",
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec()
            )
            .as_bytes(),
        );
    }
    if contents {
        anyhow::ensure!(
            metadata.is_file(),
            "rustup metadata is not a regular file: {}",
            path.display()
        );
        let mut file = std::fs::File::open(path)?;
        let mut buffer = [0; 8192];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            *budget = budget
                .checked_sub(count)
                .ok_or_else(|| anyhow::anyhow!("rustup fingerprint exceeds byte limit"))?;
            digest.update(&buffer[..count]);
        }
    }
    Ok(())
}

async fn lock_inventory_cache(
    path: &std::path::Path,
    wait: std::time::Duration,
) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::metadata(path) {
        Ok(metadata) => {
            anyhow::ensure!(metadata.is_file(), "inventory cache is not a regular file")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "inventory cache is not a regular file"
    );
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(error) => anyhow::bail!("inventory cache lock unavailable: {error}"),
        }
    }
}

/// Keep the inventory for the next report, unless the file already holds it.
/// `stored` is what the file holds.
///
/// The file is not synced: the reports to all dispatchers wait for its lock,
/// and on a stalling disk each sync held that lock for seconds, until other
/// reports gave up and listed no toolchain (bd-ivsyn). It is only a cache.
/// After a crash a damaged file is scanned again, and no entry is used for
/// longer than [`INVENTORY_FRESH_MS`].
fn write_inventory_cache(
    file: &mut std::fs::File,
    cache: &RustupInventoryCache,
    stored: &mut Vec<u8>,
) -> Result<()> {
    use std::io::{Seek, Write};
    let bytes = serde_json::to_vec(cache)?;
    anyhow::ensure!(
        bytes.len() <= INVENTORY_CACHE_LIMIT,
        "inventory cache exceeds byte limit"
    );
    if bytes == *stored {
        return Ok(());
    }
    file.rewind()?;
    file.write_all(&bytes)?;
    file.set_len(bytes.len() as u64)?;
    *stored = bytes;
    Ok(())
}

async fn cached_rustup_inventory(
    executable: &std::path::Path,
    home: &std::path::Path,
    path: &std::path::Path,
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
    wait: std::time::Duration,
    scan_budget: std::time::Duration,
) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
    use anyhow::Context;
    use std::io::Read;
    let mut file = lock_inventory_cache(path, wait).await?;
    let fingerprint = inventory_fingerprint(executable, home, environment)?;
    let generations = inventory_toolchain_fingerprints(home)?;
    let list_generation = serde_json::to_string(&generations.keys().collect::<Vec<_>>())?;
    let mut bytes = Vec::new();
    (&mut file)
        .take((INVENTORY_CACHE_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= INVENTORY_CACHE_LIMIT,
        "inventory cache exceeds byte limit"
    );
    let mut cache = serde_json::from_slice::<RustupInventoryCache>(&bytes)
        .ok()
        .filter(|cache| cache.schema == 2 && cache.fingerprint == fingerprint)
        .unwrap_or_else(|| RustupInventoryCache {
            schema: 2,
            fingerprint: fingerprint.clone(),
            ..Default::default()
        });
    cache
        .entries
        .retain(|name, entry| generations.get(name) == Some(&entry.fingerprint));
    let deadline = tokio::time::Instant::now() + scan_budget;
    let output_budget = std::sync::atomic::AtomicUsize::new(INVENTORY_CACHE_LIMIT);
    let now = current_unix_ms();
    if cache.list_generation != list_generation
        || !inventory_fresh(cache.listed_at, now, cache.list_error.is_some())
    {
        cache.toolchains.clear();
        match inventory_command(executable, &["toolchain", "list"], deadline, &output_budget).await
        {
            Ok(output) => {
                cache.toolchains = parse_rustup_toolchains(&output);
                cache.list_error = None;
            }
            Err(error) => cache.list_error = Some(format!("rustup toolchain list: {error:#}")),
        }
        cache.listed_at = current_unix_ms();
        cache.list_generation = list_generation;
    }
    // Missing entries precede refreshes; oldest attempts precede newer ones.
    // A slow or broken early toolchain cannot monopolize every invocation.
    let mut pending = cache.toolchains.clone();
    pending.sort_by_key(|name| cache.entries.get(name).map(|entry| entry.checked_at));
    for toolchain in &pending {
        if cache.entries.get(toolchain).is_some_and(|entry| {
            inventory_fresh(entry.checked_at, current_unix_ms(), entry.error.is_some())
        }) {
            continue;
        }
        if tokio::time::Instant::now() >= deadline
            || output_budget.load(std::sync::atomic::Ordering::Relaxed) == 0
        {
            break;
        }
        let generation = generations.get(toolchain).ok_or_else(|| {
            anyhow::anyhow!("listed toolchain {toolchain} has no installed directory")
        })?;
        let result = async {
            let output = inventory_command(
                executable,
                &["run", toolchain, "rustc", "-vV"],
                deadline,
                &output_budget,
            )
            .await?;
            let host =
                parse_rustc_host(&output).ok_or_else(|| anyhow::anyhow!("rustc host missing"))?;
            let inventory = inventory_command(
                executable,
                &["component", "list", "--installed", "--toolchain", toolchain],
                deadline,
                &output_budget,
            )
            .await;
            let (components, warning) = match inventory {
                Ok(output) => (parse_rustup_components(toolchain, Some(&host), &output), None),
                Err(error) => {
                    // Linked/custom toolchains may have no component manifest.
                    // Prove Cargo under the same selection as the successful
                    // rustc probe, including rustup's supported Cargo fallback.
                    let mut command = executor::managed_command(executable);
                    command
                        .args(["run", toolchain, "cargo", "--version"])
                        .env("RUSTUP_AUTO_INSTALL", "0")
                        .env("RUSTUP_TOOLCHAIN", toolchain);
                    checked_cargo_version(command, "toolchain Cargo", deadline, &output_budget)
                        .await
                        .with_context(|| {
                            format!("component inventory unavailable ({error:#}); Cargo probe failed")
                        })?;
                    (
                        vec![format!("{toolchain}:cargo"), format!("{toolchain}:rustc")],
                        // Keep the short retry interval: optional components
                        // remain unknown, and fallback Cargo may live elsewhere.
                        Some(format!(
                            "{toolchain}: component inventory unavailable ({error:#}); only Rust/Cargo runtime verified"
                        )),
                    )
                }
            };
            Ok::<_, anyhow::Error>((components, warning))
        }
        .await;
        let (components, error) = match result {
            Ok(observed) => observed,
            Err(error) => (Vec::new(), Some(format!("{toolchain}: {error:#}"))),
        };
        cache.entries.insert(
            toolchain.clone(),
            RustupInventoryEntry {
                fingerprint: generation.clone(),
                checked_at: current_unix_ms(),
                components,
                error,
            },
        );
        anyhow::ensure!(
            inventory_toolchain_fingerprint(&home.join("toolchains").join(toolchain))?
                == *generation,
            "rustup installation changed during inventory scan"
        );
        write_inventory_cache(&mut file, &cache, &mut bytes)?;
    }
    anyhow::ensure!(
        inventory_fingerprint(executable, home, environment)? == fingerprint,
        "rustup installation changed during inventory read/scan"
    );
    anyhow::ensure!(
        inventory_toolchain_fingerprints(home)? == generations,
        "rustup toolchains changed during inventory read/scan"
    );
    write_inventory_cache(&mut file, &cache, &mut bytes)?;
    let mut components = Vec::new();
    let mut warnings = cache.list_error.into_iter().collect::<Vec<_>>();
    for toolchain in &cache.toolchains {
        match cache.entries.get(toolchain) {
            Some(entry)
                if inventory_fresh(entry.checked_at, current_unix_ms(), entry.error.is_some()) =>
            {
                components.extend(entry.components.clone());
                warnings.extend(entry.error.clone());
            }
            _ => warnings.push(format!(
                "{toolchain}: inventory pending; shared scan deadline reached"
            )),
        }
    }
    components.sort();
    components.dedup();
    Ok((cache.toolchains, components, warnings))
}

const KEPT_TOOL_CHECKS_LIMIT: u64 = 256 * 1024;

/// Successful checks of tools outside rustup, kept for [`INVENTORY_FRESH_MS`]
/// and shared by the reports to every dispatcher.
///
/// Each daemon asks each worker for a report about every 30 s. Starting npm,
/// node, the compilers and the build tools for all of them cost up to 1.2 of a
/// worker's 8 cores (bd-cm0j8). A kept answer belongs to the files that would
/// run, so a replaced, shadowed or removed tool is started again at once. A
/// failed check is never kept, and without a usable file every tool is started.
/// What a wrapper script starts in turn is not seen: such a change can go
/// unnoticed until the answer expires.
struct KeptToolChecks {
    file: Option<std::path::PathBuf>,
    kept: std::collections::BTreeMap<String, KeptToolCheck>,
    observed: std::sync::Mutex<std::collections::BTreeMap<String, KeptToolCheck>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KeptToolCheckFile {
    schema: u32,
    checks: std::collections::BTreeMap<String, KeptToolCheck>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct KeptToolCheck {
    generation: String,
    checked_at: i64,
    version: String,
    warning: Option<String>,
}

impl KeptToolChecks {
    fn load(file: Option<std::path::PathBuf>) -> Self {
        Self {
            kept: file.as_deref().and_then(Self::read).unwrap_or_default(),
            file,
            observed: std::sync::Mutex::default(),
        }
    }

    fn read(file: &std::path::Path) -> Option<std::collections::BTreeMap<String, KeptToolCheck>> {
        use std::io::Read;
        std::fs::metadata(file)
            .ok()
            .filter(|metadata| metadata.is_file())?;
        let mut bytes = Vec::new();
        std::fs::File::open(file)
            .ok()?
            .take(KEPT_TOOL_CHECKS_LIMIT + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > KEPT_TOOL_CHECKS_LIMIT {
            return None;
        }
        serde_json::from_slice::<KeptToolCheckFile>(&bytes)
            .ok()
            .filter(|kept| kept.schema == 1)
            .map(|kept| kept.checks)
    }

    /// Identify the files that `names` can resolve to, and the environment that
    /// the tools read. `None` means that the answer must not be kept.
    fn generation(
        &self,
        names: &[&str],
        path_var: Option<&std::ffi::OsStr>,
        home: Option<&std::ffi::OsStr>,
    ) -> Option<String> {
        self.file.as_ref()?;
        let mut digest = blake3::Hasher::new();
        digest.update(b"rch-tool-check-v1");
        digest.update(std::env::current_dir().ok()?.as_os_str().as_encoded_bytes());
        let mut environment = std::env::vars_os()
            .filter(|(name, _)| tool_environment_variable(name))
            .collect::<Vec<_>>();
        environment.sort();
        for (name, value) in environment
            .iter()
            .map(|(name, value)| (name.as_os_str(), Some(value.as_os_str())))
            .chain([
                (std::ffi::OsStr::new("PATH"), path_var),
                (std::ffi::OsStr::new("HOME"), home),
            ])
        {
            digest.update(name.as_encoded_bytes());
            digest.update(&[0]);
            digest.update(value.map_or(b"unset".as_slice(), |value| value.as_encoded_bytes()));
            digest.update(&[0]);
        }
        let mut directories = path_var
            .map(|path| std::env::split_paths(path).collect::<Vec<_>>())
            .unwrap_or_default();
        directories.extend(tool_fallback_directories(home));
        if let Some(home) = home {
            directories.push(std::path::Path::new(home).join(".bun/bin"));
        }
        for name in names {
            for candidate in directories
                .iter()
                .flat_map(|directory| {
                    tool_name_candidates(name)
                        .into_iter()
                        .map(move |file| directory.join(file))
                })
                .filter(|candidate| candidate.is_file())
            {
                // No contents are read, so the byte budget stays unused.
                fingerprint_inventory_file(&mut digest, &candidate, false, &mut 0).ok()?;
            }
            digest.update(b"end");
        }
        Some(digest.finalize().to_hex().to_string())
    }

    fn find(&self, key: &str, generation: Option<&str>) -> Option<&KeptToolCheck> {
        self.kept.get(key).filter(|check| {
            Some(check.generation.as_str()) == generation
                && inventory_fresh(check.checked_at, current_unix_ms(), false)
        })
    }

    /// Remember a check that succeeded. `generation` was taken before the tool
    /// started, so a tool replaced meanwhile no longer matches it.
    fn record(
        &self,
        key: &str,
        generation: Option<String>,
        version: String,
        warning: Option<String>,
    ) {
        if let Some(generation) = generation {
            self.observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    key.to_owned(),
                    KeptToolCheck {
                        generation,
                        checked_at: current_unix_ms(),
                        version,
                        warning,
                    },
                );
        }
    }

    /// Add this report's new answers to the file. Reports can overlap: the file
    /// is replaced whole, and an answer lost to another report costs one start.
    fn save(&self) -> Result<()> {
        let observed = self
            .observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(file) = self.file.as_deref().filter(|_| !observed.is_empty()) else {
            return Ok(());
        };
        let directory = file.parent().context("tool check file has no directory")?;
        std::fs::create_dir_all(directory)?;
        let mut checks = Self::read(file).unwrap_or_default();
        checks.extend(observed);
        let mut replacement = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut replacement, &KeptToolCheckFile { schema: 1, checks })?;
        replacement.persist(file)?;
        Ok(())
    }
}

fn tool_environment_variable(name: &std::ffi::OsStr) -> bool {
    let upper = name.to_string_lossy().to_ascii_uppercase();
    inventory_environment_variable(name)
        || ["NODE", "NPM", "BUN", "NIX", "GO", "ZIG"]
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// [`probe_runtime_version_in`], unless a kept answer still applies.
async fn kept_runtime_version(
    checks: &KeptToolChecks,
    name: &str,
    args: &[&str],
    deadline: tokio::time::Instant,
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> (Option<String>, Option<String>) {
    // npm is a script that node runs.
    let names = if name == "npm" {
        vec![name, "node"]
    } else {
        vec![name]
    };
    let generation = checks.generation(&names, path_var, home);
    if let Some(kept) = checks.find(name, generation.as_deref()) {
        return (Some(kept.version.clone()), kept.warning.clone());
    }
    let (version, warning) = probe_runtime_version_in(name, args, deadline, path_var, home).await;
    if let Some(version) = &version {
        checks.record(name, generation, version.clone(), warning.clone());
    }
    (version, warning)
}

/// Observe one optional runtime without allowing its wrapper to monopolize
/// capability refresh. Each runtime has its own byte budget so a noisy tool
/// does not consume the output allowance of an unrelated healthy tool.
async fn probe_runtime_version(
    name: &str,
    args: &[&str],
    deadline: tokio::time::Instant,
) -> (Option<String>, Option<String>) {
    let path_var = std::env::var_os("PATH");
    let home = std::env::var_os("HOME");
    probe_runtime_version_in(name, args, deadline, path_var.as_deref(), home.as_deref()).await
}

async fn probe_runtime_version_in(
    name: &str,
    args: &[&str],
    deadline: tokio::time::Instant,
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> (Option<String>, Option<String>) {
    // Let POSIX exec search PATH itself: a non-executable file or a script
    // whose interpreter is missing must not shadow a later working binary.
    // Windows still needs explicit resolution of npm.cmd and similar shims.
    // Explicit paths are never reinterpreted as service-location fallbacks.
    #[cfg(windows)]
    let mut resolved = (std::path::Path::new(name).components().count() == 1)
        .then(|| resolve_tool_binary_in(path_var, home, name))
        .flatten();
    #[cfg(not(windows))]
    let mut resolved: Option<ResolvedTool> = None;
    let command = runtime_probe_command(
        resolved
            .as_ref()
            .map(|tool| tool.path.as_path())
            .unwrap_or_else(|| std::path::Path::new(name)),
        args,
        path_var,
        home,
    );
    let output_budget = std::sync::atomic::AtomicUsize::new(16 * 1024);
    let mut observed = bounded_probe_command(command, name, deadline, &output_budget).await;
    // Retry only when no process was started. A timeout, excessive output,
    // nonzero exit or empty response is a failed installed runtime, not an
    // invitation to substitute a different installation.
    if observed
        .as_ref()
        .is_err_and(|error| error.downcast_ref::<ProbeSpawnFailure>().is_some())
    {
        if name == "bun" {
            if let Some(path) = path_with_home_bun_bin(
                home.map(std::ffi::OsStr::to_os_string),
                path_var.map(std::ffi::OsStr::to_os_string),
            ) {
                let command = runtime_probe_command(name.as_ref(), args, Some(&path), home);
                observed = bounded_probe_command(command, name, deadline, &output_budget).await;
                resolved = None;
            }
        } else if matches!(name, "rustc" | "node" | "npm")
            && let Some(fallback) = resolve_tool_binary_in(None, home, name)
            && resolved
                .as_ref()
                .is_none_or(|previous| previous.path != fallback.path)
        {
            // Retain the existing minimal-service-PATH discovery for these
            // runtimes. Other tools must be executable through the job's PATH.
            let command = runtime_probe_command(&fallback.path, args, path_var, home);
            observed = bounded_probe_command(command, name, deadline, &output_budget).await;
            resolved = Some(fallback);
        }
    }
    match observed {
        Ok(output) => {
            let version = output.trim();
            if version.is_empty() {
                return (
                    None,
                    Some(format!("{name} version probe returned no version")),
                );
            }
            let warning = resolved.filter(|tool| !tool.from_path_lookup).map(|tool| {
                format!(
                    "{name} resolved from fallback location {}",
                    tool.path.display()
                )
            });
            (Some(version.to_owned()), warning)
        }
        // Optional runtimes that are not installed are ordinary absence.
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            (None, None)
        }
        Err(error) => (
            None,
            Some(format!("{name} version probe failed: {error:#}")),
        ),
    }
}

fn runtime_probe_command(
    program: &std::path::Path,
    args: &[&str],
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> tokio::process::Command {
    let mut command = executor::managed_command(program);
    command.args(args);
    for (name, value) in [("PATH", path_var), ("HOME", home)] {
        if let Some(value) = value {
            command.env(name, value);
        } else {
            command.env_remove(name);
        }
    }
    command
}

async fn checked_cargo_version(
    command: tokio::process::Command,
    route: &str,
    deadline: tokio::time::Instant,
    output_budget: &std::sync::atomic::AtomicUsize,
) -> Result<String> {
    let output = bounded_probe_command(command, route, deadline, output_budget).await?;
    rch_common::exec_policy::cargo_version_line(&output)
        .map(str::to_owned)
        .with_context(|| format!("{route} --version returned invalid Cargo version output"))
}

/// Check Cargo using the same child-environment constructor as real worker
/// execution. Bound all three commands together so a broken shim cannot hang
/// the capability refresh or consume unbounded memory with diagnostic output.
async fn probe_worker_cargo() -> Result<String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let output_budget = std::sync::atomic::AtomicUsize::new(16 * 1024);
    // Unlike inventory discovery, execution must work with the job's actual
    // PATH. A fallback search could bypass a broken shim or mask a missing
    // PATH entry that would still make every admitted Cargo job fail.
    let mut command = executor::managed_command("cargo");
    command.arg("--version");
    let version = checked_cargo_version(command, "PATH Cargo", deadline, &output_budget).await?;

    // Rustup is only discovering the direct worker-side toolchain path here;
    // its usual service-environment fallback cannot replace the PATH Cargo
    // execution check above.
    if let Some(rustup) = resolve_tool_binary("rustup") {
        let mut command = executor::managed_command(&rustup.path);
        command.args(["which", "cargo"]);
        let output =
            bounded_probe_command(command, "rustup which cargo", deadline, &output_budget).await?;
        let selected = output.trim();
        anyhow::ensure!(
            !selected.is_empty()
                && !selected.contains(['\n', '\r'])
                && std::path::Path::new(selected).is_absolute(),
            "rustup which cargo did not return one absolute executable path"
        );
        let mut command = executor::managed_command(selected);
        command.arg("--version");
        checked_cargo_version(command, "toolchain Cargo", deadline, &output_budget).await?;
    }
    Ok(version)
}

/// Retain rustup's environment setup for linked/custom toolchains.
async fn inventory_command(
    executable: &std::path::Path,
    args: &[&str],
    deadline: tokio::time::Instant,
    output_budget: &std::sync::atomic::AtomicUsize,
) -> Result<String> {
    let mut command = tokio::process::Command::new(executable);
    command.args(args);
    bounded_probe_command(command, "inventory", deadline, output_budget).await
}

#[derive(Debug, thiserror::Error)]
#[error("spawn {0} command")]
struct ProbeSpawnFailure(String);

/// Bound output and execution, and reap the foreground probe on failure. On
/// Unix the process group remains owned until the leader is reaped, including
/// when a successful wrapper leaves descendants holding its output pipes.
async fn bounded_probe_command(
    mut command: tokio::process::Command,
    probe: &str,
    deadline: tokio::time::Instant,
    output_budget: &std::sync::atomic::AtomicUsize,
) -> Result<String> {
    use anyhow::Context;
    use std::process::Stdio;
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "{probe} deadline reached before spawn"
    );
    anyhow::ensure!(
        output_budget.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "{probe} output limit exhausted before spawn"
    );
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    let mut child = rch_common::ssh::OwnedProcessGroup::spawn(&mut command)
        .with_context(|| ProbeSpawnFailure(probe.to_owned()))?;
    #[cfg(not(unix))]
    let mut child = command
        .kill_on_drop(true)
        .spawn()
        .with_context(|| ProbeSpawnFailure(probe.to_owned()))?;
    #[cfg(unix)]
    let stdout = child.take_stdout().context("missing probe stdout")?;
    #[cfg(unix)]
    let stderr = child.take_stderr().context("missing probe stderr")?;
    #[cfg(not(unix))]
    let stdout = child.stdout.take().context("missing probe stdout")?;
    #[cfg(not(unix))]
    let stderr = child.stderr.take().context("missing probe stderr")?;
    let result = tokio::time::timeout_at(deadline, async {
        let (stdout, stderr, status) = tokio::try_join!(
            read_probe_output(stdout, probe, output_budget),
            read_probe_output(stderr, probe, output_budget),
            async { child.wait().await.map_err(anyhow::Error::from) },
        )?;
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "{probe} deadline reached before observation completed"
        );
        anyhow::ensure!(
            status.success(),
            "{probe} command exited {status}: {}{}",
            String::from_utf8_lossy(&stderr[..stderr.len().min(2048)]),
            if stderr.len() > 2048 {
                " (diagnostic truncated)"
            } else {
                ""
            }
        );
        String::from_utf8(stdout).with_context(|| format!("{probe} output is not UTF-8"))
    })
    .await;
    let error = match result {
        Ok(Ok(stdout)) => return Ok(stdout),
        Ok(Err(error)) => error,
        Err(_) => anyhow::anyhow!("{probe} command timed out"),
    };
    let _ = child.start_kill();
    let reaped = tokio::time::timeout(std::time::Duration::from_secs(1), child.wait()).await;
    if !matches!(reaped, Ok(Ok(_))) {
        return Err(error.context(format!("owned {probe} child reap was not confirmed")));
    }
    Err(error)
}

async fn read_probe_output(
    mut pipe: impl tokio::io::AsyncRead + Unpin,
    probe: &str,
    budget: &std::sync::atomic::AtomicUsize,
) -> Result<Vec<u8>> {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            return Ok(output);
        }
        budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(count)
            })
            .map_err(|_| {
                budget.store(0, Ordering::Relaxed);
                anyhow::anyhow!("{probe} output exceeds shared byte limit")
            })?;
        output.extend_from_slice(&buffer[..count]);
    }
}

#[cfg(all(test, unix))]
mod inventory_cache_tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    // Long enough to start a shell while the worker's disk is busy, and far
    // shorter than the 30 s sleeps that this deadline has to cut off.
    const PROBE_DEADLINE: Duration = Duration::from_secs(1);
    const CUT_OFF_EARLY: Duration = Duration::from_secs(5);

    #[test]
    fn inventory_environment_includes_windows_case_variants_and_hard_expiry() {
        for name in [
            "Path",
            "Rustup_Home",
            "Cargo_Home",
            "UserProfile",
            "DYLD_LIBRARY_PATH",
        ] {
            assert!(inventory_environment_variable(name.as_ref()), "{name}");
        }
        assert!(!inventory_environment_variable("TERM".as_ref()));
        assert!(!inventory_fresh(-1, 100, false));
        assert!(!inventory_fresh(i64::MIN, i64::MAX, false));
        assert!(!inventory_fresh(0, -1, false));
        assert!(!inventory_fresh(100, 99, false));
        assert!(!inventory_fresh(100, 100 + INVENTORY_FRESH_MS, false));
        assert!(!inventory_fresh(100, 100 + INVENTORY_FAILURE_MS, true));
    }

    struct Fixture {
        directory: tempfile::TempDir,
        executable: PathBuf,
        home: PathBuf,
        cache: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let home = directory.path().join("rustup-home");
            for name in ["tc-a", "tc-b", "tc-c"] {
                let root = home.join("toolchains").join(name);
                std::fs::create_dir_all(root.join("lib/rustlib")).unwrap();
                std::fs::create_dir_all(root.join("bin")).unwrap();
                std::fs::write(root.join("bin/rustc"), b"compiler identity").unwrap();
                std::fs::write(
                    root.join("lib/rustlib/components"),
                    b"clippy-test-host\nrustfmt-test-host\n",
                )
                .unwrap();
                std::fs::write(
                    root.join("lib/rustlib/multirust-config.toml"),
                    b"version = '1'\n",
                )
                .unwrap();
                std::fs::write(
                    root.join("lib/rustlib/multirust-channel-manifest.toml"),
                    b"manifest-version = '2'\n",
                )
                .unwrap();
            }
            let executable = directory.path().join("rustup-fixture");
            rch_common::testing::write_program(
                &executable,
                r#"#!/bin/sh
root=${0%/*}
printf '%s\n' "$*" >> "$root/commands"
case "$1" in
toolchain) printf 'tc-a\ntc-b\ntc-c\n' ;;
run)
    if test -f "$root/slow"; then sleep 0.1; fi
    if test -f "$root/hang" && grep -qx "$2" "$root/hang"; then exec sleep 60; fi
    if test -f "$root/mutate"; then
        printf changed >> "$root/rustup-home/toolchains/$2/lib/rustlib/multirust-config.toml"
    fi
    printf 'rustc 1.99.0\nhost: test-host\n'
    ;;
component) cat "$root/rustup-home/toolchains/$5/lib/rustlib/components" ;;
*) exit 2 ;;
esac
"#,
                0o700,
            );
            let cache = directory.path().join("inventory.json");
            Self {
                directory,
                executable,
                home,
                cache,
            }
        }

        async fn probe(&self, budget: Duration) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
            cached_rustup_inventory(
                &self.executable,
                &self.home,
                &self.cache,
                &[],
                Duration::from_secs(3),
                budget,
            )
            .await
        }

        fn command_count(&self) -> usize {
            std::fs::read_to_string(self.directory.path().join("commands"))
                .unwrap_or_default()
                .lines()
                .count()
        }
    }

    fn custom_toolchain_fixture() -> Fixture {
        let fixture = Fixture::new();
        // Rustup can use another installed toolchain's Cargo for a linked
        // compiler. A missing bin/cargo in the custom tree is not a refusal.
        rch_common::testing::write_program(
            &fixture.directory.path().join("cargo-provider"),
            "#!/bin/sh\nprintf 'cargo 1.99.0 (fixture)\\n'\n",
            0o700,
        );
        rch_common::testing::write_program(
            &fixture.executable,
            r#"#!/bin/sh
root=${0%/*}
printf '%s\n' "$*" >> "$root/commands"
case "$1" in
toolchain) printf 'tc-a\ntc-b\ntc-c\n' ;;
run)
    case "$3" in
    rustc) printf 'rustc 1.99.0\nhost: test-host\n' ;;
    cargo)
        test "$2" = tc-a || exit 90
        test "${RCH_CARGO_WRAPPER_BYPASS-}:${RCH_CARGO_WRAPPER_ORIGIN-}" = 1:rch || exit 91
        test "${RUSTUP_AUTO_INSTALL-}" = 0 || exit 92
        test "${RUSTUP_TOOLCHAIN-}" = "$2" || exit 93
        test "$4" = --version || exit 94
        if test -x "$root/rustup-home/toolchains/$2/bin/cargo"; then
            exec "$root/rustup-home/toolchains/$2/bin/cargo" "$4"
        fi
        exec "$root/cargo-provider" "$4"
        ;;
    *) exit 2 ;;
    esac
    ;;
component)
    if test "$5" = tc-a; then
        printf "error: toolchain 'tc-a' does not support components\n" >&2
        exit 1
    fi
    cat "$root/rustup-home/toolchains/$5/lib/rustlib/components"
    ;;
*) exit 2 ;;
esac
"#,
            0o700,
        );
        fixture
    }

    #[tokio::test]
    async fn inventory_custom_toolchain_records_only_verified_runtime_components() {
        let fixture = custom_toolchain_fixture();
        assert!(!fixture.home.join("toolchains/tc-a/bin/cargo").exists());
        let initial = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(initial.0, ["tc-a", "tc-b", "tc-c"]);
        assert_eq!(
            initial.1,
            [
                "tc-a:cargo",
                "tc-a:rustc",
                "tc-b:clippy",
                "tc-b:rustfmt",
                "tc-c:clippy",
                "tc-c:rustfmt",
            ],
            "the custom pin proves its runtime, not its unqueryable components"
        );
        assert_eq!(initial.2.len(), 1);
        assert!(initial.2[0].contains("tc-a"), "{initial:?}");
        assert!(
            initial.2[0].contains("does not support components"),
            "{initial:?}"
        );
        assert_eq!(fixture.command_count(), 8);
        assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), initial);
        assert_eq!(
            fixture.command_count(),
            8,
            "fresh fallback evidence is reused"
        );

        // Successful runtime fallback must not hide the failed component query
        // behind the ordinary five-minute success TTL.
        let mut cache: RustupInventoryCache =
            serde_json::from_slice(&std::fs::read(&fixture.cache).unwrap()).unwrap();
        let entry = cache.entries.get_mut("tc-a").unwrap();
        assert!(entry.error.is_some());
        entry.checked_at = current_unix_ms().saturating_sub(INVENTORY_FAILURE_MS + 1);
        std::fs::write(&fixture.cache, serde_json::to_vec(&cache).unwrap()).unwrap();
        assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), initial);
        assert_eq!(
            fixture.command_count(),
            11,
            "only the custom toolchain retries after the shorter failure TTL"
        );
    }

    #[tokio::test]
    async fn inventory_custom_toolchain_cargo_change_revokes_cached_runtime() {
        for mode in ["failed", "timeout", "wrong_banner"] {
            let fixture = custom_toolchain_fixture();
            let initial = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
            assert!(initial.1.contains(&"tc-a:cargo".into()));
            assert!(initial.1.contains(&"tc-a:rustc".into()));
            let cargo = fixture.home.join("toolchains/tc-a/bin/cargo");
            let before =
                inventory_toolchain_fingerprint(&fixture.home.join("toolchains/tc-a")).unwrap();
            rch_common::testing::write_program(
                &cargo,
                match mode {
                    "failed" => {
                        "#!/bin/sh\nprintf 'fixture cargo cannot execute\\n' >&2\nexit 41\n"
                    }
                    "wrong_banner" => "#!/bin/sh\nprintf 'true (GNU coreutils) 9.7\\n'\n",
                    _ => "#!/bin/sh\nexec sleep 60\n",
                },
                0o700,
            );
            assert_ne!(
                inventory_toolchain_fingerprint(&fixture.home.join("toolchains/tc-a")).unwrap(),
                before,
                "bin/cargo identity must invalidate the cached runtime"
            );
            let started = std::time::Instant::now();
            let changed = fixture.probe(PROBE_DEADLINE).await.unwrap();
            assert!(started.elapsed() < CUT_OFF_EARLY, "{mode}");
            assert_eq!(
                changed.1,
                ["tc-b:clippy", "tc-b:rustfmt", "tc-c:clippy", "tc-c:rustfmt"],
                "{mode}: stale runtime facts and partial rustc-only evidence must be withdrawn"
            );
            assert!(!changed.2.is_empty(), "{mode}");
            assert_eq!(fixture.command_count(), 11, "{mode}: only tc-a rescans");
            let cache: RustupInventoryCache =
                serde_json::from_slice(&std::fs::read(&fixture.cache).unwrap()).unwrap();
            assert!(cache.entries["tc-a"].components.is_empty(), "{mode}");
            assert!(cache.entries["tc-a"].error.is_some(), "{mode}");

            rch_common::testing::write_program(
                &cargo,
                "#!/bin/sh\nprintf 'cargo 1.99.0 (repaired fixture)\\n'\n",
                0o700,
            );
            let recovered = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
            assert_eq!(recovered.1, initial.1, "{mode}");
            assert_eq!(
                fixture.command_count(),
                14,
                "{mode}: repair invalidates failure"
            );
        }
    }

    #[tokio::test]
    async fn inventory_custom_toolchain_cargo_fallback_uses_shared_output_budget() {
        let fixture = custom_toolchain_fixture();
        std::fs::write(
            fixture.directory.path().join("cargo-output"),
            vec![b'x'; INVENTORY_CACHE_LIMIT],
        )
        .unwrap();
        rch_common::testing::write_program(
            &fixture.directory.path().join("cargo-provider"),
            "#!/bin/sh\nexec cat \"${0%/*}/cargo-output\"\n",
            0o700,
        );
        let result = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert!(result.1.is_empty(), "{result:?}");
        assert!(
            result
                .2
                .iter()
                .any(|warning| warning.contains("shared byte limit")),
            "{result:?}"
        );
        assert_eq!(
            fixture.command_count(),
            4,
            "list, rustc and component output leave less than a full budget for Cargo"
        );
        assert!(
            result
                .2
                .iter()
                .any(|warning| warning.contains("tc-b: inventory pending")),
            "unvisited owners cannot receive facts from the custom pin: {result:?}"
        );
    }

    // Invoked by the test executable itself in separate OS processes. This
    // test-only environment passes explicit fixture paths; production has no
    // inventory executable/cache override or synthetic capability mode.
    #[tokio::test]
    async fn inventory_process_child() {
        let fixture = std::env::var_os("RCH_INVENTORY_TEST_ROOT")
            .is_none()
            .then(Fixture::new);
        let root = std::env::var_os("RCH_INVENTORY_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| fixture.as_ref().unwrap().directory.path().to_owned());
        let result = cached_rustup_inventory(
            &root.join("rustup-fixture"),
            &root.join("rustup-home"),
            &root.join("inventory.json"),
            &[],
            INVENTORY_LOCK_WAIT,
            INVENTORY_SCAN_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(result.0.len(), 3);
        assert_eq!(result.1.len(), 6);
        assert!(result.2.is_empty(), "{:?}", result.2);
    }

    #[tokio::test]
    async fn inventory_concurrent_processes_share_one_scanner() {
        let fixture = Fixture::new();
        std::fs::write(fixture.directory.path().join("slow"), b"1").unwrap();
        let mut children = Vec::new();
        for _ in 0..6 {
            children.push(
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "inventory_cache_tests::inventory_process_child",
                        "--nocapture",
                    ])
                    .env("RCH_INVENTORY_TEST_ROOT", fixture.directory.path())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap(),
            );
        }
        for child in children {
            let longest = 2 * (INVENTORY_LOCK_WAIT + INVENTORY_SCAN_BUDGET);
            let output = tokio::time::timeout(longest, child.wait_with_output())
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(
            fixture.command_count(),
            7,
            "one list plus two commands per toolchain across six processes"
        );
    }

    #[tokio::test]
    async fn inventory_reuses_and_invalidates_only_changed_toolchain() {
        let fixture = Fixture::new();
        let initial = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(initial.1.len(), 6);
        assert_eq!(fixture.command_count(), 7);
        assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), initial);
        assert_eq!(fixture.command_count(), 7);
        std::fs::write(
            fixture.home.join("toolchains/tc-b/lib/rustlib/components"),
            b"clippy-test-host\n",
        )
        .unwrap();
        let changed = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert!(!changed.1.contains(&"tc-b:rustfmt".to_owned()));
        assert!(changed.1.contains(&"tc-a:rustfmt".to_owned()));
        assert_eq!(
            fixture.command_count(),
            9,
            "component removal only rescans its toolchain"
        );
        std::fs::write(
            fixture
                .home
                .join("toolchains/tc-c/lib/rustlib/multirust-channel-manifest.toml"),
            b"manifest-version = '3'\n",
        )
        .unwrap();
        fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(
            fixture.command_count(),
            11,
            "channel manifest participates in invalidation"
        );
    }

    #[tokio::test]
    async fn an_unchanged_inventory_is_not_written_again() {
        let fixture = Fixture::new();
        let initial = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let backdate = || {
            std::fs::File::options()
                .write(true)
                .open(&fixture.cache)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        };
        let written = || {
            std::fs::metadata(&fixture.cache)
                .unwrap()
                .modified()
                .unwrap()
                != long_ago
        };

        backdate();
        assert!(!written());
        let stored = std::fs::read(&fixture.cache).unwrap();
        for _ in 0..3 {
            assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), initial);
        }
        assert!(!written(), "a report without news wrote the cache");
        assert_eq!(std::fs::read(&fixture.cache).unwrap(), stored);

        // A change is kept, and so is a list that has become shorter.
        std::fs::write(
            fixture.home.join("toolchains/tc-b/lib/rustlib/components"),
            b"clippy-test-host\n",
        )
        .unwrap();
        let changed = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(changed.1.len(), 5);
        assert!(written(), "a changed inventory was not kept");
        let commands = fixture.command_count();
        assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), changed);
        assert_eq!(fixture.command_count(), commands, "the kept list is used");

        // A damaged file, as a crash can leave it, is scanned again and replaced.
        for damaged in [vec![0; stored.len()], stored[..stored.len() / 2].to_vec()] {
            std::fs::write(&fixture.cache, &damaged).unwrap();
            assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), changed);
            assert_ne!(std::fs::read(&fixture.cache).unwrap(), damaged);
            let commands = fixture.command_count();
            assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), changed);
            assert_eq!(fixture.command_count(), commands, "the new file is whole");
        }
    }

    #[tokio::test]
    async fn inventory_incremental_deadline_prioritizes_unvisited_toolchains() {
        // The step that must exhaust the shared deadline blocks until it is
        // killed and every other step is instant, so which toolchains each
        // probe visits is fixed by construction rather than by racing a
        // short budget against scheduler latency (bd-arhz7).
        let fixture = Fixture::new();
        let hang = fixture.directory.path().join("hang");
        std::fs::write(&hang, b"tc-b\n").unwrap();
        let first = fixture.probe(Duration::from_secs(3)).await.unwrap();
        assert!(first.1.contains(&"tc-a:clippy".to_owned()), "{first:?}");
        assert!(!first.1.contains(&"tc-c:clippy".to_owned()));
        assert!(!first.2.is_empty());
        let mut cache: RustupInventoryCache =
            serde_json::from_slice(&std::fs::read(&fixture.cache).unwrap()).unwrap();
        cache.entries.get_mut("tc-a").unwrap().checked_at = 0;
        std::fs::write(&fixture.cache, serde_json::to_vec(&cache).unwrap()).unwrap();
        std::fs::write(&hang, b"tc-a\n").unwrap();
        let second = fixture.probe(Duration::from_secs(3)).await.unwrap();
        assert!(
            second.1.contains(&"tc-c:clippy".to_owned()),
            "unvisited last toolchain must precede expired first entry: {second:?}"
        );
        assert!(
            !second.1.contains(&"tc-a:clippy".to_owned()),
            "expired facts cannot leak when refresh times out"
        );
    }

    #[tokio::test]
    async fn inventory_cache_failures_do_not_launch_uncoordinated_scan() {
        let fixture = Fixture::new();
        let _held = lock_inventory_cache(&fixture.cache, Duration::ZERO)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let result = cached_rustup_inventory(
            &fixture.executable,
            &fixture.home,
            &fixture.cache,
            &[],
            Duration::from_millis(30),
            Duration::from_secs(1),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("lock unavailable"));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(fixture.command_count(), 0);
        let result = cached_rustup_inventory(
            &fixture.executable,
            &fixture.home,
            fixture.directory.path(),
            &[],
            Duration::ZERO,
            Duration::from_secs(1),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(fixture.command_count(), 0);
    }

    #[tokio::test]
    async fn inventory_output_exhaustion_leaves_unvisited_entries_for_next_process() {
        let fixture = Fixture::new();
        std::fs::write(
            fixture.directory.path().join("noise"),
            vec![b'x'; INVENTORY_CACHE_LIMIT],
        )
        .unwrap();
        rch_common::testing::write_program(
            &fixture.executable,
            r#"#!/bin/sh
root=${0%/*}
printf '%s\n' "$*" >> "$root/commands"
case "$1" in
toolchain) printf 'tc-a\ntc-b\ntc-c\n' ;;
run)
    if test "$2" = tc-a; then cat "$root/noise"; else printf 'host: test-host\n'; fi
    ;;
component) printf 'clippy-test-host\n' ;;
esac
"#,
            0o700,
        );
        let first = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert!(first.1.is_empty());
        let cache: RustupInventoryCache =
            serde_json::from_slice(&std::fs::read(&fixture.cache).unwrap()).unwrap();
        assert_eq!(
            cache.entries.len(),
            1,
            "never-started entries must remain missing: {first:?}"
        );
        assert_eq!(fixture.command_count(), 2);
        let next = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(next.1, ["tc-b:clippy", "tc-c:clippy"]);
        assert_eq!(
            fixture.command_count(),
            6,
            "failed noisy entry backs off while remaining entries progress"
        );
    }

    #[tokio::test]
    async fn inventory_changed_during_scan_and_unreadable_metadata_fail_closed() {
        let fixture = Fixture::new();
        std::fs::write(fixture.directory.path().join("mutate"), b"1").unwrap();
        let error = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap_err();
        assert!(error.to_string().contains("changed during inventory scan"));
        assert!(
            std::fs::read(&fixture.cache).unwrap().is_empty(),
            "changed-generation facts cannot be published"
        );
        let fixture = Fixture::new();
        let metadata = fixture.home.join("toolchains/tc-a/lib/rustlib/components");
        std::fs::rename(&metadata, metadata.with_extension("saved")).unwrap();
        std::fs::create_dir(&metadata).unwrap();
        assert!(fixture.probe(INVENTORY_SCAN_BUDGET).await.is_err());
        assert_eq!(
            fixture.command_count(),
            0,
            "unreadable metadata cannot authorize an untracked scan"
        );
    }

    #[tokio::test]
    async fn inventory_linked_toolchain_replacement_invalidates_old_components() {
        let fixture = Fixture::new();
        let link = fixture.home.join("toolchains/tc-a");
        let first = fixture.directory.path().join("linked-first");
        std::fs::rename(&link, &first).unwrap();
        std::os::unix::fs::symlink(&first, &link).unwrap();
        fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        let second = fixture.directory.path().join("linked-second");
        std::fs::create_dir_all(second.join("bin")).unwrap();
        std::fs::create_dir_all(second.join("lib/rustlib")).unwrap();
        std::fs::write(second.join("bin/rustc"), b"replacement compiler").unwrap();
        std::fs::write(second.join("lib/rustlib/components"), b"clippy-test-host\n").unwrap();
        std::fs::rename(&link, fixture.directory.path().join("previous-link")).unwrap();
        std::os::unix::fs::symlink(second, &link).unwrap();
        let result = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert!(!result.1.contains(&"tc-a:rustfmt".to_owned()));
        assert_eq!(fixture.command_count(), 9);
    }

    #[tokio::test]
    async fn inventory_failed_list_is_bounded_and_negatively_cached() {
        let fixture = Fixture::new();
        rch_common::testing::write_program(
            &fixture.executable,
            "#!/bin/sh\nroot=${0%/*}\nprintf command >> \"$root/commands\"\nprintf unavailable >&2\nexit 7\n",
            0o700,
        );
        let first = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert!(first.0.is_empty() && first.1.is_empty());
        assert!(first.2[0].contains("unavailable"));
        assert_eq!(fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap(), first);
        assert_eq!(
            std::fs::read_to_string(fixture.directory.path().join("commands")).unwrap(),
            "command"
        );
    }

    #[tokio::test]
    async fn inventory_fifo_cache_and_metadata_are_rejected_before_blocking_io() {
        let fixture = Fixture::new();
        let metadata = fixture.home.join("toolchains/tc-a/lib/rustlib/components");
        std::fs::rename(&metadata, metadata.with_extension("saved")).unwrap();
        for path in [&metadata, &fixture.cache] {
            inventory_command(
                std::path::Path::new("mkfifo"),
                &[path.to_str().unwrap()],
                tokio::time::Instant::now() + Duration::from_secs(2),
                &std::sync::atomic::AtomicUsize::new(4096),
            )
            .await
            .unwrap();
        }
        let error = inventory_toolchain_fingerprints(&fixture.home).unwrap_err();
        assert!(error.to_string().contains("not a regular file"));
        let error = fixture.probe(Duration::from_secs(2)).await.unwrap_err();
        assert!(error.to_string().contains("cache is not a regular file"));
        assert_eq!(fixture.command_count(), 0);
    }

    #[tokio::test]
    async fn inventory_corruption_and_future_timestamp_cannot_reuse_facts() {
        let fixture = Fixture::new();
        std::fs::write(&fixture.cache, b"truncated cache").unwrap();
        let observed = fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(observed.1.len(), 6);
        assert_eq!(
            fixture.command_count(),
            7,
            "corruption requires real re-observation"
        );
        let mut cache: RustupInventoryCache =
            serde_json::from_slice(&std::fs::read(&fixture.cache).unwrap()).unwrap();
        cache.entries.get_mut("tc-a").unwrap().checked_at = i64::MAX;
        std::fs::write(&fixture.cache, serde_json::to_vec(&cache).unwrap()).unwrap();
        fixture.probe(INVENTORY_SCAN_BUDGET).await.unwrap();
        assert_eq!(fixture.command_count(), 9);
        std::fs::write(&fixture.cache, vec![b'x'; INVENTORY_CACHE_LIMIT + 1]).unwrap();
        assert!(fixture.probe(INVENTORY_SCAN_BUDGET).await.is_err());
        assert_eq!(
            fixture.command_count(),
            9,
            "oversize cache must not trigger a scan"
        );
    }

    fn write_runtime_probe_tool(
        directory: &std::path::Path,
        name: &str,
        body: &str,
        mode: u32,
    ) -> PathBuf {
        std::fs::create_dir_all(directory).unwrap();
        let path = directory.join(name);
        rch_common::testing::write_program(&path, body, mode);
        path
    }

    #[tokio::test]
    async fn runtime_probes_use_native_path_search_and_direct_explicit_paths() {
        let directory = tempfile::tempdir().unwrap();
        let denied = directory.path().join("denied");
        let broken = directory.path().join("broken");
        let working = directory.path().join("working");
        let path = std::env::join_paths([&denied, &broken, &working]).unwrap();
        let missing_interpreter = format!(
            "#!{}\nprintf broken\n",
            directory.path().join("missing-interpreter").display()
        );
        for name in [
            "rustc",
            "bun",
            "node",
            "npm",
            "nix",
            "go",
            "zig",
            "cargo-zigbuild",
        ] {
            write_runtime_probe_tool(&denied, name, "#!/bin/sh\nprintf denied\n", 0o600);
            write_runtime_probe_tool(&broken, name, &missing_interpreter, 0o700);
            let executable = write_runtime_probe_tool(
                &working,
                name,
                "#!/bin/sh\nprintf 'runtime-ready\\n'\n",
                0o700,
            );
            for (program, path_var) in [
                (name, Some(path.as_os_str())),
                (executable.to_str().unwrap(), None),
            ] {
                let observed = probe_runtime_version_in(
                    program,
                    &["--version"],
                    tokio::time::Instant::now() + Duration::from_secs(2),
                    path_var,
                    None,
                )
                .await;
                assert_eq!(observed, (Some("runtime-ready".into()), None), "{program}");
            }
        }
    }

    #[tokio::test]
    async fn runtime_probes_retain_only_existing_service_location_fallbacks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty-path");
        let home = directory.path().join("home");
        for name in ["rustc", "node", "npm", "go"] {
            let fallback = write_runtime_probe_tool(
                &home.join(".cargo/bin"),
                name,
                "#!/bin/sh\nprintf 'fallback-version\\n'\n",
                0o700,
            );
            let observed = probe_runtime_version_in(
                name,
                &["--version"],
                tokio::time::Instant::now() + Duration::from_secs(2),
                Some(path.as_os_str()),
                Some(home.as_os_str()),
            )
            .await;
            if name == "go" {
                assert_eq!(
                    observed,
                    (None, None),
                    "Go must be available through the job PATH"
                );
            } else {
                assert_eq!(observed.0.as_deref(), Some("fallback-version"));
                assert!(
                    observed
                        .1
                        .unwrap()
                        .contains(&fallback.display().to_string())
                );
            }
        }
    }

    #[tokio::test]
    async fn runtime_bun_retries_spawn_failures_with_a_bounded_home_fallback() {
        for (mode, interpreter, fallback_body, expected) in [
            (0o600, "/bin/sh", "printf '1.2.3\\n'", Some("1.2.3")),
            (
                0o700,
                "/rch-missing-bun-interpreter",
                "printf '1.2.3\\n'",
                Some("1.2.3"),
            ),
            (
                0o700,
                "/rch-missing-bun-interpreter",
                "exec /bin/sleep 30",
                None,
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("bin");
            let home = directory.path().join("home");
            write_runtime_probe_tool(
                &path,
                "bun",
                &format!("#!{interpreter}\nprintf broken\n"),
                mode,
            );
            write_runtime_probe_tool(
                &home.join(".bun/bin"),
                "bun",
                &format!("#!/bin/sh\nprintf ran > \"$HOME/fallback-ran\"\n{fallback_body}\n"),
                0o700,
            );
            let started = std::time::Instant::now();
            let observed = probe_runtime_version_in(
                "bun",
                &["--version"],
                tokio::time::Instant::now() + PROBE_DEADLINE,
                Some(path.as_os_str()),
                Some(home.as_os_str()),
            )
            .await;
            assert_eq!(observed.0.as_deref(), expected, "{:?}", observed.1);
            if expected.is_none() {
                assert!(observed.1.unwrap().contains("timed out"));
            } else {
                assert!(observed.1.is_none());
            }
            assert!(home.join("fallback-ran").exists());
            assert!(started.elapsed() < CUT_OFF_EARLY);
        }
    }

    #[tokio::test]
    async fn runtime_bun_does_not_mask_failures_of_a_started_installation() {
        for (body, expected_failure) in [
            ("exit 23", "exited"),
            ("printf '  \\n'", "returned no version"),
            ("exec /bin/sleep 30", "timed out"),
            (
                "i=0; while [ \"$i\" -lt 4096 ]; do printf 12345678; i=$((i+1)); done",
                "shared byte limit",
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("bin");
            let home = directory.path().join("home");
            write_runtime_probe_tool(&path, "bun", &format!("#!/bin/sh\n{body}\n"), 0o700);
            write_runtime_probe_tool(
                &home.join(".bun/bin"),
                "bun",
                "#!/bin/sh\nprintf ran > \"$HOME/fallback-ran\"\nprintf '1.2.3\\n'\n",
                0o700,
            );
            let observed = probe_runtime_version_in(
                "bun",
                &["--version"],
                tokio::time::Instant::now() + PROBE_DEADLINE,
                Some(path.as_os_str()),
                Some(home.as_os_str()),
            )
            .await;
            assert!(observed.0.is_none());
            assert!(observed.1.unwrap().contains(expected_failure));
            assert!(!home.join("fallback-ran").exists());
        }
    }

    #[tokio::test]
    async fn runtime_probes_bound_hangs_and_noise_without_losing_healthy_facts() {
        for (script, expected_failure) in [
            ("sleep 30", "timed out"),
            (
                "i=0; while [ \"$i\" -lt 4096 ]; do printf 12345678; i=$((i+1)); done",
                "shared byte limit",
            ),
        ] {
            let started = std::time::Instant::now();
            let deadline = tokio::time::Instant::now() + PROBE_DEADLINE;
            let broken_args = ["-c", script];
            let (broken, healthy) = tokio::join!(
                probe_runtime_version("/bin/sh", &broken_args, deadline),
                probe_runtime_version(
                    "/bin/sh",
                    &[
                        "-c",
                        "test \"$RCH_CARGO_WRAPPER_BYPASS:$RCH_CARGO_WRAPPER_ORIGIN\" = 1:rch || exit 91; printf 'v22.0.0\\n'",
                    ],
                    deadline,
                ),
            );
            assert!(
                broken.0.is_none(),
                "failed probe must not advertise a runtime"
            );
            assert!(
                broken
                    .1
                    .as_deref()
                    .is_some_and(|warning| warning.contains(expected_failure)),
                "{broken:?}"
            );
            assert_eq!(healthy, (Some("v22.0.0".to_owned()), None));
            assert!(started.elapsed() < CUT_OFF_EARLY);
        }
    }

    #[tokio::test]
    async fn runtime_probes_distinguish_absence_empty_output_and_expired_observation() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("not-installed");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert_eq!(
            probe_runtime_version(missing.to_str().unwrap(), &["--version"], deadline).await,
            (None, None)
        );
        let empty = probe_runtime_version("/bin/sh", &["-c", "printf '  \\n'"], deadline).await;
        assert!(empty.0.is_none());
        assert!(empty.1.unwrap().contains("returned no version"));

        let marker = directory.path().join("must-not-run");
        let expired = probe_runtime_version(
            "/bin/sh",
            &[
                "-c",
                "printf started > \"$1\"",
                "sh",
                marker.to_str().unwrap(),
            ],
            tokio::time::Instant::now(),
        )
        .await;
        assert!(expired.0.is_none());
        assert!(expired.1.unwrap().contains("deadline reached before spawn"));
        assert!(!marker.exists());
    }

    #[cfg(target_os = "linux")]
    async fn assert_probe_process_stopped(pid: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Ok(stat)
                    if stat
                        .rsplit_once(") ")
                        .is_some_and(|(_, tail)| tail.starts_with('Z')) =>
                {
                    return;
                }
                observed => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "probe process {pid} survived cleanup: {observed:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inventory_probe_cleans_pipe_holders_after_success_and_timeout() {
        use std::sync::atomic::AtomicUsize;
        for wait_for_child in [false, true] {
            let fixture = Fixture::new();
            rch_common::testing::write_program(
                &fixture.executable,
                format!(
                    "#!/bin/sh\nroot=${{0%/*}}\nprintf '%s' $$ > \"$root/leader\"\nsleep 30 &\nprintf '%s' $! > \"$root/descendant\"\nprintf 'runtime-version\\n'\n{}\n",
                    if wait_for_child { "wait" } else { "exit 0" },
                ),
                0o700,
            );
            let result = inventory_command(
                &fixture.executable,
                &[],
                tokio::time::Instant::now() + PROBE_DEADLINE,
                &AtomicUsize::new(4096),
            )
            .await;
            if wait_for_child {
                assert!(result.unwrap_err().to_string().contains("timed out"));
            } else {
                assert_eq!(result.unwrap(), "runtime-version\n");
            }
            let leader = std::fs::read_to_string(fixture.directory.path().join("leader")).unwrap();
            let descendant =
                std::fs::read_to_string(fixture.directory.path().join("descendant")).unwrap();
            assert_probe_process_stopped(&descendant).await;
            assert!(
                !std::path::Path::new("/proc").join(leader).exists(),
                "foreground probe must be reaped"
            );
        }
    }

    #[tokio::test]
    async fn inventory_timeout_reaps_owned_child_and_output_cap_is_shared() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let fixture = Fixture::new();
        let pid_file = fixture.directory.path().join("pid");
        rch_common::testing::write_program(
            &fixture.executable,
            "#!/bin/sh\nroot=${0%/*}\nprintf '%s' $$ > \"$root/pid\"\nexec sleep 30\n",
            0o700,
        );
        let started = std::time::Instant::now();
        let error = inventory_command(
            &fixture.executable,
            &[],
            tokio::time::Instant::now() + PROBE_DEADLINE,
            &AtomicUsize::new(100),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        assert!(started.elapsed() < CUT_OFF_EARLY, "{:?}", started.elapsed());
        let pid = std::fs::read_to_string(pid_file).unwrap();
        assert!(!pid.is_empty(), "the child was stopped before it reported");
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new("/proc").join(pid).exists(),
            "owned child must be reaped"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
        rch_common::testing::write_program(
            &fixture.executable,
            "#!/bin/sh\nprintf 1234\nprintf 5678 >&2\n",
            0o700,
        );
        let budget = AtomicUsize::new(12);
        inventory_command(
            &fixture.executable,
            &[],
            tokio::time::Instant::now() + Duration::from_secs(1),
            &budget,
        )
        .await
        .unwrap();
        assert_eq!(budget.load(Ordering::Relaxed), 4);
        let error = inventory_command(
            &fixture.executable,
            &[],
            tokio::time::Instant::now() + Duration::from_secs(1),
            &budget,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("shared byte limit"));
        assert!(
            inventory_command(
                &fixture.executable,
                &[],
                tokio::time::Instant::now(),
                &AtomicUsize::new(0)
            )
            .await
            .is_err()
        );
    }
}

/// Build a command for a runtime tool, resolving it through the same
/// PATH-plus-well-known-locations search used for `rustup`.
///
/// A bare `Command::new("npm")` cannot start npm on Windows: the installer
/// ships `npm.cmd`, and `CreateProcess` will not resolve a bare name to a
/// batch shim. Resolving first turns "npm: unknown" on Windows workers into a
/// real version string, and is a no-op on POSIX where the bare name is found
/// on PATH anyway.
fn runtime_command(name: &str) -> std::process::Command {
    match resolve_tool_binary(name) {
        Some(resolved) => std::process::Command::new(resolved.path),
        None => std::process::Command::new(name),
    }
}

/// Resolve a tool binary by name without relying solely on the caller's PATH.
///
/// Systemd system services inherit a minimal default PATH that does not
/// include `~/.cargo/bin`, so a root-run daemon probing bare-name `rustup`
/// silently got "not found" and capability probes reported empty component
/// facts even though the toolchain was fully installed (bd-deft5). Probe the
/// caller's PATH first, then the standard cargo/user install locations.
fn resolve_tool_binary(name: &str) -> Option<ResolvedTool> {
    resolve_tool_binary_in(
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("HOME").as_deref(),
        name,
    )
}

/// A resolved tool binary plus how it was found, so callers can distinguish
/// a plain PATH lookup from a well-known-location fallback worth reporting.
#[derive(Debug)]
struct ResolvedTool {
    path: std::path::PathBuf,
    from_path_lookup: bool,
}

/// File names a tool may have on this platform, most canonical first.
///
/// POSIX has exactly one: the bare name. Windows has up to three: the bare
/// name, `name.exe`, and the `name.cmd` batch shim used by npm and friends.
fn tool_name_candidates(name: &str) -> Vec<String> {
    let mut names = vec![name.to_string()];
    if !std::env::consts::EXE_SUFFIX.is_empty() {
        names.push(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    }
    if cfg!(target_os = "windows") {
        names.push(format!("{name}.cmd"));
        names.push(format!("{name}.bat"));
    }
    names
}

/// Where a tool may live when PATH does not have it, in search order.
fn tool_fallback_directories(home: Option<&std::ffi::OsStr>) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;

    let mut fallback_dirs: Vec<PathBuf> = Vec::new();
    if let Some(home) = home
        && !home.is_empty()
    {
        let home = PathBuf::from(home);
        fallback_dirs.push(home.join(".cargo").join("bin"));
        fallback_dirs.push(home.join(".local").join("bin"));
    }
    // Canonical locations for service contexts where HOME may be /root or
    // unset regardless of which user provisioned the toolchain.
    fallback_dirs.push(PathBuf::from("/root/.cargo/bin"));
    fallback_dirs.push(PathBuf::from("/usr/local/bin"));
    fallback_dirs
}

fn resolve_tool_binary_in(
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    name: &str,
) -> Option<ResolvedTool> {
    // Windows installs `rustup.exe`; a bare-name lookup never matches it and
    // the whole rustup inventory silently vanishes (bd-jdcxd). Try the
    // platform executable suffix alongside the bare name everywhere, plus the
    // batch shims Node ships on Windows: npm has no `.exe` at all, only
    // `npm.cmd`, so a bare/`.exe`-only search reports npm as missing.
    let names: Vec<String> = tool_name_candidates(name);

    if let Some(paths) = path_var {
        for dir in std::env::split_paths(paths) {
            for candidate in names.iter().map(|n| dir.join(n)) {
                if candidate.is_file() {
                    return Some(ResolvedTool {
                        path: candidate,
                        from_path_lookup: true,
                    });
                }
            }
        }
    }
    tool_fallback_directories(home)
        .into_iter()
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)).collect::<Vec<_>>())
        .find(|p| p.is_file())
        .map(|path| ResolvedTool {
            path,
            from_path_lookup: false,
        })
}

fn parse_rustup_toolchains(stdout: &str) -> Vec<String> {
    let mut toolchains = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    toolchains.sort();
    toolchains.dedup();
    toolchains
}

fn parse_rustc_host(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("host:")
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_string)
    })
}

fn parse_rustup_components(toolchain: &str, host: Option<&str>, stdout: &str) -> Vec<String> {
    let host_suffix = host.map(|host| format!("-{host}"));
    let mut components = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.is_empty())
        .map(|name| {
            let normalized = host_suffix
                .as_deref()
                .and_then(|suffix| name.strip_suffix(suffix))
                .unwrap_or(name);
            format!("{toolchain}:{normalized}")
        })
        .collect::<Vec<_>>();
    components.sort();
    components.dedup();
    components
}

/// Resolve the worker's topology roots, honoring `RCH_WKR_CANONICAL_ROOT` /
/// `RCH_WKR_ALIAS_ROOT` (set in the worker's systemd unit or shell profile)
/// and falling back to the compile-time defaults. Hosts that don't ship
/// `/data/projects` + `/dp` need this so capability probes don't always
/// report `projects_root_ok = false` and get excluded by daemon preflight.
/// See rch#15.
fn resolved_topology_roots() -> (std::path::PathBuf, std::path::PathBuf) {
    resolve_topology_roots_from_env(
        std::env::var_os("RCH_WKR_CANONICAL_ROOT"),
        std::env::var_os("RCH_WKR_ALIAS_ROOT"),
    )
}

fn resolve_topology_roots_from_env(
    canonical_env: Option<std::ffi::OsString>,
    alias_env: Option<std::ffi::OsString>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let canonical = canonical_env
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_CANONICAL_PROJECT_ROOT));
    let alias = alias_env
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_ALIAS_PROJECT_ROOT));
    (canonical, alias)
}

/// Whether `/nix/store` exists and contains at least one entry.
///
/// A `nix` binary without a populated store cannot actually build derivations
/// (every build resolves store paths), so capability detection requires both.
/// This is a cheap directory read — we only need to know that SOME entry exists,
/// so we stop at the first one.
fn nix_store_is_populated() -> bool {
    std::fs::read_dir("/nix/store")
        .ok()
        .and_then(|mut entries| entries.next())
        .is_some()
}

fn path_with_home_bun_bin(
    home: Option<std::ffi::OsString>,
    current_path: Option<std::ffi::OsString>,
) -> Option<std::ffi::OsString> {
    let home = home.filter(|value| !value.is_empty())?;
    let mut paths = vec![std::path::PathBuf::from(home).join(".bun/bin")];
    if let Some(current_path) = current_path {
        paths.extend(std::env::split_paths(&current_path));
    }
    std::env::join_paths(paths).ok()
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn probe_projects_topology(
    canonical_root: &std::path::Path,
    alias_root: &std::path::Path,
) -> (bool, Option<String>) {
    // The namespace accepts any directory spelling with the same physical
    // target, including a canonical symlink. Inspect its target, not the link.
    let canonical_meta = match std::fs::metadata(canonical_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (false, Some("canonical_missing".to_string()));
        }
        Err(err) => {
            return (false, Some(format!("canonical_probe_error:{err}")));
        }
    };
    if !canonical_meta.file_type().is_dir() {
        return (false, Some("canonical_not_directory".to_string()));
    }

    // The canonical↔alias dual-root convention is Unix-only (rch#15).
    // Windows workers use a single build base (e.g. C:/rch) with no alias, so
    // requiring an alias symlink there would fail every Windows worker's
    // preflight. Unix requires equal physical directories; other platforms
    // need only the caller's canonical directory check.
    validate_alias_directory(canonical_root, alias_root)
}

#[cfg(unix)]
fn validate_alias_directory(
    canonical_root: &std::path::Path,
    alias_root: &std::path::Path,
) -> (bool, Option<String>) {
    let alias_meta = match std::fs::metadata(alias_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (false, Some("alias_missing".to_string()));
        }
        Err(err) => {
            return (false, Some(format!("alias_probe_error:{err}")));
        }
    };
    if !alias_meta.file_type().is_dir() {
        return (false, Some("alias_not_directory".to_string()));
    }

    let canonical_real = match std::fs::canonicalize(canonical_root) {
        Ok(path) => path,
        Err(error) => return (false, Some(format!("canonical_resolve_error:{error}"))),
    };
    let target_real = match std::fs::canonicalize(alias_root) {
        Ok(path) => path,
        Err(error) => return (false, Some(format!("alias_resolve_error:{error}"))),
    };
    if canonical_real != target_real {
        return (
            false,
            Some(format!(
                "alias_wrong_target:{}",
                target_real.to_string_lossy().escape_debug()
            )),
        );
    }

    (true, None)
}

#[cfg(not(unix))]
fn validate_alias_directory(
    _canonical_root: &std::path::Path,
    _alias_root: &std::path::Path,
) -> (bool, Option<String>) {
    // Non-Unix workers (Windows) have no canonical↔alias symlink topology; the
    // single build base already verified by the caller is sufficient. See rch#15.
    (true, None)
}

/// Probe the x86-64 microarchitecture level (1..=4) from `/proc/cpuinfo`.
///
/// Returns `None` when cpuinfo is unreadable or carries no x86 `flags` line
/// (non-x86 CPUs, macOS). Classification lives in
/// [`rch_common::x86_64_microarch_level_from_flags`] so the dispatcher-side
/// interpretation can never drift from the probe.
fn probe_cpu_microarch_level() -> Option<u8> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let flags = cpuinfo
        .lines()
        .find(|line| line.starts_with("flags") && line.contains(':'))?
        .split_once(':')?
        .1;
    Some(rch_common::x86_64_microarch_level_from_flags(flags))
}

/// Probe number of CPU cores.
fn probe_num_cpus() -> Option<u32> {
    use std::process::Command;

    // Try nproc first (Linux)
    if let Ok(output) = Command::new("nproc").output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(n) = parse_nproc_stdout(&stdout) {
            return Some(n);
        }
    }

    // Fallback: sysctl on macOS
    if let Ok(output) = Command::new("sysctl").args(["-n", "hw.ncpu"]).output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(n) = parse_nproc_stdout(&stdout) {
            return Some(n);
        }
    }

    None
}

/// Probe load average (1, 5, 15 minute averages).
fn probe_load_average() -> Option<(f64, f64, f64)> {
    // Try /proc/loadavg first (Linux)
    if let Ok(contents) = std::fs::read_to_string("/proc/loadavg")
        && let Some(avg) = parse_proc_loadavg(&contents)
    {
        return Some(avg);
    }

    // Fallback: uptime command (macOS and Linux)
    if let Ok(output) = std::process::Command::new("uptime").output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return parse_uptime_loadavg(&stdout);
    }

    None
}

/// Probe disk space for project workspace filesystem (free and total in GB).
///
/// Worst-case free space across the project roots AND /tmp (bd-lvbax).
///
/// An earlier version preferred the project roots and only fell back to
/// /tmp, treating a small tmpfs as a false pressure signal. The opposite is
/// true in practice: vmi1149989's /tmp tmpfs hit 100% while / was healthy,
/// breaking scp/mktemp for every build on that worker while pressure scoring
/// stayed green. Pressure reporting must see the tightest mount a build can
/// actually touch, so sample all candidates and report the fullest one.
///
/// "Fullest" is judged by free RATIO, not absolute free GB. A half-of-RAM
/// tmpfs /tmp (a few GB, nearly empty) has less absolute free space than any
/// healthy data disk, so a minimum-free-GB rule reported it on almost every
/// Linux worker and pinned the daemon's absolute-GB pressure thresholds at
/// warning/critical fleet-wide while the real disks were fine — and, worse,
/// hid those real disks when they actually filled. Ratio keeps the bd-lvbax
/// guarantee (a truly full /tmp has the lowest ratio and still wins) without
/// letting an empty small mount shadow the disk that matters.
///
/// A second sample, `build`, covers only the project roots. Pressure and
/// capacity are different questions (GH #78): `/tmp` belongs in "is some mount
/// a build touches about to fill?", but it holds no build trees, so it must not
/// size "how many concurrent builds fit?". Otherwise a nearly empty 16 GB
/// tmpfs whose free ratio sits just below a roomy data disk's derates a worker
/// with terabytes free to zero slots.
///
/// The third value holds warnings about `/tmp` and `/dev/shm` for the report.
fn probe_disk_space(
    canonical: &std::path::Path,
    alias: &std::path::Path,
) -> (DiskSamples, WorkerDiskMounts, Vec<String>) {
    use std::path::Path;
    let roots = [probe_disk_space_for(canonical), probe_disk_space_for(alias)];
    let tmp = probe_disk_space_for(Path::new("/tmp"));
    #[cfg(target_os = "linux")]
    let (tmp, warnings) = {
        let mut warnings = Vec::new();
        let tmp = tmp.map(|reading| {
            let (reading, warning) = withhold_refused_room(reading, || {
                reserve_unnamed(Path::new("/tmp"), TEMP_ROOM_CHECK_BYTES)
            });
            warnings.extend(warning);
            reading
        });
        let shared = Path::new("/dev/shm");
        warnings.extend(probe_disk_space_for(shared).and_then(|reading| {
            shared_memory_warning(&reading, || reserve_unnamed(shared, TEMP_ROOM_CHECK_BYTES))
        }));
        (tmp, warnings)
    };
    #[cfg(not(target_os = "linux"))]
    let warnings = Vec::new();
    let build_samples = roots.each_ref().map(|root| root.as_ref().map(|r| r.space));
    let disk = summarize_disk_samples(&build_samples, tmp.as_ref().map(|r| r.space));
    // The reducer keeps the first project root on ties, including identical
    // readings from distinct filesystems. Never borrow the other root's name.
    let projects = roots
        .into_iter()
        .flatten()
        .find(|r| Some(r.space) == disk.build)
        .and_then(|r| r.mount);
    let mounts = WorkerDiskMounts {
        projects,
        tmp: tmp.and_then(|r| r.mount),
        staging: None,
    };
    (disk, mounts, warnings)
}

/// Room that a report checks for in a `/tmp` or `/dev/shm` kept in memory.
#[cfg(target_os = "linux")]
const TEMP_ROOM_CHECK_BYTES: u64 = 16 * 1024 * 1024;

/// `df` shows what is free on a memory disk, not what this user may still
/// write there: systemd limits every user of a tmpfs `/tmp` to 80 % of it. A
/// worker at that limit kept getting builds, and each one was transferred
/// before its receipt was refused (bd-tq80u). When a small reservation is
/// refused for want of room, report none as free.
#[cfg(target_os = "linux")]
fn withhold_refused_room(
    mut reading: DiskReading,
    reserve: impl FnOnce() -> rustix::io::Result<()>,
) -> (DiskReading, Option<String>) {
    let Some(reason) = refused_room(&reading, reserve) else {
        return (reading, None);
    };
    let shown = std::mem::replace(&mut reading.space.0, 0.0);
    let warning = format!(
        "nothing can be written to /tmp: {reason}, although df shows {shown:.1} GB free; \
         builds stay away until files there are removed"
    );
    (reading, Some(warning))
}

/// A test that needs shared memory fails on such a worker with "Disk quota
/// exceeded", which looks like a fault in the project under test (bd-tq80u).
/// Most builds never write there, so this only warns and changes no reading.
#[cfg(target_os = "linux")]
fn shared_memory_warning(
    reading: &DiskReading,
    reserve: impl FnOnce() -> rustix::io::Result<()>,
) -> Option<String> {
    let reason = refused_room(reading, reserve)?;
    let shown = reading.space.0;
    Some(format!(
        "nothing can be written to /dev/shm: {reason}, although df shows {shown:.1} GB free; \
         builds still come here, but tests that need shared memory fail"
    ))
}

/// Why a small reservation on a memory disk is refused for want of room. Any
/// other error says nothing about room, and only memory disks are tried: on a
/// drive the reservation could wait for a stalled device.
#[cfg(target_os = "linux")]
fn refused_room(
    reading: &DiskReading,
    reserve: impl FnOnce() -> rustix::io::Result<()>,
) -> Option<&'static str> {
    use rustix::io::Errno;

    let in_memory = reading
        .mount
        .as_ref()
        .is_some_and(|mount| mount.fs_type.as_deref() == Some("tmpfs"));
    match in_memory.then(reserve) {
        Some(Err(Errno::DQUOT)) => Some("this user's limit there is used up"),
        Some(Err(Errno::NOSPC)) => Some("the memory disk has no room left"),
        _ => None,
    }
}

/// Reserve `bytes` in a file without a name. The kernel takes the room back
/// when the file is closed, so even a killed probe leaves nothing behind.
#[cfg(target_os = "linux")]
fn reserve_unnamed(folder: &std::path::Path, bytes: u64) -> rustix::io::Result<()> {
    use rustix::fs::{FallocateFlags, Mode, OFlags};

    let file = rustix::fs::open(
        folder,
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    rustix::fs::fallocate(&file, FallocateFlags::empty(), 0, bytes)
}

/// `(free_gb, total_gb)` disk samples reported by the capabilities probe.
#[derive(Debug, Clone, Copy, PartialEq)]
struct DiskSamples {
    /// Fullest mount among the project roots and `/tmp` (pressure).
    tightest: Option<(f64, f64)>,
    /// Fullest mount among the project roots only (capacity).
    build: Option<(f64, f64)>,
    /// `/tmp` needs its own reading because its safety floor is absolute.
    tmp: Option<(f64, f64)>,
}

fn summarize_disk_samples(build: &[Option<(f64, f64)>], tmp: Option<(f64, f64)>) -> DiskSamples {
    DiskSamples {
        tightest: build
            .iter()
            .chain(std::iter::once(&tmp))
            .flatten()
            .copied()
            .reduce(fuller_disk_sample),
        build: build.iter().flatten().copied().reduce(fuller_disk_sample),
        tmp,
    }
}

/// Pick the fuller of two `(free_gb, total_gb)` disk samples by free ratio.
/// Ties keep the incumbent. A degenerate zero-total sample never wins over a
/// real reading (its ratio is treated as fully free), but is still reported
/// when it is the only sample rather than inventing a healthy disk.
fn fuller_disk_sample(current: (f64, f64), candidate: (f64, f64)) -> (f64, f64) {
    let ratio = |(free_gb, total_gb): (f64, f64)| {
        if total_gb > 0.0 {
            (free_gb / total_gb).clamp(0.0, 1.0)
        } else {
            1.0
        }
    };
    if ratio(candidate) < ratio(current) {
        candidate
    } else {
        current
    }
}

struct DiskReading {
    space: (f64, f64),
    mount: Option<Box<DiskMount>>,
}

fn probe_disk_space_for(path: &std::path::Path) -> Option<DiskReading> {
    use std::process::Command;

    if !path.exists() {
        return None;
    }

    // GNU df can replace the device column with the filesystem type without
    // adding a second probe. BusyBox and BSD retain the POSIX reading.
    let read = |args: &[&str], typed| {
        let output = Command::new("df")
            .env("LC_ALL", "C")
            .args(args)
            .arg(path)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        parse_df_kb(&String::from_utf8_lossy(&output.stdout), typed)
    };
    #[cfg(target_os = "linux")]
    if let Some(reading) = read(
        &["-k", "--output=fstype,size,used,avail,pcent,target"],
        true,
    ) {
        return Some(reading);
    }
    read(&["-P", "-k"], false)
}

fn parse_staging_probe_root(root: &str) -> Result<String, String> {
    rch_common::types::validate_worker_remote_base(root, Some(std::env::consts::OS))
}

/// New staging directories may not exist yet. Resolve existing directory
/// links, including Darwin's `/tmp` and `/var`, before measuring descendants.
/// Only a genuinely missing descendant permits using its nearest existing
/// directory. Failed links and non-directories never fall back above the link.
/// The worker needs write and search access there to create the next component
/// or a job under an existing root. Probing must not create either one.
fn staging_probe_directory(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut current = std::path::PathBuf::new();
    let mut existing = None;
    for component in root.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                current = std::fs::canonicalize(&current).ok()?;
                if !std::fs::metadata(&current).ok()?.is_dir() {
                    return None;
                }
                existing = Some(current.clone());
            }
            Ok(metadata) if metadata.is_dir() => {
                existing = Some(current.clone());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            _ => return None,
        }
    }
    let directory = existing?;
    #[cfg(unix)]
    {
        use rustix::fs::{Access, AtFlags, CWD, accessat};

        accessat(
            CWD,
            &directory,
            Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::EACCESS,
        )
        .ok()?;
    }
    Some(directory)
}

fn probe_staging_disk(root: &str) -> (rch_common::types::StagingDiskProbe, Option<Box<DiskMount>>) {
    let mut probe = rch_common::types::StagingDiskProbe {
        root: root.to_owned(),
        ..Default::default()
    };
    if parse_staging_probe_root(root).as_deref() != Ok(root) {
        return (probe, None);
    }
    if let Some(directory) = staging_probe_directory(std::path::Path::new(root))
        && let Some(reading) = probe_disk_space_for(&directory)
    {
        let (free, total) = reading.space;
        probe.free_gb = Some(free);
        probe.total_gb = Some(total);
        return (probe, reading.mount);
    }
    (probe, None)
}

/// Physical drives that hold the project roots and the default staging folder,
/// as `/proc/diskstats` names them. `None` when a folder cannot be traced to
/// its drives, as on ZFS and Btrfs: the daemon then judges the whole host.
#[cfg(target_os = "linux")]
fn build_drives() -> Option<std::collections::BTreeSet<String>> {
    use std::os::unix::fs::MetadataExt;

    let (canonical, alias) = resolved_topology_roots();
    let mut folders: Vec<_> = [canonical, alias]
        .into_iter()
        .filter(|root| root.is_dir())
        .collect();
    if folders.is_empty() {
        return None;
    }
    let staging = rch_common::types::default_remote_base();
    folders.push(staging_probe_directory(std::path::Path::new(&staging))?);

    let mut drives = std::collections::BTreeSet::new();
    for folder in folders {
        let device = std::fs::metadata(folder).ok()?.dev();
        let (major, minor) = (rustix::fs::major(device), rustix::fs::minor(device));
        let device = std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok()?;
        add_drives_below(&device, &mut drives)?;
    }
    Some(drives)
}

// The other collectors report no drives at all.
#[cfg(not(target_os = "linux"))]
fn build_drives() -> Option<std::collections::BTreeSet<String>> {
    None
}

/// Whether a sysfs block device is hardware, not a volume, zram or loop device.
fn is_physical_drive(device: &std::path::Path) -> bool {
    device.join("device").exists()
}

/// Add the physical drives that a sysfs block device is built on: the disk of
/// a partition, and the disks below LVM, RAID and encrypted volumes.
#[cfg(target_os = "linux")]
fn add_drives_below(
    device: &std::path::Path,
    drives: &mut std::collections::BTreeSet<String>,
) -> Option<()> {
    let drive = if device.join("partition").exists() {
        device.parent()?
    } else {
        device
    };
    if is_physical_drive(drive) {
        drives.insert(drive.file_name()?.to_str()?.to_owned());
        return Some(());
    }
    let mut members = std::fs::read_dir(drive.join("slaves")).ok()?.peekable();
    members.peek()?;
    for member in members {
        let member = std::fs::canonicalize(member.ok()?.path()).ok()?;
        add_drives_below(&member, drives)?;
    }
    Some(())
}

fn parse_rustc_version_stdout(stdout: &str) -> Option<String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut tokens = trimmed.split_whitespace();
    let first = tokens.next()?;
    if first == "rustc"
        && let Some(version) = tokens.next()
        && !version.is_empty()
    {
        return Some(version.to_string());
    }

    Some(trimmed.to_string())
}

fn parse_node_version_stdout(stdout: &str) -> Option<String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.strip_prefix('v').unwrap_or(trimmed).to_string())
}

fn parse_nproc_stdout(stdout: &str) -> Option<u32> {
    stdout.trim().parse::<u32>().ok()
}

fn parse_proc_loadavg(contents: &str) -> Option<(f64, f64, f64)> {
    let parts: Vec<&str> = contents.split_whitespace().collect();
    let [load1, load5, load15, ..] = parts.as_slice() else {
        return None;
    };

    let load1 = load1.parse::<f64>().ok()?;
    let load5 = load5.parse::<f64>().ok()?;
    let load15 = load15.parse::<f64>().ok()?;
    Some((load1, load5, load15))
}

fn parse_uptime_loadavg(output: &str) -> Option<(f64, f64, f64)> {
    // Parse "load average: 1.23, 4.56, 7.89" or "load averages: 1.23 4.56 7.89"
    let idx = output
        .find("load average:")
        .or_else(|| output.find("load averages:"))?;
    let after = &output[idx..];

    let colon_idx = after.find(':')?;
    let numbers_part = &after[colon_idx + 1..];

    let parts: Vec<&str> = numbers_part
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();

    let [load1, load5, load15, ..] = parts.as_slice() else {
        return None;
    };

    let load1 = load1.parse::<f64>().ok()?;
    let load5 = load5.parse::<f64>().ok()?;
    let load15 = load15.parse::<f64>().ok()?;
    Some((load1, load5, load15))
}

fn parse_df_kb(stdout: &str, typed: bool) -> Option<DiskReading> {
    // POSIX and --output have the same column order except for column one.
    // Consume only the fixed columns. The final path can contain spaces.
    let mut lines = stdout.lines();
    let header = lines.next()?;
    let row = lines.find(|line| !line.is_empty())?;
    let mut rest = row.trim_start();
    let mut field = || {
        let (part, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        rest = tail.trim_start();
        part
    };
    let source = field();
    let total = field().parse::<u64>().ok()?;
    field(); // used
    let free = field().parse::<u64>().ok()?;
    let percent = field();
    let mount = (|| {
        if !percent.ends_with('%') || lines.any(|line| !line.is_empty()) {
            return None;
        }
        if rest.contains(char::REPLACEMENT_CHARACTER) {
            return None;
        }
        let mount = DiskMount {
            mount_point: rest.to_owned(),
            fs_type: (typed && header.split_whitespace().next() == Some("Type"))
                .then(|| source.to_owned()),
        };
        mount.is_valid().then(|| Box::new(mount))
    })();
    const KIB_PER_GIB: f64 = 1024.0 * 1024.0;
    Some(DiskReading {
        space: (free as f64 / KIB_PER_GIB, total as f64 / KIB_PER_GIB),
        mount,
    })
}

async fn run_benchmark(format: OutputFormat) -> Result<()> {
    info!("Running benchmark...");

    // Run the real multi-dimensional benchmark suite from `rch-telemetry` and
    // score it with the weighted SpeedScore engine (CPU 30 / disk 20 /
    // compilation 20 / memory 15 / network 15).
    //
    // History (bd-speedscore-saturation): this used to build a single
    // zero-dependency crate and report `100.0 / elapsed_secs`, clamped to 100.
    // Every modern worker builds that in well under a second, so the clamp
    // pinned essentially the whole fleet at exactly 100.0 — the score could not
    // discriminate at all, and the only workers scoring below 100 were the ones
    // that happened to be *busy*, which inverted the ranking. It was also
    // single-threaded, so a 16-core box scored no better than a 4-core box.
    //
    // The component benchmarks are CPU-count aware (see `run_stable` variants,
    // which take the median of several runs to damp load noise), so a busy
    // worker no longer masquerades as a slow one.
    let start = std::time::Instant::now();

    let cpu = rch_telemetry::benchmarks::cpu::run_cpu_benchmark_stable();
    let memory = rch_telemetry::benchmarks::memory::run_memory_benchmark_stable();
    let disk = rch_telemetry::benchmarks::disk::run_disk_benchmark_stable();

    // Compilation is the one component that can legitimately fail (no cargo,
    // no toolchain, read-only tmp). Treat that as "component absent" rather
    // than failing the whole benchmark: `calculate_speedscore` re-weights
    // across the components it actually has.
    let compilation =
        match rch_telemetry::benchmarks::compilation::run_compilation_benchmark_stable() {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("compilation benchmark unavailable, scoring without it: {e}");
                None
            }
        };

    // Network is deliberately omitted here: it measures the controller↔worker
    // path, which is only meaningful when measured from the controller side.
    let mut results = rch_telemetry::speedscore::BenchmarkResults::new()
        .with_cpu(cpu.clone())
        .with_memory(memory.clone())
        .with_disk(disk.clone());
    if let Some(ref c) = compilation {
        results = results.with_compilation(c.clone());
    }

    // Score the same complete evidence that the daemon receives. A report
    // without any measurements is a failed benchmark, not a zero-speed worker.
    let report = rch_telemetry::benchmarks::report::BenchmarkReport::from_results(&results);
    let score = report
        .recalculate()
        .context("No usable worker benchmark evidence")?;
    let elapsed = start.elapsed();
    let cores = std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);

    // serde_json maps NaN/Infinity to `null`, and rchd parses the score with
    // `json.get("score").and_then(Value::as_f64)`. A single non-finite value
    // would therefore emit `"score": null`, the daemon would fail to parse it,
    // and the worker would silently fall back into the "never benchmarked"
    // re-queue loop. A NaN is reachable if any benchmark divides 0/0, so clamp
    // every float we emit.
    fn finite(v: f64) -> f64 {
        if v.is_finite() { v } else { 0.0 }
    }
    fn round1(v: f64) -> f64 {
        (finite(v) * 10.0).round() / 10.0
    }

    match format {
        OutputFormat::Json => {
            // `score` stays a top-level f64 for backward compatibility: rchd's
            // `execute_benchmark_on_worker` parses exactly that field.
            let payload = serde_json::json!({
                "benchmark_report": report,
                "score": round1(score.total),
                "elapsed_secs": (elapsed.as_secs_f64() * 100.0).round() / 100.0,
                "cores": cores,
                "components": {
                    "cpu": finite(score.cpu_score),
                    "memory": finite(score.memory_score),
                    "disk": finite(score.disk_score),
                    "network": finite(score.network_score),
                    "compilation": finite(score.compilation_score),
                },
                "raw": {
                    "cpu_ops_per_second": finite(cpu.ops_per_second),
                    "memory_seq_bandwidth_gbps": finite(memory.seq_bandwidth_gbps),
                    "memory_random_latency_ns": finite(memory.random_latency_ns),
                    "disk_seq_read_mbps": finite(disk.seq_read_mbps),
                    "disk_seq_write_mbps": finite(disk.seq_write_mbps),
                    "disk_random_read_iops": finite(disk.random_read_iops),
                    "compilation_release_build_ms": compilation.as_ref().map(|c| c.release_build_ms),
                },
            });
            println!("{payload}");
        }
        OutputFormat::Pretty => {
            println!("Benchmark completed in {:.2}s", elapsed.as_secs_f64());
            // Keep `Score: <float>` alone on its line and nothing else on it.
            // rchd's `parse_benchmark_score` fallback does
            // `strip_prefix("score:").trim().parse::<f64>()`, so appending the
            // rating here (e.g. "Score: 75.6 (excellent)") would make that
            // fallback fail to parse. Rating goes on its own line.
            println!("Score: {:.1}", finite(score.total));
            println!("Rating: {}", score.rating());
            println!("  cores       : {cores}");
            println!("  cpu         : {:.1}", finite(score.cpu_score));
            println!("  memory      : {:.1}", finite(score.memory_score));
            println!("  disk        : {:.1}", finite(score.disk_score));
            println!("  compilation : {:.1}", finite(score.compilation_score));
        }
    }

    Ok(())
}

// `benchmark_failure_summary` / `truncate_for_error` lived here to summarize raw
// stdout/stderr from the hand-rolled `cargo build` the old benchmark shelled out
// to. The benchmark now runs the typed `rch-telemetry` suite, which reports
// structured errors, so both helpers (and their tests) were removed with the
// code path they served.

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    #[test]
    fn only_std_print_failures_on_a_closed_pipe_count_as_a_lost_reader() {
        let lost = String::from("failed printing to stdout: Broken pipe (os error 32)");
        assert!(is_lost_reader_panic(&lost));
        let lost_stderr = "failed printing to stderr: Broken pipe (os error 32)";
        assert!(is_lost_reader_panic(&lost_stderr));
        for other in [
            "failed printing to stdout: No space left on device (os error 28)",
            "called `Option::unwrap()` on a `None` value",
            "Broken pipe (os error 32)",
        ] {
            assert!(!is_lost_reader_panic(&other.to_string()), "{other}");
        }
        assert!(!is_lost_reader_panic(&42_u32));
    }

    fn approx_eq(lhs: f64, rhs: f64) -> bool {
        (lhs - rhs).abs() < 1e-9
    }

    #[test]
    fn test_resolve_tool_binary_prefers_path_hit_with_provenance() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let tool = dir.path().join("selftest-tool");
        std::fs::write(&tool, b"#!/bin/sh\n").expect("write tool");
        let path_var =
            std::env::join_paths(std::iter::once(dir.path().to_path_buf())).expect("join paths");
        let resolved = resolve_tool_binary_in(
            Some(&path_var),
            Some("/nonexistent-home".as_ref()),
            "selftest-tool",
        )
        .expect("tool should resolve from PATH");
        assert!(
            resolved.from_path_lookup,
            "PATH hit must be reported as such"
        );
        assert_eq!(resolved.path, tool);
    }

    #[test]
    fn test_resolve_tool_binary_falls_back_to_home_cargo_bin() {
        let _guard = test_guard!();
        let home = tempfile::tempdir().expect("tempdir");
        let cargo_bin = home.path().join(".cargo/bin");
        std::fs::create_dir_all(&cargo_bin).expect("mkdir cargo bin");
        let tool = cargo_bin.join("selftest-fallback-tool");
        std::fs::write(&tool, b"#!/bin/sh\n").expect("write tool");
        let resolved = resolve_tool_binary_in(
            Some("/definitely/not/a/tool/dir".as_ref()),
            Some(home.path().as_os_str()),
            "selftest-fallback-tool",
        )
        .expect("tool should resolve from ~/.cargo/bin fallback");
        assert!(
            !resolved.from_path_lookup,
            "fallback hit must not claim PATH provenance"
        );
        assert_eq!(resolved.path, tool);
    }

    #[test]
    fn test_resolve_tool_binary_absent_everywhere_is_none() {
        let _guard = test_guard!();
        // A name no plausible machine ships in /root/.cargo/bin or
        // /usr/local/bin; the resolver must answer None rather than inventing
        // a candidate.
        let resolved = resolve_tool_binary_in(
            Some("/definitely/not/a/tool/dir".as_ref()),
            Some("/definitely/not/a/home".as_ref()),
            "rch-wkr-resolver-absent-selftest-7f3a9c",
        );
        assert!(resolved.is_none(), "unexpected resolution: {resolved:?}");
    }

    /// Windows workers reported `npm: unknown` because npm has no `.exe` at
    /// all -- the installer only ships `npm.cmd`, which a bare/`.exe` search
    /// never matches.
    #[test]
    fn test_tool_name_candidates_cover_platform_shims() {
        let names = tool_name_candidates("npm");
        assert_eq!(names[0], "npm", "bare name stays the first candidate");
        if cfg!(target_os = "windows") {
            assert!(
                names.iter().any(|n| n == "npm.exe"),
                "windows must try the exe suffix: {names:?}"
            );
            assert!(
                names.iter().any(|n| n == "npm.cmd"),
                "windows must try the npm batch shim: {names:?}"
            );
        } else {
            assert_eq!(names, vec!["npm".to_string()], "posix has one name");
        }
    }

    /// Regression for bd-jdcxd: Windows ships `rustup.exe`, so a bare-name
    /// lookup found nothing and the whole rustup inventory silently vanished
    /// (the dispatcher then reported every component as missing).
    #[test]
    fn test_resolve_tool_binary_accepts_platform_exe_suffix() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let tool = dir
            .path()
            .join(format!("selftest-suffixed{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&tool, b"#!/bin/sh\n").expect("write tool");
        let path_var =
            std::env::join_paths(std::iter::once(dir.path().to_path_buf())).expect("join paths");
        let resolved = resolve_tool_binary_in(
            Some(&path_var),
            Some("/nonexistent-home".as_ref()),
            "selftest-suffixed",
        )
        .expect("tool should resolve with the platform executable suffix");
        assert!(resolved.from_path_lookup);
        assert_eq!(resolved.path, tool);
    }

    #[cfg(windows)]
    #[test]
    fn test_resolve_tool_binary_bare_name_still_wins_on_windows() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let bare = dir.path().join("selftest-both");
        let exe = dir.path().join("selftest-both.exe");
        std::fs::write(&bare, b"").expect("write bare");
        std::fs::write(&exe, b"").expect("write exe");
        let path_var =
            std::env::join_paths(std::iter::once(dir.path().to_path_buf())).expect("join paths");
        let resolved = resolve_tool_binary_in(Some(&path_var), None, "selftest-both")
            .expect("tool should resolve");
        assert_eq!(
            resolved.path, bare,
            "bare name is checked before the .exe form"
        );
    }

    /// The worst-disk pick is by free RATIO: a nearly-empty half-of-RAM
    /// tmpfs /tmp must not shadow a filling data disk (fleet-wide false
    /// warnings), while a truly full /tmp must still win (bd-lvbax).
    #[test]
    fn test_fuller_disk_sample_prefers_lower_free_ratio() {
        let _guard = test_guard!();
        // omarchy-shaped: root 151G/237G free (64%) vs /tmp tmpfs 15.9G/16G
        // free (99%). The root disk is the meaningful sample.
        let root = (151.0, 237.0);
        let tmpfs = (15.9, 16.0);
        assert_eq!(fuller_disk_sample(root, tmpfs), root);
        assert_eq!(fuller_disk_sample(tmpfs, root), root);

        // bd-lvbax-shaped: /tmp tmpfs 100% full while root is healthy — the
        // full tmpfs must win so pressure goes critical.
        let full_tmpfs = (0.0, 3.8);
        assert_eq!(fuller_disk_sample(root, full_tmpfs), full_tmpfs);

        // hz1-shaped: root at 91% used (8.9% free) vs /tmp at 69% free — the
        // real disk must not be hidden by the roomier tmpfs.
        let tight_root = (20.0, 225.0);
        let roomy_tmpfs = (11.0, 16.0);
        assert_eq!(fuller_disk_sample(roomy_tmpfs, tight_root), tight_root);
    }

    #[test]
    #[cfg(unix)]
    fn staging_probe_keeps_exact_root_and_never_falls_back_above_a_failed_link() {
        let fixture = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(fixture.path()).unwrap();
        let requested = base.join("new $HOME's staging").join("rch");
        assert_eq!(staging_probe_directory(&requested), Some(base.clone()));
        let (probe, _) = probe_staging_disk(requested.to_str().unwrap());
        assert_eq!(probe.root, requested.to_str().unwrap());
        assert!(probe.measured_gb().is_some(), "{probe:?}");
        assert!(
            !requested.exists(),
            "capacity probes must not create directories"
        );

        let file = base.join("regular-file");
        std::fs::write(&file, b"owned fixture").unwrap();
        assert!(staging_probe_directory(&file.join("child")).is_none());
        for (name, target) in [("dangling", base.join("absent")), ("file-link", file)] {
            let link = base.join(name);
            std::os::unix::fs::symlink(target, &link).unwrap();
            let (probe, mount) = probe_staging_disk(link.join("rch").to_str().unwrap());
            assert!(mount.is_none());
            assert!(probe.measured_gb().is_none(), "{probe:?}");
        }
        let live = base.join("live-link");
        std::os::unix::fs::symlink(&base, &live).unwrap();
        let requested = live.join("future").join("rch");
        assert_eq!(staging_probe_directory(&requested), Some(base));
        let (probe, _) = probe_staging_disk(requested.to_str().unwrap());
        assert_eq!(probe.root, requested.to_str().unwrap());
        assert!(probe.measured_gb().is_some(), "{probe:?}");
    }

    #[test]
    #[cfg(unix)]
    fn staging_probe_requires_write_and_search_on_the_actual_creation_directory() {
        use std::os::unix::fs::PermissionsExt;

        // A privileged account can create entries despite the mode bits.
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().join("volume");
        std::fs::create_dir(&parent).unwrap();
        let alias = fixture.path().join("volume-link");
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        let future = parent.join("future/rch");
        let linked = alias.join("future/rch");
        for mode in [0o500, 0o600] {
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
            for path in [&parent, &future, &alias, &linked] {
                let root = path.to_str().unwrap();
                let (probe, mount) = probe_staging_disk(root);
                assert_eq!(probe.root, root);
                assert!(probe.measured_gb().is_none(), "{root} mode {mode:o}");
                assert!(mount.is_none(), "{root} mode {mode:o}");
            }
        }
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        for path in [&parent, &future, &alias, &linked] {
            let (probe, _) = probe_staging_disk(path.to_str().unwrap());
            assert!(probe.measured_gb().is_some(), "{probe:?}");
        }
        assert!(!future.exists(), "probing created a staging directory");
    }

    #[test]
    #[cfg(unix)]
    fn capabilities_cli_accepts_only_literal_staging_roots() {
        let cli = Cli::try_parse_from([
            "rch-wkr",
            "capabilities",
            "--staging-root",
            "/Volumes/Build Disk/rch///",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Capabilities { staging_root: Some(root), .. }
                if root == "/Volumes/Build Disk/rch"
        ));
        for root in ["/", "/tmp", "~/rch", "relative/rch", "/data/../rch"] {
            assert!(
                Cli::try_parse_from(["rch-wkr", "capabilities", "--staging-root", root]).is_err()
            );
        }
        let cli = Cli::try_parse_from(["rch-wkr", "capabilities"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Capabilities {
                staging_root: None,
                tool_probe: None
            }
        ));
    }

    #[test]
    fn test_disk_samples_keep_a_small_tmpfs_out_of_build_capacity() {
        // GH #78 devbox: 16 GB tmpfs /tmp at 89.7% free, 1.9 TB root at 93%.
        let tmpfs = (13.9, 15.5);
        let root = (1767.0, 1900.0);
        let samples = summarize_disk_samples(&[Some(root), Some(root)], Some(tmpfs));
        assert_eq!(samples.tightest, Some(tmpfs), "pressure still sees /tmp");
        assert_eq!(samples.build, Some(root), "capacity sees the build disk");
        assert_eq!(samples.tmp, Some(tmpfs));

        // The build sample is the fuller of canonical root and alias.
        let alias = (50.0, 1000.0);
        let samples = summarize_disk_samples(&[Some(root), Some(alias)], Some(tmpfs));
        assert_eq!(samples.build, Some(alias));
        assert_eq!(samples.tightest, Some(alias));
        assert_eq!(samples.tmp, Some(tmpfs));

        // Missing roots leave no build sample; /tmp alone is still reported
        // for pressure.
        let samples = summarize_disk_samples(&[None, None], Some(tmpfs));
        assert_eq!(samples.build, None);
        assert_eq!(samples.tightest, Some(tmpfs));
        assert_eq!(samples.tmp, Some(tmpfs));

        let samples = summarize_disk_samples(&[None, None], None);
        assert_eq!(
            samples,
            DiskSamples {
                tightest: None,
                build: None,
                tmp: None,
            }
        );
    }

    #[test]
    fn test_disk_samples_retain_tmp_below_absolute_floor_despite_higher_free_ratio() {
        // The build disk is only 35% free, but has ample capacity. The small
        // tmpfs is 50% free while below the 2 GB safety floor. Choosing just
        // the lowest ratio silently discards the mount that must refuse work.
        let root = (136.0, 387.0);
        let tmpfs = (1.0, 2.0);
        let samples = summarize_disk_samples(&[Some(root), Some(root)], Some(tmpfs));
        assert_eq!(samples.tightest, Some(root));
        assert_eq!(samples.build, Some(root));
        assert_eq!(samples.tmp, Some(tmpfs));
    }

    #[test]
    fn test_fuller_disk_sample_zero_total_never_beats_real_reading() {
        let _guard = test_guard!();
        let real = (5.0, 100.0);
        let degenerate = (0.0, 0.0);
        assert_eq!(fuller_disk_sample(real, degenerate), real);
        assert_eq!(fuller_disk_sample(degenerate, real), real);
        // Ties keep the incumbent.
        let a = (10.0, 100.0);
        let b = (20.0, 200.0);
        assert_eq!(fuller_disk_sample(a, b), a);
    }

    #[test]
    fn test_cli_parses_health() {
        let _guard = test_guard!();
        println!("TEST START: test_cli_parses_health");
        let cli = Cli::try_parse_from(["rch-wkr", "health"]).expect("cli parse should succeed");
        assert!(!cli.verbose);
        assert!(matches!(cli.command, Commands::Health));
        println!("TEST PASS: test_cli_parses_health");
    }

    #[test]
    fn test_cli_parses_execute_with_toolchain() -> Result<()> {
        let _guard = test_guard!();
        println!("TEST START: test_cli_parses_execute_with_toolchain");
        let cli = Cli::try_parse_from([
            "rch-wkr",
            "--verbose",
            "execute",
            "--workdir",
            "/tmp",
            "--command",
            "echo hello",
            "--toolchain",
            "nightly",
        ])
        .expect("cli parse should succeed");

        assert!(cli.verbose);
        let Commands::Execute {
            workdir,
            command,
            toolchain,
            ..
        } = cli.command
        else {
            anyhow::bail!("expected execute command");
        };
        assert_eq!(workdir, "/tmp");
        assert_eq!(command, "echo hello");
        assert_eq!(toolchain.as_deref(), Some("nightly"));
        println!("TEST PASS: test_cli_parses_execute_with_toolchain");
        Ok(())
    }

    #[test]
    fn test_cli_disk_budget_flags_are_paired_and_allow_zero_floor() {
        let base = [
            "rch-wkr",
            "execute",
            "--workdir",
            "/tmp",
            "--command",
            "cargo check",
        ];
        for invalid in [
            vec!["--disk-budget-bytes", "8388608"],
            vec!["--disk-min-free-bytes", "1048576"],
            vec!["--disk-budget-bytes", "0", "--disk-min-free-bytes", "0"],
            vec![
                "--disk-budget-bytes",
                "8388608",
                "--disk-min-free-bytes",
                "-1",
            ],
        ] {
            assert!(Cli::try_parse_from(base.into_iter().chain(invalid)).is_err());
        }
        let parsed = Cli::try_parse_from(base.into_iter().chain([
            "--disk-budget-bytes",
            "8388608",
            "--disk-min-free-bytes",
            "0",
        ]))
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Execute {
                disk_budget_bytes: Some(8388608),
                disk_min_free_bytes: Some(0),
                ..
            }
        ));
    }

    #[test]
    fn test_cli_parses_cleanup_default_age() -> Result<()> {
        let _guard = test_guard!();
        println!("TEST START: test_cli_parses_cleanup_default_age");
        assert!(Cli::try_parse_from(["rch-wkr", "cleanup"]).is_err());
        let target = "/work/project/.rch-target-w-pool-abc";
        let cli = Cli::try_parse_from(["rch-wkr", "cleanup", target])?;
        let Commands::Cleanup {
            max_age_hours,
            paths,
        } = cli.command
        else {
            anyhow::bail!("expected cleanup command");
        };
        assert_eq!(max_age_hours, 168);
        assert_eq!(paths, [target]);
        println!("TEST PASS: test_cli_parses_cleanup_default_age");
        Ok(())
    }

    #[test]
    fn test_parse_rustc_version_stdout_extracts_semver() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_rustc_version_stdout_extracts_semver");
        let parsed = parse_rustc_version_stdout("rustc 1.87.0-nightly (abc 2026-01-01)\n");
        assert_eq!(parsed.as_deref(), Some("1.87.0-nightly"));
        println!("TEST PASS: test_parse_rustc_version_stdout_extracts_semver");
    }

    #[test]
    fn test_parse_rustup_component_inventory_normalizes_only_the_exact_host_suffix() {
        let _guard = test_guard!();
        let toolchains = parse_rustup_toolchains(
            "stable-x86_64-unknown-linux-gnu\nnightly-2026-07-05-x86_64-unknown-linux-gnu (default)\n",
        );
        assert_eq!(
            toolchains,
            vec![
                "nightly-2026-07-05-x86_64-unknown-linux-gnu",
                "stable-x86_64-unknown-linux-gnu"
            ]
        );
        assert_eq!(
            parse_rustc_host("rustc 1.99.0-nightly\nhost: x86_64-unknown-linux-gnu\n").as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );

        let components = parse_rustup_components(
            "nightly-2026-07-05-x86_64-unknown-linux-gnu",
            Some("x86_64-unknown-linux-gnu"),
            "cargo-x86_64-unknown-linux-gnu\nclippy-x86_64-unknown-linux-gnu\nclippy-preview\nrust-src\nrustfmt-x86_64-unknown-linux-gnu\n",
        );
        assert!(components.iter().any(|fact| fact.ends_with(":clippy")));
        assert!(components.iter().any(|fact| fact.ends_with(":rustfmt")));
        assert!(components.iter().any(|fact| fact.ends_with(":rust-src")));
        assert!(
            components
                .iter()
                .any(|fact| fact.ends_with(":clippy-preview"))
        );
        assert!(
            !components
                .iter()
                .any(|fact| fact.ends_with(":clippy-x86_64-unknown-linux-gnu"))
        );
    }

    #[test]
    fn test_parse_node_version_stdout_strips_v_prefix() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_node_version_stdout_strips_v_prefix");
        let parsed = parse_node_version_stdout("v20.10.0\n");
        assert_eq!(parsed.as_deref(), Some("20.10.0"));
        println!("TEST PASS: test_parse_node_version_stdout_strips_v_prefix");
    }

    #[test]
    fn test_parse_proc_loadavg_parses_first_three_numbers() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_proc_loadavg_parses_first_three_numbers");
        let parsed = parse_proc_loadavg("0.11 0.22 0.33 1/234 5678\n");
        let (l1, l5, l15) = parsed.expect("should parse");
        assert!(approx_eq(l1, 0.11));
        assert!(approx_eq(l5, 0.22));
        assert!(approx_eq(l15, 0.33));
        println!("TEST PASS: test_parse_proc_loadavg_parses_first_three_numbers");
    }

    #[test]
    fn test_parse_uptime_loadavg_parses_comma_format() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_uptime_loadavg_parses_comma_format");
        let sample = " 10:30:00 up 1 day,  2 users,  load average: 0.30, 0.20, 0.10\n";
        let (l1, l5, l15) = parse_uptime_loadavg(sample).expect("should parse");
        assert!(approx_eq(l1, 0.30));
        assert!(approx_eq(l5, 0.20));
        assert!(approx_eq(l15, 0.10));
        println!("TEST PASS: test_parse_uptime_loadavg_parses_comma_format");
    }

    #[test]
    fn test_parse_uptime_loadavg_parses_space_format() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_uptime_loadavg_parses_space_format");
        let sample = " 10:30:00 up 1 day,  2 users,  load averages: 2.05 1.90 1.50\n";
        let (l1, l5, l15) = parse_uptime_loadavg(sample).expect("should parse");
        assert!(approx_eq(l1, 2.05));
        assert!(approx_eq(l5, 1.90));
        assert!(approx_eq(l15, 1.50));
        println!("TEST PASS: test_parse_uptime_loadavg_parses_space_format");
    }

    #[test]
    fn test_parse_df_posix_kb_parses_total_and_available() {
        let _guard = test_guard!();
        println!("TEST START: test_parse_df_posix_kb_parses_total_and_available");
        let sample = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1048576 524288 524288 50% /tmp\n";
        let reading = parse_df_kb(sample, false).expect("should parse");
        assert_eq!(reading.space, (0.5, 1.0));
        let mount = reading.mount.unwrap();
        assert_eq!(mount.mount_point, "/tmp");
        assert_eq!(mount.fs_type, None);
        println!("TEST PASS: test_parse_df_posix_kb_parses_total_and_available");
    }

    #[test]
    fn disk_mount_probe_preserves_paths_and_refuses_ambiguous_labels() {
        let header = "Type 1K-blocks Used Avail Use% Mounted on";
        let parse = |path| {
            let row = format!("{header}\ntmpfs 2097152 1048576 1048576 50% {path}\n");
            parse_df_kb(&row, true).unwrap()
        };
        let reading = parse("/tmp/work  space");
        assert_eq!(reading.space, (1.0, 2.0));
        let mount = reading.mount.unwrap();
        assert_eq!(mount.mount_point, "/tmp/work  space");
        assert_eq!(mount.fs_type.as_deref(), Some("tmpfs"));
        for path in [
            "",
            "relative",
            "/tmp\nother",
            "/tmp\u{1b}[0m",
            "/bad/../path",
        ] {
            let reading = parse(path);
            assert_eq!(reading.space, (1.0, 2.0));
            assert!(reading.mount.is_none(), "{path:?}");
        }
        assert!(parse_df_kb("header\ntmpfs bad 1 2 50% /tmp", true).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disk_mount_probe_reads_real_filesystems() {
        let root = std::path::Path::new("/");
        let (samples, mounts, _) = probe_disk_space(root, root);
        assert!(samples.tmp.is_some() && samples.build.is_some());
        assert_eq!(mounts.projects.unwrap().mount_point, "/");
        let tmp = mounts.tmp.unwrap();
        let resolved = std::path::Path::new("/tmp").canonicalize().unwrap();
        assert!(resolved.starts_with(&tmp.mount_point));
    }

    /// hz2 on 2026-12-26: 3.1 GiB free for `df`, none for the user (bd-tq80u).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_temp_folder_at_the_users_limit_reports_no_free_space() {
        use rustix::io::Errno;

        let read = |kind: &str| {
            let row = format!(
                "Type 1K-blocks Used Avail Use% Mounted on\n{kind} 16039144 12831312 3207832 80% /tmp\n"
            );
            parse_df_kb(&row, true).unwrap()
        };
        let shown = read("tmpfs").space;
        for refusal in [Errno::DQUOT, Errno::NOSPC] {
            let (reading, warning) = withhold_refused_room(read("tmpfs"), || Err(refusal));
            assert_eq!(reading.space, (0.0, shown.1), "{refusal:?}");
            assert_eq!(reading.mount.unwrap().mount_point, "/tmp");
            assert!(warning.unwrap().contains("df shows 3.1 GB free"));
        }
        // A worker with room, and one where the check itself does not work.
        for answer in [Ok(()), Err(Errno::OPNOTSUPP), Err(Errno::ACCESS)] {
            let (reading, warning) = withhold_refused_room(read("tmpfs"), || answer);
            assert_eq!((reading.space, warning), (shown, None), "{answer:?}");
        }
        // A drive is never asked: the reservation could wait for it.
        let (reading, warning) = withhold_refused_room(read("ext4"), || panic!("asked a drive"));
        assert_eq!((reading.space, warning), (shown, None));
    }

    /// hz3 on 2026-12-29: 6.4 GiB free for `df`, none for the user (bd-tq80u).
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_memory_at_the_users_limit_is_named_in_a_warning() {
        use rustix::io::Errno;

        let read = |kind: &str| {
            let row = format!(
                "Type 1K-blocks Used Avail Use% Mounted on\n{kind} 33554432 26849280 6705152 81% /dev/shm\n"
            );
            parse_df_kb(&row, true).unwrap()
        };
        for (refusal, reason) in [
            (Errno::DQUOT, "limit there is used up"),
            (Errno::NOSPC, "no room left"),
        ] {
            let warning = shared_memory_warning(&read("tmpfs"), || Err(refusal)).unwrap();
            for part in ["/dev/shm", reason, "df shows 6.4 GB free"] {
                assert!(warning.contains(part), "{part:?} is not in {warning:?}");
            }
            // Only a full /tmp keeps builds away; this must not say so.
            assert!(!warning.contains("stay away"), "{warning:?}");
        }
        for answer in [Ok(()), Err(Errno::OPNOTSUPP), Err(Errno::ACCESS)] {
            assert_eq!(shared_memory_warning(&read("tmpfs"), || answer), None);
        }
        let asked = || panic!("asked a drive");
        assert_eq!(shared_memory_warning(&read("ext4"), asked), None);
    }

    /// The kernel refuses at once what is larger than the whole memory disk.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_memory_disk_refuses_a_reservation_larger_than_itself() {
        let folder = std::path::Path::new("/dev/shm");
        let Some(reading) = probe_disk_space_for(folder) else {
            println!("SKIP: no /dev/shm here");
            return;
        };
        let size = rustix::fs::statvfs(folder).unwrap();
        let bytes = size.f_blocks * size.f_frsize;
        let kind = reading.mount.as_ref().and_then(|m| m.fs_type.clone());
        if kind.as_deref() != Some("tmpfs") || bytes == 0 {
            println!("SKIP: /dev/shm is no memory disk with a size");
            return;
        }
        let (reading, warning) =
            withhold_refused_room(reading, || reserve_unnamed(folder, bytes + size.f_frsize));
        assert_eq!(reading.space.0, 0.0);
        assert!(warning.unwrap().contains("no room left"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_drives_are_the_physical_drives_below_a_volume() {
        use std::collections::BTreeSet;

        // The layout of ts1 (LVM on a partition), plus a RAID with LVM on top.
        let sysfs = tempfile::tempdir().unwrap();
        let root = sysfs.path().canonicalize().unwrap();
        let drive = |name: &str, partition: Option<&str>| {
            std::fs::create_dir_all(root.join(name).join("slaves")).unwrap();
            std::fs::create_dir(root.join(name).join("device")).unwrap();
            if let Some(partition) = partition {
                let partition = root.join(name).join(partition);
                std::fs::create_dir(&partition).unwrap();
                std::fs::write(partition.join("partition"), "3\n").unwrap();
            }
        };
        let volume = |name: &str, members: &[&str]| {
            let slaves = root.join(name).join("slaves");
            std::fs::create_dir_all(&slaves).unwrap();
            for member in members {
                let link = slaves.join(member.rsplit('/').next().unwrap());
                std::os::unix::fs::symlink(root.join(member), link).unwrap();
            }
        };
        drive("nvme0n1", Some("nvme0n1p3"));
        volume("dm-0", &["nvme0n1/nvme0n1p3"]);
        drive("sda", Some("sda1"));
        drive("sdb", None);
        volume("md0", &["sda/sda1", "sdb"]);
        volume("dm-1", &["md0"]);
        volume("dm-2", &["sdb", "gone"]);
        volume("zram0", &[]);

        let below = |device: &str| {
            let mut drives = BTreeSet::new();
            add_drives_below(&root.join(device), &mut drives)
                .map(|()| drives.into_iter().collect::<Vec<_>>().join(" "))
        };
        assert_eq!(below("dm-0").as_deref(), Some("nvme0n1"));
        assert_eq!(below("nvme0n1/nvme0n1p3").as_deref(), Some("nvme0n1"));
        assert_eq!(below("dm-1").as_deref(), Some("sda sdb"));
        assert_eq!(below("sdb").as_deref(), Some("sdb"));
        assert_eq!(below("dm-2"), None, "a member that cannot be read");
        assert_eq!(below("zram0"), None, "neither hardware nor members");
        assert_eq!(below("0:47"), None, "no block device, as on ZFS");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn telemetry_reports_the_drives_below_the_real_build_folders() {
        // Hosts on ZFS, Btrfs or without project roots have nothing to name.
        let Some(drives) = build_drives() else {
            return;
        };
        assert!(!drives.is_empty());
        let telemetry =
            rch_telemetry::collect::collect_telemetry(0, true, false, "test".into()).unwrap();
        let split = telemetry.disk.unwrap().split_drives(&drives, |_| true);
        assert!(split.is_some(), "{drives:?} are not all in /proc/diskstats");
    }

    fn make_temp_topology_paths(
        test_name: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let unique = format!(
            "rch-wkr-topology-{}-{}-{}",
            test_name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time should be after unix epoch")
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        let canonical = base.join("data/projects");
        let alias = base.join("dp");
        std::fs::create_dir_all(&canonical).expect("create canonical root");
        (base, canonical, alias)
    }

    #[test]
    fn test_path_with_home_bun_bin_prepends_standard_bun_install_dir() {
        let _guard = test_guard!();
        let path = path_with_home_bun_bin(
            Some(std::ffi::OsString::from("/home/tester")),
            Some(std::ffi::OsString::from("/usr/bin:/bin")),
        )
        .expect("path should be built");

        let paths: Vec<std::path::PathBuf> = std::env::split_paths(&path).collect();
        assert_eq!(paths[0], std::path::PathBuf::from("/home/tester/.bun/bin"));
        assert!(paths.contains(&std::path::PathBuf::from("/usr/bin")));
        assert!(paths.contains(&std::path::PathBuf::from("/bin")));
    }

    #[test]
    fn test_path_with_home_bun_bin_ignores_empty_home() {
        let _guard = test_guard!();
        assert!(path_with_home_bun_bin(Some(std::ffi::OsString::new()), None).is_none());
        assert!(path_with_home_bun_bin(None, None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_healthy_symlink() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("healthy");
        std::os::unix::fs::symlink(&canonical, &alias).expect("create alias symlink");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(ok);
        assert!(issue.is_none());

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_missing_alias() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("missing-alias");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(!ok);
        assert_eq!(issue.as_deref(), Some("alias_missing"));

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_missing_canonical_root() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("missing-canonical");
        std::fs::remove_dir_all(&canonical).expect("remove canonical root");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(!ok);
        assert_eq!(issue.as_deref(), Some("canonical_missing"));

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[test]
    fn test_resolve_topology_roots_from_env_uses_overrides() {
        let _guard = test_guard!();
        let canonical_override = std::ffi::OsString::from("/worker/projects");
        let alias_override = std::ffi::OsString::from("/worker/dp");

        let (canonical, alias) = resolve_topology_roots_from_env(
            Some(canonical_override.clone()),
            Some(alias_override.clone()),
        );

        assert_eq!(canonical, std::path::PathBuf::from(canonical_override));
        assert_eq!(alias, std::path::PathBuf::from(alias_override));
    }

    #[test]
    fn test_resolve_topology_roots_from_env_falls_back_for_empty_values() {
        let _guard = test_guard!();
        let (canonical, alias) =
            resolve_topology_roots_from_env(None, Some(std::ffi::OsString::new()));

        assert_eq!(
            canonical,
            std::path::PathBuf::from(DEFAULT_CANONICAL_PROJECT_ROOT)
        );
        assert_eq!(alias, std::path::PathBuf::from(DEFAULT_ALIAS_PROJECT_ROOT));
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_canonical_not_directory() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("canonical-not-directory");
        std::fs::remove_dir_all(&canonical).expect("remove canonical directory");
        std::fs::write(&canonical, "not-a-directory").expect("create canonical file");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(!ok);
        assert_eq!(issue.as_deref(), Some("canonical_not_directory"));

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_conflicting_real_alias() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("alias-not-symlink");
        std::fs::create_dir_all(&alias).expect("create alias directory");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(!ok);
        assert!(issue.as_deref().unwrap().starts_with("alias_wrong_target:"));

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_wrong_alias_target() {
        let _guard = test_guard!();
        let (base, canonical, alias) = make_temp_topology_paths("wrong-target");
        let wrong_target = base.join("some/other/path");
        std::fs::create_dir_all(&wrong_target).expect("create wrong target");
        std::os::unix::fs::symlink(&wrong_target, &alias).expect("create alias symlink");

        let (ok, issue) = probe_projects_topology(&canonical, &alias);
        assert!(!ok);
        assert!(
            issue
                .as_deref()
                .unwrap_or_default()
                .starts_with("alias_wrong_target:")
        );

        std::fs::remove_dir_all(&base).expect("cleanup temp topology");
    }

    #[cfg(unix)]
    #[test]
    fn test_probe_projects_topology_accepts_matching_physical_directory_spellings() {
        let temporary = tempfile::tempdir().unwrap();
        let physical = temporary.path().join("physical");
        let canonical = temporary.path().join("canonical");
        let alias = temporary.path().join("alias");
        std::fs::create_dir(&physical).unwrap();
        std::os::unix::fs::symlink(&physical, &canonical).unwrap();
        std::os::unix::fs::symlink(&physical, &alias).unwrap();
        for (canonical, alias) in [
            (&canonical, &alias),
            (&canonical, &physical),
            (&physical, &physical),
        ] {
            assert_eq!(probe_projects_topology(canonical, alias), (true, None));
        }
        assert_eq!(std::fs::read_link(&canonical).unwrap(), physical);
        assert_eq!(std::fs::read_link(&alias).unwrap(), physical);
    }

    #[tokio::test]
    async fn declared_tool_probes_are_judged_by_exit_status() {
        let _guard = test_guard!();
        let deadline = || tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        // No declarations => nothing probed, nothing reported. A worker whose
        // operator declared no tools must produce the same facts it always did.
        for empty in [None, Some(""), Some("   ")] {
            let results = probe_declared_tools(empty, deadline()).await;
            assert!(results.present.is_empty() && results.absent.is_empty());
            assert!(results.pending.is_empty() && results.warnings.is_empty());
        }

        // Exit status decides, and ONLY exit status: the successful probe here
        // prints nothing useful and the failing one exists but exits nonzero,
        // so neither could be classified by its output.
        let results = probe_declared_tools(
            Some(
                r#"[{"name":"present","command":["true"]},
                {"name":"failing","command":["false"]},
                {"name":"missing","command":["rch-no-such-binary-9f3a"]}]"#,
            ),
            deadline(),
        )
        .await;
        assert_eq!(results.present, ["present"]);
        assert_eq!(results.absent, ["failing", "missing"]);
        assert!(
            results.pending.is_empty() && results.warnings.is_empty(),
            "{results:?}"
        );

        // A malformed declaration is reported, never silently treated as a
        // verified tool.
        let results = probe_declared_tools(
            Some(r#"[{"name":"bad name","command":["true"]}]"#),
            deadline(),
        )
        .await;
        assert!(
            results.present.is_empty() && results.absent.is_empty() && results.pending.is_empty()
        );
        assert_eq!(results.warnings.len(), 1);
        assert!(
            results.warnings[0].contains("ignored tool declaration"),
            "{results:?}"
        );

        // Unparseable JSON degrades to "no verified tools" WITH a warning, so
        // the gate stays closed rather than opening on a broken payload.
        let results = probe_declared_tools(Some("{not json"), deadline()).await;
        assert!(
            results.present.is_empty() && results.absent.is_empty() && results.pending.is_empty()
        );
        assert_eq!(results.warnings.len(), 1);
        assert!(results.warnings[0].contains("not parseable"), "{results:?}");
    }

    #[tokio::test]
    async fn declared_tool_probes_with_expired_deadline_remain_pending() {
        // Even a missing executable is unknown if the batch never started it.
        let results = probe_declared_tools(
            Some(
                r#"[{"name":"available","command":["true"]},
                {"name":"unknown","command":["rch-no-such-binary-9f3a"]}]"#,
            ),
            tokio::time::Instant::now(),
        )
        .await;
        assert!(results.present.is_empty() && results.absent.is_empty());
        assert_eq!(results.pending, ["available", "unknown"]);
        assert_eq!(results.warnings.len(), 2);
        assert!(
            results
                .warnings
                .iter()
                .all(|warning| warning.contains("before spawn"))
        );
    }
}
