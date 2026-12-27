//! Daemon-side worker sweep that reaps *stale* per-job `.rch-target-*` dirs.
//!
//! # Why this exists
//!
//! rch gives every forwarded-`CARGO_TARGET_DIR` build a per-job target dir
//! (`.rch-target-<worker>-job-<id>-…` / `…-pid-…`) placed **directly inside** the
//! synced repo dir, i.e. `<sync-root>/<repo>/.rch-target-*` (e.g.
//! `/data/projects/<repo>/.rch-target-<worker>-job-…`). The orchestrator hook
//! already reaps *abandoned* such dirs — but **only for the single repo currently
//! being built**, and only as a side-effect of an offloaded build. Per-job dirs in
//! any repo that nobody is actively rch-building therefore accumulate forever (we
//! hand-reclaimed ~1.6 TB across the fleet because of exactly this gap).
//!
//! This module closes that gap with a periodic background task inside `rchd`:
//! every `interval_mins` it SSHes to each healthy worker and applies the
//! **identical** idle predicate as the orchestrator reaper — shared via
//! [`rch_common::stale_target_reap`] so the two cannot drift — across **all** repo
//! dirs under the worker's `remote_base` (the repo sync-root, default
//! `/data/projects`).
//!
//! # Safety
//!
//! - Matches only the shared globs `.rch-target-*-job-*` / `.rch-target-*-pid-*`
//!   ([`rch_common::stale_target_reap::REAP_GLOBS`]) at the per-job depth
//!   (`<base>/<repo>/<glob>`). A bare `target`, a source dir, `.git`, `.beads`,
//!   etc. are structurally unreachable by the glob + depth.
//! - A dir is removed only if **neither it nor any descendant** was modified
//!   within the idle window (default 12h). Complete handle and process snapshots
//!   must show no live use, and the durable source registry must have no
//!   overlapping active or pending claim. Quiet outputs awaiting recovery
//!   remain owned even when their original process has exited.
//! - The shared builder reserves each deletion durably under the admission
//!   metadata lock. A killed sweep leaves its reservation intact, preventing a
//!   surviving removal child from racing a newly admitted source writer.
//! - The `remote_base` is validated against
//!   [`rch_common::stale_target_reap::is_safe_reap_base`] before being embedded in
//!   the generated shell (the security boundary).
//! - Workers must have a closed circuit and current background permission.
//!   Confirmed registry pressure also permits recovery on an otherwise excluded
//!   worker; ordinary network failures and administrative exclusions do not.

use crate::config::StaleTargetReapConfig;
use crate::workers::{WorkerPool, WorkerState, ensure_posix_gc_worker, staging_gc_base};
use rch_common::gc_roots::{self, GcRootSet};
use rch_common::stale_target_reap::{self, RetainedSourceSweep, ScratchFolder};
use rch_common::{CommandResult, SshClient, SshOptions, WorkerId};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tokio::time::interval;
use tracing::{debug, info, warn};

/// Metrics emitted by the worker-side reap script.
#[derive(Debug, Clone, Default)]
struct ReapMetrics {
    removed: u64,
    freed_bytes: u64,
}

/// Aggregate stats for one sweep cycle across all workers.
#[derive(Debug, Default, Clone)]
pub struct ReapCycleStats {
    pub workers_checked: u32,
    pub workers_swept: u32,
    pub workers_skipped: u32,
    pub errors: u32,
    pub total_removed: u64,
    pub total_bytes_freed: u64,
}

impl ReapCycleStats {
    fn add(&mut self, other: &Self) {
        self.workers_checked += other.workers_checked;
        self.workers_swept += other.workers_swept;
        self.workers_skipped += other.workers_skipped;
        self.errors += other.errors;
        self.total_removed += other.total_removed;
        self.total_bytes_freed += other.total_bytes_freed;
    }
}

/// How many workers one cycle sweeps at the same time. A sweep mostly waits for
/// its worker, for up to [`sweep_timeout`] per remote step. One at a time, a few
/// slow workers stretched a 20-minute interval to 74 minutes (bd-s4yqk).
const MAX_CONCURRENT_SWEEPS: usize = 8;

/// How long one cycle may remove idle build temp folders on one worker. Some
/// workers have hundreds of them, and the next cycle continues where this one
/// stopped. Well below [`sweep_timeout`], so the worker ends the pass itself.
const SCRATCH_SWEEP_LIMIT: Duration = Duration::from_secs(120);

/// Build the worker-wide sweep script.
///
/// `escaped_base` is the remote repo sync-root rch rsyncs each repo into. rch
/// places per-job target dirs **directly inside** the synced repo dir, so the
/// real on-worker layout is `<base>/<repo>/.rch-target-*-job-*` — i.e. the
/// per-job dir sits one level below `<base>/<repo>` (depth 2 under `<base>`), NOT
/// `<base>/<project_id>/<hash>/.rch-target-*`. This mirrors the orchestrator
/// reaper, which `cd`s into `remote_path()` (= the synced repo dir) and globs
/// `.rch-target-*-job-*` directly. For every repo dir one level under
/// `escaped_base` we iterate the shared per-job globs and apply the shared
/// [`stale_target_reap::reap_loop_body`] predicate, accumulating a removed-count
/// and freed-KB, then print a parseable metrics line.
///
/// # Depth-robust matching
///
/// rch places a per-job target dir directly inside the synced repo dir, but the
/// synced "repo dir" is not always one level under `escaped_base`: a top-level
/// project sits at `<base>/<repo>/.rch-target-*` (depth 2), a canonical multi-repo
/// layout at `<base>/<id>/<hash>/.rch-target-*`, and a **workspace member** even
/// deeper (`<base>/<repo>/crates/<member>/.rch-target-*`). A fixed depth-2 glob
/// (`for proj in "$base"/*; …`) misses the nested per-job dirs. The worker's
/// native `cache-inventory discover` and the older `find` walk both search
/// through depth eight and prune at matching directories so they skip the
/// large artifact trees. The same negotiation serves one or many roots.
///
/// # Metrics survive the loop
///
/// A `find … | while read … done` pipe would run the loop body in a **subshell**
/// in POSIX `sh`, discarding the `removed`/`freed_kb` increments. To keep the
/// counters in the parent shell we redirect discovery output to a temp file and feed
/// the `while read` loop *from the file* (`done < "$tmpf"`) — a redirect-from-file
/// (unlike the right side of a pipe) does not spawn a subshell, so the shared
/// [`stale_target_reap::reap_loop_body`] increments persist and the emitted
/// `RCH_WORKER_REAP_METRICS` line reflects the true removed/freed totals.
///
/// `escaped_base` is canonicalized at runtime with `cd … && pwd -P` (defensive
/// against a symlinked base) before the walk, and MUST already be validated by
/// [`stale_target_reap::is_safe_reap_base`] in the Rust caller; it is embedded
/// inside double quotes. The `find -name` globs are double-quoted so they survive
/// the single-quoted `sh -c '…'` dispatch unchanged.
///
/// `low_disk_permille` adds the shared builder's pressure pass (0 = off). The
/// periodic sweep passes rchd's placement line, so the repo-mirror targets it
/// owns, most of what a zeroed worker can still reclaim, are evicted until the
/// worker is back above it.
#[cfg(test)]
fn build_sweep_command(
    escaped_base: &str,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: u64,
) -> String {
    // Delegates to the shared builder (moved to `rch_common::stale_target_reap`
    // for 6dj11's `rch gc`, which must sweep EXACTLY what this periodic sweep
    // sweeps — one builder so the two can never drift). The legacy
    // `/data/tmp/rch_target_*` pass, the optional long-window pooled pass, the
    // optional byte-cap LRU eviction, the depth guards, and the
    // metrics-survive-the-loop file-redirect shape all live there now; the
    // shape tests below still pin the emitted script.
    stale_target_reap::worker_sweep_command_under_pressure(
        escaped_base,
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        low_disk_permille,
    )
}

/// Convert the configured pooled idle window (hours; 0 = disabled) into the
/// builder's `Option<minutes>`.
fn pooled_idle_minutes_from_hours(pooled_idle_hours: u32) -> Option<u64> {
    (pooled_idle_hours != 0).then(|| u64::from(pooled_idle_hours) * 60)
}

/// Convert the configured byte budget (GiB; 0 = disabled) into the builder's
/// `Option<KiB>`.
fn max_cache_kb_from_gb(max_cache_gb: u32) -> Option<u64> {
    (max_cache_gb != 0).then(|| u64::from(max_cache_gb) * 1024 * 1024)
}

/// Upper bound on one worker's sweep. The default SSH command timeout (300s)
/// is too short for a `du`/`find` walk over hundreds of target dirs on a worker
/// whose disk is saturated by builds (bd-mz7qk), so the sweep gets half the
/// reap interval, clamped to [5min, 30min] so the next cycle never overlaps it.
fn sweep_timeout(interval_mins: u64) -> Duration {
    Duration::from_secs((interval_mins.saturating_mul(30)).clamp(300, 1800))
}

/// Run the sweep at idle CPU and IO priority so a slow scan yields to the
/// builds it shares the disk with. `ionice` is Linux-only; fall back to `nice`.
fn deprioritized(cmd: &str) -> String {
    // The priority tools must not put the sweep back in a `sh -c` argument:
    // recorded-root inventories can exceed an endpoint's exec limit. printf
    // is a shell builtin, so the complete quoted program stays off process
    // argv. The receiving shell parses one complete eval operand before any
    // transaction runs, and the transaction receives the usual null stdin.
    let script = format!("eval {} </dev/null\n", shell_single_quote(cmd));
    format!(
        "set -- nice -n 19; \
         if command -v ionice >/dev/null 2>&1; then set -- \"$@\" ionice -c3; fi; \
         printf '%s' {} | \"$@\" sh -s",
        shell_single_quote(&script),
    )
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn parse_reap_metrics(stdout: &str) -> Option<ReapMetrics> {
    let (removed, freed_kb) = stale_target_reap::parse_worker_reap_metrics(stdout)?;
    Some(ReapMetrics {
        removed,
        freed_bytes: freed_kb.saturating_mul(1024),
    })
}

/// Preserve per-target events even when the worker fails or returns only
/// part of the census. Both target sweep schedulers use this protocol.
pub(crate) fn audit_sweep_result(
    worker_id: &WorkerId,
    result: &CommandResult,
) -> anyhow::Result<()> {
    log_reap_audit(worker_id, &result.stdout);
    if result.success() {
        // A worker can finish discovery and emit zero removals even when
        // every target was ineligible because the census failed.
        let gates = stale_target_reap::parse_gate_availability(&result.stdout);
        anyhow::ensure!(
            gates.both(),
            "incomplete stale-target sweep (open descriptors={}, processes={}). Check the worker process reader and snapshot support with rch gc --dry-run",
            gates.handles,
            gates.processes
        );
        return Ok(());
    }

    let stderr = result.stderr.trim();
    if stderr.is_empty() {
        anyhow::bail!("sweep command exited with code {}", result.exit_code);
    }

    anyhow::bail!(
        "sweep command exited with code {}: {}",
        result.exit_code,
        stderr
    )
}

/// Log every removal, even from a pass that then failed, and say why old copies
/// were kept: one that is always kept would otherwise go unnoticed.
fn audit_retained_source_sweep(
    worker_id: &WorkerId,
    result: &CommandResult,
) -> anyhow::Result<RetainedSourceSweep> {
    log_reap_audit(worker_id, &result.stdout);
    anyhow::ensure!(
        result.success(),
        "retained source sweep exited with code {}: {}",
        result.exit_code,
        result.stderr.trim()
    );
    let sweep = stale_target_reap::parse_retained_source_sweep(&result.stdout)
        .ok_or_else(|| anyhow::anyhow!("retained source sweep did not report its totals"))?;
    for skip in stale_target_reap::parse_gc_skips(&result.stdout) {
        debug!(worker = %worker_id, reason = %skip.reason, path = %skip.path, "Kept retained source copy");
    }
    if sweep.sharing == "failed" {
        warn!(worker = %worker_id, error = %result.stderr.trim(), "Retained source copies could not share their files");
    }
    if sweep.seen > sweep.young
        || sweep.shared > 0
        || !matches!(sweep.stopped.as_str(), "no" | "no-base")
        || !matches!(sweep.sharing.as_str(), "yes" | "no" | "unsupported")
    {
        info!(
            worker = %worker_id,
            removed = sweep.removed,
            freed_mb = sweep.freed_kb / 1024,
            young = sweep.young,
            held = sweep.held,
            claimed = sweep.claimed,
            busy = sweep.busy,
            unknown = sweep.unknown,
            failed = sweep.failed,
            stopped = %sweep.stopped,
            shared = sweep.shared,
            shared_mb = sweep.shared_kb / 1024,
            sharing = %sweep.sharing,
            "Swept retained source copies"
        );
    }
    Ok(sweep)
}

/// Log every removal, even from a pass that then failed, and say what is left.
/// `None` when the worker's `rch-wkr` is too old for this sweep.
fn audit_scratch_sweep(
    worker_id: &WorkerId,
    result: &CommandResult,
) -> anyhow::Result<Option<ReapMetrics>> {
    if stale_target_reap::scratch_sweep_unsupported(result.exit_code, &result.stderr) {
        debug!(worker = %worker_id, "Temp folders not swept: rch-wkr is too old");
        return Ok(None);
    }
    let removals = result
        .stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<ScratchFolder>(line).ok())
        .filter(|folder| folder.removed > 0);
    for folder in removals {
        info!(
            worker = %worker_id,
            removed = folder.removed,
            kb = folder.removed_kb,
            path = %folder.path,
            "Removed idle build temp folders"
        );
    }
    anyhow::ensure!(
        result.success(),
        "temp folder sweep exited with code {}: {}",
        result.exit_code,
        result.stderr.trim()
    );
    let folders =
        stale_target_reap::parse_scratch_report(&result.stdout).map_err(anyhow::Error::msg)?;
    let count = |status: &str| folders.iter().filter(|f| f.status == status).count();
    let (refused, later) = (count("refused"), count("later"));
    if refused > 0 || later > 0 {
        info!(
            worker = %worker_id,
            folders = folders.len(),
            refused,
            later,
            "Some build temp folders were not swept"
        );
    }
    let mounted: Vec<_> = folders.iter().flat_map(|folder| &folder.mounted).collect();
    if !mounted.is_empty() {
        info!(worker = %worker_id, ?mounted, "Kept build temp folders with something mounted in them");
    }
    Ok(Some(ReapMetrics {
        removed: folders.iter().map(|folder| folder.removed).sum(),
        freed_bytes: folders
            .iter()
            .map(|folder| folder.removed_kb.saturating_mul(1024))
            .sum(),
    }))
}

/// Log every released claim, and every old one that has to stay: it keeps
/// builds out of its folder until somebody looks. Returns how many went.
fn audit_claim_release(worker_id: &WorkerId, result: &CommandResult) -> anyhow::Result<usize> {
    let (status, claims) = stale_target_reap::parse_gc_claim_reports(&result.stdout);
    let mut released = 0;
    for claim in &claims {
        if claim.verdict == "released" {
            released += 1;
            info!(
                worker = %worker_id,
                age_minutes = claim.age_minutes,
                path = %claim.path,
                "Released an abandoned removal claim"
            );
        } else if claim.reason != "young" {
            info!(
                worker = %worker_id,
                age_minutes = claim.age_minutes,
                reason = %claim.reason,
                path = %claim.path,
                "Kept an old removal claim"
            );
        }
    }
    anyhow::ensure!(
        result.success(),
        "claim release exited with code {}: {}",
        result.exit_code,
        result.stderr.trim()
    );
    let status =
        status.ok_or_else(|| anyhow::anyhow!("claim release did not report its status"))?;
    // Another dispatcher can hold the registry lock; the next cycle tries again.
    if !matches!(status.as_str(), "ok" | "none" | "busy") {
        warn!(worker = %worker_id, %status, "Old removal claims could not be checked");
    }
    Ok(released)
}

/// Extend a configured root set only after the complete successful worker
/// reply has passed the shared wire and path validation. A failed command's
/// stdout cannot grant supplemental scan scope, even if it contains valid JSON.
fn merge_source_inventory_roots(
    mut roots: GcRootSet,
    result: &CommandResult,
) -> anyhow::Result<GcRootSet> {
    anyhow::ensure!(
        result.success(),
        "source-claim root inventory exited with code {}: {}",
        result.exit_code,
        result.stderr.trim()
    );
    let inventory =
        gc_roots::parse_source_claim_roots_inventory(&result.stdout).map_err(anyhow::Error::msg)?;
    roots
        .extend_source_claim_roots(&inventory)
        .map_err(anyhow::Error::msg)?;
    Ok(roots)
}

/// Call `sweep` once for each worker, with at most `limit` calls at a time, and
/// add up the results. A sweep that panics counts as one error and does not
/// stop the others. Dropping the returned future stops the running sweeps.
async fn sweep_concurrently<W, F, Fut>(workers: Vec<W>, limit: usize, sweep: F) -> ReapCycleStats
where
    F: Fn(W) -> Fut,
    Fut: Future<Output = ReapCycleStats> + Send + 'static,
{
    let mut waiting = workers.into_iter();
    let mut running = JoinSet::new();
    let mut stats = ReapCycleStats::default();
    loop {
        while running.len() < limit.max(1)
            && let Some(worker) = waiting.next()
        {
            running.spawn(sweep(worker));
        }
        match running.join_next().await {
            Some(Ok(worker_stats)) => stats.add(&worker_stats),
            Some(Err(error)) => {
                warn!(%error, "Worker stale-target sweep ended abnormally");
                stats.workers_checked += 1;
                stats.errors += 1;
            }
            None => return stats,
        }
    }
}

/// Periodic worker-side stale-target reaper.
#[derive(Clone)]
pub struct StaleTargetReaper {
    pool: WorkerPool,
    config: StaleTargetReapConfig,
    /// Fallback staging root whose retained source copies expire (bd-psywj).
    /// `None` leaves them alone.
    staging_base: Option<String>,
    ssh_options: SshOptions,
    ssh_pool: Option<Arc<rch_common::SshPool>>,
}

impl StaleTargetReaper {
    pub fn new(pool: WorkerPool, config: StaleTargetReapConfig) -> Self {
        Self {
            pool,
            config,
            staging_base: None,
            ssh_options: SshOptions::default(),
            ssh_pool: None,
        }
    }

    /// Also remove retained source copies past the owner's age limit from each
    /// worker's staging root: its own `remote_base`, or else this one. They
    /// live under the transfer base, which the target scan roots can miss.
    #[must_use]
    pub fn with_staging_base(mut self, base: String) -> Self {
        self.staging_base = Some(base);
        self
    }

    /// Attach a shared SSH connection pool for warm ControlMaster reuse.
    #[must_use]
    pub fn with_ssh_pool(mut self, pool: Option<Arc<rch_common::SshPool>>) -> Self {
        self.ssh_pool = pool;
        self
    }

    /// Run one remote command against a worker, using the shared pool (warm
    /// master reuse) when configured, otherwise a throwaway SSH session.
    async fn run_remote(
        &self,
        config: &rch_common::WorkerConfig,
        command: &str,
    ) -> anyhow::Result<rch_common::CommandResult> {
        let timeout = sweep_timeout(self.config.interval_mins);
        if let Some(pool) = &self.ssh_pool {
            return pool.run_with_timeout(config, command, timeout).await;
        }
        let mut ssh_client = SshClient::new(config.clone(), self.ssh_options.clone());
        ssh_client.connect().await?;
        let result = ssh_client.execute_with_timeout(command, timeout).await;
        let _ = ssh_client.disconnect().await;
        result
    }

    /// Spawn the background sweep loop. Returns the task handle.
    pub fn start(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let reaper = self;
        tokio::spawn(async move {
            if !reaper.config.enabled {
                info!("Worker stale-target reaper disabled");
                return;
            }
            // Validate every configured root before starting the sweep loop.
            if let Err(error) = reaper.scan_bases() {
                warn!(%error, "Worker stale-target reaper disabled: invalid scan roots");
                return;
            }
            info!(
                "Worker stale-target reaper started (interval={}min, idle>{}h, base={})",
                reaper.config.interval_mins,
                reaper
                    .config
                    .idle_hours
                    .max(stale_target_reap::MIN_IDLE_HOURS),
                reaper.config.remote_base
            );
            let mut ticker = interval(Duration::from_secs(reaper.config.interval_mins.max(1) * 60));
            loop {
                ticker.tick().await;
                let stats = reaper.run_cycle().await;
                if stats.total_removed > 0 || stats.errors > 0 {
                    info!(
                        "Worker stale-target reap cycle: checked={}, swept={}, skipped={}, errors={}, removed={} dirs, freed={}MB",
                        stats.workers_checked,
                        stats.workers_swept,
                        stats.workers_skipped,
                        stats.errors,
                        stats.total_removed,
                        stats.total_bytes_freed / (1024 * 1024),
                    );
                } else {
                    debug!("Worker stale-target reap cycle: nothing to reap");
                }
            }
        })
    }

    /// Run one sweep across all workers, several at a time.
    pub async fn run_cycle(&self) -> ReapCycleStats {
        let idle_minutes = stale_target_reap::idle_minutes_from_hours(self.config.idle_hours);
        let workers = self.pool.all_workers().await;
        sweep_concurrently(workers, MAX_CONCURRENT_SWEEPS, |worker_state| {
            let reaper = self.clone();
            async move { reaper.run_worker_cycle(&worker_state, idle_minutes).await }
        })
        .await
    }

    /// One worker's share of a cycle.
    async fn run_worker_cycle(
        &self,
        worker_state: &WorkerState,
        idle_minutes: u64,
    ) -> ReapCycleStats {
        let mut stats = ReapCycleStats {
            workers_checked: 1,
            ..Default::default()
        };
        let worker_id = worker_state.config.read().await.id.clone();

        // A busy worker may still have stale targets in unrelated repos.
        // Each candidate must clear the age, liveness and ownership checks.
        if !self.is_worker_sweepable(worker_state, &worker_id).await {
            stats.workers_skipped += 1;
            return stats;
        }

        // First, so that the sweeps below can also remove a folder it sets free.
        if let Err(e) = self.release_abandoned_claims(worker_state).await {
            warn!(worker = %worker_id, error = %e, "Release of abandoned removal claims failed");
            stats.errors += 1;
        }

        match self.sweep_worker(worker_state, idle_minutes).await {
            Ok(metrics) => {
                stats.workers_swept += 1;
                stats.total_removed += metrics.removed;
                stats.total_bytes_freed += metrics.freed_bytes;
                if metrics.removed > 0 {
                    info!(
                        worker = %worker_id,
                        removed = metrics.removed,
                        freed_mb = metrics.freed_bytes / (1024 * 1024),
                        "Reaped stale per-job target dirs on worker"
                    );
                }
            }
            Err(e) => {
                warn!(worker = %worker_id, error = %e, "Worker stale-target sweep failed");
                stats.errors += 1;
            }
        }

        if let Some(base) = &self.staging_base {
            match self.retire_retained_sources(worker_state, base).await {
                Ok(sweep) => {
                    stats.total_removed += sweep.removed;
                    stats.total_bytes_freed += sweep.freed_kb.saturating_mul(1024);
                }
                Err(e) => {
                    warn!(worker = %worker_id, error = %e, "Retained source sweep failed");
                    stats.errors += 1;
                }
            }
        }

        // Last, so that it never holds up the larger target folders.
        match self.sweep_scratch(worker_state).await {
            Ok(metrics) => {
                let metrics = metrics.unwrap_or_default();
                stats.total_removed += metrics.removed;
                stats.total_bytes_freed += metrics.freed_bytes;
            }
            Err(e) => {
                warn!(worker = %worker_id, error = %e, "Build temp folder sweep failed");
                stats.errors += 1;
            }
        }

        stats
    }

    /// Release the claims that interrupted removals left on one worker more than
    /// six hours ago (bd-mxp3v). Each keeps every build out of its folder, and
    /// until now only `rch gc --apply` released them.
    async fn release_abandoned_claims(&self, worker_state: &WorkerState) -> anyhow::Result<()> {
        let mut admission = worker_state
            .background_probe()
            .await
            .ok_or_else(|| anyhow::anyhow!("worker background connections are suspended"))?;
        let config = worker_state.config.read().await.clone();
        if ensure_posix_gc_worker(&config).is_err() || self.scan_roots_for(Some(&config)).is_err() {
            // `sweep_worker` runs next and reports either one, without a
            // connection: a worker that no sweep can clean, or invalid roots.
            return Ok(());
        }
        let command = stale_target_reap::abandoned_gc_claims_sweep_command();
        let result = admission
            .run(self.run_remote(&config, &deprioritized(&command)))
            .await
            .ok_or_else(|| anyhow::anyhow!("claim release cancelled by worker state change"))??;
        audit_claim_release(&config.id, &result)?;
        Ok(())
    }

    /// Remove the temp folders of builds that ended more than 24 hours ago from
    /// one worker's mirrors (bd-8p44a). An upload does this for its own mirror
    /// only, so a project that is no longer built kept its last ones for good.
    async fn sweep_scratch(
        &self,
        worker_state: &WorkerState,
    ) -> anyhow::Result<Option<ReapMetrics>> {
        let mut admission = worker_state
            .background_probe()
            .await
            .ok_or_else(|| anyhow::anyhow!("worker background connections are suspended"))?;
        let config = worker_state.config.read().await.clone();
        ensure_posix_gc_worker(&config)?;
        let Ok(roots) = self.scan_roots_for(Some(&config)) else {
            // `sweep_worker` ran first and has reported this invalid setting.
            // Counting it here again would show one mistake as two errors.
            return Ok(None);
        };
        let command =
            stale_target_reap::scratch_sweep_command(&roots.scan_bases(), SCRATCH_SWEEP_LIMIT)
                .map_err(anyhow::Error::msg)?;
        let result = admission
            .run(self.run_remote(&config, &deprioritized(&command)))
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("temp folder sweep cancelled by worker state change")
            })??;
        audit_scratch_sweep(&config.id, &result)
    }

    /// Remove one worker's retained source copies past the age limit. Only
    /// Linux workers create them; elsewhere the pass finds none.
    async fn retire_retained_sources(
        &self,
        worker_state: &WorkerState,
        fallback_base: &str,
    ) -> anyhow::Result<RetainedSourceSweep> {
        let mut admission = worker_state
            .background_probe()
            .await
            .ok_or_else(|| anyhow::anyhow!("worker background connections are suspended"))?;
        let config = worker_state.config.read().await.clone();
        let base = staging_gc_base(&config, fallback_base)?;
        let command = stale_target_reap::retained_source_retirement_command(&base)
            .map_err(anyhow::Error::msg)?;
        let result = admission
            .run(self.run_remote(&config, &deprioritized(&command)))
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("retained source sweep cancelled by worker state change")
            })??;
        audit_retained_source_sweep(&config.id, &result)
    }

    /// Whether a worker is in a state where SSH-based sweeping is sensible.
    async fn is_worker_sweepable(&self, worker_state: &WorkerState, worker_id: &WorkerId) -> bool {
        if !worker_state.background_disk_recovery_allowed().await {
            debug!(worker = %worker_id, "Skipping worker without current background disk recovery eligibility");
            return false;
        }
        true
    }

    /// Scan configured mirror, pool, and extra roots using the same validation
    /// and normalization as `rch gc`. Reject the complete set on any invalid
    /// root before a caller can dispatch a partially configured sweep.
    fn scan_roots(&self) -> anyhow::Result<GcRootSet> {
        self.scan_roots_for(None)
    }

    fn scan_roots_for(
        &self,
        worker: Option<&rch_common::WorkerConfig>,
    ) -> anyhow::Result<GcRootSet> {
        let pooled = rch_common::remediation_config::PooledTargetConfig {
            remote_base: self.config.remote_base.clone(),
            store_base: self.config.store_base.clone(),
            gc_extra_roots: self.config.gc_extra_roots.clone(),
            ..Default::default()
        };
        let roots = rch_common::gc_roots::derive_gc_roots(&pooled, &[]);
        let roots = match worker {
            Some(worker) => roots.with_worker_remote_base(worker),
            None => roots,
        };
        anyhow::ensure!(
            roots.rejected.is_empty(),
            "invalid stale-target sweep roots: {}",
            roots
                .rejected
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
        Ok(roots)
    }

    fn scan_bases(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.scan_roots()?.scan_bases())
    }

    /// Run the sweep script on a single worker and return its metrics.
    async fn sweep_worker(
        &self,
        worker_state: &WorkerState,
        idle_minutes: u64,
    ) -> anyhow::Result<ReapMetrics> {
        let mut admission = worker_state
            .background_probe()
            .await
            .ok_or_else(|| anyhow::anyhow!("worker background connections are suspended"))?;
        let start = Instant::now();
        let config = worker_state.config.read().await.clone();
        ensure_posix_gc_worker(&config)?;
        let worker_id = config.id.clone();

        // Validate the complete configured-only command before any network
        // request. Supplemental discovery can fail on an older or busy worker;
        // that must not disable the configured roots or produce a partial set.
        let configured_roots = self.scan_roots_for(Some(&config))?;
        let configured_bases = configured_roots.scan_bases();
        // The placement line only rescues a worker that is nearly full. One
        // with 60 GiB free refuses builds too, once its running ones have
        // reserved most of that (bd-7896d).
        let room_kb = worker_state
            .large_build_room_gib()
            .await
            .map(|gib| gib.saturating_mul(1024 * 1024));
        let build_command = |bases: &[String]| {
            stale_target_reap::worker_sweep_command_for_roots_under_pressure(
                bases,
                idle_minutes,
                pooled_idle_minutes_from_hours(self.config.pooled_idle_hours),
                max_cache_kb_from_gb(self.config.max_cache_gb),
                crate::cache_cleanup::placement_low_disk_permille(),
                room_kb,
            )
            .map_err(anyhow::Error::msg)
        };
        let configured_command = build_command(&configured_bases)?;
        let inventory_command = gc_roots::source_claim_roots_command();
        let discovery = admission
            .run(self.run_remote(&config, &inventory_command))
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("source-claim root discovery cancelled by worker state change")
            })?;
        let combined = discovery.and_then(|result| {
            let roots = merge_source_inventory_roots(configured_roots, &result)?;
            let bases = roots.scan_bases();
            let command = build_command(&bases)?;
            Ok((command, bases.len()))
        });
        let (command, root_count) = match combined {
            Ok(combined) => combined,
            Err(error) => {
                warn!(
                    worker = %worker_id,
                    %error,
                    configured_roots = configured_bases.len(),
                    "Source-claim root discovery unavailable; sweeping configured roots only"
                );
                (configured_command, configured_bases.len())
            }
        };
        // The multi-root builder already holds the recovery reserve and feeds
        // its complete root list over stdin. Re-wrapping it would put that
        // list back inside a potentially oversized worker payload argument.
        debug!(
            worker = %worker_id,
            idle_minutes,
            root_count,
            "Starting combined stale-target sweep"
        );
        let result = admission
            .run(self.run_remote(&config, &deprioritized(&command)))
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("stale-target sweep cancelled by worker state change")
            })??;
        audit_sweep_result(&worker_id, &result)?;
        let metrics = parse_reap_metrics(&result.stdout)
            .ok_or_else(|| anyhow::anyhow!("stale-target sweep did not report complete metrics"))?;

        debug!(
            worker = %worker_id,
            removed = metrics.removed,
            freed_bytes = metrics.freed_bytes,
            duration_ms = start.elapsed().as_millis() as u64,
            "Stale-target sweep finished"
        );
        Ok(metrics)
    }
}

/// Say when the search for old caches left some out because of a mount
/// (bd-igg12). When a disk of the worker's own is mounted below a scan root,
/// nothing on it is ever cleaned up until that disk is a scan root too. A mount
/// in a cache can only be something left over, and no setting helps there.
pub(crate) fn log_left_out(worker_id: &WorkerId, stdout: &str) {
    let mut skips = stale_target_reap::parse_gc_skips(stdout);
    skips.retain(|skip| skip.trigger == "discovery");
    let (behind, mounted): (Vec<_>, Vec<_>) = skips
        .into_iter()
        .partition(|skip| skip.reason.starts_with("behind:"));
    if let Some(first) = mounted.first() {
        warn!(
            worker = %worker_id,
            "Cleanup keeps {} cache(s) with something mounted, first {} ({}). The README says \
             how to unmount what a test left there",
            mounted.len(),
            first.path,
            first.reason
        );
    }
    if let Some(first) = behind.first() {
        warn!(
            worker = %worker_id,
            "Cleanup did not search {} mount(s) below its folders, first {} ({}). If a disk of \
             this worker is meant to be there, add its mount point to gc_extra_roots in \
             [remediation.pooled_target]",
            behind.len(),
            first.path,
            first.reason
        );
    }
}

/// Emit the per-removal audit trail from one sweep's stdout.
///
/// Bead 6dj11: one info line per reaped dir with size and the policy that
/// removed it, so any deletion can be reconstructed from the daemon log alone.
/// bd-kwvy8: failed removals surface at warn — a half-removed dir with an
/// unincremented counter was undiagnosable while `rm` was silenced.
fn log_reap_audit(worker_id: &WorkerId, stdout: &str) {
    log_left_out(worker_id, stdout);
    // Printed only by a worker too full for another build. A reach below the
    // wanted space says why its warm caches were left alone.
    for room in stdout
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("RCH_REAP_ROOM "))
    {
        info!(worker = %worker_id, "Room for another build: {room}");
    }
    for unmeasured in stdout
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("RCH_REAP_UNMEASURED "))
    {
        warn!(worker = %worker_id, "Size limit not applied to all caches, not measured in time: {unmeasured}");
    }
    for event in stale_target_reap::parse_reap_events(stdout) {
        info!(
            worker = %worker_id,
            kb = event.kb,
            trigger = %event.trigger,
            path = %event.path,
            "Reaped remote target dir"
        );
    }
    for error in stale_target_reap::parse_reap_errors(stdout) {
        warn!(
            worker = %worker_id,
            trigger = %error.trigger,
            path = %error.path,
            "Remote target dir removal FAILED: {}",
            error.message
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::WorkerStatus;

    #[test]
    fn sweep_timeout_outlasts_default_ssh_timeout_and_never_overlaps_next_cycle() {
        // bd-mz7qk: the 300s SSH default cut sweeps short on IO-saturated workers.
        assert_eq!(sweep_timeout(60), Duration::from_secs(1800));
        assert_eq!(sweep_timeout(120), Duration::from_secs(1800));
        assert_eq!(sweep_timeout(20), Duration::from_secs(600));
        assert_eq!(sweep_timeout(1), Duration::from_secs(300));
        assert_eq!(sweep_timeout(0), Duration::from_secs(300));
        for mins in [10, 20, 30, 60, 240] {
            assert!(sweep_timeout(mins) < Duration::from_secs(mins * 60));
        }
    }

    #[test]
    fn deprioritized_sweep_runs_the_command_verbatim() {
        let cmd = "x='it'\\''s'; printf 'M removed=%s\\n' \"$x\"; echo \"done\"";
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(deprioritized(cmd))
            .output()
            .expect("run sh");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "M removed=it's\ndone\n"
        );
        assert!(deprioritized(cmd).contains("nice -n 19"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deprioritized_large_sweep_preserves_output_stdin_and_exit_status() {
        use std::process::Stdio;

        // Unlike a repeated comment, distinct pseudo-random bytes exercise a
        // payload whose size cannot disappear behind a compression shortcut.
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
        let command = format!(
            "printf 'BEGIN\\n'; value={}; printf '%s\\n' \"$value\"; \
             cat; read value || printf 'EMPTY\\n'; \
             test \"$#\" -eq 0 || exit 99; \
             printf 'END\\n'; printf 'sweep-stderr\\n' >&2; exit 37",
            shell_single_quote(&value),
        );
        let sweep = deprioritized(&command);
        assert!(sweep.len() > 128 * 1024);
        let prepared =
            rch_common::ssh::remote_shell_command(&rch_common::WorkerConfig::default(), &sweep);
        assert_eq!(prepared.command, "sh -s");
        let script = prepared.stdin_script.unwrap();
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let (written, output) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(
                rch_common::ssh::write_ssh_command_stdin(stdin, &script),
                child.wait_with_output(),
            )
        })
        .await
        .expect("large priority-wrapped sweep must finish");
        written.unwrap();
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(37), "{output:?}");
        assert_eq!(
            output.stdout,
            format!("BEGIN\n{value}\nEMPTY\nEND\n").as_bytes()
        );
        assert_eq!(output.stderr, b"sweep-stderr\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deprioritized_truncated_sweep_never_starts_the_transaction() {
        use std::process::Stdio;

        let command = format!(
            "printf 'UNSAFE-PREFIX\\n'; #delivery-boundary{}\nprintf 'complete\\n'",
            "x".repeat(192 * 1024),
        );
        // Feed the priority wrapper directly: even without SSH's outer atomic
        // eval envelope, an incomplete printf operand cannot launch a prefix.
        let sweep = deprioritized(&command);
        let split = sweep.find("#delivery-boundary").unwrap();
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let (written, output) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                rch_common::ssh::write_ssh_command_stdin(stdin, &sweep[..split]),
                child.wait_with_output(),
            )
        })
        .await
        .expect("truncated priority wrapper must terminate");
        written.unwrap();
        let output = output.unwrap();
        assert!(!output.status.success());
        assert!(
            output.stdout.is_empty(),
            "a prefix must never execute: {output:?}"
        );
    }

    #[test]
    fn deprioritized_combined_sweep_streams_the_complete_recorded_root_inventory() {
        // Include every sweep policy and the reserve-wrapped builder so this
        // checks the actual dispatch payload at the incident's 550-root scale.
        // Distinct high-entropy safe names keep the reserve's zlib transport
        // from hiding growth behind a repeated compressible path prefix.
        const ALPHABET: &[u8; 64] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let bases = (0..550)
            .map(|index| {
                let mut name = String::with_capacity(250);
                for _ in 0..250 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    name.push(char::from(ALPHABET[(state & 63) as usize]));
                }
                format!("/data/{name}/{index:03}")
            })
            .collect::<Vec<_>>();
        assert!(bases.iter().map(String::len).sum::<usize>() > 128 * 1024);
        let sweep = stale_target_reap::worker_sweep_command_for_roots_under_pressure(
            &bases,
            720,
            Some(7 * 24 * 60),
            Some(250 * 1024 * 1024),
            150,
            Some(60 * 1024 * 1024),
        )
        .unwrap();
        let command = deprioritized(&sweep);
        let prepared =
            rch_common::ssh::remote_shell_command(&rch_common::WorkerConfig::default(), &command);
        assert_eq!(prepared.command, "sh -s");
        let script = prepared.stdin_script.unwrap();
        assert!(script.len() > 128 * 1024);
        for base in bases {
            assert!(
                script.contains(&base),
                "the full inventory must reach the worker"
            );
        }
    }

    /// The production sweep bound to an empty registry under the fixture.
    /// Offloaded, the fixture lives inside the source root this very test
    /// build claimed in the worker's real registry, so every candidate
    /// would be skipped as owned.
    fn isolated_sweep_command(
        fixture_root: &std::path::Path,
        base: &std::path::Path,
        pooled_idle_minutes: Option<u64>,
        max_cache_kb: Option<u64>,
    ) -> String {
        let registry = fixture_root.join("claims-v1");
        std::fs::create_dir_all(&registry).expect("create fixture registry");
        stale_target_reap::worker_sweep_command_with_registry(
            base.to_str().unwrap(),
            720,
            pooled_idle_minutes,
            max_cache_kb,
            registry.to_str().unwrap(),
        )
    }

    /// Run a generated sweep script under `sh` with `TMPDIR` pointed at a
    /// directory private to this test's fixture.
    ///
    /// The sweep also scans the worker's tmp base (`$TMPDIR`, resolved into
    /// `$__tmpscan`) for reap-class dirs. Every `tempdir()` fixture lives under
    /// the inherited `TMPDIR`, so with it inherited each test's sweep sees —
    /// and reaps — the fixtures of every OTHER test running in parallel (on
    /// rch workers `TMPDIR` is the in-workspace `.rch-tmp`, and the suite
    /// failed there on exactly that cross-talk). A private base is also what
    /// a real worker has: one tmp base per daemon, not one shared with
    /// strangers. It sits beside the fixture's `projects/` so the tmp-base
    /// pass scans only this test's own tree.
    ///
    /// The sweep's snapshot capture locates rch-wkr itself, so pin it to the
    /// worker built from this tree, never the host's installed release.
    fn run_sweep(cmd: &str, fixture_root: &std::path::Path) -> std::process::Output {
        let private_tmp = fixture_root.join("tmp");
        std::fs::create_dir_all(&private_tmp).expect("create private TMPDIR");
        std::process::Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .env("TMPDIR", &private_tmp)
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
            .output()
            .expect("run sweep script under sh")
    }

    #[test]
    fn sweep_command_confines_to_base_and_per_job_globs() {
        let cmd = build_sweep_command("/data/projects", 720, None, None, 0);
        assert!(cmd.contains("RCH_GC_DISCOVERY_PROBE=1"));
        assert!(cmd.contains("cache-inventory discover \"$__gc_count\""));
        // Depth-robust find at ANY depth under the canonicalized base — NOT a
        // fixed depth-2 `for proj in "$base"/*` glob (which would miss nested
        // workspace-member per-job dirs).
        assert!(cmd.contains(
            "__gc_walk \"$__rt\" 8 -name \".rch-target-*-job-*\" -o -name \".rch-target-*-pid-*\" >> \"$__all\""
        ));
        assert!(cmd.contains("-o \\( \"$@\" \\) -prune"));
        assert!(!cmd.contains("for proj in \"$base\"/*"));
        // Base is canonicalized with `cd … && pwd -P` (defensive vs symlinks).
        // 40d410c8 captures it behind a sentinel byte so `$(…)` cannot trim
        // trailing path bytes, aborts discovery on CR/LF in the result, and
        // requires the resolution to still name the base itself.
        let canonicalize = "__rt=$(cd \"$base\" 2>/dev/null && pwd -P && printf '.')";
        assert!(cmd.contains(canonicalize));
        assert!(cmd.contains("__rt=${__rt%.}; __rt=${__rt%\"$__lf\"};"));
        assert!(
            cmd.contains("case \"$__rt\" in *\"$__lf\"*|*\"$__cr\"*) __gc_discovery_failed;; esac")
        );
        let same_dir = "[ \"$base\" -ef \"$__rt\" ] ||";
        assert!(cmd.contains(same_dir));
        // Defense-in-depth: the RESOLVED base must still be >=2 segments deep, so a
        // base that symlinks to `/` or a shallow root can never be swept (mirrors
        // the orchestrator-side guard; is_safe_reap_base alone permits 1 segment).
        let depth_guard = "case \"$__rt\" in */*/*) ;; *)";
        assert!(cmd.contains(depth_guard));
        // Every guard runs before the walk of the resolved root.
        let walk = cmd.find("__gc_walk \"$__rt\" 8 ").unwrap();
        for guard in [canonicalize, same_dir, depth_guard] {
            assert!(
                cmd.find(guard).unwrap() < walk,
                "{guard} must precede the walk"
            );
        }
        // The validated sync-root base is embedded as one shell-escaped
        // operand of the per-root loop (2ee0d25e, 28150c04).
        assert!(cmd.contains("for base in /data/projects; do"));
        // Only the per-job globs are matched.
        assert!(cmd.contains(".rch-target-*-job-*"));
        assert!(cmd.contains(".rch-target-*-pid-*"));
        // Shared, checked idle predicate (no -type f) is present (13da097f).
        assert!(cmd.contains("if __gc_source_recent_activity \"$d\" 720; then"));
        assert!(cmd.contains("find \"$1\" -mmin -\"$2\" -print -quit"));
        let idle_predicate = cmd
            .split_once("__gc_source_recent_activity() {")
            .unwrap()
            .1
            .split_once("\n};")
            .unwrap()
            .0;
        assert!(!idle_predicate.contains("-type f"));
        // Claim-receipt housekeeping selects files independently of the
        // directory-only target discovery asserted above. It must not narrow
        // the source-activity predicate to files and miss directory writes.
        // GC retires only its own fc- receipts (62d085da).
        assert!(cmd.contains("find \"$__gc_tdir\" -maxdepth 1 -type f -name 'fc-*.claim'"));
        // Never a bare `target` glob.
        assert!(!cmd.contains("/target "));
        // Metrics counters survive the loop: the `while read` is fed from a temp
        // file (redirect-from-file, NOT the right side of a pipe → no subshell).
        // The tmp base comes from the SAME prelude that creates the durable
        // per-worker Cargo caches and stages target dirs — not a second copy
        // of the `$TMPDIR` -> /data/tmp -> /tmp ladder. Two copies is exactly
        // how the sweep came to look somewhere other than where rch writes.
        assert!(cmd.contains(&rch_common::gc_roots::remote_cargo_home_base_prelude()));
        assert!(cmd.contains("__tmpbase=\"${RCH_CH_BASE}\""));
        assert!(!cmd.contains("__tmpbase=\"${TMPDIR:-}\""));
        // Temporary lists come from the shared GC helper (62d085da), which
        // uses the recovery scratch when set and otherwise this tmp base.
        assert!(cmd.contains("__tmpf=$(rch_gc_mktemp)"));
        assert!(cmd.contains("mktemp -p \"${__tmpbase:-${TMPDIR:-/tmp}}\""));
        assert!(!cmd.contains("mktemp -p \"${TMPDIR:-/data/tmp}\""));
        // 6dj11: the legacy /data/tmp/rch_target_* trees (the css
        // incident class) are swept too — -maxdepth 1, name-anchored.
        // a4047390: the tmp base is scanned through `$__tmpscan`, its
        // `pwd -P` canonicalization (so the dedup against `$__rt` is sound),
        // depth-guarded BEFORE and AFTER resolution — emptied unless both
        // spellings are >=2 segments deep — so a bare `/tmp` fallback (or
        // one resolving to macOS `/private/tmp`) is never scanned, and every
        // tmp-base find is gated on that resolved root being non-empty.
        // 40d410c8 resolves it with the same sentinel capture as `$__rt` and
        // fails discovery when the legacy walk itself fails.
        assert!(cmd.contains(
            "case \"$__tmpbase\" in /*/*) if __tmpscan=$(cd \"$__tmpbase\" 2>/dev/null && pwd -P && printf '.'); then"
        ));
        assert!(cmd.contains("case \"$__tmpscan\" in /*/*) ;; *) __tmpscan=\"\";; esac"));
        assert!(cmd.contains(
            "if [ -n \"$__tmpscan\" ]; then if ! __gc_walk \"$__tmpscan\" 1 -name \"rch_target_*\" >> \"$__all\""
        ));
        // The staged per-job/per-pid trees below the tmp base are scanned
        // through the same resolved root (a second, deeper find).
        assert!(
            cmd.matches("__gc_walk \"$__tmpscan\" ").count() >= 2,
            "legacy and staged tmp-base passes must both use the resolved root: {cmd}"
        );
        // Never the unresolved, unguarded spelling.
        assert!(!cmd.contains("find \"$__tmpbase\""));
        assert!(!cmd.contains("__gc_walk \"$__tmpbase\""));
        assert!(!cmd.contains("-name \"rch_target_*\" -prune 2>/dev/null | "));
        assert!(cmd.contains("done < \"$__tmpf\""));
        assert!(!cmd.contains("-prune 2>/dev/null | \\\n"));
        assert!(!cmd.contains("-prune 2>/dev/null | while"));
        // Emits parseable metrics.
        assert!(cmd.contains("RCH_WORKER_REAP_METRICS"));
        // Exits cleanly if base is missing.
        assert!(cmd.contains("if [ ! -d \"$base\" ]"));
    }

    /// Run the generated sweep script under a real `sh` against a fabricated
    /// sync-root and assert which per-job dirs are reaped vs kept AND that the
    /// emitted metrics line reflects the actual removals. Linux/macOS only (needs
    /// `sh`, `find`, `du`, `mktemp`).
    #[cfg(unix)]
    #[test]
    fn sweep_script_reaps_idle_dirs_at_all_depths_and_keeps_live_and_empty() {
        use std::fs;
        use std::process::Command;
        use tempfile::tempdir;

        let tmp = tempdir().expect("create tmp root");
        let base = tmp.path().join("projects");
        fs::create_dir_all(&base).unwrap();

        // Helper: make a per-job dir at `path` with one file, then backdate the
        // whole subtree (via `touch -t`, portable across GNU/BSD) so it reads as
        // idle — well beyond the 12h window.
        let make_idle = |path: &std::path::Path| {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact.o"), b"x").unwrap();
            let ok = Command::new("find")
                .arg(path)
                .args(["-exec", "touch", "-t", "202601010000", "{}", ";"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            assert!(ok, "aging {path:?} should succeed");
        };

        // Depth 1 directly under base: <base>/.rch-target-…-job-…. Depth 2:
        // <base>/<repo>/.rch-target-…. Depth 3 (workspace member):
        // <base>/<repo>/crates/<member>/.rch-target-….
        let idle_d1 = base.join(".rch-target-w-job-1-1-0");
        let idle_d2 = base.join("repoA").join(".rch-target-w-job-2-2-0");
        let idle_d3 = base
            .join("repoB")
            .join("crates")
            .join("member")
            .join(".rch-target-w-pid-3-3-0");
        make_idle(&idle_d1);
        make_idle(&idle_d2);
        make_idle(&idle_d3);

        // A FRESH (recently-touched) per-job dir must be kept.
        let live = base.join("repoC").join(".rch-target-w-job-4-4-0");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("fresh.o"), b"y").unwrap(); // current mtime → live

        // An EMPTY just-created per-job dir (mkdir but no first write) must be kept
        // (recent dir mtime, zero files — the v1.0.35 race case).
        let empty = base.join("repoD").join(".rch-target-w-pid-5-5-0");
        fs::create_dir_all(&empty).unwrap();

        // A non-rch sibling dir must never be considered.
        let bystander = base.join("repoE").join("target");
        fs::create_dir_all(&bystander).unwrap();
        make_idle(&bystander); // even idle, the glob must not match it

        let cmd = isolated_sweep_command(tmp.path(), &base, None, None);
        let out = run_sweep(&cmd, tmp.path());
        let stdout = String::from_utf8_lossy(&out.stdout);

        // Idle dirs at every depth reaped.
        assert!(
            !idle_d1.exists(),
            "idle depth-1 dir should be reaped\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!idle_d2.exists(), "idle depth-2 dir should be reaped");
        assert!(
            !idle_d3.exists(),
            "idle depth-3 workspace-member dir should be reaped"
        );
        // Live, empty, and the bystander `target` kept.
        assert!(live.exists(), "freshly-touched dir must be kept");
        assert!(empty.exists(), "empty just-created dir must be kept");
        assert!(bystander.exists(), "non-rch `target` must never be touched");

        // Metrics survive the loop: exactly 3 removals are reported.
        let m = parse_reap_metrics(&stdout).expect("metrics line present");
        assert_eq!(
            m.removed, 3,
            "metrics must count all 3 reaped dirs: {stdout}"
        );
        assert!(
            m.freed_bytes > 0,
            "freed bytes must be > 0 when dirs were removed: {stdout}"
        );
    }

    #[test]
    fn sweep_script_pooled_pass_reaps_long_idle_pools_and_keeps_active_ones() {
        use std::fs;
        use std::process::Command;
        use tempfile::tempdir;

        let tmp = tempdir().expect("create tmp root");
        let base = tmp.path().join("projects");
        fs::create_dir_all(&base).unwrap();

        let make_aged = |path: &std::path::Path| {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact.o"), b"x").unwrap();
            let ok = Command::new("find")
                .arg(path)
                .args(["-exec", "touch", "-t", "202601010000", "{}", ";"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            assert!(ok, "aging {path:?} should succeed");
        };

        // A pooled dir idle far beyond the 7-day pooled window: corpse, reap.
        let dead_pool = base.join("repoA").join(".rch-target-w-pool-deadbeef");
        make_aged(&dead_pool);
        // A freshly-written pooled dir: warm cache, keep.
        let live_pool = base.join("repoB").join(".rch-target-w-pool-cafef00d");
        fs::create_dir_all(&live_pool).unwrap();
        fs::write(live_pool.join("artifact.o"), b"x").unwrap();
        // An aged pooled dir with the pooled pass DISABLED must survive.
        let cmd_no_pool = isolated_sweep_command(tmp.path(), &base, None, None);
        let out = run_sweep(&cmd_no_pool, tmp.path());
        assert!(out.status.success());
        assert!(
            dead_pool.exists(),
            "pooled dirs untouched without the pooled pass"
        );

        // With the pooled pass on, only the long-idle pool is reaped.
        let cmd = isolated_sweep_command(tmp.path(), &base, Some(7 * 24 * 60), None);
        let out = run_sweep(&cmd, tmp.path());
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !dead_pool.exists(),
            "long-idle pooled dir must be reaped: {stdout}"
        );
        assert!(live_pool.exists(), "active pooled dir must be kept");
        let m = parse_reap_metrics(&stdout).expect("metrics line present");
        assert_eq!(m.removed, 1, "exactly the dead pool is counted: {stdout}");
    }

    #[test]
    fn sweep_script_cap_pass_evicts_oldest_until_under_budget() {
        use std::fs;
        use std::process::Command;
        use tempfile::tempdir;

        let tmp = tempdir().expect("create tmp root");
        let base = tmp.path().join("projects");
        fs::create_dir_all(&base).unwrap();

        // Three ~200KB pooled dirs with staggered ages (all idle beyond the
        // short window, all within the pooled TTL since we pass None), plus a
        // fresh oversized one that the safety floor must protect.
        let aged = |path: &std::path::Path, stamp: &str| {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("blob.bin"), vec![0u8; 200 * 1024]).unwrap();
            let ok = Command::new("find")
                .arg(path)
                .args(["-exec", "touch", "-t", stamp, "{}", ";"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            assert!(ok, "aging {path:?} should succeed");
        };
        let oldest = base.join("repoA").join(".rch-target-w-pool-oldest");
        let middle = base.join("repoB").join(".rch-target-w-pool-middle");
        let newest = base.join("repoC").join(".rch-target-w-pool-newest");
        aged(&oldest, "202601010000");
        aged(&middle, "202602010000");
        aged(&newest, "202603010000");
        let fresh_big = base.join("repoD").join(".rch-target-w-pool-freshbig");
        fs::create_dir_all(&fresh_big).unwrap();
        fs::write(fresh_big.join("blob.bin"), vec![0u8; 400 * 1024]).unwrap();

        // Budget 700KB. Total is ~1020KB (3×~204 + ~404), so eviction fires;
        // the fresh dir is protected by the -mmin floor; evicting the two
        // oldest aged dirs (~408KB) brings the total to ~612KB ≤ 700 and the
        // loop stops before the newest aged dir.
        let cmd = isolated_sweep_command(tmp.path(), &base, None, Some(700));
        let out = run_sweep(&cmd, tmp.path());
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);

        assert!(
            !oldest.exists(),
            "oldest aged pool must be evicted: {stdout}"
        );
        assert!(
            !middle.exists(),
            "middle aged pool must be evicted: {stdout}"
        );
        assert!(
            newest.exists(),
            "newest aged pool must survive once under budget: {stdout}"
        );
        assert!(
            fresh_big.exists(),
            "fresh dir is protected by the -mmin floor"
        );
        let m = parse_reap_metrics(&stdout).expect("metrics line present");
        assert_eq!(m.removed, 2, "exactly the two oldest are counted: {stdout}");
        assert!(
            m.freed_bytes >= 300 * 1024,
            "freed reflects evictions: {stdout}"
        );
    }

    #[test]
    fn sweep_script_reports_failed_removals_instead_of_silence() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::tempdir;

        let tmp = tempdir().expect("create tmp root");
        // A run killed before the permissions are restored leaves this
        // read-only parent inside the worker root, and every production sweep
        // then fails to remove the job-named victim (hz4 since 2026-12-08,
        // bd-rerjg). Nest the fixture deeper than either discovery walk.
        let root = (0..8).fold(tmp.path().to_owned(), |parent, _| parent.join("d"));
        let base = root.join("projects");
        let parent = base.join("repoA");
        let victim = parent.join(".rch-target-w-job-err-1-0");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("artifact.o"), b"x").unwrap();
        let ok = Command::new("find")
            .arg(&victim)
            .args(["-exec", "touch", "-t", "202601010000", "{}", ";"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "aging should succeed");

        // A read-only parent makes the unlink fail (as non-root).
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o555)).unwrap();
        // Root (CAP_DAC_OVERRIDE) ignores directory permissions, so the
        // read-only parent cannot defeat the rm — and some rch workers run
        // this suite as root. Probe the precondition instead of asserting it:
        // when a write into the read-only parent succeeds, the failure path
        // under test is unreachable on this host, so skip rather than fail.
        if fs::write(parent.join(".rch-perm-probe"), b"").is_ok() {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!(
                "skipping sweep_script_reports_failed_removals_instead_of_silence: \
                 a read-only parent does not defeat writes here (running as root?)"
            );
            return;
        }
        let cmd = isolated_sweep_command(&root, &base, None, None);
        let out = run_sweep(&cmd, &root);
        // Restore before asserting so tempdir cleanup works even on failure.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(victim.exists(), "read-only parent must defeat the rm");
        let errors = stale_target_reap::parse_reap_errors(&stdout);
        assert_eq!(errors.len(), 1, "the failed rm must be reported: {stdout}");
        assert_eq!(errors[0].trigger, "ttl");
        assert!(errors[0].path.ends_with(".rch-target-w-job-err-1-0"));
        let m = parse_reap_metrics(&stdout).expect("metrics line present");
        assert_eq!(
            m.removed, 0,
            "failed removals must not be counted: {stdout}"
        );
    }

    #[test]
    fn parse_metrics_reads_values() {
        let out = "noise\nRCH_WORKER_REAP_METRICS removed=3 freed_kb=2048\n";
        let m = parse_reap_metrics(out).expect("parse");
        assert_eq!(m.removed, 3);
        assert_eq!(m.freed_bytes, 2048 * 1024);
    }

    #[test]
    fn parse_metrics_missing_line() {
        assert!(parse_reap_metrics("no metrics\n").is_none());
    }

    #[test]
    fn zero_removals_only_count_as_a_successful_sweep_with_both_observations() {
        let ok = "RCH_GC_GATES handles=1 handles_source=proc procs=1";
        for (report, success) in [
            (ok.to_owned(), true),
            (String::new(), false),
            ("RCH_GC_GATES handles=0 procs=1".to_owned(), false),
            ("RCH_GC_GATES handles=1 procs=0".to_owned(), false),
            (format!("RCH_GC_ROOT base /worker/{ok}"), false),
            (format!("{ok}\nRCH_GC_GATES handles=0 procs=0"), false),
        ] {
            let result = CommandResult {
                exit_code: 0,
                stdout: format!("{report}\nRCH_WORKER_REAP_METRICS removed=0 freed_kb=0\n"),
                stderr: String::new(),
                duration_ms: 10,
            };
            assert_eq!(parse_reap_metrics(&result.stdout).unwrap().removed, 0);
            assert_eq!(
                audit_sweep_result(&WorkerId::new("test"), &result).is_ok(),
                success,
                "{report}"
            );
        }
    }

    #[test]
    fn nonzero_sweep_command_result_is_error() {
        let result = CommandResult {
            exit_code: 2,
            stdout: "RCH_WORKER_REAP_METRICS removed=0 freed_kb=0\n".to_string(),
            stderr: "find failed".to_string(),
            duration_ms: 10,
        };

        let error = audit_sweep_result(&WorkerId::new("test"), &result)
            .expect_err("nonzero exit is an error");

        assert!(error.to_string().contains("exited with code 2"));
        assert!(error.to_string().contains("find failed"));
    }

    #[test]
    fn retained_source_sweep_counts_only_a_completed_pass() {
        let totals = "RCH_RETAINED_SOURCES seen=3 removed=1 freed_kb=2048 young=1 held=1 \
                      claimed=0 busy=0 unknown=0 failed=0 stopped=no shared=0 shared_kb=0 \
                      sharing=yes\n";
        let audit = |exit_code, stdout: &str| {
            audit_retained_source_sweep(
                &WorkerId::new("test"),
                &CommandResult {
                    exit_code,
                    stdout: stdout.to_string(),
                    stderr: "registry unavailable".to_string(),
                    duration_ms: 10,
                },
            )
        };
        let sweep = audit(0, totals).unwrap();
        assert_eq!((sweep.removed, sweep.freed_kb), (1, 2048));
        let failed = audit(1, totals).unwrap_err().to_string();
        assert!(failed.contains("code 1: registry unavailable"), "{failed}");
        let partial = audit(0, "RCH_REAP_RM 8 retained-source /a\n").unwrap_err();
        assert!(partial.to_string().contains("totals"), "{partial}");
    }

    /// bd-8p44a: the periodic sweep, as rchd sends it, run by the real worker.
    #[cfg(unix)]
    #[test]
    fn scratch_sweep_removes_idle_temp_folders_of_projects_nobody_builds() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap().join("projects");
        let scratch = base.join("dormant/.rch-tmp");
        let entry = scratch.join("old-build");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::write(scratch.join("today"), b"in use").unwrap();
        std::fs::write(entry.join("object"), vec![1_u8; 8192]).unwrap();
        for old in [entry.join("object"), entry.clone()] {
            std::fs::File::open(old)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH)
                .unwrap();
        }
        let bases = [base.to_str().unwrap().to_string()];
        let command =
            stale_target_reap::scratch_sweep_command(&bases, SCRATCH_SWEEP_LIMIT).unwrap();
        let output = run_sweep(&deprioritized(&command), root.path());
        let result = CommandResult {
            exit_code: output.status.code().unwrap(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
            duration_ms: 10,
        };
        let metrics = audit_scratch_sweep(&WorkerId::new("test"), &result)
            .unwrap()
            .expect("this tree's rch-wkr supports the sweep");
        assert!(scratch.join("today").is_file());
        // A login that cannot see other users' open files may remove nothing.
        if result.stdout.contains(r#""status":"refused""#) {
            assert!(!std::path::Path::new("/usr/local/libexec/rch/gc-proc-references-v1").exists());
            assert_eq!((metrics.removed, entry.exists()), (0, true));
            return;
        }
        assert_eq!((metrics.removed, entry.exists()), (1, false), "{result:?}");
        assert!(metrics.freed_bytes >= 8192, "{metrics:?}");
    }

    /// bd-mxp3v: the periodic release, as rchd sends it, run by the real worker.
    #[cfg(unix)]
    #[test]
    fn the_sweep_releases_an_old_removal_claim_and_locks_nothing_for_a_young_one() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::DirBuilderExt;

        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        // Both folders are private on a worker, and the reserve insists on it;
        // tempdir() follows the umask.
        let registry = base.join("rch-source-authority-locks/claims-v1");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&registry)
            .unwrap();
        let folder = base.join("a-folder-no-process-uses");
        let record = format!("{}\n", folder.display());
        let digest = Sha256::digest(record.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let name = format!("fc-00000000-0000-4000-8000-000000000001.{digest}.claim");
        let claim = registry.join(&name);
        std::fs::write(&claim, record).unwrap();
        let command = stale_target_reap::abandoned_gc_claims_sweep_command_with_registry(
            registry.to_str().unwrap(),
            360,
        );
        let sweep = || {
            let output = run_sweep(&deprioritized(&command), &base);
            let result = CommandResult {
                exit_code: output.status.code().unwrap(),
                stdout: String::from_utf8(output.stdout).unwrap(),
                stderr: String::from_utf8(output.stderr).unwrap(),
                duration_ms: 10,
            };
            let released = audit_claim_release(&WorkerId::new("test"), &result);
            (released.expect("a complete report"), result)
        };

        let (released, result) = sweep();
        assert_eq!((released, claim.is_file()), (0, true), "{result:?}");
        assert!(!registry.join("metadata.lock").exists(), "{result:?}");

        std::fs::File::options()
            .write(true)
            .open(&claim)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(7 * 3600))
            .unwrap();
        let (released, result) = sweep();
        assert_eq!((released, claim.exists()), (1, false), "{result:?}");
        assert!(registry.join("released").join(name).is_file());
        assert!(registry.join("metadata.lock").exists(), "the lock's name");
    }

    #[test]
    fn claim_release_needs_a_status_and_reports_a_failed_command() {
        let audit = |exit_code, stdout: &str| {
            audit_claim_release(
                &WorkerId::new("test"),
                &CommandResult {
                    exit_code,
                    stdout: stdout.to_string(),
                    stderr: "no space left".to_string(),
                    duration_ms: 10,
                },
            )
        };
        let report = "RCH_GC_CLAIMS ok\n\
                      RCH_GC_CLAIM released abandoned 400 fc-a.b.claim /data/a\n\
                      RCH_GC_CLAIM keep live-process 500 fc-c.d.claim /data/c\n\
                      RCH_GC_CLAIM keep young 5 fc-e.f.claim /data/e\n";
        assert_eq!(audit(0, report).unwrap(), 1);
        assert_eq!(audit(0, "RCH_GC_CLAIMS busy\n").unwrap(), 0);
        let failed = audit(1, report).unwrap_err().to_string();
        assert!(failed.contains("code 1: no space left"), "{failed}");
        let silent = audit(0, "").unwrap_err().to_string();
        assert!(silent.contains("status"), "{silent}");
    }

    #[test]
    fn scratch_sweep_counts_only_a_complete_report_and_skips_old_workers() {
        let folder = |status: &str, removed: u64| {
            serde_json::to_string(&ScratchFolder {
                path: "/data/projects/a/.rch-tmp".into(),
                status: status.into(),
                removed,
                removed_kb: removed * 4,
                ..Default::default()
            })
            .unwrap()
        };
        let audit = |exit_code, stdout: &str, stderr: &str| {
            audit_scratch_sweep(
                &WorkerId::new("test"),
                &CommandResult {
                    exit_code,
                    stdout: stdout.to_string(),
                    stderr: stderr.to_string(),
                    duration_ms: 10,
                },
            )
        };
        let end = stale_target_reap::SCRATCH_REPORT_END;
        let report = format!("{}\n{}\n{end}\n", folder("ok", 2), folder("later", 1));
        let metrics = audit(0, &report, "").unwrap().unwrap();
        assert_eq!((metrics.removed, metrics.freed_bytes), (3, 12 * 1024));

        let cut_off = audit(0, &folder("ok", 2), "").unwrap_err().to_string();
        assert!(cut_off.contains("cut off"), "{cut_off}");
        let failed = audit(1, &report, "disk error").unwrap_err().to_string();
        assert!(failed.contains("code 1: disk error"), "{failed}");

        // What clap prints on 2.1.50 and on a build with only `--apply`.
        for stderr in [
            "error: unrecognized subcommand 'scratch-gc'\n",
            "error: unexpected argument '--sweep-secs' found\n",
        ] {
            assert!(audit(2, "", stderr).unwrap().is_none(), "{stderr}");
        }
        assert!(audit(2, "", "sh: syntax error").is_err());
    }

    #[test]
    fn config_default_is_off_and_conservative() {
        let c = StaleTargetReapConfig::default();
        // Ships default-OFF: an autonomous periodic deleter pointed at
        // /data/projects is opt-in until canary-soaked (carnage-history lesson).
        assert!(!c.enabled);
        assert_eq!(c.interval_mins, 120);
        assert_eq!(c.idle_hours, 12);
        // Default base is the remote repo sync-root (canonical project root),
        // where rch actually places per-job target dirs — NOT `/tmp/rch`.
        assert_eq!(c.remote_base, rch_common::DEFAULT_CANONICAL_PROJECT_ROOT);
        assert_eq!(c.remote_base, "/data/projects");
        assert!(c.gc_extra_roots.is_empty());
    }

    /// bd-s4yqk: with one sweep at a time, a worker that used its whole timeout
    /// held up the cleanup of every worker behind it.
    #[tokio::test(start_paused = true)]
    async fn a_worker_that_times_out_does_not_hold_up_the_others() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let slow = sweep_timeout(20);
        let quick = Duration::from_secs(10);
        let start = tokio::time::Instant::now();
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let quick_ends = Arc::new(Mutex::new(Vec::new()));
        // The slow worker comes first: the worst place for the old loop.
        let stats = sweep_concurrently((0..20).collect(), MAX_CONCURRENT_SWEEPS, |worker| {
            let (running, peak) = (running.clone(), peak.clone());
            let quick_ends = quick_ends.clone();
            async move {
                peak.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(if worker == 0 { slow } else { quick }).await;
                running.fetch_sub(1, Ordering::SeqCst);
                if worker == 0 {
                    return ReapCycleStats {
                        workers_checked: 1,
                        errors: 1,
                        ..Default::default()
                    };
                }
                quick_ends.lock().unwrap().push(start.elapsed());
                ReapCycleStats {
                    workers_checked: 1,
                    workers_swept: 1,
                    total_removed: 2,
                    total_bytes_freed: 5,
                    ..Default::default()
                }
            }
        })
        .await;

        let quick_ends = quick_ends.lock().unwrap();
        assert_eq!(quick_ends.len(), 19);
        assert!(
            quick_ends.iter().all(|end| *end < Duration::from_secs(60)),
            "quick workers waited for the slow one: {quick_ends:?}"
        );
        assert!(start.elapsed() < slow + quick, "{:?}", start.elapsed());
        assert_eq!(peak.load(Ordering::SeqCst), MAX_CONCURRENT_SWEEPS);
        assert_eq!((stats.workers_checked, stats.workers_swept), (20, 19));
        assert_eq!((stats.errors, stats.workers_skipped), (1, 0));
        assert_eq!((stats.total_removed, stats.total_bytes_freed), (38, 95));
    }

    #[tokio::test]
    async fn a_sweep_that_panics_is_one_error_and_the_others_still_run() {
        let stats = sweep_concurrently((0..5).collect(), 2, |worker| async move {
            assert_ne!(worker, 1, "this sweep breaks on purpose");
            ReapCycleStats {
                workers_checked: 1,
                workers_swept: 1,
                ..Default::default()
            }
        })
        .await;
        assert_eq!((stats.workers_checked, stats.workers_swept), (5, 4));
        assert_eq!(stats.errors, 1);
    }

    #[tokio::test]
    async fn cycle_skips_unhealthy_workers() {
        use rch_common::WorkerConfig;
        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("w1");
        pool.add_worker(WorkerConfig {
            id: worker_id.clone(),
            host: "h".into(),
            user: "u".into(),
            identity_file: "/home/u/.ssh/id".into(),
            total_slots: 4,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        })
        .await;
        // Newly-added workers default to `Healthy` (see `WorkerState::new`), so
        // force a non-healthy status to exercise the skip path: an Unreachable
        // worker must be skipped and no SSH attempted.
        pool.set_status(&worker_id, WorkerStatus::Unreachable).await;
        let reaper = StaleTargetReaper::new(pool, StaleTargetReapConfig::default());
        let stats = reaper.run_cycle().await;
        assert_eq!(stats.workers_checked, 1);
        assert_eq!(stats.workers_skipped, 1);
        assert_eq!(stats.workers_swept, 0);
        assert_eq!(stats.errors, 0);
    }

    #[tokio::test]
    async fn windows_workers_are_skipped_and_refused_at_sweep_dispatch() {
        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("windows-sweep");
        pool.add_worker(rch_common::WorkerConfig {
            id: worker_id.clone(),
            tags: vec!["os:WiNdOwS".into()],
            ..Default::default()
        })
        .await;
        let worker = pool.get(&worker_id).await.unwrap();
        let reaper = StaleTargetReaper::new(
            pool,
            StaleTargetReapConfig {
                // The invalid base prevents SSH even if the regression
                // returns. Platform refusal must occur before base handling.
                remote_base: "/".into(),
                ..Default::default()
            },
        );
        let stats = reaper.run_cycle().await;
        assert_eq!(stats.workers_checked, 1);
        assert_eq!(stats.workers_skipped, 1);
        assert_eq!(stats.workers_swept, 0);
        assert_eq!(stats.errors, 0);
        let error = reaper.sweep_worker(&worker, 720).await.unwrap_err();
        assert!(error.to_string().contains("Windows collection"), "{error}");
        assert!(worker.background_probe().await.is_some());
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn sweep_reaches_confirmed_storage_failure_without_bypassing_circuit() {
        use crate::workers::RegistryStoragePressure;

        let worker = WorkerState::new(rch_common::WorkerConfig::default());
        let worker_id = worker.config.read().await.id.clone();
        let reaper = StaleTargetReaper::new(WorkerPool::new(), StaleTargetReapConfig::default());
        let endpoint = worker.endpoint_snapshot().await;
        let network = worker.background_probe().await.unwrap();
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert!(!reaper.is_worker_sweepable(&worker, &worker_id).await);
        assert!(
            worker
                .record_registry_storage_pressure(
                    &endpoint,
                    &network,
                    Some(RegistryStoragePressure::NoSpace),
                )
                .await
        );
        assert!(reaper.is_worker_sweepable(&worker, &worker_id).await);
        assert!(!worker.reserve_slots(1).await);
        worker.open_circuit().await;
        assert!(!reaper.is_worker_sweepable(&worker, &worker_id).await);
    }

    #[test]
    fn worker_staging_roots_are_included_before_optional_registry_discovery() {
        let reaper = StaleTargetReaper::new(
            WorkerPool::new(),
            StaleTargetReapConfig {
                remote_base: "/data/projects".into(),
                store_base: Some("/mnt/pools".into()),
                ..Default::default()
            },
        );
        let mut worker = rch_common::WorkerConfig {
            remote_base: Some("/mnt/worker-staging/rch".into()),
            ..Default::default()
        };
        let roots = reaper.scan_roots_for(Some(&worker)).unwrap();
        assert_eq!(
            roots.scan_bases(),
            ["/data/projects", "/mnt/pools", "/mnt/worker-staging/rch"]
        );
        let command = stale_target_reap::worker_sweep_command_for_roots_under_pressure(
            &roots.scan_bases(),
            720,
            None,
            None,
            0,
            None,
        )
        .unwrap();
        assert!(command.contains("/mnt/worker-staging/rch"));
        assert_eq!(
            reaper.scan_bases().unwrap(),
            ["/data/projects", "/mnt/pools"],
            "one worker's staging base must not mutate the shared sweep policy"
        );
        // 28150c04 made literal staging paths collectable: a space is part of
        // the root, and the command carries it as one shell-escaped operand,
        // never split or expanded.
        worker.remote_base = Some("/mnt/Build Disk/rch".into());
        let roots = reaper.scan_roots_for(Some(&worker)).unwrap();
        assert_eq!(
            roots.scan_bases(),
            ["/data/projects", "/mnt/pools", "/mnt/Build Disk/rch"]
        );
        let command = stale_target_reap::worker_sweep_command_for_roots_under_pressure(
            &roots.scan_bases(),
            720,
            None,
            None,
            0,
            None,
        )
        .unwrap();
        assert!(command.contains(
            "printf '%s\\n' /data/projects /mnt/pools '/mnt/Build Disk/rch' RCH_GC_ROOTS_COMPLETE | "
        ));
        // A staging base that is still unsafe fails the worker's whole scan,
        // before any SSH, and names the worker's own root as the cause.
        for unsafe_base in ["/mnt/../rch", "/mnt/line\nbreak/rch"] {
            worker.remote_base = Some(unsafe_base.into());
            let error = reaper.scan_roots_for(Some(&worker)).unwrap_err();
            assert!(error.to_string().contains("worker_remote_base"), "{error}");
        }
        assert_eq!(
            reaper.scan_bases().unwrap(),
            ["/data/projects", "/mnt/pools"]
        );
    }

    #[test]
    fn scan_bases_preserve_configured_extra_roots() {
        let remediation: rch_common::remediation_config::RemediationConfig = toml::from_str(
            r#"
            [pooled_target]
            remote_base = "/data/projects/"
            store_base = "/mnt/pools/"
            gc_extra_roots = ["/srv/old-rch/", "/mnt/pools", "/srv/old-rch", "/data/projects", "/opt/rch"]
            "#,
        )
        .unwrap();
        let projected = StaleTargetReapConfig::from_remediation(&remediation);
        let round_trip: StaleTargetReapConfig =
            toml::from_str(&toml::to_string(&projected).unwrap()).unwrap();
        let reaper = StaleTargetReaper::new(WorkerPool::new(), round_trip);
        assert_eq!(
            reaper.scan_bases().unwrap(),
            vec!["/data/projects", "/mnt/pools", "/srv/old-rch", "/opt/rch"],
            "preserve explicit roots in order, normalize and deduplicate without inventing roots"
        );
    }

    fn source_inventory_result(stdout: &str, exit_code: i32) -> CommandResult {
        CommandResult {
            exit_code,
            stdout: stdout.to_string(),
            stderr: if exit_code == 0 {
                String::new()
            } else {
                "worker inventory unavailable".to_string()
            },
            duration_ms: 1,
        }
    }

    #[test]
    fn source_inventory_preserves_configured_roots_and_exact_discovered_scope() {
        let reaper = StaleTargetReaper::new(
            WorkerPool::new(),
            StaleTargetReapConfig {
                remote_base: "/data/projects".into(),
                store_base: Some("/mnt/rch-pools".into()),
                gc_extra_roots: vec!["/srv/old-rch".into()],
                ..Default::default()
            },
        );
        let configured = reaper.scan_roots().unwrap();
        let result = source_inventory_result(
            r#"{"schema_version":1,"roots":["/data/projects","/private/tmp/rch-work/mirror-a","/data/projects/a/b/c/d/e/f/g/h/i/mirror-b","/private/tmp/rch-work/mirror-a"]}"#,
            0,
        );
        let combined = merge_source_inventory_roots(configured.clone(), &result).unwrap();
        assert_eq!(
            combined.scan_bases(),
            vec![
                "/data/projects",
                "/mnt/rch-pools",
                "/srv/old-rch",
                "/private/tmp/rch-work/mirror-a",
                "/data/projects/a/b/c/d/e/f/g/h/i/mirror-b",
            ],
            "keep explicit order, exact mirrors and deep roots; deduplicate only equal paths"
        );
        assert_eq!(
            configured.scan_bases(),
            vec!["/data/projects", "/mnt/rch-pools", "/srv/old-rch"],
            "the complete configured set remains available for fallback"
        );
        assert_eq!(
            combined
                .attribute("/private/tmp/rch-work/mirror-a/.rch-target-w-pool-a")
                .unwrap()
                .source,
            gc_roots::GcRootSource::SourceClaimRegistry
        );
        assert_eq!(
            combined
                .attribute("/data/projects/a/b/c/d/e/f/g/h/i/mirror-b/.rch-target-w-pool-b")
                .unwrap()
                .source,
            gc_roots::GcRootSource::SourceClaimRegistry,
            "a configured ancestor must not erase a deeper registered mirror"
        );
        assert!(combined.attribute("/private/tmp/unrelated").is_none());
        assert_eq!(
            combined.roots.last().unwrap().source,
            gc_roots::GcRootSource::WorkerTempBase
        );
        let empty = source_inventory_result(r#"{"schema_version":1,"roots":[]}"#, 0);
        assert_eq!(
            merge_source_inventory_roots(configured.clone(), &empty).unwrap(),
            configured
        );
    }

    #[test]
    fn source_inventory_errors_never_grant_partial_supplemental_scope() {
        let configured =
            StaleTargetReaper::new(WorkerPool::new(), StaleTargetReapConfig::default())
                .scan_roots()
                .unwrap();
        let valid = r#"{"schema_version":1,"roots":["/private/tmp/rch-work/mirror-a"]}"#;
        let failed = source_inventory_result(valid, 2);
        let error = merge_source_inventory_roots(configured.clone(), &failed).unwrap_err();
        assert!(error.to_string().contains("exited with code 2"));
        assert!(error.to_string().contains("worker inventory unavailable"));

        let responses = [
            (
                "truncated",
                r#"{"schema_version":1,"roots":["/private/tmp/rch-work/mirror-a"]"#,
            ),
            (
                "unsafe later root",
                r#"{"schema_version":1,"roots":["/private/tmp/rch-work/mirror-a","/private/tmp/../etc"]}"#,
            ),
            (
                "unknown version",
                r#"{"schema_version":2,"roots":["/private/tmp/rch-work/mirror-a"]}"#,
            ),
            (
                "unknown field",
                r#"{"schema_version":1,"roots":["/private/tmp/rch-work/mirror-a"],"partial":true}"#,
            ),
            (
                "extra output",
                r#"{"schema_version":1,"roots":[]}{"schema_version":1,"roots":[]}"#,
            ),
        ];
        for (case, stdout) in responses {
            let result = source_inventory_result(stdout, 0);
            assert!(
                merge_source_inventory_roots(configured.clone(), &result).is_err(),
                "{case}"
            );
        }
        let oversized = format!(
            "{}{}",
            valid,
            " ".repeat(gc_roots::SOURCE_CLAIM_ROOTS_MAX_BYTES)
        );
        assert!(
            merge_source_inventory_roots(
                configured.clone(),
                &source_inventory_result(&oversized, 0)
            )
            .is_err(),
            "even otherwise valid JSON must respect the complete response bound"
        );
        assert!(
            stale_target_reap::worker_sweep_command_for_roots_under_pressure(
                &configured.scan_bases(),
                720,
                Some(1440),
                Some(1024),
                0,
                None,
            )
            .is_ok(),
            "rejected supplemental roots must leave a complete configured sweep available"
        );
    }

    #[test]
    fn source_inventory_streams_all_roots_beyond_the_old_command_budget() {
        let configured = StaleTargetReaper::new(
            WorkerPool::new(),
            StaleTargetReapConfig {
                remote_base: "/data/projects".into(),
                store_base: Some("/mnt/rch-pools".into()),
                ..Default::default()
            },
        )
        .scan_roots()
        .unwrap();
        let inventory = gc_roots::SourceClaimRootsInventory {
            schema_version: gc_roots::SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
            roots: (0..400)
                .map(|index| format!("/private/tmp/{}/mirror-{index}", "a".repeat(96)))
                .collect(),
        };
        let stdout = serde_json::to_string(&inventory).unwrap();
        assert!(stdout.len() < gc_roots::SOURCE_CLAIM_ROOTS_MAX_BYTES);
        let combined =
            merge_source_inventory_roots(configured.clone(), &source_inventory_result(&stdout, 0))
                .unwrap();
        assert_eq!(combined.scan_bases().len(), 402);
        let build = |roots: &GcRootSet| {
            stale_target_reap::worker_sweep_command_for_roots_under_pressure(
                &roots.scan_bases(),
                720,
                Some(1440),
                Some(1024),
                0,
                None,
            )
        };
        assert!(
            build(&combined).is_ok(),
            "a complete bounded inventory travels outside the reserve's argv payload"
        );
        assert!(
            build(&configured).is_ok(),
            "the configured mirror and relocated pool remain sweepable together"
        );
    }

    #[tokio::test]
    async fn invalid_later_root_refuses_the_sweep_before_ssh() {
        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("invalid-reap-roots");
        pool.add_worker(rch_common::WorkerConfig {
            id: worker_id.clone(),
            ..Default::default()
        })
        .await;
        let worker = pool.get(&worker_id).await.unwrap();
        let mut reaper = StaleTargetReaper::new(
            pool,
            StaleTargetReapConfig {
                remote_base: "/data/projects".into(),
                store_base: Some("/mnt/rch-pools".into()),
                gc_extra_roots: vec!["/srv/old-rch".into(), "/tmp/../etc".into()],
                ..Default::default()
            },
        );
        // If validation regresses to a per-root loop, an earlier valid root
        // must fail locally before SSH spawn, never contact a real worker.
        reaper.ssh_options.connect_timeout = Duration::ZERO;
        let error = reaper.sweep_worker(&worker, 720).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("invalid stale-target sweep roots"),
            "{message}"
        );
        assert!(message.contains("gc_extra_roots"), "{message}");
        assert!(message.contains("/tmp/../etc"), "{message}");
        let stats = reaper.run_cycle().await;
        assert_eq!(stats.workers_checked, 1);
        assert_eq!(stats.workers_swept, 0);
        assert_eq!(stats.errors, 1);
        assert_eq!(stats.total_removed, 0);
        assert!(worker.background_probe().await.is_some());
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
    }

    #[test]
    fn sweep_configured_extra_root_reaps_only_stale_targets() {
        use std::fs;
        use std::path::Path;
        use std::time::SystemTime;

        let fixture = tempfile::tempdir().unwrap().keep();
        let mirror = fixture.join("projects");
        let extra = fixture.join("old-worker-root");
        fs::create_dir_all(&mirror).unwrap();
        let aged = |path: &Path| {
            fs::create_dir_all(path).unwrap();
            let artifact = path.join("artifact.o");
            fs::write(&artifact, b"stale artifact").unwrap();
            let old = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
            for entry in [artifact.as_path(), path] {
                fs::File::open(entry)
                    .unwrap()
                    .set_times(fs::FileTimes::new().set_modified(old))
                    .unwrap();
            }
        };
        let stale = extra.join("repo/.rch-target-w-job-old-1-0");
        let bystander = extra.join("repo/target");
        aged(&stale);
        aged(&bystander);
        let fresh = extra.join("repo/.rch-target-w-job-fresh-1-0");
        fs::create_dir_all(&fresh).unwrap();
        fs::write(fresh.join("artifact.o"), b"active artifact").unwrap();

        let reaper = StaleTargetReaper::new(
            WorkerPool::new(),
            StaleTargetReapConfig {
                remote_base: mirror.to_str().unwrap().to_string(),
                gc_extra_roots: vec![extra.to_str().unwrap().to_string()],
                ..Default::default()
            },
        );
        let mut removed = 0;
        for base in reaper.scan_bases().unwrap() {
            let command = isolated_sweep_command(&fixture, Path::new(&base), None, None);
            let result = run_sweep(&command, &fixture);
            assert!(
                result.status.success(),
                "sweep failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            removed += parse_reap_metrics(&String::from_utf8_lossy(&result.stdout))
                .expect("sweep metrics")
                .removed;
        }
        assert!(
            !stale.exists(),
            "explicit extra roots must actually be swept"
        );
        assert!(
            fresh.exists(),
            "the existing idle floor must protect fresh targets"
        );
        assert!(
            bystander.exists(),
            "ordinary target directories must remain untouched"
        );
        assert_eq!(removed, 1);
    }

    /// Issue #64: pooled stores placed off the mirror tree must still be
    /// swept, so the reaper walks `store_base` in addition to `remote_base` —
    /// and sweeps once when the two coincide.
    #[test]
    fn scan_bases_cover_the_pooled_store_base() {
        let reaper = |store_base: Option<&str>| {
            StaleTargetReaper::new(
                WorkerPool::new(),
                StaleTargetReapConfig {
                    remote_base: "/data/projects".to_string(),
                    store_base: store_base.map(str::to_string),
                    ..StaleTargetReapConfig::default()
                },
            )
            .scan_bases()
            .unwrap()
        };

        assert_eq!(reaper(None), vec!["/data/projects".to_string()]);
        assert_eq!(
            reaper(Some("/bigdisk/rch-pools")),
            vec![
                "/data/projects".to_string(),
                "/bigdisk/rch-pools".to_string()
            ]
        );
        assert_eq!(
            reaper(Some("/data/projects")),
            vec!["/data/projects".to_string()],
            "a store_base equal to remote_base must not sweep twice"
        );
    }
}
