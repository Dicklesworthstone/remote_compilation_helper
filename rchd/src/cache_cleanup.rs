//! Worker cache cleanup scheduler.
//!
//! Periodically cleans up old project caches on workers to prevent disk exhaustion.
//! Respects worker busy state and configurable thresholds.

#![allow(dead_code)] // Manual cleanup and status accessors currently have only test callers.

use crate::config::CacheCleanupConfig;
use crate::workers::{WorkerPool, WorkerState, staging_gc_base};
use rch_common::timing::scale_duration;
use rch_common::{SshClient, SshOptions, WorkerId};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::interval;
use tracing::{debug, info, warn};

/// Observe pressure promptly without opening a new SSH connection on every
/// capability poll. Unproductive or failed sweeps wait at least five minutes
/// before another early attempt; the configured scheduled sweep is independent.
const PRESSURE_POLL_INTERVAL: Duration = Duration::from_secs(60);
const PRESSURE_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupPass {
    Scheduled,
    Pressure,
}

/// Result of a cleanup operation on a single worker.
#[derive(Debug, Clone)]
pub struct CleanupResult {
    /// Worker that was cleaned.
    pub worker_id: WorkerId,
    /// Whether cleanup was successful.
    pub success: bool,
    /// Number of directories removed (if known).
    pub dirs_removed: Option<u64>,
    /// Bytes freed (if known).
    pub bytes_freed: Option<u64>,
    /// Duration of cleanup operation.
    pub duration: Duration,
    /// Error message if cleanup failed.
    pub error: Option<String>,
}

/// Stats for a cleanup run across all workers.
#[derive(Debug, Default)]
pub struct CleanupStats {
    /// Number of workers checked.
    pub workers_checked: u32,
    /// Number of workers cleaned.
    pub workers_cleaned: u32,
    /// Number of workers skipped (busy or unhealthy).
    pub workers_skipped: u32,
    /// Number of cleanup errors.
    pub errors: u32,
    /// Total bytes freed across all workers.
    pub total_bytes_freed: u64,
    /// Total directories removed.
    pub total_dirs_removed: u64,
}

impl CleanupResult {
    /// A sweep that met an error can still have removed something, so what it
    /// reports counts either way.
    fn new(
        worker_id: WorkerId,
        metrics: Option<&CleanupMetrics>,
        duration: Duration,
        error: Option<String>,
    ) -> Self {
        Self {
            worker_id,
            success: error.is_none(),
            dirs_removed: metrics.map(|metrics| metrics.removed_dirs),
            bytes_freed: metrics.map(|metrics| metrics.freed_bytes),
            duration,
            error,
        }
    }
}

impl CleanupStats {
    fn add(&mut self, result: &CleanupResult) {
        if result.success {
            self.workers_cleaned += 1;
        } else {
            self.errors += 1;
        }
        self.total_bytes_freed += result.bytes_freed.unwrap_or(0);
        self.total_dirs_removed += result.dirs_removed.unwrap_or(0);
    }
}

#[derive(Debug, Clone)]
struct CleanupMetrics {
    removed_dirs: u64,
    freed_bytes: u64,
    free_before_gb: f64,
    /// `None` when the disk could not be measured any more after the sweep.
    free_after_gb: Option<f64>,
    low_disk_mode: bool,
    remove_errors: u64,
    /// Candidates kept because of a `.rch-retention-v1` or `.sbh-protect`
    /// marker, because something is mounted in them, or because a build's
    /// source claim names them. They never age out.
    held_dirs: u64,
}

/// The first hold the sweep reported, as `dir=<path>` followed by
/// `marker=<path>` or `claim=<path>` where the sweep knows it.
fn first_hold(stderr: &str) -> Option<&str> {
    stderr.lines().find_map(|line| {
        line.strip_prefix("RCH_CLEANUP_RETENTION_HOLD ")
            .or_else(|| line.strip_prefix("RCH_CLEANUP_SOURCE_HOLD "))
    })
}

fn cleanup_threshold_kb(min_free_gb: u64) -> u64 {
    min_free_gb.saturating_mul(1024).saturating_mul(1024)
}

/// Where the remote launcher publishes process records (`transfer.rs`).
const REMOTE_RUN_ROOT: &str = "/tmp/rch-run";

#[cfg(test)]
use rch_common::stale_target_reap::RETAINED_SOURCE_GC_GUARD;

/// Refresh real activity after source admission, never using the pre-wait CWD
/// snapshot as authority. Return 0 only for known idle, 1 for observed activity,
/// and 2 for unknown inspection. No scratch file or filesystem mutation here.
const CLEANUP_SOURCE_ACTIVITY_GUARD: &str = r#"
# Scan the CWD of every process for $1, through the command in the remaining
# arguments (none, or sudo): 0 only for a completed scan, 3 for an observed CWD.
# Anything else, including sudo refusing or being absent, proves nothing. One
# find, because this runs per candidate against a 300 s command budget: a
# readlink per process cost 3 s on a worker with 900 processes. An unreadable
# CWD prints an empty link.
rch_cleanup_cwds() {
    rch_cwds_candidate=$1; shift
    "$@" sh -c '
        find /proc/[0-9]*/cwd -maxdepth 0 -printf "%h %l\n" 2>/dev/null | {
            rch_seen_process=0
            while read -r rch_proc_dir rch_process_cwd; do
                rch_seen_process=1
                if [ -n "$rch_process_cwd" ]; then
                    case "$rch_process_cwd" in "$1"|"$1"/*) exit 3;; esac
                    continue
                fi
                rch_process_state=$(awk "/^State:/ { print \$2; exit }" "$rch_proc_dir/status" 2>/dev/null)
                case "$rch_process_state" in Z|X) continue;; esac
                [ -d "$rch_proc_dir" ] || continue
                exit 4
            done
            [ "$rch_seen_process" -eq 1 ] || exit 4
        }
    ' rch-cleanup-cwds "$rch_cwds_candidate" 2>/dev/null
}
rch_cleanup_source_activity() {
    if rch_recent_active=$(find "$1" -type f -mmin -"$2" -print -quit); then
        if [ -n "$rch_recent_active" ]; then
            printf 'RCH_CLEANUP_ACTIVITY_HOLD dir=%s reason=recent\n' "$1" >&2
            return 1
        fi
    else
        printf 'RCH_CLEANUP_ACTIVITY_UNKNOWN dir=%s reason=recent\n' "$1" >&2
        return 2
    fi
    if [ ! -d /proc/self/fd ] || [ ! -L /proc/self/cwd ]; then
        printf 'RCH_CLEANUP_ACTIVITY_UNKNOWN dir=%s reason=proc\n' "$1" >&2
        return 2
    fi
    if rch_cleanup_cwds "$1"; then return 0; else rch_cwds_status=$?; fi
    if [ "$rch_cwds_status" -ne 3 ]; then
        # A non-root ssh user cannot read the CWD of another user's process,
        # and on a shared worker nearly every process is one.
        if rch_cleanup_cwds "$1" sudo -n; then return 0; else rch_cwds_status=$?; fi
    fi
    if [ "$rch_cwds_status" -eq 3 ]; then
        printf 'RCH_CLEANUP_ACTIVITY_HOLD dir=%s reason=cwd\n' "$1" >&2
        return 1
    fi
    printf 'RCH_CLEANUP_ACTIVITY_UNKNOWN dir=%s reason=cwds\n' "$1" >&2
    return 2
}
"#;

/// Admit a cleanup candidate under the same durable registry transaction as
/// source admission, then recheck retention before any mutation. Return 0 with
/// the candidate claimed, 1 for a retained, claimed or active candidate, 2 for
/// unavailable ownership or inspection, and 3 if retirement failed (the caller
/// must stop the sweep). With 1, `rch_cleanup_held` is 1 if a marker or a
/// build's claim keeps the candidate: age alone will not free it.
/// Every successful admission requires a checked end after the mutation. The
/// registry lock is given up as soon as the claim fences the candidate: the
/// activity check and the removal can take longer than the nine seconds every
/// other admission on the worker waits for it (bd-mi576, bd-g5rxk).
const CLEANUP_SOURCE_TRANSACTION: &str = r#"
rch_cleanup_source_candidate_end() {
    if __gc_source_end; then return 0; fi;
    printf 'RCH_CLEANUP_SOURCE_RETIREMENT_FAILED dir=%s\n' "$1" >&2
    return 1
}
rch_cleanup_source_candidate_begin() {
    rch_cleanup_held=0
    if __gc_source_begin "$1"; then
        :
    else
        rch_source_admission_status=$?
        # A valid record names this folder, or one above or below it.
        if [ "$rch_source_admission_status" -eq 1 ]; then
            rch_cleanup_held=1
            printf 'RCH_CLEANUP_SOURCE_HOLD dir=%s claim=%s\n' "$1" "$__gc_record" >&2
            return 1
        fi
        if [ "$rch_source_admission_status" -eq 3 ]; then
            rch_cleanup_held=1
            printf 'RCH_CLEANUP_RETENTION_HOLD dir=%s marker=%s\n' "$1" "$rch_retained_marker" >&2
            return 1
        fi
        # Removed by someone else while this sweep waited for the registry lock.
        if [ "$rch_source_admission_status" -eq 4 ]; then return 1; fi
        printf 'RCH_CLEANUP_SOURCE_OWNERSHIP_UNAVAILABLE dir=%s\n' "$1" >&2
        return 2
    fi
    if rch_retained_source_gc_hold "$__gc_candidate"; then
        rch_retention_status=0
    else
        rch_retention_status=$?
    fi
    if [ "$rch_retention_status" -eq 1 ]; then
        __gc_source_yield
        if rch_cleanup_source_activity "$__gc_candidate" "${2:-5}"; then
            return 0
        else
            rch_activity_status=$?
        fi
        if ! rch_cleanup_source_candidate_end "$1"; then return 3; fi
        if [ "$rch_activity_status" -eq 1 ]; then return 1; fi
        return 2
    fi
    if ! rch_cleanup_source_candidate_end "$1"; then return 3; fi
    if [ "$rch_retention_status" -eq 0 ]; then
        rch_cleanup_held=1
        printf 'RCH_CLEANUP_RETENTION_HOLD dir=%s marker=%s\n' "$1" "$rch_retained_marker" >&2
        return 1
    fi
    return 2
}
"#;

fn build_cleanup_command(
    escaped_base: &str,
    escaped_run_root: &str,
    max_cache_age_hours: u64,
    min_free_gb: u64,
) -> String {
    build_cleanup_command_with_source_guard(
        escaped_base,
        escaped_run_root,
        max_cache_age_hours,
        min_free_gb,
        placement_low_disk_permille(),
        &rch_common::stale_target_reap::source_claim_gc_guard_fragment(),
        None,
    )
}

/// rchd gives a worker zero slots once its free ratio falls to the placement
/// policy's `critical_free_ratio`. Below that line no new build replaces these
/// caches, so an age-only prune can leave a large worker starved with tens of
/// GB free (bd-xxck3: css queue-timed-out ~466 builds/h on 2026-10-13). Low-disk
/// eviction therefore also runs until the filesystem is back above that line
/// with two percentage points of headroom.
pub(crate) fn placement_low_disk_permille() -> u64 {
    let critical = crate::disk_pressure::DiskPressurePolicyConfig::configured().critical_free_ratio;
    ((critical * 1000.0).ceil() as u64).saturating_add(20)
}

/// Whether placement has zeroed this worker for lack of free space. Only the
/// two free-space verdicts count: a saturated-I/O or stale-telemetry critical
/// must not attract a sweep.
fn disk_starved(pressure: &crate::disk_pressure::PressureAssessment) -> bool {
    pressure.state == crate::disk_pressure::PressureState::Critical
        && matches!(
            pressure.reason_code.as_str(),
            "disk_free_below_critical_gb" | "disk_ratio_below_critical"
        )
}

// Check df's own status before parsing it. An empty or partial result must
// never put a young cache in the pressure-eviction candidate set.
const CLEANUP_DISK_MEASUREMENT: &str = r#"
rch_cleanup_measure_disk() {
    rch_cleanup_df=$(LC_ALL=C df -Pk "$base") || return 1
    rch_cleanup_space=$(printf '%s\n' "$rch_cleanup_df" | LC_ALL=C awk '
        NR == 2 && NF >= 6 && $2 ~ /^[0-9]+$/ && $4 ~ /^-?[0-9]+$/ && $5 ~ /^[0-9]+%$/ {
            pair = $2 ":" ($4 < 0 ? "0" : $4)
        }
        END { if (NR != 2 || pair == "") exit 1; print pair }
    ') || return 1
    total_kb=${rch_cleanup_space%:*}
    available_kb=${rch_cleanup_space#*:}
    [ "$total_kb" -gt 0 ] && [ "$available_kb" -le "$total_kb" ]
}
"#;

fn build_cleanup_command_with_source_guard(
    escaped_base: &str,
    escaped_run_root: &str,
    max_cache_age_hours: u64,
    min_free_gb: u64,
    low_disk_permille: u64,
    source_guard: &str,
    pressure_trigger_gib: Option<u64>,
) -> String {
    let max_age_minutes = max_cache_age_hours.saturating_mul(60);
    // Admission pressure (bd-7896d) leaves source caches under the age
    // policy. Give target stores their own oldest-first pass, including
    // old ones, so they all get the idle floor, both gates and a stop line.
    // Only the scheduled sweep may enable general emergency eviction.
    let (min_free_gb, low_disk_permille, defer_pools, admission_pass) =
        if pressure_trigger_gib.is_some() {
            (
                0,
                0,
                r#"case "${dir##*/}" in .rch-target-*-pool-*|.rch-target) continue;; esac; "#,
                rch_common::stale_target_reap::admission_pool_eviction_pass(),
            )
        } else {
            (min_free_gb, low_disk_permille, "", String::new())
        };
    let threshold_kb = cleanup_threshold_kb(min_free_gb);
    let pressure_trigger_kb = cleanup_threshold_kb(pressure_trigger_gib.unwrap_or(0));
    let active_grace_minutes = 5_u64;
    // Worker-side orphan watchdog: a job whose process record is older than
    // this and whose recorded leader is still alive escaped the in-session
    // watchdog (ssh drop or daemon restart). 240 min is far above any
    // legitimate test cap (default 30 min). The shared identity helpers bind
    // the group to worker boot and leader start time, so a reused pgid never
    // matches. A record whose group is gone, whose leader no longer matches,
    // or which is malformed can authorize nothing and is deleted; a failed
    // process observation keeps it for the next cycle.
    let orphan_after_minutes = 240_u64;
    // Run directories hold only records; an empty one untouched for a day is
    // garbage. A launch racing its removal fails typed setup and fails over.
    let empty_run_dir_minutes = 1440_u64;
    format!(
        "{timing}{scratch}\nset -u; \
         base={base}; \
         max_age_minutes={max_age_minutes}; \
         threshold_kb={threshold_kb}; \
         pressure_trigger_kb={pressure_trigger_kb}; \
         low_disk_permille={low_disk_permille}; \
         active_grace_minutes={active_grace_minutes}; \
         orphan_after_minutes={orphan_after_minutes}; \
         if [ ! -d \"$base\" ]; then mkdir -p \"$base\"; fi; \
         if physical=$(cd \"$base\" 2>/dev/null && pwd -P); then base=$physical; fi; \
         {disk_measurement}\n\
         rch_cleanup_measure_disk || {{ printf 'RCH_CLEANUP_DISK_UNKNOWN initial\\n' >&2; exit 1; }}; \
         before_kb=$available_kb; \
         if [ \"$pressure_trigger_kb\" -gt 0 ] && [ \"$before_kb\" -gt \"$pressure_trigger_kb\" ]; then \
           printf 'RCH_CLEANUP_METRICS removed=0 freed_kb=0 before_kb=%s after_kb=%s low_disk=0 remove_errors=0 orphans_killed=0\\n' \"$before_kb\" \"$before_kb\"; exit 0; \
         fi; \
         ratio_kb=$((total_kb / 1000 * low_disk_permille)); \
         if [ \"$ratio_kb\" -gt \"$threshold_kb\" ]; then threshold_kb=$ratio_kb; fi; \
         removed=0; freed_kb=0; low_disk=0; remove_errors=0; rm_failures=0; orphans_killed=0; held=0; \
         rch_cleanup_report() {{ \
           printf 'RCH_CLEANUP_METRICS removed=%s freed_kb=%s before_kb=%s after_kb=%s low_disk=%s remove_errors=%s orphans_killed=%s held=%s\\n' \"$removed\" \"$freed_kb\" \"$before_kb\" \"$1\" \"$low_disk\" \"$remove_errors\" \"$orphans_killed\" \"$held\"; \
         }}; \
         if [ \"$before_kb\" -lt \"$threshold_kb\" ]; then low_disk=1; fi; \
         run_root={run_root}; \
         if [ -d \"$run_root\" ]; then \
           tally=$(rch_gc_mktemp) || {{ printf 'RCH_CLEANUP_SCRATCH_FAILED tally\\n' >&2; exit 1; }}; \
           (set -- \"$run_root\"/*/*.pgid\n{identity}\n killed=0; \
             for pgf in \"$@\"; do \
               [ -f \"$pgf\" ] && [ ! -L \"$pgf\" ] || continue; \
               [ -n \"$(find \"$pgf\" -mmin +\"$orphan_after_minutes\" -print 2>/dev/null)\" ] || continue; \
               build=${{pgf##*/}}; build=${{build%.pgid}}; verdict=stale; \
               if rch_read_record \"$pgf\" \"$build\"; then \
                 rch_group_state; \
                 case $? in \
                   0) ;; \
                   1) if rch_signal_group KILL; then verdict=killed; fi ;; \
                   *) verdict=unknown ;; \
                 esac; \
               fi; \
               case $verdict in \
                 stale) rm -f -- \"$pgf\" 2>/dev/null ;; \
                 killed) killed=$((killed + 1)) ;; \
               esac; \
             done; \
             echo \"$killed\") > \"$tally\" 2>/dev/null; \
           orphans_killed=$(cat \"$tally\" 2>/dev/null); rm -f \"$tally\"; \
           case \"$orphans_killed\" in ''|*[!0-9]*) orphans_killed=0 ;; esac; \
           find \"$run_root\" -mindepth 1 -maxdepth 1 -type d -empty -mmin +{empty_run_dir_minutes} -exec rmdir -- {{}} + 2>/dev/null || :; \
         fi; \
         {source_guard}\n\
         rch_ignore_synced_markers=1\n\
         {activity_guard}\n\
         {source_transaction}\n\
         candidates=$(rch_gc_mktemp) || {{ printf 'RCH_CLEANUP_SCRATCH_FAILED candidates\\n' >&2; exit 1; }}; \
         if [ \"$low_disk\" -eq 1 ]; then \
           {{ \
             if find \"$base\" -maxdepth 0 -printf '' >/dev/null 2>&1; then \
               find \"$base\" -mindepth 2 -maxdepth 2 -type d ! -path \"$base/offroot/*\" -printf '%T@ %p\\n' 2>/dev/null; \
               if [ -d \"$base/offroot\" ]; then \
                 find \"$base/offroot\" -mindepth 2 -maxdepth 2 -type d -printf '%T@ %p\\n' 2>/dev/null; \
               fi; \
             else \
               find \"$base\" -mindepth 2 -maxdepth 2 -type d ! -path \"$base/offroot/*\" -exec stat -f '%m %N' {{}} + 2>/dev/null; \
               if [ -d \"$base/offroot\" ]; then \
                 find \"$base/offroot\" -mindepth 2 -maxdepth 2 -type d -exec stat -f '%m %N' {{}} + 2>/dev/null; \
               fi; \
             fi; \
           }} | TMPDIR=\"${{RCH_GC_SCRATCH:-${{TMPDIR:-/tmp}}}}\" sort -n | sed 's/^[^ ]* //' > \"$candidates\"; \
         else \
           find \"$base\" -mindepth 2 -maxdepth 2 -type d ! -path \"$base/offroot/*\" -mmin +\"$max_age_minutes\" -print 2>/dev/null > \"$candidates\"; \
           if [ -d \"$base/offroot\" ]; then \
             find \"$base/offroot\" -mindepth 2 -maxdepth 2 -type d -mmin +\"$max_age_minutes\" -print 2>/dev/null >> \"$candidates\"; \
           fi; \
         fi; \
         while IFS= read -r dir; do \
           [ -z \"$dir\" ] && continue; \
           [ ! -d \"$dir\" ] && continue; \
           case \"$dir\" in \"$base\"/*) ;; *) continue ;; esac; \
           case \"$dir\" in \"$base\"/{cargo_cache_prefix}*/*) continue ;; esac; \
           {defer_pools}\
           if rch_retained_source_gc_hold \"$dir\"; then \
             held=$((held + 1)); \
             printf 'RCH_CLEANUP_RETENTION_HOLD dir=%s marker=%s\\n' \"$dir\" \"$rch_retained_marker\" >&2; continue; \
           else \
             rch_retention_status=$?; \
           fi; \
           if [ \"$rch_retention_status\" -ne 1 ]; then \
             remove_errors=$((remove_errors + 1)); continue; \
           fi; \
           if recent_active=$(find \"$dir\" -type f -mmin -\"$active_grace_minutes\" -print -quit); then \
             :; \
           else \
             remove_errors=$((remove_errors + 1)); \
             printf 'RCH_CLEANUP_ACTIVITY_UNKNOWN dir=%s reason=recent\\n' \"$dir\" >&2; continue; \
           fi; \
           if [ -n \"$recent_active\" ]; then continue; fi; \
           if [ \"$low_disk\" -eq 1 ]; then \
             if ! rch_cleanup_measure_disk; then \
               rm -f \"$candidates\"; rch_cleanup_report unknown; \
               printf 'RCH_CLEANUP_DISK_UNKNOWN eviction\\n' >&2; exit 1; \
             fi; \
             if [ \"$available_kb\" -ge \"$threshold_kb\" ]; then break; fi; \
           fi; \
           if rch_cleanup_source_candidate_begin \"$dir\" \"$active_grace_minutes\"; then \
             :; \
           else \
             rch_source_status=$?; \
             if [ \"$rch_source_status\" -eq 1 ]; then held=$((held + rch_cleanup_held)); continue; fi; \
             remove_errors=$((remove_errors + 1)); \
             if [ \"$rch_source_status\" -eq 3 ]; then break; fi; \
             continue; \
           fi; \
           dir=$__gc_candidate; \
           size_kb=$(du -sk \"$dir\" 2>/dev/null | awk '{{print $1}}'); \
           if [ -z \"$size_kb\" ]; then size_kb=0; fi; \
         if {{ {remove_dir}; }} 2>/dev/null; then \
           removed=$((removed + 1)); \
           freed_kb=$((freed_kb + size_kb)); \
         elif [ ! -d \"$dir\" ]; then \
           removed=$((removed + 1)); \
           freed_kb=$((freed_kb + size_kb)); \
         elif [ -z \"$(find \"$dir\" -mindepth 1 -print -quit 2>/dev/null)\" ]; then \
           if rmdir \"$dir\" 2>/dev/null; then \
             removed=$((removed + 1)); \
             freed_kb=$((freed_kb + size_kb)); \
             printf 'RCH_CLEANUP_HUSK_REAPED dir=%s\\n' \"$dir\" >&2; \
           else \
             remove_errors=$((remove_errors + 1)); rm_failures=$((rm_failures + 1)); \
             printf 'RCH_CLEANUP_RM_FAILURE dir=%s kb=%s\\n' \"$dir\" \"$size_kb\" >&2; \
           fi; \
         else \
           remove_errors=$((remove_errors + 1)); rm_failures=$((rm_failures + 1)); \
           printf 'RCH_CLEANUP_RM_FAILURE dir=%s kb=%s\\n' \"$dir\" \"$size_kb\" >&2; \
         fi; \
           if ! rch_cleanup_source_candidate_end \"$dir\"; then \
             remove_errors=$((remove_errors + 1)); break; \
           fi; \
         done < \"$candidates\"; \
         {admission_pass}\
         rm -f \"$candidates\"; \
         if [ -d \"$base/offroot\" ]; then \
           find \"$base/offroot\" -mindepth 1 -maxdepth 1 -type d -empty -exec rmdir -- {{}} + 2>/dev/null || :; \
         fi; \
         rch_cleanup_measure_disk || {{ rch_cleanup_report unknown; printf 'RCH_CLEANUP_DISK_UNKNOWN final\\n' >&2; exit 1; }}; \
         rch_cleanup_report \"$available_kb\"; \
         if [ \"$remove_errors\" -gt 0 ]; then exit 1; fi",
        timing = rch_common::timing::shell_prefix(),
        scratch = rch_common::recovery_reserve::GC_SHELL_HELPERS,
        base = escaped_base,
        run_root = escaped_run_root,
        max_age_minutes = max_age_minutes,
        threshold_kb = threshold_kb,
        pressure_trigger_kb = pressure_trigger_kb,
        low_disk_permille = low_disk_permille,
        active_grace_minutes = active_grace_minutes,
        orphan_after_minutes = orphan_after_minutes,
        empty_run_dir_minutes = empty_run_dir_minutes,
        identity = rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
        disk_measurement = CLEANUP_DISK_MEASUREMENT,
        remove_dir = rch_common::stale_target_reap::tree_removal_fragment("\"$dir\""),
        activity_guard = CLEANUP_SOURCE_ACTIVITY_GUARD,
        source_guard = source_guard,
        source_transaction = CLEANUP_SOURCE_TRANSACTION,
        cargo_cache_prefix = rch_common::RCH_CARGO_CACHE_PREFIX,
    )
}

fn parse_cleanup_metrics(stdout: &str) -> Option<CleanupMetrics> {
    let line = stdout
        .lines()
        .find(|line| line.starts_with("RCH_CLEANUP_METRICS "))?;

    let mut removed_dirs = None;
    let mut freed_kb = None;
    let mut before_kb = None;
    let mut after_kb = None;
    let mut low_disk = None;
    let mut remove_errors = None;
    let mut held_dirs = None;

    for token in line.split_whitespace().skip(1) {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "removed" => removed_dirs = value.parse::<u64>().ok(),
            "freed_kb" => freed_kb = value.parse::<u64>().ok(),
            "before_kb" => before_kb = value.parse::<u64>().ok(),
            "after_kb" => after_kb = value.parse::<u64>().ok(),
            "low_disk" => low_disk = Some(value == "1"),
            "remove_errors" => remove_errors = value.parse::<u64>().ok(),
            "held" => held_dirs = value.parse::<u64>().ok(),
            _ => {}
        }
    }

    Some(CleanupMetrics {
        removed_dirs: removed_dirs.unwrap_or(0),
        freed_bytes: freed_kb.unwrap_or(0).saturating_mul(1024),
        free_before_gb: before_kb.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        free_after_gb: after_kb.map(|kb| kb as f64 / (1024.0 * 1024.0)),
        low_disk_mode: low_disk.unwrap_or(false),
        remove_errors: remove_errors.unwrap_or(0),
        held_dirs: held_dirs.unwrap_or(0),
    })
}

/// An age-only run needs no process inventory. Once the pressure pass
/// starts, require the same complete census as the periodic target sweep.
fn audit_admission_pass(
    worker: &WorkerId,
    result: &rch_common::CommandResult,
) -> anyhow::Result<()> {
    if result.stdout.lines().any(|line| {
        line.starts_with("RCH_REAP_PRESSURE start ") && line.ends_with(" reason=admission_line")
    }) {
        info!(%worker, "RCH_REAP_PRESSURE reason=admission_line");
        crate::stale_target_reap::audit_sweep_result(worker, result)?;
        anyhow::ensure!(
            result.stdout.lines().any(|line| {
                line.starts_with("RCH_REAP_PRESSURE final ")
                    && line.ends_with(" reason=admission_line")
            }),
            "worker {worker} returned an incomplete admission pressure report"
        );
    } else {
        // The pass does not start when a mount left it without candidates.
        crate::stale_target_reap::log_left_out(worker, &result.stdout);
    }
    Ok(())
}

/// Log what a finished sweep did and turn it into the worker's result. What a
/// sweep removed before it failed, or before its report turned out incomplete,
/// is gone all the same, so an error does not hide it (bd-06f7h). Without the
/// metrics line, as when the disk could not be measured at the start, nothing
/// is known.
fn settle_cleanup(
    worker_id: WorkerId,
    min_free_gb: u64,
    result: &rch_common::CommandResult,
    duration: Duration,
) -> CleanupResult {
    let metrics = parse_cleanup_metrics(&result.stdout);
    let summary = metrics.as_ref().map_or_else(
        || "metrics=unavailable".to_string(),
        |m| {
            format!(
                "removed={}, freed_mb={}, before_free_gb={:.2}, after_free_gb={}, low_disk={}, remove_errors={}, held={}",
                m.removed_dirs,
                m.freed_bytes / (1024 * 1024),
                m.free_before_gb,
                m.free_after_gb
                    .map_or_else(|| "unknown".to_string(), |free| format!("{free:.2}")),
                m.low_disk_mode,
                m.remove_errors,
                m.held_dirs
            )
        },
    );
    let audit = audit_admission_pass(&worker_id, result);
    let error = if result.exit_code == 0 {
        audit.err().map(|error| format!("{error:#} ({summary})"))
    } else {
        Some(format!(
            "Cleanup command failed with exit code {} ({summary}, stderr: {})",
            result.exit_code,
            result.stderr.trim()
        ))
    };
    match &error {
        None => {
            info!("Cache cleanup completed on worker {worker_id} in {duration:?} ({summary})");
            if let Some(hold) = first_hold(&result.stderr) {
                info!(
                    "Cache cleanup on worker {worker_id} kept {} cache(s) with a keep marker, a build's claim or a mount; first: {hold}",
                    metrics.as_ref().map_or(0, |m| m.held_dirs),
                );
            }
            if let Some(free) = metrics.as_ref().and_then(|m| m.free_after_gb)
                && free < min_free_gb as f64
            {
                warn!(
                    "Worker {worker_id} still below free-space threshold after cleanup: {free:.2}GB < {min_free_gb}GB"
                );
            }
        }
        Some(error) => warn!("Cache cleanup failed on worker {worker_id}: {error}"),
    }
    CleanupResult::new(worker_id, metrics.as_ref(), duration, error)
}

/// Cache cleanup scheduler service.
pub struct CacheCleanupScheduler {
    /// Worker pool reference.
    pool: WorkerPool,
    /// Configuration.
    config: CacheCleanupConfig,
    /// Last cleanup time per worker.
    last_cleanup: Arc<RwLock<HashMap<WorkerId, Instant>>>,
    /// Includes failed early attempts, so an unavailable worker or empty
    /// candidate set cannot turn pressure polling into an SSH storm.
    last_attempt: Arc<RwLock<HashMap<WorkerId, Instant>>>,
    /// First observed idle instant per worker (used for idle-threshold gating).
    idle_since: Arc<RwLock<HashMap<WorkerId, Instant>>>,
    /// SSH options for cleanup commands (throwaway fallback path).
    ssh_options: SshOptions,
    /// Shared SSH connection pool. When `Some`, cleanup commands run over a warm
    /// reused ControlMaster; when `None`, the legacy throwaway path is used.
    ssh_pool: Option<Arc<rch_common::SshPool>>,
}

impl CacheCleanupScheduler {
    /// Create a new cache cleanup scheduler.
    pub fn new(pool: WorkerPool, config: CacheCleanupConfig) -> Self {
        let defaults = SshOptions::default();
        let ssh_options = SshOptions {
            connect_timeout: scale_duration(defaults.connect_timeout),
            command_timeout: scale_duration(defaults.command_timeout),
            ..defaults
        };
        Self {
            pool,
            config,
            last_cleanup: Arc::new(RwLock::new(HashMap::new())),
            last_attempt: Arc::new(RwLock::new(HashMap::new())),
            idle_since: Arc::new(RwLock::new(HashMap::new())),
            ssh_options,
            ssh_pool: None,
        }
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
        if let Some(pool) = &self.ssh_pool {
            return pool
                .run_with_timeout(config, command, self.ssh_options.command_timeout)
                .await;
        }
        let mut ssh_client = SshClient::new(config.clone(), self.ssh_options.clone());
        ssh_client.connect().await?;
        let result = ssh_client.execute(command).await;
        let _ = ssh_client.disconnect().await;
        result
    }

    /// Start the cleanup scheduler.
    ///
    /// Returns a handle to the spawned task.
    pub fn start(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let scheduler = self;
        tokio::spawn(async move {
            if !scheduler.config.enabled {
                info!("Cache cleanup scheduler disabled");
                return;
            }

            info!(
                "Cache cleanup scheduler started (interval={}s, max_age={}h, min_free={}GB)",
                scheduler.config.interval_secs,
                scheduler.config.max_cache_age_hours,
                scheduler.config.min_free_gb
            );

            let scheduled_interval = Duration::from_secs(scheduler.config.interval_secs.max(1));
            let mut ticker = interval(scheduled_interval.min(PRESSURE_POLL_INTERVAL));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_scheduled = None;
            loop {
                ticker.tick().await;
                let now = Instant::now();
                let pass = if last_scheduled
                    .is_none_or(|last| now.saturating_duration_since(last) >= scheduled_interval)
                {
                    last_scheduled = Some(now);
                    CleanupPass::Scheduled
                } else {
                    CleanupPass::Pressure
                };
                let stats = scheduler.run_cleanup_cycle(pass).await;
                if stats.workers_cleaned > 0 || stats.errors > 0 {
                    info!(
                        "Cache cleanup cycle ({pass:?}): checked={}, cleaned={}, skipped={}, errors={}, freed={}MB",
                        stats.workers_checked,
                        stats.workers_cleaned,
                        stats.workers_skipped,
                        stats.errors,
                        stats.total_bytes_freed / (1024 * 1024)
                    );
                } else {
                    debug!("Cache cleanup cycle: no action needed");
                }
            }
        })
    }

    /// Run a single cleanup cycle across all workers.
    async fn run_cleanup_cycle(&self, pass: CleanupPass) -> CleanupStats {
        let mut stats = CleanupStats::default();
        let workers = self.pool.all_workers().await;

        for worker_state in workers {
            stats.workers_checked += 1;
            let worker_id = worker_state.config.read().await.id.clone();

            // Check if worker is eligible for cleanup
            if !self.is_worker_eligible(&worker_state).await {
                debug!("Worker {} not eligible for cleanup", worker_id);
                stats.workers_skipped += 1;
                continue;
            }

            let pressure_trigger = if pass == CleanupPass::Pressure {
                let Some(trigger) = self.pressure_cleanup_trigger(&worker_state).await else {
                    stats.workers_skipped += 1;
                    continue;
                };
                Some(trigger)
            } else {
                None
            };

            // Perform cleanup
            match self.cleanup_worker(&worker_state, pressure_trigger).await {
                Ok(result) => stats.add(&result),
                Err(e) => {
                    warn!("Failed to cleanup worker {}: {}", worker_id, e);
                    stats.errors += 1;
                }
            }
        }

        stats
    }

    /// Early cleanup starts as soon as the scheduler penalises the worker for
    /// disk: at its live warning floor, or once it can no longer admit a large
    /// build (floor plus its budget, 40 GiB by default), whichever is higher
    /// (bd-j49mw). After the age prune, idle target
    /// stores alone can be evicted up to this line (bd-7896d).
    async fn pressure_cleanup_trigger(&self, worker_state: &WorkerState) -> Option<u64> {
        let worker_id = worker_state.config.read().await.id.clone();
        if self
            .last_attempt
            .read()
            .await
            .get(&worker_id)
            .is_some_and(|last| last.elapsed() < PRESSURE_RETRY_INTERVAL)
        {
            return None;
        }
        // Use the same expiring, endpoint-bound observation as disk admission.
        // CPU telemetry or pressure reevaluation cannot refresh this evidence.
        let capacity = worker_state.disk_capacity_observation().await?;
        let free_gib = capacity.current_free_gib(worker_id.as_str())?;
        let policy = crate::disk_pressure::DiskPressurePolicyConfig::configured();
        let trigger = self
            .config
            .min_free_gb
            .max(policy.warning_free_gb.ceil() as u64)
            .max(worker_state.large_build_free_gib());
        (free_gib <= trigger).then_some(trigger)
    }

    /// Check if a worker is eligible for cleanup.
    async fn is_worker_eligible(&self, worker_state: &WorkerState) -> bool {
        let worker_id = worker_state.config.read().await.id.clone();
        if !worker_state.background_disk_recovery_allowed().await {
            debug!(
                "Worker {} is unavailable for background disk recovery, skipping cleanup",
                worker_id
            );
            self.idle_since.write().await.remove(&worker_id);
            return false;
        }

        // Placement gives a worker no new builds once it is critically short
        // of free space, but the builds it already runs can hold slots for
        // hours, and a ghost reservation holds one indefinitely. Requiring an
        // idle worker then keeps the sweep away from exactly the workers
        // that need it (2026-10-13: css swept three idle workers and skipped
        // every starved one). The script protects live trees itself (recent
        // activity, retention holds, the source registry), so a starved
        // worker is swept while it drains.
        // Registry pressure can precede a disk telemetry update, and a spent
        // reserve can await checked claim retirement after bytes were freed.
        // Both require recovery without waiting for idle slots. The worker
        // predicate above still enforces current endpoint, admin and circuit
        // evidence; neither condition authorizes deleting an active tree.
        let disk_starved = disk_starved(&worker_state.pressure_assessment().await)
            || worker_state.registry_storage_pressure().await.is_some();

        // Check if worker is busy (has active slots)
        let used_slots = worker_state.used_slots();
        if used_slots != 0 && !disk_starved {
            debug!(
                "Worker {} is busy ({} slots reserved), skipping cleanup",
                worker_id, used_slots
            );
            self.idle_since.write().await.remove(&worker_id);
            return false;
        }

        // Enforce idle threshold before cleanup.
        let idle_threshold = Duration::from_secs(self.config.idle_threshold_secs);
        if !idle_threshold.is_zero() && !disk_starved {
            let now = Instant::now();
            let idle_for = {
                let mut idle_since = self.idle_since.write().await;
                let first_idle = idle_since.entry(worker_id.clone()).or_insert(now);
                now.saturating_duration_since(*first_idle)
            };
            if idle_for < idle_threshold {
                debug!(
                    "Worker {} idle for {:?} (threshold {:?}), skipping cleanup",
                    worker_id, idle_for, idle_threshold
                );
                return false;
            }
        }

        // Recheck after the asynchronous telemetry/idle observations. The
        // actual SSH call also retains its revocable background permit.
        worker_state.background_disk_recovery_allowed().await
    }

    /// Perform cleanup on a single worker.
    async fn cleanup_worker(
        &self,
        worker_state: &WorkerState,
        pressure_trigger_gib: Option<u64>,
    ) -> anyhow::Result<CleanupResult> {
        let mut admission = worker_state
            .background_probe()
            .await
            .ok_or_else(|| anyhow::anyhow!("worker background connections are suspended"))?;
        let start = Instant::now();
        let config = worker_state.config.read().await.clone();
        let remote_base = staging_gc_base(&config, &self.config.remote_base)?;

        info!(
            "Starting cache cleanup on worker {} (max_age={}h, min_free={}GB, early_pressure_trigger={:?})",
            config.id,
            self.config.max_cache_age_hours,
            self.config.min_free_gb,
            pressure_trigger_gib
        );

        // Build cleanup command:
        // - baseline prune by age
        // - when below disk threshold, escalate and prune oldest caches until threshold is met
        let escaped_base = rch_common::ssh_utils::shell_escape_path_with_home(&remote_base)
            .ok_or_else(|| anyhow::anyhow!("Invalid remote_base: contains control characters"))?;
        let cleanup_script = if let Some(trigger) = pressure_trigger_gib {
            // Source caches retain their age threshold even on a worker
            // already below the emergency floor.
            build_cleanup_command_with_source_guard(
                escaped_base.as_ref(),
                REMOTE_RUN_ROOT,
                self.config.max_cache_age_hours,
                self.config.min_free_gb,
                placement_low_disk_permille(),
                &rch_common::stale_target_reap::source_claim_gc_guard_fragment(),
                Some(trigger),
            )
        } else {
            build_cleanup_command(
                escaped_base.as_ref(),
                REMOTE_RUN_ROOT,
                self.config.max_cache_age_hours,
                self.config.min_free_gb,
            )
        };
        let cleanup_script = rch_common::stale_target_reap::with_gc_recovery_reserve(
            rch_common::stale_target_reap::SOURCE_CLAIM_REGISTRY,
            &cleanup_script,
        );
        // The worker's login shell may be zsh, which neither word-splits nor
        // tolerates unmatched globs the way the POSIX script expects.
        let cleanup_cmd = format!("sh -c {}", shell_escape::escape(cleanup_script.into()));

        self.last_attempt
            .write()
            .await
            .insert(config.id.clone(), Instant::now());

        // Execute cleanup via SSH (pooled warm master when available).
        let result = admission
            .run(self.run_remote(&config, &cleanup_cmd))
            .await
            .ok_or_else(|| anyhow::anyhow!("cleanup cancelled by worker state change"))??;

        // Update last cleanup time
        {
            let mut last_cleanup = self.last_cleanup.write().await;
            last_cleanup.insert(config.id.clone(), Instant::now());
        }

        Ok(settle_cleanup(
            config.id,
            self.config.min_free_gb,
            &result,
            start.elapsed(),
        ))
    }

    /// Trigger immediate cleanup on a specific worker.
    pub async fn cleanup_worker_now(&self, worker_id: &WorkerId) -> anyhow::Result<CleanupResult> {
        let worker_state = self
            .pool
            .get(worker_id)
            .await
            .ok_or_else(|| anyhow::anyhow!("Worker {} not found", worker_id))?;

        self.cleanup_worker(&worker_state, None).await
    }

    /// Get cleanup status for all workers.
    pub async fn get_status(&self) -> HashMap<WorkerId, Option<Instant>> {
        let last_cleanup = self.last_cleanup.read().await;
        let workers = self.pool.all_workers().await;

        let mut status = HashMap::new();
        for worker in workers {
            let id = worker.config.read().await.id.clone();
            let last = last_cleanup.get(&id).copied();
            status.insert(id, last);
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;
    use rch_common::{CircuitState, WorkerConfig, WorkerStatus};

    #[test]
    fn test_cleanup_config_defaults() {
        let _guard = test_guard!();
        let config = CacheCleanupConfig::default();
        assert!(config.enabled);
        assert_eq!(config.interval_secs, 3600);
        assert_eq!(config.max_cache_age_hours, 72);
        assert_eq!(config.min_free_gb, 10);
        assert_eq!(config.idle_threshold_secs, 60);
        assert_eq!(config.remote_base, "/data/tmp/rch");
    }

    #[test]
    fn test_cleanup_stats_default() {
        let _guard = test_guard!();
        let stats = CleanupStats::default();
        assert_eq!(stats.workers_checked, 0);
        assert_eq!(stats.workers_cleaned, 0);
        assert_eq!(stats.workers_skipped, 0);
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.total_bytes_freed, 0);
    }

    #[test]
    fn test_cleanup_result_creation() {
        let _guard = test_guard!();
        let result = CleanupResult {
            worker_id: WorkerId::new("test-worker"),
            success: true,
            dirs_removed: Some(5),
            bytes_freed: Some(1024 * 1024 * 100),
            duration: Duration::from_secs(2),
            error: None,
        };

        assert!(result.success);
        assert_eq!(result.dirs_removed, Some(5));
        assert_eq!(result.bytes_freed, Some(104857600));
    }

    #[test]
    fn test_cleanup_result_failure() {
        let _guard = test_guard!();
        let result = CleanupResult {
            worker_id: WorkerId::new("failing-worker"),
            success: false,
            dirs_removed: None,
            bytes_freed: None,
            duration: Duration::from_millis(500),
            error: Some("SSH connection failed".to_string()),
        };

        assert!(!result.success);
        assert!(result.dirs_removed.is_none());
        assert!(result.bytes_freed.is_none());
        assert_eq!(result.error, Some("SSH connection failed".to_string()));
        assert_eq!(result.duration.as_millis(), 500);
    }

    #[test]
    fn test_cleanup_result_partial_info() {
        let _guard = test_guard!();
        // Result where we got some info but not all
        let result = CleanupResult {
            worker_id: WorkerId::new("partial-worker"),
            success: true,
            dirs_removed: Some(10),
            bytes_freed: None, // couldn't determine bytes
            duration: Duration::from_secs(5),
            error: None,
        };

        assert!(result.success);
        assert_eq!(result.dirs_removed, Some(10));
        assert!(result.bytes_freed.is_none());
    }

    #[test]
    fn test_cleanup_result_debug_format() {
        let _guard = test_guard!();
        let result = CleanupResult {
            worker_id: WorkerId::new("debug-worker"),
            success: true,
            dirs_removed: Some(3),
            bytes_freed: Some(1024),
            duration: Duration::from_millis(100),
            error: None,
        };

        let debug_str = format!("{:?}", result);
        assert!(debug_str.contains("debug-worker"));
        assert!(debug_str.contains("success: true"));
    }

    #[test]
    fn test_cleanup_result_clone() {
        let _guard = test_guard!();
        let result = CleanupResult {
            worker_id: WorkerId::new("clone-worker"),
            success: true,
            dirs_removed: Some(7),
            bytes_freed: Some(2048),
            duration: Duration::from_secs(1),
            error: None,
        };

        let cloned = result.clone();
        assert_eq!(cloned.worker_id, result.worker_id);
        assert_eq!(cloned.success, result.success);
        assert_eq!(cloned.dirs_removed, result.dirs_removed);
        assert_eq!(cloned.bytes_freed, result.bytes_freed);
    }

    #[test]
    fn test_cleanup_stats_accumulation() {
        let _guard = test_guard!();
        let mut stats = CleanupStats::default();

        // Simulate checking workers
        stats.workers_checked += 3;
        stats.workers_cleaned += 2;
        stats.workers_skipped += 1;
        stats.total_bytes_freed = 1024 * 1024 * 500; // 500MB
        stats.total_dirs_removed = 15;

        assert_eq!(stats.workers_checked, 3);
        assert_eq!(stats.workers_cleaned, 2);
        assert_eq!(stats.workers_skipped, 1);
        assert_eq!(stats.total_bytes_freed, 524288000);
        assert_eq!(stats.total_dirs_removed, 15);
    }

    #[test]
    fn test_cleanup_stats_with_errors() {
        let _guard = test_guard!();
        let stats = CleanupStats {
            workers_checked: 5,
            workers_cleaned: 2,
            workers_skipped: 1,
            errors: 2,
            ..Default::default()
        };

        assert_eq!(
            stats.workers_checked,
            stats.workers_cleaned + stats.workers_skipped + stats.errors
        );
    }

    #[test]
    fn test_cleanup_stats_debug_format() {
        let _guard = test_guard!();
        let stats = CleanupStats {
            workers_checked: 10,
            workers_cleaned: 8,
            workers_skipped: 1,
            errors: 1,
            total_bytes_freed: 1_000_000_000,
            total_dirs_removed: 50,
        };

        let debug_str = format!("{:?}", stats);
        assert!(debug_str.contains("workers_checked: 10"));
        assert!(debug_str.contains("workers_cleaned: 8"));
    }

    fn create_test_worker_config(id: &str) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "test.example.com".to_string(),
            user: "testuser".to_string(),
            identity_file: "/home/test/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    #[tokio::test]
    async fn test_worker_state_status_healthy() {
        let config = create_test_worker_config("healthy-worker");
        let worker_state = WorkerState::new(config);

        let status = worker_state.status().await;
        assert_eq!(status, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_worker_state_status_changes() {
        let config = create_test_worker_config("status-worker");
        let worker_state = WorkerState::new(config);

        // Initially healthy
        assert_eq!(worker_state.status().await, WorkerStatus::Healthy);

        // Set to draining
        worker_state.set_status(WorkerStatus::Draining).await;
        assert_eq!(worker_state.status().await, WorkerStatus::Draining);

        // Set to unreachable
        worker_state.set_status(WorkerStatus::Unreachable).await;
        assert_eq!(worker_state.status().await, WorkerStatus::Unreachable);
    }

    #[tokio::test]
    async fn test_worker_state_slots_availability() {
        let config = create_test_worker_config("slots-worker");
        let worker_state = WorkerState::new(config);

        // All slots available initially
        assert_eq!(worker_state.available_slots().await, 8);

        // Reserve some slots
        let reserved = worker_state.reserve_slots(3).await;
        assert!(reserved);
        assert_eq!(worker_state.available_slots().await, 5);

        // Release slots
        worker_state.release_slots(2).await;
        assert_eq!(worker_state.available_slots().await, 7);
    }

    #[tokio::test]
    async fn test_worker_state_circuit_state() {
        let config = create_test_worker_config("circuit-worker");
        let worker_state = WorkerState::new(config);

        // Circuit starts closed
        let circuit = worker_state.circuit_state().await;
        assert_eq!(circuit, Some(CircuitState::Closed));

        // Open circuit
        worker_state.open_circuit().await;
        assert_eq!(worker_state.circuit_state().await, Some(CircuitState::Open));

        // Half-open
        worker_state.half_open_circuit().await;
        assert_eq!(
            worker_state.circuit_state().await,
            Some(CircuitState::HalfOpen)
        );

        // Close again
        worker_state.close_circuit().await;
        assert_eq!(
            worker_state.circuit_state().await,
            Some(CircuitState::Closed)
        );
    }

    #[tokio::test]
    async fn test_cleanup_scheduler_creation() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig::default();

        let scheduler = CacheCleanupScheduler::new(pool, config);

        // Verify config is stored
        assert!(scheduler.config.enabled);
        assert_eq!(scheduler.config.interval_secs, 3600);
    }

    #[tokio::test]
    async fn test_cleanup_scheduler_disabled_config() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig {
            enabled: false,
            ..Default::default()
        };

        let scheduler = CacheCleanupScheduler::new(pool, config);
        assert!(!scheduler.config.enabled);
    }

    #[tokio::test]
    async fn test_cleanup_scheduler_custom_config() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig {
            enabled: true,
            interval_secs: 1800, // 30 minutes
            max_cache_age_hours: 24,
            min_free_gb: 20,
            idle_threshold_secs: 120,
            remote_base: "/var/rch/cache".to_string(),
        };

        let scheduler = CacheCleanupScheduler::new(pool, config);

        assert!(scheduler.config.enabled);
        assert_eq!(scheduler.config.interval_secs, 1800);
        assert_eq!(scheduler.config.max_cache_age_hours, 24);
        assert_eq!(scheduler.config.min_free_gb, 20);
        assert_eq!(scheduler.config.remote_base, "/var/rch/cache");
    }

    #[tokio::test]
    async fn test_cleanup_scheduler_get_status_empty() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig::default();

        let scheduler = CacheCleanupScheduler::new(pool, config);
        let status = scheduler.get_status().await;

        assert!(status.is_empty());
    }

    #[tokio::test]
    async fn test_cleanup_scheduler_get_status_with_workers() {
        let pool = WorkerPool::new();
        let config1 = create_test_worker_config("worker1");
        let config2 = create_test_worker_config("worker2");

        pool.add_worker(config1).await;
        pool.add_worker(config2).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool, cleanup_config);
        let status = scheduler.get_status().await;

        assert_eq!(status.len(), 2);
        // No cleanups yet, so all values should be None
        for (_, last_cleanup) in status {
            assert!(last_cleanup.is_none());
        }
    }

    #[tokio::test]
    async fn test_is_worker_eligible_healthy_idle() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("eligible-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig {
            idle_threshold_secs: 0,
            ..Default::default()
        };
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);

        let worker_state = pool.get(&WorkerId::new("eligible-worker")).await.unwrap();

        // Worker is healthy, all slots available, circuit closed
        let eligible = scheduler.is_worker_eligible(&worker_state).await;
        assert!(eligible);
    }

    #[tokio::test]
    async fn windows_cleanup_is_skipped_and_manual_cleanup_cannot_bypass_platform_guard() {
        let pool = WorkerPool::new();
        let mut config = create_test_worker_config("windows-cleanup");
        config.tags = vec!["os:WiNdOwS".into()];
        let worker_id = config.id.clone();
        pool.add_worker(config).await;
        let worker = pool.get(&worker_id).await.unwrap();
        let scheduler = CacheCleanupScheduler::new(
            pool,
            CacheCleanupConfig {
                idle_threshold_secs: 0,
                // Keep this regression local if the guard is removed:
                // command construction must fail before any SSH starts.
                remote_base: "/invalid\nroot".into(),
                ..Default::default()
            },
        );
        assert!(!scheduler.is_worker_eligible(&worker).await);
        let stats = scheduler.run_cleanup_cycle(CleanupPass::Scheduled).await;
        assert_eq!(stats.workers_checked, 1);
        assert_eq!(stats.workers_skipped, 1);
        assert_eq!(stats.workers_cleaned, 0);
        assert_eq!(stats.errors, 0);
        let error = scheduler.cleanup_worker_now(&worker_id).await.unwrap_err();
        assert!(error.to_string().contains("Windows collection"), "{error}");
        assert!(scheduler.last_cleanup.read().await.is_empty());
        assert!(scheduler.idle_since.read().await.is_empty());
        assert!(worker.background_probe().await.is_some());
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn manual_cleanup_rejects_unsafe_worker_root_before_ssh() {
        let pool = WorkerPool::new();
        let mut config = create_test_worker_config("unsafe-cleanup-root");
        config.remote_base = Some("/".into());
        let worker_id = config.id.clone();
        pool.add_worker(config).await;
        let worker = pool.get(&worker_id).await.unwrap();
        let scheduler = CacheCleanupScheduler::new(
            pool,
            CacheCleanupConfig {
                // A regression must fail locally rather than open SSH.
                remote_base: "/invalid\nroot".into(),
                ..Default::default()
            },
        );

        let error = scheduler.cleanup_worker_now(&worker_id).await.unwrap_err();
        assert!(
            error.to_string().contains("invalid staging cleanup root"),
            "{error}"
        );
        assert!(error.to_string().contains(worker_id.as_str()), "{error}");
        assert!(scheduler.last_cleanup.read().await.is_empty());
        assert!(worker.background_probe().await.is_some());
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_is_worker_eligible_respects_idle_threshold() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("idle-threshold-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig {
            idle_threshold_secs: 60,
            ..Default::default()
        };
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);
        let worker_state = pool
            .get(&WorkerId::new("idle-threshold-worker"))
            .await
            .unwrap();

        let eligible_first = scheduler.is_worker_eligible(&worker_state).await;
        assert!(!eligible_first);

        {
            let mut idle_since = scheduler.idle_since.write().await;
            idle_since.insert(
                WorkerId::new("idle-threshold-worker"),
                Instant::now() - Duration::from_secs(120),
            );
        }

        let eligible_after_threshold = scheduler.is_worker_eligible(&worker_state).await;
        assert!(eligible_after_threshold);
    }

    #[tokio::test]
    async fn pressure_cleanup_follows_the_warning_floor_on_the_build_disk() {
        use rch_common::WorkerCapabilities;

        let pool = WorkerPool::new();
        let scheduler = CacheCleanupScheduler::new(pool, CacheCleanupConfig::default());
        let worker = WorkerState::new(create_test_worker_config("pressure-floor"));
        // The derived trigger: a large build needs 40 GiB free.
        for (free, expected) in [
            (20.0, Some(40)),
            (25.0, Some(40)),
            (26.0, Some(40)),
            (40.0, Some(40)),
            (41.0, None),
        ] {
            worker
                .set_capabilities(WorkerCapabilities {
                    // An unrelated full /tmp must not select a healthy build disk.
                    disk_free_gb: Some(1.0),
                    disk_total_gb: Some(2.0),
                    build_disk_free_gb: Some(free),
                    build_disk_total_gb: Some(200.0),
                    ..Default::default()
                })
                .await;
            assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, expected);
        }

        // A larger configured cleanup floor still raises the trigger.
        let scheduler = CacheCleanupScheduler::new(
            WorkerPool::new(),
            CacheCleanupConfig {
                min_free_gb: 50,
                ..Default::default()
            },
        );
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, Some(50));
    }

    /// bd-j49mw: disk admission refuses test jobs on a worker that is still
    /// above its warning floor. Early cleanup must already be running wherever
    /// an unmeasured `cargo test` is refused, and must still stay away from a
    /// worker with more free space than the trigger.
    #[tokio::test]
    async fn pressure_cleanup_starts_before_disk_admission_refuses_a_cold_test() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};
        use rch_common::{
            CircuitBreakerConfig, CommandPriority, RequiredRuntime, SelectionConfig,
            SelectionRequest, WorkerCapabilities,
        };

        let request = SelectionRequest {
            project: "unmeasured-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            disk_observation_version: 0,
            disk_growth_version: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            job_mode: false,
            required_tools: Vec::new(),
            source_topology: None,
            isolated_source: false,
            hook_pid: None,
        };
        // Defaults, then an operator who raises the selection floor: the
        // trigger follows the floor that admission actually charges.
        for (selection, trigger_gib, admitted_from_gib) in [
            (SelectionConfig::default(), 40_u64, 25_u64),
            (
                SelectionConfig {
                    min_free_gb: Some(20.0),
                    ..Default::default()
                },
                50,
                35,
            ),
        ] {
            let selector = crate::selection::WorkerSelector::with_config(
                selection.clone(),
                CircuitBreakerConfig::default(),
            );
            let budget = selector
                .build_disk_budget(&request)
                .expect("an unmeasured cargo test carries a cold disk budget");
            let pool = WorkerPool::with_selection_config(&selection);
            let worker_id = WorkerId::new("admission-gap");
            pool.add_worker(create_test_worker_config(worker_id.as_str()))
                .await;
            let worker = pool.get(&worker_id).await.unwrap();
            let scheduler = CacheCleanupScheduler::new(pool, CacheCleanupConfig::default());
            let mut refused = 0_u64;
            for free in 0..=80_u64 {
                worker
                    .set_capabilities(WorkerCapabilities {
                        build_disk_free_gb: Some(free as f64),
                        build_disk_total_gb: Some(1000.0),
                        ..Default::default()
                    })
                    .await;
                let trigger = scheduler.pressure_cleanup_trigger(&worker).await;
                // The admission selection performs for this request
                // (`disk_headroom_availability`), on the same observation.
                let admission = DiskHeadroomAdmission {
                    requested_gib: u32::try_from(
                        budget
                            .max_growth_bytes
                            .div_ceil(rch_common::BuildDiskBudget::GIB),
                    )
                    .unwrap(),
                    floor_gib: budget
                        .min_free_bytes
                        .div_ceil(rch_common::BuildDiskBudget::GIB),
                    capacity: worker.disk_capacity_observation().await,
                    warm_policy: None,
                };
                match admission.check_after_completion(worker_id.as_str(), 0, 0, None) {
                    Err(DiskHeadroomRejection::Insufficient { .. }) => {
                        refused += 1;
                        assert_eq!(
                            trigger,
                            Some(trigger_gib),
                            "free={free} GiB: admission refuses a cold test, cleanup must start"
                        );
                    }
                    Ok(()) => {}
                    Err(other) => panic!("free={free} GiB: unexpected admission {other:?}"),
                }
                assert_eq!(
                    trigger.is_some(),
                    free <= trigger_gib,
                    "free={free} GiB, trigger={trigger:?}"
                );
            }
            assert_eq!(
                refused, admitted_from_gib,
                "admission refuses exactly below {admitted_from_gib} GiB"
            );
        }
    }

    #[tokio::test]
    async fn pressure_cleanup_needs_current_capacity_and_does_not_trust_cpu_refresh() {
        use rch_common::WorkerCapabilities;

        let worker = WorkerState::new(create_test_worker_config("pressure-evidence"));
        let scheduler =
            CacheCleanupScheduler::new(WorkerPool::new(), CacheCleanupConfig::default());
        for free in [None, Some(f64::NAN), Some(-1.0), Some(f64::INFINITY)] {
            worker
                .set_capabilities(WorkerCapabilities {
                    build_disk_free_gb: free,
                    build_disk_total_gb: Some(200.0),
                    ..Default::default()
                })
                .await;
            assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, None);
        }

        worker
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(20.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, Some(40));
        let mut config = create_test_worker_config("pressure-evidence");
        config.host = "replacement.example.com".into();
        worker.update_config(config).await;
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                build_disk_free_gb: Some(20.0),
                telemetry_fresh: true,
                ..Default::default()
            })
            .await;
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, None);
    }

    #[tokio::test]
    async fn pressure_cleanup_preserves_idle_gates_and_backs_off_after_any_attempt() {
        use rch_common::WorkerCapabilities;

        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("pressure-retry");
        pool.add_worker(create_test_worker_config(worker_id.as_str()))
            .await;
        let worker = pool.get(&worker_id).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        worker
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(20.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        let scheduler = CacheCleanupScheduler::new(pool, CacheCleanupConfig::default());
        let busy = scheduler.run_cleanup_cycle(CleanupPass::Pressure).await;
        assert_eq!(busy.workers_skipped, 1);
        assert_eq!(busy.errors, 0);
        assert!(scheduler.last_attempt.read().await.is_empty());

        worker.release_slots(1).await;
        let newly_idle = scheduler.run_cleanup_cycle(CleanupPass::Pressure).await;
        assert_eq!(newly_idle.workers_skipped, 1);
        assert_eq!(newly_idle.errors, 0);
        scheduler
            .idle_since
            .write()
            .await
            .insert(worker_id.clone(), Instant::now() - Duration::from_secs(120));
        assert!(scheduler.is_worker_eligible(&worker).await);
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, Some(40));

        scheduler
            .last_attempt
            .write()
            .await
            .insert(worker_id.clone(), Instant::now());
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, None);
        let deferred = scheduler.run_cleanup_cycle(CleanupPass::Pressure).await;
        assert_eq!(deferred.workers_skipped, 1);
        assert_eq!(deferred.errors, 0);
        scheduler.last_attempt.write().await.insert(
            worker_id,
            Instant::now() - PRESSURE_RETRY_INTERVAL - Duration::from_secs(1),
        );
        assert_eq!(scheduler.pressure_cleanup_trigger(&worker).await, Some(40));
    }

    #[tokio::test]
    async fn test_disk_slots_idle_worker_remains_eligible_for_cleanup() {
        let pool = WorkerPool::new();
        pool.add_worker(create_test_worker_config("disk-cleanup"))
            .await;
        let worker = pool.get(&WorkerId::new("disk-cleanup")).await.unwrap();
        let scheduler = CacheCleanupScheduler::new(
            pool,
            CacheCleanupConfig {
                idle_threshold_secs: 0,
                ..Default::default()
            },
        );
        assert!(worker.reserve_slots(2).await);
        for free_gb in [40.0, 10.0] {
            worker
                .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                    disk_free_gb: Some(free_gb),
                    ..Default::default()
                })
                .await;
            assert!(!scheduler.is_worker_eligible(&worker).await);
        }
        worker.release_slots(2).await;
        assert_eq!(worker.available_slots().await, 0);
        assert!(scheduler.is_worker_eligible(&worker).await);
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                disk_free_gb: Some(40.0),
                ..Default::default()
            })
            .await;
        assert_eq!(worker.available_slots().await, 3);
        assert!(scheduler.is_worker_eligible(&worker).await);
    }

    #[tokio::test]
    async fn test_disk_starved_worker_is_swept_while_its_builds_drain() {
        use crate::disk_pressure::{PressureAssessment, PressureState};
        let pool = WorkerPool::new();
        pool.add_worker(create_test_worker_config("starved")).await;
        let worker = pool.get(&WorkerId::new("starved")).await.unwrap();
        // The default idle threshold: a busy worker never satisfies it.
        let scheduler = CacheCleanupScheduler::new(pool, CacheCleanupConfig::default());
        assert!(worker.reserve_slots(1).await);
        let critical = |reason: &str| PressureAssessment {
            state: PressureState::Critical,
            reason_code: reason.to_string(),
            ..Default::default()
        };
        for reason in ["disk_ratio_below_critical", "disk_free_below_critical_gb"] {
            worker.set_pressure_assessment(critical(reason)).await;
            assert!(scheduler.is_worker_eligible(&worker).await, "{reason}");
        }
        // Critical for another reason, or merely tight, still waits for idle.
        for other in [
            critical("memory_pressure_critical"),
            critical("disk_io_saturated_with_low_headroom"),
            critical("disk_critical_without_fresh_telemetry"),
            PressureAssessment {
                state: PressureState::Warning,
                reason_code: "disk_ratio_below_warning".to_string(),
                ..Default::default()
            },
        ] {
            let reason = other.reason_code.clone();
            worker.set_pressure_assessment(other).await;
            assert!(!scheduler.is_worker_eligible(&worker).await, "{reason}");
        }
    }

    #[tokio::test]
    async fn confirmed_registry_pressure_bypasses_busy_and_idle_delays_only_for_recovery() {
        use crate::workers::RegistryStoragePressure;

        let pool = WorkerPool::new();
        pool.add_worker(create_test_worker_config("registry-recovery"))
            .await;
        let worker = pool.get(&WorkerId::new("registry-recovery")).await.unwrap();
        let scheduler = CacheCleanupScheduler::new(pool, CacheCleanupConfig::default());
        assert!(worker.reserve_slots(1).await);
        let endpoint = worker.endpoint_snapshot().await;
        let network = worker.background_probe().await.unwrap();
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert!(!scheduler.is_worker_eligible(&worker).await);

        for reason in [
            RegistryStoragePressure::NoSpace,
            RegistryStoragePressure::RecoveryPending,
        ] {
            assert!(
                worker
                    .record_registry_storage_pressure(&endpoint, &network, Some(reason))
                    .await
            );
            assert!(scheduler.is_worker_eligible(&worker).await);
            assert_eq!(worker.used_slots(), 1, "existing ownership is retained");
            assert_eq!(worker.status().await, WorkerStatus::Unreachable);
            assert!(
                !worker.reserve_slots(1).await,
                "recovery cannot admit builds"
            );
        }

        assert!(
            worker
                .record_registry_storage_pressure(&endpoint, &network, None)
                .await
        );
        assert!(!scheduler.is_worker_eligible(&worker).await);
    }

    #[tokio::test]
    async fn test_is_worker_eligible_unhealthy() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("unhealthy-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);

        let worker_state = pool.get(&WorkerId::new("unhealthy-worker")).await.unwrap();

        // Set worker to unreachable
        worker_state.set_status(WorkerStatus::Unreachable).await;

        let eligible = scheduler.is_worker_eligible(&worker_state).await;
        assert!(!eligible);
    }

    #[tokio::test]
    async fn test_is_worker_eligible_busy() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("busy-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);

        let worker_state = pool.get(&WorkerId::new("busy-worker")).await.unwrap();

        // Reserve some slots (worker is now busy)
        worker_state.reserve_slots(4).await;

        let eligible = scheduler.is_worker_eligible(&worker_state).await;
        assert!(!eligible);
    }

    #[tokio::test]
    async fn test_is_worker_eligible_circuit_open() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("circuit-open-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);

        let worker_state = pool
            .get(&WorkerId::new("circuit-open-worker"))
            .await
            .unwrap();

        // Open the circuit
        worker_state.open_circuit().await;

        let eligible = scheduler.is_worker_eligible(&worker_state).await;
        assert!(!eligible);
    }

    #[tokio::test]
    async fn test_is_worker_eligible_draining() {
        let pool = WorkerPool::new();
        let config = create_test_worker_config("draining-worker");
        pool.add_worker(config).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool.clone(), cleanup_config);

        let worker_state = pool.get(&WorkerId::new("draining-worker")).await.unwrap();

        // Set to draining
        worker_state.set_status(WorkerStatus::Draining).await;

        let eligible = scheduler.is_worker_eligible(&worker_state).await;
        assert!(!eligible);
    }

    #[tokio::test]
    async fn test_cleanup_worker_now_not_found() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool, config);

        let result = scheduler
            .cleanup_worker_now(&WorkerId::new("nonexistent"))
            .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Worker nonexistent not found")
        );
    }

    #[tokio::test]
    async fn test_run_cleanup_cycle_empty_pool() {
        let pool = WorkerPool::new();
        let config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool, config);

        let stats = scheduler.run_cleanup_cycle(CleanupPass::Scheduled).await;

        assert_eq!(stats.workers_checked, 0);
        assert_eq!(stats.workers_cleaned, 0);
        assert_eq!(stats.workers_skipped, 0);
        assert_eq!(stats.errors, 0);
    }

    #[tokio::test]
    async fn test_run_cleanup_cycle_all_skipped() {
        let pool = WorkerPool::new();
        // Add workers that will be skipped (busy)
        let config1 = create_test_worker_config("busy-worker1");
        let config2 = create_test_worker_config("busy-worker2");
        pool.add_worker(config1).await;
        pool.add_worker(config2).await;

        // Make workers busy
        let worker1 = pool.get(&WorkerId::new("busy-worker1")).await.unwrap();
        let worker2 = pool.get(&WorkerId::new("busy-worker2")).await.unwrap();
        worker1.reserve_slots(4).await;
        worker2.reserve_slots(4).await;

        let cleanup_config = CacheCleanupConfig::default();
        let scheduler = CacheCleanupScheduler::new(pool, cleanup_config);

        let stats = scheduler.run_cleanup_cycle(CleanupPass::Scheduled).await;

        assert_eq!(stats.workers_checked, 2);
        assert_eq!(stats.workers_cleaned, 0);
        assert_eq!(stats.workers_skipped, 2);
        assert_eq!(stats.errors, 0);
    }

    #[test]
    fn test_cleanup_config_custom_values() {
        let _guard = test_guard!();
        let config = CacheCleanupConfig {
            enabled: false,
            interval_secs: 7200,
            max_cache_age_hours: 168, // 1 week
            min_free_gb: 50,
            idle_threshold_secs: 300,
            remote_base: "/custom/path".to_string(),
        };

        assert!(!config.enabled);
        assert_eq!(config.interval_secs, 7200);
        assert_eq!(config.max_cache_age_hours, 168);
        assert_eq!(config.min_free_gb, 50);
        assert_eq!(config.idle_threshold_secs, 300);
        assert_eq!(config.remote_base, "/custom/path");
    }

    #[test]
    fn test_cleanup_result_with_large_values() {
        let _guard = test_guard!();
        let result = CleanupResult {
            worker_id: WorkerId::new("large-cleanup"),
            success: true,
            dirs_removed: Some(1000),
            bytes_freed: Some(1024 * 1024 * 1024 * 10), // 10GB
            duration: Duration::from_secs(120),         // 2 minutes
            error: None,
        };

        assert!(result.success);
        assert_eq!(result.dirs_removed, Some(1000));
        assert_eq!(result.bytes_freed, Some(10737418240));
        assert_eq!(result.duration.as_secs(), 120);
    }

    #[test]
    fn test_cleanup_stats_large_accumulation() {
        let _guard = test_guard!();
        // Simulate large-scale cleanup
        let stats = CleanupStats {
            workers_checked: 100,
            workers_cleaned: 95,
            workers_skipped: 3,
            errors: 2,
            total_bytes_freed: 1024 * 1024 * 1024 * 500, // 500GB
            total_dirs_removed: 5000,
        };

        assert_eq!(stats.workers_checked, 100);
        assert_eq!(stats.total_bytes_freed, 536870912000);
        assert_eq!(stats.total_dirs_removed, 5000);
    }

    #[test]
    fn test_parse_cleanup_metrics_parses_emitted_line() {
        let _guard = test_guard!();
        let stdout = "noise\nRCH_REAP_RM 1024 pressure /cache/RCH_CLEANUP_METRICS removed=99/.rch-target\n\
                      RCH_CLEANUP_METRICS removed=4 freed_kb=2048 before_kb=4096 after_kb=6144 low_disk=1 remove_errors=2\n";
        let metrics = parse_cleanup_metrics(stdout).expect("expected parse result");
        assert_eq!(metrics.removed_dirs, 4);
        assert_eq!(metrics.freed_bytes, 2 * 1024 * 1024);
        assert!((metrics.free_before_gb - (4096.0 / (1024.0 * 1024.0))).abs() < f64::EPSILON);
        assert_eq!(metrics.free_after_gb, Some(6144.0 / (1024.0 * 1024.0)));
        assert!(metrics.low_disk_mode);
        assert_eq!(metrics.remove_errors, 2);
    }

    #[cfg(unix)]
    #[test]
    fn retained_source_gc_guard_holds_markers_and_ancestors_without_erasure() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        // Removed afterwards: kept on a worker, the markers in it would hold
        // the whole mirror for good (bd-q7vsu).
        let fixture = tempfile::Builder::new()
            .prefix("retained-source-gc-")
            .tempdir()
            .unwrap();
        let directory = fixture.path().to_owned();
        let ancestor = directory.join("parent with ' quoted name");
        let retained = ancestor.join("retained source");
        let malformed = directory.join("malformed-marker");
        let ordinary = directory.join("ordinary-unmarked");
        for path in [&retained, &malformed, &ordinary] {
            std::fs::create_dir_all(path).unwrap();
        }
        let sentinel = retained.join("original-input");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&sentinel)
            .unwrap()
            .write_all(b"original retained bytes")
            .unwrap();
        // A dangling metadata symlink is a hold without following its target.
        // Marker contents are not asserted as a valid source seal by this gate.
        symlink("metadata-not-a-path", retained.join(".rch-retention-v1")).unwrap();
        let beneath_retained = retained.join("nested/target");
        std::fs::create_dir_all(&beneath_retained).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(malformed.join(".rch-retention-v1"))
            .unwrap();
        let script = format!("{RETAINED_SOURCE_GC_GUARD}\nrch_retained_source_gc_hold \"$1\"");
        for (path, held) in [
            (&retained, true),
            (&beneath_retained, true),
            (&ancestor, true),
            (&malformed, true),
            (&ordinary, false),
        ] {
            // Execute the actual production predicate, not the deleting sweep.
            // This is local filesystem policy coverage, not worker GC proof.
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "retention-guard"])
                .arg(path)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(if held { 0 } else { 1 }));
            assert_eq!(
                std::fs::read(&sentinel).unwrap(),
                b"original retained bytes"
            );
        }
        let absent = directory.join("absent-probe-root");
        let unknown = std::process::Command::new("sh")
            .args(["-c", &script, "retention-guard"])
            .arg(absent)
            .output()
            .unwrap();
        assert_eq!(unknown.status.code(), Some(2));
        assert!(
            String::from_utf8(unknown.stderr)
                .unwrap()
                .contains("RCH_CLEANUP_RETENTION_UNKNOWN")
        );
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"original retained bytes"
        );
    }

    #[cfg(target_os = "linux")]
    fn source_transaction_fixture(
        body: &str,
    ) -> (std::process::Output, std::path::PathBuf, tempfile::TempDir) {
        use std::io::Write;

        let fixture = tempfile::Builder::new()
            .prefix("cleanup-source-transaction-")
            .tempdir()
            .unwrap();
        let directory = fixture.path().canonicalize().unwrap();
        let candidate = directory.join("parent with ' quote/candidate");
        std::fs::create_dir_all(&candidate).unwrap();
        let mut original = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(candidate.join("original-input"))
            .unwrap();
        original.write_all(b"preserved cleanup input").unwrap();
        original
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(10 * 60))
            .unwrap();
        // Execute the real GNU/Linux transaction with an owned fixture registry,
        // never the deleting sweep or
        // the production registry. This is local policy coverage, not a worker
        // lifecycle, SDK, transport, crash recovery or performance assertion.
        let script = format!(
            "{}\n{CLEANUP_SOURCE_ACTIVITY_GUARD}\n{CLEANUP_SOURCE_TRANSACTION}\n\
             set -eu; candidate=$1;\n{body}",
            rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(
                directory.join("claims").to_str().unwrap(),
            ),
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "cleanup-source-transaction"])
            .arg(&candidate)
            .arg(&directory)
            .output()
            .unwrap();
        assert_eq!(
            std::fs::read(candidate.join("original-input")).unwrap(),
            b"preserved cleanup input"
        );
        (output, directory, fixture)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_checks_activity_under_its_claim_without_the_registry_lock() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
checked=0;
rch_cleanup_source_activity() {
    flock -n "$__gc_source_registry/metadata.lock" true || exit 10;
    rch_claim_record_valid "$__gc_reservation" || exit 11;
    [ "$1" = "$candidate" ] || exit 12;
    checked=1;
};
rch_cleanup_source_candidate_begin "$candidate";
[ "$checked" -eq 1 ];
claim=$__gc_reservation;
rch_claim_record_valid "$claim";
[ "$(cat "$claim")" = "$candidate" ];
flock -n "$__gc_source_registry/metadata.lock" true;
rch_cleanup_source_candidate_end "$candidate";
[ ! -e "$claim" ];
rch_claim_record_valid "$__gc_source_registry/released/${claim##*/}";
[ "$(cat "$__gc_source_registry/released/${claim##*/}")" = "$candidate" ];
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read_dir(directory.join("claims/released"))
                .unwrap()
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_late_marker_prevents_a_gc_claim() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
if rch_retained_source_gc_hold "$candidate"; then exit 10; else [ "$?" -eq 1 ]; fi;
ln -s 'retention-metadata-not-a-path' "$candidate/.rch-retention-v1";
if rch_cleanup_source_candidate_begin "$candidate"; then exit 11; else [ "$?" -eq 1 ]; fi;
[ -z "$__gc_reservation" ];
[ ! -e "$__gc_source_registry/released" ];
for record in "$__gc_source_registry"/*.claim "$__gc_source_registry"/*.pending; do
    [ ! -e "$record" ] && [ ! -L "$record" ];
done;
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        assert_late_marker_is_named(&output, &directory);
        assert!(!directory.join("claims/released").exists());
        assert!(
            std::fs::symlink_metadata(
                directory.join("parent with ' quote/candidate/.rch-retention-v1")
            )
            .unwrap()
            .file_type()
            .is_symlink()
        );
    }

    /// The sweep reports a marker that it did not see on its first look.
    #[cfg(target_os = "linux")]
    fn assert_late_marker_is_named(output: &std::process::Output, directory: &std::path::Path) {
        let candidate = directory.join("parent with ' quote/candidate");
        let line = format!(
            "RCH_CLEANUP_RETENTION_HOLD {}\n",
            hold_line(&candidate, ".rch-retention-v1")
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
    }

    /// A marker can appear when the sweep has just claimed the folder. Then the
    /// sweep gives its claim back and names the marker.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_returns_its_claim_when_a_marker_follows_it() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
rch_gc_reserve_claim() {
    [ "$1" = bind ] || return 0;
    ln -s 'retention-metadata-not-a-path' "$candidate/.rch-retention-v1";
};
if rch_cleanup_source_candidate_begin "$candidate"; then exit 10; else [ "$?" -eq 1 ]; fi;
[ "$rch_cleanup_held" -eq 1 ];
[ -z "$__gc_reservation" ];
set -- "$__gc_source_registry"/released/fc-*.claim;
[ "$#" -eq 1 ];
[ -f "$1" ];
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        assert_late_marker_is_named(&output, &directory);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_preserves_active_ancestor_claim() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
mkdir "$__gc_source_registry";
root=$(cd "$candidate/.." && pwd -P);
actual=$(printf '%s\n' "$root" | sha256sum); digest=${actual%% *};
claim="$__gc_source_registry/ca01.$digest.claim";
exec 9>"$__gc_source_registry/metadata.lock"; flock -x 9;
rch_claim_write_atomic "$__gc_source_registry" "$claim" "$digest" "$root";
exec 9>&-;
if rch_cleanup_source_candidate_begin "$candidate"; then exit 10; else [ "$?" -eq 1 ]; fi;
[ "$rch_cleanup_held" -eq 1 ];
rch_claim_record_valid "$claim";
[ "$(cat "$claim")" = "$root" ];
[ ! -e "$__gc_source_registry/released" ];
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.matches("RCH_CLEANUP_SOURCE_HOLD ").count(),
            1,
            "{stderr}"
        );
        assert!(
            !stderr.contains("RCH_CLEANUP_SOURCE_OWNERSHIP_UNAVAILABLE"),
            "{stderr}"
        );
        assert_eq!(
            std::fs::read_dir(directory.join("claims")).unwrap().count(),
            2
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_rechecks_writes_during_metadata_admission() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
early=$(find "$candidate" -type f -mmin -5 -print -quit);
[ -z "$early" ];
mkdir "$__gc_source_registry";
exec 9>"$__gc_source_registry/metadata.lock"; flock -x 9;
(
    exec 9>&-;
    if rch_cleanup_source_candidate_begin "$candidate"; then exit 10;
    else [ "$?" -eq 1 ]; fi;
    [ -z "$__gc_reservation" ];
) &
child=$!;
rch_test_process_identity() {
    if IFS= read -r rch_test_stat < "/proc/$1/stat"; then :; else return 1; fi;
    rch_test_fields=${rch_test_stat##*) };
    set -- $rch_test_fields;
    [ "$#" -ge 20 ] || return 1;
    rch_test_parent=$2;
    shift 19;
    printf '%s:%s\n' "$rch_test_parent" "$1";
};
child_identity=$(rch_test_process_identity "$child");
attempt=0;
waiter_seen=0;
while [ "$waiter_seen" -eq 0 ]; do
    [ "$(rch_test_process_identity "$child")" = "$child_identity" ] || exit 12;
    if [ -r "/proc/$child/task/$child/children" ]; then
        children=$(cat "/proc/$child/task/$child/children");
    else
        # Some Linux /proc mounts omit the optional task/children interface.
        # Enumerate only this still-owned parent's direct children instead.
        children="";
        for process_dir in /proc/[0-9]*; do
            process_id=${process_dir##*/};
            if process_identity=$(rch_test_process_identity "$process_id" 2>/dev/null) &&
               [ "${process_identity%%:*}" = "$child" ]; then
                children="$children $process_id";
            fi;
        done;
    fi;
    [ "$(rch_test_process_identity "$child")" = "$child_identity" ] || exit 12;
    for waiter in $children; do
        if waiter_identity=$(rch_test_process_identity "$waiter" 2>/dev/null) &&
           [ "${waiter_identity%%:*}" = "$child" ] &&
           name=$(cat "/proc/$waiter/comm") && [ "$name" = flock ] &&
           descriptor=$(readlink "/proc/$waiter/fd/8") &&
           [ "$descriptor" = "$__gc_source_registry/metadata.lock" ] &&
           [ "$(rch_test_process_identity "$waiter")" = "$waiter_identity" ]; then
            waiter_seen=1; break;
        fi;
    done;
    [ "$waiter_seen" -eq 0 ] || break;
    [ "$attempt" -lt 200 ] || exit 11;
    attempt=$((attempt + 1)); sleep 0.01;
done;
(set -C; printf 'late input' > "$candidate/late-input");
exec 9>&-;
wait "$child";
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("reason=recent"),
            "{output:?}"
        );
        assert_eq!(
            std::fs::read(directory.join("parent with ' quote/candidate/late-input")).unwrap(),
            b"late input"
        );
        assert_eq!(
            std::fs::read_dir(directory.join("claims/released"))
                .unwrap()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_source_activity_keeps_recent_inputs_and_reports_missing_inspection() {
        use std::io::Write;

        let directory = tempfile::Builder::new()
            .prefix("cleanup-source-activity-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let directory = directory.canonicalize().unwrap();
        let original = directory.join("original-input");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&original)
            .unwrap()
            .write_all(b"recent original bytes")
            .unwrap();
        let script =
            format!("{CLEANUP_SOURCE_ACTIVITY_GUARD}\nrch_cleanup_source_activity \"$1\" 5");
        for (candidate, expected) in [(&directory, 1), (&directory.join("absent-probe"), 2)] {
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "activity-guard"])
                .arg(candidate)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            assert_eq!(std::fs::read(&original).unwrap(), b"recent original bytes");
            let diagnostics = String::from_utf8_lossy(&output.stderr);
            assert!(diagnostics.contains(if expected == 1 {
                "RCH_CLEANUP_ACTIVITY_HOLD"
            } else {
                "RCH_CLEANUP_ACTIVITY_UNKNOWN"
            }));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_activity_keeps_live_cwd_and_classifies_a_real_zombie() {
        use std::io::{BufRead, Write};
        use std::process::{Command, Stdio};

        let directory = tempfile::Builder::new()
            .prefix("cleanup-process-cwd-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let directory = directory.canonicalize().unwrap();
        let original = directory.join("original-input");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&original)
            .unwrap()
            .write_all(b"original process input")
            .unwrap();
        let script = format!("{CLEANUP_SOURCE_ACTIVITY_GUARD}\nrch_cleanup_cwds \"$1\"");
        // The real scan, narrowed to one process: this test's user may not be
        // able to read the others. The scan names every process on the host.
        let scan = |shell: &str, pid: u32| {
            let (_, path) = activity_guard_stubs(&[(
                "find",
                &format!(
                    "while case $1 in /proc/*) true;; *) false;; esac; do shift; done\n\
                     exec /usr/bin/find /proc/{pid}/cwd \"$@\""
                ),
            )]);
            Command::new(shell)
                .args(["-c", &script, "one-process-scan"])
                .arg(&directory)
                .env("PATH", path)
                .output()
                .unwrap()
        };

        // A process that is not there proves nothing, under both shells.
        for shell in ["sh", "bash"] {
            let output = scan(shell, u32::MAX);
            assert_eq!(output.status.code(), Some(4), "{shell}: {output:?}");
        }

        // Do not reap before inspection: the kernel must actually report Z.
        let mut zombie = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let proc = std::path::PathBuf::from(format!("/proc/{}", zombie.id()));
        let mut observed_zombie = false;
        for _ in 0..200 {
            let status = std::fs::read_to_string(proc.join("status")).unwrap();
            observed_zombie = status.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("Z")
            });
            if observed_zombie {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = scan("sh", zombie.id());
        assert!(zombie.wait().unwrap().success());
        assert!(observed_zombie, "the real kernel zombie was not observed");
        assert_eq!(output.status.code(), Some(0), "{output:?}");

        let mut live = Command::new("sh")
            .args([
                "-c",
                "cd \"$1\"; printf 'ready\\n'; read release",
                "live-cwd",
            ])
            .arg(&directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        std::io::BufReader::new(live.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let output = scan("sh", live.id());
        live.stdin
            .as_mut()
            .unwrap()
            .write_all(b"release\n")
            .unwrap();
        assert!(live.wait().unwrap().success());
        assert_eq!(ready, "ready\n");
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert_eq!(std::fs::read(&original).unwrap(), b"original process input");
    }

    /// Put stub executables first on PATH, so the guard meets the sudo (and
    /// find) of a worker where the ssh user is not root, on any test host.
    #[cfg(target_os = "linux")]
    fn activity_guard_stubs(stubs: &[(&str, &str)]) -> (std::path::PathBuf, String) {
        use std::os::unix::fs::PermissionsExt;

        let bin = tempfile::Builder::new()
            .prefix("cleanup-stub-bin-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        for (name, body) in stubs {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        (bin, path)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_activity_rests_an_unreadable_cwd_on_the_root_scan_verdict() {
        let candidate = tempfile::Builder::new()
            .prefix("cleanup-unreadable-cwd-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep()
            .canonicalize()
            .unwrap();
        let script =
            format!("{CLEANUP_SOURCE_ACTIVITY_GUARD}\nrch_cleanup_source_activity \"$1\" 5");
        // The first process reads as another user's, whatever user runs this
        // test. The other use of find looks for recent files.
        let unreadable = "case \"$1\" in\n\
             /proc/*) echo '/proc/1 ';;\n\
             *) exec /usr/bin/find \"$@\";;\n\
             esac";
        for (sudo_status, expected, diagnostic) in [
            (0, 0, None),
            (3, 1, Some("RCH_CLEANUP_ACTIVITY_HOLD")),
            // sudo refused, absent, or a scan that could not finish.
            (1, 2, Some("RCH_CLEANUP_ACTIVITY_UNKNOWN")),
            (127, 2, Some("RCH_CLEANUP_ACTIVITY_UNKNOWN")),
            (4, 2, Some("RCH_CLEANUP_ACTIVITY_UNKNOWN")),
        ] {
            let (bin, path) = activity_guard_stubs(&[
                ("find", unreadable),
                (
                    "sudo",
                    &format!(
                        "printf '%s\\n' \"$1\" \"$#\" \"${{6}}\" >> \"$(dirname \"$0\")/calls\"\nexit {sudo_status}"
                    ),
                ),
            ]);
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "activity-guard"])
                .arg(&candidate)
                .env("PATH", path)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            match diagnostic {
                Some(line) => assert!(stderr.contains(line), "{output:?}"),
                None => assert!(!stderr.contains("RCH_CLEANUP_ACTIVITY"), "{output:?}"),
            }
            // One non-interactive scan per candidate, handed the path as data.
            assert_eq!(
                std::fs::read_to_string(bin.join("calls")).unwrap(),
                format!("-n\n6\n{}\n", candidate.display())
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_root_scan_finds_a_live_cwd_and_never_calls_an_unreadable_process_idle() {
        use std::process::{Command, Stdio};

        const SUDO: &str = "[ \"$1\" = -n ] || exit 64\nshift\nexec \"$@\"";
        let parent = tempfile::Builder::new()
            .prefix("cleanup-root-scan-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep()
            .canonicalize()
            .unwrap();
        // Quoting matters: this path must match only as a literal.
        let candidate = parent.join("mirror [a] *");
        let nested = candidate.join("src");
        let neighbour = parent.join("mirror [a] *-next");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&neighbour).unwrap();
        let script = format!("{CLEANUP_SOURCE_ACTIVITY_GUARD}\nrch_cleanup_cwds \"$@\"");
        // The ssh user's own scan and the one through sudo give one verdict.
        let scan = |path: &str| {
            let [own, as_root] = [&[][..], &["sudo", "-n"]].map(|through: &[&str]| {
                Command::new("sh")
                    .args(["-c", &script, "root-scan"])
                    .arg(&candidate)
                    .args(through)
                    .env("PATH", path)
                    .output()
                    .unwrap()
                    .status
                    .code()
            });
            assert_eq!(own, as_root);
            as_root
        };
        let sleeper = |cwd: &std::path::Path| {
            Command::new("sleep")
                .arg("120")
                .current_dir(cwd)
                .stdin(Stdio::null())
                .spawn()
                .unwrap()
        };
        // As root, a readable CWD is real and every other process reads clean.
        let (_, as_root) = activity_guard_stubs(&[
            ("sudo", SUDO),
            (
                "find",
                "/usr/bin/find \"$@\" 2>/dev/null | while read -r p c; do\n\
                 printf '%s %s\\n' \"$p\" \"${c:-/}\"\n\
                 done",
            ),
        ]);
        assert_eq!(scan(as_root.as_str()), Some(0));
        for (cwd, expected) in [(&candidate, 3), (&nested, 3), (&neighbour, 0)] {
            let mut planted = sleeper(cwd);
            let verdict = scan(as_root.as_str());
            planted.kill().unwrap();
            planted.wait().unwrap();
            assert_eq!(verdict, Some(expected), "{cwd:?}");
        }

        // A live process root still cannot read is not idle; once it is a
        // kernel zombie the same failed read is no evidence of activity.
        let mut unreadable = sleeper(&parent);
        let (_, fails_for_one) = activity_guard_stubs(&[
            ("sudo", SUDO),
            (
                "find",
                &format!(
                    "/usr/bin/find \"$@\" 2>/dev/null | while read -r p c; do\n\
                     case \"$p\" in /proc/{}) c=;; *) c=${{c:-/}};; esac\n\
                     printf '%s %s\\n' \"$p\" \"$c\"\n\
                     done",
                    unreadable.id()
                ),
            ),
        ]);
        let live_verdict = scan(fails_for_one.as_str());
        unreadable.kill().unwrap();
        let status = format!("/proc/{}/status", unreadable.id());
        for _ in 0..200 {
            let state = std::fs::read_to_string(&status).unwrap();
            if state.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("Z")
            }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let zombie_verdict = scan(fails_for_one.as_str());
        unreadable.wait().unwrap();
        assert_eq!(live_verdict, Some(4));
        assert_eq!(zombie_verdict, Some(0));

        // A find that lists nothing did not scan anything.
        let (_, no_listing) = activity_guard_stubs(&[("sudo", SUDO), ("find", "exit 1")]);
        assert_eq!(scan(no_listing.as_str()), Some(4));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_source_transaction_failed_retirement_keeps_durable_claim() {
        let _guard = test_guard!();
        let (output, directory, _fixture) = source_transaction_fixture(
            r#"
mkdir "$__gc_source_registry";
ln -s "$2" "$__gc_source_registry/released";
printf '%s\n' 'real recent input' > "$candidate/late-input";
if rch_cleanup_source_candidate_begin "$candidate"; then exit 10; else [ "$?" -eq 3 ]; fi;
rch_claim_record_valid "$__gc_reservation";
[ "$(cat "$__gc_reservation")" = "$candidate" ];
flock -n "$__gc_source_registry/metadata.lock" true;
"#,
        );
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("RCH_CLEANUP_SOURCE_RETIREMENT_FAILED")
        );
        assert!(
            std::fs::symlink_metadata(directory.join("claims/released"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_dir(directory.join("claims")).unwrap().count(),
            3
        );
    }

    #[test]
    fn test_build_cleanup_command_contains_threshold_and_marker() {
        let _guard = test_guard!();
        let command = build_cleanup_command("'/tmp/rch'", REMOTE_RUN_ROOT, 72, 10);
        assert!(command.contains("threshold_kb=10485760"));
        assert!(command.contains("low_disk_permille=70"));
        assert!(command.contains("ratio_kb=$((total_kb / 1000 * low_disk_permille))"));
        assert!(command.contains("active_grace_minutes=5"));
        assert!(command.contains("-mmin -\"$active_grace_minutes\""));
        assert!(command.contains("case \"$dir\" in \"$base\"/*)"));
        assert!(command.contains("if { rm -rf -- \"$dir\""));
        assert!(command.contains("remove_errors=$((remove_errors + 1))"));
        assert!(command.contains("if [ \"$remove_errors\" -gt 0 ]; then exit 1; fi"));
        assert!(command.contains("RCH_CLEANUP_METRICS"));
        assert!(command.contains("low_disk"));
        assert!(command.contains("remove_errors"));
        assert!(command.contains("pressure_trigger_kb=0;"));
        assert!(!command.contains("reason=admission_line"));

        let early = build_cleanup_command_with_source_guard(
            "'/tmp/rch'",
            REMOTE_RUN_ROOT,
            72,
            10,
            70,
            &rch_common::stale_target_reap::source_claim_gc_guard_fragment(),
            Some(40),
        );
        assert!(
            early.contains("threshold_kb=0; pressure_trigger_kb=41943040; low_disk_permille=0;")
        );
        assert!(early.contains(r#"\( -name ".rch-target-*-pool-*" -o -name ".rch-target" \)"#));
        assert!(early.contains("__want_kb=$pressure_trigger_kb;"));
        let pass = early.split_once("RCH_REAP_PRESSURE start").unwrap().1;
        assert!(pass.contains("reason=admission_line"));
        assert_eq!(
            pass.matches("__gc_source_recent_activity \"$d\" 60;")
                .count(),
            2
        );
        let gate = pass.find("__gc_gates_ok \"$d\"").unwrap();
        let claim = pass.find("__gc_source_begin \"$d\"").unwrap();
        let check = pass.find("if ! __under_pressure;").unwrap();
        let remove = pass.find("rm -rf -- \"$d\"").unwrap();
        assert!(gate < claim && claim < check && check < remove);
        assert!(pass[check..remove].contains("__gc_source_end"));
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_propagates_policy_to_embedded_observers_over_worker_environment() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("private empty cache");
        let runs = tempfile::tempdir().expect("private empty process records");
        let scale = rch_common::timing::configured().env_value();
        // Empty owned trees require no source transaction and never touch
        // the host's registry or process records.
        let cleanup = build_cleanup_command_with_source_guard(
            &shell_escape::escape(base.path().to_string_lossy()),
            &shell_escape::escape(runs.path().to_string_lossy()),
            72,
            0,
            0,
            "",
            None,
        );
        let command = format!(
            "{cleanup}\n{}\nrch_timing_budget 300\n\
             [ \"$rch_timing_scaled\" -ge 300 ] && \
             [ \"$rch_timing_scaled\" -le 3000 ] || exit 1\n\
             printf 'RCH_CLEANUP_EFFECTIVE_SCALE=%s\\n' \"$RCH_TIMING_SCALE\"\n",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
        );
        let output = run_cleanup_script(&command, |shell| {
            shell.env("RCH_TIMING_SCALE", "invalid-worker-environment");
        });
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("RCH_CLEANUP_METRICS removed=0"), "{stdout}");
        assert!(
            stdout.contains(&format!("RCH_CLEANUP_EFFECTIVE_SCALE={scale}\n")),
            "{stdout}"
        );
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(runs.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_allocates_every_snapshot_on_the_recovery_filesystem() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().join("cache");
        let runs = fixture.path().join("runs");
        let scratch = fixture.path().join("recovery-scratch");
        for path in [&base, &runs, &scratch] {
            std::fs::create_dir(path).unwrap();
        }
        let unavailable = fixture.path().join("not-a-temporary-directory");
        std::fs::write(&unavailable, b"temporary storage is unavailable").unwrap();
        let log = fixture.path().join("scratch-allocations");
        let cleanup = build_cleanup_command_with_source_guard(
            &shell_escape::escape(base.to_string_lossy()),
            &shell_escape::escape(runs.to_string_lossy()),
            72,
            0,
            2000,
            "",
            None,
        );
        let command = format!(
            r#"mktemp() {{
                case "$1" in "$RCH_GC_SCRATCH"/rch-gc.*) ;;
                    *) printf 'scratch escaped recovery filesystem\n' >&2; return 98;; esac
                printf '%s\n' "$1" >> "$RCH_TEST_SCRATCH_LOG"
                command mktemp "$@"
            }}
            sort() {{
                [ "$TMPDIR" = "$RCH_GC_SCRATCH" ] || return 97
                printf 'sort\n' >> "$RCH_TEST_SCRATCH_LOG"
                command sort "$@"
            }}
            {cleanup}"#
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &command])
            .env("TMPDIR", &unavailable)
            .env("RCH_GC_SCRATCH", &scratch)
            .env("RCH_TEST_SCRATCH_LOG", &log)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("RCH_CLEANUP_METRICS removed=0"));
        let allocations = std::fs::read_to_string(log).unwrap();
        assert_eq!(allocations.lines().count(), 3);
        assert!(allocations.lines().any(|line| line == "sort"));
        assert_eq!(std::fs::read_dir(scratch).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_refuses_snapshot_allocation_failure_before_reporting_success() {
        let fixture = tempfile::tempdir().unwrap();
        let cleanup = build_cleanup_command_with_source_guard(
            &shell_escape::escape(fixture.path().to_string_lossy()),
            &shell_escape::escape(fixture.path().to_string_lossy()),
            72,
            0,
            0,
            "",
            None,
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("mktemp() {{ return 28; }}\n{cleanup}")])
            .env("RCH_GC_SCRATCH", fixture.path())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("RCH_CLEANUP_SCRATCH_FAILED tally")
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("RCH_CLEANUP_METRICS"));
    }

    /// Backdate a file far past the 240-minute orphan threshold.
    fn age_record(path: &std::path::Path) {
        let backdated = std::time::SystemTime::now() - std::time::Duration::from_secs(5 * 3600);
        std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open record")
            .set_modified(backdated)
            .expect("backdate record");
    }

    /// Stale records (malformed, or naming a group with no members) are
    /// deleted; fresh ones are kept; an empty run dir is removed only once
    /// it is a day old.
    #[test]
    fn cleanup_command_deletes_stale_process_records_only() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let runs = tempfile::tempdir().expect("run root");
        let run = runs.path().join("project-0123456789abcdef");
        std::fs::create_dir(&run).expect("run dir");
        let malformed = run.join("41.pgid");
        std::fs::write(&malformed, "garbage\n").expect("malformed");
        age_record(&malformed);
        // Legacy bare pgid of a group that cannot exist (above pid_max).
        let vanished = run.join("42.pgid");
        std::fs::write(&vanished, "2147483000\n").expect("vanished");
        age_record(&vanished);
        let fresh = run.join("43.pgid");
        std::fs::write(&fresh, "garbage\n").expect("fresh");
        let empty_old = runs.path().join("empty-old");
        std::fs::create_dir(&empty_old).expect("empty old");
        std::fs::File::open(&empty_old)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86400))
            .unwrap();
        let empty_new = runs.path().join("empty-new");
        std::fs::create_dir(&empty_new).expect("empty new");

        let (stdout, stderr, code) = run_sweep_with_runs(base.path(), runs.path(), &[]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("orphans_killed=0"), "{stdout}");
        assert!(
            !malformed.exists() && !vanished.exists(),
            "stale records remain"
        );
        assert!(
            fresh.exists(),
            "a record younger than the threshold was touched"
        );
        assert!(!empty_old.exists(), "day-old empty run dir must go");
        assert!(
            empty_new.exists() && run.exists(),
            "live run dirs must stay"
        );
    }

    /// A live group whose recorded leader matches is killed; the identity
    /// check comes from the launcher's own record format.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_kills_identified_orphan_group() {
        use std::os::unix::process::ExitStatusExt;
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let runs = tempfile::tempdir().expect("run root");
        let run = runs.path().join("project-0123456789abcdef");
        std::fs::create_dir(&run).expect("run dir");
        let record = run.join("77.pgid");
        let launcher = format!(
            "{}\nrch_remote_record \"$1\" 77 || exit 9\nexec sleep 600",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let mut leader = std::process::Command::new("setsid")
            .args(["sh", "-c", &launcher, "rch-test"])
            .arg(&record)
            .spawn()
            .expect("spawn orphan");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !record.exists() {
            assert!(Instant::now() < deadline, "launcher never published");
            std::thread::sleep(Duration::from_millis(20));
        }
        age_record(&record);

        let (stdout, stderr, code) = run_sweep_with_runs(base.path(), runs.path(), &[]);
        let status = leader.wait().expect("reap leader");
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("orphans_killed=1"), "{stdout}{stderr}");
        assert_eq!(status.signal(), Some(9));
    }

    /// The sweep (both modes share the loop) must not delete a directory a
    /// live process works in, even when nothing in it was written recently.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_keeps_directory_used_as_process_cwd() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let pool = base.path().join("repo").join(".rch-target-pool-busy");
        std::fs::create_dir_all(pool.join("deps")).expect("pool tree");
        age_dir(&pool);
        let mut worker = std::process::Command::new("sleep")
            .arg("600")
            .current_dir(pool.join("deps"))
            .spawn()
            .expect("spawn cwd holder");
        let (stdout, _stderr, code) = run_sweep(base.path(), &[]);
        worker.kill().expect("kill cwd holder");
        worker.wait().expect("reap cwd holder");
        assert_eq!(code, Some(0));
        assert!(stdout.contains("removed=0"), "{stdout}");
        assert!(pool.is_dir(), "in-use pool was deleted");
    }

    #[test]
    fn test_build_cleanup_command_reconciles_failed_rm_and_reports_diagnostics() {
        let _guard = test_guard!();
        let command = build_cleanup_command("'/tmp/rch'", REMOTE_RUN_ROOT, 72, 10);
        // bd-kwvy8: a nonzero rm does NOT mean nothing was reaped. A
        // candidate that is already gone was reaped by another writer —
        // count it.
        assert!(command.contains("elif [ ! -d \"$dir\" ]; then"));
        // An empty husk left by a raced/partial removal gets exactly one
        // rmdir retry; success counts as removed and says so on stderr.
        assert!(command.contains("RCH_CLEANUP_HUSK_REAPED dir=%s"));
        // A surviving candidate or an unreapable husk produces a per-dir
        // diagnostic instead of being silently swallowed by 2>/dev/null.
        assert!(command.contains("RCH_CLEANUP_RM_FAILURE dir=%s kb=%s"));
    }

    #[test]
    fn test_build_cleanup_command_releases_the_registry_lock_only_while_claimed() {
        let _guard = test_guard!();
        let command = build_cleanup_command("'/tmp/rch'", REMOTE_RUN_ROOT, 72, 10);
        // bd-mi576: the claim fences the candidate while it is checked, sized
        // and removed. Holding the registry lock that long refused every other
        // admission on the worker. The transaction gives the lock up itself
        // (bd-g5rxk), so nothing may come between it and the removal's end.
        let yielded = command.find("__gc_source_yield\n").unwrap();
        let checked = command
            .find("if rch_cleanup_source_activity \"$__gc_candidate\"")
            .unwrap();
        let claimed = command.find("dir=$__gc_candidate; ").unwrap();
        let removal = command.find("if { rm -rf -- \"$dir\"").unwrap();
        let retired = command
            .find("if ! rch_cleanup_source_candidate_end \"$dir\"")
            .unwrap();
        assert!(yielded < checked && checked < claimed);
        assert!(claimed < removal && removal < retired);
    }

    /// Backdate a fixture directory so the sweep's `-mmin +max_age` filter
    /// (max_age 0 in these tests) deterministically selects it.
    ///
    /// A directory created moments before the sweep has age 0, which is
    /// NOT "older than 0 minutes" under either `find`: BSD rounds
    /// `(age + 59) / 60` and so needs the entry to be at least one second
    /// old, GNU truncates and needs a full minute. Fresh fixtures therefore
    /// only became candidates when the test process happened to be slow,
    /// which made the tests pass under a loaded full gate and fail when
    /// run alone.
    fn age_dir(path: &std::path::Path) {
        let backdated = std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 60);
        std::fs::File::open(path)
            .expect("open fixture dir")
            .set_modified(backdated)
            .expect("backdate fixture dir");
    }

    /// Write an executable `name` into `dir` so `dir` can be prepended to
    /// the sweep's PATH (see `run_sweep`).
    fn write_shim(dir: &std::path::Path, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let shim = dir.join(name);
        std::fs::write(&shim, body).expect("write shim");
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))
            .expect("chmod shim");
    }

    // Full observer and ownership scripts can exceed the kernel's limit for
    // a single argv string. Keep fixture stdin free, as on the worker.
    fn run_cleanup_script(
        script: &str,
        configure: impl FnOnce(&mut std::process::Command),
    ) -> std::process::Output {
        let scripts = tempfile::tempdir().unwrap();
        let path = scripts.path().join("sweep.sh");
        std::fs::write(&path, script).unwrap();
        let mut shell = std::process::Command::new("sh");
        shell.arg(path);
        configure(&mut shell);
        shell.output().expect("run generated cleanup script")
    }

    /// Runs the generated sweep against a scratch tree, optionally with
    /// directories prepended to PATH (for command shims), capturing
    /// stdout, stderr, and exit status.
    fn run_sweep(
        base: &std::path::Path,
        prepend_path: &[std::path::PathBuf],
    ) -> (String, String, Option<i32>) {
        // Never let a test sweep the host's real process records.
        let runs = tempfile::tempdir().expect("run root");
        run_sweep_with_runs(base, runs.path(), prepend_path)
    }

    fn run_sweep_with_runs(
        base: &std::path::Path,
        runs: &std::path::Path,
        prepend_path: &[std::path::PathBuf],
    ) -> (String, String, Option<i32>) {
        // A zero ratio keeps low-disk mode independent of the test host's disk.
        run_sweep_with(base, runs, prepend_path, 0, 0, 0, None)
    }

    fn run_sweep_with(
        base: &std::path::Path,
        runs: &std::path::Path,
        prepend_path: &[std::path::PathBuf],
        max_cache_age_hours: u64,
        min_free_gb: u64,
        low_disk_permille: u64,
        pressure_trigger_gib: Option<u64>,
    ) -> (String, String, Option<i32>) {
        use std::env::{join_paths, split_paths};
        let escaped = format!("'{}'", base.display());
        // Registry records are protocol state, not a host-wide test fixture.
        // Preserve this private registry even if a test panics; the real worker
        // registry must never be used by a sweep against an owned scratch tree.
        let registry = tempfile::Builder::new()
            .prefix("cleanup-sweep-claims-")
            .disable_cleanup(true)
            .tempdir()
            .expect("private source registry")
            .keep();
        let source_guard =
            rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(
                registry.to_str().unwrap(),
            );
        let command = build_cleanup_command_with_source_guard(
            &escaped,
            &format!("'{}'", runs.display()),
            max_cache_age_hours,
            min_free_gb,
            low_disk_permille,
            &source_guard,
            pressure_trigger_gib,
        );
        let mut full_path: Vec<std::path::PathBuf> = prepend_path.to_vec();
        full_path.extend(split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        let output = run_cleanup_script(&command, |shell| {
            shell.env("PATH", join_paths(full_path.iter()).expect("join PATH"));
        });
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admission_line_evicts_only_idle_pools_and_stops_at_live_headroom() {
        let _guard = test_guard!();
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let base = root.join("cache");
        let registry = root.join("claims");
        let pool = |relative: &str, hours: u64| {
            let path = base.join(relative);
            std::fs::create_dir_all(&path).unwrap();
            let when = std::time::SystemTime::now() - Duration::from_secs(hours * 3600);
            std::fs::File::create(path.join("output"))
                .unwrap()
                .set_modified(when)
                .unwrap();
            std::fs::File::open(&path)
                .unwrap()
                .set_modified(when)
                .unwrap();
            path
        };
        let oldest = pool("z project/.rch-target-w-pool-old", 4);
        let shared = pool("a/.rch-target", 3);
        let recent = pool("active/.rch-target-w-pool-now", 8);
        std::fs::write(recent.join("artifact"), b"new").unwrap();
        // An old directory timestamp alone cannot establish idleness.
        std::fs::File::open(&recent)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 3600))
            .unwrap();
        std::fs::create_dir_all(base.join("retained")).unwrap();
        std::fs::write(base.join("retained/.rch-retention-v1"), b"keep").unwrap();
        let protected = [
            recent,
            pool("claimed/.rch-target", 9),
            pool("retained/.rch-target", 9),
            pool("descriptor/.rch-target", 9),
            // Even pools past the source TTL must pass both gates.
            pool("command/.rch-target", 80),
            pool("other-device/.rch-target", 9),
            pool("repo/.rch-target-w-job-123", 9),
            pool("repo/source", 9),
            pool("offroot/.rch-target", 9),
            pool("rch-cargo-cache-repo/.rch-target", 9),
            pool("nested/source/.rch-target", 9),
            pool("warm/.rch-target-w-pool-new", 2),
            // It cannot be listed, and it must not end the pass (bd-zjh6a).
            pool("line\nbreak/.rch-target", 9),
        ];
        let guard = rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(
            registry.to_str().unwrap(),
        );
        let command = build_cleanup_command_with_source_guard(
            "\"$FIXTURE/cache\"",
            "\"$FIXTURE/runs\"",
            72,
            10,
            70,
            &guard,
            Some(40),
        );
        // A genuine registry record on the ancestor protects the whole pool.
        let setup = run_cleanup_script(
            &format!(
                r#"{guard}
set -e
mkdir "$__gc_source_registry"
root="$FIXTURE/cache/claimed"
digest=$(printf '%s\n' "$root" | sha256sum)
digest=${{digest%% *}}
rch_claim_write_atomic "$__gc_source_registry" "$__gc_source_registry/ca01.$digest.claim" "$digest" "$root"
"#
            ),
            |shell| {
                shell.env("FIXTURE", &root);
            },
        );
        assert!(setup.status.success(), "{setup:?}");
        // Supply deterministic descriptor and process inventories through
        // the worker protocol, including the privileged reader path.
        write_shim(
            &root,
            "rch-wkr",
            r#"#!/bin/sh
case "$2" in
  snapshot-probe) echo 'rch-wkr control-capture snapshot v1' ;;
  proc-references-probe) echo 'rch-wkr proc-references v1' ;;
  snapshot)
    if [ "$5" = ps ]; then
      printf '99999999 cargo --target-dir %s/cache/command/.rch-target\n' "$FIXTURE" > "$4"
    else
      printf '%s/cache/descriptor/.rch-target/held\n' "$FIXTURE" > "$4"
      [ "$MODE" != incomplete ]
    fi ;;
  *) exit 125 ;;
esac
"#,
        );
        write_shim(
            &root,
            "df",
            r#"#!/bin/sh
mount=/
case "$2" in */other-device/*) mount=/other ;; esac
free=30
case "$MODE" in
  above) free=41 ;;
  line) free=40 ;;
  concurrent|lost)
    for claim in "$FIXTURE"/claims/fc-*.claim; do
      [ -f "$claim" ] || continue
      [ "$MODE" != lost ] || exit 1
      free=40
    done ;;
  evict|stuck)
    [ -d "$FIXTURE/cache/z project/.rch-target-w-pool-old" ] || free=35
    [ -d "$FIXTURE/cache/a/.rch-target" ] || free=40 ;;
esac
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfs 209715200 1 %s 1%% %s\n' "$((free * 1048576))" "$mount"
"#,
        );
        let path = std::env::join_paths(std::iter::once(root.clone()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        // An old source folder that no `rm` can remove (bd-rdn1y).
        write_shim(
            &root,
            "rm",
            r#"#!/bin/sh
case "$*" in *"/cache/stuck/source") exit 1 ;; esac
for real in /usr/bin/rm /bin/rm; do [ -x "$real" ] && exec "$real" "$@"; done
exit 127
"#,
        );
        for mode in [
            "above",
            "line",
            "incomplete",
            "concurrent",
            "lost",
            "evict",
            "stuck",
        ] {
            let evicts = matches!(mode, "evict" | "stuck");
            let stuck = (mode == "stuck").then(|| {
                pool("z project/.rch-target-w-pool-old", 4);
                pool("a/.rch-target", 3);
                pool("stuck/source", 80)
            });
            let output = run_cleanup_script(&command, |shell| {
                shell
                    .env("FIXTURE", &root)
                    .env("MODE", mode)
                    .env("PATH", &path)
                    .env("TMPDIR", &root)
                    .env("RCH_WKR_BIN", root.join("rch-wkr"));
            });
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                output.status.success(),
                !matches!(mode, "lost" | "stuck"),
                "{mode}: {output:?}"
            );
            if let Some(folder) = &stuck {
                assert!(folder.is_dir());
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains(&format!("RCH_CLEANUP_RM_FAILURE dir={}", folder.display())),
                    "{output:?}"
                );
            }
            let result = rch_common::CommandResult {
                exit_code: output.status.code().unwrap(),
                stdout: stdout.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                duration_ms: 0,
            };
            assert_eq!(
                audit_admission_pass(&WorkerId::new("test"), &result).is_ok(),
                !matches!(mode, "lost" | "incomplete" | "stuck"),
                "{mode}: {result:?}"
            );
            if mode == "lost" {
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("RCH_CLEANUP_DISK_UNKNOWN admission_line")
                );
            }
            let metrics = parse_cleanup_metrics(&stdout).unwrap();
            assert!(!metrics.low_disk_mode);
            assert_eq!(
                metrics.remove_errors,
                u64::from(matches!(mode, "lost" | "stuck"))
            );
            assert_eq!(
                stdout.contains("reason=admission_line"),
                !matches!(mode, "above" | "line"),
                "{mode}: {stdout}"
            );
            for path in &protected {
                assert!(path.is_dir(), "{mode}: lost {path:?} in {stdout}");
            }
            assert!(
                std::fs::read_dir(&registry).unwrap().all(|entry| {
                    let name = entry.unwrap().file_name();
                    !name.to_string_lossy().starts_with("fc-")
                }),
                "{mode}: leaked GC claim"
            );
            if evicts {
                let mut truncated = result.clone();
                truncated
                    .stdout
                    .truncate(stdout.find("RCH_REAP_PRESSURE final ").unwrap());
                assert!(audit_admission_pass(&WorkerId::new("test"), &truncated).is_err());
                assert_eq!(metrics.removed_dirs, 2, "{stdout}");
                assert_eq!(metrics.held_dirs, 1, "{stdout}");
                assert_eq!(metrics.free_after_gb, Some(40.0));
                assert!(!oldest.exists() && !shared.exists());
                let removed: Vec<_> = stdout
                    .lines()
                    .filter(|line| line.starts_with("RCH_REAP_RM "))
                    .collect();
                assert_eq!(removed.len(), 2);
                assert!(removed[0].ends_with(oldest.to_str().unwrap()));
                assert!(removed[1].ends_with(shared.to_str().unwrap()));
            } else {
                assert_eq!(metrics.removed_dirs, 0, "{mode}: {stdout}");
                assert!(oldest.is_dir() && shared.is_dir());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_pressure_cleanup_keeps_non_pool_caches_under_the_age_policy() {
        let _guard = test_guard!();
        // The default early trigger (bd-j49mw): 30 GiB free is above the
        // warning floor but cannot admit a large build.
        let trigger =
            crate::disk_pressure::DiskSlotPolicy::from(&rch_common::SelectionConfig::default())
                .large_build_free_gib();
        assert_eq!(trigger, 40);
        for free_gib in [41_u64, 40, 30, 20, 5] {
            let base = tempfile::tempdir().unwrap();
            let runs = tempfile::tempdir().unwrap();
            let bin = tempfile::tempdir().unwrap();
            let old = base.path().join("repo/.rch-target-pool-old");
            let young = base.path().join("repo/.rch-target-pool-young");
            let live = base.path().join("repo/.rch-target-pool-live");
            let recent = base.path().join("repo/.rch-target-pool-recent");
            let old_time = std::time::SystemTime::now() - Duration::from_secs(73 * 60 * 60);
            for cache in [&old, &young, &live, &recent] {
                std::fs::create_dir_all(cache).unwrap();
                let artifact = cache.join("artifact");
                std::fs::write(&artifact, b"cached artifact").unwrap();
                if cache == &young {
                    // Inactive longer than the grace period, but younger than
                    // max_cache_age: early pressure may not authorize it.
                    age_dir(&artifact);
                    age_dir(cache);
                } else {
                    if cache != &recent {
                        std::fs::File::open(&artifact)
                            .unwrap()
                            .set_modified(old_time)
                            .unwrap();
                    }
                    std::fs::File::open(cache)
                        .unwrap()
                        .set_modified(old_time)
                        .unwrap();
                }
            }
            let mut holder = std::process::Command::new("sleep")
                .arg("600")
                .current_dir(&live)
                .spawn()
                .unwrap();
            write_shim(
                bin.path(),
                "df",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' 'fs {} 1 {} 1% /'\n",
                    200 * 1024 * 1024,
                    free_gib * 1024 * 1024,
                ),
            );
            let (stdout, stderr, code) = run_sweep_with(
                base.path(),
                runs.path(),
                &[bin.path().to_owned()],
                72,
                10,
                70,
                Some(trigger),
            );
            holder.kill().unwrap();
            holder.wait().unwrap();
            assert_eq!(code, Some(0), "free={free_gib}: {stdout}{stderr}");
            assert_eq!(old.exists(), free_gib > trigger, "{stdout}{stderr}");
            let metrics = parse_cleanup_metrics(&stdout).unwrap();
            assert_eq!(metrics.removed_dirs, u64::from(free_gib <= trigger));
            assert!(
                !metrics.low_disk_mode,
                "early cleanup enabled emergency eviction"
            );
            for preserved in [&young, &live, &recent] {
                assert_eq!(
                    std::fs::read(preserved.join("artifact")).unwrap(),
                    b"cached artifact",
                    "free={free_gib}, {preserved:?}: {stdout}{stderr}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incomplete_disk_evidence_cannot_evict_young_caches_or_report_success() {
        let _guard = test_guard!();
        for (case, phase) in [
            ("empty", "initial"),
            ("malformed", "initial"),
            ("failed-with-output", "initial"),
            ("lost-under-pressure", "eviction"),
            ("lost-at-end", "final"),
        ] {
            let base = tempfile::tempdir().unwrap();
            let runs = tempfile::tempdir().unwrap();
            let bin = tempfile::tempdir().unwrap();
            let pool = base.path().join("repo/.rch-target-pool-young");
            std::fs::create_dir_all(&pool).unwrap();
            let artifact = pool.join("cached-output");
            std::fs::write(&artifact, b"keep this output").unwrap();
            age_dir(&artifact);
            age_dir(&pool);
            write_shim(
                bin.path(),
                "df",
                &format!(
                    r#"#!/bin/sh
set -eu
marker="${{0%/*}}/sampled"
case {case} in
    empty) exit 0 ;;
    malformed) printf '%s\n' 'header' 'fs 2000000 100 nope 1% /'; exit 0 ;;
    failed-with-output) free=5 ;;
    lost-under-pressure) [ ! -e "$marker" ] || exit 1; free=5 ;;
    lost-at-end) [ ! -e "$marker" ] || exit 1; free=1900000 ;;
esac
: > "$marker"
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' "fs 2000000 100 $free 1% /"
[ {case} != failed-with-output ]
"#
                ),
            );
            let (stdout, stderr, code) = run_sweep_with(
                base.path(),
                runs.path(),
                &[bin.path().to_owned()],
                72,
                1,
                70,
                None,
            );
            assert_eq!(code, Some(1), "{case}: {stdout}{stderr}");
            assert!(
                stderr.contains(&format!("RCH_CLEANUP_DISK_UNKNOWN {phase}")),
                "{case}: {stderr}"
            );
            // Before the first measurement nothing was done, so nothing is
            // reported. Afterwards the free space is unknown, and not zero.
            let metrics = parse_cleanup_metrics(&stdout);
            assert_eq!(metrics.is_some(), phase != "initial", "{case}: {stdout}");
            assert!(metrics.is_none_or(|m| m.free_after_gb.is_none() && m.removed_dirs == 0));
            assert_eq!(std::fs::read(&artifact).unwrap(), b"keep this output");
        }
    }

    /// The disk was readable until the sweep had removed one of two caches.
    /// The sweep fails, and that removal still counts (bd-06f7h).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_removal_counts_when_the_disk_cannot_be_measured_any_more() {
        let _guard = test_guard!();
        // Under pressure each cache is preceded by a measurement, so the second
        // one finds the disk gone. Otherwise only the last measurement does.
        for (phase, free_kb, removed) in [("eviction", 5, 1), ("final", 1_900_000, 2)] {
            let base = tempfile::tempdir().unwrap();
            let runs = tempfile::tempdir().unwrap();
            let bin = tempfile::tempdir().unwrap();
            let old = std::time::SystemTime::now() - Duration::from_secs(73 * 60 * 60);
            let caches = ["one", "two"].map(|name| base.path().join("repo").join(name));
            for cache in &caches {
                std::fs::create_dir_all(cache).unwrap();
                let artifact = cache.join("artifact");
                std::fs::write(&artifact, vec![b'x'; 8192]).unwrap();
                for path in [&artifact, cache] {
                    std::fs::File::open(path)
                        .unwrap()
                        .set_modified(old)
                        .unwrap();
                }
            }
            let gone = caches
                .iter()
                .map(|cache| format!("[ -d '{}' ]", cache.display()))
                .collect::<Vec<_>>()
                .join(" && ");
            write_shim(
                bin.path(),
                "df",
                &format!(
                    "#!/bin/sh\n{gone} || exit 1\nprintf '%s\\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' 'fs 2000000 100 {free_kb} 1% /'\n"
                ),
            );
            let (stdout, stderr, code) = run_sweep_with(
                base.path(),
                runs.path(),
                &[bin.path().to_owned()],
                72,
                1,
                70,
                None,
            );
            assert_eq!(code, Some(1), "{phase}: {stdout}{stderr}");
            assert!(
                stderr.contains(&format!("RCH_CLEANUP_DISK_UNKNOWN {phase}")),
                "{phase}: {stderr}"
            );
            let left = caches.iter().filter(|cache| cache.exists()).count() as u64;
            assert_eq!(left, 2 - removed, "{phase}: {stdout}{stderr}");
            let result = settle_cleanup(
                WorkerId::new("w"),
                1,
                &rch_common::CommandResult {
                    exit_code: 1,
                    stdout,
                    stderr,
                    duration_ms: 0,
                },
                Duration::ZERO,
            );
            assert_eq!(result.dirs_removed, Some(removed), "{phase}: {result:?}");
            assert!(result.bytes_freed >= Some(removed * 8192), "{result:?}");
            let error = result.error.unwrap();
            assert!(error.contains("after_free_gb=unknown"), "{error}");
        }
    }

    /// A worker at or below the placement policy's critical free ratio gets no
    /// slots, so the sweep must evict inactive caches there even when they are
    /// younger than max_age (bd-xxck3). `find -printf` makes this Linux-only.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_evicts_young_inactive_caches_below_the_placement_ratio() {
        let _guard = test_guard!();
        assert_eq!(placement_low_disk_permille(), 70);
        let base = tempfile::tempdir().expect("base");
        let runs = tempfile::tempdir().expect("run root");
        let pool = base
            .path()
            .join("busy_repo")
            .join(".rch-target-pool-0123abcd");
        std::fs::create_dir_all(pool.join("deps")).expect("pool tree");
        // Past the 5-minute activity grace, far younger than 72 h.
        age_dir(&pool);
        let (stdout, stderr, code) = run_sweep_with(base.path(), runs.path(), &[], 72, 0, 0, None);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(
            stdout.contains("removed=0") && stdout.contains("low_disk=0"),
            "{stdout}"
        );
        assert!(pool.exists());
        // No filesystem has 100% free, so this ratio always demands eviction.
        let (stdout, stderr, code) =
            run_sweep_with(base.path(), runs.path(), &[], 72, 0, 1000, None);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(
            stdout.contains("removed=1") && stdout.contains("low_disk=1"),
            "{stdout}"
        );
        assert!(!pool.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_preserves_managed_cargo_caches_during_age_and_pressure_sweeps() {
        let _guard = test_guard!();
        for low_disk_permille in [0, 1000] {
            let base = tempfile::tempdir().expect("private staging base");
            let runs = tempfile::tempdir().expect("private process records");
            let cache = base.path().join(format!(
                "{}staging_worker",
                rch_common::RCH_CARGO_CACHE_PREFIX
            ));
            let registry = cache.join("registry");
            let git = cache.join("git");
            // A similarly named ordinary project child still belongs to this
            // collector; only the reserved top-level Cargo cache is excluded.
            let ordinary = base.path().join("project/rch-cargo-cache-old-generation");
            for root in [&registry, &git, &ordinary] {
                std::fs::create_dir_all(root).expect("fixture tree");
                let state = root.join("cached-state");
                std::fs::write(&state, b"retained cargo state").expect("fixture bytes");
                age_dir(&state);
                age_dir(root);
            }
            age_dir(&cache);

            let (stdout, stderr, code) =
                run_sweep_with(base.path(), runs.path(), &[], 0, 0, low_disk_permille, None);
            assert_eq!(code, Some(0), "{stdout}{stderr}");
            assert!(stdout.contains("removed=1"), "{stdout}{stderr}");
            assert!(
                !ordinary.exists(),
                "ordinary staging generations are still reclaimed"
            );
            for root in [&registry, &git] {
                assert_eq!(
                    std::fs::read(root.join("cached-state")).expect("managed cache retained"),
                    b"retained cargo state"
                );
            }
        }
    }

    /// Without procfs the sweep cannot prove a pool idle, so it keeps it and
    /// reports why; the reap tests are Linux-only for that reason.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn cleanup_command_keeps_aged_pool_when_activity_is_unprovable() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let pool = base
            .path()
            .join("gcverify_pool_repo")
            .join(".rch-target-pool-deadbeefcafe");
        std::fs::create_dir_all(pool.join("deps")).expect("pool tree");
        age_dir(&pool);
        let (stdout, stderr, _) = run_sweep(base.path(), &[]);
        assert!(stdout.contains("removed=0"), "{stdout}");
        assert!(
            stderr.contains("RCH_CLEANUP_ACTIVITY_UNKNOWN") && stderr.contains("reason=proc"),
            "{stderr}"
        );
        assert!(pool.join("deps").is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_reaps_aged_pool_normally() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let pool = base
            .path()
            .join("gcverify_pool_repo")
            .join(".rch-target-pool-deadbeefcafe");
        std::fs::create_dir_all(pool.join("deps")).expect("pool tree");
        age_dir(&pool);
        let (stdout, stderr, code) = run_sweep(base.path(), &[]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("removed=1"), "{stdout}");
        assert!(stdout.contains("remove_errors=0"), "{stdout}");
    }

    /// A job's Go cache or copied Git data is read-only, and the worker's user
    /// may not be root (bd-rdn1y).
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_opens_read_only_folders_to_remove_an_old_source() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let _guard = test_guard!();
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let mode = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let source = root.join("cache/offroot/repo with ' quote");
        let objects = source.join("lane/git-input/objects");
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::write(objects.join("pack"), b"read-only").unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"foreign").unwrap();
        symlink(&outside, objects.join("link")).unwrap();
        age_dir(&objects.join("pack"));
        age_dir(&source.join("lane"));
        for folder in [&outside, &objects, &source.join("lane/git-input")] {
            mode(folder, 0o555);
        }
        // Permissions do not stop root, so this `rm` fails once and then names
        // what is still closed.
        let shim_dir = root.join("bin");
        std::fs::create_dir(&shim_dir).unwrap();
        write_shim(
            &shim_dir,
            "rm",
            "#!/bin/sh\ncase \"$*\" in *git-input*|*/lane) \
             [ -e \"${0%/*}/tried\" ] || { : > \"${0%/*}/tried\"; exit 1; }; \
             find \"$3\" -type d ! -perm -u=rwx > \"${0%/*}/closed\" ;; esac\n\
             for real in /usr/bin/rm /bin/rm; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\n\
             exit 127\n",
        );
        let (stdout, stderr, code) =
            run_sweep(&root.join("cache"), std::slice::from_ref(&shim_dir));
        let kept = outside.metadata().unwrap().permissions().mode() & 0o777;
        mode(&outside, 0o755);
        for folder in [&source.join("lane/git-input"), &objects] {
            if folder.exists() {
                mode(folder, 0o755);
            }
        }
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("removed=1"), "{stdout}{stderr}");
        assert!(stdout.contains("remove_errors=0"), "{stdout}{stderr}");
        assert!(!source.join("lane").exists());
        assert_eq!(
            std::fs::read_to_string(shim_dir.join("closed")).unwrap(),
            ""
        );
        // The linked folder keeps its mode and content.
        assert_eq!(kept, 0o555);
        assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"foreign");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_reaps_empty_husk_when_rmdir_succeeds() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        // Empty husk: contents were removed by an interfering writer,
        // the directory itself remains (bd-kwvy8's hz2 observation).
        let husk = base
            .path()
            .join("gcverify_pool_repo")
            .join(".rch-target-pool-deadbeefcafe");
        std::fs::create_dir_all(&husk).expect("husk");
        age_dir(&husk);
        // A shim `rm` that refuses -rf models rm failing mid-removal;
        // the sweep must reconcile via rmdir and count the reap.
        let shim_dir = tempfile::tempdir().expect("shim dir");
        write_shim(
            shim_dir.path(),
            "rm",
            "#!/bin/sh\n[ \"$1\" = \"-rf\" ] && exit 42\nfor real in /usr/bin/rm /bin/rm; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\nexit 127\n",
        );
        let (stdout, stderr, code) = run_sweep(base.path(), &[shim_dir.path().to_path_buf()]);
        assert_eq!(code, Some(0));
        assert!(stdout.contains("removed=1"), "{stdout}");
        assert!(stdout.contains("remove_errors=0"), "{stdout}");
        assert!(
            stderr.contains("RCH_CLEANUP_HUSK_REAPED")
                && stderr.contains(".rch-target-pool-deadbeefcafe"),
            "{stderr}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_reports_survivor_and_unreapable_husk_as_errors() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let survivor = base.path().join("repo_a").join(".rch-target-pool-survivor");
        std::fs::create_dir_all(survivor.join("nested")).expect("survivor tree");
        age_dir(&survivor);
        let husk = base.path().join("repo_b").join(".rch-target-pool-husk");
        std::fs::create_dir_all(&husk).expect("husk");
        age_dir(&husk);
        // Inject the failures through command shims rather than read-only
        // parents: root ignores directory permissions, so an EACCES-based
        // fixture reports the wrong verdict on the root-run workers the
        // gate actually executes on. `rm -rf` refusing leaves the survivor
        // non-empty (RM_FAILURE via the final branch); `rmdir` refusing
        // leaves the husk an unreapable empty shell (RM_FAILURE via the
        // rmdir-retry branch). Both directories must still exist after.
        let shim_dir = tempfile::tempdir().expect("shim dir");
        write_shim(
            shim_dir.path(),
            "rm",
            "#!/bin/sh\n[ \"$1\" = \"-rf\" ] && exit 1\nfor real in /usr/bin/rm /bin/rm; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\nexit 127\n",
        );
        write_shim(shim_dir.path(), "rmdir", "#!/bin/sh\nexit 1\n");
        let (stdout, stderr, code) = run_sweep(base.path(), &[shim_dir.path().to_path_buf()]);
        assert!(survivor.join("nested").is_dir(), "survivor must be intact");
        assert!(husk.is_dir(), "husk must be intact");
        assert_eq!(code, Some(1));
        assert!(stdout.contains("removed=0"), "{stdout}");
        assert!(stdout.contains("remove_errors=2"), "{stdout}");
        assert!(
            stderr.matches("RCH_CLEANUP_RM_FAILURE").count() == 2,
            "{stderr}"
        );
        assert!(stderr.contains(".rch-target-pool-survivor"), "{stderr}");
        assert!(stderr.contains(".rch-target-pool-husk"), "{stderr}");
    }

    /// A build's valid claim is a reason to keep a folder, not a failed sweep.
    /// A claim that cannot be verified still is one, and a sweep that met an
    /// error reports what it removed all the same (bd-06f7h).
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_holds_a_claimed_folder_and_counts_removals_next_to_an_error() {
        let _guard = test_guard!();
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = |name: &str| {
            let path = root.join("cache/repo").join(name);
            std::fs::create_dir_all(&path).unwrap();
            let file = path.join("source");
            std::fs::write(&file, vec![7_u8; 64 * 1024]).unwrap();
            age_record(&file);
            age_dir(&path);
            path
        };
        let guard = rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(
            root.join("claims").to_str().unwrap(),
        );
        let command = build_cleanup_command_with_source_guard(
            "\"$FIXTURE/cache\"",
            "\"$FIXTURE/runs\"",
            0,
            0,
            0,
            &guard,
            None,
        );
        // Removing the folder `stuck` fails, everything else is the real `rm`.
        write_shim(
            &root,
            "rm",
            "#!/bin/sh\ncase \"$*\" in -rf*/stuck) exit 1;; esac\nfor real in /usr/bin/rm /bin/rm; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\nexit 127\n",
        );
        let path = std::env::join_paths(std::iter::once(root.clone()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        let run = |script: &str| {
            let output = run_cleanup_script(script, |shell| {
                shell.env("FIXTURE", &root).env("PATH", &path);
            });
            (
                output.status.code(),
                String::from_utf8(output.stdout).unwrap(),
                String::from_utf8(output.stderr).unwrap(),
            )
        };

        let claimed = folder("claimed");
        let idle = folder("idle");
        let (code, claim, stderr) = run(&format!(
            r#"{guard}
set -e
mkdir "$__gc_source_registry"
root="$FIXTURE/cache/repo/claimed"
digest=$(printf '%s\n' "$root" | sha256sum)
digest=${{digest%% *}}
claim="$__gc_source_registry/ca01.$digest.claim"
rch_claim_write_atomic "$__gc_source_registry" "$claim" "$digest" "$root"
printf '%s' "$claim"
"#
        ));
        assert_eq!(code, Some(0), "{stderr}");

        let (code, stdout, stderr) = run(&command);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        let metrics = parse_cleanup_metrics(&stdout).unwrap();
        assert_eq!(
            (
                metrics.removed_dirs,
                metrics.held_dirs,
                metrics.remove_errors
            ),
            (1, 1, 0),
            "{stdout}{stderr}"
        );
        assert_eq!(stderr.matches("_HOLD ").count(), 1, "{stderr}");
        assert_eq!(
            first_hold(&stderr),
            Some(format!("dir={} claim={claim}", claimed.display()).as_str())
        );
        assert!(!idle.exists() && claimed.join("source").is_file());
        assert!(std::path::Path::new(&claim).is_file());

        // One removal fails and one works.
        let stuck = folder("stuck");
        let idle = folder("idle");
        let (code, stdout, stderr) = run(&command);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(!idle.exists() && stuck.is_dir());
        let metrics = parse_cleanup_metrics(&stdout).unwrap();
        assert_eq!((metrics.removed_dirs, metrics.remove_errors), (1, 1));
        // The removal counts, also when the sweep went on to the pressure pass
        // and the report of that pass is incomplete.
        let pressure = format!("RCH_REAP_PRESSURE start free=1 reason=admission_line\n{stdout}");
        for (exit_code, stdout) in [(1, &stdout), (1, &pressure), (0, &pressure)] {
            let result = settle_cleanup(
                WorkerId::new("w"),
                0,
                &rch_common::CommandResult {
                    exit_code,
                    stdout: stdout.clone(),
                    stderr: stderr.clone(),
                    duration_ms: 0,
                },
                Duration::ZERO,
            );
            assert!(!result.success && result.error.is_some(), "{result:?}");
            let mut stats = CleanupStats::default();
            stats.add(&result);
            assert_eq!((stats.workers_cleaned, stats.errors), (0, 1));
            assert_eq!(stats.total_dirs_removed, 1);
            assert!(stats.total_bytes_freed >= 64 * 1024, "{stats:?}");
        }

        // Nobody can say what a damaged claim covers, so nothing is removed.
        let idle = folder("idle");
        std::fs::write(&claim, "/somewhere/else\n").unwrap();
        let (code, stdout, stderr) = run(&command);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(
            stderr.contains("RCH_CLEANUP_SOURCE_OWNERSHIP_UNAVAILABLE"),
            "{stderr}"
        );
        assert!(idle.is_dir() && claimed.is_dir());
        assert_eq!(parse_cleanup_metrics(&stdout).unwrap().removed_dirs, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_reaps_idle_offroot_mirror_and_keeps_active_or_protected_offroot_mirror() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let idle_parent = base.path().join("offroot").join("0123456789abcdef");
        let idle_mirror = idle_parent.join("idle-clone");
        std::fs::create_dir_all(idle_mirror.join("src")).expect("idle mirror");
        let old_file = idle_mirror.join("src/lib.rs");
        std::fs::write(&old_file, "pub fn old() {}\n").expect("write old file");
        age_record(&old_file);
        age_dir(&idle_mirror);

        let kept_parent = base.path().join("offroot").join("fedcba9876543210");
        let active_mirror = kept_parent.join("active-clone");
        std::fs::create_dir_all(active_mirror.join("src")).expect("active mirror");
        std::fs::write(active_mirror.join("src/lib.rs"), "pub fn active() {}\n")
            .expect("write recent file");
        age_dir(&active_mirror);

        // No job ran here, so nothing shows that the marker came with the source.
        let protected_mirror = marked_mirror(&kept_parent, "protected-clone", "src/.sbh-protect");

        let (stdout, stderr, code) = run_sweep(base.path(), &[]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("removed=1"), "{stdout}{stderr}");
        let metrics = parse_cleanup_metrics(&stdout).expect("metrics");
        assert_eq!(metrics.held_dirs, 1, "{stdout}{stderr}");
        assert_eq!(
            first_hold(&stderr),
            Some(hold_line(&protected_mirror, "src/.sbh-protect").as_str()),
            "{stderr}"
        );
        assert!(!idle_mirror.exists(), "idle offroot mirror must be reaped");
        assert!(
            !idle_parent.exists(),
            "empty offroot hash parent must be pruned"
        );
        assert!(
            active_mirror.exists(),
            "offroot mirror with recent activity must be kept"
        );
    }

    fn marked_mirror(parent: &std::path::Path, name: &str, marker: &str) -> std::path::PathBuf {
        let mirror = parent.join(name);
        std::fs::create_dir_all(mirror.join("src")).expect("marked mirror");
        for file in ["src/lib.rs", marker] {
            let file = mirror.join(file);
            std::fs::write(&file, "kept\n").expect("write mirror file");
            age_record(&file);
        }
        age_dir(&mirror);
        mirror
    }

    fn start_job(mirror: &std::path::Path) {
        let scratch = mirror.join(".rch-tmp");
        std::fs::create_dir(&scratch).expect("job scratch");
        age_dir(&scratch);
        age_dir(mirror);
    }

    fn hold_line(mirror: &std::path::Path, marker: &str) -> String {
        let physical = std::fs::canonicalize(mirror).expect("held mirror must be kept");
        format!(
            "dir={} marker={}",
            physical.display(),
            physical.join(marker).display()
        )
    }

    /// A test can leave something mounted in its mirror, and `rm -rf` would
    /// empty that too (bd-igg12).
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_never_empties_what_is_mounted_in_a_mirror() {
        use rch_common::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::cleanup_command_never_empties_what_is_mounted_in_a_mirror"
        )) {
            return;
        }
        let fixture = tempfile::tempdir().expect("fixture");
        let folder = |path: &str| {
            let path = fixture.path().join(path);
            std::fs::create_dir_all(path.join("mnt")).expect("folder");
            let file = path.join("input");
            std::fs::write(&file, "kept\n").expect("write input");
            age_record(&file);
            age_dir(&path.join("mnt"));
            age_dir(&path);
            path
        };
        let base = fixture.path().join("base");
        let outside = folder("outside");
        let mirror = folder("base/project/mounted");
        let idle = folder("base/project/idle");

        let mount = TestMount::bind(&outside, &mirror.join("mnt"));
        let (stdout, stderr, code) = run_sweep(&base, &[]);
        assert!(outside.join("input").is_file(), "{stdout}{stderr}");
        assert!(mirror.join("input").is_file(), "{stdout}{stderr}");
        assert!(!idle.exists(), "{stdout}{stderr}");
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        let metrics = parse_cleanup_metrics(&stdout).expect("metrics");
        assert_eq!((metrics.removed_dirs, metrics.held_dirs), (1, 1));
        assert_eq!(
            first_hold(&stderr),
            Some(format!("{} (mounted)", hold_line(&mirror, "mnt")).as_str()),
            "{stderr}"
        );

        // Only the mount held it.
        drop(mount);
        let (stdout, stderr, _) = run_sweep(&base, &[]);
        assert!(!mirror.exists(), "{stdout}{stderr}");
        assert!(outside.join("input").is_file());

        // The pass that makes room for the next build picks its folders itself.
        let [held, free, disk] = ["base/held", "base/free", "disk"].map(|project| {
            let pool = folder(&format!("{project}/.rch-target-w-pool-1"));
            let old = std::time::SystemTime::now() - Duration::from_secs(5 * 3600);
            for path in [pool.join("mnt"), pool.clone()] {
                std::fs::File::open(path)
                    .expect("open pool")
                    .set_modified(old)
                    .expect("backdate pool");
            }
            pool.canonicalize().expect("pool")
        });
        let bin = fixture.path().join("bin");
        std::fs::create_dir(&bin).expect("bin");
        write_shim(
            &bin,
            "df",
            "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n'\n\
             echo 'fs 209715200 1 31457280 1% /'\n",
        );
        let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        )))
        .expect("PATH");
        let guard = rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(
            fixture.path().join("claims").to_str().unwrap(),
        );
        let quoted = |path: &std::path::Path| format!("'{}'", path.display());
        let command = build_cleanup_command_with_source_guard(
            &quoted(&base),
            &quoted(&fixture.path().join("runs")),
            72,
            10,
            70,
            &guard,
            Some(40),
        );
        // Another disk is of no use to this pass, so it says nothing of it.
        let project = base.join("own");
        std::fs::create_dir(&project).expect("mount point");
        let own = TestMount::bind(disk.parent().expect("disk"), &project);
        let mount = TestMount::bind(&outside, &held.join("mnt"));
        let output = run_cleanup_script(&command, |shell| {
            shell
                .env("PATH", &path)
                .env("TMPDIR", fixture.path())
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary());
        });
        assert!(output.status.success(), "{output:?}");
        assert!(outside.join("input").is_file() && held.join("input").is_file());
        assert!(!free.exists(), "{output:?}");
        let held = held.display();
        let skip = format!("RCH_GC_SKIP discovery mounted:{held}/mnt {held}\n");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&skip), "{stdout}");
        assert!(disk.join("input").is_file(), "{stdout}");
        assert!(!stdout.contains("behind:"), "{stdout}");
        drop((own, mount));
    }

    /// Nothing on a disk mounted below a scan root is ever cleaned up, so its
    /// owner has to hear of it, also when the mount left no candidates at all
    /// and the pass did not start (bd-igg12).
    #[test]
    fn a_cleanup_says_what_it_left_out_because_of_a_mount() {
        let _guard = test_guard!();
        let left_out = "RCH_GC_SKIP discovery behind:/data/big /data/big/p/.rch-target-w-pool-1\n\
                        RCH_GC_SKIP discovery mounted:/data/p/t/m /data/p/t\n\
                        RCH_GC_SKIP discovery mounted:/data/p/u /data/p/u\n";
        let declined = "RCH_GC_SKIP cap active /data/p/.rch-target-w-pool-2\n";
        let pass = |line: &str| {
            format!(
                "RCH_REAP_PRESSURE start avail_kb=1 want_kb=2 reason=admission_line\n{line}\
                 RCH_GC_GATES handles=1 procs=1\n\
                 RCH_REAP_PRESSURE final avail_kb=1 want_kb=2 reason=admission_line\n"
            )
        };
        for (stdout, notes) in [
            (left_out.to_string(), 1),
            (pass(left_out), 1),
            (declined.to_string(), 0),
            (pass(declined), 0),
        ] {
            let log = tempfile::NamedTempFile::new().expect("log");
            let writer = log.reopen().expect("log writer");
            let logs = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.try_clone().expect("log handle"))
                .finish();
            let settled = tracing::subscriber::with_default(logs, || {
                audit_admission_pass(
                    &WorkerId::new("w"),
                    &rch_common::CommandResult {
                        exit_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                        duration_ms: 0,
                    },
                )
            });
            assert!(settled.is_ok(), "{settled:?}");
            let log = std::fs::read_to_string(log.path()).expect("read log");
            for note in [
                "Cleanup keeps 2 cache(s) with something mounted, first \
                 /data/p/t (mounted:/data/p/t/m). The README",
                "Cleanup did not search 1 mount(s) below its folders, first \
                 /data/big/p/.rch-target-w-pool-1 (behind:/data/big). If a disk",
            ] {
                assert_eq!(log.matches(note).count(), notes, "{log}");
            }
            // Only the second one can be helped with a setting.
            assert_eq!(log.matches("gc_extra_roots").count(), notes, "{log}");
            assert_eq!(log.matches("WARN").count(), 2 * notes, "{log}");
        }
    }

    /// A marker committed in a project reaches every mirror of it and must not
    /// pin them (bd-zi8zr). Only a marker older than the mirror's first job is
    /// known to be such a copy. Birth times come from GNU-style `stat`.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_command_reaps_a_mirror_whose_only_marker_came_with_its_source() {
        let _guard = test_guard!();
        let base = tempfile::tempdir().expect("base");
        let parent = base.path().join("offroot").join("0123456789abcdef");
        let copied = marked_mirror(&parent, "copied", "src/.sbh-protect");
        let at_root = marked_mirror(&parent, "at-root", ".sbh-protect");
        let retained = marked_mirror(&parent, "retained", "src/.rch-retention-v1");
        let both = marked_mirror(&parent, "both", "src/.sbh-protect");
        // `stat` reports whole seconds.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for mirror in [&copied, &at_root, &retained, &both] {
            start_job(mirror);
        }
        let placed = both.join(".rch-tmp/.sbh-protect");
        std::fs::write(&placed, "keep\n").expect("place marker on the worker");
        age_record(&placed);
        age_dir(&both.join(".rch-tmp"));

        // Only this sweep may discount a copy; every other caller still holds.
        let other_caller = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "{RETAINED_SOURCE_GC_GUARD}\nrch_retained_source_gc_hold \"$1\""
            ))
            .arg("retention-guard")
            .arg(&copied)
            .status()
            .expect("run guard");
        assert_eq!(other_caller.code(), Some(0));

        let (stdout, stderr, code) = run_sweep(base.path(), &[]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(!copied.exists(), "{stdout}{stderr}");
        let metrics = parse_cleanup_metrics(&stdout).expect("metrics");
        assert_eq!(metrics.removed_dirs, 1, "{stdout}{stderr}");
        assert_eq!(metrics.held_dirs, 3, "{stdout}{stderr}");
        for (mirror, marker) in [
            (&at_root, ".sbh-protect"),
            (&retained, "src/.rch-retention-v1"),
            (&both, ".rch-tmp/.sbh-protect"),
        ] {
            let hold = hold_line(mirror, marker);
            assert!(stderr.contains(&hold), "missing {hold}: {stderr}");
        }
    }
}
