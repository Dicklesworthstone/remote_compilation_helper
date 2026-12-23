//! Recurring, single-owner CAS maintenance outside the control reactor.
//!
//! One joined OS thread owns all sweeps and usage scans. Ticks never overlap,
//! queue catch-up work, or start nested runtimes. Region cancellation drops the
//! owner, wakes its delay and joins any admitted filesystem operation before
//! releasing the CAS mount. Kernel filesystem calls are not claimed cancellable.

use super::reclaim::Reclaimer;
use super::store::LiveCas;
use crate::coord::live::CoordLive;
use rabs_asupersync::daemon_runtime::SubsystemWork;
use rabs_cas::materialization::{ScrubBatchReport, ScrubLimits, scrub_and_repair_batch};
use rabs_cas::metadata_backup::{
    BackupError, BackupLimits, BackupReport, create_backup, list_backups,
};
use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The first retry after a failed backup. Each further one waits twice as long,
/// up to the ordinary interval: a failed attempt can cost a whole copy.
const BACKUP_RETRY: Duration = Duration::from_secs(300);
const MAX_USAGE_ENTRIES: usize = 1_000_000;
const SCRUB_CURSOR: &str = "rabs-background-scrub-cursor-v1";

#[derive(Debug, Clone, Copy)]
struct ScrubConfig {
    enabled: bool,
    interval: Duration,
    limits: ScrubLimits,
}

impl ScrubConfig {
    fn from_values(
        enabled: Option<&str>,
        interval: Option<&str>,
        objects: Option<&str>,
        bytes: Option<&str>,
    ) -> Result<Self, String> {
        let enabled = match enabled.map(str::trim) {
            None | Some("1" | "true" | "on") => true,
            Some("0" | "false" | "off") => false,
            _ => return Err("RABS_SCRUB_ENABLED requires 0/1, false/true, or off/on".into()),
        };
        Ok(Self {
            enabled,
            interval: Duration::from_secs(number(
                interval,
                3600,
                604_800,
                "RABS_SCRUB_INTERVAL_SECS",
            )?),
            limits: ScrubLimits {
                max_objects: number(objects, 16, 1024, "RABS_SCRUB_MAX_OBJECTS")? as usize,
                max_replicas: 32,
                max_bytes: number(
                    bytes,
                    8 * 1024 * 1024,
                    1024 * 1024 * 1024,
                    "RABS_SCRUB_MAX_BYTES",
                )?,
            },
        })
    }
}

/// Periodic copies of the metadata index. Off until a directory is chosen.
#[derive(Debug, Clone)]
struct BackupConfig {
    directory: PathBuf,
    interval: Duration,
    limits: BackupLimits,
}

impl BackupConfig {
    fn from_values(
        directory: Option<&str>,
        interval: Option<&str>,
        keep: Option<&str>,
        bytes: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let Some(directory) = directory else {
            if interval.or(keep).or(bytes).is_some() {
                return Err(
                    "RABS_BACKUP_INTERVAL_SECS, RABS_BACKUP_KEEP and RABS_BACKUP_MAX_BYTES need RABS_BACKUP_DIR"
                        .into(),
                );
            }
            return Ok(None);
        };
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() {
            return Err("RABS_BACKUP_DIR must be an absolute path".into());
        }
        let keep = number(keep, 3, 1000, "RABS_BACKUP_KEEP")?;
        if keep < 2 {
            return Err("RABS_BACKUP_KEEP must be an integer in 2..=1000".into());
        }
        Ok(Some(Self {
            directory,
            interval: Duration::from_secs(number(
                interval,
                3600,
                604_800,
                "RABS_BACKUP_INTERVAL_SECS",
            )?),
            limits: BackupLimits {
                keep: keep as usize,
                max_total_bytes: number(bytes, 10 << 30, 1 << 40, "RABS_BACKUP_MAX_BYTES")?,
            },
        }))
    }

    /// Age of the newest readable backup. A date in the future, after the clock
    /// was set back, says nothing about its age.
    fn newest_age(&self) -> Option<Duration> {
        let created = list_backups(&self.directory)
            .ok()?
            .into_iter()
            .rev()
            .find_map(|entry| entry.manifest.ok())?
            .created_unix_ms;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        now.checked_sub(Duration::from_millis(created))
    }

    /// A restart neither repeats a recent backup nor postpones a due one. A
    /// backup of unknown age counts as due.
    fn first_delay(&self, newest_age: Option<Duration>) -> Duration {
        newest_age.map_or(Duration::ZERO, |age| self.interval.saturating_sub(age))
    }

    fn retry_delay(&self, failures: u32) -> Duration {
        BACKUP_RETRY
            .saturating_mul(1 << failures.saturating_sub(1).min(16))
            .min(self.interval)
    }

    /// Copy the index next to its running owner. This takes neither the store's
    /// lock nor a turn from the foreground: SQLite writers do not wait for it.
    fn run(&self, cas: &LiveCas, stopped: &AtomicBool) -> Result<BackupReport, BackupError> {
        cas.verify_mount_path().map_err(BackupError::Source)?;
        create_backup(cas.cas_root(), &self.directory, self.limits, &|| {
            stopped.load(Ordering::Acquire)
        })
    }
}

#[cfg(target_os = "linux")]
static EVENT_OUTPUT: Mutex<()> = Mutex::new(());

/// Maintenance observations do not own the caller's output consumer. Keep the
/// existing stdout NDJSON contract without letting pipe/socket backpressure
/// strand the control reactor or a joined janitor that still owns the CAS.
/// Never wait on the process-wide stdio lock or queue behind another notice.
pub(super) fn report_event(line: &str, stopped: &AtomicBool) -> bool {
    #[cfg(target_os = "linux")]
    let Ok(_writer) = EVENT_OUTPUT.try_lock() else {
        return false;
    };
    write_event(line, stopped)
}

/// One NDJSON record on the daemon's stdout within a fixed budget, for a record
/// that must not be dropped because another notice is being written. A record
/// of ordinary length reaches a pipe in one atomic write.
pub(crate) fn write_event(line: &str, stopped: &AtomicBool) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(mut output) = crate::controlled_output::ControlledOutput::new(
            &std::io::stdout(),
            stopped,
            std::time::Instant::now() + Duration::from_millis(100),
        ) else {
            return false;
        };
        output.write_all(format!("{line}\n").as_bytes()).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        !stopped.load(Ordering::Acquire) && writeln!(std::io::stdout().lock(), "{line}").is_ok()
    }
}

#[derive(Debug, Clone)]
struct Config {
    reclaim: bool,
    interval: Duration,
    grace: Duration,
    limit: usize,
    scrub: ScrubConfig,
    backup: Option<BackupConfig>,
}

/// Whether the maintenance thread will accept its `RABS_GC_*`, `RABS_SCRUB_*`
/// and `RABS_BACKUP_*` settings, for an owner that reports readiness before it
/// runs.
pub(crate) fn check_maintenance_settings() -> Result<(), String> {
    Config::from_environment().map(|_| ())
}

impl Config {
    fn from_environment() -> Result<Self, String> {
        let read = |key: &str| match std::env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(format!("{key} is not UTF-8")),
        };
        let mut config = Self::from_values(
            read("RABS_GC_RECLAIM")?.as_deref(),
            read("RABS_GC_INTERVAL_SECS")?.as_deref(),
            read("RABS_GC_GRACE_SECS")?.as_deref(),
            read("RABS_GC_MAX_LOCATIONS")?.as_deref(),
        )?;
        config.scrub = ScrubConfig::from_values(
            read("RABS_SCRUB_ENABLED")?.as_deref(),
            read("RABS_SCRUB_INTERVAL_SECS")?.as_deref(),
            read("RABS_SCRUB_MAX_OBJECTS")?.as_deref(),
            read("RABS_SCRUB_MAX_BYTES")?.as_deref(),
        )?;
        config.backup = BackupConfig::from_values(
            read("RABS_BACKUP_DIR")?.as_deref(),
            read("RABS_BACKUP_INTERVAL_SECS")?.as_deref(),
            read("RABS_BACKUP_KEEP")?.as_deref(),
            read("RABS_BACKUP_MAX_BYTES")?.as_deref(),
        )?;
        Ok(config)
    }

    fn from_values(
        reclaim: Option<&str>,
        interval: Option<&str>,
        grace: Option<&str>,
        limit: Option<&str>,
    ) -> Result<Self, String> {
        let reclaim = match reclaim.map(str::trim) {
            None | Some("0" | "false" | "off") => false,
            Some("1" | "true" | "on") => true,
            _ => return Err("RABS_GC_RECLAIM requires 0/1, false/true, or off/on".into()),
        };
        Ok(Self {
            reclaim,
            interval: Duration::from_secs(number(interval, 60, 86_400, "RABS_GC_INTERVAL_SECS")?),
            grace: Duration::from_secs(number(grace, 300, 86_400, "RABS_GC_GRACE_SECS")?),
            limit: number(limit, 64, 1024, "RABS_GC_MAX_LOCATIONS")? as usize,
            scrub: ScrubConfig::from_values(None, None, None, None)?,
            backup: None,
        })
    }
}

fn number(value: Option<&str>, default: u64, maximum: u64, key: &str) -> Result<u64, String> {
    let Some(value) = value else {
        return Ok(default);
    };
    let value = value.trim();
    let parsed = (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse::<u64>().ok())
        .flatten()
        .filter(|value| (1..=maximum).contains(value));
    parsed.ok_or_else(|| format!("{key} must be an integer in 1..={maximum}"))
}

/// The mounted store's mutex serializes authority, generation admission,
/// quarantine changes and cursor progress. Maintenance never waits behind a
/// busy foreground operation, and checks for new demand between streamed reads.
fn scrub_pass(
    cas: &LiveCas,
    coord: &CoordLive,
    config: ScrubConfig,
    stopped: &AtomicBool,
) -> Result<(&'static str, Option<ScrubBatchReport>), String> {
    if stopped.load(Ordering::Acquire) {
        return Ok(("cancelled", None));
    }
    if cas.serving_refused {
        return Ok(("reconciliation-refused", None));
    }
    let expected_authority = match coord.try_idle_maintenance_authority() {
        Ok(authority) => rabs_cas::publication::authority_digest(&authority),
        Err(state) => return Ok((state, None)),
    };
    let mut store = match cas.store().try_lock() {
        Ok(store) => store,
        Err(std::sync::TryLockError::WouldBlock) => return Ok(("store-busy", None)),
        Err(std::sync::TryLockError::Poisoned(_)) => return Err("metadata lock poisoned".into()),
    };
    let database_error = |error| format!("scrub metadata: {error:?}");
    let authority = store.active_authority().map_err(database_error)?;
    if authority.as_ref().map(|row| &row.digest) != Some(&expected_authority) {
        return Ok(("no-current-authority", None));
    }
    if !store
        .query(
            "SELECT 1 FROM action_generations WHERE tombstoned != 1 LIMIT 1",
            &[],
        )
        .map_err(database_error)?
        .is_empty()
    {
        return Ok(("active-generation", None));
    }
    cas.verify_mount_path()?;
    let rows = store
        .query(
            "SELECT reason FROM decision_receipts WHERE kind = ?1 \
         AND subject = 'ordered-object-index' ORDER BY seq DESC LIMIT 1",
            &[SqlValue::Text(SCRUB_CURSOR.into())],
        )
        .map_err(database_error)?;
    let cursor = match rows.as_slice() {
        [] => None,
        [row] => match row.as_slice() {
            [SqlValue::Text(key)] if key.is_empty() => None,
            [SqlValue::Text(key)] if key.len() <= 512 => Some(key.clone()),
            _ => return Err("invalid retained scrub cursor".into()),
        },
        _ => return Err("ambiguous retained scrub cursor".into()),
    };
    let next_sequence = |store: &mut dyn RabsMetadataStore| -> Result<u64, String> {
        let rows = store
            .query("SELECT MAX(seq) FROM decision_receipts", &[])
            .map_err(database_error)?;
        let sequence = match rows.as_slice() {
            [row] => match row.as_slice() {
                [SqlValue::Null] => 0,
                [SqlValue::Int(value)] if *value >= 0 => *value,
                _ => return Err("invalid scrub receipt sequence".into()),
            },
            _ => return Err("ambiguous scrub receipt sequence".into()),
        };
        sequence
            .checked_add(1)
            .filter(|value| *value < i64::MAX)
            .map(|value| value as u64)
            .ok_or_else(|| "scrub receipt sequence exhausted".into())
    };
    let sequence = next_sequence(&mut *store)?;
    let report = scrub_and_repair_batch(
        &mut *store,
        cas.cas_root(),
        sequence,
        cursor.as_deref(),
        config.limits,
        &|| {
            !stopped.load(Ordering::Acquire)
                && cas.verify_mount_path().is_ok()
                && coord
                    .try_idle_maintenance_authority()
                    .is_ok_and(|authority| {
                        rabs_cas::publication::authority_digest(&authority) == expected_authority
                    })
        },
    )
    .map_err(database_error)?;
    // Retain only completed-object progress. Replaying an interrupted page is
    // safe, including a copy which was repaired but not yet released.
    cas.verify_mount_path()?;
    let sequence = next_sequence(&mut *store)?;
    store
        .record_decision_receipt(
            SCRUB_CURSOR,
            "ordered-object-index",
            sequence,
            if report.interrupted {
                "interrupted"
            } else {
                "completed"
            },
            report.next_object_key.as_deref().unwrap_or(""),
        )
        .map_err(database_error)?;
    Ok((
        if report.interrupted {
            "interrupted"
        } else {
            "completed"
        },
        Some(report),
    ))
}

struct Worker {
    cancelled: Arc<AtomicBool>,
    wake: mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    fn start(
        cas: Arc<LiveCas>,
        quota: Option<u64>,
        config: Config,
        coord: Arc<CoordLive>,
    ) -> Result<Self, String> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        let (wake, receiver) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("rabs-cas-janitor".into())
            .spawn(move || {
                let mut collector = Reclaimer::default();
                let mut first = true;
                let mut gc_due = Instant::now();
                // Continue durable progress at the configured cadence; do not
                // begin a full integrity sweep on every daemon launch.
                let mut scrub_due = Instant::now() + config.scrub.interval;
                let mut backup_failures = 0;
                let mut backup = config.backup.as_ref().map(|backup| {
                    let delay = backup.first_delay(backup.newest_age());
                    (backup, Instant::now() + delay)
                });
                while !stop.load(Ordering::Acquire) {
                    if Instant::now() >= gc_due {
                    if config.reclaim {
                        match collector.sweep(&cas, config.grace, config.limit) {
                            Ok(report) => {
                                report_event(
                                    &serde_json::json!({
                                        "v":1, "kind":"janitor-physical-gc", "state":report.state,
                                        "observed":report.observed,
                                        "unlinked_files":report.unlinked_files,
                                        "unlinked_bytes":report.unlinked_bytes,
                                        "recovered_locations":report.recovered_locations,
                                        "retained":report.retained,
                                    })
                                    .to_string(),
                                    &stop,
                                );
                            }
                            Err(reason) => {
                                event_error("janitor-physical-gc-failed", &reason, &stop);
                            }
                        }
                    } else if first {
                        // Preserve the existing non-deleting startup audit when
                        // physical reclamation has not been explicitly enabled.
                        match cas.gc_sweep(rabs_cas::gc::GcMode::Normal) {
                            Ok(report) => {
                                report_event(
                                    &format!(
                                        "{{\"v\":1,\"kind\":\"janitor-gc-sweep\",\"planned\":{},\"reclaimed\":{},\"skipped\":{}}}",
                                        report.planned, report.reclaimed, report.skipped,
                                    ),
                                    &stop,
                                );
                            }
                            Err(reason) => {
                                event_error("janitor-gc-sweep-failed", &reason, &stop);
                            }
                        }
                    }
                    first = false;
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    match measure_usage(cas.cas_root(), &stop) {
                        Ok(bytes) => {
                            if let Some(quota) = quota
                                && bytes > quota
                            {
                                report_event(
                                    &format!(
                                        "{{\"v\":1,\"kind\":\"janitor-quota-exceeded\",\"bytes\":{bytes},\"quota_bytes\":{quota}}}"
                                    ),
                                    &stop,
                                );
                            }
                            // Keep this event's numeric bytes field last for the
                            // existing CLI consumer; failures emit no bogus zero.
                            report_event(
                                &format!(
                                    "{{\"v\":1,\"kind\":\"janitor-store-usage\",\"bytes\":{bytes}}}"
                                ),
                                &stop,
                            );
                        }
                        Err(reason) if !stop.load(Ordering::Acquire) => {
                            event_error("janitor-store-usage-unavailable", &reason, &stop);
                        }
                        Err(_) => break,
                    }
                    gc_due = Instant::now() + config.interval;
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    if config.scrub.enabled && Instant::now() >= scrub_due {
                        let started = Instant::now();
                        let mut next_delay = config.scrub.interval.min(config.interval);
                        match scrub_pass(&cas, &coord, config.scrub, &stop) {
                            Ok((state, report)) => {
                                if report.as_ref().is_some_and(|r| !r.interrupted && r.next_object_key.is_none()) {
                                    next_delay = config.scrub.interval;
                                }
                                report_event(
                                    &serde_json::json!({
                                        "v":1, "kind":"janitor-cas-scrub", "state":state,
                                        "elapsed_ms":started.elapsed().as_millis(),
                                        "inspected_objects":report.as_ref().map_or(0, |r| r.inspected_objects),
                                        "deferred_objects":report.as_ref().map_or(0, |r| r.deferred_objects),
                                        "scanned_locations":report.as_ref().map_or(0, |r| r.scrub.scanned_locations),
                                        "scanned_bytes":report.as_ref().map_or(0, |r| r.scanned_bytes),
                                        "proof_read_bytes_reserved":report.as_ref().map_or(0, |r| r.proof_read_bytes_reserved),
                                        "repaired_bytes":report.as_ref().map_or(0, |r| r.repaired_bytes),
                                        "quarantined_locations":report.as_ref().map_or(0, |r| r.scrub.quarantined_locations.len()),
                                        "repaired_locations":report.as_ref().map_or(0, |r| r.scrub.repaired_locations.len()),
                                        "escalated_objects":report.as_ref().map_or(0, |r| r.scrub.escalated_logical_objects.len()),
                                        "more_objects":report.as_ref().is_some_and(|r| r.next_object_key.is_some()),
                                    }).to_string(),
                                    &stop,
                                );
                            }
                            Err(reason) => event_error("janitor-cas-scrub-failed", &reason, &stop),
                        }
                        // Incomplete pages and foreground deferrals retry at
                        // ordinary cadence, not after another complete sweep interval.
                        scrub_due = Instant::now() + next_delay;
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    if let Some((backup, due)) = &mut backup
                        && Instant::now() >= *due
                    {
                        let started = Instant::now();
                        let next_delay = match backup.run(&cas, &stop) {
                            Ok(report) => {
                                backup_failures = 0;
                                report_event(&backup_event(&report, started.elapsed()), &stop);
                                backup.interval
                            }
                            Err(BackupError::Cancelled) => break,
                            Err(error) => {
                                backup_failures += 1;
                                let next_delay = backup.retry_delay(backup_failures);
                                failure_event(
                                    &backup_failure_event(
                                        backup,
                                        &error,
                                        backup_failures,
                                        next_delay,
                                    ),
                                    &stop,
                                );
                                next_delay
                            }
                        };
                        *due = Instant::now() + next_delay;
                    }
                    // Delay AFTER a completed pass, not a catch-up interval. A slow
                    // scan cannot queue a second scan or buy another deletion budget.
                    // A scrub-only wake never grants another GC deletion budget.
                    let gc_delay = gc_due.saturating_duration_since(Instant::now());
                    let mut delay = if config.scrub.enabled {
                        gc_delay.min(scrub_due.saturating_duration_since(Instant::now()))
                    } else {
                        gc_delay
                    };
                    if let Some((_, due)) = &backup {
                        delay = delay.min(due.saturating_duration_since(Instant::now()));
                    }
                    match receiver.recv_timeout(delay) {
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|error| format!("start CAS maintenance: {error}"))?;
        Ok(Self {
            cancelled,
            wake,
            thread: Some(thread),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.wake.send(());
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            event_error(
                "janitor-maintenance-panicked",
                "joined worker panicked; no worker remains",
                &self.cancelled,
            );
        }
    }
}

fn backup_event(report: &BackupReport, elapsed: Duration) -> String {
    let manifest = &report.manifest;
    serde_json::json!({
        "v":1, "kind":"janitor-metadata-backup", "generation":manifest.generation,
        "elapsed_ms":elapsed.as_millis(),
        "database_bytes":manifest.database_bytes,
        "database_sha256":manifest.database_sha256,
        "authority_term":manifest.facts.authority_term,
        "history_position":manifest.facts.history_position,
        "publications":manifest.facts.publications,
        "kept":report.kept, "retired":report.retired, "unusable":report.unusable,
        "problems":report.problems.len(), "first_problem":report.problems.first(),
    })
    .to_string()
}

/// Says how old the last usable backup is, because that is what a failure puts
/// at risk. `missed_intervals` counts whole intervals since then.
fn backup_failure_event(
    config: &BackupConfig,
    error: &BackupError,
    failures: u32,
    next_delay: Duration,
) -> serde_json::Value {
    let age = config.newest_age();
    serde_json::json!({
        "v":1, "kind":"janitor-metadata-backup-failed",
        "code":error.code(), "reason":error.to_string(),
        "failures":failures,
        "newest_backup_age_seconds":age.map(|age| age.as_secs()),
        "missed_intervals":age.map(|age| age.as_secs() / config.interval.as_secs().max(1)),
        "retry_seconds":next_delay.as_secs(),
    })
}

fn event_error(kind: &str, reason: &str, stopped: &AtomicBool) {
    failure_event(
        &serde_json::json!({"v":1,"kind":kind,"reason":reason}),
        stopped,
    );
}

fn failure_event(event: &serde_json::Value, stopped: &AtomicBool) {
    let line = event.to_string();
    if !report_event(&line, stopped) {
        // Preserve operational failures on the independent diagnostic stream
        // when stdout is unavailable. That writer has its own bounded budget.
        crate::edge::server::report_log_line(&line);
    }
}

/// Count regular-file bytes once per inode, plus link bytes WITHOUT following
/// symlinks. This is an observational usage sample, not a coherent filesystem
/// snapshot or free-block measurement. Any incomplete traversal is an error.
fn measure_usage(root: &Path, cancelled: &AtomicBool) -> Result<u64, String> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = HashSet::new();
    let mut entries = 0_usize;
    let mut bytes = 0_u64;
    while let Some(directory) = pending.pop() {
        if cancelled.load(Ordering::Acquire) {
            return Err("usage scan cancelled".into());
        }
        let metadata = fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
        if !metadata.file_type().is_dir() {
            return Err("usage directory changed type".into());
        }
        for entry in fs::read_dir(directory).map_err(|e| e.to_string())? {
            if cancelled.load(Ordering::Acquire) {
                return Err("usage scan cancelled".into());
            }
            entries = entries.checked_add(1).ok_or("usage entry count overflow")?;
            if entries > MAX_USAGE_ENTRIES {
                return Err("usage inventory limit exceeded".into());
            }
            let path = entry.map_err(|e| e.to_string())?.path();
            let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if metadata.file_type().is_dir() {
                pending.push(path);
            } else if metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                if files.insert((metadata.dev(), metadata.ino())) {
                    bytes = bytes
                        .checked_add(metadata.len())
                        .ok_or("usage byte count overflow")?;
                }
            } else {
                return Err("unsupported node in usage inventory".into());
            }
        }
    }
    Ok(bytes)
}

pub(super) fn work(
    mounted: Result<Arc<LiveCas>, String>,
    quota: Option<u64>,
    coord: Arc<CoordLive>,
) -> SubsystemWork {
    Box::new(move |cx, mut shutdown| {
        Box::pin(async move {
            let cas = mounted?;
            let stopped = AtomicBool::new(false);
            let config = Config::from_environment().inspect_err(|reason| {
                event_error("janitor-gc-config-refused", reason, &stopped);
            })?;
            report_event(
                &serde_json::json!({
                    "v":1, "kind":"janitor-cas-mounted", "root":cas.cas_root().display().to_string(),
                    "serving_refused":cas.serving_refused, "repaired":cas.repaired, "reported":cas.reported,
                })
                .to_string(),
                &stopped,
            );
            report_event(
                &serde_json::json!({
                    "v":1,"kind":"janitor-maintenance-config", "physical_reclaim":config.reclaim,
                    "interval_seconds":config.interval.as_secs(), "grace_seconds":config.grace.as_secs(),
                    "max_locations":config.limit, "quota_advisory":true,
                    "scrub_enabled":config.scrub.enabled,
                    "scrub_interval_seconds":config.scrub.interval.as_secs(),
                    "scrub_max_objects":config.scrub.limits.max_objects,
                    "scrub_max_bytes":config.scrub.limits.max_bytes,
                    "backup_directory":config.backup.as_ref().map(|b| b.directory.display().to_string()),
                    "backup_interval_seconds":config.backup.as_ref().map(|b| b.interval.as_secs()),
                    "backup_keep":config.backup.as_ref().map(|b| b.limits.keep),
                    "backup_max_bytes":config.backup.as_ref().map(|b| b.limits.max_total_bytes),
                })
                .to_string(),
                &stopped,
            );
            let owner = Worker::start(cas, quota, config, coord)?;
            cx.trace("janitor region up: recurring joined maintenance outside control reactor");
            shutdown.wait().await;
            drop(owner);
            Ok(())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::janitor::store::mount_and_reconcile;
    use crate::test_util::private_tempdir;
    use rabs_scheduler::speculation_brownout::PressureBand;
    use std::os::unix::fs::symlink;

    /// The child enters the test body before stdout becomes unavailable, so
    /// test-harness announcements cannot mask a blocked production writer.
    /// Completion is a separate file, and the exact child is killed/reaped if
    /// a regression prevents region shutdown. No test mocks the sink or CAS.
    #[cfg(target_os = "linux")]
    fn with_unavailable_stdout(test_name: &str, close_reader: bool, case: impl FnOnce()) {
        use rustix::fs::{Mode, OFlags, fcntl_getfl, open};
        use std::fs::File;
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::process::{Child, Command, Stdio};
        use std::time::Instant;

        const CHILD_TEST: &str = "RABS_JANITOR_STDOUT_TEST";
        const CHILD_ROOT: &str = "RABS_JANITOR_STDOUT_TEST_ROOT";
        let test_name = test_name.strip_prefix("rabsd::").unwrap_or(test_name);
        if std::env::var(CHILD_TEST).as_deref() == Ok(test_name) {
            let root = std::path::PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
            fs::write(root.join("ready"), b"test body ready").unwrap();
            std::io::stdin().read_exact(&mut [0_u8]).unwrap();
            case();
            fs::write(root.join("completed"), b"region drained and mount released").unwrap();
            // All case-owned resources have dropped. Avoid asking the test
            // harness to print its verdict to the deliberately unusable pipe.
            std::process::exit(0);
        }

        struct ChildOwner(Child);
        impl Drop for ChildOwner {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }

        let root = private_tempdir();
        let (reader, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut reader = Some(reader);
        let flags = fcntl_getfl(&writer).unwrap();
        assert!(!flags.contains(OFlags::NONBLOCK));
        let log = root.path().join("stderr.log");
        let mut child = ChildOwner(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test_name, "--nocapture"])
                .env(CHILD_TEST, test_name)
                .env(CHILD_ROOT, root.path())
                .env("RABS_GC_RECLAIM", "0")
                .env("RABS_GC_INTERVAL_SECS", "60")
                .env("RABS_GC_GRACE_SECS", "1")
                .env("RABS_GC_MAX_LOCATIONS", "1")
                .stdin(Stdio::piped())
                .stdout(File::from(writer.try_clone().unwrap()))
                .stderr(File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while !root.path().join("ready").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "janitor child did not enter {test_name}: {}",
                fs::read_to_string(&log).unwrap(),
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        if close_reader {
            drop(reader.take());
        } else {
            // A distinct nonblocking description fills the real pipe without
            // changing the blocking flags inherited by the daemon region.
            let filler = open(
                format!("/proc/self/fd/{}", writer.as_raw_fd()),
                OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            loop {
                match rustix::io::write(&filler, &[0x5a; 4096]) {
                    Ok(count) => assert!(count > 0),
                    Err(rustix::io::Errno::AGAIN) => break,
                    result => panic!("unexpected stdout pipe fill: {result:?}"),
                }
            }
            assert_eq!(
                rustix::io::write(&filler, b"x"),
                Err(rustix::io::Errno::AGAIN)
            );
        }
        child.0.stdin.take().unwrap().write_all(b"x").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "{test_name} retained its CAS behind unavailable stdout: {}",
                fs::read_to_string(&log).unwrap(),
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let diagnostics = fs::read_to_string(&log).unwrap();
        assert!(status.success(), "{test_name} failed: {diagnostics}");
        assert!(root.path().join("completed").is_file(), "{diagnostics}");
        assert!(!diagnostics.contains("panicked"), "{diagnostics}");
        assert!(
            diagnostics.contains("janitor-test-failure"),
            "{diagnostics}"
        );
        assert_eq!(fcntl_getfl(&writer).unwrap(), flags);
    }

    #[cfg(target_os = "linux")]
    fn run_janitor_behind_unavailable_stdout() {
        use rabs_asupersync::daemon_runtime::{DaemonRunOptions, run_daemon};
        use rabs_cas::metadata_store::RabsMetadataStore;

        // Exercise both production mount owners. Only recurring maintenance
        // executes a sweep; neither may block shutdown while reporting startup.
        for recurring in [true, false] {
            let root = private_tempdir();
            let cas = Arc::new(mount_and_reconcile(root.path()).unwrap());
            let weak = Arc::downgrade(&cas);
            let janitor = if recurring {
                work(Ok(cas), Some(1), Arc::new(CoordLive::new()))
            } else {
                crate::janitor::store::janitor_work_holding(Ok(cas))
            };
            let receipt = run_daemon(DaemonRunOptions {
                run_for: Some(Duration::from_secs(1)),
                janitor_work: Some(janitor),
                ..DaemonRunOptions::default()
            })
            .unwrap();
            assert!(receipt.clean(), "{}", receipt.to_json_line());
            assert!(
                weak.upgrade().is_none(),
                "joined janitor retained the mount"
            );
            let reopened = mount_and_reconcile(root.path()).unwrap();
            let rows = reopened
                .store()
                .lock()
                .unwrap()
                .query("SELECT seq FROM gc_receipts", &[])
                .unwrap();
            assert_eq!(
                rows.len(),
                usize::from(recurring),
                "the actual janitor sweep did not execute"
            );
        }
        // Operational errors retain an independent, bounded stderr fallback.
        event_error(
            "janitor-test-failure",
            "retained failure",
            &AtomicBool::new(false),
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_stdout_cannot_block_region_startup_or_retain_the_cas_mount() {
        with_unavailable_stdout(
            concat!(
                module_path!(),
                "::stalled_stdout_cannot_block_region_startup_or_retain_the_cas_mount"
            ),
            false,
            run_janitor_behind_unavailable_stdout,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn broken_stdout_cannot_panic_maintenance_or_lose_failure_diagnostics() {
        with_unavailable_stdout(
            concat!(
                module_path!(),
                "::broken_stdout_cannot_panic_maintenance_or_lose_failure_diagnostics"
            ),
            true,
            run_janitor_behind_unavailable_stdout,
        );
    }

    #[test]
    fn config_is_opt_in_bounded_and_never_silently_repairs_invalid_values() {
        let default = Config::from_values(None, None, None, None).unwrap();
        assert!(!default.reclaim);
        assert_eq!(default.interval, Duration::from_secs(60));
        assert_eq!(default.grace, Duration::from_secs(300));
        assert_eq!(default.limit, 64);
        for value in ["1", "true", "on"] {
            assert!(
                Config::from_values(Some(value), Some("1"), Some("1"), Some("1024"))
                    .unwrap()
                    .reclaim
            );
        }
        for value in ["", "yes", "garbage"] {
            assert!(Config::from_values(Some(value), None, None, None).is_err());
        }
        for value in ["0", "-1", "+1", "1.5", "18446744073709551616", "86401"] {
            assert!(Config::from_values(None, Some(value), None, None).is_err());
            assert!(Config::from_values(None, None, Some(value), None).is_err());
        }
        assert!(Config::from_values(None, None, None, Some("1025")).is_err());
    }

    #[test]
    fn backups_need_a_directory_and_keep_their_rhythm_across_restarts() {
        let of = BackupConfig::from_values;
        assert!(of(None, None, None, None).unwrap().is_none());
        // A bound without a directory is a mistake, not a wish for no backups.
        assert!(of(None, Some("60"), None, None).is_err());
        assert!(of(None, None, Some("2"), None).is_err());
        assert!(of(None, None, None, Some("1")).is_err());
        for directory in ["", "backups", "./backups"] {
            assert!(of(Some(directory), None, None, None).is_err());
        }
        for keep in ["0", "1", "1001", "x"] {
            assert!(of(Some("/b"), None, Some(keep), None).is_err(), "{keep}");
        }
        assert!(of(Some("/b"), Some("604801"), None, None).is_err());
        assert!(of(Some("/b"), None, None, Some("0")).is_err());

        let hourly = of(Some("/b"), None, None, None).unwrap().unwrap();
        assert_eq!(hourly.interval, Duration::from_secs(3600));
        assert_eq!(hourly.limits.keep, 3);
        assert_eq!(hourly.limits.max_total_bytes, 10 << 30);
        let seconds = Duration::from_secs;
        assert_eq!(hourly.first_delay(None), Duration::ZERO);
        assert_eq!(hourly.first_delay(Some(seconds(600))), seconds(3000));
        assert_eq!(hourly.first_delay(Some(seconds(9000))), Duration::ZERO);
        let retries: Vec<_> = (1..=6).map(|n| hourly.retry_delay(n).as_secs()).collect();
        assert_eq!(retries, [300, 600, 1200, 2400, 3600, 3600]);
        assert_eq!(hourly.retry_delay(u32::MAX), hourly.interval);
        let often = of(Some("/b"), Some("5"), None, None).unwrap().unwrap();
        assert_eq!(often.retry_delay(1), seconds(5));
    }

    #[test]
    fn a_backup_from_before_the_clock_was_set_back_does_not_postpone_the_next() {
        use rabs_cas::metadata_backup::{BACKUP_MANIFEST, generation_path};
        let (_root, cas, _coord) = scrub_fixture();
        let backups = private_tempdir();
        let directory = backups.path().canonicalize().unwrap();
        let hourly = BackupConfig::from_values(directory.to_str(), None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(hourly.newest_age(), None);
        let made = hourly.run(&cas, &AtomicBool::new(false)).unwrap().manifest;
        assert!(hourly.newest_age().unwrap() < Duration::from_secs(600));

        let path = generation_path(&directory, 1).join(BACKUP_MANIFEST);
        let dated = |ms: u64| format!("created_unix_ms={ms}\n");
        let text = fs::read_to_string(&path).unwrap().replace(
            &dated(made.created_unix_ms),
            &dated(made.created_unix_ms + 3_600_000),
        );
        fs::write(&path, text).unwrap();
        assert!(list_backups(&directory).unwrap()[0].manifest.is_ok());
        assert_eq!(hourly.newest_age(), None);
        assert_eq!(hourly.first_delay(hourly.newest_age()), Duration::ZERO);
    }

    fn scrub_fixture() -> (tempfile::TempDir, Arc<LiveCas>, Arc<CoordLive>) {
        let root = private_tempdir();
        let cas = Arc::new(mount_and_reconcile(root.path()).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord
            .acquire_boot_authority("scheduled-scrub-test")
            .unwrap();
        (root, cas, coord)
    }

    fn put_scrub_object(
        cas: &LiveCas,
        bytes: &[u8],
    ) -> (
        rabs_protocol::result_identity::TypedDigest,
        std::path::PathBuf,
    ) {
        use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, RAW_PROFILE_V1, put_if_absent};
        use rabs_cas::digest_set::{DigestRequest, digest_set};
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            cas.layout(),
            &mut *cas.store().lock().unwrap(),
            &object,
            &mut &bytes[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let path = cas
            .layout()
            .published_path(&object, RAW_PROFILE_V1, &object);
        (object, path)
    }

    #[test]
    fn scrub_configuration_is_bounded_and_can_be_disabled() {
        let defaults = ScrubConfig::from_values(None, None, None, None).unwrap();
        assert!(defaults.enabled);
        assert_eq!(defaults.interval, Duration::from_secs(3600));
        assert_eq!(defaults.limits.max_objects, 16);
        assert_eq!(defaults.limits.max_replicas, 32);
        assert_eq!(defaults.limits.max_bytes, 8 * 1024 * 1024);
        for value in ["0", "false", "off"] {
            assert!(
                !ScrubConfig::from_values(Some(value), None, None, None)
                    .unwrap()
                    .enabled
            );
        }
        for value in ["1", "true", "on"] {
            assert!(
                ScrubConfig::from_values(Some(value), Some("1"), Some("1"), Some("1"))
                    .unwrap()
                    .enabled
            );
        }
        let maximum =
            ScrubConfig::from_values(None, Some("604800"), Some("1024"), Some("1073741824"))
                .unwrap();
        assert_eq!(maximum.interval, Duration::from_secs(604_800));
        assert_eq!(maximum.limits.max_objects, 1024);
        assert_eq!(maximum.limits.max_bytes, 1024 * 1024 * 1024);
        for value in ["0", "-1", "", "+1", "1.5", "18446744073709551616"] {
            assert!(ScrubConfig::from_values(None, Some(value), None, None).is_err());
            assert!(ScrubConfig::from_values(None, None, Some(value), None).is_err());
            assert!(ScrubConfig::from_values(None, None, None, Some(value)).is_err());
        }
        for value in ["", "yes", "garbage"] {
            assert!(ScrubConfig::from_values(Some(value), None, None, None).is_err());
        }
        assert!(ScrubConfig::from_values(None, Some("604801"), None, None).is_err());
        assert!(ScrubConfig::from_values(None, None, Some("1025"), None).is_err());
        assert!(ScrubConfig::from_values(None, None, None, Some("1073741825")).is_err());
    }

    #[test]
    fn scrub_defers_pressure_busy_store_cancellation_and_active_generation() {
        let (_root, cas, coord) = scrub_fixture();
        let config = ScrubConfig::from_values(None, None, None, None).unwrap();
        let stop = AtomicBool::new(false);
        let (_, path) = put_scrub_object(&cas, b"not silently repaired while busy");
        fs::write(&path, b"damaged").unwrap();
        coord.set_speculation_pressure(PressureBand::Soft).unwrap();
        assert_eq!(
            scrub_pass(&cas, &coord, config, &stop).unwrap().0,
            "pressure"
        );
        coord
            .set_speculation_pressure(PressureBand::Normal)
            .unwrap();
        {
            let _held = cas.store().lock().unwrap();
            assert_eq!(
                scrub_pass(&cas, &coord, config, &stop).unwrap().0,
                "store-busy"
            );
        }
        stop.store(true, Ordering::Release);
        assert_eq!(
            scrub_pass(&cas, &coord, config, &stop).unwrap().0,
            "cancelled"
        );
        stop.store(false, Ordering::Release);
        {
            let mut store = cas.store().lock().unwrap();
            let authority = rabs_cas::publication::authority_digest(&coord.authority().unwrap());
            let key = rabs_key::typed_digest::compute(
                rabs_key::typed_digest::DOMAIN_ACTION_KEY,
                b"foreground compile",
            );
            store.allocate_bound_generation(&authority, &key).unwrap();
        }
        assert_eq!(
            scrub_pass(&cas, &coord, config, &stop).unwrap().0,
            "active-generation"
        );
        assert_eq!(fs::read(&path).unwrap(), b"damaged");
        assert!(
            rabs_cas::materialization::list_quarantines(&mut *cas.store().lock().unwrap(), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            cas.store()
                .lock()
                .unwrap()
                .query(
                    "SELECT 1 FROM decision_receipts WHERE kind = ?1",
                    &[SqlValue::Text(SCRUB_CURSOR.into())],
                )
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn scrub_resumes_its_durable_page_after_a_new_daemon_authority() {
        use rabs_cas::metadata_store::digest_key;
        let (root, cas, coord) = scrub_fixture();
        let a = put_scrub_object(&cas, b"first retained object");
        let b = put_scrub_object(&cas, b"second retained object");
        let config = ScrubConfig::from_values(None, None, Some("1"), None).unwrap();
        let stop = AtomicBool::new(false);
        let (_, first) = scrub_pass(&cas, &coord, config, &stop).unwrap();
        let cursor = first.unwrap().next_object_key.unwrap();
        let later = if digest_key(&a.0) > cursor { a } else { b };
        assert!(digest_key(&later.0) > cursor);
        fs::write(&later.1, b"bit rot after first page").unwrap();
        drop(coord);
        drop(cas);

        let cas = Arc::new(mount_and_reconcile(root.path()).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        coord
            .acquire_boot_authority("scheduled-scrub-test")
            .unwrap();
        let (_, second) = scrub_pass(&cas, &coord, config, &stop).unwrap();
        let second = second.unwrap();
        assert_eq!(second.inspected_objects, 1);
        assert_eq!(
            second.scrub.quarantined_locations,
            vec![later.1.to_str().unwrap().to_owned()]
        );
        assert_eq!(
            second.scrub.escalated_logical_objects,
            vec![digest_key(&later.0)]
        );
        assert!(second.next_object_key.is_none());
        assert!(
            !cas.store()
                .lock()
                .unwrap()
                .object_located(&later.0)
                .unwrap(),
            "an object without a verified donor must remain unavailable"
        );
    }

    #[test]
    fn recurring_owner_detects_and_repairs_corruption_without_manual_verify() {
        use rabs_cas::blob_store::RAW_PROFILE_V1;
        use rabs_cas::materialization::inspect_quarantine;
        use rabs_cas::metadata_store::QuarantineScope;
        let (root, cas, coord) = scrub_fixture();
        let bytes = b"replica recovered by the actual recurring janitor";
        let (object, path) = put_scrub_object(&cas, bytes);
        let donor = root.path().join("verified-donor.raw");
        fs::write(&donor, bytes).unwrap();
        cas.store()
            .lock()
            .unwrap()
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        fs::write(&path, b"seeded corruption").unwrap();
        let mut config = Config::from_values(None, None, None, None).unwrap();
        config.scrub.interval = Duration::from_millis(25);
        let owner = Worker::start(Arc::clone(&cas), None, config, Arc::clone(&coord)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if fs::read(&path).unwrap().as_slice() == bytes
                && inspect_quarantine(
                    &mut *cas.store().lock().unwrap(),
                    QuarantineScope::Location,
                    path.to_str().unwrap(),
                )
                .unwrap()
                .is_none()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "scheduled scrub did not repair the actual replica"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(owner);
        assert!(mount_and_reconcile(root.path()).is_err());
        drop(coord);
        drop(cas);
        let reopened = mount_and_reconcile(root.path()).unwrap();
        assert_eq!(fs::read(&path).unwrap().as_slice(), bytes);
        assert!(
            reopened
                .store()
                .lock()
                .unwrap()
                .object_located(&object)
                .unwrap()
        );
    }

    #[test]
    fn fast_scrub_ticks_cannot_spend_extra_physical_gc_budgets() {
        let (_root, cas, coord) = scrub_fixture();
        let (_, path) = put_scrub_object(&cas, b"unreachable but still inside the GC interval");
        let mut config = Config::from_values(Some("on"), Some("60"), Some("1"), None).unwrap();
        config.grace = Duration::from_millis(50);
        config.scrub.interval = Duration::from_millis(10);
        let owner = Worker::start(Arc::clone(&cas), None, config, coord).unwrap();
        let started = Instant::now();
        loop {
            let rows = cas
                .store()
                .lock()
                .unwrap()
                .query(
                    "SELECT COUNT(*) FROM decision_receipts WHERE kind = ?1",
                    &[SqlValue::Text(SCRUB_CURSOR.into())],
                )
                .unwrap();
            let completed = matches!(rows.as_slice(), [row]
                if matches!(row.as_slice(), [SqlValue::Int(count)] if *count >= 3));
            if completed && started.elapsed() >= Duration::from_millis(100) {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "recurring scrub did not run"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(owner);
        assert!(
            path.is_file(),
            "a scrub wake incorrectly admitted a second physical GC sweep"
        );
        let receipts = cas
            .store()
            .lock()
            .unwrap()
            .query("SELECT COUNT(*) FROM gc_receipts", &[])
            .unwrap();
        // The initial GC pass may legitimately defer while this test polls
        // the writer mutex. Scrub-only wakes must never admit another pass.
        assert!(
            matches!(receipts.as_slice(), [row]
                if matches!(row.as_slice(), [SqlValue::Int(0 | 1)])),
            "scrub wakes admitted extra GC passes: {receipts:?}"
        );
    }

    #[test]
    fn usage_never_follows_directory_links_or_double_counts_hardlinks() {
        let root = private_tempdir();
        let outside = private_tempdir();
        fs::write(root.path().join("file"), b"abc").unwrap();
        fs::hard_link(root.path().join("file"), root.path().join("hardlink")).unwrap();
        fs::write(outside.path().join("large"), vec![0_u8; 1024 * 1024]).unwrap();
        symlink(outside.path(), root.path().join("outside")).unwrap();
        symlink(root.path(), root.path().join("cycle")).unwrap();
        let links = fs::symlink_metadata(root.path().join("outside"))
            .unwrap()
            .len()
            + fs::symlink_metadata(root.path().join("cycle"))
                .unwrap()
                .len();
        assert_eq!(
            measure_usage(root.path(), &AtomicBool::new(false)).unwrap(),
            3 + links
        );
    }

    #[test]
    fn unavailable_cancelled_or_linked_root_never_becomes_zero_usage() {
        let root = private_tempdir();
        assert!(measure_usage(&root.path().join("absent"), &AtomicBool::new(false)).is_err());
        assert!(measure_usage(root.path(), &AtomicBool::new(true)).is_err());
        symlink(root.path(), root.path().join("alias")).unwrap();
        assert!(measure_usage(&root.path().join("alias"), &AtomicBool::new(false)).is_err());
    }

    #[test]
    fn maintenance_owner_keeps_mount_until_cancelled_thread_has_joined() {
        let root = private_tempdir();
        let cas = Arc::new(mount_and_reconcile(root.path()).unwrap());
        let weak = Arc::downgrade(&cas);
        let owner = Worker::start(
            Arc::clone(&cas),
            None,
            Config::from_values(None, None, None, None).unwrap(),
            Arc::new(CoordLive::new()),
        )
        .unwrap();
        drop(cas);
        assert!(weak.upgrade().is_some());
        assert!(mount_and_reconcile(root.path()).is_err());
        drop(owner);
        assert!(weak.upgrade().is_none());
        assert!(mount_and_reconcile(root.path()).is_ok());
    }
}
