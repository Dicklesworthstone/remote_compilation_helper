//! Memory metrics collection from /proc/meminfo.
//!
//! Reads Linux /proc/meminfo to track available memory, usage patterns,
//! and memory pressure for worker health monitoring.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;
use tracing::{debug, warn};

/// Errors that can occur during memory metrics collection.
#[derive(Error, Debug)]
pub enum MemoryError {
    #[error("failed to read /proc/meminfo: {0}")]
    ReadError(#[from] std::io::Error),

    #[error("failed to parse /proc/meminfo: missing required field '{0}'")]
    MissingField(String),

    #[error("failed to parse value for field '{field}': {value}")]
    ParseError { field: String, value: String },
}

/// Raw memory information parsed from /proc/meminfo.
///
/// All values are in kilobytes (kB) as reported by the kernel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    /// Total usable RAM (physical minus reserved).
    pub total_kb: u64,
    /// Free memory (not in use at all).
    pub free_kb: u64,
    /// Available memory for new allocations (kernel estimate).
    /// This is the best indicator of usable memory.
    pub available_kb: u64,
    /// Memory used for block device buffers.
    pub buffers_kb: u64,
    /// Memory used for file caching.
    pub cached_kb: u64,
    /// Total swap space.
    pub swap_total_kb: u64,
    /// Free swap space.
    pub swap_free_kb: u64,
    /// Memory waiting to be written to disk.
    pub dirty_kb: u64,
    /// Memory currently being written to disk.
    pub writeback_kb: u64,
}

impl MemoryInfo {
    /// Read memory information from /proc/meminfo.
    pub fn read_from_proc() -> Result<Self, MemoryError> {
        let content = std::fs::read_to_string("/proc/meminfo")?;
        Self::parse(&content)
    }

    /// Parse /proc/meminfo content.
    pub fn parse(content: &str) -> Result<Self, MemoryError> {
        let mut map: HashMap<String, u64> = HashMap::new();

        for line in content.lines() {
            if let Some((key, value)) = line.split_once(':') {
                // Value format: "    12345 kB" or "    12345"
                let value_str = value.trim().trim_end_matches(" kB").trim();
                if let Ok(kb) = value_str.parse::<u64>() {
                    map.insert(key.to_string(), kb);
                }
            }
        }

        // Extract required fields
        let total_kb = *map
            .get("MemTotal")
            .ok_or_else(|| MemoryError::MissingField("MemTotal".to_string()))?;

        let free_kb = *map
            .get("MemFree")
            .ok_or_else(|| MemoryError::MissingField("MemFree".to_string()))?;

        // MemAvailable may not exist on very old kernels (< 3.14)
        // Fall back to Free + Buffers + Cached estimate
        let available_kb = map.get("MemAvailable").copied().unwrap_or_else(|| {
            let buffers = map.get("Buffers").copied().unwrap_or(0);
            let cached = map.get("Cached").copied().unwrap_or(0);
            debug!(
                "MemAvailable not found, estimating from Free + Buffers + Cached: {} + {} + {}",
                free_kb, buffers, cached
            );
            free_kb + buffers + cached
        });

        Ok(Self {
            total_kb,
            free_kb,
            available_kb,
            buffers_kb: map.get("Buffers").copied().unwrap_or(0),
            cached_kb: map.get("Cached").copied().unwrap_or(0),
            swap_total_kb: map.get("SwapTotal").copied().unwrap_or(0),
            swap_free_kb: map.get("SwapFree").copied().unwrap_or(0),
            dirty_kb: map.get("Dirty").copied().unwrap_or(0),
            writeback_kb: map.get("Writeback").copied().unwrap_or(0),
        })
    }

    /// Total memory in use (total - available).
    pub fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.available_kb)
    }

    /// Percentage of memory in use (0-100).
    pub fn used_percent(&self) -> f64 {
        if self.total_kb == 0 {
            return 0.0;
        }
        (self.used_kb() as f64 / self.total_kb as f64) * 100.0
    }

    /// Memory pressure score (0-100, higher = more pressure).
    ///
    /// Accounts for:
    /// - Base memory usage percentage
    /// - Swap usage (indicates memory pressure)
    /// - Dirty pages (pending writes causing I/O pressure)
    pub fn pressure_score(&self) -> f64 {
        let base = self.used_percent();

        // Add pressure for swap usage (up to +20 points)
        let swap_used = self.swap_total_kb.saturating_sub(self.swap_free_kb);
        let swap_pressure = if self.swap_total_kb > 0 {
            (swap_used as f64 / self.swap_total_kb as f64) * 20.0
        } else {
            0.0
        };

        // Add pressure for dirty pages (up to +5 points per GB)
        // Large dirty pages indicate pending I/O that could cause stalls
        let dirty_gb = self.dirty_kb as f64 / 1_048_576.0;
        let dirty_pressure = (dirty_gb * 5.0).min(10.0);

        (base + swap_pressure + dirty_pressure).min(100.0)
    }

    /// Estimated available memory for new allocations in GB.
    pub fn available_gb(&self) -> f64 {
        self.available_kb as f64 / 1_048_576.0
    }

    /// Total memory in GB.
    pub fn total_gb(&self) -> f64 {
        self.total_kb as f64 / 1_048_576.0
    }

    /// Swap used in GB.
    pub fn swap_used_gb(&self) -> f64 {
        let swap_used = self.swap_total_kb.saturating_sub(self.swap_free_kb);
        swap_used as f64 / 1_048_576.0
    }
}

/// Pressure Stall Information from /proc/pressure/memory (Linux 4.20+).
///
/// PSI tracks the percentage of time tasks were stalled waiting for memory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryPressureStall {
    /// Percentage of time at least one task was stalled (10s average).
    pub some_avg10: f64,
    /// Percentage of time at least one task was stalled (60s average).
    pub some_avg60: f64,
    /// Percentage of time at least one task was stalled (300s average).
    pub some_avg300: f64,
    /// Percentage of time ALL tasks were stalled (10s average).
    pub full_avg10: f64,
    /// Percentage of time ALL tasks were stalled (60s average).
    pub full_avg60: f64,
    /// Percentage of time ALL tasks were stalled (300s average).
    pub full_avg300: f64,
}

impl MemoryPressureStall {
    /// Read PSI data from /proc/pressure/memory.
    ///
    /// Returns `None` if PSI is not available (kernel < 4.20).
    pub fn read_from_proc() -> Option<Self> {
        let content = match std::fs::read_to_string("/proc/pressure/memory") {
            Ok(c) => c,
            Err(e) => {
                debug!("PSI not available: {}", e);
                return None;
            }
        };
        Self::parse(&content)
    }

    /// Parse /proc/pressure/memory content.
    ///
    /// Format:
    /// ```text
    /// some avg10=0.00 avg60=0.00 avg300=0.00 total=0
    /// full avg10=0.00 avg60=0.00 avg300=0.00 total=0
    /// ```
    pub fn parse(content: &str) -> Option<Self> {
        let mut some = None;
        let mut full = None;
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(prefix) = parts.next() else {
                continue;
            };
            let destination = match prefix {
                "some" => &mut some,
                "full" => &mut full,
                _ => continue,
            };
            let mut averages = [None; 3];
            let mut total = None;
            for part in parts {
                let (key, value) = part.split_once('=')?;
                let index = match key {
                    "avg10" => 0,
                    "avg60" => 1,
                    "avg300" => 2,
                    "total" => {
                        if total.replace(value.parse::<u64>().ok()?).is_some() {
                            return None;
                        }
                        continue;
                    }
                    _ => continue,
                };
                let value = value.parse::<f64>().ok()?;
                if !value.is_finite()
                    || !(0.0..=100.0).contains(&value)
                    || averages[index].replace(value).is_some()
                {
                    return None;
                }
            }
            // Missing/malformed PSI is not evidence of an idle worker. In
            // particular, never default a truncated record to zero stalls.
            let [Some(avg10), Some(avg60), Some(avg300)] = averages else {
                return None;
            };
            total?;
            if destination.replace([avg10, avg60, avg300]).is_some() {
                return None;
            }
        }
        let [some_avg10, some_avg60, some_avg300] = some?;
        let [full_avg10, full_avg60, full_avg300] = full?;
        Some(Self {
            some_avg10,
            some_avg60,
            some_avg300,
            full_avg10,
            full_avg60,
            full_avg300,
        })
    }

    /// Admission-pressure equivalent (0-100 scale) of a sustained memory stall:
    /// 92 (critical) or 80 (warning), matching rchd's default memory
    /// thresholds, or 0 when there is no sustained stall.
    ///
    /// `full` (every non-idle task stalled) is the machine-wide thrash signal;
    /// `some` needs a much higher bar because one memory-limited cgroup can
    /// raise it alone. 60s averages ride out a single build's link spike.
    pub fn stall_pressure(&self) -> f64 {
        if self.full_avg60 >= 10.0 || self.some_avg60 >= 25.0 {
            92.0
        } else if self.full_avg60 >= 5.0 || self.some_avg60 >= 15.0 {
            80.0
        } else {
            0.0
        }
    }

    /// `None` when a stall that would hold builds back cannot come from a
    /// shortage that a new build would share.
    ///
    /// PSI adds up the whole host and also counts waits that have nothing to
    /// do with a shortage. ts1 lost all its slots twice in one evening
    /// (bd-k7m2w): with 43 GiB free, to one build at its session's own
    /// `MemoryHigh`; with 112 GiB free, to programs waiting for the kernel to
    /// assemble huge pages. The kernel reclaims for the whole host only when
    /// free memory is nearly gone. A new build gets a session of its own, so
    /// the only limits it shares are those of the user slices. Whatever cannot
    /// be read keeps the stall.
    fn if_memory_may_be_short(self, info: &MemoryInfo, cgroups: &Path, uid: u32) -> Option<Self> {
        const MIN_FREE_KB: u64 = 16 * 1024 * 1024;
        let users = cgroups.join("user.slice");
        let own = users.join(format!("user-{uid}.slice"));
        // A harmless reading stays: it proves that old swap pages are idle.
        let not_a_shortage = self.stall_pressure() > 0.0
            && info.free_kb >= MIN_FREE_KB
            && [users, own]
                .iter()
                .all(|slice| below_memory_limits(slice) == Some(true));
        if not_a_shortage {
            debug!(psi = ?self, "Memory stall is not a shortage: plenty free, user limits not near");
            return None;
        }
        Some(self)
    }
}

/// Whether a cgroup uses less than 90% of its `memory.high` and `memory.max`.
fn below_memory_limits(cgroup: &Path) -> Option<bool> {
    let read = |name: &str| std::fs::read_to_string(cgroup.join(name)).ok();
    let current = read("memory.current")?.trim().parse::<u64>().ok()?;
    for name in ["memory.high", "memory.max"] {
        let limit = read(name)?;
        if limit.trim() != "max" && current >= limit.trim().parse::<u64>().ok()? / 10 * 9 {
            return Some(false);
        }
    }
    Some(true)
}

/// The real user id, whose slice every build of this login shares.
fn own_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let ids = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    ids.split_whitespace().next()?.parse().ok()
}

/// Aggregated memory telemetry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryTelemetry {
    /// Timestamp of the telemetry collection.
    pub timestamp: DateTime<Utc>,
    /// Total system memory in GB.
    pub total_gb: f64,
    /// Available memory for new allocations in GB.
    pub available_gb: f64,
    /// Percentage of memory in use (0-100).
    pub used_percent: f64,
    /// Memory pressure score (0-100).
    pub pressure_score: f64,
    /// Swap used in GB.
    pub swap_used_gb: f64,
    /// Dirty pages in MB.
    pub dirty_mb: f64,
    /// PSI data if available (Linux 4.20+). Absent, too, when a stall cannot
    /// come from a shortage of memory that a new build would share.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psi: Option<MemoryPressureStall>,
}

impl MemoryTelemetry {
    /// Memory pressure for admission decisions, raised by sustained PSI stall.
    ///
    /// The utilization score alone misses a worker thrashing on swap with RAM
    /// that still looks "available": vmi1264463 (8 cores, 30 GB) sat at memory
    /// PSI some 20-30% for a day with a score of ~78 (58% used + full swap),
    /// under the 80/92 gates, so every dispatcher kept admitting to it.
    /// Conversely, swap residency can outlast the pressure that caused it:
    /// ts1 had 36-53 GiB available with zero PSI but was refused at ~92 solely
    /// because of old swap pages (bd-g7r56). Only a complete sample with every
    /// PSI window below 1% stall (swap not being paged) and substantial
    /// physical headroom may omit that swap penalty. RAM and
    /// dirty-page pressure, raw telemetry, and the daemon's freshness gate stay
    /// intact; this method does not turn an old sample into admission evidence.
    pub fn admission_pressure(&self) -> f64 {
        let stall = self
            .psi
            .as_ref()
            .map_or(0.0, MemoryPressureStall::stall_pressure);
        self.pressure_without_idle_swap().max(stall)
    }

    fn pressure_without_idle_swap(&self) -> f64 {
        // An absolute floor protects smaller workers even when their usage
        // percentage looks similar to a large, recovered host.
        const MIN_AVAILABLE_GIB: f64 = 16.0;
        // Swap that is being paged in shows up as memory stall. Every PSI
        // window below 1% rules out a recent or ongoing stall, yet tolerates
        // the 0.01-0.13% blips healthy hosts report: ts1, with 33 GiB of swap
        // resident and nothing paging, alternates between all-zero samples and
        // avg60 0.01-0.02 (2026-12-08). Requiring exact zeros let each blip
        // restore the residue penalty and flip it to critical (bd-g7r56).
        const IDLE_STALL_PCT: f64 = 1.0;
        let idle = self.psi.as_ref().is_some_and(|psi| {
            [
                psi.some_avg10,
                psi.some_avg60,
                psi.some_avg300,
                psi.full_avg10,
                psi.full_avg60,
                psi.full_avg300,
            ]
            .iter()
            .all(|value| (0.0..IDLE_STALL_PCT).contains(value))
        });
        if !idle
            || !self.total_gb.is_finite()
            || !self.available_gb.is_finite()
            || self.available_gb < MIN_AVAILABLE_GIB
            || self.available_gb > self.total_gb
            || !self.swap_used_gb.is_finite()
            || self.swap_used_gb <= 0.0
            || !self.dirty_mb.is_finite()
            || self.dirty_mb < 0.0
            || !(0.0..=100.0).contains(&self.used_percent)
            || !(0.0..=100.0).contains(&self.pressure_score)
        {
            return self.pressure_score;
        }

        // Use the more conservative RAM reading if independently reported
        // fields disagree. Preserve the exact dirty-page term used by
        // MemoryInfo::pressure_score, including its cap.
        let ram = self
            .used_percent
            .max((1.0 - self.available_gb / self.total_gb) * 100.0);
        let without_swap = (ram + (self.dirty_mb / 1024.0 * 5.0).min(10.0)).min(100.0);
        if self.pressure_score < without_swap || self.pressure_score > without_swap + 20.0 {
            // The known utilization score can add at most twenty swap
            // points. An inconsistent/unknown score must not earn relief.
            return self.pressure_score;
        }
        without_swap
    }

    /// Collect memory telemetry from the system.
    pub fn collect() -> Result<Self, MemoryError> {
        let info = MemoryInfo::read_from_proc()?;
        let psi = MemoryPressureStall::read_from_proc().and_then(|psi| match own_uid() {
            Some(uid) => psi.if_memory_may_be_short(&info, Path::new("/sys/fs/cgroup"), uid),
            None => Some(psi),
        });

        let telemetry = Self {
            timestamp: Utc::now(),
            total_gb: info.total_gb(),
            available_gb: info.available_gb(),
            used_percent: info.used_percent(),
            pressure_score: info.pressure_score(),
            swap_used_gb: info.swap_used_gb(),
            dirty_mb: info.dirty_kb as f64 / 1024.0,
            psi,
        };

        debug!(
            total_gb = %telemetry.total_gb,
            available_gb = %telemetry.available_gb,
            used_pct = %telemetry.used_percent,
            pressure = %telemetry.pressure_score,
            swap_gb = %telemetry.swap_used_gb,
            "Memory telemetry collected"
        );

        // Warn on high pressure
        if telemetry.pressure_score > 80.0 {
            warn!(
                pressure = %telemetry.pressure_score,
                available_gb = %telemetry.available_gb,
                "Worker under memory pressure"
            );
        }

        Ok(telemetry)
    }

    /// Create telemetry from raw MemoryInfo (useful for testing).
    pub fn from_info(info: &MemoryInfo, psi: Option<MemoryPressureStall>) -> Self {
        Self {
            timestamp: Utc::now(),
            total_gb: info.total_gb(),
            available_gb: info.available_gb(),
            used_percent: info.used_percent(),
            pressure_score: info.pressure_score(),
            swap_used_gb: info.swap_used_gb(),
            dirty_mb: info.dirty_kb as f64 / 1024.0,
            psi,
        }
    }

    /// Build memory telemetry on Windows from CIM counters:
    /// `Win32_OperatingSystem.TotalVisibleMemorySize` / `FreePhysicalMemory`
    /// (kB) and the summed `Win32_PageFileUsage.AllocatedBaseSize` /
    /// `CurrentUsage` (MB). Windows exposes no buffers/cached/dirty/writeback
    /// counters through these interfaces; they are reported as zero rather
    /// than fabricated. Normalized through [`MemoryInfo`] so the pressure
    /// score is computed by the same formula Linux and macOS workers use.
    pub fn from_windows_counters(
        total_kb: u64,
        free_kb: u64,
        pagefile_total_mb: u64,
        pagefile_used_mb: u64,
    ) -> Self {
        let swap_total_kb = pagefile_total_mb.saturating_mul(1024);
        let swap_used_kb = pagefile_used_mb.saturating_mul(1024).min(swap_total_kb);
        let info = MemoryInfo {
            total_kb,
            free_kb,
            available_kb: free_kb,
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb,
            swap_free_kb: swap_total_kb - swap_used_kb,
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let telemetry = Self::from_info(&info, None);

        debug!(
            total_gb = %telemetry.total_gb,
            available_gb = %telemetry.available_gb,
            used_pct = %telemetry.used_percent,
            pressure = %telemetry.pressure_score,
            swap_gb = %telemetry.swap_used_gb,
            "Memory telemetry collected (windows)"
        );

        telemetry
    }

    /// Collect memory telemetry on macOS without `/proc`.
    ///
    /// Sources: `sysctl hw.memsize` (total RAM), `vm_stat` (page counts for
    /// the available-memory estimate), `sysctl vm.swapusage` (swap). The
    /// numbers are normalized into a [`MemoryInfo`] so the pressure-score
    /// formula is byte-for-byte the same one Linux workers use.
    pub fn collect_darwin() -> Result<Self, MemoryError> {
        let total_bytes: u64 =
            darwin_command_output(&["/usr/sbin/sysctl", "sysctl"], &["-n", "hw.memsize"])?
                .trim()
                .parse()
                .map_err(|_| MemoryError::MissingField("hw.memsize".to_string()))?;

        let vm_stat_raw = darwin_command_output(&["/usr/bin/vm_stat", "vm_stat"], &[])?;
        let available_bytes = parse_darwin_vm_stat_available_bytes(&vm_stat_raw)
            .ok_or_else(|| MemoryError::MissingField("vm_stat pages".to_string()))?;

        let swapusage_raw =
            darwin_command_output(&["/usr/sbin/sysctl", "sysctl"], &["-n", "vm.swapusage"])?;
        let (swap_total_kb, swap_used_kb) =
            parse_darwin_swapusage_kb(&swapusage_raw).unwrap_or((0, 0));

        let info = MemoryInfo {
            total_kb: total_bytes / 1024,
            free_kb: available_bytes / 1024,
            available_kb: available_bytes / 1024,
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb,
            swap_free_kb: swap_total_kb.saturating_sub(swap_used_kb),
            // Darwin exposes no meaningful equivalent of Linux dirty/writeback
            // page counters through these interfaces; report zero rather than
            // fabricate.
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let telemetry = Self::from_info(&info, None);

        debug!(
            total_gb = %telemetry.total_gb,
            available_gb = %telemetry.available_gb,
            used_pct = %telemetry.used_percent,
            pressure = %telemetry.pressure_score,
            swap_gb = %telemetry.swap_used_gb,
            "Memory telemetry collected (darwin)"
        );

        Ok(telemetry)
    }
}

/// Run a command (first existing candidate path wins) and return stdout.
fn darwin_command_output(programs: &[&str], args: &[&str]) -> Result<String, MemoryError> {
    for program in programs {
        match std::process::Command::new(program).args(args).output() {
            Ok(output) if output.status.success() => {
                return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
            }
            Ok(output) => {
                return Err(MemoryError::ParseError {
                    field: (*program).to_string(),
                    value: format!("exited with status {}", output.status),
                });
            }
            Err(_) => continue,
        }
    }
    Err(MemoryError::MissingField(format!(
        "command not found: {}",
        programs.join(" / ")
    )))
}

/// Parse `vm_stat` output into an available-memory estimate in bytes.
///
/// `vm_stat` reports page counts with the page size in its header:
///
/// ```text
/// Mach Virtual Memory Statistics: (page size of 16384 bytes)
/// Pages free:                              137494.
/// Pages inactive:                          294370.
/// Pages speculative:                        56521.
/// Pages purgeable:                          21353.
/// ```
///
/// Available ≈ (free + inactive + speculative + purgeable) × page size, the
/// same shape as the kernel's `MemAvailable` estimate on Linux (memory that
/// can be handed to new allocations without swapping).
pub fn parse_darwin_vm_stat_available_bytes(content: &str) -> Option<u64> {
    let mut page_size: u64 = 0;
    let mut free: u64 = 0;
    let mut inactive: u64 = 0;
    let mut speculative: u64 = 0;
    let mut purgeable: u64 = 0;
    let mut found_free = false;

    for line in content.lines() {
        if line.contains("page size of") {
            page_size = line
                .split("page size of")
                .nth(1)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value: u64 = match value.trim().trim_end_matches('.').parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        match key.trim() {
            "Pages free" => {
                free = value;
                found_free = true;
            }
            "Pages inactive" => inactive = value,
            "Pages speculative" => speculative = value,
            "Pages purgeable" => purgeable = value,
            _ => {}
        }
    }

    if page_size == 0 || !found_free {
        return None;
    }
    Some((free + inactive + speculative + purgeable).saturating_mul(page_size))
}

/// Parse `sysctl -n vm.swapusage` output into (total_kb, used_kb).
///
/// Format: `total = 2048.00M  used = 1120.75M  free = 927.25M  (encrypted)`.
pub fn parse_darwin_swapusage_kb(content: &str) -> Option<(u64, u64)> {
    fn value_kb(content: &str, key: &str) -> Option<u64> {
        let after = content.split(key).nth(1)?.split('=').nth(1)?;
        let token = after.split_whitespace().next()?;
        let (number, unit) = token.split_at(token.len().saturating_sub(1));
        let number: f64 = number.parse().ok()?;
        let kb = match unit {
            "K" => number,
            "M" => number * 1024.0,
            "G" => number * 1024.0 * 1024.0,
            "T" => number * 1024.0 * 1024.0 * 1024.0,
            // Unit-less means bytes.
            _ => token.parse::<f64>().ok()? / 1024.0,
        };
        Some(kb.max(0.0) as u64)
    }

    let total = value_kb(content, "total")?;
    let used = value_kb(content, "used")?;
    Some((total, used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::info;
    use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

    fn init_test_logging() {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug"));
        let _ = tracing_subscriber::registry()
            .with(
                fmt::layer()
                    .with_test_writer()
                    .with_target(true)
                    .with_file(true)
                    .with_line_number(true)
                    .with_thread_ids(true)
                    .json(),
            )
            .with(filter)
            .try_init();
    }

    #[test]
    fn test_parse_proc_meminfo() {
        init_test_logging();
        info!("TEST START: test_parse_proc_meminfo");

        let sample = r#"MemTotal:       16384000 kB
MemFree:         8192000 kB
MemAvailable:   10240000 kB
Buffers:          512000 kB
Cached:          2048000 kB
SwapTotal:       4096000 kB
SwapFree:        4096000 kB
Dirty:             12345 kB
Writeback:             0 kB"#;

        info!("INPUT: sample /proc/meminfo with 9 fields");

        let mem = MemoryInfo::parse(sample).expect("parsing should succeed");

        info!(
            total_kb = mem.total_kb,
            available_kb = mem.available_kb,
            free_kb = mem.free_kb,
            "RESULT: parsed memory info"
        );

        assert_eq!(mem.total_kb, 16384000);
        assert_eq!(mem.available_kb, 10240000);
        assert_eq!(mem.free_kb, 8192000);
        assert_eq!(mem.buffers_kb, 512000);
        assert_eq!(mem.cached_kb, 2048000);
        assert_eq!(mem.swap_total_kb, 4096000);
        assert_eq!(mem.swap_free_kb, 4096000);
        assert_eq!(mem.dirty_kb, 12345);

        info!("TEST PASS: test_parse_proc_meminfo");
    }

    #[test]
    fn test_parse_meminfo_old_kernel_format() {
        init_test_logging();
        info!("TEST START: test_parse_meminfo_old_kernel_format");

        // Old kernel without MemAvailable
        let sample = r#"MemTotal:       16384000 kB
MemFree:         2000000 kB
Buffers:          500000 kB
Cached:          1500000 kB"#;

        info!("INPUT: old kernel format without MemAvailable");

        let mem = MemoryInfo::parse(sample).expect("parsing should succeed");

        // Should estimate available = free + buffers + cached
        let expected_available = 2000000 + 500000 + 1500000;
        info!(
            expected = expected_available,
            actual = mem.available_kb,
            "RESULT: estimated available memory"
        );

        assert_eq!(mem.available_kb, expected_available);

        info!("TEST PASS: test_parse_meminfo_old_kernel_format");
    }

    #[test]
    fn test_parse_meminfo_missing_required_field() {
        init_test_logging();
        info!("TEST START: test_parse_meminfo_missing_required_field");

        let sample = r#"MemFree:         8192000 kB"#;

        info!("INPUT: meminfo missing MemTotal");

        let result = MemoryInfo::parse(sample);

        assert!(result.is_err());
        let err = result.unwrap_err();
        info!(error = %err, "RESULT: got expected error");

        match err {
            MemoryError::MissingField(field) => {
                assert_eq!(field, "MemTotal");
            }
            _ => panic!("expected MissingField error"),
        }

        info!("TEST PASS: test_parse_meminfo_missing_required_field");
    }

    #[test]
    fn test_used_percent_calculation() {
        init_test_logging();
        info!("TEST START: test_used_percent_calculation");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 4_000_000,
            available_kb: 4_000_000,
            buffers_kb: 500_000,
            cached_kb: 1_500_000,
            swap_total_kb: 0,
            swap_free_kb: 0,
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let used_pct = mem.used_percent();
        info!(
            total = mem.total_kb,
            available = mem.available_kb,
            used_kb = mem.used_kb(),
            used_pct = used_pct,
            "RESULT: calculated usage percentage"
        );

        // Used = 16M - 4M = 12M => 75%
        assert!((used_pct - 75.0).abs() < 0.1);

        info!("TEST PASS: test_used_percent_calculation");
    }

    #[test]
    fn test_pressure_score_no_swap() {
        init_test_logging();
        info!("TEST START: test_pressure_score_no_swap");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 4_000_000,
            available_kb: 4_000_000, // 75% used
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 0, // No swap configured
            swap_free_kb: 0,
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let pressure = mem.pressure_score();
        info!(
            used_pct = mem.used_percent(),
            pressure = pressure,
            "RESULT: pressure score without swap"
        );

        // With no swap and no dirty pages, pressure = used_percent = 75
        assert!((pressure - 75.0).abs() < 0.1);

        info!("TEST PASS: test_pressure_score_no_swap");
    }

    #[test]
    fn test_pressure_score_with_swap() {
        init_test_logging();
        info!("TEST START: test_pressure_score_with_swap");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 4_000_000,
            available_kb: 4_000_000, // 75% used
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 8_000_000,
            swap_free_kb: 4_000_000, // 50% swap used
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let pressure = mem.pressure_score();
        info!(
            used_pct = mem.used_percent(),
            swap_used_pct = 50.0,
            pressure = pressure,
            "RESULT: pressure score with 50% swap used"
        );

        // Base 75% + 50% of 20 points for swap = 75 + 10 = 85
        assert!((pressure - 85.0).abs() < 0.1);

        info!("TEST PASS: test_pressure_score_with_swap");
    }

    #[test]
    fn test_pressure_score_with_dirty_pages() {
        init_test_logging();
        info!("TEST START: test_pressure_score_with_dirty_pages");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 4_000_000,
            available_kb: 4_000_000, // 75% used
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 0,
            swap_free_kb: 0,
            dirty_kb: 2_097_152, // 2 GB of dirty pages
            writeback_kb: 0,
        };

        let pressure = mem.pressure_score();
        info!(
            used_pct = mem.used_percent(),
            dirty_gb = 2.0,
            pressure = pressure,
            "RESULT: pressure score with 2GB dirty pages"
        );

        // Base 75% + 2 GB * 5 points/GB = 75 + 10 = 85
        assert!((pressure - 85.0).abs() < 0.1);

        info!("TEST PASS: test_pressure_score_with_dirty_pages");
    }

    #[test]
    fn test_pressure_score_capped_at_100() {
        init_test_logging();
        info!("TEST START: test_pressure_score_capped_at_100");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 0,
            available_kb: 0, // 100% used
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 8_000_000,
            swap_free_kb: 0, // 100% swap used
            dirty_kb: 10_000_000,
            writeback_kb: 0,
        };

        let pressure = mem.pressure_score();
        info!(
            used_pct = mem.used_percent(),
            pressure = pressure,
            "RESULT: pressure score should be capped at 100"
        );

        assert!((pressure - 100.0).abs() < 0.01);

        info!("TEST PASS: test_pressure_score_capped_at_100");
    }

    #[test]
    fn test_zero_total_memory() {
        init_test_logging();
        info!("TEST START: test_zero_total_memory");

        let mem = MemoryInfo {
            total_kb: 0,
            free_kb: 0,
            available_kb: 0,
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 0,
            swap_free_kb: 0,
            dirty_kb: 0,
            writeback_kb: 0,
        };

        let used_pct = mem.used_percent();
        info!(used_pct = used_pct, "RESULT: used percent with zero total");

        // Should return 0.0 without panic (division by zero protection)
        assert_eq!(used_pct, 0.0);

        info!("TEST PASS: test_zero_total_memory");
    }

    #[test]
    fn test_parse_psi_data() {
        init_test_logging();
        info!("TEST START: test_parse_psi_data");

        let sample = r#"some avg10=0.50 avg60=0.30 avg300=0.10 total=12345
full avg10=0.20 avg60=0.15 avg300=0.05 total=5678"#;

        info!("INPUT: sample PSI data");

        let psi = MemoryPressureStall::parse(sample).expect("parsing should succeed");

        info!(
            some_avg10 = psi.some_avg10,
            full_avg10 = psi.full_avg10,
            "RESULT: parsed PSI data"
        );

        assert!((psi.some_avg10 - 0.50).abs() < 0.01);
        assert!((psi.some_avg60 - 0.30).abs() < 0.01);
        assert!((psi.some_avg300 - 0.10).abs() < 0.01);
        assert!((psi.full_avg10 - 0.20).abs() < 0.01);
        assert!((psi.full_avg60 - 0.15).abs() < 0.01);
        assert!((psi.full_avg300 - 0.05).abs() < 0.01);

        info!("TEST PASS: test_parse_psi_data");
    }

    #[test]
    fn psi_requires_complete_unambiguous_finite_samples() {
        let some = "some avg10=0.00 avg60=0.00 avg300=0.00 total=12345";
        let full = "full avg10=0.00 avg60=0.00 avg300=0.00 total=5678";
        let complete = format!("{some}\n{full}\n");
        assert!(MemoryPressureStall::parse(&complete).is_some());
        for incomplete in [
            String::new(),
            "unavailable".to_string(),
            some.to_string(),
            full.to_string(),
            format!("{complete}{some}\n"),
            format!("{some}\nfull avg10=0 avg60=0 total=0"),
            format!("{some}\nfull avg10=0 avg60=0 avg300=0"),
            format!("{some}\nfull avg10=0 avg60=0 avg300=0 total=0 total=1"),
            format!("{some}\nfull avg10=0 avg10=20 avg60=0 avg300=0 total=0"),
            format!("{some}\nfull avg10=0 avg60=0 avg300=0 total=unknown"),
        ] {
            assert!(
                MemoryPressureStall::parse(&incomplete).is_none(),
                "{incomplete:?}"
            );
        }
        for invalid in ["NaN", "inf", "-inf", "-0.1", "100.1", "unknown"] {
            let sample = format!("{some}\nfull avg10={invalid} avg60=0 avg300=0 total=0");
            assert!(MemoryPressureStall::parse(&sample).is_none(), "{sample}");
        }
    }

    #[test]
    fn test_telemetry_from_info() {
        init_test_logging();
        info!("TEST START: test_telemetry_from_info");

        let mem = MemoryInfo {
            total_kb: 16_777_216, // 16 GB
            free_kb: 4_194_304,
            available_kb: 8_388_608, // 8 GB
            buffers_kb: 524_288,
            cached_kb: 2_097_152,
            swap_total_kb: 4_194_304, // 4 GB swap
            swap_free_kb: 2_097_152,  // 2 GB swap free
            dirty_kb: 102_400,        // 100 MB dirty
            writeback_kb: 0,
        };

        let telemetry = MemoryTelemetry::from_info(&mem, None);

        info!(
            total_gb = telemetry.total_gb,
            available_gb = telemetry.available_gb,
            used_pct = telemetry.used_percent,
            pressure = telemetry.pressure_score,
            "RESULT: created telemetry from info"
        );

        assert!((telemetry.total_gb - 16.0).abs() < 0.1);
        assert!((telemetry.available_gb - 8.0).abs() < 0.1);
        assert!((telemetry.used_percent - 50.0).abs() < 0.1);

        info!("TEST PASS: test_telemetry_from_info");
    }

    #[test]
    fn test_gb_conversion() {
        init_test_logging();
        info!("TEST START: test_gb_conversion");

        let mem = MemoryInfo {
            total_kb: 33_554_432, // 32 GB
            free_kb: 0,
            available_kb: 16_777_216, // 16 GB
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: 8_388_608, // 8 GB
            swap_free_kb: 4_194_304,  // 4 GB free = 4 GB used
            dirty_kb: 0,
            writeback_kb: 0,
        };

        info!(
            total_gb = mem.total_gb(),
            available_gb = mem.available_gb(),
            swap_used_gb = mem.swap_used_gb(),
            "RESULT: GB conversions"
        );

        assert!((mem.total_gb() - 32.0).abs() < 0.1);
        assert!((mem.available_gb() - 16.0).abs() < 0.1);
        assert!((mem.swap_used_gb() - 4.0).abs() < 0.1);

        info!("TEST PASS: test_gb_conversion");
    }

    #[test]
    fn test_serialization_roundtrip() {
        init_test_logging();
        info!("TEST START: test_serialization_roundtrip");

        let mem = MemoryInfo {
            total_kb: 16_000_000,
            free_kb: 4_000_000,
            available_kb: 8_000_000,
            buffers_kb: 500_000,
            cached_kb: 1_500_000,
            swap_total_kb: 4_000_000,
            swap_free_kb: 2_000_000,
            dirty_kb: 50_000,
            writeback_kb: 10_000,
        };

        let json = serde_json::to_string(&mem).expect("serialization should succeed");
        info!(json_len = json.len(), "RESULT: serialized to JSON");

        let deser: MemoryInfo =
            serde_json::from_str(&json).expect("deserialization should succeed");

        assert_eq!(mem.total_kb, deser.total_kb);
        assert_eq!(mem.available_kb, deser.available_kb);
        assert_eq!(mem.dirty_kb, deser.dirty_kb);

        info!("TEST PASS: test_serialization_roundtrip");
    }

    #[test]
    fn test_parse_darwin_vm_stat_available_bytes() {
        let output = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n\
Pages free:                              100000.\n\
Pages active:                            500000.\n\
Pages inactive:                          200000.\n\
Pages speculative:                        50000.\n\
Pages throttled:                              0.\n\
Pages wired down:                        300000.\n\
Pages purgeable:                          25000.\n";
        let available = parse_darwin_vm_stat_available_bytes(output).expect("should parse vm_stat");
        // (100000 + 200000 + 50000 + 25000) * 16384
        assert_eq!(available, 375_000 * 16_384);

        // Missing page size or free count is a parse failure, not zero.
        assert!(parse_darwin_vm_stat_available_bytes("Pages free: 5.\n").is_none());
        assert!(
            parse_darwin_vm_stat_available_bytes(
                "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            )
            .is_none()
        );
    }

    #[test]
    fn test_parse_darwin_swapusage_kb() {
        let (total, used) = parse_darwin_swapusage_kb(
            "total = 2048.00M  used = 1120.75M  free = 927.25M  (encrypted)",
        )
        .expect("should parse swapusage");
        assert_eq!(total, 2048 * 1024);
        assert_eq!(used, (1120.75_f64 * 1024.0) as u64);

        let (total_g, used_g) =
            parse_darwin_swapusage_kb("total = 3.00G  used = 0.50G  free = 2.50G")
                .expect("should parse G units");
        assert_eq!(total_g, 3 * 1024 * 1024);
        assert_eq!(used_g, 512 * 1024);

        // No swap configured.
        let (total_zero, used_zero) =
            parse_darwin_swapusage_kb("total = 0.00M  used = 0.00M  free = 0.00M")
                .expect("should parse zero swap");
        assert_eq!(total_zero, 0);
        assert_eq!(used_zero, 0);

        assert!(parse_darwin_swapusage_kb("").is_none());
    }

    #[test]
    fn test_from_windows_counters_normalizes_units() {
        // 16 GiB total, 10 GiB free, 26330 MB pagefile with 646 MB in use —
        // the figures a real Win32 CIM query returned on the fleet's Surface.
        let mem = MemoryTelemetry::from_windows_counters(16_353_432, 10_111_800, 26_330, 646);
        assert!((mem.total_gb - 15.596).abs() < 0.01);
        assert!((mem.available_gb - 9.643).abs() < 0.01);
        assert!((mem.used_percent - 38.17).abs() < 0.1);
        assert!((mem.swap_used_gb - 0.631).abs() < 0.01);
        assert!(mem.dirty_mb.abs() < f64::EPSILON);
        assert!(mem.psi.is_none());
        assert!((0.0..=100.0).contains(&mem.pressure_score));
    }

    #[test]
    fn test_from_windows_counters_tolerates_no_pagefile_and_overuse() {
        let none = MemoryTelemetry::from_windows_counters(8_000_000, 4_000_000, 0, 0);
        assert!(none.swap_used_gb.abs() < f64::EPSILON);
        // CurrentUsage can momentarily exceed AllocatedBaseSize while the
        // pagefile grows; usage is capped at the allocation, never negative.
        let over = MemoryTelemetry::from_windows_counters(8_000_000, 4_000_000, 1_024, 2_048);
        assert!((over.swap_used_gb - 1.0).abs() < 1e-9);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_collect_darwin_on_macos() {
        let mem = MemoryTelemetry::collect_darwin()
            .expect("darwin memory collection should succeed on macOS");
        assert!(mem.total_gb > 0.0);
        assert!(mem.available_gb > 0.0);
        assert!((0.0..=100.0).contains(&mem.used_percent));
        assert!((0.0..=100.0).contains(&mem.pressure_score));
    }

    /// Thresholds: sustained `full` stall gates first; `some` needs a higher
    /// bar; the fleet's healthy readings (all < 1.5% on 2026-09-24) never gate.
    #[test]
    fn test_stall_pressure_thresholds() {
        let psi = |some: f64, full: f64| MemoryPressureStall {
            some_avg60: some,
            full_avg60: full,
            ..MemoryPressureStall::default()
        };
        assert_eq!(psi(1.33, 1.11).stall_pressure(), 0.0);
        assert_eq!(psi(14.9, 4.9).stall_pressure(), 0.0);
        assert_eq!(psi(15.0, 0.0).stall_pressure(), 80.0);
        assert_eq!(psi(0.0, 5.0).stall_pressure(), 80.0);
        assert_eq!(psi(24.58, 0.0).stall_pressure(), 80.0);
        assert_eq!(psi(25.0, 0.0).stall_pressure(), 92.0);
        assert_eq!(psi(0.0, 10.0).stall_pressure(), 92.0);
    }

    #[test]
    fn test_admission_pressure_takes_max_of_utilization_and_stall() {
        let mut mem = MemoryTelemetry::from_info(
            &MemoryInfo {
                total_kb: 30_000_000,
                free_kb: 1_000_000,
                available_kb: 12_000_000,
                buffers_kb: 0,
                cached_kb: 0,
                swap_total_kb: 11_000_000,
                swap_free_kb: 0,
                dirty_kb: 0,
                writeback_kb: 0,
            },
            None,
        );
        let utilization = mem.pressure_score;
        assert!(utilization < 92.0);
        // No PSI (old kernel / non-Linux): unchanged.
        assert_eq!(mem.admission_pressure(), utilization);
        // Low but nonzero PSI never lowers the utilization score.
        mem.psi = MemoryPressureStall::parse(
            "some avg10=0 avg60=0.13 avg300=0 total=0\nfull avg10=0 avg60=0.13 avg300=0 total=0",
        );
        assert_eq!(mem.admission_pressure(), utilization);
        // Sustained full stall escalates to the critical gate.
        mem.psi = MemoryPressureStall::parse(
            "some avg10=30 avg60=24.58 avg300=20 total=0\nfull avg10=14 avg60=12 avg300=9 total=0",
        );
        assert_eq!(mem.admission_pressure(), 92.0);
    }

    fn fleet_memory(
        total_gib: u64,
        available_gib: u64,
        swap_total_gib: u64,
        swap_used_gib: u64,
        dirty_gib: u64,
    ) -> MemoryTelemetry {
        const GIB_IN_KIB: u64 = 1024 * 1024;
        MemoryTelemetry::from_info(
            &MemoryInfo {
                total_kb: total_gib * GIB_IN_KIB,
                free_kb: available_gib * GIB_IN_KIB,
                available_kb: available_gib * GIB_IN_KIB,
                buffers_kb: 0,
                cached_kb: 0,
                swap_total_kb: swap_total_gib * GIB_IN_KIB,
                swap_free_kb: (swap_total_gib - swap_used_gib) * GIB_IN_KIB,
                dirty_kb: dirty_gib * GIB_IN_KIB,
                writeback_kb: 0,
            },
            MemoryPressureStall::parse(
                "some avg10=0 avg60=0 avg300=0 total=12345\nfull avg10=0 avg60=0 avg300=0 total=5678",
            ),
        )
    }

    /// ts1 on 2026-12-23: one session at its own 48 GiB limit stalled, and the
    /// whole worker was refused with 43 GiB free (bd-k7m2w).
    #[test]
    fn a_session_at_its_own_memory_limit_does_not_hold_back_the_worker() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let cgroups = tempfile::tempdir().unwrap();
        let slice = cgroups.path().join("user.slice/user-1000.slice");
        std::fs::create_dir_all(&slice).unwrap();
        let limits = |folder: &Path, current: u64, high: &str, max: &str| {
            std::fs::write(folder.join("memory.current"), format!("{current}\n")).unwrap();
            std::fs::write(folder.join("memory.high"), format!("{high}\n")).unwrap();
            std::fs::write(folder.join("memory.max"), format!("{max}\n")).unwrap();
        };
        let users = slice.parent().unwrap().to_owned();
        limits(&users, 127 * GIB, "max", "max");
        let user = |current: u64| limits(&slice, current * GIB, "198642237440", "209379655680");
        user(127);
        let info = |total: u64, free: u64, available: u64, swap: u64, swap_used: u64| MemoryInfo {
            total_kb: total * 1024 * 1024,
            free_kb: free * 1024 * 1024,
            available_kb: available * 1024 * 1024,
            buffers_kb: 0,
            cached_kb: 0,
            swap_total_kb: swap * 1024 * 1024,
            swap_free_kb: (swap - swap_used) * 1024 * 1024,
            dirty_kb: 0,
            writeback_kb: 0,
        };
        let stalled = MemoryPressureStall::parse(
            "some avg10=63.43 avg60=64.43 avg300=65.10 total=92094475774\n\
             full avg10=53.95 avg60=57.22 avg300=58.58 total=87557079476",
        )
        .unwrap();
        let pressure = |info: &MemoryInfo, stall: &MemoryPressureStall, uid: u32| {
            let psi = stall
                .clone()
                .if_memory_may_be_short(info, cgroups.path(), uid);
            MemoryTelemetry::from_info(info, psi).admission_pressure()
        };

        let ts1 = info(215, 43, 83, 71, 34);
        assert_eq!(
            MemoryTelemetry::from_info(&ts1, Some(stalled.clone())).admission_pressure(),
            92.0,
            "the host-wide reading alone must reproduce the refusal"
        );
        assert!(pressure(&ts1, &stalled, 1000) < 80.0);

        // The user's own slice is near its limit: a new build would stall too.
        user(170);
        assert_eq!(pressure(&ts1, &stalled, 1000), 92.0);
        user(127);
        // The host itself is short of free memory.
        assert_eq!(pressure(&info(215, 4, 83, 71, 34), &stalled, 1000), 92.0);
        // vmi1264463, which really was thrashing, had no 16 GiB free.
        let thrashing = MemoryPressureStall::parse(
            "some avg10=30 avg60=25.5 avg300=20 total=0\nfull avg10=14 avg60=12 avg300=9 total=0",
        )
        .unwrap();
        assert_eq!(pressure(&info(30, 1, 12, 11, 11), &thrashing, 1000), 92.0);
        // No figures for this user, or limits that cannot be read.
        assert_eq!(pressure(&ts1, &stalled, 1001), 92.0);
        std::fs::write(slice.join("memory.high"), "unreadable\n").unwrap();
        assert_eq!(pressure(&ts1, &stalled, 1000), 92.0);

        // A near-zero reading still clears old swap pages (bd-g7r56).
        user(127);
        let quiet = MemoryPressureStall::parse(
            "some avg10=0 avg60=0.02 avg300=0 total=0\nfull avg10=0 avg60=0.01 avg300=0 total=0",
        )
        .unwrap();
        let recovered = info(215, 40, 53, 71, 33);
        assert!(recovered.pressure_score() > 80.0);
        assert!(pressure(&recovered, &quiet, 1000) < 80.0);
    }

    /// Incident-shaped fixtures, not a live-fleet qualification: the large
    /// recovered host gains admission while the small squeezed host does not.
    #[test]
    fn idle_swap_residue_no_longer_zeros_a_recovered_large_worker() {
        let ts1 = fleet_memory(215, 36, 71, 33, 0);
        let raw = ts1.pressure_score;
        assert!(raw >= 92.0, "incident must reproduce the old critical gate");
        assert!((80.0..92.0).contains(&ts1.admission_pressure()));
        assert_eq!(ts1.pressure_score, raw, "retain the raw residency score");

        let recovered_ts1 = fleet_memory(215, 53, 71, 33, 0);
        assert!(recovered_ts1.admission_pressure() < 80.0);

        for (available, swap_used) in [(5, 26), (8, 20)] {
            let hz2 = fleet_memory(30, available, 48, swap_used, 0);
            assert_eq!(hz2.admission_pressure(), hz2.pressure_score);
        }
        assert!(fleet_memory(30, 5, 48, 26, 0).admission_pressure() >= 92.0);
    }

    #[test]
    fn idle_swap_relief_preserves_ram_dirty_and_stall_pressure() {
        let dirty = fleet_memory(215, 36, 71, 33, 2);
        assert!(
            dirty.admission_pressure() >= 92.0,
            "dirty memory still gates"
        );
        let low_ram = fleet_memory(256, 16, 32, 16, 0);
        assert!(
            low_ram.admission_pressure() >= 92.0,
            "RAM usage still gates"
        );

        // At the absolute headroom boundary, small-host pressure is retained
        // until the full 16 GiB is actually available.
        let below_floor = fleet_memory(64, 15, 8, 8, 0);
        assert_eq!(below_floor.admission_pressure(), below_floor.pressure_score);
        let at_floor = fleet_memory(64, 16, 8, 8, 0);
        assert!(at_floor.admission_pressure() < 80.0);

        let mut ts1 = fleet_memory(215, 36, 71, 33, 0);
        ts1.psi = None;
        assert_eq!(ts1.admission_pressure(), ts1.pressure_score);
        // A stall of 1% in any one window is swap activity, not a blip.
        for window in 0..6 {
            let mut psi = MemoryPressureStall::default();
            match window {
                0 => psi.some_avg10 = 1.0,
                1 => psi.some_avg60 = 1.0,
                2 => psi.some_avg300 = 1.0,
                3 => psi.full_avg10 = 1.0,
                4 => psi.full_avg60 = 1.0,
                _ => psi.full_avg300 = 1.0,
            }
            ts1.psi = Some(psi);
            assert_eq!(
                ts1.admission_pressure(),
                ts1.pressure_score,
                "window {window}"
            );
        }

        let mut thrashing = fleet_memory(215, 53, 71, 33, 0);
        thrashing.psi = MemoryPressureStall::parse(
            "some avg10=30 avg60=24.58 avg300=20 total=12345\nfull avg10=14 avg60=12 avg300=9 total=5678",
        );
        assert_eq!(thrashing.admission_pressure(), 92.0);
    }

    /// PSI exactly as ts1 reported it on 2026-12-08 with 33 of 72 GiB swap
    /// resident and 141 GiB available: all-zero samples alternating with
    /// 0.01-0.02% avg60 blips. Under the incident's 36 GiB available, a blip
    /// must not restore the swap-residue penalty and flip ts1 to critical.
    #[test]
    fn swap_residue_relief_survives_sub_percent_psi_blips() {
        for psi in [
            "some avg10=0.00 avg60=0.02 avg300=0.00 total=77280389149\n\
             full avg10=0.00 avg60=0.02 avg300=0.00 total=74130545996",
            "some avg10=0.00 avg60=0.01 avg300=0.00 total=77280389149\n\
             full avg10=0.00 avg60=0.01 avg300=0.00 total=74130545997",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=77280389149\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=74130545997",
            // vmi1264463's healthy reading after its 2026-09-24 thrash.
            "some avg10=0 avg60=0.13 avg300=0 total=0\nfull avg10=0 avg60=0.13 avg300=0 total=0",
        ] {
            let mut ts1 = fleet_memory(215, 36, 71, 33, 0);
            ts1.psi = MemoryPressureStall::parse(psi);
            assert!(ts1.psi.is_some(), "{psi}");
            assert!(ts1.pressure_score >= 92.0, "raw residency score is kept");
            let admission = ts1.admission_pressure();
            assert!(
                (admission - ts1.used_percent).abs() < 1e-9,
                "{psi}: admission {admission} should be RAM-only {}",
                ts1.used_percent
            );
            assert!(admission < 92.0, "{psi}: {admission}");
        }
    }

    /// Swap that is actually being paged still counts: hz2's incident
    /// (30 GiB RAM, 5 GiB available, 26/48 GiB swap, PSI some avg10 3.9) and
    /// a large host showing the same stall both stay critical.
    #[test]
    fn swap_activity_keeps_squeezed_workers_critical() {
        let squeeze = "some avg10=3.90 avg60=0.00 avg300=0.00 total=1\n\
                       full avg10=0.00 avg60=0.00 avg300=0.00 total=1";
        let mut hz2 = fleet_memory(30, 5, 48, 26, 0);
        hz2.psi = MemoryPressureStall::parse(squeeze);
        assert!(hz2.psi.is_some());
        assert!(hz2.admission_pressure() >= 92.0);
        assert_eq!(hz2.admission_pressure(), hz2.pressure_score);

        let mut paging = fleet_memory(215, 36, 71, 33, 0);
        paging.psi = MemoryPressureStall::parse(squeeze);
        assert!(paging.admission_pressure() >= 92.0);
        assert_eq!(paging.admission_pressure(), paging.pressure_score);

        // hz2 as sampled on 2026-12-08 (10.1 of 30.6 GiB available, 20.5 GiB
        // swap, avg60 0.31): sub-percent PSI cannot relieve a host below the
        // 16 GiB headroom floor.
        let mut hz2_now = MemoryTelemetry::from_info(
            &MemoryInfo {
                total_kb: 32_078_284,
                free_kb: 10_641_792,
                available_kb: 10_641_792,
                buffers_kb: 0,
                cached_kb: 0,
                swap_total_kb: 50_331_640,
                swap_free_kb: 28_815_228,
                dirty_kb: 3_520,
                writeback_kb: 0,
            },
            None,
        );
        hz2_now.psi = MemoryPressureStall::parse(
            "some avg10=0.01 avg60=0.31 avg300=0.20 total=56459025198\n\
             full avg10=0.01 avg60=0.31 avg300=0.20 total=53485916172",
        );
        assert!(hz2_now.psi.is_some());
        assert_eq!(hz2_now.admission_pressure(), hz2_now.pressure_score);
    }

    #[test]
    fn idle_swap_relief_requires_valid_supported_memory_evidence() {
        let ts1 = fleet_memory(215, 36, 71, 33, 0);
        for invalid in [
            MemoryTelemetry {
                total_gb: f64::NAN,
                ..ts1.clone()
            },
            MemoryTelemetry {
                total_gb: 0.0,
                ..ts1.clone()
            },
            MemoryTelemetry {
                available_gb: f64::INFINITY,
                ..ts1.clone()
            },
            MemoryTelemetry {
                available_gb: 216.0,
                ..ts1.clone()
            },
            MemoryTelemetry {
                used_percent: f64::NAN,
                ..ts1.clone()
            },
            MemoryTelemetry {
                swap_used_gb: 0.0,
                ..ts1.clone()
            },
            MemoryTelemetry {
                swap_used_gb: -1.0,
                ..ts1.clone()
            },
            MemoryTelemetry {
                swap_used_gb: f64::NAN,
                ..ts1.clone()
            },
            MemoryTelemetry {
                dirty_mb: f64::NAN,
                ..ts1.clone()
            },
            MemoryTelemetry {
                dirty_mb: -1.0,
                ..ts1.clone()
            },
            MemoryTelemetry {
                psi: Some(MemoryPressureStall {
                    some_avg10: f64::NAN,
                    ..MemoryPressureStall::default()
                }),
                ..ts1.clone()
            },
            // Received telemetry is deserialized, not parsed: a negative
            // average is malformed, not an idle reading.
            MemoryTelemetry {
                psi: Some(MemoryPressureStall {
                    full_avg60: -0.5,
                    ..MemoryPressureStall::default()
                }),
                ..ts1.clone()
            },
            // This score cannot be explained by the known RAM/dirty/swap
            // formula, so its extra pressure must not be guessed away.
            MemoryTelemetry {
                total_gb: 64.0,
                available_gb: 32.0,
                used_percent: 50.0,
                ..ts1.clone()
            },
        ] {
            assert_eq!(
                invalid.admission_pressure(),
                invalid.pressure_score,
                "{invalid:?}"
            );
        }
    }
}
