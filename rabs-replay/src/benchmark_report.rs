//! The benchmark report: one format for every scenario (bead B008;
//! consumed by the B013 CI gates).
//!
//! One replay run → one machine-readable report. The full B008 metric
//! set appears in the schema, but every metric group is TYPED as
//! either measured or not-yet-instrumented:
//!
//! - what a replay run actually yields today computes FOR REAL:
//!   p50/p90/p95 whole-command latency per path (exact nearest-rank,
//!   no interpolation guesswork), served-vs-executed availability with
//!   hit rate and the miss taxonomy, and the correctness/divergence
//!   result per dimension;
//! - metrics whose measurement source does not exist yet
//!   (first-diagnostic latency needs the C007 stream tap;
//!   transfer/dedup needs the H-series store counters; CPU/memory
//!   needs the G-series cgroup envelopes; …) are emitted as
//!   [`MetricGroup::NotInstrumented`] NAMING the missing source — a
//!   consumer can distinguish "zero" from "unmeasured" forever, and
//!   nobody can quietly read a fabricated number out of this report.
//!
//! The NDJSON emission is the stable format B013's gates parse; keys
//! are pinned by test.

use crate::{Availability, SessionReport};
use rabs_protocol::dashboards::{
    ServedFractionStanding, TerminalServedTelemetry, WalLookupQualificationFailure,
    WalLookupQualificationReport, evaluate_wal_lookup_qualification,
};
use rabs_protocol::rolling_upgrade::action_class_token;
use std::collections::BTreeMap;

/// Exact nearest-rank percentiles over whole-command durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Percentiles {
    /// 50th percentile (ms).
    pub p50_ms: u64,
    /// 90th percentile (ms).
    pub p90_ms: u64,
    /// 95th percentile (ms).
    pub p95_ms: u64,
    /// Sample count the percentiles were computed over.
    pub samples: usize,
}

/// Keep missing samples distinct from a measured zero in every replay report.
pub(crate) fn percentiles_json(values: Option<Percentiles>) -> serde_json::Value {
    match values {
        Some(p) => serde_json::json!({
            "p50_ms": p.p50_ms,
            "p90_ms": p.p90_ms,
            "p95_ms": p.p95_ms,
            "samples": p.samples,
        }),
        None => serde_json::Value::Null,
    }
}

/// Nearest-rank percentile: the smallest value with at least `p`% of
/// samples at or below it. Exact, deterministic, no interpolation.
#[must_use]
pub fn percentiles(durations: &[u64]) -> Option<Percentiles> {
    if durations.is_empty() {
        return None;
    }
    let mut sorted = durations.to_vec();
    sorted.sort_unstable();
    let rank = |percent: u64| {
        let n = sorted.len() as u64;
        let position = (percent * n).div_ceil(100).max(1);
        sorted[usize::try_from(position - 1).unwrap_or(0)]
    };
    Some(Percentiles {
        p50_ms: rank(50),
        p90_ms: rank(90),
        p95_ms: rank(95),
        samples: sorted.len(),
    })
}

/// A metric group: measured, or honestly not yet measurable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricGroup<T> {
    /// Measured from this run's actual observations.
    Measured(T),
    /// The measurement source does not exist yet; the field names it.
    NotInstrumented {
        /// What has to land before this group can be measured.
        needs: &'static str,
    },
}

/// Availability + miss taxonomy across the candidate path (outer subprocess level).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvailabilityMetrics {
    /// Invocations the candidate terminally served from cache (`H`).
    pub cache_hits: usize,
    /// Invocations the candidate executed (`E`).
    pub executed: usize,
    /// Typed refusals (the miss taxonomy's unavailable arm) (`R`).
    pub unavailable: usize,
    /// Unknown / incomplete candidate dispositions (`U`).
    pub unknown: usize,
    /// Total eligible candidate rows (`N = H + E + R + U`).
    pub eligible_total: usize,
    /// Hits per thousand candidate observations (`H * 1000 / N`, 0 when `N == 0`).
    pub hit_rate_permille: u64,
    /// Uncertainty bounds `[H/N, (H+U)/N]` in permille (`None` when `N == 0`).
    pub served_bounds_permille: Option<(u32, u32)>,
}

/// Divergence result per compared dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DivergenceMetrics {
    /// Compared rows.
    pub rows: usize,
    /// Rows with any divergence.
    pub diverged: usize,
    /// Outcome (exit/signal) divergences.
    pub outcome: usize,
    /// stdout digest divergences.
    pub stdout: usize,
    /// stderr digest divergences.
    pub stderr: usize,
    /// Skipped records (redacted + malformed) — the coverage
    /// countermetric: a clean report over a mostly-skipped session is
    /// visible as such.
    pub skipped: usize,
}

/// Tool execution time breakdown across baseline vs candidate (B003/B008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSecondsMetrics {
    /// Primary tool identifier inferred from the command (`cargo`, `rustc`, `sh`, …).
    pub tool: String,
    /// Cumulative baseline execution wall time (ms).
    pub baseline_executed_ms: u64,
    /// Cumulative candidate execution wall time (ms).
    pub candidate_executed_ms: u64,
    /// Signed wall-time delta saved by candidate (`baseline - candidate`, ms).
    pub net_saved_ms: i64,
    /// Total arm invocations observed across baseline and candidate.
    pub invocations_observed: usize,
    /// Candidate invocations that actually executed rather than hitting cache.
    pub candidate_executed_invocations: usize,
}

/// Transfer & materialization byte/file counters across baseline vs candidate (H-series/B008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferMetrics {
    /// Total stdout + stderr stream bytes captured on baseline runs.
    pub baseline_stream_bytes: u64,
    /// Total stdout + stderr stream bytes captured on candidate runs.
    pub candidate_stream_bytes: u64,
    /// Total target-directory regular artifact bytes materialized on baseline.
    pub baseline_artifact_bytes: u64,
    /// Total target-directory regular artifact bytes materialized on candidate.
    pub candidate_artifact_bytes: u64,
    /// Total target-directory regular artifact files materialized on candidate.
    pub candidate_artifact_files: u64,
    /// Number of declared parity-artifact byte comparisons executed.
    pub verified_artifact_checks: usize,
    /// Total bytes verified byte-for-byte across declared parity artifacts.
    pub verified_artifact_bytes: u64,
}

/// CPU and resident memory accounting for subprocess trees (E004/B008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuMemoryMetrics {
    /// Total baseline child-tree user CPU time (ms).
    pub baseline_user_cpu_ms: u64,
    /// Total baseline child-tree system CPU time (ms).
    pub baseline_sys_cpu_ms: u64,
    /// Total candidate child-tree user CPU time (ms).
    pub candidate_user_cpu_ms: u64,
    /// Total candidate child-tree system CPU time (ms).
    pub candidate_sys_cpu_ms: u64,
    /// Peak observed baseline resident set size (KiB), or `None` if child exited before sampling.
    pub baseline_peak_rss_kib: Option<u64>,
    /// Peak observed candidate resident set size (KiB), or `None` if child exited before sampling.
    pub candidate_peak_rss_kib: Option<u64>,
}

/// Target-directory storage footprint and reclamation accounting (H014/B008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageGrowthMetrics {
    /// Mean target-directory footprint per baseline iteration (bytes).
    pub baseline_mean_target_bytes: u64,
    /// Mean target-directory footprint per candidate iteration (bytes).
    pub candidate_mean_target_bytes: u64,
    /// Peak single-iteration candidate target-directory footprint (bytes).
    pub candidate_peak_target_bytes: u64,
    /// Signed mean footprint delta (`candidate_mean - baseline_mean`, bytes).
    pub mean_delta_bytes: i64,
    /// Storage growth over baseline in permille (`max(0, delta) * 1000 / max(1, baseline_mean)`).
    pub growth_permille: u32,
    /// Number of isolated per-arm scratch target directories reclaimed after pairing.
    pub scratch_dirs_reclaimed: usize,
}

/// Coordinator concurrency / speculation telemetry observed during candidate runs (L-series/B008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculationMetrics {
    /// Whether a live `rabsd` Unix socket was probed during candidate runs.
    pub daemon_socket_probed: bool,
    /// Maximum coordinator `open_flights` observed across candidate probes.
    pub max_open_flights: u64,
    /// Maximum `prepared_jobs.queued` observed across candidate probes.
    pub max_prepared_queued: u64,
    /// Maximum `prepared_jobs.active` observed across candidate probes.
    pub max_prepared_active: u64,
    /// Speculative actions observed/dispatched during the run.
    pub speculative_actions_observed: u64,
    /// True iff every daemon probe reported `available: true` (false when unprobed).
    pub daemon_available_all_probes: bool,
}

/// Real observed telemetry attached to a paired benchmark session.
///
/// Defaults to honest [`MetricGroup::NotInstrumented`] markers for bare
/// [`SessionReport`] runs that did not run subprocess stream/resource/store taps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchmarkTelemetry {
    /// First-diagnostic stream latency distribution.
    pub first_diagnostic_latency: MetricGroup<Percentiles>,
    /// First `.rmeta` metadata-ready latency distribution.
    pub first_metadata_ready_latency: MetricGroup<Percentiles>,
    /// Per-tool executed vs saved wall time.
    pub tool_seconds: MetricGroup<ToolSecondsMetrics>,
    /// Real scheduler enqueue-to-admit queue delay distribution (ms; NEVER spawn+probe).
    pub queue_delay: MetricGroup<Percentiles>,
    /// Real scheduler enqueue-to-admit wait intervals at microsecond precision.
    pub scheduler_wait_us: MetricGroup<Percentiles>,
    /// Actual subprocess `Command::spawn` overhead kept strictly separate from `queue_delay`.
    pub spawn_overhead: MetricGroup<Percentiles>,
    /// Actual daemon Unix-socket probe RTT kept strictly separate from `queue_delay`.
    pub daemon_probe_latency: MetricGroup<Percentiles>,
    /// Terminal disposition of nested compiler/build actions strictly separate from outer subprocess execution.
    pub nested_action_disposition: MetricGroup<TerminalServedTelemetry>,
    /// Stream and materialized artifact byte transfer accounting.
    pub transfer: MetricGroup<TransferMetrics>,
    /// Child-tree CPU and peak RSS resource envelopes.
    pub cpu_memory: MetricGroup<CpuMemoryMetrics>,
    /// Per-iteration target storage growth and reclamation accounting.
    pub storage_growth: MetricGroup<StorageGrowthMetrics>,
    /// Coordinator flight/queue/speculation telemetry.
    pub speculation: MetricGroup<SpeculationMetrics>,
}

impl Default for BenchmarkTelemetry {
    fn default() -> Self {
        Self {
            first_diagnostic_latency: MetricGroup::NotInstrumented {
                needs: "C007 stream tap (first-line timestamps)",
            },
            first_metadata_ready_latency: MetricGroup::NotInstrumented {
                needs: "K-series MetadataReady pipeline tap",
            },
            tool_seconds: MetricGroup::NotInstrumented {
                needs: "B003 per-tool context capture",
            },
            queue_delay: MetricGroup::NotInstrumented {
                needs: "G-series live rabsd scheduler enqueue-to-admit events",
            },
            scheduler_wait_us: MetricGroup::NotInstrumented {
                needs: "G-series live rabsd scheduler enqueue-to-admit events (us)",
            },
            spawn_overhead: MetricGroup::NotInstrumented {
                needs: "subprocess Command::spawn timing tap",
            },
            daemon_probe_latency: MetricGroup::NotInstrumented {
                needs: "live rabsd Unix-socket probe RTT tap",
            },
            nested_action_disposition: MetricGroup::NotInstrumented {
                needs: "live rabsd replay-telemetry terminal action outcomes",
            },
            transfer: MetricGroup::NotInstrumented {
                needs: "H-series store transfer/dedup counters",
            },
            cpu_memory: MetricGroup::NotInstrumented {
                needs: "E004 cgroup resource envelopes",
            },
            storage_growth: MetricGroup::NotInstrumented {
                needs: "H014 GC accounting tap",
            },
            speculation: MetricGroup::NotInstrumented {
                needs: "L-series speculation engine",
            },
        }
    }
}

/// One unmeasured metric group with its explicit reason (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingGroupRecord {
    /// Stable metric group name.
    pub group: &'static str,
    /// Why this group was not measured on this run.
    pub reason: &'static str,
}

/// The one report format (B008). Field-for-field, the full metric set;
/// unmeasurable groups carry their missing source by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchmarkReport {
    /// Baseline whole-command latency.
    pub baseline_latency: Option<Percentiles>,
    /// Candidate whole-command latency.
    pub candidate_latency: Option<Percentiles>,
    /// Availability + miss taxonomy (outer subprocess level).
    pub availability: AvailabilityMetrics,
    /// Correctness/divergence result.
    pub divergence: DivergenceMetrics,
    /// First-diagnostic latency (stream tap).
    pub first_diagnostic_latency: MetricGroup<Percentiles>,
    /// First-metadata-ready latency (`.rmeta` / pipeline tap).
    pub first_metadata_ready_latency: MetricGroup<Percentiles>,
    /// Compiler/linker/test seconds executed vs saved (per-tool context capture).
    pub tool_seconds: MetricGroup<ToolSecondsMetrics>,
    /// Real scheduler enqueue-to-admit delay (ms; strictly separate from spawn and probe).
    pub queue_delay: MetricGroup<Percentiles>,
    /// Real scheduler enqueue-to-admit delay in microseconds.
    pub scheduler_wait_us: MetricGroup<Percentiles>,
    /// Actual subprocess spawn cost (ms; strictly separate from scheduler queue delay).
    pub spawn_overhead: MetricGroup<Percentiles>,
    /// Actual daemon Unix-socket probe RTT (ms; strictly separate from scheduler queue delay).
    pub daemon_probe_latency: MetricGroup<Percentiles>,
    /// Terminal disposition of nested compiler actions (separate from outer subprocess execution).
    pub nested_action_disposition: MetricGroup<TerminalServedTelemetry>,
    /// Transfer bytes/files/parity-verified artifact accounting.
    pub transfer: MetricGroup<TransferMetrics>,
    /// CPU + memory local/remote resource accounting.
    pub cpu_memory: MetricGroup<CpuMemoryMetrics>,
    /// Target storage footprint growth and scratch reclamation.
    pub storage_growth: MetricGroup<StorageGrowthMetrics>,
    /// Coordinator concurrency and speculation telemetry.
    pub speculation: MetricGroup<SpeculationMetrics>,
}

impl BenchmarkReport {
    /// Build the report from one bare replay session. Every measured figure
    /// comes from the session's rows; uncollected stream/resource/store groups
    /// remain [`MetricGroup::NotInstrumented`] naming their missing source.
    #[must_use]
    pub fn from_session(session: &SessionReport) -> Self {
        Self::from_session_with_telemetry(session, BenchmarkTelemetry::default())
    }

    /// Build the report from one replay session plus real observed subprocess,
    /// filesystem, resource, and daemon telemetry.
    #[must_use]
    pub fn from_session_with_telemetry(
        session: &SessionReport,
        telemetry: BenchmarkTelemetry,
    ) -> Self {
        let baseline: Vec<u64> = session
            .rows
            .iter()
            .map(|r| r.baseline_duration_ms)
            .collect();
        let candidate: Vec<u64> = session
            .rows
            .iter()
            .map(|r| r.candidate_duration_ms)
            .collect();
        let mut cache_hits = 0;
        let mut executed = 0;
        let mut unavailable = 0;
        for row in &session.rows {
            match row.candidate_availability {
                Availability::CacheHit => cache_hits += 1,
                Availability::Executed => executed += 1,
                Availability::Unavailable => unavailable += 1,
            }
        }
        let total = cache_hits + executed + unavailable;
        let hit_rate_permille = if total == 0 {
            0
        } else {
            (cache_hits as u64 * 1000) / total as u64
        };
        let served_bounds_permille = if total == 0 {
            None
        } else {
            let pm = u32::try_from(hit_rate_permille).unwrap_or(1_000);
            Some((pm, pm))
        };
        Self {
            baseline_latency: percentiles(&baseline),
            candidate_latency: percentiles(&candidate),
            availability: AvailabilityMetrics {
                cache_hits,
                executed,
                unavailable,
                unknown: 0,
                eligible_total: total,
                hit_rate_permille,
                served_bounds_permille,
            },
            divergence: DivergenceMetrics {
                rows: session.rows.len(),
                diverged: session.divergences(),
                outcome: session.rows.iter().filter(|r| r.outcome_diverged).count(),
                stdout: session.rows.iter().filter(|r| r.stdout_diverged).count(),
                stderr: session.rows.iter().filter(|r| r.stderr_diverged).count(),
                skipped: session.skipped_redacted + session.skipped_malformed,
            },
            first_diagnostic_latency: telemetry.first_diagnostic_latency,
            first_metadata_ready_latency: telemetry.first_metadata_ready_latency,
            tool_seconds: telemetry.tool_seconds,
            queue_delay: telemetry.queue_delay,
            scheduler_wait_us: telemetry.scheduler_wait_us,
            spawn_overhead: telemetry.spawn_overhead,
            daemon_probe_latency: telemetry.daemon_probe_latency,
            nested_action_disposition: telemetry.nested_action_disposition,
            transfer: telemetry.transfer,
            cpu_memory: telemetry.cpu_memory,
            storage_growth: telemetry.storage_growth,
            speculation: telemetry.speculation,
        }
    }

    /// List every unmeasured metric group with its explicit missing-source reason (`bd-qyobv`).
    #[must_use]
    pub fn missing_groups(&self) -> Vec<MissingGroupRecord> {
        let mut out = Vec::new();
        if self.baseline_latency.is_none() {
            out.push(MissingGroupRecord {
                group: "baseline_latency",
                reason: "no baseline samples recorded",
            });
        }
        if self.candidate_latency.is_none() {
            out.push(MissingGroupRecord {
                group: "candidate_latency",
                reason: "no candidate samples recorded",
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.first_diagnostic_latency {
            out.push(MissingGroupRecord {
                group: "first_diagnostic_latency",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.first_metadata_ready_latency {
            out.push(MissingGroupRecord {
                group: "first_metadata_ready_latency",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.tool_seconds {
            out.push(MissingGroupRecord {
                group: "tool_seconds",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.queue_delay {
            out.push(MissingGroupRecord {
                group: "queue_delay",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.scheduler_wait_us {
            out.push(MissingGroupRecord {
                group: "scheduler_wait_us",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.spawn_overhead {
            out.push(MissingGroupRecord {
                group: "spawn_overhead",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = self.daemon_probe_latency {
            out.push(MissingGroupRecord {
                group: "daemon_probe_latency",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.nested_action_disposition {
            out.push(MissingGroupRecord {
                group: "nested_action_disposition",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.transfer {
            out.push(MissingGroupRecord {
                group: "transfer",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.cpu_memory {
            out.push(MissingGroupRecord {
                group: "cpu_memory",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.storage_growth {
            out.push(MissingGroupRecord {
                group: "storage_growth",
                reason: needs,
            });
        }
        if let MetricGroup::NotInstrumented { needs } = &self.speculation {
            out.push(MissingGroupRecord {
                group: "speculation",
                reason: needs,
            });
        }
        out
    }

    /// Explicit denominators backing every rate/percentile in this report (`bd-qyobv`).
    #[must_use]
    pub fn denominators_json(&self) -> serde_json::Value {
        let nested_eligible = match &self.nested_action_disposition {
            MetricGroup::Measured(m) => m.eligible_total,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        let nested_rustc = match &self.nested_action_disposition {
            MetricGroup::Measured(m) => m.rustc_eligible_total,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        let scheduler_wait_samples = match self.scheduler_wait_us {
            MetricGroup::Measured(p) => p.samples,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        let spawn_samples = match self.spawn_overhead {
            MetricGroup::Measured(p) => p.samples,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        let daemon_probe_samples = match self.daemon_probe_latency {
            MetricGroup::Measured(p) => p.samples,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        let artifact_checks = match &self.transfer {
            MetricGroup::Measured(m) => m.verified_artifact_checks,
            MetricGroup::NotInstrumented { .. } => 0,
        };
        serde_json::json!({
            "paired_rows": self.divergence.rows,
            "skipped_rows": self.divergence.skipped,
            "eligible_subprocess_rows": self.availability.eligible_total,
            "nested_eligible_actions": nested_eligible,
            "nested_rustc_actions": nested_rustc,
            "scheduler_wait_samples": scheduler_wait_samples,
            "spawn_samples": spawn_samples,
            "daemon_probe_samples": daemon_probe_samples,
            "artifact_checks": artifact_checks,
        })
    }

    /// Count how many of the 12 B008 metric groups carry measured telemetry
    /// (up to 4 core session groups + up to 8 instrumented stage/resource groups).
    #[must_use]
    pub const fn instrumented_group_count(&self) -> usize {
        let mut count = if self.baseline_latency.is_some() {
            1
        } else {
            0
        } + if self.candidate_latency.is_some() {
            1
        } else {
            0
        } + if self.divergence.rows > 0 { 2 } else { 0 };
        if matches!(self.first_diagnostic_latency, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.first_metadata_ready_latency, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.tool_seconds, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.queue_delay, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.transfer, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.cpu_memory, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.storage_growth, MetricGroup::Measured(_)) {
            count += 1;
        }
        if matches!(self.speculation, MetricGroup::Measured(_)) {
            count += 1;
        }
        count
    }

    /// The stable machine-readable line B013's gates parse.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        let pct_group = |g: &MetricGroup<Percentiles>| match g {
            MetricGroup::Measured(p) => percentiles_json(Some(*p)),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let tool_seconds_json = match &self.tool_seconds {
            MetricGroup::Measured(m) => serde_json::json!({
                "tool": m.tool,
                "baseline_executed_ms": m.baseline_executed_ms,
                "candidate_executed_ms": m.candidate_executed_ms,
                "net_saved_ms": m.net_saved_ms,
                "invocations_observed": m.invocations_observed,
                "candidate_executed_invocations": m.candidate_executed_invocations,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let transfer_json = match &self.transfer {
            MetricGroup::Measured(m) => serde_json::json!({
                "baseline_stream_bytes": m.baseline_stream_bytes,
                "candidate_stream_bytes": m.candidate_stream_bytes,
                "baseline_artifact_bytes": m.baseline_artifact_bytes,
                "candidate_artifact_bytes": m.candidate_artifact_bytes,
                "candidate_artifact_files": m.candidate_artifact_files,
                "verified_artifact_checks": m.verified_artifact_checks,
                "verified_artifact_bytes": m.verified_artifact_bytes,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let cpu_memory_json = match &self.cpu_memory {
            MetricGroup::Measured(m) => serde_json::json!({
                "baseline_user_cpu_ms": m.baseline_user_cpu_ms,
                "baseline_sys_cpu_ms": m.baseline_sys_cpu_ms,
                "candidate_user_cpu_ms": m.candidate_user_cpu_ms,
                "candidate_sys_cpu_ms": m.candidate_sys_cpu_ms,
                "baseline_peak_rss_kib": m.baseline_peak_rss_kib,
                "candidate_peak_rss_kib": m.candidate_peak_rss_kib,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let storage_growth_json = match &self.storage_growth {
            MetricGroup::Measured(m) => serde_json::json!({
                "baseline_mean_target_bytes": m.baseline_mean_target_bytes,
                "candidate_mean_target_bytes": m.candidate_mean_target_bytes,
                "candidate_peak_target_bytes": m.candidate_peak_target_bytes,
                "mean_delta_bytes": m.mean_delta_bytes,
                "growth_permille": m.growth_permille,
                "scratch_dirs_reclaimed": m.scratch_dirs_reclaimed,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let speculation_json = match &self.speculation {
            MetricGroup::Measured(m) => serde_json::json!({
                "daemon_socket_probed": m.daemon_socket_probed,
                "max_open_flights": m.max_open_flights,
                "max_prepared_queued": m.max_prepared_queued,
                "max_prepared_active": m.max_prepared_active,
                "speculative_actions_observed": m.speculative_actions_observed,
                "daemon_available_all_probes": m.daemon_available_all_probes,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let pct_us_group = |g: &MetricGroup<Percentiles>| match g {
            MetricGroup::Measured(p) => serde_json::json!({
                "p50_us": p.p50_ms,
                "p90_us": p.p90_ms,
                "p95_us": p.p95_ms,
                "samples": p.samples,
            }),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let nested_disposition_json = match &self.nested_action_disposition {
            MetricGroup::Measured(m) => terminal_served_telemetry_to_json(m),
            MetricGroup::NotInstrumented { needs } => {
                serde_json::json!({ "not_instrumented": needs })
            }
        };
        let missing_groups: Vec<serde_json::Value> = self
            .missing_groups()
            .into_iter()
            .map(|entry| {
                serde_json::json!({
                    "group": entry.group,
                    "reason": entry.reason,
                })
            })
            .collect();
        serde_json::json!({
            "schema": "rabs.benchmark-report",
            "schema_version": 1,
            "baseline_latency": percentiles_json(self.baseline_latency),
            "candidate_latency": percentiles_json(self.candidate_latency),
            "availability": {
                "cache_hits": self.availability.cache_hits,
                "executed": self.availability.executed,
                "unavailable": self.availability.unavailable,
                "refused": self.availability.unavailable,
                "unknown": self.availability.unknown,
                "eligible_total": self.availability.eligible_total,
                "hit_rate_permille": self.availability.hit_rate_permille,
                "served_bounds_permille": self.availability.served_bounds_permille.map(|(lo, hi)| {
                    serde_json::json!([lo, hi])
                }),
            },
            "divergence": {
                "rows": self.divergence.rows,
                "diverged": self.divergence.diverged,
                "outcome": self.divergence.outcome,
                "stdout": self.divergence.stdout,
                "stderr": self.divergence.stderr,
                "skipped": self.divergence.skipped,
            },
            "first_diagnostic_latency": pct_group(&self.first_diagnostic_latency),
            "first_metadata_ready_latency": pct_group(&self.first_metadata_ready_latency),
            "tool_seconds": tool_seconds_json,
            "queue_delay": pct_group(&self.queue_delay),
            "scheduler_wait_us": pct_us_group(&self.scheduler_wait_us),
            "spawn_overhead": pct_group(&self.spawn_overhead),
            "daemon_probe_latency": pct_group(&self.daemon_probe_latency),
            "nested_action_disposition": nested_disposition_json,
            "transfer": transfer_json,
            "cpu_memory": cpu_memory_json,
            "storage_growth": storage_growth_json,
            "speculation": speculation_json,
            "denominators": self.denominators_json(),
            "missing_groups": missing_groups,
        })
        .to_string()
    }
}

/// Serialize [`TerminalServedTelemetry`] to deterministic JSON (`bd-qyobv`).
#[must_use]
pub fn terminal_served_telemetry_to_json(m: &TerminalServedTelemetry) -> serde_json::Value {
    let bounds_json = |b: Option<rabs_protocol::dashboards::ServedFractionBounds>| {
        b.map(|b| {
            serde_json::json!({
                "proven_served": b.proven_served,
                "unknown": b.unknown,
                "eligible_total": b.eligible_total,
                "lower_permille": b.lower_permille,
                "upper_permille": b.upper_permille,
                "certainly_meets_long_run_goal": b.certainly_meets_long_run_goal,
                "uncertainty_crosses_goal": b.uncertainty_crosses_goal,
            })
        })
    };
    let by_class: Vec<serde_json::Value> = m
        .by_class
        .iter()
        .map(|row| {
            serde_json::json!({
                "action_class": action_class_token(row.action_class),
                "served": row.served,
                "executed": row.executed,
                "refused": row.refused,
                "unknown": row.unknown,
                "eligible_total": row.eligible_total,
                "preliminary_hits_failed_materialization": row.preliminary_hits_failed_materialization,
                "bounds": bounds_json(row.bounds),
            })
        })
        .collect();
    let standing = match m.standing {
        ServedFractionStanding::ReportedNotGated => "reported-not-gated",
    };
    serde_json::json!({
        "eligible_total": m.eligible_total,
        "served": m.served,
        "executed": m.executed,
        "refused": m.refused,
        "unknown": m.unknown,
        "preliminary_hits_offered": m.preliminary_hits_offered,
        "preliminary_hits_failed_materialization": m.preliminary_hits_failed_materialization,
        "compiler_skips_proven": m.compiler_skips_proven,
        "publications_committed": m.publications_committed,
        "bounds": bounds_json(m.bounds),
        "rustc_eligible_total": m.rustc_eligible_total,
        "rustc_served": m.rustc_served,
        "rustc_executed": m.rustc_executed,
        "rustc_refused": m.rustc_refused,
        "rustc_unknown": m.rustc_unknown,
        "rustc_bounds": bounds_json(m.rustc_bounds),
        "goal_permille": m.goal_permille,
        "certainly_meets_long_run_goal": m.certainly_meets_long_run_goal,
        "uncertainty_crosses_goal": m.uncertainty_crosses_goal,
        "standing": standing,
        "by_class": by_class,
    })
}

/// Which baseline arm a paired run compared against (`bd-qyobv`).
///
/// Preserves A/A noise-floor samples, stock baselines, and live RCH incumbent
/// baselines as distinct populations so a self-comparison is never laundered
/// into a performance win.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComparisonArmKind {
    /// Stock vs stock (or self vs self) A/A noise floor — NEVER a release win.
    AaSelfNoiseFloor,
    /// Stock local Cargo vs RABS candidate.
    StockBaseline,
    /// Live current-RCH incumbent vs RABS candidate in the SAME invocation.
    LiveIncumbentRch,
}

impl ComparisonArmKind {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AaSelfNoiseFloor => "aa-self-noise-floor",
            Self::StockBaseline => "stock-baseline",
            Self::LiveIncumbentRch => "live-incumbent-rch",
        }
    }

    /// Parse from CLI or JSON token.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "aa" | "aa-self-noise-floor" => Some(Self::AaSelfNoiseFloor),
            "stock" | "stock-baseline" => Some(Self::StockBaseline),
            "incumbent" | "live-incumbent" | "live-incumbent-rch" | "current-rch" => {
                Some(Self::LiveIncumbentRch)
            }
            _ => None,
        }
    }

    /// True when this comparison is self-vs-self maintenance / noise floor (never a win).
    #[must_use]
    pub const fn is_self_comparison_not_win(self) -> bool {
        matches!(self, Self::AaSelfNoiseFloor)
    }
}

/// Pairing cohort key `(workload, host)` for W2 paired comparisons and resampling (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadHostCohort {
    /// Workload / repository / scenario identifier.
    pub workload: String,
    /// Host / worker cohort identifier.
    pub host: String,
}

/// Paired speedup summary distinguishing ratio-of-per-arm-p90s from p90-of-per-pair-ratios (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairRatioSummary {
    /// Number of paired `(baseline_ms, candidate_ms)` samples.
    pub pair_count: usize,
    /// Comparison arm population (A/A vs stock vs live incumbent).
    pub arm_kind: ComparisonArmKind,
    /// True for A/A self-comparison (never eligible to claim a release win).
    pub self_comparison_not_win: bool,
    /// Ratio of per-arm medians `baseline_p50 * 1000 / candidate_p50`.
    pub ratio_of_per_arm_p50_permille: Option<u64>,
    /// Ratio of per-arm p90s `baseline_p90 * 1000 / candidate_p90`.
    pub ratio_of_per_arm_p90_permille: Option<u64>,
    /// Exact nearest-rank p50 of per-pair ratios `(base_i * 1000 / cand_i)`.
    pub p50_of_per_pair_ratios_permille: Option<u64>,
    /// Exact nearest-rank p90 of per-pair ratios `(base_i * 1000 / cand_i)`.
    pub p90_of_per_pair_ratios_permille: Option<u64>,
    /// Exact nearest-rank p95 of per-pair ratios `(base_i * 1000 / cand_i)`.
    pub p95_of_per_pair_ratios_permille: Option<u64>,
    /// Pairs dropped from per-pair ratio calculation due to `candidate_ms == 0`.
    pub undefined_ratio_pairs: usize,
}

impl PairRatioSummary {
    /// Compute both ratio-of-per-arm percentiles and percentiles-of-per-pair ratios.
    #[must_use]
    pub fn compute(arm_kind: ComparisonArmKind, pairs: &[(u64, u64)]) -> Self {
        let base: Vec<u64> = pairs.iter().map(|(b, _)| *b).collect();
        let cand: Vec<u64> = pairs.iter().map(|(_, c)| *c).collect();
        let base_p = percentiles(&base);
        let cand_p = percentiles(&cand);
        let ratio_of_per_arm_p50_permille = match (base_p, cand_p) {
            (Some(b), Some(c)) if c.p50_ms > 0 => Some(b.p50_ms.saturating_mul(1_000) / c.p50_ms),
            _ => None,
        };
        let ratio_of_per_arm_p90_permille = match (base_p, cand_p) {
            (Some(b), Some(c)) if c.p90_ms > 0 => Some(b.p90_ms.saturating_mul(1_000) / c.p90_ms),
            _ => None,
        };
        let mut per_pair_ratios = Vec::with_capacity(pairs.len());
        let mut undefined_ratio_pairs = 0_usize;
        for &(b, c) in pairs {
            if let Some(ratio) = b.saturating_mul(1_000).checked_div(c) {
                per_pair_ratios.push(ratio);
            } else {
                undefined_ratio_pairs += 1;
            }
        }
        let ratio_p = percentiles(&per_pair_ratios);
        Self {
            pair_count: pairs.len(),
            arm_kind,
            self_comparison_not_win: arm_kind.is_self_comparison_not_win(),
            ratio_of_per_arm_p50_permille,
            ratio_of_per_arm_p90_permille,
            p50_of_per_pair_ratios_permille: ratio_p.map(|p| p.p50_ms),
            p90_of_per_pair_ratios_permille: ratio_p.map(|p| p.p90_ms),
            p95_of_per_pair_ratios_permille: ratio_p.map(|p| p.p95_ms),
            undefined_ratio_pairs,
        }
    }
}

/// One complete paired session belonging to a `(workload, host)` cohort and arm kind (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CohortSessionSample {
    /// Stable session identifier.
    pub session_id: String,
    /// Cohort key `(workload, host)`.
    pub cohort: WorkloadHostCohort,
    /// Baseline comparison arm kind (A/A, stock, or live incumbent).
    pub arm_kind: ComparisonArmKind,
    /// All `(baseline_ms, candidate_ms)` pairs collected within this complete session.
    pub pairs: Vec<(u64, u64)>,
}

/// Deterministic complete-session bootstrap resampling summary for one `(cohort, arm_kind)` (`bd-qyobv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResampledCohortSummary {
    /// Cohort key `(workload, host)`.
    pub cohort: WorkloadHostCohort,
    /// Baseline comparison arm kind (never mixed across A/A, stock, and incumbent).
    pub arm_kind: ComparisonArmKind,
    /// True for A/A self-comparison (never a release win).
    pub self_comparison_not_win: bool,
    /// Number of complete sessions in this cohort.
    pub session_count: usize,
    /// Total paired observations across those sessions.
    pub pair_count: usize,
    /// Number of bootstrap resamples drawn.
    pub resamples: usize,
    /// Direct point summary over the observed sessions.
    pub observed: PairRatioSummary,
    /// 5th/50th/95th percentile of resampled `ratio_of_per_arm_p90_permille`.
    pub resampled_ratio_of_p90_permille: Option<(u64, u64, u64)>,
    /// 5th/50th/95th percentile of resampled `p90_of_per_pair_ratios_permille`.
    pub resampled_p90_of_ratios_permille: Option<(u64, u64, u64)>,
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn exact_quantile(sorted: &[u64], percent: u64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let n = sorted.len() as u64;
    let position = (percent * n).div_ceil(100).max(1);
    sorted
        .get(usize::try_from(position - 1).unwrap_or(0))
        .copied()
}

/// Pair sessions by `(workload, host)` cohort and `ComparisonArmKind`, then
/// resample COMPLETE sessions deterministically (never breaking session or
/// pair boundaries, and never mixing A/A, stock, and incumbent arms) (`bd-qyobv`).
#[must_use]
pub fn resample_cohort_paired_sessions(
    sessions: &[CohortSessionSample],
    resamples: usize,
    seed: u64,
) -> Vec<ResampledCohortSummary> {
    let mut grouped: BTreeMap<(WorkloadHostCohort, ComparisonArmKind), Vec<&CohortSessionSample>> =
        BTreeMap::new();
    for session in sessions {
        grouped
            .entry((session.cohort.clone(), session.arm_kind))
            .or_default()
            .push(session);
    }

    let mut rng_state = seed;
    let mut out = Vec::with_capacity(grouped.len());
    for ((cohort, arm_kind), group_sessions) in grouped {
        let mut all_pairs = Vec::new();
        for s in &group_sessions {
            all_pairs.extend_from_slice(&s.pairs);
        }
        let observed = PairRatioSummary::compute(arm_kind, &all_pairs);
        let session_count = group_sessions.len();

        let mut ratio_of_p90_dist = Vec::with_capacity(resamples);
        let mut p90_of_ratios_dist = Vec::with_capacity(resamples);
        if session_count > 0 && resamples > 0 {
            let mut draw_pairs = Vec::with_capacity(all_pairs.len());
            for _ in 0..resamples {
                draw_pairs.clear();
                for _ in 0..session_count {
                    let pick = usize::try_from(splitmix64_next(&mut rng_state)).unwrap_or(0)
                        % session_count;
                    draw_pairs.extend_from_slice(&group_sessions[pick].pairs);
                }
                let draw_summary = PairRatioSummary::compute(arm_kind, &draw_pairs);
                if let Some(v) = draw_summary.ratio_of_per_arm_p90_permille {
                    ratio_of_p90_dist.push(v);
                }
                if let Some(v) = draw_summary.p90_of_per_pair_ratios_permille {
                    p90_of_ratios_dist.push(v);
                }
            }
        }
        ratio_of_p90_dist.sort_unstable();
        p90_of_ratios_dist.sort_unstable();

        let resampled_ratio_of_p90_permille = match (
            exact_quantile(&ratio_of_p90_dist, 5),
            exact_quantile(&ratio_of_p90_dist, 50),
            exact_quantile(&ratio_of_p90_dist, 95),
        ) {
            (Some(lo), Some(mid), Some(hi)) => Some((lo, mid, hi)),
            _ => None,
        };
        let resampled_p90_of_ratios_permille = match (
            exact_quantile(&p90_of_ratios_dist, 5),
            exact_quantile(&p90_of_ratios_dist, 50),
            exact_quantile(&p90_of_ratios_dist, 95),
        ) {
            (Some(lo), Some(mid), Some(hi)) => Some((lo, mid, hi)),
            _ => None,
        };

        out.push(ResampledCohortSummary {
            cohort,
            arm_kind,
            self_comparison_not_win: arm_kind.is_self_comparison_not_win(),
            session_count,
            pair_count: all_pairs.len(),
            resamples,
            observed,
            resampled_ratio_of_p90_permille,
            resampled_p90_of_ratios_permille,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// B013: CI regression gates against the corpus (plan §143)
// ---------------------------------------------------------------------------

use std::collections::BTreeSet;

/// Baseline snapshot against which candidate PR corpus runs are gated (bead B013; plan §143).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusBaselineSnapshot {
    /// Stable identifier of the baseline snapshot (e.g. `"ci-stratified-v1"`).
    pub snapshot_id: String,
    /// Wrapper p95 overhead SLO in microseconds (`<= 10_000` us = 10ms).
    pub wrapper_p95_slo_us: u64,
    /// Baseline p95 intent-to-result latency in milliseconds.
    pub baseline_intent_to_result_p95_ms: u64,
    /// Baseline cache hit rate in permille (`0..=1000`).
    pub baseline_hit_rate_permille: u64,
    /// Maximum unexplained divergences permitted (`0`).
    pub max_allowed_divergences: usize,
    /// Maximum uncompensated storage or transfer bloat in permille over baseline.
    pub max_storage_transfer_growth_permille: u32,
    /// Minimum stratified corpus strata that must be covered in the sample.
    pub min_selected_strata: usize,
}

/// Canonical pinned baseline snapshot enforced by the B013 CI regression gate.
#[must_use]
pub fn canonical_ci_baseline_snapshot() -> CorpusBaselineSnapshot {
    CorpusBaselineSnapshot {
        snapshot_id: "ci-stratified-v1".to_owned(),
        wrapper_p95_slo_us: 10_000,
        baseline_intent_to_result_p95_ms: 4_500,
        baseline_hit_rate_permille: 750,
        max_allowed_divergences: 0,
        max_storage_transfer_growth_permille: 100,
        min_selected_strata: 3,
    }
}

/// Regression dimension evaluated by the B013 CI corpus gate (plan §143).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CorpusRegressionKind {
    /// Wrapper/miss overhead violated the p95 SLO.
    WrapperSloExceeded,
    /// p95 intent-to-result worsened without documented compensating benefit.
    IntentToResultP95Regressed,
    /// Cache hit rate degraded relative to baseline without explanation.
    HitRateDegraded,
    /// Semantic or output divergence count exceeded baseline (`> 0`).
    /// Never waivable by an override.
    DivergenceRegression,
    /// Storage or transfer cost grew beyond the documented value threshold.
    StorageOrTransferBloat,
    /// Stratified replay sample covered fewer strata than required.
    StratifiedCoverageInsufficient,
    /// Cancellation or cleanup health check failed.
    CancellationOrCleanupDegraded,
    /// Default-on feature lacks rollback posture or decision receipt.
    /// Never waivable by an override.
    MissingRollbackOrReceipt,
    /// On-disk SQLite WAL metadata lookup exceeded the predeclared `< 2 ms` bound.
    MetadataLookupSloExceeded,
    /// Metadata lookup qualification was unmeasured, in-memory, non-WAL, unverified,
    /// mismatched a raw decision, or attempted to weaken the target. Never waivable.
    MetadataLookupUnmeasuredOrInvalidBackend,
}

impl CorpusRegressionKind {
    /// Stable machine code for CI reports and override validation.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrapperSloExceeded => "wrapper_slo_exceeded",
            Self::IntentToResultP95Regressed => "intent_to_result_p95_regressed",
            Self::HitRateDegraded => "hit_rate_degraded",
            Self::DivergenceRegression => "divergence_regression",
            Self::StorageOrTransferBloat => "storage_or_transfer_bloat",
            Self::StratifiedCoverageInsufficient => "stratified_coverage_insufficient",
            Self::CancellationOrCleanupDegraded => "cancellation_or_cleanup_degraded",
            Self::MissingRollbackOrReceipt => "missing_rollback_or_receipt",
            Self::MetadataLookupSloExceeded => "metadata_lookup_slo_exceeded",
            Self::MetadataLookupUnmeasuredOrInvalidBackend => {
                "metadata_lookup_unmeasured_or_invalid_backend"
            }
        }
    }

    /// Correctness, rollback/receipt, and backend-integrity gates are never waivable.
    #[must_use]
    pub const fn is_waivable(self) -> bool {
        !matches!(
            self,
            Self::DivergenceRegression
                | Self::MissingRollbackOrReceipt
                | Self::MetadataLookupUnmeasuredOrInvalidBackend
        )
    }
}

/// Specific violation recorded by the B013 CI regression gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusGateViolation {
    /// Which gate dimension failed.
    pub kind: CorpusRegressionKind,
    /// Human- and machine-readable detail naming baseline vs candidate figures.
    pub detail: String,
}

/// Candidate PR metrics evaluated against a [`CorpusBaselineSnapshot`] (bead B013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusCandidateMetrics {
    /// Benchmark report from the stratified replay sample (B008).
    pub benchmark: BenchmarkReport,
    /// Observed wrapper p95 overhead (microseconds).
    pub wrapper_p95_us: u64,
    /// Observed p95 intent-to-result latency (milliseconds, from B012 or candidate latency).
    pub intent_to_result_p95_ms: u64,
    /// Number of strata covered in the B010 stratified sample.
    pub selected_strata: usize,
    /// Observed storage/transfer growth in permille over baseline.
    pub storage_transfer_growth_permille: u32,
    /// Whether cancellation and cleanup invariants passed without leaks.
    pub cancellation_cleanup_healthy: bool,
    /// Whether the feature ships with an explicit rollback switch and decision receipt.
    pub has_rollback_and_receipt: bool,
    /// Whether an intentional p95 tradeoff has a documented compensating benefit.
    pub compensating_benefit_documented: bool,
}

/// Auditable, time-bounded override protocol for controlled B013 gate waivers.
///
/// Overrides must name the exact [`CorpusRegressionKind`]s being waived, carry
/// a non-empty ticket/approver/reason, and be unexpired at `now_unix_ms`.
/// `DivergenceRegression` and `MissingRollbackOrReceipt` can NEVER be waived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegressionGateOverride {
    /// Issue or bead identifier authorizing the waiver.
    pub override_id: String,
    /// Operator or reviewer who approved the waiver.
    pub approver: String,
    /// Documented rationale / compensating benefit.
    pub reason: String,
    /// Expiration timestamp (Unix milliseconds).
    pub expires_at_unix_ms: u64,
    /// Closed set of regression kinds this override is permitted to waive.
    pub waived_kinds: BTreeSet<CorpusRegressionKind>,
}

impl RegressionGateOverride {
    /// Whether this override is well-formed and live at `now_unix_ms`.
    #[must_use]
    pub fn is_valid_at(&self, now_unix_ms: u64) -> bool {
        !self.override_id.trim().is_empty()
            && !self.approver.trim().is_empty()
            && !self.reason.trim().is_empty()
            && now_unix_ms < self.expires_at_unix_ms
    }

    /// Whether this override may waive `kind` at `now_unix_ms`.
    #[must_use]
    pub fn waives(&self, kind: CorpusRegressionKind, now_unix_ms: u64) -> bool {
        kind.is_waivable() && self.is_valid_at(now_unix_ms) && self.waived_kinds.contains(&kind)
    }
}

/// Verdict of the B013 CI regression gate against the corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusRegressionVerdict {
    /// Whether the PR passes the CI gate (`unwaived_violations.is_empty()`).
    pub passed: bool,
    /// Baseline snapshot ID consulted.
    pub snapshot_id: String,
    /// Unwaived violations that fail the CI gate.
    pub unwaived_violations: Vec<CorpusGateViolation>,
    /// Violations explicitly waived by a valid [`RegressionGateOverride`].
    pub waived_violations: Vec<CorpusGateViolation>,
    /// Override ID applied, if any violation was waived.
    pub override_applied: Option<String>,
}

impl CorpusRegressionVerdict {
    /// Emit a stable machine-readable NDJSON receipt for CI logs and audit artefacts.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        let unwaived: Vec<serde_json::Value> = self
            .unwaived_violations
            .iter()
            .map(|v| serde_json::json!({ "kind": v.kind.code(), "detail": v.detail }))
            .collect();
        let waived: Vec<serde_json::Value> = self
            .waived_violations
            .iter()
            .map(|v| serde_json::json!({ "kind": v.kind.code(), "detail": v.detail }))
            .collect();
        serde_json::json!({
            "schema": "rabs.corpus-regression-gate",
            "schema_version": 1,
            "passed": self.passed,
            "snapshot_id": self.snapshot_id,
            "unwaived_violations": unwaived,
            "waived_violations": waived,
            "override_applied": self.override_applied,
        })
        .to_string()
    }
}

/// Evaluate the B013 CI regression gate against a baseline snapshot and optional override.
#[must_use]
pub fn evaluate_corpus_regression_gate(
    baseline: &CorpusBaselineSnapshot,
    candidate: &CorpusCandidateMetrics,
    override_policy: Option<&RegressionGateOverride>,
    now_unix_ms: u64,
) -> CorpusRegressionVerdict {
    let mut raw_violations = Vec::new();

    if candidate.selected_strata < baseline.min_selected_strata {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::StratifiedCoverageInsufficient,
            detail: format!(
                "selected_strata={} < min_selected_strata={}",
                candidate.selected_strata, baseline.min_selected_strata
            ),
        });
    }

    if candidate.wrapper_p95_us > baseline.wrapper_p95_slo_us {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::WrapperSloExceeded,
            detail: format!(
                "wrapper_p95_us={} > wrapper_p95_slo_us={}",
                candidate.wrapper_p95_us, baseline.wrapper_p95_slo_us
            ),
        });
    }

    if candidate.intent_to_result_p95_ms > baseline.baseline_intent_to_result_p95_ms
        && !candidate.compensating_benefit_documented
    {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::IntentToResultP95Regressed,
            detail: format!(
                "intent_to_result_p95_ms={} > baseline_p95_ms={}",
                candidate.intent_to_result_p95_ms, baseline.baseline_intent_to_result_p95_ms
            ),
        });
    }

    if candidate.benchmark.availability.hit_rate_permille < baseline.baseline_hit_rate_permille {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::HitRateDegraded,
            detail: format!(
                "hit_rate_permille={} < baseline_hit_rate_permille={}",
                candidate.benchmark.availability.hit_rate_permille,
                baseline.baseline_hit_rate_permille
            ),
        });
    }

    if candidate.benchmark.divergence.diverged > baseline.max_allowed_divergences {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::DivergenceRegression,
            detail: format!(
                "diverged={} > max_allowed_divergences={}",
                candidate.benchmark.divergence.diverged, baseline.max_allowed_divergences
            ),
        });
    }

    if candidate.storage_transfer_growth_permille > baseline.max_storage_transfer_growth_permille {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::StorageOrTransferBloat,
            detail: format!(
                "storage_transfer_growth_permille={} > max_allowed_permille={}",
                candidate.storage_transfer_growth_permille,
                baseline.max_storage_transfer_growth_permille
            ),
        });
    }

    if !candidate.cancellation_cleanup_healthy {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::CancellationOrCleanupDegraded,
            detail: "cancellation or cleanup health check failed".to_owned(),
        });
    }

    if !candidate.has_rollback_and_receipt {
        raw_violations.push(CorpusGateViolation {
            kind: CorpusRegressionKind::MissingRollbackOrReceipt,
            detail: "default-on feature lacks rollback switch or decision receipt".to_owned(),
        });
    }

    let mut unwaived_violations = Vec::new();
    let mut waived_violations = Vec::new();
    for v in raw_violations {
        if override_policy.is_some_and(|ov| ov.waives(v.kind, now_unix_ms)) {
            waived_violations.push(v);
        } else {
            unwaived_violations.push(v);
        }
    }

    let override_applied = if waived_violations.is_empty() {
        None
    } else {
        override_policy.map(|ov| ov.override_id.clone())
    };

    CorpusRegressionVerdict {
        passed: unwaived_violations.is_empty(),
        snapshot_id: baseline.snapshot_id.clone(),
        unwaived_violations,
        waived_violations,
        override_applied,
    }
}

/// Serialize a [`WalLookupQualificationReport`] and its live qualification verdict
/// into the canonical B013 JSON receipt format (bead `rabs-root-4pidu.43`).
#[must_use]
pub fn wal_lookup_report_to_json(report: &WalLookupQualificationReport) -> serde_json::Value {
    let evaluation = evaluate_wal_lookup_qualification(report);
    let qualified = evaluation.is_ok();
    let refusal_reasons: Vec<String> = match evaluation {
        Ok(()) => Vec::new(),
        Err(failures) => failures.iter().map(|f| format!("{f:?}")).collect(),
    };
    let cases: Vec<serde_json::Value> = report
        .cases
        .iter()
        .map(|c| {
            serde_json::json!({
                "case": c.case.as_str(),
                "p50_us": c.p50_us,
                "p95_us": c.p95_us,
                "p99_us": c.p99_us,
                "max_us": c.max_us,
                "sample_count": c.sample_count,
                "warmup_count": c.warmup_count,
                "raw_decisions_verified": c.raw_decisions_verified,
                "raw_decision_mismatches": c.raw_decision_mismatches,
                "backend_kind": c.backend_kind.as_str(),
                "observed_journal_mode": c.observed_journal_mode,
                "storage_path": c.storage_path,
                "file_state_verified": c.file_state_verified,
                "pinned_row_count": c.pinned_row_count,
            })
        })
        .collect();
    serde_json::json!({
        "schema": "rabs.wal-metadata-lookup-qualification",
        "schema_version": 1,
        "qualified": qualified,
        "status": if qualified { "QUALIFIED" } else { "REFUSED" },
        "predeclared_statistic": report.predeclared_statistic,
        "target_p95_us": report.target_p95_us,
        "host": report.host,
        "clock_source": report.clock_source,
        "binary_identity": report.binary_identity,
        "cases": cases,
        "refusal_reasons": refusal_reasons,
    })
}

/// Evaluate the B013 CI regression gate together with the live on-disk SQLite WAL
/// metadata lookup qualification (`rabs-root-4pidu.43`), refusing unmeasured runs,
/// in-memory substitutes, non-WAL modes, decision mismatches, or `< 2 ms` breaches.
#[must_use]
pub fn evaluate_corpus_regression_gate_with_wal_lookup(
    baseline: &CorpusBaselineSnapshot,
    candidate: &CorpusCandidateMetrics,
    wal_lookup: Option<&WalLookupQualificationReport>,
    override_policy: Option<&RegressionGateOverride>,
    now_unix_ms: u64,
) -> CorpusRegressionVerdict {
    let mut verdict =
        evaluate_corpus_regression_gate(baseline, candidate, override_policy, now_unix_ms);

    let extra_violations: Vec<CorpusGateViolation> = match wal_lookup {
        None => vec![CorpusGateViolation {
            kind: CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend,
            detail: "UNMEASURED: live on-disk SQLite WAL metadata lookup (<2ms target) not supplied"
                .to_owned(),
        }],
        Some(report) => match evaluate_wal_lookup_qualification(report) {
            Ok(()) => Vec::new(),
            Err(failures) => failures
                .into_iter()
                .map(|failure| match failure {
                    WalLookupQualificationFailure::LatencyBoundExceeded {
                        case,
                        statistic,
                        observed_us,
                        bound_us,
                    } => CorpusGateViolation {
                        kind: CorpusRegressionKind::MetadataLookupSloExceeded,
                        detail: format!(
                            "metadata lookup case `{}` {statistic}={observed_us}us >= bound {bound_us}us",
                            case.as_str()
                        ),
                    },
                    other => CorpusGateViolation {
                        kind: CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend,
                        detail: format!("metadata lookup qualification invalid: {other:?}"),
                    },
                })
                .collect(),
        },
    };

    for v in extra_violations {
        if override_policy.is_some_and(|ov| ov.waives(v.kind, now_unix_ms)) {
            verdict.waived_violations.push(v);
            if verdict.override_applied.is_none() {
                verdict.override_applied = override_policy.map(|ov| ov.override_id.clone());
            }
        } else {
            verdict.unwaived_violations.push(v);
        }
    }
    verdict.passed = verdict.unwaived_violations.is_empty();
    verdict
}

/// The four canonical baseline systems required by bead B009 (`plan §140`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaselineVariantKind {
    /// Unmodified stock Cargo (`CARGO_INCREMENTAL=0`, no wrapper, no config overlay).
    Stock,
    /// Layer-0 configuration pack (`rabs-key::layer0_pack` overlay).
    Layer0,
    /// `RUSTC_WRAPPER=sccache` baseline.
    Sccache,
    /// Conventional RCH (`rch exec -- cargo ...`) remote/pooled baseline.
    CurrentRch,
}

impl BaselineVariantKind {
    /// Closed set of all four required B009 baseline variants.
    pub const ALL: [Self; 4] = [Self::Stock, Self::Layer0, Self::Sccache, Self::CurrentRch];

    /// Canonical NDJSON variant string emitted by `scripts/rabs_layer0_bench.sh`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::Layer0 => "layer0",
            Self::Sccache => "sccache",
            Self::CurrentRch => "current-rch",
        }
    }

    /// Parse from the `"variant"` field of a `layer0-baseline` NDJSON record.
    #[must_use]
    pub fn from_variant_str(value: &str) -> Option<Self> {
        match value {
            "stock" => Some(Self::Stock),
            "layer0" => Some(Self::Layer0),
            "sccache" => Some(Self::Sccache),
            "current-rch" => Some(Self::CurrentRch),
            _ => None,
        }
    }
}

/// One parsed line from `benchmarks/baselines/*.ndjson` (`kind = "layer0-baseline"`, v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer0BaselineRecord {
    /// Repository identifier (e.g. `"rch-workspace"`, `"asupersync"`).
    pub repo: String,
    /// Host identifier (e.g. `"hetzner2"`).
    pub host: String,
    /// Toolchain version string.
    pub toolchain: String,
    /// Which of the 4 B009 baseline variants ran.
    pub variant: BaselineVariantKind,
    /// Scenario name (`"cold-check"`, `"incremental-check"`, `"cold-build"`, `"cold-build-cached"`).
    pub scenario: String,
    /// 1-based iteration index.
    pub iteration: u32,
    /// Observed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Process exit code (`0` for success, `-1` for recorded skip).
    pub exit: i32,
}

/// Comparative latency summary for one `(repo, scenario)` across the four B009 baselines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineComparisonRow {
    /// Repository name.
    pub repo: String,
    /// Scenario name (`"cold-check"`, `"incremental-check"`, `"cold-build"`).
    pub scenario: String,
    /// Median (`p50`) duration in ms for stock Cargo.
    pub stock_p50_ms: Option<u64>,
    /// Median (`p50`) duration in ms for the Layer-0 pack.
    pub layer0_p50_ms: Option<u64>,
    /// Median (`p50`) duration in ms for sccache.
    pub sccache_p50_ms: Option<u64>,
    /// Median (`p50`) duration in ms for current RCH.
    pub current_rch_p50_ms: Option<u64>,
}

impl BaselineComparisonRow {
    /// Whether all four required B009 baseline variants have measured (`exit == 0`) numbers
    /// for this `(repo, scenario)`.
    #[must_use]
    pub const fn has_all_four_variants(&self) -> bool {
        self.stock_p50_ms.is_some()
            && self.layer0_p50_ms.is_some()
            && self.sccache_p50_ms.is_some()
            && self.current_rch_p50_ms.is_some()
    }
}

/// Aggregated B009 baseline comparison summary across repositories and scenarios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineComparisonSummary {
    /// Distinct repositories present in the baseline dataset.
    pub repos: BTreeSet<String>,
    /// Distinct baseline variants with successful (`exit == 0`) measurements.
    pub variants_present: BTreeSet<BaselineVariantKind>,
    /// Per-`(repo, scenario)` comparison rows.
    pub rows: Vec<BaselineComparisonRow>,
    /// Count of lines that failed to parse.
    pub malformed_lines: usize,
}

impl BaselineComparisonSummary {
    /// Whether the dataset covers at least `min_repos` repositories and all four required
    /// B009 baseline variants (`stock`, `layer0`, `sccache`, `current-rch`) across the
    /// three core scenarios (`cold-check`, `incremental-check`, `cold-build`).
    #[must_use]
    pub fn satisfies_b009(&self, min_repos: usize) -> bool {
        if self.malformed_lines > 0 || self.repos.len() < min_repos {
            return false;
        }
        if !BaselineVariantKind::ALL
            .iter()
            .all(|v| self.variants_present.contains(v))
        {
            return false;
        }
        for repo in &self.repos {
            for scenario in ["cold-check", "incremental-check", "cold-build"] {
                let Some(row) = self
                    .rows
                    .iter()
                    .find(|r| r.repo == *repo && r.scenario == scenario)
                else {
                    return false;
                };
                if !row.has_all_four_variants() {
                    return false;
                }
            }
        }
        true
    }
}

/// Parse `kind = "layer0-baseline"` NDJSON content into typed [`Layer0BaselineRecord`] rows
/// and a count of malformed lines.
#[must_use]
pub fn parse_layer0_baseline_ndjson(ndjson: &str) -> (Vec<Layer0BaselineRecord>, usize) {
    let mut records = Vec::new();
    let mut malformed = 0;
    for raw_line in ndjson.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            malformed += 1;
            continue;
        };
        if val["v"].as_u64() != Some(1) || val["kind"].as_str() != Some("layer0-baseline") {
            malformed += 1;
            continue;
        }
        let (
            Some(repo),
            Some(host),
            Some(toolchain),
            Some(variant_str),
            Some(scenario),
            Some(iteration),
            Some(duration_ms),
            Some(exit),
        ) = (
            val["repo"].as_str(),
            val["host"].as_str(),
            val["toolchain"].as_str(),
            val["variant"].as_str(),
            val["scenario"].as_str(),
            val["iteration"].as_u64(),
            val["duration_ms"].as_u64(),
            val["exit"].as_i64(),
        )
        else {
            malformed += 1;
            continue;
        };
        let Some(variant) = BaselineVariantKind::from_variant_str(variant_str) else {
            malformed += 1;
            continue;
        };
        records.push(Layer0BaselineRecord {
            repo: repo.to_owned(),
            host: host.to_owned(),
            toolchain: toolchain.to_owned(),
            variant,
            scenario: scenario.to_owned(),
            iteration: u32::try_from(iteration).unwrap_or(0),
            duration_ms,
            exit: i32::try_from(exit).unwrap_or(-1),
        });
    }
    (records, malformed)
}

/// Summarize parsed [`Layer0BaselineRecord`]s into a [`BaselineComparisonSummary`].
#[must_use]
pub fn summarize_baseline_comparison(
    records: &[Layer0BaselineRecord],
    malformed_lines: usize,
) -> BaselineComparisonSummary {
    let mut repos = BTreeSet::new();
    let mut variants_present = BTreeSet::new();
    let mut scenarios_by_repo: BTreeSet<(String, String)> = BTreeSet::new();

    for rec in records {
        if rec.exit == 0 && rec.scenario != "skipped" {
            repos.insert(rec.repo.clone());
            variants_present.insert(rec.variant);
            scenarios_by_repo.insert((rec.repo.clone(), rec.scenario.clone()));
        }
    }

    let mut rows = Vec::with_capacity(scenarios_by_repo.len());
    for (repo, scenario) in scenarios_by_repo {
        let p50_for = |variant: BaselineVariantKind| -> Option<u64> {
            let durations: Vec<u64> = records
                .iter()
                .filter(|r| {
                    r.exit == 0 && r.repo == repo && r.scenario == scenario && r.variant == variant
                })
                .map(|r| r.duration_ms)
                .collect();
            percentiles(&durations).map(|p| p.p50_ms)
        };
        rows.push(BaselineComparisonRow {
            stock_p50_ms: p50_for(BaselineVariantKind::Stock),
            layer0_p50_ms: p50_for(BaselineVariantKind::Layer0),
            sccache_p50_ms: p50_for(BaselineVariantKind::Sccache),
            current_rch_p50_ms: p50_for(BaselineVariantKind::CurrentRch),
            repo,
            scenario,
        });
    }

    BaselineComparisonSummary {
        repos,
        variants_present,
        rows,
        malformed_lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DivergenceRecord;

    #[test]
    fn b008_nearest_rank_percentiles_are_exact() {
        // Odd count: 1..=9 → p50=5, p90=9, p95=9.
        let odd: Vec<u64> = (1..=9).collect();
        let p = percentiles(&odd).unwrap();
        assert_eq!((p.p50_ms, p.p90_ms, p.p95_ms, p.samples), (5, 9, 9, 9));
        // 100 samples: exact ranks 50/90/95.
        let hundred: Vec<u64> = (1..=100).collect();
        let p = percentiles(&hundred).unwrap();
        assert_eq!((p.p50_ms, p.p90_ms, p.p95_ms), (50, 90, 95));
        // Single sample: everything is that sample.
        let one = [42u64];
        let p = percentiles(&one).unwrap();
        assert_eq!((p.p50_ms, p.p90_ms, p.p95_ms, p.samples), (42, 42, 42, 1));
        // Unsorted input sorts internally.
        let shuffled = [9u64, 1, 5, 3, 7];
        assert_eq!(percentiles(&shuffled).unwrap().p50_ms, 5);
        // Empty: None, never a fabricated zero.
        assert_eq!(percentiles(&[]), None);
    }

    fn row(
        cand_avail: Availability,
        base_ms: u64,
        cand_ms: u64,
        stdout_diverged: bool,
    ) -> DivergenceRecord {
        DivergenceRecord {
            command: "cargo build".to_owned(),
            baseline_path: "stock".to_owned(),
            candidate_path: "rabs".to_owned(),
            baseline_availability: Availability::Executed,
            candidate_availability: cand_avail,
            outcome_diverged: false,
            stdout_diverged,
            stderr_diverged: false,
            baseline_duration_ms: base_ms,
            candidate_duration_ms: cand_ms,
        }
    }

    #[test]
    fn b008_report_computes_real_figures_and_names_unmeasured_sources() {
        let session = SessionReport {
            rows: vec![
                row(Availability::CacheHit, 1000, 50, false),
                row(Availability::CacheHit, 2000, 60, false),
                row(Availability::Executed, 3000, 2900, false),
                row(Availability::Unavailable, 4000, 0, true),
            ],
            skipped_redacted: 2,
            skipped_malformed: 1,
        };
        let report = BenchmarkReport::from_session(&session);
        // Real figures from real rows.
        assert_eq!(report.baseline_latency.unwrap().p50_ms, 2000);
        assert_eq!(report.availability.cache_hits, 2);
        assert_eq!(report.availability.executed, 1);
        assert_eq!(report.availability.unavailable, 1);
        assert_eq!(report.availability.hit_rate_permille, 500);
        assert_eq!(report.divergence.rows, 4);
        assert_eq!(report.divergence.diverged, 1);
        assert_eq!(report.divergence.stdout, 1);
        assert_eq!(report.divergence.skipped, 3, "coverage countermetric");
        // Unmeasured groups NAME the missing source.
        let MetricGroup::NotInstrumented { needs } = &report.transfer else {
            panic!("transfer cannot be measured from a bare replay run");
        };
        assert!(needs.contains("H-series"));
        assert!(matches!(
            report.first_diagnostic_latency,
            MetricGroup::NotInstrumented { .. }
        ));
    }

    #[test]
    fn b008_ndjson_format_is_stable_for_the_ci_gates() {
        let session = SessionReport {
            rows: vec![row(Availability::CacheHit, 100, 10, false)],
            skipped_redacted: 0,
            skipped_malformed: 0,
        };
        let line = BenchmarkReport::from_session(&session).to_ndjson();
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["schema"], "rabs.benchmark-report");
        assert_eq!(parsed["schema_version"], 1);
        // The B013 gates parse these keys — pin every top-level one.
        for key in [
            "baseline_latency",
            "candidate_latency",
            "availability",
            "divergence",
            "first_diagnostic_latency",
            "first_metadata_ready_latency",
            "tool_seconds",
            "queue_delay",
            "transfer",
            "cpu_memory",
            "storage_growth",
            "speculation",
        ] {
            assert!(parsed.get(key).is_some(), "missing key {key}");
        }
        // A consumer can ALWAYS distinguish unmeasured from zero.
        assert!(
            parsed["transfer"]["not_instrumented"].is_string(),
            "unmeasured groups carry the marker, never a zero"
        );
        assert_eq!(parsed["availability"]["hit_rate_permille"], 1000);
    }

    #[test]
    fn b008_report_generates_from_a_real_replay_run() {
        // THE acceptance: an actual replay (StockPath both sides via
        // the faithful-candidate pattern) produces the report.
        use crate::{ExecutionPath, StockPath, replay_session};
        use rabs_protocol::invocation_record::{InvocationRecord, NormalizedOutcome, ToolKind};
        use rabs_protocol::raw_bytes::RawBytes;
        let argv = [RawBytes::from("true")];
        let env: [(RawBytes, RawBytes); 0] = [];
        let record = InvocationRecord::capture(
            ToolKind::CargoWholeCommand,
            &argv,
            &env,
            &RawBytes::from("/tmp"),
            "",
            NormalizedOutcome::Exited(0),
            5,
        );
        let (outcome_kind, outcome_value) = ("exited", 0);
        let line = serde_json::json!({
            "argv_redacted": record.argv_redacted,
            "cwd_redacted": record.cwd_redacted,
            "outcome_kind": outcome_kind,
            "outcome_value": outcome_value,
            "duration_ms": record.duration_ms,
        })
        .to_string();
        struct Wrap(StockPath);
        impl ExecutionPath for Wrap {
            fn name(&self) -> &str {
                "candidate"
            }
            fn execute(&mut self, i: &crate::ReplayCommand) -> crate::PathObservation {
                self.0.execute(i)
            }
        }
        let mut baseline = StockPath;
        let mut candidate = Wrap(StockPath);
        let session = replay_session(&[line.as_str()], &mut baseline, &mut candidate);
        let report = BenchmarkReport::from_session(&session);
        assert_eq!(report.divergence.rows, 1);
        assert_eq!(report.divergence.diverged, 0);
        assert!(report.baseline_latency.is_some());
        let parsed: serde_json::Value = serde_json::from_str(&report.to_ndjson()).unwrap();
        assert_eq!(parsed["divergence"]["rows"], 1);
    }

    #[test]
    fn b013_ci_regression_gate_enforces_baseline_and_override_protocol() {
        let baseline = canonical_ci_baseline_snapshot();
        let healthy_bench = BenchmarkReport {
            baseline_latency: Some(Percentiles {
                p50_ms: 400,
                p90_ms: 700,
                p95_ms: 900,
                samples: 100,
            }),
            candidate_latency: Some(Percentiles {
                p50_ms: 350,
                p90_ms: 600,
                p95_ms: 750,
                samples: 100,
            }),
            availability: AvailabilityMetrics {
                cache_hits: 82,
                executed: 15,
                unavailable: 3,
                unknown: 0,
                eligible_total: 100,
                hit_rate_permille: 820,
                served_bounds_permille: Some((820, 820)),
            },
            divergence: DivergenceMetrics {
                rows: 100,
                diverged: 0,
                outcome: 0,
                stdout: 0,
                stderr: 0,
                skipped: 0,
            },
            first_diagnostic_latency: MetricGroup::NotInstrumented { needs: "C007" },
            first_metadata_ready_latency: MetricGroup::NotInstrumented { needs: "K-series" },
            tool_seconds: MetricGroup::NotInstrumented { needs: "B003" },
            queue_delay: MetricGroup::NotInstrumented { needs: "G-series" },
            scheduler_wait_us: MetricGroup::NotInstrumented { needs: "G-series" },
            spawn_overhead: MetricGroup::NotInstrumented { needs: "spawn tap" },
            daemon_probe_latency: MetricGroup::NotInstrumented { needs: "probe tap" },
            nested_action_disposition: MetricGroup::NotInstrumented { needs: "rabsd" },
            transfer: MetricGroup::NotInstrumented { needs: "H-series" },
            cpu_memory: MetricGroup::NotInstrumented { needs: "E004" },
            storage_growth: MetricGroup::NotInstrumented { needs: "H014" },
            speculation: MetricGroup::NotInstrumented { needs: "L-series" },
        };

        let healthy_candidate = CorpusCandidateMetrics {
            benchmark: healthy_bench.clone(),
            wrapper_p95_us: 4_500,
            intent_to_result_p95_ms: 3_200,
            selected_strata: 4,
            storage_transfer_growth_permille: 50,
            cancellation_cleanup_healthy: true,
            has_rollback_and_receipt: true,
            compensating_benefit_documented: false,
        };
        let pass_verdict =
            evaluate_corpus_regression_gate(&baseline, &healthy_candidate, None, 1_760_100_000_000);
        assert!(pass_verdict.passed);
        assert!(pass_verdict.unwaived_violations.is_empty());

        // Introduce violations across all 8 dimensions.
        let mut regressed_bench = healthy_bench;
        regressed_bench.availability.hit_rate_permille = 500;
        regressed_bench.divergence.diverged = 1;
        let regressed_candidate = CorpusCandidateMetrics {
            benchmark: regressed_bench,
            wrapper_p95_us: 15_000,
            intent_to_result_p95_ms: 6_000,
            selected_strata: 1,
            storage_transfer_growth_permille: 250,
            cancellation_cleanup_healthy: false,
            has_rollback_and_receipt: false,
            compensating_benefit_documented: false,
        };

        let fail_verdict = evaluate_corpus_regression_gate(
            &baseline,
            &regressed_candidate,
            None,
            1_760_100_000_000,
        );
        assert!(!fail_verdict.passed);
        assert_eq!(fail_verdict.unwaived_violations.len(), 8);

        // DivergenceRegression and MissingRollbackOrReceipt are NEVER waivable even with an active override.
        let override_all = RegressionGateOverride {
            override_id: "ovr-b013-test".to_owned(),
            approver: "rel-eng".to_owned(),
            reason: "temporary storage migration".to_owned(),
            expires_at_unix_ms: 1_760_200_000_000,
            waived_kinds: BTreeSet::from([
                CorpusRegressionKind::WrapperSloExceeded,
                CorpusRegressionKind::IntentToResultP95Regressed,
                CorpusRegressionKind::HitRateDegraded,
                CorpusRegressionKind::DivergenceRegression,
                CorpusRegressionKind::StorageOrTransferBloat,
                CorpusRegressionKind::StratifiedCoverageInsufficient,
                CorpusRegressionKind::CancellationOrCleanupDegraded,
                CorpusRegressionKind::MissingRollbackOrReceipt,
            ]),
        };
        let still_blocked = evaluate_corpus_regression_gate(
            &baseline,
            &regressed_candidate,
            Some(&override_all),
            1_760_100_000_000,
        );
        assert!(!still_blocked.passed);
        assert_eq!(still_blocked.unwaived_violations.len(), 2);
        assert_eq!(still_blocked.waived_violations.len(), 6);

        // Once non-waivable dimensions (divergence + rollback/receipt) are resolved, the valid override passes.
        let mut waivable_only_candidate = regressed_candidate;
        waivable_only_candidate.benchmark.divergence.diverged = 0;
        waivable_only_candidate.has_rollback_and_receipt = true;
        let waived_verdict = evaluate_corpus_regression_gate(
            &baseline,
            &waivable_only_candidate,
            Some(&override_all),
            1_760_100_000_000,
        );
        assert!(waived_verdict.passed);
        assert_eq!(
            waived_verdict.override_applied.as_deref(),
            Some("ovr-b013-test")
        );

        // Expired override no longer waives.
        let expired_verdict = evaluate_corpus_regression_gate(
            &baseline,
            &waivable_only_candidate,
            Some(&override_all),
            1_760_300_000_000,
        );
        assert!(!expired_verdict.passed);
        let parsed: serde_json::Value = serde_json::from_str(&expired_verdict.to_ndjson()).unwrap();
        assert_eq!(parsed["passed"], false);
    }

    #[test]
    fn b009_parses_and_compares_stock_layer0_sccache_and_current_rch_baselines() {
        let baseline_ndjson =
            include_str!("../../benchmarks/baselines/hetzner2-nightly-09ee43b2d.ndjson");
        let (records, malformed) = parse_layer0_baseline_ndjson(baseline_ndjson);
        assert_eq!(malformed, 0, "canonical baseline NDJSON must parse cleanly");
        assert!(
            records.len() >= 34,
            "expected at least 34 baseline records across two repos and four variants"
        );
        let summary = summarize_baseline_comparison(&records, malformed);
        assert!(
            summary.satisfies_b009(2),
            "canonical baseline file must cover >=2 repos and all 4 B009 variants: {summary:?}"
        );
        assert!(summary.repos.contains("rch-workspace"));
        assert!(summary.repos.contains("asupersync"));

        let rch_cold_build = summary
            .rows
            .iter()
            .find(|r| r.repo == "rch-workspace" && r.scenario == "cold-build")
            .expect("rch-workspace cold-build row");
        assert_eq!(rch_cold_build.stock_p50_ms, Some(242_194));
        assert_eq!(rch_cold_build.layer0_p50_ms, Some(137_293));
        assert_eq!(rch_cold_build.sccache_p50_ms, Some(216_686));
        assert_eq!(rch_cold_build.current_rch_p50_ms, Some(184_910));
    }

    #[test]
    fn bd_qyobv_ratio_of_p90s_differs_from_p90_of_ratios_and_resamples_complete_sessions() {
        // Construct a paired sample where ratio_of_per_arm_p90 != p90_of_per_pair_ratios:
        // Pairs: (100, 100)=1.0x, (100, 100)=1.0x, (100, 100)=1.0x, (100, 100)=1.0x,
        //        (100, 100)=1.0x, (100, 100)=1.0x, (100, 100)=1.0x, (100, 100)=1.0x,
        //        (400, 100)=4.0x, (1000, 500)=2.0x.
        // Baseline sorted: 8x100, 400, 1000 -> p90 = 400 (rank 9).
        // Candidate sorted: 9x100, 500 -> p90 = 100 (rank 9).
        // ratio_of_per_arm_p90 = 400 * 1000 / 100 = 4000 (4.0x).
        // Per-pair ratios sorted: 8x1000, 2000, 4000 -> p90 = 2000 (rank 9, 2.0x)!
        let skewed_pairs = vec![
            (100, 100),
            (100, 100),
            (100, 100),
            (100, 100),
            (100, 100),
            (100, 100),
            (100, 100),
            (100, 100),
            (400, 100),
            (1000, 500),
        ];
        let summary = PairRatioSummary::compute(ComparisonArmKind::LiveIncumbentRch, &skewed_pairs);
        assert!(!summary.self_comparison_not_win);
        assert_eq!(summary.ratio_of_per_arm_p90_permille, Some(4_000));
        assert_eq!(summary.p90_of_per_pair_ratios_permille, Some(2_000));
        assert_ne!(
            summary.ratio_of_per_arm_p90_permille,
            summary.p90_of_per_pair_ratios_permille
        );

        let aa_summary =
            PairRatioSummary::compute(ComparisonArmKind::AaSelfNoiseFloor, &skewed_pairs);
        assert!(aa_summary.self_comparison_not_win);

        // Preserve A/A, stock, and incumbent as separate resampled cohort populations.
        let cohort = WorkloadHostCohort {
            workload: "rch-workspace".to_owned(),
            host: "hz4".to_owned(),
        };
        let sessions = vec![
            CohortSessionSample {
                session_id: "s-aa-1".to_owned(),
                cohort: cohort.clone(),
                arm_kind: ComparisonArmKind::AaSelfNoiseFloor,
                pairs: vec![(100, 102), (105, 101)],
            },
            CohortSessionSample {
                session_id: "s-stock-1".to_owned(),
                cohort: cohort.clone(),
                arm_kind: ComparisonArmKind::StockBaseline,
                pairs: vec![(500, 100), (600, 120)],
            },
            CohortSessionSample {
                session_id: "s-inc-1".to_owned(),
                cohort: cohort.clone(),
                arm_kind: ComparisonArmKind::LiveIncumbentRch,
                pairs: skewed_pairs.clone(),
            },
            CohortSessionSample {
                session_id: "s-inc-2".to_owned(),
                cohort,
                arm_kind: ComparisonArmKind::LiveIncumbentRch,
                pairs: vec![(300, 100), (400, 200)],
            },
        ];
        let resampled_a = resample_cohort_paired_sessions(&sessions, 64, 0xBEEF);
        let resampled_b = resample_cohort_paired_sessions(&sessions, 64, 0xBEEF);
        assert_eq!(
            resampled_a, resampled_b,
            "deterministic seed reproducibility"
        );
        assert_eq!(
            resampled_a.len(),
            3,
            "A/A, stock, and incumbent kept distinct"
        );
        assert!(resampled_a[0].self_comparison_not_win);
        assert!(!resampled_a[1].self_comparison_not_win);
        assert!(!resampled_a[2].self_comparison_not_win);
        assert_eq!(resampled_a[2].session_count, 2);
        assert!(resampled_a[2].resampled_ratio_of_p90_permille.is_some());
        assert!(resampled_a[2].resampled_p90_of_ratios_permille.is_some());
    }
}
