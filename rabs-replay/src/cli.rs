//! Runnable CLI for inspecting, stratifying, and running paired benchmarks
//! over B002 RABS invocation corpora (`rabs-replay`, bead W2/B013).
//!
//! Stays strictly within A012's 2-dependency budget (`rabs-protocol` +
//! `serde_json`, zero extra crates) and `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rabs_protocol::dashboards::{
    TerminalActionDisposition, TerminalActionOutcome, terminal_served_telemetry_from_outcomes,
};
use rabs_protocol::invocation_record::{
    CorpusRow, MAX_CORPUS_LINE_BYTES, NormalizedOutcome, ToolKind, read_corpus_row,
};
use rabs_protocol::redaction::REDACTED;
use rabs_protocol::rolling_upgrade::parse_action_class_token;

use crate::benchmark_report::{
    BenchmarkReport, BenchmarkTelemetry, ComparisonArmKind, CpuMemoryMetrics, MetricGroup,
    PairRatioSummary, Percentiles, SpeculationMetrics, StorageGrowthMetrics, ToolSecondsMetrics,
    TransferMetrics, WorkloadHostCohort, percentiles, percentiles_json,
};
use crate::intent_to_green::{self, IntentToGreenReport};
use crate::scenario_labels::{ClockBounds, StormEvidence, parse_session_record, storm_evidence};
use crate::stratified_selection::{
    CaptureTrial, MultiRepoCorpusAudit, StratifiedSample, audit_multi_repo_corpus,
    select_stratified_where,
};
use crate::{Availability, PathObservation, ReplayCommand, ReplaySkip, SessionReport, compare};

mod observations;

const INSPECT_SCHEMA: &str = "rabs.replay-inspect.v1";
const STRATIFY_SCHEMA: &str = "rabs.replay-stratify.v1";
const PAIR_SCHEMA: &str = "rabs.replay-pair.v1";

/// Markers that should never appear verbatim in redacted presentation fields.
const SECRET_MARKERS: &[&str] = &[
    "ghp_",
    "gho_",
    "AKIA",
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "tok_live_",
];

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Parsed CLI command for `rabs-replay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCliCommand {
    /// Time one remote-only JSON invocation from outside the wrapper.
    Observe { command: Vec<String> },
    /// Inspect a B002 NDJSONL invocation corpus.
    Inspect {
        /// Path to the B002 `invocations.ndjsonl` file.
        path: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        json: bool,
        /// Number of top repositories to display.
        top: usize,
        /// Explicit calibration supplied independently of the trace.
        clock_bounds: Option<PathBuf>,
        /// Which repositories the trial captured, supplied independently.
        capture_trial: Option<PathBuf>,
        /// Observer receipts and the workload size fixed before the run.
        callers: Option<(PathBuf, usize)>,
    },
    /// Run B010 stratified selection and count B003 labels.
    Stratify {
        /// Path to the B002 `invocations.ndjsonl` file.
        path: PathBuf,
        /// Maximum records selected per stratum.
        per_stratum: usize,
        /// Select only invocations with proven multi-agent overlap.
        min_overlap: Option<u32>,
        /// Apply the execution reader's eligibility checks before sampling.
        replayable_only: bool,
        /// Explicit calibration supplied independently of the trace.
        clock_bounds: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human text.
        json: bool,
    },
    /// Run paired interleaved stock-vs-candidate (or A/A) benchmark iterations.
    Pair {
        /// Working directory in which commands execute.
        workdir: PathBuf,
        /// Optional path to `rabs-wrap` (sets `RUSTC_WRAPPER` on candidate runs).
        rabs_wrap: Option<PathBuf>,
        /// Optional daemon socket path (sets `RABS_SOCKET_PATH` on candidate runs).
        rabs_socket: Option<PathBuf>,
        /// Number of paired iterations (1..=50).
        iterations: usize,
        /// Run stock on both arms to measure the A/A noise floor.
        aa_check: bool,
        /// Explicit baseline comparison arm population (`aa`, `stock`, `incumbent`).
        arm_kind: Option<ComparisonArmKind>,
        /// Optional workload cohort label for W2 pairing.
        workload: Option<String>,
        /// Optional host cohort label for W2 pairing.
        host: Option<String>,
        /// Emit machine-readable JSON instead of human text.
        json: bool,
        /// Target-relative regular files to compare after every pair.
        artifacts: Vec<PathBuf>,
        /// Command + arguments to run.
        command: Vec<String>,
    },
    /// Print CLI help text.
    Help,
}

/// Top repository entry in an `inspect` report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInspectRow {
    /// Redacted working directory recorded in the corpus.
    pub repo: String,
    /// Total parsed records for this working directory.
    pub records: u64,
    /// Cumulative recorded wall time in milliseconds.
    pub total_duration_ms: u64,
    /// Records that exited with code 0.
    pub exited_zero: u64,
}

/// Reconstruction verdicts over all nonempty lines, independent of whether
/// their duration and outcome suffice for historical analysis.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplayEligibility {
    /// Command and working directory can be reconstructed.
    pub replayable: usize,
    /// Command, path or outcome cannot be reconstructed for comparison.
    pub unreconstructable: usize,
    /// Missing or invalid record fields.
    pub malformed: usize,
}

/// Full inspection summary over a B002 NDJSONL invocation spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusInspectReport {
    /// Path that was inspected.
    pub path: String,
    /// Total non-empty lines read from the file.
    pub non_empty_lines: usize,
    /// Byte-level rejections included in the malformed count.
    pub read_errors: CorpusReadErrors,
    /// Records successfully parsed.
    pub parsed_records: usize,
    /// Malformed lines skipped (counted, never silent).
    pub malformed_lines: usize,
    /// What the replay reader would accept or skip. No commands were run.
    pub replay_eligibility: ReplayEligibility,
    /// Records whose `argv_redacted` contains `<REDACTED>`.
    pub redacted_argv_records: usize,
    /// Count of parsed records containing known unredacted secret markers.
    pub raw_secret_marker_hits: usize,
    /// Tool-kind distribution.
    pub tool_counts: BTreeMap<String, u64>,
    /// Records with `exited` and code 0.
    pub exited_zero: u64,
    /// Records with `exited` and code != 0.
    pub exited_nonzero: u64,
    /// Records terminated by a signal.
    pub signaled: u64,
    /// Numeric statuses without an unambiguous wait observation.
    pub shell_statuses: BTreeMap<i32, u64>,
    /// Delivery overrides, independent of the supervised child's status.
    pub collection_errors: u64,
    /// Confirmed deadline enforcement, never inferred from exit 137.
    pub deadlines: u64,
    /// Exact exit-code distribution.
    pub exit_codes: BTreeMap<i32, u64>,
    /// Exact signal distribution.
    pub signals: BTreeMap<i32, u64>,
    /// Records with `ci_env == true`.
    pub ci_records: u64,
    /// Records with `ci_env == false`.
    pub non_ci_records: u64,
    /// Earliest recorded Unix timestamp (ms).
    pub earliest_unix_ms: Option<u64>,
    /// Latest recorded Unix timestamp (ms).
    pub latest_unix_ms: Option<u64>,
    /// Minimum recorded duration (ms).
    pub min_duration_ms: Option<u64>,
    /// Maximum recorded duration (ms).
    pub max_duration_ms: Option<u64>,
    /// Sum of recorded durations (ms).
    pub total_duration_ms: u64,
    /// Exact nearest-rank p50/p90/p95 durations.
    pub duration_percentiles: Option<Percentiles>,
    /// Exact nearest-rank p99 duration (ms).
    pub p99_duration_ms: Option<u64>,
    /// Full-corpus concurrency before sampling.
    pub concurrency: StormEvidence,
    /// Reconstructed agent intent-to-green loops.
    pub intent_to_green: IntentToGreenReport,
    /// Caller measurements are independent of historical spool percentiles.
    pub caller_observations: Option<serde_json::Value>,
    /// B003 multi-repo / 10-context coverage audit.
    pub b003_audit: MultiRepoCorpusAudit,
    /// Top repositories ordered by record count descending.
    pub top_repos: Vec<RepoInspectRow>,
}

/// Output of `rabs-replay stratify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusStratifyReport {
    /// Corpus path.
    pub path: String,
    /// Requested cap per stratum.
    pub per_stratum: usize,
    /// Total non-empty lines read.
    pub total_lines: usize,
    /// Byte-level rejections included in the sample's malformed count.
    pub read_errors: CorpusReadErrors,
    /// Full-corpus concurrency before sampling.
    pub concurrency: StormEvidence,
    /// Requested participation threshold, if present.
    pub min_overlap: Option<u32>,
    /// Whether unreconstructable commands were excluded before sampling.
    pub replayable_only: bool,
    /// Otherwise stratifiable records rejected by the replay reader.
    pub excluded_unreplayable: usize,
    /// Historical selections lacking a comparable wait or successful delivery.
    /// Retained in the inventory, excluded from latency measurements.
    pub selected_incomparable: usize,
    /// B010 stratified sample.
    pub sample: StratifiedSample,
    /// B003 multi-repo / 10-context coverage audit.
    pub b003_audit: MultiRepoCorpusAudit,
    /// Baseline recorded latency percentiles over selected records.
    pub selected_recorded_latency: Option<Percentiles>,
    /// Honest B008 benchmark report shell (candidate unmeasured; 8 stage groups `NotInstrumented`).
    pub benchmark_report: BenchmarkReport,
}

/// One paired iteration's measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairIterationRow {
    /// 1-based iteration number.
    pub iteration: usize,
    /// Execution order. The v1 token `"stock-first"` means baseline first,
    /// including when the caller supplied an incumbent baseline.
    pub order: &'static str,
    /// Baseline (stock) wall time (ms).
    pub baseline_duration_ms: u64,
    /// Candidate wall time (ms).
    pub candidate_duration_ms: u64,
    /// Whether exit/signal, stdout digest, or stderr digest diverged.
    pub diverged: bool,
    /// Baseline exit/signal description.
    pub baseline_outcome: String,
    /// Candidate exit/signal description.
    pub candidate_outcome: String,
}

/// Output of `rabs-replay pair`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairBenchmarkReport {
    /// Working directory.
    pub workdir: String,
    /// Command executed.
    pub command: String,
    /// Whether this was an A/A noise-floor check (stock vs stock).
    pub aa_mode: bool,
    /// Baseline comparison arm population (`aa`, `stock`, or `live-incumbent-rch`).
    pub arm_kind: ComparisonArmKind,
    /// True when this run is a self-comparison (never eligible as a release win).
    pub self_comparison_not_win: bool,
    /// Optional `(workload, host)` cohort tag for W2 cohort pairing.
    pub cohort: Option<WorkloadHostCohort>,
    /// Wrapper binary used for candidate arm, if any.
    pub rabs_wrap: Option<String>,
    /// Socket path passed to candidate arm, if any.
    pub rabs_socket: Option<String>,
    /// Paired iterations executed.
    pub iterations: Vec<PairIterationRow>,
    /// Baseline latency percentiles.
    pub baseline_latency: Option<Percentiles>,
    /// Candidate latency percentiles.
    pub candidate_latency: Option<Percentiles>,
    /// Baseline spread percentage `((max - min) * 100) / max(1, min)`.
    pub baseline_spread_pct: u64,
    /// Candidate spread percentage `((max - min) * 100) / max(1, min)`.
    pub candidate_spread_pct: u64,
    /// True when baseline or candidate spread exceeds 30% (invalidates perf claims per gate ledger).
    pub noise_floor_invalidated: bool,
    /// Signed candidate-vs-baseline median delta in ms (negative = speedup, positive = regression).
    pub median_delta_ms: i64,
    /// Ratio `baseline_p50_ms * 1000 / candidate_p50_ms` (>1000 = faster, <1000 = slower).
    pub speedup_permille: Option<u64>,
    /// Paired speedup summary distinguishing ratio-of-per-arm-p90s from p90-of-per-pair-ratios.
    pub pair_ratio_summary: PairRatioSummary,
    /// Total iterations with any outcome/stdout/stderr divergence.
    pub divergences: usize,
    /// Declared target artifacts verified byte-for-byte in every iteration.
    pub verified_artifacts: Vec<PathBuf>,
    /// Number of B008 metric groups populated with real measurements (out of 12).
    pub instrumented_groups: usize,
    /// B008 benchmark report JSON string for downstream gate consumers.
    pub b008_report_ndjson: String,
}

/// Usage text for `rabs-replay`.
#[must_use]
pub const fn usage() -> &'static str {
    "Usage:\n  rabs-replay observe -- <cmd...>\n  rabs-replay inspect <invocations.ndjsonl> [--top N] [--clock-bounds FILE] [--capture-trial FILE] [--callers FILE --expected-calls N] [--json]\n  rabs-replay stratify <invocations.ndjsonl> [--per-stratum N] [--replayable-only] [--min-overlap N] [--clock-bounds FILE] [--json]\n  rabs-replay pair --workdir <DIR> [--rabs-wrap <PATH>] [--rabs-socket <PATH>] [--iterations N] [--arm-kind aa|stock|incumbent] [--workload NAME] [--host NAME] [--artifact TARGET_RELATIVE_FILE]... [--aa-check] [--json] -- <cmd...>\n"
}

/// Parse command-line arguments (excluding argv[0]).
///
/// # Errors
/// Invalid subcommand, missing required flags, or out-of-range numeric arguments.
pub fn parse_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(ReplayCliCommand::Help);
    };
    match first {
        "-h" | "--help" | "help" => Ok(ReplayCliCommand::Help),
        "observe" if args.len() > 2 && args[1] == "--" => Ok(ReplayCliCommand::Observe {
            command: args[2..].to_vec(),
        }),
        "observe" => Err("observe requires -- <command...>".to_owned()),
        "inspect" => parse_inspect_args(&args[1..]),
        "stratify" => parse_stratify_args(&args[1..]),
        "pair" => parse_pair_args(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    }
}

fn parse_inspect_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut clock_bounds = None;
    let mut capture_trial = None;
    let mut callers = None;
    let mut expected = None;
    let mut json = false;
    let mut top: usize = 10;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--callers" if callers.is_none() => {
                i += 1;
                callers = Some(PathBuf::from(args.get(i).ok_or("missing callers file")?));
            }
            "--expected-calls" if expected.is_none() => {
                i += 1;
                expected = Some(
                    args.get(i)
                        .and_then(|v| v.parse::<usize>().ok())
                        .filter(|n| (1..=observations::MAX_CALLS).contains(n))
                        .ok_or("expected call count must be in 1..=10000")?,
                );
            }
            "--capture-trial" => {
                i += 1;
                capture_trial = Some(PathBuf::from(
                    args.get(i).ok_or("missing capture trial file")?,
                ));
            }
            "--clock-bounds" => {
                i += 1;
                clock_bounds = Some(PathBuf::from(
                    args.get(i).ok_or("missing clock bounds file")?,
                ));
            }
            "--top" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--top requires a positive integer".to_owned())?;
                top = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --top `{value}`"))?;
                if top == 0 {
                    return Err("--top must be >= 1".to_owned());
                }
            }
            "-h" | "--help" => return Ok(ReplayCliCommand::Help),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}` for `inspect`"));
            }
            positional => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument `{positional}`"));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    let path = path.ok_or_else(|| "inspect requires <invocations.ndjsonl>".to_owned())?;
    if callers.is_some() != expected.is_some() {
        return Err("supply --callers and --expected-calls together".into());
    }
    Ok(ReplayCliCommand::Inspect {
        path,
        json,
        top,
        clock_bounds,
        capture_trial,
        callers: callers.zip(expected),
    })
}

fn parse_stratify_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut per_stratum: usize = 3;
    let mut replayable_only = false;
    let mut clock_bounds = None;
    let mut min_overlap = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--clock-bounds" => {
                i += 1;
                clock_bounds = Some(PathBuf::from(
                    args.get(i).ok_or("missing clock bounds file")?,
                ));
            }
            "--replayable-only" => replayable_only = true,
            "--min-overlap" => {
                i += 1;
                let count = args
                    .get(i)
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|&n| n >= 2)
                    .ok_or("--min-overlap requires an integer >= 2")?;
                min_overlap = Some(count);
            }
            "--per-stratum" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--per-stratum requires a positive integer".to_owned())?;
                per_stratum = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --per-stratum `{value}`"))?;
                if per_stratum == 0 {
                    return Err("--per-stratum must be >= 1".to_owned());
                }
            }
            "-h" | "--help" => return Ok(ReplayCliCommand::Help),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}` for `stratify`"));
            }
            positional => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument `{positional}`"));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    let path = path.ok_or_else(|| "stratify requires <invocations.ndjsonl>".to_owned())?;
    Ok(ReplayCliCommand::Stratify {
        path,
        per_stratum,
        replayable_only,
        clock_bounds,
        min_overlap,
        json,
    })
}

fn parse_pair_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut workdir: Option<PathBuf> = None;
    let mut rabs_wrap: Option<PathBuf> = None;
    let mut rabs_socket: Option<PathBuf> = None;
    let mut iterations: usize = 3;
    let mut aa_check = false;
    let mut arm_kind: Option<ComparisonArmKind> = None;
    let mut workload: Option<String> = None;
    let mut host: Option<String> = None;
    let mut json = false;
    let mut command: Vec<String> = Vec::new();
    let mut artifacts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                command = args[i + 1..].to_vec();
                break;
            }
            "--workdir" => {
                i += 1;
                workdir =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        "--workdir requires a directory path".to_owned()
                    })?));
            }
            "--rabs-wrap" => {
                i += 1;
                rabs_wrap =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        "--rabs-wrap requires a binary path".to_owned()
                    })?));
            }
            "--rabs-socket" => {
                i += 1;
                rabs_socket =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        "--rabs-socket requires a socket path".to_owned()
                    })?));
            }
            "--arm-kind" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--arm-kind requires aa|stock|incumbent".to_owned())?;
                arm_kind = Some(
                    ComparisonArmKind::parse_str(value)
                        .ok_or_else(|| format!("invalid --arm-kind `{value}`"))?,
                );
            }
            "--workload" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--workload requires a name".to_owned())?;
                workload = Some(value.clone());
            }
            "--host" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--host requires a name".to_owned())?;
                host = Some(value.clone());
            }
            "--artifact" => {
                i += 1;
                let path = args
                    .get(i)
                    .filter(|value| value.as_str() != "--")
                    .ok_or_else(|| "--artifact requires a target-relative file".to_owned())?;
                artifacts.push(PathBuf::from(path));
            }
            "--iterations" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--iterations requires an integer 1..=50".to_owned())?;
                iterations = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iterations `{value}`"))?;
                if !(1..=50).contains(&iterations) {
                    return Err("--iterations must be between 1 and 50".to_owned());
                }
            }
            "--aa-check" => aa_check = true,
            "--json" => json = true,
            "-h" | "--help" => return Ok(ReplayCliCommand::Help),
            other => return Err(format!("unknown option `{other}` for `pair`")),
        }
        i += 1;
    }
    let workdir = workdir.ok_or_else(|| "pair requires --workdir <DIR>".to_owned())?;
    if command.is_empty() {
        return Err("pair requires `-- <cmd...>`".to_owned());
    }
    Ok(ReplayCliCommand::Pair {
        workdir,
        rabs_wrap,
        rabs_socket,
        iterations,
        aa_check,
        arm_kind,
        workload,
        host,
        json,
        artifacts,
        command,
    })
}

/// Locations use the same zero-based nonempty positions as selected_indexes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorpusReadErrors {
    /// Invalid byte sequences, never repaired into command text.
    pub invalid_utf8: Vec<usize>,
    /// Rows drained without parsing after exceeding the byte limit.
    pub oversized: Vec<usize>,
}

impl CorpusReadErrors {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "invalid_utf8_indexes": self.invalid_utf8,
            "oversized_indexes": self.oversized,
            "max_line_bytes": MAX_CORPUS_LINE_BYTES,
        })
    }

    fn describe(&self, lines: &mut Vec<String>) {
        if !self.invalid_utf8.is_empty() || !self.oversized.is_empty() {
            lines.push(format!(
                "  Incomplete corpus ({} invalid UTF-8, {} oversized). Timing and loops cover surviving records only.",
                self.invalid_utf8.len(),
                self.oversized.len()
            ));
        }
    }
}

fn read_non_empty_lines(path: &Path) -> Result<(Vec<String>, CorpusReadErrors), String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    read_corpus(BufReader::new(file), MAX_CORPUS_LINE_BYTES)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn read_corpus(
    mut reader: impl BufRead,
    limit: usize,
) -> std::io::Result<(Vec<String>, CorpusReadErrors)> {
    let mut lines = Vec::new();
    let mut errors = CorpusReadErrors::default();
    let mut bytes = Vec::new();
    while let Some(row) = read_corpus_row(&mut reader, &mut bytes, limit)? {
        match row {
            CorpusRow::Oversized => errors.oversized.push(lines.len()),
            CorpusRow::InvalidUtf8 => errors.invalid_utf8.push(lines.len()),
            CorpusRow::Text(line) => {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_owned());
                }
                continue;
            }
        }
        // All downstream readers already count malformed JSON. A nonempty
        // invalid token reserves the original index without inventing fields.
        lines.push("!".to_owned());
    }
    Ok((lines, errors))
}

fn exact_percentile(durations: &[u64], percent: u64) -> Option<u64> {
    if durations.is_empty() {
        return None;
    }
    let mut sorted = durations.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as u64;
    let position = (percent * n).div_ceil(100).max(1);
    Some(sorted[usize::try_from(position - 1).unwrap_or(0)])
}

fn load_bounds(path: Option<&Path>) -> Result<ClockBounds, String> {
    let Some(path) = path else {
        return Ok(ClockBounds::default());
    };
    let contents = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    ClockBounds::parse(&contents)
}

fn load_trial(path: Option<&Path>) -> Result<Option<CaptureTrial>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let contents = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    CaptureTrial::parse(&contents)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn corpus_evidence(lines: &[&str], bounds: &ClockBounds, threshold: u32) -> StormEvidence {
    let (indexes, records): (Vec<_>, Vec<_>) = lines
        .iter()
        .enumerate()
        .filter_map(|(i, line)| Some((i, parse_session_record(line).ok()?)))
        .unzip();
    let mut evidence = storm_evidence(&records, bounds, threshold);
    evidence.members = evidence.members.iter().map(|&i| indexes[i]).collect();
    evidence
}

fn concurrency_json(evidence: &StormEvidence) -> serde_json::Value {
    serde_json::json!({
        "timing_version": 2,
        "eligible_records": evidence.eligible_records,
        "unknown_timing": evidence.unknown_timing,
        "missing_identity": evidence.missing_identity,
        "peak_overlap": evidence.peak_overlap,
        "possible_peak_overlap": evidence.possible_peak_overlap,
        "overlapping_records": evidence.overlapping_records,
        "storm_ge_2": evidence.peak_overlap >= 2,
        "storm_ge_4": evidence.peak_overlap >= 4,
        "storm_ge_15": evidence.peak_overlap >= 15,
    })
}

fn concurrency_summary(e: &StormEvidence) -> String {
    format!(
        "  concurrency: peak_overlap={}, possible_peak_overlap={}, overlapping_records={}, eligible={}, unknown_timing={}, missing_identity={}",
        e.peak_overlap,
        e.possible_peak_overlap,
        e.overlapping_records,
        e.eligible_records,
        e.unknown_timing,
        e.missing_identity
    )
}

fn contains_secret_marker(value: &serde_json::Value) -> bool {
    let check_str = |s: &str| SECRET_MARKERS.iter().any(|marker| s.contains(marker));
    if value
        .get("cwd_redacted")
        .and_then(serde_json::Value::as_str)
        .is_some_and(check_str)
    {
        return true;
    }
    for key in ["argv_redacted", "env_redacted"] {
        if let Some(items) = value.get(key).and_then(serde_json::Value::as_array)
            && items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(check_str)
        {
            return true;
        }
    }
    false
}

/// Inspect a B002 NDJSONL invocation corpus file.
///
/// # Errors
/// File open/read errors.
pub fn inspect_corpus(path: &Path, top: usize) -> Result<CorpusInspectReport, String> {
    inspect_with_bounds(path, top, &ClockBounds::default(), None, None)
}

#[allow(clippy::too_many_lines)]
fn inspect_with_bounds(
    path: &Path,
    top: usize,
    bounds: &ClockBounds,
    trial: Option<&CaptureTrial>,
    callers: Option<(PathBuf, usize)>,
) -> Result<CorpusInspectReport, String> {
    let (lines, read_errors) = read_non_empty_lines(path)?;
    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();

    let mut parsed_records = 0_usize;
    let mut malformed_lines = 0_usize;
    let mut replay_eligibility = ReplayEligibility::default();
    let mut redacted_argv_records = 0_usize;
    let mut raw_secret_marker_hits = 0_usize;
    let mut tool_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut exited_zero = 0_u64;
    let mut exited_nonzero = 0_u64;
    let mut signaled = 0_u64;
    let mut shell_statuses = BTreeMap::new();
    let mut collection_errors = 0;
    let mut deadlines = 0;
    let mut exit_codes: BTreeMap<i32, u64> = BTreeMap::new();
    let mut signals: BTreeMap<i32, u64> = BTreeMap::new();
    let mut ci_records = 0_u64;
    let mut non_ci_records = 0_u64;
    let mut earliest_unix_ms: Option<u64> = None;
    let mut latest_unix_ms: Option<u64> = None;
    let mut durations: Vec<u64> = Vec::new();
    let mut total_duration_ms = 0_u64;
    let mut per_repo: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();

    for line in &lines {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            malformed_lines += 1;
            replay_eligibility.malformed += 1;
            continue;
        };
        match crate::parse_corpus_record(&value) {
            Ok(_) => replay_eligibility.replayable += 1,
            Err(ReplaySkip::RedactedArgv | ReplaySkip::IncomparableOutcome) => {
                replay_eligibility.unreconstructable += 1;
            }
            Err(ReplaySkip::MalformedRecord { .. }) => replay_eligibility.malformed += 1,
        }
        let (Some(tool), Some(cwd), Some(outcome), Some(argv), Some(duration_ms)) = (
            value["tool"].as_str(),
            value["cwd_redacted"].as_str(),
            crate::recorded_outcome(&value),
            value["argv_redacted"].as_array(),
            value["duration_ms"].as_u64(),
        ) else {
            malformed_lines += 1;
            continue;
        };
        let is_zero = outcome.green();
        collection_errors += u64::from(outcome.collection_failed);
        deadlines += u64::from(outcome.deadline);
        match outcome.wait {
            Some(NormalizedOutcome::Exited(code_i32)) => {
                *exit_codes.entry(code_i32).or_insert(0) += 1;
                if code_i32 == 0 {
                    exited_zero += 1;
                } else {
                    exited_nonzero += 1;
                }
            }
            Some(NormalizedOutcome::Signaled(signal)) => {
                signaled += 1;
                *signals.entry(signal).or_insert(0) += 1;
            }
            None => *shell_statuses.entry(outcome.status).or_insert(0) += 1,
        }
        parsed_records += 1;
        *tool_counts.entry(tool.to_owned()).or_insert(0) += 1;
        if argv
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|part| part.contains(REDACTED))
        {
            redacted_argv_records += 1;
        }
        if contains_secret_marker(&value) {
            raw_secret_marker_hits += 1;
        }
        if value
            .get("ci_env")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            ci_records += 1;
        } else {
            non_ci_records += 1;
        }
        durations.push(duration_ms);
        total_duration_ms = total_duration_ms.saturating_add(duration_ms);
        if let Some(ts) = value
            .get("recorded_at_unix_ms")
            .and_then(serde_json::Value::as_u64)
        {
            earliest_unix_ms = Some(earliest_unix_ms.map_or(ts, |prev| prev.min(ts)));
            latest_unix_ms = Some(latest_unix_ms.map_or(ts, |prev| prev.max(ts)));
        }
        let repo_entry = per_repo.entry(cwd.to_owned()).or_insert((0, 0, 0));
        repo_entry.0 += 1;
        repo_entry.1 = repo_entry.1.saturating_add(duration_ms);
        if is_zero {
            repo_entry.2 += 1;
        }
    }

    let min_duration_ms = durations.iter().copied().min();
    let max_duration_ms = durations.iter().copied().max();
    let duration_percentiles = percentiles(&durations);
    let p99_duration_ms = exact_percentile(&durations, 99);
    let concurrency = corpus_evidence(&line_refs, bounds, 2);
    let intent_to_green = intent_to_green::reconstruct(&line_refs);
    let caller_observations = callers
        .map(|(path, count)| observations::inspect(&path, count, &line_refs))
        .transpose()?;
    let b003_audit = audit_multi_repo_corpus(&line_refs, trial);

    let mut top_repos: Vec<RepoInspectRow> = per_repo
        .into_iter()
        .map(
            |(repo, (records, repo_duration_ms, repo_exited_zero))| RepoInspectRow {
                repo,
                records,
                total_duration_ms: repo_duration_ms,
                exited_zero: repo_exited_zero,
            },
        )
        .collect();
    top_repos.sort_by(|a, b| {
        b.records
            .cmp(&a.records)
            .then_with(|| b.total_duration_ms.cmp(&a.total_duration_ms))
            .then_with(|| a.repo.cmp(&b.repo))
    });
    top_repos.truncate(top);

    Ok(CorpusInspectReport {
        path: path.display().to_string(),
        non_empty_lines: lines.len(),
        read_errors,
        parsed_records,
        malformed_lines,
        replay_eligibility,
        redacted_argv_records,
        raw_secret_marker_hits,
        tool_counts,
        exited_zero,
        exited_nonzero,
        signaled,
        shell_statuses,
        collection_errors,
        deadlines,
        exit_codes,
        signals,
        ci_records,
        non_ci_records,
        earliest_unix_ms,
        latest_unix_ms,
        min_duration_ms,
        max_duration_ms,
        total_duration_ms,
        duration_percentiles,
        p99_duration_ms,
        concurrency,
        intent_to_green,
        caller_observations,
        b003_audit,
        top_repos,
    })
}

/// The contexts a repository's records do not show.
fn uncaptured(contexts: &BTreeMap<ToolKind, usize>) -> Vec<&'static str> {
    ToolKind::ALL
        .iter()
        .filter(|tk| !contexts.contains_key(tk))
        .map(|tk| tk.as_str())
        .collect()
}

/// Serialize a [`CorpusInspectReport`] to structured JSON.
#[must_use]
pub fn inspect_to_json(report: &CorpusInspectReport) -> serde_json::Value {
    let top_repos: Vec<serde_json::Value> = report
        .top_repos
        .iter()
        .map(|row| {
            serde_json::json!({
                "repo": row.repo,
                "records": row.records,
                "total_duration_ms": row.total_duration_ms,
                "exited_zero": row.exited_zero,
            })
        })
        .collect();
    let tools_present: Vec<String> = report
        .b003_audit
        .tools_present
        .iter()
        .map(|tk| format!("{tk:?}"))
        .collect();
    let missing_tools: Vec<String> = report
        .b003_audit
        .missing_tools
        .iter()
        .map(|tk| format!("{tk:?}"))
        .collect();
    let captured = report.b003_audit.captured.as_ref().map(|captured| {
        captured
            .iter()
            .map(|(repository, contexts)| {
                let records: BTreeMap<_, _> =
                    contexts.iter().map(|(tk, n)| (tk.as_str(), n)).collect();
                let cells = serde_json::json!({
                    "records": records,
                    "missing_tools": uncaptured(contexts),
                });
                (repository.clone(), cells)
            })
            .collect::<serde_json::Map<_, _>>()
    });
    let exit_codes: serde_json::Map<String, serde_json::Value> = report
        .exit_codes
        .iter()
        .map(|(code, count)| (code.to_string(), serde_json::json!(count)))
        .collect();
    let signals: serde_json::Map<String, serde_json::Value> = report
        .signals
        .iter()
        .map(|(sig, count)| (sig.to_string(), serde_json::json!(count)))
        .collect();

    let mut output = serde_json::json!({
        "schema": INSPECT_SCHEMA,
        "path": report.path,
        "non_empty_lines": report.non_empty_lines,
        "read_errors": report.read_errors.json(),
        "parsed_records": report.parsed_records,
        "malformed_lines": report.malformed_lines,
        "replay_eligibility": {
            "replayable": report.replay_eligibility.replayable,
            "unreconstructable": report.replay_eligibility.unreconstructable,
            "malformed": report.replay_eligibility.malformed,
        },
        "redacted_argv_records": report.redacted_argv_records,
        "raw_secret_marker_hits": report.raw_secret_marker_hits,
        "tool_counts": report.tool_counts,
        "outcomes": {
            "exited_zero": report.exited_zero,
            "exited_nonzero": report.exited_nonzero,
            "signaled": report.signaled,
            "shell_statuses": report.shell_statuses,
            "collection_errors": report.collection_errors,
            "deadlines": report.deadlines,
            "exit_codes": exit_codes,
            "signals": signals,
        },
        "ci_env": {
            "ci_records": report.ci_records,
            "non_ci_records": report.non_ci_records,
        },
        "time_span_unix_ms": {
            "earliest": report.earliest_unix_ms,
            "latest": report.latest_unix_ms,
        },
        "durations_ms": {
            "min": report.min_duration_ms,
            "max": report.max_duration_ms,
            "total": report.total_duration_ms,
            "percentiles": percentiles_json(report.duration_percentiles),
            "p99_ms": report.p99_duration_ms,
        },
        "concurrency": concurrency_json(&report.concurrency),
        "intent_to_green": {
            "completed_loops": report.intent_to_green.loops.len(),
            "ambiguous_loops": report.intent_to_green.ambiguous_loops.len(),
            "overlapping_invocations": report.intent_to_green.overlapping_invocations,
            "unknown_timing_or_identity": report.intent_to_green.unknown_timing_or_identity,
            "skipped_malformed": report.intent_to_green.skipped_malformed,
            "unresolved_loops": report.intent_to_green.unresolved_loops,
            "percentiles": percentiles_json(report.intent_to_green.intent_to_green),
            "stage_breakdown": report.intent_to_green.stage_breakdown_json(),
        },
        "b003_coverage": {
            "distinct_repos": report.b003_audit.repos.len(),
            "tools_present": tools_present,
            "missing_tools": missing_tools,
            "valid_records": report.b003_audit.valid_records,
            "rejected_records": report.b003_audit.rejected_records,
            "unobserved_records": report.b003_audit.unobserved_records,
            "unbound_records": report.b003_audit.unbound_records,
            "captured": captured,
            "satisfies_two_repo_all_contexts": report.b003_audit.satisfies_b003(2),
            "unmet": report.b003_audit.unmet(2),
        },
        "top_repos": top_repos,
    });
    if let Some(observations) = &report.caller_observations {
        output["caller_observations"] = observations.clone();
    }
    output
}

/// Format a [`CorpusInspectReport`] for terminal output.
#[must_use]
pub fn format_inspect(report: &CorpusInspectReport) -> String {
    let mut lines = vec![
        format!("rabs-replay inspect: {}", report.path),
        format!(
            "  records: {} parsed, {} malformed, {} redacted-argv, {} secret-marker-hits",
            report.parsed_records,
            report.malformed_lines,
            report.redacted_argv_records,
            report.raw_secret_marker_hits
        ),
        format!(
            "  replay eligibility: {} replayable, {} unreconstructable, {} malformed",
            report.replay_eligibility.replayable,
            report.replay_eligibility.unreconstructable,
            report.replay_eligibility.malformed
        ),
        format!(
            "  outcomes: {} exited(0), {} exited(!=0), {} signaled",
            report.exited_zero, report.exited_nonzero, report.signaled
        ),
        format!(
            "  {} ambiguous statuses, {} collection errors, {} deadlines",
            report.shell_statuses.values().sum::<u64>(),
            report.collection_errors,
            report.deadlines
        ),
    ];
    report.read_errors.describe(&mut lines);
    if let Some(calls) = &report.caller_observations {
        lines.push(format!(
            "  caller observations: {}/{} matched, {} delivered, {} failed, {} refused, {} missing",
            calls["matched"],
            calls["expected"],
            calls["delivered"],
            calls["failed"],
            calls["refused"],
            calls["missing"]
        ));
    }
    if let Some(p) = &report.duration_percentiles {
        lines.push(format!(
            "  duration_ms: p50={} p90={} p95={} p99={} max={} (samples={}, total={}ms)",
            p.p50_ms,
            p.p90_ms,
            p.p95_ms,
            report.p99_duration_ms.unwrap_or(0),
            report.max_duration_ms.unwrap_or(0),
            p.samples,
            report.total_duration_ms
        ));
    }
    lines.push(concurrency_summary(&report.concurrency));
    // An entirely unsuccessful run still has unresolved work to report.
    // Percentiles only describe completed loops.
    let intent = &report.intent_to_green;
    let latency = intent
        .intent_to_green
        .as_ref()
        .map_or_else(String::new, |p| {
            format!(
                " (p50={}ms p90={}ms p95={}ms)",
                p.p50_ms, p.p90_ms, p.p95_ms
            )
        });
    lines.push(format!(
        "  intent_to_green: {} completed loops{latency}, {} ambiguous, {} unresolved, \
         overlapping invocations={}, unknown timing or identity={}",
        intent.loops.len(),
        intent.ambiguous_loops.len(),
        intent.unresolved_loops,
        intent.overlapping_invocations,
        intent.unknown_timing_or_identity
    ));
    match &intent.stage_breakdown {
        MetricGroup::Measured(b) => {
            lines.push(format!(
                "  stage_breakdown: {}/{} invocations in completed loops",
                b.measured_invocations, b.total_invocations
            ));
            for (name, p) in b.stages() {
                if let Some(p) = p {
                    lines.push(format!(
                        "    {name}: p50={}ms p90={}ms p95={}ms",
                        p.p50_ms, p.p90_ms, p.p95_ms
                    ));
                }
            }
        }
        MetricGroup::NotInstrumented { needs } => {
            lines.push(format!("  stage_breakdown: unavailable (needs {needs})"));
        }
    }
    lines.push(format!(
        "  b003 labels: {} directories, {}/{} tool contexts",
        report.b003_audit.repos.len(),
        report.b003_audit.tools_present.len(),
        ToolKind::ALL.len()
    ));
    let unmet = report.b003_audit.unmet(2);
    lines.push(if unmet.is_empty() {
        "  b003 capture: all contexts in two repositories".to_owned()
    } else {
        format!("  b003 capture: not shown ({})", unmet.join(", "))
    });
    for (repository, contexts) in report.b003_audit.captured.iter().flatten() {
        let missing = uncaptured(contexts);
        if !missing.is_empty() {
            lines.push(format!("    {repository} lacks {}", missing.join(", ")));
        }
    }
    for (tool, count) in &report.tool_counts {
        lines.push(format!("  tool {tool}: {count}"));
    }
    if !report.top_repos.is_empty() {
        lines.push("  top repos:".to_owned());
        for row in &report.top_repos {
            lines.push(format!(
                "    {} — {} records ({} green, {}ms total)",
                row.repo, row.records, row.exited_zero, row.total_duration_ms
            ));
        }
    }
    lines.join("\n")
}

/// Stratify a B002 corpus using B010 anti-recency stratified selection and emit
/// an honest B008 benchmark report shell.
///
/// # Errors
/// File open/read errors.
pub fn stratify_corpus(path: &Path, per_stratum: usize) -> Result<CorpusStratifyReport, String> {
    stratify_with_bounds(path, per_stratum, None, false, &ClockBounds::default())
}

fn stratify_with_bounds(
    path: &Path,
    per_stratum: usize,
    min_overlap: Option<u32>,
    replayable_only: bool,
    bounds: &ClockBounds,
) -> Result<CorpusStratifyReport, String> {
    let (lines, read_errors) = read_non_empty_lines(path)?;
    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let concurrency = corpus_evidence(&line_refs, bounds, min_overlap.unwrap_or(2));
    let mut excluded_unreplayable = 0;
    // Measure concurrency across the original population even if some of
    // those agents left only timing evidence and no replayable command.
    let sample = select_stratified_where(&line_refs, per_stratum, |index, record| {
        if replayable_only && crate::parse_corpus_record(record).is_err() {
            excluded_unreplayable += 1;
            return false;
        }
        min_overlap.is_none() || concurrency.members.contains(&index)
    });
    let b003_audit = audit_multi_repo_corpus(&line_refs, None);

    let mut selected_durations = Vec::with_capacity(sample.selected_indexes.len());
    for &idx in &sample.selected_indexes {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&lines[idx])
            && crate::recorded_outcome(&value)
                .and_then(|o| o.comparable())
                .is_some()
            && let Some(dur) = value.get("duration_ms").and_then(serde_json::Value::as_u64)
        {
            selected_durations.push(dur);
        }
    }
    let selected_incomparable = sample.selected_indexes.len() - selected_durations.len();
    let selected_recorded_latency = percentiles(&selected_durations);
    let mut benchmark_report = BenchmarkReport::from_session(&SessionReport::default());
    benchmark_report.baseline_latency = selected_recorded_latency;
    benchmark_report.divergence.skipped =
        sample.skipped_malformed + excluded_unreplayable + selected_incomparable;

    Ok(CorpusStratifyReport {
        path: path.display().to_string(),
        per_stratum,
        total_lines: lines.len(),
        read_errors,
        concurrency,
        min_overlap,
        replayable_only,
        excluded_unreplayable,
        selected_incomparable,
        sample,
        b003_audit,
        selected_recorded_latency,
        benchmark_report,
    })
}

/// Serialize [`CorpusStratifyReport`] to JSON.
#[must_use]
pub fn stratify_to_json(report: &CorpusStratifyReport) -> serde_json::Value {
    let coverage_json: serde_json::Value = serde_json::from_str(
        &crate::stratified_selection::coverage_to_ndjson(&report.sample),
    )
    .unwrap_or(serde_json::Value::Null);
    let benchmark_json: serde_json::Value =
        serde_json::from_str(&report.benchmark_report.to_ndjson())
            .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "schema": STRATIFY_SCHEMA,
        "path": report.path,
        "per_stratum": report.per_stratum,
        "total_lines": report.total_lines,
        "read_errors": report.read_errors.json(),
        "concurrency": concurrency_json(&report.concurrency),
        "min_overlap": report.min_overlap,
        "replayable_only": report.replayable_only,
        "excluded_unreplayable": report.excluded_unreplayable,
        "selected_incomparable": report.selected_incomparable,
        "selected_indexes": report.sample.selected_indexes,
        "strata_count": report.sample.coverage.len(),
        "selected_count": report.sample.selected_indexes.len(),
        "skipped_malformed": report.sample.skipped_malformed,
        "b003_repos": report.b003_audit.repos.len(),
        "b003_tools_present": report.b003_audit.tools_present.len(),
        "coverage": coverage_json,
        "benchmark_report": benchmark_json,
    })
}

/// Format [`CorpusStratifyReport`] for terminal output.
#[must_use]
pub fn format_stratify(report: &CorpusStratifyReport) -> String {
    let mut lines = vec![
        format!("rabs-replay stratify: {}", report.path),
        concurrency_summary(&report.concurrency),
        format!(
            "  {} lines -> {} strata -> {} selected (cap {}/stratum, {} malformed)",
            report.total_lines,
            report.sample.coverage.len(),
            report.sample.selected_indexes.len(),
            report.per_stratum,
            report.sample.skipped_malformed
        ),
    ];
    report.read_errors.describe(&mut lines);
    if report.replayable_only {
        lines.push(format!(
            "  replayable only: {} otherwise stratifiable records excluded",
            report.excluded_unreplayable
        ));
    } else if report.selected_incomparable != 0 {
        lines.push(format!(
            "  {} historical selections excluded from latency for missing or incomparable outcomes",
            report.selected_incomparable
        ));
    }
    if let Some(p) = &report.selected_recorded_latency {
        lines.push(format!(
            "  selected baseline recorded latency: p50={}ms p90={}ms p95={}ms (samples={})",
            p.p50_ms, p.p90_ms, p.p95_ms, p.samples
        ));
    }
    for stratum in report.sample.coverage.iter().take(20) {
        lines.push(format!(
            "  stratum [{} | {} | {} | tc={}]: {}/{}",
            stratum.key.tool,
            stratum.key.duration.name(),
            stratum.key.repo,
            stratum.key.toolchain.as_deref().unwrap_or("none"),
            stratum.selected,
            stratum.population
        ));
    }
    if report.sample.coverage.len() > 20 {
        lines.push(format!(
            "  ... {} additional strata omitted in text view (use --json for all)",
            report.sample.coverage.len() - 20
        ));
    }
    lines.join("\n")
}

struct ScratchDir {
    path: PathBuf,
    reclaimed: bool,
}

impl ScratchDir {
    fn create(label: &str) -> Result<Self, String> {
        let pid = std::process::id();
        let seq = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        // The child runs in --workdir. It must see the same target we
        // inspect, even when the caller supplied a relative scratch base.
        let base = std::env::var_os("RCH_TARGET_BASE")
            .filter(|value| !value.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let base = std::path::absolute(&base)
            .map_err(|e| format!("cannot resolve scratch base {}: {e}", base.display()))?;
        fs::create_dir_all(&base)
            .map_err(|e| format!("cannot create scratch base {}: {e}", base.display()))?;
        let path = base.join(format!("rabs-replay-{label}-{pid}-{nanos}-{seq}"));
        // Only take ownership of a directory we created exclusively.
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .recursive(false)
            .create(&path)
            .map_err(|e| format!("cannot create scratch dir {}: {e}", path.display()))?;
        Ok(Self {
            path,
            reclaimed: false,
        })
    }

    fn reclaim(mut self) -> bool {
        self.reclaimed = true;
        fs::remove_dir_all(&self.path).is_ok()
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if !self.reclaimed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn outcome_label(outcome: Option<NormalizedOutcome>) -> String {
    match outcome {
        Some(NormalizedOutcome::Exited(code)) => format!("exited({code})"),
        Some(NormalizedOutcome::Signaled(sig)) => format!("signaled({sig})"),
        None => "unavailable".to_owned(),
    }
}

#[derive(Debug, Clone)]
struct DaemonStatusSample {
    daemon_instance_id: String,
    probe_latency_ms: u64,
    available: bool,
    open_flights: u64,
    prepared_queued: u64,
    prepared_active: u64,
}

impl DaemonStatusSample {
    fn merge(mut self, other: Self) -> Option<Self> {
        if self.daemon_instance_id != other.daemon_instance_id {
            return None;
        }
        self.probe_latency_ms = self.probe_latency_ms.max(other.probe_latency_ms);
        self.available &= other.available;
        self.open_flights = self.open_flights.max(other.open_flights);
        self.prepared_queued = self.prepared_queued.max(other.prepared_queued);
        self.prepared_active = self.prepared_active.max(other.prepared_active);
        Some(self)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ProcChildCpuTicks {
    cutime: u64,
    cstime: u64,
}

#[derive(Debug, Clone)]
struct DaemonTelemetrySnapshot {
    daemon_instance_id: String,
    seq: u64,
    probe_latency_ms: u64,
    events_truncated: bool,
    action_outcomes: Vec<TerminalActionOutcome>,
    scheduler_wait_us: Vec<u64>,
    speculation: Option<SpeculationCounters>,
}

#[derive(Debug, Clone, Copy)]
struct SpeculationCounters {
    completed: u64,
    cancelled: u64,
}

impl SpeculationCounters {
    fn from_snapshot(value: &serde_json::Value) -> Option<Self> {
        let counters = value.get("speculation_provenance_v1")?;
        Some(Self {
            completed: counters["saved_completed"].as_u64()?,
            cancelled: counters["wasted_cancelled"].as_u64()?,
        })
    }

    fn delta(self, earlier: Self) -> Option<u64> {
        // A rise in one counter must never mask a reset of the other.
        self.completed
            .checked_sub(earlier.completed)?
            .checked_add(self.cancelled.checked_sub(earlier.cancelled)?)
    }
}

/// The counters have their own coverage. A quiet or evicted action ring
/// does not invalidate two complete samples from the same daemon.
fn arm_speculation(
    status: &DaemonStatusSample,
    before: &DaemonTelemetrySnapshot,
    after: &DaemonTelemetrySnapshot,
) -> Option<SpeculationMetrics> {
    if before.daemon_instance_id != after.daemon_instance_id
        || status.daemon_instance_id != before.daemon_instance_id
        || after.seq < before.seq
    {
        return None;
    }
    Some(SpeculationMetrics {
        daemon_socket_probed: true,
        daemon_available_all_probes: status.available,
        max_open_flights: status.open_flights,
        max_prepared_queued: status.prepared_queued,
        max_prepared_active: status.prepared_active,
        speculative_actions_observed: after.speculation?.delta(before.speculation?)?,
    })
}

fn aggregate_speculation(samples: &[Option<SpeculationMetrics>]) -> Option<SpeculationMetrics> {
    let (first, rest) = samples.split_first()?;
    let mut total = first.clone()?;
    for sample in rest {
        let sample = sample.as_ref()?;
        total.daemon_available_all_probes &= sample.daemon_available_all_probes;
        total.max_open_flights = total.max_open_flights.max(sample.max_open_flights);
        total.max_prepared_queued = total.max_prepared_queued.max(sample.max_prepared_queued);
        total.max_prepared_active = total.max_prepared_active.max(sample.max_prepared_active);
        total.speculative_actions_observed = total
            .speculative_actions_observed
            .checked_add(sample.speculative_actions_observed)?;
    }
    Some(total)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArmTelemetryStatus {
    NoSocket,
    SocketUnreachable,
    StaleCounter,
    DaemonRestartedOrReset,
    TruncatedRing,
    Observed,
}

#[derive(Debug, Clone)]
struct ArmExecutionObservation {
    observation: PathObservation,
    first_diagnostic_ms: Option<u64>,
    first_metadata_ready_ms: Option<u64>,
    spawn_overhead_ms: u64,
    daemon_probe_latency_ms: Option<u64>,
    scheduler_wait_us: Vec<u64>,
    nested_action_outcomes: Vec<TerminalActionOutcome>,
    telemetry_status: ArmTelemetryStatus,
    stream_bytes: u64,
    target_bytes: u64,
    target_files: u64,
    user_cpu_ms: Option<u64>,
    sys_cpu_ms: Option<u64>,
    peak_rss_kib: Option<u64>,
    speculation: Option<SpeculationMetrics>,
}

/// Read kernel-accumulated reaped-children CPU ticks (`cutime`, `cstime`) from
/// `/proc/self/stat` on Linux without unsafe code or external crates.
fn read_self_child_cpu_ticks() -> Option<ProcChildCpuTicks> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Fields after `)` start at field 3 (`state`). `cutime` is field 16 (index 13),
    // `cstime` is field 17 (index 14).
    let mut fields = after_comm.split_whitespace();
    let cutime = fields.nth(13)?.parse::<u64>().ok()?;
    let cstime = fields.next()?.parse::<u64>().ok()?;
    Some(ProcChildCpuTicks { cutime, cstime })
}

fn read_single_process_rss_kib(pid: u32) -> Option<(Option<u64>, Option<u64>)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut vm_hwm = None;
    let mut vm_rss = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            vm_hwm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    if vm_hwm.is_none() && vm_rss.is_none() {
        None
    } else {
        Some((vm_hwm, vm_rss))
    }
}

fn collect_descendant_pids(root_pid: u32) -> Vec<u32> {
    const MAX_TREE_PIDS: usize = 4_096;
    let mut visited = HashSet::new();
    let mut queue = vec![root_pid];
    let mut result = Vec::new();
    let mut proc_children_supported = false;
    let mut saw_root_task_dir = false;

    while let Some(pid) = queue.pop() {
        if !visited.insert(pid) || result.len() >= MAX_TREE_PIDS {
            continue;
        }
        result.push(pid);
        let task_dir = format!("/proc/{pid}/task");
        let Ok(tasks) = fs::read_dir(&task_dir) else {
            continue;
        };
        if pid == root_pid {
            saw_root_task_dir = true;
        }
        for task in tasks.flatten() {
            let children_path = task.path().join("children");
            if let Ok(text) = fs::read_to_string(&children_path) {
                proc_children_supported = true;
                for token in text.split_whitespace() {
                    if let Ok(child) = token.parse::<u32>()
                        && !visited.contains(&child)
                    {
                        queue.push(child);
                    }
                }
            }
        }
    }

    // Only scan `/proc/*/status` when `/proc/{root_pid}/task` was live yet
    // lacked `children` (kernel without CONFIG_PROC_CHILDREN). An exited child
    // (`!saw_root_task_dir`) must never trigger a full host `/proc` scan.
    if saw_root_task_dir && !proc_children_supported && result.len() == 1 {
        // Fallback when kernel lacks CONFIG_PROC_CHILDREN: build PPid adjacency from /proc.
        let mut by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        if let Ok(proc_entries) = fs::read_dir("/proc") {
            for entry in proc_entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    continue;
                };
                let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
                    continue;
                };
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("PPid:") {
                        if let Some(ppid) = rest
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            by_ppid.entry(ppid).or_default().push(pid);
                        }
                        break;
                    }
                }
            }
        }
        let mut fallback_queue = vec![root_pid];
        while let Some(pid) = fallback_queue.pop() {
            if let Some(children) = by_ppid.get(&pid) {
                for &child in children {
                    if result.len() < MAX_TREE_PIDS && visited.insert(child) {
                        result.push(child);
                        fallback_queue.push(child);
                    }
                }
            }
        }
    }

    result
}

/// Read aggregate resident memory (KiB) across `root_pid` and its live
/// descendant subprocess tree (e.g. `cargo` -> `rustc` / `lld` / `cc`).
fn read_process_tree_rss_kib(root_pid: u32) -> Option<u64> {
    let pids = collect_descendant_pids(root_pid);
    let mut sum_rss = 0_u64;
    let mut root_hwm = 0_u64;
    let mut observed = false;

    for pid in pids {
        if let Some((hwm, rss)) = read_single_process_rss_kib(pid) {
            observed = true;
            if pid == root_pid {
                root_hwm = hwm.unwrap_or(0);
            }
            sum_rss = sum_rss.saturating_add(rss.or(hwm).unwrap_or(0));
        }
    }

    observed.then(|| sum_rss.max(root_hwm))
}

#[cfg(unix)]
fn read_bounded_line(
    reader: &mut BufReader<std::os::unix::net::UnixStream>,
    limit: usize,
    deadline: Instant,
) -> Option<String> {
    let mut frame = Vec::new();
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        reader.get_ref().set_read_timeout(Some(remaining)).ok()?;
        let bytes = reader.fill_buf().ok()?;
        if bytes.is_empty() || Instant::now() >= deadline {
            return None;
        }
        let newline = bytes.iter().position(|byte| *byte == b'\n');
        let count = newline.unwrap_or(bytes.len());
        if frame.len().saturating_add(count) >= limit {
            return None;
        }
        frame.extend_from_slice(&bytes[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_some() {
            return String::from_utf8(frame).ok();
        }
    }
}

/// Both probes require the same negotiated v1 session. A partial reply
/// cannot renew the exchange budget by trickling bytes across reads.
fn probe_daemon(
    socket: &Path,
    request: &str,
    reply_limit: usize,
) -> Option<(serde_json::Value, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        const HELLO_LINE: &str = "{\"kind\":\"hello\",\"transport\":{\"minimum_compatible\":1,\"current\":1},\"application\":{\"minimum_compatible\":1,\"current\":1}}\n";
        const MAX_HELLO_BYTES: usize = 64 * 1024;

        let started = Instant::now();
        let deadline = started.checked_add(Duration::from_secs(2))?;
        let stream = UnixStream::connect(socket).ok()?;
        let mut reader = BufReader::new(stream);
        let mut exchange = |line: &str, limit| -> Option<serde_json::Value> {
            let mut pending = line.as_bytes();
            while !pending.is_empty() {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                let writer = reader.get_mut();
                writer.set_write_timeout(Some(remaining)).ok()?;
                let n = writer.write(pending).ok()?;
                if n == 0 {
                    return None;
                }
                pending = &pending[n..];
            }
            let reply = read_bounded_line(&mut reader, limit, deadline)?;
            serde_json::from_str(&reply).ok()
        };
        let hello = exchange(HELLO_LINE, MAX_HELLO_BYTES)?;
        if hello["kind"] != "hello-ok" || hello["transport"] != 1 || hello["application"] != 1 {
            return None;
        }
        let value = exchange(request, reply_limit)?;
        let probe_latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Some((value, probe_latency_ms))
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, request, reply_limit);
        None
    }
}

fn probe_daemon_status(socket: &Path) -> Option<DaemonStatusSample> {
    let (value, latency) = probe_daemon(socket, "{\"kind\":\"status\"}\n", 256 * 1024)?;
    parse_daemon_status(&value, latency)
}

fn parse_daemon_status(
    value: &serde_json::Value,
    probe_latency_ms: u64,
) -> Option<DaemonStatusSample> {
    let instance = value["replay_telemetry"]["daemon_instance_id"].as_str()?;
    if value["kind"] != "coord-status" || value["v"] != 1 || instance.is_empty() {
        return None;
    }
    // Explicit null means no prepared-job service is mounted. A missing
    // field or failed capacity query cannot establish an empty queue.
    let (prepared_queued, prepared_active) = match value.get("prepared_jobs")? {
        serde_json::Value::Null => (0, 0),
        jobs if jobs["available"] == true => (jobs["queued"].as_u64()?, jobs["active"].as_u64()?),
        _ => return None,
    };
    Some(DaemonStatusSample {
        daemon_instance_id: instance.to_owned(),
        probe_latency_ms,
        available: value["available"].as_bool()?,
        open_flights: value["open_flights"].as_u64()?,
        prepared_queued,
        prepared_active,
    })
}

/// Probe `rabsd`'s read-only `"replay-telemetry"` frame to obtain real monotonic
/// scheduler-wait intervals and terminal-only action dispositions since `since_seq`
/// without advancing the daemon's monotonic telemetry sequence counter.
fn probe_daemon_replay_telemetry(socket: &Path, since_seq: u64) -> Option<DaemonTelemetrySnapshot> {
    let req = format!("{{\"kind\":\"replay-telemetry\",\"since_seq\":{since_seq}}}\n");
    let (value, latency) = probe_daemon(socket, &req, 4 * 1024 * 1024)?;
    parse_telemetry_window(&value, since_seq, latency)
}

/// Both rings draw from the same sequence. Dropping even one unfamiliar
/// action can inflate the served fraction, so accept only complete deltas.
fn parse_telemetry_window(
    value: &serde_json::Value,
    since_seq: u64,
    probe_latency_ms: u64,
) -> Option<DaemonTelemetrySnapshot> {
    let daemon_instance_id = value["daemon_instance_id"].as_str()?;
    if value["kind"] != "replay-telemetry"
        || value["v"] != 1
        || value["since_seq"].as_u64()? != since_seq
        || daemon_instance_id.is_empty()
    {
        return None;
    }
    let seq = value["seq"].as_u64()?;
    let events_truncated = value["events_truncated"].as_bool()?;
    let actions = value["action_events"].as_array()?;
    let waits = value["scheduler_wait_events"].as_array()?;
    // The first probe uses u64::MAX for a cursor-only read. A reset can
    // also return a smaller sequence. Both must have an empty delta.
    let mut seen = HashSet::new();
    for event in actions.iter().chain(waits) {
        let id = event["seq"].as_u64()?;
        if id <= since_seq || id > seq || !seen.insert(id) {
            return None;
        }
    }
    if !events_truncated && seen.len() as u64 != seq.saturating_sub(since_seq) {
        return None;
    }
    let mut action_outcomes = Vec::with_capacity(actions.len());
    for item in actions {
        let disposition = TerminalActionDisposition::parse_str(item["disposition"].as_str()?)?;
        let compiler_skip_authorized = item["compiler_skip_authorized"].as_bool()?;
        let materialization_failed = item["materialization_failed"].as_bool()?;
        if compiler_skip_authorized != (disposition == TerminalActionDisposition::Served)
            || (compiler_skip_authorized && materialization_failed)
        {
            return None;
        }
        action_outcomes.push(TerminalActionOutcome {
            action_class: parse_action_class_token(item["action_class"].as_str()?)?,
            disposition,
            preliminary_hit: item["preliminary_hit"].as_bool()?,
            materialization_failed,
            compiler_skip_authorized,
            publication_committed: item["publication_committed"].as_bool()?,
            scheduler_wait_us: match item.get("scheduler_wait_us")? {
                serde_json::Value::Null => None,
                wait => Some(wait.as_u64()?),
            },
        });
    }
    let scheduler_wait_us = waits
        .iter()
        .map(|event| event["wait_us"].as_u64())
        .collect::<Option<Vec<_>>>()?;
    Some(DaemonTelemetrySnapshot {
        daemon_instance_id: daemon_instance_id.to_owned(),
        seq,
        probe_latency_ms,
        events_truncated,
        action_outcomes,
        scheduler_wait_us,
        speculation: SpeculationCounters::from_snapshot(value),
    })
}

fn collect_rmeta_paths(root: &Path) -> HashSet<PathBuf> {
    let mut found = HashSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rmeta") {
                found.insert(path);
            }
        }
    }
    found
}

fn has_new_rmeta_file(root: &Path, preexisting: &HashSet<PathBuf>) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file()
                && path.extension().and_then(|e| e.to_str()) == Some("rmeta")
                && !preexisting.contains(&path)
            {
                return true;
            }
        }
    }
    false
}

/// Walk an isolated target directory without following symlinks, returning
/// `(regular_files, total_bytes, has_new_rmeta, earliest_new_rmeta_mtime)`.
fn scan_target_directory(
    root: &Path,
    preexisting_rmeta: &HashSet<PathBuf>,
) -> (u64, u64, bool, Option<SystemTime>) {
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut has_new_rmeta = false;
    let mut earliest_rmeta: Option<SystemTime> = None;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
                if path.extension().and_then(|e| e.to_str()) == Some("rmeta")
                    && !preexisting_rmeta.contains(&path)
                {
                    has_new_rmeta = true;
                    if let Ok(modified) = meta.modified() {
                        earliest_rmeta =
                            Some(earliest_rmeta.map_or(modified, |prev| prev.min(modified)));
                    }
                }
            }
        }
    }
    (files, bytes, has_new_rmeta, earliest_rmeta)
}

#[derive(Default)]
enum EscapeState {
    #[default]
    Text,
    Escape,
    Csi,
}

/// Retain only incomplete UTF-8, ANSI state and a short visible suffix.
/// A match is provisional until the whole line has proved valid UTF-8.
#[derive(Default)]
struct DiagnosticLine {
    input: Vec<u8>,
    visible: String,
    escape: EscapeState,
    continued: bool,
    matched: bool,
    invalid: bool,
}

impl DiagnosticLine {
    fn push(&mut self, bytes: &[u8]) {
        if self.invalid {
            return;
        }
        self.input.extend_from_slice(bytes);
        let text = match std::str::from_utf8(&self.input) {
            Ok(text) => text,
            Err(error) if error.error_len().is_none() => {
                // A code point straddles two pipe reads.
                std::str::from_utf8(&self.input[..error.valid_up_to()])
                    .expect("validated UTF-8 prefix")
            }
            Err(_) => {
                self.invalid = true;
                self.input.clear();
                return;
            }
        };
        if !self.matched {
            if matches!(self.escape, EscapeState::Text) && !text.contains('\x1b') {
                self.visible.push_str(text);
            } else {
                for ch in text.chars() {
                    match self.escape {
                        EscapeState::Csi => {
                            if ('@'..='~').contains(&ch) {
                                self.escape = EscapeState::Text;
                            }
                            continue;
                        }
                        EscapeState::Escape if ch == '[' => {
                            self.escape = EscapeState::Csi;
                            continue;
                        }
                        EscapeState::Escape => self.visible.push('\x1b'),
                        EscapeState::Text => {}
                    }
                    self.escape = if ch == '\x1b' {
                        EscapeState::Escape
                    } else {
                        self.visible.push(ch);
                        EscapeState::Text
                    };
                }
            }
            if !self.continued {
                let spaces = self.visible.len() - self.visible.trim_start().len();
                self.visible.drain(..spaces);
            }
            self.matched = visible_diagnostic(&self.visible, !self.continued);
            // Longer than any diagnostic marker, including Cargo JSON.
            let drop = self
                .visible
                .floor_char_boundary(self.visible.len().saturating_sub(32));
            if drop > 0 {
                self.visible.drain(..drop);
                self.continued = true;
            }
        }
        self.input.drain(..text.len());
    }

    fn finish(&mut self) -> bool {
        let detected = self.matched && !self.invalid && self.input.is_empty();
        self.input.clear();
        self.visible.clear();
        self.escape = EscapeState::Text;
        self.continued = false;
        self.matched = false;
        self.invalid = false;
        detected
    }
}

fn visible_diagnostic(text: &str, at_start: bool) -> bool {
    if !text.contains([':', '[']) {
        return false;
    }
    if text.contains("\"reason\":\"compiler-message\"")
        || text.contains("\"reason\": \"compiler-message\"")
    {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    (at_start
        && (lower.starts_with("error:")
            || lower.starts_with("error[")
            || lower.starts_with("warning:")
            || lower.starts_with("warning[")
            || lower.starts_with("fatal error:")))
        || lower.contains(": error:")
        || lower.contains(": error[")
        || lower.contains(": warning:")
        || lower.contains(": warning[")
        || lower.contains(": fatal error:")
}

fn observe_pipe(
    pipe: impl std::io::Read,
    started: Instant,
) -> std::io::Result<(crate::StreamSummary, Option<u64>)> {
    let mut line = DiagnosticLine::default();
    let mut first = None;
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let summary = crate::read_replay_stream(pipe, |chunk| {
        if first.is_some() {
            return;
        }
        for part in chunk.split_inclusive(|&byte| byte == b'\n') {
            line.push(part);
            if part.ends_with(b"\n") && line.finish() {
                first = Some(elapsed());
                break;
            }
        }
    })?;
    if first.is_none() && line.finish() {
        first = Some(elapsed());
    }
    Ok((summary, first))
}

fn infer_tool_label(command: &[String]) -> String {
    let bin = command
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("unknown");
    if bin == "cargo" {
        let mut idx = 1;
        while let Some(arg) = command.get(idx) {
            if arg.starts_with('+') {
                idx += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "-C" | "--config" | "--color" | "--manifest-path" | "-Z"
            ) {
                idx += 2;
                continue;
            }
            if arg.starts_with('-') {
                idx += 1;
                continue;
            }
            return format!("cargo {arg}");
        }
    }
    bin.to_owned()
}

/// Keep intermediate objects (including .rmeta files) in the same private
/// tree that the watcher, artifact checks and storage accounting inspect.
fn pair_command(command: &[String], target_dir: &Path) -> Result<Command, String> {
    let mut cmd = Command::new(&command[0]);
    cmd.env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_INCREMENTAL", "0");

    let args = &command[1..];
    let direct_cargo = Path::new(&command[0])
        .file_name()
        .is_some_and(|name| name == "cargo" || name == "cargo.exe");
    if !direct_cargo {
        // A launcher may start Cargo itself. Its argv is opaque to us.
        cmd.args(args)
            .env("CARGO_BUILD_TARGET_DIR", target_dir)
            .env("CARGO_BUILD_BUILD_DIR", target_dir);
        return Ok(cmd);
    }

    // Keep CARGO_TARGET_DIR as the sole per-arm placement variable seen
    // by rustc. An extra variable would defeat RABS_REUSE_CARGO_TARGET_DIR.
    cmd.env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR");

    // Arguments after -- belong to the test harness, rustc or the program.
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let (cargo_args, tail) = args.split_at(end);
    let mut explicit_config = false;
    for arg in cargo_args {
        let option = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        match option {
            "--target-dir" | "--build-dir" => {
                return Err(format!(
                    "remove {option} so pair can isolate each arm's Cargo directories"
                ));
            }
            "--config" => explicit_config = true,
            _ => {}
        }
    }
    // A command-line config (including a file) outranks the environment.
    // Use the last setting when the caller supplied one. Otherwise place
    // it before the subcommand so plugins don't receive an extra argument.
    let insert = if explicit_config {
        cargo_args.len()
    } else {
        usize::from(cargo_args.first().is_some_and(|arg| arg.starts_with('+')))
    };
    let path = target_dir
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
        .ok_or("cannot encode pair target as a Cargo configuration path")?;
    // For control-free UTF-8 paths, JSON and TOML basic strings share
    // the same escaping of quotes and backslashes.
    let quoted = serde_json::to_string(path).map_err(|error| error.to_string())?;
    cmd.args(&cargo_args[..insert])
        .arg(format!("--config=build.build-dir={quoted}"))
        .args(&cargo_args[insert..])
        .args(tail);
    Ok(cmd)
}

fn run_one_arm(
    path_name: &str,
    workdir: &Path,
    command: &[String],
    target_dir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
) -> Result<ArmExecutionObservation, String> {
    let mut cmd = pair_command(command, target_dir)?;
    let preexisting_rmeta = collect_rmeta_paths(target_dir);
    let initial_daemon_status = rabs_socket.and_then(probe_daemon_status);
    let before_telemetry =
        rabs_socket.and_then(|sock| probe_daemon_replay_telemetry(sock, u64::MAX));
    let cpu_before = read_self_child_cpu_ticks();

    cmd.current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Cargo treats an empty override as an explicit request to disable a
    // wrapper configured in .cargo/config.toml. Removing the variable alone
    // can silently benchmark the configured wrapper on the stock arm.
    cmd.env("RUSTC_WRAPPER", rabs_wrap.unwrap_or(Path::new("")))
        .env("RUSTC_WORKSPACE_WRAPPER", "");
    if let Some(socket) = rabs_socket {
        cmd.env("RABS_SOCKET_PATH", socket);
    } else if rabs_wrap.is_none() {
        cmd.env_remove("RABS_SOCKET_PATH");
    }

    let started = Instant::now();
    let started_wall = SystemTime::now();
    let mut child = cmd
        .spawn()
        .map_err(|error| format!("could not run {path_name} arm `{}`: {error}", command[0]))?;
    let spawn_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let child_pid = child.id();

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("missing stdout pipe for {path_name} arm"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("missing stderr pipe for {path_name} arm"))?;

    let done = AtomicBool::new(false);
    let stop_lock = Mutex::new(false);
    let stop_cv = Condvar::new();

    let (stdout_res, stderr_res, status_res, duration_ms, watcher_out) =
        std::thread::scope(|scope| {
            let out_handle = scope.spawn(move || observe_pipe(stdout_pipe, started));
            let err_handle = scope.spawn(move || observe_pipe(stderr_pipe, started));

            let done_ref = &done;
            let stop_lock_ref = &stop_lock;
            let stop_cv_ref = &stop_cv;
            let preexisting_ref = &preexisting_rmeta;
            let watcher_handle = scope.spawn(move || {
                let mut peak_rss: Option<u64> = None;
                let mut first_meta_ms: Option<u64> = None;
                let mut daemon_sample = initial_daemon_status;
                let mut ticks = 0_u64;

                while !done_ref.load(Ordering::Acquire) {
                    if let Some(sample) = read_process_tree_rss_kib(child_pid) {
                        peak_rss = Some(peak_rss.map_or(sample, |prev| prev.max(sample)));
                    }
                    if first_meta_ms.is_none() && has_new_rmeta_file(target_dir, preexisting_ref) {
                        first_meta_ms =
                            Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                    ticks = ticks.saturating_add(1);
                    if ticks.is_multiple_of(5)
                        && let Some(socket) = rabs_socket
                    {
                        // Missing samples cannot be repaired by a later
                        // successful poll, even if the socket comes back.
                        daemon_sample = daemon_sample
                            .and_then(|sample| sample.merge(probe_daemon_status(socket)?));
                    }

                    let guard = stop_lock_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *guard {
                        break;
                    }
                    let _ = stop_cv_ref.wait_timeout(guard, Duration::from_millis(5));
                }

                (peak_rss, first_meta_ms, daemon_sample)
            });

            // Block directly on child exit with zero polling jitter in `duration_ms`.
            let wait_status = child.wait();
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

            done.store(true, Ordering::Release);
            if let Ok(mut guard) = stop_lock.lock() {
                *guard = true;
            }
            stop_cv.notify_all();

            let out = out_handle
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
            let err = err_handle
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("stderr reader panicked")));
            let watched = watcher_handle.join().unwrap_or_default();
            (out, err, wait_status, elapsed_ms, watched)
        });

    let status = status_res.map_err(|error| {
        format!(
            "failed waiting on {path_name} arm `{}`: {error}",
            command[0]
        )
    })?;
    let (peak_rss_kib, watched_first_meta_ms, daemon_status) = watcher_out;
    let (stdout, stdout_first_diag) =
        stdout_res.map_err(|error| format!("failed reading {path_name} stdout: {error}"))?;
    let (stderr, stderr_first_diag) =
        stderr_res.map_err(|error| format!("failed reading {path_name} stderr: {error}"))?;
    let first_diagnostic_ms = match (stderr_first_diag, stdout_first_diag) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let cpu_after = read_self_child_cpu_ticks();
    // Standard Linux USER_HZ is 100 ticks/sec (10ms per tick).
    let (user_cpu_ms, sys_cpu_ms) = match (cpu_before, cpu_after) {
        (Some(before), Some(after)) => (
            Some(
                after
                    .cutime
                    .saturating_sub(before.cutime)
                    .saturating_mul(10),
            ),
            Some(
                after
                    .cstime
                    .saturating_sub(before.cstime)
                    .saturating_mul(10),
            ),
        ),
        _ => (None, None),
    };

    let (target_files, target_bytes, has_new_rmeta, earliest_rmeta) =
        scan_target_directory(target_dir, &preexisting_rmeta);
    let first_metadata_ready_ms = if let Some(ms) = watched_first_meta_ms {
        Some(ms.min(duration_ms))
    } else if has_new_rmeta {
        // If a fast build finished before the watcher ticked, use mtime only
        // when it is not backdated prior to `started_wall`; otherwise bound at
        // `duration_ms` rather than fabricating a 0ms reading.
        let fallback = earliest_rmeta
            .and_then(|mtime| mtime.duration_since(started_wall).ok())
            .map_or(duration_ms, |d| {
                u64::try_from(d.as_millis())
                    .unwrap_or(u64::MAX)
                    .min(duration_ms)
            });
        Some(fallback)
    } else {
        None
    };

    let after_telemetry = match (rabs_socket, &before_telemetry) {
        (Some(sock), Some(before)) => probe_daemon_replay_telemetry(sock, before.seq),
        (Some(sock), None) => probe_daemon_replay_telemetry(sock, u64::MAX),
        (None, _) => None,
    };

    let speculation = daemon_status.as_ref().and_then(|sample| {
        arm_speculation(
            sample,
            before_telemetry.as_ref()?,
            after_telemetry.as_ref()?,
        )
    });
    let mut daemon_probe_latency_ms = daemon_status.map(|sample| sample.probe_latency_ms);
    if let Some(ref b) = before_telemetry {
        daemon_probe_latency_ms = Some(
            daemon_probe_latency_ms.map_or(b.probe_latency_ms, |prev| prev.max(b.probe_latency_ms)),
        );
    }
    if let Some(ref a) = after_telemetry {
        daemon_probe_latency_ms = Some(
            daemon_probe_latency_ms.map_or(a.probe_latency_ms, |prev| prev.max(a.probe_latency_ms)),
        );
    }

    let (telemetry_status, scheduler_wait_us, nested_action_outcomes) =
        match (rabs_socket, &before_telemetry, after_telemetry) {
            (None, _, _) => (ArmTelemetryStatus::NoSocket, Vec::new(), Vec::new()),
            (Some(_), None, _) | (Some(_), _, None) => (
                ArmTelemetryStatus::SocketUnreachable,
                Vec::new(),
                Vec::new(),
            ),
            (Some(_), Some(before), Some(after)) => {
                if before.daemon_instance_id != after.daemon_instance_id || after.seq < before.seq {
                    (
                        ArmTelemetryStatus::DaemonRestartedOrReset,
                        Vec::new(),
                        Vec::new(),
                    )
                } else if after.seq == before.seq {
                    (ArmTelemetryStatus::StaleCounter, Vec::new(), Vec::new())
                } else if after.events_truncated {
                    (ArmTelemetryStatus::TruncatedRing, Vec::new(), Vec::new())
                } else {
                    // Collect ONLY real monotonic action-lane scheduler wait events
                    // emitted by `Limit::with_wait_observer` inside the delta window.
                    (
                        ArmTelemetryStatus::Observed,
                        after.scheduler_wait_us,
                        after.action_outcomes,
                    )
                }
            }
        };

    let stream_bytes = stdout.bytes.saturating_add(stderr.bytes);

    #[cfg(unix)]
    let outcome = {
        use std::os::unix::process::ExitStatusExt;
        status.code().map_or_else(
            || NormalizedOutcome::Signaled(status.signal().unwrap_or(0)),
            NormalizedOutcome::Exited,
        )
    };
    #[cfg(not(unix))]
    let outcome = NormalizedOutcome::Exited(status.code().unwrap_or(-1));

    Ok(ArmExecutionObservation {
        observation: PathObservation {
            path_name: path_name.to_owned(),
            // We spawned this process. A daemon-wide window can include
            // other clients and cannot prove that this command was skipped.
            availability: Availability::Executed,
            outcome: Some(outcome),
            stdout_digest: stdout.digest,
            stderr_digest: stderr.digest,
            duration_ms,
        },
        first_diagnostic_ms,
        first_metadata_ready_ms,
        spawn_overhead_ms: spawn_ms,
        daemon_probe_latency_ms,
        scheduler_wait_us,
        nested_action_outcomes,
        telemetry_status,
        stream_bytes,
        target_bytes,
        target_files,
        user_cpu_ms,
        sys_cpu_ms,
        peak_rss_kib,
        speculation,
    })
}

/// Open a regular output beneath an arm's private target. Reject symlinks at
/// every level, including a target directory replaced by the build command.
fn artifact_reader(root: &Path, relative: &Path) -> std::io::Result<BufReader<File>> {
    use std::io::{Error, ErrorKind};
    let mut path = root.to_path_buf();
    for component in relative.components() {
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "expected a plain target directory",
            ));
        }
        path.push(component);
    }
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "expected a regular artifact file",
        ));
    }
    File::open(path).map(BufReader::new)
}

fn verify_artifact(stock: &Path, candidate: &Path, artifact: &Path) -> Result<u64, String> {
    let mut left = artifact_reader(stock, artifact).map_err(|error| format!("stock: {error}"))?;
    let mut right =
        artifact_reader(candidate, artifact).map_err(|error| format!("candidate: {error}"))?;
    let mut offset = 0_u64;
    loop {
        let a = left.fill_buf().map_err(|error| format!("stock: {error}"))?;
        let b = right
            .fill_buf()
            .map_err(|error| format!("candidate: {error}"))?;
        if a.is_empty() && b.is_empty() {
            return Ok(offset);
        }
        let count = a.len().min(b.len());
        if count == 0 {
            return Err(format!(
                "stock and candidate lengths differ at byte {offset}"
            ));
        }
        if let Some(i) = a[..count].iter().zip(&b[..count]).position(|(x, y)| x != y) {
            return Err(format!(
                "stock and candidate differ at byte {}",
                offset + i as u64
            ));
        }
        left.consume(count);
        right.consume(count);
        offset += count as u64;
    }
}

fn spread_pct(durations: &[u64]) -> u64 {
    let (Some(min), Some(max)) = (
        durations.iter().copied().min(),
        durations.iter().copied().max(),
    ) else {
        return 0;
    };
    max.saturating_sub(min).saturating_mul(100) / min.max(1)
}

/// Run interleaved paired stock-vs-candidate (or A/A) iterations with isolated
/// per-iteration target directories and parity/noise-floor verification.
///
/// # Errors
/// Invalid arguments, scratch directory creation failures, or a command that cannot run.
pub fn run_pair_benchmark(
    workdir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
    iterations: usize,
    aa_check: bool,
    command: &[String],
) -> Result<PairBenchmarkReport, String> {
    run_pair_with_options(
        workdir,
        rabs_wrap,
        rabs_socket,
        iterations,
        aa_check,
        None,
        None,
        command,
        &[],
    )
}

/// Run interleaved paired iterations with declared target-relative artifact parity
/// verification and optional explicit arm-kind / `(workload, host)` cohort metadata (`bd-qyobv`).
///
/// # Errors
/// Invalid arguments, scratch directory creation failures, artifact parity mismatch,
/// or a command that cannot execute.
#[allow(clippy::too_many_arguments)]
pub fn run_pair_with_options(
    workdir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
    iterations: usize,
    aa_check: bool,
    arm_kind: Option<ComparisonArmKind>,
    cohort: Option<WorkloadHostCohort>,
    command: &[String],
    artifacts: &[PathBuf],
) -> Result<PairBenchmarkReport, String> {
    run_pair_with_artifacts(
        workdir,
        rabs_wrap,
        rabs_socket,
        iterations,
        aa_check,
        arm_kind,
        cohort,
        command,
        artifacts,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_pair_with_artifacts(
    workdir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
    iterations: usize,
    aa_check: bool,
    arm_kind_override: Option<ComparisonArmKind>,
    cohort: Option<WorkloadHostCohort>,
    command: &[String],
    artifacts: &[PathBuf],
) -> Result<PairBenchmarkReport, String> {
    for artifact in artifacts {
        if artifact.as_os_str().is_empty()
            || !artifact
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
        {
            return Err(format!(
                "expected a target-relative artifact file: {}",
                artifact.display()
            ));
        }
    }
    if !workdir.is_dir() {
        return Err(format!("workdir does not exist: {}", workdir.display()));
    }
    if command.is_empty() {
        return Err("command must not be empty".to_owned());
    }
    if !(1..=50).contains(&iterations) {
        return Err("iterations must be between 1 and 50".to_owned());
    }
    // The configuration that drives execution also labels the samples.
    // Cargo interprets an empty wrapper as an explicit request for stock.
    let effective_arm_kind = match arm_kind_override {
        Some(ComparisonArmKind::AaSelfNoiseFloor) => ComparisonArmKind::AaSelfNoiseFloor,
        Some(_) if aa_check => return Err("--aa-check conflicts with --arm-kind".to_owned()),
        Some(kind) => kind,
        None if aa_check => ComparisonArmKind::AaSelfNoiseFloor,
        None if rabs_wrap.is_some() => ComparisonArmKind::StockBaseline,
        None if rabs_socket.is_some() => {
            return Err("--rabs-socket requires --rabs-wrap".to_owned());
        }
        None => ComparisonArmKind::AaSelfNoiseFloor,
    };
    let effective_aa = effective_arm_kind.is_self_comparison_not_win();
    let (cand_wrap, socket_path) = if effective_aa {
        (None, None)
    } else {
        let wrapper = rabs_wrap
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or("candidate comparison requires a nonempty --rabs-wrap")?;
        // The probes run here and the measured process runs in --workdir.
        // Resolve once, without requiring the daemon to be reachable.
        let socket = rabs_socket
            .map(|path| {
                if path.as_os_str().is_empty() {
                    return Err("--rabs-socket requires a nonempty path".to_owned());
                }
                std::path::absolute(path)
                    .map_err(|e| format!("cannot resolve socket {}: {e}", path.display()))
            })
            .transpose()?;
        (Some(wrapper), socket)
    };
    let cand_socket = socket_path.as_deref();
    let cand_name = if effective_aa {
        "stock-aa"
    } else {
        "rabs-candidate"
    };
    let command_joined = command.join(" ");

    let mut session = SessionReport::default();
    let mut rows = Vec::with_capacity(iterations);
    let mut baseline_durations = Vec::with_capacity(iterations);
    let mut candidate_durations = Vec::with_capacity(iterations);
    let mut paired_durations = Vec::with_capacity(iterations);
    let mut first_diag_samples = Vec::with_capacity(iterations);
    let mut first_meta_samples = Vec::with_capacity(iterations);
    let mut spawn_overhead_samples = Vec::with_capacity(iterations);
    let mut daemon_probe_samples = Vec::with_capacity(iterations);
    let mut scheduler_wait_us_samples: Vec<u64> = Vec::new();
    let mut scheduler_wait_ms_samples: Vec<u64> = Vec::new();
    let mut nested_action_outcomes: Vec<TerminalActionOutcome> = Vec::new();
    let mut saw_stale_counter = false;
    let mut saw_daemon_reset = false;
    let mut saw_truncated_ring = false;
    let mut saw_socket_unreachable = false;
    let mut saw_no_socket = false;
    let mut baseline_stream_bytes = 0_u64;
    let mut candidate_stream_bytes = 0_u64;
    let mut baseline_artifact_bytes = 0_u64;
    let mut candidate_artifact_bytes = 0_u64;
    let mut candidate_artifact_files = 0_u64;
    let mut candidate_peak_target_bytes = 0_u64;
    let mut verified_artifact_checks = 0_usize;
    let mut verified_artifact_bytes = 0_u64;
    let mut baseline_user_cpu_ms = 0_u64;
    let mut baseline_sys_cpu_ms = 0_u64;
    let mut candidate_user_cpu_ms = 0_u64;
    let mut candidate_sys_cpu_ms = 0_u64;
    let mut baseline_peak_rss_kib: Option<u64> = None;
    let mut candidate_peak_rss_kib: Option<u64> = None;
    let mut cpu_instrumented = true;
    let mut speculation_samples = Vec::with_capacity(iterations);
    let mut scratch_dirs_reclaimed = 0_usize;

    for idx in 0..iterations {
        let base_scratch = ScratchDir::create("stock")?;
        let cand_scratch = ScratchDir::create("cand")?;
        let stock_first = idx.is_multiple_of(2);
        let (base_arm, cand_arm) = if stock_first {
            let base = run_one_arm("stock", workdir, command, &base_scratch.path, None, None)?;
            let cand = run_one_arm(
                cand_name,
                workdir,
                command,
                &cand_scratch.path,
                cand_wrap,
                cand_socket,
            )?;
            (base, cand)
        } else {
            let cand = run_one_arm(
                cand_name,
                workdir,
                command,
                &cand_scratch.path,
                cand_wrap,
                cand_socket,
            )?;
            let base = run_one_arm("stock", workdir, command, &base_scratch.path, None, None)?;
            (base, cand)
        };
        for artifact in artifacts {
            let checked = verify_artifact(&base_scratch.path, &cand_scratch.path, artifact)
                .map_err(|error| {
                    format!(
                        "iteration {} artifact {}: {error}",
                        idx + 1,
                        artifact.display()
                    )
                })?;
            verified_artifact_checks += 1;
            verified_artifact_bytes = verified_artifact_bytes.saturating_add(checked);
        }
        if base_scratch.reclaim() {
            scratch_dirs_reclaimed += 1;
        }
        if cand_scratch.reclaim() {
            scratch_dirs_reclaimed += 1;
        }

        if let Some(ms) = cand_arm.first_diagnostic_ms {
            first_diag_samples.push(ms);
        }
        if let Some(ms) = cand_arm.first_metadata_ready_ms {
            first_meta_samples.push(ms);
        }
        spawn_overhead_samples.push(cand_arm.spawn_overhead_ms);
        if let Some(ms) = cand_arm.daemon_probe_latency_ms {
            daemon_probe_samples.push(ms);
        }
        match cand_arm.telemetry_status {
            ArmTelemetryStatus::Observed => {
                for &wait_us in &cand_arm.scheduler_wait_us {
                    scheduler_wait_us_samples.push(wait_us);
                    scheduler_wait_ms_samples.push(wait_us / 1_000);
                }
                nested_action_outcomes.extend(cand_arm.nested_action_outcomes);
            }
            ArmTelemetryStatus::NoSocket => saw_no_socket = true,
            ArmTelemetryStatus::SocketUnreachable => saw_socket_unreachable = true,
            ArmTelemetryStatus::StaleCounter => saw_stale_counter = true,
            ArmTelemetryStatus::DaemonRestartedOrReset => saw_daemon_reset = true,
            ArmTelemetryStatus::TruncatedRing => saw_truncated_ring = true,
        }
        baseline_stream_bytes = baseline_stream_bytes.saturating_add(base_arm.stream_bytes);
        candidate_stream_bytes = candidate_stream_bytes.saturating_add(cand_arm.stream_bytes);
        baseline_artifact_bytes = baseline_artifact_bytes.saturating_add(base_arm.target_bytes);
        candidate_artifact_bytes = candidate_artifact_bytes.saturating_add(cand_arm.target_bytes);
        candidate_artifact_files = candidate_artifact_files.saturating_add(cand_arm.target_files);
        candidate_peak_target_bytes = candidate_peak_target_bytes.max(cand_arm.target_bytes);

        match (
            base_arm.user_cpu_ms,
            base_arm.sys_cpu_ms,
            cand_arm.user_cpu_ms,
            cand_arm.sys_cpu_ms,
        ) {
            (Some(bu), Some(bs), Some(cu), Some(cs)) => {
                baseline_user_cpu_ms = baseline_user_cpu_ms.saturating_add(bu);
                baseline_sys_cpu_ms = baseline_sys_cpu_ms.saturating_add(bs);
                candidate_user_cpu_ms = candidate_user_cpu_ms.saturating_add(cu);
                candidate_sys_cpu_ms = candidate_sys_cpu_ms.saturating_add(cs);
            }
            _ => cpu_instrumented = false,
        }
        if let Some(rss) = base_arm.peak_rss_kib {
            baseline_peak_rss_kib = Some(baseline_peak_rss_kib.map_or(rss, |prev| prev.max(rss)));
        }
        if let Some(rss) = cand_arm.peak_rss_kib {
            candidate_peak_rss_kib = Some(candidate_peak_rss_kib.map_or(rss, |prev| prev.max(rss)));
        }
        speculation_samples.push(cand_arm.speculation);

        let base_obs = base_arm.observation;
        let cand_obs = cand_arm.observation;
        let invocation = ReplayCommand {
            input: crate::ReplayInput::Literal {
                program: command[0].clone(),
                args: command[1..].to_vec(),
            },
            cwd: workdir.display().to_string(),
            recorded_outcome: base_obs.outcome.unwrap_or(NormalizedOutcome::Exited(-1)),
            recorded_duration_ms: base_obs.duration_ms,
        };
        let diff = compare(&invocation, &base_obs, &cand_obs);
        let diverged = diff.diverged();
        baseline_durations.push(base_obs.duration_ms);
        candidate_durations.push(cand_obs.duration_ms);
        paired_durations.push((base_obs.duration_ms, cand_obs.duration_ms));
        rows.push(PairIterationRow {
            iteration: idx + 1,
            order: if stock_first {
                "stock-first"
            } else {
                "candidate-first"
            },
            baseline_duration_ms: base_obs.duration_ms,
            candidate_duration_ms: cand_obs.duration_ms,
            diverged,
            baseline_outcome: outcome_label(base_obs.outcome),
            candidate_outcome: outcome_label(cand_obs.outcome),
        });
        session.rows.push(diff);
    }

    let baseline_executed_ms: u64 = baseline_durations.iter().copied().sum();
    let candidate_executed_ms: u64 = candidate_durations.iter().copied().sum();
    let net_saved_ms = i64::try_from(baseline_executed_ms).unwrap_or(i64::MAX)
        - i64::try_from(candidate_executed_ms).unwrap_or(i64::MAX);
    let candidate_executed_invocations = session
        .rows
        .iter()
        .filter(|row| row.candidate_availability == Availability::Executed)
        .count();

    let iter_u64 = u64::try_from(iterations).unwrap_or(1).max(1);
    let baseline_mean_target_bytes = baseline_artifact_bytes / iter_u64;
    let candidate_mean_target_bytes = candidate_artifact_bytes / iter_u64;
    let mean_delta_bytes = i64::try_from(candidate_mean_target_bytes).unwrap_or(i64::MAX)
        - i64::try_from(baseline_mean_target_bytes).unwrap_or(i64::MAX);
    let growth_permille = if mean_delta_bytes > 0 {
        let positive_delta = u64::try_from(mean_delta_bytes).unwrap_or(0);
        let denom = baseline_mean_target_bytes.max(1);
        u32::try_from(positive_delta.saturating_mul(1_000) / denom).unwrap_or(u32::MAX)
    } else {
        0
    };

    let missing_telemetry_reason = if saw_daemon_reset {
        "rabsd daemon instance restarted or telemetry counter reset mid-arm"
    } else if saw_truncated_ring {
        "rabsd replay-telemetry event ring truncated before post-arm collection"
    } else if saw_stale_counter {
        "rabsd replay-telemetry counter did not advance during candidate arm (stale-counter control)"
    } else if saw_socket_unreachable {
        "rabsd replay-telemetry response missing or invalid for the requested window"
    } else if saw_no_socket {
        "no live rabsd Unix socket (--rabs-socket) provided for scheduler/disposition correlation"
    } else {
        "no scheduler enqueue-to-admit events observed on live rabsd socket"
    };

    let telemetry_clean = !saw_daemon_reset
        && !saw_truncated_ring
        && !saw_stale_counter
        && !saw_socket_unreachable
        && !saw_no_socket;
    let queue_delay_group = if telemetry_clean {
        percentiles(&scheduler_wait_ms_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: missing_telemetry_reason,
            },
            MetricGroup::Measured,
        )
    } else {
        MetricGroup::NotInstrumented {
            needs: missing_telemetry_reason,
        }
    };
    let scheduler_wait_us_group = if telemetry_clean {
        percentiles(&scheduler_wait_us_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: missing_telemetry_reason,
            },
            MetricGroup::Measured,
        )
    } else {
        MetricGroup::NotInstrumented {
            needs: missing_telemetry_reason,
        }
    };
    let nested_disposition_group = if telemetry_clean && !nested_action_outcomes.is_empty() {
        MetricGroup::Measured(terminal_served_telemetry_from_outcomes(
            &nested_action_outcomes,
        ))
    } else {
        MetricGroup::NotInstrumented {
            needs: missing_telemetry_reason,
        }
    };

    let telemetry = BenchmarkTelemetry {
        first_diagnostic_latency: percentiles(&first_diag_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: "no compiler diagnostics observed on candidate stdout/stderr",
            },
            MetricGroup::Measured,
        ),
        first_metadata_ready_latency: percentiles(&first_meta_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: "no new .rmeta metadata files emitted in candidate target dir",
            },
            MetricGroup::Measured,
        ),
        tool_seconds: MetricGroup::Measured(ToolSecondsMetrics {
            tool: infer_tool_label(command),
            baseline_executed_ms,
            candidate_executed_ms,
            net_saved_ms,
            invocations_observed: iterations.saturating_mul(2),
            candidate_executed_invocations,
        }),
        queue_delay: queue_delay_group,
        scheduler_wait_us: scheduler_wait_us_group,
        spawn_overhead: percentiles(&spawn_overhead_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: "no candidate subprocess spawns recorded",
            },
            MetricGroup::Measured,
        ),
        daemon_probe_latency: percentiles(&daemon_probe_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: "no live rabsd Unix socket probe RTT observed",
            },
            MetricGroup::Measured,
        ),
        nested_action_disposition: nested_disposition_group,
        transfer: MetricGroup::Measured(TransferMetrics {
            baseline_stream_bytes,
            candidate_stream_bytes,
            baseline_artifact_bytes,
            candidate_artifact_bytes,
            candidate_artifact_files,
            verified_artifact_checks,
            verified_artifact_bytes,
        }),
        cpu_memory: if cpu_instrumented {
            MetricGroup::Measured(CpuMemoryMetrics {
                baseline_user_cpu_ms,
                baseline_sys_cpu_ms,
                candidate_user_cpu_ms,
                candidate_sys_cpu_ms,
                baseline_peak_rss_kib,
                candidate_peak_rss_kib,
            })
        } else {
            MetricGroup::NotInstrumented {
                needs: "Linux /proc child-tree CPU accounting (unsupported platform)",
            }
        },
        storage_growth: MetricGroup::Measured(StorageGrowthMetrics {
            baseline_mean_target_bytes,
            candidate_mean_target_bytes,
            candidate_peak_target_bytes,
            mean_delta_bytes,
            growth_permille,
            scratch_dirs_reclaimed,
        }),
        speculation: aggregate_speculation(&speculation_samples).map_or(
            MetricGroup::NotInstrumented {
                needs: "complete status samples and monotonic speculation_provenance_v1 counters from the same rabsd instance per candidate arm",
            },
            MetricGroup::Measured,
        ),
    };

    let b008 = BenchmarkReport::from_session_with_telemetry(&session, telemetry);
    let instrumented_groups = b008.instrumented_group_count();
    let baseline_spread_pct = spread_pct(&baseline_durations);
    let candidate_spread_pct = spread_pct(&candidate_durations);
    let noise_floor_invalidated =
        iterations >= 2 && (baseline_spread_pct > 30 || candidate_spread_pct > 30);
    let pair_ratio_summary = PairRatioSummary::compute(effective_arm_kind, &paired_durations);

    let (median_delta_ms, speedup_permille) =
        match (&b008.baseline_latency, &b008.candidate_latency) {
            (Some(base), Some(cand)) => {
                let delta = i64::try_from(cand.p50_ms).unwrap_or(i64::MAX)
                    - i64::try_from(base.p50_ms).unwrap_or(i64::MAX);
                let speedup =
                    (cand.p50_ms > 0).then(|| base.p50_ms.saturating_mul(1_000) / cand.p50_ms);
                (delta, speedup)
            }
            _ => (0, None),
        };

    Ok(PairBenchmarkReport {
        workdir: workdir.display().to_string(),
        command: command_joined,
        aa_mode: effective_aa,
        arm_kind: effective_arm_kind,
        self_comparison_not_win: effective_arm_kind.is_self_comparison_not_win(),
        cohort,
        rabs_wrap: cand_wrap.map(|p| p.display().to_string()),
        rabs_socket: cand_socket.map(|p| p.display().to_string()),
        iterations: rows,
        baseline_latency: b008.baseline_latency,
        candidate_latency: b008.candidate_latency,
        baseline_spread_pct,
        candidate_spread_pct,
        noise_floor_invalidated,
        median_delta_ms,
        speedup_permille,
        pair_ratio_summary,
        divergences: session.divergences(),
        verified_artifacts: artifacts.to_vec(),
        instrumented_groups,
        b008_report_ndjson: b008.to_ndjson(),
    })
}

/// Serialize [`PairBenchmarkReport`] to JSON.
#[must_use]
pub fn pair_to_json(report: &PairBenchmarkReport) -> serde_json::Value {
    let iterations: Vec<serde_json::Value> = report
        .iterations
        .iter()
        .map(|row| {
            serde_json::json!({
                "iteration": row.iteration,
                "order": row.order,
                "baseline_duration_ms": row.baseline_duration_ms,
                "candidate_duration_ms": row.candidate_duration_ms,
                "diverged": row.diverged,
                "baseline_outcome": row.baseline_outcome,
                "candidate_outcome": row.candidate_outcome,
            })
        })
        .collect();
    let b008: serde_json::Value =
        serde_json::from_str(&report.b008_report_ndjson).unwrap_or(serde_json::Value::Null);
    let mut json = serde_json::json!({
        "schema": PAIR_SCHEMA,
        "workdir": report.workdir,
        "command": report.command,
        "aa_mode": report.aa_mode,
        "arm_kind": report.arm_kind.as_str(),
        "self_comparison_not_win": report.self_comparison_not_win,
        "cohort": report.cohort.as_ref().map(|c| serde_json::json!({
            "workload": c.workload,
            "host": c.host,
        })),
        "rabs_wrap": report.rabs_wrap,
        "rabs_socket": report.rabs_socket,
        "iterations": iterations,
        "baseline_latency": percentiles_json(report.baseline_latency),
        "candidate_latency": percentiles_json(report.candidate_latency),
        "baseline_spread_pct": report.baseline_spread_pct,
        "candidate_spread_pct": report.candidate_spread_pct,
        "noise_floor_invalidated": report.noise_floor_invalidated,
        "median_delta_ms": report.median_delta_ms,
        "speedup_permille": report.speedup_permille,
        "pair_ratio_summary": {
            "pair_count": report.pair_ratio_summary.pair_count,
            "arm_kind": report.pair_ratio_summary.arm_kind.as_str(),
            "self_comparison_not_win": report.pair_ratio_summary.self_comparison_not_win,
            "ratio_of_per_arm_p50_permille": report.pair_ratio_summary.ratio_of_per_arm_p50_permille,
            "ratio_of_per_arm_p90_permille": report.pair_ratio_summary.ratio_of_per_arm_p90_permille,
            "p50_of_per_pair_ratios_permille": report.pair_ratio_summary.p50_of_per_pair_ratios_permille,
            "p90_of_per_pair_ratios_permille": report.pair_ratio_summary.p90_of_per_pair_ratios_permille,
            "p95_of_per_pair_ratios_permille": report.pair_ratio_summary.p95_of_per_pair_ratios_permille,
            "undefined_ratio_pairs": report.pair_ratio_summary.undefined_ratio_pairs,
        },
        "divergences": report.divergences,
        "instrumented_groups": report.instrumented_groups,
        "b008_report": b008,
    });
    if !report.verified_artifacts.is_empty() {
        json["verified_artifacts"] = serde_json::json!(report.verified_artifacts);
    }
    json
}

/// Format [`PairBenchmarkReport`] for terminal output.
#[must_use]
pub fn format_pair(report: &PairBenchmarkReport) -> String {
    let comparison = match report.arm_kind {
        ComparisonArmKind::AaSelfNoiseFloor => "A/A stock noise check",
        ComparisonArmKind::StockBaseline => "stock vs rabs-candidate",
        ComparisonArmKind::LiveIncumbentRch => "caller-supplied RCH incumbent vs rabs-candidate",
    };
    let mut lines = vec![
        format!(
            "rabs-replay pair ({comparison}) `{}` in {}",
            report.command, report.workdir
        ),
        format!(
            "  iterations: {}, divergences: {}, spread: baseline={}% candidate={}%{}",
            report.iterations.len(),
            report.divergences,
            report.baseline_spread_pct,
            report.candidate_spread_pct,
            if report.noise_floor_invalidated {
                " [NOISE FLOOR INVALIDATED >30%]"
            } else {
                ""
            }
        ),
    ];
    if let (Some(base), Some(cand)) = (&report.baseline_latency, &report.candidate_latency) {
        let ratio = report.speedup_permille.map_or_else(
            || "n/a".to_owned(),
            |pm| format!("{}.{:02}x", pm / 1_000, (pm % 1_000) / 10),
        );
        lines.push(format!(
            "  p50: baseline={}ms candidate={}ms delta={:+}ms baseline/candidate={ratio}",
            base.p50_ms, cand.p50_ms, report.median_delta_ms
        ));
    }
    if report.rabs_socket.is_some() {
        let metrics = serde_json::from_str::<serde_json::Value>(&report.b008_report_ndjson)
            .unwrap_or(serde_json::Value::Null);
        let count = metrics["speculation"]["speculative_actions_observed"].as_u64();
        lines.push(match count {
            Some(n) => format!(
                "  daemon-wide speculation during candidate runs (completed or cancelled) = {n}"
            ),
            None => "  daemon-wide speculation unavailable (incomplete status or counter evidence)"
                .into(),
        });
    }
    for artifact in &report.verified_artifacts {
        lines.push(format!("  verified artifact: {}", artifact.display()));
    }
    for row in &report.iterations {
        let order = match (report.arm_kind, row.order) {
            (ComparisonArmKind::LiveIncumbentRch, "stock-first") => "incumbent-first",
            (_, order) => order,
        };
        lines.push(format!(
            "  iter {} ({}): base={}ms [{}] cand={}ms [{}] diverged={}",
            row.iteration,
            order,
            row.baseline_duration_ms,
            row.baseline_outcome,
            row.candidate_duration_ms,
            row.candidate_outcome,
            row.diverged
        ));
    }
    lines.join("\n")
}

/// Execute `rabs-replay` from CLI arguments (excluding argv[0]), returning
/// stdout text on success or an error message on failure.
///
/// # Errors
/// Argument errors, I/O errors, or invalid workdir/command errors.
pub fn run_from_args(args: &[String]) -> Result<String, String> {
    match parse_args(args)? {
        ReplayCliCommand::Help => Ok(usage().to_owned()),
        ReplayCliCommand::Observe { command } => observations::observe(&command),
        ReplayCliCommand::Inspect {
            path,
            json,
            top,
            clock_bounds,
            capture_trial,
            callers,
        } => {
            let report = inspect_with_bounds(
                &path,
                top,
                &load_bounds(clock_bounds.as_deref())?,
                load_trial(capture_trial.as_deref())?.as_ref(),
                callers,
            )?;
            if json {
                serde_json::to_string_pretty(&inspect_to_json(&report))
                    .map_err(|e| format!("json encode failed: {e}"))
            } else {
                Ok(format_inspect(&report))
            }
        }
        ReplayCliCommand::Stratify {
            path,
            per_stratum,
            min_overlap,
            replayable_only,
            clock_bounds,
            json,
        } => {
            let report = stratify_with_bounds(
                &path,
                per_stratum,
                min_overlap,
                replayable_only,
                &load_bounds(clock_bounds.as_deref())?,
            )?;
            if json {
                serde_json::to_string_pretty(&stratify_to_json(&report))
                    .map_err(|e| format!("json encode failed: {e}"))
            } else {
                Ok(format_stratify(&report))
            }
        }
        ReplayCliCommand::Pair {
            workdir,
            rabs_wrap,
            rabs_socket,
            iterations,
            aa_check,
            arm_kind,
            workload,
            host,
            json,
            artifacts,
            command,
        } => {
            let cohort = match (workload, host) {
                (Some(w), Some(h)) => Some(WorkloadHostCohort {
                    workload: w,
                    host: h,
                }),
                (Some(w), None) => Some(WorkloadHostCohort {
                    workload: w,
                    host: "local".to_owned(),
                }),
                (None, Some(h)) => Some(WorkloadHostCohort {
                    workload: workdir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("workspace")
                        .to_owned(),
                    host: h,
                }),
                (None, None) => None,
            };
            let report = run_pair_with_artifacts(
                &workdir,
                rabs_wrap.as_deref(),
                rabs_socket.as_deref(),
                iterations,
                aa_check,
                arm_kind,
                cohort,
                &command,
                &artifacts,
            )?;
            if json {
                serde_json::to_string_pretty(&pair_to_json(&report))
                    .map_err(|e| format!("json encode failed: {e}"))
            } else {
                Ok(format_pair(&report))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_reader_preserves_framing_and_rejects_bad_rows_once() {
        let input = " \r\n\u{2003}\nαβ\r\n12345\n1234567890\n{}\n雪".as_bytes();
        for size in 1..=input.len() {
            let (lines, errors) = read_corpus(BufReader::with_capacity(size, input), 4).unwrap();
            assert_eq!(lines, ["αβ", "!", "!", "{}", "雪"]);
            assert_eq!(errors.oversized, [1, 2]);
            assert!(errors.invalid_utf8.is_empty());
        }
        let (lines, errors) = read_corpus(&b"\xff\n\n\xfe\r\n\xe2\x82"[..], 4).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(errors.invalid_utf8, [0, 1, 2]);
        assert!(
            lines
                .iter()
                .all(|s| serde_json::from_str::<serde_json::Value>(s).is_err())
        );
        for empty in ["", "\r\n\t \n"] {
            let (lines, errors) = read_corpus(empty.as_bytes(), 4).unwrap();
            assert!(lines.is_empty());
            assert_eq!(errors, CorpusReadErrors::default());
        }
    }

    #[test]
    fn corpus_reader_corruption_alone_disqualifies_complete_coverage() {
        let (corpus, trial) = crate::stratified_selection::tests::captured_corpus();
        let inspect = |input: &[u8]| {
            let (lines, errors) = read_corpus(input, MAX_CORPUS_LINE_BYTES).unwrap();
            let refs: Vec<_> = lines.iter().map(String::as_str).collect();
            (audit_multi_repo_corpus(&refs, Some(&trial)), errors)
        };
        let intact = corpus.join("\n");
        let (control, errors) = inspect(intact.as_bytes());
        assert!(control.satisfies_b003(2));
        assert_eq!(errors, CorpusReadErrors::default());
        let damaged = [intact.as_bytes(), b"\n\xff"].concat();
        let (partial, errors) = inspect(&damaged);
        assert_eq!(errors.invalid_utf8, [corpus.len()]);
        assert_eq!(partial.repos, control.repos);
        assert_eq!(partial.tools_present, control.tools_present);
        assert_eq!(partial.malformed_lines, 1);
        assert_eq!(partial.captured, control.captured);
        assert_eq!(partial.unmet(2), ["rejected_records"]);
    }

    #[test]
    fn corpus_reader_retries_interrupts_and_propagates_read_errors() {
        use std::io::{self, ErrorKind, Read};

        struct InterruptedReader {
            remaining: &'static [u8],
            interrupt_at: usize,
            error: Option<ErrorKind>,
        }
        impl Read for InterruptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.remaining.len() == self.interrupt_at
                    && let Some(kind) = self.error.take()
                {
                    return Err(kind.into());
                }
                self.remaining.read(buf)
            }
        }
        // Interrupt both the first read and the drain of an oversized row.
        for interrupt_at in [12, 8, 5, 2, 0] {
            let reader = |kind| {
                let source = InterruptedReader {
                    remaining: b"{}\nabcdef\n[]",
                    interrupt_at,
                    error: Some(kind),
                };
                BufReader::with_capacity(1, source)
            };
            let (rows, errors) = read_corpus(reader(ErrorKind::Interrupted), 2).unwrap();
            assert_eq!(rows, ["{}", "!", "[]"]);
            assert_eq!(errors.oversized, [1]);
            let err = read_corpus(reader(ErrorKind::PermissionDenied), 2).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }
    }

    fn timing(agent: u64, start: u64, end: u64) -> serde_json::Value {
        serde_json::json!({
            "version": 2, "clock_domain": 1, "session": 1, "agent": agent,
            "ingress_unix_ms": start, "completion_unix_ms": end,
            "start_ns": start * 1_000_000, "end_ns": end * 1_000_000,
            "elapsed_ns": (end - start) * 1_000_000,
        })
    }

    fn write_sample_corpus(dir: &Path) -> PathBuf {
        let path = dir.join("invocations.ndjsonl");
        let lines = [
            serde_json::json!({
                "schema": "rabs.invocation-record",
                "schema_version": 1,
                "tool": "CargoWholeCommand",
                "argv_correlation": 100_u64,
                "argv_redacted": ["cargo check --workspace"],
                "env_correlation": 1_u64,
                "env_redacted": ["RUSTUP_TOOLCHAIN=nightly-2026-08-31"],
                "cwd_redacted": "/work/repo_a",
                "outcome_kind": "exited",
                "outcome_value": 101,
                "duration_ms": 5_000_u64,
                "recorded_at_unix_ms": 6_000_u64,
                "timing": timing(1, 1000, 6000),
                "ci_env": false,
            })
            .to_string(),
            serde_json::json!({
                "schema": "rabs.invocation-record",
                "schema_version": 1,
                "tool": "CargoWholeCommand",
                "argv_correlation": 101_u64,
                "argv_redacted": ["cargo check --workspace"],
                "env_correlation": 1_u64,
                "env_redacted": ["RUSTUP_TOOLCHAIN=nightly-2026-08-31"],
                "cwd_redacted": "/work/repo_a",
                "outcome_kind": "exited",
                "outcome_value": 0,
                "duration_ms": 2_000_u64,
                "recorded_at_unix_ms": 5_000_u64,
                "timing": timing(2, 3000, 5000),
                "ci_env": false,
            })
            .to_string(),
            serde_json::json!({
                "schema": "rabs.invocation-record",
                "schema_version": 1,
                "tool": "Nextest",
                "argv_correlation": 102_u64,
                "argv_redacted": [format!("cargo nextest run --token={REDACTED}")],
                "env_correlation": 2_u64,
                "env_redacted": [],
                "cwd_redacted": "/work/repo_b",
                "outcome_kind": "signaled",
                "outcome_value": 9,
                "duration_ms": 15_000_u64,
                "recorded_at_unix_ms": 19_000_u64,
                "timing": timing(3, 4000, 19000),
                "ci_env": true,
            })
            .to_string(),
            "not valid json".to_owned(),
        ];
        fs::write(&path, lines.join("\n")).unwrap();
        path
    }

    #[test]
    fn inspect_and_stratify_compute_exact_counts_overlap_and_malformed_lines() {
        let scratch = ScratchDir::create("cli-test").unwrap();
        let corpus = write_sample_corpus(&scratch.path);

        let inspected = inspect_corpus(&corpus, 5).unwrap();
        assert_eq!(inspected.non_empty_lines, 4);
        assert_eq!(inspected.parsed_records, 3);
        assert_eq!(inspected.malformed_lines, 1);
        assert_eq!(inspected.redacted_argv_records, 1);
        assert_eq!(inspected.raw_secret_marker_hits, 0);
        assert_eq!(inspected.exited_zero, 1);
        assert_eq!(inspected.exited_nonzero, 1);
        assert_eq!(inspected.signaled, 0);
        assert_eq!(inspected.shell_statuses.get(&137), Some(&1));
        assert_eq!(inspected.ci_records, 1);
        assert_eq!(inspected.non_ci_records, 2);
        // Records overlap: [1000,6000), [3000,5000), [4000,19000) -> peak 3!
        assert_eq!(inspected.concurrency.peak_overlap, 3);
        assert_eq!(inspected.concurrency.overlapping_records, 3);
        assert_eq!(inspected.intent_to_green.loops.len(), 1);
        // The green second agent cannot resolve the first agent's failure.
        assert_eq!(inspected.intent_to_green.unresolved_loops, 2);
        assert_eq!(inspected.intent_to_green.loops[0].invocations, 1);
        assert_eq!(inspected.top_repos[0].repo, "/work/repo_a");
        assert_eq!(inspected.top_repos[0].records, 2);
        let json = inspect_to_json(&inspected);
        assert_eq!(json["schema"], INSPECT_SCHEMA);
        assert_eq!(json["concurrency"]["peak_overlap"], 3);

        let stratified = stratify_corpus(&corpus, 2).unwrap();
        assert_eq!(stratified.total_lines, 4);
        assert_eq!(stratified.sample.skipped_malformed, 1);
        assert_eq!(stratified.sample.selected_indexes, [0, 1, 2]);
        assert_eq!(stratified.excluded_unreplayable, 0);
        assert_eq!(stratified.selected_incomparable, 1);
        assert_eq!(stratified.selected_recorded_latency.unwrap().samples, 2);
        assert_eq!(stratified.benchmark_report.divergence.skipped, 2);
        let strat_json = stratify_to_json(&stratified);
        assert_eq!(json["concurrency"], strat_json["concurrency"]);
        assert_eq!(strat_json["schema"], STRATIFY_SCHEMA);
        assert!(
            strat_json["benchmark_report"]["first_diagnostic_latency"]["not_instrumented"]
                .is_string()
        );

        // Regression: unknown outcome_kind must not pollute tool/redaction/secret counts.
        let dirty_path = scratch.path.join("dirty.ndjsonl");
        let dirty_line = serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": 1,
            "tool": "BogusTool",
            "argv_redacted": [format!("cmd ghp_secret {REDACTED}")],
            "cwd_redacted": "/work/dirty",
            "outcome_kind": "unknown-kind",
            "outcome_value": 1,
            "duration_ms": 100_u64,
            "recorded_at_unix_ms": 1_000_u64,
            "ci_env": false,
        })
        .to_string();
        fs::write(&dirty_path, dirty_line).unwrap();
        let dirty = inspect_corpus(&dirty_path, 5).unwrap();
        assert_eq!(dirty.parsed_records, 0);
        assert_eq!(dirty.malformed_lines, 1);
        assert!(dirty.tool_counts.is_empty());
        assert_eq!(dirty.redacted_argv_records, 0);
        assert_eq!(dirty.raw_secret_marker_hits, 0);
        assert_eq!(spread_pct(&[0, 5]), 500);
        assert_eq!(spread_pct(&[0, 0]), 0);
    }

    #[test]
    fn pair_command_keeps_cargo_intermediates_in_the_measured_target() {
        let scratch = ScratchDir::create("pair-layout").unwrap();
        let target = scratch.path.join("private arm's output");
        let cargo = PathBuf::from(env!("CARGO"));
        // Where rch wraps the toolchain, this is `cargo-rch-real`. A benchmark
        // command says `cargo`, and pair_command goes by the name.
        #[cfg(unix)]
        let cargo = {
            let link = scratch.path.join("cargo");
            std::os::unix::fs::symlink(cargo, &link).unwrap();
            link
        };
        let mut command = vec![
            cargo.to_str().unwrap().to_owned(),
            "metadata".into(),
            "--no-deps".into(),
            "--offline".into(),
            "--locked".into(),
            "--format-version=1".into(),
        ];
        for explicit in [false, true] {
            if explicit {
                command.extend([
                    "--config".to_owned(),
                    "build.build-dir=\"shared\"".to_owned(),
                    "--config=build.target-dir=\"also-shared\"".to_owned(),
                ]);
            }
            let mut arm = pair_command(&command, &target).unwrap();
            for name in ["CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR"] {
                assert!(
                    arm.get_envs()
                        .any(|(key, value)| key == name && value.is_none())
                );
            }
            let output = arm
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            for key in ["target_directory", "build_directory"] {
                assert_eq!(
                    metadata[key],
                    target.to_str().unwrap(),
                    "{key}, explicit={explicit}"
                );
            }
        }
    }

    #[test]
    fn pair_command_preserves_harness_options_and_opaque_launchers() {
        let plugin = ["cargo", "+nightly", "example", "run"].map(String::from);
        let cmd = pair_command(&plugin, Path::new("/private/arm")).unwrap();
        assert!(cmd.get_args().eq([
            "+nightly",
            "--config=build.build-dir=\"/private/arm\"",
            "example",
            "run"
        ]));
        let tail = [
            "--",
            "--target-dir",
            "literal",
            "--build-dir=literal",
            "--config",
        ];
        for program in ["cargo", "cargo.exe", "launcher"] {
            let mut args = vec![program, "+nightly", "test", "--config=net.offline=true"];
            args.extend(tail);
            let command: Vec<_> = args.iter().map(|arg| (*arg).to_owned()).collect();
            let cmd = pair_command(&command, Path::new("/private/arm")).unwrap();
            if program != "launcher" {
                args.insert(4, "--config=build.build-dir=\"/private/arm\"");
            }
            assert!(
                cmd.get_args()
                    .eq(args[1..].iter().map(std::ffi::OsStr::new))
            );
        }
    }

    #[test]
    fn pair_benchmark_runs_interleaved_aa_with_zero_divergences() {
        let scratch = ScratchDir::create("pair-test").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&scratch.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "scratch target is visible to other users");
        }
        let report = run_pair_benchmark(
            &scratch.path,
            None,
            None,
            2,
            true,
            &[
                "sh".to_owned(),
                "-c".to_owned(),
                "printf parity-ok".to_owned(),
            ],
        )
        .unwrap();
        assert!(report.aa_mode);
        assert_eq!(report.iterations.len(), 2);
        assert_eq!(report.iterations[0].order, "stock-first");
        assert_eq!(report.iterations[1].order, "candidate-first");
        assert_eq!(report.divergences, 0);
        // Trivial socketless command emits no diagnostics, no .rmeta, and has no
        // --rabs-socket: B008 honesty requires those 4 groups (incl. queue_delay,
        // never fabricated from spawn+probe!) to remain NotInstrumented (8/12 on Linux).
        #[cfg(target_os = "linux")]
        assert_eq!(
            report.instrumented_groups, 8,
            "expected 8/12 measured groups for a non-diagnostic, non-rmeta, socketless A/A command"
        );
        assert!(report.self_comparison_not_win);
        let json = pair_to_json(&report);
        assert_eq!(json["schema"], PAIR_SCHEMA);
        assert_eq!(json["divergences"], 0);
        assert_eq!(json["self_comparison_not_win"], true);
        assert!(format_pair(&report).contains("divergences: 0"));
        let b008 = &json["b008_report"];
        #[cfg(target_os = "linux")]
        for key in [
            "tool_seconds",
            "spawn_overhead",
            "transfer",
            "cpu_memory",
            "storage_growth",
        ] {
            assert!(
                b008[key].get("not_instrumented").is_none(),
                "group `{key}` must be measured on Linux, got: {}",
                b008[key]
            );
        }
        for key in [
            "first_diagnostic_latency",
            "first_metadata_ready_latency",
            "queue_delay",
            "scheduler_wait_us",
            "daemon_probe_latency",
            "nested_action_disposition",
            "speculation",
        ] {
            assert!(
                b008[key]["not_instrumented"].is_string(),
                "group `{key}` without live daemon telemetry must report not_instrumented, got: {}",
                b008[key]
            );
        }
        assert_eq!(b008["denominators"]["paired_rows"], 2);
        assert_eq!(b008["denominators"]["nested_eligible_actions"], 0);
        assert!(
            b008["missing_groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["group"] == "queue_delay")
        );
        assert_eq!(b008["tool_seconds"]["tool"], "sh");
        assert_eq!(b008["tool_seconds"]["invocations_observed"], 4);
        assert_eq!(b008["transfer"]["baseline_stream_bytes"], 18);
        assert_eq!(b008["transfer"]["candidate_stream_bytes"], 18);
        assert_eq!(b008["storage_growth"]["scratch_dirs_reclaimed"], 4);
    }

    #[test]
    fn pair_benchmark_instruments_diagnostics_metadata_artifacts_and_daemon_probe() {
        let scratch = ScratchDir::create("pair-full-telemetry").unwrap();
        let script = "printf '   Compiling thiserror v2.0.0\\n' >&2; \
                      printf '\\033[1;33mwarning\\033[0m: sample diagnostic\\n' >&2; \
                      mkdir -p \"$CARGO_TARGET_DIR/debug/deps\"; \
                      printf 'fake-rmeta-bytes' > \"$CARGO_TARGET_DIR/debug/deps/libdemo.rmeta\"; \
                      printf 'artifact-payload-0123456789' > \"$CARGO_TARGET_DIR/debug/demo.bin\"";
        let report = run_pair_with_artifacts(
            &scratch.path,
            None,
            None,
            2,
            true,
            None,
            None,
            &["sh".to_owned(), "-c".to_owned(), script.to_owned()],
            &[PathBuf::from("debug/demo.bin")],
        )
        .unwrap();
        assert_eq!(report.divergences, 0);
        #[cfg(target_os = "linux")]
        assert_eq!(
            report.instrumented_groups, 10,
            "diagnostics + .rmeta without live daemon socket must yield 10/12 measured groups on Linux (queue_delay and speculation stay NotInstrumented)"
        );
        let json = pair_to_json(&report);
        let b008 = &json["b008_report"];
        assert_eq!(b008["first_diagnostic_latency"]["samples"], 2);
        assert_eq!(b008["first_metadata_ready_latency"]["samples"], 2);
        assert_eq!(b008["spawn_overhead"]["samples"], 2);
        assert!(b008["queue_delay"]["not_instrumented"].is_string());
        assert!(b008["nested_action_disposition"]["not_instrumented"].is_string());
        assert_eq!(b008["transfer"]["verified_artifact_checks"], 2);
        assert_eq!(b008["transfer"]["verified_artifact_bytes"], 54);
        assert!(
            b008["transfer"]["candidate_artifact_bytes"]
                .as_u64()
                .unwrap()
                >= 86
        );
        assert_eq!(b008["transfer"]["candidate_artifact_files"], 4);
        assert_eq!(b008["storage_growth"]["growth_permille"], 0);
        assert!(b008["speculation"]["not_instrumented"].is_string());
    }

    #[test]
    fn speculation_counts_only_terminal_work_inside_each_candidate_window() {
        use serde_json::json;
        let status = |id: &str, open, queued, active, available| {
            parse_daemon_status(
                &json!({
                    "v":1, "kind":"coord-status", "available":available, "open_flights":open,
                    "replay_telemetry":{"daemon_instance_id":id},
                    "prepared_jobs":{"available":true, "queued":queued, "active":active}
                }),
                1,
            )
            .unwrap()
        };
        let snapshot = |id: &str, seq: u64, completed: u64, cancelled: u64| {
            parse_telemetry_window(
                &json!({
                    "kind":"replay-telemetry", "v":1, "daemon_instance_id":id,
                    "since_seq":seq, "seq":seq, "events_truncated":false,
                    "scheduler_wait_events":[], "action_events":[],
                    "speculation_provenance_v1":{
                        "saved_completed":completed, "wasted_cancelled":cancelled,
                        "admissions_refused":1000
                    }
                }),
                seq,
                2,
            )
            .unwrap()
        };
        let initial = status("one", 4, 1, 2, true);
        assert!(
            initial
                .clone()
                .merge(status("two", 1, 2, 1, true))
                .is_none()
        );
        let peak = initial.merge(status("one", 1, 4, 3, true)).unwrap();
        let before = snapshot("one", 10, 41, 5);
        let after = snapshot("one", 20, 43, 6);
        let first = arm_speculation(&peak, &before, &after).unwrap();
        assert_eq!(first.speculative_actions_observed, 3);
        assert_eq!(first.max_open_flights, 4);
        assert_eq!(first.max_prepared_queued, 4);
        let second = arm_speculation(
            &status("one", 2, 0, 7, false),
            &snapshot("one", 25, 100, 8),
            &snapshot("one", 26, 100, 10),
        );
        let total = aggregate_speculation(&[Some(first.clone()), second]).unwrap();
        assert_eq!(total.speculative_actions_observed, 5);
        assert_eq!(total.max_prepared_active, 7);
        assert_eq!(total.max_open_flights, 4);
        assert!(!total.daemon_available_all_probes);
        assert!(aggregate_speculation(&[None, Some(first.clone())]).is_none());
        assert!(aggregate_speculation(&[Some(first), None]).is_none());

        for invalid in [
            snapshot("two", 20, 43, 6),
            snapshot("one", 9, 43, 6),
            snapshot("one", 20, 40, 100),
            snapshot("one", 20, 100, 4),
            snapshot("one", 20, u64::MAX, u64::MAX),
            DaemonTelemetrySnapshot {
                speculation: None,
                ..after.clone()
            },
        ] {
            assert!(arm_speculation(&peak, &before, &invalid).is_none());
        }
        assert!(arm_speculation(&status("two", 1, 2, 3, true), &before, &after).is_none());
    }

    #[test]
    fn absent_or_failed_probes_cannot_prove_zero_speculation() {
        use serde_json::json;
        let window = json!({
            "kind":"replay-telemetry", "v":1, "daemon_instance_id":"old",
            "since_seq":1, "seq":2, "events_truncated":false,
            "scheduler_wait_events":[{"seq":2, "wait_us":23}], "action_events":[]
        });
        for missing in [
            None,
            Some(json!(null)),
            Some(json!({"saved_completed":1})),
            Some(json!({"saved_completed":-1, "wasted_cancelled":0})),
            Some(json!({"saved_completed":1, "wasted_cancelled":"0"})),
        ] {
            let mut raw = window.clone();
            if let Some(value) = missing {
                raw["speculation_provenance_v1"] = value;
            }
            let observed = parse_telemetry_window(&raw, 1, 1).unwrap();
            assert!(observed.speculation.is_none());
            assert_eq!(observed.scheduler_wait_us, [23]);
        }
        let status = json!({
            "v":1, "kind":"coord-status", "available":true, "open_flights":1,
            "replay_telemetry":{"daemon_instance_id":"old"}, "prepared_jobs":null
        });
        assert_eq!(parse_daemon_status(&status, 1).unwrap().prepared_active, 0);
        for (field, invalid) in [
            ("v", json!(99)),
            ("available", json!(0)),
            ("open_flights", json!(-1)),
            ("replay_telemetry", json!({"daemon_instance_id":""})),
            (
                "prepared_jobs",
                json!({"available":false,"active":0,"queued":0}),
            ),
            ("prepared_jobs", json!({"available":true,"active":0})),
        ] {
            let mut raw = status.clone();
            raw[field] = invalid;
            assert!(parse_daemon_status(&raw, 1).is_none(), "{field}");
        }
    }

    #[test]
    fn telemetry_requires_both_rings_to_cover_the_requested_window() {
        use serde_json::json;
        let window = json!({
            "kind":"replay-telemetry", "v":1, "daemon_instance_id":"test",
            "since_seq":10, "seq":13, "events_truncated":false,
            "scheduler_wait_events":[{"seq":11,"wait_us":0}],
            "action_events":[
                {"seq":12, "action_class":"rustc-dependency-compile", "disposition":"served",
                 "preliminary_hit":true, "materialization_failed":false,
                 "compiler_skip_authorized":true, "publication_committed":false,
                 "scheduler_wait_us":0},
                {"seq":13, "action_class":"rustc-dependency-compile", "disposition":"refused",
                 "preliminary_hit":false, "materialization_failed":false,
                 "compiler_skip_authorized":false, "publication_committed":false,
                 "scheduler_wait_us":null}
            ]
        });
        let snapshot = parse_telemetry_window(&window, 10, 3).unwrap();
        assert_eq!(snapshot.scheduler_wait_us, [0]);
        assert_eq!(snapshot.action_outcomes[0].scheduler_wait_us, Some(0));
        assert_eq!(snapshot.action_outcomes[1].scheduler_wait_us, None);
        let summary = terminal_served_telemetry_from_outcomes(&snapshot.action_outcomes);
        assert_eq!(
            (summary.served, summary.refused, summary.eligible_total),
            (1, 1, 2)
        );
        assert!(parse_telemetry_window(&window, 9, 3).is_none());
        for (field, invalid) in [
            ("/v", json!(2)),
            ("/daemon_instance_id", json!("")),
            ("/seq", json!(u64::MAX)),
            ("/events_truncated", json!(null)),
            ("/scheduler_wait_events/0/seq", json!(12)),
            ("/scheduler_wait_events/0/wait_us", json!(-1)),
            ("/action_events/0/materialization_failed", json!(true)),
            ("/action_events/0/compiler_skip_authorized", json!(false)),
            ("/action_events/1/seq", json!(10)),
            ("/action_events/1/seq", json!(14)),
            ("/action_events/1/action_class", json!("unrecognized")),
            ("/action_events/1/disposition", json!("not-terminal")),
            ("/action_events/1/scheduler_wait_us", json!("unknown")),
        ] {
            let mut changed = window.clone();
            *changed.pointer_mut(field).unwrap() = invalid;
            assert!(parse_telemetry_window(&changed, 10, 3).is_none(), "{field}");
        }
        let mut partial = window;
        partial["action_events"].as_array_mut().unwrap().pop();
        assert!(parse_telemetry_window(&partial, 10, 3).is_none());
        partial["events_truncated"] = json!(true);
        assert!(
            parse_telemetry_window(&partial, 10, 3)
                .unwrap()
                .events_truncated
        );
    }

    #[cfg(unix)]
    #[test]
    fn pair_benchmark_stale_counter_control_refuses_to_fabricate_queue_or_hits() {
        use std::os::unix::net::UnixListener;
        let pid = std::process::id();
        let seq = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let sock_dir = PathBuf::from(format!("/tmp/rabs-stale-{pid}-{seq}"));
        fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("stale.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_srv = std::sync::Arc::clone(&stop);
        let _ = listener.set_nonblocking(true);
        let server = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let req: serde_json::Value =
                        serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
                    let telemetry;
                    let reply = match req.get("kind").and_then(serde_json::Value::as_str) {
                        Some("hello") => {
                            "{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n"
                        }
                        Some("status") => {
                            "{\"v\":1,\"kind\":\"coord-status\",\"available\":true,\"open_flights\":0,\"prepared_jobs\":null,\"replay_telemetry\":{\"daemon_instance_id\":\"stale-1\"}}\n"
                        }
                        Some("speculation-status") => {
                            "{\"kind\":\"speculation-status\",\"runs_count\":37,\"watched_workspaces\":0}\n"
                        }
                        // Stale counter: seq stays stuck at 99 before and after the arm!
                        Some("replay-telemetry") => {
                            telemetry = format!(
                                "{}\n",
                                serde_json::json!({
                                    "v":1, "kind":"replay-telemetry", "daemon_instance_id":"stale-1",
                                    "since_seq":req["since_seq"], "seq":99, "events_truncated":false,
                                    "speculation_provenance_v1":{"saved_completed":27,"wasted_cancelled":3},
                                    "action_events":[], "scheduler_wait_events":[]
                                })
                            );
                            &telemetry
                        }
                        _ => "{\"kind\":\"refusal\",\"reason\":\"unknown\",\"detail\":\"\"}\n",
                    };
                    let _ = writer.write_all(reply.as_bytes());
                    let _ = writer.flush();
                    line.clear();
                }
            }
        });

        let scratch = ScratchDir::create("stale-control").unwrap();
        let report = run_pair_with_options(
            &scratch.path,
            Some(Path::new("/fake/rabs-wrap")),
            Some(&sock_path),
            1,
            false,
            Some(ComparisonArmKind::StockBaseline),
            Some(WorkloadHostCohort {
                workload: "stale-ctrl".to_owned(),
                host: "local".to_owned(),
            }),
            &[
                "sh".to_owned(),
                "-c".to_owned(),
                "printf stale-ok".to_owned(),
            ],
            &[],
        )
        .unwrap();
        stop.store(true, Ordering::Release);
        let _ = server.join();
        let _ = fs::remove_dir_all(&sock_dir);

        let json = pair_to_json(&report);
        let b008 = &json["b008_report"];
        assert!(
            b008["queue_delay"]["not_instrumented"]
                .as_str()
                .unwrap()
                .contains("stale-counter"),
            "stale counter must refuse queue_delay: {}",
            b008["queue_delay"]
        );
        assert!(
            b008["nested_action_disposition"]["not_instrumented"]
                .as_str()
                .unwrap()
                .contains("stale-counter"),
            "stale counter must refuse nested_action_disposition: {}",
            b008["nested_action_disposition"]
        );
        // Probe RTT and spawn overhead ARE still measured separately!
        assert_eq!(b008["spawn_overhead"]["samples"], 1);
        assert_eq!(b008["daemon_probe_latency"]["samples"], 1);
        // All 37 recorded runs, including seven refusals, predate this arm.
        assert_eq!(b008["speculation"]["speculative_actions_observed"], 0);
        assert!(format_pair(&report).contains("completed or cancelled) = 0"));
    }

    #[test]
    fn pair_stream_diagnostics_survive_every_fragment_boundary() {
        for (text, expected) in [
            ("\u{2003}\x1b[31mWaR\x1b[0mning: Δ", true),
            ("src/🦀: Fatal Error: missing", true),
            (r#"{"reason": "compiler-message","message":{}}"#, true),
            ("compiling warning: catalog", false),
            ("prefix\x1b[1;34merror[code]", false),
        ] {
            for split in 0..=text.len() {
                let mut line = DiagnosticLine::default();
                line.push(&text.as_bytes()[..split]);
                line.push(&text.as_bytes()[split..]);
                assert_eq!(line.finish(), expected, "split {split} in {text:?}");
            }
        }
        for invalid in [&b"warning:\xff"[..], b"error: \xf0\x9f", b"\xc3warning:"] {
            let mut line = DiagnosticLine::default();
            for byte in invalid.chunks(1) {
                line.push(byte);
            }
            assert!(!line.finish());
            line.push(b"error: next line");
            assert!(line.finish());
        }
    }

    #[test]
    fn pair_stream_bounds_long_lines_and_hashes_after_the_first_diagnostic() {
        use rabs_protocol::redaction::correlation_hash;
        let mut line = DiagnosticLine::default();
        let block = [b'x'; 8192];
        for _ in 0..256 {
            line.push(&block);
            assert!(line.input.len() <= 3);
            assert!(line.visible.len() <= 35);
        }
        line.push(b"warning: this is not at the start");
        assert!(!line.finish());
        line.push(&block);
        line.push(b": warn");
        line.push(b"ing: late");
        assert!(line.finish());

        let mut bytes = vec![0_u8; 256 * 1024];
        bytes.extend_from_slice(b"\xff\n\x1b[32mwarning:\x1b[0m example\n");
        bytes.extend_from_slice(&block);
        let (summary, first) = observe_pipe(&bytes[..], Instant::now()).unwrap();
        assert!(first.is_some());
        assert_eq!(summary.bytes, bytes.len() as u64);
        assert_eq!(summary.digest, correlation_hash(&bytes));
        bytes.push(0xff);
        let (changed, _) = observe_pipe(&bytes[..], Instant::now()).unwrap();
        assert_ne!(changed.digest, summary.digest);
        assert_eq!(changed.digest, correlation_hash(&bytes));
    }

    #[test]
    fn diagnostic_detector_and_tool_label_ignore_noise() {
        let line_looks_like_diagnostic = |text: &str| {
            observe_pipe(text.as_bytes(), Instant::now())
                .unwrap()
                .1
                .is_some()
        };
        assert!(!line_looks_like_diagnostic("   Compiling thiserror v2.0.0"));
        assert!(!line_looks_like_diagnostic(
            "    Finished `dev` profile [unoptimized]"
        ));
        assert!(!line_looks_like_diagnostic(
            "test errors::parse_error ... ok"
        ));
        assert!(!line_looks_like_diagnostic(
            r#"{"reason":"compiler-artifact","package_id":"thiserror 2.0.0"}"#
        ));
        assert!(line_looks_like_diagnostic("warning: unused variable: `x`"));
        assert!(line_looks_like_diagnostic("error[E0308]: mismatched types"));
        assert!(line_looks_like_diagnostic(
            "\x1b[1;31merror[E0425]\x1b[0m: cannot find value"
        ));
        assert!(line_looks_like_diagnostic(
            "src/main.c:12:5: error: expected ';'"
        ));
        assert!(line_looks_like_diagnostic(
            r#"{"reason":"compiler-message","message":{"level":"error"}}"#
        ));

        assert_eq!(
            infer_tool_label(&[
                "cargo".to_owned(),
                "+nightly-2026-08-31".to_owned(),
                "--locked".to_owned(),
                "check".to_owned(),
            ]),
            "cargo check"
        );
        assert_eq!(
            infer_tool_label(&[
                "cargo".to_owned(),
                "--manifest-path".to_owned(),
                "Cargo.toml".to_owned(),
                "clippy".to_owned(),
            ]),
            "cargo clippy"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pair_benchmark_probes_live_rabsd_newline_json_protocol() {
        use std::os::unix::net::UnixListener;

        // Unix domain socket paths are capped at SUN_LEN (~108 bytes), whereas
        // worker TMPDIR paths under `.rch-tmp/` can exceed 100 bytes.
        let pid = std::process::id();
        let seq = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let sock_dir = PathBuf::from(format!("/tmp/rabs-rp-{pid}-{seq}"));
        fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("d.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;

            // 1. Mandatory hello handshake
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let hello: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(hello["kind"], "hello");
            assert_eq!(hello["transport"]["current"], 1);
            assert_eq!(hello["application"]["current"], 1);
            writer
                .write_all(b"{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n")
                .unwrap();
            writer.flush().unwrap();

            // 2. status -> coord-status
            line.clear();
            reader.read_line(&mut line).unwrap();
            let status_req: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(status_req["kind"], "status");
            writer
                .write_all(b"{\"v\":1,\"kind\":\"coord-status\",\"available\":true,\"open_flights\":3,\"prepared_jobs\":{\"available\":true,\"active\":2,\"queued\":5},\"replay_telemetry\":{\"daemon_instance_id\":\"probe-1\"}}\n")
                .unwrap();
            writer.flush().unwrap();

            // Polling capacity must not fetch the daemon's full speculation history.
            line.clear();
            assert_eq!(reader.read_line(&mut line).unwrap(), 0);
        });

        let sample =
            probe_daemon_status(&sock_path).expect("rabsd newline protocol probe succeeds");
        server.join().unwrap();
        assert!(sample.available);
        assert_eq!(sample.open_flights, 3);
        assert_eq!(sample.prepared_active, 2);
        assert_eq!(sample.prepared_queued, 5);
        assert_eq!(sample.daemon_instance_id, "probe-1");

        // Negative: a refusal reply to `status` must return None (never fabricate zeros).
        let refusal_sock = sock_dir.join("refusal.sock");
        let refusal_listener = UnixListener::bind(&refusal_sock).unwrap();
        let refusal_server = std::thread::spawn(move || {
            let (stream, _) = refusal_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            writer
                .write_all(b"{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n")
                .unwrap();
            writer.flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            writer
                .write_all(b"{\"kind\":\"refusal\",\"reason\":\"canonical-build-socket\",\"detail\":\"denied\"}\n")
                .unwrap();
            writer.flush().unwrap();
        });
        assert!(
            probe_daemon_status(&refusal_sock).is_none(),
            "daemon refusal must never be parsed as a valid coord-status sample"
        );
        refusal_server.join().unwrap();

        for (index, hello) in [
            r#"{"kind":"hello-ok","transport":99,"application":1}"#,
            r#"{"kind":"hello-ok","transport":1,"application":2}"#,
            r#"{"kind":"hello-ok"}"#,
        ]
        .into_iter()
        .enumerate()
        {
            let path = sock_dir.join(format!("version-{index}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let peer = std::thread::spawn(move || {
                for _ in 0..2 {
                    let (stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"],
                        "hello"
                    );
                    writeln!(reader.get_mut(), "{hello}").unwrap();
                    line.clear();
                    assert_eq!(reader.read_line(&mut line).unwrap(), 0, "{line}");
                }
            });
            let status = probe_daemon_status(&path);
            let telemetry = probe_daemon_replay_telemetry(&path, u64::MAX);
            peer.join().unwrap();
            assert!(status.is_none() && telemetry.is_none());
        }
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[cfg(unix)]
    #[test]
    fn replay_frame_limit_counts_newline_and_buffered_data_obeys_deadline() {
        use std::os::unix::net::UnixStream;
        let (mut peer, stream) = UnixStream::pair().unwrap();
        peer.write_all(b"123\n456\n").unwrap();
        let mut reader = BufReader::new(stream);
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            read_bounded_line(&mut reader, 4, deadline).as_deref(),
            Some("123")
        );
        assert!(read_bounded_line(&mut reader, 4, Instant::now()).is_none());
        assert!(read_bounded_line(&mut reader, 3, deadline).is_none());
    }

    #[test]
    fn cli_argument_parser_validates_all_subcommands() {
        let inspect = parse_args(&[
            "inspect".to_owned(),
            "corpus.ndjsonl".to_owned(),
            "--top".to_owned(),
            "5".to_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            inspect,
            ReplayCliCommand::Inspect {
                path: PathBuf::from("corpus.ndjsonl"),
                json: true,
                top: 5,
                clock_bounds: None,
                capture_trial: None,
                callers: None,
            }
        );
        let pair = parse_args(&[
            "pair".to_owned(),
            "--workdir".to_owned(),
            "/tmp".to_owned(),
            "--iterations".to_owned(),
            "4".to_owned(),
            "--aa-check".to_owned(),
            "--".to_owned(),
            "true".to_owned(),
        ])
        .unwrap();
        assert!(matches!(
            pair,
            ReplayCliCommand::Pair {
                iterations: 4,
                aa_check: true,
                ..
            }
        ));
        assert!(
            parse_args(&["pair".to_owned(), "--workdir".to_owned(), "/tmp".to_owned()]).is_err()
        );
        assert!(
            parse_args(&[
                "inspect".to_owned(),
                "x".to_owned(),
                "--top".to_owned(),
                "0".to_owned()
            ])
            .is_err()
        );
    }
}
