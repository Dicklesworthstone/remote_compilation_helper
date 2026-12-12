//! Runnable CLI for inspecting, stratifying, and running paired benchmarks
//! over B002 RABS invocation corpora (`rabs-replay`, bead W2/B013).
//!
//! Stays strictly within A012's 2-dependency budget (`rabs-protocol` +
//! `serde_json`, zero extra crates) and `#![forbid(unsafe_code)]`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rabs_protocol::framing::FrameCodec;
use rabs_protocol::invocation_record::NormalizedOutcome;
use rabs_protocol::redaction::{REDACTED, correlation_hash};

use crate::benchmark_report::{
    BenchmarkReport, BenchmarkTelemetry, CpuMemoryMetrics, MetricGroup, Percentiles,
    SpeculationMetrics, StorageGrowthMetrics, ToolSecondsMetrics, TransferMetrics, percentiles,
};
use crate::intent_to_green::{self, IntentToGreenReport};
use crate::scenario_labels::{SessionRecord, parse_session_record, peak_overlap};
use crate::stratified_selection::{
    MultiRepoCorpusAudit, StratifiedSample, audit_multi_repo_corpus, select_stratified,
};
use crate::{Availability, PathObservation, ReplayCommand, SessionReport, compare};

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
    /// Inspect a B002 NDJSONL invocation corpus.
    Inspect {
        /// Path to the B002 `invocations.ndjsonl` file.
        path: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        json: bool,
        /// Number of top repositories to display.
        top: usize,
    },
    /// Run B010 stratified selection and B003 multi-repo coverage audit.
    Stratify {
        /// Path to the B002 `invocations.ndjsonl` file.
        path: PathBuf,
        /// Maximum records selected per stratum.
        per_stratum: usize,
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

/// Full inspection summary over a B002 NDJSONL invocation spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusInspectReport {
    /// Path that was inspected.
    pub path: String,
    /// Total non-empty lines read from the file.
    pub non_empty_lines: usize,
    /// Records successfully parsed.
    pub parsed_records: usize,
    /// Malformed lines skipped (counted, never silent).
    pub malformed_lines: usize,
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
    /// Peak simultaneous interval overlap across records.
    pub peak_overlap: u32,
    /// Count of records whose execution interval overlapped at least one other record.
    pub overlapping_records: usize,
    /// Reconstructed agent intent-to-green loops.
    pub intent_to_green: IntentToGreenReport,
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
    /// Execution order (`"stock-first"` or `"candidate-first"`).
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
    "Usage:\n  rabs-replay inspect <invocations.ndjsonl> [--top N] [--json]\n  rabs-replay stratify <invocations.ndjsonl> [--per-stratum N] [--json]\n  rabs-replay pair --workdir <DIR> [--rabs-wrap <PATH>] [--rabs-socket <PATH>] [--iterations N] [--artifact TARGET_RELATIVE_FILE]... [--aa-check] [--json] -- <cmd...>\n"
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
        "inspect" => parse_inspect_args(&args[1..]),
        "stratify" => parse_stratify_args(&args[1..]),
        "pair" => parse_pair_args(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    }
}

fn parse_inspect_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    let mut top: usize = 10;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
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
    Ok(ReplayCliCommand::Inspect { path, json, top })
}

fn parse_stratify_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut per_stratum: usize = 3;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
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
        json,
    })
}

fn parse_pair_args(args: &[String]) -> Result<ReplayCliCommand, String> {
    let mut workdir: Option<PathBuf> = None;
    let mut rabs_wrap: Option<PathBuf> = None;
    let mut rabs_socket: Option<PathBuf> = None;
    let mut iterations: usize = 3;
    let mut aa_check = false;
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
        json,
        artifacts,
        command,
    })
}

fn read_non_empty_lines(path: &Path) -> Result<Vec<String>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    Ok(lines)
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

/// Count how many records overlapped in time with at least one other record.
fn count_overlapping_records(records: &[SessionRecord]) -> usize {
    if records.len() < 2 {
        return 0;
    }
    let mut intervals: Vec<(u64, u64, usize)> = records
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let start = r.recorded_at_unix_ms;
            let end = start.saturating_add(r.duration_ms.max(1));
            (start, end, idx)
        })
        .collect();
    intervals.sort_by_key(|&(start, end, idx)| (start, end, idx));
    let mut overlapped = vec![false; records.len()];
    let mut max_end = intervals[0].1;
    let mut max_end_owner = intervals[0].2;
    for &(start, end, idx) in intervals.iter().skip(1) {
        if start < max_end {
            overlapped[idx] = true;
            overlapped[max_end_owner] = true;
        }
        if end > max_end {
            max_end = end;
            max_end_owner = idx;
        }
    }
    overlapped.into_iter().filter(|&flag| flag).count()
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
#[allow(clippy::too_many_lines)]
pub fn inspect_corpus(path: &Path, top: usize) -> Result<CorpusInspectReport, String> {
    let lines = read_non_empty_lines(path)?;
    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();

    let mut parsed_records = 0_usize;
    let mut malformed_lines = 0_usize;
    let mut redacted_argv_records = 0_usize;
    let mut raw_secret_marker_hits = 0_usize;
    let mut tool_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut exited_zero = 0_u64;
    let mut exited_nonzero = 0_u64;
    let mut signaled = 0_u64;
    let mut exit_codes: BTreeMap<i32, u64> = BTreeMap::new();
    let mut signals: BTreeMap<i32, u64> = BTreeMap::new();
    let mut ci_records = 0_u64;
    let mut non_ci_records = 0_u64;
    let mut earliest_unix_ms: Option<u64> = None;
    let mut latest_unix_ms: Option<u64> = None;
    let mut durations: Vec<u64> = Vec::new();
    let mut total_duration_ms = 0_u64;
    let mut session_records: Vec<SessionRecord> = Vec::new();
    let mut per_repo: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();

    for line in &lines {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            malformed_lines += 1;
            continue;
        };
        let (Some(tool), Some(cwd), Some(outcome_kind), Some(outcome_value), Some(argv)) = (
            value.get("tool").and_then(serde_json::Value::as_str),
            value
                .get("cwd_redacted")
                .and_then(serde_json::Value::as_str),
            value
                .get("outcome_kind")
                .and_then(serde_json::Value::as_str),
            value
                .get("outcome_value")
                .and_then(serde_json::Value::as_i64),
            value
                .get("argv_redacted")
                .and_then(serde_json::Value::as_array),
        ) else {
            malformed_lines += 1;
            continue;
        };
        let Ok(code_i32) = i32::try_from(outcome_value) else {
            malformed_lines += 1;
            continue;
        };
        let is_zero = match outcome_kind {
            "exited" => {
                *exit_codes.entry(code_i32).or_insert(0) += 1;
                if code_i32 == 0 {
                    exited_zero += 1;
                    true
                } else {
                    exited_nonzero += 1;
                    false
                }
            }
            "signaled" => {
                signaled += 1;
                *signals.entry(code_i32).or_insert(0) += 1;
                false
            }
            _ => {
                malformed_lines += 1;
                continue;
            }
        };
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
        let duration_ms = value
            .get("duration_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        durations.push(duration_ms);
        total_duration_ms = total_duration_ms.saturating_add(duration_ms);
        if let Some(ts) = value
            .get("recorded_at_unix_ms")
            .and_then(serde_json::Value::as_u64)
        {
            earliest_unix_ms = Some(earliest_unix_ms.map_or(ts, |prev| prev.min(ts)));
            latest_unix_ms = Some(latest_unix_ms.map_or(ts, |prev| prev.max(ts)));
        }
        if let Ok(rec) = parse_session_record(line) {
            session_records.push(rec);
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
    let peak = peak_overlap(&session_records);
    let overlapping_records = count_overlapping_records(&session_records);
    let intent_to_green = intent_to_green::reconstruct(&line_refs);
    let b003_audit = audit_multi_repo_corpus(&line_refs);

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
        parsed_records,
        malformed_lines,
        redacted_argv_records,
        raw_secret_marker_hits,
        tool_counts,
        exited_zero,
        exited_nonzero,
        signaled,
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
        peak_overlap: peak,
        overlapping_records,
        intent_to_green,
        b003_audit,
        top_repos,
    })
}

/// Serialize a [`CorpusInspectReport`] to structured JSON.
#[must_use]
pub fn inspect_to_json(report: &CorpusInspectReport) -> serde_json::Value {
    let pct = |p: &Option<Percentiles>| match p {
        Some(p) => serde_json::json!({
            "p50_ms": p.p50_ms,
            "p90_ms": p.p90_ms,
            "p95_ms": p.p95_ms,
            "samples": p.samples,
        }),
        None => serde_json::Value::Null,
    };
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

    serde_json::json!({
        "schema": INSPECT_SCHEMA,
        "path": report.path,
        "non_empty_lines": report.non_empty_lines,
        "parsed_records": report.parsed_records,
        "malformed_lines": report.malformed_lines,
        "redacted_argv_records": report.redacted_argv_records,
        "raw_secret_marker_hits": report.raw_secret_marker_hits,
        "tool_counts": report.tool_counts,
        "outcomes": {
            "exited_zero": report.exited_zero,
            "exited_nonzero": report.exited_nonzero,
            "signaled": report.signaled,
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
            "percentiles": pct(&report.duration_percentiles),
            "p99_ms": report.p99_duration_ms,
        },
        "concurrency": {
            "peak_overlap": report.peak_overlap,
            "overlapping_records": report.overlapping_records,
            "storm_ge_2": report.peak_overlap >= 2,
            "storm_ge_4": report.peak_overlap >= 4,
            "storm_ge_15": report.peak_overlap >= 15,
        },
        "intent_to_green": {
            "completed_loops": report.intent_to_green.loops.len(),
            "unresolved_loops": report.intent_to_green.unresolved_loops,
            "percentiles": pct(&report.intent_to_green.intent_to_green),
        },
        "b003_coverage": {
            "distinct_repos": report.b003_audit.repos.len(),
            "tools_present": tools_present,
            "missing_tools": missing_tools,
            "satisfies_two_repo_all_contexts": report.b003_audit.satisfies_b003(2),
        },
        "top_repos": top_repos,
    })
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
            "  outcomes: {} exited(0), {} exited(!=0), {} signaled",
            report.exited_zero, report.exited_nonzero, report.signaled
        ),
    ];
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
    lines.push(format!(
        "  concurrency: peak_overlap={}, overlapping_records={}",
        report.peak_overlap, report.overlapping_records
    ));
    if let Some(itg) = &report.intent_to_green.intent_to_green {
        lines.push(format!(
            "  intent_to_green: {} completed loops (p50={}ms p90={}ms p95={}ms), {} unresolved",
            report.intent_to_green.loops.len(),
            itg.p50_ms,
            itg.p90_ms,
            itg.p95_ms,
            report.intent_to_green.unresolved_loops
        ));
    }
    lines.push(format!(
        "  b003 coverage: {} repos, {}/{} tool contexts present",
        report.b003_audit.repos.len(),
        report.b003_audit.tools_present.len(),
        rabs_protocol::invocation_record::ToolKind::ALL.len()
    ));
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
    let lines = read_non_empty_lines(path)?;
    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let sample = select_stratified(&line_refs, per_stratum);
    let b003_audit = audit_multi_repo_corpus(&line_refs);

    let mut selected_durations = Vec::with_capacity(sample.selected_indexes.len());
    for &idx in &sample.selected_indexes {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&lines[idx])
            && let Some(dur) = value.get("duration_ms").and_then(serde_json::Value::as_u64)
        {
            selected_durations.push(dur);
        }
    }
    let selected_recorded_latency = percentiles(&selected_durations);
    let mut benchmark_report = BenchmarkReport::from_session(&SessionReport::default());
    benchmark_report.baseline_latency = selected_recorded_latency;
    benchmark_report.divergence.skipped = sample.skipped_malformed;

    Ok(CorpusStratifyReport {
        path: path.display().to_string(),
        per_stratum,
        total_lines: lines.len(),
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
        format!(
            "  {} lines -> {} strata -> {} selected (cap {}/stratum, {} malformed)",
            report.total_lines,
            report.sample.coverage.len(),
            report.sample.selected_indexes.len(),
            report.per_stratum,
            report.sample.skipped_malformed
        ),
    ];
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
}

impl ScratchDir {
    fn create(label: &str) -> Result<Self, String> {
        let pid = std::process::id();
        let seq = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("rabs-replay-{label}-{pid}-{nanos}-{seq}"));
        fs::create_dir_all(&path)
            .map_err(|e| format!("cannot create scratch dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn outcome_label(outcome: Option<NormalizedOutcome>) -> String {
    match outcome {
        Some(NormalizedOutcome::Exited(code)) => format!("exited({code})"),
        Some(NormalizedOutcome::Signaled(sig)) => format!("signaled({sig})"),
        None => "unavailable".to_owned(),
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DaemonStatusSample {
    probe_latency_ms: u64,
    available: bool,
    open_flights: u64,
    prepared_queued: u64,
    prepared_active: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProcChildCpuTicks {
    cutime: u64,
    cstime: u64,
}

#[derive(Debug, Clone)]
struct ArmExecutionObservation {
    observation: PathObservation,
    first_diagnostic_ms: Option<u64>,
    first_metadata_ready_ms: Option<u64>,
    queue_delay_ms: u64,
    stream_bytes: u64,
    target_bytes: u64,
    target_files: u64,
    user_cpu_ms: Option<u64>,
    sys_cpu_ms: Option<u64>,
    peak_rss_kib: Option<u64>,
    daemon_status: Option<DaemonStatusSample>,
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

/// Read peak resident memory (`VmHWM` or fallback `VmRSS`, in KiB) for a live
/// process from `/proc/<pid>/status` on Linux.
fn read_process_peak_rss_kib(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut vm_rss = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(val) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    vm_rss
}

/// Probe a live `rabsd` local Unix socket with a canonical length-framed
/// `{"kind":"status"}` request, measuring real control-plane round-trip latency.
fn probe_daemon_status(socket: &Path) -> Option<DaemonStatusSample> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let started = Instant::now();
        let mut stream = UnixStream::connect(socket).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let codec = FrameCodec::default();
        let encoded = codec.encode(br#"{"kind":"status"}"#).ok()?;
        stream.write_all(&encoded).ok()?;
        stream.flush().ok()?;
        let mut len_buf = [0_u8; 4];
        stream.read_exact(&mut len_buf).ok()?;
        let payload_len = u32::from_le_bytes(len_buf);
        if payload_len > codec.max_frame_bytes {
            return None;
        }
        let mut payload = vec![0_u8; usize::try_from(payload_len).ok()?];
        stream.read_exact(&mut payload).ok()?;
        let probe_latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let value: serde_json::Value = serde_json::from_slice(&payload).ok()?;
        let prepared = value.get("prepared_jobs");
        Some(DaemonStatusSample {
            probe_latency_ms,
            available: value
                .get("available")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            open_flights: value
                .get("open_flights")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            prepared_queued: prepared
                .and_then(|p| p.get("queued"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            prepared_active: prepared
                .and_then(|p| p.get("active"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        None
    }
}

/// Walk an isolated target directory without following symlinks, returning
/// `(regular_files, total_bytes, earliest_rmeta_mtime)`.
fn scan_target_directory(root: &Path) -> (u64, u64, Option<SystemTime>) {
    let mut files = 0_u64;
    let mut bytes = 0_u64;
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
                    && let Ok(modified) = meta.modified()
                {
                    earliest_rmeta =
                        Some(earliest_rmeta.map_or(modified, |prev| prev.min(modified)));
                }
            }
        }
    }
    (files, bytes, earliest_rmeta)
}

fn line_looks_like_diagnostic(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains("error")
        || trimmed.contains("warning")
        || trimmed.contains("\"compiler-message\"")
}

fn infer_tool_label(command: &[String]) -> String {
    let bin = command
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("unknown");
    if bin == "cargo"
        && let Some(sub) = command.get(1)
        && !sub.starts_with('-')
    {
        return format!("cargo {sub}");
    }
    bin.to_owned()
}

fn run_one_arm(
    path_name: &str,
    workdir: &Path,
    command: &[String],
    target_dir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
) -> Result<ArmExecutionObservation, String> {
    let daemon_status = rabs_socket.and_then(probe_daemon_status);
    let cpu_before = read_self_child_cpu_ticks();

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_INCREMENTAL", "0");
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

    let mut peak_rss_kib = read_process_peak_rss_kib(child_pid);

    let (stdout_res, stderr_res, status_res) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || -> std::io::Result<(Vec<u8>, Option<u64>)> {
            let mut reader = BufReader::new(stdout_pipe);
            let mut all = Vec::new();
            let mut line = Vec::new();
            let mut first_diag: Option<u64> = None;
            loop {
                line.clear();
                let n = reader.read_until(b'\n', &mut line)?;
                if n == 0 {
                    break;
                }
                if first_diag.is_none()
                    && let Ok(text) = std::str::from_utf8(&line)
                    && line_looks_like_diagnostic(text)
                {
                    first_diag =
                        Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                }
                all.extend_from_slice(&line);
            }
            Ok((all, first_diag))
        });

        let err_handle = scope.spawn(move || -> std::io::Result<(Vec<u8>, Option<u64>)> {
            let mut reader = BufReader::new(stderr_pipe);
            let mut all = Vec::new();
            let mut line = Vec::new();
            let mut first_diag: Option<u64> = None;
            loop {
                line.clear();
                let n = reader.read_until(b'\n', &mut line)?;
                if n == 0 {
                    break;
                }
                if first_diag.is_none() && line.iter().any(|b| !b.is_ascii_whitespace()) {
                    first_diag =
                        Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                }
                all.extend_from_slice(&line);
            }
            Ok((all, first_diag))
        });

        let wait_status = loop {
            if let Some(sample) = read_process_peak_rss_kib(child_pid) {
                peak_rss_kib = Some(peak_rss_kib.map_or(sample, |prev| prev.max(sample)));
            }
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                Err(err) => break Err(err),
            }
        };

        let out = out_handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
        let err = err_handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stderr reader panicked")));
        (out, err, wait_status)
    });

    let status = status_res.map_err(|error| {
        format!(
            "failed waiting on {path_name} arm `{}`: {error}",
            command[0]
        )
    })?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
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

    let (target_files, target_bytes, earliest_rmeta) = scan_target_directory(target_dir);
    let first_metadata_ready_ms = earliest_rmeta.map(|mtime| {
        let elapsed = mtime
            .duration_since(started_wall)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        elapsed.min(duration_ms)
    });

    let queue_delay_ms =
        spawn_ms.saturating_add(daemon_status.map_or(0, |sample| sample.probe_latency_ms));
    let stream_bytes = u64::try_from(stdout.len().saturating_add(stderr.len())).unwrap_or(u64::MAX);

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
            availability: Availability::Executed,
            outcome: Some(outcome),
            stdout_digest: correlation_hash(&stdout),
            stderr_digest: correlation_hash(&stderr),
            duration_ms,
        },
        first_diagnostic_ms,
        first_metadata_ready_ms,
        queue_delay_ms,
        stream_bytes,
        target_bytes,
        target_files,
        user_cpu_ms,
        sys_cpu_ms,
        peak_rss_kib,
        daemon_status,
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
    run_pair_with_artifacts(
        workdir,
        rabs_wrap,
        rabs_socket,
        iterations,
        aa_check,
        command,
        &[],
    )
}

fn run_pair_with_artifacts(
    workdir: &Path,
    rabs_wrap: Option<&Path>,
    rabs_socket: Option<&Path>,
    iterations: usize,
    aa_check: bool,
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
    if !aa_check && rabs_socket.is_some() && rabs_wrap.is_none() {
        return Err("--rabs-socket requires --rabs-wrap".to_owned());
    }
    let effective_aa = aa_check || rabs_wrap.is_none();
    let cand_wrap = if effective_aa { None } else { rabs_wrap };
    let cand_socket = if effective_aa { None } else { rabs_socket };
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
    let mut first_diag_samples = Vec::with_capacity(iterations);
    let mut first_meta_samples = Vec::with_capacity(iterations);
    let mut queue_delay_samples = Vec::with_capacity(iterations);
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
    let mut baseline_peak_rss_kib = 0_u64;
    let mut candidate_peak_rss_kib = 0_u64;
    let mut cpu_instrumented = true;
    let mut daemon_socket_probed = false;
    let mut daemon_available_all_probes = true;
    let mut max_open_flights = 0_u64;
    let mut max_prepared_queued = 0_u64;
    let mut max_prepared_active = 0_u64;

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

        if let Some(ms) = cand_arm.first_diagnostic_ms {
            first_diag_samples.push(ms);
        }
        if let Some(ms) = cand_arm.first_metadata_ready_ms {
            first_meta_samples.push(ms);
        }
        queue_delay_samples.push(cand_arm.queue_delay_ms);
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
            baseline_peak_rss_kib = baseline_peak_rss_kib.max(rss);
        }
        if let Some(rss) = cand_arm.peak_rss_kib {
            candidate_peak_rss_kib = candidate_peak_rss_kib.max(rss);
        }
        if let Some(sample) = cand_arm.daemon_status {
            daemon_socket_probed = true;
            daemon_available_all_probes &= sample.available;
            max_open_flights = max_open_flights.max(sample.open_flights);
            max_prepared_queued = max_prepared_queued.max(sample.prepared_queued);
            max_prepared_active = max_prepared_active.max(sample.prepared_active);
        }

        let base_obs = base_arm.observation;
        let cand_obs = cand_arm.observation;
        let invocation = ReplayCommand {
            command: command_joined.clone(),
            cwd: workdir.display().to_string(),
            recorded_outcome: base_obs.outcome.unwrap_or(NormalizedOutcome::Exited(-1)),
            recorded_duration_ms: base_obs.duration_ms,
        };
        let diff = compare(&invocation, &base_obs, &cand_obs);
        let diverged = diff.diverged();
        baseline_durations.push(base_obs.duration_ms);
        candidate_durations.push(cand_obs.duration_ms);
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

    let empty_pct = Percentiles {
        p50_ms: 0,
        p90_ms: 0,
        p95_ms: 0,
        samples: 0,
    };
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

    let telemetry = BenchmarkTelemetry {
        first_diagnostic_latency: MetricGroup::Measured(
            percentiles(&first_diag_samples).unwrap_or(empty_pct),
        ),
        first_metadata_ready_latency: MetricGroup::Measured(
            percentiles(&first_meta_samples).unwrap_or(empty_pct),
        ),
        tool_seconds: MetricGroup::Measured(ToolSecondsMetrics {
            tool: infer_tool_label(command),
            baseline_executed_ms,
            candidate_executed_ms,
            net_saved_ms,
            invocations_observed: iterations.saturating_mul(2),
            candidate_executed_invocations,
        }),
        queue_delay: MetricGroup::Measured(percentiles(&queue_delay_samples).unwrap_or(empty_pct)),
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
            scratch_dirs_reclaimed: iterations.saturating_mul(2),
        }),
        speculation: MetricGroup::Measured(SpeculationMetrics {
            daemon_socket_probed,
            max_open_flights,
            max_prepared_queued,
            max_prepared_active,
            speculative_actions_observed: 0,
            daemon_available_all_probes: daemon_socket_probed && daemon_available_all_probes,
        }),
    };

    let b008 = BenchmarkReport::from_session_with_telemetry(&session, telemetry);
    let instrumented_groups = b008.instrumented_group_count();
    let baseline_spread_pct = spread_pct(&baseline_durations);
    let candidate_spread_pct = spread_pct(&candidate_durations);
    let noise_floor_invalidated =
        iterations >= 2 && (baseline_spread_pct > 30 || candidate_spread_pct > 30);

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
        divergences: session.divergences(),
        verified_artifacts: artifacts.to_vec(),
        instrumented_groups,
        b008_report_ndjson: b008.to_ndjson(),
    })
}

/// Serialize [`PairBenchmarkReport`] to JSON.
#[must_use]
pub fn pair_to_json(report: &PairBenchmarkReport) -> serde_json::Value {
    let pct = |p: &Option<Percentiles>| match p {
        Some(p) => serde_json::json!({
            "p50_ms": p.p50_ms,
            "p90_ms": p.p90_ms,
            "p95_ms": p.p95_ms,
            "samples": p.samples,
        }),
        None => serde_json::Value::Null,
    };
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
        "rabs_wrap": report.rabs_wrap,
        "rabs_socket": report.rabs_socket,
        "iterations": iterations,
        "baseline_latency": pct(&report.baseline_latency),
        "candidate_latency": pct(&report.candidate_latency),
        "baseline_spread_pct": report.baseline_spread_pct,
        "candidate_spread_pct": report.candidate_spread_pct,
        "noise_floor_invalidated": report.noise_floor_invalidated,
        "median_delta_ms": report.median_delta_ms,
        "speedup_permille": report.speedup_permille,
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
    let mut lines = vec![
        format!(
            "rabs-replay pair ({}): `{}` in {}",
            if report.aa_mode {
                "A/A stock noise check"
            } else {
                "stock vs rabs-candidate"
            },
            report.command,
            report.workdir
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
            "  p50: baseline={}ms candidate={}ms delta={:+}ms speedup={ratio}",
            base.p50_ms, cand.p50_ms, report.median_delta_ms
        ));
    }
    for artifact in &report.verified_artifacts {
        lines.push(format!("  verified artifact: {}", artifact.display()));
    }
    for row in &report.iterations {
        lines.push(format!(
            "  iter {} ({}): base={}ms [{}] cand={}ms [{}] diverged={}",
            row.iteration,
            row.order,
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
        ReplayCliCommand::Inspect { path, json, top } => {
            let report = inspect_corpus(&path, top)?;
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
            json,
        } => {
            let report = stratify_corpus(&path, per_stratum)?;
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
            json,
            artifacts,
            command,
        } => {
            let report = run_pair_with_artifacts(
                &workdir,
                rabs_wrap.as_deref(),
                rabs_socket.as_deref(),
                iterations,
                aa_check,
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
                "recorded_at_unix_ms": 1_000_u64,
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
                "recorded_at_unix_ms": 3_000_u64,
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
                "recorded_at_unix_ms": 4_000_u64,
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
        assert_eq!(inspected.signaled, 1);
        assert_eq!(inspected.ci_records, 1);
        assert_eq!(inspected.non_ci_records, 2);
        // Records overlap: [1000,6000), [3000,5000), [4000,19000) -> peak 3!
        assert_eq!(inspected.peak_overlap, 3);
        assert_eq!(inspected.overlapping_records, 3);
        assert_eq!(inspected.intent_to_green.loops.len(), 1);
        assert_eq!(inspected.intent_to_green.unresolved_loops, 1);
        assert_eq!(inspected.top_repos[0].repo, "/work/repo_a");
        assert_eq!(inspected.top_repos[0].records, 2);
        let json = inspect_to_json(&inspected);
        assert_eq!(json["schema"], INSPECT_SCHEMA);
        assert_eq!(json["concurrency"]["peak_overlap"], 3);

        let stratified = stratify_corpus(&corpus, 2).unwrap();
        assert_eq!(stratified.total_lines, 4);
        assert_eq!(stratified.sample.skipped_malformed, 1);
        assert_eq!(stratified.sample.selected_indexes.len(), 3);
        let strat_json = stratify_to_json(&stratified);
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
    fn pair_benchmark_runs_interleaved_aa_with_zero_divergences() {
        let scratch = ScratchDir::create("pair-test").unwrap();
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
        #[cfg(target_os = "linux")]
        assert_eq!(
            report.instrumented_groups, 12,
            "all 12 B008 groups must be instrumented on Linux"
        );
        let json = pair_to_json(&report);
        assert_eq!(json["schema"], PAIR_SCHEMA);
        assert_eq!(json["divergences"], 0);
        assert!(format_pair(&report).contains("divergences: 0"));
        let b008 = &json["b008_report"];
        for key in [
            "first_diagnostic_latency",
            "first_metadata_ready_latency",
            "tool_seconds",
            "queue_delay",
            "transfer",
            "cpu_memory",
            "storage_growth",
            "speculation",
        ] {
            #[cfg(target_os = "linux")]
            assert!(
                b008[key].get("not_instrumented").is_none(),
                "group `{key}` must be measured on Linux, got: {}",
                b008[key]
            );
        }
        assert_eq!(b008["tool_seconds"]["tool"], "sh");
        assert_eq!(b008["tool_seconds"]["invocations_observed"], 4);
        assert_eq!(b008["transfer"]["baseline_stream_bytes"], 18);
        assert_eq!(b008["transfer"]["candidate_stream_bytes"], 18);
        assert_eq!(b008["storage_growth"]["scratch_dirs_reclaimed"], 4);
    }

    #[test]
    fn pair_benchmark_instruments_diagnostics_metadata_artifacts_and_daemon_probe() {
        let scratch = ScratchDir::create("pair-full-telemetry").unwrap();
        let script = "printf 'warning: sample diagnostic\\n' >&2; \
                      mkdir -p \"$CARGO_TARGET_DIR/debug/deps\"; \
                      printf 'fake-rmeta-bytes' > \"$CARGO_TARGET_DIR/debug/deps/libdemo.rmeta\"; \
                      printf 'artifact-payload-0123456789' > \"$CARGO_TARGET_DIR/debug/demo.bin\"";
        let report = run_pair_with_artifacts(
            &scratch.path,
            None,
            None,
            2,
            true,
            &["sh".to_owned(), "-c".to_owned(), script.to_owned()],
            &[PathBuf::from("debug/demo.bin")],
        )
        .unwrap();
        assert_eq!(report.divergences, 0);
        let json = pair_to_json(&report);
        let b008 = &json["b008_report"];
        assert_eq!(b008["first_diagnostic_latency"]["samples"], 2);
        assert_eq!(b008["first_metadata_ready_latency"]["samples"], 2);
        assert_eq!(b008["queue_delay"]["samples"], 2);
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
        assert_eq!(b008["speculation"]["daemon_socket_probed"], false);
    }

    #[cfg(unix)]
    #[test]
    fn pair_benchmark_probes_live_framed_status_socket() {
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
            let (mut stream, _) = listener.accept().unwrap();
            let mut len_buf = [0_u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let len = u32::from_le_bytes(len_buf) as usize;
            let mut req = vec![0_u8; len];
            stream.read_exact(&mut req).unwrap();
            assert!(
                std::str::from_utf8(&req)
                    .unwrap()
                    .contains("\"kind\":\"status\"")
            );
            let reply = br#"{"v":1,"kind":"coord-status","available":true,"open_flights":3,"prepared_jobs":{"available":true,"active":2,"queued":5}}"#;
            let framed = FrameCodec::default().encode(reply).unwrap();
            stream.write_all(&framed).unwrap();
            stream.flush().unwrap();
        });

        let sample = probe_daemon_status(&sock_path).expect("status probe succeeds");
        server.join().unwrap();
        let _ = fs::remove_dir_all(&sock_dir);
        assert!(sample.available);
        assert_eq!(sample.open_flights, 3);
        assert_eq!(sample.prepared_active, 2);
        assert_eq!(sample.prepared_queued, 5);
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
