//! # rabs-replay — the replay runner (bead B005)
//!
//! Executes recorded invocations under the STOCK path and any number of
//! CANDIDATE RABS paths, and compares what happened: availability
//! (would we have hit?), result metadata, output/diagnostic digests,
//! timing. This is the engine of the trust ladder — Stage 1 shadow
//! keys, Stage 2 shadow result comparison — and of every performance
//! gate above it.
//!
//! Honesty rules baked into the API:
//!
//! - **Redacted records refuse to replay.** The B002 corpus stores
//!   redacted presentation argv (digests-only policy, B004). For the
//!   ordinary build commands the corpus exists for, redaction changes
//!   nothing and the command replays byte-faithfully; a record whose
//!   argv WAS altered by redaction cannot be reproduced from the
//!   corpus and yields a typed [`ReplaySkip::RedactedArgv`] — never a
//!   silently-wrong replay of a masked command.
//! - **The stock path really executes.** [`StockPath`] runs the
//!   recorded program directly for literal argv and uses a shell only
//!   for legacy shell strings. It captures the wait status with
//!   signal-vs-exit preserved, and digests stdout/stderr with the
//!   same correlation hash the corpus uses.
//! - **Candidates plug in.** [`ExecutionPath`] is one trait; the
//!   comparison logic never knows which implementation produced an
//!   observation.
//! - **Divergence is typed and emitted.** [`compare`] produces a
//!   [`DivergenceRecord`] naming exactly which dimensions diverged;
//!   [`divergence_to_ndjson`] is the divergence-corpus line format
//!   downstream gates consume.

pub mod benchmark_report;
pub mod cli;
pub mod intent_to_green;
pub mod minimizer;
pub mod release_gate;
pub mod scenario_labels;
pub mod shadow_pipeline;
pub mod stratified_selection;

use rabs_protocol::invocation_record::{
    INVOCATION_RECORD_VERSION, NormalizedOutcome, ToolKind, argv_correlation, unchanged_display,
};

/// The recorder's original execution boundary. A literal argument must
/// never be reinterpreted as a program or evaluated as shell syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayInput {
    /// One shell command from the original B002 hook.
    LegacyShell(String),
    /// Argument boundaries supplied by the exec entry point.
    Literal {
        /// Program to launch.
        program: String,
        /// Arguments after the program name.
        args: Vec<String>,
    },
}

fn quote_word(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// One replayable invocation, reconstructed from a corpus line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCommand {
    /// The input to execute, independent of how it is displayed.
    pub input: ReplayInput,
    /// Absolute working directory. Display-only paths cannot be replayed.
    pub cwd: String,
    /// The recorded outcome (what the original run produced).
    pub recorded_outcome: NormalizedOutcome,
    /// The recorded duration.
    pub recorded_duration_ms: u64,
}

impl ReplayCommand {
    /// Stable text for the divergence corpus and exact policy matches.
    #[must_use]
    pub fn command(&self) -> String {
        match &self.input {
            ReplayInput::LegacyShell(command) => command.clone(),
            ReplayInput::Literal { program, args } => std::iter::once(program)
                .chain(args)
                .map(|word| quote_word(word))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }
}

/// Why a corpus record cannot replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaySkip {
    /// The status is ambiguous, interrupted, or delivery failed. Preserve
    /// the row for timing and coverage without scoring tool parity.
    IncomparableOutcome,
    /// The original argv or working directory cannot be reconstructed
    /// from this display record and its correlation digest.
    RedactedArgv,
    /// The corpus line did not parse as an invocation record.
    MalformedRecord {
        /// Parse failure description.
        detail: String,
    },
}

/// Parse one B002 NDJSON corpus line into a replayable command.
///
/// # Errors
/// Typed [`ReplaySkip`]; skipped records are COUNTED by callers, never
/// silently dropped.
pub fn parse_corpus_line(line: &str) -> Result<ReplayCommand, ReplaySkip> {
    let value = serde_json::from_str(line).map_err(|e| ReplaySkip::MalformedRecord {
        detail: e.to_string(),
    })?;
    parse_corpus_record(&value)
}

// Inspect has already parsed the line. Use the same eligibility decision
// there and at execution, before giving the command to either replay arm.
fn parse_corpus_record(value: &serde_json::Value) -> Result<ReplayCommand, ReplaySkip> {
    let argv = value["argv_redacted"]
        .as_array()
        .ok_or_else(|| ReplaySkip::MalformedRecord {
            detail: "argv_redacted missing".to_owned(),
        })?;
    let mut parts = Vec::with_capacity(argv.len());
    for element in argv {
        let text = element
            .as_str()
            .ok_or_else(|| ReplaySkip::MalformedRecord {
                detail: "argv element not a string".to_owned(),
            })?;
        // RawBytes escapes non-ASCII, control bytes and backslashes.
        // Display escapes are never executable bytes.
        if !unchanged_display(text) {
            return Err(ReplaySkip::RedactedArgv);
        }
        parts.push(text);
    }
    let Some(&first) = parts.first().filter(|word| !word.trim().is_empty()) else {
        return Err(ReplaySkip::MalformedRecord {
            detail: "missing command".into(),
        });
    };
    if !known_invocation(value) {
        return Err(ReplaySkip::MalformedRecord {
            detail: "unsupported invocation schema or tool".into(),
        });
    }
    if value["argv_correlation"].as_u64()
        != Some(argv_correlation(parts.iter().map(|word| word.as_bytes())))
    {
        return Err(ReplaySkip::RedactedArgv);
    }
    let input = match value.get("argv_encoding") {
        Some(encoding) if encoding == "literal-argv.v1" => ReplayInput::Literal {
            program: first.to_owned(),
            args: parts[1..].iter().map(|&word| word.to_owned()).collect(),
        },
        // The original B002 hook captured exactly one shell command.
        // An unmarked vector has no such interpretation, even with a digest.
        None if value["schema_version"] == 1
            && value.get("timing").is_none()
            && parts.len() == 1 =>
        {
            ReplayInput::LegacyShell(first.to_owned())
        }
        _ => return Err(ReplaySkip::RedactedArgv),
    };
    let cwd = value["cwd_redacted"]
        .as_str()
        .ok_or_else(|| ReplaySkip::MalformedRecord {
            detail: "cwd_redacted missing".to_owned(),
        })?
        .to_owned();
    if !unchanged_display(&cwd) || !std::path::Path::new(&cwd).is_absolute() {
        return Err(ReplaySkip::RedactedArgv);
    }
    Ok(ReplayCommand {
        input,
        cwd,
        recorded_outcome: recorded_outcome(value)
            .ok_or_else(|| ReplaySkip::MalformedRecord {
                detail: "outcome fields missing or invalid".into(),
            })?
            .comparable()
            .ok_or(ReplaySkip::IncomparableOutcome)?,
        recorded_duration_ms: value["duration_ms"].as_u64().ok_or_else(|| {
            ReplaySkip::MalformedRecord {
                detail: "duration_ms missing or invalid".into(),
            }
        })?,
    })
}

fn known_invocation(value: &serde_json::Value) -> bool {
    value["schema"] == "rabs.invocation-record"
        && (value["schema_version"] == 1 || value["schema_version"] == INVOCATION_RECORD_VERSION)
        && value["tool"]
            .as_str()
            .and_then(ToolKind::from_str_name)
            .is_some()
}

/// The supervisor observes only the outer process. A numeric-only legacy
/// signal is still useful as a shell status, including the old 255 -> 127
/// mapping, but cannot establish a signal or a tool-level comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordedOutcome {
    wait: Option<NormalizedOutcome>,
    status: i32,
    collection_failed: bool,
    deadline: bool,
}

impl RecordedOutcome {
    /// The exact outcome of the tool, if the record establishes one. The
    /// supervised child is a shell around the tool. It turns a tool's death by
    /// signal N into its own exit 128+N, a number the tool can also choose.
    fn comparable(self) -> Option<NormalizedOutcome> {
        self.wait.filter(|wait| {
            !self.collection_failed
                && !self.deadline
                && !matches!(wait, NormalizedOutcome::Exited(129..=192))
        })
    }

    fn green(self) -> bool {
        self.comparable() == Some(NormalizedOutcome::Exited(0))
    }
}

fn recorded_outcome(value: &serde_json::Value) -> Option<RecordedOutcome> {
    if !known_invocation(value) {
        return None;
    }
    let number = i32::try_from(value["outcome_value"].as_i64()?).ok()?;
    let kind = value["outcome_kind"].as_str()?;
    if value["schema_version"] == 1 {
        if [
            "wait_scope",
            "delivery",
            "wrapper_exit_code",
            "deadline_enforced",
        ]
        .iter()
        .any(|key| value.get(*key).is_some())
        {
            return None;
        }
        let status = match kind {
            "exited" if (0..=255).contains(&number) => number,
            "signaled" if (1..=127).contains(&number) => 128 + number,
            _ => return None,
        };
        // The v1 recorder replaced a failed collection with exit 102.
        return Some(RecordedOutcome {
            wait: (status <= 128 && status != 102).then_some(NormalizedOutcome::Exited(status)),
            status,
            collection_failed: false,
            deadline: false,
        });
    }
    if value["schema_version"] != INVOCATION_RECORD_VERSION {
        return None;
    }
    let (status, wait) = match (value["wait_scope"].as_str()?, kind) {
        ("supervised_child", "exited") if (0..=255).contains(&number) => {
            (number, Some(NormalizedOutcome::Exited(number)))
        }
        ("supervised_child", "signaled") if (1..=64).contains(&number) => {
            (128 + number, Some(NormalizedOutcome::Signaled(number)))
        }
        ("unobserved", "shell_status") if (0..=255).contains(&number) => (number, None),
        _ => return None,
    };
    let wrapper = value["wrapper_exit_code"].as_i64()?;
    let collection_failed = match value["delivery"].as_str()? {
        "completed" if wrapper == i64::from(status) => false,
        // A pending diagnostic can preserve a failing payload's status when
        // other results are complete. Neither form proves successful delivery.
        "collection_error" if wrapper == 102 || (status != 0 && wrapper == i64::from(status)) => {
            true
        }
        _ => return None,
    };
    let deadline = value["deadline_enforced"].as_bool()?;
    if deadline && status != 137 {
        return None;
    }
    Some(RecordedOutcome {
        wait,
        status,
        collection_failed,
        deadline,
    })
}

/// Availability: did this path SERVE the invocation from its cache, or
/// did it run the tool? (The stock path always runs; candidates report
/// hits — Stage 1's "would we have hit?" question.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// The tool actually executed.
    Executed,
    /// Served from the path's cache without executing.
    CacheHit,
    /// The path REFUSED the invocation (typed unavailability — e.g. a
    /// candidate that cannot key this command yet).
    Unavailable,
}

/// What one path observed for one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathObservation {
    /// Which path produced this (the trait impl's name).
    pub path_name: String,
    /// Availability classification.
    pub availability: Availability,
    /// Outcome with signal-vs-exit preserved (`None` iff unavailable).
    pub outcome: Option<NormalizedOutcome>,
    /// Correlation digest over stdout bytes.
    pub stdout_digest: u64,
    /// Correlation digest over stderr bytes.
    pub stderr_digest: u64,
    /// Wall-clock duration of THIS replay in milliseconds.
    pub duration_ms: u64,
}

struct StreamSummary {
    digest: u64,
    bytes: u64,
}

/// Compare every byte, including binary output and unterminated lines.
/// Only the paired benchmark needs to observe diagnostics as bytes arrive.
fn read_replay_stream(
    mut reader: impl std::io::Read,
    mut observe: impl FnMut(&[u8]),
) -> std::io::Result<StreamSummary> {
    let mut buffer = [0_u8; 16 * 1024];
    let mut hash = rabs_protocol::redaction::CorrelationHash::default();
    let mut bytes = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let chunk = &buffer[..count];
        observe(chunk);
        hash.update(chunk);
        bytes = bytes.saturating_add(count as u64);
    }
    Ok(StreamSummary {
        digest: hash.finish(),
        bytes,
    })
}

/// One execution path the runner can drive. The stock path and every
/// RABS candidate implement exactly this.
pub trait ExecutionPath {
    /// The name recorded in observations and divergence records.
    fn name(&self) -> &str;
    /// Execute (or serve) one invocation and report what happened.
    fn execute(&mut self, invocation: &ReplayCommand) -> PathObservation;
}

/// The stock path: run the command for real, exactly as recorded.
#[derive(Debug, Default)]
pub struct StockPath;

impl ExecutionPath for StockPath {
    fn name(&self) -> &str {
        "stock"
    }

    fn execute(&mut self, invocation: &ReplayCommand) -> PathObservation {
        crate::shadow_pipeline::really_execute(self.name(), invocation)
    }
}

/// The typed comparison of one invocation across two paths — the
/// divergence-corpus row. `diverged()` is derived, never stored, so a
/// row cannot claim agreement its fields contradict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceRecord {
    /// The replayed command (redaction-clean by construction).
    pub command: String,
    /// Baseline path name (conventionally "stock").
    pub baseline_path: String,
    /// Candidate path name.
    pub candidate_path: String,
    /// Availability on each side.
    pub baseline_availability: Availability,
    /// Candidate availability.
    pub candidate_availability: Availability,
    /// Whether the OUTCOME (exit/signal metadata) diverged.
    pub outcome_diverged: bool,
    /// Whether stdout digests diverged.
    pub stdout_diverged: bool,
    /// Whether stderr digests diverged.
    pub stderr_diverged: bool,
    /// Baseline duration (ms).
    pub baseline_duration_ms: u64,
    /// Candidate duration (ms).
    pub candidate_duration_ms: u64,
}

impl DivergenceRecord {
    /// Whether ANY compared dimension diverged. Availability is a
    /// difference, not a divergence: a candidate cache HIT with
    /// identical results is the goal state, and a typed
    /// `Unavailable` is a refusal (counted separately upstream).
    #[must_use]
    pub const fn diverged(&self) -> bool {
        self.outcome_diverged || self.stdout_diverged || self.stderr_diverged
    }
}

/// Compare one invocation's observations across baseline and candidate.
#[must_use]
pub fn compare(
    invocation: &ReplayCommand,
    baseline: &PathObservation,
    candidate: &PathObservation,
) -> DivergenceRecord {
    DivergenceRecord {
        command: invocation.command(),
        baseline_path: baseline.path_name.clone(),
        candidate_path: candidate.path_name.clone(),
        baseline_availability: baseline.availability,
        candidate_availability: candidate.availability,
        outcome_diverged: baseline.outcome != candidate.outcome,
        stdout_diverged: baseline.stdout_digest != candidate.stdout_digest,
        stderr_diverged: baseline.stderr_digest != candidate.stderr_digest,
        baseline_duration_ms: baseline.duration_ms,
        candidate_duration_ms: candidate.duration_ms,
    }
}

/// Serialize one divergence record as its NDJSON corpus line.
#[must_use]
pub fn divergence_to_ndjson(record: &DivergenceRecord) -> String {
    let availability = |a: Availability| match a {
        Availability::Executed => "executed",
        Availability::CacheHit => "cache-hit",
        Availability::Unavailable => "unavailable",
    };
    serde_json::json!({
        "schema": "rabs.replay-divergence",
        "schema_version": 1,
        "command": record.command,
        "baseline_path": record.baseline_path,
        "candidate_path": record.candidate_path,
        "baseline_availability": availability(record.baseline_availability),
        "candidate_availability": availability(record.candidate_availability),
        "outcome_diverged": record.outcome_diverged,
        "stdout_diverged": record.stdout_diverged,
        "stderr_diverged": record.stderr_diverged,
        "diverged": record.diverged(),
        "baseline_duration_ms": record.baseline_duration_ms,
        "candidate_duration_ms": record.candidate_duration_ms,
    })
    .to_string()
}

/// Session-level replay summary: what ran, what was skipped and WHY,
/// what diverged. Skips are first-class — a session summary that hid
/// them would overstate coverage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionReport {
    /// Divergence rows, one per replayed invocation.
    pub rows: Vec<DivergenceRecord>,
    /// Records skipped as redacted.
    pub skipped_redacted: usize,
    /// Rows retained in the cohort without a comparable observed outcome.
    pub skipped_incomparable: usize,
    /// Records skipped as malformed.
    pub skipped_malformed: usize,
}

impl SessionReport {
    /// Rows that diverged.
    #[must_use]
    pub fn divergences(&self) -> usize {
        self.rows.iter().filter(|r| r.diverged()).count()
    }
}

/// Replay a whole recorded session (B002 NDJSON lines) under a baseline
/// and a candidate path, producing the session report.
pub fn replay_session(
    corpus_lines: &[&str],
    baseline: &mut dyn ExecutionPath,
    candidate: &mut dyn ExecutionPath,
) -> SessionReport {
    let mut report = SessionReport::default();
    for line in corpus_lines {
        let invocation = match parse_corpus_line(line) {
            Ok(invocation) => invocation,
            Err(ReplaySkip::IncomparableOutcome) => {
                report.skipped_incomparable += 1;
                continue;
            }
            Err(ReplaySkip::RedactedArgv) => {
                report.skipped_redacted += 1;
                continue;
            }
            Err(ReplaySkip::MalformedRecord { .. }) => {
                report.skipped_malformed += 1;
                continue;
            }
        };
        let base = baseline.execute(&invocation);
        let cand = candidate.execute(&invocation);
        report.rows.push(compare(&invocation, &base, &cand));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::invocation_record::InvocationRecord;
    use rabs_protocol::raw_bytes::RawBytes;
    use rabs_protocol::redaction::{REDACTED, correlation_hash};

    #[test]
    fn replay_stream_retries_interruption_but_rejects_a_partial_read_failure() {
        struct Pipe {
            step: usize,
            fail: bool,
        }
        impl std::io::Read for Pipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 | 3 => Err(std::io::ErrorKind::Interrupted.into()),
                    2 => {
                        buf[..2].copy_from_slice(b"a\0");
                        Ok(2)
                    }
                    4 if self.fail => Err(std::io::ErrorKind::BrokenPipe.into()),
                    4 => {
                        buf[0] = 0xff;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        let mut observed = Vec::new();
        let summary = read_replay_stream(
            Pipe {
                step: 0,
                fail: false,
            },
            |chunk| {
                observed.extend_from_slice(chunk);
            },
        )
        .unwrap();
        assert_eq!(observed, b"a\0\xff");
        assert_eq!(summary.bytes, 3);
        assert_eq!(summary.digest, correlation_hash(b"a\0\xff"));
        let result = read_replay_stream(
            Pipe {
                step: 0,
                fail: true,
            },
            |_| {},
        );
        assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe));

        let empty = read_replay_stream(std::io::empty(), |_| unreachable!()).unwrap();
        assert_eq!(empty.bytes, 0);
        assert_eq!(empty.digest, correlation_hash(&[]));
    }

    /// Encode a v2 record with literal argv and a completed, supervised wait.
    fn spool_line(record: &InvocationRecord) -> String {
        let (outcome_kind, outcome_value) = match record.outcome {
            NormalizedOutcome::Exited(code) => ("exited", code),
            NormalizedOutcome::Signaled(signal) => ("signaled", signal),
        };
        serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": record.schema_version,
            "argv_encoding": "literal-argv.v1",
            "tool": record.tool.as_str(),
            "argv_correlation": record.argv_correlation,
            "argv_redacted": record.argv_redacted,
            "env_correlation": record.env_correlation,
            "env_redacted": record.env_redacted,
            "cwd_redacted": record.cwd_redacted,
            "outcome_kind": outcome_kind,
            "outcome_value": outcome_value,
            "wait_scope": "supervised_child",
            "wrapper_exit_code": if outcome_kind == "signaled" { 128 + outcome_value } else { outcome_value },
            "delivery": "completed",
            "deadline_enforced": false,
            "duration_ms": record.duration_ms,
        })
        .to_string()
    }

    fn observed_line(command: &str, outcome: NormalizedOutcome) -> String {
        let argv = ["/bin/sh", "-c", command].map(RawBytes::from);
        spool_line(&InvocationRecord::capture(
            ToolKind::CargoWholeCommand,
            &argv,
            &[],
            &RawBytes::from("/tmp"),
            "",
            outcome,
            10,
        ))
    }

    /// Historical B002 rows used one shell string without argv_encoding.
    pub(super) fn record_line(command: &str, outcome: NormalizedOutcome) -> String {
        let argv = [RawBytes::from(command)];
        let env: [(RawBytes, RawBytes); 0] = [];
        let record = InvocationRecord::capture(
            ToolKind::CargoWholeCommand,
            &argv,
            &env,
            &RawBytes::from("/tmp"),
            "",
            outcome,
            10,
        );
        let (kind, code) = match outcome {
            NormalizedOutcome::Exited(code) => ("exited", code),
            NormalizedOutcome::Signaled(signal) => ("signaled", signal),
        };
        serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": 1,
            "tool": record.tool.as_str(),
            "argv_correlation": record.argv_correlation,
            "argv_redacted": record.argv_redacted,
            "cwd_redacted": record.cwd_redacted,
            "outcome_kind": kind,
            "outcome_value": code,
            "duration_ms": record.duration_ms,
        })
        .to_string()
    }

    /// A candidate that serves everything from "cache" with recorded
    /// results — the divergence-free goal state.
    struct FaithfulCandidate {
        stock: StockPath,
    }
    impl ExecutionPath for FaithfulCandidate {
        fn name(&self) -> &str {
            "faithful-candidate"
        }
        fn execute(&mut self, invocation: &ReplayCommand) -> PathObservation {
            let mut observation = self.stock.execute(invocation);
            observation.path_name = self.name().to_owned();
            observation.availability = Availability::CacheHit;
            observation
        }
    }

    /// A candidate that lies about stdout — must show up as divergence.
    struct LyingCandidate;
    impl ExecutionPath for LyingCandidate {
        fn name(&self) -> &str {
            "lying-candidate"
        }
        fn execute(&mut self, _invocation: &ReplayCommand) -> PathObservation {
            PathObservation {
                path_name: self.name().to_owned(),
                availability: Availability::CacheHit,
                outcome: Some(NormalizedOutcome::Exited(0)),
                stdout_digest: 0xDEAD,
                stderr_digest: 0xBEEF,
                duration_ms: 1,
            }
        }
    }

    #[test]
    fn b007_literal_words_round_trip_but_presentation_bytes_cannot_execute() {
        let line = |word: &str| {
            let argv = ["printf", "<%s>", word, ""].map(RawBytes::from);
            let record = InvocationRecord::capture(
                ToolKind::CargoWholeCommand,
                &argv,
                &[],
                &RawBytes::from("/tmp"),
                "",
                NormalizedOutcome::Exited(0),
                1,
            );
            serde_json::from_str::<serde_json::Value>(&spool_line(&record)).unwrap()
        };
        let mut valid = line("two 'words' $HOME");
        let invocation = parse_corpus_line(&valid.to_string()).unwrap();
        let result = StockPath.execute(&invocation);
        assert_eq!(result.outcome, Some(NormalizedOutcome::Exited(0)));
        assert_eq!(
            result.stdout_digest,
            correlation_hash(b"<two 'words' $HOME><>")
        );
        valid["argv_redacted"][2] = "changed".into();
        for rejected in [valid, line("é"), line("a\\b"), line("a\nb"), line(REDACTED)] {
            assert_eq!(
                parse_corpus_line(&rejected.to_string()),
                Err(ReplaySkip::RedactedArgv)
            );
        }
    }

    #[test]
    fn b007_only_an_intact_legacy_shell_command_can_replay_without_an_encoding() {
        let command = "printf '%s' 'two words'";
        let line = record_line(command, NormalizedOutcome::Exited(0));
        assert_eq!(parse_corpus_line(&line).unwrap().command(), command);
        let valid: serde_json::Value = serde_json::from_str(&line).unwrap();
        let mut unmarked = valid.clone();
        unmarked["argv_redacted"] = serde_json::json!(["printf", "two words"]);
        unmarked["argv_correlation"] = correlation_hash(b"printf\0two words\0").into();
        let mut rejected = vec![unmarked.to_string()];
        // A v2 command missing its encoding must never gain shell semantics,
        // even if the remaining word happens to carry an intact digest.
        let mut missing_encoding = valid.clone();
        missing_encoding["schema_version"] = 2.into();
        missing_encoding["wait_scope"] = "supervised_child".into();
        missing_encoding["delivery"] = "completed".into();
        missing_encoding["wrapper_exit_code"] = 0.into();
        missing_encoding["deadline_enforced"] = false.into();
        rejected.push(missing_encoding.to_string());
        for (field, value) in [
            ("argv_correlation", serde_json::Value::Null),
            ("argv_correlation", 9.into()),
            ("argv_encoding", "future-format".into()),
            ("timing", serde_json::json!({"version": 2})),
            ("cwd_redacted", "~/work".into()),
            ("cwd_redacted", "relative".into()),
            ("cwd_redacted", "/work/\\xff".into()),
            ("cwd_redacted", format!("/{REDACTED}").into()),
        ] {
            let mut record = valid.clone();
            record[field] = value;
            rejected.push(record.to_string());
        }
        struct NeverRun;
        impl ExecutionPath for NeverRun {
            fn name(&self) -> &str {
                "unexpected"
            }
            fn execute(&mut self, _: &ReplayCommand) -> PathObservation {
                panic!("rejected command reached an execution path")
            }
        }
        let lines: Vec<_> = rejected.iter().map(String::as_str).collect();
        let report = replay_session(&lines, &mut NeverRun, &mut NeverRun);
        assert!(report.rows.is_empty());
        assert_eq!(report.skipped_redacted, rejected.len());
        assert_eq!(report.skipped_malformed, 0);
    }

    #[test]
    fn wait_scope_and_delivery_survive_replay_admission() {
        use serde_json::Value;
        for outcome in [
            NormalizedOutcome::Exited(102),
            NormalizedOutcome::Exited(128),
            NormalizedOutcome::Exited(255),
            NormalizedOutcome::Signaled(9),
        ] {
            let line = observed_line("true", outcome);
            assert_eq!(parse_corpus_line(&line).unwrap().recorded_outcome, outcome);
        }
        // The shell's exit is known, but not whether its tool was killed.
        for status in [129, 137, 143, 192] {
            let line = observed_line("true", NormalizedOutcome::Exited(status));
            assert_eq!(
                parse_corpus_line(&line),
                Err(ReplaySkip::IncomparableOutcome)
            );
            let row: Value = serde_json::from_str(&line).unwrap();
            let outcome = recorded_outcome(&row).unwrap();
            assert_eq!(outcome.wait, Some(NormalizedOutcome::Exited(status)));
            assert!(!outcome.green());
        }
        for (legacy, status) in [
            (NormalizedOutcome::Exited(102), 102),
            (NormalizedOutcome::Exited(137), 137),
            (NormalizedOutcome::Signaled(9), 137),
            (NormalizedOutcome::Signaled(127), 255),
        ] {
            let line = record_line("true", legacy);
            assert_eq!(
                parse_corpus_line(&line),
                Err(ReplaySkip::IncomparableOutcome)
            );
            let row: Value = serde_json::from_str(&line).unwrap();
            let outcome = recorded_outcome(&row).unwrap();
            assert_eq!(outcome.status, status);
            assert_eq!(outcome.comparable(), None);
        }

        let valid = observed_line("true", NormalizedOutcome::Exited(0));
        let mut failed: Value = serde_json::from_str(&valid).unwrap();
        failed["delivery"] = "collection_error".into();
        failed["wrapper_exit_code"] = 102.into();
        let mut deadline: Value =
            serde_json::from_str(&observed_line("true", NormalizedOutcome::Signaled(9))).unwrap();
        deadline["deadline_enforced"] = true.into();
        let mut unknown: Value = serde_json::from_str(&valid).unwrap();
        unknown["wait_scope"] = "unobserved".into();
        unknown["outcome_kind"] = "shell_status".into();
        for row in [&failed, &deadline, &unknown] {
            assert!(!recorded_outcome(row).unwrap().green());
            assert_eq!(
                parse_corpus_line(&row.to_string()),
                Err(ReplaySkip::IncomparableOutcome)
            );
        }
        let report = replay_session(
            &[
                &valid,
                &failed.to_string(),
                &deadline.to_string(),
                &unknown.to_string(),
            ],
            &mut StockPath,
            &mut FaithfulCandidate { stock: StockPath },
        );
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.skipped_incomparable, 3);
        assert_eq!(report.skipped_malformed + report.skipped_redacted, 0);
    }

    #[test]
    fn pending_diagnostics_keep_the_payload_failure_without_replaying_it() {
        let line = observed_line("false", NormalizedOutcome::Exited(101));
        let mut row: serde_json::Value = serde_json::from_str(&line).unwrap();
        row["delivery"] = "collection_error".into();
        let observed = recorded_outcome(&row).unwrap();
        assert!(observed.collection_failed);
        assert_eq!(observed.status, 101);
        assert!(!observed.green());
        assert_eq!(
            parse_corpus_line(&row.to_string()),
            Err(ReplaySkip::IncomparableOutcome)
        );
        for invalid in [0, 100, 103] {
            row["wrapper_exit_code"] = invalid.into();
            assert!(recorded_outcome(&row).is_none());
        }
    }

    #[test]
    fn b007_malformed_records_cannot_supply_a_default_duration_or_a_wrapped_success() {
        let line = observed_line("true", NormalizedOutcome::Exited(0));
        let valid: serde_json::Value = serde_json::from_str(&line).unwrap();
        for (field, value) in [
            ("schema", "unexpected".into()),
            ("schema_version", 1.into()),
            ("schema_version", 3.into()),
            ("wait_scope", "unobserved".into()),
            ("wrapper_exit_code", 137.into()),
            ("delivery", "collection_error".into()),
            ("deadline_enforced", true.into()),
            ("deadline_enforced", serde_json::Value::Null),
            ("tool", "unknown".into()),
            ("outcome_kind", "signaled".into()),
            ("outcome_value", (-1).into()),
            ("outcome_value", (1_u64 << 32).into()),
            ("duration_ms", serde_json::Value::Null),
        ] {
            let mut record = valid.clone();
            record[field] = value;
            assert!(
                matches!(
                    parse_corpus_line(&record.to_string()),
                    Err(ReplaySkip::MalformedRecord { .. })
                ),
                "{field}"
            );
        }
    }

    #[test]
    fn b005_stock_replay_is_bit_faithful_across_runs() {
        // THE acceptance: a recorded session replays against the stock
        // path with byte-identical results run over run (deterministic
        // commands; digests + outcomes + NDJSON rows all equal).
        let lines = [
            record_line("true", NormalizedOutcome::Exited(0)),
            record_line("echo replay-fidelity", NormalizedOutcome::Exited(0)),
            record_line("sh -c 'exit 101'", NormalizedOutcome::Exited(101)),
        ];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let run = |_tag: &str| {
            let mut baseline = StockPath;
            let mut candidate = FaithfulCandidate { stock: StockPath };
            replay_session(&refs, &mut baseline, &mut candidate)
        };
        let first = run("a");
        let second = run("b");
        assert_eq!(first.rows.len(), 3);
        assert_eq!(first.skipped_redacted + first.skipped_malformed, 0);
        // Bit-faithful: identical rows across runs (timings excluded —
        // compare every field that carries result identity).
        for (a, b) in first.rows.iter().zip(&second.rows) {
            assert_eq!(a.command, b.command);
            assert_eq!(a.outcome_diverged, b.outcome_diverged);
            assert_eq!(a.stdout_diverged, b.stdout_diverged);
            assert_eq!(a.stderr_diverged, b.stderr_diverged);
        }
        // And the faithful candidate diverges NOWHERE while hitting
        // cache everywhere — availability difference is not divergence.
        for row in &first.rows {
            assert!(!row.diverged(), "faithful candidate diverged: {row:?}");
            assert_eq!(row.candidate_availability, Availability::CacheHit);
            assert_eq!(row.baseline_availability, Availability::Executed);
        }
    }

    #[test]
    fn b005_outcomes_replay_with_signal_vs_exit_preserved() {
        // The DIRECT child is what Rust observes, so the recorded
        // command must BE the signaling tool for the true terminal
        // condition to surface: one shell layer, `kill -9 $$` kills
        // that very shell, and waitpid reports Signaled(9).
        let lines = [observed_line("kill -9 $$", NormalizedOutcome::Signaled(9))];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut baseline = StockPath;
        let invocation = parse_corpus_line(refs[0]).unwrap();
        assert_eq!(invocation.recorded_outcome, NormalizedOutcome::Signaled(9));
        let observation = baseline.execute(&invocation);
        assert_eq!(
            observation.outcome,
            Some(NormalizedOutcome::Signaled(9)),
            "a SIGKILLed replay is observed as signaled, never 137"
        );

        // A recording that NESTS a shell inside the supervised `sh -c`
        // surfaces POSIX's 128+N convention instead: dash never re-raises,
        // so the outer shell exits normally with code 137 and that IS the
        // faithful observation of what ran (bd-xbux4 root cause — not a
        // worker regression; verified identical on local + all workers).
        // It says nothing certain about the tool inside, so the record
        // itself is not admitted.
        let nested = "sh -c 'kill -9 $$'; exit $?";
        assert_eq!(
            parse_corpus_line(&observed_line(nested, NormalizedOutcome::Exited(137))),
            Err(ReplaySkip::IncomparableOutcome)
        );
        let nested_observation = baseline.execute(&ReplayCommand {
            input: ReplayInput::Literal {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), nested.into()],
            },
            ..invocation
        });
        assert_eq!(
            nested_observation.outcome,
            Some(NormalizedOutcome::Exited(137)),
            "nested shells convert child SIGKILL into exit 128+N by POSIX"
        );
    }

    #[test]
    fn b005_divergence_rows_name_the_dimension_and_emit_the_corpus_format() {
        let lines = [record_line("echo hello", NormalizedOutcome::Exited(0))];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut baseline = StockPath;
        let mut candidate = LyingCandidate;
        let report = replay_session(&refs, &mut baseline, &mut candidate);
        assert_eq!(report.divergences(), 1);
        let row = &report.rows[0];
        assert!(row.stdout_diverged && row.stderr_diverged);
        assert!(!row.outcome_diverged, "exit 0 matched");
        let line = divergence_to_ndjson(row);
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["schema"], "rabs.replay-divergence");
        assert_eq!(parsed["diverged"], true);
        assert_eq!(parsed["stdout_diverged"], true);
        assert_eq!(parsed["outcome_diverged"], false);
        assert_eq!(parsed["baseline_path"], "stock");
        assert_eq!(parsed["candidate_path"], "lying-candidate");
    }

    #[test]
    fn b005_redacted_and_malformed_records_skip_with_typed_reasons() {
        // A command whose argv redaction ALTERED the bytes cannot
        // replay: the true command is not in the corpus.
        let secret = record_line(
            "cargo publish --token=tok_live_secret",
            NormalizedOutcome::Exited(0),
        );
        assert_eq!(parse_corpus_line(&secret), Err(ReplaySkip::RedactedArgv));
        assert!(matches!(
            parse_corpus_line("not json at all"),
            Err(ReplaySkip::MalformedRecord { .. })
        ));
        // Session accounting keeps skips first-class.
        let ok = record_line("true", NormalizedOutcome::Exited(0));
        let lines = [secret.as_str(), "not json at all", ok.as_str()];
        let mut baseline = StockPath;
        let mut candidate = FaithfulCandidate { stock: StockPath };
        let report = replay_session(&lines, &mut baseline, &mut candidate);
        assert_eq!(report.skipped_redacted, 1);
        assert_eq!(report.skipped_malformed, 1);
        assert_eq!(report.rows.len(), 1);
    }
}
