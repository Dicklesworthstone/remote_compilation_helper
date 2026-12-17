//! The dependency shadow-comparison pipeline (bead K008; trust-ladder
//! Stage 2 driving Stage 3's sampling switch).
//!
//! [`crate::StockPath`] replays the authoritative stock execution;
//! [`ShadowServingPath`] replays the RABS dependency-serving CANDIDATE
//! path: a [`ShadowServingBackend`] decides per invocation whether the
//! request would be SERVED from the published cache or executed
//! PRIVATELY as fresh shadow evidence (the sampling gate itself lives
//! store-side in `rabs-cas::serving_sample_gate`; here it is a pluggable
//! decision so this crate stays protocol-only).
//!
//! [`run_shadow_pipeline`] automates the whole comparison over a B002
//! corpus: stock vs candidate per record, typed
//! [`crate::DivergenceRecord`] rows, skips first-class — and classifies
//! every divergence by what it means downstream:
//!
//! - a SERVED result that diverges from stock is an instant-quarantine
//!   input (`quarantine_required`, consumed by
//!   `rabs_cas::serving_sample_gate::quarantine_served_divergence`);
//! - a PRIVATELY EXECUTED result that diverges from stock counts in
//!   `private_divergences` (evidence quality problem, not a serving
//!   soundness incident).
//!
//! Availability is still a difference, never a divergence: a cache HIT
//! with byte-identical results is the goal state.

use rabs_protocol::invocation_record::NormalizedOutcome;
use std::process::{Command, ExitStatus, Stdio};

use crate::{
    Availability, ExecutionPath, PathObservation, ReplayCommand, ReplayInput, SessionReport,
    StockPath, replay_session,
};

/// Path name recorded for the candidate side of the shadow comparison.
pub const SHADOW_SERVING_PATH_NAME: &str = "shadow-sampled-serving";

/// Per-invocation serving decision (the sampling switch, abstracted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServingDecision {
    /// Attempt to serve from the published cache.
    ServeFromCache,
    /// Execute privately as fresh shadow evidence.
    ExecutePrivately,
}

/// The authoritative cached result a backend serves for one invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedObservation {
    /// Cached terminal outcome.
    pub outcome: NormalizedOutcome,
    /// Correlation digest over cached stdout bytes.
    pub stdout_digest: u64,
    /// Correlation digest over cached stderr bytes.
    pub stderr_digest: u64,
}

/// Store-side serving logic behind the candidate path: the sampling
/// gate decision plus the cache lookup. Implementations keep this
/// crate free of storage dependencies.
pub trait ShadowServingBackend {
    /// The sampling-gate decision for one invocation.
    fn decide(&mut self, invocation: &ReplayCommand) -> ServingDecision;
    /// The authoritative cached observation for a serve decision;
    /// `None` is a typed miss that falls back to private execution.
    fn served_observation(&mut self, invocation: &ReplayCommand) -> Option<CachedObservation>;
}

fn stream_command(command: &mut Command) -> std::io::Result<(ExitStatus, u64, u64)> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Drain both pipes concurrently. A child filling stderr before it
    // closes stdout would otherwise block both sides indefinitely.
    let streams = match (child.stdout.take(), child.stderr.take()) {
        (Some(stdout), Some(stderr)) => std::thread::Builder::new()
            .spawn(move || crate::read_replay_stream(stderr, |_| {}))
            .and_then(move |reader| {
                let out = crate::read_replay_stream(stdout, |_| {});
                let err = reader
                    .join()
                    .map_err(|_| std::io::Error::other("stderr reader panicked"))?;
                Ok((out?.digest, err?.digest))
            }),
        _ => Err(std::io::Error::other("missing replay output pipe")),
    };
    // Always reap the child, including on a failed reader or thread start.
    let status = child.wait()?;
    let (stdout, stderr) = streams?;
    Ok((status, stdout, stderr))
}

/// Execute the invocation in the recorded working directory, shared
/// by the stock path and every private-execution fallback so stock and
/// candidates observe under identical mechanics.
pub(crate) fn really_execute(path_name: &str, invocation: &ReplayCommand) -> PathObservation {
    let started = std::time::Instant::now();
    let mut command = match &invocation.input {
        ReplayInput::LegacyShell(script) => {
            let mut command = std::process::Command::new("sh");
            command.arg("-c").arg(script);
            command
        }
        ReplayInput::Literal { program, args } => {
            let mut command = std::process::Command::new(program);
            command.args(args);
            command
        }
    };
    let output = stream_command(command.current_dir(&invocation.cwd));
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match output {
        // A legacy shell cannot distinguish an inaccessible/missing tool
        // from a program that itself exited 126/127. A direct spawn can.
        Ok((status, stdout_digest, stderr_digest))
            if !matches!(&invocation.input, ReplayInput::LegacyShell(_))
                || !matches!(status.code(), Some(126 | 127)) =>
        {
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
            PathObservation {
                path_name: path_name.to_owned(),
                availability: Availability::Executed,
                outcome: Some(outcome),
                stdout_digest,
                stderr_digest,
                duration_ms,
            }
        }
        Ok(_) | Err(_) => PathObservation {
            path_name: path_name.to_owned(),
            availability: Availability::Unavailable,
            outcome: None,
            stdout_digest: 0,
            stderr_digest: 0,
            duration_ms,
        },
    }
}

/// The RABS dependency-serving candidate path: serve when the gate says
/// so and the cache has the entry; execute privately otherwise.
pub struct ShadowServingPath<'a> {
    backend: &'a mut dyn ShadowServingBackend,
}

impl std::fmt::Debug for ShadowServingPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowServingPath")
            .field("backend", &SHADOW_SERVING_PATH_NAME)
            .finish()
    }
}

impl<'a> ShadowServingPath<'a> {
    /// Wrap a serving backend as an executable path.
    #[must_use]
    pub fn new(backend: &'a mut dyn ShadowServingBackend) -> Self {
        Self { backend }
    }
}

impl ExecutionPath for ShadowServingPath<'_> {
    fn name(&self) -> &str {
        SHADOW_SERVING_PATH_NAME
    }

    fn execute(&mut self, invocation: &ReplayCommand) -> PathObservation {
        if self.backend.decide(invocation) == ServingDecision::ServeFromCache
            && let Some(cached) = self.backend.served_observation(invocation)
        {
            return PathObservation {
                path_name: SHADOW_SERVING_PATH_NAME.to_owned(),
                availability: Availability::CacheHit,
                outcome: Some(cached.outcome),
                stdout_digest: cached.stdout_digest,
                stderr_digest: cached.stderr_digest,
                // Serving performs no tool work; the wall clock of a
                // hit measures the lookup, reported as zero.
                duration_ms: 0,
            };
        }
        really_execute(SHADOW_SERVING_PATH_NAME, invocation)
    }
}

/// Session-level shadow-pipeline results: the raw comparison session
/// plus the divergence classification downstream gates act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowPipelineReport {
    /// Full stock-vs-candidate comparison session.
    pub session: SessionReport,
    /// Commands whose SERVED result diverged from authoritative stock —
    /// the instant-quarantine inputs.
    pub quarantine_required: Vec<String>,
    /// Divergences observed while executing privately (an evidence
    /// quality problem, never a serving incident).
    pub private_divergences: usize,
}

/// Run the shadow comparison across a whole B002 corpus: every parsed
/// record replays under stock and under the sampled-serving candidate;
/// rows classify into quarantine-required (served-and-diverged) versus
/// private divergences. Skipped records stay first-class in the inner
/// session report.
#[must_use]
pub fn run_shadow_pipeline(
    corpus_lines: &[&str],
    backend: &mut dyn ShadowServingBackend,
) -> ShadowPipelineReport {
    let mut stock = StockPath;
    let mut candidate = ShadowServingPath::new(backend);
    let session = replay_session(corpus_lines, &mut stock, &mut candidate);
    let mut quarantine_required = Vec::new();
    let mut private_divergences = 0_usize;
    for row in &session.rows {
        if !row.diverged() {
            continue;
        }
        if row.candidate_availability == Availability::CacheHit {
            quarantine_required.push(row.command.clone());
        } else {
            private_divergences += 1;
        }
    }
    ShadowPipelineReport {
        session,
        quarantine_required,
        private_divergences,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::redaction::correlation_hash;
    use std::collections::HashMap;

    fn corpus_line(command: &str, code: i32) -> String {
        crate::tests::record_line(command, NormalizedOutcome::Exited(code))
    }

    /// Configurable fake of the coordinator-side gate + cache.
    #[derive(Default)]
    struct FakeBackend {
        force_decision: Option<ServingDecision>,
        cache: HashMap<String, CachedObservation>,
    }

    impl ShadowServingBackend for FakeBackend {
        fn decide(&mut self, _invocation: &ReplayCommand) -> ServingDecision {
            self.force_decision
                .unwrap_or(ServingDecision::ServeFromCache)
        }

        fn served_observation(&mut self, invocation: &ReplayCommand) -> Option<CachedObservation> {
            self.cache.get(&invocation.command()).copied()
        }
    }

    fn cached_for(stdout: &[u8], code: i32) -> CachedObservation {
        CachedObservation {
            outcome: NormalizedOutcome::Exited(code),
            stdout_digest: correlation_hash(stdout),
            stderr_digest: correlation_hash(b""),
        }
    }

    #[test]
    fn private_execution_matches_stock_without_quarantine() {
        let lines = [corpus_line("true", 0), corpus_line("false", 1)];
        let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut backend = FakeBackend {
            force_decision: Some(ServingDecision::ExecutePrivately),
            cache: HashMap::new(),
        };
        let report = run_shadow_pipeline(&line_refs, &mut backend);
        assert_eq!(report.session.rows.len(), 2);
        assert_eq!(report.session.divergences(), 0);
        assert!(report.quarantine_required.is_empty());
        assert_eq!(report.private_divergences, 0);
        assert!(report.session.rows.iter().all(|row| {
            row.candidate_availability == Availability::Executed
                && row.candidate_path == SHADOW_SERVING_PATH_NAME
        }));
    }

    #[test]
    #[cfg(unix)]
    fn failed_spawns_cannot_authorize_a_release_even_when_both_sides_agree() {
        use crate::release_gate::{ReleasePolicy, ReleaseRefusal, evaluate_release_gate};

        let valid = corpus_line("true", 0);
        let mut missing: serde_json::Value =
            serde_json::from_str(&corpus_line("false", 1)).unwrap();
        // A character device can never serve as the working directory.
        missing["cwd_redacted"] = "/dev/null".into();
        let missing = missing.to_string();
        let policy = ReleasePolicy {
            explained: ["false".to_owned()].into(),
            minimum_replayed: 1,
            maximum_skipped_basis_points: 10_000,
        };
        let mut backend = FakeBackend::default();
        let clean = run_shadow_pipeline(&[&valid], &mut backend);
        assert_eq!(
            evaluate_release_gate(&clean, &policy).unwrap().replayed(),
            1
        );
        let missing = missing.as_str();
        for lines in [vec![missing], vec![missing, valid.as_str(), missing]] {
            let report = run_shadow_pipeline(&lines, &mut backend);
            assert_eq!(report.session.rows.len(), lines.len());
            let first = &report.session.rows[0];
            assert_eq!(first.baseline_availability, Availability::Unavailable);
            assert_eq!(first.candidate_availability, Availability::Unavailable);
            assert!(!first.diverged());
            assert_eq!(
                evaluate_release_gate(&report, &policy),
                Err(ReleaseRefusal::IncompleteReplay {
                    commands: vec!["false".into()]
                })
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_missing_executable_is_unavailable_but_a_real_literal_exit_127_is_observed() {
        use crate::release_gate::{ReleasePolicy, ReleaseRefusal, evaluate_release_gate};
        let absent = "/dev/null/missing";
        let legacy = corpus_line(absent, 127);
        let mut literal: serde_json::Value = serde_json::from_str(&legacy).unwrap();
        literal["argv_encoding"] = "literal-argv.v1".into();
        let policy = ReleasePolicy {
            minimum_replayed: 1,
            ..ReleasePolicy::default()
        };
        let mut backend = FakeBackend::default();
        for line in [legacy, literal.to_string()] {
            let run = run_shadow_pipeline(&[&line], &mut backend);
            let row = &run.session.rows[0];
            assert_eq!(row.baseline_availability, Availability::Unavailable);
            assert_eq!(row.candidate_availability, Availability::Unavailable);
            assert!(matches!(
                evaluate_release_gate(&run, &policy),
                Err(ReleaseRefusal::IncompleteReplay { .. })
            ));
        }
        literal["argv_redacted"] = serde_json::json!(["sh", "-c", "exit 127"]);
        literal["argv_correlation"] = correlation_hash(b"sh\0-c\0exit 127\0").into();
        let invocation = crate::parse_corpus_line(&literal.to_string()).unwrap();
        let observed = StockPath.execute(&invocation);
        assert_eq!(observed.availability, Availability::Executed);
        assert_eq!(observed.outcome, Some(NormalizedOutcome::Exited(127)));
    }

    #[test]
    #[cfg(unix)]
    fn replay_stream_drains_full_stderr_before_stdout_and_preserves_binary_tails() {
        let invocation = ReplayCommand {
            input: ReplayInput::Literal {
                program: "sh".to_owned(),
                args: vec![
                    "-ec".to_owned(),
                    "head -c 262144 /dev/zero >&2; printf E >&2; head -c 262144 /dev/zero; printf O; exit 19".to_owned(),
                ],
            },
            cwd: ".".to_owned(),
            recorded_outcome: NormalizedOutcome::Exited(19),
            recorded_duration_ms: 0,
        };
        let stock = StockPath.execute(&invocation);
        let mut backend = FakeBackend::default();
        let private = ShadowServingPath::new(&mut backend).execute(&invocation);
        let mut payload = vec![0_u8; 262144];
        payload.push(b'O');
        let stdout = correlation_hash(&payload);
        payload[262144] = b'E';
        let stderr = correlation_hash(&payload);
        for observed in [stock, private] {
            assert_eq!(observed.availability, Availability::Executed);
            assert_eq!(observed.outcome, Some(NormalizedOutcome::Exited(19)));
            assert_eq!(observed.stdout_digest, stdout);
            assert_eq!(observed.stderr_digest, stderr);
        }
    }

    #[test]
    fn served_hits_agree_and_classify_as_cache_hits() {
        let line = corpus_line("echo k008-shadow", 0);
        let mut backend = FakeBackend {
            force_decision: Some(ServingDecision::ServeFromCache),
            cache: HashMap::from([(
                "echo k008-shadow".to_owned(),
                cached_for(b"k008-shadow\n", 0),
            )]),
        };
        let report = run_shadow_pipeline(std::slice::from_ref(&line.as_str()), &mut backend);
        assert_eq!(report.session.rows.len(), 1);
        let row = &report.session.rows[0];
        assert_eq!(row.candidate_availability, Availability::CacheHit);
        assert!(!row.diverged());
        assert_eq!(row.candidate_duration_ms, 0);
        assert!(report.quarantine_required.is_empty());
    }

    #[test]
    fn divergent_serve_becomes_instant_quarantine_input() {
        let line = corpus_line("echo k008-diverge", 0);

        // A wrong OUTCOME alone quarantines.
        let wrong_outcome = CachedObservation {
            outcome: NormalizedOutcome::Exited(1),
            stdout_digest: correlation_hash(b"k008-diverge\n"),
            stderr_digest: correlation_hash(b""),
        };
        let mut backend = FakeBackend {
            force_decision: Some(ServingDecision::ServeFromCache),
            cache: HashMap::from([("echo k008-diverge".to_owned(), wrong_outcome)]),
        };
        let report = run_shadow_pipeline(std::slice::from_ref(&line.as_str()), &mut backend);
        assert!(report.session.rows[0].diverged());
        assert_eq!(
            report.quarantine_required,
            vec!["echo k008-diverge".to_owned()]
        );
        assert_eq!(report.private_divergences, 0);

        // A wrong STDOUT digest alone also quarantines (byte compare).
        let wrong_stdout = CachedObservation {
            outcome: NormalizedOutcome::Exited(0),
            stdout_digest: correlation_hash(b"different"),
            stderr_digest: correlation_hash(b""),
        };
        let mut backend = FakeBackend {
            force_decision: Some(ServingDecision::ServeFromCache),
            cache: HashMap::from([("echo k008-diverge".to_owned(), wrong_stdout)]),
        };
        let report = run_shadow_pipeline(std::slice::from_ref(&line.as_str()), &mut backend);
        assert_eq!(report.quarantine_required.len(), 1);
    }

    #[test]
    fn serve_miss_falls_back_to_private_execution() {
        let line = corpus_line("true", 0);
        let mut backend = FakeBackend {
            force_decision: Some(ServingDecision::ServeFromCache),
            cache: HashMap::new(), // miss
        };
        let report = run_shadow_pipeline(std::slice::from_ref(&line.as_str()), &mut backend);
        let row = &report.session.rows[0];
        assert_eq!(row.candidate_availability, Availability::Executed);
        assert!(!row.diverged());
        assert!(report.quarantine_required.is_empty());
    }

    #[test]
    fn skipped_records_stay_first_class_in_the_session() {
        let mut backend = FakeBackend::default();
        let lines = ["{\"argv_redacted\": [\"cmd\", \"[REDACTED:secret]\"]}"];
        let report = run_shadow_pipeline(&lines, &mut backend);
        assert_eq!(report.session.rows.len(), 0);
        assert_eq!(report.session.skipped_redacted, 1);
    }
}
