//! Attempt-local source upload diagnostics (bd-xehux.6). Enable with
//! RUST_LOG=rch::source_upload=debug. Never use these observations for
//! admission, release accounting, or deciding whether a command may retry.
//!
//! Join start, sample and end by (local_wrapper_id, pipeline_attempt,
//! worker_id, build_id). Require both boundaries and the advertised number
//! of distinct (root, source, retry) samples. A missing boundary (including
//! a crash), gap, conflicting duplicate or truncated set is incomplete.
//! Never add the end totals to their samples or to the release counts.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;

const TARGET: &str = "rch::source_upload";
const MAX_SAMPLES: usize = 4096;

// Like the shared SSH transport, this scope surrounds one pipeline entry.
// Concurrent root futures are polled in this task, never in the pipe readers.
tokio::task_local! {
    static CURRENT: RefCell<Option<Box<Trace>>>;
}

pub(crate) struct Trace {
    wrapper: String,
    ordinal: usize,
    worker: String,
    build: String,
    planned: Option<usize>,
    synced: Option<usize>,
    samples: BTreeMap<Transfer, Sample>,
    truncated: bool,
}

pub(crate) async fn observe<F: Future>(
    wrapper: &str,
    ordinal: usize,
    worker: &str,
    build: u64,
    pipeline: F,
) -> (F::Output, Option<Box<Trace>>) {
    if !tracing::enabled!(target: TARGET, tracing::Level::DEBUG) {
        return (pipeline.await, None);
    }
    if wrapper.len() > 128 || worker.len() > 256 {
        tracing::debug!(target: TARGET, coverage = "identity_unavailable", "source upload");
        return (pipeline.await, None);
    }
    let trace = Box::new(Trace::new(wrapper, ordinal, worker, build));
    tracing::debug!(
        target: TARGET, event = "start", local_wrapper_id = wrapper,
        pipeline_attempt = ordinal, worker_id = worker, build_id = %trace.build,
        "source upload"
    );
    CURRENT
        .scope(RefCell::new(Some(trace)), async {
            let result = pipeline.await;
            (result, CURRENT.with(|trace| trace.take()))
        })
        .await
}

fn update(f: impl FnOnce(&mut Trace)) {
    let _ = CURRENT.try_with(|current| {
        if let Some(trace) = current.borrow_mut().as_mut() {
            f(trace);
        }
    });
}

pub(crate) fn plan(roots: usize) -> bool {
    let mut enabled = false;
    update(|trace| {
        trace.planned = Some(roots);
        enabled = true;
    });
    enabled
}

pub(crate) fn synced(roots: usize) {
    update(|trace| trace.synced = Some(roots));
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Source {
    Rsync,
    GitArchive,
    WindowsTar,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Self::Rsync => "rsync_protocol",
            Self::GitArchive => "git_archive_payload",
            Self::WindowsTar => "windows_tar_payload",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Transfer {
    root: usize,
    source: Source,
    retry: u32,
}

impl Transfer {
    /// Reserve a slot before spawning the transport. Timeouts and dropped
    /// futures leave it incomplete even if a later retry succeeds.
    pub(super) fn begin(root: Option<usize>, source: Source, retry: u32) -> Option<Self> {
        let key = Self {
            root: root?,
            source,
            retry,
        };
        update(|trace| trace.record(key, Reading::Incomplete, false));
        Some(key)
    }

    pub(super) fn finish(self, reading: Reading, completed: bool) {
        update(|trace| trace.record(self, reading, completed));
    }
}

// A failed rsync can still print a valid counter before exiting. Keep the
// observation even when delivery failed or a later retry succeeds.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Sample {
    reading: Reading,
    completed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Reading {
    Incomplete,
    #[default]
    Missing,
    Invalid,
    Truncated,
    Overflow,
    Conflict,
    Measured(u64),
}

impl Reading {
    fn status(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Truncated => "truncated",
            Self::Overflow => "overflow",
            Self::Conflict => "conflict",
            Self::Measured(_) => "measured",
        }
    }

    fn bytes(self) -> Option<u64> {
        match self {
            Self::Measured(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn parse(value: &str) -> Self {
        let mut bytes = 0u64;
        for (index, group) in value.split(',').enumerate() {
            if group.is_empty()
                || (index > 0 && group.len() != 3)
                || (index == 0 && group.len() > 3 && value.contains(','))
                || !group.bytes().all(|b| b.is_ascii_digit())
            {
                return Self::Invalid;
            }
            for digit in group.bytes() {
                let Some(next) = bytes
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(digit - b'0')))
                else {
                    return Self::Overflow;
                };
                bytes = next;
            }
        }
        Self::Measured(bytes)
    }

    /// Only complete stdout records. The public parser intentionally prefers
    /// structured stats over a conflicting summary and defaults to zero.
    pub(super) fn line(&mut self, line: &str) {
        let line = line.trim();
        let next = if let Some(value) = line.strip_prefix("Total bytes sent:") {
            Self::parse(value.trim())
        } else if line.starts_with("sent ") || line.starts_with("received ") {
            let mut fields = line.split_whitespace();
            let [
                Some(a),
                Some(first),
                Some("bytes"),
                Some(b),
                Some(second),
                Some("bytes"),
            ] = [(); 6].map(|_| fields.next())
            else {
                return;
            };
            match (a, b) {
                ("sent", "received") => Self::parse(first),
                ("received", "sent") => Self::parse(second),
                _ => return,
            }
        } else {
            return;
        };
        *self = match (*self, next) {
            (Self::Missing, _) => next,
            (Self::Measured(a), Self::Measured(b)) if a != b => Self::Conflict,
            (Self::Measured(_), _) => next,
            (previous, _) => previous,
        };
    }

    pub(super) fn buffered(stdout: &[u8]) -> Self {
        if !stdout.is_empty() && !stdout.ends_with(b"\n") {
            return Self::Truncated;
        }
        let mut counter = Self::Missing;
        for line in String::from_utf8_lossy(stdout).lines() {
            counter.line(line);
        }
        counter
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Total {
    status: &'static str,
    bytes: Option<u64>,
}

impl Trace {
    fn new(wrapper: &str, ordinal: usize, worker: &str, build: u64) -> Self {
        Self {
            wrapper: wrapper.to_owned(),
            ordinal,
            worker: worker.to_owned(),
            build: build.to_string(),
            planned: None,
            synced: None,
            samples: BTreeMap::new(),
            truncated: false,
        }
    }

    fn record(&mut self, key: Transfer, reading: Reading, completed: bool) {
        if self.samples.len() >= MAX_SAMPLES && !self.samples.contains_key(&key) {
            self.truncated = true;
            return;
        }
        let next = Sample { reading, completed };
        let previous = self.samples.entry(key).or_insert(Sample {
            reading: Reading::Incomplete,
            completed: false,
        });
        if reading == Reading::Incomplete || *previous == next {
            return;
        }
        if previous.reading == Reading::Incomplete {
            *previous = next;
        } else {
            previous.reading = Reading::Conflict;
            previous.completed &= completed;
        }
        let sample = *previous;
        self.emit(key, sample);
    }

    fn emit(&self, key: Transfer, sample: Sample) {
        tracing::debug!(
            target: TARGET, event = "sample", local_wrapper_id = %self.wrapper,
            pipeline_attempt = self.ordinal, worker_id = %self.worker, build_id = %self.build,
            root = key.root, retry = key.retry, source = key.source.label(),
            direction = "sent", unit = "bytes", status = sample.reading.status(),
            completed = sample.completed, bytes = sample.reading.bytes(), "source upload"
        );
    }

    fn complete(&self) -> bool {
        // All planned ordinals must appear, including paths whose transport
        // supplied no usable stats. Never promote a missing root to zero.
        let Some(count) = self.planned else {
            return false;
        };
        let mut roots = self.samples.keys().map(|key| key.root);
        !self.truncated
            && self.synced == Some(count)
            && (0..count).all(|root| roots.any(|seen| seen == root))
    }

    fn total(&self, source: Source) -> Total {
        let mut sum = None::<u64>;
        let mut exact = self.complete();
        for (key, sample) in &self.samples {
            if key.source != source {
                continue;
            }
            exact &= sample.completed;
            if let Some(bytes) = sample.reading.bytes() {
                let Some(next) = sum.unwrap_or(0).checked_add(bytes) else {
                    return Total {
                        status: "overflow",
                        bytes: None,
                    };
                };
                sum = Some(next);
            } else {
                exact = false;
            }
        }
        let status = match (sum, exact) {
            (None, _) => "unknown",
            (Some(_), false) => "lower_bound",
            (Some(_), true) => "exact",
        };
        Total { status, bytes: sum }
    }

    pub(crate) fn finish(&self, outcome: &'static str) {
        for (&key, &sample) in &self.samples {
            if sample.reading == Reading::Incomplete {
                self.emit(key, sample);
            }
        }
        let rsync = self.total(Source::Rsync);
        let archive = self.total(Source::GitArchive);
        let tar = self.total(Source::WindowsTar);
        tracing::debug!(
            target: TARGET, event = "end", local_wrapper_id = %self.wrapper,
            pipeline_attempt = self.ordinal, worker_id = %self.worker, build_id = %self.build,
            outcome, planned_roots = self.planned, synced_roots = self.synced,
            transfers = self.samples.len(), truncated = self.truncated, roots_complete = self.complete(),
            direction = "sent", unit = "bytes",
            rsync_protocol = rsync.bytes, rsync_status = rsync.status,
            git_archive_payload = archive.bytes, git_archive_status = archive.status,
            windows_tar_payload = tar.bytes, windows_tar_status = tar.status,
            "source upload"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Reading::*;

    fn key(root: usize, retry: u32) -> Transfer {
        Transfer {
            root,
            source: Source::Rsync,
            retry,
        }
    }

    #[test]
    fn counters_require_the_sent_direction_and_consistent_complete_records() {
        for (text, expected) in [
            ("", Missing),
            ("Total bytes received: 99\n", Missing),
            ("Total bytes sent: 0\n", Measured(0)),
            ("received 3 bytes  sent 1,023 bytes\n", Measured(1023)),
            ("Total bytes sent: 1,23\n", Invalid),
            ("Total bytes sent: +3\n", Invalid),
            ("Total bytes sent: 12", Truncated),
            ("Total bytes sent: 18446744073709551616\n", Overflow),
            ("Total bytes sent: 8\nTotal bytes sent: 9\n", Conflict),
            (
                "sent 9 bytes received 4 bytes\nTotal bytes sent: 8\n",
                Conflict,
            ),
            (
                "Total bytes sent: 8\nsent 8 bytes received 4 bytes\n",
                Measured(8),
            ),
        ] {
            assert_eq!(Reading::buffered(text.as_bytes()), expected, "{text}");
        }
    }

    #[test]
    fn missing_partial_duplicate_and_conflicting_roots_never_inflate_a_total() {
        let mut trace = Trace::new("wrapper", 1, "worker", 7);
        let sum = |trace: &Trace| {
            let total = trace.total(Source::Rsync);
            (total.status, total.bytes)
        };
        assert_eq!(sum(&trace), ("unknown", None));
        trace.planned = Some(2);
        trace.record(key(1, 1), Measured(17), true);
        trace.record(key(1, 1), Incomplete, false);
        trace.record(key(1, 1), Measured(17), true);
        assert_eq!(sum(&trace), ("lower_bound", Some(17)));
        trace.synced = Some(2);
        assert_eq!(sum(&trace), ("lower_bound", Some(17)));
        trace.record(key(0, 1), Measured(17), true);
        assert_eq!(sum(&trace), ("exact", Some(34)));
        trace.record(key(0, 1), Measured(9), true);
        trace.record(key(0, 1), Measured(17), true);
        assert_eq!(trace.samples[&key(0, 1)].reading, Conflict);
        assert_eq!(sum(&trace), ("lower_bound", Some(17)));
        trace.record(key(0, 2), Measured(17), true);
        trace.record(key(0, 3), Incomplete, false);
        assert_eq!(sum(&trace), ("lower_bound", Some(34)));
        trace.record(key(0, 3), Missing, true);
        assert_eq!(sum(&trace), ("lower_bound", Some(34)));
    }

    #[test]
    fn no_op_archives_and_repeated_uploads_have_distinct_units_and_checked_sums() {
        let mut trace = Trace::new("wrapper", 1, "worker", 7);
        trace.planned = Some(1);
        trace.synced = Some(1);
        trace.record(key(0, 1), Measured(0), true);
        let archive = Transfer {
            source: Source::GitArchive,
            ..key(0, 1)
        };
        trace.record(archive, Measured(999), true);
        assert_eq!(trace.total(Source::Rsync).bytes, Some(0));
        assert_eq!(trace.total(Source::GitArchive).bytes, Some(999));
        assert_eq!(trace.total(Source::WindowsTar).bytes, None);
        trace.record(key(0, 2), Measured(u64::MAX), true);
        assert_eq!(trace.total(Source::Rsync).bytes, Some(u64::MAX));
        trace.record(key(0, 3), Measured(1), true);
        assert_eq!(trace.total(Source::Rsync).status, "overflow");
        assert_eq!(trace.total(Source::Rsync).bytes, None);
    }

    #[test]
    fn bounded_attempt_retains_the_known_lower_bound() {
        let mut trace = Trace::new("wrapper", 1, "worker", 7);
        trace.planned = Some(MAX_SAMPLES + 1);
        trace.synced = trace.planned;
        for root in 0..=MAX_SAMPLES {
            trace.record(key(root, 1), Measured(1), true);
        }
        assert!(trace.truncated);
        assert_eq!(trace.samples.len(), MAX_SAMPLES);
        assert_eq!(trace.total(Source::Rsync).status, "lower_bound");
        assert_eq!(trace.total(Source::Rsync).bytes, Some(MAX_SAMPLES as u64));
    }

    #[tokio::test]
    async fn early_refusal_and_disabled_tracing_leave_the_pipeline_result_alone() {
        let calls = std::cell::Cell::new(0);
        let pipeline = || async {
            calls.set(calls.get() + 1);
            Err::<(), _>("preflight refused")
        };
        let _logs = tracing::subscriber::set_default(tracing_subscriber::registry());
        let (first, trace) = observe("wrapper", 1, "worker", 7, pipeline()).await;
        let trace = trace.unwrap();
        assert_eq!(trace.planned, None);
        assert!(trace.samples.is_empty());
        assert_eq!(trace.total(Source::Rsync).status, "unknown");
        let _off = tracing::dispatcher::set_default(&tracing::Dispatch::none());
        let (second, trace) = observe("wrapper", 2, "worker", 8, async {
            assert!(!plan(1));
            pipeline().await
        })
        .await;
        assert!(trace.is_none());
        assert_eq!(second, Err("preflight refused"));
        assert_eq!(first, second);
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn streaming_ignores_stderr_and_notices_a_cut_record_and_exhausted_retries() {
        use super::super::{
            TransferRetry, execute_source_rsync_attempt, run_command_streaming_with_retry,
        };
        use std::process::Stdio;
        use std::time::Duration;

        let _logs = tracing::subscriber::set_default(tracing_subscriber::registry());
        let ((), trace) = observe("wrapper", 2, "worker", u64::MAX, async {
            assert!(plan(4));
            for (root, script) in [
                "echo 'Total bytes sent: 777' >&2; echo 'Total bytes sent: 0'",
                "printf 'Total bytes sent: 900'",
                "echo 'Total bytes sent: 23'; echo 'rsync: connection unexpectedly closed (0 bytes received)' >&2; exit 12",
            ]
            .into_iter()
            .enumerate()
            {
                let retry = TransferRetry {
                    config: rch_common::RetryConfig {
                        max_attempts: 2,
                        base_delay_ms: 1,
                        ..Default::default()
                    },
                    upload_root: Some(root),
                    only_before_login: false,
                };
                let result = run_command_streaming_with_retry(
                    retry,
                    "upload",
                    Some(Duration::from_secs(10)),
                    None,
                    || {
                        let mut cmd = tokio::process::Command::new("sh");
                        cmd.args(["-c", script])
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        cmd
                    },
                    |_, _| {},
                )
                .await;
                assert_eq!(result.is_err(), root == 2);
            }
            let mut cmd = tokio::process::Command::new("sh");
            cmd.args(["-c", "echo 'Total bytes sent: 12'; exit 23"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let upload = Transfer::begin(Some(3), Source::Rsync, 1);
            assert!(execute_source_rsync_attempt(cmd, upload).await.is_err());
        })
        .await;
        let trace = trace.unwrap();
        assert_eq!(trace.samples[&key(0, 1)].reading, Measured(0));
        assert_eq!(trace.samples[&key(1, 1)].reading, Truncated);
        for retry in 1..=2 {
            let sample = trace.samples[&key(2, retry)];
            assert!(!sample.completed);
            assert_eq!(sample.reading, Measured(23));
        }
        assert!(!trace.samples[&key(3, 1)].completed);
        assert_eq!(trace.total(Source::Rsync).bytes, Some(58));
        assert_eq!(trace.total(Source::Rsync).status, "lower_bound");
    }
}
