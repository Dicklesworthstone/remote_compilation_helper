//! Test-harness structured-logging standard (bead T053; feeds R001
//! decision receipts and T012 trace minimization).
//!
//! A suite that only prints `ok`/`FAILED` cannot feed shadow reports,
//! divergence corpora, or proof artifacts: the verification program
//! needs machine-readable EVIDENCE. Every RABS suite therefore emits
//! JSON-line records with:
//!
//! - a **causal trace ID** shared by all records of one test;
//! - **build identity** (`build`) resolving every event to the tested artifact;
//! - **attribution** matching the G001 tracing contract
//!   (region/authority/operation/generation/action/attempt) — emitted ONLY when
//!   genuinely known, never fabricated;
//! - **per-step timings** (elapsed µs from test start);
//! - the **seed** for deterministic replays;
//! - a terminal **outcome** record (`pass` | `fail` | `timeout` | `cancelled` |
//!   `skipped`) whose evidence text records what was proven or why it failed.
//!
//! Redaction is built into the emission path: env-shaped fields go through the
//! A007 classifier, path fields through home-redaction, free-text fields and
//! evidence are scrubbed for secret/home-path patterns, and every field is
//! bounded with explicit `truncated` metadata when clipped.
//!
//! This module also implements the real diagnostic parser, equivalent-emitter
//! normalizer, runner terminal record builder, and compliance verifier used by
//! local/DSR test runners and CI acceptance gates.
//!
//! The standard document lives at `docs/rabs-test-log-standard.md`;
//! [`TEST_LOG_STANDARD_VERSION`] pins the record format.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use crate::coverage_ledger::{JsonVal, parse_json};
use crate::redaction::{DataClass, REDACTED, classify_env_key, scrub_url_userinfo};
use crate::release_authorization::default_build_identity;

/// The record-format version (`v` field of every record).
pub const TEST_LOG_STANDARD_VERSION: u32 = 1;

/// Maximum byte budget for a single step field before explicit truncation.
pub const STEP_FIELD_MAX_BYTES: usize = 2048;

/// Maximum byte budget for terminal `evidence` before explicit truncation.
pub const EVIDENCE_MAX_BYTES: usize = 4096;

/// Causal attribution per the G001 tracing contract (absent facets are
/// simply omitted from the record — never fabricated).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CausalAttribution {
    /// Owning region/component.
    pub region: Option<String>,
    /// Authority role (edge/coord/worker).
    pub authority: Option<String>,
    /// Operation ID.
    pub operation: Option<String>,
    /// Sealed generation (D032).
    pub generation: Option<u32>,
    /// Action ID.
    pub action: Option<String>,
    /// Attempt ordinal.
    pub attempt: Option<u32>,
}

impl CausalAttribution {
    /// Whether every optional causal facet is absent (none emitted).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.region.is_none()
            && self.authority.is_none()
            && self.operation.is_none()
            && self.generation.is_none()
            && self.action.is_none()
            && self.attempt.is_none()
    }
}

/// Terminal outcome of one test or runner-supervised test invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestOutcome {
    /// Passed, with the evidence that proves it.
    Pass {
        /// What was actually proven (not just "it ran").
        evidence: String,
    },
    /// Failed, with the evidence for the failure.
    Fail {
        /// The failure evidence.
        evidence: String,
    },
    /// Timed out before completion.
    Timeout {
        /// Timeout diagnostic evidence.
        evidence: String,
        /// Enforced deadline in milliseconds.
        timeout_ms: u64,
    },
    /// Cancelled externally (e.g. SIGTERM/SIGINT/cancellation token).
    Cancelled {
        /// Cancellation diagnostic evidence.
        evidence: String,
        /// Optional signal name (e.g. `"SIGTERM"`).
        signal: Option<String>,
    },
    /// Skipped (filtered out, ignored, or prerequisite unavailable).
    Skipped {
        /// Why the run was skipped (never fabricated as a pass).
        evidence: String,
    },
}

/// Pure `Write` combinator writing identical JSONL bytes to two sinks
/// (e.g. `stderr` locally plus a runner-owned `.jsonl` artifact file).
pub struct TeeWriter<A: Write, B: Write> {
    first: A,
    second: B,
}

impl<A: Write, B: Write> TeeWriter<A, B> {
    /// Wrap two writers into a single tee sink.
    #[must_use]
    pub const fn new(first: A, second: B) -> Self {
        Self { first, second }
    }
}

impl<A: Write, B: Write> Write for TeeWriter<A, B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.first.write_all(buf)?;
        self.second.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.first.flush()?;
        self.second.flush()
    }
}

/// Escape a string for JSON emission.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Scrub secrets and embedded user-home prefixes via A007 while preserving
/// original whitespace/control characters (so JSON escaping remains exact),
/// then bound payload size and report whether truncation occurred.
fn sanitize_and_bound(text: &str, max_bytes: usize) -> (String, bool, usize) {
    let original_bytes = text.len();
    let scrubbed = scrub_free_text_preserving_layout(text);
    let was_truncated = scrubbed.len() > max_bytes;
    let bounded = crate::redaction::bounded_excerpt(&scrubbed, max_bytes);
    (bounded, was_truncated, original_bytes)
}

fn scrub_free_text_preserving_layout(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    let mut redact_next = false;

    while idx < text.len() {
        let rest = &text[idx..];
        let first = rest.chars().next().expect("non-empty slice");
        if first.is_whitespace() {
            out.push(first);
            idx += first.len_utf8();
            continue;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let token = &rest[..tok_len];
        idx += tok_len;

        if redact_next {
            if is_auth_scheme(token) {
                out.push_str(token);
                continue;
            }
            out.push_str(REDACTED);
            redact_next = false;
            continue;
        }
        if is_auth_scheme(token) {
            out.push_str(token);
            redact_next = true;
            continue;
        }
        let token = scrub_url_userinfo(token);
        let (token, next_secret) = scrub_secret_token(&token);
        let token = scrub_embedded_home_path(&token);
        out.push_str(&token);
        if next_secret {
            redact_next = true;
        }
    }
    out
}

fn is_auth_scheme(token: &str) -> bool {
    let lower = token
        .trim_matches(['"', '\'', ',', ';'])
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bearer" | "basic" | "token" | "authorization:"
    )
}

fn scrub_secret_token(token: &str) -> (String, bool) {
    if let Some((key, _val)) = token.split_once('=') {
        let bare = key.trim_start_matches('-');
        if !bare.is_empty() && classify_env_key(bare) == DataClass::SecretSensitive {
            return (format!("{key}={REDACTED}"), false);
        }
    }
    if let Some(bare) = token.strip_prefix("--")
        && !bare.is_empty()
        && classify_env_key(bare) == DataClass::SecretSensitive
    {
        return (token.to_owned(), true);
    }
    if let Some((key, val)) = token.split_once(':') {
        let bare = key.trim_matches(['"', '\'', '-']);
        if !bare.is_empty() && classify_env_key(bare) == DataClass::SecretSensitive {
            if val.is_empty() {
                return (token.to_owned(), true);
            }
            return (format!("{key}:{REDACTED}"), false);
        }
    }
    (token.to_owned(), false)
}

fn scrub_embedded_home_path(token: &str) -> String {
    let mut current = token.to_owned();
    for prefix in ["/home/", "/Users/"] {
        while let Some(pos) = current.find(prefix) {
            let after = &current[pos + prefix.len()..];
            let user_len = after
                .find(['/', '\\', ':', '"', '\'', ',', ';', ')', ']'])
                .unwrap_or(after.len());
            if user_len == 0 {
                break;
            }
            let end = pos + prefix.len() + user_len;
            current.replace_range(pos..end, "~");
        }
    }
    current
}

/// A JSON-line test logger for one test: emits records to any writer
/// (a file per suite in CI; stderr locally).
pub struct TestLogger<W: Write> {
    sink: W,
    suite: String,
    test: String,
    trace_id: String,
    build: Option<String>,
    seed: Option<u64>,
    attribution: CausalAttribution,
    started: std::time::Instant,
}

impl<W: Write> TestLogger<W> {
    /// Start logging one test. The trace ID must be unique per test
    /// run (callers typically derive it from suite/test/seed).
    ///
    /// Automatically attaches [`default_build_identity`] so every event resolves
    /// to a concrete build identity; use [`Self::start_with_build`] to supply an
    /// explicit build string (e.g. from `RABS_TEST_BUILD_IDENTITY`).
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn start(
        sink: W,
        suite: &str,
        test: &str,
        trace_id: &str,
        seed: Option<u64>,
        attribution: CausalAttribution,
    ) -> std::io::Result<Self> {
        Self::start_with_build(
            sink,
            suite,
            test,
            trace_id,
            Some(default_build_identity()),
            seed,
            attribution,
        )
    }

    /// Start logging one test with an explicit optional build identity.
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn start_with_build(
        sink: W,
        suite: &str,
        test: &str,
        trace_id: &str,
        build: Option<String>,
        seed: Option<u64>,
        attribution: CausalAttribution,
    ) -> std::io::Result<Self> {
        let mut logger = Self {
            sink,
            suite: suite.to_owned(),
            test: test.to_owned(),
            trace_id: trace_id.to_owned(),
            build: build.filter(|b| !b.trim().is_empty()),
            seed,
            attribution,
            started: std::time::Instant::now(),
        };
        logger.emit("start", &BTreeMap::new())?;
        Ok(logger)
    }

    fn emit(&mut self, step: &str, fields: &BTreeMap<String, String>) -> std::io::Result<()> {
        let mut line = String::new();
        line.push_str(&format!(
            "{{\"v\":{},\"suite\":\"{}\",\"test\":\"{}\",\"trace\":\"{}\",\"step\":\"{}\",\"elapsed_us\":{}",
            TEST_LOG_STANDARD_VERSION,
            json_escape(&self.suite),
            json_escape(&self.test),
            json_escape(&self.trace_id),
            json_escape(step),
            self.started.elapsed().as_micros(),
        ));
        if let Some(build) = &self.build {
            line.push_str(&format!(",\"build\":\"{}\"", json_escape(build)));
        }
        if let Some(seed) = self.seed {
            line.push_str(&format!(",\"seed\":{seed}"));
        }
        let attribution = [
            ("region", self.attribution.region.clone()),
            ("authority", self.attribution.authority.clone()),
            ("operation", self.attribution.operation.clone()),
            ("action", self.attribution.action.clone()),
            (
                "generation",
                self.attribution.generation.map(|g| g.to_string()),
            ),
            ("attempt", self.attribution.attempt.map(|a| a.to_string())),
        ];
        for (key, value) in attribution {
            if let Some(value) = value {
                line.push_str(&format!(",\"{key}\":\"{}\"", json_escape(&value)));
            }
        }
        for (key, value) in fields {
            line.push_str(&format!(
                ",\"{}\":\"{}\"",
                json_escape(key),
                json_escape(value)
            ));
        }
        line.push('}');
        writeln!(self.sink, "{line}")
    }

    /// Log one step with free-text fields (each A007-scrubbed and bounded;
    /// callers with env- or path-shaped data may also use the dedicated methods).
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn step(&mut self, step: &str, fields: &[(&str, &str)]) -> std::io::Result<()> {
        let mut bounded: BTreeMap<String, String> = BTreeMap::new();
        let mut truncated_any = false;
        let mut max_orig_bytes = 0usize;
        for (key, value) in fields {
            let (clean, was_truncated, orig_bytes) =
                sanitize_and_bound(value, STEP_FIELD_MAX_BYTES);
            if was_truncated {
                truncated_any = true;
                max_orig_bytes = max_orig_bytes.max(orig_bytes);
            }
            bounded.insert((*key).to_owned(), clean);
        }
        if truncated_any {
            bounded.insert("truncated".to_owned(), "true".to_owned());
            bounded.insert(
                "truncated_original_bytes".to_owned(),
                max_orig_bytes.to_string(),
            );
        }
        self.emit(step, &bounded)
    }

    /// Log an env-shaped observation through the A007 classifier — a
    /// secret-class value is redacted before it can reach the log.
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn env_field(&mut self, step: &str, name: &str, value: &str) -> std::io::Result<()> {
        let mut fields = BTreeMap::new();
        fields.insert(
            format!("env.{name}"),
            crate::redaction::redact_env(name, value),
        );
        self.emit(step, &fields)
    }

    /// Log a path observation with the user home redacted.
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn path_field(
        &mut self,
        step: &str,
        key: &str,
        path: &str,
        home: &str,
    ) -> std::io::Result<()> {
        let mut fields = BTreeMap::new();
        let redacted = crate::redaction::redact_path(path, home);
        let (clean, was_truncated, orig_bytes) =
            sanitize_and_bound(&redacted, STEP_FIELD_MAX_BYTES);
        fields.insert(key.to_owned(), clean);
        if was_truncated {
            fields.insert("truncated".to_owned(), "true".to_owned());
            fields.insert(
                "truncated_original_bytes".to_owned(),
                orig_bytes.to_string(),
            );
        }
        self.emit(step, &fields)
    }

    /// Emit the terminal outcome record and flush.
    ///
    /// # Errors
    /// Returns any underlying I/O write error from `sink`.
    pub fn finish(mut self, outcome: &TestOutcome) -> std::io::Result<()> {
        let mut fields = BTreeMap::new();
        let (verdict, evidence) = match outcome {
            TestOutcome::Pass { evidence } => ("pass", evidence.as_str()),
            TestOutcome::Fail { evidence } => ("fail", evidence.as_str()),
            TestOutcome::Timeout {
                evidence,
                timeout_ms,
            } => {
                fields.insert("timeout_ms".to_owned(), timeout_ms.to_string());
                ("timeout", evidence.as_str())
            }
            TestOutcome::Cancelled { evidence, signal } => {
                if let Some(sig) = signal {
                    fields.insert("signal".to_owned(), sig.clone());
                }
                ("cancelled", evidence.as_str())
            }
            TestOutcome::Skipped { evidence } => ("skipped", evidence.as_str()),
        };
        let (clean_evidence, was_truncated, orig_bytes) =
            sanitize_and_bound(evidence, EVIDENCE_MAX_BYTES);
        fields.insert("outcome".to_owned(), verdict.to_owned());
        fields.insert("evidence".to_owned(), clean_evidence);
        if was_truncated {
            fields.insert("truncated".to_owned(), "true".to_owned());
            fields.insert(
                "truncated_original_bytes".to_owned(),
                orig_bytes.to_string(),
            );
        }
        self.emit("finish", &fields)?;
        self.sink.flush()
    }
}

// ============================================================================
// Runner terminal record synthesis (local & DSR test runners)
// ============================================================================

/// Parameters for synthesizing a runner-level terminal T053 JSONL record when
/// supervising a child test binary (normal exit, seeded failure, timeout,
/// signal cancellation, or skipped run). Never fabricates region/operation IDs.
#[derive(Debug, Clone)]
pub struct RunnerTerminalEvent<'a> {
    /// Suite identifier (`<family>/<name>`).
    pub suite: &'a str,
    /// Test or target name.
    pub test: &'a str,
    /// Causal trace ID for this supervised invocation.
    pub trace_id: &'a str,
    /// Build identity under test.
    pub build: &'a str,
    /// Observed elapsed time in microseconds.
    pub elapsed_us: u128,
    /// Optional deterministic replay seed if known.
    pub seed: Option<u64>,
    /// Original child process exit code (retained verbatim; negative for signal if applicable).
    pub exit_code: i32,
    /// Terminal outcome classification.
    pub outcome: &'a TestOutcome,
    /// Explicit missing-evidence notes (e.g. child exited/timed out without emitting finish).
    pub missing_evidence: &'a [String],
}

/// Format a runner-supervised terminal T053 v1 JSONL record.
///
/// Always scrubs free-text evidence through A007 and bounds payloads; never fabricates
/// absent `region` or `operation` attribution.
#[must_use]
pub fn build_runner_terminal_record(event: &RunnerTerminalEvent<'_>) -> String {
    let mut line = format!(
        "{{\"v\":{},\"suite\":\"{}\",\"test\":\"{}\",\"trace\":\"{}\",\"step\":\"finish\",\"elapsed_us\":{},\"build\":\"{}\",\"exit_code\":{}",
        TEST_LOG_STANDARD_VERSION,
        json_escape(event.suite),
        json_escape(event.test),
        json_escape(event.trace_id),
        event.elapsed_us,
        json_escape(event.build),
        event.exit_code,
    );
    if let Some(seed) = event.seed {
        line.push_str(&format!(",\"seed\":{seed}"));
    }
    let (verdict, evidence, extra_kv): (&str, &str, Option<(&str, String)>) = match event.outcome {
        TestOutcome::Pass { evidence } => ("pass", evidence.as_str(), None),
        TestOutcome::Fail { evidence } => ("fail", evidence.as_str(), None),
        TestOutcome::Timeout {
            evidence,
            timeout_ms,
        } => (
            "timeout",
            evidence.as_str(),
            Some(("timeout_ms", timeout_ms.to_string())),
        ),
        TestOutcome::Cancelled { evidence, signal } => (
            "cancelled",
            evidence.as_str(),
            signal.as_ref().map(|s| ("signal", s.clone())),
        ),
        TestOutcome::Skipped { evidence } => ("skipped", evidence.as_str(), None),
    };
    let (clean_evidence, was_truncated, orig_bytes) =
        sanitize_and_bound(evidence, EVIDENCE_MAX_BYTES);
    line.push_str(&format!(
        ",\"outcome\":\"{verdict}\",\"evidence\":\"{}\"",
        json_escape(&clean_evidence)
    ));
    if let Some((k, v)) = extra_kv {
        line.push_str(&format!(",\"{k}\":\"{}\"", json_escape(&v)));
    }
    if was_truncated {
        line.push_str(&format!(
            ",\"truncated\":\"true\",\"truncated_original_bytes\":\"{orig_bytes}\""
        ));
    }
    if !event.missing_evidence.is_empty() {
        let joined = event.missing_evidence.join("; ");
        let (clean_missing, _, _) = sanitize_and_bound(&joined, STEP_FIELD_MAX_BYTES);
        line.push_str(&format!(
            ",\"missing_evidence\":\"{}\"",
            json_escape(&clean_missing)
        ));
    }
    line.push('}');
    line
}

// ============================================================================
// Emitted diagnostics parser, equivalent-emitter normalizer, and verifier
// ============================================================================

/// Required RABS test suite families under T053.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TestFamily {
    Unit,
    Property,
    Lab,
    Chaos,
    Soak,
    Process,
    Perf,
    Fuzz,
    Differential,
    Other,
}

impl TestFamily {
    /// Classify a suite prefix (`<family>/<name>`) into a [`TestFamily`].
    #[must_use]
    pub fn from_suite(suite: &str) -> Self {
        let prefix = suite.split('/').next().unwrap_or("").trim();
        match prefix {
            "unit" => Self::Unit,
            "property" | "metamorphic" => Self::Property,
            "lab" => Self::Lab,
            "chaos" => Self::Chaos,
            "soak" => Self::Soak,
            "process" | "e2e" | "integration" | "runner" => Self::Process,
            "perf" | "bench" => Self::Perf,
            "fuzz" => Self::Fuzz,
            "differential" | "diff" => Self::Differential,
            _ => Self::Other,
        }
    }

    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Property => "property",
            Self::Lab => "lab",
            Self::Chaos => "chaos",
            Self::Soak => "soak",
            Self::Process => "process",
            Self::Perf => "perf",
            Self::Fuzz => "fuzz",
            Self::Differential => "differential",
            Self::Other => "other",
        }
    }
}

/// Parsed terminal outcome observed in emitted diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedOutcome {
    Pass,
    Fail,
    Timeout,
    Cancelled,
    Skipped,
}

impl ObservedOutcome {
    /// Parse a lowercase outcome token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pass" | "passed" | "ok" => Some(Self::Pass),
            "fail" | "failed" | "error" => Some(Self::Fail),
            "timeout" | "timed_out" => Some(Self::Timeout),
            "cancelled" | "canceled" | "killed" => Some(Self::Cancelled),
            "skipped" | "ignored" => Some(Self::Skipped),
            _ => None,
        }
    }
}

/// Which structured-logging emitter produced a parsed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitterKind {
    /// Native `rabs_protocol::test_log` v1 record.
    RabsStandardV1,
    /// Equivalent existing emitter (such as `rch_common::e2e::logging` JSONL).
    EquivalentRchCommon,
}

/// One parsed structured test-log record from actual emitted diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTestLogRecord {
    /// Standard version (`1` for native records).
    pub version: u32,
    /// Emitter classification.
    pub emitter: EmitterKind,
    /// Suite identifier (`<family>/<name>`).
    pub suite: String,
    /// Test name.
    pub test: String,
    /// Causal trace ID.
    pub trace: String,
    /// Step name (`start`, `finish`, or custom step).
    pub step: String,
    /// Observed elapsed microseconds since start.
    pub elapsed_us: u64,
    /// Optional build identity (never fabricated when absent).
    pub build: Option<String>,
    /// Optional deterministic replay seed.
    pub seed: Option<u64>,
    /// Strictly observed G001 attribution facets (absent facets remain `None`).
    pub attribution: CausalAttribution,
    /// Optional terminal outcome.
    pub outcome: Option<ObservedOutcome>,
    /// Optional evidence string.
    pub evidence: Option<String>,
    /// Optional original process exit code.
    pub exit_code: Option<i32>,
    /// Optional cancellation signal.
    pub signal: Option<String>,
    /// Whether any field in this record was truncated.
    pub truncated: bool,
    /// Explicit missing-evidence field emitted by a runner if present.
    pub missing_evidence_note: Option<String>,
}

/// Outcome of attempting to parse one raw line from test stdout/stderr/JSONL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineParseResult {
    /// Non-JSON line (e.g. libtest banner or ordinary stdout).
    NotJson,
    /// Valid native or equivalent structured test-log record.
    Record(Box<ParsedTestLogRecord>),
    /// A JSON object claiming test-log structure (`v`/`suite` or malformed JSON) that
    /// violates the T053 contract (for example missing `trace`, `step`, or `elapsed_us`).
    NonCompliant(String),
}

/// Parse one emitted line into a structured T053 record, non-JSON skip, or contract violation.
#[must_use]
pub fn parse_test_log_line(line: &str) -> LineParseResult {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return LineParseResult::NotJson;
    }
    let Ok(val) = parse_json(trimmed) else {
        return LineParseResult::NonCompliant(format!(
            "malformed JSON line in test diagnostics: {}",
            crate::redaction::bounded_excerpt(trimmed, 160)
        ));
    };

    // Case 1: Native RABS T053 v1 record (or malformed attempt claiming `v` + `suite`).
    if val.get("v").is_some() && val.get("suite").is_some() {
        let Some(version) = val
            .get("v")
            .and_then(JsonVal::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        else {
            return LineParseResult::NonCompliant("non-integer `v` field".to_owned());
        };
        if version != TEST_LOG_STANDARD_VERSION {
            return LineParseResult::NonCompliant(format!(
                "unsupported test log version v={version}"
            ));
        }
        let Some(suite) = val
            .get("suite")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
        else {
            return LineParseResult::NonCompliant("missing or empty `suite`".to_owned());
        };
        let Some(test) = val
            .get("test")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
        else {
            return LineParseResult::NonCompliant(format!("suite {suite} missing `test`"));
        };
        let Some(trace) = val
            .get("trace")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
        else {
            return LineParseResult::NonCompliant(format!(
                "suite {suite} test {test} emitted raw JSON missing required `trace`"
            ));
        };
        let Some(step) = val
            .get("step")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
        else {
            return LineParseResult::NonCompliant(format!(
                "suite {suite} test {test} missing required `step`"
            ));
        };
        let Some(elapsed_us) = val.get("elapsed_us").and_then(JsonVal::as_u64) else {
            return LineParseResult::NonCompliant(format!(
                "suite {suite} test {test} step {step} missing integer `elapsed_us`"
            ));
        };
        let build = val
            .get("build")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let seed = val.get("seed").and_then(JsonVal::as_u64);
        let attribution = CausalAttribution {
            region: opt_non_empty_str(&val, "region"),
            authority: opt_non_empty_str(&val, "authority"),
            operation: opt_non_empty_str(&val, "operation"),
            generation: val.get("generation").and_then(parse_u32_field),
            action: opt_non_empty_str(&val, "action"),
            attempt: val.get("attempt").and_then(parse_u32_field),
        };
        let outcome = val
            .get("outcome")
            .and_then(JsonVal::as_str)
            .and_then(ObservedOutcome::parse);
        let evidence = opt_non_empty_str(&val, "evidence");
        let exit_code = val
            .get("exit_code")
            .and_then(JsonVal::as_i64)
            .and_then(|v| i32::try_from(v).ok());
        let signal = opt_non_empty_str(&val, "signal");
        let truncated = val
            .get("truncated")
            .is_some_and(|t| t.as_bool() == Some(true) || t.as_str() == Some("true"));
        let missing_evidence_note = opt_non_empty_str(&val, "missing_evidence");

        return LineParseResult::Record(Box::new(ParsedTestLogRecord {
            version,
            emitter: EmitterKind::RabsStandardV1,
            suite: suite.to_owned(),
            test: test.to_owned(),
            trace: trace.to_owned(),
            step: step.to_owned(),
            elapsed_us,
            build,
            seed,
            attribution,
            outcome,
            evidence,
            exit_code,
            signal,
            truncated,
            missing_evidence_note,
        }));
    }

    // Case 2: Equivalent existing emitter (`rch_common::e2e::logging` JSONL shape):
    // carries `timestamp`, `level`, `phase` or `source`, and `message` (optional `test_name`,
    // `duration_ms`, `correlation_id`, `build`, `outcome`). Never fabricates `region`/`operation`!
    if val.get("timestamp").is_some()
        && val.get("level").is_some()
        && val.get("message").is_some()
        && (val.get("phase").is_some() || val.get("source").is_some())
    {
        let suite =
            opt_non_empty_str(&val, "suite").unwrap_or_else(|| "process/rch_common_e2e".to_owned());
        let test = opt_non_empty_str(&val, "test_name")
            .or_else(|| opt_non_empty_str(&val, "test"))
            .unwrap_or_else(|| "unknown_test".to_owned());
        let trace = opt_non_empty_str(&val, "correlation_id")
            .or_else(|| opt_non_empty_str(&val, "trace_id"))
            .unwrap_or_else(|| format!("equiv-{test}"));
        let step = opt_non_empty_str(&val, "phase")
            .or_else(|| opt_non_empty_str(&val, "source"))
            .unwrap_or_else(|| "event".to_owned());
        let elapsed_us = val
            .get("elapsed_us")
            .and_then(JsonVal::as_u64)
            .or_else(|| {
                val.get("duration_ms")
                    .and_then(JsonVal::as_u64)
                    .map(|ms| ms.saturating_mul(1_000))
            })
            .unwrap_or(0);
        let build = opt_non_empty_str(&val, "build");
        let seed = val.get("seed").and_then(JsonVal::as_u64);
        let outcome = val
            .get("outcome")
            .and_then(JsonVal::as_str)
            .and_then(ObservedOutcome::parse);
        let evidence = opt_non_empty_str(&val, "message");
        let truncated = val
            .get("truncated")
            .is_some_and(|t| t.as_bool() == Some(true) || t.as_str() == Some("true"));

        return LineParseResult::Record(Box::new(ParsedTestLogRecord {
            version: TEST_LOG_STANDARD_VERSION,
            emitter: EmitterKind::EquivalentRchCommon,
            suite,
            test,
            trace,
            step,
            elapsed_us,
            build,
            seed,
            // Strictly empty unless explicitly present — NEVER fabricate region/operation!
            attribution: CausalAttribution {
                region: opt_non_empty_str(&val, "region"),
                authority: opt_non_empty_str(&val, "authority"),
                operation: opt_non_empty_str(&val, "operation"),
                generation: val.get("generation").and_then(parse_u32_field),
                action: opt_non_empty_str(&val, "action"),
                attempt: val.get("attempt").and_then(parse_u32_field),
            },
            outcome,
            evidence,
            exit_code: val
                .get("exit_code")
                .and_then(JsonVal::as_i64)
                .and_then(|v| i32::try_from(v).ok()),
            signal: opt_non_empty_str(&val, "signal"),
            truncated,
            missing_evidence_note: opt_non_empty_str(&val, "missing_evidence"),
        }));
    }

    // Case 3: Direct JSON diagnostic/timing bypasses that omit `v` or `suite` (or omit
    // required T053 fields) rather than going through `TestLogger` or an equivalent emitter.
    // Ignore Cargo `--message-format=json` frames (`reason`), daemon event logs (`event`),
    // and wire protocol frames (`kind`) unless they claim T053 `v`/`suite` fields.
    let is_non_test_frame = val.get("reason").is_some()
        || ((val.get("event").is_some() || val.get("kind").is_some())
            && val.get("v").is_none()
            && val.get("suite").is_none());
    if !is_non_test_frame && looks_like_direct_test_or_timing_json(&val) {
        return LineParseResult::NonCompliant(format!(
            "direct JSON diagnostic/timing line bypassed T053 standard: {}",
            crate::redaction::bounded_excerpt(trimmed, 160)
        ));
    }

    LineParseResult::NotJson
}

fn looks_like_direct_test_or_timing_json(val: &JsonVal) -> bool {
    const DIAGNOSTIC_KEYS: &[&str] = &[
        "v",
        "suite",
        "test",
        "test_name",
        "trace",
        "trace_id",
        "outcome",
        "elapsed_us",
        "elapsed_ms",
        "duration_ms",
        "duration_us",
        "metric",
        "p50",
        "p50_us",
        "p95",
        "p95_us",
        "p99",
        "p99_us",
        "overhead_us",
        "overhead_ns",
        "timing",
        "benchmark",
    ];
    DIAGNOSTIC_KEYS.iter().any(|k| val.get(k).is_some())
}

fn opt_non_empty_str(val: &JsonVal, key: &str) -> Option<String> {
    val.get(key)
        .and_then(JsonVal::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
}

fn parse_u32_field(val: &JsonVal) -> Option<u32> {
    val.as_u64()
        .and_then(|u| u32::try_from(u).ok())
        .or_else(|| val.as_str().and_then(|s| s.parse::<u32>().ok()))
}

/// Aggregated verified diagnostic state for one `(suite, test, trace)` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRunDiagnostic {
    pub suite: String,
    pub family: TestFamily,
    pub test: String,
    pub trace: String,
    pub emitter: EmitterKind,
    pub build: Option<String>,
    pub seed: Option<u64>,
    pub attribution: CausalAttribution,
    pub record_count: usize,
    pub has_start: bool,
    pub has_finish: bool,
    pub first_elapsed_us: u64,
    pub final_elapsed_us: u64,
    pub elapsed_monotonic: bool,
    pub outcome: Option<ObservedOutcome>,
    pub evidence: Option<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub truncated_fields: usize,
    pub missing_evidence: Vec<String>,
}

/// Expectation contract applied when verifying actual emitted test diagnostics.
#[derive(Debug, Clone, Default)]
pub struct DiagnosticExpectation<'a> {
    /// Required test families that must appear in emitted diagnostics.
    pub required_families: &'a [TestFamily],
    /// Require a non-empty `build` identity on every run.
    pub require_build: bool,
    /// Require a replay `seed` on property/fuzz/chaos runs (or all runs when `require_seed_all`).
    pub require_seed_for_randomized: bool,
    /// Secret/path canary substrings that MUST NOT appear anywhere in raw output or logs.
    pub forbidden_canaries: &'a [&'a str],
}

/// Result of verifying actual emitted test diagnostics against the T053 contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticVerificationReport {
    /// Aggregated runs resolved from real emitted JSONL records.
    pub runs: Vec<TestRunDiagnostic>,
    /// Lines that violated the JSONL contract (e.g. raw pseudo-JSON missing `trace`/`step`).
    pub non_compliant_lines: Vec<String>,
    /// Secret or path canaries that leaked into output.
    pub leaked_canaries: Vec<String>,
    /// Required families with zero emitted diagnostics.
    pub missing_families: Vec<TestFamily>,
    /// Run-level missing evidence collected explicitly (never hidden).
    pub missing_evidence: Vec<String>,
}

impl DiagnosticVerificationReport {
    /// Whether emitted diagnostics satisfied every T053 compliance requirement.
    #[must_use]
    pub fn compliant(&self) -> bool {
        !self.runs.is_empty()
            && self.non_compliant_lines.is_empty()
            && self.leaked_canaries.is_empty()
            && self.missing_families.is_empty()
            && self.missing_evidence.is_empty()
    }
}

/// Consume real emitted stdout/stderr/JSONL output and verify T053 compliance.
#[must_use]
pub fn verify_emitted_diagnostics(
    raw_output: &str,
    expectation: &DiagnosticExpectation<'_>,
) -> DiagnosticVerificationReport {
    let mut leaked_canaries = Vec::new();
    for canary in expectation.forbidden_canaries {
        if !canary.is_empty() && raw_output.contains(canary) {
            leaked_canaries.push((*canary).to_owned());
        }
    }

    let mut non_compliant_lines = Vec::new();
    let mut grouped: BTreeMap<(String, String, String), Vec<ParsedTestLogRecord>> = BTreeMap::new();

    for line in raw_output.lines() {
        match parse_test_log_line(line) {
            LineParseResult::NotJson => {}
            LineParseResult::NonCompliant(err) => non_compliant_lines.push(err),
            LineParseResult::Record(rec) => {
                let rec = *rec;
                let key = (rec.suite.clone(), rec.test.clone(), rec.trace.clone());
                grouped.entry(key).or_default().push(rec);
            }
        }
    }

    let mut runs = Vec::with_capacity(grouped.len());
    let mut seen_families = BTreeSet::new();
    let mut all_missing_evidence = Vec::new();

    for ((suite, test, trace), records) in grouped {
        let family = TestFamily::from_suite(&suite);
        seen_families.insert(family);

        let emitter = records[0].emitter;
        let mut build = None;
        let mut seed = None;
        let mut attribution = CausalAttribution::default();
        let mut has_start = false;
        let mut has_finish = false;
        let first_elapsed_us = records[0].elapsed_us;
        let mut prev_elapsed = first_elapsed_us;
        let mut elapsed_monotonic = true;
        let mut outcome = None;
        let mut evidence = None;
        let mut exit_code = None;
        let mut signal = None;
        let mut truncated_fields = 0usize;
        let mut run_missing = Vec::new();

        for rec in &records {
            if rec.elapsed_us < prev_elapsed {
                elapsed_monotonic = false;
            }
            prev_elapsed = rec.elapsed_us;

            if build.is_none() {
                build.clone_from(&rec.build);
            }
            if seed.is_none() {
                seed = rec.seed;
            }
            if attribution.region.is_none() {
                attribution.region.clone_from(&rec.attribution.region);
            }
            if attribution.authority.is_none() {
                attribution.authority.clone_from(&rec.attribution.authority);
            }
            if attribution.operation.is_none() {
                attribution.operation.clone_from(&rec.attribution.operation);
            }
            if attribution.generation.is_none() {
                attribution.generation = rec.attribution.generation;
            }
            if attribution.action.is_none() {
                attribution.action.clone_from(&rec.attribution.action);
            }
            if attribution.attempt.is_none() {
                attribution.attempt = rec.attribution.attempt;
            }
            if rec.step == "start" {
                has_start = true;
            }
            if rec.step == "finish" || rec.outcome.is_some() {
                if rec.step == "finish" {
                    has_finish = true;
                }
                if rec.outcome.is_some() {
                    outcome = rec.outcome;
                }
                if rec.evidence.is_some() {
                    evidence.clone_from(&rec.evidence);
                }
            }
            if rec.exit_code.is_some() {
                exit_code = rec.exit_code;
            }
            if rec.signal.is_some() {
                signal.clone_from(&rec.signal);
            }
            if rec.truncated {
                truncated_fields += 1;
            }
            if let Some(note) = &rec.missing_evidence_note {
                run_missing.push(note.clone());
            }
        }

        if emitter == EmitterKind::RabsStandardV1 {
            if !has_finish {
                run_missing.push(format!("{suite}/{test} ({trace}): missing finish record"));
            }
            if outcome.is_none() {
                run_missing.push(format!(
                    "{suite}/{test} ({trace}): missing terminal outcome"
                ));
            }
            if evidence.as_deref().is_none_or(|e| e.trim().is_empty()) {
                run_missing.push(format!(
                    "{suite}/{test} ({trace}): missing terminal evidence"
                ));
            }
        }
        if expectation.require_build && build.is_none() {
            run_missing.push(format!("{suite}/{test} ({trace}): missing build identity"));
        }
        if expectation.require_seed_for_randomized
            && matches!(family, TestFamily::Property | TestFamily::Fuzz)
            && seed.is_none()
        {
            run_missing.push(format!(
                "{suite}/{test} ({trace}): randomized family missing replay seed"
            ));
        }
        if !elapsed_monotonic {
            run_missing.push(format!(
                "{suite}/{test} ({trace}): non-monotonic elapsed_us timestamps"
            ));
        }

        all_missing_evidence.extend(run_missing.iter().cloned());

        runs.push(TestRunDiagnostic {
            suite,
            family,
            test,
            trace,
            emitter,
            build,
            seed,
            attribution,
            record_count: records.len(),
            has_start,
            has_finish,
            first_elapsed_us,
            final_elapsed_us: prev_elapsed,
            elapsed_monotonic,
            outcome,
            evidence,
            exit_code,
            signal,
            truncated_fields,
            missing_evidence: run_missing,
        });
    }

    let missing_families: Vec<TestFamily> = expectation
        .required_families
        .iter()
        .copied()
        .filter(|fam| !seen_families.contains(fam))
        .collect();

    DiagnosticVerificationReport {
        runs,
        non_compliant_lines,
        leaked_canaries,
        missing_families,
        missing_evidence: all_missing_evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logger_into(buffer: &mut Vec<u8>) -> TestLogger<&mut Vec<u8>> {
        TestLogger::start(
            buffer,
            "unit/snapshot",
            "mutation_retry",
            "trace-42",
            Some(42),
            CausalAttribution {
                region: Some("edge".into()),
                operation: Some("op-7".into()),
                generation: Some(2),
                attempt: Some(1),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn records_are_json_lines_with_trace_seed_attribution_and_timing() {
        let mut buffer = Vec::new();
        let mut logger = logger_into(&mut buffer);
        logger.step("scan", &[("files", "12")]).unwrap();
        logger
            .finish(&TestOutcome::Pass {
                evidence: "retry forced; manifest == post-mutation world".into(),
            })
            .unwrap();
        let text = String::from_utf8(buffer).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "start + step + finish");
        for line in &lines {
            assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
            assert!(line.contains("\"v\":1"));
            assert!(line.contains("\"trace\":\"trace-42\""));
            assert!(line.contains("\"build\":\""));
            assert!(line.contains("\"seed\":42"));
            assert!(line.contains("\"elapsed_us\":"));
            assert!(line.contains("\"region\":\"edge\""));
            assert!(line.contains("\"generation\":\"2\""));
        }
        assert!(lines[1].contains("\"files\":\"12\""));
        assert!(lines[2].contains("\"outcome\":\"pass\""));
        assert!(lines[2].contains("retry forced"));

        let report = verify_emitted_diagnostics(
            &text,
            &DiagnosticExpectation {
                required_families: &[TestFamily::Unit],
                require_build: true,
                require_seed_for_randomized: true,
                forbidden_canaries: &[],
            },
        );
        assert!(report.compliant(), "report={report:?}");
        assert_eq!(report.runs.len(), 1);
        assert_eq!(report.runs[0].outcome, Some(ObservedOutcome::Pass));
        assert_eq!(report.runs[0].seed, Some(42));
    }

    #[test]
    fn secrets_and_home_paths_cannot_reach_the_log() {
        let mut buffer = Vec::new();
        let mut logger = logger_into(&mut buffer);
        logger
            .env_field(
                "observe-env",
                "AWS_SECRET_ACCESS_KEY",
                "hunter2-actual-secret",
            )
            .unwrap();
        logger
            .path_field(
                "observe-path",
                "workspace",
                "/home/alice/secret-proj/src",
                "/home/alice",
            )
            .unwrap();
        logger
            .step(
                "free-text",
                &[(
                    "header",
                    "Authorization: Bearer bearer-secret-99 --api-key=flag-secret-88 /home/alice/key",
                )],
            )
            .unwrap();
        logger
            .finish(&TestOutcome::Fail {
                evidence: "expected redaction for AWS_SECRET_ACCESS_KEY=ev-secret-77".into(),
            })
            .unwrap();
        let text = String::from_utf8(buffer).unwrap();
        let canaries = [
            "hunter2-actual-secret",
            "/home/alice",
            "bearer-secret-99",
            "flag-secret-88",
            "ev-secret-77",
        ];
        let report = verify_emitted_diagnostics(
            &text,
            &DiagnosticExpectation {
                required_families: &[TestFamily::Unit],
                require_build: true,
                require_seed_for_randomized: false,
                forbidden_canaries: &canaries,
            },
        );
        assert!(
            report.leaked_canaries.is_empty(),
            "leaked canaries {:?} in:\n{text}",
            report.leaked_canaries
        );
        assert!(text.contains("\"outcome\":\"fail\""));
    }

    #[test]
    fn json_escaping_survives_hostile_field_content() {
        let mut buffer = Vec::new();
        let mut logger = logger_into(&mut buffer);
        logger
            .step(
                "hostile",
                &[("payload", "quote\" backslash\\ newline\n tab\t bell\u{7}")],
            )
            .unwrap();
        logger
            .finish(&TestOutcome::Pass {
                evidence: "escaped".into(),
            })
            .unwrap();
        let text = String::from_utf8(buffer).unwrap();
        let hostile_line = text.lines().nth(1).unwrap();
        assert!(
            hostile_line.contains(r#"quote\" backslash\\ newline\n tab\t bell"#),
            "line: {hostile_line}"
        );
        assert_eq!(text.lines().count(), 3);
    }

    #[test]
    fn t053_verifier_handles_truncation_outcomes_equivalent_emitters_and_raw_json_violations() {
        let mut buffer = Vec::new();
        let mut logger = TestLogger::start_with_build(
            &mut buffer,
            "property/overflow",
            "huge_payload",
            "prop-trace-1",
            Some("rabs-2.1.43+test".to_owned()),
            Some(0xDEAD_BEEF_CAFE_0001),
            CausalAttribution::default(),
        )
        .unwrap();
        let huge = "x".repeat(16_384);
        logger.step("emit-big", &[("blob", &huge)]).unwrap();
        logger
            .finish(&TestOutcome::Timeout {
                evidence: "y".repeat(12_000),
                timeout_ms: 250,
            })
            .unwrap();
        let text = String::from_utf8(buffer).unwrap();

        // Add an equivalent rch-common-style JSONL record (no region/operation fabricated!)
        let combined = format!(
            "{text}\
             {{\"timestamp\":\"2026-12-14T00:00:00Z\",\"level\":\"INFO\",\"phase\":\"execute\",\"test_name\":\"rch_equiv\",\"duration_ms\":17,\"message\":\"remote compile ok\",\"build\":\"rabs-2.1.43+test\",\"outcome\":\"pass\"}}\n"
        );
        let report = verify_emitted_diagnostics(
            &combined,
            &DiagnosticExpectation {
                required_families: &[TestFamily::Property, TestFamily::Process],
                require_build: true,
                require_seed_for_randomized: true,
                forbidden_canaries: &[],
            },
        );
        assert!(report.compliant(), "report={report:?}");
        assert_eq!(report.runs.len(), 2);
        let prop = report
            .runs
            .iter()
            .find(|r| r.family == TestFamily::Property)
            .unwrap();
        assert_eq!(prop.seed, Some(0xDEAD_BEEF_CAFE_0001));
        assert_eq!(prop.outcome, Some(ObservedOutcome::Timeout));
        assert_eq!(prop.truncated_fields, 2);
        assert!(prop.attribution.region.is_none());
        assert!(prop.attribution.operation.is_none());

        let equiv = report
            .runs
            .iter()
            .find(|r| r.emitter == EmitterKind::EquivalentRchCommon)
            .unwrap();
        assert_eq!(equiv.final_elapsed_us, 17_000);
        assert!(equiv.attribution.region.is_none());
        assert!(equiv.attribution.operation.is_none());

        // Raw non-compliant pseudo-JSON (both with `v` and without `v`/`suite`) MUST be flagged!
        let bad = concat!(
            r#"{"v":1,"suite":"perf/wrapper","test":"raw_bypass","p95_us":1234}"#,
            "\n",
            r#"{"metric":"overhead_us","p50_us":42,"test":"timing_direct"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
            "\n"
        );
        let bad_report = verify_emitted_diagnostics(bad, &DiagnosticExpectation::default());
        assert!(!bad_report.compliant());
        assert_eq!(bad_report.non_compliant_lines.len(), 2);
        assert!(matches!(
            parse_test_log_line(r#"{"reason":"build-finished","success":true}"#),
            LineParseResult::NotJson
        ));
    }
}
