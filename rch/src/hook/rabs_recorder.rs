//! Redacted RABS invocation recorder in the live hook path (bead B002).
//!
//! Every offloaded invocation that completes through the hook emits one
//! B001 [`InvocationRecord`] (rabs-protocol's schema — redaction applied
//! at construction, digests over raw bytes, signal-vs-exit preserved) as
//! an NDJSON line under `~/.cache/rch/rabs-corpus/invocations.ndjsonl`.
//! Real agent traces from the live RCH fleet are the highest-value RABS
//! corpus, so recording starts here, before any RABS daemons exist.
//!
//! Discipline:
//!
//! - **Off the SLO path**: callers invoke this from `spawn_blocking`
//!   AFTER the build completed, alongside `record_build_timing` — the
//!   hook's decision latency never pays for it.
//! - **Fail-open**: every error is a `debug!` log and a dropped record;
//!   recording can never affect a build.
//! - **No source bytes, no secrets**: the B001 record uses redacted
//!   presentation forms and correlation digests. Timing identities are
//!   correlated by digest too. The env capture is a bounded, build-relevant subset
//!   (`CARGO*`/`RUST*` names), and redaction still applies to it.
//! - **Bounded disk**: one rotation at [`MAX_SPOOL_BYTES`]
//!   (`.ndjsonl` → `.ndjsonl.1`, previous `.1` dropped) keeps the
//!   spool ≤ 2× the cap.
//! - **Honest coverage boundary**: only tools in B001's `ToolKind`
//!   vocabulary are recorded (the Rust-path corpus). Build-system and
//!   Bun/Nix commands map to no kind and are skipped with a debug log,
//!   never mislabeled. Local-fallback commands are executed by the
//!   AGENT after the hook allows them — the hook never observes their
//!   outcome, so they cannot be recorded here.

use std::io::Seek as _;
use std::path::{Path, PathBuf};

use rabs_protocol::invocation_record::{
    INVOCATION_RECORD_VERSION, InvocationRecord, NormalizedOutcome, ToolKind,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::redaction::{DataClass, REDACTED, classify_env_key};

use super::*;

/// Spool rotation threshold (bytes).
pub(super) const MAX_SPOOL_BYTES: u64 = 64 * 1024 * 1024;

/// Map RCH's classification to B001's tool vocabulary. `None` = outside
/// the corpus schema (skipped honestly, never mislabeled).
pub(super) const fn tool_kind_for(kind: CompilationKind) -> Option<ToolKind> {
    match kind {
        CompilationKind::CargoBuild
        | CompilationKind::CargoTest
        | CompilationKind::CargoCheck
        | CompilationKind::CargoClippy
        | CompilationKind::CargoDoc
        | CompilationKind::CargoBench
        | CompilationKind::CargoZigbuild => Some(ToolKind::CargoWholeCommand),
        CompilationKind::CargoNextest => Some(ToolKind::Nextest),
        CompilationKind::Rustc => Some(ToolKind::Rustc),
        CompilationKind::Gcc | CompilationKind::Clang => Some(ToolKind::NativeCc),
        CompilationKind::Gpp | CompilationKind::Clangpp => Some(ToolKind::NativeCxx),
        _ => None,
    }
}

/// Snapshot before the asynchronous append. This records the dispatcher's
/// decision, never an acknowledgement or evidence that stdout arrived.
#[derive(Clone, Copy)]
pub(super) struct Completion {
    wait: Option<rch_common::process_identity::SupervisorWait>,
    status: i32,
    wrapper_exit: i32,
    collection_failed: bool,
    deadline: bool,
}

impl Completion {
    pub(super) fn from_result(result: &remote_result::RemoteExecutionResult) -> Self {
        let status = result.payload_exit_code();
        Self {
            wait: result
                .supervisor_wait
                .filter(|w| w.shell_status() == Some(status)),
            status,
            wrapper_exit: result.exit_code,
            collection_failed: result.collection_failure.is_some(),
            deadline: result.deadline_triggered,
        }
    }

    fn outcome(self) -> NormalizedOutcome {
        use rch_common::process_identity::SupervisorWait;
        match self.wait {
            Some(SupervisorWait::Signaled(n)) => NormalizedOutcome::Signaled(i32::from(n)),
            // In the absence of a wait this is only the transport's status.
            // The wire kind below explicitly preserves that distinction.
            _ => NormalizedOutcome::Exited(self.status),
        }
    }
}

/// The bounded, build-relevant environment subset: `CARGO*`/`RUST*`
/// names, as raw bytes (A019). Redaction of VALUES happens inside
/// `InvocationRecord::capture`; this filter only bounds the capture.
fn relevant_env() -> Vec<(RawBytes, RawBytes)> {
    #[cfg(unix)]
    fn to_raw(s: std::ffi::OsString) -> RawBytes {
        use std::os::unix::ffi::OsStrExt;
        RawBytes::new(s.as_os_str().as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    fn to_raw(s: std::ffi::OsString) -> RawBytes {
        RawBytes::new(s.to_string_lossy().into_owned().into_bytes())
    }
    let mut pairs: Vec<(RawBytes, RawBytes)> = std::env::vars_os()
        .filter(|(k, _)| {
            let name = k.to_string_lossy();
            name.starts_with("CARGO") || name.starts_with("RUST")
        })
        .map(|(k, v)| (to_raw(k), to_raw(v)))
        .collect();
    pairs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    pairs
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Sample boundaries in the caller, before release RPCs or spool scheduling.
/// A process-relative Instant cannot order invocations from separate wrappers.
#[derive(Clone, Copy)]
pub(super) struct Boundary {
    wall_ms: u64,
    monotonic_ns: Option<u64>,
}

impl Boundary {
    pub(super) fn now() -> Self {
        #[cfg(unix)]
        let monotonic_ns = {
            let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
            u64::try_from(t.tv_sec)
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .and_then(|ns| ns.checked_add(u64::try_from(t.tv_nsec).ok()?))
        };
        #[cfg(not(unix))]
        let monotonic_ns = None;
        Self {
            wall_ms: unix_ms(),
            monotonic_ns,
        }
    }
}

fn correlation(value: &str) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&blake3::hash(value.as_bytes()).as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

fn benchmark_id(key: &str) -> Option<u64> {
    let value = std::env::var(key).ok()?;
    (!value.trim().is_empty()).then(|| correlation(&value))
}

/// One dispatcher clock. Keep admission identities independently of the
/// observations made on return, including attempts that fail before launch.
/// A lost append must be detectable from a later row and the caller receipt.
#[derive(Clone, serde::Serialize)]
pub(super) struct DispatchWindow {
    version: u8,
    request: u64,
    wrapper: u64,
    admissions: Vec<(u64, u64)>,
    attempts: Vec<PipelineObservation>,
    truncated: bool,
}

#[derive(Clone, serde::Serialize)]
struct PipelineObservation {
    ordinal: usize,
    start_ns: Option<u64>,
    end_ns: Option<u64>,
    admission_ns: Option<u64>,
    selection_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_timing_v1: Option<rch_common::types::SelectionQueueTiming>,
    /// Transport and transfer timings as observed by the dispatcher.
    phases: Option<CommandTimingBreakdown>,
    worker_timing: Option<crate::transfer::WorkerTiming>,
    /// True when the append is scheduled, even if it later fails.
    expects_row: bool,
}

pub(crate) fn benchmark_request() -> Option<u64> {
    let request = std::env::var("RCH_BENCH_REQUEST").ok()?;
    if request.trim().is_empty() || request.len() > 128 {
        return None;
    }
    benchmark_id("RCH_BENCH_SESSION")?;
    benchmark_id("RCH_BENCH_AGENT")?;
    Some(rabs_protocol::redaction::correlation_hash(
        request.as_bytes(),
    ))
}

impl DispatchWindow {
    const LIMIT: usize = 32;

    pub(super) fn tagged(wrapper: &str) -> Option<Self> {
        Some(Self {
            version: 1,
            request: benchmark_request()?,
            wrapper: rabs_protocol::redaction::correlation_hash(wrapper.as_bytes()),
            admissions: Vec::new(),
            attempts: Vec::new(),
            truncated: false,
        })
    }

    pub(super) fn admit(&mut self, worker: &str, build: u64) -> Boundary {
        if self.admissions.len() < Self::LIMIT {
            self.admissions.push((
                rabs_protocol::redaction::correlation_hash(worker.as_bytes()),
                build,
            ));
        } else {
            self.truncated = true;
        }
        Boundary::now()
    }

    pub(super) fn observe(
        &mut self,
        ordinal: usize,
        boundaries: (Boundary, Boundary),
        admission: Duration,
        selection_us: Option<u64>,
        queue_timing: Option<rch_common::types::SelectionQueueTiming>,
        result: Option<&remote_result::RemoteExecutionResult>,
    ) {
        if ordinal != self.admissions.len() || ordinal != self.attempts.len() + 1 {
            self.truncated = true;
        }
        if !self.truncated {
            self.attempts.push(PipelineObservation {
                ordinal,
                start_ns: boundaries.0.monotonic_ns,
                end_ns: boundaries.1.monotonic_ns,
                admission_ns: u64::try_from(admission.as_nanos()).ok(),
                selection_us,
                queue_timing_v1: queue_timing.filter(|t| {
                    t.request == self.request
                        && self
                            .admissions
                            .last()
                            .is_some_and(|&(_, id)| id == t.build_id)
                        && (t.queued || t.wait_ns == 0)
                        && Duration::from_nanos(t.wait_ns) <= admission
                }),
                phases: result.map(|r| r.timing.clone()),
                worker_timing: result
                    .and_then(|r| r.worker_timing)
                    .filter(|t| t.request == self.request),
                expects_row: false,
            });
        }
    }

    pub(super) fn snapshot(&mut self) -> Self {
        if !self.truncated
            && let Some(last) = self.attempts.last_mut()
        {
            last.expects_row = true;
        }
        self.clone()
    }
}

fn timing_json((start, end): (Boundary, Boundary)) -> Option<serde_json::Value> {
    let start_ns = start.monotonic_ns?;
    let end_ns = end.monotonic_ns?;
    let elapsed_ns = end_ns.checked_sub(start_ns)?;
    let domain = rch_common::process_identity::current_process_identity()?.boot_id;
    // Linux permits distinct CLOCK_MONOTONIC origins within one boot.
    #[cfg(target_os = "linux")]
    let domain = {
        let namespace = std::fs::read_link("/proc/self/ns/time").ok()?;
        format!("{domain}/{}", namespace.display())
    };
    Some(serde_json::json!({
        "version": 2,
        "ingress_unix_ms": start.wall_ms,
        "completion_unix_ms": end.wall_ms,
        "start_ns": start_ns,
        "end_ns": end_ns,
        "elapsed_ns": elapsed_ns,
        "clock_domain": correlation(&domain),
        "session": benchmark_id("RCH_BENCH_SESSION"),
        "agent": benchmark_id("RCH_BENCH_AGENT"),
    }))
}

/// Spool-level metadata accompanying one B001 record (B006).
pub(super) struct SpoolMeta {
    /// Writer time, never an invocation boundary.
    pub(super) recorded_at_unix_ms: u64,
    timing: Option<serde_json::Value>,
    /// Whether a CI environment marker (`CI`/`GITHUB_ACTIONS`) was set.
    pub(super) ci_env: bool,
}

impl SpoolMeta {
    fn now(boundaries: (Boundary, Boundary)) -> Self {
        Self {
            timing: timing_json(boundaries),
            recorded_at_unix_ms: unix_ms(),
            ci_env: std::env::var_os("CI").is_some()
                || std::env::var_os("GITHUB_ACTIONS").is_some(),
        }
    }
}

/// Serialize one record as its NDJSON line. The encoding is owned HERE
/// (rabs-protocol stays serde-free); field names mirror the B001 struct
/// so the replay tooling reads them stably. `meta` carries the
/// spool-level fields (B006 stratification evidence).
fn record_to_ndjson(record: &InvocationRecord, meta: &SpoolMeta, completion: Completion) -> String {
    let (outcome_kind, outcome_value) = match record.outcome {
        NormalizedOutcome::Exited(code) if completion.wait.is_none() => ("shell_status", code),
        NormalizedOutcome::Exited(code) => ("exited", code),
        NormalizedOutcome::Signaled(signal) => ("signaled", signal),
    };
    serde_json::json!({
        "schema": "rabs.invocation-record",
        "schema_version": record.schema_version,
        "tool": format!("{:?}", record.tool),
        "argv_encoding": "literal-argv.v1",
        "argv_correlation": record.argv_correlation,
        "argv_redacted": record.argv_redacted,
        "env_correlation": record.env_correlation,
        "env_redacted": record.env_redacted,
        "cwd_redacted": record.cwd_redacted,
        "outcome_kind": outcome_kind,
        "outcome_value": outcome_value,
        "wait_scope": if completion.wait.is_some() { "supervised_child" } else { "unobserved" },
        "wrapper_exit_code": completion.wrapper_exit,
        "delivery": if completion.collection_failed { "collection_error" } else { "completed" },
        "deadline_enforced": completion.deadline,
        "duration_ms": record.duration_ms,
        "recorded_at_unix_ms": meta.recorded_at_unix_ms,
        "timing": meta.timing,
        "ci_env": meta.ci_env,
    })
    .to_string()
}

/// Spool file path.
fn spool_path() -> Option<PathBuf> {
    dirs::cache_dir().map(|dir| {
        dir.join("rch")
            .join("rabs-corpus")
            .join("invocations.ndjsonl")
    })
}

/// Append one line with single-file rotation at `max_bytes`. Fail-open:
/// all errors return `Err` for the caller to `debug!`-log and drop.
pub(super) fn append_line(path: &Path, line: &str, max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Lock a stable sidecar: locking the spool itself would leave writers
    // holding different inodes after rotation. Dropping the handle unlocks it.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("ndjsonl.lock"))?;
    lock.lock()?;
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() >= max_bytes
    {
        let rotated = path.with_extension("ndjsonl.1");
        // The previous rotation is dropped: spool stays <= 2x cap.
        let _ = std::fs::remove_file(&rotated);
        std::fs::rename(path, &rotated)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let mut record = Vec::with_capacity(line.len() + 2);
    // A crash or a full disk can cut a line short. End it first, or this
    // record would continue it and both would be unreadable.
    if file.metadata()?.len() > 0 {
        let mut last = [0];
        file.seek(std::io::SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
        if last != *b"\n" {
            record.push(b'\n');
        }
    }
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');
    file.write_all(&record)
}

/// Only the exec entry point knows the original word boundaries. A shell
/// string from the direct hook can be correlated but cannot safely be split.
pub(super) enum Arguments<'a> {
    Words(&'a [String]),
    Opaque(&'a str),
}

impl Arguments<'_> {
    fn raw(&self) -> Vec<RawBytes> {
        match self {
            Self::Words(words) => words.iter().map(|w| RawBytes::from(w.as_str())).collect(),
            Self::Opaque(command) => vec![RawBytes::from(*command)],
        }
    }

    fn opaque(&self) -> bool {
        let Self::Words(words) = self else {
            return true;
        };
        // Nested command languages, assignments and credential-like names
        // can hide several words in one argument. Keep only the digest.
        words.len() < 2
            || words.len() > 256
            || words.first().is_some_and(|s| {
                matches!(
                    s.rsplit('/').next(),
                    Some("env" | "sh" | "bash" | "zsh" | "fish")
                )
            })
            || words.iter().any(|w| {
                w.len() > 1024
                    || w.is_empty()
                    || !w
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_./=+:,@%".contains(&b))
                    || w.contains("://")
                    || w.starts_with("--config")
                    || is_shell_assignment(w)
                    || classify_env_key(&w.replace('-', "_")) != DataClass::Public
            })
    }
}

// Keep correlation over the full original bytes. Environment names alone
// cannot tell us whether free-form values (RUSTFLAGS, proxy URLs, custom
// launchers) contain credentials. Persist only bounded stratification tags.
fn bound_presentation(record: &mut InvocationRecord, args: &Arguments<'_>) {
    if args.opaque() {
        record.argv_redacted = vec![REDACTED.to_owned()];
    }
    record.env_redacted.retain(|pair| {
        pair.split_once('=').is_some_and(|(key, value)| {
            matches!(key, "RUSTUP_TOOLCHAIN" | "CARGO_BUILD_TARGET")
                && !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        })
    });
}

/// Record one completed offloaded invocation. Called from
/// `spawn_blocking` after the build finished — never on the decision
/// path. Every failure mode is fail-open.
pub(super) fn record_invocation(
    args: Arguments<'_>,
    cwd: &Path,
    kind: Option<CompilationKind>,
    completion: Completion,
    duration_ms: u64,
    boundaries: (Boundary, Boundary),
    dispatch: Option<DispatchWindow>,
) {
    let Some(kind) = kind else {
        debug!("rabs-recorder: unclassified command, skipping");
        return;
    };
    let Some(tool) = tool_kind_for(kind) else {
        debug!("rabs-recorder: {kind:?} outside the B001 tool vocabulary, skipping");
        return;
    };
    let home = dirs::home_dir()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_default();
    let argv = args.raw();
    let cwd_raw = RawBytes::new(cwd.to_string_lossy().into_owned().into_bytes());
    let mut record = InvocationRecord::capture(
        tool,
        &argv,
        &relevant_env(),
        &cwd_raw,
        &home,
        completion.outcome(),
        duration_ms,
    );
    debug_assert_eq!(record.schema_version, INVOCATION_RECORD_VERSION);
    bound_presentation(&mut record, &args);
    let Some(path) = spool_path() else {
        debug!("rabs-recorder: no cache dir, dropping record");
        return;
    };
    let mut meta = SpoolMeta::now(boundaries);
    if let (Some(timing), Some(dispatch)) = (&mut meta.timing, dispatch) {
        timing["dispatch"] = serde_json::json!(dispatch);
    }
    let line = record_to_ndjson(&record, &meta, completion);
    if let Err(e) = append_line(&path, &line, MAX_SPOOL_BYTES) {
        debug!("rabs-recorder: append failed (fail-open): {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_window_retains_unrecorded_attempts_and_marks_overflow() {
        let mut window = DispatchWindow {
            version: 1,
            request: 19,
            wrapper: 31,
            admissions: Vec::new(),
            attempts: Vec::new(),
            truncated: false,
        };
        let observe = |window: &mut DispatchWindow, i| {
            let start = window.admit("private-worker", i as u64);
            window.observe(
                i,
                (start, Boundary::now()),
                Duration::from_nanos(31),
                None,
                Some(rch_common::types::SelectionQueueTiming {
                    request: 19,
                    build_id: 1,
                    queued: true,
                    wait_ns: 20,
                }),
                None,
            );
        };
        observe(&mut window, 1);
        observe(&mut window, 2);
        let prefix = window.snapshot();
        assert!(!prefix.attempts[0].expects_row);
        assert!(prefix.attempts[1].expects_row);
        assert_eq!(prefix.attempts[0].admission_ns, Some(31));
        assert_eq!(prefix.attempts[0].queue_timing_v1.unwrap().wait_ns, 20);
        assert!(prefix.attempts[1].queue_timing_v1.is_none());
        assert!(prefix.attempts[1].phases.is_none());
        assert!(!serde_json::to_string(&prefix).unwrap().contains("private"));
        for i in 3..=DispatchWindow::LIMIT {
            observe(&mut window, i);
        }
        assert!(!window.truncated);
        observe(&mut window, DispatchWindow::LIMIT + 1);
        assert!(window.snapshot().truncated);
        assert_eq!(window.attempts.len(), DispatchWindow::LIMIT);
        assert_eq!(window.admissions.len(), DispatchWindow::LIMIT);
        assert!(!prefix.truncated);
        assert_eq!(prefix.attempts.len(), 2);
        let mut lost = prefix;
        observe(&mut lost, 4);
        assert!(lost.snapshot().truncated);
    }

    #[test]
    fn b002_tool_mapping_covers_rust_path_and_skips_the_rest() {
        // Rust-path kinds map into the B001 vocabulary…
        assert_eq!(
            tool_kind_for(CompilationKind::CargoBuild),
            Some(ToolKind::CargoWholeCommand)
        );
        assert_eq!(
            tool_kind_for(CompilationKind::CargoNextest),
            Some(ToolKind::Nextest)
        );
        assert_eq!(tool_kind_for(CompilationKind::Rustc), Some(ToolKind::Rustc));
        assert_eq!(
            tool_kind_for(CompilationKind::Gcc),
            Some(ToolKind::NativeCc)
        );
        assert_eq!(
            tool_kind_for(CompilationKind::Clangpp),
            Some(ToolKind::NativeCxx)
        );
        // …and build-system kinds are honestly OUTSIDE it (skipped,
        // never mislabeled as a cargo command).
        assert_eq!(tool_kind_for(CompilationKind::Make), None);
    }

    #[cfg(unix)]
    #[test]
    fn b002_wait_observation_survives_the_spool_without_guessing_from_numbers() {
        use rch_common::process_identity::SupervisorWait;
        for (case, code, kind, value) in [
            ("137", 137, "exited", 137),
            ("139", 139, "exited", 139),
            ("255", 255, "exited", 255),
            ("kill", 137, "signaled", 9),
            ("segv", 139, "signaled", 11),
            ("nested", 137, "exited", 137),
        ] {
            // Pass the case as data. The nested parent explicitly returns
            // the shell status even though its own child died by signal.
            let status = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"ulimit -c 0
                       case "$1" in
                         kill) kill -9 $$ ;;
                         segv) kill -11 $$ ;;
                         nested) /bin/sh -c 'kill -9 $$'; exit $? ;;
                         *) exit "$1" ;;
                       esac"#,
                    "fixture",
                    case,
                ])
                .status()
                .unwrap();
            let wait = SupervisorWait::observe(status).unwrap();
            assert_eq!(wait.shell_status(), Some(code));
            for observed in [None, Some(wait)] {
                let completion = Completion {
                    wait: observed,
                    status: code,
                    wrapper_exit: code,
                    collection_failed: false,
                    deadline: false,
                };
                let record = InvocationRecord::capture(
                    ToolKind::CargoWholeCommand,
                    &[RawBytes::from("cargo")],
                    &[],
                    &RawBytes::from("/work"),
                    "",
                    completion.outcome(),
                    25,
                );
                let raw = record_to_ndjson(
                    &record,
                    &SpoolMeta::now((Boundary::now(), Boundary::now())),
                    completion,
                );
                let row: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(row["wrapper_exit_code"], code);
                let (kind, value) = if observed.is_some() {
                    (kind, value)
                } else {
                    ("shell_status", code)
                };
                assert_eq!(row["outcome_kind"], kind);
                assert_eq!(row["outcome_value"], value);
            }
        }
    }

    #[test]
    fn b002_ndjson_lines_validate_against_the_schema_and_carry_no_secrets() {
        let argv = [RawBytes::from("cargo publish --token=tok_live_supersecret")];
        let env = [(
            RawBytes::from("CARGO_REGISTRY_TOKEN"),
            RawBytes::from("tok_live_supersecret"),
        )];
        let record = InvocationRecord::capture(
            ToolKind::CargoWholeCommand,
            &argv,
            &env,
            &RawBytes::from("/Users/alice/work/repo"),
            "/Users/alice",
            NormalizedOutcome::Exited(0),
            2500,
        );
        let line = record_to_ndjson(
            &record,
            &SpoolMeta {
                recorded_at_unix_ms: 1_700_000_000_000,
                timing: None,
                ci_env: true,
            },
            Completion {
                wait: Some(rch_common::process_identity::SupervisorWait::Exited(0)),
                status: 0,
                wrapper_exit: 0,
                collection_failed: false,
                deadline: false,
            },
        );
        // Validates as one JSON object with the schema fields.
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["schema"], "rabs.invocation-record");
        assert_eq!(parsed["recorded_at_unix_ms"], 1_700_000_000_000_u64);
        assert_eq!(parsed["ci_env"], true);
        assert_eq!(
            parsed["schema_version"],
            u64::from(INVOCATION_RECORD_VERSION)
        );
        assert_eq!(parsed["tool"], "CargoWholeCommand");
        assert_eq!(parsed["outcome_kind"], "exited");
        assert_eq!(parsed["outcome_value"], 0);
        assert_eq!(parsed["duration_ms"], 2500);
        assert_eq!(parsed["cwd_redacted"], "~/work/repo");
        assert!(parsed["argv_correlation"].is_u64());
        // The secret never appears anywhere in the line.
        assert!(
            !line.contains("tok_live_supersecret"),
            "secret leaked into the spool line: {line}"
        );
        // The B004 raw-content audit stays empty through this path.
        assert!(record.raw_content_fields().is_empty());
    }

    #[test]
    fn b007_separate_flags_nested_values_and_shell_text_are_opaque() {
        let env = [
            (
                RawBytes::from("CARGO_HTTP_PROXY"),
                RawBytes::from("https://u:canary@host"),
            ),
            (RawBytes::from("RUSTFLAGS"), RawBytes::from("--cfg=canary")),
            (
                RawBytes::from("RUSTUP_TOOLCHAIN"),
                RawBytes::from("nightly"),
            ),
        ];
        let capture = |args: Arguments<'_>| {
            let mut record = InvocationRecord::capture(
                ToolKind::CargoWholeCommand,
                &args.raw(),
                &env,
                &RawBytes::from("/tmp"),
                "",
                NormalizedOutcome::Exited(0),
                1,
            );
            let original = record.argv_correlation;
            bound_presentation(&mut record, &args);
            assert_eq!(record.argv_correlation, original);
            assert_eq!(record.env_redacted, ["RUSTUP_TOOLCHAIN=nightly"]);
            record.argv_redacted
        };
        for suffix in [
            vec!["two words"],
            vec!["--token", "canary"],
            vec!["--token", "canary with spaces"],
            vec!["--api-key=canary"],
            vec!["--config", "registry.token='canary'"],
            vec!["https://u:canary@host"],
            vec!["--password", "秘密-canary"],
        ] {
            let words: Vec<_> = ["cargo", "test"]
                .into_iter()
                .chain(suffix)
                .map(str::to_owned)
                .collect();
            assert_eq!(capture(Arguments::Words(&words)), [REDACTED]);
        }
        assert_eq!(
            capture(Arguments::Opaque("cargo test --token canary")),
            [REDACTED]
        );
        let words = vec!["cargo".into(), "test".into(), "--workspace".into()];
        assert_eq!(capture(Arguments::Words(&words)), words);
    }

    #[test]
    fn b006_reversed_or_missing_clock_cannot_supply_an_interval() {
        let start = Boundary {
            wall_ms: 100,
            monotonic_ns: Some(12),
        };
        for monotonic_ns in [None, Some(11)] {
            let end = Boundary {
                monotonic_ns,
                ..start
            };
            assert!(timing_json((start, end)).is_none());
        }
    }

    #[test]
    fn b002_spool_appends_and_rotates_boundedly() {
        let dir = std::env::temp_dir().join(format!(
            "rabs-recorder-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("invocations.ndjsonl");
        // Two appends land in order.
        append_line(&path, "{\"a\":1}", 1024).unwrap();
        append_line(&path, "{\"b\":2}", 1024).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, "{\"a\":1}\n{\"b\":2}\n");
        // Crossing the cap rotates: current file starts fresh, previous
        // generation is preserved at .1, and a SECOND rotation drops the
        // oldest — total disk stays bounded at <= 2x the cap.
        let cap = content.len() as u64; // already at cap
        append_line(&path, "{\"c\":3}", cap).unwrap();
        let rotated = path.with_extension("ndjsonl.1");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"c\":3}\n",
            "fresh spool after rotation"
        );
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap(),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        append_line(&path, "{\"d\":4}", 1).unwrap();
        assert_eq!(std::fs::read_to_string(&rotated).unwrap(), "{\"c\":3}\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"d\":4}\n");
    }

    #[test]
    fn an_interrupted_line_never_swallows_the_next_record() {
        let dir = tempfile::tempdir().unwrap().keep();
        // The second case is cut inside a character.
        for (name, cut) in [
            ("json", b"{\"b\":".as_slice()),
            ("utf8", b"{\"b\":\"\xe2\x82"),
        ] {
            let path = dir.join(format!("{name}.ndjsonl"));
            append_line(&path, "{\"a\":1}", 1024).unwrap();
            let mut damaged = std::fs::read(&path).unwrap();
            damaged.extend_from_slice(cut);
            std::fs::write(&path, &damaged).unwrap();
            append_line(&path, "{\"c\":3}", 1024).unwrap();
            append_line(&path, "{\"d\":4}", 1024).unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                [b"{\"a\":1}\n", cut, b"\n{\"c\":3}\n{\"d\":4}\n"].concat(),
                "{name}"
            );
        }
    }

    #[test]
    fn concurrent_spool_writers_preserve_every_record() {
        let dir = tempfile::tempdir().unwrap().keep();
        let path = dir.join("invocations.ndjsonl");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let path = &path;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for sequence in 0..200 {
                        let line = serde_json::json!([worker, sequence]).to_string();
                        append_line(path, &line, u64::MAX).unwrap();
                    }
                });
            }
        });
        let content = std::fs::read_to_string(path).unwrap();
        let mut seen = std::collections::HashSet::new();
        for line in content.lines() {
            let record: [usize; 2] = serde_json::from_str(line).unwrap();
            assert!(seen.insert(record), "duplicate record: {record:?}");
        }
        let expected: std::collections::HashSet<_> = (0..8)
            .flat_map(|worker| (0..200).map(move |sequence| [worker, sequence]))
            .collect();
        assert_eq!(seen, expected);
    }
}
