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

#[cfg(all(test, unix, debug_assertions))]
#[path = "../../../tests/true_e2e/upload_accounting.rs"]
mod upload_accounting;

/// bd-xehux.7: independent local rsync endpoints and real worker processes.
/// The test drives the barriers itself. It does not exercise SSH or decide
/// whether the daemon may relocate a production request.
#[cfg(all(test, unix, debug_assertions))]
mod private_delivery {
    use super::*;
    use crate::transfer::{TransferPipeline, execute_source_rsync_attempt};
    use anyhow::{Context, Result, ensure};
    use rch_common::testing::injection::RCH_DISK_SUPERVISOR_INJECT_REGISTRY as REGISTRY;
    use rch_common::{BuildDiskBudget, WorkerCapabilities};
    use serde_json::{Value, json};
    use std::fs;
    use std::os::unix::process::CommandExt as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn worker(root: &Path) -> Command {
        let mut command = Command::new(rch_common::testing::worker_binary());
        command
            .current_dir(root)
            .env("HOME", root)
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_WKR_CANONICAL_ROOT", root)
            .env("RCH_WKR_ALIAS_ROOT", root)
            .env(REGISTRY, root.join("registry"))
            .stdin(Stdio::null());
        command
    }

    fn probe(root: &Path) -> Result<WorkerCapabilities> {
        let output = worker(root).arg("capabilities").output()?;
        ensure!(output.status.success(), "{output:?}");
        let caps: WorkerCapabilities = serde_json::from_slice(&output.stdout)?;
        ensure!(caps.build_cpu_reservation_v1.is_some(), "{caps:?}");
        Ok(caps)
    }

    fn supervisor(
        root: &Path,
        budget: BuildDiskBudget,
        marker: &str,
        receipt: &Path,
        body: &str,
    ) -> Command {
        let target = root.join("target");
        let plan = json!({
            "probe":[target], "output":[target], "receipt":receipt,
            "receipt_initialized":false, "timeout_seconds":0, "warm_policy":null,
            "require_incremental_tracking":false,
        });
        let mut command = worker(root);
        command
            .current_dir(&target)
            .process_group(0)
            .arg("disk-supervise")
            .arg(budget.max_growth_bytes.to_string())
            .arg(budget.min_free_bytes.to_string())
            .arg(marker)
            .arg(&target)
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", body]);
        command
    }

    // Withhold the response stream from recovery. Keep stderr for failure
    // diagnostics and check the status only after reading the durable receipt.
    fn receipt_decision(
        root: &Path,
        budget: BuildDiskBudget,
        build: u64,
        body: &str,
    ) -> Result<bool> {
        let pipeline = TransferPipeline::new(
            root.join("target"),
            "private".into(),
            "abcdef".into(),
            Default::default(),
        )
        .with_build_id(Some(build))
        .with_disk_budget(Some(budget));
        let receipt = root.join(format!("receipt-{build}"));
        let output = supervisor(
            root,
            budget,
            &format!("{}_DISK_BUDGET:", pipeline.deadline_marker),
            &receipt,
            body,
        )
        .output()?;
        let text = fs::read_to_string(receipt).with_context(|| format!("{output:?}"))?;
        let mut decisions = text.split_inclusive('\n').filter_map(|line| {
            if let Some(failure) = pipeline.parse_disk_budget_marker(line) {
                failure.is_prelaunch_admission_refusal().then_some(false)
            } else {
                pipeline
                    .parse_complete_disk_usage(line)
                    .filter(|usage| usage.exit_code == Some(0))
                    .map(|_| true)
            }
        });
        let started = decisions
            .next()
            .with_context(|| format!("missing typed decision: {text} {output:?}"))?;
        ensure!(decisions.next().is_none(), "multiple decisions");
        ensure!(
            output.status.code() == Some(if started { 0 } else { 120 }),
            "{text} {output:?}"
        );
        Ok(started)
    }

    // Both dispatchers selected an idle endpoint. Start a competing build
    // only after sync, and hold it until the second supervisor has decided.
    fn decide(root: &Path, budget: BuildDiskBudget, build: u64, race: bool) -> Result<bool> {
        let stop = root.join(format!("stop-{build}"));
        let mut competitor = if race {
            let body = format!(
                "echo ready >../ready-{build}; i=0; while [ ! -f ../stop-{build} ]; do \
                 i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.05; done"
            );
            let mut command = supervisor(
                root,
                budget,
                "OTHER_DISK_BUDGET:",
                &root.join(format!("other-{build}")),
                &body,
            );
            let mut child = command.spawn()?;
            let until = Instant::now() + Duration::from_secs(10);
            while !root.join(format!("ready-{build}")).exists() {
                ensure!(child.try_wait()?.is_none() && Instant::now() < until);
                std::thread::sleep(Duration::from_millis(10));
            }
            let caps = probe(root)?;
            let [held] = caps.build_disk_reservations_v1.as_slice() else {
                anyhow::bail!("missing independent reservation");
            };
            ensure!(held.reserved_bytes + held.written_bytes == budget.max_growth_bytes);
            ensure!(held.floor_bytes == budget.min_free_bytes);
            ensure!(
                held.free_bytes < held.reserved_bytes + held.floor_bytes + budget.max_growth_bytes
            );
            Some(child)
        } else {
            None
        };
        let started = receipt_decision(
            root,
            budget,
            build,
            "echo start >>../starts; cat ../root-0/input ../root-1/input >../published",
        )?;
        ensure!(started != race);
        if let Some(other) = competitor.as_mut() {
            // A separate pinned request encounters the very same holder
            // before rsync. Prove the marker and destination both work by
            // running that exact transfer after the holder leaves.
            let upload = format!(
                "echo start >>receiver-{build}; exec rsync -a -- ../../src-0/input pinned-{build}"
            );
            let marker = root.join(format!("target/receiver-{build}"));
            let dest = root.join(format!("target/pinned-{build}"));
            ensure!(!receipt_decision(root, budget, build + 100, &upload)?);
            ensure!(!marker.try_exists()? && !dest.try_exists()?);
            fs::write(stop, b"go")?;
            ensure!(other.wait()?.success());
            ensure!(receipt_decision(root, budget, build + 200, &upload)?);
            ensure!(fs::read(marker)? == b"start\n");
            ensure!(fs::read(dest)? == fs::read(root.join("root-0/input"))?);
            ensure!(!root.join("starts").try_exists()? && !root.join("published").try_exists()?);
            ensure!(probe(root)?.build_disk_reservations_v1.is_empty());
            eprintln!("pinned before_release_starts=0 after_release_starts=1");
        } else {
            ensure!(fs::read(root.join("starts"))? == b"start\n");
        }
        Ok(started)
    }

    // Read the original endpoint report without calling the client parser.
    fn counters(stdout: &[u8]) -> Result<[u64; 3]> {
        let report = std::str::from_utf8(stdout)?;
        let field = |name| -> Result<u64> {
            let mut fields = report.lines().filter_map(|line| line.strip_prefix(name));
            let value = fields.next().context("missing rsync field")?.trim();
            ensure!(fields.next().is_none(), "duplicate rsync field");
            Ok(value.trim_end_matches(" bytes").parse()?)
        };
        Ok([
            field("Total transferred file size:")?,
            field("Total bytes sent:")?,
            field("Total bytes received:")?,
        ])
    }

    fn rsync(source: &Path, destination: &Path, compressed: bool) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("rsync");
        cmd.env("LC_ALL", "C")
            .args(["-a", "--ignore-existing", "--stats", "--no-human-readable"]);
        if compressed {
            cmd.arg("-z");
        }
        cmd.arg("--")
            .arg(source)
            .arg(destination)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    #[tokio::test]
    async fn interrupted_second_root_keeps_only_the_first_sender_count() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let source = root.join("source");
        fs::write(&source, vec![7; 512 * 1024])?;
        let logs = tracing_subscriber::fmt()
            .with_env_filter("rch::source_upload=debug")
            .with_writer(std::io::sink)
            .finish();
        let _logs = tracing::subscriber::set_default(logs);
        let operation = async {
            ensure!(plan(2));
            let first = execute_source_rsync_attempt(
                rsync(&source, &root.join("first"), false),
                Transfer::begin(Some(0), Source::Rsync, 1),
            )
            .await?;
            let [_, known, _] = counters(&first.stdout)?;
            let dest = root.join("partial");
            let mut cmd = tokio::process::Command::new("rsync");
            cmd.env("LC_ALL", "C")
                .args(["--inplace", "--bwlimit=64", "--stats", "--"])
                .arg(&source)
                .arg(&dest)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // Drop the transport future only after the receiver has written
            // part of the second file. The child is kill_on_drop.
            tokio::select! {
                result = execute_source_rsync_attempt(cmd, Transfer::begin(Some(1), Source::Rsync, 1)) => {
                    anyhow::bail!("second transfer finished before interruption: {result:?}");
                }
                () = async {
                    while !fs::metadata(&dest).is_ok_and(|m| m.len() > 0) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => {}
                () = tokio::time::sleep(Duration::from_secs(10)) => {
                    anyhow::bail!("no partial transfer observed");
                }
            }
            let written = fs::metadata(dest)?.len();
            ensure!(written > 0 && written < fs::metadata(source)?.len());
            synced(1);
            Ok::<_, anyhow::Error>(known)
        };
        let (result, trace) = observe("partial", 1, "a", 9, operation).await;
        let known = result?;
        let trace = trace.context("no trace")?;
        ensure!(known > 0 && !trace.complete());
        let total = trace.total(Source::Rsync);
        ensure!(total.status == "lower_bound" && total.bytes == Some(known));
        trace.finish("unknown");
        Ok(())
    }

    fn private_budget(root: &Path) -> Result<BuildDiskBudget> {
        // Refuse to run a supervisor unless this specific binary honors
        // the private registry override. Release workers ignore it.
        let invalid = root.join("not-a-directory");
        fs::write(&invalid, b"private fixture")?;
        let denied = worker(root)
            .env(REGISTRY, invalid)
            .arg("capabilities")
            .output()?;
        let caps: WorkerCapabilities = serde_json::from_slice(&denied.stdout)?;
        ensure!(
            caps.probe_warnings
                .iter()
                .any(|w| w.contains("disk reservations unavailable"))
        );
        let free = probe(root)?
            .build_disk_free_gb
            .context("missing capacity")?;
        let unit = (free * BuildDiskBudget::GIB as f64) as u64 / 10;
        Ok(BuildDiskBudget {
            max_growth_bytes: 6 * unit,
            min_free_bytes: unit,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            warm_policy: None,
        })
    }

    #[tokio::test]
    async fn private_upload_then_refusal_retains_protocol_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let a = root.join("a");
        let b = root.join("b");
        let control = root.join("control");
        for endpoint in [&control, &a, &b] {
            for subdir in ["target", "root-0", "root-1"] {
                fs::create_dir_all(endpoint.join(subdir))?;
            }
        }
        let budget = private_budget(&a)?;
        // Establish a successful publication with the same files, options
        // and budget before inducing any contention.
        let wrapper = uuid::Uuid::new_v4().to_string();
        let payloads = [wrapper.repeat(100), wrapper.repeat(300)];
        let digest = blake3::hash(payloads.concat().as_bytes());
        for (i, payload) in payloads.iter().enumerate() {
            let src = root.join(format!("src-{i}")).join("input");
            fs::create_dir_all(src.parent().unwrap())?;
            fs::write(&src, payload)?;
            let dest = control.join(format!("root-{i}"));
            execute_source_rsync_attempt(rsync(&src, &dest, i == 1), None).await?;
        }
        ensure!(decide(&control, budget, 100, false)?);
        ensure!(blake3::hash(&fs::read(control.join("published"))?) == digest);
        let log = tempfile::NamedTempFile::new()?;
        let writer = log.reopen()?;
        let logs = tracing_subscriber::fmt()
            .json()
            .with_env_filter("rch::source_upload=debug")
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let _logs = tracing::subscriber::set_default(logs);
        let mut admissions = Vec::new();
        let mut sent = Vec::new();
        for (index, (id, endpoint, race)) in [("a", &a, true), ("a", &a, true), ("b", &b, false)]
            .into_iter()
            .enumerate()
        {
            let ordinal = index + 1;
            let build = ordinal as u64 + 100;
            let before = probe(endpoint)?;
            ensure!(before.build_disk_reservations_v1.is_empty());
            ensure!(
                before.build_disk_free_gb.context("capacity")? * BuildDiskBudget::GIB as f64
                    >= (budget.max_growth_bytes + budget.min_free_bytes) as f64
            );
            let started = Instant::now();
            let operation = async {
                ensure!(plan(2));
                let mut total = 0u64;
                for (i, payload) in payloads.iter().enumerate() {
                    let src = root.join(format!("src-{i}")).join("input");
                    let dest = endpoint.join(format!("root-{i}"));
                    let key = Transfer::begin(Some(i), Source::Rsync, 1);
                    let output =
                        execute_source_rsync_attempt(rsync(&src, &dest, i == 1), key).await?;
                    let [file, up, down] = counters(&output.stdout)?;
                    ensure!(file == if index == 1 { 0 } else { payload.len() as u64 });
                    ensure!(up > 0 && down > 0);
                    ensure!(fs::read(dest.join("input"))? == payload.as_bytes());
                    total = total.checked_add(up).context("endpoint total overflow")?;
                    eprintln!(
                        "attempt={ordinal} root={i} compressed={} file={file} sent={up} received={down}",
                        i == 1
                    );
                }
                synced(2);
                let synced_at = started.elapsed();
                let launched = decide(endpoint, budget, build, race)?;
                Ok::<_, anyhow::Error>((total, launched, synced_at))
            };
            let (result, trace) = observe(&wrapper, ordinal, id, build, operation).await;
            let (total, launched, sync_time) = result?;
            trace.context("no trace")?.finish(if launched {
                "completed"
            } else {
                "disk_admission_refused"
            });
            let elapsed = started.elapsed();
            let mut events: Vec<Value> = fs::read_to_string(log.path())?
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).map(|row| row["fields"].clone()))
                .collect::<Result<_, _>>()?;
            events.reverse();
            events.push(events[0].clone());
            admissions.push(upload_accounting::Attempt {
                worker: id,
                build,
                started: Some(launched),
            });
            sent.push(total);
            let cumulative = sent.iter().copied().sum::<u64>();
            let refused = cumulative - if launched { total } else { 0 };
            let replay = |rows: &[Value]| upload_accounting::account(rows, &wrapper, &admissions);
            let observed = replay(&events)?;
            ensure!(observed.unknown_attempts == 0);
            ensure!(observed.sent.lower == cumulative && observed.sent.upper == Some(cumulative));
            ensure!(
                observed.unstarted.lower == refused && observed.unstarted.upper == Some(refused)
            );
            if launched {
                // Losing the terminal response leaves launch uncertain.
                // Recovering it narrows only the non-start interval.
                let mut lost = admissions.clone();
                lost[index].started = None;
                let uncertain = upload_accounting::account(&events, &wrapper, &lost)?;
                ensure!(uncertain.sent == observed.sent && uncertain.unknown_attempts == 1);
                ensure!(uncertain.unstarted.lower == refused);
                ensure!(uncertain.unstarted.upper == Some(cumulative));
                let gap: Vec<_> = events
                    .iter()
                    .filter(|e| e["pipeline_attempt"] != 1)
                    .cloned()
                    .collect();
                let absent = replay(&gap)?;
                ensure!(absent.unknown_attempts == 1);
                ensure!(absent.sent.lower == sent[1] + total && absent.sent.upper.is_none());
                ensure!(absent.unstarted.lower == sent[1] && absent.unstarted.upper.is_none());
                ensure!(observed.sent.lower - total == sent[0] + sent[1]);
                eprintln!(
                    "final_only={total} recovered={observed:?} lost_ack={uncertain:?} gap={absent:?}"
                );
            }
            let sample = events
                .iter()
                .position(|row| row["event"] == "sample" && row["pipeline_attempt"] == ordinal)
                .context("missing sample")?;
            let missing = events.remove(sample)["bytes"]
                .as_u64()
                .context("missing count")?;
            let partial = replay(&events)?;
            ensure!(partial.unknown_attempts == 1 && partial.sent.upper.is_none());
            ensure!(partial.sent.lower == cumulative - missing);
            eprintln!(
                "attempt={ordinal} worker={id} eligible=true started={launched} sent={total} sync_us={} fixture_us={}",
                sync_time.as_micros(),
                elapsed.as_micros()
            );
        }
        ensure!(blake3::hash(&fs::read(b.join("published"))?) == digest);
        // The second transfer copied zero files but still cost bytes.
        ensure!(sent[0] > sent[1] && sent[1] > 0);
        Ok(())
    }

    // Private caller time includes rsync, the actual supervisor, receipt
    // recovery and reading the publication. It excludes SSH and the daemon.
    // Keep this out of ordinary unit runs: it launches 306 worker processes.
    #[tokio::test]
    #[ignore = "explicit paired source upload timing on an isolated local ledger"]
    async fn private_upload_diagnostics_tails() -> Result<()> {
        const ORDERS: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let budget = private_budget(&root)?;
        let source = root.join("source");
        let payload = uuid::Uuid::new_v4().to_string().repeat(100);
        fs::write(&source, &payload)?;
        let digest = blake3::hash(payload.as_bytes());
        let log = tempfile::NamedTempFile::new()?;
        let subscribers = ["rch::source_upload=warn", "rch::source_upload=debug"].map(|filter| {
            let writer = log.as_file().try_clone().unwrap();
            tracing::Dispatch::new(
                tracing_subscriber::fmt()
                    .json()
                    .with_env_filter(filter)
                    .with_writer(move || writer.try_clone().unwrap())
                    .finish(),
            )
        });
        let mut transfer = Vec::new();
        let mut caller = Vec::new();
        for round in 0..102 {
            let mut sync_us = [0; 3];
            let mut caller_us = [0; 3];
            for arm in ORDERS[round % ORDERS.len()] {
                let enabled = arm == 2;
                let _guard = tracing::dispatcher::set_default(&subscribers[usize::from(enabled)]);
                let before = log.as_file().metadata()?.len();
                let build = (3 * round + arm + 1) as u64;
                let wrapper = uuid::Uuid::new_v4().to_string();
                let endpoint = root.join(format!("trial-{build:03}"));
                fs::create_dir_all(endpoint.join("target"))?;
                let dest = endpoint.join("input");
                let started = Instant::now();
                let operation = async {
                    let key = Transfer::begin(plan(1).then_some(0), Source::Rsync, 1);
                    let output =
                        execute_source_rsync_attempt(rsync(&source, &dest, false), key).await?;
                    synced(1);
                    sync_us[arm] = started.elapsed().as_micros() as i128;
                    ensure!(receipt_decision(
                        &endpoint,
                        budget,
                        build,
                        "echo start >>../starts; cat ../input >../published",
                    )?);
                    Ok::<_, anyhow::Error>(output)
                };
                let (result, trace) = observe(&wrapper, 1, "local", build, operation).await;
                let output = result?;
                if let Some(trace) = &trace {
                    trace.finish("completed");
                }
                let published = fs::read(endpoint.join("published"))?;
                caller_us[arm] = started.elapsed().as_micros() as i128;
                ensure!(blake3::hash(&published) == digest);
                ensure!(fs::read(endpoint.join("starts"))? == b"start\n");
                let [file, sent, received] = counters(&output.stdout)?;
                ensure!(file == payload.len() as u64 && sent > 0 && received > 0);
                ensure!(trace.is_some() == enabled);
                ensure!((log.as_file().metadata()?.len() > before) == enabled);
                if let Some(trace) = trace {
                    let total = trace.total(Source::Rsync);
                    ensure!(total.status == "exact" && total.bytes == Some(sent));
                }
            }
            transfer.push(sync_us);
            caller.push(caller_us);
        }
        for (stage, samples) in [("transfer", transfer), ("private_caller", caller)] {
            for (index, label) in ["off", "repeat", "on", "repeat-off", "on-off"]
                .iter()
                .enumerate()
            {
                let mut values: Vec<_> = samples
                    .iter()
                    .map(|row| match index {
                        3 => row[1] - row[0],
                        4 => row[2] - row[0],
                        _ => row[index],
                    })
                    .collect();
                values.sort_unstable();
                let [p50, p95, p99] =
                    [50usize, 95, 99].map(|p| values[(p * values.len()).div_ceil(100) - 1]);
                eprintln!(
                    "{stage} arm={label} n={} us p50={p50} p95={p95} p99={p99}",
                    values.len()
                );
            }
        }
        Ok(())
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
