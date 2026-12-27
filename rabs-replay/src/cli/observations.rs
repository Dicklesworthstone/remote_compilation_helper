//! Join a caller's measured wait to the dispatcher's admitted attempts.
//! The caller consumes one JSON result and waits for process exit. Its clock
//! is never used to order events on the dispatcher or on a worker.

use std::collections::{BTreeMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::io::{BufReader, Read as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use rabs_protocol::invocation_record::{CorpusRow, argv_correlation, read_corpus_row};
use rabs_protocol::redaction::correlation_hash;
use serde_json::{Value, json};

use crate::scenario_labels::InvocationTiming;

pub(super) const MAX_CALLS: usize = 10_000;
const MAX_ATTEMPTS: usize = 32;
const SCHEMA: &str = "rabs.caller-observation.v1";

/// Keep draining an oversized document so observing never breaks the child's
/// stdout pipe. Never echo command text, stderr, paths or an arbitrary value
/// taken from the result.
fn receipt(mut stdout: impl std::io::Read) -> Option<Value> {
    const LIMIT: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    let read = stdout
        .by_ref()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if read as u64 > LIMIT {
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn label(value: &Value) -> Option<u64> {
    let name = value.as_str()?;
    (!name.trim().is_empty()).then(|| correlation_hash(name.as_bytes()))
}

fn admission(result: &Value, status: i32) -> Option<Value> {
    let reference = &result["admission"];
    let build = reference["remote_build_id"].as_str()?.parse::<u64>().ok()?;
    if result["api_version"] != "1.0"
        || result["location"] != "remote"
        || result["worker_id"] != reference["worker_id"]
        || result["remote_exit_code"] != status
        || reference["strict_remote"] != true
        || reference["terminal_acknowledged"] != true
        || !(1..(1 << 63)).contains(&build)
    {
        return None;
    }
    let reference = json!({
        "wrapper": label(&reference["local_wrapper_id"])?,
        "last": [label(&reference["worker_id"])?, build],
        "count": result["remote_attempts"].as_u64()?,
        "admission_ms": result["admission_ms"].as_u64()?,
        "pipeline_ms": result["pipeline_ms"].as_u64()?,
        "selection_us": result["selection_us"].as_u64(),
    });
    valid_admission(&reference).then_some(reference)
}

fn valid_admission(reference: &Value) -> bool {
    let Some([worker, build]) = reference["last"].as_array().map(Vec::as_slice) else {
        return false;
    };
    reference["wrapper"].is_u64()
        && worker.is_u64()
        && build
            .as_u64()
            .is_some_and(|id| (1..(1 << 63)).contains(&id))
        && reference["count"].as_u64().is_some_and(|n| n > 0)
        && reference["admission_ms"].is_u64()
        && reference["pipeline_ms"].is_u64()
        && (reference["selection_us"].is_null() || reference["selection_us"].is_u64())
}

pub(super) fn observe(command: &[String]) -> Result<String, String> {
    for key in ["RCH_BENCH_SESSION", "RCH_BENCH_AGENT"] {
        if !std::env::var(key).is_ok_and(|s| !s.trim().is_empty()) {
            return Err(format!("observe requires a nonempty {key}"));
        }
    }
    // A correlation label only. Repeated labels invalidate both samples.
    // The durable admission in the result independently identifies the job.
    let request_id = RandomState::new().hash_one(Instant::now()).to_string();
    let mut exec = Command::new("rch");
    exec.args(["--json", "exec", "--require-remote", "--"])
        .args(command)
        .env("RCH_BENCH_REQUEST", &request_id)
        .stdout(Stdio::piped());
    let start = Instant::now();
    let mut child = exec.spawn().map_err(|e| format!("start rch: {e}"))?;
    let document = child.stdout.take().and_then(receipt);
    let exit = child.wait().map_err(|e| format!("wait for rch: {e}"))?;
    let elapsed = u64::try_from(start.elapsed().as_nanos()).map_err(|_| "caller clock overflow")?;
    let status = exit.code();
    let result = document.unwrap_or(Value::Null);
    let reference = status.and_then(|code| admission(&result, code));
    let outcome = match result["outcome"].as_str() {
        Some("completed") if reference.is_some() => "delivered",
        Some("refused") if status.is_some_and(|s| s != 0) => "refused",
        _ => "unconfirmed",
    };
    Ok(json!({
        "schema": SCHEMA,
        "request": correlation_hash(request_id.as_bytes()),
        "argv": argv_correlation(command.iter().map(String::as_bytes)),
        "elapsed_ns": elapsed,
        "exit": status,
        "outcome": outcome,
        "admission": reference,
    })
    .to_string())
}

/// Half-open spans from one clock only. Keep the sum at nanosecond precision
/// through the union, even if a future parallel producer nests its spans.
fn union_ns(mut spans: Vec<(u64, u64)>) -> Option<u64> {
    spans.sort_unstable();
    let mut high = 0;
    let mut total = 0_u64;
    for (start, end) in spans {
        end.checked_sub(start)?;
        total = total.checked_add(end.saturating_sub(high.max(start)))?;
        high = high.max(end);
    }
    Some(total)
}

/// Each successful pipeline schedules a spool append. A transport failure can
/// appear only in the next prefix. The terminal count comes from the caller,
/// independently of which records survived a rotation.
fn match_window(call: &Value, rows: &[Value]) -> Option<Value> {
    let receipt = &call["admission"];
    let count = usize::try_from(receipt["count"].as_u64()?).ok()?;
    if !(1..=MAX_ATTEMPTS).contains(&count) || call["outcome"] != "delivered" {
        return None;
    }
    let mut by_attempt = BTreeMap::new();
    for row in rows {
        let dispatch = &row["timing"]["dispatch"];
        let n = dispatch["attempts"].as_array()?.len();
        if n == 0 || n > count || by_attempt.insert(n, row).is_some() {
            return None;
        }
    }
    let last = *by_attempt.get(&count)?;
    let timing = InvocationTiming::parse(last)?;
    let dispatch = &last["timing"]["dispatch"];
    let admissions = dispatch["admissions"].as_array()?;
    let attempts = dispatch["attempts"].as_array()?;
    let wrapper = receipt["wrapper"].as_u64()?;
    let status = call["exit"].as_u64()?;
    if admissions.len() != count
        || admissions.last()? != &receipt["last"]
        || last["wrapper_exit_code"] != status
        || last["delivery"] != "completed"
        || last["deadline_enforced"] != false
        || timing.agent.is_none()
        || timing.session.is_none()
    {
        return None;
    }
    let mut spans = Vec::new();
    let mut builds = HashSet::new();
    let mut previous = timing.start_ns;
    let mut details = Vec::new();
    for (index, attempt) in attempts.iter().enumerate() {
        let ordinal = index + 1;
        let [worker, build] = admissions[index].as_array()?.as_slice() else {
            return None;
        };
        let build = build.as_u64()?;
        let start = attempt["start_ns"].as_u64()?;
        let end = attempt["end_ns"].as_u64()?;
        let admission_ns = attempt["admission_ns"].as_u64()?;
        let selection = &attempt["selection_us"];
        if worker.as_u64().is_none()
            || !(1..(1 << 63)).contains(&build)
            || !builds.insert(build)
            || attempt["ordinal"] != ordinal
            || start < previous
            || end < start
            || admission_ns > start - previous
            || !(selection.is_null() || selection.is_u64())
        {
            return None;
        }
        spans.push((start, end));
        previous = end;
        let row = by_attempt.get(&ordinal);
        if attempt["expects_row"].as_bool()? != row.is_some() {
            return None;
        }
        if let Some(row) = row {
            let t = InvocationTiming::parse(row)?;
            let window = &row["timing"]["dispatch"];
            if t.start_ns != timing.start_ns
                || t.ingress_ms != timing.ingress_ms
                || t.end_ns != end
                || t.domain != timing.domain
                || t.agent != timing.agent
                || t.session != timing.session
                || window["version"] != 1
                || window["truncated"] != false
                || window["wrapper"] != wrapper
                || window["request"] != call["request"]
                || row["argv_correlation"] != call["argv"].as_u64()?
                || row["cwd_redacted"] != last["cwd_redacted"]
                || row["tool"] != last["tool"]
                || window["admissions"].as_array()? != &admissions[..ordinal]
                || window["attempts"].as_array()? != &attempts[..ordinal]
                || row.get("events_truncated").is_some_and(|v| v != false)
            {
                return None;
            }
        }
        // This is a subset of the dispatcher's admission interval. Older
        // daemons and resumed selections cannot supply it.
        let queue = &attempt["queue_timing_v1"];
        let (queued, queue_wait) = if queue.is_null() {
            (None, None)
        } else {
            let queued = queue["queued"].as_bool()?;
            let wait = queue["wait_ns"].as_u64()?;
            if queue["request"] != call["request"]
                || queue["build_id"] != build
                || (!queued && wait != 0)
                || wait > admission_ns
            {
                return None;
            }
            (Some(queued), Some(wait))
        };
        let phases = &attempt["phases"];
        let phase = |key: &str| phases[key].as_u64();
        let worker_timing = &attempt["worker_timing"];
        let (worker_admission, worker_execution) = if worker_timing.is_null() {
            (None, None)
        } else {
            let admission = worker_timing["admission_ns"].as_u64()?;
            let execution = worker_timing["execution_ns"].as_u64()?;
            if worker_timing["request"] != call["request"]
                || row?["wait_scope"] != "supervised_child"
                || admission.checked_add(execution)? > end - start
            {
                return None;
            }
            (Some(admission), Some(execution))
        };
        details.push(json!({
            "ordinal": ordinal, "admission_ns": admission_ns,
            "daemon_queued": queued, "daemon_queue_wait_ns": queue_wait,
            "selection_us": selection.as_u64(), "pipeline_ns": end - start,
            "upload_ms": phase("sync_up"), "transport_ms": phase("exec"),
            "download_ms": phase("sync_down"),
            "worker_admission_ns": worker_admission,
            "worker_execution_ns": worker_execution,
            "recorded_exit": row.and_then(|r| r["wrapper_exit_code"].as_i64()),
        }));
    }
    let terminal = attempts.last()?;
    let (start, end) = *spans.last()?;
    if terminal["admission_ns"].as_u64()? / 1_000_000 != receipt["admission_ms"].as_u64()?
        || terminal["selection_us"] != receipt["selection_us"]
        || (end - start) / 1_000_000 < receipt["pipeline_ms"].as_u64()?
    {
        return None;
    }
    let observed = timing.end_ns.checked_sub(timing.start_ns)?;
    let outside = call["elapsed_ns"].as_u64()?.checked_sub(observed)?;
    Some(json!({
        "dispatcher_ns": observed,
        "outside_dispatcher_ns": outside,
        "pipeline_union_ns": union_ns(spans)?,
        "attempts": details,
    }))
}

pub(super) fn inspect(path: &Path, expected: usize, spool: &[&str]) -> Result<Value, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("open caller observations: {e}"))?;
    let mut reader = BufReader::new(file);
    let mut scratch = Vec::new();
    let mut calls = Vec::new();
    let mut requests = HashSet::new();
    let mut repeated = HashSet::new();
    while let Some(row) = read_corpus_row(&mut reader, &mut scratch, 4096)
        .map_err(|e| format!("read caller observations: {e}"))?
    {
        if calls.len() == expected {
            return Err("caller file exceeds --expected-calls".into());
        }
        let call = match row {
            CorpusRow::Text(line) => serde_json::from_str::<Value>(line).ok(),
            _ => None,
        };
        let call = call.filter(|c| {
            c["schema"] == SCHEMA
                && c["request"].is_u64()
                && c["argv"].is_u64()
                && c["elapsed_ns"].is_u64()
                && match (c["outcome"].as_str(), c["exit"].as_u64()) {
                    (Some("refused"), Some(1..=255)) => c["admission"].is_null(),
                    (Some("delivered"), Some(0..=255)) => valid_admission(&c["admission"]),
                    (Some("unconfirmed"), Some(0..=255)) => true,
                    (Some("unconfirmed"), None) => c.get("exit").is_some_and(Value::is_null),
                    _ => false,
                }
        });
        if let Some(id) = call.as_ref().and_then(|c| c["request"].as_u64())
            && !requests.insert(id)
        {
            repeated.insert(id);
        }
        calls.push(call);
    }

    // Keep only bounded records for the requested calls. A second copy of
    // the same prefix invalidates the request, irrespective of file order.
    let mut records: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let mut truncated = HashSet::new();
    for line in spool {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(id) = value["timing"]["dispatch"]["request"].as_u64() else {
            continue;
        };
        if requests.contains(&id) && !repeated.contains(&id) && !truncated.contains(&id) {
            let rows = records.entry(id).or_default();
            if rows.len() == MAX_ATTEMPTS || line.len() > 64 * 1024 {
                // This disqualifies the dispatcher window alone. The parent
                // still observed a result and measured its own elapsed time.
                truncated.insert(id);
                rows.clear();
            } else {
                rows.push(value);
            }
        }
    }

    let mut samples = Vec::new();
    let mut matched = 0_usize;
    let mut delivered = 0_usize;
    let mut failed = 0_usize;
    let mut refused = 0_usize;
    let mut unconfirmed = 0_usize;
    for (index, call) in calls.iter().enumerate() {
        let Some(call) = call else { continue };
        let Some(id) = call["request"].as_u64() else {
            continue;
        };
        if repeated.contains(&id) {
            continue;
        }
        match call["outcome"].as_str() {
            Some("delivered") => {
                delivered += 1;
                failed += usize::from(call["exit"] != 0);
            }
            Some("refused") => refused += 1,
            _ => unconfirmed += 1,
        }
        let window = records.get(&id).and_then(|rows| match_window(call, rows));
        matched += usize::from(window.is_some());
        samples.push(json!({
            "index": index,
            "elapsed_ns": call["elapsed_ns"].as_u64(),
            "outcome": call["outcome"].as_str(),
            "exit": call["exit"].as_u64(),
            "dispatch": window,
        }));
    }
    Ok(json!({
        "expected": expected,
        "missing": expected - samples.len(),
        "matched": matched,
        "delivered": delivered,
        "failed": failed,
        "refused": refused,
        "unconfirmed": unconfirmed,
        "samples": samples,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::invocation_record::INVOCATION_RECORD_VERSION;

    fn example() -> (Value, Vec<Value>) {
        let call = json!({
            "schema": SCHEMA, "request": 91, "argv": 93, "elapsed_ns": 28_000_000,
            "exit": 0, "outcome": "delivered",
            "admission": {"wrapper": 99, "last": [10, 52], "count": 2,
                "admission_ms": 3, "pipeline_ms": 6, "selection_us": 51},
        });
        let mut rows = Vec::new();
        let mut admissions = Vec::new();
        let mut attempts = Vec::new();
        for (ordinal, build, start, end, exit) in [(1, 51, 6, 9, 137), (2, 52, 18, 24, 0)] {
            admissions.push([10, build]);
            attempts.push(json!({
                "ordinal": ordinal, "start_ns": start * 1_000_000, "end_ns": end * 1_000_000,
                "selection_us": 51, "admission_ns": 3_900_000, "expects_row": true,
                "phases": {"exec": 2},
                "worker_timing": {"request": 91, "admission_ns": 10, "execution_ns": 1_500_000}
            }));
            rows.push(json!({
                "schema": "rabs.invocation-record", "schema_version": INVOCATION_RECORD_VERSION,
                "tool": "CargoWholeCommand", "argv_correlation": 93, "argv_redacted": [],
                "cwd_redacted": "workspace", "duration_ms": 2, "recorded_at_unix_ms": 98,
                "wait_scope": "supervised_child", "delivery": "completed", "outcome_kind": "exited",
                "outcome_value": exit, "wrapper_exit_code": exit, "deadline_enforced": false,
                "timing": {
                    "version": 2, "start_ns": 1_000_000, "end_ns": end * 1_000_000,
                    "elapsed_ns": (end - 1) * 1_000_000, "agent": 92, "session": 18,
                    "clock_domain": 94, "ingress_unix_ms": 50, "completion_unix_ms": 50 + end,
                    "dispatch": {"version": 1, "request": 91, "wrapper": 99,
                        "admissions": admissions, "attempts": attempts, "truncated": false}
                }
            }));
        }
        (call, rows)
    }

    #[test]
    fn observation_validates_prior_attempts_and_keeps_caller_time_separate() {
        let (call, mut rows) = example();
        let report = match_window(&call, &rows).unwrap();
        assert_eq!(report["pipeline_union_ns"], 9_000_000);
        assert_eq!(report["dispatcher_ns"], 23_000_000);
        assert_eq!(report["outside_dispatcher_ns"], 5_000_000);
        assert_eq!(report["attempts"][0]["recorded_exit"], 137);
        assert_eq!(report["attempts"][1]["recorded_exit"], 0);
        assert_eq!(report["attempts"][1]["worker_execution_ns"], 1_500_000);
        assert!(report["attempts"][0]["download_ms"].is_null());
        rows.reverse();
        assert_eq!(match_window(&call, &rows).unwrap(), report);
        assert!(match_window(&call, &rows[..1]).is_none());
        assert!(match_window(&call, &rows[1..]).is_none());
        assert!(match_window(&call, &[]).is_none());
        rows.push(rows[1].clone());
        assert!(match_window(&call, &rows).is_none());

        // A pipeline error has no completed invocation row, but still costs time.
        let mut terminal = rows.remove(0);
        let prior = &mut terminal["timing"]["dispatch"]["attempts"][0];
        prior["expects_row"] = false.into();
        prior["phases"] = Value::Null;
        prior["worker_timing"] = Value::Null;
        let report = match_window(&call, &[terminal]).unwrap();
        assert_eq!(report["pipeline_union_ns"], 9_000_000);
        assert!(report["attempts"][0]["recorded_exit"].is_null());
    }

    #[test]
    fn observation_queue_wait_belongs_to_the_admitted_attempt() {
        let (call, mut rows) = example();
        let path = "/timing/dispatch/attempts/1";
        let queue = |rows: &mut [Value], value: Value| {
            rows[1].pointer_mut(path).unwrap()["queue_timing_v1"] = value;
        };
        let valid = json!({"request": 91, "build_id": 52, "queued": true, "wait_ns": 3_000_000});
        queue(&mut rows, valid.clone());
        let report = match_window(&call, &rows).unwrap();
        assert!(report["attempts"][0]["daemon_queue_wait_ns"].is_null());
        assert!(report["attempts"][0]["daemon_queued"].is_null());
        assert_eq!(report["attempts"][1]["daemon_queue_wait_ns"], 3_000_000);
        assert_eq!(report["attempts"][1]["daemon_queued"], true);
        assert_eq!(report["dispatcher_ns"], 23_000_000);
        for (key, value) in [
            ("request", json!(90)),
            ("build_id", json!(51)),
            ("queued", json!(false)),
            ("wait_ns", json!(3_900_001)),
            ("wait_ns", json!(u64::MAX)),
        ] {
            let mut damaged = valid.clone();
            damaged[key] = value;
            queue(&mut rows, damaged);
            assert!(match_window(&call, &rows).is_none(), "{key}");
        }
        queue(
            &mut rows,
            json!({"request": 91, "build_id": 52, "queued": false, "wait_ns": 0}),
        );
        let report = match_window(&call, &rows).unwrap();
        assert_eq!(report["attempts"][1]["daemon_queue_wait_ns"], 0);
        assert_eq!(report["attempts"][1]["daemon_queued"], false);
    }

    #[test]
    fn observation_rejects_restarts_unrelated_work_and_impossible_clocks() {
        let (call, rows) = example();
        for (index, path, value) in [
            (0, "/timing/agent", Value::Null),
            (0, "/timing/session", json!(5)),
            (0, "/timing/clock_domain", json!(7)),
            (0, "/timing/dispatch/request", json!(100)),
            (1, "/timing/dispatch/wrapper", json!(100)),
            (0, "/timing/dispatch/truncated", json!(true)),
            (1, "/timing/dispatch/admissions/1/1", json!(51)),
            (1, "/timing/dispatch/attempts/1/start_ns", json!(0)),
            (1, "/timing/dispatch/attempts/1/end_ns", json!(u64::MAX)),
            (
                1,
                "/timing/dispatch/attempts/1/admission_ns",
                json!(u64::MAX),
            ),
            (1, "/timing/dispatch/attempts/1/ordinal", json!(1)),
            (1, "/timing/dispatch/attempts/1/selection_us", json!(0)),
            (
                1,
                "/timing/dispatch/attempts/1/worker_timing/request",
                json!(0),
            ),
            (1, "/argv_correlation", json!(11)),
            (1, "/timing/dispatch", Value::Null),
        ] {
            let mut damaged = rows.clone();
            *damaged[index].pointer_mut(path).unwrap() = value;
            assert!(match_window(&call, &damaged).is_none(), "{path}");
        }
        for (path, value) in [
            ("/elapsed_ns", json!(22_000_000)),
            ("/exit", json!(101)),
            ("/outcome", json!("unconfirmed")),
            ("/admission/count", json!(u64::MAX)),
            ("/admission/last/0", json!(81)),
        ] {
            let mut damaged = call.clone();
            *damaged.pointer_mut(path).unwrap() = value;
            assert!(match_window(&damaged, &rows).is_none(), "{path}");
        }
    }

    #[test]
    fn observation_coverage_counts_entirely_missing_callers_and_refusals() {
        let (call, rows) = example();
        let scratch = super::super::ScratchDir::create("observation").unwrap();
        let path = scratch.path.join("calls.ndjsonl");
        let mut refused = call.clone();
        refused["request"] = 100.into();
        refused["exit"] = 103.into();
        refused["outcome"] = "refused".into();
        refused["admission"] = Value::Null;
        let mut other = rows[0].clone();
        other["timing"]["dispatch"]["request"] = 8.into();
        let lines = [rows[1].to_string(), other.to_string(), rows[0].to_string()];
        let spool = lines.each_ref().map(String::as_str);
        std::fs::write(&path, format!("{call}\n{refused}\npartial")).unwrap();
        let report = inspect(&path, 4, &spool).unwrap();
        assert_eq!(report["matched"], 1);
        assert_eq!(report["delivered"], 1);
        assert_eq!(report["refused"], 1);
        assert_eq!(report["missing"], 2);
        assert_eq!(inspect(&path, 4, &[]).unwrap()["matched"], 0);
        assert!(inspect(&path, 2, &spool).is_err());
        let duplicates = scratch.path.join("duplicates.ndjsonl");
        std::fs::write(&duplicates, format!("{call}\n{call}")).unwrap();
        let report = inspect(&duplicates, 2, &spool).unwrap();
        assert_eq!(report["missing"], 2);
        assert_eq!(report["matched"], 0);

        let overflow = vec![spool[0]; MAX_ATTEMPTS + 1];
        let report = inspect(&path, 4, &overflow).unwrap();
        assert_eq!(report["matched"], 0);
        assert_eq!(report["delivered"], 1);
        assert_eq!(report["samples"][0]["elapsed_ns"], call["elapsed_ns"]);

        let invalid = scratch.path.join("invalid.ndjsonl");
        refused["outcome"] = "delivered".into();
        std::fs::write(&invalid, refused.to_string()).unwrap();
        let report = inspect(&invalid, 1, &spool).unwrap();
        assert_eq!(report["missing"], 1);
        assert_eq!(report["delivered"], 0);
    }

    #[test]
    fn observation_admission_requires_the_observed_exit_and_acknowledgement() {
        let mut result = json!({
            "api_version": "1.0", "location": "remote", "worker_id": "w",
            "remote_exit_code": 101, "remote_attempts": 2, "admission_ms": 8, "pipeline_ms": 10,
            "admission": {"local_wrapper_id": "private-wrapper", "worker_id": "w",
                "remote_build_id": "9007199254740993", "strict_remote": true,
                "terminal_acknowledged": true}
        });
        let verified = admission(&result, 101).unwrap();
        assert_eq!(verified["last"][1], 9_007_199_254_740_993_u64);
        assert!(!verified.to_string().contains("private"));
        assert!(admission(&result, 0).is_none());
        for field in ["worker_id", "strict_remote", "terminal_acknowledged"] {
            let mut broken = result.clone();
            broken["admission"][field] = false.into();
            assert!(admission(&broken, 101).is_none());
        }
        result["remote_attempts"] = 0.into();
        assert!(admission(&result, 101).is_none());
    }

    #[test]
    fn observation_union_is_half_open_and_never_wraps() {
        assert_eq!(union_ns(vec![(3, 5), (5, 6), (0, 1)]), Some(4));
        assert_eq!(union_ns(vec![(3, 5), (3, 5), (2, 8), (9, 9)]), Some(6));
        assert_eq!(union_ns(vec![(7, 7)]), Some(0));
        assert_eq!(union_ns(vec![(1, u64::MAX), (0, 5)]), Some(u64::MAX));
        assert_eq!(union_ns(vec![(5, 3)]), None);
    }

    #[test]
    fn observation_receipt_requires_one_complete_bounded_document() {
        assert!(receipt(&b"{}{}"[..]).is_none());
        assert!(receipt(&b"{"[..]).is_none());
        assert_eq!(receipt(&b"{}\n"[..]), Some(json!({})));
        let mut oversized = std::io::repeat(b' ').take(2_000_000);
        assert!(receipt(&mut oversized).is_none());
        assert_eq!(oversized.limit(), 0);
    }
}
