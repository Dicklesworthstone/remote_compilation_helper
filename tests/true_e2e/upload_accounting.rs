//! Independent reader shared by the strict delivery pilot and the private
//! transfer tests. Only count sender protocol bytes. A file length, a download
//! or the summary of the last attempt cannot fill a gap in an earlier one.

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, PartialEq, Eq)]
struct Sent {
    measured: Option<u64>,
    exact: bool,
}

impl Sent {
    fn add(&mut self, bytes: u64) -> Result<()> {
        self.measured = Some(
            self.measured
                .unwrap_or_default()
                .checked_add(bytes)
                .context("rsync sender counter overflow")?,
        );
        Ok(())
    }
}

/// Independent facts from admission and payload receipts, in dispatch order.
/// A lost acknowledgment alone proves neither execution nor refusal.
#[derive(Clone, Copy)]
pub(super) struct Attempt<'a> {
    pub worker: &'a str,
    pub build: u64,
    pub started: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Interval {
    pub lower: u64,
    pub upper: Option<u64>,
}

impl Interval {
    fn zero() -> Self {
        Self {
            lower: 0,
            upper: Some(0),
        }
    }

    fn include(&mut self, sent: &Sent, certain: bool) -> Result<()> {
        let add = |a: u64, b| a.checked_add(b).context("wrapper sender count overflow");
        if certain && let Some(n) = sent.measured {
            self.lower = add(self.lower, n)?;
        }
        self.upper = match (self.upper, sent.measured, sent.exact) {
            (Some(previous), Some(n), true) => Some(add(previous, n)?),
            _ => None,
        };
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Uploads {
    pub sent: Interval,
    // Bytes on attempts that never started the payload. This does not
    // establish whether a provisional reservation could have saved them.
    pub unstarted: Interval,
    pub unknown_attempts: usize,
}

/// Count admitted attempts even when all their diagnostics were lost.
/// The final transfer counters and any result downloads are never inputs.
pub(super) fn account(
    events: &[Value],
    wrapper: &str,
    attempts: &[Attempt<'_>],
) -> Result<Uploads> {
    ensure!(!attempts.is_empty(), "missing admission history");
    let mut groups = vec![Vec::new(); attempts.len()];
    for row in events.iter().filter(|e| e["local_wrapper_id"] == wrapper) {
        let ordinal = row["pipeline_attempt"]
            .as_u64()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| usize::try_from(n).ok())
            .context("invalid attempt number")?;
        groups
            .get_mut(ordinal)
            .context("unadmitted attempt")?
            .push(row);
    }
    let mut uploads = Uploads {
        sent: Interval::zero(),
        unstarted: Interval::zero(),
        unknown_attempts: 0,
    };
    let mut seen = BTreeSet::new();
    for (attempt, records) in attempts.iter().zip(groups) {
        ensure!(
            seen.insert((attempt.worker, attempt.build)),
            "reused admission"
        );
        let sent = read_attempt(records, attempt.worker, attempt.build)?;
        uploads.sent.include(&sent, true)?;
        if attempt.started != Some(true) {
            uploads
                .unstarted
                .include(&sent, attempt.started == Some(false))?;
        }
        uploads.unknown_attempts += usize::from(!sent.exact || attempt.started.is_none());
    }
    Ok(uploads)
}

/// The caller supplies the identity from independent admission records. A
/// lost start, sample or end leaves a lower bound, even if the remaining
/// end record claims exact coverage. Contradictions invalidate the reading.
fn read_attempt<'a>(
    events: impl IntoIterator<Item = &'a Value>,
    worker: &str,
    build: u64,
) -> Result<Sent> {
    let build = build.to_string();
    let mut start = None;
    let mut end = None;
    let mut transfers = BTreeMap::new();
    for event in events {
        ensure!(
            event["worker_id"] == worker && event["build_id"] == build,
            "attempt identity mismatch"
        );
        let previous = match event["event"].as_str() {
            Some("start") => start.replace(event),
            Some("end") => end.replace(event),
            Some("sample") => {
                ensure!(event["direction"] == "sent" && event["unit"] == "bytes");
                let key = (
                    event["root"].as_u64().context("missing root")?,
                    event["source"].as_str().context("missing source")?,
                    event["retry"].as_u64().context("missing retry")?,
                );
                transfers.insert(key, event)
            }
            _ => anyhow::bail!("unexpected source upload event"),
        };
        ensure!(
            previous.is_none_or(|old| old == event),
            "conflicting duplicate"
        );
    }

    let mut sent = Sent::default();
    let mut roots = BTreeSet::new();
    let mut complete = true;
    for (&(root, source, _), row) in &transfers {
        roots.insert(root);
        if source != "rsync_protocol" {
            ensure!(matches!(
                source,
                "git_archive_payload" | "windows_tar_payload"
            ));
            continue;
        }
        if row["status"] == "measured" {
            sent.add(row["bytes"].as_u64().context("missing sender count")?)?;
        } else {
            ensure!(row["bytes"].is_null(), "counter with no measurement");
            complete = false;
        }
        complete &= row["completed"] == true;
    }
    let Some(end) = end else {
        return Ok(sent);
    };
    ensure!(end["direction"] == "sent" && end["unit"] == "bytes");
    let count = end["transfers"]
        .as_u64()
        .context("missing transfer count")?;
    ensure!(count >= transfers.len() as u64, "unadvertised transfer");
    let planned = end["planned_roots"].as_u64();
    let all_roots = planned.is_some_and(|n| {
        roots.len() as u64 == n && roots.iter().copied().eq(0..n) && end["synced_roots"] == n
    });
    if let Some(total) = end["rsync_protocol"].as_u64() {
        ensure!(
            sent.measured.is_none_or(|n| n <= total),
            "summary undercount"
        );
    }
    if count == transfers.len() as u64 && end["truncated"] == false {
        ensure!(
            end["rsync_protocol"].as_u64() == sent.measured,
            "summary mismatch"
        );
        if end["rsync_status"] == "exact" {
            ensure!(
                complete && all_roots && sent.measured.is_some(),
                "unjustified exact summary"
            );
            sent.exact = start.is_some();
        }
    }
    Ok(sent)
}

#[test]
fn upload_accounting_distinguishes_missing_zero_and_conflicting_replays() -> Result<()> {
    use serde_json::json;
    let event = |mut row: Value| {
        row["local_wrapper_id"] = "w".into();
        row["pipeline_attempt"] = 1.into();
        row["worker_id"] = "a".into();
        row["build_id"] = "7".into();
        row
    };
    let sample = |root: u64, bytes: u64| {
        event(json!({"event":"sample", "root":root, "retry":0,
            "source":"rsync_protocol", "unit":"bytes", "direction":"sent", "bytes":bytes,
            "completed":true, "status":"measured"}))
    };
    let replay = |rows: &[Value]| read_attempt(rows, "a", 7);
    let start = event(json!({"event":"start"}));
    let end = event(json!({"event":"end", "direction":"sent", "unit":"bytes",
        "transfers":2, "planned_roots":2,
        "synced_roots":2, "truncated":false, "rsync_status":"exact", "rsync_protocol":8}));
    assert_eq!(replay(&[])?, Sent::default());
    let mut rows = vec![end, sample(0, 0), start, sample(0, 0)];
    let partial = replay(&rows)?;
    assert_eq!(partial.measured, Some(0));
    assert!(!partial.exact);
    rows.push(sample(1, 8));
    let total = replay(&rows)?;
    assert_eq!(total.measured, Some(8));
    assert!(total.exact);
    assert!(!replay(&rows[1..])?.exact);
    rows[0]["truncated"] = true.into();
    assert!(!replay(&rows)?.exact);
    rows[0]["truncated"] = false.into();
    rows[0]["rsync_protocol"] = 7.into();
    assert!(replay(&rows).is_err());
    assert!(replay(&[sample(0, 0), sample(0, 1)]).is_err());
    assert!(replay(&[sample(0, u64::MAX), sample(1, 1)]).is_err());
    let mut reversed = sample(0, 1);
    reversed["direction"] = "received".into();
    assert!(replay(&[reversed]).is_err());
    let mut other = sample(1, 1000);
    other["source"] = "git_archive_payload".into();
    assert_eq!(replay(&[other, sample(0, 4)])?.measured, Some(4));
    let mut retry = sample(0, 3);
    retry["retry"] = 1.into();
    assert_eq!(replay(&[retry, sample(0, 4)])?.measured, Some(7));
    Ok(())
}

#[test]
fn earlier_attempts_change_the_interval_with_an_identical_final_receipt() -> Result<()> {
    use serde_json::json;
    let attempts = [
        Attempt {
            worker: "one",
            build: 41,
            started: Some(false),
        },
        Attempt {
            worker: "one",
            build: 42,
            started: Some(true),
        },
    ];
    let records = |index: usize, bytes: u64| {
        [
            json!({"event":"end", "direction":"sent", "unit":"bytes", "transfers":1,
                "truncated":false, "planned_roots":1, "synced_roots":1,
                "rsync_status":"exact", "rsync_protocol":bytes}),
            json!({"event":"sample", "unit":"bytes", "direction":"sent",
                "root":0, "source":"rsync_protocol", "retry":1, "completed":true,
                "status":"measured", "bytes":bytes}),
            json!({"event":"start"}),
        ]
        .map(|mut row| {
            row["local_wrapper_id"] = "same".into();
            row["pipeline_attempt"] = (index + 1).into();
            row["worker_id"] = attempts[index].worker.into();
            row["build_id"] = attempts[index].build.to_string().into();
            row
        })
    };
    let final_rows = records(1, 300);
    let replay = |events: &[Value]| account(events, "same", &attempts);
    for previous in [0, 1 << 20, 9 << 20] {
        let mut events = final_rows.to_vec();
        events.extend(records(0, previous));
        events.extend(final_rows.clone());
        let history = replay(&events)?;
        assert_eq!(history.unknown_attempts, 0);
        assert_eq!(history.sent.lower, previous + 300);
        assert_eq!(history.sent.upper, Some(previous + 300));
        assert_eq!(history.unstarted.lower, previous);
        assert_eq!(history.unstarted.upper, Some(previous));
        // The sender measurement survives a missing launch acknowledgment.
        // Its contribution to unstarted bytes can range from zero to all.
        let mut uncertain = attempts;
        uncertain[0].started = None;
        let lost = account(&events, "same", &uncertain)?;
        assert_eq!(lost.sent, history.sent);
        assert_eq!(lost.unknown_attempts, 1);
        assert_eq!(lost.unstarted.lower, 0);
        assert_eq!(lost.unstarted.upper, Some(previous));
    }
    let absent = replay(&final_rows)?;
    assert_eq!(absent.sent.lower, 300);
    assert_eq!(absent.sent.upper, None);
    assert_eq!(absent.unstarted.lower, 0);
    assert_eq!(absent.unstarted.upper, None);
    assert_eq!(absent.unknown_attempts, 1);
    let lost_delivery = replay(&records(0, 7))?;
    assert_eq!(lost_delivery.sent.upper, None);
    assert_eq!(lost_delivery.unstarted.upper, Some(7));
    assert!(account(&[], "same", &[]).is_err());
    assert!(account(&final_rows, "same", &attempts[..1]).is_err());
    assert!(account(&[], "same", &[attempts[0]; 2]).is_err());
    let mut wrong_build = final_rows.clone();
    wrong_build[0]["build_id"] = "41".into();
    assert!(replay(&wrong_build).is_err());
    let mut overflow = final_rows.to_vec();
    overflow.extend(records(0, u64::MAX));
    assert!(replay(&overflow).is_err());
    Ok(())
}
