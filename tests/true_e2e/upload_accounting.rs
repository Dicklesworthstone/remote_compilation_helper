//! Independent reader shared by the strict delivery pilot and the private
//! transfer tests. Only count sender protocol bytes. A file length, a download
//! or the summary of the last attempt cannot fill a gap in an earlier one.

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Sent {
    pub measured: Option<u64>,
    pub exact: bool,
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

/// The caller supplies the identity from independent admission records. A
/// lost start, sample or end leaves a lower bound, even if the remaining
/// end record claims exact coverage. Contradictions invalidate the reading.
pub(super) fn reconcile(
    events: &[Value],
    wrapper: &str,
    attempt: usize,
    worker: &str,
    build: u64,
) -> Result<Sent> {
    let build = build.to_string();
    let mut start = None;
    let mut end = None;
    let mut transfers = BTreeMap::new();
    for event in events {
        if event["local_wrapper_id"] != wrapper || event["pipeline_attempt"] != attempt {
            continue;
        }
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
    let replay = |rows: &[Value]| reconcile(rows, "w", 1, "a", 7);
    let start = event(json!({"event":"start"}));
    let end = event(json!({"event":"end", "transfers":2, "planned_roots":2,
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
    Ok(())
}
