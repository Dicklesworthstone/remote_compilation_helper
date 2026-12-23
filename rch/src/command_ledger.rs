//! Counts what became of every `rch exec` command (bd-xpan4.7).
//!
//! Build history counts attempts on workers. A command that three workers
//! turned away is three rows there, and one that never got a worker is none.
//! This file holds one row when a command starts and one when it ends, so a
//! command whose client was killed is a start without an end.
//!
//! Counting starts just before a command asks for a worker. One that is refused
//! for its own form, or that the configuration runs here, never asks for one.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rch_common::job_identity::{DurableJobLease, JobLifecycleState, default_job_lease_directory};
use rch_common::process_identity::{
    OwnerPresence, ProcessIdentity, current_process_identity, owner_presence,
};
use rch_common::{IncidentLedgerConfig, JsonlLedger};
use serde::{Deserialize, Serialize};
use tracing::debug;

pub(crate) const WINDOW_HOURS: u64 = 24;
/// Enough for a day on the busiest dispatcher, at two rows a command.
const MAX_ROWS: usize = 20_000;
const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CommandResult {
    /// It ran on a worker and its result came back, whatever its exit code.
    Answered,
    /// It ran on this machine instead. Recorded when it starts here, so it has
    /// no exit code, and a client that is killed meanwhile is not a lost one.
    RanHere,
    /// RCH turned it away. Mostly before it started, but also when a worker
    /// could not build it and it was not allowed to run here instead.
    Refused,
    /// It ran or may have run, and its own result did not arrive.
    NoResult,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct CommandRow {
    /// The job id that `rch jobs show` takes.
    id: String,
    project: String,
    started_unix_ms: u64,
    #[serde(flatten)]
    event: Event,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Started {
        pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<ProcessIdentity>,
    },
    Ended {
        ended_unix_ms: u64,
        result: CommandResult,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
}

/// The command this process runs, until its end is recorded.
struct Open {
    ledger: JsonlLedger<CommandRow>,
    row: CommandRow,
    has_worker: bool,
}

/// One `rch exec` per process.
static OPEN: Mutex<Option<Open>> = Mutex::new(None);

fn ledger() -> JsonlLedger<CommandRow> {
    JsonlLedger::new(IncidentLedgerConfig {
        path: crate::hook::configured_incident_ledger()
            .path()
            .with_file_name("commands.jsonl"),
        max_entries: MAX_ROWS,
        max_bytes: MAX_BYTES,
    })
}

fn append(ledger: &JsonlLedger<CommandRow>, row: &CommandRow) {
    // A count must never cost anybody a build.
    if let Err(error) = ledger.append(row) {
        debug!("command ledger not written: {error}");
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn start(id: &str, project: &str) {
    let open = Open::start(ledger(), id, project, now_unix_ms());
    *OPEN.lock().unwrap_or_else(PoisonError::into_inner) = Some(open);
}

/// From here on an error no longer proves that nothing ran.
pub(crate) fn has_worker() {
    if let Some(open) = &mut *OPEN.lock().unwrap_or_else(PoisonError::into_inner) {
        open.has_worker = true;
    }
}

/// Only the first end counts.
pub(crate) fn end(result: CommandResult, exit_code: Option<i32>) {
    if let Some(open) = OPEN.lock().unwrap_or_else(PoisonError::into_inner).take() {
        open.end(result, exit_code, now_unix_ms());
    }
}

/// The commands whose client still runs. Ask before a cancellation: it stops
/// the client, and one that was gone before was lost and not cancelled.
pub(crate) fn live() -> HashSet<String> {
    live_in(&ledger(), |pid, process| {
        owner_presence(pid, process) != OwnerPresence::Absent
    })
}

fn live_in(
    ledger: &JsonlLedger<CommandRow>,
    runs: impl Fn(u32, Option<&ProcessIdentity>) -> bool,
) -> HashSet<String> {
    let mut last = HashMap::new();
    for row in ledger.read_all_with_stats().0 {
        last.insert(row.id, row.event);
    }
    last.into_iter()
        .filter(|(_, event)| {
            matches!(event, Event::Started { pid, process } if runs(*pid, process.as_ref()))
        })
        .map(|(id, _)| id)
        .collect()
}

/// The daemon confirmed that it cancelled these commands. It stops their
/// clients with a signal, so they record no end themselves. `live` is from
/// before the request.
pub(crate) fn cancelled(live: &HashSet<String>, ids: &[&str]) {
    if ids.iter().any(|id| live.contains(*id)) {
        end_cancelled(&ledger(), live, ids, now_unix_ms());
    }
}

/// The daemon has just answered a request to cancel `id`, or failed to. It
/// stops the client before it knows that the remote program has ended. So a
/// client that is gone now was cancelled, even if the request must be repeated.
pub(crate) fn cancel_answered(live: &HashSet<String>, id: &str) {
    if live.contains(id) && !self::live().contains(id) {
        cancelled(live, &[id]);
    }
}

fn end_cancelled(
    ledger: &JsonlLedger<CommandRow>,
    live: &HashSet<String>,
    ids: &[&str],
    now_unix_ms: u64,
) {
    let mut last = HashMap::new();
    for row in ledger.read_all_with_stats().0 {
        if live.contains(&row.id) && ids.contains(&row.id.as_str()) {
            last.insert(row.id.clone(), row);
        }
    }
    for mut row in last.into_values() {
        // A command that ended by itself meanwhile keeps that end.
        if matches!(row.event, Event::Started { .. }) {
            row.event = Event::Ended {
                ended_unix_ms: now_unix_ms,
                result: CommandResult::Cancelled,
                exit_code: None,
            };
            append(ledger, &row);
        }
    }
}

/// `rch exec` ended with an RCH error instead of a result.
pub(crate) fn end_with_error() {
    if let Some(open) = OPEN.lock().unwrap_or_else(PoisonError::into_inner).take() {
        let result = open.error_result();
        open.end(result, None, now_unix_ms());
    }
}

impl Open {
    fn start(ledger: JsonlLedger<CommandRow>, id: &str, project: &str, now_unix_ms: u64) -> Self {
        let row = CommandRow {
            id: id.to_owned(),
            project: project.to_owned(),
            started_unix_ms: now_unix_ms,
            event: Event::Started {
                pid: std::process::id(),
                process: current_process_identity(),
            },
        };
        append(&ledger, &row);
        Self {
            ledger,
            row,
            has_worker: false,
        }
    }

    fn error_result(&self) -> CommandResult {
        if self.has_worker {
            CommandResult::NoResult
        } else {
            CommandResult::Refused
        }
    }

    fn end(mut self, result: CommandResult, exit_code: Option<i32>, now_unix_ms: u64) {
        self.row.event = Event::Ended {
            ended_unix_ms: now_unix_ms,
            result,
            exit_code,
        };
        append(&self.ledger, &self.row);
    }
}

/// What became of the commands that started in the last [`WINDOW_HOURS`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CommandCounts {
    pub window_hours: u64,
    /// The first counted command. Later than the window's start on a machine
    /// that has only just begun to count.
    pub first_started_unix_ms: u64,
    pub answered: usize,
    pub ran_here: usize,
    pub refused: usize,
    pub no_result: usize,
    /// The client ended after it had got a worker and before it recorded a
    /// result: killed, or stopped by the agent that had started it.
    pub client_lost: usize,
    /// The client ended while it still waited for a worker. Mostly an agent
    /// that stops a build because it has newer code. Many of these mean long
    /// waits.
    pub left_waiting: usize,
    pub cancelled: usize,
    pub running: usize,
}

/// A command that recorded no end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unended {
    Running,
    LeftWaiting,
    ClientLost,
}

impl Unended {
    fn of(leases: &Path, id: &str, pid: u32, birth: Option<&ProcessIdentity>) -> Self {
        if owner_presence(pid, birth) != OwnerPresence::Absent {
            return Self::Running;
        }
        // Without a readable lease nothing says that it was only waiting.
        let lease = std::fs::read(leases.join(format!("{id}.json")))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<DurableJobLease>(&bytes).ok());
        match lease {
            Some(lease) if lease.state == JobLifecycleState::Queued => Self::LeftWaiting,
            _ => Self::ClientLost,
        }
    }
}

impl CommandCounts {
    /// None when no command started in the window.
    pub(crate) fn read() -> Option<Self> {
        let rows = ledger().read_all_with_stats().0;
        let leases = default_job_lease_directory();
        Self::count(rows, now_unix_ms(), |id, pid, birth| {
            Unended::of(&leases, id, pid, birth)
        })
    }

    fn count(
        rows: Vec<CommandRow>,
        now_unix_ms: u64,
        unended: impl Fn(&str, u32, Option<&ProcessIdentity>) -> Unended,
    ) -> Option<Self> {
        let from = now_unix_ms.saturating_sub(WINDOW_HOURS * 60 * 60 * 1000);
        // The end row follows the start row and replaces it. After a compaction
        // it may be the only one left, and says as much.
        let mut commands = HashMap::new();
        for row in rows {
            if row.started_unix_ms >= from {
                commands.insert(row.id.clone(), row);
            }
        }
        let mut counts = Self {
            window_hours: WINDOW_HOURS,
            first_started_unix_ms: commands.values().map(|row| row.started_unix_ms).min()?,
            ..Self::default()
        };
        for row in commands.values() {
            *match &row.event {
                Event::Started { pid, process } => match unended(&row.id, *pid, process.as_ref()) {
                    Unended::Running => &mut counts.running,
                    Unended::LeftWaiting => &mut counts.left_waiting,
                    Unended::ClientLost => &mut counts.client_lost,
                },
                Event::Ended { result, .. } => match result {
                    CommandResult::Answered => &mut counts.answered,
                    CommandResult::RanHere => &mut counts.ran_here,
                    CommandResult::Refused => &mut counts.refused,
                    CommandResult::NoResult => &mut counts.no_result,
                    CommandResult::Cancelled => &mut counts.cancelled,
                },
            } += 1;
        }
        Some(counts)
    }

    /// Commands that should have got an answer by now. Nobody waits any more for
    /// one that was cancelled or left while it waited, and a running one still
    /// may get it.
    pub(crate) fn owed(&self) -> usize {
        self.answered + self.ran_here + self.refused + self.no_result + self.client_lost
    }

    pub(crate) fn summary(&self) -> String {
        let owed = self.owed();
        let mut text = (self.answered * 100).checked_div(owed).map_or_else(
            || "none has ended yet".to_owned(),
            |percent| {
                format!(
                    "{} of {owed} got their result from a worker ({percent}%)",
                    self.answered
                )
            },
        );
        for (count, what) in [
            (self.ran_here, "ran here"),
            (self.refused, "refused"),
            (self.no_result, "ended without a result"),
            (self.client_lost, "lost their client on a worker"),
            (self.left_waiting, "stopped while they waited for a worker"),
            (self.cancelled, "cancelled"),
            (self.running, "running or waiting"),
        ] {
            if count > 0 {
                text.push_str(&format!(", {count} {what}"));
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 60 * 60 * 1000;
    const NOW: u64 = 100 * HOUR;

    fn file(dir: &tempfile::TempDir) -> JsonlLedger<CommandRow> {
        JsonlLedger::new(IncidentLedgerConfig::with_path(
            dir.path().join("commands.jsonl"),
        ))
    }

    fn count(ledger: &JsonlLedger<CommandRow>) -> Option<CommandCounts> {
        CommandCounts::count(ledger.read_all_with_stats().0, NOW, |id, _, _| match id {
            "rchw-lost" => Unended::ClientLost,
            "rchw-left" => Unended::LeftWaiting,
            _ => Unended::Running,
        })
    }

    #[test]
    fn every_command_counts_once_by_how_it_ended() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = file(&dir);
        assert_eq!(count(&ledger), None, "nothing recorded yet");
        let start = |id: &str, at| Open::start(ledger.clone(), id, "p", at);
        for (index, (result, exit_code)) in [
            (CommandResult::Answered, Some(0)),
            (CommandResult::Answered, Some(101)),
            (CommandResult::RanHere, Some(0)),
            (CommandResult::Refused, None),
            (CommandResult::NoResult, Some(102)),
            (CommandResult::Cancelled, Some(130)),
        ]
        .into_iter()
        .enumerate()
        {
            start(&format!("rchw-{index}"), NOW - HOUR).end(result, exit_code, NOW);
        }
        // Starts without an end, and one from before the window.
        drop(start("rchw-lost", NOW - 2 * HOUR));
        drop(start("rchw-left", NOW - HOUR));
        drop(start("rchw-live", NOW - HOUR));
        start("rchw-old", NOW - 25 * HOUR).end(CommandResult::Answered, Some(0), NOW);

        let expected = CommandCounts {
            window_hours: 24,
            first_started_unix_ms: NOW - 2 * HOUR,
            answered: 2,
            ran_here: 1,
            refused: 1,
            no_result: 1,
            client_lost: 1,
            left_waiting: 1,
            cancelled: 1,
            running: 1,
        };
        assert_eq!(count(&ledger), Some(expected.clone()));
        assert_eq!(
            expected.summary(),
            "2 of 6 got their result from a worker (33%), 1 ran here, 1 refused, \
             1 ended without a result, 1 lost their client on a worker, 1 stopped while they \
             waited for a worker, 1 cancelled, 1 running or waiting"
        );
    }

    #[test]
    fn a_cancelled_command_is_not_a_lost_one() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = file(&dir);
        let start = |id: &str| Open::start(ledger.clone(), id, "p", NOW - HOUR);
        drop(start("rchw-lost"));
        start("rchw-old").end(CommandResult::Answered, Some(0), NOW);
        // Every client is this process, and none of them is.
        let mut live = live_in(&ledger, |pid, _| pid == std::process::id());
        assert_eq!(live, HashSet::from(["rchw-lost".to_owned()]));
        assert!(live_in(&ledger, |_, _| false).is_empty());

        // Its client was gone when somebody cancelled what was left of it.
        live.clear();
        for id in ["rchw-stopped", "rchw-answered", "rchw-live"] {
            drop(start(id));
            live.insert(id.to_owned());
        }
        // This one still ended by itself after the request was sent.
        start("rchw-answered").end(CommandResult::Answered, Some(0), NOW);
        end_cancelled(
            &ledger,
            &live,
            &["rchw-lost", "rchw-stopped", "rchw-answered", "rchw-unknown"],
            NOW,
        );
        let counts = count(&ledger).unwrap();
        assert_eq!((counts.cancelled, counts.client_lost), (1, 1));
        assert_eq!((counts.answered, counts.running), (2, 1));
        assert_eq!(counts.owed(), 3);
    }

    #[test]
    fn an_end_whose_start_was_compacted_away_still_counts() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = JsonlLedger::new(IncidentLedgerConfig {
            path: dir.path().join("commands.jsonl"),
            max_entries: 1,
            max_bytes: 1,
        });
        Open::start(ledger.clone(), "rchw-1", "p", NOW - HOUR).end(
            CommandResult::Answered,
            Some(0),
            NOW,
        );
        let (rows, _) = ledger.read_all_with_stats();
        assert!(matches!(
            rows[..],
            [CommandRow {
                event: Event::Ended { .. },
                ..
            }]
        ));
        assert_eq!(count(&ledger).unwrap().answered, 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_client_that_is_gone_had_a_worker_or_only_waited_for_one() {
        let dir = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        let alive = current_process_identity().unwrap();
        // The same PID before a reboot.
        let gone = ProcessIdentity {
            boot_id: uuid::Uuid::new_v4().to_string(),
            ..alive.clone()
        };
        let of = |birth| Unended::of(dir.path(), "rchw-1", pid, Some(birth));
        assert_eq!(of(&gone), Unended::ClientLost, "no lease to say otherwise");
        let mut lease = DurableJobLease::new(
            rch_common::job_identity::JobIdentity::new_local(),
            pid,
            None,
            None,
            NOW,
            true,
            true,
            String::new(),
        );
        for (state, expected) in [
            (JobLifecycleState::Queued, Unended::LeftWaiting),
            (JobLifecycleState::Running, Unended::ClientLost),
        ] {
            lease.state = state;
            let bytes = serde_json::to_vec(&lease).unwrap();
            std::fs::write(dir.path().join("rchw-1.json"), bytes).unwrap();
            assert_eq!(of(&gone), expected);
            assert_eq!(of(&alive), Unended::Running, "{state:?}");
        }
    }

    #[test]
    fn a_rate_needs_a_command_that_has_ended() {
        let counts = CommandCounts {
            running: 1,
            ..Default::default()
        };
        assert_eq!(counts.summary(), "none has ended yet, 1 running or waiting");
    }

    #[test]
    fn an_error_before_a_worker_was_chosen_is_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let mut open = Open::start(file(&dir), "rchw-1", "p", NOW);
        assert_eq!(open.error_result(), CommandResult::Refused);
        open.has_worker = true;
        assert_eq!(open.error_result(), CommandResult::NoResult);
    }
}
