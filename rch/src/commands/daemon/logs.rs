//! `rch daemon logs`: the last log lines, and whether the daemon that runs now
//! wrote them (bd-60n1u).
//!
//! An old log file or a journal that this user can only partly read has lines
//! from a daemon that is long gone. Someone who takes them for current repairs
//! the wrong problem. So every known place is searched for lines of the
//! running daemon, and if there are none, that is said before anything else.

use crate::commands::config_dir;
use crate::commands::helpers::configured_socket_path;
use crate::commands::types::DaemonLogsResponse;
use crate::status_display::query_daemon_full_status_at_socket;
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use rch_common::ApiResponse;
use regex::Regex;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::process::Command;

/// A loaded host can need seconds for either answer.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const JOURNAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Enough lines for `rch doctor` to meet one of the running daemon.
const DOCTOR_LINES: usize = 200;

/// The time that starts a line of rchd's own formats or of
/// `journalctl -o short-iso`, and the process id that the journal adds.
static LINE_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:\x1b\[[0-9;]*m|\s|\{"timestamp":")*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)(Z|[+-]\d\d:?\d\d)(?: \S+ rchd\[(\d+)\]:)?"#,
    )
    .expect("the pattern is a constant")
});

#[derive(Debug, Clone, Copy)]
struct RunningDaemon {
    pid: u32,
    started_at: DateTime<Utc>,
}

/// `None` when no daemon answers on the configured socket.
async fn running_daemon() -> Option<RunningDaemon> {
    let socket = configured_socket_path().ok()?;
    let status =
        tokio::time::timeout(STATUS_TIMEOUT, query_daemon_full_status_at_socket(&socket)).await;
    let daemon = status.ok()?.ok()?.daemon;
    let started_at = DateTime::parse_from_rfc3339(&daemon.started_at).ok()?;
    Some(RunningDaemon {
        pid: daemon.pid,
        started_at: started_at.to_utc(),
    })
}

fn time_and_pid(line: &str) -> (Option<DateTime<Utc>>, Option<u32>) {
    let Some(start) = LINE_START.captures(line) else {
        return (None, None);
    };
    let stamp = format!("{}{}", &start[1], start[2].replace('Z', "+0000"));
    let at = DateTime::parse_from_str(&stamp, "%Y-%m-%dT%H:%M:%S%.f%z");
    let pid = start.get(3).and_then(|pid| pid.as_str().parse().ok());
    (at.ok().map(|at| at.to_utc()), pid)
}

/// The end of one log.
#[derive(Debug)]
struct Log {
    source: String,
    lines: Vec<String>,
    newest_line_at: Option<DateTime<Utc>>,
    /// Whether the running daemon wrote to it. `None` when none runs.
    current: Option<bool>,
}

impl Log {
    /// `modified` stands in for the time of lines that don't show one.
    fn new(
        source: String,
        lines: Vec<String>,
        modified: Option<DateTime<Utc>>,
        daemon: Option<RunningDaemon>,
    ) -> Self {
        let mut newest = None;
        let mut pids = Vec::new();
        for (at, pid) in lines.iter().map(|line| time_and_pid(line)) {
            newest = at.or(newest);
            pids.extend(pid);
        }
        let newest_line_at = newest.or(modified);
        let current = daemon.map(|daemon| {
            if pids.is_empty() {
                // The daemon reports its start in whole seconds, up to one late.
                newest_line_at.is_some_and(|at| at + TimeDelta::seconds(1) >= daemon.started_at)
            } else {
                pids.contains(&daemon.pid)
            }
        });
        Self {
            source,
            lines,
            newest_line_at,
            current,
        }
    }
}

/// The last `count` lines of a file that can be very large.
fn tail(path: &Path, count: usize) -> std::io::Result<Vec<String>> {
    let mut file = std::fs::File::open(path)?;
    let length = file.seek(SeekFrom::End(0))?;
    let mut size: u64 = 64 * 1024;
    loop {
        let start = length.saturating_sub(size);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.by_ref().take(length - start).read_to_end(&mut bytes)?;
        if start > 0 && bytes.iter().filter(|byte| **byte == b'\n').count() <= count {
            size = size.saturating_mul(4);
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let first = lines.len().saturating_sub(count);
        return Ok(lines[first..].iter().map(ToString::to_string).collect());
    }
}

/// What the journals have for one selection.
struct Journal {
    lines: Vec<String>,
    /// `journalctl` said that it can't show this user every message.
    limited: bool,
}

async fn journal(selection: &[&str], count: usize) -> std::result::Result<Journal, String> {
    let query = Command::new("journalctl")
        .args(selection)
        .args(["-n", &count.to_string(), "-o", "short-iso", "--no-pager"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(JOURNAL_TIMEOUT, query)
        .await
        .map_err(|_| format!("no answer within {} s", JOURNAL_TIMEOUT.as_secs()))?
        .map_err(|error| error.to_string())?;
    let errors = String::from_utf8_lossy(&output.stderr);
    let limited =
        errors.contains("not seeing messages from") || errors.contains("insufficient permissions");
    if !output.status.success() && !limited {
        let first = errors.lines().next().unwrap_or("no message");
        return Err(format!("{} ({first})", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // "-- No entries --" and "-- Boot … --" are remarks about the journal.
    if lines.iter().all(|line| line.starts_with("-- ")) {
        lines.clear();
    }
    Ok(Journal { lines, limited })
}

/// The result of looking everywhere a daemon can have logged.
struct Search {
    log: Option<Log>,
    /// Each place, and what was wrong with it.
    checked: Vec<String>,
    limited: bool,
}

async fn search(files: &[PathBuf], count: usize, daemon: Option<RunningDaemon>) -> Search {
    let mut found: Vec<Log> = Vec::new();
    let mut checked = Vec::new();
    let mut limited = false;
    for path in files {
        let source = path.display().to_string();
        let lines = match tail(path, count) {
            Ok(lines) => lines,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                checked.push(source);
                continue;
            }
            Err(error) => {
                checked.push(format!("{source} ({error})"));
                continue;
            }
        };
        checked.push(source.clone());
        if !lines.is_empty() {
            let modified = std::fs::metadata(path).and_then(|data| data.modified());
            found.push(Log::new(
                source,
                lines,
                modified.ok().map(Into::into),
                daemon,
            ));
        }
    }
    let by_pid = daemon.map(|daemon| format!("_PID={}", daemon.pid));
    let mut selections = vec![vec!["--user", "-u", "rchd"], vec!["-u", "rchd"]];
    selections.extend(by_pid.as_deref().map(|pid| vec![pid]));
    for selection in selections {
        if found.iter().any(|log| log.current == Some(true)) {
            break;
        }
        let source = format!("journalctl {}", selection.join(" "));
        match journal(&selection, count).await {
            Ok(journal) => {
                limited |= journal.limited;
                checked.push(source.clone());
                if !journal.lines.is_empty() {
                    found.push(Log::new(source, journal.lines, None, daemon));
                }
            }
            Err(error) => checked.push(format!("{source}: {error}")),
        }
    }
    let log = found
        .into_iter()
        .rev()
        .max_by_key(|log| (log.current == Some(true), log.newest_line_at));
    Search {
        log,
        checked,
        limited,
    }
}

fn age(span: TimeDelta) -> String {
    let (count, unit) = match (span.num_days(), span.num_hours(), span.num_minutes()) {
        (days, _, _) if days > 1 => (days, "days"),
        (_, hours, _) if hours > 1 => (hours, "hours"),
        (_, _, minutes) if minutes > 1 => (minutes, "minutes"),
        _ => (span.num_seconds().max(0), "seconds"),
    };
    format!("{count} {unit}")
}

/// What to know before reading the lines; nothing when they are current or
/// when no daemon runs.
fn warning(search: &Search, daemon: Option<RunningDaemon>, now: DateTime<Utc>) -> Option<String> {
    let daemon = daemon?;
    let running = format!(
        "the running daemon (pid {}, started {})",
        daemon.pid,
        daemon.started_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    let what = match &search.log {
        Some(log) if log.current == Some(true) => return None,
        Some(log) => {
            let newest = log.newest_line_at.map_or_else(String::new, |at| {
                format!(" The newest line is {} old.", age(now - at))
            });
            format!("These lines are not from {running}.{newest}")
        }
        None => format!("No log line of {running} was found."),
    };
    let why = if search.limited {
        format!(
            "This user can't read every journal; try `sudo journalctl _PID={}`.",
            daemon.pid
        )
    } else {
        "Its lines were rotated away, or it logs to a place that rch doesn't know.".to_string()
    };
    Some(format!("{what} {why}"))
}

fn log_files() -> Vec<PathBuf> {
    let config = config_dir();
    [
        Some(PathBuf::from("/tmp/rchd.log")),
        config.as_ref().map(|dir| dir.join("daemon.log")),
        config.as_ref().map(|dir| dir.join("logs/daemon.log")),
        dirs::cache_dir().map(|dir| dir.join("rch/daemon.log")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// For `rch doctor`: where the running daemon's log can be read, or why it
/// can't. `None` when no daemon answers.
pub(crate) async fn running_daemon_log() -> Option<std::result::Result<String, String>> {
    let daemon = running_daemon().await?;
    let search = search(&log_files(), DOCTOR_LINES, Some(daemon)).await;
    Some(
        match (warning(&search, Some(daemon), Utc::now()), search.log) {
            (None, Some(log)) => Ok(log.source),
            (problem, _) => Err(problem.unwrap_or_default()),
        },
    )
}

/// Show daemon logs.
pub async fn daemon_logs(lines: usize, ctx: &OutputContext) -> Result<()> {
    let style = ctx.theme();
    let daemon = running_daemon().await;
    let search = search(&log_files(), lines, daemon).await;
    let warning = warning(&search, daemon, Utc::now());

    if ctx.is_json() {
        let seconds = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Secs, true);
        let newest = search.log.as_ref().and_then(|log| log.newest_line_at);
        let found = search.log.is_some();
        let _ = ctx.json(&ApiResponse::ok(
            "daemon logs",
            DaemonLogsResponse {
                newest_line_at: newest.map(seconds),
                daemon_pid: daemon.map(|daemon| daemon.pid),
                daemon_started_at: daemon.map(|daemon| seconds(daemon.started_at)),
                current: search
                    .log
                    .as_ref()
                    .map_or(daemon.map(|_| false), |log| log.current),
                warning,
                log_file: search.log.as_ref().map(|log| log.source.clone()),
                lines: search.log.map(|log| log.lines).unwrap_or_default(),
                found,
            },
        ));
        return Ok(());
    }

    // On stderr, so that it is seen when the lines go through `grep`.
    if let Some(warning) = &warning {
        eprintln!("{} {warning}\n", StatusIndicator::Warning.display(style));
    }
    if let Some(log) = search.log {
        println!(
            "{} {} {}\n",
            style.key("Log source"),
            style.muted(":"),
            style.value(&log.source)
        );
        for line in &log.lines {
            println!("{line}");
        }
        return Ok(());
    }
    println!(
        "{} No daemon log found.",
        StatusIndicator::Warning.display(style)
    );
    println!("\n{}", style.key("Checked locations:"));
    for place in &search.checked {
        println!("  {}", style.muted(&format!("• {place}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRETTY: &str = "  \u{1b}[2m2026-12-14T08:35:52.559080Z\u{1b}[0m ERROR rchd: slow";
    const JSON: &str = r#"{"timestamp":"2026-12-14T08:35:52.559080Z","level":"ERROR"}"#;
    const JOURNAL: &str = "2026-12-14T03:35:52-05:00 host rchd[41]:   2026-12-14T08:35:52Z ERROR";
    const OLD_JOURNAL: &str = "2026-12-14T03:35:52-0500 host rchd[41]:     at rchd/src/main.rs";

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text).unwrap().to_utc()
    }

    fn daemon(pid: u32, started_at: &str) -> Option<RunningDaemon> {
        Some(RunningDaemon {
            pid,
            started_at: at(started_at),
        })
    }

    fn log(line: &str, daemon: Option<RunningDaemon>) -> Log {
        Log::new(
            "log".into(),
            vec![line.into(), "  more".into()],
            None,
            daemon,
        )
    }

    #[test]
    fn every_format_shows_its_time_and_the_journal_the_process() {
        for (line, pid) in [
            (PRETTY, None),
            (JSON, None),
            (JOURNAL, Some(41)),
            (OLD_JOURNAL, Some(41)),
        ] {
            let (time, process) = time_and_pid(line);
            let time = time.expect(line);
            assert_eq!(time.timestamp(), at("2026-12-14T08:35:52Z").timestamp());
            assert_eq!(process, pid, "{line}");
        }
        // The time of the event, not one that the message mentions.
        for line in [
            "    at rchd/src/main.rs:7",
            "retry at 2026-12-14T08:35:52Z",
            "",
        ] {
            assert_eq!(time_and_pid(line), (None, None), "{line}");
        }
    }

    #[test]
    fn lines_are_current_when_the_running_daemon_wrote_them() {
        let before = "2026-12-14T08:00:00Z";
        let after = "2026-12-14T08:35:54Z";
        for (line, daemon, current) in [
            (PRETTY, daemon(7, before), Some(true)),
            (PRETTY, daemon(7, after), Some(false)),
            // The start is reported in whole seconds.
            (PRETTY, daemon(7, "2026-12-14T08:35:53Z"), Some(true)),
            // The journal names the process, which settles it.
            (JOURNAL, daemon(41, after), Some(true)),
            (JOURNAL, daemon(7, before), Some(false)),
            (PRETTY, None, None),
            (JOURNAL, None, None),
            ("no time", daemon(7, before), Some(false)),
        ] {
            assert_eq!(log(line, daemon).current, current, "{line} {daemon:?}");
        }
        let modified = Log::new(
            "log".into(),
            vec!["no time".into()],
            Some(at(after)),
            daemon(7, before),
        );
        assert_eq!(modified.current, Some(true));
        assert_eq!(modified.newest_line_at, Some(at(after)));
    }

    #[test]
    fn the_warning_names_age_process_and_likely_reason() {
        let running = daemon(7, "2026-12-22T05:42:00Z");
        let now = at("2026-12-22T14:05:00Z");
        let mut search = Search {
            log: Some(log(PRETTY, running)),
            checked: Vec::new(),
            limited: true,
        };
        let text = warning(&search, running, now).unwrap();
        assert_eq!(
            text,
            "These lines are not from the running daemon (pid 7, started 2026-12-22T05:42:00Z). \
             The newest line is 8 days old. \
             This user can't read every journal; try `sudo journalctl _PID=7`."
        );
        search.limited = false;
        search.log = None;
        let text = warning(&search, running, now).unwrap();
        assert!(text.starts_with("No log line of the running daemon (pid 7,"));
        assert!(text.contains("rotated away"), "{text}");
        assert_eq!(warning(&search, None, now), None);
        search.log = Some(log(PRETTY, daemon(7, "2026-12-14T08:00:00Z")));
        assert_eq!(warning(&search, running, now), None);
    }

    #[test]
    fn the_tail_of_a_large_file_is_exact() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut content = String::new();
        for number in 0..60_000 {
            content.push_str(&format!("line {number}\n"));
        }
        std::fs::write(file.path(), &content).unwrap();
        let expected: Vec<&str> = content.lines().collect();
        for count in [0, 1, 50, 20_000, 59_999, 60_000, 70_000] {
            let lines = tail(file.path(), count).unwrap();
            assert_eq!(lines, expected[expected.len().saturating_sub(count)..]);
        }
        std::fs::write(file.path(), b"bad \xff byte\nlast without newline").unwrap();
        assert_eq!(tail(file.path(), 1).unwrap(), ["last without newline"]);
        assert_eq!(tail(file.path(), 9).unwrap()[0], "bad \u{fffd} byte");
    }

    #[tokio::test]
    async fn a_current_log_wins_over_an_older_file_that_comes_first() {
        let folder = tempfile::tempdir().unwrap();
        let [old, new, missing] = ["old", "new", "missing"].map(|name| folder.path().join(name));
        std::fs::write(&old, format!("{PRETTY}\n")).unwrap();
        std::fs::write(&new, "2026-12-22T06:00:00Z INFO rchd: here\n").unwrap();
        let files = [missing, old, new.clone()];
        let running = daemon(7, "2026-12-22T05:42:00Z");
        let current = search(&files, 50, running).await;
        assert_eq!(current.checked.len(), 3, "the journal was not needed");
        let log = current.log.unwrap();
        assert_eq!(log.source, new.display().to_string());
        assert_eq!(log.current, Some(true));
    }
}
