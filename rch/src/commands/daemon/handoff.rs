//! `rch daemon restart --handoff`: restart now and leave the builds in flight
//! to the new daemon (bd-xpan4.4).
//!
//! A build runs on its worker under its own client, and its ownership is on
//! disk before the client is told about it. So a daemon can be replaced while
//! builds run. What can go wrong is checked before admission closes: the
//! program that will start must run, a different program must leave a way back,
//! and no build may depend on an SSH connection of the old daemon. Afterwards
//! every build that was running is looked up in the new daemon.

use super::{
    DaemonProcess, DaemonWorkload, MaintenanceLease, SystemdUnitScope, admission_status_at,
    endpoint_is_stale, restart_limit, restart_ready, spawn_unmanaged, start_after_maintenance,
    which_rchd,
};
use crate::status_display::query_daemon_full_status_at_socket;
use crate::status_types::{ActiveBuildFromApi, DaemonFullStatusResponse};
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempPath;
use tokio::process::{Child, Command};
use tokio::time::Instant;

/// `rchd --version` answers in milliseconds; a loaded Mac checks a new
/// program's signature first.
const PROGRAM_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Clients up to 2.1.49 end a waiting build when they find no socket before
/// they have once been told that admission is closed. A daemon refuses its
/// waiting builds as soon as admission closes; give their clients time to ask.
const QUEUE_REFUSAL_LIMIT: Duration = Duration::from_secs(5);
const QUEUE_SETTLE: Duration = Duration::from_secs(1);

/// A client reports to the daemon every 5 seconds.
const RECONNECT_LIMIT: Duration = Duration::from_secs(60);

/// What became of one build that ran when admission closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum HandoffResult {
    /// Its client reported to the new daemon.
    Reconnected,
    /// It ended; the new daemon has the exit code.
    Finished { exit_code: i32 },
    /// Neither was seen within the limit.
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize)]
pub struct HandedOverBuild {
    /// Decimal text: a u64 does not fit a JSON number everywhere.
    pub id: String,
    pub project_id: String,
    pub worker_id: String,
    pub phase_before: String,
    #[serde(flatten)]
    pub result: HandoffResult,
    /// From the old daemon's exit until the result was seen.
    pub after_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct HandoffReport {
    pub from_version: String,
    pub to_version: String,
    /// From closing admission until the new daemon accepted builds.
    pub admission_closed_ms: u64,
    /// Builds that were waiting for a worker and ask the new daemon again.
    pub waiting_builds: usize,
    pub builds: Vec<HandedOverBuild>,
}

impl HandoffReport {
    pub fn unconfirmed(&self) -> usize {
        self.builds
            .iter()
            .filter(|build| build.result == HandoffResult::Unconfirmed)
            .count()
    }

    pub fn print(&self, ctx: &OutputContext) {
        println!(
            "  rchd {} -> {}; admission was closed for {} ms; {} waiting builds ask again",
            self.from_version, self.to_version, self.admission_closed_ms, self.waiting_builds
        );
        for build in &self.builds {
            let (indicator, result) = match build.result {
                HandoffResult::Reconnected => (StatusIndicator::Success, "reconnected".to_owned()),
                HandoffResult::Finished { exit_code } => (
                    StatusIndicator::Success,
                    format!("finished with exit code {exit_code}"),
                ),
                HandoffResult::Unconfirmed => (
                    StatusIndicator::Warning,
                    "not heard from; see `rch status` and `rch jobs`".to_owned(),
                ),
            };
            println!(
                "  {} build {} ({}) on {}, {} before: {result} after {} ms",
                indicator.display(ctx.theme()),
                build.id,
                build.project_id,
                build.worker_id,
                if build.phase_before.is_empty() {
                    "phase unknown"
                } else {
                    &build.phase_before
                },
                build.after_ms
            );
        }
    }
}

/// A restart that has passed every check it can make with admission open.
pub(super) struct Handoff {
    program: PathBuf,
    from: String,
    to: String,
    /// The running daemon's program, unless the same one starts again.
    /// Removed on drop when it was not needed.
    rollback: Option<TempPath>,
    /// Whether builds may use SSH connections of the daemon at all, for a
    /// daemon that cannot say which do.
    persistent_connections: bool,
    closed: Instant,
    /// Until admission is closed, `waiting` and `before` hold what the last
    /// check saw, in case the old daemon ends in that moment.
    waiting: usize,
    before: Vec<ActiveBuildFromApi>,
}

impl Handoff {
    pub(super) async fn prepare(
        socket: &Path,
        process: &DaemonProcess,
        systemd: Option<SystemdUnitScope>,
        launchd: Option<&str>,
    ) -> Result<Self> {
        let persistent_connections = crate::config::load_config()?
            .transfer
            .ssh_control_persist_secs
            .is_some_and(|seconds| seconds > 0);
        let program = service_program(systemd, launchd).await?;
        let to = program_version(&program)
            .await
            .with_context(|| format!("{} would not start", program.display()))?;
        let status = query_status(socket).await?;
        let running = status.daemon;
        ensure!(
            running.pid == process.pid,
            "the daemon at {} changed during the check",
            socket.display()
        );
        let from = running.version;
        let rollback = match running_program(process, &program, &from, &to)? {
            Some(running) => Some(rollback_copy(&running, &program, &from).await?),
            None => None,
        };
        process.require_live()?;
        Ok(Self {
            program,
            from,
            to,
            rollback,
            persistent_connections,
            closed: Instant::now(),
            waiting: status.queued_builds.len(),
            before: status.active_builds,
        })
    }

    /// Admission is closed. Refuse what a restart would break, let the waiting
    /// builds' clients notice, and note what was running.
    pub(super) async fn settle(
        &mut self,
        lease: &MaintenanceLease,
        mut workload: DaemonWorkload,
    ) -> Result<DaemonWorkload> {
        self.closed = Instant::now();
        self.waiting = workload.queued_build_ids.len();
        if let Some(reason) = refusal(&workload, self.persistent_connections) {
            // The caller may end the process without running destructors.
            self.rollback = None;
            anyhow::bail!(reason);
        }
        let status = query_status(&lease.path)
            .await
            .map(|status| self.before = status.active_builds);
        self.before
            .retain(|build| workload.active_build_ids.contains(&build.id));
        status?;
        if self.waiting > 0 {
            while !workload.queued_build_ids.is_empty()
                && self.closed.elapsed() < QUEUE_REFUSAL_LIMIT
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
                workload = lease.renew().await?;
            }
            tokio::time::sleep(QUEUE_SETTLE).await;
            workload = lease.renew().await?;
        }
        Ok(workload)
    }

    /// The old daemon has exited. Start the new one; if it does not come up,
    /// put the old program back and start that.
    pub(super) async fn start(
        mut self,
        socket: &Path,
        previous: Option<&str>,
        systemd: Option<SystemdUnitScope>,
        launchd: Option<&str>,
    ) -> Result<HandoffReport> {
        let stopped = (Utc::now(), Instant::now());
        let mut child = None;
        let limit = restart_limit(launchd).await;
        let nobody_listens = !socket.try_exists()? || endpoint_is_stale(socket).await;
        let started = if systemd.is_none() && launchd.is_none() && nobody_listens {
            match spawn_unmanaged(socket) {
                Ok(started) => {
                    let child = child.insert(started);
                    let ready = restart_ready(socket, previous, limit);
                    tokio::pin!(ready);
                    tokio::select! {
                        biased;
                        ready = &mut ready => ready,
                        exit = child.wait() => match exit {
                            // It may have left the socket to a system service.
                            Ok(status) if status.success() => ready.await,
                            Ok(status) => Err(anyhow::anyhow!("it ended with {status}")),
                            Err(error) => Err(error.into()),
                        },
                    }
                }
                Err(error) => Err(error),
            }
        } else {
            start_after_maintenance(socket, previous, systemd, launchd).await
        };
        if let Err(error) = started {
            let error = format!("rchd {} did not come up: {error:#}", self.to);
            // Whatever answers has admitted work; never replace it.
            ensure!(
                admission_status_at(socket).await.is_err(),
                "{error}; a daemon answers at {}, so nothing was rolled back",
                socket.display()
            );
            let Some(copy) = self.rollback.take() else {
                anyhow::bail!(
                    "{error}; rchd {} also ran before, so no other program was kept to go back to",
                    self.from
                );
            };
            let failed = put_back(copy, &self.program, &self.to)?;
            let back = async {
                replace_failed(child, socket, systemd, launchd, limit).await?;
                restart_ready(socket, previous, limit).await?;
                anyhow::Ok(query_status(socket).await?.daemon.version)
            }
            .await
            .with_context(|| {
                format!(
                    "{error}; rchd {} is back in place but did not come up either",
                    self.from
                )
            })?;
            anyhow::bail!(
                "{error}; rchd {back} is running again, the program that failed is {}",
                failed.display()
            );
        }
        let admission_closed_ms = millis(self.closed.elapsed());
        Ok(HandoffReport {
            builds: follow(socket, self.before, stopped).await,
            from_version: self.from,
            to_version: self.to,
            admission_closed_ms,
            waiting_builds: self.waiting,
        })
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

async fn query_status(socket: &Path) -> Result<DaemonFullStatusResponse> {
    query_daemon_full_status_at_socket(&socket.to_string_lossy()).await
}

/// Why this workload must not be handed over, if so.
fn refusal(workload: &DaemonWorkload, persistent_connections: bool) -> Option<String> {
    if let Some(error) = &workload.client_lease_scan_error {
        return Some(format!(
            "refusing the handoff: the client leases could not be read ({error}), so it is \
             unknown which builds are running"
        ));
    }
    match &workload.borrowed_connection_build_ids {
        Some(builds) if !builds.is_empty() => Some(format!(
            "refusing the handoff: builds {builds:?} run over an SSH connection of this daemon \
             ([transfer] ssh_control_persist_secs), which a restart cuts; restart with --drain"
        )),
        None if persistent_connections && !workload.active_build_ids.is_empty() => Some(
            "refusing the handoff: [transfer] ssh_control_persist_secs lets builds run over the \
             daemon's SSH connections, and the running daemon is too old to say which do; restart \
             with --drain"
                .into(),
        ),
        _ => None,
    }
}

/// The program the service manager starts, or the `rchd` this CLI would start.
async fn service_program(
    systemd: Option<SystemdUnitScope>,
    launchd: Option<&str>,
) -> Result<PathBuf> {
    let program = if let Some(scope) = systemd {
        let shown = command_output(
            Command::new("systemctl")
                .args(scope.systemctl_scope_args())
                .args(["show", "rchd", "--property=ExecStart"]),
        )
        .await?;
        exec_start_program(&shown).context("systemd did not name the program of rchd.service")?
    } else if let Some(target) = launchd {
        let printed =
            command_output(Command::new("/bin/launchctl").args(["print", target])).await?;
        launchd_program(&printed)
            .with_context(|| format!("launchd did not name the program of {target}"))?
    } else {
        which_rchd()
    };
    // Asking a wrapper script for its version could start a second daemon.
    ensure!(
        program.is_absolute() && program.file_name().is_some_and(|name| name == "rchd"),
        "the service starts {}, which is not an rchd program",
        program.display()
    );
    Ok(program)
}

/// `ExecStart={ path=/usr/bin/rchd ; argv[]=/usr/bin/rchd --foreground ; … }`
fn exec_start_program(shown: &str) -> Option<PathBuf> {
    let (_, rest) = shown.split_once("ExecStart={ path=")?;
    let (path, _) = rest.split_once(" ;")?;
    Some(PathBuf::from(path))
}

/// The job's own `program = …` line (one tab deep) in `launchctl print` output.
fn launchd_program(printed: &str) -> Option<PathBuf> {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("\tprogram = "))
        .map(|path| PathBuf::from(path.trim()))
}

async fn command_output(command: &mut Command) -> Result<String> {
    command_output_within(PROGRAM_CHECK_TIMEOUT, command).await
}

async fn command_output_within(limit: Duration, command: &mut Command) -> Result<String> {
    let output = tokio::time::timeout(
        limit,
        command
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .with_context(|| format!("no answer within {}s", limit.as_secs()))??;
    ensure!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).context("the answer is not UTF-8")
}

/// `rchd 2.1.49 (commit f3339b6a70d2)` gives `2.1.49`.
async fn program_version(program: &Path) -> Result<String> {
    let started = Instant::now();
    let answer = loop {
        match command_output(Command::new(program).arg("--version")).await {
            // Another process may still hold a program just written open.
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind)
                    == Some(std::io::ErrorKind::ExecutableFileBusy)
                    && started.elapsed() < Duration::from_secs(5) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            answer => break answer?,
        }
    };
    answer
        .strip_prefix("rchd ")
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .with_context(|| format!("not an rchd version: {}", answer.trim()))
}

/// Where to copy the running daemon's program from, or `None` when the
/// program about to start is that same file.
#[cfg(target_os = "linux")]
fn running_program(
    process: &DaemonProcess,
    program: &Path,
    _from: &str,
    _to: &str,
) -> Result<Option<PathBuf>> {
    use std::os::unix::fs::MetadataExt as _;
    // Names the program even after an upgrade has replaced or removed it.
    let running = PathBuf::from(format!("/proc/{}/exe", process.pid));
    let (old, new) = (std::fs::metadata(&running)?, std::fs::metadata(program)?);
    Ok(((old.dev(), old.ino()) != (new.dev(), new.ino())).then_some(running))
}

/// Without `/proc`, a replaced program can only come from a kept copy: the
/// backup `rch update` makes, or `rchd.prev-<version>` beside the new one.
#[cfg(not(target_os = "linux"))]
fn running_program(
    _process: &DaemonProcess,
    program: &Path,
    from: &str,
    to: &str,
) -> Result<Option<PathBuf>> {
    if from == to {
        return Ok(None);
    }
    let beside = program.with_file_name(format!("rchd.prev-{from}"));
    let kept = crate::update::list_backups()
        .unwrap_or_default()
        .into_iter()
        .filter(|backup| backup.version == from)
        .map(|backup| backup.backup_path.join("rchd"))
        .chain([beside.clone()])
        .find(|path| path.is_file());
    kept.map(Some).with_context(|| {
        format!(
            "refusing the handoff: no copy of the running rchd {from} was found to go back to if \
             rchd {to} does not start; keep one as {} or restart with --drain",
            beside.display()
        )
    })
}

/// Copy the running program next to the new one, so that putting it back is a
/// rename, and make sure that the copy runs.
async fn rollback_copy(running: &Path, program: &Path, version: &str) -> Result<TempPath> {
    let directory = program.parent().context("rchd has no parent directory")?;
    let what = || format!("cannot keep a copy of the running rchd {version}");
    let mut copy = tempfile::Builder::new()
        .prefix(".rchd.handoff-")
        .tempfile_in(directory)
        .with_context(what)?;
    let mut source = std::fs::File::open(running).with_context(what)?;
    std::io::copy(&mut source, copy.as_file_mut()).with_context(what)?;
    std::fs::set_permissions(copy.path(), source.metadata()?.permissions()).with_context(what)?;
    // Close the writer: a program open for writing cannot be executed.
    let copy = copy.into_temp_path();
    let answered = program_version(&copy).await.with_context(what)?;
    ensure!(
        answered == version,
        "the kept rchd is {answered}, but {version} is running"
    );
    Ok(copy)
}

/// Keep the program that failed under its own name and put the old one back.
fn put_back(copy: TempPath, program: &Path, failed_version: &str) -> Result<PathBuf> {
    let mut failed = program.with_file_name(format!("rchd.failed-{failed_version}"));
    if failed.try_exists()? {
        failed = program.with_file_name(format!(
            "rchd.failed-{failed_version}-{}",
            Utc::now().timestamp()
        ));
    }
    std::fs::rename(program, &failed)
        .with_context(|| format!("cannot move {} aside", program.display()))?;
    copy.persist(program)
        .with_context(|| format!("cannot put the old rchd back at {}", program.display()))?;
    Ok(failed)
}

/// End whatever is left of the daemon that never answered, so that it cannot
/// come up late beside its successor, and start the program now in place.
async fn replace_failed(
    child: Option<Child>,
    socket: &Path,
    systemd: Option<SystemdUnitScope>,
    launchd: Option<&str>,
    limit: Duration,
) -> Result<()> {
    if let Some(scope) = systemd {
        let systemctl = |action: &'static [&'static str]| {
            let mut command = Command::new("systemctl");
            command.args(scope.systemctl_scope_args()).args(action);
            command
        };
        // systemd refuses a unit that failed too often in a short time.
        if let Err(error) = command_output(&mut systemctl(&["reset-failed", "rchd"])).await {
            tracing::warn!("systemctl reset-failed rchd: {error:#}");
        }
        command_output(&mut systemctl(&["restart", "--no-block", "rchd"]))
            .await
            .context("systemctl restart rchd")?;
    } else if let Some(target) = launchd {
        // -k: the job may still be running the failed program. launchctl returns
        // only after launchd's wait between two starts.
        let mut kickstart = Command::new("/bin/launchctl");
        kickstart.args(["kickstart", "-k", target]);
        command_output_within(limit, &mut kickstart)
            .await
            .context("launchctl kickstart")?;
    } else {
        if let Some(mut child) = child {
            // An error means that it has already exited; wait reports the rest.
            let _ = child.start_kill();
            child.wait().await.context("the failed rchd did not end")?;
        }
        spawn_unmanaged(socket)?;
    }
    Ok(())
}

/// What the new daemon knows about a build that ran before the old one exited
/// at `stopped`. Both daemons and this process share one clock.
fn observe(
    before: &ActiveBuildFromApi,
    now: &DaemonFullStatusResponse,
    stopped: DateTime<Utc>,
) -> Option<HandoffResult> {
    if let Some(record) = now.recent_builds.iter().find(|build| build.id == before.id) {
        return Some(HandoffResult::Finished {
            exit_code: record.exit_code,
        });
    }
    now.active_builds
        .iter()
        .find(|build| build.id == before.id)
        .and_then(|build| build.last_heartbeat_at.as_deref())
        .and_then(|beat| DateTime::parse_from_rfc3339(beat).ok())
        .is_some_and(|beat| beat > stopped)
        .then_some(HandoffResult::Reconnected)
}

async fn follow(
    socket: &Path,
    mut pending: Vec<ActiveBuildFromApi>,
    (stopped_at, stopped): (DateTime<Utc>, Instant),
) -> Vec<HandedOverBuild> {
    let mut settled = Vec::with_capacity(pending.len());
    let started = Instant::now();
    while !pending.is_empty() {
        let last = started.elapsed() >= RECONNECT_LIMIT;
        // One failed query is retried; at the limit it leaves builds unconfirmed.
        let status = query_status(socket).await.ok();
        pending.retain(|build| {
            let seen = status
                .as_ref()
                .and_then(|status| observe(build, status, stopped_at))
                .or(last.then_some(HandoffResult::Unconfirmed));
            if let Some(result) = seen {
                settled.push(HandedOverBuild {
                    id: build.id.to_string(),
                    project_id: build.project_id.clone(),
                    worker_id: build.worker_id.clone(),
                    phase_before: build.heartbeat_phase.clone().unwrap_or_default(),
                    result,
                    after_ms: millis(stopped.elapsed()),
                });
            }
            seen.is_none()
        });
        if !pending.is_empty() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    settled
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn workload(borrowed: Option<Vec<u64>>) -> DaemonWorkload {
        DaemonWorkload {
            active_build_ids: vec![7],
            borrowed_connection_build_ids: borrowed,
            ..DaemonWorkload::default()
        }
    }

    #[test]
    fn handoff_refuses_builds_that_depend_on_the_old_daemon() {
        assert_eq!(refusal(&workload(Some(vec![])), true), None);
        assert_eq!(refusal(&workload(None), false), None);
        assert!(refusal(&workload(Some(vec![7])), false).is_some_and(|text| text.contains("[7]")));
        assert!(refusal(&workload(None), true).is_some_and(|text| text.contains("too old")));
        let unreadable = DaemonWorkload {
            client_lease_scan_error: Some("scan timed out".into()),
            ..workload(Some(vec![]))
        };
        assert!(refusal(&unreadable, false).is_some_and(|text| text.contains("scan timed out")));
        let idle = DaemonWorkload::default();
        assert_eq!(refusal(&idle, true), None);
    }

    #[test]
    fn handoff_reads_the_program_from_either_service_manager() {
        assert_eq!(
            exec_start_program(
                "ExecStart={ path=/home/u/.local/bin/rchd ; argv[]=/home/u/.local/bin/rchd \
                 --foreground ; ignore_errors=no ; pid=5 ; status=0/0 }\n"
            ),
            Some(PathBuf::from("/home/u/.local/bin/rchd"))
        );
        assert_eq!(exec_start_program("ExecStart=\n"), None);
        assert_eq!(
            launchd_program(
                "gui/501/com.rch.daemon = {\n\tpath = /x.plist\n\t\tprogram = /nested\n\
                 \tprogram = /Users/u/.local/bin/rchd\n}\n"
            ),
            Some(PathBuf::from("/Users/u/.local/bin/rchd"))
        );
    }

    #[test]
    fn handoff_tells_reconnected_finished_and_unseen_builds_apart() {
        let stopped = DateTime::parse_from_rfc3339("2026-12-22T15:00:00Z")
            .unwrap()
            .to_utc();
        let active = |beat: &str| {
            json!({"id": 7, "project_id": "p", "worker_id": "w", "command": "cargo build",
                   "started_at": "2026-12-22T14:00:00Z", "last_heartbeat_at": beat})
        };
        let status = |active: Vec<serde_json::Value>, recent: Vec<serde_json::Value>| {
            serde_json::from_value::<DaemonFullStatusResponse>(json!({
                "daemon": {"pid": 2, "uptime_secs": 1, "version": "2.1.50", "socket_path": "/s",
                           "started_at": "2026-12-22T15:00:01Z", "workers_total": 1,
                           "workers_healthy": 1, "slots_total": 4, "slots_available": 3},
                "workers": [], "active_builds": active, "recent_builds": recent, "issues": [],
                "stats": {"total_builds": 1, "success_count": 1, "failure_count": 0,
                          "remote_count": 1, "local_count": 0, "avg_duration_ms": 1}
            }))
            .unwrap()
        };
        let before: ActiveBuildFromApi =
            serde_json::from_value(active("2026-12-22T14:59:58Z")).unwrap();
        // Restored from disk, but its client has not been heard from.
        let restored = status(vec![active("2026-12-22T14:59:58Z")], vec![]);
        assert_eq!(observe(&before, &restored, stopped), None);
        let heard = status(vec![active("2026-12-22T15:00:03Z")], vec![]);
        assert_eq!(
            observe(&before, &heard, stopped),
            Some(HandoffResult::Reconnected)
        );
        let ended = status(
            vec![],
            vec![json!({"id": 7, "started_at": "2026-12-22T14:00:00Z",
                "completed_at": "2026-12-22T15:00:02Z", "project_id": "p", "worker_id": "w",
                "command": "cargo build", "exit_code": 101, "duration_ms": 1,
                "location": "remote", "bytes_transferred": null})],
        );
        assert_eq!(
            observe(&before, &ended, stopped),
            Some(HandoffResult::Finished { exit_code: 101 })
        );
        assert_eq!(observe(&before, &status(vec![], vec![]), stopped), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handoff_puts_the_old_program_back_and_keeps_the_failed_one() {
        use rch_common::testing::write_program;
        let directory = tempfile::tempdir().unwrap();
        let program = directory.path().join("rchd");
        let running = directory.path().join("running");
        write_program(&program, "#!/bin/sh\necho 'rchd 2.0.0'\n", 0o755);
        write_program(
            &running,
            "#!/bin/sh\necho 'rchd 1.9.0 (commit abc)'\n",
            0o755,
        );

        let wrong = rollback_copy(&running, &program, "1.8.0")
            .await
            .unwrap_err();
        assert!(format!("{wrong:#}").contains("1.9.0"), "{wrong:#}");
        let copy = rollback_copy(&running, &program, "1.9.0").await.unwrap();
        let failed = put_back(copy, &program, "2.0.0").unwrap();
        assert_eq!(failed, directory.path().join("rchd.failed-2.0.0"));
        assert_eq!(program_version(&program).await.unwrap(), "1.9.0");
        assert_eq!(program_version(&failed).await.unwrap(), "2.0.0");

        // A second failure of the same version must not overwrite the first.
        let copy = rollback_copy(&running, &program, "1.9.0").await.unwrap();
        let again = put_back(copy, &program, "2.0.0").unwrap();
        assert_ne!(again, failed);
        assert_eq!(program_version(&failed).await.unwrap(), "2.0.0");
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".rchd.handoff-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
}
