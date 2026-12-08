//! Managed process groups under attempt ownership (bead G006; plan §189).
//!
//! Every external action runs as the **leader of its own POSIX process
//! group**: the spawn pins `process_group(0)` so the leader becomes a
//! group whose pgid equals the leader pid, and every descendant the
//! action forks joins that group automatically (inherited pgid). This is
//! what makes cancellation and cleanup *complete*: signaling the group
//! reaches build scripts, compilers, and grandchildren that a
//! leader-only kill would orphan.
//!
//! Ownership shape (plan §10.7, invariant I7): the group carries the
//! [`Attribution`] of its owning attempt, so any leaked effect found by
//! the leak scanner attributes along region → coordinator authority →
//! operation → generation → action → attempt exactly like every other
//! runtime resource in this crate.
//!
//! The controlled bounded wait mounts G008's TERM → drain → KILL → reap
//! ordering. The caller owns cancellation/deadline classification; this
//! module returns the real process status and never publishes a result.
//! Supervision/restart budgets remain in G010 (`supervision.rs`).
//!
//! Safety posture: the workspace forbids `unsafe`. Group formation uses
//! the stable `std::os::unix::process::CommandExt::process_group` (no
//! `pre_exec`), and group signaling uses rustix's safe native API. Cleanup
//! therefore does not depend on PATH or an external signal utility.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};

use crate::region_tree::Attribution;

/// A spawned child is already a live effect even when admission subsequently
/// fails. Keep cleanup armed until formation verification transfers ownership.
/// This does not change ManagedProcessGroup's supervisor-owned Drop policy.
struct UnadmittedProcess(Option<Child>);

fn kill_and_reap_spawned(leader: &mut Child) {
    let pgid = leader.id();
    let _ = signal_process_group(pgid, GroupSignal::Kill);
    // Always retain the direct-child fallback, even when group formation itself
    // was the failed check. A negative PGID signal alone may have no recipient.
    let _ = leader.kill();
    let _ = leader.wait();
    let _ = reap_residuals(pgid);
}

impl Drop for UnadmittedProcess {
    fn drop(&mut self) {
        if let Some(leader) = self.0.as_mut() {
            kill_and_reap_spawned(leader);
        }
    }
}

/// Signal delivered to a whole process group through the operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupSignal {
    /// Graceful request (`TERM`).
    Term,
    /// Unconditional (`KILL`).
    Kill,
    /// Hangup (`HUP`) — used when draining session leaders.
    Hup,
}

pub(crate) fn signal_process_group(pgid: u32, signal: GroupSignal) -> io::Result<()> {
    // Native kill(-1, sig) targets every permitted process, and zero targets
    // the caller's own group. Neither can identify an owned action group.
    let group = i32::try_from(pgid)
        .ok()
        .filter(|group| *group > 1)
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid owned process group")
        })?;
    let signal = match signal {
        GroupSignal::Term => rustix::process::Signal::TERM,
        GroupSignal::Kill => rustix::process::Signal::KILL,
        GroupSignal::Hup => rustix::process::Signal::HUP,
    };
    rustix::process::kill_process_group(group, signal).map_err(Into::into)
}

/// One descendant observed in the action's process group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    /// Thread-group id (the pid as `kill(1)` sees it).
    pub pid: i32,
    /// Parent pid within or outside the group.
    pub ppid: i32,
    /// Process state letter (`R`, `S`, `D`, …). A `Z` (zombie) leader
    /// is excluded only after confirming a single thread. An exited main
    /// thread may still have live peers that retain execution resources.
    pub state: char,
    /// Executable name from `/proc/<pid>/stat` (parenthesized, may contain
    /// spaces — parsed defensively).
    pub comm: String,
}

/// Specification for one managed external action launch.
#[derive(Debug, Clone)]
pub struct ProcessGroupSpec {
    /// Program argv[0].
    pub program: String,
    /// Remaining arguments.
    pub args: Vec<String>,
    /// Working directory for the leader (action cwd).
    pub working_dir: Option<String>,
    /// Attempt ownership rendered for tracing/crashpacks (I7 chain).
    pub attribution: Attribution,
}

impl ProcessGroupSpec {
    /// A minimal spec with empty attribution (tests, ad-hoc tools).
    #[must_use]
    pub fn new(program: impl Into<String>, args: impl IntoIterator<Item = String>) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().collect(),
            working_dir: None,
            attribution: Attribution::default(),
        }
    }
}

/// A running external action pinned to its own process group.
///
/// Drop does **not** kill the group: lifecycle policy belongs to the
/// supervisor/supersync region that owns the attempt (G008/G010). The
/// struct exists to make membership observable and group-wide signaling
/// possible — never to hide an exit decision.
#[derive(Debug)]
pub struct ManagedProcessGroup {
    /// Leader pid == pgid (pinned by `process_group(0)`).
    pgid: u32,
    leader: Child,
    /// Last observed group membership (call [`Self::refresh_members`]).
    pub members: Vec<GroupMember>,
    /// Attempt ownership for attribution chains (never mutated).
    pub attribution: Attribution,
}

impl ManagedProcessGroup {
    /// Spawn `spec` as a process-group leader.
    ///
    /// Stdio defaults to null so an action cannot accidentally hold the
    /// coordinator's terminal; callers needing pipes pass a configurator
    /// to [`spawn_with`]. The leader's pgid is asserted against `/proc`
    /// immediately after spawn so a platform that silently ignored the
    /// grouping request fails loudly here instead of corrupting cleanup
    /// later.
    pub fn spawn(spec: &ProcessGroupSpec) -> io::Result<Self> {
        Self::spawn_with(spec, |cmd| {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        })
    }

    /// Spawn with caller-controlled `Command` configuration (stdio,
    /// environment, jobserver auth injection — see `jobserver.rs`).
    pub fn spawn_with(
        spec: &ProcessGroupSpec,
        configure: impl FnOnce(&mut Command),
    ) -> io::Result<Self> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        if let Some(dir) = &spec.working_dir {
            cmd.current_dir(dir);
        }
        configure(&mut cmd);
        // The configurator owns stdio/environment, not process containment.
        // Apply the mandatory fresh group LAST, just like spawn_command does.
        cmd.process_group(0);
        let leader = cmd.spawn()?;
        Self::verify_group_formation(leader, spec.attribution.clone())
    }

    /// Shared construction tail: verify the leader actually leads a
    /// fresh group before handing the handle out.
    fn verify_group_formation(leader: Child, attribution: Attribution) -> io::Result<Self> {
        Self::admit_spawned(leader, attribution, |leader| {
            let pgid = leader.id();
            // A child that exits before the probe is fine; a still-running
            // leader outside its requested fresh group must be refused.
            #[cfg(target_os = "linux")]
            let members = {
                let probe = members_from_proc(pgid)?;
                match leader.try_wait()? {
                    Some(_) => {}
                    None => {
                        if !probe.iter().any(|m| m.pid == i32::try_from(pgid).unwrap_or(-1))
                            && leader_in_own_pgrp(pgid) != Some(true)
                            // Recheck exit: the first scan may have raced the
                            // leader becoming a zombie (filtered by the scan).
                            && leader.try_wait()?.is_none()
                        {
                            return Err(io::Error::other(format!(
                                "process_group(0) not honored: live leader pid {pgid} not found in any /proc pgrp"
                            )));
                        }
                    }
                }
                probe
            };
            #[cfg(not(target_os = "linux"))]
            let members = members_from_proc(pgid)?;
            Ok(members)
        })
    }

    /// The guard remains armed across every verifier error and unwind. The
    /// verifier borrows the child, so it cannot detach ownership by taking it.
    fn admit_spawned(
        leader: Child,
        attribution: Attribution,
        verify: impl FnOnce(&mut Child) -> io::Result<Vec<GroupMember>>,
    ) -> io::Result<Self> {
        let mut pending = UnadmittedProcess(Some(leader));
        let leader = pending
            .0
            .as_mut()
            .expect("unadmitted process owns its child");
        let pgid = leader.id();
        let members = verify(leader)?;
        let leader = pending
            .0
            .take()
            .expect("successful admission transfers the child once");
        Ok(Self {
            pgid,
            leader,
            members,
            attribution,
        })
    }
    /// Group id (== leader pid by construction).
    #[must_use]
    pub fn pgid(&self) -> u32 {
        self.pgid
    }

    /// Re-scan `/proc` for current group membership.
    ///
    /// Returns the number of members now registered (including the
    /// leader while it lives). Descendants that forked since the last
    /// refresh appear here; nothing else can add members, because group
    /// membership is inherited, not joined.
    pub fn refresh_members(&mut self) -> io::Result<usize> {
        // An unavailable census is not an empty group. Preserve the previous
        // observation on error; callers must retain ownership until verified.
        self.members = members_from_proc(self.pgid)?;
        Ok(self.members.len())
    }

    /// Non-blocking leader status poll (does not reap descendants).
    pub fn leader_try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.leader.try_wait()
    }

    /// Force the directly owned child to exit without an external signal helper.
    /// Group supervisors use this fallback before waiting when group signaling
    /// fails. Descendants still require the normal group cleanup policy.
    ///
    /// # Errors
    /// The operating system refused to terminate the direct child.
    pub fn kill_leader(&mut self) -> io::Result<()> {
        self.leader.kill()
    }

    /// Block on the leader. Descendants are NOT waited: they die or
    /// reparent per the caller's group policy (G008).
    pub fn wait_leader(&mut self) -> io::Result<ExitStatus> {
        self.leader.wait()
    }

    /// Deliver `sig` to the entire group (negative pid targets pgid).
    ///
    /// Native signaling remains available with an empty or restricted PATH.
    /// The operating system's error is preserved, including a missing group;
    /// callers still verify group settlement and decide escalation (G008).
    pub fn signal_group(&self, sig: GroupSignal) -> io::Result<()> {
        signal_process_group(self.pgid, sig)
    }

    /// Spawn a caller-built `Command` as a process-group leader.
    ///
    /// For integrations that already own command construction (stdio
    /// wiring, environment, namespace argv — e.g. the worker's bwrap
    /// launcher), this pins ONLY the group formation and attribution;
    /// stdio is whatever the caller set. The same live-leader probe as
    /// [`Self::spawn`] applies: a grouping request the platform ignored
    /// is a typed error, never a silently unmanaged tree.
    ///
    /// # Errors
    /// Typed [`io::Error`] from the spawn, or when `process_group(0)`
    /// was not honored for a still-running leader.
    pub fn spawn_command(mut command: Command, attribution: Attribution) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // New session-less group: pgid := child pid. Safe std API;
            // this workspace forbids unsafe, so no pre_exec/setsid here.
            command.process_group(0);
        }
        let leader = command.spawn()?;
        Self::verify_group_formation(leader, attribution)
    }

    /// Drain both captured streams to EOF, then reap the leader. EOF
    /// happens when EVERY writer holding the pipes closes them —
    /// including orphaned group members — so output is complete before
    /// the exit status is decided (G007's bounded drain builds on this
    /// ordering). Capture [`Self::pgid`] first for post-exit
    /// [`reap_residuals`].
    ///
    /// # Errors
    /// Typed [`io::Error`] from stream drains or the wait itself.
    pub fn wait_with_output(self) -> io::Result<std::process::Output> {
        self.leader.wait_with_output()
    }

    /// Drain both streams with G007 resident bounds and reap the group.
    /// Callers without cancellation retain the same output/cleanup contract.
    pub fn wait_with_bounded_drain(
        self,
        limits: &crate::stream_drain::DrainLimits,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        self.wait_with_bounded_drain_controlled(limits, || false)
    }

    /// Drain stdout/stderr while observing a caller-owned stop condition.
    ///
    /// This is blocking process supervision and MUST run off an async reactor.
    /// `stop_requested` is polled while the leader is alive. The first stop
    /// sends TERM to the owned group; after 250 ms, KILL is sent regardless of
    /// whether TERM succeeded. No timer thread keeps a raw PID after this
    /// ownership ends. The returned status is the REAL leader status: callers
    /// must retain their stop reason even when a TERM handler exits with zero.
    ///
    /// Group cleanup precedes BOTH lane joins, including wait errors. A failed
    /// stdout archive must not cause the stderr thread to be silently detached.
    /// The containment limit remains POSIX process-group membership; descendants
    /// that deliberately escape require the sandbox's namespace/cgroup fence.
    ///
    /// # Errors
    /// Wait, pipe-drain, or spill errors, after attempting group cleanup and
    /// joining both output lanes. The default aggregate stdout/stderr budget is
    /// [`crate::stream_drain::DEFAULT_MAX_CAPTURE_BYTES`]. Drain I/O failure,
    /// budget exhaustion or a lane startup failure stops the process immediately
    /// through the same TERM/KILL policy. No partial capture becomes success.
    /// An unwinding stop predicate is resumed only after process/drain cleanup.
    /// As elsewhere, panic=abort cannot run in-process cleanup guards.
    pub fn wait_with_bounded_drain_controlled(
        self,
        limits: &crate::stream_drain::DrainLimits,
        stop_requested: impl FnMut() -> bool,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        self.wait_with_bounded_drain_budget(
            limits,
            crate::stream_drain::DEFAULT_MAX_CAPTURE_BYTES,
            stop_requested,
        )
    }

    /// Managed capture with an explicit aggregate byte budget. Zero permits
    /// empty streams only; resident bytes consume the same budget as spill bytes.
    /// The limit is execution-resource policy, not a compiler-success condition.
    /// On failure the process is stopped, residuals are closed, both lanes are
    /// joined, and an error is returned even if a TERM handler exits with zero.
    pub fn wait_with_bounded_drain_budget(
        self,
        limits: &crate::stream_drain::DrainLimits,
        maximum: u64,
        stop_requested: impl FnMut() -> bool,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        self.wait_with_bounded_drain_preview(limits, maximum, None, stop_requested)
    }

    /// The same supervised capture with an optional bounded live observer.
    /// Preview consumers cannot block either drain. Gaps are explicit, and a
    /// preview is never a complete transcript, durable output or process result.
    /// Cancellation, quota failures, final capture and cleanup are unchanged.
    pub fn wait_with_bounded_drain_preview(
        self,
        limits: &crate::stream_drain::DrainLimits,
        maximum: u64,
        preview: Option<std::sync::Arc<crate::stream_drain::preview::LiveOutputPreview>>,
        stop_requested: impl FnMut() -> bool,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        self.wait_with_bounded_drain_preview_and_cleanup(
            limits,
            maximum,
            preview,
            stop_requested,
            || Ok(()),
        )
    }

    /// Supervised capture with an additional owned kernel-tree closer.
    ///
    /// The closer runs exactly once after leader wait and process-group
    /// cleanup, before either output lane is joined. A descendant that
    /// changed its session can retain a pipe after leaving the owned PGID, so
    /// wider containment (such as a cgroup) must close before a drain can wait
    /// for EOF. The closer also runs when the wait or stop predicate fails.
    ///
    /// A closer failure aborts and joins both drains and returns an error;
    /// partial capture is never successful. An unwinding closer is resumed
    /// after the same drain cleanup. Callers retain resource ownership until
    /// this method has returned successfully.
    ///
    /// # Errors
    /// Capture, process wait, process-group census, or kernel-tree cleanup
    /// failure. Unresolved process-group members also prevent success.
    pub fn wait_with_bounded_drain_preview_and_cleanup(
        mut self,
        limits: &crate::stream_drain::DrainLimits,
        maximum: u64,
        preview: Option<std::sync::Arc<crate::stream_drain::preview::LiveOutputPreview>>,
        stop_requested: impl FnMut() -> bool,
        cleanup: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        use crate::stream_drain::MonitoredLanes;

        let lanes = match preview {
            Some(preview) => {
                MonitoredLanes::spawn_preview(&mut self.leader, limits, maximum, preview)
            }
            None => MonitoredLanes::spawn(&mut self.leader, limits, maximum),
        };
        self.wait_with_lanes(lanes, stop_requested, cleanup)
    }

    /// Capture both streams and copy each accepted chunk to private ordinary
    /// files before process completion. Slow network consumers are separate
    /// from these lanes. The same aggregate quota, cancellation and group
    /// cleanup apply, and a failed live write cannot produce successful output.
    /// The returned capture is still complete; callers must not replay it to
    /// the same destinations a second time.
    ///
    /// # Errors
    /// Capture/live-write, thread startup, process wait, or cleanup errors.
    pub fn wait_with_bounded_drain_files(
        mut self,
        limits: &crate::stream_drain::DrainLimits,
        maximum: u64,
        files: crate::stream_drain::LiveOutputFiles,
        stop_requested: impl FnMut() -> bool,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        let lanes = crate::stream_drain::MonitoredLanes::spawn_live_files(
            &mut self.leader,
            limits,
            maximum,
            files,
        );
        self.wait_with_lanes(lanes, stop_requested, || Ok(()))
    }

    fn wait_with_lanes(
        mut self,
        lanes: crate::stream_drain::MonitoredLanes,
        mut stop_requested: impl FnMut() -> bool,
        cleanup: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<crate::stream_drain::DrainedOutput> {
        use std::time::{Duration, Instant};

        let mut stopping_at = None;
        let mut killed = false;
        let mut stop_panic = None;
        let status = loop {
            match self.leader.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(error) => {
                    // Never return while the failed wait still owns live work.
                    let _ = self.signal_group(GroupSignal::Kill);
                    let _ = self.leader.kill();
                    let _ = self.leader.wait();
                    break Err(error);
                }
            }
            let stop = if stopping_at.is_some() {
                false
            } else if lanes.failed() {
                true
            } else {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut stop_requested)) {
                    Ok(stop) => stop,
                    Err(panic) => {
                        // Do not let an execution owner's unwind detach live
                        // subprocesses or blocked output drain threads. The
                        // shared tail still closes the wider kernel tree.
                        stop_panic = Some(panic);
                        let _ = self.signal_group(GroupSignal::Kill);
                        let _ = self.leader.kill();
                        break self.leader.wait();
                    }
                }
            };
            if stop {
                stopping_at = Some(Instant::now());
                let _ = self.signal_group(GroupSignal::Term);
            }
            if !killed
                && stopping_at.is_some_and(|at: Instant| at.elapsed() >= Duration::from_millis(250))
            {
                if self.signal_group(GroupSignal::Kill).is_err() {
                    // Failed group signaling must not leave the leader running.
                    // Residual cleanup below still reports descendants.
                    let _ = self.leader.kill();
                }
                killed = true;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let residual_group_members = reap_residuals(self.pgid);
        // Run this before any lane join: escaped descendants can retain both
        // pipe writers even after the leader and PGID are completely gone.
        let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup));
        if stop_panic.is_some() {
            // Unwinding has no successful capture to preserve. Even a caller
            // without wider containment must not block on an escaped writer.
            lanes.abort(io::Error::other("owned process stop predicate panicked"));
        }
        if let Err(error) = &status {
            lanes.abort(io::Error::new(
                error.kind(),
                format!("owned process wait failed: {error}"),
            ));
        }
        match &residual_group_members {
            Err(error) => lanes.abort(io::Error::new(
                error.kind(),
                format!("owned process-group cleanup failed: {error}"),
            )),
            Ok(remaining) if *remaining != 0 => lanes.abort(io::Error::other(format!(
                "owned process group retained {remaining} live members"
            ))),
            Ok(_) => {}
        }
        match &cleanup {
            Ok(Err(error)) => lanes.abort(io::Error::new(
                error.kind(),
                format!("owned kernel-tree cleanup failed: {error}"),
            )),
            Err(_) => lanes.abort(io::Error::other("owned kernel-tree cleanup panicked")),
            Ok(Ok(())) => {}
        }
        // Join both lanes even on failed cleanup; abort makes idle pipe reads
        // cancellable without detaching a thread or inventing complete output.
        let streams = lanes.join();
        if let Some(panic) = stop_panic {
            std::panic::resume_unwind(panic);
        }
        let cleanup = match cleanup {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        let status = status?;
        cleanup?;
        let residual_group_members = residual_group_members?;
        let (stdout, stderr) = streams?;
        Ok(crate::stream_drain::DrainedOutput {
            status,
            stdout,
            stderr,
            residual_group_members,
        })
    }

    /// Post-leader-exit closer: guarantee NO live member survives
    /// management. Polls briefly for natural exit (orphans reparent to
    /// pid 1 and are reaped), escalates to a group KILL at half grace,
    /// then verifies empty. Returns the residual LIVE-member count — 0
    /// means fully resolved; anything else is an honest incident record
    /// for the receipt/crashpack. An unavailable census returns an error,
    /// never a fabricated zero; ownership remains unresolved.
    pub fn reap_residuals(&self) -> io::Result<u32> {
        reap_residuals(self.pgid)
    }
}

/// Free-function closer for pgids whose handle is already consumed
/// (`wait_with_output` takes ownership). Same contract as
/// [`ManagedProcessGroup::reap_residuals`].
pub fn reap_residuals(pgid: u32) -> io::Result<u32> {
    reap_residuals_with(
        || members_from_proc(pgid),
        || signal_process_group(pgid, GroupSignal::Kill),
    )
}

fn reap_residuals_with(
    mut census: impl FnMut() -> io::Result<Vec<GroupMember>>,
    mut kill: impl FnMut() -> io::Result<()>,
) -> io::Result<u32> {
    const POLLS: usize = 20;
    const POLL_MILLIS: u64 = 10;

    for poll in 0..=POLLS {
        let members = match census() {
            Ok(members) => members,
            Err(error) => {
                // Output lanes may still have writers. Attempt group-wide
                // closure before their owner joins them, but preserve unknown
                // membership even if the signal was successfully delivered.
                let _ = kill();
                return Err(error);
            }
        };
        if members.is_empty() || poll == POLLS {
            return u32::try_from(members.len())
                .map_err(|_| io::Error::other("process-group member count overflow"));
        }
        if poll == POLLS / 2 {
            // Half the grace spent: force. KILL needs no cooperation, so
            // one pass suffices; remaining polls VERIFY emptiness.
            let _ = kill();
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_MILLIS));
    }
    unreachable!("the final census returns its observed count")
}

/// Check `/proc/<pgid>/stat` directly for the group leader's `pgrp`.
///
/// A multi-threaded leader (such as `rustc -vV`) that calls `exit_group` while
/// `/proc` is being scanned may already be in state `Z` (`EXIT_ZOMBIE`, which
/// [`members_from_proc`] filters out) while `waitpid(..., WNOHANG)` still
/// returns `None` (`delay_group_leader` in `kernel/exit.c` while a subthread
/// finishes `do_exit`). Reading `/proc/<pgid>/stat` directly verifies that the
/// kernel placed the leader in `pgrp == pgid` regardless of zombie state.
#[cfg(target_os = "linux")]
fn leader_in_own_pgrp(pgid: u32) -> Option<bool> {
    let stat = std::fs::read_to_string(format!("/proc/{pgid}/stat")).ok()?;
    let (_, rest) = split_stat_fields(&stat)?;
    let member_pgrp = rest.split_whitespace().nth(2)?.parse::<u32>().ok()?;
    Some(member_pgrp == pgid)
}

/// Snapshot every process whose pgid equals `pgid`, from `/proc`.
///
/// Parses `/proc/<pid>/stat` defensively: `comm` is parenthesized and may
/// contain spaces *and* parentheses, so fields are taken relative to the
/// LAST `)`. Layout after it: `state ppid pgrp …`.
///
/// An unreadable directory, stat record, or membership field returns an error.
/// Only a complete census may prove that an owned group has no live members.
#[cfg(target_os = "linux")]
pub fn members_from_proc(pgid: u32) -> io::Result<Vec<GroupMember>> {
    members_from_proc_at(pgid, std::path::Path::new("/proc"))
}

#[cfg(target_os = "linux")]
fn members_from_proc_at(pgid: u32, proc_root: &std::path::Path) -> io::Result<Vec<GroupMember>> {
    if pgid <= 1 || i32::try_from(pgid).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid owned process group for membership census",
        ));
    }
    let mut members = Vec::new();
    for entry in std::fs::read_dir(proc_root)? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue; // not a pid directory
        };
        let process_dir = entry.path();
        let stat_path = process_dir.join("stat");
        let Some(stat) = read_proc_stat_with_exit_retry(pid, &process_dir, &stat_path)? else {
            continue;
        };
        // Linux permits arbitrary bytes in comm. Its display name may be
        // lossy; membership fields after the final ')' must still parse.
        let stat = String::from_utf8_lossy(&stat);
        if let Some(member) = group_member_from_stat(pid, pgid, &stat)? {
            members.push(member);
        }
    }
    members.sort_by_key(|m| m.pid);
    Ok(members)
}

#[cfg(target_os = "linux")]
fn is_transient_exit_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
}

#[cfg(target_os = "linux")]
fn process_dir_vanished(process_dir: &std::path::Path) -> bool {
    matches!(
        std::fs::symlink_metadata(process_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

#[cfg(target_os = "linux")]
fn read_proc_stat_with_exit_retry(
    pid: i32,
    process_dir: &std::path::Path,
    stat_path: &std::path::Path,
) -> io::Result<Option<Vec<u8>>> {
    // On Linux procfs, a task exiting between `open("/proc/<pid>/stat")` and
    // `read()` can yield 0 bytes or ENOENT/ESRCH while `/proc/<pid>` remains
    // momentarily visible until `release_task()` / `proc_flush_pid()` completes.
    // Under load, that kernel teardown window can take several milliseconds,
    // whereas bare `yield_now()` spins finish in microseconds. Retry with brief
    // bounded backoff (~88ms total); only a vanished PID directory proves the
    // exit race. A still-visible PID with empty or missing stat stays an error.
    const RETRY_DELAYS_MS: [u64; 7] = [0, 1, 2, 5, 10, 20, 50];

    let mut last_transient_error = match std::fs::read(stat_path) {
        Ok(stat) if !stat.is_empty() => return Ok(Some(stat)),
        Ok(_) => None,
        Err(error) if process_disappeared(process_dir, &error) => return Ok(None),
        Err(error) if is_transient_exit_error(&error) => Some(error),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot census process {pid}: {error}"),
            ));
        }
    };
    if process_dir_vanished(process_dir) {
        return Ok(None);
    }

    for delay_ms in RETRY_DELAYS_MS {
        if delay_ms == 0 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        match std::fs::read(stat_path) {
            Ok(retry) if !retry.is_empty() => return Ok(Some(retry)),
            Ok(_) => {
                last_transient_error = None;
                if process_dir_vanished(process_dir) {
                    return Ok(None);
                }
            }
            Err(error) if process_disappeared(process_dir, &error) => return Ok(None),
            Err(error) if is_transient_exit_error(&error) => {
                last_transient_error = Some(error);
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("cannot census process {pid}: {error}"),
                ));
            }
        }
    }

    if process_dir_vanished(process_dir) {
        return Ok(None);
    }
    if let Some(error) = last_transient_error {
        return Err(io::Error::new(
            error.kind(),
            format!("cannot census process {pid}: {error}"),
        ));
    }
    Ok(Some(Vec::new()))
}

#[cfg(target_os = "linux")]
fn process_disappeared(process_dir: &std::path::Path, error: &io::Error) -> bool {
    is_transient_exit_error(error) && process_dir_vanished(process_dir)
}

/// Without a supported process census, descendant closure cannot be proven.
#[cfg(not(target_os = "linux"))]
pub fn members_from_proc(_pgid: u32) -> io::Result<Vec<GroupMember>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process-group membership verification requires Linux procfs",
    ))
}

/// Split `/proc/<pid>/stat` into `(comm, fields_after_comm)`.
#[cfg(any(target_os = "linux", test))]
fn split_stat_fields(stat: &str) -> Option<(&str, &str)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close < open {
        return None;
    }
    Some((&stat[open + 1..close], &stat[close + 1..]))
}

/// Read only membership fields for unrelated processes. A complete census
/// still visits every entry; only matching live members need an owned name.
#[cfg(any(target_os = "linux", test))]
fn group_member_from_stat(pid: i32, pgid: u32, stat: &str) -> io::Result<Option<GroupMember>> {
    let malformed = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "cannot determine process-group membership from stat for pid {pid} ({} bytes)",
                stat.len()
            ),
        )
    };
    let (comm, rest) = split_stat_fields(stat).ok_or_else(malformed)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next().ok_or_else(malformed)?;
    if state.len() != 1 || !state.as_bytes()[0].is_ascii_alphabetic() {
        return Err(malformed());
    }
    let state = char::from(state.as_bytes()[0]);
    let parent = fields.next().ok_or_else(malformed)?;
    let member_pgrp_raw = fields
        .next()
        .ok_or_else(malformed)?
        .parse::<i32>()
        .map_err(|_| malformed())?;
    let member_pgrp = match u32::try_from(member_pgrp_raw) {
        Ok(value) => value,
        // Linux fs/proc/array.c:do_task_stat() initializes pgid = -1 and leaves
        // it at -1 when `!pid_alive(task)` during final exit/reap teardown
        // (state X/x/Z). Such an unhashed dead task cannot belong to any owned
        // live group (pgid >= 2). Any other negative pgrp or -1 on a live state
        // remains malformed.
        Err(_) if member_pgrp_raw == -1 && matches!(state, 'X' | 'x' | 'Z') => return Ok(None),
        Err(_) => return Err(malformed()),
    };
    if member_pgrp != pgid {
        return Ok(None);
    }
    if state == 'Z' {
        // The exited thread-group leader can retain live peer threads.
        // Fields 3, 4, and 5 were consumed above; num_threads is field 20.
        let threads = fields
            .nth(14)
            .ok_or_else(malformed)?
            .parse::<u32>()
            .map_err(|_| malformed())?;
        match threads {
            0 => return Err(malformed()),
            1 => return Ok(None),
            _ => {}
        }
    }
    Ok(Some(GroupMember {
        pid,
        ppid: parent.parse().unwrap_or(-1),
        state,
        comm: comm.to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    const ESCAPED_PIPE_FIXTURE: &str = "process_groups::tests::escaped_pipe_writer_fixture";

    /// Re-enter this test executable to create a real descendant outside its
    /// launcher's PGID while deliberately retaining both inherited pipe ends.
    #[cfg(target_os = "linux")]
    #[test]
    fn escaped_pipe_writer_fixture() {
        use std::io::Write;

        let Ok(mode) = std::env::var("RABS_ESCAPED_PIPE_FIXTURE") else {
            return;
        };
        let ready = std::path::PathBuf::from(
            std::env::var_os("RABS_ESCAPED_PIPE_READY").expect("fixture marker"),
        );
        if mode == "writer" {
            rustix::process::setsid().expect("leave the launcher's session and PGID");
            std::io::stdout().write_all(b"escaped stdout\n").unwrap();
            std::io::stdout().flush().unwrap();
            std::io::stderr().write_all(b"escaped stderr\n").unwrap();
            std::io::stderr().flush().unwrap();
            std::fs::write(&ready, std::process::id().to_string()).unwrap();
            // The timeout bounds a regression in the test itself. Correct
            // production cleanup kills this process within a few milliseconds.
            std::thread::sleep(Duration::from_secs(15));
        } else if mode == "leader" {
            let mut writer = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", ESCAPED_PIPE_FIXTURE, "--nocapture"])
                .env("RABS_ESCAPED_PIPE_FIXTURE", "writer")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.exists() {
                assert!(writer.try_wait().unwrap().is_none());
                if Instant::now() >= deadline {
                    let _ = writer.kill();
                    let _ = writer.wait();
                    panic!("escaped writer did not become ready");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if std::env::var_os("RABS_ESCAPED_PIPE_HOLD_LEADER").is_some() {
                std::thread::sleep(Duration::from_secs(15));
            }
            // Intentionally exit without waiting: the test's pinned pidfd
            // owns the escaped writer, exactly as the wider cgroup would.
            std::process::exit(0);
        } else {
            panic!("unknown escaped-pipe fixture mode");
        }
    }

    #[cfg(target_os = "linux")]
    struct EscapedPipeWriter {
        pid: u32,
        pidfd: std::os::fd::OwnedFd,
        stopped: bool,
    }

    #[cfg(target_os = "linux")]
    impl EscapedPipeWriter {
        fn stop(&mut self) -> io::Result<()> {
            if self.stopped {
                return Ok(());
            }
            match rustix::process::pidfd_send_signal(&self.pidfd, rustix::process::Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => return Err(error.into()),
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if members_from_proc(self.pid)?.is_empty() {
                    self.stopped = true;
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "escaped fixture writer survived its pinned kill",
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for EscapedPipeWriter {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }

    #[cfg(target_os = "linux")]
    fn spawn_escaped_pipe_writer(
        root: &std::path::Path,
        hold_leader: bool,
    ) -> (ManagedProcessGroup, EscapedPipeWriter) {
        let ready = root.join("escaped-writer");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", ESCAPED_PIPE_FIXTURE, "--nocapture"])
            .env("RABS_ESCAPED_PIPE_FIXTURE", "leader")
            .env("RABS_ESCAPED_PIPE_READY", &ready)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if hold_leader {
            command.env("RABS_ESCAPED_PIPE_HOLD_LEADER", "1");
        }
        let mut group =
            ManagedProcessGroup::spawn_command(command, Attribution::default()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Ok(raw) = std::fs::read_to_string(&ready)
                && let Ok(pid) = raw.parse::<u32>()
            {
                break pid;
            }
            if Instant::now() >= deadline {
                kill_and_reap_spawned(&mut group.leader);
                panic!("escaped pipe writer did not publish its PID");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let process = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
        let pidfd =
            rustix::process::pidfd_open(process, rustix::process::PidfdFlags::empty()).unwrap();
        assert_ne!(pid, group.pgid());
        assert!(!members_from_proc(pid).unwrap().is_empty());
        (
            group,
            EscapedPipeWriter {
                pid,
                pidfd,
                stopped: false,
            },
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wider_tree_cleanup_precedes_join_of_escaped_descendant_pipes() {
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let (group, mut writer) = spawn_escaped_pipe_writer(dir.path(), false);
        let pgid = group.pgid();
        let started = Instant::now();
        let mut cleaned = false;
        let output = group
            .wait_with_bounded_drain_preview_and_cleanup(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("capture"),
                },
                64 * 1024,
                None,
                || false,
                || {
                    assert!(members_from_proc(pgid)?.is_empty());
                    writer.stop()?;
                    cleaned = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(cleaned);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(output.status.success());
        assert_eq!(output.residual_group_members, 0);
        let mut stdout = String::new();
        output
            .stdout
            .reader()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        let mut stderr = String::new();
        output
            .stderr
            .reader()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stdout.contains("escaped stdout\n"));
        assert!(stderr.contains("escaped stderr\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_wider_tree_cleanup_aborts_and_joins_idle_escaped_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let (group, writer) = spawn_escaped_pipe_writer(dir.path(), false);
        let started = Instant::now();
        let error = group
            .wait_with_bounded_drain_preview_and_cleanup(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("capture"),
                },
                64 * 1024,
                None,
                || false,
                || Err(io::Error::other("injected wider-tree cleanup refusal")),
            )
            .unwrap_err();
        assert!(error.to_string().contains("wider-tree cleanup refusal"));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(
            !members_from_proc(writer.pid).unwrap().is_empty(),
            "the test must retain an idle writer until after both joins"
        );
    }

    #[cfg(all(target_os = "linux", panic = "unwind"))]
    #[test]
    fn stop_predicate_unwind_still_closes_the_wider_tree_before_join() {
        let dir = tempfile::tempdir().unwrap();
        let (group, mut writer) = spawn_escaped_pipe_writer(dir.path(), true);
        let pgid = group.pgid();
        let started = Instant::now();
        let mut cleaned = false;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.wait_with_bounded_drain_preview_and_cleanup(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("capture"),
                },
                64 * 1024,
                None,
                || panic!("injected stop predicate unwind with escaped pipes"),
                || {
                    writer.stop()?;
                    cleaned = true;
                    Ok(())
                },
            )
        }));
        assert!(outcome.is_err());
        assert!(cleaned);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(members_from_proc(pgid).unwrap().is_empty());
    }

    #[cfg(all(target_os = "linux", panic = "unwind"))]
    #[test]
    fn stop_predicate_unwind_aborts_idle_pipes_without_a_wider_tree_closer() {
        let dir = tempfile::tempdir().unwrap();
        let (group, writer) = spawn_escaped_pipe_writer(dir.path(), true);
        let pgid = group.pgid();
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.wait_with_bounded_drain_controlled(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("capture"),
                },
                || panic!("injected stop predicate unwind without wider containment"),
            )
        }));
        assert!(outcome.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(members_from_proc(pgid).unwrap().is_empty());
        assert!(!members_from_proc(writer.pid).unwrap().is_empty());
    }

    #[cfg(all(target_os = "linux", panic = "unwind"))]
    #[test]
    fn wider_tree_cleanup_unwind_aborts_both_idle_escaped_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let (group, writer) = spawn_escaped_pipe_writer(dir.path(), false);
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.wait_with_bounded_drain_preview_and_cleanup(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("capture"),
                },
                64 * 1024,
                None,
                || false,
                || panic!("injected wider-tree cleanup unwind"),
            )
        }));
        assert!(outcome.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!members_from_proc(writer.pid).unwrap().is_empty());
    }

    #[test]
    fn caller_configuration_cannot_override_fresh_process_group_formation() {
        let group = ManagedProcessGroup::spawn_with(&spec("sh", "printf contained"), |cmd| {
            // This nonexistent target group would reject spawn if the mandatory
            // containment setting were applied before caller configuration.
            cmd.process_group(i32::MAX)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let output = group
            .wait_with_bounded_drain(&crate::stream_drain::DrainLimits {
                resident_bound: 64,
                spill_dir: dir.path().join("spill"),
            })
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.resident(), b"contained");
    }

    #[cfg(target_os = "linux")]
    fn spawned_tree() -> Child {
        Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    fn observe_descendant(leader: &mut Child) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while members_from_proc(leader.id())
            .expect("complete census")
            .len()
            < 2
        {
            assert!(leader.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline, "child did not fork a descendant");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejected_formation_reaps_the_already_spawned_child_and_descendants() {
        let leader = spawned_tree();
        let pgid = leader.id();
        let outcome =
            ManagedProcessGroup::admit_spawned(leader, Attribution::default(), |leader| {
                observe_descendant(leader);
                Err(io::Error::other("injected formation verification failure"))
            });
        assert!(
            outcome
                .unwrap_err()
                .to_string()
                .contains("verification failure")
        );
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
        assert!(
            !std::path::Path::new(&format!("/proc/{pgid}")).exists(),
            "leader was not reaped"
        );
    }

    #[cfg(all(target_os = "linux", panic = "unwind"))]
    #[test]
    fn unwinding_formation_verification_keeps_cleanup_armed() {
        let leader = spawned_tree();
        let pgid = leader.id();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ManagedProcessGroup::admit_spawned(leader, Attribution::default(), |leader| {
                observe_descendant(leader);
                panic!("injected verification unwind")
            })
        }));
        assert!(outcome.is_err());
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
        assert!(!std::path::Path::new(&format!("/proc/{pgid}")).exists());
    }

    #[cfg(all(target_os = "linux", panic = "unwind"))]
    #[test]
    fn stop_predicate_unwind_reaps_processes_and_joins_piped_drains() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "printf prefix; printf diagnostic >&2; sleep 30 & wait",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.wait_with_bounded_drain_controlled(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 2,
                    spill_dir: dir.path().join("spill"),
                },
                || panic!("injected stop predicate unwind"),
            )
        }));
        assert!(outcome.is_err());
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
        assert!(!std::path::Path::new(&format!("/proc/{pgid}")).exists());
    }

    #[test]
    fn capture_budget_exact_boundary_keeps_both_binary_streams() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec("sh", "printf 'A\\000B'; printf 'C\\377DE' >&2"),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let output = group
            .wait_with_bounded_drain_budget(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("spill"),
                },
                7,
                || false,
            )
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            std::fs::read(&output.stdout.spill().unwrap().path).unwrap(),
            b"A\0B"
        );
        assert_eq!(
            std::fs::read(&output.stderr.spill().unwrap().path).unwrap(),
            b"C\xffDE"
        );
        assert_eq!(output.stdout.total_bytes() + output.stderr.total_bytes(), 7);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capture_budget_terminates_long_lived_writers_without_waiting_for_caller_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "trap '' TERM; printf abcd; printf efgh >&2; sleep 30 & wait",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let start = Instant::now();
        let mut external_stop = false;
        let error = group
            .wait_with_bounded_drain_budget(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: dir.path().join("spill"),
                },
                7,
                || {
                    external_stop = start.elapsed() >= Duration::from_secs(3);
                    external_stop
                },
            )
            .unwrap_err();
        assert!(
            !external_stop,
            "only the caller's timeout stopped the failed capture"
        );
        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<crate::stream_drain::DrainFailure>()),
            Some(crate::stream_drain::DrainFailure::OutputLimitExceeded { maximum: 7 })
        ));
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
        let retained: u64 = ["stdout.spill", "stderr.spill"]
            .iter()
            .map(|name| {
                std::fs::metadata(dir.path().join("spill").join(name)).map_or(0, |m| m.len())
            })
            .sum();
        assert!(retained <= 7, "quota was enforced only after writing");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spill_io_failure_stops_execution_and_joins_the_other_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("not-a-directory");
        std::fs::write(&blocked, b"preserve").unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec("sh", "printf failed-spill; sleep 30 & wait"),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let start = Instant::now();
        let mut external_stop = false;
        let error = group
            .wait_with_bounded_drain_controlled(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: blocked.clone(),
                },
                || {
                    external_stop = start.elapsed() >= Duration::from_secs(3);
                    external_stop
                },
            )
            .unwrap_err();
        assert!(
            !external_stop,
            "drain failure did not reach the process owner"
        );
        assert!(error.to_string().contains("stdout.spill"));
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
        assert_eq!(std::fs::read(blocked).unwrap(), b"preserve");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_zero_exit_term_handler_cannot_turn_truncated_output_into_success() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "trap 'exit 0' TERM; printf too-long; while :; do sleep 1; done",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let start = Instant::now();
        let outcome = group.wait_with_bounded_drain_budget(
            &crate::stream_drain::DrainLimits {
                resident_bound: 64,
                spill_dir: dir.path().join("spill"),
            },
            1,
            || start.elapsed() >= Duration::from_secs(3),
        );
        assert!(outcome.is_err());
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
    }

    fn spec(program: &str, script: &str) -> ProcessGroupSpec {
        let mut s = ProcessGroupSpec::new(program, ["-c".to_owned(), script.to_owned()]);
        s.attribution.attempt = Some("attempt-G006-test".to_owned());
        s
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn group_membership_covers_descendants() {
        // Fixture: leader shells out and forks two background children;
        // all four pids (sh + 2 sleeps + subshell) must share one pgid.
        let mut group =
            ManagedProcessGroup::spawn(&spec("sh", "sleep 30 & sleep 30 & wait")).expect("spawn");
        assert_eq!(group.pgid(), group.leader.id());

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            group.refresh_members().expect("scan");
            if group.members.len() >= 3 || Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            group.members.len() >= 3,
            "expected leader + descendants, got {:?}",
            group.members
        );
        // The leader itself must be registered, and membership is exactly
        // the set of pids sharing the group id — members_from_proc already
        // filters on pgrp, so assert the leader is present and pids are
        // unique.
        let leader_pid = i32::try_from(group.pgid()).expect("pid fits i32");
        assert!(
            group.members.iter().any(|m| m.pid == leader_pid),
            "leader missing from its own group: {:?}",
            group.members
        );
        let mut seen: Vec<i32> = group.members.iter().map(|m| m.pid).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), group.members.len(), "duplicate member pids");

        group.signal_group(GroupSignal::Kill).expect("kill group");
        let status = group.wait_leader().expect("reap");
        assert!(!status.success(), "killed leader reported success");

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = members_from_proc(group.pgid()).expect("complete census");
            if remaining.is_empty() || Instant::now() > deadline {
                assert!(remaining.is_empty(), "group survived KILL: {remaining:?}");
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn attribution_flows_into_group() {
        let mut group = ManagedProcessGroup::spawn(&spec("sh", "exit 0")).expect("spawn");
        assert_eq!(
            group.attribution.attempt.as_deref(),
            Some("attempt-G006-test")
        );
        let _ = group.wait_leader();
    }

    #[test]
    fn split_stat_handles_parens_and_spaces_in_comm() {
        let line = "123 ((weird) name) S 1 123 0 0 -1 4194560 …";
        let (comm, rest) = split_stat_fields(line).expect("parse");
        assert_eq!(comm, "(weird) name");
        let fields: Vec<&str> = rest.split_whitespace().collect();
        assert_eq!(fields[0], "S");
        assert_eq!(fields[1], "1"); // ppid
        assert_eq!(fields[2], "123"); // pgrp == pid (group leader)
    }

    #[test]
    fn group_member_parser_preserves_fields_and_refusals() {
        let line = "123 ((weird) name) S 456 123 0 0 -1 4194560 ignored tail";
        let member = group_member_from_stat(123, 123, line)
            .expect("complete stat")
            .expect("member");
        assert_eq!((member.pid, member.ppid, member.state), (123, 456, 'S'));
        assert_eq!(member.comm, "(weird) name");
        assert!(group_member_from_stat(123, 999, line).unwrap().is_none());
        assert!(
            group_member_from_stat(
                123,
                123,
                "123 (rustc) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1",
            )
            .unwrap()
            .is_none()
        );
        for invalid in [
            "123 (rustc) S 456",
            "123 (rustc) S 456 invalid 0",
            "123 (rustc S 456 123 0",
            "123 (rustc) S 0 -1 -1 0 -1",
            "123 (rustc) X 0 -2 -1 0 -1",
        ] {
            assert_eq!(
                group_member_from_stat(123, 123, invalid)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        // Linux fs/proc/array.c:do_task_stat() emits pgid = -1 when !pid_alive(task)
        // during final exit/reap teardown (state X/x/Z).
        for dead in [
            "891413 (rustc) X 0 -1 -1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0",
            "891413 (rustc) Z 0 -1 -1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0",
        ] {
            assert!(
                group_member_from_stat(891413, 123, dead)
                    .expect("valid kernel dead-task stat")
                    .is_none()
            );
        }
        // Preserve existing treatment of an unparseable parent and terminal
        // states other than Z; this change does not narrow the census policy.
        let unknown_parent = group_member_from_stat(123, 123, "123 (x) X unknown 123")
            .expect("complete stat")
            .expect("existing membership semantics");
        assert_eq!((unknown_parent.ppid, unknown_parent.state), (-1, 'X'));
    }

    #[test]
    fn zombie_leader_with_live_threads_remains_an_owned_group_member() {
        let live = "123 ((weird) name) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 2";
        let member = group_member_from_stat(123, 123, live)
            .expect("complete thread census")
            .expect("live peer threads retain group ownership");
        assert_eq!((member.pid, member.ppid, member.state), (123, 456, 'Z'));
        assert_eq!(member.comm, "(weird) name");
        let dead = "123 ((weird) name) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1";
        assert!(group_member_from_stat(123, 123, dead).unwrap().is_none());
        for unknown in [
            "123 ((weird) name) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
            "123 ((weird) name) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 -1",
            "123 ((weird) name) Z 456 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 invalid",
            "123 (compiler) Z 456 123",
        ] {
            assert_eq!(
                group_member_from_stat(123, 123, unknown)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
                "{unknown}"
            );
        }
        assert!(
            group_member_from_stat(123, 123, "123 (unrelated) Z 456 999")
                .unwrap()
                .is_none()
        );
        assert!(
            group_member_from_stat(123, 123, "123 (compiler) S 456 123")
                .unwrap()
                .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn census_errors_cannot_be_reported_as_an_empty_group() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("unavailable-proc");
        assert_eq!(
            members_from_proc_at(123, &missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let pid = root.path().join("123");
        std::fs::create_dir(&pid).unwrap();
        // A still-visible PID with unavailable stat is not a proven exit race.
        assert_eq!(
            members_from_proc_at(123, root.path()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        std::fs::write(pid.join("stat"), b"123 (compiler) S 1 broken").unwrap();
        assert_eq!(
            members_from_proc_at(123, root.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // A still-visible PID with an empty stat file is NOT a proven exit race.
        std::fs::write(pid.join("stat"), b"").unwrap();
        assert_eq!(
            members_from_proc_at(123, root.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Even a malformed unrelated PID may belong to our group. Its unread
        // membership cannot be silently discarded from the closure proof.
        std::fs::write(pid.join("stat"), b"123 (compiler) S 1 999").unwrap();
        let other = root.path().join("456");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("stat"), b"456 (unknown) S 1").unwrap();
        assert!(members_from_proc_at(123, root.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn census_preserves_non_utf8_names_and_distinguishes_confirmed_exit_races() {
        let root = tempfile::tempdir().unwrap();
        let pid = root.path().join("123");
        let absent = io::Error::from(io::ErrorKind::NotFound);
        assert!(process_disappeared(&pid, &absent));
        assert!(!process_disappeared(
            &pid,
            &io::Error::from(io::ErrorKind::PermissionDenied)
        ));
        std::fs::create_dir(&pid).unwrap();
        assert!(!process_disappeared(&pid, &absent));
        std::fs::write(pid.join("stat"), b"123 (cc\xff (worker)) S 1 123 0").unwrap();
        let census = members_from_proc_at(123, root.path()).unwrap();
        assert_eq!(census.len(), 1);
        assert_eq!((census[0].pid, census[0].state), (123, 'S'));
        assert_eq!(census[0].comm, "cc\u{fffd} (worker)");

        std::fs::write(
            pid.join("stat"),
            b"123 (compiler) Z 1 123 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1",
        )
        .unwrap();
        assert!(members_from_proc_at(123, root.path()).unwrap().is_empty());
        std::fs::write(pid.join("stat"), b"123 (unrelated) S 1 999").unwrap();
        assert!(members_from_proc_at(123, root.path()).unwrap().is_empty());
        for invalid in [0, 1, u32::MAX] {
            assert_eq!(
                members_from_proc_at(invalid, root.path())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn census_resolves_delayed_empty_stat_exit_race() {
        let root = tempfile::tempdir().unwrap();
        let pid = root.path().join("777");
        std::fs::create_dir(&pid).unwrap();
        std::fs::write(pid.join("stat"), b"").unwrap();
        let delayed = pid.clone();
        let remover = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(8));
            let _ = std::fs::remove_file(delayed.join("stat"));
            let _ = std::fs::remove_dir(&delayed);
        });
        let members = members_from_proc_at(123, root.path()).unwrap();
        remover.join().unwrap();
        assert!(members.is_empty());
    }

    #[test]
    fn residual_cleanup_attempts_kill_without_turning_unknown_membership_into_zero() {
        for signal_succeeds in [false, true] {
            let mut signals = 0;
            let error = reap_residuals_with(
                || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                || {
                    signals += 1;
                    if signal_succeeds {
                        Ok(())
                    } else {
                        Err(io::Error::from(io::ErrorKind::NotFound))
                    }
                },
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(signals, 1, "unknown writers still receive cleanup");
        }
        let count = reap_residuals_with(
            || Ok(Vec::new()),
            || panic!("a verified empty group needs no signal"),
        )
        .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn signaling_dead_group_reports_error() {
        // After the leader is reaped and its (empty) group is gone, a
        // group-signal must surface the failure instead of pretending.
        let mut group = ManagedProcessGroup::spawn(&spec("sh", "exit 0")).expect("spawn");
        let status = group.wait_leader().expect("reap");
        assert!(status.success());

        // Wait for /proc to drop every trace of the group.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !members_from_proc(group.pgid())
            .expect("complete census")
            .is_empty()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            group.signal_group(GroupSignal::Term).is_err(),
            "signaling a dead group unexpectedly succeeded"
        );
    }

    #[test]
    fn native_signaling_rejects_unowned_group_identifiers() {
        for pgid in [0, 1, i32::MAX as u32 + 1, u32::MAX] {
            assert_eq!(
                signal_process_group(pgid, GroupSignal::Kill)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn native_group_cleanup_does_not_depend_on_path() {
        const CHILD: &str = "RABS_TEST_NATIVE_GROUP_SIGNALING";
        const EMPTY_PATH: &str = "/nonexistent/rabs-no-external-signal-helper";
        if std::env::var_os(CHILD).is_none() {
            // Give only this test subprocess a restricted PATH. Mutating the
            // test runner's process-global environment would require unsafe.
            let module = module_path!().split_once("::").unwrap().1;
            let test = format!("{module}::native_group_cleanup_does_not_depend_on_path");
            let output = Command::new("/proc/self/exe")
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, "1")
                .env("PATH", EMPTY_PATH)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated test failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed;"));
            return;
        }
        assert_eq!(std::env::var("PATH").unwrap(), EMPTY_PATH);
        assert_eq!(
            Command::new("kill").arg("-l").output().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // Both descendants retain both output pipes and ignore TERM. Their
        // finite lifetime makes a broken implementation fail without leaking
        // a permanent process. Cover cancellation and an already-exited leader.
        for leader_waits in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let script = format!(
                "trap '' TERM; printf stdout-ready; printf stderr-ready >&2; /bin/sleep 3 & {}",
                if leader_waits { "wait" } else { "exit 0" }
            );
            let group = ManagedProcessGroup::spawn_with(&spec("/bin/sh", &script), |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            })
            .unwrap();
            let pgid = group.pgid();
            let start = Instant::now();
            let mut observed_descendant = false;
            let output = group
                .wait_with_bounded_drain_controlled(
                    &crate::stream_drain::DrainLimits {
                        resident_bound: 1024,
                        spill_dir: dir.path().join("spill"),
                    },
                    || {
                        observed_descendant |=
                            members_from_proc(pgid).expect("complete census").len() >= 2;
                        leader_waits && observed_descendant
                    },
                )
                .unwrap();
            assert!(start.elapsed() < Duration::from_secs(2));
            assert!(!leader_waits || observed_descendant);
            assert_eq!(output.status.success(), !leader_waits);
            assert_eq!(output.stdout.resident(), b"stdout-ready");
            assert_eq!(output.stderr.resident(), b"stderr-ready");
            assert_eq!(output.residual_group_members, 0);
            assert!(members_from_proc(pgid).expect("complete census").is_empty());
            assert!(!std::path::Path::new(&format!("/proc/{pgid}")).exists());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn controlled_wait_escalates_and_drains_both_streams() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "trap '' TERM; printf stdout-ready; printf stderr-ready >&2; sleep 30 & wait",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let start = Instant::now();
        let output = group
            .wait_with_bounded_drain_controlled(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 1024,
                    spill_dir: dir.path().join("spill"),
                },
                || start.elapsed() >= Duration::from_millis(100),
            )
            .unwrap();
        assert!(!output.status.success());
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(output.stdout.resident(), b"stdout-ready");
        assert_eq!(output.stderr.resident(), b"stderr-ready");
        assert_eq!(output.residual_group_members, 0);
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
    }

    #[test]
    fn controlled_wait_preserves_natural_failure_and_output() {
        let dir = tempfile::tempdir().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "printf ordinary-out; printf ordinary-error >&2; exit 7",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let output = group
            .wait_with_bounded_drain_controlled(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 1024,
                    spill_dir: dir.path().join("spill"),
                },
                || false,
            )
            .unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout.resident(), b"ordinary-out");
        assert_eq!(output.stderr.resident(), b"ordinary-error");
    }

    #[test]
    fn live_files_deliver_binary_output_before_exit_and_retain_complete_capture() {
        use crate::stream_drain::{DrainLimits, LiveOutputFiles};
        use std::io::{Read, Write};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let root = tempfile::tempdir().unwrap();
        let stdout_path = root.path().join("stdout");
        let stderr_path = root.path().join("stderr");
        let make = |path| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap()
        };
        let stdout = make(&stdout_path);
        let mut stderr = make(&stderr_path);
        stderr.write_all(b"driver\n").unwrap();
        let files = LiveOutputFiles::new(stdout, stderr).unwrap();
        let (mut release, stdin_child) = UnixStream::pair().unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                r"printf 'out\000\377'; printf 'err\376' >&2; read -r release; printf tail; printf end >&2; exit 7",
            ),
            |command| {
                command
                    .stdin(Stdio::from(OwnedFd::from(stdin_child)))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            },
        )
        .unwrap();
        let limits = DrainLimits {
            resident_bound: 2,
            spill_dir: root.path().join("capture"),
        };
        let output = std::thread::scope(|scope| {
            let wait = scope.spawn(|| {
                let started = Instant::now();
                group.wait_with_bounded_drain_files(&limits, 16, files, || {
                    started.elapsed() >= Duration::from_secs(5)
                })
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if std::fs::read(&stdout_path).unwrap() == b"out\0\xff"
                    && std::fs::read(&stderr_path).unwrap() == b"driver\nerr\xfe"
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "live output waited for process exit"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!wait.is_finished(), "consumer has not released the child");
            release.write_all(b"continue\n").unwrap();
            wait.join().unwrap().unwrap()
        });
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.residual_group_members, 0);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .stdout
            .reader()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        output
            .stderr
            .reader()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        assert_eq!(stdout, b"out\0\xfftail");
        assert_eq!(stderr, b"err\xfeend");
        assert_eq!(std::fs::read(stdout_path).unwrap(), stdout);
        assert_eq!(std::fs::read(stderr_path).unwrap(), b"driver\nerr\xfeend");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_file_failures_and_output_quota_stop_and_reap_the_whole_group() {
        use crate::stream_drain::{DrainFailure, DrainLimits, LiveOutputFiles};

        for readonly in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let stdout_path = root.path().join("stdout");
            let stdout = std::fs::File::create(&stdout_path).unwrap();
            let stdout = if readonly {
                std::fs::File::open(&stdout_path).unwrap()
            } else {
                stdout
            };
            let stderr_path = root.path().join("stderr");
            let stderr = std::fs::File::create(&stderr_path).unwrap();
            let files = LiveOutputFiles::new(stdout, stderr).unwrap();
            let group = ManagedProcessGroup::spawn_with(
                &spec(
                    "sh",
                    "trap '' TERM; sleep 30 & while :; do printf '%01000d' 0; done",
                ),
                |command| {
                    command
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                },
            )
            .unwrap();
            let pgid = group.pgid();
            let started = Instant::now();
            let maximum = if readonly { 1024 * 1024 } else { 4096 };
            let error = group
                .wait_with_bounded_drain_files(
                    &DrainLimits::new(root.path().join("capture")),
                    maximum,
                    files,
                    || started.elapsed() >= Duration::from_secs(5),
                )
                .unwrap_err();
            let failure = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<DrainFailure>());
            if readonly {
                assert!(matches!(failure, Some(DrainFailure::Io { .. })));
            } else {
                assert!(matches!(
                    failure,
                    Some(DrainFailure::OutputLimitExceeded { maximum: 4096 })
                ));
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(members_from_proc(pgid).expect("complete census").is_empty());
            assert!(
                std::fs::metadata(stdout_path).unwrap().len()
                    + std::fs::metadata(stderr_path).unwrap().len()
                    <= maximum
            );
        }
    }

    #[test]
    fn inherited_streams_deliver_binary_prefixes_before_exit_without_replay() {
        use std::io::{Read, Write};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        // These endpoints stand in for the caller's inherited stdout/stderr.
        // The process supervisor does not own their readers or capture bytes.
        let (mut stdout, stdout_child) = UnixStream::pair().unwrap();
        let (mut stderr, stderr_child) = UnixStream::pair().unwrap();
        let (mut release, stdin_child) = UnixStream::pair().unwrap();
        for stream in [&stdout, &stderr] {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let spill = dir.path().join("must-not-be-created");
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                r"printf 'out\000\377'; printf 'err\376' >&2; read -r release; printf tail; printf end >&2; exit 7",
            ),
            |cmd| {
                cmd.stdin(Stdio::from(OwnedFd::from(stdin_child)))
                    .stdout(Stdio::from(OwnedFd::from(stdout_child)))
                    .stderr(Stdio::from(OwnedFd::from(stderr_child)));
            },
        )
        .unwrap();
        let outcome = std::thread::scope(|scope| {
            let wait = scope.spawn(|| {
                let started = Instant::now();
                group.wait_with_bounded_drain_budget(
                    &crate::stream_drain::DrainLimits {
                        resident_bound: 0,
                        spill_dir: spill.clone(),
                    },
                    0,
                    || started.elapsed() > Duration::from_secs(5),
                )
            });
            let mut out_prefix = [0; 5];
            let mut err_prefix = [0; 4];
            stdout.read_exact(&mut out_prefix).unwrap();
            stderr.read_exact(&mut err_prefix).unwrap();
            assert_eq!(&out_prefix, b"out\0\xff");
            assert_eq!(&err_prefix, b"err\xfe");
            assert!(!wait.is_finished(), "output waited for the process to exit");
            // Only the consumer can release the child after observing both
            // prefixes, so this is not a timing assumption about fast writes.
            release.write_all(b"continue\n").unwrap();
            let mut out_tail = Vec::new();
            let mut err_tail = Vec::new();
            stdout.read_to_end(&mut out_tail).unwrap();
            stderr.read_to_end(&mut err_tail).unwrap();
            assert_eq!(out_tail, b"tail");
            assert_eq!(err_tail, b"end");
            wait.join().unwrap().unwrap()
        });
        assert_eq!(outcome.status.code(), Some(7));
        assert_eq!(outcome.residual_group_members, 0);
        assert_eq!(outcome.stdout.total_bytes(), 0);
        assert_eq!(outcome.stderr.total_bytes(), 0);
        assert!(!spill.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_stream_backpressure_does_not_block_deadline_or_group_cleanup() {
        use std::io::Read;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let (mut consumer, output) = UnixStream::pair().unwrap();
        consumer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let group = ManagedProcessGroup::spawn_with(
            &spec(
                "sh",
                "trap '' TERM; sleep 30 & printf ready; while :; do printf '%01000d' 0; done",
            ),
            |cmd| {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::from(OwnedFd::from(output)))
                    .stderr(Stdio::null());
            },
        )
        .unwrap();
        let pgid = group.pgid();
        let mut prefix = [0; 5];
        consumer.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"ready");
        // Retain the open reader without consuming the unbounded child output.
        // There is no forwarding/drain thread that can get stuck writing here.
        let started = Instant::now();
        let mut expired = false;
        let output = group
            .wait_with_bounded_drain_budget(
                &crate::stream_drain::DrainLimits {
                    resident_bound: 0,
                    spill_dir: std::path::PathBuf::new(),
                },
                0,
                || {
                    expired |= started.elapsed() >= Duration::from_millis(100);
                    expired
                },
            )
            .unwrap();
        assert!(expired);
        assert!(!output.status.success());
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(output.residual_group_members, 0);
        assert_eq!(output.stdout.total_bytes(), 0);
        assert_eq!(output.stderr.total_bytes(), 0);
        assert!(members_from_proc(pgid).expect("complete census").is_empty());
    }
}
