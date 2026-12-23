//! SSH client utilities for remote command execution.
//!
//! Provides connection management, command execution, and pooling support
//! for the remote compilation pipeline.
//!
//! This module is only available on Unix platforms (requires openssh crate).

use crate::types::{WorkerConfig, WorkerId, declared_os};
use anyhow::{Context, Result};
use openssh::{Session, Stdio};
use std::collections::HashMap;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::{Mutex, RwLock, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

mod master_guardian;
mod orphan_recovery;
pub use master_guardian::run_ssh_master_guardian_if_requested;
use master_guardian::{SshChild, SshControlDir};
pub use orphan_recovery::start_ssh_orphan_recovery;

// Re-export platform-independent utilities for backwards compatibility
pub use crate::ssh_utils::{
    CommandResult, EnvPrefix, build_env_prefix, is_retryable_transport_error,
    is_retryable_transport_error_text, is_valid_env_key, shell_escape_value,
};

/// Default SSH connection timeout.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default command execution timeout.
const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum size for command output (stdout/stderr) to prevent OOM (10MB).
const MAX_OUTPUT_SIZE: u64 = 10 * 1024 * 1024;

/// Leave room for SSH's shell quoting below both per-argument and total argv
/// limits. Recovery and cache-maintenance programs can exceed those limits;
/// their source must travel over stdin, not just move into a remote `sh -c`.
const MAX_INLINE_SHELL_COMMAND: usize = 16 * 1024;

const HEALTH_CHECK_COMMAND: &str = "echo ok";

/// Bound on the pool's reuse liveness probe (`echo ok` over an existing
/// master). A live master answers in milliseconds; a hung one must not hold a
/// caller for the client's multi-minute command timeout.
const POOL_LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Reaping a killed local SSH process must not wedge disconnect/reload either.
const SSH_CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);
const SSH_READY_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Clone, Copy)]
struct PoolWorkerPolicy {
    enabled: bool,
    generation: u64,
}

struct PoolWorkerControl {
    policy: watch::Sender<PoolWorkerPolicy>,
    shutdown: watch::Receiver<bool>,
    // Serialize disable/enable while removing the old entry, without holding
    // the pool-wide map lock across a per-worker transition.
    transition: Mutex<()>,
    // One dispatch can open several simultaneous source/rsync/build channels.
    // Bound dispatch fanout separately from ordinary pool command activity.
    external_dispatch: Arc<tokio::sync::Semaphore>,
}

impl PoolWorkerControl {
    fn new(shutdown: watch::Receiver<bool>) -> Self {
        let (policy, _) = watch::channel(PoolWorkerPolicy {
            enabled: true,
            generation: 0,
        });
        Self {
            policy,
            shutdown,
            transition: Mutex::new(()),
            external_dispatch: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    fn admission(&self) -> PoolWorkerAdmission {
        let policy = self.policy.subscribe();
        let generation = policy.borrow().generation;
        PoolWorkerAdmission {
            policy,
            generation,
            shutdown: self.shutdown.clone(),
        }
    }

    fn revoke_borrows(&self) {
        // Closing a transport does not change the administrative enablement
        // policy. Old handles must nevertheless stay revoked when the pool is
        // reused, including handles detached by an endpoint replacement.
        self.policy
            .send_modify(|policy| policy.generation = policy.generation.wrapping_add(1));
    }
}

/// A borrow belongs to one administrative generation. A disable followed
/// immediately by enable must still revoke old queued/in-flight borrowers.
#[derive(Clone)]
struct PoolWorkerAdmission {
    policy: watch::Receiver<PoolWorkerPolicy>,
    generation: u64,
    shutdown: watch::Receiver<bool>,
}

impl PoolWorkerAdmission {
    fn is_current(&self) -> bool {
        let current = self.policy.borrow();
        !*self.shutdown.borrow() && current.enabled && current.generation == self.generation
    }

    async fn revoked(mut self) {
        loop {
            if !self.is_current() {
                return;
            }
            tokio::select! {
                result = self.policy.changed() => if result.is_err() { return; },
                result = self.shutdown.changed() => if result.is_err() { return; },
            }
        }
    }
}

async fn pool_admission_revoked(admission: Option<PoolWorkerAdmission>) {
    match admission {
        Some(admission) => admission.revoked().await,
        None => std::future::pending().await,
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct SshConnectError(#[from] anyhow::Error);

/// Whether this failure occurred while establishing a connection, before a
/// command could run. In particular, an authentication/VPN timeout must not
/// be misclassified as an established worker failing to execute a command.
pub fn is_connection_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<SshConnectError>())
}

#[derive(Clone)]
struct SshProcessState {
    active_commands: usize,
    idle_since: Instant,
    draining: bool,
    stopping: bool,
    outcome: Option<std::result::Result<ExitStatus, String>>,
    diagnostic: String,
}

/// Run one command and wait for its entire descendant tree on Linux.
///
/// Call only from a dedicated, single-threaded helper before starting a runtime
/// or any other children: subreaper ownership and the all-child wait are process
/// wide. The inherited process group is preserved, so an outer job supervisor
/// continues to contain the command. The original command's exit status is
/// returned only after the kernel reports that no adopted children remain.
/// The caller must enforce the helper's deadline; an interrupted helper cannot
/// attest that its descendants have stopped.
///
/// # Errors
/// Returns an error if subreaper setup, spawn, or any child wait fails.
#[cfg(target_os = "linux")]
pub fn run_subreaped_command(command: &mut std::process::Command) -> std::io::Result<ExitStatus> {
    use rustix::process::{Pid, WaitOptions, set_child_subreaper, wait};

    // PR_SET_CHILD_SUBREAPER takes a boolean; rustix represents its nonzero
    // value with Pid. No process is signalled or selected by this argument.
    set_child_subreaper(Some(Pid::INIT))?;
    let status = command.spawn()?.wait()?;
    loop {
        // wait(), not waitpid(None): the latter waits only for children in
        // our process group and would omit descendants that changed groups.
        match wait(WaitOptions::empty()) {
            Ok(Some(_)) | Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::CHILD) => return Ok(status),
            Err(error) => return Err(error.into()),
            Ok(None) => {
                return Err(std::io::Error::other(
                    "blocking descendant wait returned without a child status",
                ));
            }
        }
    }
}

/// Replace a dedicated Linux child with a command bound to its supervisor.
///
/// Arm the parent-death signal before checking the expected parent, closing the
/// spawn/setup race. Exec preserves the PID and inherited process group; do not
/// fork after arming, since fork clears this setting. The parent must be the
/// dedicated single-threaded supervisor, not a transient runtime thread.
/// Linux may clear this setting on privileged exec/credential changes, and a
/// program may explicitly reset it; this is not arbitrary-tool containment.
///
/// # Errors
/// Returns an error on setup, changed parent, or failed exec. A successful exec
/// replaces the calling process and never returns.
#[cfg(target_os = "linux")]
pub fn exec_parent_bound_command(
    command: &mut std::process::Command,
    expected_parent: u32,
) -> std::io::Result<()> {
    use rustix::process::{Pid, Signal, getppid, set_parent_process_death_signal};
    use std::os::unix::process::CommandExt;

    let expected_parent = i32::try_from(expected_parent)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid installer supervisor PID",
            )
        })?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid() != Some(expected_parent) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "installer supervisor is no longer the parent",
        ));
    }
    Err(command.exec())
}

/// A local process and its descendants share one owned process group. This
/// covers SSH proxy commands and rsync's SSH child as well as the direct child.
/// Keep the child unreaped until its output has drained: its PID then pins the
/// group identity throughout cancellation. After wait(), id() is None, so Drop
/// cannot signal a group whose PID has since been reused.
pub struct OwnedProcessGroup {
    // Read/write the pipes directly, but reap only through Self::wait so an
    // unexpected leader exit cannot orphan a proxy before group cleanup.
    pub(crate) child: tokio::process::Child,
    // Install and retain the caught disposition before spawning. An inherited
    // SIG_IGN/SA_NOCLDWAIT would otherwise auto-reap the leader and invalidate
    // the unreaped PID that pins our authority to signal its process group.
    child_exits: Option<tokio::signal::unix::Signal>,
}

impl OwnedProcessGroup {
    /// Spawn a foreground child in its own process group, owned until reaped.
    ///
    /// # Errors
    /// Returns an error if child-signal registration or process spawning fails.
    pub fn spawn(command: &mut tokio::process::Command) -> std::io::Result<Self> {
        // Tokio's pidfd child backend does not install a SIGCHLD handler, and
        // its fallback registers only after spawn. Neither protects a fast
        // child from an inherited auto-reaping disposition. Fail before spawn
        // if we cannot establish the explicit-wait ownership invariant.
        let child_exits = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
        let child = command.process_group(0).kill_on_drop(true).spawn()?;
        Ok(Self {
            child,
            child_exits: Some(child_exits),
        })
    }

    /// Take the child's input pipe without exposing its reaping operations.
    pub fn take_stdin(&mut self) -> Option<tokio::process::ChildStdin> {
        self.child.stdin.take()
    }

    /// Take the child's output pipe without exposing its reaping operations.
    pub fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Take the child's error pipe without exposing its reaping operations.
    pub fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
        self.child.stderr.take()
    }

    fn unreaped_pid(&self) -> Option<rustix::process::Pid> {
        self.child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(rustix::process::Pid::from_raw)
            .filter(|pid| !pid.is_init())
    }

    fn signal_group(&self) {
        if let Some(group) = self.unreaped_pid() {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    }

    /// Signal the owned process group and child without waiting for exit.
    ///
    /// # Errors
    /// Returns an error if signalling the direct child fails.
    pub fn start_kill(&mut self) -> std::io::Result<()> {
        self.signal_group();
        self.child.start_kill()
    }

    /// Reap the child after stopping any remaining descendants in its group.
    ///
    /// # Errors
    /// Returns an error if inspecting or waiting for the child fails.
    pub async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        // Inspect exit without reaping, then stop remaining group members
        // while the leader's unreaped PID still prevents reuse. SIGCHLD is
        // only a readiness hint: the receiver was registered before spawn,
        // and we recheck after unrelated/coalesced child signals. A
        // caller can also inherit a blocked signal mask, so periodically
        // inspect the kernel state even when no notification reaches Tokio.
        // rustix exposes waitid on Linux/macOS and the other Unix targets
        // except those below; their existing cancellation ownership remains.
        #[cfg(not(any(
            target_os = "cygwin",
            target_os = "horizon",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "wasi"
        )))]
        if let Some(pid) = self.unreaped_pid() {
            use rustix::process::{WaitId, WaitIdOptions, waitid};
            const EXIT_RECHECK_INTERVAL: Duration = Duration::from_millis(100);
            loop {
                match waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                ) {
                    Ok(Some(_)) => {
                        self.signal_group();
                        break;
                    }
                    Ok(None) => {
                        tokio::select! {
                            notification = async {
                                match self.child_exits.as_mut() {
                                    Some(exits) => exits.recv().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                if notification.is_none() {
                                    // Disable a closed receiver so it cannot
                                    // spin and starve the periodic inspection.
                                    self.child_exits = None;
                                }
                            }
                            () = tokio::time::sleep(EXIT_RECHECK_INTERVAL) => {}
                        }
                    }
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        self.child.wait().await
    }
}

impl Drop for OwnedProcessGroup {
    fn drop(&mut self) {
        self.signal_group();
        // Child's kill_on_drop also covers direct-child cleanup if the group
        // signal raced normal exit. Tokio retains responsibility for reaping.
    }
}

/// Capture a finite control response within one deadline and fixed stream bounds.
///
/// Upload and both output streams are polled together, so a peer can emit
/// diagnostics before consuming its input without filling a pipe and deadlocking.
/// Each stream must reach EOF within its limit; a truncated receipt is never
/// returned as successful output. The local child and its process group remain
/// owned until both pipes drain and the child is reaped. A pipe-holding descendant
/// therefore expires the operation even if its leader already exited.
/// A peer which closes its input early can still return a complete refusal:
/// BrokenPipe preserves that non-success status and its bounded diagnostics.
/// An incomplete upload can never authorize a successful response.
///
/// SSH callers must configure a foreground transport before calling this helper.
/// Local transport cleanup does not establish that a remote workload has stopped.
///
/// # Errors
/// Returns an error on an invalid limit, allocation/spawn/I/O failure, stream
/// overflow, or deadline expiry. Any started transport group is stopped on error
/// or if the caller drops this future.
pub async fn capture_control_output(
    command: &mut tokio::process::Command,
    input: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
    deadline: Instant,
) -> std::io::Result<std::process::Output> {
    capture_control_output_with_ownership(
        command,
        input,
        stdout_limit,
        stderr_limit,
        deadline,
        ControlCaptureOwnership::ProcessGroup,
    )
    .await
}

/// Capture a dedicated local supervisor without leaving the caller's process group.
///
/// The byte limits, concurrent pipe handling and deadline match
/// [`capture_control_output`]. Keeping the inherited group lets an enclosing
/// workload owner stop the supervisor and its ordinary descendants together.
/// The supervisor must separately prove descendant completion before publishing
/// its response; EOF and the supervisor's exit alone do not prove that children
/// with closed pipes have stopped.
///
/// On timeout, overflow, error or future cancellation, only the owned direct
/// child is killed. Never signal the inherited group: it contains the caller.
/// Callers must retain an interrupted-operation fence and must not claim that
/// cancellation stopped descendants which escaped their enclosing owner. A
/// dedicated supervisor may bind its foreground child to its own lifetime.
///
/// # Errors
/// Returns the same capture errors as [`capture_control_output`]. An interrupted
/// capture cannot authorize successful or complete supervised work.
pub async fn capture_supervised_output_inherited_group(
    command: &mut tokio::process::Command,
    input: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
    deadline: Instant,
) -> std::io::Result<std::process::Output> {
    capture_control_output_with_ownership(
        command,
        input,
        stdout_limit,
        stderr_limit,
        deadline,
        ControlCaptureOwnership::InheritedGroup,
    )
    .await
}

#[derive(Clone, Copy)]
enum ControlCaptureOwnership {
    ProcessGroup,
    InheritedGroup,
}

enum CapturedControlProcess {
    ProcessGroup(OwnedProcessGroup),
    InheritedGroup {
        child: tokio::process::Child,
        _child_exits: tokio::signal::unix::Signal,
    },
}

impl CapturedControlProcess {
    fn spawn(
        command: &mut tokio::process::Command,
        ownership: ControlCaptureOwnership,
    ) -> std::io::Result<Self> {
        match ownership {
            ControlCaptureOwnership::ProcessGroup => {
                OwnedProcessGroup::spawn(command).map(Self::ProcessGroup)
            }
            ControlCaptureOwnership::InheritedGroup => {
                // This branch bypasses OwnedProcessGroup but still requires
                // explicit reaping: install before spawn, not after pipe EOF.
                let child_exits =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
                let child = command
                    // Explicitly replace any earlier command-builder group setting.
                    // No cleanup path may signal this shared group.
                    .process_group(rustix::process::getpgrp().as_raw_nonzero().get())
                    .kill_on_drop(true)
                    .spawn()?;
                Ok(Self::InheritedGroup {
                    child,
                    _child_exits: child_exits,
                })
            }
        }
    }

    fn child(&mut self) -> &mut tokio::process::Child {
        match self {
            Self::ProcessGroup(process) => &mut process.child,
            Self::InheritedGroup { child, .. } => child,
        }
    }

    async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match self {
            Self::ProcessGroup(process) => process.wait().await,
            Self::InheritedGroup { child, .. } => loop {
                // Do not rely solely on SIGCHLD notification: the caller may
                // inherit a blocked mask. Pipes already reached natural EOF,
                // so reaping this exact child cannot hide a partial response.
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            },
        }
    }
}

async fn capture_control_output_with_ownership(
    command: &mut tokio::process::Command,
    input: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
    deadline: Instant,
    ownership: ControlCaptureOwnership,
) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let expired = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "control command deadline exceeded",
        )
    };
    if Instant::now() >= deadline {
        return Err(expired());
    }
    // Allocate before spawning: an invalid/unallocatable limit must not launch
    // a command. Fixed buffers bound capacity as well as retained output bytes.
    let stdout_buffer = control_output_buffer(stdout_limit)?;
    let stderr_buffer = control_output_buffer(stderr_limit)?;
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let capture = async {
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let mut process = CapturedControlProcess::spawn(command, ownership)?;
        let stdin = process.child().stdin.take();
        let stdout = process
            .child()
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("control command stdout pipe missing"))?;
        let stderr = process
            .child()
            .stderr
            .take()
            .ok_or_else(|| std::io::Error::other("control command stderr pipe missing"))?;
        let upload = async {
            if let Some(input) = input {
                let mut stdin = stdin
                    .ok_or_else(|| std::io::Error::other("control command stdin pipe missing"))?;
                let written = stdin.write_all(input).await;
                // Close stdin after the finite program, allowing the peer to
                // finish parsing it while output collection continues. Close
                // it on refusal too; only BrokenPipe is deferred until status.
                drop(stdin);
                return match written {
                    Ok(()) => Ok(None),
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(Some(error)),
                    Err(error) => Err(error),
                };
            }
            Ok::<_, std::io::Error>(None)
        };
        let (upload_error, stdout, stderr) = tokio::try_join!(
            upload,
            read_control_stream(stdout, "stdout", stdout_buffer),
            read_control_stream(stderr, "stderr", stderr_buffer),
        )?;
        // Natural EOF must precede wait(): transport ownership stops residual
        // group members there. Locally forcing EOF must never turn partial
        // evidence into success; supervised callers verify their own receipt.
        let status = process.wait().await?;
        if status.success()
            && let Some(error) = upload_error
        {
            return Err(error);
        }
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    };
    let output = tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => return Err(expired()),
        output = capture => output?,
    };
    // A ready response polled at the boundary is still expired evidence.
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(output)
}

fn control_output_buffer(limit: usize) -> std::io::Result<Vec<u8>> {
    let length = limit.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid control output limit",
        )
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))?;
    bytes.resize(length, 0);
    Ok(bytes)
}

async fn read_control_stream(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    stream: &str,
    mut bytes: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let limit = bytes.len() - 1;
    let mut length = 0;
    while length <= limit {
        let read = reader.read(&mut bytes[length..]).await?;
        if read == 0 {
            bytes.truncate(length);
            return Ok(bytes);
        }
        length += read;
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("control command {stream} exceeds {limit}-byte limit"),
    ))
}

/// Retain a bounded diagnostic preview while draining the real stream to EOF.
/// The caller owns the execution deadline. Reaching the preview limit must not
/// close a command's pipe early or turn a partial response into complete output.
async fn read_command_output(
    reader: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<String> {
    const MARKER: &str = "\n...[output truncated]...\n";
    let prefix_limit = u64::try_from(limit)
        .ok()
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid SSH output limit")
        })?;
    // One extra byte distinguishes a complete, exactly-full response from an
    // actual overflow. No later output is retained in memory.
    let mut prefix = reader.take(prefix_limit);
    let mut output = Vec::new();
    prefix.read_to_end(&mut output).await?;
    let truncated = output.len() > limit;
    let mut remainder = prefix.into_inner();
    let mut sink = tokio::io::sink();
    tokio::io::copy(&mut remainder, &mut sink).await?;
    output.truncate(limit);
    if let Err(error) = std::str::from_utf8(&output) {
        // A byte limit may cut a valid multibyte character. Only that trailing
        // incomplete character may be discarded, and only on real overflow.
        if !truncated || error.error_len().is_some() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error));
        }
        output.truncate(error.valid_up_to());
    }
    if truncated {
        let marker = &MARKER.as_bytes()[..MARKER.len().min(limit)];
        let available = &output[..output.len().min(limit - marker.len())];
        // The marker supplies a newline, so never append it to a cut control
        // receipt. As with streaming OutputPreview, retain only whole lines.
        let boundary = memchr::memrchr(b'\n', available).map_or(0, |index| index + 1);
        output.truncate(boundary);
        output.extend_from_slice(marker);
    }
    String::from_utf8(output)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// A bounded UTF-8 line reader whose pending bytes survive a cancelled read.
/// Keeping that state here allows both pipes to participate directly in a
/// select without detached reader tasks or an unbounded queue of large lines.
pub struct BoundedLines<R> {
    reader: BufReader<R>,
    pending: Vec<u8>,
    limit: usize,
    eof: bool,
}

impl<R: tokio::io::AsyncRead + Unpin> BoundedLines<R> {
    /// Limit includes the newline when one is present. An unterminated final
    /// line is returned only after actual EOF, as with read_line().
    pub fn new(reader: R, limit: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            pending: Vec::new(),
            limit,
            eof: false,
        }
    }

    /// Read one complete line without discarding progress if this future is
    /// cancelled. No partial line is published on overflow or a read failure.
    ///
    /// # Errors
    /// Returns the underlying I/O error, or InvalidData for an oversized line
    /// or invalid UTF-8. Callers must treat either as incomplete capture.
    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        if self.eof {
            return Ok(None);
        }
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                self.eof = true;
                return self.take_line();
            }
            let newline = memchr::memchr(b'\n', available);
            let count = newline.map_or(available.len(), |index| index + 1);
            if count > self.limit.saturating_sub(self.pending.len()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("SSH output line exceeds {}-byte limit", self.limit),
                ));
            }
            self.pending.extend_from_slice(&available[..count]);
            self.reader.consume(count);
            if newline.is_some() {
                return self.take_line();
            }
        }
    }

    fn take_line(&mut self) -> std::io::Result<Option<String>> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        String::from_utf8(std::mem::take(&mut self.pending))
            .map(Some)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SSH output line is not valid UTF-8",
                )
            })
    }
}

/// Retain a finite diagnostic preview without limiting streamed callbacks.
/// The truncation marker is part of the byte budget. Truncation drops whole
/// lines, so it cannot turn a retained prefix into a complete control receipt.
pub struct OutputPreview {
    text: String,
    limit: usize,
    truncated: bool,
}

impl OutputPreview {
    pub fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            limit,
            truncated: false,
        }
    }

    pub fn push(&mut self, line: &str) {
        if self.truncated {
            return;
        }
        if line.len() <= self.limit.saturating_sub(self.text.len()) {
            self.text.push_str(line);
            return;
        }
        self.truncated = true;
        const MARKER: &str = "\n...[output truncated]...\n";
        let marker = &MARKER[..MARKER.len().min(self.limit)];
        let content_limit = self.limit - marker.len();
        // Never append a prefix of the overflowing line. Reserving marker
        // space can also cut an earlier line: drop that whole line, including
        // any unterminated tail, before the marker supplies another newline.
        let available = &self.text.as_bytes()[..self.text.len().min(content_limit)];
        let boundary = memchr::memrchr(b'\n', available).map_or(0, |index| index + 1);
        self.text.truncate(boundary);
        self.text.push_str(marker);
    }

    pub fn into_string(self) -> String {
        self.text
    }
}

/// Owns a foreground SSH process from spawn through wait/reap. Dropping a
/// connect future or the last session owner requests termination; the supervisor
/// retains the child and socket directory until it has reaped the child.
struct OwnedSshProcess {
    state: watch::Sender<SshProcessState>,
    supervisor: tokio::task::JoinHandle<()>,
}

impl OwnedSshProcess {
    fn spawn(
        command: &mut tokio::process::Command,
        control_dir: Option<Arc<SshControlDir>>,
        idle_timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::spawn_with_admission(command, control_dir, idle_timeout, None)
    }

    fn spawn_with_admission(
        command: &mut tokio::process::Command,
        control_dir: Option<Arc<SshControlDir>>,
        idle_timeout: Option<Duration>,
        admission: Option<PoolWorkerAdmission>,
    ) -> Result<Self> {
        anyhow::ensure!(
            admission
                .as_ref()
                .is_none_or(PoolWorkerAdmission::is_current),
            "SSH worker pool admission was revoked"
        );
        let mut child = SshChild::spawn(command, control_dir.as_ref())?;
        let (state, mut changes) = watch::channel(SshProcessState {
            active_commands: 0,
            idle_since: Instant::now(),
            draining: false,
            stopping: false,
            outcome: None,
            diagnostic: String::new(),
        });
        let updates = state.clone();
        let supervisor = tokio::spawn(async move {
            // In particular, do not unlink a control socket while its master
            // is still alive following cancellation of the caller.
            let _control_dir = control_dir;
            let revoked = pool_admission_revoked(admission);
            tokio::pin!(revoked);
            let outcome = loop {
                let current = changes.borrow_and_update().clone();
                if current.stopping {
                    if let Err(error) = child.start_kill() {
                        debug!("Failed to signal owned SSH child: {error}");
                    }
                    break child.wait().await;
                }
                let idle_deadline = idle_timeout
                    .filter(|_| current.active_commands == 0)
                    .and_then(|idle| current.idle_since.checked_add(idle));
                tokio::select! {
                    () = &mut revoked => {
                        updates.send_modify(|state| state.stopping = true);
                    },
                    outcome = child.wait() => break outcome,
                    _ = changes.changed() => {},
                    _ = async {
                        if let Some(deadline) = idle_deadline {
                            tokio::time::sleep_until(deadline).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        // Serialize expiry with command admission: a command
                        // starting as the timer fires either owns a use guard
                        // or observes a closing session before it is spawned.
                        updates.send_if_modified(|state| {
                            if !state.stopping && state.active_commands == 0
                                && idle_timeout.is_some_and(|idle| {
                                    state.idle_since.elapsed() >= idle
                                })
                            {
                                state.stopping = true;
                                true
                            } else {
                                false
                            }
                        });
                    }
                }
            };
            updates.send_modify(|state| {
                state.stopping = true;
                state.diagnostic = child.diagnostic().to_owned();
                state.outcome = Some(outcome.map_err(|error| error.to_string()));
            });
        });
        Ok(Self { state, supervisor })
    }

    fn is_running(&self) -> bool {
        let state = self.state.borrow();
        !state.draining
            && !state.stopping
            && state.outcome.is_none()
            && !self.supervisor.is_finished()
    }

    fn begin_use(&self) -> Result<SshProcessUse> {
        let mut admitted = false;
        self.state.send_if_modified(|state| {
            if !state.draining
                && !state.stopping
                && state.outcome.is_none()
                && let Some(active) = state.active_commands.checked_add(1)
            {
                state.active_commands = active;
                admitted = true;
            }
            admitted
        });
        anyhow::ensure!(admitted, "SSH connection is closing or disconnected");
        Ok(SshProcessUse {
            state: self.state.clone(),
            completed: false,
        })
    }

    fn request_stop(&self) {
        self.state.send_modify(|state| state.stopping = true);
    }

    async fn wait_outcome_until(
        &self,
        deadline: Instant,
    ) -> Result<std::result::Result<ExitStatus, String>> {
        let mut changes = self.state.subscribe();
        loop {
            if let Some(outcome) = changes.borrow_and_update().outcome.clone() {
                return Ok(outcome);
            }
            tokio::time::timeout_at(deadline, changes.changed())
                .await
                .context(
                    "SSH connection timed out during authentication or control socket readiness",
                )?
                .context("SSH child supervisor stopped unexpectedly")?;
        }
    }

    async fn wait_until(&self, deadline: Instant) -> Result<ExitStatus> {
        self.wait_outcome_until(deadline)
            .await?
            .map_err(anyhow::Error::msg)
    }

    async fn stop_before(&self, deadline: Instant) -> Result<()> {
        self.request_stop();
        // The supervisor publishes outcome only after wait/reap. Waiting on
        // that shared observation permits external users to retain the exact
        // process owner while the pool replaces its cached session.
        // Stopping proves reap, not successful SSH execution or socket
        // cleanup. The stored outcome remains available to wait_until.
        let _outcome = self
            .wait_outcome_until(deadline)
            .await
            .context("Failed to reap owned SSH child")?;
        Ok(())
    }
}

impl Drop for OwnedSshProcess {
    fn drop(&mut self) {
        // Do not abort the supervisor: it must wait/reap after signalling the
        // child, even when our caller was itself cancelled at its deadline.
        self.request_stop();
    }
}

struct SshProcessUse {
    state: watch::Sender<SshProcessState>,
    completed: bool,
}

impl SshProcessUse {
    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for SshProcessUse {
    fn drop(&mut self) {
        self.state.send_modify(|state| {
            // A cancelled/failed command may leave remote work attached to
            // the mux. Retire the transport after its already-running users
            // finish, without disconnecting those unrelated commands.
            state.draining |= !self.completed;
            state.active_commands = state.active_commands.saturating_sub(1);
            if state.active_commands == 0 {
                state.idle_since = Instant::now();
                state.stopping |= state.draining;
            }
        });
    }
}

struct OwnedSshSession {
    // Session::resume does not run openssh's unbounded synchronous `ssh -O
    // exit` in Drop. Our foreground process supervisor performs that cleanup.
    session: Session,
    process: OwnedSshProcess,
    _control_dir: Arc<SshControlDir>,
    can_disable_background: bool,
}

/// Keep one authenticated SSH master active while external SSH or rsync
/// subprocesses use its control socket.
///
/// The handle pins the exact foreground master even when the pool replaces
/// its cached client session. It neither starts subprocesses nor retries
/// commands. Call [`Self::complete`] only after every channel has completed
/// and been reaped; abandoning the handle retires the master after its other
/// active users finish, just like a cancelled command.
#[must_use = "hold the transport until its external subprocesses finish"]
pub struct OwnedSshTransport {
    socket: PathBuf,
    can_disable_background: bool,
    activity: SshProcessUse,
    _session: Arc<OwnedSshSession>,
    pool_admission: Option<PoolWorkerAdmission>,
    _exclusive_dispatch: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl OwnedSshTransport {
    /// Observe actual transport loss or administrative revocation. A sibling
    /// abandoned use drains the master for new admissions but does not cancel
    /// this already-admitted user's remaining channels or cleanup.
    pub async fn closed(&self) {
        let mut changes = self.activity.state.subscribe();
        let revoked = pool_admission_revoked(self.pool_admission.clone());
        tokio::pin!(revoked);
        loop {
            let current = changes.borrow_and_update().clone();
            if current.stopping
                || current.outcome.is_some()
                || self._session.process.supervisor.is_finished()
            {
                return;
            }
            tokio::select! {
                () = &mut revoked => return,
                changed = changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Arguments for attaching to this exact ready master, without opening a
    /// replacement network connection if the master disappears.
    ///
    /// Append these before every other SSH option and before the destination.
    /// OpenSSH accepts the first ProxyCommand/ProxyJump setting it encounters;
    /// the failed proxy must therefore precede caller and configuration values.
    /// The caller must separately check that its worker matches the client
    /// which issued this handle: a control socket selects the endpoint.
    ///
    /// # Errors
    /// Returns an error after transport draining, disconnection, or pool
    /// revocation. Previously returned arguments still refuse direct dialing.
    pub fn arguments(&self) -> Result<Vec<OsString>> {
        anyhow::ensure!(
            self.pool_admission
                .as_ref()
                .is_none_or(PoolWorkerAdmission::is_current),
            "SSH worker pool admission was revoked"
        );
        let state = self.activity.state.borrow();
        anyhow::ensure!(
            !state.draining && !state.stopping && state.outcome.is_none(),
            "SSH connection is closing or disconnected"
        );
        // `-S` names the existing private socket. Unlike a discard port or a
        // dummy hostname, a failed ProxyCommand also prevents a fallback dial
        // when callers append the real worker destination and port.
        let mut arguments = vec![OsString::from("-S"), self.socket.as_os_str().to_owned()];
        for option in [
            "ControlMaster=no",
            "ControlPersist=no",
            "ProxyCommand=false",
            "ConnectionAttempts=1",
            "BatchMode=yes",
        ] {
            arguments.push(OsString::from("-o"));
            arguments.push(OsString::from(option));
        }
        if self.can_disable_background {
            arguments.push(OsString::from("-o"));
            arguments.push(OsString::from("ForkAfterAuthentication=no"));
        }
        arguments.push(OsString::from("-T"));
        Ok(arguments)
    }

    /// Arguments that use this master while it accepts sessions, and dial the
    /// worker directly when it does not. They are for commands that would
    /// otherwise each open a connection of their own. As with
    /// [`Self::arguments`], put them before every other SSH option.
    #[must_use]
    pub fn optional_arguments(&self) -> Vec<OsString> {
        vec![
            OsString::from("-S"),
            self.socket.as_os_str().to_owned(),
            OsString::from("-o"),
            OsString::from("ControlMaster=no"),
        ]
    }

    /// Configure an otherwise empty SSH command to use this transport.
    ///
    /// # Errors
    /// Returns an error if arguments were already appended, or the transport
    /// is no longer active. The command is unchanged on either error.
    pub fn configure(&self, command: &mut std::process::Command) -> Result<()> {
        anyhow::ensure!(
            command.get_args().len() == 0,
            "SSH transport must be configured before other arguments"
        );
        command.args(self.arguments()?);
        Ok(())
    }

    /// Shell-quoted attachment arguments for rsync's SSH command string.
    ///
    /// # Errors
    /// Returns an error for an inactive transport or arguments which cannot
    /// be represented safely in the existing UTF-8 shell transport.
    pub fn shell_args(&self) -> Result<String> {
        self.arguments()?
            .iter()
            .map(|argument| {
                let value = argument
                    .to_str()
                    .context("SSH transport argument is not UTF-8")?;
                shell_escape_value(value).context("SSH transport argument is not shell-safe")
            })
            .collect::<Result<Vec<_>>>()
            .map(|arguments| arguments.join(" "))
    }

    /// Release the dispatch's active-use guard after all its channels finish.
    /// An ordinary nonzero remote exit is complete; an unconfirmed transport
    /// failure must instead drop this handle without calling this method.
    pub fn complete(self) {
        self.activity.complete();
    }
}

fn is_expected_health_check_output(stdout: &str) -> bool {
    stdout
        .trim()
        .lines()
        .last()
        .is_some_and(is_health_check_sentinel)
}

fn is_health_check_sentinel(line: &str) -> bool {
    matches!(line.trim(), "ok")
}

/// SSH connection options.
#[derive(Debug, Clone)]
pub struct SshOptions {
    /// Wall-clock deadline for connection setup, including authentication and
    /// ControlMaster readiness. Each call makes one connection attempt.
    pub connect_timeout: Duration,
    /// Command execution timeout.
    pub command_timeout: Duration,
    /// Server keepalive interval (`ssh -o ServerAliveInterval`).
    ///
    /// For a foreground connection, `None` and zero defer to OpenSSH.
    /// Explicit zero also defers to OpenSSH on the Windows fallback.
    pub server_alive_interval: Option<Duration>,
    /// How long the SSH ControlMaster should remain alive while idle.
    ///
    /// Only applies when `control_master` is true (connection reuse). `Some(n)`
    /// with n > 0 keeps the master warm for n idle seconds. Active commands
    /// prevent expiry. `Some(0s)`/`None`, or a non-mux per-call session, keeps
    /// the master only for this client's lifetime. RCH owns this idle timer:
    /// OpenSSH's `ControlPersist` forks an unowned process even without `-f`,
    /// so the SSH child always uses `ControlPersist=no`.
    pub control_persist_idle: Option<Duration>,
    /// SSH control master mode for connection reuse.
    pub control_master: bool,
    /// Known hosts policy.
    pub known_hosts: KnownHostsPolicy,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
            server_alive_interval: None,
            control_persist_idle: None,
            // Default to a plain SSH session. ControlMaster is an optimization
            // and stale local control sockets can poison otherwise healthy
            // connections. Callers that explicitly want mux reuse can opt in.
            control_master: false,
            known_hosts: KnownHostsPolicy::Add,
        }
    }
}

/// Known hosts policy for SSH connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHostsPolicy {
    /// Strictly verify known hosts (recommended for production).
    Strict,
    /// Add unknown hosts automatically (for development).
    Add,
    /// Accept all hosts without verification (INSECURE - testing only).
    AcceptAll,
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use crate::test_guard;

    #[test]
    fn test_retryable_transport_error_text() {
        let _guard = test_guard!();
        assert!(is_retryable_transport_error_text(
            "ssh: connect to host 1.2.3.4 port 22: Connection timed out"
        ));
        assert!(is_retryable_transport_error_text(
            "kex_exchange_identification: Connection reset by peer"
        ));
        assert!(is_retryable_transport_error_text("Broken pipe"));
        assert!(is_retryable_transport_error_text("Network is unreachable"));
    }

    #[test]
    fn test_non_retryable_transport_error_text() {
        let _guard = test_guard!();
        assert!(!is_retryable_transport_error_text(
            "Permission denied (publickey)."
        ));
        assert!(!is_retryable_transport_error_text(
            "Host key verification failed."
        ));
        assert!(!is_retryable_transport_error_text(
            "Could not resolve hostname worker.example.com: Name or service not known"
        ));
        assert!(!is_retryable_transport_error_text(
            "Identity file /nope/id_rsa not accessible: No such file or directory"
        ));
    }
}

/// SSH client for a single worker connection.
pub struct SshClient {
    /// Worker configuration.
    config: WorkerConfig,
    /// SSH options.
    options: SshOptions,
    /// Active SSH session (if connected).
    session: Option<Arc<OwnedSshSession>>,
    /// Pool-owned administrative admission. Standalone clients have no pool
    /// policy; callers of those clients remain responsible for admission.
    pool_admission: Option<PoolWorkerAdmission>,
}

impl SshClient {
    /// Create a new SSH client for a worker.
    pub fn new(config: WorkerConfig, options: SshOptions) -> Self {
        Self {
            config,
            options,
            session: None,
            pool_admission: None,
        }
    }

    /// Get the worker ID.
    pub fn worker_id(&self) -> &WorkerId {
        &self.config.id
    }

    /// Check if connected to the worker.
    pub fn is_connected(&self) -> bool {
        self.pool_admission
            .as_ref()
            .is_none_or(PoolWorkerAdmission::is_current)
            && self
                .session
                .as_ref()
                .is_some_and(|session| session.process.is_running())
    }

    /// Borrow this ready master's transport for externally owned subprocesses.
    /// The returned handle retains this exact master until completed or dropped.
    ///
    /// # Errors
    /// Returns an error when disconnected, draining, administratively revoked,
    /// or configured for a Windows worker which requires independent sessions.
    pub fn external_transport(&self) -> Result<OwnedSshTransport> {
        anyhow::ensure!(
            !prefers_system_ssh(&self.config),
            "Windows workers require independent SSH sessions"
        );
        anyhow::ensure!(self.is_connected(), "Not connected to worker");
        let session = self.session.as_ref().context("Not connected to worker")?;
        Ok(OwnedSshTransport {
            socket: session.session.control_socket().to_path_buf(),
            can_disable_background: session.can_disable_background,
            activity: session.process.begin_use()?,
            _session: Arc::clone(session),
            pool_admission: self.pool_admission.clone(),
            _exclusive_dispatch: None,
        })
    }

    #[cfg(test)]
    fn is_configured_for(&self, config: &WorkerConfig) -> bool {
        same_ssh_endpoint(&self.config, config)
    }

    /// Connect to the remote worker.
    pub async fn connect(&mut self) -> Result<()> {
        self.connect_using(Path::new("ssh"), None).await
    }

    /// Connect within a control operation's original absolute deadline.
    /// Local client inspection and authentication share this budget.
    pub async fn connect_until(&mut self, deadline: Instant) -> Result<()> {
        let deadline = bounded_ssh_deadline(deadline)?;
        self.connect_using_before(Path::new("ssh"), None, Some(deadline))
            .await
    }

    async fn connect_using(
        &mut self,
        ssh_program: &Path,
        control_directory: Option<&Path>,
    ) -> Result<()> {
        self.connect_using_before(ssh_program, control_directory, None)
            .await
    }

    async fn connect_using_before(
        &mut self,
        ssh_program: &Path,
        control_directory: Option<&Path>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let admission = self.pool_admission.clone();
        let result = ssh_operation_before(deadline, async {
            tokio::select! {
                biased;
                () = pool_admission_revoked(admission) => {
                    Err(anyhow::anyhow!("SSH worker pool admission was revoked"))
                }
                result = self.connect_admitted(ssh_program, control_directory, deadline) => result,
            }
        })
        .await;
        result.map_err(|error| anyhow::Error::new(SshConnectError(error)))
    }

    async fn connect_admitted(
        &mut self,
        ssh_program: &Path,
        control_directory: Option<&Path>,
        caller_deadline: Option<Instant>,
    ) -> Result<()> {
        ensure_ssh_deadline(caller_deadline)?;
        if self.is_connected() {
            debug!("Already connected to {}", self.config.id);
            return Ok(());
        }
        // A master that exited, expired or began draining cannot accept new
        // uses. Existing external guards retain its exact owner while a new
        // session is authenticated; replacement must not stop those users.
        self.session.take();
        let deadline = Instant::now()
            .checked_add(self.options.connect_timeout)
            .context("SSH connect_timeout exceeds the supported clock range")?;
        let deadline = caller_deadline.map_or(deadline, |caller| deadline.min(caller));

        let destination = format!("{}@{}", self.config.user, self.config.host);
        debug!("Connecting to {} via SSH...", destination);

        // A second "non-mux" attempt used the same owned foreground master
        // and merely changed its idle lifetime. Retrying an offline host,
        // failed VPN, or rejected key doubled dials without fixing anything.
        // Retry cadence belongs to the caller's health/recovery policy.
        let session = self
            .connect_with_mode(
                &destination,
                self.options.control_master,
                ssh_program,
                control_directory,
                deadline,
            )
            .await
            .with_context(|| format!("Failed to connect to {}", destination))?;

        // A ready authentication result cannot install a session after its
        // caller's budget. Dropping the owned session still stops/reaps it.
        ensure_ssh_deadline(Some(deadline))?;
        // debug, not info: the telemetry pool connects to every worker each poll
        // cycle, so at info this floods the daemon log (8M+ lines / multi-GB).
        debug!("Connected to {} ({})", self.config.id, self.config.host);
        self.session = Some(Arc::new(session));
        Ok(())
    }

    async fn connect_with_mode(
        &self,
        destination: &str,
        control_master: bool,
        ssh_program: &Path,
        control_directory: Option<&Path>,
        deadline: Instant,
    ) -> Result<OwnedSshSession> {
        anyhow::ensure!(
            Instant::now() < deadline,
            "SSH connection timed out before spawn"
        );
        let idle_timeout =
            match control_persist_mode(control_master, self.options.control_persist_idle) {
                ControlPersistMode::IdleFor(seconds) => {
                    Some(Duration::from_secs(seconds.get() as u64))
                }
                ControlPersistMode::TooLarge(seconds) => {
                    warn!("control_persist_idle too large ({seconds}s); closing with client");
                    None
                }
                ControlPersistMode::Closed => None,
            };
        if let Some(idle) = idle_timeout {
            anyhow::ensure!(
                Instant::now().checked_add(idle).is_some(),
                "SSH idle timeout exceeds the supported clock range"
            );
        }
        // -F /dev/null probes the client itself without running user Match
        // directives. Older clients do not understand ForkAfterAuthentication;
        // a global IgnoreUnknown override would break the user's own list.
        let can_disable_background =
            ssh_can_disable_background_before(ssh_program, deadline).await?;
        ensure_ssh_deadline(Some(deadline))?;
        // Probe before creating a per-connection directory: a stalled client
        // capability check must not leave empty directories if the owner dies.
        let directory = control_directory
            .map(Path::to_path_buf)
            .unwrap_or_else(ssh_control_directory);
        let control_dir = Arc::new(create_ssh_control_directory(&directory)?);
        let socket = control_dir.path().join("master");
        let log = control_dir.path().join("log");
        let mut command = self.master_command(
            ssh_program,
            destination,
            &socket,
            &log,
            can_disable_background,
        );
        ensure_ssh_deadline(Some(deadline))?;
        let process = OwnedSshProcess::spawn_with_admission(
            &mut command,
            Some(control_dir.clone()),
            idle_timeout,
            self.pool_admission.clone(),
        )
        .with_context(|| format!("Failed to spawn SSH connection to {destination}"))?;
        // Authentication is activity too; a short idle policy must not cut it
        // off before the connection deadline.
        let connecting = process.begin_use()?;
        let ready = wait_for_ssh_master(&process, ssh_program, &socket, &log, deadline).await;
        if let Err(error) = ready {
            // Cleanup consumes only the remaining connection budget. If the
            // caller's deadline already fired, the supervisor still owns and
            // reaps the child after this future returns or is cancelled.
            let _ = process.stop_before(deadline).await;
            return Err(error).with_context(|| format!("Failed to connect to {destination}"));
        }
        connecting.complete();
        Ok(OwnedSshSession {
            session: Session::resume(socket.into_boxed_path(), Some(log.into_boxed_path())),
            process,
            _control_dir: control_dir,
            can_disable_background,
        })
    }

    fn master_command(
        &self,
        ssh_program: &Path,
        destination: &str,
        socket: &Path,
        log: &Path,
        can_disable_background: bool,
    ) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(ssh_program);
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .arg("-E")
            .arg(log)
            .arg("-S")
            .arg(socket)
            .args(["-M", "-N", "-T", "-o", "BatchMode=yes"])
            // An inherited ConnectionAttempts setting must not multiply a
            // single bounded recovery probe into a reconnect loop.
            .args(["-o", "ConnectionAttempts=1"])
            // ControlPersist forks after authentication even without `-f`.
            // Keep the master in this owned foreground child instead.
            .args(["-o", "ControlPersist=no"])
            .arg("-o")
            .arg(match self.options.known_hosts {
                KnownHostsPolicy::Strict => "StrictHostKeyChecking=yes",
                KnownHostsPolicy::Add => "StrictHostKeyChecking=accept-new",
                KnownHostsPolicy::AcceptAll => "StrictHostKeyChecking=no",
            })
            .arg("-o")
            .arg(format!(
                "ConnectTimeout={}",
                crate::timing::ceil_seconds(self.options.connect_timeout).max(1)
            ));
        if can_disable_background {
            command.args(["-o", "ForkAfterAuthentication=no"]);
        }
        if let Some(option) = self
            .options
            .server_alive_interval
            .and_then(server_alive_option)
        {
            command.arg("-o").arg(option);
        }
        let identity = shellexpand::tilde(&self.config.identity_file);
        if Path::new(identity.as_ref()).exists() {
            command
                .arg("-i")
                .arg(identity.as_ref())
                .args(["-o", "IdentitiesOnly=yes"]);
        }
        command.arg(destination);
        command
    }

    /// Disconnect from the worker.
    pub async fn disconnect(&mut self) -> Result<()> {
        if let Some(session) = self.session.take() {
            debug!("Disconnecting from {}", self.config.id);
            session
                .process
                .stop_before(Instant::now() + SSH_CLEANUP_TIMEOUT)
                .await?;
            // debug, not info: paired with the connect log above; floods at info.
            debug!("Disconnected from {}", self.config.id);
        }
        Ok(())
    }

    /// Force a fresh connection, dropping any existing (possibly dead) session.
    ///
    /// `reconnect` tears the old master down even if its local process is
    /// running but its transport no longer answers, then establishes a new one.
    pub async fn reconnect(&mut self) -> Result<()> {
        self.reconnect_before(None).await
    }

    async fn reconnect_before(&mut self, deadline: Option<Instant>) -> Result<()> {
        ensure_ssh_deadline(deadline)?;
        if let Err(e) = self.disconnect().await {
            debug!(
                "Ignoring error closing stale session to {} before reconnect: {}",
                self.config.id, e
            );
        }
        ensure_ssh_deadline(deadline)?;
        self.connect_using_before(Path::new("ssh"), None, deadline)
            .await
    }

    /// Replace a pool entry whose liveness channel failed, without treating
    /// that channel's nonzero exit as permission to kill an existing dispatch.
    /// The pool holds the client write lock here, so remaining active uses are
    /// externally owned; ordinary pool commands retain their read lock.
    async fn replace_failed_probe_using_before(
        &mut self,
        ssh_program: &Path,
        control_directory: Option<&Path>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        ensure_ssh_deadline(deadline)?;
        if let Some(session) = self.session.take() {
            let retained = session.process.state.send_if_modified(|state| {
                if state.active_commands == 0 {
                    return false;
                }
                state.draining = true;
                true
            });
            if !retained {
                let cleanup = Instant::now() + SSH_CLEANUP_TIMEOUT;
                let cleanup = deadline.map_or(cleanup, |deadline| deadline.min(cleanup));
                if let Err(error) = session.process.stop_before(cleanup).await {
                    debug!(
                        "Failed to reap stale pooled SSH master for {}: {error}",
                        self.config.id
                    );
                }
            }
            // Existing external guards pin this exact draining master. If
            // there are none, its stopped owner is dropped before reconnect.
        }
        ensure_ssh_deadline(deadline)?;
        self.connect_using_before(ssh_program, control_directory, deadline)
            .await
    }

    /// Execute a command on the remote worker using this client's configured
    /// command timeout.
    pub async fn execute(&self, command: &str) -> Result<CommandResult> {
        self.execute_with_timeout(command, self.options.command_timeout)
            .await
    }

    /// Execute a command on the remote worker with an explicit per-call timeout.
    ///
    /// Used by the connection pool ([`SshPool::run_with_timeout`]) so a single
    /// pooled client can serve calls with different timeouts (a fast health
    /// probe vs. a slower cleanup) without mutating the shared client options.
    pub async fn execute_with_timeout(
        &self,
        command: &str,
        command_timeout: Duration,
    ) -> Result<CommandResult> {
        self.execute_with_timeout_before(command, command_timeout, None)
            .await
    }

    /// Run a control command without restarting its caller's response budget.
    /// The supplied per-command timeout is already effective and is not scaled.
    pub async fn execute_with_timeout_until(
        &self,
        command: &str,
        command_timeout: Duration,
        deadline: Instant,
    ) -> Result<CommandResult> {
        let deadline = bounded_ssh_deadline(deadline)?;
        self.execute_with_timeout_before(command, command_timeout, Some(deadline))
            .await
    }

    async fn execute_with_timeout_before(
        &self,
        command: &str,
        command_timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<CommandResult> {
        ssh_operation_before(deadline, async {
            ensure_ssh_deadline(deadline)?;
            tokio::select! {
                biased;
                () = pool_admission_revoked(self.pool_admission.clone()) => {
                    anyhow::bail!("SSH worker pool admission was revoked")
                }
                result = self.execute_admitted(command, command_timeout, deadline) => result,
            }
        })
        .await
    }

    async fn execute_admitted(
        &self,
        command: &str,
        command_timeout: Duration,
        caller_deadline: Option<Instant>,
    ) -> Result<CommandResult> {
        ensure_ssh_deadline(caller_deadline)?;
        let command_timeout = caller_deadline.map_or(command_timeout, |deadline| {
            command_timeout.min(deadline.saturating_duration_since(Instant::now()))
        });
        anyhow::ensure!(
            caller_deadline.is_none() || !command_timeout.is_zero(),
            "SSH command timed out: deadline exceeded before spawn"
        );
        // Windows fallback (bd-kzy2x): the openssh crate cannot execute
        // commands on Windows OpenSSH (the slave never completes the
        // command channel), so we dispatch through the system `ssh` binary
        // for declared-OS Windows workers. Connection setup still uses our
        // supervised SSH master; Linux / unlabelled workers execute through
        // the openssh session attached to that master.
        if prefers_system_ssh(&self.config) {
            let server_alive_interval = self
                .options
                .server_alive_interval
                .unwrap_or(Duration::from_secs(2));
            return match caller_deadline {
                Some(deadline) => {
                    system_ssh_execute_before(
                        &self.config,
                        command,
                        command_timeout,
                        server_alive_interval,
                        Some(deadline),
                    )
                    .await
                }
                None => {
                    system_ssh_execute(
                        &self.config,
                        command,
                        command_timeout,
                        server_alive_interval,
                    )
                    .await
                }
            };
        }

        let session = self.session.as_ref().context("Not connected to worker")?;
        let activity = session.process.begin_use()?;

        let start = std::time::Instant::now();
        debug!(
            "Executing on {}: {}",
            self.config.id,
            crate::util::mask_sensitive_command(command)
        );

        ensure_ssh_deadline(caller_deadline)?;
        let prepared = remote_shell_command(&self.config, command);
        let mut remote = session.session.command("sh");
        if prepared.stdin_script.is_some() {
            remote.arg("-s").stdin(Stdio::piped());
        } else {
            remote.arg("-c").arg(command).stdin(Stdio::null());
        }
        let mut child = remote
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .await
            .with_context(|| format!("Failed to spawn command on {}", self.config.id))?;
        ensure_ssh_deadline(caller_deadline)?;

        let execution_future = async {
            // Upload and drain both output streams concurrently: a large
            // program must not fill a pipe before diagnostics can be read.
            let stdin_handle = child.stdin().take();
            let stdout_handle = child.stdout().take();
            let stderr_handle = child.stderr().take();

            let stdin_fut = async {
                if let Some(input) = prepared.stdin_script {
                    let stdin = stdin_handle.context("Missing SSH script pipe")?;
                    write_ssh_command_stdin(stdin, &input).await?;
                }
                Ok::<_, anyhow::Error>(())
            };

            let stdout_fut = async {
                Ok::<_, anyhow::Error>(match stdout_handle {
                    Some(out) => read_command_output(out, MAX_OUTPUT_SIZE as usize).await?,
                    None => String::new(),
                })
            };
            let stderr_fut = async {
                Ok::<_, anyhow::Error>(match stderr_handle {
                    Some(err) => read_command_output(err, MAX_OUTPUT_SIZE as usize).await?,
                    None => String::new(),
                })
            };

            let ((), stdout, stderr) = tokio::try_join!(stdin_fut, stdout_fut, stderr_fut)?;

            let exit_code = finished_exit_code(child.wait().await)?;

            Ok::<_, anyhow::Error>((exit_code, stdout, stderr))
        };

        match tokio::time::timeout(command_timeout, execution_future).await {
            Ok(result) => {
                let (exit_code, stdout, stderr) = result?;
                let duration = start.elapsed();

                debug!(
                    "Command completed on {} (exit={}, duration={}ms)",
                    self.config.id,
                    exit_code,
                    duration.as_millis()
                );

                ensure_ssh_deadline(caller_deadline)?;
                activity.complete();
                Ok(CommandResult {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: duration.as_millis() as u64,
                })
            }
            Err(_) => {
                // openssh kills the local slave when its RemoteChild drops.
                // The incomplete activity guard also retires the master once
                // other active commands finish, so cancelled remote work is
                // not left attached to an indefinitely warm connection.
                warn!(
                    "Command timed out on {} after {:?}",
                    self.config.id, command_timeout
                );
                anyhow::bail!("Command timed out after {:?}", command_timeout);
            }
        }
    }

    /// Execute a command and stream output in real-time.
    pub async fn execute_streaming<F, G>(
        &self,
        command: &str,
        on_stdout: F,
        on_stderr: G,
    ) -> Result<CommandResult>
    where
        F: FnMut(&str),
        G: FnMut(&str),
    {
        tokio::select! {
            biased;
            () = pool_admission_revoked(self.pool_admission.clone()) => {
                anyhow::bail!("SSH worker pool admission was revoked")
            }
            result = self.execute_streaming_admitted(command, on_stdout, on_stderr) => result,
        }
    }

    async fn execute_streaming_admitted<F, G>(
        &self,
        command: &str,
        mut on_stdout: F,
        mut on_stderr: G,
    ) -> Result<CommandResult>
    where
        F: FnMut(&str),
        G: FnMut(&str),
    {
        let session = self.session.as_ref().context("Not connected to worker")?;
        let activity = session.process.begin_use()?;

        let start = std::time::Instant::now();
        debug!(
            "Executing (streaming) on {}: {}",
            self.config.id,
            crate::util::mask_sensitive_command(command)
        );

        let prepared = remote_shell_command(&self.config, command);
        let mut remote = session.session.command("sh");
        if prepared.stdin_script.is_some() {
            remote.arg("-s").stdin(Stdio::piped());
        } else {
            remote.arg("-c").arg(command).stdin(Stdio::null());
        }
        let mut child = remote
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .await
            .with_context(|| format!("Failed to spawn command on {}", self.config.id))?;

        let stdin = child.stdin().take();
        let stdout = child.stdout().take().context("Missing SSH stdout pipe")?;
        let stderr = child.stderr().take().context("Missing SSH stderr pipe")?;
        let mut stdout = BoundedLines::new(stdout, MAX_OUTPUT_SIZE as usize);
        let mut stderr = BoundedLines::new(stderr, MAX_OUTPUT_SIZE as usize);
        let mut stdout_acc = OutputPreview::new(MAX_OUTPUT_SIZE as usize);
        let mut stderr_acc = OutputPreview::new(MAX_OUTPUT_SIZE as usize);

        let upload = async {
            if let Some(input) = prepared.stdin_script {
                let stdin = stdin.context("Missing SSH script pipe")?;
                write_ssh_command_stdin(stdin, &input).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let drain = async {
            let mut stdout_open = true;
            let mut stderr_open = true;
            // Reader state belongs to this operation. Cancelling one select
            // arm retains its partial line; dropping the operation closes both
            // pipes. Errors cannot masquerade as successful EOF.
            while stdout_open || stderr_open {
                tokio::select! {
                    line = stdout.next_line(), if stdout_open => {
                        match line.context("Failed to capture SSH stdout")? {
                            Some(line) => {
                                on_stdout(&line);
                                stdout_acc.push(&line);
                            }
                            None => stdout_open = false,
                        }
                    }
                    line = stderr.next_line(), if stderr_open => {
                        match line.context("Failed to capture SSH stderr")? {
                            Some(line) => {
                                on_stderr(&line);
                                stderr_acc.push(&line);
                            }
                            None => stderr_open = false,
                        }
                    }
                }
            }

            Ok::<_, anyhow::Error>(())
        };
        let streaming_future = async {
            tokio::try_join!(upload, drain)?;
            finished_exit_code(child.wait().await)
        };

        match tokio::time::timeout(self.options.command_timeout, streaming_future).await {
            Ok(result) => {
                let exit_code = result?;
                let duration = start.elapsed();

                activity.complete();
                Ok(CommandResult {
                    exit_code,
                    stdout: stdout_acc.into_string(),
                    stderr: stderr_acc.into_string(),
                    duration_ms: duration.as_millis() as u64,
                })
            }
            Err(_) => {
                // Dropping RemoteChild kills the local slave; the owned readers
                // close their pipes with this operation. The incomplete activity
                // guard retires the master after other active commands finish.
                warn!(
                    "Command (streaming) timed out on {} after {:?}, cleaning up",
                    self.config.id, self.options.command_timeout
                );
                anyhow::bail!("Command timed out after {:?}", self.options.command_timeout);
            }
        }
    }

    /// Check if the worker is reachable via SSH.
    pub async fn health_check(&self) -> Result<bool> {
        self.health_check_with_timeout(self.options.command_timeout)
            .await
    }

    /// [`health_check`](Self::health_check) bounded by `timeout` instead of
    /// the client's command timeout (300s for pooled clients).
    pub async fn health_check_with_timeout(&self, timeout: Duration) -> Result<bool> {
        self.health_check_before(timeout, None).await
    }

    async fn health_check_before(
        &self,
        timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<bool> {
        match self
            .execute_with_timeout_before(HEALTH_CHECK_COMMAND, timeout, deadline)
            .await
        {
            Ok(result) => Ok(result.success() && is_expected_health_check_output(&result.stdout)),
            Err(e) => {
                warn!("Health check failed for {}: {}", self.config.id, e);
                Ok(false)
            }
        }
    }
}

fn ssh_control_directory() -> PathBuf {
    // Keep socket names short on macOS, where temp_dir commonly lives under
    // a long /var/folders path. Each connection gets a fresh private subdir.
    if let Some(home) = dirs::home_dir() {
        home.join(".ssh").join("rch")
    } else if let Some(runtime) = dirs::runtime_dir() {
        runtime.join("rch-ssh")
    } else {
        let username = whoami::username().unwrap_or_else(|_| "unknown".to_owned());
        std::env::temp_dir().join(format!("rch-ssh-{username}"))
    }
}

/// OpenSSH first binds `<control path>.<16 random characters>`, then links it
/// into place. Checking only the final master path misses names that fit Rust's
/// socket API but fail inside OpenSSH. The six placeholder characters match
/// rand_bytes(6) below; SocketAddr checks native path bytes, not characters.
fn ssh_control_directory_fits(directory: &Path) -> bool {
    std::os::unix::net::SocketAddr::from_pathname(
        directory.join("rch-XXXXXX/master.XXXXXXXXXXXXXXXX"),
    )
    .is_ok()
}

fn create_ssh_control_directory(directory: &Path) -> Result<SshControlDir> {
    let effective = ssh_effective_control_directory(directory)?;
    if effective == directory {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("Failed to create SSH control directory {directory:?}"))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                .context("Failed to protect SSH control directory")?;
        }
        return create_private_ssh_control_directory(directory);
    }

    create_short_ssh_control_directory(&effective)
}

// Recovery uses the same selection without creating directories. A stable,
// private per-user base keeps short sockets discoverable after guardian loss
// without requiring recovery to enumerate or trust a shared temporary root.
fn ssh_effective_control_directory(directory: &Path) -> Result<PathBuf> {
    if ssh_control_directory_fits(directory) {
        return Ok(directory.to_path_buf());
    }

    // HOME, XDG_RUNTIME_DIR and TMPDIR can all be longer than sockaddr_un,
    // especially when RCH itself runs inside an owned remote workspace. Use
    // the system's short temporary root, not another environment-derived path.
    // macOS spells /tmp as a symlink to /private/tmp; resolve that system alias
    // before validating the physical root. Never chmod a shared temporary root.
    let short_root = std::fs::canonicalize("/tmp")
        .context("Failed to resolve a short SSH control directory root")?;
    let short_directory = short_ssh_control_base(&short_root)?;
    debug!(
        preferred = %directory.display(),
        fallback = %short_directory.display(),
        "SSH control path exceeds the Unix socket limit; using a private short directory"
    );
    Ok(short_directory)
}

fn short_ssh_control_base(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = std::fs::symlink_metadata(root)
        .with_context(|| format!("Failed to inspect short SSH control root {root:?}"))?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "Short SSH control root must be a physical directory: {root:?}"
    );
    anyhow::ensure!(
        metadata.uid() == 0 || metadata.uid() == rustix::process::geteuid().as_raw(),
        "Short SSH control root has an unexpected owner: {root:?}"
    );
    let mode = metadata.permissions().mode();
    anyhow::ensure!(
        mode & 0o022 == 0 || mode & 0o1000 != 0,
        "Shared short SSH control root must have the sticky bit: {root:?}"
    );
    let directory = root.join(format!("rch-ssh-{}", rustix::process::geteuid().as_raw()));
    anyhow::ensure!(
        ssh_control_directory_fits(&directory),
        "Short SSH control base still exceeds the Unix socket limit: {directory:?}"
    );
    Ok(directory)
}

fn create_short_ssh_control_directory(directory: &Path) -> Result<SshControlDir> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    match std::fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to create short SSH control base {directory:?}"));
        }
    }
    // Never chmod or follow a pre-existing path in the shared parent. Its
    // owner-only mode must have been established atomically by its creator.
    let metadata = std::fs::symlink_metadata(directory)
        .with_context(|| format!("Failed to inspect short SSH control base {directory:?}"))?;
    anyhow::ensure!(
        metadata.file_type().is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o7777 == 0o700,
        "Short SSH control base must be a private owned directory: {directory:?}"
    );
    // Exclusive random-directory creation cannot reuse an existing symlink or
    // another connection's socket. The sticky shared parent prevents other
    // users from replacing our private base. Only the random child is handed
    // to SshControlDir, retaining the guardian's existing cleanup boundary.
    create_private_ssh_control_directory(directory)
}

fn create_private_ssh_control_directory(root: &Path) -> Result<SshControlDir> {
    use std::os::unix::fs::PermissionsExt;

    SshControlDir::new(
        tempfile::Builder::new()
            .prefix("rch-")
            .rand_bytes(6)
            // Establish owner-only mode in mkdir itself, before any chmod
            // or handoff to the guardian.
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .context("Failed to create private SSH control directory")?,
    )
    .context("Failed to protect private SSH control directory")
}

/// Check whether a local SSH client accepts `ForkAfterAuthentication=no`.
///
/// One-shot transports must disable an inherited background setting to keep
/// their process group owned. Older SSH clients lack this setting; inspect
/// their built-in configuration without evaluating the user's SSH config or
/// replacing the user's `IgnoreUnknown` list. No remote connection is made.
/// The bounded response stays in memory: cancellation must still be able to
/// inspect its SSH client when local temporary storage is full or unavailable.
///
/// # Errors
/// Returns an error if the local client probe fails or exceeds `timeout`.
pub async fn ssh_can_disable_background(ssh_program: &Path, timeout: Duration) -> Result<bool> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("SSH client probe timeout exceeds the supported clock range")?;
    ssh_can_disable_background_before(ssh_program, deadline).await
}

/// Configure one owned foreground SSH attempt, without borrowing or creating
/// a persistent control master. Call before appending the SSH destination.
/// Pass the result of [`ssh_can_disable_background`] for old-client support.
pub fn configure_oneshot_ssh(command: &mut tokio::process::Command, can_disable_background: bool) {
    for option in oneshot_ssh_options(can_disable_background) {
        command.arg("-o").arg(option);
    }
}

fn oneshot_ssh_options(can_disable_background: bool) -> impl Iterator<Item = &'static str> {
    [
        "ConnectionAttempts=1",
        "ControlMaster=no",
        "ControlPersist=no",
        "ControlPath=none",
    ]
    .into_iter()
    .chain(can_disable_background.then_some("ForkAfterAuthentication=no"))
}

async fn ssh_can_disable_background_before(ssh_program: &Path, deadline: Instant) -> Result<bool> {
    anyhow::ensure!(
        Instant::now() < deadline,
        "SSH connection timed out before capability probe"
    );
    let mut command = tokio::process::Command::new(ssh_program);
    command.args(["-G", "-F", "/dev/null", "-T", "none"]);
    let response = capture_control_output(&mut command, None, 65_536, 65_536, deadline)
        .await
        .map_err(|error| {
            let timed_out = error.kind() == std::io::ErrorKind::TimedOut;
            anyhow::Error::new(error).context(if timed_out {
                "SSH connection timed out during capability probe"
            } else {
                "SSH client capability capture failed"
            })
        })?;
    anyhow::ensure!(
        response.status.success(),
        "SSH client capability probe failed"
    );
    let output = std::str::from_utf8(&response.stdout)
        .context("SSH client capability response is not valid UTF-8")?;
    anyhow::ensure!(
        output.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("hostname") && words.next() == Some("none")
        }),
        "SSH client returned an invalid capability response"
    );
    Ok(output.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|key| key.eq_ignore_ascii_case("forkafterauthentication"))
    }))
}

/// The exit code of a remote command that ended.
///
/// The openssh crate reports exit 127 as a `NotFound` error. The command did
/// end on the worker, and its stderr says what was missing, so it is a result
/// here. Exit 255 stays an error: OpenSSH also uses it for a lost connection.
fn finished_exit_code(waited: Result<std::process::ExitStatus, openssh::Error>) -> Result<i32> {
    match waited {
        Ok(status) => Ok(status.code().unwrap_or(-1)),
        Err(openssh::Error::Remote(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(127)
        }
        Err(error) => Err(error).context("Failed to wait for command completion"),
    }
}

async fn wait_for_ssh_master(
    process: &OwnedSshProcess,
    ssh_program: &Path,
    socket: &Path,
    log: &Path,
    deadline: Instant,
) -> Result<()> {
    loop {
        let outcome = process.state.borrow().outcome.clone();
        if let Some(outcome) = outcome {
            let status = outcome.map_err(anyhow::Error::msg)?;
            let retained = process.state.borrow().diagnostic.clone();
            let diagnostic = if retained.is_empty() {
                ssh_connect_diagnostic(log)
            } else {
                retained
            };
            anyhow::bail!("SSH master exited before becoming ready ({status}): {diagnostic}");
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "SSH connection timed out during authentication or control socket readiness"
        );
        if socket.exists() {
            // Socket existence alone does not prove the mux accepts commands.
            // This probe is also owned and shares the authentication deadline;
            // openssh::Session::check itself does not kill its child on drop.
            let mut command = tokio::process::Command::new(ssh_program);
            command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .arg("-S")
                .arg(socket)
                .args(["-o", "BatchMode=yes", "-O", "check", "none"]);
            let probe = OwnedSshProcess::spawn(&mut command, None, None)?;
            let checked = probe.wait_until(deadline).await;
            let _ = probe.stop_before(deadline).await;
            if checked?.success() && process.is_running() {
                return Ok(());
            }
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + SSH_READY_POLL_INTERVAL)).await;
    }
}

fn ssh_connect_diagnostic(log: &Path) -> String {
    use std::io::Read;

    let mut diagnostic = Vec::new();
    if let Ok(file) = std::fs::File::open(log) {
        let _ = file.take(16 * 1024).read_to_end(&mut diagnostic);
    }
    String::from_utf8_lossy(&diagnostic).trim().to_owned()
}

/// Derive the per-worker [`SshOptions`] a pool hands to each pooled
/// [`SshClient`].
///
/// POLICY — Windows workers never get ControlMaster multiplexing. Windows
/// OpenSSH has no ControlMaster support: a pooled (multiplexed) session
/// appears to connect, then every command over it hangs and dies at the
/// command stage ("Failed to wait for command completion"), so each pooled
/// probe fails deterministically and the daemon marks the worker permanently
/// unreachable even though fresh one-shot SSH to the same host succeeds
/// (2026-08-30 incident: worker `wsurf`, `os = "windows"` — healthy via
/// `rch workers probe` fresh connections, "unreachable" via every pooled
/// health check). Applying the override HERE — the single place pooled
/// clients are constructed from the pool's global options — fixes every pool
/// consumer (daemon shared build/telemetry pool, dedicated health pool) at
/// once. A successful connection alone cannot catch this class: the mux
/// connect does not fail, the commands do.
///
/// `control_persist_idle` needs no separate neutralization: it is consulted
/// only when `control_master` is true (see [`control_persist_mode`]), so it
/// is inert once mux is disabled and is left verbatim. Non-Windows workers
/// get the pool options verbatim in full.
fn pooled_client_options(pool_options: &SshOptions, config: &WorkerConfig) -> SshOptions {
    let mut options = pool_options.clone();
    if declared_os(&config.tags).as_deref() == Some("windows") {
        options.control_master = false;
    }
    options
}

// System-ssh command-execution fallback (bd-kzy2x).
//
// The `openssh` crate 0.11.6 cannot execute commands on Windows OpenSSH
// regardless of `control_master` / `control_persist` / keepalive settings:
// the slave never completes the command channel and every command hangs at
// the execute stage even though the connect succeeds. The CLI `ssh` binary
// speaks the OpenSSH wire protocol directly and works fine. For workers that
// declare `os = "windows"` we therefore spawn the system `ssh` binary at
// command-execution time, mirroring the proven system-ssh pattern already
// used by the fleet preflight path (`rch/src/fleet/ssh.rs::SshExecutor`) and
// the CLI worker init / probe paths. Connection setup uses the supervised
// master above; the fallback is an execute-time dispatch inside
// `SshClient::execute_with_timeout`.
//
// Policy key (kept in lockstep with the existing pool-layer override
// `pooled_client_options`): `declared_os(&config.tags) == Some("windows")`.
// `os = "Windows"` is case-normalized by `declared_os` so both spellings
// route through the same fallback.

/// Should `SshClient::execute_with_timeout` dispatch through the system `ssh`
/// binary for this worker instead of the `openssh` crate?
pub(crate) fn prefers_system_ssh(config: &WorkerConfig) -> bool {
    declared_os(&config.tags).as_deref() == Some("windows")
}

/// Remote command and optional stdin payload for a system SSH invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteShellCommand {
    /// Command argument passed to SSH after the destination.
    pub command: String,
    /// Script to write and close concurrently with draining stdout/stderr.
    /// When absent, the caller should provide null stdin.
    pub stdin_script: Option<String>,
}

/// Prepare a shell command without exposing source to Windows cmd.exe or
/// exceeding either endpoint's argv limit. Large programs use the shell's
/// `eval` builtin, so no second exec places the program back into an argument.
/// Its complete quoted operand is parsed before execution, and the workload
/// still receives null stdin rather than consuming the rest of its own source.
/// Small POSIX commands retain their original argv. An exact Windows `sh -s`
/// keeps its existing EOF behavior for callers that supply their own input.
#[must_use]
pub fn remote_shell_command(config: &WorkerConfig, command: &str) -> RemoteShellCommand {
    let large = command.len() > MAX_INLINE_SHELL_COMMAND;
    if prefers_system_ssh(config) || large {
        RemoteShellCommand {
            command: "sh -s".into(),
            stdin_script: (command != "sh -s").then(|| {
                let quoted = shell_escape::escape(command.into());
                if large {
                    format!("eval {quoted} </dev/null\n")
                } else {
                    format!("exec sh -c {quoted} </dev/null\n")
                }
            }),
        }
    } else {
        RemoteShellCommand {
            command: command.into(),
            stdin_script: None,
        }
    }
}

pub use crate::ssh_utils::identities_only_args;

// Zero asks RCH to inherit the host's keepalive policy. Passing an explicit
// zero to OpenSSH would disable that policy. Keep the requested duration
// intact for pool matching and normalize only when building the command.
fn server_alive_option(interval: Duration) -> Option<OsString> {
    (!interval.is_zero()).then(|| {
        let secs = interval.as_secs().max(1);
        OsString::from(format!("ServerAliveInterval={secs}"))
    })
}

/// Build the argv for the system-ssh fallback, mirroring the proven CLI
/// system-ssh pattern (see `rch/src/fleet/ssh.rs::SshExecutor::build_ssh_args`
/// and `rch/src/commands/workers_init.rs`). Pure / testable: no process is
/// spawned. The first element is the program name `"ssh"` so the vector can
/// be passed straight to `Command::new` callers that prefer the explicit
/// first arg, but the standard `Command::new("ssh").args(...)` callers can
/// skip it — see `system_ssh_execute` which drops it.
///
/// Argv layout:
/// `ssh -i <identity_file> -o BatchMode=yes -o ConnectTimeout=<scaled-seconds> -o
///   ConnectionAttempts=1 -o ControlMaster=no -o ControlPersist=no -o ControlPath=none -o
///   ForkAfterAuthentication=no (when supported) -o
///   StrictHostKeyChecking=accept-new -o ServerAliveInterval=<secs>
///   <user>@<host> <command>`
///
/// `WorkerConfig` has no port field today; the SSH port is carried as part
/// of the host (`host:port`) and SSH's own config handles non-default
/// ports, so the argv has no `-p` flag. The 8s `ConnectTimeout` matches the
/// fleet SshExecutor default (`DEFAULT_CONNECT_TIMEOUT_SECS = 10` would be
/// the natural match too — kept at 8 to match the FINDINGS spec exactly).
/// The shared timing policy extends that 8s baseline and fractional values
/// round upward because OpenSSH accepts only integer connection seconds.
/// `server_alive_interval` is rounded up to 1s minimum when non-zero to
/// avoid `ServerAliveInterval=0` (which OpenSSH treats as "disable
/// keepalives" — fine — but matches the spec "0 -> omit" intent).
/// Windows receives only the fixed POSIX reader `sh -s`; the original script
/// travels through stdin so cmd.exe never interprets its contents.
pub(crate) fn system_ssh_argv(
    config: &WorkerConfig,
    command: &RemoteShellCommand,
    server_alive_interval: Duration,
    can_disable_background: bool,
) -> Vec<OsString> {
    let identity_path = shellexpand::tilde(&config.identity_file);
    let destination = format!("{}@{}", config.user, config.host);

    let mut argv: Vec<OsString> = Vec::with_capacity(24);
    argv.push(OsString::from("ssh"));
    argv.push(OsString::from("-i"));
    argv.push(OsString::from(identity_path.as_ref()));
    if let Some(opts) = identities_only_args(&config.identity_file) {
        argv.extend(opts.map(OsString::from));
    }
    argv.push(OsString::from("-o"));
    argv.push(OsString::from("BatchMode=yes"));
    argv.push(OsString::from("-o"));
    argv.push(OsString::from(format!(
        "ConnectTimeout={}",
        crate::timing::ceil_seconds(crate::timing::scale_duration(Duration::from_secs(8)))
    )));
    // This fallback opens its own connection. Never attach to an unrelated
    // master, inherit extra dials, or leave a persistent master behind.
    for option in oneshot_ssh_options(can_disable_background) {
        argv.push(OsString::from("-o"));
        argv.push(OsString::from(option));
    }
    argv.push(OsString::from("-o"));
    argv.push(OsString::from("StrictHostKeyChecking=accept-new"));
    if let Some(option) = server_alive_option(server_alive_interval) {
        argv.push(OsString::from("-o"));
        argv.push(option);
    }
    argv.push(OsString::from(destination));
    argv.push(OsString::from(&command.command));
    argv
}

/// Write and close an SSH script pipe within the caller's execution deadline.
/// Run concurrently with output draining. A closed pipe is allowed so the
/// caller can collect an early SSH failure's actual exit status and stderr.
///
/// # Errors
/// Returns write or shutdown errors other than an expected broken pipe.
pub async fn write_ssh_command_stdin<W: tokio::io::AsyncWrite + Unpin>(
    mut stdin: W,
    input: &str,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let result = async {
        stdin.write_all(input.as_bytes()).await?;
        stdin.shutdown().await
    }
    .await;
    match result {
        // An authentication failure or early remote exit can close stdin
        // before the payload is written. Preserve its actual status/stderr.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

/// Execute a command on a Windows worker via the system `ssh` binary.
///
/// Mirrors the openssh-crate path's size cap (`MAX_OUTPUT_SIZE`), timeout
/// semantics (tokio timeout that bails on expiry), and `CommandResult`
/// shape. The local ssh process and proxy descendants belong to an owned
/// process group, killed on timeout or cancellation. Output reads are
/// concurrent over `tokio::io::BufReader` to avoid a single-stream back-
/// pressure deadlock (same pattern as the openssh path). `env_clear()` is
/// used so a hostile / noisy environment from the calling daemon cannot
/// perturb the local `ssh` invocation; SSH agent forwarding and standard
/// paths still resolve via `~/.ssh/config` because ssh reads them from the
/// filesystem, not the env.
pub(crate) async fn system_ssh_execute(
    config: &WorkerConfig,
    command: &str,
    command_timeout: Duration,
    server_alive_interval: Duration,
) -> Result<CommandResult> {
    system_ssh_execute_before(
        config,
        command,
        command_timeout,
        server_alive_interval,
        None,
    )
    .await
}

async fn system_ssh_execute_before(
    config: &WorkerConfig,
    command: &str,
    command_timeout: Duration,
    server_alive_interval: Duration,
    caller_deadline: Option<Instant>,
) -> Result<CommandResult> {
    use std::process::Stdio;
    use tokio::process::Command;

    let start = std::time::Instant::now();
    let deadline = Instant::now()
        .checked_add(command_timeout)
        .context("SSH command timeout exceeds the supported clock range")?;
    let deadline = caller_deadline.map_or(deadline, |caller| deadline.min(caller));
    ensure_ssh_deadline(Some(deadline))?;
    let can_disable_background =
        ssh_can_disable_background_before(Path::new("ssh"), deadline).await?;
    let prepared = remote_shell_command(config, command);
    let argv = system_ssh_argv(
        config,
        &prepared,
        server_alive_interval,
        can_disable_background,
    );
    let input = prepared.stdin_script;
    // Drop the program name — `Command::new("ssh")` is the standard form.
    let args = argv.into_iter().skip(1);

    debug!(
        "system-ssh executing on {}: {}",
        config.id,
        crate::util::mask_sensitive_command(command)
    );

    let mut process = Command::new("ssh");
    process
        .args(args)
        .env_clear()
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    ensure_ssh_deadline(Some(deadline))?;
    let mut child = OwnedProcessGroup::spawn(&mut process).with_context(|| {
        format!(
            "failed to spawn system ssh for {} (Windows fallback)",
            config.id
        )
    })?;

    let execution = async {
        let stdout = child.child.stdout.take();
        let stderr = child.child.stderr.take();
        let stdin = child.child.stdin.take();

        let stdin_fut = async {
            if let (Some(stdin), Some(input)) = (stdin, input) {
                write_ssh_command_stdin(stdin, &input).await?;
            }
            Ok::<(), anyhow::Error>(())
        };

        let stdout_fut = async {
            Ok::<_, anyhow::Error>(match stdout {
                Some(out) => read_command_output(out, MAX_OUTPUT_SIZE as usize).await?,
                None => String::new(),
            })
        };
        let stderr_fut = async {
            Ok::<_, anyhow::Error>(match stderr {
                Some(err) => read_command_output(err, MAX_OUTPUT_SIZE as usize).await?,
                None => String::new(),
            })
        };

        let ((), stdout, stderr) = tokio::try_join!(stdin_fut, stdout_fut, stderr_fut)?;
        let status = child
            .wait()
            .await
            .with_context(|| "system ssh command failed to wait for completion")?;
        Ok::<_, anyhow::Error>((status, stdout, stderr))
    };

    match tokio::time::timeout_at(deadline, execution).await {
        Ok(result) => {
            let (status, stdout, stderr) = result?;
            let duration = start.elapsed();
            let exit_code = status.code().unwrap_or(-1);
            debug!(
                "system-ssh command completed on {} (exit={}, duration={}ms)",
                config.id,
                exit_code,
                duration.as_millis()
            );
            ensure_ssh_deadline(Some(deadline))?;
            Ok(CommandResult {
                exit_code,
                stdout,
                stderr,
                duration_ms: duration.as_millis() as u64,
            })
        }
        Err(_) => {
            // Dropping the owner kills the local SSH process group, including
            // proxy children, even if the remote end is wedged. Remote process
            // termination is not guaranteed by local process ownership.
            warn!(
                "system-ssh command timed out on {} after {:?}",
                config.id, command_timeout
            );
            anyhow::bail!("Command timed out after {:?}", command_timeout);
        }
    }
}

fn same_ssh_endpoint(left: &WorkerConfig, right: &WorkerConfig) -> bool {
    left.id == right.id
        && left.host == right.host
        && left.user == right.user
        && left.identity_file == right.identity_file
        && declared_os(&left.tags) == declared_os(&right.tags)
}

fn ensure_ssh_deadline(deadline: Option<Instant>) -> Result<()> {
    anyhow::ensure!(
        deadline.is_none_or(|deadline| Instant::now() < deadline),
        "SSH control operation timed out: deadline exceeded"
    );
    Ok(())
}

fn bounded_ssh_deadline(deadline: Instant) -> Result<Instant> {
    let maximum = Instant::now()
        .checked_add(crate::timing::MAX_CONTROL_TIMEOUT)
        .context("SSH control deadline exceeds the supported clock range")?;
    Ok(deadline.min(maximum))
}

async fn ssh_operation_before<T>(
    deadline: Option<Instant>,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let Some(deadline) = deadline else {
        return operation.await;
    };
    ensure_ssh_deadline(Some(deadline))?;
    let result = tokio::time::timeout_at(deadline, operation)
        .await
        .context("SSH control operation timed out: deadline exceeded")?;
    // Tokio polls an inner future before its timer. A ready result observed
    // at expiry is not timely connection or command evidence.
    ensure_ssh_deadline(Some(deadline))?;
    result
}

fn pool_liveness_probe_timeout(
    scale: crate::timing::TimingScale,
    command_timeout: Option<Duration>,
) -> Duration {
    let timeout = scale.duration(POOL_LIVENESS_PROBE_TIMEOUT);
    command_timeout.map_or(timeout, |command_timeout| timeout.min(command_timeout))
}

#[derive(Clone)]
struct PooledSshClient {
    // Endpoint identity is immutable and does not require the client's lock.
    // An old caller can hold that lock across authentication while a new
    // endpoint is admitted independently into the pool.
    config: WorkerConfig,
    generation: u64,
    client: Arc<RwLock<SshClient>>,
}

/// Connection pool for managing multiple SSH connections.
pub struct SshPool {
    /// Pool of active connections.
    connections: Arc<RwLock<HashMap<WorkerId, PooledSshClient>>>,
    /// Administrative tombstones outlive cached connections, close(), and
    /// endpoint replacement. Removing a connection must not re-enable it.
    controls: RwLock<HashMap<WorkerId, Arc<PoolWorkerControl>>>,
    /// Terminal admission fence shared by every current and future borrower.
    shutdown: watch::Sender<bool>,
    /// Default SSH options.
    options: SshOptions,
}

impl std::fmt::Debug for SshPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Diagnostics must never wait on an authenticating client's locks.
        formatter
            .debug_struct("SshPool")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl SshPool {
    /// Create a new connection pool.
    pub fn new(options: SshOptions) -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            controls: RwLock::new(HashMap::new()),
            shutdown,
            options,
        }
    }

    /// A dispatch may borrow this pool only when its configured keepalive and
    /// idle lifetime are preserved. Project overrides retain the existing
    /// per-dispatch owner rather than silently inheriting daemon defaults.
    #[must_use]
    pub fn matches_transport_policy(
        &self,
        server_alive_interval_secs: u64,
        idle_timeout_secs: u64,
    ) -> bool {
        self.options.control_master
            && self.options.server_alive_interval
                == Some(Duration::from_secs(server_alive_interval_secs))
            && matches!(
                control_persist_mode(true, self.options.control_persist_idle),
                ControlPersistMode::IdleFor(seconds) if u64::try_from(seconds.get()).ok() == Some(idle_timeout_secs)
            )
    }

    /// Borrow one whole-dispatch transport, or return `None` before any SSH
    /// activity when another dispatch already holds this worker's permit.
    /// Authentication, lock waits and liveness share the original deadline.
    /// The returned guard retains both its exact master and this permit.
    pub async fn try_external_transport_until(
        &self,
        config: &WorkerConfig,
        deadline: Instant,
    ) -> Result<Option<OwnedSshTransport>> {
        let deadline = bounded_ssh_deadline(deadline)?;
        ssh_operation_before(Some(deadline), async {
            let control = self
                .worker_control_before(&config.id, Some(deadline))
                .await?;
            let admission = control.admission();
            anyhow::ensure!(
                admission.is_current(),
                "SSH worker pool admission was revoked"
            );
            let Ok(permit) = Arc::clone(&control.external_dispatch).try_acquire_owned() else {
                return Ok(None);
            };
            let client = self.get_or_connect_until(config, deadline).await?;
            let mut transport = client.read().await.external_transport()?;
            ensure_ssh_deadline(Some(deadline))?;
            anyhow::ensure!(
                admission.is_current(),
                "SSH worker pool admission was revoked"
            );
            transport._exclusive_dispatch = Some(permit);
            Ok(Some(transport))
        })
        .await
    }

    async fn worker_control(&self, worker_id: &WorkerId) -> Arc<PoolWorkerControl> {
        if let Some(control) = self.controls.read().await.get(worker_id) {
            return control.clone();
        }
        self.controls
            .write()
            .await
            .entry(worker_id.clone())
            .or_insert_with(|| Arc::new(PoolWorkerControl::new(self.shutdown.subscribe())))
            .clone()
    }

    /// Permit or suspend this worker's transport activity. Suspension cancels
    /// authentication, commands, and queued borrows; the owned SSH supervisor
    /// also terminates idle masters without waiting for the client's lock.
    ///
    /// A suspended worker stays suspended across close(), close_all(), and
    /// endpoint changes until explicitly enabled. Daemon restart persistence
    /// belongs to the caller's administrative state store, which must restore
    /// this policy before starting background work. Re-enabling issues fresh
    /// admission; it never revives an old borrowed client or queued operation.
    pub async fn set_worker_enabled(&self, worker_id: &WorkerId, enabled: bool) {
        let control = self.worker_control(worker_id).await;
        let _transition = control.transition.lock().await;
        control.policy.send_if_modified(|policy| {
            if policy.enabled == enabled {
                return false;
            }
            policy.enabled = enabled;
            policy.generation = policy.generation.wrapping_add(1);
            true
        });
        if !enabled {
            // Do not wait for a client write lock held by authentication or a
            // command. Revocation reaches both that future and the supervisor
            // directly; keeping an Arc elsewhere cannot keep the master alive.
            self.connections.write().await.remove(worker_id);
        }
    }

    /// Get or create a connection to a worker.
    ///
    /// Validates transport liveness on borrow. The client detects exited or
    /// expired local masters, but a running master can still have a broken or
    /// stalled remote transport. Probe before reuse and reconnect once under
    /// the per-worker write lock if the transport no longer answers.
    pub async fn get_or_connect(&self, config: &WorkerConfig) -> Result<Arc<RwLock<SshClient>>> {
        let probe_timeout = pool_liveness_probe_timeout(crate::timing::configured(), None);
        self.get_or_connect_probing_within(config, probe_timeout, None)
            .await
    }

    /// Borrow a verified connection within a control caller's original budget.
    /// Queued admission, cache and client locks cannot restart this deadline.
    pub async fn get_or_connect_until(
        &self,
        config: &WorkerConfig,
        deadline: Instant,
    ) -> Result<Arc<RwLock<SshClient>>> {
        let deadline = bounded_ssh_deadline(deadline)?;
        let probe_timeout = pool_liveness_probe_timeout(crate::timing::configured(), None);
        self.get_or_connect_probing_within(config, probe_timeout, Some(deadline))
            .await
    }

    async fn worker_control_before(
        &self,
        worker_id: &WorkerId,
        deadline: Option<Instant>,
    ) -> Result<Arc<PoolWorkerControl>> {
        ensure_ssh_deadline(deadline)?;
        {
            let controls = self.controls.read().await;
            ensure_ssh_deadline(deadline)?;
            if let Some(control) = controls.get(worker_id) {
                return Ok(control.clone());
            }
        }
        let mut controls = self.controls.write().await;
        ensure_ssh_deadline(deadline)?;
        Ok(controls
            .entry(worker_id.clone())
            .or_insert_with(|| Arc::new(PoolWorkerControl::new(self.shutdown.subscribe())))
            .clone())
    }

    /// Keep the per-probe allowance separate from the total operation deadline.
    /// Both are already effective; internal calls must not scale them again.
    async fn get_or_connect_probing_within(
        &self,
        config: &WorkerConfig,
        probe_timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<Arc<RwLock<SshClient>>> {
        ssh_operation_before(deadline, async {
            let admission = self
                .worker_control_before(&config.id, deadline)
                .await?
                .admission();
            ensure_ssh_deadline(deadline)?;
            let result = tokio::select! {
                biased;
                () = admission.clone().revoked() => {
                    anyhow::bail!("SSH worker {} is disabled or its pool admission was revoked", config.id)
                }
                result = self.get_or_connect_admitted(config, probe_timeout, deadline) => result,
            };
            anyhow::ensure!(
                admission.is_current(),
                "SSH worker {} pool admission was revoked",
                config.id
            );
            result
        })
        .await
    }

    async fn get_or_connect_admitted(
        &self,
        config: &WorkerConfig,
        probe_timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<Arc<RwLock<SshClient>>> {
        let shared_client = self
            .get_or_create_client_entry_before(config, deadline)
            .await?;

        // Reuse only a session verified live in this operation. Check after
        // every queued client lock and observation before starting more I/O.
        let reusable = {
            let guard = shared_client.read().await;
            ensure_ssh_deadline(deadline)?;
            let reusable = guard.is_connected()
                && guard
                    .health_check_before(probe_timeout, deadline)
                    .await
                    .unwrap_or(false);
            ensure_ssh_deadline(deadline)?;
            reusable
        };
        if reusable {
            debug!("Reusing live connection to {}", config.id);
            return Ok(shared_client);
        }

        // Re-evaluate under the write lock: another borrower may have
        // connected while we waited. A failed probe still requires reconnect;
        // timing scale never substitutes for verified transport liveness.
        let mut client_guard = shared_client.write().await;
        ensure_ssh_deadline(deadline)?;
        if !client_guard.is_connected() {
            client_guard
                .connect_using_before(Path::new("ssh"), None, deadline)
                .await?;
        } else {
            let live = client_guard
                .health_check_before(probe_timeout, deadline)
                .await
                .unwrap_or(false);
            ensure_ssh_deadline(deadline)?;
            if !live {
                warn!(
                    "Pooled SSH connection to {} failed liveness probe; reconnecting",
                    config.id
                );
                client_guard
                    .replace_failed_probe_using_before(Path::new("ssh"), None, deadline)
                    .await?;
            }
        }
        ensure_ssh_deadline(deadline)?;
        drop(client_guard);
        Ok(shared_client)
    }

    #[cfg(test)]
    async fn get_or_create_client_entry(&self, config: &WorkerConfig) -> Arc<RwLock<SshClient>> {
        self.get_or_create_client_entry_before(config, None)
            .await
            .expect("a lookup without a caller deadline cannot expire")
    }

    async fn get_or_create_client_entry_before(
        &self,
        config: &WorkerConfig,
        deadline: Option<Instant>,
    ) -> Result<Arc<RwLock<SshClient>>> {
        let worker_id = config.id.clone();
        let admission = self
            .worker_control_before(&worker_id, deadline)
            .await?
            .admission();

        let new_client = || {
            let mut client =
                SshClient::new(config.clone(), pooled_client_options(&self.options, config));
            client.pool_admission = Some(admission.clone());
            Arc::new(RwLock::new(client))
        };

        loop {
            ensure_ssh_deadline(deadline)?;
            if !admission.is_current() {
                // A disable/enable may have raced an entry-map lock. Never
                // replace a newer generation's entry with a revoked client.
                // Public callers' admission guards reject this detached one.
                return Ok(new_client());
            }
            let existing_entry = {
                let connections = self.connections.read().await;
                ensure_ssh_deadline(deadline)?;
                connections.get(&worker_id).cloned()
            };

            if let Some(entry) = existing_entry {
                if same_ssh_endpoint(&entry.config, config)
                    && entry.generation == admission.generation
                {
                    return Ok(entry.client);
                }

                let replacement = new_client();
                let replaced = {
                    let mut connections = self.connections.write().await;
                    ensure_ssh_deadline(deadline)?;
                    if admission.is_current()
                        && connections
                            .get(&worker_id)
                            .is_some_and(|current| Arc::ptr_eq(&current.client, &entry.client))
                    {
                        connections.insert(
                            worker_id.clone(),
                            PooledSshClient {
                                config: config.clone(),
                                generation: admission.generation,
                                client: replacement.clone(),
                            },
                        );
                        true
                    } else {
                        false
                    }
                };

                if replaced {
                    debug!(
                        "Replaced SSH connection entry for {} after endpoint config changed",
                        worker_id
                    );
                    return Ok(replacement);
                }

                continue;
            }

            let new_client = new_client();
            let inserted = {
                let mut connections = self.connections.write().await;
                ensure_ssh_deadline(deadline)?;
                if !admission.is_current() || connections.contains_key(&worker_id) {
                    false
                } else {
                    connections.insert(
                        worker_id.clone(),
                        PooledSshClient {
                            config: config.clone(),
                            generation: admission.generation,
                            client: new_client.clone(),
                        },
                    );
                    true
                }
            };

            if inserted {
                return Ok(new_client);
            }
        }
    }

    /// Revoke existing borrows and close a specific connection. Fresh borrows
    /// remain permitted if the worker is enabled and the pool is not shut down.
    pub async fn close(&self, worker_id: &WorkerId) -> Result<()> {
        let control = self.worker_control(worker_id).await;
        let client = {
            let _transition = control.transition.lock().await;
            let mut connections = self.connections.write().await;
            control.revoke_borrows();
            connections.remove(worker_id).map(|entry| entry.client)
        };

        if let Some(client) = client {
            Self::disconnect_clients(vec![client]).await?;
        }

        Ok(())
    }

    /// Revoke all existing borrows and close their connections within one
    /// cleanup allowance, including time spent waiting for client locks.
    /// The pool remains reusable; use [`Self::shutdown`] to stop admission.
    pub async fn close_all(&self) -> Result<()> {
        let clients: Vec<_> = {
            // Keep control creation and entry insertion outside this cutoff.
            // Revoke before awaiting any client lock: authentication and
            // commands observe the fence and their supervisors reap children
            // even if a caller retains its Arc or the close future is dropped.
            let controls = self.controls.write().await;
            let mut connections = self.connections.write().await;
            for control in controls.values() {
                control.revoke_borrows();
            }
            connections.drain().map(|(_, entry)| entry.client).collect()
        };

        Self::disconnect_clients(clients).await
    }

    /// Permanently stop pool admission, cancel in-flight and queued work, and
    /// close existing connections. Administrative re-enable cannot reopen a
    /// shut-down pool; a new daemon incarnation must construct a new pool.
    pub async fn shutdown(&self) -> Result<()> {
        self.shutdown.send_replace(true);
        self.close_all().await
    }

    async fn disconnect_clients(clients: Vec<Arc<RwLock<SshClient>>>) -> Result<()> {
        let deadline = Instant::now() + SSH_CLEANUP_TIMEOUT;
        let mut closing = tokio::task::JoinSet::new();
        for client in clients {
            closing.spawn(async move {
                tokio::time::timeout_at(deadline, async { client.write().await.disconnect().await })
                    .await
                    .context("Timed out closing revoked SSH client")?
            });
        }
        let mut failure = None;
        while let Some(result) = closing.join_next().await {
            let result = result
                .context("SSH pool cleanup task failed")
                .and_then(|result| result);
            if let Err(error) = result {
                warn!(%error, "Error closing revoked SSH connection");
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Get the number of active connections.
    pub async fn active_connections(&self) -> usize {
        self.connections.read().await.len()
    }

    /// Run a single command on a worker over a POOLED (warm, reused) connection,
    /// bounded by `command_timeout`.
    ///
    /// This is the entry point daemon subsystems use instead of the throwaway
    /// `SshClient::new().connect()...execute()...disconnect()` dance. It
    /// [`get_or_connect`](Self::get_or_connect)s a live master (validating
    /// liveness on borrow and reconnecting a dead one), runs exactly one command,
    /// and — crucially — does NOT disconnect afterwards, keeping the
    /// ControlMaster warm for the next call. That is the whole point: reuse one
    /// master per worker instead of spawning (and, under the old code, leaking) a
    /// fresh master for every telemetry/health/cleanup poll.
    ///
    /// The per-command timeout is applied via a temporary [`SshOptions`] override
    /// on the pooled client so it does not disturb the pool's shared default
    /// (e.g. a long build vs. a short health probe). The connect timeout and
    /// control-master/persist settings come from the pool's options — except
    /// that Windows workers are ALWAYS non-mux (see [`pooled_client_options`]):
    /// Windows OpenSSH cannot multiplex, so a pooled mux session hangs at the
    /// command stage.
    pub async fn run_with_timeout(
        &self,
        config: &WorkerConfig,
        command: &str,
        command_timeout: Duration,
    ) -> Result<CommandResult> {
        self.run_with_timeout_before(config, command, command_timeout, None)
            .await
    }

    /// Run one control command within the caller's original response deadline.
    /// Admission, liveness, reconnect, queued client locks and execution share
    /// this deadline; per-command timeouts are supplied already scaled.
    pub async fn run_with_timeout_until(
        &self,
        config: &WorkerConfig,
        command: &str,
        command_timeout: Duration,
        deadline: Instant,
    ) -> Result<CommandResult> {
        let deadline = bounded_ssh_deadline(deadline)?;
        self.run_with_timeout_before(config, command, command_timeout, Some(deadline))
            .await
    }

    async fn run_with_timeout_before(
        &self,
        config: &WorkerConfig,
        command: &str,
        command_timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<CommandResult> {
        let probe_timeout =
            pool_liveness_probe_timeout(crate::timing::configured(), Some(command_timeout));
        ssh_operation_before(deadline, async {
            let admission = self
                .worker_control_before(&config.id, deadline)
                .await?
                .admission();
            ensure_ssh_deadline(deadline)?;
            let result = tokio::select! {
                biased;
                () = admission.clone().revoked() => {
                    anyhow::bail!("SSH worker {} is disabled or its pool admission was revoked", config.id)
                }
                result = async {
                    let client = self
                        .get_or_connect_probing_within(config, probe_timeout, deadline)
                        .await?;
                    // Keep the original admission guard through this queued
                    // read, and refuse a late ready lock before command spawn.
                    let guard = client.read().await;
                    ensure_ssh_deadline(deadline)?;
                    guard
                        .execute_with_timeout_before(command, command_timeout, deadline)
                        .await
                } => result,
            };
            anyhow::ensure!(
                admission.is_current(),
                "SSH worker {} pool admission was revoked",
                config.id
            );
            result
        })
        .await
    }
}

impl Default for SshPool {
    fn default() -> Self {
        Self::new(SshOptions::default())
    }
}

#[cfg(test)]
mod capability_probe_tests {
    use super::{capture_control_output, ssh_can_disable_background};
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::time::Instant;

    fn executable_client(body: &str) -> PathBuf {
        let directory = tempfile::tempdir().unwrap().keep();
        let program = directory.join("ssh");
        // Written by a child process: a sibling test's fork must not inherit a
        // write descriptor while this program runs (ETXTBSY).
        crate::testing::write_program(
            &program,
            format!(
                "#!/bin/sh\n\
                 set -eu\n\
                 [ \"$#\" = 5 ] && [ \"$1\" = \"-G\" ] && [ \"$2\" = \"-F\" ] && [ \"$3\" = \"/dev/null\" ] && [ \"$4\" = \"-T\" ] && [ \"$5\" = \"none\" ] || exit 98\n\
                 root=$(dirname \"$0\")\n{body}\n"
            ),
            0o700,
        );
        program
    }

    fn response_client(stdout: &[u8], stderr: &[u8], exit_code: u8) -> PathBuf {
        let program = executable_client(
            "cat \"$root/stdout\"\n\
             cat \"$root/stderr\" >&2\n\
             exit \"$(cat \"$root/exit-code\")\"",
        );
        let directory = program.parent().unwrap();
        std::fs::write(directory.join("stdout"), stdout).unwrap();
        std::fs::write(directory.join("stderr"), stderr).unwrap();
        std::fs::write(directory.join("exit-code"), exit_code.to_string()).unwrap();
        program
    }

    #[tokio::test]
    async fn capability_probe_works_without_temporary_storage() {
        let program = response_client(b"hostname none\nforkafterauthentication no\n", b"", 0);
        let unavailable = program.parent().unwrap().join("not-a-directory");
        std::fs::write(&unavailable, b"cannot contain temporary files").unwrap();
        // Only the disposable test process receives this environment. The
        // shared test runner never changes TMPDIR or races other temp fixtures.
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "ssh::capability_probe_tests::capability_probe_unusable_temporary_storage_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("TMPDIR", &unavailable)
            .env("RCH_TEST_DISKLESS_SSH_PROGRAM", &program);
        let output = capture_control_output(
            &mut command,
            None,
            16 * 1024,
            16 * 1024,
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "diskless capability child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("diskless-capability-verified"),
            "the exact child test must run, not an empty filtered suite"
        );
    }

    #[tokio::test]
    #[ignore = "invoked with an unusable TMPDIR by the parent regression"]
    async fn capability_probe_unusable_temporary_storage_child() {
        assert!(std::env::temp_dir().is_file());
        assert!(tempfile::tempdir().is_err());
        let program = PathBuf::from(std::env::var_os("RCH_TEST_DISKLESS_SSH_PROGRAM").unwrap());
        assert!(
            ssh_can_disable_background(&program, Duration::from_secs(3))
                .await
                .unwrap()
        );
        println!("diskless-capability-verified");
    }

    #[tokio::test]
    async fn capability_probe_accepts_exact_stream_limits() {
        let mut stdout = b"hostname none\nforkafterauthentication no\n".to_vec();
        stdout.resize(65_536, b'\n');
        let program = response_client(&stdout, &vec![b'd'; 65_536], 0);
        assert!(
            ssh_can_disable_background(&program, Duration::from_secs(3))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn capability_probe_rejects_stream_overflow() {
        for stream in ["stdout", "stderr"] {
            let mut stdout = b"hostname none\nforkafterauthentication no\n".to_vec();
            let mut stderr = Vec::new();
            if stream == "stdout" {
                stdout.resize(65_537, b'\n');
            } else {
                stderr.resize(65_537, b'd');
            }
            let program = response_client(&stdout, &stderr, 0);
            let error = ssh_can_disable_background(&program, Duration::from_secs(3))
                .await
                .expect_err("a valid capability prefix must not hide stream overflow");
            assert!(error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::InvalidData)
            }));
            assert!(format!("{error:#}").contains(&format!("{stream} exceeds 65536-byte limit")));
        }
    }

    #[tokio::test]
    async fn capability_probe_rejects_invalid_or_failed_responses() {
        for (stdout, exit_code, expected) in [
            (
                b"hostname none\nforkafterauthentication no\n\xff".as_slice(),
                0,
                "not valid UTF-8",
            ),
            (
                b"forkafterauthentication no\n".as_slice(),
                0,
                "invalid capability response",
            ),
            (
                b"hostname none\nforkafterauthentication no\n".as_slice(),
                23,
                "capability probe failed",
            ),
        ] {
            let program = response_client(stdout, b"", exit_code);
            let error = ssh_can_disable_background(&program, Duration::from_secs(3))
                .await
                .expect_err("malformed or failed probes must not supply capabilities");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[tokio::test]
    async fn capability_probe_accepts_legacy_hostname_only_response() {
        let program = response_client(b"hostname none\n", b"", 0);
        assert!(
            !ssh_can_disable_background(&program, Duration::from_secs(3))
                .await
                .unwrap(),
            "an older client remains usable without the unsupported option"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn capability_probe_times_out_pipe_holder_and_reaps_leader() {
        use rustix::fd::{AsFd, OwnedFd};
        use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};

        struct Processes(OwnedFd, OwnedFd);
        impl Drop for Processes {
            fn drop(&mut self) {
                // Keep failing assertions from leaving the fixture alive.
                let _ = rustix::process::pidfd_send_signal(&self.0, Signal::KILL);
                let _ = rustix::process::pidfd_send_signal(&self.1, Signal::KILL);
            }
        }

        let program = executable_client(
            "sleep 30 &\n\
             proxy=$!\n\
             printf '%s %s' \"$$\" \"$proxy\" > \"$root/ready.tmp\"\n\
             mv \"$root/ready.tmp\" \"$root/ready\"\n\
             i=0\n\
             while [ ! -e \"$root/release\" ] && [ \"$i\" -lt 3000 ]; do\n\
                 sleep 0.01\n\
                 i=$((i + 1))\n\
             done\n\
             printf 'hostname none\\nforkafterauthentication no\\n'",
        );
        let directory = program.parent().unwrap();
        let mut probe = Box::pin(ssh_can_disable_background(&program, Duration::from_secs(5)));
        let identities = tokio::select! {
            result = &mut probe => panic!("probe ended before its fixture was ready: {result:?}"),
            identities = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(text) = std::fs::read_to_string(directory.join("ready")) {
                        break text
                            .split_whitespace()
                            .map(|pid| pid.parse::<i32>().unwrap())
                            .collect::<Vec<_>>();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }) => identities.expect("probe fixture must publish its process identities"),
        };
        assert_eq!(identities.len(), 2);
        let open = |pid| {
            rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap()
        };
        let processes = Processes(open(identities[0]), open(identities[1]));
        let leader = tokio::io::unix::AsyncFd::new(processes.0.as_fd()).unwrap();
        let proxy = tokio::io::unix::AsyncFd::new(processes.1.as_fd()).unwrap();
        std::fs::write(directory.join("release"), b"exit now").unwrap();
        tokio::select! {
            result = &mut probe => panic!("a valid prefix without natural EOF was accepted: {result:?}"),
            exited = tokio::time::timeout(Duration::from_secs(3), leader.readable()) => {
                let _ = exited.expect("probe leader must exit while its descendant holds the pipes").unwrap();
            }
        }
        let error = tokio::time::timeout(Duration::from_secs(6), probe)
            .await
            .expect("capability deadline must bound a pipe-holding descendant")
            .expect_err("a descendant holding the pipe prevents complete capability evidence");
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
        }));
        tokio::time::timeout(Duration::from_secs(3), async {
            let _ = tokio::try_join!(leader.readable(), proxy.readable()).unwrap();
            loop {
                match rustix::process::waitid(
                    WaitId::PidFd(processes.0.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                ) {
                    Err(rustix::io::Errno::CHILD) => break,
                    Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(error) => panic!("observe capability probe reaping: {error}"),
                }
            }
        })
        .await
        .expect("expired probe must stop its descendant and reap its leader");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_guard;

    #[tokio::test]
    async fn bounded_lines_resume_cancelled_reads_without_losing_utf8_or_line_endings() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, input) = tokio::io::duplex(128);
        let mut reader = BoundedLines::new(input, 64);
        for fragment in [b"first ".as_slice(), b"\xf0\x9f".as_slice()] {
            writer.write_all(fragment).await.unwrap();
            let pending = reader.next_line();
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            // Dropping this pending next_line simulates another select arm
            // winning after the reader consumed an incomplete UTF-8 prefix.
        }
        writer
            .write_all(b"\x92\xa1\nsecond\r\nunterminated")
            .await
            .unwrap();
        drop(writer);
        for expected in ["first 💡\n", "second\r\n", "unterminated"] {
            assert_eq!(reader.next_line().await.unwrap().as_deref(), Some(expected));
        }
        assert!(reader.next_line().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn bounded_lines_require_eof_and_enforce_the_complete_line_byte_limit() {
        for (bytes, limit, accepted) in [
            (&b""[..], 0, true),
            (&b"\n"[..], 1, true),
            (&b"abc"[..], 3, true),
            (&b"ab\n"[..], 3, true),
            (&b"abc\n"[..], 3, false),
            (&b"abcd"[..], 3, false),
            (&b"\xff\n"[..], 3, false),
            (&b"\xf0\x9f"[..], 3, false),
        ] {
            let mut reader = BoundedLines::new(bytes, limit);
            let result = reader.next_line().await;
            if accepted {
                assert_eq!(result.unwrap().unwrap_or_default().as_bytes(), bytes);
                assert!(reader.next_line().await.unwrap().is_none());
            } else {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
            }
        }
    }

    #[tokio::test]
    async fn bounded_lines_propagate_io_errors_without_publishing_the_partial_line() {
        struct BrokenInput(bool);
        impl tokio::io::AsyncRead for BrokenInput {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.0 {
                    self.0 = false;
                    buffer.put_slice(b"partial-receipt");
                    std::task::Poll::Ready(Ok(()))
                } else {
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "injected stream failure",
                    )))
                }
            }
        }
        let mut reader = BoundedLines::new(BrokenInput(true), 64);
        assert_eq!(
            reader.next_line().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset,
        );
    }

    #[tokio::test]
    async fn output_preview_caps_utf8_without_suppressing_later_complete_receipts() {
        let input = "αβγδεζηθικλμνξοπρστυφχψω\nmore diagnostics\nRCH_CONTROL_RECEIPT\n";
        for limit in [0, 1, 25, 32, input.len() - 1, input.len()] {
            let mut reader = BoundedLines::new(input.as_bytes(), 128);
            let mut preview = OutputPreview::new(limit);
            let mut callbacks = Vec::new();
            while let Some(line) = reader.next_line().await.unwrap() {
                preview.push(&line);
                callbacks.push(line);
            }
            assert_eq!(callbacks.concat(), input);
            assert_eq!(callbacks.last().unwrap(), "RCH_CONTROL_RECEIPT\n");
            let retained = preview.into_string();
            assert!(retained.len() <= limit);
            if limit == input.len() {
                assert_eq!(retained, input);
            } else if limit >= "\n...[output truncated]...\n".len() {
                assert!(retained.ends_with("\n...[output truncated]...\n"));
            }
        }
    }

    #[test]
    fn output_preview_never_completes_a_truncated_control_receipt_prefix() {
        const RECEIPT: &str = "RCH_CONTROL_RECEIPT";
        const TRUNCATED: &str = "\n...[output truncated]...\n";
        let limit = RECEIPT.len() + TRUNCATED.len();
        for already_retained in [false, true] {
            let mut preview = OutputPreview::new(limit);
            if already_retained {
                preview.push(&format!("{RECEIPT}-not-a-receipt\n"));
                preview.push(&"x".repeat(limit + 1));
            } else {
                preview.push(&format!("{RECEIPT}{}\n", "x".repeat(limit + 1)));
            }
            let retained = preview.into_string();
            assert!(retained.len() <= limit);
            assert!(retained.ends_with(TRUNCATED));
            assert!(
                retained.lines().all(|line| line != RECEIPT),
                "truncation must not manufacture a complete receipt: {retained:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bounded_lines_overflow_stops_the_owned_transport_and_pipe_holding_proxy() {
        use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};
        use std::os::fd::{AsFd, OwnedFd};

        struct Processes(OwnedFd, OwnedFd);
        impl Drop for Processes {
            fn drop(&mut self) {
                let _ = rustix::process::pidfd_send_signal(&self.1, Signal::KILL);
                let _ = rustix::process::pidfd_send_signal(&self.0, Signal::KILL);
            }
        }
        let directory = tempfile::tempdir().unwrap().keep();
        let ready = directory.join("ready");
        let release = directory.join("release");
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                "sleep 30 &\n\
                 desc=$!\n\
                 printf '%s %s' \"$$\" \"$desc\" > \"$1.pending\"\n\
                 mv \"$1.pending\" \"$1\"\n\
                 i=0\n\
                 while [ ! -e \"$2\" ] && [ \"$i\" -lt 3000 ]; do\n\
                     sleep 0.01\n\
                     i=$((i + 1))\n\
                 done\n\
                 dd if=/dev/zero bs=129 count=1 2>/dev/null | tr '\\0' 'x'\n\
                 exec sleep 30\n",
                "sh",
            ])
            .arg(&ready)
            .arg(&release)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut process = OwnedProcessGroup::spawn(&mut command).unwrap();
        let mut reader = BoundedLines::new(process.take_stdout().unwrap(), 128);
        let identities = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&ready) {
                    break text
                        .split_whitespace()
                        .map(|pid| pid.parse::<i32>().unwrap())
                        .collect::<Vec<_>>();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("owned transport fixture must publish its process identities");
        let open = |pid| {
            rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap()
        };
        let processes = Processes(open(identities[0]), open(identities[1]));
        let leader = tokio::io::unix::AsyncFd::new(processes.0.as_fd()).unwrap();
        let proxy = tokio::io::unix::AsyncFd::new(processes.1.as_fd()).unwrap();
        std::fs::write(&release, b"emit").unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), reader.next_line())
            .await
            .expect("an overlong line must fail without waiting for EOF")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        drop(reader);
        drop(process);
        tokio::time::timeout(Duration::from_secs(3), async {
            let _ = tokio::try_join!(leader.readable(), proxy.readable()).unwrap();
            loop {
                match rustix::process::waitid(
                    WaitId::PidFd(processes.0.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                ) {
                    Err(rustix::io::Errno::CHILD) => break,
                    Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(error) => panic!("observe streaming transport reaping: {error}"),
                }
            }
        })
        .await
        .expect("failed capture must terminate its proxy and reap its leader");
    }

    #[tokio::test]
    async fn control_capture_drains_both_outputs_while_uploading() {
        let input = vec![0x80; 512 * 1024];
        let expected_input = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(expected_input.path(), &input).unwrap();
        for ownership in [
            ControlCaptureOwnership::ProcessGroup,
            ControlCaptureOwnership::InheritedGroup,
        ] {
            let limit = 256 * 1024;
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    "LC_ALL=C dd if=/dev/zero bs=4096 count=64 2>/dev/null | LC_ALL=C tr '\\0' '\\376'\n\
                     LC_ALL=C dd if=/dev/zero bs=4096 count=64 2>/dev/null | LC_ALL=C tr '\\0' '\\377' >&2\n\
                     if cmp -s - \"$1\"; then exit 17; else exit 23; fi\n",
                    "sh",
                ])
                .arg(expected_input.path());
            let output = capture_control_output_with_ownership(
                &mut command,
                Some(&input),
                limit,
                limit,
                Instant::now() + Duration::from_secs(10),
                ownership,
            )
            .await
            .expect("peer output must drain before the peer starts reading input");
            assert_eq!(output.status.code(), Some(17));
            assert_eq!(output.stdout, vec![0xfe; limit]);
            assert_eq!(output.stderr, vec![0xff; limit]);
        }
    }

    #[tokio::test]
    async fn control_capture_requires_complete_input_upload() {
        let mut command = tokio::process::Command::new("sh");
        command.args(["-c", "exec 0<&-; printf 'receipt\\n'"]);
        let input = vec![b'x'; 512 * 1024];
        let error = capture_control_output(
            &mut command,
            Some(&input),
            128,
            128,
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .expect_err("a receipt cannot hide a broken script upload");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn control_capture_rejects_expiry_and_invalid_limits_before_spawn() {
        let directory = tempfile::tempdir().unwrap().keep();
        let marker = directory.join("started");
        for ownership in [
            ControlCaptureOwnership::ProcessGroup,
            ControlCaptureOwnership::InheritedGroup,
        ] {
            for (stdout, stderr, budget, expected) in [
                (0, 0, Duration::ZERO, std::io::ErrorKind::TimedOut),
                (
                    usize::MAX,
                    0,
                    Duration::from_secs(10),
                    std::io::ErrorKind::InvalidInput,
                ),
                (
                    0,
                    usize::MAX,
                    Duration::from_secs(10),
                    std::io::ErrorKind::InvalidInput,
                ),
            ] {
                let mut command = tokio::process::Command::new("sh");
                command
                    .args(["-c", "printf started > \"$1\"", "sh"])
                    .arg(&marker);
                let error = capture_control_output_with_ownership(
                    &mut command,
                    None,
                    stdout,
                    stderr,
                    Instant::now() + budget,
                    ownership,
                )
                .await
                .unwrap_err();
                assert_eq!(error.kind(), expected);
                assert!(!marker.exists(), "invalid control capture must not spawn");
            }
        }
    }

    #[tokio::test]
    async fn supervised_capture_keeps_the_outer_group_without_changing_transport_ownership() {
        let parent_group = rustix::process::getpgrp().as_raw_nonzero().get();
        for inherited in [false, true] {
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                // An earlier builder setting must not silently defeat either
                // API's ownership. The APIs explicitly select their own mode.
                .process_group(if inherited { 0 } else { parent_group })
                .args(["-c", "ps -o pid=,pgid= -p \"$$\""]);
            let deadline = Instant::now() + Duration::from_secs(5);
            let output = if inherited {
                capture_supervised_output_inherited_group(&mut command, None, 128, 128, deadline)
                    .await
            } else {
                capture_control_output(&mut command, None, 128, 128, deadline).await
            }
            .unwrap();
            assert!(output.status.success());
            let identities = std::str::from_utf8(&output.stdout)
                .unwrap()
                .split_whitespace()
                .map(|word| word.parse::<i32>().unwrap())
                .collect::<Vec<_>>();
            let [pid, group] = identities.as_slice() else {
                panic!("invalid process identity fixture: {identities:?}");
            };
            if inherited {
                assert_eq!(*group, parent_group);
                assert_ne!(pid, group);
            } else {
                assert_eq!(pid, group);
                assert_ne!(*group, parent_group);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn supervised_capture_timeout_overflow_and_drop_stop_only_the_owned_child() {
        use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};
        use std::os::fd::{AsFd, OwnedFd};

        struct Process(OwnedFd);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = rustix::process::pidfd_send_signal(&self.0, Signal::KILL);
            }
        }

        for mode in ["timeout", "overflow", "drop"] {
            let directory = tempfile::tempdir().unwrap().keep();
            let ready = directory.join("ready");
            let release = directory.join("release");
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    "ps -o pid=,pgid= -p \"$$\" > \"$1.pending\"\n\
                     mv \"$1.pending\" \"$1\"\n\
                     i=0\n\
                     while [ ! -e \"$2\" ] && [ \"$i\" -lt 3000 ]; do\n\
                         sleep 0.01\n\
                         i=$((i + 1))\n\
                     done\n\
                     dd if=/dev/zero bs=129 count=1 2>/dev/null | tr '\\0' 'x'\n\
                     exec sleep 30\n",
                    "sh",
                ])
                .arg(&ready)
                .arg(&release);
            let mut capture = Box::pin(capture_supervised_output_inherited_group(
                &mut command,
                None,
                128,
                128,
                Instant::now() + Duration::from_secs(5),
            ));
            let identities = tokio::time::timeout(Duration::from_secs(4), async {
                loop {
                    tokio::select! {
                        result = &mut capture => panic!("fixture exited before readiness: {result:?}"),
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                    if let Ok(text) = std::fs::read_to_string(&ready) {
                        break text
                            .split_whitespace()
                            .map(|word| word.parse::<i32>().unwrap())
                            .collect::<Vec<_>>();
                    }
                }
            })
            .await
            .expect("supervised capture must publish its exact child identity");
            assert_eq!(identities.len(), 2);
            assert_eq!(
                identities[1],
                rustix::process::getpgrp().as_raw_nonzero().get()
            );
            let process = Process(
                rustix::process::pidfd_open(
                    Pid::from_raw(identities[0]).unwrap(),
                    PidfdFlags::empty(),
                )
                .unwrap(),
            );
            let stopped = tokio::io::unix::AsyncFd::new(process.0.as_fd()).unwrap();
            if mode == "drop" {
                drop(capture);
            } else {
                if mode == "overflow" {
                    std::fs::write(&release, b"emit").unwrap();
                }
                let error = capture.await.unwrap_err();
                assert_eq!(
                    error.kind(),
                    if mode == "timeout" {
                        std::io::ErrorKind::TimedOut
                    } else {
                        std::io::ErrorKind::InvalidData
                    }
                );
            }
            tokio::time::timeout(Duration::from_secs(3), async {
                let _ = stopped.readable().await.unwrap();
                loop {
                    match rustix::process::waitid(
                        WaitId::PidFd(process.0.as_fd()),
                        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                    ) {
                        Err(rustix::io::Errno::CHILD) => break,
                        Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                        Err(error) => panic!("inspect supervised child reaping: {error}"),
                    }
                }
            })
            .await
            .expect("interrupted capture must stop and reap its exact child");
            assert_eq!(
                rustix::process::getpgrp().as_raw_nonzero().get(),
                identities[1],
                "capture must leave its caller's group unchanged"
            );
        }
    }

    #[tokio::test]
    async fn control_stream_requires_eof_within_its_exact_limit() {
        for (bytes, limit) in [
            (&b""[..], 0),
            (&b"x"[..], 0),
            (&b"\x00\xff\x80"[..], 3),
            (&b"\x00\xff\x80x"[..], 3),
        ] {
            let result =
                read_control_stream(bytes, "stdout", control_output_buffer(limit).unwrap()).await;
            if bytes.len() <= limit {
                assert_eq!(result.unwrap(), bytes);
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("stdout"));
            }
        }
    }
    #[tokio::test]
    async fn command_output_preserves_complete_bytes_and_reports_real_overflow() {
        const MARKER: &str = "\n...[output truncated]...\n";
        for text in [String::new(), "complete\n".to_string(), "x".repeat(64)] {
            assert_eq!(
                read_command_output(text.as_bytes(), 64).await.unwrap(),
                text,
                "a complete response, including the exact limit, is not truncated"
            );
        }
        for text in [
            format!("ok\n{}", "x".repeat(100)),
            format!("ok\n{}", "€".repeat(25)),
        ] {
            let output = read_command_output(text.as_bytes(), 64).await.unwrap();
            assert_eq!(output, format!("ok\n{MARKER}"));
            assert!(output.len() <= 64);
        }
        let malformed = read_command_output(b"bad\xff\n".as_slice(), 64)
            .await
            .unwrap_err();
        assert_eq!(malformed.kind(), std::io::ErrorKind::InvalidData);
        let mut malformed_overflow = b"bad\xff\n".to_vec();
        malformed_overflow.extend_from_slice(&[b'x'; 100]);
        assert_eq!(
            read_command_output(malformed_overflow.as_slice(), 64)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData,
            "truncating a preview must not hide invalid captured UTF-8"
        );
    }

    #[tokio::test]
    async fn command_output_requires_eof_after_preview_limit() {
        use tokio::io::AsyncWriteExt as _;

        let (mut writer, reader) = tokio::io::duplex(256);
        writer.write_all(&[b'x'; 129]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(25), read_command_output(reader, 64),)
                .await
                .is_err(),
            "a full preview is not EOF while a writer still owns its pipe"
        );
        drop(writer);
    }

    #[tokio::test]
    async fn command_output_drains_real_stdout_and_stderr_before_waiting() {
        let directory = tempfile::tempdir().unwrap().keep();
        let finished = directory.join("finished");
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"set -eu
i=0
while [ "$i" -lt 16384 ]; do
    printf 'stdout payload 01234567890123456789012345678901234567890123456789\n'
    printf 'stderr payload 01234567890123456789012345678901234567890123456789\n' >&2
    i=$((i + 1))
done
printf 'complete\n' > "$1"
exit 37
"#,
                "rch-output-fixture",
            ])
            .arg(&finished)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = OwnedProcessGroup::spawn(&mut command).unwrap();
        let stdout = child.take_stdout().unwrap();
        let stderr = child.take_stderr().unwrap();
        let (stdout, stderr, status) = tokio::time::timeout(Duration::from_secs(10), async {
            let (stdout, stderr) = tokio::try_join!(
                read_command_output(stdout, 128),
                read_command_output(stderr, 128),
            )?;
            let status = child.wait().await?;
            Ok::<_, std::io::Error>((stdout, stderr, status))
        })
        .await
        .expect("both over-limit native pipes must drain without deadlock")
        .unwrap();
        assert_eq!(
            status.code(),
            Some(37),
            "preserve the command's actual exit"
        );
        assert_eq!(std::fs::read(&finished).unwrap(), b"complete\n");
        for (output, prefix) in [(stdout, "stdout payload"), (stderr, "stderr payload")] {
            assert!(output.starts_with(prefix));
            assert!(output.ends_with("\n...[output truncated]...\n"));
            assert!(output.len() <= 128);
        }
    }

    #[test]
    fn test_command_result_success() {
        let _guard = test_guard!();
        let result = CommandResult {
            exit_code: 0,
            stdout: "output".to_string(),
            stderr: String::new(),
            duration_ms: 100,
        };
        assert!(result.success());

        let failed = CommandResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: "error".to_string(),
            duration_ms: 50,
        };
        assert!(!failed.success());
    }

    #[test]
    fn test_ssh_options_default() {
        let _guard = test_guard!();
        let options = SshOptions::default();
        assert_eq!(options.connect_timeout, Duration::from_secs(10));
        assert_eq!(options.command_timeout, Duration::from_secs(300));
        assert!(options.server_alive_interval.is_none());
        assert!(options.control_persist_idle.is_none());
        assert!(!options.control_master);
    }

    #[test]
    fn test_ssh_client_creation() {
        let _guard = test_guard!();
        let config = WorkerConfig {
            id: WorkerId::new("test-worker"),
            host: "192.168.1.100".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            remote_base: None,
        };

        let client = SshClient::new(config.clone(), SshOptions::default());
        assert_eq!(client.worker_id().as_str(), "test-worker");
        assert!(!client.is_connected());
    }

    #[test]
    fn test_expected_health_check_output_accepts_sentinel_as_last_line() {
        let _guard = test_guard!();

        assert!(is_expected_health_check_output("ok\n"));
        assert!(is_expected_health_check_output("login banner\nok\n"));
        assert!(!is_expected_health_check_output(""));
        assert!(!is_expected_health_check_output("not ok\n"));
        assert!(!is_expected_health_check_output("ok\npost-command noise\n"));
    }

    fn worker_config(id: &str, host: &str, user: &str, identity_file: &str) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: host.to_string(),
            user: user.to_string(),
            identity_file: identity_file.to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    #[test]
    fn test_ssh_client_configured_for_ignores_scheduling_fields() {
        let _guard = test_guard!();
        let config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");
        let client = SshClient::new(config.clone(), SshOptions::default());

        let mut scheduling_only_change = config;
        scheduling_only_change.total_slots = 16;
        scheduling_only_change.priority = 250;
        scheduling_only_change.tags = vec!["rust".to_string(), "gpu".to_string()];

        assert!(client.is_configured_for(&scheduling_only_change));
    }

    #[test]
    fn test_ssh_client_configured_for_detects_endpoint_changes() {
        let _guard = test_guard!();
        let config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");
        let client = SshClient::new(config, SshOptions::default());

        assert!(!client.is_configured_for(&worker_config(
            "worker-a",
            "192.168.1.101",
            "ubuntu",
            "~/.ssh/id_rsa",
        )));
        assert!(!client.is_configured_for(&worker_config(
            "worker-a",
            "192.168.1.100",
            "admin",
            "~/.ssh/id_rsa",
        )));
        assert!(!client.is_configured_for(&worker_config(
            "worker-a",
            "192.168.1.100",
            "ubuntu",
            "~/.ssh/other_key",
        )));
    }

    #[test]
    fn pool_reuse_probe_scales_once_and_respects_effective_command_allowance() {
        for (scale, seconds) in [(1.0, 10), (1.5, 15), (2.0, 20), (10.0, 100)] {
            let scale = crate::timing::TimingScale::try_from(scale).unwrap();
            let expected = Duration::from_secs(seconds);
            assert_eq!(pool_liveness_probe_timeout(scale, None), expected);
            assert_eq!(
                pool_liveness_probe_timeout(scale, Some(Duration::MAX)),
                expected
            );
            assert_eq!(
                pool_liveness_probe_timeout(scale, Some(Duration::from_secs(7))),
                Duration::from_secs(7),
                "an already-effective shorter command allowance is not scaled again"
            );
        }
        assert_eq!(
            pool_liveness_probe_timeout(
                crate::timing::TimingScale::try_from(10.0).unwrap(),
                Some(Duration::from_secs(25)),
            ),
            Duration::from_secs(25),
            "a loaded mux must not retain the former fixed ten-second limit"
        );
    }

    async fn assert_ssh_operation_pending<F: std::future::Future>(
        mut operation: std::pin::Pin<&mut F>,
    ) {
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn expired_pool_borrows_do_not_create_entries_after_queued_admission() {
        for run_command in [false, true] {
            for block_controls in [false, true] {
                for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                    let pool = SshPool::default();
                    let config = worker_config("queued", "unreachable.invalid", "builder", "");
                    let controls = if block_controls {
                        Some(pool.controls.write().await)
                    } else {
                        None
                    };
                    let connections = if block_controls {
                        None
                    } else {
                        Some(pool.connections.write().await)
                    };
                    let budget = Duration::from_secs(2);
                    let deadline = Instant::now() + budget;
                    let operation = async {
                        if run_command {
                            pool.run_with_timeout_until(
                                &config,
                                "echo must-not-run",
                                Duration::MAX,
                                deadline,
                            )
                            .await
                            .map(|_| ())
                        } else {
                            pool.get_or_connect_until(&config, deadline)
                                .await
                                .map(|_| ())
                        }
                    };
                    tokio::pin!(operation);
                    assert_ssh_operation_pending(operation.as_mut()).await;
                    tokio::time::advance(budget + lateness).await;
                    drop(controls);
                    drop(connections);
                    let error = operation.await.unwrap_err();
                    assert!(
                        format!("{error:#}").contains("deadline exceeded"),
                        "{error:#}"
                    );
                    assert!(is_retryable_transport_error(&error));
                    assert!(pool.connections.read().await.is_empty());
                    if block_controls {
                        assert!(
                            pool.controls.read().await.is_empty(),
                            "expired admission must not mutate the control cache"
                        );
                    }
                    let entry = pool.get_or_create_client_entry(&config).await;
                    assert!(!entry.read().await.is_connected());
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_pool_retarget_does_not_replace_old_entry_after_cache_write_wait() {
        for run_command in [false, true] {
            let pool = SshPool::default();
            let old_config = worker_config("retarget", "old.invalid", "builder", "");
            let new_config = worker_config("retarget", "new.invalid", "builder", "");
            let old = pool.get_or_create_client_entry(&old_config).await;
            // Readers may inspect the old entry, but replacing it must queue.
            let cache = pool.connections.read().await;
            let budget = Duration::from_secs(2);
            let deadline = Instant::now() + budget;
            let operation = async {
                if run_command {
                    pool.run_with_timeout_until(
                        &new_config,
                        "echo must-not-run",
                        Duration::from_secs(30),
                        deadline,
                    )
                    .await
                    .map(|_| ())
                } else {
                    pool.get_or_connect_until(&new_config, deadline)
                        .await
                        .map(|_| ())
                }
            };
            tokio::pin!(operation);
            assert_ssh_operation_pending(operation.as_mut()).await;
            tokio::time::advance(budget).await;
            drop(cache);
            assert!(operation.await.is_err());
            assert!(Arc::ptr_eq(
                &pool
                    .connections
                    .read()
                    .await
                    .get(&old_config.id)
                    .unwrap()
                    .client,
                &old,
            ));
            let fresh = pool
                .get_or_create_client_entry_before(
                    &new_config,
                    Some(Instant::now() + Duration::from_secs(1)),
                )
                .await
                .unwrap();
            assert!(!Arc::ptr_eq(&old, &fresh));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ssh_control_deadline_rejects_late_ready_results_and_caps_extreme_allowances() {
        let now = Instant::now();
        assert_eq!(
            bounded_ssh_deadline(now + Duration::from_secs(7200)).unwrap(),
            now + crate::timing::MAX_CONTROL_TIMEOUT,
        );
        assert_eq!(bounded_ssh_deadline(now).unwrap(), now);
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let (ready, release) = tokio::sync::oneshot::channel::<()>();
            let budget = Duration::from_secs(2);
            let operation = ssh_operation_before(Some(Instant::now() + budget), async {
                release.await.unwrap();
                Ok(())
            });
            tokio::pin!(operation);
            assert_ssh_operation_pending(operation.as_mut()).await;
            tokio::time::advance(budget + lateness).await;
            ready.send(()).unwrap();
            let error = operation.await.unwrap_err();
            assert!(is_retryable_transport_error(&error));
        }

        let mut client = SshClient::new(
            worker_config("expired", "unreachable.invalid", "builder", ""),
            SshOptions::default(),
        );
        let error = client.connect_until(Instant::now()).await.unwrap_err();
        assert!(is_connection_error(&error));
        assert!(is_retryable_transport_error(&error));
        assert!(!client.is_connected());
        let error = client
            .execute_with_timeout_until("echo must-not-run", Duration::MAX, Instant::now())
            .await
            .unwrap_err();
        assert!(is_retryable_transport_error(&error));
    }

    #[tokio::test]
    async fn test_ssh_pool_reuses_matching_disconnected_entry() {
        let _guard = test_guard!();
        let pool = SshPool::default();
        let config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");

        let first = pool.get_or_create_client_entry(&config).await;
        let second = pool.get_or_create_client_entry(&config).await;

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(pool.active_connections().await, 1);
    }

    #[tokio::test]
    async fn test_ssh_pool_reuses_single_entry_and_close_all_drops_to_zero() {
        // Leak guard: repeated borrows of the SAME worker must reuse ONE pool
        // entry (one warm master, not one-per-call), and close_all() must empty
        // the pool. Uses the entry-creation path (get_or_create_client_entry) so
        // the test needs no live SSH host; get_or_connect layers only a liveness
        // probe + reconnect on top of this same entry map.
        let _guard = test_guard!();
        let options = SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let pool = SshPool::new(options);
        let config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");

        for _ in 0..5 {
            let _entry = pool.get_or_create_client_entry(&config).await;
        }
        assert_eq!(
            pool.active_connections().await,
            1,
            "repeated borrows of one worker must reuse a single pool entry"
        );

        pool.close_all().await.expect("close_all should succeed");
        assert_eq!(
            pool.active_connections().await,
            0,
            "close_all must drop all pooled connections"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pool_close_all_uses_one_deadline_for_borrowed_clients() {
        let pool = SshPool::default();
        let mut borrowed = Vec::new();
        for index in 0..4 {
            let config = worker_config(
                &format!("worker-{index}"),
                "unreachable.invalid",
                "builder",
                "",
            );
            let entry = pool.get_or_create_client_entry(&config).await;
            borrowed.push(entry.read_owned().await);
        }
        let started = Instant::now();
        assert!(pool.close_all().await.is_err());
        assert_eq!(
            started.elapsed(),
            SSH_CLEANUP_TIMEOUT,
            "retained locks must share one cleanup budget, not one per worker"
        );
        assert_eq!(pool.active_connections().await, 0);
        for client in borrowed {
            assert!(!client.pool_admission.as_ref().unwrap().is_current());
        }
    }

    #[test]
    fn test_pool_options_map_to_bounded_idle_persist() {
        // Leak guard: the pool's mux options must map to a BOUNDED
        // ControlPersist=IdleFor(60), never Closed/Forever. control_persist_mode
        // is the single decision point configure_builder uses.
        let _guard = test_guard!();
        assert_eq!(
            control_persist_mode(true, Some(Duration::from_secs(60))),
            ControlPersistMode::IdleFor(NonZeroUsize::new(60).unwrap()),
            "pool mux options must keep a warm master for a bounded idle window"
        );
    }

    // ======================================================================
    // Windows workers never get pooled ControlMaster (bd-wgbx9)
    // ======================================================================

    fn windows_worker_config(id: &str) -> WorkerConfig {
        let mut config = worker_config(id, "100.68.2.11", "jeffr", "~/.ssh/surfacebookje_key");
        config.tags = vec!["rust".to_string(), crate::types::os_tag("windows")];
        config
    }

    #[test]
    fn test_pooled_options_disable_control_master_for_windows_workers() {
        // Regression (bd-wgbx9): Windows OpenSSH has no ControlMaster — a
        // pooled mux session hangs at the command stage ("Failed to wait for
        // command completion") and the worker is falsely marked unreachable
        // while fresh one-shot SSH succeeds. Whatever the pool's global
        // options say, a Windows worker's pooled client must be non-mux.
        let _guard = test_guard!();
        let pool_mux = SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let config = windows_worker_config("wsurf");

        let effective = pooled_client_options(&pool_mux, &config);
        assert!(
            !effective.control_master,
            "a Windows worker must never get a pooled ControlMaster"
        );
        // The override must be surgical: everything else stays verbatim.
        // control_persist_idle is left as-is because it is inert once mux is
        // off (control_persist_mode only reads it when control_master is true).
        assert_eq!(effective.connect_timeout, pool_mux.connect_timeout);
        assert_eq!(effective.command_timeout, pool_mux.command_timeout);
        assert_eq!(
            effective.server_alive_interval,
            pool_mux.server_alive_interval
        );
        assert_eq!(
            effective.control_persist_idle,
            pool_mux.control_persist_idle
        );
        assert_eq!(effective.known_hosts, pool_mux.known_hosts);

        // A pool that already disabled mux stays disabled.
        let pool_plain = SshOptions {
            control_master: false,
            ..pool_mux
        };
        assert!(!pooled_client_options(&pool_plain, &config).control_master);

        // declared_os normalizes case: `os = "Windows"` in workers.toml is the
        // same reserved tag and must disable mux too.
        let mut mixed_case = windows_worker_config("wsurf-2");
        mixed_case.tags = vec![crate::types::os_tag("Windows")];
        assert!(!pooled_client_options(&pool_mux, &mixed_case).control_master);
    }

    #[test]
    fn test_pooled_options_keep_pool_options_verbatim_for_non_windows_workers() {
        // Linux/unlabelled workers keep the pool's options VERBATIM — the
        // override must not degrade warm-master reuse for the rest of the
        // fleet, under either a mux or a hypothetical non-mux pool.
        let _guard = test_guard!();
        let pool_mux = SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let linux = worker_config("contabo-a", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let unlabelled = worker_config("contabo-b", "1.2.3.5", "root", "~/.ssh/id_rsa");

        for config in [&linux, &unlabelled] {
            let effective = pooled_client_options(&pool_mux, config);
            assert!(
                effective.control_master,
                "non-Windows workers keep the pool's mux setting"
            );
            assert_eq!(
                effective.control_persist_idle,
                pool_mux.control_persist_idle
            );
        }

        let pool_plain = SshOptions {
            control_master: false,
            ..pool_mux
        };
        for config in [&linux, &unlabelled] {
            assert!(!pooled_client_options(&pool_plain, config).control_master);
        }
    }

    #[tokio::test]
    async fn test_pool_entry_for_windows_worker_is_never_mux() {
        // End-to-end at the pool layer: the daemon's health pool and shared
        // build/telemetry pool both construct per-worker clients via
        // get_or_create_client_entry with pool-global mux options — the
        // Windows entry must come out non-mux. Uses the entry-creation path
        // (like the other pool tests) so no live SSH host is needed.
        let _guard = test_guard!();
        let pool = SshPool::new(SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let config = windows_worker_config("wsurf");

        let entry = pool.get_or_create_client_entry(&config).await;
        let guard = entry.read().await;
        assert!(
            !guard.options.control_master,
            "pooled entry for a Windows worker must be non-mux"
        );
        // The inert companion setting is untouched, proving the override was
        // surgical rather than a blanket options reset.
        assert_eq!(
            guard.options.control_persist_idle,
            Some(Duration::from_secs(60))
        );
    }

    #[tokio::test]
    async fn test_pool_entry_for_linux_worker_keeps_mux() {
        let _guard = test_guard!();
        let pool = SshPool::new(SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let config = worker_config("contabo-a", "1.2.3.4", "root", "~/.ssh/id_rsa");

        let entry = pool.get_or_create_client_entry(&config).await;
        let guard = entry.read().await;
        assert!(
            guard.options.control_master,
            "pooled entry for a Linux worker must keep the pool's mux setting"
        );
    }

    #[tokio::test]
    async fn test_ssh_pool_replaces_stale_entry_when_endpoint_changes() {
        let _guard = test_guard!();
        let pool = SshPool::default();
        let old_config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");
        let new_config = worker_config("worker-a", "192.168.1.101", "admin", "~/.ssh/new_key");

        let stale = pool.get_or_create_client_entry(&old_config).await;
        let replacement = pool.get_or_create_client_entry(&new_config).await;

        assert!(!Arc::ptr_eq(&stale, &replacement));
        assert_eq!(pool.active_connections().await, 1);

        let replacement_guard = replacement.read().await;
        assert!(replacement_guard.is_configured_for(&new_config));
    }

    #[tokio::test]
    async fn test_ssh_pool_retarget_does_not_wait_for_old_authentication_lock() {
        let _guard = test_guard!();
        let pool = SshPool::default();
        let old_config = worker_config("worker-a", "old-endpoint", "builder", "~/.ssh/id_rsa");
        let new_config = worker_config("worker-a", "new-endpoint", "builder", "~/.ssh/id_rsa");
        let old = pool.get_or_create_client_entry(&old_config).await;
        let authenticating = old.write().await;
        let unchanged = tokio::time::timeout(
            Duration::from_millis(100),
            pool.get_or_create_client_entry(&old_config),
        )
        .await
        .expect("immutable identity lookup must not wait on authentication");
        assert!(Arc::ptr_eq(&old, &unchanged));
        let replacement = tokio::time::timeout(
            Duration::from_millis(100),
            pool.get_or_create_client_entry(&new_config),
        )
        .await
        .expect("new endpoint must not wait on the old endpoint's authentication");
        assert!(!Arc::ptr_eq(&old, &replacement));
        assert_eq!(pool.active_connections().await, 1);
        assert!(replacement.read().await.is_configured_for(&new_config));
        drop(authenticating);
    }

    #[tokio::test]
    async fn test_ssh_pool_os_transition_replaces_transport_but_case_and_scheduling_reuse() {
        let _guard = test_guard!();
        let pool = SshPool::new(SshOptions {
            control_master: true,
            ..Default::default()
        });
        let mut config = worker_config("worker-a", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let unlabelled = pool.get_or_create_client_entry(&config).await;
        config.tags.push(crate::types::os_tag("windows"));
        let windows = pool.get_or_create_client_entry(&config).await;
        assert!(!Arc::ptr_eq(&unlabelled, &windows));
        {
            let client = windows.read().await;
            assert!(prefers_system_ssh(&client.config));
            assert!(!client.options.control_master);
        }

        config.tags = vec!["gpu".into(), "os: WiNdOwS ".into()];
        config.total_slots += 1;
        config.priority += 1;
        let reused = pool.get_or_create_client_entry(&config).await;
        assert!(Arc::ptr_eq(&windows, &reused));

        config.tags = vec![crate::types::os_tag("linux")];
        let linux = pool.get_or_create_client_entry(&config).await;
        assert!(!Arc::ptr_eq(&windows, &linux));
        {
            let client = linux.read().await;
            assert!(!prefers_system_ssh(&client.config));
            assert!(client.options.control_master);
        }
        // Existing borrowers retain their original transport while the pool
        // exposes only the replacement to subsequent requests.
        assert!(prefers_system_ssh(&windows.read().await.config));
        assert!(unlabelled.read().await.options.control_master);
        assert_eq!(pool.active_connections().await, 1);

        config.tags.clear();
        let removed = pool.get_or_create_client_entry(&config).await;
        assert!(!Arc::ptr_eq(&linux, &removed));
        assert!(removed.read().await.options.control_master);
        assert_eq!(pool.active_connections().await, 1);
    }

    #[tokio::test]
    async fn test_health_check_reports_not_alive_without_session() {
        // get_or_connect's liveness probe relies on health_check() returning a
        // non-true value (without erroring) for a client that has no live
        // session, so a dead/empty pooled entry is reconnected rather than
        // falsely handed back as "reused". execute() errors "Not connected",
        // which health_check() maps to Ok(false).
        let _guard = test_guard!();
        let config = worker_config("worker-a", "192.168.1.100", "ubuntu", "~/.ssh/id_rsa");
        let client = SshClient::new(config, SshOptions::default());
        assert!(!client.is_connected());
        let alive = client
            .health_check()
            .await
            .expect("health_check maps execution errors to Ok(false), never Err");
        assert!(!alive, "a client with no session must not report as alive");
    }

    #[test]
    fn test_build_env_prefix_quotes_and_rejects() {
        let _guard = test_guard!();
        let mut env = HashMap::new();
        env.insert("RUSTFLAGS".to_string(), "-C target-cpu=native".to_string());
        env.insert("QUOTED".to_string(), "a'b".to_string());
        env.insert("BADVAL".to_string(), "line1\nline2".to_string());

        let allowlist = vec![
            "RUSTFLAGS".to_string(),
            "QUOTED".to_string(),
            "MISSING".to_string(),
            "BADVAL".to_string(),
            "BAD=KEY".to_string(),
        ];

        let prefix = build_env_prefix(&allowlist, |key| env.get(key).cloned());

        assert!(prefix.prefix.contains("RUSTFLAGS='-C target-cpu=native'"));
        // shell_escape uses '\'' style (end string, escaped quote, start string)
        assert!(prefix.prefix.contains("QUOTED='a'\\''b'"));
        assert!(!prefix.prefix.contains("MISSING="));
        assert!(!prefix.prefix.contains("BADVAL="));
        assert!(prefix.rejected.contains(&"BADVAL".to_string()));
        assert!(prefix.rejected.contains(&"BAD=KEY".to_string()));
        assert_eq!(
            prefix.applied,
            vec!["RUSTFLAGS".to_string(), "QUOTED".to_string()]
        );
    }

    // ==========================================================================
    // Proptest: SSH command escaping with special chars (bd-2elj)
    // ==========================================================================

    mod proptest_ssh_escaping {
        use super::*;
        use proptest::prelude::*;
        use std::collections::HashMap;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1000))]

            // Test 1: is_valid_env_key never panics on arbitrary strings
            #[test]
            fn test_is_valid_env_key_no_panic(s in ".*") {
        let _guard = test_guard!();
                let _ = is_valid_env_key(&s);
            }

            // Test 2: Valid env keys start with letter/_ and contain only alphanum/_
            #[test]
            fn test_is_valid_env_key_accepts_valid(
                first in "[a-zA-Z_]",
                rest in "[a-zA-Z0-9_]{0,50}"
            ) {
        let _guard = test_guard!();
                let key = format!("{}{}", first, rest);
                prop_assert!(is_valid_env_key(&key), "Should accept valid key: {}", key);
            }

            // Test 3: Env keys starting with digit are invalid
            #[test]
            fn test_is_valid_env_key_rejects_digit_start(
                digit in "[0-9]",
                rest in "[a-zA-Z0-9_]{0,20}"
            ) {
        let _guard = test_guard!();
                let key = format!("{}{}", digit, rest);
                prop_assert!(!is_valid_env_key(&key), "Should reject digit-start key: {}", key);
            }

            // Test 4: shell_escape_value never panics on arbitrary strings
            #[test]
            fn test_shell_escape_value_no_panic(s in ".*") {
        let _guard = test_guard!();
                let _ = shell_escape_value(&s);
            }

            // Test 5: shell_escape_value rejects newlines/carriage returns/NUL
            #[test]
            fn test_shell_escape_value_rejects_unsafe(
                prefix in "[a-zA-Z0-9 ]{0,10}",
                bad_char in "[\n\r\0]",
                suffix in "[a-zA-Z0-9 ]{0,10}"
            ) {
        let _guard = test_guard!();
                let value = format!("{}{}{}", prefix, bad_char, suffix);
                prop_assert!(shell_escape_value(&value).is_none(),
                    "Should reject value with unsafe char: {:?}", value);
            }

            // Test 6: shell_escape_value handles safe values
            #[test]
            fn test_shell_escape_value_accepts_safe(s in "[a-zA-Z0-9 !@#$%^&*()_+=\\-\\[\\]{}|;:,./<>?]{0,100}") {
                // These don't contain \n, \r, or \0
                let result = shell_escape_value(&s);
                prop_assert!(result.is_some(), "Should accept safe value: {:?}", s);

                // shell_escape only quotes values that need it (contain special chars)
                // Simple alphanumeric strings may be returned unquoted
                let escaped = match result {
                    Some(escaped) => escaped,
                    None => {
                        prop_assert!(false, "Should accept safe value: {:?}", s);
                        String::new()
                    }
                };
                if s.chars().any(|c| !c.is_ascii_alphanumeric() && c != '_') {
                    // Values with special chars should be quoted
                    prop_assert!(escaped.starts_with('\'') || escaped.contains('\''),
                        "Value with special chars should be quoted: {:?} -> {:?}", s, escaped);
                }
            }

            // Test 7: shell_escape_value properly escapes single quotes
            #[test]
            fn test_shell_escape_value_escapes_quotes(
                prefix in "[a-zA-Z0-9]{0,10}",
                suffix in "[a-zA-Z0-9]{0,10}"
            ) {
        let _guard = test_guard!();
                let value = format!("{}'{}", prefix, suffix);
                let result = shell_escape_value(&value);
                prop_assert!(result.is_some());

                let escaped = match result {
                    Some(escaped) => escaped,
                    None => {
                        prop_assert!(false, "Should escape single quote: {}", value);
                        String::new()
                    }
                };
                // shell_escape uses '\'' style (end string, escaped quote, start string)
                prop_assert!(escaped.contains("'\\''"),
                    "Should escape single quote: {} -> {}", value, escaped);
            }

            // Test 8: build_env_prefix never panics
            #[test]
            fn test_build_env_prefix_no_panic(
                keys in prop::collection::vec("[a-zA-Z_][a-zA-Z0-9_]{0,10}", 0..10),
                values in prop::collection::vec(".*", 0..10)
            ) {
                let mut env = HashMap::new();
                for (i, key) in keys.iter().enumerate() {
                    if let Some(val) = values.get(i) {
                        env.insert(key.clone(), val.clone());
                    }
                }

                let allowlist: Vec<String> = keys;
                let _ = build_env_prefix(&allowlist, |k| env.get(k).cloned());
            }

            // Test 9: build_env_prefix rejects invalid keys (non-empty after trim)
            #[test]
            fn test_build_env_prefix_rejects_invalid_keys(
                // Generate keys that are invalid even after trimming
                invalid_key in "[0-9][a-zA-Z0-9_]{0,10}"  // Starts with digit
            ) {
        let _guard = test_guard!();
                let mut env = HashMap::new();
                env.insert(invalid_key.clone(), "value".to_string());

                let allowlist = vec![invalid_key.clone()];
                let prefix = build_env_prefix(&allowlist, |k| env.get(k).cloned());

                // Key should be rejected since it starts with a digit
                prop_assert!(!is_valid_env_key(&invalid_key),
                    "Key should be invalid: {}", invalid_key);
                prop_assert!(prefix.rejected.contains(&invalid_key),
                    "Should reject invalid key: {}", invalid_key);
                prop_assert!(prefix.prefix.is_empty());
            }

            // Test 10: build_env_prefix handles missing values gracefully
            #[test]
            fn test_build_env_prefix_missing_values(
                keys in prop::collection::vec("[A-Z_][A-Z0-9_]{0,10}", 1..5)
            ) {
                // Empty env - all keys missing
                let env: HashMap<String, String> = HashMap::new();
                let prefix = build_env_prefix(&keys, |k| env.get(k).cloned());

                // Should be empty prefix since no values found
                prop_assert!(prefix.prefix.is_empty(), "Should be empty when no values");
                prop_assert!(prefix.applied.is_empty());
                // Missing values don't count as rejected
                prop_assert!(prefix.rejected.is_empty());
            }
        }

        // Targeted edge case tests
        #[test]
        fn test_shell_escape_edge_cases() {
            let _guard = test_guard!();
            // Empty string
            let result = shell_escape_value("");
            assert_eq!(result, Some("''".to_string()));

            // Just single quote - shell_escape uses '\'' style (end string, escaped quote, start string)
            let result = shell_escape_value("'");
            assert_eq!(result, Some("''\\'''".to_string()));

            // Multiple single quotes
            let result = shell_escape_value("'''");
            // shell_escape uses '\'' style for each single quote
            assert_eq!(
                result
                    .as_deref()
                    .map(|escaped| escaped.matches("'\\''").count()),
                Some(3)
            );

            // Unicode
            let result = shell_escape_value("日本語");
            assert!(result.is_some());

            // Emoji
            let result = shell_escape_value("🔥🚀");
            assert!(result.is_some());

            // Mixed quotes and special chars
            let result = shell_escape_value("it's a \"test\" with $vars");
            assert!(result.is_some());
        }

        #[test]
        fn test_is_valid_env_key_edge_cases() {
            let _guard = test_guard!();
            // Empty
            assert!(!is_valid_env_key(""));

            // Single underscore
            assert!(is_valid_env_key("_"));

            // Single letter
            assert!(is_valid_env_key("A"));

            // Typical env vars
            assert!(is_valid_env_key("PATH"));
            assert!(is_valid_env_key("HOME"));
            assert!(is_valid_env_key("RUSTFLAGS"));
            assert!(is_valid_env_key("CC"));
            assert!(is_valid_env_key("_PRIVATE"));
            assert!(is_valid_env_key("MY_VAR_123"));

            // Invalid: starts with number
            assert!(!is_valid_env_key("1VAR"));
            assert!(!is_valid_env_key("123"));

            // Invalid: contains special chars
            assert!(!is_valid_env_key("MY-VAR"));
            assert!(!is_valid_env_key("MY.VAR"));
            assert!(!is_valid_env_key("MY VAR"));
            assert!(!is_valid_env_key("MY=VAR"));

            // Invalid: Unicode
            assert!(!is_valid_env_key("日本語"));
            assert!(!is_valid_env_key("VAR🔥"));
        }

        #[test]
        fn test_build_env_prefix_integration() {
            let _guard = test_guard!();
            // Complex scenario with mixed valid/invalid
            let mut env = HashMap::new();
            env.insert("VALID".to_string(), "simple".to_string());
            env.insert("WITH_QUOTE".to_string(), "it's here".to_string());
            env.insert("NEWLINE".to_string(), "line1\nline2".to_string());
            env.insert("UNICODE".to_string(), "日本語".to_string());
            env.insert("EMPTY".to_string(), String::new());
            env.insert("123INVALID".to_string(), "value".to_string());

            let allowlist = vec![
                "VALID".to_string(),
                "WITH_QUOTE".to_string(),
                "NEWLINE".to_string(),
                "UNICODE".to_string(),
                "EMPTY".to_string(),
                "123INVALID".to_string(),
                "MISSING".to_string(),
            ];

            let prefix = build_env_prefix(&allowlist, |k| env.get(k).cloned());

            // VALID should be applied
            assert!(prefix.applied.contains(&"VALID".to_string()));
            // shell_escape doesn't quote simple alphanumeric strings
            assert!(prefix.prefix.contains("VALID=simple"));

            // WITH_QUOTE should be applied with escaped quote
            assert!(prefix.applied.contains(&"WITH_QUOTE".to_string()));

            // NEWLINE should be rejected (unsafe value)
            assert!(prefix.rejected.contains(&"NEWLINE".to_string()));

            // UNICODE should be applied (safe unicode)
            assert!(prefix.applied.contains(&"UNICODE".to_string()));

            // EMPTY should be applied
            assert!(prefix.applied.contains(&"EMPTY".to_string()));

            // 123INVALID should be rejected (invalid key)
            assert!(prefix.rejected.contains(&"123INVALID".to_string()));

            // MISSING should not appear in either list (not found = silently ignored)
            assert!(!prefix.applied.contains(&"MISSING".to_string()));
            assert!(!prefix.rejected.contains(&"MISSING".to_string()));
        }

        #[test]
        fn test_shell_escape_roundtrip_safety() {
            let _guard = test_guard!();
            // Values that when escaped and passed through shell should reconstruct original
            let test_values = [
                "simple",
                "with spaces",
                "with\ttab",
                "special!@#$%^&*()",
                "quoted\"value",
                "path/to/file",
                "-flag",
                "--long-flag=value",
                "",
            ];

            for value in &test_values {
                let escaped = shell_escape_value(value);
                assert!(escaped.is_some(), "Should escape: {:?}", value);
            }
        }
    }

    // ======================================================================
    // System-ssh fallback for Windows workers (bd-kzy2x)
    // ======================================================================

    fn windows_worker(id: &str) -> WorkerConfig {
        let mut config = worker_config(id, "100.68.2.11", "jeffr", "~/.ssh/surfacebookje_key");
        config.tags = vec!["rust".to_string(), crate::types::os_tag("windows")];
        config
    }

    #[test]
    fn test_prefers_system_ssh_for_windows_tag() {
        // The dispatch key in lockstep with `pooled_client_options`:
        // declared_os == "windows" -> system-ssh fallback.
        let _guard = test_guard!();
        let cfg = windows_worker("wsurf");
        assert!(prefers_system_ssh(&cfg));
    }

    #[test]
    fn test_prefers_system_ssh_case_normalized() {
        // declared_os lower-cases the tag's OS, so `os = "Windows"` (mixed
        // case) and `os = "WINDOWS"` (all caps) both route to the fallback.
        let _guard = test_guard!();
        let mut cfg = windows_worker("wsurf-mixed");
        cfg.tags = vec![crate::types::os_tag("Windows")];
        assert!(prefers_system_ssh(&cfg));

        let mut upper = windows_worker("wsurf-upper");
        upper.tags = vec![crate::types::os_tag("WINDOWS")];
        assert!(prefers_system_ssh(&upper));
    }

    #[test]
    fn test_prefers_system_ssh_false_for_linux() {
        // `os:linux` and unlabelled workers do NOT trigger the fallback —
        // they keep the openssh-crate path verbatim.
        let _guard = test_guard!();
        let mut linux = worker_config("contabo-a", "1.2.3.4", "root", "~/.ssh/id_rsa");
        linux.tags = vec!["rust".to_string(), crate::types::os_tag("linux")];
        assert!(!prefers_system_ssh(&linux));

        let unlabelled = worker_config("contabo-b", "1.2.3.5", "root", "~/.ssh/id_rsa");
        assert!(!prefers_system_ssh(&unlabelled));
    }

    #[test]
    fn test_system_ssh_argv_basic_windows() {
        // Baseline Windows worker (no port today — WorkerConfig has no
        // `port` field; non-default ports travel as `host:port`). The argv
        // ends with the destination then a fixed reader, never has a `-p`
        // flag, and carries the keepalive when non-zero.
        let _guard = test_guard!();
        let cfg = windows_worker("wsurf");
        let command = remote_shell_command(&cfg, "uname -a");
        let argv = system_ssh_argv(&cfg, &command, Duration::from_secs(2), true);
        let s: Vec<String> = argv
            .iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();

        assert_eq!(s[0], "ssh", "argv[0] is the program name");
        assert_eq!(s[1], "-i");
        // shellexpand::tilde expands `~`; on this machine it goes to a
        // $HOME-anchored path, so the suffix is the right invariant.
        assert!(
            s[2].ends_with(".ssh/surfacebookje_key"),
            "identity file is the tilde-expanded path: {}",
            s[2]
        );
        // Pair -o/value: BatchMode=yes, ConnectTimeout=8,
        // StrictHostKeyChecking=accept-new, ServerAliveInterval=2.
        assert!(s.contains(&"-o".to_string()));
        assert!(s.contains(&"BatchMode=yes".to_string()));
        assert!(s.contains(&"ConnectTimeout=8".to_string()));
        assert!(s.contains(&"StrictHostKeyChecking=accept-new".to_string()));
        assert!(s.contains(&"ServerAliveInterval=2".to_string()));
        // No -p flag — WorkerConfig has no port.
        assert!(!s.iter().any(|arg| arg == "-p"));
        // The script never reaches the account's cmd.exe command line.
        assert!(s.contains(&"jeffr@100.68.2.11".to_string()));
        assert_eq!(s[s.len() - 1], "sh -s", "Windows gets only a fixed reader");
    }

    #[test]
    fn test_system_ssh_argv_owns_one_attempt_without_changing_unknown_option_policy() {
        let cfg = windows_worker("windows");
        let command = remote_shell_command(&cfg, "echo ok");
        for supports_foreground in [false, true] {
            let argv = system_ssh_argv(&cfg, &command, Duration::ZERO, supports_foreground);
            let options: Vec<_> = argv
                .windows(2)
                .filter(|pair| pair[0] == "-o")
                .map(|pair| pair[1].to_string_lossy())
                .collect();
            for expected in [
                "ConnectionAttempts=1",
                "ControlMaster=no",
                "ControlPersist=no",
                "ControlPath=none",
            ] {
                assert!(options.iter().any(|option| option == expected), "{argv:?}");
            }
            assert_eq!(
                options
                    .iter()
                    .any(|option| option == "ForkAfterAuthentication=no"),
                supports_foreground,
            );
            assert!(
                options
                    .iter()
                    .all(|option| !option.starts_with("IgnoreUnknown="))
            );
        }
    }

    #[test]
    fn test_system_ssh_script_transport_keeps_posix_argv_and_exact_stdin_reader() {
        let _guard = test_guard!();
        let linux = worker_config("linux", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let windows = windows_worker("windows");
        let script = "printf '%s\\n' '%PATH% !VAR! & | < > ^ $()'\nprintf done";
        let prepared = remote_shell_command(&linux, script);
        let argv = system_ssh_argv(&linux, &prepared, Duration::ZERO, true);
        assert_eq!(argv.last().unwrap(), script);
        assert!(prepared.stdin_script.is_none());
        for command in [script, "sh -s", "", "sh -s\n"] {
            let prepared = remote_shell_command(&windows, command);
            let argv = system_ssh_argv(&windows, &prepared, Duration::ZERO, true);
            assert_eq!(argv.last().unwrap(), "sh -s");
            assert_eq!(prepared.stdin_script.is_none(), command == "sh -s");
        }
    }

    #[test]
    fn large_shell_commands_leave_neither_endpoint_with_a_large_argument() {
        let linux = worker_config("linux", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let inline = "#".repeat(MAX_INLINE_SHELL_COMMAND);
        assert!(remote_shell_command(&linux, &inline).stdin_script.is_none());
        for config in [linux, windows_worker("windows")] {
            for len in [MAX_INLINE_SHELL_COMMAND + 1, 512 * 1024] {
                // Quote expansion is intentionally substantial. Sending an
                // escaped `exec sh -c` over stdin would still fail remotely.
                let script = format!("#{}\nprintf 'complete\\n'", "'".repeat(len));
                let prepared = remote_shell_command(&config, &script);
                let argv = system_ssh_argv(&config, &prepared, Duration::ZERO, true);
                assert_eq!(argv.last().unwrap(), "sh -s");
                assert!(argv.iter().all(|arg| arg.len() < MAX_INLINE_SHELL_COMMAND));
                let input = prepared.stdin_script.unwrap();
                assert!(input.starts_with("eval "));
                assert!(input.ends_with(" </dev/null\n"));
            }
        }
    }

    #[tokio::test]
    async fn large_shell_programs_preserve_bytes_eof_and_exit_status() {
        use std::process::Stdio;

        let linux = worker_config("linux", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let padding = format!("#{}\n", "'\"$\\ ".repeat(64 * 1024));
        // Real shell executions, not a transport mock. The small invocation is
        // the original `sh -c` contract; adding a comment must not change it.
        for script in [
            "",
            "cat\nprintf 'AFTER\\n'\nread value || printf 'EMPTY\\n'",
            "printf '%s\\n' \"apostrophe's\" 'double\"quote' '%PATH% !VAR! ^ & | < >' '$() `x` \\'",
            "cat <<'END'\nheredoc ' \" % ! $() \\\nEND\nprintf 'done\\n'",
            "printf '%s\\n' 'first\nsecond' # trailing comment",
            "trap 'printf trap >&2' EXIT; printf 'before\\n'; exit 37",
            "set -eu; printf 'diagnostic\\n' >&2; false; printf unreachable",
            "printf '%s' trailing\\",
            "# comment ending with a backslash \\",
            "i=0; while [ \"$i\" -lt 2000 ]; do printf 'stdout %s\\n' \"$i\"; printf 'stderr %s\\n' \"$i\" >&2; i=$((i+1)); done",
        ] {
            let expected = tokio::process::Command::new("sh")
                .args(["-c", script])
                .stdin(Stdio::null())
                .output()
                .await
                .unwrap();
            let command = format!("{padding}{script}");
            let prepared = remote_shell_command(&linux, &command);
            assert_eq!(prepared.command, "sh -s");
            let input = prepared.stdin_script.unwrap();
            let mut child = tokio::process::Command::new("sh")
                .arg("-s")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let (written, observed) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    write_ssh_command_stdin(stdin, &input),
                    child.wait_with_output()
                )
            })
            .await
            .unwrap();
            written.unwrap();
            let observed = observed.unwrap();
            assert_eq!(observed.status.code(), expected.status.code(), "{script:?}");
            assert_eq!(observed.stdout, expected.stdout, "{script:?}");
            assert_eq!(observed.stderr, expected.stderr, "{script:?}");
        }
    }

    #[tokio::test]
    async fn partial_large_shell_program_does_not_execute_or_consume_its_source() {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let linux = worker_config("linux", "1.2.3.4", "root", "~/.ssh/id_rsa");
        let script = format!(
            "printf 'START\\n'; cat; read value || printf 'EMPTY\\n'; #{}\nprintf 'END\\n'",
            "x".repeat(256 * 1024)
        );
        let payload = remote_shell_command(&linux, &script).stdin_script.unwrap();
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let split = payload.find("#xxx").unwrap();
        stdin.write_all(&payload.as_bytes()[..split]).await.unwrap();
        let mut byte = [0];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stdout.read(&mut byte))
                .await
                .is_err(),
            "a partial program must not start its workload"
        );
        let remaining = async {
            stdin.write_all(&payload.as_bytes()[split..]).await.unwrap();
            stdin.shutdown().await.unwrap();
            drop(stdin);
        };
        let read = async {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        let ((), bytes, output) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(remaining, read, child.wait_with_output())
        })
        .await
        .unwrap();
        let output = output.unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert_eq!(bytes, b"START\nEMPTY\nEND\n");
        assert!(output.stderr.is_empty());
    }

    #[tokio::test]
    async fn test_system_ssh_stdin_roundtrip_matches_null_stdin_shell() {
        use std::process::Stdio;

        let _guard = test_guard!();
        let config = windows_worker("windows");
        // These are real POSIX shell oracles for the stdin payload; native
        // Windows SSH dispatch is qualified separately on a Windows worker.
        for script in [
            "",
            "printf '%s\\n' \"apostrophe's\" 'double\"quote' '%PATH% !VAR! ^ & | < >' '$() `x` \\'",
            "cat\nprintf 'AFTER\\n'\nread value || printf 'EMPTY\\n'",
            "cat <<'END'\nheredoc ' \" % ! $() \\\nEND\nprintf 'done\\n'",
            "printf '%s\\n' 'first\nsecond' # trailing comment",
            "printf 'before\\n'; printf 'diagnostic\\n' >&2; exit 37",
            "# comment ending with a backslash \\",
        ] {
            let expected = tokio::process::Command::new("sh")
                .args(["-c", script])
                .stdin(Stdio::null())
                .output()
                .await
                .unwrap();
            let mut child = tokio::process::Command::new("sh")
                .arg("-s")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let payload = remote_shell_command(&config, script).stdin_script.unwrap();
            let (written, observed) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    write_ssh_command_stdin(stdin, &payload),
                    child.wait_with_output()
                )
            })
            .await
            .unwrap();
            written.unwrap();
            let observed = observed.unwrap();
            assert_eq!(observed.status.code(), expected.status.code(), "{script:?}");
            assert_eq!(observed.stdout, expected.stdout, "{script:?}");
            assert_eq!(observed.stderr, expected.stderr, "{script:?}");
        }
    }

    #[tokio::test]
    async fn test_system_ssh_split_stdin_never_becomes_command_input() {
        use std::process::Stdio;
        use tokio::io::AsyncWriteExt;

        let _guard = test_guard!();
        let script = "cat\nprintf 'AFTER\\n'\nread value || printf 'EMPTY\\n'";
        let payload = remote_shell_command(&windows_worker("windows"), script)
            .stdin_script
            .unwrap();
        let split = payload.find("cat\n").unwrap() + "cat\n".len();
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let writer = async {
            stdin.write_all(&payload.as_bytes()[..split]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            stdin.write_all(&payload.as_bytes()[split..]).await.unwrap();
            stdin.shutdown().await.unwrap();
        };
        let ((), output) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(writer, child.wait_with_output())
        })
        .await
        .unwrap();
        let output = output.unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert_eq!(output.stdout, b"AFTER\nEMPTY\n");
        assert!(output.stderr.is_empty());
    }

    #[tokio::test]
    async fn test_system_ssh_closed_stdin_preserves_early_exit_diagnostic() {
        use std::process::Stdio;

        let _guard = test_guard!();
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "printf 'remote failure\\n' >&2; exit 37"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        // Force the pipe closed before writing; a tiny concurrent payload
        // could fit in the buffer and accidentally miss BrokenPipe coverage.
        child.wait().await.unwrap();
        write_ssh_command_stdin(stdin, &"x".repeat(128 * 1024))
            .await
            .unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert_eq!(output.status.code(), Some(37));
        assert_eq!(output.stderr, b"remote failure\n");
        assert!(output.stdout.is_empty());
    }

    #[test]
    fn test_system_ssh_argv_zero_server_alive_omits_keepalive() {
        // `server_alive_interval = 0` must NOT emit `-o ServerAliveInterval=0`
        // (which OpenSSH treats as "disable keepalives" — fine, but the spec
        // calls for omitting the flag entirely at 0).
        let _guard = test_guard!();
        let cfg = windows_worker("wsurf");
        let command = remote_shell_command(&cfg, "echo hi");
        let argv = system_ssh_argv(&cfg, &command, Duration::from_secs(0), true);
        let s: Vec<String> = argv
            .iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(
            !s.iter().any(|a| a.starts_with("ServerAliveInterval=")),
            "no ServerAliveInterval flag when interval is 0; got {:?}",
            s
        );
    }

    #[test]
    fn test_system_ssh_argv_long_keepalive_preserved() {
        // Non-default keepalive values must be preserved verbatim (no
        // truncation, no off-by-one). Use 60s — the same value the openssh
        // pool applies for warm masters.
        let _guard = test_guard!();
        let cfg = windows_worker("wsurf");
        let command = remote_shell_command(&cfg, "true");
        let argv = system_ssh_argv(&cfg, &command, Duration::from_secs(60), true);
        let s: Vec<String> = argv
            .iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(s.contains(&"ServerAliveInterval=60".to_string()));
    }

    #[test]
    fn test_system_ssh_argv_uses_tilde_expanded_identity() {
        // `shellexpand::tilde` is invoked on the identity_file path so an
        // operator can write `~/.ssh/foo` in workers.toml and have ssh
        // see the expanded path. Compare the raw `~`-prefixed form is
        // NOT in the argv.
        let _guard = test_guard!();
        let mut cfg = windows_worker("wsurf");
        cfg.identity_file = "~/.ssh/operator_key".to_string();
        let command = remote_shell_command(&cfg, "true");
        let argv = system_ssh_argv(&cfg, &command, Duration::from_secs(2), true);
        let s: Vec<String> = argv
            .iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(
            !s.contains(&"~/.ssh/operator_key".to_string()),
            "identity file must be tilde-expanded, got {:?}",
            s
        );
        assert!(
            s.contains(&"~/.ssh/operator_key".to_string())
                || s.iter().any(|a| a.ends_with(".ssh/operator_key")),
            "tilde-expanded path appears in argv: {:?}",
            s
        );
    }

    #[test]
    fn test_identities_only_only_when_identity_file_exists() {
        // bd-ebszo: an existing `-i` key must be the ONLY key offered (no agent
        // keys first); a missing key file keeps agent fallback working.
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("worker_key");
        std::fs::write(&key, b"not a real key").expect("write key");
        let key = key.to_string_lossy().into_owned();
        assert_eq!(
            identities_only_args(&key),
            Some(["-o", "IdentitiesOnly=yes"])
        );
        assert_eq!(identities_only_args("/nonexistent/rch/worker_key"), None);

        let mut cfg = windows_worker("wsurf");
        cfg.identity_file = key;
        let command = remote_shell_command(&cfg, "true");
        let argv = system_ssh_argv(&cfg, &command, Duration::ZERO, true);
        assert!(argv.contains(&OsString::from("IdentitiesOnly=yes")));

        cfg.identity_file = "/nonexistent/rch/worker_key".to_string();
        let argv = system_ssh_argv(&cfg, &command, Duration::ZERO, true);
        assert!(!argv.contains(&OsString::from("IdentitiesOnly=yes")));
    }

    #[test]
    fn test_dispatch_helper_matches_declared_os_key() {
        // The dispatch key MUST be the same one `pooled_client_options` uses
        // so the two Windows fallbacks (no ControlMaster on the pool side,
        // system-ssh on the execute side) cannot diverge on which workers
        // they apply to.
        let _guard = test_guard!();
        let cfg = windows_worker("wsurf");
        assert_eq!(declared_os(&cfg.tags).as_deref(), Some("windows"));
        assert!(prefers_system_ssh(&cfg));
    }
}

#[cfg(test)]
mod ssh_connection_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    fn short_control_test_root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("rch-c-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap()
    }

    fn assert_control_sockets_bind(directory: &SshControlDir) {
        use std::os::unix::net::UnixListener;

        assert_eq!(
            std::fs::symlink_metadata(directory.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // Exercise both names against the kernel: the temporary OpenSSH name
        // needs 17 additional bytes even when the final socket itself fits.
        let _temporary =
            UnixListener::bind(directory.path().join("master.abcdefghijklmnop")).unwrap();
        let _final_socket = UnixListener::bind(directory.path().join("master")).unwrap();
    }

    #[test]
    fn ssh_control_directory_keeps_short_preferred_path_and_owned_cleanup() {
        let root = short_control_test_root();
        let preferred = root.path().join("control");
        let first = create_ssh_control_directory(&preferred).unwrap();
        let second = create_ssh_control_directory(&preferred).unwrap();
        assert_eq!(first.path().parent(), Some(preferred.as_path()));
        assert_eq!(second.path().parent(), Some(preferred.as_path()));
        assert_ne!(first.path(), second.path());
        assert_control_sockets_bind(&first);
        assert_control_sockets_bind(&second);

        let first_path = first.path().to_owned();
        let second_path = second.path().to_owned();
        drop(first);
        assert!(!first_path.exists());
        assert!(
            second_path.exists(),
            "one connection must not remove another"
        );
        drop(second);
        assert!(!second_path.exists());
        assert!(
            preferred.is_dir(),
            "the shared parent is not connection-owned"
        );
    }

    #[test]
    fn ssh_control_directory_falls_back_for_long_home_runtime_and_temp_paths() {
        let root = short_control_test_root();
        let long = root.path().join("long-worker-workspace-".repeat(5));
        let shared = std::fs::canonicalize("/tmp").unwrap();
        let private_base = short_ssh_control_base(&shared).unwrap();
        let shared_mode = std::fs::metadata(&shared).unwrap().permissions().mode();
        let unicode = root.path().join("é".repeat(35));
        assert!(ssh_control_directory_fits(
            &root.path().join("e".repeat(35))
        ));
        assert!(unicode.as_os_str().as_bytes().len() > unicode.to_string_lossy().chars().count());
        // These are the three branches of ssh_control_directory. Do not change
        // process-global environment while other connection tests are running.
        for preferred in [
            long.join(".ssh/rch"),        // HOME
            long.join("rch-ssh"),         // XDG_RUNTIME_DIR
            long.join("rch-ssh-builder"), // TMPDIR
            unicode,
        ] {
            assert!(!ssh_control_directory_fits(&preferred));
            let directory = create_ssh_control_directory(&preferred).unwrap();
            assert_eq!(directory.path().parent(), Some(private_base.as_path()));
            assert_eq!(
                ssh_effective_control_directory(&preferred).unwrap(),
                private_base
            );
            assert_control_sockets_bind(&directory);
            assert!(
                !preferred.exists(),
                "a rejected long parent must not be created"
            );
        }
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode(),
            shared_mode,
            "falling back must never chmod the system temporary directory"
        );
    }

    #[test]
    fn ssh_control_directory_reserves_openssh_temporary_socket_suffix() {
        use std::os::unix::net::{SocketAddr, UnixListener};

        let root = short_control_test_root();
        let mut component = "edge".to_owned();
        let preferred = loop {
            let candidate = root.path().join(&component);
            let final_path = candidate.join("rch-XXXXXX/master");
            assert!(SocketAddr::from_pathname(&final_path).is_ok());
            if !ssh_control_directory_fits(&candidate) {
                break candidate;
            }
            component.push('x');
        };
        let original_directory = preferred.join("rch-XXXXXX");
        std::fs::create_dir_all(&original_directory).unwrap();
        let _final_socket = UnixListener::bind(original_directory.join("master")).unwrap();
        assert!(
            UnixListener::bind(original_directory.join("master.abcdefghijklmnop")).is_err(),
            "OpenSSH's initial bind must demonstrate the original failure"
        );

        let directory = create_ssh_control_directory(&preferred).unwrap();
        assert_ne!(directory.path().parent(), Some(preferred.as_path()));
        assert_control_sockets_bind(&directory);
    }

    #[test]
    fn ssh_short_control_root_rejects_symlinks_and_non_directories() {
        let root = short_control_test_root();
        let target = root.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sentinel = target.join("sentinel");
        std::fs::write(&sentinel, b"leave intact").unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert!(short_ssh_control_base(&alias).is_err());
        assert!(short_ssh_control_base(&sentinel).is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"leave intact");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755,
            "a symlink refusal must not change its target's permissions"
        );
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1);
    }

    #[test]
    fn ssh_short_control_root_requires_sticky_shared_parent_without_chmod() {
        let root = short_control_test_root();
        for mode in [0o770, 0o777] {
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(short_ssh_control_base(root.path()).is_err());
            assert_eq!(
                std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o7777,
                mode
            );
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        }
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        let private_base = short_ssh_control_base(root.path()).unwrap();
        let directory = create_short_ssh_control_directory(&private_base).unwrap();
        assert_control_sockets_bind(&directory);
        assert_eq!(directory.path().parent(), Some(private_base.as_path()));
        assert_eq!(
            std::fs::metadata(&private_base)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o7777,
            0o1777
        );
    }

    #[test]
    fn ssh_short_control_root_refuses_an_overlong_physical_fallback() {
        let root = short_control_test_root();
        let long = root.path().join("x".repeat(100));
        std::fs::create_dir(&long).unwrap();
        std::fs::set_permissions(&long, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(short_ssh_control_base(&long).is_err());
        assert_eq!(std::fs::read_dir(&long).unwrap().count(), 0);
    }

    #[test]
    fn ssh_short_control_base_is_reused_but_not_owned_by_a_connection() {
        let root = short_control_test_root();
        let private_base = short_ssh_control_base(root.path()).unwrap();
        assert!(
            !private_base.exists(),
            "resolving the base must not create it"
        );
        let first = create_short_ssh_control_directory(&private_base).unwrap();
        let second = create_short_ssh_control_directory(&private_base).unwrap();
        assert_eq!(first.path().parent(), Some(private_base.as_path()));
        assert_eq!(second.path().parent(), Some(private_base.as_path()));
        assert_ne!(first.path(), second.path());
        assert_control_sockets_bind(&first);
        assert_control_sockets_bind(&second);
        let sentinel = private_base.join("keep");
        std::fs::write(&sentinel, b"unrelated connection state").unwrap();
        let second_path = second.path().to_path_buf();
        drop(first);
        assert!(second_path.is_dir());
        drop(second);
        assert!(!second_path.exists());
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"unrelated connection state"
        );
        assert_eq!(
            std::fs::metadata(&private_base)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
    }

    #[test]
    fn ssh_short_control_base_refuses_existing_unsafe_paths_without_chmod() {
        let root = short_control_test_root();
        let target = root.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sentinel = target.join("keep");
        std::fs::write(&sentinel, b"leave intact").unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert!(create_short_ssh_control_directory(&alias).is_err());
        assert!(create_short_ssh_control_directory(&sentinel).is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"leave intact");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1);

        for mode in [0o755, 0o770, 0o777, 0o1777] {
            let directory = root.path().join(format!("mode-{mode:o}"));
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(create_short_ssh_control_directory(&directory).is_err());
            assert_eq!(
                std::fs::metadata(&directory).unwrap().permissions().mode() & 0o7777,
                mode,
                "a pre-existing fallback base must never be repaired with chmod"
            );
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        }
    }

    struct FakeSsh {
        directory: tempfile::TempDir,
        program: PathBuf,
    }

    impl FakeSsh {
        fn new(mode: &str) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let program = directory.path().join("fake-ssh");
            let script = format!(
                r#"#!/bin/sh
root={root}
mode={mode}
operation=
socket=
log=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -G) operation=config; shift ;;
        -F) shift 2 ;;
        -S) socket=$2; shift 2 ;;
        -E) log=$2; shift 2 ;;
        -O) operation=$2; shift 2 ;;
        *) shift ;;
    esac
done
if [ "$operation" = config ]; then
    printf '%s\n' "$$" >> "$root/capability-pids"
    case "$mode" in
        capability-stall) exec sleep 30 ;;
        old-client) printf 'hostname none\n' ;;
        *) printf 'hostname none\nforkafterauthentication no\n' ;;
    esac
    exit 0
fi
if [ "$operation" = check ]; then
    printf '%s\n' "$$" >> "$root/check-pids"
    case "$mode" in
        probe-stall) exec sleep 30 ;;
        probe-reject) exit 37 ;;
        *) exit 0 ;;
    esac
fi
printf '%s\n' "$$" >> "$root/master-pids"
case "$mode" in
    ready|old-client|probe-stall|probe-reject) : > "$socket" ;;
    readiness-barrier)
        while [ ! -f "$root/release-ready" ]; do sleep 0.1 || exit 1; done
        : > "$socket" ;;
    fail) printf 'Permission denied (publickey).\n' > "$log"; exit 255 ;;
    refused) printf 'ssh: connect to host worker port 22: Connection refused\n' > "$log"; exit 255 ;;
    vpn-down) printf 'ssh: connect to host worker port 22: Network is unreachable\n' > "$log"; exit 255 ;;
esac
exec sleep 30
"#,
                root = shell_escape_value(&directory.path().to_string_lossy())
                    .expect("fixture path must be shell-escapable"),
                mode = shell_escape_value(mode).expect("fixture mode must be shell-escapable"),
            );
            // Written by a child process: a sibling test's fork must not inherit
            // a write descriptor while this program runs (ETXTBSY).
            crate::testing::write_program(&program, script, 0o700);
            Self { directory, program }
        }

        fn client(&self, timeout: Duration, reuse: bool) -> SshClient {
            SshClient::new(
                WorkerConfig {
                    host: "auth-stalled.invalid".to_owned(),
                    identity_file: "/nonexistent/rch/test-key".to_owned(),
                    ..WorkerConfig::default()
                },
                SshOptions {
                    connect_timeout: timeout,
                    control_master: reuse,
                    ..SshOptions::default()
                },
            )
        }

        async fn connect(&self, client: &mut SshClient) -> Result<()> {
            client
                .connect_using(&self.program, Some(self.directory.path()))
                .await
        }

        fn pids(&self, filename: &str) -> Vec<u32> {
            std::fs::read_to_string(self.directory.path().join(filename))
                .unwrap_or_default()
                .lines()
                .map(|line| line.parse().unwrap())
                .collect()
        }

        async fn wait_for_pid(&self, filename: &str) {
            tokio::time::timeout(Duration::from_secs(3), async {
                while self.pids(filename).is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("fake SSH process must start");
        }

        async fn assert_reaped(&self) {
            let pids: Vec<_> = self
                .pids("master-pids")
                .into_iter()
                .chain(self.pids("check-pids"))
                .chain(self.pids("capability-pids"))
                .collect();
            assert!(!pids.is_empty(), "test must launch a real SSH stand-in");
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let any_alive = pids.iter().any(|pid| {
                        // kill -0 also sees zombies, so this checks reaping,
                        // not just sending a termination signal. sh supplies
                        // the same builtin on Linux and macOS.
                        std::process::Command::new("sh")
                            .args(["-c", &format!("kill -0 {pid} 2>/dev/null")])
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .unwrap()
                            .success()
                    });
                    let control_dir_exists =
                        std::fs::read_dir(self.directory.path())
                            .unwrap()
                            .any(|entry| {
                                entry
                                    .unwrap()
                                    .file_name()
                                    .to_string_lossy()
                                    .starts_with("rch-")
                            });
                    if !any_alive && !control_dir_exists {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("owned SSH children must be killed, reaped, and release their sockets");
        }
    }

    #[tokio::test]
    async fn external_transport_attaches_to_ready_master_with_literal_shell_arguments() {
        for (mode, foreground_option) in [("ready", true), ("old-client", false)] {
            let fake = FakeSsh::new(mode);
            let directory = tempfile::Builder::new()
                .prefix("rch quoted ' control ")
                .tempdir()
                .unwrap();
            let mut client = fake.client(Duration::from_secs(3), true);
            assert!(client.external_transport().is_err());
            client
                .connect_using(&fake.program, Some(directory.path()))
                .await
                .unwrap();
            let transport = client.external_transport().unwrap();
            let arguments = transport.arguments().unwrap();
            assert_eq!(arguments[0], "-S");
            assert_eq!(
                arguments[1].as_os_str(),
                client
                    .session
                    .as_ref()
                    .unwrap()
                    .session
                    .control_socket()
                    .as_os_str()
            );
            for option in [
                "ControlMaster=no",
                "ControlPersist=no",
                "ProxyCommand=false",
                "ConnectionAttempts=1",
                "BatchMode=yes",
            ] {
                assert!(arguments.windows(2).any(|pair| pair == ["-o", option]));
            }
            assert_eq!(
                arguments
                    .iter()
                    .any(|argument| argument == "ForkAfterAuthentication=no"),
                foreground_option
            );
            assert!(arguments.iter().all(|argument| {
                !matches!(argument.to_str(), Some("-f" | "-M" | "-N"))
                    && !argument.to_string_lossy().starts_with("IgnoreUnknown=")
            }));
            let mut command = std::process::Command::new("ssh");
            transport.configure(&mut command).unwrap();
            let expected_arguments = arguments
                .iter()
                .map(OsString::as_os_str)
                .collect::<Vec<_>>();
            assert_eq!(command.get_args().collect::<Vec<_>>(), expected_arguments);

            let mut conflicting = std::process::Command::new("ssh");
            conflicting.args(["-o", "ProxyJump=another-worker"]);
            assert!(transport.configure(&mut conflicting).is_err());
            assert_eq!(
                conflicting.get_args().collect::<Vec<_>>(),
                ["-o", "ProxyJump=another-worker"]
            );

            // Exercise the actual POSIX shell parser on rsync's nested command
            // string, including a private socket path with spaces and a quote.
            let output = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "set -- {}; printf '%s\\0' \"$@\"",
                    transport.shell_args().unwrap()
                ))
                .output()
                .await
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(output.stdout.last(), Some(&0));
            let roundtrip = output.stdout[..output.stdout.len() - 1]
                .split(|byte| *byte == 0)
                .map(std::ffi::OsStr::from_bytes)
                .collect::<Vec<_>>();
            assert_eq!(roundtrip, expected_arguments);

            transport.complete();
            client.disconnect().await.unwrap();
            let left = std::fs::read_dir(directory.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                // Except on Linux, the guardian's executable stays for the
                // next master.
                .filter(|name| cfg!(target_os = "linux") || !name.starts_with("guardian-"))
                .collect::<Vec<_>>();
            assert_eq!(left, Vec::<String>::new());
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn external_transport_without_idle_timer_is_reaped_on_dispatch_drop() {
        // Clients can own a connection without an idle timer. A transport
        // retains that exact owner after the client leaves the pool, and its
        // eventual drop must reap without depending on an idle expiration.
        for owner_first in [false, true] {
            let fake = FakeSsh::new("ready");
            let mut client = fake.client(Duration::from_secs(3), true);
            assert!(client.options.control_persist_idle.is_none());
            fake.connect(&mut client).await.unwrap();
            let transport = client.external_transport().unwrap();
            assert!(transport.arguments().is_ok());
            if owner_first {
                drop(client);
                assert!(transport.arguments().is_ok());
                drop(transport);
            } else {
                drop(transport);
                assert!(client.external_transport().is_err());
                drop(client);
            }
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn external_transport_holds_activity_until_explicit_completion() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(3), true);
        client.options.control_persist_idle = Some(Duration::from_secs(1));
        fake.connect(&mut client).await.unwrap();
        let transport = client.external_transport().unwrap();
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert!(client.is_connected());
        assert!(transport.arguments().is_ok());
        transport.complete();
        let process = &client.session.as_ref().unwrap().process;
        let status = process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!status.success());
        assert!(!client.is_connected());
        assert!(client.external_transport().is_err());
        client.disconnect().await.unwrap();
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn abandoned_external_transport_drains_after_other_users_finish() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(3), true);
        fake.connect(&mut client).await.unwrap();
        let abandoned = client.external_transport().unwrap();
        let active = client.external_transport().unwrap();
        drop(abandoned);
        assert!(active.arguments().is_err());
        assert!(client.external_transport().is_err());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            client
                .session
                .as_ref()
                .unwrap()
                .process
                .state
                .borrow()
                .outcome
                .is_none(),
            "abandoning one dispatch must not stop another active user"
        );
        active.complete();
        let status = client
            .session
            .as_ref()
            .unwrap()
            .process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!status.success());
        client.disconnect().await.unwrap();
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn external_transport_successive_dispatches_share_one_supervised_master() {
        let fake = FakeSsh::new("ready");
        let config = fake.client(Duration::from_secs(3), true).config;
        let pool = SshPool::new(SshOptions {
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            server_alive_interval: Some(Duration::from_secs(15)),
            ..SshOptions::default()
        });
        assert!(pool.matches_transport_policy(15, 60));
        assert!(!pool.matches_transport_policy(15, 30));
        assert!(!pool.matches_transport_policy(0, 60));
        assert!(!pool.matches_transport_policy(15, 0));
        let entry = pool.get_or_create_client_entry(&config).await;
        let mut previous = None;
        for _ in 0..2 {
            fake.connect(&mut *entry.write().await).await.unwrap();
            let transport = entry.read().await.external_transport().unwrap();
            let arguments = transport.arguments().unwrap();
            if let Some(previous) = previous.as_ref() {
                assert_eq!(&arguments, previous);
            }
            previous = Some(arguments);
            transport.complete();
        }
        assert_eq!(fake.pids("master-pids").len(), 1);
        assert!(entry.read().await.is_connected());
        pool.close(&config.id).await.unwrap();
        drop(entry);
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn external_transport_busy_dispatch_declines_before_authentication() {
        let pool = SshPool::new(SshOptions::default());
        let config = WorkerConfig {
            host: "must-not-authenticate.invalid".into(),
            ..WorkerConfig::default()
        };
        let control = pool.worker_control(&config.id).await;
        let permit = Arc::clone(&control.external_dispatch)
            .try_acquire_owned()
            .unwrap();
        let result = pool
            .try_external_transport_until(&config, Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert!(result.is_none());
        assert!(pool.connections.read().await.is_empty());
        drop(permit);
        assert_eq!(control.external_dispatch.available_permits(), 1);
        pool.set_worker_enabled(&config.id, false).await;
        assert!(
            pool.try_external_transport_until(&config, Instant::now() + Duration::from_secs(1),)
                .await
                .is_err()
        );
        assert!(pool.connections.read().await.is_empty());
    }

    #[tokio::test]
    async fn external_transport_survives_draining_cache_replacement_and_observes_revocation() {
        for revoke in [None, Some(false), Some(true)] {
            let fake = FakeSsh::new("ready");
            let config = fake.client(Duration::from_secs(3), true).config;
            let pool = SshPool::new(SshOptions {
                control_master: true,
                ..SshOptions::default()
            });
            let entry = pool.get_or_create_client_entry(&config).await;
            fake.connect(&mut *entry.write().await).await.unwrap();
            let abandoned = entry.read().await.external_transport().unwrap();
            let active = entry.read().await.external_transport().unwrap();
            let old_arguments = active.arguments().unwrap();
            let old_socket = active.socket.clone();
            let mut old_state = active.activity.state.subscribe();
            drop(abandoned);
            assert!(!entry.read().await.is_connected());

            // This is the same disconnected/draining branch used by the
            // pool's next borrower. Replacement must retain B's old owner,
            // while C obtains a fresh socket without waiting for B's build.
            fake.connect(&mut *entry.write().await).await.unwrap();
            let replacement = entry.read().await.external_transport().unwrap();
            assert_ne!(replacement.socket, old_socket);
            assert_eq!(fake.pids("master-pids").len(), 2);
            assert!(old_socket.exists());
            assert!(old_state.borrow().outcome.is_none());
            assert!(
                tokio::time::timeout(Duration::from_millis(40), active.closed())
                    .await
                    .is_err()
            );

            if let Some(shutdown) = revoke {
                if shutdown {
                    pool.shutdown().await.unwrap();
                } else {
                    pool.set_worker_enabled(&config.id, false).await;
                }
                tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(active.closed(), replacement.closed());
                })
                .await
                .expect("administration must revoke detached and current masters");
                assert!(active.arguments().is_err());
                assert!(replacement.arguments().is_err());
                drop(active);
                drop(replacement);
            } else {
                active.complete();
                tokio::time::timeout(Duration::from_secs(3), async {
                    while old_state.borrow_and_update().outcome.is_none() {
                        old_state.changed().await.unwrap();
                    }
                })
                .await
                .expect("the old master must reap after its last existing user");
                assert!(entry.read().await.is_connected());
                assert!(replacement.arguments().is_ok());
                replacement.complete();
                pool.close(&config.id).await.unwrap();
            }
            assert!(
                old_arguments
                    .windows(2)
                    .any(|pair| pair == ["-o", "ProxyCommand=false"])
            );
            assert!(
                old_arguments
                    .windows(2)
                    .any(|pair| pair == ["-o", "ControlMaster=no"])
            );
            drop(entry);
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn external_transport_survives_completed_failed_probe_replacement() {
        for close_pool in [false, true] {
            let fake = FakeSsh::new("ready");
            let config = fake.client(Duration::from_secs(3), true).config;
            let pool = SshPool::new(SshOptions {
                control_master: true,
                ..SshOptions::default()
            });
            let entry = pool.get_or_create_client_entry(&config).await;
            fake.connect(&mut *entry.write().await).await.unwrap();
            let active = entry.read().await.external_transport().unwrap();
            let old_socket = active.socket.clone();
            let mut old_state = active.activity.state.subscribe();
            {
                let mut client = entry.write().await;
                // An observed SSH channel exit completes its use even when
                // it refuses a session. Unlike a dropped/timed-out probe, it
                // leaves is_connected true and enters the failed-probe branch.
                let probe = client
                    .session
                    .as_ref()
                    .unwrap()
                    .process
                    .begin_use()
                    .unwrap();
                let status = tokio::process::Command::new("sh")
                    .args(["-c", "exit 255"])
                    .status()
                    .await
                    .unwrap();
                assert_eq!(status.code(), Some(255));
                probe.complete();
                assert!(client.is_connected());
                assert!(!old_state.borrow().draining);
                client
                    .replace_failed_probe_using_before(
                        &fake.program,
                        Some(fake.directory.path()),
                        Some(Instant::now() + Duration::from_secs(3)),
                    )
                    .await
                    .unwrap();
            }
            let replacement = entry.read().await.external_transport().unwrap();
            assert_ne!(replacement.socket, old_socket);
            assert_eq!(fake.pids("master-pids").len(), 2);
            assert!(old_state.borrow().draining);
            assert!(old_state.borrow().outcome.is_none());
            assert!(old_socket.exists());
            assert!(
                tokio::time::timeout(Duration::from_millis(40), active.closed())
                    .await
                    .is_err()
            );
            if close_pool {
                pool.close(&config.id).await.unwrap();
                tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(active.closed(), replacement.closed());
                })
                .await
                .unwrap();
                assert!(active.arguments().is_err());
                assert!(replacement.arguments().is_err());
                drop(active);
                drop(replacement);
            } else {
                assert!(replacement.arguments().is_ok());
                replacement.complete();
                active.complete();
            }
            tokio::time::timeout(Duration::from_secs(3), async {
                while old_state.borrow_and_update().outcome.is_none() {
                    old_state.changed().await.unwrap();
                }
            })
            .await
            .expect("failed-probe replacement must reap its old owner after completion");
            pool.close(&config.id).await.unwrap();
            drop(entry);
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn external_transport_rejects_windows_and_revoked_pool_generation() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(3), true);
        let (_shutdown, shutdown) = watch::channel(false);
        let control = PoolWorkerControl::new(shutdown);
        client.pool_admission = Some(control.admission());
        fake.connect(&mut client).await.unwrap();
        client.config.tags = vec![crate::types::os_tag("windows")];
        assert!(client.external_transport().is_err());
        client.config.tags = vec![crate::types::os_tag("linux")];
        let transport = client.external_transport().unwrap();
        control.policy.send_modify(|policy| {
            policy.enabled = false;
            policy.generation += 1;
        });
        control.policy.send_modify(|policy| {
            policy.enabled = true;
            policy.generation += 1;
        });
        assert!(transport.arguments().is_err());
        assert!(transport.shell_args().is_err());
        let mut command = std::process::Command::new("ssh");
        assert!(transport.configure(&mut command).is_err());
        assert_eq!(command.get_args().len(), 0);
        assert!(client.external_transport().is_err());
        let status = client
            .session
            .as_ref()
            .unwrap()
            .process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!status.success());
        drop(transport);
        client.disconnect().await.unwrap();
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn external_transport_stale_arguments_never_run_configured_proxy() {
        let foreground = ssh_can_disable_background(Path::new("ssh"), Duration::from_secs(3))
            .await
            .unwrap();
        let fake = FakeSsh::new(if foreground { "ready" } else { "old-client" });
        let mut client = fake.client(Duration::from_secs(3), true);
        fake.connect(&mut client).await.unwrap();
        let transport = client.external_transport().unwrap();
        let arguments = transport.arguments().unwrap();
        let socket = transport.socket.clone();
        client.disconnect().await.unwrap();
        assert!(transport.arguments().is_err());
        // A stale transport cannot retain the stopped master's private
        // directory: the guardian retires it before disconnect completes.
        assert!(!socket.parent().unwrap().exists());
        drop(transport);
        assert!(!socket.parent().unwrap().exists());
        fake.assert_reaped().await;

        // The configured proxy is an observable stand-in for a new dial.
        // First prove real OpenSSH executes it without the attachment policy,
        // then reuse the captured arguments after the master has disappeared.
        let config = fake.directory.path().join("client-config");
        for guarded in [false, true] {
            let marker = fake.directory.path().join(format!("proxy-{guarded}"));
            let proxy = format!(
                "printf attempted > {}; exit 73",
                shell_escape_value(marker.to_str().unwrap()).unwrap()
            );
            std::fs::write(
                &config,
                format!(
                    "Host *\n  ProxyCommand sh -c {}\n  ControlMaster auto\n  ControlPersist 60\n",
                    shell_escape_value(&proxy).unwrap()
                ),
            )
            .unwrap();
            let mut command = tokio::process::Command::new("ssh");
            if guarded {
                command.args(&arguments);
            }
            command
                .arg("-F")
                .arg(&config)
                .args(["-o", "BatchMode=yes", "rch-no-redial.invalid", "exit 0"])
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(3), command.output())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(output.status.code(), Some(255), "{output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            assert_eq!(marker.exists(), !guarded, "{output:?}");
        }
    }

    #[test]
    fn foreground_master_rounds_fractional_connection_budgets_up() {
        let fake = FakeSsh::new("ready");
        let fractional = crate::timing::TimingScale::try_from(2.5).unwrap();
        let fine = crate::timing::TimingScale::try_from(1.001).unwrap();
        let maximum = crate::timing::TimingScale::try_from(10.0).unwrap();
        for (budget, expected_seconds) in [
            (Duration::ZERO, 1),
            (Duration::from_nanos(1), 1),
            (Duration::from_secs(5), 5),
            (fractional.duration(Duration::from_secs(5)), 13),
            (fine.duration(Duration::from_secs(10)), 11),
            (maximum.duration(Duration::from_secs(10)), 100),
        ] {
            let client = fake.client(budget, true);
            let command = client.master_command(
                &fake.program,
                "builder@worker",
                Path::new("/private/control/master"),
                Path::new("/private/control/log"),
                true,
            );
            let connect_arguments: Vec<_> = command
                .as_std()
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .filter(|argument| argument.starts_with("ConnectTimeout="))
                .collect();
            assert_eq!(
                connect_arguments,
                vec![format!("ConnectTimeout={expected_seconds}")],
                "budget={budget:?}"
            );
        }
    }

    #[test]
    fn foreground_master_defers_zero_keepalive_to_openssh() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(7), true);
        for (interval, expected) in [
            (None, None),
            (Some(Duration::ZERO), None),
            (
                Some(Duration::from_millis(1)),
                Some("ServerAliveInterval=1"),
            ),
            (
                Some(Duration::from_secs(15)),
                Some("ServerAliveInterval=15"),
            ),
        ] {
            client.options.server_alive_interval = interval;
            let command = client.master_command(
                &fake.program,
                "builder@worker",
                Path::new("/private/control/master"),
                Path::new("/private/control/log"),
                true,
            );
            let mut args = command
                .as_std()
                .get_args()
                .filter_map(|arg| arg.to_str())
                .filter(|arg| arg.starts_with("ServerAliveInterval="));
            assert_eq!(args.next(), expected);
            assert_eq!(args.next(), None);
        }
    }

    #[test]
    fn foreground_master_keeps_host_identity_and_keepalive_policy() {
        let fake = FakeSsh::new("ready");
        let key = fake.directory.path().join("identity");
        std::fs::write(&key, "test identity").unwrap();
        for (policy, expected) in [
            (KnownHostsPolicy::Strict, "StrictHostKeyChecking=yes"),
            (KnownHostsPolicy::Add, "StrictHostKeyChecking=accept-new"),
            (KnownHostsPolicy::AcceptAll, "StrictHostKeyChecking=no"),
        ] {
            let mut client = fake.client(Duration::from_secs(7), true);
            client.config.identity_file = key.to_string_lossy().into_owned();
            client.options.known_hosts = policy;
            client.options.server_alive_interval = Some(Duration::from_secs(13));
            client.options.control_persist_idle = Some(Duration::from_secs(60));
            let command = client.master_command(
                &fake.program,
                "builder@worker",
                Path::new("/private/control/master"),
                Path::new("/private/control/log"),
                true,
            );
            let args: Vec<_> = command
                .as_std()
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            for expected in [
                expected,
                "BatchMode=yes",
                "ConnectionAttempts=1",
                "ConnectTimeout=7",
                "ServerAliveInterval=13",
                "IdentitiesOnly=yes",
                "ControlPersist=no",
                "ForkAfterAuthentication=no",
                "-M",
                "-N",
                "builder@worker",
            ] {
                assert!(args.iter().any(|argument| argument == expected), "{args:?}");
            }
            assert!(
                args.iter()
                    .any(|argument| argument == key.to_str().unwrap())
            );
            assert!(!args.iter().any(|argument| argument == "-f"));
            assert!(
                !args
                    .iter()
                    .any(|argument| argument.starts_with("IgnoreUnknown="))
            );
        }

        let client = fake.client(Duration::from_secs(1), false);
        let command = client.master_command(
            &fake.program,
            "builder@worker",
            Path::new("/private/master"),
            Path::new("/private/log"),
            false,
        );
        assert!(
            command
                .as_std()
                .get_args()
                .all(|arg| arg != "IdentitiesOnly=yes")
        );
        assert!(
            command
                .as_std()
                .get_args()
                .all(|arg| arg != "ForkAfterAuthentication=no")
        );
    }

    #[tokio::test]
    async fn capability_probe_deadline_and_cancellation_reap_before_authentication() {
        for cancelled in [false, true] {
            let fake = FakeSsh::new("capability-stall");
            let timeout = if cancelled {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(200)
            };
            let mut client = fake.client(timeout, true);
            let program = fake.program.clone();
            let directory = fake.directory.path().to_owned();
            let connecting =
                tokio::spawn(async move { client.connect_using(&program, Some(&directory)).await });
            fake.wait_for_pid("capability-pids").await;
            assert!(
                std::fs::read_dir(fake.directory.path())
                    .unwrap()
                    .all(|entry| !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("rch-")),
                "a stalled capability probe must not create a private control directory"
            );
            if cancelled {
                connecting.abort();
                assert!(connecting.await.unwrap_err().is_cancelled());
            } else {
                let error = connecting.await.unwrap().unwrap_err();
                assert!(format!("{error:#}").contains("timed out"), "{error:#}");
            }
            assert!(fake.pids("master-pids").is_empty());
            assert_eq!(fake.pids("capability-pids").len(), 1);
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn client_without_fork_option_remains_supported() {
        let fake = FakeSsh::new("old-client");
        let mut client = fake.client(Duration::from_secs(3), true);
        fake.connect(&mut client).await.unwrap();
        assert!(client.is_connected());
        client.disconnect().await.unwrap();
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn foreground_options_preserve_user_ignore_unknown_configuration() {
        let directory = Arc::new(
            SshControlDir::new(tempfile::Builder::new().prefix("rch-").tempdir().unwrap()).unwrap(),
        );
        let config = directory.path().join("user-config");
        std::fs::write(
            &config,
            "IgnoreUnknown RchFixtureExtension\nRchFixtureExtension yes\n",
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let capability = ssh_can_disable_background_before(Path::new("ssh"), deadline)
            .await
            .unwrap();
        let client = SshClient::new(WorkerConfig::default(), SshOptions::default());
        let master = client.master_command(
            Path::new("ssh"),
            "none",
            &directory.path().join("master"),
            &directory.path().join("log"),
            capability,
        );
        // -G inspects the real client's configuration without connecting. Use
        // precisely the master's options, including its backgrounding policy.
        let mut command = tokio::process::Command::new("ssh");
        command
            .args(["-G", "-F"])
            .arg(config)
            .args(master.as_std().get_args())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let process = OwnedSshProcess::spawn(&mut command, Some(directory), None).unwrap();
        assert!(process.wait_until(deadline).await.unwrap().success());
    }

    #[tokio::test]
    async fn authentication_deadline_kills_and_reaps_without_starting_fallback() {
        // The deadline also covers the option check that runs before the
        // master. On a loaded host that check alone can use up a short one, so
        // a deadline that fell before the master started is tried once more
        // with more time. The stand-in never answers within any of them.
        for timeout in [200, 2_000, 10_000].map(Duration::from_millis) {
            let fake = FakeSsh::new("auth-stall");
            let mut client = fake.client(timeout, true);
            let start = Instant::now();
            let error = fake.connect(&mut client).await.unwrap_err();
            assert!(format!("{error:#}").contains("timed out"), "{error:#}");
            assert!(is_connection_error(&error));
            assert!(start.elapsed() < timeout + Duration::from_millis(1_800));
            assert!(!client.is_connected());
            let masters = fake.pids("master-pids").len();
            if masters == 0 {
                continue;
            }
            assert_eq!(masters, 1);
            fake.assert_reaped().await;
            return;
        }
        panic!("every deadline passed before the SSH master started");
    }

    #[tokio::test]
    async fn cancelling_authentication_kills_and_reaps_child() {
        let fake = FakeSsh::new("auth-stall");
        let mut client = fake.client(Duration::from_secs(30), true);
        let program = fake.program.clone();
        let directory = fake.directory.path().to_owned();
        let connecting =
            tokio::spawn(async move { client.connect_using(&program, Some(&directory)).await });
        fake.wait_for_pid("master-pids").await;
        connecting.abort();
        assert!(connecting.await.unwrap_err().is_cancelled());
        fake.assert_reaped().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unexpected_master_exit_stops_proxy_descendant_before_reaping() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let directory = tempfile::tempdir().unwrap();
        let (input, mut release_exit) = UnixStream::pair().unwrap();
        let mut command = tokio::process::Command::new("sh");
        command
            .args([
                "-c",
                r#"printf '%s\n' "$$" > "$1/master-pid"
sleep 30 &
printf '%s\n' "$!" > "$1/proxy-pid"
read -r release
exit 37
"#,
                "rch-master-exit-fixture",
            ])
            .arg(directory.path())
            .stdin(std::process::Stdio::from(OwnedFd::from(input)))
            // This is the actual master's null-output path, not the separate
            // output-draining cancellation path exercised by self-test tests.
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let process = OwnedSshProcess::spawn(&mut command, None, None).unwrap();
        let (master, proxy) = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let pid = |name| {
                    std::fs::read_to_string(directory.path().join(name))
                        .ok()?
                        .trim()
                        .parse::<u32>()
                        .ok()
                };
                if let (Some(master), Some(proxy)) = (pid("master-pid"), pid("proxy-pid")) {
                    break (master, proxy);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("master and proxy must start before triggering the exit");
        let proxy_state = std::fs::read_to_string(format!("/proc/{proxy}/stat")).unwrap();
        assert!(!matches!(
            proxy_state
                .rsplit_once(") ")
                .and_then(|(_, fields)| fields.chars().next()),
            Some('Z' | 'X')
        ));

        // Release a natural leader exit; no timeout, disconnect, or caller
        // cancellation requests group cleanup on behalf of the supervisor.
        release_exit.write_all(b"exit now\n").unwrap();
        let status = process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(status.code(), Some(37), "preserve the leader's real exit");
        assert!(!Path::new(&format!("/proc/{master}")).try_exists().unwrap());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let terminated = match std::fs::read_to_string(format!("/proc/{proxy}/stat")) {
                    Ok(stat) => matches!(
                        stat.rsplit_once(") ")
                            .and_then(|(_, fields)| fields.chars().next()),
                        Some('Z' | 'X')
                    ),
                    Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                };
                if terminated {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("an unexpected master exit must stop its still-live proxy descendant");
    }

    #[cfg(target_os = "linux")]
    async fn run_blocked_sigchld_fixture(mode: &str) {
        // Block SIGCHLD before exec/runtime/test-thread creation. Only this
        // disposable process inherits the mask; the shared test runner does not
        // change its signal handlers, mask, or environment.
        let mut command = tokio::process::Command::new("env");
        command
            .arg("--block-signal=CHLD")
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::ssh_connection_tests::owned_process_group_blocked_sigchld_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RCH_TEST_BLOCKED_SIGCHLD_MODE", mode)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(20), command.output())
            .await
            .expect("isolated blocked-SIGCHLD fixture must finish")
            .unwrap();
        assert!(
            output.status.success(),
            "blocked-SIGCHLD {mode} fixture failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("blocked-sigchld-verified"),
            "the exact helper must run, not an empty filtered test suite"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_reaps_with_blocked_sigchld() {
        run_blocked_sigchld_fixture("exit").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_cancellation_reaps_with_blocked_sigchld() {
        run_blocked_sigchld_fixture("cancel").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_wait_can_resume_with_blocked_sigchld() {
        run_blocked_sigchld_fixture("resume").await;
    }

    #[cfg(target_os = "linux")]
    async fn run_ignored_sigchld_fixture(mode: &str) {
        // Some /bin/sh implementations reset SIGCHLD during exec despite
        // `trap '' CHLD`. Bash preserves it; the isolated child asserts the
        // inherited disposition before exercising the actual spawn path.
        let mut command = tokio::process::Command::new("/bin/bash");
        command
            .args([
                "-c",
                "trap '' CHLD; exec \"$@\"",
                "rch-ignored-child-signal",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::ssh_connection_tests::owned_process_group_ignored_sigchld_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RCH_TEST_IGNORED_SIGCHLD_MODE", mode)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(20), command.output())
            .await
            .expect("isolated ignored-SIGCHLD fixture must finish")
            .unwrap();
        assert!(
            output.status.success(),
            "ignored-SIGCHLD {mode} fixture failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("ignored-sigchld-verified"),
            "the exact helper must run, not an empty filtered test suite"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_reaps_with_ignored_sigchld() {
        run_ignored_sigchld_fixture("exit").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_cancellation_reaps_with_ignored_sigchld() {
        run_ignored_sigchld_fixture("cancel").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owned_process_group_drop_reaps_with_ignored_sigchld() {
        run_ignored_sigchld_fixture("drop").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inherited_group_capture_reaps_with_ignored_sigchld() {
        for mode in ["capture-success", "capture-failure", "capture-signal"] {
            run_ignored_sigchld_fixture(mode).await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "invoked in an isolated process by the ignored-SIGCHLD tests"]
    async fn owned_process_group_ignored_sigchld_child() {
        use std::os::unix::process::ExitStatusExt;
        use tokio::io::AsyncWriteExt;

        fn child_signal_mask(field: &str) -> u64 {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .unwrap();
            u64::from_str_radix(mask.trim(), 16).unwrap()
                & (1_u64 << (rustix::process::Signal::CHILD.as_raw() - 1))
        }

        fn alive(pid: u32) -> bool {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => !matches!(
                    stat.rsplit_once(") ")
                        .and_then(|(_, fields)| fields.chars().next()),
                    Some('Z' | 'X')
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => panic!("inspect owned fixture process {pid}: {error}"),
            }
        }

        let mode = std::env::var("RCH_TEST_IGNORED_SIGCHLD_MODE").unwrap();
        assert_ne!(
            child_signal_mask("SigIgn:"),
            0,
            "inherit explicit SIGCHLD ignore"
        );
        let original_mask = child_signal_mask("SigBlk:");
        if let Some(outcome) = mode.strip_prefix("capture-") {
            let mut command = tokio::process::Command::new("sh");
            command.args([
                "-c",
                "printf 'complete receipt\\n'; printf 'diagnostic\\n' >&2; case $1 in success) exit 0;; failure) exit 37;; signal) kill -TERM \"$$\";; *) exit 99;; esac",
                "rch-inherited-capture",
                outcome,
            ]);
            let output = capture_supervised_output_inherited_group(
                &mut command,
                None,
                128,
                128,
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .expect("pipe EOF must not lose the auto-reaped supervisor's exit status");
            match outcome {
                "success" => assert!(output.status.success()),
                "failure" => assert_eq!(output.status.code(), Some(37)),
                "signal" => assert_eq!(output.status.signal(), Some(15)),
                _ => panic!("unknown capture outcome"),
            }
            assert_eq!(output.stdout, b"complete receipt\n");
            assert_eq!(output.stderr, b"diagnostic\n");
            assert_eq!(child_signal_mask("SigBlk:"), original_mask);
            println!("ignored-sigchld-verified {mode}");
            return;
        }

        assert!(matches!(mode.as_str(), "exit" | "cancel" | "drop"));
        let mut command = tokio::process::Command::new("sh");
        command
            .args([
                "-c",
                "sleep 30 &\nprintf '%s\\n' \"$!\"\nIFS= read -r release\nprintf 'leader exited\\n'\nexit 37\n",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let mut group = OwnedProcessGroup::spawn(&mut command).unwrap();
        let leader = group.child.id().unwrap();
        let mut input = group.take_stdin().unwrap();
        let mut output = BufReader::new(group.take_stdout().unwrap());
        let mut ready = String::new();
        tokio::time::timeout(Duration::from_secs(3), output.read_line(&mut ready))
            .await
            .expect("owned descendant must announce its PID")
            .unwrap();
        let descendant = ready.trim().parse::<u32>().unwrap();
        assert!(alive(leader) && alive(descendant));

        let exact_process = |pid: u32| {
            let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
            rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap()
        };
        let mut exact_processes = vec![exact_process(leader), exact_process(descendant)];
        // This separate group must survive every cleanup path below.
        let mut unrelated_command = tokio::process::Command::new("sleep");
        unrelated_command.arg("30");
        let mut unrelated = OwnedProcessGroup::spawn(&mut unrelated_command).unwrap();
        let unrelated_pid = unrelated.child.id().unwrap();
        exact_processes.push(exact_process(unrelated_pid));
        if mode == "cancel" {
            group.start_kill().unwrap();
        } else {
            input.write_all(b"exit now\n").await.unwrap();
        }

        // Do not poll group.wait() yet: its old late handler installation
        // would hide the spawn-time defect. The exited leader must remain
        // waitable while its inherited output pipe is still held by a child.
        let pid = rustix::process::Pid::from_raw(i32::try_from(leader).unwrap()).unwrap();
        let inspected = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                use rustix::process::{WaitId, WaitIdOptions, waitid};
                match waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                ) {
                    Ok(Some(_)) => break Ok(()),
                    Ok(None) | Err(rustix::io::Errno::INTR) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => break Err(error),
                }
            }
        })
        .await
        .expect("leader must exit before the first owned wait");
        if let Err(error) = inspected {
            // A regression can invalidate the old owner's numeric PID. Do not
            // exercise its unsafe Drop while reporting that failed invariant;
            // the test retained exact kernel handles before releasing anyone.
            std::mem::forget(group);
            std::mem::forget(unrelated);
            for process in &exact_processes {
                let _ = rustix::process::pidfd_send_signal(process, rustix::process::Signal::KILL);
            }
            panic!("owned leader was auto-reaped before explicit wait: {error}");
        }
        if mode != "cancel" {
            assert!(
                alive(descendant),
                "the descendant must still hold the output pipe"
            );
        }
        if mode == "drop" {
            drop(group);
        } else {
            let status = tokio::time::timeout(Duration::from_secs(3), group.wait())
                .await
                .expect("explicit wait must finish")
                .unwrap();
            if mode == "cancel" {
                assert_eq!(
                    status.signal(),
                    Some(rustix::process::Signal::KILL.as_raw())
                );
            } else {
                assert_eq!(status.code(), Some(37));
            }
            assert!(group.child.id().is_none(), "the leader must be reaped");
            assert_eq!(
                group.wait().await.unwrap(),
                status,
                "repeated wait is harmless"
            );
        }
        let mut tail = String::new();
        tokio::time::timeout(Duration::from_secs(3), output.read_to_string(&mut tail))
            .await
            .expect("cleanup must stop the pipe-holding descendant")
            .unwrap();
        assert_eq!(
            tail,
            if mode == "cancel" {
                ""
            } else {
                "leader exited\n"
            }
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while Path::new(&format!("/proc/{leader}")).exists() || alive(descendant) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cleanup must reap the leader and stop its descendant");
        assert!(
            alive(unrelated_pid),
            "cleanup must leave unrelated groups alone"
        );
        unrelated.start_kill().unwrap();
        tokio::time::timeout(Duration::from_secs(3), unrelated.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(child_signal_mask("SigBlk:"), original_mask);
        println!("ignored-sigchld-verified {mode}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "invoked in an isolated process by the blocked-SIGCHLD tests"]
    async fn owned_process_group_blocked_sigchld_child() {
        use std::os::unix::process::ExitStatusExt;
        use tokio::io::AsyncWriteExt;

        fn assert_signal_blocked() {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let bit = 1_u64 << (rustix::process::Signal::CHILD.as_raw() - 1);
            let field_mask = |field: &str| {
                let raw = status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .unwrap();
                u64::from_str_radix(raw.trim(), 16).unwrap()
            };
            assert_eq!(
                field_mask("SigIgn:") & bit,
                0,
                "SIGCHLD must not be ignored in the blocked-SIGCHLD fixture"
            );
            assert_ne!(
                field_mask("SigBlk:") & bit,
                0,
                "the actual runtime thread must block SIGCHLD"
            );
        }

        fn alive(pid: u32) -> bool {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => !matches!(
                    stat.rsplit_once(") ")
                        .and_then(|(_, fields)| fields.chars().next()),
                    Some('Z' | 'X')
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => panic!("inspect owned fixture process {pid}: {error}"),
            }
        }

        let mode = std::env::var("RCH_TEST_BLOCKED_SIGCHLD_MODE").unwrap();
        assert!(matches!(mode.as_str(), "exit" | "cancel" | "resume"));
        assert_signal_blocked();
        let mut command = tokio::process::Command::new("sh");
        command
            .args([
                "-c",
                "sleep 30 &\nprintf '%s\\n' \"$!\"\nIFS= read -r release\nprintf 'leader exited\\n'\nexit 37\n",
            ])
            .stdin(std::process::Stdio::piped())
            // The descendant inherits this pipe. EOF requires its termination,
            // not merely reaping the leader or observing an exit status.
            .stdout(std::process::Stdio::piped());
        let mut group = OwnedProcessGroup::spawn(&mut command).unwrap();
        let leader = group.child.id().unwrap();
        let mut input = group.take_stdin().unwrap();
        let mut output = BufReader::new(group.take_stdout().unwrap());
        let mut ready = String::new();
        tokio::time::timeout(Duration::from_secs(3), output.read_line(&mut ready))
            .await
            .expect("owned descendant must announce its PID")
            .unwrap();
        let descendant = ready.trim().parse::<u32>().unwrap();
        assert!(alive(leader) && alive(descendant));

        if mode != "exit" {
            // Dropping a pending wait future must retain ownership and leave a
            // live workload alone across several periodic kernel inspections.
            assert!(
                tokio::time::timeout(Duration::from_millis(350), group.wait())
                    .await
                    .is_err(),
                "a healthy leader cannot complete without release"
            );
            assert_eq!(group.child.id(), Some(leader));
            assert!(alive(leader) && alive(descendant));
        }
        let result = if mode == "cancel" {
            group.start_kill().unwrap();
            tokio::time::timeout(Duration::from_secs(3), group.wait()).await
        } else {
            let waiting = group.wait();
            tokio::pin!(waiting);
            // Keep this exact wait future pending before releasing the leader:
            // the old signal-only implementation then hangs, whereas a fast
            // exit before the first waitid would not exercise the defect.
            assert!(
                tokio::time::timeout(Duration::from_millis(350), &mut waiting)
                    .await
                    .is_err(),
                "periodic readiness checks must not kill a healthy process"
            );
            assert!(alive(leader) && alive(descendant));
            assert_signal_blocked();
            input.write_all(b"exit now\n").await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), &mut waiting).await
        };
        if !matches!(result.as_ref(), Ok(Ok(_))) {
            // The baseline negative also reaches this cleanup: after its
            // timeout a fresh WNOWAIT check can see the already-exited leader.
            // Kill its still-owned group before reporting the assertion.
            let _ = group.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(3), group.wait()).await;
        }
        let status = result
            .expect("owned wait must progress without SIGCHLD delivery")
            .unwrap();
        if mode == "cancel" {
            assert_eq!(
                status.signal(),
                Some(rustix::process::Signal::KILL.as_raw())
            );
        } else {
            assert_eq!(
                status.code(),
                Some(37),
                "preserve the leader's actual status"
            );
        }
        assert!(group.child.id().is_none(), "the leader must be reaped");
        assert!(!Path::new(&format!("/proc/{leader}")).try_exists().unwrap());
        assert_eq!(
            group.wait().await.unwrap(),
            status,
            "repeated wait is harmless"
        );
        let mut tail = String::new();
        tokio::time::timeout(Duration::from_secs(3), output.read_to_string(&mut tail))
            .await
            .expect("the descendant must release its inherited output pipe")
            .unwrap();
        assert_eq!(
            tail,
            if mode == "cancel" {
                ""
            } else {
                "leader exited\n"
            }
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while alive(descendant) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no live pipe-holding descendant may remain");
        assert_signal_blocked();
        println!("blocked-sigchld-verified {mode}");
    }

    #[tokio::test]
    async fn scaled_connection_budget_admits_high_latency_readiness_without_retry() {
        let default_scale = crate::timing::TimingScale::default();
        let enlarged_scale = crate::timing::TimingScale::try_from(2.0).unwrap();
        let baseline = SshOptions::default().connect_timeout;
        let default_budget = default_scale.duration(baseline);
        let enlarged_budget = enlarged_scale.duration(baseline);
        let readiness_delay = baseline + Duration::from_secs(2);
        let default_ssh = FakeSsh::new("readiness-barrier");
        let enlarged_ssh = FakeSsh::new("readiness-barrier");
        let mut default_client = default_ssh.client(default_budget, true);
        let mut enlarged_client = enlarged_ssh.client(enlarged_budget, true);
        let started = Instant::now();

        // Both real masters start before the same latency interval. The
        // default ten-second budget expires while authentication is held;
        // scale two leaves several seconds for the actual readiness probe.
        // Concurrent clients keep this test to one twelve-second delay.
        let (default_result, enlarged_result, ()) =
            tokio::time::timeout(enlarged_budget + Duration::from_secs(5), async {
                tokio::join!(
                    default_ssh.connect(&mut default_client),
                    enlarged_ssh.connect(&mut enlarged_client),
                    async {
                        tokio::join!(
                            default_ssh.wait_for_pid("master-pids"),
                            enlarged_ssh.wait_for_pid("master-pids"),
                        );
                        tokio::time::sleep(readiness_delay).await;
                        std::fs::write(
                            default_ssh.directory.path().join("release-ready"),
                            b"ready\n",
                        )
                        .unwrap();
                        std::fs::write(
                            enlarged_ssh.directory.path().join("release-ready"),
                            b"ready\n",
                        )
                        .unwrap();
                    },
                )
            })
            .await
            .expect("both connection attempts must remain bounded");

        let error = default_result.expect_err("the unscaled budget must expire before readiness");
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert!(!default_client.is_connected());
        enlarged_result.expect("the enlarged budget must admit the same delayed readiness");
        assert!(enlarged_client.is_connected());
        assert!(started.elapsed() >= readiness_delay);
        assert!(
            default_ssh.pids("check-pids").is_empty(),
            "an expired authentication attempt must not probe a late socket"
        );
        assert_eq!(enlarged_ssh.pids("check-pids").len(), 1);
        for ssh in [&default_ssh, &enlarged_ssh] {
            assert_eq!(ssh.pids("capability-pids").len(), 1);
            assert_eq!(
                ssh.pids("master-pids").len(),
                1,
                "scaling must not introduce a fallback connection or replay"
            );
        }

        enlarged_client.disconnect().await.unwrap();
        assert!(!enlarged_client.is_connected());
        drop(default_client);
        drop(enlarged_client);
        tokio::join!(default_ssh.assert_reaped(), enlarged_ssh.assert_reaped());
    }

    #[tokio::test]
    async fn stalled_readiness_probe_shares_deadline_and_is_reaped() {
        // The budget must outlast starting the master and one probe on a
        // loaded worker; the stalled probe then uses up whatever is left.
        let fake = FakeSsh::new("probe-stall");
        let mut client = fake.client(Duration::from_secs(2), true);
        let error = fake.connect(&mut client).await.unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert_eq!(fake.pids("master-pids").len(), 1);
        assert_eq!(fake.pids("check-pids").len(), 1);
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn unsuccessful_readiness_probe_never_marks_client_connected() {
        // As above: time for at least one probe to start and be refused.
        let fake = FakeSsh::new("probe-reject");
        let mut client = fake.client(Duration::from_secs(2), false);
        assert!(fake.connect(&mut client).await.is_err());
        assert!(!client.is_connected());
        assert!(!fake.pids("check-pids").is_empty());
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn dropping_and_disconnecting_ready_client_reap_master() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(3), true);
        fake.connect(&mut client).await.unwrap();
        assert!(client.is_connected());
        client.disconnect().await.unwrap();
        assert!(!client.is_connected());
        fake.assert_reaped().await;

        fake.connect(&mut client).await.unwrap();
        assert!(client.is_connected());
        drop(client);
        fake.assert_reaped().await;
        assert_eq!(fake.pids("master-pids").len(), 2);
    }

    #[tokio::test]
    async fn failed_connect_makes_one_attempt_and_preserves_diagnostic() {
        for (mode, expected) in [
            ("fail", "Permission denied (publickey)."),
            ("refused", "Connection refused"),
            ("vpn-down", "Network is unreachable"),
        ] {
            let fake = FakeSsh::new(mode);
            let mut client = fake.client(Duration::from_secs(3), true);
            let error = fake.connect(&mut client).await.unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert!(is_connection_error(&error));
            assert_eq!(
                fake.pids("master-pids").len(),
                1,
                "one scheduled probe must make only one connection attempt"
            );
            fake.assert_reaped().await;
        }
        assert!(!is_connection_error(&anyhow::anyhow!(
            "Command timed out after 10s"
        )));
    }

    #[tokio::test]
    async fn expired_queued_pool_borrows_leave_a_healthy_master_untouched() {
        for run_command in [false, true] {
            for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                let fake = FakeSsh::new("ready");
                let config = fake.client(Duration::from_secs(3), true).config;
                let pool = SshPool::new(SshOptions {
                    control_master: true,
                    ..SshOptions::default()
                });
                let entry = pool.get_or_create_client_entry(&config).await;
                fake.connect(&mut *entry.write().await).await.unwrap();
                let state = entry
                    .read()
                    .await
                    .session
                    .as_ref()
                    .unwrap()
                    .process
                    .state
                    .clone();
                let blocked = entry.write().await;
                // Establish the real stand-in first, then pause only the
                // queued borrow. OS process startup must not race virtual time.
                tokio::time::pause();
                let budget = Duration::from_secs(2);
                let deadline = Instant::now() + budget;
                let operation = async {
                    if run_command {
                        pool.run_with_timeout_until(
                            &config,
                            "echo must-not-run",
                            Duration::from_secs(30),
                            deadline,
                        )
                        .await
                        .map(|_| ())
                    } else {
                        pool.get_or_connect_until(&config, deadline)
                            .await
                            .map(|_| ())
                    }
                };
                tokio::pin!(operation);
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                tokio::time::advance(budget + lateness).await;
                drop(blocked);
                let result = operation.await;
                tokio::time::resume();
                assert!(result.is_err());
                assert!(entry.read().await.is_connected());
                assert!(!state.borrow().draining);
                assert_eq!(state.borrow().active_commands, 0);
                assert_eq!(fake.pids("master-pids").len(), 1);
                assert_eq!(fake.pids("check-pids").len(), 1);
                pool.close(&config.id).await.unwrap();
                drop(entry);
                fake.assert_reaped().await;
            }
        }
    }

    #[tokio::test]
    async fn pool_disable_cancels_authentication_and_queued_borrows() {
        let fake = FakeSsh::new("auth-stall");
        let config = fake.client(Duration::from_secs(30), true).config;
        let pool = Arc::new(SshPool::new(SshOptions {
            connect_timeout: Duration::from_secs(30),
            control_master: true,
            ..SshOptions::default()
        }));
        let entry = pool.get_or_create_client_entry(&config).await;
        let connecting_entry = entry.clone();
        let program = fake.program.clone();
        let directory = fake.directory.path().to_owned();
        let connecting = tokio::spawn(async move {
            connecting_entry
                .write()
                .await
                .connect_using(&program, Some(&directory))
                .await
        });
        fake.wait_for_pid("master-pids").await;

        let mut queued = tokio::task::JoinSet::new();
        for index in 0..16 {
            let pool = pool.clone();
            let config = config.clone();
            queued.spawn(async move {
                if index % 2 == 0 {
                    pool.run_with_timeout(&config, "echo ok", Duration::from_secs(30))
                        .await
                } else {
                    pool.run_with_timeout_until(
                        &config,
                        "echo ok",
                        Duration::from_secs(30),
                        Instant::now() + Duration::from_secs(30),
                    )
                    .await
                }
            });
        }
        // Let the callers reach the per-worker client lock held by the
        // stalled authentication, then revoke all their generation permits.
        tokio::task::yield_now().await;
        tokio::time::timeout(
            Duration::from_secs(1),
            pool.set_worker_enabled(&config.id, false),
        )
        .await
        .expect("disable must not wait on authentication's client lock");
        // Re-enable before collecting task outcomes: a watch receiver may
        // coalesce false/true, but the generation still revokes old work.
        pool.set_worker_enabled(&config.id, true).await;
        let error = tokio::time::timeout(Duration::from_secs(1), connecting)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(format!("{error:#}").contains("revoked"), "{error:#}");
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(result) = queued.join_next().await {
                assert!(result.unwrap().is_err());
            }
        })
        .await
        .expect("queued callers must be cancelled without waiting their timeout");
        assert_eq!(fake.pids("master-pids").len(), 1);
        fake.assert_reaped().await;

        let ready = FakeSsh::new("ready");
        let fresh = pool.get_or_create_client_entry(&config).await;
        assert!(!Arc::ptr_eq(&entry, &fresh));
        // Previously returned handles stay revoked after explicit re-enable.
        assert!(ready.connect(&mut *entry.write().await).await.is_err());
        ready.connect(&mut *fresh.write().await).await.unwrap();
        assert!(fresh.read().await.is_connected());
        assert_eq!(ready.pids("master-pids").len(), 1);
        pool.close(&config.id).await.unwrap();
        ready.assert_reaped().await;
    }

    #[tokio::test]
    async fn pool_close_cancels_authentication_and_revokes_old_handles() {
        for all in [false, true] {
            let fake = FakeSsh::new("auth-stall");
            let config = fake.client(Duration::from_secs(30), true).config;
            let pool = Arc::new(SshPool::new(SshOptions {
                connect_timeout: Duration::from_secs(30),
                control_master: true,
                ..SshOptions::default()
            }));
            let entry = pool.get_or_create_client_entry(&config).await;
            let connecting_entry = entry.clone();
            let program = fake.program.clone();
            let directory = fake.directory.path().to_owned();
            let connecting = tokio::spawn(async move {
                connecting_entry
                    .write()
                    .await
                    .connect_using(&program, Some(&directory))
                    .await
            });
            fake.wait_for_pid("master-pids").await;

            let queued = pool.get_or_connect(&config);
            tokio::pin!(queued);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(queued.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let (closed, rejected) = tokio::time::timeout(Duration::from_secs(3), async {
                // Drive the queued caller while closing. A fair RwLock can
                // reserve its reader permit before it observes revocation;
                // leaving that future unpolled would retain the permit.
                tokio::join!(
                    async {
                        if all {
                            pool.close_all().await
                        } else {
                            pool.close(&config.id).await
                        }
                    },
                    &mut queued,
                )
            })
            .await
            .expect("close must revoke authentication before waiting for its lock");
            closed.unwrap();
            assert!(connecting.await.unwrap().is_err());
            assert!(rejected.is_err());
            fake.assert_reaped().await;

            let ready = FakeSsh::new("ready");
            assert!(ready.connect(&mut *entry.write().await).await.is_err());
            assert!(ready.pids("master-pids").is_empty());
            let fresh = pool.get_or_create_client_entry(&config).await;
            assert!(!Arc::ptr_eq(&entry, &fresh));
            ready.connect(&mut *fresh.write().await).await.unwrap();
            assert!(fresh.read().await.is_connected());
            pool.close(&config.id).await.unwrap();
            ready.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn pool_close_deadline_includes_unpolled_queued_borrows() {
        for all in [false, true] {
            let fake = FakeSsh::new("auth-stall");
            let config = fake.client(Duration::from_secs(30), true).config;
            let pool = Arc::new(SshPool::new(SshOptions {
                connect_timeout: Duration::from_secs(30),
                control_master: true,
                ..SshOptions::default()
            }));
            let entry = pool.get_or_create_client_entry(&config).await;
            let connecting_entry = entry.clone();
            let program = fake.program.clone();
            let directory = fake.directory.path().to_owned();
            let connecting = tokio::spawn(async move {
                connecting_entry
                    .write()
                    .await
                    .connect_using(&program, Some(&directory))
                    .await
            });
            fake.wait_for_pid("master-pids").await;

            let queued = pool.get_or_connect(&config);
            tokio::pin!(queued);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(queued.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            // Deliberately stop polling this queued reader. Once authentication
            // releases its writer, the reserved reader permit can block cleanup
            // just like a held client guard. Revocation must still reap children
            // and reject the queued caller when it eventually resumes.
            let closed = tokio::time::timeout(Duration::from_secs(3), async {
                if all {
                    pool.close_all().await
                } else {
                    pool.close(&config.id).await
                }
            })
            .await
            .expect("an unpolled queued borrow must not block closure indefinitely");
            assert!(
                closed.is_err(),
                "the reserved permit prevents confirmed cleanup"
            );
            assert!(
                tokio::time::timeout(Duration::from_secs(3), connecting)
                    .await
                    .expect("authentication must cancel despite an unpolled borrower")
                    .unwrap()
                    .is_err()
            );
            fake.assert_reaped().await;
            assert_eq!(pool.active_connections().await, 0);
            assert!(queued.await.is_err());
            assert!(fake.connect(&mut *entry.write().await).await.is_err());
            assert_eq!(fake.pids("master-pids").len(), 1);
        }
    }

    #[tokio::test]
    async fn pool_close_reaps_masters_while_clients_remain_borrowed() {
        for all in [false, true] {
            let fake = FakeSsh::new("ready");
            let config = fake.client(Duration::from_secs(3), true).config;
            let pool = SshPool::new(SshOptions {
                control_master: true,
                ..SshOptions::default()
            });
            let entry = pool.get_or_create_client_entry(&config).await;
            fake.connect(&mut *entry.write().await).await.unwrap();
            let borrowed = entry.read().await;
            let transport = borrowed.external_transport().unwrap();

            let result = tokio::time::timeout(Duration::from_secs(3), async {
                if all {
                    pool.close_all().await
                } else {
                    pool.close(&config.id).await
                }
            })
            .await
            .expect("a retained client lock must not block pool closure indefinitely");
            assert!(
                result.is_err(),
                "the retained lock prevents confirmed disconnect"
            );
            assert!(!borrowed.is_connected());
            assert!(transport.arguments().is_err());
            let status = borrowed
                .session
                .as_ref()
                .unwrap()
                .process
                .wait_until(Instant::now() + Duration::from_secs(3))
                .await
                .unwrap();
            assert!(!status.success());
            fake.assert_reaped().await;
            drop(transport);
            drop(borrowed);
            assert!(fake.connect(&mut *entry.write().await).await.is_err());
            assert_eq!(fake.pids("master-pids").len(), 1);
        }
    }

    #[tokio::test]
    async fn pool_shutdown_is_terminal_for_existing_and_new_workers() {
        let fake = FakeSsh::new("ready");
        let config = fake.client(Duration::from_secs(3), true).config;
        let pool = SshPool::default();
        let entry = pool.get_or_create_client_entry(&config).await;
        fake.connect(&mut *entry.write().await).await.unwrap();
        pool.shutdown().await.unwrap();
        fake.assert_reaped().await;

        // Administrative reload and new worker discovery cannot undo daemon
        // shutdown or resurrect a previously returned client.
        pool.set_worker_enabled(&config.id, false).await;
        pool.set_worker_enabled(&config.id, true).await;
        for id in [config.id.clone(), WorkerId::new("after-shutdown")] {
            let mut worker = config.clone();
            worker.id = id;
            assert!(pool.get_or_connect(&worker).await.is_err());
            assert!(
                pool.run_with_timeout(&worker, "echo must-not-run", Duration::from_secs(30))
                    .await
                    .is_err()
            );
            let late = pool.get_or_create_client_entry(&worker).await;
            assert!(fake.connect(&mut *late.write().await).await.is_err());
        }
        assert!(fake.connect(&mut *entry.write().await).await.is_err());
        assert_eq!(pool.active_connections().await, 0);
        assert_eq!(fake.pids("master-pids").len(), 1);
    }

    #[tokio::test]
    async fn pool_close_revokes_detached_endpoint_clients_too() {
        for all in [false, true] {
            let original = FakeSsh::new("ready");
            let replacement = FakeSsh::new("ready");
            let mut config = original.client(Duration::from_secs(3), true).config;
            let pool = SshPool::default();
            let old = pool.get_or_create_client_entry(&config).await;
            original.connect(&mut *old.write().await).await.unwrap();
            config.host.push_str("-replacement");
            let new = pool.get_or_create_client_entry(&config).await;
            assert!(!Arc::ptr_eq(&old, &new));
            replacement.connect(&mut *new.write().await).await.unwrap();

            if all {
                pool.close_all().await.unwrap();
            } else {
                pool.close(&config.id).await.unwrap();
            }
            tokio::join!(original.assert_reaped(), replacement.assert_reaped());
            assert!(!old.read().await.is_connected());
            assert!(!new.read().await.is_connected());
            assert!(original.connect(&mut *old.write().await).await.is_err());
            assert!(replacement.connect(&mut *new.write().await).await.is_err());
            assert_eq!(original.pids("master-pids").len(), 1);
            assert_eq!(replacement.pids("master-pids").len(), 1);
        }
    }

    #[tokio::test]
    async fn disabled_pool_policy_survives_close_retarget_and_explicit_reenable() {
        let fake = FakeSsh::new("ready");
        let mut config = fake.client(Duration::from_secs(3), true).config;
        let pool = SshPool::default();
        pool.set_worker_enabled(&config.id, false).await;
        for _ in 0..3 {
            assert!(pool.get_or_connect(&config).await.is_err());
            assert!(
                pool.run_with_timeout(&config, "echo ok", Duration::from_secs(1))
                    .await
                    .is_err()
            );
            pool.close(&config.id).await.unwrap();
            pool.close_all().await.unwrap();
            config.host.push_str("-retargeted");
        }
        assert_eq!(pool.active_connections().await, 0);
        assert!(fake.pids("master-pids").is_empty());

        pool.set_worker_enabled(&config.id, true).await;
        let entry = pool.get_or_create_client_entry(&config).await;
        fake.connect(&mut *entry.write().await).await.unwrap();
        assert!(entry.read().await.is_connected());
        pool.close(&config.id).await.unwrap();
        fake.assert_reaped().await;
    }

    #[tokio::test]
    async fn pool_disable_reaps_idle_and_active_masters_without_client_lock() {
        for active in [false, true] {
            let fake = FakeSsh::new("ready");
            let config = fake.client(Duration::from_secs(3), true).config;
            let pool = SshPool::new(SshOptions {
                control_master: true,
                control_persist_idle: Some(Duration::from_secs(60)),
                ..SshOptions::default()
            });
            let entry = pool.get_or_create_client_entry(&config).await;
            fake.connect(&mut *entry.write().await).await.unwrap();
            let borrowed = entry.read().await;
            let process = &borrowed.session.as_ref().unwrap().process;
            let activity = active.then(|| process.begin_use().unwrap());

            pool.set_worker_enabled(&config.id, false).await;
            let status = process
                .wait_until(Instant::now() + Duration::from_secs(3))
                .await
                .unwrap();
            assert!(!status.success());
            assert!(!borrowed.is_connected());
            assert!(borrowed.execute("echo must-not-run").await.is_err());
            drop(activity);
            drop(borrowed);
            drop(entry);
            fake.assert_reaped().await;
        }
    }

    #[tokio::test]
    async fn active_commands_prevent_idle_expiry_and_release_restarts_timer() {
        let mut command = tokio::process::Command::new("sleep");
        command.arg("30");
        let process =
            OwnedSshProcess::spawn(&mut command, None, Some(Duration::from_millis(100))).unwrap();
        let first = process.begin_use().unwrap();
        let second = process.begin_use().unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        first.complete();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            process.is_running(),
            "the remaining command still owns the master"
        );
        second.complete();
        assert!(
            process.is_running(),
            "expiry starts after the last command completes"
        );
        let status = process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!status.success());
        assert!(!process.is_running());
        assert!(process.begin_use().is_err());
    }

    #[test]
    fn a_missing_remote_command_is_a_result_and_a_lost_connection_is_not() {
        use std::io::{Error as IoError, ErrorKind};
        let missing = IoError::new(ErrorKind::NotFound, "remote command not found");
        assert_eq!(
            finished_exit_code(Err(openssh::Error::Remote(missing))).unwrap(),
            127
        );
        for lost in [
            openssh::Error::RemoteProcessTerminated,
            openssh::Error::Disconnected,
            openssh::Error::Remote(IoError::new(ErrorKind::BrokenPipe, "wait failed")),
        ] {
            let error = finished_exit_code(Err(lost)).unwrap_err();
            assert_eq!(error.to_string(), "Failed to wait for command completion");
        }
    }

    #[tokio::test]
    async fn cancelled_command_retires_master_after_other_commands_finish() {
        let mut command = tokio::process::Command::new("sleep");
        command.arg("30");
        let process = OwnedSshProcess::spawn(&mut command, None, None).unwrap();
        let cancelled = process.begin_use().unwrap();
        let running = process.begin_use().unwrap();
        drop(cancelled);
        assert!(
            process.begin_use().is_err(),
            "a draining master rejects new work"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            process.state.borrow().outcome.is_none(),
            "cancellation must not kill another active command's master"
        );
        running.complete();
        let status = process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!status.success());
    }

    #[tokio::test]
    async fn expired_pooled_connection_can_connect_again() {
        let fake = FakeSsh::new("ready");
        let mut client = fake.client(Duration::from_secs(3), true);
        client.options.control_persist_idle = Some(Duration::from_secs(1));
        fake.connect(&mut client).await.unwrap();
        client
            .session
            .as_ref()
            .unwrap()
            .process
            .wait_until(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!client.is_connected());
        fake.connect(&mut client).await.unwrap();
        assert!(client.is_connected());
        client.disconnect().await.unwrap();
        fake.assert_reaped().await;
        assert_eq!(fake.pids("master-pids").len(), 2);
    }
}

/// The client-owned lifetime policy for an SSH control master.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ControlPersistMode {
    /// Close the control master when its client is dropped or disconnected.
    Closed,
    /// Keep a warm control master for the given idle seconds between commands.
    IdleFor(NonZeroUsize),
    /// Requested idle exceeded usize; caller falls back to Closed.
    TooLarge(u64),
}

/// Decide idle expiry for an SSH session. A warm master is kept ONLY for the
/// explicit connection-reuse path (`control_master` + a configured non-zero idle);
/// every other case closes with its owning client. OpenSSH persistence is always
/// disabled so cancellation can kill and reap the actual master process.
fn control_persist_mode(control_master: bool, idle: Option<Duration>) -> ControlPersistMode {
    match idle {
        Some(idle) if control_master && !idle.is_zero() => match usize::try_from(idle.as_secs()) {
            Ok(secs) => match NonZeroUsize::new(secs) {
                Some(nonzero) => ControlPersistMode::IdleFor(nonzero),
                None => ControlPersistMode::Closed,
            },
            Err(_) => ControlPersistMode::TooLarge(idle.as_secs()),
        },
        _ => ControlPersistMode::Closed,
    }
}

#[cfg(test)]
mod control_persist_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn non_mux_sessions_never_persist_forever() {
        // The per-call paths (control_master=false) must close after use.
        assert_eq!(
            control_persist_mode(false, None),
            ControlPersistMode::Closed
        );
        assert_eq!(
            control_persist_mode(false, Some(Duration::from_secs(60))),
            ControlPersistMode::Closed
        );
    }

    #[test]
    fn mux_without_idle_closes() {
        assert_eq!(control_persist_mode(true, None), ControlPersistMode::Closed);
        assert_eq!(
            control_persist_mode(true, Some(Duration::from_secs(0))),
            ControlPersistMode::Closed
        );
    }

    #[test]
    fn mux_with_idle_keeps_warm() {
        assert_eq!(
            control_persist_mode(true, Some(Duration::from_secs(60))),
            ControlPersistMode::IdleFor(NonZeroUsize::new(60).unwrap())
        );
    }
}
