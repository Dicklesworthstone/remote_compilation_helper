//! Same-identity job observation and recovery. No command execution/replay path.
use crate::ui::context::OutputContext;
use anyhow::{Context, Result};
use clap::Subcommand;
#[cfg(unix)]
use rch_common::job_identity::journal::RetainedJournalSnapshot;
use rch_common::job_identity::{DurableJobLease, default_job_lease_directory};
use rch_common::process_identity::OwnerPresence;
use serde_json::{Value, json};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;

#[derive(Debug, Subcommand)]
pub enum JobsAction {
    /// List local wrappers without an acknowledged terminal state, omitting recovery data
    ///
    /// Incomplete history exits 1 with RCH-E336. Inspect data.journal_errors
    /// before treating an empty list as evidence of quiescence.
    Pending,
    /// Read one local journal immediately, without waiting or contacting the daemon
    Show {
        /// Exact rchw- ID with the lowercase, hyphenated UUID from the
        /// original dispatcher. Missing history leaves execution and delivery unknown.
        wrapper_id: String,
        /// Check one published file, including its declared result directory
        /// (e.g. reports/test.json). Exit 0 only for matching current bytes.
        /// This reads local evidence only and never replays the job.
        #[arg(long, value_name = "PATH")]
        verify_result: Option<std::path::PathBuf>,
        /// Read only the original publication digests for these exact paths
        /// from retained local history. Repeat for up to 64 distinct files.
        /// Without an independently saved build ID and worker, show only
        /// the observed identity and exit 1. Never runs or recovers a job.
        #[arg(long, value_name = "DIR/FILE", conflicts_with = "verify_result")]
        result_digest: Vec<std::path::PathBuf>,
        /// Exact decimal admission.remote_build_id string saved by the caller.
        #[arg(long, value_name = "ID", requires = "result_digest")]
        expect_build_id: Option<String>,
        /// Exact admission.worker_id saved for that same attempt.
        #[arg(long, value_name = "WORKER", requires = "result_digest")]
        expect_worker: Option<String>,
        /// Also compare the saved admission.caller_command_fingerprint when known.
        #[arg(long, value_name = "BLAKE3", requires = "result_digest")]
        expect_command_fingerprint: Option<String>,
    },
    /// Follow the original wrapper/result, without starting another build
    ///
    /// An acknowledged exit 102 alone leaves the program result and delivery
    /// uncertain. Compare the saved exec receipt and inspect the files. Use
    /// jobs show on the original dispatcher if the wrapper cannot be found.
    ///
    /// For a build started with exec --detach this shows its whole output and
    /// ends with its exit code, as often as you ask, until seven days after its end.
    Attach {
        wrapper_id: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Cancel the exact daemon build and cooperatively stop its wrapper
    Cancel {
        wrapper_id: String,
        /// Override the wait budget; by default allow the daemon's scaled cleanup window
        #[arg(long)]
        timeout_secs: Option<u64>,
    },
    /// Retire a phantom build whose wrapper is gone and whose worker cannot
    /// confirm a cancellation. Refused for a live wrapper; without a worker
    /// answer the build must have been silent for 24h. Releases its slots
    /// and keeps a terminal record (exit 130, reason phantom_build_forgotten)
    Forget {
        /// Wrapper id, or an unambiguous daemon build id from `rch --json queue`
        job_id: String,
    },
    /// Preview reclaimable terminal job history; pass --apply to remove it
    ///
    /// Incomplete reports exit 1 with RCH-E336. Check data.report.errors
    /// and data.report.reclaimed for partial results.
    Prune {
        /// Minimum heartbeat age, as a positive integer with s, m, h or d
        #[arg(long, default_value = "24h", value_parser = parse_prune_age)]
        older_than: std::time::Duration,
        /// Remove only acknowledged terminal journals whose evidence is released
        #[arg(long)]
        apply: bool,
    },
    /// Reconcile completion and retrieve outstanding outputs; never replay
    ///
    /// Use the original wrapper ID for pending delivery. Reading an already
    /// terminal report cannot restore files from a retired attempt.
    ///
    /// To relocate unfinished collection after publication starts, set
    /// transfer.retrieval_staging_dir to a fresh, private absolute directory.
    /// Run this command with RCH_RECOVERY_RELOCATE_STAGING set to the same
    /// wrapper ID. Leave RCH_RECOVERY_ARTIFACT_EXCLUSIONS unset.
    Recover {
        wrapper_id: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
        /// End a job whose command has finished, without copying its outputs back
        ///
        /// For outputs that nobody needs or that do not fit on this disk. Until
        /// a job is settled, it keeps its source folder on the worker, and other
        /// builds of the project cannot use that folder. Refused while the
        /// command or its wrapper still runs. The report has the command's own
        /// exit code as command_exit_code. The job itself ends with 102 if
        /// something was left out.
        #[arg(long, conflicts_with_all = ["cargo_json", "daemon_managed", "abandon_lost_results"])]
        without_outputs: bool,
        /// Give up this declared --result-dir as well. Repeat it for each one
        #[arg(long, value_name = "DIR", requires = "without_outputs")]
        without_result_dir: Vec<std::path::PathBuf>,
        /// Emit the original opt-in invocation's retained Cargo JSON on stdout
        #[arg(long)]
        cargo_json: bool,
        /// Give up outstanding results when the original --result-dest has
        /// disappeared or changed device. Records failed delivery (102) and
        /// releases the completed worker attempt. This cannot be undone.
        #[arg(long, conflicts_with_all = ["cargo_json", "daemon_managed"])]
        abandon_lost_results: bool,
        /// Internal daemon admission: stdin lifetime and SSH foreground support.
        #[arg(long, hide = true, action = clap::ArgAction::Set)]
        daemon_managed: Option<bool>,
        /// Internal settlement of completed jobs using only local daemon IPC.
        #[arg(
            long,
            hide = true,
            requires = "daemon_managed",
            conflicts_with = "cargo_json"
        )]
        daemon_local_only: bool,
        /// Internal retirement of an old dead wrapper that was never admitted.
        #[arg(long, hide = true, requires = "daemon_local_only")]
        daemon_pre_admission: bool,
    },
}

fn parse_prune_age(value: &str) -> std::result::Result<std::time::Duration, String> {
    let invalid =
        || "expected a positive integer duration with s, m, h or d (for example 24h)".to_owned();
    let (number, seconds_per_unit) = if let Some(number) = value.strip_suffix('s') {
        (number, 1)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 60 * 60)
    } else if let Some(number) = value.strip_suffix('d') {
        (number, 24 * 60 * 60)
    } else {
        return Err(invalid());
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let seconds = number
        .parse::<u64>()
        .ok()
        .and_then(|amount| amount.checked_mul(seconds_per_unit))
        .filter(|seconds| *seconds > 0 && seconds.checked_mul(1000).is_some())
        .ok_or_else(invalid)?;
    Ok(std::time::Duration::from_secs(seconds))
}

/// `all` belongs to the plain listing, which has no action.
pub async fn run(action: Option<JobsAction>, all: bool, ctx: &OutputContext) -> Result<()> {
    #[cfg(unix)]
    {
        let Some(action) = action else {
            let directory = default_job_lease_directory();
            let listing = if all {
                read_job_listing(&directory)
            } else {
                read_recent_jobs(&directory, crate::hook::unix_ms_now())
            };
            return emit_job_history(ctx, "jobs", &listing.map_err(manual_journal_error)?);
        };
        anyhow::ensure!(
            !all,
            "`--all` lists every job; use it as `rch jobs --all`, without another subcommand"
        );
        if let JobsAction::Recover {
            daemon_managed: Some(can_disable_background),
            ..
        } = &action
        {
            return run_daemon_managed_recovery(*can_disable_background, run_unix(action, ctx))
                .await;
        }
        run_unix(action, ctx).await.map_err(manual_journal_error)
    }
    #[cfg(not(unix))]
    {
        let _ = (action, all, ctx);
        anyhow::bail!("durable jobs require Unix daemon IPC")
    }
}

/// Marked only after a daemon-owned recovery attempt has unwound. Typed
/// observations from an ordinary manual command remain explicit errors.
#[derive(Debug, thiserror::Error)]
#[error("automatic recovery is waiting for worker settlement; ownership retained")]
struct AutomaticRecoveryPending;

#[derive(Debug, thiserror::Error)]
#[error("automatic recovery is waiting for the job journal owner; ownership retained")]
struct AutomaticRecoveryDeferred;

#[cfg(unix)]
fn automatic_recovery_result(result: Result<()>) -> Result<()> {
    result.map_err(|error| {
        if error.is::<rch_common::job_recovery::WorkerSettlementPending>() {
            error.context(AutomaticRecoveryPending)
        } else if error.is::<crate::hook::JobJournalBusy>() {
            // Only the journal gate's exact contention result is deferred.
            // Namespace, permissions, identity and other I/O failures must
            // remain failures, even if their diagnostics mention a busy lock.
            error.context(AutomaticRecoveryDeferred)
        } else {
            error
        }
    })
}

/// Classify only errors witnessed by the journal reader. In particular,
/// ENOENT on a sidecar, socket or subsequent verification proves nothing
/// about the presence of the original journal. Keep paths and bytes private.
#[cfg(unix)]
fn journal_lookup_error(error: &anyhow::Error) -> Option<rch_common::ApiError> {
    use crate::hook::JobLookupError;
    use crate::state::primitives::JournalReadError;
    use rch_common::ErrorCode::{
        BuildJobHistoryInvalid as Invalid, BuildJobHistoryNotFound as Missing,
        BuildJobHistoryUnreadable as Unreadable,
    };
    use rch_common::job_identity::journal::JournalDocumentError;
    use rustix::io::Errno;

    let (code, reason, detail) = if let Some(failure) = error.downcast_ref::<JobLookupError>() {
        match failure {
            JobLookupError::InvalidWrapper => {
                let mut api =
                    rch_common::ApiError::from_code(rch_common::ErrorCode::ConfigValidationError)
                        .with_context("reason", "invalid_wrapper");
                api.message = "Invalid job wrapper ID".into();
                let advice = "Use the exact rchw- ID with a lowercase, hyphenated UUID from the original exec receipt";
                api.details = Some(advice.into());
                api.remediation = vec![advice.into()];
                return Some(api);
            }
            JobLookupError::Malformed => (Invalid, "malformed_journal", failure.to_string()),
            JobLookupError::Unsupported => (Invalid, "unsupported_journal", failure.to_string()),
            JobLookupError::IdentityMismatch => (Invalid, "identity_mismatch", failure.to_string()),
        }
    } else if let Some(document) = error.downcast_ref::<JournalDocumentError>() {
        match document {
            JournalDocumentError::NonRegular => (Unreadable, "non_regular", document.to_string()),
            JournalDocumentError::Oversized { .. } | JournalDocumentError::Grew { .. } => {
                (Invalid, "oversized_journal", document.to_string())
            }
        }
    } else {
        let stage = error.downcast_ref::<JournalReadError>()?;
        match stage {
            JournalReadError::Directory(Errno::NOENT) => (
                Missing,
                "directory_not_found",
                "job history directory not found".into(),
            ),
            JournalReadError::Leaf(Errno::NOENT) => (
                Missing,
                "journal_not_found",
                "no journal under the supplied wrapper ID".into(),
            ),
            JournalReadError::Directory(errno) | JournalReadError::Leaf(errno) => {
                let directory = matches!(stage, JournalReadError::Directory(_));
                let reason = match (*errno, directory) {
                    (Errno::ACCESS | Errno::PERM, true) => "directory_access_denied",
                    (Errno::ACCESS | Errno::PERM, false) => "journal_access_denied",
                    (Errno::LOOP | Errno::NOTDIR, true) => "unsafe_directory",
                    (Errno::LOOP | Errno::NOTDIR, false) => "unsafe_journal",
                    (_, true) => "directory_open_failed",
                    (_, false) => "journal_open_failed",
                };
                let target = if directory {
                    "journal directory"
                } else {
                    "journal"
                };
                (
                    Unreadable,
                    reason,
                    format!("cannot open {target} ({errno})"),
                )
            }
            JournalReadError::Changed | JournalReadError::Verification => (
                Unreadable,
                "directory_unverified",
                "cannot verify the journal directory".into(),
            ),
            JournalReadError::Read => {
                let io = error.downcast_ref::<std::io::Error>()?;
                (
                    Unreadable,
                    "journal_read_failed",
                    format!("journal read failed ({})", io.kind()),
                )
            }
        }
    };
    Some(
        rch_common::ApiError::from_code(code)
            .with_context("reason", reason)
            .with_details(format!(
                "{detail}. Check the original dispatcher, RCH_STATE_HOME and saved exec receipt. Execution and delivery remain unknown. Do not resubmit or release work based on this error."
            )),
    )
}

/// A manual command that meets the journal gate's exact contention result
/// lost a race with another owner, most often rchd's own recovery of an
/// orphaned wrapper. That is a retryable observation, not the RCH-E504
/// internal-state error the generic boundary would report. Only the typed
/// error qualifies; diagnostics that merely mention a busy lock stay as they are.
#[cfg(unix)]
fn manual_journal_error(error: anyhow::Error) -> anyhow::Error {
    // Keep an already classified cancellation or deadline authoritative.
    if error.is::<rch_common::ApiError>() {
        return error;
    }
    if !error
        .chain()
        .any(|cause| cause.is::<crate::hook::JobJournalBusy>())
    {
        return match journal_lookup_error(&error) {
            Some(api) => api.into(),
            None => error,
        };
    }
    rch_common::ApiError::from_code(rch_common::ErrorCode::BuildJobJournalBusy)
        .with_details(format!("{error:#}"))
        .into()
}

/// Used only by the outer CLI exit boundary, after owned recovery futures and
/// their journal/transport guards have been dropped. Never infer a retryable
/// observation from diagnostic text or a remote workload's exit code.
pub(crate) fn automatic_recovery_exit_code(error: &anyhow::Error) -> Option<i32> {
    if error.is::<AutomaticRecoveryPending>() {
        Some(rch_common::job_recovery::AUTOMATIC_RECOVERY_PENDING_EXIT_CODE)
    } else if error.is::<AutomaticRecoveryDeferred>() {
        Some(rch_common::job_recovery::AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE)
    } else {
        None
    }
}

#[cfg(unix)]
async fn run_daemon_managed_recovery(
    can_disable_background: bool,
    operation: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    // The daemon owns this exact process group. Never signal a shell's group
    // if the internal option was invoked outside that contract.
    let group = rustix::process::getpid();
    anyhow::ensure!(
        rustix::process::getpgrp() == group,
        "daemon-managed recovery must own its process group"
    );
    let parent =
        rustix::io::dup(std::io::stdin()).context("duplicate daemon recovery lifetime pipe")?;
    match run_automatic_recovery(
        can_disable_background,
        automatic_recovery_parent_closed(parent),
        operation,
    )
    .await
    {
        Some(result) => automatic_recovery_result(result),
        None => {
            // EOF also covers daemon death/restart. Every automatic transport
            // remains in this group; its live leader pins identity, so no stale
            // PID or remote build is signalled. Dropping operation first closes
            // heartbeat writers without retiring their durable source claims.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            anyhow::bail!("daemon recovery permission ended; journal retained")
        }
    }
}

#[cfg(unix)]
tokio::task_local! {
    /// Set only around the daemon's recover command. Manual recovery keeps
    /// its existing SSH configuration and retry behavior.
    static AUTOMATIC_RECOVERY_SSH: bool;
}

#[cfg(unix)]
pub(crate) async fn run_automatic_recovery<F, C>(
    can_disable_background: bool,
    parent_closed: C,
    operation: F,
) -> Option<F::Output>
where
    F: std::future::Future,
    C: std::future::Future,
{
    AUTOMATIC_RECOVERY_SSH
        .scope(can_disable_background, async {
            tokio::select! {
                biased;
                _ = parent_closed => None,
                result = operation => Some(result),
            }
        })
        .await
}

/// Read the private parent pipe without a blocking stdin thread, which would
/// otherwise keep the CLI runtime alive after successful recovery. Any data,
/// EOF, or read error closes the admission; the daemon sends no input frames.
#[cfg(unix)]
async fn automatic_recovery_parent_closed(parent: std::os::fd::OwnedFd) -> std::io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(&parent)?;
    rustix::fs::fcntl_setfl(&parent, flags | rustix::fs::OFlags::NONBLOCK)?;
    let mut byte = [0u8];
    // Observe an already-closed parent before polling any recovery work; a
    // newly registered AsyncFd may not receive its first readiness event yet.
    match rustix::io::read(&parent, &mut byte) {
        Ok(_) => return Ok(()),
        Err(rustix::io::Errno::AGAIN) => {}
        Err(error) => return Err(error.into()),
    }
    let parent = tokio::io::unix::AsyncFd::new(parent)?;
    loop {
        let mut ready = parent.readable().await?;
        if let Ok(result) = ready.try_io(|parent| {
            rustix::io::read(parent.get_ref(), &mut byte).map_err(std::io::Error::from)
        }) {
            return result.map(|_| ());
        }
    }
}

/// Apply before the destination so command-line policy takes precedence over
/// the user's SSH config. These builders are polled in the recovery task;
/// their spawned helper tasks only drain pipes or write existing heartbeats.
#[cfg(unix)]
pub(crate) fn configure_automatic_recovery_ssh(command: &mut tokio::process::Command) {
    if let Ok(can_disable_background) = AUTOMATIC_RECOVERY_SSH.try_with(|value| *value) {
        rch_common::ssh::configure_oneshot_ssh(command, can_disable_background);
    }
}

/// Fixed, shell-safe options for rsync's nested SSH. Keep them before later
/// options so automatic recovery cannot reuse or fork a user control master.
#[cfg(unix)]
pub(crate) fn automatic_recovery_ssh_options() -> String {
    let mut command = tokio::process::Command::new("ssh");
    configure_automatic_recovery_ssh(&mut command);
    command
        .as_std()
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn owner_presence(lease: &DurableJobLease) -> OwnerPresence {
    rch_common::process_identity::owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref())
}

#[cfg(unix)]
fn presence_label(presence: OwnerPresence) -> &'static str {
    match presence {
        OwnerPresence::Live => "live",
        OwnerPresence::Absent => "absent",
        OwnerPresence::Unknown => "unknown",
    }
}

pub(crate) fn process_matches(lease: &DurableJobLease) -> bool {
    owner_presence(lease) == OwnerPresence::Live
}

/// The daemon's scan is only an observation. Its child reloads the journal
/// later and must refuse a different owner even though a manual command may
/// follow the recorded socket instead of the caller's configuration.
#[cfg(unix)]
fn validate_automatic_recovery_owner(lease: &DurableJobLease) -> Result<()> {
    if AUTOMATIC_RECOVERY_SSH.try_with(|_| ()).is_ok() {
        let socket = super::helpers::configured_socket_path()?;
        anyhow::ensure!(
            lease.is_owned_by_daemon_socket(std::path::Path::new(&socket))?,
            "job {} belongs to another daemon at {}; automatic recovery from {} refused; journal retained",
            lease.identity.local_wrapper_id,
            lease.daemon_socket_path.as_ref().map_or_else(
                || "<unrecorded>".to_owned(),
                |path| path.display().to_string(),
            ),
            socket,
        );
    }
    Ok(())
}

/// A recorded endpoint is ownership evidence. Never substitute the caller's
/// current daemon when that endpoint is invalid or unavailable. Only journals
/// written before daemon ownership was recorded use the configured endpoint.
#[cfg(unix)]
pub(crate) fn job_daemon_socket(lease: &DurableJobLease) -> Result<std::path::PathBuf> {
    anyhow::ensure!(
        lease.has_supported_schema(),
        "job {} has an unsupported lease schema or invalid daemon ownership; journal retained",
        lease.identity.local_wrapper_id,
    );
    validate_automatic_recovery_owner(lease)?;
    if let Some(socket_path) = &lease.daemon_socket_path {
        anyhow::ensure!(
            socket_path.is_absolute(),
            "job {} has an invalid daemon socket path {:?}; ownership remains unresolved",
            lease.identity.local_wrapper_id,
            socket_path,
        );
        return Ok(socket_path.clone());
    }
    anyhow::ensure!(
        lease.schema_version == 1,
        "job {} has no recorded daemon owner; ownership remains unresolved",
        lease.identity.local_wrapper_id,
    );
    Ok(super::helpers::configured_socket_path()?.into())
}

#[cfg(unix)]
async fn send_job_daemon_command(
    lease: &DurableJobLease,
    command: &str,
    cancellation_deadline: Option<Instant>,
) -> Result<String> {
    let socket_path = job_daemon_socket(lease)?;
    super::helpers::send_daemon_command_to_socket_with_cancellation_deadline(
        &socket_path,
        command,
        cancellation_deadline.map(tokio::time::Instant::from_std),
    )
    .await
    .with_context(|| {
        format!(
            "could not contact the daemon at {} for job {}; ownership remains unresolved",
            socket_path.display(),
            lease.identity.local_wrapper_id,
        )
    })
}

#[cfg(unix)]
pub(crate) async fn query(lease: &DurableJobLease) -> Result<Value> {
    let id = lease
        .identity
        .remote_build_id
        .context("job was never admitted; no remote execution to attach")?;
    let response = send_job_daemon_command(
        lease,
        &format!(
            "GET /builds/{id}?local_wrapper_id={}\n",
            lease.identity.local_wrapper_id
        ),
        None,
    )
    .await?;
    parse_job_status(lease, &response)
}

#[cfg(unix)]
fn parse_job_status(lease: &DurableJobLease, response: &str) -> Result<Value> {
    let (header, body) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))
        .context("daemon response has no body")?;
    // An error envelope is not authoritative absence or completion. In
    // particular, never use a 5xx `not_found` body to settle ownership.
    let mut status = header.lines().next().unwrap_or_default().split_whitespace();
    anyhow::ensure!(
        matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) && status.next() == Some("200"),
        "daemon refused job status; ownership remains unresolved"
    );
    let payload: Value = serde_json::from_str(body)?;
    match payload.get("status").and_then(Value::as_str) {
        Some("active") => validate_identity(lease, &payload["active"])?,
        Some("completed") => {
            validate_completion(lease, &payload)?;
        }
        Some("not_found") => {}
        Some("identity_mismatch") => {
            anyhow::bail!("daemon build identity mismatch; no action taken")
        }
        _ => anyhow::bail!("daemon did not provide authoritative job status: {payload}"),
    }
    Ok(payload)
}

fn validate_identity(lease: &DurableJobLease, record: &Value) -> Result<()> {
    anyhow::ensure!(
        record.get("local_wrapper_id").and_then(Value::as_str)
            == Some(lease.identity.local_wrapper_id.as_str()),
        "daemon wrapper identity mismatch"
    );
    anyhow::ensure!(
        record.get("worker_id").and_then(Value::as_str) == lease.worker_id.as_deref(),
        "daemon worker identity mismatch"
    );
    anyhow::ensure!(
        record["id"].as_u64() == lease.identity.remote_build_id,
        "daemon build identity mismatch"
    );
    Ok(())
}

/// Completion may win before cancellation or while its request is in flight.
/// Accept only a complete receipt for the original wrapper/build/worker tuple;
/// a status string alone is not authority to stop a wrapper or retire its work.
pub(crate) fn validate_completion(lease: &DurableJobLease, reply: &Value) -> Result<i32> {
    anyhow::ensure!(
        reply["status"] == "completed"
            && reply["local_wrapper_id"].as_str() == Some(lease.identity.local_wrapper_id.as_str()),
        "daemon completion identity mismatch"
    );
    let id = lease
        .identity
        .remote_build_id
        .filter(|id| *id > 0)
        .context("completion requires an admitted build identity")?;
    let worker = lease
        .worker_id
        .as_deref()
        .filter(|worker| !worker.is_empty())
        .context("completion requires an admitted worker identity")?;
    anyhow::ensure!(
        reply["record"]["id"].as_u64() == Some(id)
            && reply["record"]["worker_id"].as_str() == Some(worker),
        "daemon completion build/worker mismatch"
    );
    reply["record"]["exit_code"]
        .as_i64()
        .and_then(|code| i32::try_from(code).ok())
        .context("completion has no valid exit code")
}

#[derive(Debug, PartialEq, Eq)]
enum AdmittedCancellation {
    StopWrapper,
    AlreadyCompleted(i32),
}

fn validate_admitted_cancellation(
    lease: &DurableJobLease,
    reply: &Value,
) -> Result<AdmittedCancellation> {
    validate_admitted_cancellation_receipt(lease, reply)
        .map_err(|error| cancellation_unconfirmed_error(lease, error))
}

fn cancellation_unconfirmed_error(
    lease: &DurableJobLease,
    error: impl Into<anyhow::Error>,
) -> anyhow::Error {
    // A failed response leaves this exact job's custody unresolved. Include
    // recovery in details too: plaintext output does not render remediation.
    let error = error.into();
    let recovery = format!(
        "After the original wrapper stops, run `rch jobs recover {}` to reconcile the same job without replay",
        lease.identity.local_wrapper_id
    );
    let forget = lease.identity.remote_build_id.map(|_| {
        format!(
            "If the wrapper is gone and the worker can never answer, `rch jobs forget {}` retires the build (after 24h of silence without a worker answer)",
            lease.identity.local_wrapper_id
        )
    });
    let mut api = rch_common::ApiError::from_code(rch_common::ErrorCode::CancelCleanupFailed)
        .with_details(match &forget {
            Some(forget) => format!("{error:#}\n{recovery}\n{forget}"),
            None => format!("{error:#}\n{recovery}"),
        });
    api.message = "Cancellation outcome is unconfirmed".to_string();
    api.remediation = vec![
        format!(
            "Observe the original job with `rch jobs attach {}`; its outcome is still uncertain",
            lease.identity.local_wrapper_id
        ),
        recovery,
        "Keep its journal and reservations until terminal acknowledgement".to_string(),
    ];
    api.remediation.extend(forget);
    anyhow::Error::new(api)
}

fn parse_cancellation_response(lease: &DurableJobLease, response: &str) -> Result<Value> {
    let parsed = (|| {
        let (header, body) = response
            .split_once("\r\n\r\n")
            .or_else(|| response.split_once("\n\n"))
            .with_context(|| format!("missing cancellation response body: {response:?}"))?;
        let mut status = header.lines().next().unwrap_or_default().split_whitespace();
        anyhow::ensure!(
            matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) && status.next() == Some("200"),
            "daemon refused cancellation; response: {response:?}"
        );
        serde_json::from_str(body)
            .with_context(|| format!("invalid cancellation response JSON: {response:?}"))
    })();
    parsed.map_err(|error| cancellation_unconfirmed_error(lease, error))
}

fn validate_admitted_cancellation_receipt(
    lease: &DurableJobLease,
    reply: &Value,
) -> Result<AdmittedCancellation> {
    if reply["status"] == "completed" {
        return validate_completion(lease, reply).map(AdmittedCancellation::AlreadyCompleted);
    }
    anyhow::ensure!(
        reply["status"] == "cancelled",
        "cancellation was not acknowledged: {reply}"
    );
    let id = lease
        .identity
        .remote_build_id
        .filter(|id| *id > 0)
        .context("cancellation requires an admitted build identity")?;
    let worker = lease
        .worker_id
        .as_deref()
        .filter(|worker| !worker.is_empty())
        .context("cancellation requires an admitted worker identity")?;
    anyhow::ensure!(
        reply["build_id"].as_u64() == Some(id) && reply["worker_id"].as_str() == Some(worker),
        "daemon cancellation build/worker mismatch; no wrapper stop requested"
    );
    // The build endpoint fences the wrapper in its request and does not
    // currently echo it. If a peer does echo it, disagreement is fatal.
    if let Some(wrapper) = reply.get("local_wrapper_id") {
        anyhow::ensure!(
            wrapper.as_str() == Some(lease.identity.local_wrapper_id.as_str()),
            "daemon cancellation wrapper identity mismatch"
        );
    }
    Ok(AdmittedCancellation::StopWrapper)
}

/// Once the original owner is positively absent, reload before reconciling:
/// it may have persisted a recovery intent or final acknowledgement while the
/// daemon status request was in flight. Never erase that newer evidence.
fn same_unfinished_owner_without_recovery(
    observed: &DurableJobLease,
    latest: &DurableJobLease,
) -> bool {
    observed.identity == latest.identity
        && observed.schema_version == latest.schema_version
        && observed.daemon_socket_path == latest.daemon_socket_path
        && observed.worker_id == latest.worker_id
        && observed.wrapper_pid == latest.wrapper_pid
        && observed.process_start_ticks == latest.process_start_ticks
        && observed.boot_id == latest.boot_id
        && observed.process_birth == latest.process_birth
        && latest.recovery.is_none()
        && !latest.terminal_acknowledged
}

/// Recovery may ask the daemon to settle an unlaunched Unix preparation,
/// but must not turn observation of a dead client into cancellation of work
/// that could be running remotely. The daemon rechecks its original endpoint
/// and journal before releasing anything; keep that journal unclaimed here.
#[cfg(unix)]
fn abandoned_preparation_can_be_cancelled(lease: &DurableJobLease, status: &Value) -> bool {
    use rch_common::job_identity::JobLifecycleState;
    use rch_common::process_identity::ProcessIdentity;

    if status["status"] != "active"
        || !lease.has_supported_schema()
        || lease.state != JobLifecycleState::Running
        || lease.phase != "sync_up"
        || lease.terminal_acknowledged
        || lease.exit_code.is_some()
        || lease.recovery.is_some()
        || lease.wrapper_pid <= 1
    {
        return false;
    }
    let Some(identity) = lease.owner_identity() else {
        return false;
    };
    let active = &status["active"];
    let Ok(endpoint) = serde_json::from_value::<rch_common::WorkerConfig>(
        active["worker_endpoint"]["config"].clone(),
    ) else {
        return false;
    };
    validate_identity(lease, active).is_ok()
        && active["location"] == "remote"
        && active["heartbeat_phase"] == "sync_up"
        && active["hook_pid"].as_u64() == Some(u64::from(lease.wrapper_pid))
        && active["hook_process_identity"]
            .as_str()
            .and_then(ProcessIdentity::from_record)
            .as_ref()
            == Some(&identity)
        && lease.worker_id.as_deref() == Some(endpoint.id.as_str())
        && rch_common::declared_os(&endpoint.tags).as_deref() != Some("windows")
        && owner_presence(lease) == OwnerPresence::Absent
}

fn completed_cancellation_report(lease: &DurableJobLease, code: i32) -> Value {
    // Remote completion is not evidence that local artifact retrieval or
    // terminal acknowledgement finished. Leave the owner's journal intact.
    let mut report = json!({
        "status": "completed",
        "identity": lease.identity,
        "exit_code": code,
        "terminal_acknowledged": lease.terminal_acknowledged,
        "has_recovery_journal": lease.recovery.is_some(),
        "wrapper_stop_requested": false,
    });
    if !lease.terminal_acknowledged
        && let Some(recipe) = &lease.recovery
        && recipe["retired"] != true
    {
        report["next_step"] = format!(
            "The command has ended, so there was nothing to cancel, but the job is not settled. {}",
            how_to_settle(recipe, &lease.identity.local_wrapper_id)
        )
        .into();
    }
    report
}

/// How to settle a job whose command has ended.
fn how_to_settle(recipe: &Value, wrapper: &str) -> String {
    // Cargo's JSON reply still needs a copy after the delivery is recorded.
    let reply_open = !recipe["caller_json_policy"].is_null() && recipe["retired"] != true;
    // The result of such a job is decided: recovery only releases what it holds.
    if recipe["outputs_given_up"] == true || (!recipe["returned"].is_null() && !reply_open) {
        format!("`rch jobs recover {wrapper}` settles it and copies nothing")
    } else {
        let end = crate::hook::command_without_outputs(recipe)
            .unwrap_or_else(|| format!("rch jobs recover --without-outputs {wrapper}"));
        format!(
            "`rch jobs recover {wrapper}` fetches its outputs. If nobody needs them, \
             `{end}` ends it without them"
        )
    }
}

fn validate_queued_cancellation(wrapper: &str, reply: &Value) -> Result<()> {
    anyhow::ensure!(
        reply["local_wrapper_id"].as_str() == Some(wrapper),
        "daemon cancellation wrapper identity mismatch"
    );
    match reply["status"].as_str() {
        Some("cancelled_before_start") => anyhow::ensure!(
            reply["exit_code"].as_i64() == Some(130) && reply["build_id"].is_null(),
            "invalid cancellation-before-start receipt"
        ),
        Some("cancelled") => anyhow::ensure!(
            reply["build_id"].as_u64().is_some_and(|id| id > 0),
            "admitted cancellation has no build identity"
        ),
        Some("completed") => anyhow::ensure!(
            reply["record"]["id"].as_u64().is_some_and(|id| id > 0),
            "completion has no build identity"
        ),
        _ => anyhow::bail!("cancellation was not acknowledged: {reply}"),
    }
    Ok(())
}

/// Output failures must not produce a success status or a second stdout document.
#[derive(Debug, thiserror::Error)]
#[error("job output could not be delivered")]
pub(crate) struct JobOutputFailure(#[source] crate::ui::context::OutputError);

impl From<std::io::Error> for JobOutputFailure {
    fn from(error: std::io::Error) -> Self {
        Self(crate::ui::context::OutputError::Delivery(error))
    }
}

fn emit(ctx: &OutputContext, command: &str, payload: &Value) -> Result<()> {
    if payload["status"] == "cancelled" || payload["cancelled"] == true {
        // A terminal report carries the id as a number, `jobs show` as text.
        let build = match &payload["identity"]["remote_build_id"] {
            Value::Null => &payload["remote_build_id"],
            id => id,
        };
        ctx.info(&format!(
            "Build {} was cancelled: rchd recorded exit {}. Its exit code {} is the worker's stop code, not a resource refusal.",
            build.as_str().map_or_else(|| build.to_string(), str::to_owned),
            payload["daemon_exit_code"],
            payload["exit_code"],
        ));
    }
    let envelope = rch_common::ApiResponse::ok(command, payload);
    emit_envelope(ctx, &envelope)
}

pub(super) fn emit_envelope(ctx: &OutputContext, envelope: &impl serde::Serialize) -> Result<()> {
    let result = if ctx.is_json() {
        ctx.json(envelope)
    } else {
        ctx.json_force(envelope)
    };
    result.map_err(JobOutputFailure)?;
    Ok(())
}

/// A durable identity exists before the daemon admits the build. A live
/// owner in that state is still waiting, not a failed or missing remote job.
/// In particular, attach/recover must not query a nonexistent build id or
/// submit another command while admission is in progress.
fn waiting_for_admission(lease: &DurableJobLease, owner_alive: bool) -> Result<bool> {
    if lease.identity.remote_build_id.is_some() || lease.terminal_acknowledged {
        return Ok(false);
    }
    anyhow::ensure!(
        owner_alive,
        "original wrapper is absent or unverified before daemon admission; outcome remains uncertain; no command replayed"
    );
    Ok(true)
}

/// A spent `--timeout-secs` budget is a timeout, not corrupted internal state
/// (#112). The journal and every recorded publication are kept and nothing
/// was replayed, so the remedy is a larger budget, not the generic RCH-E504
/// advice to restart the daemon and clear lock files.
#[cfg(unix)]
fn job_deadline_error(detail: String) -> anyhow::Error {
    let mut error =
        rch_common::ApiError::from_code(rch_common::ErrorCode::BuildTimeout).with_details(detail);
    error.remediation = vec![
        "Nothing was replayed and the job journal is retained; progress already recorded is kept"
            .to_owned(),
        "Rerun the same `rch jobs recover <wrapper-id>`, `rch jobs attach <wrapper-id>`, or `rch jobs cancel <wrapper-id>` with a larger --timeout-secs; remote cleanup and large artifact sets can take minutes"
            .to_owned(),
        "Run `rch jobs` to see the job's current phase".to_owned(),
    ];
    error.into()
}

#[cfg(unix)]
tokio::task_local! {
    /// The caller's same-id job deadline (`--timeout-secs`), set only around
    /// a recover, attach or cancel operation. Spawned tasks do not inherit it.
    static JOB_DEADLINE: Instant;
}

/// The deadline of the same-id job command running this task, if any. Worker
/// cleanup with its own fixed bound may extend that bound to this deadline,
/// so the recovery hint's larger --timeout-secs reaches it (bd-xjgfy).
pub(crate) fn job_deadline() -> Option<Instant> {
    #[cfg(unix)]
    {
        JOB_DEADLINE.try_with(|deadline| *deadline).ok()
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Bound the whole observation/recovery operation, not each IPC request
/// independently. An expired deadline must not even poll a mutating future.
#[cfg(unix)]
async fn within_job_deadline<T>(
    deadline: Instant,
    operation: &str,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    if Instant::now() >= deadline {
        return Err(job_deadline_error(format!(
            "same-id job deadline elapsed before {operation}; journal retained; no command replayed"
        )));
    }
    let future = JOB_DEADLINE.scope(deadline, future);
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future).await {
        Ok(result) => result,
        Err(_elapsed) => Err(job_deadline_error(format!(
            "same-id job deadline elapsed during {operation}; journal retained; no command replayed"
        ))),
    }
}

#[cfg(unix)]
pub(super) async fn wait_for_job_poll(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(job_deadline_error(
            "same-id job is still pending; no command replayed (use jobs cancel or recover)"
                .to_owned(),
        ));
    }
    // Never oversleep a short remaining budget. The next iteration can still
    // observe an already-persisted terminal acknowledgement at the boundary.
    let wake = (Instant::now() + Duration::from_secs(1)).min(deadline);
    tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
    Ok(())
}

#[cfg(unix)]
fn read_job_journal_at(
    directory: std::os::fd::BorrowedFd<'_>,
    name: &std::ffi::CStr,
) -> Result<DurableJobLease> {
    let bytes = crate::state::primitives::read_regular_file_at(directory, name)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(unix)]
fn job_journal_error(path: &std::path::Path, error: String) -> Value {
    use std::os::unix::ffi::OsStrExt;

    // Path's Serialize implementation rejects non-UTF-8, and json! unwraps
    // that error. Keep a printable diagnostic and the exact Unix path bytes.
    let mut report = json!({"path": path.to_string_lossy(), "error": error});
    if path.to_str().is_none() {
        report["path_bytes"] = json!(path.as_os_str().as_bytes());
    }
    report
}

/// How many listed journals are read before they are reported. The daemon
/// removes finished journals during a scan, and a name that is gone before it
/// is read makes the listing incomplete, so names must not wait for long.
#[cfg(unix)]
const JOURNAL_BATCH: usize = 256;
#[cfg(unix)]
const JOURNAL_READERS: usize = 8;

/// One listed name after its journal was read.
#[cfg(unix)]
enum JournalVisit {
    Current(Box<DurableJobLease>),
    Retained(std::path::PathBuf, Box<RetainedJournalSnapshot>),
    Unreadable(Value),
}

#[cfg(unix)]
fn is_job_journal_name(name: &std::ffi::CStr) -> bool {
    use std::os::unix::ffi::OsStrExt;

    rch_common::job_identity::journal::retained_snapshot_kind(name).is_some()
        || std::path::Path::new(std::ffi::OsStr::from_bytes(name.to_bytes())).extension()
            == Some(std::ffi::OsStr::new("json"))
}

#[cfg(unix)]
fn visit_job_journal(
    directory: &std::path::Path,
    descriptor: std::os::fd::BorrowedFd<'_>,
    file_name: &std::ffi::CStr,
) -> JournalVisit {
    use rch_common::job_identity::journal::{read_retained_snapshot_at, retained_snapshot_kind};
    use std::os::unix::ffi::OsStrExt;

    let name = std::ffi::OsStr::from_bytes(file_name.to_bytes());
    let path = directory.join(name);
    if retained_snapshot_kind(file_name).is_some() {
        return match read_retained_snapshot_at(descriptor, file_name) {
            Ok(snapshot) => JournalVisit::Retained(path, Box::new(snapshot)),
            Err(error) => JournalVisit::Unreadable(job_journal_error(&path, format!("{error:#}"))),
        };
    }
    let observed = (|| -> Result<DurableJobLease> {
        let lease = read_job_journal_at(descriptor, file_name)?;
        anyhow::ensure!(
            lease.has_supported_schema(),
            "unsupported job journal schema or missing daemon ownership"
        );
        // Preserve arbitrarily named operator copies in the full
        // census, but never trust a conflicting wrapper binding.
        if name
            .as_bytes()
            .starts_with(rch_common::job_identity::LOCAL_WRAPPER_ID_PREFIX.as_bytes())
        {
            anyhow::ensure!(
                path.file_stem() == Some(std::ffi::OsStr::new(&lease.identity.local_wrapper_id)),
                "durable lease identity does not match the journal name"
            );
        }
        Ok(lease)
    })();
    match observed {
        Ok(lease) => JournalVisit::Current(Box::new(lease)),
        Err(error) => JournalVisit::Unreadable(job_journal_error(&path, format!("{error:#}"))),
    }
}

/// Apply `read` to every name with up to `readers` threads and return the
/// results in the order of the names. A thread that cannot be started costs
/// time, not results.
#[cfg(unix)]
fn read_in_parallel<T: Send>(
    names: &[std::ffi::CString],
    readers: usize,
    read: impl Fn(&std::ffi::CStr) -> T + Sync,
) -> Vec<T> {
    // Too few names to pay for a thread.
    const MIN_PER_READER: usize = 16;

    let read_all = |names: &[std::ffi::CString]| -> Vec<T> {
        names.iter().map(|name| read(name.as_c_str())).collect()
    };
    let share = names.len().div_ceil(readers.max(1)).max(MIN_PER_READER);
    if names.len() <= share {
        return read_all(names);
    }
    std::thread::scope(|scope| {
        let read_all = &read_all;
        let started: Vec<_> = names
            .chunks(share)
            .map(|names| {
                let reader =
                    std::thread::Builder::new().spawn_scoped(scope, move || read_all(names));
                (names, reader)
            })
            .collect();
        started
            .into_iter()
            .flat_map(|(names, reader)| match reader {
                Ok(reader) => reader
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                Err(_) => read_all(names),
            })
            .collect()
    })
}

/// Visit each journal while the original directory is open. Even selectors
/// that discard recovery evidence need to know if any of it was unreadable.
/// A predecessor is never a current attempt or a source of daemon ownership.
///
/// Several threads read, because a dispatcher keeps tens of thousands of
/// journals and one reader on a loaded host needs minutes for them. The
/// visitors run on this thread, in directory order.
#[cfg(unix)]
fn visit_job_journals(
    directory: &std::path::Path,
    mut current: impl FnMut(DurableJobLease),
    mut retained: impl FnMut(&std::path::Path, RetainedJournalSnapshot),
) -> Result<Vec<Value>> {
    use crate::state::primitives::{JournalReadError, verify_journal_directory};
    use rustix::fs::{Dir, Mode, OFlags};
    use std::os::fd::AsFd;

    let mut journal_errors = Vec::new();
    let descriptor = match rustix::fs::open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(descriptor) => Some(std::fs::File::from(descriptor)),
        Err(rustix::io::Errno::NOENT) => None,
        Err(error) => return Err(JournalReadError::Directory(error).into()),
    };
    if let Some(descriptor) = descriptor {
        let mut entries = Dir::read_from(&descriptor).context(JournalReadError::Verification)?;
        let mut names = Vec::with_capacity(JOURNAL_BATCH);
        loop {
            let entry = entries.next();
            let listed_all = entry.is_none();
            match entry {
                Some(Ok(entry)) if is_job_journal_name(entry.file_name()) => {
                    names.push(entry.file_name().to_owned());
                }
                Some(Ok(_)) | None => {}
                Some(Err(error)) => {
                    journal_errors.push(job_journal_error(directory, error.to_string()));
                }
            }
            if names.len() < JOURNAL_BATCH && !listed_all {
                continue;
            }
            for visit in read_in_parallel(&names, JOURNAL_READERS, |name| {
                visit_job_journal(directory, descriptor.as_fd(), name)
            }) {
                match visit {
                    JournalVisit::Current(lease) => current(*lease),
                    JournalVisit::Retained(path, snapshot) => retained(&path, *snapshot),
                    JournalVisit::Unreadable(error) => journal_errors.push(error),
                }
            }
            names.clear();
            if listed_all {
                break;
            }
        }
        // Never use an old directory's apparent emptiness or unique owner
        // for a listing or a numeric forget after the history root changed.
        verify_journal_directory(&descriptor, directory)?;
    }
    Ok(journal_errors)
}

/// Which unsettled job of this dispatcher holds `folder` on `worker`, and how
/// to end it. `attempt` is the asking build's own claim. Another dispatcher's
/// job is unknown here.
#[cfg(unix)]
pub(crate) fn source_folder_holder(
    directory: &std::path::Path,
    worker: &str,
    folder: &str,
    attempt: &str,
) -> Option<String> {
    let mut holder: Option<((bool, u64), DurableJobLease)> = None;
    visit_job_journals(
        directory,
        |lease| {
            let Some(recipe) = &lease.recovery else {
                return;
            };
            // A build has the folder in its journal before it gets it, so one
            // that waits for it looks alike. A command that started is sure to
            // have it. A client that died earlier may have had it.
            let started = recipe["execution_started"] == true;
            let rank = (started, lease.heartbeat_unix_ms);
            if recipe["pair"][0] == folder
                && recipe["pair"][1] != attempt
                && recipe["pair_released"] != true
                && !lease.terminal_acknowledged
                && lease.worker_id.as_deref() == Some(worker)
                && (started || owner_presence(&lease) == OwnerPresence::Absent)
                && holder.as_ref().is_none_or(|(other, _)| *other < rank)
            {
                holder = Some((rank, lease));
            }
        },
        |_, _| {},
    )
    .ok()?;
    let ((started, _), lease) = holder?;
    let wrapper = &lease.identity.local_wrapper_id;
    let recipe = lease.recovery.as_ref()?;
    Some(if !started {
        format!(
            "Job {wrapper} of this dispatcher asked for the folder, and its client is gone; \
             `rch jobs recover {wrapper}` settles it"
        )
    } else if owner_presence(&lease) != OwnerPresence::Absent {
        format!(
            "Job {wrapper} of this dispatcher holds the folder and is not finished; \
             see `rch jobs show {wrapper}`"
        )
    } else if recipe["exit_code"].is_null() {
        format!(
            "Job {wrapper} of this dispatcher holds the folder, but its client is gone; \
             `rch jobs recover {wrapper}` settles it once its command has ended"
        )
    } else {
        format!(
            "Job {wrapper} of this dispatcher holds the folder: its command has ended, but it is \
             not settled. {}",
            how_to_settle(recipe, wrapper)
        )
    })
}

#[cfg(unix)]
fn job_observation(lease: &DurableJobLease) -> Value {
    json!({
        "local_wrapper_id": lease.identity.local_wrapper_id,
        "remote_build_id": lease.identity.remote_build_id.map(|id| id.to_string()),
        "worker_id": lease.worker_id,
        "daemon_socket_path": lease.daemon_socket_path,
        "state": lease.state,
        "phase": lease.phase,
        "owner_presence": presence_label(owner_presence(lease)),
        "heartbeat_unix_ms": lease.heartbeat_unix_ms,
        "exit_code": lease.exit_code,
        "terminal_acknowledged": lease.terminal_acknowledged,
    })
}

#[cfg(unix)]
fn listing_fields(jobs: Vec<Value>, errors: Vec<Value>) -> serde_json::Map<String, Value> {
    // Move the arrays. Passing these through json! serializes every large
    // recovery recipe into a second tree while the first is still resident.
    serde_json::Map::from_iter([
        ("complete".into(), Value::Bool(errors.is_empty())),
        ("jobs".into(), Value::Array(jobs)),
        ("journal_errors".into(), Value::Array(errors)),
    ])
}

#[cfg(unix)]
fn is_settled(lease: &DurableJobLease) -> bool {
    lease.state.is_terminal() && lease.terminal_acknowledged
}

/// How long after its last sign of life `rch jobs` still lists a settled job.
#[cfg(unix)]
const SETTLED_JOBS_LISTED: Duration = Duration::from_hours(24);

#[cfg(unix)]
fn listed_job(lease: &DurableJobLease) -> Value {
    let presence = owner_presence(lease);
    json!({
        "lease": lease,
        "wrapper_alive": presence == OwnerPresence::Live,
        "owner_presence": presence_label(presence),
    })
}

/// The jobs somebody may still ask about: every job that is not settled, and
/// the settled ones of the last day. A dispatcher keeps every journal, and a
/// recovery recipe repeats its project's whole exclude list: listing them all
/// printed 870 MB on the owner's Mac. The report counts what it leaves out.
#[cfg(unix)]
fn read_recent_jobs(directory: &std::path::Path, now_unix_ms: u64) -> Result<Value> {
    let window = u64::try_from(SETTLED_JOBS_LISTED.as_millis())?;
    let mut jobs = Vec::new();
    let mut older = 0_usize;
    let mut snapshots = 0_usize;
    let errors = visit_job_journals(
        directory,
        |mut lease| {
            if is_settled(&lease) && now_unix_ms.saturating_sub(lease.heartbeat_unix_ms) > window {
                older += 1;
                return;
            }
            let has_recovery = lease.recovery.take().is_some();
            let mut job = listed_job(&lease);
            job["has_recovery"] = has_recovery.into();
            jobs.push(job);
        },
        |_, _| snapshots += 1,
    )?;
    let mut report = listing_fields(jobs, errors);
    report.insert("older_settled_count".into(), older.into());
    report.insert("retained_evidence_count".into(), snapshots.into());
    Ok(Value::Object(report))
}

#[cfg(unix)]
fn read_pending_jobs(directory: &std::path::Path) -> Result<Value> {
    let mut jobs = Vec::new();
    let mut acknowledged = 0_usize;
    let mut snapshots = 0_usize;
    let errors = visit_job_journals(
        directory,
        |lease| {
            if is_settled(&lease) {
                acknowledged += 1;
            } else {
                jobs.push(job_observation(&lease));
            }
        },
        |_, _| snapshots += 1,
    )?;
    let mut report = listing_fields(jobs, errors);
    report.insert("acknowledged_terminal_count".into(), acknowledged.into());
    report.insert("retained_evidence_count".into(), snapshots.into());
    Ok(Value::Object(report))
}

#[cfg(unix)]
fn read_job_listing(directory: &std::path::Path) -> Result<Value> {
    use std::os::unix::ffi::OsStrExt;

    let mut jobs = Vec::new();
    let mut retained_evidence = Vec::new();
    let errors = visit_job_journals(
        directory,
        |lease| jobs.push(listed_job(&lease)),
        |path, snapshot| {
            let mut report = json!({
                "path": path.to_string_lossy(),
                "kind": snapshot.kind.as_str(),
                "digest": snapshot.digest,
                "lease": snapshot.lease,
            });
            if path.to_str().is_none() {
                report["path_bytes"] = json!(path.as_os_str().as_bytes());
            }
            retained_evidence.push(report);
        },
    )?;
    let mut report = listing_fields(jobs, errors);
    report.insert("retained_evidence".into(), Value::Array(retained_evidence));
    Ok(Value::Object(report))
}

/// The daemon decides; this only reports. Exit 1 unless the build was forgotten.
#[cfg(unix)]
async fn forget_build(job_id: &str, ctx: &OutputContext) -> Result<()> {
    let (build_id, lease) = resolve_forget_job(job_id)?;
    let response = if let Some(lease) = lease {
        // Older daemons ignore the optional POST identity fence. Validate the
        // exact wrapper/build/worker first even during a rolling upgrade.
        let status = query(&lease).await?;
        anyhow::ensure!(
            status["status"] == "active",
            "daemon has no active matching build {build_id} for {}; nothing was forgotten",
            lease.identity.local_wrapper_id,
        );
        send_job_daemon_command(
            &lease,
            &format!(
                "POST /builds/{build_id}/forget?local_wrapper_id={}\n",
                lease.identity.local_wrapper_id
            ),
            None,
        )
        .await?
    } else {
        // A daemon can still have a phantom build after its client journal
        // disappeared. In that case the numeric id remains daemon-scoped.
        super::send_daemon_command(&format!("POST /builds/{build_id}/forget\n")).await?
    };
    let payload = parse_forget_response(&response)?;
    emit(ctx, "jobs forget", &payload)?;
    if payload["status"] != "forgotten" {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "[RCH] build {build_id} was not forgotten: {}",
            payload["message"].as_str().unwrap_or("no reason given")
        );
        // The structured reply was already emitted; avoid a second envelope.
        std::process::exit(1);
    }
    Ok(())
}

/// Build ids are allocated independently by each daemon. A shared lease
/// directory must never make a numeric selector silently choose one owner.
#[cfg(unix)]
fn resolve_forget_job(job_id: &str) -> Result<(u64, Option<DurableJobLease>)> {
    use crate::hook::DurableLeaseWriter;

    if let Ok(build_id) = job_id.parse::<u64>() {
        anyhow::ensure!(build_id > 0, "a daemon build id must be greater than zero");
        // A numeric selector needs the complete census, but never a process
        // probe, recovery recipe or JSON rendering for any of the candidates.
        let mut matching = Vec::new();
        let errors = visit_job_journals(
            &default_job_lease_directory(),
            |lease| {
                if lease.identity.remote_build_id == Some(build_id) {
                    matching.push((lease.identity, lease.daemon_socket_path, lease.worker_id));
                }
            },
            |_, _| {},
        )?;
        if !errors.is_empty() {
            let mut error =
                rch_common::ApiError::from_code(rch_common::ErrorCode::InternalStateError)
                    .with_message("Cannot determine the owner of the numeric build ID")
                    .with_details(format!(
                        "job listing is incomplete ({} journal errors); nothing was forgotten",
                        errors.len()
                    ));
            error.remediation = vec![
                "Inspect journal_errors in `rch --json jobs pending`".to_owned(),
                "Verify the original wrapper ID before using `rch jobs forget <wrapper-id>`"
                    .to_owned(),
            ];
            return Err(error.into());
        }
        if matching.len() > 1 {
            let owners = matching
                .iter()
                .map(|(identity, socket, _)| {
                    format!(
                        "{} ({})",
                        identity.local_wrapper_id,
                        socket.as_ref().map_or_else(
                            || "configured daemon for legacy lease".to_owned(),
                            |path| path.display().to_string(),
                        ),
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let mut error = rch_common::ApiError::from_code(
                rch_common::ErrorCode::ConfigValidationError,
            )
            .with_message("Ambiguous daemon build ID")
            .with_details(format!(
                "build id {build_id} is ambiguous across job leases: {owners}; use `rch jobs forget <wrapper-id>`; nothing was forgotten"
            ));
            error.remediation = vec![
                "Check the owning daemon with `rch jobs show <wrapper-id>`".to_owned(),
                "Select the exact wrapper with `rch jobs forget <wrapper-id>`".to_owned(),
            ];
            return Err(error.into());
        }
        let Some((identity, socket, worker)) = matching.pop() else {
            return Ok((build_id, None));
        };
        let (_, latest) = DurableLeaseWriter::load_snapshot(&identity.local_wrapper_id)?;
        anyhow::ensure!(
            identity == latest.identity
                && socket == latest.daemon_socket_path
                && worker == latest.worker_id,
            "job ownership changed while resolving build {build_id}; retry with its wrapper id; nothing was forgotten"
        );
        return Ok((build_id, Some(latest)));
    }
    let (_, lease) = DurableLeaseWriter::load_snapshot(job_id)?;
    let build_id = lease
        .identity
        .remote_build_id
        .filter(|id| *id > 0)
        .context("job was never admitted; no daemon build to forget")?;
    Ok((build_id, Some(lease)))
}

#[cfg(unix)]
fn parse_forget_response(response: &str) -> Result<Value> {
    let (header, body) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))
        .context("daemon response has no body")?;
    let mut status = header.lines().next().unwrap_or_default().split_whitespace();
    anyhow::ensure!(
        matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) && status.next() == Some("200"),
        "daemon refused the forget request (an older daemon has no forget endpoint; \
         update and restart it); nothing was forgotten"
    );
    let payload: Value = serde_json::from_str(body.trim()).context("invalid forget reply")?;
    anyhow::ensure!(
        payload["status"].is_string(),
        "forget reply has no status; nothing is known to be forgotten"
    );
    Ok(payload)
}

#[cfg(unix)]
async fn prune_jobs(older_than: Duration, apply: bool, ctx: &OutputContext) -> Result<()> {
    use crate::state::primitives::JournalReadError;
    use rustix::io::Errno;

    let report = tokio::task::spawn_blocking(move || {
        rch_common::job_identity::journal::prune_job_leases(
            &default_job_lease_directory(),
            older_than,
            apply,
        )
    })
    .await
    .context("job history prune task failed")?
    .map_err(|error| {
        // Per-entry failures belong to the report. An I/O error escaping
        // the scan concerns the directory itself. Initial absence already
        // returned an empty report, so later ENOENT cannot prove absence.
        match error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            .map(Errno::from_raw_os_error)
        {
            Some(Errno::NOENT) => error.context(JournalReadError::Verification),
            Some(errno) => error.context(JournalReadError::Directory(errno)),
            None => error,
        }
    })?;
    let mut data = json!({
        "apply": apply,
        "older_than_secs": older_than.as_secs(),
        "complete": report.errors.is_empty(),
    });
    // Move the potentially large candidate and error lists into the response.
    data["report"] = serde_json::to_value(report).context("encode job history prune report")?;
    emit_job_history(ctx, "jobs prune", &data)
}

/// Partial history can contain useful jobs and even completed reclamations.
/// Preserve that evidence in the same envelope as the failure.
#[cfg(unix)]
fn job_history_response<'a>(command: &str, data: &'a Value) -> rch_common::ApiResponse<&'a Value> {
    let mut response = rch_common::ApiResponse::ok(command, data);
    if data["complete"] != true {
        let (errors, detail) = if command == "jobs prune" {
            (
                &data["report"]["errors"],
                "Inspect data.report.errors and data.report.reclaimed before another prune.",
            )
        } else {
            (
                &data["journal_errors"],
                "Inspect data.journal_errors before reconciling ownership.",
            )
        };
        let mut error =
            rch_common::ApiError::from_code(rch_common::ErrorCode::BuildJobHistoryIncomplete)
                .with_details(detail);
        if let Some(entries) = errors.as_array() {
            error = error.with_context("error_count", entries.len().to_string());
        }
        response.success = false;
        response.error = Some(error);
    }
    response
}

#[cfg(unix)]
fn emit_job_history(ctx: &OutputContext, command: &str, data: &Value) -> Result<()> {
    let response = job_history_response(command, data);
    emit_envelope(ctx, &response)?;
    if let Some(error) = response.error {
        use std::io::Write;
        // Returning Err here would append a second envelope in async_main.
        let _ = writeln!(
            std::io::stderr().lock(),
            "[{}] {}. {}",
            error.code,
            error.message,
            error.details.as_deref().unwrap_or_default()
        );
        std::process::exit(1);
    }
    Ok(())
}

/// The daemon keeps retrying an unsettled job by itself and holds its journal
/// meanwhile, so a busy journal is worth waiting for within the caller's limit.
#[cfg(unix)]
async fn recover_without_outputs(
    ctx: &OutputContext,
    wrapper_id: &str,
    timeout: Duration,
    result_dirs: &[std::path::PathBuf],
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let (code, settled) = loop {
        let writer = crate::hook::DurableLeaseWriter::load(wrapper_id)?;
        let lease = writer.snapshot();
        anyhow::ensure!(
            lease.recovery.is_some(),
            "this job has no record of outputs on a worker; use `rch jobs recover {wrapper_id}`"
        );
        // A running client holds its journal as well. Waiting for it could give
        // up what it is about to deliver, so its owner has to ask again.
        anyhow::ensure!(
            lease.terminal_acknowledged || owner_presence(&lease) != OwnerPresence::Live,
            "the client of this job (PID {}) is still running and may deliver its outputs; nothing \
             was changed. `rch jobs attach {wrapper_id}` waits for it",
            lease.wrapper_pid
        );
        let settlement = within_job_deadline(
            deadline,
            "settlement without outputs (use the retained journal for same-id retry)",
            crate::hook::recover_job_without_outputs(&writer, result_dirs),
        )
        .await;
        match settlement {
            Err(error)
                if error.is::<crate::hook::JobJournalBusy>()
                    && Instant::now() + Duration::from_secs(1) < deadline =>
            {
                wait_for_job_poll(deadline).await?;
            }
            settlement => break settlement?,
        }
    };
    emit(
        ctx,
        "jobs recover",
        &settled.terminal_job_report(wrapper_id, "recovered", Some(code))?,
    )
}

#[cfg(unix)]
fn emit_result_inspection(
    ctx: &OutputContext,
    report: &impl serde::Serialize,
    success: bool,
    reason: &str,
    guidance: &str,
) -> Result<()> {
    let mut envelope = rch_common::ApiResponse::ok("jobs show", report);
    if !success {
        envelope.success = false;
        envelope.error = Some(
            rch_common::ApiError::from_code(rch_common::ErrorCode::BuildJobResultUnverified)
                .with_context("reason", reason)
                .with_details(guidance),
        );
    }
    emit_envelope(ctx, &envelope)?;
    if !success {
        // The single diagnostic envelope already includes the observation.
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(unix)]
async fn run_unix(action: JobsAction, ctx: &OutputContext) -> Result<()> {
    use crate::hook::DurableLeaseWriter;
    if let JobsAction::Attach {
        wrapper_id,
        timeout_secs,
    } = &action
        && let Some(run) = super::detached::Run::find(wrapper_id)
    {
        let deadline = Instant::now() + Duration::from_secs((*timeout_secs).min(86400));
        let code = run.follow(!ctx.is_json(), deadline).await?;
        if let Some(code) = code {
            if !ctx.is_json() {
                std::process::exit(code);
            }
            // The journal says more, but it is kept for a shorter time.
            if DurableLeaseWriter::load_snapshot(wrapper_id).is_err() {
                let report = json!({
                    "status": "completed",
                    "identity": {"local_wrapper_id": wrapper_id},
                    "exit_code": code,
                });
                return emit(ctx, "jobs attach", &report);
            }
        }
    }
    if let JobsAction::Recover {
        wrapper_id,
        timeout_secs,
        without_outputs: true,
        without_result_dir,
        ..
    } = &action
    {
        let timeout = Duration::from_secs((*timeout_secs).min(86400));
        return recover_without_outputs(ctx, wrapper_id, timeout, without_result_dir).await;
    }
    let (wrapper_id, recover, cancel, timeout, cargo_json, local_only, pre_admission) = match action
    {
        JobsAction::Pending => {
            let listing = read_pending_jobs(&default_job_lease_directory())?;
            return emit_job_history(ctx, "jobs pending", &listing);
        }
        JobsAction::Show {
            wrapper_id,
            verify_result,
            result_digest,
            expect_build_id,
            expect_worker,
            expect_command_fingerprint,
        } => {
            if !result_digest.is_empty() {
                let report = crate::hook::inspect_digests(
                    &wrapper_id,
                    &result_digest,
                    expect_build_id.as_deref(),
                    expect_worker.as_deref(),
                    expect_command_fingerprint.as_deref(),
                );
                return emit_result_inspection(
                    ctx,
                    &report,
                    report.matched(),
                    report.reason,
                    report.guidance,
                );
            }
            if let Some(path) = verify_result {
                let report = crate::hook::inspect_result(&wrapper_id, &path);
                return emit_result_inspection(
                    ctx,
                    &report,
                    report.verified(),
                    report.reason,
                    report.guidance,
                );
            }
            let (_, lease) = DurableLeaseWriter::load_snapshot(&wrapper_id)?;
            // Report the recorded identity even for an unfinished attempt.
            // Only attach/recover can supply a reconciled terminal report.
            let mut report = job_observation(&lease);
            if let Some(reason) = crate::hook::abandoned_result_destination(&lease) {
                report["abandoned_result_destination"] = reason.into();
            }
            report["job_result"] = json!(crate::hook::retained_job_result(&lease));
            report["daemon_exit_code"] = json!(crate::hook::recorded_daemon_exit(&lease));
            report["cancelled"] = crate::hook::cancelled_build(&lease).into();
            crate::hook::report_given_up_outputs(&lease, &mut report);
            return emit(ctx, "jobs show", &report);
        }
        JobsAction::Forget { job_id } => return forget_build(&job_id, ctx).await,
        JobsAction::Prune { older_than, apply } => return prune_jobs(older_than, apply, ctx).await,
        JobsAction::Attach {
            wrapper_id,
            timeout_secs,
        } => (
            wrapper_id,
            false,
            false,
            Duration::from_secs(timeout_secs.min(86400)),
            false,
            false,
            false,
        ),
        JobsAction::Recover {
            wrapper_id,
            timeout_secs,
            abandon_lost_results: true,
            ..
        } => {
            // Never route this request through a live wrapper's .recover
            // mailbox or an unrelated no-recipe cancellation/settlement.
            let writer = DurableLeaseWriter::load(&wrapper_id)?;
            validate_automatic_recovery_owner(&writer.snapshot())?;
            let deadline = Instant::now() + Duration::from_secs(timeout_secs.min(86400));
            let (code, recovered) = within_job_deadline(
                deadline,
                "lost result destination settlement",
                crate::hook::recover_job(&writer, true),
            )
            .await?;
            return emit(
                ctx,
                "jobs recover",
                &recovered.terminal_job_report(&wrapper_id, "recovered", Some(code))?,
            );
        }
        JobsAction::Recover {
            wrapper_id,
            timeout_secs,
            cargo_json,
            abandon_lost_results: false,
            daemon_local_only,
            daemon_pre_admission,
            ..
        } => (
            wrapper_id,
            true,
            false,
            Duration::from_secs(timeout_secs.min(86400)),
            cargo_json,
            daemon_local_only,
            daemon_pre_admission,
        ),
        JobsAction::Cancel {
            wrapper_id,
            timeout_secs,
        } => {
            // Resolve configuration before choosing the outer deadline; the
            // first daemon request would otherwise install the timing scale
            // only after a shorter, unscaled budget had already been fixed.
            let scale = crate::config::load_config()?.timeouts.scale;
            let timeout = timeout_secs.map_or_else(
                || super::helpers::daemon_job_cancellation_timeout(scale),
                |secs| Duration::from_secs(secs.min(86400)),
            );
            (wrapper_id, false, true, timeout, false, false, false)
        }
    };
    let command_name = if cancel {
        "jobs cancel"
    } else if recover {
        "jobs recover"
    } else {
        "jobs attach"
    };
    let deadline = Instant::now() + timeout;
    if pre_admission {
        // This launch was authorized for one unadmitted wrapper only. A
        // changed journal must never fall through into admitted recovery,
        // daemon accounting, cancellation or worker communication.
        let writer = DurableLeaseWriter::load(&wrapper_id)?;
        let settled = settle_pre_admission_locally(&writer, deadline).await?;
        emit(
            ctx,
            command_name,
            &json!({
                "status": "failed_before_admission",
                "identity": settled.identity,
                "exit_code": null,
                "terminal_acknowledged": true,
                "admission": null,
            }),
        )?;
        return Ok(());
    }
    if local_only {
        let writer = DurableLeaseWriter::load(&wrapper_id)?;
        validate_automatic_recovery_owner(&writer.snapshot())?;
        if writer.snapshot().recovery.is_some() {
            let (code, recovered_writer) = within_job_deadline(
                deadline,
                "local recovery settlement (retry the same journal)",
                crate::hook::recover_job_locally(&writer),
            )
            .await?;
            emit(
                ctx,
                command_name,
                &recovered_writer.terminal_job_report(&wrapper_id, "recovered", Some(code))?,
            )?;
            return Ok(());
        }
        // A completed no-recipe job needs only the same exact daemon receipt
        // that attach already uses (#146). Continue through that common
        // journal-claim path, with explicit guards against remote recovery,
        // cancellation and age-based absence settlement below.
    }
    if cargo_json {
        anyhow::ensure!(
            !ctx.is_json(),
            "Cargo JSON recovery conflicts with machine envelopes"
        );
        let writer = DurableLeaseWriter::load(&wrapper_id)?;
        validate_automatic_recovery_owner(&writer.snapshot())?;
        let (code, stdout, stderr) = within_job_deadline(
            deadline,
            "Cargo JSON recovery (use the retained journal for same-id retry)",
            crate::hook::recover_job_cargo_json(&writer),
        )
        .await?;
        {
            use std::io::Write;
            let mut diagnostics = std::io::stderr().lock();
            diagnostics
                .write_all(&stderr)
                .map_err(JobOutputFailure::from)?;
            diagnostics.flush().map_err(JobOutputFailure::from)?;
        }
        if let Some(bytes) = stdout {
            use std::io::Write;
            let mut output = std::io::stdout().lock();
            output.write_all(&bytes).map_err(JobOutputFailure::from)?;
            output.flush().map_err(JobOutputFailure::from)?;
        } else {
            use std::io::Write;
            let mut diagnostics = std::io::stderr().lock();
            writeln!(
                diagnostics,
                "[RCH] recovered invocation has no deliverable Cargo stdout (exit {code})"
            )
            .map_err(JobOutputFailure::from)?;
            diagnostics.flush().map_err(JobOutputFailure::from)?;
        }
        std::process::exit(code);
    }
    let mut preparation_cancel_requested = false;
    loop {
        let writer = DurableLeaseWriter::load(&wrapper_id)?;
        let lease = writer.snapshot();
        validate_automatic_recovery_owner(&lease)?;
        if local_only {
            anyhow::ensure!(
                lease.recovery.is_none()
                    && lease.identity.remote_build_id.is_some_and(|id| id > 0)
                    && lease
                        .worker_id
                        .as_deref()
                        .is_some_and(|worker| !worker.is_empty())
                    && owner_presence(&lease) == OwnerPresence::Absent,
                "local terminal recovery requires an admitted job with an absent wrapper and no recovery recipe; journal retained"
            );
        }
        if lease.terminal_acknowledged {
            if recover && lease.recovery.is_some() {
                // A local terminal acknowledgement does not prove that the
                // worker published the matching cancellation settlement.
                // Re-enter identity-bound recovery under its journal gate;
                // ordinary completed deliveries remain local and read-only.
                let (code, recovered_writer) = within_job_deadline(
                    deadline,
                    "terminal source cancellation reconciliation (retry the same journal)",
                    crate::hook::recover_job(&writer, false),
                )
                .await?;
                emit(
                    ctx,
                    command_name,
                    &recovered_writer.terminal_job_report(&wrapper_id, "recovered", Some(code))?,
                )?;
                return Ok(());
            }
            // The daemon refused before admission: no remote command ran, so
            // there is no remote exit to report or recover.
            let report = if lease.state
                == rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission
            {
                json!({
                    "status": "failed_before_admission",
                    "identity": lease.identity,
                    "exit_code": null,
                    "terminal_acknowledged": true,
                    "admission": null,
                })
            } else {
                writer.terminal_job_report(&wrapper_id, "completed", None)?
            };
            emit(ctx, command_name, &report)?;
            return Ok(());
        }
        if !cancel
            && recover
            && lease.identity.remote_build_id.is_none()
            && lease.worker_id.is_none()
            && lease.recovery.is_none()
            && owner_presence(&lease) == OwnerPresence::Absent
        {
            anyhow::ensure!(
                crate::hook::daemon_absence_is_conclusive(&lease, crate::hook::unix_ms_now()),
                "original wrapper is absent before daemon admission; acknowledgement waits until the lease is 24h old"
            );
            let latest_writer = within_job_deadline(
                deadline,
                "terminal journal ownership",
                writer.claim_terminal_recovery(),
            )
            .await?;
            if !settle_absent_pre_admission(&lease, &latest_writer, crate::hook::unix_ms_now())? {
                wait_for_job_poll(deadline).await?;
                continue;
            }
            let settled = latest_writer.snapshot();
            emit(
                ctx,
                command_name,
                &json!({
                    "status": "failed_before_admission",
                    "identity": settled.identity,
                    "exit_code": null,
                    "terminal_acknowledged": true,
                    "admission": null,
                }),
            )?;
            return Ok(());
        }
        if !cancel && waiting_for_admission(&lease, process_matches(&lease))? {
            wait_for_job_poll(deadline).await?;
            continue;
        }
        if cancel && lease.identity.remote_build_id.is_none() {
            // Admission may win after this snapshot. The daemon serializes the
            // decision with registration and cancels that exact active build.
            let live = crate::command_ledger::live();
            let response = within_job_deadline(deadline, "queued cancellation", async {
                send_job_daemon_command(
                    &lease,
                    &format!("POST /jobs/{wrapper_id}/cancel\n"),
                    Some(deadline),
                )
                .await
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))
            })
            .await;
            crate::command_ledger::cancel_answered(&live, &wrapper_id);
            let mut reply = parse_cancellation_response(&lease, &response?)?;
            validate_queued_cancellation(&wrapper_id, &reply)
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))?;
            // Before dispatch, self-healing can move this wrapper to another
            // daemon. An old daemon's acknowledgement says nothing about that
            // new admission, even when the original journal gate is still held.
            let latest = DurableLeaseWriter::load(&wrapper_id)
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))?
                .snapshot();
            if latest.daemon_socket_path != lease.daemon_socket_path
                || latest.schema_version != lease.schema_version
            {
                return Err(cancellation_unconfirmed_error(
                    &lease,
                    anyhow::anyhow!(
                        "job daemon ownership changed during cancellation; retry the same wrapper against its recorded owner; no wrapper stop requested"
                    ),
                ));
            }
            if reply["status"] == "cancelled_before_start" {
                // Daemon cancellation already succeeded. A live wrapper owns
                // its journal and acknowledges the selection response itself.
                // Report deferred acknowledgment without overwriting that
                // owner or misreporting its cancellation as a daemon failure.
                reply["journal_acknowledged"] = json!(
                    writer
                        .confirm_selection_cancelled()
                        .map_err(|error| cancellation_unconfirmed_error(&lease, error))?
                );
            } else if reply["status"] == "cancelled" {
                let mut identity = lease.identity.clone();
                identity.admit(
                    reply["build_id"]
                        .as_u64()
                        .context("missing cancelled build id")?,
                );
                let path = default_job_lease_directory().join(format!("{wrapper_id}.cancel"));
                crate::state::primitives::atomic_write(&path, &serde_json::to_vec(&identity)?)
                    .map_err(|error| cancellation_unconfirmed_error(&lease, error))?;
            }
            if reply["status"] == "cancelled_before_start" || reply["status"] == "cancelled" {
                crate::command_ledger::cancelled(&live, &[&wrapper_id]);
            }
            emit(ctx, command_name, &reply)?;
            return Ok(());
        }
        let mut status = within_job_deadline(deadline, "job status", async {
            query(&lease).await.map_err(|error| {
                if cancel {
                    cancellation_unconfirmed_error(&lease, error)
                } else {
                    error
                }
            })
        })
        .await?;
        if local_only && status["status"] != "completed" {
            // The scan's receipt was only a hint. It may have expired or the
            // daemon may have restarted before this read. Keep all ownership
            // and retry the next scan; never cancel an active job or turn
            // missing history into a synthetic terminal result here.
            return Err(rch_common::job_recovery::WorkerSettlementPending.into());
        }
        if cancel {
            if status["status"] == "completed" {
                let code = validate_completion(&lease, &status)
                    .map_err(|error| cancellation_unconfirmed_error(&lease, error))?;
                emit(
                    ctx,
                    command_name,
                    &completed_cancellation_report(&lease, code),
                )?;
                return Ok(());
            }
            let id = lease
                .identity
                .remote_build_id
                .context("job has no admitted build")
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))?;
            if status["status"] != "active" {
                return Err(cancellation_unconfirmed_error(
                    &lease,
                    anyhow::anyhow!(
                        "daemon has no identity evidence for cancellation (status: {}); no process was signalled",
                        status["status"]
                    ),
                ));
            }
            let live = crate::command_ledger::live();
            let response = within_job_deadline(deadline, "admitted cancellation", async {
                send_job_daemon_command(
                    &lease,
                    &format!("POST /builds/{id}/cancel?local_wrapper_id={wrapper_id}\n"),
                    Some(deadline),
                )
                .await
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))
            })
            .await;
            crate::command_ledger::cancel_answered(&live, &wrapper_id);
            let reply = parse_cancellation_response(&lease, &response?)?;
            if let AdmittedCancellation::AlreadyCompleted(code) =
                validate_admitted_cancellation(&lease, &reply)?
            {
                emit(
                    ctx,
                    command_name,
                    &completed_cancellation_report(&lease, code),
                )?;
                return Ok(());
            }
            // The original wrapper consumes this exact-identity receipt itself.
            // Never signal a PID obtained from a persisted lease.
            let path = default_job_lease_directory().join(format!("{wrapper_id}.cancel"));
            crate::state::primitives::atomic_write(&path, &serde_json::to_vec(&lease.identity)?)
                .map_err(|error| cancellation_unconfirmed_error(&lease, error))?;
            crate::command_ledger::cancelled(&live, &[&wrapper_id]);
            emit(
                ctx,
                command_name,
                &json!({"status":"cancelled", "identity":lease.identity, "wrapper_stop_requested":true}),
            )?;
            return Ok(());
        }
        if recover && abandoned_preparation_can_be_cancelled(&lease, &status) {
            if preparation_cancel_requested {
                // An acknowledged cancellation may still be publishing its
                // terminal record. Observe it within the original deadline,
                // without sending another cancellation every polling tick.
                wait_for_job_poll(deadline).await?;
                continue;
            }
            // Status I/O can race a final journal update. Reload without
            // claiming custody: the daemon's no-launch proof binds the dead
            // original owner, not this recovery process.
            let latest = DurableLeaseWriter::load(&wrapper_id)?.snapshot();
            if !same_unfinished_owner_without_recovery(&lease, &latest)
                || !abandoned_preparation_can_be_cancelled(&latest, &status)
            {
                wait_for_job_poll(deadline).await?;
                continue;
            }
            let id = latest
                .identity
                .remote_build_id
                .context("preparation recovery requires an admitted build")?;
            let response =
                within_job_deadline(deadline, "abandoned preparation cancellation", async {
                    send_job_daemon_command(
                        &latest,
                        &format!("POST /builds/{id}/cancel?local_wrapper_id={wrapper_id}\n"),
                        Some(deadline),
                    )
                    .await
                    .map_err(|error| cancellation_unconfirmed_error(&latest, error))
                })
                .await?;
            let reply = parse_cancellation_response(&latest, &response)?;
            match validate_admitted_cancellation(&latest, &reply)? {
                AdmittedCancellation::AlreadyCompleted(_) => status = reply,
                AdmittedCancellation::StopWrapper => {
                    preparation_cancel_requested = true;
                    // Only a full same-identity terminal receipt can retire
                    // the journal. The normal completed branch does that on
                    // the next observation; no local stop receipt is needed.
                    continue;
                }
            }
        }
        if recover && process_matches(&lease) && lease.recovery.is_some() {
            // The live wrapper's retrieval select consumes this exact-identity
            // receipt and re-drives its interrupted retrieval itself.
            let receipt = default_job_lease_directory().join(format!("{wrapper_id}.recover"));
            if !receipt.exists() {
                crate::state::primitives::atomic_write(
                    &receipt,
                    &serde_json::to_vec(&lease.identity)?,
                )?;
                emit(
                    ctx,
                    command_name,
                    &json!({"status":"recover_requested", "identity":lease.identity}),
                )?;
                return Ok(());
            }
        }
        if !process_matches(&lease) && recover && lease.recovery.is_some() {
            let (code, recovered_writer) = within_job_deadline(
                deadline,
                "artifact recovery (use the retained journal for same-id retry)",
                crate::hook::recover_job(&writer, false),
            )
            .await?;
            emit(
                ctx,
                command_name,
                &recovered_writer.terminal_job_report(&wrapper_id, "recovered", Some(code))?,
            )?;
            return Ok(());
        }
        // The reply speaks only for the journal it was asked about. If custody
        // moved while the request was in flight, ask the current owner instead
        // of failing: the claims below refuse a changed journal under the gate.
        if status["status"] != "active"
            && lease.recovery.is_none()
            && owner_presence(&lease) == OwnerPresence::Absent
            && !same_unfinished_owner_without_recovery(
                &lease,
                &DurableLeaseWriter::load(&wrapper_id)?.snapshot(),
            )
        {
            wait_for_job_poll(deadline).await?;
            continue;
        }
        if status["status"] == "completed"
            && lease.recovery.is_none()
            && owner_presence(&lease) == OwnerPresence::Absent
        {
            let latest_writer = within_job_deadline(
                deadline,
                "terminal journal ownership",
                writer.claim_terminal_recovery(),
            )
            .await?;
            let latest = latest_writer.snapshot();
            if !same_unfinished_owner_without_recovery(&lease, &latest) {
                wait_for_job_poll(deadline).await?;
                continue;
            }
            let code = validate_completion(&latest, &status)?;
            anyhow::ensure!(
                latest.exit_code.is_none_or(|observed| observed == code),
                "local and daemon completion disagree; no journal rewritten; no command replayed"
            );
            latest_writer.record_exit(code)?;
            latest_writer.acknowledge_terminal()?;
            emit(
                ctx,
                command_name,
                &latest_writer.terminal_job_report(&wrapper_id, "completed", Some(code))?,
            )?;
            return Ok(());
        }
        if recover
            && status["status"] == "not_found"
            && lease.recovery.is_none()
            && owner_presence(&lease) == OwnerPresence::Absent
        {
            let build_id = lease
                .identity
                .remote_build_id
                .filter(|id| *id > 0)
                .context("recovery requires an admitted build identity")?;
            anyhow::ensure!(
                lease
                    .worker_id
                    .as_deref()
                    .is_some_and(|worker| !worker.is_empty()),
                "recovery requires an admitted worker identity"
            );
            anyhow::ensure!(
                crate::hook::daemon_absence_is_conclusive(&lease, crate::hook::unix_ms_now()),
                "daemon has no record of recovered build {build_id}; acknowledgement waits until the lease is 24h old"
            );
            let latest_writer = within_job_deadline(
                deadline,
                "terminal journal ownership",
                writer.claim_terminal_recovery(),
            )
            .await?;
            let Some(code) = settle_absent_not_found_without_recovery(
                &lease,
                &latest_writer,
                crate::hook::unix_ms_now(),
            )?
            else {
                wait_for_job_poll(deadline).await?;
                continue;
            };
            emit(
                ctx,
                command_name,
                &latest_writer.terminal_job_report(&wrapper_id, "recovered", Some(code))?,
            )?;
            return Ok(());
        }
        if !process_matches(&lease) {
            anyhow::bail!(
                "original wrapper is absent or its identity cannot be verified; use jobs recover with retained retrieval evidence (daemon status: {}); command will not be replayed",
                status["status"]
            );
        }
        wait_for_job_poll(deadline).await?;
    }
}

/// Automatic pre-admission recovery has no daemon or worker operation. The
/// first observation is only eligibility; the claimed gate must reload the
/// exact same old journal before publishing its local terminal state.
#[cfg(unix)]
async fn settle_pre_admission_locally(
    writer: &crate::hook::DurableLeaseWriter,
    deadline: Instant,
) -> Result<DurableJobLease> {
    use rch_common::job_identity::pre_admission_settlement_candidate;

    let observed = writer.snapshot();
    validate_automatic_recovery_owner(&observed)?;
    anyhow::ensure!(
        pre_admission_settlement_candidate(&observed, crate::hook::unix_ms_now())
            && owner_presence(&observed) == OwnerPresence::Absent,
        "local pre-admission recovery requires an unchanged unadmitted journal at least 24h old with an absent wrapper; journal retained"
    );
    let owned = within_job_deadline(
        deadline,
        "pre-admission journal ownership",
        writer.claim_terminal_recovery(),
    )
    .await?;
    let latest = owned.snapshot();
    let now_unix_ms = crate::hook::unix_ms_now();
    anyhow::ensure!(
        latest == observed
            && pre_admission_settlement_candidate(&latest, now_unix_ms)
            && owner_presence(&latest) == OwnerPresence::Absent,
        "pre-admission journal or owner changed before local settlement; journal retained"
    );
    // The writer also verifies exact fully modeled bytes under this held gate,
    // retaining future custody fields instead of dropping them during decode.
    owned.settle_abandoned_pre_admission(now_unix_ms)?;
    Ok(owned.snapshot())
}

#[cfg(unix)]
fn settle_absent_not_found_without_recovery(
    observed: &DurableJobLease,
    writer: &crate::hook::DurableLeaseWriter,
    now_unix_ms: u64,
) -> Result<Option<i32>> {
    let latest = writer.snapshot();
    if !same_unfinished_owner_without_recovery(observed, &latest) {
        return Ok(None);
    }
    let build_id = latest
        .identity
        .remote_build_id
        .filter(|id| *id > 0)
        .context("recovery requires an admitted build identity")?;
    anyhow::ensure!(
        latest
            .worker_id
            .as_deref()
            .is_some_and(|worker| !worker.is_empty()),
        "recovery requires an admitted worker identity"
    );
    anyhow::ensure!(
        crate::hook::daemon_absence_is_conclusive(&latest, now_unix_ms),
        "daemon has no record of recovered build {build_id}; acknowledgement waits until the lease is 24h old"
    );
    let code = latest.exit_code.unwrap_or(102);
    writer.record_exit(code)?;
    writer.acknowledge_terminal()?;
    Ok(Some(code))
}

#[cfg(unix)]
fn settle_absent_pre_admission(
    observed: &DurableJobLease,
    writer: &crate::hook::DurableLeaseWriter,
    now_unix_ms: u64,
) -> Result<bool> {
    let latest = writer.snapshot();
    if !same_unfinished_owner_without_recovery(observed, &latest) {
        return Ok(false);
    }
    anyhow::ensure!(
        latest.identity.remote_build_id.is_none() && latest.worker_id.is_none(),
        "pre-admission recovery cannot retire an admitted lease"
    );
    writer.settle_abandoned_pre_admission(now_unix_ms)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::fd::AsFd;

    #[test]
    fn prune_age_requires_a_positive_bounded_duration_with_explicit_units() {
        for (value, seconds) in [("1s", 1), ("15m", 900), ("24h", 86_400), ("7d", 604_800)] {
            assert_eq!(parse_prune_age(value).unwrap().as_secs(), seconds);
        }
        for value in [
            "",
            "1",
            "0s",
            "-1h",
            "+1h",
            "1.5h",
            "1h30m",
            "1w",
            " 1h",
            "1h ",
            "18446744073709551615s",
            "18446744073709551615d",
        ] {
            assert!(parse_prune_age(value).is_err(), "accepted {value:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn worker_settlement_pending_is_retryable_only_for_daemon_managed_recovery() {
        use rch_common::job_recovery::{
            AUTOMATIC_RECOVERY_PENDING_EXIT_CODE, WorkerSettlementPending,
        };

        for contextual in [false, true] {
            let pending = anyhow::Error::new(WorkerSettlementPending);
            let pending = if contextual {
                pending.context("recover the original execution")
            } else {
                pending
            };
            assert_eq!(automatic_recovery_exit_code(&pending), None);

            let managed = automatic_recovery_result(Err(pending)).unwrap_err();
            assert!(managed.is::<WorkerSettlementPending>());
            assert_eq!(
                automatic_recovery_exit_code(&managed),
                Some(AUTOMATIC_RECOVERY_PENDING_EXIT_CODE)
            );
            assert_eq!(
                automatic_recovery_exit_code(&managed.context("outer CLI boundary")),
                Some(AUTOMATIC_RECOVERY_PENDING_EXIT_CODE)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_contention_is_deferred_only_for_daemon_managed_recovery() {
        use rch_common::job_recovery::AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE;

        for contextual in [false, true] {
            let busy = anyhow::Error::new(crate::hook::JobJournalBusy);
            let busy = if contextual {
                busy.context("claim the original job journal")
            } else {
                busy
            };
            assert_eq!(automatic_recovery_exit_code(&busy), None);

            let managed = automatic_recovery_result(Err(busy)).unwrap_err();
            assert!(managed.is::<crate::hook::JobJournalBusy>());
            assert!(!managed.is::<AutomaticRecoveryPending>());
            assert_eq!(
                automatic_recovery_exit_code(&managed),
                Some(AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE)
            );
            assert_eq!(
                automatic_recovery_exit_code(&managed.context("outer CLI boundary")),
                Some(AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE)
            );
        }
    }

    /// A manual `rch jobs recover` that races rchd's own recovery of an
    /// orphaned wrapper got RCH-E504 "Unexpected internal state" (trj,
    /// 2026-12-15). Only the typed contention result becomes RCH-E331.
    #[cfg(unix)]
    #[test]
    fn manual_journal_contention_is_a_typed_busy_error_not_internal_state() {
        for contextual in [false, true] {
            let busy = anyhow::Error::new(crate::hook::JobJournalBusy);
            let busy = if contextual {
                busy.context("claim the original job journal")
            } else {
                busy
            };
            let api = crate::top_level_api_error(&manual_journal_error(busy));
            assert_eq!(api.code, "RCH-E331");
            assert_eq!(api.category, rch_common::ErrorCategory::Build);
            assert!(
                api.details
                    .as_deref()
                    .is_some_and(|details| details.contains("journal is held by another handle")),
                "{api:?}"
            );
            assert!(
                api.remediation
                    .iter()
                    .any(|step| step.contains("rch jobs show <wrapper-id>")),
                "{api:?}"
            );
        }

        for error in [
            anyhow::anyhow!(crate::hook::JobJournalBusy.to_string()),
            anyhow::anyhow!("remote completion identity mismatch"),
        ] {
            let api = crate::top_level_api_error(&manual_journal_error(error));
            assert_eq!(api.code, "RCH-E504");
        }
    }

    #[cfg(unix)]
    #[test]
    fn classify_only_errors_bound_to_the_lookup_stage() {
        use crate::state::primitives::JournalReadError;
        use rustix::io::Errno;
        for (stage, reason) in [
            (
                JournalReadError::Directory(Errno::ACCESS),
                "directory_access_denied",
            ),
            (JournalReadError::Leaf(Errno::PERM), "journal_access_denied"),
            (
                JournalReadError::Directory(Errno::NOTDIR),
                "unsafe_directory",
            ),
            (JournalReadError::Leaf(Errno::IO), "journal_open_failed"),
            (JournalReadError::Changed, "directory_unverified"),
        ] {
            let error = anyhow::Error::new(stage).context("private-root");
            let api = crate::top_level_api_error(&manual_journal_error(error));
            assert_eq!(api.code, "RCH-E333");
            assert_eq!(api.context.fields["reason"], reason);
            assert!(!api.to_string().contains("private-root"));
        }
        let missing = || std::io::Error::from(std::io::ErrorKind::NotFound);
        let sidecar = anyhow::Error::new(missing()).context("missing sidecar");
        assert!(journal_lookup_error(&sidecar).is_none());
        let changed = anyhow::Error::new(missing()).context(JournalReadError::Verification);
        assert_eq!(journal_lookup_error(&changed).unwrap().code, "RCH-E333");
        assert!(journal_lookup_error(&anyhow::anyhow!("invalid wrapper identity")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn automatic_recovery_keeps_real_failures_and_diagnostic_lookalikes_as_errors() {
        for error in [
            anyhow::anyhow!(rch_common::job_recovery::WorkerSettlementPending.to_string()),
            anyhow::anyhow!(crate::hook::JobJournalBusy.to_string()),
            anyhow::anyhow!("remote completion identity mismatch"),
            std::io::Error::from(std::io::ErrorKind::WouldBlock).into(),
            std::io::Error::from(std::io::ErrorKind::PermissionDenied).into(),
            std::io::Error::from(std::io::ErrorKind::TimedOut).into(),
        ] {
            let expected = format!("{error:#}");
            let managed = automatic_recovery_result(Err(error)).unwrap_err();
            assert_eq!(automatic_recovery_exit_code(&managed), None);
            assert_eq!(format!("{managed:#}"), expected);
        }
        assert!(automatic_recovery_result(Ok(())).is_ok());
    }

    #[test]
    fn job_cancel_accepts_an_explicit_wait_budget() {
        use clap::Parser;

        assert!(
            crate::Cli::try_parse_from([
                "rch",
                "jobs",
                "cancel",
                "rchw-12345678-1234-4321-8765-123456789abc",
                "--timeout-secs",
                "180",
            ])
            .is_ok()
        );
        assert!(
            crate::Cli::try_parse_from([
                "rch",
                "jobs",
                "cancel",
                "wrapper",
                "--timeout-secs",
                "-1"
            ])
            .is_err()
        );
    }

    #[test]
    fn abandoning_lost_results_requires_manual_recovery_without_cargo_json() {
        use clap::Parser;
        let command = [
            "rch",
            "jobs",
            "recover",
            "wrapper",
            "--abandon-lost-results",
        ];
        assert!(crate::Cli::try_parse_from(command).is_ok());
        for conflict in [&["--cargo-json"][..], &["--daemon-managed", "false"]] {
            assert!(
                crate::Cli::try_parse_from(command.into_iter().chain(conflict.iter().copied()))
                    .is_err()
            );
        }
    }

    #[test]
    fn offline_worker_local_settlement_requires_managed_recovery_without_cargo_output() {
        use clap::Parser;

        assert!(
            crate::Cli::try_parse_from([
                "rch",
                "jobs",
                "recover",
                "wrapper",
                "--daemon-local-only",
            ])
            .is_err()
        );
        assert!(
            crate::Cli::try_parse_from([
                "rch",
                "jobs",
                "recover",
                "wrapper",
                "--daemon-managed",
                "false",
                "--daemon-local-only",
                "--cargo-json",
            ])
            .is_err()
        );
        assert!(
            crate::Cli::try_parse_from([
                "rch",
                "jobs",
                "recover",
                "wrapper",
                "--daemon-managed",
                "false",
                "--daemon-local-only",
            ])
            .is_ok()
        );
    }

    #[test]
    fn automatic_pre_admission_requires_explicit_local_managed_recovery() {
        use clap::Parser;

        let base = ["rch", "jobs", "recover", "wrapper"];
        for flags in [
            vec!["--daemon-pre-admission"],
            vec!["--daemon-managed", "false", "--daemon-pre-admission"],
            vec!["--daemon-local-only", "--daemon-pre-admission"],
            vec![
                "--daemon-managed",
                "false",
                "--daemon-local-only",
                "--daemon-pre-admission",
                "--cargo-json",
            ],
        ] {
            assert!(
                crate::Cli::try_parse_from(base.into_iter().chain(flags.iter().copied())).is_err(),
                "accepted incompatible flags: {flags:?}"
            );
        }
        assert!(
            crate::Cli::try_parse_from(base.into_iter().chain([
                "--daemon-managed",
                "false",
                "--daemon-local-only",
                "--daemon-pre-admission",
            ]))
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_worker_automatic_recovery_ssh_policy_is_scoped() {
        assert!(automatic_recovery_ssh_options().is_empty());
        for can_disable_background in [false, true] {
            let options = run_automatic_recovery(
                can_disable_background,
                std::future::pending::<()>(),
                async { automatic_recovery_ssh_options() },
            )
            .await
            .unwrap();
            for expected in [
                "ConnectionAttempts=1",
                "ControlMaster=no",
                "ControlPersist=no",
                "ControlPath=none",
            ] {
                assert!(options.contains(expected), "{options}");
            }
            assert_eq!(
                options.contains("ForkAfterAuthentication=no"),
                can_disable_background
            );
            assert!(automatic_recovery_ssh_options().is_empty());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_worker_automatic_recovery_parent_pipe_revokes_before_and_during_work() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct WorkGuard(Arc<AtomicBool>);
        impl Drop for WorkGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        for initially_closed in [false, true] {
            let (parent, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
            let closed = Arc::new(AtomicBool::new(false));
            let observed = closed.clone();
            let (started, started_rx) = tokio::sync::oneshot::channel();
            let mut parent = Some(parent);
            if initially_closed {
                drop(parent.take());
                // A child that a parallel test forked before this drop keeps a
                // copy of the parent end until it execs. Only EOF proves that
                // the pipe is closed (bd-hlz1y).
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                assert_eq!(std::io::Read::read(&mut client, &mut [0]).unwrap(), 0);
            }
            let run = tokio::spawn(async move {
                run_automatic_recovery(
                    true,
                    automatic_recovery_parent_closed(client.into()),
                    async {
                        assert!(!initially_closed, "a closed daemon pipe must refuse work");
                        let _guard = WorkGuard(observed);
                        started.send(()).unwrap();
                        std::future::pending::<()>().await
                    },
                )
                .await
            });
            if !initially_closed {
                started_rx.await.unwrap();
                assert!(!run.is_finished());
                drop(parent.take());
            }
            assert!(
                tokio::time::timeout(Duration::from_secs(5), run)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            assert_eq!(closed.load(Ordering::SeqCst), !initially_closed);
        }
        assert!(automatic_recovery_ssh_options().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_worker_automatic_recovery_parent_loss_stops_descendants() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::Stdio;

        const CHILD_DIRECTORY: &str = "RCH_TEST_AUTO_RECOVERY_PARENT_LOSS";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let pid_path = std::path::PathBuf::from(directory).join("pids");
            run_daemon_managed_recovery(true, async {
                // Model a raw SSH child and its ProxyCommand in the CLI group.
                let mut command = tokio::process::Command::new("/bin/sh");
                command
                    .args([
                        "-c",
                        "sleep 30 & printf '%s %s\\n' $$ $! >\"$1\"; wait",
                        "rch-proxy",
                    ])
                    .arg(pid_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                let mut transport = command.spawn().unwrap();
                transport.wait().await.unwrap();
                anyhow::bail!("parent-loss fixture transport unexpectedly completed")
            })
            .await
            .unwrap();
            panic!("daemon parent loss must terminate this owned CLI group");
        }

        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("pids");
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "commands::jobs::tests::offline_worker_automatic_recovery_parent_loss_stops_descendants", "--nocapture"])
            .env(CHILD_DIRECTORY, directory.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = rch_common::ssh::OwnedProcessGroup::spawn(&mut command).unwrap();
        let lifetime = child.take_stdin().unwrap();
        let identities: Vec<u32> = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(pids) = std::fs::read_to_string(&pid_path) {
                    let pids: Vec<u32> = pids
                        .split_whitespace()
                        .filter_map(|pid| pid.parse().ok())
                        .collect();
                    if pids.len() == 2 {
                        break pids;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("child CLI started its transport and proxy");
        let mut unrelated = tokio::process::Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        drop(lifetime);
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("EOF from a lost daemon must stop automatic recovery")
            .unwrap();
        assert_eq!(
            status.signal(),
            Some(9),
            "the CLI must stop its own group on daemon loss"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let stopped = identities.iter().all(|pid| {
                    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                        Ok(stat) => matches!(
                            stat.rsplit_once(") ")
                                .and_then(|(_, fields)| fields.chars().next()),
                            Some('Z' | 'X')
                        ),
                        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                    }
                });
                if stopped {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("daemon loss must not leave SSH or ProxyCommand descendants alive");
        assert!(unrelated.try_wait().unwrap().is_none());
        unrelated.kill().await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn job_status_accepts_successful_http_envelopes() {
        let lease = queued_lease();
        for protocol in ["HTTP/1.0", "HTTP/1.1"] {
            for separator in ["\r\n", "\n"] {
                let response = format!(
                    "{protocol} 200 OK{separator}Content-Type: application/json{separator}{separator}{{\"status\":\"not_found\"}}"
                );
                assert_eq!(
                    parse_job_status(&lease, &response).unwrap()["status"],
                    "not_found"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_status_refuses_error_envelopes_before_trusting_json() {
        let lease = queued_lease();
        let original = lease.clone();
        for header in [
            "HTTP/1.1 500 Internal Server Error",
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/1.1 404 Not Found",
            "HTTP/1.1 302 Found",
            "HTTP/1.1 2000 Invalid Status",
            "HTTP/2 200 OK",
            "200 OK",
            "",
        ] {
            for body in ["{\"status\":\"not_found\"}", "{\"status\":\"completed\"}"] {
                let response = format!("{header}\r\n\r\n{body}");
                let error = parse_job_status(&lease, &response).unwrap_err();
                assert!(format!("{error:#}").contains("ownership remains unresolved"));
                assert_eq!(lease, original);
            }
        }
        assert!(parse_job_status(&lease, "HTTP/1.1 200 OK").is_err());
        assert!(parse_job_status(&lease, "HTTP/1.1 200 OK\r\n\r\ninvalid JSON").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_preserves_valid_jobs_and_reports_corrupt_journals() {
        let retained = tempfile::tempdir().unwrap().keep();
        let lease = DurableJobLease::new(
            rch_common::job_identity::JobIdentity::new_local(),
            1,
            None,
            None,
            0,
            true,
            false,
            "hash".into(),
        );
        let valid = retained.join("valid.json");
        let valid_bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(&valid, &valid_bytes).unwrap();
        let corrupt = retained.join("corrupt.json");
        let corrupt_bytes = b"{\"identity\":";
        std::fs::write(&corrupt, corrupt_bytes).unwrap();
        let pending = retained.join("not-a-journal.pending");
        std::fs::write(&pending, b"pending evidence").unwrap();

        let listing = read_job_listing(&retained).unwrap();
        let response = job_history_response("jobs", &listing);
        assert!(!response.success);
        assert_eq!(response.data, Some(&listing));
        let error = response.error.unwrap();
        assert_eq!(error.code, "RCH-E336");
        assert_eq!(error.context.fields["error_count"], "1");
        assert!(error.details.unwrap().contains("data.journal_errors"));
        assert_eq!(listing["complete"], false);
        assert_eq!(listing["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(
            listing["jobs"][0]["lease"],
            serde_json::to_value(&lease).unwrap()
        );
        assert_eq!(listing["jobs"][0]["owner_presence"], "unknown");
        assert_eq!(listing["jobs"][0]["wrapper_alive"], false);
        assert_eq!(listing["journal_errors"].as_array().unwrap().len(), 1);
        assert_eq!(listing["journal_errors"][0]["path"], json!(corrupt));
        assert!(
            listing["journal_errors"][0]["error"]
                .as_str()
                .unwrap()
                .contains("EOF")
        );
        assert_eq!(std::fs::read(valid).unwrap(), valid_bytes);
        assert_eq!(std::fs::read(corrupt).unwrap(), corrupt_bytes);
        assert_eq!(std::fs::read(pending).unwrap(), b"pending evidence");
    }

    #[cfg(unix)]
    #[test]
    fn journals_are_read_by_several_threads_and_returned_in_order() {
        use std::sync::{Condvar, Mutex};

        let names: Vec<_> = (0..JOURNAL_BATCH)
            .map(|index| std::ffi::CString::new(index.to_string()).unwrap())
            .collect();
        // Every reader waits until all of them are reading at the same time.
        let reading = Mutex::new(std::collections::HashSet::new());
        let changed = Condvar::new();
        let read = |name: &std::ffi::CStr| {
            let mut threads = reading.lock().unwrap();
            threads.insert(std::thread::current().id());
            changed.notify_all();
            let (threads, wait) = changed
                .wait_timeout_while(threads, Duration::from_secs(60), |threads| {
                    threads.len() < JOURNAL_READERS
                })
                .unwrap();
            assert!(!wait.timed_out(), "only {} reader(s)", threads.len());
            name.to_owned()
        };
        assert_eq!(read_in_parallel(&names, JOURNAL_READERS, read), names);

        // A short listing is not worth a thread.
        let here = std::thread::current().id();
        let few = read_in_parallel(&names[..3], JOURNAL_READERS, |_| {
            std::thread::current().id()
        });
        assert_eq!(few, [here; 3]);
        assert!(read_in_parallel(&names[..0], JOURNAL_READERS, |_| ()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_reports_every_journal_of_a_large_history_once() {
        let retained = tempfile::tempdir().unwrap().keep();
        let mut expected = std::collections::BTreeSet::new();
        let mut corrupt = std::collections::BTreeSet::new();
        for index in 0..(2 * JOURNAL_BATCH + 7) {
            let lease = queued_lease();
            let id = lease.identity.local_wrapper_id.clone();
            let path = retained.join(format!("{id}.json"));
            std::fs::write(retained.join(format!("{id}.lock")), b"").unwrap();
            if index % 100 == 0 {
                std::fs::write(&path, b"{\"identity\":").unwrap();
                corrupt.insert(path.to_string_lossy().into_owned());
            } else {
                std::fs::write(&path, serde_json::to_vec(&lease).unwrap()).unwrap();
                expected.insert(id);
            }
        }

        let listed = |listing: &Value, id: &str| -> Vec<String> {
            let jobs = listing["jobs"].as_array().unwrap().iter();
            jobs.map(|job| job.pointer(id).unwrap().as_str().unwrap().to_owned())
                .collect()
        };
        let all = read_job_listing(&retained).unwrap();
        let ids = listed(&all, "/lease/identity/local_wrapper_id");
        assert_eq!(ids.len(), expected.len());
        assert_eq!(
            ids.iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );

        // Directory order, as with a single reader.
        let directory_order: Vec<_> =
            rustix::fs::Dir::read_from(std::fs::File::open(&retained).unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_str().unwrap().to_owned())
                .filter_map(|name| name.strip_suffix(".json").map(str::to_owned))
                .filter(|id| expected.contains(id))
                .collect();
        assert_eq!(ids, directory_order);
        let pending = read_pending_jobs(&retained).unwrap();
        assert_eq!(listed(&pending, "/local_wrapper_id"), ids);

        for listing in [&all, &pending] {
            assert_eq!(listing["complete"], false);
            let errors = listing["journal_errors"].as_array().unwrap();
            assert_eq!(errors.len(), corrupt.len());
            let paths: std::collections::BTreeSet<_> = errors
                .iter()
                .map(|error| error["path"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(paths, corrupt);
        }
    }

    #[cfg(unix)]
    #[test]
    fn recent_jobs_keep_every_open_job_and_only_count_old_settled_ones() {
        let retained = tempfile::tempdir().unwrap().keep();
        let window = u64::try_from(SETTLED_JOBS_LISTED.as_millis()).unwrap();
        let now = 40 * window;
        let recipe = json!({"exclude": ["recipe-exclude-list"]});
        let write = |lease: &DurableJobLease| {
            let path = retained.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_job_evidence(&path, &serde_json::to_vec(lease).unwrap());
        };

        // Nobody settled these. Their age must not hide them.
        let mut queued = queued_lease();
        queued.recovery = Some(recipe.clone());
        let mut undelivered = queued_lease();
        undelivered.acknowledge_terminal(1);
        undelivered.terminal_acknowledged = false;
        let mut listed = std::collections::BTreeMap::new();
        for lease in [queued, undelivered] {
            write(&lease);
            listed.insert(lease.identity.local_wrapper_id, lease.recovery.is_some());
        }
        // Settled a day ago or less, or by a clock that runs ahead of this one.
        for heartbeat in [now - window, now, now + window] {
            let mut lease = queued_lease();
            lease.recovery = Some(recipe.clone());
            lease.acknowledge_terminal(heartbeat);
            write(&lease);
            listed.insert(lease.identity.local_wrapper_id, true);
        }
        let mut older = Vec::new();
        for heartbeat in [0, now - window - 1] {
            let mut lease = queued_lease();
            lease.recovery = Some(recipe.clone());
            lease.acknowledge_terminal(heartbeat);
            write(&lease);
            older.push(lease.identity.local_wrapper_id);
        }
        let mut replaced = queued_lease();
        replaced.recovery = Some(recipe);
        let bytes = serde_json::to_vec(&replaced).unwrap();
        write_private_job_evidence(
            &retained.join(retained_job_evidence_name(&replaced, &bytes)),
            &bytes,
        );

        let report = read_recent_jobs(&retained, now).unwrap();
        let rows: std::collections::BTreeMap<_, _> = report["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|job| {
                let id = &job["lease"]["identity"]["local_wrapper_id"];
                assert!(job["owner_presence"].is_string());
                (
                    id.as_str().unwrap().to_owned(),
                    job["has_recovery"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(rows, listed);
        assert_eq!(report["older_settled_count"], older.len());
        assert_eq!(report["retained_evidence_count"], 1);
        assert_eq!(report["complete"], true);
        assert!(!report.to_string().contains("recipe-exclude-list"));

        // The whole history still has every job and its recipe.
        let all = read_job_listing(&retained).unwrap();
        assert_eq!(
            all["jobs"].as_array().unwrap().len(),
            listed.len() + older.len()
        );
        assert_eq!(all["retained_evidence"].as_array().unwrap().len(), 1);
        assert!(all.to_string().contains("recipe-exclude-list"));

        // A journal nobody can read may be an open job.
        write_private_job_evidence(
            &retained.join(format!("{}.json", queued_lease().identity.local_wrapper_id)),
            b"{\"identity\":",
        );
        let report = read_recent_jobs(&retained, now).unwrap();
        assert_eq!(report["complete"], false);
        assert_eq!(report["journal_errors"].as_array().unwrap().len(), 1);
        assert_eq!(report["jobs"].as_array().unwrap().len(), listed.len());
    }

    #[cfg(unix)]
    fn write_private_job_evidence(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }

    #[cfg(unix)]
    fn retained_job_evidence_name(lease: &DurableJobLease, bytes: &[u8]) -> String {
        format!(
            "{}.recovery-{}.before",
            lease.identity.local_wrapper_id,
            blake3::hash(bytes).to_hex()
        )
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_discovers_retained_attempts_without_promoting_them_to_current_jobs() {
        for current_present in [true, false] {
            let retained = tempfile::tempdir().unwrap().keep();
            let mut previous = queued_lease();
            previous.admit(41, "previous-worker".into(), 1);
            previous.exit_code = Some(137);
            previous.recovery = Some(json!({
                "retired": true,
                "returned": 137,
                "identity": "previous-retrieval-stage",
                "retained_root": "/retained/previous-attempt",
                "phases": [{"complete": false, "pending": ["report", "retained-hash"]}],
            }));
            let mut original = serde_json::to_value(&previous).unwrap();
            original["producer_extension"] = json!({"future_receipt": "preserved in exact bytes"});
            let previous_bytes = serde_json::to_vec_pretty(&original).unwrap();
            let previous_path =
                retained.join(retained_job_evidence_name(&previous, &previous_bytes));
            write_private_job_evidence(&previous_path, &previous_bytes);

            let mut legacy = previous.clone();
            legacy.recovery = Some(json!({
                "retired": false,
                "identity": "older-artifact-policy-stage",
                "transfer": {"retrieval_staging_dir": "/retained/original-stage"},
            }));
            let legacy_bytes = serde_json::to_vec_pretty(&legacy).unwrap();
            let legacy_path = retained.join(format!(
                "artifact-policy-{}.before",
                uuid::Uuid::new_v4().simple()
            ));
            write_private_job_evidence(&legacy_path, &legacy_bytes);

            let mut current = previous.clone();
            current.admit(42, "current-worker".into(), 2);
            current.recovery = None;
            current.exit_code = Some(0);
            current.acknowledge_terminal(3);
            let current_path = retained.join(format!("{}.json", current.identity.local_wrapper_id));
            let current_bytes = serde_json::to_vec(&current).unwrap();
            if current_present {
                write_private_job_evidence(&current_path, &current_bytes);
            }
            let unrelated = retained.join("operator-note.before");
            write_private_job_evidence(&unrelated, b"unrelated non-JSON operator evidence");

            let listing = read_job_listing(&retained).unwrap();
            assert_eq!(listing["complete"], true);
            assert_eq!(listing["journal_errors"], json!([]));
            let pending = read_pending_jobs(&retained).unwrap();
            assert_eq!(pending["complete"], true);
            assert_eq!(pending["jobs"], json!([]));
            assert_eq!(pending["retained_evidence_count"], 2);
            assert_eq!(
                pending["acknowledged_terminal_count"],
                usize::from(current_present)
            );
            assert!(pending.get("retained_evidence").is_none());
            let jobs = listing["jobs"].as_array().unwrap();
            if current_present {
                assert_eq!(jobs.len(), 1);
                assert_eq!(jobs[0]["lease"], serde_json::to_value(&current).unwrap());
                assert_eq!(std::fs::read(&current_path).unwrap(), current_bytes);
            } else {
                assert!(
                    jobs.is_empty(),
                    "historical evidence cannot recreate a current job"
                );
                assert!(!current_path.exists());
            }
            let evidence = listing["retained_evidence"].as_array().unwrap();
            assert_eq!(evidence.len(), 2);
            for (path, kind, lease, bytes) in [
                (&previous_path, "recovery", &previous, &previous_bytes),
                (
                    &legacy_path,
                    "legacy_artifact_policy",
                    &legacy,
                    &legacy_bytes,
                ),
            ] {
                let report = evidence
                    .iter()
                    .find(|item| item["path"] == json!(path))
                    .unwrap();
                assert_eq!(report["kind"], kind);
                assert_eq!(report["digest"], blake3::hash(bytes).to_hex().to_string());
                assert_eq!(report["lease"], serde_json::to_value(lease).unwrap());
                assert!(report.get("owner_presence").is_none());
                assert!(report.get("wrapper_alive").is_none());
                assert_eq!(std::fs::read(path).unwrap(), *bytes);
            }
            assert_eq!(
                std::fs::read(unrelated).unwrap(),
                b"unrelated non-JSON operator evidence"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_reports_invalid_retained_evidence_without_losing_current_jobs() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        for change in [
            "corrupt",
            "digest",
            "identity",
            "schema",
            "malformed-name",
            "malformed-legacy-name",
            "writable",
            "hardlink",
            "symlink",
            "fifo",
            "directory",
        ] {
            let retained = tempfile::tempdir().unwrap().keep();
            let current = admitted_lease();
            let current_path = retained.join(format!("{}.json", current.identity.local_wrapper_id));
            let current_bytes = serde_json::to_vec(&current).unwrap();
            write_private_job_evidence(&current_path, &current_bytes);
            let mut previous = queued_lease();
            previous.admit(41, "previous-worker".into(), 1);
            previous.recovery = Some(json!({"retired": true, "returned": 137}));
            if change == "schema" {
                previous.schema_version =
                    rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
            }
            let bytes = if change == "corrupt" {
                b"{\"identity\":".to_vec()
            } else {
                serde_json::to_vec(&previous).unwrap()
            };
            let name = match change {
                "digest" => format!(
                    "{}.recovery-{}.before",
                    previous.identity.local_wrapper_id,
                    "0".repeat(64)
                ),
                "identity" => retained_job_evidence_name(&queued_lease(), &bytes),
                "malformed-name" => format!(
                    "{}.recovery-not-a-digest.before",
                    previous.identity.local_wrapper_id
                ),
                "malformed-legacy-name" => "artifact-policy-not-a-uuid.before".to_owned(),
                _ => retained_job_evidence_name(&previous, &bytes),
            };
            let path = retained.join(name);
            let other_name = retained.join("preserved-evidence");
            match change {
                "symlink" => {
                    write_private_job_evidence(&other_name, &bytes);
                    std::os::unix::fs::symlink(&other_name, &path).unwrap();
                }
                "fifo" => {
                    assert!(
                        std::process::Command::new("mkfifo")
                            .args(["-m", "600"])
                            .arg(&path)
                            .status()
                            .unwrap()
                            .success()
                    );
                }
                "directory" => std::fs::create_dir(&path).unwrap(),
                _ => {
                    write_private_job_evidence(&path, &bytes);
                    if change == "writable" {
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
                            .unwrap();
                    } else if change == "hardlink" {
                        std::fs::hard_link(&path, &other_name).unwrap();
                    }
                }
            }

            let listing = if change == "fifo" {
                let directory = retained.clone();
                let (sender, receiver) = std::sync::mpsc::channel();
                let reader = std::thread::spawn(move || {
                    sender.send(read_job_listing(&directory)).unwrap();
                });
                let listing = receiver
                    .recv_timeout(Duration::from_secs(2))
                    .expect("retained evidence listing waited on a FIFO without a writer")
                    .unwrap();
                reader.join().unwrap();
                listing
            } else {
                read_job_listing(&retained).unwrap()
            };
            assert_eq!(listing["complete"], false, "{change}");
            assert!(listing["retained_evidence"].as_array().unwrap().is_empty());
            assert_eq!(listing["jobs"].as_array().unwrap().len(), 1);
            assert_eq!(
                listing["jobs"][0]["lease"],
                serde_json::to_value(current).unwrap()
            );
            let errors = listing["journal_errors"].as_array().unwrap();
            assert_eq!(errors.len(), 1, "{change}: {errors:?}");
            assert_eq!(errors[0]["path"], json!(path));
            assert!(!errors[0]["error"].as_str().unwrap().is_empty());
            assert_eq!(std::fs::read(current_path).unwrap(), current_bytes);
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            match change {
                "symlink" => assert!(metadata.file_type().is_symlink()),
                "fifo" => assert!(metadata.file_type().is_fifo()),
                "directory" => assert!(metadata.is_dir()),
                _ => assert_eq!(std::fs::read(&path).unwrap(), bytes),
            }
            if matches!(change, "symlink" | "hardlink") {
                assert_eq!(std::fs::read(other_name).unwrap(), bytes);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_preserves_jobs_and_exact_non_utf8_error_paths() {
        use std::os::unix::ffi::OsStrExt;

        let retained = tempfile::tempdir().unwrap().keep();
        let directory = retained.join(std::ffi::OsStr::from_bytes(b"journals-\xfe"));
        match std::fs::create_dir(&directory) {
            // APFS and other UTF-8-only filesystems cannot hold such a path.
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) => {
                return;
            }
            result => result.unwrap(),
        }
        let lease = queued_lease();
        let valid = directory.join(std::ffi::OsStr::from_bytes(b"valid-\xfe.json"));
        let valid_bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(&valid, &valid_bytes).unwrap();
        let corrupt = directory.join(std::ffi::OsStr::from_bytes(b"corrupt-\xff.json"));
        let corrupt_bytes = b"{\"identity\":";
        std::fs::write(&corrupt, corrupt_bytes).unwrap();

        let listing = read_job_listing(&directory).unwrap();
        assert_eq!(listing["complete"], false);
        assert_eq!(listing["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(
            listing["jobs"][0]["lease"],
            serde_json::to_value(lease).unwrap()
        );
        assert_eq!(listing["jobs"][0]["owner_presence"], "unknown");
        assert_eq!(listing["jobs"][0]["wrapper_alive"], false);
        assert_eq!(listing["journal_errors"].as_array().unwrap().len(), 1);
        let error = &listing["journal_errors"][0];
        assert_eq!(error["path"], json!(corrupt.to_string_lossy()));
        assert_eq!(error["path_bytes"], json!(corrupt.as_os_str().as_bytes()));
        assert!(error["error"].as_str().unwrap().contains("EOF"));
        let encoded = serde_json::to_vec(&listing).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&encoded).unwrap(), listing);
        assert_eq!(std::fs::read(valid).unwrap(), valid_bytes);
        assert_eq!(std::fs::read(corrupt).unwrap(), corrupt_bytes);
    }

    #[test]
    fn job_output_preserves_json_toon_and_plain_formats_in_real_files() {
        use crate::ui::context::{ColorChoice, OutputConfig, OutputFormat, OutputMode};
        use crate::ui::writer::OutputWriter;

        let retained = tempfile::tempdir().unwrap().keep();
        let payload = json!({"status": "observed", "owner_presence": "unknown"});
        for mode in [OutputMode::Json, OutputMode::Plain] {
            for format in [OutputFormat::Json, OutputFormat::Toon] {
                let path = retained.join(format!("{mode:?}-{format:?}.output"));
                let stdout = OutputWriter::new(std::fs::File::create_new(&path).unwrap(), false);
                let ctx = OutputContext::with_writers(
                    OutputConfig {
                        force_mode: Some(mode),
                        color: ColorChoice::Never,
                        format,
                        ..Default::default()
                    },
                    stdout,
                    OutputWriter::stderr(),
                );
                emit(&ctx, "jobs", &payload).unwrap();
                let bytes = std::fs::read(path).unwrap();
                assert!(bytes.ends_with(b"\n"));
                let observed = if mode == OutputMode::Json && format == OutputFormat::Toon {
                    let text = std::str::from_utf8(&bytes).unwrap();
                    assert!(!text.trim_start().starts_with('{'));
                    serde_json::from_str::<Value>(&toon_rust::toon_to_json(text).unwrap()).unwrap()
                } else {
                    serde_json::from_slice::<Value>(&bytes).unwrap()
                };
                assert_eq!(observed["api_version"], "1.0");
                assert_eq!(observed["command"], "jobs");
                assert_eq!(observed["success"], true);
                assert!(observed["timestamp"].is_number());
                assert_eq!(observed["data"], payload);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_output_reports_real_closed_socket_write_and_flush_failures() {
        use crate::ui::context::{ColorChoice, OutputConfig, OutputFormat, OutputMode};
        use crate::ui::writer::OutputWriter;
        use std::os::unix::net::UnixStream;

        for mode in [OutputMode::Json, OutputMode::Plain] {
            for format in [OutputFormat::Json, OutputFormat::Toon] {
                for buffered in [false, true] {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    // EPIPE even if a sibling test's fork still holds `peer`.
                    socket.shutdown(std::net::Shutdown::Write).unwrap();
                    drop(peer);
                    let stdout = if buffered {
                        // The small payload fits in the buffer; the real socket
                        // failure must be observed when the writer flushes.
                        OutputWriter::new(std::io::BufWriter::with_capacity(8192, socket), false)
                    } else {
                        OutputWriter::new(socket, false)
                    };
                    let ctx = OutputContext::with_writers(
                        OutputConfig {
                            force_mode: Some(mode),
                            color: ColorChoice::Never,
                            format,
                            ..Default::default()
                        },
                        stdout,
                        OutputWriter::stderr(),
                    );
                    let error = emit(&ctx, "jobs", &json!({"status": "observed"})).unwrap_err();
                    let failure = error.downcast_ref::<JobOutputFailure>().unwrap();
                    let crate::ui::context::OutputError::Delivery(cause) = &failure.0 else {
                        panic!("closed socket must report a delivery error: {error:#}");
                    };
                    assert_eq!(cause.kind(), std::io::ErrorKind::BrokenPipe);
                    assert!(format!("{error:#}").contains("job output could not be delivered"));
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_rejects_nonregular_journals_and_preserves_them() {
        let retained = tempfile::tempdir().unwrap().keep();
        let target = retained.join("retained-evidence");
        let target_bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(&target, &target_bytes).unwrap();
        let link = retained.join("symlink.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let directory = retained.join("directory.json");
        std::fs::create_dir(&directory).unwrap();

        let listing = read_job_listing(&retained).unwrap();
        assert_eq!(listing["complete"], false);
        assert!(listing["jobs"].as_array().unwrap().is_empty());
        let errors = listing["journal_errors"].as_array().unwrap();
        assert_eq!(errors.len(), 2);
        for (path, reason) in [
            (&link, "journal open without following symlinks failed"),
            (&directory, "journal is not a regular file"),
        ] {
            assert!(errors.iter().any(|error| {
                error["path"] == json!(path) && error["error"].as_str().unwrap().contains(reason)
            }));
        }
        assert!(
            std::fs::symlink_metadata(link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(directory.is_dir());
        assert_eq!(std::fs::read(target).unwrap(), target_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_reads_all_regular_journals_with_spaces_and_unicode() {
        let retained = tempfile::tempdir().unwrap().keep();
        let leases = [queued_lease(), queued_lease()];
        let names = ["first journal.json", "snowman-\u{2603}.json"];
        for (name, lease) in names.iter().zip(&leases) {
            std::fs::write(retained.join(name), serde_json::to_vec(lease).unwrap()).unwrap();
        }

        let listing = read_job_listing(&retained).unwrap();
        assert_eq!(listing["complete"], true);
        assert_eq!(listing["journal_errors"], json!([]));
        let jobs = listing["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), leases.len());
        for job in jobs {
            assert_eq!(job["owner_presence"], "unknown");
            assert_eq!(job["wrapper_alive"], false);
        }
        let mut observed: Vec<_> = jobs.iter().map(|job| job["lease"].clone()).collect();
        let mut expected: Vec<_> = leases
            .iter()
            .map(|lease| serde_json::to_value(lease).unwrap())
            .collect();
        for records in [&mut observed, &mut expected] {
            records.sort_by_key(|record| {
                record["identity"]["local_wrapper_id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            });
        }
        assert_eq!(observed, expected);
        for (name, lease) in names.iter().zip(&leases) {
            assert_eq!(
                std::fs::read(retained.join(name)).unwrap(),
                serde_json::to_vec(lease).unwrap()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_journal_read_rejects_symlink_replacement_after_regular_observation() {
        use rustix::fs::{Dir, Mode, OFlags};

        let retained = tempfile::tempdir().unwrap().keep();
        let journal = retained.join("observed.json");
        let original_bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(&journal, &original_bytes).unwrap();
        let target = retained.join("other-lease");
        let target_bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(&target, &target_bytes).unwrap();
        let entries = Dir::new(
            rustix::fs::open(
                &retained,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(std::fs::symlink_metadata(&journal).unwrap().is_file());

        // Move the original into a fresh retained name; replace only the test's
        // now-vacant journal name. No input or symlink target is discarded.
        let original = retained.join("observed-original.retained");
        assert!(!original.exists());
        std::fs::rename(&journal, &original).unwrap();
        std::os::unix::fs::symlink(&target, &journal).unwrap();
        let error = read_job_journal_at(entries.fd().unwrap(), c"observed.json").unwrap_err();
        assert!(format!("{error:#}").contains("journal open without following symlinks failed"));
        assert_eq!(std::fs::read(original).unwrap(), original_bytes);
        assert_eq!(std::fs::read(target).unwrap(), target_bytes);
        assert!(
            std::fs::symlink_metadata(journal)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn job_journal_read_rejects_fifo_replacement_without_waiting_for_a_writer() {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::FileTypeExt;

        let retained = tempfile::tempdir().unwrap().keep();
        let journal = retained.join("observed.json");
        let original_bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(&journal, &original_bytes).unwrap();
        let descriptor = rustix::fs::open(
            &retained,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        assert!(std::fs::symlink_metadata(&journal).unwrap().is_file());
        let original = retained.join("observed-original.retained");
        assert!(!original.exists());
        std::fs::rename(&journal, &original).unwrap();
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mkfifoat(
            descriptor.as_fd(),
            c"observed.json",
            Mode::RUSR | Mode::WUSR,
        )
        .unwrap();
        // rustix has no mkfifoat on Apple targets and this crate forbids
        // unsafe code, so make the FIFO by path; `descriptor` is open on that
        // same directory.
        #[cfg(target_vendor = "apple")]
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .args(["-m", "600"])
                .arg(&journal)
                .status()
                .unwrap()
                .success()
        );

        // No writer is started. Bound observation so a missing NONBLOCK flag
        // fails this case instead of hanging the complete test runner.
        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            sender
                .send(read_job_journal_at(descriptor.as_fd(), c"observed.json"))
                .unwrap();
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("journal read waited on a FIFO without a writer");
        reader.join().unwrap();
        assert!(format!("{:#}", result.unwrap_err()).contains("journal is not a regular file"));
        assert!(
            std::fs::symlink_metadata(journal)
                .unwrap()
                .file_type()
                .is_fifo()
        );
        assert_eq!(std::fs::read(original).unwrap(), original_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn job_journal_read_keeps_the_open_directory_identity_after_path_replacement() {
        use rustix::fs::{Dir, Mode, OFlags};

        let retained = tempfile::tempdir().unwrap().keep();
        let directory = retained.join("journals");
        std::fs::create_dir(&directory).unwrap();
        let lease = queued_lease();
        let original_bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(directory.join("observed.json"), &original_bytes).unwrap();
        let entries = Dir::new(
            rustix::fs::open(
                &directory,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .unwrap(),
        )
        .unwrap();
        let original = retained.join("journals-original.retained");
        assert!(!original.exists());
        std::fs::rename(&directory, &original).unwrap();
        std::fs::create_dir(&directory).unwrap();
        let replacement = queued_lease();
        assert_ne!(replacement.identity, lease.identity);
        let replacement_bytes = serde_json::to_vec(&replacement).unwrap();
        std::fs::write(directory.join("observed.json"), &replacement_bytes).unwrap();

        let observed = read_job_journal_at(entries.fd().unwrap(), c"observed.json").unwrap();
        assert_eq!(
            serde_json::to_value(observed).unwrap(),
            serde_json::to_value(lease).unwrap()
        );
        assert_eq!(
            std::fs::read(original.join("observed.json")).unwrap(),
            original_bytes
        );
        assert_eq!(
            std::fs::read(directory.join("observed.json")).unwrap(),
            replacement_bytes
        );
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_rejects_replaced_history_even_after_a_valid_read() {
        let retained = tempfile::tempdir().unwrap().keep();
        let directory = retained.join("journals");
        let original = retained.join("original");
        std::fs::create_dir(&directory).unwrap();
        let bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(directory.join("observed.json"), &bytes).unwrap();

        let error = visit_job_journals(
            &directory,
            |_| {
                assert!(!original.exists());
                std::fs::rename(&directory, &original).unwrap();
                std::fs::create_dir(&directory).unwrap();
            },
            |_, _| unreachable!(),
        )
        .unwrap_err();
        let api = journal_lookup_error(&error).unwrap();
        assert_eq!(api.code, "RCH-E333");
        assert_eq!(api.context.fields["reason"], "directory_unverified");
        assert_eq!(
            std::fs::read(original.join("observed.json")).unwrap(),
            bytes
        );
        assert!(std::fs::read_dir(directory).unwrap().next().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_refuses_a_symlink_root_and_preserves_its_journals() {
        let retained = tempfile::tempdir().unwrap().keep();
        let directory = retained.join("journals");
        std::fs::create_dir(&directory).unwrap();
        let journal = directory.join("valid.json");
        let bytes = serde_json::to_vec(&queued_lease()).unwrap();
        std::fs::write(&journal, &bytes).unwrap();
        let link = retained.join("journal-link");
        std::os::unix::fs::symlink(&directory, &link).unwrap();

        assert!(read_job_listing(&link).is_err());
        assert_eq!(std::fs::read(journal).unwrap(), bytes);
        assert!(
            std::fs::symlink_metadata(link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn job_listing_of_absent_directory_is_complete_and_does_not_create_it() {
        let retained = tempfile::tempdir().unwrap().keep();
        let absent = retained.join("no-journals-yet");
        let listing = read_job_listing(&absent).unwrap();
        let pending = read_pending_jobs(&absent).unwrap();
        for (command, data) in [("jobs", &listing), ("jobs pending", &pending)] {
            let response = job_history_response(command, data);
            assert!(response.success);
            assert!(response.error.is_none());
            assert_eq!(response.data, Some(data));
        }
        assert_eq!(pending["complete"], true);
        assert_eq!(pending["jobs"], json!([]));
        assert_eq!(pending["retained_evidence_count"], 0);
        assert_eq!(pending["acknowledged_terminal_count"], 0);
        assert_eq!(
            listing,
            json!({"jobs": [], "retained_evidence": [], "complete": true, "journal_errors": []})
        );
        assert!(!absent.exists());
    }

    #[test]
    fn queued_cancellation_receipt_requires_exact_identity_and_terminal_evidence() {
        let valid = json!({"status":"cancelled_before_start", "local_wrapper_id":"wrapper", "exit_code":130});
        validate_queued_cancellation("wrapper", &valid).unwrap();
        assert!(validate_queued_cancellation("other", &valid).is_err());
        for reply in [
            json!({"status":"not_queued", "local_wrapper_id":"wrapper"}),
            json!({"status":"cancelled_before_start", "local_wrapper_id":"wrapper", "exit_code":0}),
            json!({"status":"cancelled_before_start", "local_wrapper_id":"wrapper", "exit_code":130, "build_id":42}),
            json!({"status":"cancelled", "local_wrapper_id":"wrapper"}),
        ] {
            assert!(validate_queued_cancellation("wrapper", &reply).is_err());
        }
        validate_queued_cancellation(
            "wrapper",
            &json!({"status":"cancelled", "local_wrapper_id":"wrapper", "build_id":42}),
        )
        .unwrap();
    }

    #[test]
    fn mismatched_identity_cannot_authorize_action() {
        let mut lease = DurableJobLease::new(
            rch_common::job_identity::JobIdentity::new_local(),
            1,
            None,
            None,
            0,
            true,
            false,
            "hash".into(),
        );
        lease.admit(1, "worker-a".into(), 0);
        assert!(
            validate_identity(
                &lease,
                &json!({"local_wrapper_id":"other", "worker_id":"worker-a"})
            )
            .is_err()
        );
        assert!(
            validate_identity(
                &lease,
                &json!({"local_wrapper_id":lease.identity.local_wrapper_id, "worker_id":"worker-b"})
            )
            .is_err()
        );
        assert!(!process_matches(&lease));
    }

    fn queued_lease() -> DurableJobLease {
        DurableJobLease::new(
            rch_common::job_identity::JobIdentity::new_local(),
            1,
            None,
            None,
            0,
            true,
            false,
            "hash".into(),
        )
    }

    #[test]
    fn live_pre_admission_job_is_followed_until_admitted() {
        let mut lease = queued_lease();
        let wrapper = lease.identity.local_wrapper_id.clone();
        assert!(waiting_for_admission(&lease, true).unwrap());
        lease.admit(42, "worker-a".into(), 1);
        assert!(!waiting_for_admission(&lease, true).unwrap());
        assert_eq!(lease.identity.local_wrapper_id, wrapper);
        assert_eq!(lease.identity.remote_build_id, Some(42));
    }

    #[test]
    fn absent_pre_admission_owner_is_uncertain_not_replayed() {
        let error = waiting_for_admission(&queued_lease(), false).unwrap_err();
        assert!(error.to_string().contains("outcome remains uncertain"));
    }

    #[test]
    fn terminal_pre_admission_job_does_not_need_a_live_owner() {
        let mut lease = queued_lease();
        lease.acknowledge_terminal(1);
        assert!(!waiting_for_admission(&lease, false).unwrap());
    }

    #[test]
    fn admitted_job_is_reconciled_even_after_owner_disappears() {
        let mut lease = queued_lease();
        lease.admit(42, "worker-a".into(), 1);
        assert!(!waiting_for_admission(&lease, false).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expired_job_deadline_does_not_poll_mutating_operation() {
        let polled = std::cell::Cell::new(false);
        let result = within_job_deadline(Instant::now(), "cancel", async {
            polled.set(true);
            Ok(())
        })
        .await;
        assert!(result.is_err());
        assert!(!polled.get());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn job_deadline_bounds_a_stalled_daemon_call() {
        let result = within_job_deadline(
            Instant::now() + Duration::from_millis(10),
            "job status",
            std::future::pending::<Result<()>>(),
        )
        .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("deadline elapsed during job status"));
        assert!(error.contains("journal retained"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spent_job_deadline_is_a_typed_timeout_not_internal_state() {
        // #112: `rch jobs recover --timeout-secs` running out mid-publication
        // was reported as RCH-E504 "Unexpected internal state" with advice to
        // restart the daemon and clear lock files.
        let stalled = within_job_deadline(
            Instant::now() + Duration::from_millis(10),
            "artifact recovery",
            std::future::pending::<Result<()>>(),
        )
        .await
        .unwrap_err();
        let expired = within_job_deadline(Instant::now(), "artifact recovery", async { Ok(()) })
            .await
            .unwrap_err();
        let still_pending = wait_for_job_poll(Instant::now()).await.unwrap_err();
        for error in [stalled, expired, still_pending] {
            let api = crate::top_level_api_error(&error);
            assert_eq!(api.code, "RCH-E303", "{error:#}");
            assert!(
                api.remediation
                    .iter()
                    .any(|step| step.contains("larger --timeout-secs")),
                "{:?}",
                api.remediation
            );
            assert!(
                !api.remediation
                    .iter()
                    .any(|step| step.contains("Restart the daemon")),
                "{:?}",
                api.remediation
            );
            let details = api.details.unwrap_or_default();
            assert!(details.contains("no command replayed"), "{details}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn job_deadline_preserves_completed_results_and_inner_errors() {
        let deadline = Instant::now() + Duration::from_secs(60);
        assert_eq!(
            within_job_deadline(deadline, "status", async { Ok(42) })
                .await
                .unwrap(),
            42
        );
        let error: Result<()> = within_job_deadline(deadline, "status", async {
            anyhow::bail!("identity mismatch")
        })
        .await;
        assert_eq!(error.unwrap_err().to_string(), "identity mismatch");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn job_deadline_is_visible_only_inside_the_bounded_operation() {
        // bd-xjgfy: tree retirement reads it so --timeout-secs reaches the
        // remote removal instead of a fixed 120 s.
        assert_eq!(job_deadline(), None);
        let deadline = Instant::now() + Duration::from_secs(600);
        let seen = within_job_deadline(deadline, "recovery", async { Ok(job_deadline()) })
            .await
            .unwrap();
        assert_eq!(seen, Some(deadline));
        assert_eq!(job_deadline(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queued_cancellation_receipt_survives_a_full_daemon_cleanup_window() -> Result<()> {
        cancellation_receipt_after_delay(
            queued_lease(),
            super::super::helpers::daemon_job_cancellation_timeout(Default::default()),
            Duration::from_secs(61),
        )
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_cancellation_budget_waits_past_the_default_transport_limit() -> Result<()> {
        // A client at scale 1 can wait for a daemon with slower cleanup. The
        // operator's 900s budget must not still hit the old 75s response cap.
        cancellation_receipt_after_delay(
            admitted_lease(),
            Duration::from_secs(900),
            Duration::from_secs(76),
        )
        .await
    }

    #[cfg(unix)]
    async fn cancellation_receipt_after_delay(
        lease: DurableJobLease,
        budget: Duration,
        elapsed: Duration,
    ) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;
        use tokio::sync::oneshot;

        let directory = rch_common::testing::short_socket_dir();
        let socket_path = directory.path().join("cancel.sock");
        let listener = UnixListener::bind(&socket_path)?;
        let wrapper = lease.identity.local_wrapper_id.clone();
        let expected = json!({
            "status": "cancelled",
            "local_wrapper_id": wrapper,
            "build_id": 42,
            "worker_id": "worker-a",
            "exit_code": 130,
        });
        let response = format!("HTTP/1.1 200 OK\r\n\r\n{expected}\n");
        let request = match lease.identity.remote_build_id {
            Some(id) => format!("POST /builds/{id}/cancel?local_wrapper_id={wrapper}\n"),
            None => format!("POST /jobs/{wrapper}/cancel\n"),
        };
        let server_request = request.clone();
        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut received = String::new();
            stream.read_to_string(&mut received).await?;
            assert_eq!(received, server_request);
            arrived_tx.send(()).unwrap();
            finish_rx.await?;
            stream.write_all(response.as_bytes()).await?;
            Result::<()>::Ok(())
        });
        let client = tokio::spawn(async move {
            let deadline = Instant::now() + budget;
            let response = within_job_deadline(
                deadline,
                "cancellation",
                super::super::helpers::send_daemon_command_to_socket_with_cancellation_deadline(
                    &socket_path,
                    &request,
                    Some(tokio::time::Instant::from_std(deadline)),
                ),
            )
            .await?;
            let reply = parse_cancellation_response(&lease, &response)?;
            if lease.identity.remote_build_id.is_some() {
                assert_eq!(
                    validate_admitted_cancellation(&lease, &reply)?,
                    AdmittedCancellation::StopWrapper
                );
            } else {
                validate_queued_cancellation(&lease.identity.local_wrapper_id, &reply)?;
            }
            Result::<Value>::Ok(reply)
        });

        // Wait for real socket I/O before advancing virtual time. The wrapper
        // can become admitted while cancellation is in flight, so this route
        // must allow the same complete cleanup window as /builds/<id>/cancel.
        arrived_rx.await?;
        tokio::time::pause();
        tokio::time::advance(elapsed).await;
        tokio::task::yield_now().await;
        let waiting_for_receipt = !client.is_finished();
        tokio::time::resume();
        finish_tx.send(()).unwrap();

        let actual = client.await??;
        server.await??;
        assert!(
            waiting_for_receipt,
            "cancellation was abandoned before its receipt"
        );
        assert_eq!(actual, expected);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expired_poll_budget_is_an_error() {
        assert!(wait_for_job_poll(Instant::now()).await.is_err());
    }

    fn admitted_lease() -> DurableJobLease {
        let mut lease = queued_lease();
        lease.admit(42, "worker-a".into(), 1);
        lease
    }

    fn completion(lease: &DurableJobLease, code: i32) -> Value {
        json!({
            "status": "completed",
            "local_wrapper_id": lease.identity.local_wrapper_id,
            "record": {"id": 42, "worker_id": "worker-a", "exit_code": code},
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn preparation_status(lease: &DurableJobLease) -> Value {
        let worker = rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("worker-a"),
            ..Default::default()
        };
        json!({
            "status": "active",
            "active": {
                "id": lease.identity.remote_build_id,
                "worker_id": lease.worker_id,
                "local_wrapper_id": lease.identity.local_wrapper_id,
                "hook_pid": lease.wrapper_pid,
                "hook_process_identity": lease.owner_identity().unwrap().to_record(),
                "location": "remote",
                "heartbeat_phase": "sync_up",
                "remote_pgid_file": null,
                "worker_endpoint": {"config": worker},
            },
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn preparation_recovery_requires_dead_exact_unlaunched_unix_owner() {
        use rch_common::process_identity::{ProcessObservation, observe_process};

        let mut wrapper = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let birth = observe_process(wrapper.id());
        let mut lease = admitted_lease();
        lease.wrapper_pid = wrapper.id();
        if let ProcessObservation::Present(birth) = &birth {
            lease.process_birth = Some(birth.clone());
        }
        let status = lease.owner_identity().map(|_| preparation_status(&lease));
        let live_allowed = status
            .as_ref()
            .is_some_and(|status| abandoned_preparation_can_be_cancelled(&lease, status));
        wrapper.kill().unwrap();
        wrapper.wait().unwrap();
        assert!(!live_allowed, "recovery must not cancel a live wrapper");
        assert!(matches!(birth, ProcessObservation::Present(_)));
        let status = status.unwrap();
        assert!(abandoned_preparation_can_be_cancelled(&lease, &status));
        let mut planned_path = status.clone();
        planned_path["active"]["remote_pgid_file"] = json!("/worker/.rch-run/42.pgid");
        assert!(abandoned_preparation_can_be_cancelled(
            &lease,
            &planned_path
        ));

        for (pointer, value) in [
            ("/status", json!("not_found")),
            ("/active/id", json!(43)),
            ("/active/worker_id", json!("other-worker")),
            ("/active/local_wrapper_id", json!("other-wrapper")),
            ("/active/hook_pid", json!(std::process::id())),
            ("/active/hook_process_identity", Value::Null),
            ("/active/location", json!("local")),
            ("/active/heartbeat_phase", json!("execute")),
            ("/active/worker_endpoint", Value::Null),
            ("/active/worker_endpoint/config/id", json!("other-worker")),
            ("/active/worker_endpoint/config/tags", json!(["os:windows"])),
        ] {
            let mut changed = status.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                !abandoned_preparation_can_be_cancelled(&lease, &changed),
                "accepted {pointer}"
            );
        }
        for change in ["birth", "phase", "result", "terminal", "recovery", "schema"] {
            let mut changed = lease.clone();
            match change {
                "birth" => changed.process_birth = None,
                "phase" => changed.phase = "execute".into(),
                "result" => changed.exit_code = Some(0),
                "terminal" => changed.acknowledge_terminal(2),
                "recovery" => changed.recovery = Some(json!({})),
                "schema" => {
                    changed.schema_version =
                        rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
                }
                _ => unreachable!(),
            }
            assert!(
                !abandoned_preparation_can_be_cancelled(&changed, &status),
                "accepted {change}"
            );
        }
        let mut unknown = lease;
        unknown.wrapper_pid = std::process::id();
        unknown.process_birth = None;
        assert_eq!(owner_presence(&unknown), OwnerPresence::Unknown);
        assert!(!abandoned_preparation_can_be_cancelled(&unknown, &status));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn recover_abandoned_preparation_uses_daemon_receipt_before_journal_settlement() {
        use crate::ui::context::{ColorChoice, OutputConfig, OutputMode};
        use crate::ui::writer::OutputWriter;
        use rch_common::process_identity::{ProcessObservation, observe_process};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        const CHILD_DIRECTORY: &str = "RCH_TEST_PREPARATION_RECOVERY";
        const CHILD_WRAPPER: &str = "RCH_TEST_PREPARATION_WRAPPER";
        const CHILD_CASE: &str = "RCH_TEST_PREPARATION_CASE";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let directory = std::path::PathBuf::from(directory);
            let case = std::env::var(CHILD_CASE).unwrap();
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    force_mode: Some(OutputMode::Json),
                    color: ColorChoice::Never,
                    ..Default::default()
                },
                OutputWriter::new(
                    std::fs::File::create_new(directory.join("report.json")).unwrap(),
                    false,
                ),
                OutputWriter::stderr(),
            );
            let result = run_unix(
                JobsAction::Recover {
                    wrapper_id: std::env::var(CHILD_WRAPPER).unwrap(),
                    timeout_secs: if case == "timeout" { 1 } else { 5 },
                    without_outputs: false,
                    without_result_dir: Vec::new(),
                    cargo_json: false,
                    abandon_lost_results: false,
                    daemon_managed: None,
                    daemon_local_only: false,
                    daemon_pre_admission: false,
                },
                &ctx,
            )
            .await;
            if let Err(error) = result {
                std::fs::write(
                    directory.join("error.json"),
                    serde_json::to_vec(&crate::top_level_api_error(&error)).unwrap(),
                )
                .unwrap();
            }
            return;
        }

        for case in ["cancelled", "completed", "failed", "foreign", "timeout"] {
            let directory = tempfile::Builder::new()
                .prefix("rch-recover-prep-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let state = directory.path().join("state");
            let journals = state.join("job-leases");
            let config = directory.path().join("config");
            std::fs::create_dir_all(&journals).unwrap();
            std::fs::create_dir_all(&config).unwrap();
            let mut wrapper = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let birth = observe_process(wrapper.id());
            let mut lease = admitted_lease();
            lease.wrapper_pid = wrapper.id();
            wrapper.kill().unwrap();
            wrapper.wait().unwrap();
            let ProcessObservation::Present(birth) = birth else {
                panic!("native wrapper birth could not be observed");
            };
            lease.process_birth = Some(birth);
            let lease_path = journals.join(format!("{}.json", lease.identity.local_wrapper_id));
            let original = serde_json::to_vec_pretty(&lease).unwrap();
            write_private_job_evidence(&lease_path, &original);

            let sockets = rch_common::testing::short_socket_dir();
            let socket = sockets.path().join("daemon.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let active = preparation_status(&lease);
            let terminal = completion(&lease, if case == "completed" { 101 } else { 130 });
            let cancel_reply = match case {
                "completed" => terminal.clone(),
                "failed" => json!({
                    "status": "failed", "build_id": 42, "worker_id": "worker-a",
                    "message": "Cancellation unconfirmed; reservations retained", "slots_released": 0,
                }),
                "foreign" => json!({
                    "status": "cancelled", "build_id": 42, "worker_id": "other-worker",
                }),
                _ => json!({
                    "status": "cancelled", "build_id": 42, "worker_id": "worker-a",
                    "slots_released": 1,
                }),
            };
            let expected_query = format!(
                "GET /builds/42?local_wrapper_id={}\n",
                lease.identity.local_wrapper_id
            );
            let expected_cancel = format!(
                "POST /builds/42/cancel?local_wrapper_id={}\n",
                lease.identity.local_wrapper_id
            );
            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
            let observed_path = lease_path.clone();
            let observed_bytes = original.clone();
            let server = tokio::spawn(async move {
                let mut queries = 0;
                let mut cancellations = 0;
                loop {
                    let (mut stream, _) = tokio::select! {
                        biased;
                        _ = &mut stop_rx => break,
                        connection = listener.accept() => connection.unwrap(),
                    };
                    let mut request = String::new();
                    stream.read_to_string(&mut request).await.unwrap();
                    assert_eq!(
                        std::fs::read(&observed_path).unwrap(),
                        observed_bytes,
                        "the journal changed before a terminal receipt"
                    );
                    let response = if request == expected_query {
                        queries += 1;
                        if case == "cancelled" && queries >= 3 {
                            &terminal
                        } else {
                            &active
                        }
                    } else {
                        assert_eq!(request, expected_cancel, "unexpected daemon operation");
                        cancellations += 1;
                        assert_eq!(
                            cancellations, 1,
                            "an acknowledged cancellation was repeated"
                        );
                        &cancel_reply
                    };
                    stream
                        .write_all(format!("HTTP/1.1 200 OK\r\n\r\n{response}\n").as_bytes())
                        .await
                        .unwrap();
                }
                (queries, cancellations)
            });
            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", "commands::jobs::tests::recover_abandoned_preparation_uses_daemon_receipt_before_journal_settlement", "--nocapture"])
                .env_clear()
                .env(CHILD_DIRECTORY, directory.path())
                .env(CHILD_WRAPPER, &lease.identity.local_wrapper_id)
                .env(CHILD_CASE, case)
                .env("RCH_STATE_HOME", &state)
                .env("RCH_CONFIG_DIR", &config)
                .env("RCH_SOCKET_PATH", &socket)
                .current_dir(directory.path())
                .kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(10), child.output())
                .await
                .expect("recovery fixture exceeded its operation budget")
                .unwrap();
            stop_tx.send(()).unwrap();
            let (queries, cancellations) = server.await.unwrap();
            assert!(output.status.success(), "{case}: {output:?}");
            assert_eq!(cancellations, 1, "{case}");
            assert!(queries >= 1);
            assert!(!lease_path.with_extension("cancel").exists());
            if matches!(case, "cancelled" | "completed") {
                assert!(!directory.path().join("error.json").exists());
                let report: Value = serde_json::from_slice(
                    &std::fs::read(directory.path().join("report.json")).unwrap(),
                )
                .unwrap();
                let code = if case == "completed" { 101 } else { 130 };
                assert_eq!(report["success"], true);
                let report = &report["data"];
                assert_eq!(report["status"], "completed");
                assert_eq!(report["exit_code"], code);
                assert_eq!(report["terminal_acknowledged"], true);
                let settled: DurableJobLease =
                    serde_json::from_slice(&std::fs::read(&lease_path).unwrap()).unwrap();
                assert_eq!(settled.identity, lease.identity);
                assert_eq!(settled.exit_code, Some(code));
                assert!(settled.terminal_acknowledged);
                assert_eq!(queries, if case == "completed" { 1 } else { 3 });
            } else {
                let error: Value = serde_json::from_slice(
                    &std::fs::read(directory.path().join("error.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    error["code"],
                    if case == "timeout" {
                        "RCH-E303"
                    } else {
                        "RCH-E323"
                    }
                );
                assert_eq!(std::fs::read(&lease_path).unwrap(), original);
                assert!(
                    std::fs::read(directory.path().join("report.json"))
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }

    #[test]
    fn cancellation_accepts_same_identity_completion_without_a_stop_receipt() {
        let lease = admitted_lease();
        for code in [0, 1, 101, 102, 130, 137] {
            assert_eq!(
                validate_admitted_cancellation(&lease, &completion(&lease, code)).unwrap(),
                AdmittedCancellation::AlreadyCompleted(code)
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn automatic_terminal_recovery_only_acknowledges_exact_completed_dead_jobs() {
        use crate::ui::context::{ColorChoice, OutputConfig, OutputMode};
        use crate::ui::writer::OutputWriter;
        use rch_common::process_identity::{ProcessObservation, observe_process};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        const CHILD_DIRECTORY: &str = "RCH_TEST_TERMINAL_RECOVERY";
        const CHILD_WRAPPER: &str = "RCH_TEST_TERMINAL_WRAPPER";
        const CHILD_ATTACH: &str = "RCH_TEST_TERMINAL_ATTACH";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let directory = std::path::PathBuf::from(directory);
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    force_mode: Some(OutputMode::Json),
                    color: ColorChoice::Never,
                    ..Default::default()
                },
                OutputWriter::new(
                    std::fs::File::create_new(directory.join("report.json")).unwrap(),
                    false,
                ),
                OutputWriter::stderr(),
            );
            let wrapper_id = std::env::var(CHILD_WRAPPER).unwrap();
            let action = if std::env::var_os(CHILD_ATTACH).is_some() {
                JobsAction::Attach {
                    wrapper_id,
                    timeout_secs: 5,
                }
            } else {
                JobsAction::Recover {
                    wrapper_id,
                    timeout_secs: 5,
                    without_outputs: false,
                    without_result_dir: Vec::new(),
                    cargo_json: false,
                    abandon_lost_results: false,
                    daemon_managed: Some(false),
                    daemon_local_only: true,
                    daemon_pre_admission: false,
                }
            };
            let result = run_unix(action, &ctx).await;
            if let Err(error) = automatic_recovery_result(result) {
                std::fs::write(
                    directory.join("error.json"),
                    serde_json::to_vec(&json!({
                        "pending": automatic_recovery_exit_code(&error),
                        "detail": format!("{error:#}"),
                    }))
                    .unwrap(),
                )
                .unwrap();
            }
            return;
        }

        for case in [
            "sync_up",
            "finalize",
            "exclusions",
            "malformed_exclusions",
            "relocation",
            "malformed_relocation",
            "conflicting_policies",
            "attach_with_exclusions",
            "active",
            "not_found",
            "wrapper",
            "worker",
            "build",
            "exit",
            "live",
            "unknown",
            "busy",
            "new_recipe",
        ] {
            let directory = tempfile::Builder::new()
                .prefix("rch-terminal-recovery-")
                .disable_cleanup(true)
                .tempdir_in("/tmp")
                .unwrap();
            let state = directory.path().join("state");
            let journals = state.join("job-leases");
            let config = directory.path().join("config");
            std::fs::create_dir_all(&journals).unwrap();
            std::fs::create_dir_all(&config).unwrap();
            let mut wrapper = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let ProcessObservation::Present(birth) = observe_process(wrapper.id()) else {
                panic!("native wrapper birth could not be observed");
            };
            let mut lease = admitted_lease();
            lease.wrapper_pid = wrapper.id();
            lease.process_birth = Some(birth);
            lease.phase = if case == "sync_up" {
                "sync_up"
            } else {
                "finalize"
            }
            .into();
            // Keep the unknown-history case older than the fallback threshold:
            // local-only settlement still requires a terminal daemon receipt.
            lease.heartbeat_unix_ms = if case == "not_found" {
                1
            } else {
                crate::hook::unix_ms_now()
            };
            if case != "live" {
                wrapper.kill().unwrap();
                wrapper.wait().unwrap();
            }
            if case == "unknown" {
                lease.wrapper_pid = 0;
                lease.process_birth = None;
            }
            if case == "exit" {
                lease.exit_code = Some(101);
            }
            let lease_path = journals.join(format!("{}.json", lease.identity.local_wrapper_id));
            let original = serde_json::to_vec_pretty(&lease).unwrap();
            write_private_job_evidence(&lease_path, &original);
            let retained = directory.path().join("retained-output");
            std::fs::write(&retained, b"caller output stays intact").unwrap();
            let _held_gate = (case == "busy").then(|| {
                rch_common::job_identity::journal::JobJournalGate::try_acquire(&lease_path)
                    .unwrap()
                    .unwrap()
            });

            let mut reply = completion(&lease, 1);
            match case {
                "active" => reply = preparation_status(&lease),
                "not_found" => reply = json!({"status": "not_found"}),
                "wrapper" => reply["local_wrapper_id"] = json!("another-wrapper"),
                "worker" => reply["record"]["worker_id"] = json!("another-worker"),
                "build" => reply["record"]["id"] = json!(43),
                _ => {}
            }
            let mut updated = lease.clone();
            updated.recovery =
                Some(json!({"source_roots": ["/retained/source"], "retired": false}));
            let updated_bytes = serde_json::to_vec_pretty(&updated).unwrap();
            let socket = directory.path().join("daemon.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let expected_query = format!(
                "GET /builds/42?local_wrapper_id={}\n",
                lease.identity.local_wrapper_id
            );
            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
            let observed_path = lease_path.clone();
            let observed_bytes = original.clone();
            let updated_bytes_for_server = updated_bytes.clone();
            let server = tokio::spawn(async move {
                let mut queries = 0;
                loop {
                    let (mut stream, _) = tokio::select! {
                        biased;
                        _ = &mut stop_rx => break,
                        connection = listener.accept() => connection.unwrap(),
                    };
                    let mut request = String::new();
                    stream.read_to_string(&mut request).await.unwrap();
                    assert_eq!(
                        request, expected_query,
                        "local settlement must only read daemon status"
                    );
                    assert_eq!(std::fs::read(&observed_path).unwrap(), observed_bytes);
                    queries += 1;
                    assert_eq!(queries, 1, "one terminal observation is sufficient");
                    if case == "new_recipe" {
                        std::fs::write(&observed_path, &updated_bytes_for_server).unwrap();
                    }
                    stream
                        .write_all(format!("HTTP/1.1 200 OK\r\n\r\n{reply}\n").as_bytes())
                        .await
                        .unwrap();
                }
                queries
            });
            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", "commands::jobs::tests::automatic_terminal_recovery_only_acknowledges_exact_completed_dead_jobs", "--nocapture"])
                .env_clear()
                .env(CHILD_DIRECTORY, directory.path())
                .env(CHILD_WRAPPER, &lease.identity.local_wrapper_id)
                .env("RCH_STATE_HOME", &state)
                .env("RCH_CONFIG_DIR", &config)
                .env("RCH_SOCKET_PATH", &socket)
                // A local completion must not need any worker-side tools.
                .env("PATH", directory.path())
                .current_dir(directory.path())
                .kill_on_drop(true);
            // These requests belong to artifact recovery. Receipt-only
            // settlement must neither parse them nor try to load a recipe.
            if matches!(
                case,
                "exclusions" | "attach_with_exclusions" | "conflicting_policies"
            ) {
                child.env(
                    "RCH_RECOVERY_ARTIFACT_EXCLUSIONS",
                    json!({
                        "wrapper_id": lease.identity.local_wrapper_id,
                        "directories": ["build/synthetic"],
                    })
                    .to_string(),
                );
            }
            if case == "malformed_exclusions" {
                child.env("RCH_RECOVERY_ARTIFACT_EXCLUSIONS", "{");
            }
            if matches!(case, "relocation" | "conflicting_policies") {
                child.env(
                    "RCH_RECOVERY_RELOCATE_STAGING",
                    &lease.identity.local_wrapper_id,
                );
            }
            if case == "malformed_relocation" {
                child.env("RCH_RECOVERY_RELOCATE_STAGING", "not/a/wrapper");
            }
            if case == "attach_with_exclusions" {
                child.env(CHILD_ATTACH, "1");
            }
            let output = tokio::time::timeout(Duration::from_secs(10), child.output())
                .await
                .expect("terminal recovery exceeded its bounded operation")
                .unwrap();
            stop_tx.send(()).unwrap();
            let queries = server.await.unwrap();
            // Reap the live case's wrapper here; the others were reaped above, and a
            // second kill/wait on a reaped child is a no-op (clippy::zombie_processes).
            let _ = wrapper.kill();
            wrapper.wait().unwrap();
            assert!(output.status.success(), "{case}: {output:?}");
            assert_eq!(
                queries,
                usize::from(!matches!(case, "live" | "unknown")),
                "{case}"
            );
            assert_eq!(
                std::fs::read(&retained).unwrap(),
                b"caller output stays intact"
            );
            assert!(!lease_path.with_extension("cancel").exists());
            assert!(!lease_path.with_extension("recover").exists());
            if matches!(
                case,
                "sync_up"
                    | "finalize"
                    | "exclusions"
                    | "malformed_exclusions"
                    | "relocation"
                    | "malformed_relocation"
                    | "conflicting_policies"
                    | "attach_with_exclusions"
            ) {
                assert!(!directory.path().join("error.json").exists());
                let report: Value = serde_json::from_slice(
                    &std::fs::read(directory.path().join("report.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(report["success"], true);
                let report = &report["data"];
                assert_eq!(report["status"], "completed");
                assert_eq!(report["exit_code"], 1);
                assert_eq!(report["terminal_acknowledged"], true);
                let settled: DurableJobLease =
                    serde_json::from_slice(&std::fs::read(&lease_path).unwrap()).unwrap();
                assert_eq!(settled.identity, lease.identity);
                assert_eq!(settled.wrapper_pid, lease.wrapper_pid);
                assert_eq!(settled.process_birth, lease.process_birth);
                assert!(settled.recovery.is_none());
                assert_eq!(settled.exit_code, Some(1));
                assert!(settled.terminal_acknowledged);
            } else {
                let error: Value = serde_json::from_slice(
                    &std::fs::read(directory.path().join("error.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    error["pending"],
                    match case {
                        "active" | "not_found" =>
                            json!(rch_common::job_recovery::AUTOMATIC_RECOVERY_PENDING_EXIT_CODE),
                        "busy" =>
                            json!(rch_common::job_recovery::AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE),
                        _ => Value::Null,
                    },
                    "{case}: {error}",
                );
                assert_eq!(
                    std::fs::read(&lease_path).unwrap(),
                    if case == "new_recipe" {
                        updated_bytes
                    } else {
                        original
                    }
                );
                assert!(
                    std::fs::read(directory.path().join("report.json"))
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }

    #[test]
    fn unconfirmed_cancellation_retains_custody_and_same_job_recovery_guidance() {
        let mut lease = admitted_lease();
        lease.recovery = Some(json!({"retired": false, "sources_released": false}));
        let before = lease.clone();
        let reply = json!({
            "status": "failed", "build_id": 42, "worker_id": "worker-a",
            "message": "Cancellation unconfirmed; active build and reservations retained for retry",
            "slots_released": 0,
        });
        let error = validate_admitted_cancellation(&lease, &reply).unwrap_err();
        let api = crate::top_level_api_error(&error);
        assert_eq!(api.code, "RCH-E323");
        assert_eq!(api.message, "Cancellation outcome is unconfirmed");
        let details = api.details.as_deref().unwrap();
        assert!(details.contains("cancellation was not acknowledged"));
        assert!(details.contains("reservations retained for retry"));
        assert!(details.contains("worker-a"));
        let guidance = api.remediation.join("\n");
        assert!(guidance.contains(&format!(
            "rch jobs recover {}",
            lease.identity.local_wrapper_id
        )));
        assert!(guidance.contains("without replay"));
        assert!(guidance.contains("terminal acknowledgement"));
        let plaintext = error.to_string();
        assert!(plaintext.contains(&format!(
            "rch jobs recover {}",
            lease.identity.local_wrapper_id
        )));
        assert!(plaintext.contains("without replay"));
        assert!(!guidance.to_ascii_lowercase().contains("restart"));
        assert!(!guidance.to_ascii_lowercase().contains("clear"));
        assert!(!guidance.to_ascii_lowercase().contains("force"));
        assert_eq!(lease, before);
    }

    #[test]
    fn cancellation_responses_require_successful_http_and_valid_json() {
        for lease in [queued_lease(), admitted_lease()] {
            let before = lease.clone();
            let expected = if lease.identity.remote_build_id.is_some() {
                json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a"})
            } else {
                json!({
                    "status": "cancelled_before_start",
                    "local_wrapper_id": lease.identity.local_wrapper_id,
                    "exit_code": 130, "build_id": null,
                })
            };
            let body = expected.to_string();
            for header in ["HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.0 200 OK\n\n"] {
                assert_eq!(
                    parse_cancellation_response(&lease, &format!("{header}{body}")).unwrap(),
                    expected
                );
            }
            for response in [
                format!("HTTP/1.1 500 Internal Server Error\r\n\r\n{body}"),
                format!("HTTP/1.1 401 Unauthorized\n\n{body}"),
                format!("HTTP/9.9 200 OK\r\n\r\n{body}"),
                body.clone(),
                "HTTP/1.1 200 OK\r\n\r\n{invalid-json".to_string(),
                "HTTP/1.1 200 OK".to_string(),
                "HTTP/1.1 500 Failure\r\n\r\n\u{1b}[31m".to_string(),
            ] {
                let error = parse_cancellation_response(&lease, &response).unwrap_err();
                let api = crate::top_level_api_error(&error);
                assert_eq!(api.code, "RCH-E323");
                assert!(
                    api.details
                        .as_deref()
                        .unwrap()
                        .contains(&format!("{response:?}"))
                );
                assert!(error.to_string().contains(&format!(
                    "rch jobs recover {}",
                    lease.identity.local_wrapper_id
                )));
                assert!(!error.to_string().contains('\u{1b}'));
                assert_eq!(lease, before);
            }
        }
    }

    #[test]
    fn unconfirmed_cancellation_guidance_uses_own_identity_and_keeps_valid_twins() {
        let lease = admitted_lease();
        let valid = json!({
            "status": "cancelled", "build_id": 42, "worker_id": "worker-a",
            "local_wrapper_id": lease.identity.local_wrapper_id,
        });
        assert_eq!(
            validate_admitted_cancellation(&lease, &valid).unwrap(),
            AdmittedCancellation::StopWrapper
        );
        for (field, value) in [
            ("build_id", json!(43)),
            ("worker_id", json!("foreign-worker")),
            ("local_wrapper_id", json!("foreign-wrapper")),
        ] {
            let mut reply = valid.clone();
            reply[field] = value;
            let error = validate_admitted_cancellation(&lease, &reply).unwrap_err();
            let api = crate::top_level_api_error(&error);
            assert_eq!(api.code, "RCH-E323");
            let guidance = api.remediation.join("\n");
            assert!(guidance.contains(&format!(
                "rch jobs recover {}",
                lease.identity.local_wrapper_id
            )));
            assert!(!guidance.contains("foreign-"));
        }
        assert_eq!(
            validate_admitted_cancellation(&lease, &completion(&lease, 0)).unwrap(),
            AdmittedCancellation::AlreadyCompleted(0)
        );
    }

    #[test]
    fn cancellation_completion_does_not_claim_artifacts_or_retire_the_journal() {
        let mut lease = admitted_lease();
        lease.recovery = Some(json!({"retired": false}));
        let before = lease.clone();
        let report = completed_cancellation_report(&lease, 0);
        assert_eq!(report["exit_code"], 0);
        assert_eq!(report["terminal_acknowledged"], false);
        assert_eq!(report["has_recovery_journal"], true);
        assert_eq!(report["wrapper_stop_requested"], false);
        assert_eq!(lease, before);
        let wrapper = lease.identity.local_wrapper_id.clone();
        let next = report["next_step"].as_str().unwrap();
        for command in [
            format!("`rch jobs recover {wrapper}`"),
            format!("`rch jobs recover --without-outputs {wrapper}`"),
        ] {
            assert!(next.contains(&command), "{next}");
        }
        for decided in [
            json!({"outputs_given_up": true}),
            json!({"outputs_given_up": true, "returned": 102}),
            json!({"returned": 0}),
        ] {
            lease.recovery = Some(decided);
            let report = completed_cancellation_report(&lease, 0);
            let next = report["next_step"].as_str().unwrap();
            let settles = format!("`rch jobs recover {wrapper}` settles it and copies nothing");
            assert!(next.contains(&settles), "{next}");
            assert!(!next.contains("--without-outputs"), "{next}");
        }
        // Its outputs are back, but the JSON reply still needs a copy of them.
        lease.recovery = Some(json!({"returned": 0, "caller_json_policy": {}}));
        let report = completed_cancellation_report(&lease, 0);
        let next = report["next_step"].as_str().unwrap();
        assert!(next.contains("--without-outputs"), "{next}");
        lease.recovery = Some(json!({"retired": true}));
        let report = completed_cancellation_report(&lease, 0);
        assert_eq!(report["next_step"], Value::Null);
    }

    #[test]
    fn a_job_is_ended_without_outputs_only_when_the_caller_says_so() {
        use clap::Parser;

        let parse = |flags: &[&str]| {
            crate::Cli::try_parse_from(
                ["rch", "jobs", "recover"]
                    .iter()
                    .chain(flags)
                    .chain(&["wrapper"]),
            )
        };
        for flags in [
            &["--without-result-dir", "reports"][..],
            &["--without-outputs", "--cargo-json"],
            &["--without-outputs", "--daemon-managed", "false"],
            &["--without-outputs", "--abandon-lost-results"],
        ] {
            assert!(parse(flags).is_err(), "accepted {flags:?}");
        }
        for (flags, given_up, dirs) in [
            (&[][..], false, &[][..]),
            (&["--without-outputs"], true, &[]),
            (
                &[
                    "--without-outputs",
                    "--without-result-dir",
                    "a",
                    "--without-result-dir",
                    "b c",
                ],
                true,
                &["a", "b c"],
            ),
        ] {
            let Some(crate::Commands::Jobs {
                action:
                    Some(JobsAction::Recover {
                        wrapper_id,
                        without_outputs,
                        without_result_dir,
                        ..
                    }),
                all: false,
            }) = parse(flags).unwrap().command
            else {
                panic!("not a recovery: {flags:?}");
            };
            assert_eq!(wrapper_id, "wrapper");
            assert_eq!(without_outputs, given_up);
            let dirs = dirs
                .iter()
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>();
            assert_eq!(without_result_dir, dirs);
        }
    }

    /// bd-d4out: the refusal of a source folder named nobody, so the caller
    /// could not tell which job to end, or how.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_refused_source_folder_names_its_holder_and_how_to_end_it() {
        let live = rch_common::process_identity::current_process_identity().unwrap();
        let mut gone = live.clone();
        gone.boot_id = "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f".into();
        let job = |heartbeat: u64, client_lives: bool, recipe: Value| {
            let mut lease = admitted_lease();
            lease.wrapper_pid = std::process::id();
            lease.process_birth = Some(if client_lives { &live } else { &gone }.clone());
            lease.heartbeat_unix_ms = heartbeat;
            let mut full = json!({
                "pair": ["/pool/x", "holder"],
                "pair_released": false,
                "execution_started": true,
                "exit_code": null,
            });
            let changes = recipe.as_object().unwrap().clone();
            full.as_object_mut().unwrap().extend(changes);
            lease.recovery = Some(full);
            lease
        };
        let holder = |leases: &[DurableJobLease]| {
            let directory = tempfile::tempdir().unwrap();
            for (index, lease) in leases.iter().enumerate() {
                std::fs::write(
                    directory.path().join(format!("{index}.json")),
                    serde_json::to_vec(lease).unwrap(),
                )
                .unwrap();
            }
            source_folder_holder(directory.path(), "worker-a", "/pool/x", "asking")
        };
        let ended = json!({"exit_code": 0});

        for (lives, recipe, says) in [
            (false, ended.clone(), "`rch jobs recover --without-outputs"),
            (false, json!({}), "settles it once its command has ended"),
            (true, json!({}), "is not finished; see `rch jobs show"),
            // It copies its outputs right now.
            (true, ended.clone(), "is not finished; see `rch jobs show"),
            (
                false,
                json!({"exit_code": 0, "outputs_given_up": true}),
                "settles it and copies nothing",
            ),
            // Nobody knows whether it got the folder before its client died.
            (
                false,
                json!({"execution_started": false}),
                "asked for the folder, and its client is gone",
            ),
        ] {
            let lease = job(7, lives, recipe);
            let text = holder(std::slice::from_ref(&lease)).unwrap();
            assert!(text.contains(says), "{text}");
            assert!(text.contains(&lease.identity.local_wrapper_id), "{text}");
        }

        let mut settled = job(7, false, ended.clone());
        settled.acknowledge_terminal(2);
        let mut elsewhere = job(7, false, ended.clone());
        elsewhere.worker_id = Some("worker-b".into());
        let without_recipe = admitted_lease();
        let others = [
            settled,
            elsewhere,
            without_recipe,
            job(7, false, json!({"pair": ["/pool/y", "holder"]})),
            job(7, false, json!({"pair": null})),
            job(7, false, json!({"pair_released": true})),
            job(7, true, json!({"pair": ["/pool/x", "asking"]})),
            // It waits for the folder itself.
            job(9, true, json!({"execution_started": false})),
        ];
        for lease in &others {
            assert_eq!(holder(std::slice::from_ref(lease)), None, "{lease:?}");
        }
        // A build that waited for the folder and lost its client asked for it
        // later than the job that has it.
        let newest = job(8, false, ended.clone());
        let mut all = others.to_vec();
        all.extend([
            job(6, false, ended),
            newest.clone(),
            job(10, false, json!({"execution_started": false})),
        ]);
        let text = holder(&all).unwrap();
        assert!(text.contains(&newest.identity.local_wrapper_id), "{text}");
        assert!(text.contains("holds the folder"), "{text}");
    }

    /// A running client keeps its journal busy, just as the daemon's own retry
    /// does. Only the retry is worth waiting for: a client that ends meanwhile
    /// may have failed to deliver outputs that its owner still wants.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn outputs_are_not_given_up_while_the_client_runs() {
        const CHILD: &str = "RCH_TEST_LIVE_CLIENT_ROOT";
        const TEST: &str = "commands::jobs::tests::outputs_are_not_given_up_while_the_client_runs";
        if std::env::var_os(CHILD).is_none() {
            let root = tempfile::tempdir().unwrap();
            let output = tokio::time::timeout(
                Duration::from_secs(60),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env(CHILD, root.path())
                    .env("RCH_STATE_HOME", root.path().join("state"))
                    .env("RCH_CONFIG_DIR", root.path().join("config"))
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("the refusal waited for the client")
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        let journals = default_job_lease_directory();
        assert!(journals.starts_with(std::env::var_os(CHILD).unwrap()));
        let ctx = OutputContext::new(crate::ui::context::OutputConfig::default());
        // This process is the client: its writer holds the journal.
        let client =
            crate::hook::DurableLeaseWriter::create_in(&journals, "cargo build", true, false)
                .unwrap();
        client
            .admit(42, &rch_common::WorkerId::new("worker-a"))
            .unwrap();
        client
            .set_recovery(json!({"execution_started": true}))
            .unwrap();
        let wrapper = client.snapshot().identity.local_wrapper_id;
        let path = journals.join(format!("{wrapper}.json"));
        let journal = std::fs::read(&path).unwrap();
        let error = recover_without_outputs(&ctx, &wrapper, Duration::from_secs(600), &[])
            .await
            .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("is still running"), "{error}");
        assert!(
            error.contains(&format!("rch jobs attach {wrapper}")),
            "{error}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), journal);

        // The client is gone, and something else holds the journal for now.
        let mut lease = client.snapshot();
        lease.process_birth.as_mut().unwrap().boot_id =
            "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f".into();
        lease.boot_id = lease
            .process_birth
            .as_ref()
            .map(|birth| birth.boot_id.clone());
        std::fs::write(&path, serde_json::to_vec(&lease).unwrap()).unwrap();
        let started = Instant::now();
        let error = recover_without_outputs(&ctx, &wrapper, Duration::from_secs(3), &[])
            .await
            .unwrap_err();
        assert!(error.is::<crate::hook::JobJournalBusy>(), "{error:#}");
        assert!(started.elapsed() >= Duration::from_secs(1), "it gave up");
        drop(client);
    }

    #[test]
    fn cancellation_completion_rejects_missing_or_foreign_identity_components() {
        let lease = admitted_lease();
        for pointer in ["/local_wrapper_id", "/record/id", "/record/worker_id"] {
            let mut reply = completion(&lease, 0);
            *reply.pointer_mut(pointer).unwrap() = Value::Null;
            assert!(validate_admitted_cancellation(&lease, &reply).is_err());
        }
        for (pointer, wrong) in [
            ("/local_wrapper_id", json!("different-wrapper")),
            ("/record/id", json!(43)),
            ("/record/worker_id", json!("worker-b")),
        ] {
            let mut reply = completion(&lease, 0);
            *reply.pointer_mut(pointer).unwrap() = wrong;
            assert!(validate_admitted_cancellation(&lease, &reply).is_err());
        }
    }

    #[test]
    fn completion_requires_a_representable_exit_code() {
        let lease = admitted_lease();
        for code in [Value::Null, json!("0"), json!(i64::MAX), json!(0.5)] {
            let mut reply = completion(&lease, 0);
            reply["record"]["exit_code"] = code;
            assert!(validate_completion(&lease, &reply).is_err());
        }
    }

    #[test]
    fn stopped_wrapper_requires_exact_admitted_build_and_worker_receipt() {
        let lease = admitted_lease();
        let valid = json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a"});
        assert_eq!(
            validate_admitted_cancellation(&lease, &valid).unwrap(),
            AdmittedCancellation::StopWrapper
        );
        for reply in [
            json!({"status": "cancelled"}),
            json!({"status": "cancelled", "build_id": 43, "worker_id": "worker-a"}),
            json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-b"}),
            json!({"status": "cancelled", "build_id": 42}),
            json!({"status": "not_found", "build_id": 42, "worker_id": "worker-a"}),
            json!({"status": "error", "build_id": 42, "worker_id": "worker-a"}),
            json!({"status": "cancelled_before_start", "local_wrapper_id": lease.identity.local_wrapper_id, "exit_code": 130}),
            json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a", "local_wrapper_id": "different-wrapper"}),
        ] {
            assert!(validate_admitted_cancellation(&lease, &reply).is_err());
        }
    }

    #[test]
    fn cancellation_cannot_invent_an_admitted_identity() {
        let lease = queued_lease();
        let reply = json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a"});
        assert!(validate_admitted_cancellation(&lease, &reply).is_err());
        let mut lease = admitted_lease();
        lease.worker_id = None;
        assert!(validate_admitted_cancellation(&lease, &reply).is_err());
    }

    #[test]
    fn unknown_owner_cannot_be_attached_as_a_live_queued_wrapper() {
        let mut lease = queued_lease();
        lease.wrapper_pid = std::process::id();
        assert_eq!(owner_presence(&lease), OwnerPresence::Unknown);
        assert!(waiting_for_admission(&lease, process_matches(&lease)).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_mac_lease_reload_can_attach_to_its_original_queued_wrapper() {
        let mut lease = queued_lease();
        lease.wrapper_pid = std::process::id();
        lease.process_birth = Some(
            rch_common::process_identity::current_process_identity().expect("native Darwin birth"),
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lease.json");
        std::fs::write(&path, serde_json::to_vec(&lease).unwrap()).unwrap();
        let restored: DurableJobLease =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(process_matches(&restored));
        assert!(waiting_for_admission(&restored, process_matches(&restored)).unwrap());
    }

    #[test]
    fn reconciliation_reloads_and_preserves_newer_owner_evidence() {
        let observed = admitted_lease();
        assert!(same_unfinished_owner_without_recovery(&observed, &observed));
        let mut latest = observed.clone();
        latest.recovery = Some(json!({"retired": false}));
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        latest = observed.clone();
        latest.acknowledge_terminal(2);
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        latest = observed.clone();
        latest.identity.admit(43);
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        latest = observed.clone();
        latest.wrapper_pid += 1;
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        latest = observed.clone();
        latest.process_birth = rch_common::process_identity::ProcessIdentity::from_record(
            "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f:darwin:1791280000:123456",
        );
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        latest = observed.clone();
        latest.daemon_socket_path = Some("/other/daemon.sock".into());
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
        let mut owned = observed.clone();
        owned.daemon_socket_path = Some("/original/daemon.sock".into());
        assert!(!same_unfinished_owner_without_recovery(&owned, &latest));
        latest.daemon_socket_path = None;
        assert!(!same_unfinished_owner_without_recovery(&owned, &latest));
        latest = observed.clone();
        latest.schema_version += 1;
        assert!(!same_unfinished_owner_without_recovery(&observed, &latest));
    }

    #[cfg(unix)]
    #[test]
    fn recipeless_dead_lease_not_found_waits_24h_then_acknowledges_terminal() {
        let directory = tempfile::tempdir().unwrap();
        let writer = crate::hook::DurableLeaseWriter::create_in(
            directory.path(),
            "cargo build",
            true,
            false,
        )
        .unwrap();
        writer
            .admit(42, &rch_common::WorkerId::new("worker-a"))
            .unwrap();
        let observed = writer.snapshot();
        let heartbeat = observed.heartbeat_unix_ms;
        let twenty_four_hours_ms = 24 * 60 * 60 * 1000;

        let premature = settle_absent_not_found_without_recovery(
            &observed,
            &writer,
            heartbeat + twenty_four_hours_ms - 1,
        )
        .unwrap_err();
        assert!(format!("{premature:#}").contains("waits until the lease is 24h old"));
        assert!(!writer.snapshot().terminal_acknowledged);
        assert_eq!(writer.snapshot().exit_code, None);

        let code = settle_absent_not_found_without_recovery(
            &observed,
            &writer,
            heartbeat + twenty_four_hours_ms,
        )
        .unwrap();
        assert_eq!(code, Some(102));
        let settled = writer.snapshot();
        assert!(settled.terminal_acknowledged);
        assert_eq!(settled.exit_code, Some(102));
        assert_eq!(
            settled.state,
            rch_common::job_identity::JobLifecycleState::Finished
        );
    }

    #[cfg(unix)]
    #[test]
    fn recipeless_dead_lease_not_found_preserves_existing_observed_exit() {
        let directory = tempfile::tempdir().unwrap();
        let writer =
            crate::hook::DurableLeaseWriter::create_in(directory.path(), "cargo test", true, false)
                .unwrap();
        writer
            .admit(42, &rch_common::WorkerId::new("worker-a"))
            .unwrap();
        writer.record_exit(101).unwrap();
        let observed = writer.snapshot();
        let heartbeat = observed.heartbeat_unix_ms;
        let twenty_four_hours_ms = 24 * 60 * 60 * 1000;

        let code = settle_absent_not_found_without_recovery(
            &observed,
            &writer,
            heartbeat + twenty_four_hours_ms,
        )
        .unwrap();
        assert_eq!(code, Some(101));
        let settled = writer.snapshot();
        assert!(settled.terminal_acknowledged);
        assert_eq!(settled.exit_code, Some(101));
    }

    #[cfg(unix)]
    #[test]
    fn pre_admission_dead_lease_waits_24h_then_settles_failed_before_admission() {
        for phase in [
            "queued",
            "selection_pending",
            "selection_unconfirmed",
            "restart_admission_wait",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let writer = crate::hook::DurableLeaseWriter::create_in(
                directory.path(),
                "cargo test",
                true,
                false,
            )
            .unwrap();
            writer.heartbeat(phase).unwrap();
            let observed = writer.snapshot();
            let heartbeat = observed.heartbeat_unix_ms;
            let twenty_four_hours_ms = 24 * 60 * 60 * 1000;

            let premature = settle_absent_pre_admission(
                &observed,
                &writer,
                heartbeat + twenty_four_hours_ms - 1,
            )
            .unwrap_err();
            assert!(
                format!("{premature:#}").contains("waits until the lease is 24h old"),
                "{phase}: {premature:#}"
            );
            assert!(!writer.snapshot().terminal_acknowledged);
            assert_eq!(
                writer.snapshot().state,
                rch_common::job_identity::JobLifecycleState::Queued
            );

            let settled_ok =
                settle_absent_pre_admission(&observed, &writer, heartbeat + twenty_four_hours_ms)
                    .unwrap();
            assert!(settled_ok, "{phase}");
            let settled = writer.snapshot();
            assert!(settled.terminal_acknowledged);
            assert_eq!(settled.exit_code, None);
            assert_eq!(settled.phase, "failed_before_admission");
            assert_eq!(
                settled.state,
                rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn automatic_pre_admission_reloads_and_retains_rewritten_journals() {
        use rch_common::process_identity::{ProcessObservation, observe_process};

        const CHILD_DIRECTORY: &str = "RCH_TEST_PRE_ADMISSION_RELOAD";
        const CHILD_WRAPPER: &str = "RCH_TEST_PRE_ADMISSION_WRAPPER";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let directory = std::path::PathBuf::from(directory);
            let wrapper = std::env::var(CHILD_WRAPPER).unwrap();
            let writer = crate::hook::DurableLeaseWriter::load(&wrapper).unwrap();
            let path = default_job_lease_directory().join(format!("{wrapper}.json"));
            let replacement = std::fs::read(directory.join("replacement.json")).unwrap();
            // An intervening writer publishes newer evidence after the CLI's
            // observation and before its gate acquisition. A typed reload may
            // still look eligible, or may hide an unknown future custody key.
            std::fs::write(&path, &replacement).unwrap();
            let result =
                settle_pre_admission_locally(&writer, Instant::now() + Duration::from_secs(5))
                    .await;
            assert!(result.is_err(), "rewritten evidence was acknowledged");
            assert_eq!(std::fs::read(&path).unwrap(), replacement);
            assert!(!path.with_extension("cancel").exists());
            assert!(!path.with_extension("recover").exists());
            return;
        }

        for change in [
            "phase",
            "heartbeat",
            "partial_build",
            "partial_worker",
            "recovery",
            "exit",
            "terminal",
            "unknown_field",
        ] {
            let directory = tempfile::Builder::new()
                .prefix("rch-pre-admission-reload-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let state = directory.path().join("state");
            let journals = state.join("job-leases");
            std::fs::create_dir_all(&journals).unwrap();
            let mut wrapper = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let birth = observe_process(wrapper.id());
            let pid = wrapper.id();
            wrapper.kill().unwrap();
            wrapper.wait().unwrap();
            let ProcessObservation::Present(birth) = birth else {
                panic!("native wrapper birth could not be observed");
            };
            let mut lease = queued_lease();
            lease.wrapper_pid = pid;
            lease.process_birth = Some(birth);
            lease.heartbeat_unix_ms = crate::hook::unix_ms_now()
                - rch_common::job_identity::PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS
                - 1_000;
            assert_eq!(owner_presence(&lease), OwnerPresence::Absent);
            assert!(
                rch_common::job_identity::pre_admission_settlement_candidate(
                    &lease,
                    crate::hook::unix_ms_now()
                )
            );
            let lease_path = journals.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_job_evidence(&lease_path, &serde_json::to_vec(&lease).unwrap());
            let mut replacement = serde_json::to_value(&lease).unwrap();
            match change {
                "phase" => replacement["phase"] = json!("selection_pending"),
                "heartbeat" => {
                    replacement["heartbeat_unix_ms"] = json!(lease.heartbeat_unix_ms + 1);
                }
                "partial_build" => replacement["identity"]["remote_build_id"] = json!(42),
                "partial_worker" => replacement["worker_id"] = json!("worker-a"),
                "recovery" => {
                    replacement["recovery"] = json!({"source_roots": ["/retained/source"]});
                }
                "exit" => replacement["exit_code"] = json!(0),
                "terminal" => {
                    replacement["state"] = json!("failed_before_admission");
                    replacement["phase"] = json!("failed_before_admission");
                    replacement["terminal_acknowledged"] = json!(true);
                }
                "unknown_field" => replacement["future_custody"] = json!("must remain"),
                _ => unreachable!(),
            }
            let replacement = serde_json::to_vec(&replacement).unwrap();
            std::fs::write(directory.path().join("replacement.json"), &replacement).unwrap();

            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", "commands::jobs::tests::automatic_pre_admission_reloads_and_retains_rewritten_journals", "--nocapture"])
                .env_clear()
                .env(CHILD_DIRECTORY, directory.path())
                .env(CHILD_WRAPPER, &lease.identity.local_wrapper_id)
                .env("RCH_STATE_HOME", &state)
                .env("RCH_SOCKET_PATH", directory.path().join("absent.sock"))
                .env("PATH", directory.path())
                .current_dir(directory.path())
                .kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(10), child.output())
                .await
                .expect("pre-admission reload exceeded its operation budget")
                .unwrap();
            assert!(output.status.success(), "{change}: {output:?}");
            assert_eq!(std::fs::read(&lease_path).unwrap(), replacement, "{change}");
        }
    }
}
