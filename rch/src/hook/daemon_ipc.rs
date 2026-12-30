//! Daemon IPC client: the hook's worker-selection / release / build-record
//! requests over the `rchd` Unix socket, plus the request-timeout and
//! queue-when-busy policy helpers and the URL encoder for query strings.
//!
//! [`query_daemon`] / [`release_worker`] are `pub(crate)` because
//! `commands::status` and the daemon hot path both call them;
//! [`record_build`] is hook-internal. The selection response is parsed via
//! the parent's re-exported `parse_selection_response`; the timeout helpers
//! and `urlencoding_encode` stay `pub(super)` for the test suite.
use super::*;
use rch_common::ReleaseTransferCounts;
use serde::Deserialize;

#[path = "daemon_ipc/ssh_transport.rs"]
pub(super) mod ssh_transport;

const MAX_DAEMON_HEADER_BYTES: usize = 16 * 1024;
const MAX_DAEMON_BODY_BYTES: usize = 64 * 1024;
const MAX_DAEMON_STATUS_BYTES: usize = 1024;

/// Any real selection may own a worker or waiter even if its response is lost.
/// Queueing changes the wait policy, not whether selection creates ownership.
/// Retrying or running locally could duplicate admission or bypass cancellation.
#[derive(Debug, thiserror::Error)]
#[error("worker selection outcome is unconfirmed; do not retry selection or execute locally")]
pub(super) struct SelectionOutcomeUnconfirmed;

fn selection_transport_disconnected(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            )
        })
    })
}

/// The daemon closed the connection before it had read the whole request: the
/// system reports a reset only when data was left unread, and a broken pipe only
/// when it could not be delivered. A daemon that read the request and then went
/// away, or refused it, shows as the end of the stream instead.
fn request_was_never_read(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            )
        })
    })
}

/// The only allowed post-dispatch recovery is an explicitly different endpoint
/// that cannot create a fresh selection. Older daemons reject this exact route.
/// Retry connection establishment while the daemon restarts, but let a daemon
/// read the request only once: losing the resumed reply can mean that admission
/// already succeeded.
///
/// A daemon that is killed can lose its connections before its socket, so a
/// quick client still connects to it. That request is dropped unread and has to
/// go to the next daemon (bd-bekbo).
async fn resume_queued_selection(
    socket_path: &str,
    query: &str,
    deadline: tokio::time::Instant,
    disk_headroom_gib: u32,
    required_tools: bool,
) -> anyhow::Result<SelectionResponse> {
    let time_left = || -> anyhow::Result<Duration> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        anyhow::ensure!(
            !remaining.is_zero(),
            "queued recovery exceeded original selection deadline"
        );
        Ok(remaining)
    };
    let pause = async || {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(Duration::from_millis(100).min(remaining)).await;
    };
    let result = async {
        loop {
            let remaining = time_left()?;
            let stream = match timeout(
                daemon_io_timeout().min(remaining),
                UnixStream::connect(socket_path),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    pause().await;
                    continue;
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => anyhow::bail!("queued recovery connection timed out"),
            };
            let (reader, mut writer) = stream.into_split();
            let route = selection_route(disk_headroom_gib, true, required_tools);
            let request = format!("GET {route}?{query}\n");
            let remaining = time_left()?;
            let answer = timeout(
                remaining,
                exchange_selection_request(
                    reader,
                    &mut writer,
                    request.as_bytes(),
                    daemon_io_timeout().min(remaining),
                    remaining,
                    false,
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("queued recovery exceeded original selection deadline"))?;
            match answer {
                Err(error) if request_was_never_read(&error) => pause().await,
                answer => return answer,
            }
        }
    }
    .await;
    result.map_err(|error| error.context(SelectionOutcomeUnconfirmed))
}

/// Everything after dispatch is ambiguous until a complete response is parsed.
/// Keep this boundary around both writing and reading: a failed flush can follow
/// a fully delivered request. Connect/preflight errors occur before this helper.
async fn exchange_selection_request<R, W>(
    reader: R,
    writer: &mut W,
    request: &[u8],
    write_budget: Duration,
    response_budget: Duration,
    dry_run: bool,
) -> anyhow::Result<SelectionResponse>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let response = async {
        write_daemon_request(writer, request, write_budget).await?;
        let body = read_daemon_body(reader, response_budget, false).await?;
        parse_selection_response(&body)
            .map_err(|error| anyhow::anyhow!("Failed to parse daemon response: {error}"))
    }
    .await;
    response.map_err(|error| {
        if dry_run {
            error
        } else {
            // Reuse the hook's durable uncertain-lease path for queued AND
            // immediate admissions. This marker survives anyhow context.
            error.context(SelectionOutcomeUnconfirmed)
        }
    })
}

#[cfg(test)]
mod selection_safety_tests;

/// Bound the entire write, not each partial write. A listening daemon can
/// accept a connection and then stop reading; the response deadline has not
/// started yet, so an unbounded write would strand the dispatch indefinitely.
async fn write_daemon_request<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    request: &[u8],
    budget: Duration,
) -> anyhow::Result<()> {
    timeout(budget, async {
        writer.write_all(request).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "Daemon request write timed out after {}ms",
            budget.as_millis()
        )
    })??;
    Ok(())
}

/// This is the daemon's one-response-per-connection protocol, not a general
/// HTTP client. Limit bytes *before* reading them: read_line followed by a
/// length check cannot bound a peer that never sends a newline.
pub(super) async fn read_daemon_body<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    budget: Duration,
    allow_bare_json: bool,
) -> anyhow::Result<String> {
    const MAX_RESPONSE_BYTES: usize = MAX_DAEMON_HEADER_BYTES + MAX_DAEMON_BODY_BYTES + 4;
    let mut reader = reader.take((MAX_RESPONSE_BYTES + 1) as u64);
    let mut response = String::new();
    timeout(budget, reader.read_to_string(&mut response))
        .await
        .map_err(|_| {
            anyhow::anyhow!("Daemon response timed out after {}ms", budget.as_millis())
        })??;
    if response.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "daemon disconnected without a response",
        )
        .into());
    }
    anyhow::ensure!(
        response.len() <= MAX_RESPONSE_BYTES,
        "Daemon response exceeded {} byte limit",
        MAX_RESPONSE_BYTES
    );
    let body = if let Some((headers, body)) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))
    {
        anyhow::ensure!(
            headers.len() <= MAX_DAEMON_HEADER_BYTES,
            "Daemon response headers exceeded {} byte limit",
            MAX_DAEMON_HEADER_BYTES
        );
        validate_daemon_status(headers.lines().next().unwrap_or_default())?;
        body
    } else {
        anyhow::ensure!(
            allow_bare_json && !response.starts_with("HTTP/"),
            "Daemon response is missing complete HTTP headers"
        );
        response.as_str()
    };
    anyhow::ensure!(
        body.len() <= MAX_DAEMON_BODY_BYTES,
        "Daemon response body exceeded {}KB limit",
        MAX_DAEMON_BODY_BYTES / 1024
    );
    Ok(body.trim().to_string())
}

fn validate_daemon_status(line: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        line.len() <= MAX_DAEMON_STATUS_BYTES,
        "Daemon response status exceeded {} byte limit",
        MAX_DAEMON_STATUS_BYTES
    );
    let mut status = line.split_whitespace();
    anyhow::ensure!(
        matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) && status.next() == Some("200"),
        "Daemon returned non-success HTTP status: {}",
        line.trim()
    );
    Ok(())
}

/// One best-effort report, without retries. The daemon can accept a row and
/// lose the reply, so a retry could double-count a completed test command.
pub(super) async fn post_telemetry(socket_path: &str, request: &str) -> anyhow::Result<()> {
    let budget = Duration::from_secs(2);
    timeout(budget, async {
        let stream = UnixStream::connect(socket_path).await?;
        exchange_telemetry(stream, request, budget).await
    })
    .await
    .context("daemon telemetry request timed out")?
}

async fn exchange_telemetry<S>(mut stream: S, request: &str, budget: Duration) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    #[derive(Deserialize)]
    struct Acknowledgement {
        status: String,
    }

    write_daemon_request(&mut stream, request.as_bytes(), budget).await?;
    stream.shutdown().await?;
    let body = read_daemon_body(stream, budget, false).await?;
    // Both handlers return HTTP 200 even when the JSON body reports failure.
    let reply: Acknowledgement =
        serde_json::from_str(&body).context("invalid daemon telemetry acknowledgement")?;
    anyhow::ensure!(reply.status == "ok", "daemon rejected telemetry report");
    Ok(())
}

pub(super) async fn read_daemon_ack<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    budget: Duration,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(reader).take((MAX_DAEMON_STATUS_BYTES + 1) as u64);
    let mut line = String::new();
    timeout(budget, reader.read_line(&mut line))
        .await
        .map_err(|_| {
            anyhow::anyhow!("daemon response timed out; release was not acknowledged")
        })??;
    anyhow::ensure!(
        line.len() <= MAX_DAEMON_STATUS_BYTES,
        "Daemon response status exceeded {} byte limit",
        MAX_DAEMON_STATUS_BYTES
    );
    anyhow::ensure!(
        line.ends_with('\n'),
        "daemon closed the connection without a complete acknowledgement"
    );
    validate_daemon_status(&line)
}

#[derive(Deserialize)]
struct RestartAdmissionStatus {
    admission_closed: bool,
}

/// Return whether a daemon restart remediator has closed new-worker admission.
/// This is intentionally a read-only preflight: the hook has already written
/// its durable lease, but must not change restart state itself.
pub(crate) async fn restart_admission_is_closed(socket_path: &str) -> anyhow::Result<bool> {
    if !Path::new(socket_path).exists() {
        return Err(DaemonError::SocketNotFound {
            socket_path: socket_path.to_string(),
        }
        .into());
    }
    let stream = timeout(daemon_io_timeout(), UnixStream::connect(socket_path))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "Daemon connect timed out after {}ms",
                daemon_io_timeout().as_millis()
            )
        })??;
    let (reader, mut writer) = stream.into_split();
    // Daemons 2.1.35 to 2.1.48 ignore the query and scan every job lease first.
    // Older ones refuse it, so a build does not wait for them to reopen.
    write_daemon_request(
        &mut writer,
        b"GET /restart-admission?leases=skip\n",
        daemon_io_timeout(),
    )
    .await?;

    let body = read_daemon_body(reader, daemon_io_timeout(), true).await?;
    let status: RestartAdmissionStatus = serde_json::from_str(&body)
        .map_err(|error| anyhow::anyhow!("Malformed restart-admission response: {error}"))?;
    Ok(status.admission_closed)
}

/// Default bound on how long a build waits for a daemon restart's admission
/// barrier to reopen. Override with `RCH_RESTART_ADMISSION_WAIT_SECS` (0 keeps
/// the old fail-fast behaviour).
pub(crate) const DEFAULT_RESTART_ADMISSION_WAIT: Duration = Duration::from_secs(600);

pub(crate) fn restart_admission_wait_bound() -> Duration {
    std::env::var("RCH_RESTART_ADMISSION_WAIT_SECS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map_or(DEFAULT_RESTART_ADMISSION_WAIT, Duration::from_secs)
}

/// How a wait for restart admission ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RestartAdmissionWait {
    /// Admission is open, or there was no barrier to wait for.
    Open,
    /// A closed barrier was observed and reopening was not verified before the bound expired.
    StillClosed,
}

/// A daemon restart (`rch daemon restart --drain`) closes admission for its
/// drain window. Every build arriving then used to fail outright: on
/// 2026-10-13 the 2.1.19 rollout failed about 30 agent builds on css alone.
/// Wait, bounded, for the barrier to reopen instead. Once a closed barrier has
/// been seen, an unreachable daemon is the restart in progress, so keep
/// waiting for it. If no barrier was ever seen, a probe error keeps the
/// previous meaning: proceed and let selection and recovery handle the daemon.
/// `refused` says that the daemon has just refused this build because of the
/// barrier. That counts as having seen it: the old daemon can remove its socket
/// before the first probe, and the new one needs a moment to create its own.
/// `on_wait` runs before each sleep (the caller heartbeats and reports).
/// After a closed observation, later probes share the remaining wait budget;
/// a stalled socket cannot extend that budget by its independent I/O timeout.
pub(crate) async fn wait_for_restart_admission<F, Fut>(
    mut probe: F,
    refused: bool,
    bound: Duration,
    poll: Duration,
    mut on_wait: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<RestartAdmissionWait>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<bool>>,
{
    let started = tokio::time::Instant::now();
    let mut saw_closed = refused;
    let mut probed = false;
    loop {
        let observation = if std::mem::replace(&mut probed, true) {
            let remaining = bound.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Ok(RestartAdmissionWait::StillClosed);
            }
            match timeout(remaining, probe()).await {
                Ok(observation) => observation,
                Err(_) => return Ok(RestartAdmissionWait::StillClosed),
            }
        } else {
            // Always allow the initial bounded status probe, including when
            // the operator selected zero wait. Without a closed observation,
            // selection retains responsibility for recovering an unavailable daemon.
            probe().await
        };
        match observation {
            Ok(false) => return Ok(RestartAdmissionWait::Open),
            Ok(true) => saw_closed = true,
            Err(_) if !saw_closed => return Ok(RestartAdmissionWait::Open),
            Err(_) => {}
        }
        if started.elapsed() >= bound {
            return Ok(RestartAdmissionWait::StillClosed);
        }
        on_wait()?;
        tokio::time::sleep(poll.min(bound.saturating_sub(started.elapsed()))).await;
    }
}

/// An optional field must not turn a failed client-side Rustup resolution into
/// permission to use the worker's default compiler. Apply the same preflight to
/// actual admission and dry-run diagnostics, before any socket or queue owner
/// exists. Return a selection refusal, not a daemon communication error that
/// could spuriously trigger daemon restart. The caller's placement policy still
/// decides whether a never-dispatched command may execute locally.
fn unresolved_toolchain_refusal(
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    no_toolchain_file: bool,
) -> Option<SelectionResponse> {
    let reason = crate::toolchain::unresolved_toolchain_reason(
        command,
        toolchain,
        required_runtime,
        no_toolchain_file,
    )?;
    Some(SelectionResponse {
        worker: None,
        reason: SelectionReason::SelectionError(reason),
        build_id: None,
        diagnostics: None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SelectionQueryIntent<'a> {
    Admit,
    Retry { original_workers: &'a [WorkerId] },
    Preview,
}

impl SelectionQueryIntent<'_> {
    fn append_worker_selectors(self, query: &mut String, workers: &[WorkerId]) {
        if workers.is_empty() {
            return;
        }
        for worker in workers {
            query.push_str("&worker=");
            append_urlencoded(query, worker.as_str());
        }
        // rchd concatenates both spellings and accepts exactly one selector
        // for a pinned-only drain. Send a caller's single pin exactly once.
        // Keep the existing wire form for automatic steering, even when a
        // retry narrowed the original list to one worker. A drain can begin
        // between reading /status and actually reserving that worker.
        let caller_workers = match self {
            Self::Admit | Self::Preview => workers,
            Self::Retry { original_workers } => original_workers,
        };
        if workers.len() == 1 && workers == caller_workers {
            return;
        }
        query.push_str("&preferred_workers=");
        for (index, worker) in workers.iter().enumerate() {
            if index > 0 {
                query.push_str("%2C");
            }
            append_urlencoded(query, worker.as_str());
        }
    }
}

/// The core count a selection asks the daemon to reserve.
///
/// `job_default` marks a job estimate that is only the configured
/// `build_slots` default ([`super::command_parsing::job_estimate_is_default`]).
/// It is sent as `cores_default=1`, which lets rchd cap the default at an
/// explicitly requested worker's size instead of refusing that worker
/// (bd-8csrs). A plain count, and every non-job request, is never capped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CoreRequest {
    pub(crate) cores: u32,
    pub(crate) job_default: bool,
}

impl From<u32> for CoreRequest {
    fn from(cores: u32) -> Self {
        Self {
            cores,
            job_default: false,
        }
    }
}

/// Whether a selection may queue, and what happens to the build if no worker
/// takes it. A plain bool is the waiting alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkerWait {
    /// Queue while every usable worker is busy.
    pub(crate) wait: bool,
    /// Without a worker the build is refused, not run locally. rchd then also
    /// queues it behind its own project's builds (bd-70vsm). Daemons that do
    /// not know the key ignore it.
    pub(crate) remote_only: bool,
    /// How long this build had been waiting before this request, if a daemon
    /// restart or a worker's refusal sent it back. rchd queues it at that age
    /// instead of behind everything that came later (bd-qk7wt, bd-4irrn). Older
    /// daemons ignore the key.
    pub(crate) waited: Duration,
    /// It does not wait now, but asks again and waits if this worker is busy.
    /// Then rchd may call one busy that only lacks the RAM (bd-4uo9p). Older
    /// daemons ignore the key.
    pub(crate) asks_again: bool,
}

impl From<bool> for WorkerWait {
    fn from(wait: bool) -> Self {
        Self {
            wait,
            remote_only: false,
            waited: Duration::ZERO,
            asks_again: false,
        }
    }
}

/// How a build's source reaches its worker, as far as a selection needs it.
/// A plain bool is the isolation alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourceMode {
    /// Staged in its own namespace instead of the shared mirror.
    pub(crate) isolated: bool,
    /// This build refuses a warm disk budget: its source is written before the
    /// worker's disk supervisor starts (`require_guarded_warm_source_mode`),
    /// or it has already refused one and spent its cold retry.
    pub(crate) cold_budget_only: bool,
    /// The selected commit has no toolchain file, and the caller's Rustup named
    /// no toolchain for it either. Only the refusal's text depends on this.
    pub(crate) no_toolchain_file: bool,
}

impl From<bool> for SourceMode {
    fn from(isolated: bool) -> Self {
        Self {
            isolated,
            cold_budget_only: false,
            no_toolchain_file: false,
        }
    }
}

/// A measured classification time as the `classification_us` a selection
/// reports: microseconds rounded up, so a measurement is never 0. Releases
/// before bd-bjk4l sent `classification_us=0` with every selection without
/// measuring anything, and rchd skips a 0 for that reason.
pub(crate) fn reported_classification_us(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_nanos().div_ceil(1_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Query the daemon for a worker (reserves slots and opens a durable build).
///
/// `classification_duration_us` is the time spent classifying this command,
/// which rchd records as its compilation decision latency; `None` when no
/// classification preceded this request (it is then not sent).
#[allow(clippy::too_many_arguments)] // Command routing query wires many independent fields.
pub(crate) async fn query_daemon(
    socket_path: &str,
    project: &str,
    cores: impl Into<CoreRequest>,
    disk_headroom_gib: u32,
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    command_priority: CommandPriority,
    classification_duration_us: Option<u64>,
    hook_pid: Option<u32>,
    local_wrapper_id: Option<&str>,
    wait_for_worker: impl Into<WorkerWait>,
    preferred_workers: &[WorkerId],
    job_mode: bool,
    required_tools: &[String],
    source_topology: Option<&rch_common::SourceTopology>,
    source_mode: impl Into<SourceMode>,
) -> anyhow::Result<SelectionResponse> {
    query_daemon_with_mode(
        socket_path,
        project,
        cores,
        disk_headroom_gib,
        command,
        toolchain,
        required_runtime,
        command_priority,
        classification_duration_us,
        hook_pid,
        local_wrapper_id,
        wait_for_worker,
        preferred_workers,
        job_mode,
        required_tools,
        SelectionQueryIntent::Admit,
        source_topology,
        source_mode,
    )
    .await
}

/// Ask which worker a build would get without reserving anything (`rch
/// diagnose`). A real selection would open a durable build that a diagnostic
/// cannot honestly release.
#[cfg(test)]
#[allow(clippy::too_many_arguments)] // Mirrors query_daemon's routing fields.
pub(crate) async fn query_daemon_dry_run(
    socket_path: &str,
    project: &str,
    cores: u32,
    disk_headroom_gib: u32,
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    preferred_workers: &[WorkerId],
    source_topology: Option<&rch_common::SourceTopology>,
    isolated_source: bool,
) -> anyhow::Result<SelectionResponse> {
    query_daemon_dry_run_excluding(
        socket_path,
        project,
        cores,
        disk_headroom_gib,
        command,
        toolchain,
        required_runtime,
        preferred_workers,
        source_topology,
        isolated_source,
        &[],
    )
    .await
}

/// Ask which worker a build would get without reserving anything, additionally
/// excluding preview-discovered workers (such as live-checkout refusals in
/// `rch diagnose`, `bd-1tash`).
#[allow(clippy::too_many_arguments)] // Mirrors query_daemon's routing fields.
pub(crate) async fn query_daemon_dry_run_excluding(
    socket_path: &str,
    project: &str,
    cores: u32,
    disk_headroom_gib: u32,
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    preferred_workers: &[WorkerId],
    source_topology: Option<&rch_common::SourceTopology>,
    isolated_source: bool,
    excluded_workers: &[WorkerId],
) -> anyhow::Result<SelectionResponse> {
    query_daemon_with_mode_excluding(
        socket_path,
        project,
        cores,
        disk_headroom_gib,
        command,
        toolchain,
        required_runtime,
        CommandPriority::Normal,
        None,
        None,
        None,
        false.into(),
        preferred_workers,
        false,
        &[],
        SelectionQueryIntent::Preview,
        source_topology,
        isolated_source.into(),
        excluded_workers,
    )
    .await
}

/// Query the versioned, non-owning admission-preview route. Unlike a dry-run
/// flag on a reservation endpoint, this route cannot be silently ignored by an
/// older daemon: an unsupported daemon rejects the route instead of admitting a
/// build. The response is accepted only if the shared protocol validates that
/// it contains no build ownership and that worker/reason fields are consistent.
pub(crate) async fn query_admission_preview(
    socket_path: &str,
    request: &rch_common::admission_preview::PreviewRequest,
) -> anyhow::Result<rch_common::admission_preview::PreviewResponse> {
    request.validate().map_err(anyhow::Error::new)?;
    if !Path::new(socket_path).exists() {
        return Err(DaemonError::SocketNotFound {
            socket_path: socket_path.to_string(),
        }
        .into());
    }
    let stream = timeout(daemon_io_timeout(), UnixStream::connect(socket_path))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "Daemon connect timed out after {}ms",
                daemon_io_timeout().as_millis()
            )
        })??;
    let (reader, mut writer) = stream.into_split();
    let line = request.request_line().map_err(anyhow::Error::new)?;
    write_daemon_request(&mut writer, line.as_bytes(), daemon_io_timeout()).await?;
    let body = read_daemon_body(reader, daemon_io_timeout(), false).await?;
    let response: rch_common::admission_preview::PreviewResponse =
        serde_json::from_str(&body).context("invalid admission-preview response")?;
    response.validate().map_err(anyhow::Error::new)?;
    Ok(response)
}

#[allow(clippy::too_many_arguments)] // Command routing query wires many independent fields.
pub(super) async fn query_daemon_with_mode(
    socket_path: &str,
    project: &str,
    cores: impl Into<CoreRequest>,
    disk_headroom_gib: u32,
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    command_priority: CommandPriority,
    classification_duration_us: Option<u64>,
    hook_pid: Option<u32>,
    local_wrapper_id: Option<&str>,
    wait_for_worker: impl Into<WorkerWait>,
    preferred_workers: &[WorkerId],
    job_mode: bool,
    required_tools: &[String],
    intent: SelectionQueryIntent<'_>,
    source_topology: Option<&rch_common::SourceTopology>,
    source_mode: impl Into<SourceMode>,
) -> anyhow::Result<SelectionResponse> {
    query_daemon_with_mode_excluding(
        socket_path,
        project,
        cores,
        disk_headroom_gib,
        command,
        toolchain,
        required_runtime,
        command_priority,
        classification_duration_us,
        hook_pid,
        local_wrapper_id,
        wait_for_worker.into(),
        preferred_workers,
        job_mode,
        required_tools,
        intent,
        source_topology,
        source_mode.into(),
        &[],
    )
    .await
}

/// Repeat a selection every `pause` while the daemon answers that its wait
/// queue is full and `budget` lasts. Such an answer took no place and reserved
/// nothing, so asking again is safe (bd-6me0a). `ask` gets what is left.
async fn ask_while_queue_is_full(
    budget: Duration,
    pause: Duration,
    mut ask: impl AsyncFnMut(Duration) -> anyhow::Result<SelectionResponse>,
) -> anyhow::Result<SelectionResponse> {
    let started = tokio::time::Instant::now();
    let mut left = budget;
    loop {
        let response = ask(left).await?;
        left = budget.saturating_sub(started.elapsed());
        let Some(limit) = response
            .diagnostics
            .as_ref()
            .and_then(|d| d.full_queue_limit)
        else {
            return Ok(response);
        };
        if limit == 0
            || response.reason != SelectionReason::AllWorkersBusy
            || response.worker.is_some()
            || response.build_id.is_some()
            || left <= pause
        {
            return Ok(response);
        }
        info!(
            "The daemon's wait queue is full ({limit} builds); asking again for {}s",
            left.as_secs()
        );
        tokio::time::sleep(pause).await;
        left = budget.saturating_sub(started.elapsed());
        // A busy or suspended dispatcher can wake well past the timer.
        // Keep the definite refusal instead of risking an unconfirmed RPC.
        if left.is_zero() {
            return Ok(response);
        }
    }
}

/// A build that waits longer for a worker looks hung to its caller (bd-edorx).
const WORKER_WAIT_NOTICE: Duration = Duration::from_secs(30);

/// Finish `selection`, which may wait for up to `budget`. If it is still
/// waiting after [`WORKER_WAIT_NOTICE`], `say` once what holds the build up.
/// Reading that from `blocked_by` never holds up a worker that is found.
async fn say_if_queued<T>(
    selection: impl Future<Output = T>,
    budget: Duration,
    blocked_by: impl Future<Output = Option<String>>,
    say: impl FnOnce(String),
) -> T {
    let mut selection = std::pin::pin!(selection);
    let left = budget.saturating_sub(WORKER_WAIT_NOTICE);
    if left.is_zero() {
        return selection.await;
    }
    if let Ok(answer) = timeout(WORKER_WAIT_NOTICE, selection.as_mut()).await {
        return answer;
    }
    tokio::select! {
        biased;
        answer = selection.as_mut() => return answer,
        causes = blocked_by => say(format!(
            "[RCH] still waiting for a worker, for up to {} more min{}; `rch queue` shows all waiting builds",
            left.as_secs().div_ceil(60),
            causes.map_or_else(String::new, |causes| format!("; blocked by: {causes}")),
        )),
    }
    selection.await
}

/// What the daemon says holds up the queued build of `wrapper_id`.
async fn queued_build_blockers(socket_path: &str, wrapper_id: &str) -> Option<String> {
    let status = crate::status_display::query_daemon_full_status_at_socket(socket_path)
        .await
        .inspect_err(|error| debug!("Could not read what holds the build up: {error:#}"))
        .ok()?;
    let queued = status
        .queued_builds
        .iter()
        .find(|build| build.local_wrapper_id.as_deref() == Some(wrapper_id))?;
    rch_common::SelectionBlocker::describe(&queued.blocked_by)
}

#[allow(clippy::too_many_arguments)] // Command routing query wires many independent fields.
async fn query_daemon_with_mode_excluding(
    socket_path: &str,
    project: &str,
    cores: impl Into<CoreRequest>,
    disk_headroom_gib: u32,
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    command_priority: CommandPriority,
    classification_duration_us: Option<u64>,
    hook_pid: Option<u32>,
    local_wrapper_id: Option<&str>,
    WorkerWait {
        wait: wait_for_worker,
        remote_only,
        waited,
        asks_again,
    }: WorkerWait,
    preferred_workers: &[WorkerId],
    job_mode: bool,
    required_tools: &[String],
    intent: SelectionQueryIntent<'_>,
    source_topology: Option<&rch_common::SourceTopology>,
    source_mode: SourceMode,
    excluded_workers: &[WorkerId],
) -> anyhow::Result<SelectionResponse> {
    let CoreRequest {
        cores,
        job_default: cores_job_default,
    } = cores.into();
    let isolated_source = source_mode.isolated;
    let dry_run = intent == SelectionQueryIntent::Preview;
    if let Some(topology) = source_topology {
        topology
            .for_worker_remote_base(isolated_source, None)
            .map_err(anyhow::Error::msg)?;
    } else if isolated_source {
        anyhow::bail!("isolated source selection requires an explicit staging topology");
    }
    if let Some(refusal) = unresolved_toolchain_refusal(
        command,
        toolchain,
        required_runtime,
        source_mode.no_toolchain_file,
    ) {
        return Ok(refusal);
    }
    // Mock support: RCH_MOCK_CIRCUIT_OPEN simulates all circuits open
    // This needs to be checked in the hook since the daemon may be started
    // before this environment variable is set for the test scenario.
    if std::env::var("RCH_MOCK_CIRCUIT_OPEN").is_ok() {
        debug!("RCH_MOCK_CIRCUIT_OPEN set, returning AllCircuitsOpen");
        return Ok(SelectionResponse {
            worker: None,
            reason: SelectionReason::AllCircuitsOpen,
            build_id: None,
            diagnostics: None,
        });
    }

    // Build query string
    let mut query = format!("project={}&cores={}", urlencoding_encode(project), cores);
    // Only the durable exec path can acknowledge release and obtain a cold
    // reservation after an exact prelaunch pool refusal. Legacy hooks keep
    // conservative cold admission until they support that transition.
    // A build that refuses warm budgets must not be offered one: it would give
    // its worker back and queue a second time. That holds even if concurrent
    // learning raises the cold requirement above the requested minimum. An
    // ordinary positive minimum must not disable verified retained-pool credit.
    if !source_mode.cold_budget_only && (local_wrapper_id.is_some() || dry_run) {
        query.push_str(&format!(
            "&disk_observation_version={}",
            rch_common::BuildDiskObservation::VERSION
        ));
    }
    // Every mode of this path sends the budget's growth limit to the worker.
    if local_wrapper_id.is_some() || dry_run {
        query.push_str(&format!(
            "&disk_growth_version={}",
            rch_common::BuildDiskBudget::GROWTH_VERSION
        ));
    }
    if disk_headroom_gib > 0 {
        query.push_str(&format!("&disk_headroom_gib={disk_headroom_gib}"));
    }
    query.push_str(&format!("&command={}", urlencoding_encode(command)));
    if let Some(topology) = source_topology {
        query.push_str(&format!(
            "&source_topology={}",
            urlencoding_encode(&serde_json::to_string(topology)?)
        ));
    }
    if isolated_source {
        query.push_str("&isolated_source=true");
    }
    if let Some(scope) = derive_selection_convergence_scope(
        project,
        source_topology,
        isolated_source,
        std::env::current_dir().ok().as_deref(),
    ) {
        query.push_str(&format!(
            "&convergence_namespace={}&convergence_closure_key={}",
            urlencoding_encode(&scope.namespace),
            urlencoding_encode(&scope.closure_key),
        ));
        if let Some(version) = scope.closure_version.as_deref() {
            query.push_str(&format!(
                "&convergence_closure_version={}",
                urlencoding_encode(version)
            ));
        }
    }

    if let Some(tc) = toolchain
        && let Ok(json) = serde_json::to_string(tc)
    {
        query.push_str(&format!("&toolchain={}", urlencoding_encode(&json)));
    }

    if required_runtime != RequiredRuntime::None {
        // Serialize to lowercase string (rust, bun, node)
        // Since it's an enum with lowercase serialization, serde_json::to_string gives "rust" (with quotes)
        // We want just the string.
        let json = serde_json::to_string(&required_runtime).unwrap_or_default();
        let raw = json.trim_matches('"');
        query.push_str(&format!("&runtime={}", urlencoding_encode(raw)));
    }

    query.push_str(&format!(
        "&priority={}",
        urlencoding_encode(&command_priority.to_string())
    ));

    if let Some(pid) = hook_pid {
        query.push_str(&format!("&hook_pid={}", pid));
    }
    if let Some(local_wrapper_id) = local_wrapper_id {
        query.push_str(&format!(
            "&local_wrapper_id={}",
            urlencoding_encode(local_wrapper_id)
        ));
        if !dry_run && let Some(request) = rabs_recorder::benchmark_request() {
            query.push_str(&format!("&benchmark_request_v1={request}"));
        }
    }

    intent.append_worker_selectors(&mut query, preferred_workers);

    // Job-mode admissions (bd-g7rpy) may queue on active-project exclusion.
    if job_mode {
        query.push_str("&job_mode=1");
        // Older daemons ignore the key and keep refusing an undersized pin.
        if cores_job_default {
            query.push_str("&cores_default=1");
        }
    }

    // Verified named-tool requirements are valid for compilation and jobs.
    // Their dedicated endpoint prevents older daemons ignoring these keys.
    for tool in required_tools {
        query.push_str(&format!("&require_tool={}", urlencoding_encode(tool)));
    }

    if dry_run {
        query.push_str("&dry_run=1");
        for worker in excluded_workers {
            query.push_str(&format!(
                "&exclude_worker={}",
                urlencoding_encode(worker.as_str())
            ));
        }
    }

    let route = selection_route(disk_headroom_gib, false, !required_tools.is_empty());
    let DaemonResponseTimeout { budget, batch_wait } =
        selection_response_timeout(intent, wait_for_worker, job_mode);
    // Classification time for AGENTS.md compliance tracking. Every rchd treats
    // the parameter as optional, so leaving it out records nothing. Asking
    // again is not another classification.
    let mut classification_us = classification_duration_us;
    let mut first_asked = None;
    let mut ask = async |budget: Duration| -> anyhow::Result<SelectionResponse> {
        let deadline = tokio::time::Instant::now()
            .checked_add(budget)
            .context("configured daemon response timeout exceeds the clock range")?;
        // Check if socket exists
        if !Path::new(socket_path).exists() {
            return Err(DaemonError::SocketNotFound {
                socket_path: socket_path.to_string(),
            }
            .into());
        }

        // Connect to daemon (with timeout to avoid hanging if socket is stuck)
        let stream = timeout(daemon_io_timeout(), UnixStream::connect(socket_path))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "Daemon connect timed out after {}ms",
                    daemon_io_timeout().as_millis()
                )
            })??;
        let (reader, mut writer) = stream.into_split();

        let mut query = query.clone();
        if let Some(classification_us) = classification_us.take() {
            query.push_str(&format!("&classification_us={classification_us}"));
        }
        // When all workers are at capacity, queue the build on the daemon instead of
        // falling back to a local compilation storm. Disable with RCH_QUEUE_WHEN_BUSY=0.
        if wait_for_worker {
            DaemonResponseTimeout { budget, batch_wait }
                .append_queue_parameters(&mut query, command, dry_run);
            if remote_only {
                query.push_str("&remote_only=1");
            }
            // Asking again because the queue was full is waiting, too.
            let asking = first_asked.get_or_insert_with(Instant::now).elapsed();
            let waited_secs = (waited + asking).as_secs();
            if waited_secs > 0 {
                query.push_str(&format!("&queue_waited_secs={waited_secs}"));
            }
        } else if asks_again {
            query.push_str("&asks_again=1");
        }

        // Bound writes independently from the longer, queue-aware response wait.
        let request = format!("GET {route}?{query}\n");
        let result = timeout(
            budget,
            exchange_selection_request(
                reader,
                &mut writer,
                request.as_bytes(),
                daemon_io_timeout(),
                budget,
                dry_run,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            let error = anyhow::anyhow!("selection exceeded original response deadline");
            Err(if dry_run {
                error
            } else {
                error.context(SelectionOutcomeUnconfirmed)
            })
        });
        match result {
            Err(error)
                if wait_for_worker
                    && !dry_run
                    && hook_pid.is_some_and(|pid| pid > 1)
                    && local_wrapper_id.is_some_and(|id| {
                        id.starts_with(rch_common::job_identity::LOCAL_WRAPPER_ID_PREFIX)
                    })
                    && selection_transport_disconnected(&error) =>
            {
                // The query is byte-identical, including the original timeout,
                // worker pins and toolchain/tool constraints. The daemon checks
                // these against durable queue ownership before selecting.
                resume_queued_selection(
                    socket_path,
                    &query,
                    deadline,
                    disk_headroom_gib,
                    !required_tools.is_empty(),
                )
                .await
            }
            result => result,
        }
    };
    let response = if wait_for_worker && !dry_run {
        // 10 to 15 seconds, so that builds turned away together do not come
        // back together.
        let pause = Duration::from_millis(10_000 + u64::from(std::process::id() % 5_000));
        say_if_queued(
            ask_while_queue_is_full(budget, pause, ask),
            budget,
            async { queued_build_blockers(socket_path, local_wrapper_id?).await },
            // Whatever the output visibility is, like the notice of bd-qt900.
            |notice| {
                let _ = writeln!(io::stderr().lock(), "{notice}");
            },
        )
        .await?
    } else {
        ask(budget).await?
    };

    if let Some(worker) = response.worker.as_ref()
        && !selected_worker_is_requested(&worker.id, preferred_workers)
    {
        // A preview never owns a reservation, even if a mismatched daemon
        // returns an unsolicited build ID. Never turn diagnostics into a write.
        if !dry_run {
            let build_id = response
                .build_id
                .filter(|id| *id > 0 && *id < (1_u64 << 63))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unrequested worker {} has no valid active build identity; \
                         cannot safely release its reservation",
                        worker.id
                    )
                    .context(SelectionOutcomeUnconfirmed)
                })?;
            warn!(
                "Daemon selected unrequested worker {}; releasing build {} before refusing execution",
                worker.id, build_id
            );
            release_worker(
                socket_path,
                &worker.id,
                cores,
                Some(build_id),
                Some(EXIT_BUILD_ERROR),
                None,
                None,
                None,
                local_wrapper_id,
            )
            .await
            .with_context(|| {
                format!(
                    "unrequested worker {} build {} reservation release was not acknowledged",
                    worker.id, build_id
                )
            })
            .context(SelectionOutcomeUnconfirmed)?;
        }
        return Ok(SelectionResponse {
            worker: None,
            reason: SelectionReason::NoMatchingWorkers,
            build_id: None,
            diagnostics: response.diagnostics,
        });
    }

    Ok(response)
}

/// Hard requirements use exact routes that older daemons cannot admit.
/// The tools endpoint deliberately has a different prefix: a daemon with an
/// old permissive /select-worker prefix parser must not ignore tool constraints.
fn selection_route(disk_headroom_gib: u32, resume: bool, required_tools: bool) -> &'static str {
    match (disk_headroom_gib > 0, resume, required_tools) {
        (false, false, false) => "/select-worker",
        (false, true, false) => "/select-worker/resume-queued",
        (true, false, false) => "/select-worker/disk-budget",
        (true, true, false) => "/select-worker/resume-queued/disk-budget",
        (false, false, true) => "/select-verified-tools",
        (false, true, true) => "/select-verified-tools/resume-queued",
        (true, false, true) => "/select-verified-tools/disk-budget",
        (true, true, true) => "/select-verified-tools/resume-queued/disk-budget",
    }
}

/// Release reserved slots on a worker.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn release_worker(
    socket_path: &str,
    worker_id: &WorkerId,
    slots: u32,
    build_id: Option<u64>,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    transfer: Option<ReleaseTransferCounts>,
    timing: Option<&CommandTimingBreakdown>,
    local_wrapper_id: Option<&str>,
) -> anyhow::Result<()> {
    release_worker_with_fault(
        socket_path,
        worker_id,
        slots,
        build_id,
        exit_code,
        duration_ms,
        transfer,
        timing,
        local_wrapper_id,
        ReleaseFaults::default(),
    )
    .await
}

/// What a failed remote attempt says about its worker, for the release.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReleaseFaults<'a> {
    /// Attempt-bound supervisor evidence, independent of worker health.
    pub(crate) prelaunch_refused: bool,
    /// The failure blamed the worker (`remote_failure_is_worker_fault`).
    pub(crate) worker_fault: bool,
    /// Confirmed disk exhaustion on `worker_disk_roots`.
    pub(crate) worker_disk_full: bool,
    pub(crate) worker_disk_roots: &'a [String],
    /// The worker's live checkout of the project refused the source sync.
    pub(crate) live_checkout_refused: bool,
    /// Another owner held this worker's source past the admission wait.
    pub(crate) source_busy: bool,
    /// A deterministic refusal of this worker's requested source mapping.
    /// This report is scoped to the exact admitted worker and topology.
    pub(crate) source_topology_mismatch: Option<&'a rch_common::SourceTopologyMismatch>,
    /// Attributable output high water, even when the job exceeded its budget.
    pub(crate) disk_peak_output_bytes: Option<u64>,
    /// Additional allocation lower bound from a settled, started disk failure.
    /// This never supplies a complete build or retained-pool observation.
    pub(crate) disk_peak_growth_bytes: Option<u64>,
    /// Growth of a build that ended by itself and has no observation. Daemons
    /// before 2.1.51 ignore it, and 2.1.51 uses it only above the budget.
    pub(crate) disk_raised_growth_bytes: Option<u64>,
    /// Whether outgrowing its budget is why the worker stopped the build,
    /// and not the protected floor or lost monitoring.
    pub(crate) disk_growth_stopped: bool,
    pub(crate) disk_observation: Option<rch_common::BuildDiskObservation>,
    /// The most memory that one process of the build held. The command needs at
    /// least that much, whatever became of this build.
    pub(crate) largest_process_bytes: Option<u64>,
    /// The same for all its processes together.
    pub(crate) build_memory_bytes: Option<u64>,
}

/// [`release_worker`] for a completed remote run, also telling the daemon
/// whether the failure blamed the worker (`worker_fault`, see
/// `remote_failure_is_worker_fault`). The daemon then records no cache warmth
/// for it. Confirmed disk exhaustion also enters temporary bypass until the
/// recovery service measures headroom. `transfer` is what the run uploaded and
/// downloaded (bd-50j5k). Older daemons ignore unknown parameters.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn release_worker_with_fault(
    socket_path: &str,
    worker_id: &WorkerId,
    slots: u32,
    build_id: Option<u64>,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    transfer: Option<ReleaseTransferCounts>,
    timing: Option<&CommandTimingBreakdown>,
    local_wrapper_id: Option<&str>,
    faults: ReleaseFaults<'_>,
) -> anyhow::Result<()> {
    // A release without a durable build cannot teach the daemon a footprint.
    // Preserve its original slot-release path without unbound new evidence.
    let disk_peak_growth_bytes = faults
        .disk_peak_growth_bytes
        .filter(|_| build_id.is_some_and(|id| id > 0));
    anyhow::ensure!(
        disk_peak_growth_bytes.is_none_or(|growth| {
            exit_code == Some(137)
                && faults.worker_fault
                && faults.disk_observation.is_none()
                && faults.disk_peak_output_bytes.is_some_and(|peak| {
                    peak <= i64::MAX as u64
                        && growth <= i64::MAX as u64
                        && growth <= peak.saturating_mul(2)
                })
        }),
        "failed disk growth requires bounded output and a started worker failure"
    );
    if !Path::new(socket_path).exists() {
        anyhow::bail!("daemon socket is missing; release was not acknowledged");
    }

    let stream = match timeout(Duration::from_secs(2), UnixStream::connect(socket_path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => anyhow::bail!("daemon connection timed out; release was not acknowledged"),
    };
    let (reader, mut writer) = stream.into_split();

    // Send request
    let mut request = format!(
        "POST /release-worker?worker={}&slots={}",
        urlencoding_encode(worker_id.as_str()),
        slots
    );
    if let Some(build_id) = build_id {
        request.push_str(&format!("&build_id={}", build_id));
    }
    if let Some(wrapper_id) = local_wrapper_id {
        request.push_str(&format!(
            "&local_wrapper_id={}",
            urlencoding_encode(wrapper_id)
        ));
    }
    if let Some(exit_code) = exit_code {
        request.push_str(&format!("&exit_code={}", exit_code));
    }
    if let Some(duration_ms) = duration_ms {
        request.push_str(&format!("&duration_ms={}", duration_ms));
    }
    if let Some(transfer) = transfer {
        // Older daemons record only the undirected `bytes_transferred` in the
        // build, and ignore the directional counts that feed
        // rch_transfer_bytes_total and rch_transfer_files_total (bd-50j5k).
        request.push_str(&format!(
            "&bytes_transferred={}&upload_bytes={}&upload_files={}&download_bytes={}&download_files={}",
            transfer.total_bytes(),
            transfer.upload_bytes,
            transfer.upload_files,
            transfer.download_bytes,
            transfer.download_files,
        ));
    }
    if let Some(peak) = faults.disk_peak_output_bytes {
        request.push_str(&format!("&disk_peak_output_bytes={peak}"));
    }
    if let Some(growth) = disk_peak_growth_bytes {
        request.push_str(&format!(
            "&disk_peak_growth_bytes={growth}&disk_growth_stopped={}",
            u8::from(faults.disk_growth_stopped)
        ));
    }
    if let Some(growth) = faults.disk_raised_growth_bytes {
        request.push_str(&format!("&disk_raised_growth_bytes={growth}"));
    }
    if let Some(bytes) = faults.largest_process_bytes {
        request.push_str(&format!("&largest_process_bytes={bytes}"));
    }
    if let Some(bytes) = faults.build_memory_bytes {
        request.push_str(&format!("&build_memory_bytes={bytes}"));
    }
    if let Some(observation) = faults.disk_observation {
        anyhow::ensure!(
            faults
                .disk_peak_output_bytes
                .is_some_and(|peak| observation.valid_for_peak(peak)),
            "invalid incremental disk observation"
        );
        request.push_str(&format!(
            "&disk_observation={}",
            urlencoding_encode(&serde_json::to_string(&observation)?)
        ));
    }
    if faults.prelaunch_refused && build_id.is_some() && local_wrapper_id.is_some() {
        request.push_str("&prelaunch_refused_v1=1");
    }
    if faults.worker_fault {
        request.push_str("&worker_fault=1");
    }
    if faults.worker_disk_full {
        request.push_str("&worker_disk_full=1");
        request.push_str(&format!(
            "&worker_disk_roots={}",
            urlencoding_encode(&serde_json::to_string(faults.worker_disk_roots)?)
        ));
    }
    if faults.live_checkout_refused {
        request.push_str("&worker_live_checkout_refused=1");
    }
    if faults.source_busy {
        request.push_str("&worker_source_busy=1");
    }
    if let Some(mismatch) = faults.source_topology_mismatch {
        mismatch.validate().map_err(anyhow::Error::msg)?;
        request.push_str(&format!(
            "&worker_source_topology_mismatch={}",
            urlencoding_encode(&serde_json::to_string(mismatch)?)
        ));
    }
    request.push('\n');

    // Add timing breakdown as JSON body if present
    if let Some(timing) = timing
        && let Ok(json) = serde_json::to_string(timing)
    {
        request.push_str(&json);
        request.push('\n');
    }

    let io_timeout = release_io_timeout_from(daemon_io_timeout());
    write_daemon_request(&mut writer, request.as_bytes(), io_timeout)
        .await
        .context("release was not acknowledged")?;

    // The daemon writes its HTTP status only after processing the release.
    // A complete, bounded acknowledgement is required before publishing success.
    read_daemon_ack(reader, io_timeout)
        .await
        .context("release was not acknowledged")
}

/// A pre-intent namespace failure has no command result of its own. Release
/// can acknowledge a prior cancellation, so read this exact build's terminal
/// receipt using the same configured socket before publishing its outcome.
pub(super) async fn query_source_namespace_preflight_completion(
    socket_path: &str,
    observed: &DurableJobLease,
) -> anyhow::Result<SourceNamespacePreflightCompletion> {
    let build_id = observed
        .identity
        .remote_build_id
        .filter(|id| *id > 0)
        .context("namespace completion requires an admitted build")?;
    let stream = timeout(Duration::from_secs(2), UnixStream::connect(socket_path))
        .await
        .context("namespace completion daemon connection timed out")??;
    let (reader, mut writer) = stream.into_split();
    let request = format!(
        "GET /builds/{build_id}?local_wrapper_id={}\n",
        urlencoding_encode(&observed.identity.local_wrapper_id)
    );
    let budget = daemon_io_timeout();
    write_daemon_request(&mut writer, request.as_bytes(), budget).await?;
    let body = read_daemon_body(reader, budget, false).await?;
    let reply: serde_json::Value =
        serde_json::from_str(&body).context("malformed namespace completion receipt")?;
    let exit = crate::commands::jobs::validate_completion(observed, &reply)?;
    match exit {
        EXIT_BUILD_ERROR => {
            anyhow::ensure!(
                reply["record"]["cancellation"].is_null(),
                "namespace failure receipt contains conflicting cancellation evidence"
            );
            Ok(SourceNamespacePreflightCompletion::Failed)
        }
        130 => {
            let cancellation: rch_common::BuildCancellationMetadata = serde_json::from_value(
                reply["record"]["cancellation"].clone(),
            )
            .context("namespace cancellation receipt has no complete cancellation evidence")?;
            anyhow::ensure!(
                cancellation.operation_id == format!("cancel-{build_id}")
                    && cancellation.final_state == "completed"
                    && cancellation.cleanup_ok
                    && cancellation.history_cancelled,
                "namespace cancellation receipt does not prove completed cancellation"
            );
            Ok(SourceNamespacePreflightCompletion::Cancelled)
        }
        _ => anyhow::bail!("namespace preflight received an unexpected daemon exit {exit}"),
    }
}

/// Record a successful build on a worker (for cache affinity).
pub(crate) async fn record_build(
    socket_path: &str,
    worker_id: &WorkerId,
    project: &str,
    is_test: bool,
) -> anyhow::Result<()> {
    if !Path::new(socket_path).exists() {
        return Ok(()); // Ignore if daemon gone
    }

    let stream = match timeout(Duration::from_secs(2), UnixStream::connect(socket_path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()), // Timeout connecting — daemon likely busy, don't block hook
    };
    let (reader, mut writer) = stream.into_split();

    // Send request
    let mut request = format!(
        "POST /record-build?worker={}&project={}",
        urlencoding_encode(worker_id.as_str()),
        urlencoding_encode(project)
    );
    if is_test {
        request.push_str("&is_test=1");
    }
    request.push('\n');
    write_daemon_request(&mut writer, request.as_bytes(), daemon_io_timeout()).await?;

    // Best-effort reporting still must not allocate or wait without bounds.
    let _ = read_daemon_ack(reader, daemon_io_timeout()).await;
    Ok(())
}

/// Report loss of process observability without releasing the admitted owner.
/// This health-only route never treats the report/ack as completion evidence.
/// The daemon binds it to the active build's wrapper and admitted endpoint,
/// persists temporary bypass, and deduplicates retries of the same incident.
pub(super) async fn report_process_observation_failure(
    socket_path: &str,
    worker_id: &WorkerId,
    build_id: u64,
    local_wrapper_id: Option<&str>,
) -> anyhow::Result<()> {
    report_admitted_worker_fault(
        socket_path,
        worker_id,
        build_id,
        local_wrapper_id,
        "process-observation-failure",
    )
    .await
}

/// Record an observed SIGILL while the active admission still authenticates
/// the worker endpoint. This requests recoverable runtime bypass, never an
/// administrative disable or a claim about the workload's required ISA.
pub(super) async fn report_runtime_execution_failure(
    socket_path: &str,
    worker_id: &WorkerId,
    build_id: u64,
    local_wrapper_id: Option<&str>,
) -> anyhow::Result<()> {
    report_admitted_worker_fault(
        socket_path,
        worker_id,
        build_id,
        local_wrapper_id,
        "runtime-execution-failure",
    )
    .await
}

async fn report_admitted_worker_fault(
    socket_path: &str,
    worker_id: &WorkerId,
    build_id: u64,
    local_wrapper_id: Option<&str>,
    route: &str,
) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct Acknowledgement {
        status: String,
        build_id: u64,
        ownership_retained: bool,
        slots_released: u32,
    }

    // One wall clock covers connect, write and the durable response. A missing
    // or saturated daemon cannot strand the hook after a remote failure.
    let budget = daemon_io_timeout().min(Duration::from_secs(10));
    timeout(budget, async {
        let stream = UnixStream::connect(socket_path).await?;
        let (reader, mut writer) = stream.into_split();
        let mut request = format!(
            "POST /workers/{}/{route}?build_id={build_id}",
            urlencoding_encode(worker_id.as_str()),
        );
        if let Some(wrapper) = local_wrapper_id {
            request.push_str("&local_wrapper_id=");
            request.push_str(&urlencoding_encode(wrapper));
        }
        request.push('\n');
        write_daemon_request(&mut writer, request.as_bytes(), budget).await?;
        let body = read_daemon_body(reader, budget, false).await?;
        let ack: Acknowledgement = serde_json::from_str(&body)?;
        anyhow::ensure!(
            ack.status == "ok"
                && ack.build_id == build_id
                && ack.ownership_retained
                && ack.slots_released == 0,
            "daemon did not acknowledge {route} bypass with retained ownership"
        );
        Ok(())
    })
    .await
    .with_context(|| format!("{route} bypass report timed out"))?
}

/// Report legacy orphan quarantine to the daemon:
/// `POST /workers/{id}/disable?reason=…`. Fire-and-forget with the same
/// fail-open discipline as `record_build` — a missing/busy daemon never
/// blocks the hook, and the caller's retry logic proceeds either way.
pub(crate) async fn disable_worker_for_fault(
    socket_path: &str,
    worker_id: &WorkerId,
    reason: &str,
) -> anyhow::Result<()> {
    if !Path::new(socket_path).exists() {
        return Ok(()); // Ignore if daemon gone
    }

    let stream = match timeout(Duration::from_secs(2), UnixStream::connect(socket_path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()), // Daemon busy — don't block the hook
    };
    let (reader, mut writer) = stream.into_split();

    let request = format!(
        "POST /workers/{}/disable?reason={}\n",
        urlencoding_encode(worker_id.as_str()),
        urlencoding_encode(reason)
    );
    write_daemon_request(&mut writer, request.as_bytes(), daemon_io_timeout()).await?;
    let _ = read_daemon_ack(reader, daemon_io_timeout()).await;
    Ok(())
}

/// Derive a zero-I/O closure-scoped convergence lookup key for `/select-worker`
/// (`bd-vvmd.3.3`) from the selection project, topology namespace, and current
/// working directory.
///
/// Older daemons ignore unknown query parameters, preserving rolling-upgrade
/// compatibility. Returns `None` when no matching canonical project root can be
/// identified lexically (e.g. synthetic test project IDs unrelated to `cwd`).
pub(super) fn derive_selection_convergence_scope(
    project: &str,
    source_topology: Option<&rch_common::SourceTopology>,
    isolated_source: bool,
    cwd: Option<&Path>,
) -> Option<rch_common::SelectionConvergenceScope> {
    let topology = source_topology?;
    let canonical_root = rch_common::normalize_convergence_repo_path(&topology.canonical_root);
    if canonical_root.is_empty() {
        return None;
    }
    let alias_root = rch_common::normalize_convergence_repo_path(&topology.alias_root);
    let map_alias = |raw: &str| -> String {
        let norm = rch_common::normalize_convergence_repo_path(raw);
        if !alias_root.is_empty() && alias_root != canonical_root {
            if norm == alias_root {
                return canonical_root.clone();
            }
            if let Some(suffix) = norm.strip_prefix(&format!("{alias_root}/")) {
                return format!("{canonical_root}/{suffix}");
            }
        }
        norm
    };

    let namespace = rch_common::convergence_namespace_for_root(&canonical_root, isolated_source);

    let project_trimmed = project.trim();
    if project_trimmed.is_empty() {
        return None;
    }

    let matches_project_id = |candidate: &Path, candidate_str: &str| -> bool {
        candidate
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                if name == project_trimmed {
                    return true;
                }
                if let Some(hex) = project_trimmed
                    .strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('-'))
                    && hex.len() == 8
                    && hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let hash = blake3::hash(candidate_str.as_bytes()).to_hex();
                    return hex.eq_ignore_ascii_case(&hash[..8]);
                }
                false
            })
    };

    let closure_key = if let Some(cwd_path) = cwd {
        let mapped_cwd = map_alias(&cwd_path.to_string_lossy());
        let canonical_prefix = format!("{canonical_root}/");
        if !isolated_source {
            if mapped_cwd.starts_with(&canonical_prefix) {
                let mut candidate = Path::new(&mapped_cwd);
                let mut matched = None;
                while candidate.to_string_lossy().starts_with(&canonical_prefix) {
                    let candidate_str = candidate.to_string_lossy();
                    if matches_project_id(candidate, &candidate_str) {
                        matched = Some(candidate_str.into_owned());
                        break;
                    }
                    let Some(parent) = candidate.parent() else {
                        break;
                    };
                    candidate = parent;
                }
                matched
            } else {
                None
            }
        } else {
            // Isolated builds carry `transfer.remote_base` in `source_topology`,
            // while local `cwd` still points at the user's source tree. Walk
            // ancestors of normalized `cwd` looking for an exact project match.
            let mut candidate = Path::new(&mapped_cwd);
            let mut matched = None;
            while candidate.parent().is_some() {
                let candidate_str = candidate.to_string_lossy();
                if matches_project_id(candidate, &candidate_str) {
                    matched = Some(candidate_str.into_owned());
                    break;
                }
                let Some(parent) = candidate.parent() else {
                    break;
                };
                candidate = parent;
            }
            matched
        }
    } else {
        None
    }
    .or_else(|| {
        if project_trimmed.starts_with('/') {
            let mapped = map_alias(project_trimmed);
            (!mapped.is_empty()).then_some(mapped)
        } else {
            None
        }
    })?;

    let scope = rch_common::SelectionConvergenceScope {
        namespace,
        closure_key,
        closure_version: None,
    };
    scope.validate().ok()?;
    Some(scope)
}

/// Report an authenticated per-build repository convergence observation to the
/// daemon: `POST /repo-convergence/observe\n{json}\n` (`bd-vvmd.3.2`).
///
/// Best-effort and fail-open: a missing, busy, or older daemon that does not
/// recognize `/repo-convergence/observe` never blocks or fails a build.
pub(crate) async fn report_repo_convergence_observation(
    socket_path: &str,
    observation: &rch_common::RepoConvergenceObservationRequest,
) -> anyhow::Result<()> {
    if !Path::new(socket_path).exists() {
        return Ok(());
    }

    let stream = match timeout(Duration::from_secs(2), UnixStream::connect(socket_path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()),
    };
    let (reader, mut writer) = stream.into_split();

    let payload = serde_json::to_string(observation)?;
    let request = format!("POST /repo-convergence/observe\n{payload}\n");
    write_daemon_request(&mut writer, request.as_bytes(), daemon_io_timeout()).await?;
    let _ = read_daemon_ack(reader, daemon_io_timeout()).await;
    Ok(())
}

/// URL percent-encoding for query parameters.
///
/// Encodes characters that are not URL-safe (RFC 3986 unreserved characters).
/// Optimized to avoid allocations by using direct hex conversion.
pub(super) fn urlencoding_encode(s: &str) -> String {
    let mut result = String::with_capacity(s.len() * 3); // Worst case: all encoded
    append_urlencoded(&mut result, s);
    result
}

fn append_urlencoded(result: &mut String, s: &str) {
    // Hex digits lookup table for zero-allocation encoding
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

    for byte in s.as_bytes() {
        match *byte {
            // Unreserved characters (RFC 3986) - don't encode
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(*byte as char);
            }
            // Everything else needs encoding
            _ => {
                result.push('%');
                result.push(HEX_DIGITS[(byte >> 4) as usize] as char);
                result.push(HEX_DIGITS[(byte & 0x0F) as usize] as char);
            }
        }
    }
}

pub(super) const DEFAULT_DAEMON_RESPONSE_TIMEOUT_SECS: u64 = 30;
/// How long a build that a worker let down waits until the daemon names another
/// one. It ends for good without that answer, and a worker that has gone silent
/// can hold the answer up for 36 seconds: 15 for its disk figures and 21 for
/// its toolchain (bd-qu9ag).
const RETRY_RESPONSE_TIMEOUT_SECS: u64 = 90;
pub(super) const DEFAULT_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS: u64 = 330;
/// A `--job` never falls back to local, so it waits for admission much longer
/// than a compilation (bd-decdd). The daemon grants a job up to 24 h.
pub(super) const DEFAULT_JOB_WAIT_RESPONSE_TIMEOUT_SECS: u64 = 6 * 3600;

pub(super) fn queue_when_busy_enabled_from(value: Option<&str>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let value = value.trim().to_lowercase();
    !matches!(value.as_str(), "0" | "false" | "no" | "off")
}

pub(super) fn queue_when_busy_enabled() -> bool {
    let value = std::env::var("RCH_QUEUE_WHEN_BUSY").ok();
    queue_when_busy_enabled_from(value.as_deref())
}

/// Default connect/write/read timeout for one daemon IPC exchange, in milliseconds.
const DEFAULT_DAEMON_IO_TIMEOUT_MS: u64 = 5_000;
/// Bounds accepted for `RCH_DAEMON_TIMEOUT_MS`; anything outside is ignored
/// so a typo can neither make every hook call fail instantly nor hang it.
const DAEMON_IO_TIMEOUT_MS_RANGE: std::ops::RangeInclusive<u64> = 100..=600_000;

/// Resolve the daemon socket I/O timeout from an `RCH_DAEMON_TIMEOUT_MS`
/// value (issue #57). It bounds each connect, the entire request write, and
/// each response read. The select-worker response wait retains its separate
/// queue-aware policy because queued builds legitimately wait much longer.
pub(super) fn daemon_io_timeout_from(raw: Option<&str>) -> Duration {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|ms| DAEMON_IO_TIMEOUT_MS_RANGE.contains(ms))
        .map_or(
            Duration::from_millis(DEFAULT_DAEMON_IO_TIMEOUT_MS),
            Duration::from_millis,
        )
}

fn daemon_io_timeout() -> Duration {
    daemon_io_timeout_from(std::env::var("RCH_DAEMON_TIMEOUT_MS").ok().as_deref())
}

/// Floor for the release request write and acknowledgement read. A missed
/// release ack fails a build closed even when its command already succeeded,
/// so the hook waits out a daemon stalled by host load (5s acks were missed at
/// load ~110 on 2026-10-01) rather than reporting a finished build as failed.
/// Waiting is safe: the daemon acks only after processing, and a repeated
/// release of a terminal build is a no-op.
const RELEASE_ACK_MIN_TIMEOUT: Duration = Duration::from_secs(30);

fn release_io_timeout_from(io_timeout: Duration) -> Duration {
    io_timeout.max(RELEASE_ACK_MIN_TIMEOUT)
}

fn parse_timeout_secs(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok().filter(|secs| *secs > 0)
}

#[derive(Debug)]
pub(super) struct DaemonResponseTimeout {
    pub(super) budget: Duration,
    // Only a wait-specific override opts a classified compilation into the
    // extended queue. The general socket timeout still takes precedence.
    batch_wait: bool,
}

impl DaemonResponseTimeout {
    pub(super) fn append_queue_parameters(&self, query: &mut String, command: &str, dry_run: bool) {
        // Give the daemon a second to return its queue outcome before the
        // client's response deadline.
        let secs = self.budget.as_secs().saturating_sub(1).max(1);
        query.push_str(&format!("&wait=1&wait_timeout_secs={secs}"));
        if self.batch_wait && !dry_run && classify_command(command).is_compilation {
            query.push_str("&queue_wait_class=batch");
        }
    }
}

pub(super) fn daemon_response_timeout_for(
    wait_for_worker: bool,
    job_mode: bool,
    global_override: Option<&str>,
    wait_override: Option<&str>,
) -> DaemonResponseTimeout {
    if let Some(secs) = global_override.and_then(parse_timeout_secs) {
        return DaemonResponseTimeout {
            budget: Duration::from_secs(secs),
            batch_wait: false,
        };
    }

    if wait_for_worker {
        let explicit_secs = wait_override.and_then(parse_timeout_secs);
        let secs = explicit_secs.unwrap_or(if job_mode {
            DEFAULT_JOB_WAIT_RESPONSE_TIMEOUT_SECS
        } else {
            DEFAULT_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS
        });
        return DaemonResponseTimeout {
            budget: Duration::from_secs(secs),
            batch_wait: !job_mode && explicit_secs.is_some(),
        };
    }

    DaemonResponseTimeout {
        budget: Duration::from_secs(DEFAULT_DAEMON_RESPONSE_TIMEOUT_SECS),
        batch_wait: false,
    }
}

/// [`daemon_response_timeout_for`], but a retry that does not wait for a
/// worker gets longer than a first question.
fn selection_response_timeout_for(
    intent: SelectionQueryIntent<'_>,
    wait_for_worker: bool,
    job_mode: bool,
    global_override: Option<&str>,
    wait_override: Option<&str>,
) -> DaemonResponseTimeout {
    let mut timeout =
        daemon_response_timeout_for(wait_for_worker, job_mode, global_override, wait_override);
    if !wait_for_worker
        && matches!(intent, SelectionQueryIntent::Retry { .. })
        && global_override.and_then(parse_timeout_secs).is_none()
    {
        timeout.budget = Duration::from_secs(RETRY_RESPONSE_TIMEOUT_SECS);
    }
    timeout
}

fn selection_response_timeout(
    intent: SelectionQueryIntent<'_>,
    wait_for_worker: bool,
    job_mode: bool,
) -> DaemonResponseTimeout {
    let global_override = std::env::var("RCH_DAEMON_RESPONSE_TIMEOUT_SECS").ok();
    let wait_override = std::env::var("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS").ok();
    selection_response_timeout_for(
        intent,
        wait_for_worker,
        job_mode,
        global_override.as_deref(),
        wait_override.as_deref(),
    )
}

/// How a build whose queue wait ran out keeps its place next time (bd-3v3k1).
/// A job waits for hours anyway, and a general response timeout would override
/// the variable. A build that chose a wait learns that it was too short for
/// this queue, unless it already waited as long as a job does.
pub(super) fn longer_wait_advice_for(
    reason: &SelectionReason,
    job_mode: bool,
    global_override: Option<&str>,
    wait_override: Option<&str>,
) -> Option<&'static str> {
    let timed_out =
        matches!(reason, SelectionReason::SelectionError(tag) if tag == "queue_timeout");
    if !timed_out || job_mode || global_override.and_then(parse_timeout_secs).is_some() {
        return None;
    }
    match wait_override.and_then(parse_timeout_secs) {
        None => Some(
            "asking again starts at the back of the queue, but with \
             RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=3600 a build keeps its place for an hour \
             (allow the command that much time)",
        ),
        Some(secs) if secs < DEFAULT_JOB_WAIT_RESPONSE_TIMEOUT_SECS => Some(
            "the queue took longer than the wait you set, and asking again starts at its back; \
             RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=21600 keeps the place for six hours, and \
             with `rch exec --detach` the build waits on after this command has ended",
        ),
        Some(_) => None,
    }
}

pub(super) fn longer_wait_advice(reason: &SelectionReason, job_mode: bool) -> Option<&'static str> {
    longer_wait_advice_for(
        reason,
        job_mode,
        std::env::var("RCH_DAEMON_RESPONSE_TIMEOUT_SECS")
            .ok()
            .as_deref(),
        std::env::var("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS")
            .ok()
            .as_deref(),
    )
}

#[cfg(test)]
mod daemon_io_timeout_tests {
    use super::daemon_io_timeout_from;
    use std::time::Duration;

    #[test]
    fn unset_or_invalid_falls_back_to_default() {
        assert_eq!(daemon_io_timeout_from(None), Duration::from_millis(5_000));
        assert_eq!(
            daemon_io_timeout_from(Some("")),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            daemon_io_timeout_from(Some("abc")),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            daemon_io_timeout_from(Some("-5")),
            Duration::from_millis(5_000)
        );
    }

    #[test]
    fn out_of_range_values_are_ignored() {
        assert_eq!(
            daemon_io_timeout_from(Some("0")),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            daemon_io_timeout_from(Some("99")),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            daemon_io_timeout_from(Some("600001")),
            Duration::from_millis(5_000)
        );
    }

    #[test]
    fn in_range_values_apply() {
        assert_eq!(
            daemon_io_timeout_from(Some("100")),
            Duration::from_millis(100)
        );
        assert_eq!(
            daemon_io_timeout_from(Some(" 2500 ")),
            Duration::from_millis(2_500)
        );
        assert_eq!(
            daemon_io_timeout_from(Some("600000")),
            Duration::from_millis(600_000)
        );
    }
}

#[cfg(test)]
mod bounded_ipc_tests {
    use super::*;

    /// bd-edorx: a build in the queue says once why it waits, and asking for
    /// the reason costs it no time.
    #[tokio::test(start_paused = true)]
    async fn a_queued_build_says_once_what_it_waits_for() {
        const LONG: u64 = 330;
        const CAUSED: &str = "[RCH] still waiting for a worker, for up to 5 more min; blocked by: \
                              project.lanes_full (one); `rch queue` shows all waiting builds";
        const BARE: &str = "[RCH] still waiting for a worker, for up to 5 more min; \
                            `rch queue` shows all waiting builds";
        // The wait's bound, when the worker comes, how long the daemon takes
        // to name the cause, and the cause.
        for (budget, answered, naming, cause, expected) in [
            (LONG, 29, 0, Some("project.lanes_full (one)"), None),
            (LONG, 90, 0, Some("project.lanes_full (one)"), Some(CAUSED)),
            (LONG, 90, 5, Some("project.lanes_full (one)"), Some(CAUSED)),
            (LONG, 90, 0, None, Some(BARE)),
            // The worker comes while the daemon is still looking.
            (LONG, 31, 60, Some("project.lanes_full (one)"), None),
            // This wait ends when the notice would be due.
            (30, 30, 0, Some("project.lanes_full (one)"), None),
        ] {
            let started = tokio::time::Instant::now();
            let mut said = Vec::new();
            let answer = say_if_queued(
                async {
                    sleep(Duration::from_secs(answered)).await;
                    "worker"
                },
                Duration::from_secs(budget),
                async {
                    sleep(Duration::from_secs(naming)).await;
                    cause.map(str::to_owned)
                },
                |notice| said.push((started.elapsed().as_secs(), notice)),
            )
            .await;
            assert_eq!(answer, "worker");
            assert_eq!(started.elapsed().as_secs(), answered, "{expected:?}");
            let expected = expected.map(|notice| (30 + naming, notice.to_owned()));
            assert_eq!(said, Vec::from_iter(expected), "{answered} s, {naming} s");
        }
    }

    #[tokio::test]
    async fn telemetry_requires_a_complete_ingestion_acknowledgement() {
        let request = "POST /test-run\n{\"exit_code\":101}\n";
        for (reply, accepted) in [
            ("HTTP/1.0 200 OK\r\n\r\n{\"status\":\"ok\"}\n", true),
            ("HTTP/1.1 200 OK\r\n\r\n{\"status\":\"error\"}", false),
            ("HTTP/1.1 503 Busy\r\n\r\n{\"status\":\"ok\"}", false),
            ("HTTP/1.0 200 OK\r\n\r\n{}", false),
            ("HTTP/1.0 200 OK\r\n\r\n{\"status\":\"ok\"", false),
            ("{\"status\":\"ok\"}", false),
            ("", false),
        ] {
            let (client, mut daemon) = UnixStream::pair().unwrap();
            let peer = async {
                let mut received = String::new();
                daemon.read_to_string(&mut received).await.unwrap();
                assert_eq!(received, request);
                daemon.write_all(reply.as_bytes()).await.unwrap();
                daemon.shutdown().await.unwrap();
            };
            let (result, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(
                    exchange_telemetry(client, request, Duration::from_secs(2)),
                    peer
                )
            })
            .await
            .unwrap();
            assert_eq!(result.is_ok(), accepted, "{reply:?}: {result:?}");
        }
    }

    #[tokio::test]
    async fn telemetry_is_bounded_when_the_daemon_stops_reading_or_replying() {
        // A one-byte pipe stalls writing. The larger one accepts the full
        // report but never acknowledges it. Keep the peer open in both cases.
        for (capacity, stage) in [(1, "write"), (256, "response")] {
            let (client, _peer) = tokio::io::duplex(capacity);
            let error = timeout(
                Duration::from_secs(3),
                exchange_telemetry(client, "POST /test-run\n{}\n", Duration::from_millis(30)),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(
                error.to_string().contains(&format!("{stage} timed out")),
                "{error}"
            );
        }
    }

    #[test]
    fn pinned_only_worker_selectors_preserve_the_callers_scope() {
        let workers = [WorkerId::new("timing"), WorkerId::new("other")];
        let timing = &workers[..1];
        let selectors = |intent: SelectionQueryIntent<'_>, candidates: &[WorkerId]| {
            let mut query = String::new();
            intent.append_worker_selectors(&mut query, candidates);
            query
        };
        for intent in [SelectionQueryIntent::Admit, SelectionQueryIntent::Preview] {
            assert_eq!(selectors(intent, &[]), "");
            assert_eq!(selectors(intent, timing), "&worker=timing");
            assert_eq!(
                selectors(intent, &[WorkerId::new("x&worker=y+z")]),
                "&worker=x%26worker%3Dy%2Bz"
            );
            assert_eq!(
                selectors(intent, &workers),
                "&worker=timing&worker=other&preferred_workers=timing%2Cother"
            );
        }
        for original_workers in [&[][..], &workers[..], &workers[1..], timing] {
            let intent = SelectionQueryIntent::Retry { original_workers };
            let expected = if original_workers == timing {
                "&worker=timing"
            } else {
                "&worker=timing&preferred_workers=timing"
            };
            assert_eq!(selectors(intent, timing), expected, "{intent:?}");
        }
    }

    #[tokio::test]
    async fn warm_capability_distinguishes_minimum_headroom_from_cold_retry() {
        let directory = rch_common::testing::short_socket_dir();
        let path = directory.path().join("warm-capability.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let body = serde_json::to_string(&SelectionResponse {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            build_id: None,
            diagnostics: None,
        })
        .unwrap();
        let server = async {
            let mut requests = Vec::new();
            for _ in 0..6 {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                requests.push(request);
                writer
                    .write_all(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes())
                    .await
                    .unwrap();
            }
            requests
        };
        let client = async {
            for (wrapper, headroom) in [
                (None, 0),
                (Some("warm-capability-wrapper"), 0),
                (Some("warm-capability-wrapper"), 1),
            ] {
                query_daemon(
                    path.to_str().unwrap(),
                    "project",
                    1,
                    headroom,
                    "make",
                    None,
                    RequiredRuntime::None,
                    CommandPriority::Normal,
                    None,
                    None,
                    wrapper,
                    false,
                    &[],
                    false,
                    &[],
                    None,
                    false,
                )
                .await
                .unwrap();
            }
            // Explicit cold intent stays unconditional even if the minimum
            // is smaller than newly learned cold history during selection.
            for headroom in [1, 103] {
                query_daemon_with_mode(
                    path.to_str().unwrap(),
                    "project",
                    1,
                    headroom,
                    "make",
                    None,
                    RequiredRuntime::None,
                    CommandPriority::Normal,
                    None,
                    None,
                    Some("warm-capability-wrapper"),
                    false,
                    &[],
                    false,
                    &[],
                    SelectionQueryIntent::Retry {
                        original_workers: &[],
                    },
                    None,
                    SourceMode {
                        cold_budget_only: true,
                        ..false.into()
                    },
                )
                .await
                .unwrap();
            }
            query_daemon_dry_run(
                path.to_str().unwrap(),
                "project",
                1,
                1,
                "make",
                None,
                RequiredRuntime::None,
                &[],
                None,
                false,
            )
            .await
            .unwrap();
        };
        let (requests, ()) = tokio::join!(server, client);
        // A build that takes no warm budget can still have its budget raised.
        for (index, request) in requests.iter().enumerate() {
            assert_eq!(
                request.contains("&disk_growth_version=1"),
                index > 0,
                "{request}"
            );
        }
        assert!(!requests[0].contains("disk_observation_version="));
        assert!(requests[1].contains("&disk_observation_version=1"));
        assert!(requests[2].contains("&disk_observation_version=1"));
        assert!(requests[2].contains("disk_headroom_gib=1"));
        assert!(!requests[3].contains("disk_observation_version="));
        assert!(requests[3].contains("disk_headroom_gib=1"));
        assert!(!requests[4].contains("disk_observation_version="));
        assert!(requests[4].contains("disk_headroom_gib=103"));
        assert!(requests[5].contains("&disk_observation_version=1"));
        assert!(requests[5].contains("disk_headroom_gib=1"));
        assert!(requests[5].contains("dry_run=1"));
    }

    #[test]
    fn tool_requirement_routes_never_fall_back_to_legacy_selection() {
        for (budget, resume, expected) in [
            (0, false, "/select-verified-tools"),
            (0, true, "/select-verified-tools/resume-queued"),
            (64, false, "/select-verified-tools/disk-budget"),
            (64, true, "/select-verified-tools/resume-queued/disk-budget"),
        ] {
            assert_eq!(selection_route(budget, resume, true), expected);
            assert!(!selection_route(budget, resume, true).starts_with("/select-worker"));
        }
        assert_eq!(selection_route(0, false, false), "/select-worker");
    }

    #[tokio::test]
    async fn unresolved_rust_and_zig_queries_never_connect_or_create_a_queue_owner() {
        let directory = rch_common::testing::short_socket_dir();
        let path = directory.path().join("selection.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        for (runtime, toolchain) in [RequiredRuntime::Rust, RequiredRuntime::Zig]
            .into_iter()
            .flat_map(|runtime| {
                [
                    None,
                    Some(ToolchainInfo::new("", None, "")),
                    Some(ToolchainInfo::new("nightly bad", None, "")),
                    Some(ToolchainInfo::new("nightly\0", None, "")),
                    Some(ToolchainInfo::new("--help", None, "")),
                ]
                .into_iter()
                .map(move |toolchain| (runtime, toolchain))
            })
        {
            for wait in [false, true] {
                let response = query_daemon(
                    path.to_str().unwrap(),
                    "project",
                    1,
                    0,
                    "cargo build",
                    toolchain.as_ref(),
                    runtime,
                    CommandPriority::Normal,
                    None,
                    None,
                    Some("unresolved-test-wrapper"),
                    wait,
                    &[],
                    false,
                    &[],
                    None,
                    false,
                )
                .await
                .unwrap();
                assert!(response.worker.is_none() && response.build_id.is_none());
                assert!(matches!(
                    response.reason,
                    SelectionReason::SelectionError(reason)
                        if reason.starts_with("client_toolchain_unresolved:")
                ));
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "a refusal must precede even the socket connection",
                );
            }
            let response = query_daemon_dry_run(
                path.to_str().unwrap(),
                "project",
                1,
                0,
                "cargo build",
                toolchain.as_ref(),
                runtime,
                &[],
                None,
                false,
            )
            .await
            .unwrap();
            assert!(matches!(
                response.reason,
                SelectionReason::SelectionError(reason)
                    if reason.starts_with("client_toolchain_unresolved:")
            ));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn toolchain_preflight_is_cargo_specific_and_does_not_rewrite_an_identity() {
        use crate::toolchain::{
            CLIENT_TOOLCHAIN_UNRESOLVED, COMMIT_TOOLCHAIN_UNRESOLVED,
            is_unresolved_toolchain_reason,
        };

        for runtime in [
            RequiredRuntime::None,
            RequiredRuntime::Bun,
            RequiredRuntime::Node,
            RequiredRuntime::Nix,
            RequiredRuntime::Go,
        ] {
            assert!(unresolved_toolchain_refusal("cargo test", None, runtime, false).is_none());
        }
        for name in ["stable", "nightly-2026-08-31", "custom-with-checks"] {
            let info = ToolchainInfo::new(name, None, "diagnostic compiler version");
            for runtime in [RequiredRuntime::Rust, RequiredRuntime::Zig] {
                assert!(
                    unresolved_toolchain_refusal("cargo test", Some(&info), runtime, false)
                        .is_none()
                );
            }
            assert_eq!(info.rustup_toolchain(), name);
        }
        let info = ToolchainInfo::new("nightly", Some("2026-08-31\n".into()), "");
        let refusal = |command, info, no_file| {
            let answer =
                unresolved_toolchain_refusal(command, info, RequiredRuntime::Rust, no_file);
            let SelectionReason::SelectionError(reason) = answer.unwrap().reason else {
                panic!("{command}: not a selection error");
            };
            assert!(is_unresolved_toolchain_reason(&reason), "{reason}");
            reason
        };
        assert_eq!(
            refusal("cargo test", Some(&info), false),
            CLIENT_TOOLCHAIN_UNRESOLVED
        );
        assert_eq!(
            refusal("timeout 300 cargo test", None, true),
            COMMIT_TOOLCHAIN_UNRESOLVED
        );
        // Neither Rustup nor the commit can help a command that is not read.
        for no_file in [false, true] {
            let reason = refusal("sudo cargo test", None, no_file);
            assert!(reason.contains("because of `sudo`;"), "{reason}");
            assert!(!reason.contains("rustup show"), "{reason}");
        }
        assert!(!is_unresolved_toolchain_reason(
            "client_toolchain_unresolved: by a daemon"
        ));
    }

    #[tokio::test]
    async fn resolved_rust_identity_reaches_the_real_diagnostic_request_unchanged() {
        let directory = rch_common::testing::short_socket_dir();
        let path = directory.path().join("diagnostic.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let info = ToolchainInfo::new("nightly", Some("2026-08-31".into()), "selected override");
        let expected = format!(
            "&toolchain={}",
            urlencoding_encode(&serde_json::to_string(&info).unwrap())
        );
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            BufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            assert!(request.contains(&expected), "{request}");
            assert!(request.contains("&runtime=rust") && request.contains("&dry_run=1"));
            writer
                .write_all(
                    concat!(
                        "HTTP/1.1 200 OK\r\n\r\n",
                        "{\"worker\":null,\"reason\":\"no_workers_configured\"}"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        };
        let client = query_daemon_dry_run(
            path.to_str().unwrap(),
            "project",
            1,
            0,
            "cargo build",
            Some(&info),
            RequiredRuntime::Rust,
            &[],
            None,
            false,
        );
        let (response, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        assert_eq!(
            response.unwrap().reason,
            SelectionReason::NoWorkersConfigured
        );
    }

    #[tokio::test]
    async fn admission_preview_uses_dedicated_non_owning_route_and_validates_response() {
        let directory = rch_common::testing::short_socket_dir();
        let path = directory.path().join("admission-preview.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let request = rch_common::admission_preview::PreviewRequest {
            protocol_version: rch_common::admission_preview::PROTOCOL_VERSION,
            project: "project with spaces".into(),
            command: "./run job --arg='a&b'".into(),
            estimated_cores: 3,
            disk_headroom_gib: 9,
            preferred_workers: vec![WorkerId::new("worker-a")],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            job_mode: true,
            default_job_cores: true,
            required_tools: vec!["clang".into()],
            source_topology: None,
            isolated_source: false,
            excluded_workers: Vec::new(),
        };
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("GET /admission-preview?request="),
                "{line}"
            );
            assert!(!line.contains("/select-worker"), "{line}");
            writer
                .write_all(
                    concat!(
                        "HTTP/1.1 200 OK\r\n\r\n",
                        "{\"protocol_version\":1,\"selection\":{",
                        "\"worker\":null,\"reason\":\"all_workers_busy\",",
                        "\"build_id\":null,\"diagnostics\":null}}"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        };
        let client = query_admission_preview(path.to_str().unwrap(), &request);
        let (response, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        let response = response.unwrap();
        assert!(response.selection.build_id.is_none());
        assert!(matches!(
            response.selection.reason,
            SelectionReason::AllWorkersBusy
        ));
    }

    async fn caller_fixture(
        response: Vec<u8>,
        expected_request: &'static str,
        admission: bool,
    ) -> anyhow::Result<bool> {
        // Do not mutate the test runner's env.
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("ipc.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            assert!(request.starts_with(expected_request), "{request}");
            // Oversized responses may be rejected before every byte is sent.
            let _ = writer.write_all(&response).await;
        };
        let client = async {
            if admission {
                restart_admission_is_closed(path.to_str().unwrap()).await
            } else {
                release_worker(
                    path.to_str().unwrap(),
                    &WorkerId::new("ipc-test"),
                    1,
                    Some(42),
                    Some(0),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .map(|()| true)
            }
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(client, server)
        })
        .await
        .expect("real daemon IPC fixture must terminate");
        result
    }

    #[tokio::test]
    async fn restart_admission_rejects_http_errors_through_the_real_socket_caller() {
        for (status, success) in [("200 OK", true), ("500 Error", false), ("503 Busy", false)] {
            let response = format!("HTTP/1.1 {status}\r\n\r\n{{\"admission_closed\":false}}");
            let result = caller_fixture(
                response.into_bytes(),
                "GET /restart-admission?leases=skip\n",
                true,
            )
            .await;
            assert_eq!(result.is_ok(), success, "{status}: {result:?}");
        }
    }

    #[tokio::test]
    async fn process_observation_report_requires_exact_retained_owner_ack() {
        admitted_fault_report_requires_exact_retained_owner_ack(false).await;
    }

    #[tokio::test]
    async fn runtime_execution_report_requires_exact_retained_owner_ack() {
        admitted_fault_report_requires_exact_retained_owner_ack(true).await;
    }

    async fn admitted_fault_report_requires_exact_retained_owner_ack(runtime_fault: bool) {
        let valid = serde_json::json!({
            "status": "ok",
            "build_id": 42,
            "ownership_retained": true,
            "slots_released": 0,
        });
        for case in [
            "valid",
            "error",
            "wrong_build",
            "released",
            "not_retained",
            "header_only",
        ] {
            let directory = rch_common::testing::short_socket_dir();
            let path = directory.path().join("worker-health.sock");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let mut body = valid.clone();
            match case {
                "error" => body["status"] = "error".into(),
                "wrong_build" => body["build_id"] = 43.into(),
                "released" => body["slots_released"] = 1.into(),
                "not_retained" => body["ownership_retained"] = false.into(),
                _ => {}
            }
            let response = if case == "header_only" {
                "HTTP/1.0 200 OK\r\n\r\n".to_owned()
            } else {
                format!("HTTP/1.0 200 OK\r\n\r\n{body}\n")
            };
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                assert_eq!(
                    request,
                    format!(
                        "POST /workers/worker%2Fone/{}?build_id=42&local_wrapper_id=owner%26one\n",
                        if runtime_fault {
                            "runtime-execution-failure"
                        } else {
                            "process-observation-failure"
                        }
                    )
                );
                assert!(!request.contains("release-worker"));
                assert!(!request.contains("/disable"));
                writer.write_all(response.as_bytes()).await.unwrap();
            };
            let worker_id = WorkerId::new("worker/one");
            let client = async {
                if runtime_fault {
                    report_runtime_execution_failure(
                        path.to_str().unwrap(),
                        &worker_id,
                        42,
                        Some("owner&one"),
                    )
                    .await
                } else {
                    report_process_observation_failure(
                        path.to_str().unwrap(),
                        &worker_id,
                        42,
                        Some("owner&one"),
                    )
                    .await
                }
            };
            let (result, ()) = timeout(Duration::from_secs(2), async {
                tokio::join!(client, server)
            })
            .await
            .expect("admitted health reporting must terminate");
            assert_eq!(result.is_ok(), case == "valid", "{case}: {result:?}");
        }
    }

    #[tokio::test]
    async fn release_requires_complete_bounded_success_acknowledgement() {
        for (response, success) in [
            ("HTTP/1.1 200 OK\r\n".to_string(), true),
            ("HTTP/1.1 200 OK".to_string(), false),
            ("HTTP/1.1 500 Error\r\n".to_string(), false),
            ("H".repeat(MAX_DAEMON_STATUS_BYTES + 1), false),
        ] {
            let result =
                caller_fixture(response.into_bytes(), "POST /release-worker?", false).await;
            assert_eq!(result.is_ok(), success, "{result:?}");
        }
    }

    #[test]
    fn release_ack_budget_outlasts_ordinary_daemon_io() {
        let default = daemon_io_timeout_from(None);
        assert!(release_io_timeout_from(default) > default);
        assert_eq!(
            release_io_timeout_from(Duration::from_millis(100)),
            RELEASE_ACK_MIN_TIMEOUT
        );
        assert_eq!(
            release_io_timeout_from(Duration::from_secs(120)),
            Duration::from_secs(120)
        );
    }

    #[tokio::test]
    async fn release_ack_slower_than_ordinary_daemon_io_still_succeeds() {
        // A daemon stalled by host load acks after the 5s ordinary IO budget;
        // the finished build must not be failed closed for it.
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("ipc.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            BufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            tokio::time::sleep(daemon_io_timeout_from(None) + Duration::from_secs(1)).await;
            writer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        };
        let worker = WorkerId::new("ipc-test");
        let client = release_worker(
            path.to_str().unwrap(),
            &worker,
            1,
            Some(42),
            Some(0),
            None,
            None,
            None,
            None,
        );
        let (result, ()) = tokio::join!(client, server);
        result.expect("a slow but complete ack is an acknowledgement");
    }

    #[tokio::test]
    async fn release_carries_prelaunch_evidence_only_for_the_owned_refusal() {
        for (refused, owner) in [(false, Some("wrap")), (true, Some("wrap")), (true, None)] {
            let root = rch_common::testing::short_socket_dir();
            let path = root.path().join("ipc.sock");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                writer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
                request
            };
            let worker = WorkerId::new("ipc-test");
            let client = release_worker_with_fault(
                path.to_str().unwrap(),
                &worker,
                1,
                Some(42),
                Some(120),
                None,
                None,
                None,
                owner,
                ReleaseFaults {
                    prelaunch_refused: refused,
                    ..Default::default()
                },
            );
            let (result, request) = timeout(Duration::from_secs(2), async {
                tokio::join!(client, server)
            })
            .await
            .unwrap();
            result.unwrap();
            assert!(request.contains("&build_id=42"), "{request}");
            assert!(request.contains("&exit_code=120"), "{request}");
            assert_eq!(request.contains("&local_wrapper_id=wrap"), owner.is_some());
            assert_eq!(
                request.contains("&prelaunch_refused_v1=1"),
                refused && owner.is_some(),
                "{request}"
            );
        }
    }

    #[tokio::test]
    async fn release_carries_the_worker_fault_flag_only_when_set() {
        // Review of GH #81: the daemon withholds cache warmth for a failure
        // the hook blamed on the worker, so the flag must reach the wire.
        for (worker_fault, worker_disk_full, live_checkout_refused, source_busy) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (true, true, false, false),
            (true, false, true, false),
            (true, false, false, true),
        ] {
            let root = rch_common::testing::short_socket_dir();
            let path = root.path().join("ipc.sock");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                writer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
                request
            };
            let worker = WorkerId::new("ipc-test");
            let client = release_worker_with_fault(
                path.to_str().unwrap(),
                &worker,
                1,
                Some(42),
                Some(101),
                None,
                None,
                None,
                None,
                ReleaseFaults {
                    prelaunch_refused: false,
                    worker_fault,
                    worker_disk_full,
                    worker_disk_roots: &[],
                    live_checkout_refused,
                    source_busy,
                    source_topology_mismatch: None,
                    disk_peak_output_bytes: Some(21 * rch_common::BuildDiskBudget::GIB),
                    disk_peak_growth_bytes: None,
                    disk_raised_growth_bytes: worker_fault.then_some(7),
                    disk_growth_stopped: false,
                    disk_observation: None,
                    largest_process_bytes: worker_fault.then_some(8),
                    build_memory_bytes: worker_fault.then_some(9),
                },
            );
            let (result, request) = timeout(Duration::from_secs(2), async {
                tokio::join!(client, server)
            })
            .await
            .expect("release fixture must terminate");
            result.unwrap();
            assert!(
                request.contains("&disk_peak_output_bytes=22548578304"),
                "{request}"
            );
            assert!(
                request.starts_with("POST /release-worker?worker=ipc-test&slots=1&build_id=42"),
                "{request}"
            );
            assert_eq!(
                request.contains("&worker_fault=1"),
                worker_fault,
                "{request}"
            );
            assert_eq!(
                request.contains("&disk_raised_growth_bytes=7"),
                worker_fault,
                "{request}"
            );
            assert_eq!(
                request.contains("&largest_process_bytes=8&build_memory_bytes=9"),
                worker_fault,
                "{request}"
            );
            assert_eq!(
                request.contains("&worker_disk_full=1"),
                worker_disk_full,
                "{request}"
            );
            assert_eq!(
                request.contains("&worker_live_checkout_refused=1"),
                live_checkout_refused,
                "{request}"
            );
            assert_eq!(
                request.contains("&worker_source_busy=1"),
                source_busy,
                "{request}"
            );
        }
    }

    #[tokio::test]
    async fn failed_disk_release_keeps_growth_distinct_from_retained_output() {
        let gib = rch_common::BuildDiskBudget::GIB;
        for (build_id, growth) in [
            (Some(42), None),
            (Some(42), Some(0)),
            (Some(42), Some(2 * gib)),
            // Warm accounting can charge an unproven rewritten baseline twice.
            (Some(42), Some(164 * gib)),
            (None, Some(2 * gib)),
        ] {
            let root = rch_common::testing::short_socket_dir();
            let path = root.path().join("ipc.sock");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                writer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
                request
            };
            let worker = WorkerId::new("growth-worker");
            let client = release_worker_with_fault(
                path.to_str().unwrap(),
                &worker,
                1,
                build_id,
                Some(137),
                None,
                None,
                None,
                Some("growth-owner"),
                ReleaseFaults {
                    worker_fault: true,
                    disk_peak_output_bytes: Some(82 * gib),
                    disk_peak_growth_bytes: growth,
                    disk_growth_stopped: growth == Some(2 * gib),
                    ..Default::default()
                },
            );
            let (result, request) = timeout(Duration::from_secs(2), async {
                tokio::join!(client, server)
            })
            .await
            .expect("failed disk release fixture must terminate");
            result.unwrap();
            assert!(request.contains(&format!("&disk_peak_output_bytes={}", 82 * gib)));
            if let Some(growth) = growth.filter(|_| build_id.is_some()) {
                assert!(request.contains(&format!(
                    "&disk_peak_growth_bytes={growth}&disk_growth_stopped={}",
                    u8::from(growth == 2 * gib)
                )));
            } else {
                assert!(!request.contains("disk_peak_growth_bytes="), "{request}");
                assert!(!request.contains("disk_growth_stopped="), "{request}");
            }
            assert!(!request.contains("disk_observation="), "{request}");
        }
    }

    #[tokio::test]
    async fn failed_disk_release_rejects_contradictory_growth_before_connecting() {
        let gib = rch_common::BuildDiskBudget::GIB;
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("not-connected.sock");
        let worker = WorkerId::new("growth-worker");
        for case in 0..8 {
            let mut exit_code = Some(137);
            let mut faults = ReleaseFaults {
                worker_fault: true,
                disk_peak_output_bytes: Some(82 * gib),
                disk_peak_growth_bytes: Some(2 * gib),
                ..Default::default()
            };
            match case {
                0 => exit_code = Some(0),
                1 => exit_code = None,
                2 => exit_code = Some(130),
                3 => faults.worker_fault = false,
                4 => faults.disk_peak_output_bytes = None,
                5 => faults.disk_peak_output_bytes = Some(u64::MAX),
                6 => faults.disk_peak_growth_bytes = Some(u64::MAX),
                _ => faults.disk_peak_growth_bytes = Some(164 * gib + 1),
            }
            let error = release_worker_with_fault(
                path.to_str().unwrap(),
                &worker,
                1,
                Some(42),
                exit_code,
                None,
                None,
                None,
                Some("growth-owner"),
                faults,
            )
            .await
            .unwrap_err();
            assert!(
                error.to_string().contains("failed disk growth"),
                "{case}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn source_mode_selection_is_explicit_for_admission_retry_and_preview() {
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("isolated-topology.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let topology = rch_common::SourceTopology {
            canonical_root: "/data/tmp/rch".into(),
            alias_root: "/data/tmp/rch".into(),
        };
        let server = async {
            let mut observed = Vec::new();
            for _ in 0..9 {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                observed.push(request);
                writer
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"worker\":null,\"reason\":\"no_workers_configured\"}")
                    .await
                    .unwrap();
            }
            observed
        };
        let client = async {
            for intent in [
                SelectionQueryIntent::Admit,
                SelectionQueryIntent::Retry {
                    original_workers: &[],
                },
                SelectionQueryIntent::Preview,
            ] {
                // The last one is a clean overlay or a content receipt.
                let materialized = SourceMode {
                    cold_budget_only: true,
                    ..true.into()
                };
                for source_mode in [false.into(), true.into(), materialized] {
                    let response = query_daemon_with_mode(
                        path.to_str().unwrap(),
                        "project",
                        1,
                        0,
                        "make",
                        None,
                        RequiredRuntime::None,
                        CommandPriority::Normal,
                        None,
                        None,
                        Some("isolated-topology-wrapper"),
                        false,
                        &[],
                        false,
                        &[],
                        intent,
                        Some(&topology),
                        source_mode,
                    )
                    .await
                    .unwrap();
                    assert_eq!(response.reason, SelectionReason::NoWorkersConfigured);
                }
            }
        };
        let (observed, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        let encoded_topology = urlencoding_encode(&serde_json::to_string(&topology).unwrap());
        for (index, request) in observed.iter().enumerate() {
            assert!(
                request.contains(&format!("&source_topology={encoded_topology}")),
                "{request}"
            );
            assert_eq!(
                request.contains("&isolated_source=true"),
                index % 3 != 0,
                "{request}"
            );
            assert_eq!(request.contains("&dry_run=1"), index >= 6, "{request}");
            // A build that takes no warm disk budget may not invite one.
            assert_eq!(
                request.contains("&disk_observation_version="),
                index % 3 != 2,
                "{request}"
            );
        }
    }

    /// bd-8csrs: only a job whose estimate is the configured default asks
    /// rchd to fit it to the requested worker, on first admission and on a
    /// retry that pins the same worker. A stated count, a plain count
    /// and a compilation never do.
    #[tokio::test]
    async fn only_a_default_job_estimate_is_sent_as_fittable() {
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("job-default-cores.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let default_job = CoreRequest {
            cores: 4,
            job_default: true,
        };
        let stated_job = CoreRequest {
            cores: 4,
            job_default: false,
        };
        // (cores, job_mode, retry, marked)
        let cases = [
            (default_job, true, false, true),
            (default_job, true, true, true),
            (stated_job, true, false, false),
            (CoreRequest::from(4), true, false, false),
            (default_job, false, false, false),
        ];
        let server = async {
            let mut observed = Vec::new();
            for _ in 0..cases.len() {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                observed.push(request);
                writer
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"worker\":null,\"reason\":\"no_workers_configured\"}")
                    .await
                    .unwrap();
            }
            observed
        };
        let pin = [WorkerId::new("small")];
        let client = async {
            for (cores, job_mode, retry, _) in cases {
                let response = if retry {
                    query_daemon_with_mode(
                        path.to_str().unwrap(),
                        "project",
                        cores,
                        0,
                        "sh -c 'cargo test -j 1'",
                        None,
                        RequiredRuntime::None,
                        CommandPriority::Normal,
                        None,
                        None,
                        None,
                        false,
                        &pin,
                        job_mode,
                        &[],
                        SelectionQueryIntent::Retry {
                            original_workers: &pin,
                        },
                        None,
                        false,
                    )
                    .await
                } else {
                    query_daemon(
                        path.to_str().unwrap(),
                        "project",
                        cores,
                        0,
                        "sh -c 'cargo test -j 1'",
                        None,
                        RequiredRuntime::None,
                        CommandPriority::Normal,
                        None,
                        None,
                        None,
                        false,
                        &pin,
                        job_mode,
                        &[],
                        None,
                        false,
                    )
                    .await
                };
                assert_eq!(
                    response.unwrap().reason,
                    SelectionReason::NoWorkersConfigured
                );
            }
        };
        let (observed, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        for (request, (_, job_mode, _, marked)) in observed.iter().zip(cases) {
            assert!(request.contains("&cores=4&"), "{request}");
            assert_eq!(request.matches("&worker=small").count(), 1, "{request}");
            assert!(!request.contains("&preferred_workers="), "{request}");
            assert_eq!(request.contains("&job_mode=1"), job_mode, "{request}");
            assert_eq!(request.contains("&cores_default=1"), marked, "{request}");
        }
    }

    #[tokio::test]
    async fn isolated_source_selection_refuses_missing_or_shared_topology_before_connecting() {
        let shared = rch_common::SourceTopology::from_policy(&PathTopologyPolicy::default());
        for topology in [None, Some(&shared)] {
            let error = query_daemon(
                "/does-not-exist/isolated-selection.sock",
                "project",
                1,
                0,
                "make",
                None,
                RequiredRuntime::None,
                CommandPriority::Normal,
                None,
                None,
                None,
                false,
                &[],
                false,
                &[],
                topology,
                true,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("isolated source"), "{error:#}");
            assert!(error.downcast_ref::<DaemonError>().is_none());
            assert!(
                error
                    .downcast_ref::<SelectionOutcomeUnconfirmed>()
                    .is_none()
            );
        }
    }

    #[test]
    fn reported_classification_us_rounds_up_and_is_never_zero() {
        // rchd skips classification_us=0, which older clients sent unmeasured.
        assert_eq!(reported_classification_us(Duration::ZERO), 1);
        assert_eq!(reported_classification_us(Duration::from_nanos(1)), 1);
        assert_eq!(reported_classification_us(Duration::from_nanos(1_000)), 1);
        assert_eq!(reported_classification_us(Duration::from_nanos(1_001)), 2);
        assert_eq!(reported_classification_us(Duration::from_millis(6)), 6_000);
        assert_eq!(reported_classification_us(Duration::MAX), u64::MAX);
    }

    #[tokio::test]
    async fn source_topology_selection_and_release_carry_the_exact_mapping() {
        let root = rch_common::testing::short_socket_dir();
        let path = root.path().join("topology.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let topology = rch_common::SourceTopology {
            canonical_root: "/Users/builder/projects & research".into(),
            alias_root: "/dp".into(),
        };
        let mismatch = rch_common::SourceTopologyMismatch {
            topology: topology.clone(),
            detail: "canonical resolves to /Users/builder/projects & research; alias resolves to /data/projects".into(),
        };
        let worker = WorkerId::new("topology-worker");
        let server = async {
            let mut observed = Vec::new();
            for body in [
                "{\"worker\":null,\"reason\":\"source_topology_incompatible\"}",
                "{}",
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut request = String::new();
                BufReader::new(reader)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                observed.push(request);
                writer
                    .write_all(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes())
                    .await
                    .unwrap();
            }
            observed
        };
        let client = async {
            let response = query_daemon(
                path.to_str().unwrap(),
                "project",
                1,
                0,
                "make",
                None,
                RequiredRuntime::None,
                CommandPriority::Normal,
                None,
                None,
                Some("topology-wrapper"),
                false,
                std::slice::from_ref(&worker),
                false,
                &[],
                Some(&topology),
                false,
            )
            .await
            .unwrap();
            assert_eq!(response.reason, SelectionReason::SourceTopologyIncompatible);
            release_worker_with_fault(
                path.to_str().unwrap(),
                &worker,
                1,
                Some(42),
                Some(1),
                None,
                None,
                None,
                Some("topology-wrapper"),
                ReleaseFaults {
                    worker_fault: true,
                    source_topology_mismatch: Some(&mismatch),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        };
        let ((), observed) = timeout(Duration::from_secs(3), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        assert!(observed[0].contains(&format!(
            "&source_topology={}",
            urlencoding_encode(&serde_json::to_string(&topology).unwrap()),
        )));
        assert!(observed[1].contains(&format!(
            "&worker_source_topology_mismatch={}",
            urlencoding_encode(&serde_json::to_string(&mismatch).unwrap()),
        )));
        assert!(observed[1].contains("&local_wrapper_id=topology-wrapper&exit_code=1"));
        assert!(!observed[1].contains("worker_source_busy=1"));
    }

    #[tokio::test]
    async fn stalled_request_write_is_bounded_and_cancellation_stops_writing() {
        let (mut writer, mut peer) = tokio::io::duplex(16);
        let error = timeout(
            Duration::from_secs(1),
            write_daemon_request(&mut writer, &[b'x'; 4096], Duration::from_millis(20)),
        )
        .await
        .expect("write deadline must fire")
        .expect_err("an unread full pipe cannot finish the request");
        assert!(error.to_string().contains("request write timed out"));
        drop(writer);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, vec![b'x'; 16], "no detached writer may continue");
    }

    #[tokio::test]
    async fn partial_write_progress_does_not_reset_the_deadline() {
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let write = async {
            let result =
                write_daemon_request(&mut writer, &[b'x'; 4096], Duration::from_millis(30)).await;
            drop(writer);
            result
        };
        let drain = async {
            let mut count = 0;
            let mut byte = [0];
            while peer.read(&mut byte).await.unwrap() != 0 {
                count += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            count
        };
        let (result, received) =
            timeout(Duration::from_secs(2), async { tokio::join!(write, drain) })
                .await
                .expect("partial progress must not prolong a stalled dispatch");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("request write timed out")
        );
        assert!(received < 4096);
    }

    #[tokio::test]
    async fn response_limits_apply_without_newlines_or_eof() {
        let error = read_daemon_body(tokio::io::repeat(b'x'), Duration::from_secs(1), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeded"), "{error}");
        let error = read_daemon_ack(tokio::io::repeat(b'H'), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeded"), "{error}");
    }

    #[tokio::test]
    async fn body_and_header_limits_are_independent_and_checked_before_trimming() {
        let prefix = "HTTP/1.1 200 OK\r\n\r\n";
        let exact = format!("{prefix}{}", " ".repeat(MAX_DAEMON_BODY_BYTES));
        assert!(
            read_daemon_body(exact.as_bytes(), Duration::from_secs(1), false)
                .await
                .is_ok()
        );
        let oversized = format!("{exact} ");
        assert!(
            read_daemon_body(oversized.as_bytes(), Duration::from_secs(1), false)
                .await
                .is_err()
        );
        let headers = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n{{}}",
            "x".repeat(MAX_DAEMON_HEADER_BYTES)
        );
        assert!(
            read_daemon_body(headers.as_bytes(), Duration::from_secs(1), false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn status_failures_cannot_authorize_admission_or_acknowledge_release() {
        for status in ["HTTP/1.1 500 Error", "HTTP/1.1 503 Busy", "garbage 200 OK"] {
            let reply = format!("{status}\r\n\r\n{{\"admission_closed\":false}}");
            assert!(
                read_daemon_body(reply.as_bytes(), Duration::from_secs(1), true)
                    .await
                    .is_err()
            );
            assert!(
                read_daemon_ack(reply.as_bytes(), Duration::from_secs(1))
                    .await
                    .is_err()
            );
        }
        assert!(
            read_daemon_ack(b"HTTP/1.1 200 OK".as_slice(), Duration::from_secs(1))
                .await
                .is_err()
        );
        for reply in [
            "HTTP/1.1 200 OK\r\n\r\n{\"admission_closed\":false}",
            "HTTP/1.0 200 OK\n\n{\"admission_closed\":false}",
            "{\"admission_closed\":false}",
        ] {
            assert_eq!(
                read_daemon_body(reply.as_bytes(), Duration::from_secs(1), true)
                    .await
                    .unwrap(),
                "{\"admission_closed\":false}"
            );
        }
        let (reader, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        read_daemon_ack(reader, Duration::from_secs(1))
            .await
            .expect("a complete acknowledgement must not wait for peer EOF");
    }

    #[tokio::test]
    async fn silent_response_is_bounded_without_shortening_the_queue_policy() {
        let (reader, _peer) = tokio::io::duplex(16);
        let error = read_daemon_body(reader, Duration::from_millis(20), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("response timed out"));
        assert_eq!(
            daemon_response_timeout_for(false, false, None, None).budget,
            Duration::from_secs(30)
        );
        assert_eq!(
            daemon_response_timeout_for(true, false, None, None).budget,
            Duration::from_secs(330)
        );
        assert_eq!(
            daemon_response_timeout_for(true, false, Some("90"), Some("450")).budget,
            Duration::from_secs(90)
        );
    }
    #[tokio::test]
    async fn restart_admission_wait_reopens_tolerates_the_restart_gap_and_is_bounded() {
        use std::collections::VecDeque;
        // Real time with millisecond polls (rch does not enable tokio's test-util).
        async fn run(
            script: &[Option<bool>],
            bound_ms: u64,
        ) -> (RestartAdmissionWait, usize, usize) {
            run_after(false, script, bound_ms).await
        }
        async fn run_after(
            refused: bool,
            script: &[Option<bool>],
            bound_ms: u64,
        ) -> (RestartAdmissionWait, usize, usize) {
            let mut script: VecDeque<Option<bool>> = script.iter().copied().collect();
            let mut probes = 0;
            let mut waits = 0;
            let outcome = wait_for_restart_admission(
                || {
                    probes += 1;
                    let result = match script.pop_front().unwrap_or(Some(true)) {
                        Some(closed) => Ok(closed),
                        None => Err(anyhow::anyhow!("socket missing")),
                    };
                    std::future::ready(result)
                },
                refused,
                Duration::from_millis(bound_ms),
                Duration::from_millis(1),
                || {
                    waits += 1;
                    Ok(())
                },
            )
            .await
            .unwrap();
            (outcome, probes, waits)
        }
        // Open at once: no wait.
        assert_eq!(
            run(&[Some(false)], 60_000).await,
            (RestartAdmissionWait::Open, 1, 0)
        );
        // No daemon and no barrier seen: proceed as before (selection recovers).
        assert_eq!(
            run(&[None], 60_000).await,
            (RestartAdmissionWait::Open, 1, 0)
        );
        // Closed, daemon gone while it restarts, then open on the new daemon.
        assert_eq!(
            run(&[Some(true), Some(true), None, None, Some(false)], 60_000).await,
            (RestartAdmissionWait::Open, 5, 4)
        );
        // Never reopens: bounded. A busy host can stall longer than 20 ms
        // between two of these polls.
        let (outcome, probes, _) = run(&[], 500).await;
        assert_eq!(outcome, RestartAdmissionWait::StillClosed);
        assert!(probes >= 2, "{probes}");
        // A zero bound keeps the old fail-fast behaviour.
        assert_eq!(
            run(&[Some(true)], 0).await,
            (RestartAdmissionWait::StillClosed, 1, 0)
        );
        // The daemon refused this build and was gone before the first probe.
        assert_eq!(
            run_after(true, &[None, None, Some(false)], 60_000).await,
            (RestartAdmissionWait::Open, 3, 2)
        );
        // Refused, and admission is open again: ask at once, however short
        // the wait may be.
        assert_eq!(
            run_after(true, &[Some(false)], 0).await,
            (RestartAdmissionWait::Open, 1, 0)
        );
    }

    #[tokio::test]
    async fn restart_admission_wait_bounds_a_stalled_probe_after_observing_closed() {
        let mut probes = 0;
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_restart_admission(
                || {
                    probes += 1;
                    let first = probes == 1;
                    async move {
                        if first {
                            Ok(true)
                        } else {
                            std::future::pending::<anyhow::Result<bool>>().await
                        }
                    }
                },
                false,
                Duration::from_millis(100),
                Duration::ZERO,
                || Ok(()),
            ),
        )
        .await
        .expect("a later stalled probe must not outlive the admission wait budget")
        .unwrap();
        assert_eq!(outcome, RestartAdmissionWait::StillClosed);
        assert!((1..=2).contains(&probes));
    }

    #[tokio::test]
    async fn restart_admission_wait_stops_on_unrecorded_wait_ownership() {
        let mut probes = 0;
        let error = wait_for_restart_admission(
            || {
                probes += 1;
                std::future::ready(Ok(true))
            },
            false,
            Duration::from_secs(30),
            Duration::from_secs(1),
            || anyhow::bail!("durable heartbeat failed"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("durable heartbeat failed"));
        assert_eq!(
            probes, 1,
            "unrecorded ownership must stop before another wait"
        );
    }

    #[tokio::test]
    async fn report_repo_convergence_observation_frames_post_and_is_fail_open() {
        // Workers point TMPDIR deep into the pooled target directory; a socket
        // there exceeds sun_path (failed on hz4 in the 2.1.44 gate g6).
        let dir = rch_common::testing::short_socket_dir();
        let missing_sock = dir.path().join("missing.sock");
        let obs = rch_common::RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "worker-a".to_string(),
            build_id: 77,
            local_wrapper_id: "wrap-77".to_string(),
            daemon_incarnation: None,
            namespace: "canonical:/data/projects".to_string(),
            closure_key: "/data/projects/app".to_string(),
            closure_version: rch_common::compute_convergence_closure_version(
                &["/data/projects/app".to_string()],
                None,
            ),
            required_repos: vec!["/data/projects/app".to_string()],
            observed_repos: vec!["/data/projects/app".to_string()],
            missing_repos: Vec::new(),
            synced_count: 1,
            failed_count: 0,
            skipped_count: 0,
            duration_ms: 5,
            failure: None,
            observed_at_unix_ms: 1_770_000_000_000,
            report_seq: 2,
        };

        // Missing daemon socket must fail open without error.
        report_repo_convergence_observation(missing_sock.to_str().unwrap(), &obs)
            .await
            .expect("missing socket should fail open");

        // Real Unix socket listener verifies exact wire framing AND fail-open on 404.
        let sock = dir.path().join("rch.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix listener");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(&mut stream);
            let mut line1 = String::new();
            let mut line2 = String::new();
            reader.read_line(&mut line1).await.expect("read line1");
            reader.read_line(&mut line2).await.expect("read line2");
            assert_eq!(line1.trim(), "POST /repo-convergence/observe");
            let decoded: rch_common::RepoConvergenceObservationRequest =
                serde_json::from_str(line2.trim()).expect("valid JSON observation payload");
            assert_eq!(decoded.build_id, 77);
            assert_eq!(decoded.worker_id, "worker-a");
            assert_eq!(decoded.report_seq, 2);
            // Simulate an older daemon that does not know this endpoint.
            stream
                .write_all(b"HTTP/1.1 404 Not Found\r\n\r\n")
                .await
                .expect("write 404");
        });

        report_repo_convergence_observation(sock.to_str().unwrap(), &obs)
            .await
            .expect("older daemon 404 must still fail open");
        server.await.expect("server task completed");
    }

    #[test]
    fn derive_selection_convergence_scope_isolates_same_package_name_and_maps_alias() {
        let topology = rch_common::SourceTopology {
            canonical_root: "/data/projects".to_string(),
            alias_root: "/dp".to_string(),
        };

        // Nested subdir under /dp alias resolves to exact canonical project root.
        let alpha = derive_selection_convergence_scope(
            "common",
            Some(&topology),
            false,
            Some(Path::new("/dp/alpha/common/crates/sub")),
        )
        .expect("alpha/common scope");
        let beta = derive_selection_convergence_scope(
            "common",
            Some(&topology),
            false,
            Some(Path::new("/data/projects/beta/common")),
        )
        .expect("beta/common scope");
        assert_eq!(alpha.namespace, "canonical:/data/projects");
        assert_eq!(alpha.closure_key, "/data/projects/alpha/common");
        assert_eq!(beta.closure_key, "/data/projects/beta/common");
        assert_ne!(
            alpha.closure_key, beta.closure_key,
            "identical package names in different projects must stay distinct"
        );

        // Production project IDs (`<dir>-<8 hex of blake3(canonical_path)>`,
        // bd-t1jah) resolve cleanly for both canonical and alias cwds and
        // reject mismatched hashes for same-named directories.
        let canonical_repo = "/data/projects/remote_compilation_helper";
        let expected_hash = &blake3::hash(canonical_repo.as_bytes()).to_hex()[..8];
        let hashed_project = format!("remote_compilation_helper-{expected_hash}");
        let from_alias = derive_selection_convergence_scope(
            &hashed_project,
            Some(&topology),
            false,
            Some(Path::new("/dp/remote_compilation_helper/crates/sub")),
        )
        .expect("hashed project ID must resolve from alias subdir");
        assert_eq!(from_alias.namespace, "canonical:/data/projects");
        assert_eq!(from_alias.closure_key, canonical_repo);

        assert!(
            derive_selection_convergence_scope(
                "remote_compilation_helper-00000000",
                Some(&topology),
                false,
                Some(Path::new("/data/projects/remote_compilation_helper")),
            )
            .is_none(),
            "mismatched path hash must not bind to a different directory of the same name"
        );

        // Isolated builds get their own namespace so canonical drift never blocks them,
        // and still match hashed local project IDs even when `source_topology` points
        // at `remote_base`.
        let isolated_topo = rch_common::SourceTopology {
            canonical_root: "/data/tmp/rch".to_string(),
            alias_root: "/data/tmp/rch".to_string(),
        };
        let isolated = derive_selection_convergence_scope(
            "/data/tmp/rch/job-1",
            Some(&isolated_topo),
            true,
            None,
        )
        .expect("isolated scope");
        assert_eq!(isolated.namespace, "isolated:/data/tmp/rch");
        assert_eq!(isolated.closure_key, "/data/tmp/rch/job-1");

        let isolated_from_local = derive_selection_convergence_scope(
            &hashed_project,
            Some(&isolated_topo),
            true,
            Some(Path::new("/data/projects/remote_compilation_helper")),
        )
        .expect("isolated scope from local cwd + hashed project ID");
        assert_eq!(isolated_from_local.namespace, "isolated:/data/tmp/rch");
        assert_eq!(isolated_from_local.closure_key, canonical_repo);

        // Unrelated synthetic test project returns None rather than attaching cwd.
        assert!(
            derive_selection_convergence_scope(
                "synthetic-unrelated-project",
                Some(&topology),
                false,
                Some(Path::new("/data/projects/remote_compilation_helper")),
            )
            .is_none()
        );
        assert!(
            derive_selection_convergence_scope(
                "common",
                None,
                false,
                Some(Path::new("/dp/common"))
            )
            .is_none()
        );
    }
}
