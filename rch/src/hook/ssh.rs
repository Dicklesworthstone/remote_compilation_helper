//! Low-level SSH execution + remote topology-enforcement preflight for the hook.
//!
//! This submodule owns the offload pipeline's SSH primitives, extracted from
//! `hook.rs` per bead `remote_compilation_helper-zcecy.14`:
//!
//! - `run_offload_ssh_command` — the hardened executor for the offload flow's
//!   one-shot *control-plane* SSH commands (topology preflight, repo_updater
//!   closure convergence, and dependency-manifest verification). The build
//!   command itself does not go through here — it streams over a separate path
//!   (`transfer_orchestration`'s `execute_remote_streaming`). It takes a
//!   caller-supplied timeout and is hardened with `kill_on_drop` + concurrent
//!   stdout/stderr draining so a slow or hung worker can never leak a local
//!   `ssh` process or deadlock the child on a full pipe buffer.
//! - `ensure_worker_projects_topology` — runs the remote topology preflight that
//!   normalizes the worker's `/data/projects` ↔ `/dp` layout, plus its shell
//!   script builder `build_worker_projects_topology_cmd`.
//! - `should_skip_remote_preflight` — the mock-mode gate that short-circuits all
//!   remote preflight under test.
//! - `build_remote_shell_command` — quotes remote scripts for the login shell,
//!   or directly starts the Windows stdin-script reader.
//!
//! Naming note: this is deliberately distinct from
//! `commands::workers_setup::run_setup_ssh_command`, the simpler setup/probe
//! helper (fixed 10s connect timeout, plain `cmd.output()`). The two used to
//! share the name `run_worker_ssh_command`, which was a grep-navigation footgun.
//!
//! It reaches its support layer from the parent via `use super::*` (`WorkerConfig`,
//! `HookReporter`, `PathTopologyPolicy`, `mock`, the tokio `Command`/`timeout`
//! primitives, and the `rch_common` types). The three offload-pipeline entry
//! points (`run_offload_ssh_command`, `ensure_worker_projects_topology`,
//! `should_skip_remote_preflight`) are `pub(super)` so `hook` and its sibling
//! submodules (`transfer_orchestration`, `repo_updater`) can call them; the two
//! shell-script builders stay private to this module.

use super::daemon_ipc::ssh_transport::{DaemonSshLease, LeaseWatch};
use super::*;
use crate::transfer::WorkerPlatform;

/// A socket selects its already authenticated endpoint, regardless of the host
/// later supplied to `ssh`. Never lend it to a different worker configuration.
struct OffloadSshTransport {
    worker: WorkerConfig,
    /// Empty while an automatic connection is still opening.
    attachment: Arc<OnceLock<SshAttachment>>,
    /// Nobody asked for this connection, so commands may dial without it.
    automatic: bool,
    /// An automatic connection turned a command away. The rest dial directly.
    left: AtomicBool,
    lease: Option<LeaseWatch>,
}

/// The options that attach one command to an open connection.
struct SshAttachment {
    arguments: Vec<std::ffi::OsString>,
    shell_arguments: String,
}

impl SshAttachment {
    fn new(arguments: Vec<std::ffi::OsString>) -> anyhow::Result<Self> {
        Ok(Self {
            shell_arguments: transport_shell_arguments(&arguments)?,
            arguments,
        })
    }
}

impl OffloadSshTransport {
    fn new(
        worker: WorkerConfig,
        arguments: Vec<std::ffi::OsString>,
        lease: Option<LeaseWatch>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            worker,
            attachment: Arc::new(OnceLock::from(SshAttachment::new(arguments)?)),
            automatic: false,
            left: AtomicBool::new(false),
            lease,
        })
    }

    fn attachment(&self) -> Option<&SshAttachment> {
        self.attachment
            .get()
            .filter(|_| !self.left.load(Ordering::Relaxed))
    }

    fn matches(&self, worker: &WorkerConfig) -> bool {
        self.worker.id == worker.id
            && self.worker.host == worker.host
            && self.worker.user == worker.user
            && self.worker.identity_file == worker.identity_file
            && rch_common::declared_os(&self.worker.tags) == rch_common::declared_os(&worker.tags)
            && !WorkerPlatform::from_worker(worker).is_windows()
    }

    fn revoked(&self) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|lease| lease.lost_reason().is_some())
    }
}

/// Revocation is different from opting out. Keep an explicit transport that
/// cannot attach or dial, including from infallible rsync command builders.
/// These options precede every configured proxy and multiplexing option.
fn revoked_transport_arguments() -> Vec<std::ffi::OsString> {
    [
        "-S",
        "none",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPersist=no",
        "-o",
        "ProxyCommand=false",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "BatchMode=yes",
        "-T",
    ]
    .map(std::ffi::OsString::from)
    .to_vec()
}

fn transport_shell_arguments(arguments: &[std::ffi::OsString]) -> anyhow::Result<String> {
    arguments
        .iter()
        .map(|argument| {
            let value = argument
                .to_str()
                .context("SSH transport argument is not UTF-8")?;
            rch_common::ssh_utils::shell_escape_value(value)
                .context("SSH transport argument is not shell-safe")
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .map(|arguments| arguments.join(" "))
}

tokio::task_local! {
    /// Scoped to one complete dispatch, including its preparation cleanup.
    /// Spawned tasks drain existing pipes; they do not inherit this capability.
    static OFFLOAD_SSH_TRANSPORT: Option<OffloadSshTransport>;
}

/// The connection that a Unix dispatch shares among its commands. Zero turns
/// sharing off, and Windows workers never share.
fn owned_offload_ssh_options(
    worker: &WorkerConfig,
    transfer: &TransferConfig,
) -> Option<rch_common::ssh::SshOptions> {
    const AUTOMATIC_IDLE_SECS: u64 = 60;
    let idle = transfer
        .ssh_control_persist_secs
        .unwrap_or(AUTOMATIC_IDLE_SECS);
    if idle == 0 {
        return None;
    }
    if WorkerPlatform::from_worker(worker).is_windows() {
        return None;
    }
    Some(rch_common::ssh::SshOptions {
        connect_timeout: rch_common::timing::scale_duration(
            rch_common::ssh::SshOptions::default().connect_timeout,
        ),
        control_master: true,
        control_persist_idle: Some(Duration::from_secs(idle)),
        // Zero leaves the interval to the user's ssh configuration.
        server_alive_interval: Some(transfer.ssh_server_alive_interval_secs.unwrap_or(15))
            .filter(|secs| *secs > 0)
            .map(Duration::from_secs),
        ..Default::default()
    })
}

/// Share one connection among the commands of a dispatch without depending on
/// it. It opens while local preparation runs. A command that starts too early,
/// or after the connection is lost, or that the server refuses another session,
/// dials the worker itself, as every command does without sharing.
async fn with_automatic_offload_ssh<T>(
    worker: WorkerConfig,
    options: rch_common::ssh::SshOptions,
    operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let attachment = Arc::new(OnceLock::new());
    let context = OffloadSshTransport {
        worker: worker.clone(),
        attachment: Arc::clone(&attachment),
        automatic: true,
        left: AtomicBool::new(false),
        lease: None,
    };
    let (dispatch, dispatch_over) = tokio::sync::oneshot::channel::<()>();
    let opened = Arc::clone(&attachment);
    // Dropping the set aborts the task, also when this dispatch is cancelled.
    let mut connection = tokio::task::JoinSet::new();
    connection.spawn(async move {
        let mut client = rch_common::ssh::SshClient::new(worker, options);
        let transport = match client.connect().await {
            Ok(()) => client.external_transport(),
            Err(error) => Err(error),
        };
        let ready = transport.and_then(|transport| {
            let attachment = SshAttachment::new(transport.optional_arguments())?;
            Ok((attachment, transport))
        });
        match ready {
            Ok((attachment, transport)) => {
                let _ = opened.set(attachment);
                let _ = dispatch_over.await;
                transport.complete();
            }
            // The dispatch's own commands meet and report the same fault.
            Err(error) => debug!("No shared SSH connection for this dispatch: {error:#}"),
        }
        if let Err(error) = client.disconnect().await {
            warn!("Failed to finish shared SSH connection cleanup: {error:#}");
        }
    });
    let outcome = OFFLOAD_SSH_TRANSPORT.scope(Some(context), operation).await;
    drop(dispatch);
    // A connection that is still opening has no user left. Do not wait for it.
    if attachment.get().is_some() {
        connection.join_next().await;
    }
    outcome
}

/// Prefer a matching daemon-owned connection for an explicitly opted-in Unix
/// dispatch, keeping its lease through cancellation cleanup. Before receiving
/// a grant, unavailable pooling falls back to the dedicated foreground owner.
/// Neither path creates a background master or redials a lost capability.
/// Without a setting the dispatch shares a connection it does not depend on.
/// Borrowing the daemon's would end running builds whenever the daemon stops.
pub(super) async fn with_owned_offload_ssh<T>(
    worker: WorkerConfig,
    transfer: &TransferConfig,
    socket_path: &str,
    build_id: Option<u64>,
    local_wrapper_id: Option<&str>,
    operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let options = if crate::transfer::use_mock_transport(&worker)
        || !crate::commands::jobs::automatic_recovery_ssh_options().is_empty()
    {
        None
    } else {
        owned_offload_ssh_options(&worker, transfer)
    };
    let Some(options) = options else {
        return OFFLOAD_SSH_TRANSPORT.scope(None, operation).await;
    };
    if transfer.ssh_control_persist_secs.is_none() {
        return with_automatic_offload_ssh(worker, options, operation).await;
    }
    if let (Some(build_id), Some(local_wrapper_id)) = (build_id, local_wrapper_id) {
        use rch_common::ssh_transport_lease::{
            SSH_TRANSPORT_LEASE_ACQUIRE_TIMEOUT_MS, SSH_TRANSPORT_LEASE_VERSION,
            SshTransportEndpoint, SshTransportLeaseRequest,
        };
        let request = SshTransportLeaseRequest {
            version: SSH_TRANSPORT_LEASE_VERSION,
            build_id,
            local_wrapper_id: local_wrapper_id.to_owned(),
            endpoint: SshTransportEndpoint::from_worker(&worker),
            server_alive_interval_secs: transfer.ssh_server_alive_interval_secs.unwrap_or(15),
            idle_timeout_secs: transfer.ssh_control_persist_secs.unwrap_or_default(),
        };
        let budget = rch_common::timing::scale_duration(Duration::from_millis(
            SSH_TRANSPORT_LEASE_ACQUIRE_TIMEOUT_MS,
        ));
        if let Some(lease) = super::daemon_ipc::ssh_transport::acquire(socket_path, request, budget)
            .await
            .map_err(|error| {
                // A rejected or malformed grant cannot validate this admitted
                // owner. Preserve its reservation for exact-identity recovery;
                // the ordinary retry/fail-open path must not bypass rejection.
                error.context(crate::transfer::RemoteExecutionUnconfirmed)
            })?
        {
            return with_daemon_offload_ssh(worker, lease, operation).await;
        }
    }
    let mut client = rch_common::ssh::SshClient::new(worker.clone(), options);
    client
        .connect()
        .await
        .context("connect owned offload SSH transport")?;
    let transport = client.external_transport()?;
    let context = OffloadSshTransport::new(worker, transport.arguments()?, None)?;
    let outcome = OFFLOAD_SSH_TRANSPORT.scope(Some(context), operation).await;
    if outcome.is_ok() {
        transport.complete();
    } else {
        drop(transport);
    }
    // A cleanup problem cannot erase an already verified remote result. The
    // client's supervisor still owns, signals, and reaps its foreground child.
    if let Err(error) = client.disconnect().await {
        warn!("Failed to finish owned offload SSH cleanup: {error:#}");
    }
    outcome
}

/// Keep the IPC lease and its monitor alive through preparation, execution,
/// publication, and settlement. The daemon owns the pooled SSH child; a normal
/// finish releases only our active-use guard and leaves that child reusable.
pub(in crate::hook) async fn with_daemon_offload_ssh<T>(
    worker: WorkerConfig,
    lease: DaemonSshLease,
    operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let arguments = lease
        .arguments()
        .iter()
        .map(std::ffi::OsString::from)
        .collect::<Vec<_>>();
    let context = OffloadSshTransport::new(worker, arguments, Some(lease.watch()))?;
    let outcome = OFFLOAD_SSH_TRANSPORT.scope(Some(context), operation).await;
    if outcome.is_ok()
        && let Err(error) = lease.complete().await
    {
        // The verified payload/result is independent of whether the
        // daemon received our permission to reuse its transport.
        warn!("Could not confirm daemon SSH transport release: {error:#}");
    }
    outcome
}

/// Cancel only the inner pipeline on lease loss. The caller's preparation
/// settlement remains outside this future, so loss cannot skip durable cleanup.
/// A ready verified result wins a simultaneous disconnect; an error never
/// gains retry or local-fallback authority from that race.
pub(in crate::hook) async fn guard_offload_ssh_operation<T>(
    operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let lease = OFFLOAD_SSH_TRANSPORT
        .try_with(|context| context.as_ref().and_then(|context| context.lease.clone()))
        .ok()
        .flatten();
    let Some(lease) = lease else {
        return operation.await;
    };
    if let Some(reason) = lease.lost_reason() {
        return Err(anyhow::anyhow!(reason).context(crate::transfer::RemoteExecutionUnconfirmed));
    }
    tokio::pin!(operation);
    tokio::select! {
        biased;
        outcome = &mut operation => {
            match (outcome, lease.lost_reason()) {
                (Err(error), Some(reason)) => Err(error.context(reason).context(crate::transfer::RemoteExecutionUnconfirmed)),
                (outcome, _) => outcome,
            }
        }
        reason = lease.lost() => {
            Err(anyhow::anyhow!(reason).context(crate::transfer::RemoteExecutionUnconfirmed))
        }
    }
}

pub(crate) fn offload_ssh_transport_arguments(
    worker: &WorkerConfig,
) -> Option<Vec<std::ffi::OsString>> {
    // `-S` overrides even an earlier `-o ControlPath=none`, so automatic
    // recovery must bypass socket attachment rather than rely on option order.
    if !crate::commands::jobs::automatic_recovery_ssh_options().is_empty() {
        return None;
    }
    OFFLOAD_SSH_TRANSPORT
        .try_with(|context| {
            context
                .as_ref()
                .filter(|context| context.matches(worker))
                .and_then(|context| {
                    if context.revoked() {
                        Some(revoked_transport_arguments())
                    } else {
                        let attachment = context.attachment()?;
                        Some(attachment.arguments.clone())
                    }
                })
        })
        .ok()
        .flatten()
}

pub(crate) fn configure_offload_ssh_transport(
    command: &mut std::process::Command,
    worker: &WorkerConfig,
) {
    if let Some(arguments) = offload_ssh_transport_arguments(worker) {
        command.args(arguments);
    }
}

pub(crate) fn offload_ssh_transport_shell_arguments(worker: &WorkerConfig) -> Option<String> {
    if !crate::commands::jobs::automatic_recovery_ssh_options().is_empty() {
        return None;
    }
    OFFLOAD_SSH_TRANSPORT
        .try_with(|context| {
            context
                .as_ref()
                .filter(|context| context.matches(worker))
                .and_then(|context| {
                    if context.revoked() {
                        // Every argument is a fixed ASCII literal.
                        Some("-S none -o ControlMaster=no -o ControlPersist=no -o ProxyCommand=false -o ConnectionAttempts=1 -o BatchMode=yes -T".to_owned())
                    } else {
                        let attachment = context.attachment()?;
                        Some(attachment.shell_arguments.clone())
                    }
                })
        })
        .ok()
        .flatten()
}

/// `ssh` prints a line of its own when a server's `MaxSessions` or a dead
/// connection turns a command away, then dials the worker and runs it. Many
/// callers accept a result only if its stderr is empty. Remove such lines and
/// let the later commands of this dispatch dial at once.
pub(crate) fn leave_refused_ssh_sharing(stderr: &mut Vec<u8>) {
    let mut refused = 0;
    for line in stderr.split_inclusive(|byte| *byte == b'\n') {
        if !(line.starts_with(b"mux_client_") || line.starts_with(b"Control socket connect(")) {
            break;
        }
        refused += line.len();
    }
    if refused == 0 {
        return;
    }
    // A borrowed or configured connection forbids dialing. Its commands
    // failed, and these lines say why.
    let _ = OFFLOAD_SSH_TRANSPORT.try_with(|context| {
        if let Some(context) = context.as_ref().filter(|context| context.automatic) {
            debug!(
                "Leaving the shared SSH connection: {}",
                String::from_utf8_lossy(&stderr[..refused]).trim_end()
            );
            context.left.store(true, Ordering::Relaxed);
            stderr.drain(..refused);
        }
    });
}

#[cfg(test)]
pub(crate) async fn with_offload_ssh_arguments_for_test<F: std::future::Future>(
    worker: WorkerConfig,
    arguments: Vec<std::ffi::OsString>,
    operation: F,
) -> F::Output {
    let context = OffloadSshTransport::new(worker, arguments, None).expect("SSH fixture arguments");
    OFFLOAD_SSH_TRANSPORT.scope(Some(context), operation).await
}

/// Control evidence is valid only while its original deadline is open.
/// Tokio polls an operation before its timer, so a ready or non-yielding
/// operation also needs an elapsed-time check after it returns.
async fn control_timeout_at<T>(
    deadline: tokio::time::Instant,
    operation: impl std::future::Future<Output = T>,
) -> std::result::Result<T, ()> {
    if tokio::time::Instant::now() >= deadline {
        return Err(());
    }
    match tokio::time::timeout_at(deadline, operation).await {
        Ok(result) if tokio::time::Instant::now() < deadline => Ok(result),
        _ => Err(()),
    }
}

const MAX_OFFLOAD_SSH_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SOURCE_LOCK_READY_BYTES: usize = 4096;
const MAX_SOURCE_LOCK_OUTPUT_BYTES: usize = 64 * 1024;
const SOURCE_LOCK_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const SOURCE_LOCK_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);
const SOURCE_LOCK_HEARTBEAT_FRAME: &[u8] = b"RCH_SOURCE_LOCK_HEARTBEAT\n";
const SOURCE_LOCK_SESSION_READY: &str = "RCH_SOURCE_LOCK_SESSION_READY";
const REMOTE_SOURCE_AUTHORITY_LOCK_DIR: &str = "/var/tmp/rch-source-authority-locks";

/// The scaled wait for a source-ownership release acknowledgment.
fn source_release_budget() -> Duration {
    rch_common::timing::scale_duration(rch_common::timing::SOURCE_RELEASE_CLIENT_BUDGET)
}

/// The release channel ended without a verdict. Only the worker's durable
/// records can resolve it. A contradictory acknowledgement is a hard error.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct SourceReleaseInterrupted(String);

/// The scaled wait to take back a source lock whose holder session is gone.
fn source_reattach_budget() -> Duration {
    rch_common::timing::scale_duration(rch_common::timing::SOURCE_REATTACH_BUDGET)
}

// Observe cancellation without publishing retirement or changing ownership.
// The heartbeat supervisor remains responsible for transport liveness; this
// waiter only relinquishes kernel locks for this exact cancelled invocation.
const SOURCE_AUTHORITY_RELEASE_WAITER: &str = r#"
set -eu
if ! rch_wkr_locate; then
    printf '%s\n' 'RCH: source release wait failed: rch-wkr is not installed on this worker' >&2
    exit 73
fi
if ! rch_release_probe=$("$RCH_WKR" source-release probe </dev/null) \
    || [ "$rch_release_probe" != 'rch-wkr source-release v1' ]; then
    printf '%s\n' 'RCH: source release wait failed: deploy the matching rch-wkr with source-release support' >&2
    exit 73
fi
exec "$RCH_WKR" source-release wait "$@"
"#;
const SOURCE_AUTHORITY_SETTLEMENT: &str = r#"
set -eu
if ! rch_wkr_locate; then
    printf '%s\n' 'RCH_SOURCE_CANCELLATION_UNSETTLED rch-wkr is not installed on this worker' >&2
    exit 73
fi
if ! rch_settlement_probe=$("$RCH_WKR" source-settlement probe </dev/null) \
    || [ "$rch_settlement_probe" != 'rch-wkr source-settlement v1' ]; then
    printf '%s\n' 'RCH_SOURCE_CANCELLATION_UNSETTLED deploy the matching rch-wkr with source-settlement support' >&2
    exit 73
fi
exec "$RCH_WKR" source-settlement "$@"
"#;
// Every caller holds the pair flock; claim additionally holds the registry
// metadata mutex after checking its cancellation fences. Private same-directory
// writes prevent a failed write or killed initializer from truncating the last
// complete owner. A receipt is immutable and always durable before owner release.
// This helper never removes or repairs ambiguous records, nor grants source access.
const SOURCE_PAIR_CUSTODY: &str = r#"
if ! rch_wkr_locate; then
    printf '%s\n' 'RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED deploy rch-wkr with source-pair support' >&2
    exit 73
fi
if ! rch_pair_probe=$("$RCH_WKR" source-pair probe </dev/null) \
    || [ "$rch_pair_probe" != 'rch-wkr source-pair v1' ]; then
    printf '%s\n' 'RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED deploy the matching rch-wkr with source-pair support' >&2
    exit 73
fi
exec "$RCH_WKR" source-pair "$@"
"#;
const SOURCE_CLAIM_REGISTRY: &str = include_str!("source_claim_registry.sh");
const REMOTE_SOURCE_CLAIM_REGISTRY: &str = "/var/tmp/rch-source-authority-locks/claims-v1";
const LEGACY_SOURCE_CLAIM_REGISTRY: &str = "/tmp/rch-source-authority-locks/claims-v1";

/// A source grant binds both durable records and kernel locks to one worker
/// namespace. Old journals must discover this binding before changing either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceAuthorityNamespace {
    Current,
    Legacy,
}

impl SourceAuthorityNamespace {
    fn registry(self) -> &'static str {
        match self {
            Self::Current => REMOTE_SOURCE_CLAIM_REGISTRY,
            Self::Legacy => LEGACY_SOURCE_CLAIM_REGISTRY,
        }
    }

    fn lock_dir(self) -> &'static str {
        match self {
            Self::Current => REMOTE_SOURCE_AUTHORITY_LOCK_DIR,
            Self::Legacy => "/tmp/rch-source-authority-locks",
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Legacy => "legacy",
        }
    }

    pub(crate) fn activity_prefix(self, identity: &str, cleanup: bool) -> anyhow::Result<String> {
        source_authority_activity_prefix_for_mode(self.registry(), identity, cleanup)
    }
}

/// Keeps the worker-side advisory locks for a mutable Cargo source closure alive.
///
/// The remote holder waits for release input after acquiring every lock and
/// yields kernel locks when this exact grant is fenced for cancellation.
/// EOF/HUP also releases kernel locks but retains the ownership claim. Only
/// explicit, acknowledged retirement permits an overlapping future writer.
/// POSIX sessions also expire without client heartbeats; expiry retains every
/// durable claim and never terminates a separate compiler/rsync activity.
pub(super) struct RemoteSourceAuthorityLock {
    worker_id: WorkerId,
    child: Option<tokio::process::Child>,
    stdin: Option<tokio::process::ChildStdin>,
    stdout_drain: Option<tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
    stderr_drain: Option<tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
    heartbeat: Option<SourceLockHeartbeat>,
    release_request: Option<String>,
    pair_root: Option<String>,
    namespace: SourceAuthorityNamespace,
}

/// The single stdin writer serializes complete heartbeat/release frames. In
/// particular release must not abort a half-written heartbeat and concatenate
/// its suffix with a valid ownership-release request.
struct SourceLockHeartbeat {
    release: Option<tokio::sync::oneshot::Sender<Option<String>>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl SourceLockHeartbeat {
    fn start(mut stdin: tokio::process::ChildStdin, period: Duration) -> Self {
        use tokio::io::AsyncWriteExt as _;

        let (release, mut requested) = tokio::sync::oneshot::channel::<Option<String>>();
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    request = &mut requested => {
                        let request = request.map_err(|_| std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "source-lock heartbeat owner was dropped",
                        ))?;
                        if let Some(request) = request {
                            stdin.write_all(format!("{request}\n").as_bytes()).await?;
                        }
                        return stdin.shutdown().await;
                    }
                    _ = interval.tick() => {
                        stdin.write_all(SOURCE_LOCK_HEARTBEAT_FRAME).await?;
                        stdin.flush().await?;
                    }
                }
            }
        });
        Self {
            release: Some(release),
            task,
        }
    }

    async fn release(&mut self, request: Option<String>) -> anyhow::Result<()> {
        let sender = self
            .release
            .take()
            .ok_or_else(|| anyhow::anyhow!("source-lock release was already requested"))?;
        // If the receiver already failed, awaiting its task below preserves
        // the actual write error rather than substituting a channel error.
        let _ = sender.send(request);
        (&mut self.task).await??;
        Ok(())
    }
}

impl Drop for SourceLockHeartbeat {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// OpenSSH uses 255 for transport errors; a missing local exit status is
/// represented as -1. Neither proves that remote Cargo has stopped. A program
/// can exit 255 as well, for example with `exit(-1)`: `own_255` says that the
/// worker's records prove it did.
pub(super) fn proves_remote_completion(exit_code: i32, own_255: bool) -> bool {
    (0..255).contains(&exit_code) || (exit_code == 255 && own_255)
}

impl RemoteSourceAuthorityLock {
    #[cfg(all(test, target_os = "linux"))]
    pub(super) async fn interrupt_heartbeat_for_test(&mut self) {
        let task = &mut self.heartbeat.as_mut().expect("POSIX heartbeat").task;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(self.ensure_held().is_err());
    }

    pub(super) fn pair_token(&self) -> Option<&str> {
        self.release_request
            .as_deref()?
            .strip_prefix("RCH_SOURCE_PAIR_RELEASE:")
    }

    /// See [`proves_remote_completion`] for `own_255`.
    pub(super) fn ensure_execution_finished(
        &mut self,
        exit_code: i32,
        own_255: bool,
    ) -> anyhow::Result<()> {
        self.ensure_held()?;
        if !proves_remote_completion(exit_code, own_255) {
            anyhow::bail!(
                "source pair remains occupied: SSH execution exit {exit_code} does not prove remote completion"
            );
        }
        Ok(())
    }

    /// Fail closed if the lock-holder SSH process disappeared before Cargo starts.
    pub(super) fn ensure_held(&mut self) -> anyhow::Result<()> {
        if self
            .heartbeat
            .as_ref()
            .is_some_and(|heartbeat| heartbeat.task.is_finished())
        {
            anyhow::bail!(
                "source-authority heartbeat on {} ended; durable ownership remains fenced",
                self.worker_id,
            );
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("remote source-authority lock is not active"))?;
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "remote source-authority lock on {} exited before Cargo started: {}",
                self.worker_id,
                status
            );
        }
        Ok(())
    }

    /// Keep a live holder session so that its owner can release it directly.
    /// A lost one is dropped: its durable ownership stays on the worker, and
    /// only an exact reattachment may settle it.
    pub(super) fn if_held(mut self) -> Option<Self> {
        match self.ensure_held() {
            Ok(()) => Some(self),
            Err(error) => {
                tracing::debug!(worker = %self.worker_id, %error, "source holder is gone; reattaching");
                None
            }
        }
    }

    /// Release the locks after Cargo exits and prove the holder stayed healthy.
    /// The wait covers the worker's whole post-release window: on a loaded
    /// worker the release transaction queues behind the registry metadata
    /// mutex, and abandoning it fences ownership for recovery (bd-j77zi).
    pub(super) async fn release(self) -> anyhow::Result<()> {
        self.release_with_timeout(source_release_budget()).await
    }

    async fn release_with_timeout(mut self, budget: Duration) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt as _;

        let budget = budget.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
        let deadline = tokio::time::Instant::now()
            .checked_add(budget)
            .context("source-authority release deadline exceeds the clock range")?;
        let collect = async {
            if let Some(heartbeat) = self.heartbeat.as_mut() {
                heartbeat.release(self.release_request.clone()).await?;
            } else if let Some(request) = self.release_request.as_ref() {
                let stdin = self
                    .stdin
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("source ownership release stdin is missing"))?;
                stdin.write_all(format!("{request}\n").as_bytes()).await?;
            }
            drop(self.stdin.take());
            // Keep the child AND both handles in the guard until the whole
            // protocol finishes. Taking a JoinHandle would detach its reader
            // when this future times out or its caller stops waiting.
            let child = self
                .child
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("remote source-authority lock is not active"))?;
            let wait = async { Ok::<_, anyhow::Error>(child.wait().await?) };
            let (status, stdout, stderr) = tokio::try_join!(
                wait,
                join_lock_drain(self.stdout_drain.as_mut()),
                join_lock_drain(self.stderr_drain.as_mut()),
            )?;
            if !status.success() {
                let detail = format!(
                    "remote source-authority lock on {} exited unexpectedly: {}; stdout={}; stderr={}",
                    self.worker_id,
                    status,
                    String::from_utf8_lossy(&stdout).trim(),
                    String::from_utf8_lossy(&stderr).trim()
                );
                let expired = status.code() == Some(73)
                    && stderr
                        .split(|byte| *byte == b'\n')
                        .any(|line| line.starts_with(b"RCH_SOURCE_LOCK_RELEASE_TIMEOUT:"));
                if stdout.is_empty() && (status.code() == Some(255) || expired) {
                    return Err(SourceReleaseInterrupted(detail).into());
                }
                anyhow::bail!(detail);
            }
            if let Some(request) = self.release_request.as_ref()
                && stdout != format!("{request}\n").as_bytes()
            {
                anyhow::bail!(
                    "source ownership release acknowledgment missing on {}",
                    self.worker_id
                );
            }
            Ok(())
        };
        // A successful wait() does not imply EOF: descendants can retain the
        // pipes. The same deadline must cover the write, wait and BOTH drains.
        match control_timeout_at(deadline, collect).await {
            Ok(result) => result,
            Err(_) => Err(SourceReleaseInterrupted(format!(
                "timed out releasing remote source-authority lock on {}",
                self.worker_id
            ))
            .into()),
        }
    }
}

impl Drop for RemoteSourceAuthorityLock {
    fn drop(&mut self) {
        // Abort the writer before killing the transport. A cancelled caller
        // must not detach a task that keeps renewing remote source locks.
        drop(self.heartbeat.take());
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
        if let Some(task) = self.stdout_drain.take() {
            task.abort();
        }
        if let Some(task) = self.stderr_drain.take() {
            task.abort();
        }
    }
}

async fn join_lock_drain(
    task: Option<&mut tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
) -> anyhow::Result<Vec<u8>> {
    match task {
        Some(task) => Ok(task.await??),
        None => Ok(Vec::new()),
    }
}

fn source_authority_lock_path(root: &str) -> String {
    source_authority_lock_path_in(root, SourceAuthorityNamespace::Current)
}

fn source_authority_lock_path_in(root: &str, namespace: SourceAuthorityNamespace) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch.remote_source_authority_lock.v1\0");
    hasher.update(root.as_bytes());
    format!(
        "{}/{}.lock",
        namespace.lock_dir(),
        hasher.finalize().to_hex()
    )
}

fn source_authority_lock_paths(authority_roots: &[String]) -> Vec<String> {
    let mut roots = authority_roots.to_vec();
    roots.sort();
    roots.dedup();
    roots
        .into_iter()
        .map(|root| source_authority_lock_path(&root))
        .collect()
}

/// The canonical spelling `source_authority_lock_plan` demands: a trailing `/`,
/// doubled `/` and `.` components removed (bd-4d1hs).
///
/// A project path given as `/data/tmp/landing/c9-beads/` reached the durable
/// lease verbatim. The lock plan then refused it, the wrapper died before
/// preparing, and `rch jobs recover` refused the same recorded root forever, so
/// the slot reservation was never returned. Anything not merely mis-spelled
/// (relative, `..`, control bytes, non-UTF-8) is returned unchanged so the lock
/// plan still rejects it loudly.
pub(crate) fn canonical_source_authority_root(root: &str) -> String {
    let path = Path::new(root);
    if !path.is_absolute()
        || root.bytes().any(|byte| matches!(byte, b'\n' | b'\r' | 0))
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::Prefix(_)
            )
        })
    {
        return root.to_string();
    }
    path.components()
        .collect::<PathBuf>()
        .to_str()
        .map_or_else(|| root.to_string(), str::to_string)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceAuthorityLockSpec {
    path: String,
    shared: bool,
}

/// A full-tree writer must exclude writers of any subtree. Shared ancestor
/// locks make that conflict visible without serializing disjoint siblings.
/// Resolve the strongest mode before taking any lock: upgrades can deadlock.
fn source_authority_lock_plan(
    authority_roots: &[String],
    include_ancestors: bool,
) -> anyhow::Result<Vec<SourceAuthorityLockSpec>> {
    let mut roots = std::collections::BTreeMap::new();
    for root in authority_roots {
        let path = Path::new(root);
        let canonical = path.components().collect::<PathBuf>();
        anyhow::ensure!(
            path.is_absolute()
                && path.as_os_str() == canonical.as_os_str()
                && !root.bytes().any(|byte| matches!(byte, b'\n' | b'\r' | 0))
                && !path.components().any(|component| matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::Prefix(_)
                )),
            "source authority must be a canonical absolute path: {root:?}"
        );
        roots.insert(root.clone(), false);
        if include_ancestors {
            for ancestor in path.ancestors().skip(1) {
                roots
                    .entry(ancestor.to_string_lossy().into_owned())
                    .or_insert(true);
            }
        }
    }
    // Sort by canonical source paths, never by their lock-file hashes. Every
    // invocation then acquires overlapping sets in the same global order.
    Ok(roots
        .into_iter()
        .map(|(root, shared)| SourceAuthorityLockSpec {
            path: source_authority_lock_path(&root),
            shared,
        })
        .collect())
}

fn build_remote_source_authority_lock_cmd(
    lock_dir: &str,
    locks: &[SourceAuthorityLockSpec],
    ready_marker: &str,
) -> anyhow::Result<String> {
    if locks.is_empty() {
        anyhow::bail!("remote source-authority lock set must not be empty");
    }
    let mut seen = std::collections::HashSet::new();
    for lock in locks {
        let path = &lock.path;
        // The quoted here-document carries literal, one-lock-per-line data.
        // Absolute paths cannot equal its non-path delimiter. Keep the caller's
        // established canonical-root order; re-sorting hashes could deadlock
        // against older holders that acquire the same roots in that order.
        if !path.starts_with('/')
            || path.bytes().any(|byte| matches!(byte, b'\n' | b'\r' | 0))
            || !seen.insert(path)
        {
            anyhow::bail!("invalid or duplicate source-authority lock path: {path:?}");
        }
    }
    if ready_marker.is_empty()
        || ready_marker.len() >= MAX_SOURCE_LOCK_READY_BYTES
        || ready_marker
            .bytes()
            .any(|byte| matches!(byte, b'\n' | b'\r' | 0))
    {
        anyhow::bail!("invalid source-authority ready marker");
    }
    // The closure is data on fd 3, not an argument to SSH, sh, or flock.
    // The native holder execs the terminal with each acquired descriptor,
    // avoiding both E2BIG and one live flock process per root.
    // One descriptor per root is still necessary; exhaustion fails before
    // readiness and process exit releases every partially acquired lock.
    let holder = shell_escape::escape(crate::transfer::source_lock_holder_script().into());
    let records = locks
        .iter()
        .map(|lock| format!("{} {}", if lock.shared { "s" } else { "x" }, lock.path))
        .collect::<Vec<_>>()
        .join("\n");
    // Owner-only, as the reserve creates it: under a login umask of 002 a plain
    // mkdir leaves the folder group-writable, and the reserve then refuses it.
    Ok(format!(
        "set -e\n(umask 077; mkdir -p -- {directory})\nexec 3<<'RCH_SOURCE_LOCK_PATHS'\n{paths}\nRCH_SOURCE_LOCK_PATHS\nexec sh -c {holder} {holder} {count} {ready}",
        directory = shell_escape::escape(lock_dir.into()),
        paths = records,
        count = locks.len(),
        ready = shell_escape::escape(ready_marker.into()),
    ))
}

fn validate_source_identity(identity: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !identity.is_empty()
            && identity.len() <= 128
            && identity
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b'-'),
        "invalid durable source identity"
    );
    Ok(())
}

fn source_claim_roots(authority_roots: &[String]) -> anyhow::Result<(String, String)> {
    use sha2::{Digest as _, Sha256};
    anyhow::ensure!(!authority_roots.is_empty(), "empty durable source grant");
    source_authority_lock_plan(authority_roots, false)?;
    let mut roots = authority_roots.to_vec();
    roots.sort();
    roots.dedup();
    let roots = format!("{}\n", roots.join("\n"));
    anyhow::ensure!(roots.len() <= 32 * 1024 * 1024, "source grant is too large");
    // sha2 0.11 digests are hybrid-array `Array`s, which implement no
    // `LowerHex`; spell out the lowercase hex that `sha256sum` prints.
    let digest = Sha256::digest(roots.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok((roots, digest))
}

/// Reject an unusable intent before its durable journal can strand recovery.
/// Use the same identity and closure checks as remote acquisition; no path
/// normalization or new ownership authority is introduced here.
pub(super) fn validate_source_authority_intent(
    authority_roots: &[String],
    identity: &str,
) -> anyhow::Result<()> {
    validate_source_identity(identity)?;
    source_claim_roots(authority_roots)?;
    Ok(())
}

pub(super) fn source_registry_setup(registry: &str) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    // mkdir -p can create more than the final directory. Persist each new
    // directory entry bottom-up; replacing syncfs must not lose its implicit
    // ancestor barriers. '/.' follows legitimate ancestor aliases such as
    // Darwin's /tmp while the registry and record leaves remain no-follow.
    // All of this repeats before each claim, release and cancellation, so the
    // worker flushes only what it has not flushed before.
    let mut paths = ["released", "cancelled", "quarantine"]
        .map(|name| format!("{registry}/{name}"))
        .to_vec();
    paths.push(registry.to_owned());
    paths.extend(
        Path::new(registry)
            .ancestors()
            .skip(1)
            .map(|parent| parent.join(".").display().to_string()),
    );
    let borrowed: Vec<_> = paths.iter().map(String::as_str).collect();
    let setup = format!(
        "set -eu; umask 077; registry={registry}; \
         [ ! -L \"$registry\" ]; mkdir -p -- \"$registry\"; \
         for directory in \"$registry/released\" \"$registry/cancelled\" \"$registry/quarantine\"; do \
         [ ! -L \"$directory\" ]; mkdir -p -- \"$directory\"; done; \
         [ ! -L \"$registry/metadata.lock\" ]; {sync_registry};\n",
        registry = quote(registry),
        sync_registry = crate::transfer::directory_fsync_command(registry, &borrowed),
    );
    #[cfg(test)]
    {
        format!("{}{setup}", test_worker_default())
    }
    #[cfg(not(test))]
    {
        setup
    }
}

/// Local protocol fixtures use the matching build, while failure-injection
/// fixtures may deliberately supply a wrapper around that worker. Export the
/// default so setup, nested registry transactions and reserve payloads agree.
#[cfg(test)]
fn test_worker_default() -> String {
    format!(
        "if [ \"${{RCH_WKR_BIN+x}}\" != x ]; then RCH_WKR_BIN={}; fi; export RCH_WKR_BIN;\n",
        shell_escape::escape(tests::tree_rch_wkr().to_string_lossy()),
    )
}

/// Every recovery-reserve wrapper this module emits passes through here, so
/// unit tests run the rch-wkr built from this tree, never one a test host
/// happens to have installed, unless a fixture explicitly supplies a worker.
/// A wrapper packs its payload, so the `ssh` of a fixture that has lock folders
/// of its own cannot replace the paths in it. That happens here, before the
/// packing. Production wrappers are unchanged.
fn reserve_wrapper(wrap: fn(&str, &str) -> String, registry: &str, payload: &str) -> String {
    #[cfg(test)]
    {
        let own = |text: &str| match std::env::var(TEST_LOCK_FOLDERS) {
            Ok(folder) => text
                .replace(REMOTE_SOURCE_AUTHORITY_LOCK_DIR, &format!("{folder}/locks"))
                .replace(
                    SourceAuthorityNamespace::Legacy.lock_dir(),
                    &format!("{folder}/old-locks"),
                ),
            Err(_) => text.to_owned(),
        };
        format!(
            "( {}{} )",
            test_worker_default(),
            wrap(&own(registry), &own(payload))
        )
    }
    #[cfg(not(test))]
    {
        wrap(registry, payload)
    }
}

/// Names the folder below which a fixture keeps the worker's lock folders.
#[cfg(test)]
pub(super) const TEST_LOCK_FOLDERS: &str = "RCH_TEST_LOCK_FOLDERS";

/// Every entry point embeds the same locator, record helpers and transaction.
/// The registry's exact-file sync adapter must also exist in topology and
/// cancellation transactions, not only ordinary source admission.
pub(super) fn source_registry_script() -> String {
    let script = format!(
        "{}\n{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        rch_common::stale_target_reap::SOURCE_CLAIM_RECORD_HELPERS,
        SOURCE_CLAIM_REGISTRY,
    );
    #[cfg(test)]
    {
        format!("{}{script}", test_worker_default())
    }
    #[cfg(not(test))]
    {
        script
    }
}

fn source_registry_invocation(
    registry: &str,
    identity: &str,
    digest: &str,
    operation: &str,
) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let script = source_registry_script();
    let command = format!(
        "flock -x -- {lock} sh -c {script} rch-source-registry {registry} {identity} {digest} {operation}",
        lock = quote(&format!("{registry}/metadata.lock")),
        script = quote(&script),
        registry = quote(registry),
        identity = quote(identity),
        digest = quote(digest),
        operation = quote(operation),
    );
    if registry == LEGACY_SOURCE_CLAIM_REGISTRY {
        // Current admission and GC publish/read under the current metadata
        // mutex. Hold it before the legacy mutex throughout cleanup grants.
        format!(
            "env RCH_LEGACY_SOURCE_CLAIM_REGISTRY={peer} flock -x -- {lock} {command}",
            peer = quote(REMOTE_SOURCE_CLAIM_REGISTRY),
            lock = quote(&format!("{REMOTE_SOURCE_CLAIM_REGISTRY}/metadata.lock")),
        )
    } else if matches!(operation, "acquire" | "try-acquire" | "topology") {
        // Only the short grant transaction owns this shared lease. The source
        // holder's release waiter and compilation must never keep emergency
        // bytes unavailable to worker GC.
        reserve_wrapper(
            rch_common::recovery_reserve::admission_command,
            registry,
            &command,
        )
    } else {
        command
    }
}

fn source_registry_recovery_setup(registry: &str) -> String {
    let mut setup = String::new();
    if registry == LEGACY_SOURCE_CLAIM_REGISTRY {
        // Only initialize the shared mutex namespace; no current claim or
        // cancellation receipt may be manufactured for a legacy identity.
        setup.push_str(&source_registry_setup(REMOTE_SOURCE_CLAIM_REGISTRY));
    }
    setup.push_str(&source_registry_setup(registry));
    setup
}

fn source_authority_activity_prefix_at(registry: &str, identity: &str) -> anyhow::Result<String> {
    source_authority_activity_prefix_for_mode(registry, identity, false)
}

fn source_authority_activity_prefix_for_mode(
    registry: &str,
    identity: &str,
    cleanup: bool,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    // The active record is checked AFTER acquiring the activity lock. A queued
    // late rsync/exec therefore cannot cross a release or cancellation boundary.
    let check = "set -eu; registry=$1; token=$2; mode=$3; shift 3; \
         set -- \"$registry/$token.\"*.claim \"$@\"; claim=$1; shift; \
         [ ! -L \"$registry\" ] && [ ! -L \"$claim\" ] && [ -f \"$claim\" ] || \
         { echo 'RCH: source grant is not active' >&2; exit 73; }; \
         case \"${1-}\" in \"$registry/$token.\"*.claim) \
         echo 'RCH: duplicate source grant' >&2; exit 73;; esac; \
         name=${claim##*/}; digest=${name#*.}; digest=${digest%.claim}; \
         case \"$digest\" in *[!a-f0-9]*) exit 73;; esac; [ \"${#digest}\" -eq 64 ]; \
         actual=$(sha256sum -- \"$claim\"); [ \"${actual%% *}\" = \"$digest\" ] || \
         { echo 'RCH: source grant content changed' >&2; exit 73; }; \
         cancelling=\"$registry/$token.$digest.cancelling\"; \
         case \"$mode\" in active) \
         [ ! -e \"$cancelling\" ] && [ ! -L \"$cancelling\" ] || \
         { echo 'RCH: source grant is cancelling' >&2; exit 73; };; \
         cleanup) [ ! -L \"$cancelling\" ] && [ -f \"$cancelling\" ] && \
         cmp -s \"$claim\" \"$cancelling\" || \
         { echo 'RCH: source cleanup authority is absent' >&2; exit 73; };; \
         *) exit 73;; esac; exec \"$@\"";
    Ok(format!(
        "nohup flock -x -- {activity} sh -c {check} rch-source-activity {registry} {identity} {mode}",
        activity = quote(&format!("{registry}/{identity}.activity.lock")),
        check = quote(check),
        registry = quote(registry),
        identity = quote(identity),
        mode = if cleanup { "cleanup" } else { "active" },
    ))
}

/// Prefix an actual remote process, including rsync's server or `sh -s`, while
/// preserving stdin for its command/input protocol. A HUP-resistant flock
/// supervisor retains the lease even when the actual tool closes inherited FDs.
/// Activities using this prefix serialize with every upload: a surviving
/// writer cannot overlap a later verifier or compiler. Preparation failures
/// still cancel the token; flock ordering is not permission to retry an
/// uncertain mutator in place.
pub(crate) fn source_authority_activity_prefix(identity: &str) -> anyhow::Result<String> {
    source_authority_activity_prefix_at(REMOTE_SOURCE_CLAIM_REGISTRY, identity)
}

fn source_authority_upload_prefix_at(
    registry: &str,
    identity: &str,
    root: &str,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    source_authority_lock_plan(&[root.to_owned()], false)?;
    anyhow::ensure!(root != "/", "cannot upload the filesystem root");
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let launcher = format!(
        "{}\n\
         rch_wkr_locate || {{ echo 'RCH: source upload authority: native worker unavailable' >&2; exit 73; }}; \
         __rch_upload_probe=$(\"$RCH_WKR\" source-upload probe </dev/null) || \
         {{ echo 'RCH: source upload authority: native worker probe failed' >&2; exit 73; }}; \
         [ \"$__rch_upload_probe\" = 'rch-wkr source-upload v1' ] || \
         {{ echo 'RCH: source upload authority: incompatible native worker' >&2; exit 73; }}; \
         exec \"$RCH_WKR\" source-upload run \"$@\"",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
    );
    #[cfg(test)]
    let launcher = format!("{}{launcher}", test_worker_default());
    Ok(format!(
        "nohup sh -c {launcher} rch-source-upload {registry} {identity} {root}",
        launcher = quote(&launcher),
        registry = quote(registry),
        identity = quote(identity),
        root = quote(root),
    ))
}

/// Admit only an ordinary source receiver to concurrent, disjoint root upload.
/// Verification, execution, retrieval and cleanup must retain the exclusive
/// [`source_authority_activity_prefix`]. The remote check binds the destination
/// to the active grant and falls back to exclusive activity for path aliases.
pub(crate) fn source_authority_upload_prefix(identity: &str, root: &str) -> anyhow::Result<String> {
    source_authority_upload_prefix_at(REMOTE_SOURCE_CLAIM_REGISTRY, identity, root)
}

pub(crate) fn wrap_remote_source_activity(command: &str, identity: &str) -> anyhow::Result<String> {
    Ok(format!(
        "{} sh -c {}",
        source_authority_activity_prefix(identity)?,
        shell_escape::escape(command.into()),
    ))
}

/// Wait in the holder's foreground process tree. Cancellation relinquishes
/// kernel locks only; it never changes a claim or acknowledges source release.
/// The selector is a source digest or one canonical pair root, never the full
/// closure, so large grants do not become an exec argument.
fn source_release_waiter_command(
    mode: &str,
    registry: &str,
    identity: &str,
    selector: &str,
    release: &str,
) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let waiter = format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        SOURCE_AUTHORITY_RELEASE_WAITER,
    );
    #[cfg(test)]
    let waiter = format!("{}{waiter}", test_worker_default());
    // The waiter must return to this terminal: only the terminal may retire
    // durable ownership and acknowledge release after a successful wait.
    // Its fresh child shell receives the locator without consuming stdin.
    format!(
        "sh -c {waiter} rch-source-release {mode} {registry} {identity} {selector} {release}",
        waiter = quote(&waiter),
        mode = quote(mode),
        registry = quote(registry),
        identity = quote(identity),
        selector = quote(selector),
        release = quote(release),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_durable_source_authority_lock_cmd(
    lock_dir: &str,
    registry: &str,
    locks: &[SourceAuthorityLockSpec],
    authority_roots: &[String],
    identity: &str,
    operation: &str,
    ready_marker: &str,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    let (roots, digest) = source_claim_roots(authority_roots)?;
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let release = format!("RCH_SOURCE_AUTHORITY_RELEASE:{identity}");
    let transaction = source_registry_invocation(registry, identity, &digest, operation);
    let retirement = source_registry_invocation(registry, identity, &digest, "release");
    let terminal = format!(
        "set -eu; ready=$1; roots=$(cat <&4); exec 4<&-; \
         printf '%s\\n' \"$roots\" | {transaction}; \
         printf '%s\\n' \"$ready\"; {waiter}; \
         printf '%s\\n' \"$roots\" | flock -x -- {activity} {retirement}; \
         printf '%s\\n' {release}",
        waiter = source_release_waiter_command("source", registry, identity, &digest, &release),
        release = quote(&release),
        activity = quote(&format!("{registry}/{identity}.activity.lock")),
    );
    let base = if locks.is_empty() {
        // The only production caller with zero additional kernel locks already
        // owns its complete root through a validated live source-pair guard.
        format!(
            "exec 3</dev/null; exec sh -c {holder} {holder} 0 {ready}",
            holder = quote(&crate::transfer::source_lock_holder_script()),
            ready = quote(ready_marker),
        )
    } else {
        build_remote_source_authority_lock_cmd(lock_dir, locks, ready_marker)?
    };
    Ok(format!(
        "{}exec 4<<'RCH_SOURCE_CLAIM_ROOTS'\n{roots}RCH_SOURCE_CLAIM_ROOTS\n{base} {terminal}",
        source_registry_recovery_setup(registry),
        terminal = quote(&terminal),
    ))
}

fn source_intent_command(
    registry: &str,
    roots: &[String],
    identity: &str,
    operation: &str,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    let (roots, digest) = source_claim_roots(roots)?;
    let mut invocation = source_registry_invocation(registry, identity, &digest, operation);
    if matches!(operation, "cancel" | "finish-cancel") {
        invocation = format!(
            "flock -x -- {} {invocation}",
            shell_escape::escape(format!("{registry}/{identity}.activity.lock").into()),
        );
    }
    // Bash spills large heredocs to a regular file. Recovery must remain
    // callable after the build fills the worker, so stream the literal roots
    // through a builtin instead. Registry matching/hashed publication still
    // rejects incomplete input; no closure enters an external exec argument.
    let command = format!(
        "{}printf '%s' {roots} | {invocation}\n",
        source_registry_recovery_setup(registry),
        roots = shell_escape::escape(roots.into()),
    );
    if matches!(operation, "cancel" | "finish-cancel") {
        // Hold emergency storage before setup, activity and metadata locks.
        // Hard-linking the immutable closure avoids data allocation, but a
        // full filesystem can still need bytes for directories and barriers.
        // The finite RPC guardian owns every process inheriting this lease.
        Ok(reserve_wrapper(
            rch_common::recovery_reserve::recovery_command,
            registry,
            &command,
        ))
    } else {
        Ok(command)
    }
}

/// Pair the native namespace controller adapter with the shared worker locator.
pub(super) fn source_namespace_control_script() -> String {
    format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("source_namespace_control.sh"),
    )
}

/// Bound the worker process tree as well as the local SSH client. A client
/// timeout alone can leave a queued flock transaction that wakes much later
/// and publishes cancellation after its caller has gone. The controller
/// validates the exact finite reply only after draining its private group.
async fn run_source_metadata_rpc(
    worker: &WorkerConfig,
    command: &str,
    contract: &str,
    client_timeout: Duration,
) -> anyhow::Result<Output> {
    let controller = format!(
        "{}set -- {}\n{}",
        rch_common::timing::shell_prefix(),
        shell_escape::escape(contract.into()),
        source_namespace_control_script(),
    );
    run_offload_ssh_command_with_stdin(
        worker,
        &controller,
        command.as_bytes(),
        rch_common::timing::scale_duration(client_timeout),
    )
    .await
}

/// Probe whether a started remote execution is gone for good. Every activity
/// under a source grant (the build supervisor and its descendants) inherits
/// the grant's activity-lock descriptor, so while any of it lives the lock is
/// held. Holding that lock ourselves and still finding no completion receipt
/// proves the execution died without one and never will write it. A
/// registry that no longer exists (worker reboot cleared /tmp) proves the
/// same. Prints exactly one of RCH_EXEC_ACTIVE, RCH_EXEC_COMPLETED,
/// RCH_EXEC_LOST.
fn remote_execution_probe_script(
    registry: &str,
    identity: &str,
    receipt: &str,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    Ok(format!(
        "[ -d {registry} ] || {{ echo RCH_EXEC_LOST; exit 0; }}; \
         if flock -n -E 75 {lock} sh -c 'if [ -e \"$1\" ] || [ -L \"$1\" ]; then echo RCH_EXEC_COMPLETED; \
         else echo RCH_EXEC_LOST; fi' rch-exec-probe {receipt}; then :; \
         else status=$?; if [ \"$status\" -eq 75 ]; then echo RCH_EXEC_ACTIVE; \
         else exit \"$status\"; fi; fi",
        registry = quote(registry),
        lock = quote(&format!("{registry}/{identity}.activity.lock")),
        receipt = quote(receipt),
    ))
}

/// True only when the probe proves the execution is lost (see
/// [`remote_execution_probe_script`]). Active or newly completed executions
/// remain pending; malformed or failed probes remain errors so they cannot
/// bypass automatic recovery's failure backoff.
pub(super) async fn remote_execution_lost(
    worker: &WorkerConfig,
    identity: &str,
    receipt: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<bool> {
    let script = remote_execution_probe_script(namespace.registry(), identity, receipt)?;
    let output = run_offload_preflight_script(
        worker,
        &script,
        rch_common::timing::scale_duration(Duration::from_secs(15)),
    )
    .await?;
    parse_remote_execution_probe(&output)
}

fn parse_remote_execution_probe(output: &Output) -> anyhow::Result<bool> {
    anyhow::ensure!(
        output.status.success(),
        "remote execution probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match std::str::from_utf8(&output.stdout)
        .context("remote execution probe response is not UTF-8")?
        .trim()
    {
        "RCH_EXEC_LOST" => Ok(true),
        "RCH_EXEC_ACTIVE" | "RCH_EXEC_COMPLETED" => Ok(false),
        _ => anyhow::bail!("invalid remote execution probe response; ownership retained"),
    }
}

/// Reconcile an exact release after completed retrieval. This grants no source
/// read or mutation authority and must never substitute for strict recovery.
pub(super) async fn remote_source_authority_was_released(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<bool> {
    let command = source_intent_command(namespace.registry(), roots, identity, "released")?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_RELEASED",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot reconcile durable source release: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match output.stdout.as_slice() {
        b"released" => Ok(true),
        b"pending" => Ok(false),
        _ => anyhow::bail!("invalid durable source release response"),
    }
}

/// Locate an exact cancellation intent, including interruption before the
/// completed receipt. This proves only that normal activity is fenced. It
/// grants no source access and does not prove cleanup or source retirement;
/// recovery must independently establish those obligations before finishing
/// cancellation under the activity mutex.
pub(super) async fn remote_source_intent_has_cancellation(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<bool> {
    let command =
        source_intent_command(namespace.registry(), roots, identity, "cancellation-state")?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_CANCELLATION_STATE",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot locate durable source cancellation: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match output.stdout.as_slice() {
        b"cancellation" => Ok(true),
        b"pending" => Ok(false),
        _ => anyhow::bail!("invalid durable source cancellation state response"),
    }
}

/// Begin or resume cancellation of an owned persisted intent, draining normal
/// activity and fencing delayed acquisition. True retains the existing claim
/// for cleanup; false grants no source authority. The caller must prove either
/// pre-execution intent, exact execution completion/loss, or already completed
/// tree/pair retirement. Cleanup must finish before
/// `finish_cancel_remote_source_authority_intent`.
pub(super) async fn cancel_remote_source_authority_intent(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<bool> {
    let command = source_intent_command(namespace.registry(), roots, identity, "cancel")?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_CANCEL",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot cancel durable source intent: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match output.stdout.as_slice() {
        b"owned" => Ok(true),
        b"unowned" => Ok(false),
        _ => anyhow::bail!("invalid source intent cancellation response"),
    }
}

/// Remove the durable overlap blocker only after cancellation cleanup drains.
pub(super) async fn finish_cancel_remote_source_authority_intent(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<()> {
    let command = source_intent_command(namespace.registry(), roots, identity, "finish-cancel")?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_FINISHED",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot finish durable source cancellation: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn source_cancellation_settlement_command(
    registry: &str,
    legacy_registry: &str,
    roots: &[String],
    identity: &str,
    operation: &str,
    expected_namespace: &str,
) -> anyhow::Result<String> {
    validate_source_identity(identity)?;
    let (roots, digest) = source_claim_roots(roots)?;
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let transaction = source_registry_script();
    let coordinator = format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        SOURCE_AUTHORITY_SETTLEMENT,
    );
    #[cfg(test)]
    let coordinator = format!("{}{coordinator}", test_worker_default());
    let command = format!(
        "printf '%s' {roots} | sh -c {coordinator} rch-source-settlement {registry} {legacy} {identity} {digest} {transaction} {operation} {expected}\n",
        roots = quote(&roots),
        coordinator = quote(&coordinator),
        registry = quote(registry),
        legacy = quote(legacy_registry),
        identity = quote(identity),
        digest = quote(&digest),
        transaction = quote(&transaction),
        operation = quote(operation),
        expected = quote(expected_namespace),
    );
    if operation == "settle-cancel" {
        let selected = match expected_namespace {
            "current" => registry,
            "legacy" => legacy_registry,
            _ => anyhow::bail!("invalid terminal cancellation namespace"),
        };
        // The coordinator takes both namespaces' activity/metadata locks.
        // Borrow storage outside it, in the same order as cancel/finish-cancel.
        // Only the recorded namespace can supply storage; a legacy /tmp
        // registry must not borrow a reserve from another filesystem.
        Ok(reserve_wrapper(
            rch_common::recovery_reserve::recovery_command,
            selected,
            &command,
        ))
    } else {
        // Discovery remains read-only and cannot spend emergency storage.
        Ok(command)
    }
}

/// Discover exact legacy evidence without admitting activity or publishing
/// cancellation. The caller must checkpoint this binding before any mutation.
pub(super) async fn locate_remote_source_authority_namespace(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
) -> anyhow::Result<SourceAuthorityNamespace> {
    let command = source_cancellation_settlement_command(
        REMOTE_SOURCE_CLAIM_REGISTRY,
        LEGACY_SOURCE_CLAIM_REGISTRY,
        roots,
        identity,
        "locate",
        "",
    )?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_AUTHORITY_NAMESPACE",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot locate exact source ownership on {} (status {:?}): {}",
        worker.id,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    match output.stdout.as_slice() {
        b"RCH_SOURCE_AUTHORITY_NAMESPACE current\n" => Ok(SourceAuthorityNamespace::Current),
        b"RCH_SOURCE_AUTHORITY_NAMESPACE legacy\n" => Ok(SourceAuthorityNamespace::Legacy),
        _ => anyhow::bail!("invalid source ownership namespace response"),
    }
}

/// Observe an optional namespace for explicit recovery of an already retired
/// legacy lease. Confirmed absence grants no authority and must leave its
/// journal unchanged; malformed or ambiguous evidence remains an error.
/// Normal ownership recovery still uses the mandatory locator above.
pub(super) async fn discover_remote_source_authority_namespace(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
) -> anyhow::Result<Option<SourceAuthorityNamespace>> {
    let command = source_cancellation_settlement_command(
        REMOTE_SOURCE_CLAIM_REGISTRY,
        LEGACY_SOURCE_CLAIM_REGISTRY,
        roots,
        identity,
        "discover",
        "",
    )?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_AUTHORITY_DISCOVERY",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot discover terminal source ownership on {} (status {:?}): {}",
        worker.id,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    match output.stdout.as_slice() {
        b"RCH_SOURCE_AUTHORITY_DISCOVERY current\n" => Ok(Some(SourceAuthorityNamespace::Current)),
        b"RCH_SOURCE_AUTHORITY_DISCOVERY legacy\n" => Ok(Some(SourceAuthorityNamespace::Legacy)),
        b"RCH_SOURCE_AUTHORITY_DISCOVERY absent\n" => Ok(None),
        _ => anyhow::bail!("invalid terminal source ownership discovery response"),
    }
}

/// Settle cancellation metadata only after the caller has validated its exact
/// durable failed-result and source/tree/pair retirement evidence. Detached
/// recovery must retain its journal ownership across this call. Independent
/// worker activity/metadata locks and matching records are also required;
/// neither a terminal daemon lease nor a missing worker record grants authority.
/// The legacy registry participates because pre-migration recipes did not store
/// their registry location. Ambiguous cross-registry identity fails closed.
pub(super) async fn settle_remote_source_cancellation(
    worker: &WorkerConfig,
    roots: &[String],
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<()> {
    let command = source_cancellation_settlement_command(
        REMOTE_SOURCE_CLAIM_REGISTRY,
        LEGACY_SOURCE_CLAIM_REGISTRY,
        roots,
        identity,
        "settle-cancel",
        namespace.wire_name(),
    )?;
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_CANCELLATION_SETTLED",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success() && output.stdout.as_slice() == b"RCH_SOURCE_CANCELLATION_SETTLED\n",
        "cannot settle terminal source cancellation on {} (status {:?}): {}",
        worker.id,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    Ok(())
}

fn source_authority_lock_transport(
    platform: WorkerPlatform,
    remote_cmd: &str,
) -> (&'static str, Option<String>) {
    // Parse the entire compound command before executing any stdin consumer.
    // The pipe must remain OPEN afterward: durable source holders and source
    // pairs read their explicit release request from the same pipe.
    // An exec sh -c '<large script>' bootstrap would merely move E2BIG remotely.
    (
        source_script_reader(platform),
        Some(format!("{{\n{remote_cmd}\n}}\n")),
    )
}

/// Supervise only this session, including waits for hierarchy and metadata
/// locks. An expired session retains durable ownership; it cannot authorize
/// source cleanup or terminate an independently launched activity.
fn source_authority_live_session_command(remote_cmd: &str, idle: Duration) -> String {
    let holder = shell_escape::escape(crate::transfer::source_lock_holder_script().into());
    // Keep heredoc writers parented to the delivery shell. Exec would let
    // their normal exit reach the observer that must revoke on any SIGCHLD.
    // The explicit exit also prevents shell tail-exec or another stdin read.
    format!(
        "set -eu\nexec 3<<'RCH_SOURCE_LOCK_SESSION_PROGRAM'\n{remote_cmd}\nRCH_SOURCE_LOCK_SESSION_PROGRAM\n\
         sh -c {holder} {holder} --rch-session {seconds}\nexit $?",
        seconds = idle.as_secs(),
    )
}

/// Acquire sorted, worker-side locks for every mutable canonical source root.
/// One persistent SSH session owns the whole set, so separate coordinator
/// processes cannot overwrite any member of a Cargo closure while it compiles.
pub(super) async fn acquire_remote_source_authority_lock(
    worker: &WorkerConfig,
    authority_roots: &[String],
    source_pair: Option<&mut RemoteSourceAuthorityLock>,
    identity: &str,
    wait_timeout: Duration,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    source_authority_lock(
        worker,
        authority_roots,
        source_pair,
        identity,
        "acquire",
        wait_timeout,
        SourceAuthorityNamespace::Current,
    )
    .await
}

/// Reattach a persisted identical source grant; absent or released state never
/// creates ownership, including after a worker restart or an intervening writer.
pub(super) async fn recover_remote_source_authority_lock(
    worker: &WorkerConfig,
    authority_roots: &[String],
    source_pair: Option<&mut RemoteSourceAuthorityLock>,
    identity: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    source_authority_lock(
        worker,
        authority_roots,
        source_pair,
        identity,
        "recover",
        source_reattach_budget(),
        namespace,
    )
    .await
}

async fn source_authority_lock(
    worker: &WorkerConfig,
    authority_roots: &[String],
    source_pair: Option<&mut RemoteSourceAuthorityLock>,
    identity: &str,
    operation: &str,
    wait_timeout: Duration,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    // A validated clean-overlay pair already holds its container exclusively.
    // Its private descendants retain their exact locks; re-locking their parent
    // through another SSH session would deadlock against our own pair holder.
    // Derive this exception from the actual live pair, never a caller flag or
    // an unvalidated recovery-recipe path.
    let (include_ancestors, paired_root) = if let Some(pair) = source_pair {
        pair.ensure_held()?;
        anyhow::ensure!(
            pair.pair_token() == Some(identity) && pair.namespace == namespace,
            "source pair identity or namespace does not match the source grant"
        );
        let root = pair
            .pair_root
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("source pair has no bound root"))?;
        (false, Some(root.to_owned()))
    } else {
        (true, None)
    };
    let lock_roots = authority_roots
        .iter()
        .filter(|root| paired_root.as_ref() != Some(*root))
        .cloned()
        .collect::<Vec<_>>();
    let mut locks = source_authority_lock_plan(&lock_roots, include_ancestors)?;
    if namespace == SourceAuthorityNamespace::Legacy {
        for lock in &mut locks {
            let name = Path::new(&lock.path)
                .file_name()
                .context("source lock has no file name")?;
            lock.path = Path::new(namespace.lock_dir())
                .join(name)
                .display()
                .to_string();
        }
    }
    let ready_marker = format!("RCH_SOURCE_AUTHORITY_READY:{}", uuid::Uuid::new_v4());
    let remote_cmd = build_durable_source_authority_lock_cmd(
        namespace.lock_dir(),
        namespace.registry(),
        &locks,
        authority_roots,
        identity,
        operation,
        &ready_marker,
    )?;
    let mut guard =
        spawn_source_authority_lock(worker, &remote_cmd, &ready_marker, wait_timeout).await?;
    guard.release_request = Some(format!("RCH_SOURCE_AUTHORITY_RELEASE:{identity}"));
    guard.namespace = namespace;
    Ok(guard)
}

/// A reusable source path must remain unavailable after holder loss: the old
/// upload/build can outlive its control SSH connection. Only explicit release
/// after execution, retrieval and source retirement permits the next owner.
pub(super) async fn acquire_clean_overlay_source_pair(
    worker: &WorkerConfig,
    source_root: &str,
    token: &str,
    wait_timeout: Duration,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    validate_source_identity(token)?;
    let lock_path = source_authority_lock_paths(&[source_root.to_string()])
        .into_iter()
        .next()
        .expect("one source root produces one lock");
    let ready = format!("RCH_SOURCE_PAIR_READY:{token}");
    let release = format!("RCH_SOURCE_PAIR_RELEASE:{token}");
    let command =
        clean_overlay_source_pair_lock_command(&lock_path, source_root, token, &ready, &release);
    let (folder, attempt, worker_id) = (
        source_root.to_owned(),
        token.to_owned(),
        worker.id.to_string(),
    );
    let mut guard = wait_for_source_pair_predecessor(
        &worker.id,
        wait_timeout,
        rch_common::timing::scale_duration(SOURCE_PAIR_PREDECESSOR_WAIT),
        move || {
            crate::commands::jobs::source_folder_holder(
                &rch_common::job_identity::default_job_lease_directory(),
                &worker_id,
                &folder,
                &attempt,
            )
        },
        |remaining| spawn_source_authority_lock(worker, &command, &ready, remaining),
    )
    .await
    .map_err(|error| lost_before_upload(error, &worker.id))?;
    guard.release_request = Some(release);
    guard.pair_root = Some(source_root.to_owned());
    Ok(guard)
}

/// Acquiring a source pair and then its source roots is one wait for the
/// caller. Give both acquisitions the same notice deadline (bd-qt900).
pub(super) struct SourceWaitNotice<F> {
    at: tokio::time::Instant,
    notice: Option<F>,
}

impl<F: FnOnce()> SourceWaitNotice<F> {
    pub(super) fn new(notice: F) -> Self {
        Self {
            at: tokio::time::Instant::now() + Duration::from_secs(30),
            notice: Some(notice),
        }
    }

    pub(super) async fn during<T>(&mut self, work: impl std::future::Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        if self.notice.is_some() {
            if let Ok(done) = tokio::time::timeout_at(self.at, work.as_mut()).await {
                return done;
            }
            if let Some(notice) = self.notice.take() {
                notice();
            }
        }
        // Continue polling the original acquisition. Restarting it here
        // could lose a grant or reset its own timeout.
        work.await
    }
}

/// rch-wkr's exact `claim` refusal for a pair whose previous owner never
/// published `released` (rch-wkr/src/source_pair.rs).
const SOURCE_PAIR_UNFINISHED_OWNER: &str = "RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED stage=validation: \
     source pair has an unfinished owner; refusing reuse";
/// The same bound as an overlapping source owner's retirement (#105).
const SOURCE_PAIR_PREDECESSOR_WAIT: Duration = Duration::from_secs(60);
const SOURCE_PAIR_PREDECESSOR_POLL: Duration = Duration::from_secs(2);

/// A claim refuses while the pair's previous owner is unfinished: its holder
/// session ended before retirement (lost transport, or an attempt that failed
/// after claiming, such as a disk refusal), and only that owner's recovery may
/// settle the pair. Recovery usually follows within seconds. On trj a claim
/// that had waited 58 minutes for the pair lock was refused 11 s before the
/// previous owner's recovery released it (bd-d9w5j). So wait for that
/// recovery like an overlapping source owner (#105), inside the caller's
/// acquisition deadline. Every refused attempt has already dropped its remote
/// holder, so the recovery can take the pair lock between attempts. A
/// predecessor that outlives the wait is a busy source on this worker, not a
/// failed build. `holder` looks up meanwhile which job that is, for the error.
async fn wait_for_source_pair_predecessor<F, Fut>(
    worker_id: &WorkerId,
    wait_timeout: Duration,
    predecessor_wait: Duration,
    holder: impl FnOnce() -> Option<String> + Send + 'static,
    mut claim: F,
) -> anyhow::Result<RemoteSourceAuthorityLock>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<RemoteSourceAuthorityLock>>,
{
    use anyhow::Context as _;
    let deadline = tokio::time::Instant::now()
        .checked_add(wait_timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT))
        .context("source pair acquisition deadline exceeds the clock range")?;
    let mut predecessor_deadline = None;
    let mut holder = Some(holder);
    let mut found = None;
    let mut last_refusal = None;
    loop {
        // A recovery or competing claimant may take the flock between
        // probes. Do not give that second lock wait the full build timeout.
        let remaining = predecessor_deadline
            .unwrap_or(deadline)
            .saturating_duration_since(tokio::time::Instant::now());
        let error = match claim(remaining).await {
            Ok(guard) => return Ok(guard),
            Err(error) if error.is::<crate::transfer::SourcePairOccupied>() => error,
            Err(error) => refusal_before_timeout(error, last_refusal.take())?,
        };
        // A dispatcher can keep tens of thousands of journals, so the search
        // runs beside the wait and must never prolong it by much.
        if let Some(holder) = holder.take() {
            found = Some(tokio::task::spawn_blocking(holder));
        }
        let now = tokio::time::Instant::now();
        let wait_until = *predecessor_deadline.get_or_insert_with(|| {
            now.checked_add(predecessor_wait)
                .map_or(deadline, |until| until.min(deadline))
        });
        if now < wait_until {
            tokio::time::sleep(SOURCE_PAIR_PREDECESSOR_POLL.min(wait_until - now)).await;
        }
        if tokio::time::Instant::now() >= wait_until {
            let holder = match found.take() {
                Some(search) => timeout(SOURCE_PAIR_PREDECESSOR_POLL, search)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten(),
                None => None,
            };
            let holder = holder.map_or_else(String::new, |job| format!(". {job}"));
            return Err(error.context(crate::transfer::SourceAuthorityBusy(format!(
                "the previous owner of this source pair on {worker_id} did not finish \
                 retirement within the wait{holder}"
            ))));
        }
        last_refusal = Some(error);
    }
}

/// The end of a wait can cut its last probe off. That timeout says less than
/// the refusal before it, which named an unfinished owner, so go on with that
/// refusal and add the timeout to it. Any other error stands, and so does a
/// timeout that carries a storage fault of the worker.
pub(super) fn refusal_before_timeout(
    error: anyhow::Error,
    last_refusal: Option<anyhow::Error>,
) -> anyhow::Result<anyhow::Error> {
    match last_refusal {
        Some(refusal)
            if error.is::<crate::transfer::SourceAuthorityBusy>()
                && crate::transfer::find_remote_upload_disk_full(&error).is_none() =>
        {
            Ok(refusal.context(format!("{error:#}")))
        }
        _ => Err(error),
    }
}

/// Reattach only the recorded owner; never create or steal a source pair.
pub(super) async fn recover_clean_overlay_source_pair(
    worker: &WorkerConfig,
    source_root: &str,
    token: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    recover_clean_overlay_source_pair_with_mode(
        worker,
        source_root,
        token,
        SourcePairRecoveryMode::Normal,
        namespace,
    )
    .await
}

enum SourcePairRecoveryMode {
    Normal,
    CancellationCleanup,
}

async fn recover_clean_overlay_source_pair_with_mode(
    worker: &WorkerConfig,
    source_root: &str,
    token: &str,
    mode: SourcePairRecoveryMode,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    validate_source_identity(token)?;
    let lock_path = source_authority_lock_path_in(source_root, namespace);
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let ready = format!("RCH_SOURCE_PAIR_READY:{token}");
    let release = format!("RCH_SOURCE_PAIR_RELEASE:{token}");
    let script = format!(
        "set -eu; {recover}; printf '%s\\n' {ready}; {waiter}; \
         {retire}; printf '%s\\n' {release}",
        recover = source_pair_custody_command("recover", &lock_path, source_root, token),
        ready = quote(&ready),
        waiter = source_release_waiter_command(
            match mode {
                SourcePairRecoveryMode::Normal => "pair",
                // This guard was acquired to complete the cancellation.
                // Its existing fence must not discard the cleanup lock.
                SourcePairRecoveryMode::CancellationCleanup => "cleanup-pair",
            },
            namespace.registry(),
            token,
            &canonical_source_authority_root(source_root),
            &release,
        ),
        release = quote(&release),
        retire = source_pair_custody_command("release", &lock_path, source_root, token),
    );
    let command = format!(
        "exec flock -x {} sh -c {}",
        quote(&lock_path),
        quote(&script)
    );
    let mut guard =
        spawn_source_authority_lock(worker, &command, &ready, source_reattach_budget()).await?;
    guard.release_request = Some(release);
    guard.pair_root = Some(source_root.to_owned());
    guard.namespace = namespace;
    Ok(guard)
}

/// A build keeps the pair lock until it is done, so a job that died while it
/// waited for the pair would hold its slot and disk reservation for as long as
/// others build there. With an unowned intent whose only record is its
/// tombstone, the token can no longer claim the pair. If the owner record then
/// names another token, the answer is the same with and without the lock.
fn cancel_source_pair_intent_command(
    registry: &str,
    lock: &str,
    source_root: &str,
    token: &str,
) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let script = format!(
        "set -eu; registry={registry}; token={token}; \
         set -- \"$registry/$token.\"*.claim; active=$1; owned=0; \
         if [ \"$#\" -eq 1 ] && [ ! -L \"$active\" ] && [ -f \"$active\" ]; then \
         cancelling=${{active%.claim}}.cancelling; \
         [ ! -L \"$cancelling\" ] && [ -f \"$cancelling\" ]; \
         cmp -s \"$active\" \"$cancelling\"; owned=1; else \
         [ ! -e \"$active\" ] && [ ! -L \"$active\" ]; \
         set -- \"$registry/cancelled/$token.\"*.claim; \
         [ \"$#\" -eq 1 ] && [ ! -L \"$1\" ] && [ -f \"$1\" ]; fi; \
         if [ \"$owned\" -eq 1 ]; then {owned}; else {unowned}; fi",
        registry = quote(registry),
        token = quote(token),
        owned = source_pair_custody_command("cancel-owned", lock, source_root, token),
        unowned = source_pair_custody_command("cancel-unowned", lock, source_root, token),
    );
    let foreign = format!(
        "set -eu; registry={registry}; token={token}; owner={owner}; \
         set -- \"$registry/$token.\"*.claim; \
         [ \"$#\" -eq 1 ] && [ ! -e \"$1\" ] && [ ! -L \"$1\" ] || exit 1; \
         set -- \"$registry/cancelled/$token.\"*.claim; \
         [ \"$#\" -eq 1 ] && [ ! -L \"$1\" ] && [ -f \"$1\" ] || exit 1; \
         [ ! -L \"$owner\" ] && [ -f \"$owner\" ] || exit 1; \
         holder=$(cat -- \"$owner\") || exit 1; \
         case \"$holder\" in ''|\"$token\"|*[!0-9a-f-]*) exit 1 ;; esac",
        registry = quote(registry),
        token = quote(token),
        owner = quote(&format!("{lock}.owner")),
    );
    format!(
        "flock -n -E 75 -x -- {lock} sh -c {script} || {{ status=$?; \
         [ \"$status\" -eq 75 ] || exit \"$status\"; \
         if sh -c {foreign}; then printf unowned; \
         else exec flock -x -- {lock} sh -c {script}; fi; }}",
        lock = quote(lock),
        script = quote(&script),
        foreign = quote(&foreign),
    )
}

/// Once the source intent has been cancelled, acquire the old pair only when
/// it is still owned by that exact token. A missing/different owner yields no
/// source authority; the cancellation tombstone fences a delayed acquisition.
pub(super) async fn cancel_clean_overlay_source_pair_intent(
    worker: &WorkerConfig,
    source_root: &str,
    token: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<Option<RemoteSourceAuthorityLock>> {
    validate_source_identity(token)?;
    let command = cancel_source_pair_intent_command(
        namespace.registry(),
        &source_authority_lock_path_in(source_root, namespace),
        source_root,
        token,
    );
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_CANCEL",
        // The worker itself allows up to 18 s. A shorter wait loses its answer.
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot reconcile cancelled source pair on {} (status {:?}): {}",
        worker.id,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    match output.stdout.as_slice() {
        b"owned" => Ok(Some(
            recover_clean_overlay_source_pair_with_mode(
                worker,
                source_root,
                token,
                SourcePairRecoveryMode::CancellationCleanup,
                namespace,
            )
            .await?,
        )),
        b"unowned" => Ok(None),
        _ => anyhow::bail!("invalid cancelled source-pair response"),
    }
}

/// Reconcile only an exact-token release receipt while holding the pair lock.
/// Consumed by retirement retry after a lost release acknowledgement.
pub(super) async fn clean_overlay_source_pair_was_released(
    worker: &WorkerConfig,
    source_root: &str,
    token: &str,
    namespace: SourceAuthorityNamespace,
) -> anyhow::Result<bool> {
    let lock_path = source_authority_lock_path_in(source_root, namespace);
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let script = source_pair_custody_command("released", &lock_path, source_root, token);
    let command = format!("flock -x {} sh -c {}", quote(&lock_path), quote(&script));
    let output = run_source_metadata_rpc(
        worker,
        &command,
        "RCH_SOURCE_INTENT_RELEASED",
        Duration::from_secs(30),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "cannot verify source-pair release receipt on {} (status {:?}): {}",
        worker.id,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    match output.stdout.as_slice() {
        b"released" => Ok(true),
        b"pending" => Ok(false),
        _ => anyhow::bail!("invalid source-pair release response"),
    }
}

fn source_pair_custody_command(
    operation: &str,
    lock_path: &str,
    source_root: &str,
    token: &str,
) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let owner = format!("{lock_path}.owner");
    let receipt = format!(
        "{lock_path}.released-{}",
        blake3::hash(token.as_bytes()).to_hex()
    );
    let program = format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        SOURCE_PAIR_CUSTODY,
    );
    #[cfg(test)]
    let program = format!("{}{program}", test_worker_default());
    format!(
        "sh -c {program} rch-source-pair {operation} {owner} {receipt} {token} {root}",
        program = quote(&program),
        operation = quote(operation),
        owner = quote(&owner),
        receipt = quote(&receipt),
        token = quote(token),
        root = quote(source_root),
    )
}

fn clean_overlay_source_pair_lock_command(
    lock_path: &str,
    source_root: &str,
    token: &str,
    ready: &str,
    release: &str,
) -> String {
    let quote = |value: &str| shell_escape::escape(value.into()).into_owned();
    let creation = format!(
        "set -eu; token={token}; registry={registry}; \
         for cancelled in \"$registry/cancelled/$token.\"*.claim \"$registry/$token.\"*.cancelling; do \
         if [ -e \"$cancelled\" ] || [ -L \"$cancelled\" ]; then \
         echo 'RCH: source pair intent was cancelled' >&2; exit 1; fi; done; \
         {claim}",
        token = quote(token),
        registry = quote(REMOTE_SOURCE_CLAIM_REGISTRY),
        claim = source_pair_custody_command("claim", lock_path, source_root, token),
    );
    let creation = reserve_wrapper(
        rch_common::recovery_reserve::admission_command,
        REMOTE_SOURCE_CLAIM_REGISTRY,
        &format!(
            "flock -x -- {} sh -c {}",
            quote(&format!("{REMOTE_SOURCE_CLAIM_REGISTRY}/metadata.lock")),
            quote(&creation),
        ),
    );
    let script = format!(
        "{setup}{creation}; \
         printf '%s\\n' {ready}; {waiter}; {retire}; printf '%s\\n' {release}",
        ready = quote(ready),
        waiter = source_release_waiter_command(
            "pair",
            REMOTE_SOURCE_CLAIM_REGISTRY,
            token,
            &canonical_source_authority_root(source_root),
            release,
        ),
        release = quote(release),
        setup = source_registry_setup(REMOTE_SOURCE_CLAIM_REGISTRY),
        retire = source_pair_custody_command("release", lock_path, source_root, token),
    );
    // Often the first command to need the folder; see
    // `build_remote_source_authority_lock_cmd` for the umask.
    format!(
        "(umask 077; mkdir -p -- {}) && exec flock -x {} sh -c {}",
        quote(REMOTE_SOURCE_AUTHORITY_LOCK_DIR),
        quote(lock_path),
        quote(&script),
    )
}

/// SSH to a worker process that lives as long as this session. The caller adds
/// the remote command.
fn live_session_ssh(worker: &WorkerConfig) -> Command {
    let identity_file = shellexpand::tilde(&worker.identity_file);
    let mut cmd = Command::new("ssh");
    crate::commands::jobs::configure_automatic_recovery_ssh(&mut cmd);
    configure_offload_ssh_transport(cmd.as_std_mut(), worker);
    cmd.arg("-o").arg("BatchMode=yes");
    cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");
    cmd.arg("-o").arg(format!(
        "ConnectTimeout={}",
        rch_common::timing::ceil_seconds(rch_common::timing::scale_duration(Duration::from_secs(
            10
        ),))
    ));
    cmd.arg("-o").arg("ServerAliveInterval=10");
    cmd.arg("-o").arg("ServerAliveCountMax=3");
    cmd.arg("-i").arg(identity_file.as_ref());
    if let Some(opts) = rch_common::ssh_utils::identities_only_args(identity_file.as_ref()) {
        cmd.args(opts);
    }
    cmd.arg(format!("{}@{}", worker.user, worker.host));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

/// Room for one build that its worker holds while the source uploads
/// (bd-xehux.3). Dropping this ends the worker's process and frees the room,
/// unless the build has taken it over by then.
pub(crate) struct RoomHold {
    name: serde_json::Value,
    held: Arc<std::sync::atomic::AtomicBool>,
    watch: tokio::task::JoinHandle<()>,
    _heartbeat: SourceLockHeartbeat,
    _session: tokio::process::Child,
}

impl RoomHold {
    /// What the build's supervisor on the worker needs to take the room over.
    pub(crate) fn name(&self) -> serde_json::Value {
        self.name.clone()
    }

    /// Whether the worker still holds the room, for the build's heartbeats.
    pub(crate) fn held(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.held)
    }
}

impl Drop for RoomHold {
    fn drop(&mut self) {
        self.watch.abort();
        self.held.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// How long a build waits for the answer before it uploads without held room.
/// The worker allows its own admission a few seconds.
const ROOM_HOLD_WAIT: Duration = Duration::from_secs(20);

/// Hold `pipeline`'s room on `worker`. The only error is the worker's typed
/// refusal, before anything was uploaded. Every other trouble gives `None`:
/// the worker's check before the launch decides then, as it always does.
pub(super) async fn hold_worker_room(
    worker: &WorkerConfig,
    pipeline: &crate::transfer::TransferPipeline,
) -> anyhow::Result<Option<RoomHold>> {
    let Some(command) = pipeline.room_hold_command() else {
        return Ok(None);
    };
    let mut ssh = live_session_ssh(worker);
    ssh.arg(build_remote_shell_command(
        WorkerPlatform::from_worker(worker),
        &command,
    ));
    await_room_hold(ssh, &worker.id, pipeline).await
}

/// The part of [`hold_worker_room`] after the connection. `session` has pipes
/// for its three streams.
pub(crate) async fn await_room_hold(
    mut session: Command,
    worker_id: &WorkerId,
    pipeline: &crate::transfer::TransferPipeline,
) -> anyhow::Result<Option<RoomHold>> {
    use crate::transfer::RoomHoldAnswer;
    use std::sync::atomic::{AtomicBool, Ordering};

    let deadline = tokio::time::Instant::now() + rch_common::timing::scale_duration(ROOM_HOLD_WAIT);
    let mut session = match session.spawn() {
        Ok(session) => session,
        Err(error) => {
            debug!("cannot ask {worker_id} to hold room: {error}");
            return Ok(None);
        }
    };
    let (Some(stdin), Some(stdout), Some(stderr)) = (
        session.stdin.take(),
        session.stdout.take(),
        session.stderr.take(),
    ) else {
        return Ok(None);
    };
    let heartbeat = SourceLockHeartbeat::start(stdin, SOURCE_LOCK_HEARTBEAT_INTERVAL);
    let mut stdout = tokio::io::BufReader::new(stdout);
    let answer = control_timeout_at(deadline, async {
        // A shell profile may print something first.
        for _ in 0..32 {
            let mut line = String::new();
            if read_source_lock_frame(&mut stdout, &mut line).await? == 0 {
                break;
            }
            match pipeline.parse_room_hold(worker_id, &line) {
                RoomHoldAnswer::None => {}
                answer => return Ok(answer),
            }
        }
        Ok::<_, std::io::Error>(RoomHoldAnswer::None)
    })
    .await;
    let name = match answer {
        Ok(Ok(RoomHoldAnswer::Held(name))) => name,
        Ok(Ok(RoomHoldAnswer::Refused(refusal))) => return Err(refusal),
        other => {
            // Older workers end here with "invalid build supervisor mode".
            let _ = session.start_kill();
            let said = timeout(
                Duration::from_secs(1),
                crate::transfer::read_bounded_output_stream(stderr, MAX_SOURCE_LOCK_OUTPUT_BYTES),
            )
            .await;
            debug!(
                worker = %worker_id,
                answer = ?other,
                "no room held during the upload: {}",
                match said {
                    Ok(Ok(bytes)) => String::from_utf8_lossy(&bytes).trim().to_owned(),
                    _ => String::new(),
                }
            );
            return Ok(None);
        }
    };
    let held = Arc::new(AtomicBool::new(true));
    let watched = Arc::clone(&held);
    let watch = tokio::spawn(async move {
        // The worker's process says no more. It ends when the build has the
        // room, and with the connection. Something else in the session may
        // keep stderr open for longer.
        let ended = async {
            let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await;
            watched.store(false, Ordering::Relaxed);
        };
        let _ = tokio::join!(
            ended,
            crate::transfer::read_bounded_output_stream(stderr, MAX_SOURCE_LOCK_OUTPUT_BYTES),
        );
    });
    Ok(Some(RoomHold {
        name,
        held,
        watch,
        _heartbeat: heartbeat,
        _session: session,
    }))
}

/// How often a step opens its connection if the worker's ssh server drops it.
const DROPPED_LOGIN_TRIES: u32 = 3;

/// Run `attempt`, and again if the worker's ssh server dropped the connection
/// before login. It does that when too many sessions open at once, and nothing
/// ran on the worker then (bd-bwf18). A worker that does not answer at all is
/// not tried again, because every try can take the whole connect timeout.
async fn repeat_dropped_login<T, Fut>(
    budget: Duration,
    mut attempt: impl FnMut(Duration) -> Fut,
) -> anyhow::Result<T>
where
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let start = tokio::time::Instant::now();
    let mut remaining = budget;
    let mut tries = 1;
    loop {
        let result = attempt(remaining).await;
        let dropped = result.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<crate::transfer::SshNeverLoggedIn>()
                .is_some_and(|lost| lost.0.contains("kex_exchange_identification: "))
        });
        let delay = Duration::from_millis(500) * tries;
        remaining = budget.saturating_sub(start.elapsed() + delay);
        if !dropped || tries == DROPPED_LOGIN_TRIES || remaining.is_zero() {
            return result;
        }
        tokio::time::sleep(delay).await;
        tries += 1;
    }
}

/// Name a failed login in a step before the source upload, so that the build may
/// go to another worker. Only those steps may call this. Later, the same failure
/// says nothing about the build.
pub(super) fn lost_before_upload(error: anyhow::Error, worker_id: &WorkerId) -> anyhow::Error {
    if error.is::<crate::transfer::SshNeverLoggedIn>() {
        error.context(crate::transfer::ConnectionLostBeforeUpload(
            worker_id.to_string(),
        ))
    } else {
        error
    }
}

async fn spawn_source_authority_lock(
    worker: &WorkerConfig,
    remote_cmd: &str,
    ready_marker: &str,
    wait_timeout: Duration,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    repeat_dropped_login(wait_timeout, |remaining| {
        spawn_source_authority_lock_once(worker, remote_cmd, ready_marker, remaining)
    })
    .await
}

async fn spawn_source_authority_lock_once(
    worker: &WorkerConfig,
    remote_cmd: &str,
    ready_marker: &str,
    wait_timeout: Duration,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    use anyhow::Context as _;
    let wait_timeout = wait_timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let deadline = tokio::time::Instant::now()
        .checked_add(wait_timeout)
        .context("source-authority acquisition deadline exceeds the clock range")?;
    let mut cmd = live_session_ssh(worker);
    let platform = WorkerPlatform::from_worker(worker);
    // Native session supervision is available on Linux/Darwin, not Windows.
    // Windows retains its existing transport until a native liveness backend
    // has been qualified; never silently claim that TCP keepalive is the same.
    let heartbeat = !platform.is_windows();
    let supervised = heartbeat
        .then(|| source_authority_live_session_command(remote_cmd, SOURCE_LOCK_HEARTBEAT_TIMEOUT));
    let (remote_arg, stdin_bootstrap) =
        source_authority_lock_transport(platform, supervised.as_deref().unwrap_or(remote_cmd));
    cmd.arg(remote_arg);

    if tokio::time::Instant::now() >= deadline {
        return Err(anyhow::Error::new(crate::transfer::SourceAuthorityBusy(
            format!(
                "timed out waiting {:?} for source-authority locks on {}",
                wait_timeout, worker.id
            ),
        )));
    }
    let child = cmd
        .spawn()
        .map_err(|error| ssh_spawn_error(&worker.id, error))
        .with_context(|| format!("failed to start source-authority lock on {}", worker.id))?;
    finish_source_authority_lock_acquisition_until(
        child,
        worker.id.clone(),
        ready_marker,
        stdin_bootstrap.as_deref(),
        deadline,
        heartbeat,
    )
    .await
}

async fn read_source_lock_frame(
    stdout: &mut tokio::io::BufReader<tokio::process::ChildStdout>,
    observed: &mut String,
) -> std::io::Result<usize> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

    let read = stdout
        .take((MAX_SOURCE_LOCK_READY_BYTES + 1) as u64)
        .read_line(observed)
        .await?;
    if read > MAX_SOURCE_LOCK_READY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "source-authority ready frame exceeded its byte limit",
        ));
    }
    Ok(read)
}

// Existing local fixtures supply a duration. Production captures its absolute
// deadline before building and spawning SSH, and passes it to the same body.
#[cfg(test)]
async fn finish_source_authority_lock_acquisition(
    child: tokio::process::Child,
    worker_id: WorkerId,
    ready_marker: &str,
    stdin_bootstrap: Option<&str>,
    wait_timeout: Duration,
    heartbeat: bool,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    let wait_timeout = wait_timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let deadline = tokio::time::Instant::now()
        .checked_add(wait_timeout)
        .context("source-authority acquisition deadline exceeds the clock range")?;
    finish_source_authority_lock_acquisition_until(
        child,
        worker_id,
        ready_marker,
        stdin_bootstrap,
        deadline,
        heartbeat,
    )
    .await
}

/// A local process standing in for one worker lock session, for tests of the
/// owners that settle it. `script` must first print `READY`.
#[cfg(all(test, unix))]
pub(super) async fn local_lock_holder(script: &str, release: String) -> RemoteSourceAuthorityLock {
    let child = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut guard = finish_source_authority_lock_acquisition(
        child,
        WorkerId::new("local-lock-holder"),
        "READY",
        None,
        Duration::from_secs(60),
        false,
    )
    .await
    .unwrap();
    guard.release_request = Some(release);
    guard
}

async fn finish_source_authority_lock_acquisition_until(
    mut child: tokio::process::Child,
    worker_id: WorkerId,
    ready_marker: &str,
    stdin_bootstrap: Option<&str>,
    deadline: tokio::time::Instant,
    heartbeat: bool,
) -> anyhow::Result<RemoteSourceAuthorityLock> {
    use tokio::io::AsyncWriteExt as _;

    let wait_timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("source-authority lock stdin was not piped"))?;
    let mut stdin = Some(stdin);
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("source-authority lock stdout was not piped"))?;
    let mut stdout = tokio::io::BufReader::new(stdout);
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("source-authority lock stderr was not piped"))?;
    let stderr_drain = tokio::spawn(crate::transfer::read_bounded_output_stream(
        stderr,
        MAX_SOURCE_LOCK_OUTPUT_BYTES,
    ));
    // Own cleanup before any fallible write/read: timeout, cancellation and
    // invalid readiness must not detach the drain or leave a lock holder.
    let mut guard = RemoteSourceAuthorityLock {
        worker_id,
        child: Some(child),
        stdin: None,
        stdout_drain: None,
        stderr_drain: Some(stderr_drain),
        heartbeat: None,
        release_request: None,
        pair_root: None,
        namespace: SourceAuthorityNamespace::Current,
    };

    let mut observed = String::new();
    let acquisition = async {
        let write_bootstrap = async {
            if let Some(bootstrap) = stdin_bootstrap {
                let pipe = stdin
                    .as_mut()
                    .expect("stdin owned until bootstrap completes");
                pipe.write_all(bootstrap.as_bytes()).await?;
                pipe.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let ((), mut read) = tokio::try_join!(
            write_bootstrap,
            read_source_lock_frame(&mut stdout, &mut observed)
        )?;
        if heartbeat {
            // Until the monitor acknowledges control ownership, shell
            // read-ahead can consume a prefix of the first heartbeat. This
            // handoff grants no source authority: still require the separate
            // exact ready marker within the original acquisition deadline.
            if observed
                .strip_suffix('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                != Some(SOURCE_LOCK_SESSION_READY)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "source-authority control handoff was not acknowledged",
                ));
            }
            guard.heartbeat = Some(SourceLockHeartbeat::start(
                stdin.take().expect("bootstrap retains stdin"),
                SOURCE_LOCK_HEARTBEAT_INTERVAL,
            ));
            observed.clear();
            read = read_source_lock_frame(&mut stdout, &mut observed).await?;
        }
        Ok::<((), usize), std::io::Error>(((), read))
    };
    let mut timed_out = false;
    let mut pair_eof = false;
    let failure = match control_timeout_at(deadline, acquisition).await {
        Ok(Ok(((), 0))) => {
            pair_eof = ready_marker.starts_with("RCH_SOURCE_PAIR_READY:");
            Some(format!(
                "source-authority lock on {} exited before acquisition",
                guard.worker_id
            ))
        }
        Ok(Ok(((), _)))
            if observed
                .strip_suffix('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                == Some(ready_marker) =>
        {
            None
        }
        Ok(Ok(((), _))) => Some(format!(
            "source-authority lock on {} emitted an invalid ready marker: {:?}",
            guard.worker_id,
            observed.trim_end()
        )),
        Ok(Err(err)) => Some(format!(
            "failed writing source-authority lock bootstrap or reading readiness on {}: {err}",
            guard.worker_id
        )),
        Err(_) => {
            timed_out = true;
            Some(format!(
                "timed out waiting {:?} for source-authority locks on {}",
                wait_timeout, guard.worker_id
            ))
        }
    };
    if let Some(failure) = failure {
        drop(guard.heartbeat.take());
        drop(stdin);
        if let Some(child) = guard.child.as_mut() {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(1), child.wait()).await;
        }
        let stderr = if let Some(task) = guard.stderr_drain.as_mut() {
            match timeout(Duration::from_secs(1), task).await {
                Ok(Ok(Ok(bytes))) => String::from_utf8_lossy(&bytes).trim().to_string(),
                Ok(Ok(Err(err))) => format!("stderr read failed: {err}"),
                Ok(Err(err)) => format!("stderr task failed: {err}"),
                Err(_) => "stderr drain did not finish before cleanup deadline".into(),
            }
        } else {
            String::new()
        };
        let message = format!("{failure}; stderr={stderr}");
        // Another owner still holds a lock in this closure (bd-p3kuz).
        let error = if timed_out {
            anyhow::Error::new(crate::transfer::SourceAuthorityBusy(message))
        } else if pair_eof && stderr == SOURCE_PAIR_UNFINISHED_OWNER {
            anyhow::Error::new(crate::transfer::SourcePairOccupied(message))
        } else if crate::transfer::ssh_never_logged_in(&stderr) {
            anyhow::Error::new(crate::transfer::SshNeverLoggedIn(message))
        } else {
            anyhow::anyhow!(message)
        };
        return Err(match source_claim_write_fault(&guard.worker_id, &stderr) {
            Some(fault) => error.context(fault),
            None => error,
        });
    }

    guard.stdin = stdin;
    guard.stdout_drain = Some(tokio::spawn(crate::transfer::read_bounded_output_stream(
        stdout,
        MAX_SOURCE_LOCK_OUTPUT_BYTES,
    )));
    Ok(guard)
}

/// The worker's source registry could not persist a record (bd-5ojmb): a
/// full disk, or an exhausted tmpfs quota as on fmd's /tmp. Report it as the
/// worker's storage fault on the registry's filesystem, so the release
/// quarantines the worker until recovery probes measure headroom there,
/// instead of leaving it selectable for builds that fail at source admission.
fn source_claim_write_fault(
    worker_id: &WorkerId,
    stderr: &str,
) -> Option<crate::transfer::RemoteUploadDiskFull> {
    let mut roots: Vec<String> = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("RCH_SOURCE_CLAIM_WRITE_FAILED "))
        .filter_map(|path| {
            let parent = std::path::Path::new(path.trim()).parent()?;
            (parent.is_absolute() && parent != std::path::Path::new("/"))
                .then(|| parent.to_string_lossy().into_owned())
        })
        .collect();
    roots.sort();
    roots.dedup();
    (!roots.is_empty()).then(|| crate::transfer::RemoteUploadDiskFull {
        worker_id: worker_id.to_string(),
        roots,
    })
}

pub(super) fn should_skip_remote_preflight(worker: &WorkerConfig) -> bool {
    mock::is_mock_enabled() || mock::is_mock_worker(worker)
}

pub(super) async fn run_offload_ssh_command(
    worker: &WorkerConfig,
    remote_cmd: &str,
    timeout_duration: Duration,
) -> anyhow::Result<Output> {
    let (remote_arg, stdin_payload) = offload_remote_command_transport(worker, remote_cmd);
    let command = build_remote_shell_command(WorkerPlatform::from_worker(worker), remote_arg);
    run_offload_ssh_transport(worker, &command, stdin_payload, timeout_duration).await
}

/// Windows OpenSSH passes its remote command through an additional shell
/// boundary, where the nested single quotes produced by `sh -lc` can be
/// reparsed and truncated. Feed control-plane scripts to `sh -s` instead;
/// POSIX workers retain the historical argv transport.
pub(super) fn offload_remote_command_transport<'a>(
    worker: &WorkerConfig,
    remote_cmd: &'a str,
) -> (&'a str, Option<&'a [u8]>) {
    if crate::transfer::WorkerPlatform::from_worker(worker).is_windows() {
        ("sh -s", Some(remote_cmd.as_bytes()))
    } else {
        (remote_cmd, None)
    }
}

/// Execute a hardened control-plane SSH command while streaming a bounded
/// caller-supplied payload to its stdin. Source-content verification uses this
/// instead of placing thousands of file identities in argv, where shell/OS
/// limits would make the proof denominator depend on repository size.
pub(super) async fn run_offload_ssh_command_with_stdin(
    worker: &WorkerConfig,
    remote_cmd: &str,
    stdin_payload: &[u8],
    timeout_duration: Duration,
) -> anyhow::Result<Output> {
    let command = build_remote_shell_command(WorkerPlatform::from_worker(worker), remote_cmd);
    run_offload_ssh_transport(worker, &command, Some(stdin_payload), timeout_duration).await
}

// Source probes and lock holders need the worker utilities, but no build
// toolchain. Most Linux workers have no OS tag. Choose once on the existing
// SSH channel, before reading script bytes or live heartbeat/release frames.
// Neither a failed script nor a partial handoff is safe to retry.
pub(super) const PREFLIGHT_STDIN_READER: &str = r#"sh -c 'if os=$(uname -s </dev/null 2>/dev/null) && [ "$os" = Linux ] &&
    command -v nohup >/dev/null && command -v flock >/dev/null && command -v sha256sum >/dev/null
then
    exec sh -s
fi
exec sh -lc "exec sh -s"'"#;

fn source_script_reader(platform: WorkerPlatform) -> &'static str {
    if platform.is_windows() {
        "sh -s"
    } else {
        PREFLIGHT_STDIN_READER
    }
}

pub(super) async fn run_offload_preflight_script(
    worker: &WorkerConfig,
    script: &str,
    timeout_duration: Duration,
) -> anyhow::Result<Output> {
    let reader = source_script_reader(WorkerPlatform::from_worker(worker));
    repeat_dropped_login(timeout_duration, |remaining| async move {
        let output =
            run_offload_ssh_transport(worker, reader, Some(script.as_bytes()), remaining).await?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(255) && crate::transfer::ssh_never_logged_in(&stderr) {
            return Err(anyhow::Error::new(crate::transfer::SshNeverLoggedIn(
                format!("ssh could not log in to {}: {}", worker.id, stderr.trim()),
            )));
        }
        Ok(output)
    })
    .await
}

/// Only a local spawn failure identifies the dispatcher's executable. A
/// remote exit or a missing file during transfer cannot establish that.
pub(crate) fn ssh_spawn_error(worker: &WorkerId, error: std::io::Error) -> anyhow::Error {
    let (reason, message) = match error.kind() {
        std::io::ErrorKind::NotFound => ("not_found", "Could not find the local SSH client"),
        std::io::ErrorKind::PermissionDenied => (
            "permission_denied",
            "Permission denied starting the local SSH client",
        ),
        _ => return error.into(),
    };
    let diagnostic = rch_common::ApiError {
        message: message.into(),
        remediation: vec![
            "Check that `command -v ssh` and `ssh -V` work in the dispatcher's PATH".into(),
            "For an existing job, inspect `rch jobs show <wrapper-id>` before taking action".into(),
        ],
        ..rch_common::ApiError::from_code(rch_common::ErrorCode::SshConnectionFailed)
            .with_context("worker_id", worker.as_str())
            .with_context("program", "ssh")
            .with_context("reason", reason)
    };
    anyhow::Error::new(error).context(diagnostic)
}

/// `remote_arg` must be a fixed reader or the output of `build_remote_shell_command`.
async fn run_offload_ssh_transport(
    worker: &WorkerConfig,
    remote_arg: &str,
    stdin_payload: Option<&[u8]>,
    timeout_duration: Duration,
) -> anyhow::Result<Output> {
    let timeout_duration = timeout_duration.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout_duration)
        .context("SSH command deadline exceeds the clock range")?;
    let identity_file = shellexpand::tilde(&worker.identity_file);
    let destination = format!("{}@{}", worker.user, worker.host);

    let mut cmd = Command::new("ssh");
    crate::commands::jobs::configure_automatic_recovery_ssh(&mut cmd);
    configure_offload_ssh_transport(cmd.as_std_mut(), worker);
    cmd.arg("-o").arg("BatchMode=yes");
    cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");
    // The per-file verifier after the rsync barrier also requires clean stderr.
    // Change only client INFO logging; preserve remote stderr and auth failures.
    crate::transfer::source_content_barrier::configure_ssh_command(cmd.as_std_mut());
    cmd.arg("-o").arg(format!(
        "ConnectTimeout={}",
        // A large closure or a batch of bounded operations may legitimately
        // run for minutes. It must not also wait minutes to authenticate an
        // unreachable endpoint before the first operation can start.
        rch_common::timing::ceil_seconds(
            timeout_duration.min(rch_common::timing::scale_duration(Duration::from_secs(20))),
        )
        .max(1)
    ));
    cmd.arg("-i").arg(identity_file.as_ref());
    if let Some(opts) = rch_common::ssh_utils::identities_only_args(identity_file.as_ref()) {
        cmd.args(opts);
    }
    cmd.arg(&destination);
    cmd.arg(remote_arg);
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    // Spawn manually instead of `cmd.output()` so the local SSH process is
    // killed if our outer timeout fires. `tokio::time::timeout` only drops
    // the future; without `kill_on_drop`, the spawned ssh process keeps
    // running, holding the network socket open until SSH's own keepalive
    // gives up. For a busy hook this leaks fds and ssh processes — exactly
    // the kind of slow accumulation that turns into a daemon-restart bug
    // weeks later.
    cmd.kill_on_drop(true);

    use anyhow::Context as _;

    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "SSH command timed out after {:?}",
        timeout_duration
    );
    let child = cmd
        .spawn()
        .map_err(|error| ssh_spawn_error(&worker.id, error))
        .with_context(|| format!("Failed to spawn ssh to {}", destination))?;

    collect_offload_ssh_child(child, stdin_payload, timeout_duration, deadline).await
}

/// Collect the configured foreground transport, preserving explicit refusals
/// while requiring a complete upload before accepting a successful response.
async fn collect_offload_ssh_child(
    mut child: tokio::process::Child,
    stdin_payload: Option<&[u8]>,
    timeout_duration: Duration,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Output> {
    use anyhow::Context as _;
    use tokio::io::AsyncWriteExt as _;

    // Drain stdout/stderr concurrently with the wait so that even verbose
    // remote output never deadlocks the child on a full pipe buffer.
    let mut stdin_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdin_payload = stdin_payload.map(<[u8]>::to_vec);
    let collect = async {
        let stdin_fut = async {
            if let (Some(mut pipe), Some(payload)) = (stdin_pipe.take(), stdin_payload.as_deref()) {
                let written = async {
                    pipe.write_all(payload).await?;
                    pipe.shutdown().await
                }
                .await;
                drop(pipe);
                match written {
                    Ok(()) => {}
                    // A worker can refuse before reading its program. Keep
                    // draining its diagnostic and require an actual failure
                    // status before treating this early closure as a reply.
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                        return Ok(Some(error));
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok::<_, std::io::Error>(None)
        };
        let stdout_fut = async {
            match stdout_pipe.take() {
                Some(pipe) => {
                    crate::transfer::read_bounded_output_stream(pipe, MAX_OFFLOAD_SSH_OUTPUT_BYTES)
                        .await
                }
                None => Ok(Vec::new()),
            }
        };
        let stderr_fut = async {
            match stderr_pipe.take() {
                Some(pipe) => {
                    crate::transfer::read_bounded_output_stream(pipe, MAX_OFFLOAD_SSH_OUTPUT_BYTES)
                        .await
                }
                None => Ok(Vec::new()),
            }
        };
        let (upload_error, stdout_bytes, mut stderr_bytes) =
            tokio::try_join!(stdin_fut, stdout_fut, stderr_fut)?;
        let status = child.wait().await?;
        leave_refused_ssh_sharing(&mut stderr_bytes);
        // A success receipt cannot establish that an incompletely uploaded
        // program ran. Preserve the original upload error in that case.
        if status.success()
            && let Some(error) = upload_error
        {
            return Err(error);
        }
        Ok::<_, std::io::Error>(Output {
            status,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
        })
    };

    match control_timeout_at(deadline, collect).await {
        Ok(result) => result.context("Failed to collect ssh output"),
        Err(_) => {
            // collect future is dropped here; with kill_on_drop=true the
            // local ssh process is SIGKILLed when `child` (still owned by
            // the dropped future) is dropped.
            anyhow::bail!("SSH command timed out after {:?}", timeout_duration);
        }
    }
}

fn build_remote_shell_command(platform: WorkerPlatform, remote_cmd: &str) -> String {
    // The Windows control-plane script is carried on stdin. Its fixed reader
    // needs no quoting or login initialization; that extra startup can exhaust
    // the dependency probe budget before the file checks run.
    if platform.is_windows() && remote_cmd == "sh -s" {
        return remote_cmd.to_string();
    }
    format!("sh -lc {}", shell_escape::escape(remote_cmd.into()))
}

/// Isolated Git overlays and source-content receipt trees live beneath the
/// configured worker staging base. Keep the controller policy for ordinary
/// mirrors and validate every isolated destination before any remote topology
/// command can create or repair a path.
pub(super) fn remote_preflight_topology_policy(
    controller_policy: &PathTopologyPolicy,
    clean_overlay: bool,
    source_content_receipt: bool,
    remote_base: &str,
    dispatch_closure_roots: &[PathBuf],
) -> anyhow::Result<PathTopologyPolicy> {
    let off_root = !clean_overlay && !source_content_receipt && controller_policy.is_off_root();
    if !clean_overlay && !source_content_receipt && !off_root {
        return Ok(controller_policy.clone());
    }

    let remote_base = rch_common::types::validate_remote_base(remote_base)
        .map_err(|error| anyhow::anyhow!("invalid isolated staging base: {error}"))?;
    if remote_base.chars().any(char::is_control) || remote_base.contains('\\') {
        anyhow::bail!("isolated staging base contains an invalid path character");
    }
    let staging_root = PathBuf::from(&remote_base);
    let required_parent = if off_root {
        controller_policy
            .offroot_worker_canonical_root(&remote_base)
            .map_err(|error| anyhow::anyhow!("invalid off-root staging base: {error}"))?
    } else {
        staging_root.clone()
    };
    if dispatch_closure_roots.is_empty() {
        anyhow::bail!("isolated staging preflight requires a planned source root");
    }
    for root in dispatch_closure_roots {
        let literal = root
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("isolated source destination is not a UTF-8 path"))?;
        if literal.chars().any(char::is_control)
            || literal.contains('\\')
            || literal.split('/').any(|part| part == "." || part == "..")
        {
            anyhow::bail!("invalid isolated source destination: {}", root.display());
        }
        let relative = root.strip_prefix(&required_parent).ok().filter(|relative| {
            !relative.as_os_str().is_empty()
                && relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
        });
        if relative.is_none() {
            anyhow::bail!(
                "isolated source destination {} is not a strict descendant of staging base {}",
                root.display(),
                required_parent.display()
            );
        }
    }
    // No worker-global alias is required for an invocation-owned or off-root source tree.
    Ok(PathTopologyPolicy::new(staging_root.clone(), staging_root))
}

pub(super) fn build_worker_projects_topology_probe_cmd(
    topology_policy: &PathTopologyPolicy,
) -> String {
    format!(
        "set -eu; \
         if {{ [ ! -e {canonical} ] && [ ! -L {canonical} ]; }} \
         || {{ [ ! -e {alias} ] && [ ! -L {alias} ]; }}; then \
           printf 'RCH_TOPOLOGY_INITIALIZATION_REQUIRED\\n'; \
         else printf 'RCH_TOPOLOGY_PATHS_PRESENT\\n'; fi",
        canonical = shell_escape::escape(topology_policy.canonical_root().to_string_lossy()),
        alias = shell_escape::escape(topology_policy.alias_root().to_string_lossy()),
    )
}

// A missing canonical root beside an alias that already names a real directory
// is restored as a link. A `mkdir` there would mint a second physical tree and
// make the mapping a permanent alias conflict (bd-r2gcc).
fn build_worker_projects_topology_cmd(
    topology_policy: &PathTopologyPolicy,
    allow_initialization: bool,
) -> String {
    let canonical_display = topology_policy.canonical_root().display().to_string();
    let alias_display = topology_policy.alias_root().display().to_string();
    let canonical_slash_display = format!("{}/", canonical_display.trim_end_matches('/'));

    format!(
        "set -e; \
         if [ ! -e {canonical} ] && [ ! -L {canonical} ]; then \
           if [ {allow_initialization} != true ]; then printf 'RCH_TOPOLOGY_ERR_INITIALIZATION_REQUIRED:path=%s\\n' {canonical} >&2; exit 48; fi; \
           if [ -L {alias} ] && [ -d {alias} ]; then \
             alias_real=$(readlink -f -- {alias} 2>/dev/null || true); \
             case {canonical}/ in \"$alias_real\"/*) ;; *) \
               if [ -n \"$alias_real\" ]; then \
                 mkdir -p -- \"$(dirname -- {canonical})\" 2>/dev/null || true; \
                 if command -v gln >/dev/null 2>&1; then \
                   gln -sT -- \"$alias_real\" {canonical} 2>/dev/null || true; \
                 else ln -sT -- \"$alias_real\" {canonical} 2>/dev/null || true; fi; fi;; esac; \
             if [ ! -e {canonical} ] && [ ! -L {canonical} ]; then \
               printf 'RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT:path=%s:target=%s:expected=%s\\n' {alias} \"$alias_real\" {canonical} >&2; exit 43; fi; \
           else \
             mkdir_stderr=$(mkdir -p -- {canonical} 2>&1) || {{ printf 'RCH_TOPOLOGY_ERR_CANONICAL_CREATE_FAILED:path=%s:%s\\n' {canonical} \"$mkdir_stderr\" >&2; exit 45; }}; fi; fi; \
         if [ ! -d {canonical} ]; then printf 'RCH_TOPOLOGY_ERR_CANONICAL_NOT_DIRECTORY:path=%s\\n' {canonical} >&2; exit 41; fi; \
         canonical_real=$(readlink -f -- {canonical} 2>/dev/null || printf '%s' {canonical}); \
         ensure_alias_symlink() {{ \
         if [ -L {alias} ]; then \
           target=$(readlink -- {alias} 2>/dev/null || true); \
           target_real=$(readlink -f -- {alias} 2>/dev/null || true); \
           if [ \"$target\" != {canonical} ] && [ \"$target\" != {canonical_slash} ] && [ \"$target_real\" != \"$canonical_real\" ]; then \
             printf 'RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT:path=%s:target=%s:expected=%s\\n' {alias} \"$target\" {canonical} >&2; return 43; \
           fi; \
         elif [ -e {alias} ]; then \
           alias_real=$(readlink -f -- {alias} 2>/dev/null || true); \
           if [ -n \"$alias_real\" ] && [ \"$alias_real\" = \"$canonical_real\" ]; then return 0; fi; \
           printf 'RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK:path=%s\\n' {alias} >&2; return 42; \
         else \
           if [ {allow_initialization} != true ]; then printf 'RCH_TOPOLOGY_ERR_INITIALIZATION_REQUIRED:path=%s\\n' {alias} >&2; return 48; fi; \
           create_stderr=$(ln -s -- {canonical} {alias} 2>&1) && return 0; \
           if [ -L {alias} ]; then ensure_alias_symlink; return $?; fi; \
           if [ -e {alias} ]; then \
             alias_real=$(readlink -f -- {alias} 2>/dev/null || true); \
             if [ -n \"$alias_real\" ] && [ \"$alias_real\" = \"$canonical_real\" ]; then return 0; fi; \
             printf 'RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK:path=%s\\n' {alias} >&2; return 42; fi; \
           printf 'RCH_TOPOLOGY_ERR_ALIAS_CREATE_FAILED:path=%s:target=%s:%s\\n' {alias} {canonical} \"$create_stderr\" >&2; return 44; \
         fi; \
         }}; \
         ensure_alias_symlink || exit $?; \
         echo RCH_TOPOLOGY_OK",
        canonical = shell_escape::escape(canonical_display.into()),
        canonical_slash = shell_escape::escape(canonical_slash_display.into()),
        alias = shell_escape::escape(alias_display.into()),
        allow_initialization = allow_initialization,
    )
}

/// bd-8iwkm: build the bounded ownership-drift detect+repair command for the
/// canonical mirror tree. Counts root-owned entries (the rsync exit-23 class),
/// chowns them to the SSH user via passwordless sudo, and re-counts to prove
/// the repair. Never deletes; touches only root-owned entries; the alias root
/// is intentionally not scanned separately because it resolves into (or is
/// policy-conflicting with) the canonical root, which this sweep already
/// covers. Exit codes: 0 = ok/repaired/check-unavailable (fail-open), 46 =
/// repair unavailable (sudo missing/refused), 47 = partial repair.
fn build_worker_ownership_repair_cmd(
    roots: &[PathBuf],
    ssh_user: &str,
    excluded_targets: &std::collections::BTreeSet<PathBuf>,
) -> String {
    let quoted_user = shell_escape::escape(ssh_user.into());
    let quoted_roots = roots
        .iter()
        .map(|root| shell_escape::escape(root.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    // Apply the same prune to both counts and to the repair itself. Only
    // literal roots selected by this admission participate in the case.
    let prune = if excluded_targets.is_empty() {
        String::new()
    } else {
        let cases = excluded_targets
            .iter()
            .map(|path| shell_escape::escape(path.to_string_lossy()))
            .collect::<Vec<_>>()
            .join("|");
        format!("case \"$root\" in {cases}) set -- -type d -name target -prune -o \"$@\";; esac; ")
    };
    format!(
        "set -e; u={user}; \
         scan_root() {{ root=$1; shift; {prune}sudo -n find \"$root\" -xdev \"$@\"; }}; \
         detect_root() {{ \
           if ! b=$(scan_root \"$1\" -user root -print 2>/dev/null | wc -l); then \
             printf 'RCH_OWNERSHIP_CHECK_UNAVAILABLE\\n' >&2; exit 0; \
           fi; \
           echo $((b + 0)); \
         }}; \
         total=0; \
         for r in {roots}; do \
           [ -d \"$r\" ] || continue; \
           total=$((total + $(detect_root \"$r\"))); \
         done; \
         if [ \"$total\" -eq 0 ]; then echo RCH_OWNERSHIP_OK; exit 0; fi; \
         repair_ok=1; \
         for r in {roots}; do \
           [ -d \"$r\" ] || continue; \
           if ! scan_root \"$r\" -user root -exec chown -h \"$u\" {{}} + 2>/dev/null; then \
             repair_ok=0; \
           fi; \
         done; \
         if [ \"$repair_ok\" -eq 0 ]; then \
           printf 'RCH_OWNERSHIP_REPAIR_UNAVAILABLE:detected=%s\\n' \"$total\" >&2; exit 46; \
         fi; \
         remaining=0; \
         for r in {roots}; do \
           [ -d \"$r\" ] || continue; \
           remaining=$((remaining + $(detect_root \"$r\"))); \
         done; \
         if [ \"$remaining\" -eq 0 ]; then printf 'RCH_OWNERSHIP_REPAIRED:count=%s\\n' \"$total\"; exit 0; fi; \
         printf 'RCH_OWNERSHIP_PARTIAL:remaining=%s\\n' \"$remaining\" >&2; exit 47",
        user = quoted_user,
        roots = quoted_roots,
    )
}

/// bd-kugfc / bd-27k4z: bounded, pruned, read-only ownership probe command
/// for the canonical mirror tree. Prefers the native `rch-wkr mirror-ownership`
/// subcommand (located via `WKR_LOCATE_SHELL`), falling back for older deployed
/// workers to a pruned, `timeout`-bounded POSIX `find` that checks `sudo -n`
/// and `find` exit codes BEFORE counting lines (never piping `sudo -n find`
/// into `wc -l`, which masked exit failures as `0` under POSIX sh).
fn build_worker_ownership_detect_cmd(canonical_root: &Path) -> String {
    let root = shell_escape::escape(canonical_root.display().to_string().into());
    let locate = rch_common::wkr_locate::WKR_LOCATE_SHELL;
    format!(
        "{locate}\n\
         r={root}; \
         if [ ! -e \"$r\" ]; then echo RCH_OWNERSHIP_OK; exit 0; fi; \
         if rch_wkr_locate; then \
           wkr_out=$(\"$RCH_WKR\" mirror-ownership --root \"$r\" --max-millis 2000 --max-entries 100000 2>&1); \
           wkr_rc=$?; \
           case \"$wkr_out\" in \
             *RCH_OWNERSHIP_OK*|*RCH_OWNERSHIP_DRIFT:count=*|*RCH_OWNERSHIP_PARTIAL:count=*|*RCH_OWNERSHIP_CHECK_UNAVAILABLE*|*RCH_OWNERSHIP_UNREADABLE*) \
               printf '%s\\n' \"$wkr_out\"; \
               exit \"$wkr_rc\" ;; \
           esac; \
         fi; \
         if ! sudo -n true 2>/dev/null; then \
           printf 'RCH_OWNERSHIP_CHECK_UNAVAILABLE\\n' >&2; exit 0; \
         fi; \
         has_to=0; command -v timeout >/dev/null 2>&1 && has_to=1; \
         if [ \"$has_to\" -eq 1 ]; then \
           d2=$(timeout 2 sudo -n find \"$r\" -xdev -maxdepth 2 \\( -name 'target' -o -name '.git' -o -name 'node_modules' -o -name '.rch-*' -o -name '.venv' -o -name 'venv' -o -name '.cargo' -o -name 'vendor' -o -name '.next' -o -name '.cache' -o -name '__pycache__' \\) -prune -o -user root -print 2>/dev/null); \
           d2_rc=$?; \
         else \
           d2=$(sudo -n find \"$r\" -xdev -maxdepth 2 \\( -name 'target' -o -name '.git' -o -name 'node_modules' -o -name '.rch-*' -o -name '.venv' -o -name 'venv' -o -name '.cargo' -o -name 'vendor' -o -name '.next' -o -name '.cache' -o -name '__pycache__' \\) -prune -o -user root -print 2>/dev/null); \
           d2_rc=$?; \
         fi; \
         d2_c=$(printf '%s\\n' \"$d2\" | awk 'NF{{n++}} END{{print n+0}}'); \
         if [ \"$d2_rc\" -eq 124 ]; then \
           printf 'RCH_OWNERSHIP_PARTIAL:count=%s:scanned=0\\n' \"$d2_c\"; \
           exit 0; \
         fi; \
         if [ \"$d2_rc\" -ne 0 ]; then \
           printf 'RCH_OWNERSHIP_CHECK_UNAVAILABLE\\n' >&2; exit 0; \
         fi; \
         if [ \"$has_to\" -eq 1 ]; then \
           deep=$(timeout 2 sudo -n find \"$r\" -xdev -mindepth 3 \\( -name 'target' -o -name '.git' -o -name 'node_modules' -o -name '.rch-*' -o -name '.venv' -o -name 'venv' -o -name '.cargo' -o -name 'vendor' -o -name '.next' -o -name '.cache' -o -name '__pycache__' \\) -prune -o -user root -print 2>/dev/null); \
           rc=$?; \
         else \
           deep=$(sudo -n find \"$r\" -xdev -mindepth 3 \\( -name 'target' -o -name '.git' -o -name 'node_modules' -o -name '.rch-*' -o -name '.venv' -o -name 'venv' -o -name '.cargo' -o -name 'vendor' -o -name '.next' -o -name '.cache' -o -name '__pycache__' \\) -prune -o -user root -print 2>/dev/null); \
           rc=$?; \
         fi; \
         deep_c=$(printf '%s\\n' \"$deep\" | awk 'NF{{n++}} END{{print n+0}}'); \
         b=$((d2_c + deep_c)); \
         if [ \"$rc\" -eq 124 ]; then \
           printf 'RCH_OWNERSHIP_PARTIAL:count=%s:scanned=0\\n' \"$b\"; \
           exit 0; \
         fi; \
         if [ \"$rc\" -ne 0 ]; then \
           printf 'RCH_OWNERSHIP_CHECK_UNAVAILABLE\\n' >&2; exit 0; \
         fi; \
         if [ \"$b\" -eq 0 ]; then echo RCH_OWNERSHIP_OK; \
         else printf 'RCH_OWNERSHIP_DRIFT:count=%s\\n' \"$b\"; fi",
    )
}

/// bd-kugfc / bd-27k4z: outcome of one worker's detection-only mirror-ownership
/// probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MirrorOwnershipProbe {
    /// Probe intentionally not run (mock mode, Windows worker, or root SSH user).
    Skipped { reason: &'static str },
    /// No root-owned entries under the canonical mirror tree.
    Healthy,
    /// Drift detected: N root-owned entries will make rsync-as-ssh-user
    /// fail exit 23 until repaired.
    Drift { count: u64 },
    /// Bounded walk reached its time or entry ceiling before finishing.
    BoundedPartial { count: u64, scanned: u64 },
    /// The worker cannot run the check (passwordless sudo or unreadable
    /// directory); dispatch-time repair fails open silently in this state too.
    CheckUnavailable,
    /// SSH transport failure, timeout, or unrecognized output; drift
    /// state on this worker is unknown.
    Unprobeable(String),
}

/// Pure classifier for the detect-command output so the parsing
/// contract stays unit-testable without an SSH fleet.
fn parse_ownership_detect_output(
    status_success: bool,
    stdout: &str,
    stderr: &str,
) -> MirrorOwnershipProbe {
    if !status_success {
        return MirrorOwnershipProbe::Unprobeable(format!(
            "probe exited non-zero: stderr='{}'",
            stderr.trim()
        ));
    }
    for line in stdout.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("RCH_OWNERSHIP_PARTIAL:count=")
            && let Some((count_str, scanned_str)) = rest.split_once(":scanned=")
            && let (Ok(count), Ok(scanned)) = (count_str.parse::<u64>(), scanned_str.parse::<u64>())
        {
            return MirrorOwnershipProbe::BoundedPartial { count, scanned };
        }
        if let Some(count) = line
            .strip_prefix("RCH_OWNERSHIP_DRIFT:count=")
            .and_then(|value| value.parse::<u64>().ok())
        {
            return MirrorOwnershipProbe::Drift { count };
        }
    }
    if stderr.contains("RCH_OWNERSHIP_CHECK_UNAVAILABLE")
        || stderr.contains("RCH_OWNERSHIP_UNREADABLE")
        || stdout.contains("RCH_OWNERSHIP_CHECK_UNAVAILABLE")
        || stdout.contains("RCH_OWNERSHIP_UNREADABLE")
    {
        return MirrorOwnershipProbe::CheckUnavailable;
    }
    if stdout.lines().any(|line| line.trim() == "RCH_OWNERSHIP_OK") {
        return MirrorOwnershipProbe::Healthy;
    }
    MirrorOwnershipProbe::Unprobeable(format!(
        "unrecognized probe output: stdout='{}' stderr='{}'",
        stdout.trim(),
        stderr.trim()
    ))
}

/// bd-kugfc / bd-27k4z: run the detection-only ownership probe against one worker.
/// Read-only by contract — it never chowns, deletes, or otherwise
/// mutates the worker. Bounded to 8s so the reliability doctor's outer
/// per-probe ceiling (10s) stays authoritative across the fan-out.
pub(crate) async fn probe_worker_mirror_ownership(
    worker: &WorkerConfig,
    canonical_root: &Path,
) -> MirrorOwnershipProbe {
    if worker.user.trim() == "root" {
        return MirrorOwnershipProbe::Skipped {
            reason: "ssh_user_is_root",
        };
    }
    if should_skip_remote_preflight(worker) {
        return MirrorOwnershipProbe::Skipped {
            reason: "mock_or_local_preflight_skipped",
        };
    }
    if crate::transfer::WorkerPlatform::from_worker(worker).is_windows() {
        return MirrorOwnershipProbe::Skipped {
            reason: "windows_worker",
        };
    }
    let cmd = build_worker_ownership_detect_cmd(canonical_root);
    match run_offload_ssh_command(worker, &cmd, Duration::from_secs(8)).await {
        Ok(output) => parse_ownership_detect_output(
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(err) => MirrorOwnershipProbe::Unprobeable(err.to_string()),
    }
}

/// Verify topology, then repair only this dispatch's source roots on the same
/// SSH channel. Each activity retains its own admission check, deadline and
/// descendant teardown; a failed topology check cannot start a repair.
fn worker_mirror_preflight_command(
    worker: &WorkerConfig,
    topology_policy: &PathTopologyPolicy,
    dispatch_closure_roots: &[PathBuf],
    excluded_targets: &std::collections::BTreeSet<PathBuf>,
    source_identity: Option<&str>,
    allow_initialization: bool,
) -> anyhow::Result<(String, Duration)> {
    let topology_timeout = Duration::from_secs(20);
    let repair_timeout = Duration::from_secs(600);
    let activity = source_identity
        .map(source_authority_activity_prefix)
        .transpose()?;
    let bounded = |script: String, deadline| match &activity {
        Some(prefix) => crate::transfer::source_activity_bounded_script(prefix, &script, deadline),
        None => script,
    };
    let topology = bounded(
        build_worker_projects_topology_cmd(topology_policy, allow_initialization),
        topology_timeout,
    );
    // Root already owns its receiver writes; its sweep would count everything
    // as drift and then fail because chown-to-root changes nothing (bd-gc0ze).
    if worker.user == "root" {
        return Ok((topology, topology_timeout));
    }
    let roots = if dispatch_closure_roots.is_empty() {
        vec![topology_policy.canonical_root().to_path_buf()]
    } else {
        dispatch_closure_roots.to_vec()
    };
    let repair = bounded(
        build_worker_ownership_repair_cmd(&roots, &worker.user, excluded_targets),
        repair_timeout,
    );
    Ok((
        format!("(\n{topology}\n) || exit $?\n(\n{repair}\n)"),
        topology_timeout + repair_timeout,
    ))
}

pub(super) async fn ensure_worker_projects_topology(
    worker: &WorkerConfig,
    reporter: &HookReporter,
    topology_policy: &PathTopologyPolicy,
    dispatch_closure_roots: &[PathBuf],
    excluded_targets: &std::collections::BTreeSet<PathBuf>,
    source_identity: Option<&str>,
    allow_initialization: bool,
) -> anyhow::Result<()> {
    if should_skip_remote_preflight(worker) {
        reporter.verbose("[RCH] topology preflight skipped in mock mode");
        return Ok(());
    }

    if crate::transfer::WorkerPlatform::from_worker(worker).is_windows() {
        // Windows workers have no Unix canonical/alias projects topology — they
        // build under `C:/rch` via tar-over-ssh — so the `/dp`→canonical symlink
        // enforcement does not apply and would fail (no POSIX symlink there).
        reporter.verbose("[RCH] topology preflight skipped for Windows worker");
        return Ok(());
    }

    let canonical_display = topology_policy.canonical_root().display().to_string();
    let alias_display = topology_policy.alias_root().display().to_string();
    let (script, timeout) = worker_mirror_preflight_command(
        worker,
        topology_policy,
        dispatch_closure_roots,
        excluded_targets,
        source_identity,
        allow_initialization,
    )?;
    // The closure-sized program stays off argv (#71); one channel owns both
    // finite activities and is reaped on cancellation or the combined bound.
    let output = run_offload_preflight_script(worker, &script, timeout)
        .await
        .map_err(|error| lost_before_upload(error, &worker.id))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stdout.lines().any(|line| line == "RCH_TOPOLOGY_OK") {
            anyhow::bail!(
                "worker mirror ownership repair failed on {} (status {:?}): stdout='{}' stderr='{}' — \
                 root-owned entries under the dispatch closure block rsync-as-{} (bd-8iwkm)",
                worker.id,
                output.status.code(),
                stdout.trim(),
                stderr,
                worker.user,
            );
        }
        // A non-symlink alias that does NOT resolve to the canonical root is a
        // path_topology *policy* problem, not a worker fault — every worker will
        // refuse it identically. Name the config sources so operators fix the
        // policy instead of triaging (or "repairing") a healthy worker (rch#32).
        let policy_hint = if stderr.contains("RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT") {
            "; the alias already names a different source tree; worker topology must be reconciled after existing source owners are retired"
        } else if stderr.contains("RCH_TOPOLOGY_ERR_INITIALIZATION_REQUIRED") {
            "; worker topology changed after the read-only probe; retry after this source intent is cancelled so initialization can acquire its complete grant"
        } else if stderr.contains("RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK") {
            "; the alias root is a plain directory that does not resolve to the canonical root — \
             this is a [path_topology] policy conflict (RCH_ALIAS_PROJECT_ROOT / \
             RCH_CANONICAL_PROJECT_ROOT), not a worker fault; every worker refuses it identically"
        } else {
            ""
        };
        anyhow::bail!(
            "remote topology preflight failed on {} (status {:?}): stdout='{}' stderr='{}'{}",
            worker.id,
            output.status.code(),
            stdout.trim(),
            stderr,
            policy_hint
        );
    }
    reporter.verbose(&format!(
        "[RCH] topology preflight ok on {} ({} -> {} enforced)",
        worker.id, alias_display, canonical_display
    ));
    if let Some(repaired) = stdout.lines().find_map(|line| {
        line.strip_prefix("RCH_OWNERSHIP_REPAIRED:count=")
            .and_then(|value| value.parse::<u64>().ok())
    }) {
        reporter.summary(&format!(
            "[RCH] repaired ownership drift on {}: {repaired} root-owned entries chowned to {}",
            worker.id, worker.user
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    #[test]
    fn ssh_spawn_errors_preserve_the_os_cause_and_distinguish_resource_failures() {
        use std::io::ErrorKind;
        let worker = WorkerId::new("builder");
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::WouldBlock,
        ] {
            let error = ssh_spawn_error(&worker, kind.into()).context("outer operation");
            assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), kind);
            assert_eq!(
                error.is::<rch_common::ApiError>(),
                kind != ErrorKind::WouldBlock
            );
        }
    }

    /// bd-bwf18: how often a step opens its connection, by what stopped it.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_login_is_repeated_within_the_steps_time_limit() {
        let _guard = test_guard!();
        let reset = "kex_exchange_identification: read: Connection reset by peer";
        let down = "ssh: connect to host 192.0.2.1 port 22: Connection timed out";
        for (budget_ms, failures, waits, passes) in [
            (60_000, &[reset][..], &[60_000, 59_500][..], true),
            (
                60_000,
                &[reset; 3][..],
                &[60_000, 59_500, 58_500][..],
                false,
            ),
            (1_500, &[reset; 3][..], &[1_500, 1_000][..], false),
            (60_000, &[down][..], &[60_000][..], false),
        ] {
            let seen = std::cell::RefCell::new(Vec::new());
            let result = repeat_dropped_login(Duration::from_millis(budget_ms), |remaining| {
                let attempt = seen.borrow().len();
                // The paused clock can be a fraction of a millisecond off.
                seen.borrow_mut()
                    .push((remaining.as_millis() + 50) / 100 * 100);
                async move {
                    match failures.get(attempt) {
                        Some(text) => Err(anyhow::Error::new(crate::transfer::SshNeverLoggedIn(
                            (*text).into(),
                        ))),
                        None => Ok(()),
                    }
                }
            })
            .await;
            assert_eq!(result.is_ok(), passes, "{failures:?}");
            assert_eq!(*seen.borrow(), waits, "{failures:?}");
        }
        // Anything else may have reached the worker.
        let mut calls = 0;
        let result: anyhow::Result<()> = repeat_dropped_login(Duration::from_secs(60), |_| {
            calls += 1;
            async move { Err(anyhow::anyhow!("{reset}")) }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[cfg(unix)]
    fn offload_capture_fixture(program: &str) -> tokio::process::Child {
        tokio::process::Command::new("sh")
            .args(["-c", program])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offload_capture_preserves_early_refusal_after_incomplete_upload() {
        // The child never reads stdin, so this cannot fit into its pipe before
        // closure. Exercise the same post-spawn collector used by real SSH.
        let input = vec![b'x'; 8 * 1024 * 1024];
        for status in [2, 73, 75] {
            let child = offload_capture_fixture(&format!(
                "exec 0<&-; printf 'partial reply\\n'; printf 'early refusal\\n' >&2; exit {status}"
            ));
            let budget = Duration::from_secs(5);
            let output = collect_offload_ssh_child(
                child,
                Some(&input),
                budget,
                tokio::time::Instant::now() + budget,
            )
            .await
            .unwrap();
            assert_eq!(output.status.code(), Some(status));
            assert_eq!(output.stdout, b"partial reply\n");
            assert_eq!(output.stderr, b"early refusal\n");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offload_capture_rejects_success_after_incomplete_upload() {
        let input = vec![b'x'; 8 * 1024 * 1024];
        let child = offload_capture_fixture("exec 0<&-; printf 'RCH_TOPOLOGY_OK\\n'; exit 0");
        let budget = Duration::from_secs(5);
        let error = collect_offload_ssh_child(
            child,
            Some(&input),
            budget,
            tokio::time::Instant::now() + budget,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe,
        );
    }

    /// The rch-wkr Cargo built beside this test executable. Cargo uplifts it
    /// to the profile directory, an ancestor of the test binary in both the
    /// `deps/` and the `build/<package>/<hash>/out/` layouts. Without one, a
    /// path that names the fix: every wrapper run then refuses (exit 74), and
    /// tests that only inspect command text still pass.
    pub(super) fn tree_rch_wkr() -> &'static std::path::Path {
        static BINARY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        BINARY.get_or_init(|| {
            let name = format!("rch-wkr{}", std::env::consts::EXE_SUFFIX);
            std::env::current_exe()
                .ok()
                .and_then(|executable| {
                    executable
                        .ancestors()
                        .skip(1)
                        .take(6)
                        .map(|directory| directory.join(&name))
                        .find(|candidate| candidate.is_file())
                })
                .unwrap_or_else(|| {
                    std::path::PathBuf::from(
                        "/nonexistent/build rch-wkr beside these tests: \
                         cargo test -p rch-wkr -p rch --test setsid --bin rch",
                    )
                })
        })
    }

    #[cfg(target_os = "linux")]
    mod native_source_release_waiter {
        use super::super::source_release_waiter_command;
        use std::fs;
        use std::io::Write as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        use std::path::{Path, PathBuf};
        use std::process::{Command, Output, Stdio};
        use std::time::{Duration, Instant};

        struct Fixture {
            root: super::SourceLockTestDir,
            registry: PathBuf,
            pair_root: PathBuf,
            tools: PathBuf,
            content: Vec<u8>,
            digest: String,
            token: &'static str,
        }

        impl Fixture {
            fn new() -> Self {
                use sha2::{Digest as _, Sha256};

                let root = super::source_lock_test_dir();
                let registry = root.join("registry ' $HOME; $(false) `false` α");
                for directory in [
                    registry.clone(),
                    registry.join("cancelled"),
                    registry.join("released"),
                    registry.join("quarantine"),
                ] {
                    fs::create_dir(&directory).unwrap();
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                }
                let mutex = registry.join("metadata.lock");
                fs::write(&mutex, b"").unwrap();
                fs::set_permissions(&mutex, fs::Permissions::from_mode(0o600)).unwrap();
                let pair_root = root.join("source ' $HOME; $(false) `false` α");
                fs::create_dir(&pair_root).unwrap();
                let content = format!("{}\n", pair_root.display()).into_bytes();
                let digest = Sha256::digest(&content)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let tools = root.join("native-only-tools");
                fs::create_dir(&tools).unwrap();
                symlink("/bin/sh", tools.join("sh")).unwrap();
                Self {
                    root,
                    registry,
                    pair_root,
                    tools,
                    content,
                    digest,
                    token: "aa-123",
                }
            }

            fn release(&self, mode: &str) -> String {
                let kind = if mode == "source" {
                    "AUTHORITY"
                } else {
                    "PAIR"
                };
                format!("RCH_SOURCE_{kind}_RELEASE:{}", self.token)
            }

            fn retirement(&self) -> PathBuf {
                self.root.join("retirement reached")
            }

            fn cancel(&self) -> (PathBuf, PathBuf) {
                let stem = format!("{}.{}", self.token, self.digest);
                let claim = self.registry.join(format!("{stem}.claim"));
                let fence = self.registry.join(format!("{stem}.cancelling"));
                fs::write(&claim, &self.content).unwrap();
                fs::set_permissions(&claim, fs::Permissions::from_mode(0o600)).unwrap();
                fs::hard_link(&claim, &fence).unwrap();
                (claim, fence)
            }

            fn run(&self, mode: &str, input: Option<&[u8]>, worker: &Path) -> Output {
                let release = self.release(mode);
                let selector = if mode == "source" {
                    &self.digest
                } else {
                    self.pair_root.to_str().unwrap()
                };
                let waiter = source_release_waiter_command(
                    mode,
                    self.registry.to_str().unwrap(),
                    self.token,
                    selector,
                    &release,
                );
                // This is the real caller boundary: set -e gates retirement
                // and the terminal's acknowledgement on the child waiter's
                // successful return. The marker represents that continuation,
                // not a fixture-produced durable ownership receipt.
                let terminal = format!(
                    "set -eu; {waiter}; printf 'retired\\n' > {}; printf '%s\\n' {}",
                    shell_escape::escape(self.retirement().to_string_lossy()),
                    shell_escape::escape(release.into()),
                );
                let mut child = Command::new("/bin/sh")
                    .args(["-c", &terminal])
                    .env("PATH", &self.tools)
                    .env("RCH_WKR_BIN", worker)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                if let Some(bytes) = input {
                    let mut stdin = child.stdin.take().unwrap();
                    stdin.write_all(bytes).unwrap();
                }
                // Keep stdin open for cancellation and worker-refusal controls
                // so EOF cannot accidentally account for their exit status.
                let deadline = Instant::now() + Duration::from_secs(10);
                while child.try_wait().unwrap().is_none() {
                    if Instant::now() >= deadline {
                        drop(child.stdin.take());
                        let _ = child.kill();
                        let output = child.wait_with_output().unwrap();
                        panic!("release waiter did not finish: {output:?}");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                child.wait_with_output().unwrap()
            }
        }

        #[test]
        fn exact_release_returns_to_terminal_with_literal_paths() {
            let worker = rch_common::testing::worker_binary();
            for mode in ["source", "pair", "cleanup-pair"] {
                let fixture = Fixture::new();
                let frame = format!("{}\n", fixture.release(mode));
                let output = fixture.run(mode, Some(frame.as_bytes()), &worker);
                assert!(output.status.success(), "mode={mode}: {output:?}");
                assert_eq!(output.stdout, frame.as_bytes());
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(fs::read(fixture.retirement()).unwrap(), b"retired\n");
            }
        }

        #[test]
        fn cancellation_stops_retirement_while_cleanup_accepts_explicit_release() {
            let worker = rch_common::testing::worker_binary();
            for mode in ["source", "pair"] {
                let fixture = Fixture::new();
                let (claim, fence) = fixture.cancel();
                let inode = fs::metadata(&claim).unwrap().ino();
                let output = fixture.run(mode, None, &worker);
                assert_eq!(output.status.code(), Some(75), "mode={mode}: {output:?}");
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(!fixture.retirement().exists());
                assert!(String::from_utf8_lossy(&output.stderr).contains("cancelled"));

                let frame = format!("{}\n", fixture.release("cleanup-pair"));
                let cleanup = fixture.run("cleanup-pair", Some(frame.as_bytes()), &worker);
                assert!(cleanup.status.success(), "{cleanup:?}");
                assert_eq!(cleanup.stdout, frame.as_bytes());
                assert_eq!(fs::read(fixture.retirement()).unwrap(), b"retired\n");
                for record in [claim, fence] {
                    assert_eq!(fs::read(&record).unwrap(), fixture.content);
                    let metadata = fs::metadata(record).unwrap();
                    assert_eq!(metadata.ino(), inode);
                    assert_eq!(metadata.nlink(), 2);
                }
            }
        }

        #[test]
        fn malformed_or_incomplete_release_never_retires_or_acknowledges() {
            let worker = rch_common::testing::worker_binary();
            for input in [
                "",
                "RCH_SOURCE_AUTHORITY_RELEASE:aa-123",
                "RCH_SOURCE_AUTHORITY_RELEASE:wrong\n",
                "RCH_SOURCE_AUTHORITY_RELEASE:aa-123\ntrailing\n",
            ] {
                let fixture = Fixture::new();
                let output = fixture.run("source", Some(input.as_bytes()), &worker);
                assert_eq!(
                    output.status.code(),
                    Some(73),
                    "input={input:?}: {output:?}"
                );
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(!fixture.retirement().exists());
            }
        }

        #[test]
        fn matching_worker_is_required_before_waiting_or_retiring() {
            for probe in [
                None,
                Some("exit 2"),
                Some("printf '%s\\n' 'rch-wkr source-release v0'"),
                Some("printf '%s\\n' 'rch-wkr source-release v1' 'surplus'"),
                Some("printf '%s\\n' 'rch-wkr source-release v1'; exit 9"),
            ] {
                let fixture = Fixture::new();
                let worker = fixture.root.join("worker ' wrong");
                let reached_wait = fixture.root.join("unexpected wait");
                if let Some(probe) = probe {
                    let script = format!(
                        "#!/bin/sh\nif [ \"$2\" = probe ]; then {probe}; exit $?; fi\nprintf called > {}; exit 98\n",
                        shell_escape::escape(reached_wait.to_string_lossy()),
                    );
                    rch_common::testing::write_program(&worker, script, 0o700);
                }
                let output = fixture.run("source", None, &worker);
                assert_eq!(
                    output.status.code(),
                    Some(73),
                    "probe={probe:?}: {output:?}"
                );
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(!fixture.retirement().exists());
                assert!(!reached_wait.exists());
                assert!(String::from_utf8_lossy(&output.stderr).contains("release wait failed"));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_path_control_deadline_checks_before_and_after_polling() {
        let polled = std::cell::Cell::new(false);
        let result = control_timeout_at(tokio::time::Instant::now(), async {
            polled.set(true);
            "READY"
        })
        .await;
        assert!(result.is_err());
        assert!(
            !polled.get(),
            "an expired budget must not start control work"
        );

        let budget = Duration::from_secs(10);
        for (delay, expected) in [(Duration::from_secs(9), true), (budget, false)] {
            let deadline = tokio::time::Instant::now() + budget;
            let result = control_timeout_at(deadline, async {
                tokio::time::sleep(delay).await;
                "READY"
            })
            .await;
            assert_eq!(result.is_ok(), expected, "delay={delay:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_path_control_deadline_drops_pending_operation() {
        struct Dropped(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owned = Dropped(dropped.clone());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let result = control_timeout_at(deadline, async move {
            let _owned = owned;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(result.is_err());
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn slow_path_control_deadline_rejects_non_yielding_success() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        let result = control_timeout_at(deadline, async {
            std::thread::sleep(Duration::from_millis(30));
            "READY"
        })
        .await;
        assert!(
            result.is_err(),
            "late ready evidence must not beat the timer"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn slow_path_source_acquisition_keeps_expired_deadline_and_reaps_child() {
        let child = Command::new("sh")
            .args(["-c", "exec sleep 60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let result = timeout(
            Duration::from_secs(2),
            finish_source_authority_lock_acquisition_until(
                child,
                WorkerId::new("expired-source-acquisition"),
                "READY",
                None,
                tokio::time::Instant::now(),
                false,
            ),
        )
        .await
        .expect("acquisition reset an expired deadline after spawning");
        let error = match result {
            Ok(_) => panic!("expired acquisition authorized source ownership"),
            Err(error) => error,
        };
        assert!(crate::transfer::source_authority_busy(&error));
        assert!(error.to_string().contains("timed out waiting"));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[tokio::test]
    async fn owned_offload_socket_is_bound_to_endpoint_and_task() {
        let worker = WorkerConfig {
            id: WorkerId::new("selected-worker"),
            host: "selected.invalid".into(),
            user: "builder".into(),
            identity_file: "/selected/key".into(),
            ..WorkerConfig::default()
        };
        let arguments = ["-S", "/selected/control socket", "-o", "ProxyCommand=false"]
            .map(std::ffi::OsString::from)
            .to_vec();
        assert!(offload_ssh_transport_arguments(&worker).is_none());
        with_offload_ssh_arguments_for_test(worker.clone(), arguments.clone(), async {
            assert_eq!(
                offload_ssh_transport_arguments(&worker),
                Some(arguments.clone())
            );
            for changed in ["id", "host", "user", "identity", "platform"] {
                let mut other = worker.clone();
                match changed {
                    "id" => other.id = WorkerId::new("different-worker"),
                    "host" => other.host = "other.invalid".into(),
                    "user" => other.user = "other-user".into(),
                    "identity" => other.identity_file = "/other/key".into(),
                    "platform" => other.tags = vec!["os:windows".into()],
                    _ => unreachable!(),
                }
                assert!(
                    offload_ssh_transport_arguments(&other).is_none(),
                    "{changed}"
                );
            }
            let child_worker = worker.clone();
            assert!(
                tokio::spawn(
                    async move { offload_ssh_transport_arguments(&child_worker).is_none() }
                )
                .await
                .unwrap()
            );
            // This connection forbids dialing, so its refusal is a failure's cause.
            let refusal = b"mux_client_request_session: read from master failed\n".to_vec();
            let mut stderr = refusal.clone();
            leave_refused_ssh_sharing(&mut stderr);
            assert_eq!(stderr, refusal);
            assert_eq!(
                offload_ssh_transport_arguments(&worker),
                Some(arguments.clone())
            );
        })
        .await;
        assert!(offload_ssh_transport_arguments(&worker).is_none());
    }

    #[tokio::test]
    async fn owned_offload_socket_never_overrides_automatic_recovery() {
        let worker = WorkerConfig::default();
        let arguments = ["-S", "/selected/control", "-o", "ProxyCommand=false"]
            .map(std::ffi::OsString::from)
            .to_vec();
        with_offload_ssh_arguments_for_test(worker.clone(), arguments.clone(), async {
            for can_disable_background in [false, true] {
                crate::commands::jobs::run_automatic_recovery(
                    can_disable_background,
                    std::future::pending::<()>(),
                    async {
                        assert!(offload_ssh_transport_arguments(&worker).is_none());
                        let mut command = std::process::Command::new("ssh");
                        configure_offload_ssh_transport(&mut command, &worker);
                        assert_eq!(command.get_args().count(), 0);
                        for setting in [None, Some(60)] {
                            let transfer = TransferConfig {
                                ssh_control_persist_secs: setting,
                                ..TransferConfig::default()
                            };
                            with_owned_offload_ssh(
                                worker.clone(),
                                &transfer,
                                "",
                                None,
                                None,
                                async {
                                    assert!(offload_ssh_transport_arguments(&worker).is_none());
                                    Ok(())
                                },
                            )
                            .await
                            .expect("automatic recovery must not create a reusable connection");
                        }
                    },
                )
                .await
                .unwrap();
            }
            assert_eq!(offload_ssh_transport_arguments(&worker), Some(arguments));
        })
        .await;
    }

    #[test]
    fn owned_offload_reuse_is_on_for_unix_workers_unless_set_to_zero() {
        let worker = WorkerConfig::default();
        for (setting, seconds) in [(None, 60), (Some(1), 1), (Some(60), 60)] {
            let transfer = TransferConfig {
                ssh_control_persist_secs: setting,
                ..TransferConfig::default()
            };
            let options = owned_offload_ssh_options(&worker, &transfer)
                .expect("a Unix dispatch shares one connection");
            assert!(options.control_master);
            assert_eq!(
                options.control_persist_idle,
                Some(Duration::from_secs(seconds))
            );
            assert_eq!(options.server_alive_interval, Some(Duration::from_secs(15)));
        }
        let disabled = TransferConfig {
            ssh_control_persist_secs: Some(0),
            ..TransferConfig::default()
        };
        assert!(owned_offload_ssh_options(&worker, &disabled).is_none());
        let configured = TransferConfig {
            ssh_control_persist_secs: Some(60),
            ssh_server_alive_interval_secs: Some(30),
            ..TransferConfig::default()
        };
        assert_eq!(
            owned_offload_ssh_options(&worker, &configured)
                .unwrap()
                .server_alive_interval,
            Some(Duration::from_secs(30))
        );
        let deferred = TransferConfig {
            ssh_server_alive_interval_secs: Some(0),
            ..TransferConfig::default()
        };
        assert_eq!(
            owned_offload_ssh_options(&worker, &deferred)
                .unwrap()
                .server_alive_interval,
            None
        );
        let mut windows = worker;
        windows.tags = vec!["os:windows".into()];
        assert!(owned_offload_ssh_options(&windows, &configured).is_none());
    }

    /// The dispatch must finish the same way whether its shared connection
    /// opens, is refused, or never answers, and must leave no process behind.
    #[tokio::test]
    async fn automatic_ssh_sharing_never_decides_a_dispatch() {
        const CASE: &str = "RCH_TEST_AUTOMATIC_SHARING";
        const FAKE_SSH: &str = r#"#!/bin/sh
socket=
operation=master
while [ "$#" -gt 0 ]; do
    case "$1" in
        -G) operation=probe ;;
        -O) operation=check; shift ;;
        -S) socket=$2; shift ;;
        -E) shift ;;
    esac
    shift
done
case "$operation" in
    probe) printf 'hostname none\nforkafterauthentication no\n'; exit 0 ;;
    check) exit 0 ;;
esac
echo "$$" >> "$HOME/masters"
case "$RCH_TEST_AUTOMATIC_SHARING" in
    ready) : > "$socket" ;;
    refused) exit 255 ;;
esac
exec sleep 30
"#;
        if let Ok(case) = std::env::var(CASE) {
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            let worker = WorkerConfig {
                host: "shared.invalid".into(),
                ..WorkerConfig::default()
            };
            let transfer = TransferConfig::default();
            let masters = || std::fs::read_to_string(home.join("masters")).unwrap_or_default();
            let started = Instant::now();
            for failing in [false, true] {
                let before = masters().lines().count();
                let outcome =
                    with_owned_offload_ssh(worker.clone(), &transfer, "", None, None, async {
                        while masters().lines().count() == before
                            || (case == "ready"
                                && offload_ssh_transport_arguments(&worker).is_none())
                        {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        if case == "ready" {
                            let shell = offload_ssh_transport_shell_arguments(&worker).unwrap();
                            assert!(shell.starts_with("'-S' "), "{shell}");
                            // A forced proxy would forbid dialing the worker.
                            assert!(!shell.contains("ProxyCommand"), "{shell}");
                            let mut stderr = b"remote: mux_client_x\n".to_vec();
                            leave_refused_ssh_sharing(&mut stderr);
                            assert_eq!(stderr, b"remote: mux_client_x\n");
                            assert!(offload_ssh_transport_arguments(&worker).is_some());
                            // OpenSSH 10.2 with MaxSessions 1, then with a dead master.
                            for refusal in [
                                "mux_client_request_session: session request failed: \
                                 Session open refused by peer\n",
                                "Control socket connect(/h/m): Connection refused\n",
                            ] {
                                let mut stderr = format!("{refusal}from the worker\n").into_bytes();
                                leave_refused_ssh_sharing(&mut stderr);
                                assert_eq!(stderr, b"from the worker\n");
                                assert!(offload_ssh_transport_arguments(&worker).is_none());
                                assert!(offload_ssh_transport_shell_arguments(&worker).is_none());
                            }
                        } else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            assert!(offload_ssh_transport_arguments(&worker).is_none());
                        }
                        anyhow::ensure!(!failing, "the build's own failure");
                        Ok(42)
                    })
                    .await;
                match outcome {
                    Ok(value) => assert!(!failing && value == 42),
                    Err(error) => {
                        assert!(failing);
                        assert_eq!(error.to_string(), "the build's own failure");
                    }
                }
            }
            for pid in masters().lines() {
                let alive = || {
                    std::process::Command::new("/bin/kill")
                        .args(["-0", pid])
                        .stderr(Stdio::null())
                        .status()
                        .unwrap()
                        .success()
                };
                while alive() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            // An unanswered connection is given up, not waited for.
            assert!(started.elapsed() < Duration::from_secs(8));
            std::fs::write(home.join("finished"), masters()).unwrap();
            return;
        }

        let name = concat!(
            module_path!(),
            "::automatic_ssh_sharing_never_decides_a_dispatch"
        );
        let (_, name) = name.split_once("::").unwrap();
        for case in ["ready", "refused", "silent"] {
            let home = tempfile::tempdir().unwrap();
            let bin = home.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            rch_common::testing::write_program(&bin.join("ssh"), FAKE_SSH, 0o755);
            let path = std::env::var_os("PATH").unwrap_or_default();
            let path =
                std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&path)))
                    .unwrap();
            let output = timeout(
                Duration::from_secs(30),
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", name, "--nocapture"])
                    .env(CASE, case)
                    .env("HOME", home.path())
                    .env("PATH", path)
                    .env("RCH_MOCK_SSH", "0")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("a dispatch must not wait for its shared connection")
            .unwrap();
            assert!(
                output.status.success(),
                "{case}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let masters = std::fs::read_to_string(home.path().join("finished")).unwrap();
            assert_eq!(masters.lines().count(), 2, "{case}: one dial per dispatch");
        }
    }

    #[tokio::test]
    async fn owned_offload_reuse_exclusions_do_not_connect() {
        let worker = WorkerConfig {
            host: "must-not-connect.invalid".into(),
            ..WorkerConfig::default()
        };
        let transfer = TransferConfig {
            ssh_control_persist_secs: Some(0),
            ..TransferConfig::default()
        };
        let value = with_owned_offload_ssh(worker.clone(), &transfer, "", None, None, async {
            assert!(offload_ssh_transport_arguments(&worker).is_none());
            Ok(42)
        })
        .await
        .unwrap();
        assert_eq!(value, 42);
        let mut windows = worker.clone();
        windows.tags = vec!["os:windows".into()];
        let mut mock = worker;
        mock.host = "mock://dispatch".into();
        for excluded in [windows, mock] {
            for setting in [None, Some(0), Some(60)] {
                let transfer = TransferConfig {
                    ssh_control_persist_secs: setting,
                    ..TransferConfig::default()
                };
                with_owned_offload_ssh(excluded.clone(), &transfer, "", None, None, async {
                    assert!(offload_ssh_transport_arguments(&excluded).is_none());
                    Ok(())
                })
                .await
                .unwrap();
            }
        }
    }

    #[test]
    fn claim_write_failure_is_a_storage_fault_on_the_registry_filesystem() {
        let worker = WorkerId::new("ovh-a");
        // As observed on fmd: the tmpfs quota for the worker user was full.
        let stderr = "rch-source-registry: 74: printf: printf: I/O error\n\
                      RCH_SOURCE_CLAIM_WRITE_FAILED /tmp/rch-source-authority-locks/claims-v1/.record-write.WpovmeJjGe\n\
                      RCH: durable source ownership: cannot persist source cancellation";
        let fault = source_claim_write_fault(&worker, stderr).unwrap();
        assert_eq!(fault.worker_id, "ovh-a");
        assert_eq!(fault.roots, ["/tmp/rch-source-authority-locks/claims-v1"]);
        let error = anyhow::anyhow!("source-authority lock on ovh-a exited before acquisition")
            .context(fault)
            .context("source preparation failed");
        assert!(crate::transfer::find_remote_upload_disk_full(&error).is_some());
        // Other refusals, a quoted marker, and relative or bare paths are not faults.
        for stderr in [
            "RCH: durable source ownership: unfinished overlapping source owner",
            "note: RCH_SOURCE_CLAIM_WRITE_FAILED /tmp/x/y",
            "RCH_SOURCE_CLAIM_WRITE_FAILED relative/file",
            "RCH_SOURCE_CLAIM_WRITE_FAILED /file",
            "",
        ] {
            assert!(
                source_claim_write_fault(&worker, stderr).is_none(),
                "{stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_worker_ownership_repair_streams_large_closure() {
        let _guard = test_guard!();
        const DIR_ENV: &str = "RCH_OWNERSHIP_TEST_DIR";
        const ROOT_ENV: &str = "RCH_OWNERSHIP_TEST_ROOT";

        // Re-enter this test in a child with its own PATH. Do not mutate the
        // process-wide environment while the rest of the test suite runs.
        if let Some(dir) = std::env::var_os(DIR_ENV) {
            let dir = PathBuf::from(dir);
            let worker = WorkerConfig {
                id: WorkerId::new("ownership-stdin-test"),
                host: "ownership-test.invalid".into(),
                user: "ubuntu".into(),
                ..WorkerConfig::default()
            };
            assert!(!should_skip_remote_preflight(&worker));
            let reporter = HookReporter::new(OutputVisibility::Summary);
            let mut roots: Vec<PathBuf> = (0..4096)
                .map(|i| {
                    dir.join("missing")
                        .join(format!("dep-{i:04}-{}", "x".repeat(160)))
                })
                .collect();
            // An existing, shell-sensitive root at the end also proves that
            // the large payload was not truncated or its roots reinterpreted.
            roots.push(PathBuf::from(std::env::var_os(ROOT_ENV).unwrap()));
            let topology = dir.join("topology");
            std::fs::create_dir(&topology).unwrap();
            let policy = PathTopologyPolicy::new(topology.clone(), topology);
            let (script, _) = worker_mirror_preflight_command(
                &worker,
                &policy,
                &roots,
                &Default::default(),
                None,
                false,
            )
            .unwrap();
            assert!(script.len() > 128 * 1024);

            for (mode, error, calls) in [
                ("healthy", None, "detect\n"),
                ("repair", None, "detect\nrepair\ndetect\n"),
                ("check-unavailable", None, "detect\n"),
                (
                    "unavailable",
                    Some((46, "RCH_OWNERSHIP_REPAIR_UNAVAILABLE:detected=1")),
                    "detect\nrepair\n",
                ),
                (
                    "partial",
                    Some((47, "RCH_OWNERSHIP_PARTIAL:remaining=1")),
                    "detect\nrepair\ndetect\n",
                ),
            ] {
                std::fs::write(dir.join("mode"), mode).unwrap();
                std::fs::write(dir.join("state"), "pending").unwrap();
                std::fs::write(dir.join("calls"), "").unwrap();
                std::fs::write(dir.join("ssh_calls"), "").unwrap();
                let result = timeout(
                    Duration::from_secs(20),
                    ensure_worker_projects_topology(
                        &worker,
                        &reporter,
                        &policy,
                        &roots,
                        &Default::default(),
                        None,
                        false,
                    ),
                )
                .await
                .expect("ownership repair must not hang on stdin/EOF");
                if let Some((code, marker)) = error {
                    let error = result.expect_err(mode).to_string();
                    assert!(error.contains(&format!("status Some({code})")), "{error}");
                    assert!(error.contains(marker), "{error}");
                } else {
                    result.expect(mode);
                }
                assert_eq!(
                    std::fs::read(dir.join("payload")).unwrap(),
                    script.as_bytes()
                );
                assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap(), calls);
                assert_eq!(
                    std::fs::read_to_string(dir.join("ssh_calls")).unwrap(),
                    "request\n",
                    "topology and ownership must share one remote round trip",
                );
            }
            std::fs::write(dir.join("calls"), "").unwrap();
            std::fs::write(dir.join("ssh_calls"), "").unwrap();
            let missing = dir.join("missing topology");
            let unavailable = PathTopologyPolicy::new(missing.clone(), missing.clone());
            let error = ensure_worker_projects_topology(
                &worker,
                &reporter,
                &unavailable,
                &roots,
                &Default::default(),
                None,
                false,
            )
            .await
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("RCH_TOPOLOGY_ERR_INITIALIZATION_REQUIRED")
            );
            assert!(!missing.exists());
            assert!(
                std::fs::read(dir.join("calls")).unwrap().is_empty(),
                "topology failure must prevent every ownership operation"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("ssh_calls")).unwrap(),
                "request\n"
            );
            // A function's nonzero return is different from an explicit
            // shell exit. The batching caller must not suppress errexit and
            // let an alias conflict fall through to ownership repair.
            std::fs::write(dir.join("ssh_calls"), "").unwrap();
            let conflict = dir.join("conflicting alias");
            std::fs::create_dir(&conflict).unwrap();
            let conflicting =
                PathTopologyPolicy::new(policy.canonical_root().to_path_buf(), conflict.clone());
            let error = ensure_worker_projects_topology(
                &worker,
                &reporter,
                &conflicting,
                &roots,
                &Default::default(),
                None,
                false,
            )
            .await
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK")
            );
            assert!(conflict.is_dir() && !conflict.is_symlink());
            assert!(std::fs::read(dir.join("calls")).unwrap().is_empty());
            assert_eq!(
                std::fs::read_to_string(dir.join("ssh_calls")).unwrap(),
                "request\n"
            );
            std::fs::write(dir.join("finished"), "ok").unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let root = dir.path().join("root with ' quotes; $cash `echo nope`");
        std::fs::create_dir(&root).unwrap();
        rch_common::testing::write_program(
            &bin.join("ssh"),
            r#"#!/bin/sh
set -eu
LC_ALL=C
export LC_ALL
remote=''
connect_timeout=''
for arg; do
    [ "${#arg}" -lt 131072 ] || exit 90
    case "$arg" in ConnectTimeout=*) connect_timeout=$arg ;; esac
    remote=$arg
done
[ "$remote" = "$RCH_TEST_PREFLIGHT_READER" ] || exit 91
[ "$connect_timeout" = ConnectTimeout=20 ] || exit 99
echo request >> "$RCH_OWNERSHIP_TEST_DIR/ssh_calls"
cat > "$RCH_OWNERSHIP_TEST_DIR/payload"
# Execute the real remote wrapper and script, replacing only privileged work.
{
cat <<'RCH_TEST_SUDO'
sudo() {
    [ "$1" = -n ] && [ "$2" = find ] || return 92
    shift 2
    [ "$1" = "$RCH_OWNERSHIP_TEST_ROOT" ] || return 93
    shift
    [ "$1" = -xdev ] && [ "$2" = -user ] && [ "$3" = root ] || return 94
    shift 3
    mode=$(cat "$RCH_OWNERSHIP_TEST_DIR/mode")
    case "$1" in
        -print)
            [ "$#" -eq 1 ] || return 95
            echo detect >> "$RCH_OWNERSHIP_TEST_DIR/calls"
            [ "$mode" != check-unavailable ] || return 1
            if [ "$mode" != healthy ] && [ "$(cat "$RCH_OWNERSHIP_TEST_DIR/state")" != repaired ]; then
                printf 'root-owned-entry\n'
            fi
            ;;
        -exec)
            [ "$#" -eq 6 ] && [ "$2" = chown ] && [ "$3" = -h ] &&
                [ "$4" = ubuntu ] && [ "$5" = '{}' ] && [ "$6" = + ] || return 96
            echo repair >> "$RCH_OWNERSHIP_TEST_DIR/calls"
            [ "$mode" != unavailable ] || return 1
            if [ "$mode" = repair ]; then
                echo repaired > "$RCH_OWNERSHIP_TEST_DIR/state"
            fi
            ;;
        *) return 97 ;;
    esac
}
RCH_TEST_SUDO
cat "$RCH_OWNERSHIP_TEST_DIR/payload"
} | /bin/sh -c "$remote"
"#,
            0o755,
        );
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(bin).chain(std::env::split_paths(&old_path));
        let path = std::env::join_paths(paths).unwrap();
        let test_name = concat!(
            module_path!(),
            "::test_worker_ownership_repair_streams_large_closure"
        );
        let test_name = test_name.split_once("::").unwrap().1;
        let output = timeout(
            Duration::from_secs(60),
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test_name, "--nocapture"])
                .env(DIR_ENV, dir.path())
                .env(ROOT_ENV, &root)
                .env("RCH_TEST_PREFLIGHT_READER", PREFLIGHT_STDIN_READER)
                .env("PATH", path)
                .env("RCH_MOCK_SSH", "0")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("isolated ownership regression timed out")
        .expect("start isolated ownership regression");
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            dir.path().join("finished").is_file(),
            "child test did not run"
        );
    }

    #[test]
    fn source_authority_lock_keys_are_sorted_deduplicated_and_root_stable() {
        let _guard = test_guard!();
        let forward = source_authority_lock_paths(&[
            "/data/projects/franken_whisper".to_string(),
            "/data/projects/frankensqlite".to_string(),
            "/data/projects/frankensqlite".to_string(),
        ]);
        let reverse = source_authority_lock_paths(&[
            "/data/projects/frankensqlite".to_string(),
            "/data/projects/franken_whisper".to_string(),
        ]);

        assert_eq!(forward, reverse, "input order must not change lock order");
        assert_eq!(forward.len(), 2, "duplicate roots need one authority lock");
        assert_eq!(
            source_authority_lock_paths(&["/data/projects/frankensqlite".to_string()]),
            source_authority_lock_paths(&["/data/projects/frankensqlite".to_string()]),
            "the same canonical root must serialize source-only revisions even when their project hashes differ"
        );
    }

    fn exclusive_source_locks(paths: &[String]) -> Vec<SourceAuthorityLockSpec> {
        paths
            .iter()
            .map(|path| SourceAuthorityLockSpec {
                path: path.clone(),
                shared: false,
            })
            .collect()
    }

    #[test]
    fn canonical_source_authority_root_repairs_only_benign_spellings() {
        // bd-4d1hs: the exact root a dead fleet lease recorded.
        let recorded = "/data/tmp/landing/c9-beads/";
        assert!(source_authority_lock_plan(&[recorded.into()], false).is_err());
        let canonical = canonical_source_authority_root(recorded);
        assert_eq!(canonical, "/data/tmp/landing/c9-beads");
        assert!(source_authority_lock_plan(&[canonical], false).is_ok());

        assert_eq!(canonical_source_authority_root("/a//b/./c/"), "/a/b/c");
        assert_eq!(canonical_source_authority_root("/"), "/");
        assert_eq!(canonical_source_authority_root("/a/b"), "/a/b");
        // Not merely mis-spelled: left as-is so the lock plan still refuses it.
        for unsafe_root in ["relative/dir/", "/a/../b/", "/a/b\n"] {
            assert_eq!(canonical_source_authority_root(unsafe_root), unsafe_root);
            assert!(source_authority_lock_plan(&[unsafe_root.into()], false).is_err());
        }
    }

    #[test]
    fn source_authority_hierarchy_uses_one_order_and_strongest_mode() {
        let forward =
            source_authority_lock_plan(&["/a/child".into(), "/b/child".into(), "/a".into()], true)
                .unwrap();
        let reverse = source_authority_lock_plan(
            &[
                "/a".into(),
                "/b/child".into(),
                "/a/child".into(),
                "/a".into(),
            ],
            true,
        )
        .unwrap();
        assert_eq!(forward, reverse);
        let expected = [
            ("/", true),
            ("/a", false),
            ("/a/child", false),
            ("/b", true),
            ("/b/child", false),
        ]
        .into_iter()
        .map(|(root, shared)| SourceAuthorityLockSpec {
            path: source_authority_lock_path(root),
            shared,
        })
        .collect::<Vec<_>>();
        assert_eq!(forward, expected);
        for root in ["relative", "/a/../b", "/a/./b", "/a//b", "/a/"] {
            assert!(source_authority_lock_plan(&[root.into()], true).is_err());
        }
        let paired = source_authority_lock_plan(&["/private/child".into()], false).unwrap();
        assert_eq!(
            paired,
            exclusive_source_locks(&[source_authority_lock_path("/private/child")])
        );
    }

    /// A started execution is "lost" only when its activity lock is free and
    /// no receipt exists (or the whole registry is gone); a held lock means it
    /// is still running and a receipt means it completed.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_execution_probe_distinguishes_active_completed_and_lost() {
        use std::process::{Command, Stdio};
        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        std::fs::create_dir(&registry).unwrap();
        let identity = "0123456789abcdef0123456789abcdef";
        let receipt = tmp.path().join("recovery-1-id");
        let probe = |registry: &Path| {
            let script = remote_execution_probe_script(
                registry.to_str().unwrap(),
                identity,
                receipt.to_str().unwrap(),
            )
            .unwrap();
            let output = Command::new("sh").arg("-c").arg(script).output().unwrap();
            assert!(output.status.success());
            let lost = parse_remote_execution_probe(&output).unwrap();
            let verdict = String::from_utf8(output.stdout).unwrap().trim().to_owned();
            assert_eq!(lost, verdict == "RCH_EXEC_LOST");
            verdict
        };

        assert_eq!(probe(&registry), "RCH_EXEC_LOST", "free lock, no receipt");
        assert_eq!(
            probe(&tmp.path().join("absent")),
            "RCH_EXEC_LOST",
            "registry gone"
        );

        let lock = registry.join(format!("{identity}.activity.lock"));
        // One process holds the lock (the shell execs into sleep, keeping fd
        // 9), so killing it frees the lock. `flock <file> sleep` would leave
        // the lock with the surviving sleep child: the very inheritance the
        // probe relies on to see a live execution.
        let mut holder = Command::new("sh")
            .arg("-c")
            .arg("exec 9>\"$1\" && flock -x 9 && exec sleep 30")
            .arg("lock-holder")
            .arg(&lock)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while Command::new("flock")
            .args(["-n"])
            .arg(&lock)
            .arg("true")
            .status()
            .unwrap()
            .success()
        {
            assert!(std::time::Instant::now() < deadline, "holder never locked");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(probe(&registry), "RCH_EXEC_ACTIVE", "lock held");
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!(
            probe(&registry),
            "RCH_EXEC_LOST",
            "killed and reaped activity owner without a receipt"
        );

        std::fs::write(&receipt, "id 0\n").unwrap();
        assert_eq!(probe(&registry), "RCH_EXEC_COMPLETED", "receipt present");
    }

    #[cfg(unix)]
    #[test]
    fn execution_probe_requires_one_exact_successful_worker_verdict() {
        use std::os::unix::process::ExitStatusExt;

        for (stdout, expected) in [
            ("RCH_EXEC_ACTIVE\n", Some(false)),
            ("RCH_EXEC_COMPLETED\n", Some(false)),
            ("RCH_EXEC_LOST\n", Some(true)),
            ("", None),
            ("RCH_EXEC_UNKNOWN\n", None),
            ("diagnostic\nRCH_EXEC_LOST\n", None),
            ("RCH_EXEC_ACTIVE\nRCH_EXEC_LOST\n", None),
            ("RCH_EXEC_LOST\nRCH_EXEC_LOST\n", None),
        ] {
            let output = Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            };
            assert_eq!(
                parse_remote_execution_probe(&output).ok(),
                expected,
                "{stdout:?}"
            );
        }
        for stdout in [
            b"RCH_EXEC_LOST\n".as_slice(),
            b"RCH_EXEC_ACTIVE\n".as_slice(),
        ] {
            let output = Output {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: stdout.to_vec(),
                stderr: b"worker probe failed".to_vec(),
            };
            assert!(parse_remote_execution_probe(&output).is_err());
        }
        let invalid_utf8 = Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: vec![0xff],
            stderr: Vec::new(),
        };
        assert!(parse_remote_execution_probe(&invalid_utf8).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn remote_execution_probe_keeps_flock_failures_distinct_from_contention() {
        use std::process::Command;

        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("registry");
        let bin = directory.path().join("bin");
        let absent_bin = directory.path().join("empty-bin");
        for path in [&registry, &bin, &absent_bin] {
            std::fs::create_dir(path).unwrap();
        }
        let script = remote_execution_probe_script(
            registry.to_str().unwrap(),
            "0123456789abcdef0123456789abcdef",
            directory.path().join("receipt").to_str().unwrap(),
        )
        .unwrap();
        rch_common::testing::write_program(
            &bin.join("flock"),
            "#!/bin/sh\n[ \"$1\" = -n ] && [ \"$2\" = -E ] && [ \"$3\" = 75 ] || exit 99\nexit \"$RCH_TEST_FLOCK_STATUS\"\n",
            0o755,
        );
        for status in [1, 2, 66, 69, 75, 127] {
            let output = Command::new("/bin/sh")
                .args(["-c", &script])
                .env("PATH", &bin)
                .env("RCH_TEST_FLOCK_STATUS", status.to_string())
                .output()
                .unwrap();
            if status == 75 {
                assert!(output.status.success());
                assert_eq!(output.stdout, b"RCH_EXEC_ACTIVE\n");
                assert!(!parse_remote_execution_probe(&output).unwrap());
            } else {
                assert_eq!(output.status.code(), Some(status));
                assert!(output.stdout.is_empty());
                assert!(parse_remote_execution_probe(&output).is_err());
            }
        }
        let unavailable = Command::new("/bin/sh")
            .args(["-c", &script])
            .env("PATH", absent_bin)
            .output()
            .unwrap();
        assert_eq!(unavailable.status.code(), Some(127));
        assert!(unavailable.stdout.is_empty());
        assert!(parse_remote_execution_probe(&unavailable).is_err());
    }

    /// Removed when the test ends. A registry holds a 64 MiB recovery reserve,
    /// so one run of these tests used to leave 1 GB behind in `/tmp`.
    #[cfg(target_os = "linux")]
    struct SourceLockTestDir(tempfile::TempDir);

    #[cfg(target_os = "linux")]
    impl std::ops::Deref for SourceLockTestDir {
        type Target = Path;

        fn deref(&self) -> &Path {
            self.0.path()
        }
    }

    #[cfg(target_os = "linux")]
    fn source_lock_test_dir() -> SourceLockTestDir {
        use std::os::unix::fs::PermissionsExt as _;

        // RCH places TMPDIR inside its exclusively held source snapshot.
        // These tests acquire real hierarchical source locks, so their
        // independent repositories must be outside that enclosing grant.
        let directory = tempfile::Builder::new()
            .prefix("rch-source-lock-test-")
            .tempdir_in("/tmp")
            .unwrap();
        // Custody rejects writable-by-others parents independently of the
        // caller's umask. Positive fixtures must establish that contract.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        SourceLockTestDir(directory)
    }

    #[cfg(target_os = "linux")]
    async fn claim_test_source_closure(roots: &[String]) -> RemoteSourceAuthorityLock {
        let locks = source_authority_lock_plan(roots, true).unwrap();
        let script = build_remote_source_authority_lock_cmd(
            REMOTE_SOURCE_AUTHORITY_LOCK_DIR,
            &locks,
            "CLOSURE_READY",
        )
        .unwrap();
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("local-closure-regression"),
            "CLOSURE_READY",
            bootstrap.as_deref(),
            Duration::from_secs(10),
            false,
        )
        .await
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    async fn claim_test_durable_source_closure(
        registry: &Path,
        roots: &[String],
        identity: &str,
        operation: &str,
    ) -> anyhow::Result<RemoteSourceAuthorityLock> {
        let locks = source_authority_lock_plan(roots, true)?;
        let script = build_durable_source_authority_lock_cmd(
            REMOTE_SOURCE_AUTHORITY_LOCK_DIR,
            registry.to_str().unwrap(),
            &locks,
            roots,
            identity,
            operation,
            "DURABLE_READY",
        )?;
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        let mut guard = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("durable-source-regression"),
            "DURABLE_READY",
            bootstrap.as_deref(),
            Duration::from_secs(10),
            false,
        )
        .await?;
        guard.release_request = Some(format!("RCH_SOURCE_AUTHORITY_RELEASE:{identity}"));
        Ok(guard)
    }

    /// A registry fixture's parent, owner-only like the tree production
    /// creates under `umask 077`. A plain tempdir follows the caller's umask
    /// (0775 under the fleet's 002), and the registry refuses a group-writable
    /// parent (bd-t19ig).
    #[cfg(unix)]
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    /// A worker reaches placement only after rchd's registry health probe
    /// provisions the recovery reserve (`readiness_command`). Admission then
    /// shares that lease; a fresh registry instead races first provisioning,
    /// which refuses concurrent openers by design ("refused, not awaited").
    #[cfg(target_os = "linux")]
    async fn provision_test_recovery_reserve(registry: &Path) {
        let registry = registry.to_str().unwrap();
        let script = format!(
            "{}{}\n",
            source_registry_recovery_setup(registry),
            reserve_wrapper(
                |registry, _| rch_common::recovery_reserve::readiness_command(registry),
                registry,
                "",
            ),
        );
        let output = Command::new("sh")
            .args(["-c", &script])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    async fn test_source_intent(
        registry: &Path,
        roots: &[String],
        identity: &str,
        operation: &str,
    ) -> Output {
        Command::new("sh")
            .args([
                "-c",
                &source_intent_command(registry.to_str().unwrap(), roots, identity, operation)
                    .unwrap(),
            ])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    fn source_upload_test_receiver(
        registry: &Path,
        identity: &str,
        root: &Path,
    ) -> tokio::process::Child {
        let prefix = source_authority_upload_prefix_at(
            registry.to_str().unwrap(),
            identity,
            root.to_str().unwrap(),
        )
        .unwrap();
        // A receiver may sanitize inherited FDs. The upload supervisor, not
        // this test shell's descriptor convention, must retain the locks.
        let receiver = "exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; printf ready; IFS= read -r payload || exit 79; printf '%s' \"$payload\" > \"$1/uploaded\"";
        Command::new("sh")
            .args([
                "-c",
                &format!(
                    "exec {prefix} sh -c {} upload-test {}",
                    shell_escape::escape(receiver.into()),
                    shell_escape::escape(root.to_string_lossy()),
                ),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    async fn source_upload_test_ready(child: &mut tokio::process::Child) {
        use tokio::io::AsyncReadExt as _;
        let mut ready = [0; 5];
        timeout(
            Duration::from_secs(10),
            child.stdout.as_mut().unwrap().read_exact(&mut ready),
        )
        .await
        .expect("source upload did not start")
        .expect("source upload readiness stream closed");
        assert_eq!(&ready, b"ready");
    }

    #[cfg(target_os = "linux")]
    async fn source_upload_test_finish(mut child: tokio::process::Child, payload: &str) {
        use tokio::io::AsyncWriteExt as _;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("{payload}\n").as_bytes())
            .await
            .unwrap();
        drop(child.stdin.take());
        let output = timeout(Duration::from_secs(10), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_uploads_overlap_disjoint_roots_and_fence_exclusive_activity() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let first_root = directory.join("first ' quoted");
        let second_root = directory.join("second $literal");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        let roots = vec![
            first_root.display().to_string(),
            second_root.display().to_string(),
        ];
        let owner = claim_test_durable_source_closure(&registry, &roots, "c001", "acquire")
            .await
            .unwrap();
        let mut first = source_upload_test_receiver(&registry, "c001", &first_root);
        let mut second = source_upload_test_receiver(&registry, "c001", &second_root);
        source_upload_test_ready(&mut first).await;
        source_upload_test_ready(&mut second).await;
        // Both receivers reached their held point before either was released.
        // HUP and sanitized child FDs must not let verification pass them.
        assert!(
            Command::new("kill")
                .args(["-HUP", &first.id().unwrap().to_string()])
                .status()
                .await
                .unwrap()
                .success()
        );
        let prefix =
            source_authority_activity_prefix_at(registry.to_str().unwrap(), "c001").unwrap();
        let artifact = directory.join("verified");
        let mut verifier = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "exec {prefix} sh -c 'cat -- \"$1/uploaded\" \"$2/uploaded\" > \"$3\"' verify {} {} {}",
                    shell_escape::escape(first_root.to_string_lossy()),
                    shell_escape::escape(second_root.to_string_lossy()),
                    shell_escape::escape(artifact.to_string_lossy()),
                ),
            ])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), verifier.wait())
                .await
                .is_err()
        );
        source_upload_test_finish(first, "first").await;
        assert!(
            timeout(Duration::from_millis(150), verifier.wait())
                .await
                .is_err()
        );
        assert!(!artifact.exists());
        source_upload_test_finish(second, "second").await;
        assert!(
            timeout(Duration::from_secs(10), verifier.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        assert_eq!(std::fs::read_to_string(artifact).unwrap(), "firstsecond");
        owner.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_uploads_serialize_same_and_nested_roots() {
        use tokio::io::AsyncReadExt as _;
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let root = directory.join("source");
        let nested = root.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let owner = claim_test_durable_source_closure(
            &registry,
            &[root.display().to_string()],
            "c002",
            "acquire",
        )
        .await
        .unwrap();
        for second_root in [&root, &nested] {
            let mut first = source_upload_test_receiver(&registry, "c002", &root);
            source_upload_test_ready(&mut first).await;
            let mut second = source_upload_test_receiver(&registry, "c002", second_root);
            let mut ready = [0; 5];
            assert!(
                timeout(
                    Duration::from_millis(150),
                    second.stdout.as_mut().unwrap().read_exact(&mut ready)
                )
                .await
                .is_err()
            );
            source_upload_test_finish(first, "parent").await;
            source_upload_test_ready(&mut second).await;
            source_upload_test_finish(second, "child").await;
            assert_eq!(
                std::fs::read_to_string(second_root.join("uploaded")).unwrap(),
                "child"
            );
        }
        owner.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_upload_cancellation_drains_every_receiver_and_fences_late_uploads() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let first_root = directory.join("first");
        let second_root = directory.join("second");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        let roots = vec![
            first_root.display().to_string(),
            second_root.display().to_string(),
        ];
        let owner = claim_test_durable_source_closure(&registry, &roots, "c003", "acquire")
            .await
            .unwrap();
        let mut first = source_upload_test_receiver(&registry, "c003", &first_root);
        let mut second = source_upload_test_receiver(&registry, "c003", &second_root);
        source_upload_test_ready(&mut first).await;
        source_upload_test_ready(&mut second).await;
        let mut cancellation = Box::pin(test_source_intent(&registry, &roots, "c003", "cancel"));
        assert!(
            timeout(Duration::from_millis(150), &mut cancellation)
                .await
                .is_err()
        );
        source_upload_test_finish(first, "one").await;
        assert!(
            timeout(Duration::from_millis(150), &mut cancellation)
                .await
                .is_err()
        );
        source_upload_test_finish(second, "two").await;
        let cancelled = timeout(Duration::from_secs(10), cancellation)
            .await
            .unwrap();
        assert!(cancelled.status.success());
        assert_eq!(cancelled.stdout, b"owned");
        let late = source_upload_test_receiver(&registry, "c003", &first_root);
        let output = timeout(Duration::from_secs(10), late.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(73));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("source grant is cancelling"));
        assert_eq!(
            std::fs::read_to_string(first_root.join("uploaded")).unwrap(),
            "one"
        );
        let finished = test_source_intent(&registry, &roots, "c003", "finish-cancel").await;
        assert!(finished.status.success());
        drop(owner);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_upload_checks_claim_coverage_and_content_before_receiver() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let root = directory.join("source");
        let outside = directory.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let roots = vec![root.display().to_string()];
        let owner = claim_test_durable_source_closure(&registry, &roots, "c005", "acquire")
            .await
            .unwrap();
        let outside_upload = source_upload_test_receiver(&registry, "c005", &outside);
        let output = timeout(Duration::from_secs(10), outside_upload.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(73));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("outside its source grant"));
        assert!(!outside.join("uploaded").exists());

        let (contents, digest) = source_claim_roots(&roots).unwrap();
        let claim = registry.join(format!("c005.{digest}.claim"));
        std::fs::write(&claim, format!("{}\n", outside.display())).unwrap();
        let changed = source_upload_test_receiver(&registry, "c005", &root);
        let output = timeout(Duration::from_secs(10), changed.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(73));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("source grant content changed"));
        assert!(!root.join("uploaded").exists());
        std::fs::write(&claim, contents).unwrap();
        owner.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_upload_queued_before_cancellation_rechecks_after_activity_lock() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let root = directory.join("source");
        std::fs::create_dir_all(&root).unwrap();
        let roots = vec![root.display().to_string()];
        let owner = claim_test_durable_source_closure(&registry, &roots, "c006", "acquire")
            .await
            .unwrap();
        let (contents, digest) = source_claim_roots(&roots).unwrap();
        let cancel =
            source_registry_invocation(registry.to_str().unwrap(), "c006", &digest, "cancel");
        // Hold the real exclusive activity lock before the queued upload.
        // Publish the production cancellation transaction under that lock,
        // making the ordering deterministic without relying on flock fairness.
        let terminal = format!(
            "printf ready; IFS= read -r proceed || exit 79; {cancel} <<'RCH_TEST_CANCEL_ROOTS'\n{contents}RCH_TEST_CANCEL_ROOTS\n"
        );
        let command = format!(
            "exec flock -x -- {} sh -c {}",
            shell_escape::escape(registry.join("c006.activity.lock").to_string_lossy()),
            shell_escape::escape(terminal.into()),
        );
        let mut cancellation = Command::new("sh")
            .args(["-c", &command])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        source_upload_test_ready(&mut cancellation).await;
        let mut queued = source_upload_test_receiver(&registry, "c006", &root);
        let mut ready = [0; 5];
        assert!(
            timeout(
                Duration::from_millis(150),
                queued.stdout.as_mut().unwrap().read_exact(&mut ready)
            )
            .await
            .is_err()
        );
        cancellation
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"cancel\n")
            .await
            .unwrap();
        drop(cancellation.stdin.take());
        let output = timeout(Duration::from_secs(10), cancellation.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"owned");
        let output = timeout(Duration::from_secs(10), queued.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(73));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("source grant is cancelling"));
        assert!(!root.join("uploaded").exists());
        assert!(
            test_source_intent(&registry, &roots, "c006", "finish-cancel")
                .await
                .status
                .success()
        );
        drop(owner);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_upload_aliases_use_exclusive_activity_without_consuming_stdin() {
        use tokio::io::AsyncReadExt as _;
        for alias_kind in ["root", "scratch", "stamp"] {
            let directory = source_lock_test_dir();
            let registry = directory.join("registry");
            let first_root = directory.join("first");
            let second_root = directory.join("second");
            let alias = directory.join("alias");
            std::fs::create_dir_all(&first_root).unwrap();
            std::fs::create_dir_all(&second_root).unwrap();
            let selected = match alias_kind {
                "root" => {
                    std::os::unix::fs::symlink(&first_root, &alias).unwrap();
                    &alias
                }
                "scratch" => {
                    std::os::unix::fs::symlink(&second_root, first_root.join(".rch-tmp")).unwrap();
                    &first_root
                }
                "stamp" => {
                    std::fs::create_dir_all(first_root.join(".rch-tmp")).unwrap();
                    let target = directory.join("stamp-target");
                    std::fs::write(&target, "untouched").unwrap();
                    std::os::unix::fs::symlink(
                        target,
                        first_root.join(".rch-tmp/.rch-prune-stamp"),
                    )
                    .unwrap();
                    &first_root
                }
                _ => unreachable!(),
            };
            let roots = vec![
                selected.display().to_string(),
                second_root.display().to_string(),
            ];
            let owner = claim_test_durable_source_closure(&registry, &roots, "c004", "acquire")
                .await
                .unwrap();
            let mut first = source_upload_test_receiver(&registry, "c004", selected);
            source_upload_test_ready(&mut first).await;
            let mut second = source_upload_test_receiver(&registry, "c004", &second_root);
            let mut ready = [0; 5];
            assert!(
                timeout(
                    Duration::from_millis(150),
                    second.stdout.as_mut().unwrap().read_exact(&mut ready)
                )
                .await
                .is_err(),
                "{alias_kind} alias did not retain exclusive activity"
            );
            source_upload_test_finish(first, "literal ' $ payload").await;
            source_upload_test_ready(&mut second).await;
            source_upload_test_finish(second, "second").await;
            assert_eq!(
                std::fs::read_to_string(first_root.join("uploaded")).unwrap(),
                "literal ' $ payload"
            );
            owner.release().await.unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_upload_requires_matching_native_worker_before_receiver() {
        for probe in [
            None,
            Some("exit 2"),
            Some("printf '%s\\n' 'rch-wkr source-upload v0'"),
            Some("printf '%s\\n' 'rch-wkr source-upload v1' 'surplus'"),
            Some("printf '%s\\n' 'rch-wkr source-upload v1'; exit 9"),
        ] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let worker = directory.path().join("worker ' wrong");
            let reached = directory.path().join("unexpected-upload");
            if let Some(probe) = probe {
                let script = format!(
                    "#!/bin/sh\nif [ \"$2\" = probe ]; then {probe}; exit $?; fi\nprintf called > {}; exit 98\n",
                    shell_escape::escape(reached.to_string_lossy()),
                );
                rch_common::testing::write_program(&worker, script, 0o700);
            }
            let prefix = source_authority_upload_prefix_at(
                directory.path().join("registry").to_str().unwrap(),
                "c001",
                directory.path().join("source").to_str().unwrap(),
            )
            .unwrap();
            let output = std::process::Command::new("sh")
                .args(["-c", &format!("exec {prefix} sh -c 'exit 99'")])
                .env("RCH_WKR_BIN", &worker)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(73), "{probe:?}: {output:?}");
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("source upload authority"));
            assert!(
                !reached.exists(),
                "incompatible worker must not receive the upload"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn terminal_cancellation_requires_matching_native_settlement_worker() {
        for probe in [
            None,
            Some("exit 2"),
            Some("printf '%s\\n' 'rch-wkr source-settlement v0'"),
            Some("printf '%s\\n' 'rch-wkr source-settlement v1' 'surplus'"),
            Some("printf '%s\\n' 'rch-wkr source-settlement v1'; exit 9"),
        ] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let worker = directory.path().join("worker ' wrong");
            let reached = directory.path().join("unexpected-settlement");
            if let Some(probe) = probe {
                let script = format!(
                    "#!/bin/sh\nif [ \"$2\" = probe ]; then {probe}; exit $?; fi\nprintf called > {}; exit 98\n",
                    shell_escape::escape(reached.to_string_lossy()),
                );
                rch_common::testing::write_program(&worker, script, 0o700);
            }
            let command = source_cancellation_settlement_command(
                directory.path().join("current").to_str().unwrap(),
                directory.path().join("legacy").to_str().unwrap(),
                &["/owned/source".to_owned()],
                "ac05",
                "locate",
                "",
            )
            .unwrap();
            let output = std::process::Command::new("sh")
                .args(["-c", &command])
                .env("RCH_WKR_BIN", &worker)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(73),
                "probe={probe:?}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(!reached.exists());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("RCH_SOURCE_CANCELLATION_UNSETTLED")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn terminal_cancellation_command_preserves_quoted_evidence_and_exact_control_result() {
        use crate::hook::transfer_orchestration::recovery::worker_was_late;
        use rustix::fs::FlockOperation;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use tokio::io::AsyncWriteExt as _;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let registry = directory.path().join("registry ' ; $literal `literal`");
        let legacy = directory.path().join("absent legacy ' registry");
        let control = directory.path().join("control receipts");
        std::fs::create_dir(&registry).unwrap();
        std::fs::create_dir(&control).unwrap();
        for path in [directory.path(), registry.as_path(), control.as_path()] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for name in ["released", "cancelled", "quarantine"] {
            let path = registry.join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let source = directory
            .path()
            .join("source ' ; $(touch expanded-dollar) `touch expanded-backtick`");
        let roots = vec![source.display().to_string()];
        let identity = "ac03";
        // A previously cancelled token retains its original mutex inodes.
        // Settlement must drain these, never create a new activity-lock inode
        // and mistake it for evidence that an old holder has finished.
        for name in [
            "metadata.lock".to_owned(),
            format!("{identity}.activity.lock"),
        ] {
            let lock = registry.join(name);
            std::fs::write(&lock, b"").unwrap();
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (body, digest) = source_claim_roots(&roots).unwrap();
        let fence = registry.join(format!("{identity}.{digest}.cancelling"));
        let receipt = registry
            .join("cancelled")
            .join(format!("{identity}.{digest}.claim"));
        std::fs::write(&fence, &body).unwrap();
        std::fs::set_permissions(&fence, std::fs::Permissions::from_mode(0o600)).unwrap();
        for attempt in 0..6 {
            let discover = attempt == 0;
            let locate = attempt == 1;
            let command = source_cancellation_settlement_command(
                registry.to_str().unwrap(),
                legacy.to_str().unwrap(),
                &roots,
                identity,
                if discover {
                    "discover"
                } else if locate {
                    "locate"
                } else {
                    "settle-cancel"
                },
                if discover || locate { "" } else { "current" },
            )
            .unwrap();
            let contract = if discover {
                "RCH_SOURCE_AUTHORITY_DISCOVERY"
            } else if locate {
                "RCH_SOURCE_AUTHORITY_NAMESPACE"
            } else {
                "RCH_SOURCE_CANCELLATION_SETTLED"
            };
            let remote = build_remote_shell_command(
                WorkerPlatform::Posix,
                &format!("set -- {contract}\n{}", source_namespace_control_script()),
            );
            if attempt == 4 {
                // Replace just this name: the complete receipt and original
                // immutable fence inode remain intact, and a contradictory
                // replacement must not be repaired or acknowledged.
                std::fs::rename(&fence, registry.join("retained-cancellation-fence")).unwrap();
                std::fs::write(&fence, b"/incomplete\n").unwrap();
            } else if attempt == 5 {
                // Separately corrupt the shared immutable inode in place.
                // Both names must now fail the roots digest; neither may be
                // rewritten from caller-supplied roots to manufacture success.
                std::fs::rename(&fence, registry.join("retained-invalid-fence")).unwrap();
                std::fs::hard_link(&receipt, &fence).unwrap();
                std::fs::write(&fence, b"/incomplete\n").unwrap();
                assert_eq!(
                    std::fs::metadata(&fence).unwrap().ino(),
                    std::fs::metadata(&receipt).unwrap().ino()
                );
                assert_eq!(std::fs::read(&receipt).unwrap(), b"/incomplete\n");
            }
            let refused_evidence = (attempt >= 4).then(|| {
                [&fence, &receipt].map(|path| {
                    (
                        std::fs::metadata(path).unwrap().ino(),
                        std::fs::read(path).unwrap(),
                    )
                })
            });
            // Use the real generated upload, login-shell quoting and bounded
            // controller, including the exact shell boundaries used in
            // production to preserve quoted evidence and reply contracts.
            let ask = async || {
                let mut child = Command::new("sh")
                    .args(["-c", &remote])
                    .current_dir(directory.path())
                    .env("TMPDIR", &control)
                    .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let mut input = child.stdin.take().unwrap();
                input.write_all(command.as_bytes()).await.unwrap();
                drop(input);
                timeout(Duration::from_secs(30), child.wait_with_output())
                    .await
                    .expect("metadata controller did not terminate")
                    .unwrap()
            };
            if attempt == 2 {
                // While other claims hold the registry, the worker answers that
                // it is busy and changes nothing. The client recognizes that
                // answer and may send the same request again (bd-k70be).
                let held = std::fs::File::open(registry.join("metadata.lock")).unwrap();
                rustix::fs::flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
                let busy = ask().await;
                assert_eq!(busy.status.code(), Some(73));
                assert!(busy.stdout.is_empty());
                let answer = String::from_utf8_lossy(&busy.stderr).into_owned();
                assert!(
                    worker_was_late(&anyhow::anyhow!(answer.clone())),
                    "{answer}"
                );
                assert_eq!(std::fs::read(&fence).unwrap(), body.as_bytes());
                assert!(!receipt.exists());
                rustix::fs::flock(&held, FlockOperation::Unlock).unwrap();
            }
            let output = ask().await;
            if attempt < 4 {
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(
                    output.stdout,
                    if discover {
                        b"RCH_SOURCE_AUTHORITY_DISCOVERY current\n".as_slice()
                    } else if locate {
                        b"RCH_SOURCE_AUTHORITY_NAMESPACE current\n".as_slice()
                    } else {
                        b"RCH_SOURCE_CANCELLATION_SETTLED\n".as_slice()
                    }
                );
                assert_eq!(std::fs::read(&fence).unwrap(), body.as_bytes());
            } else {
                assert_eq!(output.status.code(), Some(73));
                assert!(output.stdout.is_empty());
                let answer = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(answer.contains("RCH_SOURCE_CANCELLATION_UNSETTLED"));
                assert!(!worker_was_late(&anyhow::anyhow!(answer)));
                assert_eq!(std::fs::read(&fence).unwrap(), b"/incomplete\n");
                for (path, (inode, bytes)) in [&fence, &receipt]
                    .into_iter()
                    .zip(refused_evidence.as_ref().unwrap())
                {
                    assert_eq!(std::fs::metadata(path).unwrap().ino(), *inode);
                    assert_eq!(std::fs::read(path).unwrap(), *bytes);
                }
                assert!(!registry.join(format!("{identity}.{digest}.claim")).exists());
                assert!(
                    !registry
                        .join(format!("{identity}.{digest}.pending"))
                        .exists()
                );
            }
            if discover || locate {
                assert!(
                    !receipt.exists(),
                    "namespace discovery published a cancellation receipt"
                );
            } else {
                assert_eq!(
                    std::fs::read(&receipt).unwrap(),
                    if attempt == 5 {
                        b"/incomplete\n".as_slice()
                    } else {
                        body.as_bytes()
                    }
                );
            }
            assert!(!source.exists(), "metadata recovery created a source root");
            assert!(!directory.path().join("expanded-dollar").exists());
            assert!(!directory.path().join("expanded-backtick").exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn large_source_cancellation_commands_need_no_regular_file_writes() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        async fn run(command: &str, directory: &Path) -> Output {
            // Execute the actual generated upload under Bash with the kernel
            // denying regular-file writes. Large heredocs cannot silently
            // spool into /tmp; pipes and metadata-only hard links remain real.
            let mut child = Command::new("bash")
                .args(["-c", "ulimit -f 0; exec bash -s"])
                .current_dir(directory)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            input.write_all(command.as_bytes()).await.unwrap();
            drop(input);
            timeout(Duration::from_secs(30), child.wait_with_output())
                .await
                .expect("source cancellation did not terminate")
                .unwrap()
        }

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let registry = directory.path().join("registry ' literal");
        let legacy = directory.path().join("absent-legacy");
        for path in [
            directory.path().to_path_buf(),
            registry.clone(),
            registry.join("released"),
            registry.join("cancelled"),
            registry.join("quarantine"),
        ] {
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let identity = "ac04";
        for name in [
            "metadata.lock".to_owned(),
            format!("{identity}.activity.lock"),
        ] {
            let path = registry.join(name);
            std::fs::write(&path, b"").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let source = directory
            .path()
            .join("source ' ; $(touch expanded-dollar) `touch expanded-backtick`");
        let roots: Vec<_> = (0..384)
            .map(|index| {
                source
                    .join(format!("unit-{index:04}-{}", "x".repeat(160)))
                    .display()
                    .to_string()
            })
            .collect();
        let (body, digest) = source_claim_roots(&roots).unwrap();
        assert!(body.len() > 65536, "must exceed Bash's heredoc pipe limit");
        let active = registry.join(format!("{identity}.{digest}.claim"));
        let fence = active.with_extension("cancelling");
        let receipt = registry.join("cancelled").join(active.file_name().unwrap());
        std::fs::write(&active, &body).unwrap();
        std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inode = std::fs::metadata(&active).unwrap().ino();
        let cancel =
            source_intent_command(registry.to_str().unwrap(), &roots, identity, "cancel").unwrap();
        let output = run(&cancel, directory.path()).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"owned");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        // The flushed directories are recorded even here.
        let recorded = std::fs::read_dir(&registry)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("durable-directories-")
            })
            .count();
        assert_eq!(recorded, 1);
        for (operation, expected, response) in [
            (
                "locate",
                "",
                b"RCH_SOURCE_AUTHORITY_NAMESPACE current\n".as_slice(),
            ),
            (
                "settle-cancel",
                "current",
                b"RCH_SOURCE_CANCELLATION_SETTLED\n".as_slice(),
            ),
            (
                "settle-cancel",
                "current",
                b"RCH_SOURCE_CANCELLATION_SETTLED\n".as_slice(),
            ),
        ] {
            let command = source_cancellation_settlement_command(
                registry.to_str().unwrap(),
                legacy.to_str().unwrap(),
                &roots,
                identity,
                operation,
                expected,
            )
            .unwrap();
            let output = run(&command, directory.path()).await;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, response);
            assert!(output.stderr.is_empty());
        }
        assert!(!active.exists());
        for path in [&fence, &receipt] {
            assert_eq!(std::fs::metadata(path).unwrap().ino(), inode);
            assert_eq!(std::fs::read(path).unwrap(), body.as_bytes());
        }
        let output = run(&cancel, directory.path()).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"unowned");
        assert!(!source.exists());
        assert!(!directory.path().join("expanded-dollar").exists());
        assert!(!directory.path().join("expanded-backtick").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_quarantines_incomplete_pending_without_resurrection() {
        use std::os::unix::fs::MetadataExt;
        async fn legacy_preflight(registry: &Path, token: &str, marker: &Path) {
            // Preserve the old script's identity preflight, before any
            // acquire/recover/cancel branch. The full old script is also
            // exercised during review; this small compatibility contract
            // keeps its size/hash refusal guards committed without a copy
            // of the whole superseded implementation.
            let old_preflight = r#"
set -eu; registry=$1; token=$2; marker=$3
for previous in "$registry/$token."*.claim "$registry/$token."*.pending \
    "$registry/$token."*.cancelling "$registry/released/$token."*.claim \
    "$registry/cancelled/$token."*.claim; do
    [ -e "$previous" ] || [ -L "$previous" ] || continue
    [ ! -L "$previous" ] && [ -f "$previous" ] || exit 73
    size=$(wc -c < "$previous")
    [ "$size" -gt 0 ] && [ "$size" -le 33554432 ] || exit 73
    name=${previous##*/}; record_digest=${name#*.}; record_digest=${record_digest%%.*}
    actual=$(sha256sum -- "$previous")
    [ "${actual%% *}" = "$record_digest" ] || exit 73
done
printf 'legacy identity escaped its fence\n' > "$marker"
"#;
            let output = Command::new("flock")
                .arg("-x")
                .arg(registry.join("metadata.lock"))
                .args(["sh", "-c", old_preflight, "legacy-registry-preflight"])
                .arg(registry)
                .arg(token)
                .arg(marker)
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert_eq!(output.status.code(), Some(73));
            assert!(
                !marker.exists(),
                "delayed legacy admission crossed its identity fence"
            );
        }
        // Owner-only like production (umask 077): the reserve refuses a
        // group-writable registry, which a plain tempdir is under umask 002.
        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        // Admission shares the provisioned reserve lease (62d085da), so both
        // admissions below reach the real metadata flock concurrently.
        // (bd-ntjj7: reserve opens can still briefly refuse each other.)
        provision_test_recovery_reserve(&registry).await;
        let roots = vec![directory.path().join("source").display().to_string()];
        let (contents, digest) = source_claim_roots(&roots).unwrap();
        let damaged = [
            ("aa01", b"".as_slice()),
            ("aa02", b"/truncated".as_slice()),
            ("aa06", b"/interrupted".as_slice()),
        ];
        for (token, bytes) in damaged {
            let pending = registry.join(format!("{token}.{digest}.pending"));
            std::fs::write(&pending, bytes).unwrap();
            if token == "aa06" {
                // Restart after the durable fence but before quarantine's
                // rename. Only this exact hard link may resume that frontier.
                std::fs::hard_link(
                    &pending,
                    registry.join(format!("{token}.{digest}.cancelling")),
                )
                .unwrap();
            }
        }
        // Exactly one admission receives this source closure after the
        // failed writes are fenced.
        let (first, second) = tokio::join!(
            test_source_intent(&registry, &roots, "aa03", "acquire"),
            test_source_intent(&registry, &roots, "aa04", "acquire"),
        );
        assert_ne!(
            first.status.success(),
            second.status.success(),
            "{first:?}\n{second:?}"
        );
        let (winner, success, failure) = if first.status.success() {
            ("aa03", first, second)
        } else {
            ("aa04", second, first)
        };
        assert!(
            String::from_utf8_lossy(&success.stderr).contains("RCH_SOURCE_CLAIM_QUARANTINED"),
            "{success:?}"
        );
        assert!(
            String::from_utf8_lossy(&failure.stderr).contains("overlapping"),
            "{failure:?}"
        );
        for (token, bytes) in damaged {
            let name = format!("{token}.{digest}.pending");
            assert!(!registry.join(&name).exists());
            assert_eq!(
                std::fs::read(registry.join("quarantine").join(&name)).unwrap(),
                bytes
            );
            let fence = registry.join(format!("{token}.{digest}.cancelling"));
            assert_eq!(
                std::fs::metadata(&fence).unwrap().ino(),
                std::fs::metadata(registry.join("quarantine").join(&name))
                    .unwrap()
                    .ino(),
                "legacy scripts must see the same malformed record as a cancellation fence",
            );
            let legacy_marker = directory.path().join(format!("escaped-{token}"));
            legacy_preflight(&registry, token, &legacy_marker).await;
            for operation in ["acquire", "recover"] {
                let output = test_source_intent(&registry, &roots, token, operation).await;
                assert_eq!(output.status.code(), Some(73));
                assert!(String::from_utf8_lossy(&output.stderr).contains("quarantined"));
            }
            let changed = vec![directory.path().join("different").display().to_string()];
            assert_eq!(
                test_source_intent(&registry, &changed, token, "cancel")
                    .await
                    .status
                    .code(),
                Some(73)
            );
            let cancelled = test_source_intent(&registry, &roots, token, "cancel").await;
            assert!(cancelled.status.success(), "{cancelled:?}");
            assert_eq!(cancelled.stdout, b"unowned");
            assert_eq!(
                std::fs::read_to_string(
                    registry
                        .join("cancelled")
                        .join(format!("{token}.{digest}.claim"))
                )
                .unwrap(),
                contents,
            );
            assert!(
                !test_source_intent(&registry, &roots, token, "acquire")
                    .await
                    .status
                    .success()
            );
            legacy_preflight(&registry, token, &legacy_marker).await;
        }
        assert!(
            test_source_intent(&registry, &roots, winner, "release")
                .await
                .status
                .success()
        );
        assert!(
            test_source_intent(&registry, &roots, "aa05", "acquire")
                .await
                .status
                .success()
        );
    }

    /// bd-ntjj7: on a ready reserve, 15 of these 80 concurrent admissions of
    /// DISJOINT closures were refused with "reserve initialization busy",
    /// before the registry transaction ever ran. Disjoint grants never
    /// conflict, so every admission must succeed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_admits_concurrent_disjoint_closures() {
        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        provision_test_recovery_reserve(&registry).await;
        for round in 0..10 {
            let outputs = futures::future::join_all((0..8).map(|index| {
                let roots = vec![
                    directory
                        .path()
                        .join(format!("disjoint-{round}-{index}"))
                        .display()
                        .to_string(),
                ];
                let registry = registry.clone();
                async move {
                    let token = format!("cc{round:02}{index:02}");
                    test_source_intent(&registry, &roots, &token, "acquire").await
                }
            }))
            .await;
            for output in outputs {
                assert!(output.status.success(), "round {round}: {output:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_does_not_bless_unrelated_corrupt_cancellation() {
        use std::os::unix::fs::PermissionsExt as _;

        // Owner-only like production (umask 077): the reserve refuses a
        // group-writable registry, and records refuse group write, which
        // plain creation gives under umask 002 (bd-t19ig). Only the bytes
        // are damaged here.
        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        std::fs::create_dir_all(registry.join("quarantine")).unwrap();
        for path in [registry.clone(), registry.join("quarantine")] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let roots = vec![directory.path().join("source").display().to_string()];
        let (_, digest) = source_claim_roots(&roots).unwrap();
        let quarantined = registry
            .join("quarantine")
            .join(format!("ad01.{digest}.pending"));
        let cancelling = registry.join(format!("ad01.{digest}.cancelling"));
        for record in [&quarantined, &cancelling] {
            std::fs::write(record, b"/truncated").unwrap();
            std::fs::set_permissions(record, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let output = test_source_intent(&registry, &roots, "ad01", "cancel").await;
        assert_eq!(output.status.code(), Some(73));
        assert!(
            !registry
                .join("cancelled")
                .join(format!("ad01.{digest}.claim"))
                .exists()
        );
        assert_eq!(std::fs::read(quarantined).unwrap(), b"/truncated");
        assert_eq!(std::fs::read(cancelling).unwrap(), b"/truncated");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_repairs_empty_legacy_cancellation_as_unowned() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o700)).unwrap();
        let roots = vec![directory.path().join("source").display().to_string()];
        let (content, digest) = source_claim_roots(&roots).unwrap();
        // rch <= 2.1.16 left exactly this when its cancellation redirect hit
        // ENOSPC: the record was created and never written.
        let cancelling = registry.join(format!("ad02.{digest}.cancelling"));
        std::fs::write(&cancelling, b"").unwrap();
        std::fs::set_permissions(&cancelling, std::fs::Permissions::from_mode(0o600)).unwrap();
        let acquire = test_source_intent(&registry, &roots, "ad02", "acquire").await;
        assert_eq!(acquire.status.code(), Some(73));
        assert_eq!(std::fs::read(&cancelling).unwrap(), b"");
        let other_roots = vec![directory.path().join("other").display().to_string()];
        let mismatched = test_source_intent(&registry, &other_roots, "ad02", "cancel").await;
        assert_eq!(mismatched.status.code(), Some(73));
        assert_eq!(std::fs::read(&cancelling).unwrap(), b"");
        for _ in 0..2 {
            let output = test_source_intent(&registry, &roots, "ad02", "cancel").await;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"unowned");
        }
        let cancelled = registry
            .join("cancelled")
            .join(format!("ad02.{digest}.claim"));
        assert_eq!(std::fs::read(&cancelled).unwrap(), content.as_bytes());
        // Cancellation has retained a permanent, complete fence since
        // 2070d439. Removing it would let receipt collection revive a delayed
        // acquire. Repair must replace the empty legacy bytes, not the fence.
        assert_eq!(std::fs::read(&cancelling).unwrap(), content.as_bytes());
        assert!(!registry.join(format!("ad02.{digest}.claim")).exists());
        assert!(!registry.join(format!("ad02.{digest}.pending")).exists());
        assert!(!directory.path().join("source").exists());
        let late = test_source_intent(&registry, &roots, "ad02", "acquire").await;
        assert_eq!(late.status.code(), Some(73));
        // Model receipt collection without deleting the evidence. The fence
        // alone must still deny a delayed acquire and permit exact settlement.
        std::fs::rename(
            &cancelled,
            directory.path().join("retired-cancellation-receipt"),
        )
        .unwrap();
        let late = test_source_intent(&registry, &roots, "ad02", "acquire").await;
        assert_eq!(late.status.code(), Some(73));
        let settled = test_source_intent(&registry, &roots, "ad02", "cancel").await;
        assert!(settled.status.success(), "{settled:?}");
        assert_eq!(settled.stdout, b"unowned");
        assert_eq!(std::fs::read(&cancelled).unwrap(), content.as_bytes());
        assert_eq!(std::fs::read(&cancelling).unwrap(), content.as_bytes());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_keeps_empty_cancellation_beside_a_claim() {
        use std::os::unix::fs::PermissionsExt as _;

        // Owner-only like production (umask 077), as in the legacy repair
        // test above: under umask 002 plain creation is group-writable, which
        // the reserve and record checks refuse for another reason (bd-t19ig).
        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o700)).unwrap();
        let roots = vec![directory.path().join("source").display().to_string()];
        let (content, digest) = source_claim_roots(&roots).unwrap();
        // An active grant means ownership is real: the empty record is not
        // provably the never-granted legacy case, so it must still refuse.
        let active = registry.join(format!("ad03.{digest}.claim"));
        let cancelling = registry.join(format!("ad03.{digest}.cancelling"));
        std::fs::write(&active, content.as_bytes()).unwrap();
        std::fs::write(&cancelling, b"").unwrap();
        for record in [&active, &cancelling] {
            std::fs::set_permissions(record, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let output = test_source_intent(&registry, &roots, "ad03", "cancel").await;
        assert_eq!(output.status.code(), Some(73));
        assert_eq!(std::fs::read(&cancelling).unwrap(), b"");
        assert_eq!(std::fs::read(&active).unwrap(), content.as_bytes());
        assert!(
            !registry
                .join("cancelled")
                .join(format!("ad03.{digest}.claim"))
                .exists()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_write_failure_keeps_partial_bytes_private() {
        use std::os::unix::fs::MetadataExt as _;
        let private_records = |registry: &Path| -> Vec<u64> {
            std::fs::read_dir(registry)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".record-write.")
                })
                .map(|entry| entry.metadata().unwrap().len())
                .collect()
        };
        for limit in [0, 1] {
            let directory = private_tempdir();
            let registry = directory.path().join("registry");
            // Admission only shares an already provisioned reserve, so the
            // limit below reaches the claim writer instead of failing first
            // provisioning (62d085da) before any record exists.
            provision_test_recovery_reserve(&registry).await;
            // Real EFBIG from RLIMIT_FSIZE exercises zero-byte and truncated
            // writes, without a mocked printf, filesystem, sync, or rename.
            let roots = vec![format!(
                "{}/{}source",
                directory.path().display(),
                "nested/".repeat(400)
            )];
            let (_, digest) = source_claim_roots(&roots).unwrap();
            let script =
                source_intent_command(registry.to_str().unwrap(), &roots, "bb01", "acquire")
                    .unwrap();
            let output = Command::new("sh")
                .args(["-c", &format!("trap '' XFSZ; ulimit -f {limit}; {script}")])
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                !output.status.success(),
                "write limit must cause a real failure"
            );
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("RCH_SOURCE_CLAIM_WRITE_FAILED"),
                "{output:?}"
            );
            assert!(!registry.join(format!("bb01.{digest}.pending")).exists());
            assert!(!registry.join(format!("bb01.{digest}.claim")).exists());
            let private = private_records(&registry);
            assert_eq!(private.len(), 1, "retain the failed bytes for inspection");
            let size = private[0];
            assert_eq!(size == 0, limit == 0);
            assert!(size < roots[0].len() as u64);
            let other = vec![directory.path().join("other").display().to_string()];
            assert!(
                test_source_intent(&registry, &other, "bb02", "acquire")
                    .await
                    .status
                    .success()
            );
            let cancelled = test_source_intent(&registry, &roots, "bb01", "cancel").await;
            assert!(cancelled.status.success(), "{cancelled:?}");
            assert_eq!(cancelled.stdout, b"unowned");
        }

        let directory = private_tempdir();
        let registry = directory.path().join("registry");
        let roots = vec![directory.path().join("source").display().to_string()];
        let (contents, digest) = source_claim_roots(&roots).unwrap();
        assert!(
            test_source_intent(&registry, &roots, "bc01", "acquire")
                .await
                .status
                .success()
        );
        // Since 17abaef4 an owned cancellation hard-links its existing claim
        // instead of writing a copy, so a full disk cannot block it: the
        // fence is the claim's own inode and no record bytes are allocated.
        let script =
            source_intent_command(registry.to_str().unwrap(), &roots, "bc01", "cancel").unwrap();
        let output = Command::new("sh")
            .args(["-c", &format!("trap '' XFSZ; ulimit -f 0; {script}")])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"owned");
        let claim = registry.join(format!("bc01.{digest}.claim"));
        let fence = registry.join(format!("bc01.{digest}.cancelling"));
        assert_eq!(
            std::fs::metadata(&fence).unwrap().ino(),
            std::fs::metadata(&claim).unwrap().ino()
        );
        assert_eq!(std::fs::read_to_string(&claim).unwrap(), contents);
        assert!(private_records(&registry).is_empty());
        assert!(
            !test_source_intent(&registry, &roots, "bc02", "acquire")
                .await
                .status
                .success()
        );
        let cancelled = test_source_intent(&registry, &roots, "bc01", "cancel").await;
        assert!(cancelled.status.success());
        assert_eq!(cancelled.stdout, b"owned");
        assert!(
            test_source_intent(&registry, &roots, "bc01", "finish-cancel")
                .await
                .status
                .success()
        );
        assert!(
            test_source_intent(&registry, &roots, "bc02", "acquire")
                .await
                .status
                .success()
        );

        // A never-granted intent has no record to link: its cancellation
        // must write one. The limit fails that write, keeps its bytes private
        // and publishes no fence; an unlimited retry then settles it.
        let unowned = vec![directory.path().join("unowned").display().to_string()];
        let (unowned_contents, unowned_digest) = source_claim_roots(&unowned).unwrap();
        let script =
            source_intent_command(registry.to_str().unwrap(), &unowned, "bd01", "cancel").unwrap();
        let output = Command::new("sh")
            .args(["-c", &format!("trap '' XFSZ; ulimit -f 0; {script}")])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("RCH_SOURCE_CLAIM_WRITE_FAILED"),
            "{output:?}"
        );
        let receipt = registry
            .join("cancelled")
            .join(format!("bd01.{unowned_digest}.claim"));
        assert!(
            !registry
                .join(format!("bd01.{unowned_digest}.cancelling"))
                .exists()
        );
        assert!(!receipt.exists());
        assert_eq!(private_records(&registry), [0_u64]);
        let cancelled = test_source_intent(&registry, &unowned, "bd01", "cancel").await;
        assert!(cancelled.status.success(), "{cancelled:?}");
        assert_eq!(cancelled.stdout, b"unowned");
        assert_eq!(std::fs::read_to_string(&receipt).unwrap(), unowned_contents);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_holder_loss_preserves_snapshot_until_surviving_activity_drains() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let parent = directory.join("parent with ' quotes; $cash");
        let nested = parent.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let source = nested.join("source");
        let parent_roots = vec![parent.display().to_string()];
        let nested_roots = vec![nested.display().to_string()];
        for (kill, roots, competing) in [
            (false, &nested_roots, &parent_roots),
            (true, &parent_roots, &nested_roots),
        ] {
            let identity = uuid::Uuid::new_v4().simple().to_string();
            std::fs::write(&source, "revision A\n").unwrap();
            let mut owner =
                claim_test_durable_source_closure(&registry, roots, &identity, "acquire")
                    .await
                    .unwrap();
            let prefix =
                source_authority_activity_prefix_at(registry.to_str().unwrap(), &identity).unwrap();
            // Close inherited descriptors deliberately. The flock supervisor
            // must retain ownership even when a tool sanitizes its own FDs.
            let reader_script = "exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; cat -- \"$1\"; IFS= read -r resume; cat -- \"$1\"";
            let command = format!(
                "exec {prefix} sh -c {} source-reader {}",
                shell_escape::escape(reader_script.into()),
                shell_escape::escape(source.to_string_lossy()),
            );
            let mut reader = Command::new("sh")
                .args(["-c", &command])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(reader.stdout.take().unwrap()).lines();
            assert_eq!(
                lines.next_line().await.unwrap().as_deref(),
                Some("revision A")
            );
            assert!(
                Command::new("kill")
                    .args(["-HUP", &reader.id().unwrap().to_string()])
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
            if kill {
                owner.child.as_mut().unwrap().start_kill().unwrap();
            } else {
                drop(owner.stdin.take());
            }
            owner.child.as_mut().unwrap().wait().await.unwrap();
            drop(owner);
            let fresh_identity = uuid::Uuid::new_v4().simple().to_string();
            let rejected =
                claim_test_durable_source_closure(&registry, competing, &fresh_identity, "acquire")
                    .await;
            assert!(
                rejected.is_err(),
                "dead holder allowed overlapping source mutation"
            );
            assert_eq!(std::fs::read_to_string(&source).unwrap(), "revision A\n");
            let recovered =
                claim_test_durable_source_closure(&registry, roots, &identity, "recover")
                    .await
                    .unwrap();
            let mut release = Box::pin(recovered.release());
            assert!(
                timeout(Duration::from_millis(150), &mut release)
                    .await
                    .is_err()
            );
            reader
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"resume\n")
                .await
                .unwrap();
            assert_eq!(
                lines.next_line().await.unwrap().as_deref(),
                Some("revision A")
            );
            assert!(reader.wait().await.unwrap().success());
            timeout(Duration::from_secs(10), release)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                test_source_intent(&registry, roots, &identity, "released")
                    .await
                    .stdout,
                b"released"
            );
            assert!(
                claim_test_durable_source_closure(&registry, roots, &identity, "recover")
                    .await
                    .is_err()
            );
            let fresh =
                claim_test_durable_source_closure(&registry, competing, &fresh_identity, "acquire")
                    .await
                    .unwrap();
            std::fs::write(&source, "revision B\n").unwrap();
            fresh.release().await.unwrap();
        }
    }

    /// The registry runs under the WORKER's `sh`. macOS workers have bash 3.2
    /// there (a bare `pattern)` inside `$(...)` is a parse error), BSD awk
    /// (no NUL in strings) and BSD realpath/mv, so every source-claimed build
    /// to a Mac worker was refused at the registry (2026-10-13).
    #[test]
    fn source_registry_script_parses_under_the_system_sh() {
        let script = source_registry_script();
        let output = std::process::Command::new("/bin/sh")
            .args(["-n", "-c", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_registry_flushes_only_named_objects_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        // The reserve refuses a group-writable registry ancestor, which a
        // plain tempdir and create_dir_all give under umask 002 (bd-t19ig).
        // Removed afterwards: each reserve is 64 MiB (bd-q7vsu).
        let fixture = private_tempdir();
        for mode in ["ok", "registry", "pending"] {
            let root = fixture.path().join(mode);
            let bin = root.join("bin");
            let source = root.join("source with ' quotes");
            let registry = root.join("registry");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::create_dir(&source).unwrap();
            // Utility sync must never be invoked: uutils may flush the whole
            // machine even with a file operand. The wrapper otherwise delegates
            // to the native worker's fsync, injecting only the named failure.
            rch_common::testing::write_program(
                &bin.join("sync"),
                "#!/bin/sh\necho unexpected-global-sync >&2\nexit 97\n",
                0o755,
            );
            rch_common::testing::write_program(
                &bin.join("rch-wkr"),
                r#"#!/bin/sh
if [ "$1" = file-sync ] && [ "$2" != probe ]; then
    for path do
        case "$RCH_TEST_FLUSH_MODE:$path" in
            registry:*/registry|pending:*/.record-write.*) exit 86;;
        esac
    done
fi
exec "$RCH_TEST_REAL_WKR" "$@"
"#,
                0o755,
            );
            let roots = vec![source.display().to_string()];
            let command =
                source_intent_command(registry.to_str().unwrap(), &roots, "ba01", "acquire")
                    .unwrap();
            let output = timeout(
                Duration::from_secs(10),
                Command::new("sh")
                    .args(["-c", &command])
                    .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                    .env("RCH_WKR_BIN", bin.join("rch-wkr"))
                    .env(
                        "RCH_TEST_REAL_WKR",
                        crate::transfer::native_control_worker_for_test(),
                    )
                    .env("RCH_TEST_FLUSH_MODE", mode)
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(output.status.success(), mode == "ok", "{mode}: {output:?}");
            assert!(!String::from_utf8_lossy(&output.stderr).contains("unexpected-global-sync"));
            let (_, digest) = source_claim_roots(&roots).unwrap();
            assert_eq!(
                registry.join(format!("ba01.{digest}.claim")).exists(),
                mode == "ok"
            );
        }
    }

    /// bd-uhk9u: with an older worker the setup flushes every directory each
    /// time. With this one it leaves that to the worker, which does it once.
    #[cfg(unix)]
    #[test]
    fn source_registry_setup_flushes_plainly_only_where_the_worker_cannot_confirm() {
        let root = private_tempdir();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let real = shell_escape::escape(
            crate::transfer::native_control_worker_for_test()
                .to_string_lossy()
                .into_owned()
                .into(),
        );
        let log = root.join("flushed");
        for (case, confirm) in [
            ("older", "exit 74"),
            ("foreign", "exit 0"),
            ("current", ":"),
        ] {
            let registry = root.join(case);
            let worker = root.join(format!("{case}-worker"));
            rch_common::testing::write_program(
                &worker,
                format!(
                    "#!/bin/sh\n\
                     if [ \"$1\" = file-sync ]; then case \"$2\" in\n\
                     confirm) {confirm} ;;\n\
                     sync) shift 2; printf '%s\\n' \"$@\" >> '{}'; set -- file-sync sync \"$@\" ;;\n\
                     esac; fi\n\
                     exec {real} \"$@\"\n",
                    log.display()
                ),
                0o700,
            );
            for round in 0..2 {
                std::fs::write(&log, "").unwrap();
                let output = std::process::Command::new("sh")
                    .args(["-c", &source_registry_setup(registry.to_str().unwrap())])
                    .env("RCH_WKR_BIN", &worker)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{case} {round}: {output:?}");
                assert!(output.stderr.is_empty(), "{case} {round}: {output:?}");
                let flushed = std::fs::read_to_string(&log).unwrap();
                if case == "current" {
                    assert_eq!(flushed, "", "{round}");
                } else {
                    let first: Vec<_> = flushed.lines().take(5).collect();
                    let named = |name: &str| format!("{}/{name}", registry.display());
                    assert_eq!(
                        first,
                        [
                            named("released"),
                            named("cancelled"),
                            named("quarantine"),
                            registry.display().to_string(),
                            format!("{}/.", root.display()),
                        ],
                        "{case} {round}"
                    );
                    assert_eq!(flushed.lines().last(), Some("/."), "{case} {round}");
                }
            }
            let records = std::fs::read_dir(&registry)
                .unwrap()
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    name.to_string_lossy().starts_with("durable-directories-")
                })
                .count();
            assert_eq!(records, usize::from(case == "current"), "{case}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn durable_source_registry_lifecycle_runs_on_the_workers_userland() {
        let gnu_realpath = ["realpath -m /", "grealpath -m /"].iter().any(|probe| {
            std::process::Command::new("sh")
                .args(["-c", &format!("{probe} >/dev/null 2>&1")])
                .status()
                .is_ok_and(|status| status.success())
        });
        let flock = std::process::Command::new("sh")
            .args(["-c", "command -v flock >/dev/null"])
            .status()
            .is_ok_and(|status| status.success());
        if !gnu_realpath || !flock {
            eprintln!("skipping: needs flock and GNU realpath (grealpath on macOS)");
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("rch-source-registry-portable-")
            .tempdir_in("/tmp")
            .unwrap();
        // The registry refuses a group-writable parent; under the fleet's
        // umask 002 this tempdir would be 0775 (bd-t19ig).
        std::fs::set_permissions(
            directory.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let registry = directory.path().join("registry");
        let root = directory.path().join("source");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(directory.path().join("other")).unwrap();
        let roots = |path: &Path| vec![path.display().to_string()];
        let run = |path: PathBuf, identity: String, operation: &'static str| {
            let registry = registry.clone();
            async move {
                let command = source_intent_command(
                    registry.to_str().unwrap(),
                    &roots(&path),
                    &identity,
                    operation,
                )
                .unwrap();
                Command::new("sh")
                    .args(["-c", &command])
                    .kill_on_drop(true)
                    .output()
                    .await
                    .unwrap()
            }
        };
        let id = || uuid::Uuid::new_v4().simple().to_string();
        let owner = id();
        let ok = |output: &Output| {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };

        ok(&run(root.clone(), owner.clone(), "acquire").await);
        let overlapping = run(root.join("sub"), id(), "acquire").await;
        assert!(!overlapping.status.success());
        assert!(
            String::from_utf8_lossy(&overlapping.stderr).contains("overlapping source owner"),
            "{}",
            String::from_utf8_lossy(&overlapping.stderr)
        );
        ok(&run(directory.path().join("other"), id(), "acquire").await);
        ok(&run(root.clone(), owner.clone(), "recover").await);
        ok(&run(root.clone(), owner, "release").await);
        ok(&run(root.join("sub"), id(), "acquire").await);
        // Cancelling an intent that never acquired leaves an unowned tombstone.
        ok(&run(directory.path().join("never"), id(), "cancel").await);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_intent_cancel_fences_absent_and_late_claims() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let roots = vec![directory.join("source").display().to_string()];
        let identity = uuid::Uuid::new_v4().simple().to_string();
        for _ in 0..2 {
            let output = test_source_intent(&registry, &roots, &identity, "cancel").await;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert!(
            claim_test_durable_source_closure(&registry, &roots, &identity, "acquire")
                .await
                .is_err()
        );
        assert!(
            claim_test_durable_source_closure(&registry, &roots, "ab12", "recover")
                .await
                .is_err()
        );
        let different = vec![directory.join("other").display().to_string()];
        assert!(
            !test_source_intent(&registry, &different, &identity, "cancel")
                .await
                .status
                .success()
        );
        let marker = directory.join("late-mutation");
        let prefix =
            source_authority_activity_prefix_at(registry.to_str().unwrap(), &identity).unwrap();
        let output = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "{prefix} touch {}",
                    shell_escape::escape(marker.to_string_lossy())
                ),
            ])
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(!marker.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_activity_serializes_surviving_writer_before_compiler() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let root = directory.join("source");
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("input");
        let artifact = root.join("artifact");
        std::fs::write(&source, "before writer\n").unwrap();
        let owner = claim_test_durable_source_closure(
            &registry,
            &[root.display().to_string()],
            "ab21",
            "acquire",
        )
        .await
        .unwrap();
        let prefix =
            source_authority_activity_prefix_at(registry.to_str().unwrap(), "ab21").unwrap();
        let script = "exec 3>&- 4>&- 5>&-; printf writing; IFS= read -r done; printf 'after writer\\n' > \"$1\"";
        let mut writer = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "exec {prefix} sh -c {} writer {}",
                    shell_escape::escape(script.into()),
                    shell_escape::escape(source.to_string_lossy()),
                ),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut writing = [0; 7];
        writer
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut writing)
            .await
            .unwrap();
        assert_eq!(&writing, b"writing");
        assert!(
            Command::new("kill")
                .args(["-HUP", &writer.id().unwrap().to_string()])
                .status()
                .await
                .unwrap()
                .success()
        );
        let mut compiler = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "exec {prefix} cp -- {} {}",
                    shell_escape::escape(source.to_string_lossy()),
                    shell_escape::escape(artifact.to_string_lossy()),
                ),
            ])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), compiler.wait())
                .await
                .is_err()
        );
        assert!(
            !artifact.exists(),
            "compiler ran while an old writer was alive"
        );
        writer
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"done\n")
            .await
            .unwrap();
        assert!(writer.wait().await.unwrap().success());
        assert!(compiler.wait().await.unwrap().success());
        assert_eq!(
            std::fs::read_to_string(&artifact).unwrap(),
            "after writer\n"
        );
        owner.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_cancellation_yields_locks_but_preserves_cleanup() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let parent = directory.join("parent");
        let nested = parent.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let roots = vec![nested.display().to_string()];
        let competing = vec![parent.display().to_string()];
        let mut owner = claim_test_durable_source_closure(&registry, &roots, "ab11", "acquire")
            .await
            .unwrap();
        let (contents, digest) = source_claim_roots(&roots).unwrap();
        let cancellation = test_source_intent(&registry, &roots, "ab11", "cancel").await;
        assert!(cancellation.status.success());
        assert_eq!(cancellation.stdout, b"owned");
        // Keep stdin open: an SSH connection may stay half-open after the
        // dispatcher has already cancelled this exact grant on another one.
        // The old holder must yield only its kernel locks, without requiring
        // EOF or acknowledging a release it never performed.
        assert!(owner.stdin.is_some());
        let status = timeout(
            Duration::from_secs(10),
            owner.child.as_mut().unwrap().wait(),
        )
        .await
        .expect("cancelled holder kept its kernel locks")
        .unwrap();
        assert_eq!(status.code(), Some(75));
        assert!(
            join_lock_drain(owner.stdout_drain.as_mut())
                .await
                .unwrap()
                .is_empty(),
            "kernel-only cancellation handoff must not acknowledge release"
        );
        for extension in ["claim", "cancelling"] {
            assert_eq!(
                std::fs::read(registry.join(format!("ab11.{digest}.{extension}"))).unwrap(),
                contents.as_bytes(),
                "cancellation must retain the exact ownership evidence"
            );
        }
        assert!(
            claim_test_durable_source_closure(&registry, &competing, "ab12", "acquire")
                .await
                .is_err()
        );
        let cleanup =
            source_authority_activity_prefix_for_mode(registry.to_str().unwrap(), "ab11", true)
                .unwrap();
        let mut child = Command::new("sh")
            .args([
                "-c",
                &format!("exec {cleanup} sh -c 'printf ready; IFS= read -r done'"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut ready = [0; 5];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .await
            .unwrap();
        assert_eq!(&ready, b"ready");
        let mut finish = Box::pin(test_source_intent(
            &registry,
            &roots,
            "ab11",
            "finish-cancel",
        ));
        assert!(
            timeout(Duration::from_millis(150), &mut finish)
                .await
                .is_err()
        );
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"done\n")
            .await
            .unwrap();
        assert!(child.wait().await.unwrap().success());
        assert!(
            timeout(Duration::from_secs(10), finish)
                .await
                .unwrap()
                .status
                .success()
        );
        let fresh = claim_test_durable_source_closure(&registry, &competing, "ab12", "acquire")
            .await
            .unwrap();
        fresh.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_cancellation_receipt_is_reported_read_only_for_its_exact_roots() {
        // bd-ey7fr: recovery settles a dead job whose grant was cancelled
        // after execution, instead of retrying a refused reattach forever.
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let source = directory.join("source");
        std::fs::create_dir_all(&source).unwrap();
        let roots = vec![source.display().to_string()];
        let other = vec![directory.join("other").display().to_string()];
        let probe = async |roots: &[String]| {
            test_source_intent(&registry, roots, "ac01", "cancelled").await
        };
        let unclaimed = probe(&roots).await;
        assert!(unclaimed.status.success());
        assert_eq!(unclaimed.stdout, b"pending");
        let mut owner = claim_test_durable_source_closure(&registry, &roots, "ac01", "acquire")
            .await
            .unwrap();
        drop(owner.stdin.take());
        owner.child.as_mut().unwrap().wait().await.unwrap();
        drop(owner);
        assert_eq!(probe(&roots).await.stdout, b"pending");
        let cancellation = test_source_intent(&registry, &roots, "ac01", "cancel").await;
        assert_eq!(cancellation.stdout, b"owned");
        assert_eq!(probe(&roots).await.stdout, b"pending");
        assert!(
            test_source_intent(&registry, &roots, "ac01", "finish-cancel")
                .await
                .status
                .success()
        );
        let cancelled = probe(&roots).await;
        assert!(cancelled.status.success());
        assert_eq!(cancelled.stdout, b"cancelled");
        assert!(
            claim_test_durable_source_closure(&registry, &roots, "ac01", "recover")
                .await
                .is_err()
        );
        assert_eq!(probe(&roots).await.stdout, b"cancelled");
        let mismatched = probe(&other).await;
        assert!(!mismatched.status.success());
        assert!(String::from_utf8_lossy(&mismatched.stderr).contains("source claim roots changed"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_siblings_and_exact_pending_recovery_preserve_authority() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let left = vec![directory.join("left").display().to_string()];
        let right = vec![directory.join("right").display().to_string()];
        let first = claim_test_durable_source_closure(&registry, &left, "a1", "acquire")
            .await
            .unwrap();
        let second = claim_test_durable_source_closure(&registry, &right, "a2", "acquire")
            .await
            .unwrap();
        second.release().await.unwrap();
        first.release().await.unwrap();
        // Crash after complete pending data was persisted but before its rename.
        // Strict recovery may finish that exact transition, never invent it.
        let (contents, digest) = source_claim_roots(&left).unwrap();
        std::fs::write(registry.join(format!("a3.{digest}.pending")), contents).unwrap();
        let recovered = claim_test_durable_source_closure(&registry, &left, "a3", "recover")
            .await
            .unwrap();
        recovered.release().await.unwrap();
        // Historical token roots cannot change after its active claim is gone.
        assert!(
            claim_test_durable_source_closure(&registry, &right, "a3", "acquire")
                .await
                .is_err()
        );
        std::fs::write(
            registry.join(format!("a4.{}.claim", "0".repeat(64))),
            format!("{}\n", left[0]),
        )
        .unwrap();
        assert!(
            claim_test_durable_source_closure(&registry, &right, "a5", "acquire")
                .await
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn durable_source_claims_fence_worker_path_aliases_after_holder_loss() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        let real = directory.join("physical");
        std::fs::create_dir_all(real.join("nested")).unwrap();
        let alias = directory.join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let real_roots = vec![real.join("nested").display().to_string()];
        let alias_roots = vec![alias.join("nested").display().to_string()];
        for (roots, contender, identity) in [
            (&real_roots, &alias_roots, "ac11"),
            (&alias_roots, &real_roots, "ac12"),
        ] {
            let mut owner =
                claim_test_durable_source_closure(&registry, roots, identity, "acquire")
                    .await
                    .unwrap();
            owner.child.as_mut().unwrap().start_kill().unwrap();
            owner.child.as_mut().unwrap().wait().await.unwrap();
            drop(owner);
            // Lexical hierarchy keys differ. Physical comparison must retain
            // exclusion even after all of the owner's kernel locks disappear.
            assert!(
                claim_test_durable_source_closure(&registry, contender, "ac13", "acquire")
                    .await
                    .is_err()
            );
            let recovered =
                claim_test_durable_source_closure(&registry, roots, identity, "recover")
                    .await
                    .unwrap();
            recovered.release().await.unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn explicit_topology_setup_waits_for_sources_and_cancellation_fences_late_retarget() {
        let directory = source_lock_test_dir();
        let registry = directory.join("registry");
        for (index, job_uses_alias) in [false, true].into_iter().enumerate() {
            let fixture = directory.join(format!("topology-{index}"));
            let previous = fixture.join("previous sources");
            let canonical = fixture.join("new sources");
            let alias = fixture.join("alias ' quoted");
            std::fs::create_dir_all(previous.join("repo")).unwrap();
            std::fs::create_dir_all(canonical.join("repo")).unwrap();
            std::fs::write(previous.join("repo/input"), b"existing build\n").unwrap();
            std::fs::write(canonical.join("repo/input"), b"next build\n").unwrap();
            std::os::unix::fs::symlink(&previous, &alias).unwrap();
            let job_root = if job_uses_alias { &alias } else { &previous };
            let job_roots = vec![job_root.join("repo").display().to_string()];
            let setup_roots = vec![canonical.display().to_string(), alias.display().to_string()];
            let job_token = format!("da{index}1");
            let cancelled_token = format!("da{index}2");
            let setup_token = format!("da{index}3");
            let next_token = format!("da{index}4");
            let job =
                claim_test_durable_source_closure(&registry, &job_roots, &job_token, "acquire")
                    .await
                    .unwrap();

            // Exercise the actual metadata admission transaction directly so
            // lexical hierarchy locks cannot hide a missing physical check.
            let blocked =
                test_source_intent(&registry, &setup_roots, &cancelled_token, "acquire").await;
            assert_eq!(blocked.status.code(), Some(73));
            assert!(String::from_utf8_lossy(&blocked.stderr).contains("overlapping"));
            assert_eq!(std::fs::read_link(&alias).unwrap(), previous);

            let cancellation =
                test_source_intent(&registry, &setup_roots, &cancelled_token, "cancel").await;
            assert!(cancellation.status.success());
            assert_eq!(cancellation.stdout, b"unowned");
            let retarget = |prefix: &str| {
                format!(
                    "exec {prefix} ln -sfn -- {} {}",
                    shell_escape::escape(canonical.to_string_lossy()),
                    shell_escape::escape(alias.to_string_lossy()),
                )
            };
            let cancelled_prefix =
                source_authority_activity_prefix_at(registry.to_str().unwrap(), &cancelled_token)
                    .unwrap();
            let late = Command::new("sh")
                .args(["-c", &retarget(&cancelled_prefix)])
                .output()
                .await
                .unwrap();
            assert!(!late.status.success());
            assert_eq!(std::fs::read_link(&alias).unwrap(), previous);
            assert_eq!(
                std::fs::read(alias.join("repo/input")).unwrap(),
                b"existing build\n"
            );

            job.release().await.unwrap();
            let setup =
                claim_test_durable_source_closure(&registry, &setup_roots, &setup_token, "acquire")
                    .await
                    .unwrap();
            let setup_prefix =
                source_authority_activity_prefix_at(registry.to_str().unwrap(), &setup_token)
                    .unwrap();
            let output = Command::new("sh")
                .args(["-c", &retarget(&setup_prefix)])
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(std::fs::read_link(&alias).unwrap(), canonical);
            assert_eq!(
                std::fs::read(alias.join("repo/input")).unwrap(),
                b"next build\n"
            );
            setup.release().await.unwrap();
            let next = claim_test_durable_source_closure(
                &registry,
                &[alias.join("repo").display().to_string()],
                &next_token,
                "acquire",
            )
            .await
            .unwrap();
            next.release().await.unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_authority_hierarchy_prevents_nested_snapshot_mutation() {
        use super::super::dependency_closure::build_sync_closure_plan;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let dir = source_lock_test_dir();
        let parent = dir.join("repository");
        let nested = parent.join("standalone");
        std::fs::create_dir_all(nested.join("src")).unwrap();
        std::fs::write(
            parent.join("Cargo.toml"),
            "[package]\nname='parent'\nversion='0.1.0'\n[dependencies]\nchild={path='standalone'}\n",
        )
        .unwrap();
        std::fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname='child'\nversion='0.1.0'\n",
        )
        .unwrap();
        let source = nested.join("src/lib.rs");
        let policy = PathTopologyPolicy::new(dir.to_path_buf(), dir.join("alias"));
        // Exercise the production collapse that caused this race: the parent
        // transfer covers the child, while a child-cwd invocation syncs only
        // the child. Neither manifest declares a Cargo workspace.
        let parent_plan = build_sync_closure_plan(
            &[parent.clone(), nested.clone()],
            &parent,
            "parent-revision",
            &policy,
        );
        let nested_plan = build_sync_closure_plan(
            std::slice::from_ref(&nested),
            &nested,
            "child-revision",
            &policy,
        );
        assert_eq!(parent_plan.len(), 1);
        assert_eq!(nested_plan.len(), 1);
        assert_ne!(parent_plan[0].remote_root, nested_plan[0].remote_root);
        let parent_roots = vec![parent_plan[0].remote_root.clone()];
        let nested_roots = vec![nested_plan[0].remote_root.clone()];

        // Prove exclusion in both directions: ancestor writes versus a child
        // reader, and child writes versus an ancestor reader.
        for (reader_roots, writer_roots) in [
            (&parent_roots, &nested_roots),
            (&nested_roots, &parent_roots),
        ] {
            std::fs::write(&source, "revision A\n").unwrap();
            let first = claim_test_source_closure(reader_roots).await;
            let mut reader = Command::new("sh")
                .args([
                    "-c",
                    "cat -- \"$1\"; IFS= read -r resume; cat -- \"$1\"",
                    "snapshot-reader",
                ])
                .arg(&source)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(reader.stdout.take().unwrap()).lines();
            assert_eq!(
                timeout(Duration::from_secs(5), lines.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .as_deref(),
                Some("revision A")
            );
            let mut competing_sync = Box::pin(async {
                let second = claim_test_source_closure(writer_roots).await;
                let status = Command::new("sh")
                    .args(["-c", "printf 'revision B\\n' > \"$1\"", "snapshot-writer"])
                    .arg(&source)
                    .kill_on_drop(true)
                    .status()
                    .await
                    .unwrap();
                assert!(status.success());
                second.release().await.unwrap();
            });
            let early_write = timeout(Duration::from_millis(150), &mut competing_sync).await;
            assert_eq!(
                std::fs::read_to_string(&source).unwrap(),
                "revision A\n",
                "a concurrent closure sync changed bytes while the reader was active"
            );
            assert!(
                early_write.is_err(),
                "overlapping sync acquired before reader exit"
            );
            reader
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"resume\n")
                .await
                .unwrap();
            assert_eq!(
                timeout(Duration::from_secs(5), lines.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .as_deref(),
                Some("revision A")
            );
            assert!(
                timeout(Duration::from_secs(5), reader.wait())
                    .await
                    .unwrap()
                    .unwrap()
                    .success()
            );
            first.release().await.unwrap();
            timeout(Duration::from_secs(10), competing_sync)
                .await
                .unwrap();
            assert_eq!(std::fs::read_to_string(&source).unwrap(), "revision B\n");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_authority_hierarchy_disjoint_siblings_proceed_concurrently() {
        let dir = source_lock_test_dir();
        let first_root = dir.join("left");
        let second_root = dir.join("right");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        let mut first = claim_test_source_closure(&[first_root.display().to_string()]).await;
        let second = timeout(
            Duration::from_secs(5),
            claim_test_source_closure(&[second_root.display().to_string()]),
        )
        .await
        .expect("shared ancestors must not serialize disjoint sibling closures");
        let source = second_root.join("source");
        let status = Command::new("sh")
            .args(["-c", "printf 'second writer' > \"$1\"", "sibling-writer"])
            .arg(&source)
            .kill_on_drop(true)
            .status()
            .await
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(source).unwrap(), "second writer");
        first.ensure_held().unwrap();
        second.release().await.unwrap();
        first.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_authority_hierarchy_reversed_multi_root_claims_finish() {
        async fn read_under_closure(roots: &[String], source: &Path) -> Vec<u8> {
            let guard = claim_test_source_closure(roots).await;
            let output = Command::new("cat")
                .arg(source)
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(output.status.success());
            guard.release().await.unwrap();
            output.stdout
        }
        let dir = source_lock_test_dir();
        let parent = dir.join("a");
        let nested = parent.join("child");
        let sibling = dir.join("z");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        let source = nested.join("source");
        std::fs::write(&source, "one coherent revision").unwrap();
        let forward = vec![
            nested.display().to_string(),
            parent.display().to_string(),
            sibling.display().to_string(),
        ];
        let reverse = forward.iter().rev().cloned().collect::<Vec<_>>();
        let (first, second) = timeout(Duration::from_secs(10), async {
            tokio::join!(
                read_under_closure(&forward, &source),
                read_under_closure(&reverse, &source)
            )
        })
        .await
        .expect("reversed overlapping root sets deadlocked");
        assert_eq!(first, b"one coherent revision");
        assert_eq!(second, b"one coherent revision");
    }

    /// How long a test may wait to ACQUIRE a source-authority lock.
    ///
    /// Generous on purpose. What these tests assert is serialization —
    /// "the second claimant does not get in while the first holds it", checked
    /// with a short NEGATIVE wait — and that property does not get weaker as
    /// this budget grows. A tight budget only adds a second, unintended
    /// assertion: "and the machine was not busy". Under a 3000-test parallel
    /// run on a loaded worker that one fails, and a suite that fails only under
    /// load is a suite people learn to ignore (bd-es64k).
    #[cfg(target_os = "linux")]
    const TEST_LOCK_ACQUIRE_BUDGET: Duration = Duration::from_secs(60);

    #[cfg(target_os = "linux")]
    async fn claim_test_source_pair(
        lock: &Path,
        root: &Path,
    ) -> anyhow::Result<RemoteSourceAuthorityLock> {
        let token = uuid::Uuid::new_v4().to_string();
        let ready = format!("RCH_SOURCE_PAIR_READY:{token}");
        let release = format!("RCH_SOURCE_PAIR_RELEASE:{token}");
        let script = clean_overlay_source_pair_lock_command(
            lock.to_str().unwrap(),
            root.to_str().unwrap(),
            &token,
            &ready,
            &release,
        );
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        let mut guard = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("local-pair-test"),
            &ready,
            bootstrap.as_deref(),
            TEST_LOCK_ACQUIRE_BUDGET,
            false,
        )
        .await?;
        guard.release_request = Some(release);
        // Pair ownership itself creates no source directory. These existing
        // pair lifecycle fixtures model the later, separately owned upload.
        std::fs::create_dir_all(root)?;
        Ok(guard)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_claim_does_not_mutate_source_before_full_grant() {
        let directory = source_lock_test_dir();
        let root = directory.join("not-yet-materialized");
        let lock = directory.join("pair.lock");
        let token = uuid::Uuid::new_v4().simple().to_string();
        let ready = format!("ready:{token}");
        let release = format!("RCH_SOURCE_PAIR_RELEASE:{token}");
        let script = clean_overlay_source_pair_lock_command(
            lock.to_str().unwrap(),
            root.to_str().unwrap(),
            &token,
            &ready,
            &release,
        );
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        let mut guard = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("pair-intent-only"),
            &ready,
            bootstrap.as_deref(),
            TEST_LOCK_ACQUIRE_BUDGET,
            false,
        )
        .await
        .unwrap();
        assert!(
            !root.exists(),
            "pair intent mutated sources before full grant"
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("pair.lock.owner")).unwrap(),
            format!("{token}\n")
        );
        guard.release_request = Some(release);
        guard.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_serializes_until_retirement_and_explicit_release() {
        let dir = source_lock_test_dir();
        let root = dir.join("source with ' quotes");
        let lock = dir.join("pair.lock");
        let first = claim_test_source_pair(&lock, &root).await.unwrap();
        std::fs::write(root.join("fixture"), "first").unwrap();
        let second_lock = lock.clone();
        let second_root = root.clone();
        let mut second =
            tokio::spawn(async move { claim_test_source_pair(&second_lock, &second_root).await });
        assert!(
            timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("fixture")).unwrap(),
            "first"
        );
        // Retire rather than delete so the test preserves its evidence.
        std::fs::rename(&root, dir.join("first-retired")).unwrap();
        first.release().await.unwrap();
        // The serialization assertion is the 100ms negative wait above; this
        // one only says the release eventually lets the waiter through.
        let second = timeout(TEST_LOCK_ACQUIRE_BUDGET, second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(root.is_dir());
        assert!(!root.join("fixture").exists());
        std::fs::write(root.join("fixture"), "second").unwrap();
        std::fs::rename(&root, dir.join("second-retired")).unwrap();
        second.release().await.unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("first-retired/fixture")).unwrap(),
            "first"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("second-retired/fixture")).unwrap(),
            "second"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("pair.lock.owner")).unwrap(),
            "released\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_holder_loss_never_authorizes_another_writer() {
        let dir = source_lock_test_dir();
        let root = dir.join("source");
        let lock = dir.join("pair.lock");
        let first = claim_test_source_pair(&lock, &root).await.unwrap();
        std::fs::write(root.join("fixture"), "owned by interrupted job").unwrap();
        drop(first);
        let error = match claim_test_source_pair(&lock, &root).await {
            Ok(_) => panic!("holder loss must not release a reusable source path"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("unfinished owner"), "{error:#}");
        assert!(
            error.is::<crate::transfer::SourcePairOccupied>(),
            "{error:#}"
        );
        assert!(crate::transfer::source_authority_busy(&error));
        assert_eq!(
            std::fs::read_to_string(root.join("fixture")).unwrap(),
            "owned by interrupted job"
        );
        assert_ne!(
            std::fs::read_to_string(dir.join("pair.lock.owner")).unwrap(),
            "released\n"
        );
    }

    /// bd-zx43j: a job that died while it waited for a pair is cancelled while
    /// the build that owns the pair is still running. The owner's own record
    /// is only settled under the lock.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_dead_waiter_is_cancelled_while_another_build_holds_the_source_pair() {
        let dir = source_lock_test_dir();
        let root = dir.join("source");
        let lock = dir.join("pair.lock");
        let registry = dir.join("claims-v1");
        let owner = dir.join("pair.lock.owner");
        let roots = vec![root.display().to_string()];
        let holder = claim_test_source_pair(&lock, &root).await.unwrap();
        let holder_token = holder.pair_token().unwrap().to_owned();
        let cancel = |token: &str| {
            Command::new("sh")
                .args([
                    "-c",
                    &cancel_source_pair_intent_command(
                        registry.to_str().unwrap(),
                        lock.to_str().unwrap(),
                        root.to_str().unwrap(),
                        token,
                    ),
                ])
                .kill_on_drop(true)
                .output()
        };
        let waiter = uuid::Uuid::new_v4().to_string();

        // Without its tombstone the waiter could still claim the pair.
        assert!(
            timeout(Duration::from_millis(500), cancel(&waiter))
                .await
                .is_err()
        );
        for token in [&waiter, &holder_token] {
            let cancelled = test_source_intent(&registry, &roots, token, "cancel").await;
            assert_eq!(cancelled.stdout, b"unowned", "{cancelled:?}");
        }
        let output = timeout(TEST_LOCK_ACQUIRE_BUDGET, cancel(&waiter))
            .await
            .expect("the cancellation waited for the running build")
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"unowned");
        assert_eq!(
            std::fs::read_to_string(&owner).unwrap(),
            format!("{holder_token}\n")
        );

        assert!(
            timeout(Duration::from_millis(500), cancel(&holder_token))
                .await
                .is_err()
        );
        drop(holder);
        let output = timeout(TEST_LOCK_ACQUIRE_BUDGET, cancel(&holder_token))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.stdout, b"unowned", "{output:?}");
        assert_eq!(std::fs::read_to_string(&owner).unwrap(), "released\n");
    }

    /// bd-d9w5j: the next claimant waits for the predecessor's recovery to
    /// release the pair instead of failing on its unfinished owner record.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_claim_waits_for_an_unfinished_predecessor_to_retire() {
        let dir = source_lock_test_dir();
        let root = dir.join("source");
        let lock = dir.join("pair.lock");
        let first = claim_test_source_pair(&lock, &root).await.unwrap();
        std::fs::write(root.join("fixture"), "owned by interrupted job").unwrap();
        // The holder session ends before retirement, as when its transport dies.
        drop(first);
        let predecessor = std::fs::read_to_string(dir.join("pair.lock.owner")).unwrap();
        let refusal = match claim_test_source_pair(&lock, &root).await {
            Ok(_) => panic!("an unfinished owner must refuse a plain claim"),
            Err(error) => format!("{error:#}"),
        };
        // The wait must recognize the worker's actual refusal text.
        assert!(refusal.contains(SOURCE_PAIR_UNFINISHED_OWNER), "{refusal}");

        let (claim_lock, claim_root) = (lock.clone(), root.clone());
        let mut successor = tokio::spawn(async move {
            wait_for_source_pair_predecessor(
                &WorkerId::new("local-pair-test"),
                TEST_LOCK_ACQUIRE_BUDGET,
                TEST_LOCK_ACQUIRE_BUDGET,
                || None,
                |_| {
                    let (lock, root) = (claim_lock.clone(), claim_root.clone());
                    async move { claim_test_source_pair(&lock, &root).await }
                },
            )
            .await
        });
        assert!(
            timeout(Duration::from_millis(500), &mut successor)
                .await
                .is_err(),
            "the successor must wait while the predecessor is unfinished"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("fixture")).unwrap(),
            "owned by interrupted job"
        );

        // Recovery retires the predecessor's source, then releases the pair
        // with that owner's own token while holding the pair lock.
        std::fs::rename(&root, dir.join("first-retired")).unwrap();
        let release = source_pair_custody_command(
            "release",
            lock.to_str().unwrap(),
            root.to_str().unwrap(),
            predecessor.trim_end(),
        );
        let status = Command::new("flock")
            .arg("-x")
            .arg(&lock)
            .args(["sh", "-c", &release])
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let successor = timeout(TEST_LOCK_ACQUIRE_BUDGET, successor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let owner = std::fs::read_to_string(dir.join("pair.lock.owner")).unwrap();
        assert_ne!(owner, predecessor);
        assert_ne!(owner, "released\n");
        assert!(!root.join("fixture").exists());
        std::fs::rename(&root, dir.join("second-retired")).unwrap();
        successor.release().await.unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("first-retired/fixture")).unwrap(),
            "owned by interrupted job"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("pair.lock.owner")).unwrap(),
            "released\n"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn source_pair_predecessor_wait_retries_only_the_unfinished_owner_refusal() {
        let mut attempts = 0;
        let error = wait_for_source_pair_predecessor(
            &WorkerId::new("pair-wait"),
            Duration::from_secs(600),
            Duration::from_secs(60),
            || panic!("only an unfinished owner is looked up"),
            |_| {
                attempts += 1;
                // A malformed record is not a predecessor that recovery settles.
                std::future::ready(Err(anyhow::anyhow!(
                    "source-authority lock on pair-wait exited before acquisition; \
                     stderr=RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED stage=validation: \
                     source pair has an unfinished owner or malformed release receipt"
                )))
            },
        )
        .await
        .err()
        .expect("a malformed record must refuse the claim");
        assert_eq!(attempts, 1);
        assert!(!crate::transfer::source_authority_busy(&error), "{error:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_wait_is_announced_once_and_still_finishes() {
        for (pair, roots, announced_after) in [
            (29, 0, None),
            (31, 0, Some(30_u64)),
            (0, 4000, Some(30)),
            (20, 20, Some(30)),
            (31, 31, Some(30)),
        ] {
            let start = tokio::time::Instant::now();
            let mut notices = Vec::new();
            let mut wait = SourceWaitNotice::new(|| notices.push(start.elapsed().as_secs()));
            let result = wait
                .during(async {
                    tokio::time::sleep(Duration::from_secs(pair)).await;
                    "acquired"
                })
                .await;
            assert_eq!(result, "acquired");
            let result = wait
                .during(async {
                    tokio::time::sleep(Duration::from_secs(roots)).await;
                    Err::<(), _>("source busy")
                })
                .await;
            assert_eq!(result, Err("source busy"));
            assert_eq!(start.elapsed().as_secs(), pair + roots);
            assert_eq!(notices, Vec::from_iter(announced_after));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn source_pair_predecessor_that_never_settles_becomes_a_busy_source() {
        let unfinished = format!(
            "source-authority lock on pair-wait exited before acquisition; \
             stderr={SOURCE_PAIR_UNFINISHED_OWNER}"
        );
        for (wait_timeout, bound, holder) in [
            (Duration::from_secs(600), Duration::from_secs(60), None),
            // The caller's acquisition deadline bounds the wait too.
            (Duration::from_secs(5), Duration::from_secs(5), None),
            (
                Duration::from_secs(5),
                Duration::from_secs(5),
                Some("Job rchw-1 holds the folder"),
            ),
        ] {
            let start = tokio::time::Instant::now();
            let mut offered = Vec::new();
            let error = wait_for_source_pair_predecessor(
                &WorkerId::new("pair-wait"),
                wait_timeout,
                Duration::from_secs(60),
                move || holder.map(str::to_owned),
                |remaining| {
                    offered.push(remaining);
                    std::future::ready(Err(anyhow::Error::new(
                        crate::transfer::SourcePairOccupied(unfinished.clone()),
                    )))
                },
            )
            .await
            .err()
            .expect("an unsettled predecessor must refuse the claim");
            assert_eq!(start.elapsed(), bound);
            assert!(offered.len() > 1, "the claim must be retried while waiting");
            assert!(offered.windows(2).all(|pair| pair[1] < pair[0]));
            assert!(offered[0] <= wait_timeout);
            assert!(offered[1] <= bound - SOURCE_PAIR_PREDECESSOR_POLL);
            assert!(offered.iter().all(|budget| !budget.is_zero()));
            assert!(error.is::<crate::transfer::SourcePairOccupied>());
            assert!(crate::transfer::source_authority_busy(&error), "{error:#}");
            let error = format!("{error:#}");
            assert!(error.contains(SOURCE_PAIR_UNFINISHED_OWNER));
            let named = holder.map_or_else(
                || "within the wait: ".to_owned(),
                |job| format!("within the wait. {job}: "),
            );
            assert!(error.contains(&named), "{error}");
        }
    }

    /// Seen in a trial with real programs: the last probe had 105 ms left, and
    /// its timeout hid the unfinished owner, the job and the way out.
    #[tokio::test(start_paused = true)]
    async fn a_cut_off_last_probe_does_not_hide_the_unfinished_owner() {
        use crate::transfer::{RemoteUploadDiskFull, SourceAuthorityBusy, SourcePairOccupied};
        for (case, unfinished_first, keeps_owner) in [
            ("timeout", true, true),
            // Nobody named an owner, so the lock was held all the time.
            ("timeout", false, false),
            ("storage fault", true, false),
            ("lost connection", true, false),
        ] {
            let start = tokio::time::Instant::now();
            let mut probes = 0;
            let error = wait_for_source_pair_predecessor(
                &WorkerId::new("pair-wait"),
                Duration::from_secs(600),
                Duration::from_secs(60),
                || Some("Job rchw-1 holds the folder".to_owned()),
                |remaining| {
                    probes += 1;
                    let refused = unfinished_first && probes == 1;
                    async move {
                        if refused {
                            return Err(anyhow::Error::new(SourcePairOccupied(
                                SOURCE_PAIR_UNFINISHED_OWNER.to_owned(),
                            )));
                        }
                        tokio::time::sleep(remaining).await;
                        let late = anyhow::Error::new(SourceAuthorityBusy(
                            "timed out waiting for source-authority locks".to_owned(),
                        ));
                        Err(match case {
                            "timeout" => late,
                            "storage fault" => late.context(RemoteUploadDiskFull {
                                worker_id: "pair-wait".to_owned(),
                                roots: vec!["/var/tmp".to_owned()],
                            }),
                            _ => anyhow::anyhow!("lost connection"),
                        })
                    }
                },
            )
            .await
            .err()
            .expect("no probe grants the lock");
            assert_eq!(error.is::<SourcePairOccupied>(), keeps_owner, "{error:#}");
            assert_eq!(
                crate::transfer::find_remote_upload_disk_full(&error).is_some(),
                case == "storage fault",
                "{error:#}"
            );
            let text = format!("{error:#}");
            assert_eq!(
                text.contains("within the wait. Job rchw-1 holds the folder: timed out waiting"),
                keeps_owner,
                "{text}"
            );
            assert_eq!(text.contains(SOURCE_PAIR_UNFINISHED_OWNER), keeps_owner);
            let waited = if unfinished_first { 60 } else { 600 };
            assert_eq!(start.elapsed(), Duration::from_secs(waited), "{case}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_occupied_requires_exact_claim_refusal_before_readiness() {
        let pair = "RCH_SOURCE_PAIR_READY:abc123";
        for (marker, stdout, stderr) in [
            (
                "RCH_SOURCE_AUTHORITY_READY:abc123",
                "",
                SOURCE_PAIR_UNFINISHED_OWNER,
            ),
            (pair, "WRONG", SOURCE_PAIR_UNFINISHED_OWNER),
            (
                pair,
                "",
                "RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED stage=validation: source pair has an unfinished owner or malformed release receipt",
            ),
            (
                pair,
                "",
                "RCH_SOURCE_PAIR_PUBLICATION_UNCONFIRMED stage=publication: source pair has an unfinished owner; refusing reuse",
            ),
            (
                pair,
                "",
                "RCH_SOURCE_PAIR_OWNERSHIP_UNCONFIRMED stage=validation: source pair has an unfinished owner or a completed release",
            ),
            (
                pair,
                "",
                &format!("other failure\n{SOURCE_PAIR_UNFINISHED_OWNER}"),
            ),
        ] {
            let script = format!(
                "printf '%s\\n' {} >&2; printf '%s' {}; exit 73",
                shell_escape::escape(stderr.into()),
                shell_escape::escape(stdout.into()),
            );
            let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
            let error = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("local-pair-test"),
                marker,
                bootstrap.as_deref(),
                TEST_LOCK_ACQUIRE_BUDGET,
                false,
            )
            .await
            .err()
            .expect("bad holder must not grant ownership");
            assert!(!crate::transfer::source_authority_busy(&error), "{error:#}");
            assert!(error.to_string().contains(stderr), "{error:#}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_holder_loss_blocks_setup_capability_fallback() {
        use crate::transfer::{RemoteExecutionUnconfirmed, RemoteProcessSetupUnavailable};

        let dir = source_lock_test_dir();
        let root = dir.join("source");
        let lock = dir.join("pair.lock");
        let mut owner = claim_test_source_pair(&lock, &root).await.unwrap();
        std::fs::write(root.join("fixture"), "source retained for original owner").unwrap();
        let ownership_path = dir.join("pair.lock.owner");
        let ownership = std::fs::read(&ownership_path).unwrap();
        let pipeline = TransferPipeline::new(
            root.clone(),
            "setup-capability-test".to_owned(),
            "source-pair".to_owned(),
            TransferConfig::default(),
        );
        let result = rch_common::CommandResult {
            exit_code: 125,
            stdout: String::new(),
            stderr: format!("{}\n", pipeline.remote_process_setup_marker()),
            duration_ms: 0,
        };

        // Establish that this exact setup receipt reaches the worker-fallback
        // classification while the real holder and source pair remain owned.
        let setup_error =
            super::super::transfer_orchestration::ensure_remote_process_setup_after_completion(
                &pipeline,
                &result,
                Some(&mut owner),
                false,
            )
            .unwrap_err();
        assert!(
            setup_error
                .downcast_ref::<RemoteProcessSetupUnavailable>()
                .is_some()
        );
        assert_eq!(
            classify_remote_pipeline_failure(&setup_error),
            RemotePipelineFailurePolicy::AllowLocalFallback
        );

        // Lose the actual holder after the execution receipt arrived. The
        // production boundary must recheck it before authorizing any fallback.
        owner.child.as_mut().unwrap().kill().await.unwrap();
        let error =
            super::super::transfer_orchestration::ensure_remote_process_setup_after_completion(
                &pipeline,
                &result,
                Some(&mut owner),
                false,
            )
            .unwrap_err();
        assert!(error.downcast_ref::<RemoteExecutionUnconfirmed>().is_some());
        assert!(
            error
                .downcast_ref::<RemoteProcessSetupUnavailable>()
                .is_none()
        );
        assert_eq!(
            classify_remote_pipeline_failure(&error),
            RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        drop(owner);

        let claim_error = match claim_test_source_pair(&lock, &root).await {
            Ok(_) => panic!("setup refusal must not release a pair whose ownership was lost"),
            Err(error) => error,
        };
        assert!(
            claim_error.to_string().contains("unfinished owner"),
            "{claim_error:#}"
        );
        assert_eq!(std::fs::read(&ownership_path).unwrap(), ownership);
        assert_eq!(
            std::fs::read_to_string(root.join("fixture")).unwrap(),
            "source retained for original owner"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_execution_transport_loss_preserves_a_running_reader() {
        use tokio::io::AsyncWriteExt as _;

        for exit_code in [255, -1] {
            let dir = source_lock_test_dir();
            let root = dir.join("source");
            let lock = dir.join("pair.lock");
            let mut owner = claim_test_source_pair(&lock, &root).await.unwrap();
            std::fs::write(root.join("fixture"), "original source").unwrap();
            // A separate execution process can survive a transport failure.
            // Hold it until another claimant has attempted to reuse the pair.
            let mut reader = Command::new("sh")
                .current_dir(&root)
                .args(["-c", "IFS= read -r signal; cat fixture"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            owner.ensure_execution_finished(0, false).unwrap();
            owner.ensure_execution_finished(101, false).unwrap();
            owner.ensure_execution_finished(255, true).unwrap();
            assert!(owner.ensure_execution_finished(-1, true).is_err());
            assert!(owner.ensure_execution_finished(exit_code, false).is_err());
            drop(owner);
            assert!(claim_test_source_pair(&lock, &root).await.is_err());
            let mut stdin = reader.stdin.take().unwrap();
            stdin.write_all(b"read\n").await.unwrap();
            drop(stdin);
            let output = timeout(Duration::from_secs(5), reader.wait_with_output())
                .await
                .unwrap()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"original source");
            assert!(root.is_dir());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_rejects_empty_or_malformed_ownership_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = source_lock_test_dir();
        for (index, contents) in ["", "release", "released\noccupied", "unknown"]
            .iter()
            .enumerate()
        {
            let lock = dir.join(format!("pair-{index}.lock"));
            let root = dir.join(format!("source-{index}"));
            let owner = dir.join(format!("pair-{index}.lock.owner"));
            std::fs::write(&owner, contents).unwrap();
            std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error = match claim_test_source_pair(&lock, &root).await {
                Ok(_) => panic!("malformed ownership must refuse source access"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("malformed release receipt"),
                "{error:#}"
            );
            assert!(!root.exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_pair_rejects_group_writable_parent_and_owner() {
        use std::os::unix::fs::PermissionsExt as _;

        for writable_parent in [true, false] {
            let dir = source_lock_test_dir();
            let root = dir.join("source");
            let lock = dir.join("pair.lock");
            let owner = dir.join("pair.lock.owner");
            if writable_parent {
                std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o770)).unwrap();
            } else {
                std::fs::write(&owner, b"released\n").unwrap();
                std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o620)).unwrap();
            }
            let error = match claim_test_source_pair(&lock, &root).await {
                Ok(_) => panic!("group-writable custody must refuse source access"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("unsafe source pair record"),
                "{error:#}"
            );
            assert!(!root.exists());
            if writable_parent {
                assert!(!owner.exists());
            } else {
                assert_eq!(std::fs::read(&owner).unwrap(), b"released\n");
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn spawn_local_source_lock(
        lock_path: &str,
        marker: &str,
    ) -> (
        std::process::Child,
        std::sync::mpsc::Receiver<std::io::Result<String>>,
    ) {
        use std::io::BufRead as _;

        let command = build_remote_source_authority_lock_cmd(
            "/tmp",
            &exclusive_source_locks(&[lock_path.to_string()]),
            marker,
        )
        .expect("build source lock command");
        let mut child = std::process::Command::new("sh")
            .arg("-lc")
            .arg(command)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn local source lock holder");
        let stdout = child.stdout.take().expect("lock holder stdout");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = std::io::BufReader::new(stdout)
                .read_line(&mut line)
                .map(|_| line);
            let _ = sender.send(result);
        });
        (child, receiver)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_authority_lock_is_held_until_owner_stdin_closes() {
        let _guard = test_guard!();
        // Production locks are hashed regular files (source_authority_lock_path);
        // the GNU holder refuses a directory, so never lock a root directly.
        let locks = tempfile::tempdir().unwrap();
        let lock = locks.path().join("authority.lock");
        let lock = lock.to_string_lossy();
        let (mut first, first_ready) = spawn_local_source_lock(&lock, "FIRST_READY");
        assert_eq!(
            first_ready
                .recv_timeout(Duration::from_secs(2))
                .expect("first lock acquisition")
                .expect("first ready line")
                .trim_end(),
            "FIRST_READY"
        );

        let (mut second, second_ready) = spawn_local_source_lock(&lock, "SECOND_READY");
        assert!(
            matches!(
                second_ready.recv_timeout(Duration::from_millis(200)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "a competing sync must remain blocked for the entire execution phase"
        );

        drop(first.stdin.take());
        assert!(first.wait().expect("wait for first lock holder").success());
        assert_eq!(
            second_ready
                .recv_timeout(Duration::from_secs(2))
                .expect("second lock acquisition after first exits")
                .expect("second ready line")
                .trim_end(),
            "SECOND_READY"
        );
        drop(second.stdin.take());
        assert!(
            second
                .wait()
                .expect("wait for second lock holder")
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    fn local_source_lock_transport(
        platform: WorkerPlatform,
        script: &str,
    ) -> (tokio::process::Child, Option<String>) {
        let (remote_arg, bootstrap) = source_authority_lock_transport(platform, script);
        let expected = if platform.is_windows() {
            "sh -s"
        } else {
            PREFLIGHT_STDIN_READER
        };
        assert_eq!(remote_arg, expected);
        assert_eq!(
            bootstrap.as_deref(),
            Some(format!("{{\n{script}\n}}\n").as_str())
        );
        // Actual POSIX reader/flock processes exercise the production stdin
        // and guard path. This does not emulate or claim native Windows SSH.
        let child = Command::new("sh")
            .args(["-c", &format!("exec {remote_arg}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn source lock transport");
        (child, bootstrap)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_lifecycle_control_handoff_preserves_heartbeat_at_shell_buffer_boundaries()
    {
        let leaf = "sleep 0.05; printf '%s\\n' HANDOFF_TEST_READY; \
            IFS= read -r release; [ \"$release\" = RCH_SOURCE_AUTHORITY_RELEASE:abc ]; \
            printf '%s\\n' \"$release\"";
        for block in [8192, 16384] {
            for remainder in [block - 15, block - 1, 0, 1] {
                let base = source_authority_live_session_command(
                    &format!("#\n{leaf}"),
                    SOURCE_LOCK_HEARTBEAT_TIMEOUT,
                );
                let (_, bootstrap) = source_authority_lock_transport(WorkerPlatform::Posix, &base);
                let padding = (remainder + block - bootstrap.unwrap().len() % block) % block;
                let script = source_authority_live_session_command(
                    &format!("#{}\n{leaf}", "x".repeat(padding)),
                    SOURCE_LOCK_HEARTBEAT_TIMEOUT,
                );
                let (child, bootstrap) =
                    local_source_lock_transport(WorkerPlatform::Posix, &script);
                assert_eq!(bootstrap.as_ref().unwrap().len() % block, remainder);
                let mut guard = finish_source_authority_lock_acquisition(
                    child,
                    WorkerId::new("handoff-boundary-test"),
                    "HANDOFF_TEST_READY",
                    bootstrap.as_deref(),
                    Duration::from_secs(10),
                    true,
                )
                .await
                .unwrap_or_else(|error| panic!("block={block}, remainder={remainder}: {error:#}"));
                guard.release_request = Some("RCH_SOURCE_AUTHORITY_RELEASE:abc".into());
                guard.ensure_held().unwrap();
                guard.release().await.unwrap();
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_lifecycle_control_handoff_never_substitutes_for_source_readiness() {
        for (frames, reason) in [
            (
                "HANDOFF_TEST_READY\n",
                "control handoff was not acknowledged",
            ),
            (
                "RCH_SOURCE_LOCK_SESSION_READY\nWRONG_SOURCE_READY\n",
                "invalid ready marker",
            ),
        ] {
            let script = format!(
                "printf '%s' {}; exec cat >/dev/null",
                shell_escape::escape(frames.into())
            );
            let child = Command::new("sh")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let refused = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("handoff-refusal-test"),
                "HANDOFF_TEST_READY",
                None,
                Duration::from_secs(1),
                true,
            )
            .await
            .err()
            .expect("both control ownership and exact source readiness are required");
            assert!(refused.to_string().contains(reason), "{refused:#}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn windows_source_lock_bootstrap_preserves_exclusion_eof_and_drop_release() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let locks = vec![
            dir.path()
                .join("quote' %!& lock")
                .to_string_lossy()
                .into_owned(),
        ];
        let marker = "READY ' \" % ! & $()";
        let script =
            build_remote_source_authority_lock_cmd(root, &exclusive_source_locks(&locks), marker)
                .unwrap();
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Windows, &script);
        let mut first = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("windows-reader"),
            marker,
            bootstrap.as_deref(),
            TEST_LOCK_ACQUIRE_BUDGET,
            false,
        )
        .await
        .unwrap();
        first.ensure_held().unwrap();

        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        let mut competing = Box::pin(finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("posix-reader"),
            marker,
            bootstrap.as_deref(),
            TEST_LOCK_ACQUIRE_BUDGET,
            false,
        ));
        assert!(
            timeout(Duration::from_millis(100), &mut competing)
                .await
                .is_err()
        );
        first.ensure_held().unwrap();
        first.release().await.unwrap();
        let mut second = competing.await.unwrap();
        second.ensure_held().unwrap();
        drop(second);

        // Guard cancellation must close the inherited pipe as well: a fresh
        // Windows bootstrap acquires the same lock after the dropped owner.
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Windows, &script);
        let mut third = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("windows-after-drop"),
            marker,
            bootstrap.as_deref(),
            TEST_LOCK_ACQUIRE_BUDGET,
            false,
        )
        .await
        .unwrap();
        third.ensure_held().unwrap();
        third.release().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn windows_source_lock_bootstrap_failures_keep_stderr_and_reap_child() {
        let _guard = test_guard!();
        for (script, expected) in [
            (
                "printf 'lock refused\\n' >&2; exit 37",
                "exited before acquisition",
            ),
            (
                "printf 'lock refused\\n' >&2; printf 'WRONG\\n'; exec cat",
                "invalid ready marker",
            ),
        ] {
            let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Windows, script);
            let pid = child.id().unwrap();
            let result = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("windows-failure"),
                "READY",
                bootstrap.as_deref(),
                Duration::from_secs(3),
                false,
            )
            .await;
            let error = match result {
                Ok(_) => panic!("invalid holder must fail acquisition"),
                Err(error) => {
                    // Only a wait that outlived its deadline is a busy source.
                    assert!(!crate::transfer::source_authority_busy(&error));
                    error.to_string()
                }
            };
            assert!(error.contains(expected), "{error}");
            assert!(error.contains("lock refused"), "{error}");
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "owned child must be reaped"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_bootstrap_and_readiness_share_deadline_and_reap_timeout() {
        let _guard = test_guard!();
        // A write larger than the pipe cannot finish until the first delay;
        // readiness follows a second delay. Each is below the one deadline,
        // but their sum exceeds it, catching a reset between write and read.
        // The sum exceeds it by 600 ms, because a loaded worker can keep this
        // process from running for a while, and a late look finds both done.
        let script = format!(
            "{}\nsleep 0.8; printf 'READY\\n'; exec cat",
            "#pad\n".repeat(18 * 1024)
        );
        let (_, bootstrap) = source_authority_lock_transport(WorkerPlatform::Windows, &script);
        let child = Command::new("sh")
            .args(["-c", "sleep 0.8; exec sh -s"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let result = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("windows-deadline"),
            "READY",
            bootstrap.as_deref(),
            Duration::from_secs(1),
            false,
        )
        .await;
        let error = match result {
            Ok(_) => panic!("combined write/readiness deadline must not reset"),
            Err(error) => {
                // bd-p3kuz: the release must tell rchd the source was held.
                assert!(crate::transfer::source_authority_busy(&error));
                error.to_string()
            }
        };
        assert!(error.contains("timed out waiting"), "{error}");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_bootstrap_write_is_bounded_when_child_never_reads() {
        let _guard = test_guard!();
        let child = Command::new("sh")
            .args(["-c", "exec sleep 60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let bootstrap = "x".repeat(1024 * 1024);
        let result = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("blocked-writer"),
            "READY",
            Some(&bootstrap),
            Duration::from_millis(100),
            false,
        )
        .await;
        let error = match result {
            Ok(_) => panic!("blocked bootstrap writer must time out"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("timed out waiting"), "{error}");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());

        let child = Command::new("sh")
            .args(["-c", "exec sleep 60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let mut acquisition = Box::pin(finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("cancelled-writer"),
            "READY",
            Some(&bootstrap),
            Duration::from_secs(60),
            false,
        ));
        // Poll the real acquisition while its large write and readiness are
        // pending. Cancelling an unpolled future would miss the drain/guard
        // ownership established inside the acquisition function.
        assert!(
            timeout(Duration::from_millis(50), &mut acquisition)
                .await
                .is_err()
        );
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        drop(acquisition);
        timeout(Duration::from_secs(2), async {
            while Path::new(&format!("/proc/{pid}")).exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled acquisition must kill and reap its owned child");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disjoint_source_authorities_do_not_serialize() {
        let _guard = test_guard!();
        let locks = tempfile::tempdir().unwrap();
        let tmp_lock = locks.path().join("tmp.lock");
        let repo_lock = locks.path().join("repo.lock");
        let (mut first, first_ready) =
            spawn_local_source_lock(&tmp_lock.to_string_lossy(), "TMP_READY");
        let (mut second, second_ready) =
            spawn_local_source_lock(&repo_lock.to_string_lossy(), "REPO_READY");

        assert_eq!(
            first_ready
                .recv_timeout(Duration::from_secs(2))
                .expect("tmp authority acquisition")
                .expect("tmp ready line")
                .trim_end(),
            "TMP_READY"
        );
        assert_eq!(
            second_ready
                .recv_timeout(Duration::from_secs(2))
                .expect("disjoint authority must acquire concurrently")
                .expect("repo ready line")
                .trim_end(),
            "REPO_READY"
        );

        drop(first.stdin.take());
        drop(second.stdin.take());
        assert!(first.wait().expect("wait for tmp holder").success());
        assert!(second.wait().expect("wait for repo holder").success());
    }

    /// Platform-portable tempdir wrapper that canonicalizes its path
    /// (macOS resolves `/tmp` to `/private/tmp`).
    ///
    /// This is a local copy of the shared `topology_tempdir` helper in
    /// `hook::tests` (which serves the other ~26 topology tests). Keeping a
    /// private copy here lets the SSH tests stay self-contained without
    /// exposing the helper across module boundaries — the same pattern used
    /// for `create_test_state_dir` in the `auto_start` submodule.
    ///
    /// Gated `#[cfg(unix)]` because its only consumer here is the unix-only
    /// `..._treats_file_exists_race_as_success` test; without the gate it would
    /// be unused (dead_code → clippy `-D warnings`) on non-unix targets.
    #[cfg(unix)]
    struct CanonicalTempDir {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    #[cfg(unix)]
    impl CanonicalTempDir {
        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(unix)]
    fn topology_tempdir() -> (CanonicalTempDir, PathTopologyPolicy) {
        let raw = tempfile::tempdir().expect("create tempdir");
        let canonical = std::fs::canonicalize(raw.path()).expect("canonicalize tempdir");
        let alias_root = canonical
            .parent()
            .map(|parent| {
                let leaf = canonical
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("tmp");
                parent.join(format!("{leaf}__rch_alias_sentinel"))
            })
            .unwrap_or_else(|| canonical.clone());
        let policy = PathTopologyPolicy::new(canonical.clone(), alias_root);
        (
            CanonicalTempDir {
                _dir: raw,
                path: canonical,
            },
            policy,
        )
    }

    #[test]
    fn isolated_staging_maps_worker_paths_without_changing_controller_policy() {
        let controller = PathTopologyPolicy::default();
        let base = "/Users/jemanuel/.cache/rch-release";
        let roots = vec![PathBuf::from(format!("{base}/asupersync/job-1"))];
        for (clean_overlay, source_content_receipt) in [(true, false), (false, true), (true, true)]
        {
            let staged = remote_preflight_topology_policy(
                &controller,
                clean_overlay,
                source_content_receipt,
                base,
                &roots,
            )
            .expect("Mac staging path is independent of Linux controller source path");
            assert_eq!(staged.canonical_root(), Path::new(base));
            assert_eq!(staged.alias_root(), staged.canonical_root());
            assert_eq!(controller.canonical_root(), Path::new("/data/projects"));
            assert_eq!(controller.alias_root(), Path::new("/dp"));
        }

        let ordinary = remote_preflight_topology_policy(
            &controller,
            false,
            false,
            base,
            &[PathBuf::from("/data/projects/asupersync")],
        )
        .expect("ordinary source mirrors retain the controller topology");
        assert_eq!(ordinary.canonical_root(), controller.canonical_root());
        assert_eq!(ordinary.alias_root(), controller.alias_root());
    }

    #[test]
    fn isolated_staging_refuses_every_destination_outside_the_exact_base() {
        let controller = PathTopologyPolicy::default();
        let base = "/Users/jemanuel/.cache/rch-release";
        let valid = PathBuf::from(format!("{base}/asupersync/job-1"));
        for (clean_overlay, source_content_receipt) in [(true, false), (false, true), (true, true)]
        {
            for invalid in [
                base.to_string(),
                format!("{base}-peer/asupersync/job-1"),
                format!("{base}/../peer/job-1"),
                format!("{base}/asupersync/../../peer"),
                format!("{base}/./asupersync/job-1"),
                format!("{base}/asupersync/evil\npath"),
                format!("{base}/asupersync\\peer"),
                "/data/projects/asupersync".to_string(),
                "asupersync/job-1".to_string(),
            ] {
                let roots = vec![valid.clone(), PathBuf::from(&invalid)];
                assert!(
                    remote_preflight_topology_policy(
                        &controller,
                        clean_overlay,
                        source_content_receipt,
                        base,
                        &roots,
                    )
                    .is_err(),
                    "a valid first root must not hide invalid destination {invalid:?}"
                );
            }
            assert!(
                remote_preflight_topology_policy(
                    &controller,
                    clean_overlay,
                    source_content_receipt,
                    base,
                    &[],
                )
                .is_err()
            );
            for invalid_base in [
                "/",
                "/tmp",
                "relative/base",
                "/tmp/rch/../peer",
                "/tmp/rch\n",
            ] {
                assert!(
                    remote_preflight_topology_policy(
                        &controller,
                        clean_overlay,
                        source_content_receipt,
                        invalid_base,
                        std::slice::from_ref(&valid),
                    )
                    .is_err(),
                    "invalid staging base {invalid_base:?} must refuse before any remote command"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn isolated_staging_preflight_creates_only_its_base_without_an_alias() {
        let _guard = test_guard!();
        for (clean_overlay, source_content_receipt) in [(true, false), (false, true), (true, true)]
        {
            let raw = tempfile::tempdir().expect("owned topology fixture");
            let fixture = raw.path().canonicalize().expect("physical fixture path");
            let controller_root = fixture.join("controller-projects");
            let controller_alias = fixture.join("controller-alias");
            // Both controller paths are intentionally unusable as worker topology.
            // The old preflight would refuse this regular-file canonical root.
            std::fs::write(&controller_root, b"controller source must stay untouched")
                .expect("controller sentinel");
            std::fs::write(&controller_alias, b"peer alias must stay untouched")
                .expect("peer alias sentinel");
            let controller =
                PathTopologyPolicy::new(controller_root.clone(), controller_alias.clone());
            let staging_base = fixture.join("worker staging");
            let source_roots = [
                staging_base.join("asupersync/job-1"),
                staging_base.join("asupersync/dependency-1"),
            ];
            let staged = remote_preflight_topology_policy(
                &controller,
                clean_overlay,
                source_content_receipt,
                staging_base.to_str().expect("UTF-8 fixture path"),
                &source_roots,
            )
            .expect("valid isolated staging topology");
            let command = build_worker_projects_topology_cmd(&staged, true);
            for _ in 0..2 {
                let output = std::process::Command::new("sh")
                    .args(["-c", &command])
                    .output()
                    .expect("execute actual topology shell command");
                assert!(
                    output.status.success(),
                    "staging preflight failed: status={:?}, stdout={}, stderr={}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(String::from_utf8_lossy(&output.stdout).contains("RCH_TOPOLOGY_OK"));
                assert!(staging_base.is_dir());
                assert!(
                    !staging_base.is_symlink(),
                    "alias==canonical stays a directory"
                );
                assert!(
                    source_roots.iter().all(|root| !root.exists()),
                    "preflight only prepares the staging base"
                );
                assert_eq!(
                    std::fs::read(&controller_root).expect("controller sentinel survives"),
                    b"controller source must stay untouched"
                );
                assert_eq!(
                    std::fs::read(&controller_alias).expect("peer alias sentinel survives"),
                    b"peer alias must stay untouched"
                );
                assert_eq!(
                    std::fs::read_dir(&fixture)
                        .expect("fixture entries")
                        .count(),
                    3,
                    "preflight must not create another alias or touch a peer tree"
                );
            }
        }
    }

    #[test]
    fn test_build_remote_shell_command_wraps_and_escapes_script() {
        let _guard = test_guard!();
        let command = "missing=0; if [ \"$missing\" -ne 0 ]; then echo 'bad'; fi";

        let wrapped = build_remote_shell_command(WorkerPlatform::Posix, command);

        assert!(wrapped.starts_with("sh -lc "));
        assert!(
            wrapped.starts_with("sh -lc '"),
            "shell wrapper must quote the script as a single argument"
        );
        assert!(
            !wrapped.starts_with("sh -lc missing=0"),
            "script must not be passed unquoted"
        );
        assert!(
            wrapped.contains("if ["),
            "wrapped command should preserve the full script"
        );
    }

    #[test]
    #[cfg(unix)]
    fn preflight_reader_chooses_once_before_consuming_stdin() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path();
        let install = |name: &str, body: &str| {
            let script = format!("#!/bin/sh\n{body}\n");
            rch_common::testing::write_program(&bin.join(name), script, 0o755);
        };
        // Run the real dispatch conditional, intercepting only its final
        // reader. Simulate a probe that consumed stdin and refused the job.
        install(
            "sh",
            r#"if [ "$1" = -c ]; then exec /bin/sh "$@"; fi
IFS= read -r line || exit 92
printf '%s|%s\n' "$*" "$line"
exit 43"#,
        );
        install(
            "uname",
            r#"read -r stolen && exit 93
if [ "$TEST_OS" = failed ]; then printf Linux; exit 1; fi
printf '%s\n' "$TEST_OS""#,
        );
        install("nohup", "exit 94");
        install("flock", "exit 94");
        install("probe", PREFLIGHT_STDIN_READER);
        let payload = bin.join("payload");
        std::fs::write(&payload, "first line\n").unwrap();
        let check = |os: &str, reader: &str| {
            let output = std::process::Command::new(bin.join("probe"))
                .stdin(std::fs::File::open(&payload).unwrap())
                .env("PATH", bin)
                .env("TEST_OS", os)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(43), "{output:?}");
            assert_eq!(output.stdout, format!("{reader}|first line\n").as_bytes());
            assert!(output.stderr.is_empty(), "{output:?}");
        };
        check("Linux", "-lc exec sh -s");
        install("sha256sum", "exit 94");
        check("Linux", "-s");
        check("Darwin", "-lc exec sh -s");
        check("failed", "-lc exec sh -s");
    }

    #[test]
    fn test_windows_stdin_reader_avoids_login_but_scripts_remain_quoted() {
        let _guard = test_guard!();
        let script = "printf '%s\\n' 'C:/rch/a b/Cargo.toml'; exit 43";

        assert_eq!(
            build_remote_shell_command(WorkerPlatform::Windows, "sh -s"),
            "sh -s"
        );
        assert_eq!(
            build_remote_shell_command(WorkerPlatform::Windows, script),
            format!("sh -lc {}", shell_escape::escape(script.into()))
        );

        assert_eq!(
            build_remote_shell_command(WorkerPlatform::Posix, "sh -s"),
            "sh -lc 'sh -s'"
        );
    }

    #[test]
    fn test_build_worker_projects_topology_cmd_uses_supplied_policy() {
        let _guard = test_guard!();
        let policy = PathTopologyPolicy::new(
            PathBuf::from("/custom/projects"),
            PathBuf::from("/custom/dp"),
        );

        let command = build_worker_projects_topology_cmd(&policy, true);

        assert!(
            command.contains("/custom/projects"),
            "preflight command must use the supplied canonical root: {command}"
        );
        assert!(
            command.contains("/custom/dp"),
            "preflight command must use the supplied alias root: {command}"
        );
        assert!(
            !command.contains("/data/projects"),
            "preflight command must not silently fall back to default canonical root: {command}"
        );
    }

    #[test]
    fn test_build_worker_projects_topology_cmd_shell_escapes_policy_paths() {
        let _guard = test_guard!();
        let policy = PathTopologyPolicy::new(
            PathBuf::from("/tmp/rch weird'root"),
            PathBuf::from("/tmp/rch alias;bad"),
        );

        let command = build_worker_projects_topology_cmd(&policy, true);

        assert!(
            command.contains("'/tmp/rch weird'\\''root'"),
            "single quotes in canonical root must be shell escaped: {command}"
        );
        assert!(
            command.contains("'/tmp/rch alias;bad'"),
            "shell metacharacters in alias root must be quoted: {command}"
        );
    }

    #[test]
    fn test_build_worker_projects_topology_cmd_terminates_path_options() {
        let _guard = test_guard!();
        let policy = PathTopologyPolicy::new(
            PathBuf::from("-custom/projects"),
            PathBuf::from("-custom/dp"),
        );
        let canonical =
            shell_escape::escape(std::borrow::Cow::from("-custom/projects")).to_string();
        let alias = shell_escape::escape(std::borrow::Cow::from("-custom/dp")).to_string();

        let command = build_worker_projects_topology_cmd(&policy, true);

        assert!(
            command.contains(&format!("mkdir -p -- {canonical}")),
            "mkdir must terminate options before configured paths: {command}"
        );
        assert!(
            command.contains(&format!("readlink -- {alias}")),
            "readlink must terminate options before configured paths: {command}"
        );
        assert!(
            !command.contains("ln -sfn"),
            "build preflight must never retarget an existing alias: {command}"
        );
        assert!(
            command.contains(&format!("ln -s -- {canonical} {alias}")),
            "ln create must terminate options before configured paths: {command}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn topology_initialization_requires_the_planned_grant_and_probe_is_read_only() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap().keep();
        let canonical = directory.join("canonical");
        let alias = directory.join("alias");
        let policy = PathTopologyPolicy::new(canonical.clone(), alias.clone());
        let run = |command: String| {
            std::process::Command::new("sh")
                .args(["-c", &command])
                .output()
                .unwrap()
        };

        let probe = run(build_worker_projects_topology_probe_cmd(&policy));
        assert!(probe.status.success());
        assert_eq!(probe.stdout, b"RCH_TOPOLOGY_INITIALIZATION_REQUIRED\n");
        assert!(!canonical.exists() && !alias.exists());
        let denied = run(build_worker_projects_topology_cmd(&policy, false));
        assert_eq!(denied.status.code(), Some(48));
        assert!(!canonical.exists() && !alias.exists());

        std::fs::create_dir(&canonical).unwrap();
        let probe = run(build_worker_projects_topology_probe_cmd(&policy));
        assert!(probe.status.success());
        assert_eq!(probe.stdout, b"RCH_TOPOLOGY_INITIALIZATION_REQUIRED\n");
        let denied = run(build_worker_projects_topology_cmd(&policy, false));
        assert_eq!(denied.status.code(), Some(48));
        assert!(!alias.exists() && !alias.is_symlink());
        assert_eq!(std::fs::read_dir(&canonical).unwrap().count(), 0);

        let initialized = run(build_worker_projects_topology_cmd(&policy, true));
        assert!(
            initialized.status.success(),
            "{}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        assert_eq!(std::fs::read_link(&alias).unwrap(), canonical);
        let probe = run(build_worker_projects_topology_probe_cmd(&policy));
        assert!(probe.status.success());
        assert_eq!(probe.stdout, b"RCH_TOPOLOGY_PATHS_PRESENT\n");
        let healthy = run(build_worker_projects_topology_cmd(&policy, false));
        assert!(healthy.status.success());
        assert_eq!(healthy.stdout, b"RCH_TOPOLOGY_OK\n");
    }

    #[cfg(unix)]
    #[test]
    fn topology_preflight_links_an_absent_canonical_to_the_existing_alias_target() {
        let _guard = test_guard!();
        let raw = tempfile::tempdir().unwrap().keep();
        let directory = std::fs::canonicalize(raw).unwrap();
        let physical = directory.join("data/projects");
        let alias = directory.join("dp");
        std::fs::create_dir_all(&physical).unwrap();
        std::fs::write(physical.join("input"), b"mirror\n").unwrap();
        std::os::unix::fs::symlink(&physical, &alias).unwrap();
        let canonical = directory.join("Users/test/projects");
        let policy = PathTopologyPolicy::new(canonical.clone(), alias.clone());
        let run = |policy: &PathTopologyPolicy, allow: bool| {
            std::process::Command::new("sh")
                .args(["-c", &build_worker_projects_topology_cmd(policy, allow)])
                .output()
                .unwrap()
        };

        let denied = run(&policy, false);
        assert_eq!(denied.status.code(), Some(48));
        assert!(!canonical.exists() && !canonical.is_symlink());

        let initialized = run(&policy, true);
        assert!(
            initialized.status.success(),
            "{}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        assert_eq!(initialized.stdout, b"RCH_TOPOLOGY_OK\n");
        assert_eq!(std::fs::read_link(&canonical).unwrap(), physical);
        assert_eq!(std::fs::read_link(&alias).unwrap(), physical);
        let healthy = run(&policy, false);
        assert!(healthy.status.success());
        assert_eq!(std::fs::read(canonical.join("input")).unwrap(), b"mirror\n");

        // A real directory at the alias may hold other work: it is never a
        // link target, and its contents stay untouched.
        let real_alias = directory.join("real-alias");
        std::fs::create_dir(&real_alias).unwrap();
        std::fs::write(real_alias.join("keep"), b"unfinished\n").unwrap();
        let elsewhere = directory.join("elsewhere/projects");
        let policy = PathTopologyPolicy::new(elsewhere.clone(), real_alias.clone());
        let refused = run(&policy, true);
        assert_eq!(refused.status.code(), Some(42));
        assert!(!elsewhere.is_symlink());
        assert_eq!(
            std::fs::read(real_alias.join("keep")).unwrap(),
            b"unfinished\n"
        );

        // When the link cannot be made, refuse without minting a second tree:
        // a real directory here would turn this into a permanent conflict.
        let blocked = directory.join("blocked");
        std::fs::write(&blocked, b"a file, not a directory").unwrap();
        let policy = PathTopologyPolicy::new(blocked.join("projects"), alias.clone());
        let refused = run(&policy, true);
        assert_eq!(refused.status.code(), Some(43));
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT")
        );
        assert_eq!(std::fs::read(&blocked).unwrap(), b"a file, not a directory");
    }

    #[cfg(unix)]
    #[test]
    fn topology_preflight_never_retargets_an_existing_source_alias() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap().keep();
        let canonical = directory.join("new canonical");
        let previous = directory.join("existing sources");
        let alias = directory.join("alias");
        std::fs::create_dir(&canonical).unwrap();
        std::fs::create_dir(&previous).unwrap();
        std::fs::write(previous.join("input"), b"old reader's source\n").unwrap();
        std::os::unix::fs::symlink(&previous, &alias).unwrap();
        let policy = PathTopologyPolicy::new(canonical, alias.clone());

        for allow_initialization in [false, true] {
            let output = std::process::Command::new("sh")
                .args([
                    "-c",
                    &build_worker_projects_topology_cmd(&policy, allow_initialization),
                ])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(43));
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT")
            );
            assert_eq!(std::fs::read_link(&alias).unwrap(), previous);
            assert_eq!(
                std::fs::read(alias.join("input")).unwrap(),
                b"old reader's source\n"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn live_checkout_guard_ownership_prunes_only_excluded_roots() {
        let directory = tempfile::tempdir().unwrap();
        let ordinary = directory.path().join("mirror ' [1]");
        let tracked = directory.path().join("sibling");
        let roots = [ordinary.clone(), tracked.clone()];
        for root in &roots {
            std::fs::create_dir(root).unwrap();
        }
        let command =
            build_worker_ownership_repair_cmd(&roots, "deploy", &[ordinary.clone()].into());
        // Simulate one root-owned entry per tree and successful repairs.
        // Record both sweeps and the mutation argv without invoking chown.
        let script = format!(
            r#"sudo() {{
                printf '%s\n' "$*" >> "$LOG"
                case "$*" in
                    *-print) if [ ! -e "$REPAIRED" ]; then echo entry; fi ;;
                    *-exec*) : >> "$REPAIRED" ;;
                    *) return 1 ;;
                esac
            }}
            {command}"#
        );
        let log = directory.path().join("calls");
        let output = crate::transfer::run_receiver_fixture(
            &script,
            &[
                ("LOG", log.as_os_str()),
                ("REPAIRED", directory.path().join("repaired").as_os_str()),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"RCH_OWNERSHIP_REPAIRED:count=2\n");
        let calls = std::fs::read_to_string(log).unwrap();
        assert_eq!(calls.lines().count(), 6);
        for (index, line) in calls.lines().enumerate() {
            let root = &roots[index % 2];
            assert!(line.starts_with(&format!("-n find {} -xdev ", root.display())));
            assert_eq!(
                line.contains("-type d -name target -prune -o"),
                root == &ordinary
            );
            assert_eq!(line.contains("-exec chown"), (2..4).contains(&index));
        }
    }

    #[test]
    fn test_build_worker_ownership_repair_cmd_scopes_and_never_deletes() {
        let _guard = test_guard!();
        let command = build_worker_ownership_repair_cmd(
            &[
                PathBuf::from("/data/projects"),
                PathBuf::from("/data/projects/franken_node"),
            ],
            "deploy-user",
            &Default::default(),
        );

        assert!(
            command.contains("'--user root'") || command.contains("-user root"),
            "sweep must target root-owned entries only: {command}"
        );
        assert!(
            command.contains("for r in /data/projects /data/projects/franken_node"),
            "every dispatch closure root binds into the sweep loop: {command}"
        );
        let spaced = build_worker_ownership_repair_cmd(
            &[PathBuf::from("/data/projects with space")],
            "deploy u",
            &Default::default(),
        );
        assert!(
            spaced.contains("for r in '/data/projects with space'")
                && spaced.contains("u='deploy u'"),
            "paths or users with shell metacharacters must be single-quote escaped: {spaced}"
        );
        assert!(
            command.contains("-xdev"),
            "sweep must not cross filesystem boundaries: {command}"
        );
        assert!(
            command.contains("-exec chown -h"),
            "repair must chown links themselves without following them: {command}"
        );
        assert!(
            !command.contains(" rm ") && !command.contains("rm -"),
            "repair must never delete anything (bd-8iwkm constraint): {command}"
        );
        assert!(
            command.contains("RCH_OWNERSHIP_OK")
                && command.contains("RCH_OWNERSHIP_REPAIRED:count=")
                && command.contains("exit 46")
                && command.contains("exit 47"),
            "all outcome markers and the 46/47 exit codes must be present: {command}"
        );
    }

    #[test]
    fn test_build_worker_projects_topology_cmd_rechecks_alias_after_create_race() {
        let _guard = test_guard!();
        let policy = PathTopologyPolicy::new(
            PathBuf::from("/custom/projects"),
            PathBuf::from("/custom/dp"),
        );
        let canonical =
            shell_escape::escape(std::borrow::Cow::from("/custom/projects")).to_string();
        let alias = shell_escape::escape(std::borrow::Cow::from("/custom/dp")).to_string();

        let command = build_worker_projects_topology_cmd(&policy, true);

        assert!(
            command.contains(&format!(
                "create_stderr=$(ln -s -- {canonical} {alias} 2>&1) && return 0"
            )),
            "create path must handle normal symlink creation inside the alias helper: {command}"
        );
        assert!(
            command.contains(&format!(
                "if [ -L {alias} ]; then ensure_alias_symlink; return $?; fi"
            )),
            "failed create must re-check alias state so a concurrent correct symlink is harmless: {command}"
        );
        assert!(
            command.contains("RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK"),
            "regular-file alias conflicts must still fail with a structured reason: {command}"
        );
        assert!(
            command.contains("RCH_TOPOLOGY_ERR_ALIAS_CREATE_FAILED"),
            "missing-alias create failures must report a structured reason: {command}"
        );
        assert!(
            command.contains(&format!(
                "printf 'RCH_TOPOLOGY_ERR_ALIAS_CREATE_FAILED:path=%s:target=%s:%s\\n' {alias} {canonical} \"$create_stderr\""
            )),
            "missing-alias create failures must report the exact alias and canonical paths: {command}"
        );
        assert!(
            command.contains(&format!(
                "printf 'RCH_TOPOLOGY_ERR_ALIAS_TARGET_CONFLICT:path=%s:target=%s:expected=%s\\n' {alias} \"$target\" {canonical}"
            )),
            "alias conflicts must report the current target without rewriting it: {command}"
        );
        assert!(
            command.contains(&format!(
                "printf 'RCH_TOPOLOGY_ERR_CANONICAL_CREATE_FAILED:path=%s:%s\\n' {canonical} \"$mkdir_stderr\""
            )),
            "canonical mkdir failures must report the exact canonical path: {command}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_build_worker_projects_topology_cmd_treats_file_exists_race_as_success() {
        let _guard = test_guard!();

        let (temp_dir, policy) = topology_tempdir();
        let fake_bin = temp_dir.path().join("fake-bin");
        std::fs::create_dir_all(&fake_bin).expect("create fake bin dir");
        rch_common::testing::write_program(
            &fake_bin.join("ln"),
            "#!/bin/sh\n\
if [ \"$1\" = \"-s\" ] && [ \"$2\" = \"--\" ]; then\n\
  /bin/ln -s \"$3\" \"$4\" 2>/dev/null || true\n\
  echo \"ln: failed to create symbolic link '$4': File exists\" >&2\n\
  exit 1\n\
fi\n\
exec /bin/ln \"$@\"\n",
            0o755,
        );

        let command = build_worker_projects_topology_cmd(&policy, true);
        let path = format!(
            "{}:{}",
            fake_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env("PATH", path)
            .output()
            .expect("run topology command");

        assert!(
            output.status.success(),
            "file-exists create race should be harmless; status={:?} stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("RCH_TOPOLOGY_OK"),
            "successful preflight should emit OK"
        );
        assert_eq!(
            std::fs::read_link(policy.alias_root()).expect("alias symlink target"),
            policy.canonical_root().to_path_buf()
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_build_worker_projects_topology_cmd_reports_alias_create_collision_path() {
        let _guard = test_guard!();

        let temp_dir = tempfile::tempdir().expect("temp dir");
        let sentinel = temp_dir.path().join("diagnostic-substitution-ran");
        let policy = PathTopologyPolicy::new(
            temp_dir.path().join("projects"),
            temp_dir
                .path()
                .join(format!("dp_$(touch {})", sentinel.display())),
        );
        let fake_bin = temp_dir.path().join("fake-bin");
        std::fs::create_dir_all(&fake_bin).expect("create fake bin dir");
        rch_common::testing::write_program(
            &fake_bin.join("ln"),
            "#!/bin/sh\n\
if [ \"$1\" = \"-s\" ] && [ \"$2\" = \"--\" ]; then\n\
  echo \"ln: Already exists\" >&2\n\
  exit 1\n\
fi\n\
exec /bin/ln \"$@\"\n",
            0o755,
        );

        let command = build_worker_projects_topology_cmd(&policy, true);
        let path = format!(
            "{}:{}",
            fake_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env("PATH", path)
            .output()
            .expect("run topology command");
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            !output.status.success(),
            "unresolved alias create collision should fail"
        );
        assert!(
            stderr.contains("RCH_TOPOLOGY_ERR_ALIAS_CREATE_FAILED"),
            "stderr should keep a structured failure code: {stderr}"
        );
        assert!(
            stderr.contains(&format!("path={}", policy.alias_root().display())),
            "stderr should include the exact colliding alias path: {stderr}"
        );
        assert!(
            stderr.contains("$(touch "),
            "stderr should include the literal configured path: {stderr}"
        );
        assert!(
            stderr.contains(&format!("target={}", policy.canonical_root().display())),
            "stderr should include the intended canonical target: {stderr}"
        );
        assert!(
            stderr.contains("ln: Already exists"),
            "stderr should preserve the underlying ln diagnostic: {stderr}"
        );
        assert!(
            !sentinel.exists(),
            "diagnostic formatting must not re-expand command substitutions from configured paths"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_build_worker_projects_topology_cmd_accepts_resolved_alias_target() {
        let _guard = test_guard!();
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().expect("temp dir");
        let real_root = temp_dir.path().join("data/projects");
        let configured_root = temp_dir.path().join("Users/jemanuel/projects");
        let alias_root = temp_dir.path().join("dp");
        std::fs::create_dir_all(&real_root).expect("create real root");
        std::fs::create_dir_all(configured_root.parent().expect("configured parent"))
            .expect("create configured parent");
        symlink(&real_root, &configured_root).expect("create configured canonical symlink");
        symlink(&real_root, &alias_root).expect("create alias symlink");

        let policy = PathTopologyPolicy::new(configured_root.clone(), alias_root.clone());
        let output = std::process::Command::new("sh")
            .arg("-lc")
            .arg(build_worker_projects_topology_cmd(&policy, true))
            .output()
            .expect("run topology command");

        assert!(
            output.status.success(),
            "resolved alias target should be accepted; status={:?} stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("RCH_TOPOLOGY_OK"),
            "successful preflight should emit OK"
        );
        assert_eq!(
            std::fs::read_link(&alias_root).expect("alias symlink target"),
            real_root,
            "alias should not be rewritten when it resolves to the configured canonical root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_build_worker_projects_topology_cmd_accepts_identity_policy() {
        let _guard = test_guard!();

        // rch#32: an identity policy (alias root == canonical root, a plain
        // directory) is accepted host-side, so the worker preflight must accept it
        // too — a non-symlink alias whose realpath equals canonical is satisfied,
        // not refused with RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK on every worker.
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let root = temp_dir.path().join("scratch");
        std::fs::create_dir_all(&root).expect("create root");

        let policy = PathTopologyPolicy::new(root.clone(), root.clone());
        let output = std::process::Command::new("sh")
            .arg("-lc")
            .arg(build_worker_projects_topology_cmd(&policy, true))
            .output()
            .expect("run topology command");

        assert!(
            output.status.success(),
            "identity policy (alias == canonical directory) must be accepted; status={:?} stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("RCH_TOPOLOGY_OK"),
            "identity policy preflight should emit OK, not a per-worker refusal"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_build_worker_projects_topology_cmd_still_refuses_unrelated_dir_alias() {
        let _guard = test_guard!();

        // The realpath-equality relaxation must NOT admit a non-symlink alias that
        // resolves somewhere OTHER than canonical — that stays a structured exit-42.
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let canonical = temp_dir.path().join("canonical");
        let alias = temp_dir.path().join("alias");
        std::fs::create_dir_all(&canonical).expect("create canonical");
        std::fs::create_dir_all(&alias).expect("create unrelated alias dir");

        let policy = PathTopologyPolicy::new(canonical, alias);
        let output = std::process::Command::new("sh")
            .arg("-lc")
            .arg(build_worker_projects_topology_cmd(&policy, true))
            .output()
            .expect("run topology command");

        assert!(
            !output.status.success(),
            "an unrelated non-symlink alias directory must still be refused"
        );
        assert_eq!(output.status.code(), Some(42));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("RCH_TOPOLOGY_ERR_ALIAS_NOT_SYMLINK"),
            "refusal must keep its structured error code"
        );
    }

    #[test]
    fn test_parse_ownership_detect_output_classifies_all_contract_paths() {
        let _guard = test_guard!();

        assert_eq!(
            parse_ownership_detect_output(true, "RCH_OWNERSHIP_OK\n", ""),
            MirrorOwnershipProbe::Healthy
        );
        assert_eq!(
            parse_ownership_detect_output(true, "RCH_OWNERSHIP_DRIFT:count=7\n", ""),
            MirrorOwnershipProbe::Drift { count: 7 }
        );
        assert_eq!(
            parse_ownership_detect_output(true, "", "RCH_OWNERSHIP_CHECK_UNAVAILABLE\n"),
            MirrorOwnershipProbe::CheckUnavailable
        );
        assert_eq!(
            parse_ownership_detect_output(
                true,
                "RCH_OWNERSHIP_UNREADABLE:dirs=2\nRCH_OWNERSHIP_CHECK_UNAVAILABLE\n",
                ""
            ),
            MirrorOwnershipProbe::CheckUnavailable
        );
        assert_eq!(
            parse_ownership_detect_output(
                true,
                "RCH_OWNERSHIP_PARTIAL:count=2:scanned=100000\n",
                ""
            ),
            MirrorOwnershipProbe::BoundedPartial {
                count: 2,
                scanned: 100_000,
            }
        );
        // Non-zero exit is unprobeable even when a sentinel also appears.
        assert!(matches!(
            parse_ownership_detect_output(false, "", "boom"),
            MirrorOwnershipProbe::Unprobeable(_)
        ));
        // Unrecognized stdout with exit 0 is honestly unprobeable too.
        assert!(matches!(
            parse_ownership_detect_output(true, "hello?", ""),
            MirrorOwnershipProbe::Unprobeable(_)
        ));
    }

    #[tokio::test]
    async fn test_probe_worker_mirror_ownership_skips_root_ssh_user() {
        let _guard = test_guard!();
        let worker = WorkerConfig {
            id: WorkerId::new("vmi-root"),
            host: "198.51.100.10".to_string(),
            user: "root".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            total_slots: 4,
            priority: 80,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            remote_base: None,
        };
        let probe = probe_worker_mirror_ownership(&worker, Path::new("/data/projects")).await;
        assert_eq!(
            probe,
            MirrorOwnershipProbe::Skipped {
                reason: "ssh_user_is_root",
            }
        );
    }

    #[test]
    fn test_build_worker_ownership_detect_cmd_is_read_only_and_escapes_root() {
        let _guard = test_guard!();

        let weird = PathBuf::from("/tmp/rch own';root");
        let cmd = build_worker_ownership_detect_cmd(&weird);

        assert!(
            !cmd.contains("chown"),
            "detect command must never mutate worker state: {cmd}"
        );
        assert!(
            !cmd.contains("rm "),
            "detect command must never delete: {cmd}"
        );
        assert!(
            cmd.contains("rch_wkr_locate") && cmd.contains("mirror-ownership"),
            "detect command must prefer native rch-wkr mirror-ownership via WKR_LOCATE_SHELL: {cmd}"
        );
        assert!(
            !cmd.contains("| wc -l"),
            "detect command must never pipe sudo/find into wc -l (masks exit code under POSIX sh): {cmd}"
        );
        assert!(
            cmd.contains("-name '.rch-*'") && cmd.contains("-prune"),
            "POSIX fallback must prune build/cache/VCS noise trees: {cmd}"
        );
        assert!(
            cmd.contains("'\\''"),
            "shell metacharacters in the configured root must be escaped: {cmd}"
        );

        // Planted-negative test proving the old `sudo -n find ... | wc -l`
        // false-healthy bug is fixed: when rch-wkr is absent and `sudo -n`
        // exits 1, the probe MUST report CheckUnavailable (never Healthy).
        #[cfg(unix)]
        {
            let scratch = tempfile::tempdir().expect("temp dir");
            let fake_bin = scratch.path().join("bin");
            let mirror = scratch.path().join("mirror");
            std::fs::create_dir_all(&fake_bin).unwrap();
            std::fs::create_dir_all(&mirror).unwrap();
            std::fs::write(mirror.join("marker"), b"x").unwrap();

            let fake_sudo = fake_bin.join("sudo");
            rch_common::testing::write_program(&fake_sudo, "#!/bin/sh\nexit 1\n", 0o755);

            let missing_wkr = scratch.path().join("no-such-rch-wkr");
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(build_worker_ownership_detect_cmd(&mirror))
                .env("RCH_WKR_BIN", &missing_wkr)
                .env("PATH", format!("{}:/usr/bin:/bin", fake_bin.display()))
                .output()
                .expect("run detect command locally");
            assert_eq!(output.status.code(), Some(0));
            let parsed = parse_ownership_detect_output(
                output.status.success(),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            );
            assert_eq!(
                parsed,
                MirrorOwnershipProbe::CheckUnavailable,
                "failed sudo -n must yield CheckUnavailable, never Healthy (stdout={:?}, stderr={:?})",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(unix)]
    async fn source_lock_pending_release_fixture() -> (
        RemoteSourceAuthorityLock,
        Vec<tokio::io::DuplexStream>,
        Vec<tokio::sync::oneshot::Receiver<()>>,
    ) {
        struct ReaderDropped(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for ReaderDropped {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // Establish the exact regression boundary: SSH already exited, but
        // both reader pipes remain open as if inherited by descendants.
        assert!(child.wait().await.unwrap().success());
        let mut writers = Vec::new();
        let mut notices = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (reader, writer) = tokio::io::duplex(16);
            let (sender, notice) = tokio::sync::oneshot::channel();
            let dropped = ReaderDropped(Some(sender));
            tasks.push(tokio::spawn(async move {
                let _dropped = dropped;
                crate::transfer::read_bounded_output_stream(reader, MAX_SOURCE_LOCK_OUTPUT_BYTES)
                    .await
            }));
            writers.push(writer);
            notices.push(notice);
        }
        let stderr_drain = tasks.pop();
        let stdout_drain = tasks.pop();
        (
            RemoteSourceAuthorityLock {
                worker_id: WorkerId::new("pending-lock-release"),
                child: Some(child),
                stdin: None,
                stdout_drain,
                stderr_drain,
                heartbeat: None,
                release_request: None,
                pair_root: None,
                namespace: SourceAuthorityNamespace::Current,
            },
            writers,
            notices,
        )
    }

    #[cfg(unix)]
    async fn source_lock_assert_readers_dropped(notices: Vec<tokio::sync::oneshot::Receiver<()>>) {
        for notice in notices {
            timeout(Duration::from_secs(1), notice)
                .await
                .expect("release detached an output reader")
                .expect("reader drop notification lost");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_path_source_release_rejects_completed_drains_after_deadline() {
        let (guard, writers, notices) = source_lock_pending_release_fixture().await;
        tokio::time::pause();
        let budget = Duration::from_secs(15);
        let mut release = Box::pin(guard.release_with_timeout(budget));
        assert!(futures::poll!(release.as_mut()).is_pending());

        // Make both collectors ready without polling their waiting owner.
        // Tokio then polls a ready collect future before its expired timer.
        drop(writers);
        source_lock_assert_readers_dropped(notices).await;
        tokio::time::advance(budget).await;
        let error = release.await.unwrap_err();
        assert!(error.to_string().contains("timed out releasing"));
        assert!(error.is::<SourceReleaseInterrupted>());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_path_source_release_caps_supplied_budget_and_drops_readers() {
        let (guard, _writers, notices) = source_lock_pending_release_fixture().await;
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let error = guard.release_with_timeout(Duration::MAX).await.unwrap_err();
        assert!(error.to_string().contains("timed out releasing"));
        let cap = rch_common::timing::MAX_CONTROL_TIMEOUT;
        assert!(started.elapsed() >= cap);
        assert!(started.elapsed() < cap + Duration::from_secs(1));
        // Writers remain alive: only aborting the owned readers can notify us.
        source_lock_assert_readers_dropped(notices).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_path_source_release_waits_out_a_release_queued_on_the_worker() {
        // bd-j77zi: on a loaded worker the release transaction queues behind
        // the registry metadata mutex, which GC holds through a removal. A
        // release acknowledged after 100 s (past the old 15 s budget, and the
        // 60 s a field recovery needed) is still confirmed, not abandoned
        // into "completion unconfirmed".
        let (guard, writers, notices) = source_lock_pending_release_fixture().await;
        tokio::time::pause();
        let queued = Duration::from_secs(100);
        let close = tokio::spawn(async move {
            tokio::time::sleep(queued).await;
            drop(writers);
        });
        let started = tokio::time::Instant::now();
        guard
            .release()
            .await
            .expect("a release the worker finishes within its window is confirmed");
        assert!(started.elapsed() >= queued);
        assert!(started.elapsed() < queued + Duration::from_secs(1));
        close.await.unwrap();
        source_lock_assert_readers_dropped(notices).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_path_source_release_scales_waiting_and_preserves_receipts() {
        const SCALE_ENV: &str = "RCH_TEST_SOURCE_RELEASE_SCALE";
        const FINISHED: &str = "RCH_TEST_SOURCE_RELEASE_SCALE_OK";
        if let Ok(value) = std::env::var(SCALE_ENV) {
            let scale: rch_common::timing::TimingScale = value.parse().unwrap();
            rch_common::timing::install(scale);
            let base = rch_common::timing::SOURCE_RELEASE_CLIENT_BUDGET;
            let budget = scale.duration(base);
            // Acknowledge just past the unscaled budget: only a scaled wait
            // may still confirm it.
            let late = base + Duration::from_secs(5);

            let (guard, writers, notices) = source_lock_pending_release_fixture().await;
            tokio::time::pause();
            let close = tokio::spawn(async move {
                tokio::time::sleep(late).await;
                drop(writers);
            });
            let started = tokio::time::Instant::now();
            let result = guard.release().await;
            let expected_success = value != "1";
            assert_eq!(
                result.is_ok(),
                expected_success,
                "scale={value}: {result:?}"
            );
            let expected_elapsed = if expected_success { late } else { budget };
            assert!(started.elapsed() >= expected_elapsed);
            assert!(started.elapsed() < expected_elapsed + Duration::from_secs(1));
            close.abort();
            let _ = close.await;
            source_lock_assert_readers_dropped(notices).await;
            tokio::time::resume();

            // Extra time cannot substitute for the complete identity-bound
            // acknowledgment, even when the holder exits successfully.
            let child = Command::new("sh")
                .args([
                    "-c",
                    "printf 'READY\n'; IFS= read -r request; printf '%s' \"$request\"",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut guard = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("scaled-release-ack"),
                "READY",
                None,
                Duration::from_secs(2),
                false,
            )
            .await
            .unwrap();
            guard.release_request = Some("RELEASE".to_owned());
            let error = timeout(Duration::from_secs(5), guard.release())
                .await
                .expect("incomplete acknowledgment waited for the scaled deadline")
                .unwrap_err();
            assert!(error.to_string().contains("acknowledgment missing"));

            let (guard, _writers, notices) = source_lock_pending_release_fixture().await;
            tokio::time::pause();
            let started = tokio::time::Instant::now();
            let error = guard.release().await.unwrap_err();
            assert!(error.to_string().contains("timed out releasing"));
            assert!(started.elapsed() >= budget);
            assert!(started.elapsed() < budget + Duration::from_secs(1));
            source_lock_assert_readers_dropped(notices).await;
            tokio::time::resume();
            println!("{FINISHED}");
            return;
        }

        // The installed policy is process-wide. Isolate each policy case from
        // other tests instead of changing their concurrent remote budgets.
        let _guard = test_guard!();
        let test_name = concat!(
            module_path!(),
            "::slow_path_source_release_scales_waiting_and_preserves_receipts"
        );
        let test_name = test_name.split_once("::").unwrap().1;
        for scale in ["1", "2.5", "10"] {
            let output = timeout(
                Duration::from_secs(30),
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", test_name, "--nocapture"])
                    .env(SCALE_ENV, scale)
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("isolated source release regression timed out")
            .expect("start isolated source release regression");
            assert!(
                output.status.success(),
                "scale={scale}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains(FINISHED));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_release_deadline_includes_eof_after_child_exit() {
        let (guard, _writers, notices) = source_lock_pending_release_fixture().await;
        let error = timeout(
            Duration::from_secs(1),
            guard.release_with_timeout(Duration::from_millis(40)),
        )
        .await
        .expect("release ignored its deadline after child exit")
        .unwrap_err();
        assert!(
            error.to_string().contains("timed out releasing"),
            "{error:#}"
        );
        source_lock_assert_readers_dropped(notices).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_release_surfaces_stderr_error_without_waiting_for_stdout() {
        let (mut guard, _writers, notices) = source_lock_pending_release_fixture().await;
        guard.stderr_drain.take().unwrap().abort();
        guard.stderr_drain = Some(tokio::spawn(async {
            Err(std::io::Error::other("injected lock stderr failure"))
        }));
        let error = timeout(
            Duration::from_secs(1),
            guard.release_with_timeout(Duration::from_secs(60)),
        )
        .await
        .expect("stderr failure was hidden behind a pending stdout reader")
        .unwrap_err();
        assert!(error.to_string().contains("injected lock stderr failure"));
        source_lock_assert_readers_dropped(notices).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_caller_cancellation_aborts_both_release_readers() {
        let (guard, _writers, notices) = source_lock_pending_release_fixture().await;
        let mut release = Box::pin(guard.release_with_timeout(Duration::from_secs(60)));
        assert!(
            timeout(Duration::from_millis(40), &mut release)
                .await
                .is_err()
        );
        drop(release);
        source_lock_assert_readers_dropped(notices).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_release_requires_complete_ack_and_successful_exit() {
        for (reply, expected) in [
            ("printf '%s\\n' \"$request\"", true),
            ("printf '%s' \"$request\"", false),
            ("printf 'WRONG\\n'", false),
            ("printf '%s\\n' \"$request\" \"$request\"", false),
            ("printf '%s\\n' \"$request\"; exit 37", false),
            ("echo WRONG; exit 255", false),
            (
                "echo RCH_SOURCE_LOCK_HEARTBEAT_EXPIRED: >&2; exit 73",
                false,
            ),
            ("echo RCH_SOURCE_LOCK_RELEASE_TIMEOUT: >&2; exit 1", false),
        ] {
            let script = format!("printf 'READY\\n'; IFS= read -r request; {reply}");
            let child = Command::new("/bin/sh")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut guard = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("lock-ack-fixture"),
                "READY",
                None,
                Duration::from_secs(2),
                false,
            )
            .await
            .unwrap();
            guard.release_request = Some("RELEASE".to_owned());
            let result = guard.release_with_timeout(Duration::from_secs(2)).await;
            assert_eq!(result.is_ok(), expected, "{reply}: {result:?}");
            if let Err(error) = result {
                assert!(
                    !error.is::<SourceReleaseInterrupted>(),
                    "{reply}: {error:#}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_readiness_refuses_truncated_padded_and_oversized_frames() {
        for script in [
            "printf READY".to_owned(),
            "printf 'READY \\n'; exec cat".to_owned(),
            format!(
                "printf %s {}; exec cat",
                "x".repeat(MAX_SOURCE_LOCK_READY_BYTES + 1)
            ),
        ] {
            let child = Command::new("/bin/sh")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let result = timeout(
                Duration::from_secs(2),
                finish_source_authority_lock_acquisition(
                    child,
                    WorkerId::new("invalid-lock-ready"),
                    "READY",
                    None,
                    Duration::from_secs(60),
                    false,
                ),
            )
            .await
            .expect("invalid readiness waited for EOF or the acquisition timeout");
            assert!(
                result.is_err(),
                "invalid readiness authorized a source writer"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_stdout_overflow_cannot_certify_release() {
        let script = format!(
            "printf 'READY\\n'; IFS= read -r request; head -c {} /dev/zero; exit 0",
            MAX_SOURCE_LOCK_OUTPUT_BYTES + 1
        );
        let child = Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut guard = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("oversized-lock-output"),
            "READY",
            None,
            Duration::from_secs(2),
            false,
        )
        .await
        .unwrap();
        guard.release_request = Some("RELEASE".to_owned());
        let error = guard
            .release_with_timeout(Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeded"), "{error:#}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_lock_lifecycle_heartbeat_writer_serializes_release_and_eof() {
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

        let mut child = Command::new("sh")
            .args([
                "-c",
                "while IFS= read -r frame; do printf '%s\\n' \"$frame\"; done",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut writer =
            SourceLockHeartbeat::start(child.stdin.take().unwrap(), Duration::from_millis(10));
        let mut output = tokio::io::BufReader::new(child.stdout.take().unwrap());
        for _ in 0..3 {
            let mut frame = String::new();
            timeout(Duration::from_secs(2), output.read_line(&mut frame))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.as_bytes(), SOURCE_LOCK_HEARTBEAT_FRAME);
        }
        writer
            .release(Some("RCH_SOURCE_AUTHORITY_RELEASE:abc".to_owned()))
            .await
            .unwrap();
        let mut remaining = String::new();
        timeout(
            Duration::from_secs(2),
            output.read_to_string(&mut remaining),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(child.wait().await.unwrap().success());
        let mut frames: Vec<_> = remaining.lines().collect();
        assert_eq!(frames.pop(), Some("RCH_SOURCE_AUTHORITY_RELEASE:abc"));
        assert!(
            frames
                .iter()
                .all(|frame| *frame == "RCH_SOURCE_LOCK_HEARTBEAT")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_lifecycle_supervised_claim_release_and_caller_loss() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        for (release, padding_bytes) in [
            (true, 0),
            (false, 0),
            (true, 128 * 1024),
            (false, 128 * 1024),
        ] {
            // Owner-only like production: the reserve refuses a
            // group-writable registry parent (0775 under umask 002, bd-t19ig).
            // Removed afterwards: the reserve alone is 64 MiB (bd-q7vsu).
            let fixture = private_tempdir();
            let directory = fixture.path().to_owned();
            let registry = directory.join("registry");
            let root = directory.join("source");
            std::fs::create_dir(&root).unwrap();
            let roots = vec![root.to_string_lossy().into_owned()];
            let identity = uuid::Uuid::new_v4().simple().to_string();
            let lock = directory.join("root.lock").to_string_lossy().into_owned();
            let script = build_durable_source_authority_lock_cmd(
                directory.to_str().unwrap(),
                registry.to_str().unwrap(),
                &exclusive_source_locks(std::slice::from_ref(&lock)),
                &roots,
                &identity,
                "acquire",
                "SUPERVISED_READY",
            )
            .unwrap();
            let script = format!("{}{script}", "#\n".repeat(padding_bytes / 2));
            let script = source_authority_live_session_command(&script, Duration::from_secs(90));
            let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
            let mut guard = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("supervised-source-session"),
                "SUPERVISED_READY",
                bootstrap.as_deref(),
                Duration::from_secs(10),
                true,
            )
            .await
            .unwrap();
            guard.release_request = Some(format!("RCH_SOURCE_AUTHORITY_RELEASE:{identity}"));
            guard.ensure_held().unwrap();
            let sender = guard.heartbeat.as_ref().unwrap().task.abort_handle();
            let (body, digest) = source_claim_roots(&roots).unwrap();
            let active = registry.join(format!("{identity}.{digest}.claim"));
            assert_eq!(std::fs::read(&active).unwrap(), body.as_bytes());
            assert!(source_lock_scaling_is_held(&lock).await);
            if release {
                guard.release().await.unwrap();
                assert!(!active.exists());
                assert_eq!(
                    std::fs::read(registry.join(format!("released/{identity}.{digest}.claim")))
                        .unwrap(),
                    body.as_bytes(),
                );
            } else {
                // A build/rsync runs in a separate session and owns the
                // activity mutex. Expiring its control holder may release
                // hierarchy descriptors, but must neither kill this live
                // activity nor admit another token to the same source.
                let prefix =
                    source_authority_activity_prefix_at(registry.to_str().unwrap(), &identity)
                        .unwrap();
                let command = format!(
                    "exec {prefix} sh -c {}",
                    shell_escape::escape(
                        "printf 'ACTIVITY_READY\\n'; IFS= read -r done; [ \"$done\" = done ]"
                            .into(),
                    ),
                );
                let mut activity = Command::new("sh")
                    .args(["-c", &command])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let mut output = tokio::io::BufReader::new(activity.stdout.take().unwrap());
                let mut ready = String::new();
                timeout(Duration::from_secs(5), output.read_line(&mut ready))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(ready, "ACTIVITY_READY\n");
                drop(guard);
                assert_eq!(std::fs::read(&active).unwrap(), body.as_bytes());
                let fresh = uuid::Uuid::new_v4().simple().to_string();
                let refused = test_source_intent(&registry, &roots, &fresh, "acquire").await;
                assert_eq!(refused.status.code(), Some(73));
                assert!(activity.try_wait().unwrap().is_none());
                activity
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"done\n")
                    .await
                    .unwrap();
                assert!(activity.wait().await.unwrap().success());
            }
            timeout(Duration::from_secs(5), async {
                while !sender.is_finished() || source_lock_scaling_is_held(&lock).await {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("caller loss detached a heartbeat sender or retained its kernel lock");
        }
    }

    #[test]
    fn source_lock_scaling_rejects_ambiguous_path_records() {
        assert!(build_remote_source_authority_lock_cmd("/tmp", &[], "READY").is_err());
        for path in ["relative", "/tmp/a\n/tmp/b", "/tmp/a\r", "/tmp/a\0b"] {
            let paths = vec!["/tmp/valid".to_owned(), path.to_owned()];
            assert!(
                build_remote_source_authority_lock_cmd(
                    "/tmp",
                    &exclusive_source_locks(&paths),
                    "READY"
                )
                .is_err()
            );
        }
        let duplicate = vec!["/tmp/same".to_owned(); 2];
        assert!(
            build_remote_source_authority_lock_cmd(
                "/tmp",
                &exclusive_source_locks(&duplicate),
                "READY"
            )
            .is_err()
        );
        for marker in ["", "READY\nFORGED", "READY\r", "READY\0"] {
            assert!(
                build_remote_source_authority_lock_cmd(
                    "/tmp",
                    &exclusive_source_locks(&["/tmp/one".into()]),
                    marker
                )
                .is_err()
            );
        }
    }

    #[cfg(target_os = "linux")]
    async fn source_lock_scaling_is_held(path: &str) -> bool {
        let output = timeout(
            Duration::from_secs(5),
            Command::new("flock")
                .args(["-n", "-x", "--", path, "sh", "-c", "exit 0"])
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("independent nonblocking lock probe hung")
        .unwrap();
        assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
        output.status.code() == Some(1)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_scaling_streams_548_roots_and_preserves_exclusion() {
        let dir = tempfile::tempdir().unwrap().keep();
        let lock_dir = dir.join("d".repeat(100));
        std::fs::create_dir_all(&lock_dir).unwrap();
        let mut locks = (0..548)
            .map(|index| {
                lock_dir
                    .join(format!("{index:04}-{}.lock", "k".repeat(180)))
                    .display()
                    .to_string()
            })
            .collect::<Vec<_>>();
        locks[547] = lock_dir
            .join(format!("quote' $cash `literal`; {}", "z".repeat(170)))
            .display()
            .to_string();
        let marker = "READY ' \" $() ; `literal`";
        let script = build_remote_source_authority_lock_cmd(
            lock_dir.to_str().unwrap(),
            &exclusive_source_locks(&locks),
            marker,
        )
        .unwrap();
        assert!(script.len() > 128 * 1024);
        for platform in [WorkerPlatform::Posix, WorkerPlatform::Windows] {
            let (child, bootstrap) = local_source_lock_transport(platform, &script);
            let pid = child.id().unwrap();
            let mut first = finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("large-closure"),
                marker,
                bootstrap.as_deref(),
                Duration::from_secs(20),
                false,
            )
            .await
            .unwrap();
            first.ensure_held().unwrap();
            // No nesting of live flock parents: the original process becomes
            // the final stdin holder. A shell may retain one heredoc helper.
            timeout(Duration::from_secs(3), async {
                loop {
                    if std::fs::read_link(format!("/proc/{pid}/exe"))
                        .ok()
                        .and_then(|path| path.file_name().map(|name| name == "cat"))
                        == Some(true)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("lock acquisition retained a flock process chain");
            for index in [0, 274, 547] {
                assert!(source_lock_scaling_is_held(&locks[index]).await);
            }
            assert!(
                !source_lock_scaling_is_held(dir.join("disjoint.lock").to_str().unwrap()).await
            );
            let overlap = build_remote_source_authority_lock_cmd(
                lock_dir.to_str().unwrap(),
                &exclusive_source_locks(std::slice::from_ref(&locks[547])),
                "SECOND",
            )
            .unwrap();
            let (child, bootstrap) = local_source_lock_transport(platform, &overlap);
            let mut second = Box::pin(finish_source_authority_lock_acquisition(
                child,
                WorkerId::new("overlapping-closure"),
                "SECOND",
                bootstrap.as_deref(),
                Duration::from_secs(20),
                false,
            ));
            assert!(
                timeout(Duration::from_millis(100), &mut second)
                    .await
                    .is_err()
            );
            first.release().await.unwrap();
            let second = second.await.unwrap();
            second.release().await.unwrap();
            for index in [0, 274, 547] {
                assert!(!source_lock_scaling_is_held(&locks[index]).await);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_scaling_descriptor_exhaustion_never_publishes_readiness() {
        let dir = tempfile::tempdir().unwrap().keep();
        let locks = (0..32)
            .map(|index| dir.join(format!("{index}.lock")).display().to_string())
            .collect::<Vec<_>>();
        let script = format!(
            "ulimit -n 16\n{}",
            build_remote_source_authority_lock_cmd(
                dir.to_str().unwrap(),
                &exclusive_source_locks(&locks),
                "READY"
            )
            .unwrap()
        );
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        let result = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("limited-descriptors"),
            "READY",
            bootstrap.as_deref(),
            Duration::from_secs(5),
            false,
        )
        .await;
        assert!(
            result.is_err(),
            "partial lock set must never authorize a source writer"
        );
        for path in &locks {
            assert!(!source_lock_scaling_is_held(path).await);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_lock_scaling_cancelled_acquisition_releases_its_prefix() {
        // Since d5a3bbb5 the native holder takes a closure nonblocking in root
        // order and drops the acquired prefix before every retry, so a blocked
        // closure holds its earlier root only for an instant per retry tick.
        // Prove that it leaves that prefix to independent owners, and that
        // cancelling the dispatcher future kills the holder, closes every lock
        // descriptor and can never grant the closure afterwards.
        let dir = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let a = dir.join("a.lock").display().to_string();
        let b = dir.join("b.lock").display().to_string();
        let first_script = build_remote_source_authority_lock_cmd(
            dir.to_str().unwrap(),
            &exclusive_source_locks(std::slice::from_ref(&b)),
            "FIRST",
        )
        .unwrap();
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &first_script);
        let first = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("blocking-owner"),
            "FIRST",
            bootstrap.as_deref(),
            Duration::from_secs(5),
            false,
        )
        .await
        .unwrap();
        let script = build_remote_source_authority_lock_cmd(
            dir.to_str().unwrap(),
            &exclusive_source_locks(&[a.clone(), b.clone()]),
            "SECOND",
        )
        .unwrap();
        let (child, bootstrap) = local_source_lock_transport(WorkerPlatform::Posix, &script);
        // Every exec in the transport and holder chain keeps this PID.
        let pid = child.id().unwrap();
        let opened = |path: &str| {
            std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|entries| {
                entries.filter_map(Result::ok).any(|entry| {
                    std::fs::read_link(entry.path()).is_ok_and(|target| target == Path::new(path))
                })
            })
        };
        let mut second = Box::pin(finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("partial-owner"),
            "SECOND",
            bootstrap.as_deref(),
            Duration::from_secs(20),
            false,
        ));
        // The holder opens every lock before its first attempt: an open `b`
        // means it is already contending for the complete closure.
        timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    timeout(Duration::from_millis(50), &mut second)
                        .await
                        .is_err()
                );
                if opened(&b) {
                    break;
                }
            }
        })
        .await
        .expect("waiter never contended for its busy root");
        assert!(
            timeout(Duration::from_millis(200), &mut second)
                .await
                .is_err()
        );
        let independent_script = build_remote_source_authority_lock_cmd(
            dir.to_str().unwrap(),
            &exclusive_source_locks(std::slice::from_ref(&a)),
            "INDEPENDENT",
        )
        .unwrap();
        let (child, bootstrap) =
            local_source_lock_transport(WorkerPlatform::Posix, &independent_script);
        let independent = finish_source_authority_lock_acquisition(
            child,
            WorkerId::new("independent-prefix-owner"),
            "INDEPENDENT",
            bootstrap.as_deref(),
            Duration::from_secs(5),
            false,
        )
        .await
        .expect("a blocked closure kept its earlier root reserved");
        assert!(
            timeout(Duration::from_millis(200), &mut second)
                .await
                .is_err()
        );
        independent.release().await.unwrap();
        drop(second);
        timeout(Duration::from_secs(5), async {
            while opened(&a) || opened(&b) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled acquisition kept its lock descriptors");
        assert!(
            !source_lock_scaling_is_held(&a).await,
            "aborted acquisition leaked its partial lock set"
        );
        assert!(source_lock_scaling_is_held(&b).await);
        first.release().await.unwrap();
        // A surviving waiter would take the freed closure within one tick.
        for _ in 0..30 {
            assert!(!source_lock_scaling_is_held(&a).await);
            assert!(!source_lock_scaling_is_held(&b).await);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
