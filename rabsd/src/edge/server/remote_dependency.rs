//! A long worker compile owns private output only. Installation has a second
//! acknowledged frontier, so caller loss during compilation cannot leave a
//! delayed writer targeting Cargo's directory.
use super::liveness::{Limit, OwnedWork, Permit};
use super::rustc_request::LiveEdge;
use super::{EdgeStream, backpressure, metadata_delivery, read_frame, write_frame};
use crate::coord::live_dependency::remote::{
    PendingRemote, PendingRemoteInstall, PendingSharedRemote, RemoteResult,
};
use crate::coord::live_dependency::{InstallResult, MAX_TRANSCRIPT_BYTES};
use crate::coord::secure_worker_delivery::OperationCancellation;
use asupersync::io::AsyncBufRead;
use rabs_cas::metadata_store::digest_key;
use serde_json::{Value, json};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

const REMOTE_WAIT: Duration = Duration::from_secs(50 * 60);
const INSTALLATION_WAIT: Duration = Duration::from_secs(60);

// Even a settled failure authorizes fallback only for this accepted action.
// Keep the identity on uncertain outcomes too, so diagnostic recovery and
// later settlement cannot be confused with another worker execution.
fn failure(key: &str, reason: impl ToString, finished: bool) -> String {
    json!({
        "kind":"rustc-decision", "decision":"remote-failed", "remote_protocol":1,
        "action_key":key,
        "reason":reason.to_string(), "execution_finished":finished,
        "writer_returned":true, "compiler_skip_authorized":false,
    })
    .to_string()
}

/// Cancel before OwnedWork's destructor joins the blocking owner. Region
/// cancellation cannot strand a listener or detach a remote compiler driver.
struct RemoteWork {
    work: OwnedWork<RemoteResult>,
    cancellation: OperationCancellation,
}

impl Drop for RemoteWork {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

#[allow(clippy::large_enum_variant)]
enum Waited<T> {
    Completed(T),
    CallerLost,
}

/// Observe without consuming any bytes. A cancelled frame read could discard a
/// partial ACK and leave the next protocol phase reading its suffix as a new
/// frame. Even one premature byte is invalid while the caller must be waiting.
async fn caller_activity(reader: &mut (impl AsyncBufRead + Unpin)) {
    poll_fn(|cx| Pin::new(&mut *reader).poll_fill_buf(cx).map(|_| ())).await;
}

async fn wait_result<T>(work: impl Future<Output = T>, stream: &mut EdgeStream) -> Waited<T> {
    let mut completed = pin!(work);
    // There is no valid caller message during private execution. EOF, a
    // premature ACK, malformed data or the bounded deadline detach this
    // caller. Its owner decides whether any other interest keeps work alive.
    let mut caller = pin!(asupersync::time::timeout(
        asupersync::time::wall_now(),
        REMOTE_WAIT,
        caller_activity(stream),
    ));
    poll_fn(|cx| {
        if caller.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Waited::CallerLost);
        }
        match completed.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(Waited::Completed(result)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn accept_execution(stream: &mut EdgeStream, reply: &str, key: &str) -> bool {
    write_frame(stream, reply).await
        && read_frame(stream).await.is_some_and(|frame| {
            serde_json::from_slice::<Value>(&frame).is_ok_and(|value| {
                value["kind"] == "rustc-remote-accept"
                    && value["remote_protocol"].as_u64() == Some(1)
                    && value["action_key"].as_str() == Some(key)
            })
        })
}

enum InstallationCapacity {
    Ready(Permit),
    TimedOut,
    CallerLost,
}

async fn wait_installation(installations: &Limit, stream: &mut EdgeStream) -> InstallationCapacity {
    let mut capacity = pin!(asupersync::time::timeout(
        asupersync::time::wall_now(),
        INSTALLATION_WAIT,
        installations.wait(),
    ));
    // The wrapper is still waiting for remote-ready. No early message grants
    // permission to install; disconnect or cancellation retires private output.
    let mut caller = pin!(caller_activity(stream));
    poll_fn(|cx| {
        if caller.as_mut().poll(cx).is_ready() {
            return Poll::Ready(InstallationCapacity::CallerLost);
        }
        match capacity.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => Poll::Ready(InstallationCapacity::Ready(permit)),
            Poll::Ready(Err(_)) => Poll::Ready(InstallationCapacity::TimedOut),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// None retires the connection. Every success or local-fallback response is
/// returned only after the corresponding synchronous writer has finished.
pub(super) async fn complete_on_connection(
    executions: &Limit,
    installations: &Limit,
    live: Arc<LiveEdge>,
    pending: Box<PendingRemote>,
    reply: String,
    may_wait: bool,
    stream: &mut EdgeStream,
) -> Option<String> {
    let Some(permit) = executions.acquire() else {
        drop(pending);
        return Some(backpressure::capacity_reply(may_wait, "remote-execution"));
    };
    let key = digest_key(pending.action_key());
    if !accept_execution(stream, &reply, &key).await {
        drop(pending);
        return None;
    }
    let cancellation = OperationCancellation::new();
    let worker_cancellation = cancellation.clone();
    let work = match permit.finish(move || (*pending).execute(worker_cancellation)) {
        Ok(work) => work,
        Err(error) => return Some(failure(&key, error, true)),
    };
    let mut owned = RemoteWork { work, cancellation };
    let result = match wait_result(owned.work.wait(), stream).await {
        Waited::Completed(Ok(result)) => result,
        Waited::Completed(Err(error)) => return Some(failure(&key, error, false)),
        Waited::CallerLost => {
            owned.cancellation.cancel();
            // No output installation is possible from this abandoned result.
            // Await cleanup cooperatively; Drop remains the final join guard.
            drop(owned.work.wait().await);
            return None;
        }
    };
    complete_result(installations, live, &key, result, stream).await
}

/// The shared service owns and joins the producer. An edge owns only this
/// subscription; disconnect or region cancellation never joins or cancels a
/// compiler still needed by another accepted build. Worker reservations and
/// the service supervisor bound producers, so followers consume no execution
/// lane or additional blocking thread.
pub(super) async fn complete_shared_on_connection(
    installations: &Limit,
    live: Arc<LiveEdge>,
    pending: Box<PendingSharedRemote>,
    reply: String,
    stream: &mut EdgeStream,
) -> Option<String> {
    let key = digest_key(pending.action_key());
    if !accept_execution(stream, &reply, &key).await {
        return None;
    }
    let mut subscription = match (*pending).accept() {
        Ok(subscription) => subscription,
        Err(error) => return Some(failure(&key, error, true)),
    };
    let result = match wait_result(subscription.wait(), stream).await {
        Waited::Completed(result) => result,
        Waited::CallerLost => return None,
    };
    complete_result(installations, live, &key, result, stream).await
}

/// Both single-owner and shared execution cross the same independent writer
/// frontier. A producer result is never permission to mutate a target until
/// this connection accepts its exact manifest and owns installation capacity.
async fn complete_result(
    installations: &Limit,
    live: Arc<LiveEdge>,
    key: &str,
    result: RemoteResult,
    stream: &mut EdgeStream,
) -> Option<String> {
    let pending = match result {
        RemoteResult::Ready(pending) => pending,
        RemoteResult::Failed {
            reason,
            execution_finished,
        } => {
            super::log_line(
                "rabsd-remote-dependency-failed",
                &[("key", key), ("reason", &reason)],
            );
            return Some(failure(key, reason, execution_finished));
        }
    };
    let installation = match wait_installation(installations, stream).await {
        InstallationCapacity::Ready(permit) => permit,
        InstallationCapacity::CallerLost => return None,
        InstallationCapacity::TimedOut => {
            return Some(failure(
                key,
                "remote result is complete but installation capacity did not become available",
                true,
            ));
        }
    };
    let capture = pending.capture().to_owned();
    let metadata = pending
        .supports_metadata()
        .then(|| metadata_delivery::Identity::produced(key.to_owned(), capture.clone()));
    let mut ready = json!({
        "kind":"rustc-decision", "decision":"remote-ready", "remote_protocol":1,
        "action_key":key, "capture":capture, "capture_protocol":1,
        "compiler_skip_authorized":false,
    });
    if metadata.is_some() {
        ready["metadata_protocol"] = json!(1);
        ready["manifest_key"] = json!(capture);
    }
    // The first ACK authorized private computation only. Check the exact
    // capture here so no early/foreign ACK grants a subscriber write.
    if !write_frame(stream, &ready.to_string()).await {
        return None;
    }
    let frame = read_frame(stream).await?;
    let negotiated = metadata.filter(|identity| identity.accepts(&frame));
    if negotiated.is_none() && !metadata_delivery::accepts_capture(&frame, &capture) {
        return None;
    }
    if let Some(identity) = negotiated {
        return metadata_delivery::install_remote(installation, live, pending, identity, stream)
            .await;
    }
    match installation.finish(move || install(live, pending)) {
        Ok(mut work) => Some(
            work.wait()
                .await
                .unwrap_or_else(|error| failure(key, error, true)),
        ),
        Err(error) => Some(failure(key, error, true)),
    }
}

fn install(live: Arc<LiveEdge>, pending: PendingRemoteInstall) -> String {
    let key = digest_key(pending.action_key());
    let manifest = pending.capture().to_owned();
    bind_installed_manifest(installed_reply(live, &key, pending.install()), &manifest)
}

pub(super) fn install_with_metadata(
    live: Arc<LiveEdge>,
    pending: PendingRemoteInstall,
    callback: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> String {
    let key = digest_key(pending.action_key());
    let manifest = pending.capture().to_owned();
    bind_installed_manifest(
        installed_reply(live, &key, pending.install_with_metadata(callback)),
        &manifest,
    )
}

/// Preserve the exact producer result through terminal delivery. A later
/// publication for the same action cannot substitute its manifest in history.
fn bind_installed_manifest(reply: String, manifest: &str) -> String {
    match serde_json::from_str::<Value>(&reply) {
        Ok(mut value) if value.is_object() => {
            value["manifest_key"] = json!(manifest);
            value.to_string()
        }
        _ => reply,
    }
}

fn completed_reply(key: &str, stderr: &str) -> String {
    json!({
        "kind":"rustc-decision", "decision":"remote-complete", "remote_protocol":1,
        "action_key":key, "stderr_hex":stderr, "writer_returned":true,
        "compiler_skip_authorized":true,
    })
    .to_string()
}

fn installed_reply(live: Arc<LiveEdge>, key: &str, result: InstallResult) -> String {
    match result {
        InstallResult::Served {
            transcript,
            installed,
        }
        | InstallResult::ServedWithStdout {
            transcript,
            installed,
            ..
        } => {
            if transcript.len() > MAX_TRANSCRIPT_BYTES {
                return failure(key, "remote transcript exceeds its declared bound", true);
            }
            for output in installed {
                live.facts.remember(&output.path, output.sig, output.digest);
            }
            super::log_line("rabsd-remote-dependency-executed", &[("key", key)]);
            let stderr: String = transcript
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            completed_reply(key, &stderr)
        }
        InstallResult::Declined(reason) | InstallResult::Fault(reason) => {
            super::log_line(
                "rabsd-remote-dependency-install-failed",
                &[("key", key), ("reason", &reason)],
            );
            failure(key, reason, true)
        }
        InstallResult::ExposedFault(reason) => json!({
            "kind":"rustc-decision", "decision":"remote-failed", "remote_protocol":1,
            "action_key":key, "reason":reason, "execution_finished":true,
            "writer_returned":true, "compiler_skip_authorized":false,
            "metadata_exposed":true,
        })
        .to_string(),
        InstallResult::OutputExposedFault(reason) => json!({
            "kind":"rustc-decision", "decision":"remote-failed", "remote_protocol":1,
            "action_key":key, "reason":reason, "execution_finished":true,
            "writer_returned":true, "compiler_skip_authorized":false,
            "output_exposed":true,
        })
        .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FRAME_READ_BUFFER_BYTES, MATERIALIZATION_WORKERS};
    use super::*;
    use crate::coord::live_dependency::shared_work::SharedWork;
    use asupersync::net::unix::UnixListener;
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    #[test]
    fn replay_recognizes_the_installer_reply_without_claiming_a_hit_or_publication() {
        use super::super::replay_telemetry::{
            EdgeReplayTelemetry, classify_remote_execution_outcome,
        };
        use rabs_protocol::descriptor::ActionClass;

        let key = format!("rabs.action-key.sha256.v1:{}", "ab".repeat(32));
        let manifest = format!("rabs.object.sha256.v1:{}", "cd".repeat(32));
        let reply = bind_installed_manifest(completed_reply(&key, "ff"), &manifest);
        let telemetry = EdgeReplayTelemetry::new();
        for frame in [
            reply,
            failure(&key, "declined before launch", true),
            failure(&key, "lost connection", false),
            backpressure::capacity_reply(true, "remote-execution"),
        ] {
            telemetry.record_action(classify_remote_execution_outcome(
                ActionClass::RustcDependencyCompile,
                Some(&frame),
                Some(71),
            ));
        }
        let snapshot = telemetry.snapshot_json(0);
        let events = &snapshot["action_events"];
        assert_eq!(events[0]["disposition"], "executed");
        assert_eq!(events[0]["scheduler_wait_us"], 71);
        assert_eq!(events[1]["disposition"], "unknown");
        assert_eq!(events[2]["disposition"], "unknown");
        assert_eq!(events[3]["disposition"], "refused");
        let summary = &snapshot["window_summary"];
        assert_eq!(summary["eligible_total"], 4);
        assert_eq!(summary["executed"], 1);
        assert_eq!(summary["served"], 0);
        assert_eq!(summary["compiler_skips_proven"], 0);
        assert_eq!(summary["publications_committed"], 0);
    }

    #[derive(Clone, Copy)]
    enum InstallationPeerAction {
        ReleaseSlot,
        Disconnect,
        PartialAck,
    }

    fn assert_available_slots(capacity: &Limit, count: usize) {
        let permits: Vec<_> = (0..count)
            .map(|_| capacity.acquire().expect("installation capacity was lost"))
            .collect();
        assert!(capacity.acquire().is_none(), "installation capacity grew");
        drop(permits);
    }

    /// The real peer acts only after the production wait has returned Pending
    /// with every installation slot held. No sleeps or preloaded input can
    /// substitute for waking a queued wait through the native socket reactor.
    fn installation_wait_with_native_peer(action: InstallationPeerAction) {
        let root = crate::test_util::private_tempdir();
        let path = root.path().join("installation.sock");
        let capacity = Limit::new(MATERIALIZATION_WORKERS);
        let mut occupied: Vec<_> = (0..MATERIALIZATION_WORKERS)
            .map(|_| capacity.acquire().unwrap())
            .collect();
        let (queued, queue_observed) = mpsc::channel();
        let (finished, finish_observed) = mpsc::channel();
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let (result, was_queued, stayed_saturated, partial_preserved) =
            block_on_top_level(&runtime, async {
                let listener = UnixListener::bind(&path).await.unwrap();
                let peer = std::thread::spawn(move || {
                    let mut socket = std::os::unix::net::UnixStream::connect(path).unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    queue_observed
                        .recv_timeout(Duration::from_secs(10))
                        .expect("the installation wait must actually queue");
                    match action {
                        InstallationPeerAction::ReleaseSlot => drop(occupied.pop().unwrap()),
                        InstallationPeerAction::Disconnect => {
                            socket.shutdown(std::net::Shutdown::Both).unwrap();
                        }
                        InstallationPeerAction::PartialAck => {
                            // Keep the connection open: a frame reader would
                            // wait for the missing ACK terminator or its deadline.
                            socket.write_all(b"{").unwrap();
                        }
                    }
                    finish_observed
                        .recv_timeout(Duration::from_secs(10))
                        .expect("the native installation wait must terminate");
                    drop(occupied);
                });
                let (socket, _) = asupersync::time::timeout(
                    asupersync::time::wall_now(),
                    Duration::from_secs(5),
                    listener.accept(),
                )
                .await
                .expect("native peer did not connect")
                .unwrap();
                let mut socket = EdgeStream::with_capacity(FRAME_READ_BUFFER_BYTES, socket);
                let mut was_queued = false;
                let result = {
                    let mut waiting = pin!(wait_installation(&capacity, &mut socket));
                    asupersync::time::timeout(
                        asupersync::time::wall_now(),
                        Duration::from_secs(5),
                        poll_fn(|cx| {
                            let result = waiting.as_mut().poll(cx);
                            if result.is_pending() && !was_queued {
                                was_queued = true;
                                queued.send(()).unwrap();
                            }
                            result
                        }),
                    )
                    .await
                };
                // Cancellation must drop the queued future before capacity is
                // checked. The peer still holds every unreleased slot here.
                let stayed_saturated = capacity.acquire().is_none();
                let partial_preserved = if matches!(action, InstallationPeerAction::PartialAck) {
                    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                    matches!(Pin::new(&mut socket).poll_fill_buf(&mut context),
                        Poll::Ready(Ok(buffer)) if buffer == b"{")
                } else {
                    true
                };
                drop(queued);
                let _ = finished.send(());
                // Every peer operation has a finite socket/channel deadline;
                // release its held permits and join even when the wait timed out.
                peer.join().unwrap();
                (result, was_queued, stayed_saturated, partial_preserved)
            });
        assert!(was_queued, "the test must exercise saturated installation");
        assert!(stayed_saturated, "waiting lost a held installation permit");
        assert!(partial_preserved, "a premature ACK byte was consumed");
        match (
            action,
            result.expect("installation wait did not react within five seconds"),
        ) {
            (InstallationPeerAction::ReleaseSlot, InstallationCapacity::Ready(permit)) => {
                assert_available_slots(&capacity, MATERIALIZATION_WORKERS - 1);
                drop(permit);
            }
            (
                InstallationPeerAction::Disconnect | InstallationPeerAction::PartialAck,
                InstallationCapacity::CallerLost,
            ) => {}
            _ => panic!("installation wait chose the wrong connection/capacity outcome"),
        }
        assert_available_slots(&capacity, MATERIALIZATION_WORKERS);
    }

    #[test]
    fn saturated_installation_wait_acquires_a_slot_released_by_another_thread() {
        installation_wait_with_native_peer(InstallationPeerAction::ReleaseSlot);
    }

    #[test]
    fn disconnected_queued_installer_retires_without_losing_capacity() {
        installation_wait_with_native_peer(InstallationPeerAction::Disconnect);
    }

    #[test]
    fn premature_partial_ack_cancels_a_queued_installer_without_consuming_input() {
        installation_wait_with_native_peer(InstallationPeerAction::PartialAck);
    }

    /// Exercise the actual socket reactor and shared native-work owner. The
    /// channel result is a liveness fixture, not a compiler or cache result.
    #[test]
    fn shared_remote_disconnect_detaches_only_the_origin_socket() {
        let root = crate::test_util::private_tempdir();
        let path = root.path().join("shared.sock");
        let owner = SharedWork::new(1, 2);
        let cancelled = Arc::new(AtomicUsize::new(0));
        let worker_cancelled = Arc::clone(&cancelled);
        let (settle, settlement) = mpsc::channel();
        let cancel_settle = settle.clone();
        let mut origin = owner
            .start(
                1_u64,
                move || {
                    worker_cancelled.fetch_add(1, Ordering::SeqCst);
                    let _ = cancel_settle.send(false);
                },
                move || {
                    settlement
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap_or(false)
                },
            )
            .unwrap();
        let mut follower = owner.try_join(&1).expect("the live cohort is joinable");
        let (queued, queue_observed) = mpsc::channel();
        let (finished, finish_observed) = mpsc::channel();
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let (peer, disconnected, retained, delivered) = block_on_top_level(&runtime, async {
            let listener = UnixListener::bind(&path).await.unwrap();
            let peer = std::thread::spawn(move || {
                let origin = std::os::unix::net::UnixStream::connect(&path).unwrap();
                let _follower = std::os::unix::net::UnixStream::connect(&path).unwrap();
                queue_observed
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                origin.shutdown(std::net::Shutdown::Both).unwrap();
                finish_observed
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            });
            let (origin_socket, _) = asupersync::time::timeout(
                asupersync::time::wall_now(),
                Duration::from_secs(5),
                listener.accept(),
            )
            .await
            .expect("the origin native peer did not connect")
            .unwrap();
            let (follower_socket, _) = asupersync::time::timeout(
                asupersync::time::wall_now(),
                Duration::from_secs(5),
                listener.accept(),
            )
            .await
            .expect("the follower native peer did not connect")
            .unwrap();
            let mut origin_socket =
                EdgeStream::with_capacity(FRAME_READ_BUFFER_BYTES, origin_socket);
            let mut follower_socket =
                EdgeStream::with_capacity(FRAME_READ_BUFFER_BYTES, follower_socket);
            let disconnected = {
                let mut waiting = pin!(wait_result(origin.wait(), &mut origin_socket));
                let mut observed_pending = false;
                let result = asupersync::time::timeout(
                    asupersync::time::wall_now(),
                    Duration::from_secs(5),
                    poll_fn(|cx| {
                        let result = waiting.as_mut().poll(cx);
                        if result.is_pending() && !observed_pending {
                            observed_pending = true;
                            queued.send(()).unwrap();
                        }
                        result
                    }),
                )
                .await;
                observed_pending && matches!(result, Ok(Waited::CallerLost))
            };
            // This is the production shared-connection cancellation path:
            // discard only its subscription, without waiting for the worker.
            drop(origin);
            let retained = cancelled.load(Ordering::SeqCst) == 0;
            let _ = settle.send(true);
            let result = asupersync::time::timeout(
                asupersync::time::wall_now(),
                Duration::from_secs(5),
                wait_result(follower.wait(), &mut follower_socket),
            )
            .await;
            let delivered = matches!(result, Ok(Waited::Completed(Ok(result))) if *result);
            let _ = finished.send(());
            (peer, disconnected, retained, delivered)
        });
        peer.join().unwrap();
        drop(follower);
        owner.shutdown().unwrap();
        assert!(disconnected, "the original native socket did not detach");
        assert!(
            retained,
            "origin loss cancelled the surviving subscriber's work"
        );
        assert!(
            delivered,
            "the surviving native socket lost its shared result"
        );
        assert_eq!(cancelled.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn premature_partial_message_is_observed_without_consuming_protocol_bytes() {
        let mut reader = asupersync::io::BufReader::new(&b"{"[..]);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        {
            let mut activity = pin!(caller_activity(&mut reader));
            assert!(activity.as_mut().poll(&mut context).is_ready());
        }
        let Poll::Ready(Ok(buffer)) = Pin::new(&mut reader).poll_fill_buf(&mut context) else {
            panic!("the observed caller bytes must stay in the connection buffer");
        };
        assert_eq!(buffer, b"{");
    }

    #[test]
    fn uncertain_remote_work_never_authorizes_local_execution() {
        let reply: Value =
            serde_json::from_str(&failure("this-action", "lost worker session", false)).unwrap();
        assert_eq!(reply["action_key"], "this-action");
        assert_eq!(
            reply["writer_returned"], true,
            "the transport has no subscriber writer"
        );
        assert_eq!(
            reply["execution_finished"], false,
            "a private destination does not prove execution stopped"
        );
        assert_eq!(reply["compiler_skip_authorized"], false);
        assert_eq!(reply["remote_protocol"], 1);
    }

    #[test]
    fn settled_remote_refusal_is_a_typed_stock_compiler_fallback() {
        let reply: Value =
            serde_json::from_str(&failure("this-action", "unkeyed env-dep", true)).unwrap();
        assert_eq!(reply["action_key"], "this-action");
        assert_eq!(reply["execution_finished"], true);
        assert_eq!(reply["writer_returned"], true);
        assert_eq!(reply["compiler_skip_authorized"], false);
        assert_eq!(reply["decision"], "remote-failed");
    }
}
