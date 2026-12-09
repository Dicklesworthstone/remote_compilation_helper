//! Production driver regressions for incoming controls while outbound records
//! are partially written or awaiting flush. The transport is deterministic;
//! execution still uses the real session-owned thread and lease state.

use super::*;
use asupersync::io::ReadBuf;
use rabs_wkr::execution::ExecutionControl;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct WireState {
    input: VecDeque<u8>,
    output: Vec<u8>,
    eof: bool,
    write_budget: Option<usize>,
    write_fragment: Option<usize>,
    block_flush: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Clone, Default)]
struct Wire(Arc<Mutex<WireState>>);

impl Wire {
    fn frame(&self, frame: &Value) {
        let wake = {
            let mut state = self.0.lock().unwrap();
            state.input.extend(format!("{frame}\n").bytes());
            state.reader.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn write_budget(&self, budget: Option<usize>) {
        let wake = {
            let mut state = self.0.lock().unwrap();
            state.write_budget = budget;
            state.writer.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn close(&self) {
        let wake = {
            let mut state = self.0.lock().unwrap();
            state.eof = true;
            state.reader.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn replies(&self) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .output
            .split_inclusive(|byte| *byte == b'\n')
            .filter(|line| line.last() == Some(&b'\n'))
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.0.lock().unwrap();
        if !state.input.is_empty() {
            // Split every control across several reads, including its newline.
            for _ in 0..buffer.remaining().min(state.input.len()).min(17) {
                buffer.put_slice(&[state.input.pop_front().unwrap()]);
            }
            Poll::Ready(Ok(()))
        } else if state.eof {
            Poll::Ready(Ok(()))
        } else {
            state.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        let count = state
            .write_budget
            .unwrap_or(bytes.len())
            .min(state.write_fragment.unwrap_or(bytes.len()))
            .min(bytes.len());
        if count == 0 && !bytes.is_empty() {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(budget) = &mut state.write_budget {
            *budget -= count;
        }
        state.output.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.block_flush {
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct ThreadWake(std::thread::Thread);

impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn pump_until<F: Future>(mut future: Pin<&mut F>, mut ready: impl FnMut() -> bool) {
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed = false;
    loop {
        assert!(future.as_mut().poll(&mut cx).is_pending());
        if ready() {
            // One more poll also parses a newline received on a fairness yield.
            if observed {
                return;
            }
            observed = true;
        } else {
            observed = false;
        }
        assert!(
            Instant::now() < deadline,
            "blocked session made no progress"
        );
        std::thread::park_timeout(Duration::from_millis(1));
    }
}

fn wait<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        assert!(Instant::now() < deadline, "blocked session did not settle");
        std::thread::park_timeout(Duration::from_millis(1));
    }
}

fn request(id: u64) -> Value {
    json!({
        "kind": "canonical-exec", "request_id": id,
        "program": "backpressure-fixture", "args": [], "timeout_ms": 15000,
        "toolchain_backing": "/fixture-toolchain",
        "workspace_backing": "/fixture-workspace"
    })
}

fn report() -> rabs_wkr::session::CapabilityReport {
    rabs_wkr::session::CapabilityReport {
        worker_id: "backpressure-test".to_owned(),
        canonical_namespace: true,
        slots: 1,
        ..rabs_wkr::session::CapabilityReport::default()
    }
}

fn pressure() -> rabs_wkr::session::PressureSample {
    rabs_wkr::session::PressureSample::default()
}

#[derive(Clone, Default)]
struct Evidence {
    launches: Arc<AtomicUsize>,
    control: Arc<Mutex<Option<ExecutionControl>>>,
    cleaned: Arc<AtomicBool>,
}

impl Evidence {
    fn control(&self) -> ExecutionControl {
        self.control.lock().unwrap().as_ref().unwrap().clone()
    }

    fn started(&self) -> bool {
        self.control.lock().unwrap().is_some()
    }
}

fn launch(
    request: CanonicalExecRequest,
    timeout: Duration,
    artifacts: Option<ArtifactPlan>,
    source: Option<SourceOwner>,
    lease: Option<(RequestExecutionLeaseIdentity, u64)>,
    evidence: Evidence,
) -> io::Result<ExecutionTask> {
    assert!(artifacts.is_none() && source.is_none());
    evidence.launches.fetch_add(1, Ordering::SeqCst);
    ExecutionTask::spawn_for_delivery_with_lease(
        request.request_id,
        timeout,
        None,
        None,
        lease,
        move |control| {
            *evidence.control.lock().unwrap() = Some(control.clone());
            while control.reason().is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
            evidence.cleaned.store(true, Ordering::Release);
            rabs_wkr::session::ExecResult {
                request_id: request.request_id,
                exit_code: 0,
                stdout_sha256: rabs_wkr::session::sha256_hex(b""),
                stderr_sha256: rabs_wkr::session::sha256_hex(b""),
                executed: true,
                residual_group_members: 0,
                stdout_spill_bytes: 0,
                stderr_spill_bytes: 0,
                stdout_spill_path: None,
                stderr_spill_path: None,
            }
        },
    )
}

#[test]
fn backpressured_bulk_write_cancels_before_resume_without_interleaving_records() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    peer.write_budget(Some(31));
    let evidence = Evidence::default();
    let mut task = ExecutionTask::spawn(7, Duration::from_secs(15), {
        let evidence = evidence.clone();
        move |control| {
            *evidence.control.lock().unwrap() = Some(control.clone());
            while control.reason().is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
            evidence.cleaned.store(true, Ordering::Release);
            rabs_wkr::session::ExecResult {
                request_id: 7,
                exit_code: 0,
                stdout_sha256: rabs_wkr::session::sha256_hex(b""),
                stderr_sha256: rabs_wkr::session::sha256_hex(b""),
                executed: true,
                residual_group_members: 0,
                stdout_spill_bytes: 0,
                stderr_spill_bytes: 0,
                stdout_spill_path: None,
                stderr_spill_path: None,
            }
        }
    })
    .unwrap();
    let mut source = SourceTransferTask::default();
    let mut toolchain = ToolchainTransferTask::default();
    let selection = ExecutionLeaseSelection::default();
    let mut reader = FrameReader::default();
    let mut deadline = InputDeadline::new(InputBudgets::default());
    let mut deferred = DeferredFrames::default();
    let ordinary = json!({"kind": "ping"});
    peer.frame(&ordinary);
    peer.frame(&json!({"kind": "cancel", "request_id": 999}));
    peer.frame(&json!({"kind": "cancel", "request_id": 7}));
    let bulk = json!({
        "kind": "metadata-prefetch", "request_id": 7,
        "data_hex": rabs_protocol::raw_bytes::encode_hex(&vec![0x5a; 64 * 1024])
    });
    let line = bulk.to_string();
    {
        let mut send = Box::pin(write_session_frame(
            &mut wire,
            &mut reader,
            &line,
            &mut deadline,
            &mut deferred,
            |value| {
                urgent_control_reply(value, Some(&task), &mut source, &mut toolchain, &selection)
            },
            "bulk test write",
        ));
        pump_until(send.as_mut(), || evidence.cleaned.load(Ordering::Acquire));
        assert_eq!(evidence.control().reason(), Some(StopReason::Cancelled));
        assert_eq!(peer.0.lock().unwrap().output, line.as_bytes()[..31]);
        peer.write_budget(None);
        wait(send).unwrap();
    }
    assert_eq!(deferred.pop(), Some(ordinary.to_string()));
    assert!(deferred.pop().is_none());
    let replies = peer.replies();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0], bulk);
    assert_eq!(replies[1]["reason"], "unknown-request");
    assert_eq!(replies[2]["kind"], "cancel-accepted");
    assert_eq!(replies[2]["accepted"], true);
    assert_eq!(
        wait(task.wait()).unwrap().stop_reason,
        Some(StopReason::Cancelled)
    );
}

#[test]
fn ready_short_writes_apply_controls_before_the_bulk_record_finishes() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    // The writer NEVER returns Pending. Cooperative yields alone must not
    // prevent the session from consuming inbound cancellation and renewal.
    peer.0.lock().unwrap().write_fragment = Some(17);
    let identity = RequestExecutionLeaseIdentity {
        session_id: 71,
        lease_id: 81,
        request_id: 7,
        request_sha256: [3; 32],
        boot_generation: 1,
        incarnation: 1,
    };
    let ttl_ms = rabs_protocol::lease_semantics::MAX_TTL_MS;
    let selection = ExecutionLeaseSelection {
        authenticated: true,
        grant: Some(ExecutionLeaseGrant { identity, ttl_ms }),
    };
    let evidence = Evidence::default();
    let mut task = launch(
        parse_exec_request(&request(7)).unwrap(),
        Duration::from_secs(15),
        None,
        None,
        Some((identity, ttl_ms)),
        evidence.clone(),
    )
    .unwrap();
    let ordinary = [
        json!({"kind": "ping"}),
        json!({"kind": "request-status", "request_id": 9}),
    ];
    peer.frame(&ordinary[0]);
    peer.frame(&json!({
        "kind": "execution-lease-renew", "session_id": 72,
        "lease_id": 81, "request_id": 7, "renewal_seq": 1
    }));
    peer.frame(&json!({
        "kind": "execution-lease-renew", "session_id": 71,
        "lease_id": 81, "request_id": 7, "renewal_seq": 1
    }));
    peer.frame(&json!({"kind": "cancel", "request_id": 7}));
    peer.frame(&ordinary[1]);
    let bulk = json!({
        "kind": "metadata-prefetch", "request_id": 7,
        "data_hex": rabs_protocol::raw_bytes::encode_hex(&vec![0x5a; 64 * 1024])
    });
    let line = bulk.to_string();
    let mut source = SourceTransferTask::default();
    let mut toolchain = ToolchainTransferTask::default();
    let mut reader = FrameReader::default();
    let mut deadline = InputDeadline::new(InputBudgets::default());
    let mut deferred = DeferredFrames::default();
    let mut controls = Vec::new();
    wait(write_session_frame(
        &mut wire,
        &mut reader,
        &line,
        &mut deadline,
        &mut deferred,
        |value| {
            let reply =
                urgent_control_reply(value, Some(&task), &mut source, &mut toolchain, &selection);
            if let Some(reply) = &reply {
                controls.push((
                    serde_json::from_str::<Value>(reply).unwrap(),
                    peer.0.lock().unwrap().output.len(),
                ));
            }
            reply
        },
        "progressing bulk write",
    ))
    .unwrap();
    assert_eq!(controls.len(), 3);
    assert!(controls.iter().all(|(_, offset)| *offset < line.len()));
    assert_eq!(controls[0].0["kind"], "execution-lease-renewed");
    assert_eq!(controls[0].0["accepted"], false);
    assert_eq!(controls[1].0["kind"], "execution-lease-renewed");
    assert_eq!(controls[1].0["accepted"], true);
    assert_eq!(controls[2].0["kind"], "cancel-accepted");
    assert_eq!(controls[2].0["accepted"], true);
    assert_eq!(deferred.pop(), Some(ordinary[0].to_string()));
    assert_eq!(deferred.pop(), Some(ordinary[1].to_string()));
    assert!(deferred.pop().is_none());
    let mut expected = format!("{line}\n");
    for (reply, _) in controls {
        expected.push_str(&format!("{reply}\n"));
    }
    assert_eq!(peer.0.lock().unwrap().output, expected.as_bytes());
    assert_eq!(
        wait(task.wait()).unwrap().stop_reason,
        Some(StopReason::Cancelled)
    );
    assert!(evidence.cleaned.load(Ordering::Acquire));
    assert_eq!(evidence.launches.load(Ordering::SeqCst), 1);
}

#[test]
fn ready_short_writes_finish_when_the_reader_has_no_input() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    peer.0.lock().unwrap().write_fragment = Some(7);
    let frame = json!({"kind": "output-chunk", "data_hex": "ab".repeat(4096)}).to_string();
    let mut reader = FrameReader::default();
    let mut deadline = InputDeadline::new(InputBudgets::default());
    let mut deferred = DeferredFrames::default();
    wait(write_session_frame(
        &mut wire,
        &mut reader,
        &frame,
        &mut deadline,
        &mut deferred,
        |_| panic!("quiet peer cannot supply a control"),
        "quiet reader write",
    ))
    .unwrap();
    assert_eq!(
        peer.0.lock().unwrap().output,
        format!("{frame}\n").as_bytes()
    );
    assert!(deferred.pop().is_none());
}

#[test]
fn backpressured_driver_applies_exact_cancel_before_resuming_output() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    peer.write_budget(Some(31));
    peer.frame(&request(1));
    peer.frame(&json!({"kind": "ping"}));
    let evidence = Evidence::default();
    let report = report();
    let selection = ExecutionLeaseSelection::default();
    let mut driver = Box::pin(drive_session_with_sources(
        &mut wire,
        &report,
        false,
        None,
        false,
        false,
        &selection,
        |request, timeout, artifacts, source, lease| {
            launch(request, timeout, artifacts, source, lease, evidence.clone())
        },
        pressure,
    ));
    pump_until(driver.as_mut(), || {
        evidence.started() && peer.0.lock().unwrap().output.len() == 31
    });
    // Neither the duplicate nor a newer request may become queued execution
    // merely because the following cancel overtakes ordinary incoming traffic.
    peer.frame(&request(1));
    peer.frame(&request(2));
    peer.frame(&json!({"kind": "cancel", "request_id": 2}));
    pump_until(driver.as_mut(), || peer.0.lock().unwrap().input.is_empty());
    assert!(evidence.control().reason().is_none());
    peer.frame(&json!({"kind": "cancel", "request_id": 1}));
    pump_until(driver.as_mut(), || evidence.cleaned.load(Ordering::Acquire));
    assert_eq!(evidence.control().reason(), Some(StopReason::Cancelled));
    assert_eq!(peer.0.lock().unwrap().output.len(), 31);
    peer.write_budget(None);
    pump_until(driver.as_mut(), || {
        let replies = peer.replies();
        replies.iter().any(|frame| frame["kind"] == "exec-result")
            && replies
                .iter()
                .any(|frame| frame["reason"] == "stale-request-id")
    });
    peer.close();
    wait(driver).unwrap();
    assert_eq!(evidence.launches.load(Ordering::SeqCst), 1);
    let replies = peer.replies();
    assert_eq!(replies[0]["kind"], "heartbeat");
    assert!(
        replies
            .iter()
            .any(|frame| { frame["request_id"] == 2 && frame["reason"] == "worker-busy" })
    );
    assert!(
        replies
            .iter()
            .any(|frame| { frame["request_id"] == 2 && frame["reason"] == "unknown-request" })
    );
    assert!(replies.iter().any(|frame| {
        frame["kind"] == "cancel-accepted" && frame["request_id"] == 1 && frame["accepted"] == true
    }));
    assert!(
        replies
            .iter()
            .any(|frame| frame["stop_reason"] == "cancelled")
    );
}

#[test]
fn backpressured_driver_renews_exact_lease_without_extending_execution_budget() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    peer.write_budget(Some(31));
    let mut request = request(7);
    request["timeout_ms"] = json!(2000);
    let digest = rabs_wkr::session::sha256_hex(&serde_json::to_vec(&request).unwrap());
    let mut request_sha256 = [0_u8; 32];
    for (index, byte) in request_sha256.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16).unwrap();
    }
    let selection = ExecutionLeaseSelection {
        authenticated: true,
        grant: Some(ExecutionLeaseGrant {
            identity: RequestExecutionLeaseIdentity {
                session_id: 71,
                lease_id: 81,
                request_id: 7,
                request_sha256,
                boot_generation: 1,
                incarnation: 1,
            },
            ttl_ms: rabs_protocol::lease_semantics::MAX_TTL_MS,
        }),
    };
    peer.frame(&request);
    peer.frame(&json!({"kind": "ping"}));
    let report = report();
    let evidence = Evidence::default();
    let mut driver = Box::pin(drive_session_with_sources(
        &mut wire,
        &report,
        false,
        None,
        false,
        false,
        &selection,
        |request, timeout, artifacts, source, lease| {
            launch(request, timeout, artifacts, source, lease, evidence.clone())
        },
        pressure,
    ));
    pump_until(driver.as_mut(), || {
        evidence.started() && peer.0.lock().unwrap().output.len() == 31
    });
    let control = evidence.control();
    peer.frame(&json!({
        "kind": "execution-lease-renew", "session_id": 72,
        "lease_id": 81, "request_id": 7, "renewal_seq": 1
    }));
    pump_until(driver.as_mut(), || peer.0.lock().unwrap().input.is_empty());
    assert!(
        control.renew_execution_lease(1),
        "foreign identity consumed a sequence"
    );
    peer.frame(&json!({
        "kind": "execution-lease-renew", "session_id": 71,
        "lease_id": 81, "request_id": 7, "renewal_seq": 2
    }));
    pump_until(driver.as_mut(), || peer.0.lock().unwrap().input.is_empty());
    assert!(control.reason().is_none());
    assert!(
        !control.renew_execution_lease(2),
        "renewal was deferred until outbound bytes resumed"
    );
    pump_until(driver.as_mut(), || evidence.cleaned.load(Ordering::Acquire));
    assert_eq!(control.reason(), Some(StopReason::DeadlineExceeded));
    assert_eq!(peer.0.lock().unwrap().output.len(), 31);
    peer.write_budget(None);
    pump_until(driver.as_mut(), || {
        peer.replies()
            .iter()
            .any(|frame| frame["kind"] == "exec-result")
    });
    peer.close();
    wait(driver).unwrap();
    let renewals: Vec<_> = peer
        .replies()
        .into_iter()
        .filter(|frame| frame["kind"] == "execution-lease-renewed")
        .collect();
    assert_eq!(renewals.len(), 2);
    assert_eq!(renewals[0]["accepted"], false);
    assert_eq!(renewals[1]["accepted"], true);
}

#[test]
fn backpressured_driver_bounds_deferred_commands_and_control_replies() {
    for urgent in [false, true] {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.write_budget(Some(31));
        peer.frame(&request(1));
        peer.frame(&json!({"kind": "ping"}));
        let evidence = Evidence::default();
        let report = report();
        let selection = ExecutionLeaseSelection::default();
        let mut driver = Box::pin(drive_session_with_sources(
            &mut wire,
            &report,
            false,
            None,
            false,
            false,
            &selection,
            |request, timeout, artifacts, source, lease| {
                launch(request, timeout, artifacts, source, lease, evidence.clone())
            },
            pressure,
        ));
        pump_until(driver.as_mut(), || {
            evidence.started() && peer.0.lock().unwrap().output.len() == 31
        });
        for _ in 0..=DeferredFrames::MAX_FRAMES {
            peer.frame(&if urgent {
                json!({"kind": "cancel", "request_id": 999})
            } else {
                json!({"kind": "ping"})
            });
        }
        let error = wait(driver).unwrap_err();
        assert!(
            error.contains(if urgent {
                "control-reply-limit"
            } else {
                "source-pipeline-limit"
            }),
            "{error}"
        );
        assert!(evidence.cleaned.load(Ordering::Acquire));
        assert_eq!(evidence.control().reason(), Some(StopReason::SessionLost));
        assert_eq!(evidence.launches.load(Ordering::SeqCst), 1);
        assert_eq!(peer.0.lock().unwrap().output.len(), 31);
    }
}

#[test]
fn backpressured_driver_eof_joins_execution_during_write_and_flush() {
    for blocked_flush in [false, true] {
        let mut wire = Wire::default();
        let peer = wire.clone();
        if blocked_flush {
            peer.0.lock().unwrap().block_flush = true;
        } else {
            peer.write_budget(Some(31));
        }
        peer.frame(&request(1));
        peer.frame(&json!({"kind": "ping"}));
        let evidence = Evidence::default();
        let report = report();
        let selection = ExecutionLeaseSelection::default();
        let mut driver = Box::pin(drive_session_with_sources(
            &mut wire,
            &report,
            false,
            None,
            false,
            false,
            &selection,
            |request, timeout, artifacts, source, lease| {
                launch(request, timeout, artifacts, source, lease, evidence.clone())
            },
            pressure,
        ));
        pump_until(driver.as_mut(), || {
            evidence.started() && !peer.0.lock().unwrap().output.is_empty()
        });
        peer.close();
        let error = wait(driver).unwrap_err();
        assert!(
            error.contains("peer closed during pending write"),
            "{error}"
        );
        assert!(evidence.cleaned.load(Ordering::Acquire));
        assert_eq!(evidence.control().reason(), Some(StopReason::SessionLost));
        assert_eq!(evidence.launches.load(Ordering::SeqCst), 1);
    }
}

const RANGE_DIAGNOSTIC: &[u8] = b"diagnostic\0\xff";
const RANGE_ARTIFACT: &[u8] = b"archive\0\xff";

fn range_request(id: u64) -> Value {
    let mut frame = request(id);
    frame["artifacts"] = json!({"unit":"dep", "files":["lib.rlib"]});
    frame
}

fn range_launch(
    request: CanonicalExecRequest,
    timeout: Duration,
    artifacts: Option<ArtifactPlan>,
    source: Option<SourceOwner>,
    toolchain: Option<ToolchainOwner>,
    lease: Option<(RequestExecutionLeaseIdentity, u64)>,
) -> io::Result<ExecutionTask> {
    assert!(source.is_none() && toolchain.is_none() && lease.is_none());
    ExecutionTask::spawn_with_artifacts(
        request.request_id,
        timeout,
        artifacts.unwrap(),
        move |control| {
            let prepared =
                artifacts::PreparedArtifacts::new(control.artifact_plan().unwrap()).unwrap();
            std::fs::write(prepared.backing().join("lib.rlib"), RANGE_ARTIFACT).unwrap();
            control
                .retain_artifacts(Ok(prepared.capture(|| false).unwrap()))
                .unwrap();
            let outputs = CapturedOutputs {
                stdout: rabs_wkr::output::CapturedStream::from_reader(
                    RANGE_DIAGNOSTIC,
                    RANGE_DIAGNOSTIC.len() as u64,
                )
                .unwrap(),
                stderr: rabs_wkr::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
            };
            let result = rabs_wkr::session::ExecResult {
                request_id: request.request_id,
                exit_code: 0,
                stdout_sha256: outputs.stdout.sha256().to_owned(),
                stderr_sha256: outputs.stderr.sha256().to_owned(),
                executed: true,
                residual_group_members: 0,
                stdout_spill_bytes: 0,
                stderr_spill_bytes: 0,
                stdout_spill_path: None,
                stderr_spill_path: None,
            };
            control.retain_outputs(Ok(outputs)).unwrap();
            result
        },
    )
}

fn result_read(kind: &str, id: u64, offset: u64, size: usize) -> Value {
    let mut frame = json!({
        "kind":kind, "request_id":id, "offset":offset, "max_bytes":size
    });
    frame[if kind == "artifact-read" {
        "name"
    } else {
        "stream"
    }] = json!(if kind == "artifact-read" {
        "lib.rlib"
    } else {
        "stdout"
    });
    frame
}

fn result_ack(kind: &str, offer: &Value) -> Value {
    if kind == "artifact-read" {
        json!({
            "kind":"artifact-ack", "request_id":offer["request_id"],
            "manifest_sha256":offer["artifact_manifest"]["manifest_sha256"],
            "total_bytes":offer["artifact_manifest"]["total_bytes"]
        })
    } else {
        json!({
            "kind":"output-ack", "request_id":offer["request_id"],
            "stdout_sha256":offer["stdout_sha256"], "stderr_sha256":offer["stderr_sha256"],
            "stdout_bytes":offer["stdout_bytes"], "stderr_bytes":offer["stderr_bytes"]
        })
    }
}

#[derive(Clone, Default)]
struct RangeGate {
    entered: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
    completed: Arc<AtomicUsize>,
    exited: Arc<AtomicBool>,
}

struct RangeThreadExit(Arc<AtomicBool>);

impl Drop for RangeThreadExit {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl RangeGate {
    fn task(&self) -> ResultRangeTask {
        let gate = self.clone();
        let lifetime = RangeThreadExit(Arc::clone(&self.exited));
        let mut first = true;
        let mut task = ResultRangeTask::default();
        task.start_worker(move |job| {
            let _lifetime = &lifetime;
            if first {
                first = false;
                gate.entered.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !gate.release.load(Ordering::Acquire) {
                    if Instant::now() >= deadline {
                        return Err("test range I/O gate timed out".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            // The scheduling gate delays the actual production descriptor read,
            // hash and encoding; it never manufactures a response or its bytes.
            let result = job.read();
            gate.completed.fetch_add(1, Ordering::Release);
            result
        })
        .unwrap();
        task
    }
}

#[test]
fn blocked_result_filesystem_keeps_controls_live_and_orders_ranges_before_release() {
    for kind in ["output-read", "artifact-read"] {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(&range_request(81));
        let gate = RangeGate::default();
        let report = report();
        let lease = ExecutionLeaseSelection::default();
        let launches = AtomicUsize::new(0);
        let mut driver = Box::pin(drive_session_with_reader(
            &mut wire,
            FrameReader::default(),
            gate.task(),
            &report,
            false,
            None,
            true,
            false,
            false,
            false,
            &lease,
            false,
            None,
            InputBudgets::default(),
            None,
            None,
            false,
            |request, timeout, artifacts, source, toolchain, lease| {
                launches.fetch_add(1, Ordering::SeqCst);
                range_launch(request, timeout, artifacts, source, toolchain, lease)
            },
            pressure,
        ));
        pump_until(driver.as_mut(), || peer.replies().len() == 1);
        let offer = peer.replies()[0].clone();
        assert_eq!(offer["kind"], "exec-result");
        peer.frame(&result_read(kind, 81, 0, 64));
        pump_until(driver.as_mut(), || gate.entered.load(Ordering::Acquire));
        peer.frame(&result_read(kind, 81, 2, 3));
        peer.frame(&request(82));
        peer.frame(&result_ack(kind, &offer));
        peer.frame(&json!({"kind":"ping"}));
        peer.frame(&json!({"kind":"cancel", "request_id":81}));
        pump_until(driver.as_mut(), || {
            let replies = peer.replies();
            replies.iter().any(|frame| frame["kind"] == "heartbeat")
                && replies
                    .iter()
                    .any(|frame| frame["reason"] == "unknown-request")
        });
        assert_eq!(gate.completed.load(Ordering::Acquire), 0);
        let replies = peer.replies();
        let heartbeat = replies
            .iter()
            .find(|frame| frame["kind"] == "heartbeat")
            .unwrap();
        assert_eq!(heartbeat["pending_output_request_id"], 81);
        assert_eq!(heartbeat["pending_artifact_request_id"], 81);
        assert!(replies.iter().all(|frame| {
            !matches!(
                frame["kind"].as_str(),
                Some(
                    "output-chunk"
                        | "artifact-chunk"
                        | "output-acknowledged"
                        | "artifact-acknowledged"
                )
            )
        }));

        gate.release.store(true, Ordering::Release);
        let acknowledged = if kind == "artifact-read" {
            "artifact-acknowledged"
        } else {
            "output-acknowledged"
        };
        pump_until(driver.as_mut(), || {
            peer.replies()
                .iter()
                .any(|frame| frame["kind"] == acknowledged)
        });
        let replies = peer.replies();
        let chunk_kind = if kind == "artifact-read" {
            "artifact-chunk"
        } else {
            "output-chunk"
        };
        let payload = if kind == "artifact-read" {
            RANGE_ARTIFACT
        } else {
            RANGE_DIAGNOSTIC
        };
        let chunks: Vec<_> = replies
            .iter()
            .enumerate()
            .filter(|(_, frame)| frame["kind"] == chunk_kind)
            .collect();
        assert_eq!(chunks.len(), 2);
        for ((_, frame), (offset, bytes)) in chunks.iter().zip([(0, payload), (2, &payload[2..5])])
        {
            assert_eq!(frame["offset"], offset);
            assert_eq!(
                frame["data_hex"],
                rabs_protocol::raw_bytes::encode_hex(bytes)
            );
            assert_eq!(frame["chunk_sha256"], rabs_wkr::session::sha256_hex(bytes));
            assert_eq!(frame["sha256"], rabs_wkr::session::sha256_hex(payload));
        }
        let ack_at = replies
            .iter()
            .position(|frame| frame["kind"] == acknowledged)
            .unwrap();
        assert!(
            chunks[1].0 < ack_at,
            "release cannot overtake its pending reads"
        );
        assert!(replies.iter().any(|frame| {
            frame["request_id"] == 82 && frame["reason"] == "output-unacknowledged"
        }));
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        peer.close();
        wait(driver).unwrap();
        assert!(
            gate.exited.load(Ordering::Acquire),
            "range I/O thread must be joined"
        );
        assert_eq!(gate.completed.load(Ordering::Acquire), 2);
    }
}

#[test]
fn disconnect_joins_blocked_range_and_never_sends_queued_ack_or_late_bytes() {
    let mut wire = Wire::default();
    let peer = wire.clone();
    peer.frame(&range_request(91));
    let gate = RangeGate::default();
    let task = gate.task();
    let stopped = Arc::clone(&task.stopped);
    let report = report();
    let lease = ExecutionLeaseSelection::default();
    let mut driver = Box::pin(drive_session_with_reader(
        &mut wire,
        FrameReader::default(),
        task,
        &report,
        false,
        None,
        true,
        false,
        false,
        false,
        &lease,
        false,
        None,
        InputBudgets::default(),
        None,
        None,
        false,
        range_launch,
        pressure,
    ));
    pump_until(driver.as_mut(), || peer.replies().len() == 1);
    let offer = peer.replies()[0].clone();
    peer.frame(&result_read("output-read", 91, 0, 64));
    pump_until(driver.as_mut(), || gate.entered.load(Ordering::Acquire));
    peer.frame(&result_ack("output-read", &offer));
    peer.frame(&json!({"kind":"ping"}));
    pump_until(driver.as_mut(), || {
        peer.replies()
            .iter()
            .any(|frame| frame["kind"] == "heartbeat")
    });
    let release = Arc::clone(&gate.release);
    let release_after_stop = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stopped.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let observed = stopped.load(Ordering::Acquire);
        release.store(true, Ordering::Release);
        assert!(
            observed,
            "EOF must start joined range cleanup before disk resumes"
        );
    });
    peer.close();
    wait(driver).unwrap();
    release_after_stop.join().unwrap();
    assert!(gate.exited.load(Ordering::Acquire));
    assert_eq!(gate.completed.load(Ordering::Acquire), 1);
    assert!(peer.replies().iter().all(|frame| {
        !matches!(
            frame["kind"].as_str(),
            Some("output-chunk" | "output-acknowledged")
        )
    }));
}

#[test]
fn result_range_worker_panic_wakes_owner_and_rejects_further_submissions() {
    let retained = rabs_wkr::output::CapturedStream::from_reader(&b"retained"[..], 8).unwrap();
    let prepare = || {
        (
            retained.prepare_chunk(0, 8).unwrap(),
            json!({"kind":"output-chunk", "request_id":101, "stream":"stdout"}),
        )
    };
    let mut task = ResultRangeTask::default();
    task.start_worker(|_| panic!("injected result range I/O failure"))
        .unwrap();
    task.submit(prepare()).unwrap();
    assert!(
        task.submit(prepare()).is_err(),
        "only one range may be in flight"
    );
    let error = wait(poll_fn(|cx| task.poll_completion(cx))).err().unwrap();
    assert!(
        error.contains("panicked") || error.contains("exited"),
        "{error}"
    );
    assert!(!task.is_pending());
    assert!(task.submit(prepare()).is_err());
    drop(task);
    let bytes = retained
        .prepare_chunk(0, 8)
        .unwrap()
        .read_frame(json!({"kind":"output-chunk"}))
        .unwrap();
    let bytes: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(
        bytes["data_hex"],
        rabs_protocol::raw_bytes::encode_hex(b"retained")
    );
}
