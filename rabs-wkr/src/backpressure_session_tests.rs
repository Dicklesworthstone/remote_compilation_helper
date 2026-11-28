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
        let count = state.write_budget.unwrap_or(bytes.len()).min(bytes.len());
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
