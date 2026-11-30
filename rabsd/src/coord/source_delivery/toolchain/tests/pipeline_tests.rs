//! The production sender and real filesystem receiver, with an instrumented
//! transport. These test protocol causality and bounds, not network speedup.

use super::super::pipeline::{ExpectedAck, MAX_IN_FLIGHT_BYTES, UploadWindow};
use super::*;

struct TracedPeer {
    receiver: ReceiverPeer,
    bursts: Vec<Vec<String>>,
    current: Vec<String>,
    control_acks: usize,
    fault: Option<&'static str>,
    last_ack: Option<Value>,
    fail_send: bool,
    attempted: usize,
    encoded_controls: usize,
    depth_at_ack: Vec<usize>,
}

impl TracedPeer {
    fn new() -> Self {
        Self {
            receiver: ReceiverPeer::new(),
            bursts: Vec::new(),
            current: Vec::new(),
            control_acks: 0,
            fault: None,
            last_ack: None,
            fail_send: false,
            attempted: 0,
            encoded_controls: 0,
            depth_at_ack: Vec::new(),
        }
    }
}

impl WorkerPeer for TracedPeer {
    fn send_encoded(
        &mut self,
        frame: crate::coord::worker_delivery::EncodedWorkerFrame<'_>,
    ) -> io::Result<()> {
        let value = frame.value();
        let mut expected = serde_json::to_vec(value)?;
        expected.push(b'\n');
        assert_eq!(frame.encoded_len(), expected.len());
        assert_eq!(frame.into_bytes(), expected);
        self.encoded_controls += 1;
        self.send(value)
    }

    fn send(&mut self, frame: &Value) -> io::Result<()> {
        let kind = frame["kind"].as_str().unwrap();
        if kind == "toolchain-seal" {
            assert!(
                self.receiver.replies.is_empty(),
                "seal cannot overtake a pending acknowledgment"
            );
            assert!(self.current.is_empty());
        }
        if matches!(kind, "toolchain-entry" | "toolchain-chunk") {
            self.attempted += 1;
            if self.fail_send && self.attempted == 3 {
                // A partial control write is indistinguishable from this error.
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "partial control write",
                ));
            }
            self.current.push(kind.to_owned());
        }
        self.receiver.send(frame)
    }

    fn receive(&mut self) -> io::Result<Value> {
        if !self.current.is_empty() {
            self.bursts.push(std::mem::take(&mut self.current));
        }
        let depth = self.receiver.replies.len();
        let mut reply = self.receiver.receive()?;
        if matches!(
            reply["kind"].as_str(),
            Some("toolchain-entry-accepted" | "toolchain-chunk-accepted")
        ) {
            self.control_acks += 1;
            self.depth_at_ack.push(depth);
            if self.control_acks == 2 {
                match self.fault {
                    Some("path") => reply["path"] = json!("foreign"),
                    Some("request") => reply["request_id"] = json!(999),
                    Some("identity") => reply["sha256"] = json!("ab".repeat(32)),
                    Some("kind") => reply["kind"] = json!("toolchain-ready"),
                    Some("extra") => reply["unexpected"] = json!(true),
                    Some("duplicate") => reply = self.last_ack.clone().unwrap(),
                    Some("lost") => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "missing entry ACK",
                        ));
                    }
                    _ => {}
                }
            }
            if reply["kind"] == "toolchain-chunk-accepted" && self.fault == Some("offset") {
                reply["next_offset"] = json!(0);
            }
            self.last_ack = Some(reply.clone());
        }
        Ok(reply)
    }
}

#[test]
fn the_first_cold_burst_spans_metadata_and_file_bytes_before_waiting() {
    let root = tempfile::tempdir().unwrap();
    let (upload, request, bytes) = fixture(root.path());
    let mut peer = TracedPeer::new();
    upload.transmit(&mut peer, &request, false, false).unwrap();
    // Root, bin directory, compiler entry, then its first chunk. The old sender
    // waits after each entry, so its first burst has only one control.
    assert_eq!(
        peer.bursts[0],
        [
            "toolchain-entry",
            "toolchain-entry",
            "toolchain-entry",
            "toolchain-chunk"
        ]
    );
    assert!(peer.bursts.iter().all(|burst| burst.len() <= CHUNK_WINDOW));
    assert_eq!(peer.receiver.maximum_pending, CHUNK_WINDOW);
    assert_eq!(peer.control_acks, peer.attempted);
    assert_eq!(peer.encoded_controls, peer.attempted);
    assert!(peer.receiver.replies.is_empty());
    let received = peer.receiver.sealed.as_ref().unwrap();
    received.verify(|| false).unwrap();
    assert_eq!(received.identity(), upload.prepared.identity());
    assert_eq!(
        received.entries().unwrap(),
        upload.prepared.entries().unwrap()
    );
    assert_eq!(fs::read(received.root().join("rustc")).unwrap(), bytes);
}

fn empty_files(root: &Path, count: usize) -> (ToolchainUpload, Value) {
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    for i in 0..count {
        fs::write(source.join(format!("file-{i:03}")), []).unwrap();
    }
    let prepared = capture_toolchain(
        &source,
        &root.join("retained"),
        None,
        &ToolchainLimits::default(),
        || false,
    )
    .unwrap();
    let request = json!({"kind":"canonical-exec", "request_id":0, "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(prepared.identity())});
    (ToolchainUpload::new(prepared, &request).unwrap(), request)
}

#[test]
fn empty_files_share_windows_and_the_final_short_batch_is_drained() {
    for count in [0, 1, 2, 3, 4, 10] {
        let root = crate::test_util::private_tempdir();
        let (upload, request) = empty_files(root.path(), count);
        let mut peer = TracedPeer::new();
        upload.transmit(&mut peer, &request, false, false).unwrap();
        let entries = count + 1; // the root is an identity-bearing entry too
        assert_eq!(peer.attempted, entries);
        assert_eq!(peer.encoded_controls, entries);
        assert_eq!(peer.control_acks, entries);
        assert_eq!(peer.bursts.len(), 1 + entries.saturating_sub(CHUNK_WINDOW));
        assert_eq!(peer.bursts[0].len(), entries.min(CHUNK_WINDOW));
        assert!(peer.bursts[1..].iter().all(|burst| burst.len() == 1));
        assert!(
            peer.bursts
                .iter()
                .flatten()
                .all(|kind| kind == "toolchain-entry")
        );
        assert!(peer.receiver.replies.is_empty());
        assert_eq!(peer.receiver.sent.last().unwrap()["kind"], "toolchain-seal");
        let received = peer.receiver.sealed.as_ref().unwrap();
        received.verify(|| false).unwrap();
        assert_eq!(received.identity(), upload.prepared.identity());
    }
}

#[test]
fn file_manifests_page_by_count_and_empty_trees_still_finish_the_manifest_and_dataset() {
    for count in [0, MAX_TOOLCHAIN_FILE_PAGE_ENTRIES + 1] {
        let root = crate::test_util::private_tempdir();
        let (upload, request) = empty_files(root.path(), count);
        let mut peer = ReceiverPeer::new();
        peer.file_reuse_enabled = true;
        upload.transmit(&mut peer, &request, false, true).unwrap();
        let pages = peer
            .sent
            .iter()
            .filter(|frame| frame["kind"] == "toolchain-file-manifest")
            .collect::<Vec<_>>();
        assert_eq!(pages.len(), count.div_ceil(MAX_TOOLCHAIN_FILE_PAGE_ENTRIES));
        let mut offset = 0;
        for page in pages {
            assert_eq!(page["offset"].as_u64(), Some(offset as u64));
            let files = page["files"].as_array().unwrap();
            assert!(files.len() <= MAX_TOOLCHAIN_FILE_PAGE_ENTRIES);
            assert!(serde_json::to_vec(page).unwrap().len() <= MAX_TOOLCHAIN_FILE_PAGE_BYTES);
            offset += files.len();
        }
        assert_eq!(offset, count);
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "toolchain-file-manifest-seal")
                .count(),
            1
        );
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "toolchain-entry")
                .count(),
            count + 1
        );
        assert_eq!(peer.sent.last().unwrap()["kind"], "toolchain-seal");
        assert_eq!(
            peer.sealed.as_ref().unwrap().identity(),
            upload.prepared.identity()
        );
        assert!(peer.replies.is_empty());
    }
}

#[test]
fn file_manifest_pages_respect_escaped_json_bytes_before_the_file_count_bound() {
    let root = crate::test_util::private_tempdir();
    let source = root.path().join("source");
    let component = "quoted\"".repeat(30);
    let directory = source.join(&component).join(&component).join(&component);
    fs::create_dir_all(&directory).unwrap();
    for index in 0..512 {
        fs::write(directory.join(format!("file-{index:04}")), []).unwrap();
    }
    let retained = capture_toolchain(
        &source,
        &root.path().join("retained"),
        None,
        &ToolchainLimits::default(),
        || false,
    )
    .unwrap();
    let request = json!({"kind":"canonical-exec", "request_id":0,
        "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(retained.identity())});
    let upload = ToolchainUpload::new(retained, &request).unwrap();
    let mut peer = ReceiverPeer::new();
    peer.file_reuse_enabled = true;
    upload.transmit(&mut peer, &request, false, true).unwrap();
    let pages = peer
        .sent
        .iter()
        .filter(|frame| frame["kind"] == "toolchain-file-manifest")
        .collect::<Vec<_>>();
    assert!(pages.len() > 1);
    assert!(
        pages
            .iter()
            .all(|page| page["files"].as_array().unwrap().len() < MAX_TOOLCHAIN_FILE_PAGE_ENTRIES)
    );
    assert!(
        pages
            .iter()
            .all(|page| serde_json::to_vec(page).unwrap().len() <= MAX_TOOLCHAIN_FILE_PAGE_BYTES)
    );
    assert_eq!(
        pages
            .iter()
            .map(|page| page["files"].as_array().unwrap().len())
            .sum::<usize>(),
        512
    );
    assert_eq!(
        peer.sealed.as_ref().unwrap().identity(),
        upload.prepared.identity()
    );
}

#[test]
fn every_batched_ack_stays_correlated_and_errors_never_send_a_seal() {
    let root = tempfile::tempdir().unwrap();
    let (upload, request, _) = fixture(root.path());
    for fault in [
        "path",
        "request",
        "identity",
        "kind",
        "extra",
        "duplicate",
        "lost",
        "offset",
    ] {
        let mut peer = TracedPeer::new();
        peer.fault = Some(fault);
        assert!(
            upload.transmit(&mut peer, &request, false, false).is_err(),
            "{fault}"
        );
        assert_eq!(
            peer.attempted,
            CHUNK_WINDOW + peer.control_acks - 1,
            "only earlier valid ACKs may replenish the bounded window: {fault}"
        );
        assert_eq!(peer.receiver.maximum_pending, CHUNK_WINDOW);
        assert!(peer.receiver.sealed.is_none());
        assert!(peer.receiver.sent.iter().all(|frame| !matches!(
            frame["kind"].as_str(),
            Some("toolchain-seal" | "canonical-exec")
        )));
    }
}

#[test]
fn failed_send_stops_immediately_without_retry_or_automatic_draining() {
    let root = tempfile::tempdir().unwrap();
    let (upload, request, _) = fixture(root.path());
    let mut peer = TracedPeer::new();
    peer.fail_send = true;
    assert_eq!(
        upload
            .transmit(&mut peer, &request, false, false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(peer.attempted, 3);
    assert_eq!(peer.control_acks, 0);
    assert!(peer.receiver.sealed.is_none());
    assert_eq!(
        peer.receiver.replies.len(),
        2,
        "unconfirmed writes are not retried or silently accepted"
    );
}

// A transport-only fixture for the byte-bound cases: large metadata must be
// rejected/drained by the window before it could reach any filesystem parser.
#[derive(Default)]
struct EchoPeer {
    replies: VecDeque<(Value, usize)>,
    bytes: usize,
    peak: usize,
    writes: usize,
    reads: usize,
    corrupt: bool,
    reads_at_send: Vec<usize>,
    corrupt_ack: Option<usize>,
}

impl WorkerPeer for EchoPeer {
    fn send(&mut self, frame: &Value) -> io::Result<()> {
        self.reads_at_send.push(self.reads);
        let size = serde_json::to_vec(frame)?.len() + 1;
        self.bytes += size;
        self.peak = self.peak.max(self.bytes);
        self.writes += 1;
        self.replies.push_back((json!({"kind":"toolchain-entry-accepted",
            "request_id":if self.corrupt {1} else {0}, "sha256":frame["sha256"], "path":frame["path"]}), size));
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Value> {
        self.reads += 1;
        let (mut reply, bytes) = self
            .replies
            .pop_front()
            .ok_or_else(|| invalid("missing ACK"))?;
        self.bytes -= bytes;
        if self.corrupt_ack == Some(self.reads) {
            reply["request_id"] = json!(999);
        }
        Ok(reply)
    }
}

fn metadata_frame(bytes: usize) -> Value {
    json!({"kind":"toolchain-entry", "request_id":0, "sha256":"11".repeat(32),
        "path":"unit", "entry":{"kind":"symlink", "target":"x".repeat(bytes)}})
}

#[test]
fn metadata_bytes_force_a_drain_before_the_frame_count_ceiling() {
    let mut peer = EchoPeer::default();
    let frame = metadata_frame(MAX_IN_FLIGHT_BYTES / 2);
    let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
    for _ in 0..3 {
        window
            .queue(&frame, ExpectedAck::Entry { path: "unit" })
            .unwrap();
    }
    window.finish().unwrap();
    assert_eq!(peer.writes, 3);
    assert_eq!(peer.reads, 3);
    assert_eq!(peer.peak, serde_json::to_vec(&frame).unwrap().len() + 1);
    assert!(peer.peak <= MAX_IN_FLIGHT_BYTES);
    assert_eq!(peer.bytes, 0);
}

#[test]
fn oversized_or_foreign_controls_fail_before_writing_and_poison_the_window() {
    for case in ["large", "request", "path", "kind"] {
        let mut peer = EchoPeer::default();
        let mut frame = metadata_frame(if case == "large" {
            MAX_IN_FLIGHT_BYTES
        } else {
            1
        });
        match case {
            "request" => frame["request_id"] = json!(2),
            "path" => frame["path"] = json!("foreign"),
            "kind" => frame["kind"] = json!("canonical-exec"),
            _ => {}
        }
        let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
        assert!(
            window
                .queue(&frame, ExpectedAck::Entry { path: "unit" })
                .is_err(),
            "{case}"
        );
        assert!(
            window
                .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
                .is_err()
        );
        assert!(window.finish().is_err());
        assert_eq!((peer.writes, peer.reads), (0, 0));
    }
}

#[test]
fn a_failed_ack_prevents_all_later_window_use() {
    let mut peer = EchoPeer {
        corrupt: true,
        ..EchoPeer::default()
    };
    let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
    for _ in 0..CHUNK_WINDOW - 1 {
        window
            .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
            .unwrap();
    }
    assert!(
        window
            .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
            .is_err()
    );
    assert!(
        window
            .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
            .is_err()
    );
    assert!(window.finish().is_err());
    assert_eq!(peer.writes, CHUNK_WINDOW);
    assert_eq!(peer.reads, 1);
}

#[test]
fn cold_transfer_refills_after_each_ack_without_emptying_the_pipeline() {
    let root = crate::test_util::private_tempdir();
    let (upload, request, bytes) = fixture(root.path());
    let mut peer = TracedPeer::new();
    upload.transmit(&mut peer, &request, false, false).unwrap();
    let controls = peer.attempted;
    assert!(controls > CHUNK_WINDOW * 2, "exercise sustained transfer");
    let full_reads = controls - CHUNK_WINDOW + 1;
    assert_eq!(
        peer.depth_at_ack[..full_reads],
        vec![CHUNK_WINDOW; full_reads]
    );
    assert_eq!(
        peer.depth_at_ack[full_reads..],
        (1..CHUNK_WINDOW).rev().collect::<Vec<_>>()
    );
    assert!(peer.bursts[1..].iter().all(|burst| burst.len() == 1));
    assert_eq!(peer.control_acks, controls);
    assert!(peer.receiver.replies.is_empty());
    assert_eq!(peer.receiver.sent.last().unwrap()["kind"], "toolchain-seal");
    let sealed = peer.receiver.sealed.as_ref().unwrap();
    sealed.verify(|| false).unwrap();
    assert_eq!(sealed.identity(), upload.prepared.identity());
    assert_eq!(fs::read(sealed.root().join("rustc")).unwrap(), bytes);
}

#[test]
fn byte_pressure_returns_only_the_credit_needed_for_the_next_control() {
    for (sizes, expected_reads) in [
        (
            [
                MAX_IN_FLIGHT_BYTES / 4,
                MAX_IN_FLIGHT_BYTES / 4,
                MAX_IN_FLIGHT_BYTES / 10,
                MAX_IN_FLIGHT_BYTES / 2,
            ],
            1,
        ),
        (
            [
                MAX_IN_FLIGHT_BYTES / 5,
                MAX_IN_FLIGHT_BYTES / 5,
                MAX_IN_FLIGHT_BYTES / 5,
                MAX_IN_FLIGHT_BYTES * 7 / 10,
            ],
            2,
        ),
    ] {
        let mut peer = EchoPeer::default();
        let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
        for size in sizes {
            window
                .queue(&metadata_frame(size), ExpectedAck::Entry { path: "unit" })
                .unwrap();
        }
        window.finish().unwrap();
        // The incumbent drains all three earlier controls in both cases.
        // A sliding window must keep the still-charged suffix in flight.
        assert_eq!(peer.reads_at_send, [0, 0, 0, expected_reads]);
        assert!(peer.peak <= MAX_IN_FLIGHT_BYTES);
        assert_eq!((peer.writes, peer.reads, peer.bytes), (4, 4, 0));
        assert!(peer.replies.is_empty());
    }
}

#[test]
fn a_full_byte_window_preserves_its_exact_newline_inclusive_limit() {
    let overhead = serde_json::to_vec(&metadata_frame(0)).unwrap().len() + 1;
    let large = metadata_frame(MAX_IN_FLIGHT_BYTES - overhead);
    let small = metadata_frame(1);
    assert_eq!(
        serde_json::to_vec(&large).unwrap().len() + 1,
        MAX_IN_FLIGHT_BYTES
    );
    let mut peer = EchoPeer::default();
    let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
    for frame in [&large, &small, &large] {
        window
            .queue(frame, ExpectedAck::Entry { path: "unit" })
            .unwrap();
    }
    window.finish().unwrap();
    assert_eq!(peer.reads_at_send, [0, 1, 2]);
    assert_eq!(peer.peak, MAX_IN_FLIGHT_BYTES);
    assert_eq!((peer.writes, peer.reads, peer.bytes), (3, 3, 0));
}

#[test]
fn every_sliding_ack_failure_stops_credit_and_the_final_drain() {
    const CONTROLS: usize = 13;
    for failed_ack in 1..=CONTROLS {
        let mut peer = EchoPeer {
            corrupt_ack: Some(failed_ack),
            ..EchoPeer::default()
        };
        let mut window = Some(UploadWindow::new(&mut peer, 0, [0x11; 32]));
        for _ in 0..CONTROLS {
            if window
                .as_mut()
                .unwrap()
                .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
                .is_err()
            {
                assert!(
                    window
                        .as_mut()
                        .unwrap()
                        .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
                        .is_err()
                );
                assert!(window.take().unwrap().finish().is_err());
                break;
            }
        }
        if let Some(window) = window {
            // Exercise errors in the tail as well as while refilling. A
            // complete set of sent controls is not a completed transfer.
            assert!(window.finish().is_err());
        }
        assert_eq!(peer.reads, failed_ack);
        assert_eq!(
            peer.writes,
            (CHUNK_WINDOW + failed_ack - 1).min(CONTROLS),
            "a failed ACK cannot replenish a slot or restart I/O"
        );
        assert!(peer.peak <= MAX_IN_FLIGHT_BYTES);
    }
}

#[test]
fn dropping_an_unfinished_window_neither_accepts_nor_retries_its_tail() {
    for controls in 0..CHUNK_WINDOW {
        let mut peer = EchoPeer::default();
        {
            let mut window = UploadWindow::new(&mut peer, 0, [0x11; 32]);
            for _ in 0..controls {
                window
                    .queue(&metadata_frame(1), ExpectedAck::Entry { path: "unit" })
                    .unwrap();
            }
        }
        assert_eq!((peer.writes, peer.reads), (controls, 0));
        assert_eq!(peer.replies.len(), controls);
    }
    let mut peer = EchoPeer::default();
    UploadWindow::new(&mut peer, 0, [0x11; 32])
        .finish()
        .unwrap();
    assert_eq!((peer.writes, peer.reads, peer.bytes), (0, 0, 0));
}

// Instrument the production sender against ReceiverPeer's real retained tree.
// Faults alter only transport replies; they never stand in for filesystem work.
struct ManifestPeer {
    receiver: ReceiverPeer,
    attempted: usize,
    acks: usize,
    depths: Vec<usize>,
    pending_bytes: VecDeque<usize>,
    in_flight_bytes: usize,
    peak_bytes: usize,
    fault: Option<(usize, &'static str)>,
    failed_send: Option<usize>,
    cancel_after_ack: Option<usize>,
    previous: Option<Value>,
    prefix_hints: Option<BTreeMap<String, (u64, [u8; 32])>>,
}

impl ManifestPeer {
    fn new() -> Self {
        let mut receiver = ReceiverPeer::new();
        receiver.file_reuse_enabled = true;
        Self {
            receiver,
            attempted: 0,
            acks: 0,
            depths: Vec::new(),
            pending_bytes: VecDeque::new(),
            in_flight_bytes: 0,
            peak_bytes: 0,
            fault: None,
            failed_send: None,
            cancel_after_ack: None,
            previous: None,
            prefix_hints: None,
        }
    }

    fn assert_stopped_before_sealing(&self) {
        assert!(!self.receiver.manifest_sealed);
        assert!(self.receiver.sealed.is_none());
        assert!(self.receiver.sent.iter().all(|frame| !matches!(
            frame["kind"].as_str(),
            Some(
                "toolchain-file-manifest-seal"
                    | "toolchain-entry"
                    | "toolchain-chunk"
                    | "toolchain-seal"
                    | "canonical-exec"
            )
        )));
    }
}

impl WorkerPeer for ManifestPeer {
    fn checkpoint(&mut self) -> io::Result<()> {
        if self
            .cancel_after_ack
            .is_some_and(|limit| self.acks >= limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "cancelled manifest upload",
            ));
        }
        Ok(())
    }

    fn send(&mut self, frame: &Value) -> io::Result<()> {
        match frame["kind"].as_str().unwrap() {
            "toolchain-file-manifest" => {
                self.attempted += 1;
                if self.failed_send == Some(self.attempted) {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "partial manifest write",
                    ));
                }
                let bytes = serde_json::to_vec(frame)?.len() + 1;
                self.pending_bytes.push_back(bytes);
                self.in_flight_bytes += bytes;
                self.peak_bytes = self.peak_bytes.max(self.in_flight_bytes);
                assert!(self.pending_bytes.len() <= CHUNK_WINDOW);
                assert!(self.in_flight_bytes <= MAX_IN_FLIGHT_BYTES);
            }
            "toolchain-file-manifest-seal" => {
                assert!(self.pending_bytes.is_empty());
                assert_eq!(self.in_flight_bytes, 0);
                assert_eq!(self.acks, self.attempted);
                assert!(self.receiver.replies.is_empty());
            }
            _ => {}
        }
        self.receiver.send(frame)
    }

    fn receive(&mut self) -> io::Result<Value> {
        let mut reply = self.receiver.receive()?;
        if reply["kind"] != "toolchain-file-manifest-accepted" {
            return Ok(reply);
        }
        self.acks += 1;
        self.depths.push(self.pending_bytes.len());
        self.in_flight_bytes -= self.pending_bytes.pop_front().unwrap();
        if let Some(hints) = &self.prefix_hints {
            let prefixes = reply["missing"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|path| {
                    let path = path.as_str().unwrap();
                    hints.get(path).map(|(offset, digest)| {
                        json!({"path":path, "offset":offset, "sha256":hex(digest)})
                    })
                })
                .collect::<Vec<_>>();
            reply["prefixes"] = json!(prefixes);
        }
        if let Some((ack, fault)) = self.fault
            && ack == self.acks
        {
            match fault {
                "request" => reply["request_id"] = json!(999),
                "identity" => reply["sha256"] = json!("ab".repeat(32)),
                "kind" => reply["kind"] = json!("toolchain-file-manifest-ready"),
                "extra" => reply["unexpected"] = json!(true),
                "offset" => reply["next_offset"] = json!(0),
                "duplicate" => reply = self.previous.clone().unwrap(),
                "foreign-page" => {
                    let first = self
                        .receiver
                        .sent
                        .iter()
                        .find(|frame| frame["kind"] == "toolchain-file-manifest")
                        .unwrap();
                    reply["missing"] = json!([first["files"][0]["path"]]);
                }
                "duplicate-path" => {
                    let path = reply["missing"][0].clone();
                    reply["missing"] = json!([path, path]);
                }
                "missing-type" => reply["missing"] = json!([true]),
                "missing-absent" => {
                    reply.as_object_mut().unwrap().remove("missing");
                }
                "oversized" => {
                    reply["missing"] = json!(["x".repeat(MAX_TOOLCHAIN_FILE_PAGE_BYTES)])
                }
                "foreign-prefix" => {
                    let first = self
                        .receiver
                        .sent
                        .iter()
                        .find(|frame| frame["kind"] == "toolchain-file-manifest")
                        .unwrap();
                    reply["prefixes"] = json!([{"path":first["files"][0]["path"],
                        "offset":1, "sha256":"00".repeat(32)}]);
                }
                "lost" => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "lost manifest acknowledgment",
                    ));
                }
                _ => panic!("unknown manifest fault"),
            }
        }
        self.previous = Some(reply.clone());
        Ok(reply)
    }
}

#[test]
fn manifest_pages_refill_one_slot_and_drain_before_any_tree_entry() {
    let root = crate::test_util::private_tempdir();
    let count = MAX_TOOLCHAIN_FILE_PAGE_ENTRIES * (CHUNK_WINDOW + 1) + 7;
    let (upload, request) = empty_files(root.path(), count);
    let mut peer = ManifestPeer::new();
    upload.transmit(&mut peer, &request, false, true).unwrap();
    let pages = count.div_ceil(MAX_TOOLCHAIN_FILE_PAGE_ENTRIES);
    let full_reads = pages - CHUNK_WINDOW + 1;
    assert_eq!(peer.attempted, pages);
    assert_eq!(peer.depths[..full_reads], vec![CHUNK_WINDOW; full_reads]);
    assert_eq!(
        peer.depths[full_reads..],
        (1..CHUNK_WINDOW).rev().collect::<Vec<_>>()
    );
    assert_eq!(peer.acks, pages);
    assert!(peer.pending_bytes.is_empty());
    assert_eq!(peer.in_flight_bytes, 0);
    let sealed = peer.receiver.sealed.as_ref().unwrap();
    sealed.verify(|| false).unwrap();
    assert_eq!(sealed.identity(), upload.prepared.identity());
    assert_eq!(
        sealed.entries().unwrap(),
        upload.prepared.entries().unwrap()
    );
    assert!(peer.receiver.replies.is_empty());
}

#[test]
fn malformed_pipelined_manifest_replies_cannot_release_credit_or_publish() {
    let root = crate::test_util::private_tempdir();
    let (upload, request) = empty_files(
        root.path(),
        MAX_TOOLCHAIN_FILE_PAGE_ENTRIES * (CHUNK_WINDOW + 1) + 7,
    );
    for fault in [
        "request",
        "identity",
        "kind",
        "extra",
        "offset",
        "duplicate",
        "foreign-page",
        "duplicate-path",
        "missing-type",
        "missing-absent",
        "oversized",
    ] {
        let mut peer = ManifestPeer::new();
        peer.fault = Some((2, fault));
        assert!(
            upload.transmit(&mut peer, &request, false, true).is_err(),
            "{fault}"
        );
        assert_eq!(peer.acks, 2, "{fault}");
        assert_eq!(peer.attempted, CHUNK_WINDOW + 1, "{fault}");
        peer.assert_stopped_before_sealing();
    }
}

#[test]
fn every_manifest_ack_loss_including_the_final_tail_stops_the_transfer() {
    let root = crate::test_util::private_tempdir();
    let count = MAX_TOOLCHAIN_FILE_PAGE_ENTRIES * (CHUNK_WINDOW + 1) + 7;
    let (upload, request) = empty_files(root.path(), count);
    let pages = count.div_ceil(MAX_TOOLCHAIN_FILE_PAGE_ENTRIES);
    for failed_ack in 1..=pages {
        let mut peer = ManifestPeer::new();
        peer.fault = Some((failed_ack, "lost"));
        assert_eq!(
            upload
                .transmit(&mut peer, &request, false, true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(peer.acks, failed_ack);
        assert_eq!(peer.attempted, (CHUNK_WINDOW + failed_ack - 1).min(pages));
        peer.assert_stopped_before_sealing();
    }
}

#[test]
fn partial_manifest_writes_and_cancellation_never_drain_or_retry() {
    let root = crate::test_util::private_tempdir();
    let (upload, request) = empty_files(
        root.path(),
        MAX_TOOLCHAIN_FILE_PAGE_ENTRIES * (CHUNK_WINDOW + 1) + 7,
    );
    let mut failed = ManifestPeer::new();
    failed.failed_send = Some(3);
    assert_eq!(
        upload
            .transmit(&mut failed, &request, false, true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!((failed.attempted, failed.acks), (3, 0));
    assert_eq!(failed.receiver.replies.len(), 2);
    failed.assert_stopped_before_sealing();

    let mut cancelled = ManifestPeer::new();
    cancelled.cancel_after_ack = Some(1);
    assert_eq!(
        upload
            .transmit(&mut cancelled, &request, false, true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!((cancelled.attempted, cancelled.acks), (CHUNK_WINDOW, 1));
    assert_eq!(cancelled.receiver.replies.len(), CHUNK_WINDOW - 1);
    cancelled.assert_stopped_before_sealing();
}

#[test]
fn empty_manifest_and_short_windows_still_seal_the_exact_tree() {
    for count in [0, 1, MAX_TOOLCHAIN_FILE_PAGE_ENTRIES + 1] {
        let root = crate::test_util::private_tempdir();
        let (upload, request) = empty_files(root.path(), count);
        let mut peer = ManifestPeer::new();
        upload.transmit(&mut peer, &request, false, true).unwrap();
        let pages = count.div_ceil(MAX_TOOLCHAIN_FILE_PAGE_ENTRIES);
        assert_eq!(peer.attempted, pages);
        assert_eq!(peer.depths, (1..=pages).rev().collect::<Vec<_>>());
        assert!(peer.receiver.manifest_sealed);
        let sealed = peer.receiver.sealed.as_ref().unwrap();
        sealed.verify(|| false).unwrap();
        assert_eq!(sealed.identity(), upload.prepared.identity());
        assert!(peer.receiver.replies.is_empty());
    }
}

#[test]
fn escaped_manifest_pages_obey_the_newline_inclusive_window() {
    let root = crate::test_util::private_tempdir();
    let source = root.path().join("source");
    let component = "quoted\"".repeat(30);
    let directory = source.join(&component).join(&component).join(&component);
    fs::create_dir_all(&directory).unwrap();
    for index in 0..2048 {
        fs::write(directory.join(format!("file-{index:04}")), []).unwrap();
    }
    let retained = capture_toolchain(
        &source,
        &root.path().join("retained"),
        None,
        &ToolchainLimits::default(),
        || false,
    )
    .unwrap();
    let request = json!({"kind":"canonical-exec", "request_id":0,
        "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(retained.identity())});
    let upload = ToolchainUpload::new(retained, &request).unwrap();
    let mut peer = ManifestPeer::new();
    upload.transmit(&mut peer, &request, false, true).unwrap();
    assert!(peer.attempted > CHUNK_WINDOW);
    assert!(peer.peak_bytes > MAX_IN_FLIGHT_BYTES / 2);
    assert!(peer.peak_bytes <= MAX_IN_FLIGHT_BYTES);
    assert!(peer.depths.iter().all(|depth| *depth <= CHUNK_WINDOW));
    assert_eq!(peer.acks, peer.attempted);
    assert_eq!(peer.in_flight_bytes, 0);
    let sealed = peer.receiver.sealed.as_ref().unwrap();
    sealed.verify(|| false).unwrap();
    assert_eq!(sealed.identity(), upload.prepared.identity());
}

#[test]
fn pipelined_prefix_hints_stay_page_local_and_are_hashed_before_resuming() {
    let root = crate::test_util::private_tempdir();
    let source = root.path().join("source");
    fs::create_dir(&source).unwrap();
    let count = MAX_TOOLCHAIN_FILE_PAGE_ENTRIES + 1;
    for index in 0..count {
        fs::write(source.join(format!("file-{index:04}")), b"compiler").unwrap();
    }
    let retained = capture_toolchain(
        &source,
        &root.path().join("retained"),
        None,
        &ToolchainLimits::default(),
        || false,
    )
    .unwrap();
    let request = json!({"kind":"canonical-exec", "request_id":0,
        "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(retained.identity())});
    let upload = ToolchainUpload::new(retained, &request).unwrap();
    for fault in [None, Some((2, "foreign-prefix"))] {
        let mut peer = ManifestPeer::new();
        peer.fault = fault;
        let expected: [u8; 32] = Sha256::digest(b"comp").into();
        peer.prefix_hints = Some(BTreeMap::from([
            ("file-0000".to_owned(), (4, expected)),
            ("file-0001".to_owned(), (4, [0_u8; 32])),
            (format!("file-{:04}", count - 1), (4, expected)),
        ]));
        // Exercise manifest admission only: the untrusted remote hints do not
        // claim that this fixture retained prefixes or executed a compiler.
        peer.send(&json!({"kind":"toolchain-begin", "request_id":0,
            "identity":toolchain_identity_value(upload.prepared.identity()),
            "entries":upload.entries.len()}))
            .unwrap();
        peer.receive().unwrap();
        let result = upload.transmit_file_manifest(&mut peer, 0, true);
        assert_eq!(peer.depths, [2, 1]);
        if fault.is_some() {
            assert!(result.is_err());
            peer.assert_stopped_before_sealing();
        } else {
            let resumes = result.unwrap();
            assert_eq!(resumes["file-0000"].offset, 4);
            assert_eq!(resumes["file-0001"].offset, 0);
            assert_eq!(resumes[&format!("file-{:04}", count - 1)].offset, 4);
            assert_eq!(resumes.len(), count);
            assert!(peer.receiver.manifest_sealed);
            assert!(peer.receiver.replies.is_empty());
        }
    }
}

#[test]
fn four_full_manifest_pages_drain_before_the_fourth_framing_newline() {
    let root = crate::test_util::private_tempdir();
    let source = root.path().join("source");
    fs::create_dir(&source).unwrap();
    for page in 0..CHUNK_WINDOW {
        for entry in 0..MAX_TOOLCHAIN_FILE_PAGE_ENTRIES {
            let index = page * MAX_TOOLCHAIN_FILE_PAGE_ENTRIES + entry;
            let short_entries = if page == 0 { 146 } else { 149 };
            let name_len = if entry < short_entries { 138 } else { 139 };
            let prefix = format!("file-{index:04}-");
            let name = format!("{prefix}{}", "x".repeat(name_len - prefix.len()));
            fs::write(source.join(name), []).unwrap();
        }
    }
    let retained = capture_toolchain(
        &source,
        &root.path().join("retained"),
        None,
        &ToolchainLimits::default(),
        || false,
    )
    .unwrap();
    let request = json!({"kind":"canonical-exec", "request_id":0,
        "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(retained.identity())});
    let upload = ToolchainUpload::new(retained, &request).unwrap();
    let mut peer = ManifestPeer::new();
    upload.transmit(&mut peer, &request, false, true).unwrap();
    let pages = peer
        .receiver
        .sent
        .iter()
        .filter(|frame| frame["kind"] == "toolchain-file-manifest")
        .collect::<Vec<_>>();
    assert_eq!(pages.len(), CHUNK_WINDOW);
    for page in pages {
        assert_eq!(
            page["files"].as_array().unwrap().len(),
            MAX_TOOLCHAIN_FILE_PAGE_ENTRIES
        );
        assert_eq!(
            serde_json::to_vec(page).unwrap().len(),
            MAX_TOOLCHAIN_FILE_PAGE_BYTES
        );
    }
    // JSON bodies alone fit exactly 1 MiB. Their framing newlines do not.
    assert_eq!(peer.depths, [3, 3, 2, 1]);
    assert_eq!(peer.peak_bytes, 3 * (MAX_TOOLCHAIN_FILE_PAGE_BYTES + 1));
    assert_eq!(peer.in_flight_bytes, 0);
    let sealed = peer.receiver.sealed.as_ref().unwrap();
    sealed.verify(|| false).unwrap();
    assert_eq!(sealed.identity(), upload.prepared.identity());
    assert!(peer.receiver.replies.is_empty());
}
