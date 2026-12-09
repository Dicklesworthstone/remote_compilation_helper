//! Complete, byte-exact diagnostic snapshots owned by one worker session.
//!
//! A drain's resident head is not present in its spill file. Retain BOTH in
//! private anonymous files before dropping the drain, hashing the same bytes
//! that will be returned. Retrieval never reopens a caller-supplied path or a
//! mutable spill name. Closing the owning files releases these scratch copies;
//! they are not durable CAS publications or reconnect-resumption records.

use rabs_asupersync::stream_drain::LaneDrain;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Maximum raw bytes in one retrieval response (hex encoding doubles this).
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;
/// Worker-local cap per retained stream. Oversize capture refuses, never truncates.
pub const MAX_RETAINED_STREAM_BYTES: u64 = 1024 * 1024 * 1024;

/// An immutable complete stream. The writable file handle is private; consumers
/// can only inspect its committed length/digest and read bounded byte ranges.
#[derive(Debug)]
pub struct CapturedStream {
    file: File,
    bytes: CapturedRange,
}

/// One bounded range retained by descriptor for a session-owned I/O task.
/// Preparing it never reads file contents or reopens a path. The immutable
/// snapshot and its full-file identity remain owned through the final read.
#[derive(Debug)]
pub struct PreparedChunk {
    file: File,
    position: u64,
    count: usize,
    offset: u64,
    total_bytes: u64,
    sha256: String,
}

impl PreparedChunk {
    /// Read and encode on the blocking I/O owner, never the control reactor.
    /// The caller supplies only routing fields; all range/digest fields come
    /// from the retained snapshot, including the valid empty range at EOF.
    pub fn read_frame(self, mut frame: serde_json::Value) -> io::Result<String> {
        if !frame.is_object() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk routing must be an object",
            ));
        }
        let bytes = read_range(&self.file, self.position, self.count)?;
        let next_offset = self.offset + bytes.len() as u64;
        frame["offset"] = serde_json::json!(self.offset);
        frame["next_offset"] = serde_json::json!(next_offset);
        frame["total_bytes"] = serde_json::json!(self.total_bytes);
        frame["eof"] = serde_json::json!(next_offset == self.total_bytes);
        frame["sha256"] = serde_json::json!(self.sha256);
        frame["chunk_sha256"] = serde_json::json!(crate::session::sha256_hex(&bytes));
        frame["data_hex"] = serde_json::json!(rabs_protocol::raw_bytes::encode_hex(&bytes));
        serde_json::to_string(&frame).map_err(io::Error::other)
    }
}

fn read_range(file: &File, mut position: u64, count: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; count];
    let mut filled = 0;
    while filled < bytes.len() {
        // A duplicated descriptor may share its cursor with the capture owner.
        // Every operation therefore names its own offset, never seek + read.
        #[cfg(unix)]
        let result = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut bytes[filled..], position)
        };
        #[cfg(windows)]
        let result = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut bytes[filled..], position)
        };
        #[cfg(not(any(unix, windows)))]
        let result: io::Result<usize> = Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "positioned output reads are unavailable",
        ));
        match result {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "retained output range was truncated",
                ));
            }
            Ok(read) => {
                filled += read;
                position += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
}

/// One immutable extent in a private snapshot. Artifact bundles append multiple
/// extents to a single anonymous file, then expose only per-extent reads.
#[derive(Debug)]
pub(crate) struct CapturedRange {
    start: u64,
    len: u64,
    sha256: String,
}

pub(crate) fn snapshot_file(directory: &Path) -> io::Result<File> {
    let file = tempfile::tempfile_in(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

impl CapturedRange {
    pub(crate) fn append(file: &mut File, mut reader: impl Read, len: u64) -> io::Result<Self> {
        if len > MAX_RETAINED_STREAM_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "output retention limit exceeded",
            ));
        }
        let start = file.seek(SeekFrom::End(0))?;
        let mut hasher = Sha256::new();
        let mut remaining = len;
        let mut buffer = [0_u8; MAX_OUTPUT_CHUNK_BYTES];
        while remaining != 0 {
            let take = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| io::Error::other("output length does not fit a chunk"))?;
            reader.read_exact(&mut buffer[..take])?;
            file.write_all(&buffer[..take])?;
            hasher.update(&buffer[..take]);
            remaining -= take as u64;
        }
        // read_exact retries Interrupted. A single extra byte proves that the
        // supplied receipt is not the complete stream, including len == 0.
        match reader.read_exact(&mut buffer[..1]) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(error),
            Ok(()) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "output exceeds its receipt",
                ));
            }
        }
        file.flush()?;
        let sha256 = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self { start, len, sha256 })
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    fn range(&self, offset: u64, max_bytes: usize) -> io::Result<(u64, usize)> {
        if offset > self.len || max_bytes == 0 || max_bytes > MAX_OUTPUT_CHUNK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid output range",
            ));
        }
        let count = usize::try_from((self.len - offset).min(max_bytes as u64))
            .map_err(|_| io::Error::other("output range does not fit a chunk"))?;
        let position = self
            .start
            .checked_add(offset)
            .ok_or_else(|| io::Error::other("output range position overflow"))?;
        position
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("output range end overflow"))?;
        Ok((position, count))
    }

    pub(crate) fn read_chunk(
        &self,
        file: &mut File,
        offset: u64,
        max_bytes: usize,
    ) -> io::Result<Vec<u8>> {
        let (position, count) = self.range(offset, max_bytes)?;
        read_range(file, position, count)
    }

    pub(crate) fn prepare_chunk(
        &self,
        file: &File,
        offset: u64,
        max_bytes: usize,
    ) -> io::Result<PreparedChunk> {
        let (position, count) = self.range(offset, max_bytes)?;
        Ok(PreparedChunk {
            file: file.try_clone()?,
            position,
            count,
            offset,
            total_bytes: self.len,
            sha256: self.sha256.clone(),
        })
    }
}

impl CapturedStream {
    /// Copy exactly `len` bytes and refuse early EOF, surplus bytes or an
    /// excessive claim. Memory use is one fixed-size copy buffer. Call from
    /// the blocking execution owner, never the async control reactor.
    pub fn from_reader(reader: impl Read, len: u64) -> io::Result<Self> {
        Self::from_reader_in(reader, len, &std::env::temp_dir())
    }

    /// Retain a private anonymous copy on the owner's selected storage. The
    /// directory must already exist; a failed allocation never falls back to
    /// ambient temporary storage. Closing the snapshot releases its bytes.
    pub fn from_reader_in(reader: impl Read, len: u64, directory: &Path) -> io::Result<Self> {
        let mut file = snapshot_file(directory)?;
        let bytes = CapturedRange::append(&mut file, reader, len)?;
        Ok(Self { file, bytes })
    }

    /// Snapshot the actual resident prefix followed by the entire spill tail.
    /// Recorded lengths must agree before a snapshot can become readable.
    pub fn from_lane(lane: &LaneDrain) -> io::Result<Self> {
        Self::from_lane_in(lane, &std::env::temp_dir())
    }

    /// Preserve both drain tiers on the selected storage, including a fully
    /// resident stream that never created a spill file of its own.
    pub fn from_lane_in(lane: &LaneDrain, directory: &Path) -> io::Result<Self> {
        let expected = (lane.resident().len() as u64)
            .checked_add(lane.spilled_bytes())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "output length overflow"))?;
        if expected != lane.total_bytes() || expected > MAX_RETAINED_STREAM_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid output capture length",
            ));
        }
        // Retain the drain's descriptor through the entire handoff. A matching
        // pathname and length are not proof of the bytes the compiler emitted.
        Self::from_reader_in(lane.reader()?, expected, directory)
    }

    /// Exact original stream length, including both drain tiers.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.bytes.len()
    }

    /// Whether the compiler wrote no bytes on this stream.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// SHA-256 of the immutable snapshot, not of a later reopened spill file.
    #[must_use]
    pub fn sha256(&self) -> &str {
        self.bytes.sha256()
    }

    /// Retain a bounded range for a blocking I/O owner without reading it.
    /// A later drop of the capture cannot revoke this descriptor's inode.
    pub fn prepare_chunk(&self, offset: u64, max_bytes: usize) -> io::Result<PreparedChunk> {
        self.bytes.prepare_chunk(&self.file, offset, max_bytes)
    }

    /// Read a replayable range. Offset at EOF is a valid empty final chunk;
    /// offset beyond EOF, zero size and oversize requests are refusals. No
    /// offset-plus-length arithmetic can wrap and no read allocates past the cap.
    pub fn read_chunk(&mut self, offset: u64, max_bytes: usize) -> io::Result<Vec<u8>> {
        self.bytes.read_chunk(&mut self.file, offset, max_bytes)
    }
}

/// The two separately identified streams from the same completed execution.
#[derive(Debug)]
pub struct CapturedOutputs {
    /// Complete standard output.
    pub stdout: CapturedStream,
    /// Complete standard error.
    pub stderr: CapturedStream,
}

impl CapturedOutputs {
    /// Capture all-or-nothing: a failed stderr capture drops the stdout scratch
    /// snapshot too. Original drain spill files are left intact for diagnosis.
    pub fn from_lanes(stdout: &LaneDrain, stderr: &LaneDrain) -> io::Result<Self> {
        Self::from_lanes_in(stdout, stderr, &std::env::temp_dir())
    }

    /// Capture both streams on the same execution-owned storage. Anonymous
    /// files outlive the directory owner without reopening its mutable names.
    pub fn from_lanes_in(
        stdout: &LaneDrain,
        stderr: &LaneDrain,
        directory: &Path,
    ) -> io::Result<Self> {
        Ok(Self {
            stdout: CapturedStream::from_lane_in(stdout, directory)?,
            stderr: CapturedStream::from_lane_in(stderr, directory)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn real_spilled_output() -> (tempfile::TempDir, LaneDrain) {
        use rabs_asupersync::stream_drain::{DrainLimits, join_lane, spawn_lanes};
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("sh")
            .args(["-c", "printf 'A\\000\\377B'"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (lane, other) = spawn_lanes(
            &mut child,
            &DrainLimits {
                resident_bound: 2,
                spill_dir: dir.path().to_path_buf(),
            },
        );
        assert!(other.is_none());
        assert!(child.wait().unwrap().success());
        (dir, join_lane(lane.unwrap()).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn equal_length_path_replacement_cannot_change_the_offered_bytes() {
        for link in [false, true] {
            let (dir, lane) = real_spilled_output();
            let path = &lane.spill().unwrap().path;
            std::fs::rename(path, dir.path().join("original-spill")).unwrap();
            if link {
                let other = dir.path().join("unrelated");
                std::fs::write(&other, b"XY").unwrap();
                std::os::unix::fs::symlink(&other, path).unwrap();
            } else {
                std::fs::write(path, b"XY").unwrap();
            }
            // Some filesystems change ctime on rename: conservative refusal is
            // allowed, but successful capture must contain the ORIGINAL bytes.
            if let Ok(mut captured) = CapturedStream::from_lane(&lane) {
                assert_eq!(captured.read_chunk(0, 10).unwrap(), b"A\0\xffB");
                assert_eq!(captured.sha256(), crate::session::sha256_hex(b"A\0\xffB"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn same_size_spill_rewrite_is_not_new_compiler_output() {
        let (_dir, lane) = real_spilled_output();
        let path = &lane.spill().unwrap().path;
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        std::fs::write(path, b"XY").unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert!(CapturedStream::from_lane(&lane).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_worker_captures_each_hash_and_retain_the_complete_stream() {
        let (_dir, lane) = real_spilled_output();
        let lane = std::sync::Arc::new(lane);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let lane = std::sync::Arc::clone(&lane);
                std::thread::spawn(move || CapturedStream::from_lane(&lane).unwrap())
            })
            .collect();
        for thread in threads {
            let mut captured = thread.join().unwrap();
            assert_eq!(captured.read_chunk(0, 10).unwrap(), b"A\0\xffB");
            assert_eq!(captured.sha256(), crate::session::sha256_hex(b"A\0\xffB"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn selected_storage_keeps_private_anonymous_bytes_after_its_owner_drops() {
        let root = tempfile::tempdir().unwrap();
        let bytes = b"snapshot\0\xff";
        let mut stream =
            CapturedStream::from_reader_in(&bytes[..], bytes.len() as u64, root.path()).unwrap();
        assert!(std::fs::read_dir(root.path()).unwrap().next().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = stream.file.metadata().unwrap();
            assert_eq!(metadata.nlink(), 0);
            assert_eq!(metadata.permissions().mode() & 0o077, 0);
        }
        drop(root);
        assert_eq!(stream.read_chunk(0, bytes.len()).unwrap(), bytes);
        assert_eq!(stream.sha256(), crate::session::sha256_hex(bytes));
    }

    #[test]
    fn selected_storage_failure_never_falls_back_to_ambient_storage() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("not-a-directory");
        std::fs::write(&file, b"owned").unwrap();
        for directory in [file, root.path().join("missing")] {
            assert!(CapturedStream::from_reader_in(&b"x"[..], 1, &directory).is_err());
            assert!(CapturedStream::from_reader_in(io::empty(), 0, &directory).is_err());
        }
    }

    #[test]
    fn binary_ranges_are_replayable_bounded_and_hash_the_complete_stream() {
        let bytes: Vec<u8> = (0..MAX_OUTPUT_CHUNK_BYTES * 2 + 13)
            .map(|i| (i % 256) as u8)
            .collect();
        let mut stream = CapturedStream::from_reader(bytes.as_slice(), bytes.len() as u64).unwrap();
        assert_eq!(stream.sha256(), crate::session::sha256_hex(&bytes));
        let first = stream.read_chunk(0, MAX_OUTPUT_CHUNK_BYTES).unwrap();
        assert_eq!(first.len(), MAX_OUTPUT_CHUNK_BYTES);
        assert_eq!(stream.read_chunk(0, MAX_OUTPUT_CHUNK_BYTES).unwrap(), first);
        let mut restored = first;
        while (restored.len() as u64) < stream.len() {
            restored.extend(
                stream
                    .read_chunk(restored.len() as u64, MAX_OUTPUT_CHUNK_BYTES)
                    .unwrap(),
            );
        }
        assert_eq!(restored, bytes);
        assert!(stream.read_chunk(stream.len(), 1).unwrap().is_empty());
        for (offset, size) in [(0, 0), (0, MAX_OUTPUT_CHUNK_BYTES + 1), (u64::MAX, 1)] {
            assert_eq!(
                stream.read_chunk(offset, size).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn prepared_ranges_keep_exact_bytes_after_capture_drop_and_cursor_changes() {
        let bytes: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(2 * MAX_OUTPUT_CHUNK_BYTES + 37)
            .collect();
        let mut stream = CapturedStream::from_reader(bytes.as_slice(), bytes.len() as u64).unwrap();
        let first = stream.prepare_chunk(19, MAX_OUTPUT_CHUNK_BYTES).unwrap();
        let second = stream
            .prepare_chunk(MAX_OUTPUT_CHUNK_BYTES as u64 + 7, 23)
            .unwrap();
        let empty = stream.prepare_chunk(bytes.len() as u64, 1).unwrap();
        // The original owner and all duplicate handles may share a cursor.
        stream.file.seek(SeekFrom::Start(113)).unwrap();
        assert_eq!(stream.read_chunk(3, 4).unwrap(), bytes[3..7]);
        drop(stream);
        let read = |chunk: PreparedChunk| {
            std::thread::spawn(move || {
                let frame = chunk
                    .read_frame(serde_json::json!({
                        "kind":"output-chunk", "request_id":42, "stream":"stdout"
                    }))
                    .unwrap();
                serde_json::from_str::<serde_json::Value>(&frame).unwrap()
            })
        };
        let first = read(first);
        let second = read(second);
        for (frame, offset, count) in [
            (first.join().unwrap(), 19, MAX_OUTPUT_CHUNK_BYTES),
            (second.join().unwrap(), MAX_OUTPUT_CHUNK_BYTES + 7, 23),
            (read(empty).join().unwrap(), bytes.len(), 0),
        ] {
            let expected = &bytes[offset..offset + count];
            assert_eq!(frame["offset"], offset);
            assert_eq!(frame["next_offset"], offset + count);
            assert_eq!(frame["total_bytes"], bytes.len());
            assert_eq!(frame["eof"], offset + count == bytes.len());
            assert_eq!(
                frame["data_hex"],
                rabs_protocol::raw_bytes::encode_hex(expected)
            );
            assert_eq!(frame["chunk_sha256"], crate::session::sha256_hex(expected));
            assert_eq!(frame["sha256"], crate::session::sha256_hex(&bytes));
            assert_eq!(frame["request_id"], 42);
        }
    }

    #[test]
    fn prepared_ranges_validate_before_io_and_refuse_a_truncated_snapshot() {
        let stream = CapturedStream::from_reader(&b"original bytes"[..], 14).unwrap();
        for (offset, size) in [(0, 0), (0, MAX_OUTPUT_CHUNK_BYTES + 1), (15, 1)] {
            assert_eq!(
                stream.prepare_chunk(offset, size).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let pending = stream.prepare_chunk(3, 10).unwrap();
        stream.file.set_len(5).unwrap();
        let error = pending
            .read_frame(serde_json::json!({"kind":"output-chunk", "request_id":9}))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn empty_is_explicit_and_receipt_mismatches_never_become_partial_success() {
        let mut empty = CapturedStream::from_reader(&b""[..], 0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.sha256(), crate::session::sha256_hex(b""));
        assert!(empty.read_chunk(0, 1).unwrap().is_empty());
        assert_eq!(
            CapturedStream::from_reader(&b"x"[..], 2)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            CapturedStream::from_reader(&b"xy"[..], 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(CapturedStream::from_reader(&b"x"[..], 0).is_err());
        assert!(CapturedStream::from_reader(io::empty(), MAX_RETAINED_STREAM_BYTES + 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn actual_drain_heads_and_spills_survive_spill_replacement() {
        use rabs_asupersync::stream_drain::{DrainLimits, join_lane, spawn_lanes};
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("sh")
            .args(["-c", "printf 'A\\000\\377B'; printf 'err\\n' >&2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdout, stderr) = spawn_lanes(
            &mut child,
            &DrainLimits {
                resident_bound: 2,
                spill_dir: dir.path().to_path_buf(),
            },
        );
        assert!(child.wait().unwrap().success());
        let stdout = join_lane(stdout.unwrap()).unwrap();
        let stderr = join_lane(stderr.unwrap()).unwrap();
        let unavailable = dir.path().join("missing");
        assert!(CapturedOutputs::from_lanes_in(&stdout, &stderr, &unavailable).is_err());
        let mut captured = CapturedOutputs::from_lanes_in(&stdout, &stderr, dir.path()).unwrap();
        std::fs::write(&stdout.spill().unwrap().path, b"replaced").unwrap();
        std::fs::write(&stderr.spill().unwrap().path, b"replaced").unwrap();
        assert_eq!(captured.stdout.read_chunk(0, 10).unwrap(), b"A\0\xffB");
        assert_eq!(captured.stderr.read_chunk(0, 10).unwrap(), b"err\n");
        assert_eq!(
            captured.stdout.sha256(),
            crate::session::sha256_hex(b"A\0\xffB")
        );
        assert!(CapturedOutputs::from_lanes_in(&stdout, &stderr, dir.path()).is_err());
    }
}
