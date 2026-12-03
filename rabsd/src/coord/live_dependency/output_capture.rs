//! Bounded-memory capture of native compiler outputs into the existing CAS.
//!
//! Copy and hash before taking the metadata mutex. The private staging file
//! owns the captured bytes; close its writable descriptor before publication.
//! The existing CAS publisher supplies fsync, no-clobber installation and
//! collision handling. The attempt's capture pin is installed under the same
//! mutex as the durable location. None of this publishes an action result.

use super::{CapturePins, KnownOutput};
use crate::edge::live_facts::FileSig;
use crate::janitor::store::LiveCas;
use rabs_cas::blob_store::{
    DurabilityPolicy, RawTargetObservation, publish_staged_with_observation,
};
use rabs_cas::digest_set::{DigestRequest, StreamingObjectWriter};
use rabs_protocol::result_identity::TypedDigest;
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const COPY_BUFFER_BYTES: usize = 64 * 1024;

fn regular_signature(metadata: &Metadata) -> io::Result<FileSig> {
    if !metadata.is_file() {
        return Err(io::Error::other("compiler output is not a regular file"));
    }
    Ok(FileSig::of(metadata))
}

fn signature(path: &Path) -> io::Result<FileSig> {
    regular_signature(&std::fs::symlink_metadata(path)?)
}

/// Bind acquisition to the already observed output generation. A prior lstat
/// does not prevent replacement by a FIFO, symlink or device before open.
/// Reuse the shared no-follow/nonblocking regular-input boundary, then verify
/// both the descriptor and pathname before allocating any private staging.
/// This avoids FIFO rendezvous, not unbounded regular-file/kernel I/O latency.
fn open_observed(source: &Path, before: FileSig, maximum: u64) -> io::Result<File> {
    if before.size() > maximum {
        return Err(io::Error::other("compiler output exceeds the byte bound"));
    }
    let input = rabs_sandbox::regular_input::open(source)?;
    if regular_signature(&input.metadata()?)? != before || signature(source)? != before {
        return Err(io::Error::other("compiler output changed before capture"));
    }
    Ok(input)
}

/// Hash exactly the observed payload, with one extra byte to detect growth.
/// The buffer size and read bound do not depend on the artifact's byte length.
fn copy_exact(
    reader: &mut impl Read,
    writer: &mut impl Write,
    expected: u64,
) -> io::Result<TypedDigest> {
    let mut digest = StreamingObjectWriter::new(DigestRequest::default(), Some(expected));
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut remaining = expected;
    loop {
        // At EOF this asks for one byte, even for an empty artifact. Never
        // truncate an oversized source into a valid expected-size object.
        let limit = usize::try_from(remaining.saturating_add(1).min(buffer.len() as u64))
            .map_err(io::Error::other)?;
        let count = match reader.read(&mut buffer[..limit]) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            if remaining != 0 {
                return Err(io::Error::other("compiler output shrank during capture"));
            }
            break;
        }
        if count as u64 > remaining {
            return Err(io::Error::other("compiler output grew during capture"));
        }
        writer.write_all(&buffer[..count])?;
        digest
            .write(&buffer[..count])
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        remaining -= count as u64;
    }
    Ok(digest
        .finish()
        .map_err(|error| io::Error::other(format!("{error:?}")))?
        .atp_content_id)
}

/// An unpublished private copy; no open writable descriptor survives capture.
/// The source signature describes the exact bytes copied, not a fresh lstat
/// paired with an older digest. TempPath owns only the private staging name.
struct StagedOutput {
    stage: tempfile::TempPath,
    stage_sig: FileSig,
    source: PathBuf,
    source_sig: FileSig,
    digest: TypedDigest,
}

impl StagedOutput {
    fn capture(staging: &Path, source: &Path, maximum: u64) -> io::Result<Self> {
        let before = signature(source)?;
        let mut input = open_observed(source, before, maximum)?;
        let mut temporary = tempfile::Builder::new()
            .prefix("live-output-")
            .tempfile_in(staging)?;
        let digest = copy_exact(&mut input, temporary.as_file_mut(), before.size())?;
        if regular_signature(&input.metadata()?)? != before || signature(source)? != before {
            return Err(io::Error::other("compiler output changed during capture"));
        }
        // Never hardlink the caller's output into CAS. Even the private copy
        // loses its writable handle before the publisher can link it there.
        let mut permissions = temporary.as_file().metadata()?.permissions();
        permissions.set_readonly(true);
        temporary.as_file().set_permissions(permissions)?;
        let stage_sig = regular_signature(&temporary.as_file().metadata()?)?;
        let stage = temporary.into_temp_path();
        let captured = Self {
            stage,
            stage_sig,
            source: source.to_path_buf(),
            source_sig: before,
            digest,
        };
        captured.verify()?;
        Ok(captured)
    }

    fn verify(&self) -> io::Result<()> {
        if signature(&self.source)? != self.source_sig {
            return Err(io::Error::other("compiler output changed after capture"));
        }
        self.verify_stage()
    }

    /// After the custody acknowledgment Cargo owns its output again and may
    /// rewrite it; publication then depends only on the private copy.
    fn verify_stage(&self) -> io::Result<()> {
        if signature(&self.stage)? != self.stage_sig {
            return Err(io::Error::other("private compiler capture changed"));
        }
        Ok(())
    }

    /// Inspect the same retained generation that supplied the content digest.
    /// A successful compiler can pack a thin archive or linker script without
    /// opening its external inputs, including through source `#[link]` attributes.
    /// Filename/argv admission is therefore not evidence of native closure.
    fn validate_native_archive(&self) -> io::Result<bool> {
        if self
            .source
            .extension()
            .is_none_or(|extension| extension != "rlib")
        {
            return Ok(false);
        }
        self.verify()?;
        let file = open_observed(&self.stage, self.stage_sig, self.stage_sig.size())?;
        rabs_sandbox::native_archive::validate_rlib_native_closure_file(&file)
            .map_err(io::Error::other)?;
        if regular_signature(&file.metadata()?)? != self.stage_sig {
            return Err(io::Error::other(
                "private compiler archive changed during validation",
            ));
        }
        self.verify()?;
        Ok(true)
    }
}

/// Stage and immediately store one output while its source is still owned.
/// Production capture stages first and stores after the custody ACK; this
/// composition keeps the pin and collision tests on the same two halves.
#[cfg(test)]
pub(super) fn put_output(
    cas: &LiveCas,
    source: &Path,
    maximum: u64,
    pins: &mut CapturePins,
) -> Result<KnownOutput, String> {
    let capture = stage_output(cas, source, maximum)?;
    let known = capture.known();
    publish(cas, &capture, pins, true)?;
    // publish_staged consumes/removes the private staging name, not the
    // compiler output. Never manufacture a newer source identity here.
    if signature(source).map_err(|error| error.to_string())? != known.sig {
        return Err("compiler output changed while its capture was stored".into());
    }
    Ok(known)
}

/// A native output copied into private staging and validated, with nothing
/// linked, synced or recorded in the CAS yet (bd-lxmfd). Dropping it removes
/// the private copy; [`publish_output`] makes it a durable CAS object.
pub(super) struct StagedCapture {
    staged: StagedOutput,
    native_archive: bool,
    maximum: u64,
}

impl std::fmt::Debug for StagedCapture {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StagedCapture")
            .field("source", &self.staged.source)
            .field("native_archive", &self.native_archive)
            .finish_non_exhaustive()
    }
}

impl StagedCapture {
    /// The compiler output this copy was taken from, at the copied generation.
    pub(super) fn known(&self) -> KnownOutput {
        KnownOutput {
            path: self.staged.source.clone(),
            sig: self.staged.source_sig,
            digest: self.staged.digest.clone(),
        }
    }

    /// Native archive actions must validate the privately retained bytes too.
    /// An `.a` filename or successful archiver exit is not a closure proof.
    pub(super) fn require_closed_archive(&self) -> Result<(), String> {
        self.staged.verify().map_err(|error| error.to_string())?;
        let file = open_observed(
            &self.staged.stage,
            self.staged.stage_sig,
            self.staged.stage_sig.size(),
        )
        .map_err(|error| error.to_string())?;
        rabs_sandbox::native_archive::validate_rlib_native_closure_file(&file)
            .map_err(|error| error.to_string())?;
        self.staged.verify().map_err(|error| error.to_string())
    }

    /// C/C++ publication admits complete ordinary ELF relocatables only.
    /// Inspect the retained staging copy, never a new read of project output.
    pub(super) fn require_ordinary_object(&self) -> Result<(), String> {
        use std::io::Read;
        self.staged.verify().map_err(|error| error.to_string())?;
        let file = open_observed(&self.staged.stage, self.staged.stage_sig, self.maximum)
            .map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        file.take(self.maximum.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() as u64 > self.maximum {
            return Err("native compile output exceeds its capture bound".into());
        }
        if !super::native_archive::ordinary_object(&bytes) {
            return Err("native compile output is not an ordinary non-LTO ELF object".into());
        }
        self.staged.verify().map_err(|error| error.to_string())
    }
}

/// Copy, hash and validate one compiler output without touching the CAS,
/// retaining its bytes in memory, or holding the metadata mutex during source
/// I/O. A later failure drops the stage without publishing anything.
pub(super) fn stage_output(
    cas: &LiveCas,
    source: &Path,
    maximum: u64,
) -> Result<StagedCapture, String> {
    let staged = StagedOutput::capture(&cas.layout().root().join("staging"), source, maximum)
        .map_err(|error| format!("output capture {}: {error}", source.display()))?;
    // Validate outside the shared metadata lock, before any CAS location or
    // closure receipt is created. This is bounded inspection of the private
    // copy, never a second lookup of a worker-controlled compiler output.
    let native_archive = staged
        .validate_native_archive()
        .map_err(|error| format!("output native closure {}: {error}", source.display()))?;
    Ok(StagedCapture {
        staged,
        native_archive,
        maximum,
    })
}

/// Publish a staged copy as a durable, pinned CAS object. Only the private
/// copy is verified: Cargo may already have rewritten its own output.
pub(super) fn publish_output(
    cas: &LiveCas,
    capture: &StagedCapture,
    pins: &mut CapturePins,
) -> Result<(), String> {
    publish(cas, capture, pins, false)
}

fn publish(
    cas: &LiveCas,
    capture: &StagedCapture,
    pins: &mut CapturePins,
    source_owned: bool,
) -> Result<(), String> {
    let staged = &capture.staged;
    // Verification repeats commonly ingest the same large rlib/rmeta. Hash
    // that possible duplicate before taking the ONE shared metadata lock.
    // Retry at most twice if another publisher/GC changed the destination;
    // keep the same captured stage and custody pin, never recopy the compiler.
    let mut retries = 0;
    loop {
        let observation =
            RawTargetObservation::observe(cas.layout(), &staged.digest, capture.maximum)
                .map_err(|error| format!("observe output target: {error:?}"))?;
        let result = {
            let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
            if source_owned {
                staged.verify()
            } else {
                staged.verify_stage()
            }
            .map_err(|error| error.to_string())?;
            pins.protect(&mut *store, &staged.digest)?;
            let published = publish_staged_with_observation(
                cas.layout(),
                &mut *store,
                &staged.digest,
                &staged.stage,
                DurabilityPolicy::FULL,
                &observation,
            );
            if published.is_ok() && capture.native_archive {
                crate::coord::native_archives::record_validated(&mut *store, &staged.digest)?;
            }
            published
        };
        match result {
            Ok(_) => return Ok(()),
            Err(error) if RawTargetObservation::changed(&error) && retries < 2 => {
                retries += 1;
            }
            Err(error) => return Err(format!("publish output capture: {error:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_cas::digest_set::digest_set;
    use std::io::Cursor;

    #[test]
    fn streaming_capture_preserves_empty_binary_and_multibuffer_identity() {
        for bytes in [
            Vec::new(),
            vec![0, 255, 128, 10],
            vec![37; COPY_BUFFER_BYTES * 3 + 7],
        ] {
            let mut copied = Vec::new();
            let observed =
                copy_exact(&mut Cursor::new(&bytes), &mut copied, bytes.len() as u64).unwrap();
            assert_eq!(copied, bytes);
            assert_eq!(
                observed,
                digest_set(&bytes, DigestRequest::default(), None)
                    .unwrap()
                    .atp_content_id
            );
        }
    }

    #[test]
    fn stream_growth_and_shrinkage_refuse_instead_of_truncating() {
        for (input, expected) in [
            (b"extra".as_slice(), 4),
            (b"short".as_slice(), 6),
            (b"x", 0),
        ] {
            assert!(copy_exact(&mut Cursor::new(input), &mut Vec::new(), expected).is_err());
        }
    }

    #[test]
    fn large_stream_uses_bounded_reads_and_only_one_eof_probe() {
        struct Generated {
            remaining: u64,
            requested: usize,
            reads: usize,
        }
        impl Read for Generated {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.requested = self.requested.max(buffer.len());
                self.reads += 1;
                let count = usize::try_from(self.remaining.min(buffer.len() as u64)).unwrap();
                buffer[..count].fill(19);
                self.remaining -= count as u64;
                Ok(count)
            }
        }
        let length = COPY_BUFFER_BYTES as u64 * 17 + 3;
        let mut input = Generated {
            remaining: length,
            requested: 0,
            reads: 0,
        };
        copy_exact(&mut input, &mut io::sink(), length).unwrap();
        assert_eq!(input.requested, COPY_BUFFER_BYTES);
        assert_eq!(input.reads, 19);
        assert_eq!(input.remaining, 0);
        // An effectively unending input is stopped after the observed bytes
        // plus ONE byte, not drained to EOF and not truncated into success.
        let mut growing = Generated {
            remaining: u64::MAX,
            requested: 0,
            reads: 0,
        };
        assert!(copy_exact(&mut growing, &mut io::sink(), 7).is_err());
        assert_eq!(growing.remaining, u64::MAX - 8);
        assert_eq!(growing.reads, 1);
    }

    #[test]
    fn interrupted_reads_retry_but_failed_writes_never_produce_an_identity() {
        struct InterruptedOnce(bool);
        impl Read for InterruptedOnce {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, false) {
                    Err(io::Error::from(io::ErrorKind::Interrupted))
                } else {
                    Ok(0)
                }
            }
        }
        copy_exact(&mut InterruptedOnce(true), &mut io::sink(), 0).unwrap();
        struct FullDisk;
        impl Write for FullDisk {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("fixture disk exhausted"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let error = copy_exact(&mut Cursor::new(b"artifact"), &mut FullDisk, 8).unwrap_err();
        assert!(error.to_string().contains("disk exhausted"));
    }

    #[test]
    fn staged_output_is_a_private_readonly_copy_and_replacement_refuses() {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::test_util::private_tempdir();
        let source = dir.path().join("libfoo.rlib");
        let staging = dir.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(&source, b"original").unwrap();
        let captured = StagedOutput::capture(&staging, &source, 8).unwrap();
        assert_eq!(std::fs::read(&captured.stage).unwrap(), b"original");
        assert_ne!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&captured.stage).unwrap().ino()
        );
        assert!(
            std::fs::metadata(&captured.stage)
                .unwrap()
                .permissions()
                .readonly()
        );
        std::fs::rename(&source, dir.path().join("retained-original")).unwrap();
        std::fs::write(&source, b"original").unwrap();
        assert!(
            captured.verify().is_err(),
            "equal bytes do not adopt a new source inode"
        );
        assert_eq!(std::fs::read(&captured.stage).unwrap(), b"original");
    }

    #[test]
    fn oversized_and_nonregular_sources_never_create_staging_objects() {
        let dir = crate::test_util::private_tempdir();
        let staging = dir.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let source = dir.path().join("large.rlib");
        File::create(&source).unwrap().set_len(1000).unwrap();
        assert!(StagedOutput::capture(&staging, &source, 999).is_err());
        assert!(StagedOutput::capture(&staging, dir.path(), 1000).is_err());
        assert!(StagedOutput::capture(&staging, &dir.path().join("absent"), 1000).is_err());
        let alias = dir.path().join("alias.rlib");
        std::os::unix::fs::symlink(&source, &alias).unwrap();
        assert!(StagedOutput::capture(&staging, &alias, 1000).is_err());
        assert_eq!(std::fs::read_dir(staging).unwrap().count(), 0);
    }

    #[test]
    fn output_acquisition_rejects_stale_regular_generations_and_size_changes() {
        for replacement in [b"original".as_slice(), b"x", b"larger replacement"] {
            let dir = crate::test_util::private_tempdir();
            let source = dir.path().join("output.rlib");
            std::fs::write(&source, b"original").unwrap();
            let before = signature(&source).unwrap();
            std::fs::rename(&source, dir.path().join("retained-output")).unwrap();
            std::fs::write(&source, replacement).unwrap();
            assert!(open_observed(&source, before, u64::MAX).is_err());
            // A new observation may capture the replacement, never adopt the
            // old signature merely because its payload has equal bytes.
            let current = signature(&source).unwrap();
            let mut held = open_observed(&source, current, u64::MAX).unwrap();
            let mut bytes = Vec::new();
            held.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, replacement);
            assert_ne!(current, before);
        }
    }

    #[test]
    fn output_acquisition_rejects_directory_and_same_inode_symlink_replacements() {
        for linked in [false, true] {
            let dir = crate::test_util::private_tempdir();
            let source = dir.path().join("output.rmeta");
            let retained = dir.path().join("retained-output");
            std::fs::write(&source, b"original").unwrap();
            let before = signature(&source).unwrap();
            std::fs::rename(&source, &retained).unwrap();
            if linked {
                std::os::unix::fs::symlink(&retained, &source).unwrap();
            } else {
                std::fs::create_dir(&source).unwrap();
            }
            assert!(open_observed(&source, before, 8).is_err());
            assert_eq!(std::fs::read(retained).unwrap(), b"original");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn output_fifo_replacement_cannot_wait_for_a_writer_after_compiler_exit() {
        use std::time::Duration;
        for linked in [false, true] {
            let dir = crate::test_util::private_tempdir();
            let source = dir.path().join("output.rlib");
            std::fs::write(&source, b"original").unwrap();
            let before = signature(&source).unwrap();
            std::fs::rename(&source, dir.path().join("retained-output")).unwrap();
            let fifo = if linked {
                dir.path().join("fifo")
            } else {
                source.clone()
            };
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            if linked {
                std::os::unix::fs::symlink(&fifo, &source).unwrap();
            }
            // Deterministic observation/acquisition cut in the production
            // opener, not a race loop. A rescue endpoint also bounds the test
            // on regression to File::open so no capture thread is stranded.
            let (sender, receiver) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                sender
                    .send(open_observed(&source, before, 8).is_err())
                    .unwrap();
            });
            let first = receiver.recv_timeout(Duration::from_secs(2));
            // Linux O_RDWR on a FIFO does not rendezvous with a peer. Hold
            // this test-owned endpoint until a regressed opener has returned.
            let rescue = first
                .is_err()
                .then(|| File::options().read(true).write(true).open(&fifo).unwrap());
            thread.join().unwrap();
            drop(rescue);
            assert_eq!(
                first,
                Ok(true),
                "compiler output acquisition waited on a FIFO"
            );
        }
    }

    #[test]
    fn output_byte_limit_is_enforced_before_acquiring_a_replaced_path() {
        let dir = crate::test_util::private_tempdir();
        let source = dir.path().join("output.rlib");
        std::fs::write(&source, b"original").unwrap();
        let before = signature(&source).unwrap();
        std::fs::rename(&source, dir.path().join("retained-output")).unwrap();
        let error = open_observed(&source, before, 7).unwrap_err();
        assert!(error.to_string().contains("exceeds the byte bound"));
    }

    #[test]
    fn full_capture_keeps_empty_binary_and_opaque_path_outputs_byte_exact() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        for bytes in [b"".as_slice(), b"\0binary\xff\n".as_slice()] {
            let dir = crate::test_util::private_tempdir();
            let source = dir
                .path()
                .join(OsString::from_vec(b"output-\xff.rlib".to_vec()));
            let staging = dir.path().join("staging");
            std::fs::create_dir(&staging).unwrap();
            std::fs::write(&source, bytes).unwrap();
            let captured = StagedOutput::capture(&staging, &source, bytes.len() as u64).unwrap();
            assert_eq!(captured.source_sig, signature(&source).unwrap());
            assert_eq!(std::fs::read(&captured.stage).unwrap(), bytes);
            assert_eq!(
                captured.digest,
                digest_set(bytes, DigestRequest::default(), None)
                    .unwrap()
                    .atp_content_id
            );
            captured.verify().unwrap();
            assert_eq!(std::fs::read(source).unwrap(), bytes);
        }
    }
}
