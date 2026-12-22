//! Durable local/remote job identity and lifecycle correlation
//! (bd-session-history-remediation-ocv9i.10.1).
//!
//! Session history showed agents unable to tell whether a `cargo` command they
//! launched was queued, running, already finished, abandoned, or had failed
//! before the daemon ever admitted it — because there was no stable identity
//! tying the local `rch exec` wrapper to the daemon's remote build.
//!
//! This module introduces that identity:
//! - a [`LocalWrapperId`] minted by `rch exec` the instant a command is
//!   intercepted, *before* any daemon contact, so it exists even when
//!   admission fails;
//! - the daemon's existing remote build id (`u64`), recorded once admitted;
//! - [`JobIdentity`] pairing the two;
//! - [`JobLifecycleState`] (the five operator-facing states) plus a pure
//!   [`derive_job_lifecycle_state`] correlation over observable [`JobSignals`],
//!   and [`JobRecord`] for `rch jobs --json`.
//!
//! The wrapper persists this identity through admission, heartbeat and retrieval;
//! recovery commands reconcile the same identity without replaying a command.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Locally-generated wrapper id, minted by `rch exec` before any daemon
/// contact. Stable for the whole life of the command.
pub type LocalWrapperId = String;

/// Remote build id assigned by the daemon on queue admission. Mirrors the
/// existing `build_id: u64` used across the status/history surfaces.
pub type RemoteBuildId = u64;

/// Prefix of every local wrapper id, so logs and cleanup can recognise them.
pub const LOCAL_WRAPPER_ID_PREFIX: &str = "rchw-";

/// Exactly the spelling minted by RCH. A second spelling of the same UUID
/// would name a different journal and a different ownership lock.
#[must_use]
pub fn canonical_wrapper(wrapper: &str) -> bool {
    wrapper
        .strip_prefix(LOCAL_WRAPPER_ID_PREFIX)
        .is_some_and(|suffix| Uuid::parse_str(suffix).is_ok_and(|id| id.to_string() == suffix))
}

/// Maximum size of one journal document read for observation or reclamation.
/// Payload receipts have their own independent bound. Oversized documents
/// remain evidence; rejecting them must not imply an absent or terminal job.
pub const MAX_JOB_LEASE_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

/// Version 2 binds a lease to the daemon socket that received its admission.
/// Older readers reject this version rather than recover it through their own
/// configured daemon. Current readers continue to accept unbound v1 journals.
pub const DURABLE_JOB_LEASE_SCHEMA_VERSION: u32 = 2;

/// Resolve a daemon endpoint before recording or comparing lease ownership.
///
/// Canonicalize the socket while it exists, including symlinks such as macOS's
/// `/var`. If the daemon is down, canonicalize its nearest existing ancestor
/// and retain the missing suffix. This keeps a recorded absolute endpoint
/// usable after a restart and independent of a recovery caller's directory.
pub fn normalize_daemon_socket_path(path: &Path) -> std::io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "daemon socket path is empty",
        ));
    }
    let absolute = std::path::absolute(path)?;
    match std::fs::canonicalize(&absolute) {
        Ok(canonical) => Ok(canonical),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let Some((parent, name)) = absolute.parent().zip(absolute.file_name()) else {
                return Err(error);
            };
            Ok(normalize_daemon_socket_path(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

/// The directory for RCH state that must survive a reboot: `RCH_STATE_HOME`,
/// else `$XDG_STATE_HOME/rch`, else `~/.local/state/rch`.
#[must_use]
pub fn default_state_root() -> PathBuf {
    std::env::var_os("RCH_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| {
            std::env::var_os("XDG_STATE_HOME")
                .map(|path| PathBuf::from(path).join("rch"))
                .filter(|path| !path.as_os_str().is_empty())
        })
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state/rch"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp/rch"))
}

/// Resolve the durable client-lease directory using RCH's shared state-home
/// policy.  Both the hook and restart remediator use this function so they
/// cannot accidentally inspect different state roots.
#[must_use]
pub fn default_job_lease_directory() -> PathBuf {
    default_state_root().join("job-leases")
}

/// Descriptor-bound journal ownership shared by live writers, recovery and
/// the daemon's history reaper. The persistent lock inode outlives its
/// journal's writers; only an old, empty lock whose journal is gone is ever
/// unlinked, under its own lock ([`journal::JobJournalGate::remove_orphaned_gate`]).
#[cfg(unix)]
pub mod journal {
    use super::{
        DurableJobLease, JobLeasePayload, LOCAL_WRAPPER_ID_PREFIX, MAX_JOB_LEASE_JOURNAL_BYTES,
        canonical_wrapper,
    };
    use anyhow::{Context, Result, ensure};
    use rustix::fs::{Mode, OFlags};
    use serde::Serialize;
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::{File, Metadata};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const READ_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY);

    fn open_directory(parent: &Path) -> Result<File> {
        Ok(File::from(
            rustix::fs::open(
                parent,
                OFlags::RDONLY
                    | OFlags::DIRECTORY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)?,
        ))
    }

    fn verify_directory(directory: &File, parent: &Path) -> Result<()> {
        let held = directory.metadata()?;
        let named = std::fs::symlink_metadata(parent)?;
        ensure!(
            named.is_dir() && held.dev() == named.dev() && held.ino() == named.ino(),
            "recovery journal directory changed; retry the retained same wrapper"
        );
        Ok(())
    }

    fn read_regular_at(directory: BorrowedFd<'_>, name: &CStr) -> Result<(File, Vec<u8>)> {
        let mut file = File::from(
            rustix::fs::openat(directory, name, READ_FLAGS, Mode::empty())
                .map_err(std::io::Error::from)?,
        );
        let bytes = read_journal_document(&mut file)?;
        Ok((file, bytes))
    }

    /// Structural read failures are distinct from I/O errors on the open file.
    #[derive(Debug, thiserror::Error)]
    pub enum JournalDocumentError {
        #[error("journal is not a regular file")]
        NonRegular,
        #[error(
            "job lease journal is {observed_len} bytes, exceeding the {limit}-byte limit; evidence retained"
        )]
        Oversized { observed_len: u64, limit: u64 },
        #[error(
            "job lease journal grew beyond the {limit}-byte limit while reading; evidence retained"
        )]
        Grew { limit: u64 },
    }

    /// Read one freshly opened journal, enforcing the same limits for the CLI
    /// and daemon. The caller opens the descriptor with NOFOLLOW and NONBLOCK.
    pub fn read_journal_document(file: &mut File) -> Result<Vec<u8>> {
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), JournalDocumentError::NonRegular);
        read_bounded_journal_bytes(file, metadata.len(), MAX_JOB_LEASE_JOURNAL_BYTES)
    }

    fn read_bounded_journal_bytes(
        file: &mut File,
        observed_len: u64,
        limit: u64,
    ) -> Result<Vec<u8>> {
        // Reject sparse or corrupt large files before allocating their bytes.
        // The same opened inode can grow after metadata, so that observation
        // must never replace the independent streaming bound below.
        ensure!(
            observed_len <= limit,
            JournalDocumentError::Oversized {
                observed_len,
                limit
            }
        );
        let read_limit = limit
            .checked_add(1)
            .context("journal size limit overflow")?;
        let mut bytes = Vec::new();
        file.take(read_limit)
            .read_to_end(&mut bytes)
            .context("journal read failed")?;
        ensure!(
            u64::try_from(bytes.len()).is_ok_and(|length| length <= limit),
            JournalDocumentError::Grew { limit }
        );
        Ok(bytes)
    }

    /// Observe a journal without taking ownership. Reject symlinks and special
    /// files without waiting for a FIFO writer, and retain the directory binding.
    pub fn read_lease_bytes(path: &Path) -> Result<Vec<u8>> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = CString::new(path.file_name().context("journal has no name")?.as_bytes())?;
        let directory = open_directory(parent)?;
        let (_, bytes) = read_regular_at(directory.as_fd(), &name)?;
        verify_directory(&directory, parent)?;
        Ok(bytes)
    }

    /// A single directory binding for a complete lease census. Opening the
    /// same parent for every historical journal makes restart admission spend
    /// its deadline on redundant filesystem work. Reads here stay relative to
    /// one held descriptor; callers must `verify` before trusting the census.
    pub struct JobLeaseDirectory {
        directory: File,
        parent: PathBuf,
    }

    impl JobLeaseDirectory {
        pub fn open(parent: &Path) -> Result<Self> {
            Self::from_directory(open_directory(parent)?, parent)
        }

        /// Absence is conclusive only at the initial open. Once a directory
        /// has been held, its disappearance is a namespace failure, never an
        /// empty census (even when verification fails with `NotFound`).
        pub fn open_if_exists(parent: &Path) -> Result<Option<Self>> {
            let directory = match open_directory(parent) {
                Ok(directory) => directory,
                Err(error) if journal_not_found(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            Self::from_directory(directory, parent).map(Some)
        }

        fn from_directory(directory: File, parent: &Path) -> Result<Self> {
            let directory = Self {
                directory,
                parent: parent.to_owned(),
            };
            directory.verify()?;
            Ok(directory)
        }

        /// Only direct child names are accepted. Symlinks and special files
        /// are rejected by the same nonblocking reader as single-lease reads.
        pub fn read_lease_bytes(&self, name: &OsStr) -> Result<Vec<u8>> {
            self.read_lease_bytes_with_inode(name)
                .map(|(_, bytes)| bytes)
        }

        /// Like [`Self::read_lease_bytes`], plus the inode the bytes were read
        /// from. Every rch writer publishes a journal by renaming a complete
        /// private temporary over its name, so a published inode's bytes never
        /// change and each later publication names a different inode.
        pub fn read_lease_bytes_with_inode(&self, name: &OsStr) -> Result<(u64, Vec<u8>)> {
            ensure!(
                Path::new(name).file_name() == Some(name),
                "lease census requires a direct child name"
            );
            let name = CString::new(name.as_bytes())?;
            let (file, bytes) = read_regular_at(self.directory.as_fd(), &name)?;
            Ok((file.metadata()?.ino(), bytes))
        }

        /// Enumerate the same directory descriptor used to read journals. A
        /// separate path-based `read_dir` could race directory replacement and
        /// enumerate one inode while inspecting another, missing live leases.
        pub fn entries(&self) -> Result<impl Iterator<Item = std::io::Result<OsString>>> {
            Ok(self
                .entries_with_inodes()?
                .map(|entry| entry.map(|(name, _)| name)))
        }

        /// [`Self::entries`] with the inode number each directory entry
        /// reports. Nothing is opened or stat'ed: on a large, busy history
        /// directory one stat per journal costs as much as reading it.
        pub fn entries_with_inodes(
            &self,
        ) -> Result<impl Iterator<Item = std::io::Result<(OsString, u64)>>> {
            let mut entries =
                rustix::fs::Dir::read_from(&self.directory).map_err(std::io::Error::from)?;
            Ok(std::iter::from_fn(move || {
                loop {
                    match entries.read()? {
                        Ok(entry) => {
                            let name = entry.file_name().to_bytes();
                            if name != b"." && name != b".." {
                                return Some(Ok((OsStr::from_bytes(name).to_owned(), entry.ino())));
                            }
                        }
                        Err(error) => return Some(Err(std::io::Error::from(error))),
                    }
                }
            }))
        }

        /// Device and inode of the held directory, for state bound to it.
        pub fn identity(&self) -> Result<(u64, u64)> {
            let metadata = self.directory.metadata()?;
            Ok((metadata.dev(), metadata.ino()))
        }

        pub fn verify(&self) -> Result<()> {
            verify_directory(&self.directory, &self.parent)
        }

        /// A candidate read from this census cannot authorize a mutation in a
        /// replacement directory opened by a later gate acquisition.
        pub fn verify_gate(&self, gate: &JobJournalGate) -> Result<()> {
            self.verify()?;
            gate.verify()?;
            let observed = self.directory.metadata()?;
            let owned = gate.directory().metadata()?;
            ensure!(
                observed.dev() == owned.dev() && observed.ino() == owned.ino(),
                "job journal gate does not own the inspected lease directory"
            );
            Ok(())
        }
    }

    /// Scheduling release does not release recovery evidence. Only terminal,
    /// acknowledged history without a recipe, or with an exact final custody
    /// release, can be reclaimed. Dead/unacknowledged wrappers remain inputs to
    /// settlement even when they no longer block a restart.
    pub fn lease_reap_candidate(
        path: &Path,
        lease: &DurableJobLease,
        now_unix_ms: u64,
        retention_ms: u64,
    ) -> bool {
        retention_reason(path, lease, now_unix_ms, retention_ms).is_none()
    }

    /// One primary observation per journal kept by a prune pass. These codes
    /// describe the current evidence, without guessing what a past owner saw.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum LeaseRetentionReason {
        UnsupportedSchema,
        IdentityMismatch,
        Nonterminal,
        Unacknowledged,
        InvalidCustodyRelease,
        MissingCustodyRelease,
        DiskAdmissionRefused,
        CpuAdmissionRefused,
        NonzeroExit,
        CallerJsonReplay,
        RetirementUnconfirmed,
        PublicationIncomplete,
        StagingUnreleased,
        WithinRetention,
        FutureHeartbeat,
        UnmodeledFields,
        Busy,
        Changed,
        Error,
    }

    fn retention_reason(
        path: &Path,
        lease: &DurableJobLease,
        now_unix_ms: u64,
        retention_ms: u64,
    ) -> Option<LeaseRetentionReason> {
        use LeaseRetentionReason as Reason;
        let wrapper = &lease.identity.local_wrapper_id;
        if !lease.has_supported_schema() {
            return Some(Reason::UnsupportedSchema);
        }
        if !canonical_wrapper(wrapper)
            || path.extension().is_none_or(|extension| extension != "json")
            || path.file_stem().and_then(|stem| stem.to_str()) != Some(wrapper.as_str())
        {
            return Some(Reason::IdentityMismatch);
        }
        if !lease.state.is_terminal() {
            return Some(Reason::Nonterminal);
        }
        if !lease.terminal_acknowledged {
            return Some(Reason::Unacknowledged);
        }
        match (&lease.recovery, &lease.custody_release) {
            (None, None) => {}
            (Some(_), Some(release)) if release.validate_for(lease).is_ok() => {}
            (Some(_), None) => return Some(Reason::MissingCustodyRelease),
            _ => return Some(Reason::InvalidCustodyRelease),
        }
        match now_unix_ms.checked_sub(lease.heartbeat_unix_ms) {
            None => Some(Reason::FutureHeartbeat),
            Some(age) if age < retention_ms => Some(Reason::WithinRetention),
            Some(_) => None,
        }
    }

    /// Only the reporting path inspects an unreleased recipe. No recipe
    /// content, including an apparent pre-launch refusal, can authorize removal.
    fn describe_missing_release(lease: &DurableJobLease) -> LeaseRetentionReason {
        use LeaseRetentionReason as Reason;
        if lease.exit_code == Some(120) {
            match lease.phase.as_str() {
                "disk_admission_refused" => return Reason::DiskAdmissionRefused,
                "cpu_admission_refused" => return Reason::CpuAdmissionRefused,
                _ => {}
            }
        }
        if lease.exit_code.is_some_and(|exit| exit != 0) {
            return Reason::NonzeroExit;
        }
        let Some(recipe) = &lease.recovery else {
            return Reason::MissingCustodyRelease;
        };
        if !recipe["caller_json_policy"].is_null() || !recipe["caller_delivery"].is_null() {
            return Reason::CallerJsonReplay;
        }
        if recipe["retired"] != true || !super::source_recovery_resources_retired(recipe) {
            return Reason::RetirementUnconfirmed;
        }
        if let Some(phases) = recipe["phases"].as_array() {
            if phases.iter().any(|phase| {
                phase["complete"] != true
                    || !phase["pending"].is_null()
                    || !phase["missing_result"].is_null()
            }) {
                return Reason::PublicationIncomplete;
            }
            if recipe["source_sync"].is_null()
                && (!phases.is_empty() || !recipe["staging_ownership"].is_null())
                && (recipe["staging_ownership"].is_null() || recipe["staging_released"] != true)
            {
                return Reason::StagingUnreleased;
            }
        }
        Reason::MissingCustodyRelease
    }

    /// Serde's forward-compatible reader ignores unknown fields. That is useful
    /// for observation, but cannot authorize throwing away unmodeled custody,
    /// including on a journal that appears to have no recovery recipe.
    pub fn lease_bytes_fully_modeled(bytes: &[u8], lease: &DurableJobLease) -> bool {
        match (
            serde_json::from_slice::<serde_json::Value>(bytes),
            serde_json::to_value(lease),
        ) {
            (Ok(original), Ok(modeled)) => original == modeled,
            _ => false,
        }
    }

    #[derive(Debug, Default, Serialize)]
    pub struct JobLeasePruneReport {
        pub entries_scanned: usize,
        pub leases_scanned: usize,
        /// Candidates observed before taking a gate; apply always revalidates.
        pub candidates: Vec<String>,
        pub reclaimed: Vec<String>,
        /// Ineligible, busy, changed, or unreadable journals left in place.
        pub retained: usize,
        /// Sparse, bounded counts. Their sum is always `retained`.
        pub retained_by_reason: BTreeMap<LeaseRetentionReason, usize>,
        pub busy: usize,
        pub changed: usize,
        pub errors: Vec<JobLeasePruneError>,
    }

    impl JobLeasePruneReport {
        fn retain(&mut self, reason: LeaseRetentionReason) {
            self.retained += 1;
            *self.retained_by_reason.entry(reason).or_default() += 1;
            match reason {
                LeaseRetentionReason::Busy => self.busy += 1,
                LeaseRetentionReason::Changed => self.changed += 1,
                _ => {}
            }
        }
    }

    #[derive(Debug, Serialize)]
    pub struct JobLeasePruneError {
        pub path: String,
        /// Preserve the exact name when a lossy display path is insufficient.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub path_bytes: Option<Vec<u8>>,
        pub error: String,
    }

    /// Preview or reclaim disposable job history without contacting a daemon.
    /// Preview is strictly read-only, including when no recovery gate exists.
    /// Apply owns the persistent gate and rereads each candidate before using
    /// exact payload receipts and inode/byte checks. Lock files, predecessors,
    /// unreleased sidecars and worker/caller paths are never age-pruned.
    pub fn prune_job_leases(
        lease_dir: &Path,
        older_than: Duration,
        apply: bool,
    ) -> Result<JobLeasePruneReport> {
        prune_job_leases_with(lease_dir, older_than, apply, |_| Ok(()))
    }

    fn prune_job_leases_with(
        lease_dir: &Path,
        older_than: Duration,
        apply: bool,
        mut before_apply: impl FnMut(&Path) -> Result<()>,
    ) -> Result<JobLeasePruneReport> {
        let retention_ms = u64::try_from(older_than.as_millis())
            .context("lease retention duration is too large")?;
        ensure!(
            retention_ms > 0,
            "lease retention must be at least one millisecond"
        );
        let directory = match JobLeaseDirectory::open_if_exists(lease_dir) {
            Ok(Some(directory)) => directory,
            Ok(None) => {
                return Ok(JobLeasePruneReport::default());
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot inspect {}", lease_dir.display()));
            }
        };
        let mut report = JobLeasePruneReport::default();
        let mut journals = Vec::new();
        // Finish enumeration before mutation: removing entries while walking
        // the directory can otherwise skip history on some filesystems.
        for name in directory.entries()? {
            let name = name.with_context(|| format!("cannot enumerate {}", lease_dir.display()))?;
            report.entries_scanned += 1;
            if Path::new(&name)
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                journals.push(name);
            }
        }
        directory.verify()?;
        let now_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis())
            .context("system time is before the Unix epoch")?;
        for name in journals {
            let path = lease_dir.join(&name);
            report.leases_scanned += 1;
            let outcome = (|| -> Result<()> {
                let bytes = match directory.read_lease_bytes(&name) {
                    Ok(bytes) => bytes,
                    Err(error) if journal_not_found(&error) => {
                        directory.verify()?;
                        report.retain(LeaseRetentionReason::Changed);
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let lease: DurableJobLease = serde_json::from_slice(&bytes)?;
                if let Some(reason) = retention_reason(&path, &lease, now_unix_ms, retention_ms) {
                    report.retain(match reason {
                        LeaseRetentionReason::MissingCustodyRelease => {
                            describe_missing_release(&lease)
                        }
                        other => other,
                    });
                    return Ok(());
                }
                if !lease_bytes_fully_modeled(&bytes, &lease) {
                    report.retain(LeaseRetentionReason::UnmodeledFields);
                    return Ok(());
                }
                report
                    .candidates
                    .push(lease.identity.local_wrapper_id.clone());
                if !apply {
                    return Ok(());
                }
                before_apply(&path)?;
                directory.verify()?;
                let Some(gate) = JobJournalGate::try_acquire(&path)? else {
                    report.retain(LeaseRetentionReason::Busy);
                    return Ok(());
                };
                directory.verify_gate(&gate)?;
                let (snapshot, current_bytes) = match gate.read_snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(error) if journal_not_found(&error) => {
                        gate.verify()?;
                        report.retain(LeaseRetentionReason::Changed);
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let current: DurableJobLease = serde_json::from_slice(&current_bytes)?;
                if current_bytes != bytes
                    || !lease_reap_candidate(&path, &current, now_unix_ms, retention_ms)
                    || !lease_bytes_fully_modeled(&current_bytes, &current)
                {
                    report.retain(LeaseRetentionReason::Changed);
                    return Ok(());
                }
                if current.custody_release.is_some() {
                    ensure!(
                        gate.remove_released_payloads_if_unchanged(&snapshot, &current_bytes)?,
                        "released payload cleanup is incomplete; journal retained"
                    );
                }
                ensure!(
                    gate.remove_journal_if_unchanged(&snapshot, &current_bytes)?,
                    "journal removal failed; retry reclamation"
                );
                report.reclaimed.push(current.identity.local_wrapper_id);
                Ok(())
            })();
            if let Err(error) = outcome {
                report.retain(LeaseRetentionReason::Error);
                report.errors.push(JobLeasePruneError {
                    path: path.to_string_lossy().into_owned(),
                    path_bytes: path
                        .to_str()
                        .is_none()
                        .then(|| path.as_os_str().as_bytes().to_vec()),
                    error: format!("{error:#}"),
                });
            }
        }
        directory.verify()?;
        report.candidates.sort();
        report.reclaimed.sort();
        report
            .errors
            .sort_by(|left, right| left.path.cmp(&right.path));
        Ok(report)
    }

    fn journal_not_found(error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    }

    /// A retained journal is evidence of an earlier observation, never the
    /// current attempt's scheduling, cancellation or publication authority.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum RetainedSnapshotKind {
        Recovery,
        LegacyArtifactPolicy,
    }

    impl RetainedSnapshotKind {
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Recovery => "recovery",
                Self::LegacyArtifactPolicy => "legacy_artifact_policy",
            }
        }
    }

    /// Select candidate filename families before reading them. A malformed
    /// name in a known family is still evidence to report as unreadable, not
    /// an unrelated file to silently omit from a supposedly complete census.
    pub fn retained_snapshot_kind(name: &CStr) -> Option<RetainedSnapshotKind> {
        let bytes = name.to_bytes();
        if !bytes.ends_with(b".before") {
            return None;
        }
        if bytes.starts_with(b"artifact-policy-") {
            Some(RetainedSnapshotKind::LegacyArtifactPolicy)
        } else if bytes.starts_with(LOCAL_WRAPPER_ID_PREFIX.as_bytes())
            && bytes
                .windows(b".recovery-".len())
                .any(|part| part == b".recovery-")
        {
            Some(RetainedSnapshotKind::Recovery)
        } else {
            None
        }
    }

    #[derive(Debug)]
    pub struct RetainedJournalSnapshot {
        pub lease: DurableJobLease,
        /// BLAKE3 of the observed exact bytes. Recovery names bind this digest;
        /// legacy names do not contain a stored digest to verify against.
        pub digest: String,
        pub kind: RetainedSnapshotKind,
    }

    fn owned_regular(metadata: &Metadata) -> bool {
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.nlink() == 1
    }

    fn private_regular(metadata: &Metadata) -> bool {
        owned_regular(metadata) && metadata.mode() & 0o077 == 0
    }

    #[derive(Clone, Copy)]
    enum JournalFileRole {
        Current,
        Retained,
    }

    impl JournalFileRole {
        fn accepts(self, metadata: &Metadata) -> bool {
            match self {
                // Earlier and fallback journal writers use the process umask.
                // Reading an owned journal does not permit another user to
                // change its recovery evidence; foreign write access does.
                Self::Current => owned_regular(metadata) && metadata.mode() & 0o022 == 0,
                Self::Retained => private_regular(metadata),
            }
        }
    }

    fn read_released_payload_at(
        directory: BorrowedFd<'_>,
        name: &CStr,
        expected: &JobLeasePayload,
    ) -> Result<Option<File>> {
        let mut file = match rustix::fs::openat(directory, name, READ_FLAGS, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let before = file.metadata()?;
        ensure!(
            JournalFileRole::Current.accepts(&before) && before.len() == expected.bytes,
            "released payload is unsafe or has changed length"
        );
        // The receipt bounds both total storage and each read. A file that is
        // extended while observed cannot turn reclamation into an unbounded
        // allocation or scan. Keep its inode until the final named check.
        let mut bounded = (&mut file).take(expected.bytes.saturating_add(1));
        let mut hasher = blake3::Hasher::new();
        let mut observed = 0_u64;
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let count = match bounded.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            observed += count as u64;
            hasher.update(&buffer[..count]);
        }
        let after = file.metadata()?;
        ensure!(
            observed == expected.bytes
                && hasher.finalize().to_hex().as_str() == expected.blake3
                && JournalFileRole::Current.accepts(&after)
                && before.len() == after.len()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
            "released payload changed or failed its exact byte binding"
        );
        Ok(Some(file))
    }

    fn require_released_payload_at(
        directory: BorrowedFd<'_>,
        name: &CStr,
        held: Option<&File>,
        expected: &JobLeasePayload,
    ) -> Result<()> {
        let named = read_released_payload_at(directory, name, expected)?;
        match (held, named) {
            (None, None) => Ok(()),
            (Some(held), Some(named)) => {
                let held = held.metadata()?;
                let named = named.metadata()?;
                ensure!(
                    JournalFileRole::Current.accepts(&held)
                        && held.dev() == named.dev()
                        && held.ino() == named.ino()
                        && held.len() == expected.bytes,
                    "released payload name or held inode changed"
                );
                Ok(())
            }
            _ => anyhow::bail!("released payload presence changed during reclamation"),
        }
    }

    fn require_named_bytes(
        directory: BorrowedFd<'_>,
        name: &CStr,
        held: &File,
        expected: &[u8],
        role: JournalFileRole,
    ) -> Result<()> {
        let (named, bytes) = read_regular_at(directory, name)?;
        let held = held.metadata()?;
        let named = named.metadata()?;
        ensure!(
            role.accepts(&held)
                && role.accepts(&named)
                && held.dev() == named.dev()
                && held.ino() == named.ino()
                && bytes == expected,
            "retained journal file identity, permissions or exact bytes changed"
        );
        Ok(())
    }

    fn read_retained_file_at(
        directory: BorrowedFd<'_>,
        name: &CStr,
    ) -> Result<(File, Vec<u8>, RetainedJournalSnapshot)> {
        let kind = retained_snapshot_kind(name).context("unrecognized retained journal name")?;
        let spelling = name
            .to_str()
            .context("retained journal name is not UTF-8")?;
        if kind == RetainedSnapshotKind::LegacyArtifactPolicy {
            let token = spelling
                .strip_prefix("artifact-policy-")
                .and_then(|name| name.strip_suffix(".before"))
                .context("invalid legacy journal name")?;
            ensure!(
                uuid::Uuid::parse_str(token).is_ok_and(|id| id.simple().to_string() == token),
                "invalid legacy journal name"
            );
        }
        let (file, bytes) = read_regular_at(directory, name)?;
        ensure!(
            private_regular(&file.metadata()?),
            "unsafe retained journal file"
        );
        let lease: DurableJobLease =
            serde_json::from_slice(&bytes).context("invalid retained journal")?;
        ensure!(
            lease.has_supported_schema() && canonical_wrapper(&lease.identity.local_wrapper_id),
            "retained journal identity or schema is unsupported"
        );
        let digest = blake3::hash(&bytes).to_hex().to_string();
        if kind == RetainedSnapshotKind::Recovery {
            ensure!(
                spelling
                    == format!(
                        "{}.recovery-{digest}.before",
                        lease.identity.local_wrapper_id
                    ),
                "retained journal filename does not bind its exact bytes and wrapper"
            );
        }
        require_named_bytes(directory, name, &file, &bytes, JournalFileRole::Retained)?;
        Ok((
            file,
            bytes,
            RetainedJournalSnapshot {
                lease,
                digest,
                kind,
            },
        ))
    }

    /// Read immutable evidence through an already held directory, without
    /// adopting it as the wrapper's current journal. No path is followed to
    /// sources, staging, caller artifacts or a remote worker.
    pub fn read_retained_snapshot_at(
        directory: BorrowedFd<'_>,
        name: &CStr,
    ) -> Result<RetainedJournalSnapshot> {
        read_retained_file_at(directory, name).map(|(_, _, snapshot)| snapshot)
    }

    /// One exclusive journal owner. Dropping it releases the lock, not its inode.
    pub struct JobJournalGate {
        gate: File,
        directory: File,
        parent: PathBuf,
        gate_name: CString,
        journal_name: CString,
    }

    impl JobJournalGate {
        /// `None` means another handle owns this journal. Callers must not wait
        /// inside admission scans or continue a destructive operation unlocked.
        pub fn try_acquire(lease_path: &Path) -> Result<Option<Self>> {
            Self::open_gate(lease_path, true)
        }

        /// Inspect an existing journal under the same exclusive lock as its
        /// writer. Missing history must never leave a new gate behind.
        pub fn try_acquire_existing(lease_path: &Path) -> Result<Option<Self>> {
            Self::open_gate(lease_path, false)
        }

        fn open_gate(lease_path: &Path, create: bool) -> Result<Option<Self>> {
            let path = lease_path.with_extension("recovery.lock");
            let parent = path.parent().context("recovery lock has no parent")?;
            let name = CString::new(
                path.file_name()
                    .context("recovery lock has no name")?
                    .as_bytes(),
            )?;
            let directory = open_directory(parent)?;
            let uid = rustix::process::geteuid().as_raw();
            let safe = |metadata: &Metadata| {
                metadata.file_type().is_file()
                    && metadata.uid() == uid
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o077 == 0
            };
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) => ensure!(safe(&metadata), "unsafe recovery lock file"),
                Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            let (flags, mode) = if create {
                (
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::CLOEXEC
                        | OFlags::NOFOLLOW
                        | OFlags::NONBLOCK
                        | OFlags::NOCTTY,
                    Mode::RUSR | Mode::WUSR,
                )
            } else {
                (READ_FLAGS, Mode::empty())
            };
            let gate = File::from(rustix::fs::openat(
                directory.as_fd(),
                name.as_c_str(),
                flags,
                mode,
            )?);
            ensure!(safe(&gate.metadata()?), "unsafe recovery lock file");
            let named_gate = File::from(rustix::fs::openat(
                directory.as_fd(),
                name.as_c_str(),
                READ_FLAGS,
                Mode::empty(),
            )?);
            let held = gate.metadata()?;
            let named = named_gate.metadata()?;
            let held_directory = directory.metadata()?;
            let named_directory = std::fs::symlink_metadata(parent)?;
            ensure!(
                safe(&held)
                    && safe(&named)
                    && held.dev() == named.dev()
                    && held.ino() == named.ino()
                    && named_directory.is_dir()
                    && held_directory.dev() == named_directory.dev()
                    && held_directory.ino() == named_directory.ino(),
                "recovery lock path changed during acquisition"
            );
            match gate.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(error).context("cannot inspect exclusive job journal ownership");
                }
            }
            let ownership = Self {
                gate,
                directory,
                parent: parent.to_owned(),
                gate_name: name,
                journal_name: CString::new(
                    lease_path
                        .file_name()
                        .context("journal has no name")?
                        .as_bytes(),
                )?,
            };
            ownership.verify()?;
            Ok(Some(ownership))
        }

        /// Names must still refer to the held directory and persistent lock.
        pub fn verify(&self) -> Result<()> {
            verify_directory(&self.directory, &self.parent)?;
            let named_gate = File::from(rustix::fs::openat(
                self.directory.as_fd(),
                self.gate_name.as_c_str(),
                READ_FLAGS,
                Mode::empty(),
            )?);
            let held = self.gate.metadata()?;
            let named = named_gate.metadata()?;
            ensure!(
                named.is_file()
                    && held.is_file()
                    && named.dev() == held.dev()
                    && named.ino() == held.ino()
                    && named.uid() == held.uid()
                    && named.nlink() == 1
                    && held.nlink() == 1
                    && named.mode() & 0o077 == 0,
                "recovery lock changed; no journal mutation acknowledged"
            );
            Ok(())
        }

        pub fn directory(&self) -> &File {
            &self.directory
        }

        pub fn parent(&self) -> &Path {
            &self.parent
        }

        pub fn journal_name(&self) -> &CStr {
            &self.journal_name
        }

        pub fn lock_metadata(&self) -> std::io::Result<Metadata> {
            self.gate.metadata()
        }

        /// Keep the opened inode with the bytes used for a reap decision.
        pub fn read_snapshot(&self) -> Result<(File, Vec<u8>)> {
            self.verify()?;
            let snapshot = read_regular_at(self.directory.as_fd(), &self.journal_name)?;
            self.verify()?;
            Ok(snapshot)
        }

        /// Limit the allocation before decoding an explicitly requested
        /// inspection. Verify ownership before consuming any journal data.
        pub fn read_private_snapshot(&self, limit: u64) -> Result<(File, Vec<u8>)> {
            self.verify()?;
            let mut file = File::from(
                rustix::fs::openat(
                    self.directory.as_fd(),
                    self.journal_name.as_c_str(),
                    READ_FLAGS,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            );
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_file()
                    && metadata.uid() == rustix::process::geteuid().as_raw()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o077 == 0,
                "unsafe job journal for inspection"
            );
            let bytes = read_bounded_journal_bytes(
                &mut file,
                metadata.len(),
                limit.min(MAX_JOB_LEASE_JOURNAL_BYTES),
            )?;
            self.verify()?;
            Ok((file, bytes))
        }

        /// Durably preserve the exact current journal before its recovery
        /// recipe is superseded. The content-bound name makes repeating an
        /// interrupted or refused retry idempotent. Snapshots are not active
        /// leases and are never removed by the ordinary history reaper.
        pub fn retain_snapshot(&self, expected: &DurableJobLease) -> Result<PathBuf> {
            self.retain_snapshot_with(expected, |_| Ok(()))
        }

        fn retain_snapshot_with(
            &self,
            expected: &DurableJobLease,
            before_publication: impl FnOnce(&Path) -> Result<()>,
        ) -> Result<PathBuf> {
            ensure!(
                expected.custody_release.is_none(),
                "released recovery custody cannot become a retained snapshot"
            );
            ensure!(
                expected.has_supported_schema()
                    && canonical_wrapper(&expected.identity.local_wrapper_id),
                "cannot retain an unsupported journal identity or schema"
            );
            let (original, bytes) = self.read_snapshot()?;
            let observed: DurableJobLease = serde_json::from_slice(&bytes)?;
            ensure!(
                observed == *expected,
                "current journal changed before preserving recovery custody"
            );
            require_named_bytes(
                self.directory.as_fd(),
                &self.journal_name,
                &original,
                &bytes,
                JournalFileRole::Current,
            )?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            let name = CString::new(format!(
                "{}.recovery-{digest}.before",
                expected.identity.local_wrapper_id
            ))?;
            let retained = match read_retained_file_at(self.directory.as_fd(), &name) {
                Ok((file, retained_bytes, snapshot)) => {
                    ensure!(
                        retained_bytes == bytes && snapshot.lease == *expected,
                        "existing retained journal contradicts the current exact bytes"
                    );
                    file
                }
                Err(error) if journal_not_found(&error) => {
                    // A failed write must not occupy the stable content-bound
                    // name. Keep its partial temporary and the current journal
                    // so a later retry can publish a new complete snapshot.
                    let temporary = CString::new(format!(
                        ".recovery-snapshot-{}.tmp",
                        uuid::Uuid::new_v4().simple()
                    ))?;
                    let mut file = File::from(rustix::fs::openat(
                        self.directory.as_fd(),
                        temporary.as_c_str(),
                        OFlags::RDWR
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::CLOEXEC
                            | OFlags::NOFOLLOW
                            | OFlags::NONBLOCK
                            | OFlags::NOCTTY,
                        Mode::RUSR | Mode::WUSR,
                    )?);
                    file.write_all(&bytes)?;
                    file.sync_all()?;
                    before_publication(&self.parent.join(temporary.to_str()?))?;
                    self.verify()?;
                    require_named_bytes(
                        self.directory.as_fd(),
                        &temporary,
                        &file,
                        &bytes,
                        JournalFileRole::Retained,
                    )?;
                    match publish_snapshot_name(self.directory.as_fd(), &temporary, &name) {
                        Ok(()) => file,
                        Err(error)
                            if error.downcast_ref::<rustix::io::Errno>()
                                == Some(&rustix::io::Errno::EXIST) =>
                        {
                            // A competing name can only be accepted as the
                            // identical private snapshot. Never overwrite it
                            // or remove the prepared temporary on this path.
                            let (existing, retained_bytes, snapshot) =
                                read_retained_file_at(self.directory.as_fd(), &name)?;
                            ensure!(
                                retained_bytes == bytes && snapshot.lease == *expected,
                                "retained journal name collision"
                            );
                            existing
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            };
            // Reusing a matching name also has to establish durability: an
            // earlier process may have stopped between rename and directory
            // sync. Keep the active journal until both names are verified.
            retained.sync_all()?;
            self.directory.sync_all()?;
            self.verify()?;
            require_named_bytes(
                self.directory.as_fd(),
                &name,
                &retained,
                &bytes,
                JournalFileRole::Retained,
            )?;
            require_named_bytes(
                self.directory.as_fd(),
                &self.journal_name,
                &original,
                &bytes,
                JournalFileRole::Current,
            )?;
            self.verify()?;
            Ok(self.parent.join(name.to_str()?))
        }

        /// Remove only the final release's exact payloads, retaining the recipe
        /// index until all unlinks are durable. The caller owns age/retention
        /// policy and must remove the unchanged journal only after `true`.
        /// Missing files support an interrupted cleanup retry; a replacement,
        /// alias, changed file or unknown receipt retains the journal instead.
        pub fn remove_released_payloads_if_unchanged(
            &self,
            snapshot: &File,
            expected: &[u8],
        ) -> Result<bool> {
            self.remove_released_payloads_with(snapshot, expected, || Ok(()))
        }

        fn remove_released_payloads_with(
            &self,
            snapshot: &File,
            expected: &[u8],
            before_mutation: impl FnOnce() -> Result<()>,
        ) -> Result<bool> {
            self.verify()?;
            require_named_bytes(
                self.directory.as_fd(),
                &self.journal_name,
                snapshot,
                expected,
                JournalFileRole::Current,
            )?;
            let lease: DurableJobLease = serde_json::from_slice(expected)?;
            ensure!(
                serde_json::from_slice::<serde_json::Value>(expected)?
                    == serde_json::to_value(&lease)?,
                "unmodeled job journal fields retain evidence custody"
            );
            ensure!(
                self.journal_name.to_str()? == format!("{}.json", lease.identity.local_wrapper_id),
                "custody release is not under its canonical wrapper journal"
            );
            let release = lease
                .custody_release
                .as_ref()
                .context("job journal has no explicit custody release")?;
            release.validate_for(&lease)?;
            let mut payloads = Vec::with_capacity(release.payloads.len());
            for payload in &release.payloads {
                let name = CString::new(payload.name.as_str())?;
                let held = read_released_payload_at(self.directory.as_fd(), &name, payload)?;
                payloads.push((name, held, payload));
            }
            before_mutation()?;
            self.verify()?;
            require_named_bytes(
                self.directory.as_fd(),
                &self.journal_name,
                snapshot,
                expected,
                JournalFileRole::Current,
            )?;
            // Validate the complete set before the first unlink, including
            // names already absent on entry. Never remove a good first payload
            // after discovering that another one was replaced or corrupted.
            for (name, held, payload) in &payloads {
                require_released_payload_at(self.directory.as_fd(), name, held.as_ref(), payload)?;
            }
            for (name, held, payload) in &payloads {
                self.verify()?;
                require_named_bytes(
                    self.directory.as_fd(),
                    &self.journal_name,
                    snapshot,
                    expected,
                    JournalFileRole::Current,
                )?;
                require_released_payload_at(self.directory.as_fd(), name, held.as_ref(), payload)?;
                if held.is_some()
                    && rustix::fs::unlinkat(
                        self.directory.as_fd(),
                        name.as_c_str(),
                        rustix::fs::AtFlags::empty(),
                    )
                    .is_err()
                {
                    let _ = self.directory.sync_all();
                    return Ok(false);
                }
            }
            if self.directory.sync_all().is_err() {
                return Ok(false);
            }
            self.verify()?;
            require_named_bytes(
                self.directory.as_fd(),
                &self.journal_name,
                snapshot,
                expected,
                JournalFileRole::Current,
            )?;
            Ok(true)
        }

        /// The caller supplies its history-retention policy. This operation
        /// only removes the exact unchanged journal inspected under this gate;
        /// it never removes staging, sidecars, source trees or the gate itself.
        /// An ordinary unlink failure is best effort (`false`), while changed
        /// evidence or an unsafe namespace is an error and must be retained.
        pub fn remove_journal_if_unchanged(
            &self,
            snapshot: &File,
            expected: &[u8],
        ) -> Result<bool> {
            self.verify()?;
            let (named_file, bytes) = read_regular_at(self.directory.as_fd(), &self.journal_name)?;
            let held = snapshot.metadata()?;
            let named = named_file.metadata()?;
            ensure!(
                held.is_file()
                    && named.is_file()
                    && held.dev() == named.dev()
                    && held.ino() == named.ino()
                    && held.uid() == rustix::process::geteuid().as_raw()
                    && named.uid() == held.uid()
                    && held.nlink() == 1
                    && named.nlink() == 1
                    && named.mode() & 0o022 == 0
                    && bytes == expected,
                "job journal changed before history reaping"
            );
            self.verify()?;
            if rustix::fs::unlinkat(
                self.directory.as_fd(),
                self.journal_name.as_c_str(),
                rustix::fs::AtFlags::empty(),
            )
            .is_err()
            {
                return Ok(false);
            }
            // Reappearing disposable history after a failed directory sync is
            // harmless; a later scan can repeat the same policy and checks.
            let _ = self.directory.sync_all();
            Ok(true)
        }

        /// Unlink this held gate once its journal is gone. Only the empty,
        /// private lock of a canonical wrapper journal whose inode is at least
        /// `min_age` old qualifies, so a wrapper that has just created its
        /// gate and not yet published its journal keeps it. The unlink happens
        /// while this handle holds the exclusive lock: a process that opened
        /// the inode earlier and locks it after the release fails `verify` in
        /// `try_acquire`, because the name no longer names that inode, so it
        /// can never share ownership with a gate created later under the same
        /// name. Without a directory sync a crash can bring the empty lock
        /// back, which a later pass removes again.
        pub fn remove_orphaned_gate(&self, min_age: Duration) -> Result<bool> {
            let canonical = self
                .journal_name
                .to_str()
                .ok()
                .and_then(|name| name.strip_suffix(".json"))
                .is_some_and(canonical_wrapper);
            if !canonical {
                return Ok(false);
            }
            self.verify()?;
            match rustix::fs::statat(
                self.directory.as_fd(),
                self.journal_name.as_c_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(_) => return Ok(false),
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(std::io::Error::from(error).into()),
            }
            let metadata = self.gate.metadata()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("system time is before the Unix epoch")?
                .as_secs();
            let settled = |seconds: i64| {
                u64::try_from(seconds)
                    .ok()
                    .and_then(|seconds| now.checked_sub(seconds))
                    .is_some_and(|age| age >= min_age.as_secs())
            };
            if metadata.len() != 0 || !settled(metadata.mtime()) || !settled(metadata.ctime()) {
                return Ok(false);
            }
            self.verify()?;
            Ok(rustix::fs::unlinkat(
                self.directory.as_fd(),
                self.gate_name.as_c_str(),
                rustix::fs::AtFlags::empty(),
            )
            .is_ok())
        }
    }

    impl Drop for JobJournalGate {
        fn drop(&mut self) {
            // flock() locks are associated with the open file description: if
            // another thread forks a subprocess (e.g., ssh/rsync) before this
            // handle drops, O_CLOEXEC only closes the child's copy at execve().
            // Closing our fd alone would leave the lock held until the child
            // completes execve(), causing immediate try_acquire() callers in
            // this process to observe spurious EWOULDBLOCK under load. Calling
            // unlock() (flock LOCK_UN) releases the kernel lock immediately.
            let _ = self.gate.unlock();
        }
    }

    fn publish_snapshot_name(
        directory: BorrowedFd<'_>,
        temporary: &CStr,
        name: &CStr,
    ) -> Result<()> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "redox"
        ))]
        {
            rustix::fs::renameat_with(
                directory,
                temporary,
                directory,
                name,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            Ok(())
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "redox"
        )))]
        {
            let _ = (directory, temporary, name);
            anyhow::bail!(
                "atomic no-replace journal snapshots are unsupported on this platform; current recovery evidence retained"
            )
        }
    }

    #[cfg(all(
        test,
        any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "redox"
        )
    ))]
    mod tests {
        use super::*;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        fn write_private(path: &Path, bytes: &[u8]) {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        }

        struct Fixture {
            root: tempfile::TempDir,
            path: PathBuf,
            lease: DurableJobLease,
            bytes: Vec<u8>,
            gate: JobJournalGate,
        }

        impl Fixture {
            fn new() -> Self {
                let root = tempfile::Builder::new()
                    .disable_cleanup(true)
                    .tempdir()
                    .unwrap();
                let directory = root.path().join("jobs");
                std::fs::create_dir(&directory).unwrap();
                let path = directory.join("lease.json");
                let mut lease = DurableJobLease::new(
                    super::super::JobIdentity::new_local(),
                    12345,
                    None,
                    None,
                    1,
                    true,
                    false,
                    "blake3:fixture".into(),
                );
                lease.admit(41, "first-worker".into(), 2);
                lease.exit_code = Some(137);
                lease.recovery = Some(serde_json::json!({
                    "retired": true,
                    "retained_root": "/worker/retained-source",
                    "returned": 102,
                    "phases": [{"complete": false, "pending": ["report", "original-hash"]}],
                }));
                let mut value = serde_json::to_value(&lease).unwrap();
                // The current typed reader does not understand this field.
                // Re-serializing the lease would silently lose these bytes.
                value["future_custody"] = serde_json::json!({
                    "staging": "/custom/retrieval/old-attempt",
                    "opaque": [1, "preserve exactly", {"version": 9}],
                });
                let bytes = serde_json::to_vec_pretty(&value).unwrap();
                write_private(&path, &bytes);
                let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
                Self {
                    root,
                    path,
                    lease,
                    bytes,
                    gate,
                }
            }

            fn snapshot_path(&self) -> PathBuf {
                self.path.parent().unwrap().join(format!(
                    "{}.recovery-{}.before",
                    self.lease.identity.local_wrapper_id,
                    blake3::hash(&self.bytes).to_hex()
                ))
            }

            fn temporary_paths(&self) -> Vec<PathBuf> {
                std::fs::read_dir(self.path.parent().unwrap())
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| {
                        path.file_name()
                            .unwrap()
                            .as_bytes()
                            .starts_with(b".recovery-snapshot-")
                    })
                    .collect()
            }

            fn released() -> Self {
                use super::super::{JobIdentity, JobLeaseCustodyRelease};

                let root = tempfile::Builder::new()
                    .disable_cleanup(true)
                    .tempdir()
                    .unwrap();
                let directory = root.path().join("jobs");
                std::fs::create_dir(&directory).unwrap();
                let mut lease = DurableJobLease::new(
                    JobIdentity::new_local(),
                    12345,
                    None,
                    None,
                    1,
                    true,
                    false,
                    "blake3:released-fixture".into(),
                );
                lease.admit(41, "first-worker".into(), 2);
                lease.exit_code = Some(0);
                lease.acknowledge_terminal(3);
                // The common layer binds these bytes without interpreting
                // delivery flags or acquiring any resource named inside them.
                lease.recovery = Some(serde_json::json!({
                    "version": 2, "returned": 0, "retired": true,
                    "opaque_hook_evidence": {"preserve": [1, "exactly"]},
                }));
                let mut payloads = Vec::new();
                for label in [
                    "cargo-stdout",
                    "cargo-stderr",
                    "cargo-delivery",
                    "publication",
                ] {
                    let name = if label == "publication" {
                        format!(".rch-publication-{}.journal", uuid::Uuid::new_v4().simple())
                    } else {
                        format!(
                            "{}.{label}-{}",
                            lease.identity.local_wrapper_id,
                            uuid::Uuid::new_v4()
                        )
                    };
                    let bytes = format!("exact completed {label} bytes").into_bytes();
                    write_private(&directory.join(&name), &bytes);
                    payloads.push(JobLeasePayload {
                        name,
                        bytes: bytes.len() as u64,
                        blake3: blake3::hash(&bytes).to_hex().to_string(),
                    });
                }
                lease.custody_release = Some(JobLeaseCustodyRelease {
                    version: 1,
                    recovery_blake3: blake3::hash(
                        &serde_json::to_vec(lease.recovery.as_ref().unwrap()).unwrap(),
                    )
                    .to_hex()
                    .to_string(),
                    payloads,
                });
                let path = directory.join(format!("{}.json", lease.identity.local_wrapper_id));
                let bytes = serde_json::to_vec_pretty(&lease).unwrap();
                write_private(&path, &bytes);
                let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
                Self {
                    root,
                    path,
                    lease,
                    bytes,
                    gate,
                }
            }

            fn payload_paths(&self) -> Vec<PathBuf> {
                self.lease
                    .custody_release
                    .as_ref()
                    .unwrap()
                    .payloads
                    .iter()
                    .map(|payload| self.path.parent().unwrap().join(&payload.name))
                    .collect()
            }
        }

        fn prunable_history(directory: &Path) -> (DurableJobLease, PathBuf) {
            let mut lease = DurableJobLease::new(
                super::super::JobIdentity::new_local(),
                std::process::id(),
                None,
                None,
                1,
                true,
                false,
                "blake3:disposable-history".into(),
            );
            lease.acknowledge_terminal(1);
            let path = directory.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private(&path, &serde_json::to_vec(&lease).unwrap());
            (lease, path)
        }

        #[test]
        fn census_inodes_match_the_read_journal_and_change_on_republication() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (lease, path) = prunable_history(root.path());
            let name = path.file_name().unwrap().to_owned();
            let directory = JobLeaseDirectory::open(root.path()).unwrap();
            let enumerated = |directory: &JobLeaseDirectory| {
                directory
                    .entries_with_inodes()
                    .unwrap()
                    .map(Result::unwrap)
                    .find(|(entry, _)| *entry == name)
                    .unwrap()
                    .1
            };
            let (read, bytes) = directory.read_lease_bytes_with_inode(&name).unwrap();
            assert_eq!(bytes, serde_json::to_vec(&lease).unwrap());
            assert_eq!(read, std::fs::metadata(&path).unwrap().ino());
            assert_eq!(enumerated(&directory), read);
            assert_eq!(
                directory.identity().unwrap(),
                (
                    std::fs::metadata(root.path()).unwrap().dev(),
                    std::fs::metadata(root.path()).unwrap().ino()
                )
            );

            // Writers publish by renaming a complete temporary over the name.
            let temporary = root.path().join(".republished.tmp");
            write_private(&temporary, b"{}");
            std::fs::rename(&temporary, &path).unwrap();
            let (republished, bytes) = directory.read_lease_bytes_with_inode(&name).unwrap();
            assert_eq!(bytes, b"{}");
            assert_ne!(republished, read);
            assert_eq!(enumerated(&directory), republished);
        }

        #[test]
        fn orphaned_gate_removal_requires_an_old_empty_gate_without_its_journal() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (_, path) = prunable_history(root.path());
            let lock = path.with_extension("recovery.lock");
            let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
            // A gate whose journal still exists is never an orphan.
            assert!(!gate.remove_orphaned_gate(Duration::ZERO).unwrap());
            assert!(lock.is_file());
            std::fs::rename(&path, root.path().join("moved-away")).unwrap();
            // A recent gate may belong to a wrapper about to publish.
            assert!(
                !gate
                    .remove_orphaned_gate(Duration::from_secs(3600))
                    .unwrap()
            );
            assert!(lock.is_file());
            // A lock with bytes is not one this gate created.
            std::fs::write(&lock, b"x").unwrap();
            assert!(!gate.remove_orphaned_gate(Duration::ZERO).unwrap());
            std::fs::OpenOptions::new()
                .write(true)
                .open(&lock)
                .unwrap()
                .set_len(0)
                .unwrap();
            assert!(gate.remove_orphaned_gate(Duration::ZERO).unwrap());
            assert!(!lock.exists());
            drop(gate);

            // The next owner creates a new gate and owns it exclusively.
            let next = JobJournalGate::try_acquire(&path).unwrap().unwrap();
            assert!(lock.is_file());
            assert!(JobJournalGate::try_acquire(&path).unwrap().is_none());
            drop(next);

            // Only canonical wrapper journals qualify.
            let foreign = root.path().join("lease.json");
            let gate = JobJournalGate::try_acquire(&foreign).unwrap().unwrap();
            assert!(!gate.remove_orphaned_gate(Duration::ZERO).unwrap());
            assert!(foreign.with_extension("recovery.lock").is_file());
        }

        #[test]
        fn journal_reads_reject_oversized_files_without_discarding_evidence() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (lease, path) = prunable_history(root.path());
            let original = serde_json::to_vec(&lease).unwrap();
            let expanded = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            // A sparse file exercises the production 64 MiB bound without
            // constructing a large fixture allocation in the test itself.
            expanded.set_len(MAX_JOB_LEASE_JOURNAL_BYTES + 1).unwrap();
            let metadata = expanded.metadata().unwrap();
            let directory = JobLeaseDirectory::open(root.path()).unwrap();
            let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();

            for error in [
                read_lease_bytes(&path).unwrap_err(),
                directory
                    .read_lease_bytes(path.file_name().unwrap())
                    .unwrap_err(),
                gate.read_snapshot().unwrap_err(),
            ] {
                assert!(error.to_string().contains("exceeding"), "{error:#}");
                assert!(error.to_string().contains("evidence retained"), "{error:#}");
            }
            let after = std::fs::metadata(&path).unwrap();
            assert_eq!(after.ino(), metadata.ino());
            assert_eq!(after.len(), MAX_JOB_LEASE_JOURNAL_BYTES + 1);
            let mut prefix = vec![0; original.len()];
            File::open(&path).unwrap().read_exact(&mut prefix).unwrap();
            assert_eq!(prefix, original);
            assert!(path.with_extension("recovery.lock").is_file());
        }

        #[test]
        fn journal_byte_limit_accepts_boundary_and_rejects_growth_after_metadata() {
            use std::io::Seek;

            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let path = root.path().join("bounded.json");
            let original = b"{\"retained\":true}";
            write_private(&path, original);
            let limit = u64::try_from(original.len()).unwrap();
            let mut boundary = File::open(&path).unwrap();
            let observed_len = boundary.metadata().unwrap().len();
            assert_eq!(
                read_bounded_journal_bytes(&mut boundary, observed_len, limit).unwrap(),
                original
            );

            let mut growing = File::open(&path).unwrap();
            let observed_len = growing.metadata().unwrap().len();
            let suffix = b" additional retained evidence";
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(suffix)
                .unwrap();
            // This is an actual growth between metadata and read on the same
            // opened inode. The reader must inspect at most one overflow byte.
            let error = read_bounded_journal_bytes(&mut growing, observed_len, limit).unwrap_err();
            assert!(error.to_string().contains("grew beyond"), "{error:#}");
            assert_eq!(growing.stream_position().unwrap(), limit + 1);

            let mut oversized = File::open(&path).unwrap();
            let observed_len = oversized.metadata().unwrap().len();
            assert!(read_bounded_journal_bytes(&mut oversized, observed_len, limit).is_err());
            assert_eq!(oversized.stream_position().unwrap(), 0);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                [original.as_slice(), suffix.as_slice()].concat()
            );
        }

        #[test]
        fn prune_retains_oversized_journal_and_reclaims_eligible_neighbor() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (_, oversized_path) = prunable_history(root.path());
            let oversized_file = std::fs::OpenOptions::new()
                .write(true)
                .open(&oversized_path)
                .unwrap();
            oversized_file
                .set_len(MAX_JOB_LEASE_JOURNAL_BYTES + 1)
                .unwrap();
            let oversized_inode = oversized_file.metadata().unwrap().ino();
            let (eligible, eligible_path) = prunable_history(root.path());

            let preview = prune_job_leases(root.path(), Duration::from_secs(3600), false).unwrap();
            assert_eq!(preview.entries_scanned, 2);
            assert_eq!(preview.leases_scanned, 2);
            assert_eq!(
                preview.candidates,
                std::slice::from_ref(&eligible.identity.local_wrapper_id)
            );
            assert!(preview.reclaimed.is_empty());
            assert_eq!(preview.retained, 1);
            assert_eq!(preview.errors.len(), 1);
            assert!(preview.errors[0].error.contains("exceeding"));
            assert!(eligible_path.is_file());
            assert!(!oversized_path.with_extension("recovery.lock").exists());
            assert!(!eligible_path.with_extension("recovery.lock").exists());

            let applied = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert_eq!(applied.reclaimed, [eligible.identity.local_wrapper_id]);
            assert_eq!(applied.retained, 1);
            assert_eq!(applied.errors.len(), 1);
            assert!(!eligible_path.exists());
            let after = std::fs::metadata(&oversized_path).unwrap();
            assert_eq!(after.ino(), oversized_inode);
            assert_eq!(after.len(), MAX_JOB_LEASE_JOURNAL_BYTES + 1);
            assert!(!oversized_path.with_extension("recovery.lock").exists());
        }

        #[test]
        fn prune_reasons_follow_the_existing_eligibility_boundary() {
            use LeaseRetentionReason as Reason;
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (mut lease, path) = prunable_history(root.path());
            lease.heartbeat_unix_ms = 100;
            assert_eq!(retention_reason(&path, &lease, 110, 10), None);
            assert!(lease_reap_candidate(&path, &lease, 110, 10));
            assert_eq!(
                retention_reason(&path, &lease, 109, 10),
                Some(Reason::WithinRetention)
            );
            assert_eq!(
                retention_reason(&path, &lease, 99, 0),
                Some(Reason::FutureHeartbeat)
            );
            assert_eq!(
                retention_reason(&path.with_extension("other"), &lease, 110, 10),
                Some(Reason::IdentityMismatch)
            );
            lease.schema_version = u32::MAX;
            assert_eq!(
                retention_reason(&path, &lease, 110, 10),
                Some(Reason::UnsupportedSchema)
            );
            lease.schema_version = 1;
            lease.exit_code = Some(0);
            lease.recovery = Some(serde_json::json!({"retired": true}));
            lease.custody_release = Some(super::super::JobLeaseCustodyRelease {
                version: 1,
                recovery_blake3: "0".repeat(64),
                payloads: Vec::new(),
            });
            assert_eq!(
                retention_reason(&path, &lease, 110, 10),
                Some(Reason::InvalidCustodyRelease)
            );
            assert!(!lease_reap_candidate(&path, &lease, u64::MAX, 0));
        }

        #[test]
        fn prune_preview_never_creates_gates_or_discards_unknown_custody() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (eligible, eligible_path) = prunable_history(root.path());
            let (retained, retained_path) = prunable_history(root.path());
            let mut value = serde_json::to_value(retained).unwrap();
            value["future_custody"] = serde_json::json!({"pending_delivery": true});
            let retained_bytes = serde_json::to_vec(&value).unwrap();
            std::fs::write(&retained_path, &retained_bytes).unwrap();

            let report = prune_job_leases(root.path(), Duration::from_secs(3600), false).unwrap();
            assert_eq!(report.entries_scanned, 2);
            assert_eq!(report.leases_scanned, 2);
            assert_eq!(
                report.candidates,
                std::slice::from_ref(&eligible.identity.local_wrapper_id)
            );
            assert!(report.reclaimed.is_empty());
            assert_eq!(report.retained, 1);
            assert_eq!(
                report.retained_by_reason,
                BTreeMap::from([(LeaseRetentionReason::UnmodeledFields, 1)])
            );
            assert!(report.errors.is_empty());
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
            assert_eq!(
                std::fs::read(&eligible_path).unwrap(),
                serde_json::to_vec(&eligible).unwrap()
            );
            assert_eq!(std::fs::read(&retained_path).unwrap(), retained_bytes);

            let applied = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert_eq!(applied.reclaimed, [eligible.identity.local_wrapper_id]);
            assert_eq!(std::fs::read(&retained_path).unwrap(), retained_bytes);
            assert!(!retained_path.with_extension("recovery.lock").exists());
        }

        #[test]
        fn prune_revalidates_refreshed_unknown_and_missing_candidates() {
            for change in ["heartbeat", "unknown-fields", "missing"] {
                let root = tempfile::Builder::new()
                    .disable_cleanup(true)
                    .tempdir()
                    .unwrap();
                let (mut lease, path) = prunable_history(root.path());
                let saved = root.path().join("retained-before-prune");
                let report = prune_job_leases_with(
                    root.path(),
                    Duration::from_secs(3600),
                    true,
                    |candidate| {
                        assert_eq!(candidate, path);
                        match change {
                            "heartbeat" => {
                                lease.state = super::super::JobLifecycleState::Running;
                                lease.terminal_acknowledged = false;
                                lease.heartbeat_unix_ms = u64::MAX;
                                std::fs::write(candidate, serde_json::to_vec(&lease)?)?;
                            }
                            "unknown-fields" => {
                                let mut value = serde_json::to_value(&lease)?;
                                value["future_custody"] = serde_json::json!({"pending": true});
                                std::fs::write(candidate, serde_json::to_vec(&value)?)?;
                            }
                            "missing" => std::fs::rename(candidate, &saved)?,
                            _ => unreachable!(),
                        }
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(report.candidates.len(), 1, "{change}");
                assert!(report.reclaimed.is_empty(), "{change}");
                assert_eq!(report.changed, 1, "{change}");
                assert_eq!(report.retained, 1, "{change}");
                assert_eq!(
                    report.retained_by_reason,
                    BTreeMap::from([(LeaseRetentionReason::Changed, 1)])
                );
                assert!(report.errors.is_empty(), "{change}: {:?}", report.errors);
                assert!(if change == "missing" {
                    saved.is_file()
                } else {
                    path.is_file()
                });
            }
        }

        #[test]
        fn prune_defers_busy_ownership_and_keeps_the_same_gate_inode() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (lease, path) = prunable_history(root.path());
            let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
            let gate_path = path.with_extension("recovery.lock");
            let inode = gate.lock_metadata().unwrap().ino();
            let busy = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert_eq!(busy.busy, 1);
            assert!(busy.reclaimed.is_empty());
            assert!(busy.errors.is_empty());
            assert!(path.is_file());
            drop(gate);

            let complete = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert_eq!(complete.reclaimed, [lease.identity.local_wrapper_id]);
            assert!(!path.exists());
            assert_eq!(std::fs::metadata(&gate_path).unwrap().ino(), inode);
            let retry = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert!(retry.candidates.is_empty());
            assert!(retry.errors.is_empty());
            assert_eq!(std::fs::metadata(&gate_path).unwrap().ino(), inode);
        }

        #[test]
        fn job_journal_gate_drop_releases_flock_even_with_duplicated_descriptor() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let (_lease, path) = prunable_history(root.path());
            let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
            // Simulate a concurrent fork() in another thread that duplicated the
            // open file description before execve() processed O_CLOEXEC.
            let inherited_pre_exec = gate.gate.try_clone().unwrap();
            assert!(
                JobJournalGate::try_acquire(&path).unwrap().is_none(),
                "held gate must block competing acquisition"
            );
            drop(gate);
            // Even while the duplicated descriptor is still open, Drop must have
            // issued flock(LOCK_UN) so immediate re-acquisition succeeds cleanly.
            let reacquired = JobJournalGate::try_acquire(&path).unwrap();
            assert!(
                reacquired.is_some(),
                "dropping JobJournalGate must release the open-file-description flock immediately"
            );
            drop(reacquired);
            drop(inherited_pre_exec);
        }

        #[test]
        fn prune_verifies_released_payloads_before_removing_the_index() {
            for changed_payload in [false, true] {
                let fixture = Fixture::released();
                let payloads = fixture.payload_paths();
                let predecessor = fixture.path.with_extension("recovery-preserved.before");
                write_private(&predecessor, b"independent retained evidence");
                if changed_payload {
                    std::fs::write(&payloads[1], b"changed delivery evidence").unwrap();
                }
                drop(fixture.gate);
                let report = prune_job_leases(
                    fixture.path.parent().unwrap(),
                    Duration::from_secs(3600),
                    true,
                )
                .unwrap();
                assert_eq!(report.candidates, [fixture.lease.identity.local_wrapper_id]);
                if changed_payload {
                    assert!(report.reclaimed.is_empty());
                    assert_eq!(report.errors.len(), 1);
                    assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                    assert!(payloads.iter().all(|path| path.is_file()));
                } else {
                    assert_eq!(report.reclaimed.len(), 1);
                    assert!(report.errors.is_empty());
                    assert!(!fixture.path.exists());
                    assert!(payloads.iter().all(|path| !path.exists()));
                }
                assert_eq!(
                    std::fs::read(predecessor).unwrap(),
                    b"independent retained evidence"
                );
                assert!(fixture.path.with_extension("recovery.lock").is_file());
            }
        }

        #[test]
        fn prune_reports_non_utf8_journal_names_without_losing_the_exact_path() {
            use std::os::unix::ffi::OsStringExt;

            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let path = root
                .path()
                .join(std::ffi::OsString::from_vec(b"unknown-\xff.json".to_vec()));
            write_private(&path, b"unreadable retained journal");
            let report = prune_job_leases(root.path(), Duration::from_secs(3600), true).unwrap();
            assert_eq!(report.errors.len(), 1);
            assert_eq!(
                report.errors[0].path_bytes.as_deref(),
                Some(path.as_os_str().as_bytes())
            );
            let encoded = serde_json::to_value(&report).unwrap();
            assert!(encoded["errors"][0]["path"].is_string());
            assert!(encoded["errors"][0]["path_bytes"].is_array());
            assert_eq!(std::fs::read(path).unwrap(), b"unreadable retained journal");
        }

        #[test]
        fn lease_directory_census_reuses_and_verifies_its_original_parent() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let parent = root.path().join("journals");
            std::fs::create_dir(&parent).unwrap();
            write_private(&parent.join("first.json"), b"first journal");
            write_private(&parent.join("second.json"), b"second journal");
            let directory = JobLeaseDirectory::open(&parent).unwrap();
            let gate = JobJournalGate::try_acquire(&parent.join("first.json"))
                .unwrap()
                .unwrap();
            directory.verify_gate(&gate).unwrap();
            let other = root.path().join("other-journals");
            std::fs::create_dir(&other).unwrap();
            let foreign_gate = JobJournalGate::try_acquire(&other.join("first.json"))
                .unwrap()
                .unwrap();
            assert!(directory.verify_gate(&foreign_gate).is_err());
            assert_eq!(
                directory
                    .read_lease_bytes(OsStr::new("first.json"))
                    .unwrap(),
                b"first journal"
            );
            assert_eq!(
                directory
                    .read_lease_bytes(OsStr::new("second.json"))
                    .unwrap(),
                b"second journal"
            );
            assert!(
                directory
                    .read_lease_bytes(OsStr::new("../journals/first.json"))
                    .is_err()
            );
            std::os::unix::fs::symlink(parent.join("first.json"), parent.join("alias.json"))
                .unwrap();
            assert!(
                directory
                    .read_lease_bytes(OsStr::new("alias.json"))
                    .is_err()
            );
            directory.verify().unwrap();

            let saved = root.path().join("original-journals");
            std::fs::rename(&parent, &saved).unwrap();
            std::fs::create_dir(&parent).unwrap();
            write_private(&parent.join("first.json"), b"replacement journal");
            let names = directory
                .entries()
                .unwrap()
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap();
            assert!(names.iter().any(|name| name == "second.json"));
            assert!(names.iter().any(|name| name == "alias.json"));
            assert_eq!(
                directory
                    .read_lease_bytes(OsStr::new("first.json"))
                    .unwrap(),
                b"first journal"
            );
            assert!(directory.verify().is_err());
            assert!(directory.verify_gate(&gate).is_err());
            assert_eq!(
                std::fs::read(parent.join("first.json")).unwrap(),
                b"replacement journal"
            );
            assert_eq!(
                std::fs::read(saved.join("first.json")).unwrap(),
                b"first journal"
            );
        }

        #[test]
        fn custody_release_reclaims_exact_payloads_before_the_journal_and_can_resume() {
            for interrupted in [false, true] {
                let fixture = Fixture::released();
                let paths = fixture.payload_paths();
                let unrelated = fixture.path.parent().unwrap().join(format!(
                    ".rch-publication-{}.journal",
                    uuid::Uuid::new_v4().simple()
                ));
                let cancel = fixture.path.with_extension("cancel");
                let predecessor = fixture.root.path().join("artifact-policy-preserved.before");
                let caller_output = fixture.root.path().join("caller-output");
                for path in [&unrelated, &cancel, &predecessor, &caller_output] {
                    write_private(path, b"preserve unrelated custody");
                }
                let removed_before_restart = fixture.root.path().join("already-unlinked-payload");
                if interrupted {
                    // Simulate a crash after one exact name was unlinked, while
                    // preserving its bytes outside the helper's namespace.
                    std::fs::rename(&paths[0], &removed_before_restart).unwrap();
                }
                let (snapshot, bytes) = fixture.gate.read_snapshot().unwrap();
                assert!(
                    fixture
                        .gate
                        .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                        .unwrap()
                );
                assert!(paths.iter().all(|path| !path.exists()));
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                // A crash after the last unlink but before removing the index
                // also resumes safely from the same persisted release.
                assert!(
                    fixture
                        .gate
                        .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                        .unwrap()
                );
                assert!(
                    fixture
                        .gate
                        .remove_journal_if_unchanged(&snapshot, &bytes)
                        .unwrap()
                );
                assert!(!fixture.path.exists());
                assert!(fixture.path.with_extension("recovery.lock").is_file());
                for path in [&unrelated, &cancel, &predecessor, &caller_output] {
                    assert_eq!(std::fs::read(path).unwrap(), b"preserve unrelated custody");
                }
                if interrupted {
                    assert!(removed_before_restart.is_file());
                }
            }
        }

        #[test]
        fn custody_release_refuses_hostile_or_changed_payloads_before_any_unlink() {
            for change in [
                "symlink",
                "hardlink",
                "fifo",
                "directory",
                "writable",
                "length",
                "digest",
            ] {
                let fixture = Fixture::released();
                let paths = fixture.payload_paths();
                let target = paths.last().unwrap();
                let original = std::fs::read(target).unwrap();
                let preserved = fixture.root.path().join("preserved-payload");
                let unrelated = fixture.root.path().join("source-file");
                write_private(&unrelated, b"caller source must remain");
                match change {
                    "symlink" | "fifo" | "directory" => {
                        std::fs::rename(target, &preserved).unwrap();
                        match change {
                            "symlink" => std::os::unix::fs::symlink(&unrelated, target).unwrap(),
                            "fifo" => assert!(
                                std::process::Command::new("mkfifo")
                                    .arg(target)
                                    .status()
                                    .unwrap()
                                    .success()
                            ),
                            "directory" => std::fs::create_dir(target).unwrap(),
                            _ => unreachable!(),
                        }
                    }
                    "hardlink" => std::fs::hard_link(target, &preserved).unwrap(),
                    "writable" => {
                        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o666))
                            .unwrap()
                    }
                    "length" => std::fs::write(target, b"changed length").unwrap(),
                    "digest" => {
                        let mut changed = original.clone();
                        changed[0] ^= 1;
                        std::fs::write(target, changed).unwrap();
                    }
                    _ => unreachable!(),
                }
                let inode = std::fs::symlink_metadata(target).unwrap().ino();
                let (snapshot, bytes) = fixture.gate.read_snapshot().unwrap();
                assert!(
                    fixture
                        .gate
                        .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                        .is_err(),
                    "{change}"
                );
                assert!(paths[..3].iter().all(|path| path.is_file()), "{change}");
                assert_eq!(std::fs::symlink_metadata(target).unwrap().ino(), inode);
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                assert_eq!(
                    std::fs::read(&unrelated).unwrap(),
                    b"caller source must remain"
                );
            }
        }

        #[test]
        fn custody_release_revalidates_the_whole_set_and_held_namespace_before_unlink() {
            for change in [
                "parent",
                "gate",
                "journal",
                "journal_inode",
                "payload_inode",
                "payload_bytes",
                "missing_appears",
            ] {
                let fixture = Fixture::released();
                let paths = fixture.payload_paths();
                let target = paths.last().unwrap();
                let payload_bytes = std::fs::read(target).unwrap();
                let preserved = fixture.root.path().join("preserved");
                if change == "missing_appears" {
                    std::fs::rename(target, &preserved).unwrap();
                }
                let (snapshot, bytes) = fixture.gate.read_snapshot().unwrap();
                let result = fixture
                    .gate
                    .remove_released_payloads_with(&snapshot, &bytes, || {
                        match change {
                            "parent" => {
                                std::fs::rename(fixture.path.parent().unwrap(), &preserved)?;
                                std::fs::create_dir(fixture.path.parent().unwrap())?;
                            }
                            "gate" => {
                                std::fs::rename(
                                    fixture.path.with_extension("recovery.lock"),
                                    &preserved,
                                )?;
                                write_private(
                                    &fixture.path.with_extension("recovery.lock"),
                                    b"replacement gate",
                                );
                            }
                            "journal" => std::fs::write(&fixture.path, b"replacement journal")?,
                            "journal_inode" => {
                                std::fs::rename(&fixture.path, &preserved)?;
                                write_private(&fixture.path, &fixture.bytes);
                            }
                            "payload_inode" => {
                                std::fs::rename(target, &preserved)?;
                                write_private(target, &payload_bytes);
                            }
                            "payload_bytes" => {
                                let mut changed = payload_bytes.clone();
                                changed[0] ^= 1;
                                std::fs::write(target, changed)?;
                            }
                            "missing_appears" => write_private(target, &payload_bytes),
                            _ => unreachable!(),
                        }
                        Ok(())
                    });
                assert!(result.is_err(), "accepted {change}");
                let parent = if change == "parent" {
                    preserved.as_path()
                } else {
                    fixture.path.parent().unwrap()
                };
                for path in &paths {
                    assert!(
                        parent.join(path.file_name().unwrap()).exists(),
                        "{change}: {}",
                        path.display()
                    );
                }
                assert!(parent.join(fixture.path.file_name().unwrap()).exists());
            }
        }

        #[test]
        fn custody_release_refuses_unknown_lease_fields_and_subsequent_snapshots() {
            let fixture = Fixture::released();
            assert!(fixture.gate.retain_snapshot(&fixture.lease).is_err());
            assert!(!fixture.snapshot_path().exists());
            assert!(fixture.temporary_paths().is_empty());
            let mut value = serde_json::to_value(&fixture.lease).unwrap();
            value["future_custody"] = serde_json::json!({"retained": "/unknown/source"});
            std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
            let (snapshot, bytes) = fixture.gate.read_snapshot().unwrap();
            assert!(
                fixture
                    .gate
                    .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                    .is_err()
            );
            assert!(fixture.payload_paths().iter().all(|path| path.is_file()));
        }

        #[test]
        fn custody_release_envelope_rejects_unbound_or_excessive_authority() {
            use super::super::{JOB_CUSTODY_RELEASE_MAX_BYTES, JOB_CUSTODY_RELEASE_MAX_PAYLOADS};

            let fixture = Fixture::released();
            let original = fixture.lease.custody_release.as_ref().unwrap();
            original.validate_for(&fixture.lease).unwrap();
            for change in [
                "version",
                "schema",
                "wrapper",
                "state",
                "ack",
                "exit",
                "no_recipe",
                "recipe",
                "recipe_digest",
                "payload_digest",
                "duplicate",
                "duplicate_role",
                "absolute",
                "traversal",
                "foreign_wrapper",
                "cancel",
                "snapshot",
                "cargo_uuid",
                "publication_uuid",
                "too_many",
                "too_large",
                "overflow",
            ] {
                let mut lease = fixture.lease.clone();
                let mut release = original.clone();
                match change {
                    "version" => release.version = 2,
                    "schema" => {
                        lease.schema_version = super::super::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
                    }
                    "wrapper" => lease.identity.local_wrapper_id = "rchw-not-canonical".into(),
                    "state" => lease.state = super::super::JobLifecycleState::Running,
                    "ack" => lease.terminal_acknowledged = false,
                    "exit" => lease.exit_code = Some(101),
                    "no_recipe" => lease.recovery = None,
                    "recipe" => {
                        lease.recovery.as_mut().unwrap()["opaque_hook_evidence"] = false.into()
                    }
                    "recipe_digest" => release.recovery_blake3 = "0".repeat(64),
                    "payload_digest" => release.payloads[0].blake3 = "A".repeat(64),
                    "duplicate" => release.payloads.push(release.payloads[0].clone()),
                    "duplicate_role" => {
                        let mut extra = release.payloads[0].clone();
                        extra.name = format!(
                            "{}.cargo-stdout-{}",
                            lease.identity.local_wrapper_id,
                            uuid::Uuid::new_v4()
                        );
                        release.payloads.push(extra);
                    }
                    "absolute" => {
                        release.payloads[0].name = format!("/tmp/{}", release.payloads[0].name)
                    }
                    "traversal" => {
                        release.payloads[0].name = format!("../{}", release.payloads[0].name)
                    }
                    "foreign_wrapper" => {
                        release.payloads[0].name = format!(
                            "rchw-{}.cargo-stdout-{}",
                            uuid::Uuid::new_v4(),
                            uuid::Uuid::new_v4()
                        )
                    }
                    "cancel" => {
                        release.payloads[0].name =
                            format!("{}.cancel", lease.identity.local_wrapper_id)
                    }
                    "snapshot" => {
                        release.payloads[0].name = format!(
                            "{}.recovery-{}.before",
                            lease.identity.local_wrapper_id,
                            "0".repeat(64)
                        )
                    }
                    "cargo_uuid" => {
                        release.payloads[0].name = format!(
                            "{}.cargo-stdout-{}",
                            lease.identity.local_wrapper_id,
                            uuid::Uuid::new_v4().simple()
                        )
                    }
                    "publication_uuid" => {
                        release.payloads[3].name =
                            format!(".rch-publication-{}.journal", uuid::Uuid::new_v4())
                    }
                    "too_many" => {
                        release.payloads = (0..=JOB_CUSTODY_RELEASE_MAX_PAYLOADS)
                            .map(|_| JobLeasePayload {
                                name: format!(
                                    ".rch-publication-{}.journal",
                                    uuid::Uuid::new_v4().simple()
                                ),
                                bytes: 0,
                                blake3: blake3::hash(b"").to_hex().to_string(),
                            })
                            .collect();
                    }
                    "too_large" => release.payloads[0].bytes = JOB_CUSTODY_RELEASE_MAX_BYTES,
                    "overflow" => release.payloads[1].bytes = u64::MAX,
                    _ => unreachable!(),
                }
                assert!(release.validate_for(&lease).is_err(), "accepted {change}");
            }
            // The limits admit a full exact boundary, and jobs with no retained
            // local payloads can still release their final recipe index.
            let mut release = original.clone();
            release.payloads.clear();
            release.validate_for(&fixture.lease).unwrap();
            release.payloads = (0..JOB_CUSTODY_RELEASE_MAX_PAYLOADS)
                .map(|_| JobLeasePayload {
                    name: format!(".rch-publication-{}.journal", uuid::Uuid::new_v4().simple()),
                    bytes: JOB_CUSTODY_RELEASE_MAX_BYTES / JOB_CUSTODY_RELEASE_MAX_PAYLOADS as u64,
                    blake3: blake3::hash(b"metadata boundary").to_hex().to_string(),
                })
                .collect();
            release.validate_for(&fixture.lease).unwrap();
            assert!(fixture.payload_paths().iter().all(|path| path.is_file()));
        }

        #[test]
        fn successful_legacy_journal_without_explicit_release_keeps_all_payloads() {
            let fixture = Fixture::released();
            let mut lease = fixture.lease.clone();
            lease.custody_release = None;
            let bytes = serde_json::to_vec(&lease).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("custody_release"));
            let legacy: DurableJobLease = serde_json::from_slice(&bytes).unwrap();
            assert!(legacy.custody_release.is_none());
            std::fs::write(&fixture.path, &bytes).unwrap();
            let (snapshot, bytes) = fixture.gate.read_snapshot().unwrap();
            assert!(
                fixture
                    .gate
                    .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                    .is_err()
            );
            assert!(fixture.payload_paths().iter().all(|path| path.is_file()));
            assert!(fixture.path.is_file());
        }

        #[test]
        fn retained_snapshot_is_exact_private_and_idempotent() {
            let fixture = Fixture::new();
            let snapshot = fixture.gate.retain_snapshot(&fixture.lease).unwrap();
            assert_eq!(snapshot, fixture.snapshot_path());
            assert_eq!(std::fs::read(&snapshot).unwrap(), fixture.bytes);
            let inode = std::fs::metadata(&snapshot).unwrap().ino();
            assert!(private_regular(&std::fs::metadata(&snapshot).unwrap()));
            let name = CString::new(snapshot.file_name().unwrap().as_bytes()).unwrap();
            let observed =
                read_retained_snapshot_at(fixture.gate.directory().as_fd(), &name).unwrap();
            assert_eq!(observed.kind, RetainedSnapshotKind::Recovery);
            assert_eq!(observed.lease, fixture.lease);
            assert_eq!(
                observed.digest,
                blake3::hash(&fixture.bytes).to_hex().as_str()
            );
            assert_eq!(
                fixture.gate.retain_snapshot(&fixture.lease).unwrap(),
                snapshot
            );
            assert_eq!(std::fs::metadata(snapshot).unwrap().ino(), inode);
            assert!(fixture.temporary_paths().is_empty());
            assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
            assert!(!observed.lease.terminal_acknowledged);
            assert_eq!(
                observed.lease.recovery.unwrap()["phases"][0]["complete"],
                false
            );
        }

        #[test]
        fn snapshot_preserves_readable_originals_as_private_idempotent_evidence() {
            for mode in [0o640, 0o644] {
                let fixture = Fixture::new();
                std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(mode))
                    .unwrap();
                let original = std::fs::metadata(&fixture.path).unwrap();
                let snapshot = fixture.gate.retain_snapshot(&fixture.lease).unwrap();
                assert_eq!(snapshot, fixture.snapshot_path());
                let retained = std::fs::metadata(&snapshot).unwrap();
                assert!(private_regular(&retained));
                assert_eq!(retained.mode() & 0o777, 0o600);
                assert_eq!(std::fs::read(&snapshot).unwrap(), fixture.bytes);
                let name = CString::new(snapshot.file_name().unwrap().as_bytes()).unwrap();
                let observed =
                    read_retained_snapshot_at(fixture.gate.directory().as_fd(), &name).unwrap();
                assert_eq!(observed.lease, fixture.lease);
                assert_eq!(
                    fixture.gate.retain_snapshot(&fixture.lease).unwrap(),
                    snapshot
                );
                assert_eq!(std::fs::metadata(&snapshot).unwrap().ino(), retained.ino());
                let current = std::fs::metadata(&fixture.path).unwrap();
                assert_eq!(current.dev(), original.dev());
                assert_eq!(current.ino(), original.ino());
                assert_eq!(current.uid(), original.uid());
                assert_eq!(current.nlink(), original.nlink());
                assert_eq!(current.mode(), original.mode());
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                assert!(fixture.temporary_paths().is_empty());
            }
        }

        #[test]
        fn snapshot_refuses_writable_or_hardlinked_originals_without_mutation() {
            for change in ["group_writable", "other_writable", "hardlink"] {
                let fixture = Fixture::new();
                let alias = fixture.root.path().join("original-alias");
                let mode = match change {
                    "group_writable" => 0o664,
                    "other_writable" => 0o606,
                    "hardlink" => 0o644,
                    _ => unreachable!(),
                };
                std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(mode))
                    .unwrap();
                if change == "hardlink" {
                    std::fs::hard_link(&fixture.path, &alias).unwrap();
                }
                let original = std::fs::metadata(&fixture.path).unwrap();
                assert!(
                    fixture.gate.retain_snapshot(&fixture.lease).is_err(),
                    "accepted {change}"
                );
                let current = std::fs::metadata(&fixture.path).unwrap();
                assert_eq!(current.dev(), original.dev());
                assert_eq!(current.ino(), original.ino());
                assert_eq!(current.mode(), original.mode());
                assert_eq!(current.nlink(), original.nlink());
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                assert!(!fixture.snapshot_path().exists());
                assert!(fixture.temporary_paths().is_empty());
                if change == "hardlink" {
                    assert_eq!(std::fs::read(alias).unwrap(), fixture.bytes);
                }
            }
        }

        #[test]
        fn readable_original_changes_refuse_success_and_preserve_both_records() {
            for change in ["bytes", "inode", "permissions", "hardlink"] {
                let fixture = Fixture::new();
                std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
                let preserved = fixture.root.path().join("original-before-change");
                let result = fixture.gate.retain_snapshot_with(&fixture.lease, |_| {
                    match change {
                        "bytes" => std::fs::write(&fixture.path, b"changed readable journal")?,
                        "inode" => {
                            std::fs::rename(&fixture.path, &preserved)?;
                            write_private(&fixture.path, &fixture.bytes);
                        }
                        "permissions" => std::fs::set_permissions(
                            &fixture.path,
                            std::fs::Permissions::from_mode(0o664),
                        )?,
                        "hardlink" => std::fs::hard_link(&fixture.path, &preserved)?,
                        _ => unreachable!(),
                    }
                    Ok(())
                });
                assert!(result.is_err(), "accepted changed original: {change}");
                let snapshot = fixture.snapshot_path();
                assert_eq!(std::fs::read(&snapshot).unwrap(), fixture.bytes);
                assert!(private_regular(&std::fs::metadata(&snapshot).unwrap()));
                if change == "bytes" {
                    assert_eq!(
                        std::fs::read(&fixture.path).unwrap(),
                        b"changed readable journal"
                    );
                } else {
                    assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                }
                if matches!(change, "inode" | "hardlink") {
                    assert_eq!(std::fs::read(&preserved).unwrap(), fixture.bytes);
                }
                if change == "permissions" {
                    assert_eq!(
                        std::fs::metadata(&fixture.path).unwrap().mode() & 0o777,
                        0o664
                    );
                }
            }
        }

        #[test]
        fn snapshot_refuses_a_stale_expected_epoch_without_creating_evidence() {
            let fixture = Fixture::new();
            let mut stale = fixture.lease.clone();
            stale.heartbeat_unix_ms += 1;
            assert!(fixture.gate.retain_snapshot(&stale).is_err());
            assert!(!fixture.snapshot_path().exists());
            assert!(fixture.temporary_paths().is_empty());
            assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
        }

        #[test]
        fn incomplete_snapshot_write_keeps_current_and_allows_a_fresh_retry() {
            let fixture = Fixture::new();
            let result = fixture
                .gate
                .retain_snapshot_with(&fixture.lease, |temporary| {
                    std::fs::write(temporary, &fixture.bytes[..17])?;
                    anyhow::bail!("simulated interrupted snapshot publication")
                });
            assert!(result.is_err());
            assert!(!fixture.snapshot_path().exists());
            assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
            let temporary = fixture.temporary_paths();
            assert_eq!(temporary.len(), 1);
            assert_eq!(std::fs::read(&temporary[0]).unwrap(), fixture.bytes[..17]);
            let snapshot = fixture.gate.retain_snapshot(&fixture.lease).unwrap();
            assert_eq!(std::fs::read(snapshot).unwrap(), fixture.bytes);
            assert_eq!(std::fs::read(&temporary[0]).unwrap(), fixture.bytes[..17]);
            assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
        }

        #[test]
        fn snapshot_refuses_corrupt_or_unsafe_existing_names_without_overwriting() {
            for change in [
                "corrupt",
                "hardlink",
                "writable",
                "readable",
                "symlink",
                "fifo",
                "directory",
            ] {
                let fixture = Fixture::new();
                let snapshot = fixture.snapshot_path();
                let unrelated = fixture.root.path().join("unrelated-source.c");
                write_private(&unrelated, b"unrelated source bytes");
                match change {
                    "corrupt" => write_private(&snapshot, b"corrupt retained journal"),
                    "hardlink" => {
                        write_private(&snapshot, &fixture.bytes);
                        std::fs::hard_link(&snapshot, fixture.root.path().join("alias")).unwrap();
                    }
                    "writable" | "readable" => {
                        write_private(&snapshot, &fixture.bytes);
                        let mode = if change == "readable" { 0o644 } else { 0o666 };
                        std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(mode))
                            .unwrap();
                    }
                    "symlink" => std::os::unix::fs::symlink(&unrelated, &snapshot).unwrap(),
                    "fifo" => assert!(
                        std::process::Command::new("mkfifo")
                            .arg(&snapshot)
                            .status()
                            .unwrap()
                            .success()
                    ),
                    "directory" => std::fs::create_dir(&snapshot).unwrap(),
                    _ => unreachable!(),
                }
                let inode = std::fs::symlink_metadata(&snapshot).unwrap().ino();
                assert!(
                    fixture.gate.retain_snapshot(&fixture.lease).is_err(),
                    "{change}"
                );
                assert_eq!(std::fs::symlink_metadata(&snapshot).unwrap().ino(), inode);
                if change == "corrupt" {
                    assert_eq!(
                        std::fs::read(&snapshot).unwrap(),
                        b"corrupt retained journal"
                    );
                }
                assert!(fixture.temporary_paths().is_empty());
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
                assert_eq!(std::fs::read(unrelated).unwrap(), b"unrelated source bytes");
            }
        }

        #[test]
        fn snapshot_detects_namespace_and_current_epoch_changes_before_success() {
            for change in [
                "parent",
                "gate",
                "temporary",
                "temporary_hardlink",
                "current",
                "current_inode",
                "collision",
            ] {
                let fixture = Fixture::new();
                let original_parent = fixture.path.parent().unwrap();
                let preserved = fixture.root.path().join("preserved");
                let result = fixture
                    .gate
                    .retain_snapshot_with(&fixture.lease, |temporary| {
                        match change {
                            "parent" => {
                                std::fs::rename(original_parent, &preserved)?;
                                std::fs::create_dir(original_parent)?;
                                write_private(&fixture.path, b"replacement current journal");
                            }
                            "gate" => {
                                std::fs::rename(
                                    fixture.path.with_extension("recovery.lock"),
                                    &preserved,
                                )?;
                                write_private(
                                    &fixture.path.with_extension("recovery.lock"),
                                    b"replacement gate",
                                );
                            }
                            "temporary" => {
                                std::fs::rename(temporary, &preserved)?;
                                write_private(temporary, &fixture.bytes);
                            }
                            "temporary_hardlink" => std::fs::hard_link(temporary, &preserved)?,
                            "current" => std::fs::write(&fixture.path, b"changed current journal")?,
                            "current_inode" => {
                                std::fs::rename(&fixture.path, &preserved)?;
                                write_private(&fixture.path, &fixture.bytes);
                            }
                            "collision" => {
                                write_private(&fixture.snapshot_path(), b"competing snapshot bytes")
                            }
                            _ => unreachable!(),
                        }
                        Ok(())
                    });
                assert!(result.is_err(), "accepted {change}");
                match change {
                    "parent" => {
                        assert_eq!(
                            std::fs::read(preserved.join("lease.json")).unwrap(),
                            fixture.bytes
                        );
                        assert_eq!(
                            std::fs::read(&fixture.path).unwrap(),
                            b"replacement current journal"
                        );
                    }
                    "current" => assert_eq!(
                        std::fs::read(&fixture.path).unwrap(),
                        b"changed current journal"
                    ),
                    _ => assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes),
                }
                if matches!(change, "temporary" | "temporary_hardlink" | "current_inode") {
                    assert_eq!(std::fs::read(&preserved).unwrap(), fixture.bytes);
                }
                if change == "collision" {
                    assert_eq!(
                        std::fs::read(fixture.snapshot_path()).unwrap(),
                        b"competing snapshot bytes"
                    );
                }
                if matches!(change, "current" | "current_inode") {
                    assert_eq!(
                        std::fs::read(fixture.snapshot_path()).unwrap(),
                        fixture.bytes
                    );
                }
            }
        }

        #[test]
        fn snapshot_reader_distinguishes_bound_and_legacy_evidence() {
            let fixture = Fixture::new();
            let legacy = CString::new(format!(
                "artifact-policy-{}.before",
                uuid::Uuid::new_v4().simple()
            ))
            .unwrap();
            write_private(
                &fixture
                    .path
                    .parent()
                    .unwrap()
                    .join(legacy.to_str().unwrap()),
                &fixture.bytes,
            );
            let observed =
                read_retained_snapshot_at(fixture.gate.directory().as_fd(), &legacy).unwrap();
            assert_eq!(observed.kind, RetainedSnapshotKind::LegacyArtifactPolicy);
            assert_eq!(observed.lease, fixture.lease);
            assert_eq!(
                observed.digest,
                blake3::hash(&fixture.bytes).to_hex().as_str()
            );
            for name in [
                c"artifact-policy-not-a-uuid.before",
                c"rchw-invalid.recovery-not-a-digest.before",
            ] {
                assert!(retained_snapshot_kind(name).is_some());
                write_private(
                    &fixture.path.parent().unwrap().join(name.to_str().unwrap()),
                    &fixture.bytes,
                );
                assert!(read_retained_snapshot_at(fixture.gate.directory().as_fd(), name).is_err());
            }
            assert!(retained_snapshot_kind(c"operator-note.before").is_none());
            assert!(retained_snapshot_kind(c"lease.json").is_none());
            assert!(retained_snapshot_kind(c".recovery-snapshot-leftover.tmp").is_none());
        }

        #[test]
        fn snapshot_reader_refuses_wrong_binding_schema_and_noncanonical_legacy_names() {
            for change in [
                "digest",
                "digest_case",
                "wrapper",
                "schema",
                "inner_identity",
                "legacy_spelling",
                "legacy_case",
            ] {
                let fixture = Fixture::new();
                let mut value: serde_json::Value = serde_json::from_slice(&fixture.bytes).unwrap();
                match change {
                    "wrapper" => {
                        value["identity"]["local_wrapper_id"] = serde_json::Value::String(
                            super::super::JobIdentity::new_local().local_wrapper_id,
                        )
                    }
                    "schema" => {
                        value["schema_version"] =
                            (super::super::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1).into();
                    }
                    "inner_identity" => {
                        value["identity"]["local_wrapper_id"] = "rchw-not-a-uuid".into()
                    }
                    _ => {}
                }
                let bytes = serde_json::to_vec_pretty(&value).unwrap();
                let digest = blake3::hash(&bytes).to_hex().to_string();
                let name = match change {
                    "inner_identity" => {
                        format!("artifact-policy-{}.before", uuid::Uuid::new_v4().simple())
                    }
                    "legacy_spelling" => format!("artifact-policy-{}.before", uuid::Uuid::new_v4()),
                    "legacy_case" => {
                        "artifact-policy-AAAAAAAAAAAA4AAA8AAAAAAAAAAAAAAA.before".into()
                    }
                    _ => format!(
                        "{}.recovery-{}.before",
                        fixture.lease.identity.local_wrapper_id,
                        match change {
                            "digest" => "0".repeat(64),
                            "digest_case" => format!("A{}", &digest[1..]),
                            _ => digest,
                        }
                    ),
                };
                let path = fixture.path.parent().unwrap().join(&name);
                write_private(&path, &bytes);
                let inode = std::fs::metadata(&path).unwrap().ino();
                let name = CString::new(name).unwrap();
                assert!(retained_snapshot_kind(&name).is_some(), "{change}");
                assert!(
                    read_retained_snapshot_at(fixture.gate.directory().as_fd(), &name).is_err(),
                    "accepted {change}"
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                assert_eq!(std::fs::metadata(path).unwrap().ino(), inode);
                assert_eq!(std::fs::read(&fixture.path).unwrap(), fixture.bytes);
            }
        }
    }
}

/// Mint a fresh, unique local wrapper id.
#[must_use]
pub fn new_local_wrapper_id() -> LocalWrapperId {
    format!("{LOCAL_WRAPPER_ID_PREFIX}{}", Uuid::new_v4())
}

/// The two-part identity of a job: the always-present local wrapper id and the
/// remote build id once admitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobIdentity {
    /// Local wrapper id, always present.
    pub local_wrapper_id: LocalWrapperId,
    /// Remote build id, present iff the daemon admitted the command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_build_id: Option<RemoteBuildId>,
}

impl JobIdentity {
    /// A brand-new identity for a command just intercepted by `rch exec`
    /// (no remote build id yet).
    #[must_use]
    pub fn new_local() -> Self {
        Self {
            local_wrapper_id: new_local_wrapper_id(),
            remote_build_id: None,
        }
    }

    /// Record the daemon-assigned remote build id at admission.
    pub fn admit(&mut self, remote_build_id: RemoteBuildId) {
        self.remote_build_id = Some(remote_build_id);
    }

    /// Whether the command was admitted (has a remote build id).
    #[must_use]
    pub fn is_admitted(&self) -> bool {
        self.remote_build_id.is_some()
    }
}

/// The five operator-/agent-facing lifecycle states a job can be correlated to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobLifecycleState {
    /// The wrapper ran but the command never received a remote build id — it
    /// was rejected/failed before admission (e.g. no admissible workers).
    FailedBeforeAdmission,
    /// Admitted and waiting for a worker slot.
    Queued,
    /// Admitted and actively executing on a worker.
    Running,
    /// Completed (success or failure) with a recorded exit.
    Finished,
    /// Admitted/started but its heartbeat went stale past the abandon
    /// threshold with no completion record — presumed dead.
    Abandoned,
}

impl JobLifecycleState {
    /// Stable lowercase token (matches the serde representation).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            JobLifecycleState::FailedBeforeAdmission => "failed_before_admission",
            JobLifecycleState::Queued => "queued",
            JobLifecycleState::Running => "running",
            JobLifecycleState::Finished => "finished",
            JobLifecycleState::Abandoned => "abandoned",
        }
    }

    /// Whether this is a terminal state (no further transitions expected).
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JobLifecycleState::Finished
                | JobLifecycleState::Abandoned
                | JobLifecycleState::FailedBeforeAdmission
        )
    }
}

/// Observable signals used to correlate a job to a lifecycle state. Plain data
/// so the derivation is pure and unit-testable.
#[derive(Debug, Clone, Copy, Default)]
pub struct JobSignals {
    /// A remote build id was assigned (the daemon admitted the command).
    pub admitted: bool,
    /// A worker began executing the build.
    pub started: bool,
    /// A terminal completion/exit was recorded.
    pub completed: bool,
    /// The last heartbeat is older than the abandon threshold.
    pub heartbeat_stale: bool,
}

/// Correlate observable signals into the single lifecycle state.
///
/// Precedence (most-terminal wins): a recorded completion is `Finished` even if
/// a late heartbeat looks stale; a command with no remote build id is
/// `FailedBeforeAdmission`; an admitted job whose heartbeat went stale without
/// completing is `Abandoned`; a started job is `Running`; otherwise `Queued`.
#[must_use]
pub fn derive_job_lifecycle_state(signals: JobSignals) -> JobLifecycleState {
    if signals.completed {
        return JobLifecycleState::Finished;
    }
    if !signals.admitted {
        return JobLifecycleState::FailedBeforeAdmission;
    }
    if signals.heartbeat_stale {
        return JobLifecycleState::Abandoned;
    }
    if signals.started {
        return JobLifecycleState::Running;
    }
    JobLifecycleState::Queued
}

/// A correlated job record for `rch jobs --json`. Bundles the identity, the
/// derived lifecycle state, and the salient human/agent fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub identity: JobIdentity,
    pub state: JobLifecycleState,
    /// The command line (or a fingerprint) this job ran.
    pub command: String,
    /// Worker the job was placed on, once admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Exit code, once finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Bound automatic reclamation to a small, explicitly released payload set.
pub const JOB_CUSTODY_RELEASE_MAX_PAYLOADS: usize = 64;
pub const JOB_CUSTODY_RELEASE_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// One exact file in the held job-lease directory. This is never a path to a
/// source tree, retrieval stage, caller output or retained predecessor journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobLeasePayload {
    pub name: String,
    pub bytes: u64,
    pub blake3: String,
}

/// Final release of one successful recipe's evidence custody. Only a freshly
/// initialized live hook owner that has never attempted to retain a predecessor
/// may issue this receipt. Resumed and legacy jobs keep their original custody.
/// A released recipe cannot subsequently become a retained snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobLeaseCustodyRelease {
    pub version: u32,
    /// BLAKE3 of `serde_json::to_vec` of the exact stored recovery value.
    pub recovery_blake3: String,
    pub payloads: Vec<JobLeasePayload>,
}

impl JobLeaseCustodyRelease {
    /// Validate the receipt envelope, not the hook's typed delivery proof.
    /// The issuer must separately prove complete delivery and retirement and
    /// enumerate every sealed publication journal and retained Cargo stream.
    pub fn validate_for(&self, lease: &DurableJobLease) -> anyhow::Result<()> {
        use anyhow::{Context, ensure};

        let wrapper = &lease.identity.local_wrapper_id;
        ensure!(
            self.version == 1
                && lease.has_supported_schema()
                && canonical_wrapper(wrapper)
                && lease.state == JobLifecycleState::Finished
                && lease.terminal_acknowledged
                && lease.exit_code == Some(0),
            "custody release requires an acknowledged successful canonical job"
        );
        let recovery = lease
            .recovery
            .as_ref()
            .context("custody release has no current recovery recipe")?;
        ensure!(
            self.recovery_blake3
                == blake3::hash(&serde_json::to_vec(recovery)?)
                    .to_hex()
                    .to_string(),
            "custody release does not bind the current recovery recipe"
        );
        ensure!(
            self.payloads.len() <= JOB_CUSTODY_RELEASE_MAX_PAYLOADS,
            "custody release has too many payloads"
        );
        let mut names = std::collections::HashSet::new();
        let mut cargo_roles = [false; 3];
        let mut total_bytes = 0_u64;
        for payload in &self.payloads {
            ensure!(
                names.insert(&payload.name),
                "duplicate custody payload name"
            );
            ensure!(
                payload.blake3.len() == 64
                    && payload
                        .blake3
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "custody payload has a noncanonical digest"
            );
            total_bytes = total_bytes
                .checked_add(payload.bytes)
                .context("custody payload size overflow")?;
            ensure!(
                total_bytes <= JOB_CUSTODY_RELEASE_MAX_BYTES,
                "custody release exceeds its byte budget"
            );
            if let Some(token) = payload
                .name
                .strip_prefix(".rch-publication-")
                .and_then(|name| name.strip_suffix(".journal"))
            {
                ensure!(
                    Uuid::parse_str(token).is_ok_and(|id| id.simple().to_string() == token),
                    "custody payload has an invalid publication journal name"
                );
            } else {
                let mut role = None;
                for (index, label) in ["cargo-stdout", "cargo-stderr", "cargo-delivery"]
                    .into_iter()
                    .enumerate()
                {
                    if let Some(token) = payload.name.strip_prefix(&format!("{wrapper}.{label}-")) {
                        ensure!(
                            Uuid::parse_str(token).is_ok_and(|id| id.to_string() == token),
                            "custody payload has an invalid Cargo stream name"
                        );
                        role = Some(index);
                        break;
                    }
                }
                let role =
                    role.context("custody payload is outside the owned filename families")?;
                ensure!(
                    !cargo_roles[role],
                    "custody release repeats a Cargo stream role"
                );
                cargo_roles[role] = true;
            }
        }
        Ok(())
    }
}

/// Atomically persisted local evidence for one `rch exec` wrapper.
///
/// The client creates this record before contacting the daemon and rewrites the
/// same file as admission, progress, and completion are observed.  It is
/// deliberately an evidence record rather than a replay recipe: it contains a
/// one-way command fingerprint, never an argv string or environment values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableJobLease {
    /// Format version for forward-compatible on-disk readers.
    pub schema_version: u32,
    /// Stable local/remote correlation identity.
    pub identity: JobIdentity,
    /// Absolute canonical socket used for admission. Absent only in legacy or
    /// not-yet-bound leases; its presence overrides the recovering caller's
    /// configuration. A daemon build ID is meaningful only at this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_socket_path: Option<PathBuf>,
    /// PID of the wrapper process which owns this lease.
    pub wrapper_pid: u32,
    /// Linux `/proc/<pid>/stat` start tick, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_ticks: Option<u64>,
    /// Linux boot identifier, when available, to disambiguate PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    /// Native process birth identity. Older Linux journals use the two fields
    /// above; old macOS journals without this evidence remain unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_birth: Option<crate::process_identity::ProcessIdentity>,
    /// Current operator-facing lifecycle state.
    pub state: JobLifecycleState,
    /// Current remote pipeline phase or `admission` before a worker is selected.
    pub phase: String,
    /// Selected worker after daemon admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Wall-clock heartbeat observation time in Unix milliseconds.
    pub heartbeat_unix_ms: u64,
    /// Whether this wrapper is in a strict remote-only proof lane.
    pub strict_remote: bool,
    /// Whether the wrapper may attempt the bounded daemon self-healing path.
    pub self_healing_enabled: bool,
    /// Irreversible fingerprint of the command; raw argv is never persisted.
    pub command_fingerprint: String,
    /// A terminal state is valid only after the daemon acknowledges release or
    /// completion.  A dead wrapper with this false must remain uncertain.
    pub terminal_acknowledged: bool,
    /// Validated retrieval-only recipe. Never contains command argv or environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<serde_json::Value>,
    /// Explicit final evidence release, independent of source/slot retirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_release: Option<JobLeaseCustodyRelease>,
    /// Observed command result, independent of artifact delivery and release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

impl DurableJobLease {
    /// Create the unbound pre-admission lease. The writer upgrades it to version
    /// 2 together with daemon ownership before dispatching any selection.
    /// It stays nonterminal until the caller has concrete terminal evidence.
    #[must_use]
    #[allow(clippy::too_many_arguments)] // Lease evidence is intentionally explicit so callers cannot omit an identity component.
    pub fn new(
        identity: JobIdentity,
        wrapper_pid: u32,
        process_start_ticks: Option<u64>,
        boot_id: Option<String>,
        heartbeat_unix_ms: u64,
        strict_remote: bool,
        self_healing_enabled: bool,
        command_fingerprint: String,
    ) -> Self {
        Self {
            schema_version: 1,
            identity,
            daemon_socket_path: None,
            wrapper_pid,
            process_start_ticks,
            boot_id,
            process_birth: None,
            state: JobLifecycleState::Queued,
            phase: "admission".to_string(),
            worker_id: None,
            heartbeat_unix_ms,
            strict_remote,
            self_healing_enabled,
            command_fingerprint,
            terminal_acknowledged: false,
            recovery: None,
            custody_release: None,
            exit_code: None,
        }
    }

    /// Supported durable formats, including the owner required by version 2.
    /// Version 1 journals predate daemon ownership and may remain unbound.
    #[must_use]
    pub fn has_supported_schema(&self) -> bool {
        self.schema_version == 1
            || (self.schema_version == DURABLE_JOB_LEASE_SCHEMA_VERSION
                && self
                    .daemon_socket_path
                    .as_ref()
                    .is_some_and(|path| path.is_absolute()))
    }

    /// Whether this daemon may reconcile the lease. Unbound legacy journals
    /// retain their previous behavior; malformed recorded owners never do.
    pub fn is_owned_by_daemon_socket(&self, socket_path: &Path) -> std::io::Result<bool> {
        if !self.has_supported_schema() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "job lease has an unsupported schema or no valid admitting daemon socket path",
            ));
        }
        let Some(owner) = self.daemon_socket_path.as_deref() else {
            return Ok(true);
        };
        if !owner.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "recorded daemon socket path is not absolute",
            ));
        }
        Ok(normalize_daemon_socket_path(owner)? == normalize_daemon_socket_path(socket_path)?)
    }

    /// Prefer explicit native evidence. An invalid new field must never fall
    /// back to otherwise plausible legacy fields from a different owner.
    pub fn owner_identity(&self) -> Option<crate::process_identity::ProcessIdentity> {
        use crate::process_identity::{ProcessIdentity, ProcessStart};
        let identity = match &self.process_birth {
            Some(identity) => identity.clone(),
            None => ProcessIdentity {
                boot_id: self.boot_id.clone()?,
                start: ProcessStart::Linux {
                    ticks: self.process_start_ticks?,
                },
            },
        };
        identity.is_valid().then_some(identity)
    }

    /// Record an admission from the daemon.
    pub fn admit(&mut self, remote_build_id: u64, worker_id: String, heartbeat_unix_ms: u64) {
        self.identity.admit(remote_build_id);
        self.worker_id = Some(worker_id);
        self.state = JobLifecycleState::Running;
        self.phase = "sync_up".to_string();
        self.heartbeat_unix_ms = heartbeat_unix_ms;
    }

    /// Record an observed nonterminal phase transition.
    pub fn heartbeat(&mut self, phase: impl Into<String>, heartbeat_unix_ms: u64) {
        self.phase = phase.into();
        self.heartbeat_unix_ms = heartbeat_unix_ms;
    }

    /// Mark completion only after a daemon acknowledgement.
    pub fn acknowledge_terminal(&mut self, heartbeat_unix_ms: u64) {
        self.state = JobLifecycleState::Finished;
        self.phase = "finished".to_string();
        self.heartbeat_unix_ms = heartbeat_unix_ms;
        self.terminal_acknowledged = true;
    }
}

/// Check retirement of the resources declared by a source-recovery recipe.
///
/// Older recipes may omit retirement flags for a pair or tree they never
/// owned. Treat those absent resources as requiring no release proof, without
/// changing the original JSON. A declared resource still requires an exact
/// boolean acknowledgement; malformed fields never establish its absence.
/// This checks resource structure and applicability only. Callers must also
/// validate the recipe identity, failed result, journal ownership and exact
/// worker cancellation evidence before acknowledging settlement.
#[must_use]
pub fn source_recovery_resources_retired(recipe: &serde_json::Value) -> bool {
    use serde_json::Value;

    let Some(object) = recipe.as_object() else {
        return false;
    };
    // Keep this independent of the dispatcher's native path syntax. Worker
    // paths and tokens are checked semantically by their existing protocols.
    let valid_text = |value: &Value| {
        value
            .as_str()
            .is_some_and(|text| !text.is_empty() && !text.chars().any(char::is_control))
    };
    let Some(roots) = object.get("source_roots").and_then(Value::as_array) else {
        return false;
    };
    if !roots.iter().all(valid_text) {
        return false;
    }
    let has_pair = match object.get("pair") {
        None | Some(Value::Null) => false,
        Some(Value::Array(pair)) if pair.len() == 2 && pair.iter().all(valid_text) => true,
        _ => return false,
    };
    let has_tree = match object.get("retire_root") {
        None | Some(Value::Null) => false,
        Some(root) if valid_text(root) => true,
        _ => return false,
    };
    let acknowledged = |name: &str, required: bool| match object.get(name) {
        Some(Value::Bool(retired)) => !required || *retired,
        None => !required,
        _ => false,
    };
    acknowledged("sources_released", !roots.is_empty())
        && acknowledged("pair_released", has_pair)
        && acknowledged("tree_retired", has_tree)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceSyncRecoveryState {
    report: SourceSyncRecoveryReport,
    uploads_complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceSyncRecoveryReport {
    roots: Vec<SourceSyncRecoveryRoot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceSyncRecoveryRoot {
    local_root: PathBuf,
    remote_root: String,
    mode: String,
}

/// Validate the distinct version 3 source-only operation without interpreting
/// its wrapper success as compiler completion. This is shared admission and
/// settlement evidence; the client still reloads the complete typed recipe
/// under its journal owner before any worker operation.
#[must_use]
pub fn source_sync_recovery_is_valid(recipe: &serde_json::Value) -> bool {
    use serde_json::Value;
    use std::collections::BTreeSet;

    let Some(object) = recipe.as_object() else {
        return false;
    };
    let Some(sync) = object
        .get("source_sync")
        .and_then(|value| serde_json::from_value::<SourceSyncRecoveryState>(value.clone()).ok())
    else {
        return false;
    };
    let Ok(worker) = serde_json::from_value::<crate::WorkerConfig>(recipe["worker"].clone()) else {
        return false;
    };
    let flag = |name: &str| object.get(name).and_then(Value::as_bool);
    let absent = |name: &str| object.get(name).is_none_or(Value::is_null);
    if recipe["version"].as_u64() != Some(3)
        || recipe["source_authority_namespace"].as_str() != Some("current")
        || crate::declared_os(&worker.tags).as_deref() == Some("windows")
        || [
            "prepared",
            "execution_started",
            "allow_foreign",
            "package_archive",
        ]
        .iter()
        .any(|name| flag(name) != Some(false))
        || !matches!(
            object.get("staging_released"),
            None | Some(Value::Bool(false))
        )
        || recipe["expected_triple"].as_str() != Some("")
        || !recipe["phases"].as_array().is_some_and(Vec::is_empty)
        || [
            "exit_code",
            "kind",
            "pinned_triple",
            "pair",
            "retire_root",
            "retained_root",
            "retained_materialized",
            "staging_ownership",
            "result_destination",
            "fresh_job_results",
            "cargo_output_capture",
            "build_system_output_capture",
            "go_coverage_capture",
            "go_compilation_only",
            "prepared_dependencies",
            "cargo_stdout",
            "cargo_stderr",
            "caller_json_policy",
            "caller_json_local_source_root",
            "caller_delivery",
        ]
        .iter()
        .any(|name| !absent(name))
    {
        return false;
    }
    let identity_valid = recipe["identity"].as_str().is_some_and(|identity| {
        !identity.is_empty()
            && identity.len() <= 128
            && identity
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b'-')
    });
    // Source-only work currently uses Unix grants. Require their original
    // spelling; do not normalize an ambiguous path into broader authority.
    let valid_path = |path: &str| {
        path.starts_with('/')
            && !path.chars().any(char::is_control)
            && (path == "/"
                || path
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != ".."))
    };
    let Some(project) = recipe["project_root"]
        .as_str()
        .filter(|path| valid_path(path))
    else {
        return false;
    };
    let Some(granted) = recipe["source_roots"].as_array() else {
        return false;
    };
    let mut grant_roots = BTreeSet::new();
    for root in granted {
        let Some(root) = root.as_str().filter(|root| valid_path(root)) else {
            return false;
        };
        if !grant_roots.insert(root.to_owned()) {
            return false;
        }
    }
    let mut local_roots = BTreeSet::new();
    let mut remote_roots = BTreeSet::new();
    let mut invocation_covered = false;
    for root in &sync.report.roots {
        if !root.local_root.to_str().is_some_and(valid_path)
            || !valid_path(&root.remote_root)
            || !matches!(root.mode.as_str(), "full" | "workspace_metadata")
            || !local_roots.insert(root.local_root.clone())
            || !remote_roots.insert(root.remote_root.clone())
        {
            return false;
        }
        invocation_covered |=
            root.mode == "full" && std::path::Path::new(project).starts_with(&root.local_root);
    }
    if !identity_valid || !invocation_covered || remote_roots != grant_roots {
        return false;
    }
    let returned = match object.get("returned") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_i64().and_then(|exit| i32::try_from(exit).ok()) {
            Some(exit) => Some(exit),
            None => return false,
        },
    };
    let cancellation = match object.get("source_cancellation_settled") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(settled)) => Some(*settled),
        _ => return false,
    };
    let (Some(cancelled), Some(released), Some(tree_retired), Some(pair_released), Some(retired)) = (
        flag("preparation_cancelled"),
        flag("sources_released"),
        flag("tree_retired"),
        flag("pair_released"),
        flag("retired"),
    ) else {
        return false;
    };
    if cancellation == Some(true) && !(released && returned.is_some_and(|exit| exit != 0)) {
        return false;
    }
    if sync.uploads_complete {
        !cancelled
            && cancellation.is_none()
            && !tree_retired
            && !pair_released
            && returned.is_none_or(|exit| exit == 0)
            && (returned.is_none() || released)
            && (!retired || (released && returned == Some(0)))
    } else {
        returned.is_none_or(|exit| exit != 0)
            && (cancelled
                || (returned.is_none()
                    && cancellation.is_none()
                    && !released
                    && !tree_retired
                    && !pair_released
                    && !retired))
            && (!retired
                || (released
                    && returned.is_some_and(|exit| exit != 0)
                    && cancellation == Some(true)))
    }
}

/// Minimum age for settling a journal whose wrapper disappeared before admission.
/// This matches the daemon's maximum lifetime for an unconfirmed admission.
pub const PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS: u64 = 24 * 60 * 60 * 1000;

/// Select an abandoned pre-admission journal for local terminal settlement.
///
/// Age and shape only select an attempt. The caller must prove the recorded
/// owner absent, acquire the original journal gate, and reload the exact fully
/// modeled journal before publishing `FailedBeforeAdmission` without an exit
/// code. No worker, execution, recovery or custody evidence may be discarded.
#[must_use]
pub fn pre_admission_settlement_candidate(lease: &DurableJobLease, now_unix_ms: u64) -> bool {
    lease.has_supported_schema()
        && canonical_wrapper(&lease.identity.local_wrapper_id)
        && lease.state == JobLifecycleState::Queued
        && matches!(
            lease.phase.as_str(),
            "admission"
                | "queued"
                | "selection_pending"
                | "selection_unconfirmed"
                | "restart_admission_wait"
        )
        && lease.identity.remote_build_id.is_none()
        && lease.worker_id.is_none()
        && lease.recovery.is_none()
        && lease.custody_release.is_none()
        && lease.exit_code.is_none()
        && !lease.terminal_acknowledged
        && lease.heartbeat_unix_ms > 0
        && now_unix_ms.saturating_sub(lease.heartbeat_unix_ms)
            >= PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS
}

/// Select a retired delivery whose remaining settlement can use local daemon IPC.
///
/// This is a structural admission check, not permission to run general recovery.
/// The client must claim and reload the original journal, recheck this predicate,
/// validate the complete recipe and retained delivery evidence, then use only
/// local settlement operations. In particular, a failed legacy delivery without
/// an exact cancellation acknowledgement still needs worker discovery and must
/// remain subject to worker network admission.
#[must_use]
pub fn local_terminal_settlement_candidate(lease: &DurableJobLease) -> bool {
    use serde_json::Value;

    let Some(build_id) = lease.identity.remote_build_id.filter(|id| *id > 0) else {
        return false;
    };
    let Some(worker_id) = lease.worker_id.as_deref().filter(|id| !id.is_empty()) else {
        return false;
    };
    let Some(recipe) = lease.recovery.as_ref() else {
        return false;
    };
    if !lease.has_supported_schema()
        || !canonical_wrapper(&lease.identity.local_wrapper_id)
        || !matches!(
            lease.state,
            JobLifecycleState::Running | JobLifecycleState::Finished | JobLifecycleState::Abandoned
        )
        || recipe["wrapper_id"].as_str() != Some(lease.identity.local_wrapper_id.as_str())
        || recipe["build_id"].as_u64() != Some(build_id)
        || recipe["worker"]["id"].as_str() != Some(worker_id)
        || recipe["retired"].as_bool() != Some(true)
        || !source_recovery_resources_retired(recipe)
    {
        return false;
    }
    let Some(returned) = recipe["returned"]
        .as_i64()
        .and_then(|exit| i32::try_from(exit).ok())
    else {
        return false;
    };
    if lease.terminal_acknowledged
        && (lease.state != JobLifecycleState::Finished || lease.exit_code != Some(returned))
    {
        return false;
    }
    match recipe["version"].as_u64() {
        Some(3) => return source_sync_recovery_is_valid(recipe),
        Some(2) if recipe.get("source_sync").is_none_or(Value::is_null) => {}
        _ => return false,
    }
    let optional_flag = |name: &str| match recipe.get(name) {
        None => Some(false),
        Some(Value::Bool(value)) => Some(*value),
        _ => None,
    };
    let Some(prepared) = optional_flag("prepared") else {
        return false;
    };
    let Some(execution_started) = optional_flag("execution_started") else {
        return false;
    };
    let Some(preparation_cancelled) = optional_flag("preparation_cancelled") else {
        return false;
    };
    let cancellation_settled = match recipe.get("source_cancellation_settled") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        _ => return false,
    };
    let source_namespace = match recipe.get("source_authority_namespace") {
        None | Some(Value::Null) => None,
        Some(Value::String(namespace)) if matches!(namespace.as_str(), "current" | "legacy") => {
            Some(namespace)
        }
        _ => return false,
    };
    if returned == 0 {
        prepared
            && execution_started
            && recipe["exit_code"].as_i64() == Some(0)
            && !preparation_cancelled
            && cancellation_settled.is_none()
    } else {
        cancellation_settled == Some(true)
            && (recipe["source_roots"].as_array().is_some_and(Vec::is_empty)
                || source_namespace.is_some())
    }
}

impl JobRecord {
    /// Build a record, deriving the lifecycle state from the identity +
    /// signals. `admitted` is taken from the identity so callers cannot pass a
    /// state inconsistent with the presence of a remote build id.
    #[must_use]
    pub fn correlate(
        identity: JobIdentity,
        command: impl Into<String>,
        worker_id: Option<String>,
        exit_code: Option<i32>,
        mut signals: JobSignals,
    ) -> Self {
        signals.admitted = identity.is_admitted();
        if exit_code.is_some() {
            signals.completed = true;
        }
        let state = derive_job_lifecycle_state(signals);
        Self {
            identity,
            state,
            command: command.into(),
            worker_id,
            exit_code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_admission_settlement_requires_the_full_absence_window() {
        let heartbeat = 1_000_000;
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            4242,
            None,
            None,
            heartbeat,
            true,
            false,
            "blake3:original-command".into(),
        );
        let mature = heartbeat + PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS;
        for phase in [
            "admission",
            "queued",
            "selection_pending",
            "selection_unconfirmed",
            "restart_admission_wait",
        ] {
            lease.phase = phase.into();
            for now in [0, heartbeat - 1, heartbeat, mature - 1] {
                assert!(
                    !pre_admission_settlement_candidate(&lease, now),
                    "{phase}: {now}"
                );
            }
            assert!(
                pre_admission_settlement_candidate(&lease, mature),
                "{phase}"
            );
            assert!(
                pre_admission_settlement_candidate(&lease, u64::MAX),
                "{phase}"
            );
        }
        lease.heartbeat_unix_ms = 0;
        assert!(!pre_admission_settlement_candidate(&lease, u64::MAX));
        lease.heartbeat_unix_ms = u64::MAX;
        assert!(!pre_admission_settlement_candidate(&lease, u64::MAX));
    }

    #[test]
    fn pre_admission_settlement_preserves_every_admission_or_custody_obligation() {
        let original = DurableJobLease::new(
            JobIdentity::new_local(),
            4242,
            None,
            None,
            1,
            true,
            false,
            "blake3:original-command".into(),
        );
        let now = 1 + PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS;
        assert!(pre_admission_settlement_candidate(&original, now));
        for change in [
            "schema",
            "wrapper",
            "noncanonical_wrapper",
            "zero_build",
            "build",
            "empty_worker",
            "worker",
            "recipe",
            "custody",
            "exit",
            "acknowledged",
            "running",
            "finished",
            "abandoned",
            "failed_before_admission",
            "execution_phase",
            "unknown_phase",
        ] {
            let mut lease = original.clone();
            match change {
                "schema" => lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION + 1,
                "wrapper" => lease.identity.local_wrapper_id = "../other-job".into(),
                "noncanonical_wrapper" => {
                    lease.identity.local_wrapper_id =
                        "rchw-AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA".into();
                }
                "zero_build" => lease.identity.remote_build_id = Some(0),
                "build" => lease.identity.remote_build_id = Some(7),
                "empty_worker" => lease.worker_id = Some(String::new()),
                "worker" => lease.worker_id = Some("worker".into()),
                "recipe" => lease.recovery = Some(serde_json::json!({"version": 3})),
                "custody" => {
                    lease.custody_release = Some(JobLeaseCustodyRelease {
                        version: 1,
                        recovery_blake3: "0".repeat(64),
                        payloads: Vec::new(),
                    });
                }
                "exit" => lease.exit_code = Some(0),
                "acknowledged" => lease.terminal_acknowledged = true,
                "running" => lease.state = JobLifecycleState::Running,
                "finished" => lease.state = JobLifecycleState::Finished,
                "abandoned" => lease.state = JobLifecycleState::Abandoned,
                "failed_before_admission" => lease.state = JobLifecycleState::FailedBeforeAdmission,
                "execution_phase" => lease.phase = "execute".into(),
                "unknown_phase" => lease.phase = "future_admission".into(),
                _ => unreachable!(),
            }
            assert!(!pre_admission_settlement_candidate(&lease, now), "{change}");
        }
    }

    fn local_settlement_lease(exit: i32) -> DurableJobLease {
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            4242,
            None,
            None,
            1,
            false,
            true,
            "blake3:original-command".into(),
        );
        lease.admit(7, "worker".into(), 1);
        lease.recovery = Some(serde_json::json!({
            "version": 2,
            "wrapper_id": lease.identity.local_wrapper_id,
            "build_id": 7,
            "worker": {"id": "worker"},
            "prepared": true,
            "execution_started": true,
            "preparation_cancelled": false,
            "exit_code": exit,
            "source_roots": ["/source"],
            "pair": ["/source", "original-claim"],
            "retire_root": "/source",
            "sources_released": true,
            "pair_released": true,
            "tree_retired": true,
            "retired": true,
            "returned": exit,
            "source_authority_namespace": "current",
            "source_cancellation_settled": if exit == 0 { None } else { Some(true) },
            "future_custody": {"original": true}
        }));
        lease
    }

    fn source_sync_settlement_lease() -> DurableJobLease {
        let mut lease = local_settlement_lease(0);
        lease.recovery = Some(serde_json::json!({
            "version": 3, "wrapper_id": lease.identity.local_wrapper_id,
            "build_id": 7,
            "worker": {"id": "worker", "host": "worker.invalid", "user": "builder",
                "identity_file": "/unused/key", "total_slots": 1, "priority": 100, "tags": []},
            "identity": "abc123", "completion": "/worker/recovery-7-abc123.done",
            "source_authority_namespace": "current", "source_roots": ["/worker/source", "/worker/workspace"],
            "project_root": "/caller/source/subdirectory", "expected_triple": "",
            "prepared": false, "execution_started": false, "preparation_cancelled": false,
            "allow_foreign": false, "package_archive": false, "exit_code": null,
            "returned": 0, "retired": true, "sources_released": true,
            "tree_retired": false, "pair_released": false, "phases": [],
            "source_sync": {"uploads_complete": true, "report": {"roots": [
                {"local_root": "/caller/source", "remote_root": "/worker/source", "mode": "full"},
                {"local_root": "/caller/workspace", "remote_root": "/worker/workspace", "mode": "workspace_metadata"}
            ]}}
        }));
        lease
    }

    #[test]
    fn source_sync_settlement_requires_release_but_never_compiler_completion() {
        let settled = source_sync_settlement_lease();
        assert!(source_sync_recovery_is_valid(
            settled.recovery.as_ref().unwrap()
        ));
        assert!(local_terminal_settlement_candidate(&settled));
        let mut pending = settled.clone();
        let recipe = pending.recovery.as_mut().unwrap();
        recipe["sources_released"] = serde_json::json!(false);
        recipe["returned"] = serde_json::Value::Null;
        recipe["retired"] = serde_json::json!(false);
        assert!(source_sync_recovery_is_valid(recipe));
        assert!(!local_terminal_settlement_candidate(&pending));
        pending.recovery.as_mut().unwrap()["sources_released"] = serde_json::json!(true);
        assert!(!local_terminal_settlement_candidate(&pending));
        let mut acknowledged = settled;
        acknowledged.exit_code = Some(0);
        acknowledged.acknowledge_terminal(2);
        assert!(local_terminal_settlement_candidate(&acknowledged));
        acknowledged.exit_code = Some(137);
        assert!(!local_terminal_settlement_candidate(&acknowledged));
    }

    #[test]
    fn source_sync_settlement_preserves_normalized_filesystem_root_spelling() {
        let mut lease = source_sync_settlement_lease();
        let recipe = lease.recovery.as_mut().unwrap();
        recipe["project_root"] = serde_json::json!("/");
        recipe["source_roots"] = serde_json::json!(["/", "/worker/workspace"]);
        recipe["source_sync"]["report"]["roots"][0]["local_root"] = serde_json::json!("/");
        recipe["source_sync"]["report"]["roots"][0]["remote_root"] = serde_json::json!("/");
        assert!(source_sync_recovery_is_valid(recipe));
        assert!(local_terminal_settlement_candidate(&lease));
    }

    #[test]
    fn source_sync_settlement_refuses_malformed_or_unrelated_authority() {
        for (field, value) in [
            ("version", serde_json::json!(2)),
            ("source_sync", serde_json::Value::Null),
            ("source_roots", serde_json::json!(["/worker/source"])),
            (
                "source_roots",
                serde_json::json!(["/worker/source", "/worker/workspace", "/worker/target"]),
            ),
            ("project_root", serde_json::json!("/outside/invocation")),
            ("prepared", serde_json::json!(true)),
            ("execution_started", serde_json::json!(true)),
            ("preparation_cancelled", serde_json::json!(true)),
            ("exit_code", serde_json::json!(0)),
            ("tree_retired", serde_json::json!(true)),
            ("pair_released", serde_json::json!(true)),
            ("pair", serde_json::json!(["/worker/source", "abc123"])),
            ("retire_root", serde_json::json!("/worker/source")),
            ("go_compilation_only", serde_json::json!({})),
            ("cargo_stdout", serde_json::json!({})),
            ("source_cancellation_settled", serde_json::json!(true)),
            ("source_authority_namespace", serde_json::json!("legacy")),
        ] {
            let mut lease = source_sync_settlement_lease();
            lease.recovery.as_mut().unwrap()[field] = value;
            assert!(
                !source_sync_recovery_is_valid(lease.recovery.as_ref().unwrap()),
                "{field}"
            );
            assert!(!local_terminal_settlement_candidate(&lease), "{field}");
        }
        for field in [
            "prepared",
            "execution_started",
            "sources_released",
            "tree_retired",
            "pair_released",
            "retired",
        ] {
            for value in [serde_json::Value::Null, serde_json::json!("false")] {
                let mut lease = source_sync_settlement_lease();
                lease.recovery.as_mut().unwrap()[field] = value;
                assert!(
                    !source_sync_recovery_is_valid(lease.recovery.as_ref().unwrap()),
                    "{field}"
                );
            }
        }
        for (field, value) in [
            ("local_root", serde_json::json!("/outside/source")),
            ("remote_root", serde_json::json!("/worker/unadmitted")),
            ("mode", serde_json::json!("workspace_metadata")),
            ("mode", serde_json::json!("unknown")),
            ("mode", serde_json::Value::Null),
            ("future_authority", serde_json::json!(true)),
        ] {
            let mut lease = source_sync_settlement_lease();
            lease.recovery.as_mut().unwrap()["source_sync"]["report"]["roots"][0][field] = value;
            assert!(
                !source_sync_recovery_is_valid(lease.recovery.as_ref().unwrap()),
                "{field}"
            );
        }
    }

    #[test]
    fn interrupted_source_sync_settlement_requires_failed_drained_cancellation() {
        let mut lease = source_sync_settlement_lease();
        let recipe = lease.recovery.as_mut().unwrap();
        recipe["source_sync"]["uploads_complete"] = serde_json::json!(false);
        assert!(!source_sync_recovery_is_valid(recipe));
        recipe["preparation_cancelled"] = serde_json::json!(true);
        recipe["returned"] = serde_json::json!(101);
        recipe["tree_retired"] = serde_json::json!(true);
        recipe["pair_released"] = serde_json::json!(true);
        recipe["source_cancellation_settled"] = serde_json::json!(false);
        assert!(!source_sync_recovery_is_valid(recipe));
        recipe["source_cancellation_settled"] = serde_json::json!(true);
        assert!(source_sync_recovery_is_valid(recipe));
        assert!(local_terminal_settlement_candidate(&lease));
        lease.recovery.as_mut().unwrap()["returned"] = serde_json::json!(0);
        assert!(!local_terminal_settlement_candidate(&lease));
    }

    #[test]
    fn local_terminal_settlement_requires_exact_delivery_and_all_retirements() {
        for exit in [0, 101] {
            let mut lease = local_settlement_lease(exit);
            // A previous retrieval error does not overwrite the later durable
            // delivery. The local completion operation records that delivery.
            lease.exit_code = Some(102);
            let original = lease.clone();
            assert!(local_terminal_settlement_candidate(&lease));
            assert_eq!(lease, original);
            for field in [
                "retired",
                "sources_released",
                "pair_released",
                "tree_retired",
            ] {
                let mut pending = lease.clone();
                pending.recovery.as_mut().unwrap()[field] = serde_json::json!(false);
                assert!(!local_terminal_settlement_candidate(&pending), "{field}");
            }
            lease.acknowledge_terminal(2);
            assert!(!local_terminal_settlement_candidate(&lease));
            lease.exit_code = Some(exit);
            assert!(local_terminal_settlement_candidate(&lease));
            lease.state = JobLifecycleState::Running;
            assert!(!local_terminal_settlement_candidate(&lease));
        }
    }

    #[test]
    fn local_terminal_settlement_never_admits_uncertain_cancellation() {
        for exit in [0, 101] {
            for evidence in [
                serde_json::Value::Null,
                serde_json::json!(false),
                serde_json::json!(true),
                serde_json::json!("true"),
            ] {
                let mut lease = local_settlement_lease(exit);
                lease.recovery.as_mut().unwrap()["source_cancellation_settled"] = evidence.clone();
                assert_eq!(
                    local_terminal_settlement_candidate(&lease),
                    if exit == 0 {
                        evidence.is_null()
                    } else {
                        evidence == serde_json::json!(true)
                    },
                    "exit={exit}, evidence={evidence}"
                );
            }
            let mut lease = local_settlement_lease(exit);
            lease
                .recovery
                .as_mut()
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("source_cancellation_settled");
            assert_eq!(local_terminal_settlement_candidate(&lease), exit == 0);
        }
        let mut failed = local_settlement_lease(101);
        failed.recovery.as_mut().unwrap()["source_authority_namespace"] = serde_json::Value::Null;
        assert!(!local_terminal_settlement_candidate(&failed));
        failed.recovery.as_mut().unwrap()["source_roots"] = serde_json::json!([]);
        assert!(local_terminal_settlement_candidate(&failed));
        failed.recovery.as_mut().unwrap()["preparation_cancelled"] = serde_json::json!(true);
        failed.recovery.as_mut().unwrap()["prepared"] = serde_json::json!(false);
        failed.recovery.as_mut().unwrap()["execution_started"] = serde_json::json!(false);
        assert!(local_terminal_settlement_candidate(&failed));
    }

    #[test]
    fn local_terminal_settlement_rejects_malformed_or_contradictory_evidence() {
        for (field, value) in [
            ("version", serde_json::json!(1)),
            ("wrapper_id", serde_json::json!("unrelated")),
            ("build_id", serde_json::json!(8)),
            ("worker", serde_json::json!({"id": "other-worker"})),
            ("returned", serde_json::json!(i64::MAX)),
            ("returned", serde_json::json!("0")),
            ("prepared", serde_json::json!(false)),
            ("execution_started", serde_json::json!(false)),
            ("preparation_cancelled", serde_json::json!(true)),
            ("exit_code", serde_json::json!(137)),
            ("source_authority_namespace", serde_json::json!("unknown")),
        ] {
            let mut lease = local_settlement_lease(0);
            lease.recovery.as_mut().unwrap()[field] = value;
            assert!(!local_terminal_settlement_candidate(&lease), "{field}");
        }
        for exit in [0, 101] {
            for field in ["prepared", "execution_started", "preparation_cancelled"] {
                let mut lease = local_settlement_lease(exit);
                lease.recovery.as_mut().unwrap()[field] = serde_json::Value::Null;
                assert!(!local_terminal_settlement_candidate(&lease), "{field}");
            }
        }
        for change in ["schema", "wrapper", "build", "worker", "recipe", "state"] {
            let mut lease = local_settlement_lease(0);
            match change {
                "schema" => lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION + 1,
                "wrapper" => lease.identity.local_wrapper_id = "rchw-not-canonical".into(),
                "build" => lease.identity.remote_build_id = None,
                "worker" => lease.worker_id = None,
                "recipe" => lease.recovery = None,
                "state" => lease.state = JobLifecycleState::FailedBeforeAdmission,
                _ => unreachable!(),
            }
            assert!(!local_terminal_settlement_candidate(&lease), "{change}");
        }
    }

    #[test]
    fn source_recovery_resources_retired_accepts_legacy_absent_resources() {
        for recipe in [
            serde_json::json!({"source_roots": []}),
            serde_json::json!({
                "source_roots": [], "pair": null, "retire_root": null,
                "sources_released": false, "pair_released": false, "tree_retired": false
            }),
            serde_json::json!({"source_roots": ["/project"], "sources_released": true}),
            serde_json::json!({
                "source_roots": ["/project"], "sources_released": true,
                "pair": null, "retire_root": null,
                "pair_released": false, "tree_retired": false
            }),
        ] {
            assert!(source_recovery_resources_retired(&recipe), "{recipe}");
        }
    }

    #[test]
    fn source_recovery_resources_retired_requires_proof_for_each_owned_resource() {
        let recipe = serde_json::json!({
            "source_roots": ["/project"], "pair": ["/project", "aa"],
            "retire_root": "/project", "sources_released": true,
            "pair_released": true, "tree_retired": true
        });
        assert!(source_recovery_resources_retired(&recipe));
        for field in ["sources_released", "pair_released", "tree_retired"] {
            let mut missing = recipe.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(!source_recovery_resources_retired(&missing), "{field}");
            for value in [
                serde_json::json!(false),
                serde_json::Value::Null,
                serde_json::json!("true"),
                serde_json::json!(1),
            ] {
                let mut unconfirmed = recipe.clone();
                unconfirmed[field] = value;
                assert!(!source_recovery_resources_retired(&unconfirmed), "{field}");
            }
        }
    }

    #[test]
    fn source_recovery_resources_retired_rejects_malformed_absence() {
        for recipe in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!({"source_roots": null}),
            serde_json::json!({"source_roots": "/project", "sources_released": true}),
            serde_json::json!({"source_roots": [null], "sources_released": true}),
            serde_json::json!({"source_roots": [""], "sources_released": true}),
            serde_json::json!({"source_roots": ["/project\n"], "sources_released": true}),
            serde_json::json!({"source_roots": [], "pair": false, "pair_released": true}),
            serde_json::json!({"source_roots": [], "pair": [], "pair_released": true}),
            serde_json::json!({"source_roots": [], "pair": ["/pair"], "pair_released": true}),
            serde_json::json!({"source_roots": [], "pair": ["/pair", "aa", "extra"], "pair_released": true}),
            serde_json::json!({"source_roots": [], "pair": ["/pair", ""], "pair_released": true}),
            serde_json::json!({"source_roots": [], "pair": ["/pair", 1], "pair_released": true}),
            serde_json::json!({"source_roots": [], "retire_root": false, "tree_retired": true}),
            serde_json::json!({"source_roots": [], "retire_root": "", "tree_retired": true}),
            serde_json::json!({"source_roots": [], "retire_root": "/tree\u{0000}", "tree_retired": true}),
        ] {
            assert!(!source_recovery_resources_retired(&recipe), "{recipe}");
        }
        for field in ["sources_released", "pair_released", "tree_retired"] {
            for invalid in [
                serde_json::Value::Null,
                serde_json::json!("false"),
                serde_json::json!(0),
            ] {
                let mut absent = serde_json::json!({"source_roots": []});
                absent[field] = invalid;
                assert!(!source_recovery_resources_retired(&absent), "{absent}");
            }
        }
    }

    #[test]
    fn source_recovery_resources_retired_keeps_worker_path_syntax_literal() {
        for root in [
            "/project with spaces/資料/",
            r"C:\projects\source",
            "/'$(literal)'",
        ] {
            let recipe = serde_json::json!({
                "source_roots": [root], "pair": [root, "aa"], "retire_root": root,
                "sources_released": true, "pair_released": true, "tree_retired": true
            });
            assert!(source_recovery_resources_retired(&recipe), "{recipe}");
        }
    }

    #[cfg(unix)]
    fn private_journal(path: &std::path::Path, bytes: &[u8]) {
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
    #[test]
    fn journal_gate_preserves_its_inode_across_exclusive_owners() {
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let path = directory.path().join("lease.json");
        private_journal(&path, b"original journal");
        let first = journal::JobJournalGate::try_acquire(&path)
            .unwrap()
            .unwrap();
        let inode = first.lock_metadata().unwrap().ino();
        assert!(
            journal::JobJournalGate::try_acquire(&path)
                .unwrap()
                .is_none()
        );
        drop(first);
        let next = journal::JobJournalGate::try_acquire(&path)
            .unwrap()
            .unwrap();
        assert_eq!(next.lock_metadata().unwrap().ino(), inode);
        next.verify().unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"original journal");
    }

    #[cfg(unix)]
    #[test]
    fn journal_reap_requires_the_exact_unchanged_regular_snapshot() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        for change in [
            "unchanged",
            "rewrite",
            "replace",
            "hardlink",
            "writable",
            "symlink",
            "fifo",
        ] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let path = directory.path().join("lease.json");
            let preserved = directory.path().join("preserved-journal");
            let unrelated = directory.path().join("unrelated-source.c");
            private_journal(&path, b"original journal");
            private_journal(&unrelated, b"unrelated retained source");
            let gate = journal::JobJournalGate::try_acquire(&path)
                .unwrap()
                .unwrap();
            let (snapshot, bytes) = gate.read_snapshot().unwrap();
            match change {
                "unchanged" => {}
                "rewrite" => std::fs::write(&path, b"updated journal").unwrap(),
                "replace" => {
                    std::fs::rename(&path, &preserved).unwrap();
                    private_journal(&path, &bytes);
                }
                "hardlink" => std::fs::hard_link(&path, &preserved).unwrap(),
                "writable" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap()
                }
                "symlink" => {
                    std::fs::rename(&path, &preserved).unwrap();
                    std::os::unix::fs::symlink(&unrelated, &path).unwrap();
                }
                "fifo" => {
                    std::fs::rename(&path, &preserved).unwrap();
                    assert!(
                        std::process::Command::new("mkfifo")
                            .arg(&path)
                            .status()
                            .unwrap()
                            .success()
                    );
                }
                _ => unreachable!(),
            }
            let result = gate.remove_journal_if_unchanged(&snapshot, &bytes);
            if change == "unchanged" {
                assert!(result.unwrap());
                assert!(!path.exists());
            } else {
                assert!(result.is_err(), "accepted changed journal: {change}");
                match change {
                    "rewrite" => assert_eq!(std::fs::read(&path).unwrap(), b"updated journal"),
                    "symlink" => assert!(
                        std::fs::symlink_metadata(&path)
                            .unwrap()
                            .file_type()
                            .is_symlink()
                    ),
                    "fifo" => assert!(
                        std::fs::symlink_metadata(&path)
                            .unwrap()
                            .file_type()
                            .is_fifo()
                    ),
                    _ => assert_eq!(std::fs::read(&path).unwrap(), bytes),
                }
            }
            if matches!(change, "replace" | "hardlink" | "symlink" | "fifo") {
                assert_eq!(std::fs::read(preserved).unwrap(), bytes);
            }
            assert!(path.with_extension("recovery.lock").is_file());
            assert_eq!(
                std::fs::read(unrelated).unwrap(),
                b"unrelated retained source"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_reap_rejects_replaced_parent_and_gate_namespaces() {
        use std::os::unix::fs::MetadataExt;
        for change in ["parent", "gate"] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let jobs = directory.path().join("jobs");
            std::fs::create_dir(&jobs).unwrap();
            let path = jobs.join("lease.json");
            private_journal(&path, b"original journal");
            let gate = journal::JobJournalGate::try_acquire(&path)
                .unwrap()
                .unwrap();
            let gate_inode = gate.lock_metadata().unwrap().ino();
            let (snapshot, bytes) = gate.read_snapshot().unwrap();
            let preserved = directory.path().join("preserved");
            if change == "parent" {
                std::fs::rename(&jobs, &preserved).unwrap();
                std::fs::create_dir(&jobs).unwrap();
                private_journal(&path, b"replacement journal");
                private_journal(&path.with_extension("recovery.lock"), b"replacement gate");
            } else {
                std::fs::rename(path.with_extension("recovery.lock"), &preserved).unwrap();
                private_journal(&path.with_extension("recovery.lock"), b"replacement gate");
            }
            assert!(gate.remove_journal_if_unchanged(&snapshot, &bytes).is_err());
            if change == "parent" {
                assert_eq!(std::fs::read(preserved.join("lease.json")).unwrap(), bytes);
                assert_eq!(std::fs::read(&path).unwrap(), b"replacement journal");
                assert_eq!(
                    std::fs::metadata(preserved.join("lease.recovery.lock"))
                        .unwrap()
                        .ino(),
                    gate_inode
                );
            } else {
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                assert_eq!(std::fs::metadata(&preserved).unwrap().ino(), gate_inode);
            }
            assert_eq!(
                std::fs::read(path.with_extension("recovery.lock")).unwrap(),
                b"replacement gate"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_observation_refuses_symlink_fifo_and_redirected_parent() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let path = real.join("lease.json");
        private_journal(&path, b"original journal");
        let link = directory.path().join("linked.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(journal::read_lease_bytes(&link).is_err());
        let fifo = directory.path().join("fifo.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(journal::read_lease_bytes(&fifo).is_err());
        let redirected = directory.path().join("redirected");
        std::os::unix::fs::symlink(&real, &redirected).unwrap();
        assert!(journal::read_lease_bytes(&redirected.join("lease.json")).is_err());
        assert_eq!(
            journal::read_lease_bytes(&path).unwrap(),
            b"original journal"
        );
    }

    #[test]
    fn local_wrapper_ids_are_prefixed_and_unique() {
        let a = new_local_wrapper_id();
        let b = new_local_wrapper_id();
        assert!(a.starts_with(LOCAL_WRAPPER_ID_PREFIX));
        assert_ne!(a, b, "wrapper ids must be unique");
    }

    #[test]
    fn default_job_lease_directory_has_the_stable_leaf() {
        assert_eq!(
            default_job_lease_directory()
                .file_name()
                .and_then(|name| name.to_str()),
            Some("job-leases")
        );
    }

    #[test]
    fn identity_admit_sets_remote_build_id() {
        let mut id = JobIdentity::new_local();
        assert!(!id.is_admitted());
        assert!(id.remote_build_id.is_none());
        id.admit(42);
        assert!(id.is_admitted());
        assert_eq!(id.remote_build_id, Some(42));
    }

    #[test]
    fn lifecycle_state_matrix() {
        // Not admitted => failed before admission (regardless of other signals).
        assert_eq!(
            derive_job_lifecycle_state(JobSignals {
                admitted: false,
                started: true,
                heartbeat_stale: true,
                completed: false,
            }),
            JobLifecycleState::FailedBeforeAdmission
        );
        // Completed always wins, even over a stale heartbeat.
        assert_eq!(
            derive_job_lifecycle_state(JobSignals {
                admitted: true,
                started: true,
                heartbeat_stale: true,
                completed: true,
            }),
            JobLifecycleState::Finished
        );
        // Admitted + stale heartbeat + not completed => abandoned.
        assert_eq!(
            derive_job_lifecycle_state(JobSignals {
                admitted: true,
                started: true,
                heartbeat_stale: true,
                completed: false,
            }),
            JobLifecycleState::Abandoned
        );
        // Admitted + started + fresh => running.
        assert_eq!(
            derive_job_lifecycle_state(JobSignals {
                admitted: true,
                started: true,
                heartbeat_stale: false,
                completed: false,
            }),
            JobLifecycleState::Running
        );
        // Admitted + not started => queued.
        assert_eq!(
            derive_job_lifecycle_state(JobSignals {
                admitted: true,
                started: false,
                heartbeat_stale: false,
                completed: false,
            }),
            JobLifecycleState::Queued
        );
    }

    #[test]
    fn terminal_states_classified() {
        assert!(JobLifecycleState::Finished.is_terminal());
        assert!(JobLifecycleState::Abandoned.is_terminal());
        assert!(JobLifecycleState::FailedBeforeAdmission.is_terminal());
        assert!(!JobLifecycleState::Queued.is_terminal());
        assert!(!JobLifecycleState::Running.is_terminal());
    }

    #[test]
    fn correlate_uses_identity_admission_and_exit_code() {
        // Un-admitted identity => FailedBeforeAdmission even if caller passed
        // optimistic signals.
        let unadmitted = JobIdentity::new_local();
        let rec = JobRecord::correlate(
            unadmitted,
            "cargo build",
            None,
            None,
            JobSignals {
                admitted: true,
                started: true,
                ..JobSignals::default()
            },
        );
        assert_eq!(rec.state, JobLifecycleState::FailedBeforeAdmission);

        // Admitted + exit code => Finished, with the exit recorded.
        let mut admitted = JobIdentity::new_local();
        admitted.admit(7);
        let rec = JobRecord::correlate(
            admitted,
            "cargo test",
            Some("worker-a".to_string()),
            Some(0),
            JobSignals::default(),
        );
        assert_eq!(rec.state, JobLifecycleState::Finished);
        assert_eq!(rec.exit_code, Some(0));
        assert_eq!(rec.worker_id.as_deref(), Some("worker-a"));
    }

    #[test]
    fn identity_serde_omits_absent_remote_build_id() {
        let id = JobIdentity::new_local();
        let json = serde_json::to_string(&id).expect("serialize");
        assert!(!json.contains("remote_build_id"), "None must be omitted");
        let back: JobIdentity = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, id);
    }

    #[test]
    fn job_record_serializes_state_token() {
        let mut id = JobIdentity::new_local();
        id.admit(99);
        let rec = JobRecord::correlate(
            id,
            "cargo check",
            Some("w1".to_string()),
            None,
            JobSignals {
                started: false,
                ..JobSignals::default()
            },
        );
        let json = serde_json::to_string(&rec).expect("serialize");
        assert!(json.contains("\"state\":\"queued\""));
        assert!(json.contains("rchw-"));
    }

    #[test]
    fn durable_lease_requires_acknowledgement_for_terminal_state() {
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            42,
            Some(99),
            Some("boot-a".to_string()),
            1,
            true,
            false,
            "blake3:abc".to_string(),
        );
        assert_eq!(lease.state, JobLifecycleState::Queued);
        assert!(!lease.terminal_acknowledged);

        lease.admit(7, "worker-a".to_string(), 2);
        lease.heartbeat("execute", 3);
        assert_eq!(lease.identity.remote_build_id, Some(7));
        assert_eq!(lease.phase, "execute");
        assert!(!lease.terminal_acknowledged);

        lease.acknowledge_terminal(4);
        assert_eq!(lease.state, JobLifecycleState::Finished);
        assert!(lease.terminal_acknowledged);
    }

    #[test]
    fn durable_lease_serialization_has_fingerprint_not_command() {
        let lease = DurableJobLease::new(
            JobIdentity::new_local(),
            42,
            None,
            None,
            1,
            false,
            true,
            "blake3:abc".to_string(),
        );
        let json = serde_json::to_string(&lease).expect("serialize");
        assert!(json.contains("command_fingerprint"));
        assert!(!json.contains("command\":"));
    }

    #[test]
    fn daemon_ownership_roundtrips_and_v1_leases_remain_readable() {
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            42,
            None,
            None,
            1,
            false,
            true,
            "blake3:abc".to_string(),
        );
        assert_eq!(lease.schema_version, 1);
        assert!(lease.has_supported_schema());
        let legacy = serde_json::to_value(&lease).unwrap();
        assert!(legacy.get("daemon_socket_path").is_none());
        let legacy: DurableJobLease = serde_json::from_value(legacy).unwrap();
        assert!(legacy.has_supported_schema());
        assert!(legacy.daemon_socket_path.is_none());
        assert!(
            legacy
                .is_owned_by_daemon_socket(Path::new("any.sock"))
                .unwrap()
        );

        let owner = std::env::current_dir().unwrap().join("admitting.sock");
        lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        assert!(!lease.has_supported_schema());
        assert!(lease.is_owned_by_daemon_socket(&owner).is_err());
        lease.daemon_socket_path = Some(owner.clone());
        assert!(lease.has_supported_schema());
        lease.admit(42, "worker-a".into(), 2);
        lease.heartbeat("execute", 3);
        let json = serde_json::to_value(&lease).unwrap();
        assert_eq!(json["daemon_socket_path"], owner.to_str().unwrap());
        assert_eq!(
            serde_json::from_value::<DurableJobLease>(json).unwrap(),
            lease
        );
        lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
        assert!(!lease.has_supported_schema());
        assert!(lease.is_owned_by_daemon_socket(&owner).is_err());
        lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        lease.daemon_socket_path = Some(PathBuf::from("relative-owner.sock"));
        assert!(!lease.has_supported_schema());
        assert!(lease.is_owned_by_daemon_socket(&owner).is_err());
        lease.daemon_socket_path = Some(PathBuf::new());
        assert!(!lease.has_supported_schema());
        assert!(lease.is_owned_by_daemon_socket(&owner).is_err());
        assert!(normalize_daemon_socket_path(Path::new("")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn daemon_socket_ownership_handles_aliases_and_an_absent_socket() {
        let root = crate::testing::short_socket_dir().keep();
        let runtime = root.join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&runtime, &alias).unwrap();
        let owner = std::fs::canonicalize(&runtime).unwrap().join("owner.sock");
        assert_eq!(
            normalize_daemon_socket_path(&alias.join("owner.sock")).unwrap(),
            owner
        );
        let _listener = std::os::unix::net::UnixListener::bind(&owner).unwrap();
        assert_eq!(
            normalize_daemon_socket_path(&alias.join("owner.sock")).unwrap(),
            owner
        );
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            42,
            None,
            None,
            1,
            false,
            true,
            "blake3:abc".into(),
        );
        lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        lease.daemon_socket_path = Some(owner);
        assert!(
            lease
                .is_owned_by_daemon_socket(&alias.join("owner.sock"))
                .unwrap()
        );
        assert!(
            !lease
                .is_owned_by_daemon_socket(&runtime.join("other.sock"))
                .unwrap()
        );
        assert_eq!(
            normalize_daemon_socket_path(&alias.join("missing/next.sock")).unwrap(),
            std::fs::canonicalize(&runtime)
                .unwrap()
                .join("missing/next.sock")
        );
        let relative = PathBuf::from(format!("./rch-{}.sock", uuid::Uuid::new_v4()));
        assert_eq!(
            normalize_daemon_socket_path(&relative).unwrap(),
            std::fs::canonicalize(std::env::current_dir().unwrap())
                .unwrap()
                .join(relative.file_name().unwrap())
        );
    }

    #[test]
    fn legacy_linux_and_native_darwin_leases_keep_precise_owner_identity() {
        use crate::process_identity::{ProcessIdentity, ProcessStart};
        let boot = "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f";
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            42,
            Some(99),
            Some(boot.into()),
            1,
            false,
            true,
            "blake3:abc".into(),
        );
        let bytes = serde_json::to_vec(&lease).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("process_birth"));
        let legacy: DurableJobLease = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            legacy.owner_identity().unwrap().start,
            ProcessStart::Linux { ticks: 99 }
        );

        lease.process_birth =
            ProcessIdentity::from_record(&format!("{boot}:darwin:1791280000:123456"));
        let restored: DurableJobLease =
            serde_json::from_slice(&serde_json::to_vec(&lease).unwrap()).unwrap();
        assert_eq!(restored.owner_identity(), lease.process_birth);
        assert_ne!(restored.owner_identity(), legacy.owner_identity());
        lease.process_birth.as_mut().unwrap().boot_id = "not-a-boot".into();
        assert!(
            lease.owner_identity().is_none(),
            "invalid explicit evidence must not fall back to valid legacy fields"
        );
    }
}
