//! Bounded, read-only lookups against one acknowledged job. No discovery,
//! recovery, or trust in files left behind by a different invocation.
use super::*;
use crate::hook::{
    JobJournalBusy, absolute_lease_path, durable_lease_path, normalize_repository_relative_path,
};
use anyhow::{Context, Result, ensure};
use publication_copy::{read_flags, same_entry};
use rch_common::job_identity::{
    DURABLE_JOB_LEASE_SCHEMA_VERSION, JobLifecycleState, canonical_wrapper,
    journal::{JournalDocumentError, lease_bytes_fully_modeled},
};
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, open, openat, statat};

/// No recovery paths, destination state or unselected members cross this
/// boundary. A publisher's historical statement grants no retry authority.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub(in crate::hook) struct Digests {
    #[schemars(range(min = 1, max = 1))]
    version: u8,
    wrapper_id: String,
    remote_build_id: String,
    worker_id: String,
    command_fingerprint: String,
    payload_exit_code: i32,
    wrapper_exit_code: i32,
    delivery: &'static str,
    #[schemars(length(min = 1, max = 64))]
    files: Vec<SelectedFile>,
}

#[derive(Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
struct SelectedFile {
    relative_path: PathBuf,
    result_dir: Option<PathBuf>,
    #[serde(flatten)]
    outcome: Membership,
}

#[derive(Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "historical", rename_all = "snake_case")]
enum Membership {
    Published {
        #[schemars(regex(pattern = "^[a-f0-9]{64}$"))]
        blake3: String,
    },
    Absent,
    Unavailable {
        reason: Unavailable,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[error("{self:?}")]
pub(in crate::hook) enum Unavailable {
    InvalidRequest,
    HistoryBusy,
    HistoryMissing,
    HistoryLimit,
    UnboundHistory,
    Unacknowledged,
    InvalidHistory,
    UndeclaredPath,
    DeliveryFailed,
    IncompletePhase,
    NoJournal,
}

impl Unavailable {
    fn from_error(error: anyhow::Error) -> Self {
        if let Some(reason) = error.downcast_ref::<Self>() {
            *reason
        } else if error.is::<JobJournalBusy>() {
            Self::HistoryBusy
        } else if missing(&error) {
            Self::HistoryMissing
        } else if over_limit(&error) {
            Self::HistoryLimit
        } else {
            Self::InvalidHistory
        }
    }
}

const MAX_PATHS: usize = 64;
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_DIGEST_BYTES: usize = 96 * 1024;
const METADATA_RESERVE: usize = 4096;
const ITEM_RESERVE: usize = 512;

fn literal(path: &Path) -> bool {
    !path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|c| b"*?[]{}".contains(c))
}

fn digest_paths(paths: &[PathBuf]) -> Result<std::collections::BTreeSet<&Path>> {
    ensure!(
        (1..=MAX_PATHS).contains(&paths.len()),
        "--result-digest requires 1 to 64 files"
    );
    let refs: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
    let selected = selected_paths(&refs).context(
        "--result-digest requires distinct normalized file paths up to 4096 bytes each and 16 KiB total",
    )?;
    let mut previous = None;
    for &path in &selected {
        ensure!(
            literal(path),
            "--result-digest does not accept glob patterns"
        );
        // Path ordering groups children immediately after their parent.
        ensure!(
            previous.is_none_or(|parent: &Path| !path.starts_with(parent)),
            "--result-digest cannot name both a file and its descendant"
        );
        previous = Some(path);
    }
    Ok(selected)
}

/// Bound the compact JSON representation before admission. Paths are
/// printable ASCII with no backslashes, so only double quotes expand.
/// Reserve space for both the selected name and its declared scope.
pub(in crate::hook) fn validate_digest_request(dirs: &[PathBuf], paths: &[PathBuf]) -> Result<()> {
    ensure!(
        (1..=MAX_PATHS).contains(&dirs.len()),
        "--result-digest requires 1 to 64 declared directories"
    );
    for (i, dir) in dirs.iter().enumerate() {
        ensure!(
            dir.as_os_str().len() <= 4096
                && normalize_repository_relative_path("--result-dir", dir)?.as_os_str()
                    == dir.as_os_str()
                && literal(dir)
                && !crate::transfer::is_internal_transfer_data(dir)
                && dirs[..i]
                    .iter()
                    .all(|other| !dir.starts_with(other) && !other.starts_with(dir)),
            "--result-digest requires distinct, non-overlapping, literal normalized result directories"
        );
    }
    let encoded = |path: &Path| {
        let bytes = path.as_os_str().as_encoded_bytes();
        bytes.len() + bytes.iter().filter(|&&c| c == b'"').count()
    };
    let mut remaining = MAX_DIGEST_BYTES - METADATA_RESERVE;
    for path in digest_paths(paths)? {
        let dir = dirs
            .iter()
            .find(|dir| path.starts_with(dir) && path != dir.as_path())
            .context("--result-digest must name a file inside one declared --result-dir")?;
        remaining = remaining
            .checked_sub(ITEM_RESERVE + encoded(path) + encoded(dir))
            .context("--result-digest exceeds the 96 KiB encoded receipt budget")?;
    }
    Ok(())
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(in crate::hook) enum DigestReceipt {
    Available(Digests),
    Unavailable {
        #[schemars(range(min = 1, max = 1))]
        version: u8,
        reason: Unavailable,
    },
}

fn available(selected: Digests) -> Result<DigestReceipt, Unavailable> {
    let result = DigestReceipt::Available(selected);
    let bytes = serde_json::to_vec(&result).map_err(|_| Unavailable::InvalidHistory)?;
    if bytes.len() > MAX_DIGEST_BYTES {
        return Err(Unavailable::HistoryLimit);
    }
    Ok(result)
}

/// Only a terminal, acknowledged attempt may expose membership. Losing a
/// journal or failing an observation never changes execution or delivery.
pub(in crate::hook) fn receipt(
    writer: &DurableLeaseWriter,
    env: &crate::hook::ExecResultEnvelope<'_>,
    payload_exit: Option<i32>,
    paths: &[PathBuf],
) -> Option<DigestReceipt> {
    if paths.is_empty() {
        return None;
    }
    let read = || -> Result<DigestReceipt, Unavailable> {
        let admission = env.admission.as_ref().ok_or(Unavailable::UnboundHistory)?;
        if !admission.terminal_acknowledged {
            return Err(Unavailable::Unacknowledged);
        }
        let owner = writer
            .recovery_ownership
            .as_deref()
            .ok_or(Unavailable::UnboundHistory)?;
        let lease = writer.lease.lock().map_err(|_| Unavailable::HistoryBusy)?;
        let build = lease.identity.remote_build_id.map(|n| n.to_string());
        if !admission.strict_remote
            || !lease.strict_remote
            || env.location != "remote"
            || env.worker_id != Some(admission.worker_id.as_str())
            || lease.worker_id.as_ref() != Some(&admission.worker_id)
            || build.as_ref() != Some(&admission.remote_build_id)
            || lease.identity.local_wrapper_id != admission.local_wrapper_id
            || lease.command_fingerprint != admission.caller_command_fingerprint
            || writer.path != Path::new(&admission.journal_path)
            || lease.exit_code != env.remote_exit_code
        {
            return Err(Unavailable::InvalidHistory);
        }
        let refs: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
        let selected = project(owner, &admission.local_wrapper_id, Some(&lease), &refs)?.digests;
        if Some(selected.payload_exit_code) != payload_exit.or(env.remote_exit_code)
            || (selected.delivery == "collection_error") != (env.outcome == "collection_error")
        {
            return Err(Unavailable::InvalidHistory);
        }
        available(selected)
    };
    Some(read().unwrap_or_else(|reason| DigestReceipt::Unavailable { version: 1, reason }))
}

fn valid_path(relative: &Path) -> bool {
    relative.as_os_str().len() <= 4096
        && (2..=64).contains(&relative.components().count())
        && normalize_repository_relative_path("--verify-result", relative)
            .is_ok_and(|normalized| normalized.as_os_str() == relative.as_os_str())
        && !crate::transfer::is_internal_transfer_data(relative)
}

fn selected_paths<'a>(paths: &[&'a Path]) -> Result<std::collections::BTreeSet<&'a Path>> {
    ensure!(
        (1..=MAX_PATHS).contains(&paths.len()),
        Unavailable::InvalidRequest
    );
    let mut remaining = MAX_REQUEST_BYTES;
    let mut selected = std::collections::BTreeSet::new();
    for &path in paths {
        remaining = remaining
            .checked_sub(path.as_os_str().len())
            .ok_or(Unavailable::InvalidRequest)?;
        ensure!(
            valid_path(path) && selected.insert(path),
            Unavailable::InvalidRequest
        );
    }
    Ok(selected)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Historical {
    Published,
    Absent,
    Pending,
    Unavailable,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Current {
    Unchecked,
    Unchanged,
    Changed,
    Missing,
    Unverifiable,
}

#[derive(Serialize)]
struct Attempt {
    remote_build_id: String,
    worker_id: String,
    command_fingerprint: String,
    result_dir: PathBuf,
    payload_exit_code: i32,
    wrapper_exit_code: i32,
    delivery: &'static str,
}

#[derive(Serialize)]
pub(crate) struct ResultInspection {
    version: u8,
    wrapper_id: Option<String>,
    relative_path: Option<PathBuf>,
    #[serde(flatten)]
    attempt: Option<Attempt>,
    historical: Historical,
    blake3: Option<String>,
    current: Current,
    current_blake3: Option<String>,
    pub(crate) reason: &'static str,
    pub(crate) guidance: &'static str,
}

impl ResultInspection {
    pub(crate) fn verified(&self) -> bool {
        self.historical == Historical::Published && self.current == Current::Unchanged
    }

    fn refuse(&mut self, state: Historical, reason: &'static str, guidance: &'static str) {
        self.historical = state;
        self.reason = reason;
        self.guidance = guidance;
    }
}

fn missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        || error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
}

pub(crate) fn inspect_result(wrapper: &str, relative: &Path) -> ResultInspection {
    inspect_at(&durable_lease_path(wrapper), wrapper, relative)
}

pub(super) fn inspect_at(lease_path: &Path, wrapper: &str, relative: &Path) -> ResultInspection {
    let path_ok = valid_path(relative);
    let mut report = ResultInspection {
        version: 1,
        wrapper_id: canonical_wrapper(wrapper).then(|| wrapper.to_owned()),
        relative_path: path_ok.then(|| relative.to_owned()),
        attempt: None,
        historical: Historical::Invalid,
        blake3: None,
        current: Current::Unchecked,
        current_blake3: None,
        reason: "invalid_request",
        guidance: "Use the original wrapper ID and a normalized file path including its declared result directory.",
    };
    if report.wrapper_id.is_none() || !path_ok {
        return report;
    }
    // Drop the retained-history gate before observing the current file.
    let selected = absolute_lease_path(lease_path.to_owned())
        .and_then(|path| recovery_owner::acquire_inspection(&path))
        .map_err(Unavailable::from_error)
        .and_then(|owner| project(&owner, wrapper, None, &[relative]));
    let reason = match selected {
        Err(reason) => reason,
        Ok(Selection {
            mut digests,
            target,
        }) => {
            let file = digests.files.pop().expect("one selected result");
            report.attempt = file.result_dir.map(|result_dir| Attempt {
                remote_build_id: digests.remote_build_id,
                worker_id: digests.worker_id,
                command_fingerprint: digests.command_fingerprint,
                result_dir,
                payload_exit_code: digests.payload_exit_code,
                wrapper_exit_code: digests.wrapper_exit_code,
                delivery: digests.delivery,
            });
            match file.outcome {
                Membership::Published { blake3 } => {
                    report.historical = Historical::Published;
                    report.blake3 = Some(blake3);
                    observe_current(&mut report, target, relative);
                    return report;
                }
                Membership::Absent => {
                    report.refuse(
                        Historical::Absent,
                        "not_published",
                        "This phase did not publish the requested file. Ignore any local leftover.",
                    );
                    return report;
                }
                Membership::Unavailable { reason } => reason,
            }
        }
    };
    let (state, reason, guidance) = diagnostic(reason);
    report.refuse(state, reason, guidance);
    report
}

fn diagnostic(reason: Unavailable) -> (Historical, &'static str, &'static str) {
    match reason {
        Unavailable::InvalidRequest => (
            Historical::Invalid,
            "invalid_request",
            "Use the original wrapper ID and a normalized file path including its declared result directory.",
        ),
        Unavailable::HistoryBusy => (
            Historical::Unavailable,
            "history_busy",
            "Retry this check when the original wrapper releases its journal.",
        ),
        Unavailable::HistoryMissing => (
            Historical::Unavailable,
            "history_missing",
            "Check the original dispatcher and saved receipt. Missing history leaves publication unknown.",
        ),
        Unavailable::HistoryLimit => (
            Historical::Unavailable,
            "history_limit",
            "History exceeds the inspection budget. Consult the saved receipt.",
        ),
        Unavailable::InvalidHistory => (
            Historical::Invalid,
            "invalid_history",
            "Preserve the journal and check the original dispatcher's version, ownership and delivery evidence.",
        ),
        Unavailable::UnboundHistory => (
            Historical::Unavailable,
            "unbound_history",
            "Use the original receipt. This lease lacks bound job evidence.",
        ),
        Unavailable::Unacknowledged => (
            Historical::Pending,
            "unacknowledged",
            "Check the same wrapper with jobs show. Only use jobs recover on that wrapper for confirmed pending delivery.",
        ),
        Unavailable::UndeclaredPath => (
            Historical::Unavailable,
            "undeclared_path",
            "Choose a file under a result directory declared by this job.",
        ),
        Unavailable::DeliveryFailed => (
            Historical::Unavailable,
            "delivery_failed",
            "The requested directory was unavailable. Check the original delivery receipt.",
        ),
        Unavailable::IncompletePhase => (
            Historical::Pending,
            "incomplete_phase",
            "Inspect the original job's delivery status. Its file set is incomplete.",
        ),
        Unavailable::NoJournal => (
            Historical::Unavailable,
            "no_journal",
            "Use the saved receipt. Inline progress cannot prove file publication.",
        ),
    }
}

#[derive(Serialize, schemars::JsonSchema)]
struct ObservedAdmission {
    local_wrapper_id: String,
    #[schemars(regex(pattern = "^[1-9][0-9]*$"))]
    remote_build_id: String,
    worker_id: String,
    #[schemars(regex(pattern = "^blake3:[0-9a-f]{64}$"))]
    caller_command_fingerprint: String,
    terminal_acknowledged: bool,
}

/// Observing an admission cannot establish that it was the caller's attempt.
/// A lost stdout stream need not have contained even the wrapper ID.
#[derive(Serialize, schemars::JsonSchema)]
pub(crate) struct DigestLookup {
    observed_admission: Option<ObservedAdmission>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_digests: Option<DigestReceipt>,
    pub(crate) reason: &'static str,
    pub(crate) guidance: &'static str,
}

impl DigestLookup {
    pub(crate) fn matched(&self) -> bool {
        self.result_digests.is_some()
    }
}

pub(crate) fn inspect_digests(
    wrapper: &str,
    paths: &[PathBuf],
    build: Option<&str>,
    worker: Option<&str>,
    fingerprint: Option<&str>,
) -> DigestLookup {
    inspect_digests_at(
        &durable_lease_path(wrapper),
        wrapper,
        paths,
        build,
        worker,
        fingerprint,
    )
}

fn inspect_digests_at(
    path: &Path,
    wrapper: &str,
    paths: &[PathBuf],
    build: Option<&str>,
    worker: Option<&str>,
    fingerprint: Option<&str>,
) -> DigestLookup {
    let mut report = DigestLookup {
        observed_admission: None,
        result_digests: None,
        reason: "identity_required",
        guidance: "Reconcile the observed identity with an independent record. Supply the original --expect-build-id and --expect-worker. Never resubmit to recreate a receipt.",
    };
    let mut read = || -> Result<()> {
        ensure!(canonical_wrapper(wrapper), Unavailable::InvalidRequest);
        let paths = digest_paths(paths).map_err(|_| Unavailable::InvalidRequest)?;
        let owner = recovery_owner::acquire_inspection(&absolute_lease_path(path.to_owned())?)?;
        // Check the caller's admission before touching a publication. Keep
        // this exact descriptor open through replay and the final name check.
        let snapshot = InspectionSnapshot::read(&owner, wrapper, Unavailable::UnboundHistory)?;
        let lease = &snapshot.lease;
        ensure!(
            lease.strict_remote && lease.schema_version == DURABLE_JOB_LEASE_SCHEMA_VERSION,
            Unavailable::UnboundHistory
        );
        let id = lease
            .identity
            .remote_build_id
            .filter(|id| (1..(1_u64 << 63)).contains(id))
            .ok_or(Unavailable::UnboundHistory)?;
        let worker_id = lease
            .worker_id
            .as_deref()
            .filter(|id| !id.trim().is_empty() && !id.chars().any(char::is_control))
            .ok_or(Unavailable::UnboundHistory)?;
        ensure!(
            worker_id.len() <= METADATA_RESERVE,
            Unavailable::HistoryLimit
        );
        publication_journal::validate_hash(
            lease
                .command_fingerprint
                .strip_prefix("blake3:")
                .ok_or(Unavailable::UnboundHistory)?,
        )?;
        let observed = ObservedAdmission {
            local_wrapper_id: wrapper.to_owned(),
            remote_build_id: id.to_string(),
            worker_id: worker_id.to_owned(),
            caller_command_fingerprint: lease.command_fingerprint.clone(),
            terminal_acknowledged: lease.terminal_acknowledged,
        };
        let conflict = build.is_some_and(|s| s != observed.remote_build_id)
            || worker.is_some_and(|s| s != observed.worker_id)
            || fingerprint.is_some_and(|s| s != observed.caller_command_fingerprint);
        report.observed_admission = Some(observed);
        if conflict {
            report.reason = "identity_mismatch";
            report.guidance = "The saved admission conflicts with this wrapper. Preserve both records and reconcile them separately. Do not retry the job.";
            return Ok(());
        }
        if build.is_none() || worker.is_none() {
            return Ok(());
        }
        let selected = lookup(snapshot, paths)?.digests;
        for file in &selected.files {
            if let Membership::Unavailable { reason } = &file.outcome
                && *reason != Unavailable::DeliveryFailed
            {
                return Err((*reason).into());
            }
        }
        report.result_digests = Some(available(selected)?);
        report.reason = "matched";
        report.guidance = "Check delivery, payload status and every historical file outcome. Use --verify-result separately to compare current bytes.";
        Ok(())
    };
    if let Err(error) = read() {
        (_, report.reason, report.guidance) = diagnostic(Unavailable::from_error(error));
    }
    report
}

fn over_limit(error: &anyhow::Error) -> bool {
    error.is::<publication_journal::InspectionLimit>()
        || matches!(
            error.downcast_ref::<JournalDocumentError>(),
            Some(JournalDocumentError::Oversized { .. } | JournalDocumentError::Grew { .. })
        )
}

struct Target {
    root: PathBuf,
    mapped: Option<JobResultDestination>,
}

/// Only the single-file inspector can use the private target. The original
/// caller can serialize the selected answers without exposing a destination.
pub(in crate::hook) struct Selection {
    pub(in crate::hook) digests: Digests,
    target: Target,
}

struct InspectionSnapshot<'a> {
    owner: &'a recovery_owner::RecoveryOwnership,
    file: File,
    original: rustix::fs::Stat,
    bytes: Vec<u8>,
    lease: DurableJobLease,
}

impl<'a> InspectionSnapshot<'a> {
    fn read(
        owner: &'a recovery_owner::RecoveryOwnership,
        wrapper: &str,
        unmodeled: Unavailable,
    ) -> Result<Self> {
        let (file, bytes) = owner.inspection_snapshot()?;
        let original = fstat(&file)?;
        let lease = DurableLeaseWriter::decode_journal(&bytes, wrapper)?;
        ensure!(lease_bytes_fully_modeled(&bytes, &lease), unmodeled);
        Ok(Self {
            owner,
            file,
            original,
            bytes,
            lease,
        })
    }

    fn verify(&self) -> Result<()> {
        let (named, latest) = self.owner.inspection_snapshot()?;
        ensure!(
            self.bytes == latest
                && same_entry(&self.original, &fstat(&self.file)?)
                && same_entry(&self.original, &fstat(&named)?),
            "lease changed"
        );
        self.owner.verify()
    }
}

/// Read under the caller's existing gate. A live caller supplies its exact
/// committed snapshot. Only detached inspection by wrapper has no prior lease.
pub(in crate::hook) fn project(
    owner: &recovery_owner::RecoveryOwnership,
    wrapper: &str,
    expected: Option<&DurableJobLease>,
    paths: &[&Path],
) -> Result<Selection, Unavailable> {
    let read = || -> Result<Selection> {
        ensure!(canonical_wrapper(wrapper), Unavailable::InvalidRequest);
        let paths = selected_paths(paths)?;
        let snapshot = InspectionSnapshot::read(owner, wrapper, Unavailable::InvalidHistory)?;
        ensure!(
            expected.is_none_or(|prior| prior == &snapshot.lease),
            "changed lease evidence"
        );
        lookup(snapshot, paths)
    };
    read().map_err(Unavailable::from_error)
}

fn lookup(
    snapshot: InspectionSnapshot<'_>,
    paths: std::collections::BTreeSet<&Path>,
) -> Result<Selection> {
    let owner = snapshot.owner;
    let lease = &snapshot.lease;
    let wrapper = lease.identity.local_wrapper_id.as_str();
    ensure!(
        lease.schema_version == DURABLE_JOB_LEASE_SCHEMA_VERSION && lease.recovery.is_some(),
        Unavailable::UnboundHistory
    );
    ensure!(lease.terminal_acknowledged, Unavailable::Unacknowledged);
    ensure!(
        lease.state == JobLifecycleState::Finished && lease.phase == "finished",
        "contradictory terminal lease"
    );
    if let Some(release) = &lease.custody_release {
        release.validate_for(lease)?;
    }
    let value = lease
        .recovery
        .as_ref()
        .context("missing recovery evidence")?;
    // One versioned replay, with one shared 16 MiB budget for all 64
    // phases. No per-selector replay, file reads or content hashing.
    let recipe = publication_state::decode_for_inspection(value.clone(), owner)?;
    ensure!(
        recipe.matches_inspection_record(value)?,
        "uncommitted or unknown recovery evidence"
    );
    let payload = recipe.exit_code.context("missing payload status")?;
    let returned = recipe.returned.context("missing delivery status")?;
    let complete = recipe.phases.iter().all(|phase| phase.complete);
    let worker = recipe.worker.id.as_str();
    publication_journal::validate_hash(
        lease
            .command_fingerprint
            .strip_prefix("blake3:")
            .context("unknown fingerprint")?,
    )?;
    let expected_exit = if complete {
        payload
    } else {
        EXIT_ARTIFACT_TRANSFER_FAILED
    };
    ensure!(
        recipe.wrapper_id == wrapper
            && (1..(1_u64 << 63)).contains(&recipe.build_id)
            && Some(recipe.build_id) == lease.identity.remote_build_id
            && !worker.trim().is_empty()
            && !worker.chars().any(char::is_control)
            && Some(worker) == lease.worker_id.as_deref()
            && !recipe.identity.is_empty()
            && recipe.version == 2
            && recipe.kind == Some(CompilationKind::Job)
            && recipe.source_sync.is_none()
            && recipe.source_cancellation_settled.is_none()
            && recipe.prepared
            && recipe.execution_started
            && !recipe.preparation_cancelled
            && recipe.retired
            && recipe.source_resources_retired()
            && !recipe.staging_release_pending()
            && (!recipe.staging_released || recipe.staging_ownership.is_some())
            && (0..=255).contains(&payload)
            && lease.exit_code == Some(returned)
            && returned == expected_exit
            && (recipe.initial_job_delivery.is_none() || retained_job_result(lease).is_some()),
        "inconsistent admitted job identity or delivery"
    );
    result_recovery::validate_missing_results(&recipe)?;
    recovery_completion::validate_successful_delivery(&recipe)?;
    if recipe.result_destination.is_none() {
        ensure!(recipe.project_root.is_absolute(), "unbound checkout");
        recipe.validate_job_result_phases(&recipe.project_root)?;
    }
    let directory = owner.publication_directory()?;
    let mut released = Vec::new();
    for phase in &recipe.phases {
        let scope = phase.result_dir.as_deref().context("undeclared scope")?;
        ensure!(
            normalize_repository_relative_path("--result-dir", scope)?.as_os_str()
                == scope.as_os_str(),
            "noncanonical result scope"
        );
        if let Some(journal) = &phase.publication_journal {
            journal.verify_replayed(directory)?;
            if lease.custody_release.is_some() {
                released.push(journal.released_payload(directory)?);
            }
        }
    }
    ensure!(
        lease
            .custody_release
            .as_ref()
            .is_none_or(|r| r.payloads == released),
        "custody contradicts publication"
    );
    snapshot.verify()?;
    let files = paths
        .into_iter()
        .map(|path| membership(&recipe.phases, path))
        .collect::<Result<_>>()?;
    let digests = Digests {
        version: 1,
        wrapper_id: wrapper.to_owned(),
        remote_build_id: recipe.build_id.to_string(),
        worker_id: worker.to_owned(),
        command_fingerprint: snapshot.lease.command_fingerprint,
        payload_exit_code: payload,
        wrapper_exit_code: returned,
        delivery: if complete {
            "delivered"
        } else {
            "collection_error"
        },
        files,
    };
    ensure!(
        serde_json::to_vec(&digests)?.len() <= MAX_DIGEST_BYTES,
        Unavailable::HistoryLimit
    );
    // validate_job_result_phases binds every local root to this same
    // destination. Never inspect it as part of the historical projection.
    let target = Target {
        root: recipe.result_destination.as_ref().map_or_else(
            || recipe.project_root.clone(),
            |mapped| mapped.root().to_owned(),
        ),
        mapped: recipe.result_destination,
    };
    Ok(Selection { digests, target })
}

/// Only a sealed, complete set can prove either membership or absence.
fn membership(phases: &[RecoveryPhase], relative: &Path) -> Result<SelectedFile> {
    let phase = phases.iter().find(|phase| {
        phase
            .result_dir
            .as_deref()
            .is_some_and(|scope| relative.starts_with(scope) && relative != scope)
    });
    let result_dir = phase.and_then(|p| p.result_dir.clone());
    if let Some(scope) = &result_dir {
        validate_result_member(scope, relative)?;
    }
    let unavailable = |reason| Membership::Unavailable { reason };
    let outcome = match phase {
        None => unavailable(Unavailable::UndeclaredPath),
        Some(p) if p.missing_result.is_some() => unavailable(Unavailable::DeliveryFailed),
        Some(p) => match &p.publication_journal {
            None => unavailable(Unavailable::NoJournal),
            Some(journal) if !p.complete || p.pending.is_some() || !journal.is_sealed() => {
                unavailable(Unavailable::IncompletePhase)
            }
            Some(_) => match p.published.get(relative) {
                Some(hash) => Membership::Published {
                    blake3: hash.clone(),
                },
                None => Membership::Absent,
            },
        },
    };
    Ok(SelectedFile {
        relative_path: relative.to_owned(),
        result_dir,
        outcome,
    })
}

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("result exceeds inspection budget")]
struct FileLimit;

fn observe_current(report: &mut ResultInspection, target: Target, relative: &Path) {
    let (state, reason, guidance) = match current_hash(&target, relative, || {}) {
        Ok(Some(hash)) => {
            let matches = Some(&hash) == report.blake3.as_ref();
            report.current_blake3 = Some(hash);
            if matches {
                (
                    Current::Unchanged,
                    "match",
                    "The published bytes match at observation. Check the payload and overall delivery separately.",
                )
            } else {
                (
                    Current::Changed,
                    "digest_mismatch",
                    "The current bytes differ. Preserve them separately from the original report.",
                )
            }
        }
        Ok(None) => (
            Current::Missing,
            "file_missing",
            "The published path is missing. Check the saved destination and any archived copy.",
        ),
        Err(error) if error.is::<FileLimit>() => (
            Current::Unverifiable,
            "file_limit",
            "The file exceeds 64 MiB. Compare a stable copy against the published BLAKE3 digest.",
        ),
        Err(_) => (
            Current::Unverifiable,
            "unsafe_or_unstable",
            "Check the saved root, permissions and file type. Retry verification with a stable regular file.",
        ),
    };
    report.current = state;
    report.reason = reason;
    report.guidance = guidance;
}

/// Hold every parent until the final name check. Checkout roots can be
/// aliases. A mapped root must still be the directory pinned at admission.
fn current_hash(
    target: &Target,
    relative: &Path,
    after_read: impl FnOnce(),
) -> Result<Option<String>> {
    if let Some(mapped) = &target.mapped {
        mapped.verify()?;
    }
    let root_name = statat(CWD, &target.root, AtFlags::SYMLINK_NOFOLLOW)?;
    let physical = target.root.canonicalize()?;
    let root = File::from(open(
        &physical,
        read_flags() | OFlags::DIRECTORY,
        Mode::empty(),
    )?);
    let root_stat = fstat(&root)?;
    if let Some(mapped) = &target.mapped {
        let held = root.metadata()?;
        use std::os::unix::fs::MetadataExt;
        ensure!(
            physical == mapped.root()
                && held.dev() == mapped.device
                && held.ino() == mapped.inode
                && held.uid() == mapped.owner
                && held.mode() & 0o022 == 0,
            "mapped root changed"
        );
    }
    validate_output_ancestors(&physical, relative)?;
    let mut held = vec![(root, root_stat)];
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        let name = part.as_os_str();
        let parent = &held.last().context("missing result root")?.0;
        let initial = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut flags = read_flags();
        let kind = FileType::from_raw_mode(initial.st_mode);
        if parts.peek().is_some() {
            ensure!(kind == FileType::Directory, "unsafe result ancestor");
            flags |= OFlags::DIRECTORY;
        } else {
            ensure!(
                kind == FileType::RegularFile && initial.st_nlink == 1,
                "unsafe result file"
            );
            ensure!(u64::try_from(initial.st_size)? <= MAX_FILE_BYTES, FileLimit);
        }
        let file = File::from(openat(parent, name, flags, Mode::empty())?);
        ensure!(
            same_entry(&initial, &fstat(&file)?),
            "result changed at open"
        );
        held.push((file, initial));
    }
    let (file, before) = held.last().context("missing result file")?;
    let (root, original) = held.first().context("missing result root")?;
    let check_root = || -> Result<()> {
        let name = statat(CWD, &target.root, AtFlags::SYMLINK_NOFOLLOW)?;
        let named = statat(CWD, &physical, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            same_entry(&root_name, &name)
                && target.root.canonicalize()? == physical
                && same_entry(original, &fstat(root)?)
                && same_entry(original, &named),
            "result root changed"
        );
        Ok(())
    };
    check_root()?;
    let size = u64::try_from(before.st_size)?;
    let mut hash = blake3::Hasher::new();
    let read = std::io::copy(&mut file.take(size + 1), &mut hash)?;
    ensure!(read == size, "result size changed");
    after_read();
    let chain = held.iter().zip(held.iter().skip(1));
    for (((parent, _), (file, expected)), name) in chain.rev().zip(relative.components().rev()) {
        let named = statat(parent, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            same_entry(expected, &fstat(file)?) && same_entry(expected, &named),
            "result path changed"
        );
    }
    check_root()?;
    if let Some(mapped) = &target.mapped {
        mapped.verify()?;
    }
    Ok(Some(hash.finalize().to_hex().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::{ExecMeasurements, ExecResultEnvelope, remote_result::terminal_result};
    use crate::ui::{
        OutputWriter, SharedOutputBuffer,
        context::{OutputConfig, OutputContext, OutputFormat, OutputMode},
    };
    use proptest::prelude::*;
    use serde_json::{Value, json};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn owned_job() -> RecoverySession {
        owned_job_with_exit(17, false)
    }

    fn owned_job_with_exit(exit: i32, readmitted: bool) -> RecoverySession {
        // The fixture retains all three roots. Bind an actual writer and
        // gate before publishing so the test exercises the compact format.
        let (source, _stage, _output, mut job) = super::super::tests::mapped_result_fixture();
        let writer = DurableLeaseWriter::create_in(
            &source.path().join("jobs"),
            "fixture --job",
            true,
            false,
        )
        .unwrap();
        writer
            .bind_daemon_socket(&source.path().join("sock"))
            .unwrap();
        if readmitted {
            writer.admit(40, &job.recipe.worker.id).unwrap();
            writer
                .record_attempt_exit(120, Some(crate::hook::ResourceRefusal::Disk))
                .unwrap();
            writer.begin_retry_selection(Some(40)).unwrap();
        }
        writer.admit(41, &job.recipe.worker.id).unwrap();
        job.recipe.wrapper_id = writer.wrapper_id();
        job.writer = writer;
        job.persist().unwrap();
        job.starting_execution().unwrap();
        job.completed(exit).unwrap();
        job
    }

    fn finish(job: &mut RecoverySession, failed: bool) {
        record_delivery(job, failed);
        job.writer.acknowledge_terminal().unwrap();
    }

    fn record_delivery(job: &mut RecoverySession, failed: bool) {
        let payload = job.recipe.exit_code.unwrap();
        job.record_job_delivery(payload, failed, true).unwrap();
        job.sources_released().unwrap();
        job.retired().unwrap();
        job.writer
            .record_exit(if failed { 102 } else { payload })
            .unwrap();
    }

    fn envelope<'a>(job: &'a RecoverySession, outcome: &'static str) -> ExecResultEnvelope<'a> {
        use std::time::Duration;
        let worker = &job.recipe.worker.id;
        ExecResultEnvelope {
            api_version: "1.0",
            command: "fixture --job",
            location: "remote",
            outcome,
            fallback_reason: None,
            worker_id: Some(worker.as_str()),
            remote_exit_code: job.writer.snapshot().exit_code,
            measurements: ExecMeasurements::remote(
                None,
                Some(rch_common::ReleaseTransferCounts {
                    upload_bytes: 11,
                    download_bytes: 9,
                    ..Default::default()
                }),
                2,
                None,
                None,
                Duration::ZERO,
                Duration::ZERO,
            ),
            result_dirs: Some(&[]),
            error_code: (outcome == "collection_error").then_some("RCH-E400"),
            admission: Some(
                job.writer
                    .admission_reference(&job.writer.wrapper_id(), 41, worker)
                    .unwrap(),
            ),
            refusal: None,
        }
    }

    fn check_formats(document: &impl Serialize) -> Value {
        let expected = serde_json::to_value(document).unwrap();
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            let context = |stdout| {
                OutputContext::with_writers(
                    OutputConfig {
                        force_mode: Some(OutputMode::Json),
                        format,
                        ..Default::default()
                    },
                    stdout,
                    OutputWriter::stderr(),
                )
            };
            let output = SharedOutputBuffer::new();
            context(output.as_writer(false))
                .json_compact(document)
                .unwrap();
            let raw = output.to_string_lossy();
            let json = match format {
                OutputFormat::Json => raw,
                OutputFormat::Toon => toon_rust::toon_to_json(&raw).unwrap(),
            };
            let mut parsed: Value = serde_json::from_str(&json).unwrap();
            rch_common::testing::normalize_toon_integral_floats(&mut parsed);
            assert_eq!(parsed, expected, "{format:?}");

            let short = context(OutputWriter::new(std::io::Cursor::new([0_u8; 7]), false));
            assert!(short.json_compact(document).is_err());
            assert!(short.delivery_failure().is_some());
            assert!(short.json_compact(&true).is_err());
        }
        expected
    }

    #[test]
    fn result_digest_lookup_repeats_saved_receipt_even_after_exit_102_and_local_edits() {
        for failed in [false, true] {
            let mut job = owned_job_with_exit(102, true);
            let lease_path = job.writer.path.clone();
            let relative = "reports/test";
            let local = job.recipe.phases[0].local.join(relative);
            let mut paths = vec![PathBuf::from(relative)];
            if failed {
                let mut missing = job.recipe.phases[0].clone();
                missing.name = "result:missing".into();
                missing.result_dir = Some("missing".into());
                missing.missing_result = Some(
                    serde_json::from_value(json!({
                        "directory":"missing","remote_root":missing.remote,"command_exit":102
                    }))
                    .unwrap(),
                );
                job.recipe.phases.push(missing);
                paths.push("missing/report".into());
            }
            job.recipe.phases[0]
                .published
                .insert(relative.into(), blake3::hash(b"seed").to_hex().to_string());
            job.ensure_publication_journal(0).unwrap();
            job.seal_publication(0).unwrap();
            job.recipe.phases[0].complete = true;
            finish(&mut job, failed);
            let outcome = if failed {
                "collection_error"
            } else {
                "completed"
            };
            // Save a full receipt through both actual encoders before the
            // short-write check. All expected IDs come from that copy.
            let saved = check_formats(&terminal_result(
                &envelope(&job, outcome),
                failed.then_some(102),
                &job.writer,
                &paths,
            ));
            drop(job);
            let admission = &saved["admission"];
            let wrapper = admission["local_wrapper_id"].as_str().unwrap();
            let lookup = |build| {
                inspect_digests_at(
                    &lease_path,
                    wrapper,
                    &paths,
                    build,
                    admission["worker_id"].as_str(),
                    admission["caller_command_fingerprint"].as_str(),
                )
            };
            let before = snapshot(lease_path.parent().unwrap());
            fs::create_dir_all(local.parent().unwrap()).unwrap();
            fs::write(&local, b"later job").unwrap();
            let stale = lookup(Some("40"));
            assert!(!stale.matched());
            assert_eq!(stale.reason, "identity_mismatch");
            let result = lookup(admission["remote_build_id"].as_str());
            assert!(result.matched(), "{}", result.reason);
            let data = check_formats(&result);
            assert_eq!(data["result_digests"], saved["result_digests"]);
            let facts = &data["result_digests"];
            assert_eq!(facts["payload_exit_code"], 102);
            assert_eq!(facts["wrapper_exit_code"], 102);
            assert_eq!(
                facts["delivery"],
                if failed {
                    "collection_error"
                } else {
                    "delivered"
                }
            );
            if failed {
                assert_eq!(facts["files"][0]["reason"], "delivery_failed");
            }
            assert_eq!(query(&lease_path, relative)["current"], "changed");
            assert_eq!(snapshot(lease_path.parent().unwrap()), before);
        }
    }

    #[test]
    fn result_digest_binds_only_the_completed_attempt_and_preserves_exit_codes() {
        let schema = jsonschema::validator_for(&crate::exec_response_schema()).unwrap();
        let paths = [PathBuf::from("reports/absent")];
        for payload in [0, 17, 102, 103, 120, 137] {
            let mut job = owned_job_with_exit(payload, true);
            job.ensure_publication_journal(0).unwrap();
            job.seal_publication(0).unwrap();
            job.recipe.phases[0].complete = true;
            finish(&mut job, false);
            let outcome = if payload == 137 {
                "deadline_exceeded"
            } else {
                "completed"
            };
            let mut env = envelope(&job, outcome);
            let legacy = serde_json::to_value(&env).unwrap();
            assert!(schema.is_valid(&legacy));
            assert_eq!(
                serde_json::to_value(terminal_result(&env, None, &job.writer, &[])).unwrap(),
                legacy
            );
            let mut doc = check_formats(&terminal_result(&env, None, &job.writer, &paths));
            assert!(schema.is_valid(&doc), "{doc}");
            assert_eq!(doc["outcome"], outcome);
            assert_eq!(doc["remote_exit_code"], payload);
            assert_eq!(doc["transfer"]["upload_bytes"], 11);
            assert_eq!(doc["transfer"]["download_bytes"], 9);
            assert_eq!(doc["remote_attempts"], 2);
            let selected = &doc["result_digests"];
            assert_eq!(selected["remote_build_id"], "41", "{doc}");
            assert_eq!(selected["status"], "available");
            assert_eq!(selected["payload_exit_code"], payload);
            assert_eq!(selected["wrapper_exit_code"], payload);
            assert_eq!(selected["delivery"], "delivered");
            assert_eq!(selected["files"][0]["historical"], "absent");
            assert!(selected["files"][0].get("blake3").is_none());
            doc["result_digests"]["version"] = json!(2);
            assert!(!schema.is_valid(&doc));
            doc["result_digests"]["version"] = json!(1);
            doc["admission"]["terminal_acknowledged"] = json!(false);
            assert!(!schema.is_valid(&doc));
            doc["admission"]["terminal_acknowledged"] = json!(true);
            doc.as_object_mut().unwrap().remove("result_digests");
            assert_eq!(doc, legacy);

            env.admission.as_mut().unwrap().remote_build_id = "40".into();
            let wrong =
                serde_json::to_value(terminal_result(&env, None, &job.writer, &paths)).unwrap();
            assert_eq!(
                wrong["result_digests"],
                json!({
                    "status":"unavailable","version":1,"reason":"invalid_history"
                })
            );
        }
    }

    fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Value> {
        std::iter::once(dir.to_owned())
            .chain(fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()))
            .map(|path| {
                let m = path.symlink_metadata().unwrap();
                let bytes = m.is_file().then(|| fs::read(&path).unwrap());
                (
                    path,
                    json!([m.dev(), m.ino(), m.mode(), m.mtime(), m.mtime_nsec(), bytes]),
                )
            })
            .collect()
    }

    fn query(lease: &Path, relative: &str) -> Value {
        let dir = lease.parent().unwrap();
        let before = snapshot(dir);
        let wrapper = lease.file_stem().unwrap().to_str().unwrap();
        let result = inspect_at(lease, wrapper, Path::new(relative));
        assert_eq!(snapshot(dir), before);
        serde_json::to_value(result).unwrap()
    }

    fn subset(job: &RecoverySession, paths: &[&Path]) -> Result<Digests, Unavailable> {
        let expected = job.writer.snapshot();
        project(
            job.writer.recovery_ownership.as_deref().unwrap(),
            &expected.identity.local_wrapper_id,
            Some(&expected),
            paths,
        )
        .map(|selection| selection.digests)
    }

    #[test]
    fn result_digest_requires_one_literal_scope_per_file() {
        let dir = [PathBuf::from("reports")];
        let file = [PathBuf::from("reports/sub/file")];
        assert!(validate_digest_request(&dir, &file).is_ok());
        assert!(validate_digest_request(&[], &file).is_err());
        assert!(validate_digest_request(&dir, &[]).is_err());
        for paths in [
            &["reports/test", "reports/test"][..],
            &["reports/test/child", "reports/test"],
            &[""],
            &["reports"],
            &["reports2/test"],
            &["reports/../outside"],
            &["reports/./x"],
            &["reports//x"],
            &["reports/x/"],
            &["/reports/x"],
            &["reports/x\n"],
            &["reports/x\\y"],
            &["reports/é"],
            &["reports/[ab]"],
            &["reports/{a,b}"],
            &["reports/*"],
            &["reports/?"],
        ] {
            let paths: Vec<_> = paths.iter().map(PathBuf::from).collect();
            assert!(validate_digest_request(&dir, &paths).is_err(), "{paths:?}");
        }
        for second in ["reports", "reports/sub", "a//b", "./a", "*", "x/../y"] {
            let dirs = [dir[0].clone(), second.into()];
            assert!(validate_digest_request(&dirs, &file).is_err(), "{dirs:?}");
        }
    }

    #[test]
    fn result_digest_enforces_input_and_escaped_output_boundaries() {
        let dirs: Vec<_> = (0..65).map(|i| PathBuf::from(format!("d{i}"))).collect();
        let paths: Vec<_> = (0..65).map(|i| PathBuf::from(format!("d0/{i}"))).collect();
        for count in [63, 64, 65] {
            assert_eq!(
                validate_digest_request(&dirs[..1], &paths[..count]).is_ok(),
                count <= 64
            );
            assert_eq!(
                validate_digest_request(&dirs[..count], &paths[..1]).is_ok(),
                count <= 64
            );
            let deep = PathBuf::from(format!("d0/{}x", "a/".repeat(count - 2)));
            assert_eq!(
                validate_digest_request(&dirs[..1], &[deep]).is_ok(),
                count <= 64
            );
        }
        for len in [4095, 4096, 4097] {
            let file = PathBuf::from(format!("d0/{}", "x".repeat(len - 3)));
            assert_eq!(
                validate_digest_request(&dirs[..1], &[file]).is_ok(),
                len <= 4096
            );
        }
        for total in [16383, 16384, 16385] {
            let files: Vec<_> = (0..5)
                .map(|i| {
                    let len = if i < 4 { 4000 } else { total - 16000 };
                    PathBuf::from(format!("d0/{i}{}", "x".repeat(len - 4)))
                })
                .collect();
            assert_eq!(
                validate_digest_request(&dirs[..1], &files).is_ok(),
                total <= 16384
            );
        }
        // 64 pairs with a 472-byte escaped root and 488-byte escaped
        // path use the full 96 KiB budget. Vary just the first file.
        let root = "\"".repeat(236);
        for tail in [12, 13, 14] {
            let files: Vec<_> = (0..64)
                .map(|i| {
                    let suffix = "x".repeat(if i == 0 { tail } else { 13 });
                    PathBuf::from(format!("{root}/{i:02}{suffix}"))
                })
                .collect();
            let result = validate_digest_request(&[PathBuf::from(&root)], &files);
            assert_eq!(result.is_ok(), tail <= 13, "{result:?}");
        }
    }

    #[test]
    fn result_inspection_limits_selectors_before_replay() {
        assert!(selected_paths(&[]).is_err());
        let path = Path::new("reports/file");
        assert!(selected_paths(&[path, path]).is_err());
        for invalid in [
            "reports",
            "/reports/file",
            "reports/file/",
            "reports//file",
            "reports/../outside",
            "reports/./file",
            "reports/bad\nname",
        ] {
            assert!(
                selected_paths(&[Path::new(invalid)]).is_err(),
                "{invalid:?}"
            );
        }
        let names: Vec<_> = (0..=MAX_PATHS)
            .map(|i| PathBuf::from(format!("reports/{i}")))
            .collect();
        let paths: Vec<_> = names.iter().map(PathBuf::as_path).collect();
        assert!(selected_paths(&paths[..MAX_PATHS]).is_ok());
        assert!(selected_paths(&paths).is_err());
        let long: Vec<_> = (0..4)
            .map(|i| PathBuf::from(format!("{i}/{}", "\"".repeat(4094))))
            .collect();
        let mut paths: Vec<_> = long.iter().map(PathBuf::as_path).collect();
        assert!(selected_paths(&paths).is_ok());
        paths.push(path);
        assert!(selected_paths(&paths).is_err());
        let oversized = format!("a/{}", "x".repeat(4095));
        assert!(selected_paths(&[Path::new(&oversized)]).is_err());
    }

    #[tokio::test]
    async fn result_inspection_projects_only_the_owned_terminal_snapshot() {
        let mut job = owned_job();
        let dir = job.stage(0).join("reports");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("chosen"), b"original").unwrap();
        fs::write(dir.join("not-selected"), b"private").unwrap();
        job.publish("result:reports").await.unwrap();
        let paths = [Path::new("reports/chosen"), Path::new("reports/absent")];
        assert_eq!(
            subset(&job, &paths).unwrap_err(),
            Unavailable::Unacknowledged
        );
        finish(&mut job, false);
        let lease = job.writer.snapshot();
        let wrapper = &lease.identity.local_wrapper_id;
        let journal = job.writer.path.parent().unwrap();
        let before = snapshot(journal);
        let selected = serde_json::to_value(subset(&job, &paths).unwrap()).unwrap();
        // Check the entire document. The actual worker ID contains
        // "recovery", which is legitimate as data and forbidden as a field.
        let expected = json!({
            "version": 1,
            "wrapper_id": wrapper,
            "remote_build_id": "41",
            "worker_id": lease.worker_id.as_deref().unwrap(),
            "command_fingerprint": lease.command_fingerprint,
            "delivery": "delivered",
            "payload_exit_code": 17,
            "wrapper_exit_code": 17,
            "files": [
                {"relative_path":"reports/absent","result_dir":"reports","historical":"absent"},
                {"relative_path":"reports/chosen","result_dir":"reports","historical":"published",
                    "blake3":blake3::hash(b"original").to_hex().to_string()}
            ]
        });
        assert_eq!(selected, expected);
        let env = envelope(&job, "completed");
        let doc = check_formats(&terminal_result(
            &env,
            None,
            &job.writer,
            &paths.map(Path::to_owned),
        ));
        let mut available = expected;
        available["status"] = json!("available");
        assert_eq!(doc["result_digests"], available);
        let output = &job.recipe.phases[0].local;
        fs::write(output.join(paths[0]), b"replacement").unwrap();
        fs::write(output.join(paths[1]), b"leftover").unwrap();
        assert_eq!(
            serde_json::to_value(subset(&job, &paths).unwrap()).unwrap(),
            selected
        );
        for change in ["build", "worker", "command", "ack", "version"] {
            let mut other = lease.clone();
            match change {
                "build" => other.identity.remote_build_id = Some(42),
                "worker" => other.worker_id = Some("different".into()),
                "command" => other.command_fingerprint = format!("blake3:{}", "0".repeat(64)),
                "ack" => other.terminal_acknowledged = false,
                "version" => other.schema_version = 1,
                _ => unreachable!(),
            }
            let owner = job.writer.recovery_ownership.as_deref().unwrap();
            assert!(
                project(owner, wrapper, Some(&other), &paths).is_err(),
                "{change}"
            );
        }
        assert_eq!(snapshot(journal), before);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn result_inspection_projection_restricts_replay_without_reordering(
            payloads in prop::collection::btree_map(
                (any::<bool>(), 0_u8..12), prop::collection::vec(0_u8..4, 0..8), 0..12,
            ),
            requested in prop::collection::btree_set((any::<bool>(), 0_u8..12), 1..12),
        ) {
            let mut job = owned_job();
            let mut sibling = job.recipe.phases[0].clone();
            sibling.name = "result:other".into();
            sibling.result_dir = Some("other".into());
            job.recipe.phases.push(sibling);
            let name = |(other, i): (bool, u8)| {
                PathBuf::from(format!("{}/file-{i}", if other { "other" } else { "reports" }))
            };
            let mut truth = BTreeMap::new();
            for (key, bytes) in payloads {
                let path = name(key);
                let hash = blake3::hash(&bytes).to_hex().to_string();
                job.recipe.phases[usize::from(key.0)].published.insert(path.clone(), hash);
                truth.insert(path, bytes);
            }
            for index in 0..2 {
                job.ensure_publication_journal(index).unwrap();
                job.seal_publication(index).unwrap();
                job.recipe.phases[index].complete = true;
            }
            finish(&mut job, false);
            let replay = publication_state::decode_recipe_value(
                job.writer.snapshot().recovery.unwrap(), job.writer.recovery_ownership.as_deref(),
            ).unwrap();
            let names: Vec<_> = requested.into_iter().map(name).collect();
            let mut paths: Vec<_> = names.iter().map(PathBuf::as_path).collect();
            let first = subset(&job, &paths).unwrap();
            prop_assert_eq!(first.files.len(), paths.len());
            paths.reverse();
            let second = subset(&job, &paths).unwrap();
            prop_assert_eq!(serde_json::to_vec(&first).unwrap(), serde_json::to_vec(&second).unwrap());
            paths.push(Path::new("reports/extra"));
            let more = subset(&job, &paths).unwrap();
            prop_assert_eq!(more.files.len(), first.files.len() + 1);
            for row in first.files {
                let path = &row.relative_path;
                prop_assert!(names.contains(path));
                prop_assert!(more.files.contains(&row));
                let phase = &replay.phases[usize::from(path.starts_with("other"))];
                let expected = truth.get(path).map(|bytes| blake3::hash(bytes).to_hex().to_string());
                prop_assert_eq!(phase.published.get(path), expected.as_ref());
                prop_assert_eq!(row.outcome, match expected {
                    Some(blake3) => Membership::Published { blake3 },
                    None => Membership::Absent,
                });
            }
        }
    }

    #[tokio::test]
    async fn result_inspection_all_publication_subsets_against_independent_current_trees() {
        let names = ["reports/test", "reports/sub/log", "other/test"];
        let payloads = [b"primary".as_slice(), b"log", b"secondary"];
        let changed = b"later job";
        let mut current_members = [0; 3];
        let mut stale_exists = 0;
        let mut stale_matches = 0;
        let mut queries = 0;
        for mask in 0..8 {
            let mut job = owned_job();
            let mut sibling = job.recipe.phases[0].clone();
            sibling.name = "result:other".into();
            sibling.result_dir = Some("other".into());
            job.recipe.phases.push(sibling);
            job.persist().unwrap();
            let output = job.recipe.phases[0].local.clone();
            let lease = job.writer.path.clone();
            let wrapper = job.writer.wrapper_id();
            let published = |index: usize| mask & (1 << index) != 0;
            for (index, scope) in ["reports", "other"].iter().enumerate() {
                let stage = job.stage(index);
                fs::create_dir_all(stage.join(scope)).unwrap();
                for (i, name) in names.iter().enumerate() {
                    if published(i) && Path::new(name).starts_with(scope) {
                        let file = stage.join(name);
                        fs::create_dir_all(file.parent().unwrap()).unwrap();
                        fs::write(file, payloads[i]).unwrap();
                    }
                }
                job.publish(&format!("result:{scope}")).await.unwrap();
            }
            finish(&mut job, false);
            // Ordinary publication retires these stages after sealing.
            // Require that boundary before testing either reader.
            let stages = [job.stage(0), job.stage(1)];
            assert!(stages.iter().all(|stage| !stage.try_exists().unwrap()));
            let decoded = load_recipe(&job.writer).unwrap();
            assert_eq!(decoded.phases.len(), 2);
            for (index, scope) in ["reports", "other"].iter().enumerate() {
                let expected: BTreeMap<_, _> = names
                    .into_iter()
                    .enumerate()
                    .filter(|(i, name)| published(*i) && Path::new(name).starts_with(scope))
                    .map(|(i, name)| {
                        (
                            PathBuf::from(name),
                            blake3::hash(payloads[i]).to_hex().to_string(),
                        )
                    })
                    .collect();
                assert_eq!(decoded.phases[index].published, expected);
            }
            drop(job);

            for tree in 0..27 {
                // Each trit independently selects missing, identical or
                // different bytes. Preserve each prior fixture by name.
                let states = [tree % 3, tree / 3 % 3, tree / 9];
                for (i, name) in names.iter().enumerate() {
                    let file = output.join(name);
                    if file.try_exists().unwrap() {
                        let saved = output.join(format!("prior-{tree}-{i}"));
                        fs::rename(&file, saved).unwrap();
                    }
                    fs::create_dir_all(file.parent().unwrap()).unwrap();
                    match states[i] {
                        0 => {}
                        1 => fs::write(file, payloads[i]).unwrap(),
                        _ => fs::write(file, changed).unwrap(),
                    }
                }
                for (i, name) in names.iter().enumerate() {
                    let observed = query(&lease, name);
                    let here = fs::read(output.join(name)).ok();
                    let digest = blake3::hash(payloads[i]).to_hex().to_string();
                    assert_eq!(observed["wrapper_id"], wrapper);
                    assert_eq!(observed["payload_exit_code"], 17);
                    assert_eq!(observed["relative_path"], *name);
                    queries += 1;
                    if published(i) {
                        current_members[states[i]] += 1;
                        assert_eq!(observed["historical"], "published", "{observed}");
                        assert_eq!(observed["blake3"], digest);
                        assert_eq!(
                            observed["current"],
                            ["missing", "unchanged", "changed"][states[i]]
                        );
                        let current = here.map(|bytes| blake3::hash(&bytes).to_hex().to_string());
                        assert_eq!(observed["current_blake3"], json!(current));
                    } else {
                        // Negative controls for substitutes that inspect the
                        // destination or even compare the expected bytes.
                        stale_exists += usize::from(here.is_some());
                        stale_matches += usize::from(here.as_deref() == Some(payloads[i]));
                        assert_eq!(observed["historical"], "absent", "{observed}");
                        assert_eq!(observed["current"], "unchecked");
                        assert!(observed["blake3"].is_null());
                        assert!(observed["current_blake3"].is_null());
                    }
                }
            }
            assert!(stages.iter().all(|stage| !stage.try_exists().unwrap()));
        }
        assert_eq!(queries, 648);
        assert_eq!(current_members, [108, 108, 108]);
        assert_eq!((stale_exists, stale_matches), (216, 108));
    }

    #[tokio::test]
    async fn result_inspection_allows_same_attempt_recovery_after_intent_and_seal() {
        // Drop the publisher between boundaries. Reopen by the original ID,
        // taking the real gate before reading anything from the old attempt.
        async fn reopen(lease: &Path, wrapper: &str) -> RecoverySession {
            let owner =
                crate::hook::after_gate_release(|| async { recovery_owner::acquire_gate(lease) })
                    .await
                    .unwrap();
            let writer = DurableLeaseWriter {
                path: lease.to_owned(),
                lease: std::sync::Mutex::new(owner.read(wrapper).unwrap()).into(),
                recovery_ownership: Some(owner.into()),
            };
            RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer,
            }
        }

        let mut job = owned_job();
        // This fixture owns local staging and no remote source grants.
        job.recipe.source_roots.clear();
        job.persist().unwrap();
        let wrapper = job.writer.wrapper_id();
        let lease = job.writer.path.clone();
        let worker = job.recipe.worker.id.as_str().to_owned();
        let name = "reports/nested/test";
        let payload = b"payload returned 17";
        let staged = job.stage(0).join(name);
        let result = job.recipe.phases[0].local.join(name);
        fs::create_dir_all(staged.parent().unwrap()).unwrap();
        fs::write(&staged, payload).unwrap();
        let lookup = || {
            inspect_digests_at(
                &lease,
                &wrapper,
                &[name.into()],
                Some("41"),
                Some(&worker),
                None,
            )
        };
        let check_pending = |reason| {
            let before = snapshot(lease.parent().unwrap());
            let lookup = lookup();
            assert!(!lookup.matched());
            assert_eq!(lookup.reason, reason);
            assert_eq!(query(&lease, name)["reason"], reason);
            assert_eq!(snapshot(lease.parent().unwrap()), before);
        };
        let error = job
            .publish_with_observer("result:reports", |point, _| {
                ensure!(point != PublicationPoint::PendingDurable, "stop at intent");
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("stop at intent"));
        assert!(!result.try_exists().unwrap());
        check_pending("history_busy");
        drop(job);
        check_pending("unacknowledged");

        let mut resumed = reopen(&lease, &wrapper).await;
        assert!(resumed.recipe.phases[0].pending.is_some());
        resumed.publish("result:reports").await.unwrap();
        let phase = &resumed.recipe.phases[0];
        assert!(phase.complete && phase.publication_journal.as_ref().unwrap().is_sealed());
        record_delivery(&mut resumed, false);
        drop(resumed);
        assert_eq!(fs::read(&result).unwrap(), payload);
        let published = snapshot(result.parent().unwrap());
        check_pending("unacknowledged");

        let mut requests = Vec::new();
        let completed = json!({
            "status":"completed", "local_wrapper_id":wrapper,
            "record":{"id":41, "worker_id":worker, "exit_code":17}
        });
        for _ in 0..2 {
            let recovered = reopen(&lease, &wrapper).await;
            let exit = Box::pin(recover_owned_job_with_daemon(
                &recovered.writer,
                false,
                async |request: &str| {
                    requests.push(request.to_owned());
                    Ok(format!("HTTP/1.1 200 OK\r\n\r\n{completed}"))
                },
            ))
            .await
            .unwrap();
            assert_eq!(exit, 17);
            drop(recovered);
            assert_eq!(snapshot(result.parent().unwrap()), published);
            assert_eq!(
                requests,
                [format!("GET /builds/41?local_wrapper_id={wrapper}\n")]
            );
            let report = query(&lease, name);
            assert_eq!(report["reason"], "match", "{report}");
            assert_eq!(report["remote_build_id"], "41");
            assert_eq!(report["payload_exit_code"], 17);
            assert_eq!(report["blake3"], blake3::hash(payload).to_hex().to_string());
            let observed = check_formats(&lookup());
            assert_eq!(observed["reason"], "matched");
            assert_eq!(
                observed["result_digests"]["files"][0]["blake3"],
                report["blake3"]
            );
        }
    }

    #[tokio::test]
    async fn result_inspection_reads_real_publication_and_keeps_each_attempt_separate() {
        let mut job = owned_job();
        let lease = job.writer.path.clone();
        let reports = job.stage(0).join("reports");
        fs::create_dir_all(reports.join("sub")).unwrap();
        for path in ["test", "sub/test"] {
            fs::write(reports.join(path), b"same").unwrap();
        }
        job.publish("result:reports").await.unwrap();
        finish(&mut job, false);
        assert_eq!(query(&lease, "reports/test")["reason"], "history_busy");
        let output = job.recipe.phases[0].local.join("reports");
        drop(job);
        let expected = blake3::hash(b"same").to_hex().to_string();
        for path in ["reports/test", "reports/sub/test"] {
            let result = query(&lease, path);
            assert_eq!(result["reason"], "match", "{result}");
            assert_eq!(result["relative_path"], path);
            assert_eq!(result["remote_build_id"], "41");
            assert_eq!(result["payload_exit_code"], 17);
            assert_eq!(result["delivery"], "delivered");
            assert_eq!(result["blake3"], expected);
            assert_eq!(result["current_blake3"], expected);
        }
        symlink("test", output.join("old")).unwrap();
        let absent = query(&lease, "reports/old");
        assert_eq!(absent["historical"], "absent");
        assert_eq!(absent["current"], "unchecked");
        assert_eq!(query(&lease, "reports2/test")["reason"], "undeclared_path");
        fs::rename(output.join("test"), output.join("saved")).unwrap();
        assert_eq!(query(&lease, "reports/test")["current"], "missing");
        fs::write(output.join("test"), b"different").unwrap();
        assert_eq!(query(&lease, "reports/test")["current"], "changed");
        let mut empty = owned_job();
        let second = empty.writer.path.clone();
        fs::create_dir_all(empty.stage(0).join("reports")).unwrap();
        empty.publish("result:reports").await.unwrap();
        finish(&mut empty, false);
        drop(empty);
        assert_eq!(query(&second, "reports/test")["historical"], "absent");
        assert_eq!(query(&lease, "reports/test")["historical"], "published");
    }

    #[test]
    fn result_inspection_distinguishes_a_sealed_seed_from_a_later_failed_directory() {
        let mut job = owned_job();
        let mut other = job.recipe.phases[0].clone();
        other.name = "result:other".into();
        other.result_dir = Some("other".into());
        other.missing_result = Some(
            serde_json::from_value(json!({
                "directory":"other","remote_root":other.remote,"command_exit":17
            }))
            .unwrap(),
        );
        job.recipe.phases.push(other);
        let relative = "reports/test";
        job.recipe.phases[0]
            .published
            .insert(relative.into(), blake3::hash(b"seed").to_hex().to_string());
        job.ensure_publication_journal(0).unwrap();
        job.seal_publication(0).unwrap();
        job.recipe.phases[0].complete = true;
        record_delivery(&mut job, true);
        let paths = [PathBuf::from(relative), PathBuf::from("other/test")];
        let pending = envelope(&job, "collection_error");
        let doc = check_formats(&terminal_result(&pending, Some(17), &job.writer, &paths));
        assert_eq!(doc["payload_exit_code"], 17);
        assert_eq!(doc["remote_exit_code"], 102);
        assert_eq!(
            doc["result_digests"],
            json!({
                "status":"unavailable","version":1,"reason":"unacknowledged"
            })
        );
        let schema = jsonschema::validator_for(&crate::exec_response_schema()).unwrap();
        assert!(schema.is_valid(&doc), "{doc}");
        job.writer.acknowledge_terminal().unwrap();
        let subset = subset(&job, &[Path::new(relative), Path::new("other/test")]).unwrap();
        assert_eq!(subset.delivery, "collection_error");
        assert_eq!(
            (subset.payload_exit_code, subset.wrapper_exit_code),
            (17, 102)
        );
        assert_eq!(
            subset.files[0].outcome,
            Membership::Unavailable {
                reason: Unavailable::DeliveryFailed,
            }
        );
        assert!(matches!(
            subset.files[1].outcome,
            Membership::Published { .. }
        ));
        let env = envelope(&job, "collection_error");
        let doc = check_formats(&terminal_result(&env, Some(17), &job.writer, &paths));
        assert!(schema.is_valid(&doc), "{doc}");
        assert_eq!(doc["payload_exit_code"], 17);
        assert_eq!(doc["remote_exit_code"], 102);
        assert_eq!(doc["error_code"], "RCH-E400");
        assert_eq!(doc["result_digests"]["delivery"], "collection_error");
        assert_eq!(
            doc["result_digests"]["files"],
            serde_json::to_value(&subset.files).unwrap()
        );
        let lease = job.writer.path.clone();
        drop(job);
        let result = query(&lease, relative);
        assert_eq!(result["historical"], "published", "{result}");
        assert_eq!(result["delivery"], "collection_error");
        assert_eq!(result["payload_exit_code"], 17);
        assert_eq!(result["wrapper_exit_code"], 102);
        assert_eq!(result["current"], "missing");
        assert_eq!(query(&lease, "other/test")["reason"], "delivery_failed");
    }

    #[test]
    fn result_inspection_pending_rename_and_inline_progress_cannot_prove_membership() {
        for compact in [true, false] {
            let mut job = owned_job();
            let lease = job.writer.path.clone();
            let path = "reports/test";
            let hash = blake3::hash(b"same").to_hex().to_string();
            if compact {
                job.ensure_publication_journal(0).unwrap();
                job.append_publication_intent(0, Some((path.into(), hash)))
                    .unwrap();
            } else {
                job.recipe.phases[0].published.insert(path.into(), hash);
                job.recipe.phases[0].complete = true;
            }
            finish(&mut job, compact);
            drop(job);
            for name in [path, "reports/other"] {
                let result = query(&lease, name);
                let expected = if compact { "pending" } else { "unavailable" };
                assert_eq!(result["historical"], expected, "{result}");
                assert_eq!(result["current"], "unchecked");
                assert_eq!(result["blake3"], Value::Null);
            }
        }
    }

    #[test]
    fn result_inspection_refuses_oversized_lease_or_phase_set_before_replay() {
        let job = owned_job();
        let path = job.writer.path.clone();
        let mut lease = job.writer.snapshot();
        let wrapper = lease.identity.local_wrapper_id.clone();
        drop(job);
        let recipe = lease.recovery.as_mut().unwrap();
        let phase = recipe["phases"][0].clone();
        recipe["phases"] = json!(vec![phase; 65]);
        lease.exit_code = Some(17);
        lease.acknowledge_terminal(9);
        let owner = recovery_owner::acquire_gate(&path).unwrap();
        owner.publish(&serde_json::to_vec(&lease).unwrap()).unwrap();
        drop(owner);
        let check = || inspect_at(&path, &wrapper, Path::new("reports/test"));
        assert_eq!(check().reason, "history_limit");
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(2 * 1024 * 1024 + 1)
            .unwrap();
        assert_eq!(check().reason, "history_limit");
    }

    #[test]
    fn result_inspection_enforces_the_shared_journal_budget_and_detects_corruption() {
        let mut job = owned_job();
        let lease = job.writer.path.clone();
        job.ensure_publication_journal(0).unwrap();
        job.seal_publication(0).unwrap();
        job.recipe.phases[0].complete = true;
        finish(&mut job, false);
        let owner = job.writer.recovery_ownership.as_ref().unwrap();
        let directory = owner.publication_directory().unwrap();
        let mut journal = job.recipe.phases[0].publication_journal.clone().unwrap();
        let payload = journal.released_payload(directory).unwrap();
        let binding = journal.binding().to_owned();
        let mut remaining = payload.bytes;
        journal
            .replay_for_inspection(directory, &binding, &mut remaining)
            .unwrap();
        assert_eq!(remaining, 0);
        let result = journal.replay_for_inspection(directory, &binding, &mut remaining);
        assert!(
            result
                .unwrap_err()
                .is::<publication_journal::InspectionLimit>()
        );
        drop(job);
        let sidecar = lease.parent().unwrap().join(payload.name);
        use std::os::unix::fs::FileExt;
        let file = OpenOptions::new().write(true).open(sidecar).unwrap();
        file.write_all_at(b"!", 4).unwrap();
        assert_eq!(query(&lease, "reports/test")["historical"], "invalid");
    }

    #[test]
    fn result_inspection_rechecks_the_admitted_lease_after_replay() {
        for replace in [false, true] {
            let mut job = owned_job();
            job.ensure_publication_journal(0).unwrap();
            job.seal_publication(0).unwrap();
            job.recipe.phases[0].complete = true;
            finish(&mut job, false);
            let path = job.writer.path.clone();
            let wrapper = job.writer.wrapper_id();
            drop(job);

            let owner = recovery_owner::acquire_inspection(&path).unwrap();
            let read =
                || InspectionSnapshot::read(&owner, &wrapper, Unavailable::UnboundHistory).unwrap();
            let paths = || selected_paths(&[Path::new("reports/test")]).unwrap();
            assert!(lookup(read(), paths()).is_ok());
            let admitted = read();
            if replace {
                // A new lease with exactly the same bytes must still fail.
                let saved = path.with_extension("original");
                fs::rename(&path, &saved).unwrap();
                fs::copy(saved, &path).unwrap();
                assert_eq!(fs::read(&path).unwrap(), admitted.bytes);
                assert_ne!(path.metadata().unwrap().ino(), admitted.original.st_ino);
            } else {
                // Even a semantically equivalent edit on the held inode
                // changes the observed document.
                OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(b" ")
                    .unwrap();
                assert_eq!(path.metadata().unwrap().ino(), admitted.original.st_ino);
                assert_eq!(owner.read(&wrapper).unwrap(), admitted.lease);
            }
            let before = snapshot(path.parent().unwrap());
            let error = lookup(admitted, paths()).err().expect("lease changed");
            assert_eq!(error.to_string(), "lease changed");
            assert_eq!(snapshot(path.parent().unwrap()), before);
        }
    }

    #[test]
    fn result_inspection_never_promotes_uncertain_evidence_or_repairs_history() {
        let mut job = owned_job();
        let lease = job.writer.path.clone();
        let dir = lease.parent().unwrap();
        job.ensure_publication_journal(0).unwrap();
        job.seal_publication(0).unwrap();
        job.recipe.phases[0].complete = true;
        finish(&mut job, false);
        let original = job.writer.snapshot();
        drop(job);
        let relative = "reports/test";
        let sidecar = dir.join(
            original.recovery.as_ref().unwrap()["phases"][0]["publication_journal"]["name"]
                .as_str()
                .unwrap(),
        );
        let save = |value: &DurableJobLease| {
            let owner = recovery_owner::acquire_gate(&lease).unwrap();
            owner.publish(&serde_json::to_vec(value).unwrap()).unwrap();
        };
        for case in [
            "binding",
            "inline",
            "version",
            "build",
            "unacknowledged",
            "legacy",
            "unsealed",
        ] {
            let mut changed = original.clone();
            let recipe = changed.recovery.as_mut().unwrap();
            match case {
                "binding" => recipe["phases"][0]["remote"] = json!("/other"),
                "inline" => recipe["phases"][0]["published"] = json!({}),
                "version" => recipe["version"] = json!(999),
                "build" => changed.identity.remote_build_id = Some(42),
                "unacknowledged" => changed.terminal_acknowledged = false,
                "legacy" => changed.schema_version = 1,
                "unsealed" => recipe["phases"][0]["publication_journal"]["terminal"] = Value::Null,
                _ => unreachable!(),
            }
            save(&changed);
            let result = query(&lease, relative);
            assert!(
                matches!(
                    result["historical"].as_str(),
                    Some("pending" | "invalid" | "unavailable")
                ),
                "{case}: {result}"
            );
            assert_eq!(result["current"], "unchecked");
        }
        save(&original);
        assert_eq!(query(&lease, relative)["historical"], "absent");
        let alternate = dir.join("held-sidecar");
        fs::rename(&sidecar, &alternate).unwrap();
        assert_eq!(query(&lease, relative)["reason"], "history_missing");
        fs::rename(alternate, &sidecar).unwrap();
        OpenOptions::new()
            .append(true)
            .open(sidecar)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(query(&lease, relative)["historical"], "invalid");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(query(&lease, relative)["historical"], "invalid");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(&lease, dir.join("held-lease")).unwrap();
        assert_eq!(query(&lease, relative)["reason"], "history_missing");
        fs::rename(lease.with_extension("recovery.lock"), dir.join("held-gate")).unwrap();
        assert_eq!(query(&lease, relative)["reason"], "history_missing");
    }

    #[test]
    fn result_inspection_rejects_redirects_special_files_limits_and_concurrent_changes() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path();
        let output = root.join("output");
        fs::create_dir_all(output.join("reports")).unwrap();
        symlink(&output, root.join("alias")).unwrap();
        let target = Target {
            root: root.join("alias"),
            mapped: None,
        };
        let relative = Path::new("reports/test");
        let path = output.join(relative);
        fs::write(&path, b"abc").unwrap();
        assert!(current_hash(&target, relative, || {}).unwrap().is_some());
        assert!(
            current_hash(&target, relative, || {
                fs::rename(&path, output.join("old")).unwrap();
                fs::write(&path, b"abc").unwrap();
            })
            .is_err()
        );
        assert!(
            current_hash(&target, relative, || {
                OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(b"d")
                    .unwrap();
            })
            .is_err()
        );
        symlink("reports", output.join("link")).unwrap();
        symlink("test", output.join("reports/link")).unwrap();
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mkfifoat(CWD, output.join("reports/fifo"), Mode::RUSR | Mode::WUSR).unwrap();
        // rustix has no mkfifoat on Apple targets and this crate forbids
        // unsafe code, so make the FIFO with the system tool there.
        #[cfg(target_vendor = "apple")]
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .args(["-m", "600"])
                .arg(output.join("reports/fifo"))
                .status()
                .unwrap()
                .success()
        );
        for unsafe_path in ["link/test", "reports/link", "reports/fifo"] {
            assert!(current_hash(&target, Path::new(unsafe_path), || {}).is_err());
        }
        File::create_new(output.join("reports/big"))
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let error = current_hash(&target, Path::new("reports/big"), || {}).unwrap_err();
        assert!(error.is::<FileLimit>());
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();
        let mapped = JobResultDestination::resolve(&output).unwrap();
        let bound = Target {
            root: mapped.root().to_owned(),
            mapped: Some(mapped),
        };
        fs::rename(&output, root.join("retained")).unwrap();
        fs::create_dir_all(output.join("reports")).unwrap();
        fs::write(&path, b"abc").unwrap();
        assert!(current_hash(&bound, relative, || panic!("read replaced root")).is_err());
    }
}
