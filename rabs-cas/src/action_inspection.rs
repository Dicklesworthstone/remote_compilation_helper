//! Versioned operation receipts and bounded, read-only action inspection.
//!
//! This path deliberately does not construct `SqlMetadataStore`: opening that
//! store applies migrations. An inspector must neither create a missing CAS nor
//! upgrade one owned by a running coordinator. All sections come from one SQLite
//! read transaction, including when the coordinator is writing in WAL mode.
//!
//! These are recorded facts, not a serving authorization. In particular, a
//! publication survives quarantine, and a stored `servable` disposition does not
//! evaluate the coordinator's current clock, authority, or class-wide gates.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Row, Transaction, TransactionBehavior};

use crate::metadata_store::{
    RabsMetadataStore, RusqliteEngine, SqlEngine, SqlMetadataStore, SqlValue, StoreError,
};
use crate::startup_reconciliation::MountLock;

const ACTION_DOMAIN: &str = "rabs.action-key.sha256.v1";
const MAX_TEXT_BYTES: usize = 4096;
const LEGACY_SCHEMA_VERSION: u32 = 25;
const HEADER_SCHEMA_VERSION: u32 = 26;
// Permit only schemas whose inspection columns have been checked.
const QUARANTINE_SCHEMA_VERSION: u32 = 27;

/// Maximum number of rows returned in each per-action list.
pub const INSPECTION_ROW_LIMIT: usize = 64;

/// Maximum number of distinct actions sampled by [`inspect_fragmentation_window`].
pub const FRAGMENTATION_WINDOW_MAX_LIMIT: usize = 4_096;

/// Versioned operation facts share the existing append-only receipt table.
pub const OPERATION_RECEIPT_KIND: &str = "rabs-operation-event-v1";
pub const OPERATION_RECEIPT_SCHEMA_VERSION: u32 = 1;
pub const OPERATION_EVENT_MAX_LIMIT: usize = 256;
/// Bound the work even on a busy store with no operation history.
const OPERATION_RECEIPT_SCAN_LIMIT: usize = 4_096;
const MAX_OPERATION_ID_BYTES: usize = 256;
const MAX_OPERATION_CODE_BYTES: usize = 128;

/// A bounded list; truncation means that additional recorded rows exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionRows<T> {
    pub items: Vec<T>,
    pub truncated: bool,
}

/// One consistent snapshot of the locally recorded facts for an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionInspection {
    pub action_key: String,
    pub schema_version: u32,
    /// At least one of the inspected tables has a record for this action.
    pub observed: bool,
    pub entry: Option<ActionEntryInspection>,
    /// Canonical key header recorded at admission, including before execution.
    /// Absent on schema 25 and on historical actions without this provenance.
    pub breakdown_header: Option<BreakdownHeaderInspection>,
    pub publication: Option<PublicationInspection>,
    pub serving: Option<ServingInspection>,
    /// Latest versioned evaluation written by the live coordinator.
    pub trust_evaluation: Option<TrustEvaluationInspection>,
    /// Older mutable trust metadata, retained separately when present.
    pub legacy_trust: Option<TrustInspection>,
    pub runtime_class: Option<String>,
    pub action_quarantine: Option<String>,
    /// Incidents currently have no verified resolution API. Their presence is
    /// independently blocking, even if a later serving record says `servable`.
    pub has_unresolved_divergence: bool,
    pub blocking_quarantines: InspectionRows<QuarantineInspection>,
    /// Empty means no components were recorded, not that two keys are equal.
    pub breakdown: InspectionRows<BreakdownInspection>,
}

/// The point at which an operation fact was observed. A decision can offer a
/// hit without proving that the subscriber received its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationPhase {
    Admitted,
    Decided,
    Terminal,
}

impl OperationPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Decided => "decided",
            Self::Terminal => "terminal",
        }
    }
}

/// Bounded facts from one live request, never reconstructed from command text
/// or a subsequently published action. Unknown links stay absent. IDs and
/// reason codes contain opaque tokens only; argv, environments and paths have
/// no place in the persisted event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationEventRecord {
    pub schema_version: u32,
    pub operation_id: String,
    pub phase: OperationPhase,
    pub request_id: Option<String>,
    /// The actual parent build operation, when the producer knows it. This is
    /// not the daemon's release identity or a guessed nearby Cargo command.
    pub build_id: Option<String>,
    pub action_key: Option<String>,
    pub manifest_key: Option<String>,
    pub worker_id: Option<String>,
    pub outcome: Option<String>,
    pub reason_code: Option<String>,
    pub scheduler_wait_us: Option<u64>,
    pub compiler_skip_authorized: Option<bool>,
    pub materialization_succeeded: Option<bool>,
}

impl OperationEventRecord {
    #[must_use]
    pub fn new(operation_id: impl Into<String>, phase: OperationPhase) -> Self {
        Self {
            schema_version: OPERATION_RECEIPT_SCHEMA_VERSION,
            operation_id: operation_id.into(),
            phase,
            request_id: None,
            build_id: None,
            action_key: None,
            manifest_key: None,
            worker_id: None,
            outcome: None,
            reason_code: None,
            scheduler_wait_us: None,
            compiler_skip_authorized: None,
            materialization_succeeded: None,
        }
    }
}

/// Attempt one optional history append without waiting for a contending SQLite
/// writer. The caller exclusively owns the store for this call. Its previous
/// busy timeout is restored on both successful and rejected appends, leaving
/// the core metadata path's contention policy unchanged. There are no retries.
pub fn try_record_operation_event(
    store: &mut SqlMetadataStore<RusqliteEngine>,
    seq: u64,
    record: &OperationEventRecord,
) -> Result<(), StoreError> {
    let rows = store.engine_mut().query("PRAGMA busy_timeout", &[])?;
    let timeout = match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(value)])
            if rows.len() == 1 && (0..=i64::from(i32::MAX)).contains(value) =>
        {
            *value
        }
        _ => {
            return Err(StoreError::Corruption(
                "invalid SQLite busy timeout before operation history append".into(),
            ));
        }
    };
    store.engine_mut().query("PRAGMA busy_timeout=0", &[])?;
    let recorded = record_operation_event(store, seq, record);
    let restored = store
        .engine_mut()
        .query(&format!("PRAGMA busy_timeout={timeout}"), &[]);
    match (recorded, restored) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(error), Ok(_)) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(restore)) => Err(StoreError::Backend(format!(
            "operation history append failed ({error}); restoring SQLite busy timeout failed ({restore})"
        ))),
    }
}

/// An event and its durable receipt sequence, in chronological sequence order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationEventInspection {
    pub seq: u64,
    pub record: OperationEventRecord,
}

/// One observation per distinct operation in the tail of the append-only
/// receipt table. Sequence numbers are local to the observation source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationWindow {
    pub schema_version: u32,
    pub receipts_scanned: usize,
    pub older_receipts: bool,
    pub distinct_operations: usize,
    pub latest: Vec<OperationEventInspection>,
}

/// A bounded set of current metadata linked by the returned event window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLinks<T> {
    pub total: u64,
    pub items: Vec<T>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationObjectLocation {
    pub store_path: String,
    pub encoding: String,
    pub durable: bool,
    pub quarantined: bool,
}

/// Current metadata for an explicitly recorded result manifest. Locations and
/// child links do not prove that bytes still exist or were delivered earlier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationObjectInspection {
    pub object_key: String,
    pub logical_size: Option<u64>,
    pub quarantined: bool,
    pub locations: OperationLinks<OperationObjectLocation>,
    pub children: OperationLinks<String>,
}

/// An operation's event history and separately labelled current linked facts,
/// read together in one snapshot of the explicitly selected local CAS store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationInspection {
    pub operation_id: String,
    pub schema_version: u32,
    pub observed: bool,
    pub total_events: u64,
    pub events: Vec<OperationEventInspection>,
    pub truncated: bool,
    /// Only action references in `events`, never the newest unrelated action.
    pub current_actions: OperationLinks<ActionInspection>,
    /// Only manifest references in `events`, with their direct recorded child
    /// edges. Neither these edges nor locations authorize object repair.
    pub current_objects: OperationLinks<OperationObjectInspection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEntryInspection {
    pub key_epoch: u32,
    pub projection_epoch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownHeaderInspection {
    pub key_epoch: u32,
    pub projection_epoch: u32,
    pub action_class_tag: u32,
}

/// A committed publication, irrespective of whether it is currently usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationInspection {
    pub descriptor: String,
    pub manifest: String,
    pub winner_generation: String,
    pub winner_attempt: String,
    pub winner_worker: Option<String>,
    pub result_kind: String,
    pub pin_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServingInspection {
    pub disposition: String,
    pub version: u32,
    pub state_revision: u64,
    pub authority_key: String,
    pub evaluated_at_micros: i64,
    pub max_age_micros: Option<u64>,
    pub clock_uncertainty_micros: u64,
    pub clock_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInspection {
    pub state: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEvaluationInspection {
    pub version: u32,
    pub state: String,
    pub reason: String,
    pub evaluated_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineInspection {
    pub scope: String,
    pub subject: String,
    /// `None` preserves a dangling blocking reference instead of hiding it.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownInspection {
    pub component: String,
    pub algorithm: String,
    pub domain: String,
    pub digest_hex: String,
}

/// Recorded header and component breakdown rows for one action in a
/// fragmentation-window snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentationActionRecord {
    pub action_key: String,
    pub breakdown_header: Option<BreakdownHeaderInspection>,
    pub breakdown: InspectionRows<BreakdownInspection>,
}

/// Bounded read-only snapshot of recorded key breakdowns across the CAS store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentationWindowInspection {
    pub schema_version: u32,
    pub total_action_entries: u64,
    pub total_actions_with_breakdowns: u64,
    pub sampled_actions: Vec<FragmentationActionRecord>,
    pub truncated: bool,
}

/// One grouped label/count pair from a read-only telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelCount {
    pub label: String,
    pub count: u64,
}

/// One consistent read-only snapshot of durable CAS metadata telemetry.
///
/// All values are recorded facts from `meta.sqlite` — never live coordinator
/// authorization or synthetic hit-rate projections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasTelemetryInspection {
    pub schema_version: u32,
    pub action_entries: u64,
    /// Present from schema 26 onward. Schema 25 lacks `action_key_headers`.
    pub action_key_headers: Option<u64>,
    pub actions_with_breakdowns: u64,
    pub publications_total: u64,
    pub publications_by_result_kind: Vec<LabelCount>,
    pub serving_states_by_disposition: Vec<LabelCount>,
    pub quarantines_by_scope: Vec<LabelCount>,
    pub unresolved_divergence_incidents: u64,
    pub objects_total: u64,
    pub objects_logical_bytes: u64,
    pub object_locations_healthy: u64,
    pub object_locations_quarantined: u64,
    pub object_locations_durable: u64,
    pub active_pins: u64,
    pub released_pins: u64,
    pub gc_receipts_total: u64,
    pub gc_total_reclaimed: u64,
    pub runtime_classes: Vec<LabelCount>,
    pub decision_receipts_by_kind: Vec<LabelCount>,
    pub release_verdicts_total: u64,
    pub worker_capabilities_workers: u64,
}

#[derive(Debug)]
pub enum InspectionError {
    InvalidActionKey,
    InvalidOperationId,
    InvalidOperationLimit,
    UnsupportedOperationReceiptVersion(u32),
    UnsupportedSchema { expected: u32, found: Option<i64> },
    InvalidMetadata(String),
    Database(rusqlite::Error),
}

impl fmt::Display for InspectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidActionKey => write!(
                f,
                "expected 64 hexadecimal action-key digits or {ACTION_DOMAIN}: followed by those digits"
            ),
            Self::InvalidOperationId => write!(
                f,
                "expected an opaque operation ID of 1..={MAX_OPERATION_ID_BYTES} ASCII letters, digits, '.', '_', ':', or '-'"
            ),
            Self::InvalidOperationLimit => write!(
                f,
                "operation event limit must be between 1 and {OPERATION_EVENT_MAX_LIMIT}"
            ),
            Self::UnsupportedOperationReceiptVersion(version) => write!(
                f,
                "operation receipt version {version} is unsupported; expected {OPERATION_RECEIPT_SCHEMA_VERSION}"
            ),
            Self::UnsupportedSchema { expected, found } => match found {
                Some(found) => write!(
                    f,
                    "CAS metadata schema {found} is unsupported; expected {LEGACY_SCHEMA_VERSION} through {expected}; inspection does not run migrations"
                ),
                None => write!(
                    f,
                    "CAS metadata has no schema version; expected {LEGACY_SCHEMA_VERSION} through {expected}; inspection does not initialize a store"
                ),
            },
            Self::InvalidMetadata(detail) => write!(f, "invalid CAS metadata: {detail}"),
            Self::Database(error) => write!(f, "cannot inspect CAS metadata: {error}"),
        }
    }
}

impl std::error::Error for InspectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for InspectionError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

fn operation_token(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value != "-"
        && value.len() <= limit
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn operation_digest(value: &str, domain: &str) -> bool {
    value
        .strip_prefix(domain)
        .and_then(|value| value.strip_prefix(':'))
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn validate_operation_event(record: &OperationEventRecord) -> Result<(), InspectionError> {
    if record.schema_version != OPERATION_RECEIPT_SCHEMA_VERSION {
        return Err(InspectionError::UnsupportedOperationReceiptVersion(
            record.schema_version,
        ));
    }
    if !operation_token(&record.operation_id, MAX_OPERATION_ID_BYTES) {
        return Err(InspectionError::InvalidOperationId);
    }
    for (field, value, limit) in [
        ("request_id", &record.request_id, MAX_OPERATION_ID_BYTES),
        ("build_id", &record.build_id, MAX_OPERATION_ID_BYTES),
        ("worker_id", &record.worker_id, MAX_OPERATION_ID_BYTES),
        ("outcome", &record.outcome, MAX_OPERATION_CODE_BYTES),
        ("reason_code", &record.reason_code, MAX_OPERATION_CODE_BYTES),
    ] {
        if value
            .as_deref()
            .is_some_and(|value| !operation_token(value, limit))
        {
            return Err(invalid(format!(
                "operation {field} is not a bounded opaque token"
            )));
        }
    }
    if record
        .action_key
        .as_deref()
        .is_some_and(|key| !operation_digest(key, ACTION_DOMAIN))
    {
        return Err(invalid(
            "operation action key is not a canonical action digest",
        ));
    }
    if record
        .manifest_key
        .as_deref()
        .is_some_and(|key| !operation_digest(key, crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN))
    {
        return Err(invalid(
            "operation manifest key is not a canonical object digest",
        ));
    }
    Ok(())
}

// The storage crate deliberately has no general serialization dependency.
// This fixed-field V1 framing accepts only the typed, delimiter-free values
// above. Unknown/missing/duplicate fields and noncanonical encodings refuse.
fn encode_operation_event(record: &OperationEventRecord) -> Result<String, InspectionError> {
    validate_operation_event(record)?;
    let version = record.schema_version.to_string();
    let wait = record
        .scheduler_wait_us
        .map_or_else(|| "-".to_owned(), |value| value.to_string());
    let boolean = |value: Option<bool>| match value {
        None => "-",
        Some(true) => "true",
        Some(false) => "false",
    };
    let mut encoded = String::new();
    for (name, value) in [
        ("schema_version", version.as_str()),
        ("operation_id", record.operation_id.as_str()),
        ("phase", record.phase.as_str()),
        ("request_id", record.request_id.as_deref().unwrap_or("-")),
        ("build_id", record.build_id.as_deref().unwrap_or("-")),
        ("action_key", record.action_key.as_deref().unwrap_or("-")),
        (
            "manifest_key",
            record.manifest_key.as_deref().unwrap_or("-"),
        ),
        ("worker_id", record.worker_id.as_deref().unwrap_or("-")),
        ("outcome", record.outcome.as_deref().unwrap_or("-")),
        ("reason_code", record.reason_code.as_deref().unwrap_or("-")),
        ("scheduler_wait_us", wait.as_str()),
        (
            "compiler_skip_authorized",
            boolean(record.compiler_skip_authorized),
        ),
        (
            "materialization_succeeded",
            boolean(record.materialization_succeeded),
        ),
    ] {
        encoded.push_str(name);
        encoded.push('=');
        encoded.push_str(value);
        encoded.push('\n');
    }
    if encoded.len() > MAX_TEXT_BYTES {
        return Err(invalid("operation receipt exceeds its byte bound"));
    }
    Ok(encoded)
}

fn decode_operation_event(encoded: &str) -> Result<OperationEventRecord, InspectionError> {
    const FIELDS: [&str; 13] = [
        "schema_version",
        "operation_id",
        "phase",
        "request_id",
        "build_id",
        "action_key",
        "manifest_key",
        "worker_id",
        "outcome",
        "reason_code",
        "scheduler_wait_us",
        "compiler_skip_authorized",
        "materialization_succeeded",
    ];
    if encoded.len() > MAX_TEXT_BYTES {
        return Err(invalid("operation receipt exceeds its byte bound"));
    }
    let mut lines = encoded.lines();
    let mut values = [""; FIELDS.len()];
    for (index, expected) in FIELDS.iter().enumerate() {
        let (field, value) = lines
            .next()
            .and_then(|line| line.split_once('='))
            .ok_or_else(|| invalid("operation receipt has a missing field"))?;
        if field != *expected {
            return Err(invalid(
                "operation receipt has an unknown or out-of-order field",
            ));
        }
        values[index] = value;
    }
    if lines.next().is_some() {
        return Err(invalid("operation receipt has extra fields"));
    }
    let optional_text = |value: &str| (value != "-").then(|| value.to_owned());
    let boolean = |value: &str| match value {
        "-" => Ok(None),
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => Err(invalid("operation receipt has an invalid boolean")),
    };
    let record = OperationEventRecord {
        schema_version: values[0]
            .parse()
            .map_err(|_| invalid("operation receipt has an invalid schema version"))?,
        operation_id: values[1].to_owned(),
        phase: match values[2] {
            "admitted" => OperationPhase::Admitted,
            "decided" => OperationPhase::Decided,
            "terminal" => OperationPhase::Terminal,
            _ => return Err(invalid("operation receipt has an unknown phase")),
        },
        request_id: optional_text(values[3]),
        build_id: optional_text(values[4]),
        action_key: optional_text(values[5]),
        manifest_key: optional_text(values[6]),
        worker_id: optional_text(values[7]),
        outcome: optional_text(values[8]),
        reason_code: optional_text(values[9]),
        scheduler_wait_us: if values[10] == "-" {
            None
        } else {
            Some(
                values[10]
                    .parse()
                    .map_err(|_| invalid("operation wait is not a u64"))?,
            )
        },
        compiler_skip_authorized: boolean(values[11])?,
        materialization_succeeded: boolean(values[12])?,
    };
    if encode_operation_event(&record)? != encoded {
        return Err(invalid("operation receipt encoding is not canonical"));
    }
    Ok(record)
}

/// Persist facts observed by the execution owner. Existing identical rows are
/// idempotent; the metadata store rejects conflicting rewrites. This adds no
/// schema, creates no execution authority, and never fills unknown facts.
pub fn record_operation_event(
    store: &mut dyn RabsMetadataStore,
    seq: u64,
    record: &OperationEventRecord,
) -> Result<(), StoreError> {
    let payload = encode_operation_event(record)
        .map_err(|error| StoreError::Corruption(error.to_string()))?;
    store.record_decision_receipt(
        OPERATION_RECEIPT_KIND,
        &record.operation_id,
        seq,
        record.phase.as_str(),
        &payload,
    )
}

fn operation_event(
    row: &Row<'_>,
    operation_id: &str,
) -> Result<OperationEventInspection, InspectionError> {
    let seq = unsigned(row, 0, "operation event sequence")?;
    let phase = text(row, 1, "operation event phase")?;
    let record = decode_operation_event(&text(row, 2, "operation event payload")?)?;
    if record.operation_id != operation_id || record.phase.as_str() != phase {
        return Err(invalid(
            "operation payload disagrees with its receipt identity",
        ));
    }
    Ok(OperationEventInspection { seq, record })
}

/// Discover exact IDs even when the caller no longer has the daemon reply.
/// Walk the table backwards in append order. Filtering by kind before LIMIT
/// could walk the entire database on a legacy store. The extra row indicates
/// older receipts of any kind, without claiming they include more operations.
pub fn recent_operations(
    database: &Path,
    limit: usize,
) -> Result<OperationWindow, InspectionError> {
    if !(1..=OPERATION_EVENT_MAX_LIMIT).contains(&limit) {
        return Err(InspectionError::InvalidOperationLimit);
    }
    with_snapshot(database, |transaction, schema_version| {
        let mut statement = transaction.prepare(
            "SELECT seq, CASE WHEN kind = ?1 THEN decision END, \
             CASE WHEN kind = ?1 THEN reason END, CASE WHEN kind = ?1 THEN subject END, kind \
             FROM decision_receipts ORDER BY rowid DESC LIMIT ?2",
        )?;
        // rusqlite binds usize only with its fallible_uint feature.
        let query_limit = i64::try_from(OPERATION_RECEIPT_SCAN_LIMIT + 1)
            .map_err(|_| invalid("operation receipt scan limit overflow"))?;
        let mut rows = statement.query(rusqlite::params![OPERATION_RECEIPT_KIND, query_limit])?;
        let mut seen = BTreeSet::new();
        let mut latest = Vec::with_capacity(limit);
        let mut receipts_scanned = 0;
        let mut older_receipts = false;
        while let Some(row) = rows.next()? {
            if receipts_scanned == OPERATION_RECEIPT_SCAN_LIMIT {
                older_receipts = true;
                break;
            }
            receipts_scanned += 1;
            let kind = text(row, 4, "receipt kind")?;
            if kind != OPERATION_RECEIPT_KIND {
                if kind.starts_with("rabs-operation-event-v") {
                    return Err(invalid("operation has an unsupported receipt kind"));
                }
                continue;
            }
            let id = text(row, 3, "operation ID")?;
            // Validate even duplicates and rows omitted from the display.
            let event = operation_event(row, &id)?;
            if seen.insert(id) && latest.len() < limit {
                latest.push(event);
            }
        }
        Ok(OperationWindow {
            schema_version,
            receipts_scanned,
            older_receipts,
            distinct_operations: seen.len(),
            latest,
        })
    })
}

/// Inspect one exact daemon-assigned operation ID in an existing local store.
/// The first `limit` events are returned in sequence order. Current linked
/// metadata refers only to that event window and is not event-time evidence.
pub fn inspect_operation(
    database: &Path,
    operation_id: &str,
    limit: usize,
) -> Result<OperationInspection, InspectionError> {
    if !operation_token(operation_id, MAX_OPERATION_ID_BYTES) {
        return Err(InspectionError::InvalidOperationId);
    }
    if !(1..=OPERATION_EVENT_MAX_LIMIT).contains(&limit) {
        return Err(InspectionError::InvalidOperationLimit);
    }
    with_snapshot(database, |transaction, schema_version| {
        inspect_operation_snapshot(transaction, operation_id, limit, schema_version)
    })
}

fn inspect_operation_snapshot(
    transaction: &Transaction<'_>,
    operation_id: &str,
    limit: usize,
    schema_version: u32,
) -> Result<OperationInspection, InspectionError> {
    // A future receipt must not turn an existing operation into "unknown", or
    // disappear merely because it falls outside the displayed event window.
    // Split the primary-key ranges around the known kind. A subject+LIKE
    // filter would scan unrelated receipt history on every exact-ID lookup.
    let unknown_kind: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM decision_receipts \
         WHERE kind >= 'rabs-operation-event-v' AND kind < ?2 AND subject = ?1 \
         UNION ALL SELECT 1 FROM decision_receipts \
         WHERE kind > ?2 AND kind < 'rabs-operation-event-w' AND subject = ?1)",
        [operation_id, OPERATION_RECEIPT_KIND],
        |row| row.get(0),
    )?;
    if unknown_kind {
        return Err(invalid("operation has an unsupported receipt kind"));
    }
    {
        let header = format!("schema_version={OPERATION_RECEIPT_SCHEMA_VERSION}\n");
        let mut statement = transaction.prepare(
            "SELECT reason FROM decision_receipts WHERE kind = ?1 AND subject = ?2 \
             AND substr(reason, 1, length(?3)) != ?3 LIMIT 1",
        )?;
        let mut rows = statement.query([OPERATION_RECEIPT_KIND, operation_id, &header])?;
        if let Some(row) = rows.next()? {
            decode_operation_event(&text(row, 0, "operation event payload")?)?;
            return Err(invalid("operation receipt has an invalid version header"));
        }
    }
    let total_events = {
        let mut statement = transaction
            .prepare("SELECT COUNT(*) FROM decision_receipts WHERE kind = ?1 AND subject = ?2")?;
        let mut rows = statement.query([OPERATION_RECEIPT_KIND, operation_id])?;
        unsigned(
            rows.next()?
                .ok_or_else(|| invalid("operation event count is absent"))?,
            0,
            "operation event count",
        )?
    };
    let mut statement = transaction.prepare(
        "SELECT seq, decision, reason FROM decision_receipts \
         WHERE kind = ?1 AND subject = ?2 ORDER BY seq LIMIT ?3",
    )?;
    let mut rows = statement.query(rusqlite::params![
        OPERATION_RECEIPT_KIND,
        operation_id,
        i64::try_from(limit).map_err(|_| InspectionError::InvalidOperationLimit)?,
    ])?;
    let mut events = Vec::new();
    let mut action_keys = BTreeSet::new();
    let mut object_keys = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let event = operation_event(row, operation_id)?;
        if let Some(key) = &event.record.action_key {
            action_keys.insert(key.clone());
        }
        if let Some(key) = &event.record.manifest_key {
            object_keys.insert(key.clone());
        }
        events.push(event);
    }
    let current_actions = inspect_operation_links(action_keys, |key| {
        inspect_snapshot(transaction, key, schema_version)
    })?;
    let current_objects = inspect_operation_links(object_keys, |key| {
        inspect_operation_object(transaction, key)
    })?;
    Ok(OperationInspection {
        operation_id: operation_id.to_owned(),
        schema_version,
        observed: total_events != 0,
        truncated: total_events > events.len() as u64,
        total_events,
        events,
        current_actions,
        current_objects,
    })
}

fn inspect_operation_links<T>(
    keys: BTreeSet<String>,
    inspect: impl Fn(String) -> Result<T, InspectionError>,
) -> Result<OperationLinks<T>, InspectionError> {
    let total = keys.len() as u64;
    let items = keys
        .into_iter()
        .take(INSPECTION_ROW_LIMIT)
        .map(inspect)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(OperationLinks {
        total,
        truncated: total > items.len() as u64,
        items,
    })
}

fn operation_link_count(
    transaction: &Transaction<'_>,
    query: &str,
    key: &str,
    field: &str,
) -> Result<u64, InspectionError> {
    let mut statement = transaction.prepare(query)?;
    let mut rows = statement.query([key])?;
    unsigned(
        rows.next()?.ok_or_else(|| invalid("missing link count"))?,
        0,
        field,
    )
}

fn inspect_operation_object(
    transaction: &Transaction<'_>,
    object_key: String,
) -> Result<OperationObjectInspection, InspectionError> {
    let logical_size = optional_row(
        transaction,
        "SELECT logical_size, algo, domain, bytes FROM objects WHERE key = ?1",
        Some(&object_key),
        |row| {
            let identity = digest(row, 1)?;
            if format!("{}:{}", identity.domain, identity.digest_hex) != object_key {
                return Err(invalid("linked object row disagrees with its digest key"));
            }
            unsigned(row, 0, "object logical size")
        },
    )?;
    let quarantined = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM quarantines WHERE scope = 'logical-object' AND subject = ?1)",
        [&object_key],
        |row| row.get(0),
    )?;
    let total_locations = operation_link_count(
        transaction,
        "SELECT COUNT(*) FROM object_locations WHERE object_key = ?1",
        &object_key,
        "object location count",
    )?;
    let locations = bounded_rows(
        transaction,
        "SELECT store_path, encoding, durable, quarantined, \
         EXISTS(SELECT 1 FROM quarantines WHERE scope = 'location' AND subject = store_path) \
         FROM object_locations WHERE object_key = ?1 ORDER BY store_path LIMIT 65",
        &object_key,
        |row| {
            Ok(OperationObjectLocation {
                store_path: text(row, 0, "object location path")?,
                encoding: text(row, 1, "object location encoding")?,
                durable: boolean(row, 2, "object location durable flag")?,
                quarantined: boolean(row, 3, "object location quarantine flag")?
                    || boolean(row, 4, "object location quarantine hold")?,
            })
        },
    )?;
    let total_children = operation_link_count(
        transaction,
        "SELECT COUNT(DISTINCT child_key) FROM object_edges WHERE parent_key = ?1",
        &object_key,
        "object child count",
    )?;
    let children = bounded_rows(
        transaction,
        "SELECT DISTINCT child_key FROM object_edges WHERE parent_key = ?1 ORDER BY child_key LIMIT 65",
        &object_key,
        |row| {
            let key = text(row, 0, "object child key")?;
            // A published manifest also links the root of its output map,
            // an object that is stored under a domain of its own.
            if ![
                crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
                rabs_key::logical_output_map::DOMAIN_ARTIFACT_BUNDLE_ROOT,
            ]
            .iter()
            .any(|domain| operation_digest(&key, domain))
            {
                return Err(invalid("linked child key is not a canonical object digest"));
            }
            Ok(key)
        },
    )?;
    Ok(OperationObjectInspection {
        object_key,
        logical_size,
        quarantined,
        locations: OperationLinks {
            total: total_locations,
            items: locations.items,
            truncated: locations.truncated,
        },
        children: OperationLinks {
            total: total_children,
            items: children.items,
            truncated: children.truncated,
        },
    })
}

/// Inspect an existing `meta.sqlite` without creating or migrating it.
///
/// Accepts a bare 64-digit digest or the canonical action-key domain followed by
/// that digest. Hexadecimal digits are normalized to lowercase. The database is
/// opened read-only, with bounded lock waiting. An active coordinator's WAL
/// must remain visible.
pub fn inspect_action(database: &Path, key: &str) -> Result<ActionInspection, InspectionError> {
    let key = normalize_key(key)?;
    with_snapshot(database, |transaction, version| {
        inspect_snapshot(transaction, key, version)
    })
}

/// Inspect both selected actions in one read-only database snapshot.
///
/// Both keys are validated before the database is opened. A coordinator write
/// between the two lookups cannot mix an older action with newer provenance.
/// This returns recorded facts only; it does not reconstruct or authorize keys.
pub fn inspect_action_pair(
    database: &Path,
    prior: &str,
    current: &str,
) -> Result<(ActionInspection, ActionInspection), InspectionError> {
    let prior = normalize_key(prior)?;
    let current = normalize_key(current)?;
    with_snapshot(database, |transaction, version| {
        inspect_pair_snapshot(transaction, prior, current, version)
    })
}

/// Inspect a bounded window of recorded action-key breakdowns in one read-only
/// SQLite snapshot without creating or migrating `meta.sqlite`.
pub fn inspect_fragmentation_window(
    database: &Path,
    limit: usize,
) -> Result<FragmentationWindowInspection, InspectionError> {
    let bounded_limit = limit.clamp(1, FRAGMENTATION_WINDOW_MAX_LIMIT);
    with_snapshot(database, |transaction, version| {
        inspect_fragmentation_snapshot(transaction, bounded_limit, version)
    })
}

/// Inspect durable CAS metadata counters in one read-only SQLite snapshot
/// without creating or migrating `meta.sqlite`.
pub fn inspect_cas_telemetry(database: &Path) -> Result<CasTelemetryInspection, InspectionError> {
    with_snapshot(database, inspect_telemetry_snapshot)
}

fn with_snapshot<T>(
    database: &Path,
    inspect: impl FnOnce(&Transaction<'_>, u32) -> Result<T, InspectionError>,
) -> Result<T, InspectionError> {
    let (mut connection, _guard) = inspection_connection(database)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let version = inspect_schema(&transaction)?;
    let inspection = inspect(&transaction, version)?;
    transaction.commit()?;
    Ok(inspection)
}

/// Opening a closed WAL database even read-only can create -wal and -shm.
/// Only use immutable mode under a shared offline mount with no pending
/// journal. A live WAL needs normal SQLite locking and both existing files.
pub(crate) fn inspection_connection(
    database: &Path,
) -> Result<(Connection, Option<MountLock>), InspectionError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let path = database.canonicalize().map_err(|_| {
        InspectionError::Database(rusqlite::Error::InvalidPath(database.to_owned()))
    })?;
    if !database.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(invalid("expected a regular CAS metadata file"));
    }
    let sidecar = |suffix: &str| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match std::fs::symlink_metadata(name) {
            Ok(meta) if meta.is_file() => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => Err(invalid("cannot verify CAS journal files")),
        }
    };
    if sidecar("-journal")? {
        return Err(invalid(
            "CAS rollback journal present, retry after recovery",
        ));
    }
    let (conn, guard) = match (sidecar("-wal")?, sidecar("-shm")?) {
        (true, true) => (Connection::open_with_flags(&path, flags)?, None),
        #[cfg(unix)]
        (false, false) => {
            let root = path.parent().ok_or_else(|| invalid("missing CAS root"))?;
            let guard = MountLock::inspect(root).map_err(invalid)?;
            if sidecar("-journal")? || sidecar("-wal")? || sidecar("-shm")? {
                return Err(invalid("CAS journal changed during inspection"));
            }
            (immutable_connection(&path)?, Some(guard))
        }
        #[cfg(not(unix))]
        (false, false) => (Connection::open_with_flags(&path, flags)?, None),
        _ => {
            return Err(invalid(
                "incomplete CAS WAL, start the owning daemon for recovery",
            ));
        }
    };
    conn.busy_timeout(Duration::from_millis(250))?;
    conn.pragma_update(None, "query_only", true)?;
    Ok((conn, guard))
}

/// Open a database file that no process writes. SQLite takes no lock on it and
/// creates no file next to it.
#[cfg(unix)]
pub(crate) fn immutable_connection(path: &Path) -> rusqlite::Result<Connection> {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    // Encode the path, including literal '?', '#' and '%' bytes.
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes() {
        if *byte == b'/' || byte.is_ascii_alphanumeric() {
            uri.push(char::from(*byte));
        } else {
            write!(uri, "%{byte:02X}").expect("format into String");
        }
    }
    uri.push_str("?immutable=1");
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )
}

fn inspect_pair_snapshot(
    transaction: &Transaction<'_>,
    prior: String,
    current: String,
    schema_version: u32,
) -> Result<(ActionInspection, ActionInspection), InspectionError> {
    Ok((
        inspect_snapshot(transaction, prior, schema_version)?,
        inspect_snapshot(transaction, current, schema_version)?,
    ))
}

fn inspect_fragmentation_snapshot(
    transaction: &Transaction<'_>,
    limit: usize,
    schema_version: u32,
) -> Result<FragmentationWindowInspection, InspectionError> {
    let total_action_entries = scalar_u64(
        transaction,
        "SELECT COUNT(*) FROM action_entries",
        "action entry count",
    )?;
    let total_actions_with_breakdowns = scalar_u64(
        transaction,
        "SELECT COUNT(DISTINCT action_key) FROM key_breakdowns",
        "actions with breakdowns count",
    )?;
    let query_limit = i64::try_from(limit.saturating_add(1))
        .map_err(|_| invalid("fragmentation window limit overflow"))?;
    let mut keys = Vec::new();
    {
        let mut statement = transaction.prepare(
            "SELECT DISTINCT action_key FROM key_breakdowns ORDER BY action_key LIMIT ?1",
        )?;
        let mut rows = statement.query([query_limit])?;
        while let Some(row) = rows.next()? {
            keys.push(text(row, 0, "breakdown action key")?);
        }
    }
    let truncated = keys.len() > limit;
    keys.truncate(limit);

    let mut sampled_actions = Vec::with_capacity(keys.len());
    for action_key in keys {
        let breakdown_header = if schema_version >= HEADER_SCHEMA_VERSION {
            optional_row(
                transaction,
                "SELECT key_epoch, projection_epoch, action_class_tag FROM action_key_headers \
                 WHERE action_key = ?1",
                Some(&action_key),
                |row| {
                    Ok(BreakdownHeaderInspection {
                        key_epoch: unsigned32(row, 0, "header key epoch")?,
                        projection_epoch: unsigned32(row, 1, "header projection epoch")?,
                        action_class_tag: unsigned32(row, 2, "header action class")?,
                    })
                },
            )?
        } else {
            None
        };
        let breakdown = bounded_rows(
            transaction,
            "SELECT component, algo, domain, bytes FROM key_breakdowns \
             WHERE action_key = ?1 ORDER BY component LIMIT 65",
            &action_key,
            |row| {
                let digest = digest(row, 1)?;
                Ok(BreakdownInspection {
                    component: text(row, 0, "key component")?,
                    algorithm: digest.algorithm,
                    domain: digest.domain,
                    digest_hex: digest.digest_hex,
                })
            },
        )?;
        sampled_actions.push(FragmentationActionRecord {
            action_key,
            breakdown_header,
            breakdown,
        });
    }

    Ok(FragmentationWindowInspection {
        schema_version,
        total_action_entries,
        total_actions_with_breakdowns,
        sampled_actions,
        truncated,
    })
}

#[allow(clippy::too_many_lines)]
fn inspect_telemetry_snapshot(
    transaction: &Transaction<'_>,
    schema_version: u32,
) -> Result<CasTelemetryInspection, InspectionError> {
    let action_entries = scalar_u64(
        transaction,
        "SELECT COUNT(*) FROM action_entries",
        "action entry count",
    )?;
    let action_key_headers = if schema_version >= HEADER_SCHEMA_VERSION {
        Some(scalar_u64(
            transaction,
            "SELECT COUNT(*) FROM action_key_headers",
            "action key header count",
        )?)
    } else {
        None
    };
    let actions_with_breakdowns = scalar_u64(
        transaction,
        "SELECT COUNT(DISTINCT action_key) FROM key_breakdowns",
        "actions with breakdowns count",
    )?;
    let publications_by_result_kind = grouped_counts(
        transaction,
        "SELECT result_kind, COUNT(*) FROM action_publications GROUP BY result_kind ORDER BY result_kind",
        "publication result kind",
    )?;
    let publications_total = publications_by_result_kind
        .iter()
        .map(|row| row.count)
        .fold(0_u64, u64::saturating_add);
    let serving_states_by_disposition = grouped_counts(
        transaction,
        "SELECT disposition, COUNT(*) FROM action_serving_states GROUP BY disposition ORDER BY disposition",
        "serving disposition",
    )?;
    let quarantines_by_scope = grouped_counts(
        transaction,
        "SELECT scope, COUNT(*) FROM quarantines GROUP BY scope ORDER BY scope",
        "quarantine scope",
    )?;
    let unresolved_divergence_incidents = scalar_u64(
        transaction,
        "SELECT COUNT(*) FROM divergence_incidents",
        "divergence incident count",
    )?;
    let objects_total = scalar_u64(transaction, "SELECT COUNT(*) FROM objects", "object count")?;
    let objects_logical_bytes = scalar_u64(
        transaction,
        "SELECT COALESCE(SUM(logical_size), 0) FROM objects",
        "object logical size sum",
    )?;
    let mut object_locations_healthy = 0_u64;
    let mut object_locations_quarantined = 0_u64;
    let mut object_locations_durable = 0_u64;
    {
        let mut statement = transaction.prepare(
            "SELECT quarantined, durable, COUNT(*) FROM object_locations GROUP BY quarantined, durable",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let quarantined = integer(row, 0, "location quarantined flag")?;
            let durable = integer(row, 1, "location durable flag")?;
            let count = unsigned(row, 2, "location group count")?;
            if quarantined != 0 {
                object_locations_quarantined = object_locations_quarantined.saturating_add(count);
            } else {
                object_locations_healthy = object_locations_healthy.saturating_add(count);
            }
            if durable != 0 {
                object_locations_durable = object_locations_durable.saturating_add(count);
            }
        }
    }
    let mut active_pins = 0_u64;
    let mut released_pins = 0_u64;
    {
        let mut statement =
            transaction.prepare("SELECT released, COUNT(*) FROM pins GROUP BY released")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let released = integer(row, 0, "pin released flag")?;
            let count = unsigned(row, 1, "pin group count")?;
            if released != 0 {
                released_pins = released_pins.saturating_add(count);
            } else {
                active_pins = active_pins.saturating_add(count);
            }
        }
    }
    let gc_receipts_total = scalar_u64(
        transaction,
        "SELECT COUNT(*) FROM gc_receipts",
        "gc receipt count",
    )?;
    let gc_total_reclaimed = scalar_u64(
        transaction,
        "SELECT COALESCE(SUM(reclaimed), 0) FROM gc_receipts",
        "gc reclaimed sum",
    )?;
    let runtime_classes = grouped_counts(
        transaction,
        "SELECT decision, COUNT(*) FROM decision_receipts \
         WHERE kind = 'rabs-live-action-class-v1' GROUP BY decision ORDER BY decision",
        "runtime action class",
    )?;
    let decision_receipts_by_kind = grouped_counts(
        transaction,
        "SELECT kind, COUNT(*) FROM decision_receipts GROUP BY kind ORDER BY kind",
        "decision receipt kind",
    )?;
    let release_verdicts_total = scalar_u64(
        transaction,
        "SELECT COUNT(*) FROM release_verdicts",
        "release verdict count",
    )?;
    let worker_capabilities_workers = scalar_u64(
        transaction,
        "SELECT COUNT(DISTINCT worker) FROM worker_capabilities",
        "worker capabilities worker count",
    )?;

    Ok(CasTelemetryInspection {
        schema_version,
        action_entries,
        action_key_headers,
        actions_with_breakdowns,
        publications_total,
        publications_by_result_kind,
        serving_states_by_disposition,
        quarantines_by_scope,
        unresolved_divergence_incidents,
        objects_total,
        objects_logical_bytes,
        object_locations_healthy,
        object_locations_quarantined,
        object_locations_durable,
        active_pins,
        released_pins,
        gc_receipts_total,
        gc_total_reclaimed,
        runtime_classes,
        decision_receipts_by_kind,
        release_verdicts_total,
        worker_capabilities_workers,
    })
}

fn scalar_u64(
    transaction: &Transaction<'_>,
    sql: &str,
    field: &str,
) -> Result<u64, InspectionError> {
    let mut statement = transaction.prepare(sql)?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Err(invalid(format!("{field} query returned no row")));
    };
    unsigned(row, 0, field)
}

fn grouped_counts(
    transaction: &Transaction<'_>,
    sql: &str,
    field: &str,
) -> Result<Vec<LabelCount>, InspectionError> {
    let mut statement = transaction.prepare(sql)?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(LabelCount {
            label: text(row, 0, field)?,
            count: unsigned(row, 1, field)?,
        });
    }
    Ok(out)
}

fn normalize_key(key: &str) -> Result<String, InspectionError> {
    let hex = key
        .strip_prefix(ACTION_DOMAIN)
        .and_then(|suffix| suffix.strip_prefix(':'))
        .unwrap_or(key);
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(InspectionError::InvalidActionKey);
    }
    Ok(format!("{ACTION_DOMAIN}:{}", hex.to_ascii_lowercase()))
}

fn inspect_schema(transaction: &Transaction<'_>) -> Result<u32, InspectionError> {
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_epochs')",
        [],
        |row| row.get(0),
    )?;
    let found = if exists {
        optional_row(
            transaction,
            "SELECT version FROM schema_epochs ORDER BY version DESC LIMIT 1",
            None,
            |row| integer(row, 0, "schema version"),
        )?
    } else {
        None
    };
    match found {
        Some(version) if version == i64::from(LEGACY_SCHEMA_VERSION) => Ok(LEGACY_SCHEMA_VERSION),
        Some(version) if version == i64::from(HEADER_SCHEMA_VERSION) => Ok(HEADER_SCHEMA_VERSION),
        Some(version) if version == i64::from(QUARANTINE_SCHEMA_VERSION) => {
            Ok(QUARANTINE_SCHEMA_VERSION)
        }
        _ => Err(InspectionError::UnsupportedSchema {
            expected: QUARANTINE_SCHEMA_VERSION,
            found,
        }),
    }
}

fn inspect_snapshot(
    transaction: &Transaction<'_>,
    action_key: String,
    schema_version: u32,
) -> Result<ActionInspection, InspectionError> {
    let entry = optional_row(
        transaction,
        "SELECT algo, domain, bytes, key_epoch, projection_epoch FROM action_entries WHERE key = ?1",
        Some(&action_key),
        |row| {
            let digest = digest(row, 0)?;
            if format!("{}:{}", digest.domain, digest.digest_hex) != action_key {
                return Err(invalid("action entry digest does not match its key"));
            }
            Ok(ActionEntryInspection {
                key_epoch: unsigned32(row, 3, "key epoch")?,
                projection_epoch: unsigned32(row, 4, "projection epoch")?,
            })
        },
    )?;
    let breakdown_header = if schema_version >= HEADER_SCHEMA_VERSION {
        optional_row(
            transaction,
            "SELECT key_epoch, projection_epoch, action_class_tag FROM action_key_headers \
             WHERE action_key = ?1",
            Some(&action_key),
            |row| {
                Ok(BreakdownHeaderInspection {
                    key_epoch: unsigned32(row, 0, "header key epoch")?,
                    projection_epoch: unsigned32(row, 1, "header projection epoch")?,
                    action_class_tag: unsigned32(row, 2, "header action class")?,
                })
            },
        )?
    } else {
        None
    };
    let mut publication = optional_row(
        transaction,
        "SELECT descriptor_algo, descriptor_domain, descriptor_bytes, \
         manifest_algo, manifest_domain, manifest_bytes, winner_generation_hex, \
         winner_attempt_hex, result_kind, pin_hex FROM action_publications WHERE action_key = ?1",
        Some(&action_key),
        |row| {
            let descriptor = digest(row, 0)?;
            let manifest = digest(row, 3)?;
            Ok(PublicationInspection {
                descriptor: format!("{}:{}", descriptor.domain, descriptor.digest_hex),
                manifest: format!("{}:{}", manifest.domain, manifest.digest_hex),
                winner_generation: identifier(row, 6, "winning generation")?,
                winner_attempt: identifier(row, 7, "winning attempt")?,
                winner_worker: None,
                result_kind: text(row, 8, "result kind")?,
                pin_id: identifier(row, 9, "publication pin")?,
            })
        },
    )?;
    if let Some(publication) = &mut publication {
        publication.winner_worker = optional_row(
            transaction,
            "SELECT worker, generation_hex FROM action_attempts WHERE id_hex = ?1",
            Some(&publication.winner_attempt),
            |row| {
                if identifier(row, 1, "attempt generation")? != publication.winner_generation {
                    return Err(invalid("winning attempt belongs to a different generation"));
                }
                text(row, 0, "winning worker")
            },
        )?;
    }
    let serving = optional_row(
        transaction,
        "SELECT disposition, version, state_revision, authority_key, evaluated_at_micros, \
         max_age_micros, clock_uncertainty_micros, clock_epoch \
         FROM action_serving_states WHERE action_key = ?1",
        Some(&action_key),
        |row| {
            Ok(ServingInspection {
                disposition: text(row, 0, "serving disposition")?,
                version: unsigned32(row, 1, "serving version")?,
                state_revision: unsigned(row, 2, "serving revision")?,
                authority_key: text(row, 3, "serving authority")?,
                evaluated_at_micros: integer(row, 4, "evaluation time")?,
                max_age_micros: if matches!(row.get_ref(5)?, ValueRef::Null) {
                    None
                } else {
                    Some(unsigned(row, 5, "maximum age")?)
                },
                clock_uncertainty_micros: unsigned(row, 6, "clock uncertainty")?,
                clock_epoch: unsigned(row, 7, "clock epoch")?,
            })
        },
    )?;
    let trust_evaluation = optional_row(
        transaction,
        "SELECT version, state, reason, evaluated_seq FROM action_trust_evaluations \
         WHERE action_key = ?1 ORDER BY version DESC LIMIT 1",
        Some(&action_key),
        |row| {
            Ok(TrustEvaluationInspection {
                version: unsigned32(row, 0, "trust evaluation version")?,
                state: text(row, 1, "trust evaluation state")?,
                reason: text(row, 2, "trust evaluation reason")?,
                evaluated_seq: unsigned(row, 3, "trust evaluation sequence")?,
            })
        },
    )?;
    let legacy_trust = optional_row(
        transaction,
        "SELECT state, reason FROM trust_states WHERE action_key = ?1",
        Some(&action_key),
        |row| {
            Ok(TrustInspection {
                state: text(row, 0, "trust state")?,
                reason: text(row, 1, "trust reason")?,
            })
        },
    )?;
    let runtime_class = optional_row(
        transaction,
        "SELECT decision FROM decision_receipts \
         WHERE kind = 'rabs-live-action-class-v1' AND subject = ?1 AND seq = 0",
        Some(&action_key),
        |row| text(row, 0, "runtime class"),
    )?;
    let action_quarantine = optional_row(
        transaction,
        "SELECT reason FROM quarantines WHERE scope = 'action-entry' AND subject = ?1",
        Some(&action_key),
        |row| text(row, 0, "action quarantine reason"),
    )?;
    // This is the same per-action existence predicate used by serving_state.
    // It includes observable-only incidents, which may have no quarantine row.
    let has_unresolved_divergence: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM divergence_incidents WHERE action_key = ?1 LIMIT 1)",
        [&action_key],
        |row| row.get(0),
    )?;
    let blocking_quarantines = bounded_rows(
        transaction,
        "SELECT b.scope, b.subject, q.reason FROM serving_blocking_quarantines AS b \
         LEFT JOIN quarantines AS q ON q.scope = b.scope AND q.subject = b.subject \
         WHERE b.action_key = ?1 ORDER BY b.scope, b.subject LIMIT 65",
        &action_key,
        |row| {
            Ok(QuarantineInspection {
                scope: text(row, 0, "blocking quarantine scope")?,
                subject: text(row, 1, "blocking quarantine subject")?,
                reason: if matches!(row.get_ref(2)?, ValueRef::Null) {
                    None
                } else {
                    Some(text(row, 2, "blocking quarantine reason")?)
                },
            })
        },
    )?;
    let breakdown = bounded_rows(
        transaction,
        "SELECT component, algo, domain, bytes FROM key_breakdowns \
         WHERE action_key = ?1 ORDER BY component LIMIT 65",
        &action_key,
        |row| {
            let digest = digest(row, 1)?;
            Ok(BreakdownInspection {
                component: text(row, 0, "key component")?,
                algorithm: digest.algorithm,
                domain: digest.domain,
                digest_hex: digest.digest_hex,
            })
        },
    )?;
    let observed = entry.is_some()
        || breakdown_header.is_some()
        || publication.is_some()
        || serving.is_some()
        || trust_evaluation.is_some()
        || legacy_trust.is_some()
        || runtime_class.is_some()
        || action_quarantine.is_some()
        || has_unresolved_divergence
        || !blocking_quarantines.items.is_empty()
        || !breakdown.items.is_empty();
    Ok(ActionInspection {
        action_key,
        schema_version,
        observed,
        entry,
        breakdown_header,
        publication,
        serving,
        trust_evaluation,
        legacy_trust,
        runtime_class,
        action_quarantine,
        has_unresolved_divergence,
        blocking_quarantines,
        breakdown,
    })
}

fn optional_row<T>(
    transaction: &Transaction<'_>,
    sql: &str,
    key: Option<&str>,
    decode: impl FnOnce(&Row<'_>) -> Result<T, InspectionError>,
) -> Result<Option<T>, InspectionError> {
    let mut statement = transaction.prepare(sql)?;
    let mut rows = if let Some(key) = key {
        statement.query([key])?
    } else {
        statement.query([])?
    };
    match rows.next()? {
        Some(row) => Ok(Some(decode(row)?)),
        None => Ok(None),
    }
}

fn bounded_rows<T>(
    transaction: &Transaction<'_>,
    sql: &str,
    key: &str,
    decode: impl Fn(&Row<'_>) -> Result<T, InspectionError>,
) -> Result<InspectionRows<T>, InspectionError> {
    let mut statement = transaction.prepare(sql)?;
    let mut rows = statement.query([key])?;
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
        if items.len() == INSPECTION_ROW_LIMIT {
            return Ok(InspectionRows {
                items,
                truncated: true,
            });
        }
        items.push(decode(row)?);
    }
    Ok(InspectionRows {
        items,
        truncated: false,
    })
}

fn invalid(detail: impl Into<String>) -> InspectionError {
    InspectionError::InvalidMetadata(detail.into())
}

fn text(row: &Row<'_>, index: usize, field: &str) -> Result<String, InspectionError> {
    match row.get_ref(index)? {
        ValueRef::Text(bytes) if bytes.len() <= MAX_TEXT_BYTES => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| invalid(format!("{field} is not UTF-8"))),
        ValueRef::Text(_) => Err(invalid(format!("{field} exceeds {MAX_TEXT_BYTES} bytes"))),
        _ => Err(invalid(format!("{field} is not text"))),
    }
}

fn integer(row: &Row<'_>, index: usize, field: &str) -> Result<i64, InspectionError> {
    match row.get_ref(index)? {
        ValueRef::Integer(value) => Ok(value),
        _ => Err(invalid(format!("{field} is not an integer"))),
    }
}

fn unsigned(row: &Row<'_>, index: usize, field: &str) -> Result<u64, InspectionError> {
    u64::try_from(integer(row, index, field)?)
        .map_err(|_| invalid(format!("{field} must not be negative")))
}

fn boolean(row: &Row<'_>, index: usize, field: &str) -> Result<bool, InspectionError> {
    match integer(row, index, field)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid(format!("{field} must be zero or one"))),
    }
}

fn unsigned32(row: &Row<'_>, index: usize, field: &str) -> Result<u32, InspectionError> {
    u32::try_from(unsigned(row, index, field)?)
        .map_err(|_| invalid(format!("{field} is outside the u32 range")))
}

fn identifier(row: &Row<'_>, index: usize, field: &str) -> Result<String, InspectionError> {
    let value = text(row, index, field)?;
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(format!(
            "{field} is not a canonical u128 identifier"
        )));
    }
    Ok(value)
}

struct Digest {
    algorithm: String,
    domain: String,
    digest_hex: String,
}

fn digest(row: &Row<'_>, index: usize) -> Result<Digest, InspectionError> {
    let algorithm = text(row, index, "digest algorithm")?;
    if algorithm != "sha256-v1" {
        return Err(invalid("unsupported digest algorithm"));
    }
    let domain = text(row, index + 1, "digest domain")?;
    if domain.is_empty()
        || !domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(invalid("invalid digest domain"));
    }
    let ValueRef::Blob(bytes) = row.get_ref(index + 2)? else {
        return Err(invalid("digest bytes are not a blob"));
    };
    if bytes.len() != 32 {
        return Err(invalid("digest is not 32 bytes"));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digest_hex = String::with_capacity(64);
    for byte in bytes {
        digest_hex.push(char::from(HEX[usize::from(byte >> 4)]));
        digest_hex.push(char::from(HEX[usize::from(byte & 15)]));
    }
    Ok(Digest {
        algorithm,
        domain,
        digest_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata_store::{MIGRATIONS, RusqliteEngine, SCHEMA_VERSION, SqlMetadataStore};
    use rusqlite::params;

    fn key() -> String {
        format!("{ACTION_DOMAIN}:{}", "ab".repeat(32))
    }

    fn database() -> (tempfile::TempDir, Connection) {
        database_at_version(SCHEMA_VERSION)
    }

    fn database_at_version(version: u32) -> (tempfile::TempDir, Connection) {
        let directory = tempfile::tempdir().unwrap();
        let connection = Connection::open(directory.path().join("meta.sqlite")).unwrap();
        for migration in MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= version)
        {
            for sql in migration.statements {
                connection.execute_batch(sql).unwrap();
            }
            connection
                .execute(
                    "INSERT INTO schema_epochs (version, applied_seq) VALUES (?1, ?1)",
                    [migration.version],
                )
                .unwrap();
        }
        (directory, connection)
    }

    fn insert_operation_event(connection: &Connection, seq: u64, record: &OperationEventRecord) {
        connection
            .execute(
                "INSERT INTO decision_receipts VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    OPERATION_RECEIPT_KIND,
                    record.operation_id,
                    i64::try_from(seq).unwrap(),
                    record.phase.as_str(),
                    encode_operation_event(record).unwrap(),
                ],
            )
            .unwrap();
    }

    #[test]
    fn unknown_and_legacy_operations_stay_unknown_without_creating_or_migrating_a_store() {
        let (directory, connection) = database_at_version(LEGACY_SCHEMA_VERSION);
        connection
            .execute(
                "INSERT INTO operations VALUES (?1, ?2, 'build', 'committed', 9)",
                params!["12".repeat(16), [0x12_u8; 16].as_slice()],
            )
            .unwrap();
        let path = directory.path().join("meta.sqlite");
        let before = std::fs::read(&path).unwrap();
        let empty = recent_operations(&path, 1).unwrap();
        assert!(empty.latest.is_empty());
        assert_eq!(empty.receipts_scanned, 0);
        assert!(!empty.older_receipts);
        for id in ["unknown-operation".to_owned(), "12".repeat(16)] {
            let unknown = inspect_operation(&path, &id, 1).unwrap();
            assert!(!unknown.observed);
            assert_eq!(unknown.total_events, 0);
            assert!(!unknown.truncated);
            assert!(unknown.events.is_empty());
            assert_eq!(unknown.current_actions.total, 0);
            assert_eq!(unknown.current_objects.total, 0);
            assert_eq!(unknown.schema_version, LEGACY_SCHEMA_VERSION);
        }
        assert_eq!(before, std::fs::read(&path).unwrap());
        let absent = directory.path().join("absent.sqlite");
        assert!(matches!(
            inspect_operation(&absent, "bad/id", 1),
            Err(InspectionError::InvalidOperationId)
        ));
        for limit in [0, OPERATION_EVENT_MAX_LIMIT + 1, usize::MAX] {
            assert!(matches!(
                recent_operations(&absent, limit),
                Err(InspectionError::InvalidOperationLimit)
            ));
            assert!(matches!(
                inspect_operation(&absent, "valid-id", limit),
                Err(InspectionError::InvalidOperationLimit)
            ));
        }
        assert!(inspect_operation(&absent, "valid-id", 1).is_err());
        assert!(recent_operations(&absent, 1).is_err());
        assert!(!absent.exists());
    }

    #[test]
    fn recent_operations_use_append_order_and_never_fill_gaps_from_another_event() {
        let (directory, writer) = database();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        let mut first = OperationEventRecord::new("authority:1:9", OperationPhase::Admitted);
        first.build_id = Some("build-7".into());
        let second = OperationEventRecord::new("authority:2:1", OperationPhase::Admitted);
        let last = OperationEventRecord::new("authority:1:9", OperationPhase::Terminal);
        insert_operation_event(&writer, 90, &first);
        insert_operation_event(&writer, 1, &second);
        insert_operation_event(&writer, 91, &last);
        let path = directory.path().join("meta.sqlite");
        let clipped = recent_operations(&path, 1).unwrap();
        assert_eq!(clipped.receipts_scanned, 3);
        assert_eq!(clipped.distinct_operations, 2);
        assert!(!clipped.older_receipts);
        assert_eq!(clipped.latest.len(), 1);
        assert_eq!(clipped.latest[0].record, last);
        let third = OperationEventRecord::new("authority:2:2", OperationPhase::Decided);
        insert_operation_event(&writer, 2, &third);
        let all = recent_operations(&path, OPERATION_EVENT_MAX_LIMIT).unwrap();
        assert_eq!(all.receipts_scanned, 4);
        assert_eq!(all.distinct_operations, 3);
        assert_eq!(
            all.latest
                .into_iter()
                .map(|event| event.record)
                .collect::<Vec<_>>(),
            [third, last, second]
        );
    }

    #[test]
    fn recent_operations_limit_all_receipts_before_filtering_by_kind() {
        let (directory, writer) = database();
        let path = directory.path().join("meta.sqlite");
        let event = OperationEventRecord::new("authority:1:1", OperationPhase::Terminal);
        insert_operation_event(&writer, 1, &event);
        writer.execute(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < ?1)
             INSERT INTO decision_receipts SELECT 'other', 'subject', i, 'decision', 'detail' FROM n",
            [i64::try_from(OPERATION_RECEIPT_SCAN_LIMIT - 1).unwrap()],
        ).unwrap();
        let edge = recent_operations(&path, 1).unwrap();
        assert!(!edge.older_receipts);
        assert_eq!(edge.receipts_scanned, OPERATION_RECEIPT_SCAN_LIMIT);
        assert_eq!(edge.latest[0].record, event);
        writer.execute(
            "INSERT INTO decision_receipts VALUES ('other', 'subject', 0, 'decision', zeroblob(8192))",
            [],
        ).unwrap();
        let outside = recent_operations(&path, 1).unwrap();
        assert!(outside.older_receipts);
        assert_eq!(outside.receipts_scanned, OPERATION_RECEIPT_SCAN_LIMIT);
        assert_eq!(outside.distinct_operations, 0);
        assert!(outside.latest.is_empty());
        assert!(
            inspect_operation(&path, &event.operation_id, 1)
                .unwrap()
                .observed
        );
    }

    #[test]
    fn operation_events_survive_reopen_and_link_only_the_observed_result() {
        let (directory, connection) = database();
        insert_entry(&connection);
        drop(connection);
        let path = directory.path().join("meta.sqlite");
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        let manifest = rabs_key::typed_digest::compute(
            crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
            b"manifest",
        );
        let artifact = rabs_key::typed_digest::compute(
            crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
            b"compiled artifact",
        );
        store
            .record_object_location(&manifest, 8, "blobs/manifest", Some(1), "raw-v1", true)
            .unwrap();
        store
            .record_object_location(&artifact, 17, "blobs/artifact", Some(1), "raw-v1", true)
            .unwrap();
        // Every live publication links these two kinds of children.
        let bundle_root = rabs_key::typed_digest::compute(
            rabs_key::logical_output_map::DOMAIN_ARTIFACT_BUNDLE_ROOT,
            b"output map",
        );
        store
            .add_object_edges(
                &manifest,
                &[artifact.clone(), bundle_root.clone()],
                "result-output",
            )
            .unwrap();
        let operation_id = "coord:0001:0002:19";
        let admitted = OperationEventRecord::new(operation_id, OperationPhase::Admitted);
        record_operation_event(&mut store, 19, &admitted).unwrap();
        record_operation_event(&mut store, 19, &admitted).unwrap();
        let mut terminal = OperationEventRecord::new(operation_id, OperationPhase::Terminal);
        terminal.request_id = Some("request:19".to_owned());
        terminal.action_key = Some(key());
        terminal.manifest_key = Some(crate::metadata_store::digest_key(&manifest));
        terminal.outcome = Some("served".to_owned());
        terminal.scheduler_wait_us = Some(0);
        terminal.compiler_skip_authorized = Some(true);
        terminal.materialization_succeeded = Some(true);
        record_operation_event(&mut store, 24, &terminal).unwrap();
        let mut conflicting = terminal.clone();
        conflicting.outcome = Some("unknown".to_owned());
        assert!(matches!(
            record_operation_event(&mut store, 24, &conflicting),
            Err(StoreError::AppendConflict(_))
        ));
        let mut other = OperationEventRecord::new("coord:0002:0003:1", OperationPhase::Terminal);
        other.action_key = Some(format!("{ACTION_DOMAIN}:{}", "cd".repeat(32)));
        other.manifest_key = Some(crate::metadata_store::digest_key(&artifact));
        record_operation_event(&mut store, 30, &other).unwrap();
        drop(store);

        let before = std::fs::read(&path).unwrap();
        let report = inspect_operation(&path, operation_id, 32).unwrap();
        assert!(report.observed);
        assert_eq!(report.total_events, 2);
        assert!(!report.truncated);
        assert_eq!(report.events[0].record, admitted);
        assert_eq!(report.events[1].record, terminal);
        assert!(report.events[1].record.build_id.is_none());
        assert!(report.events[1].record.worker_id.is_none());
        assert_eq!(report.current_actions.total, 1);
        assert_eq!(report.current_actions.items[0].action_key, key());
        let object = &report.current_objects.items[0];
        assert_eq!(report.current_objects.total, 1);
        assert_eq!(
            object.object_key,
            crate::metadata_store::digest_key(&manifest)
        );
        assert_eq!(object.logical_size, Some(8));
        assert_eq!(object.locations.total, 1);
        assert_eq!(object.locations.items[0].store_path, "blobs/manifest");
        assert!(object.locations.items[0].durable);
        assert_eq!(object.children.total, 2);
        assert_eq!(
            object.children.items,
            vec![
                crate::metadata_store::digest_key(&bundle_root),
                crate::metadata_store::digest_key(&artifact)
            ]
        );
        assert_eq!(before, std::fs::read(&path).unwrap());

        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        reopened
            .record_object_location(&manifest, 8, "blobs/new-copy", Some(31), "raw-v1", true)
            .unwrap();
        drop(reopened);
        let after = inspect_operation(&path, operation_id, 32).unwrap();
        assert_eq!(after.events, report.events);
        assert_eq!(after.current_objects.items[0].locations.total, 2);
    }

    #[test]
    fn operation_writer_rejects_unbounded_or_untyped_facts_before_mutation() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        let valid = OperationEventRecord::new("authority:1:2", OperationPhase::Decided);
        for case in 0..9 {
            let mut record = valid.clone();
            match case {
                0 => record.operation_id = "-".to_owned(),
                1 => record.operation_id = "x".repeat(MAX_OPERATION_ID_BYTES + 1),
                2 => record.request_id = Some("request\nsecret".to_owned()),
                3 => record.reason_code = Some("private data in reason".to_owned()),
                4 => record.worker_id = Some("/private/worker".to_owned()),
                5 => record.action_key = Some("ab".repeat(32)),
                6 => record.action_key = Some(format!("{ACTION_DOMAIN}:{}", "AB".repeat(32))),
                7 => record.manifest_key = Some(key()),
                8 => record.schema_version = 2,
                _ => unreachable!(),
            }
            assert!(
                record_operation_event(&mut store, case, &record).is_err(),
                "case {case}"
            );
        }
        assert_eq!(
            store
                .query("SELECT COUNT(*) FROM decision_receipts", &[])
                .unwrap(),
            vec![vec![crate::metadata_store::SqlValue::Int(0)]]
        );
        record_operation_event(&mut store, 10, &valid).unwrap();
    }

    #[test]
    fn optional_operation_writer_refuses_contention_and_restores_the_core_timeout() {
        let (directory, connection) = database();
        drop(connection);
        let path = directory.path().join("meta.sqlite");
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        // Cover the supported rollback-journal fallback too. An exclusive
        // writer blocks the receipt's initial read here, so an unchanged busy
        // timeout would stall this optional history call for thirty seconds.
        assert_eq!(
            store
                .engine_mut()
                .query("PRAGMA journal_mode=DELETE", &[])
                .unwrap(),
            vec![vec![SqlValue::Text("delete".to_owned())]]
        );
        store
            .engine_mut()
            .query("PRAGMA busy_timeout=30000", &[])
            .unwrap();
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let record = OperationEventRecord::new("authority:nonwaiting:1", OperationPhase::Admitted);
        let started = std::time::Instant::now();
        assert!(matches!(
            try_record_operation_event(&mut store, 1, &record),
            Err(StoreError::Backend(_))
        ));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "optional operation history waited on a contending metadata writer"
        );
        let expected_timeout = vec![vec![SqlValue::Int(30_000)]];
        assert_eq!(
            store
                .engine_mut()
                .query("PRAGMA busy_timeout", &[])
                .unwrap(),
            expected_timeout
        );
        blocker.execute_batch("ROLLBACK").unwrap();

        // A refused append leaves no open transaction and is safe to retry
        // later. Success, append conflict and validation error all restore the
        // same timeout; the production edge itself does not retry history.
        try_record_operation_event(&mut store, 1, &record).unwrap();
        let mut conflicting = record.clone();
        conflicting.outcome = Some("different".to_owned());
        assert!(matches!(
            try_record_operation_event(&mut store, 1, &conflicting),
            Err(StoreError::AppendConflict(_))
        ));
        let mut invalid = record;
        invalid.schema_version += 1;
        assert!(try_record_operation_event(&mut store, 2, &invalid).is_err());
        assert_eq!(
            store
                .engine_mut()
                .query("PRAGMA busy_timeout", &[])
                .unwrap(),
            expected_timeout
        );
        assert_eq!(
            store
                .query("SELECT COUNT(*) FROM decision_receipts", &[])
                .unwrap(),
            vec![vec![SqlValue::Int(1)]]
        );
    }

    #[test]
    fn operation_reader_rejects_wrong_identity_phase_version_and_extra_payload() {
        let operation_id = "authority:1:3";
        let valid = OperationEventRecord::new(operation_id, OperationPhase::Decided);
        let encoded = encode_operation_event(&valid).unwrap();
        for (phase, payload) in [
            ("terminal", encoded.clone()),
            ("decided", encoded.replace(operation_id, "authority:1:4")),
            (
                "decided",
                encoded.replace("schema_version=1", "schema_version=2"),
            ),
            ("decided", format!("{encoded}argv=private-command\n")),
            (
                "decided",
                encoded.replace("outcome=-", "worker_id=unexpected"),
            ),
            (
                "decided",
                encoded.replace("scheduler_wait_us=-", "scheduler_wait_us=-2"),
            ),
            (
                "decided",
                encoded.replace("compiler_skip_authorized=-", "compiler_skip_authorized=yes"),
            ),
        ] {
            let (directory, connection) = database();
            connection
                .execute(
                    "INSERT INTO decision_receipts VALUES (?1, ?2, 1, ?3, ?4)",
                    params![OPERATION_RECEIPT_KIND, operation_id, phase, payload],
                )
                .unwrap();
            let newer = OperationEventRecord::new("authority:1:5", OperationPhase::Admitted);
            insert_operation_event(&connection, 2, &newer);
            assert!(recent_operations(&directory.path().join("meta.sqlite"), 1).is_err());
            assert!(
                inspect_operation(&directory.path().join("meta.sqlite"), operation_id, 1).is_err()
            );
        }
    }

    #[test]
    fn operation_reader_rejects_future_versions_even_beyond_the_event_window() {
        let operation_id = "authority:1:3";
        let record = OperationEventRecord::new(operation_id, OperationPhase::Admitted);
        for kind in [
            OPERATION_RECEIPT_KIND,
            "rabs-operation-event-v0",
            "rabs-operation-event-v2",
        ] {
            let (directory, connection) = database();
            insert_operation_event(&connection, 1, &record);
            connection
                .execute(
                    "INSERT INTO decision_receipts VALUES (?1, ?2, 2, 'admitted', ?3)",
                    params![
                        kind,
                        operation_id,
                        encode_operation_event(&record)
                            .unwrap()
                            .replace("schema_version=1", "schema_version=2")
                    ],
                )
                .unwrap();
            assert!(recent_operations(&directory.path().join("meta.sqlite"), 1).is_err());
            assert!(
                inspect_operation(&directory.path().join("meta.sqlite"), operation_id, 1).is_err()
            );
        }
    }

    #[test]
    fn operation_event_and_reference_bounds_preserve_totals_and_sequence_order() {
        let (directory, connection) = database();
        let operation_id = "authority:1:5";
        for seq in (1..=OPERATION_EVENT_MAX_LIMIT as u64 + 1).rev() {
            let mut record = OperationEventRecord::new(operation_id, OperationPhase::Decided);
            record.action_key = Some(format!("{ACTION_DOMAIN}:{seq:064x}"));
            record.manifest_key = Some(format!(
                "{}:{seq:064x}",
                crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN
            ));
            insert_operation_event(&connection, seq, &record);
        }
        let path = directory.path().join("meta.sqlite");
        let first = inspect_operation(&path, operation_id, 1).unwrap();
        assert_eq!(first.total_events, OPERATION_EVENT_MAX_LIMIT as u64 + 1);
        assert!(first.truncated);
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.events[0].seq, 1);
        assert_eq!(first.current_actions.total, 1);
        assert_eq!(first.current_objects.total, 1);
        let bounded = inspect_operation(&path, operation_id, OPERATION_EVENT_MAX_LIMIT).unwrap();
        assert_eq!(bounded.total_events, first.total_events);
        assert!(bounded.truncated);
        assert_eq!(bounded.events.len(), OPERATION_EVENT_MAX_LIMIT);
        assert_eq!(
            bounded.events.last().unwrap().seq,
            OPERATION_EVENT_MAX_LIMIT as u64
        );
        assert_eq!(
            bounded.current_actions.total,
            OPERATION_EVENT_MAX_LIMIT as u64
        );
        assert_eq!(bounded.current_actions.items.len(), INSPECTION_ROW_LIMIT);
        assert!(bounded.current_actions.truncated);
        assert_eq!(
            bounded.current_objects.total,
            OPERATION_EVENT_MAX_LIMIT as u64
        );
        assert_eq!(bounded.current_objects.items.len(), INSPECTION_ROW_LIMIT);
        assert!(bounded.current_objects.truncated);
        assert!(
            bounded
                .current_actions
                .items
                .iter()
                .all(|action| !action.observed)
        );
        assert!(
            bounded
                .current_objects
                .items
                .iter()
                .all(|object| object.logical_size.is_none())
        );
    }

    #[test]
    fn operation_object_locations_children_and_quarantine_are_current_bounded_facts() {
        let (directory, connection) = database();
        let object_key = format!(
            "{}:{}",
            crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
            "2a".repeat(32)
        );
        let mut record = OperationEventRecord::new("authority:1:6", OperationPhase::Terminal);
        record.manifest_key = Some(object_key.clone());
        record.outcome = Some("unknown".to_owned());
        insert_operation_event(&connection, 1, &record);
        connection
            .execute(
                "INSERT INTO objects VALUES (?1, 'sha256-v1', ?2, ?3, 123)",
                params![
                    object_key,
                    crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
                    [42_u8; 32].as_slice()
                ],
            )
            .unwrap();
        for number in 0..=INSPECTION_ROW_LIMIT {
            connection
                .execute(
                    "INSERT INTO object_locations (object_key, store_path, verified_seq, encoding, quarantined, durable) \
                     VALUES (?1, ?2, 2, 'raw-v1', 0, 1)",
                    params![object_key, format!("blobs/location-{number:03}")],
                )
                .unwrap();
            for kind in ["output", "retention"] {
                connection
                    .execute(
                        "INSERT INTO object_edges VALUES (?1, ?2, ?3)",
                        params![
                            object_key,
                            format!(
                                "{}:{number:064x}",
                                crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN
                            ),
                            kind
                        ],
                    )
                    .unwrap();
            }
        }
        connection
            .execute(
                "INSERT INTO quarantines (scope, subject, reason) \
                 VALUES ('logical-object', ?1, 'incident')",
                [&object_key],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO quarantines (scope, subject, reason) \
                 VALUES ('location', 'blobs/location-000', 'bad-copy')",
                [],
            )
            .unwrap();
        let report = inspect_operation(
            &directory.path().join("meta.sqlite"),
            &record.operation_id,
            1,
        )
        .unwrap();
        assert_eq!(report.events[0].record, record);
        let object = &report.current_objects.items[0];
        assert_eq!(object.logical_size, Some(123));
        assert!(object.quarantined);
        assert_eq!(object.locations.total, INSPECTION_ROW_LIMIT as u64 + 1);
        assert_eq!(object.locations.items.len(), INSPECTION_ROW_LIMIT);
        assert!(object.locations.truncated);
        assert!(object.locations.items[0].quarantined);
        assert!(!object.locations.items[1].quarantined);
        assert_eq!(object.children.total, INSPECTION_ROW_LIMIT as u64 + 1);
        assert_eq!(object.children.items.len(), INSPECTION_ROW_LIMIT);
        assert!(object.children.truncated);
        assert!(report.events[0].record.materialization_succeeded.is_none());
    }

    #[test]
    fn operation_history_and_linked_actions_share_one_wal_snapshot() {
        let (directory, writer) = database();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        let mut admitted = OperationEventRecord::new("authority:1:7", OperationPhase::Admitted);
        admitted.action_key = Some(key());
        insert_operation_event(&writer, 1, &admitted);
        let path = directory.path().join("meta.sqlite");
        let (mut reader, _guard) = inspection_connection(&path).unwrap();
        let transaction = reader
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .unwrap();
        let before =
            inspect_operation_snapshot(&transaction, &admitted.operation_id, 32, SCHEMA_VERSION)
                .unwrap();
        assert_eq!(before.total_events, 1);
        assert!(!before.current_actions.items[0].observed);

        insert_entry(&writer);
        let mut terminal = admitted.clone();
        terminal.phase = OperationPhase::Terminal;
        terminal.outcome = Some("executed".to_owned());
        insert_operation_event(&writer, 2, &terminal);
        let same =
            inspect_operation_snapshot(&transaction, &admitted.operation_id, 32, SCHEMA_VERSION)
                .unwrap();
        assert_eq!(same, before);
        transaction.commit().unwrap();
        drop(reader);
        drop(writer);

        let snapshot_files = || {
            let mut files = BTreeSet::new();
            for entry in std::fs::read_dir(directory.path()).unwrap() {
                let entry = entry.unwrap();
                files.insert((entry.file_name(), std::fs::read(entry.path()).unwrap()));
            }
            files
        };
        let files_before = snapshot_files();
        let after = inspect_operation(&path, &admitted.operation_id, 32).unwrap();
        assert_eq!(after.total_events, 2);
        assert!(after.current_actions.items[0].observed);
        assert_eq!(after.events[1].record, terminal);
        assert_eq!(snapshot_files(), files_before);
    }

    fn inspect(directory: &tempfile::TempDir) -> ActionInspection {
        inspect_action(&directory.path().join("meta.sqlite"), &key()).unwrap()
    }

    fn insert_entry(connection: &Connection) {
        connection
            .execute(
                "INSERT INTO action_entries VALUES (?1, 'sha256-v1', ?2, ?3, 3, 4)",
                params![key(), ACTION_DOMAIN, [0xab_u8; 32].as_slice()],
            )
            .unwrap();
    }

    fn insert_publication(connection: &Connection) {
        connection
            .execute(
                "INSERT INTO action_publications VALUES \
                 (?1, 'sha256-v1', 'rabs.action-descriptor.sha256.v1', ?2, \
                 'sha256-v1', 'rabs.manifest.sha256.v1', ?3, ?4, ?5, 'success', ?6)",
                params![
                    key(),
                    [1_u8; 32].as_slice(),
                    [2_u8; 32].as_slice(),
                    format!("{:032x}", 1),
                    format!("{:032x}", 2),
                    format!("{:032x}", 3),
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO action_attempts (id_hex, id, generation_hex, worker, seq) \
                 VALUES (?1, ?2, ?3, 'worker-east', 1)",
                params![
                    format!("{:032x}", 2),
                    2_u128.to_be_bytes().as_slice(),
                    format!("{:032x}", 1),
                ],
            )
            .unwrap();
    }

    #[test]
    fn missing_database_is_not_created_and_invalid_key_precedes_open() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.sqlite");
        assert!(matches!(
            inspect_action(&missing, "bad-key"),
            Err(InspectionError::InvalidActionKey)
        ));
        assert!(matches!(
            inspect_action(&missing, &key()),
            Err(InspectionError::Database(_))
        ));
        for (prior, current) in [("bad-key".to_owned(), key()), (key(), "bad-key".to_owned())] {
            assert!(matches!(
                inspect_action_pair(&missing, &prior, &current),
                Err(InspectionError::InvalidActionKey)
            ));
        }
        assert!(matches!(
            inspect_action_pair(&missing, &key(), &key()),
            Err(InspectionError::Database(_))
        ));
        assert!(!missing.exists());
    }

    #[test]
    fn accepts_only_action_domain_and_exact_hex_and_normalizes_case() {
        let (directory, _) = database();
        insert_entry(&Connection::open(directory.path().join("meta.sqlite")).unwrap());
        let inspection =
            inspect_action(&directory.path().join("meta.sqlite"), &"AB".repeat(32)).unwrap();
        assert_eq!(inspection.action_key, key());
        assert!(inspection.entry.is_some());
        for invalid in [
            format!("rabs.object.sha256.v1:{}", "ab".repeat(32)),
            format!("{} ", key()),
            format!(" {}", key()),
            "ab".repeat(31),
            "gg".repeat(32),
            format!("{}:extra", key()),
        ] {
            assert!(matches!(
                inspect_action(&directory.path().join("meta.sqlite"), &invalid),
                Err(InspectionError::InvalidActionKey)
            ));
        }
    }

    #[test]
    fn schema_mismatch_and_uninitialized_database_are_never_migrated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("meta.sqlite");
        let connection = Connection::open(&path).unwrap();
        assert!(matches!(
            inspect_action(&path, &key()),
            Err(InspectionError::UnsupportedSchema { found: None, .. })
        ));
        connection
            .execute_batch("CREATE TABLE schema_epochs (version INTEGER PRIMARY KEY, applied_seq INTEGER NOT NULL)")
            .unwrap();
        for version in [
            1,
            i64::from(LEGACY_SCHEMA_VERSION) - 1,
            i64::from(SCHEMA_VERSION) + 1,
        ] {
            connection.execute("DELETE FROM schema_epochs", []).unwrap();
            connection
                .execute("INSERT INTO schema_epochs VALUES (?1, 0)", [version])
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            assert!(matches!(
                inspect_action(&path, &key()),
                Err(InspectionError::UnsupportedSchema { found: Some(found), .. }) if found == version
            ));
            assert!(matches!(
                inspect_action_pair(&path, &key(), &key()),
                Err(InspectionError::UnsupportedSchema { found: Some(found), .. }) if found == version
            ));
            assert_eq!(before, std::fs::read(&path).unwrap());
            let tables: i64 = connection
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = 'table'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(tables, 1);
        }
    }

    #[test]
    fn schema_26_remains_inspectable_and_legacy_repair_needs_fresh_verification() {
        use crate::digest_set::{DigestRequest, digest_set};
        use crate::metadata_store::{
            QuarantineScope, RabsMetadataStore, RusqliteEngine, SqlMetadataStore, StoreError,
            digest_key,
        };
        let (directory, connection) = database_at_version(HEADER_SCHEMA_VERSION);
        let bytes = b"restored legacy replica";
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let replica = directory.path().join("replica");
        std::fs::write(&replica, bytes).unwrap();
        let path = replica.to_str().unwrap();
        connection.execute(
            "INSERT INTO object_locations (object_key, store_path, encoding, quarantined, durable) \
             VALUES (?1, ?2, 'raw-v1', 1, 1)",
            params![digest_key(&object), path],
        ).unwrap();
        connection
            .execute(
                "INSERT INTO quarantines VALUES ('location', ?1, 'scrub-checksum-mismatch')",
                [path],
            )
            .unwrap();
        connection.execute(
            "INSERT INTO decision_receipts VALUES ('rabs-quarantine-repair-v1', ?1, 1, 'old', 'legacy')",
            [path],
        ).unwrap();
        assert_eq!(inspect(&directory).schema_version, HEADER_SCHEMA_VERSION);
        drop(connection);
        let db = directory.path().join("meta.sqlite");
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&db).unwrap()).unwrap();
        let scope = QuarantineScope::Location;
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(
            store.release_quarantine_with_receipt(scope, path, "old", 2),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert!(!store.object_located(&object).unwrap());
        let proof = store.verify_quarantine_repair(scope, path).unwrap();
        assert!(
            store
                .release_quarantine_with_receipt(scope, path, &proof, 2)
                .unwrap()
        );
        assert!(store.object_located(&object).unwrap());
        let history = store
            .query(
                "SELECT decision FROM decision_receipts WHERE kind = 'rabs-quarantine-repair-v1'",
                &[],
            )
            .unwrap();
        assert_eq!(
            history,
            vec![vec![crate::metadata_store::SqlValue::Text("old".into())]]
        );
    }

    #[test]
    fn schema_25_inspection_neither_infers_headers_nor_migrates_the_store() {
        let (directory, connection) = database_at_version(LEGACY_SCHEMA_VERSION);
        insert_entry(&connection);
        connection
            .execute(
                "INSERT INTO key_breakdowns VALUES (?1, 'toolchain', 'sha256-v1', 'rabs.toolchain.v1', ?2)",
                params![key(), [7_u8; 32].as_slice()],
            )
            .unwrap();
        let path = directory.path().join("meta.sqlite");
        let before = std::fs::read(&path).unwrap();
        let single = inspect(&directory);
        assert_eq!(single.schema_version, LEGACY_SCHEMA_VERSION);
        assert!(single.observed);
        assert!(single.entry.is_some());
        assert!(single.breakdown_header.is_none());
        assert_eq!(single.breakdown.items.len(), 1);
        let (prior, current) = inspect_action_pair(&path, &key(), &"cd".repeat(32)).unwrap();
        assert_eq!(prior, single);
        assert_eq!(current.schema_version, LEGACY_SCHEMA_VERSION);
        assert!(!current.observed);
        assert!(current.breakdown_header.is_none());
        assert_eq!(before, std::fs::read(&path).unwrap());
        let header_table: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'action_key_headers')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!header_table);
        let version: u32 = connection
            .query_row("SELECT MAX(version) FROM schema_epochs", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, LEGACY_SCHEMA_VERSION);
    }

    #[test]
    fn recorded_header_is_observed_before_execution_without_inventing_components() {
        let (directory, connection) = database();
        connection
            .execute(
                "INSERT INTO action_key_headers VALUES (?1, ?2, 0, 3)",
                params![key(), u32::MAX],
            )
            .unwrap();
        let inspection = inspect(&directory);
        assert_eq!(inspection.schema_version, SCHEMA_VERSION);
        assert!(inspection.observed);
        assert!(inspection.entry.is_none());
        assert!(inspection.publication.is_none());
        assert_eq!(
            inspection.breakdown_header,
            Some(BreakdownHeaderInspection {
                key_epoch: u32::MAX,
                projection_epoch: 0,
                action_class_tag: 3,
            })
        );
        assert!(inspection.breakdown.items.is_empty());
    }

    #[test]
    fn pair_preserves_requested_order_normalizes_keys_and_keeps_unknown_separate() {
        let (directory, connection) = database();
        let second = format!("{ACTION_DOMAIN}:{}", "cd".repeat(32));
        for (action, epoch) in [(key(), 7), (second.clone(), 8)] {
            connection
                .execute(
                    "INSERT INTO action_key_headers VALUES (?1, ?2, 1, 2)",
                    params![action, epoch],
                )
                .unwrap();
        }
        let path = directory.path().join("meta.sqlite");
        let (prior, current) = inspect_action_pair(&path, &"CD".repeat(32), &key()).unwrap();
        assert_eq!(prior.action_key, second);
        assert_eq!(prior.breakdown_header.unwrap().key_epoch, 8);
        assert_eq!(current.action_key, key());
        assert_eq!(current.breakdown_header.as_ref().unwrap().key_epoch, 7);
        let (same_prior, same_current) = inspect_action_pair(&path, &key(), &key()).unwrap();
        assert_eq!(same_prior, current);
        assert_eq!(same_current, current);
        let (known, unknown) = inspect_action_pair(&path, &key(), &"ef".repeat(32)).unwrap();
        assert!(known.observed);
        assert!(!unknown.observed);
        assert!(unknown.breakdown_header.is_none());
    }

    #[test]
    fn malformed_header_integers_fail_single_and_pair_inspection() {
        let (directory, connection) = database();
        let path = directory.path().join("meta.sqlite");
        for field in ["key_epoch", "projection_epoch", "action_class_tag"] {
            for value in ["-1", "4294967296", "'invalid'", "1.5"] {
                connection
                    .execute(
                        "INSERT OR REPLACE INTO action_key_headers VALUES (?1, 1, 1, 1)",
                        [key()],
                    )
                    .unwrap();
                connection
                    .execute_batch(&format!("UPDATE action_key_headers SET {field} = {value}"))
                    .unwrap();
                assert!(
                    matches!(
                        inspect_action(&path, &key()),
                        Err(InspectionError::InvalidMetadata(_))
                    ),
                    "{field}={value}",
                );
                assert!(
                    matches!(
                        inspect_action_pair(&path, &"cd".repeat(32), &key()),
                        Err(InspectionError::InvalidMetadata(_))
                    ),
                    "{field}={value}",
                );
            }
        }
    }

    #[test]
    fn unknown_action_and_receipt_without_entry_are_distinct() {
        let (directory, connection) = database();
        let unknown = inspect(&directory);
        assert!(!unknown.observed);
        assert!(unknown.entry.is_none());
        assert!(unknown.breakdown_header.is_none());
        assert!(unknown.breakdown.items.is_empty());
        assert!(!unknown.breakdown.truncated);
        connection
            .execute(
                "INSERT INTO decision_receipts VALUES (?1, ?2, 0, 'rustc-test-class', 'descriptor class')",
                params!["rabs-live-action-class-v1", key()],
            )
            .unwrap();
        let admitted = inspect(&directory);
        assert!(admitted.observed);
        assert!(admitted.entry.is_none());
        assert!(admitted.breakdown_header.is_none());
        assert_eq!(admitted.runtime_class.as_deref(), Some("rustc-test-class"));
    }

    #[test]
    fn ledger_only_action_is_observed_and_uses_latest_version() {
        let (directory, connection) = database();
        for (version, sequence) in [(1, 100), (3, 300), (2, 400)] {
            connection
                .execute(
                    "INSERT INTO action_trust_evaluations VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        key(),
                        version,
                        format!("state-{version}"),
                        format!("reason-{version}"),
                        sequence,
                    ],
                )
                .unwrap();
        }
        let inspection = inspect(&directory);
        assert!(inspection.observed);
        assert!(inspection.entry.is_none());
        assert!(inspection.legacy_trust.is_none());
        assert_eq!(
            inspection.trust_evaluation,
            Some(TrustEvaluationInspection {
                version: 3,
                state: "state-3".into(),
                reason: "reason-3".into(),
                evaluated_seq: 300,
            })
        );
    }

    #[test]
    fn live_evaluation_is_separate_from_stale_legacy_trust() {
        let (directory, connection) = database();
        connection
            .execute(
                "INSERT INTO trust_states VALUES (?1, 'legacy-accepted', 'old mutable state')",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO action_trust_evaluations VALUES (?1, 7, 'live-refused', 'new evaluation', 99)",
                [key()],
            )
            .unwrap();
        let inspection = inspect(&directory);
        assert_eq!(inspection.trust_evaluation.unwrap().state, "live-refused");
        assert_eq!(inspection.legacy_trust.unwrap().state, "legacy-accepted");
    }

    #[test]
    fn publication_survives_recorded_blocking_and_dangling_quarantine() {
        let (directory, connection) = database();
        insert_entry(&connection);
        insert_publication(&connection);
        connection
            .execute(
                "INSERT INTO action_serving_states \
                 (action_key, disposition, version, state_revision, authority_key, \
                 evaluated_at_micros, max_age_micros, clock_uncertainty_micros, clock_epoch) \
                 VALUES (?1, 'quarantined', 7, 8, 'authority-one', 100, 500, 3, 9)",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO trust_states VALUES (?1, 'refused', 'comparison failed')",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO quarantines (scope, subject, reason) VALUES ('action-entry', ?1, 'canonical divergence')",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO serving_blocking_quarantines VALUES (?1, 'action-entry', ?1), \
                 (?1, 'object', 'missing-referenced-object')",
                [key()],
            )
            .unwrap();
        let before = std::fs::read(directory.path().join("meta.sqlite")).unwrap();
        let inspection = inspect(&directory);
        assert_eq!(
            before,
            std::fs::read(directory.path().join("meta.sqlite")).unwrap()
        );
        assert_eq!(inspection.entry.unwrap().key_epoch, 3);
        let publication = inspection.publication.unwrap();
        assert_eq!(publication.result_kind, "success");
        assert_eq!(publication.winner_worker.as_deref(), Some("worker-east"));
        assert_eq!(publication.winner_generation, format!("{:032x}", 1));
        assert_eq!(publication.winner_attempt, format!("{:032x}", 2));
        assert_eq!(publication.pin_id, format!("{:032x}", 3));
        assert_eq!(
            publication.manifest,
            format!("rabs.manifest.sha256.v1:{}", "02".repeat(32))
        );
        let serving = inspection.serving.unwrap();
        assert_eq!(serving.disposition, "quarantined");
        assert_eq!(serving.version, 7);
        assert_eq!(serving.state_revision, 8);
        assert_eq!(serving.max_age_micros, Some(500));
        assert_eq!(serving.clock_epoch, 9);
        assert_eq!(inspection.legacy_trust.unwrap().reason, "comparison failed");
        assert_eq!(
            inspection.action_quarantine.as_deref(),
            Some("canonical divergence")
        );
        assert_eq!(inspection.blocking_quarantines.items.len(), 2);
        assert_eq!(
            inspection.blocking_quarantines.items[0].reason.as_deref(),
            Some("canonical divergence")
        );
        assert!(inspection.blocking_quarantines.items[1].reason.is_none());
    }

    #[test]
    fn observable_only_incident_is_reported_despite_servable_record() {
        let (directory, connection) = database();
        connection
            .execute(
                "INSERT INTO action_serving_states (action_key, disposition, version) VALUES (?1, 'servable', 1)",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO divergence_incidents VALUES \
                 (?1, 1, 'observable-only', 'committed', 'candidate', 'evidence', 'pin', 'generation', 'attempt', 'stdout mismatch')",
                [key()],
            )
            .unwrap();
        let inspection = inspect(&directory);
        assert!(inspection.observed);
        assert!(inspection.has_unresolved_divergence);
        assert!(inspection.action_quarantine.is_none());
        assert_eq!(inspection.serving.unwrap().disposition, "servable");
    }

    #[test]
    fn per_action_lists_are_ordered_and_have_explicit_truncation() {
        let (directory, connection) = database();
        for index in (0..=INSPECTION_ROW_LIMIT).rev() {
            connection
                .execute(
                    "INSERT INTO key_breakdowns VALUES (?1, ?2, 'sha256-v1', 'rabs.component.sha256.v1', ?3)",
                    params![key(), format!("component-{index:03}"), [index as u8; 32].as_slice()],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO serving_blocking_quarantines VALUES (?1, 'object', ?2)",
                    params![key(), format!("object-{index:03}")],
                )
                .unwrap();
        }
        let inspection = inspect(&directory);
        assert!(inspection.observed);
        assert_eq!(inspection.breakdown.items.len(), INSPECTION_ROW_LIMIT);
        assert!(inspection.breakdown.truncated);
        assert_eq!(inspection.breakdown.items[0].component, "component-000");
        assert_eq!(inspection.breakdown.items[63].component, "component-063");
        assert_eq!(inspection.breakdown.items[0].digest_hex, "00".repeat(32));
        assert_eq!(
            inspection.blocking_quarantines.items.len(),
            INSPECTION_ROW_LIMIT
        );
        assert!(inspection.blocking_quarantines.truncated);
        connection
            .execute(
                "DELETE FROM key_breakdowns WHERE component = 'component-064'",
                [],
            )
            .unwrap();
        assert!(!inspect(&directory).breakdown.truncated);
    }

    #[test]
    fn malformed_digest_epoch_identifier_and_oversized_text_fail_explicitly() {
        let (directory, connection) = database();
        insert_entry(&connection);
        for mutation in [
            "UPDATE action_entries SET bytes = zeroblob(31)",
            "UPDATE action_entries SET bytes = zeroblob(32)",
            "UPDATE action_entries SET key_epoch = -1",
            "UPDATE action_entries SET key_epoch = 4294967296",
            "UPDATE action_entries SET projection_epoch = 'invalid'",
            "UPDATE action_entries SET algo = 'unknown'",
        ] {
            connection.execute_batch(mutation).unwrap();
            assert!(matches!(
                inspect_action(&directory.path().join("meta.sqlite"), &key()),
                Err(InspectionError::InvalidMetadata(_))
            ));
            connection
                .execute("DELETE FROM action_entries", [])
                .unwrap();
            insert_entry(&connection);
        }
        insert_publication(&connection);
        connection
            .execute(
                "UPDATE action_publications SET winner_attempt_hex = 'bad'",
                [],
            )
            .unwrap();
        assert!(matches!(
            inspect_action(&directory.path().join("meta.sqlite"), &key()),
            Err(InspectionError::InvalidMetadata(_))
        ));
        connection
            .execute("DELETE FROM action_publications", [])
            .unwrap();
        connection
            .execute(
                "INSERT INTO trust_states VALUES (?1, 'refused', ?2)",
                params![key(), "x".repeat(MAX_TEXT_BYTES + 1)],
            )
            .unwrap();
        assert!(matches!(
            inspect_action(&directory.path().join("meta.sqlite"), &key()),
            Err(InspectionError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn winning_worker_is_not_attributed_across_generations() {
        let (directory, connection) = database();
        insert_publication(&connection);
        connection
            .execute(
                "UPDATE action_attempts SET generation_hex = ?1",
                [format!("{:032x}", 99)],
            )
            .unwrap();
        assert!(matches!(
            inspect_action(&directory.path().join("meta.sqlite"), &key()),
            Err(InspectionError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn wal_writer_cannot_mix_sections_of_an_inspection_snapshot() {
        let (directory, writer) = database();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        insert_entry(&writer);
        writer
            .execute(
                "INSERT INTO action_trust_evaluations VALUES (?1, 1, 'pending', 'before write', 10)",
                [key()],
            )
            .unwrap();
        let path = directory.path().join("meta.sqlite");
        let mut reader =
            Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let transaction = reader
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .unwrap();
        // The real schema read pins the same snapshot as the public opener.
        let version = inspect_schema(&transaction).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        insert_publication(&writer);
        writer
            .execute(
                "INSERT INTO action_trust_evaluations VALUES (?1, 2, 'verified', 'after write', 20)",
                [key()],
            )
            .unwrap();
        writer.execute_batch("COMMIT").unwrap();
        let before = inspect_snapshot(&transaction, key(), version).unwrap();
        assert!(before.publication.is_none());
        assert_eq!(before.trust_evaluation.unwrap().reason, "before write");
        transaction.commit().unwrap();
        let after = inspect(&directory);
        assert!(after.publication.is_some());
        assert_eq!(after.trust_evaluation.unwrap().reason, "after write");
    }

    #[test]
    fn wal_writer_cannot_mix_headers_or_components_between_paired_actions() {
        let (directory, writer) = database();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        let second = format!("{ACTION_DOMAIN}:{}", "cd".repeat(32));
        for action in [key(), second.clone()] {
            writer
                .execute(
                    "INSERT INTO action_key_headers VALUES (?1, 1, 2, 3)",
                    [&action],
                )
                .unwrap();
            writer
                .execute(
                    "INSERT INTO key_breakdowns VALUES (?1, 'toolchain', 'sha256-v1', 'rabs.toolchain.v1', ?2)",
                    params![action, [1_u8; 32].as_slice()],
                )
                .unwrap();
        }
        let path = directory.path().join("meta.sqlite");
        let before = with_snapshot(&path, |transaction, version| {
            // A real schema read has already pinned the public opener's
            // snapshot. Read one action, commit both changes through another
            // WAL connection, then exercise the same paired reader used by the
            // public API. No section may borrow the committed newer rows.
            let first = inspect_snapshot(transaction, key(), version)?;
            writer.execute_batch("BEGIN IMMEDIATE")?;
            writer.execute("UPDATE action_key_headers SET key_epoch = 9", [])?;
            writer.execute(
                "UPDATE key_breakdowns SET bytes = ?1",
                [[9_u8; 32].as_slice()],
            )?;
            writer.execute_batch("COMMIT")?;
            let pair = inspect_pair_snapshot(transaction, key(), second.clone(), version)?;
            assert_eq!(first, pair.0);
            Ok(pair)
        })
        .unwrap();
        for action in [&before.0, &before.1] {
            assert_eq!(action.breakdown_header.as_ref().unwrap().key_epoch, 1);
            assert_eq!(action.breakdown.items[0].digest_hex, "01".repeat(32));
        }
        let after = inspect_action_pair(&path, &key(), &second).unwrap();
        for action in [&after.0, &after.1] {
            assert_eq!(action.breakdown_header.as_ref().unwrap().key_epoch, 9);
            assert_eq!(action.breakdown.items[0].digest_hex, "09".repeat(32));
        }
    }

    #[test]
    fn fragmentation_window_and_telemetry_never_create_or_migrate_missing_or_legacy_dbs() {
        let missing_dir = tempfile::tempdir().unwrap();
        let missing = missing_dir.path().join("absent.sqlite");
        assert!(matches!(
            inspect_fragmentation_window(&missing, 10),
            Err(InspectionError::Database(_))
        ));
        assert!(matches!(
            inspect_cas_telemetry(&missing),
            Err(InspectionError::Database(_))
        ));
        assert!(!missing.exists());

        let (legacy_dir, legacy_conn) = database_at_version(LEGACY_SCHEMA_VERSION);
        insert_entry(&legacy_conn);
        legacy_conn
            .execute(
                "INSERT INTO key_breakdowns VALUES (?1, 'toolchain', 'sha256-v1', 'rabs.toolchain.v1', ?2)",
                params![key(), [3_u8; 32].as_slice()],
            )
            .unwrap();
        let legacy_path = legacy_dir.path().join("meta.sqlite");
        let before = std::fs::read(&legacy_path).unwrap();
        let window = inspect_fragmentation_window(&legacy_path, 10).unwrap();
        assert_eq!(window.schema_version, LEGACY_SCHEMA_VERSION);
        assert_eq!(window.total_action_entries, 1);
        assert_eq!(window.total_actions_with_breakdowns, 1);
        assert_eq!(window.sampled_actions.len(), 1);
        assert!(window.sampled_actions[0].breakdown_header.is_none());
        assert!(!window.truncated);

        let telemetry = inspect_cas_telemetry(&legacy_path).unwrap();
        assert_eq!(telemetry.schema_version, LEGACY_SCHEMA_VERSION);
        assert_eq!(telemetry.action_entries, 1);
        assert!(telemetry.action_key_headers.is_none());
        assert_eq!(telemetry.actions_with_breakdowns, 1);
        assert_eq!(before, std::fs::read(&legacy_path).unwrap());
    }

    #[test]
    fn fragmentation_window_bounds_and_telemetry_counts_are_exact() {
        let (directory, connection) = database();
        let k1 = format!("{ACTION_DOMAIN}:{}", "11".repeat(32));
        let k2 = format!("{ACTION_DOMAIN}:{}", "22".repeat(32));
        let k3 = format!("{ACTION_DOMAIN}:{}", "33".repeat(32));
        for (idx, action_key) in [&k1, &k2, &k3].into_iter().enumerate() {
            connection
                .execute(
                    "INSERT INTO action_entries VALUES (?1, 'sha256-v1', ?2, ?3, 1, 1)",
                    params![action_key, ACTION_DOMAIN, [idx as u8 + 1; 32].as_slice()],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO action_key_headers VALUES (?1, 1, 1, 2)",
                    [action_key],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO key_breakdowns VALUES (?1, 'toolchain', 'sha256-v1', 'rabs.toolchain-contract.v1', ?2)",
                    params![action_key, [idx as u8 + 10; 32].as_slice()],
                )
                .unwrap();
        }
        insert_publication(&connection);
        connection
            .execute(
                "INSERT INTO action_serving_states (action_key, disposition, version) VALUES (?1, 'servable', 1)",
                [key()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO quarantines (scope, subject, reason) VALUES ('action-entry', ?1, 'test quarantine')",
                [&k1],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO objects VALUES ('rabs.object.sha256.v1:aa', 'sha256-v1', 'rabs.object.sha256.v1', ?1, 4096)",
                [[0xaa_u8; 32].as_slice()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO object_locations (object_key, store_path, encoding, quarantined, durable) \
                 VALUES ('rabs.object.sha256.v1:aa', 'obj/aa', 'raw', 0, 1), \
                        ('rabs.object.sha256.v1:aa', 'obj/aa.bad', 'raw', 1, 0)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO pins (id_hex, id, root_key, owner, class, released) VALUES \
                 (?1, ?2, 'rabs.object.sha256.v1:aa', 'pub', 'publication', 0), \
                 (?3, ?4, 'rabs.object.sha256.v1:aa', 'old', 'publication', 1)",
                params![
                    format!("{:032x}", 10),
                    10_u128.to_be_bytes().as_slice(),
                    format!("{:032x}", 11),
                    11_u128.to_be_bytes().as_slice(),
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO gc_receipts (seq, mode, planned, reclaimed, skipped, truncated) VALUES (1, 'normal', 5, 4, 1, 0)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO decision_receipts VALUES ('rabs-live-action-class-v1', ?1, 0, 'rustc-dependency-compile', 'admitted')",
                [&k1],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO worker_capabilities VALUES ('worker-a', 'canonical'), ('worker-a', 'rlib')",
                [],
            )
            .unwrap();

        let path = directory.path().join("meta.sqlite");
        let window = inspect_fragmentation_window(&path, 2).unwrap();
        assert_eq!(window.schema_version, SCHEMA_VERSION);
        assert_eq!(window.total_action_entries, 3);
        assert_eq!(window.total_actions_with_breakdowns, 3);
        assert_eq!(window.sampled_actions.len(), 2);
        assert!(window.truncated);
        assert_eq!(window.sampled_actions[0].action_key, k1);
        assert_eq!(window.sampled_actions[1].action_key, k2);
        assert!(window.sampled_actions[0].breakdown_header.is_some());

        let telemetry = inspect_cas_telemetry(&path).unwrap();
        assert_eq!(telemetry.schema_version, SCHEMA_VERSION);
        assert_eq!(telemetry.action_entries, 3);
        assert_eq!(telemetry.action_key_headers, Some(3));
        assert_eq!(telemetry.actions_with_breakdowns, 3);
        assert_eq!(telemetry.publications_total, 1);
        assert_eq!(
            telemetry.publications_by_result_kind,
            vec![LabelCount {
                label: "success".to_owned(),
                count: 1
            }]
        );
        assert_eq!(
            telemetry.serving_states_by_disposition,
            vec![LabelCount {
                label: "servable".to_owned(),
                count: 1
            }]
        );
        assert_eq!(
            telemetry.quarantines_by_scope,
            vec![LabelCount {
                label: "action-entry".to_owned(),
                count: 1
            }]
        );
        assert_eq!(telemetry.objects_total, 1);
        assert_eq!(telemetry.objects_logical_bytes, 4096);
        assert_eq!(telemetry.object_locations_healthy, 1);
        assert_eq!(telemetry.object_locations_quarantined, 1);
        assert_eq!(telemetry.object_locations_durable, 1);
        assert_eq!(telemetry.active_pins, 1);
        assert_eq!(telemetry.released_pins, 1);
        assert_eq!(telemetry.gc_receipts_total, 1);
        assert_eq!(telemetry.gc_total_reclaimed, 4);
        assert_eq!(
            telemetry.runtime_classes,
            vec![LabelCount {
                label: "rustc-dependency-compile".to_owned(),
                count: 1
            }]
        );
        assert_eq!(telemetry.worker_capabilities_workers, 1);
    }
}
