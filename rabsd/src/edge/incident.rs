//! Live authoritative incident store, durable journal, and bundle collector (bead R008).
//!
//! Persists redaction-safe incident lifecycle events (detections, containment
//! attempts, evidence references, and recovery observations) append-only under
//! `state_dir/incidents.ndjson`, tracks monotonic daemon boot generations across
//! restarts, reuses scoped durable receipts (`shadow-receipts.ndjson`,
//! `decision-receipts.ndjson`), imports legacy v1 bundles strictly as advisory,
//! and assembles authoritative v2 [`rabs_protocol::incident_bundle::IncidentBundle`]
//! payloads without ever promoting static recommendations into confirmed actions.

use rabs_protocol::incident_bundle::{
    ActionStanding, AuthoritativeIncidentInput, BundleSchemaCompatibility, ContainmentAttempt,
    DetectionObservation, EvidenceObservation, INCIDENT_BUNDLE_SCHEMA_VERSION, IncidentBundle,
    IncidentClass, RecoveryObservation, assemble_authoritative_bundle, generate_bundle,
    import_legacy_v1_bundle, sanitize_incident_identifier, sanitize_incident_text,
    validate_bundle_schema_version,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Append-only NDJSON journal of authoritative incident events and legacy imports.
pub const INCIDENTS_JOURNAL_FILE: &str = "incidents.ndjson";

/// Monotonic boot-generation counter persisted under `state_dir`.
pub const BOOT_GENERATION_FILE: &str = "incident-boot-gen";

/// Maximum incidents returned in one `incident-list` response to keep control frames bounded.
const MAX_LISTED_INCIDENTS: usize = 256;

#[derive(Debug, Clone)]
struct RecordedIncident {
    incident_id: String,
    namespace: String,
    class: IncidentClass,
    legacy_bundle: Option<IncidentBundle>,
    last_seq: u64,
    affected_build_ids: BTreeSet<String>,
    involved_request_ids: BTreeSet<u64>,
    detections: Vec<DetectionObservation>,
    containment_attempts: Vec<ContainmentAttempt>,
    evidence_refs: Vec<RecordedEvidenceRef>,
    recoveries: Vec<RecoveryObservation>,
}

#[derive(Debug, Clone)]
struct RecordedEvidenceRef {
    item_key: String,
    standing: ActionStanding,
    namespace: String,
    receipt_ref: Option<String>,
    stale_reference: bool,
    boot_generation: Option<u64>,
    stale_on_restart: bool,
    detail: String,
}

#[derive(Debug, Clone)]
struct DurableShadowReceipt {
    class: String,
    grade: String,
    key: String,
}

#[derive(Debug, Clone)]
struct DurableDecisionReceipt {
    namespace: Option<String>,
    outcome: String,
}

/// Structured automatic signal recorded by `rabsd/src/edge/server.rs` when a
/// real daemon fault occurs (protocol refusal, admission refusal, storage error).
#[derive(Debug, Clone)]
pub struct DaemonIncidentSignal {
    /// Incident class (one of the 13 registered classes).
    pub class: IncidentClass,
    /// Stable incident identifier.
    pub incident_id: String,
    /// Stable signal or reason code.
    pub signal_code: String,
    /// Summary of the observed fault (redacted before persistence).
    pub summary: String,
    /// Automatic containment action executed or attempted by the daemon.
    pub containment_action: Option<String>,
    /// True only when the daemon confirmed the containment action completed.
    pub containment_confirmed: bool,
    /// Involved request/connection IDs.
    pub involved_request_ids: Vec<u64>,
}

/// Authoritative incident store owned by `rabsd` (or opened read-only offline).
#[derive(Debug)]
pub struct IncidentStore {
    state_dir: PathBuf,
    journal_path: PathBuf,
    boot_generation: u64,
    process_identity: String,
    home_dir: Option<String>,
    read_only: bool,
    next_seq: u64,
    incidents: BTreeMap<String, RecordedIncident>,
    corrupt_journal_lines: Vec<usize>,
}

impl IncidentStore {
    /// Open the durable incident store for a live `rabsd` process, advancing
    /// the monotonic boot generation and replaying `incidents.ndjson`.
    pub fn open(state_dir: &Path, process_label: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let boot_generation = advance_boot_generation(state_dir)?;
        let process_identity = format!(
            "{}@pid:{}/gen:{boot_generation}",
            sanitize_incident_identifier(process_label, None),
            std::process::id()
        );
        Self::load(state_dir, boot_generation, process_identity, false)
    }

    /// Open the durable incident store read-only for offline CLI inspection
    /// without advancing `boot_generation` or mutating `state_dir`.
    pub fn open_read_only(state_dir: &Path) -> std::io::Result<Self> {
        let boot_generation = read_boot_generation(state_dir)?.unwrap_or(0);
        let process_identity = format!("rabsd-offline-state@gen:{boot_generation}");
        Self::load(state_dir, boot_generation, process_identity, true)
    }

    fn load(
        state_dir: &Path,
        boot_generation: u64,
        process_identity: String,
        read_only: bool,
    ) -> std::io::Result<Self> {
        let journal_path = state_dir.join(INCIDENTS_JOURNAL_FILE);
        let home_dir = std::env::var("HOME").ok();
        let mut store = Self {
            state_dir: state_dir.to_path_buf(),
            journal_path,
            boot_generation,
            process_identity,
            home_dir,
            read_only,
            next_seq: 1,
            incidents: BTreeMap::new(),
            corrupt_journal_lines: Vec::new(),
        };
        store.replay_journal()?;
        Ok(store)
    }

    /// Current live (or last persisted) daemon boot generation.
    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    /// Authoritative process identity string stamped on collected bundles.
    #[must_use]
    pub fn process_identity(&self) -> &str {
        &self.process_identity
    }

    /// 1-based line numbers in `incidents.ndjson` that failed schema/JSON validation.
    #[must_use]
    pub fn corrupt_journal_lines(&self) -> &[usize] {
        &self.corrupt_journal_lines
    }

    fn replay_journal(&mut self) -> std::io::Result<()> {
        let text = match std::fs::read_to_string(&self.journal_path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                self.corrupt_journal_lines.push(line_no);
                continue;
            };
            if self.apply_persisted_line(&value).is_err() {
                self.corrupt_journal_lines.push(line_no);
            }
        }
        Ok(())
    }

    fn apply_persisted_line(&mut self, value: &Value) -> Result<(), String> {
        let version = value
            .get("v")
            .or_else(|| value.get("schema_version"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| "missing schema version".to_owned())?;
        match validate_bundle_schema_version(version)? {
            BundleSchemaCompatibility::LegacyV1Advisory => self.apply_legacy_v1_line(value),
            BundleSchemaCompatibility::CurrentV2 => self.apply_v2_event_line(value),
        }
    }

    fn apply_legacy_v1_line(&mut self, value: &Value) -> Result<(), String> {
        let class_raw = value
            .get("class")
            .and_then(Value::as_str)
            .ok_or_else(|| "legacy v1 record missing class".to_owned())?;
        let class = IncidentClass::from_str_id(class_raw)
            .ok_or_else(|| format!("unknown incident class {class_raw}"))?;
        let seq = value
            .get("generated_at_seq")
            .or_else(|| value.get("seq"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let involved_request_ids = parse_u64_array(value.get("involved_request_ids"));
        let legacy_containment = value.get("containment_applied").and_then(Value::as_str);
        let legacy_evidence = parse_string_array(value.get("evidence_items"));
        let incident_id = value.get("incident_id").and_then(Value::as_str);
        let bundle = import_legacy_v1_bundle(
            incident_id,
            class,
            seq,
            involved_request_ids.clone(),
            legacy_containment,
            &legacy_evidence,
        );
        self.next_seq = self.next_seq.max(seq.saturating_add(1));
        let key = bundle.incident_id.clone();
        self.incidents
            .entry(key)
            .or_insert_with(|| RecordedIncident {
                incident_id: bundle.incident_id.clone(),
                namespace: bundle.namespace.clone(),
                class,
                legacy_bundle: Some(bundle),
                last_seq: seq,
                affected_build_ids: BTreeSet::new(),
                involved_request_ids: involved_request_ids.into_iter().collect(),
                detections: Vec::new(),
                containment_attempts: Vec::new(),
                evidence_refs: Vec::new(),
                recoveries: Vec::new(),
            });
        Ok(())
    }

    fn apply_v2_event_line(&mut self, value: &Value) -> Result<(), String> {
        if value.get("kind").and_then(Value::as_str) != Some("incident-event") {
            return Err("expected kind=incident-event".to_owned());
        }
        let home = self.home_dir.as_deref();
        let incident_id = non_empty_str(value, "incident_id")
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing incident_id".to_owned())?;
        let namespace = value
            .get("namespace")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let class_raw = non_empty_str(value, "class").ok_or_else(|| "missing class".to_owned())?;
        let class = IncidentClass::from_str_id(class_raw)
            .ok_or_else(|| format!("unknown incident class '{class_raw}'"))?;
        let event_kind =
            non_empty_str(value, "event_kind").ok_or_else(|| "missing event_kind".to_owned())?;
        let parsed_standing = parse_optional_standing(value)?;
        let seq = value
            .get("seq")
            .and_then(Value::as_u64)
            .unwrap_or(self.next_seq);

        // Validate event_kind, required event-specific fields, and existing incident invariants
        // BEFORE mutating self.incidents so a corrupt journal line can never insert a ghost incident.
        let builds: Vec<String> = parse_string_array(value.get("affected_build_ids"))
            .into_iter()
            .map(|b| sanitize_incident_identifier(&b, home))
            .filter(|b| !b.is_empty())
            .collect();
        let reqs = parse_u64_array(value.get("involved_request_ids"));
        let boot_generation = value.get("boot_generation").and_then(Value::as_u64);
        let detail = value
            .get("detail")
            .or_else(|| value.get("summary"))
            .and_then(Value::as_str)
            .map_or_else(String::new, |s| sanitize_incident_text(s, home));
        let receipt_ref = value
            .get("receipt_ref")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());

        let parsed_event = match event_kind {
            "detect" => {
                let event_id = value
                    .get("event_id")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_incident_identifier(s, home))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("det-{incident_id}-{seq}"));
                let signal_code = value
                    .get("signal_code")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_incident_identifier(s, home))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| class.as_str().to_owned());
                ParsedV2Event::Detect(DetectionObservation {
                    event_id,
                    seq,
                    signal_code,
                    namespace: namespace.clone(),
                    affected_build_ids: builds.clone(),
                    involved_request_ids: reqs.clone(),
                    boot_generation,
                    summary: detail,
                    occurrences: 1,
                })
            }
            "containment-attempt" => {
                let attempt_id = value
                    .get("attempt_id")
                    .or_else(|| value.get("event_id"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_incident_identifier(s, home))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("att-{incident_id}-{seq}"));
                let action = value
                    .get("action")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_incident_text(s, home))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| class.profile().containment.to_owned());
                let standing = parsed_standing.unwrap_or(ActionStanding::Attempted);
                let succeeded = value.get("succeeded").and_then(Value::as_bool);
                ParsedV2Event::Containment(ContainmentAttempt {
                    attempt_id,
                    seq,
                    action,
                    standing,
                    succeeded,
                    namespace: namespace.clone(),
                    affected_build_ids: builds.clone(),
                    receipt_ref,
                    detail,
                    occurrences: 1,
                })
            }
            "evidence" => {
                let item_key = non_empty_str(value, "item_key")
                    .map(|s| sanitize_incident_identifier(s, home))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "evidence event missing item_key".to_owned())?;
                let standing = parsed_standing.unwrap_or(ActionStanding::Attempted);
                let stale_reference = value
                    .get("stale_reference")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let stale_on_restart = value
                    .get("stale_on_restart")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                ParsedV2Event::Evidence(RecordedEvidenceRef {
                    item_key,
                    standing,
                    namespace: namespace.clone(),
                    receipt_ref,
                    stale_reference,
                    boot_generation,
                    stale_on_restart,
                    detail,
                })
            }
            "recovery" => {
                let recovery_id = value
                    .get("recovery_id")
                    .or_else(|| value.get("event_id"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_incident_identifier(s, home))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("rec-{incident_id}-{seq}"));
                let standing = parsed_standing.unwrap_or(ActionStanding::Attempted);
                ParsedV2Event::Recovery(RecoveryObservation {
                    recovery_id,
                    seq,
                    standing,
                    namespace: namespace.clone(),
                    receipt_ref,
                    detail,
                    occurrences: 1,
                })
            }
            other => return Err(format!("unknown incident event_kind '{other}'")),
        };

        if let Some(existing) = self.incidents.get(&incident_id) {
            if existing.legacy_bundle.is_some() {
                return Err(format!(
                    "incident '{incident_id}' is a legacy v1 advisory record and cannot accept v2 events"
                ));
            }
            if existing.namespace != namespace {
                return Err(format!(
                    "namespace mismatch for incident '{incident_id}': recorded '{}', got '{namespace}'",
                    existing.namespace
                ));
            }
            if existing.class != class {
                return Err(format!(
                    "class mismatch for incident '{incident_id}': recorded '{}', got '{}'",
                    existing.class.as_str(),
                    class.as_str()
                ));
            }
        }

        self.next_seq = self.next_seq.max(seq.saturating_add(1));
        let record = self
            .incidents
            .entry(incident_id.clone())
            .or_insert_with(|| RecordedIncident {
                incident_id,
                namespace,
                class,
                legacy_bundle: None,
                last_seq: seq,
                affected_build_ids: BTreeSet::new(),
                involved_request_ids: BTreeSet::new(),
                detections: Vec::new(),
                containment_attempts: Vec::new(),
                evidence_refs: Vec::new(),
                recoveries: Vec::new(),
            });
        record.last_seq = record.last_seq.max(seq);

        match parsed_event {
            ParsedV2Event::Detect(det) => {
                // Only register incident-level build/request scope on detections (so unrelated
                // containment/evidence events cannot silently widen the incident scope).
                for b in &builds {
                    record.affected_build_ids.insert(b.clone());
                }
                for r in &reqs {
                    record.involved_request_ids.insert(*r);
                }
                record.detections.push(det);
            }
            ParsedV2Event::Containment(att) => record.containment_attempts.push(att),
            ParsedV2Event::Evidence(ev) => record.evidence_refs.push(ev),
            ParsedV2Event::Recovery(rec) => record.recoveries.push(rec),
        }
        Ok(())
    }

    /// Record an authoritative incident event from the live daemon or control socket,
    /// applying A007 redaction BEFORE persisting to `incidents.ndjson`.
    pub fn record_event(&mut self, request: &Value) -> Result<Value, String> {
        if self.read_only {
            return Err("incident store is open read-only".to_owned());
        }
        let home = self.home_dir.as_deref();
        let incident_id = non_empty_str(request, "incident_id")
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "incident-record requires non-empty incident_id".to_owned())?;
        let namespace = request
            .get("namespace")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let class_raw = non_empty_str(request, "class")
            .ok_or_else(|| "incident-record requires class".to_owned())?;
        let class = IncidentClass::from_str_id(class_raw)
            .ok_or_else(|| format!("unknown incident class '{class_raw}'"))?;
        let event_kind = non_empty_str(request, "event_kind")
            .ok_or_else(|| "incident-record requires event_kind".to_owned())?;
        if !matches!(
            event_kind,
            "detect" | "containment-attempt" | "evidence" | "recovery"
        ) {
            return Err(format!("unsupported incident event_kind '{event_kind}'"));
        }
        let standing = parse_optional_standing(request)?.map(ActionStanding::as_str);
        let item_key = request
            .get("item_key")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        if event_kind == "evidence" && item_key.is_none() {
            return Err("evidence event requires non-empty item_key".to_owned());
        }

        // Pre-validate existing incident namespace/class before writing to disk.
        if let Some(existing) = self.incidents.get(&incident_id) {
            if existing.legacy_bundle.is_some() {
                return Err(format!(
                    "incident '{incident_id}' is a legacy v1 advisory record; open a new v2 incident ID"
                ));
            }
            if existing.namespace != namespace {
                return Err(format!(
                    "incident '{incident_id}' belongs to namespace '{}', not '{namespace}'",
                    existing.namespace
                ));
            }
            if existing.class != class {
                return Err(format!(
                    "incident '{incident_id}' has class '{}', not '{}'",
                    existing.class.as_str(),
                    class.as_str()
                ));
            }
        }

        let seq = self.next_seq;
        let builds: Vec<String> = parse_string_array(request.get("affected_build_ids"))
            .into_iter()
            .map(|b| sanitize_incident_identifier(&b, home))
            .filter(|b| !b.is_empty())
            .collect();
        let reqs = parse_u64_array(request.get("involved_request_ids"));
        let boot_gen = request
            .get("boot_generation")
            .and_then(Value::as_u64)
            .unwrap_or(self.boot_generation);
        let detail = request
            .get("detail")
            .or_else(|| request.get("summary"))
            .and_then(Value::as_str)
            .map_or_else(String::new, |s| sanitize_incident_text(s, home));
        let receipt_ref = request
            .get("receipt_ref")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        let event_id = request
            .get("event_id")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        let attempt_id = request
            .get("attempt_id")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        let recovery_id = request
            .get("recovery_id")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        let signal_code = request
            .get("signal_code")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_identifier(s, home))
            .filter(|s| !s.is_empty());
        let action = request
            .get("action")
            .and_then(Value::as_str)
            .map(|s| sanitize_incident_text(s, home))
            .filter(|s| !s.is_empty());
        let succeeded = request.get("succeeded").and_then(Value::as_bool);
        let stale_reference = request
            .get("stale_reference")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let stale_on_restart = request
            .get("stale_on_restart")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let record = json!({
            "v": INCIDENT_BUNDLE_SCHEMA_VERSION,
            "kind": "incident-event",
            "seq": seq,
            "incident_id": incident_id,
            "namespace": namespace,
            "class": class.as_str(),
            "event_kind": event_kind,
            "event_id": event_id,
            "attempt_id": attempt_id,
            "recovery_id": recovery_id,
            "signal_code": signal_code,
            "action": action,
            "item_key": item_key,
            "standing": standing,
            "succeeded": succeeded,
            "stale_reference": stale_reference,
            "stale_on_restart": stale_on_restart,
            "receipt_ref": receipt_ref,
            "boot_generation": boot_gen,
            "affected_build_ids": builds,
            "involved_request_ids": reqs,
            "detail": detail,
            "source_process": self.process_identity,
        });
        append_line(&self.journal_path, &record.to_string())
            .map_err(|error| format!("persist incident event: {error}"))?;
        self.apply_v2_event_line(&record)?;

        let empty_shadow = BTreeMap::new();
        let empty_decision = BTreeMap::new();
        let stored = self
            .incidents
            .get(&incident_id)
            .ok_or_else(|| format!("incident '{incident_id}' missing after record"))?;
        let bundle = self.collect_bundle_for_record(stored, &empty_shadow, &empty_decision);
        Ok(json!({
            "kind": "incident-recorded",
            "seq": seq,
            "incident_id": incident_id,
            "namespace": namespace,
            "class": class.as_str(),
            "lifecycle_state": bundle["lifecycle_state"],
            "containment_standing": bundle["containment_standing"],
            "recovery_standing": bundle["recovery_standing"],
        }))
    }

    /// Automatic hook used by `rabsd/src/edge/server.rs` when a real daemon fault
    /// occurs (protocol negotiation refusal, admission refusal, shadow write error).
    pub fn record_daemon_signal(&mut self, signal: &DaemonIncidentSignal) {
        let detect = json!({
            "incident_id": signal.incident_id,
            "namespace": "daemon-edge",
            "class": signal.class.as_str(),
            "event_kind": "detect",
            "event_id": format!("det-{}-{}", signal.incident_id, signal.signal_code),
            "signal_code": signal.signal_code,
            "involved_request_ids": signal.involved_request_ids,
            "detail": signal.summary,
        });
        let _ = self.record_event(&detect);
        if let Some(action) = signal.containment_action.as_deref() {
            let attempt = json!({
                "incident_id": signal.incident_id,
                "namespace": "daemon-edge",
                "class": signal.class.as_str(),
                "event_kind": "containment-attempt",
                "attempt_id": format!("att-{}-{}", signal.incident_id, signal.signal_code),
                "action": action,
                "standing": if signal.containment_confirmed { "confirmed" } else { "attempted" },
                "succeeded": signal.containment_confirmed,
                "detail": if signal.containment_confirmed {
                    format!("daemon enforced containment: {action}")
                } else {
                    format!("daemon attempted containment: {action}")
                },
            });
            let _ = self.record_event(&attempt);
        }
    }

    /// Collect the authoritative v2 bundle (or legacy v1 advisory import) for `incident_id`,
    /// scoped strictly to `namespace` (when supplied), reusing real durable receipts under `state_dir`.
    pub fn collect_bundle(
        &self,
        incident_id: &str,
        namespace_filter: Option<&str>,
    ) -> Result<Value, String> {
        let home = self.home_dir.as_deref();
        let clean_id = sanitize_incident_identifier(incident_id, home);
        let record = self
            .incidents
            .get(&clean_id)
            .ok_or_else(|| format!("incident '{clean_id}' not found"))?;
        if let Some(ns) = namespace_filter.filter(|s| !s.trim().is_empty()) {
            let clean_ns = sanitize_incident_identifier(ns, home);
            if record.namespace != clean_ns {
                return Err(format!(
                    "incident '{clean_id}' is not in namespace '{clean_ns}'"
                ));
            }
        }
        if record.legacy_bundle.is_some() {
            let empty_shadow = BTreeMap::new();
            let empty_decision = BTreeMap::new();
            return Ok(self.collect_bundle_for_record(record, &empty_shadow, &empty_decision));
        }

        let shadow_receipts = load_durable_shadow_receipts(&self.state_dir);
        let decision_receipts = load_durable_decision_receipts(&self.state_dir);
        Ok(self.collect_bundle_for_record(record, &shadow_receipts, &decision_receipts))
    }

    fn collect_bundle_for_record(
        &self,
        record: &RecordedIncident,
        shadow_receipts: &BTreeMap<String, DurableShadowReceipt>,
        decision_receipts: &BTreeMap<String, DurableDecisionReceipt>,
    ) -> Value {
        if let Some(legacy) = &record.legacy_bundle {
            return bundle_to_json(legacy, self.boot_generation, &self.corrupt_journal_lines);
        }

        let mut evidence_observations = Vec::new();
        for ev in &record.evidence_refs {
            let prior_gen_stale = ev.stale_on_restart
                && ev
                    .boot_generation
                    .is_some_and(|gen_id| gen_id < self.boot_generation);
            let mut stale = ev.stale_reference || prior_gen_stale;
            let (standing, detail) = match ev.receipt_ref.as_deref() {
                Some(reference) if reference.starts_with("shadow-receipt:") => {
                    let consult_id = reference.trim_start_matches("shadow-receipt:");
                    if let Some(receipt) = shadow_receipts.get(consult_id) {
                        if stale {
                            (
                                ActionStanding::Unavailable,
                                format!("stale reference to {reference} from prior generation"),
                            )
                        } else {
                            let key_prefix: String = receipt.key.chars().take(12).collect();
                            (
                                ActionStanding::Confirmed,
                                format!(
                                    "verified durable {reference} (class={}, grade={}, key={key_prefix})",
                                    receipt.class, receipt.grade
                                ),
                            )
                        }
                    } else {
                        (
                            ActionStanding::Unavailable,
                            format!(
                                "missing durable receipt {reference} in shadow-receipts.ndjson"
                            ),
                        )
                    }
                }
                Some(reference) if reference.starts_with("decision-receipt:") => {
                    let req_id = reference.trim_start_matches("decision-receipt:");
                    if let Some(receipt) = decision_receipts.get(req_id) {
                        let ns_ok = receipt
                            .namespace
                            .as_deref()
                            .is_none_or(|ns| ns == record.namespace);
                        if !ns_ok {
                            stale = true;
                            (
                                ActionStanding::Unavailable,
                                format!(
                                    "durable receipt {reference} belongs to another namespace and is out of scope"
                                ),
                            )
                        } else if stale {
                            (
                                ActionStanding::Unavailable,
                                format!("stale reference to {reference} from prior generation"),
                            )
                        } else {
                            (
                                ActionStanding::Confirmed,
                                format!(
                                    "verified durable {reference} (outcome={})",
                                    receipt.outcome
                                ),
                            )
                        }
                    } else {
                        (
                            ActionStanding::Unavailable,
                            format!(
                                "missing durable receipt {reference} in decision-receipts.ndjson"
                            ),
                        )
                    }
                }
                _ => {
                    if stale {
                        (
                            ActionStanding::Unavailable,
                            if ev.detail.is_empty() {
                                "stale evidence reference".to_owned()
                            } else {
                                ev.detail.clone()
                            },
                        )
                    } else {
                        (ev.standing, ev.detail.clone())
                    }
                }
            };
            evidence_observations.push(EvidenceObservation {
                item_key: ev.item_key.clone(),
                standing,
                namespace: ev.namespace.clone(),
                receipt_ref: ev.receipt_ref.clone(),
                stale_reference: stale,
                detail,
            });
        }

        // Reuse durable shadow receipts scoped strictly to this incident's affected_build_ids.
        for build_id in &record.affected_build_ids {
            if let Some(receipt) = shadow_receipts.get(build_id) {
                let reference = format!("shadow-receipt:{build_id}");
                if !evidence_observations
                    .iter()
                    .any(|obs| obs.receipt_ref.as_deref() == Some(reference.as_str()))
                {
                    let key_prefix: String = receipt.key.chars().take(12).collect();
                    evidence_observations.push(EvidenceObservation {
                        item_key: "durable-shadow-receipt".to_owned(),
                        standing: ActionStanding::Confirmed,
                        namespace: record.namespace.clone(),
                        receipt_ref: Some(reference),
                        stale_reference: false,
                        detail: format!(
                            "scoped durable shadow receipt (class={}, grade={}, key={key_prefix})",
                            receipt.class, receipt.grade
                        ),
                    });
                }
            }
        }

        let bundle = assemble_authoritative_bundle(AuthoritativeIncidentInput {
            incident_id: record.incident_id.clone(),
            class: record.class,
            namespace: record.namespace.clone(),
            authoritative_process: self.process_identity.clone(),
            current_boot_generation: Some(self.boot_generation),
            generated_at_seq: record.last_seq,
            affected_build_ids: record.affected_build_ids.iter().cloned().collect(),
            involved_request_ids: record.involved_request_ids.iter().copied().collect(),
            home_dir: self.home_dir.clone(),
            detections: record.detections.clone(),
            containment_attempts: record.containment_attempts.clone(),
            evidence_observations,
            recoveries: record.recoveries.clone(),
        });

        bundle_to_json(&bundle, self.boot_generation, &self.corrupt_journal_lines)
    }

    /// Return a scoped list of recorded incidents (bounded for control-frame safety).
    #[must_use]
    pub fn list_incidents(&self, namespace_filter: Option<&str>) -> Value {
        let clean_ns = namespace_filter
            .filter(|s| !s.trim().is_empty())
            .map(|s| sanitize_incident_identifier(s, self.home_dir.as_deref()));
        let shadow_receipts = load_durable_shadow_receipts(&self.state_dir);
        let decision_receipts = load_durable_decision_receipts(&self.state_dir);
        let mut summaries = Vec::new();
        let mut total_matching = 0usize;
        for record in self.incidents.values() {
            if let Some(ns) = clean_ns.as_deref()
                && record.namespace != ns
            {
                continue;
            }
            total_matching += 1;
            if summaries.len() >= MAX_LISTED_INCIDENTS {
                continue;
            }
            let bundle =
                self.collect_bundle_for_record(record, &shadow_receipts, &decision_receipts);
            summaries.push(json!({
                "incident_id": bundle["incident_id"],
                "namespace": bundle["namespace"],
                "class": bundle["class"],
                "schema_version": bundle["schema_version"],
                "legacy_migrated": bundle["legacy_migrated"],
                "lifecycle_state": bundle["lifecycle_state"],
                "containment_standing": bundle["containment_standing"],
                "recovery_standing": bundle["recovery_standing"],
                "claims_completed_containment": bundle["claims_completed_containment"],
                "claims_completed_recovery": bundle["claims_completed_recovery"],
                "stale_reference_count": bundle["stale_references"].as_array().map_or(0, Vec::len),
            }));
        }
        json!({
            "kind": "incident-list",
            "v": INCIDENT_BUNDLE_SCHEMA_VERSION,
            "authoritative_process": self.process_identity,
            "boot_generation": self.boot_generation,
            "total_incidents": total_matching,
            "truncated": total_matching > summaries.len(),
            "corrupt_journal_lines": self.corrupt_journal_lines,
            "incidents": summaries,
        })
    }
}

/// Produce an explicit **advisory-only** bundle JSON for any of the 13 incident classes.
#[must_use]
pub fn advisory_bundle_json(
    class: IncidentClass,
    seq: u64,
    involved_request_ids: Vec<u64>,
) -> Value {
    let bundle = generate_bundle(class, seq, involved_request_ids);
    bundle_to_json(&bundle, 0, &[])
}

/// Serialize a protocol [`IncidentBundle`] into the canonical wire JSON representation.
#[must_use]
pub fn bundle_to_json(
    bundle: &IncidentBundle,
    boot_generation: u64,
    corrupt_journal_lines: &[usize],
) -> Value {
    json!({
        "kind": "incident-bundle",
        "v": bundle.schema_version,
        "schema_version": bundle.schema_version,
        "legacy_migrated": bundle.legacy_migrated,
        "incident_id": bundle.incident_id,
        "namespace": bundle.namespace,
        "class": bundle.class.as_str(),
        "generated_at_seq": bundle.generated_at_seq,
        "authoritative_process": bundle.authoritative_process,
        "boot_generation": boot_generation,
        "lifecycle_state": bundle.lifecycle_state.as_str(),
        "is_advisory_only": bundle.is_advisory_only(),
        "claims_completed_containment": bundle.claims_completed_containment(),
        "claims_completed_recovery": bundle.claims_completed_recovery(),
        "affected_build_ids": bundle.affected_build_ids,
        "involved_request_ids": bundle.involved_request_ids,
        "detections": bundle.detections.iter().map(|d| json!({
            "event_id": d.event_id,
            "seq": d.seq,
            "signal_code": d.signal_code,
            "namespace": d.namespace,
            "affected_build_ids": d.affected_build_ids,
            "involved_request_ids": d.involved_request_ids,
            "boot_generation": d.boot_generation,
            "summary": d.summary,
            "occurrences": d.occurrences,
        })).collect::<Vec<_>>(),
        "recommended_containment": bundle.recommended_containment,
        "containment_standing": bundle.containment_standing.as_str(),
        "containment_attempts": bundle.containment_attempts.iter().map(|a| json!({
            "attempt_id": a.attempt_id,
            "seq": a.seq,
            "action": a.action,
            "standing": a.standing.as_str(),
            "succeeded": a.succeeded,
            "namespace": a.namespace,
            "affected_build_ids": a.affected_build_ids,
            "receipt_ref": a.receipt_ref,
            "detail": a.detail,
            "occurrences": a.occurrences,
        })).collect::<Vec<_>>(),
        "evidence_items": bundle.evidence_items,
        "observed_evidence": bundle.observed_evidence.iter().map(|e| json!({
            "item_key": e.item_key,
            "standing": e.standing.as_str(),
            "namespace": e.namespace,
            "receipt_ref": e.receipt_ref,
            "stale_reference": e.stale_reference,
            "detail": e.detail,
        })).collect::<Vec<_>>(),
        "recovery_standing": bundle.recovery_standing.as_str(),
        "recoveries": bundle.recoveries.iter().map(|r| json!({
            "recovery_id": r.recovery_id,
            "seq": r.seq,
            "standing": r.standing.as_str(),
            "namespace": r.namespace,
            "receipt_ref": r.receipt_ref,
            "detail": r.detail,
            "occurrences": r.occurrences,
        })).collect::<Vec<_>>(),
        "remaining_work": bundle.remaining_work.iter().map(|w| json!({
            "kind": w.kind,
            "description": w.description,
        })).collect::<Vec<_>>(),
        "repeated_event_count": bundle.repeated_event_count,
        "stale_references": bundle.stale_references,
        "corrupt_journal_lines": corrupt_journal_lines,
        "runbook_link": bundle.runbook_link,
        "regression_requirement": bundle.regression_requirement,
    })
}

#[derive(Debug)]
enum ParsedV2Event {
    Detect(DetectionObservation),
    Containment(ContainmentAttempt),
    Evidence(RecordedEvidenceRef),
    Recovery(RecoveryObservation),
}

fn parse_optional_standing(value: &Value) -> Result<Option<ActionStanding>, String> {
    match value.get("standing") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => ActionStanding::from_str_id(raw)
            .map(Some)
            .ok_or_else(|| format!("unknown incident standing '{raw}'")),
        Some(_) => Err("incident standing must be a string".to_owned()),
    }
}

fn non_empty_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn parse_string_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_u64_array(value: Option<&Value>) -> Vec<u64> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

fn read_boot_generation(state_dir: &Path) -> std::io::Result<Option<u64>> {
    let path = state_dir.join(BOOT_GENERATION_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text.trim().parse::<u64>().ok()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn advance_boot_generation(state_dir: &Path) -> std::io::Result<u64> {
    let prev = read_boot_generation(state_dir)?.unwrap_or(0);
    let next = prev.saturating_add(1);
    let path = state_dir.join(BOOT_GENERATION_FILE);
    let tmp = state_dir.join(format!("{BOOT_GENERATION_FILE}.tmp.{}", std::process::id()));
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(format!("{next}\n").as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(next)
}

fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    let mut file = std::fs::File::options()
        .create(true)
        .append(true)
        .open(path)?;
    let mut payload = Vec::with_capacity(line.len() + 1);
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    file.write_all(&payload)
}

fn load_durable_shadow_receipts(state_dir: &Path) -> BTreeMap<String, DurableShadowReceipt> {
    let mut map = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(state_dir.join("shadow-receipts.ndjson")) else {
        return map;
    };
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("v").and_then(Value::as_u64) != Some(1) {
            continue;
        }
        if value.get("kind").and_then(Value::as_str) != Some("shadow-receipt") {
            continue;
        }
        let Some(consult_id) = value
            .get("consult_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(grade) = value
            .get("grade")
            .and_then(Value::as_str)
            .filter(|g| *g == "shadow-upper-bound")
        else {
            continue;
        };
        let Some(class) = value
            .get("class")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(key) = value
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        map.insert(
            consult_id.to_owned(),
            DurableShadowReceipt {
                class: class.to_owned(),
                grade: grade.to_owned(),
                key: key.to_owned(),
            },
        );
    }
    map
}

fn load_durable_decision_receipts(state_dir: &Path) -> BTreeMap<String, DurableDecisionReceipt> {
    let mut map = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(state_dir.join("decision-receipts.ndjson")) else {
        return map;
    };
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = value
            .get("request_id")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .filter(|s| !s.is_empty());
        let Some(id) = id else {
            continue;
        };
        let namespace = value
            .get("namespace")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let outcome = value
            .get("outcome")
            .or_else(|| value.get("decision"))
            .and_then(Value::as_str)
            .unwrap_or("recorded")
            .to_owned();
        map.insert(id, DurableDecisionReceipt { namespace, outcome });
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::incident_bundle::{
        ALL_INCIDENT_CLASSES, LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION,
    };

    #[test]
    fn durable_store_handles_all_classes_receipts_legacy_v1_redaction_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        // Plant a legacy v1 advisory record + an unsupported v99 record in incidents.ndjson.
        let legacy_v1 = json!({
            "v": LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION,
            "kind": "incident-bundle",
            "incident_id": "legacy-01",
            "class": "object-corruption",
            "generated_at_seq": 5,
            "involved_request_ids": [55],
            "containment_applied": "quarantine the object; peers re-fetch from source",
            "evidence_items": ["expected-digest", "observed-digest"],
        });
        let unsupported_v99 = json!({
            "v": 99,
            "kind": "incident-event",
            "incident_id": "future-01",
        });
        let corrupt_v2_kind = json!({
            "v": INCIDENT_BUNDLE_SCHEMA_VERSION,
            "kind": "incident-event",
            "incident_id": "ghost-must-not-exist",
            "namespace": "ns-prod",
            "class": "secret-exposure",
            "event_kind": "bogus-kind",
        });
        std::fs::write(
            dir.path().join(INCIDENTS_JOURNAL_FILE),
            format!("{legacy_v1}\n{unsupported_v99}\n{corrupt_v2_kind}\n"),
        )
        .unwrap();

        // Plant a durable shadow receipt for build-a and one for unrelated build-other.
        std::fs::write(
            dir.path().join("shadow-receipts.ndjson"),
            format!(
                "{}\n{}\n",
                json!({
                    "v": 1,
                    "kind": "shadow-receipt",
                    "consult_id": "build-a",
                    "class": "RustcWorkspaceCompile",
                    "key": "abcdef1234567890",
                    "hit_upper_bound": false,
                    "grade": "shadow-upper-bound",
                }),
                json!({
                    "v": 1,
                    "kind": "shadow-receipt",
                    "consult_id": "build-other",
                    "class": "RustcWorkspaceCompile",
                    "key": "9999999999999999",
                    "hit_upper_bound": false,
                    "grade": "shadow-upper-bound",
                }),
            ),
        )
        .unwrap();

        // Boot generation 1.
        {
            let mut store = IncidentStore::open(dir.path(), "rabsd-test").unwrap();
            assert_eq!(store.boot_generation(), 1);
            assert_eq!(store.corrupt_journal_lines(), &[2, 3]);
            // Corrupt v2 event line must NEVER leave behind a ghost incident!
            assert!(store.collect_bundle("ghost-must-not-exist", None).is_err());
            // Unknown standing value must fail closed!
            assert!(
                store
                    .record_event(&json!({
                        "incident_id": "bad-standing-1",
                        "namespace": "ns-prod",
                        "class": "secret-exposure",
                        "event_kind": "containment-attempt",
                        "standing": "definitely-not-valid",
                    }))
                    .is_err()
            );

            // Legacy v1 bundle stays advisory-only and NEVER claims confirmed containment.
            let legacy_json = store.collect_bundle("legacy-01", None).unwrap();
            assert_eq!(legacy_json["schema_version"], 1);
            assert_eq!(legacy_json["legacy_migrated"], true);
            assert_eq!(legacy_json["claims_completed_containment"], false);
            assert_eq!(legacy_json["containment_standing"], "recommended");

            // Record all 13 incident classes on live store.
            for (idx, class) in ALL_INCIDENT_CLASSES.iter().enumerate() {
                let id = format!("class-{idx:02}");
                let ack = store
                    .record_event(&json!({
                        "incident_id": id,
                        "namespace": "ns-matrix",
                        "class": class.as_str(),
                        "event_kind": "detect",
                        "event_id": format!("det-{idx:02}"),
                        "signal_code": "MATRIX-CHECK",
                        "detail": "detected during matrix test",
                    }))
                    .unwrap();
                assert_eq!(ack["lifecycle_state"], "detected");
            }

            // Record secret exposure with planted secrets, repeated detection, failed containment,
            // confirmed durable receipt, missing durable receipt, and restart-stale evidence.
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "detect",
                    "event_id": "det-1",
                    "signal_code": "LEAK-01",
                    "affected_build_ids": ["build-a"],
                    "involved_request_ids": [101],
                    "detail": "CARGO_REGISTRY_TOKEN=canary_live_secret_99 /home/bob/.cargo/credentials.toml",
                }))
                .unwrap();
            // Repeat same event_id -> deduplicated.
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "detect",
                    "event_id": "det-1",
                    "signal_code": "LEAK-01",
                    "affected_build_ids": ["build-a"],
                    "involved_request_ids": [101],
                    "detail": "repeat trigger",
                }))
                .unwrap();
            // Failed containment attempt.
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "containment-attempt",
                    "attempt_id": "att-fail",
                    "action": "revoke slot tokens",
                    "standing": "attempted",
                    "succeeded": false,
                    "detail": "revocation endpoint returned 503",
                }))
                .unwrap();
            // Present durable receipt + missing durable receipt + restart-stale evidence.
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "evidence",
                    "item_key": "artifact-identity",
                    "receipt_ref": "shadow-receipt:build-a",
                }))
                .unwrap();
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "evidence",
                    "item_key": "delivery-audit-trail",
                    "receipt_ref": "shadow-receipt:missing-build",
                }))
                .unwrap();
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "evidence",
                    "item_key": "slot-name",
                    "standing": "confirmed",
                    "stale_on_restart": true,
                    "detail": "ephemeral in-memory slot binding",
                }))
                .unwrap();

            // Verify raw secret never reached disk!
            let disk_journal =
                std::fs::read_to_string(dir.path().join(INCIDENTS_JOURNAL_FILE)).unwrap();
            assert!(!disk_journal.contains("canary_live_secret_99"));
            assert!(!disk_journal.contains("/home/bob"));

            // Cross-namespace query is refused!
            assert!(
                store
                    .collect_bundle("inc-live-1", Some("ns-other"))
                    .is_err()
            );

            let b1 = store.collect_bundle("inc-live-1", Some("ns-prod")).unwrap();
            assert_eq!(b1["lifecycle_state"], "containment-failed");
            assert_eq!(b1["claims_completed_containment"], false);
            assert_eq!(b1["repeated_event_count"], 1);
            let serialized = b1.to_string();
            assert!(
                !serialized.contains("build-other"),
                "unrelated build leaked!"
            );
            assert!(!serialized.contains("canary_live_secret_99"));
        }

        // Simulate daemon restart (boot generation advances 1 -> 2).
        {
            let mut store = IncidentStore::open(dir.path(), "rabsd-test").unwrap();
            assert_eq!(store.boot_generation(), 2);

            let after_restart = store.collect_bundle("inc-live-1", Some("ns-prod")).unwrap();
            // Prior-generation detection and stale_on_restart evidence are flagged stale!
            let stale_refs = after_restart["stale_references"].as_array().unwrap();
            assert!(
                stale_refs.len() >= 2,
                "restart must surface prior-gen detection + stale_on_restart evidence: {stale_refs:?}"
            );

            // Now confirm containment and confirm recovery on gen 2!
            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "containment-attempt",
                    "attempt_id": "att-ok",
                    "action": "revoke slot tokens",
                    "standing": "confirmed",
                    "succeeded": true,
                    "detail": "slot revoked and verified",
                }))
                .unwrap();
            let contained = store.collect_bundle("inc-live-1", Some("ns-prod")).unwrap();
            assert_eq!(contained["lifecycle_state"], "contained");
            assert_eq!(contained["claims_completed_containment"], true);
            assert_eq!(contained["claims_completed_recovery"], false);

            store
                .record_event(&json!({
                    "incident_id": "inc-live-1",
                    "namespace": "ns-prod",
                    "class": "secret-exposure",
                    "event_kind": "recovery",
                    "recovery_id": "rec-ok",
                    "standing": "confirmed",
                    "detail": "secret rotated and new slot verified",
                }))
                .unwrap();
            let recovered = store.collect_bundle("inc-live-1", Some("ns-prod")).unwrap();
            assert_eq!(recovered["lifecycle_state"], "recovered");
            assert_eq!(recovered["claims_completed_containment"], true);
            assert_eq!(recovered["claims_completed_recovery"], true);
        }
    }
}
