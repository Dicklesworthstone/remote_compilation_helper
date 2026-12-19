//! Incident classes, evidence bundles, and runbook links (bead R008;
//! plan §105; runbook twin: `docs/rabs-incident-runbooks.md`, pinned
//! by test).
//!
//! Thirteen incident classes, each with six facets — detection
//! signal, automatic containment, operator runbook anchor, evidence
//! item list, recovery path, regression-test requirement. Bundle
//! generation is REDACTION-SAFE (ids, digests, and stable strings
//! only) and every bundle links its runbook section; the runbook doc
//! is compiled in so prose and registry cannot drift.

use crate::redaction::{
    DataClass, REDACTED, bounded_excerpt, classify_env_key, redact_argv, redact_path,
    scrub_url_userinfo,
};
use std::collections::BTreeSet;

/// The thirteen incident classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum IncidentClass {
    IncorrectResultDivergence,
    ObjectCorruption,
    PublicationFenceViolation,
    OrphanProcessOrResource,
    ProtocolCompatibilityFailure,
    WorkerIdentityMismatch,
    SecretExposure,
    StorageExhaustion,
    SchedulerPressureCollapse,
    CancellationHang,
    ReconciliationConflict,
    KeyInstabilityRegression,
    HitRateFragmentation,
}

/// Every class, in registry order (count pinned by test).
pub const ALL_INCIDENT_CLASSES: [IncidentClass; 13] = [
    IncidentClass::IncorrectResultDivergence,
    IncidentClass::ObjectCorruption,
    IncidentClass::PublicationFenceViolation,
    IncidentClass::OrphanProcessOrResource,
    IncidentClass::ProtocolCompatibilityFailure,
    IncidentClass::WorkerIdentityMismatch,
    IncidentClass::SecretExposure,
    IncidentClass::StorageExhaustion,
    IncidentClass::SchedulerPressureCollapse,
    IncidentClass::CancellationHang,
    IncidentClass::ReconciliationConflict,
    IncidentClass::KeyInstabilityRegression,
    IncidentClass::HitRateFragmentation,
];

/// The six facets of one incident class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentProfile {
    /// What fires the incident.
    pub detection_signal: &'static str,
    /// The automatic containment ("none" only where honesty demands).
    pub containment: &'static str,
    /// The runbook anchor in `docs/rabs-incident-runbooks.md`.
    pub runbook_anchor: &'static str,
    /// What the evidence bundle must include.
    pub evidence_items: &'static [&'static str],
    /// The recovery path.
    pub recovery: &'static str,
    /// The regression-test requirement (closure gate).
    pub regression_requirement: &'static str,
}

impl IncidentClass {
    /// The class profile (total over the registry).
    #[must_use]
    pub const fn profile(self) -> IncidentProfile {
        match self {
            Self::IncorrectResultDivergence => IncidentProfile {
                detection_signal: "F022/J016 differential mismatch or SemanticDivergence",
                containment: "quarantine the action key; stop serving; preserve both candidates",
                runbook_anchor: "incorrect-result-divergence",
                evidence_items: &[
                    "both-canonical-manifests",
                    "both-attempt-evidence-bundles",
                    "key-breakdown",
                    "projection-decision",
                ],
                recovery: "fix the unsound key component; epoch-bump if semantics changed",
                regression_requirement: "divergence fixture lands red-then-green",
            },
            Self::ObjectCorruption => IncidentProfile {
                detection_signal: "digest mismatch on read/verify (F024) or collision quarantine",
                containment: "quarantine the object; peers re-fetch from source",
                runbook_anchor: "object-corruption",
                evidence_items: &[
                    "quarantined-bytes",
                    "expected-digest",
                    "observed-digest",
                    "storage-metadata",
                ],
                recovery: "re-ingest from authoritative source; storage diagnostics if disk-level",
                regression_requirement: "corruption-injection fixture over the read path",
            },
            Self::PublicationFenceViolation => IncidentProfile {
                detection_signal: "stale boot generation/incarnation (F029) or F031 tombstone hit",
                containment: "publication refuses (fenced); lease not renewed",
                runbook_anchor: "publication-fence-violation",
                evidence_items: &[
                    "fencing-tokens",
                    "publication-record",
                    "worker-identity-row",
                ],
                recovery: "worker re-registers with a fresh incarnation; no data repair",
                regression_requirement: "new ordering added to the F029/F031 suites",
            },
            Self::OrphanProcessOrResource => IncidentProfile {
                detection_signal: "G002 obligation leak / reap sweep finds unowned resources",
                containment: "kill the process group; reap under crash-cleanup policy",
                runbook_anchor: "orphan-process-or-resource",
                evidence_items: &["crash-scene", "obligation-snapshot", "resource-inventory"],
                recovery: "verify the reap; a leaked obligation is a supervision bug",
                regression_requirement: "cancellation-at-that-await fixture (G012)",
            },
            Self::ProtocolCompatibilityFailure => IncidentProfile {
                detection_signal: "J002 refusal spike or R009 doctor skew finding",
                containment: "refused sessions stay refused; no downgrade",
                runbook_anchor: "protocol-compatibility-failure",
                evidence_items: &["both-hellos", "doctor-report", "deploy-timeline"],
                recovery: "upgrade the older side per the doctor; re-run the doctor",
                regression_requirement: "T009 upgrade-matrix case for the failing pair",
            },
            Self::WorkerIdentityMismatch => IncidentProfile {
                detection_signal: "presented identity does not match the pinned S001 key",
                containment: "connection refuses; worker hard-excluded from scheduling",
                runbook_anchor: "worker-identity-mismatch",
                evidence_items: &["presented-identity", "pinned-identity", "rotation-history"],
                recovery: "re-pin via rotation if legitimate; else treat as compromise",
                regression_requirement: "identity-mismatch fixture on the handshake",
            },
            Self::SecretExposure => IncidentProfile {
                detection_signal: "nonshareable artifact left the box / plaintext in audit",
                containment: "pull from serving; REVOKE the affected slot's tokens immediately",
                runbook_anchor: "secret-exposure",
                evidence_items: &[
                    "redaction-outcome",
                    "artifact-identity",
                    "slot-name",
                    "delivery-audit-trail",
                ],
                recovery: "rotate the secret at source FIRST; re-run under the new slot version",
                regression_requirement: "planted-secret fixture through the exact leak path",
            },
            Self::StorageExhaustion => IncidentProfile {
                detection_signal: "S008 disk/temp quota refusals; store write failures",
                containment: "per-peer quotas bound blast radius; retention evicts by policy",
                runbook_anchor: "storage-exhaustion",
                evidence_items: &["quota-counters", "largest-namespace-table", "eviction-log"],
                recovery: "raise quota or tighten retention; verify headroom",
                regression_requirement: "quota-exhaustion fixture stays bounded (S008)",
            },
            Self::SchedulerPressureCollapse => IncidentProfile {
                detection_signal: "I006 pressure + I012 brownout engaging; admission refusals",
                containment: "brownout sheds speculation first; hard exclusions protect workers",
                runbook_anchor: "scheduler-pressure-collapse",
                evidence_items: &["pressure-receipts", "brownout-decisions", "queue-depths"],
                recovery: "brownout lifts by hysteresis; review pool sizing",
                regression_requirement: "I014 storm scenario at the collapse shape",
            },
            Self::CancellationHang => IncidentProfile {
                detection_signal: "cancel acknowledged but obligations held past deadline",
                containment: "escalate kill to the process group; fence the attempt",
                runbook_anchor: "cancellation-hang",
                evidence_items: &[
                    "cancellation-timeline",
                    "await-point-inventory",
                    "crash-scene",
                ],
                recovery: "kill+reap verified; the await point gets a G012 lab case",
                regression_requirement: "cancellation-at-every-await covers the point",
            },
            Self::ReconciliationConflict => IncidentProfile {
                detection_signal: "two irreconcilable authoritative records for one identity",
                containment: "preserve both; quarantine the identity — never pick silently",
                runbook_anchor: "reconciliation-conflict",
                evidence_items: &["both-records", "sequence-provenance", "authority-rows"],
                recovery: "A005 authority rules decide; else stays quarantined",
                regression_requirement: "T040-family scenario reproducing the ordering",
            },
            Self::KeyInstabilityRegression => IncidentProfile {
                detection_signal: "fragmentation spike on one component or F014 invariance failure",
                containment: "affected families demote to the preserving/local lane",
                runbook_anchor: "key-instability-regression",
                evidence_items: &[
                    "breakdown-diffs",
                    "component-histogram",
                    "recent-key-changes",
                ],
                recovery: "fix the unstable component; F014/F015 green; epoch-bump if poisoned",
                regression_requirement: "F014 invariance case for the unstable input",
            },
            Self::HitRateFragmentation => IncidentProfile {
                detection_signal: "hit rate sags while Q011 variant spread rises",
                containment: "none (efficiency incident; serving stays sound)",
                runbook_anchor: "hit-rate-fragmentation",
                evidence_items: &[
                    "analyzer-report",
                    "per-category-waste",
                    "convergence-deltas",
                ],
                recovery: "converge the top fragmenter; re-measure",
                regression_requirement: "fleet corpus report tracks the category",
            },
        }
    }
    /// Stable kebab-case identifier matching the runbook anchor.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.profile().runbook_anchor
    }

    /// Parse an incident class from either its kebab-case anchor (`"secret-exposure"`)
    /// or its PascalCase enum name (`"SecretExposure"`).
    #[must_use]
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim() {
            "incorrect-result-divergence" | "IncorrectResultDivergence" => {
                Some(Self::IncorrectResultDivergence)
            }
            "object-corruption" | "ObjectCorruption" => Some(Self::ObjectCorruption),
            "publication-fence-violation" | "PublicationFenceViolation" => {
                Some(Self::PublicationFenceViolation)
            }
            "orphan-process-or-resource" | "OrphanProcessOrResource" => {
                Some(Self::OrphanProcessOrResource)
            }
            "protocol-compatibility-failure" | "ProtocolCompatibilityFailure" => {
                Some(Self::ProtocolCompatibilityFailure)
            }
            "worker-identity-mismatch" | "WorkerIdentityMismatch" => {
                Some(Self::WorkerIdentityMismatch)
            }
            "secret-exposure" | "SecretExposure" => Some(Self::SecretExposure),
            "storage-exhaustion" | "StorageExhaustion" => Some(Self::StorageExhaustion),
            "scheduler-pressure-collapse" | "SchedulerPressureCollapse" => {
                Some(Self::SchedulerPressureCollapse)
            }
            "cancellation-hang" | "CancellationHang" => Some(Self::CancellationHang),
            "reconciliation-conflict" | "ReconciliationConflict" => {
                Some(Self::ReconciliationConflict)
            }
            "key-instability-regression" | "KeyInstabilityRegression" => {
                Some(Self::KeyInstabilityRegression)
            }
            "hit-rate-fragmentation" | "HitRateFragmentation" => Some(Self::HitRateFragmentation),
            _ => None,
        }
    }
}

/// Schema version of legacy profile-only advisory incident bundles (R008 v1).
pub const LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Schema version of authoritative incident bundles distinguishing
/// recommended, attempted, confirmed, and unavailable observations (R008 v2).
pub const INCIDENT_BUNDLE_SCHEMA_VERSION: u32 = 2;

/// Maximum characters retained in any free-form incident text field after A007 redaction.
pub const MAX_INCIDENT_TEXT_CHARS: usize = 256;

/// Maximum observations/attempts retained per section of an incident bundle.
pub const MAX_INCIDENT_ITEMS: usize = 64;

/// Compatibility classification for a stored incident bundle schema version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleSchemaCompatibility {
    /// Legacy v1 advisory-only bundle; must be imported as advisory and never promoted to confirmed.
    LegacyV1Advisory,
    /// Current v2 authoritative incident bundle schema.
    CurrentV2,
}

/// Validate a stored incident bundle schema version (fail-closed on unknown versions).
///
/// # Errors
/// Returns a diagnostic describing the unsupported version.
pub fn validate_bundle_schema_version(version: u32) -> Result<BundleSchemaCompatibility, String> {
    match version {
        LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION => Ok(BundleSchemaCompatibility::LegacyV1Advisory),
        INCIDENT_BUNDLE_SCHEMA_VERSION => Ok(BundleSchemaCompatibility::CurrentV2),
        other => Err(format!(
            "unsupported incident bundle schema version {other} (supported: {}, {})",
            LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION, INCIDENT_BUNDLE_SCHEMA_VERSION
        )),
    }
}

/// Epistemic standing of a containment action, evidence item, or recovery step.
///
/// Advisory guidance (`Recommended`) is structurally distinct from executed
/// attempts (`Attempted`), authoritative completions (`Confirmed`), and missing
/// or stale evidence (`Unavailable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionStanding {
    /// Static runbook/profile recommendation only; never evidence of execution.
    Recommended,
    /// Authoritative process attempted the action (pending or failed).
    Attempted,
    /// Authoritative process confirmed completion with a durable observation/receipt.
    Confirmed,
    /// Required evidence or authoritative observation is missing, stale, or unreachable.
    Unavailable,
}

impl ActionStanding {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recommended => "recommended",
            Self::Attempted => "attempted",
            Self::Confirmed => "confirmed",
            Self::Unavailable => "unavailable",
        }
    }

    /// Parse a canonical lowercase wire token.
    #[must_use]
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim() {
            "recommended" => Some(Self::Recommended),
            "attempted" => Some(Self::Attempted),
            "confirmed" => Some(Self::Confirmed),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Authoritative lifecycle state of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncidentLifecycleState {
    /// Advisory template or imported legacy v1 bundle (no live authoritative confirmation).
    AdvisoryOnly,
    /// Detection observed by authoritative process; containment not yet confirmed.
    Detected,
    /// Containment was attempted by authoritative process and failed or remained incomplete.
    ContainmentFailed,
    /// Containment confirmed by authoritative process; recovery still pending.
    Contained,
    /// Recovery confirmed by authoritative process after containment.
    Recovered,
}

impl IncidentLifecycleState {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdvisoryOnly => "advisory-only",
            Self::Detected => "detected",
            Self::ContainmentFailed => "containment-failed",
            Self::Contained => "contained",
            Self::Recovered => "recovered",
        }
    }
}

/// Redact secrets, URL credentials, `KEY=VALUE` / `KEY: VALUE` / `Bearer <token>`
/// secret assignments, and raw home paths from free-form incident text, then bound
/// the result to `MAX_INCIDENT_TEXT_CHARS`.
#[must_use]
pub fn sanitize_incident_text(text: &str, home_dir: Option<&str>) -> String {
    let stripped: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let argv_redacted = redact_argv(&tokens);
    let mut cleaned = Vec::with_capacity(argv_redacted.len());
    let mut redact_next = false;
    for token in argv_redacted {
        if redact_next {
            if is_auth_scheme_token(&token) {
                cleaned.push(token);
                continue;
            }
            cleaned.push(REDACTED.to_owned());
            redact_next = false;
            continue;
        }
        if is_auth_scheme_token(&token) {
            cleaned.push(token);
            redact_next = true;
            continue;
        }
        let token = scrub_url_userinfo(&token);
        let (token, next_is_secret) = redact_inline_secret_assignment(&token, true);
        let token = redact_home_prefixes(&token, home_dir);
        cleaned.push(token);
        if next_is_secret {
            redact_next = true;
        }
    }
    bounded_excerpt(&cleaned.join(" "), MAX_INCIDENT_TEXT_CHARS)
}

/// Sanitize structured incident identifiers (`incident_id`, `namespace`, `receipt_ref`,
/// `item_key`, `signal_code`, build IDs) without corrupting colon-delimited IDs such
/// as `secret-exposure:42` or `shadow-receipt:token-slot-1`.
#[must_use]
pub fn sanitize_incident_identifier(raw: &str, home_dir: Option<&str>) -> String {
    let stripped: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut cleaned = Vec::with_capacity(tokens.len());
    for token in tokens {
        let token = scrub_url_userinfo(token);
        let (token, _) = redact_inline_secret_assignment(&token, false);
        let token = redact_home_prefixes(&token, home_dir);
        cleaned.push(token);
    }
    bounded_excerpt(&cleaned.join(" "), MAX_INCIDENT_TEXT_CHARS)
}

fn is_auth_scheme_token(token: &str) -> bool {
    token.eq_ignore_ascii_case("bearer") || token.eq_ignore_ascii_case("basic")
}

fn redact_inline_secret_assignment(token: &str, redact_colon: bool) -> (String, bool) {
    if let Some((lhs, _rhs)) = token.split_once('=') {
        let key = lhs.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        if !key.is_empty() && classify_env_key(key) == DataClass::SecretSensitive {
            return (format!("{lhs}={REDACTED}"), false);
        }
    }
    if redact_colon
        && !token.contains("://")
        && let Some((lhs, rhs)) = token.split_once(':')
    {
        let key = lhs.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        if !key.is_empty() && classify_env_key(key) == DataClass::SecretSensitive {
            if rhs.is_empty() {
                // Header/label form like "Authorization:" or "password:" followed by the secret token.
                return (token.to_owned(), true);
            }
            return (format!("{lhs}:{REDACTED}"), false);
        }
    }
    (token.to_owned(), false)
}

fn redact_home_prefixes(token: &str, home_dir: Option<&str>) -> String {
    let mut out = if let Some(home) = home_dir {
        let home = home.trim_end_matches('/');
        if !home.is_empty() && token.contains(home) {
            let mut replaced = String::with_capacity(token.len());
            let mut cursor = token;
            while let Some(pos) = cursor.find(home) {
                replaced.push_str(&cursor[..pos]);
                let after = &cursor[pos + home.len()..];
                if after.is_empty()
                    || after.starts_with('/')
                    || after.starts_with(|c: char| {
                        !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.'
                    })
                {
                    replaced.push('~');
                } else {
                    replaced.push_str(home);
                }
                cursor = after;
            }
            replaced.push_str(cursor);
            replaced
        } else {
            redact_path(token, home)
        }
    } else {
        token.to_owned()
    };
    for prefix in ["/home/", "/Users/"] {
        let mut replaced = String::with_capacity(out.len());
        let mut cursor = out.as_str();
        while let Some(pos) = cursor.find(prefix) {
            replaced.push_str(&cursor[..pos]);
            let after = &cursor[pos + prefix.len()..];
            let user_len = after
                .find(|c: char| {
                    c == '/' || (!c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
                })
                .unwrap_or(after.len());
            if user_len > 0 {
                replaced.push('~');
                cursor = &after[user_len..];
            } else {
                replaced.push_str(prefix);
                cursor = after;
            }
        }
        replaced.push_str(cursor);
        out = replaced;
    }
    out
}

/// One authoritative detection event recorded for an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionObservation {
    /// Stable event ID used to deduplicate repeated reports.
    pub event_id: String,
    /// Event sequence number.
    pub seq: u64,
    /// Stable detection signal or reason code.
    pub signal_code: String,
    /// Namespace this observation belongs to.
    pub namespace: String,
    /// Affected build IDs associated with this detection.
    pub affected_build_ids: Vec<String>,
    /// Involved request IDs associated with this detection.
    pub involved_request_ids: Vec<u64>,
    /// Boot generation of the observing process (if known).
    pub boot_generation: Option<u64>,
    /// Redacted summary of what was observed.
    pub summary: String,
    /// Number of times this event ID was observed (>= 1).
    pub occurrences: u32,
}

/// One authoritative containment attempt and its observed outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentAttempt {
    /// Stable attempt ID used to deduplicate repeated submissions.
    pub attempt_id: String,
    /// Sequence number when attempted/confirmed.
    pub seq: u64,
    /// Containment action attempted (redacted & bounded).
    pub action: String,
    /// Authoritative standing (`Attempted`, `Confirmed`, or `Unavailable`; never blindly `Confirmed` on failure).
    pub standing: ActionStanding,
    /// Explicit execution outcome when attempted (`Some(true)` = succeeded, `Some(false)` = failed, `None` = unknown/pending).
    pub succeeded: Option<bool>,
    /// Namespace this attempt belongs to.
    pub namespace: String,
    /// Affected build IDs targeted by this attempt.
    pub affected_build_ids: Vec<String>,
    /// Optional durable receipt reference backing this attempt.
    pub receipt_ref: Option<String>,
    /// Redacted outcome detail.
    pub detail: String,
    /// Number of times this attempt ID was observed (>= 1).
    pub occurrences: u32,
}

/// Observed standing of one evidence item in the incident bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceObservation {
    /// Evidence item key (from the class profile or scoped durable receipt).
    pub item_key: String,
    /// Standing (`Confirmed`, `Unavailable`, `Attempted`, or `Recommended` for advisory-only bundles).
    pub standing: ActionStanding,
    /// Namespace of the observed artifact/receipt.
    pub namespace: String,
    /// Optional durable receipt reference (e.g. `shadow-receipt:<id>`).
    pub receipt_ref: Option<String>,
    /// True when the reference points to a superseded boot generation or vanished resource.
    pub stale_reference: bool,
    /// Redacted, bounded observation detail.
    pub detail: String,
}

/// One authoritative recovery observation recorded after containment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryObservation {
    /// Stable recovery event ID used to deduplicate repeated reports.
    pub recovery_id: String,
    /// Sequence number when recorded.
    pub seq: u64,
    /// Standing (`Attempted`, `Confirmed`, or `Unavailable`).
    pub standing: ActionStanding,
    /// Namespace of the recovery observation.
    pub namespace: String,
    /// Optional durable receipt reference backing recovery.
    pub receipt_ref: Option<String>,
    /// Redacted recovery detail.
    pub detail: String,
    /// Number of times this recovery ID was observed (>= 1).
    pub occurrences: u32,
}

/// Explicit remaining work item surfaced in an incident bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemainingWorkItem {
    /// Category (`advisory-only`, `containment`, `evidence`, `stale-reference`, `recovery`, `regression-test`).
    pub kind: &'static str,
    /// Bounded actionable description.
    pub description: String,
}

/// Scoped authoritative input passed by `rabsd` (or a test harness) to assemble a v2 [`IncidentBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeIncidentInput {
    /// Unique incident identifier.
    pub incident_id: String,
    /// Incident class (one of the 13 registered classes).
    pub class: IncidentClass,
    /// Namespace scoping all reads and observations.
    pub namespace: String,
    /// Authoritative process identity (e.g. `"rabsd@pid:1234/gen:7"`).
    pub authoritative_process: String,
    /// Current live boot generation of the authoritative process (used for staleness checks).
    pub current_boot_generation: Option<u64>,
    /// Sequence number at bundle assembly.
    pub generated_at_seq: u64,
    /// Affected build IDs in scope for this incident.
    pub affected_build_ids: Vec<String>,
    /// Involved request/operation IDs in scope for this incident.
    pub involved_request_ids: Vec<u64>,
    /// Optional user home directory for A007 path redaction.
    pub home_dir: Option<String>,
    /// Raw authoritative detections (will be scoped, deduplicated, and A007-redacted).
    pub detections: Vec<DetectionObservation>,
    /// Raw authoritative containment attempts (will be scoped, deduplicated, and A007-redacted).
    pub containment_attempts: Vec<ContainmentAttempt>,
    /// Scoped evidence observations resolved from durable receipts.
    pub evidence_observations: Vec<EvidenceObservation>,
    /// Raw authoritative recovery observations.
    pub recoveries: Vec<RecoveryObservation>,
}

/// A redaction-safe incident bundle (v2 authoritative or v1 legacy advisory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentBundle {
    /// Schema version (`2` for authoritative v2 bundles; `1` for imported legacy v1 bundles).
    pub schema_version: u32,
    /// True when imported from a legacy v1 advisory bundle.
    pub legacy_migrated: bool,
    /// Incident identifier (`"advisory-<class>-<seq>"` for template bundles).
    pub incident_id: String,
    /// Namespace to which this bundle's reads and claims are scoped.
    pub namespace: String,
    /// The incident class.
    pub class: IncidentClass,
    /// Sequence at generation (the incident's own event domain).
    pub generated_at_seq: u64,
    /// Authoritative process that collected this bundle (`None` for advisory-only templates).
    pub authoritative_process: Option<String>,
    /// Current lifecycle state derived from authoritative observations.
    pub lifecycle_state: IncidentLifecycleState,
    /// Affected build IDs in scope.
    pub affected_build_ids: Vec<String>,
    /// The request/operation ids involved.
    pub involved_request_ids: Vec<u64>,
    /// Deduplicated authoritative detection observations.
    pub detections: Vec<DetectionObservation>,
    /// Static runbook/profile containment guidance (ALWAYS labeled recommended, never a claim of execution).
    pub recommended_containment: &'static str,
    /// Authoritative standing of containment (`Recommended` for advisory; `Confirmed` ONLY on confirmed attempt).
    pub containment_standing: ActionStanding,
    /// Recorded containment attempts and outcomes.
    pub containment_attempts: Vec<ContainmentAttempt>,
    /// Required evidence inventory from the class profile.
    pub evidence_items: Vec<&'static str>,
    /// Per-item observed evidence standings (`Confirmed`, `Unavailable`, `Attempted`, or `Recommended`).
    pub observed_evidence: Vec<EvidenceObservation>,
    /// Authoritative standing of recovery (`Confirmed` ONLY after containment + confirmed recovery).
    pub recovery_standing: ActionStanding,
    /// Recorded recovery observations.
    pub recoveries: Vec<RecoveryObservation>,
    /// Explicit remaining work before this incident can be considered contained/recovered/closed.
    pub remaining_work: Vec<RemainingWorkItem>,
    /// Count of deduplicated repeated events suppressed during assembly.
    pub repeated_event_count: u32,
    /// Explicitly flagged stale references encountered during collection.
    pub stale_references: Vec<String>,
    /// Link to the runbook section.
    pub runbook_link: String,
    /// The regression-test requirement (closure gate).
    pub regression_requirement: &'static str,
}

impl IncidentBundle {
    /// True ONLY when an authoritative process actually confirmed containment.
    /// Advisory templates and legacy v1 imports ALWAYS return `false`.
    #[must_use]
    pub fn claims_completed_containment(&self) -> bool {
        self.authoritative_process.is_some()
            && !self.legacy_migrated
            && self.containment_standing == ActionStanding::Confirmed
    }

    /// True ONLY when an authoritative process confirmed recovery after containment.
    #[must_use]
    pub fn claims_completed_recovery(&self) -> bool {
        self.authoritative_process.is_some()
            && !self.legacy_migrated
            && self.recovery_standing == ActionStanding::Confirmed
            && self.lifecycle_state == IncidentLifecycleState::Recovered
    }

    /// True when this bundle carries advisory guidance only without live authoritative observations.
    #[must_use]
    pub fn is_advisory_only(&self) -> bool {
        self.authoritative_process.is_none()
            || self.legacy_migrated
            || self.lifecycle_state == IncidentLifecycleState::AdvisoryOnly
    }
}

/// Generate an **advisory-only** incident bundle template from the static class profile.
///
/// Advisory guidance NEVER claims containment or recovery was executed:
/// `authoritative_process` is `None`, `containment_standing` and `recovery_standing`
/// are strictly [`ActionStanding::Recommended`], and every required evidence item
/// starts at [`ActionStanding::Recommended`] with explicit remaining work.
#[must_use]
pub fn generate_bundle(
    class: IncidentClass,
    generated_at_seq: u64,
    involved_request_ids: Vec<u64>,
) -> IncidentBundle {
    let profile = class.profile();
    let observed_evidence: Vec<EvidenceObservation> = profile
        .evidence_items
        .iter()
        .map(|item| EvidenceObservation {
            item_key: (*item).to_owned(),
            standing: ActionStanding::Recommended,
            namespace: "advisory".to_owned(),
            receipt_ref: None,
            stale_reference: false,
            detail: "advisory template only; collect from authoritative rabsd".to_owned(),
        })
        .collect();
    let mut remaining_work = vec![RemainingWorkItem {
        kind: "advisory-only",
        description: "collect live authoritative observations and durable receipts from rabsd"
            .to_owned(),
    }];
    if !profile.containment.starts_with("none") {
        remaining_work.push(RemainingWorkItem {
            kind: "containment",
            description: format!(
                "recommended containment not yet executed: {}",
                profile.containment
            ),
        });
    }
    remaining_work.push(RemainingWorkItem {
        kind: "regression-test",
        description: profile.regression_requirement.to_owned(),
    });

    IncidentBundle {
        schema_version: INCIDENT_BUNDLE_SCHEMA_VERSION,
        legacy_migrated: false,
        incident_id: format!("advisory-{}-{generated_at_seq}", class.as_str()),
        namespace: "advisory".to_owned(),
        class,
        generated_at_seq,
        authoritative_process: None,
        lifecycle_state: IncidentLifecycleState::AdvisoryOnly,
        affected_build_ids: Vec::new(),
        involved_request_ids,
        detections: Vec::new(),
        recommended_containment: profile.containment,
        containment_standing: ActionStanding::Recommended,
        containment_attempts: Vec::new(),
        evidence_items: profile.evidence_items.to_vec(),
        observed_evidence,
        recovery_standing: ActionStanding::Recommended,
        recoveries: Vec::new(),
        remaining_work,
        repeated_event_count: 0,
        stale_references: Vec::new(),
        runbook_link: format!("docs/rabs-incident-runbooks.md#{}", profile.runbook_anchor),
        regression_requirement: profile.regression_requirement,
    }
}

/// Import a legacy v1 incident bundle record without ever upgrading its static
/// advisory text into a confirmed containment claim.
#[must_use]
pub fn import_legacy_v1_bundle(
    incident_id: Option<&str>,
    class: IncidentClass,
    generated_at_seq: u64,
    involved_request_ids: Vec<u64>,
    legacy_containment_text: Option<&str>,
    legacy_evidence_items: &[String],
) -> IncidentBundle {
    let profile = class.profile();
    let mut bundle = generate_bundle(class, generated_at_seq, involved_request_ids);
    bundle.schema_version = LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION;
    bundle.legacy_migrated = true;
    bundle.namespace = "legacy-v1".to_owned();
    if let Some(id) = incident_id.filter(|s| !s.trim().is_empty()) {
        let clean = sanitize_incident_identifier(id, None);
        if !clean.is_empty() {
            bundle.incident_id = clean;
        } else {
            bundle.incident_id = format!("legacy-v1-{}-{generated_at_seq}", class.as_str());
        }
    } else {
        bundle.incident_id = format!("legacy-v1-{}-{generated_at_seq}", class.as_str());
    }
    let recorded_text = legacy_containment_text
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_incident_text(s, None))
        .unwrap_or_else(|| profile.containment.to_owned());
    bundle.observed_evidence = profile
        .evidence_items
        .iter()
        .map(|item| {
            let listed = legacy_evidence_items.iter().any(|e| e == item);
            EvidenceObservation {
                item_key: (*item).to_owned(),
                standing: ActionStanding::Unavailable,
                namespace: "legacy-v1".to_owned(),
                receipt_ref: None,
                stale_reference: false,
                detail: if listed {
                    "legacy v1 bundle named item without durable receipt verification".to_owned()
                } else {
                    "missing from legacy v1 bundle".to_owned()
                },
            }
        })
        .collect();
    bundle.remaining_work.insert(
        0,
        RemainingWorkItem {
            kind: "advisory-only",
            description: format!(
                "legacy v1 bundle downgraded to advisory (recorded text: {recorded_text}); \
                 re-verify containment and durable receipts on live rabsd"
            ),
        },
    );
    bundle
}

/// Assemble an authoritative v2 [`IncidentBundle`] from live daemon observations
/// and scoped durable receipts.
///
/// Enforces:
/// - strict namespace and build/request scoping (unrelated builds/namespaces excluded);
/// - deduplication of repeated detection/containment/recovery IDs;
/// - A007 secret/path redaction and bounded excerpts on all free-form text;
/// - explicit `Recommended` vs `Attempted` vs `Confirmed` vs `Unavailable` separation;
/// - stale-reference and missing-receipt surfacing into `stale_references` and `remaining_work`.
#[must_use]
pub fn assemble_authoritative_bundle(input: AuthoritativeIncidentInput) -> IncidentBundle {
    let profile = input.class.profile();
    let home = input.home_dir.as_deref();
    let scope_ns = sanitize_incident_identifier(&input.namespace, home);
    let build_scope: BTreeSet<String> = input
        .affected_build_ids
        .iter()
        .map(|b| sanitize_incident_identifier(b, home))
        .filter(|b| !b.is_empty())
        .collect();
    let request_scope: BTreeSet<u64> = input.involved_request_ids.iter().copied().collect();

    let mut repeated_event_count = 0u32;
    let mut stale_set: BTreeSet<String> = BTreeSet::new();

    // 1. Scope & deduplicate detections.
    let mut detections: Vec<DetectionObservation> = Vec::new();
    for raw in input.detections {
        let ns = sanitize_incident_identifier(&raw.namespace, home);
        if ns != scope_ns {
            continue;
        }
        let builds: Vec<String> = raw
            .affected_build_ids
            .iter()
            .map(|b| sanitize_incident_identifier(b, home))
            .filter(|b| build_scope.is_empty() || build_scope.contains(b))
            .collect();
        let reqs: Vec<u64> = raw
            .involved_request_ids
            .iter()
            .copied()
            .filter(|id| request_scope.is_empty() || request_scope.contains(id))
            .collect();
        if !raw.affected_build_ids.is_empty()
            && !build_scope.is_empty()
            && builds.is_empty()
            && reqs.is_empty()
        {
            continue;
        }
        let event_id = sanitize_incident_identifier(&raw.event_id, home);
        if let (Some(obs_gen), Some(cur_gen)) = (raw.boot_generation, input.current_boot_generation)
            && obs_gen < cur_gen
        {
            stale_set.insert(format!(
                "detection:{event_id}:prior-boot-generation:{obs_gen}<{cur_gen}",
            ));
        }
        if let Some(existing) = detections.iter_mut().find(|d| d.event_id == event_id) {
            let add = raw.occurrences.max(1);
            existing.occurrences = existing.occurrences.saturating_add(add);
            repeated_event_count = repeated_event_count.saturating_add(add);
            continue;
        }
        if detections.len() < MAX_INCIDENT_ITEMS {
            detections.push(DetectionObservation {
                event_id,
                seq: raw.seq,
                signal_code: sanitize_incident_identifier(&raw.signal_code, home),
                namespace: ns,
                affected_build_ids: builds,
                involved_request_ids: reqs,
                boot_generation: raw.boot_generation,
                summary: sanitize_incident_text(&raw.summary, home),
                occurrences: raw.occurrences.max(1),
            });
        }
    }

    // 2. Scope & deduplicate containment attempts.
    let mut containment_attempts: Vec<ContainmentAttempt> = Vec::new();
    for raw in input.containment_attempts {
        let ns = sanitize_incident_identifier(&raw.namespace, home);
        if ns != scope_ns {
            continue;
        }
        let builds: Vec<String> = raw
            .affected_build_ids
            .iter()
            .map(|b| sanitize_incident_identifier(b, home))
            .filter(|b| build_scope.is_empty() || build_scope.contains(b))
            .collect();
        if !raw.affected_build_ids.is_empty() && !build_scope.is_empty() && builds.is_empty() {
            continue;
        }
        // Confirmed standing requires explicit `succeeded == Some(true)`. Any failed or
        // unconfirmed outcome downgrades to `Attempted` so attempts and bundle standing never disagree.
        let standing = match (raw.standing, raw.succeeded) {
            (ActionStanding::Confirmed, Some(true)) => ActionStanding::Confirmed,
            (ActionStanding::Confirmed, _) => ActionStanding::Attempted,
            (ActionStanding::Recommended, _) => ActionStanding::Recommended,
            (other, _) => other,
        };
        let attempt_id = sanitize_incident_identifier(&raw.attempt_id, home);
        let receipt_ref = raw
            .receipt_ref
            .as_deref()
            .map(|r| sanitize_incident_identifier(r, home))
            .filter(|r| !r.is_empty());
        let detail = sanitize_incident_text(&raw.detail, home);
        if let Some(existing) = containment_attempts
            .iter_mut()
            .find(|a| a.attempt_id == attempt_id)
        {
            let add = raw.occurrences.max(1);
            if existing.standing == standing && existing.succeeded == raw.succeeded {
                existing.occurrences = existing.occurrences.saturating_add(add);
                repeated_event_count = repeated_event_count.saturating_add(add);
            } else {
                // Legitimate state progression on the same attempt_id (e.g. Attempted -> Confirmed or Failed).
                if standing == ActionStanding::Confirmed && raw.succeeded == Some(true) {
                    existing.standing = ActionStanding::Confirmed;
                    existing.succeeded = Some(true);
                    existing.seq = raw.seq.max(existing.seq);
                    if receipt_ref.is_some() {
                        existing.receipt_ref = receipt_ref;
                    }
                    existing.detail = detail;
                } else if existing.standing != ActionStanding::Confirmed && raw.succeeded.is_some()
                {
                    existing.standing = standing;
                    existing.succeeded = raw.succeeded;
                    existing.seq = raw.seq.max(existing.seq);
                    if receipt_ref.is_some() {
                        existing.receipt_ref = receipt_ref;
                    }
                    existing.detail = detail;
                } else {
                    existing.occurrences = existing.occurrences.saturating_add(add);
                    repeated_event_count = repeated_event_count.saturating_add(add);
                }
            }
            continue;
        }
        if containment_attempts.len() < MAX_INCIDENT_ITEMS {
            containment_attempts.push(ContainmentAttempt {
                attempt_id,
                seq: raw.seq,
                action: sanitize_incident_text(&raw.action, home),
                standing,
                succeeded: raw.succeeded,
                namespace: ns,
                affected_build_ids: builds,
                receipt_ref,
                detail,
                occurrences: raw.occurrences.max(1),
            });
        }
    }

    // 3. Scope evidence observations and ensure every required profile evidence item is accounted for.
    let mut observed_evidence: Vec<EvidenceObservation> = Vec::new();
    for raw in input.evidence_observations {
        let ns = sanitize_incident_identifier(&raw.namespace, home);
        if ns != scope_ns {
            continue;
        }
        let item_key = sanitize_incident_identifier(&raw.item_key, home);
        let receipt_ref = raw
            .receipt_ref
            .as_deref()
            .map(|r| sanitize_incident_identifier(r, home))
            .filter(|r| !r.is_empty());
        if raw.stale_reference {
            stale_set.insert(format!(
                "evidence:{item_key}:{}",
                receipt_ref.as_deref().unwrap_or("stale-ref")
            ));
        }
        let standing = if raw.stale_reference {
            ActionStanding::Unavailable
        } else {
            raw.standing
        };
        if let Some(existing) = observed_evidence
            .iter_mut()
            .find(|e| e.item_key == item_key && e.receipt_ref == receipt_ref)
        {
            repeated_event_count = repeated_event_count.saturating_add(1);
            // Upgrade Unavailable -> Confirmed only if the new authoritative observation is non-stale Confirmed.
            if existing.standing != ActionStanding::Confirmed
                && standing == ActionStanding::Confirmed
            {
                existing.standing = ActionStanding::Confirmed;
                existing.stale_reference = false;
                existing.detail = sanitize_incident_text(&raw.detail, home);
            }
            continue;
        }
        if observed_evidence.len() < MAX_INCIDENT_ITEMS {
            observed_evidence.push(EvidenceObservation {
                item_key,
                standing,
                namespace: ns,
                receipt_ref,
                stale_reference: raw.stale_reference,
                detail: sanitize_incident_text(&raw.detail, home),
            });
        }
    }
    for required_item in profile.evidence_items {
        if !observed_evidence
            .iter()
            .any(|obs| obs.item_key == *required_item)
        {
            observed_evidence.push(EvidenceObservation {
                item_key: (*required_item).to_owned(),
                standing: ActionStanding::Unavailable,
                namespace: scope_ns.clone(),
                receipt_ref: None,
                stale_reference: false,
                detail: format!("required evidence item '{required_item}' not yet collected"),
            });
        }
    }

    // 4. Scope & deduplicate recovery observations.
    let mut recoveries: Vec<RecoveryObservation> = Vec::new();
    for raw in input.recoveries {
        let ns = sanitize_incident_identifier(&raw.namespace, home);
        if ns != scope_ns {
            continue;
        }
        let recovery_id = sanitize_incident_identifier(&raw.recovery_id, home);
        let receipt_ref = raw
            .receipt_ref
            .as_deref()
            .map(|r| sanitize_incident_identifier(r, home))
            .filter(|r| !r.is_empty());
        let detail = sanitize_incident_text(&raw.detail, home);
        if let Some(existing) = recoveries.iter_mut().find(|r| r.recovery_id == recovery_id) {
            let add = raw.occurrences.max(1);
            if existing.standing != ActionStanding::Confirmed
                && raw.standing == ActionStanding::Confirmed
            {
                existing.standing = ActionStanding::Confirmed;
                existing.seq = raw.seq.max(existing.seq);
                if receipt_ref.is_some() {
                    existing.receipt_ref = receipt_ref;
                }
                existing.detail = detail;
            } else {
                existing.occurrences = existing.occurrences.saturating_add(add);
                repeated_event_count = repeated_event_count.saturating_add(add);
            }
            continue;
        }
        if recoveries.len() < MAX_INCIDENT_ITEMS {
            recoveries.push(RecoveryObservation {
                recovery_id,
                seq: raw.seq,
                standing: raw.standing,
                namespace: ns,
                receipt_ref,
                detail,
                occurrences: raw.occurrences.max(1),
            });
        }
    }

    // 5. Derive authoritative containment standing, recovery standing, lifecycle state, and remaining work.
    let no_auto_containment = profile.containment.starts_with("none");
    let has_confirmed_containment = containment_attempts
        .iter()
        .any(|a| a.standing == ActionStanding::Confirmed && a.succeeded == Some(true));
    let has_failed_containment = containment_attempts
        .iter()
        .any(|a| a.succeeded == Some(false));
    let has_attempted_containment = containment_attempts
        .iter()
        .any(|a| a.standing == ActionStanding::Attempted || a.succeeded.is_some());

    let containment_standing = if has_confirmed_containment {
        ActionStanding::Confirmed
    } else if has_attempted_containment {
        ActionStanding::Attempted
    } else if containment_attempts
        .iter()
        .any(|a| a.standing == ActionStanding::Unavailable)
    {
        ActionStanding::Unavailable
    } else {
        ActionStanding::Recommended
    };

    let has_confirmed_recovery_event = recoveries
        .iter()
        .any(|r| r.standing == ActionStanding::Confirmed);
    let has_attempted_recovery_event = recoveries
        .iter()
        .any(|r| r.standing == ActionStanding::Attempted);

    // Recovery cannot be confirmed unless containment was confirmed (or the class requires no automatic containment).
    let containment_satisfied_for_recovery =
        containment_standing == ActionStanding::Confirmed || no_auto_containment;
    let recovery_standing = if has_confirmed_recovery_event && containment_satisfied_for_recovery {
        ActionStanding::Confirmed
    } else if has_confirmed_recovery_event || has_attempted_recovery_event {
        ActionStanding::Attempted
    } else if recoveries
        .iter()
        .any(|r| r.standing == ActionStanding::Unavailable)
    {
        ActionStanding::Unavailable
    } else {
        ActionStanding::Recommended
    };

    let lifecycle_state = if recovery_standing == ActionStanding::Confirmed {
        IncidentLifecycleState::Recovered
    } else if containment_standing == ActionStanding::Confirmed {
        IncidentLifecycleState::Contained
    } else if has_failed_containment {
        IncidentLifecycleState::ContainmentFailed
    } else if !detections.is_empty() || has_attempted_containment {
        IncidentLifecycleState::Detected
    } else {
        IncidentLifecycleState::AdvisoryOnly
    };

    let mut remaining_work = Vec::new();
    if detections.is_empty() {
        remaining_work.push(RemainingWorkItem {
            kind: "detection",
            description: "no authoritative detection event recorded yet for this incident"
                .to_owned(),
        });
    }
    if !no_auto_containment && containment_standing != ActionStanding::Confirmed {
        let msg = if has_failed_containment {
            format!(
                "automatic containment failed; execute runbook remediation: {}",
                profile.containment
            )
        } else {
            format!(
                "containment not yet confirmed (recommended: {})",
                profile.containment
            )
        };
        remaining_work.push(RemainingWorkItem {
            kind: "containment",
            description: msg,
        });
    }
    for obs in &observed_evidence {
        if obs.standing != ActionStanding::Confirmed {
            remaining_work.push(RemainingWorkItem {
                kind: if obs.stale_reference {
                    "stale-reference"
                } else {
                    "evidence"
                },
                description: format!(
                    "evidence '{}' is {}: {}",
                    obs.item_key,
                    obs.standing.as_str(),
                    obs.detail
                ),
            });
        }
    }
    if recovery_standing != ActionStanding::Confirmed {
        remaining_work.push(RemainingWorkItem {
            kind: "recovery",
            description: format!("recovery pending: {}", profile.recovery),
        });
    }
    remaining_work.push(RemainingWorkItem {
        kind: "regression-test",
        description: profile.regression_requirement.to_owned(),
    });

    let authoritative_process = (!input.authoritative_process.trim().is_empty())
        .then(|| sanitize_incident_identifier(&input.authoritative_process, home))
        .filter(|s| !s.is_empty());

    IncidentBundle {
        schema_version: INCIDENT_BUNDLE_SCHEMA_VERSION,
        legacy_migrated: false,
        incident_id: sanitize_incident_identifier(&input.incident_id, home),
        namespace: scope_ns,
        class: input.class,
        generated_at_seq: input.generated_at_seq,
        authoritative_process,
        lifecycle_state,
        affected_build_ids: build_scope.into_iter().collect(),
        involved_request_ids: request_scope.into_iter().collect(),
        detections,
        recommended_containment: profile.containment,
        containment_standing,
        containment_attempts,
        evidence_items: profile.evidence_items.to_vec(),
        observed_evidence,
        recovery_standing,
        recoveries,
        remaining_work,
        repeated_event_count,
        stale_references: stale_set.into_iter().collect(),
        runbook_link: format!("docs/rabs-incident-runbooks.md#{}", profile.runbook_anchor),
        regression_requirement: profile.regression_requirement,
    }
}

// ============================================================================
// Bead R013: Required Documentation Set (16 documents, plan Part XXIII §173)
// ============================================================================

use crate::schema_registry::REGISTRY as SCHEMA_REGISTRY;

/// Compiled-in handbook containing the incident runbooks and Section 173
/// required documentation set (`docs/rabs-incident-runbooks.md`).
///
/// Read from the crate's own copy: a published package cannot reach the
/// workspace `docs/` directory. The workspace doc stays canonical, and
/// `the_packaged_handbook_matches_the_workspace_doc` fails when they drift.
pub const COMPILED_RABS_HANDBOOK: &str = include_str!("../rabs-incident-runbooks.md");

/// Schema fingerprint recorded in [`COMPILED_RABS_HANDBOOK`] (bead R013).
pub const DOCUMENTED_SCHEMA_FINGERPRINT: u64 = 0x94a5_06af_e8d8_a74c;

/// Evidence vocabulary required across RABS documentation (bead R013; plan §173).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceStanding {
    /// Directly measured or observed in live/corpus execution.
    Observed,
    /// Proven by deterministic test or formal check in CI.
    Verified,
    /// Implemented and verified on a subset of profiles/platforms.
    Partial,
    /// Reported on telemetry/dashboards without blocking release gates.
    Reported,
    /// Quantitative long-run target posture.
    Target,
    /// Unproven design hypothesis awaiting empirical confirmation.
    Hypothesis,
    /// Open design/implementation question.
    Open,
    /// Blocked on an external dependency or prerequisite gate.
    Blocked,
    /// Explicitly deferred beyond V1 scope.
    Deferred,
    /// Explicitly rejected design alternative or non-goal.
    Rejected,
}

/// Complete 10-term evidence vocabulary (bead R013).
pub const ALL_EVIDENCE_VOCABULARY: [EvidenceStanding; 10] = [
    EvidenceStanding::Observed,
    EvidenceStanding::Verified,
    EvidenceStanding::Partial,
    EvidenceStanding::Reported,
    EvidenceStanding::Target,
    EvidenceStanding::Hypothesis,
    EvidenceStanding::Open,
    EvidenceStanding::Blocked,
    EvidenceStanding::Deferred,
    EvidenceStanding::Rejected,
];

impl EvidenceStanding {
    /// Canonical uppercase vocabulary token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "OBSERVED",
            Self::Verified => "VERIFIED",
            Self::Partial => "PARTIAL",
            Self::Reported => "REPORTED",
            Self::Target => "TARGET",
            Self::Hypothesis => "HYPOTHESIS",
            Self::Open => "OPEN",
            Self::Blocked => "BLOCKED",
            Self::Deferred => "DEFERRED",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Identifiers for the 16 required documents in plan Part XXIII §173 (bead R013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequiredDocumentId {
    /// (1) Architecture overview.
    ArchitectureOverview,
    /// (2) Action-key contract.
    ActionKeyContract,
    /// (3) Canonical execroot contract.
    CanonicalExecrootContract,
    /// (4) Sandbox policy matrix.
    SandboxPolicyMatrix,
    /// (5) RABS/ATP protocol specification.
    RabsAtpProtocolSpec,
    /// (6) Object/CAS format and GC policy.
    ObjectCasFormatAndGcPolicy,
    /// (7) Cancellation and obligation contract.
    CancellationAndObligationContract,
    /// (8) Trust/provenance policy.
    TrustProvenancePolicy,
    /// (9) Worker admission policy.
    WorkerAdmissionPolicy,
    /// (10) Wrapper/Cargo compatibility matrix.
    WrapperCargoCompatibilityMatrix,
    /// (11) Rollout and rollback guide.
    RolloutAndRollbackGuide,
    /// (12) Incident runbooks (pairs with R008).
    IncidentRunbooks,
    /// (13) Benchmark methodology.
    BenchmarkMethodology,
    /// (14) Agent command palette.
    AgentCommandPalette,
    /// (15) Developer contribution guide.
    DeveloperContributionGuide,
    /// (16) Unsafe-boundary ledger and review guide (pairs with A011).
    UnsafeBoundaryLedgerAndReviewGuide,
}

/// Descriptor for one required document in the Section 173 documentation set (bead R013).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredDocumentSpec {
    /// Document identifier.
    pub id: RequiredDocumentId,
    /// 1-based ordinal in plan §173 (`1..=16`).
    pub ordinal: u8,
    /// Human-readable document title.
    pub title: &'static str,
    /// Section anchor in `docs/rabs-incident-runbooks.md`.
    pub section_anchor: &'static str,
    /// Companion standalone markdown path in `docs/` or `benchmarks/`.
    pub companion_path: &'static str,
    /// Primary evidence standing using [`EvidenceStanding`].
    pub standing: EvidenceStanding,
    /// Schema names in `schema_registry::REGISTRY` governed by this document.
    pub governed_schemas: &'static [&'static str],
    /// Explicit profile boundary statement.
    pub profile_boundary: &'static str,
    /// Explicit non-claim boundary statement.
    pub non_claim_boundary: &'static str,
    /// Operator surfaces (`doctor`, `why`, `incident_bundle`, etc.) linking to this document.
    pub operator_surfaces: &'static [&'static str],
}

/// Packaged Rust operator commands verified against real CLI dispatch (bead R013).
pub const DISPATCHED_OPERATOR_COMMANDS: &[&str] = &[
    "rch why action",
    "rch why miss",
    "rch why refusal",
    "rch why fragmentation",
    "rch doctor --fleet",
    "rch rabs doctor",
    "rch rabs locate",
    "rch rabs action show",
    "rch rabs operation show",
    "rch rabs object stat",
    "rch rabs object verify",
    "rch rabs verify",
    "rch rabs quarantine list",
    "rch rabs quarantine inspect",
    "rch rabs quarantine verify",
    "rch rabs quarantine release",
    "rch rabs worker reconcile",
    "rch rabs gc plan",
    "rch rabs gc run",
    "rch rabs gc history",
    "rch rabs inventory",
    "rch rabs telemetry",
    "rch rabs release-verdict show",
    "rch rabs release-verdict record",
    "rch rabs mode",
    "rch rabs canary",
    "rch rabs rollback",
    "rabsd --coord-status",
    "rabs-replay",
];

/// Legacy / unimplemented command prefixes that are NOT dispatched by the packaged
/// `rch` binary and MUST NEVER be advertised as active operator commands in runbooks
/// or Section 173 operator surfaces (bead R013).
pub const UNSUPPORTED_LEGACY_COMMANDS: &[&str] = &[
    "rch inspect action",
    "rch inspect object",
    "rch inspect operation",
    "rch inspect worker",
    "rch inspect cache",
    "rch why crate",
    "rch why rebuild",
    "rch why worker",
    "rch why volatile",
    "rch why slow",
    "rch rabs status",
    "rch rabs replay",
    "rch rabs shadow-report",
    "rch rabs object locate",
    "rch rabs cache",
    "rch rabs advise",
    "rch rabs benchmark",
    "rch rabs protocol",
];

/// Authoritative registry of all 16 required documents (bead R013; plan §173).
pub const REQUIRED_DOCUMENTATION_SET: [RequiredDocumentSpec; 16] = [
    RequiredDocumentSpec {
        id: RequiredDocumentId::ArchitectureOverview,
        ordinal: 1,
        title: "Architecture overview",
        section_anchor: "doc-01-architecture-overview",
        companion_path: "docs/rabs-incident-runbooks.md#doc-01-architecture-overview",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.local-wrapper", "rabs.application", "atp.transport"],
        profile_boundary: "Single-trust-domain fleet (native Rust rabs-wrap/rabs-cargo/cargo-rabs, rabsd edge, coordinator, rabs-wkr)",
        non_claim_boundary: "DEFERRED cross-organization untrusted multi-tenant federation",
        operator_surfaces: &["doctor", "why", "telemetry"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::ActionKeyContract,
        ordinal: 2,
        title: "Action-key contract",
        section_anchor: "doc-02-action-key-contract",
        companion_path: "docs/rabs-incident-runbooks.md#doc-02-action-key-contract",
        standing: EvidenceStanding::Verified,
        governed_schemas: &[
            "rabs.action-key",
            "rabs.action-family-key",
            "rabs.action-key-breakdown",
            "rabs.dependency-projection",
            "rabs.observed-input-recipe",
        ],
        profile_boundary: "SHA-256 domain-separated canonical descriptors and v1 exact-artifact dependency projection",
        non_claim_boundary: "REJECTED raw host path strings in portable keys",
        operator_surfaces: &["why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::CanonicalExecrootContract,
        ordinal: 3,
        title: "Canonical execroot contract",
        section_anchor: "doc-03-canonical-execroot-contract",
        companion_path: "docs/rabs-incident-runbooks.md#doc-03-canonical-execroot-contract",
        standing: EvidenceStanding::Partial,
        governed_schemas: &["rabs.build-path-semantic-policy"],
        profile_boundary: "Canonical /rabs/execroot/{work,out,deps,sysroot,tmp} layout with prefix remapping",
        non_claim_boundary: "PARTIAL macOS host-sandbox path-remapped fallback without Linux userns",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::SandboxPolicyMatrix,
        ordinal: 4,
        title: "Sandbox policy matrix",
        section_anchor: "doc-04-sandbox-policy-matrix",
        companion_path: "docs/rabs-incident-runbooks.md#doc-04-sandbox-policy-matrix",
        standing: EvidenceStanding::Partial,
        governed_schemas: &[
            "rabs.sandbox-semantic-policy",
            "rabs.isolation-profile",
            "rabs.source-capture-policy",
        ],
        profile_boundary: "Per-ActionClass hermetic sandbox profiles with network off and explicit source capture policy",
        non_claim_boundary: "BLOCKED shared serving from VolatileLocal or HostSandboxAudit without trust promotion",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::RabsAtpProtocolSpec,
        ordinal: 5,
        title: "RABS/ATP protocol specification",
        section_anchor: "doc-05-rabs-atp-protocol-specification",
        companion_path: "docs/rabs-incident-runbooks.md#doc-05-rabs-atp-protocol-specification",
        standing: EvidenceStanding::Verified,
        governed_schemas: &[
            "rabs.local-wrapper",
            "rabs.application",
            "atp.transport",
            "rabs.reason-codes",
        ],
        profile_boundary: "Length-framed canonical codecs, explicit ATP/0, RABS/1, and canonical-compile-remote-v13 negotiation",
        non_claim_boundary: "REJECTED implicit protocol downgrade or non-idempotent 0-RTT mutation",
        operator_surfaces: &["doctor", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::ObjectCasFormatAndGcPolicy,
        ordinal: 6,
        title: "Object/CAS format and GC policy",
        section_anchor: "doc-06-object-cas-format-and-gc-policy",
        companion_path: "docs/rabs-cas-maintenance.md",
        standing: EvidenceStanding::Verified,
        governed_schemas: &[
            "rabs.object-manifest",
            "rabs.artifact-bundle",
            "rabs.chunking-profile",
            "rabs.pack-format",
            "rabs.metadata-store",
        ],
        profile_boundary: "Bounded acyclic manifests, CDC chunking, small-object packs, two-phase publication, and pinned GC",
        non_claim_boundary: "NON-CLAIM serving unverified or partially closed blobs",
        operator_surfaces: &["doctor", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::CancellationAndObligationContract,
        ordinal: 7,
        title: "Cancellation and obligation contract",
        section_anchor: "doc-07-cancellation-and-obligation-contract",
        companion_path: "docs/rabs-incident-runbooks.md#doc-07-cancellation-and-obligation-contract",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.metadata-store", "rabs.local-wrapper"],
        profile_boundary: "Ref-counted subscriber interests, quiescent drain, process-group/cgroup kill escalation, zero leaked obligations",
        non_claim_boundary: "VERIFIED attempt fencing tombstones any late output after cancellation",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::TrustProvenancePolicy,
        ordinal: 8,
        title: "Trust/provenance policy",
        section_anchor: "doc-08-trust-provenance-policy",
        companion_path: "docs/rabs-trust-model-v1.md",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.metadata-store", "rabs.artifact-bundle"],
        profile_boundary: "Single administrative trust domain V1, Ed25519 worker identity pinning, Tier0-Tier5 evidence tiers",
        non_claim_boundary: "DEFERRED cross-domain untrusted peer cache federation",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::WorkerAdmissionPolicy,
        ordinal: 9,
        title: "Worker admission policy",
        section_anchor: "doc-09-worker-admission-policy",
        companion_path: "docs/rabs-incident-runbooks.md#doc-09-worker-admission-policy",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.isolation-profile", "rabs.application"],
        profile_boundary: "Pinned worker identity handshake, toolchain/CPU equivalence, PSI/disk headroom, boot-generation fencing",
        non_claim_boundary: "NON-CLAIM scheduling onto workers with drifted schema fingerprints",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::WrapperCargoCompatibilityMatrix,
        ordinal: 10,
        title: "Wrapper/Cargo compatibility matrix",
        section_anchor: "doc-10-wrapper-cargo-compatibility-matrix",
        companion_path: "docs/rabs-canonical-cargo.md",
        standing: EvidenceStanding::Partial,
        governed_schemas: &["rabs.local-wrapper", "rabs.invocation-record"],
        profile_boundary: "Native Rust rabs-wrap/rabs-cargo/cargo-rabs interception, Cargo diagnostics + early .rmeta streaming, nextest run",
        non_claim_boundary: "PARTIAL proc-macro host dylib cross-target sharing; interactive/watch runs locally; doctests outside nextest",
        operator_surfaces: &["doctor", "why"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::RolloutAndRollbackGuide,
        ordinal: 11,
        title: "Rollout and rollback guide",
        section_anchor: "doc-11-rollout-and-rollback-guide",
        companion_path: "docs/rabs-incident-runbooks.md#doc-11-rollout-and-rollback-guide",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.application", "rabs.metadata-store"],
        profile_boundary: "14 scoped feature modes, matched-cohort canary routing, and fail-closed one-command rollback",
        non_claim_boundary: "REJECTED rollback with undrained in-flight work or below coordinator N-1 compatibility floor",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::IncidentRunbooks,
        ordinal: 12,
        title: "Incident runbooks",
        section_anchor: "doc-12-incident-runbooks",
        companion_path: "docs/rabs-incident-runbooks.md",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.reason-codes", "rabs.metadata-store"],
        profile_boundary: "13 incident classes with detection, containment, dispatched commands, evidence bundle, recovery, and regression gate",
        non_claim_boundary: "NON-CLAIM automatic containment for HitRateFragmentation (efficiency-only incident)",
        operator_surfaces: &["doctor", "why", "incident_bundle"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::BenchmarkMethodology,
        ordinal: 13,
        title: "Benchmark methodology",
        section_anchor: "doc-13-benchmark-methodology",
        companion_path: "benchmarks/GATE_LEDGER.md",
        standing: EvidenceStanding::Observed,
        governed_schemas: &["rabs.invocation-record", "rabs.reason-codes"],
        profile_boundary: "Nearest-rank p50/p95/p99 integer percentiles, live incumbent comparison, real scheduler waits, and >900 permille long-run target",
        non_claim_boundary: "TARGET >90% served fraction is ReportedNotGated until M16 frontier review",
        operator_surfaces: &["why"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::AgentCommandPalette,
        ordinal: 14,
        title: "Agent command palette",
        section_anchor: "doc-14-agent-command-palette",
        companion_path: "docs/rabs-incident-runbooks.md#doc-14-agent-command-palette",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.reason-codes", "rabs.action-key-breakdown"],
        profile_boundary: "Bounded JSON/TOON stdout payloads across verified dispatched rch why, rch rabs, rch doctor --fleet, rabsd, and rabs-replay",
        non_claim_boundary: "NON-CLAIM unredacted secret or raw env values in agent output; legacy commands fail closed",
        operator_surfaces: &["doctor", "why"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::DeveloperContributionGuide,
        ordinal: 15,
        title: "Developer contribution guide",
        section_anchor: "doc-15-developer-contribution-guide",
        companion_path: "docs/rabs-incident-runbooks.md#doc-15-developer-contribution-guide",
        standing: EvidenceStanding::Verified,
        governed_schemas: &[
            "rabs.action-key",
            "rabs.local-wrapper",
            "rabs.application",
            "rabs.metadata-store",
            "rabs.object-manifest",
            "rabs.sandbox-semantic-policy",
        ],
        profile_boundary: "Dependency-direction DAG, forbid(unsafe_code), Rust-only policy, cold-namespace epoch bumps, and executable doc checks",
        non_claim_boundary: "REJECTED compatibility shims or schema edits without documentation updates",
        operator_surfaces: &["doctor"],
    },
    RequiredDocumentSpec {
        id: RequiredDocumentId::UnsafeBoundaryLedgerAndReviewGuide,
        ordinal: 16,
        title: "Unsafe-boundary ledger and review guide",
        section_anchor: "doc-16-unsafe-boundary-ledger-and-review-guide",
        companion_path: "docs/rabs-unsafe-boundary-ledger.md",
        standing: EvidenceStanding::Verified,
        governed_schemas: &["rabs.sandbox-semantic-policy", "rabs.isolation-profile"],
        profile_boundary: "Zero inline unsafe in libraries; privileged helpers isolated and audited in docs/rabs-unsafe-boundary-ledger.md",
        non_claim_boundary: "BLOCKED shipping any helper binary absent from the unsafe-boundary ledger",
        operator_surfaces: &["doctor", "incident_bundle"],
    },
];

/// Return the documentation links for a given operator surface (`"doctor"`, `"why"`, `"incident_bundle"`).
#[must_use]
pub fn operator_surface_doc_links(surface: &str) -> Vec<&'static str> {
    REQUIRED_DOCUMENTATION_SET
        .iter()
        .filter(|doc| doc.operator_surfaces.contains(&surface))
        .map(|doc| doc.companion_path)
        .collect()
}

/// Typed CI error when the Section 173 documentation set is incomplete or out of sync with schemas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentationCurrencyError {
    /// Compiled handbook is missing a required document section heading.
    MissingDocumentSection {
        /// Ordinal of the missing document (`1..=16`).
        ordinal: u8,
        /// Missing section anchor.
        section_anchor: &'static str,
    },
    /// Document is missing an explicit profile or non-claim boundary or operator surface link.
    IncompleteDocumentMetadata {
        /// Ordinal of the incomplete document.
        ordinal: u8,
    },
    /// A Section 173 document section is missing a required field or disagrees with its registry standing/schemas.
    InvalidDocumentSection {
        /// Ordinal of the document (`1..=16`).
        ordinal: u8,
        /// Missing or mismatched field label.
        missing_field: &'static str,
    },
    /// One of the 13 incident runbook sections is missing one of its 6 required facets.
    MissingIncidentRunbookFacet {
        /// Incident class missing the facet.
        class: IncidentClass,
        /// Missing facet heading (e.g. `"- **Operate:**"`).
        facet: &'static str,
    },
    /// An active `Operate:` or `Operator Surfaces:` clause advertises an unsupported legacy command.
    UnsupportedCommandAdvertised {
        /// Section anchor where the unsupported command was advertised.
        section: String,
        /// Unsupported legacy command prefix found in the active clause.
        command: &'static str,
    },
    /// A schema in `schema_registry::REGISTRY` is not covered by any document in [`REQUIRED_DOCUMENTATION_SET`].
    UncoveredSchema {
        /// Uncovered schema name.
        schema_name: &'static str,
    },
    /// The live schema registry fingerprint differs from the fingerprint documented in the handbook.
    SchemaChangedWithoutDocUpdate {
        /// Live schema registry fingerprint.
        live_fingerprint: u64,
        /// Fingerprint recorded in the documentation set.
        documented_fingerprint: u64,
    },
}

fn extract_markdown_section<'a>(handbook: &'a str, anchor: &str) -> Option<&'a str> {
    let needle = format!("## {anchor}");
    let mut offset = 0_usize;
    let mut section_start = None;
    for line in handbook.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == needle {
            section_start = Some(offset + line.len());
            break;
        }
        offset += line.len();
    }
    let start = section_start?;
    let rest = &handbook[start..];
    let mut end = rest.len();
    let mut rel = 0_usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.starts_with("## ") || trimmed == "---" {
            end = rel;
            break;
        }
        rel += line.len();
    }
    Some(&rest[..end])
}

fn extract_bullet_clause<'a>(section: &'a str, prefix: &str) -> Option<&'a str> {
    let mut offset = 0_usize;
    let mut start = None;
    for line in section.split_inclusive('\n') {
        if line.starts_with(prefix) {
            start = Some(offset);
            break;
        }
        offset += line.len();
    }
    let start = start?;
    let rest = &section[start..];
    let mut end = rest.len();
    let mut rel = 0_usize;
    for (idx, line) in rest.split_inclusive('\n').enumerate() {
        if idx > 0 && line.starts_with("- **") {
            end = rel;
            break;
        }
        rel += line.len();
    }
    Some(&rest[..end])
}

fn first_unsupported_command(text: &str) -> Option<&'static str> {
    UNSUPPORTED_LEGACY_COMMANDS
        .iter()
        .copied()
        .find(|cmd| text.contains(cmd))
}

/// Validate a handbook document string against all 13 incident runbook facets,
/// all 16 Section 173 documents (section-local standing, schemas, boundaries,
/// operator surfaces, and executable verification links), unsupported-command
/// exclusion on active operate/surface clauses, and `live_schema_fingerprint`.
///
/// # Errors
/// Returns [`DocumentationCurrencyError`] if any structural, schema-coverage, or
/// unsupported-command rule is violated.
pub fn verify_handbook_text(
    handbook: &str,
    live_schema_fingerprint: u64,
) -> Result<(), DocumentationCurrencyError> {
    let fingerprint_tag = format!("`{DOCUMENTED_SCHEMA_FINGERPRINT:#x}`");
    if live_schema_fingerprint != DOCUMENTED_SCHEMA_FINGERPRINT
        || !handbook.contains(&fingerprint_tag)
    {
        return Err(DocumentationCurrencyError::SchemaChangedWithoutDocUpdate {
            live_fingerprint: live_schema_fingerprint,
            documented_fingerprint: DOCUMENTED_SCHEMA_FINGERPRINT,
        });
    }

    // 1. Validate every one of the 13 incident runbooks inside its exact section body.
    const INCIDENT_FACETS: [&str; 6] = [
        "- **Detect:**",
        "- **Contain:**",
        "- **Operate:**",
        "- **Evidence:**",
        "- **Recover:**",
        "- **Regression:**",
    ];
    for class in ALL_INCIDENT_CLASSES {
        let anchor = class.profile().runbook_anchor;
        let Some(section) = extract_markdown_section(handbook, anchor) else {
            return Err(DocumentationCurrencyError::MissingIncidentRunbookFacet {
                class,
                facet: "section-heading",
            });
        };
        for facet in INCIDENT_FACETS {
            if extract_bullet_clause(section, facet).is_none() {
                return Err(DocumentationCurrencyError::MissingIncidentRunbookFacet {
                    class,
                    facet,
                });
            }
        }
        if let Some(operate) = extract_bullet_clause(section, "- **Operate:**")
            && let Some(bad) = first_unsupported_command(operate)
        {
            return Err(DocumentationCurrencyError::UnsupportedCommandAdvertised {
                section: anchor.to_owned(),
                command: bad,
            });
        }
    }

    // 2. Validate all 16 required Section 173 documents inside each exact section body
    //    (never treating a bare heading match or file-wide token occurrence as valid).
    for doc in &REQUIRED_DOCUMENTATION_SET {
        let Some(section) = extract_markdown_section(handbook, doc.section_anchor) else {
            return Err(DocumentationCurrencyError::MissingDocumentSection {
                ordinal: doc.ordinal,
                section_anchor: doc.section_anchor,
            });
        };
        if doc.profile_boundary.is_empty()
            || doc.non_claim_boundary.is_empty()
            || doc.governed_schemas.is_empty()
            || doc.operator_surfaces.is_empty()
        {
            return Err(DocumentationCurrencyError::IncompleteDocumentMetadata {
                ordinal: doc.ordinal,
            });
        }

        let expected_standing = format!("- **Standing:** `{}`", doc.standing.as_str());
        if !section.contains(&expected_standing) {
            return Err(DocumentationCurrencyError::InvalidDocumentSection {
                ordinal: doc.ordinal,
                missing_field: "- **Standing:**",
            });
        }
        for required_field in [
            "- **Schemas:**",
            "- **Profile Boundary:**",
            "- **Non-Claim Boundary:**",
            "- **Operator Surfaces:**",
            "- **Executable Verification:**",
        ] {
            if extract_bullet_clause(section, required_field).is_none() {
                return Err(DocumentationCurrencyError::InvalidDocumentSection {
                    ordinal: doc.ordinal,
                    missing_field: required_field,
                });
            }
        }

        let Some(schemas_clause) = extract_bullet_clause(section, "- **Schemas:**") else {
            return Err(DocumentationCurrencyError::InvalidDocumentSection {
                ordinal: doc.ordinal,
                missing_field: "- **Schemas:**",
            });
        };
        for schema_name in doc.governed_schemas {
            let Some(entry) = SCHEMA_REGISTRY.iter().find(|e| e.name == *schema_name) else {
                return Err(DocumentationCurrencyError::UncoveredSchema { schema_name });
            };
            let versioned = format!("`{}@{}`", entry.name, entry.version);
            if !schemas_clause.contains(&versioned) {
                return Err(DocumentationCurrencyError::InvalidDocumentSection {
                    ordinal: doc.ordinal,
                    missing_field: schema_name,
                });
            }
        }

        if let Some(surfaces) = extract_bullet_clause(section, "- **Operator Surfaces:**")
            && let Some(bad) = first_unsupported_command(surfaces)
        {
            return Err(DocumentationCurrencyError::UnsupportedCommandAdvertised {
                section: doc.section_anchor.to_owned(),
                command: bad,
            });
        }
    }

    // 3. Every registered schema in `schema_registry::REGISTRY` must be governed by at least one doc.
    for entry in SCHEMA_REGISTRY {
        let covered = REQUIRED_DOCUMENTATION_SET
            .iter()
            .any(|doc| doc.governed_schemas.contains(&entry.name));
        if !covered {
            return Err(DocumentationCurrencyError::UncoveredSchema {
                schema_name: entry.name,
            });
        }
        let versioned_token = format!("`{}@{}`", entry.name, entry.version);
        if !handbook.contains(&versioned_token) {
            return Err(DocumentationCurrencyError::UncoveredSchema {
                schema_name: entry.name,
            });
        }
    }

    Ok(())
}

/// Verify that all 16 required documents and all 13 incident runbooks in
/// [`COMPILED_RABS_HANDBOOK`] are section-complete, free of unsupported legacy
/// command advertisements, cover every schema in `schema_registry::REGISTRY`,
/// and match `live_schema_fingerprint` (bead R013).
///
/// # Errors
/// Returns [`DocumentationCurrencyError`] if any document section is missing,
/// incomplete, advertises an unsupported legacy command, or if a schema change
/// occurred without updating the documentation set.
pub fn verify_required_documentation_set(
    live_schema_fingerprint: u64,
) -> Result<(), DocumentationCurrencyError> {
    verify_handbook_text(COMPILED_RABS_HANDBOOK, live_schema_fingerprint)
}

// ============================================================================
// Bead T012: Automated failing-trace minimization (lab, chaos, differential)
// ============================================================================

/// Suite classes producing failing traces eligible for automated minimization (bead T012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailingTraceSuiteClass {
    /// Deterministic lab scenario (virtual time, interleaving schedule).
    LabScenario,
    /// Chaos kill/restart injection scenario.
    ChaosKill,
    /// Stock-vs-RABS differential divergence scenario.
    DifferentialDivergence,
}

/// Un-minimized failing trace input carrying T053 seed, causal IDs, input manifest,
/// invocation args, and action/message trace (bead T012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailingTraceCandidate {
    /// Suite class that produced the failure.
    pub suite_class: FailingTraceSuiteClass,
    /// Associated incident class for archiving.
    pub incident_class: IncidentClass,
    /// Deterministic replay seed (from T053 structured log).
    pub replay_seed: u64,
    /// Originating causal trace IDs.
    pub causal_ids: Vec<u64>,
    /// Input manifest entry digests (`[u8; 32]`).
    pub input_manifest_entries: Vec<[u8; 32]>,
    /// Normalized invocation argument tokens.
    pub invocation_args: Vec<String>,
    /// Ordered sequence of action/message event IDs in the trace.
    pub trace_events: Vec<u64>,
}

/// Archived minimized reproduction bundled alongside an [`IncidentBundle`] (bead T012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimizedTraceArchive {
    /// Suite class of the minimized failure.
    pub suite_class: FailingTraceSuiteClass,
    /// Deterministic replay seed preserved for instant reproduction.
    pub replay_seed: u64,
    /// Preserved causal IDs.
    pub causal_ids: Vec<u64>,
    /// Bisected minimal input manifest entries required to reproduce the failure.
    pub minimal_input_manifest: Vec<[u8; 32]>,
    /// Shrunk invocation argument tokens required to reproduce the failure.
    pub minimal_invocation_args: Vec<String>,
    /// Reduced action/message event trace required to reproduce the failure.
    pub minimal_trace_events: Vec<u64>,
    /// Number of reduction/re-verification steps executed.
    pub reduction_steps: u32,
    /// Paired [`IncidentBundle`] archived alongside the minimized trace.
    pub incident_bundle: IncidentBundle,
}

/// Automatically minimize a [`FailingTraceCandidate`] via delta-debugging bisection over
/// the input manifest, invocation arguments, and action/message trace, re-verifying
/// deterministic reproduction at every step and archiving alongside an [`IncidentBundle`] (bead T012).
pub fn minimize_failing_trace_and_archive<F>(
    candidate: &FailingTraceCandidate,
    generated_at_seq: u64,
    mut reproduces: F,
) -> Option<MinimizedTraceArchive>
where
    F: FnMut(&[[u8; 32]], &[String], &[u64]) -> bool,
{
    if !reproduces(
        &candidate.input_manifest_entries,
        &candidate.invocation_args,
        &candidate.trace_events,
    ) {
        return None;
    }

    let mut reduction_steps = 0_u32;

    // 1. Bisect / delta-debug the input manifest entries.
    let mut inputs = candidate.input_manifest_entries.clone();
    let mut chunk_size = inputs.len() / 2;
    while chunk_size > 0 {
        let mut idx = 0;
        let mut reduced = false;
        while idx < inputs.len() {
            let end = (idx + chunk_size).min(inputs.len());
            let mut trial = inputs.clone();
            trial.drain(idx..end);
            reduction_steps = reduction_steps.saturating_add(1);
            if !trial.is_empty()
                && reproduces(&trial, &candidate.invocation_args, &candidate.trace_events)
            {
                inputs = trial;
                reduced = true;
            } else {
                idx += chunk_size;
            }
        }
        if !reduced {
            chunk_size /= 2;
        }
    }

    // 2. Shrink invocation arguments one-by-one while preserving reproduction.
    let mut args = candidate.invocation_args.clone();
    let mut i = 0;
    while i < args.len() {
        let mut trial = args.clone();
        trial.remove(i);
        reduction_steps = reduction_steps.saturating_add(1);
        if !trial.is_empty() && reproduces(&inputs, &trial, &candidate.trace_events) {
            args = trial;
        } else {
            i += 1;
        }
    }

    // 3. Drop uninvolved actions/messages from the event trace while preserving reproduction.
    let mut events = candidate.trace_events.clone();
    let mut j = 0;
    while j < events.len() {
        let mut trial = events.clone();
        trial.remove(j);
        reduction_steps = reduction_steps.saturating_add(1);
        if !trial.is_empty() && reproduces(&inputs, &args, &trial) {
            events = trial;
        } else {
            j += 1;
        }
    }

    let incident_bundle = generate_bundle(
        candidate.incident_class,
        generated_at_seq,
        candidate.causal_ids.clone(),
    );

    Some(MinimizedTraceArchive {
        suite_class: candidate.suite_class,
        replay_seed: candidate.replay_seed,
        causal_ids: candidate.causal_ids.clone(),
        minimal_input_manifest: inputs,
        minimal_invocation_args: args,
        minimal_trace_events: events,
        reduction_steps,
        incident_bundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_registry::registry_fingerprint;

    const RUNBOOKS: &str = COMPILED_RABS_HANDBOOK;

    #[test]
    fn the_packaged_handbook_matches_the_workspace_doc() {
        assert!(
            COMPILED_RABS_HANDBOOK == include_str!("../../docs/rabs-incident-runbooks.md"),
            "rabs-protocol/rabs-incident-runbooks.md is stale: copy docs/rabs-incident-runbooks.md over it"
        );
    }

    #[test]
    fn the_registry_is_closed_with_all_six_facets_per_class() {
        assert_eq!(ALL_INCIDENT_CLASSES.len(), 13, "thirteen classes, pinned");
        for class in ALL_INCIDENT_CLASSES {
            let p = class.profile();
            assert!(!p.detection_signal.is_empty(), "{class:?} detection");
            assert!(!p.containment.is_empty(), "{class:?} containment");
            assert!(!p.runbook_anchor.is_empty(), "{class:?} anchor");
            assert!(!p.evidence_items.is_empty(), "{class:?} evidence");
            assert!(!p.recovery.is_empty(), "{class:?} recovery");
            assert!(
                !p.regression_requirement.is_empty(),
                "{class:?} regression gate"
            );
        }
    }

    #[test]
    fn every_runbook_section_exists_in_the_doc() {
        // THE runbooks-written acceptance, pinned: each class anchor
        // is a section heading in the compiled-in doc.
        for class in ALL_INCIDENT_CLASSES {
            let heading = format!("## {}", class.profile().runbook_anchor);
            assert!(
                RUNBOOKS.contains(&heading),
                "runbook section missing: {heading}"
            );
        }
    }

    #[test]
    fn bundle_generation_works_for_every_class_and_advisory_never_claims_completion() {
        // THE bundle acceptance: per class, the advisory template carries the
        // class, required evidence list, recommended containment, runbook link,
        // and regression gate — and NEVER claims containment or recovery completed.
        for class in ALL_INCIDENT_CLASSES {
            assert_eq!(IncidentClass::from_str_id(class.as_str()), Some(class));
            let bundle = generate_bundle(class, 42, vec![100, 101]);
            assert_eq!(bundle.schema_version, INCIDENT_BUNDLE_SCHEMA_VERSION);
            assert!(!bundle.legacy_migrated);
            assert_eq!(bundle.class, class);
            assert_eq!(bundle.generated_at_seq, 42);
            assert_eq!(bundle.involved_request_ids, vec![100, 101]);
            assert!(!bundle.evidence_items.is_empty());
            assert_eq!(bundle.recommended_containment, class.profile().containment);
            assert_eq!(bundle.containment_standing, ActionStanding::Recommended);
            assert_eq!(bundle.recovery_standing, ActionStanding::Recommended);
            assert_eq!(bundle.lifecycle_state, IncidentLifecycleState::AdvisoryOnly);
            assert!(bundle.is_advisory_only());
            assert!(
                !bundle.claims_completed_containment(),
                "advisory template for {class:?} must never claim completed containment"
            );
            assert!(
                !bundle.claims_completed_recovery(),
                "advisory template for {class:?} must never claim completed recovery"
            );
            assert!(
                bundle
                    .observed_evidence
                    .iter()
                    .all(|e| e.standing == ActionStanding::Recommended),
                "advisory template evidence must stay Recommended"
            );
            assert!(!bundle.remaining_work.is_empty());
            assert!(
                bundle
                    .runbook_link
                    .starts_with("docs/rabs-incident-runbooks.md#")
            );
            assert!(!bundle.regression_requirement.is_empty());
        }
    }

    #[test]
    fn r008_authoritative_assembly_covers_all_13_classes_faults_scoping_and_redaction() {
        // 1. All 13 classes assemble authoritatively and preserve profile facets.
        for (idx, class) in ALL_INCIDENT_CLASSES.iter().copied().enumerate() {
            let seq = (idx as u64) + 1;
            let bundle = assemble_authoritative_bundle(AuthoritativeIncidentInput {
                incident_id: format!("inc-{seq}"),
                class,
                namespace: "ns-alpha".to_owned(),
                authoritative_process: "rabsd@pid:99/gen:3".to_owned(),
                current_boot_generation: Some(3),
                generated_at_seq: seq,
                affected_build_ids: vec!["build-1".to_owned()],
                involved_request_ids: vec![seq],
                home_dir: Some("/home/alice".to_owned()),
                detections: vec![DetectionObservation {
                    event_id: format!("det-{seq}"),
                    seq,
                    signal_code: "RABS-DETECT".to_owned(),
                    namespace: "ns-alpha".to_owned(),
                    affected_build_ids: vec!["build-1".to_owned()],
                    involved_request_ids: vec![seq],
                    boot_generation: Some(3),
                    summary: "observed signal".to_owned(),
                    occurrences: 1,
                }],
                containment_attempts: Vec::new(),
                evidence_observations: Vec::new(),
                recoveries: Vec::new(),
            });
            assert_eq!(bundle.class, class);
            assert_eq!(bundle.lifecycle_state, IncidentLifecycleState::Detected);
            assert_eq!(bundle.containment_standing, ActionStanding::Recommended);
            assert!(!bundle.claims_completed_containment());
            assert_eq!(
                bundle.observed_evidence.len(),
                class.profile().evidence_items.len()
            );
            assert!(
                bundle
                    .observed_evidence
                    .iter()
                    .all(|e| e.standing == ActionStanding::Unavailable),
                "uncollected required evidence must surface as Unavailable for {class:?}"
            );
        }

        // 2. Repeated events, failed containment, stale references, missing receipts,
        //    redaction, and cross-namespace/unrelated-build exclusion.
        let oversized = "Z".repeat(2048);
        let failed = assemble_authoritative_bundle(AuthoritativeIncidentInput {
            incident_id: "inc-secret-42".to_owned(),
            class: IncidentClass::SecretExposure,
            namespace: "ns-prod".to_owned(),
            authoritative_process: "rabsd@pid:77/gen:5".to_owned(),
            current_boot_generation: Some(5),
            generated_at_seq: 100,
            affected_build_ids: vec!["build-affected".to_owned()],
            involved_request_ids: vec![42],
            home_dir: Some("/home/alice".to_owned()),
            detections: vec![
                DetectionObservation {
                    event_id: "det-dup".to_owned(),
                    seq: 10,
                    signal_code: "SECRET-LEAK".to_owned(),
                    namespace: "ns-prod".to_owned(),
                    affected_build_ids: vec!["build-affected".to_owned()],
                    involved_request_ids: vec![42],
                    boot_generation: Some(4), // prior boot generation -> stale!
                    summary: format!(
                        "CARGO_REGISTRY_TOKEN=super_secret_canary_99 https://alice:hunter2_canary@git.internal/repo --api-key=flag_secret_77 /home/alice/.ssh/id_ed25519 {oversized}"
                    ),
                    occurrences: 1,
                },
                // Exact repeated event_id -> deduplicated without inflating claims.
                DetectionObservation {
                    event_id: "det-dup".to_owned(),
                    seq: 11,
                    signal_code: "SECRET-LEAK".to_owned(),
                    namespace: "ns-prod".to_owned(),
                    affected_build_ids: vec!["build-affected".to_owned()],
                    involved_request_ids: vec![42],
                    boot_generation: Some(4),
                    summary: "duplicate detection".to_owned(),
                    occurrences: 1,
                },
                // Unrelated namespace -> MUST be excluded!
                DetectionObservation {
                    event_id: "det-other-ns".to_owned(),
                    seq: 12,
                    signal_code: "UNRELATED".to_owned(),
                    namespace: "ns-other".to_owned(),
                    affected_build_ids: vec!["build-affected".to_owned()],
                    involved_request_ids: vec![42],
                    boot_generation: Some(5),
                    summary: "other namespace leaked data".to_owned(),
                    occurrences: 1,
                },
                // Unrelated build in same namespace -> MUST be excluded!
                DetectionObservation {
                    event_id: "det-other-build".to_owned(),
                    seq: 13,
                    signal_code: "UNRELATED".to_owned(),
                    namespace: "ns-prod".to_owned(),
                    affected_build_ids: vec!["build-unrelated".to_owned()],
                    involved_request_ids: vec![999],
                    boot_generation: Some(5),
                    summary: "unrelated build data".to_owned(),
                    occurrences: 1,
                },
            ],
            containment_attempts: vec![ContainmentAttempt {
                attempt_id: "att-1".to_owned(),
                seq: 20,
                action: "revoke token slot".to_owned(),
                // Even if caller mistakenly passed Confirmed alongside succeeded=Some(false),
                // assembler MUST downgrade to Attempted and refuse to claim completion!
                standing: ActionStanding::Confirmed,
                succeeded: Some(false),
                namespace: "ns-prod".to_owned(),
                affected_build_ids: vec!["build-affected".to_owned()],
                receipt_ref: None,
                detail: "token service returned 503 for PASSWORD=canary_pw_44".to_owned(),
                occurrences: 1,
            }],
            evidence_observations: vec![
                EvidenceObservation {
                    item_key: "redaction-outcome".to_owned(),
                    standing: ActionStanding::Confirmed,
                    namespace: "ns-prod".to_owned(),
                    receipt_ref: Some("shadow-receipt:stale-1".to_owned()),
                    stale_reference: true,
                    detail: "superseded boot generation".to_owned(),
                },
                EvidenceObservation {
                    item_key: "delivery-audit-trail".to_owned(),
                    standing: ActionStanding::Unavailable,
                    namespace: "ns-prod".to_owned(),
                    receipt_ref: Some("decision-receipt:missing-42".to_owned()),
                    stale_reference: false,
                    detail: "missing durable receipt".to_owned(),
                },
            ],
            // Premature recovery claim while containment failed -> MUST NOT become Recovered!
            recoveries: vec![RecoveryObservation {
                recovery_id: "rec-premature".to_owned(),
                seq: 30,
                standing: ActionStanding::Confirmed,
                namespace: "ns-prod".to_owned(),
                receipt_ref: None,
                detail: "attempted recovery before containment".to_owned(),
                occurrences: 1,
            }],
        });

        assert_eq!(
            failed.detections.len(),
            1,
            "scoped + deduplicated to 1 detection"
        );
        assert_eq!(failed.detections[0].occurrences, 2);
        assert_eq!(failed.repeated_event_count, 1);
        assert_eq!(
            failed.lifecycle_state,
            IncidentLifecycleState::ContainmentFailed
        );
        assert_eq!(failed.containment_standing, ActionStanding::Attempted);
        assert!(!failed.claims_completed_containment());
        assert_eq!(failed.recovery_standing, ActionStanding::Attempted);
        assert!(!failed.claims_completed_recovery());
        assert!(
            failed.stale_references.len() >= 2,
            "both prior boot-gen detection and stale evidence ref must be surfaced: {:?}",
            failed.stale_references
        );
        // Secret & path redaction + bounded excerpt checks:
        let summary = &failed.detections[0].summary;
        assert!(!summary.contains("super_secret_canary_99"), "{summary}");
        assert!(!summary.contains("hunter2_canary"), "{summary}");
        assert!(!summary.contains("flag_secret_77"), "{summary}");
        assert!(!summary.contains("/home/alice"), "{summary}");
        assert!(summary.contains("[REDACTED:secret]"), "{summary}");
        assert!(summary.contains("…[truncated]"), "{summary}");
        assert!(
            !failed.containment_attempts[0]
                .detail
                .contains("canary_pw_44")
        );
        assert!(
            failed
                .remaining_work
                .iter()
                .any(|w| w.kind == "containment" && w.description.contains("failed")),
            "failed containment must surface remediation in remaining_work"
        );

        // 3. Real transition: trigger -> failed attempt -> confirmed containment -> confirmed recovery.
        let recovered = assemble_authoritative_bundle(AuthoritativeIncidentInput {
            incident_id: "inc-secret-42".to_owned(),
            class: IncidentClass::SecretExposure,
            namespace: "ns-prod".to_owned(),
            authoritative_process: "rabsd@pid:77/gen:5".to_owned(),
            current_boot_generation: Some(5),
            generated_at_seq: 110,
            affected_build_ids: vec!["build-affected".to_owned()],
            involved_request_ids: vec![42],
            home_dir: None,
            detections: vec![DetectionObservation {
                event_id: "det-1".to_owned(),
                seq: 10,
                signal_code: "SECRET-LEAK".to_owned(),
                namespace: "ns-prod".to_owned(),
                affected_build_ids: vec!["build-affected".to_owned()],
                involved_request_ids: vec![42],
                boot_generation: Some(5),
                summary: "slot credential alert".to_owned(),
                occurrences: 1,
            }],
            containment_attempts: vec![
                ContainmentAttempt {
                    attempt_id: "att-1".to_owned(),
                    seq: 20,
                    action: "revoke token slot".to_owned(),
                    standing: ActionStanding::Attempted,
                    succeeded: Some(false),
                    namespace: "ns-prod".to_owned(),
                    affected_build_ids: vec!["build-affected".to_owned()],
                    receipt_ref: None,
                    detail: "first attempt timed out".to_owned(),
                    occurrences: 1,
                },
                ContainmentAttempt {
                    attempt_id: "att-2".to_owned(),
                    seq: 25,
                    action: "revoke token slot".to_owned(),
                    standing: ActionStanding::Confirmed,
                    succeeded: Some(true),
                    namespace: "ns-prod".to_owned(),
                    affected_build_ids: vec!["build-affected".to_owned()],
                    receipt_ref: Some("containment-receipt:att-2".to_owned()),
                    detail: "token slot revoked and serving pulled".to_owned(),
                    occurrences: 1,
                },
            ],
            evidence_observations: IncidentClass::SecretExposure
                .profile()
                .evidence_items
                .iter()
                .map(|item| EvidenceObservation {
                    item_key: (*item).to_owned(),
                    standing: ActionStanding::Confirmed,
                    namespace: "ns-prod".to_owned(),
                    receipt_ref: Some(format!("receipt:{item}")),
                    stale_reference: false,
                    detail: "verified durable receipt".to_owned(),
                })
                .collect(),
            recoveries: vec![RecoveryObservation {
                recovery_id: "rec-1".to_owned(),
                seq: 40,
                standing: ActionStanding::Confirmed,
                namespace: "ns-prod".to_owned(),
                receipt_ref: Some("recovery-receipt:rec-1".to_owned()),
                detail: "secret rotated at source and new slot verified".to_owned(),
                occurrences: 1,
            }],
        });
        assert_eq!(recovered.lifecycle_state, IncidentLifecycleState::Recovered);
        assert!(recovered.claims_completed_containment());
        assert!(recovered.claims_completed_recovery());
        assert!(recovered.stale_references.is_empty());

        // 4. Legacy v1 bundle import, header/Bearer redaction, structured ID preservation,
        //    unconfirmed containment downgrade, and schema version validation.
        assert_eq!(
            sanitize_incident_identifier("secret-exposure:build-42", Some("/home/alice")),
            "secret-exposure:build-42",
            "colon-delimited structured IDs must not be clobbered by secret redaction"
        );
        let header_redacted = sanitize_incident_text(
            "Authorization: Bearer jwt_canary_999 password: pw_space_77 config=/home/alice/.netrc",
            Some("/home/alice"),
        );
        assert!(
            !header_redacted.contains("jwt_canary_999"),
            "{header_redacted}"
        );
        assert!(
            !header_redacted.contains("pw_space_77"),
            "{header_redacted}"
        );
        assert!(
            !header_redacted.contains("/home/alice"),
            "{header_redacted}"
        );
        assert!(
            header_redacted.contains("config=~/.netrc"),
            "{header_redacted}"
        );

        // Confirmed standing without `succeeded: Some(true)` must downgrade to Attempted.
        let unconfirmed = assemble_authoritative_bundle(AuthoritativeIncidentInput {
            incident_id: "secret-exposure:unconfirmed".to_owned(),
            class: IncidentClass::SecretExposure,
            namespace: "ns-prod".to_owned(),
            authoritative_process: "rabsd@pid:77/gen:5".to_owned(),
            current_boot_generation: Some(5),
            generated_at_seq: 111,
            affected_build_ids: Vec::new(),
            involved_request_ids: Vec::new(),
            home_dir: None,
            detections: Vec::new(),
            containment_attempts: vec![ContainmentAttempt {
                attempt_id: "att-none".to_owned(),
                seq: 1,
                action: "revoke".to_owned(),
                standing: ActionStanding::Confirmed,
                succeeded: None,
                namespace: "ns-prod".to_owned(),
                affected_build_ids: Vec::new(),
                receipt_ref: None,
                detail: "no success boolean provided".to_owned(),
                occurrences: 1,
            }],
            evidence_observations: Vec::new(),
            recoveries: Vec::new(),
        });
        assert_eq!(unconfirmed.incident_id, "secret-exposure:unconfirmed");
        assert_eq!(unconfirmed.containment_standing, ActionStanding::Attempted);
        assert_eq!(
            unconfirmed.containment_attempts[0].standing,
            ActionStanding::Attempted
        );
        assert!(!unconfirmed.claims_completed_containment());

        assert_eq!(
            validate_bundle_schema_version(1),
            Ok(BundleSchemaCompatibility::LegacyV1Advisory)
        );
        assert_eq!(
            validate_bundle_schema_version(2),
            Ok(BundleSchemaCompatibility::CurrentV2)
        );
        assert!(validate_bundle_schema_version(0).is_err());
        assert!(validate_bundle_schema_version(3).is_err());

        let legacy = import_legacy_v1_bundle(
            Some("legacy-inc-7"),
            IncidentClass::ObjectCorruption,
            99,
            vec![7],
            Some("quarantine the object; peers re-fetch from source"),
            &["expected-digest".to_owned()],
        );
        assert_eq!(legacy.schema_version, LEGACY_INCIDENT_BUNDLE_SCHEMA_VERSION);
        assert!(legacy.legacy_migrated);
        assert!(legacy.is_advisory_only());
        assert!(!legacy.claims_completed_containment());
        assert!(!legacy.claims_completed_recovery());
        assert_eq!(legacy.containment_standing, ActionStanding::Recommended);
        assert!(
            legacy
                .observed_evidence
                .iter()
                .all(|e| e.standing == ActionStanding::Unavailable)
        );
    }

    #[test]
    fn spot_checks_pin_the_load_bearing_facets() {
        // Secret exposure containment revokes tokens immediately.
        let secret = IncidentClass::SecretExposure.profile();
        assert!(secret.containment.contains("REVOKE"));
        assert!(secret.evidence_items.contains(&"slot-name"));
        assert!(
            !secret.evidence_items.iter().any(|i| i.contains("value")),
            "the evidence list must never ask for a secret value"
        );
        // Divergence preserves BOTH candidates (H003 rule 8 posture).
        let divergence = IncidentClass::IncorrectResultDivergence.profile();
        assert!(divergence.containment.contains("both candidates"));
        // Fragmentation honestly declares no automatic containment.
        let frag = IncidentClass::HitRateFragmentation.profile();
        assert!(frag.containment.starts_with("none"));
    }

    #[test]
    fn r013_all_16_required_documents_exist_linked_from_operator_surfaces_and_ci_flags_schema_drift()
     {
        assert_eq!(REQUIRED_DOCUMENTATION_SET.len(), 16);
        for (idx, doc) in REQUIRED_DOCUMENTATION_SET.iter().enumerate() {
            assert_eq!(usize::from(doc.ordinal), idx + 1);
            assert!(!doc.title.is_empty());
        }
        for term in ALL_EVIDENCE_VOCABULARY {
            assert!(
                COMPILED_RABS_HANDBOOK.contains(term.as_str()),
                "compiled handbook must declare evidence vocabulary token {}",
                term.as_str()
            );
        }

        // Operator surfaces (doctor, why, incident_bundle) all link into the 16-document set.
        let doctor_links = operator_surface_doc_links("doctor");
        let why_links = operator_surface_doc_links("why");
        let bundle_links = operator_surface_doc_links("incident_bundle");
        assert!(!doctor_links.is_empty());
        assert!(!why_links.is_empty());
        assert!(!bundle_links.is_empty());

        // Live schema fingerprint matches the documented schema set -> passes CI check.
        let live_fp = registry_fingerprint();
        assert_eq!(verify_required_documentation_set(live_fp), Ok(()));

        // Simulated schema change without updating the documentation set -> flagged by CI check.
        let drifted_fp = live_fp ^ 0x1;
        assert_eq!(
            verify_required_documentation_set(drifted_fp),
            Err(DocumentationCurrencyError::SchemaChangedWithoutDocUpdate {
                live_fingerprint: drifted_fp,
                documented_fingerprint: DOCUMENTED_SCHEMA_FINGERPRINT,
            })
        );

        // Negative checks: heading-only match or unsupported legacy commands MUST fail!
        let bad_operate = COMPILED_RABS_HANDBOOK.replacen(
            "- **Operate:** `rch why action KEY --cas-root CAS`",
            "- **Operate:** `rch inspect action KEY`",
            1,
        );
        assert_eq!(
            verify_handbook_text(&bad_operate, live_fp),
            Err(DocumentationCurrencyError::UnsupportedCommandAdvertised {
                section: "incorrect-result-divergence".to_owned(),
                command: "rch inspect action",
            })
        );

        let bad_surface = COMPILED_RABS_HANDBOOK.replacen(
            "- **Operator Surfaces:** `rabsd --coord-status`, `rch rabs doctor`, `rch rabs telemetry`, `rch why action`",
            "- **Operator Surfaces:** `rch rabs status`, `rch rabs doctor`",
            1,
        );
        assert_eq!(
            verify_handbook_text(&bad_surface, live_fp),
            Err(DocumentationCurrencyError::UnsupportedCommandAdvertised {
                section: "doc-01-architecture-overview".to_owned(),
                command: "rch rabs status",
            })
        );

        let missing_exec = COMPILED_RABS_HANDBOOK.replacen(
            "- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabsd/tests/r012_canary_rollback_rehearsal.rs`\n",
            "",
            1,
        );
        assert_eq!(
            verify_handbook_text(&missing_exec, live_fp),
            Err(DocumentationCurrencyError::InvalidDocumentSection {
                ordinal: 1,
                missing_field: "- **Executable Verification:**",
            })
        );
    }

    #[test]
    fn t012_automated_failing_trace_minimization_across_lab_chaos_and_differential_suites() {
        let suites = [
            (
                FailingTraceSuiteClass::LabScenario,
                IncidentClass::CancellationHang,
                [0x11_u8; 32],
                "--cfg=lab_deadlock",
                404_u64,
            ),
            (
                FailingTraceSuiteClass::ChaosKill,
                IncidentClass::PublicationFenceViolation,
                [0x22_u8; 32],
                "--chaos-kill=publish",
                505_u64,
            ),
            (
                FailingTraceSuiteClass::DifferentialDivergence,
                IncidentClass::IncorrectResultDivergence,
                [0x33_u8; 32],
                "-Copt-level=3",
                606_u64,
            ),
        ];

        for (suite_class, incident_class, trigger_input, trigger_arg, trigger_event) in suites {
            let mut input_manifest_entries: Vec<[u8; 32]> = (1..=16_u8).map(|b| [b; 32]).collect();
            input_manifest_entries.push(trigger_input);

            let invocation_args = vec![
                "rustc".to_owned(),
                "--edition=2024".to_owned(),
                "-Wunused".to_owned(),
                trigger_arg.to_owned(),
                "src/lib.rs".to_owned(),
            ];

            let mut trace_events: Vec<u64> = (100..120).collect();
            trace_events.push(trigger_event);

            let candidate = FailingTraceCandidate {
                suite_class,
                incident_class,
                replay_seed: 0xDEAD_BEEF_CAFE_0001,
                causal_ids: vec![9001, 9002],
                input_manifest_entries,
                invocation_args,
                trace_events,
            };

            let archive =
                minimize_failing_trace_and_archive(&candidate, 77, |inputs, args, evs| {
                    inputs.contains(&trigger_input)
                        && args.iter().any(|a| a == trigger_arg)
                        && evs.contains(&trigger_event)
                })
                .expect("seeded failure reproduces and minimizes");

            assert_eq!(archive.suite_class, suite_class);
            assert_eq!(archive.minimal_input_manifest, vec![trigger_input]);
            assert_eq!(
                archive.minimal_invocation_args,
                vec![trigger_arg.to_owned()]
            );
            assert_eq!(archive.minimal_trace_events, vec![trigger_event]);
            assert!(archive.reduction_steps > 0);
            assert_eq!(archive.incident_bundle.class, incident_class);
            assert_eq!(
                archive.incident_bundle.involved_request_ids,
                vec![9001, 9002]
            );
        }
    }
}
