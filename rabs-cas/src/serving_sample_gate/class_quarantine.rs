//! Class-wide negative-evidence veto for independently qualified live classes.
//!
//! Use the existing submission receipts and quarantine/evidence tables, not a
//! second state machine or a best-effort post-publication notification. The
//! publication engine's FIRST accepted divergence mutation changes serving
//! disposition; K008 first writes an action quarantine. Both block peers even
//! if subsequent incident/candidate bookkeeping fails. Completed incidents and
//! failed samples survive restart and cannot be outvoted by positive evidence.
//!
//! This is only the conservative demotion half of bd-okthi, not its SPRT
//! promotion ladder. No sampling floor, replay allowance, or repair authority
//! is relaxed. Class holds do not rewrite canonical publications, release
//! candidate pins, or label unrelated keys as having themselves diverged.

use super::PrivateExecutionReason;
use crate::metadata_store::{RabsMetadataStore, SqlValue, StoreError};

// Persisted by rabsd::coord::live::record_descriptor_class from the submitted
// ActionDescriptor. Keep this versioned vocabulary identical to its writer.
const CLASS_RECEIPT: &str = "rabs-live-action-class-v1";
const DEPENDENCY_CLASS: &str = "rustc-dependency-compile";
const NATIVE_ARCHIVE_CLASS: &str = "native-archive-closed-v2";
const NATIVE_COMPILE_CLASS: &str = "native-compile-closed-v1";
const NATIVE_LINK_CLASS: &str = "native-link-closed-v1";
const WORKSPACE_RLIB_CLASS: &str = "rustc-workspace-closed-rlib-v2";
const WORKSPACE_METADATA_CLASS: &str = "rustc-workspace-closed-metadata-v2";
const WORKSPACE_GENERATED_RLIB_CLASS: &str = "rustc-workspace-generated-rlib-v1";
const WORKSPACE_GENERATED_METADATA_CLASS: &str = "rustc-workspace-generated-metadata-v1";
const WORKSPACE_NATIVE_GENERATED_RLIB_CLASS: &str = "rustc-workspace-native-generated-rlib-v1";
const WORKSPACE_NATIVE_GENERATED_METADATA_CLASS: &str =
    "rustc-workspace-native-generated-metadata-v1";
const WORKSPACE_COMMITTED_RLIB_CLASS: &str = "rustc-workspace-committed-rlib-v2";
const WORKSPACE_COMMITTED_METADATA_CLASS: &str = "rustc-workspace-committed-metadata-v2";
const WORKSPACE_MIXED_RLIB_CLASS: &str = "rustc-workspace-committed-mixed-rlib-v2";
const WORKSPACE_MIXED_METADATA_CLASS: &str = "rustc-workspace-committed-mixed-metadata-v2";
const IMMUTABLE_DAG_RLIB_CLASS: &str = "rustc-immutable-committed-dag-rlib-v1";
const IMMUTABLE_DAG_METADATA_CLASS: &str = "rustc-immutable-committed-dag-metadata-v1";
const GENERATED_IMMUTABLE_DAG_RLIB_CLASS: &str = "rustc-immutable-generated-dag-rlib-v1";
const GENERATED_IMMUTABLE_DAG_METADATA_CLASS: &str = "rustc-immutable-generated-dag-metadata-v1";
const WORKSPACE_DAG_RLIB_CLASS: &str = "rustc-workspace-committed-dag-rlib-v2";
const WORKSPACE_DAG_METADATA_CLASS: &str = "rustc-workspace-committed-dag-metadata-v2";
const GENERATED_WORKSPACE_DAG_RLIB_CLASS: &str = "rustc-workspace-generated-dag-rlib-v1";
const GENERATED_WORKSPACE_DAG_METADATA_CLASS: &str = "rustc-workspace-generated-dag-metadata-v1";
const NATIVE_GENERATED_WORKSPACE_DAG_RLIB_CLASS: &str =
    "rustc-workspace-native-generated-dag-rlib-v1";
const NATIVE_GENERATED_WORKSPACE_DAG_METADATA_CLASS: &str =
    "rustc-workspace-native-generated-dag-metadata-v1";
const PROPAGATED_NATIVE_WORKSPACE_DAG_METADATA_CLASS: &str =
    "rustc-workspace-propagated-native-dag-metadata-v1";
const PROPAGATED_NATIVE_WORKSPACE_DAG_RLIB_CLASS: &str =
    "rustc-workspace-propagated-native-dag-rlib-v1";
const WORKSPACE_TERMINAL_LEAF_METADATA_CLASS: &str = "rustc-workspace-terminal-leaf-metadata-v2";
const WORKSPACE_TERMINAL_METADATA_CLASS: &str = "rustc-workspace-terminal-metadata-v2";
const GENERATED_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS: &str =
    "rustc-workspace-generated-terminal-leaf-metadata-v1";
const GENERATED_WORKSPACE_TERMINAL_METADATA_CLASS: &str =
    "rustc-workspace-generated-terminal-metadata-v1";
const NATIVE_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS: &str =
    "rustc-workspace-native-terminal-leaf-metadata-v1";
const NATIVE_WORKSPACE_TERMINAL_METADATA_CLASS: &str =
    "rustc-workspace-native-terminal-metadata-v1";

const CLASS_SQL: &str = r#"
SELECT decision FROM decision_receipts
WHERE kind = ?1 AND subject = ?2 AND seq = 0
"#;

// Bound returned evidence to one witness per category. Do not load every
// action, transcript, sample, or manifest on a compiler's serving path. The
// receipt primary key resolves membership only AFTER finding negative evidence.
// CROSS JOIN keeps SQLite from driving the scan from every healthy class member
// and probing evidence tables once per key. No cached decision can hide a new
// incident. The live mount installs secondary outcome/disposition indexes so
// healthy history is skipped. Queries remain correct without those indexes.
const INCIDENT_SQL: &str = r#"
SELECT d.action_key FROM divergence_incidents AS d
CROSS JOIN decision_receipts AS c
WHERE c.kind = ?1 AND c.subject = d.action_key AND c.seq = 0 AND c.decision = ?2
LIMIT 1
"#;
const ADVERSE_SQL: &str = r#"
SELECT v.action_key FROM verification_samples AS v
CROSS JOIN decision_receipts AS c
WHERE (v.passed < 1 OR v.passed > 1)
AND c.kind = ?1 AND c.subject = v.action_key AND c.seq = 0 AND c.decision = ?2
LIMIT 1
"#;
// Two ranges preserve != 1, including malformed non-Boolean integer values.
// Unlike !=, this spelling permits outcome-index seeks over healthy history.
const QUARANTINE_SQL: &str = r#"
SELECT q.subject FROM quarantines AS q
CROSS JOIN decision_receipts AS c
WHERE q.scope = 'action-entry'
AND c.kind = ?1 AND c.subject = q.subject AND c.seq = 0 AND c.decision = ?2
LIMIT 1
"#;
const DISPOSITION_SQL: &str = r#"
SELECT s.action_key FROM action_serving_states AS s
CROSS JOIN decision_receipts AS c
WHERE s.disposition IN ('quarantined', 'presentation-quarantined')
AND c.kind = ?1 AND c.subject = s.action_key AND c.seq = 0 AND c.decision = ?2
LIMIT 1
"#;

/// Called under the caller's existing serving transaction/lock. These reads
/// must not be cached across requests: every installation needs a fresh check.
pub(super) fn refusal(
    store: &mut dyn RabsMetadataStore,
    action_key: &str,
) -> Result<Option<PrivateExecutionReason>, StoreError> {
    let rows = store.query(
        CLASS_SQL,
        &[
            SqlValue::Text(CLASS_RECEIPT.to_owned()),
            SqlValue::Text(action_key.to_owned()),
        ],
    )?;
    let class = match rows.as_slice() {
        // The generic CAS gate has non-live users with their own class policy.
        // Do not invent a class for their legacy entries. The live coordinator
        // already treats a missing receipt as Elevated before calling us.
        [] => return Ok(None),
        [row] => match row.as_slice() {
            [SqlValue::Text(class)] if class == DEPENDENCY_CLASS => DEPENDENCY_CLASS,
            [SqlValue::Text(class)] if class == NATIVE_ARCHIVE_CLASS => NATIVE_ARCHIVE_CLASS,
            [SqlValue::Text(class)] if class == NATIVE_COMPILE_CLASS => NATIVE_COMPILE_CLASS,
            [SqlValue::Text(class)] if class == NATIVE_LINK_CLASS => NATIVE_LINK_CLASS,
            [SqlValue::Text(class)] if class == WORKSPACE_RLIB_CLASS => WORKSPACE_RLIB_CLASS,
            [SqlValue::Text(class)] if class == WORKSPACE_METADATA_CLASS => {
                WORKSPACE_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_GENERATED_RLIB_CLASS => {
                WORKSPACE_GENERATED_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_GENERATED_METADATA_CLASS => {
                WORKSPACE_GENERATED_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_NATIVE_GENERATED_RLIB_CLASS => {
                WORKSPACE_NATIVE_GENERATED_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_NATIVE_GENERATED_METADATA_CLASS => {
                WORKSPACE_NATIVE_GENERATED_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_COMMITTED_RLIB_CLASS => {
                WORKSPACE_COMMITTED_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_COMMITTED_METADATA_CLASS => {
                WORKSPACE_COMMITTED_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_MIXED_RLIB_CLASS => {
                WORKSPACE_MIXED_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_MIXED_METADATA_CLASS => {
                WORKSPACE_MIXED_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == IMMUTABLE_DAG_RLIB_CLASS => {
                IMMUTABLE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == IMMUTABLE_DAG_METADATA_CLASS => {
                IMMUTABLE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == GENERATED_IMMUTABLE_DAG_RLIB_CLASS => {
                GENERATED_IMMUTABLE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == GENERATED_IMMUTABLE_DAG_METADATA_CLASS => {
                GENERATED_IMMUTABLE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_DAG_RLIB_CLASS => {
                WORKSPACE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_DAG_METADATA_CLASS => {
                WORKSPACE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == GENERATED_WORKSPACE_DAG_RLIB_CLASS => {
                GENERATED_WORKSPACE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == GENERATED_WORKSPACE_DAG_METADATA_CLASS => {
                GENERATED_WORKSPACE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == NATIVE_GENERATED_WORKSPACE_DAG_RLIB_CLASS => {
                NATIVE_GENERATED_WORKSPACE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == NATIVE_GENERATED_WORKSPACE_DAG_METADATA_CLASS => {
                NATIVE_GENERATED_WORKSPACE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == PROPAGATED_NATIVE_WORKSPACE_DAG_METADATA_CLASS => {
                PROPAGATED_NATIVE_WORKSPACE_DAG_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == PROPAGATED_NATIVE_WORKSPACE_DAG_RLIB_CLASS => {
                PROPAGATED_NATIVE_WORKSPACE_DAG_RLIB_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_TERMINAL_LEAF_METADATA_CLASS => {
                WORKSPACE_TERMINAL_LEAF_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == WORKSPACE_TERMINAL_METADATA_CLASS => {
                WORKSPACE_TERMINAL_METADATA_CLASS
            }
            [SqlValue::Text(class)]
                if class == GENERATED_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS =>
            {
                GENERATED_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == GENERATED_WORKSPACE_TERMINAL_METADATA_CLASS => {
                GENERATED_WORKSPACE_TERMINAL_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == NATIVE_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS => {
                NATIVE_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS
            }
            [SqlValue::Text(class)] if class == NATIVE_WORKSPACE_TERMINAL_METADATA_CLASS => {
                NATIVE_WORKSPACE_TERMINAL_METADATA_CLASS
            }
            // A caller's LowRiskRegistry flag cannot overrule a recorded
            // private/unknown class, even if its per-action evidence passes.
            [SqlValue::Text(_)] => return Ok(Some(PrivateExecutionReason::ElevatedClassRisk)),
            _ => return Err(StoreError::Corruption("invalid live class receipt".into())),
        },
        _ => {
            return Err(StoreError::Corruption(
                "ambiguous live class receipt".into(),
            ));
        }
    };
    let parameters = [
        SqlValue::Text(CLASS_RECEIPT.to_owned()),
        SqlValue::Text(class.to_owned()),
    ];
    for (sql, reason) in [
        (INCIDENT_SQL, "divergence-incident"),
        (ADVERSE_SQL, "adverse-verification"),
        (QUARANTINE_SQL, "action-quarantine"),
        (DISPOSITION_SQL, "serving-quarantine"),
    ] {
        let rows = store.query(sql, &parameters)?;
        match rows.as_slice() {
            [] => {}
            [row] => match row.as_slice() {
                [SqlValue::Text(culprit)] if !culprit.is_empty() => {
                    return Ok(Some(PrivateExecutionReason::ClassSafetyHold {
                        class: class.to_owned(),
                        culprit_action_key: culprit.clone(),
                        reason,
                    }));
                }
                _ => {
                    return Err(StoreError::Corruption(
                        "invalid class safety witness".into(),
                    ));
                }
            },
            _ => {
                return Err(StoreError::Corruption(
                    "unbounded class safety query".into(),
                ));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{action, digest, fresh_path, published, samples};
    use super::super::{
        ActionClassRisk, SampleGateDecision, SamplingPolicy, serving_sample_decision,
    };
    use super::*;
    #[cfg(feature = "fsqlite")]
    use crate::metadata_store::FsqliteEngine;
    use crate::metadata_store::{
        DivergenceIncidentRow, QuarantineScope, RusqliteEngine, SqlMetadataStore,
    };

    fn bind(store: &mut dyn RabsMetadataStore, key: &str, class: &str) {
        store
            .record_decision_receipt(CLASS_RECEIPT, key, 0, class, "submitted descriptor")
            .unwrap();
    }

    fn healthy(store: &mut dyn RabsMetadataStore, tag: u8, generation: u128) -> String {
        let key = published(store, tag, generation);
        bind(store, &key, DEPENDENCY_CLASS);
        samples(store, tag, generation, 3, 0);
        key
    }

    fn decide(store: &mut dyn RabsMetadataStore, tag: u8) -> SampleGateDecision {
        serving_sample_decision(
            store,
            &action(tag),
            ActionClassRisk::LowRiskRegistry,
            &SamplingPolicy::sample_all(2, 10_000),
        )
        .unwrap()
    }

    fn assert_hold(
        store: &mut dyn RabsMetadataStore,
        tag: u8,
        culprit: &str,
        reason: &'static str,
    ) {
        let before = store.differential_snapshot().unwrap();
        assert_eq!(
            decide(store, tag),
            SampleGateDecision::ExecutePrivately(PrivateExecutionReason::ClassSafetyHold {
                class: DEPENDENCY_CLASS.to_owned(),
                culprit_action_key: culprit.to_owned(),
                reason,
            })
        );
        assert_eq!(store.differential_snapshot().unwrap(), before);
    }

    fn incident(store: &mut dyn RabsMetadataStore, key: &str, class: &str) {
        store
            .record_divergence_incident(
                &digest("rabs.authority.sha256.v1", 1),
                &DivergenceIncidentRow {
                    action_key: key.to_owned(),
                    seq: 1,
                    class: class.to_owned(),
                    committed_manifest_key: "committed-object".into(),
                    candidate_manifest_key: "candidate-object".into(),
                    candidate_evidence_key: "candidate-evidence".into(),
                    candidate_pin_hex: "retained-pin".into(),
                    generation_hex: "b".into(),
                    attempt_hex: "6f".into(),
                    detail: "preserve existing evidence, do not copy or release it".into(),
                },
            )
            .unwrap();
    }

    fn interrupted_and_completed_scenarios(store: &mut dyn RabsMetadataStore) -> Vec<String> {
        let requested = healthy(store, 1, 10);
        let culprit = healthy(store, 2, 11);
        assert_eq!(decide(store, 1), SampleGateDecision::ServeFromCache);

        // K008 instead writes the action-entry quarantine first.
        store
            .add_quarantine(QuarantineScope::ActionEntry, &culprit, "interrupted K008")
            .unwrap();
        assert_hold(store, 1, &culprit, "action-quarantine");
        assert!(
            store
                .list_divergence_incidents(&culprit)
                .unwrap()
                .is_empty()
        );
        // Failed observations are adverse even without an attributable attempt.
        store
            .record_verification_sample(&action(2), 999_999, false, 99)
            .unwrap();
        assert_hold(store, 1, &culprit, "adverse-verification");
        store
            .record_verification_sample(&action(2), 999_999, true, 100)
            .unwrap();
        samples(store, 2, 11, 4, 0);
        assert_hold(store, 1, &culprit, "adverse-verification");

        incident(store, &culprit, "semantic");
        assert_hold(store, 1, &culprit, "divergence-incident");
        // The requested key's own publication, serving state and evidence
        // stay unchanged. Demoting a class does not fabricate N divergences.
        assert_eq!(
            store
                .serving_disposition_key(&requested)
                .unwrap()
                .as_deref(),
            Some("servable")
        );
        assert!(
            store
                .list_divergence_incidents(&requested)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.list_verification_samples(&action(1)).unwrap().len(),
            3
        );
        store.differential_snapshot().unwrap()
    }

    /// process_offer's first accepted divergence write is sufficient. No
    /// feedback sample, incident receipt or post-commit callback is needed. A
    /// quarantine disposition is sticky (the store refuses to lift it without
    /// repair), so each disposition gets its own store.
    fn disposition_scenario(store: &mut dyn RabsMetadataStore, disposition: &str) -> Vec<String> {
        healthy(store, 1, 10);
        let culprit = healthy(store, 2, 11);
        assert_eq!(decide(store, 1), SampleGateDecision::ServeFromCache);
        store
            .set_serving_disposition_key(&culprit, disposition)
            .unwrap();
        assert_hold(store, 1, &culprit, "serving-quarantine");
        assert!(matches!(
            store.set_serving_disposition_key(&culprit, "servable"),
            Err(StoreError::QuarantineRequiresRepair)
        ));
        assert_hold(store, 1, &culprit, "serving-quarantine");
        store.differential_snapshot().unwrap()
    }

    #[test]
    fn class_demotion_is_enforced_by_the_existing_sample_gate() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        interrupted_and_completed_scenarios(&mut store);
        for disposition in ["quarantined", "presentation-quarantined"] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            disposition_scenario(&mut store, disposition);
        }
    }

    #[test]
    fn outcome_ranges_keep_non_boolean_flags_adverse() {
        use crate::metadata_store::SqlEngine;
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store, 1, 10);
        let culprit = healthy(&mut store, 2, 11);
        store
            .record_verification_sample(&action(2), 999_999, false, 99)
            .unwrap();
        for flag in [-1, 0, 2, i64::MAX] {
            store.engine_mut().execute(
                "UPDATE verification_samples SET passed = ?1 WHERE action_key = ?2 AND seq = 99",
                &[SqlValue::Int(flag), SqlValue::Text(culprit.clone())],
            ).unwrap();
            assert_hold(&mut store, 1, &culprit, "adverse-verification");
        }
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn class_demotion_matches_the_frankensqlite_backend() {
        let reference_engine = RusqliteEngine::open(&fresh_path("class-ref")).unwrap();
        let candidate_engine = FsqliteEngine::open(&fresh_path("class-fsq")).unwrap();
        let mut reference = SqlMetadataStore::open(reference_engine).unwrap();
        let mut candidate = SqlMetadataStore::open(candidate_engine).unwrap();
        assert_eq!(
            interrupted_and_completed_scenarios(&mut reference),
            interrupted_and_completed_scenarios(&mut candidate)
        );
        for disposition in ["quarantined", "presentation-quarantined"] {
            let reference_engine =
                RusqliteEngine::open(&fresh_path(&format!("class-ref-{disposition}"))).unwrap();
            let candidate_engine =
                FsqliteEngine::open(&fresh_path(&format!("class-fsq-{disposition}"))).unwrap();
            let mut reference = SqlMetadataStore::open(reference_engine).unwrap();
            let mut candidate = SqlMetadataStore::open(candidate_engine).unwrap();
            assert_eq!(
                disposition_scenario(&mut reference, disposition),
                disposition_scenario(&mut candidate, disposition)
            );
        }
    }

    #[test]
    fn every_incident_class_blocks_without_rewriting_the_requested_publication() {
        for class in [
            "semantic",
            "observable-only",
            "projection-completeness",
            "serving-sample-divergence",
            "future-unknown",
        ] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            healthy(&mut store, 1, 10);
            let culprit = healthy(&mut store, 2, 11);
            incident(&mut store, &culprit, class);
            assert_hold(&mut store, 1, &culprit, "divergence-incident");
            store
                .set_serving_disposition_key(&culprit, "servable")
                .unwrap();
            samples(&mut store, 2, 11, 4, 0);
            assert_hold(&mut store, 1, &culprit, "divergence-incident");
        }
    }

    #[test]
    fn descriptor_class_not_wire_risk_or_incident_text_selects_the_peer_set() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store, 1, 10);
        let private = published(&mut store, 2, 11);
        bind(&mut store, &private, "private-only");
        samples(&mut store, 2, 11, 3, 0);
        // Even a forged incident detail/class string cannot change membership.
        incident(&mut store, &private, DEPENDENCY_CLASS);
        assert_eq!(decide(&mut store, 1), SampleGateDecision::ServeFromCache);
        assert_eq!(
            refusal(&mut store, &private).unwrap(),
            Some(PrivateExecutionReason::ElevatedClassRisk)
        );

        let legacy = published(&mut store, 3, 12);
        incident(&mut store, &legacy, DEPENDENCY_CLASS);
        store
            .record_decision_receipt(
                CLASS_RECEIPT,
                &legacy,
                1,
                DEPENDENCY_CLASS,
                "wrong sequence",
            )
            .unwrap();
        store
            .record_decision_receipt(
                "untrusted-class",
                &legacy,
                0,
                DEPENDENCY_CLASS,
                "wrong kind",
            )
            .unwrap();
        assert_eq!(decide(&mut store, 1), SampleGateDecision::ServeFromCache);
        // Once the real submission binding exists, legacy evidence is not lost.
        bind(&mut store, &legacy, DEPENDENCY_CLASS);
        assert_hold(&mut store, 1, &legacy, "divergence-incident");
    }

    #[test]
    fn retired_workspace_classes_cannot_borrow_v2_sampling_authority() {
        for (retired, current, risk) in [
            (
                "rustc-workspace-closed-rlib-v1",
                WORKSPACE_RLIB_CLASS,
                ActionClassRisk::ClosedWorkspaceRlib,
            ),
            (
                "rustc-workspace-closed-metadata-v1",
                WORKSPACE_METADATA_CLASS,
                ActionClassRisk::ClosedWorkspaceMetadata,
            ),
            (
                "rustc-workspace-committed-rlib-v1",
                WORKSPACE_COMMITTED_RLIB_CLASS,
                ActionClassRisk::CommittedWorkspaceRlib,
            ),
            (
                "rustc-workspace-committed-metadata-v1",
                WORKSPACE_COMMITTED_METADATA_CLASS,
                ActionClassRisk::CommittedWorkspaceMetadata,
            ),
            (
                "rustc-workspace-committed-mixed-rlib-v1",
                WORKSPACE_MIXED_RLIB_CLASS,
                ActionClassRisk::MixedWorkspaceRlib,
            ),
            (
                "rustc-workspace-committed-mixed-metadata-v1",
                WORKSPACE_MIXED_METADATA_CLASS,
                ActionClassRisk::MixedWorkspaceMetadata,
            ),
            (
                "rustc-workspace-committed-dag-rlib-v1",
                WORKSPACE_DAG_RLIB_CLASS,
                ActionClassRisk::WorkspaceDagRlib,
            ),
            (
                "rustc-workspace-committed-dag-metadata-v1",
                WORKSPACE_DAG_METADATA_CLASS,
                ActionClassRisk::WorkspaceDagMetadata,
            ),
            (
                "rustc-workspace-terminal-leaf-metadata-v1",
                WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                ActionClassRisk::WorkspaceTerminalLeafMetadata,
            ),
            (
                "rustc-workspace-terminal-metadata-v1",
                WORKSPACE_TERMINAL_METADATA_CLASS,
                ActionClassRisk::WorkspaceTerminalMetadata,
            ),
        ] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            let old_key = published(&mut store, 1, 10);
            bind(&mut store, &old_key, retired);
            samples(&mut store, 1, 10, 3, 0);
            let current_key = published(&mut store, 2, 11);
            bind(&mut store, &current_key, current);
            samples(&mut store, 2, 11, 3, 0);
            let policy = SamplingPolicy::sample_all(2, 10_000);
            assert_eq!(
                serving_sample_decision(&mut store, &action(1), risk, &policy).unwrap(),
                SampleGateDecision::ExecutePrivately(PrivateExecutionReason::ElevatedClassRisk),
                "retired receipt {retired} cannot reuse positive evidence as {current}"
            );
            assert_eq!(
                serving_sample_decision(&mut store, &action(2), risk, &policy).unwrap(),
                SampleGateDecision::ServeFromCache,
                "current receipt {current} recognizes its own fresh evidence"
            );
        }
    }

    #[test]
    fn object_quarantine_and_pending_evidence_do_not_fabricate_class_divergence() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store, 1, 10);
        let other = healthy(&mut store, 2, 11);
        store
            .add_quarantine(QuarantineScope::LogicalObject, &other, "object repair")
            .unwrap();
        store
            .add_quarantine(QuarantineScope::Location, &other, "replica repair")
            .unwrap();
        store
            .set_serving_disposition_key(&other, "evidence-pending")
            .unwrap();
        assert_eq!(decide(&mut store, 1), SampleGateDecision::ServeFromCache);
    }

    #[test]
    fn reopening_the_store_keeps_the_class_hold_without_a_notification() {
        let path = fresh_path("class-reopen");
        let requested;
        let culprit;
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            requested = healthy(&mut store, 1, 10);
            culprit = healthy(&mut store, 2, 11);
            incident(&mut store, &culprit, "observable-only");
        }
        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        let before = reopened.differential_snapshot().unwrap();
        assert_eq!(
            refusal(&mut reopened, &requested).unwrap(),
            Some(PrivateExecutionReason::ClassSafetyHold {
                class: DEPENDENCY_CLASS.into(),
                culprit_action_key: culprit,
                reason: "divergence-incident",
            })
        );
        assert_eq!(reopened.differential_snapshot().unwrap(), before);
    }

    #[test]
    fn closed_workspace_rlib_samples_and_class_quarantine_are_independent_of_dependencies() {
        let path = fresh_path("workspace-rlib-class-reopen");
        let workspace;
        let culprit;
        let dependency;
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            workspace = published(&mut store, 1, 10);
            bind(&mut store, &workspace, WORKSPACE_RLIB_CLASS);
            culprit = published(&mut store, 2, 11);
            bind(&mut store, &culprit, WORKSPACE_RLIB_CLASS);
            dependency = healthy(&mut store, 3, 12);
            let policy = SamplingPolicy::sample_all(2, 10_000);
            assert!(matches!(
                serving_sample_decision(
                    &mut store,
                    &action(1),
                    ActionClassRisk::ClosedWorkspaceRlib,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ExecutePrivately(
                    PrivateExecutionReason::InsufficientVerificationSamples {
                        observed: 0,
                        required: 2
                    }
                )
            ));
            samples(&mut store, 1, 10, 2, 0);
            assert_eq!(
                serving_sample_decision(
                    &mut store,
                    &action(1),
                    ActionClassRisk::ClosedWorkspaceRlib,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ServeFromCache
            );
            // A private/unknown workspace class cannot borrow the new risk tier.
            let private = published(&mut store, 4, 13);
            bind(&mut store, &private, "private-only");
            samples(&mut store, 4, 13, 3, 0);
            assert_eq!(
                serving_sample_decision(
                    &mut store,
                    &action(4),
                    ActionClassRisk::ClosedWorkspaceRlib,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ExecutePrivately(PrivateExecutionReason::ElevatedClassRisk)
            );
            incident(&mut store, &culprit, "semantic");
            assert_eq!(decide(&mut store, 3), SampleGateDecision::ServeFromCache);
        }
        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        assert_eq!(
            refusal(&mut reopened, &workspace).unwrap(),
            Some(PrivateExecutionReason::ClassSafetyHold {
                class: WORKSPACE_RLIB_CLASS.into(),
                culprit_action_key: culprit,
                reason: "divergence-incident",
            })
        );
        assert_eq!(refusal(&mut reopened, &dependency).unwrap(), None);
    }

    #[test]
    fn expanded_workspace_classes_keep_independent_samples_and_holds() {
        for (class, risk) in [
            (NATIVE_ARCHIVE_CLASS, ActionClassRisk::ClosedNativeArchive),
            (NATIVE_COMPILE_CLASS, ActionClassRisk::ClosedNativeCompile),
            (NATIVE_LINK_CLASS, ActionClassRisk::ClosedNativeLink),
            (
                WORKSPACE_GENERATED_RLIB_CLASS,
                ActionClassRisk::GeneratedWorkspaceRlib,
            ),
            (
                WORKSPACE_GENERATED_METADATA_CLASS,
                ActionClassRisk::GeneratedWorkspaceMetadata,
            ),
            (
                WORKSPACE_NATIVE_GENERATED_RLIB_CLASS,
                ActionClassRisk::NativeGeneratedWorkspaceRlib,
            ),
            (
                WORKSPACE_NATIVE_GENERATED_METADATA_CLASS,
                ActionClassRisk::NativeGeneratedWorkspaceMetadata,
            ),
            (
                WORKSPACE_COMMITTED_RLIB_CLASS,
                ActionClassRisk::CommittedWorkspaceRlib,
            ),
            (
                WORKSPACE_COMMITTED_METADATA_CLASS,
                ActionClassRisk::CommittedWorkspaceMetadata,
            ),
            (
                WORKSPACE_MIXED_RLIB_CLASS,
                ActionClassRisk::MixedWorkspaceRlib,
            ),
            (
                WORKSPACE_MIXED_METADATA_CLASS,
                ActionClassRisk::MixedWorkspaceMetadata,
            ),
            (IMMUTABLE_DAG_RLIB_CLASS, ActionClassRisk::ImmutableDagRlib),
            (
                IMMUTABLE_DAG_METADATA_CLASS,
                ActionClassRisk::ImmutableDagMetadata,
            ),
            (
                GENERATED_IMMUTABLE_DAG_RLIB_CLASS,
                ActionClassRisk::GeneratedImmutableDagRlib,
            ),
            (
                GENERATED_IMMUTABLE_DAG_METADATA_CLASS,
                ActionClassRisk::GeneratedImmutableDagMetadata,
            ),
            (WORKSPACE_DAG_RLIB_CLASS, ActionClassRisk::WorkspaceDagRlib),
            (
                WORKSPACE_DAG_METADATA_CLASS,
                ActionClassRisk::WorkspaceDagMetadata,
            ),
            (
                GENERATED_WORKSPACE_DAG_RLIB_CLASS,
                ActionClassRisk::GeneratedWorkspaceDagRlib,
            ),
            (
                GENERATED_WORKSPACE_DAG_METADATA_CLASS,
                ActionClassRisk::GeneratedWorkspaceDagMetadata,
            ),
            (
                NATIVE_GENERATED_WORKSPACE_DAG_RLIB_CLASS,
                ActionClassRisk::NativeGeneratedWorkspaceDagRlib,
            ),
            (
                NATIVE_GENERATED_WORKSPACE_DAG_METADATA_CLASS,
                ActionClassRisk::NativeGeneratedWorkspaceDagMetadata,
            ),
            (
                PROPAGATED_NATIVE_WORKSPACE_DAG_METADATA_CLASS,
                ActionClassRisk::PropagatedNativeWorkspaceDagMetadata,
            ),
            (
                PROPAGATED_NATIVE_WORKSPACE_DAG_RLIB_CLASS,
                ActionClassRisk::PropagatedNativeWorkspaceDagRlib,
            ),
            (
                WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                ActionClassRisk::WorkspaceTerminalLeafMetadata,
            ),
            (
                WORKSPACE_TERMINAL_METADATA_CLASS,
                ActionClassRisk::WorkspaceTerminalMetadata,
            ),
            (
                GENERATED_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                ActionClassRisk::GeneratedWorkspaceTerminalLeafMetadata,
            ),
            (
                GENERATED_WORKSPACE_TERMINAL_METADATA_CLASS,
                ActionClassRisk::GeneratedWorkspaceTerminalMetadata,
            ),
            (
                NATIVE_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                ActionClassRisk::NativeWorkspaceTerminalLeafMetadata,
            ),
            (
                NATIVE_WORKSPACE_TERMINAL_METADATA_CLASS,
                ActionClassRisk::NativeWorkspaceTerminalMetadata,
            ),
        ] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            let requested = published(&mut store, 1, 10);
            bind(&mut store, &requested, class);
            let culprit = published(&mut store, 2, 11);
            bind(&mut store, &culprit, class);
            let unrelated: Vec<_> = [
                NATIVE_ARCHIVE_CLASS,
                NATIVE_COMPILE_CLASS,
                WORKSPACE_RLIB_CLASS,
                WORKSPACE_METADATA_CLASS,
                WORKSPACE_GENERATED_RLIB_CLASS,
                WORKSPACE_GENERATED_METADATA_CLASS,
                WORKSPACE_NATIVE_GENERATED_RLIB_CLASS,
                WORKSPACE_NATIVE_GENERATED_METADATA_CLASS,
                DEPENDENCY_CLASS,
                WORKSPACE_COMMITTED_RLIB_CLASS,
                WORKSPACE_COMMITTED_METADATA_CLASS,
                WORKSPACE_MIXED_RLIB_CLASS,
                WORKSPACE_MIXED_METADATA_CLASS,
                IMMUTABLE_DAG_RLIB_CLASS,
                IMMUTABLE_DAG_METADATA_CLASS,
                GENERATED_IMMUTABLE_DAG_RLIB_CLASS,
                GENERATED_IMMUTABLE_DAG_METADATA_CLASS,
                WORKSPACE_DAG_RLIB_CLASS,
                WORKSPACE_DAG_METADATA_CLASS,
                GENERATED_WORKSPACE_DAG_RLIB_CLASS,
                GENERATED_WORKSPACE_DAG_METADATA_CLASS,
                NATIVE_GENERATED_WORKSPACE_DAG_RLIB_CLASS,
                NATIVE_GENERATED_WORKSPACE_DAG_METADATA_CLASS,
                PROPAGATED_NATIVE_WORKSPACE_DAG_METADATA_CLASS,
                PROPAGATED_NATIVE_WORKSPACE_DAG_RLIB_CLASS,
                WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                WORKSPACE_TERMINAL_METADATA_CLASS,
                GENERATED_WORKSPACE_TERMINAL_LEAF_METADATA_CLASS,
                GENERATED_WORKSPACE_TERMINAL_METADATA_CLASS,
            ]
            .into_iter()
            .filter(|other_class| *other_class != class)
            .zip(3..)
            .map(|(other_class, tag)| {
                let generation = u128::from(tag) + 10;
                let key = published(&mut store, tag, generation);
                bind(&mut store, &key, other_class);
                samples(&mut store, tag, generation, 3, 0);
                key
            })
            .collect();
            let policy = SamplingPolicy::sample_all(2, 10_000);
            assert!(matches!(
                super::super::decide(&mut store, &action(1), risk, &policy, false).unwrap(),
                SampleGateDecision::ExecutePrivately(
                    PrivateExecutionReason::InsufficientVerificationSamples {
                        observed: 0,
                        required: 2
                    }
                )
            ));
            samples(&mut store, 1, 10, 2, 0);
            assert_eq!(
                super::super::decide(&mut store, &action(1), risk, &policy, false).unwrap(),
                SampleGateDecision::ServeFromCache
            );
            incident(&mut store, &culprit, "semantic");
            assert_eq!(
                refusal(&mut store, &requested).unwrap(),
                Some(PrivateExecutionReason::ClassSafetyHold {
                    class: class.into(),
                    culprit_action_key: culprit,
                    reason: "divergence-incident",
                })
            );
            for key in unrelated {
                assert_eq!(refusal(&mut store, &key).unwrap(), None);
            }
        }
    }

    #[test]
    fn native_archive_requires_its_own_evidence_and_quarantines_its_own_class() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        let native = published(&mut store, 1, 10);
        bind(&mut store, &native, NATIVE_ARCHIVE_CLASS);
        let native_peer = published(&mut store, 2, 11);
        bind(&mut store, &native_peer, NATIVE_ARCHIVE_CLASS);
        let rustc = healthy(&mut store, 3, 12);
        let policy = SamplingPolicy::sample_all(2, 10_000);
        assert!(matches!(
            super::super::decide(
                &mut store,
                &action(1),
                ActionClassRisk::ClosedNativeArchive,
                &policy,
                false
            )
            .unwrap(),
            SampleGateDecision::ExecutePrivately(
                PrivateExecutionReason::InsufficientVerificationSamples {
                    observed: 0,
                    required: 2
                }
            )
        ));
        samples(&mut store, 1, 10, 2, 0);
        assert_eq!(
            super::super::decide(
                &mut store,
                &action(1),
                ActionClassRisk::ClosedNativeArchive,
                &policy,
                false
            )
            .unwrap(),
            SampleGateDecision::ServeFromCache
        );
        incident(&mut store, &native_peer, "semantic");
        assert_eq!(
            refusal(&mut store, &native).unwrap(),
            Some(PrivateExecutionReason::ClassSafetyHold {
                class: NATIVE_ARCHIVE_CLASS.into(),
                culprit_action_key: native_peer,
                reason: "divergence-incident"
            })
        );
        assert_eq!(refusal(&mut store, &rustc).unwrap(), None);
    }

    #[test]
    fn native_compile_earns_independent_samples_and_retains_its_class_hold_after_restart() {
        let path = fresh_path("native-compile-class-reopen");
        let policy = SamplingPolicy::sample_all(2, 10_000);
        let compiler;
        let culprit;
        let archive;
        let rustc;
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            compiler = published(&mut store, 1, 10);
            bind(&mut store, &compiler, NATIVE_COMPILE_CLASS);
            culprit = published(&mut store, 2, 11);
            bind(&mut store, &culprit, NATIVE_COMPILE_CLASS);
            archive = published(&mut store, 3, 12);
            bind(&mut store, &archive, NATIVE_ARCHIVE_CLASS);
            samples(&mut store, 3, 12, 3, 0);
            rustc = healthy(&mut store, 4, 13);

            // Qualified archiver/Rust peers cannot lend their observations to
            // the compiler. Each sample is a separately recorded attempt.
            for observed in [0, 1] {
                for use_sprt in [false, true] {
                    assert_eq!(
                        super::super::decide(
                            &mut store,
                            &action(1),
                            ActionClassRisk::ClosedNativeCompile,
                            &policy,
                            use_sprt,
                        )
                        .unwrap(),
                        SampleGateDecision::ExecutePrivately(
                            PrivateExecutionReason::InsufficientVerificationSamples {
                                observed,
                                required: 2,
                            }
                        )
                    );
                }
                samples(&mut store, 1, 10, 1, 0);
            }
            for use_sprt in [false, true] {
                assert_eq!(
                    super::super::decide(
                        &mut store,
                        &action(1),
                        ActionClassRisk::ClosedNativeCompile,
                        &policy,
                        use_sprt,
                    )
                    .unwrap(),
                    SampleGateDecision::ServeFromCache,
                    "optional Rust SPRT neither enrolls nor disqualifies the native compiler class",
                );
            }
            incident(&mut store, &culprit, "native-compile-divergence");
        }

        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        let held = PrivateExecutionReason::ClassSafetyHold {
            class: NATIVE_COMPILE_CLASS.into(),
            culprit_action_key: culprit,
            reason: "divergence-incident",
        };
        assert_eq!(
            refusal(&mut reopened, &compiler).unwrap(),
            Some(held.clone())
        );
        assert_eq!(
            super::super::decide(
                &mut reopened,
                &action(1),
                ActionClassRisk::ClosedNativeCompile,
                &policy,
                false,
            )
            .unwrap(),
            SampleGateDecision::ExecutePrivately(held),
        );
        assert_eq!(refusal(&mut reopened, &archive).unwrap(), None);
        assert_eq!(refusal(&mut reopened, &rustc).unwrap(), None);
        for (tag, risk) in [
            (3, ActionClassRisk::ClosedNativeArchive),
            (4, ActionClassRisk::LowRiskRegistry),
        ] {
            assert_eq!(
                super::super::decide(&mut reopened, &action(tag), risk, &policy, false).unwrap(),
                SampleGateDecision::ServeFromCache,
                "a compiler incident must not revoke unrelated native archive/Rust evidence",
            );
        }
    }

    #[test]
    fn closed_workspace_metadata_earns_its_own_samples_and_persistent_class_quarantine() {
        let path = fresh_path("workspace-metadata-class-reopen");
        let metadata;
        let culprit;
        let archive;
        let dependency;
        let policy = SamplingPolicy::sample_all(2, 10_000);
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            metadata = published(&mut store, 1, 10);
            bind(&mut store, &metadata, WORKSPACE_METADATA_CLASS);
            culprit = published(&mut store, 2, 11);
            bind(&mut store, &culprit, WORKSPACE_METADATA_CLASS);
            archive = published(&mut store, 3, 12);
            bind(&mut store, &archive, WORKSPACE_RLIB_CLASS);
            samples(&mut store, 3, 12, 3, 0);
            dependency = healthy(&mut store, 4, 13);
            assert!(matches!(
                serving_sample_decision(
                    &mut store,
                    &action(1),
                    ActionClassRisk::ClosedWorkspaceMetadata,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ExecutePrivately(
                    PrivateExecutionReason::InsufficientVerificationSamples {
                        observed: 0,
                        required: 2
                    }
                )
            ));
            samples(&mut store, 1, 10, 2, 0);
            assert_eq!(
                serving_sample_decision(
                    &mut store,
                    &action(1),
                    ActionClassRisk::ClosedWorkspaceMetadata,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ServeFromCache
            );
            let private = published(&mut store, 5, 14);
            bind(&mut store, &private, "private-only");
            samples(&mut store, 5, 14, 3, 0);
            assert_eq!(
                serving_sample_decision(
                    &mut store,
                    &action(5),
                    ActionClassRisk::ClosedWorkspaceMetadata,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ExecutePrivately(PrivateExecutionReason::ElevatedClassRisk)
            );
            incident(&mut store, &culprit, "semantic");
            assert_eq!(decide(&mut store, 4), SampleGateDecision::ServeFromCache);
            assert_eq!(
                serving_sample_decision(
                    &mut store,
                    &action(3),
                    ActionClassRisk::ClosedWorkspaceRlib,
                    &policy
                )
                .unwrap(),
                SampleGateDecision::ServeFromCache
            );
        }
        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        assert_eq!(
            refusal(&mut reopened, &metadata).unwrap(),
            Some(PrivateExecutionReason::ClassSafetyHold {
                class: WORKSPACE_METADATA_CLASS.into(),
                culprit_action_key: culprit,
                reason: "divergence-incident",
            })
        );
        assert_eq!(refusal(&mut reopened, &archive).unwrap(), None);
        assert_eq!(refusal(&mut reopened, &dependency).unwrap(), None);
    }
}
