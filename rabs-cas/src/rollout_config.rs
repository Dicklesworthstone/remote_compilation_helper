//! Durable, versioned, atomic fleet rollout configuration store (bead R012).
//!
//! Persists [`FleetRolloutConfig`] (`schema_version = 1`) at
//! `<root>/rollout-config.v1.json` using an exclusive advisory file lock,
//! `0600` private permissions on Unix, `sync_all`, atomic `rename`, and parent
//! directory sync.
//!
//! Binding invariants:
//! - **Defaults stay unchanged**: when `rollout-config.v1.json` is absent,
//!   [`FleetRolloutStore::load_optional`] returns `Ok(None)` so existing
//!   daemons and workflows keep their unchanged default behavior.
//! - **Fail-closed on malformed settings**: corrupt JSON, unknown feature mode
//!   tokens, invalid scopes, or unsupported schema versions return an explicit
//!   [`RolloutStoreError::Config`] error and NEVER silently fall back to
//!   serving or overwrite the corrupt file.
//! - **Atomic + restart-durable**: every committed revision survives daemon
//!   restarts and preserves `prior` for one-command rollback.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rabs_protocol::rolling_upgrade::{
    CanaryCohortSpec, FeatureModeScope, FleetRolloutConfig, MatchedCanaryOutcome,
    MatchedCanarySample, PartialRolloutSummary, PeerRolloutAck, RabsFeatureMode,
    RolloutApplyResult, RolloutConfigError, RolloutDrainReceipt,
};

/// Persisted versioned fleet rollout configuration filename.
pub const ROLLOUT_CONFIG_FILE_NAME: &str = "rollout-config.v1.json";

/// Exclusive advisory lock file serializing concurrent rollout config mutations.
pub const ROLLOUT_CONFIG_LOCK_NAME: &str = "rollout-config.v1.lock";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Typed error returned by [`FleetRolloutStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutStoreError {
    /// Filesystem or locking I/O failure.
    Io(String),
    /// Schema, validation, revision conflict, or drain refusal from [`FleetRolloutConfig`].
    Config(RolloutConfigError),
}

impl fmt::Display for RolloutStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "rollout store I/O error: {msg}"),
            Self::Config(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RolloutStoreError {}

impl From<RolloutConfigError> for RolloutStoreError {
    fn from(err: RolloutConfigError) -> Self {
        Self::Config(err)
    }
}

/// Atomic, lock-serialized persistent store for [`FleetRolloutConfig`].
#[derive(Debug, Clone)]
pub struct FleetRolloutStore {
    root: PathBuf,
}

impl FleetRolloutStore {
    /// Bind a rollout config store to `root` (typically `rabsd`'s state/CAS root).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory backing this rollout store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Full path to `rollout-config.v1.json`.
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.root.join(ROLLOUT_CONFIG_FILE_NAME)
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(ROLLOUT_CONFIG_LOCK_NAME)
    }

    /// Load the persisted rollout configuration if present.
    ///
    /// Returns `Ok(None)` when `rollout-config.v1.json` does not exist so callers
    /// preserve unchanged default behavior. Fails closed on malformed JSON or
    /// unsupported schema versions.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError::Io`] on unreadable files or
    /// [`RolloutStoreError::Config`] on corrupt/malformed configuration.
    pub fn load_optional(&self) -> Result<Option<FleetRolloutConfig>, RolloutStoreError> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| RolloutStoreError::Io(format!("read {}: {err}", path.display())))?;
        let cfg = FleetRolloutConfig::from_json_str(&raw)?;
        Ok(Some(cfg))
    }

    /// Acquire the exclusive rollout lock, load the current config (or default when absent),
    /// apply `mutate`, and persist atomically iff `should_persist` returns `true`.
    ///
    /// # Errors
    /// Propagates I/O, locking, malformed-config, revision-conflict, or drain errors.
    pub fn transact<T, F, P>(
        &self,
        mutate: F,
        should_persist: P,
    ) -> Result<(FleetRolloutConfig, T), RolloutStoreError>
    where
        F: FnOnce(&mut FleetRolloutConfig) -> Result<T, RolloutConfigError>,
        P: FnOnce(&T) -> bool,
    {
        fs::create_dir_all(&self.root).map_err(|err| {
            RolloutStoreError::Io(format!("mkdir {}: {err}", self.root.display()))
        })?;

        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())
            .map_err(|err| {
                RolloutStoreError::Io(format!("open lock {}: {err}", self.lock_path().display()))
            })?;
        lock_file.lock().map_err(|err| {
            RolloutStoreError::Io(format!("lock {}: {err}", self.lock_path().display()))
        })?;

        let mut cfg = self.load_optional()?.unwrap_or_default();
        let outcome = mutate(&mut cfg)?;
        if should_persist(&outcome) {
            self.write_atomic(&cfg)?;
        }
        drop(lock_file);
        Ok((cfg, outcome))
    }

    fn write_atomic(&self, cfg: &FleetRolloutConfig) -> Result<(), RolloutStoreError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.root.join(format!(
            ".{ROLLOUT_CONFIG_FILE_NAME}.tmp.{}.{seq}",
            std::process::id()
        ));
        let payload = cfg.to_json_string();

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp = opts.open(&tmp_path).map_err(|err| {
            RolloutStoreError::Io(format!("create temp {}: {err}", tmp_path.display()))
        })?;
        tmp.write_all(payload.as_bytes()).map_err(|err| {
            RolloutStoreError::Io(format!("write temp {}: {err}", tmp_path.display()))
        })?;
        tmp.write_all(b"\n").map_err(|err| {
            RolloutStoreError::Io(format!("write newline {}: {err}", tmp_path.display()))
        })?;
        tmp.sync_all().map_err(|err| {
            RolloutStoreError::Io(format!("sync temp {}: {err}", tmp_path.display()))
        })?;
        drop(tmp);

        let dest = self.config_path();
        fs::rename(&tmp_path, &dest).map_err(|err| {
            RolloutStoreError::Io(format!(
                "rename {} -> {}: {err}",
                tmp_path.display(),
                dest.display()
            ))
        })?;
        if let Ok(dir) = File::open(&self.root) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Persist a global or scoped feature-mode transition (all 14 modes), checkpointing `prior`.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError`] on I/O, corrupt file, or revision conflict.
    pub fn set_mode(
        &self,
        scope: Option<FeatureModeScope>,
        mode: RabsFeatureMode,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<(FleetRolloutConfig, RolloutApplyResult), RolloutStoreError> {
        self.transact(
            |cfg| cfg.apply_mode_change(scope, mode, operation_id, expected_revision),
            |res| matches!(res, RolloutApplyResult::Applied { .. }),
        )
    }

    /// Persist canary coordinator/worker cohort designations and thresholds.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError`] on I/O, malformed threshold, or revision conflict.
    #[allow(clippy::too_many_arguments)]
    pub fn configure_canary(
        &self,
        canary_coordinator_id: u64,
        canary_worker_ids: Vec<u64>,
        min_required_samples: usize,
        max_latency_ratio_permille: u32,
        selected_workspace_crates: Vec<String>,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<(FleetRolloutConfig, RolloutApplyResult), RolloutStoreError> {
        self.transact(
            |cfg| {
                cfg.configure_canary(
                    canary_coordinator_id,
                    canary_worker_ids,
                    min_required_samples,
                    max_latency_ratio_permille,
                    selected_workspace_crates,
                    operation_id,
                    expected_revision,
                )
            },
            |res| matches!(res, RolloutApplyResult::Applied { .. }),
        )
    }

    /// Evaluate matched-cohort canary samples and atomically persist promotion or quarantine+rollback.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError`] on I/O, corrupt config, or revision conflict.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_matched_canary(
        &self,
        expected_cohort: &CanaryCohortSpec,
        samples: &[MatchedCanarySample],
        target_mode: RabsFeatureMode,
        promote_scope: Option<FeatureModeScope>,
        allow_live_fleet_promotion: bool,
        drain: Option<RolloutDrainReceipt>,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<(FleetRolloutConfig, MatchedCanaryOutcome), RolloutStoreError> {
        self.transact(
            |cfg| {
                cfg.evaluate_matched_canary(
                    expected_cohort,
                    samples,
                    target_mode,
                    promote_scope,
                    allow_live_fleet_promotion,
                    drain,
                    operation_id,
                    expected_revision,
                )
            },
            |outcome| {
                matches!(
                    outcome,
                    MatchedCanaryOutcome::Promoted { .. }
                        | MatchedCanaryOutcome::QuarantinedAndRolledBack { .. }
                )
            },
        )
    }

    /// Execute and persist ONE-COMMAND rollback to the preserved prior configuration snapshot.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError`] on incomplete drain, missing prior snapshot, or I/O error.
    pub fn one_command_rollback(
        &self,
        reason: &str,
        drain: &RolloutDrainReceipt,
        operation_id: Option<&str>,
    ) -> Result<(FleetRolloutConfig, RolloutApplyResult), RolloutStoreError> {
        self.transact(
            |cfg| cfg.execute_one_command_rollback(reason, drain, operation_id),
            |res| matches!(res, RolloutApplyResult::Applied { .. }),
        )
    }

    /// Record and persist a peer rollout acknowledgment or peer loss event.
    ///
    /// # Errors
    /// Returns [`RolloutStoreError`] on I/O or corrupt config.
    pub fn record_peer_ack(
        &self,
        ack: PeerRolloutAck,
    ) -> Result<(FleetRolloutConfig, PartialRolloutSummary), RolloutStoreError> {
        self.transact(|cfg| Ok(cfg.record_peer_ack(ack)), |_| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::descriptor::ActionClass;
    use rabs_protocol::rolling_upgrade::{
        CanaryIncidentTrigger, CanarySampleOutcome, DaemonDecisionAction, DaemonRoutingContext,
        PeerRolloutStatus, evaluate_daemon_routing,
    };
    use rabs_protocol::serving::TrustEvidenceTier;

    #[test]
    fn absent_store_preserves_defaults_and_persists_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FleetRolloutStore::new(dir.path());
        assert_eq!(store.load_optional().unwrap(), None);

        let (cfg1, res1) = store
            .set_mode(
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                RabsFeatureMode::ServeDependencies,
                Some("op-set-1"),
                None,
            )
            .unwrap();
        assert_eq!(res1, RolloutApplyResult::Applied { revision: 2 });
        assert_eq!(cfg1.revision, 2);

        // Idempotent retry on a fresh store handle does not double-mutate.
        let reopened = FleetRolloutStore::new(dir.path());
        let (cfg_dup, res_dup) = reopened
            .set_mode(
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                RabsFeatureMode::ServeDependencies,
                Some("op-set-1"),
                None,
            )
            .unwrap();
        assert_eq!(
            res_dup,
            RolloutApplyResult::IdempotentReplay { revision: 2 }
        );
        assert_eq!(cfg_dup, cfg1);

        // One-command rollback persists across reopen and refuses unconfirmed drain.
        let bad_drain = RolloutDrainReceipt {
            in_flight_drained: 1,
            in_flight_remaining: 1,
            drain_confirmed: false,
            ownership_preserved: true,
            duplicate_work_detected: false,
        };
        assert!(matches!(
            reopened.one_command_rollback("operator-rollback", &bad_drain, Some("op-rb-1")),
            Err(RolloutStoreError::Config(
                RolloutConfigError::DrainIncomplete(_)
            ))
        ));

        let good_drain = RolloutDrainReceipt {
            in_flight_drained: 2,
            in_flight_remaining: 0,
            drain_confirmed: true,
            ownership_preserved: true,
            duplicate_work_detected: false,
        };
        let (rolled, rb_res) = reopened
            .one_command_rollback("operator-rollback", &good_drain, Some("op-rb-1"))
            .unwrap();
        assert_eq!(rb_res, RolloutApplyResult::Applied { revision: 3 });
        assert_eq!(
            FleetRolloutStore::new(dir.path()).load_optional().unwrap(),
            Some(rolled)
        );
    }

    #[test]
    fn malformed_file_fails_closed_without_silently_serving() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FleetRolloutStore::new(dir.path());
        fs::write(store.config_path(), "{corrupt json").unwrap();
        assert!(matches!(
            store.load_optional(),
            Err(RolloutStoreError::Config(RolloutConfigError::Malformed(_)))
        ));
        // Mutations also refuse to clobber corrupt config.
        assert!(
            store
                .set_mode(None, RabsFeatureMode::Off, None, None)
                .is_err()
        );
    }

    #[test]
    fn canary_divergence_quarantines_only_affected_cohort_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FleetRolloutStore::new(dir.path());
        let _ = store
            .configure_canary(1, vec![7], 2, 1_050, vec![], Some("op-c1"), None)
            .unwrap();
        let _ = store
            .set_mode(
                Some(FeatureModeScope::Repo("cohort-b".to_owned())),
                RabsFeatureMode::ServeDependencies,
                Some("op-b1"),
                None,
            )
            .unwrap();

        let cohort_a = CanaryCohortSpec {
            workload: "cohort-a".to_owned(),
            build_id: "rabs-2.1.43".to_owned(),
            worker_id: 7,
            trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
            action_class: ActionClass::RustcDependencyCompile,
            window_start_unix_secs: 100,
            window_end_unix_secs: 200,
        };
        let div_sample = MatchedCanarySample {
            cohort: cohort_a.clone(),
            sample_timestamp_unix_secs: 150,
            baseline_rch_latency_ms: Some(100),
            canary_rabs_latency_ms: Some(90),
            outcome: CanarySampleOutcome::Diverged,
            coverage_complete: true,
            cleanup_incident: false,
            corruption_incident: false,
            identity_incident: false,
            divergence_incident: true,
        };
        let drain = RolloutDrainReceipt {
            in_flight_drained: 3,
            in_flight_remaining: 0,
            drain_confirmed: true,
            ownership_preserved: true,
            duplicate_work_detected: false,
        };
        let (_, outcome) = store
            .evaluate_matched_canary(
                &cohort_a,
                &[div_sample],
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                Some(drain),
                Some("op-eval-div"),
                None,
            )
            .unwrap();
        assert!(matches!(
            outcome,
            MatchedCanaryOutcome::QuarantinedAndRolledBack {
                trigger: CanaryIncidentTrigger::DivergenceIncident,
                ..
            }
        ));

        let (_, summary) = store
            .record_peer_ack(PeerRolloutAck {
                peer_id: "worker-7".to_owned(),
                applied_revision: 1,
                status: PeerRolloutStatus::Lost,
                detail: Some("unreachable".to_owned()),
            })
            .unwrap();
        assert!(!summary.fully_converged());

        // Reload from disk after simulated restart.
        let reloaded = FleetRolloutStore::new(dir.path())
            .load_optional()
            .unwrap()
            .expect("persisted config");
        let a_dec = evaluate_daemon_routing(
            &reloaded,
            &DaemonRoutingContext {
                repo: "cohort-a",
                action_class: ActionClass::RustcDependencyCompile,
                worker_id: 7,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("dep"),
                remote_worker_available: true,
            },
        );
        assert!(a_dec.quarantined);
        assert_eq!(
            a_dec.decision_action,
            DaemonDecisionAction::PassThroughStock
        );

        let b_dec = evaluate_daemon_routing(
            &reloaded,
            &DaemonRoutingContext {
                repo: "cohort-b",
                action_class: ActionClass::RustcDependencyCompile,
                worker_id: 8,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("dep"),
                remote_worker_available: true,
            },
        );
        assert!(!b_dec.quarantined);
        assert_eq!(b_dec.decision_action, DaemonDecisionAction::ServeOrExecute);
    }
}
