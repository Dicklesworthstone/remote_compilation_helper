//! Scheduler admission requirements and disk-pressure policy.
//!
//! Evaluates workers before selection using pressure state, headroom
//! estimates, and hysteresis to produce admission verdicts.  Critical
//! pressure is always a hard reject.  Warning pressure or insufficient
//! headroom result in scoring penalties or soft rejections.  Hysteresis
//! prevents rapid oscillation when disk free space hovers near a threshold.
//!
//! Execution requirements are hard constraints shared by selection and slot
//! reservation. They inspect current capability evidence without remote I/O;
//! reservation holds that evidence stable until accounting commits.
//!
//! # Disk-policy fail-open guarantee
//!
//! The admission gate never blocks *all* workers silently.  Callers
//! (the selection pipeline) track soft-rejected workers in a fallback
//! list and can still choose them when no admitted worker remains.

#![allow(dead_code)] // Consumers in follow-on beads.

use crate::disk_pressure::PressureState;
use crate::headroom::HeadroomEstimator;
use crate::workers::WorkerState;
use rch_common::{
    CompilationKind, RequiredRuntime, SelectionRequest, ToolchainInfo, WorkerCapabilities,
    WorkerId, classify_command,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::debug;

/// Maximum reuse window for a definitive concrete-toolchain execution check.
/// Capability refreshes and worker reloads revoke evidence earlier. Selection
/// may reuse a refusal; reservation always requires a fresh successful check.
pub(crate) const TOOLCHAIN_PREFLIGHT_TTL: Duration = Duration::from_secs(600);

/// Rust standard libraries belong to one exact toolchain. In particular, a
/// compound command's targets must never be checked against another part's pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RustTargetRequirement {
    pub(crate) toolchain: String,
    pub(crate) targets: Vec<String>,
}

/// Immutable execution requirements for one selection/reservation attempt.
///
/// Borrow the request's tool list and version data; only command-derived keys
/// are computed here. This keeps command classification outside worker locks
/// and avoids cloning each worker's capability inventory at admission.
pub(crate) struct ExecutionRequirements<'a> {
    request: &'a SelectionRequest,
    native_tool: Option<&'static str>,
    component: Option<&'static str>,
    component_toolchain: Option<String>,
    preflight_toolchain: Option<String>,
    preflight_targets: Vec<RustTargetRequirement>,
    preflight_cache_key: Option<String>,
    preflight_requirement_error: Option<String>,
    source_topology: Option<&'a rch_common::SourceTopology>,
}

impl<'a> ExecutionRequirements<'a> {
    pub(crate) fn new(request: &'a SelectionRequest) -> Self {
        let component = required_rustup_component(request);
        let component_toolchain = component.and_then(|_| required_component_toolchain(request));
        let (preflight_targets, mut preflight_requirement_error) =
            match required_rust_targets(request) {
                Ok(targets) => (targets, None),
                Err(reason) => (Vec::new(), Some(reason)),
            };
        let preflight_toolchain = preflight_targets
            .first()
            .map(|requirement| requirement.toolchain.clone())
            .or_else(|| {
                request
                    .toolchain
                    .as_ref()
                    .map(ToolchainInfo::rustup_toolchain)
            });
        if preflight_toolchain
            .as_deref()
            .is_some_and(|name| name.contains('\0'))
        {
            preflight_requirement_error = Some("toolchain_preflight_invalid_toolchain".into());
        }
        let preflight_cache_key = if preflight_targets.is_empty() {
            // Preserve existing compiler-only cache entries. Targeted keys
            // occupy a disjoint namespace and encode both ownership and set.
            preflight_toolchain.clone()
        } else {
            Some(format!(
                "\0rust-targets-v1:{}",
                serde_json::to_string(&preflight_targets)
                    .expect("Rust target requirements contain only strings")
            ))
        };
        Self {
            request,
            native_tool: request
                .command
                .as_deref()
                .and_then(rch_common::patterns::native_tool_for_command),
            component,
            component_toolchain,
            preflight_toolchain,
            preflight_targets,
            preflight_cache_key,
            preflight_requirement_error,
            source_topology: None,
        }
    }

    /// Bind the exact candidate namespace at final reservation, rather than
    /// the client fallback root that other workers may override differently.
    pub(crate) fn with_source_topology(mut self, topology: &'a rch_common::SourceTopology) -> Self {
        self.source_topology = Some(topology);
        self
    }

    pub(crate) fn required_runtime(&self) -> RequiredRuntime {
        self.request.required_runtime
    }

    /// Only a single selector is a pin. The Unix client sends both worker
    /// and preferred_workers when steering an automatic retry. Preserving
    /// the request as received also preserves queued selection identities.
    pub(crate) fn pins(&self, id: &rch_common::WorkerId) -> bool {
        self.request.preferred_workers.as_slice() == std::slice::from_ref(id)
    }

    /// A missing default Rust toolchain does not rule out an installed pin.
    /// Use the same resolved toolchains as execution preflight, and require
    /// Cargo and rustc evidence from one installed owner. Inventory only lets
    /// the worker reach preflight; reservation still needs its fresh verdict.
    pub(crate) fn runtime_available(&self, capabilities: &WorkerCapabilities) -> bool {
        let runtime = self.required_runtime();
        if capabilities.has_runtime(runtime) {
            return true;
        }
        if !runtime.needs_rust_toolchain()
            || (runtime == RequiredRuntime::Zig && !capabilities.has_zig())
        {
            return false;
        }

        let has_toolchain_runtime = |toolchain: &str| {
            capabilities.rustup_toolchains.iter().any(|installed| {
                installed.strip_prefix(toolchain).is_some_and(|suffix| {
                    (suffix.is_empty() || suffix.starts_with('-'))
                        && ["rustc", "cargo"].into_iter().all(|component| {
                            capabilities.rustup_components.iter().any(|fact| {
                                fact.split_once(':') == Some((installed.as_str(), component))
                            })
                        })
                })
            })
        };
        if self.preflight_targets.is_empty() {
            self.preflight_toolchain()
                .is_some_and(has_toolchain_runtime)
        } else {
            self.preflight_targets
                .iter()
                .all(|requirement| has_toolchain_runtime(&requirement.toolchain))
        }
    }

    pub(crate) fn preflight_toolchain(&self) -> Option<&str> {
        self.preflight_toolchain.as_deref()
    }

    pub(crate) fn preflight_targets(&self) -> &[RustTargetRequirement] {
        &self.preflight_targets
    }

    pub(crate) fn preflight_cache_key(&self) -> Option<&str> {
        self.preflight_cache_key.as_deref()
    }

    pub(crate) fn preflight_requirement_error(&self) -> Option<&str> {
        self.preflight_requirement_error.as_deref()
    }

    pub(crate) fn tool_mismatch(&self, capabilities: &WorkerCapabilities) -> Option<String> {
        required_tool_capability_mismatch(self.request, capabilities).or_else(|| {
            let tool = self.native_tool?;
            capabilities
                .native_tools
                .missing_reason(tool)
                .map(|reason| format!("capability_missing:native_tool:{tool}:{reason}"))
        })
    }

    pub(crate) fn component_mismatch(&self, capabilities: &WorkerCapabilities) -> Option<String> {
        let component = self.component?;
        let Some(toolchain) = self.component_toolchain.as_deref() else {
            return Some(format!(
                "capability_missing:rustup_component:<unknown>:{component}"
            ));
        };
        (!capabilities.has_rustup_component(toolchain, component))
            .then(|| format!("capability_missing:rustup_component:{toolchain}:{component}"))
    }

    /// Runtime inventory proves Rust is available, not which compiler a named
    /// rustup toolchain runs. Selection and final reservation separately require
    /// a fresh successful preflight for the exact requested toolchain; the
    /// worker's default rustc version cannot reject an installed alternative.
    pub(crate) fn capabilities_satisfied(&self, capabilities: &WorkerCapabilities) -> bool {
        self.runtime_available(capabilities)
            && self.preflight_requirement_error.is_none()
            && self.tool_mismatch(capabilities).is_none()
            && self.component_mismatch(capabilities).is_none()
            && self.source_topology.is_none_or(|topology| {
                capabilities.is_topology_healthy_for(Some(topology)) != Some(false)
            })
    }
}

/// Reuse the shared literal-target parser separately for every shell command.
/// Its policy deliberately excludes custom JSON targets, opaque expansion,
/// non-Rust options and program arguments after Cargo's `--`.
fn required_rust_targets(request: &SelectionRequest) -> Result<Vec<RustTargetRequirement>, String> {
    let Some(command) = request.command.as_deref() else {
        return Ok(Vec::new());
    };
    let parts: Vec<_> = rch_common::split_shell_commands(command)
        .into_iter()
        .map(|part| {
            (
                part,
                rch_common::admit_preflight::preflight(part, false).required,
            )
        })
        .collect();
    if !parts
        .iter()
        .any(|(_, required)| !required.needs_targets.is_empty())
    {
        return Ok(Vec::new());
    }
    let mut requirements = BTreeMap::<String, Vec<String>>::new();
    let mut inherited_toolchain_known = true;
    for (part, required) in parts {
        if !required.needs_cargo {
            // A shell prefix can change cwd, export/unset RUSTUP_TOOLCHAIN,
            // or source arbitrary state. A later explicit pin is still
            // authoritative; the original project's inherited pin is not.
            inherited_toolchain_known = false;
            continue;
        }
        let targets = required.needs_targets;
        let toolchain = match toolchain_from_command_text(part) {
            Ok(command_toolchain) => required.needs_toolchains.first().cloned()
                .or(command_toolchain)
                .or_else(|| inherited_toolchain_known.then(|| request
                    .toolchain
                    .as_ref()
                    .filter(|toolchain| toolchain.is_valid_rustup_argument())
                    .map(ToolchainInfo::rustup_toolchain)).flatten()),
            Err(_) => None,
        }
        .ok_or_else(|| {
            format!(
                "capability_missing:rustup_target:unknown_toolchain:{}:specify a literal +toolchain or project toolchain",
                targets.join(",")
            )
        })?;
        requirements.entry(toolchain).or_default().extend(targets);
    }
    Ok(requirements
        .into_iter()
        .map(|(toolchain, mut targets)| {
            targets.sort();
            targets.dedup();
            RustTargetRequirement { toolchain, targets }
        })
        .collect())
}

pub(crate) fn required_rustup_component(request: &SelectionRequest) -> Option<&'static str> {
    let command = request.command.as_deref()?;
    let classification = classify_command(command);
    if matches!(classification.kind, Some(CompilationKind::CargoClippy)) {
        return Some("clippy");
    }

    // Ordinary `cargo fmt` stays local. The remotely admitted form is the
    // exact clean-overlay `cargo fmt --check` lane tagged by the hook.
    if request.project.contains("::clean-overlay::") && direct_cargo_fmt_check(command) {
        return Some("rustfmt");
    }
    None
}

fn direct_cargo_fmt_check(command: &str) -> bool {
    let tokens = command
        .split_whitespace()
        .map(|token| token.trim_matches(['\'', '"']))
        .collect::<Vec<_>>();
    let Some(cargo_index) = tokens.iter().position(|token| {
        *token == "cargo"
            || token
                .rsplit_once('/')
                .is_some_and(|(_, name)| name == "cargo")
    }) else {
        return false;
    };
    let mut subcommand_index = cargo_index + 1;
    if tokens
        .get(subcommand_index)
        .is_some_and(|token| token.starts_with('+'))
    {
        subcommand_index += 1;
    }
    tokens.get(subcommand_index) == Some(&"fmt")
        && tokens[subcommand_index + 1..].contains(&"--check")
}

/// Preserve the command-pin precedence used by component admission (issue #63).
pub(crate) fn toolchain_from_command_text(
    command: &str,
) -> Result<Option<String>, rch_common::UnresolvedCommandToolchain> {
    rch_common::rustup_toolchain_from_command(command)
}

/// A command's own pin governs its component requirements before the project
/// toolchain, including job requests that do not carry project toolchain data.
pub(crate) fn required_component_toolchain(request: &SelectionRequest) -> Option<String> {
    match request.command.as_deref().map(toolchain_from_command_text) {
        Some(Ok(Some(name))) => Some(name),
        Some(Err(_)) => None,
        _ => request
            .toolchain
            .as_ref()
            .map(ToolchainInfo::rustup_toolchain),
    }
}

/// The first unverified named tool or exact runtime version. Preserve the
/// distinction between a pending probe, a failed probe, and an undeclared tool.
pub(crate) fn required_tool_capability_mismatch(
    request: &SelectionRequest,
    capabilities: &WorkerCapabilities,
) -> Option<String> {
    request.required_tools.iter().find_map(|tool| {
        if let Some(check) = rch_common::tool_requirement::check_exact_runtime(
            tool,
            capabilities.node_version.as_deref(),
            capabilities.bun_version.as_deref(),
        ) {
            return check.err();
        }
        // Incomplete or contradictory observations cannot authorize a job.
        // Pending takes precedence over both stale positive and negative facts.
        let reason = if capabilities.tools_pending.contains(tool) {
            Some("probe_pending")
        } else if capabilities.tools_absent.contains(tool) {
            Some("probe_failed")
        } else if capabilities.tools_present.contains(tool) {
            None
        } else {
            Some("not_declared")
        };
        reason.map(|reason| format!("capability_missing:tool:{tool}:{reason}"))
    })
}

#[cfg(test)]
pub(crate) fn rustup_component_capability_mismatch(
    request: &SelectionRequest,
    capabilities: &WorkerCapabilities,
) -> Option<String> {
    ExecutionRequirements::new(request).component_mismatch(capabilities)
}

// =========================================================================
// Configuration
// =========================================================================

/// Configuration for the admission gate.
#[derive(Debug, Clone)]
pub struct AdmissionConfig {
    /// Hard free-disk floor from the daemon selection configuration (GB).
    /// Unknown disk capacity remains fail-open.
    pub min_free_gb: Option<f64>,
    /// Minimum headroom score (0.0-1.0) required for admission.
    /// Workers scoring below this are rejected.
    pub min_headroom_score: f64,
    /// Pressure penalty applied when worker is in Warning state (0.0-1.0).
    pub warning_pressure_penalty: f64,
    /// Pressure penalty applied when telemetry is stale (0.0-1.0).
    /// Fail-open: small penalty rather than rejection.
    pub telemetry_gap_penalty: f64,
    /// Number of consecutive healthy evaluations required to re-admit
    /// a previously rejected worker (hysteresis recovery).
    pub hysteresis_recover_count: u32,
    /// Minimum cooldown duration before a rejected worker is re-evaluated
    /// for recovery.
    pub hysteresis_cooldown: Duration,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            min_free_gb: None,
            min_headroom_score: 0.2,
            warning_pressure_penalty: 0.4,
            telemetry_gap_penalty: 0.15,
            hysteresis_recover_count: 3,
            hysteresis_cooldown: Duration::from_secs(30),
        }
    }
}

// =========================================================================
// Verdict
// =========================================================================

/// Outcome of an admission evaluation for a single worker.
#[derive(Debug, Clone, Serialize)]
pub enum AdmissionVerdict {
    /// Worker admitted for selection with optional scoring penalties.
    Admit {
        /// Pressure-based scoring penalty (0.0 = none, up to 1.0).
        pressure_penalty: f64,
        /// Headroom score from the estimator (0.0-1.0).
        headroom_score: f64,
    },
    /// Worker rejected from selection with explicit reason.
    Reject {
        /// Machine-readable reason code.
        reason_code: String,
        /// Human-readable rejection reason.
        reason: String,
    },
}

impl AdmissionVerdict {
    /// Whether this verdict admits the worker.
    pub fn is_admitted(&self) -> bool {
        matches!(self, AdmissionVerdict::Admit { .. })
    }

    /// Pressure penalty for scoring (0.0 for admitted, 1.0 for rejected).
    pub fn pressure_penalty(&self) -> f64 {
        match self {
            AdmissionVerdict::Admit {
                pressure_penalty, ..
            } => *pressure_penalty,
            AdmissionVerdict::Reject { .. } => 1.0,
        }
    }
}

// =========================================================================
// Hysteresis State
// =========================================================================

/// Per-worker hysteresis state tracking admission history.
#[derive(Debug, Clone)]
struct WorkerHysteresis {
    /// Whether the worker was last admitted (`true`) or rejected (`false`).
    last_admitted: bool,
    /// Timestamp of the most recent rejection.
    last_rejected_at: Option<Instant>,
    /// Count of consecutive evaluations where the raw decision was "admit"
    /// since the last rejection.
    consecutive_healthy: u32,
}

impl Default for WorkerHysteresis {
    fn default() -> Self {
        Self {
            last_admitted: true, // fail-open: assume admitted
            last_rejected_at: None,
            consecutive_healthy: 0,
        }
    }
}

// =========================================================================
// Admission Gate
// =========================================================================

/// Scheduler admission gate that evaluates workers for build safety.
///
/// Combines pressure state, headroom estimates, and hysteresis to produce
/// per-worker admission verdicts consumed by the selection pipeline.
pub struct AdmissionGate {
    config: AdmissionConfig,
    headroom: Arc<HeadroomEstimator>,
    /// Per-worker hysteresis tracking (across selection rounds).
    hysteresis: Arc<RwLock<HashMap<String, WorkerHysteresis>>>,
    /// Latest verdicts from the current selection round (cleared per round).
    latest_verdicts: RwLock<HashMap<String, AdmissionVerdict>>,
}

impl AdmissionGate {
    /// Create a new admission gate.
    pub fn new(config: AdmissionConfig, headroom: Arc<HeadroomEstimator>) -> Self {
        Self {
            config,
            headroom,
            hysteresis: Arc::new(RwLock::new(HashMap::new())),
            latest_verdicts: RwLock::new(HashMap::new()),
        }
    }

    /// Give a concurrent selection its own verdict cache while preserving
    /// worker recovery history across requests.
    pub fn for_selection(&self) -> Self {
        Self {
            config: self.config.clone(),
            headroom: self.headroom.clone(),
            hysteresis: self.hysteresis.clone(),
            latest_verdicts: RwLock::new(HashMap::new()),
        }
    }

    /// Clear cached verdicts at the start of a new selection round.
    pub async fn begin_round(&self) {
        self.latest_verdicts.write().await.clear();
    }

    /// Evaluate a worker for admission into the selection pool.
    ///
    /// Called once per worker per selection round.  The verdict is cached
    /// for later retrieval by [`get_pressure_penalty`].
    pub async fn evaluate(
        &self,
        worker: &WorkerState,
        worker_id: &str,
        project_id: &str,
    ) -> AdmissionVerdict {
        let pressure = worker.pressure_assessment().await;

        // Critical pressure: always hard reject (no hysteresis override).
        if pressure.state == PressureState::Critical {
            let verdict = AdmissionVerdict::Reject {
                reason_code: "admission_critical_pressure".to_string(),
                reason: format!(
                    "critical pressure (confidence={}, rule={})",
                    pressure.confidence, pressure.policy_rule
                ),
            };
            self.record_rejection(worker_id).await;
            self.cache_verdict(worker_id, &verdict).await;
            return verdict;
        }

        // The floor and headroom are capacity checks, so they read the build
        // disk; a small tmpfs /tmp only matters through `pressure.state` (GH #78).
        let disk_free_gb = pressure.capacity_free_gb();
        if let (Some(free_gb), Some(floor_gb)) = (disk_free_gb, self.config.min_free_gb)
            && free_gb <= floor_gb
        {
            let verdict = AdmissionVerdict::Reject {
                reason_code: "admission_disk_floor".to_string(),
                reason: format!(
                    "free disk {free_gb:.1}GB <= configured floor {floor_gb:.1}GB{}",
                    pressure.capacity_location()
                ),
            };
            self.record_rejection(worker_id).await;
            self.cache_verdict(worker_id, &verdict).await;
            return verdict;
        }

        // Missing disk telemetry is unknown, not a full disk. Keep the
        // fail-open penalty without recording a spurious hysteresis rejection
        // during startup before the first capability probe arrives.
        let wid = WorkerId::new(worker_id);
        let h_score = match disk_free_gb {
            Some(free_gb) => {
                // Without a build-disk sample this is the tightest mount.
                let disk = match pressure.build_disk_free_gb {
                    Some(_) => (worker.admission_disk_capacity().await)
                        .and_then(|sample| sample.smaller_disk()),
                    None => None,
                };
                self.headroom
                    .headroom_score(&wid, project_id, free_gb, disk)
                    .await
            }
            None => 1.0,
        };

        // Insufficient headroom: reject (immediate, safety first).
        if h_score < self.config.min_headroom_score {
            let verdict = AdmissionVerdict::Reject {
                reason_code: "admission_insufficient_headroom".to_string(),
                reason: format!(
                    "headroom score {:.2} < min {:.2} (free={:.1}GB{})",
                    h_score,
                    self.config.min_headroom_score,
                    disk_free_gb.unwrap_or(0.0),
                    pressure.capacity_location()
                ),
            };
            self.record_rejection(worker_id).await;
            self.cache_verdict(worker_id, &verdict).await;
            return verdict;
        }

        // Raw eval says admit — apply hysteresis for recovery from prior rejection.
        if self.is_hysteresis_blocked(worker_id).await {
            let verdict = AdmissionVerdict::Reject {
                reason_code: "admission_hysteresis_cooldown".to_string(),
                reason: format!(
                    "hysteresis recovery (needs {} consecutive healthy evals)",
                    self.config.hysteresis_recover_count
                ),
            };
            self.cache_verdict(worker_id, &verdict).await;
            return verdict;
        }

        // Worker admitted — record healthy evaluation and compute penalty.
        self.record_admission(worker_id).await;

        let mut pressure_penalty = match pressure.state {
            PressureState::Warning => self.config.warning_pressure_penalty,
            PressureState::TelemetryGap => self.config.telemetry_gap_penalty,
            PressureState::Healthy => 0.0,
            PressureState::Critical => unreachable!(),
        };
        if disk_free_gb.is_none() {
            pressure_penalty = pressure_penalty.max(self.config.telemetry_gap_penalty);
        }

        let verdict = AdmissionVerdict::Admit {
            pressure_penalty,
            headroom_score: h_score,
        };
        self.cache_verdict(worker_id, &verdict).await;

        debug!(
            worker_id,
            pressure_penalty,
            headroom_score = h_score,
            pressure_state = %pressure.state,
            "admission: worker admitted"
        );

        verdict
    }

    /// Get the cached pressure penalty for a worker in the current round.
    ///
    /// Returns 0.0 (no penalty) if the worker was not evaluated, preserving
    /// fail-open semantics.
    pub async fn get_pressure_penalty(&self, worker_id: &str) -> f64 {
        self.latest_verdicts
            .read()
            .await
            .get(worker_id)
            .map(|v| v.pressure_penalty())
            .unwrap_or(0.0)
    }

    /// Get the cached admission verdict for a worker in the current round.
    ///
    /// Returns `None` if the worker was not evaluated in this round.
    pub async fn cached_verdict(&self, worker_id: &str) -> Option<AdmissionVerdict> {
        self.latest_verdicts.read().await.get(worker_id).cloned()
    }

    /// Snapshot rejection codes for the selection audit, without advancing
    /// recovery hysteresis. Sort workers so diagnostics are deterministic.
    pub async fn rejection_codes(&self) -> Vec<(String, String)> {
        let verdicts = self.latest_verdicts.read().await;
        let mut rejections: Vec<_> = verdicts
            .iter()
            .filter_map(|(worker, verdict)| match verdict {
                AdmissionVerdict::Reject { reason_code, .. } => {
                    Some((worker.clone(), reason_code.clone()))
                }
                AdmissionVerdict::Admit { .. } => None,
            })
            .collect();
        rejections.sort();
        rejections
    }

    /// Get the current hysteresis state for a worker (for diagnostics).
    ///
    /// Returns `(last_admitted, consecutive_healthy)`.
    pub async fn worker_hysteresis_state(&self, worker_id: &str) -> Option<(bool, u32)> {
        self.hysteresis
            .read()
            .await
            .get(worker_id)
            .map(|h| (h.last_admitted, h.consecutive_healthy))
    }

    /// Reset hysteresis state for a worker (e.g. after manual intervention).
    pub async fn reset_hysteresis(&self, worker_id: &str) {
        self.hysteresis.write().await.remove(worker_id);
    }

    // ----- internal helpers -----

    async fn cache_verdict(&self, worker_id: &str, verdict: &AdmissionVerdict) {
        self.latest_verdicts
            .write()
            .await
            .insert(worker_id.to_string(), verdict.clone());
    }

    async fn record_rejection(&self, worker_id: &str) {
        let mut state = self.hysteresis.write().await;
        let entry = state.entry(worker_id.to_string()).or_default();
        entry.last_admitted = false;
        entry.last_rejected_at = Some(Instant::now());
        entry.consecutive_healthy = 0;
    }

    async fn record_admission(&self, worker_id: &str) {
        let mut state = self.hysteresis.write().await;
        let entry = state.entry(worker_id.to_string()).or_default();
        entry.last_admitted = true;
        entry.consecutive_healthy = entry.consecutive_healthy.saturating_add(1);
    }

    /// Check if a worker is blocked from re-admission due to hysteresis.
    ///
    /// Returns `true` when the worker must remain rejected (still in cooldown
    /// or hasn't accumulated enough consecutive healthy evaluations).
    async fn is_hysteresis_blocked(&self, worker_id: &str) -> bool {
        let mut state = self.hysteresis.write().await;
        let entry = state.entry(worker_id.to_string()).or_default();

        // If worker was last admitted, no hysteresis block.
        if entry.last_admitted {
            return false;
        }

        // Still in cooldown period after rejection.
        if let Some(rejected_at) = entry.last_rejected_at
            && rejected_at.elapsed() < self.config.hysteresis_cooldown
        {
            return true;
        }

        // Past cooldown — count this healthy evaluation.
        entry.consecutive_healthy = entry.consecutive_healthy.saturating_add(1);

        if entry.consecutive_healthy >= self.config.hysteresis_recover_count {
            // Recovery complete — clear rejection state.
            entry.last_admitted = true;
            entry.consecutive_healthy = 0;
            entry.last_rejected_at = None;
            false
        } else {
            true
        }
    }
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_pressure::{PressureAssessment, PressureConfidence};
    use crate::headroom::HeadroomConfig;
    use crate::history::BuildHistory;
    use rch_common::{BuildLocation, BuildRecord, WorkerConfig, test_guard};

    fn target_request(command: &str, toolchain: Option<&str>) -> SelectionRequest {
        serde_json::from_value(serde_json::json!({
            "project": "rust-target-admission",
            "estimated_cores": 1,
            "command": command,
            "toolchain": toolchain.map(|name| ToolchainInfo::new(name, None, "")),
        }))
        .unwrap()
    }

    #[test]
    fn pinned_runtime_uses_the_requested_toolchain_without_a_default() {
        for (pin, installed) in [
            ("stable", "stable-x86_64-unknown-linux-gnu"),
            ("beta", "beta-aarch64-apple-darwin"),
            ("1.99.0", "1.99.0-x86_64-unknown-linux-gnu"),
            (
                "nightly-2026-08-31",
                "nightly-2026-08-31-x86_64-unknown-linux-gnu",
            ),
            (
                "1.99.0-x86_64-unknown-linux-gnu",
                "1.99.0-x86_64-unknown-linux-gnu",
            ),
        ] {
            let capabilities = WorkerCapabilities {
                rustup_toolchains: vec![installed.into()],
                rustup_components: vec![format!("{installed}:rustc"), format!("{installed}:cargo")],
                ..Default::default()
            };
            let mut request = target_request(&format!("cargo +{pin} build"), Some(pin));
            request.required_runtime = RequiredRuntime::Rust;
            let requirements = ExecutionRequirements::new(&request);
            assert!(!capabilities.has_runtime(RequiredRuntime::Rust));
            assert!(requirements.capabilities_satisfied(&capabilities), "{pin}");
            assert_eq!(requirements.preflight_cache_key(), Some(pin));

            // Project toolchain files and structured callers have the same
            // requirement even without an explicit +selector in the command.
            request.command = Some("cargo build".into());
            assert!(ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities));
            request.command = None;
            assert!(ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities));
            request.toolchain = None;
            assert!(!ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities));
        }
    }

    #[test]
    fn pinned_runtime_requires_both_components_on_one_installed_owner() {
        let mut request = target_request("cargo +1.99.0 build", Some("1.99.0"));
        request.required_runtime = RequiredRuntime::Rust;
        let requirements = ExecutionRequirements::new(&request);
        for (toolchains, components) in [
            (vec![], vec!["1.99.0:rustc", "1.99.0:cargo"]),
            (vec!["1.99.0"], vec![]),
            (vec!["1.99.0"], vec!["1.99.0:rustc"]),
            (vec!["1.99.0"], vec!["1.99.0:cargo"]),
            (vec!["1.99.0"], vec!["1.99.0:rustc", "stable:cargo"]),
            (vec!["1.99.0"], vec!["stable:rustc", "1.99.0:cargo"]),
            (vec!["1.99.01"], vec!["1.99.01:rustc", "1.99.01:cargo"]),
            (
                vec![
                    "1.99.0-x86_64-unknown-linux-gnu",
                    "1.99.0-aarch64-unknown-linux-gnu",
                ],
                vec![
                    "1.99.0-x86_64-unknown-linux-gnu:rustc",
                    "1.99.0-aarch64-unknown-linux-gnu:cargo",
                ],
            ),
        ] {
            let capabilities = WorkerCapabilities {
                rustup_toolchains: toolchains.into_iter().map(str::to_owned).collect(),
                rustup_components: components.into_iter().map(str::to_owned).collect(),
                ..Default::default()
            };
            assert!(
                !requirements.capabilities_satisfied(&capabilities),
                "incomplete or unrelated inventory must not supply Rust: {capabilities:?}"
            );
        }
    }

    #[test]
    fn pinned_runtime_requires_every_targeted_toolchain() {
        let mut request = target_request(
            "cargo +stable build --target wasm32-wasip1 && cargo +nightly check --target thumbv7em-none-eabi",
            None,
        );
        request.required_runtime = RequiredRuntime::Rust;
        let requirements = ExecutionRequirements::new(&request);
        let mut capabilities = WorkerCapabilities {
            rustup_toolchains: vec!["stable".into(), "nightly".into()],
            rustup_components: vec!["stable:rustc".into(), "stable:cargo".into()],
            ..Default::default()
        };
        assert!(!requirements.capabilities_satisfied(&capabilities));
        capabilities
            .rustup_components
            .extend(["nightly:rustc".into(), "nightly:cargo".into()]);
        assert!(requirements.capabilities_satisfied(&capabilities));
        assert_eq!(requirements.preflight_targets().len(), 2);
    }

    #[test]
    fn rust_target_admission_binds_each_target_to_its_effective_toolchain() {
        let request = target_request(
            "RUSTUP_TOOLCHAIN=beta cargo +stable build --target wasm32-wasip1 && cargo +nightly check --target thumbv7em-none-eabi",
            Some("project-pin"),
        );
        let requirements = ExecutionRequirements::new(&request);
        assert_eq!(
            requirements.preflight_targets(),
            &[
                RustTargetRequirement {
                    toolchain: "nightly".into(),
                    targets: vec!["thumbv7em-none-eabi".into()],
                },
                RustTargetRequirement {
                    toolchain: "stable".into(),
                    targets: vec!["wasm32-wasip1".into()],
                },
            ]
        );
        assert!(requirements.preflight_requirement_error().is_none());
        assert!(
            !requirements
                .preflight_cache_key()
                .unwrap()
                .contains("project-pin")
        );

        let request = target_request(
            "cargo +stable build && env RUSTUP_TOOLCHAIN=nightly cargo build --target wasm32-wasip1",
            None,
        );
        let requirements = ExecutionRequirements::new(&request);
        assert_eq!(requirements.preflight_targets().len(), 2);
        assert_eq!(requirements.preflight_targets()[1].toolchain, "stable");
        assert!(requirements.preflight_targets()[1].targets.is_empty());

        let request = target_request(
            "cargo +stable build --target wasm32-wasip1 && cargo build",
            Some("nightly"),
        );
        let requirements = ExecutionRequirements::new(&request);
        assert_eq!(requirements.preflight_targets().len(), 2);
        assert_eq!(requirements.preflight_targets()[0].toolchain, "nightly");
        assert!(requirements.preflight_targets()[0].targets.is_empty());
    }

    #[test]
    fn rust_target_preflight_cache_keys_preserve_ownership_and_normalize_sets() {
        let key = |command: &str| {
            let request = target_request(command, Some("stable"));
            ExecutionRequirements::new(&request)
                .preflight_cache_key()
                .unwrap()
                .to_owned()
        };
        let canonical = key("cargo build --target wasm32-wasip1 --target thumbv7em-none-eabi");
        assert_eq!(
            canonical,
            key(
                "cargo build --target thumbv7em-none-eabi --target wasm32-wasip1 --target wasm32-wasip1"
            )
        );
        assert_eq!(key("cargo build"), "stable");
        for other in [
            "cargo build",
            "cargo build --target wasm32-wasip1",
            "cargo +nightly build --target wasm32-wasip1 --target thumbv7em-none-eabi",
        ] {
            assert_ne!(canonical, key(other), "{other}");
        }
        assert_ne!(
            key(
                "cargo +stable build --target wasm32-wasip1 && cargo +nightly build --target thumbv7em-none-eabi"
            ),
            key(
                "cargo +nightly build --target wasm32-wasip1 && cargo +stable build --target thumbv7em-none-eabi"
            )
        );
        assert_ne!(
            key("cargo +nightly build --target wasm32-wasip1 && cargo build"),
            key("cargo +nightly build --target wasm32-wasip1")
        );
    }

    #[test]
    fn rust_target_admission_refuses_unknown_owner_with_explicit_pin_remedy() {
        for (command, project) in [
            ("cargo build --target wasm32-wasip1", None),
            (
                "env -u RUSTUP_TOOLCHAIN cargo build --target wasm32-wasip1",
                Some("stable"),
            ),
            (
                "RUSTUP_TOOLCHAIN=$CHANNEL cargo build --target wasm32-wasip1",
                Some("stable"),
            ),
        ] {
            let request = target_request(command, project);
            let requirements = ExecutionRequirements::new(&request);
            assert!(
                requirements
                    .preflight_requirement_error()
                    .unwrap()
                    .contains("specify a literal +toolchain or project toolchain"),
                "{command}"
            );
            assert!(!requirements.capabilities_satisfied(&WorkerCapabilities::mock_with_rust()));
        }
        let request = target_request("cargo +stable build --target wasm32-wasip1", None);
        let requirements = ExecutionRequirements::new(&request);
        assert!(requirements.preflight_requirement_error().is_none());
        assert_eq!(requirements.preflight_targets()[0].toolchain, "stable");
    }

    #[test]
    fn rust_target_admission_preserves_non_inventory_target_policies() {
        for command in [
            "cargo build --target ./custom.json",
            "cargo build --target $TARGET",
            "cargo test -- --target wasm32-wasip1",
            "cmake --build out --target wasm32-wasip1",
            "clang --target=wasm32-wasip1 source.c",
            "cargo +nightly build -Zbuild-std --target wasm32-wasip1",
        ] {
            let request = target_request(command, Some("stable"));
            let requirements = ExecutionRequirements::new(&request);
            assert!(requirements.preflight_targets().is_empty(), "{command}");
            assert_eq!(
                requirements.preflight_cache_key(),
                Some("stable"),
                "{command}"
            );
            assert!(
                requirements.preflight_requirement_error().is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn rust_target_admission_requires_explicit_owner_after_shell_state_changes() {
        for prefix in [
            "export RUSTUP_TOOLCHAIN=beta",
            "unset RUSTUP_TOOLCHAIN",
            "source env.sh",
            ". env.sh",
            "cd nested-project",
        ] {
            let request = target_request(
                &format!("{prefix}; cargo build --target wasm32-wasip1"),
                Some("stable"),
            );
            assert!(
                ExecutionRequirements::new(&request)
                    .preflight_requirement_error()
                    .is_some()
            );
            let request = target_request(
                &format!("{prefix}; cargo +nightly build --target wasm32-wasip1"),
                Some("stable"),
            );
            let requirements = ExecutionRequirements::new(&request);
            assert!(
                requirements.preflight_requirement_error().is_none(),
                "{prefix}"
            );
            assert_eq!(requirements.preflight_targets()[0].toolchain, "nightly");
        }
    }

    #[test]
    fn rust_target_admission_preserves_standalone_zigbuild_pin_and_aliases() {
        let request = target_request(
            "RUSTUP_TOOLCHAIN=stable cargo-zigbuild +nightly build --target universal2-apple-darwin --target aarch64-unknown-linux-gnu.2.17",
            Some("beta"),
        );
        let requirements = ExecutionRequirements::new(&request);
        assert!(requirements.preflight_requirement_error().is_none());
        assert_eq!(
            requirements.preflight_targets(),
            &[RustTargetRequirement {
                toolchain: "nightly".into(),
                targets: vec![
                    "aarch64-apple-darwin".into(),
                    "aarch64-unknown-linux-gnu".into(),
                    "x86_64-apple-darwin".into(),
                ],
            }]
        );
    }

    #[test]
    fn rust_target_admission_refuses_opaque_standalone_plugin_owners_in_compounds() {
        for selector in ["+$CHANNEL", "+\"$CHANNEL\"", "+--help"] {
            let request = target_request(
                &format!(
                    "RUSTUP_TOOLCHAIN=stable cargo-zigbuild {selector} build && cargo +nightly build --target wasm32-wasip1"
                ),
                Some("stable"),
            );
            assert!(
                ExecutionRequirements::new(&request)
                    .preflight_requirement_error()
                    .is_some(),
                "{selector}"
            );
        }
    }

    #[test]
    fn rust_target_admission_binds_command_environment_targets_to_exact_owners() {
        let request = target_request(
            "CARGO_BUILD_TARGET=wasm32-wasip1 RUSTUP_TOOLCHAIN=beta cargo +nightly build && env CARGO_BUILD_TARGET=thumbv7em-none-eabi cargo +stable check",
            Some("project-pin"),
        );
        let requirements = ExecutionRequirements::new(&request);
        assert!(requirements.preflight_requirement_error().is_none());
        assert_eq!(
            requirements.preflight_targets(),
            &[
                RustTargetRequirement {
                    toolchain: "nightly".into(),
                    targets: vec!["wasm32-wasip1".into()]
                },
                RustTargetRequirement {
                    toolchain: "stable".into(),
                    targets: vec!["thumbv7em-none-eabi".into()]
                },
            ]
        );

        let explicit = target_request(
            "cargo +nightly build --target wasm32-wasip1 && cargo +stable check --target thumbv7em-none-eabi",
            None,
        );
        assert_eq!(
            requirements.preflight_cache_key(),
            ExecutionRequirements::new(&explicit).preflight_cache_key()
        );
        let overridden = target_request(
            "CARGO_BUILD_TARGET=wasm32-wasip1 cargo build --target ./custom.json",
            Some("stable"),
        );
        assert!(
            ExecutionRequirements::new(&overridden)
                .preflight_targets()
                .is_empty()
        );
        let unknown = target_request("CARGO_BUILD_TARGET=wasm32-wasip1 cargo build", None);
        assert!(
            ExecutionRequirements::new(&unknown)
                .preflight_requirement_error()
                .is_some()
        );
    }

    #[test]
    fn named_tool_admission_distinguishes_pending_and_rejects_conflicting_facts() {
        let request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "named-probe-admission",
            "estimated_cores": 1,
            "required_runtime": RequiredRuntime::None,
            "required_tools": ["clang"],
        }))
        .unwrap();
        let requirements = ExecutionRequirements::new(&request);
        for (present, absent, pending, reason) in [
            (false, false, false, Some("not_declared")),
            (true, false, false, None),
            (false, true, false, Some("probe_failed")),
            (true, true, false, Some("probe_failed")),
            (false, false, true, Some("probe_pending")),
            (true, false, true, Some("probe_pending")),
            (false, true, true, Some("probe_pending")),
            (true, true, true, Some("probe_pending")),
        ] {
            let names = |included| {
                if included {
                    vec!["clang".to_string()]
                } else {
                    Vec::new()
                }
            };
            let mut capabilities = WorkerCapabilities {
                tools_present: names(present),
                tools_absent: names(absent),
                tools_pending: names(pending),
                ..Default::default()
            };
            // Another tool's unfinished probe must not reject verified clang.
            capabilities.tools_pending.push("clang-format".into());
            let expected = reason.map(|reason| format!("capability_missing:tool:clang:{reason}"));
            assert_eq!(
                requirements.tool_mismatch(&capabilities),
                expected,
                "present={present}, absent={absent}, pending={pending}"
            );
            assert_eq!(
                requirements.capabilities_satisfied(&capabilities),
                expected.is_none(),
                "present={present}, absent={absent}, pending={pending}"
            );
        }
    }

    #[test]
    fn native_build_commands_require_driver_evidence_without_explicit_tools() {
        for command in [
            "gcc -c source.c",
            "g++ -c source.cpp",
            "cc -c source.c",
            "c++ -c source.cpp",
            "clang -c source.c",
            "clang++ -c source.cpp",
            "make -j2",
            "cmake --build build",
            "ninja -C build",
            "meson compile -C build",
        ] {
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "native-admission",
                "command": command,
                "estimated_cores": 1,
                "required_runtime": RequiredRuntime::None,
            }))
            .unwrap();
            assert!(request.required_tools.is_empty());
            assert!(
                !ExecutionRequirements::new(&request)
                    .capabilities_satisfied(&WorkerCapabilities::mock_with_rust()),
                "{command}: a Rust-only worker cannot run this native build"
            );
        }
    }

    #[test]
    fn native_admission_uses_exact_driver_evidence_and_preserves_explicit_requirements() {
        let mut request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "native-admission",
            "command": "cc -c source.c",
            "estimated_cores": 1,
            "required_runtime": RequiredRuntime::None,
            "job_mode": true,
        }))
        .unwrap();
        let mut capabilities = WorkerCapabilities {
            tools_present: vec!["cc".into()],
            native_tools: rch_common::types::NativeToolCapabilities {
                present: vec!["gcc".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            ExecutionRequirements::new(&request)
                .tool_mismatch(&capabilities)
                .as_deref(),
            Some("capability_missing:native_tool:cc:unprobed"),
            "an operator alias or a different compiler is not evidence for cc"
        );

        capabilities.native_tools.present.push("cc".into());
        assert!(ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities));
        capabilities.native_tools.absent.push("cc".into());
        assert_eq!(
            ExecutionRequirements::new(&request)
                .tool_mismatch(&capabilities)
                .as_deref(),
            Some("capability_missing:native_tool:cc:probe_failed")
        );
        capabilities.native_tools.pending.push("cc".into());
        assert_eq!(
            ExecutionRequirements::new(&request)
                .tool_mismatch(&capabilities)
                .as_deref(),
            Some("capability_missing:native_tool:cc:probe_pending")
        );

        capabilities.native_tools.absent.clear();
        capabilities.native_tools.pending.clear();
        request.required_tools.push("approved-sdk".into());
        assert_eq!(
            ExecutionRequirements::new(&request)
                .tool_mismatch(&capabilities)
                .as_deref(),
            Some("capability_missing:tool:approved-sdk:not_declared")
        );
        capabilities.tools_present.push("approved-sdk".into());
        assert!(ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities));

        request.command =
            Some("CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cc -c source.c".into());
        capabilities.native_tools.present.clear();
        assert_eq!(
            ExecutionRequirements::new(&request)
                .tool_mismatch(&capabilities)
                .as_deref(),
            Some("capability_missing:native_tool:cc:unprobed"),
            "the hook's managed Cargo settings must not hide the native executable"
        );
    }

    #[test]
    fn native_admission_does_not_attest_custom_paths_or_opaque_wrappers() {
        for command in [
            "/opt/toolchain/clang -c source.c",
            "env PATH=/opt/toolchain/bin clang -c source.c",
            "sudo -u builder clang -c source.c",
            "ccache clang -c source.c",
            "sh -c 'clang -c source.c'",
            "./run.sh",
        ] {
            let mut request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "opaque-native-admission",
                "command": command,
                "estimated_cores": 1,
                "required_runtime": RequiredRuntime::None,
                "job_mode": true,
                "required_tools": ["approved-toolchain"],
            }))
            .unwrap();
            assert_eq!(
                ExecutionRequirements::new(&request)
                    .tool_mismatch(&WorkerCapabilities::default())
                    .as_deref(),
                Some("capability_missing:tool:approved-toolchain:not_declared"),
                "{command}"
            );
            let capabilities = WorkerCapabilities {
                tools_present: vec!["approved-toolchain".into()],
                ..Default::default()
            };
            assert!(
                ExecutionRequirements::new(&request).capabilities_satisfied(&capabilities),
                "{command}: PATH probes do not attest an opaque executable"
            );

            request.required_tools.clear();
            assert!(
                ExecutionRequirements::new(&request)
                    .capabilities_satisfied(&WorkerCapabilities::default()),
                "{command}: the existing opaque-command contract remains unchanged"
            );
        }
    }

    #[tokio::test]
    async fn named_tool_pending_refresh_replaces_stale_verified_snapshot() {
        let _guard = test_guard!();
        let worker = make_worker(
            "named-probe-refresh",
            make_assessment(PressureState::Healthy, Some(50.0)),
        )
        .await;
        let request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "named-probe-refresh",
            "estimated_cores": 1,
            "required_runtime": RequiredRuntime::None,
            "required_tools": ["clang"],
        }))
        .unwrap();
        let requirements = ExecutionRequirements::new(&request);
        let verified = WorkerCapabilities {
            tools_present: vec!["clang".into()],
            ..Default::default()
        };
        worker.set_capabilities(verified.clone()).await;
        assert!(requirements.capabilities_satisfied(&worker.capabilities().await));

        worker
            .set_capabilities(WorkerCapabilities {
                tools_pending: vec!["clang".into()],
                ..Default::default()
            })
            .await;
        let pending = worker.capabilities().await;
        assert!(pending.tools_present.is_empty());
        assert!(pending.tools_absent.is_empty());
        assert!(!requirements.capabilities_satisfied(&pending));
        assert_eq!(
            requirements.tool_mismatch(&pending).as_deref(),
            Some("capability_missing:tool:clang:probe_pending")
        );

        worker.set_capabilities(verified).await;
        let refreshed = worker.capabilities().await;
        assert!(refreshed.tools_pending.is_empty());
        assert!(requirements.capabilities_satisfied(&refreshed));
    }

    #[test]
    fn component_admission_distinguishes_absent_and_unresolved_command_pins() {
        for (command, expected) in [
            (
                "RUSTUP_TOOLCHAIN=stable cargo +nightly clippy",
                Some("nightly"),
            ),
            ("env 'RUSTUP_TOOLCHAIN=beta' cargo clippy", Some("beta")),
            (
                "cargo clippy -- RUSTUP_TOOLCHAIN=payload",
                Some("project-pin"),
            ),
            ("cargo +--help clippy", None),
            ("env RUSTUP_TOOLCHAIN=--help cargo clippy", None),
            ("env -u RUSTUP_TOOLCHAIN cargo clippy", None),
            (
                "env env RUSTUP_TOOLCHAIN=nightly cargo clippy",
                Some("nightly"),
            ),
            ("timeout 10 cargo +nightly clippy", Some("nightly")),
            ("timeout 10 cargo clippy", Some("project-pin")),
            ("sudo cargo +nightly clippy", None),
        ] {
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "command-pin-test",
                "estimated_cores": 1,
                "command": command,
                "toolchain": ToolchainInfo::new("project-pin", None, ""),
            }))
            .unwrap();
            assert_eq!(
                required_component_toolchain(&request),
                expected.map(str::to_owned),
                "{command}"
            );
        }
    }

    fn make_assessment(state: PressureState, disk_free_gb: Option<f64>) -> PressureAssessment {
        PressureAssessment {
            state,
            confidence: PressureConfidence::High,
            reason_code: "test_rule".to_string(),
            policy_rule: "test".to_string(),
            disk_free_gb,
            disk_total_gb: Some(100.0),
            disk_free_ratio: disk_free_gb.map(|g| g / 100.0),
            build_disk_free_gb: None,
            build_disk_total_gb: None,
            disk_io_util_pct: None,
            io_psi_full_avg60: None,
            memory_pressure: None,
            telemetry_age_secs: Some(5),
            telemetry_fresh: true,
            telemetry_received_at_unix_ms: None,
            pressure_mounts_v1: Default::default(),
            evaluated_at_unix_ms: 1000,
        }
    }

    async fn make_worker(id: &str, assessment: PressureAssessment) -> Arc<WorkerState> {
        let config = WorkerConfig {
            id: WorkerId::new(id),
            host: "localhost".to_string(),
            user: "test".to_string(),
            total_slots: 4,
            priority: 100,
            ..WorkerConfig::default()
        };
        let ws = WorkerState::new(config);
        ws.set_pressure_assessment(assessment).await;
        Arc::new(ws)
    }

    fn make_gate(history: Arc<BuildHistory>) -> AdmissionGate {
        let estimator = Arc::new(HeadroomEstimator::new(history, HeadroomConfig::default()));
        AdmissionGate::new(AdmissionConfig::default(), estimator)
    }

    fn make_gate_with_config(history: Arc<BuildHistory>, config: AdmissionConfig) -> AdmissionGate {
        let estimator = Arc::new(HeadroomEstimator::new(history, HeadroomConfig::default()));
        AdmissionGate::new(config, estimator)
    }

    fn make_remote_build(id: u64, project_id: &str, bytes: u64) -> BuildRecord {
        BuildRecord {
            id,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:01:00Z".to_string(),
            project_id: project_id.to_string(),
            worker_id: Some("w1".to_string()),
            command: "cargo build".to_string(),
            exit_code: 0,
            duration_ms: 60000,
            location: BuildLocation::Remote,
            bytes_transferred: Some(bytes),
            timing: None,
            cancellation: None,
        }
    }

    // =================================================================
    // Configuration Tests
    // =================================================================

    #[test]
    fn config_defaults() {
        let _guard = test_guard!();
        let config = AdmissionConfig::default();

        assert!((config.min_headroom_score - 0.2).abs() < f64::EPSILON);
        assert!((config.warning_pressure_penalty - 0.4).abs() < f64::EPSILON);
        assert!((config.telemetry_gap_penalty - 0.15).abs() < f64::EPSILON);
        assert_eq!(config.hysteresis_recover_count, 3);
        assert_eq!(config.hysteresis_cooldown, Duration::from_secs(30));
    }

    // =================================================================
    // Critical Pressure Tests
    // =================================================================

    #[tokio::test]
    async fn critical_pressure_always_rejects() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Critical, Some(5.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(!verdict.is_admitted());
        let AdmissionVerdict::Reject { reason_code, .. } = &verdict else {
            unreachable!("critical pressure must reject admission");
        };
        assert_eq!(reason_code, "admission_critical_pressure");
    }

    #[tokio::test]
    async fn disk_mount_admission_reject_names_tmpfs_without_changing_the_reason_code() {
        let _guard = test_guard!();
        let gate = make_gate(Arc::new(BuildHistory::new(10)));
        let caps = serde_json::from_value(serde_json::json!({
            "disk_free_gb": 1.0, "disk_total_gb": 16.0,
            "tmp_disk_free_gb": 1.0, "tmp_disk_total_gb": 16.0,
            "build_disk_free_gb": 500.0, "build_disk_total_gb": 1000.0,
            "disk_mounts_v1": {"tmp": {"mount_point": "/tmp", "fs_type": "tmpfs"}}
        }))
        .unwrap();
        let assessment =
            crate::disk_pressure::evaluate_pressure_policy(&caps, None, &Default::default());
        let worker = make_worker("w1", assessment).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;
        let AdmissionVerdict::Reject {
            reason_code,
            reason,
        } = verdict
        else {
            panic!("full tmpfs must still reject admission");
        };
        assert_eq!(reason_code, "admission_critical_pressure");
        assert!(reason.contains("\"/tmp\" (tmpfs)"), "{reason}");
    }

    #[tokio::test]
    async fn disk_floor_and_headroom_read_the_build_disk_not_a_small_tmpfs() {
        let _guard = test_guard!();
        // GH #78: /tmp tmpfs 13.9/15.5 GB is the tightest mount; the build
        // disk has 1.7 TB free. A 20 GB floor must not reject the worker.
        let config = AdmissionConfig {
            min_free_gb: Some(20.0),
            ..AdmissionConfig::default()
        };
        let gate = make_gate_with_config(Arc::new(BuildHistory::new(10)), config.clone());
        let mut assessment = make_assessment(PressureState::Healthy, Some(13.9));
        assessment.disk_total_gb = Some(15.5);
        assessment.disk_free_ratio = Some(13.9 / 15.5);
        assessment.build_disk_free_gb = Some(1700.0);
        assessment.build_disk_total_gb = Some(1900.0);
        let worker = make_worker("w1", assessment.clone()).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;
        let AdmissionVerdict::Admit { headroom_score, .. } = verdict else {
            unreachable!("ample build disk must admit: {verdict:?}");
        };
        assert_eq!(headroom_score, 1.0);

        // A full build disk hits the floor even though /tmp is roomy.
        let gate = make_gate_with_config(Arc::new(BuildHistory::new(10)), config);
        assessment.disk_free_gb = Some(15.0);
        assessment.build_disk_free_gb = Some(12.0);
        assessment.pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "tightest":{"mount_point":"/tmp","fs_type":"tmpfs"},
            "build":{"mount_point":"/data","fs_type":"ext4"}
        }))
        .unwrap();
        let worker = make_worker("w2", assessment).await;
        let verdict = gate.evaluate(&worker, "w2", "proj-a").await;
        let AdmissionVerdict::Reject {
            reason_code,
            reason,
        } = &verdict
        else {
            unreachable!("build disk below the floor must reject: {verdict:?}");
        };
        assert_eq!(reason_code, "admission_disk_floor");
        assert!(reason.contains("\"/data\" (ext4)"), "{reason}");
        assert!(!reason.contains("/tmp"), "{reason}");
    }

    #[tokio::test]
    async fn critical_pressure_records_hysteresis_rejection() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Critical, Some(5.0))).await;
        gate.evaluate(&worker, "w1", "proj-a").await;

        let Some((admitted, healthy)) = gate.worker_hysteresis_state("w1").await else {
            unreachable!("critical pressure rejection must record hysteresis");
        };
        assert!(!admitted);
        assert_eq!(healthy, 0);
    }

    // =================================================================
    // Headroom Tests
    // =================================================================

    #[tokio::test]
    async fn insufficient_headroom_rejects() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        // With defaults: floor=10GB, expected=7.5GB (fallback) → required ~17.5GB
        // headroom_score with 5GB free: (5-0)/17.5/2 ≈ 0.14 < min 0.2
        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(5.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(!verdict.is_admitted());
        let AdmissionVerdict::Reject { reason_code, .. } = &verdict else {
            unreachable!("insufficient headroom must reject admission");
        };
        assert_eq!(reason_code, "admission_insufficient_headroom");
    }

    #[tokio::test]
    async fn sufficient_headroom_admits() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        // 50GB free → headroom_score ≈ (50-0)/17.5/2 ≈ 1.0 → admitted
        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.0).abs() < f64::EPSILON);
    }

    // =================================================================
    // Pressure Penalty Tests
    // =================================================================

    #[tokio::test]
    async fn warning_pressure_applies_penalty() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Warning, Some(50.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.4).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn telemetry_gap_applies_small_penalty() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker(
            "w1",
            make_assessment(PressureState::TelemetryGap, Some(50.0)),
        )
        .await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.15).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn missing_disk_does_not_poison_recovery_hysteresis() {
        let _guard = test_guard!();
        let gate = make_gate(Arc::new(BuildHistory::new(10)));
        let worker = make_worker("w1", make_assessment(PressureState::TelemetryGap, None)).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;
        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.15).abs() < f64::EPSILON);

        worker
            .set_pressure_assessment(make_assessment(PressureState::Healthy, Some(100.0)))
            .await;
        assert!(gate.evaluate(&worker, "w1", "proj-a").await.is_admitted());

        worker
            .set_pressure_assessment(make_assessment(PressureState::Critical, None))
            .await;
        assert!(matches!(
            gate.evaluate(&worker, "w1", "proj-a").await,
            AdmissionVerdict::Reject { reason_code, .. }
                if reason_code == "admission_critical_pressure"
        ));
    }

    #[tokio::test]
    async fn healthy_pressure_no_penalty() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.0).abs() < f64::EPSILON);

        if let AdmissionVerdict::Admit { headroom_score, .. } = &verdict {
            assert!(*headroom_score > 0.5);
        }
    }

    // =================================================================
    // Verdict Caching Tests
    // =================================================================

    #[tokio::test]
    async fn get_pressure_penalty_from_cache() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Warning, Some(50.0))).await;
        gate.evaluate(&worker, "w1", "proj-a").await;

        let penalty = gate.get_pressure_penalty("w1").await;
        assert!((penalty - 0.4).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn get_pressure_penalty_unknown_worker_returns_zero() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let penalty = gate.get_pressure_penalty("unknown").await;
        assert!((penalty - 0.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn begin_round_clears_cached_verdicts() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let worker = make_worker("w1", make_assessment(PressureState::Warning, Some(50.0))).await;
        gate.evaluate(&worker, "w1", "proj-a").await;
        assert!((gate.get_pressure_penalty("w1").await - 0.4).abs() < f64::EPSILON);

        gate.begin_round().await;
        assert!((gate.get_pressure_penalty("w1").await - 0.0).abs() < f64::EPSILON);
    }

    // =================================================================
    // Hysteresis Tests
    // =================================================================

    #[tokio::test]
    async fn selection_rounds_isolate_verdicts_and_share_recovery() {
        let _guard = test_guard!();
        let gate = make_gate(Arc::new(BuildHistory::new(10)));
        let first = gate.for_selection();
        let second = gate.for_selection();
        let warning = make_worker(
            "warning",
            make_assessment(PressureState::Warning, Some(50.0)),
        )
        .await;
        let full = make_worker("full", make_assessment(PressureState::Critical, Some(1.0))).await;

        // Deliberately interleave rounds across awaits: starting/evaluating the
        // second must not erase the first request's scoring or audit evidence.
        first.evaluate(&warning, "warning", "project-a").await;
        second.begin_round().await;
        second.evaluate(&full, "full", "project-b").await;
        assert!((first.get_pressure_penalty("warning").await - 0.4).abs() < f64::EPSILON);
        assert!(first.rejection_codes().await.is_empty());
        assert_eq!(
            second.rejection_codes().await,
            vec![(
                "full".to_string(),
                "admission_critical_pressure".to_string()
            )]
        );
        first.begin_round().await;
        assert!(second.cached_verdict("full").await.is_some());

        // Recovery persists across requests even though verdict caches do not.
        full.set_pressure_assessment(make_assessment(PressureState::Healthy, Some(100.0)))
            .await;
        assert!(matches!(
            first.evaluate(&full, "full", "project-c").await,
            AdmissionVerdict::Reject { reason_code, .. }
                if reason_code == "admission_hysteresis_cooldown"
        ));
    }

    #[tokio::test]
    async fn hysteresis_blocks_immediate_readmission() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let config = AdmissionConfig {
            hysteresis_recover_count: 3,
            hysteresis_cooldown: Duration::from_millis(0), // no cooldown for test
            ..Default::default()
        };
        let gate = make_gate_with_config(history, config);

        // First: reject due to insufficient headroom
        let worker_low =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(5.0))).await;
        let v1 = gate.evaluate(&worker_low, "w1", "proj-a").await;
        assert!(!v1.is_admitted());

        // Now worker has plenty of space, but hysteresis blocks re-admission
        let worker_high =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;

        // Eval 1: still blocked (consecutive_healthy goes to 1)
        gate.begin_round().await;
        let v2 = gate.evaluate(&worker_high, "w1", "proj-a").await;
        assert!(!v2.is_admitted());
        if let AdmissionVerdict::Reject { reason_code, .. } = &v2 {
            assert_eq!(reason_code, "admission_hysteresis_cooldown");
        }

        // Eval 2: still blocked (consecutive_healthy goes to 2)
        gate.begin_round().await;
        let v3 = gate.evaluate(&worker_high, "w1", "proj-a").await;
        assert!(!v3.is_admitted());

        // Eval 3: recovery complete (consecutive_healthy reaches 3)
        gate.begin_round().await;
        let v4 = gate.evaluate(&worker_high, "w1", "proj-a").await;
        assert!(v4.is_admitted());
    }

    #[tokio::test]
    async fn hysteresis_cooldown_blocks_early_recovery() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let config = AdmissionConfig {
            hysteresis_recover_count: 1, // only 1 healthy eval needed
            hysteresis_cooldown: Duration::from_secs(60), // but 60s cooldown
            ..Default::default()
        };
        let gate = make_gate_with_config(history, config);

        // Reject first
        let worker_low =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(5.0))).await;
        gate.evaluate(&worker_low, "w1", "proj-a").await;

        // Try to readmit with good state - blocked by cooldown
        let worker_high =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        gate.begin_round().await;
        let verdict = gate.evaluate(&worker_high, "w1", "proj-a").await;
        assert!(!verdict.is_admitted());
        if let AdmissionVerdict::Reject { reason_code, .. } = &verdict {
            assert_eq!(reason_code, "admission_hysteresis_cooldown");
        }
    }

    #[tokio::test]
    async fn hysteresis_rejection_is_immediate() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        // First: admit the worker normally
        let worker_good =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        let v1 = gate.evaluate(&worker_good, "w1", "proj-a").await;
        assert!(v1.is_admitted());

        // Now: worker goes critical → immediate rejection (no hysteresis delay)
        let worker_crit =
            make_worker("w1", make_assessment(PressureState::Critical, Some(2.0))).await;
        gate.begin_round().await;
        let v2 = gate.evaluate(&worker_crit, "w1", "proj-a").await;
        assert!(!v2.is_admitted());
    }

    #[tokio::test]
    async fn hysteresis_reset_allows_immediate_admission() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let config = AdmissionConfig {
            hysteresis_recover_count: 10,
            hysteresis_cooldown: Duration::from_secs(3600),
            ..Default::default()
        };
        let gate = make_gate_with_config(history, config);

        // Reject
        let worker_low =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(5.0))).await;
        gate.evaluate(&worker_low, "w1", "proj-a").await;

        // Reset hysteresis
        gate.reset_hysteresis("w1").await;

        // Now should admit immediately (no hysteresis state)
        let worker_high =
            make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        gate.begin_round().await;
        let verdict = gate.evaluate(&worker_high, "w1", "proj-a").await;
        assert!(verdict.is_admitted());
    }

    // =================================================================
    // Historical Data Tests
    // =================================================================

    #[tokio::test]
    async fn headroom_uses_historical_build_sizes() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // Record builds with ~1GB transfers
        let one_gb = 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-a", one_gb));
        history.record(make_remote_build(2, "proj-a", one_gb));

        let gate = make_gate(history);

        // With 1GB builds: expected ~1.5GB (1*1.5), floor 10GB → required ~11.5GB
        // 30GB free → headroom_score = (30/11.5)/2 ≈ 1.0
        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(30.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;
        assert!(verdict.is_admitted());
    }

    #[tokio::test]
    async fn headroom_rejects_with_historical_large_builds() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // Record builds with ~20GB transfers
        let twenty_gb = 20 * 1024 * 1024 * 1024_u64;
        history.record(make_remote_build(1, "proj-big", twenty_gb));
        history.record(make_remote_build(2, "proj-big", twenty_gb));

        let gate = make_gate(history);

        // 20GB builds: expected ~30GB (20*1.5), floor 10GB → required ~40GB
        // 15GB free → headroom_score = (15/40)/2 ≈ 0.19 < 0.2 → reject
        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(15.0))).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-big").await;
        assert!(!verdict.is_admitted());
    }

    // =================================================================
    // Multiple Workers Tests
    // =================================================================

    #[tokio::test]
    async fn multiple_workers_evaluated_independently() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        let w1 = make_worker("w1", make_assessment(PressureState::Healthy, Some(50.0))).await;
        let w2 = make_worker("w2", make_assessment(PressureState::Warning, Some(50.0))).await;
        let w3 = make_worker("w3", make_assessment(PressureState::Critical, Some(5.0))).await;

        let v1 = gate.evaluate(&w1, "w1", "proj-a").await;
        let v2 = gate.evaluate(&w2, "w2", "proj-a").await;
        let v3 = gate.evaluate(&w3, "w3", "proj-a").await;

        assert!(v1.is_admitted());
        assert!((v1.pressure_penalty() - 0.0).abs() < f64::EPSILON);

        assert!(v2.is_admitted());
        assert!((v2.pressure_penalty() - 0.4).abs() < f64::EPSILON);

        assert!(!v3.is_admitted());

        // Verify cached penalties
        assert!((gate.get_pressure_penalty("w1").await - 0.0).abs() < f64::EPSILON);
        assert!((gate.get_pressure_penalty("w2").await - 0.4).abs() < f64::EPSILON);
        assert!((gate.get_pressure_penalty("w3").await - 1.0).abs() < f64::EPSILON);
    }

    // =================================================================
    // Fail-Open Tests
    // =================================================================

    #[tokio::test]
    async fn unknown_worker_penalty_is_fail_open() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        let gate = make_gate(history);

        // Worker not evaluated → penalty is 0.0 (fail-open)
        assert!((gate.get_pressure_penalty("not-evaluated").await - 0.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn telemetry_gap_with_no_disk_info_still_admits() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));
        // Very low headroom threshold so even 0GB "free" can pass
        let config = AdmissionConfig {
            min_headroom_score: 0.0, // disable headroom check
            ..Default::default()
        };
        let gate = make_gate_with_config(history, config);

        let worker = make_worker("w1", make_assessment(PressureState::TelemetryGap, None)).await;
        let verdict = gate.evaluate(&worker, "w1", "proj-a").await;

        // Should admit with telemetry_gap penalty (fail-open)
        assert!(verdict.is_admitted());
        assert!((verdict.pressure_penalty() - 0.15).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn admission_gate_rejects_overlapping_build_when_active_history_reserves_headroom() {
        let _guard = test_guard!();
        let history = Arc::new(BuildHistory::new(10));

        // Seed a 32 GiB learned footprint so an active build holds pending footprint in BuildHistory.
        let seeded = history.start_active_build(
            "proj-heavy".to_string(),
            "w1".to_string(),
            "cargo test".to_string(),
            100,
            4,
            BuildLocation::Remote,
        );
        history.record_test_remote_execution(&seeded);
        let _ = history
            .complete_durable(
                seeded.id,
                "w1",
                None,
                crate::history::BuildCompletion {
                    exit_code: 0,
                    duration_ms: Some(1_000),
                    bytes_transferred: None,
                    disk_peak_output_bytes: Some(32 * rch_common::BuildDiskBudget::GIB),
                    disk_peak_growth_bytes: None,
                    disk_observation: Some(crate::headroom::cold_footprint_observation(32)),
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap();

        let gate = make_gate(history.clone());
        let worker = make_worker("w1", make_assessment(PressureState::Healthy, Some(38.0))).await;

        // Baseline: with no active build, 38GB free has ample headroom and admits.
        let baseline = gate.evaluate(&worker, "w1", "proj-next").await;
        assert!(
            baseline.is_admitted(),
            "baseline should admit: {baseline:?}"
        );

        // Now start an active remote build holding >=32GB pending footprint in BuildHistory.
        let active = history.start_active_build(
            "proj-heavy".to_string(),
            "w1".to_string(),
            "cargo test".to_string(),
            101,
            4,
            BuildLocation::Remote,
        );
        assert!(history.pending_footprint_gib("w1") >= 32.0);

        // Effective free is <= 38 - 32 = 6GB; default required = 7.5 + 10 = 17.5GB;
        // headroom_score = (6/17.5)/2 = 0.171 < min_headroom_score (0.2) -> reject!
        let overlapping = gate.evaluate(&worker, "w1", "proj-next").await;
        assert!(
            matches!(
                overlapping,
                AdmissionVerdict::Reject { ref reason_code, .. }
                if reason_code == "admission_insufficient_headroom"
            ),
            "overlapping build must be rejected due to active BuildHistory headroom reservation, got {overlapping:?}"
        );

        let _ = history.finish_active_build(active.id, 0, Some(500), None, None);
    }

    /// bd-m4cd8: this gate knows the smaller of a worker's two disks, and took
    /// the reservations of all builds there from it. Builds on a large staging
    /// share then kept every other build away from the worker.
    #[tokio::test]
    async fn only_builds_on_the_smaller_disk_take_headroom_from_it() {
        use crate::disk_pressure::BuildDisk::{self, Projects, Staging};
        use crate::disk_pressure::DiskHeadroomAdmission;
        use crate::history::ActiveBuildAdmission;
        use rch_common::types::{SeparateStagingDisk, StagingDiskProbe};

        const SHARE: &str = "/mnt/share/rch";
        let _guard = test_guard!();
        let admitted = async |(projects_gib, share_gib): (f64, f64),
                              told_apart: bool,
                              builds_on: Option<BuildDisk>| {
            let worker = WorkerState::new(WorkerConfig {
                id: WorkerId::new("mini"),
                remote_base: Some(SHARE.into()),
                ..WorkerConfig::default()
            });
            let capabilities = rch_common::WorkerCapabilities {
                build_disk_free_gb: Some(projects_gib),
                build_disk_total_gb: Some(2000.0),
                staging_disk: Some(StagingDiskProbe {
                    root: SHARE.into(),
                    free_gb: Some(share_gib),
                    total_gb: Some(5000.0),
                }),
                separate_staging_disk_v1: told_apart.then_some(SeparateStagingDisk {
                    reservation_row: None,
                }),
                ..Default::default()
            };
            let (free_gib, _) = capabilities.measured_build_disk_gb().unwrap();
            assert_eq!(free_gib, 60.0);
            worker.set_capabilities(capabilities).await;
            let mut pressure = make_assessment(PressureState::Healthy, Some(60.0));
            pressure.build_disk_free_gb = Some(free_gib);
            worker.set_pressure_assessment(pressure).await;

            let history = Arc::new(BuildHistory::new(10));
            let gate = make_gate(history.clone());
            assert!(gate.evaluate(&worker, "mini", "next").await.is_admitted());
            for requested_gib in [30, 25] {
                let root = builds_on.map(|disk| match disk {
                    Projects => "/data/projects",
                    Staging => SHARE,
                });
                let build = history
                    .try_start_active_build_in_lanes(
                        format!("project-{requested_gib}"),
                        "mini".into(),
                        "cargo test".into(),
                        0,
                        Some(format!("wrapper-{requested_gib}")),
                        1,
                        BuildLocation::Remote,
                        None,
                        DiskHeadroomAdmission {
                            requested_gib,
                            floor_gib: 0,
                            capacity: worker.admission_disk_capacity().await,
                            warm_policy: None,
                        },
                        Some(worker.endpoint_snapshot().await),
                        root.map(|root| rch_common::SourceTopology {
                            canonical_root: root.into(),
                            alias_root: root.into(),
                        }),
                        1,
                    )
                    .unwrap();
                assert!(matches!(build, ActiveBuildAdmission::Admitted(_)));
            }
            match gate.evaluate(&worker, "mini", "next").await {
                AdmissionVerdict::Admit { .. } => true,
                AdmissionVerdict::Reject { reason_code, .. } => {
                    assert_eq!(reason_code, "admission_insufficient_headroom");
                    false
                }
            }
        };

        // 55 of the smaller disk's 60 GiB are taken, or nothing.
        let (small_projects, small_share) = ((60.0, 450.0), (450.0, 60.0));
        assert!(admitted(small_projects, true, Some(Staging)).await);
        assert!(!admitted(small_projects, true, Some(Projects)).await);
        assert!(admitted(small_share, true, Some(Projects)).await);
        assert!(!admitted(small_share, true, Some(Staging)).await);
        // Unknown whereabouts, and a worker that does not tell its disks apart.
        assert!(!admitted(small_projects, true, None).await);
        assert!(!admitted(small_projects, false, Some(Staging)).await);
        assert!(!admitted(small_share, false, Some(Projects)).await);
    }
}
