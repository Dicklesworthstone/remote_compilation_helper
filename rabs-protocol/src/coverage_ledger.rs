//! Live compiled ATP/RABS coverage ledger model, parsers, floor verifier, and
//! decision-split comparator (bead T001; Asupersync blocker 44.7).
//!
//! Pure domain module (zero runtime dependencies, no filesystem or process I/O):
//! - parses `cargo metadata --format-version 1 --no-deps` to enumerate every
//!   RABS crate and every testable Cargo target (`lib`, `bin`, `test`)
//! - parses `cargo test --no-run --message-format=json` compiler artifacts and
//!   real libtest `--list --format terse` / `--list --format terse --ignored` /
//!   execution outputs
//! - identifies unbuilt suites explicitly and separates `discovered`,
//!   `runnable`, `ignored_listed`, `executed`, `passed`, `ignored`, `skipped`,
//!   and `failed` cases with exact non-overlapping accounting
//! - enforces existing committed floors, fails closed on omitted Cargo targets
//!   or missing executed requirements, compares old vs new accepted sets
//!   (`CoverageDecisionSplit`), and drives honest `EvidenceStanding` in
//!   [`crate::release_authorization::ReleaseProofArtifactBundle`].

use std::collections::{BTreeMap, BTreeSet};

use crate::incident_bundle::EvidenceStanding;

/// Current schema version of the compiled coverage ledger report.
pub const COVERAGE_LEDGER_SCHEMA_VERSION: u32 = 2;

/// Maximum JSON nesting depth accepted by the bounded zero-dependency parser.
const MAX_JSON_DEPTH: usize = 64;

/// Cargo target kind relevant to compiled test discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CargoTargetKind {
    /// Library target (`lib`, `rlib`, `proc-macro`).
    Lib,
    /// Binary target (`bin`).
    Bin,
    /// Integration test target (`test`).
    IntegrationTest,
    /// Example target (`example`, only when `test = true`).
    Example,
    /// Benchmark target (`bench`, only when `test = true`).
    Bench,
}

impl CargoTargetKind {
    /// Stable lowercase token used in canonical target IDs and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::IntegrationTest => "test",
            Self::Example => "example",
            Self::Bench => "bench",
        }
    }
}

/// One testable Cargo target discovered from `cargo metadata`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CargoTargetSpec {
    /// Owning Cargo package name (e.g. `"rabs-protocol"`, `"rabsd"`).
    pub crate_name: String,
    /// Cargo target kind (`lib`, `bin`, `test`, ...).
    pub kind: CargoTargetKind,
    /// Cargo target name (e.g. `"rabs_protocol"`, `"coverage_ledger"`).
    pub name: String,
    /// Absolute or workspace-relative `src_path` reported by `cargo metadata`.
    pub src_path: String,
    /// Whether Cargo enables the `test` harness on this target (`target.test`).
    pub test_enabled: bool,
    /// Features required to compile this target (`required-features`).
    pub required_features: Vec<String>,
}

impl CargoTargetSpec {
    /// Canonical stable identifier for one Cargo target (`crate::kind::name`).
    #[must_use]
    pub fn target_id(&self) -> String {
        format!("{}::{}::{}", self.crate_name, self.kind.as_str(), self.name)
    }
}

/// Canonical test case identity preventing duplicate short function names from colliding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TestCaseId {
    /// Owning Cargo package name.
    pub crate_name: String,
    /// Owning Cargo target kind.
    pub target_kind: CargoTargetKind,
    /// Owning Cargo target name.
    pub target_name: String,
    /// Full module-qualified libtest path (e.g. `alpha::tests::duplicate_case`).
    pub test_path: String,
}

impl TestCaseId {
    /// Canonical string representation (`crate::kind::target::test_path`).
    #[must_use]
    pub fn canonical_key(&self) -> String {
        format!(
            "{}::{}::{}::{}",
            self.crate_name,
            self.target_kind.as_str(),
            self.target_name,
            self.test_path
        )
    }
}

/// Build standing of one Cargo test target suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteBuildStatus {
    /// Test binary was compiled and enumerated via `--list`.
    Built,
    /// Cargo target exists in `cargo metadata` but no compiled test binary was present.
    Unbuilt,
    /// Compilation of this target was attempted and failed.
    CompileFailed,
}

impl SuiteBuildStatus {
    /// Stable lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Built => "built",
            Self::Unbuilt => "unbuilt",
            Self::CompileFailed => "compile_failed",
        }
    }
}

/// Non-overlapping compiled test case counts.
///
/// Mathematical invariants for every built suite:
/// - `discovered == runnable + ignored_listed`
/// - `executed == passed + failed`
/// - `executed + ignored + skipped == discovered`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaseCounts {
    /// Total compiled tests reported by `--list --format terse` (runnable + ignored).
    pub discovered: usize,
    /// Compiled tests not marked `#[ignore]`.
    pub runnable: usize,
    /// Compiled tests marked `#[ignore]` (`--list --format terse --ignored`).
    pub ignored_listed: usize,
    /// Tests whose body actually ran (`passed + failed`).
    pub executed: usize,
    /// Executed tests that passed.
    pub passed: usize,
    /// Ignored tests whose body did not execute.
    pub ignored: usize,
    /// Runnable tests that were discovered but not executed (e.g. filtered out or suite not run).
    pub skipped: usize,
    /// Executed tests that failed.
    pub failed: usize,
}

impl CaseCounts {
    /// Accumulate another [`CaseCounts`] into `self`.
    pub const fn add_assign(&mut self, other: Self) {
        self.discovered += other.discovered;
        self.runnable += other.runnable;
        self.ignored_listed += other.ignored_listed;
        self.executed += other.executed;
        self.passed += other.passed;
        self.ignored += other.ignored;
        self.skipped += other.skipped;
        self.failed += other.failed;
    }

    /// Check whether the non-overlapping accounting invariants hold.
    #[must_use]
    pub const fn accounting_consistent(self) -> bool {
        self.discovered == self.runnable + self.ignored_listed
            && self.executed == self.passed + self.failed
            && self.executed + self.ignored + self.skipped == self.discovered
    }
}

/// One compiled test executable artifact reported by `cargo test --no-run --message-format=json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTestArtifact {
    /// Package name extracted from `package_id` (best-effort; matched primarily via `src_path`).
    pub package_name: Option<String>,
    /// Target kind.
    pub target_kind: CargoTargetKind,
    /// Target name.
    pub target_name: String,
    /// Target source path reported by Cargo.
    pub src_path: String,
    /// Path to the compiled test executable binary.
    pub executable: String,
}

/// Parsed execution outcomes from a single libtest run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuiteExecutionOutcome {
    /// Full module-qualified paths of tests observed as `ok`.
    pub passed: BTreeSet<String>,
    /// Full module-qualified paths of tests observed as `FAILED`.
    pub failed: BTreeSet<String>,
    /// Full module-qualified paths of tests observed as `ignored`.
    pub ignored: BTreeSet<String>,
}

/// Coverage and execution evidence for a single Cargo test target suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteCoverage {
    /// Authoritative Cargo target specification.
    pub target: CargoTargetSpec,
    /// Build standing (`Built`, `Unbuilt`, `CompileFailed`).
    pub build_status: SuiteBuildStatus,
    /// Path to the compiled test binary if built.
    pub executable: Option<String>,
    /// Non-overlapping counts for this suite.
    pub counts: CaseCounts,
    /// Full canonical test IDs listed as runnable.
    pub runnable_cases: Vec<TestCaseId>,
    /// Full canonical test IDs listed as `#[ignore]`.
    pub ignored_cases: Vec<TestCaseId>,
    /// Full module-qualified paths that passed during execution.
    pub passed_paths: BTreeSet<String>,
    /// Full module-qualified paths that failed during execution.
    pub failed_paths: BTreeSet<String>,
    /// Coverage markers attributed to compiled tests in this suite.
    pub markers: BTreeSet<String>,
}

impl SuiteCoverage {
    /// Construct a `Built` suite from real `--list`, `--list --ignored`, and optional run output.
    #[must_use]
    pub fn from_compiled_listing(
        target: CargoTargetSpec,
        executable: Option<String>,
        all_listed: &[String],
        ignored_listed: &[String],
        execution: Option<&SuiteExecutionOutcome>,
        markers: BTreeSet<String>,
    ) -> Self {
        let ignored_set: BTreeSet<&str> = ignored_listed.iter().map(String::as_str).collect();
        let mut all_unique: BTreeSet<&str> = all_listed.iter().map(String::as_str).collect();
        all_unique.extend(ignored_set.iter().copied());

        let mut runnable_paths = Vec::new();
        let mut ignored_paths = Vec::new();
        for path in &all_unique {
            if ignored_set.contains(path) {
                ignored_paths.push((*path).to_owned());
            } else {
                runnable_paths.push((*path).to_owned());
            }
        }

        let runnable_cases: Vec<TestCaseId> = runnable_paths
            .iter()
            .map(|p| TestCaseId {
                crate_name: target.crate_name.clone(),
                target_kind: target.kind,
                target_name: target.name.clone(),
                test_path: p.clone(),
            })
            .collect();
        let ignored_cases: Vec<TestCaseId> = ignored_paths
            .iter()
            .map(|p| TestCaseId {
                crate_name: target.crate_name.clone(),
                target_kind: target.kind,
                target_name: target.name.clone(),
                test_path: p.clone(),
            })
            .collect();

        let (passed_paths, failed_paths, counts) =
            compute_suite_counts(&runnable_paths, &ignored_paths, execution);

        Self {
            target,
            build_status: SuiteBuildStatus::Built,
            executable,
            counts,
            runnable_cases,
            ignored_cases,
            passed_paths,
            failed_paths,
            markers,
        }
    }

    /// Construct an `Unbuilt` suite when a Cargo target has no compiled test binary.
    #[must_use]
    pub fn unbuilt(target: CargoTargetSpec) -> Self {
        Self {
            target,
            build_status: SuiteBuildStatus::Unbuilt,
            executable: None,
            counts: CaseCounts::default(),
            runnable_cases: Vec::new(),
            ignored_cases: Vec::new(),
            passed_paths: BTreeSet::new(),
            failed_paths: BTreeSet::new(),
            markers: BTreeSet::new(),
        }
    }

    /// Construct a `CompileFailed` suite when compilation of this target failed.
    #[must_use]
    pub fn compile_failed(target: CargoTargetSpec) -> Self {
        Self {
            target,
            build_status: SuiteBuildStatus::CompileFailed,
            executable: None,
            counts: CaseCounts::default(),
            runnable_cases: Vec::new(),
            ignored_cases: Vec::new(),
            passed_paths: BTreeSet::new(),
            failed_paths: BTreeSet::new(),
            markers: BTreeSet::new(),
        }
    }
}

fn compute_suite_counts(
    runnable_paths: &[String],
    ignored_paths: &[String],
    execution: Option<&SuiteExecutionOutcome>,
) -> (BTreeSet<String>, BTreeSet<String>, CaseCounts) {
    let runnable_set: BTreeSet<&str> = runnable_paths.iter().map(String::as_str).collect();
    let ignored_set: BTreeSet<&str> = ignored_paths.iter().map(String::as_str).collect();
    let discovered = runnable_set.len() + ignored_set.len();

    let Some(exec) = execution else {
        return (
            BTreeSet::new(),
            BTreeSet::new(),
            CaseCounts {
                discovered,
                runnable: runnable_set.len(),
                ignored_listed: ignored_set.len(),
                executed: 0,
                passed: 0,
                ignored: ignored_set.len(),
                skipped: runnable_set.len(),
                failed: 0,
            },
        );
    };

    // Only credit outcomes belonging to tests actually listed in this binary.
    let mut passed_paths = BTreeSet::new();
    let mut failed_paths = BTreeSet::new();
    for p in &exec.passed {
        if runnable_set.contains(p.as_str()) || ignored_set.contains(p.as_str()) {
            passed_paths.insert(p.clone());
        }
    }
    for p in &exec.failed {
        if runnable_set.contains(p.as_str()) || ignored_set.contains(p.as_str()) {
            // Failure takes precedence if both somehow appeared.
            passed_paths.remove(p);
            failed_paths.insert(p.clone());
        }
    }

    let mut unexecuted_runnable = 0usize;
    for r in &runnable_set {
        if !passed_paths.contains(*r) && !failed_paths.contains(*r) {
            unexecuted_runnable += 1;
        }
    }
    let mut unexecuted_ignored = 0usize;
    for ig in &ignored_set {
        if !passed_paths.contains(*ig) && !failed_paths.contains(*ig) {
            unexecuted_ignored += 1;
        }
    }

    let passed = passed_paths.len();
    let failed = failed_paths.len();
    let executed = passed + failed;
    let counts = CaseCounts {
        discovered,
        runnable: runnable_set.len(),
        ignored_listed: ignored_set.len(),
        executed,
        passed,
        ignored: unexecuted_ignored,
        skipped: unexecuted_runnable,
        failed,
    };
    (passed_paths, failed_paths, counts)
}

/// Aggregated compiled coverage evidence for one RABS crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateCoverage {
    /// Cargo package name.
    pub crate_name: String,
    /// Every testable Cargo target in this crate.
    pub suites: Vec<SuiteCoverage>,
    /// Aggregated non-overlapping counts across all suites in this crate.
    pub counts: CaseCounts,
    /// Number of built suites in this crate.
    pub built_suites: usize,
    /// Number of unbuilt suites in this crate.
    pub unbuilt_suites: usize,
    /// Number of compile-failed suites in this crate.
    pub compile_failed_suites: usize,
    /// Union of coverage markers across compiled suites in this crate.
    pub markers: BTreeSet<String>,
}

/// One committed floor row parsed from `docs/rabs-coverage-ledger.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerFloorRow {
    /// Crate name.
    pub crate_name: String,
    /// Minimum required test count.
    pub min_tests: usize,
    /// Required coverage markers.
    pub markers: BTreeSet<String>,
}

/// A required executed requirement that must be built, executed, and passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutedRequirement {
    /// A canonical test case (`crate::kind::target::test_path`) that must execute and pass.
    TestCase(String),
    /// A coverage marker (e.g. `"N101"`, `"R008"`) that must have at least one executed passing suite.
    Marker(String),
}

/// Complete live compiled coverage ledger report consumed by CI and release proof bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageLedgerReport {
    /// Schema version (`COVERAGE_LEDGER_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Compilation target triple (e.g. `"x86_64-unknown-linux-gnu"`).
    pub target_triple: String,
    /// Feature set evaluated (e.g. `"default"`, `"extra_gate"`).
    pub features: String,
    /// Per-crate compiled coverage records sorted by crate name.
    pub crates: Vec<CrateCoverage>,
    /// Workspace totals across all crates.
    pub totals: CaseCounts,
    /// Total built suites.
    pub built_suites: usize,
    /// Total unbuilt suites.
    pub unbuilt_suites: usize,
    /// Total compile-failed suites.
    pub compile_failed_suites: usize,
    /// Distinct markers across all crates.
    pub distinct_markers: BTreeSet<String>,
    /// Canonical target IDs present in `cargo metadata` but missing from the submitted suites.
    pub omitted_targets: Vec<String>,
    /// Committed floor violations (dropped counts or lost markers).
    pub floor_violations: Vec<String>,
    /// Required executed tests or markers that were unbuilt, skipped, ignored, or failed.
    pub missing_executed_requirements: Vec<String>,
}

impl CoverageLedgerReport {
    /// Derive honest [`EvidenceStanding`] for release proof bundles (never overstates).
    #[must_use]
    pub fn evidence_standing(&self) -> EvidenceStanding {
        if !self.omitted_targets.is_empty()
            || !self.floor_violations.is_empty()
            || !self.missing_executed_requirements.is_empty()
            || self.compile_failed_suites > 0
            || self.totals.failed > 0
            || self.totals.discovered == 0
        {
            return EvidenceStanding::Blocked;
        }
        if self.unbuilt_suites > 0
            || self.totals.executed == 0
            || self.totals.skipped > 0
            || self.totals.ignored > 0
        {
            return EvidenceStanding::Partial;
        }
        EvidenceStanding::Verified
    }

    /// Total Cargo test targets tracked across all crates.
    #[must_use]
    pub const fn total_suites(&self) -> usize {
        self.built_suites + self.unbuilt_suites + self.compile_failed_suites
    }

    /// Concise release-bundle summary string separating all build & execution dimensions.
    #[must_use]
    pub fn release_summary(&self) -> String {
        format!(
            "crates={} suites={}/{} built (unbuilt={} compile_failed={}) \
             discovered={} runnable={} executed={} passed={} ignored={} skipped={} failed={} \
             markers={} omitted_targets={} floor_violations={} missing_executed_requirements={}",
            self.crates.len(),
            self.built_suites,
            self.total_suites(),
            self.unbuilt_suites,
            self.compile_failed_suites,
            self.totals.discovered,
            self.totals.runnable,
            self.totals.executed,
            self.totals.passed,
            self.totals.ignored,
            self.totals.skipped,
            self.totals.failed,
            self.distinct_markers.len(),
            self.omitted_targets.len(),
            self.floor_violations.len(),
            self.missing_executed_requirements.len(),
        )
    }

    /// Honest non-claim boundary tailored to what was or was not executed.
    #[must_use]
    pub fn non_claim_boundary(&self) -> String {
        match self.evidence_standing() {
            EvidenceStanding::Verified => format!(
                "Compiled test execution for target={} features={} proves all listed suites \
                 executed and passed, not absence of unmodeled platform or runtime drift.",
                self.target_triple, self.features
            ),
            EvidenceStanding::Partial => format!(
                "Incomplete execution coverage for target={} features={}: unbuilt_suites={} \
                 ignored={} skipped={} remain unexecuted and are NOT claimed verified.",
                self.target_triple,
                self.features,
                self.unbuilt_suites,
                self.totals.ignored,
                self.totals.skipped
            ),
            _ => format!(
                "Coverage gate blocked for target={} features={}: omitted_targets={} \
                 floor_violations={} missing_executed_requirements={} failed={} compile_failed={}.",
                self.target_triple,
                self.features,
                self.omitted_targets.len(),
                self.floor_violations.len(),
                self.missing_executed_requirements.len(),
                self.totals.failed,
                self.compile_failed_suites
            ),
        }
    }
}

/// Snapshot of the legacy top-level source text scanner for decision-split comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyCrateScan {
    /// Crate name.
    pub crate_name: String,
    /// Naive `#[test]` substring count from top-level files.
    pub text_test_count: usize,
    /// Naive markers extracted from top-level files matching `#[test]`.
    pub markers: BTreeSet<String>,
}

/// Explicit win/lose decision split comparing legacy text scanning vs compiled metadata
/// over the exact same revision (RULE 0.5 / T001 gate-fix evidence standard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageDecisionSplit {
    /// Crates present in both legacy and compiled sets.
    pub preserved_positive_crates: BTreeSet<String>,
    /// Crates discovered by compiled metadata that the legacy scanner omitted.
    pub newly_gained_crates: BTreeSet<String>,
    /// Crates present in legacy scan but absent from compiled metadata.
    pub lost_crates: BTreeSet<String>,
    /// Markers accepted by both legacy and compiled sets (`crate::MARKER`).
    pub preserved_positive_markers: BTreeSet<String>,
    /// Real markers gained by compiled metadata (nested modules, bins, integration targets, new crates).
    pub newly_gained_markers: BTreeSet<String>,
    /// False-positive markers credited by legacy text scan on fully-built crates
    /// but rejected by compiled metadata.
    pub rejected_false_positive_markers: BTreeSet<String>,
    /// Legacy-scanned markers belonging to crates that still have unbuilt or
    /// compile-failed suites (honestly unevaluated, never misclassified as false positives).
    pub unbuilt_crate_markers: BTreeSet<String>,
    /// Sum of legacy naive `#[test]` text counts.
    pub legacy_test_count: usize,
    /// Sum of real compiled discovered tests (`--list`).
    pub compiled_discovered_count: usize,
    /// Sum of real compiled runnable tests.
    pub compiled_runnable_count: usize,
    /// Sum of real compiled `#[ignore]` tests.
    pub compiled_ignored_count: usize,
    /// Number of unbuilt suites in the compiled snapshot.
    pub unbuilt_suite_count: usize,
}

impl CoverageDecisionSplit {
    /// Render a concise deterministic summary of the decision split for CI logs and bead notes.
    #[must_use]
    pub fn render_summary(&self) -> String {
        format!(
            "decision_split: crates(preserved={} gained={} lost={}) \
             markers(preserved={} gained={} rejected_false_positives={} unbuilt_unevaluated={}) \
             tests(legacy_text={} compiled_discovered={} runnable={} ignored={} unbuilt_suites={})",
            self.preserved_positive_crates.len(),
            self.newly_gained_crates.len(),
            self.lost_crates.len(),
            self.preserved_positive_markers.len(),
            self.newly_gained_markers.len(),
            self.rejected_false_positive_markers.len(),
            self.unbuilt_crate_markers.len(),
            self.legacy_test_count,
            self.compiled_discovered_count,
            self.compiled_runnable_count,
            self.compiled_ignored_count,
            self.unbuilt_suite_count,
        )
    }
}

/// Compare legacy top-level source text scanning against compiled metadata over the same revision.
#[must_use]
pub fn compare_legacy_and_compiled(
    legacy: &[LegacyCrateScan],
    compiled: &CoverageLedgerReport,
) -> CoverageDecisionSplit {
    let legacy_crates: BTreeSet<String> = legacy.iter().map(|c| c.crate_name.clone()).collect();
    let compiled_crates: BTreeSet<String> = compiled
        .crates
        .iter()
        .map(|c| c.crate_name.clone())
        .collect();

    let preserved_positive_crates = legacy_crates
        .intersection(&compiled_crates)
        .cloned()
        .collect();
    let newly_gained_crates = compiled_crates
        .difference(&legacy_crates)
        .cloned()
        .collect();
    let lost_crates = legacy_crates
        .difference(&compiled_crates)
        .cloned()
        .collect();

    let mut legacy_markers = BTreeSet::new();
    let mut legacy_test_count = 0usize;
    for row in legacy {
        legacy_test_count += row.text_test_count;
        for m in &row.markers {
            legacy_markers.insert(format!("{}::{m}", row.crate_name));
        }
    }

    let mut compiled_markers = BTreeSet::new();
    let mut fully_built_crates = BTreeSet::new();
    for row in &compiled.crates {
        if row.built_suites > 0 && row.unbuilt_suites == 0 && row.compile_failed_suites == 0 {
            fully_built_crates.insert(row.crate_name.as_str());
        }
        for m in &row.markers {
            compiled_markers.insert(format!("{}::{m}", row.crate_name));
        }
    }

    let preserved_positive_markers = legacy_markers
        .intersection(&compiled_markers)
        .cloned()
        .collect();
    let newly_gained_markers = compiled_markers
        .difference(&legacy_markers)
        .cloned()
        .collect();

    let mut rejected_false_positive_markers = BTreeSet::new();
    let mut unbuilt_crate_markers = BTreeSet::new();
    for missing in legacy_markers.difference(&compiled_markers) {
        let crate_name = missing.split("::").next().unwrap_or("");
        if fully_built_crates.contains(crate_name) {
            rejected_false_positive_markers.insert(missing.clone());
        } else {
            unbuilt_crate_markers.insert(missing.clone());
        }
    }

    CoverageDecisionSplit {
        preserved_positive_crates,
        newly_gained_crates,
        lost_crates,
        preserved_positive_markers,
        newly_gained_markers,
        rejected_false_positive_markers,
        unbuilt_crate_markers,
        legacy_test_count,
        compiled_discovered_count: compiled.totals.discovered,
        compiled_runnable_count: compiled.totals.runnable,
        compiled_ignored_count: compiled.totals.ignored_listed,
        unbuilt_suite_count: compiled.unbuilt_suites,
    }
}

/// Evaluate all suites against the authoritative Cargo target set, committed floor,
/// and required executed cases/markers.
#[must_use]
pub fn evaluate_coverage_report(
    target_triple: &str,
    features: &str,
    expected_targets: &[CargoTargetSpec],
    suites: Vec<SuiteCoverage>,
    committed_floor: &[LedgerFloorRow],
    required_executed: &[ExecutedRequirement],
) -> CoverageLedgerReport {
    let mut suites_by_target: BTreeMap<String, SuiteCoverage> = BTreeMap::new();
    for suite in suites {
        suites_by_target.insert(suite.target.target_id(), suite);
    }

    let mut omitted_targets = Vec::new();
    for expected in expected_targets {
        if !expected.test_enabled {
            continue;
        }
        let id = expected.target_id();
        if !suites_by_target.contains_key(&id) {
            omitted_targets.push(id);
        }
    }
    omitted_targets.sort();

    let mut by_crate: BTreeMap<String, Vec<SuiteCoverage>> = BTreeMap::new();
    for suite in suites_by_target.into_values() {
        by_crate
            .entry(suite.target.crate_name.clone())
            .or_default()
            .push(suite);
    }

    let mut crates = Vec::new();
    let mut totals = CaseCounts::default();
    let mut total_built = 0usize;
    let mut total_unbuilt = 0usize;
    let mut total_compile_failed = 0usize;
    let mut distinct_markers = BTreeSet::new();

    let mut passed_case_ids: BTreeSet<String> = BTreeSet::new();
    let mut executed_passing_markers: BTreeSet<String> = BTreeSet::new();

    for (crate_name, mut crate_suites) in by_crate {
        crate_suites.sort_by(|a, b| a.target.cmp(&b.target));
        let mut crate_counts = CaseCounts::default();
        let mut built_suites = 0usize;
        let mut unbuilt_suites = 0usize;
        let mut compile_failed_suites = 0usize;
        let mut crate_markers = BTreeSet::new();

        for suite in &crate_suites {
            crate_counts.add_assign(suite.counts);
            match suite.build_status {
                SuiteBuildStatus::Built => built_suites += 1,
                SuiteBuildStatus::Unbuilt => unbuilt_suites += 1,
                SuiteBuildStatus::CompileFailed => compile_failed_suites += 1,
            }
            crate_markers.extend(suite.markers.iter().cloned());

            for p in &suite.passed_paths {
                passed_case_ids.insert(format!(
                    "{}::{}::{}::{p}",
                    suite.target.crate_name,
                    suite.target.kind.as_str(),
                    suite.target.name
                ));
            }
            if suite.build_status == SuiteBuildStatus::Built
                && suite.counts.passed > 0
                && suite.counts.failed == 0
            {
                executed_passing_markers.extend(suite.markers.iter().cloned());
            }
        }

        totals.add_assign(crate_counts);
        total_built += built_suites;
        total_unbuilt += unbuilt_suites;
        total_compile_failed += compile_failed_suites;
        distinct_markers.extend(crate_markers.iter().cloned());

        crates.push(CrateCoverage {
            crate_name,
            suites: crate_suites,
            counts: crate_counts,
            built_suites,
            unbuilt_suites,
            compile_failed_suites,
            markers: crate_markers,
        });
    }

    // Check committed floor rows (never weakens existing positive floors).
    let crate_map: BTreeMap<&str, &CrateCoverage> =
        crates.iter().map(|c| (c.crate_name.as_str(), c)).collect();
    let mut floor_violations = Vec::new();
    for row in committed_floor {
        match crate_map.get(row.crate_name.as_str()) {
            None => floor_violations.push(format!(
                "{} is missing from compiled coverage report (floor requires {} tests)",
                row.crate_name, row.min_tests
            )),
            Some(actual) => {
                if let Err(v) = check_crate_floor(row, actual.counts.discovered, &actual.markers) {
                    floor_violations.push(v);
                }
            }
        }
    }

    // Check explicitly required executed tests or markers.
    let mut missing_executed_requirements = Vec::new();
    for req in required_executed {
        match req {
            ExecutedRequirement::TestCase(canonical) => {
                if !passed_case_ids.contains(canonical) {
                    missing_executed_requirements.push(format!(
                        "required test case did not execute and pass: {canonical}"
                    ));
                }
            }
            ExecutedRequirement::Marker(marker) => {
                if !executed_passing_markers.contains(marker) {
                    missing_executed_requirements.push(format!(
                        "required invariant marker has no executed passing suite: {marker}"
                    ));
                }
            }
        }
    }

    CoverageLedgerReport {
        schema_version: COVERAGE_LEDGER_SCHEMA_VERSION,
        target_triple: target_triple.to_owned(),
        features: features.to_owned(),
        crates,
        totals,
        built_suites: total_built,
        unbuilt_suites: total_unbuilt,
        compile_failed_suites: total_compile_failed,
        distinct_markers,
        omitted_targets,
        floor_violations,
        missing_executed_requirements,
    }
}

/// Hold one crate to its committed floor.
///
/// # Errors
/// Returns a message naming the crate and what coverage disappeared.
pub fn check_crate_floor(
    row: &LedgerFloorRow,
    observed_tests: usize,
    observed_markers: &BTreeSet<String>,
) -> Result<(), String> {
    if observed_tests < row.min_tests {
        return Err(format!(
            "{} lost coverage: the ledger claims {} tests, compiled metadata finds \
             {observed_tests}. Tests were deleted, unbuilt, or the ledger overstates \
             reality — it must not be refreshed without explaining the drop.",
            row.crate_name, row.min_tests
        ));
    }
    let lost: Vec<&str> = row
        .markers
        .difference(observed_markers)
        .map(String::as_str)
        .collect();
    if !lost.is_empty() {
        return Err(format!(
            "{} no longer covers markers the ledger claims: {lost:?}",
            row.crate_name
        ));
    }
    Ok(())
}

/// Parse the committed floor table from `docs/rabs-coverage-ledger.md`.
///
/// Accepts BOTH the original 3-column floor table (`| crate | tests | markers |`)
/// and the compiled-metadata 10-column table
/// (`| crate | suites | discovered | runnable | ignored | executed | passed | skipped | failed | markers |`).
/// Malformed rows are dropped so a mangled table yields an empty floor and fails loudly.
#[must_use]
pub fn parse_committed_floor(markdown: &str) -> Vec<LedgerFloorRow> {
    markdown
        .lines()
        .filter(|line| line.starts_with("| ") && !line.starts_with("|---"))
        .filter_map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            match cells.as_slice() {
                [name, tests, markers] => {
                    let min_tests = tests.parse::<usize>().ok()?;
                    Some(LedgerFloorRow {
                        crate_name: (*name).to_owned(),
                        min_tests,
                        markers: parse_marker_list(markers),
                    })
                }
                [
                    name,
                    _suites,
                    discovered,
                    _runnable,
                    _ignored,
                    _executed,
                    _passed,
                    _skipped,
                    _failed,
                    markers,
                ] => {
                    let min_tests = discovered.parse::<usize>().ok()?;
                    Some(LedgerFloorRow {
                        crate_name: (*name).to_owned(),
                        min_tests,
                        markers: parse_marker_list(markers),
                    })
                }
                _ => None,
            }
        })
        .collect()
}

fn parse_marker_list(cell: &str) -> BTreeSet<String> {
    cell.split_whitespace()
        .filter(|tok| *tok != "-" && *tok != "(none)")
        .map(str::to_owned)
        .collect()
}

/// Render a deterministic Markdown coverage ledger from compiled metadata (never emits `PLANNED`).
#[must_use]
pub fn render_ledger_markdown(report: &CoverageLedgerReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# RABS Coverage Ledger (auto-generated from compiled test metadata — bead T001)\n\n\
         Regenerated from `cargo metadata` targets and compiled test binary listings by\n\
         `rabs-protocol/tests/coverage_ledger.rs`; NEVER edit by hand.\n\
         - **Schema version:** `v{}`\n\
         - **Target triple:** `{}`\n\
         - **Features:** `{}`\n\
         - **Evidence standing:** `{}`\n\n\
         These counts are a FLOOR, not a snapshot: the gate fails if a crate drops below\n\
         its floor, loses a marker, or omits a Cargo test target.\n\n\
         | Crate | Suites (built/total) | Discovered | Runnable | Ignored | Executed | Passed | Skipped | Failed | Coverage markers |\n\
         |---|---|---|---|---|---|---|---|---|---|\n",
        report.schema_version,
        report.target_triple,
        report.features,
        report.evidence_standing().as_str(),
    ));

    for row in &report.crates {
        let total_suites = row.built_suites + row.unbuilt_suites + row.compile_failed_suites;
        let markers: Vec<&str> = row.markers.iter().map(String::as_str).collect();
        let marker_cell = if markers.is_empty() {
            "-".to_owned()
        } else {
            markers.join(" ")
        };
        out.push_str(&format!(
            "| {} | {}/{} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            row.crate_name,
            row.built_suites,
            total_suites,
            row.counts.discovered,
            row.counts.runnable,
            row.counts.ignored,
            row.counts.executed,
            row.counts.passed,
            row.counts.skipped,
            row.counts.failed,
            marker_cell,
        ));
    }

    out.push_str(&format!(
        "\n**Totals:** {} discovered ({} runnable, {} ignored), {} executed ({} passed, {} failed, {} skipped) \
         across {} crates ({}/{} suites built, {} unbuilt, {} compile_failed); {} distinct markers.\n",
        report.totals.discovered,
        report.totals.runnable,
        report.totals.ignored,
        report.totals.executed,
        report.totals.passed,
        report.totals.failed,
        report.totals.skipped,
        report.crates.len(),
        report.built_suites,
        report.total_suites(),
        report.unbuilt_suites,
        report.compile_failed_suites,
        report.distinct_markers.len(),
    ));
    out
}

// ============================================================================
// Libtest `--list` and execution parsers
// ============================================================================

/// Parse `cargo test` / libtest `<binary> --list --format terse` output.
///
/// Only accepts `: test` entries (skipping `: benchmark` and summary lines) and
/// preserves exact full module-qualified test paths.
#[must_use]
pub fn parse_libtest_terse_list(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(": test") {
            let clean = name.trim();
            if !clean.is_empty() {
                out.push(clean.to_owned());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Parse standard libtest execution stdout (`test <path> ... ok|FAILED|ignored`).
#[must_use]
pub fn parse_libtest_execution_output(stdout: &str) -> SuiteExecutionOutcome {
    let mut outcome = SuiteExecutionOutcome::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("test ") else {
            continue;
        };
        let Some((path, status)) = rest.rsplit_once(" ... ") else {
            continue;
        };
        let path = path.trim();
        if path.is_empty() {
            continue;
        }
        let status = status.trim();
        if status == "ok" {
            outcome.passed.insert(path.to_owned());
        } else if status == "FAILED" {
            outcome.failed.insert(path.to_owned());
        } else if status == "ignored" || status.starts_with("ignored,") {
            outcome.ignored.insert(path.to_owned());
        }
    }
    outcome
}

// ============================================================================
// Coverage marker extraction (compiled-aware, lexical Rust scanner)
// ============================================================================

/// Extract coverage markers (`F010`, `R121`, `I52`, ...) from arbitrary text.
///
/// Recognizes an uppercase ASCII letter followed by 2..=3 digits at token boundaries.
#[must_use]
pub fn markers_in(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_uppercase() {
            let start_ok = i == 0 || !(bytes[i - 1] as char).is_ascii_alphanumeric();
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] as char).is_ascii_digit() {
                j += 1;
            }
            let digits = j - i - 1;
            let end_ok = j == bytes.len() || !(bytes[j] as char).is_ascii_alphabetic();
            if start_ok && end_ok && (2..=3).contains(&digits) {
                found.insert(text[i..j].to_owned());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    found
}

/// Extract markers from a source file whose compiled test set is known.
///
/// Rules:
/// 1. If `file_has_compiled_tests` is `false` (no compiled test maps to this file),
///    returns an empty set immediately — comment-only, string-only, and completely
///    `#[cfg]`-disabled files contribute ZERO markers.
/// 2. Commented-out test snippets (`// #[test] ...`, `/* #[test] ... */`) and string
///    literals containing `"#[test]"` are excluded so fake test markers are never credited.
/// 3. Any `#[test]` (or `#[...::test]`) function whose short name is NOT present in
///    `compiled_test_short_names` (for example a `#[cfg(feature = "...")]`-disabled test)
///    has its attached attributes, doc comments, and `{ ... }` body excluded.
#[must_use]
pub fn extract_markers_for_compiled_source(
    source: &str,
    file_has_compiled_tests: bool,
    compiled_test_short_names: &BTreeSet<String>,
) -> BTreeSet<String> {
    if !file_has_compiled_tests {
        return BTreeSet::new();
    }

    let cleaned = strip_uncompiled_test_items_and_fake_snippets(source, compiled_test_short_names);
    markers_in(&cleaned)
}

fn strip_uncompiled_test_items_and_fake_snippets(
    source: &str,
    compiled_short_names: &BTreeSet<String>,
) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut keep = vec![true; len];

    // Pass 1: redact commented-out `#[test]` comments and string literals containing `#[test]`.
    let mut i = 0;
    while i < len {
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &source[start..i];
            if comment.contains("#[test]") || comment.contains("::test]") {
                keep[start..i].fill(false);
            }
        } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i = skip_block_comment(bytes, i);
            let comment = &source[start..i];
            if comment.contains("#[test]") || comment.contains("::test]") {
                keep[start..i].fill(false);
            }
        } else if bytes[i] == b'r' && is_raw_string_start(bytes, i) {
            let start = i;
            i = skip_raw_string(bytes, i);
            let lit = &source[start..i];
            if lit.contains("#[test]") || lit.contains("::test]") {
                keep[start..i].fill(false);
            }
        } else if bytes[i] == b'"' {
            let start = i;
            i = skip_quoted_string(bytes, i);
            let lit = &source[start..i];
            if lit.contains("#[test]") || lit.contains("::test]") {
                keep[start..i].fill(false);
            }
        } else if bytes[i] == b'\'' {
            i = skip_char_or_lifetime(bytes, i);
        } else {
            i += 1;
        }
    }

    // Pass 2: scan real `#[...]` attribute runs leading into `fn <name>` where an attribute
    // marks a test (`#[test]` or `#[*::test]`). If `<name>` is NOT in `compiled_short_names`,
    // blank out the entire attribute/doc run + function body.
    let mut pos = 0;
    while pos < len {
        pos = skip_ws(bytes, pos);
        if pos >= len {
            break;
        }
        // Skip comments/strings safely.
        if bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'/' {
            // Check if this is a doc comment `///` that might precede an uncompiled test.
            if pos + 2 < len
                && bytes[pos + 2] == b'/'
                && (pos + 3 >= len || bytes[pos + 3] != b'/')
                && let Some((item_end, excluded)) =
                    inspect_annotated_test_fn(source, pos, compiled_short_names)
            {
                if excluded {
                    keep[pos..item_end].fill(false);
                }
                pos = item_end;
                continue;
            }
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
        } else if bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            pos = skip_block_comment(bytes, pos);
        } else if bytes[pos] == b'#' && pos + 1 < len && bytes[pos + 1] == b'[' {
            if let Some((item_end, excluded)) =
                inspect_annotated_test_fn(source, pos, compiled_short_names)
            {
                if excluded {
                    keep[pos..item_end].fill(false);
                }
                pos = item_end;
                continue;
            }
            pos = skip_bracket_group(bytes, pos + 1);
        } else if bytes[pos] == b'r' && is_raw_string_start(bytes, pos) {
            pos = skip_raw_string(bytes, pos);
        } else if bytes[pos] == b'"' {
            pos = skip_quoted_string(bytes, pos);
        } else if bytes[pos] == b'\'' {
            pos = skip_char_or_lifetime(bytes, pos);
        } else {
            pos += 1;
        }
    }

    let mut out = String::with_capacity(len);
    for (idx, ch) in source.char_indices() {
        if keep[idx] {
            out.push(ch);
        } else if ch == '\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
    }
    out
}

/// Inspect an attribute / `///` doc-comment run starting at `start`.
/// If it decorates a `#[test]` / `#[...::test]` `fn <name>(...) { ... }`, returns
/// `Some((end_offset, !compiled_short_names.contains(name)))`.
fn inspect_annotated_test_fn(
    source: &str,
    start: usize,
    compiled_short_names: &BTreeSet<String>,
) -> Option<(usize, bool)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut saw_test_attr = false;

    loop {
        i = skip_ws(bytes, i);
        if i >= len {
            return None;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
        } else if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let attr_end = skip_bracket_group(bytes, i + 1);
            let attr_text = &source[i..attr_end];
            if is_test_attribute(attr_text) {
                saw_test_attr = true;
            }
            i = attr_end;
        } else {
            break;
        }
    }

    if !saw_test_attr {
        return None;
    }

    // Consume optional qualifiers (`pub(...)`, `async`, `unsafe`, `const`, `extern "..."`) before `fn`.
    loop {
        i = skip_ws(bytes, i);
        let (word, next) = read_ident(source, i)?;
        if word == "fn" {
            i = next;
            break;
        }
        if word == "pub" {
            i = skip_ws(bytes, next);
            if i < len && bytes[i] == b'(' {
                i = skip_paren_group(bytes, i);
            }
            continue;
        }
        if matches!(word, "async" | "unsafe" | "const") {
            i = next;
            continue;
        }
        if word == "extern" {
            i = skip_ws(bytes, next);
            if i < len && bytes[i] == b'"' {
                i = skip_quoted_string(bytes, i);
            }
            continue;
        }
        return None;
    }

    i = skip_ws(bytes, i);
    let (fn_name, after_name) = read_ident(source, i)?;
    let mut scan = after_name;
    while scan < len {
        if bytes[scan] == b'/' && scan + 1 < len && bytes[scan + 1] == b'/' {
            while scan < len && bytes[scan] != b'\n' {
                scan += 1;
            }
        } else if bytes[scan] == b'/' && scan + 1 < len && bytes[scan + 1] == b'*' {
            scan = skip_block_comment(bytes, scan);
        } else if bytes[scan] == b'"' {
            scan = skip_quoted_string(bytes, scan);
        } else if bytes[scan] == b'r' && is_raw_string_start(bytes, scan) {
            scan = skip_raw_string(bytes, scan);
        } else if bytes[scan] == b'\'' {
            scan = skip_char_or_lifetime(bytes, scan);
        } else if bytes[scan] == b'{' {
            let end = skip_brace_group(bytes, scan);
            let excluded = !compiled_short_names.contains(fn_name);
            return Some((end, excluded));
        } else if bytes[scan] == b';' {
            return Some((scan + 1, !compiled_short_names.contains(fn_name)));
        } else {
            scan += 1;
        }
    }
    None
}

fn is_test_attribute(attr: &str) -> bool {
    let inner = attr
        .trim()
        .strip_prefix("#[")
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
        .unwrap_or("");
    let head = inner.split('(').next().unwrap_or("").trim();
    head == "test" || head.ends_with("::test")
}

fn read_ident(source: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    let first = bytes[start] as char;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let mut end = start + 1;
    while end < bytes.len() {
        let c = bytes[end] as char;
        if c.is_ascii_alphanumeric() || c == '_' {
            end += 1;
        } else {
            break;
        }
    }
    Some((&source[start..end], end))
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    let mut depth = 1usize;
    while i + 1 < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i.min(bytes.len())
}

fn is_raw_string_start(bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() || bytes[pos] != b'r' {
        return false;
    }
    if pos > 0 && ((bytes[pos - 1] as char).is_ascii_alphanumeric() || bytes[pos - 1] == b'_') {
        return false;
    }
    let mut i = pos + 1;
    while i < bytes.len() && bytes[i] == b'#' {
        i += 1;
    }
    i < bytes.len() && bytes[i] == b'"'
}

fn skip_raw_string(bytes: &[u8], pos: usize) -> usize {
    let mut i = pos + 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return pos + 1;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut h = 0usize;
            while h < hashes && i + 1 + h < bytes.len() && bytes[i + 1 + h] == b'#' {
                h += 1;
            }
            if h == hashes {
                return i + 1 + hashes;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_quoted_string(bytes: &[u8], pos: usize) -> usize {
    let mut i = pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_char_or_lifetime(bytes: &[u8], pos: usize) -> usize {
    if pos + 2 < bytes.len() && bytes[pos + 1] == b'\\' {
        let mut i = pos + 2;
        while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
            i += 1;
        }
        return (i + 1).min(bytes.len());
    }
    if pos + 2 < bytes.len() && bytes[pos + 2] == b'\'' {
        return pos + 3;
    }
    pos + 1
}

fn skip_delimited(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
        } else if bytes[i] == b'r' && is_raw_string_start(bytes, i) {
            i = skip_raw_string(bytes, i);
        } else if bytes[i] == b'"' {
            i = skip_quoted_string(bytes, i);
        } else if bytes[i] == b'\'' {
            i = skip_char_or_lifetime(bytes, i);
        } else if bytes[i] == open {
            depth += 1;
            i += 1;
        } else if bytes[i] == close {
            depth = depth.saturating_sub(1);
            i += 1;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

/// Count real `#[test]` / `#[...::test]` attributes outside line/block comments,
/// quoted strings, raw strings, and character literals.
#[must_use]
pub fn count_real_test_attributes_lexical(source: &str) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut count = 0;
    while i < len {
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
        } else if bytes[i] == b'r' && is_raw_string_start(bytes, i) {
            i = skip_raw_string(bytes, i);
        } else if bytes[i] == b'"' {
            i = skip_quoted_string(bytes, i);
        } else if bytes[i] == b'\'' {
            i = skip_char_or_lifetime(bytes, i);
        } else if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let end = skip_bracket_group(bytes, i + 1);
            if is_test_attribute(&source[i..end]) {
                count += 1;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    count
}

fn skip_bracket_group(bytes: &[u8], start: usize) -> usize {
    skip_delimited(bytes, start, b'[', b']')
}

fn skip_paren_group(bytes: &[u8], start: usize) -> usize {
    skip_delimited(bytes, start, b'(', b')')
}

fn skip_brace_group(bytes: &[u8], start: usize) -> usize {
    skip_delimited(bytes, start, b'{', b'}')
}

// ============================================================================
// Cargo metadata & compiler-artifact JSON parsers (zero runtime dependencies)
// ============================================================================

/// Parse `cargo metadata --format-version 1 --no-deps` JSON into workspace testable Cargo targets.
///
/// When `rabs_only` is `true`, retains only RABS crates (`name == "rabsd" || name.starts_with("rabs-")`).
///
/// # Errors
/// Returns an error if the JSON is malformed or missing required `packages` array.
pub fn parse_cargo_metadata_targets(
    metadata_json: &str,
    rabs_only: bool,
) -> Result<Vec<CargoTargetSpec>, String> {
    let root = parse_json(metadata_json)?;
    let workspace_members: BTreeSet<String> = root
        .get("workspace_members")
        .and_then(JsonVal::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let packages = root
        .get("packages")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| "cargo metadata missing packages array".to_owned())?;

    let mut targets = Vec::new();
    for pkg in packages {
        let Some(pkg_name) = pkg.get("name").and_then(JsonVal::as_str) else {
            continue;
        };
        let pkg_id = pkg.get("id").and_then(JsonVal::as_str).unwrap_or("");
        let is_member = if workspace_members.is_empty() {
            pkg.get("source").is_none_or(JsonVal::is_null)
        } else {
            workspace_members.contains(pkg_id)
        };
        if !is_member {
            continue;
        }
        if rabs_only && !(pkg_name == "rabsd" || pkg_name.starts_with("rabs-")) {
            continue;
        }

        let Some(pkg_targets) = pkg.get("targets").and_then(JsonVal::as_array) else {
            continue;
        };
        for target in pkg_targets {
            let Some(kind) =
                parse_target_kind_array(target.get("kind").and_then(JsonVal::as_array))
            else {
                continue;
            };
            let Some(name) = target.get("name").and_then(JsonVal::as_str) else {
                continue;
            };
            let Some(src_path) = target.get("src_path").and_then(JsonVal::as_str) else {
                continue;
            };
            let test_enabled = target
                .get("test")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            if !test_enabled {
                continue;
            }
            // Examples and benches with test=true are only kept when explicitly non-bench/example
            // unless desired; standard Cargo `cargo test --lib --bins --tests` covers Lib/Bin/IntegrationTest.
            if matches!(kind, CargoTargetKind::Example | CargoTargetKind::Bench) {
                continue;
            }
            let required_features = target
                .get("required-features")
                .and_then(JsonVal::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            targets.push(CargoTargetSpec {
                crate_name: pkg_name.to_owned(),
                kind,
                name: name.to_owned(),
                src_path: src_path.to_owned(),
                test_enabled,
                required_features,
            });
        }
    }

    targets.sort();
    Ok(targets)
}

/// Parse NDJSON lines from `cargo test --no-run --message-format=json` into compiled test binaries.
#[must_use]
pub fn parse_cargo_test_no_run_artifacts(ndjson: &str) -> Vec<CompiledTestArtifact> {
    let mut artifacts = Vec::new();
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = parse_json(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(JsonVal::as_str) != Some("compiler-artifact") {
            continue;
        }
        let is_test = val
            .get("profile")
            .and_then(|p| p.get("test"))
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if !is_test {
            continue;
        }
        let Some(executable) = val
            .get("executable")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(target) = val.get("target") else {
            continue;
        };
        let Some(target_kind) =
            parse_target_kind_array(target.get("kind").and_then(JsonVal::as_array))
        else {
            continue;
        };
        let Some(target_name) = target.get("name").and_then(JsonVal::as_str) else {
            continue;
        };
        let Some(src_path) = target.get("src_path").and_then(JsonVal::as_str) else {
            continue;
        };
        let package_name = val
            .get("package_id")
            .and_then(JsonVal::as_str)
            .and_then(extract_package_name_from_id);

        artifacts.push(CompiledTestArtifact {
            package_name,
            target_kind,
            target_name: target_name.to_owned(),
            src_path: src_path.to_owned(),
            executable: executable.to_owned(),
        });
    }
    artifacts
}

fn parse_target_kind_array(arr: Option<&[JsonVal]>) -> Option<CargoTargetKind> {
    let arr = arr?;
    let mut kinds: Vec<&str> = arr.iter().filter_map(JsonVal::as_str).collect();
    kinds.sort_unstable();
    if kinds.iter().any(|k| {
        matches!(
            *k,
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
        )
    }) {
        Some(CargoTargetKind::Lib)
    } else if kinds.contains(&"bin") {
        Some(CargoTargetKind::Bin)
    } else if kinds.contains(&"test") {
        Some(CargoTargetKind::IntegrationTest)
    } else if kinds.contains(&"example") {
        Some(CargoTargetKind::Example)
    } else if kinds.contains(&"bench") {
        Some(CargoTargetKind::Bench)
    } else {
        None
    }
}

fn extract_package_name_from_id(package_id: &str) -> Option<String> {
    // Cargo v2 PackageIdSpec: `path+file:///.../my-pkg#0.1.0` or `path+file:///.../dir#my-pkg@0.1.0`
    if let Some((prefix, frag)) = package_id.split_once('#') {
        if let Some((name, _ver)) = frag.split_once('@')
            && !name.is_empty()
        {
            return Some(name.to_owned());
        }
        let tail = prefix.rsplit('/').next().unwrap_or("");
        if !tail.is_empty() {
            return Some(tail.to_owned());
        }
    }
    // Cargo v1 PackageId: `my-pkg 0.1.0 (path+...)`
    package_id
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

// ============================================================================
// Minimal bounded zero-dependency JSON parser
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonVal {
    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) => u64::try_from(*i).ok(),
            Self::Float(_)
            | Self::Null
            | Self::Bool(_)
            | Self::Str(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Uint(u) => i64::try_from(*u).ok(),
            Self::Float(_)
            | Self::Null
            | Self::Bool(_)
            | Self::Str(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

pub(crate) fn parse_json(src: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_literal("true", JsonVal::Bool(true)),
            b'f' => self.expect_literal("false", JsonVal::Bool(false)),
            b'n' => self.expect_literal("null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected JSON byte '{}' at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn expect_literal(&mut self, lit: &str, val: JsonVal) -> Result<JsonVal, String> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("expected '{lit}' at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected object key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(arr));
        }
        loop {
            let val = self.parse_value(depth)?;
            arr.push(val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(arr));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.src[self.pos..].starts_with("\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined = 0x10000
                                        + ((u32::from(code) - 0xD800) << 10)
                                        + (u32::from(low) - 0xDC00);
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            return Err("invalid JSON surrogate pair".to_owned());
                        }
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| "invalid JSON unicode scalar".to_owned())?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("invalid JSON escape '\\{}'", other as char));
                    }
                }
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8 in JSON string".to_owned())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_owned());
        }
        let hex = &self.src[self.pos..self.pos + 4];
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("invalid \\u escape '{hex}'"))
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let raw = &self.src[start..self.pos];
        if !raw.contains('.') && !raw.contains('e') && !raw.contains('E') {
            if raw.starts_with('-') {
                if let Ok(i) = raw.parse::<i64>() {
                    return Ok(JsonVal::Int(i));
                }
            } else if let Ok(u) = raw.parse::<u64>() {
                return Ok(JsonVal::Uint(u));
            }
        }
        let num = raw
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number '{raw}'"))?;
        Ok(JsonVal::Float(num))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(crate_name: &str, kind: CargoTargetKind, name: &str) -> CargoTargetSpec {
        CargoTargetSpec {
            crate_name: crate_name.to_owned(),
            kind,
            name: name.to_owned(),
            src_path: format!("/ws/{crate_name}/src/{name}.rs"),
            test_enabled: true,
            required_features: Vec::new(),
        }
    }

    #[test]
    fn t001_case_counts_separate_discovered_executed_passed_ignored_skipped_and_failed() {
        let target = sample_target("rabs-demo", CargoTargetKind::Lib, "rabs_demo");
        let all = vec![
            "alpha::dup".to_owned(),
            "beta::dup".to_owned(),
            "gamma::fails".to_owned(),
            "delta::filtered".to_owned(),
            "zeta::manual".to_owned(),
        ];
        let ignored = vec!["zeta::manual".to_owned()];

        // 1. Listed only (not yet executed).
        let listed_only = SuiteCoverage::from_compiled_listing(
            target.clone(),
            Some("/tmp/rabs_demo".to_owned()),
            &all,
            &ignored,
            None,
            BTreeSet::from(["N101".to_owned()]),
        );
        assert!(listed_only.counts.accounting_consistent());
        assert_eq!(listed_only.counts.discovered, 5);
        assert_eq!(listed_only.counts.runnable, 4);
        assert_eq!(listed_only.counts.ignored_listed, 1);
        assert_eq!(listed_only.counts.executed, 0);
        assert_eq!(listed_only.counts.passed, 0);
        assert_eq!(listed_only.counts.ignored, 1);
        assert_eq!(listed_only.counts.skipped, 4);
        assert_eq!(listed_only.counts.failed, 0);

        // 2. Partial execution with pass + fail + ignored + skipped.
        let stdout = "\
running 3 tests
test alpha::dup ... ok
test gamma::fails ... FAILED
test zeta::manual ... ignored, manual soak

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 2 filtered out
";
        let outcome = parse_libtest_execution_output(stdout);
        let executed = SuiteCoverage::from_compiled_listing(
            target,
            Some("/tmp/rabs_demo".to_owned()),
            &all,
            &ignored,
            Some(&outcome),
            BTreeSet::from(["N101".to_owned()]),
        );
        assert!(executed.counts.accounting_consistent());
        assert_eq!(executed.counts.discovered, 5);
        assert_eq!(executed.counts.executed, 2);
        assert_eq!(executed.counts.passed, 1);
        assert_eq!(executed.counts.failed, 1);
        assert_eq!(executed.counts.ignored, 1);
        assert_eq!(executed.counts.skipped, 2);
    }

    #[test]
    fn t001_lexical_marker_extractor_rejects_comment_only_string_only_and_cfg_disabled_tests() {
        let comment_only = r##"
// #[test] fn fake_comment() { /* F107 */ }
pub const FAKE: &str = "#[test] fn fake_str() { /* F108 */ }";
"##;
        // File owns 0 compiled tests -> MUST return empty markers.
        assert!(
            extract_markers_for_compiled_source(comment_only, false, &BTreeSet::new()).is_empty()
        );

        let mixed = r##"
//! Active module header (bead N101).

// #[test] fn commented_out_test() { /* F109 */ }
pub const STR_TEST: &str = "#[test] fn string_test() { /* F108 */ }";

/// Disabled feature test for C102.
#[cfg(feature = "extra_gate")]
#[test]
fn cfg_disabled_probe() {
    let _ = "C102";
}

/// Active test for N101.
#[test]
fn active_probe() {
    let _ = "R008";
}
"##;
        // Default features: only `active_probe` compiled.
        let compiled_default = BTreeSet::from(["active_probe".to_owned()]);
        let m_default = extract_markers_for_compiled_source(mixed, true, &compiled_default);
        assert!(m_default.contains("N101"));
        assert!(m_default.contains("R008"));
        assert!(
            !m_default.contains("C102"),
            "cfg-disabled test must not credit C102: {m_default:?}"
        );
        assert!(
            !m_default.contains("F108"),
            "string literal #[test] must not credit F108: {m_default:?}"
        );
        assert!(
            !m_default.contains("F109"),
            "commented #[test] must not credit F109: {m_default:?}"
        );

        // With `extra_gate` enabled: both tests compiled -> C102 now credited!
        let compiled_extra =
            BTreeSet::from(["active_probe".to_owned(), "cfg_disabled_probe".to_owned()]);
        let m_extra = extract_markers_for_compiled_source(mixed, true, &compiled_extra);
        assert!(m_extra.contains("C102"));
        assert!(m_extra.contains("N101"));
        assert!(!m_extra.contains("F108"));
        assert!(!m_extra.contains("F109"));
    }

    #[test]
    fn t001_metadata_and_artifact_parsers_handle_workspace_and_non_rabs_filtering() {
        let metadata = r#"{
            "workspace_members": [
                "path+file:///ws/rabs-protocol#2.1.43",
                "path+file:///ws/rabsd#2.1.43",
                "path+file:///ws/rch#2.1.43"
            ],
            "packages": [
                {
                    "name": "rabs-protocol",
                    "id": "path+file:///ws/rabs-protocol#2.1.43",
                    "source": null,
                    "targets": [
                        {"kind": ["lib"], "name": "rabs_protocol", "src_path": "/ws/rabs-protocol/src/lib.rs", "test": true},
                        {"kind": ["test"], "name": "coverage_ledger", "src_path": "/ws/rabs-protocol/tests/coverage_ledger.rs", "test": true}
                    ]
                },
                {
                    "name": "rabsd",
                    "id": "path+file:///ws/rabsd#2.1.43",
                    "source": null,
                    "targets": [
                        {"kind": ["bin"], "name": "rabsd", "src_path": "/ws/rabsd/src/main.rs", "test": true},
                        {"kind": ["custom-build"], "name": "build-script-build", "src_path": "/ws/rabsd/build.rs", "test": false}
                    ]
                },
                {
                    "name": "rch",
                    "id": "path+file:///ws/rch#2.1.43",
                    "source": null,
                    "targets": [
                        {"kind": ["bin"], "name": "rch", "src_path": "/ws/rch/src/main.rs", "test": true}
                    ]
                }
            ]
        }"#;

        let rabs_targets = parse_cargo_metadata_targets(metadata, true).expect("parse metadata");
        assert_eq!(rabs_targets.len(), 3);
        assert!(rabs_targets.iter().all(|t| t.crate_name != "rch"));

        let ndjson = r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/rabs-protocol#2.1.43","target":{"kind":["lib"],"name":"rabs_protocol","src_path":"/ws/rabs-protocol/src/lib.rs"},"profile":{"test":true},"executable":"/ws/target/debug/deps/rabs_protocol-abc"}
{"reason":"compiler-artifact","package_id":"path+file:///ws/rabs-protocol#2.1.43","target":{"kind":["lib"],"name":"rabs_protocol","src_path":"/ws/rabs-protocol/src/lib.rs"},"profile":{"test":false},"executable":null}"#;
        let artifacts = parse_cargo_test_no_run_artifacts(ndjson);
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].package_name.as_deref(), Some("rabs-protocol"));
        assert_eq!(artifacts[0].target_kind, CargoTargetKind::Lib);
        assert_eq!(
            artifacts[0].executable,
            "/ws/target/debug/deps/rabs_protocol-abc"
        );
    }

    #[test]
    fn t001_report_flags_omitted_targets_unbuilt_suites_and_missing_executed_requirements() {
        let t_lib = sample_target("rabs-demo", CargoTargetKind::Lib, "rabs_demo");
        let t_integ = sample_target("rabs-demo", CargoTargetKind::IntegrationTest, "integ");
        let expected = vec![t_lib.clone(), t_integ.clone()];

        let exec_ok = parse_libtest_execution_output("test alpha::ok_case ... ok\n");
        let s_lib = SuiteCoverage::from_compiled_listing(
            t_lib,
            Some("/tmp/lib".to_owned()),
            &["alpha::ok_case".to_owned()],
            &[],
            Some(&exec_ok),
            BTreeSet::from(["N101".to_owned()]),
        );

        // Omitted target (`t_integ` missing from suites) -> Blocked!
        let omitted = evaluate_coverage_report(
            "x86_64-unknown-linux-gnu",
            "default",
            &expected,
            vec![s_lib.clone()],
            &[],
            &[],
        );
        assert_eq!(omitted.omitted_targets, vec!["rabs-demo::test::integ"]);
        assert_eq!(omitted.evidence_standing(), EvidenceStanding::Blocked);

        // Unbuilt suite present (not omitted, 0 failures) -> Partial (never Verified)!
        let partial = evaluate_coverage_report(
            "x86_64-unknown-linux-gnu",
            "default",
            &expected,
            vec![s_lib.clone(), SuiteCoverage::unbuilt(t_integ.clone())],
            &[],
            &[],
        );
        assert!(partial.omitted_targets.is_empty());
        assert_eq!(partial.unbuilt_suites, 1);
        assert_eq!(partial.evidence_standing(), EvidenceStanding::Partial);

        // Missing executed requirement -> Blocked!
        let missing_req = evaluate_coverage_report(
            "x86_64-unknown-linux-gnu",
            "default",
            &expected,
            vec![s_lib.clone(), SuiteCoverage::unbuilt(t_integ.clone())],
            &[],
            &[ExecutedRequirement::Marker("G105".to_owned())],
        );
        assert_eq!(missing_req.missing_executed_requirements.len(), 1);
        assert_eq!(missing_req.evidence_standing(), EvidenceStanding::Blocked);

        // Full built + executed + passed across all expected targets -> Verified!
        let integ_ok = parse_libtest_execution_output("test integ_case ... ok\n");
        let s_integ = SuiteCoverage::from_compiled_listing(
            t_integ,
            Some("/tmp/integ".to_owned()),
            &["integ_case".to_owned()],
            &[],
            Some(&integ_ok),
            BTreeSet::from(["G105".to_owned()]),
        );
        let verified = evaluate_coverage_report(
            "x86_64-unknown-linux-gnu",
            "default",
            &expected,
            vec![s_lib, s_integ],
            &[LedgerFloorRow {
                crate_name: "rabs-demo".to_owned(),
                min_tests: 2,
                markers: BTreeSet::from(["N101".to_owned(), "G105".to_owned()]),
            }],
            &[
                ExecutedRequirement::TestCase(
                    "rabs-demo::lib::rabs_demo::alpha::ok_case".to_owned(),
                ),
                ExecutedRequirement::Marker("G105".to_owned()),
            ],
        );
        assert_eq!(verified.evidence_standing(), EvidenceStanding::Verified);

        let rendered = render_ledger_markdown(&verified);
        assert!(!rendered.contains("PLANNED"));
        let reparsed = parse_committed_floor(&rendered);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].min_tests, 2);
        assert!(reparsed[0].markers.contains("N101"));
        assert!(reparsed[0].markers.contains("G105"));

        // Decision split never misclassifies unbuilt crates' legacy markers as false positives.
        let legacy = vec![
            LegacyCrateScan {
                crate_name: "rabs-demo".to_owned(),
                text_test_count: 3,
                markers: BTreeSet::from(["N101".to_owned(), "F107".to_owned()]),
            },
            LegacyCrateScan {
                crate_name: "rabs-unbuilt".to_owned(),
                text_test_count: 5,
                markers: BTreeSet::from(["U201".to_owned()]),
            },
        ];
        let unbuilt_t = sample_target("rabs-unbuilt", CargoTargetKind::Lib, "rabs_unbuilt");
        let mixed_report = evaluate_coverage_report(
            "x86_64-unknown-linux-gnu",
            "default",
            &[expected[0].clone(), expected[1].clone(), unbuilt_t.clone()],
            vec![
                verified.crates[0].suites[0].clone(),
                verified.crates[0].suites[1].clone(),
                SuiteCoverage::unbuilt(unbuilt_t),
            ],
            &[],
            &[],
        );
        let split = compare_legacy_and_compiled(&legacy, &mixed_report);
        assert!(split.preserved_positive_markers.contains("rabs-demo::N101"));
        assert!(split.newly_gained_markers.contains("rabs-demo::G105"));
        assert!(
            split
                .rejected_false_positive_markers
                .contains("rabs-demo::F107")
        );
        assert!(
            !split
                .rejected_false_positive_markers
                .contains("rabs-unbuilt::U201"),
            "unbuilt crate markers must not be mislabeled as false positives"
        );
        assert!(split.unbuilt_crate_markers.contains("rabs-unbuilt::U201"));
    }
}
