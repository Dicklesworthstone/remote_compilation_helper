//! Stratified automatic replay selection (bead B010; consumed by the
//! B013 CI regression gate).
//!
//! Shadow and regression runs must cover the DISTRIBUTION of recorded
//! work, not whatever happened recently: a corpus dominated by
//! yesterday's sub-second `cargo check` storm would otherwise starve
//! the rare-but-critical strata (long nextest runs, cross-toolchain
//! builds) out of every gate run. Selection here:
//!
//! - stratifies by the four B010 axes — action class (the recorded
//!   tool), duration bucket (documented boundaries below), repo (the
//!   redacted cwd), and toolchain (the recorded `RUSTUP_TOOLCHAIN`
//!   env line when present, `None` otherwise — absence is a stratum,
//!   not a guess);
//! - takes up to `per_stratum` records from EVERY stratum; strata
//!   smaller than the cap are included whole;
//! - picks by even spacing across the stratum's arrival order —
//!   deterministic (same corpus → same sample, no seed to lose) and
//!   explicitly anti-recency: the earliest and latest records of a
//!   stratum are always eligible;
//! - documents coverage: the emitted report lists every stratum with
//!   population and selected counts, so "the gate ran the corpus" is
//!   checkable per stratum, never a vibe.

use crate::ReplaySkip;

/// Documented duration buckets (whole-command wall time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DurationBucket {
    /// `< 1s` — classification/no-op territory.
    SubSecond,
    /// `1s ..< 10s` — small incremental builds.
    Seconds,
    /// `10s ..< 60s` — medium builds and test runs.
    TensOfSeconds,
    /// `>= 60s` — long builds, full test suites.
    Minutes,
}

impl DurationBucket {
    /// Bucket a duration.
    #[must_use]
    pub const fn of(duration_ms: u64) -> Self {
        match duration_ms {
            0..=999 => Self::SubSecond,
            1000..=9_999 => Self::Seconds,
            10_000..=59_999 => Self::TensOfSeconds,
            _ => Self::Minutes,
        }
    }

    /// Stable name for coverage reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubSecond => "sub-second",
            Self::Seconds => "seconds",
            Self::TensOfSeconds => "tens-of-seconds",
            Self::Minutes => "minutes",
        }
    }
}

/// One stratum identity across the four B010 axes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StratumKey {
    /// Recorded tool (action class).
    pub tool: String,
    /// Duration bucket.
    pub duration: DurationBucket,
    /// Redacted repo path (cwd).
    pub repo: String,
    /// Recorded toolchain, when the corpus captured one.
    pub toolchain: Option<String>,
}

/// Parse the stratification axes from one corpus line.
///
/// # Errors
/// [`ReplaySkip::MalformedRecord`] naming the missing field.
pub fn stratum_of(line: &str) -> Result<StratumKey, ReplaySkip> {
    parse_stratum(line).map(|(key, _)| key)
}

fn parse_stratum(line: &str) -> Result<(StratumKey, serde_json::Value), ReplaySkip> {
    let value: serde_json::Value =
        serde_json::from_str(line).map_err(|e| ReplaySkip::MalformedRecord {
            detail: e.to_string(),
        })?;
    let text = |name: &str| {
        value[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| ReplaySkip::MalformedRecord {
                detail: format!("{name} missing"),
            })
    };
    let toolchain = value["env_redacted"].as_array().and_then(|lines| {
        lines.iter().find_map(|l| {
            l.as_str()
                .and_then(|s| s.strip_prefix("RUSTUP_TOOLCHAIN="))
                .map(str::to_owned)
        })
    });
    let key = StratumKey {
        tool: text("tool")?,
        duration: DurationBucket::of(value["duration_ms"].as_u64().ok_or_else(|| {
            ReplaySkip::MalformedRecord {
                detail: "duration_ms missing or invalid".into(),
            }
        })?),
        repo: text("cwd_redacted")?,
        toolchain,
    };
    Ok((key, value))
}

/// Per-stratum coverage in the selection report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratumCoverage {
    /// The stratum.
    pub key: StratumKey,
    /// Records in the corpus belonging to this stratum.
    pub population: usize,
    /// Records selected from it.
    pub selected: usize,
}

/// The stratified sample: selected line indexes + documented coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratifiedSample {
    /// Indexes into the input line slice, ascending.
    pub selected_indexes: Vec<usize>,
    /// Coverage per stratum, sorted by key.
    pub coverage: Vec<StratumCoverage>,
    /// Lines that failed to parse (counted, never silently dropped).
    pub skipped_malformed: usize,
}

/// Select up to `per_stratum` records from every stratum, evenly
/// spaced across each stratum's arrival order. Deterministic.
#[must_use]
pub fn select_stratified(lines: &[&str], per_stratum: usize) -> StratifiedSample {
    select_stratified_where(lines, per_stratum, |_, _| true)
}

/// Filter before applying each cap. The predicate sees only stratifiable
/// records and their original indexes, so a filter cannot hide parse errors.
pub(crate) fn select_stratified_where(
    lines: &[&str],
    per_stratum: usize,
    mut include: impl FnMut(usize, &serde_json::Value) -> bool,
) -> StratifiedSample {
    let mut strata = std::collections::BTreeMap::<StratumKey, Vec<usize>>::new();
    let mut skipped_malformed = 0;
    for (index, line) in lines.iter().enumerate() {
        let Ok((key, value)) = parse_stratum(line) else {
            skipped_malformed += 1;
            continue;
        };
        if include(index, &value) {
            strata.entry(key).or_default().push(index);
        }
    }
    let mut selected_indexes = Vec::new();
    let mut coverage = Vec::new();
    for (key, members) in strata {
        let take = per_stratum.min(members.len());
        // Even spacing across arrival order: for k picks over n
        // members, pick positions floor(i*n/k) — the first record is
        // always eligible and picks span the whole time range (the
        // anti-recency property).
        let mut picked = Vec::with_capacity(take);
        for i in 0..take {
            picked.push(members[i * members.len() / take]);
        }
        picked.dedup();
        coverage.push(StratumCoverage {
            key,
            population: members.len(),
            selected: picked.len(),
        });
        selected_indexes.extend(picked);
    }
    selected_indexes.sort_unstable();
    StratifiedSample {
        selected_indexes,
        coverage,
        skipped_malformed,
    }
}

/// The documented-coverage NDJSON the CI gate stores next to its run.
#[must_use]
pub fn coverage_to_ndjson(sample: &StratifiedSample) -> String {
    let strata: Vec<serde_json::Value> = sample
        .coverage
        .iter()
        .map(|c| {
            serde_json::json!({
                "tool": c.key.tool,
                "duration_bucket": c.key.duration.name(),
                "repo": c.key.repo,
                "toolchain": c.key.toolchain,
                "population": c.population,
                "selected": c.selected,
            })
        })
        .collect();
    serde_json::json!({
        "schema": "rabs.replay-selection-coverage",
        "schema_version": 1,
        "total_selected": sample.selected_indexes.len(),
        "skipped_malformed": sample.skipped_malformed,
        "strata": strata,
    })
    .to_string()
}

/// Which benchmark session and directory captured each repository, stated by
/// whoever ran the trial. A record alone cannot say: its directory is a
/// redacted display string.
#[derive(Debug)]
pub struct CaptureTrial(Vec<Capture>);

#[derive(Debug)]
struct Capture {
    repository: String,
    session: u64,
    root: String,
}

impl CaptureTrial {
    /// Load the captures of one trial.
    ///
    /// # Errors
    /// Reject an empty or malformed trial, and captures of one session whose
    /// directories overlap: their records could belong to either.
    pub fn parse(json: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if value["schema"] != "rabs.capture-trial.v1" {
            return Err("unsupported capture trial schema".into());
        }
        let mut captures = Vec::<Capture>::new();
        for row in value["captures"]
            .as_array()
            .ok_or("missing captures array")?
        {
            let text = |k: &str| {
                row[k]
                    .as_str()
                    .map(|s| s.trim_end_matches('/'))
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| format!("invalid {k}"))
            };
            let capture = Capture {
                repository: text("repository")?,
                session: row["session"].as_u64().ok_or("invalid session")?,
                root: text("root")?,
            };
            if captures.iter().any(|c| {
                c.session == capture.session
                    && (is_within(&c.root, &capture.root) || is_within(&capture.root, &c.root))
            }) {
                return Err("overlapping captures in one session".into());
            }
            captures.push(capture);
        }
        if captures.is_empty() {
            return Err("capture trial names no captures".into());
        }
        Ok(Self(captures))
    }

    fn repository(&self, session: u64, cwd: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|c| c.session == session && is_within(cwd, &c.root))
            .map(|c| c.repository.as_str())
    }
}

fn is_within(path: &str, root: &str) -> bool {
    path.strip_prefix(root).is_some_and(|rest| {
        (rest.is_empty() || rest.starts_with('/')) && rest.split('/').all(|part| part != "..")
    })
}

/// Audit result for B003 multi-context, multi-repo corpus coverage (`plan §140`).
///
/// The first four fields count labels. They need only the fields that
/// sampling reads and show no capture. The others count records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRepoCorpusAudit {
    /// Distinct working directories (`cwd_redacted`) in the corpus. Two of
    /// them can lie in one repository.
    pub repos: std::collections::BTreeSet<String>,
    /// Distinct [`rabs_protocol::invocation_record::ToolKind`] contexts present across the corpus.
    pub tools_present: std::collections::BTreeSet<rabs_protocol::invocation_record::ToolKind>,
    /// Tool contexts from [`rabs_protocol::invocation_record::ToolKind::ALL`] missing from the corpus.
    pub missing_tools: Vec<rabs_protocol::invocation_record::ToolKind>,
    /// Count of malformed NDJSON lines encountered.
    pub malformed_lines: usize,
    /// Complete records of a supported version. A redacted command is valid.
    pub valid_records: usize,
    /// All other nonempty lines, by reason.
    pub rejected_records: std::collections::BTreeMap<&'static str, usize>,
    /// Valid records without the tool's own exit, only a transport's status.
    pub unobserved_records: usize,
    /// Valid, observed records that no capture of the trial accounts for.
    pub unbound_records: usize,
    /// Observed records per repository and context. `None` without a trial.
    pub captured: Option<CapturedContexts>,
}

/// Record counts per repository and tool context.
pub type CapturedContexts = std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<rabs_protocol::invocation_record::ToolKind, usize>,
>;

impl MultiRepoCorpusAudit {
    /// Whether the trial captured all ten
    /// [`rabs_protocol::invocation_record::ToolKind`] contexts in each of at
    /// least `min_repos` repositories, with no rejected record.
    #[must_use]
    pub fn satisfies_b003(&self, min_repos: usize) -> bool {
        self.unmet(min_repos).is_empty()
    }

    /// What [`Self::satisfies_b003`] lacks.
    #[must_use]
    pub fn unmet(&self, min_repos: usize) -> Vec<&'static str> {
        let contexts = rabs_protocol::invocation_record::ToolKind::ALL.len();
        let mut unmet = Vec::new();
        if !self.rejected_records.is_empty() {
            unmet.push("rejected_records");
        }
        match &self.captured {
            None => unmet.push("no_capture_trial"),
            Some(captured) if captured.len() < min_repos => unmet.push("too_few_repositories"),
            Some(captured) => {
                let complete = captured.values().filter(|c| c.len() == contexts).count();
                if complete < min_repos {
                    unmet.push("missing_contexts");
                }
            }
        }
        unmet
    }
}

/// The tool of a complete record, and whether its own exit was observed.
fn observed_tool(
    value: &serde_json::Value,
) -> Result<(rabs_protocol::invocation_record::ToolKind, bool), &'static str> {
    use rabs_protocol::invocation_record::{INVOCATION_RECORD_VERSION, ToolKind};

    if value["schema"] != "rabs.invocation-record"
        || (value["schema_version"] != 1 && value["schema_version"] != INVOCATION_RECORD_VERSION)
    {
        return Err("unsupported_schema");
    }
    let tool = value["tool"]
        .as_str()
        .and_then(ToolKind::from_str_name)
        .ok_or("unknown_tool")?;
    let outcome = crate::recorded_outcome(value).ok_or("invalid_outcome")?;
    let complete = value["cwd_redacted"].is_string()
        && value["duration_ms"].is_u64()
        && value["argv_redacted"]
            .as_array()
            .is_some_and(|argv| argv.iter().all(serde_json::Value::is_string));
    if !complete {
        return Err("incomplete_record");
    }
    Ok((tool, outcome.wait.is_some()))
}

/// Audit a slice of B002 NDJSON corpus lines for B003 multi-repo and
/// 10-context coverage. Only a trial can turn records into coverage.
#[must_use]
pub fn audit_multi_repo_corpus(
    lines: &[&str],
    trial: Option<&CaptureTrial>,
) -> MultiRepoCorpusAudit {
    use rabs_protocol::invocation_record::ToolKind;

    let mut repos = std::collections::BTreeSet::new();
    let mut tools_present = std::collections::BTreeSet::new();
    let mut malformed_lines = 0;
    let mut valid_records = 0;
    let mut rejected_records = std::collections::BTreeMap::new();
    let mut unobserved_records = 0;
    let mut unbound_records = 0;
    let mut captured = trial.map(|t| {
        t.0.iter()
            .map(|c| (c.repository.clone(), std::collections::BTreeMap::new()))
            .collect::<CapturedContexts>()
    });

    for raw in lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value = serde_json::from_str::<serde_json::Value>(trimmed);
        match value.map_or(Err("malformed_json"), |v| Ok((observed_tool(&v)?, v))) {
            Err(reason) => *rejected_records.entry(reason).or_default() += 1,
            Ok(((tool, observed), value)) => {
                valid_records += 1;
                let bound = trial.and_then(|t| {
                    let timing = crate::scenario_labels::InvocationTiming::parse(&value)?;
                    t.repository(timing.session?, value["cwd_redacted"].as_str()?)
                });
                let contexts = captured
                    .as_mut()
                    .and_then(|captured| captured.get_mut(bound?));
                if !observed {
                    unobserved_records += 1;
                } else if let Some(contexts) = contexts {
                    *contexts.entry(tool).or_default() += 1;
                } else {
                    unbound_records += 1;
                }
            }
        }
        let Ok(sk) = stratum_of(trimmed) else {
            malformed_lines += 1;
            continue;
        };
        let Some(tool_kind) = ToolKind::from_str_name(&sk.tool) else {
            malformed_lines += 1;
            continue;
        };
        repos.insert(sk.repo);
        tools_present.insert(tool_kind);
    }

    let missing_tools = ToolKind::ALL
        .into_iter()
        .filter(|tk| !tools_present.contains(tk))
        .collect();

    MultiRepoCorpusAudit {
        repos,
        tools_present,
        missing_tools,
        malformed_lines,
        valid_records,
        rejected_records,
        unobserved_records,
        unbound_records,
        captured,
    }
}

/// Construct the canonical B003 two-repository (`~/work/remote_compilation_helper` and
/// `~/work/asupersync`) NDJSON corpus with all ten [`rabs_protocol::invocation_record::ToolKind`]
/// contexts classified via [`rabs_protocol::invocation_record::InvocationRecord::capture_classified`].
#[must_use]
pub fn canonical_b003_multi_repo_corpus() -> Vec<String> {
    use rabs_protocol::invocation_record::{InvocationRecord, NormalizedOutcome};
    use rabs_protocol::raw_bytes::RawBytes;

    let home = "/home/ubuntu";
    let repos = [
        (
            "/home/ubuntu/work/remote_compilation_helper",
            "rustc 1.99.0-nightly",
        ),
        ("/home/ubuntu/work/asupersync", "nightly-2026-07-27"),
    ];
    type InvocationSpec<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], u64);
    let invocations: &[InvocationSpec<'_>] = &[
        (
            &[
                "rustc",
                "--edition=2024",
                "--crate-name",
                "rabs_key",
                "src/lib.rs",
            ],
            &[],
            1_450,
        ),
        (
            &[
                "rustdoc",
                "--edition=2024",
                "--crate-name",
                "rabs_key",
                "src/lib.rs",
            ],
            &[],
            2_100,
        ),
        (
            &[
                "cc",
                "-Wl,--as-needed",
                "target/debug/deps/rabs_key.o",
                "-o",
                "target/debug/librabs_key.so",
            ],
            &[],
            620,
        ),
        (
            &["rustc", "--crate-name", "build_script_build", "build.rs"],
            &[("CARGO_CRATE_NAME", "build_script_build")],
            890,
        ),
        (
            &["target/debug/build/zstd-sys-a1b2/build-script-build"],
            &[
                ("OUT_DIR", "/tmp/rabs-out"),
                ("CARGO_MANIFEST_DIR", "/home/ubuntu/work/zstd-sys"),
            ],
            410,
        ),
        (
            &[
                "clang",
                "-c",
                "-O2",
                "csrc/zstd_compress.c",
                "-o",
                "zstd_compress.o",
            ],
            &[],
            530,
        ),
        (
            &["clang++", "-c", "-O2", "csrc/shim.cc", "-o", "shim.o"],
            &[],
            740,
        ),
        (
            &[
                "llvm-ar",
                "crs",
                "libzstd_shim.a",
                "zstd_compress.o",
                "shim.o",
            ],
            &[],
            180,
        ),
        (&["cargo", "check", "--workspace"], &[], 12_500),
        (&["cargo", "nextest", "run", "--workspace"], &[], 64_200),
    ];

    let mut out = Vec::with_capacity(repos.len() * invocations.len());
    for (cwd_str, toolchain) in repos {
        for (argv_strs, extra_env, duration_ms) in invocations {
            let argv: Vec<RawBytes> = argv_strs.iter().map(|s| RawBytes::from(*s)).collect();
            let mut env: Vec<(RawBytes, RawBytes)> = vec![(
                RawBytes::from("RUSTUP_TOOLCHAIN"),
                RawBytes::from(toolchain),
            )];
            for (k, v) in *extra_env {
                env.push((RawBytes::from(*k), RawBytes::from(*v)));
            }
            let record = InvocationRecord::capture_classified(
                &argv,
                &env,
                &RawBytes::from(cwd_str),
                home,
                NormalizedOutcome::Exited(0),
                *duration_ms,
            )
            .expect("canonical B003 invocation must classify");
            out.push(
                serde_json::json!({
                    "schema": "rabs.invocation-record",
                    "schema_version": record.schema_version,
                    "argv_encoding": "literal-argv.v1",
                    "tool": record.tool.as_str(),
                    "argv_correlation": record.argv_correlation,
                    "argv_redacted": record.argv_redacted,
                    "env_correlation": record.env_correlation,
                    "env_redacted": record.env_redacted,
                    "cwd_redacted": record.cwd_redacted,
                    "outcome_kind": "exited",
                    "outcome_value": 0,
                    "wait_scope": "supervised_child",
                    "wrapper_exit_code": 0,
                    "delivery": "completed",
                    "deadline_enforced": false,
                    "duration_ms": record.duration_ms,
                })
                .to_string(),
            );
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const RCH: &str = "~/work/remote_compilation_helper";

    fn trial(captures: &[(&str, u64, &str)]) -> Result<CaptureTrial, String> {
        let captures: Vec<_> = captures
            .iter()
            .map(|(repository, session, root)| {
                serde_json::json!({"repository": repository, "session": session, "root": root})
            })
            .collect();
        CaptureTrial::parse(
            &serde_json::json!({"schema": "rabs.capture-trial.v1", "captures": captures})
                .to_string(),
        )
    }

    /// The canonical records as the recorder writes them inside a benchmark
    /// session, one session per repository, with the trial that ran them.
    pub(crate) fn captured_corpus() -> (Vec<String>, CaptureTrial) {
        let corpus = canonical_b003_multi_repo_corpus()
            .iter()
            .enumerate()
            .map(|(i, line)| {
                let i = i as u64;
                let mut row: serde_json::Value = serde_json::from_str(line).unwrap();
                let session = if row["cwd_redacted"] == RCH { 17 } else { 18 };
                row["timing"] = serde_json::json!({
                    "version": 2, "ingress_unix_ms": 1_000 + i, "completion_unix_ms": 1_001 + i,
                    "start_ns": 1_000 * i, "end_ns": 1_000 * i + 10, "elapsed_ns": 10,
                    "clock_domain": 1, "session": session, "agent": 1,
                });
                row.to_string()
            })
            .collect();
        let trial = trial(&[("rch", 17, RCH), ("asupersync", 18, "~/work/asupersync/")]).unwrap();
        (corpus, trial)
    }

    /// Audit after `edit` changed every row it accepts.
    fn audit_edited(
        trial: &CaptureTrial,
        mut edit: impl FnMut(&mut serde_json::Value),
    ) -> MultiRepoCorpusAudit {
        let rows: Vec<String> = captured_corpus()
            .0
            .iter()
            .map(|line| {
                let mut row = serde_json::from_str(line).unwrap();
                edit(&mut row);
                row.to_string()
            })
            .collect();
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        audit_multi_repo_corpus(&refs, Some(trial))
    }

    #[test]
    fn b003_labels_without_a_captured_invocation_certify_nothing() {
        // Ten rows with the three fields sampling needs, in two directories
        // of one repository. They used to certify two repositories.
        let rows: Vec<String> = rabs_protocol::invocation_record::ToolKind::ALL
            .iter()
            .enumerate()
            .map(|(i, tool)| {
                let cwd = ["/isolated/demo", "/isolated/demo/src"][i % 2];
                serde_json::json!({
                    "tool": tool.as_str(), "cwd_redacted": cwd, "duration_ms": 5,
                })
                .to_string()
            })
            .collect();
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let demo = trial(&[("demo", 17, "/isolated/demo")]).unwrap();
        for trial in [None, Some(&demo)] {
            let audit = audit_multi_repo_corpus(&refs, trial);
            // The labels are still counted.
            assert_eq!(audit.repos.len(), 2);
            assert_eq!(audit.missing_tools, []);
            assert_eq!(audit.malformed_lines, 0);
            assert_eq!(audit.valid_records, 0);
            assert_eq!(audit.rejected_records["unsupported_schema"], 10);
            assert!(!audit.satisfies_b003(2));
        }
        assert_eq!(select_stratified(&refs, 5).selected_indexes.len(), 10);
    }

    #[test]
    fn b003_every_repository_needs_every_context_itself() {
        let (corpus, both) = captured_corpus();
        let refs: Vec<&str> = corpus.iter().map(String::as_str).collect();
        let audit = audit_multi_repo_corpus(&refs, Some(&both));
        assert_eq!(audit.unmet(2), [""; 0]);
        assert_eq!(audit.unmet(3), ["too_few_repositories"]);

        // Repeated records add counts, not contexts.
        let mut repeated = refs[..19].to_vec();
        repeated.push(refs[18]);
        let audit = audit_multi_repo_corpus(&repeated, Some(&both));
        assert_eq!(audit.valid_records, 20);
        assert_eq!(audit.unmet(2), ["missing_contexts"]);

        // One context gone from one repository, though the other has it.
        let audit = audit_edited(&both, |row| {
            if row["cwd_redacted"] != RCH && row["tool"] == "Linker" {
                row["tool"] = "Rustc".into();
            }
        });
        assert_eq!(audit.missing_tools, []);
        assert_eq!(audit.captured.as_ref().unwrap()["rch"].len(), 10);
        assert_eq!(audit.captured.as_ref().unwrap()["asupersync"].len(), 9);
        assert_eq!(audit.unmet(2), ["missing_contexts"]);

        // Each context in one of the two.
        let mut row_number = 0;
        let audit = audit_edited(&both, |row| {
            let half = (row_number % 10 < 5) == (row_number < 10);
            row_number += 1;
            if !half {
                row["timing"]["session"] = 99.into();
            }
        });
        assert_eq!(audit.missing_tools, []);
        assert_eq!(audit.unbound_records, 10);
        assert_eq!(audit.unmet(2), ["missing_contexts"]);

        // One repository in several directories is one repository.
        let audit = audit_edited(&trial(&[("rch", 17, RCH)]).unwrap(), |row| {
            if row["cwd_redacted"] != RCH {
                row["cwd_redacted"] = format!("{RCH}/rchd").into();
                row["timing"]["session"] = 17.into();
            }
        });
        assert_eq!(audit.repos.len(), 2);
        assert_eq!(audit.unbound_records, 0);
        assert_eq!(audit.unmet(2), ["too_few_repositories"]);
    }

    #[test]
    fn b003_binds_records_by_session_and_directory() {
        // Two repositories that show the same directory are told apart by
        // their sessions.
        let same_name = trial(&[("one", 17, RCH), ("two", 18, RCH)]).unwrap();
        let audit = audit_edited(&same_name, |row| row["cwd_redacted"] = RCH.into());
        assert_eq!(audit.repos.len(), 1);
        assert!(audit.satisfies_b003(2));

        let (_, both) = captured_corpus();
        for (name, field, value) in [
            ("another session", "session", serde_json::json!(19)),
            ("no session", "session", serde_json::Value::Null),
            ("no valid interval", "end_ns", serde_json::json!(0)),
        ] {
            let audit = audit_edited(&both, |row| row["timing"][field] = value.clone());
            assert_eq!(audit.valid_records, 20, "{name}");
            assert_eq!(audit.unbound_records, 20, "{name}");
            assert_eq!(audit.unmet(2), ["missing_contexts"], "{name}");
        }
        for cwd in [
            "~/work/remote_compilation_helper_old",
            "~/work/remote_compilation_helper/../other",
            "~/work",
        ] {
            let audit = audit_edited(&both, |row| {
                if row["cwd_redacted"] == RCH {
                    row["cwd_redacted"] = cwd.into();
                }
            });
            assert_eq!(audit.unbound_records, 10, "{cwd}");
            assert_eq!(audit.unmet(2), ["missing_contexts"], "{cwd}");
        }
    }

    #[test]
    fn b003_counts_only_complete_records_of_observed_tools() {
        let (_, both) = captured_corpus();
        let edit_one = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut first = true;
            audit_edited(&both, |row| {
                if std::mem::take(&mut first) {
                    edit(row);
                }
            })
        };
        // The command need not be readable.
        let audit = edit_one(&|row| row["argv_redacted"] = serde_json::json!(["<redacted>"]));
        assert!(audit.satisfies_b003(2), "{audit:?}");

        for (reason, field, value) in [
            ("unsupported_schema", "schema_version", 999.into()),
            ("unknown_tool", "tool", "Frobnicator".into()),
            ("invalid_outcome", "outcome_value", 4096.into()),
            ("incomplete_record", "argv_redacted", ().into()),
        ] {
            let value: serde_json::Value = value;
            let audit = edit_one(&|row| row[field] = value.clone());
            assert_eq!(audit.valid_records, 19, "{reason}");
            assert_eq!(audit.rejected_records[reason], 1);
            assert_eq!(
                audit.unmet(2),
                ["rejected_records", "missing_contexts"],
                "{reason}"
            );
        }

        // A transport's status says nothing about the tool.
        let audit = edit_one(&|row| {
            row["wait_scope"] = "unobserved".into();
            row["outcome_kind"] = "shell_status".into();
        });
        assert_eq!(audit.unobserved_records, 1);
        assert_eq!(audit.unmet(2), ["missing_contexts"]);
    }

    #[test]
    fn b003_refuses_ambiguous_trials() {
        for captures in [
            vec![("a", 17, "~/x"), ("b", 17, "~/x")],
            vec![("a", 17, "~/x"), ("b", 17, "~/x/y")],
            vec![("a", 17, "~/x/y"), ("b", 17, "~/x/")],
        ] {
            assert_eq!(
                trial(&captures).unwrap_err(),
                "overlapping captures in one session"
            );
        }
        assert!(trial(&[("a", 17, "~/x"), ("b", 17, "~/xy")]).is_ok());
        for captures in [vec![], vec![("", 17, "~/x")], vec![("a", 17, "/")]] {
            assert!(trial(&captures).is_err(), "{captures:?}");
        }
        for json in ["", "{}", r#"{"schema": "rabs.capture-trial.v1"}"#] {
            assert!(CaptureTrial::parse(json).is_err(), "{json}");
        }
    }

    fn line(tool: &str, duration_ms: u64, repo: &str, toolchain: Option<&str>) -> String {
        let env: Vec<String> = toolchain
            .map(|t| vec![format!("RUSTUP_TOOLCHAIN={t}")])
            .unwrap_or_default();
        serde_json::json!({
            "tool": tool,
            "duration_ms": duration_ms,
            "cwd_redacted": repo,
            "env_redacted": env,
        })
        .to_string()
    }

    #[test]
    fn b010_selection_covers_the_distribution_not_the_majority_class() {
        // A skewed corpus: 100 recent sub-second checks in repo-a
        // dominating 3 long nextest runs in repo-b and 5 nightly rustc
        // builds. Recency/majority sampling would take checks only;
        // stratified selection covers ALL strata.
        let mut lines: Vec<String> = Vec::new();
        for _ in 0..100 {
            lines.push(line("CargoWholeCommand", 500, "~/repo-a", None));
        }
        for _ in 0..3 {
            lines.push(line("Nextest", 120_000, "~/repo-b", None));
        }
        for _ in 0..5 {
            lines.push(line("Rustc", 5_000, "~/repo-a", Some("nightly")));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let sample = select_stratified(&refs, 10);
        assert_eq!(sample.coverage.len(), 3, "three strata, all covered");
        for c in &sample.coverage {
            assert!(c.selected > 0, "stratum {:?} starved", c.key);
        }
        // The cap binds the big stratum; small strata are whole.
        let big = sample
            .coverage
            .iter()
            .find(|c| c.population == 100)
            .unwrap();
        assert_eq!(big.selected, 10);
        let nextest = sample.coverage.iter().find(|c| c.population == 3).unwrap();
        assert_eq!(nextest.selected, 3, "small strata are included whole");
        // Toolchain is an axis: the nightly stratum is distinct.
        assert!(
            sample
                .coverage
                .iter()
                .any(|c| c.key.toolchain.as_deref() == Some("nightly"))
        );
        // Determinism: same corpus, same sample.
        assert_eq!(select_stratified(&refs, 10), sample);
    }

    #[test]
    fn b010_even_spacing_defeats_recency_bias() {
        // One stratum of 90 records in arrival order; 9 picks must
        // span the whole range — first third, middle, last third all
        // represented — never the last 9.
        let lines: Vec<String> = (0..90)
            .map(|_| line("CargoWholeCommand", 500, "~/r", None))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let sample = select_stratified(&refs, 9);
        assert_eq!(sample.selected_indexes.len(), 9);
        assert!(sample.selected_indexes.iter().any(|i| *i < 30));
        assert!(sample.selected_indexes.iter().any(|i| (30..60).contains(i)));
        assert!(sample.selected_indexes.iter().any(|i| *i >= 60));
        assert_eq!(sample.selected_indexes[0], 0, "earliest record eligible");
    }

    #[test]
    fn b010_duration_buckets_have_documented_boundaries() {
        assert_eq!(DurationBucket::of(0), DurationBucket::SubSecond);
        assert_eq!(DurationBucket::of(999), DurationBucket::SubSecond);
        assert_eq!(DurationBucket::of(1000), DurationBucket::Seconds);
        assert_eq!(DurationBucket::of(9_999), DurationBucket::Seconds);
        assert_eq!(DurationBucket::of(10_000), DurationBucket::TensOfSeconds);
        assert_eq!(DurationBucket::of(59_999), DurationBucket::TensOfSeconds);
        assert_eq!(DurationBucket::of(60_000), DurationBucket::Minutes);
    }

    #[test]
    fn b010_coverage_report_documents_every_stratum_and_the_skips() {
        let lines = [
            line("Rustc", 100, "~/r", None),
            "not json".to_owned(),
            serde_json::json!({"tool": "Rustc", "cwd_redacted": "~/r"}).to_string(),
            line("Rustc", 100_000, "~/r", None),
        ];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let sample = select_stratified(&refs, 5);
        assert_eq!(sample.skipped_malformed, 2);
        let ndjson = coverage_to_ndjson(&sample);
        let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
        assert_eq!(parsed["schema"], "rabs.replay-selection-coverage");
        assert_eq!(parsed["skipped_malformed"], 2);
        assert_eq!(parsed["total_selected"], 2);
        let strata = parsed["strata"].as_array().unwrap();
        assert_eq!(strata.len(), 2);
        assert_eq!(strata[0]["population"], 1);
        assert_eq!(strata[0]["selected"], 1);
        assert!(
            strata.iter().any(|s| s["duration_bucket"] == "sub-second")
                && strata.iter().any(|s| s["duration_bucket"] == "minutes")
        );
    }

    #[test]
    fn b003_multi_repo_corpus_covers_all_ten_tool_contexts_across_two_repos() {
        let corpus = canonical_b003_multi_repo_corpus();
        assert_eq!(corpus.len(), 20);
        let refs: Vec<&str> = corpus.iter().map(String::as_str).collect();
        let audit = audit_multi_repo_corpus(&refs, None);
        assert!(
            audit.malformed_lines == 0
                && audit.missing_tools.is_empty()
                && audit.tools_present.len() == 10,
            "B003 corpus must label all 10 tool contexts: {audit:?}"
        );
        assert_eq!(audit.repos.len(), 2);
        assert!(audit.repos.contains("~/work/remote_compilation_helper"));
        assert!(audit.repos.contains("~/work/asupersync"));
        // The builder made these records. Nothing captured them.
        assert_eq!(audit.valid_records, 20);
        assert_eq!(audit.unbound_records, 20);
        assert_eq!(audit.unmet(2), ["no_capture_trial"]);
        let (_, trial) = captured_corpus();
        let audit = audit_multi_repo_corpus(&refs, Some(&trial));
        assert_eq!(audit.unbound_records, 20);
        assert_eq!(audit.unmet(2), ["missing_contexts"]);

        // Stratified selection over the 20-record B003 corpus must select all 20 distinct strata.
        let sample = select_stratified(&refs, 2);
        assert_eq!(sample.skipped_malformed, 0);
        assert_eq!(sample.coverage.len(), 20);
    }
}
