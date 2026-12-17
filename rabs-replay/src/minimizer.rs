//! Divergence minimizer: smallest reproducing invocation + input
//! manifest (bead B011; feeds the deterministic lab, Epic T).
//!
//! A diverging replay from a real corpus is usually huge — hundreds of
//! flags, thousands of inputs. Incidents become tractable lab cases
//! only when reduced to the smallest set of elements that still
//! reproduces the divergence. The engine is classic delta debugging
//! (Zeller's ddmin) over ANY element type with a caller-supplied
//! reproduction probe:
//!
//! - the probe is the ONLY oracle: an element set "reproduces" iff the
//!   probe says so, and the probe re-runs the real comparison — the
//!   minimizer never infers;
//! - the result is **1-minimal**: removing any single remaining
//!   element loses the divergence (that is ddmin's guarantee, and the
//!   fixture proves it by exhaustive single-removal checks);
//! - the returned case is FINALLY RE-VERIFIED with one more probe —
//!   a [`MinimizedCase`] can never claim a reproduction its own last
//!   probe did not observe;
//! - probes are budgeted: exhausting the budget is a typed outcome
//!   carrying the best case found so far (marked unverified-minimal),
//!   never an infinite shrink loop and never a silent truncation.
//!
//! Two front-ends wrap the engine: invocation shrinking (original
//! arguments or plain words of a legacy command) and input-
//! manifest bisection (any labeled element list). The emitted lab-case
//! NDJSON is the Epic T handoff format.

use crate::{Availability, DivergenceRecord, ExecutionPath, ReplayCommand, ReplayInput, compare};

/// Why an invocation cannot be minimized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinimizeRefusal {
    /// The legacy command contains shell syntax. Whitespace tokenization
    /// would silently change its meaning mid-shrink.
    QuotedCommand,
    /// The full case did not reproduce under the probe at all —
    /// there is nothing to minimize (stale corpus row or flaky
    /// divergence; the caller hears it, typed).
    DoesNotReproduce,
}

/// The minimization outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimizedCase<T> {
    /// The 1-minimal reproducing element set.
    pub elements: Vec<T>,
    /// Probes spent.
    pub probes_used: u32,
    /// Whether the FINAL verification probe observed the reproduction
    /// on exactly `elements`. False only on budget exhaustion, where
    /// `elements` is the best known reproducing set but 1-minimality
    /// was not established.
    pub verified_minimal: bool,
}

/// Classic ddmin: reduce `elements` to a 1-minimal subset for which
/// `probe` returns true. `probe(&full set)` MUST be true (callers
/// check first). `budget` bounds probe invocations.
pub fn ddmin<T: Clone>(
    elements: &[T],
    probe: &mut dyn FnMut(&[T]) -> bool,
    budget: u32,
) -> MinimizedCase<T> {
    let mut current: Vec<T> = elements.to_vec();
    let mut probes_used: u32 = 0;
    let mut granularity: usize = 2;
    while current.len() >= 2 {
        let chunk = current.len().div_ceil(granularity);
        let mut reduced = false;
        // Try each subset, then each complement.
        let mut start = 0;
        while start < current.len() {
            let end = (start + chunk).min(current.len());
            let complement: Vec<T> = current[..start]
                .iter()
                .chain(&current[end..])
                .cloned()
                .collect();
            if probes_used >= budget {
                return MinimizedCase {
                    elements: current,
                    probes_used,
                    verified_minimal: false,
                };
            }
            probes_used += 1;
            if !complement.is_empty() && probe(&complement) {
                current = complement;
                granularity = 2.max(granularity - 1);
                reduced = true;
                break;
            }
            start = end;
        }
        if !reduced {
            if granularity >= current.len() {
                break;
            }
            granularity = (granularity * 2).min(current.len());
        }
    }
    // Final verification on exactly the returned set.
    let verified = if probes_used < budget {
        probes_used += 1;
        probe(&current)
    } else {
        false
    };
    MinimizedCase {
        elements: current,
        probes_used,
        verified_minimal: verified,
    }
}

/// Shrink arguments while keeping the executable fixed. The returned
/// elements include the program and are quoted for the lab handoff when
/// the source supplied literal argv.
/// The probe re-runs baseline + candidate on each shrunk command and
/// asks the REAL comparison whether it still diverges.
///
/// # Errors
/// Typed [`MinimizeRefusal`].
pub fn minimize_invocation(
    invocation: &ReplayCommand,
    baseline: &mut dyn ExecutionPath,
    candidate: &mut dyn ExecutionPath,
    budget: u32,
) -> Result<MinimizedCase<String>, MinimizeRefusal> {
    let (program, args) = match &invocation.input {
        ReplayInput::Literal { program, args } => (program.clone(), args.clone()),
        ReplayInput::LegacyShell(script) => {
            if !script
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ./_+-:,@%".contains(&b))
            {
                return Err(MinimizeRefusal::QuotedCommand);
            }
            let mut words = script.split_whitespace();
            let program = words.next().ok_or(MinimizeRefusal::DoesNotReproduce)?;
            (program.to_owned(), words.map(str::to_owned).collect())
        }
    };
    let literal = matches!(&invocation.input, ReplayInput::Literal { .. });
    let mut run = |subset: &[String]| -> bool {
        let input = if literal {
            ReplayInput::Literal {
                program: program.clone(),
                args: subset.to_vec(),
            }
        } else {
            ReplayInput::LegacyShell(
                std::iter::once(program.as_str())
                    .chain(subset.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };
        let shrunk = ReplayCommand {
            input,
            ..invocation.clone()
        };
        let base = baseline.execute(&shrunk);
        let cand = candidate.execute(&shrunk);
        base.availability != Availability::Unavailable
            && cand.availability != Availability::Unavailable
            && compare(&shrunk, &base, &cand).diverged()
    };
    let mut case = minimize_input_manifest(&args, &mut run, budget)?;
    case.elements.insert(0, program);
    if literal {
        for word in &mut case.elements {
            *word = crate::quote_word(word);
        }
    }
    Ok(case)
}

/// Bisect an input manifest (any labeled element list) to the minimal
/// subset that still reproduces, via the same engine.
///
/// # Errors
/// [`MinimizeRefusal::DoesNotReproduce`] when the full manifest does
/// not reproduce under the probe.
pub fn minimize_input_manifest<T: Clone>(
    manifest: &[T],
    probe: &mut dyn FnMut(&[T]) -> bool,
    budget: u32,
) -> Result<MinimizedCase<T>, MinimizeRefusal> {
    if budget > 0 && !probe(manifest) {
        return Err(MinimizeRefusal::DoesNotReproduce);
    }
    if manifest.is_empty() || budget < 2 {
        return Ok(MinimizedCase {
            verified_minimal: budget > 0 && manifest.is_empty(),
            elements: manifest.to_vec(),
            probes_used: budget.min(1),
        });
    }
    // ddmin only probes nonempty subsets. Test the empty manifest (or
    // program alone) and count both preliminary probes in the budget.
    if probe(&[]) {
        return Ok(MinimizedCase {
            elements: Vec::new(),
            probes_used: 2,
            verified_minimal: true,
        });
    }
    let mut case = ddmin(manifest, probe, budget - 2);
    case.probes_used += 2;
    Ok(case)
}

/// The Epic T lab-case handoff line: the minimized command, the
/// divergence row it reproduces, and the minimization provenance.
#[must_use]
pub fn lab_case_to_ndjson(
    minimized: &MinimizedCase<String>,
    divergence: &DivergenceRecord,
) -> String {
    serde_json::json!({
        "schema": "rabs.minimized-lab-case",
        "schema_version": 1,
        "command": minimized.elements.join(" "),
        "verified_minimal": minimized.verified_minimal,
        "probes_used": minimized.probes_used,
        "baseline_path": divergence.baseline_path,
        "candidate_path": divergence.candidate_path,
        "outcome_diverged": divergence.outcome_diverged,
        "stdout_diverged": divergence.stdout_diverged,
        "stderr_diverged": divergence.stderr_diverged,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NormalizedOutcome, PathObservation, StockPath};

    /// The seeded synthetic divergence: a candidate that diverges IFF
    /// the command contains BOTH trigger tokens (a conjunction, so the
    /// minimizer must keep exactly two elements — subtler than a
    /// single-token trigger).
    struct SeededCandidate {
        stock: StockPath,
    }
    impl ExecutionPath for SeededCandidate {
        fn name(&self) -> &str {
            "seeded-candidate"
        }
        fn execute(&mut self, invocation: &ReplayCommand) -> PathObservation {
            let mut observation = self.stock.execute(invocation);
            observation.path_name = self.name().to_owned();
            let command = invocation.command();
            if command.contains("--trigger-a") && command.contains("--trigger-b") {
                observation.stdout_digest ^= 0xDEAD_BEEF;
            }
            observation
        }
    }

    fn invocation(command: &str) -> ReplayCommand {
        ReplayCommand {
            input: ReplayInput::LegacyShell(command.to_owned()),
            cwd: "/tmp".to_owned(),
            recorded_outcome: NormalizedOutcome::Exited(0),
            recorded_duration_ms: 1,
        }
    }

    #[test]
    fn b011_seeded_synthetic_divergence_minimizes_to_the_exact_trigger_set() {
        // THE acceptance: a long noisy command whose divergence needs
        // exactly {--trigger-a, --trigger-b}. echo exits 0 whatever
        // the arguments, so every shrunk command still runs — the
        // DIVERGENCE property, not runnability, drives the shrink.
        let noisy = invocation(
            "echo --opt-1 --opt-2 --trigger-a --opt-3 --opt-4 --opt-5 \
             --trigger-b --opt-6 --opt-7 --opt-8 --opt-9 --opt-10",
        );
        let mut baseline = StockPath;
        let mut candidate = SeededCandidate { stock: StockPath };
        let case = minimize_invocation(&noisy, &mut baseline, &mut candidate, 500).unwrap();
        assert!(case.verified_minimal, "final probe must re-verify");
        assert_eq!(case.elements, ["echo", "--trigger-a", "--trigger-b"]);
        // Removing either remaining argument must lose the reproduction.
        let probe = |subset: &[String]| {
            let shrunk = ReplayCommand {
                input: ReplayInput::LegacyShell(subset.join(" ")),
                ..noisy.clone()
            };
            let mut b = StockPath;
            let mut c = SeededCandidate { stock: StockPath };
            let base = b.execute(&shrunk);
            let cand = c.execute(&shrunk);
            compare(&shrunk, &base, &cand).diverged()
        };
        for drop_index in 1..case.elements.len() {
            let mut without: Vec<String> = case.elements.clone();
            without.remove(drop_index);
            assert!(
                !probe(&without),
                "dropping {:?} still reproduced — not 1-minimal",
                case.elements[drop_index]
            );
        }
        // The lab-case handoff line carries the minimized command.
        let base = StockPath.execute(&noisy);
        let cand = SeededCandidate { stock: StockPath }.execute(&noisy);
        let row = compare(&noisy, &base, &cand);
        let line = lab_case_to_ndjson(&case, &row);
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["schema"], "rabs.minimized-lab-case");
        assert_eq!(parsed["verified_minimal"], true);
        assert!(parsed["command"].as_str().unwrap().contains("--trigger-a"));
    }

    #[test]
    fn b011_recorded_literal_words_stay_intact_through_reduction_and_handoff() {
        let words = [
            "echo",
            "noise",
            "two 'words' --trigger-a",
            "--trigger-b",
            "$HOME",
        ];
        let mut line: serde_json::Value = serde_json::from_str(&crate::tests::record_line(
            "echo",
            NormalizedOutcome::Exited(0),
        ))
        .unwrap();
        line["argv_encoding"] = "literal-argv.v1".into();
        line["argv_redacted"] = serde_json::json!(words);
        line["argv_correlation"] = rabs_protocol::redaction::correlation_hash(
            b"echo\0noise\0two 'words' --trigger-a\0--trigger-b\0$HOME\0",
        )
        .into();
        let original = crate::parse_corpus_line(&line.to_string()).unwrap();
        let mut candidate = SeededCandidate { stock: StockPath };
        let case = minimize_invocation(&original, &mut StockPath, &mut candidate, 64).unwrap();
        assert!(case.verified_minimal);
        assert!(case.probes_used <= 64);
        let row = compare(
            &original,
            &StockPath.execute(&original),
            &candidate.execute(&original),
        );
        let handoff: serde_json::Value =
            serde_json::from_str(&lab_case_to_ndjson(&case, &row)).unwrap();
        let script = handoff["command"].as_str().unwrap();
        assert_eq!(
            script,
            r"'echo' 'two '\''words'\'' --trigger-a' '--trigger-b'"
        );
        let observation = StockPath.execute(&invocation(script));
        assert_eq!(observation.outcome, Some(NormalizedOutcome::Exited(0)));
        assert_eq!(
            observation.stdout_digest,
            rabs_protocol::redaction::correlation_hash(b"two 'words' --trigger-a --trigger-b\n")
        );
        for budget in 0..=2 {
            let partial =
                minimize_invocation(&original, &mut StockPath, &mut candidate, budget).unwrap();
            assert_eq!(partial.probes_used, budget);
            assert!(!partial.verified_minimal);
            assert_eq!(partial.elements.join(" "), original.command());
        }
    }

    #[test]
    fn b011_input_manifest_bisection_uses_the_same_engine() {
        // Manifest of 40 labeled inputs; the divergence needs exactly
        // inputs 13 and 29 present.
        let manifest: Vec<u32> = (0..40).collect();
        let mut probes = 0u32;
        let mut probe = |subset: &[u32]| {
            probes += 1;
            subset.contains(&13) && subset.contains(&29)
        };
        let case = minimize_input_manifest(&manifest, &mut probe, 500).unwrap();
        assert!(case.verified_minimal);
        assert_eq!(case.elements, vec![13, 29]);
        assert_eq!(case.probes_used, probes);
        assert!(probes > 0 && probes <= 500);

        for budget in 0..=2 {
            let mut observed = 0;
            let case = minimize_input_manifest(
                &manifest,
                &mut |_| {
                    observed += 1;
                    true
                },
                budget,
            )
            .unwrap();
            assert_eq!(observed, budget);
            assert_eq!(case.probes_used, observed);
            assert_eq!(case.verified_minimal, budget == 2);
            assert_eq!(case.elements.is_empty(), budget == 2);
        }
    }

    #[test]
    fn b011_refusals_are_typed_never_silent() {
        // Quoted commands refuse: whitespace tokenization would change
        // their meaning mid-shrink.
        let quoted = invocation("sh -c 'echo hi'");
        let mut baseline = StockPath;
        let mut candidate = SeededCandidate { stock: StockPath };
        assert_eq!(
            minimize_invocation(&quoted, &mut baseline, &mut candidate, 100),
            Err(MinimizeRefusal::QuotedCommand)
        );
        // A case that does not reproduce at full size refuses — there
        // is nothing to minimize, and the caller hears it.
        let benign = invocation("echo --opt-1 --opt-2");
        assert_eq!(
            minimize_invocation(&benign, &mut baseline, &mut candidate, 100),
            Err(MinimizeRefusal::DoesNotReproduce)
        );
    }

    #[test]
    fn b011_budget_exhaustion_returns_best_known_unverified() {
        // A tight budget cannot finish: the outcome is typed —
        // verified_minimal = false, best-known reproducing set kept,
        // probes bounded by the budget.
        let manifest: Vec<u32> = (0..64).collect();
        let mut probe = |subset: &[u32]| subset.contains(&7) && subset.contains(&55);
        let case = minimize_input_manifest(&manifest, &mut probe, 4).unwrap();
        assert!(!case.verified_minimal);
        assert!(case.probes_used <= 4);
        assert!(case.elements.contains(&7) && case.elements.contains(&55));
    }
}
