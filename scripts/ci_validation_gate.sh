#!/usr/bin/env bash
#
# ci_validation_gate.sh — unified CI/release validation gate for the
# session-history remediation program (bd-session-history-remediation-ocv9i.16.5).
#
# Wires the program's validation matrix into a single gate that runs WITHOUT a
# live fleet. It runs (in order, recording per-stage status + reason code +
# owning remediation bead):
#
#   1. dep_cycles            br dep cycles must be empty            -> ...16.5
#   2. closed_bead_evidence  every closed program bead cites        -> ...16.5
#                            commands/log-artifacts in its close
#   3. matrix                reliability coverage matrix tests      -> ...16.1
#   4. schema_goldens        schema/golden regression tests         -> ...16.4
#   5. ci_tiers              CI test-tier definitions               -> ...16.1
#   6. e2e_mock              remediation E2E program (dry-run/mock)  -> ...16.3
#   7. perf_budgets          hot-path performance budgets            -> ...16.7
#   8. live_smoke            real-fleet smoke (OPT-IN: --live)        -> ...16.6
#
# Output: a concise Markdown + JSON summary with per-stage and per-bead status.
# A failed stage carries the exact reason code and the remediation bead id.
#
# Exit: 0 if no stage failed (skips allowed), 1 if any stage failed, 2 on setup
# error. Live-worker stages are SKIPPED by default; pass --live to include them.
#
# Usage:
#   scripts/ci_validation_gate.sh [--run-id ID] [--out-dir DIR] [--quick]
#                                 [--strict] [--live]
#     --quick   run only the fast checks (dep_cycles + closed_bead_evidence +
#               summary); skip the cargo/e2e compilation stages.
#     --strict  fail (not warn) when a closed bead cites a command XOR an
#               artifact but not both.
#     --live    additionally run real-fleet live-worker stages (needs a fleet).

set -uo pipefail
# shellcheck disable=SC2155
export PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT" || { echo "ci_validation_gate: cannot cd to $PROJECT_ROOT" >&2; exit 2; }

RUN_ID="gate-$$"
OUT_DIR="$PROJECT_ROOT/target/validation-gate"
QUICK=0
STRICT=0
RUN_LIVE=0
OFFLOAD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --run-id) RUN_ID="$2"; shift ;;
        --run-id=*) RUN_ID="${1#*=}" ;;
        --out-dir) OUT_DIR="$2"; shift ;;
        --out-dir=*) OUT_DIR="${1#*=}" ;;
        --quick) QUICK=1 ;;
        --strict) STRICT=1 ;;
        --live) RUN_LIVE=1 ;;
        --offload) OFFLOAD=1 ;;
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) echo "ci_validation_gate: unknown arg: $1" >&2; exit 2 ;;
    esac
    shift
done

# jq backs every stage record, the closed-bead audit, and the summary; fail fast
# with a clear message rather than silently writing nothing.
if ! command -v jq >/dev/null 2>&1; then
    echo "ci_validation_gate: jq is required" >&2
    exit 2
fi

mkdir -p "$OUT_DIR"
STAGES_LOG="$OUT_DIR/stages.jsonl"
AUDIT_JSON="$OUT_DIR/closed_bead_evidence.json"
SUMMARY_JSON="$OUT_DIR/summary.json"
SUMMARY_MD="$OUT_DIR/summary.md"
: > "$STAGES_LOG"
GATE_FAIL=0

# record_stage <name> <status> <exit_code> <reason_code> <remediation_bead> <detail>
record_stage() {
    jq -cn \
        --arg stage "$1" \
        --arg status "$2" \
        --argjson exit_code "$3" \
        --arg reason_code "$4" \
        --arg remediation_bead "$5" \
        --arg detail "$6" \
        '{stage:$stage,status:$status,exit_code:$exit_code,reason_code:(if $reason_code == "" then null else $reason_code end),remediation_bead:(if $remediation_bead == "" then null else $remediation_bead end),detail:$detail}' \
        >>"$STAGES_LOG"
    [[ "$2" == "fail" ]] && GATE_FAIL=1
    printf '  [%-4s] %-22s %s\n' "$2" "$1" "$6" >&2
    return 0
}

# cargo_stage <name> <reason_code> <rembead> -- <cargo args...>
cargo_stage() {
    local name="$1" reason="$2" rem="$3"; shift 4  # drop the literal --
    if [[ $QUICK -eq 1 ]]; then
        record_stage "$name" "skip" 0 "" "$rem" "skipped (--quick)"; return 0
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        record_stage "$name" "skip" 0 "" "$rem" "skipped (cargo unavailable)"; return 0
    fi
    # --offload routes the build/test through `rch exec` (remote worker) so the
    # gate does not saturate local CPU; falls back to local cargo if rch is
    # absent. Plain `cargo` otherwise keeps the gate portable for CI runners.
    local rc
    if [[ $OFFLOAD -eq 1 ]] && command -v rch >/dev/null 2>&1; then
        rch exec -- cargo "$@" >"$OUT_DIR/$name.log" 2>&1; rc=$?
    else
        cargo "$@" >"$OUT_DIR/$name.log" 2>&1; rc=$?
    fi
    if [[ $rc -eq 0 ]]; then
        record_stage "$name" "pass" 0 "" "$rem" "ok$([[ $OFFLOAD -eq 1 ]] && echo ' (offloaded)')"
    else
        record_stage "$name" "fail" "$rc" "$reason" "$rem" "see $OUT_DIR/$name.log"
    fi
}

echo "===== RCH validation gate (ocv9i.16.5) run_id=$RUN_ID =====" >&2

# --- 1. dependency cycles -----------------------------------------------------
# Capture br's full output FIRST, then grep a here-string. Piping `br` into
# `grep -q` is unsafe here: grep -q closes the pipe on first match and, under
# `set -o pipefail`, a SIGPIPE-killed `br` would make the pipeline non-zero and
# spuriously report "cycles". The here-string has no upstream process to signal.
if command -v br >/dev/null 2>&1; then
    cycles_out="$(br dep cycles 2>&1)"
    if grep -qiE "no (dependency )?cycles" <<<"$cycles_out"; then
        record_stage "dep_cycles" "pass" 0 "" "bd-session-history-remediation-ocv9i.16.5" "no cycles"
    else
        record_stage "dep_cycles" "fail" 1 "RCH-GATE-DEP-CYCLE" \
            "bd-session-history-remediation-ocv9i.16.5" "br dep cycles reported cycles"
    fi
else
    record_stage "dep_cycles" "skip" 0 "" "bd-session-history-remediation-ocv9i.16.5" "skipped (br unavailable)"
fi

# --- 2. closed-bead close-reason evidence audit -------------------------------
audit_closed_beads_jq() {
    local beads_file="$1" out_json="$2" strict_flag="$3"
    jq -R 'fromjson? // empty' "$beads_file" | jq -s \
        --arg prefix "bd-session-history-remediation-ocv9i" \
        --arg rem_bead "bd-session-history-remediation-ocv9i.16.5" \
        --arg reason_code "RCH-GATE-EVIDENCE-MISSING" \
        --argjson strict "$strict_flag" '
        def strong_hits($r):
            [
                "\\bcargo\\s+(test|build|check|clippy|bench|nextest|fmt)\\b",
                "\\brch\\s+[a-z][\\w-]*",
                "\\b\\d+\\s+(unit\\s+|mock-?ssh\\s+|integration\\s+|e2e\\s+)?tests?\\b",
                "\\bREQ-[A-Z]+-\\d+\\b",
                "\\b[\\w/-]+\\.(rs|sh|py|jsonl|md|json)\\b",
                "docs/evidence/\\S+",
                "\\bscripts/[\\w./-]+",
                "\\b(schema|golden|matrix|FLEET_DEPLOY_AUDIT|SchemaComponent)\\b"
            ] | map(. as $p | ($r | capture("(?<hit>" + $p + ")"; "i")? // empty) | .hit | gsub("^\\s+|\\s+$"; ""));
        def commit_hits($r):
            [
                "\\bcommit(?:s|ted)?\\s+[0-9a-f]{7,40}\\b",
                "\\b[0-9a-f]{7,12}\\b"
            ] | map(. as $p | ($r | capture("(?<hit>" + $p + ")"; "i")? // empty) | .hit | gsub("^\\s+|\\s+$"; ""));
        reduce .[] as $o ({seen: {}, items: []};
            ($o.id // "") as $bid
            | if (($bid | startswith($prefix))
                  and ($o.status == "closed")
                  and ($o.issue_type != "epic" and $o.issue_type != "docs")
                  and (.seen[$bid] | not))
              then
                (($o.close_reason // "") | gsub("^\\s+|\\s+$"; "")) as $r
                | (if ($r | length) < 40 then {st:"FAIL", strong:[], commit:[]}
                   else
                     (strong_hits($r)) as $sh
                     | (commit_hits($r)) as $ch
                     | if ($sh | length) > 0 then {st:"PASS", strong:$sh, commit:$ch}
                       elif ($ch | length) > 0 then {st:(if $strict then "FAIL" else "WARN" end), strong:$sh, commit:$ch}
                       else {st:"FAIL", strong:$sh, commit:$ch} end
                   end) as $cls
                | .seen[$bid] = true
                | .items += [{
                    id: $bid,
                    type: $o.issue_type,
                    status: $cls.st,
                    reason_len: ($r | length),
                    evidence_citations: ($cls.strong[0:6]),
                    commit_citations: ($cls.commit[0:6])
                  }]
              else . end
        )
        | (.items | sort_by([(if .status == "FAIL" then 0 elif .status == "WARN" then 1 else 2 end), .id])) as $beads
        | ([ $beads[] | select(.status == "FAIL") ] | length) as $fails
        | ([ $beads[] | select(.status == "WARN") ] | length) as $warns
        | ([ $beads[] | select(.status == "PASS") ] | length) as $passes
        | {
            audit: "closed_bead_evidence",
            remediation_bead: $rem_bead,
            reason_code: $reason_code,
            strict: $strict,
            scope_prefix: $prefix,
            totals: {audited: ($beads | length), pass: $passes, warn: $warns, fail: $fails},
            ok: ($fails == 0),
            beads: $beads
          }
    ' >"$out_json"
    jq -e '.ok == true' "$out_json" >/dev/null
}

STRICT_JSON="false"
[[ $STRICT -eq 1 ]] && STRICT_JSON="true"
if [[ -f "$PROJECT_ROOT/.beads/issues.jsonl" ]]; then
    if audit_closed_beads_jq "$PROJECT_ROOT/.beads/issues.jsonl" "$AUDIT_JSON" "$STRICT_JSON" 2>"$OUT_DIR/closed_bead_evidence.err"; then
        record_stage "closed_bead_evidence" "pass" 0 "" \
            "bd-session-history-remediation-ocv9i.16.5" "all closed program beads cite evidence"
    else
        record_stage "closed_bead_evidence" "fail" 1 "RCH-GATE-EVIDENCE-MISSING" \
            "bd-session-history-remediation-ocv9i.16.5" "see $AUDIT_JSON"
    fi
else
    record_stage "closed_bead_evidence" "skip" 0 "" \
        "bd-session-history-remediation-ocv9i.16.5" "skipped (no beads export)"
fi

# --- 3..8 cargo + e2e stages (mock-worker; no live fleet) ---------------------
cargo_stage "workspace_check" "RCH-GATE-WORKSPACE-CHECK" "bd-44q54" -- \
    check --workspace --all-targets
cargo_stage "matrix" "RCH-GATE-MATRIX-GAP" "bd-session-history-remediation-ocv9i.16.1" -- \
    test -p rch-common --test reliability_coverage_matrix_e2e
cargo_stage "schema_goldens" "RCH-GATE-SCHEMA-DRIFT" "bd-session-history-remediation-ocv9i.16.4" -- \
    test -p rch-common --test golden_schemas_e2e
cargo_stage "ci_tiers" "RCH-GATE-TIER-DRIFT" "bd-session-history-remediation-ocv9i.16.1" -- \
    test -p rch-common --test ci_test_tiers_e2e

run_script_stage() {  # <name> <reason> <rembead> <script> <args...>
    local name="$1" reason="$2" rem="$3" script="$4"; shift 4
    if [[ $QUICK -eq 1 ]]; then
        record_stage "$name" "skip" 0 "" "$rem" "skipped (--quick)"; return 0
    fi
    if [[ ! -x "$PROJECT_ROOT/scripts/$script" ]]; then
        record_stage "$name" "skip" 0 "" "$rem" "skipped ($script missing)"; return 0
    fi
    bash "$PROJECT_ROOT/scripts/$script" "$@" >"$OUT_DIR/$name.log" 2>&1
    local rc=$?
    if [[ $rc -eq 0 ]]; then
        record_stage "$name" "pass" 0 "" "$rem" "ok"
    elif [[ $rc -eq 4 ]]; then
        record_stage "$name" "skip" 4 "" "$rem" "script self-skipped (exit 4)"
    else
        record_stage "$name" "fail" "$rc" "$reason" "$rem" "see $OUT_DIR/$name.log"
    fi
}

run_script_stage "e2e_mock" "RCH-GATE-E2E-FAIL" "bd-session-history-remediation-ocv9i.16.3" \
    e2e_remediation_program.sh --dry-run --mock-worker --run-id "$RUN_ID"
run_script_stage "perf_budgets" "RCH-GATE-PERF-REGRESSION" "bd-session-history-remediation-ocv9i.16.7" \
    e2e_perf_budgets.sh --run-id "$RUN_ID"

# --- 8. live-worker stages (opt-in only) --------------------------------------
if [[ $RUN_LIVE -eq 1 ]]; then
    run_script_stage "live_smoke" "RCH-GATE-LIVE-SMOKE-FAIL" "bd-session-history-remediation-ocv9i.16.6" \
        e2e_real_fleet_smoke.sh --run-id "$RUN_ID"
else
    record_stage "live_smoke" "skip" 0 "" "bd-session-history-remediation-ocv9i.16.6" \
        "live-worker stage skipped by default (pass --live to run)"
fi

# --- summary (Markdown + JSON, per-stage + per-bead) --------------------------
AUDIT_INPUT="{}"
[[ -f "$AUDIT_JSON" ]] && AUDIT_INPUT="$(cat "$AUDIT_JSON")"
jq -s --arg run_id "$RUN_ID" --argjson audit "$AUDIT_INPUT" '
    ([ .[] | select(.status == "pass") ]) as $passed
    | ([ .[] | select(.status == "fail") ]) as $failed
    | ([ .[] | select(.status == "skip") ]) as $skipped
    | {
        gate: "ci_validation_gate",
        remediation_bead: "bd-session-history-remediation-ocv9i.16.5",
        run_id: $run_id,
        ok: (($failed | length) == 0),
        totals: {stages: length, pass: ($passed | length), fail: ($failed | length), skip: ($skipped | length)},
        stages: .,
        closed_bead_evidence: ($audit.totals // {}),
        beads: ($audit.beads // [])
      }
' "$STAGES_LOG" >"$SUMMARY_JSON"

jq -r '
    def row: "| " + (join(" | ")) + " |";
    (if .ok then "PASS ✅" else "FAIL ❌" end) as $verdict
    | ([
        "# RCH validation gate — " + $verdict,
        "",
        "- Run: `\(.run_id)`  Remediation bead: `\(.remediation_bead)`",
        "- Stages: \(.totals.pass) pass / \(.totals.fail) fail / \(.totals.skip) skip"
      ]
      + (if (.closed_bead_evidence | length) > 0 then
           ["- Closed-bead evidence: \(.closed_bead_evidence.pass // 0) pass / \(.closed_bead_evidence.warn // 0) warn / \(.closed_bead_evidence.fail // 0) fail (of \(.closed_bead_evidence.audited // 0) program beads)"]
         else [] end)
      + [
        "",
        "## Stages",
        (["Stage", "Status", "Reason code", "Remediation bead", "Detail"] | row),
        (["---", "---", "---", "---", "---"] | row)
      ]
      + (.stages | map([
          .stage,
          .status,
          (.reason_code // "—"),
          ((.remediation_bead // "—") | gsub("bd-session-history-remediation-"; "…")),
          .detail
        ] | row))
      + ([.stages[] | select(.status == "fail")] as $failed
         | if ($failed | length) > 0 then
             ["", "## Failed stages (action required)"]
             + ($failed | map("- **\(.stage)** — `\(.reason_code)` → remediation `\(.remediation_bead)` — \(.detail)"))
           else [] end)
      + ([.beads[] | select(.status == "FAIL")] as $efails
         | [.beads[] | select(.status == "WARN")] as $warns
         | if (($efails | length) + ($warns | length)) > 0 then
             ["", "## Closed-bead evidence flags"]
             + ($efails | map("- ❌ `\(.id)` — no close-reason evidence (len \(.reason_len))"))
             + ($warns | map("- ⚠️ `\(.id)` — commit-only thin close (no test/command/artifact cited); review"))
           else [] end)
      + [""]
    ) | join("\n")
' "$SUMMARY_JSON" | tee "$SUMMARY_MD"

echo "" >&2
echo "summary: $SUMMARY_MD  |  $SUMMARY_JSON" >&2
if [[ $GATE_FAIL -eq 1 ]]; then
    echo "VALIDATION GATE: FAIL" >&2
    exit 1
fi
echo "VALIDATION GATE: PASS" >&2
exit 0
