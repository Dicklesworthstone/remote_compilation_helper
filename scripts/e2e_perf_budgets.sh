#!/usr/bin/env bash
#
# e2e_perf_budgets.sh — hot-path performance budget E2E runner for the
# session-history remediation program (bd-session-history-remediation-ocv9i.16.7).
#
# Drives the Rust budget suite (rch-common tests::remediation_hotpath_budget_e2e),
# which measures each remediation hot path with deterministic fixtures and emits
# one JSONL timing record per scenario. This runner then validates that emitted
# JSONL against the mandated program timing schema:
#
#   run_id, bead_id, scenario, event, status, command_fingerprint,
#   duration_ms, budget_ms, p95_ms, p99_ms, detail
#
# and re-emits each record (canonical field order) plus suite framing records to
# its own structured JSONL log, with human-readable progress on stderr.
#
# Exit codes (consumed by scripts/run_all_e2e.sh):
#   0  all scenarios within budget, schema valid
#   1  a scenario regressed past budget, or the JSONL schema was invalid
#   4  skipped (cargo or jq unavailable — capability not present)
#   2  setup error
#
# Usage:
#   ./scripts/e2e_perf_budgets.sh [--run-id ID]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
export PROJECT_ROOT

E2E_SKIP_EXIT=4

BEAD_ID="bd-session-history-remediation-ocv9i.16.7"
RUN_ID="run-$(date -u '+%Y%m%d%H%M%S')-$$-${RANDOM}"
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#*=}" ;;
        --help|-h)
            sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
    esac
done

# The Rust suite resolves its test-logs dir from CARGO_TARGET_DIR (falling back
# to the workspace target/); honor the same so we read the JSONL it actually
# wrote. Mirror the suite log into the workspace target/test-logs too, so
# run_all_e2e.sh collects it even when CARGO_TARGET_DIR points elsewhere.
TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"
LOG_DIR="$TARGET_DIR/test-logs"
MIRROR_DIR="$PROJECT_ROOT/target/test-logs"
mkdir -p "$LOG_DIR" "$MIRROR_DIR"
SUITE_LOG="$LOG_DIR/e2e_perf_budgets.jsonl"
TEST_JSONL="$LOG_DIR/remediation_hotpath_budget.jsonl"
: > "$SUITE_LOG"

_ts() { date -u '+%Y-%m-%dT%H:%M:%S.%3NZ' 2>/dev/null || date -u '+%Y-%m-%dT%H:%M:%SZ'; }

# emit_suite <event> <status> <detail>
emit_suite() {
    printf '{"ts":"%s","run_id":"%s","bead_id":"%s","scenario":"_suite","event":"%s","status":"%s","detail":"%s"}\n' \
        "$(_ts)" "$RUN_ID" "$BEAD_ID" "$1" "$2" "$3" >> "$SUITE_LOG"
}

echo "Remediation hot-path budget E2E (run_id=$RUN_ID)"
emit_suite "suite.start" "info" "bead=$BEAD_ID"

# --- capability checks --------------------------------------------------------
if ! command -v cargo >/dev/null 2>&1; then
    echo "  ⊘ SKIP: cargo unavailable; cannot run the budget suite" >&2
    emit_suite "suite.skip" "skipped" "cargo unavailable"
    exit "$E2E_SKIP_EXIT"
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "  ⊘ SKIP: jq unavailable; cannot validate JSONL schema" >&2
    emit_suite "suite.skip" "skipped" "jq unavailable"
    exit "$E2E_SKIP_EXIT"
fi

# --- run the Rust budget suite ------------------------------------------------
# The emit test always lands the JSONL artifact before asserting budgets, so even
# a budget regression produces a record we can validate and report on.
echo "▶ running rch-common::remediation_hotpath_budget_e2e"
TEST_RC=0
(
    cd "$PROJECT_ROOT"
    cargo test -p rch-common --test remediation_hotpath_budget_e2e \
        -- --nocapture --test-threads=1
) || TEST_RC=$?

if [[ ! -f "$TEST_JSONL" ]]; then
    echo "  ✗ FAIL: expected timing JSONL not found at $TEST_JSONL" >&2
    emit_suite "suite.summary" "fail" "missing JSONL artifact (test rc=$TEST_RC)"
    exit 1
fi

# --- validate + normalize the emitted JSONL -----------------------------------
# Validates the mandated schema, then appends each record (canonical field order)
# to the suite log. Prints a per-scenario summary and exits nonzero on any
# missing field or any scenario whose recorded status is "fail".
echo "▶ validating timing JSONL schema: $TEST_JSONL"
validate_timing_jsonl() {
    local test_jsonl="$1" suite_log="$2" bead_id="$3"
    local ln=0 records=0 problems=0 regressions=0 passes=0 line res kind msg norm
    while IFS= read -r line || [[ -n "$line" ]]; do
        ln=$((ln + 1))
        [[ -z "${line//[[:space:]]/}" ]] && continue
        records=$((records + 1))
        if ! res="$(printf '%s\n' "$line" | jq -c --arg bead "$bead_id" '
            ["run_id","bead_id","scenario","event","status","command_fingerprint","duration_ms","budget_ms","p95_ms","p99_ms","detail"] as $REQ
            | ["duration_ms","budget_ms","p95_ms","p99_ms"] as $NUM
            | . as $rec
            | ($REQ | map(select(. as $k | ($rec | has($k)) | not))) as $miss
            | if ($miss | length) > 0 then
                {kind:"problem", msg:"  ✗ \($rec.scenario // "?"): missing fields \($miss)"}
              else
                ($NUM | map(select(. as $k | ($rec[$k] | type) != "number"))) as $bad_num
                | if ($bad_num | length) > 0 then
                    {kind:"problem", msg:"  ✗ \($rec.scenario): non-numeric \($bad_num)"}
                  elif $rec.bead_id != $bead then
                    {kind:"problem", msg:"  ✗ \($rec.scenario): bead_id \($rec.bead_id) != \($bead)"}
                  elif ($rec.status != "pass" and $rec.status != "fail") then
                    {kind:"problem", msg:"  ✗ \($rec.scenario): bad status \u0027\($rec.status)\u0027"}
                  else
                    {
                      kind: (if $rec.status == "fail" then "regression" else "pass" end),
                      norm: {
                        run_id:$rec.run_id, bead_id:$rec.bead_id, scenario:$rec.scenario,
                        event:$rec.event, status:$rec.status,
                        command_fingerprint:$rec.command_fingerprint,
                        duration_ms:$rec.duration_ms, budget_ms:$rec.budget_ms,
                        p95_ms:$rec.p95_ms, p99_ms:$rec.p99_ms, detail:$rec.detail
                      },
                      msg: (if $rec.status == "fail" then
                              "  ✗ REGRESSION \($rec.scenario): p95=\($rec.p95_ms)ms budget=\($rec.budget_ms)ms"
                            else
                              "  ✓ \($rec.scenario): p50=\($rec.duration_ms)ms p95=\($rec.p95_ms)ms (budget \($rec.budget_ms)ms, \($rec.cache_mode // "n/a"), records=\($rec.record_count // 0))"
                            end)
                    }
                  end
              end
        ' 2>/dev/null)"; then
            printf '  ✗ line %d is not valid JSON\n' "$ln" >&2
            return 1
        fi
        kind="$(printf '%s' "$res" | jq -r '.kind')"
        msg="$(printf '%s' "$res" | jq -r '.msg')"
        case "$kind" in
            problem)
                problems=$((problems + 1))
                printf '%s\n' "$msg" >&2
                ;;
            regression)
                regressions=$((regressions + 1))
                norm="$(printf '%s' "$res" | jq -c '.norm')"
                printf '%s\n' "$norm" >>"$suite_log"
                printf '%s\n' "$msg" >&2
                ;;
            pass)
                passes=$((passes + 1))
                norm="$(printf '%s' "$res" | jq -c '.norm')"
                printf '%s\n' "$norm" >>"$suite_log"
                printf '%s\n' "$msg"
                ;;
        esac
    done <"$test_jsonl"

    if [[ "$records" -eq 0 ]]; then
        echo "  ✗ no timing records emitted" >&2
        return 1
    fi
    printf '\nschema: %d records, %d malformed; budgets: %d pass, %d regressed\n' \
        "$records" "$problems" "$passes" "$regressions" >&2
    [[ "$problems" -eq 0 && "$regressions" -eq 0 ]]
}
VALIDATE_RC=0
validate_timing_jsonl "$TEST_JSONL" "$SUITE_LOG" "$BEAD_ID" || VALIDATE_RC=$?

# --- summary ------------------------------------------------------------------
# Mirror the suite log to the workspace target/test-logs so run_all_e2e.sh and CI
# collect it even when CARGO_TARGET_DIR points outside the repo.
if [[ "$LOG_DIR" != "$MIRROR_DIR" ]]; then
    cp -f "$SUITE_LOG" "$MIRROR_DIR/e2e_perf_budgets.jsonl" 2>/dev/null || true
    cp -f "$TEST_JSONL" "$MIRROR_DIR/remediation_hotpath_budget.jsonl" 2>/dev/null || true
fi

if [[ $VALIDATE_RC -eq 0 && $TEST_RC -eq 0 ]]; then
    echo "  ✓ all remediation hot-path budgets within target; schema valid"
    emit_suite "suite.summary" "pass" "all budgets met; schema valid"
    echo "  JSONL: $SUITE_LOG"
    exit 0
fi

echo "  ✗ FAIL: budget regression or schema violation (test rc=$TEST_RC, validate rc=$VALIDATE_RC)" >&2
emit_suite "suite.summary" "fail" "test_rc=$TEST_RC validate_rc=$VALIDATE_RC"
echo "  JSONL: $SUITE_LOG" >&2
exit 1
