#!/usr/bin/env bash
#
# e2e_storm_control.sh — multi-agent load fairness and storm-control E2E runner
# for the session-history remediation program
# (bd-session-history-remediation-ocv9i.10.4).
#
# Drives the deterministic mock-worker storm suite
# (rch-common tests::storm_control_e2e + the storm_control unit tests), which
# launches many concurrent build/test/check jobs against a simulated fleet and
# proves the scheduler/admission/queue/fallback stay coherent under contention:
#   - fairness / load spreading
#   - no duplicate remote job ids
#   - no unbounded local fallback storm
#   - no stuck wrapper without attach/cancel guidance
#   - no work to a bypassed / admin-disabled / capability-inadmissible worker
#
# The suite emits a SmokeProfileEvent JSONL trace (storm_control.jsonl) plus a
# _summary record; this runner validates that JSONL against the mandated program
# field set:
#
#   run_id, bead_id, scenario, event, status, duration_ms
#   + load fields: local_job_id, remote_job_id, queue_depth, selected_worker,
#                  fallback_decision, detail
#
# and re-frames the run into its own structured JSONL log, with human-readable
# progress on stderr.
#
# Exit codes (consumed by scripts/run_all_e2e.sh):
#   0  all invariants held, schema valid
#   1  an invariant failed, or the JSONL schema was invalid
#   4  skipped (cargo or jq unavailable — capability not present)
#   2  setup error
#
# Usage:
#   ./scripts/e2e_storm_control.sh [--run-id=ID]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
export PROJECT_ROOT

E2E_SKIP_EXIT=4

BEAD_ID="bd-session-history-remediation-ocv9i.10.4"
RUN_ID="run-$(date -u '+%Y%m%d%H%M%S')-$$-${RANDOM}"
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#*=}" ;;
        --help|-h)
            sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
    esac
done

# Honor CARGO_TARGET_DIR (the Rust suite writes its artifact there), falling back
# to the workspace target/. Mirror into the workspace target/test-logs too so
# run_all_e2e.sh collects it even when CARGO_TARGET_DIR points elsewhere.
TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"
LOG_DIR="$TARGET_DIR/test-logs"
MIRROR_DIR="$PROJECT_ROOT/target/test-logs"
mkdir -p "$LOG_DIR" "$MIRROR_DIR"
SUITE_LOG="$LOG_DIR/e2e_storm_control.jsonl"
TEST_JSONL="$LOG_DIR/storm_control.jsonl"
: > "$SUITE_LOG"

_ts() { date -u '+%Y-%m-%dT%H:%M:%S.%3NZ' 2>/dev/null || date -u '+%Y-%m-%dT%H:%M:%SZ'; }

# emit_suite <event> <status> <detail>
emit_suite() {
    printf '{"ts":"%s","run_id":"%s","bead_id":"%s","scenario":"_suite","event":"%s","status":"%s","detail":"%s"}\n' \
        "$(_ts)" "$RUN_ID" "$BEAD_ID" "$1" "$2" "$3" >> "$SUITE_LOG"
}

echo "Multi-agent storm-control E2E (run_id=$RUN_ID)"
emit_suite "suite.start" "info" "bead=$BEAD_ID"

# --- capability checks --------------------------------------------------------
if ! command -v cargo >/dev/null 2>&1; then
    echo "  ⊘ SKIP: cargo unavailable; cannot run the storm suite" >&2
    emit_suite "suite.skip" "skipped" "cargo unavailable"
    exit "$E2E_SKIP_EXIT"
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "  ⊘ SKIP: jq unavailable; cannot validate JSONL schema" >&2
    emit_suite "suite.skip" "skipped" "jq unavailable"
    exit "$E2E_SKIP_EXIT"
fi

# --- run the Rust storm suite -------------------------------------------------
# The integration suite both asserts the invariants and (via
# e2e_storm_emit_jsonl_artifact) lands the JSONL trace before exiting, so even an
# invariant regression produces a record we can validate and report on.
echo "▶ running rch-common::storm_control_e2e + unit checkers"
TEST_RC=0
(
    cd "$PROJECT_ROOT"
    cargo test -p rch-common --test storm_control_e2e -- --nocapture --test-threads=1
    cargo test -p rch-common --lib storm_control:: -- --test-threads=1
) || TEST_RC=$?

if [[ "$TEST_RC" -ne 0 ]]; then
    echo "  ✗ FAIL: storm-control suite returned $TEST_RC" >&2
    emit_suite "suite.summary" "fail" "rust suite rc=$TEST_RC"
    exit 1
fi

if [[ ! -f "$TEST_JSONL" ]]; then
    echo "  ✗ FAIL: expected storm JSONL not found at $TEST_JSONL" >&2
    emit_suite "suite.summary" "fail" "missing JSONL artifact"
    exit 1
fi

# --- validate the emitted JSONL -----------------------------------------------
echo "▶ validating storm JSONL schema: $TEST_JSONL"
validate_storm_jsonl() {
    local test_jsonl="$1" suite_log="$2" run_id="$3" bead_id="$4"
    local ln=0 line
    while IFS= read -r line || [[ -n "$line" ]]; do
        ln=$((ln + 1))
        [[ -z "${line//[[:space:]]/}" ]] && continue
        if ! printf '%s\n' "$line" | jq -e . >/dev/null 2>&1; then
            printf '  ✗ line %d is not valid JSON\n' "$ln" >&2
            return 1
        fi
    done <"$test_jsonl"

    local report problems event_count summary_json
    report="$(jq -s --arg run_id "$run_id" --arg bead_id "$bead_id" '
        (["run_id","bead_id","scenario","event","status","duration_ms"]) as $BASE
        | (["local_job_id","remote_job_id","queue_depth","selected_worker","fallback_decision","detail"]) as $LOAD
        | (["total_jobs","remote_successes","local_fallbacks","proof_refusals","queue_timeouts","cancellations","p95_queue_wait_ms","p95_end_to_end_ms"]) as $SUMMARY
        | (map(select(.scenario != "_summary"))) as $events
        | (map(select(.scenario == "_summary")) | last // null) as $summary
        | if ($events | length) == 0 then
            {errors: ["  ✗ no storm events emitted"], event_count: 0, summary: null, fatal: true}
          else
            (
                [range($events | length) as $i
                 | $events[$i] as $rec
                 | ($BASE | map(select(. as $k | ($rec | has($k)) | not))) as $miss
                 | (if ($miss | length) > 0 then "  ✗ event \($i + 1) (\($rec.event // "?")): missing base fields \($miss)" else empty end),
                   (if $rec.scenario != "load_storm_control" then "  ✗ event \($i + 1): unexpected scenario \($rec.scenario | tojson)" else empty end)
                ]
                + (($LOAD | map(select(. as $k | ($events | any(has($k))) | not))) as $ml
                   | if ($ml | length) > 0 then ["  ✗ load fields never appeared in the trace: \($ml)"] else [] end)
                + (if $summary == null then ["  ✗ no _summary record emitted"]
                   else
                     ($SUMMARY | map(select(. as $k | ($summary | has($k)) | not))) as $sm
                     | if ($sm | length) > 0 then ["  ✗ _summary missing statistics: \($sm)"]
                       else
                         (($summary.remote_successes + $summary.local_fallbacks + $summary.proof_refusals + $summary.cancellations) as $resolved
                          | if $resolved != $summary.total_jobs then
                              ["  ✗ summary inconsistent: \($resolved) resolved != \($summary.total_jobs) total"]
                            else [] end)
                       end
                   end)
            ) as $errors
            | {errors: $errors, event_count: ($events | length), summary: $summary, fatal: false}
          end
    ' "$test_jsonl")"

    while IFS= read -r err; do
        [[ -n "$err" ]] && printf '%s\n' "$err" >&2
    done < <(printf '%s' "$report" | jq -r '.errors[]')

    if [[ "$(printf '%s' "$report" | jq -r '.fatal')" == "true" ]]; then
        return 1
    fi

    problems="$(printf '%s' "$report" | jq -r '.errors | length')"
    event_count="$(printf '%s' "$report" | jq -r '.event_count')"
    summary_json="$(printf '%s' "$report" | jq -c '.summary // {}')"
    local status="ok"
    [[ "$problems" -gt 0 ]] && status="fail"

    jq -cn \
        --arg run_id "$run_id" \
        --arg bead_id "$bead_id" \
        --arg status "$status" \
        --argjson event_lines "$event_count" \
        --argjson summary "$summary_json" \
        '{run_id:$run_id,bead_id:$bead_id,scenario:"_validate",event:"schema.validate",status:$status,event_lines:$event_lines,summary:$summary}' \
        >>"$suite_log"

    if [[ "$problems" -gt 0 ]]; then
        printf '  ✗ %d schema problem(s)\n' "$problems" >&2
        return 1
    fi

    printf '%s' "$report" | jq -r '
        .summary as $s
        | "  ✓ \(.event_count) storm events, schema valid; total=\($s.total_jobs) remote=\($s.remote_successes) local_fallback=\($s.local_fallbacks) proof_refused=\($s.proof_refusals) cancelled=\($s.cancellations) p95_e2e=\($s.p95_end_to_end_ms)ms"
    '
}
VALIDATE_RC=0
validate_storm_jsonl "$TEST_JSONL" "$SUITE_LOG" "$RUN_ID" "$BEAD_ID" || VALIDATE_RC=$?

# Mirror artifacts so run_all_e2e.sh collects them regardless of target dir.
if [[ "$LOG_DIR" != "$MIRROR_DIR" ]]; then
    cp -f "$SUITE_LOG" "$MIRROR_DIR/" 2>/dev/null || true
    cp -f "$TEST_JSONL" "$MIRROR_DIR/" 2>/dev/null || true
fi

if [[ "$VALIDATE_RC" -ne 0 ]]; then
    emit_suite "suite.summary" "fail" "JSONL schema invalid"
    exit 1
fi

emit_suite "suite.summary" "ok" "all storm-control invariants held; JSONL schema valid"
echo "✓ storm-control E2E passed"
exit 0
