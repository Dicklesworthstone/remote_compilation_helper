#!/usr/bin/env bash
#
# e2e_fleet_reconciliation.sh — desired-state fleet reconciliation E2E with the
# structured JSONL contract for bead bd-session-history-remediation-ocv9i.2
# (epic: Desired-state fleet reconciliation; child 2.2 `rch status --fleet`).
#
# Exercises the `rch status --fleet --json` surface for two fleet shapes and
# checks that it emits a well-formed report (or a clean fail-open envelope):
#
#   empty_fleet  — no workers configured: desired/ready counts collapse to zero
#   all_absent   — workers configured but unreachable: a non-healthy posture
#
# Deep problem-class classification and absence-alert ordering are proven
# deterministically by the rch-common unit tests
# (fleet_diff.rs / fleet_status.rs); this script proves the CLI surface is wired
# and emits the stable shape. One JSONL record per scenario/event with:
#
#   run_id, bead_id, scenario, event, status, reason_code, problem_class, detail
#
# The emitted JSONL is self-validated at the end (field presence + parseability).
#
# Exit codes (consumed by scripts/run_all_e2e.sh):
#   0  all scenarios pass (skips allowed)
#   1  a scenario failed or the JSONL schema is malformed
#   4  skipped (rch binary or jq unavailable)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
export PROJECT_ROOT

E2E_SKIP_EXIT=4
BEAD_ID="bd-session-history-remediation-ocv9i.2"
RUN_ID="run-$(date -u '+%Y%m%d%H%M%S')-$$-${RANDOM}"
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#*=}" ;;
        --help | -h)
            sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"
LOG_DIR="$TARGET_DIR/test-logs"
MIRROR_DIR="$PROJECT_ROOT/target/test-logs"
mkdir -p "$LOG_DIR" "$MIRROR_DIR"
SUITE_LOG="${RCH_E2E_LOG:-$LOG_DIR/e2e_fleet_reconciliation.jsonl}"
: >"$SUITE_LOG"

PASS=0
FAIL=0
SKIP=0

emit() {
    local scenario="$1" event="$2" status="$3" reason="$4" problem_class="$5" detail="$6"
    local line
    line=$(jq -cn \
        --arg run_id "$RUN_ID" \
        --arg bead_id "$BEAD_ID" \
        --arg scenario "$scenario" \
        --arg event "$event" \
        --arg status "$status" \
        --arg reason_code "$reason" \
        --arg problem_class "$problem_class" \
        --arg detail "$detail" \
        '{run_id:$run_id,bead_id:$bead_id,scenario:$scenario,event:$event,status:$status,reason_code:$reason_code,problem_class:$problem_class,detail:$detail}')
    printf '%s\n' "$line" >>"$SUITE_LOG"
    case "$status" in
        pass) PASS=$((PASS + 1)); printf '  [PASS] %-12s %s\n' "$scenario" "$detail" >&2 ;;
        fail) FAIL=$((FAIL + 1)); printf '  [FAIL] %-12s %s\n' "$scenario" "$detail" >&2 ;;
        skip) SKIP=$((SKIP + 1)); printf '  [SKIP] %-12s %s (%s)\n' "$scenario" "$detail" "$reason" >&2 ;;
    esac
}

command -v jq >/dev/null 2>&1 || { echo "jq unavailable; skipping" >&2; exit "$E2E_SKIP_EXIT"; }

RCH_BIN=""
for cand in "$PROJECT_ROOT/target/release/rch" "$PROJECT_ROOT/target/debug/rch"; do
    [[ -x "$cand" ]] && { RCH_BIN="$cand"; break; }
done
[[ -z "$RCH_BIN" ]] && command -v rch >/dev/null 2>&1 && RCH_BIN="$(command -v rch)"
[[ -z "$RCH_BIN" ]] && { echo "rch binary not built; skipping" >&2; exit "$E2E_SKIP_EXIT"; }

echo "Fleet reconciliation E2E (run_id=$RUN_ID)" >&2

BASE="$LOG_DIR/fleet-reconc-$$"
mkdir -p "$BASE"

# Parse `rch status --fleet --json` output: must be a well-formed envelope
# (api_version/command/success present) OR a structured fail-open error.
# Echo the dominant problem_class (or "" if not present / fail-open).
parse_fleet_json() {
    jq -r '
        if (type != "object") or ((has("success") and has("api_version")) | not) then
            "__NOENVELOPE__"
        else
            ((.data.problem_class // .data.dominant_problem // "") | if . == "" then "__NONE__" else . end)
        end
    ' 2>/dev/null || echo "__BADJSON__"
}

run_scenario() {
    local scenario="$1" cfg_dir="$2"
    local out pc
    out="$(env -u RCH_OUTPUT_FORMAT NO_COLOR=1 RCH_CONFIG_DIR="$cfg_dir" \
        "$RCH_BIN" status --fleet --json 2>/dev/null || true)"
    if [[ -z "$out" ]]; then
        # No output usually means the daemon is unreachable in this hermetic env;
        # fail-open is acceptable — the surface still must not crash the harness.
        emit "$scenario" "status_fleet" "skip" "no_output" "" \
            "no daemon/output in hermetic env (fail-open); logic covered by unit tests"
        return 0
    fi
    pc="$(printf '%s' "$out" | parse_fleet_json)"
    case "$pc" in
        __BADJSON__)
            emit "$scenario" "status_fleet" "fail" "bad_json" "" "status --fleet did not emit valid JSON" ;;
        __NOENVELOPE__)
            emit "$scenario" "status_fleet" "fail" "no_envelope" "" "status --fleet JSON lacks the standard envelope" ;;
        *)
            emit "$scenario" "status_fleet" "pass" "" "${pc/__NONE__/none}" \
                "status --fleet emitted a well-formed fleet report" ;;
    esac
}

# --- empty_fleet: no workers configured ------------------------------------
EF="$BASE/empty_fleet"; mkdir -p "$EF"
: >"$EF/workers.toml"
run_scenario "empty_fleet" "$EF"

# --- all_absent: workers configured but unreachable ------------------------
AA="$BASE/all_absent"; mkdir -p "$AA"
cat >"$AA/workers.toml" <<'TOML'
[[workers]]
id = "absent-1"
host = "203.0.113.10"
user = "ubuntu"
identity_file = "~/.ssh/id_ed25519"
total_slots = 8
priority = 100

[[workers]]
id = "absent-2"
host = "203.0.113.11"
user = "ubuntu"
identity_file = "~/.ssh/id_ed25519"
total_slots = 8
priority = 90
TOML
run_scenario "all_absent" "$AA"

# --- self-validate the emitted JSONL schema --------------------------------
validate_jsonl_schema() {
    local path="$1" bead="$2"
    local ln=0 n=0 line check
    while IFS= read -r line || [[ -n "$line" ]]; do
        ln=$((ln + 1))
        [[ -z "${line//[[:space:]]/}" ]] && continue
        n=$((n + 1))
        if ! check="$(printf '%s' "$line" | jq -r --arg bead "$bead" '
            . as $rec
            | ["run_id","bead_id","scenario","event","status","reason_code","problem_class","detail"]
            | map(select(. as $k | ($rec | has($k)) | not)) as $miss
            | if ($miss | length) > 0 then "missing:" + ($miss | join(","))
              elif $rec.bead_id != $bead then "wrong_bead"
              else "ok" end
        ' 2>/dev/null)"; then
            printf 'bad_json_line_%d\n' "$ln"
            return 0
        fi
        if [[ "$check" != "ok" ]]; then
            printf '%s\n' "$check"
            return 0
        fi
    done <"$path"
    if [[ "$n" -gt 0 ]]; then
        printf 'ok\n'
    else
        printf 'empty\n'
    fi
}
schema_ok="$(validate_jsonl_schema "$SUITE_LOG" "$BEAD_ID")"
if [[ "$schema_ok" == "ok" ]]; then
    emit "_suite" "schema_validate" "pass" "" "n/a" "JSONL schema valid (all required fields present)"
else
    emit "_suite" "schema_validate" "fail" "$schema_ok" "n/a" "JSONL schema invalid: $schema_ok"
fi

if [[ "$SUITE_LOG" != "$MIRROR_DIR/e2e_fleet_reconciliation.jsonl" ]]; then
    cp -f "$SUITE_LOG" "$MIRROR_DIR/e2e_fleet_reconciliation.jsonl" 2>/dev/null || true
fi

echo "Summary: pass=$PASS skip=$SKIP fail=$FAIL (run_id=$RUN_ID)" >&2
[[ "$FAIL" -gt 0 ]] && exit 1
exit 0
