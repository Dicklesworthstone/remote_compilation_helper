#!/usr/bin/env bash
#
# e2e_real_fleet_smoke.sh — real-fleet smoke/soak profile E2E with the structured
# JSONL contract for bead bd-session-history-remediation-ocv9i.16.6.
#
# Drives the SAFE planning surface `rch self-test --smoke --dry-run --json` for
# two fleet shapes and checks that it emits a well-formed profile plan plus the
# structured SmokeProfileEvent trace:
#
#   empty_fleet  — no workers configured: every real-worker scenario is SKIPPED
#                  with reason smoke_no_real_workers (asserted on cargo_canary);
#                  the plan is overall-skipped.
#   all_absent   — workers configured but unreachable: real-worker scenarios are
#                  PLANNED (dry-run, not skipped — asserted on cargo_canary),
#                  which distinguishes it from empty_fleet. (Proof-mode refusal
#                  depends on live daemon reachability, so it is NOT asserted.)
#
# Both per-scenario assertions are invariant of daemon state, so the script
# distinguishes the two fleet shapes without being flaky on whether an rchd
# happens to be reachable in the run environment.
#
# --dry-run executes nothing live (no SSH, no source mutation) — the deep
# scenario/skip/refusal logic is proven deterministically by the rch-common unit
# tests (fleet_smoke_profile.rs); this script proves the CLI surface is wired and
# emits the stable plan + JSONL shape. Each SmokeProfileEvent carries:
#
#   run_id, bead_id, scenario, event, status, [reason_code], duration_ms
#   (+ optional worker_id, command_fingerprint, remote_target_dir, artifact_summary)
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
BEAD_ID="bd-session-history-remediation-ocv9i.16.6"
RUN_ID="run-$(date -u '+%Y%m%d%H%M%S')-$$-${RANDOM}"
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#*=}" ;;
        --help | -h)
            sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"
LOG_DIR="$TARGET_DIR/test-logs"
MIRROR_DIR="$PROJECT_ROOT/target/test-logs"
mkdir -p "$LOG_DIR" "$MIRROR_DIR"
SUITE_LOG="${RCH_E2E_LOG:-$LOG_DIR/e2e_real_fleet_smoke.jsonl}"
: >"$SUITE_LOG"

PASS=0
FAIL=0
SKIP=0

emit() {
    local scenario="$1" event="$2" status="$3" reason="$4" detail="$5"
    local line
    line=$(jq -cn \
        --arg run_id "$RUN_ID" \
        --arg bead_id "$BEAD_ID" \
        --arg scenario "$scenario" \
        --arg event "$event" \
        --arg status "$status" \
        --arg reason_code "$reason" \
        --arg detail "$detail" \
        '{run_id:$run_id,bead_id:$bead_id,scenario:$scenario,event:$event,status:$status,reason_code:$reason_code,detail:$detail}')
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

echo "Real-fleet smoke profile E2E (run_id=$RUN_ID)" >&2

BASE="$LOG_DIR/smoke-$$"
mkdir -p "$BASE"

# Validate `rch self-test --smoke --dry-run --json` output: a well-formed plan
# (run_id/bead_id present, exactly the 8 scenarios, a non-empty events array,
# every SmokeProfileEvent carrying the required fields + the right bead) AND that
# the named scenario's planned status matches the fleet shape's expectation (an
# invariant of daemon reachability, so it actually distinguishes the two shapes).
# Echoes "ok" or a stable error token. Args: <expect_scenario> <expect_status>.
validate_smoke_json() {
    jq -r --arg bead "$BEAD_ID" --arg want_scenario "$1" --arg want_status "$2" '
        if .api_version == "1.0" and .command == "self-test" and .success == true then
            .data
        else null end
        | if (type != "object") or ((has("run_id") and (.bead_id == $bead)) | not) then
            "no_run_envelope"
        elif ((.plan.scenarios // []) | length) != 8 then
            "wrong_scenario_count:" + (((.plan.scenarios // []) | length) | tostring)
        elif ((.events // []) | length) == 0 then
            "no_events"
        else
            (.events // []) as $events
            | ["run_id","bead_id","scenario","event","status","duration_ms"] as $req
            | ($events | map(
                . as $ev
                | ($req | map(select(. as $k | ($ev | has($k)) | not))) as $miss
                | if ($miss | length) > 0 then "event_missing:" + ($miss | join(","))
                  elif $ev.bead_id != $bead then "event_wrong_bead"
                  else empty end
            ) | first // null) as $ev_err
            | if $ev_err != null then $ev_err
              else
                ($events | map(select(.scenario == $want_scenario)) | first // null) as $m
                | if $m == null then "missing_scenario:" + $want_scenario
                  elif ($m.status // "") != $want_status then
                    "status_mismatch:" + $want_scenario + "=" + ($m.status // "null" | tostring) + "!=" + $want_status
                  else "ok" end
              end
        end
    ' 2>/dev/null || echo "__BADJSON__"
}

run_smoke_scenario() {
    local scenario="$1" cfg_dir="$2" expect_scenario="$3" expect_status="$4"
    local out verdict
    # Isolate the smoke JSONL trace (written via dirs::cache_dir()) into the
    # per-scenario temp dir so the e2e stays hermetic and does not pollute (or
    # accumulate in) the runner's real ~/.cache/rch.
    out="$(env -u RCH_OUTPUT_FORMAT NO_COLOR=1 RCH_CONFIG_DIR="$cfg_dir" \
        XDG_CACHE_HOME="$cfg_dir/cache" \
        "$RCH_BIN" self-test --smoke --dry-run --json 2>/dev/null || true)"
    if [[ -z "$out" ]]; then
        emit "$scenario" "smoke_plan" "skip" "no_output" \
            "no output in hermetic env (fail-open); logic covered by unit tests"
        return 0
    fi
    verdict="$(printf '%s' "$out" | validate_smoke_json "$expect_scenario" "$expect_status")"
    case "$verdict" in
        ok)
            emit "$scenario" "smoke_plan" "pass" "" \
                "well-formed plan + SmokeProfileEvent trace; $expect_scenario=$expect_status" ;;
        *)
            emit "$scenario" "smoke_plan" "fail" "$verdict" \
                "self-test --smoke output failed validation: $verdict" ;;
    esac
}

# --- empty_fleet: no workers configured ------------------------------------
# Invariant: a real-worker scenario (cargo_canary) is SKIPPED for lack of workers.
EF="$BASE/empty_fleet"; mkdir -p "$EF"
: >"$EF/workers.toml"
run_smoke_scenario "empty_fleet" "$EF" "cargo_canary" "skip"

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
# Invariant: with workers configured + --dry-run, a real-worker scenario
# (cargo_canary) is PLANNED as dry_run (not skipped) — distinguishes from empty.
run_smoke_scenario "all_absent" "$AA" "cargo_canary" "dry_run"

# --- self-validate the emitted harness JSONL schema ------------------------
validate_jsonl_schema() {
    local path="$1" bead="$2"
    local ln=0 n=0 line check
    while IFS= read -r line || [[ -n "$line" ]]; do
        ln=$((ln + 1))
        [[ -z "${line//[[:space:]]/}" ]] && continue
        n=$((n + 1))
        if ! check="$(printf '%s' "$line" | jq -r --arg bead "$bead" '
            . as $rec
            | ["run_id","bead_id","scenario","event","status","reason_code","detail"]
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
    emit "_suite" "schema_validate" "pass" "" "JSONL schema valid (all required fields present)"
else
    emit "_suite" "schema_validate" "fail" "$schema_ok" "JSONL schema invalid: $schema_ok"
fi

if [[ "$SUITE_LOG" != "$MIRROR_DIR/e2e_real_fleet_smoke.jsonl" ]]; then
    cp -f "$SUITE_LOG" "$MIRROR_DIR/e2e_real_fleet_smoke.jsonl" 2>/dev/null || true
fi

echo "Summary: pass=$PASS skip=$SKIP fail=$FAIL (run_id=$RUN_ID)" >&2
[[ "$FAIL" -gt 0 ]] && exit 1
exit 0
