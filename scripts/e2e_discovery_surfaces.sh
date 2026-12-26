#!/usr/bin/env bash
#
# e2e_discovery_surfaces.sh — E2E runner for agent discovery surfaces
# (bd-session-history-remediation-ocv9i.13.4, bd-eh0nw.8).
#
# Drives the machine-readable discovery commands an agent is promised in the
# README — `rch capabilities --json`, `rch robot-docs guide --json`, and
# `rch --help-json <path>` — and verifies literal arguments through admit
# and exec. Each scenario emits one JSONL record keyed by bead id and
# command path.
#
#   run_id, bead_id, command_path, surface, status, reason_code, duration_ms, detail, evidence (admit/exec)
#
# Scenarios (no worker required):
#   capabilities      — reason_code_families (RCH-E/R/I) + policies present
#   robot_docs        — remediation_workflows covers the seven named workflows
#   help_json_*       — --help-json resolves each real nested command path
#   check             — readiness and process exit agree
#   literal_*         — compare admit and exec on an unclassified payload
#
# Exit codes (consumed by scripts/run_all_e2e.sh):
#   0  all scenarios pass
#   1  a scenario failed
#   4  skipped (rch binary or jq unavailable)
#
# Usage:
#   ./scripts/e2e_discovery_surfaces.sh [--run-id=ID]
#   RCH_E2E_RCH_BIN selects an exact client. RCH_E2E_PROBE_BIN adds the
#   prebuilt hello_world Rust sentinel with a nonzero exit and on-disk argv.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
export PROJECT_ROOT

E2E_SKIP_EXIT=4
BEAD_ID="bd-session-history-remediation-ocv9i.13.4"
RUN_ID="run-$(date -u '+%Y%m%d%H%M%S')-$$-${RANDOM}"
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#*=}" ;;
        --help | -h)
            sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"
LOG_DIR="$TARGET_DIR/test-logs"
MIRROR_DIR="$PROJECT_ROOT/target/test-logs"
mkdir -p "$LOG_DIR" "$MIRROR_DIR"
SUITE_LOG="${RCH_E2E_LOG:-$LOG_DIR/e2e_discovery_surfaces.jsonl}"
: >"$SUITE_LOG"

PASS=0
FAIL=0
SKIP=0

# Emit one JSONL record (canonical field order) plus human progress on stderr.
emit() {
    local command_path="$1" surface="$2" status="$3" reason="$4" dur="$5" detail="$6"
    local line
    line=$(jq -cn \
        --arg run_id "$RUN_ID" \
        --arg bead_id "${7:-$BEAD_ID}" \
        --arg command_path "$command_path" \
        --arg surface "$surface" \
        --arg status "$status" \
        --arg reason_code "$reason" \
        --arg dur "$dur" \
        --arg detail "$detail" \
        --argjson evidence "${8:-null}" \
        '{run_id:$run_id,bead_id:$bead_id,command_path:$command_path,surface:$surface,status:$status,reason_code:$reason_code,duration_ms:(if ($dur | test("^[0-9]+$")) then ($dur | tonumber) else 0 end),detail:$detail}
        + (if $evidence then {evidence:$evidence} else {} end)')
    printf '%s\n' "$line" >>"$SUITE_LOG"
    case "$status" in
        pass) PASS=$((PASS + 1)); printf '  [PASS] %-26s %s\n' "$surface" "$detail" >&2 ;;
        fail) FAIL=$((FAIL + 1)); printf '  [FAIL] %-26s %s\n' "$surface" "$detail" >&2 ;;
        skip) SKIP=$((SKIP + 1)); printf '  [SKIP] %-26s %s (%s)\n' "$surface" "$detail" "$reason" >&2 ;;
    esac
}

now_ms() {
    local ms seconds fraction
    # A clock adjustment between admission and execution can otherwise
    # make a phase negative. Linux exposes elapsed seconds and hundredths.
    if [[ -r /proc/uptime ]] && IFS='. ' read -r seconds fraction _ </proc/uptime; then
        printf '%s\n' "$((10#$seconds * 1000 + 10#$fraction * 10))"
        return
    fi
    ms=$(date +%s%3N)
    if [[ "$ms" =~ ^[0-9]+$ ]]; then printf '%s\n' "$ms"; else printf '%s000\n' "$(date +%s)"; fi
}

command -v jq >/dev/null 2>&1 || {
    echo "jq unavailable; skipping" >&2
    exit "$E2E_SKIP_EXIT"
}

RCH_BIN="${RCH_E2E_RCH_BIN:-}"
if [[ -n "$RCH_BIN" && ( "$RCH_BIN" != /* || ! -f "$RCH_BIN" || ! -x "$RCH_BIN" ) ]]; then
    echo "RCH_E2E_RCH_BIN must name an absolute executable file" >&2
    exit 1
fi
for cand in "$TARGET_DIR/release/rch" "$TARGET_DIR/debug/rch" "$PROJECT_ROOT/target/release/rch" "$PROJECT_ROOT/target/debug/rch"; do
    [[ -z "$RCH_BIN" ]] || break
    [[ -x "$cand" ]] && {
        RCH_BIN="$cand"
        break
    }
done
[[ -z "$RCH_BIN" ]] && command -v rch >/dev/null 2>&1 && RCH_BIN="$(command -v rch)"
[[ -z "$RCH_BIN" ]] && {
    echo "rch binary not built; skipping" >&2
    exit "$E2E_SKIP_EXIT"
}

echo "Discovery surfaces E2E (run_id=$RUN_ID)" >&2

# Slurp the entire reply. A correct prefix followed by another envelope
# cannot stand in for one response, even if the last one would pass.
discovery() {
    env -u RCH_OUTPUT_FORMAT -u TOON_DEFAULT_FORMAT NO_COLOR=1 "$RCH_BIN" "$@" 2>/dev/null
}

envelope() {
    jq -sce --arg command "$1" '
        select(length == 1) | .[0] |
        select(.command == $command and .success == true and (.data | type == "object"))
    ' 2>/dev/null
}

# --- capabilities: reason-code families + policies -------------------------
t0=$(now_ms)
json="$(discovery capabilities --json | envelope capabilities)" || json=""
dur=$(($(now_ms) - t0))
if [[ -n "$json" ]]; then
    verdict="$(printf '%s' "$json" | jq -r '
        (.data // {}) as $data
        | (($data.reason_code_families // []) | map(.family // empty)) as $fams
        | (($data.policies // []) | map(.id // empty)) as $pols
        | ((["RCH-E","RCH-R","RCH-I"] | all(. as $x | ($fams | index($x)) != null))
           and (["fail_open","force_remote","require_remote"] | all(. as $x | ($pols | index($x)) != null))) as $ok
        | (if $ok then "pass" else "fail" end),
          ("families=" + ($fams | join(",")) + " policies=" + ($pols | join(",")))
    ' 2>/dev/null || printf 'fail\nparse_error')"
    status="$(printf '%s' "$verdict" | sed -n '1p')"
    detail="$(printf '%s' "$verdict" | sed -n '2p')"
    if [[ "$status" == "pass" ]]; then
        emit "capabilities" "capabilities" "pass" "" "$dur" "$detail"
    else
        emit "capabilities" "capabilities" "fail" "missing_section" "$dur" "$detail"
    fi
else
    emit "capabilities" "capabilities" "fail" "invalid_response" "$dur" "expected one successful capabilities response"
fi

# --- robot-docs guide: remediation workflows -------------------------------
t0=$(now_ms)
json="$(discovery robot-docs guide --json | envelope "robot-docs guide")" || json=""
dur=$(($(now_ms) - t0))
if [[ -n "$json" ]]; then
    verdict="$(printf '%s' "$json" | jq -r '
        ((.data.remediation_workflows // []) | map(.id // empty)) as $ids
        | (["admit_before_proof","proof_mode","worker_bypass_rejoin","fleet_status",
            "force_resync","queue_attach_cancel","real_fleet_smoke"]
           | map(select(. as $x | ($ids | index($x)) == null))) as $missing
        | (if ($missing | length) == 0 then "pass" else "fail" end),
          (if ($missing | length) == 0 then "workflows=" + ($ids | join(","))
           else "missing=" + ($missing | join(",")) end)
    ' 2>/dev/null || printf 'fail\nparse_error')"
    status="$(printf '%s' "$verdict" | sed -n '1p')"
    detail="$(printf '%s' "$verdict" | sed -n '2p')"
    if [[ "$status" == "pass" ]]; then
        emit "robot-docs guide" "robot-docs" "pass" "" "$dur" "$detail"
    else
        emit "robot-docs guide" "robot-docs" "fail" "missing_workflow" "$dur" "$detail"
    fi
else
    emit "robot-docs guide" "robot-docs" "fail" "invalid_response" "$dur" "expected one successful robot-docs response"
fi

# --- --help-json: real nested command paths --------------------------------
check_help_json() {
    local leaf="$1"
    shift
    local path_label="${*}"
    local t0 dur got
    t0=$(now_ms)
    got="$(discovery --help-json "$@" | jq -ser '
        select(length == 1) | .[0] |
        select((.version | type == "string") and
               ([.arguments,.global_flags,.subcommands] | all(type == "array"))) |
        .name // empty
    ' 2>/dev/null)" || got=""
    dur=$(($(now_ms) - t0))
    if [[ "$got" == "$leaf" ]]; then
        emit "$path_label" "help-json" "pass" "" "$dur" "resolved leaf=$got"
    else
        emit "$path_label" "help-json" "fail" "leaf_mismatch" "$dur" "expected leaf=$leaf got=$got"
    fi
}

check_help_json "admit" "admit"
check_help_json "exec" "exec"
check_help_json "capabilities" "workers" "capabilities"
check_help_json "status" "fleet" "status"
check_help_json "self-test" "self-test"

# --- check: degraded and not_ready are valid answers with nonzero exits ----
t0=$(now_ms)
check_exit=0
json="$(discovery check --json)" || check_exit=$?
dur=$(($(now_ms) - t0))
if printf '%s' "$json" | envelope check | jq -e --argjson rc "$check_exit" '
    .data.exit_code == $rc and $rc <= 2 and .data.status == ["ready","degraded","not_ready"][$rc]
' >/dev/null; then
    emit "check" "check" "pass" "" "$dur" "readiness agrees with exit $check_exit"
else
    emit "check" "check" "fail" "invalid_response" "$dur" "expected one readiness response matching exit $check_exit"
fi

# --- Flags after -- belong to the payload, even when they request discovery.
# Keep the entire receipt and payload stream separate. Each invocation has
# its own home, socket and working directory, outside any project rules.
RCH_BIN="$(cd "$(dirname "$RCH_BIN")" && pwd)/$(basename "$RCH_BIN")"
PROBE_BIN="${RCH_E2E_PROBE_BIN:-}"
if [[ -n "$PROBE_BIN" && ( "$PROBE_BIN" != /* || ! -f "$PROBE_BIN" || ! -x "$PROBE_BIN" ) ]]; then
    echo "RCH_E2E_PROBE_BIN must name an absolute executable file" >&2
    exit 1
fi

sha256() {
    if command -v sha256sum >/dev/null; then sha256sum <"$1"; else shasum -a 256 <"$1"; fi | cut -d' ' -f1
}

client_sha=$(sha256 "$RCH_BIN")
printf_sha=$(sha256 /usr/bin/printf)
if [[ -n "$PROBE_BIN" ]]; then probe_sha=$(sha256 "$PROBE_BIN"); fi
artifacts=$(mktemp -d "${TMPDIR:-/tmp}/rch-discovery.XXXXXXXX")
artifacts=$(cd "$artifacts" && pwd)
echo "Command evidence: $artifacts (client sha256=$client_sha)" >&2

check_literal() {
    local mode=$1 force=$2 require=$3 program=/usr/bin/printf
    shift 3
    local dir nonce expected_exit=0 rc=0 preview_rc=0 start elapsed reason="" outcome
    local preview_end evidence marker program_sha preview_markers exec_markers
    local -a args=(--help-json --format toon "" "two words" --capabilities)
    # Isolate a successful discovery response with no execution. A stray
    # --help-json can mask that bug by producing an earlier parse error.
    if [[ "$mode" == *_local ]]; then args=(--capabilities); fi
    dir="$artifacts/$mode"
    mkdir "$dir"
    nonce=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    if [[ "$mode" == literal_* ]]; then
        program_sha=$printf_sha
        marker=$nonce
        args=('%s\n' "$nonce" "${args[@]}")
        printf '%s\n' "${args[@]:1}" >"$dir/expected"
    else
        program=$PROBE_BIN
        program_sha=$probe_sha
        marker="rch-probe $nonce"
        expected_exit=120
        args=(--rch-probe "$nonce" "$expected_exit" "${args[@]}")
        printf 'rch-probe %s\nrch-argv [%s]\n' "$nonce" \
            "$(jq -nr --args '$ARGS.positional | map(@json) | join(", ")' -- "${args[@]}")" >"$dir/expected"
    fi
    local -a client=(env -i "HOME=$dir" "XDG_RUNTIME_DIR=$dir" "TMPDIR=$dir"
        "RCH_SOCKET_PATH=$dir/unused.sock" PATH=/usr/bin:/bin NO_COLOR=1 RUST_LOG=off
        "RCH_REQUIRE_REMOTE=$require" "RCH_FORCE_REMOTE=$force" "$RCH_BIN" --no-self-healing --json)
    start=$(now_ms)
    (cd "$dir" && "${client[@]}" admit "$@" -- "$program" "${args[@]}") \
        >"$dir/preview" 2>"$dir/preview.stderr" || preview_rc=$?
    preview_end=$(now_ms)
    if [[ "$preview_rc" != 0 || -e "$dir/report-$nonce" ]] || grep -Fq "$nonce" "$dir/preview.stderr"; then
        reason=preview
    fi
    (cd "$dir" && "${client[@]}" exec "$@" -- "$program" "${args[@]}") \
        >"$dir/receipt" 2>"$dir/stderr" || rc=$?
    elapsed=$(($(now_ms) - start))
    # Count whole marker lines. The probe also echoes the nonce inside argv.
    preview_markers=$(grep -Fxc "$marker" "$dir/preview.stderr" || true)
    exec_markers=$(grep -Fxc "$marker" "$dir/stderr" || true)
    if [[ "$require" == 1 || $# -gt 0 ]]; then
        outcome=refused
        if [[ "$rc" != 1 || -e "$dir/report-$nonce" ]] || grep -Fq "$nonce" "$dir/stderr"; then
            reason=unexpected_start_or_exit
        fi
    else
        outcome=completed
        if [[ "$rc" != "$expected_exit" ]] || ! cmp -s "$dir/expected" "$dir/stderr"; then
            reason=payload_output_or_exit
        elif [[ "$mode" == probe_* ]] &&
             ! printf '%s\0' "${args[@]}" | cmp -s - "$dir/report-$nonce/argv"; then
            reason=payload_argv
        fi
    fi
    if ! jq -en --slurpfile p "$dir/preview" --slurpfile r "$dir/receipt" \
        --arg nonce "$nonce" --arg outcome "$outcome" --argjson rc "$rc" --arg mode "$mode" '
        ($p | length) == 1 and ($r | length) == 1 and
        ($p[0] | .success == true and .command == "admit") and
        ($p[0].data as $a | $r[0] |
          .command == $a.command and (.command | contains($nonce)) and
          .location == "local" and .outcome == $outcome and .admission == null and
          $a.is_compilation == false and $a.observation == "not_needed" and
          (($a.required.needs_tools // []) == (if $mode == "literal_tool" then ["cargo"] else [] end)) and
          (if $outcome == "refused" then
            $a.proof_policy == true and $a.recommendation == "defer" and
            .error_code == "RCH-E301" and .refusal.source == "classification" and
            .refusal.disposition == "permanent" and .refusal.local_wrapper_id == null and
            .refusal.command_started == false and .refusal.attempts == [] and .remote_exit_code == null
           else
            $a.proof_policy == false and $a.recommendation == "local" and
            .remote_exit_code == $rc and .refusal == null
           end))
    ' >/dev/null; then reason=preview_or_receipt; fi
    evidence=$(jq -cn --arg client "$client_sha" --arg program "$program_sha" --arg nonce "$nonce" \
        --argjson preview_markers "$preview_markers" --argjson exec_markers "$exec_markers" \
        --argjson preview_exit "$preview_rc" --argjson exit "$rc" \
        --argjson preview_ms "$((preview_end - start))" --argjson exec_ms "$((elapsed - preview_end + start))" \
        --arg preview "$(sha256 "$dir/preview")" --arg receipt "$(sha256 "$dir/receipt")" \
        --arg stderr "$(sha256 "$dir/stderr")" \
        '{client_sha256:$client,program_sha256:$program,nonce:$nonce,preview_exit:$preview_exit,exit:$exit,
          preview_start_markers:$preview_markers,exec_start_markers:$exec_markers,
          preview_ms:$preview_ms,exec_ms:$exec_ms,preview_sha256:$preview,receipt_sha256:$receipt,stderr_sha256:$stderr}')
    if [[ -z "$reason" ]]; then
        emit "admit exec" "$mode" pass "" "$elapsed" "$outcome exit=$rc" bd-eh0nw.8 "$evidence"
    else
        emit "admit exec" "$mode" fail "$reason" "$elapsed" "$reason exit=$rc" bd-eh0nw.8 "$evidence"
    fi
}

check_literal literal_local 0 0
check_literal literal_force 1 0
check_literal literal_require 0 1
check_literal literal_both 1 1
check_literal literal_flag 1 0 --require-remote
check_literal literal_tool 0 0 --require-tool cargo
if [[ -n "$PROBE_BIN" ]]; then
    check_literal probe_local 0 0
    check_literal probe_force 1 0
    check_literal probe_both 1 1
    check_literal probe_flag 1 0 --require-remote
fi

# run_all_e2e.sh already supplies its own private log path.
[[ -z "${RCH_E2E_LOG:-}" && "$SUITE_LOG" != "$MIRROR_DIR/e2e_discovery_surfaces.jsonl" ]] \
    && cp -f "$SUITE_LOG" "$MIRROR_DIR/e2e_discovery_surfaces.jsonl" 2>/dev/null || true

echo "Summary: pass=$PASS skip=$SKIP fail=$FAIL (run_id=$RUN_ID)" >&2
[[ "$FAIL" -gt 0 ]] && exit 1
exit 0
