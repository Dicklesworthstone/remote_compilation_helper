#!/usr/bin/env bash
# e2e_self_test_full.sh - Wrap the 5 self-test E2E scenarios + emit JSONL.
set -euo pipefail

case "${1:-}" in
  -h|--help)
    cat <<'HELP'
e2e_self_test_full.sh - Run the 5 self-test E2E scenarios with JSONL logging.

Usage:
  scripts/e2e_self_test_full.sh [--help]

Scenarios (each is a #[tokio::test] in rchd/tests/e2e_self_test.rs):
  test_binary_hash_computation_e2e         Local-only; runs anywhere.
  test_code_change_produces_different_hash Local-only; runs anywhere.
  test_remote_compilation_verification_e2e Skipped without RCH_E2E_WORKER_HOST.
  test_verify_compilation_on_worker_e2e    Skipped without RCH_E2E_WORKER_HOST. (br-0r1pg)
  test_complete_self_test_workflow_e2e     8-step orchestration. (br-0r1pg)

Environment:
  RCH_E2E_LOG          Override the JSONL log path.
  RCH_E2E_WORKER_HOST  Real worker hostname; remote scenarios run when set.
  RCH_E2E_WORKER_USER  SSH user for the worker (default: $USER).
  RCH_E2E_WORKER_KEY   SSH private key path (default: ~/.ssh/id_rsa).

Output:
  - Stdout: one human line per scenario + "==== TOTAL: PASS=N FAIL=M ===="
  - JSONL log: per-scenario {ts, run_id, test, phase, event, status, detail}.
  - Test log: cargo output goes to <log>.cargo.log so the JSONL stays valid JSON.

Exit codes:
  0  all run scenarios passed (skipped scenarios don't fail the run)
  1  one or more run scenarios failed
HELP
    exit 0 ;;
esac

LOG_FILE=${RCH_E2E_LOG:-/tmp/rch_e2e_self_test_full_$(date -u +%Y%m%dT%H%M%SZ).jsonl}
TEST_LOG=${LOG_FILE%.jsonl}.cargo.log
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)-$$
PROJECT_ROOT=$(git rev-parse --show-toplevel)
PASS=0
FAIL=0
SKIPPED=0

command -v jq >/dev/null 2>&1 || { echo "jq is required by $0" >&2; exit 2; }

emit() {
    local phase="$1" event="$2" status="$3" detail="${4:-}"
    jq -cn \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg run_id "$RUN_ID" \
        --arg phase "$phase" \
        --arg event "$event" \
        --arg status "$status" \
        --arg detail "$detail" \
        '{ts:$ts,run_id:$run_id,test:"e2e_self_test_full",phase:$phase,event:$event,status:$status,detail:$detail}' \
        >>"$LOG_FILE"
    echo "[$(date +%H:%M:%S)] [$status] $phase: $event ${detail:+- $detail}"
}

emit setup begin INFO "log=$LOG_FILE test_log=$TEST_LOG"

if [ -z "${RCH_E2E_WORKER_HOST:-}" ]; then
    emit setup no_worker_env INFO "RCH_E2E_WORKER_HOST not set; remote scenarios will skip themselves"
fi

# Run each named scenario individually so per-test JSONL telemetry is captured.
SCENARIOS=(
    test_binary_hash_computation_e2e
    test_code_change_produces_different_hash
    test_remote_compilation_verification_e2e
    test_verify_compilation_on_worker_e2e
    test_complete_self_test_workflow_e2e
)

for scenario in "${SCENARIOS[@]}"; do
    emit "$scenario" begin INFO
    START_NS=$(date +%s%N)
    START_LINE=$(wc -l <"$TEST_LOG" 2>/dev/null || echo 0)
    if (cd "$PROJECT_ROOT" && cargo test -p rchd --test e2e_self_test "$scenario" -- --exact --nocapture) >>"$TEST_LOG" 2>&1; then
        PASS=$((PASS + 1))
        # Detect SKIP only in this scenario's newly-appended cargo output.
        if tail -n +"$((START_LINE + 1))" "$TEST_LOG" \
            | grep -q "SKIP:.*$scenario\|SKIP: RCH_E2E_WORKER_HOST"; then
            SKIPPED=$((SKIPPED + 1))
            emit "$scenario" finished SKIP "no real worker configured"
        else
            emit "$scenario" finished PASS
        fi
    else
        FAIL=$((FAIL + 1))
        emit "$scenario" finished FAIL
    fi
    END_NS=$(date +%s%N)
    DUR_MS=$(((END_NS - START_NS) / 1000000))
    emit "$scenario" duration INFO "ms=$DUR_MS"
done

emit summary "done" "INFO" "pass=$PASS fail=$FAIL skipped_subset=$SKIPPED"
echo "==== TOTAL: PASS=$PASS FAIL=$FAIL (subset SKIPPED for missing real worker: $SKIPPED) ===="
[ "$FAIL" -eq 0 ] || exit 1
