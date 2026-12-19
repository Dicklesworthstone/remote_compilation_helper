#!/bin/sh
# End-to-end verification of the FrankenOS UCR-39 / §26.6 exported RCH/RABS
# action, admission, and recovery contract boundary (bd-fos-ucr-39-e7p).
#
# Runs:
#   1. Dependency-closure check on rabs-protocol (must have zero runtime deps).
#   2. Focused unit tests and reproducible consumer fixture through the
#      exported rabs-protocol::action_contract boundary (with independent
#      expected results and failing controls).
#   3. Standalone CAS dependency and native link checks, then both real engines.
#   4. Real-peer ATP compatibility vector test in rabs-asupersync.
#
# POSIX sh + Cargo. The consumer needs nm on the build host (RULE 0.75).
# Honors RCH_EXEC_PREFIX (for example "rch exec --") when offloading Cargo.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT" || exit 1

REVISION=$(git rev-parse --short=12 HEAD 2>/dev/null || printf 'unknown')
HOST_TARGET=$(rustc -vV | awk '/^host:/ { print $2 }')
CARGO_CMD="${RCH_EXEC_PREFIX:-}"

run_cargo() {
    if [ -n "$CARGO_CMD" ]; then
        # shellcheck disable=SC2086
        env $CARGO_CMD cargo "$@"
    else
        cargo "$@"
    fi
}

printf '=== UCR-39 Contract E2E Verification ===\n'
printf 'revision=%s\n' "$REVISION"
printf 'target=%s\n' "$HOST_TARGET"
printf 'features=default + rabs-cas/fsqlite for storage comparison\n'

# 1. Dependency closure check: rabs-protocol must have zero runtime dependencies.
TREE_OUT=$(cargo tree -p rabs-protocol --edges normal --depth 2)
TREE_LINES=$(printf '%s\n' "$TREE_OUT" | wc -l | tr -d ' ')
if [ "$TREE_LINES" -ne 1 ]; then
    printf 'FAIL: rabs-protocol dependency closure is not empty:\n%s\n' "$TREE_OUT" >&2
    exit 1
fi
printf 'dependency_closure=clean (1 node: %s)\n' "$TREE_OUT"

# 2. Focused unit, boundary, direction, budget, golden, and consumer fixture tests.
CONSUMER_OUT=$(run_cargo test -p rabs-protocol --lib --test boundary --test dependency_direction --test dependency_budget --test wire_goldens --test ucr39_action_contract -- --nocapture 2>&1) || {
    result=$?
    printf '%s\n' "$CONSUMER_OUT" >&2
    exit "$result"
}
printf '%s\n' "$CONSUMER_OUT"

QUAL_LINE=$(printf '%s\n' "$CONSUMER_OUT" | tr -d '\r' | grep '^UCR39_QUALIFICATION ' | tail -n 1 || true)
if [ -z "$QUAL_LINE" ]; then
    printf 'FAIL: missing UCR39_QUALIFICATION summary line from consumer fixture\n' >&2
    exit 1
fi
EXPECTED_QUAL="UCR39_QUALIFICATION contract=rch-rabs.action-admission-recovery version=1 passed=7 failed=0 unrun=0 failing_controls=3 first_divergence=none fixture_digest=818124634c1001ad"
if [ "$QUAL_LINE" != "$EXPECTED_QUAL" ]; then
    printf 'FAIL: qualification summary mismatch\nexpected: %s\nobserved: %s\n' "$EXPECTED_QUAL" "$QUAL_LINE" >&2
    exit 1
fi

# 3. Inspect the deployment graph separately. The comparison build below
# deliberately links the reference engine. Its graph cannot prove isolation.
check_cas_tree() {
    CAS_TREE=$(cargo tree --edges normal,build --prefix none "$@")
    if ! printf '%s\n' "$CAS_TREE" | grep -Eq '^fsqlite v' ||
        printf '%s\n' "$CAS_TREE" | grep -Eq '^(rusqlite|libsqlite3-sys|tokio) v'; then
        printf 'FAIL: expected FrankenSQLite without C SQLite or Tokio in normal and build dependencies\n%s\n' "$CAS_TREE" >&2
        exit 1
    fi
}
CAS_APP=rabs-cas/tests/fixtures/ucr39_consumer/Cargo.toml
check_cas_tree --locked -p rabs-cas --no-default-features --features fsqlite
check_cas_tree --manifest-path "$CAS_APP"
printf 'cas_dependency_closure=fsqlite-only (workspace and consumer, normal,build)\n'
run_cargo run --manifest-path "$CAS_APP"
run_cargo run --manifest-path "$CAS_APP" --features reference
run_cargo test --locked -p rabs-cas --features fsqlite --test ucr39_storage_provider

# 4. Real-peer ATP codec compatibility tests.
run_cargo test -p rabs-asupersync --test ucr39_atp_peer_vectors

printf '=== UCR-39 Qualification Summary ===\n'
printf '%s\n' "$QUAL_LINE"
printf 'replay_command=scripts/e2e_ucr39_contract.sh\n'
printf 'PASS\n'
