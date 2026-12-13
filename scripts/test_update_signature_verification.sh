#!/usr/bin/env bash
# test_update_signature_verification.sh - verify signature-verification
# test coverage matches bd-2bwc's 4 sub-criteria.
set -euo pipefail

case "${1:-}" in
  -h|--help)
    cat <<'HELP'
test_update_signature_verification.sh - verify update-system signature-test coverage.

Usage:
  scripts/test_update_signature_verification.sh [--help]

What it checks (each assertion -> one PASS/FAIL line):
  published_key/matches_updater           Published minisign key matches the updater's trust root.
  run/cargo_test                          All update::verify tests, including minisign, pass.
  run/install_authorization              Unsigned updates cannot reach installation by default.
  coverage/valid                          >=1 test covers valid-signature acceptance.
  coverage/invalid                        >=1 test covers invalid-signature rejection.
  coverage/missing                        >=1 test covers missing-signature handling.
  coverage/key_rotation                   >=1 test covers key-rotation (regex anchor).
  anchor_check/pattern_starts_with_caret  RCH_RELEASE_IDENTITY_PATTERN starts with ^.
  anchor_check/pattern_ends_with_dollar   ...and ends with .*$ (substring-attack defense).

Environment:
  RCH_E2E_LOG  Override the JSONL log path.

Output:
  - Stdout: one human line per assertion + "==== TOTAL: PASS=N FAIL=M ===="
  - JSONL log: per-assertion {ts, run_id, test, phase, event, status, detail}.
  - Test log: cargo output goes to <log>.cargo.log so the JSONL stays valid JSON.

Exit codes:
  0  all assertions passed
  1  one or more assertions failed

Filed under completion-debt bead remote_compilation_helper-6uuy2 (post-hoc verification of bd-2bwc).
HELP
    exit 0 ;;
esac

LOG_FILE=${RCH_E2E_LOG:-/tmp/rch_e2e_update_sig_$(date -u +%Y%m%dT%H%M%SZ).jsonl}
TEST_LOG=${LOG_FILE%.jsonl}.cargo.log
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)-$$
PROJECT_ROOT=$(git rev-parse --show-toplevel)
PASS=0
FAIL=0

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
        '{ts:$ts,run_id:$run_id,test:"e2e_update_signature_verification",phase:$phase,event:$event,status:$status,detail:$detail}' \
        >>"$LOG_FILE"
    echo "[$(date +%H:%M:%S)] [$status] $phase: $event ${detail:+- $detail}"
}

emit setup begin INFO "log=$LOG_FILE test_log=$TEST_LOG root=$PROJECT_ROOT"

# The repository key is what external installers use; accepting it as a valid
# minisign key is insufficient if it differs from the updater's pinned signer.
# Check the exact payload and little-endian key id, not just its comment (#89).
if (
    set -euo pipefail
    pub_file="$PROJECT_ROOT/.github/rch-minisign.pub"
    verify_file="$PROJECT_ROOT/rch/src/update/verify.rs"
    # Portable bash 3.2+ line reading (macOS lacks mapfile).
    doc=()
    while IFS= read -r line || [ -n "$line" ]; do
        doc+=("${line%$'\r'}")
    done < "$pub_file"
    [ "${#doc[@]}" -eq 2 ] || { echo "published key must contain one comment and one key" >&2; exit 1; }
    keys=()
    while IFS= read -r key; do
        [ -n "$key" ] && keys+=("$key")
    done < <(tr '\r\n' '  ' < "$verify_file" | grep -oE 'const[[:space:]]+RELEASE_MINISIGN_PUBLIC_KEY[[:space:]]*:[[:space:]]*&str[[:space:]]*=[[:space:]]*"[A-Za-z0-9+/=]+"[[:space:]]*;' | sed -nE 's/.*"([A-Za-z0-9+\/=]+)".*/\1/p')
    [ "${#keys[@]}" -eq 1 ] || { echo "updater must pin one unambiguous release key" >&2; exit 1; }
    # Strict base64 validation (matching Python base64.b64decode(..., validate=True)).
    b64_re='^[A-Za-z0-9+/]+={0,2}$'
    [[ "${doc[1]}" =~ $b64_re ]] && [ $(( ${#doc[1]} % 4 )) -eq 0 ] || { echo "published key is not valid strict base64" >&2; exit 1; }
    [[ "${keys[0]}" =~ $b64_re ]] && [ $(( ${#keys[0]} % 4 )) -eq 0 ] || { echo "pinned key is not valid strict base64" >&2; exit 1; }
    if printf 'QQ==' | base64 -d >/dev/null 2>&1; then
        b64_flag="-d"
    else
        b64_flag="-D"
    fi
    pub_hex=$(printf '%s' "${doc[1]}" | base64 "$b64_flag" | od -An -tx1 -v | tr -d '[:space:]')
    pin_hex=$(printf '%s' "${keys[0]}" | base64 "$b64_flag" | od -An -tx1 -v | tr -d '[:space:]')
    # 42 bytes = 84 hex chars; prefix "Ed" = 4564
    [ "${#pub_hex}" -eq 84 ] && [ "${pub_hex#4564}" != "$pub_hex" ] || { echo "invalid minisign public key" >&2; exit 1; }
    [ "$pub_hex" = "$pin_hex" ] || { echo "published minisign key differs from updater trust root" >&2; exit 1; }
    key_id=$(printf '%s' "${pub_hex:4:16}" | sed 's/../& /g' | awk '{ for (i = NF; i >= 1; i--) printf "%s", toupper($i) }')
    expected_comment="untrusted comment: minisign public key $key_id"
    [ "${doc[0]}" = "$expected_comment" ] || { echo "published key id mismatch" >&2; exit 1; }
    echo "Published release key matches updater: $key_id"
)
then
    PASS=$((PASS + 1))
    emit published_key matches_updater PASS
else
    FAIL=$((FAIL + 1))
    emit published_key matches_updater FAIL
fi

# 1. Run both signature implementations. The old ::tests filter silently
# excluded ::minisign_tests, which covers the actual release archive verifier.
emit run begin INFO "filter=update::verify::"
cd "$PROJECT_ROOT"
if cargo test -p rch --bin rch update::verify:: -- --nocapture >>"$TEST_LOG" 2>&1; then
    PASS=$((PASS + 1))
    emit run cargo_test PASS
else
    FAIL=$((FAIL + 1))
    emit run cargo_test FAIL
fi

# Missing signature metadata must not bypass a verifier by preventing it from
# running. Exercise the installation decision as well as cryptographic checks.
emit run begin INFO "filter=update::tests::update_verification_"
if cargo test -p rch --bin rch update::tests::update_verification_ -- --nocapture >>"$TEST_LOG" 2>&1; then
    PASS=$((PASS + 1))
    emit run install_authorization PASS
else
    FAIL=$((FAIL + 1))
    emit run install_authorization FAIL
fi

# 2. Verify each of the 4 sub-criteria has at least one named test
declare -A TEST_PATTERNS=(
    [valid]='integration_signature_verifies_with_real_cosign|test_rch_release_identity_pattern_accepts_canonical_url'
    [invalid]='test_signature_invalid_bundle_returns_err|test_rch_release_identity_pattern_rejects_substring_attacks'
    [missing]='test_signature_missing_bundle_yields_none'
    [key_rotation]='test_rch_release_identity_pattern_is_anchored|test_rch_release_identity_pattern_rejects_substring_attacks'
)

for sub in valid invalid missing key_rotation; do
    pattern="${TEST_PATTERNS[$sub]}"
    if rg -q "$pattern" "$PROJECT_ROOT/rch/src/update/verify.rs"; then
        PASS=$((PASS + 1))
        emit coverage "$sub" PASS "matched=$pattern"
    else
        FAIL=$((FAIL + 1))
        emit coverage "$sub" FAIL "no test matching: $pattern"
    fi
done

# 3. Verify the regex security anchor is correct (substring attacks must be rejected at runtime)
emit anchor_check begin INFO "regex anchored at ^...$"
if rg -q '"\^https://github\\.com' "$PROJECT_ROOT/rch/src/update/verify.rs"; then
    PASS=$((PASS + 1))
    emit anchor_check pattern_starts_with_caret PASS
else
    FAIL=$((FAIL + 1))
    emit anchor_check pattern_starts_with_caret FAIL
fi

if rg -qF '.*$"' "$PROJECT_ROOT/rch/src/update/verify.rs"; then
    PASS=$((PASS + 1))
    emit anchor_check pattern_ends_with_dollar PASS
else
    FAIL=$((FAIL + 1))
    emit anchor_check pattern_ends_with_dollar FAIL
fi

emit summary "done" "INFO" "pass=$PASS fail=$FAIL log=$LOG_FILE"
echo "==== TOTAL: PASS=$PASS FAIL=$FAIL ===="
[ "$FAIL" -eq 0 ] || exit 1
