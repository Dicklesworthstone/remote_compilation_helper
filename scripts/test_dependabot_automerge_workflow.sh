#!/usr/bin/env bash
#
# test_dependabot_automerge_workflow.sh - Retired GitHub Actions check
#
# GitHub Actions workflows (including dependabot-automerge.yml) are retired in
# this repository; CI, verification, and releases run locally, via RCH workers,
# and via /dsr exclusively (see AGENTS.md). Retained as an explicit skip stub
# per RULE 1 (no file deletion without explicit operator approval).
#
# Exit codes:
#   4 - Test skipped (GitHub Actions retired)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "$SCRIPT_DIR/test_lib.sh" ]]; then
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/test_lib.sh"
    init_test_log "test_dependabot_automerge_workflow"
else
    test_skip() { echo "[TEST] SKIP: $1"; exit 4; }
fi

test_skip "GitHub Actions workflows are retired; RCH uses /dsr exclusively"
