#!/usr/bin/env bash
# bd-zbtgb: `rch admit --job` preflight — CLI end-to-end proof.
#
# The unit tests prove the preflight DECISION. They cannot prove the CLI is
# wired to it: a `--job` flag that never reaches `as_job()`, or a
# `--require-tool` that is parsed and dropped, would leave every unit test
# green while the command answered the opposite of the truth. So this drives
# the real binary and reads its JSON envelope.
#
# It is read-only by construction — `rch admit` syncs nothing and reserves
# nothing — so it is safe to run against a live fleet.
#
#   rch exec --job --result-dir zbtgb-proof -- ./scripts/e2e_bd-zbtgb.sh
set -euo pipefail

OUT=${1:-zbtgb-proof}
mkdir -p "$OUT"
log() { printf '%s\n' "$*" >&2; }
command -v jq >/dev/null 2>&1 || { log "jq is required by $0"; exit 2; }

cargo build -q -p rch --bin rch
RCH=$(cargo metadata --no-deps --format-version 1 | jq -r '.target_directory')/debug/rch
[ -x "$RCH" ] || { log "rch not built at $RCH"; exit 2; }
log "binary: $RCH"

run() { # label -- args...
  local label=$1; shift 2
  # `--json`, not RCH_JSON=1: the env var is documented as forcing machine
  # output but does not (bd-e92eh), and this script must test admit, not that
  # bug.
  "$RCH" admit --json "$@" >"$OUT/$label.json" 2>"$OUT/$label.stderr" || {
    log "FAIL: admit $* exited nonzero"; cat "$OUT/$label.stderr" >&2; exit 3;
  }
}

# A non-compilation workload: compilation preflight says local, job preflight
# must say offload. That difference IS the feature.
run compile-view -- -- ./run_shards.sh --shard 3
run job-view -- --job -- ./run_shards.sh --shard 3
run job-tools -- --job --require-tool clang --require-tool ld.lld -- ./run_shards.sh
run job-compile -- --job -- cargo test --workspace

jq -e '
  .success == true
  and .data.is_compilation == false
  and .data.base_recommendation == "local"
  and ((.data.job_mode // false) == false)
' "$OUT/compile-view.json" >/dev/null || {
  log "FAIL: compile-view contract violated:"
  cat "$OUT/compile-view.json" >&2
  exit 4
}
printf 'non-job view: recommendation=%s\n' "$(jq -r '.data.base_recommendation' "$OUT/compile-view.json")"

jq -e '
  .success == true
  and .data.job_mode == true
  and .data.base_recommendation == "offload"
  and .data.is_compilation == false
' "$OUT/job-view.json" >/dev/null || {
  log "FAIL: job-view contract violated:"
  cat "$OUT/job-view.json" >&2
  exit 4
}
printf 'job view: recommendation=%s (classifier bypassed)\n' "$(jq -r '.data.base_recommendation' "$OUT/job-view.json")"

jq -e '
  .success == true
  and .data.required.needs_tools == ["clang", "ld.lld"]
' "$OUT/job-tools.json" >/dev/null || {
  log "FAIL: job-tools contract violated:"
  cat "$OUT/job-tools.json" >&2
  exit 4
}
printf 'required tools reached the preflight: %s\n' "$(jq -c '.data.required.needs_tools' "$OUT/job-tools.json")"

jq -e '
  .success == true
  and .data.is_compilation == true
  and .data.family == "cargo_test"
  and .data.base_recommendation == "offload"
' "$OUT/job-compile.json" >/dev/null || {
  log "FAIL: job-compile contract violated:"
  cat "$OUT/job-compile.json" >&2
  exit 4
}
echo "a compilation passed to --job keeps its family visible"

log "PASS: rch admit --job is wired to the job-mode preflight"
