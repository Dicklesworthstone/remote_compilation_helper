#!/usr/bin/env bash
# bd-ceewf: verified named-tool probes — worker-side end-to-end proof.
#
# The unit tests prove the DECISIONS (which declarations are accepted, which
# workers are admissible). They cannot prove that the real `rch-wkr` binary,
# built and run on a real worker, actually executes an operator-declared argv
# and reports the outcome in its capabilities JSON. That is what this checks:
#
#   1. builds rch-wkr on the worker,
#   2. runs `rch-wkr capabilities` with NO --tool-probe and asserts the JSON is
#      unchanged in shape (the compatibility property: a worker that declares
#      no tools behaves exactly as before),
#   3. runs it with declarations that must succeed, must fail, and cannot be
#      run at all, and asserts each lands in the right list,
#   4. asserts a malformed declaration is WARNED about and never counted as a
#      verified tool (the gate must not open on a broken payload).
#
# Run it on a worker, not the dispatcher:
#   rch exec --job --result-dir ceewf-proof -- ./scripts/e2e_bd-ceewf.sh
set -euo pipefail

OUT=${1:-ceewf-proof}
mkdir -p "$OUT"
log() { printf '%s\n' "$*" >&2; }
command -v jq >/dev/null 2>&1 || { log "jq is required by $0"; exit 2; }

cargo build -q -p rch-wkr --bin rch-wkr
WKR=$(cargo metadata --no-deps --format-version 1 | jq -r '.target_directory')/debug/rch-wkr
[ -x "$WKR" ] || { log "rch-wkr not built at $WKR"; exit 2; }
log "worker binary: $WKR"

# ---- 1. no declarations: the tool fact lists must be absent entirely -------
"$WKR" capabilities >"$OUT/caps-bare.json" 2>"$OUT/caps-bare.stderr"
jq -e '
  (has("tools_present") | not)
  and (has("tools_absent") | not)
  and ((.rustc_version | type == "string") and (.rustc_version | length > 0))
' "$OUT/caps-bare.json" >/dev/null || {
  log "FAIL: bare capabilities contract violated:"
  cat "$OUT/caps-bare.json" >&2
  exit 4
}
echo "bare capabilities unchanged (no tool facts, ordinary facts intact)"

# ---- 2. declarations: exit status decides ---------------------------------
# `true` succeeds and prints nothing; `false` exists and exits 1; the third
# binary does not exist. None of the three could be classified by its output.
"$WKR" capabilities --tool-probe '[
  {"name":"present","command":["true"]},
  {"name":"failing","command":["false"]},
  {"name":"missing","command":["rch-no-such-binary-9f3a"]}
]' >"$OUT/caps-tools.json" 2>"$OUT/caps-tools.stderr"
jq -e '
  ((.tools_present // []) == ["present"])
  and ((.tools_absent // []) == ["failing", "missing"])
  and ((.rustc_version | type == "string") and (.rustc_version | length > 0))
' "$OUT/caps-tools.json" >/dev/null || {
  log "FAIL: declared tool probes contract violated:"
  cat "$OUT/caps-tools.json" >&2
  exit 4
}
printf 'verified=%s failed=%s\n' \
  "$(jq -c '.tools_present // []' "$OUT/caps-tools.json")" \
  "$(jq -c '.tools_absent // []' "$OUT/caps-tools.json")"

# ---- 3. a malformed declaration warns and verifies nothing ----------------
"$WKR" capabilities --tool-probe '[{"name":"bad name","command":["true"]}]' \
  >"$OUT/caps-bad.json" 2>"$OUT/caps-bad.stderr"
jq -e '
  (.tools_present == null or .tools_present == [])
  and (((.probe_warnings // []) | map(select(type == "string" and contains("ignored tool declaration"))) | length) > 0)
' "$OUT/caps-bad.json" >/dev/null || {
  log "FAIL: malformed declaration contract violated:"
  cat "$OUT/caps-bad.json" >&2
  exit 4
}
printf 'malformed declaration warned: %s\n' \
  "$(jq -c '[(.probe_warnings // [])[] | select(contains("ignored"))]' "$OUT/caps-bad.json")"

log "PASS: rch-wkr executes declared probes and reports them by exit status"
