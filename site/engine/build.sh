#!/usr/bin/env bash
# Build the engine: RCH's own code compiled to WebAssembly, then bound for the browser with
# wasm-bindgen, into engine/pkg/ where src/build.ts content-hashes it into the site. (Not dist/:
# rch's default transfer excludes skip dist/, and the tests import the engine on a worker too.)
#
# One package per Cargo feature, built one at a time (see Cargo.toml):
#   classifier  rch-common/src/patterns.rs, ssh_utils.rs, cargo_args.rs,  classify, keywords
#               config/env.rs, config/source.rs
#   hook        the classifier + rch-common/src/protocol.rs               classify, keywords, hook
#   catalog     rch-common/src/errors/, incident.rs and what they call     explain, codes, categories
#   rabs        rabs-key, rabs-protocol, rabs-cas/src/digest_set.rs       rabs_plan, rabs_key, rabs_why_miss
#   storm       rch-common/src/storm_control.rs and what it calls         storm
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$here/../.."
dist="$here/pkg"

# The RCH sources each package compiles or models, for the provenance line the page shows (site/src/facts.ts
# checks it against git on every site build, and stops when these sources have moved on).
sources() {
  case "$1" in
    classifier) echo rch-common/src/patterns.rs rch-common/src/ssh_utils.rs rch-common/src/cargo_args.rs \
      rch-common/src/config/env.rs rch-common/src/config/source.rs ;;
    # The browser models the shared policy with default configuration. rch-hook/tests/protocol.rs
    # compares its answers with the real hook's.
    hook) echo rch-common/src/patterns.rs rch-common/src/ssh_utils.rs rch-common/src/cargo_args.rs \
      rch-common/src/config/env.rs rch-common/src/config/source.rs rch-common/src/protocol.rs \
      rch-common/src/hook_decision.rs ;;
    catalog) echo rch-common/src/errors rch-common/src/incident.rs rch-common/src/schema_versions.rs \
      rch-common/src/redaction.rs rch-common/src/util.rs ;;
    rabs) echo rabs-key rabs-protocol rabs-cas/src/digest_set.rs ;;
    storm) echo rch-common/src/storm_control.rs rch-common/src/queue_contract.rs rch-common/src/job_identity.rs \
      rch-common/src/fleet_smoke_profile.rs rch-common/src/process_identity.rs ;;
  esac
}

names=(classifier hook catalog rabs storm)

# The engine's own code as one digest. site/src/facts.ts computes the same listing in byte order.
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
engine_code() (
  cd "$here"
  files="$(
    find src -type f -name '*.rs'
    echo Cargo.toml
    echo build.rs
    if [ -f Cargo.lock ] && [ "${1:-}" != skip-lock ]; then echo Cargo.lock; fi
  )"
  # shellcheck disable=SC2046
  sha256 $(echo "$files" | LC_ALL=C sort) | sha256 | cut -d' ' -f1
)

source_revision() {
  # shellcheck disable=SC2046
  git -C "$repo" log -1 --format='%H %cs' "$1" -- $(sources "$2")
}

# Bind and record the actual browser bytes, including any optimizer pass. The classifier
# keeps its original provenance file name. Write the record last so mixed files fail closed.
package_engine() {
  local name="$1" target="$2" line="$3" code="$4" wasm provenance js_sha wasm_sha
  wasm-bindgen --target web --out-dir "$target/glue" --out-name "$name" \
    "$target/wasm32-unknown-unknown/release/rch_site_engine.wasm"
  wasm="$target/glue/${name}_bg.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --enable-mutable-globals "$wasm" -o "$target/${name}_bg.wasm"
    wasm="$target/${name}_bg.wasm"
  fi
  js_sha="$(sha256 <"$target/glue/$name.js" | cut -d' ' -f1)"
  wasm_sha="$(sha256 <"$wasm" | cut -d' ' -f1)"
  cp "$target/glue/$name.js" "$target/glue/$name.d.ts" "$target/glue/${name}_bg.wasm.d.ts" "$wasm" "$dist/"
  provenance="$dist/$name.source.txt"
  [ "$name" = classifier ] && provenance="$dist/source.txt"
  printf '%s\n' "$line" "$(sources "$name")" "$code" "$js_sha" "$wasm_sha" >"$provenance"
}

# A staging job can source the packaging functions for separately admitted RCH builds.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

base="$(git -C "$repo" rev-parse --verify HEAD)"
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
if ! command -v rch >/dev/null 2>&1; then
  rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-unknown-unknown ||
    rustup target add wasm32-unknown-unknown --toolchain "$toolchain"
fi
mkdir -p "$dist"

# The provenance names a commit, so the sources must be that commit's: uncommitted changes stop the run before any
# package is built, unless ALLOW_DIRTY=1, which marks the commit "+dirty".
# shellcheck disable=SC2046
dirty="$(git -C "$repo" status --porcelain -- $(for name in "${names[@]}"; do sources "$name"; done))"
if [ -n "$dirty" ] && [ "${ALLOW_DIRTY:-}" != 1 ]; then
  echo "engine/build.sh: the packages' RCH sources have uncommitted changes; commit them, or set ALLOW_DIRTY=1:" >&2
  echo "$dirty" >&2
  exit 1
fi

if ! command -v wasm-opt >/dev/null 2>&1; then
  echo "engine/build.sh: wasm-opt not found; the packages are built without it, so they are larger (install binaryen)" >&2
fi

code="$(engine_code)"
for name in "${names[@]}"; do
  line="$(source_revision "$base" "$name")"
  # shellcheck disable=SC2046
  dirty="$(git -C "$repo" status --porcelain -- $(sources "$name"))"
  if [ -n "$dirty" ] && [ "${ALLOW_DIRTY:-}" != 1 ]; then
    echo "engine/build.sh: $name sources became dirty during the build" >&2
    exit 1
  fi
  # Every feature emits the same file name. Keep the results separate and run from the project
  # root so RCH can admit the source and return the actual wasm artifact to this checkout.
  target="$here/target/browser/$name"
  build=(cargo build --manifest-path site/engine/Cargo.toml --release
    --target wasm32-unknown-unknown --no-default-features --features "$name")
  # engine/build.rs sets unix only on packages that model a Unix hook. Pass the corresponding
  # compiler option through Cargo so a worker receives it too.
  if [ "$name" = classifier ] || [ "$name" = hook ]; then
    build+=(--config 'build.rustflags=["-A","explicit_builtin_cfgs_in_flags"]')
  fi
  if command -v rch >/dev/null 2>&1; then
    overlay=(--overlay-path site/engine/src --overlay-path site/engine/Cargo.toml --overlay-path site/engine/build.rs)
    if [ -f "$here/Cargo.lock" ]; then overlay+=(--overlay-path site/engine/Cargo.lock); fi
    if [ -n "$dirty" ]; then
      for path in $(sources "$name"); do overlay+=(--overlay-path "$path"); done
    fi
    (cd "$repo" && CARGO_TARGET_DIR="$target" rch exec --require-remote --base "$base" --clean-overlay "${overlay[@]}" -- "${build[@]}")
  else
    first_lock=false
    if [ ! -f "$here/Cargo.lock" ]; then first_lock=true; fi
    (cd "$repo" && CARGO_TARGET_DIR="$target" RUSTUP_TOOLCHAIN="$toolchain" "${build[@]}")
    # A first local Cargo invocation can create Cargo.lock. Check all the other inputs first.
    if [ "$first_lock" = true ] && [ "$code" = "$(engine_code skip-lock)" ]; then code="$(engine_code)"; fi
  fi
  # shellcheck disable=SC2046
  after="$(git -C "$repo" status --porcelain -- $(sources "$name"))"
  if [ "$line" != "$(source_revision HEAD "$name")" ] || [ "$after" != "$dirty" ] || [ "$code" != "$(engine_code)" ]; then
    echo "engine/build.sh: $name inputs moved during compilation; run bun run wasm again" >&2
    exit 1
  fi
  [ -n "$dirty" ] && line="${line/ /+dirty }"
  package_engine "$name" "$target" "$line" "$code"
done
ls -l "$dist"
