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
here="$(cd "$(dirname "$0")" && pwd)"
repo="$here/../.."
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
target="$here/target"
dist="$here/pkg"
rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-unknown-unknown ||
  rustup target add wasm32-unknown-unknown --toolchain "$toolchain"
# engine/build.rs sets `unix` for the classifier and hook packages alone, so the classifier's two `cfg!(unix)` Go
# checks answer as the hook on a macOS or Linux dispatcher does. rustc denies setting a built-in cfg by default.
export RUSTFLAGS="${RUSTFLAGS:-} -A explicit_builtin_cfgs_in_flags"
mkdir -p "$dist"

# The RCH sources each package compiles, for the provenance line the page shows (site/src/facts.ts checks it against
# git on every site build, and stops when these sources have moved on).
sources() {
  case "$1" in
    classifier) echo rch-common/src/patterns.rs rch-common/src/ssh_utils.rs rch-common/src/cargo_args.rs \
      rch-common/src/config/env.rs rch-common/src/config/source.rs ;;
    # Not rch/src/hook.rs: the `hook` export follows a few of its functions but doesn't compile it, and site/src/facts.ts
    # guards those functions by their digest (HOOK_PATH_DIGEST), so the rest of hook.rs can change freely.
    hook) echo rch-common/src/patterns.rs rch-common/src/ssh_utils.rs rch-common/src/cargo_args.rs \
      rch-common/src/config/env.rs rch-common/src/config/source.rs rch-common/src/protocol.rs ;;
    catalog) echo rch-common/src/errors rch-common/src/incident.rs rch-common/src/schema_versions.rs \
      rch-common/src/redaction.rs rch-common/src/util.rs ;;
    rabs) echo rabs-key rabs-protocol rabs-cas/src/digest_set.rs ;;
    storm) echo rch-common/src/storm_control.rs rch-common/src/queue_contract.rs rch-common/src/job_identity.rs \
      rch-common/src/fleet_smoke_profile.rs rch-common/src/process_identity.rs ;;
  esac
}

names=(classifier hook catalog rabs storm)

# The provenance names a commit, so the sources must be that commit's: uncommitted changes stop the run before any
# package is built, unless ALLOW_DIRTY=1, which marks the commit "+dirty".
# shellcheck disable=SC2046
dirty="$(git -C "$repo" status --porcelain -- $(for name in "${names[@]}"; do sources "$name"; done))"
if [ -n "$dirty" ] && [ "${ALLOW_DIRTY:-}" != 1 ]; then
  echo "engine/build.sh: the packages' RCH sources have uncommitted changes; commit them, or set ALLOW_DIRTY=1:" >&2
  echo "$dirty" >&2
  exit 1
fi

# The engine's own code (src/, Cargo.toml, Cargo.lock, build.rs) as one digest: SHA-256 of `sha256sum`'s listing of
# those files in byte order. site/src/facts.ts recomputes it, so an engine edit without `bun run wasm` stops the build.
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
engine_code() (
  cd "$here"
  files="$(
    find src -type f -name '*.rs'
    for f in Cargo.toml Cargo.lock build.rs; do if [ -f "$f" ]; then echo "$f"; fi; done
  )"
  # shellcheck disable=SC2046
  sha256 $(echo "$files" | LC_ALL=C sort) | sha256 | cut -d' ' -f1
)
code="$(engine_code)"

if ! command -v wasm-opt >/dev/null 2>&1; then
  echo "engine/build.sh: wasm-opt not found; the packages are built without it, so they are larger (install binaryen)" >&2
fi

for name in "${names[@]}"; do
  # shellcheck disable=SC2046
  dirty="$(git -C "$repo" status --porcelain -- $(sources "$name"))"
  build=(cargo build --manifest-path "$here/Cargo.toml" --target-dir "$target" --release
    --target wasm32-unknown-unknown --no-default-features --features "$name")
  if command -v rch >/dev/null 2>&1; then
    # The wasm target is installed on this machine, not on the rch workers. rch builds a project
    # outside its canonical root on the local lane, so the build runs from a neutral directory.
    (cd "${TMPDIR:-/tmp}" && RUSTUP_TOOLCHAIN="$toolchain" rch exec -- "${build[@]}")
  else
    RUSTUP_TOOLCHAIN="$toolchain" "${build[@]}"
  fi
  wasm-bindgen --target web --out-dir "$dist" --out-name "$name" \
    "$target/wasm32-unknown-unknown/release/rch_site_engine.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --enable-mutable-globals "$dist/${name}_bg.wasm" -o "$dist/${name}_bg.wasm"
  fi
  # Which source the package was built from, for the page to say: "<commit>[+dirty] <date>", then the source paths,
  # then the engine code's digest. The classifier keeps its original file name.
  provenance="$dist/$name.source.txt"
  [ "$name" = classifier ] && provenance="$dist/source.txt"
  # shellcheck disable=SC2046
  line="$(git -C "$repo" log -1 --format='%H %cs' -- $(sources "$name"))"
  [ -n "$dirty" ] && line="${line/ /+dirty }"
  printf '%s\n%s\n%s\n' "$line" "$(sources "$name")" "$code" >"$provenance"
done
ls -l "$dist"
