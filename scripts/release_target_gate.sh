#!/usr/bin/env bash
#
# release_target_gate.sh — per-target build gate to run BEFORE `git tag` (bd-kvki4).
#
# The test gate runs on Linux x86_64 workers only. dsr strict mode builds every
# release target or nothing, so a target that does not compile is otherwise
# found only after the tag is pushed, and a pushed tag cannot move: v2.1.38's
# rch-wkr did not compile for aarch64-apple-darwin and the release had to become
# v2.1.39. This gate builds the four shipped binaries for all three release
# targets at the exact commit about to be tagged. Any FAIL is NO-GO.
#
#   scripts/release_target_gate.sh <commit> [--with-rabs] [--linux-builder HOST] [--skip-linux] [--skip-darwin]
# --with-rabs also builds and verifies the nine RABS tools on both Linux targets.
# Syft and DSR generate and check both source SBOMs at the selected commit.
#
# - Source is `git archive <commit>`: never the working tree, never a worktree.
# - darwin/arm64 (run this on the Mac release host): native build with the
#   pinned toolchain's real cargo (not the rch shim), target dir off the repo,
#   then `clippy -p rch-wkr --all-targets -D warnings`, because rch-wkr also runs
#   on Mac workers and its test code has rotted on macOS before.
# - linux/amd64 and linux/arm64: built on the dsr Linux builder (default ts1)
#   over ssh with cargo-zigbuild at the release glibc floor (2.28), like dsr.
# - Each binary that can run here prints --version, which must carry the
#   workspace version and the commit; the amd64 rch's glibc floor must be <= 2.28.
#
# Nothing is deleted. Each commit gets its own source dir under the gate roots
# (darwin: $RCH_GATE_DARWIN_ROOT, default /Users/Shared/rch-release-gate;
# Linux: ~/rch-release-gate on the builder); target dirs are shared and reused.
# Paste the PASS/FAIL summary into the release bead's go/no-go comment.

set -u

usage() {
    sed -n '3,28p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-2}"
}

commit=""
linux_builder="ts1"
skip_linux=0
skip_darwin=0
with_rabs=0
while [ $# -gt 0 ]; do
    case "$1" in
        --linux-builder) linux_builder=${2:?--linux-builder needs a host}; shift 2 ;;
        --skip-linux) skip_linux=1; shift ;;
        --skip-darwin) skip_darwin=1; shift ;;
        --with-rabs) with_rabs=1; shift ;;
        -h|--help) usage 0 ;;
        -*) echo "unknown option: $1" >&2; usage ;;
        *) [ -z "$commit" ] || usage; commit=$1; shift ;;
    esac
done
[ -n "$commit" ] || usage

repo=$(git rev-parse --show-toplevel) || exit 2
sha=$(git -C "$repo" rev-parse --verify "${commit}^{commit}") || exit 2
short=${sha:0:12}
version=$(git -C "$repo" show "$sha:Cargo.toml" |
    awk '/^\[workspace\.package\]/{p=1; next} /^\[/{p=0} p && /^version *=/{gsub(/[" ]/, "", $0); sub(/^version=/, ""); print; exit}')
channel=$(git -C "$repo" show "$sha:rust-toolchain.toml" | sed -n 's/^channel *= *"\(.*\)"/\1/p')
[ -n "$version" ] && [ -n "$channel" ] || { echo "cannot read version/toolchain at $short" >&2; exit 2; }
daemon_packages=(-p rchd -p rch-wkr)
results=()
status=0

record() { # target verdict detail
    results+=("$(printf '%-14s %-4s %s' "$1" "$2" "$3")")
    [ "$2" = PASS ] || status=1
}

# Scan one fresh archive before any compiler runs. Keep documents outside the
# input tree so the second format cannot include the first as a dependency.
gate_source_sbom() {
    local root=${RCH_GATE_DARWIN_ROOT:-/Users/Shared/rch-release-gate}
    local stage
    if ! mkdir -p "$root" || ! stage=$(mktemp -d "$root/sbom-$short.XXXXXXXX"); then
        record source/sbom FAIL "cannot create SBOM stage under $root"
        return
    fi
    if ! (set -o pipefail; mkdir "$stage/source" &&
        git -C "$repo" archive "$sha" | tar -x -C "$stage/source"); then
        record source/sbom FAIL "cannot archive $sha in $stage"
        return
    fi
    if ! SYFT_CHECK_FOR_APP_UPDATE=false syft scan "dir:$stage/source" \
        --source-name "remote_compilation_helper@$sha" --source-version "$version" \
        -o "spdx-json=$stage/sbom.spdx.json" -o "cyclonedx-json=$stage/sbom.cdx.json" ||
        ! dsr sbom verify "$stage/sbom.spdx.json" --format spdx ||
        ! dsr sbom verify "$stage/sbom.cdx.json" --format cyclonedx; then
        record source/sbom FAIL "source SBOM generation or verification failed in $stage"
        return
    fi
    # A syntactically valid, empty inventory passes document verification.
    # Require both the core and sidecar from this workspace in each format.
    if ! jq -es --arg version "$version" --arg source "remote_compilation_helper@$sha" '
        def has_crates:
            [.[] | select((.versionInfo // .version) == $version) | .name] |
            index("rch") != null and index("rabsd") != null;
        length == 2 and .[0].name == $source and
        .[1].metadata.component.name == $source and .[1].metadata.component.version == $version and
        (.[0].packages | has_crates) and (.[1].components | has_crates)
    ' "$stage/sbom.spdx.json" "$stage/sbom.cdx.json" >/dev/null; then
        record source/sbom FAIL "wrong source identity or missing rch/rabsd $version in $stage"
        return
    fi
    record source/sbom PASS "SPDX and CycloneDX for $sha in $stage"
}

# --version must name this release and this commit.
version_ok() { # binary
    local out
    out=$("$1" --version 2>&1) || return 1
    case "$out" in *"$version"*"$short"*) return 0 ;; *) return 1 ;; esac
}

gate_darwin() {
    if [ "$(uname -s)/$(uname -m)" != Darwin/arm64 ]; then
        record darwin/arm64 FAIL "must run on an arm64 Mac (this is $(uname -s)/$(uname -m))"
        return
    fi
    local root=${RCH_GATE_DARWIN_ROOT:-/Users/Shared/rch-release-gate}
    local src="$root/src-$short" log="$root/darwin-$short.log"
    local tc="$HOME/.rustup/toolchains/$channel-aarch64-apple-darwin"
    local cargo="$tc/bin/cargo-rch-real"
    [ -x "$cargo" ] || cargo="$tc/bin/cargo"
    [ -x "$tc/bin/rustc" ] || { record darwin/arm64 FAIL "toolchain $channel not installed"; return; }
    mkdir -p "$src" || { record darwin/arm64 FAIL "cannot create $src"; return; }
    (set -o pipefail; git -C "$repo" archive "$sha" | tar -x -C "$src") ||
        { record darwin/arm64 FAIL "git archive failed"; return; }
    echo "darwin/arm64: building $short in $src (log $log)"
    if ! (
        cd "$src" &&
            export PATH="$tc/bin:/usr/bin:/bin:/usr/sbin:/sbin" RUSTC="$tc/bin/rustc" \
                RUSTDOC="$tc/bin/rustdoc" RUSTUP_TOOLCHAIN="$channel-aarch64-apple-darwin" \
                CARGO_TARGET_DIR="$root/target" RCH_BUILD_SOURCE="$sha" CARGO_INCREMENTAL=0 &&
            { [ -n "${SDKROOT:-}" ] || SDKROOT=$(xcrun --show-sdk-path 2>/dev/null); } &&
            export SDKROOT &&
            nice -n 10 "$cargo" build --locked --profile wrapper-release -p rch &&
            nice -n 10 "$cargo" build --locked --profile hook-release -p rch-hook &&
            (set -o pipefail; "$cargo" tree --locked -p rch-hook --edges normal --prefix none --format '{p}' |
                awk '$1 == "rch-hook" { seen=1 } $1 == "tokio" || $1 == "rich_rust" { print; bad=1 }
                     END { exit (!seen || bad) }') &&
            nice -n 10 "$cargo" build --locked --profile daemon-release "${daemon_packages[@]}" &&
            nice -n 10 "$cargo" clippy --locked -p rch-wkr --all-targets -- -D warnings
    ) >"$log" 2>&1; then
        record darwin/arm64 FAIL "build or rch-wkr clippy failed: tail $log"
        return
    fi
    local bin profile
    for bin in rch rch-hook rchd rch-wkr; do
        profile=daemon-release
        case "$bin" in rch) profile=wrapper-release ;; rch-hook) profile=hook-release ;; esac
        version_ok "$root/target/$profile/$bin" ||
            { record darwin/arm64 FAIL "$bin --version lacks $version/$short"; return; }
    done
    [ "$(wc -c < "$root/target/hook-release/rch-hook")" -lt 1500000 ] ||
        { record darwin/arm64 FAIL "rch-hook must be smaller than 1500000 bytes"; return; }
    record darwin/arm64 PASS "4 binaries, split profiles, --version ok, rch-wkr clippy --all-targets clean"
}

gate_linux() {
    local host=$linux_builder
    echo "linux: building $short on $host (logs ~/rch-release-gate/*-$short-*.log there)"
    if ! (set -o pipefail; git -C "$repo" archive "$sha" |
        ssh -o ConnectTimeout=15 -o ServerAliveInterval=15 "$host" \
            "mkdir -p ~/rch-release-gate/src-$short && tar -x -C ~/rch-release-gate/src-$short"); then
        record linux/amd64 FAIL "cannot stage source on $host"
        record linux/arm64 FAIL "cannot stage source on $host"
        return
    fi
    local report
    report=$(ssh -o ConnectTimeout=15 -o ServerAliveInterval=15 "$host" \
        bash -s -- "$sha" "$short" "$channel" "$version" "$with_rabs" <<'REMOTE'
set -u
sha=$1 short=$2 channel=$3 version=$4 with_rabs=$5
root=$HOME/rch-release-gate
tc=$HOME/.rustup/toolchains/$channel-x86_64-unknown-linux-gnu
cargo=$tc/bin/cargo-rch-real
[ -x "$cargo" ] || cargo=$tc/bin/cargo
cd "$root/src-$short" || { echo "linux/amd64 FAIL no source"; echo "linux/arm64 FAIL no source"; exit 0; }
# Only the remote builder owns these builds. A Cargo subcommand may launch
# the pinned toolchain's shim via PATH even when we invoke cargo-rch-real.
export PATH="$tc/bin:/usr/local/bin:/usr/bin:/bin" RUSTC="$tc/bin/rustc" \
    RUSTUP_TOOLCHAIN="$channel-x86_64-unknown-linux-gnu" CARGO_TARGET_DIR="$root/target" \
    RCH_BUILD_SOURCE="$sha" CARGO_INCREMENTAL=0 \
    RCH_CARGO_WRAPPER_BYPASS=1 RCH_CARGO_WRAPPER_ORIGIN=rch
if ! pinned=$("$cargo" --version) || ! child=$(cargo --version) ||
    [[ "$pinned" != "cargo "* || "$child" != "$pinned" ]]; then
    echo "linux/amd64 FAIL PATH Cargo cannot run the pinned toolchain ($channel)"
    echo "linux/arm64 FAIL PATH Cargo cannot run the pinned toolchain ($channel)"
    exit 0
fi
for pair in linux/amd64:x86_64-unknown-linux-gnu linux/arm64:aarch64-unknown-linux-gnu; do
    name=${pair%%:*} triple=${pair#*:} log="$root/build-$short-$triple.log"
    if ! {
        nice -n 10 "$cargo" zigbuild --locked --profile wrapper-release --target "$triple.2.28" \
            -p rch &&
        nice -n 10 "$cargo" zigbuild --locked --profile hook-release --target "$triple.2.28" \
            -p rch-hook &&
        (set -o pipefail; "$cargo" tree --locked -p rch-hook --target "$triple" --edges normal --prefix none --format '{p}' |
            awk '$1 == "rch-hook" { seen=1 } $1 == "tokio" || $1 == "rich_rust" { print; bad=1 }
                 END { exit (!seen || bad) }') &&
        nice -n 10 "$cargo" zigbuild --locked --profile daemon-release --target "$triple.2.28" \
            -p rchd -p rch-wkr
    } >"$log" 2>&1; then
        echo "$name FAIL build failed: tail $log on the builder"
        continue
    fi
    bad=""
    for bin in rch rch-hook rchd rch-wkr; do
        profile=daemon-release
        case "$bin" in rch) profile=wrapper-release ;; rch-hook) profile=hook-release ;; esac
        out="$root/target/$triple/$profile"
        [ -x "$out/$bin" ] || { bad="$bin missing"; break; }
        if [ "$bin" = rch-hook ] && ! [ "$(wc -c < "$out/$bin")" -lt 1500000 ]; then
            bad="rch-hook must be smaller than 1500000 bytes"; break
        fi
        if [ "$triple" = x86_64-unknown-linux-gnu ]; then
            binary_version=$("$out/$bin" --version 2>&1) || { bad="$bin --version failed"; break; }
            case "$binary_version" in
                *"$version"*"$short"*) ;;
                *) bad="$bin --version lacks $version/$short"; break ;;
            esac
        else
            file -b "$out/$bin" | grep -q 'ARM aarch64' || { bad="$bin is not an aarch64 ELF"; break; }
        fi
    done
    if [ -z "$bad" ] && [ "$triple" = x86_64-unknown-linux-gnu ]; then
        if ! floor=$(set -o pipefail; objdump -T "$root/target/$triple/wrapper-release/rch" |
            grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1) || [ -z "$floor" ]; then
            bad="cannot inspect rch GLIBC version requirements"
        elif [ "$(printf '%s\n' "$floor" GLIBC_2.28 | sort -V | tail -1)" != GLIBC_2.28 ]; then
            bad="rch needs $floor (> GLIBC_2.28)"
        fi
    fi
    detail="4 binaries, split profiles ok"
    if [ -z "$bad" ] && [ "$with_rabs" = 1 ]; then
        if ! {
            nice -n 10 "$cargo" zigbuild --locked --profile wrapper-release --target "$triple.2.28" \
                -p rabs-wrap --bin rabs-wrap -p rabs-cli --features rabs-cli/installer \
                --bin cargo-rabs --bin rabs-cargo --bin rabs-recover --bin rabs-install &&
            nice -n 10 "$cargo" zigbuild --locked --profile daemon-release --target "$triple.2.28" \
                -p rabsd --bin rabsd --bin rabs-delivery-cas \
                -p rabs-wkr --bin rabs-wkr --bin rabs-cargo-root
        } >>"$log" 2>&1; then
            echo "$name FAIL RABS build failed: tail $log on the builder"
            continue
        fi
        # readelf also understands the non-native target. Check the actual
        # linked version requirements even when zigbuild accepted .2.28.
        for bin in cargo-rabs rabs-wrap rabs-cargo rabs-recover rabs-install \
            rabsd rabs-wkr rabs-cargo-root rabs-delivery-cas; do
            case "$bin" in
                rabsd|rabs-wkr|rabs-cargo-root|rabs-delivery-cas) profile=daemon-release ;;
                *) profile=wrapper-release ;;
            esac
            if ! versions=$(readelf --version-info --wide "$root/target/$triple/$profile/$bin" 2>>"$log"); then
                bad="cannot inspect $bin version requirements"; break
            fi
            floor=$(printf '%s\n' "$versions" GLIBC_2.28 | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1)
            [ "$floor" = GLIBC_2.28 ] || { bad="$bin requires $floor (limit GLIBC_2.28)"; break; }
        done
        if [ -n "$bad" ]; then echo "$name FAIL $bad"; continue; fi
        # A native packager can inspect both targets. Source probes execute
        # staged binaries, so only request them for the builder's own ISA.
        packager="$root/target/x86_64-unknown-linux-gnu/wrapper-release/rabs-install"
        stage=$(mktemp -d "$root/rabs-$short-$triple.XXXXXXXX") || {
            echo "$name FAIL cannot stage RABS package"; continue
        }
        source_args=()
        if [ "$triple" = x86_64-unknown-linux-gnu ]; then source_args=(--require-source "$sha"); fi
        if ! {
            "$packager" --from-build "$root/target/$triple" --package "$stage/rabs.tar.gz" \
                --target "$triple" "${source_args[@]}" &&
            bash scripts/check_release_assets.sh --check-rabs-archive "$stage/rabs.tar.gz" --target "$triple"
        } >>"$log" 2>&1; then
            bad="RABS package or verification failed: tail $log on the builder"
        fi
        detail="$detail, 9 RABS binaries and archive verified"
    fi
    if [ -n "$bad" ]; then echo "$name FAIL $bad"; else echo "$name PASS $detail"; fi
done
REMOTE
    ) || { record linux FAIL "build session failed on $host"; return; }
    local name verdict detail amd64=0 arm64=0
    while read -r name verdict detail; do
        case "$name" in
            linux/amd64) amd64=$((amd64 + 1)) ;;
            linux/arm64) arm64=$((arm64 + 1)) ;;
            linux/*) record linux FAIL "unexpected target $name from $host"; continue ;;
            *) continue ;;
        esac
        if [[ -z "$detail" || ( "$verdict" != PASS && "$verdict" != FAIL ) ]]; then
            record "$name" FAIL "incomplete verdict from $host"
        else
            record "$name" "$verdict" "$detail"
        fi
    done <<<"$report"
    if [ "$amd64" -ne 1 ] || [ "$arm64" -ne 1 ]; then
        record linux FAIL "expected one result per target from $host (amd64=$amd64 arm64=$arm64)"
    fi
}

echo "release target gate: v$version at $sha (toolchain $channel)"
gate_source_sbom
[ "$skip_darwin" = 1 ] || gate_darwin
[ "$skip_linux" = 1 ] || gate_linux
echo
echo "== release target gate v$version @ $short =="
printf '%s\n' "${results[@]}"
if [ "$skip_darwin" = 1 ] || [ "$skip_linux" = 1 ]; then
    echo "PARTIAL: skipped targets are not gated; do not tag on this result alone"
    status=1
fi
[ "$status" = 0 ] && echo "GO: all release targets build at $short" || echo "NO-GO"
exit "$status"
