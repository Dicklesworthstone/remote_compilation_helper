#!/usr/bin/env bash
# profile_benchmark.sh (bead A021) — build every binary under the legacy
# `release`, the new `wrapper-release` (rch, rabs-wrap), and the new
# `daemon-release` (rchd/rabsd/rch-wkr/rabs-wkr) profiles ON A PINNED
# WORKER (builds ride RCH per fleet doctrine), pull the binaries back,
# and record footprints + wrapper startup medians as NDJSON evidence,
# plus classifier criterion timings per profile from the worker.
#
# Usage:
#   RCH_PROFILE_WORKER=worker-a scripts/profile_benchmark.sh [out.ndjson]
#   RCH_PROFILE_WORKER=worker-a RCH_PROFILE_HOST=ubuntu@worker-a RCH_PROFILE_KEY=~/.ssh/id_ed25519 \
#     scripts/profile_benchmark.sh [out.ndjson]
#   SKIP_BUILDS=1 RCH_PROFILE_WORKER=... scripts/profile_benchmark.sh  # measure-only
#   FLEET_TRACES=1 [TRACE_REPS=5] [STORM_N=4] [STORM_CRATES="..."] ... # live-fleet
#     traces (transfer/sync floor, warm cache hit, cold target, compile storm)
set -uo pipefail

WORKER="${RCH_PROFILE_WORKER:-worker-a}"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
OUT="${1:-benchmarks/baselines/profile_split.ndjson}"
CRIT_LOG="${OUT%.ndjson}.criterion.txt"
REPS="${REPS:-20}"
MEASURE_DIR="$TARGET_DIR/profile-evidence/$WORKER"
mkdir -p "$(dirname "$OUT")" "$MEASURE_DIR"
: > "$OUT"

# Worker SSH coordinates: supply RCH_PROFILE_HOST / RCH_PROFILE_KEY or configure
# the worker alias in ~/.ssh/config (no hardcoded operator IPs or key paths).
W_HOST="${RCH_PROFILE_HOST:-$WORKER}"
W_KEY="${RCH_PROFILE_KEY:-}"
SSH_OPTS=(-o ConnectTimeout=10 -o BatchMode=yes)
if [[ -n "$W_KEY" ]]; then
    SSH_OPTS+=(-i "$W_KEY")
fi

PROJECT="/data/projects/remote_compilation_helper"

remote_build() { # profile, packages...
    local profile="$1"; shift
    local pkg
    for pkg in "$@"; do
        echo "==> [remote:$WORKER] cargo build --profile $profile -p $pkg" >&2
        RCH_WORKER="$WORKER" rch exec -- cargo build --profile "$profile" -p "$pkg" >&2 || true
    done
}

pull_bin() { # profile, bin -> echoes local path (may be missing)
    local profile="$1" bin="$2"
    local glob remote_path local_path
    glob="$PROJECT/.rch-target-$WORKER-pool-*/$profile/$bin"
    remote_path=$(ssh "${SSH_OPTS[@]}" \
        "$W_HOST" "ls -1t $glob 2>/dev/null | head -1")
    if [[ -z "$remote_path" ]]; then
        echo "pull_bin: no binary for $bin ($profile) on $WORKER" >&2
        echo ""
        return
    fi
    mkdir -p "$MEASURE_DIR/$profile"
    local ssh_cmd="ssh -o ConnectTimeout=10 -o BatchMode=yes"
    if [[ -n "$W_KEY" ]]; then
        ssh_cmd="$ssh_cmd -i $W_KEY"
    fi
    rsync -q -e "$ssh_cmd" \
        "$W_HOST:$remote_path" "$MEASURE_DIR/$profile/" 2>/dev/null
    local_path="$MEASURE_DIR/$profile/$bin"
    [[ -x "$local_path" ]] && { echo "$local_path"; return; }
    # rsync preserves permissions only with -p; chmod defensively.
    [[ -f "$local_path" ]] && chmod +x "$local_path" && { echo "$local_path"; return; }
    echo ""
}

ns_now() { date +%s%N; }

median() {
    sort -n | awk '{a[NR]=$1} END {if (NR==0) print 0; else if (NR%2) print a[(NR+1)/2]; else print int((a[NR/2]+a[NR/2+1])/2)}'
}

startup_median_ns() {
    local bin="$1"; shift
    local tmp="/tmp/pbm_startup.$$.$RANDOM"
    : > "$tmp"
    for _ in $(seq 1 "$REPS"); do
        local s e
        s=$(ns_now)
        "$bin" "$@" >/dev/null 2>&1 || true
        e=$(ns_now)
        echo $((e - s)) >> "$tmp"
    done
    median < "$tmp"
    rm -f "$tmp"
}

emit() { printf '%s\n' "$1" >> "$OUT"; }

record_binary() {
    local profile="$1" name="$2" path="$3" role="$4"
    local size=0
    local startup="null"
    if [[ -n "$path" && -x "$path" ]]; then
        size=$(stat -c '%s' "$path" 2>/dev/null || echo 0)
        if [[ "$role" == "wrapper" ]]; then
            case "$name" in
                rch)       startup=$(startup_median_ns "$path" capabilities --json) ;;
                rabs-wrap) startup=$(startup_median_ns "$path" --help) ;;
            esac
        fi
    fi
    emit "{\"schema\":\"rabs.profile-benchmark\",\"schema_version\":1,\"worker\":\"$WORKER\",\"profile\":\"$profile\",\"binary\":\"$name\",\"role\":\"$role\",\"size_bytes\":$size,\"startup_median_ns\":$startup}"
}

if [[ "${SKIP_BUILDS:-0}" != "1" ]]; then
    echo "==> legacy release baseline (worker build)" >&2
    remote_build release rch rabs-wrap rchd rabsd rch-wkr rabs-wkr
    echo "==> wrapper-release (worker build)" >&2
    remote_build wrapper-release rch rabs-wrap
    echo "==> daemon-release (worker build)" >&2
    remote_build daemon-release rchd rabsd rch-wkr rabs-wkr
fi

record_binary release rch       "$(pull_bin release rch)"       wrapper
record_binary release rabs-wrap "$(pull_bin release rabs-wrap)" wrapper
record_binary release rchd      "$(pull_bin release rchd)"      daemon
record_binary release rabsd     "$(pull_bin release rabsd)"     daemon
record_binary release rch-wkr   "$(pull_bin release rch-wkr)"   daemon
record_binary release rabs-wkr  "$(pull_bin release rabs-wkr)"  daemon

record_binary wrapper-release rch       "$(pull_bin wrapper-release rch)"       wrapper
record_binary wrapper-release rabs-wrap "$(pull_bin wrapper-release rabs-wrap)" wrapper

record_binary daemon-release rchd     "$(pull_bin daemon-release rchd)"     daemon
record_binary daemon-release rabsd    "$(pull_bin daemon-release rabsd)"    daemon
record_binary daemon-release rch-wkr  "$(pull_bin daemon-release rch-wkr)"  daemon
record_binary daemon-release rabs-wkr "$(pull_bin daemon-release rabs-wkr)" daemon

echo "==> classifier hot-path (criterion) on worker under release + daemon-release" >&2
for profile in release daemon-release; do
    {
        echo "### profile=$profile"
        RCH_WORKER="$WORKER" rch exec -- \
            cargo test --profile "$profile" -p rch-common --bench classifier -- \
            --bench --warm-up-time 1 --measurement-time 3 2>&1 |
            grep -E 'time:'
    } >> "$CRIT_LOG" 2>/dev/null ||
        { echo "### $profile FAILED" >> "$CRIT_LOG"; true; }
done

# ----------------------------------------------------------------------------
# A021 acceptance tail: live-fleet traces against a real worker. Opt-in via
# FLEET_TRACES=1 because every scenario performs real remote work. Traces ride
# the same wrapper/daemon binaries the split profiles produce; timings are
# wall-clock around whole `rch exec` invocations (admission + sync + remote
# run), which is exactly what an agent experiences.
if [[ "${FLEET_TRACES:-0}" == "1" ]]; then
    TRACE_REPS="${TRACE_REPS:-5}"
    STORM_N="${STORM_N:-4}"
    # Small workspace crates so storm members mostly measure scheduling +
    # transfer rather than one giant rustc invocation.
    STORM_CRATES="${STORM_CRATES:-rabs-key rabs-protocol rch-common rabs-cas}"

    trace_emit() { # scenario rep elapsed_ns detail
        emit "{\"schema\":\"rabs.fleet-trace\",\"schema_version\":1,\"worker\":\"$WORKER\",\"scenario\":\"$1\",\"rep\":$2,\"elapsed_ns\":$3,\"detail\":\"$4\"}"
    }

    # Runs remainder as one remote invocation; echoes "<elapsed_ns> <first output
    # line>". The output marker proves the command really executed remotely —
    # without it a silent local fallback would masquerade as a ~10ms transfer.
    timed_remote() {
        local s e out
        s=$(ns_now)
        out=$(RCH_WORKER="$WORKER" RCH_FORCE_REMOTE=1 rch exec "$@" 2>/dev/null | head -1)
        e=$(ns_now)
        echo "$((e - s)) ${out:0:64}"
    }
    echo "==> fleet trace: pure transfer/sync floor (--job echo)" >&2
    for i in $(seq 1 "$TRACE_REPS"); do
        read -r el marker <<<"$(timed_remote --job -- echo remote-alive)"
        trace_emit transfer_sync "$i" "$el" "no-op job; admission+sync; marker=${marker:-none}"
    done

    echo "==> fleet trace: worker cache hit (warm cargo check)" >&2
    for i in $(seq 1 "$TRACE_REPS"); do
        read -r el _ <<<"$(timed_remote -- cargo check -p rch-common)"
        trace_emit cache_hit_warm "$i" "$el" "warm pooled target dir"
    done

    cold_dir="/tmp/rch_cold_target_$$"
    read -r el _ <<<"$(timed_remote -- env CARGO_TARGET_DIR="$cold_dir" cargo check -p rch-common)"
    trace_emit cache_miss_cold 1 "$el" "fresh CARGO_TARGET_DIR"

    echo "==> fleet trace: compile storm ($STORM_N concurrent execs)" >&2
    read -r -a storm_arr <<<"$STORM_CRATES"
    storm_tmp="$(mktemp -d)"
    storm_s=$(ns_now)
    for i in $(seq 0 $((STORM_N - 1))); do
        crate=${storm_arr[$((i % ${#storm_arr[@]}))]}
        (
            out=$(timed_remote -- cargo check -p "$crate")
            el=${out%% *}
            echo "$el" >"$storm_tmp/$i"
        ) &
    done
    wait
    storm_e=$(ns_now)
    for i in $(seq 0 $((STORM_N - 1))); do
        [[ -f "$storm_tmp/$i" ]] && trace_emit compile_storm_member "$i" "$(cat "$storm_tmp/$i")" "crate $i"
    done
    trace_emit compile_storm_wall 0 $((storm_e - storm_s)) "$STORM_N concurrent execs"
    rm -rf "$storm_tmp"
fi

echo "==> evidence: $OUT (+ criterion log: $CRIT_LOG)" >&2
