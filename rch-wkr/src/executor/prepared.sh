# Private worker entrypoint beneath the existing disk monitor. Its arguments
# are structured by prepared.rs; the original command never enters this script
# as shell source. Preparation and the selected workload share the same owner,
# budget, cwd, environment and streams.
rch_worker_prepare_binary=$1
rch_worker_prepare_project=$2
rch_worker_prepare_root=$3
rch_worker_prepare_runtime=$4
rch_worker_prepare_original=$5
rch_worker_prepare_head=$6
rch_worker_prepare_od=$7
rch_worker_prepare_shell=$8
shift 8

# The caller resolved literal env -C operations before reserving disk output
# roots. Verify the prefix actually selected that directory before installing.
rch_worker_prepare_actual=$(pwd -P && printf x) || exit 121
rch_worker_prepare_actual=${rch_worker_prepare_actual%?}
rch_worker_prepare_actual=${rch_worker_prepare_actual%?}
if [ "$rch_worker_prepare_actual" != "$rch_worker_prepare_project" ]; then
    printf 'rch-wkr: dependency invocation directory changed; the command was not run\n' >&2
    exit 121
fi
# An outer env -i/-u may clear the inherited worker markers. Restore this
# admitted child's paired loop break, including for nested Cargo scripts.
RCH_CARGO_WRAPPER_BYPASS=1
RCH_CARGO_WRAPPER_ORIGIN=rch
export RCH_CARGO_WRAPPER_BYPASS RCH_CARGO_WRAPPER_ORIGIN

# Preserve the exact newline, NUL bytes and terminal status in a bounded frame,
# matching the dispatcher preparation protocol. Preparation never consumes the
# workload's stdin or places its layout marker on the compiler's stdout.
rch_worker_prepare_output=$(
    {
        "$rch_worker_prepare_binary" prepare --project "$rch_worker_prepare_project" \
            --runtime "$rch_worker_prepare_runtime" --execution-layout --workspace-root \
            --expected-preparation-root "$rch_worker_prepare_root" </dev/null
        rch_worker_prepare_status=$?
        printf 'RCH_PREPARE_STATUS:%s' "$rch_worker_prepare_status"
    } | "$rch_worker_prepare_head" -c 256 | "$rch_worker_prepare_od" -An -v -tx1
) || exit 121
# od separates bytes with spaces and breaks its lines at a fixed width, so join
# the bytes before matching: an unset IFS splits at both. The frame is a layout
# marker, a parent count from 0 to 64 and a zero status, all as ASCII hex, where
# the digit N is 3N. Matching starts no process. Encoding each candidate instead
# started 130 of them before a failed preparation was reported, which took
# seconds on a busy worker.
rch_worker_prepare_frame=$(
    unset IFS
    set -f
    set -- $rch_worker_prepare_output
    IFS=
    printf '%s' "$*"
) || exit 121
rch_worker_prepare_layout=unknown
rch_worker_prepare_rest=
case "$rch_worker_prepare_frame" in
    # RCH_PREPARED_NODE_MODULES:
    5243485f50524550415245445f4e4f44455f4d4f44554c45533a*)
        rch_worker_prepare_layout=node_modules
        rch_worker_prepare_rest=${rch_worker_prepare_frame#5243485f50524550415245445f4e4f44455f4d4f44554c45533a} ;;
    # RCH_PREPARED_YARN_PNP:
    5243485f50524550415245445f5941524e5f504e503a*)
        rch_worker_prepare_layout=yarn_pnp
        rch_worker_prepare_rest=${rch_worker_prepare_frame#5243485f50524550415245445f5941524e5f504e503a} ;;
esac
# The count, then a newline and RCH_PREPARE_STATUS:0
case "$rch_worker_prepare_rest" in
    3[0-9]0a5243485f505245504152455f5354415455533a30) ;;
    3[1-5]3[0-9]0a5243485f505245504152455f5354415455533a30) ;;
    363[0-4]0a5243485f505245504152455f5354415455533a30) ;;
    *) rch_worker_prepare_layout=unknown ;;
esac
case "$rch_worker_prepare_layout" in
    node_modules)
        # Only this layout uses .bin. Adding it before preparation could let a
        # retained .bin/yarn replace the manager selected by the original PATH.
        rch_worker_prepare_add_bin() {
            [ -d "$1/node_modules/.bin" ] || return 0
            rch_worker_prepare_bin=$(CDPATH= cd "$1/node_modules/.bin" && pwd -P && printf x) || exit 121
            rch_worker_prepare_bin=${rch_worker_prepare_bin%?}
            rch_worker_prepare_bin=${rch_worker_prepare_bin%?}
            case "$rch_worker_prepare_bin" in
                *:*|'') printf 'rch-wkr: prepared tool directory cannot enter PATH; the command was not run\n' >&2; exit 121 ;;
                /*) ;;
                *) exit 121 ;;
            esac
            PATH="$rch_worker_prepare_bin${PATH+:$PATH}"
            export PATH
        }
        rch_worker_prepare_ancestor_bins() {
            [ "$2" -le 64 ] || exit 121
            if [ "$1" != "$rch_worker_prepare_root" ]; then
                case "$rch_worker_prepare_root:$1" in
                    /:/*) ;;
                    *) case "$1" in "$rch_worker_prepare_root"/*) ;; *) exit 121 ;; esac ;;
                esac
                case "${1%/*}" in
                    '') rch_worker_prepare_ancestor_bins / "$(($2 + 1))" ;;
                    *) rch_worker_prepare_ancestor_bins "${1%/*}" "$(($2 + 1))" ;;
                esac
            fi
            rch_worker_prepare_add_bin "$1"
        }
        rch_worker_prepare_ancestor_bins "$rch_worker_prepare_project" 0
        exec "$rch_worker_prepare_shell" -c "$rch_worker_prepare_original"
        ;;
    yarn_pnp)
        if [ "$rch_worker_prepare_runtime" != node ] || [ "$#" = 0 ]; then
            printf 'rch-wkr: Yarn PnP requires literal tsc --noEmit --incremental false --composite false arguments; the command was not run\n' >&2
            exit 121
        fi
        exec yarn "$@"
        ;;
    *)
        printf 'rch-wkr: dependency preparation failed or returned an unknown layout; the command was not run\n' >&2
        exit 121
        ;;
esac
