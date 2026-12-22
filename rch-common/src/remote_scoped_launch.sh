# Owned supervisor: V1 covers the group; V2 also covers detached descendants.
# Completion requires proven cleanup. Keep comments compact: this source is
# quoted through four transport layers within the Linux argument-size limit.

# Preserve the open input description across dash asynchronous redirection.
# Borrow only a free FD; never reopen paths or overwrite inherited authority.
rch_scope_launch_fds() {
    __sl_open_fds=
    rch_detect_platform || return 1
    case "$rch_launch_platform" in
        Linux)
            rch_check_procfs_namespace || return 1
            __sl_fd_dir=/proc/$rch_self_pid/fd
            [ -r "$__sl_fd_dir" ] && [ -x "$__sl_fd_dir" ] || return 1
            for __sl_fd in 0 2 4 5 6 7 8 9; do
                if [ -e "$__sl_fd_dir/$__sl_fd" ] || [ -L "$__sl_fd_dir/$__sl_fd" ]; then
                    __sl_open_fds="$__sl_open_fds $__sl_fd"
                fi
            done;;
        Darwin)
            # Builtins inspect the original table before an exec can reopen
            # closed standard descriptors. No substitution introduces a pipe.
            for __sl_fd in 0 2 4 5 6 7 8 9; do
                if rch_scope_launch_fd_present "$__sl_fd"; then
                    __sl_open_fds="$__sl_open_fds $__sl_fd"
                fi
            done;;
        *) return 1;;
    esac
}

rch_scope_launch_fd_open() {
    case " $__sl_open_fds " in *" $1 "*) return 0;; esac
    return 1
}

rch_scope_launch_save_input() {
    __sl_input= __sl_input_redirect=
    rch_scope_launch_fds || return 1
    if ! rch_scope_launch_fd_open 0; then
        __sl_input_redirect='0<&-'
        return 0
    fi
    for __sl_input_candidate in 4 5 6 7 8 9; do
        if ! rch_scope_launch_fd_open "$__sl_input_candidate"; then
            __sl_input=$__sl_input_candidate
            # Only this validated single digit enters eval as program text.
            eval "exec $__sl_input<&0" || return 1
            __sl_input_redirect="0<&$__sl_input $__sl_input<&-"
            return 0
        fi
    done
    return 1
}

rch_scope_launch_close_input() {
    case "$__sl_input" in
        [4-9]) eval "exec $__sl_input<&-" || return 1;;
        '') return 0;;
        *) return 1;;
    esac
    __sl_input=
}

# Snapshot policy once; changes must not downgrade a requested scope to V1.
rch_scope_launch_select() {
    rch_launch_nice= rch_launch_slice= rch_launch_manager=user
    rch_policy_select_file || return 125
    if [ -n "$rch_policy_file" ]; then
        rch_policy_read_file "$rch_policy_file" "$rch_policy_owner" || return 125
        rch_launch_nice=$rch_policy_nice
        rch_launch_slice=$rch_policy_slice
        rch_launch_manager=$rch_policy_manager
    fi
    rch_apply_configured_worker_policy() {
        rch_policy_nice=$rch_launch_nice
        rch_policy_slice=$rch_launch_slice
        rch_policy_manager=$rch_launch_manager
        [ -n "$rch_policy_nice$rch_policy_slice" ] || return 0
        rch_policy_enforce
    }
}

# Cheap liveness of a direct child or the captured supervisor. The namespace is
# fenced once before launch. Birth identity is rechecked before EVERY signal.
# 0: live, 1: absent/dead, 2: unavailable. No kill -0 == dead inference.
rch_scope_launch_process() {
    rch_launch_group= rch_launch_birth=
    rch_valid_pgid "$1" || return 2
    rch_detect_platform || return 2
    if [ "$rch_launch_platform" = Darwin ]; then
        if ! rch_darwin_process "$1"; then
            # Only independent ESRCH proves this process absent after libproc
            # failure. This never proves group absence or authorizes signals.
            rch_observation_budget
            rch_wkr_locate || return 2
            rch_launch_absence=$(rch_control_capture "${rch_observation_seconds}s" \
                "$RCH_WKR" scoped-launch absent "$1") || return 2
            [ "$rch_launch_absence" = "RCH_PROCESS_ABSENT_V1:$1" ] && return 1
            return 2
        fi
        rch_launch_group=$rch_observed_pgid
        rch_launch_birth=$rch_observed_start
        return 0
    fi
    # A child can exit between the directory check and stat (bd-1s1an).
    # Retry once, keeping the original PID even if parsing consumed fields.
    for rch_launch_pid in "$1" "$1"; do
        [ -d "/proc/$rch_launch_pid" ] || return 1
        rch_scope_launch_linux_stat "$rch_launch_pid" && return 0
        case $? in 1) return 1;; esac
    done
    [ -d "/proc/$1" ] || return 1
    return 2
}

rch_scope_launch_linux_stat() {
    IFS= read -r rch_launch_stat 2>/dev/null < "/proc/$1/stat" || return 2
    case "$rch_launch_stat" in "$1 ("*") "*) ;; *) return 2;; esac
    rch_launch_stat=${rch_launch_stat##*) }
    set -- $rch_launch_stat
    [ "$#" -ge 20 ] || return 2
    case "$1" in Z|X|x) return 1;; R|S|D|T|t|K|W|P|I) ;; *) return 2;; esac
    rch_scope_uint "$3" && rch_scope_uint "${20}" && [ "${20}" != 0 ] || return 2
    rch_launch_group=$3
    rch_launch_birth=${20}
}

# Linux uptime is monotonic, including suspend. Keep its hundredths so a cap
# does not expire early because its starting fractional second was discarded.
rch_scope_launch_clock() {
    rch_detect_platform || return 1
    if [ "$rch_launch_platform" = Darwin ]; then
        # The native Darwin RAW clock includes suspend time.
        rch_observation_budget
        rch_wkr_locate || return 1
        rch_launch_now=$(rch_control_capture "${rch_observation_seconds}s" \
            "$RCH_WKR" control-clock ticks) || return 1
        rch_scope_uint "$rch_launch_now" && [ "${#rch_launch_now}" -le 15 ]
        return $?
    fi
    read -r rch_launch_uptime rch_launch_idle < /proc/uptime || return 1
    case "$rch_launch_uptime" in *.*) ;; *) return 1;; esac
    rch_launch_secs=${rch_launch_uptime%%.*}
    rch_launch_frac=${rch_launch_uptime#*.}
    rch_scope_uint "$rch_launch_secs" && [ "${#rch_launch_secs}" -le 12 ] || return 1
    case "$rch_launch_frac" in [0-9][0-9]) ;; *) return 1;; esac
    rch_launch_now=$((rch_launch_secs * 100 + 1$rch_launch_frac - 100))
}

# Pause after pass $2 of a running build: $1, later 0.5s, then 1s. Every pass
# forks, and the added delay stays under 1% of the run time (bd-o9wqe).
rch_scope_launch_pause() {
    __sl_pause=$1
    [ "$2" -lt 500 ] || __sl_pause=0.5
    [ "$2" -lt 1100 ] || __sl_pause=1
}

rch_scope_launch_parent_alive() {
    rch_scope_launch_process "$__sl_parent" && [ "$rch_launch_birth" = "$__sl_parent_start" ]
}

# Bound marker delivery. Preserve fd 3 in the owned diagnostic child.
rch_scope_launch_deadline_marker() {
    rch_timing_budget 1
    rch_group_timeout --signal=KILL "${rch_timing_scaled}s" /bin/sh -c 'printf "\n%s\n" "$1"' rch-deadline "$1" \
        >&3 2>/dev/null </dev/null
}

# Bound diagnostics without changing receipt, claim, status or cleanup verdict.
rch_scope_launch_message() (
    rch_timing_budget 1
    rch_group_timeout --signal=KILL "${rch_timing_scaled}s" /bin/sh -c '
        case "$2" in
            line) printf "%s\n" "$1";;
            setup) printf "\n%s_IDENTITY_UNAVAILABLE\n" "$1";;
            *) exit 125;;
        esac
    ' rch-launch-message "$1" "${2:-line}" </dev/null
) 2>/dev/null

# Policy selects the required authority class. Never accept a V1 downgrade of
# a requested scope, or silently assume that an ordinary group has V2 rights.
rch_scope_launch_binding_matches() {
    if [ -n "$rch_launch_slice" ]; then
        [ "$rch_scope_bound" = 1 ]
    else
        [ "$rch_scope_bound" = 0 ]
    fi
}

# In-session watchdog membership pins its own group even after leader death.
# Historical receipts still need outside birth-fenced cancellation and census.
rch_scope_launch_kill_self() {
    if [ "$rch_scope_bound" = 1 ]; then
        rch_scope_operation kill
    elif ! rch_detect_platform; then
        return 1
    elif [ "$rch_launch_platform" = Darwin ]; then
        # Kernel membership grants this in-session authority, never a receipt.
        rch_valid_pgid "$rch_pgid" || return 1
        rch_wkr_locate || return 1
        "$RCH_WKR" scoped-launch kill-self "$rch_pgid"
    else
        rch_check_procfs_namespace && rch_read_process "$rch_self_pid" &&
            [ "$rch_observed_boot" = "$rch_boot" ] || return 1
        kill -KILL -"$rch_pgid"
    fi
}

# Called in a new setsid shell. No payload is allowed until the outside
# supervisor validates the selected record class and opens the private gate.
rch_scope_launch_child() {
    __sl_record=$1; __sl_control=$2; __sl_marker=$3; __sl_build=$4
    __sl_parent=$5; __sl_parent_start=$6; __sl_limit=$7
    rch_launch_nice=$8; rch_launch_slice=$9; shift 9
    rch_launch_manager=$1; rch_observation_deadline=$2; shift 2
    [ -z "$rch_launch_nice" ] || rch_policy_valid_nice "$rch_launch_nice" || exit 125
    [ -z "$rch_launch_slice" ] || rch_policy_valid_slice "$rch_launch_slice" || exit 125
    case "$rch_launch_manager" in user|system) ;; *) exit 125;; esac
    rch_apply_configured_worker_policy() {
        rch_policy_nice=$rch_launch_nice
        rch_policy_slice=$rch_launch_slice
        rch_policy_manager=$rch_launch_manager
        [ -n "$rch_policy_nice$rch_policy_slice" ] || return 0
        rch_policy_enforce
    }
    rch_control_in_budget || exit 125
    rch_remote_record "$__sl_record" "$__sl_build" || exit 125
    rch_scope_launch_binding_matches || exit 125
    __sl_cancelled=0
    trap '__sl_cancelled=1' HUP INT TERM
    __sl_gate_clock=-1
    while :; do
        if [ "$__sl_cancelled" = 1 ] || ! rch_scope_launch_parent_alive ||
            ! rch_control_in_budget || [ "$rch_observation_now" -le "$__sl_gate_clock" ]; then
            unset rch_observation_deadline rch_observation_last_clock
            rch_scope_launch_kill_self
            exit 255
        fi
        [ ! -f "$__sl_control/go" ] || break
        __sl_gate_clock=$rch_observation_now
        sleep 0.1 || exit 255
    done
    unset rch_observation_deadline rch_observation_last_clock
    if [ "$__sl_limit" -gt 0 ]; then rch_scope_launch_clock || exit 255; __sl_started=$rch_launch_now; fi
    # Watchdog survives supervisor loss and remains armed after payload exit
    # until proven cleanup. Only V2 covers detached descendants.
    (
        trap '' HUP INT TERM
        __sl_misses=0 __sl_passes=0
        while :; do
            # This member must stop its pinned group after leader loss, even
            # with a live supervisor and no configured build deadline. Proof
            # stops it at once; 3 passes in a row without evidence also do.
            __sl_stop=; __sl_gap=; __sl_clock_read=0
            rch_scope_launch_process "$__sl_parent"
            case $? in 0) [ "$rch_launch_birth" = "$__sl_parent_start" ] || __sl_stop=parent;;
                1) __sl_stop=parent;; *) __sl_gap=parent;; esac
            if [ -z "$__sl_stop" ]; then
                rch_remote_leader_state
                case $? in 0) ;; 1) __sl_stop=leader;; *) __sl_gap=${__sl_gap:-leader};; esac
            fi
            if [ -z "$__sl_stop" ] && [ "$__sl_limit" -gt 0 ]; then
                rch_scope_launch_clock && __sl_clock_read=1 || __sl_gap=${__sl_gap:-clock}
            fi
            [ -n "$__sl_gap" ] && __sl_misses=$((__sl_misses + 1)) || __sl_misses=0
            [ "$__sl_misses" -lt 3 ] || __sl_stop=${__sl_stop:-$__sl_gap}
            if [ -n "$__sl_stop" ]; then
                rch_scope_launch_message "RCH_SCOPED_COMPLETION_DETAIL:reason=watchdog-$__sl_stop" >&3
                rch_scope_launch_kill_self
                exit 255
            fi
            if [ "$__sl_clock_read" = 1 ] && [ "$((rch_launch_now - __sl_started))" -ge "$((__sl_limit * 100))" ]; then
                (umask 077; set -C; printf "%s\n" deadline > "$__sl_control/deadline") || :
                rch_scope_launch_deadline_marker "$__sl_marker"
                rch_scope_launch_kill_self
                exit 255
            fi
            # A failed check is repeated at the first rate, whatever the age.
            __sl_passes=$((__sl_passes + 1))
            rch_scope_launch_pause 0.2 "$__sl_passes"
            [ "$__sl_misses" = 0 ] || __sl_pause=0.2
            sleep "$__sl_pause" 3>&- || exit 255
        done
    ) >/dev/null 2>&1 </dev/null &
    # Watchdog must not inherit borrowed input. Post-admission failure is
    # uncertain execution, never a pre-workload refusal permitting fallback.
    rch_scope_launch_save_input || { rch_scope_launch_kill_self; exit 255; }
    eval '"$@" 3>&- '"$__sl_input_redirect"' &'
    __sl_payload=$!
    rch_scope_launch_close_input
    wait "$__sl_payload"; __sl_status=$?
    [ "$__sl_cancelled" != 1 ] || __sl_status=143
    # Payload status is NOT completion: the parent must prove tree cleanup.
    (umask 077; set -C; printf "RCH_SCOPED_RESULT_V1:%s:%s:%s:%s\n" \
        "$__sl_build" "$rch_pgid" "$rch_start" "$__sl_status" > "$__sl_control/result.tmp") &&
        mv "$__sl_control/result.tmp" "$__sl_control/result" || exit 255
    while :; do sleep 1 3>&- || exit 255; done
}

rch_scope_launch_read_result() {
    [ -f "$__sl_control/result" ] && [ ! -L "$__sl_control/result" ] || return 1
    rch_detect_platform || return 1
    # Balance case-pattern parentheses for the Darwin bash 3.2 parser.
    __sl_result_metadata=$(
        case "$rch_launch_platform" in
            (Darwin) stat -f "%u:%Lp:%l:%z" "$__sl_control/result";;
            (Linux) stat -c "%u:%a:%h:%s" -- "$__sl_control/result";;
            (*) exit 1;;
        esac
    ) || return 1
    case "$__sl_result_metadata" in "$__sl_uid:600:1:"*) ;; *) return 1;; esac
    __sl_result_size=${__sl_result_metadata##*:}
    rch_scope_uint "$__sl_result_size" && [ "$__sl_result_size" -le 256 ] || return 1
    __sl_result=$(cat "$__sl_control/result") || return 1
    __sl_prefix="RCH_SCOPED_RESULT_V1:$__sl_build:$__sl_child:$__sl_child_start:"
    case "$__sl_result" in "$__sl_prefix"*) ;; *) return 1;; esac
    __sl_status=${__sl_result#"$__sl_prefix"}
    rch_scope_uint "$__sl_status" && [ "${#__sl_status}" -le 3 ] && [ "$__sl_status" -le 255 ] || return 1
    [ "$__sl_result_size" -eq "$((${#__sl_result} + 1))" ] &&
        [ "$(wc -l < "$__sl_control/result")" -eq 1 ]
}

rch_scope_launch_read_owned_record() {
    rch_read_record "$__sl_record" "$__sl_build" &&
        rch_scope_launch_binding_matches && [ "$rch_pgid" = "$__sl_child" ] &&
        [ "$rch_start" = "$__sl_child_start" ]
}

# Only before admission: stop the exact setup child. V2 also needs scope cleanup.
rch_scope_launch_stop_setup() {
    rch_scope_launch_process "$__sl_child"
    case $? in 1) return 0;; 0) ;; *) return 1;; esac
    [ "$rch_launch_birth" = "$__sl_child_start" ] || return 1
    if [ "$rch_launch_group" = "$__sl_child" ]; then
        kill -KILL -"$__sl_child" 2>/dev/null || return 1
    else
        kill -KILL "$__sl_child" 2>/dev/null || return 1
    fi
}

# Preserve child PID and FDs. The native session launcher restores explicitly
# closed stdio after runtime startup; inherited nonstandard FDs stay untouched.
rch_scope_launch_exec() {
    rch_detect_platform || return 125
    case "$rch_launch_platform" in
        Linux) exec setsid "$@";;
        Darwin)
            rch_wkr_locate || return 125
            __sl_closed_stdio=0
            rch_scope_launch_fd_present 0 || __sl_closed_stdio=$((__sl_closed_stdio | 1))
            rch_scope_launch_fd_present 1 || __sl_closed_stdio=$((__sl_closed_stdio | 2))
            rch_scope_launch_fd_present 2 || __sl_closed_stdio=$((__sl_closed_stdio | 4))
            exec "$RCH_WKR" setsid --closed-stdio "$__sl_closed_stdio" -- "$@";;
        *) return 125;;
    esac
}

# Exit 255 retains ownership on unknown completion; it never permits fallback.
rch_scope_launch_supervise() {
    __sl_record=$1; __sl_limit=$2; __sl_marker=$3; __sl_build=$4; shift 4
    case "$__sl_record" in /*) ;; *) return 125;; esac
    # Atomic one-shot claim: neither lost publication nor retired receipt allows
    # a second execution. Outer durable execution/source grants remain required.
    if [ -e "$__sl_record" ] || [ -L "$__sl_record" ]; then
        rch_scope_launch_message RCH_SCOPED_LAUNCH_ALREADY_OWNED >&2
        return 255
    fi
    __sl_control="$__sl_record.supervisor.v1"
    (umask 077; mkdir -m 700 -- "$__sl_control") 2>/dev/null || {
        # Existing claims retain ownership; other mkdir errors started nothing.
        if [ -e "$__sl_control" ] || [ -L "$__sl_control" ]; then
            rch_scope_launch_message RCH_SCOPED_LAUNCH_ALREADY_OWNED >&2
            return 255
        fi
        rch_scope_launch_message "$__sl_marker" setup >&2
        return 125
    }
    # Recheck legacy writers; never remove or adopt their record or this fence.
    if [ -e "$__sl_record" ] || [ -L "$__sl_record" ]; then
        rch_scope_launch_message RCH_SCOPED_LAUNCH_ALREADY_OWNED >&2
        return 255
    fi
    # Claim first: changed policy must not grant fallback to a duplicate launch.
    rch_scope_launch_select || {
        rch_scope_launch_message "$__sl_marker" setup >&2
        return 125
    }
    rch_scope_uint "$__sl_limit" && [ "${#__sl_limit}" -le 10 ] &&
        [ "$__sl_limit" -le 2147483647 ] || return 125
    [ "$#" -gt 0 ] && rch_check_procfs_namespace || return 125
    case "$rch_launch_platform" in
        Linux) command -v setsid >/dev/null 2>&1 || return 125;;
        Darwin) rch_wkr_locate || return 125;;
        *) return 125;;
    esac
    # Capture supervisor birth for the lost-parent watchdog before launch.
    rch_scope_launch_process "$$" && rch_scope_launch_clock || {
        rch_scope_launch_message "$__sl_marker" setup >&2
        return 125
    }
    __sl_parent_start=$rch_launch_birth
    __sl_setup_started=$rch_launch_now
    rch_timing_budget 6000
    __sl_setup_deadline=$((__sl_setup_started + rch_timing_scaled))
    __sl_uid=$(id -u) || return 125
    __sl_cancelled=0
    trap '__sl_cancelled=1' HUP INT TERM
    rch_scope_launch_save_input || {
        rch_scope_launch_message "$__sl_marker" setup >&2
        return 125
    }
    # Only the fixed FD redirection becomes eval syntax; data stays quoted.
    eval 'rch_scope_launch_exec /bin/sh -c "$rch_launch_source
rch_scope_launch_child \"\$@\"" rch-scoped-child \
        "$__sl_record" "$__sl_control" "$__sl_marker" "$__sl_build" \
        "$$" "$__sl_parent_start" "$__sl_limit" \
        "$rch_launch_nice" "$rch_launch_slice" "$rch_launch_manager" "$__sl_setup_deadline" "$@" '"$__sl_input_redirect"' &'
    __sl_child=$!
    # Silence asynchronous shell notices after child stream inheritance. Route
    # bounded diagnostics via stdout to original stderr; preserve closed stderr.
    if rch_scope_launch_fd_open 2; then
        rch_scope_launch_finish 1>&2 2>/dev/null
    else
        rch_scope_launch_finish >/dev/null 2>&1
    fi
}

# Must remain in the supervising shell for birth binding and cancellation traps.
# stdout here is the original diagnostic stream, never payload stdout.
rch_scope_launch_finish() {
    rch_scope_launch_close_input
    __sl_child_start=; __sl_admitted=0; __sl_admission_record=; __sl_reason=setup
    __sl_admission_observations=0; __sl_misses=0; __sl_clock_misses=0
    __sl_passes=0; __sl_pause=0.1
    __sl_last_clock=$((__sl_setup_started - 1))
    while :; do
        rch_scope_launch_process "$__sl_child"
        __sl_live=$?
        if [ "$__sl_live" = 0 ]; then
            __sl_misses=0
            if [ -z "$__sl_child_start" ]; then __sl_child_start=$rch_launch_birth; fi
            [ "$rch_launch_birth" = "$__sl_child_start" ] || { __sl_reason=unknown; break; }
        elif [ "$__sl_live$__sl_admitted" = 21 ] && [ "$((__sl_misses += 1))" -lt 3 ]; then
            # Admitted: tolerate a short gap in evidence (GH #166).
            sleep 0.1 && continue; __sl_reason=unknown; break
        elif [ "$__sl_live" = 1 ]; then
            __sl_reason=exited; break
        elif [ -z "$__sl_child_start" ]; then
            # Darwin libproc refuses a first witness racing setsid() in the child.
            # Unbound, unadmitted and unreaped: re-observe until setup deadline.
            [ "$__sl_cancelled" = 0 ] || { __sl_reason=cancelled; break; }
            rch_scope_launch_clock && [ "$rch_launch_now" -lt "$__sl_setup_deadline" ] &&
                sleep 0.1 || { __sl_reason=unknown; break; }
            continue
        else
            __sl_reason=unknown; break
        fi
        if [ "$__sl_cancelled" = 1 ]; then __sl_reason=cancelled; break; fi
        if rch_scope_launch_clock; then
            __sl_clock_misses=0
            [ "$rch_launch_now" -gt "$__sl_last_clock" ] || { __sl_reason=unknown; break; }
            __sl_last_clock=$rch_launch_now
        elif [ "$__sl_admitted" = 1 ]; then
            # Only a deadline needs the clock; keep the last good reading.
            [ "$__sl_limit" = 0 ] || __sl_clock_misses=$((__sl_clock_misses + 1))
            [ "$__sl_clock_misses" -lt 3 ] || { __sl_reason=unknown; break; }
            rch_launch_now=$__sl_last_clock
        else
            __sl_reason=unknown; break
        fi
        if [ "$__sl_admitted" = 0 ]; then
            # One deadline covers publication and all admission observations.
            if [ "$rch_launch_now" -ge "$__sl_setup_deadline" ]; then
                [ "$__sl_admission_observations" = 0 ] || __sl_reason=unknown
                break
            fi
            if [ -e "$__sl_record" ] || [ -L "$__sl_record" ]; then
                if ! rch_scope_launch_read_owned_record; then
                    __sl_reason=unknown; break
                fi
                # Live birth proves presence; only cleanup needs a full census.
                rch_remote_leader_matches || { __sl_reason=unknown; break; }
                __sl_scope_state=1
                if [ $rch_scope_bound = 1 ]; then
                    __sl_admission_observations=$((__sl_admission_observations + 1))
                    rch_observation_deadline=$__sl_setup_deadline
                    rch_observation_last_clock=$rch_launch_now
                    rch_scope_operation state
                    __sl_scope_state=$?
                    unset rch_observation_deadline rch_observation_last_clock
                    case "$__sl_scope_state" in
                        1|2) ;;
                        *) __sl_reason=unknown; break;;
                    esac
                fi
                rch_scope_launch_clock || { __sl_reason=unknown; break; }
                [ "$rch_launch_now" -ge "$__sl_last_clock" ] || { __sl_reason=unknown; break; }
                __sl_last_clock=$rch_launch_now
                if [ "$rch_launch_now" -ge "$__sl_setup_deadline" ]; then
                    __sl_reason=unknown; break
                fi
                if [ "$__sl_cancelled" = 1 ]; then __sl_reason=cancelled; break; fi
                rch_remote_leader_matches || { __sl_reason=unknown; break; }
                if [ "$__sl_scope_state" = 2 ]; then
                    # Gate stays closed; recheck birth and the receipt next pass.
                    sleep 0.1 || { __sl_reason=unknown; break; }
                    continue
                fi
                __sl_started=$rch_launch_now
                # Mark admitted BEFORE gate write. Retain its binding in memory:
                # receipt loss/replacement cannot redirect or waive cleanup.
                __sl_admission_record=$rch_record
                __sl_admitted=1
                (umask 077; set -C; printf "%s\n" go > "$__sl_control/go") || {
                    __sl_reason=unknown; break;
                }
            fi
        else
            if [ -e "$__sl_control/result" ] || [ -L "$__sl_control/result" ]; then
                if rch_scope_launch_read_result; then __sl_reason=result; else __sl_reason=unknown; fi
                break
            fi
            if [ "$__sl_limit" -gt 0 ] && [ "$((rch_launch_now - __sl_started))" -ge "$((__sl_limit * 100))" ]; then
                __sl_reason=deadline; break
            fi
            __sl_passes=$((__sl_passes + 1))
            rch_scope_launch_pause 0.1 "$__sl_passes"
        fi
        sleep "$__sl_pause" || { __sl_reason=unknown; break; }
    done
    __sl_cleanup=0
    __sl_cleanup_status=0; __sl_record_status=0
    if [ "$__sl_admitted" = 1 ]; then
        # Revalidate signal authority and prove emptiness using admitted identity.
        rch_remote_cancel_loaded kill || {
            __sl_cleanup_status=$?; __sl_cleanup=1;
        }
        # Check record AFTER cleanup in a subshell; parsing cannot replace our
        # admitted identity. Record damage still forbids confirmed completion.
        (rch_scope_launch_read_owned_record &&
            [ "$rch_record" = "$__sl_admission_record" ]) || {
                __sl_record_status=$?; __sl_cleanup=1;
            }
    else
        rch_scope_launch_stop_setup || {
            __sl_cleanup_status=$?; __sl_cleanup=1;
        }
        # Reap before reading: setup publication cannot then race recovery.
        if [ "$__sl_cleanup" = 0 ]; then wait "$__sl_child"; __sl_wait=$?; fi
        if [ -e "$__sl_record" ] || [ -L "$__sl_record" ]; then
            if rch_scope_launch_read_owned_record; then
                rch_remote_cancel_loaded kill || {
                    __sl_cleanup_status=$?; __sl_cleanup=1;
                }
            else
                __sl_record_status=$?; __sl_cleanup=1
            fi
        fi
    fi
    if [ "$__sl_cleanup" != 0 ]; then
        rch_scope_launch_message "RCH_SCOPED_COMPLETION_UNCONFIRMED
RCH_SCOPED_COMPLETION_DETAIL:reason=$__sl_reason,admitted=$__sl_admitted,cleanup=$__sl_cleanup_status,record=$__sl_record_status"
        return 255
    fi
    if [ "$__sl_admitted" = 1 ]; then wait "$__sl_child"; __sl_wait=$?; fi
    # Deadline wins raced payload status. Retain evidence for recovery.
    if [ "$__sl_reason" = deadline ] || [ -f "$__sl_control/deadline" ]; then
        rch_scope_launch_deadline_marker "$__sl_marker"
        return 137
    fi
    [ "$__sl_cancelled" = 0 ] || return 143
    case "$__sl_reason" in
        result) return "$__sl_status";;
        unknown)
            # Cleanup proved the admitted writer gone and its record intact.
            # A failed loop observation must not discard its valid result.
            if [ "$__sl_admitted" = 1 ] && rch_scope_launch_read_result; then
                return "$__sl_status"
            fi
            rch_scope_launch_message "RCH_SCOPED_COMPLETION_UNCONFIRMED
RCH_SCOPED_COMPLETION_DETAIL:reason=unknown,admitted=$__sl_admitted,cleanup=0,record=0"
            return 255;;
        exited)
            if [ "$__sl_admitted" = 1 ]; then
                # The leader can exit after atomically publishing its result.
                # Cleanup and record validation above still gate completion.
                if rch_scope_launch_read_result; then return "$__sl_status"; fi
                return "$__sl_wait"
            fi;;
    esac
    rch_scope_launch_message "$__sl_marker" setup
    return 125
}

# Recovery probes actual policy/admission/execution/completion. Uncertainty
# retains evidence and emits no healthy sentinel. Caller cap:120s including SSH.
rch_process_health_probe() (
    rch_health_base=${TMPDIR:-/tmp}
    case "$rch_health_base" in /*) ;; *) exit 1;; esac
    rch_health_dir=$(umask 077; mktemp -d "$rch_health_base/rch-process-health.XXXXXXXXXX") || exit 1
    /bin/sh -c '
rch_launch_source=$1; shift
command eval "$rch_launch_source" || exit 125
exec 3>&2
rch_scope_launch_supervise "$@"
' rch-process-health "$rch_launch_source" \
        "$rch_health_dir/receipt" 5 RCH_PROCESS_HEALTH_DEADLINE 0 /bin/sh -c ':' || exit 1
    # Only a proven completed attempt can discard its private probe evidence.
    # There are no user paths or recursive deletions in this cleanup.
    rm -f -- "$rch_health_dir/receipt" \
        "$rch_health_dir/receipt.supervisor.v1/go" \
        "$rch_health_dir/receipt.supervisor.v1/result" || exit 1
    rmdir -- "$rch_health_dir/receipt.supervisor.v1" "$rch_health_dir" || exit 1
    printf "%s\n" RCH_PROCESS_HEALTH_V1
)
