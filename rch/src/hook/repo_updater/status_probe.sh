# Read-only, request-local Git status census. No persistent cache or temp files.
# Each root is a line of POSIX printf octal escapes, preserving opaque path bytes.
# The caller retains source authority through this entire worker-side process.
set -eu
set -f
LC_ALL=C
export LC_ALL

refuse() {
    printf 'RCH: incomplete repository status census\n' >&2
    exit 73
}

# The sender caps a batch at 64 encoded paths of 81920 bytes each. Read the
# complete request before Git or a helper can consume the next root.
# Shell read can silently discard NULs, so map them to a forbidden byte first.
# The final dot preserves trailing newlines and proves the footer ended in LF.
unset frame roots
frame=$(tr '\000' '!' && printf '.') || refuse
newline='
'
header=RCH_REPO_STATUS_REQUEST_V1$newline
footer=RCH_REPO_STATUS_REQUEST_END$newline.
case "$frame" in "$header"*"$footer") ;; *) refuse ;; esac
roots=${frame#"$header"}
roots=${roots%"$footer"}
unset frame
# One validator for the batch. Check the original byte count as well as the
# encoding so a short pipeline write cannot validate a prefix of a path.
count=$(printf '%s' "$roots" | awk -v bytes="${#roots}" '
    NR > 64 || length($0) > 81920 || $0 !~ /^(\\0[0-3][0-7][0-7])+$/ ||
    substr($0, 1, 5) != "\\0057" || index($0, "\\0000") { exit 1 }
    { seen += length($0) + 1 }
    END { if (seen + 0 != bytes) exit 1; print NR }
') || refuse
case "$count" in ''|*[!0-9]*) refuse ;; esac
[ "$count" -le 64 ] || refuse

# No cache is needed for one root. Relative Git overrides can make two
# invocations below one toplevel inspect different indexes/object stores.
memoize=false
if [ "$count" -gt 1 ]; then
    environment=$(env) || refuse
    case "$newline$environment" in
        *"${newline}GIT_"*) ;;
        *) memoize=true ;;
    esac
fi

# Only literal octal escapes and LF remain. Split before decoding, with
# globbing disabled, so even newlines in the original paths survive.
printf 'RCH_REPO_STATUS_V1\n'
index=0
memo=$newline
key_top=
unset IFS
for encoded in $roots; do
    root=$(printf '%b.' "$encoded") || refuse
    root=${root%.}
    state=unavailable
    # The sentinel preserves even a toplevel ending in a newline. Remove only
    # Git's final record separator. Linked worktrees have distinct toplevels.
    if top=$(GIT_OPTIONAL_LOCKS=0 git -C "$root" rev-parse --show-toplevel 2>/dev/null && printf '.'); then
        top=${top%.}
        case "$top" in *"$newline") top=${top%"$newline"} ;; *) refuse ;; esac
        case "$top" in /*) ;; *) refuse ;; esac
        cached=false
        if [ "$memoize" = true ]; then
            # Adjacent members often resolve to the same exact Git root.
            # Reuse its validated hex key. A failed or partial encoding must
            # never alias a previously clean worktree.
            if [ "$top" != "$key_top" ]; then
                octets=$(printf '%s' "$top" | od -An -v -tx1) || refuse
                key=
                for byte in $octets; do
                    case "$byte" in [0-9a-f][0-9a-f]) key=$key$byte ;; *) refuse ;; esac
                done
                [ "${#key}" -eq "$((${#top} * 2))" ] || refuse
                key_top=$top
            fi
            case "$memo" in
                *"$newline$key clean$newline"*) state=clean; cached=true ;;
                *"$newline$key dirty$newline"*) state=dirty; cached=true ;;
            esac
        fi
        if [ "$cached" = false ]; then
            # Porcelain v1 quotes embedded control characters in pathnames, so
            # a filename cannot manufacture our terminal marker. Drain status
            # output instead of buffering a large dirty worktree in the shell.
            state=$(
                {
                    if GIT_OPTIONAL_LOCKS=0 git -c core.quotePath=true -C "$root" status --porcelain=v1 2>/dev/null; then
                        printf 'RCH_GIT_STATUS_SUCCESS\n'
                    else
                        printf 'RCH_GIT_STATUS_FAILURE\n'
                    fi
                } | awk '
                    $0 == "RCH_GIT_STATUS_SUCCESS" || $0 == "RCH_GIT_STATUS_FAILURE" {
                        if (finished) bad = 1
                        finished = 1
                        success = ($0 == "RCH_GIT_STATUS_SUCCESS")
                        next
                    }
                    { if (finished) bad = 1; dirty = 1 }
                    END {
                        if (bad || !finished) exit 73
                        print success ? (dirty ? "dirty" : "clean") : "unavailable"
                    }
                '
            ) || refuse
            case "$state" in clean|dirty|unavailable) ;; *) refuse ;; esac
            # Failures are not memoized. No later root gets a cached assertion
            # that its repository was inspected after a failed Git invocation.
            if [ "$memoize" = true ] && [ "$state" != unavailable ]; then
                memo="$memo$key $state$newline"
            fi
        fi
    fi
    printf '%s %s\n' "$index" "$state"
    index=$((index + 1))
done
[ "$index" -eq "$count" ] || refuse
printf 'RCH_REPO_STATUS_END %s\n' "$index"
